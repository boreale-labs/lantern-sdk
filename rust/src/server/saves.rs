//! Save backups (SPEC.md § 9), and end-to-end encrypted ones (§ 9.4), which
//! the server keeps as they come: a backup sent in one request, or an upload
//! in chunks that survives a lost connection.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use regex::Regex;
use serde_json::Map;

use super::admin::{no_content, typed_document};
use super::auth::{Caller, StoreError};
use super::library::File;
use super::respond::{json_reply, platform_of, query, set_caching};
use super::{Problem, Reply, Request, Server, percent_decode};
use crate::bytes::{from_base64, from_hex};
use crate::digest::{digest_sha256, sha256_hex};
use crate::documents::SCHEMA;
use crate::generated::models::{Encryption, SAVE_KINDS, Save, Saves, Upload, UploadRequest};
use crate::limits::{NOTE, PROFILE, printable};
use crate::lineage::PARENTS_MAX;
use crate::profiles::title_id_ok;
use crate::transport::Headers;
use crate::vocabulary::{CORE_ID, SHA256_HEX, pattern};

/// The scheme of end-to-end encrypted backups (SPEC.md § 9.4).
pub const SAVE_SCHEME: &str = "lantern-save-e2e-1";
/// The first 8 bytes of an encrypted backup.
const SAVE_MAGIC: &[u8] = b"LTNE2E01";

static SLOT: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[A-Za-z0-9._-]{1,64}$"));
pub(super) static KEY_ID: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[0-9a-f]{16}$"));

/// The first 8 bytes of a sealed block (SPEC.md § 9.6).
const SEAL_MAGIC: &[u8] = b"LTNSEAL1";
/// A sealed block in Base64 at most, and decoded at least.
const SEALED_CHARS: usize = 1536;
const SEALED_LEAST: usize = 104;

/// The limits of save backups, announced in the handshake (SPEC.md § 4.2,
/// § 9): [`SaveLimits::default`] is 8 MiB, 1 GiB, 10, 1 MiB, 24 hours and
/// 2 GiB in all.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SaveLimits {
    /// The largest save sent in one request (`limits.save_body`).
    pub body: usize,
    /// The largest save at all (`limits.save_size`).
    pub size: u64,
    /// The backups kept per title, platform and account (`limits.saves_kept_per_title`).
    pub kept: usize,
    /// An upload's `chunk_size`.
    pub chunk: usize,
    /// How long an upload may take before it is gone.
    pub upload: Duration,
    /// The most bytes an account's backups take in all
    /// (`limits.saves_total_size`, SPEC.md § 9.6): 413 beyond, and nothing is
    /// dropped to make room. Never taken below [`size`](Self::size).
    pub total: u64,
}

/// The uploads an account may hold open at once.
pub(super) const UPLOADS_OPEN: usize = 16;

impl Default for SaveLimits {
    fn default() -> Self {
        Self {
            body: 8 << 20,
            size: 1 << 30,
            kept: 10,
            chunk: 1 << 20,
            upload: Duration::from_secs(24 * 3600),
            total: 2 << 30,
        }
    }
}

impl SaveLimits {
    /// The bound on an account's backups in all, as it holds.
    pub(super) fn all_saves(&self) -> u64 {
        self.total.max(self.size)
    }

    /// Whether the limits are what SPEC.md allows and this server can read.
    pub(super) fn valid(&self) -> Result<(), (&'static str, &'static str)> {
        if self.body < 1 || self.body as u64 > self.size {
            return Err((
                "saves.limits.body",
                "1 byte to the size of the largest save",
            ));
        }
        if self.kept < 1 {
            return Err(("saves.limits.kept", "1 or more"));
        }
        if self.chunk < 1 || self.chunk as u64 > self.size {
            return Err((
                "saves.limits.chunk",
                "1 byte to the size of the largest save",
            ));
        }
        if self.upload.is_zero() {
            return Err(("saves.limits.upload", "a lifetime above zero"));
        }
        Ok(())
    }
}

/// A resumable upload (SPEC.md § 9.3): the account that opened it, the backup
/// it makes (its platform, title and fields, with the `size` and `sha256`
/// announced; its `save_id` and `created` are given when it ends), when it is
/// gone, and how many bytes the store holds.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct UploadSession {
    /// Its id (`u_…`).
    pub id: String,
    /// The account.
    pub user: String,
    /// The backup it makes.
    pub save: Save,
    /// When it is gone, Unix seconds.
    pub expires: i64,
    /// How many bytes the store holds now.
    pub offset: u64,
    /// The paired device that opened it, never shown (SPEC.md § 9.6): a store
    /// that [keeps lineage](SaveStore::keeps_lineage) keeps it, and records it
    /// for the backup the upload makes.
    pub device_id: Option<String>,
}

impl UploadSession {
    /// An upload that holds no byte yet: for a [`SaveStore`] of the application's
    /// own to build again what it kept, its `offset` then set.
    #[must_use]
    pub fn new(id: &str, user: &str, save: Save, expires: i64) -> Self {
        Self {
            id: id.to_owned(),
            user: user.to_owned(),
            save,
            expires,
            offset: 0,
            device_id: None,
        }
    }
}

/// Where a server keeps save backups and the uploads under way. It keeps
/// bytes and documents: the server does the protocol's work (the fields, the
/// digests, the limits, the pruning beyond [`SaveLimits::kept`], the zip or
/// the encrypted header), under its own lock, so a store need not be safe
/// against itself. [`MemorySaves`] holds them in memory.
///
/// A store of the application's own need not keep what backups were made from
/// (SPEC.md § 9.6). One that does keeps each [`Save`] whole, its `parents` and
/// `sealed` with it, and the sending device (never part of the document), and
/// overrides [`keeps_lineage`](Self::keeps_lineage),
/// [`keep_from`](Self::keep_from) and [`senders`](Self::senders): only then
/// does the server announce `limits.save_lineage`.
pub trait SaveStore: Send + Sync {
    /// The account's backups, the oldest kept first.
    ///
    /// # Errors
    ///
    /// When the store fails: the server then answers 500.
    fn saves(&self, user: &str) -> Result<Vec<Save>, StoreError>;
    /// A backup's bytes, as kept; `None` when the account has none of that id.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn archive(&self, user: &str, save_id: &str) -> Result<Option<File>, StoreError>;
    /// Keeps a new backup sent in one request.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn keep(&self, user: &str, save: Save, data: Vec<u8>) -> Result<(), StoreError>;
    /// Whether it keeps a backup's `parents` and `sealed`, and the device that
    /// sent it. `false` unless overridden: the server then drops both.
    fn keeps_lineage(&self) -> bool {
        false
    }
    /// As [`keep`](Self::keep), with the paired device that sent the backup.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn keep_from(
        &self,
        user: &str,
        save: Save,
        data: Vec<u8>,
        device_id: Option<&str>,
    ) -> Result<(), StoreError> {
        let _ = device_id;
        self.keep(user, save, data)
    }
    /// The device that sent each of the account's backups, by `save_id`; one
    /// that no paired device sent is not in it.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn senders(&self, user: &str) -> Result<HashMap<String, String>, StoreError> {
        let _ = user;
        Ok(HashMap::new())
    }
    /// Removes a backup; false when the account has none of that id.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn drop_save(&self, user: &str, save_id: &str) -> Result<bool, StoreError>;
    /// Opens an upload.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn open_upload(&self, session: UploadSession) -> Result<(), StoreError>;
    /// An upload under way, with the bytes held now as its `offset`; `None` when unknown.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn upload(&self, id: &str) -> Result<Option<UploadSession>, StoreError>;
    /// Every upload under way.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn uploads(&self) -> Result<Vec<UploadSession>, StoreError>;
    /// Adds a chunk at the end of the upload and gives its new offset.
    ///
    /// # Errors
    ///
    /// When the store fails or the upload is unknown.
    fn append(&self, id: &str, data: &[u8]) -> Result<u64, StoreError>;
    /// The SHA-256 of the bytes received, in lower-case hex, and their first 16 bytes.
    ///
    /// # Errors
    ///
    /// When the store fails or the upload is unknown.
    fn upload_digest(&self, id: &str) -> Result<(String, Vec<u8>), StoreError>;
    /// Makes the upload's bytes the backup `save`; the upload is gone.
    ///
    /// # Errors
    ///
    /// When the store fails or the upload is unknown.
    fn keep_upload(&self, id: &str, save: Save) -> Result<(), StoreError>;
    /// Drops an upload and its bytes.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn abandon(&self, id: &str) -> Result<(), StoreError>;
    /// Erases an account's backups and uploads (SPEC.md § 5.7).
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn forget(&self, user: &str) -> Result<(), StoreError>;
}

/// Save backups served: where they are kept, the limits and whether encrypted
/// ones are taken. Give it to [`Options::saves`](super::Options::saves).
#[derive(Clone)]
#[non_exhaustive]
pub struct SaveOptions {
    /// Where the backups are kept.
    pub store: Arc<dyn SaveStore>,
    /// The limits.
    pub limits: SaveLimits,
    /// Whether the server keeps encrypted backups as they come (the family
    /// `encrypted_saves`, SPEC.md § 9.4); otherwise it answers 400 to one (L-9.4-5).
    pub encrypted: bool,
}

impl SaveOptions {
    /// Backups kept in `store`, with the default limits, encrypted ones taken.
    #[must_use]
    pub fn new(store: Arc<dyn SaveStore>) -> Self {
        Self {
            store,
            limits: SaveLimits::default(),
            encrypted: true,
        }
    }
}

impl std::fmt::Debug for SaveOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaveOptions")
            .field("limits", &self.limits)
            .field("encrypted", &self.encrypted)
            .finish_non_exhaustive()
    }
}

/// A [`SaveStore`] in memory, for tests, demos and small servers.
#[derive(Default)]
pub struct MemorySaves {
    state: Mutex<MemoryState>,
}

#[derive(Default)]
struct MemoryState {
    saves: HashMap<String, Vec<(Save, Vec<u8>)>>,
    /// The device that sent a backup, by account and `save_id`.
    senders: HashMap<String, HashMap<String, String>>,
    uploads: BTreeMap<String, (UploadSession, Vec<u8>)>,
}

impl MemorySaves {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(super) fn missing_upload() -> StoreError {
    "no such upload".into()
}

impl SaveStore for MemorySaves {
    fn saves(&self, user: &str) -> Result<Vec<Save>, StoreError> {
        Ok(self
            .lock()
            .saves
            .get(user)
            .map(|list| list.iter().map(|(save, _)| save.clone()).collect())
            .unwrap_or_default())
    }

    fn archive(&self, user: &str, save_id: &str) -> Result<Option<File>, StoreError> {
        let state = self.lock();
        Ok(state
            .saves
            .get(user)
            .and_then(|list| list.iter().find(|(save, _)| save.save_id == save_id))
            .map(|(save, data)| {
                let mut file = File::from_bytes(data.clone());
                file.content_type = if save.encryption.is_some() {
                    "application/octet-stream".to_owned()
                } else {
                    "application/zip".to_owned()
                };
                file
            }))
    }

    fn keeps_lineage(&self) -> bool {
        true
    }

    fn keep_from(
        &self,
        user: &str,
        save: Save,
        data: Vec<u8>,
        device_id: Option<&str>,
    ) -> Result<(), StoreError> {
        if let Some(device) = device_id {
            self.lock()
                .senders
                .entry(user.to_owned())
                .or_default()
                .insert(save.save_id.clone(), device.to_owned());
        }
        self.keep(user, save, data)
    }

    fn senders(&self, user: &str) -> Result<HashMap<String, String>, StoreError> {
        Ok(self.lock().senders.get(user).cloned().unwrap_or_default())
    }

    fn keep(&self, user: &str, mut save: Save, data: Vec<u8>) -> Result<(), StoreError> {
        save.schema = None;
        self.lock()
            .saves
            .entry(user.to_owned())
            .or_default()
            .push((save, data));
        Ok(())
    }

    fn drop_save(&self, user: &str, save_id: &str) -> Result<bool, StoreError> {
        let mut state = self.lock();
        let Some(list) = state.saves.get_mut(user) else {
            return Ok(false);
        };
        let before = list.len();
        list.retain(|(save, _)| save.save_id != save_id);
        let dropped = list.len() != before;
        if let Some(senders) = state.senders.get_mut(user) {
            senders.remove(save_id);
        }
        Ok(dropped)
    }

    fn open_upload(&self, mut session: UploadSession) -> Result<(), StoreError> {
        session.offset = 0;
        self.lock()
            .uploads
            .insert(session.id.clone(), (session, Vec::new()));
        Ok(())
    }

    fn upload(&self, id: &str) -> Result<Option<UploadSession>, StoreError> {
        Ok(self.lock().uploads.get(id).map(|(session, data)| {
            let mut session = session.clone();
            session.offset = data.len() as u64;
            session
        }))
    }

    fn uploads(&self) -> Result<Vec<UploadSession>, StoreError> {
        Ok(self
            .lock()
            .uploads
            .values()
            .map(|(session, data)| {
                let mut session = session.clone();
                session.offset = data.len() as u64;
                session
            })
            .collect())
    }

    fn append(&self, id: &str, data: &[u8]) -> Result<u64, StoreError> {
        let mut state = self.lock();
        let (_, held) = state.uploads.get_mut(id).ok_or_else(missing_upload)?;
        held.extend_from_slice(data);
        Ok(held.len() as u64)
    }

    fn upload_digest(&self, id: &str) -> Result<(String, Vec<u8>), StoreError> {
        let state = self.lock();
        let (_, held) = state.uploads.get(id).ok_or_else(missing_upload)?;
        Ok((
            sha256_hex(held),
            held.get(..16.min(held.len())).unwrap_or_default().to_vec(),
        ))
    }

    fn keep_upload(&self, id: &str, mut save: Save) -> Result<(), StoreError> {
        let mut state = self.lock();
        let (session, data) = state.uploads.remove(id).ok_or_else(missing_upload)?;
        save.schema = None;
        if let Some(device) = session.device_id {
            state
                .senders
                .entry(session.user.clone())
                .or_default()
                .insert(save.save_id.clone(), device);
        }
        state
            .saves
            .entry(session.user)
            .or_default()
            .push((save, data));
        Ok(())
    }

    fn abandon(&self, id: &str) -> Result<(), StoreError> {
        self.lock().uploads.remove(id);
        Ok(())
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        let mut state = self.lock();
        state.saves.remove(user);
        state.senders.remove(user);
        state.uploads.retain(|_, (session, _)| session.user != user);
        Ok(())
    }
}

/// A header of UTF-8 text, percent-encoded (SPEC.md § 9.2): `None` when absent or empty.
fn text_header(request: &Request, name: &str, limit: usize) -> Result<Option<String>, Problem> {
    let Some(raw) = request.headers.get(name) else {
        return Ok(None);
    };
    let value = percent_decode(raw)
        .ok_or_else(|| Problem::bad_request(&format!("{name} is UTF-8, percent-encoded.")))?;
    if printable(&value, limit) != value || value.contains('\n') {
        return Err(Problem::bad_request(&format!(
            "{name}: {limit} bytes at most, without control characters."
        )));
    }
    Ok((!value.is_empty()).then_some(value))
}

/// A backup's first bytes (SPEC.md § 9.1, § 9.4): a zip in clear; encrypted,
/// the header of `lantern-save-e2e-1` with its key id, nothing more being read of it.
fn check_archive(head: &[u8], encryption: Option<&Encryption>) -> Result<(), Problem> {
    if let Some(encryption) = encryption {
        let id: Vec<u8> = (0..encryption.key_id.len() / 2)
            .filter_map(|i| {
                encryption
                    .key_id
                    .get(2 * i..2 * i + 2)
                    .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            })
            .collect();
        if head.get(..8) != Some(SAVE_MAGIC) || head.get(8..16) != Some(id.as_slice()) {
            return Err(Problem::bad_request(
                "An encrypted backup begins with LTNE2E01 and its key id (SPEC.md § 9.4).",
            ));
        }
        return Ok(());
    }
    // A file's record, or the end of an empty archive (Annex A).
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        Ok(())
    } else {
        Err(Problem::bad_request(
            "A save is a zip archive (SPEC.md § 9.1).",
        ))
    }
}

/// The SHA-256 a backup's `Content-Digest` announces, 400 without one (SPEC.md § 9.2, § 9.5).
pub(super) fn announced_digest(request: &Request) -> Result<String, Problem> {
    let header = request.headers.get("Content-Digest").ok_or_else(|| {
        Problem::bad_request("Content-Digest: sha-256=:<base64>: is required (SPEC.md § 9.2).")
    })?;
    digest_sha256(Some(header))
        .ok_or_else(|| Problem::bad_request("Content-Digest gives no sha-256 this server reads."))
}

/// The scheme and the key id `Lantern-Save-Encryption` names, as they come.
pub(super) fn named_encryption(request: &Request) -> Option<(&str, &str)> {
    let text = request.headers.get("Lantern-Save-Encryption")?;
    let (scheme, params) = text.split_once(';').unwrap_or((text, ""));
    let key_id = params
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(key, _)| key.trim() == "key_id")
        .map_or("", |(_, value)| value.trim());
    Some((scheme.trim(), key_id))
}

pub(super) fn digest_mismatch(detail: &str) -> Problem {
    let mut problem = Problem::new(422, "digest_mismatch", detail);
    problem.title = Some("Digest mismatch".into());
    problem
}

/// Checks a backup's `parents` and `sealed` (SPEC.md § 9.6, L-9.6-2).
fn check_lineage(
    parents: Option<&[String]>,
    sealed: Option<&str>,
    encryption: Option<&Encryption>,
) -> Result<(), Problem> {
    if let Some(parents) = parents {
        let once: HashSet<&String> = parents.iter().collect();
        if parents.len() > PARENTS_MAX
            || once.len() != parents.len()
            || !parents.iter().all(|p| CORE_ID.is_match(p))
        {
            return Err(Problem::bad_request(
                "parents is 8 save_ids at most, each once (SPEC.md § 9.6).",
            ));
        }
    }
    if let Some(sealed) = sealed {
        let begins = encryption.is_some_and(|encryption| {
            sealed.len() <= SEALED_CHARS
                && from_base64(sealed).is_some_and(|raw| {
                    raw.len() >= SEALED_LEAST
                        && raw.get(..8) == Some(SEAL_MAGIC)
                        && raw.get(8..16) == from_hex(&encryption.key_id).as_deref()
                })
        });
        if !begins {
            return Err(Problem::bad_request(
                "sealed goes with an encrypted backup, and begins with LTNSEAL1 and its key id (SPEC.md § 9.6).",
            ));
        }
    }
    Ok(())
}

/// The backups of `entry`'s title that keeping it drops (SPEC.md § 9.1, § 9.6):
/// the oldest beyond `kept`, but never a head (one with `parents` that no other
/// names) nor the newest each device sent. `all` is the account's, the oldest
/// kept first, without `entry`.
fn beyond<'a>(
    all: &'a [Save],
    senders: &HashMap<String, String>,
    entry: &Save,
    device_id: Option<&str>,
    kept: usize,
) -> Vec<&'a Save> {
    let same: Vec<&Save> = all
        .iter()
        .filter(|o| o.platform == entry.platform && o.title_id == entry.title_id)
        .collect();
    let named: HashSet<&String> = same
        .iter()
        .copied()
        .chain([entry])
        .flat_map(|e| e.parents.iter().flatten())
        .collect();
    let mut newest: HashMap<&str, &str> = HashMap::new();
    for save in &same {
        if let Some(device) = senders.get(&save.save_id) {
            newest.insert(device, &save.save_id);
        }
    }
    // The one being kept is its device's newest.
    if let Some(device) = device_id {
        newest.remove(device);
    }
    let newest: HashSet<&str> = newest.into_values().collect();
    let over = (same.len() + 1).saturating_sub(kept);
    same.into_iter()
        .filter(|e| e.parents.is_none() || named.contains(&e.save_id))
        .filter(|e| !newest.contains(e.save_id.as_str()))
        .take(over)
        .collect()
}

/// A backup's fields, as they come, to check and complete.
struct Fields {
    kind: Option<String>,
    slot: Option<String>,
    version: Option<i64>,
    profile: Option<String>,
    note: Option<String>,
    encryption: Option<Encryption>,
    parents: Option<Vec<String>>,
    sealed: Option<String>,
}

impl Server {
    fn saves_of(&self) -> Result<&super::SaveOptions, Problem> {
        self.saves
            .as_ref()
            .ok_or_else(|| Problem::not_found("This server does not offer it."))
    }

    fn lock_saves(&self) -> std::sync::MutexGuard<'_, ()> {
        self.saves_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn saves_failed(&self, request: &Request, error: &StoreError) -> Problem {
        self.store_error(request, error)
    }

    /// Erases an account's backups and uploads (SPEC.md § 5.7, L-5.7-7).
    pub(super) fn forget_saves(&self, request: &Request, name: &str) -> Result<(), Problem> {
        let Some(saves) = &self.saves else {
            return Ok(());
        };
        let _only_one = self.lock_saves();
        saves
            .store
            .forget(name)
            .map_err(|e| self.saves_failed(request, &e))
    }

    /// The platform a save is written for, 400 without one (L-4.3-4), and the title id in its form.
    fn save_target(
        request: &Request,
        q: &HashMap<String, String>,
        title_id: &str,
    ) -> Result<String, Problem> {
        let platform = platform_of(request, q, true)?.unwrap_or_default();
        if platform == "web" || !title_id_ok(&platform, title_id) {
            return Err(Problem::bad_request(&format!(
                "Not a title id of {platform}."
            )));
        }
        Ok(platform)
    }

    /// Refuses a new save where the server takes none: those kept are still
    /// listed, given and erased (L-9.1-4).
    fn open_to_new_saves(&self) -> Result<(), Problem> {
        if self.saves_new() {
            return Ok(());
        }
        Err(Problem::new(
            403,
            "forbidden",
            "This server takes no new save.",
        ))
    }

    /// A backup's encryption (SPEC.md § 9.4): `lantern-save-e2e-1` with a key
    /// id; 400 for another, and for any when the server keeps no encrypted
    /// backup (L-9.4-5).
    fn encryption_of(
        &self,
        encryption: Option<&Encryption>,
    ) -> Result<Option<Encryption>, Problem> {
        let Some(encryption) = encryption else {
            return Ok(None);
        };
        if !self.saves_of()?.encrypted {
            return Err(Problem::bad_request(
                "This server keeps no encrypted backup (SPEC.md § 9.4).",
            ));
        }
        if encryption.scheme != SAVE_SCHEME || !KEY_ID.is_match(&encryption.key_id) {
            return Err(Problem::bad_request(&format!(
                "encryption is {{scheme: {SAVE_SCHEME}, key_id: 16 hex digits}} (SPEC.md § 9.4)."
            )));
        }
        Ok(Some(Encryption {
            scheme: encryption.scheme.clone(),
            key_id: encryption.key_id.clone(),
            extra: Map::new(),
        }))
    }

    /// A backup's document, its fields checked (SPEC.md § 9.1, § 13); its
    /// `save_id` and `created` are given now.
    fn backup(
        &self,
        caller: &Caller,
        platform: &str,
        title_id: &str,
        size: u64,
        sha256: &str,
        fields: Fields,
    ) -> Result<Save, Problem> {
        if fields
            .kind
            .as_deref()
            .is_some_and(|k| !SAVE_KINDS.contains(&k))
        {
            return Err(Problem::bad_request(&format!(
                "kind is {}.",
                SAVE_KINDS.join(", ")
            )));
        }
        if fields.slot.as_deref().is_some_and(|s| !SLOT.is_match(s)) {
            return Err(Problem::bad_request(
                "slot is 1 to 64 letters, digits, '.', '_' and '-'.",
            ));
        }
        if fields.version.is_some_and(|v| v < 0) {
            return Err(Problem::bad_request(
                "game_version_code is an integer, 0 or more.",
            ));
        }
        for (value, limit, what) in [
            (&fields.profile, PROFILE, "profile"),
            (&fields.note, NOTE, "note"),
        ] {
            if value.as_deref().is_some_and(|v| printable(v, limit) != v) {
                return Err(Problem::bad_request(&format!(
                    "{what}: {limit} bytes at most, without control characters."
                )));
            }
        }
        // A store that cannot keep what a backup was made from ignores both, as
        // a server that does not offer it (SPEC.md § 9.6).
        let (parents, sealed) = if self.saves_of()?.store.keeps_lineage() {
            check_lineage(
                fields.parents.as_deref(),
                fields.sealed.as_deref(),
                fields.encryption.as_ref(),
            )?;
            (fields.parents, fields.sealed)
        } else {
            (None, None)
        };
        let mut entropy = [0u8; 9];
        let gate = self.pairing_gate()?;
        gate.auth.entropy.fill(&mut entropy);
        Ok(Save {
            schema: None,
            platform: platform.to_owned(),
            title_id: title_id.to_owned(),
            save_id: format!("s_{}", crate::signatures::to_base64url(&entropy)),
            created: super::time::format_rfc3339(self.now()),
            size: i64::try_from(size).unwrap_or(i64::MAX),
            sha256: sha256.to_owned(),
            slot: fields.slot,
            kind: fields.kind,
            game_version_code: fields.version,
            profile: fields.profile.filter(|p| !p.is_empty()),
            note: fields.note.filter(|n| !n.is_empty()),
            device: caller.device.clone(),
            encryption: fields.encryption,
            parents,
            sealed,
            extra: Map::new(),
        })
    }

    /// What keeping `save` drops beyond the limit per title, and 413 when the
    /// account would then hold more than `limits.saves_total_size` (L-9.6-5):
    /// nothing is dropped to make that room. Called under the saves' lock,
    /// before the backup is kept.
    fn room_for(
        &self,
        request: &Request,
        owner: &str,
        save: &Save,
        device_id: Option<&str>,
    ) -> Result<Vec<String>, Problem> {
        let saves = self.saves_of()?;
        let fail = |e: StoreError| self.saves_failed(request, &e);
        let all = saves.store.saves(owner).map_err(fail)?;
        let senders = saves.store.senders(owner).map_err(fail)?;
        let going: Vec<String> = beyond(&all, &senders, save, device_id, saves.limits.kept)
            .into_iter()
            .map(|old| old.save_id.clone())
            .collect();
        let held: u64 = all
            .iter()
            .filter(|o| !going.contains(&o.save_id))
            .map(|o| u64::try_from(o.size).unwrap_or(0))
            .sum();
        let total = saves.limits.all_saves();
        if held.saturating_add(u64::try_from(save.size).unwrap_or(0)) > total {
            return Err(Problem::new(
                413,
                "too_large",
                &format!(
                    "This account keeps {total} bytes of save backups at most here: erase some."
                ),
            ));
        }
        Ok(going)
    }

    /// Drops what [`room_for`](Self::room_for) said, once the backup is kept.
    fn prune(&self, owner: &str, going: &[String]) -> Result<(), StoreError> {
        let saves = self.saves.as_ref().ok_or("no saves")?;
        for save_id in going {
            saves.store.drop_save(owner, save_id)?;
        }
        Ok(())
    }

    /// Tells the account's streams that a backup was kept (SPEC.md § 18.2): the device it
    /// names, else the paired device that sent it.
    fn save_event(&self, owner: &str, save: &Save, caller: &Caller) {
        self.emit(
            super::events::save_data(save, caller.device.as_deref()).about(
                Some(owner),
                Some(&save.platform),
                Some(&save.title_id),
            ),
        );
        self.note_title(caller, "save", &save.platform, &save.title_id);
    }

    /// How many backups an account has.
    pub(super) fn count_saves(&self, request: &Request, owner: &str) -> Result<usize, Problem> {
        let _only_one = self.lock_saves();
        self.saves_of()?
            .store
            .saves(owner)
            .map(|found| found.len())
            .map_err(|e| self.saves_failed(request, &e))
    }

    pub(super) fn owner(caller: &Caller) -> Result<&str, Problem> {
        caller
            .name
            .as_deref()
            .ok_or_else(|| Problem::unauthorized("Pair this device first.", false))
    }

    /// `GET <base>/v1/saves?platform=&title_id=` (SPEC.md § 9.1): the
    /// account's backups, newest first per title (L-9.1-1).
    pub(super) fn handle_saves(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let title_id = q.get("title_id").map(String::as_str);
        if title_id.is_some_and(|t| !CORE_ID.is_match(t)) {
            return Err(Problem::bad_request(
                "title_id is 1 to 128 letters, digits, '.', '_' and '-'.",
            ));
        }
        let owner = Self::owner(caller)?;
        let saves = self.saves_of()?;
        let mut found: Vec<Save> = {
            let _only_one = self.lock_saves();
            saves
                .store
                .saves(owner)
                .map_err(|e| self.saves_failed(request, &e))?
        };
        found.retain(|s| {
            platform.as_deref().is_none_or(|p| s.platform == p)
                && title_id.is_none_or(|t| s.title_id == t)
        });
        found.reverse(); // the later kept first among those of one second
        found.sort_by(|a, b| b.created.cmp(&a.created));
        found.sort_by(|a, b| (&a.platform, &a.title_id).cmp(&(&b.platform, &b.title_id)));
        json_reply(
            request,
            200,
            &Saves {
                schema: SCHEMA,
                saves: found,
                extra: Map::new(),
            },
        )
    }

    /// `POST <base>/v1/saves/{title_id}`: a save in one request (SPEC.md § 9.2).
    pub(super) fn handle_save_post(
        &self,
        request: &Request,
        caller: &Caller,
        title_id: &str,
    ) -> Result<Reply, Problem> {
        let q = query(request)?;
        let saves = self.saves_of()?;
        let platform = Self::save_target(request, &q, title_id)?;
        self.open_to_new_saves()?;
        let announced = announced_digest(request)?;
        let version = match request.headers.get("Lantern-Game-Version").map(str::trim) {
            None => None,
            Some(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => Some(
                v.parse::<i64>()
                    .map_err(|_| Problem::bad_request("Lantern-Game-Version is an integer."))?,
            ),
            Some(_) => {
                return Err(Problem::bad_request("Lantern-Game-Version is an integer."));
            }
        };
        let encryption = match named_encryption(request) {
            None => None,
            Some((scheme, key_id)) => self.encryption_of(Some(&Encryption {
                scheme: scheme.to_owned(),
                key_id: key_id.to_owned(),
                extra: Map::new(),
            }))?,
        };
        let fields = Fields {
            kind: request
                .headers
                .get("Lantern-Save-Kind")
                .filter(|v| !v.is_empty())
                .map(str::to_owned),
            slot: request
                .headers
                .get("Lantern-Save-Slot")
                .filter(|v| !v.is_empty())
                .map(str::to_owned),
            version,
            profile: text_header(request, "Lantern-Profile", PROFILE)?,
            note: text_header(request, "Lantern-Note", NOTE)?,
            encryption,
            parents: request.headers.get("Lantern-Save-Parents").map(|list| {
                if list.trim() == "none" {
                    Vec::new()
                } else {
                    list.split(',')
                        .map(|id| id.trim_matches([' ', '\t']).to_owned())
                        .collect()
                }
            }),
            sealed: request
                .headers
                .get("Lantern-Save-Sealed")
                .map(str::to_owned),
        };
        if request.body.len() > saves.limits.body {
            return Err(Problem::new(
                413,
                "too_large",
                &format!(
                    "At most {} bytes in one request: upload it (SPEC.md § 9.3).",
                    saves.limits.body
                ),
            ));
        }
        let save = self.backup(
            caller,
            &platform,
            title_id,
            request.body.len() as u64,
            &announced,
            fields,
        )?;
        if sha256_hex(&request.body) != announced {
            return Err(digest_mismatch(
                "The body does not match its Content-Digest.",
            ));
        }
        check_archive(
            request
                .body
                .get(..16.min(request.body.len()))
                .unwrap_or_default(),
            save.encryption.as_ref(),
        )?;
        let owner = Self::owner(caller)?;
        {
            let _only_one = self.lock_saves();
            let device = caller.device_id.as_deref();
            let going = self.room_for(request, owner, &save, device)?;
            saves
                .store
                .keep_from(owner, save.clone(), request.body.clone(), device)
                .map_err(|e| self.saves_failed(request, &e))?;
            self.prune(owner, &going)
                .map_err(|e| self.saves_failed(request, &e))?;
        }
        self.save_event(owner, &save, caller);
        let mut save = save;
        save.schema = Some(SCHEMA);
        json_reply(request, 201, &save)
    }

    /// Drops the uploads not finished in time (SPEC.md § 9.3). Called under the saves' lock.
    fn purge_uploads(&self) -> Result<(), StoreError> {
        let saves = self.saves.as_ref().ok_or("no saves")?;
        for upload in saves.store.uploads()? {
            if upload.expires <= self.now() {
                saves.store.abandon(&upload.id)?;
            }
        }
        Ok(())
    }

    /// `POST <base>/v1/saves/{title_id}/uploads` (SPEC.md § 9.3).
    pub(super) fn handle_upload_open(
        &self,
        request: &Request,
        caller: &Caller,
        title_id: &str,
    ) -> Result<Reply, Problem> {
        let q = query(request)?;
        let saves = self.saves_of()?;
        let body: UploadRequest = typed_document(
            request,
            "An upload is {schema, size, sha256, kind?, slot?, …}.",
        )?;
        let platform = Self::save_target(request, &q, title_id)?;
        self.open_to_new_saves()?;
        let size = u64::try_from(body.size)
            .ok()
            .filter(|_| SHA256_HEX.is_match(&body.sha256))
            .ok_or_else(|| {
                Problem::bad_request(
                    "size is an integer, 0 or more, and sha256 a lower-case hex SHA-256.",
                )
            })?;
        if size > saves.limits.size {
            return Err(Problem::new(
                413,
                "too_large",
                &format!("A save is {} bytes at most here.", saves.limits.size),
            ));
        }
        let encryption = self.encryption_of(body.encryption.as_ref())?;
        let save = self.backup(
            caller,
            &platform,
            title_id,
            size,
            &body.sha256,
            Fields {
                kind: body.kind,
                slot: body.slot,
                version: body.game_version_code,
                profile: body.profile,
                note: body.note,
                encryption,
                parents: body.parents,
                sealed: body.sealed,
            },
        )?;
        let expires = self
            .now()
            .saturating_add(i64::try_from(saves.limits.upload.as_secs()).unwrap_or(i64::MAX));
        let mut entropy = [0u8; 18];
        self.pairing_gate()?.auth.entropy.fill(&mut entropy);
        let id = format!("u_{}", crate::signatures::to_base64url(&entropy));
        let session = UploadSession {
            id: id.clone(),
            user: Self::owner(caller)?.to_owned(),
            save,
            expires,
            offset: 0,
            device_id: caller.device_id.clone(),
        };
        {
            let _only_one = self.lock_saves();
            self.purge_uploads()
                .map_err(|e| self.saves_failed(request, &e))?;
            let open = saves
                .store
                .uploads()
                .map_err(|e| self.saves_failed(request, &e))?
                .iter()
                .filter(|u| u.user == session.user)
                .count();
            if open >= UPLOADS_OPEN {
                return Err(super::pairing::slow_down(
                    3600,
                    &format!("At most {UPLOADS_OPEN} uploads open at once: finish or abandon one."),
                ));
            }
            self.room_for(
                request,
                &session.user,
                &session.save,
                session.device_id.as_deref(),
            )?;
            saves
                .store
                .open_upload(session)
                .map_err(|e| self.saves_failed(request, &e))?;
        }
        let address = format!("{}/v1/uploads/{id}", self.base);
        let mut reply = json_reply(
            request,
            201,
            &Upload {
                schema: SCHEMA,
                upload: address.clone(),
                chunk_size: i64::try_from(saves.limits.chunk).unwrap_or(i64::MAX),
                offset: 0,
                expires: super::time::format_rfc3339(expires),
                extra: Map::new(),
            },
        )?;
        reply.headers.set("Location", address);
        reply.headers.set("Cache-Control", "no-store");
        Ok(reply)
    }

    /// `HEAD`, `PATCH` and `DELETE <base>/v1/uploads/{id}`: where an upload
    /// stands, a chunk of it, its abandonment (SPEC.md § 9.3). Only the
    /// account that opened it sees it.
    pub(super) fn handle_upload(
        &self,
        request: &Request,
        caller: &Caller,
        id: &str,
    ) -> Result<Reply, Problem> {
        let saves = self.saves_of()?;
        let owner = Self::owner(caller)?;
        let _only_one = self.lock_saves();
        let fail = |e: StoreError| self.saves_failed(request, &e);
        let mut session = saves.store.upload(id).map_err(fail)?;
        if session.as_ref().is_some_and(|s| s.expires <= self.now()) {
            saves.store.abandon(id).map_err(fail)?;
            session = None;
        }
        let session = session.filter(|s| s.user == owner).ok_or_else(|| {
            Problem::not_found("No such upload: it finished, expired or was abandoned.")
        })?;
        match request.method.as_str() {
            "DELETE" => {
                query(request)?;
                saves.store.abandon(id).map_err(fail)?;
                Ok(no_content(request))
            }
            "HEAD" => {
                query(request)?;
                let mut reply = no_content(request);
                reply
                    .headers
                    .set("Upload-Offset", session.offset.to_string());
                reply
                    .headers
                    .set("Upload-Length", session.save.size.to_string());
                reply
                    .headers
                    .set("Lantern-Chunk-Size", saves.limits.chunk.to_string()); // SPEC.md § 9.3
                Ok(reply)
            }
            _ => self.upload_chunk(request, saves, &session, caller),
        }
    }

    fn upload_chunk(
        &self,
        request: &Request,
        saves: &super::SaveOptions,
        session: &UploadSession,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        query(request)?;
        let content_type = request
            .headers
            .get("Content-Type")
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if content_type != "application/offset+octet-stream" {
            return Err(Problem::bad_request(
                "A chunk is application/offset+octet-stream (SPEC.md § 9.3).",
            ));
        }
        let offset = request
            .headers
            .get("Upload-Offset")
            .map(str::trim)
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| {
                Problem::bad_request("Upload-Offset is the chunk's offset, an integer.")
            })?;
        if request.body.len() > saves.limits.chunk {
            return Err(Problem::new(
                413,
                "too_large",
                &format!("A chunk is {} bytes at most here.", saves.limits.chunk),
            ));
        }
        // A chunk's own Content-Digest was checked with the request (422 `digest_mismatch`).
        if offset != session.offset {
            let mut problem = Problem::new(
                409,
                "conflict",
                &format!("This upload is at {}: resume from there.", session.offset),
            );
            problem
                .headers
                .push(("Upload-Offset".to_owned(), session.offset.to_string()));
            return Err(problem);
        }
        let size = u64::try_from(session.save.size).unwrap_or(0);
        if session.offset + request.body.len() as u64 > size {
            return Err(Problem::bad_request(&format!(
                "This chunk goes past the upload's size, {size} bytes."
            )));
        }
        let fail = |e: StoreError| self.saves_failed(request, &e);
        let received = saves
            .store
            .append(&session.id, &request.body)
            .map_err(fail)?;
        let mut headers = Headers::new();
        headers.set("Upload-Offset", received.to_string());
        set_caching(&mut headers, request);
        if received < size {
            return Ok(Reply {
                status: 204,
                headers,
                body: super::Body::Empty,
            });
        }
        let (digest, head) = saves.store.upload_digest(&session.id).map_err(fail)?;
        let refused = if digest == session.save.sha256 {
            check_archive(&head, session.save.encryption.as_ref()).err()
        } else {
            Some(digest_mismatch(
                "The archive's SHA-256 is not the one announced; the upload was discarded.",
            ))
        };
        if let Some(refused) = refused {
            saves.store.abandon(&session.id).map_err(fail)?;
            return Err(refused);
        }
        let mut save = session.save.clone();
        let mut entropy = [0u8; 9];
        self.pairing_gate()?.auth.entropy.fill(&mut entropy);
        save.save_id = format!("s_{}", crate::signatures::to_base64url(&entropy));
        save.created = super::time::format_rfc3339(self.now());
        let device = session.device_id.as_deref();
        let going = match self.room_for(request, &session.user, &save, device) {
            Ok(going) => going,
            Err(full) => {
                if full.status == 413 {
                    saves.store.abandon(&session.id).map_err(fail)?;
                }
                return Err(full);
            }
        };
        saves
            .store
            .keep_upload(&session.id, save.clone())
            .map_err(fail)?;
        self.prune(&session.user, &going).map_err(fail)?;
        self.save_event(&session.user, &save, caller);
        save.schema = Some(SCHEMA);
        let mut reply = json_reply(request, 201, &save)?;
        reply.headers.set("Upload-Offset", received.to_string());
        Ok(reply)
    }

    /// `GET`, `HEAD` and `DELETE <base>/v1/saves/{title_id}/{save_id}` (SPEC.md § 9.1, L-9.1-3).
    pub(super) fn handle_save_one(
        &self,
        request: &Request,
        caller: &Caller,
        title_id: &str,
        save_id: &str,
    ) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let saves = self.saves_of()?;
        let owner = Self::owner(caller)?;
        let _only_one = self.lock_saves();
        let fail = |e: StoreError| self.saves_failed(request, &e);
        let found = saves.store.saves(owner).map_err(fail)?.iter().any(|o| {
            o.save_id == save_id
                && o.title_id == title_id
                && platform.as_deref().is_none_or(|p| o.platform == p)
        });
        let gone = || Problem::not_found("No such save backup.");
        if !found {
            return Err(gone());
        }
        if request.method == "DELETE" {
            saves.store.drop_save(owner, save_id).map_err(fail)?;
            return Ok(no_content(request));
        }
        let file = saves
            .store
            .archive(owner, save_id)
            .map_err(fail)?
            .ok_or_else(gone)?;
        self.serve_file(request, &file)
    }
}
