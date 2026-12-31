//! The apps' own backups (SPEC.md § 9.5): what a homebrew keeps of its user,
//! encrypted on the device under a key this server never has. The server keeps
//! the bytes as they come, once they say that they are encrypted and begin so.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{Map, json};

use super::admin::no_content;
use super::auth::{Caller, StoreError};
use super::library::File;
use super::paging::{Key, scope};
use super::respond::{json_reply, platform_of, query};
use super::saves::{KEY_ID, announced_digest, digest_mismatch, named_encryption};
use super::{Problem, Reply, Request, Server};
use crate::digest::sha256_hex;
use crate::documents::{APP_BACKUP_LEAST, APP_BACKUP_MOST, APP_E2E_SCHEME, APP_MAGIC, SCHEMA};
use crate::error::Error;
use crate::generated::models::{AppBackup, AppBackups, AppEncryption};
use crate::vocabulary::{AppBackupPartsAsk, are_app_backup_parts, is_homebrew_id};

/// What a server's owner says of the apps' own backups (SPEC.md § 9.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppBackupsMode {
    /// At 0: the routes answer 404, and what was kept is neither given nor erased.
    #[default]
    Off,
    /// Offered.
    Open,
    /// No new one is taken; those kept are still listed, given and erased (L-9.5-22).
    Closed,
}

/// The limits of the apps' own backups: [`AppBackupLimits::default`] is 8 MiB,
/// 10 and 256 MiB.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AppBackupLimits {
    /// The largest one, 1 to 64 MiB (`limits.app_backup_size`).
    pub size: usize,
    /// How many are kept per homebrew, platform and device (`limits.app_backups_kept`).
    pub kept: usize,
    /// The bytes one account keeps in all: 413 beyond, and nothing is dropped to make room.
    pub total: u64,
}

impl Default for AppBackupLimits {
    fn default() -> Self {
        Self {
            size: 8 << 20,
            kept: 10,
            total: 256 << 20,
        }
    }
}

impl AppBackupLimits {
    fn valid(&self) -> Result<(), (&'static str, &'static str)> {
        let size = self.size as u64;
        if !(1 << 20..=APP_BACKUP_MOST).contains(&size) {
            return Err(("app_backup_limits.size", "1 to 64 MiB (SPEC.md § 9.5)"));
        }
        if self.kept < 1 {
            return Err(("app_backup_limits.kept", "1 or more"));
        }
        if self.total < size {
            return Err(("app_backup_limits.total", "the size of one backup or more"));
        }
        Ok(())
    }
}

/// A backup as kept: its document, and its order, which the store gives and
/// never gives again.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct StoredAppBackup {
    /// Its order among those of the store.
    pub seq: i64,
    /// Its document.
    pub entry: AppBackup,
}

impl StoredAppBackup {
    /// A backup as an [`AppBackupStore`] of the application's own reads it back.
    #[must_use]
    pub fn new(seq: i64, entry: AppBackup) -> Self {
        Self { seq, entry }
    }
}

/// Where a server keeps the apps' own backups. It keeps bytes and documents,
/// and has nothing to open them with: the server does the protocol's work (what
/// a backup begins with, the digests, the limits, the same bytes sent again, the
/// oldest dropped), under its own lock, so a store need not be safe against
/// itself. [`MemoryAppBackups`] holds them in memory.
pub trait AppBackupStore: Send + Sync {
    /// The account's, of every homebrew, the oldest kept first.
    ///
    /// # Errors
    ///
    /// When the store fails: the server then answers 500.
    fn backups(&self, user: &str) -> Result<Vec<StoredAppBackup>, StoreError>;
    /// A backup's bytes, as sent; `None` when the account has none of that id.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn archive(&self, user: &str, backup_id: &str) -> Result<Option<File>, StoreError>;
    /// Keeps a new backup.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn keep(&self, user: &str, entry: AppBackup, data: Vec<u8>) -> Result<(), StoreError>;
    /// Erases backups of the account, their bytes with them; an id it has not is nothing.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn drop_backups(&self, user: &str, backup_ids: &[String]) -> Result<(), StoreError>;
    /// Erases every backup of an account (SPEC.md § 5.7).
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn forget(&self, user: &str) -> Result<(), StoreError>;
    /// Erases the parts and versions kept of every backup, of every account;
    /// the backups stay (SPEC.md § 9.5, L-9.5-36).
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn forget_parts(&self) -> Result<(), StoreError>;
}

/// An [`AppBackupStore`] in memory, for tests, demos and small servers.
#[derive(Default)]
pub struct MemoryAppBackups {
    state: Mutex<MemoryState>,
}

#[derive(Default)]
struct MemoryState {
    seq: i64,
    kept: HashMap<String, Vec<(StoredAppBackup, Vec<u8>)>>,
}

impl MemoryAppBackups {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, MemoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl AppBackupStore for MemoryAppBackups {
    fn backups(&self, user: &str) -> Result<Vec<StoredAppBackup>, StoreError> {
        Ok(self
            .lock()
            .kept
            .get(user)
            .map(|list| list.iter().map(|(stored, _)| stored.clone()).collect())
            .unwrap_or_default())
    }

    fn archive(&self, user: &str, backup_id: &str) -> Result<Option<File>, StoreError> {
        Ok(self
            .lock()
            .kept
            .get(user)
            .and_then(|list| list.iter().find(|(b, _)| b.entry.backup_id == backup_id))
            .map(|(_, data)| File::from_bytes(data.clone())))
    }

    fn keep(&self, user: &str, mut entry: AppBackup, data: Vec<u8>) -> Result<(), StoreError> {
        entry.schema = None;
        let mut state = self.lock();
        state.seq += 1;
        let stored = StoredAppBackup::new(state.seq, entry);
        state
            .kept
            .entry(user.to_owned())
            .or_default()
            .push((stored, data));
        Ok(())
    }

    fn drop_backups(&self, user: &str, backup_ids: &[String]) -> Result<(), StoreError> {
        if let Some(list) = self.lock().kept.get_mut(user) {
            list.retain(|(b, _)| !backup_ids.contains(&b.entry.backup_id));
        }
        Ok(())
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.lock().kept.remove(user);
        Ok(())
    }

    fn forget_parts(&self) -> Result<(), StoreError> {
        for (backup, _) in self.lock().kept.values_mut().flatten() {
            backup.entry.parts = None;
            backup.entry.app_version = None;
        }
        Ok(())
    }
}

/// The family as a server has it: the store, the limits and what its owner says now.
pub(super) struct Kept {
    store: Arc<dyn AppBackupStore>,
    pub(super) limits: AppBackupLimits,
    mode: Mutex<AppBackupsMode>,
    parts: Mutex<Option<AppBackupPartsAsk>>,
    /// Serializes what the store keeps.
    lock: Mutex<()>,
}

impl Kept {
    /// Reads the options: `None` without a store.
    pub(super) fn new(
        store: Option<Arc<dyn AppBackupStore>>,
        mode: AppBackupsMode,
        parts: Option<AppBackupPartsAsk>,
        limits: AppBackupLimits,
    ) -> Result<Option<Self>, (&'static str, &'static str)> {
        limits.valid()?;
        let Some(store) = store else {
            if parts.is_some() {
                return Err(("app_backup_parts", "it needs app_backups, a store"));
            }
            return if mode == AppBackupsMode::Off {
                Ok(None)
            } else {
                Err(("app_backups_mode", "it needs app_backups, a store"))
            };
        };
        Ok(Some(Self {
            store,
            limits,
            mode: Mutex::new(mode),
            parts: Mutex::new(parts),
            lock: Mutex::new(()),
        }))
    }

    pub(super) fn mode(&self) -> AppBackupsMode {
        *self.mode.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn parts(&self) -> Option<AppBackupPartsAsk> {
        *self.parts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes what the server asks now: one that asks nothing erases what was
    /// kept of it (L-9.5-36).
    pub(super) fn ask_parts(&self, asked: Option<AppBackupPartsAsk>) -> Result<(), StoreError> {
        let _only_one = self.only_one();
        *self.parts.lock().unwrap_or_else(PoisonError::into_inner) = asked;
        if asked.is_none() {
            self.store.forget_parts()?;
        }
        Ok(())
    }

    fn only_one(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The account's, the oldest first, of a homebrew and a platform or of
    /// every one. Called under the lock.
    fn of(
        &self,
        user: &str,
        homebrew: Option<&str>,
        platform: Option<&str>,
    ) -> Result<Vec<StoredAppBackup>, StoreError> {
        let mut found = self.store.backups(user)?;
        found.retain(|b| {
            homebrew.is_none_or(|h| b.entry.homebrew == h)
                && platform.is_none_or(|p| b.entry.platform == p)
        });
        Ok(found)
    }
}

fn check_homebrew(homebrew: &str) -> Result<(), Problem> {
    if is_homebrew_id(homebrew) {
        Ok(())
    } else {
        Err(Problem::bad_request("Not a homebrew's id (SPEC.md § 8.1)."))
    }
}

/// The key id of a backup whose header says that it is encrypted, 400
/// otherwise (L-9.5-5).
fn encrypted_under(request: &Request) -> Result<String, Problem> {
    named_encryption(request)
        .filter(|(scheme, key_id)| *scheme == APP_E2E_SCHEME && KEY_ID.is_match(key_id))
        .map(|(_, key_id)| key_id.to_owned())
        .ok_or_else(|| {
            Problem::bad_request(&format!(
                "An app's backup is encrypted on the device: Lantern-Save-Encryption is {APP_E2E_SCHEME}; key_id=<16 hex digits> (SPEC.md § 9.5)."
            ))
        })
}

/// `Lantern-App-Backup-Parts` and `Lantern-App-Version`, both or neither; 400
/// otherwise (L-9.5-37).
fn told(request: &Request) -> Result<Option<(Vec<String>, String)>, Problem> {
    let parts = request.headers.get("Lantern-App-Backup-Parts");
    let version = request.headers.get("Lantern-App-Version");
    if parts.is_none() && version.is_none() {
        return Ok(None);
    }
    let ids: Vec<&str> = parts
        .unwrap_or("")
        .split(',')
        .map(|id| id.trim_matches([' ', '\t']))
        .collect();
    match version {
        Some(version) if are_app_backup_parts(&ids, version) => Ok(Some((
            ids.into_iter().map(str::to_owned).collect(),
            version.to_owned(),
        ))),
        _ => Err(Problem::bad_request(
            "Lantern-App-Backup-Parts is 1 to 32 ids, each once, and goes with Lantern-App-Version, 1 to 64 printable characters (SPEC.md § 9.5).",
        )),
    }
}

/// What the request says the backup holds, as far as the server asks: ignored
/// when it asks nothing (L-9.5-35), and 403 without it where it is required
/// (L-9.5-33).
fn told_as_asked(
    request: &Request,
    asked: Option<AppBackupPartsAsk>,
) -> Result<Option<(Vec<String>, String)>, Problem> {
    let Some(asked) = asked else {
        return Ok(None);
    };
    let holds = told(request)?;
    if holds.is_none() && asked == AppBackupPartsAsk::Required {
        return Err(Problem::new(
            403,
            "forbidden",
            "This server keeps a backup of an app only when it is told what kinds of data it holds: allow it in the app, or update the app.",
        ));
    }
    Ok(holds)
}

/// Whether the bytes begin as a backup of that key. What does not is not said
/// back: it may be in clear.
fn begins_encrypted(data: &[u8], key_id: &str) -> bool {
    data.len() >= APP_BACKUP_LEAST
        && data.get(..8) == Some(APP_MAGIC.as_slice())
        && data.get(8..16) == crate::bytes::from_hex(key_id).as_deref()
}

impl Server {
    /// What the owner says of the apps' own backups now (SPEC.md § 9.5).
    #[must_use]
    pub fn app_backups_mode(&self) -> AppBackupsMode {
        self.app_backups
            .as_ref()
            .map_or(AppBackupsMode::Off, Kept::mode)
    }

    /// Turns the apps' own backups on, closes them to new ones or turns them
    /// off, from the next request. Turned off, the server gives nothing of what
    /// it keeps, and erases nothing of it: that is the owner's choice.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for another mode than off without
    /// [`Options::app_backups`](super::Options::app_backups).
    pub fn set_app_backups_mode(&self, mode: AppBackupsMode) -> crate::Result<()> {
        match &self.app_backups {
            Some(kept) => {
                *kept.mode.lock().unwrap_or_else(PoisonError::into_inner) = mode;
                Ok(())
            }
            None if mode == AppBackupsMode::Off => Ok(()),
            None => Err(Error::field(
                "it needs app_backups, a store",
                "app_backups_mode",
            )),
        }
    }

    /// How the server asks what an app's backup holds (SPEC.md § 9.5); `None`
    /// takes none of it.
    #[must_use]
    pub fn app_backup_parts(&self) -> Option<AppBackupPartsAsk> {
        self.app_backups.as_ref().and_then(Kept::parts)
    }

    /// Changes what the server asks of an app's backup, from the next request.
    /// With `None` it takes none of it, and erases the parts and versions its
    /// store kept (L-9.5-36).
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for a value without
    /// [`Options::app_backups`](super::Options::app_backups); [`Error::Io`]
    /// when the store fails to erase: it is then asked no more, and calling
    /// again erases.
    pub fn set_app_backup_parts(&self, asked: Option<AppBackupPartsAsk>) -> crate::Result<()> {
        match &self.app_backups {
            Some(kept) => kept
                .ask_parts(asked)
                .map_err(|error| Error::Io(error.to_string())),
            None if asked.is_none() => Ok(()),
            None => Err(Error::field(
                "it needs app_backups, a store",
                "app_backup_parts",
            )),
        }
    }

    fn app_backups_of(&self) -> Result<&Kept, Problem> {
        self.app_backups
            .as_ref()
            .ok_or_else(|| Problem::not_found("This server does not offer it."))
    }

    /// How many the account keeps, for its totals (SPEC.md § 5.8).
    pub(super) fn count_app_backups(
        &self,
        request: &Request,
        name: &str,
    ) -> Result<usize, Problem> {
        let kept = self.app_backups_of()?;
        let _only_one = kept.only_one();
        kept.store
            .backups(name)
            .map(|found| found.len())
            .map_err(|e| self.store_error(request, &e))
    }

    /// Erases an account's, whatever the mode (SPEC.md § 5.7, L-5.7-7).
    pub(super) fn forget_app_backups(&self, request: &Request, name: &str) -> Result<(), Problem> {
        let Some(kept) = &self.app_backups else {
            return Ok(());
        };
        let _only_one = kept.only_one();
        kept.store
            .forget(name)
            .map_err(|e| self.store_error(request, &e))
    }

    /// `GET <base>/v1/app-backups?homebrew=&platform=` (SPEC.md § 9.5): the
    /// account's, and no other's, newest first (L-9.5-4).
    pub(super) fn handle_app_backups(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let homebrew = q.get("homebrew").map(String::as_str);
        if let Some(homebrew) = homebrew {
            check_homebrew(homebrew)?;
        }
        let owner = Self::owner(caller)?;
        let kept = self.app_backups_of()?;
        let found = {
            let _only_one = kept.only_one();
            kept.of(owner, homebrew, platform.as_deref())
                .map_err(|e| self.store_error(request, &e))?
        };
        let (items, total, next) = self.admin_page(
            request,
            &found,
            |b| vec![Key::Int(-b.seq)],
            &scope(&json!(["app-backups", owner, homebrew, platform])),
        )?;
        json_reply(
            request,
            200,
            &AppBackups {
                schema: SCHEMA,
                items: items.into_iter().map(|b| b.entry).collect(),
                total: Some(total),
                next,
                ..AppBackups::default()
            },
        )
    }

    /// `POST <base>/v1/app-backups/{homebrew}`: keeps a backup as sent
    /// (L-9.5-8), once it says that it is encrypted and begins so: what an app
    /// sends in clear by mistake is not kept, nor said back (L-9.5-5).
    pub(super) fn handle_app_backup_post(
        &self,
        request: &Request,
        caller: &Caller,
        homebrew: &str,
    ) -> Result<Reply, Problem> {
        let q = query(request)?;
        check_homebrew(homebrew)?;
        let kept = self.app_backups_of()?;
        if kept.mode() != AppBackupsMode::Open {
            // L-9.5-22
            return Err(Problem::new(
                403,
                "forbidden",
                "This server takes no new backup of an app; those it has can be read and erased.",
            ));
        }
        let platform = platform_of(request, &q, true)?.unwrap_or_default();
        let announced = announced_digest(request)?;
        let key_id = encrypted_under(request)?;
        let holds = told_as_asked(request, kept.parts())?;
        let data = &request.body;
        let too_large = |detail: String| Problem::new(413, "too_large", &detail);
        if data.len() > kept.limits.size {
            return Err(too_large(format!(
                "An app's backup is {} bytes at most here.",
                kept.limits.size
            )));
        }
        if sha256_hex(data) != announced {
            return Err(digest_mismatch(
                "The body does not match its Content-Digest.",
            ));
        }
        if !begins_encrypted(data, &key_id) {
            return Err(Problem::bad_request(
                "An app's backup begins with LTNAPP01 and its key id; this one was not kept.",
            ));
        }
        let owner = Self::owner(caller)?;
        let gate = self.pairing_gate()?;
        let device_id = caller.device_id.clone().unwrap_or_default();
        let fail = |e: StoreError| self.store_error(request, &e);

        let _only_one = kept.only_one();
        if gate.auth.accounts.account(owner).map_err(fail)?.is_none() {
            // Deleted since the token was read: nothing of it is kept again (L-5.7-7).
            return Err(Problem::unauthorized("This account is gone.", true));
        }
        let every = kept.store.backups(owner).map_err(fail)?;
        let same: Vec<&AppBackup> = every
            .iter()
            .map(|b| &b.entry)
            .filter(|e| {
                e.homebrew == homebrew && e.platform == platform && e.device_id == device_id
            })
            .collect();
        if let Some(again) = same.iter().find(|e| e.sha256 == announced) {
            // The client did not get the answer (L-9.5-9).
            let mut entry = (*again).clone();
            entry.schema = Some(SCHEMA);
            return json_reply(request, 200, &entry);
        }
        // The oldest of this homebrew, platform and device, and no other's (L-9.5-10).
        let going: Vec<String> = same
            .iter()
            .take((same.len() + 1).saturating_sub(kept.limits.kept))
            .map(|e| e.backup_id.clone())
            .collect();
        let held: u64 = every
            .iter()
            .filter(|b| !going.contains(&b.entry.backup_id))
            .map(|b| u64::try_from(b.entry.size).unwrap_or(0))
            .sum();
        if held.saturating_add(data.len() as u64) > kept.limits.total {
            return Err(too_large(format!(
                "An account keeps {} bytes of apps' backups here: erase some.",
                kept.limits.total
            )));
        }
        // Asked no more since the headers were read: nothing of them is kept.
        let (parts, app_version) = holds.filter(|_| kept.parts().is_some()).unzip();
        let mut random = [0u8; 9];
        gate.auth.entropy.fill(&mut random);
        let mut entry = AppBackup {
            schema: None,
            platform,
            homebrew: homebrew.to_owned(),
            backup_id: format!("b_{}", crate::signatures::to_base64url(&random)),
            created: super::time::format_rfc3339(self.now()),
            size: i64::try_from(data.len()).unwrap_or(i64::MAX),
            sha256: announced,
            device: caller.device.clone().unwrap_or_else(|| device_id.clone()),
            device_id,
            encryption: AppEncryption {
                scheme: APP_E2E_SCHEME.to_owned(),
                key_id,
                extra: Map::new(),
            },
            parts,
            app_version,
            extra: Map::new(),
        };
        kept.store
            .keep(owner, entry.clone(), data.clone())
            .map_err(fail)?;
        if !going.is_empty() {
            kept.store.drop_backups(owner, &going).map_err(fail)?;
        }
        entry.schema = Some(SCHEMA);
        json_reply(request, 201, &entry)
    }

    /// `DELETE <base>/v1/app-backups/{homebrew}`: every one of a homebrew's,
    /// from every device: 204 even when there was none.
    pub(super) fn handle_app_backups_erase(
        &self,
        request: &Request,
        caller: &Caller,
        homebrew: &str,
    ) -> Result<Reply, Problem> {
        let q = query(request)?;
        check_homebrew(homebrew)?;
        let platform = platform_of(request, &q, false)?;
        let owner = Self::owner(caller)?;
        let kept = self.app_backups_of()?;
        let fail = |e: StoreError| self.store_error(request, &e);
        let _only_one = kept.only_one();
        let gone: Vec<String> = kept
            .of(owner, Some(homebrew), platform.as_deref())
            .map_err(fail)?
            .into_iter()
            .map(|b| b.entry.backup_id)
            .collect();
        if !gone.is_empty() {
            kept.store.drop_backups(owner, &gone).map_err(fail)?;
        }
        Ok(no_content(request))
    }

    /// `GET` or `DELETE <base>/v1/app-backups/{homebrew}/{backup_id}`.
    pub(super) fn handle_app_backup_one(
        &self,
        request: &Request,
        caller: &Caller,
        homebrew: &str,
        backup_id: &str,
    ) -> Result<Reply, Problem> {
        let q = query(request)?;
        check_homebrew(homebrew)?;
        let platform = platform_of(request, &q, false)?;
        let owner = Self::owner(caller)?;
        let kept = self.app_backups_of()?;
        let fail = |e: StoreError| self.store_error(request, &e);
        let gone = || Problem::not_found("No such backup.");
        let file = {
            let _only_one = kept.only_one();
            let found = kept
                .of(owner, Some(homebrew), platform.as_deref())
                .map_err(fail)?
                .iter()
                .any(|b| b.entry.backup_id == backup_id);
            if !found {
                return Err(gone());
            }
            if request.method == "DELETE" {
                kept.store
                    .drop_backups(owner, &[backup_id.to_owned()])
                    .map_err(fail)?;
                return Ok(no_content(request));
            }
            kept.store
                .archive(owner, backup_id)
                .map_err(fail)?
                .ok_or_else(gone)?
        };
        self.serve_file(request, &file)
    }
}
