//! Save backups and the uploads under way (SPEC.md § 9) in a folder.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::auth::StoreError;
use super::folder::{Index, check_id, file_at, is_of, remove, write_file};
use super::library::File;
use super::saves::{SaveStore, UploadSession, missing_upload};
use super::time::{format_rfc3339, parse_rfc3339};
use crate::bytes::to_hex;
use crate::fsafe;
use crate::generated::models::Save;
use crate::vocabulary::pattern;

static SAVE_ID: LazyLock<Regex> = LazyLock::new(|| pattern(r"^s_[A-Za-z0-9_-]{1,64}$"));
static UPLOAD_ID: LazyLock<Regex> = LazyLock::new(|| pattern(r"^u_[A-Za-z0-9_-]{1,64}$"));

const LIST: &str = "saves";
const UPLOADS: &str = "uploads";

/// A [`SaveStore`] in a folder, for one process: `index.json` (the backups' documents and the
/// uploads under way, with its `schema`), `archives/<save id>` and `uploads/<upload id>`, the
/// bytes as they came. The Python library's `FileSaveStore` opens the same folder.
/// An entry, or an upload under way, also holds the `device_id` of the paired device
/// that sent it, which no document shows (SPEC.md § 9.6).
///
/// An index of a newer `schema` than this version's reads as no backup at all and is never
/// written over: every write then answers 503.
#[derive(Debug)]
pub struct FileSaves {
    folder: PathBuf,
    index: Mutex<Index>,
}

/// An upload as the index has it, under its id.
#[derive(Serialize, Deserialize)]
struct Session {
    user: String,
    save: Save,
    expires: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_id: Option<String>,
}

impl FileSaves {
    /// Opens `folder`, which is made at the first backup.
    ///
    /// # Errors
    ///
    /// When its index cannot be read or is not one.
    pub fn open(folder: impl AsRef<Path>) -> Result<Self, StoreError> {
        let folder = folder.as_ref().to_path_buf();
        let mut index = Index::open(&folder, "the saves", LIST)?;
        if !index.doc.get(UPLOADS).is_some_and(Value::is_object) {
            let none = Value::Object(Map::new());
            index.doc.insert(UPLOADS.to_owned(), none);
        }
        Ok(Self {
            index: Mutex::new(index),
            folder,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Index> {
        self.index.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn bytes(&self, save_id: &str) -> PathBuf {
        self.folder.join("archives").join(save_id)
    }

    fn part(&self, upload_id: &str) -> PathBuf {
        self.folder.join(UPLOADS).join(upload_id)
    }

    /// The upload `id`, with the bytes held now; `None` when there is none that can be read.
    fn session(&self, index: &Index, id: &str) -> Result<Option<UploadSession>, StoreError> {
        let Some(raw) = sessions(index).and_then(|all| all.get(id)) else {
            return Ok(None);
        };
        let Ok(kept) = serde_json::from_value::<Session>(raw.clone()) else {
            return Ok(None);
        };
        let Some(expires) = parse_rfc3339(&kept.expires).filter(|_| UPLOAD_ID.is_match(id)) else {
            return Ok(None);
        };
        let mut session = UploadSession::new(id, &kept.user, public(kept.save), expires);
        session.device_id = kept.device_id;
        match self.part(id).symlink_metadata() {
            Ok(meta) => session.offset = meta.len(),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(Some(session))
    }
}

/// The save without what another writer kept beside it.
fn public(mut save: Save) -> Save {
    save.schema = None;
    save.extra = Map::new();
    if let Some(encryption) = &mut save.encryption {
        encryption.extra = Map::new();
    }
    save
}

/// The backup an entry of the index holds, when it is one of `user`'s.
fn save_of(raw: &Value, user: &str) -> Option<Save> {
    if !is_of(raw, user) {
        return None;
    }
    let save: Save = serde_json::from_value(raw.clone()).ok()?;
    SAVE_ID.is_match(&save.save_id).then(|| public(save))
}

fn sessions(index: &Index) -> Option<&Map<String, Value>> {
    index.doc.get(UPLOADS).and_then(Value::as_object)
}

fn sessions_mut(doc: &mut Map<String, Value>) -> Option<&mut Map<String, Value>> {
    doc.get_mut(UPLOADS).and_then(Value::as_object_mut)
}

/// The index with one more backup, once it is known that it can be kept.
fn adding(
    index: &Index,
    user: &str,
    save: Save,
    device_id: Option<&str>,
) -> Result<Map<String, Value>, StoreError> {
    index.check_writable()?;
    check_id(&SAVE_ID, &save.save_id)?;
    let mut doc = index.doc.clone();
    let mut raw = serde_json::to_value(public(save))?;
    if let (Some(raw), Some(list)) = (
        raw.as_object_mut(),
        doc.get_mut(LIST).and_then(Value::as_array_mut),
    ) {
        raw.insert("user".to_owned(), user.into());
        if let Some(device) = device_id {
            raw.insert("device_id".to_owned(), device.into());
        }
        list.push(Value::Object(raw.clone()));
    }
    Ok(doc)
}

impl SaveStore for FileSaves {
    fn saves(&self, user: &str) -> Result<Vec<Save>, StoreError> {
        let index = self.lock();
        let entries = index.entries(LIST).iter();
        Ok(entries.filter_map(|raw| save_of(raw, user)).collect())
    }

    fn archive(&self, user: &str, save_id: &str) -> Result<Option<File>, StoreError> {
        let kept = self.saves(user)?;
        let Some(save) = kept.into_iter().find(|s| s.save_id == save_id) else {
            return Ok(None);
        };
        let content_type = if save.encryption.is_some() {
            "application/octet-stream"
        } else {
            "application/zip"
        };
        file_at(self.bytes(save_id), save.size, save.sha256, content_type)
    }

    fn keep(&self, user: &str, save: Save, data: Vec<u8>) -> Result<(), StoreError> {
        self.keep_from(user, save, data, None)
    }

    fn keeps_lineage(&self) -> bool {
        true
    }

    fn senders(&self, user: &str) -> Result<HashMap<String, String>, StoreError> {
        let index = self.lock();
        let entries = index.entries(LIST).iter();
        Ok(entries
            .filter_map(|raw| {
                let save = save_of(raw, user)?;
                let device = raw.get("device_id")?.as_str()?;
                Some((save.save_id, device.to_owned()))
            })
            .collect())
    }

    fn keep_from(
        &self,
        user: &str,
        save: Save,
        data: Vec<u8>,
        device_id: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut index = self.lock();
        let path = self.bytes(&save.save_id);
        let doc = adding(&index, user, save, device_id)?;
        write_file(&path, &data)?;
        index.commit(doc).inspect_err(|_| {
            let _ = remove(&path); // named by nothing
        })
    }

    fn drop_save(&self, user: &str, save_id: &str) -> Result<bool, StoreError> {
        let mut index = self.lock();
        index.check_writable()?;
        let mut left = index.entries(LIST).to_vec();
        left.retain(|raw| save_of(raw, user).is_none_or(|s| s.save_id != save_id));
        if left.len() == index.entries(LIST).len() {
            return Ok(false);
        }
        // The bytes first: a crash leaves an entry to erase again, never bytes that nothing names.
        remove(&self.bytes(save_id))?;
        let mut doc = index.doc.clone();
        doc.insert(LIST.to_owned(), Value::Array(left));
        index.commit(doc)?;
        Ok(true)
    }

    fn open_upload(&self, session: UploadSession) -> Result<(), StoreError> {
        let mut index = self.lock();
        index.check_writable()?;
        check_id(&UPLOAD_ID, &session.id)?;
        let part = self.part(&session.id);
        let kept = serde_json::to_value(Session {
            user: session.user,
            save: public(session.save),
            expires: format_rfc3339(session.expires),
            device_id: session.device_id,
        })?;
        let mut doc = index.doc.clone();
        if let Some(all) = sessions_mut(&mut doc) {
            all.insert(session.id, kept);
        }
        write_file(&part, b"")?;
        index.commit(doc).inspect_err(|_| {
            let _ = remove(&part);
        })
    }

    fn upload(&self, id: &str) -> Result<Option<UploadSession>, StoreError> {
        self.session(&self.lock(), id)
    }

    fn uploads(&self) -> Result<Vec<UploadSession>, StoreError> {
        let index = self.lock();
        let mut found = Vec::new();
        for id in sessions(&index).into_iter().flat_map(Map::keys) {
            found.extend(self.session(&index, id)?);
        }
        Ok(found)
    }

    fn append(&self, id: &str, data: &[u8]) -> Result<u64, StoreError> {
        let index = self.lock();
        index.check_writable()?;
        let session = self.session(&index, id)?.ok_or_else(missing_upload)?;
        let path = self.part(id);
        let mut part = fsafe::open_part(&path, 0o600)?;
        if let Err(error) = part.write_all(data).and_then(|()| part.flush()) {
            // What was written of the chunk goes: the client sends it again, whole.
            OpenOptions::new()
                .write(true)
                .open(&path)?
                .set_len(session.offset)?;
            return Err(error.into());
        }
        Ok(session.offset + data.len() as u64)
    }

    fn upload_digest(&self, id: &str) -> Result<(String, Vec<u8>), StoreError> {
        // Opened under the lock and read outside it: hashing a gigabyte does not stop the store.
        let mut part = {
            let index = self.lock();
            self.session(&index, id)?.ok_or_else(missing_upload)?;
            std::fs::File::open(self.part(id))?
        };
        let mut head = Vec::new();
        Read::by_ref(&mut part).take(16).read_to_end(&mut head)?;
        let mut hasher = Sha256::new();
        hasher.update(&head);
        let mut buffer = vec![0u8; 1 << 16];
        loop {
            let n = part.read(&mut buffer)?;
            if n == 0 {
                return Ok((to_hex(&hasher.finalize()), head));
            }
            hasher.update(buffer.get(..n).unwrap_or_default());
        }
    }

    fn keep_upload(&self, id: &str, save: Save) -> Result<(), StoreError> {
        let mut index = self.lock();
        let session = self.session(&index, id)?.ok_or_else(missing_upload)?;
        let (part, kept) = (self.part(id), self.bytes(&save.save_id));
        let mut doc = adding(&index, &session.user, save, session.device_id.as_deref())?;
        if let Some(all) = sessions_mut(&mut doc) {
            all.remove(id);
        }
        std::fs::create_dir_all(self.folder.join("archives"))?;
        fsafe::commit(&part, &kept)?;
        index.commit(doc).inspect_err(|_| {
            let _ = std::fs::rename(&kept, &part); // the upload stands as it was
        })
    }

    fn abandon(&self, id: &str) -> Result<(), StoreError> {
        let mut index = self.lock();
        index.check_writable()?;
        let mut doc = index.doc.clone();
        if sessions_mut(&mut doc)
            .and_then(|all| all.remove(id))
            .is_none()
        {
            return Ok(());
        }
        if UPLOAD_ID.is_match(id) {
            remove(&self.part(id))?;
        }
        index.commit(doc)
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        let mut index = self.lock();
        index.check_writable()?;
        let mut left = Vec::new();
        for raw in index.entries(LIST) {
            match save_of(raw, user) {
                Some(save) => remove(&self.bytes(&save.save_id))?,
                None => left.push(raw.clone()),
            }
        }
        let mut doc = index.doc.clone();
        let mut changed = left.len() != index.entries(LIST).len();
        for (id, raw) in sessions(&index).into_iter().flatten() {
            if !is_of(raw, user) {
                continue;
            }
            if UPLOAD_ID.is_match(id) {
                remove(&self.part(id))?;
            }
            sessions_mut(&mut doc).and_then(|all| all.remove(id));
            changed = true;
        }
        if !changed {
            return Ok(());
        }
        doc.insert(LIST.to_owned(), Value::Array(left));
        index.commit(doc)
    }
}
