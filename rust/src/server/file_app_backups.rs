//! The apps' own backups (SPEC.md § 9.5) in a folder.

use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use regex::Regex;
use serde_json::{Map, Value};

use super::app_backups::{AppBackupStore, StoredAppBackup};
use super::auth::StoreError;
use super::folder::{Index, check_id, file_at, is_of, remove, write_file};
use super::library::File;
use crate::generated::models::AppBackup;
use crate::vocabulary::pattern;

static BACKUP_ID: LazyLock<Regex> = LazyLock::new(|| pattern(r"^b_[A-Za-z0-9_-]{1,64}$"));

const LIST: &str = "backups";

/// An [`AppBackupStore`] in a folder, for one process: `index.json` (their documents, with its
/// `schema`) and `data/<backup id>`, the bytes as sent. The Python library's `FileAppBackups`
/// opens the same folder.
///
/// An index of a newer `schema` than this version's reads as no backup at all and is never
/// written over: every write then answers 503.
#[derive(Debug)]
pub struct FileAppBackups {
    folder: PathBuf,
    index: Mutex<Index>,
}

impl FileAppBackups {
    /// Opens `folder`, which is made at the first backup.
    ///
    /// # Errors
    ///
    /// When its index cannot be read or is not one.
    pub fn open(folder: impl AsRef<Path>) -> Result<Self, StoreError> {
        let folder = folder.as_ref().to_path_buf();
        Ok(Self {
            index: Mutex::new(Index::open(&folder, "the apps' backups", LIST)?),
            folder,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Index> {
        self.index.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn data(&self, backup_id: &str) -> PathBuf {
        self.folder.join("data").join(backup_id)
    }

    /// Erases the account's backups that are chosen: the bytes first, so that a crash leaves an
    /// entry to erase again, never bytes that nothing names.
    fn erase(&self, user: &str, chosen: impl Fn(&str) -> bool) -> Result<(), StoreError> {
        let mut index = self.lock();
        index.check_writable()?;
        let mut left = Vec::new();
        for raw in index.entries(LIST) {
            match backup_of(raw, user) {
                Some(b) if chosen(&b.entry.backup_id) => remove(&self.data(&b.entry.backup_id))?,
                _ => left.push(raw.clone()),
            }
        }
        if left.len() == index.entries(LIST).len() {
            return Ok(());
        }
        let mut doc = index.doc.clone();
        doc.insert(LIST.to_owned(), Value::Array(left));
        index.commit(doc)
    }
}

/// The backup without what another writer kept beside it.
fn public(mut entry: AppBackup) -> AppBackup {
    entry.schema = None;
    entry.extra = Map::new();
    entry.encryption.extra = Map::new();
    entry
}

/// The backup an entry of the index holds, when it is one of `user`'s.
fn backup_of(raw: &Value, user: &str) -> Option<StoredAppBackup> {
    if !is_of(raw, user) {
        return None;
    }
    let seq = raw.get("seq")?.as_i64()?;
    let entry: AppBackup = serde_json::from_value(raw.clone()).ok()?;
    BACKUP_ID
        .is_match(&entry.backup_id)
        .then(|| StoredAppBackup::new(seq, public(entry)))
}

impl AppBackupStore for FileAppBackups {
    fn backups(&self, user: &str) -> Result<Vec<StoredAppBackup>, StoreError> {
        let index = self.lock();
        let entries = index.entries(LIST).iter();
        Ok(entries.filter_map(|raw| backup_of(raw, user)).collect())
    }

    fn archive(&self, user: &str, backup_id: &str) -> Result<Option<File>, StoreError> {
        let kept = self.backups(user)?;
        match kept.into_iter().find(|b| b.entry.backup_id == backup_id) {
            Some(b) => file_at(self.data(backup_id), b.entry.size, b.entry.sha256, ""),
            None => Ok(None),
        }
    }

    fn keep(&self, user: &str, entry: AppBackup, data: Vec<u8>) -> Result<(), StoreError> {
        let mut index = self.lock();
        index.check_writable()?;
        check_id(&BACKUP_ID, &entry.backup_id)?;
        let path = self.data(&entry.backup_id);
        let mut doc = index.doc.clone();
        let count = doc.get("count").and_then(Value::as_i64).unwrap_or(0) + 1;
        let mut raw = serde_json::to_value(public(entry))?;
        if let (Some(raw), Some(list)) = (
            raw.as_object_mut(),
            doc.get_mut(LIST).and_then(Value::as_array_mut),
        ) {
            raw.insert("user".to_owned(), user.into());
            raw.insert("seq".to_owned(), count.into());
            list.push(Value::Object(raw.clone()));
        }
        doc.insert("count".to_owned(), count.into());
        write_file(&path, &data)?;
        index.commit(doc).inspect_err(|_| {
            let _ = remove(&path); // named by nothing
        })
    }

    fn drop_backups(&self, user: &str, backup_ids: &[String]) -> Result<(), StoreError> {
        self.erase(user, |id| backup_ids.iter().any(|gone| gone == id))
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.erase(user, |_| true)
    }

    /// The other keys of each entry are kept, and an index of a newer schema,
    /// which reads as empty, is not written over.
    fn forget_parts(&self) -> Result<(), StoreError> {
        let mut index = self.lock();
        let mut doc = index.doc.clone();
        let mut told = false;
        if let Some(list) = doc.get_mut(LIST).and_then(Value::as_array_mut) {
            for entry in list.iter_mut().filter_map(Value::as_object_mut) {
                for key in ["parts", "app_version"] {
                    told |= entry.remove(key).is_some();
                }
            }
        }
        if told {
            index.commit(doc)?;
        }
        Ok(())
    }
}
