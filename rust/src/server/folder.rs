//! A folder that a store keeps files in, and the `index.json` that names them.
//!
//! The index follows the rule of versioned formats: one of a newer `schema` than this version's
//! reads as empty and is never written over (every write then answers 503); one that is written
//! again keeps the keys this version does not know, its own and each entry's.

use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use regex::Regex;
use serde_json::{Map, Value};

use super::Problem;
use super::auth::StoreError;
use super::library::{File, Source};
use crate::documents::SCHEMA;
use crate::fsafe;

/// The index of a folder, as read or last written.
#[derive(Debug)]
pub(super) struct Index {
    path: PathBuf,
    /// What the folder keeps, for the 503 of a newer index.
    what: &'static str,
    writable: bool,
    pub(super) doc: Map<String, Value>,
}

impl Index {
    /// Reads the index of `folder`, which is made at the first write.
    ///
    /// An error for a file that is not an index; `list` is the member that holds the entries.
    pub(super) fn open(folder: &Path, what: &'static str, list: &str) -> Result<Self, StoreError> {
        let path = folder.join("index.json");
        let mut doc = Map::new();
        let mut writable = true;
        match std::fs::read(&path) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
            Ok(raw) => {
                let not_one = |why: &str| format!("{}: {why}", path.display());
                let read: Value = serde_json::from_slice(&raw)
                    .map_err(|e| not_one(&format!("not JSON ({e})")))?;
                match read {
                    Value::Object(read)
                        if read.get("schema").is_some_and(|s| s.is_i64() || s.is_u64()) =>
                    {
                        // Beyond an i64, it is newer than any.
                        let schema = read.get("schema").and_then(Value::as_i64);
                        writable = schema.is_some_and(|schema| schema <= SCHEMA);
                        if writable {
                            doc = read;
                        }
                    }
                    _ => return Err(not_one("not an object with an integer schema").into()),
                }
            }
        }
        doc.entry("schema").or_insert_with(|| SCHEMA.into());
        if !doc.get(list).is_some_and(Value::is_array) {
            doc.insert(list.to_owned(), Value::Array(Vec::new()));
        }
        Ok(Self {
            path,
            what,
            writable,
            doc,
        })
    }

    pub(super) fn check_writable(&self) -> Result<(), StoreError> {
        if self.writable {
            return Ok(());
        }
        Err(Box::new(Problem::unavailable(
            &format!(
                "The index of {} is of a newer schema than this server: it keeps none now.",
                self.what
            ),
            3600,
        )))
    }

    /// Writes the index as `doc`, which it is once it is written.
    pub(super) fn commit(&mut self, doc: Map<String, Value>) -> Result<(), StoreError> {
        self.check_writable()?;
        write_file(&self.path, &serde_json::to_vec(&doc)?)?;
        self.doc = doc;
        Ok(())
    }

    /// The entries of `list`.
    pub(super) fn entries(&self, list: &str) -> &[Value] {
        self.doc
            .get(list)
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }
}

/// Whether an entry is `user`'s.
pub(super) fn is_of(entry: &Value, user: &str) -> bool {
    entry.get("user").and_then(Value::as_str) == Some(user)
}

/// An id in the form this server gives it, safe as a file's name.
pub(super) fn check_id(form: &Regex, id: &str) -> Result<(), StoreError> {
    if form.is_match(id) {
        Ok(())
    } else {
        Err("not an id of this server's".into())
    }
}

/// Writes a file whole, for its owner alone: a crash leaves what was there, or all of it.
pub(super) fn write_file(path: &Path, data: &[u8]) -> Result<(), StoreError> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".part");
    let part = path.with_file_name(name);
    remove(&part)?; // what a crash left there, or a link
    let written = fsafe::create_new(&part, 0o600)
        .and_then(|mut file| file.write_all(data))
        .and_then(|()| fsafe::commit(&part, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    Ok(written?)
}

/// Removes a file, which may be gone already.
pub(super) fn remove(path: &Path) -> Result<(), StoreError> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

/// The file at `path`, whose size and SHA-256 the index has; `None` when it is not there, or is
/// a link.
pub(super) fn file_at(
    path: PathBuf,
    size: i64,
    sha256: String,
    content_type: &str,
) -> Result<Option<File>, StoreError> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    Ok(Some(File {
        size: u64::try_from(size)?,
        sha256,
        content_type: content_type.to_owned(),
        open: Arc::new(move || Ok(Box::new(std::fs::File::open(&path)?) as Box<dyn Source>)),
    }))
}
