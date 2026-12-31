//! One account's devices together (SPEC.md § 28) in a `SQLite` file.

use std::path::Path;

use rusqlite::{OptionalExtension, Row, params};

use super::auth::StoreError;
use super::groups::{GroupStore, StoredGroupDocument};
use super::sqlite::SqliteFile;

const SCHEMA: i64 = 1;

const TABLES: &str = "
CREATE TABLE group_documents (
    user TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    device TEXT NOT NULL,
    name TEXT NOT NULL,
    seq INTEGER NOT NULL,
    sealed TEXT NOT NULL,
    change INTEGER NOT NULL,
    PRIMARY KEY (user, homebrew, device, name)
);
CREATE TABLE group_seen (
    device TEXT PRIMARY KEY,
    at TEXT NOT NULL
);
CREATE TABLE group_change (
    last INTEGER NOT NULL
);
INSERT INTO group_change (last) VALUES (0)
";

/// A [`GroupStore`] in a `SQLite` file, safe from several threads. Give it to
/// [`Options::groups`](super::Options::groups).
#[derive(Debug)]
pub struct SqliteGroups {
    file: SqliteFile,
}

impl SqliteGroups {
    /// Opens the file at `path`, made when it is not there.
    ///
    /// # Errors
    ///
    /// When it cannot be opened, is a link, or was written by a newer version
    /// (a [`StoreSchemaError`](super::StoreSchemaError)).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let file = SqliteFile::open(path.as_ref(), "groups", SCHEMA, TABLES, "")?;
        Ok(Self { file })
    }
}

fn document_of(row: &Row<'_>) -> rusqlite::Result<StoredGroupDocument> {
    Ok(StoredGroupDocument {
        user: row.get(0)?,
        homebrew: row.get(1)?,
        device: row.get(2)?,
        name: row.get(3)?,
        seq: row.get(4)?,
        sealed: row.get(5)?,
        change: row.get(6)?,
    })
}

impl GroupStore for SqliteGroups {
    fn documents(&self, user: &str) -> Result<Vec<StoredGroupDocument>, StoreError> {
        let db = self.file.lock();
        let mut found = db.prepare(
            "SELECT user, homebrew, device, name, seq, sealed, change FROM group_documents \
             WHERE user = ?",
        )?;
        let items = found.query_map([user], document_of)?;
        Ok(items.collect::<rusqlite::Result<_>>()?)
    }

    fn keep(&self, documents: &[StoredGroupDocument]) -> Result<(), StoreError> {
        self.file.write(|db| {
            let mut last: i64 =
                db.query_row("SELECT last FROM group_change", [], |row| row.get(0))?;
            for d in documents {
                last += 1;
                db.execute(
                    "INSERT OR REPLACE INTO group_documents \
                     (user, homebrew, device, name, seq, sealed, change) \
                     VALUES (?, ?, ?, ?, ?, ?, ?)",
                    params![d.user, d.homebrew, d.device, d.name, d.seq, d.sealed, last],
                )?;
            }
            db.execute("UPDATE group_change SET last = ?", [last])?;
            Ok(())
        })
    }

    fn change(&self) -> Result<i64, StoreError> {
        let db = self.file.lock();
        Ok(db.query_row("SELECT last FROM group_change", [], |row| row.get(0))?)
    }

    fn saw(&self, device: &str, at: &str) -> Result<(), StoreError> {
        self.file.write(|db| {
            db.execute(
                "INSERT OR REPLACE INTO group_seen (device, at) VALUES (?, ?)",
                [device, at],
            )?;
            Ok(())
        })
    }

    fn seen(&self, device: &str) -> Result<Option<String>, StoreError> {
        let db = self.file.lock();
        let found = db.query_row(
            "SELECT at FROM group_seen WHERE device = ?",
            [device],
            |row| row.get(0),
        );
        Ok(found.optional()?)
    }

    fn users(&self) -> Result<Vec<String>, StoreError> {
        let db = self.file.lock();
        let mut found = db.prepare("SELECT DISTINCT user FROM group_documents")?;
        let users = found.query_map([], |row| row.get(0))?;
        Ok(users.collect::<rusqlite::Result<_>>()?)
    }

    fn erase(
        &self,
        user: &str,
        homebrew: Option<&str>,
        device: Option<&str>,
    ) -> Result<(), StoreError> {
        self.file.erasing(|db| {
            db.execute(
                "DELETE FROM group_documents WHERE user = ?1 \
                 AND (?2 IS NULL OR homebrew = ?2) AND (?3 IS NULL OR device = ?3)",
                params![user, homebrew, device],
            )?;
            db.execute(
                "DELETE FROM group_seen WHERE device NOT IN (SELECT device FROM group_documents)",
                [],
            )?;
            Ok(())
        })
    }

    fn clear(&self) -> Result<(), StoreError> {
        self.file.erasing(|db| {
            db.execute("DELETE FROM group_documents", [])?;
            db.execute("DELETE FROM group_seen", [])?;
            Ok(())
        })
    }
}
