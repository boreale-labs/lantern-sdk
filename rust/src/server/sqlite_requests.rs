//! Requests for games (SPEC.md § 11) in a `SQLite` file.

use std::path::Path;

use rusqlite::{OptionalExtension, Row, params};

use super::auth::StoreError;
use super::requests::{RequestStore, StoredRequest};
use super::sqlite::{SqliteFile, seconds, seconds_or_none};
use super::time::format_rfc3339;

const SCHEMA: i64 = 1;

const TABLES: &str = "
CREATE TABLE requests (
    id TEXT PRIMARY KEY,
    user TEXT NOT NULL,
    platform TEXT NOT NULL,
    title_id TEXT NOT NULL,
    status TEXT NOT NULL,
    created TEXT NOT NULL,
    name TEXT,
    updated TEXT,
    reason TEXT
);
CREATE INDEX requests_by_user ON requests(user)
";

const SELECT: &str = "SELECT id, user, platform, title_id, status, created, name, updated, \
                      reason FROM requests";

/// A [`RequestStore`] in a `SQLite` file, safe from several threads and
/// processes. Give it to [`Options::requests`](super::Options::requests).
#[derive(Debug)]
pub struct SqliteRequests {
    file: SqliteFile,
}

impl SqliteRequests {
    /// Opens the file at `path`, made when it is not there.
    ///
    /// # Errors
    ///
    /// When it cannot be opened, is a link, or was written by a newer version
    /// (a [`StoreSchemaError`](super::StoreSchemaError)).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let file = SqliteFile::open(path.as_ref(), "requests", SCHEMA, TABLES, "")?;
        Ok(Self { file })
    }
}

fn request_of(row: &Row<'_>) -> rusqlite::Result<StoredRequest> {
    Ok(StoredRequest {
        id: row.get(0)?,
        user: row.get(1)?,
        platform: row.get(2)?,
        title_id: row.get(3)?,
        status: row.get(4)?,
        created: seconds(row, 5)?,
        name: row.get(6)?,
        updated: seconds_or_none(row, 7)?,
        reason: row.get(8)?,
    })
}

impl RequestStore for SqliteRequests {
    fn requests(&self, user: Option<&str>) -> Result<Vec<StoredRequest>, StoreError> {
        let db = self.file.lock();
        let mut found = db.prepare(&format!(
            "{SELECT} WHERE ?1 IS NULL OR user = ?1 ORDER BY rowid"
        ))?;
        let items = found.query_map([user], request_of)?;
        Ok(items.collect::<rusqlite::Result<_>>()?)
    }

    fn add(&self, request: StoredRequest) -> Result<(), StoreError> {
        self.file.write(|db| {
            db.execute(
                "INSERT INTO requests (id, user, platform, title_id, status, created, name, \
                 updated, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(id) DO UPDATE SET user = excluded.user, \
                 platform = excluded.platform, title_id = excluded.title_id, \
                 status = excluded.status, created = excluded.created, name = excluded.name, \
                 updated = excluded.updated, reason = excluded.reason",
                params![
                    request.id,
                    request.user,
                    request.platform,
                    request.title_id,
                    request.status,
                    format_rfc3339(request.created),
                    request.name,
                    request.updated.map(format_rfc3339),
                    request.reason
                ],
            )?;
            Ok(())
        })
    }

    fn remove(&self, user: &str, id: &str) -> Result<Option<StoredRequest>, StoreError> {
        self.file.write(|db| {
            let found = db
                .query_row(
                    &format!("{SELECT} WHERE id = ? AND user = ?"),
                    [id, user],
                    request_of,
                )
                .optional()?;
            if found.is_some() {
                db.execute("DELETE FROM requests WHERE id = ?", [id])?;
            }
            Ok(found)
        })
    }

    fn set_status(
        &self,
        id: &str,
        status: &str,
        reason: Option<&str>,
        updated: i64,
    ) -> Result<Option<StoredRequest>, StoreError> {
        self.file.write(|db| {
            db.execute(
                "UPDATE requests SET status = ?, reason = ?, updated = ? WHERE id = ?",
                params![status, reason, format_rfc3339(updated), id],
            )?;
            Ok(db
                .query_row(&format!("{SELECT} WHERE id = ?"), [id], request_of)
                .optional()?)
        })
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.file.erasing(|db| {
            db.execute("DELETE FROM requests WHERE user = ?", [user])?;
            Ok(())
        })
    }
}
