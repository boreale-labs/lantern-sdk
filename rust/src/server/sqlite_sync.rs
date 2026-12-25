//! Sync (SPEC.md § 20) in a `SQLite` file.

use std::collections::HashSet;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::Map;

use super::auth::StoreError;
use super::sqlite::{SqliteFile, from_json, to_json};
use super::sync::{
    SYNC_ITEMS, SYNC_ITEMS_LIMIT, SyncError, SyncOverview, SyncRead, SyncStore, SyncWriteRequest,
};
use super::time::format_rfc3339;
use crate::generated::models::SyncItem;
use crate::sync::{SYNC_COLLECTIONS, SYNC_TOMBSTONE_DAYS, sync_merge};

const SCHEMA: i64 = 1;

const TABLES: &str = "
CREATE TABLE accounts (user TEXT PRIMARY KEY, generation TEXT NOT NULL);
CREATE TABLE collections (
    user TEXT NOT NULL,
    name TEXT NOT NULL,
    rev INTEGER NOT NULL,
    floor INTEGER NOT NULL,
    PRIMARY KEY (user, name)
);
CREATE TABLE items (
    user TEXT NOT NULL,
    collection TEXT NOT NULL,
    key TEXT NOT NULL,
    updated TEXT NOT NULL,
    value TEXT,
    deleted INTEGER NOT NULL,
    rev INTEGER NOT NULL,
    kept TEXT NOT NULL,
    PRIMARY KEY (user, collection, key)
)
";

const ITEMS: &str = "SELECT key, updated, value, deleted, rev FROM items \
                     WHERE user = ? AND collection = ?";

/// A new generation: random, for an account made again under a name not to take the one its
/// devices wrote for.
const GENERATION: &str = "SELECT 'g_' || lower(hex(randomblob(9)))";

const DAY_MILLIS: i64 = 86_400_000;

/// A [`SyncStore`] in a `SQLite` file, safe from several threads and
/// processes. Give it to [`Options::sync`](super::Options::sync).
///
/// A deletion is dropped from a collection when a write finds it older than
/// [`SYNC_TOMBSTONE_DAYS`] days, or than the longer time given.
#[derive(Debug)]
pub struct SqliteSync {
    file: SqliteFile,
    limit: usize,
    retention: i64,
}

impl SqliteSync {
    /// Opens the file at `path`, made when it is not there, for [`SYNC_ITEMS`] items a
    /// collection.
    ///
    /// # Errors
    ///
    /// When it cannot be opened, is a link, or was written by a newer version
    /// (a [`StoreSchemaError`](super::StoreSchemaError)).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Ok(Self {
            file: SqliteFile::open(path.as_ref(), "sync", SCHEMA, TABLES, "")?,
            limit: SYNC_ITEMS,
            retention: i64::from(SYNC_TOMBSTONE_DAYS) * DAY_MILLIS,
        })
    }

    /// The same, for `limit` items a collection, 1 to [`SYNC_ITEMS_LIMIT`] (SPEC.md § 13).
    ///
    /// # Errors
    ///
    /// [`crate::Error::Document`] for another limit.
    pub fn with_limit(mut self, limit: usize) -> crate::error::Result<Self> {
        if !(1..=SYNC_ITEMS_LIMIT).contains(&limit) {
            return Err(crate::error::Error::field(
                "1 to 100000 (SPEC.md § 13)",
                "limit",
            ));
        }
        self.limit = limit;
        Ok(self)
    }

    /// The same, a deletion being kept `days` days; [`SYNC_TOMBSTONE_DAYS`] when it is fewer,
    /// the least SPEC.md § 20.5 allows.
    #[must_use]
    pub fn retaining_days(mut self, days: u32) -> Self {
        self.retention = i64::from(days.max(SYNC_TOMBSTONE_DAYS)) * DAY_MILLIS;
        self
    }

    /// Looks at what `user` keeps, once it has a generation: `look` is given it.
    fn look<T>(
        &self,
        user: &str,
        look: impl Fn(&Connection, String) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        // Only the first read of an account waits for the writers.
        let found = self.file.read(|db| match generation(db, user)? {
            Some(generation) => look(db, generation).map(Some),
            None => Ok(None),
        })?;
        match found {
            Some(found) => Ok(found),
            None => self.file.write(|db| look(db, begun(db, user)?)),
        }
    }
}

fn generation(db: &Connection, user: &str) -> rusqlite::Result<Option<String>> {
    db.query_row(
        "SELECT generation FROM accounts WHERE user = ?",
        [user],
        |row| row.get(0),
    )
    .optional()
}

/// The account's generation, given now when it has none.
fn begun(db: &Connection, user: &str) -> rusqlite::Result<String> {
    if let Some(found) = generation(db, user)? {
        return Ok(found);
    }
    let made: String = db.query_row(GENERATION, [], |row| row.get(0))?;
    db.execute("INSERT INTO accounts VALUES (?, ?)", [user, &made])?;
    Ok(made)
}

/// A collection's revision and the one at or below which deletions were dropped.
fn collection_of(db: &Connection, user: &str, name: &str) -> rusqlite::Result<(i64, i64)> {
    let found = db
        .query_row(
            "SELECT rev, floor FROM collections WHERE user = ? AND name = ?",
            [user, name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    Ok(found.unwrap_or_default())
}

fn item(
    key: String,
    updated: String,
    value: Option<serde_json::Value>,
    deleted: bool,
    rev: i64,
) -> SyncItem {
    SyncItem {
        key,
        value,
        deleted: deleted.then_some(true),
        updated,
        rev: Some(rev),
        extra: Map::new(),
    }
}

fn item_of(row: &Row<'_>) -> rusqlite::Result<SyncItem> {
    Ok(item(
        row.get(0)?,
        row.get(1)?,
        from_json(row, 2)?,
        row.get(3)?,
        row.get(4)?,
    ))
}

/// When an item was kept, as the files have it, for texts to compare as the times do:
/// `2026-10-10T12:00:00.250000+00:00`, without a fraction on a whole second.
fn moment(millis: i64) -> String {
    let whole = format_rfc3339(millis.div_euclid(1000));
    let whole = whole.trim_end_matches('Z');
    match millis.rem_euclid(1000) {
        0 => format!("{whole}+00:00"),
        fraction => format!("{whole}.{fraction:03}000+00:00"),
    }
}

/// What a transaction was given up for, out of the [`StoreError`] that carried it.
fn refusal(error: StoreError) -> SyncError {
    error
        .downcast()
        .map_or_else(SyncError::Store, |refused: Box<SyncError>| *refused)
}

impl SyncStore for SqliteSync {
    fn limit(&self) -> usize {
        self.limit
    }

    fn overview(&self, user: &str) -> Result<SyncOverview, StoreError> {
        self.look(user, |db, generation| {
            let mut collections = std::collections::BTreeMap::new();
            for name in SYNC_COLLECTIONS {
                let (rev, _) = collection_of(db, user, name)?;
                let live: i64 = db.query_row(
                    "SELECT COUNT(*) FROM items WHERE user = ? AND collection = ? AND deleted = 0",
                    [user, name],
                    |row| row.get(0),
                )?;
                collections.insert((*name).to_owned(), (rev, usize::try_from(live)?));
            }
            Ok(SyncOverview {
                generation,
                collections,
            })
        })
    }

    fn read(
        &self,
        user: &str,
        collection: &str,
        since: Option<i64>,
    ) -> Result<SyncRead, SyncError> {
        self.look(user, |db, generation| {
            let (rev, floor) = collection_of(db, user, collection)?;
            let chosen = match since {
                Some(since) if since > rev => return Err(SyncError::NeverGiven.into()),
                Some(since) if since < floor => return Err(SyncError::Gone.into()),
                Some(_) => "rev > ?",
                None => "deleted = 0 AND rev > ?",
            };
            let mut found = db.prepare(&format!("{ITEMS} AND {chosen} ORDER BY rowid"))?;
            let items = found.query_map(params![user, collection, since.unwrap_or(-1)], item_of)?;
            Ok(SyncRead {
                generation,
                rev,
                items: items.collect::<rusqlite::Result<_>>()?,
            })
        })
        .map_err(refusal)
    }

    fn merge(
        &self,
        user: &str,
        collection: &str,
        write: &SyncWriteRequest<'_>,
    ) -> Result<(SyncRead, bool), SyncError> {
        let merged = self.file.write(|db| {
            let generation = begun(db, user)?;
            if write.generation != generation {
                return Err(SyncError::Conflict.into());
            }
            db.execute(
                "INSERT OR IGNORE INTO collections VALUES (?, ?, 0, 0)",
                [user, collection],
            )?;
            // Deletions older than the retention go, and the floor says up to where.
            let oldest = moment(write.now.saturating_sub(self.retention));
            let expired =
                "FROM items WHERE user = ? AND collection = ? AND deleted = 1 AND kept < ?";
            let dropped: Option<i64> = db.query_row(
                &format!("SELECT MAX(rev) {expired}"),
                [user, collection, &oldest],
                |row| row.get(0),
            )?;
            if let Some(dropped) = dropped {
                db.execute(&format!("DELETE {expired}"), [user, collection, &oldest])?;
                db.execute(
                    "UPDATE collections SET floor = MAX(floor, ?) WHERE user = ? AND name = ?",
                    params![dropped, user, collection],
                )?;
            }
            let (before, _) = collection_of(db, user, collection)?;
            if let Some(wanted) = write.if_match
                && wanted.trim() != format!("\"{generation}-{before}\"")
            {
                return Err(SyncError::Precondition.into());
            }
            let known: HashSet<String> = db
                .prepare("SELECT key FROM items WHERE user = ? AND collection = ?")?
                .query_map([user, collection], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            // Deletions count too, as in `MemorySync`.
            let fresh = write.items.iter().filter(|i| !known.contains(&i.key));
            if known.len() + fresh.count() > self.limit {
                return Err(SyncError::TooLarge.into());
            }
            let mut rev = before;
            let mut items = Vec::with_capacity(write.items.len());
            let mut have = db.prepare(&format!("{ITEMS} AND key = ?"))?;
            for sent in write.items {
                let have = have
                    .query_row([user, collection, &sent.key], item_of)
                    .optional()?;
                let (kept, replaced) = sync_merge(have.as_ref(), sent, write.now, write.skew)?;
                if !replaced {
                    items.push(kept);
                    continue;
                }
                rev += 1;
                let deleted = kept.is_deleted();
                db.execute(
                    "INSERT INTO items (user, collection, key, updated, value, deleted, rev, \
                     kept) VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
                     ON CONFLICT(user, collection, key) DO UPDATE SET \
                     updated = excluded.updated, value = excluded.value, \
                     deleted = excluded.deleted, rev = excluded.rev, kept = excluded.kept",
                    params![
                        user,
                        collection,
                        kept.key,
                        kept.updated,
                        to_json(kept.value.as_ref())?,
                        deleted,
                        rev,
                        moment(write.now)
                    ],
                )?;
                items.push(item(kept.key, kept.updated, kept.value, deleted, rev));
            }
            db.execute(
                "UPDATE collections SET rev = ? WHERE user = ? AND name = ?",
                params![rev, user, collection],
            )?;
            let read = SyncRead {
                generation,
                rev,
                items,
            };
            Ok((read, rev != before))
        });
        merged.map_err(refusal)
    }

    fn erase(&self, user: &str, collection: Option<&str>) -> Result<String, StoreError> {
        self.file.erasing(|db| {
            for (table, name) in [("items", "collection"), ("collections", "name")] {
                db.execute(
                    &format!("DELETE FROM {table} WHERE user = ?1 AND (?2 IS NULL OR {name} = ?2)"),
                    params![user, collection],
                )?;
            }
            db.execute("DELETE FROM accounts WHERE user = ?", [user])?;
            Ok(begun(db, user)?)
        })
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.file.erasing(|db| {
            for table in ["items", "collections", "accounts"] {
                db.execute(&format!("DELETE FROM {table} WHERE user = ?"), [user])?;
            }
            Ok(())
        })
    }
}
