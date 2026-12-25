//! What a server signed for when it is away (SPEC.md § 27) in a `SQLite` file.

use std::path::Path;
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, params};

use super::auth::StoreError;
use super::offline::{OfflineState, OfflineStore, OfflineWork, StoredCard, StoredPermit};
use super::sqlite::SqliteFile;
use crate::bytes::{from_hex, to_hex};
use crate::offline::Withdrawn;

const SCHEMA: i64 = 1;

const TABLES: &str = "
CREATE TABLE permits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device TEXT NOT NULL,
    platform TEXT,
    key TEXT NOT NULL,
    iat INTEGER NOT NULL,
    exp INTEGER NOT NULL,
    root TEXT NOT NULL
);
CREATE INDEX permits_by_root ON permits(root);
CREATE TABLE lists (
    root TEXT NOT NULL PRIMARY KEY,
    files BLOB NOT NULL
);
CREATE TABLE withdrawn (
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (kind, name)
);
CREATE TABLE changed (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    at INTEGER NOT NULL
);
CREATE TABLE cards (
    peer TEXT NOT NULL PRIMARY KEY,
    device TEXT NOT NULL,
    exp INTEGER NOT NULL
);
CREATE TABLE accounts (
    user TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
)
";

/// An [`OfflineStore`] in a `SQLite` file, safe from several threads and
/// processes: give it to [`OfflineOptions::new`](super::OfflineOptions::new).
/// Each of its changes reaches the disk: a permit that a power cut made the
/// server forget would never be withdrawn.
#[derive(Debug)]
pub struct SqliteOffline {
    file: SqliteFile,
}

impl SqliteOffline {
    /// Opens the file at `path`, made when it is not there.
    ///
    /// # Errors
    ///
    /// When it cannot be opened, is a link, or was written by a newer version
    /// (a [`StoreSchemaError`](super::StoreSchemaError)).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let file = SqliteFile::open(path.as_ref(), "offline", SCHEMA, TABLES, "")?;
        file.lock().execute_batch("PRAGMA synchronous = FULL")?;
        Ok(Self { file })
    }
}

impl OfflineStore for SqliteOffline {
    fn changing(&self, work: &mut OfflineWork<'_>) -> Result<(), StoreError> {
        self.file.write(|db| work(&mut State { db }))
    }
}

/// What the file holds, inside a transaction.
struct State<'a> {
    db: &'a Connection,
}

impl State<'_> {
    fn changed(&self, at: i64) -> Result<(), StoreError> {
        self.db.execute(
            "INSERT OR REPLACE INTO changed (one, at) VALUES (1, ?)",
            [at],
        )?;
        Ok(())
    }
}

impl OfflineState for State<'_> {
    fn permits(&mut self) -> Result<Vec<StoredPermit>, StoreError> {
        let mut found = self
            .db
            .prepare("SELECT id, device, platform, key, iat, exp, root FROM permits ORDER BY id")?;
        let permits = found.query_map([], |row| {
            Ok(StoredPermit {
                id: row.get(0)?,
                device: row.get(1)?,
                platform: row.get(2)?,
                key: row.get(3)?,
                iat: row.get(4)?,
                exp: row.get(5)?,
                root: row.get(6)?,
            })
        })?;
        Ok(permits.collect::<rusqlite::Result<_>>()?)
    }

    fn files(&mut self, root: &str) -> Result<Arc<[String]>, StoreError> {
        let raw: Option<Vec<u8>> = self
            .db
            .query_row("SELECT files FROM lists WHERE root = ?", [root], |row| {
                row.get(0)
            })
            .optional()?;
        Ok(raw.unwrap_or_default().chunks(32).map(to_hex).collect())
    }

    fn add(&mut self, permit: &StoredPermit, files: &Arc<[String]>) -> Result<(), StoreError> {
        let raw = from_hex(&files.concat()).ok_or("a list is of SHA-256 in hex")?;
        self.db.execute(
            "INSERT OR IGNORE INTO lists (root, files) VALUES (?, ?)",
            params![permit.root, raw],
        )?;
        self.db.execute(
            "INSERT INTO permits (device, platform, key, iat, exp, root) VALUES (?, ?, ?, ?, ?, ?)",
            params![
                permit.device,
                permit.platform,
                permit.key,
                permit.iat,
                permit.exp,
                permit.root
            ],
        )?;
        Ok(())
    }

    fn drop_permit(&mut self, permit: &StoredPermit) -> Result<(), StoreError> {
        self.db
            .execute("DELETE FROM permits WHERE id = ?", [permit.id])?;
        self.db.execute(
            "DELETE FROM lists WHERE root = ?1 \
             AND NOT EXISTS (SELECT 1 FROM permits WHERE root = ?1)",
            [&permit.root],
        )?;
        Ok(())
    }

    fn withdrawn_at(&mut self) -> Result<i64, StoreError> {
        let at = self
            .db
            .query_row("SELECT at FROM changed", [], |row| row.get(0))
            .optional()?;
        Ok(at.unwrap_or(0))
    }

    fn withdrawn(&mut self) -> Result<Withdrawn, StoreError> {
        let mut out = Withdrawn {
            iat: self.withdrawn_at()?,
            ..Withdrawn::default()
        };
        let mut found = self
            .db
            .prepare("SELECT kind = 'key', name, at FROM withdrawn")?;
        let mut rows = found.query([])?;
        while let Some(row) = rows.next()? {
            let of_a_key: bool = row.get(0)?;
            let entries = if of_a_key {
                &mut out.keys
            } else {
                &mut out.files
            };
            entries.insert(row.get(1)?, row.get(2)?);
        }
        Ok(out)
    }

    fn withdraw(&mut self, entries: &Withdrawn) -> Result<(), StoreError> {
        let mut put = self.db.prepare(
            "INSERT INTO withdrawn (kind, name, at) VALUES (?, ?, ?) \
             ON CONFLICT(kind, name) DO UPDATE SET at = max(at, excluded.at)",
        )?;
        for (kind, entries) in [("key", &entries.keys), ("file", &entries.files)] {
            for (name, at) in entries {
                put.execute(params![kind, name, at])?;
            }
        }
        self.changed(entries.iat)
    }

    fn forget_withdrawn(&mut self, iat: i64, before: i64) -> Result<bool, StoreError> {
        let fewer = self
            .db
            .execute("DELETE FROM withdrawn WHERE at < ?", [before])?
            > 0;
        if fewer {
            self.changed(iat)?;
        }
        Ok(fewer)
    }

    fn cards(&mut self) -> Result<Vec<StoredCard>, StoreError> {
        let mut found = self
            .db
            .prepare("SELECT peer, device, exp FROM cards ORDER BY peer")?;
        let cards = found.query_map([], |row| {
            Ok(StoredCard {
                peer: row.get(0)?,
                device: row.get(1)?,
                exp: row.get(2)?,
            })
        })?;
        Ok(cards.collect::<rusqlite::Result<_>>()?)
    }

    fn keep_card(&mut self, card: &StoredCard) -> Result<(), StoreError> {
        self.db.execute(
            "INSERT OR REPLACE INTO cards (peer, device, exp) VALUES (?, ?, ?)",
            params![card.peer, card.device, card.exp],
        )?;
        Ok(())
    }

    fn drop_card(&mut self, peer: &str) -> Result<(), StoreError> {
        self.db
            .execute("DELETE FROM cards WHERE peer = ?", [peer])?;
        Ok(())
    }

    fn account(&mut self, user: &str, fresh: &str) -> Result<String, StoreError> {
        self.db.execute(
            "INSERT OR IGNORE INTO accounts (user, value) VALUES (?, ?)",
            [user, fresh],
        )?;
        let value = "SELECT value FROM accounts WHERE user = ?";
        Ok(self.db.query_row(value, [user], |row| row.get(0))?)
    }

    fn forget_account(&mut self, user: &str) -> Result<(), StoreError> {
        self.db
            .execute("DELETE FROM accounts WHERE user = ?", [user])?;
        Ok(())
    }
}
