//! Stores in a `SQLite` file (feature `sqlite`): what [`MemoryActivity`] and
//! [`MemoryMessages`] keep, surviving a restart. The files are those of the
//! Python and TypeScript stores: a server may be written again in another
//! language and keep its own.
//!
//! A file is created readable by its owner alone (on Unix), and carries the
//! schema it was written with (`user_version`): one of a newer version is
//! refused ([`StoreSchemaError`]) and left as it is.
//!
//! [`MemoryActivity`]: super::MemoryActivity
//! [`MemoryMessages`]: super::MemoryMessages

use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};

use super::activity::{ACTIVITY_LIMIT, ActivityStore, StoredActivity};
use super::auth::StoreError;
use super::messages::{MessageStore, StoredMessage, Subject};
use super::time::{format_rfc3339, parse_rfc3339};

/// The file was written by a newer version, whose schema this one does not
/// know: it is left as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoreSchemaError {
    /// What the file keeps: `activity` or `messages`.
    pub what: &'static str,
    /// The file's schema.
    pub found: i64,
    /// The newest schema this version knows.
    pub known: i64,
}

impl std::fmt::Display for StoreSchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "this {} file is of schema {}, newer than the {} this version knows: it is left as it is",
            self.what, self.found, self.known
        )
    }
}

impl std::error::Error for StoreSchemaError {}

/// Makes the file when it is not there, readable by its owner alone; a link in
/// its place is refused: `SQLite` would open, or create, what it points to.
fn create_private(path: &Path) -> Result<(), StoreError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true); // which follows no link
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            if path.symlink_metadata()?.is_symlink() {
                return Err(format!(
                    "{} is a link: a store's file is not opened through one",
                    path.display()
                )
                .into());
            }
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

/// Turns the write-ahead log on. `SQLite` refuses at once, whatever the busy
/// timeout, when another connection turns it on or makes its tables at the same
/// moment: it is tried again, for 5 seconds as the timeout.
fn write_ahead(db: &Connection) -> rusqlite::Result<()> {
    let mut tries = 0;
    loop {
        match db.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(())) {
            Err(error)
                if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy)
                    && tries < 500 =>
            {
                tries += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            done => return done,
        }
    }
}

/// One file of a store: one connection, under a lock.
#[derive(Debug)]
struct SqliteFile {
    db: Mutex<Connection>,
}

impl SqliteFile {
    /// Opens `path`, and makes the tables of `schema` in a file that has none.
    fn open(
        path: &Path,
        what: &'static str,
        schema: i64,
        tables: &str,
    ) -> Result<Self, StoreError> {
        create_private(path)?;
        let mut db = Connection::open(path)?;
        let version =
            |db: &Connection| db.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0));
        let check = |found: i64| {
            if found > schema {
                return Err(StoreSchemaError {
                    what,
                    found,
                    known: schema,
                });
            }
            Ok(())
        };
        check(version(&db)?)?;
        db.busy_timeout(Duration::from_secs(5))?;
        write_ahead(&db)?;
        // In WAL, NORMAL syncs at checkpoints, not at each commit: a crash may lose the
        // last commits but never corrupts the file.
        db.execute_batch("PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON")?;
        let change = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Read again under the lock: another process may just have made the tables.
        let found = version(&change)?;
        check(found)?;
        if found == 0 {
            change.execute_batch(tables)?;
            change.pragma_update(None, "user_version", schema)?;
        }
        change.commit()?;
        Ok(Self { db: Mutex::new(db) })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Everything `change` does, or nothing: a write transaction taken at once.
    fn write<T>(
        &self,
        change: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut db = self.lock();
        let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let done = change(&transaction)?;
        transaction.commit()?;
        Ok(done)
    }
}

/// A time as the files keep it, in RFC 3339, to Unix seconds.
fn seconds(row: &Row<'_>, at: usize) -> rusqlite::Result<i64> {
    let text: String = row.get(at)?;
    parse_rfc3339(&text).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            at,
            rusqlite::types::Type::Text,
            format!("{text:?} is not a time").into(),
        )
    })
}

const ACTIVITY_SCHEMA: i64 = 1;

const ACTIVITY_TABLES: &str = "
CREATE TABLE activity (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL,
    user TEXT NOT NULL,
    kind TEXT NOT NULL,
    time TEXT NOT NULL,
    device TEXT NOT NULL,
    device_id TEXT NOT NULL,
    platform TEXT,
    title_id TEXT,
    homebrew TEXT,
    name TEXT
);
CREATE INDEX activity_by_user ON activity(user, seq);
CREATE INDEX activity_by_time ON activity(time)
";

/// An [`ActivityStore`] in a `SQLite` file, safe from several threads and
/// processes. Give it to [`Options::activity`](super::Options::activity).
#[derive(Debug)]
pub struct SqliteActivity {
    file: SqliteFile,
}

impl SqliteActivity {
    /// Opens the file at `path`, made when it is not there.
    ///
    /// # Errors
    ///
    /// When it cannot be opened, is a link, or was written by a newer version
    /// (a [`StoreSchemaError`]).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Ok(Self {
            file: SqliteFile::open(path.as_ref(), "activity", ACTIVITY_SCHEMA, ACTIVITY_TABLES)?,
        })
    }
}

fn activity_of(row: &Row<'_>) -> rusqlite::Result<StoredActivity> {
    Ok(StoredActivity {
        id: row.get(0)?,
        user: row.get(1)?,
        kind: row.get(2)?,
        time: seconds(row, 3)?,
        device: row.get(4)?,
        device_id: row.get(5)?,
        platform: row.get(6)?,
        title_id: row.get(7)?,
        homebrew: row.get(8)?,
        name: row.get(9)?,
        seq: row.get(10)?,
    })
}

impl ActivityStore for SqliteActivity {
    fn add(&self, item: StoredActivity, since: i64) -> Result<bool, StoreError> {
        self.file.write(|db| {
            if item.kind == "download" {
                let same = db
                    .query_row(
                        "SELECT 1 FROM activity WHERE user = ? AND kind = 'download' AND time > ? \
                         AND device_id = ? AND platform IS ? AND title_id IS ? AND homebrew IS ?",
                        params![
                            item.user,
                            format_rfc3339(since),
                            item.device_id,
                            item.platform,
                            item.title_id,
                            item.homebrew
                        ],
                        |_| Ok(()),
                    )
                    .optional()?;
                if same.is_some() {
                    return Ok(false);
                }
            }
            db.execute(
                "INSERT INTO activity (id, user, kind, time, device, device_id, platform, \
                 title_id, homebrew, name) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    item.id,
                    item.user,
                    item.kind,
                    format_rfc3339(item.time),
                    item.device,
                    item.device_id,
                    item.platform,
                    item.title_id,
                    item.homebrew,
                    item.name
                ],
            )?;
            db.execute(
                "DELETE FROM activity WHERE user = ?1 AND seq <= (SELECT seq FROM activity \
                 WHERE user = ?1 ORDER BY seq DESC LIMIT 1 OFFSET ?2)",
                params![item.user, i64::try_from(ACTIVITY_LIMIT)?],
            )?;
            Ok(true)
        })
    }

    fn activity(&self, user: &str, since: i64) -> Result<Vec<StoredActivity>, StoreError> {
        let db = self.file.lock();
        let mut found = db.prepare(
            "SELECT id, user, kind, time, device, device_id, platform, title_id, homebrew, name, \
             seq FROM activity WHERE user = ? AND time > ? ORDER BY seq DESC",
        )?;
        let items = found.query_map(params![user, format_rfc3339(since)], activity_of)?;
        Ok(items.collect::<rusqlite::Result<_>>()?)
    }

    fn purge(&self, until: i64) -> Result<(), StoreError> {
        self.file.write(|db| {
            db.execute(
                "DELETE FROM activity WHERE time <= ?",
                [format_rfc3339(until)],
            )?;
            Ok(())
        })
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.file.write(|db| {
            db.execute("DELETE FROM activity WHERE user = ?", [user])?;
            Ok(())
        })
    }
}

const MESSAGES_SCHEMA: i64 = 1;

const MESSAGES_TABLES: &str = "
CREATE TABLE messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    sender TEXT NOT NULL,
    by TEXT NOT NULL,
    user TEXT,
    client_id TEXT NOT NULL,
    created TEXT NOT NULL,
    body TEXT NOT NULL,
    language TEXT,
    reply_to TEXT,
    subject_kind TEXT,
    subject_platform TEXT,
    subject_ident TEXT,
    level TEXT,
    expires TEXT,
    author TEXT,
    device TEXT,
    hidden INTEGER NOT NULL DEFAULT 0,
    UNIQUE (sender, by, client_id)
);
CREATE INDEX messages_by_user ON messages(user, seq);
CREATE TABLE message_to (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE INDEX message_to_by_user ON message_to(user);
CREATE TABLE message_read (user TEXT PRIMARY KEY, seq INTEGER NOT NULL)
";

/// A [`MessageStore`] in a `SQLite` file, safe from several threads of one
/// process. Give it to [`Options::messages`](super::Options::messages).
#[derive(Debug)]
pub struct SqliteMessages {
    file: SqliteFile,
}

impl SqliteMessages {
    /// Opens the file at `path`, made when it is not there.
    ///
    /// # Errors
    ///
    /// When it cannot be opened, is a link, or was written by a newer version
    /// (a [`StoreSchemaError`]).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Ok(Self {
            file: SqliteFile::open(path.as_ref(), "messages", MESSAGES_SCHEMA, MESSAGES_TABLES)?,
        })
    }
}

fn message_of(row: &Row<'_>) -> rusqlite::Result<StoredMessage> {
    let subject = match (row.get(9)?, row.get(10)?, row.get(11)?) {
        (Some(kind), Some(platform), Some(ident)) => Some(Subject {
            kind,
            platform,
            ident,
        }),
        _ => None,
    };
    let expires = match row.get_ref(13)? {
        rusqlite::types::ValueRef::Null => None,
        _ => Some(seconds(row, 13)?),
    };
    Ok(StoredMessage {
        id: row.get(0)?,
        sender: row.get(1)?,
        by: row.get(2)?,
        user: row.get(3)?,
        client_id: row.get(4)?,
        created: seconds(row, 5)?,
        body: row.get(6)?,
        language: row.get(7)?,
        reply_to: row.get(8)?,
        subject,
        level: row.get(12)?,
        expires,
        author: row.get(14)?,
        device: row.get(15)?,
        seq: row.get(16)?,
    })
}

/// The messages `m` that `filter` keeps, the oldest first.
fn select(
    db: &Connection,
    filter: &str,
    args: impl rusqlite::Params,
) -> Result<Vec<StoredMessage>, StoreError> {
    let mut found = db.prepare(&format!(
        "SELECT id, sender, by, user, client_id, created, body, language, reply_to, \
         subject_kind, subject_platform, subject_ident, level, expires, author, device, seq \
         FROM messages m WHERE {filter} ORDER BY seq"
    ))?;
    let messages = found.query_map(args, message_of)?;
    Ok(messages.collect::<rusqlite::Result<_>>()?)
}

fn sent(
    db: &Connection,
    sender: &str,
    by: &str,
    client_id: &str,
) -> Result<Option<StoredMessage>, StoreError> {
    let found = select(
        db,
        "sender = ? AND by = ? AND client_id = ?",
        [sender, by, client_id],
    )?;
    Ok(found.into_iter().next())
}

fn read_by(db: &Connection, user: &str) -> Result<i64, StoreError> {
    let seq = db
        .query_row(
            "SELECT seq FROM message_read WHERE user = ?",
            [user],
            |row| row.get(0),
        )
        .optional()?;
    Ok(seq.unwrap_or(0))
}

impl MessageStore for SqliteMessages {
    fn add(&self, mut message: StoredMessage, to: &[String]) -> Result<StoredMessage, StoreError> {
        self.file.write(|db| {
            if let Some(old) = sent(db, &message.sender, &message.by, &message.client_id)? {
                return Ok(old);
            }
            let subject = message.subject.as_ref();
            db.execute(
                "INSERT INTO messages (id, sender, by, user, client_id, created, body, language, \
                 reply_to, subject_kind, subject_platform, subject_ident, level, expires, author, \
                 device) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    message.id,
                    message.sender,
                    message.by,
                    message.user,
                    message.client_id,
                    format_rfc3339(message.created),
                    message.body,
                    message.language,
                    message.reply_to,
                    subject.map(|s| &s.kind),
                    subject.map(|s| &s.platform),
                    subject.map(|s| &s.ident),
                    message.level,
                    message.expires.map(format_rfc3339),
                    message.author,
                    message.device
                ],
            )?;
            message.seq = db.last_insert_rowid();
            if message.user.is_none() {
                let mut reach = db.prepare("INSERT OR IGNORE INTO message_to VALUES (?, ?)")?;
                for user in to {
                    reach.execute([&message.id, user])?;
                }
            }
            Ok(message)
        })
    }

    fn find(
        &self,
        sender: &str,
        by: &str,
        client_id: &str,
    ) -> Result<Option<StoredMessage>, StoreError> {
        sent(&self.file.lock(), sender, by, client_id)
    }

    fn view(&self, user: &str) -> Result<Vec<StoredMessage>, StoreError> {
        select(
            &self.file.lock(),
            "(user = ?1 AND NOT hidden) OR (user IS NULL AND EXISTS \
             (SELECT 1 FROM message_to t WHERE t.message = m.id AND t.user = ?1))",
            [user],
        )
    }

    fn every(&self, user: Option<&str>) -> Result<Vec<StoredMessage>, StoreError> {
        let db = self.file.lock();
        match user {
            None => select(&db, "1", []),
            Some(user) => select(&db, "user = ?", [user]),
        }
    }

    fn read_up_to(&self, user: &str) -> Result<i64, StoreError> {
        read_by(&self.file.lock(), user)
    }

    fn mark_read(&self, user: &str, seq: i64) -> Result<bool, StoreError> {
        self.file.write(|db| {
            if seq <= read_by(db, user)? {
                return Ok(false);
            }
            db.execute(
                "INSERT INTO message_read VALUES (?, ?) \
                 ON CONFLICT(user) DO UPDATE SET seq = excluded.seq",
                params![user, seq],
            )?;
            Ok(true)
        })
    }

    fn hide(&self, user: &str, id: &str) -> Result<(), StoreError> {
        self.file.write(|db| {
            db.execute(
                "UPDATE messages SET hidden = 1 WHERE id = ? AND user = ?",
                [id, user],
            )?;
            db.execute(
                "DELETE FROM message_to WHERE message = ? AND user = ?",
                [id, user],
            )?;
            Ok(())
        })
    }

    fn trim(&self, user: Option<&str>, kept: usize) -> Result<(), StoreError> {
        self.file.write(|db| {
            db.execute(
                "DELETE FROM messages WHERE user IS ?1 AND seq <= (SELECT seq FROM messages \
                 WHERE user IS ?1 ORDER BY seq DESC LIMIT 1 OFFSET ?2)",
                params![user, i64::try_from(kept)?],
            )?;
            Ok(())
        })
    }

    fn purge(&self, until: i64, now: i64) -> Result<(), StoreError> {
        self.file.write(|db| {
            db.execute(
                "DELETE FROM messages WHERE created <= ? OR expires <= ?",
                [format_rfc3339(until), format_rfc3339(now)],
            )?;
            Ok(())
        })
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.file.write(|db| {
            for table in ["messages", "message_to", "message_read"] {
                db.execute(&format!("DELETE FROM {table} WHERE user = ?"), [user])?;
            }
            Ok(())
        })
    }
}
