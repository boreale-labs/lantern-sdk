//! Stores in a `SQLite` file (feature `sqlite`): what [`MemoryActivity`],
//! [`MemoryMessages`] and [`MemoryTelemetry`] keep, surviving a restart, and the file that the
//! stores of the modules beside share. The files are those of the
//! Python and TypeScript stores: a server may be written again in another
//! language and keep its own.
//!
//! A file is created readable by its owner alone (on Unix), and carries the
//! schema it was written with (`user_version`): one of a newer version is
//! refused ([`StoreSchemaError`]) and left as it is.
//!
//! [`MemoryActivity`]: super::MemoryActivity
//! [`MemoryMessages`]: super::MemoryMessages
//! [`MemoryTelemetry`]: super::MemoryTelemetry

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::activity::{ACTIVITY_LIMIT, ActivityStore, StoredActivity};
use super::auth::StoreError;
use super::messages::{
    MessageStore, NoSuchImage, Recipient, StoredImage, StoredMessage, Subject, Target,
};
use super::telemetry::{StoredTelemetry, TelemetryHistory, TelemetryKey, TelemetryStore};
use super::time::{format_rfc3339, parse_rfc3339};

/// The file was written by a newer version, whose schema this one does not
/// know: it is left as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoreSchemaError {
    /// What the file keeps: `accounts`, `activity`, `events`, `journal`, `messages`,
    /// `groups`, `offline`, `requests`, `sync` or `telemetry`.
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
pub(super) struct SqliteFile {
    db: Mutex<Connection>,
}

impl SqliteFile {
    /// Opens `path`, and makes the tables of `schema` in a file that has none,
    /// then those `added` since, which it may already have.
    pub(super) fn open(
        path: &Path,
        what: &'static str,
        schema: i64,
        tables: &str,
        added: &str,
    ) -> Result<Self, StoreError> {
        Self::open_from(path, what, schema, tables, |db, _| {
            Ok(db.execute_batch(added)?)
        })
    }

    /// As [`SqliteFile::open`], `upgrade` bringing the file up from the schema it had, which it
    /// is given (`schema` for a file just made).
    pub(super) fn open_from(
        path: &Path,
        what: &'static str,
        schema: i64,
        tables: &str,
        upgrade: impl FnOnce(&Connection, i64) -> Result<(), StoreError>,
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
        // What is erased is overwritten, not only left out.
        db.query_row("PRAGMA secure_delete = ON", [], |_| Ok(()))?;
        let change = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Read again under the lock: another process may just have made the tables.
        let found = version(&change)?;
        check(found)?;
        if found == 0 {
            change.execute_batch(tables)?;
        }
        upgrade(&change, if found == 0 { schema } else { found })?;
        if found != schema {
            change.pragma_update(None, "user_version", schema)?;
        }
        change.commit()?;
        Ok(Self { db: Mutex::new(db) })
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Everything `change` does, or nothing: a write transaction taken at once.
    pub(super) fn write<T>(
        &self,
        change: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut db = self.lock();
        let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let done = change(&transaction)?;
        transaction.commit()?;
        Ok(done)
    }

    /// A change, then the write-ahead log emptied, so that what was erased leaves
    /// it too; another connection that reads puts it off, no more.
    pub(super) fn erasing<T>(
        &self,
        change: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let done = self.write(change)?;
        self.lock()
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(done)
    }

    /// Several reads of one state of the file, which waits for no writer.
    pub(super) fn read<T>(
        &self,
        look: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut db = self.lock();
        let snapshot = db.transaction()?; // rolled back: it wrote nothing
        look(&snapshot)
    }
}

/// A time that may be absent.
pub(super) fn seconds_or_none(row: &Row<'_>, at: usize) -> rusqlite::Result<Option<i64>> {
    match row.get_ref(at)? {
        rusqlite::types::ValueRef::Null => Ok(None),
        _ => seconds(row, at).map(Some),
    }
}

/// What a column keeps as JSON.
pub(super) fn from_json<T: DeserializeOwned>(
    row: &Row<'_>,
    at: usize,
) -> rusqlite::Result<Option<T>> {
    let text: Option<String> = row.get(at)?;
    text.map(|text| {
        serde_json::from_str(&text).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(at, rusqlite::types::Type::Text, error.into())
        })
    })
    .transpose()
}

pub(super) fn to_json<T: Serialize>(value: Option<&T>) -> Result<Option<String>, StoreError> {
    Ok(value.map(serde_json::to_string).transpose()?)
}

/// A time as the files keep it, in RFC 3339, to Unix seconds.
pub(super) fn seconds(row: &Row<'_>, at: usize) -> rusqlite::Result<i64> {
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
            file: SqliteFile::open(
                path.as_ref(),
                "activity",
                ACTIVITY_SCHEMA,
                ACTIVITY_TABLES,
                "",
            )?,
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
        self.file.erasing(|db| {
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

/// What came after the tables above, with the messages that hold more than a
/// text, the last with those chosen by telemetry. They are made when they are not there, and the schema stays: a version
/// that does not know them opens the file as before, reads the texts, and what
/// hangs on a message goes with it.
const MESSAGES_ADDED: &str = "
CREATE TABLE IF NOT EXISTS message_parts (
    message TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    display TEXT,
    rich TEXT,
    image TEXT,
    actions TEXT
);
CREATE TABLE IF NOT EXISTS message_removed (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_answers (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    choice TEXT NOT NULL,
    time TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_seen (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    time TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_views (user TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS message_images (
    sha256 TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    size INTEGER NOT NULL,
    added TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    data BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS message_targets (
    message TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    targets TEXT NOT NULL
)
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
            file: SqliteFile::open(
                path.as_ref(),
                "messages",
                MESSAGES_SCHEMA,
                MESSAGES_TABLES,
                MESSAGES_ADDED,
            )?,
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
        expires: seconds_or_none(row, 13)?,
        author: row.get(14)?,
        device: row.get(15)?,
        seq: row.get(16)?,
        display: row.get(17)?,
        rich: from_json(row, 18)?,
        image: row.get(19)?,
        actions: from_json(row, 20)?,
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
         subject_kind, subject_platform, subject_ident, level, expires, author, device, seq, \
         p.display, p.rich, p.image, p.actions \
         FROM messages m LEFT JOIN message_parts p ON p.message = m.id WHERE {filter} ORDER BY seq"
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

/// Whether an account says which messages it saw.
fn shares(db: &Connection, user: &str) -> Result<bool, StoreError> {
    let found = db
        .query_row("SELECT 1 FROM message_views WHERE user = ?", [user], |_| {
            Ok(())
        })
        .optional()?;
    Ok(found.is_some())
}

/// The targets of the messages of an account, or of everyone's, by their id.
fn targets_of(
    db: &Connection,
    user: Option<&str>,
) -> Result<HashMap<String, Vec<Target>>, StoreError> {
    let mut found = db.prepare(
        "SELECT t.message, t.targets FROM message_targets t JOIN messages m ON m.id = t.message \
         WHERE ?1 IS NULL OR m.user = ?1",
    )?;
    let targets = found.query_map([user], |row| {
        Ok((row.get(0)?, from_json(row, 1)?.unwrap_or_default()))
    })?;
    Ok(targets.collect::<rusqlite::Result<_>>()?)
}

impl MessageStore for SqliteMessages {
    fn add(
        &self,
        mut message: StoredMessage,
        to: &[String],
        targets: Option<&[Target]>,
    ) -> Result<StoredMessage, StoreError> {
        self.file.write(|db| {
            if let Some(old) = sent(db, &message.sender, &message.by, &message.client_id)? {
                return Ok(old);
            }
            if let Some(image) = &message.image {
                let used = "UPDATE message_images SET used = 1 WHERE sha256 = ?";
                if db.execute(used, [image])? == 0 {
                    return Err(NoSuchImage.into());
                }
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
            let rich = to_json(message.rich.as_ref())?;
            let actions = to_json(message.actions.as_ref())?;
            let parts = [&message.display, &rich, &message.image, &actions];
            if parts.iter().any(|part| part.is_some()) {
                let [display, rich, image, actions] = parts;
                db.execute(
                    "INSERT INTO message_parts VALUES (?, ?, ?, ?, ?)",
                    params![message.id, display, rich, image, actions],
                )?;
            }
            if let Some(targets) = to_json(targets.as_ref())? {
                db.execute(
                    "INSERT INTO message_targets VALUES (?, ?)",
                    [&message.id, &targets],
                )?;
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
            let reached = db.execute(
                "DELETE FROM message_to WHERE message = ? AND user = ?",
                [id, user],
            )?;
            if reached > 0 {
                db.execute("INSERT INTO message_removed VALUES (?, ?)", [id, user])?;
            }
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
        self.file.erasing(|db| {
            for table in [
                "messages",
                "message_to",
                "message_read",
                "message_removed",
                "message_answers",
                "message_seen",
                "message_views",
            ] {
                db.execute(&format!("DELETE FROM {table} WHERE user = ?"), [user])?;
            }
            Ok(())
        })
    }

    fn answer(&self, user: &str, id: &str, choice: &str, time: i64) -> Result<bool, StoreError> {
        self.file.write(|db| {
            let changed = db.execute(
                "INSERT INTO message_answers SELECT id, ?, ?, ? FROM messages WHERE id = ? \
                 ON CONFLICT(message, user) DO UPDATE SET choice = excluded.choice, \
                 time = excluded.time WHERE choice != excluded.choice",
                params![user, choice, format_rfc3339(time), id],
            )?;
            Ok(changed > 0)
        })
    }

    fn answers(&self, user: &str) -> Result<HashMap<String, String>, StoreError> {
        let db = self.file.lock();
        let mut found = db.prepare("SELECT message, choice FROM message_answers WHERE user = ?")?;
        let answers = found.query_map([user], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(answers.collect::<rusqlite::Result<_>>()?)
    }

    fn share_views(&self, user: &str, share: bool) -> Result<(), StoreError> {
        self.file.write(|db| {
            if share {
                db.execute("INSERT OR IGNORE INTO message_views VALUES (?)", [user])?;
            } else {
                db.execute("DELETE FROM message_views WHERE user = ?", [user])?;
                db.execute("DELETE FROM message_seen WHERE user = ?", [user])?;
            }
            Ok(())
        })
    }

    fn shares_views(&self, user: &str) -> Result<bool, StoreError> {
        shares(&self.file.lock(), user)
    }

    fn stop_views(&self) -> Result<(), StoreError> {
        self.file.write(|db| {
            db.execute("DELETE FROM message_views", [])?;
            db.execute("DELETE FROM message_seen", [])?;
            Ok(())
        })
    }

    fn saw(&self, user: &str, ids: &[String], time: i64) -> Result<(), StoreError> {
        self.file.write(|db| {
            if !shares(db, user)? {
                return Ok(());
            }
            let mut saw = db.prepare(
                "INSERT INTO message_seen SELECT id, ?, ? FROM messages WHERE id = ? \
                 ON CONFLICT(message, user) DO NOTHING",
            )?;
            for id in ids {
                saw.execute(params![user, format_rfc3339(time), id])?;
            }
            Ok(())
        })
    }

    fn recipients(&self, id: &str) -> Result<Vec<Recipient>, StoreError> {
        let db = self.file.lock();
        let mut found = db.prepare(
            "SELECT u.user, v.user IS NOT NULL, s.time, a.choice, a.time FROM (\
             SELECT user FROM messages WHERE id = ?1 AND user IS NOT NULL UNION \
             SELECT user FROM message_to WHERE message = ?1 UNION \
             SELECT user FROM message_removed WHERE message = ?1) u \
             LEFT JOIN message_views v ON v.user = u.user \
             LEFT JOIN message_seen s ON s.message = ?1 AND s.user = u.user \
             LEFT JOIN message_answers a ON a.message = ?1 AND a.user = u.user ORDER BY u.user",
        )?;
        let recipients = found.query_map([id], |row| {
            Ok(Recipient {
                user: row.get(0)?,
                views: row.get(1)?,
                seen: seconds_or_none(row, 2)?,
                choice: row.get(3)?,
                answered: seconds_or_none(row, 4)?,
            })
        })?;
        Ok(recipients.collect::<rusqlite::Result<_>>()?)
    }

    fn targets(&self, user: Option<&str>) -> Result<HashMap<String, Vec<Target>>, StoreError> {
        targets_of(&self.file.lock(), user)
    }

    fn untarget(&self, key: Option<&TelemetryKey>) -> Result<(), StoreError> {
        self.file.write(|db| {
            for (id, mut targets) in targets_of(db, key.map(|k| k.user.as_str()))? {
                let before = targets.len();
                targets.retain(|t| key.is_some_and(|k| !t.is_of(k)));
                if targets.len() != before {
                    db.execute(
                        "UPDATE message_targets SET targets = ? WHERE message = ?",
                        [serde_json::to_string(&targets)?, id],
                    )?;
                }
            }
            Ok(())
        })
    }

    fn keep_image(&self, image: &StoredImage, data: &[u8], time: i64) -> Result<(), StoreError> {
        self.file.write(|db| {
            db.execute(
                "INSERT INTO message_images (sha256, type, width, height, size, added, data) \
                 VALUES (?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(sha256) DO UPDATE SET added = excluded.added",
                params![
                    image.sha256,
                    image.media_type,
                    image.width,
                    image.height,
                    i64::try_from(image.size)?,
                    format_rfc3339(time),
                    data
                ],
            )?;
            Ok(())
        })
    }

    fn image(&self, sha256: &str) -> Result<Option<StoredImage>, StoreError> {
        let found = self
            .file
            .lock()
            .query_row(
                "SELECT sha256, type, width, height, size FROM message_images WHERE sha256 = ?",
                [sha256],
                |row| {
                    Ok(StoredImage {
                        sha256: row.get(0)?,
                        media_type: row.get(1)?,
                        width: row.get(2)?,
                        height: row.get(3)?,
                        size: usize::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    })
                },
            )
            .optional()?;
        Ok(found)
    }

    fn image_data(&self, sha256: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let found = self
            .file
            .lock()
            .query_row(
                "SELECT data FROM message_images WHERE sha256 = ?",
                [sha256],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found)
    }

    fn sweep_images(&self, before: i64) -> Result<(), StoreError> {
        self.file.write(|db| {
            db.execute(
                "DELETE FROM message_images WHERE (used OR added < ?) AND NOT EXISTS \
                 (SELECT 1 FROM message_parts p WHERE p.image = message_images.sha256)",
                [format_rfc3339(before)],
            )?;
            Ok(())
        })
    }
}

const TELEMETRY_SCHEMA: i64 = 1;

const TELEMETRY_TABLES: &str = "
CREATE TABLE telemetry (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    user TEXT NOT NULL,
    console TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    platform TEXT NOT NULL,
    consent TEXT NOT NULL,
    received TEXT NOT NULL,
    device TEXT NOT NULL,
    device_id TEXT NOT NULL,
    uses TEXT NOT NULL,
    sections TEXT NOT NULL,
    refused TEXT NOT NULL,
    stopped TEXT NOT NULL,
    size INTEGER NOT NULL,
    since TEXT,
    history_days INTEGER,
    history_size INTEGER NOT NULL,
    document TEXT NOT NULL,
    history TEXT,
    UNIQUE (user, console, homebrew)
);
CREATE TABLE telemetry_ended (
    user TEXT NOT NULL,
    console TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    consent TEXT NOT NULL,
    PRIMARY KEY (user, console, homebrew)
)
";

/// What the rankings add, to a new file as to one made before them. The schema
/// stays: who does not know them reads the file all the same.
const TELEMETRY_RANKINGS: &str = "
ALTER TABLE telemetry ADD COLUMN rankings_accounts INTEGER;
CREATE TABLE telemetry_rankings (one INTEGER PRIMARY KEY CHECK (one = 1), rankings TEXT NOT NULL)
";

const TELEMETRY_KEY: &str = "user = ? AND console = ? AND homebrew = ?";

/// A [`TelemetryStore`] in a `SQLite` file, safe from several threads of one
/// process. Give it to [`Options::telemetry`](super::Options::telemetry).
///
/// What is erased is erased from the file too: its pages are overwritten, and
/// its log emptied. Keep the file out of the server's own backups, which would
/// bring back what a person erased (L-5.10-40).
#[derive(Debug)]
pub struct SqliteTelemetry {
    file: SqliteFile,
}

impl SqliteTelemetry {
    /// Opens the file at `path`, made when it is not there.
    ///
    /// # Errors
    ///
    /// When it cannot be opened, is a link, or was written by a newer version
    /// (a [`StoreSchemaError`]).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let file = SqliteFile::open(
            path.as_ref(),
            "telemetry",
            TELEMETRY_SCHEMA,
            TELEMETRY_TABLES,
            "",
        )?;
        let ranked = |db: &Connection| {
            let sql =
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'telemetry_rankings')";
            db.query_row(sql, [], |row| row.get::<_, bool>(0))
        };
        let known = ranked(&file.lock())?;
        if !known {
            file.write(|db| {
                // Another process may have done it meanwhile.
                if !ranked(db)? {
                    db.execute_batch(TELEMETRY_RANKINGS)?;
                }
                Ok(())
            })?;
        }
        Ok(Self { file })
    }

    /// A column of the row of this key; `None` when it is `NULL` or there is no row.
    fn one(
        &self,
        column: &str,
        table: &str,
        key: &TelemetryKey,
    ) -> Result<Option<String>, StoreError> {
        let found = self
            .file
            .lock()
            .query_row(
                &format!("SELECT {column} FROM {table} WHERE {TELEMETRY_KEY}"),
                params![key.user, key.console, key.homebrew],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.flatten())
    }
}

/// A column that holds words, a space between them.
fn words(row: &Row<'_>, at: usize) -> rusqlite::Result<Vec<String>> {
    let text: String = row.get(at)?;
    Ok(text.split_whitespace().map(str::to_owned).collect())
}

fn telemetry_of(row: &Row<'_>) -> rusqlite::Result<StoredTelemetry> {
    let (user, console, homebrew): (String, String, String) =
        (row.get(0)?, row.get(1)?, row.get(2)?);
    Ok(StoredTelemetry {
        key: TelemetryKey {
            user,
            console,
            homebrew,
        },
        platform: row.get(3)?,
        consent: row.get(4)?,
        received: seconds(row, 5)?,
        device: row.get(6)?,
        device_id: row.get(7)?,
        uses: words(row, 8)?,
        sections: words(row, 9)?,
        refused: words(row, 10)?,
        stopped: words(row, 11)?,
        size: row.get(12)?,
        since: row.get(13)?,
        history_days: row.get(14)?,
        history_size: row.get(15)?,
        rankings_accounts: row.get(16)?,
        seq: row.get(17)?,
    })
}

impl TelemetryStore for SqliteTelemetry {
    fn entries(&self, user: Option<&str>) -> Result<Vec<StoredTelemetry>, StoreError> {
        let db = self.file.lock();
        let mut found = db.prepare(
            "SELECT user, console, homebrew, platform, consent, received, device, device_id, uses, \
             sections, refused, stopped, size, since, history_days, history_size, \
             rankings_accounts, seq \
             FROM telemetry WHERE ?1 IS NULL OR user = ?1 ORDER BY seq",
        )?;
        let entries = found.query_map([user], telemetry_of)?;
        Ok(entries.collect::<rusqlite::Result<_>>()?)
    }

    fn document(&self, key: &TelemetryKey) -> Result<Option<Map<String, Value>>, StoreError> {
        let text = self.one("document", "telemetry", key)?;
        Ok(text.map(|text| serde_json::from_str(&text)).transpose()?)
    }

    fn history(&self, key: &TelemetryKey) -> Result<Option<TelemetryHistory>, StoreError> {
        let text = self.one("history", "telemetry", key)?;
        let kept: Option<Value> = text.map(|text| serde_json::from_str(&text)).transpose()?;
        Ok(kept.as_ref().map(TelemetryHistory::from_json))
    }

    fn save(
        &self,
        mut entry: StoredTelemetry,
        document: &Map<String, Value>,
        history: Option<&TelemetryHistory>,
    ) -> Result<StoredTelemetry, StoreError> {
        let document = serde_json::to_string(document)?;
        let history = to_json(history)?;
        entry.seq = self.file.erasing(|db| {
            let key = &entry.key;
            for table in ["telemetry", "telemetry_ended"] {
                db.execute(
                    &format!("DELETE FROM {table} WHERE {TELEMETRY_KEY}"),
                    params![key.user, key.console, key.homebrew],
                )?;
            }
            db.execute(
                "INSERT INTO telemetry (user, console, homebrew, platform, consent, received, \
                 device, device_id, uses, sections, refused, stopped, size, since, history_days, \
                 history_size, rankings_accounts, document, history, seq) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    key.user,
                    key.console,
                    key.homebrew,
                    entry.platform,
                    entry.consent,
                    format_rfc3339(entry.received),
                    entry.device,
                    entry.device_id,
                    entry.uses.join(" "),
                    entry.sections.join(" "),
                    entry.refused.join(" "),
                    entry.stopped.join(" "),
                    entry.size,
                    entry.since,
                    entry.history_days,
                    entry.history_size,
                    entry.rankings_accounts,
                    document,
                    history,
                    (entry.seq != 0).then_some(entry.seq),
                ],
            )?;
            Ok(db.last_insert_rowid())
        })?;
        Ok(entry)
    }

    fn drop(&self, key: &TelemetryKey, ended: Option<&str>) -> Result<(), StoreError> {
        self.file.erasing(|db| {
            db.execute(
                &format!("DELETE FROM telemetry WHERE {TELEMETRY_KEY}"),
                params![key.user, key.console, key.homebrew],
            )?;
            if let Some(consent) = ended {
                db.execute(
                    "INSERT OR REPLACE INTO telemetry_ended VALUES (?, ?, ?, ?)",
                    params![key.user, key.console, key.homebrew, consent],
                )?;
            }
            Ok(())
        })
    }

    fn ended(&self, key: &TelemetryKey) -> Result<Option<String>, StoreError> {
        self.one("consent", "telemetry_ended", key)
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.file.erasing(|db| {
            db.execute("DELETE FROM telemetry WHERE user = ?", [user])?;
            db.execute("DELETE FROM telemetry_ended WHERE user = ?", [user])?;
            Ok(())
        })
    }

    fn rankings(&self) -> Result<Option<Map<String, Value>>, StoreError> {
        let db = self.file.lock();
        let sql = "SELECT rankings FROM telemetry_rankings";
        let text: Option<String> = db.query_row(sql, [], |row| row.get(0)).optional()?;
        Ok(text.map(|text| serde_json::from_str(&text)).transpose()?)
    }

    fn keep_rankings(&self, rankings: Option<&Map<String, Value>>) -> Result<(), StoreError> {
        let text = to_json(rankings)?;
        self.file.erasing(|db| {
            db.execute("DELETE FROM telemetry_rankings", [])?;
            if let Some(text) = text {
                db.execute("INSERT INTO telemetry_rankings VALUES (1, ?)", [text])?;
            }
            Ok(())
        })
    }
}
