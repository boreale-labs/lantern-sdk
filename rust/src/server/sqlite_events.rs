//! The events (SPEC.md § 18) and a library's journal (§ 6.4, § 7.3) in
//! `SQLite` files: numbered rows, of which the last are kept.

use std::path::Path;
use std::sync::Arc;

use rusqlite::{Connection, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::auth::StoreError;
use super::change_log::{ChangeKind, ChangeLog, JOURNAL_KEPT, LoggedChange};
use super::event_store::{EventStore, StoredEvent};
use super::events::LibraryChange;
use super::sqlite::{SqliteFile, from_json};
use crate::generated::models::Rating;

const SCHEMA: i64 = 1;

/// A file of rows with a `position`, in a table `events`, whose `meta` holds the last one given,
/// the one up to which they were dropped, and the `epoch` that names them for the file's life.
#[derive(Debug)]
struct Numbered {
    file: SqliteFile,
    epoch: String,
}

impl Numbered {
    fn open(path: &Path, what: &'static str, tables: &str) -> Result<Self, StoreError> {
        let file = SqliteFile::open(path, what, SCHEMA, tables, "")?;
        let epoch = file.write(|db| {
            db.execute_batch(
                "INSERT OR IGNORE INTO meta VALUES ('epoch', lower(hex(randomblob(4)))); \
                 INSERT OR IGNORE INTO meta VALUES ('seq', '0'); \
                 INSERT OR IGNORE INTO meta VALUES ('floor', '0')",
            )?;
            Ok(meta(db, "epoch")?)
        })?;
        Ok(Self { file, epoch })
    }

    fn state(&self) -> Result<(u64, u64), StoreError> {
        self.file.read(state)
    }

    /// Adds a row under the next position, which it is given, and drops all but the last `keep`.
    fn add(
        &self,
        keep: usize,
        insert: impl FnOnce(&Connection, u64) -> Result<(), StoreError>,
    ) -> Result<u64, StoreError> {
        self.file.write(|db| {
            let (last, floor) = state(db)?;
            let seq = last + 1;
            insert(db, seq)?;
            set_meta(db, "seq", seq)?;
            let cut = seq.saturating_sub(keep as u64);
            if cut > floor {
                db.execute(
                    "DELETE FROM events WHERE position <= ?",
                    [i64::try_from(cut)?],
                )?;
                set_meta(db, "floor", cut)?;
            }
            Ok(seq)
        })
    }
}

fn meta(db: &Connection, key: &str) -> rusqlite::Result<String> {
    db.query_row("SELECT value FROM meta WHERE key = ?", [key], |row| {
        row.get(0)
    })
}

fn set_meta(db: &Connection, key: &str, value: u64) -> rusqlite::Result<()> {
    db.execute(
        "UPDATE meta SET value = ? WHERE key = ?",
        [&value.to_string(), key],
    )?;
    Ok(())
}

/// The last position given and the one up to which the rows were dropped.
fn state(db: &Connection) -> Result<(u64, u64), StoreError> {
    Ok((meta(db, "seq")?.parse()?, meta(db, "floor")?.parse()?))
}

const EVENTS_TABLES: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events (
    position INTEGER PRIMARY KEY,
    id TEXT NOT NULL,
    event TEXT NOT NULL,
    data TEXT NOT NULL,
    scope TEXT,
    user TEXT,
    platform TEXT,
    title_id TEXT,
    changes TEXT NOT NULL
)
";

/// An [`EventStore`] in a `SQLite` file, which the processes of a server may share: a stream
/// hears of an event another one kept within
/// [`EventOptions::poll`](super::EventOptions::poll). Give it to
/// [`EventOptions::store`](super::EventOptions::store), with the same
/// [`Options::secret`](super::Options::secret) at each start and in each process, or the ids
/// given before are refused.
#[derive(Debug)]
pub struct SqliteEvents {
    rows: Numbered,
}

impl SqliteEvents {
    /// Opens the file at `path`, made when it is not there.
    ///
    /// # Errors
    ///
    /// When it cannot be opened, is a link, or was written by a newer version
    /// (a [`StoreSchemaError`](super::StoreSchemaError)).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let rows = Numbered::open(path.as_ref(), "events", EVENTS_TABLES)?;
        Ok(Self { rows })
    }
}

/// A change of the library as the file has it.
#[derive(Serialize, Deserialize)]
struct Change {
    family: String,
    platform: String,
    title_id: Option<String>,
    ratings: Option<Vec<Rated>>,
}

#[derive(Serialize, Deserialize)]
struct Rated {
    system: String,
    rating: String,
    #[serde(default)]
    extra: Option<Map<String, Value>>,
}

fn changes_text(changes: &[LibraryChange]) -> Result<String, StoreError> {
    let rated = |r: &Rating| Rated {
        system: r.system.clone(),
        rating: r.rating.clone(),
        extra: Some(r.extra.clone()),
    };
    let changes: Vec<Change> = changes
        .iter()
        .map(|c| Change {
            family: c.family.clone(),
            platform: c.platform.clone(),
            title_id: c.title_id.clone(),
            ratings: c.ratings.as_ref().map(|r| r.iter().map(rated).collect()),
        })
        .collect();
    Ok(serde_json::to_string(&changes)?)
}

fn event_of(row: &Row<'_>) -> rusqlite::Result<StoredEvent> {
    let changes: Vec<Change> = from_json(row, 8)?.unwrap_or_default();
    let rating = |r: Rated| Rating {
        system: r.system,
        rating: r.rating,
        extra: r.extra.unwrap_or_default(),
    };
    Ok(StoredEvent {
        seq: position(row, 0)?,
        id: row.get(1)?,
        event: row.get(2)?,
        data: from_json(row, 3)?.unwrap_or_default(),
        scope: row.get(4)?,
        user: row.get(5)?,
        platform: row.get(6)?,
        title_id: row.get(7)?,
        changes: changes
            .into_iter()
            .map(|c| LibraryChange {
                family: c.family,
                platform: c.platform,
                title_id: c.title_id,
                ratings: c.ratings.map(|r| r.into_iter().map(rating).collect()),
            })
            .collect(),
    })
}

fn position(row: &Row<'_>, at: usize) -> rusqlite::Result<u64> {
    let found: i64 = row.get(at)?;
    u64::try_from(found).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(at, found))
}

/// A position to compare with: one past what the file can hold is after everything.
fn after(position: u64) -> i64 {
    i64::try_from(position).unwrap_or(i64::MAX)
}

const EVENTS: &str = "SELECT position, id, event, data, scope, user, platform, title_id, \
                      changes FROM events";

impl EventStore for SqliteEvents {
    fn epoch(&self) -> String {
        self.rows.epoch.clone()
    }

    fn state(&self) -> Result<(u64, u64), StoreError> {
        self.rows.state()
    }

    fn add(
        &self,
        event: StoredEvent,
        keep: usize,
        id: &dyn Fn(u64) -> String,
    ) -> Result<(), StoreError> {
        self.rows.add(keep, |db, seq| {
            db.execute(
                "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    i64::try_from(seq)?,
                    id(seq),
                    event.event,
                    serde_json::to_string(&event.data)?,
                    event.scope,
                    event.user,
                    event.platform,
                    event.title_id,
                    changes_text(&event.changes)?
                ],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    fn after(&self, seq: u64) -> Result<Option<Vec<Arc<StoredEvent>>>, StoreError> {
        self.rows.file.read(|db| {
            let (_, floor) = state(db)?;
            if seq < floor {
                return Ok(None);
            }
            let mut found =
                db.prepare(&format!("{EVENTS} WHERE position > ? ORDER BY position"))?;
            let events = found.query_map([after(seq)], |row| event_of(row).map(Arc::new))?;
            Ok(Some(events.collect::<rusqlite::Result<_>>()?))
        })
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.rows.file.erasing(|db| {
            db.execute("DELETE FROM events WHERE user = ?", [user])?;
            let told: Vec<StoredEvent> = db
                .prepare(&format!("{EVENTS} WHERE event = 'message'"))?
                .query_map([], event_of)?
                .collect::<rusqlite::Result<_>>()?;
            for mut event in told {
                if event.forget(user) {
                    db.execute(
                        "UPDATE events SET data = ? WHERE position = ?",
                        params![
                            serde_json::to_string(&event.data)?,
                            i64::try_from(event.seq)?
                        ],
                    )?;
                }
            }
            Ok(())
        })
    }
}

const JOURNAL_TABLES: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events (
    position INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    platform TEXT NOT NULL
)
";

/// A [`ChangeLog`] in a `SQLite` file: the last 10,000 changes unless told otherwise. Give it to
/// [`MemoryLibrary::with_change_log`](super::MemoryLibrary::with_change_log).
#[derive(Debug)]
pub struct SqliteJournal {
    rows: Numbered,
    keep: usize,
}

impl SqliteJournal {
    /// Opens the file at `path`, made when it is not there.
    ///
    /// # Errors
    ///
    /// When it cannot be opened, is a link, or was written by a newer version
    /// (a [`StoreSchemaError`](super::StoreSchemaError)).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Ok(Self {
            rows: Numbered::open(path.as_ref(), "journal", JOURNAL_TABLES)?,
            keep: JOURNAL_KEPT,
        })
    }

    /// The same, the last `keep` changes being kept, at least one.
    #[must_use]
    pub fn with_keep(mut self, keep: usize) -> Self {
        self.keep = keep.max(1);
        self
    }
}

fn word(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Added => "added",
        ChangeKind::Removed => "removed",
        ChangeKind::Title => "title",
    }
}

impl ChangeLog for SqliteJournal {
    fn epoch(&self) -> String {
        self.rows.epoch.clone()
    }

    fn state(&self) -> Result<(u64, u64), StoreError> {
        self.rows.state()
    }

    fn record(&self, change: &LoggedChange) -> Result<u64, StoreError> {
        self.rows.add(self.keep, |db, seq| {
            db.execute(
                "INSERT INTO events VALUES (?, ?, ?, ?)",
                params![
                    i64::try_from(seq)?,
                    word(change.kind),
                    change.key,
                    change.platform
                ],
            )?;
            Ok(())
        })
    }

    fn since(
        &self,
        since: u64,
        kinds: &[ChangeKind],
        platform: Option<&str>,
    ) -> Result<Vec<LoggedChange>, StoreError> {
        let db = self.rows.file.lock();
        let mut found = db.prepare(
            "SELECT kind, key, platform FROM events \
             WHERE position > ?1 AND (?2 IS NULL OR platform = ?2) ORDER BY position",
        )?;
        let mut rows = found.query(params![after(since), platform])?;
        let mut changes = Vec::new();
        while let Some(row) = rows.next()? {
            let named: String = row.get(0)?;
            // One of a kind this version does not know is passed over.
            if let Some(kind) = kinds.iter().find(|kind| word(**kind) == named) {
                changes.push(LoggedChange {
                    kind: *kind,
                    key: row.get(1)?,
                    platform: row.get(2)?,
                });
            }
        }
        Ok(changes)
    }
}
