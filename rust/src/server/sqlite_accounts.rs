//! Accounts, their devices' tokens and the invitations (SPEC.md § 5) in a
//! `SQLite` file.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Map, Value};

use super::admin::{AccountAdmin, AdminError, Invitation};
use super::auth::{
    AccountInfo, Accounts, Hold, StoreError, Suspension, TokenRecord, Tokens, system_now,
};
use super::pairing::{same, typed};
use super::sqlite::{SqliteFile, from_json, seconds, seconds_or_none, to_json};
use super::time::{format_rfc3339, parse_rfc3339};
use crate::generated::models::{ClientApp, RatingCap};

const SCHEMA: i64 = 2;

const TABLES: &str = "
CREATE TABLE users (
    name TEXT PRIMARY KEY,
    scopes TEXT NOT NULL,
    state TEXT NOT NULL,
    created TEXT NOT NULL,
    rating_cap TEXT
);
CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    device TEXT NOT NULL,
    scopes TEXT NOT NULL,
    created TEXT NOT NULL,
    key BLOB,
    rating_cap TEXT,
    invitation TEXT,
    expires TEXT,
    last_used TEXT,
    suspended INTEGER NOT NULL DEFAULT 0,
    app TEXT
);
CREATE INDEX devices_by_user ON devices(user);
CREATE TABLE invitations (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL,
    user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    scopes TEXT NOT NULL,
    expires TEXT NOT NULL,
    devices INTEGER NOT NULL,
    used INTEGER NOT NULL,
    rating_cap TEXT,
    note TEXT,
    created TEXT NOT NULL
);
";

/// Created at every open rather than with a new schema: a file of schema 2 gains it, and an
/// older version leaves it be.
const HOLDS: &str = "
CREATE TABLE IF NOT EXISTS holds (
    id TEXT PRIMARY KEY,
    user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    device TEXT NOT NULL,
    key BLOB NOT NULL,
    created TEXT NOT NULL
)
";

const USERS: &str = "SELECT name, scopes, state, created, rating_cap, suspension FROM users";

const DEVICES: &str = "SELECT id, user, device, scopes, created, key, rating_cap, invitation, \
                       expires, last_used, suspended, app, token_hash, suspension \
                       FROM devices";

const INVITATIONS: &str = "SELECT id, code, user, scopes, expires, devices, used, rating_cap, \
                           note, created FROM invitations";

/// The accounts of a server, its devices' tokens and its invitations in one `SQLite` file, safe
/// from several threads and processes: it is [`Accounts`], [`Tokens`] and [`AccountAdmin`], so
/// that one value is given for all three.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use lantern_protocol::client::Entropy;
/// # use lantern_protocol::server::{Auth, SqliteAccounts};
/// # fn auth(entropy: Arc<dyn Entropy>) -> Result<Auth, Box<dyn std::error::Error + Send + Sync>> {
/// let accounts = Arc::new(SqliteAccounts::open("/var/lib/shelf/accounts.db")?);
/// let auth = Auth::new(accounts.clone(), accounts.clone(), entropy).with_admin(accounts);
/// # Ok(auth)
/// # }
/// ```
///
/// A token is kept as its hash alone, and an invitation's code as it was shown, since the
/// administration shows it again. Deleting an account deletes its devices and its invitations
/// with it, and a token is kept only for an account that is there.
#[derive(Debug)]
pub struct SqliteAccounts {
    file: SqliteFile,
}

impl SqliteAccounts {
    /// Opens the file at `path`, made when it is not there.
    ///
    /// # Errors
    ///
    /// When it cannot be opened, is a link, or was written by a newer version
    /// (a [`StoreSchemaError`](super::StoreSchemaError)).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let file =
            SqliteFile::open_from(path.as_ref(), "accounts", SCHEMA, TABLES, |db, found| {
                if found < 2 {
                    // A file of schema 1, from before an account had a cap and a device a suspension.
                    // Goes when no schema 1 file is left to open.
                    add_column(db, "users", "rating_cap", "TEXT")?;
                    add_column(db, "devices", "suspended", "INTEGER NOT NULL DEFAULT 0")?;
                }
                db.execute_batch(HOLDS)?;
                // A file of schema 2 from before a device had an `app`, or of another language's
                // version that has none. Goes when all of them make it.
                add_column(db, "devices", "app", "TEXT")?;
                // The same for why an access is suspended and until when (SPEC.md § 5.11).
                add_column(db, "users", "suspension", "TEXT")?;
                add_column(db, "devices", "suspension", "TEXT")?;
                add_column(db, "holds", "until", "TEXT")
            })?;
        // A token revoked or an account deleted stays so, even after a power cut.
        file.lock().execute_batch("PRAGMA synchronous = FULL")?;
        Ok(Self { file })
    }

    /// Gives an account a cap that holds for all its devices, or none (SPEC.md § 5.6); false
    /// for an unknown name.
    ///
    /// # Errors
    ///
    /// When the store fails.
    pub fn set_rating_cap(&self, name: &str, cap: Option<&RatingCap>) -> Result<bool, StoreError> {
        let cap = to_json(cap)?;
        self.changed(
            "UPDATE users SET rating_cap = ? WHERE name = ?",
            params![cap, name],
        )
    }

    /// Holds back the device `id` alone, or lets it go on: suspended, it may do nothing and
    /// keeps its token; false for an unknown id. It says nothing of why, and erases what a
    /// suspension before said; [`suspend_device`](Self::suspend_device) says it.
    ///
    /// # Errors
    ///
    /// When the store fails.
    pub fn set_suspended(&self, id: &str, suspended: bool) -> Result<bool, StoreError> {
        self.changed(
            "UPDATE devices SET suspended = ?, suspension = NULL WHERE id = ?",
            params![suspended, id],
        )
    }

    /// Suspends the device `id` alone, saying why (SPEC.md § 5.11); false for an unknown id.
    ///
    /// # Errors
    ///
    /// When the store fails.
    pub fn suspend_device(&self, id: &str, suspension: &Suspension) -> Result<bool, StoreError> {
        self.changed(
            "UPDATE devices SET suspended = 1, suspension = ? WHERE id = ?",
            params![suspension_text(Some(suspension))?, id],
        )
    }

    /// Whether the statement changed something.
    fn changed(&self, sql: &str, values: &[&dyn rusqlite::ToSql]) -> Result<bool, StoreError> {
        self.file.write(|db| Ok(db.execute(sql, values)? > 0))
    }
}

/// Adds a column to a table that has not got it.
fn add_column(db: &Connection, table: &str, column: &str, kind: &str) -> Result<(), StoreError> {
    let there: bool = db.query_row(
        "SELECT EXISTS (SELECT 1 FROM pragma_table_info(?) WHERE name = ?)",
        [table, column],
        |row| row.get(0),
    )?;
    if !there {
        db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"))?;
    }
    Ok(())
}

fn state(frozen: bool) -> &'static str {
    if frozen { "frozen" } else { "active" }
}

/// A suspension as every toolkit keeps it: what says nothing is left out, `messages` is
/// there only when `false`.
fn suspension_text(kept: Option<&Suspension>) -> Result<Option<String>, StoreError> {
    let Some(kept) = kept else {
        return Ok(None);
    };
    let mut doc = Map::new();
    let until = kept.until.map(format_rfc3339);
    for (name, value) in [
        ("reason", &kept.reason),
        ("language", &kept.language),
        ("until", &until),
    ] {
        if let Some(value) = value {
            doc.insert(name.to_owned(), Value::from(value.as_str()));
        }
    }
    if !kept.messages {
        doc.insert("messages".to_owned(), Value::from(false));
    }
    Ok(Some(serde_json::to_string(&doc)?))
}

fn suspension_of_row(row: &Row<'_>, at: usize) -> rusqlite::Result<Option<Suspension>> {
    let doc: Option<Value> = from_json(row, at)?;
    Ok(doc.map(|doc| {
        let text = |name: &str| doc.get(name).and_then(Value::as_str);
        let mut kept = Suspension::new();
        kept.reason = text("reason").map(str::to_owned);
        kept.language = text("language").map(str::to_owned);
        // An end this cannot read is none: the access stays suspended.
        kept.until = text("until").and_then(parse_rfc3339);
        kept.messages = doc.get("messages") != Some(&Value::Bool(false));
        kept
    }))
}

fn account_of(row: &Row<'_>) -> rusqlite::Result<AccountInfo> {
    let state: String = row.get(2)?;
    Ok(AccountInfo {
        name: row.get(0)?,
        scopes: from_json(row, 1)?.unwrap_or_default(),
        // A state this version does not know gives nothing either.
        frozen: state != "active",
        created: seconds_or_none(row, 3)?,
        rating_cap: from_json(row, 4)?,
        suspension: suspension_of_row(row, 5)?,
    })
}

fn device_of(row: &Row<'_>) -> rusqlite::Result<TokenRecord> {
    Ok(TokenRecord {
        id: row.get(0)?,
        account: row.get(1)?,
        device: row.get(2)?,
        scopes: from_json(row, 3)?.unwrap_or_default(),
        created: seconds(row, 4)?,
        key: row.get(5)?,
        rating_cap: from_json(row, 6)?,
        invitation: row.get(7)?,
        expires: seconds_or_none(row, 8)?,
        last_used: seconds_or_none(row, 9)?,
        suspended: row.get(10)?,
        app: from_json(row, 11)?,
        suspension: suspension_of_row(row, 13)?,
    })
}

fn invitation_of(row: &Row<'_>) -> rusqlite::Result<Invitation> {
    Ok(Invitation {
        id: row.get(0)?,
        code: row.get(1)?,
        user: row.get(2)?,
        scopes: from_json(row, 3)?.unwrap_or_default(),
        expires: seconds(row, 4)?,
        devices: row.get(5)?,
        used: row.get(6)?,
        rating_cap: from_json(row, 7)?,
        note: row.get(8)?,
        created: seconds(row, 9)?,
    })
}

fn account(db: &Connection, name: &str) -> rusqlite::Result<Option<AccountInfo>> {
    db.query_row(&format!("{USERS} WHERE name = ?"), [name], account_of)
        .optional()
}

fn all_invitations(db: &Connection) -> rusqlite::Result<Vec<Invitation>> {
    db.prepare(&format!("{INVITATIONS} ORDER BY created, id"))?
        .query_map([], invitation_of)?
        .collect()
}

/// Gives the account `name` these scopes, and cuts back what its devices hold, for good.
fn change_scopes(db: &Connection, name: &str, scopes: &[String]) -> Result<(), StoreError> {
    db.execute(
        "UPDATE users SET scopes = ? WHERE name = ?",
        [&serde_json::to_string(scopes)?, name],
    )?;
    let devices: Vec<TokenRecord> = db
        .prepare(&format!("{DEVICES} WHERE user = ?"))?
        .query_map([name], device_of)?
        .collect::<rusqlite::Result<_>>()?;
    for mut device in devices {
        device.scopes.retain(|scope| scopes.contains(scope));
        db.execute(
            "UPDATE devices SET scopes = ? WHERE id = ?",
            [&serde_json::to_string(&device.scopes)?, &device.id],
        )?;
    }
    Ok(())
}

impl Accounts for SqliteAccounts {
    fn account(&self, name: &str) -> Result<Option<AccountInfo>, StoreError> {
        Ok(account(&self.file.lock(), name)?)
    }
}

impl Tokens for SqliteAccounts {
    fn insert(&self, hash: &str, record: TokenRecord) -> Result<(), StoreError> {
        self.changed(
            "INSERT OR REPLACE INTO devices (id, token_hash, user, device, scopes, created, key, \
             rating_cap, invitation, expires, last_used, suspended, app, suspension) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                record.id,
                hash,
                record.account,
                record.device,
                serde_json::to_string(&record.scopes)?,
                format_rfc3339(record.created),
                record.key,
                to_json(record.rating_cap.as_ref())?,
                record.invitation,
                record.expires.map(format_rfc3339),
                record.last_used.map(format_rfc3339),
                record.suspended,
                to_json(record.app.as_ref())?,
                suspension_text(record.suspension.as_ref())?
            ],
        )?;
        Ok(())
    }

    fn find(&self, hash: &str) -> Result<Option<TokenRecord>, StoreError> {
        let db = self.file.lock();
        let mut found = db.prepare(&format!("{DEVICES} WHERE token_hash = ?"))?;
        Ok(found.query_row([hash], device_of).optional()?)
    }

    fn list(&self) -> Result<Vec<(String, TokenRecord)>, StoreError> {
        let db = self.file.lock();
        let mut found = db.prepare(&format!("{DEVICES} ORDER BY user, created, id"))?;
        let devices = found.query_map([], |row| Ok((row.get(12)?, device_of(row)?)))?;
        Ok(devices.collect::<rusqlite::Result<_>>()?)
    }

    fn revoke(&self, hash: &str) -> Result<bool, StoreError> {
        self.changed("DELETE FROM devices WHERE token_hash = ?", params![hash])
    }

    fn revoke_device(&self, id: &str) -> Result<bool, StoreError> {
        self.changed("DELETE FROM devices WHERE id = ?", params![id])
    }

    fn update_device(
        &self,
        id: &str,
        device: Option<&str>,
        app: Option<&ClientApp>,
    ) -> Result<Option<TokenRecord>, StoreError> {
        let app = to_json(app)?;
        self.file.write(|db| {
            db.execute(
                "UPDATE devices SET device = ifnull(?, device), app = ifnull(?, app) WHERE id = ?",
                params![device, app, id],
            )?;
            Ok(db
                .query_row(&format!("{DEVICES} WHERE id = ?"), [id], device_of)
                .optional()?)
        })
    }

    fn used(&self, id: &str, when: i64) -> Result<(), StoreError> {
        self.changed(
            "UPDATE devices SET last_used = ? WHERE id = ?",
            params![format_rfc3339(when), id],
        )?;
        Ok(())
    }

    fn hold(&self, record: &TokenRecord, when: i64) -> Result<(), StoreError> {
        if let Some(key) = &record.key {
            self.changed(
                "INSERT OR REPLACE INTO holds (id, user, device, key, created, until) \
                 VALUES (?, ?, ?, ?, ?, ?)",
                params![
                    record.id,
                    record.account,
                    record.device,
                    key,
                    format_rfc3339(when),
                    record
                        .suspension
                        .as_ref()
                        .and_then(|s| s.until)
                        .map(format_rfc3339)
                ],
            )?;
        }
        Ok(())
    }

    fn holds(&self) -> Result<Vec<Hold>, StoreError> {
        let db = self.file.lock();
        let mut found = db.prepare(
            "SELECT id, user, device, key, created, until FROM holds ORDER BY created, id",
        )?;
        let holds = found.query_map([], |row| {
            Ok(Hold {
                id: row.get(0)?,
                account: row.get(1)?,
                device: row.get(2)?,
                key: row.get(3)?,
                created: seconds(row, 4)?,
                until: seconds_or_none(row, 5)?,
            })
        })?;
        Ok(holds.collect::<rusqlite::Result<_>>()?)
    }

    fn release_hold(&self, id: &str) -> Result<bool, StoreError> {
        self.changed("DELETE FROM holds WHERE id = ?", params![id])
    }

    fn key_suspended(&self, key: &[u8]) -> Result<bool, StoreError> {
        self.key_suspended_at(key, system_now())
    }

    fn key_suspended_at(&self, key: &[u8], now: i64) -> Result<bool, StoreError> {
        let db = self.file.lock();
        let holds = db
            .prepare("SELECT until FROM holds WHERE key = ?")?
            .query_map([key], |row| seconds_or_none(row, 0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if holds.iter().any(|until| until.is_none_or(|end| now < end)) {
            return Ok(true);
        }
        let devices = db
            .prepare("SELECT suspension FROM devices WHERE key = ? AND suspended <> 0")?
            .query_map([key], |row| suspension_of_row(row, 0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(devices
            .iter()
            .any(|kept| !kept.as_ref().is_some_and(|s| s.over(now))))
    }
}

impl AccountAdmin for SqliteAccounts {
    fn users(&self) -> Result<Vec<AccountInfo>, StoreError> {
        let db = self.file.lock();
        let mut found = db.prepare(&format!("{USERS} ORDER BY name"))?;
        let users = found.query_map([], account_of)?;
        Ok(users.collect::<rusqlite::Result<_>>()?)
    }

    fn create_user(&self, account: AccountInfo) -> Result<(), AdminError> {
        let scopes = serde_json::to_string(&account.scopes).map_err(StoreError::from)?;
        let cap = to_json(account.rating_cap.as_ref())?;
        let made = self.file.write(|db| {
            // The file asks for a time: that of now, for an account that has none.
            let now: i64 = db.query_row("SELECT unixepoch()", [], |row| row.get(0))?;
            let made = db.execute(
                "INSERT OR IGNORE INTO users (name, scopes, state, created, rating_cap) \
                 VALUES (?, ?, ?, ?, ?)",
                params![
                    account.name,
                    scopes,
                    state(account.frozen),
                    format_rfc3339(account.created.unwrap_or(now)),
                    cap
                ],
            )?;
            Ok(made > 0)
        })?;
        if made {
            Ok(())
        } else {
            Err(AdminError::Exists)
        }
    }

    fn update_user(
        &self,
        name: &str,
        frozen: Option<bool>,
        scopes: Option<Vec<String>>,
    ) -> Result<Option<AccountInfo>, StoreError> {
        self.file.write(|db| {
            if let Some(frozen) = frozen {
                // What a suspension before said goes with it (L-5.11-13).
                db.execute(
                    "UPDATE users SET state = ?, suspension = NULL WHERE name = ?",
                    [state(frozen), name],
                )?;
            }
            if let Some(scopes) = scopes {
                change_scopes(db, name, &scopes)?;
            }
            Ok(account(db, name)?)
        })
    }

    fn suspend_user(
        &self,
        name: &str,
        scopes: Option<Vec<String>>,
        suspension: &Suspension,
    ) -> Result<Option<AccountInfo>, StoreError> {
        let kept = suspension_text(Some(suspension))?;
        self.file.write(|db| {
            db.execute(
                "UPDATE users SET state = ?, suspension = ? WHERE name = ?",
                params![state(true), kept, name],
            )?;
            if let Some(scopes) = scopes {
                change_scopes(db, name, &scopes)?;
            }
            Ok(account(db, name)?)
        })
    }

    fn delete_user(&self, name: &str) -> Result<bool, AdminError> {
        // Its devices and its invitations go with it (ON DELETE CASCADE).
        let sql = "DELETE FROM users WHERE name = ?";
        Ok(self.file.erasing(|db| Ok(db.execute(sql, [name])? > 0))?)
    }

    fn invitations(&self) -> Result<Vec<Invitation>, StoreError> {
        Ok(all_invitations(&self.file.lock())?)
    }

    fn create_invitation(&self, invitation: Invitation) -> Result<(), StoreError> {
        self.changed(
            "INSERT INTO invitations (id, code, user, scopes, expires, devices, used, \
             rating_cap, note, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                invitation.id,
                invitation.code,
                invitation.user,
                serde_json::to_string(&invitation.scopes)?,
                format_rfc3339(invitation.expires),
                invitation.devices,
                invitation.used,
                to_json(invitation.rating_cap.as_ref())?,
                invitation.note,
                format_rfc3339(invitation.created)
            ],
        )?;
        Ok(())
    }

    fn revoke_invitation(&self, id: &str) -> Result<bool, StoreError> {
        self.changed("DELETE FROM invitations WHERE id = ?", params![id])
    }

    fn redeem(&self, code: &str, now: i64) -> Result<Option<Invitation>, StoreError> {
        self.file.write(|db| {
            // Every code is compared, in time that tells nothing of which matched.
            let mut found = None;
            for invitation in all_invitations(db)? {
                if same(&typed(&invitation.code), code) {
                    found = Some(invitation);
                }
            }
            let Some(mut invitation) = found.filter(|i| i.redeemable(now)) else {
                return Ok(None);
            };
            invitation.used += 1;
            db.execute(
                "UPDATE invitations SET used = ? WHERE id = ?",
                params![invitation.used, invitation.id],
            )?;
            Ok(Some(invitation))
        })
    }
}
