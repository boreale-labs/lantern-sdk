//! What an account's devices did (SPEC.md § 5.8), for the account to read and
//! erase ([`Options::activity`](super::Options::activity)).
//!
//! The server does the protocol's work: it notes a pairing, a sign-out, a file
//! read, a backup and a request as they happen, keeps one download per device
//! and per title or homebrew within a day (L-5.8-11), erases what is older than
//! [`Options::activity_days`](super::Options::activity_days) (L-5.8-12), and
//! forgets an account that is deleted.
//!
//! What is kept holds no address, key or token (L-5.8-4): a device's name and
//! id, and the title.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Map;

use super::auth::{Caller, StoreError};
use super::pairing::random;
use super::time::format_rfc3339;
use super::{Problem, Request, Server};
use crate::generated::models::ActivityItem;
use crate::homebrew::packages_of;
use crate::signatures::to_base64url;

/// The items kept per account, the oldest erased beyond.
pub const ACTIVITY_LIMIT: usize = 1000;
/// The most days a server may keep an item (SPEC.md § 5.8).
pub const ACTIVITY_DAYS_LIMIT: u32 = 90;
/// How many files the server remembers the title of, for the downloads it notes.
const FILES_KNOWN: usize = 1024;
const DAY: i64 = 86_400;

/// An item, as an [`ActivityStore`] keeps it. Times are Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredActivity {
    /// Its id (`a_…`).
    pub id: String,
    /// The account.
    pub user: String,
    /// `signed_in`, `signed_out`, `download`, `save` or `request`.
    pub kind: String,
    /// When it happened.
    pub time: i64,
    /// The device's name then.
    pub device: String,
    /// The device's id, which is never given.
    pub device_id: String,
    /// The platform, of a title or a homebrew.
    pub platform: Option<String>,
    /// The title.
    pub title_id: Option<String>,
    /// The homebrew's id.
    pub homebrew: Option<String>,
    /// The title's or the homebrew's name, when the library knows it.
    pub name: Option<String>,
    /// Its order, which the store gives: a later item has a larger one.
    pub seq: i64,
}

impl StoredActivity {
    /// An item about no title.
    #[must_use]
    pub fn new(id: &str, user: &str, kind: &str, time: i64, device: &str, device_id: &str) -> Self {
        Self {
            id: id.to_owned(),
            user: user.to_owned(),
            kind: kind.to_owned(),
            time,
            device: device.to_owned(),
            device_id: device_id.to_owned(),
            platform: None,
            title_id: None,
            homebrew: None,
            name: None,
            seq: 0,
        }
    }

    /// Whether both are a download of the same thing by the same device (L-5.8-11).
    #[must_use]
    pub fn same_download(&self, other: &Self) -> bool {
        self.kind == "download"
            && other.kind == "download"
            && self.user == other.user
            && self.device_id == other.device_id
            && self.platform == other.platform
            && self.title_id == other.title_id
            && self.homebrew == other.homebrew
    }

    pub(super) fn doc(&self) -> ActivityItem {
        ActivityItem {
            id: self.id.clone(),
            kind: self.kind.clone(),
            time: format_rfc3339(self.time),
            device: self.device.clone(),
            platform: self.platform.clone(),
            title_id: self.title_id.clone(),
            homebrew: self.homebrew.clone(),
            name: self.name.clone(),
            extra: Map::new(),
        }
    }
}

/// What a server keeps of the accounts' activity. [`MemoryActivity`] holds it in memory,
/// `SqliteActivity` (feature `sqlite`) in a file.
pub trait ActivityStore: Send + Sync {
    /// Keeps an item as its account's newest; false, and nothing kept, for a
    /// download already kept after `since` ([`StoredActivity::same_download`]).
    /// Beyond [`ACTIVITY_LIMIT`] items, the account's oldest go.
    ///
    /// # Errors
    ///
    /// When the store fails: the server tells
    /// [`Options::on_error`](super::Options::on_error), and answers the request all the same.
    fn add(&self, item: StoredActivity, since: i64) -> Result<bool, StoreError>;
    /// An account's items of after `since`, the newest first.
    ///
    /// # Errors
    ///
    /// When the store fails: the server then answers 500.
    fn activity(&self, user: &str, since: i64) -> Result<Vec<StoredActivity>, StoreError>;
    /// Erases every account's items of `until` or before.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn purge(&self, until: i64) -> Result<(), StoreError>;
    /// Erases an account's items (its own `DELETE`, or its account deleted).
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn forget(&self, user: &str) -> Result<(), StoreError>;
}

/// An [`ActivityStore`] in memory, for tests, demos and small servers.
#[derive(Debug, Default)]
pub struct MemoryActivity {
    table: Mutex<ActivityTable>,
}

#[derive(Debug, Default)]
struct ActivityTable {
    /// By account, the oldest first.
    items: HashMap<String, Vec<StoredActivity>>,
    seq: i64,
}

impl MemoryActivity {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ActivityTable> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ActivityStore for MemoryActivity {
    fn add(&self, mut item: StoredActivity, since: i64) -> Result<bool, StoreError> {
        let mut table = self.lock();
        let seq = table.seq + 1;
        let mine = table.items.entry(item.user.clone()).or_default();
        if mine
            .iter()
            .any(|i| i.time > since && i.same_download(&item))
        {
            return Ok(false);
        }
        item.seq = seq;
        mine.push(item);
        mine.drain(..mine.len().saturating_sub(ACTIVITY_LIMIT));
        table.seq = seq;
        Ok(true)
    }

    fn activity(&self, user: &str, since: i64) -> Result<Vec<StoredActivity>, StoreError> {
        Ok(self
            .lock()
            .items
            .get(user)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .rev()
            .filter(|i| i.time > since)
            .cloned()
            .collect())
    }

    fn purge(&self, until: i64) -> Result<(), StoreError> {
        self.lock().items.retain(|_, items| {
            items.retain(|i| i.time > until);
            !items.is_empty()
        });
        Ok(())
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.lock().items.remove(user);
        Ok(())
    }
}

/// What a file is of: an app's title or a homebrew.
#[derive(Clone, Default)]
struct What {
    platform: String,
    title_id: Option<String>,
    homebrew: Option<String>,
    name: Option<String>,
}

/// The activity as the server keeps it.
pub(super) struct Activity {
    /// `None` without a store, or with 0 days: nothing is kept.
    pub(super) store: Option<Arc<dyn ActivityStore>>,
    pub(super) days: u32,
    purged: Mutex<Option<i64>>,
    files: Mutex<HashMap<String, What>>,
    /// The devices whose `last_used` is this minute already.
    used: Mutex<(i64, HashSet<String>)>,
}

impl Activity {
    pub(super) fn new(store: Option<Arc<dyn ActivityStore>>, days: u32) -> Self {
        let store = store.filter(|_| days > 0);
        Self {
            days: if store.is_some() { days } else { 0 },
            store,
            purged: Mutex::new(None),
            files: Mutex::new(HashMap::new()),
            used: Mutex::new((i64::MIN, HashSet::new())),
        }
    }
}

/// Whether to erase what is old: once a minute at most.
pub(super) fn due(last: &mut Option<i64>, now: i64) -> bool {
    if last.is_some_and(|at| (now - at).abs() < 60) {
        return false;
    }
    *last = Some(now);
    true
}

impl Server {
    /// Notes when the device's token last came, to the minute (L-5.8-4):
    /// written once a minute at most.
    pub(super) fn device_used(&self, request: &Request, caller: &Caller) {
        let (Some(gate), Some(device)) = (&self.gate, &caller.device_id) else {
            return;
        };
        let minute = self.now().div_euclid(60) * 60;
        {
            let mut used = self
                .activity
                .used
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if used.0 != minute {
                *used = (minute, HashSet::new());
            }
            if !used.1.insert(device.clone()) {
                return;
            }
        }
        if let Err(error) = gate.auth.tokens.used(device, minute) {
            self.failed(request, &error.to_string());
        }
    }

    /// Keeps an item of an account's activity; one that cannot be kept fails
    /// nothing else: [`Options::on_error`](super::Options::on_error) is told.
    fn note(&self, user: &str, device_id: &str, device: &str, kind: &str, what: Option<What>) {
        let (Some(store), Some(gate)) = (&self.activity.store, &self.gate) else {
            return;
        };
        let _work = self.underway.begin();
        if !self.remains(user) {
            return;
        }
        let now = self.now();
        let id = format!("a_{}", to_base64url(&random(gate.auth.entropy.as_ref(), 9)));
        let mut item = StoredActivity::new(&id, user, kind, now, device, device_id);
        if let Some(what) = what {
            item.platform = Some(what.platform);
            item.title_id = what.title_id;
            item.homebrew = what.homebrew;
            item.name = what.name;
        }
        let kept = self
            .purge_activity(store.as_ref())
            .and_then(|()| store.add(item, now - DAY));
        if let Err(error) = kept {
            self.failed(&Request::internal(), &error.to_string());
        }
    }

    /// Whether something may still be kept for `user`: not for an account deleted meanwhile
    /// (L-5.7-7). A store that fails is told, and keeps nothing.
    pub(super) fn remains(&self, user: &str) -> bool {
        let Some(gate) = &self.gate else {
            return true;
        };
        match gate.auth.accounts.account(user) {
            Ok(found) => found.is_some(),
            Err(error) => {
                self.failed(&Request::internal(), &error.to_string());
                false
            }
        }
    }

    fn purge_activity(&self, store: &dyn ActivityStore) -> Result<(), StoreError> {
        let mut purged = self
            .activity
            .purged
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if due(&mut purged, self.now()) {
            store.purge(self.now() - i64::from(self.activity.days) * DAY)?;
        }
        Ok(())
    }

    /// Notes that a device was paired, or signed out.
    pub(super) fn note_device(&self, user: &str, device_id: &str, device: &str, kind: &str) {
        self.note(user, device_id, device, kind, None);
    }

    /// Notes what the calling device did about a title: a backup, a request.
    pub(super) fn note_title(&self, caller: &Caller, kind: &str, platform: &str, title_id: &str) {
        if let (Some(user), Some(id), true) = (
            &caller.name,
            &caller.device_id,
            self.activity.store.is_some(),
        ) {
            let what = What {
                platform: platform.to_owned(),
                title_id: Some(title_id.to_owned()),
                homebrew: None,
                name: self.title_name(platform, title_id),
            };
            let device = caller.device.as_deref().unwrap_or("?");
            self.note(user, id, device, kind, Some(what));
        }
    }

    /// Notes that a device read a file of an app or of a homebrew. What it is
    /// is looked up once per file, whose id never names another.
    pub(super) fn note_download(&self, request: &Request, caller: &Caller, file: &str) {
        let (Some(user), Some(id), true) = (
            &caller.name,
            &caller.device_id,
            self.activity.store.is_some(),
        ) else {
            return;
        };
        let known = || {
            self.activity
                .files
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        let found = known().get(file).cloned();
        let what = if let Some(what) = found {
            what
        } else {
            let Some(what) = self.what_is(request, file) else {
                return;
            };
            let mut files = known();
            if files.len() >= FILES_KNOWN {
                files.clear();
            }
            files.insert(file.to_owned(), what.clone());
            what
        };
        let device = caller.device.as_deref().unwrap_or("?");
        self.note(user, id, device, "download", Some(what));
    }

    /// The app or the homebrew a file is of; `None` for another (a cheat set, an image).
    fn what_is(&self, request: &Request, file: &str) -> Option<What> {
        let tail = format!("/files/{file}");
        let apps = self.apps(request).ok()?;
        if let Some(app) = apps.into_iter().find(|a| a.file.ends_with(&tail)) {
            return Some(What {
                name: self.title_name(&app.platform, &app.title_id),
                platform: app.platform,
                title_id: Some(app.title_id),
                homebrew: None,
            });
        }
        if !self.lib.offers("homebrew") {
            return None;
        }
        // A library may name a package's file by its id alone, as an app's.
        let is = |path: &str| path == file || path.ends_with(&tail);
        self.lib
            .homebrew(&[])
            .ok()?
            .into_iter()
            .find(|e| packages_of(e).any(|p| is(&p.file)))
            .map(|entry| What {
                platform: entry.platform,
                title_id: None,
                homebrew: Some(entry.id),
                name: Some(entry.name),
            })
    }

    /// An account's activity, the newest first, without what is too old.
    pub(super) fn activity_of(
        &self,
        request: &Request,
        user: &str,
    ) -> Result<Vec<StoredActivity>, Problem> {
        let Some(store) = &self.activity.store else {
            return Ok(Vec::new());
        };
        self.purge_activity(store.as_ref())
            .and_then(|()| store.activity(user, self.now() - i64::from(self.activity.days) * DAY))
            .map_err(|e| self.store_error(request, &e))
    }

    /// Erases an account's activity (L-5.8-14), its own `DELETE` or its account's.
    pub(super) fn forget_activity(&self, request: &Request, user: &str) -> Result<(), Problem> {
        match &self.activity.store {
            None => Ok(()),
            Some(store) => store
                .forget(user)
                .map_err(|e| self.store_error(request, &e)),
        }
    }

    /// Revokes a device's token at once: its next request gets 401 and its
    /// streams end (SPEC.md § 5.8, L-5.8-6). It is noted in its account's
    /// activity. For an application's own pages too; false when there is no
    /// such device.
    ///
    /// # Errors
    ///
    /// [`Problem`] 500 when the tokens' store fails: the token may then still
    /// work.
    pub fn revoke_device(&self, id: &str) -> Result<bool, Problem> {
        let Ok(gate) = self.pairing_gate() else {
            return Ok(false);
        };
        let failed = |e: StoreError| self.store_error(&Request::internal(), &e);
        let record = gate
            .auth
            .tokens
            .list()
            .map_err(failed)?
            .into_iter()
            .map(|(_, record)| record)
            .find(|record| record.id == id);
        if !gate.auth.tokens.revoke_device(id).map_err(failed)? {
            return Ok(false);
        }
        if let Some(record) = record {
            self.note_device(&record.account, &record.id, &record.device, "signed_out");
            self.telemetry_device_gone(&record.account, &record.id);
            self.groups_device_gone(&record.account, &record.id);
        }
        self.wake_streams();
        Ok(true)
    }
}
