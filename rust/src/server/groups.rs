//! One account's devices together (SPEC.md § 28), on the server's side: what is
//! kept of them, and the routes.
//!
//! A [`GroupStore`] holds, for each account, homebrew, device and name, the last
//! sealed document taken, as sent, and reads none: it has no key.
//! [`MemoryGroups`] keeps them in memory, `SqliteGroups` (feature `sqlite`) in
//! a file. The server does the protocol's work: who may take part, the turns,
//! the limits and what is erased.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use super::admin::no_content;
use super::auth::{Caller, StoreError};
use super::respond::{json_reply, query};
use super::time::format_rfc3339;
use super::{Problem, Reply, Request, Server, document_but};
use crate::bytes::from_base64;
use crate::documents::SCHEMA;
use crate::generated::models::{
    GroupExchange, GroupExchangeDevices, GroupExchangeDevicesDocuments,
};
use crate::groups::{MAGIC, NAMES_LIMIT, SEALED_LEAST, SEALED_LIMIT, SEQ_LIMIT, is_name};
use crate::vocabulary::is_homebrew_id;

/// The most homebrews whose groups one device takes part in (L-28-10).
const HOMEBREWS_LIMIT: usize = 8;
/// One request: 16 documents in base64, and room.
const BODY: usize = 512 * 1024;
const SEALED_TEXT: usize = SEALED_LIMIT.div_ceil(3) * 4;

/// A sealed document as it was sent, and the store's count when it was kept.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredGroupDocument {
    /// The account.
    pub user: String,
    /// The homebrew of the group.
    pub homebrew: String,
    /// The device's id.
    pub device: String,
    /// The document's name.
    pub name: String,
    /// Its turn.
    pub seq: i64,
    /// The sealed bytes, in the base64 they came in.
    pub sealed: String,
    /// The store's count when it was kept, set by the store: what an answer's
    /// `since` is compared with.
    pub change: i64,
}

impl StoredGroupDocument {
    /// A document not yet kept, its `change` 0: for a [`GroupStore`] of the
    /// application's own to build again what it kept.
    #[must_use]
    pub fn new(
        user: &str,
        homebrew: &str,
        device: &str,
        name: &str,
        seq: i64,
        sealed: &str,
    ) -> Self {
        Self {
            user: user.to_owned(),
            homebrew: homebrew.to_owned(),
            device: device.to_owned(),
            name: name.to_owned(),
            seq,
            sealed: sealed.to_owned(),
            change: 0,
        }
    }
}

/// What the server keeps of its accounts' groups. The server calls it under one
/// lock of its own.
pub trait GroupStore: Send + Sync {
    /// What an account's devices keep, every homebrew.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn documents(&self, user: &str) -> Result<Vec<StoredGroupDocument>, StoreError>;
    /// Keeps each in place of the one of its account, homebrew, device and name,
    /// with the next `change`, set here.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn keep(&self, documents: &[StoredGroupDocument]) -> Result<(), StoreError>;
    /// The `change` of the last document kept, never one given before.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn change(&self) -> Result<i64, StoreError>;
    /// Notes when a device last passed, to the minute.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn saw(&self, device: &str, at: &str) -> Result<(), StoreError>;
    /// When a device last passed, as [`saw`](Self::saw) was told.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn seen(&self, device: &str) -> Result<Option<String>, StoreError>;
    /// The accounts whose devices keep something.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn users(&self) -> Result<Vec<String>, StoreError>;
    /// Erases an account's documents, of one homebrew or all, of one device or
    /// all.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn erase(
        &self,
        user: &str,
        homebrew: Option<&str>,
        device: Option<&str>,
    ) -> Result<(), StoreError>;
    /// Erases everything: the owner turned the family off (L-28-12).
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn clear(&self) -> Result<(), StoreError>;
}

#[derive(Debug, Default)]
struct Held {
    documents: BTreeMap<(String, String, String, String), StoredGroupDocument>,
    seen: HashMap<String, String>,
    change: i64,
}

/// Groups held in memory: gone with the process, which L-28-40 has its devices
/// send again.
#[derive(Debug)]
pub struct MemoryGroups {
    held: Mutex<Held>,
}

impl MemoryGroups {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        // From the clock: a `since` from before a restart stays behind what is
        // kept after it.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let held = Held {
            change: i64::try_from(now.as_millis()).unwrap_or_default(),
            ..Held::default()
        };
        Self {
            held: Mutex::new(held),
        }
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for MemoryGroups {
    fn default() -> Self {
        Self::new()
    }
}

impl GroupStore for MemoryGroups {
    fn documents(&self, user: &str) -> Result<Vec<StoredGroupDocument>, StoreError> {
        let held = self.held();
        let found = held.documents.values().filter(|d| d.user == user);
        Ok(found.cloned().collect())
    }

    fn keep(&self, documents: &[StoredGroupDocument]) -> Result<(), StoreError> {
        let mut held = self.held();
        for d in documents {
            held.change += 1;
            let mut kept = d.clone();
            kept.change = held.change;
            let key = (
                d.user.clone(),
                d.homebrew.clone(),
                d.device.clone(),
                d.name.clone(),
            );
            held.documents.insert(key, kept);
        }
        Ok(())
    }

    fn change(&self) -> Result<i64, StoreError> {
        Ok(self.held().change)
    }

    fn saw(&self, device: &str, at: &str) -> Result<(), StoreError> {
        self.held().seen.insert(device.to_owned(), at.to_owned());
        Ok(())
    }

    fn seen(&self, device: &str) -> Result<Option<String>, StoreError> {
        Ok(self.held().seen.get(device).cloned())
    }

    fn users(&self) -> Result<Vec<String>, StoreError> {
        let held = self.held();
        let mut users: Vec<String> = held.documents.values().map(|d| d.user.clone()).collect();
        users.dedup(); // in the order of the keys, the account first
        Ok(users)
    }

    fn erase(
        &self,
        user: &str,
        homebrew: Option<&str>,
        device: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut held = self.held();
        let Held {
            documents, seen, ..
        } = &mut *held;
        documents.retain(|_, d| {
            d.user != user
                || homebrew.is_some_and(|h| d.homebrew != h)
                || device.is_some_and(|x| d.device != x)
        });
        let still: HashSet<&str> = documents.values().map(|d| d.device.as_str()).collect();
        seen.retain(|device, _| still.contains(device.as_str()));
        Ok(())
    }

    fn clear(&self) -> Result<(), StoreError> {
        let mut held = self.held();
        held.documents.clear();
        held.seen.clear();
        Ok(())
    }
}

/// The groups of a server.
pub(super) struct Groups {
    store: Arc<dyn GroupStore>,
    lock: Mutex<()>,
    on: AtomicBool,
    new: AtomicBool,
    /// The minute everyone's was last swept.
    swept: Mutex<i64>,
}

impl Groups {
    /// One turned off erases what an earlier one kept (L-28-12).
    pub(super) fn new(store: Arc<dyn GroupStore>, on: bool, new: bool) -> Result<Self, StoreError> {
        if !on {
            store.clear()?;
        }
        Ok(Self {
            store,
            lock: Mutex::new(()),
            on: AtomicBool::new(on),
            new: AtomicBool::new(new),
            swept: Mutex::new(i64::MIN),
        })
    }

    fn lock(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn bad() -> Problem {
    Problem::bad_request(
        "documents is 0 to 16 of {name, seq, sealed}, each name once (SPEC.md § 28).",
    )
}

fn too_large(detail: &str) -> Problem {
    Problem::new(413, "too_large", detail)
}

fn homebrew_of(homebrew: &str) -> Result<&str, Problem> {
    if is_homebrew_id(homebrew) {
        Ok(homebrew)
    } else {
        Err(Problem::bad_request("Not a homebrew's id (SPEC.md § 8.1)."))
    }
}

/// (name, seq, sealed) of one document sent. What is not sealed is refused, and
/// never kept (L-28-9).
fn sent_document(value: &Value) -> Result<(&str, i64, &str), Problem> {
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .filter(|n| is_name(n));
    let seq = value.get("seq").and_then(Value::as_i64);
    let sealed = value.get("sealed").and_then(Value::as_str);
    let (Some(name), Some(seq), Some(sealed)) = (name, seq, sealed) else {
        return Err(bad());
    };
    if !(1..=SEQ_LIMIT).contains(&seq) {
        return Err(bad());
    }
    let large = || too_large("A sealed document is 16384 bytes at most (SPEC.md § 28).");
    if sealed.len() > SEALED_TEXT {
        return Err(large());
    }
    let raw = from_base64(sealed).ok_or_else(bad)?;
    if raw.len() > SEALED_LIMIT {
        return Err(large());
    }
    if raw.len() < SEALED_LEAST || !raw.starts_with(MAGIC) {
        return Err(Problem::bad_request(
            "A group's document begins with LTNGRP01 (SPEC.md § 28).",
        ));
    }
    Ok((name, seq, sealed))
}

impl Server {
    /// Whether the owner has the family of one account's devices together on
    /// (SPEC.md § 28).
    #[must_use]
    pub fn groups_on(&self) -> bool {
        self.groups
            .as_ref()
            .is_some_and(|g| g.on.load(Ordering::SeqCst))
    }

    /// The owner's switch of one account's devices together. Turned off,
    /// everything they left is erased (L-28-12).
    ///
    /// # Errors
    ///
    /// [`Problem`] 500 when the store fails: it may then still hold documents.
    pub fn set_groups_on(&self, on: bool) -> Result<(), Problem> {
        let Some(groups) = &self.groups else {
            return Ok(());
        };
        let _held = groups.lock();
        groups.on.store(on, Ordering::SeqCst);
        if on {
            return Ok(());
        }
        let cleared = groups.store.clear();
        cleared.map_err(|e| self.store_error(&Request::internal(), &e))
    }

    /// Whether the server takes a device that keeps nothing in a group yet
    /// (L-28-5).
    #[must_use]
    pub fn groups_new(&self) -> bool {
        self.groups
            .as_ref()
            .is_some_and(|g| g.new.load(Ordering::SeqCst))
    }

    /// Closes the groups to new devices, or opens them again, from the next
    /// request: the handshake says `limits.groups_new`.
    pub fn set_groups_new(&self, open: bool) {
        if let Some(groups) = &self.groups {
            groups.new.store(open, Ordering::SeqCst);
        }
    }

    /// Erases what a device that signed out, or was revoked, left (L-28-12).
    pub(super) fn groups_device_gone(&self, user: &str, device_id: &str) {
        let Some(groups) = &self.groups else {
            return;
        };
        let held = groups.lock();
        let gone = groups.store.erase(user, None, Some(device_id));
        drop(held);
        if let Err(error) = gone {
            self.failed(&Request::internal(), &error.to_string()); // it goes at the next sweep
        }
    }

    /// An account deleted (L-28-12).
    pub(super) fn forget_groups(&self, request: &Request, user: &str) -> Result<(), Problem> {
        let Some(groups) = &self.groups else {
            return Ok(());
        };
        let _held = groups.lock();
        let erased = groups.store.erase(user, None, None);
        erased.map_err(|e| self.store_error(request, &e))
    }

    /// Erases what devices without an access left (L-28-12): a token revoked,
    /// expired or signed out. For one account at once, or for all of them, once
    /// a minute at most.
    pub(super) fn sweep_groups(&self, user: Option<&str>) -> Result<(), StoreError> {
        let (Some(groups), Some(gate)) = (&self.groups, &self.gate) else {
            return Ok(());
        };
        let users = if let Some(user) = user {
            vec![user.to_owned()]
        } else {
            let minute = self.now().div_euclid(60);
            let mut swept = groups.swept.lock().unwrap_or_else(PoisonError::into_inner);
            if *swept == minute {
                return Ok(());
            }
            *swept = minute;
            drop(swept);
            groups.store.users()?
        };
        for user in users {
            let _held = groups.lock();
            let kept = groups.store.documents(&user)?;
            let devices: HashSet<String> = kept.into_iter().map(|d| d.device).collect();
            // Read last: a device just paired is there.
            let now = self.now();
            let live: HashSet<String> = gate
                .auth
                .tokens
                .list()?
                .into_iter()
                .map(|(_, record)| record)
                .filter(|r| r.account == user && r.expires.is_none_or(|expires| now < expires))
                .map(|r| r.id)
                .collect();
            for gone in devices.difference(&live) {
                groups.store.erase(&user, None, Some(gone))?;
            }
        }
        Ok(())
    }

    /// The caller's account and device, its account's and no other's,
    /// administrators included (L-28-8). Nothing of a group is in the account's
    /// activity, and no event tells of it.
    fn group_caller<'a>(
        &'a self,
        caller: &'a Caller,
    ) -> Result<(&'a Groups, &'a str, &'a str), Problem> {
        match (&self.groups, &caller.name, &caller.device_id) {
            (Some(groups), Some(user), Some(device)) => Ok((groups, user, device)),
            _ => Err(Problem::not_found("This server does not offer it.")),
        }
    }

    /// `POST <base>/v1/groups/{homebrew}`.
    pub(super) fn handle_group_exchange(
        &self,
        request: &Request,
        caller: &Caller,
        homebrew: &str,
    ) -> Result<Reply, Problem> {
        query(request)?;
        let homebrew = homebrew_of(homebrew)?;
        let body = document_but(request, BODY, Some("sealed"))?;
        let since = match body.get("since") {
            None | Some(Value::Null) => None,
            Some(Value::String(since)) => Some(since.as_str()),
            Some(_) => return Err(Problem::bad_request("since is a string (SPEC.md § 28).")),
        };
        let documents = body
            .get("documents")
            .and_then(Value::as_array)
            .filter(|d| d.len() <= NAMES_LIMIT)
            .ok_or_else(bad)?;
        let sent = documents
            .iter()
            .map(sent_document)
            .collect::<Result<Vec<_>, _>>()?;
        let names: HashSet<&str> = sent.iter().map(|(name, ..)| *name).collect();
        if names.len() != sent.len() {
            return Err(bad());
        }
        let (groups, user, device) = self.group_caller(caller)?;
        let failed = |e: StoreError| self.store_error(request, &e);
        self.sweep_groups(Some(user)).map_err(failed)?;
        let answer = self.exchange(request, groups, (user, device, homebrew), since, &sent)?;
        json_reply(request, 200, &answer)
    }

    fn exchange(
        &self,
        request: &Request,
        groups: &Groups,
        (user, device, homebrew): (&str, &str, &str),
        since: Option<&str>,
        sent: &[(&str, i64, &str)],
    ) -> Result<GroupExchange, Problem> {
        let failed = |e: StoreError| self.store_error(request, &e);
        let store = &groups.store;
        let _held = groups.lock();
        if !groups.on.load(Ordering::SeqCst) {
            return Err(Problem::not_found("This server does not offer it."));
        }
        let count = store.change().map_err(failed)?;
        // A `since` this server no longer knows gives everything, and no error.
        let seen_up_to = since
            .and_then(|s| s.strip_prefix("g_"))
            .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|n| n.parse::<i64>().ok())
            .filter(|n| *n <= count)
            .unwrap_or(0);
        let mut kept = store.documents(user).map_err(failed)?;
        let mine: HashMap<&str, i64> = kept
            .iter()
            .filter(|d| d.homebrew == homebrew && d.device == device)
            .map(|d| (d.name.as_str(), d.seq))
            .collect();
        if !sent.is_empty() {
            if mine.is_empty() && !groups.new.load(Ordering::SeqCst) {
                return Err(Problem::new(
                    403,
                    "forbidden",
                    "This server takes no new device in a group (SPEC.md § 28).",
                ));
            }
            let others: HashSet<&str> = kept
                .iter()
                .filter(|d| d.device == device && d.homebrew != homebrew)
                .map(|d| d.homebrew.as_str())
                .collect();
            if others.len() >= HOMEBREWS_LIMIT {
                return Err(too_large(
                    "A device takes part in 8 homebrews' groups at most.",
                ));
            }
            let mut names: HashSet<&str> = mine.keys().copied().collect();
            names.extend(sent.iter().map(|(name, ..)| *name));
            if names.len() > NAMES_LIMIT {
                return Err(too_large(
                    "A device keeps 16 names for one homebrew at most.",
                ));
            }
        }
        // One sent again, or older, is ignored, not refused (L-28-7).
        let newer: Vec<StoredGroupDocument> = sent
            .iter()
            .filter(|(name, seq, _)| mine.get(name).is_none_or(|kept| seq > kept))
            .map(|(name, seq, sealed)| {
                StoredGroupDocument::new(user, homebrew, device, name, *seq, sealed)
            })
            .collect();
        if !newer.is_empty() {
            store.keep(&newer).map_err(failed)?;
            kept = store.documents(user).map_err(failed)?;
        }
        kept.retain(|d| d.homebrew == homebrew);
        kept.sort_by(|a, b| (&a.device, &a.name).cmp(&(&b.device, &b.name)));
        let now = self.now();
        let now = format_rfc3339(now - now.rem_euclid(60));
        if kept.iter().any(|d| d.device == device)
            && store.seen(device).map_err(failed)?.as_deref() != Some(now.as_str())
        {
            store.saw(device, &now).map_err(failed)?;
        }
        let entry = |id: &str, current: bool, seen: Option<String>| GroupExchangeDevices {
            device_id: id.to_owned(),
            current,
            seen,
            documents: kept
                .iter()
                .filter(|d| d.device == id && (current || d.change > seen_up_to))
                .map(|d| GroupExchangeDevicesDocuments {
                    name: d.name.clone(),
                    seq: d.seq,
                    sealed: (!current).then(|| d.sealed.clone()),
                    extra: Map::new(),
                })
                .collect(),
            extra: Map::new(),
        };
        let mut devices = vec![entry(device, true, None)];
        let others: std::collections::BTreeSet<&str> = kept
            .iter()
            .map(|d| d.device.as_str())
            .filter(|id| *id != device)
            .collect();
        for other in others {
            let seen = store.seen(other).map_err(failed)?;
            devices.push(entry(other, false, seen));
        }
        Ok(GroupExchange {
            schema: SCHEMA,
            since: format!("g_{}", store.change().map_err(failed)?),
            devices,
            extra: Map::new(),
        })
    }

    /// `DELETE <base>/v1/groups/{homebrew}` (`every`) and
    /// `DELETE <base>/v1/groups/{homebrew}/devices/current`.
    pub(super) fn handle_group_erase(
        &self,
        request: &Request,
        caller: &Caller,
        homebrew: &str,
        every: bool,
    ) -> Result<Reply, Problem> {
        query(request)?;
        let homebrew = homebrew_of(homebrew)?;
        let (groups, user, device) = self.group_caller(caller)?;
        let _held = groups.lock();
        let device = (!every).then_some(device);
        let erased = groups.store.erase(user, Some(homebrew), device);
        erased.map_err(|e| self.store_error(request, &e))?;
        Ok(no_content(request))
    }
}
