//! What a server signs for when it is away (SPEC.md § 27), and what it keeps to
//! take it back: [`Options::offline`](super::Options::offline).
//!
//! A permit cannot be called back. So the server remembers the list of each one
//! that is still good, and compares it, at each request of the family, with what
//! its device may read now: whatever took a right away (a device revoked, an
//! account frozen, a file hidden or removed, a rating cap), what changed is
//! withdrawn, without a hook in each place that changes a right.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{Map, Value};
use url::Url;

use super::admin::no_content;
use super::auth::{Caller, StoreError, granted};
use super::caps::Hider;
use super::library::random_id;
use super::respond::{json_reply, platform_of, query};
use super::time::format_rfc3339;
use super::{LibraryError, Problem, Reply, Request, Server, document};
use crate::digest::sha256;
use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::generated::models::{
    App, HandshakeOffline, Homebrew, Offline, OfflineCard, OfflineFiles, OfflineList,
    OfflineMirror, OfflineWithdrawn,
};
use crate::homebrew::packages_of;
use crate::offline::{
    CardPayload, FILES_LIMIT, LIFETIME, LIFETIME_RANGE, PermitPayload, WITHDRAWN_LIMIT, Withdrawn,
    files_root, permit_mirrors, sign_card, sign_permit, sign_withdrawn,
};
use crate::peers::{MIRRORS_LIMIT, is_peer_uid, is_private_address, plain_http_to_peer};
use crate::ratings::stricter_cap;
use crate::signatures::{DeviceKey, keyid};
use crate::vocabulary::is_sha256_hex;

/// The permits followed for one device and one platform: more than one only
/// while a file is away for a moment.
const PERMITS_FOLLOWED: usize = 8;
/// The consoles one device may have a card for.
const CARDS_KEPT: usize = 4;
/// The trees kept, and the pairs of lists compared.
const ROOTS_KEPT: usize = 64;
const PAIRS_KEPT: usize = 1024;

type Answer<T> = std::result::Result<T, Problem>;
type Stored<T> = std::result::Result<T, StoreError>;

/// What the server's owner chose of the permits, which [`Server::set_offline`]
/// changes while it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineSettings {
    /// Offers the family to nobody.
    pub off: bool,
    /// How many seconds a permit is good, an hour to 30 days (a week by
    /// default): the longest that a right withdrawn can last at a holder cut off
    /// from the server, which an owner is told where they set it (L-27.7-1).
    pub lifetime: i64,
    /// Whether consoles give files on a permit too (§ 27.5); not by default.
    pub peers: bool,
}

impl Default for OfflineSettings {
    fn default() -> Self {
        Self {
            off: false,
            lifetime: LIFETIME,
            peers: false,
        }
    }
}

impl OfflineSettings {
    fn valid(&self) -> Result<()> {
        if !LIFETIME_RANGE.contains(&self.lifetime) {
            return Err(Error::field(
                "3600 to 2592000 seconds (SPEC.md § 27)",
                "offline.lifetime",
            ));
        }
        Ok(())
    }
}

/// Who asks for a permit.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OfflineQuery {
    /// The platform the caller named, if any.
    pub platform: Option<String>,
    /// Its network address, as the server sees it behind the proxies it trusts.
    pub address: Option<IpAddr>,
    /// The name of its account.
    pub account: String,
    /// The id of its device.
    pub device_id: String,
}

/// Names the mirrors that take permits (SPEC.md § 27.1), each with a
/// [`Holder`](super::Holder). An error is told to
/// [`Options::on_error`](super::Options::on_error), and the permit goes without any.
pub type OfflineMirrorNamer =
    Arc<dyn Fn(&OfflineQuery) -> std::result::Result<Vec<OfflineMirror>, String> + Send + Sync>;

/// The SHA-256 of the files that the library lacks for a moment, on a disk that
/// was unplugged: they are not withdrawn for that. It fails with
/// [`Problem::unavailable`] while what the library holds is not known, during a
/// scan.
pub type OfflineAway =
    Arc<dyn Fn() -> std::result::Result<Vec<String>, LibraryError> + Send + Sync>;

/// Permits, with which a client goes on with a mirror or a console nearby while
/// the server is away (SPEC.md § 27): give it to
/// [`Options::offline`](super::Options::offline).
#[derive(Clone)]
#[non_exhaustive]
pub struct OfflineOptions {
    /// Where the server keeps what it signed. One that forgot it would never
    /// withdraw it (L-27.3-2): a real server keeps it in a file, with
    /// `SqliteOffline` (feature `sqlite`).
    pub store: Arc<dyn OfflineStore>,
    /// What the server's owner chose.
    pub settings: OfflineSettings,
    /// Names the mirrors that take permits; none by default.
    pub mirrors: Option<OfflineMirrorNamer>,
    /// Says which files are away for a moment; none by default.
    pub away: Option<OfflineAway>,
}

impl OfflineOptions {
    /// Permits kept in `store`, with the default settings, and no mirror.
    #[must_use]
    pub fn new(store: Arc<dyn OfflineStore>) -> Self {
        Self {
            store,
            settings: OfflineSettings::default(),
            mirrors: None,
            away: None,
        }
    }
}

/// A permit still good, as the server follows it: whose, and the list it stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPermit {
    /// What the store calls it, from 1, higher for each one added; [`OfflineState::add`] gives it.
    pub id: i64,
    /// The device's id.
    pub device: String,
    /// The platform it asked for; `None` for all.
    pub platform: Option<String>,
    /// The `keyid` of its key.
    pub key: String,
    /// When the permit was made.
    pub iat: i64,
    /// The latest end of the permits this one stands for.
    pub exp: i64,
    /// The root of its list.
    pub root: String,
}

/// The card of a console that shares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCard {
    /// Its peer's uid.
    pub peer: String,
    /// The device it was given to.
    pub device: String,
    /// When it ends.
    pub exp: i64,
}

/// What an [`OfflineStore`] keeps, inside one change of it.
#[allow(clippy::missing_errors_doc)] // each fails when its store does
pub trait OfflineState {
    /// All the permits, the oldest first.
    fn permits(&mut self) -> std::result::Result<Vec<StoredPermit>, StoreError>;
    /// The list of this root, in ascending order; empty when no permit has it.
    fn files(&mut self, root: &str) -> std::result::Result<Arc<[String]>, StoreError>;
    /// Follows a permit, whose list is `files`, in ascending order; its `id` is
    /// the store's to give, never one it gave before.
    fn add(
        &mut self,
        permit: &StoredPermit,
        files: &Arc<[String]>,
    ) -> std::result::Result<(), StoreError>;
    /// Follows it no more; its list goes with the last permit that has it.
    fn drop_permit(&mut self, permit: &StoredPermit) -> std::result::Result<(), StoreError>;
    /// When what was withdrawn last changed, 0 at first.
    fn withdrawn_at(&mut self) -> std::result::Result<i64, StoreError>;
    /// What was withdrawn.
    fn withdrawn(&mut self) -> std::result::Result<Withdrawn, StoreError>;
    /// Adds these entries, or puts them later, never earlier, and says that the
    /// list changed at their `iat`.
    fn withdraw(&mut self, entries: &Withdrawn) -> std::result::Result<(), StoreError>;
    /// Drops the entries of before that time, and says that the list changed at
    /// `iat` if there were any.
    fn forget_withdrawn(&mut self, iat: i64, before: i64) -> std::result::Result<bool, StoreError>;
    /// The cards, by their peers.
    fn cards(&mut self) -> std::result::Result<Vec<StoredCard>, StoreError>;
    /// Keeps a card, in place of the one of the same peer.
    fn keep_card(&mut self, card: &StoredCard) -> std::result::Result<(), StoreError>;
    /// Drops the card of this peer.
    fn drop_card(&mut self, peer: &str) -> std::result::Result<(), StoreError>;
    /// The value of the account `user` in a permit: `fresh` the first time, and
    /// that one after (L-27.1-4).
    fn account(&mut self, user: &str, fresh: &str) -> std::result::Result<String, StoreError>;
    /// Forgets that value.
    fn forget_account(&mut self, user: &str) -> std::result::Result<(), StoreError>;
}

/// The work of one change of an [`OfflineStore`].
pub type OfflineWork<'a> =
    dyn FnMut(&mut dyn OfflineState) -> std::result::Result<(), StoreError> + 'a;

/// Where a server keeps what it signed (SPEC.md § 27).
pub trait OfflineStore: Send + Sync {
    /// Runs `work` on what is kept, once: one change at a time, for all the
    /// processes of the server, whole or not at all (when `work` fails, nothing
    /// is kept), and once made, it outlives a power cut.
    ///
    /// # Errors
    ///
    /// That of `work`, or when the store fails.
    fn changing(&self, work: &mut OfflineWork<'_>) -> std::result::Result<(), StoreError>;
}

#[derive(Debug, Clone, Default)]
struct MemoryState {
    next: i64,
    permits: Vec<StoredPermit>,
    lists: HashMap<String, Arc<[String]>>,
    withdrawn: Withdrawn,
    cards: BTreeMap<String, StoredCard>,
    accounts: HashMap<String, String>,
}

/// An [`OfflineStore`] in memory, for tests and demos: a server that restarts
/// with it forgets the permits it signed, and never withdraws them.
#[derive(Debug, Default)]
pub struct MemoryOffline {
    state: Mutex<MemoryState>,
}

impl MemoryOffline {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Puts each of `more` in `entries`, or later there, never earlier.
fn put_later(entries: &mut BTreeMap<String, i64>, more: &BTreeMap<String, i64>) {
    for (name, at) in more {
        let kept = entries.entry(name.clone()).or_insert(*at);
        *kept = (*kept).max(*at);
    }
}

impl OfflineState for MemoryState {
    fn permits(&mut self) -> Stored<Vec<StoredPermit>> {
        Ok(self.permits.clone())
    }

    fn files(&mut self, root: &str) -> Stored<Arc<[String]>> {
        Ok(self.lists.get(root).cloned().unwrap_or_default())
    }

    fn add(&mut self, permit: &StoredPermit, files: &Arc<[String]>) -> Stored<()> {
        self.lists
            .entry(permit.root.clone())
            .or_insert_with(|| Arc::clone(files));
        self.next += 1;
        self.permits.push(StoredPermit {
            id: self.next,
            ..permit.clone()
        });
        Ok(())
    }

    fn drop_permit(&mut self, permit: &StoredPermit) -> Stored<()> {
        self.permits.retain(|p| p.id != permit.id);
        if !self.permits.iter().any(|p| p.root == permit.root) {
            self.lists.remove(&permit.root);
        }
        Ok(())
    }

    fn withdrawn_at(&mut self) -> Stored<i64> {
        Ok(self.withdrawn.iat)
    }

    fn withdrawn(&mut self) -> Stored<Withdrawn> {
        Ok(self.withdrawn.clone())
    }

    fn withdraw(&mut self, entries: &Withdrawn) -> Stored<()> {
        put_later(&mut self.withdrawn.keys, &entries.keys);
        put_later(&mut self.withdrawn.files, &entries.files);
        self.withdrawn.iat = entries.iat;
        Ok(())
    }

    fn forget_withdrawn(&mut self, iat: i64, before: i64) -> Stored<bool> {
        let w = &mut self.withdrawn;
        let count = w.keys.len() + w.files.len();
        w.keys.retain(|_, at| *at >= before);
        w.files.retain(|_, at| *at >= before);
        let fewer = w.keys.len() + w.files.len() < count;
        if fewer {
            w.iat = iat;
        }
        Ok(fewer)
    }

    fn cards(&mut self) -> Stored<Vec<StoredCard>> {
        Ok(self.cards.values().cloned().collect())
    }

    fn keep_card(&mut self, card: &StoredCard) -> Stored<()> {
        self.cards.insert(card.peer.clone(), card.clone());
        Ok(())
    }

    fn drop_card(&mut self, peer: &str) -> Stored<()> {
        self.cards.remove(peer);
        Ok(())
    }

    fn account(&mut self, user: &str, fresh: &str) -> Stored<String> {
        let kept = self.accounts.entry(user.to_owned());
        Ok(kept.or_insert_with(|| fresh.to_owned()).clone())
    }

    fn forget_account(&mut self, user: &str) -> Stored<()> {
        self.accounts.remove(user);
        Ok(())
    }
}

impl OfflineStore for MemoryOffline {
    fn changing(&self, work: &mut OfflineWork<'_>) -> Stored<()> {
        let mut state = held(&self.state);
        let mut next = state.clone();
        work(&mut next)?;
        *state = next;
        Ok(())
    }
}

fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What was worked out for a key, for `limit` keys at most.
struct Remembered<K, V> {
    limit: usize,
    held: Mutex<HashMap<K, V>>,
}

impl<K: Eq + Hash, V: Clone> Remembered<K, V> {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            held: Mutex::default(),
        }
    }

    fn get(&self, key: &K) -> Option<V> {
        held(&self.held).get(key).cloned()
    }

    fn keep(&self, key: K, value: V) {
        let mut held = held(&self.held);
        if held.len() >= self.limit {
            held.clear();
        }
        held.insert(key, value);
    }
}

/// The files a device may read now: every one, and those its permit lists, in
/// ascending order, whose tree has the root.
struct Readable {
    every: HashSet<String>,
    files: Arc<[String]>,
    root: String,
}

impl Readable {
    /// Whether its permit lists all of them.
    fn whole(&self) -> bool {
        self.every.len() == self.files.len()
    }

    fn lists(&self, file: &String) -> bool {
        self.files.binary_search(file).is_ok()
    }
}

/// What a server signs in advance, over an [`OfflineStore`].
pub(super) struct Permits {
    store: Arc<dyn OfflineStore>,
    key: DeviceKey,
    mirrors: Option<OfflineMirrorNamer>,
    away: Option<OfflineAway>,
    settings: Mutex<OfflineSettings>,
    /// The last list of what was withdrawn that was signed.
    signed: Mutex<Option<Arc<OfflineWithdrawn>>>,
    /// The roots, by the SHA-256 of the lists: the tree of a large library is
    /// long to make, and changes only with it.
    roots: Remembered<[u8; 32], String>,
    /// The pairs of roots of which nothing of the first is missing in the second.
    complete: Remembered<(String, String), ()>,
}

impl Permits {
    pub(super) fn new(options: OfflineOptions, key: DeviceKey) -> Result<Self> {
        options.settings.valid()?;
        Ok(Self {
            store: options.store,
            key,
            mirrors: options.mirrors,
            away: options.away,
            settings: Mutex::new(options.settings),
            signed: Mutex::default(),
            roots: Remembered::new(ROOTS_KEPT),
            complete: Remembered::new(PAIRS_KEPT),
        })
    }

    fn root_of(&self, files: &[String]) -> String {
        let name = sha256(files.concat().as_bytes());
        self.roots.get(&name).unwrap_or_else(|| {
            let root = files_root(files);
            self.roots.keep(name, root.clone());
            root
        })
    }

    fn readable(&self, every: HashSet<String>) -> Readable {
        let mut files: Vec<String> = every.iter().cloned().collect();
        files.sort_unstable();
        files.truncate(FILES_LIMIT);
        Readable {
            root: self.root_of(&files),
            files: files.into(),
            every,
        }
    }

    /// Withdraws what is no longer allowed, before any answer of the family
    /// (L-27.3-1): of the permits up to `last`.
    fn sweep(
        &self,
        state: &mut dyn OfflineState,
        rights: &mut Rights<'_>,
        last: i64,
        now: i64,
    ) -> Stored<()> {
        let mut gone = Withdrawn::default();
        let later = |entries: &mut BTreeMap<String, i64>, name: &str, at: i64| {
            let kept = entries.entry(name.to_owned()).or_insert(at);
            *kept = (*kept).max(at);
        };
        let mut before: Option<Withdrawn> = None;
        let mut missed: HashMap<(String, *const Readable), Arc<[String]>> = HashMap::new();
        for mut one in state.permits()? {
            if one.exp < now {
                state.drop_permit(&one)?;
                continue;
            }
            if one.id > last {
                continue;
            }
            let at = now.max(one.iat);
            let Some(allowed) = rights.of(&one.device, &one.key, one.platform.as_deref()) else {
                later(&mut gone.keys, &one.key, at);
                continue;
            };
            if allowed.root == one.root {
                continue;
            }
            let pair = (one.root.clone(), allowed.root.clone());
            if allowed.whole() && self.complete.get(&pair).is_some() {
                continue; // each list is compared once with what is read now
            }
            let compared = (one.root.clone(), Arc::as_ptr(&allowed));
            let missing = if let Some(missing) = missed.get(&compared) {
                Arc::clone(missing)
            } else {
                let listed = state.files(&one.root)?;
                let missing: Arc<[String]> = listed
                    .iter()
                    .filter(|f| !allowed.every.contains(*f))
                    .cloned()
                    .collect();
                missed.insert(compared, Arc::clone(&missing));
                missing
            };
            if missing.is_empty() && allowed.whole() {
                self.complete.keep(pair, ());
            }
            let unseen: HashSet<&String> = missing
                .iter()
                .filter(|f| !rights.away.contains(*f))
                .collect();
            if unseen.is_empty() {
                continue;
            }
            if before.is_none() {
                before = Some(state.withdrawn()?);
            }
            let known = before.as_ref().map(|w| &w.files);
            let listed = |f: &String| known.is_some_and(|k| k.contains_key(f));
            let more = gone.files.keys().filter(|f| !listed(f)).count()
                + unseen
                    .iter()
                    .filter(|f| !listed(f) && !gone.files.contains_key(**f))
                    .count();
            // Held still, for others: it is this device's right that went
            let another = unseen.iter().any(|f| rights.held.contains(*f));
            if another || known.map_or(0, BTreeMap::len) + more > WITHDRAWN_LIMIT {
                later(&mut gone.keys, &one.key, at);
                continue;
            }
            for file in &unseen {
                later(&mut gone.files, file, at);
            }
            let listed = state.files(&one.root)?;
            let rest: Arc<[String]> = listed
                .iter()
                .filter(|f| !unseen.contains(f))
                .cloned()
                .collect();
            state.drop_permit(&one)?;
            if !rest.is_empty() {
                one.root = self.root_of(&rest);
                state.add(&one, &rest)?;
            }
        }
        if !gone.keys.is_empty() || !gone.files.is_empty() {
            withdraw(state, now, gone)?;
        }
        // An entry stays until the permits that it ends have all expired (L-27.3-2)
        let iat = state.withdrawn_at()?.saturating_add(1).max(now);
        state.forget_withdrawn(iat, now - LIFETIME_RANGE.end())?;
        for card in state.cards()? {
            if card.exp < now {
                state.drop_card(&card.peer)?;
            }
        }
        Ok(())
    }
}

/// Withdraws these entries now, and follows no more the permits they end.
fn withdraw(state: &mut dyn OfflineState, now: i64, mut entries: Withdrawn) -> Stored<()> {
    entries.iat = state.withdrawn_at()?.saturating_add(1).max(now); // it grows (L-27.3-4)
    state.withdraw(&entries)?;
    for permit in state.permits()? {
        if entries
            .keys
            .get(&permit.key)
            .is_some_and(|at| *at >= permit.iat)
        {
            state.drop_permit(&permit)?;
        }
    }
    Ok(())
}

/// Who may read what, at one moment.
struct Rights<'a> {
    permits: &'a Permits,
    /// Every file the server serves to someone.
    held: HashSet<String>,
    /// Those on a disk that was unplugged for a moment, which need not be withdrawn.
    away: HashSet<String>,
    apps: Vec<App>,
    homebrew: Vec<Homebrew>,
    /// The devices that may have a permit, by their ids: their `keyid`, and the name of their cap.
    callers: HashMap<String, (String, String)>,
    /// What each cap hides, by its name.
    hiders: HashMap<String, Hider>,
    found: HashMap<(Option<String>, String), Arc<Readable>>,
}

impl Rights<'_> {
    /// What this device may read, for this platform (`None`: all); `None` when
    /// it is no longer one of the server's, with this key and the right to read
    /// the library.
    fn of(&mut self, device: &str, key: &str, platform: Option<&str>) -> Option<Arc<Readable>> {
        let (bound, cap) = self.callers.get(device)?;
        let hider = self.hiders.get(cap).filter(|_| bound == key)?;
        let name = (platform.map(str::to_owned), cap.clone());
        if let Some(found) = self.found.get(&name) {
            return Some(Arc::clone(found));
        }
        let asked = |p: &str| platform.is_none_or(|wanted| wanted == p);
        let mut every: HashSet<String> = self
            .apps
            .iter()
            .filter(|a| asked(&a.platform) && !hider.hides(&a.platform, &a.title_id))
            .map(|a| a.sha256.clone())
            .collect();
        for entry in &self.homebrew {
            if asked(&entry.platform) && !hider.hides_homebrew(entry) {
                every.extend(packages_of(entry).map(|p| p.sha256.clone()));
            }
        }
        let readable = Arc::new(self.permits.readable(every));
        self.found.insert(name, Arc::clone(&readable));
        Some(readable)
    }
}

impl Server {
    /// The settings of the permits in force; `off` without
    /// [`Options::offline`](super::Options::offline).
    #[must_use]
    pub fn offline_settings(&self) -> OfflineSettings {
        self.permits.as_ref().map_or_else(
            || OfflineSettings {
                off: true,
                ..OfflineSettings::default()
            },
            |permits| *held(&permits.settings),
        )
    }

    /// Changes the settings of the permits while the server runs. The permits
    /// given already stay good until they end: a shorter lifetime is for the
    /// next ones.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for a lifetime that is not 3600 to 2592000 seconds,
    /// or a server without [`Options::offline`](super::Options::offline).
    pub fn set_offline(&self, settings: OfflineSettings) -> Result<()> {
        let permits = self
            .permits
            .as_ref()
            .ok_or_else(|| Error::field("this server signs no permit", "offline"))?;
        settings.valid()?;
        *held(&permits.settings) = settings;
        Ok(())
    }

    /// The handshake's `offline`, for a caller that may have a permit.
    pub(super) fn offline_document(&self) -> HandshakeOffline {
        let settings = self.offline_settings();
        HandshakeOffline {
            lifetime: settings.lifetime,
            peers: Some(settings.peers),
            extra: Map::new(),
        }
    }

    fn signs(&self) -> Answer<&Permits> {
        self.permits
            .as_ref()
            .ok_or_else(|| Problem::not_found("This server does not offer it."))
    }

    /// What each of these devices may read at this moment, each answer worked out once.
    fn rights_now<'a>(
        &self,
        request: &Request,
        permits: &'a Permits,
        devices: &HashSet<String>,
    ) -> Answer<Rights<'a>> {
        let away = permits
            .away
            .as_ref()
            .map_or_else(|| Ok(Vec::new()), |away| away());
        let mut rights = Rights {
            permits,
            held: HashSet::new(),
            away: away
                .map_err(|e| self.fail(request, e))?
                .into_iter()
                .collect(),
            apps: self.apps(request)?,
            homebrew: Vec::new(),
            callers: HashMap::new(),
            hiders: HashMap::new(),
            found: HashMap::new(),
        };
        if self.lib.offers("homebrew") {
            rights.homebrew = self.lib.homebrew(&[]).map_err(|e| self.fail(request, e))?;
        }
        rights
            .held
            .extend(rights.apps.iter().map(|a| a.sha256.clone()));
        for entry in &rights.homebrew {
            rights
                .held
                .extend(packages_of(entry).map(|p| p.sha256.clone()));
        }
        let Some(gate) = &self.gate else {
            return Ok(rights);
        };
        let failed = |e: StoreError| self.store_error(request, &e);
        let now = self.now();
        let mut accounts = HashMap::new();
        for (_, record) in gate.auth.tokens.list().map_err(failed)? {
            let live = !record.suspended_at(now) && record.expires.is_none_or(|end| now < end);
            let Some(key) = record
                .key
                .as_ref()
                .filter(|_| live && devices.contains(&record.id))
            else {
                continue;
            };
            if !accounts.contains_key(&record.account) {
                let account = gate
                    .auth
                    .accounts
                    .account(&record.account)
                    .map_err(failed)?;
                accounts.insert(record.account.clone(), account);
            }
            let Some(account) = accounts.get(&record.account).and_then(Option::as_ref) else {
                continue;
            };
            if account.frozen_at(now) || !granted(&record, account).iter().any(|s| s == "library") {
                continue;
            }
            let cap = stricter_cap(record.rating_cap.clone(), account.rating_cap.clone());
            let name =
                serde_json::to_string(&cap).map_err(|e| self.failed(request, &e.to_string()))?;
            if !rights.hiders.contains_key(&name) {
                let hider =
                    Hider::read(self.lib.as_ref(), cap).map_err(|e| self.fail(request, e))?;
                rights.hiders.insert(name.clone(), hider);
            }
            rights.callers.insert(record.id.clone(), (keyid(key), name));
        }
        Ok(rights)
    }

    /// One change of the store, for the caller `device`, with what each device
    /// may read. That is read just before it, once the permits to judge are
    /// known: one that another request, or another process, adds meanwhile is
    /// not judged by it, since it may be of a device paired since. It is at the
    /// next request.
    fn change_offline(
        &self,
        request: &Request,
        device: &str,
        work: &mut dyn FnMut(&Permits, &mut dyn OfflineState, &mut Rights<'_>) -> Stored<()>,
    ) -> Answer<()> {
        let permits = self.signs()?;
        let failed = |e: StoreError| self.store_error(request, &e);
        let (mut devices, mut last) = (HashSet::from([device.to_owned()]), 0);
        permits
            .store
            .changing(&mut |state| {
                for permit in state.permits()? {
                    last = last.max(permit.id);
                    devices.insert(permit.device);
                }
                Ok(())
            })
            .map_err(failed)?;
        let mut rights = self.rights_now(request, permits, &devices)?;
        permits
            .store
            .changing(&mut |state| {
                permits.sweep(state, &mut rights, last, self.now())?;
                work(permits, state, &mut rights)
            })
            .map_err(failed)
    }

    /// A permit for this caller, and what it states. It fails when the server
    /// could not take it back, its lists of what was withdrawn being full.
    fn permit_for(
        &self,
        request: &Request,
        who: &Holding<'_>,
        platform: Option<&str>,
    ) -> Answer<(String, PermitPayload)> {
        let lifetime = self.offline_settings().lifetime;
        let key = keyid(who.key);
        let fresh = self
            .gate
            .as_ref()
            .map(|gate| random_id(gate.auth.entropy.as_ref(), "a_", 16))
            .unwrap_or_default();
        let mut made = None;
        self.change_offline(request, who.device, &mut |permits, state, rights| {
            let now = self.now();
            let allowed = rights
                .of(who.device, &key, platform)
                .unwrap_or_else(|| Arc::new(permits.readable(HashSet::new())));
            let (mut exp, mut followed, mut first) = (now, 0, i64::MAX);
            for permit in state.permits()? {
                if permit.device != who.device || permit.platform.as_deref() != platform {
                    continue;
                }
                // The new one stands for those whose list it holds; it is followed until the last of them ends
                if permit.root != allowed.root
                    && !state.files(&permit.root)?.iter().all(|f| allowed.lists(f))
                {
                    followed += 1;
                    first = first.min(permit.iat);
                    continue;
                }
                exp = exp.max(permit.exp);
                state.drop_permit(&permit)?;
            }
            if followed >= PERMITS_FOLLOWED {
                let ended = Withdrawn {
                    keys: BTreeMap::from([(key.clone(), first)]),
                    ..Withdrawn::default()
                };
                withdraw(state, now, ended)?;
            }
            let withdrawn = state.withdrawn()?;
            let kept = state.permits()?;
            let mut keys: HashSet<&str> = withdrawn.keys.keys().map(String::as_str).collect();
            keys.extend(kept.iter().map(|p| p.key.as_str()));
            keys.insert(&key);
            if keys.len() > WITHDRAWN_LIMIT {
                let detail = "Too many devices have a permit; try again later.";
                return Err(Problem::unavailable(detail, 0).into());
            }
            // Later than what ended others, of this device or of these files (L-27.3-3)
            let ends = withdrawn.files.iter().filter(|(f, _)| allowed.lists(f));
            let ends = ends
                .map(|(_, at)| *at)
                .chain(withdrawn.keys.get(&key).copied());
            let iat = ends.fold(now, |iat, at| iat.max(at.saturating_add(1)));
            let says = PermitPayload {
                account: state.account(who.account, &fresh)?,
                count: i64::try_from(allowed.files.len())?,
                exp: iat + lifetime,
                iat,
                key: *who.key,
                root: allowed.root.clone(),
                uid: self.uid.clone(),
            };
            if !allowed.files.is_empty() {
                // One that lists nothing opens nothing
                let permit = StoredPermit {
                    id: 0,
                    device: who.device.to_owned(),
                    platform: platform.map(str::to_owned),
                    key: key.clone(),
                    iat,
                    exp: exp.max(says.exp),
                    root: allowed.root.clone(),
                };
                state.add(&permit, &allowed.files)?;
            }
            made = Some((sign_permit(&permits.key, &says)?, says));
            Ok(())
        })?;
        made.ok_or_else(|| self.failed(request, "the store did not run the change it was given"))
    }

    /// The `mirrors` of a permit's answer: those
    /// [`OfflineOptions::mirrors`] gives that a client may ask (L-27.1-5), one
    /// at a private address for a caller of a private network alone (L-19.7-4),
    /// 8 at most. A mirror is a hint: when naming them fails, that is told, and
    /// the permit goes without any.
    fn offline_mirrors(
        &self,
        request: &Request,
        who: &Holding<'_>,
        platform: Option<&str>,
    ) -> Option<Vec<OfflineMirror>> {
        let namer = self.permits.as_ref()?.mirrors.as_ref()?;
        let tell = |message: &str| {
            // The permit goes on without it: only the application is told.
            let _ = self.failed(request, message);
        };
        let from = self.address_of(request);
        let asked = OfflineQuery {
            platform: platform.map(str::to_owned),
            address: from.remote,
            account: who.account.to_owned(),
            device_id: who.device.to_owned(),
        };
        let given = catch_unwind(AssertUnwindSafe(|| namer(&asked)))
            .unwrap_or_else(|_| Err("panic".to_owned()))
            .map_err(|e| tell(&format!("the mirrors of a permit could not be named: {e}")))
            .ok()?;
        // A proxy's address says nothing of who is behind it
        let near = !from.shared
            && from
                .remote
                .is_some_and(|a| plain_http_to_peer(&a.to_canonical().to_string()));
        let mut mirrors = Vec::new();
        for one in given {
            let usable = permit_mirrors(std::slice::from_ref(&one));
            if usable.is_empty() {
                let url = crate::limits::clip(&one.url, 200);
                tell(&format!(
                    "a mirror whose address or spki is not one is not named: {url}"
                ));
            }
            mirrors.extend(usable.into_iter().filter(|m| {
                let host = Url::parse(&m.url).ok();
                let host = host.as_ref().and_then(Url::host_str).unwrap_or("");
                near || !(is_private_address(host) || crate::http::is_loopback(host))
            }));
        }
        mirrors.truncate(MIRRORS_LIMIT);
        (!mirrors.is_empty()).then_some(mirrors)
    }

    /// `GET <base>/v1/offline` (SPEC.md § 27.1): a permit.
    pub(super) fn handle_offline(&self, request: &Request, caller: &Caller) -> Answer<Reply> {
        let platform = platform_of(request, &query(request)?, false)?;
        let who = Holding::of(caller)?;
        let (permit, says) = self.permit_for(request, &who, platform.as_deref())?;
        let document = Offline {
            schema: SCHEMA,
            permit,
            expires: format_rfc3339(says.exp),
            files: OfflineList {
                url: format!("{}/v1/offline/files/{}", self.base, says.root),
                count: says.count,
                extra: Map::new(),
            },
            mirrors: self.offline_mirrors(request, &who, platform.as_deref()),
            extra: Map::new(),
        };
        // Of the moment, and of one device (L-27.1-6)
        cached(json_reply(request, 200, &document), "no-store")
    }

    /// `GET <base>/v1/offline/files/{root}` (SPEC.md § 27.2): the list that a
    /// permit made now for this caller has, for this platform or for one that it
    /// asked a permit for (L-27.2-1).
    pub(super) fn handle_offline_files(
        &self,
        request: &Request,
        caller: &Caller,
        root: &str,
    ) -> Answer<Reply> {
        let platform = platform_of(request, &query(request)?, false)?;
        let who = Holding::of(caller)?;
        let key = keyid(who.key);
        let mut found = None;
        if is_sha256_hex(root) {
            self.change_offline(request, who.device, &mut |_, state, rights| {
                let mut wanted = vec![platform.clone()];
                let mine = state
                    .permits()?
                    .into_iter()
                    .filter(|p| p.device == who.device);
                wanted.extend(mine.map(|p| p.platform));
                found = wanted
                    .iter()
                    .filter_map(|name| rights.of(who.device, &key, name.as_deref()))
                    .find(|allowed| allowed.root == root)
                    .map(|allowed| Arc::clone(&allowed.files));
                Ok(())
            })?;
        }
        let files = found.ok_or_else(|| {
            Problem::not_found(
                "Not the list that a permit of this device would have now: ask for a new one.",
            )
        })?;
        let document = OfflineFiles {
            schema: SCHEMA,
            files: files.to_vec(),
            extra: Map::new(),
        };
        // Its address names it (L-14-5)
        cached(
            json_reply(request, 200, &document),
            "private, max-age=31536000, immutable",
        )
    }

    /// `GET <base>/v1/offline/withdrawn` (SPEC.md § 27.3): what was withdrawn, signed.
    pub(super) fn handle_offline_withdrawn(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Answer<Reply> {
        let permits = self.signs()?;
        let mut signed = held(&permits.signed).clone();
        let mut changed = None;
        self.change_offline(request, Holding::of(caller)?.device, &mut |_, state, _| {
            let at = state.withdrawn_at()?;
            if signed.as_ref().is_none_or(|s| s.iat != at) {
                changed = Some(state.withdrawn()?);
            }
            Ok(())
        })?;
        if let Some(changed) = changed {
            let made = sign_withdrawn(&permits.key, &self.uid, &changed)
                .map_err(|e| self.failed(request, &e.to_string()))?;
            signed = Some(Arc::new(made));
            held(&permits.signed).clone_from(&signed);
        }
        json_reply(request, 200, &signed.as_deref())
    }

    /// `PUT <base>/v1/offline/card` (SPEC.md § 27.5): the card of a console that shares.
    pub(super) fn handle_offline_card(&self, request: &Request, caller: &Caller) -> Answer<Reply> {
        let permits = self.signs()?;
        let settings = self.offline_settings();
        if !settings.peers {
            let detail = "This server does not let consoles give files."; // L-27.5-1
            return Err(Problem::new(403, "forbidden", detail));
        }
        query(request)?;
        let body = document(request)?;
        let said = |name: &str| body.get(name).and_then(Value::as_str).unwrap_or("");
        let (peer, spki) = (said("peer"), said("spki"));
        if !is_peer_uid(peer) || !is_sha256_hex(spki) {
            return Err(Problem::bad_request(
                "peer is a UUID in lower case, version 4 or 7, and spki 64 lower-case hex digits.",
            ));
        }
        let device = Holding::of(caller)?.device;
        let now = self.now();
        let exp = now + settings.lifetime;
        permits
            .store
            .changing(&mut |state| {
                let (mut mine, mut kept, mut taken) = (0, exp, false);
                for card in state.cards()? {
                    if card.exp < now {
                        continue;
                    }
                    if card.peer == peer {
                        taken = card.device != device;
                        kept = kept.max(card.exp);
                    } else if card.device == device {
                        mine += 1;
                    }
                }
                if taken || mine >= CARDS_KEPT {
                    // L-27.5-2, without a word of whose it is (L-27.5-4)
                    let detail =
                        "Another device has a card for this peer, or this one has too many.";
                    return Err(Problem::new(409, "conflict", detail).into());
                }
                state.keep_card(&StoredCard {
                    peer: peer.to_owned(),
                    device: device.to_owned(),
                    exp: kept,
                })
            })
            .map_err(|e| self.store_error(request, &e))?;
        let says = CardPayload {
            exp,
            iat: now,
            peer: peer.to_owned(),
            spki: spki.to_owned(),
            uid: self.uid.clone(),
        };
        let card =
            sign_card(&permits.key, &says).map_err(|e| self.failed(request, &e.to_string()))?;
        let document = OfflineCard {
            schema: SCHEMA,
            card,
            expires: Some(format_rfc3339(exp)),
            extra: Map::new(),
        };
        cached(json_reply(request, 200, &document), "no-store")
    }

    /// `DELETE <base>/v1/offline/card`: the console shares no more (L-27.5-3).
    pub(super) fn handle_offline_card_drop(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Answer<Reply> {
        query(request)?;
        let device = Holding::of(caller)?.device;
        self.signs()?
            .store
            .changing(&mut |state| {
                for card in state.cards()? {
                    if card.device == device {
                        state.drop_card(&card.peer)?;
                    }
                }
                Ok(())
            })
            .map_err(|e| self.store_error(request, &e))?;
        Ok(no_content(request))
    }

    /// Forgets a deleted account: another of the same name gets another value.
    /// Its permits are withdrawn at the next request of the family, with its
    /// devices.
    pub(super) fn forget_offline(&self, request: &Request, user: &str) -> Answer<()> {
        let Some(permits) = &self.permits else {
            return Ok(());
        };
        permits
            .store
            .changing(&mut |state| state.forget_account(user))
            .map_err(|e| self.store_error(request, &e))
    }
}

/// A caller that may have a permit (L-27-1).
struct Holding<'a> {
    account: &'a str,
    device: &'a str,
    key: &'a [u8; 32],
}

impl<'a> Holding<'a> {
    fn of(caller: &'a Caller) -> Answer<Self> {
        match (&caller.name, &caller.device_id, &caller.key) {
            (Some(account), Some(device), Some(key)) => Ok(Self {
                account,
                device,
                key,
            }),
            _ => Err(needs_a_key()),
        }
    }
}

/// The 403 of a caller whose token no key binds (L-27-1).
pub(super) fn needs_a_key() -> Problem {
    let detail = "Permits are for a paired device whose token is bound to a key.";
    Problem::new(403, "forbidden", detail)
}

fn cached(reply: Answer<Reply>, how: &str) -> Answer<Reply> {
    let mut reply = reply?;
    reply.headers.set("Cache-Control", how);
    Ok(reply)
}
