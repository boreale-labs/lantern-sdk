//! Events (SPEC.md § 18): what changed, pushed on a stream (Server-Sent
//! Events) or read by long polling, to the callers that may see it.
//!
//! The server keeps the last [`EventOptions::keep`] events in an
//! [`EventStore`], in memory unless told otherwise. A
//! stream is a [`Body::Stream`] that blocks, on the thread that reads it, until
//! there is something to write; an adapter reads it on a thread of its own.
//! The [`axum_adapter`](super::axum_adapter) holds no thread while a stream or a
//! long poll has nothing to say: it waits in the event loop, and takes a thread to
//! look at what came.

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

use super::auth::{
    Accounts, Caller, State as AccountState, StoreError, Tokens, granted, token_hash,
};
use super::caps::Hider;
use super::event_store::{EventStore, MemoryEvents, StoredEvent};
use super::library::Library;
use super::line::turn_for;
use super::paging::Since;
use super::pairing::slow_down;
use super::respond::{json_reply, platform_of, query};
use super::{Body, ErrorHook, Maintenance, Problem, Reply, Request, Server};
use crate::client::Entropy;
use crate::documents::SCHEMA;
use crate::generated::models::{App, Changes, Event, Rating, RatingCap};
use crate::ratings::{hidden_by_cap, stricter_cap};
use crate::transport::Headers;

/// How long a stream stays open before the server ends it, by default.
const LIFETIME: Duration = Duration::from_secs(3600);

/// The limits of the events a server offers ([`Options::events`](super::Options::events)):
/// [`EventOptions::new`] gives the defaults.
#[derive(Clone)]
#[non_exhaustive]
pub struct EventOptions {
    /// The seconds between two lines on a stream at most (`limits.heartbeat`: 5 to 60, 15 by default).
    pub heartbeat: u32,
    /// How many streams a token holds at once (`limits.event_streams`, 1 or more, 2 by default);
    /// an anonymous caller, an address.
    pub streams: usize,
    /// The longest wait of a long poll, in seconds (`limits.wait`: 30 to 300, 60 by default).
    pub wait: u32,
    /// How many events are kept: an id older than the last `keep` is gone, 410 (10000 by default).
    pub keep: usize,
    /// How long a stream stays open before the server ends it (one hour by default);
    /// a client then connects again with the last id it read.
    pub lifetime: Duration,
    /// The seconds a client waits before it connects again, which the stream and `shutdown`
    /// say (5 by default, 1 to 3600).
    pub retry: u32,
    /// Where the events are kept: in memory by default. With one that keeps them
    /// (`SqliteEvents`, feature `sqlite`) and the same
    /// [`Options::secret`](super::Options::secret), a client resumes after a restart
    /// from the last id it read.
    pub store: Option<Arc<dyn EventStore>>,
    /// How often a stream or a long poll that waits looks at a store that other
    /// processes write to ([`EventStore::shared`]; 200 ms by default, above zero).
    pub poll: Duration,
    epoch: String,
}

impl EventOptions {
    /// The defaults, with an epoch drawn from `entropy`: the ids of events kept by
    /// another process are then too old (410), never mistaken for these.
    #[must_use]
    pub fn new(entropy: &dyn Entropy) -> Self {
        let mut raw = [0u8; 4];
        entropy.fill(&mut raw);
        Self {
            heartbeat: 15,
            streams: 2,
            wait: 60,
            keep: 10_000,
            lifetime: LIFETIME,
            retry: 5,
            store: None,
            poll: Duration::from_millis(200),
            epoch: crate::bytes::to_hex(&raw),
        }
    }

    pub(super) fn valid(&self) -> Result<(), (&'static str, &'static str)> {
        if !(5..=60).contains(&self.heartbeat) {
            return Err(("events.heartbeat", "5 to 60 seconds (SPEC.md § 18.4)"));
        }
        if self.streams < 1 {
            return Err(("events.streams", "1 or more (SPEC.md § 18.4)"));
        }
        if !(30..=300).contains(&self.wait) {
            return Err(("events.wait", "30 to 300 seconds (SPEC.md § 18.4)"));
        }
        if self.keep < 1 {
            return Err(("events.keep", "1 or more"));
        }
        if !(1..=3600).contains(&self.retry) {
            return Err(("events.retry", "1 to 3600 seconds"));
        }
        if self.poll.is_zero() {
            return Err(("events.poll", "a time above zero"));
        }
        Ok(())
    }
}

impl std::fmt::Debug for EventOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventOptions")
            .field("heartbeat", &self.heartbeat)
            .field("streams", &self.streams)
            .field("wait", &self.wait)
            .field("keep", &self.keep)
            .field("lifetime", &self.lifetime)
            .field("retry", &self.retry)
            .field("poll", &self.poll)
            .finish_non_exhaustive()
    }
}

/// Something of a library that changed, for the event `library` (SPEC.md § 18.2): its
/// family (`apps`, `titles`, `homebrew` or `cheats`), its platform, and what a rating cap
/// reads it by: the title it is about, or its own ratings (a homebrew entry's).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct LibraryChange {
    /// `apps`, `titles`, `homebrew` or `cheats`.
    pub family: String,
    /// The platform's name.
    pub platform: String,
    /// The title it is about, when it is about one.
    pub title_id: Option<String>,
    /// Its own ratings, when it has them (a homebrew entry).
    pub ratings: Option<Vec<Rating>>,
}

impl LibraryChange {
    /// A change of `family` on `platform`.
    #[must_use]
    pub fn new(family: &str, platform: &str) -> Self {
        Self {
            family: family.to_owned(),
            platform: platform.to_owned(),
            title_id: None,
            ratings: None,
        }
    }

    /// The change is about the title `title_id`.
    #[must_use]
    pub fn title(mut self, title_id: &str) -> Self {
        self.title_id = Some(title_id.to_owned());
        self
    }

    /// The change has its own `ratings`.
    #[must_use]
    pub fn rated(mut self, ratings: Option<Vec<Rating>>) -> Self {
        self.ratings = ratings;
        self
    }
}

/// What a library calls at each of its changes, with the position of its journal after
/// it (0 without a journal): see [`Library::on_change`].
pub type ChangeListener = Arc<dyn Fn(u64, Vec<LibraryChange>) + Send + Sync>;

/// The scopes that events are about: a stream is for who holds one of them (SPEC.md § 18).
const EVENT_SCOPES: [&str; 6] = [
    "library",
    "requests",
    "saves",
    "admin",
    "sync.read",
    "messages",
];

/// The scope each event asks for (SPEC.md § 18.2); `ready`, `maintenance` and
/// `shutdown` go to every stream.
fn event_scope(event: &str) -> &'static str {
    match event {
        "library" | "turn" => "library",
        "request" => "requests",
        "save" => "saves",
        "pairing" => "admin",
        "sync" => "sync.read",
        "message" => "messages",
        _ => "",
    }
}

/// An account's count of the messages of the server it has not read, and of
/// those of the level `quiet` among them, on a server that has it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Unread {
    pub all: i64,
    pub quiet: Option<i64>,
}

/// An event of the server's own.
fn event_of(event: &str, data: Map<String, Value>) -> StoredEvent {
    let mut stored = StoredEvent::new(event, data);
    let scope = event_scope(event);
    stored.scope = (!scope.is_empty()).then(|| scope.to_owned());
    stored
}

/// An event the store has not kept yet, and what its id is made of: the journal's epoch
/// and position when it came.
struct Waiting {
    event: StoredEvent,
    epoch: String,
    position: u64,
}

#[derive(Default)]
struct HubState {
    /// Grows with whatever may end a wait: an event, a wake, the stop.
    version: u64,
    streams: HashMap<String, usize>,
    /// How many times the streams were told to check their tokens.
    wakes: u64,
    stopping: bool,
}

/// A long poll's slot, free again however the poll ends.
struct PollSlot {
    hub: Arc<Hub>,
    key: String,
}

impl Drop for PollSlot {
    fn drop(&mut self) {
        self.hub.release(&self.key);
    }
}

/// What a look at the hub found, or what ends a wait.
enum Wait {
    Events(Vec<Arc<StoredEvent>>),
    Closed,
    Stopping,
    Timeout,
    /// A token was revoked: a stream checks its own.
    Woken,
    /// Some of the events asked for were dropped before they were read.
    Gone,
    /// The store failed.
    Failed(StoreError),
}

/// Nothing to say yet: look again once the hub is past `version`, at `until` at the latest.
#[derive(Clone, Copy)]
pub(super) struct Pause {
    version: u64,
    pub(super) until: Instant,
}

/// What a stream or a long poll gives, without waiting.
pub(super) enum Step<T> {
    Done(T),
    Wait(Pause),
}

impl From<Reply> for Step<Reply> {
    fn from(reply: Reply) -> Self {
        Self::Done(reply)
    }
}

/// Gives the events to the store, and wakes the streams and the long polls.
pub(super) struct Hub {
    pub(super) opts: EventOptions,
    since: Since,
    store: Arc<dyn EventStore>,
    /// An event that the store refused (a full disk) waits here, and is kept before
    /// anything else is, or is read: what it tells of has happened. Until then, reading the
    /// events fails, rather than leave one out.
    waiting: Mutex<VecDeque<Waiting>>,
    state: Mutex<HubState>,
    changed: Condvar,
    /// The same as `changed`, for those that wait without a thread.
    #[cfg(feature = "axum")]
    told: tokio::sync::Notify,
    on_error: Option<ErrorHook>,
}

impl Hub {
    pub(super) fn new(opts: EventOptions, since: Since, on_error: Option<ErrorHook>) -> Self {
        let store = opts
            .store
            .clone()
            .unwrap_or_else(|| Arc::new(MemoryEvents::of(opts.epoch.clone())));
        Self {
            opts,
            since,
            store,
            waiting: Mutex::default(),
            state: Mutex::default(),
            changed: Condvar::new(),
            #[cfg(feature = "axum")]
            told: tokio::sync::Notify::new(),
            on_error,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HubState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the state and ends every wait, each to look again.
    fn stir(&self, change: impl FnOnce(&mut HubState)) {
        let mut state = self.lock();
        state.version += 1;
        change(&mut state);
        drop(state);
        self.changed.notify_all();
        #[cfg(feature = "axum")]
        self.told.notify_waiters();
    }

    /// Ends at the next change after this call, even one that comes before it is awaited: take
    /// it before the look that may find nothing.
    #[cfg(feature = "axum")]
    pub(super) fn told(&self) -> tokio::sync::futures::Notified<'_> {
        self.told.notified()
    }

    /// The token that is the id of the event `seq` (L-18.1-1): the journal's epoch and
    /// position, and the events' epoch and sequence number.
    pub(super) fn id(&self, epoch: &str, position: u64, seq: u64) -> String {
        self.since
            .give_event(epoch, position, &self.store.epoch(), seq)
    }

    /// Keeps `event`, with the journal at `position` of `epoch`, and wakes whoever waits.
    pub(super) fn emit(&self, epoch: &str, position: u64, event: StoredEvent) {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.push_back(Waiting {
            event,
            epoch: epoch.to_owned(),
            position,
        });
        while waiting.len() > self.opts.keep {
            waiting.pop_front();
        }
        let _ = self.flush(&mut waiting); // told by the next read
        drop(waiting);
        self.stir(|_| ());
    }

    /// Has the store keep what waits.
    fn flush(&self, waiting: &mut VecDeque<Waiting>) -> Result<(), StoreError> {
        while let Some(next) = waiting.front() {
            self.store.add(next.event.clone(), self.opts.keep, &|seq| {
                self.id(&next.epoch, next.position, seq)
            })?;
            waiting.pop_front();
        }
        Ok(())
    }

    fn settle(&self) -> Result<(), StoreError> {
        self.flush(&mut self.waiting.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The last sequence number and the floor: the numbers at or below it are gone.
    pub(super) fn state(&self) -> Result<(u64, u64), StoreError> {
        self.settle()?;
        self.store.state()
    }

    /// Erases the events of an account that is deleted, those that wait included.
    pub(super) fn forget(&self, user: &str) -> Result<(), StoreError> {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.retain_mut(|w| {
            w.event.forget(user);
            w.event.user.as_deref() != Some(user)
        });
        self.store.forget(user)
    }

    /// The events after `seq` when there are some, or what ends the wait: the server
    /// stopping, `closed` (nobody reads any more), a wake after the `wakes` seen, or `until`.
    /// It never waits.
    fn look(&self, seq: u64, until: Instant, closed: &AtomicBool, wakes: &mut u64) -> Step<Wait> {
        loop {
            let version = {
                let state = self.lock();
                if closed.load(Ordering::SeqCst) {
                    return Step::Done(Wait::Closed);
                }
                if *wakes != state.wakes {
                    *wakes = state.wakes;
                    return Step::Done(Wait::Woken);
                }
                state.version
            };
            // What happened before the server stopped is told first.
            match self.settle().and_then(|()| self.store.after(seq)) {
                Err(error) => return Step::Done(Wait::Failed(error)),
                Ok(None) => return Step::Done(Wait::Gone),
                Ok(Some(found)) if !found.is_empty() => return Step::Done(Wait::Events(found)),
                Ok(Some(_)) => {}
            }
            let state = self.lock();
            if state.version != version {
                continue;
            }
            if state.stopping {
                return Step::Done(Wait::Stopping);
            }
            drop(state);
            let now = Instant::now();
            if now >= until {
                return Step::Done(Wait::Timeout);
            }
            let until = if self.store.shared() {
                until.min(now + self.opts.poll)
            } else {
                until
            };
            return Step::Wait(Pause { version, until });
        }
    }

    /// Holds the thread until there may be something to say, or `closed`.
    fn wait(&self, pause: Pause, closed: &AtomicBool) {
        let state = self.lock();
        let left = pause.until.saturating_duration_since(Instant::now());
        if state.version == pause.version && !closed.load(Ordering::SeqCst) {
            drop(
                self.changed
                    .wait_timeout(state, left)
                    .unwrap_or_else(PoisonError::into_inner),
            );
        }
    }

    /// Reserves a stream's slot for `key`; false beyond the limit.
    fn take(&self, key: &str) -> bool {
        let mut state = self.lock();
        let held = state.streams.entry(key.to_owned()).or_insert(0);
        if *held >= self.opts.streams {
            return false;
        }
        *held += 1;
        true
    }

    fn release(&self, key: &str) {
        let mut state = self.lock();
        if let Some(held) = state.streams.get_mut(key) {
            if *held <= 1 {
                state.streams.remove(key);
            } else {
                *held -= 1;
            }
        }
    }

    /// A slot held for the length of a long poll, as many as a stream's.
    fn hold(self: &Arc<Self>, key: &str) -> Option<PollSlot> {
        self.take(key).then(|| PollSlot {
            hub: Arc::clone(self),
            key: key.to_owned(),
        })
    }

    /// Has every stream check that its token still holds.
    pub(super) fn wake(&self) {
        self.stir(|state| state.wakes += 1);
    }

    pub(super) fn stop(&self) {
        self.stir(|state| state.stopping = true);
    }
}

/// The journal's epoch and position now; empty and 0 for a library without one.
fn journal_point(lib: &dyn Library) -> (String, u64) {
    lib.journal()
        .map_or_else(|| (String::new(), 0), |j| (j.epoch(), j.position()))
}

/// What a caller is, for what it may see (SPEC.md § 18.2).
struct Seer {
    name: Option<String>,
    scopes: Vec<String>,
    cap: Option<RatingCap>,
    /// Who the line for files knows its device by.
    line: String,
}

impl Seer {
    fn of(caller: &Caller, line: String) -> Self {
        Self {
            line,
            name: caller.name.clone(),
            scopes: caller.scopes.clone(),
            cap: caller.rating_cap.clone(),
        }
    }

    fn holds(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// What a caller's rating cap hides, read from the library's titles when an event needs it.
struct Hiding {
    lib: Arc<dyn Library>,
    cap: Option<RatingCap>,
    hider: Option<Hider>,
    loaded: bool,
}

impl Hiding {
    fn new(lib: &Arc<dyn Library>, cap: Option<RatingCap>) -> Self {
        Self {
            lib: Arc::clone(lib),
            cap,
            hider: None,
            loaded: false,
        }
    }

    /// Whether the title is hidden: what is not known to be shown is hidden.
    fn hides(&mut self, platform: &str, title_id: &str) -> bool {
        if !self.loaded {
            self.loaded = true;
            self.hider = Hider::read(self.lib.as_ref(), self.cap.clone()).ok();
        }
        self.hider
            .as_ref()
            .is_none_or(|hider| hider.hides(platform, title_id))
    }
}

/// An event's data for this caller, or `None` when it may not see it (SPEC.md § 18.2):
/// of its scopes and its account, of its platform when it named one, within its rating cap.
fn can_see(
    seer: &Seer,
    platform: Option<&str>,
    hiding: &mut Hiding,
    rec: &StoredEvent,
) -> Option<Map<String, Value>> {
    if matches!(rec.event.as_str(), "ready" | "maintenance" | "shutdown") {
        return Some(rec.data.clone());
    }
    if rec.event == "message" {
        return message_seen(seer, rec);
    }
    let scope = rec.scope.as_deref().unwrap_or_default();
    // An administrator sees every account's requests (SPEC.md § 11, L-11-6).
    let admin_sees = rec.event == "request" && seer.holds("admin");
    if scope.is_empty() || !(seer.holds(scope) || admin_sees) {
        return None;
    }
    if rec.event == "turn" {
        return turn_for(&seer.line, &rec.data);
    }
    if rec.event == "library" {
        let mut families = std::collections::BTreeSet::new();
        let mut platforms = std::collections::BTreeSet::new();
        for change in &rec.changes {
            if platform.is_some_and(|p| p != change.platform) {
                continue;
            }
            let hidden = seer.cap.is_some()
                && match (&change.ratings, &change.title_id) {
                    (Some(ratings), _) => hidden_by_cap(ratings, seer.cap.as_ref()),
                    (None, Some(title_id)) => hiding.hides(&change.platform, title_id),
                    (None, None) => false,
                };
            if !hidden {
                families.insert(change.family.clone());
                platforms.insert(change.platform.clone());
            }
        }
        if families.is_empty() {
            return None;
        }
        let mut data = Map::new();
        data.insert("schema".to_owned(), json!(SCHEMA));
        data.insert("families".to_owned(), json!(families));
        data.insert("platforms".to_owned(), json!(platforms));
        return Some(data);
    }
    if rec
        .user
        .as_deref()
        .is_some_and(|user| seer.name.as_deref() != Some(user) && !admin_sees)
    {
        return None;
    }
    if let (Some(wanted), Some(own)) = (platform, rec.platform.as_deref())
        && wanted != own
    {
        return None;
    }
    if seer.cap.is_some()
        && let (Some(title_id), Some(own)) = (rec.title_id.as_deref(), rec.platform.as_deref())
        && hiding.hides(own, title_id)
    {
        return None;
    }
    let mut data = rec.data.clone();
    if admin_sees && let Some(user) = &rec.user {
        // An administrator is told whose request it is.
        data.insert("user".to_owned(), json!(user));
    }
    Some(data)
}

/// The event `message` for this caller (SPEC.md § 18.2): to an account it is about, with its
/// own count; to an administrator, with whose conversation it is, when a message was written.
fn message_seen(seer: &Seer, rec: &StoredEvent) -> Option<Map<String, Value>> {
    let own = |count: &str| -> Option<Value> {
        let name = seer.name.as_ref().filter(|_| seer.holds("messages"))?;
        rec.data.get(count)?.get(name).cloned()
    };
    let unread = own("unread");
    let admin = rec.data.contains_key("id") && seer.holds("admin");
    if unread.is_none() && !admin {
        return None;
    }
    let mut data = rec.data.clone();
    for (count, own) in [("unread", unread), ("unread_quiet", own("unread_quiet"))] {
        data.remove(count);
        if let Some(own) = own {
            data.insert(count.to_owned(), own);
        }
    }
    if admin && let Some(user) = &rec.user {
        data.insert("user".to_owned(), json!(user));
    }
    Some(data)
}

/// An event as the stream writes it: its id, type, and its data on one line of JSON.
fn sse(id: &str, event: &str, data: &Map<String, Value>) -> Vec<u8> {
    let line = serde_json::to_string(data).unwrap_or_else(|_| "{}".to_owned());
    let mut out = String::new();
    if !id.is_empty() {
        out.push_str("id: ");
        out.push_str(id);
        out.push('\n');
    }
    out.push_str("event: ");
    out.push_str(event);
    out.push_str("\ndata: ");
    out.push_str(&line);
    out.push_str("\n\n");
    out.into_bytes()
}

fn document(pairs: &[(&str, Value)]) -> Map<String, Value> {
    let mut data = Map::new();
    data.insert("schema".to_owned(), json!(SCHEMA));
    for (key, value) in pairs {
        data.insert((*key).to_owned(), value.clone());
    }
    data
}

/// Whether the token a stream was opened with still holds (SPEC.md § 18.1, L-18.1-8): it is
/// not revoked nor expired, its account is neither frozen nor deleted.
struct Alive {
    tokens: Arc<dyn Tokens>,
    accounts: Arc<dyn Accounts>,
    hash: String,
    line: String,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    maintenance: Arc<Maintenance>,
}

impl Alive {
    /// What the caller is now, or what refuses its token.
    fn check(&self) -> Result<Seer, Refused> {
        if let Some(problem) = self.maintenance.accounts_unread() {
            return Err(Refused::Token(problem));
        }
        let token = self.tokens.find(&self.hash).map_err(Refused::Store)?;
        let gone = || Refused::Token(Problem::unauthorized(REVOKED, true));
        let token = token
            .filter(|r| r.expires.is_none_or(|expires| (self.clock)() < expires))
            .ok_or_else(gone)?;
        let account = self.accounts.account(&token.account);
        let account = account.map_err(Refused::Store)?.ok_or_else(gone)?;
        if account.frozen || token.suspended {
            return Err(Refused::Token(Server::frozen()));
        }
        Ok(Seer {
            scopes: granted(&token, &account),
            cap: stricter_cap(token.rating_cap, account.rating_cap),
            name: Some(account.name),
            line: self.line.clone(),
        })
    }
}

const REVOKED: &str = "Unknown, revoked or expired token.";

enum Refused {
    Token(Problem),
    Store(StoreError),
}

/// The body of a stream: it writes what the hub holds after the last event it wrote, a
/// heartbeat when it has none for a while, and ends when the server stops, the caller's
/// token stops holding, or its lifetime is over.
pub(super) struct EventStream {
    hub: Arc<Hub>,
    lib: Arc<dyn Library>,
    slot: Arc<Slot>,
    maintenance: Arc<Maintenance>,
    seer: Seer,
    platform: Option<String>,
    alive: Option<Alive>,
    last: u64,
    /// The id of the last event read here.
    last_id: String,
    wakes: u64,
    started: bool,
    done: bool,
    pending: Vec<u8>,
    beat: Duration,
    beat_at: Instant,
    ends_at: Instant,
}

/// A stream's place among those its token or its address holds (SPEC.md § 18.4): freed
/// when the stream is dropped, or when nobody reads it any more, whichever comes first.
struct Slot {
    hub: Arc<Hub>,
    key: String,
    held: AtomicBool,
    closed: AtomicBool,
}

impl Slot {
    fn free(&self) {
        if self.held.swap(false, Ordering::SeqCst) {
            self.hub.release(&self.key);
        }
    }

    /// Nobody reads the stream any more: its slot is free at once, and a read that waits ends.
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.free();
        // Taking the lock, so that a reader about to wait sees the flag or is woken.
        drop(self.hub.lock());
        self.hub.changed.notify_all();
    }
}

impl EventStream {
    /// Whether the caller's token still holds, for what it gives now; one that cannot be read
    /// does not.
    fn holds(&mut self) -> bool {
        match self.alive.as_ref().map(Alive::check) {
            None => true,
            Some(Ok(seer)) => {
                self.seer = seer;
                !self.seer.scopes.is_empty()
            }
            // A maintenance that keeps the accounts from being read refuses nobody.
            Some(Err(Refused::Token(problem))) => problem.maintenance.is_some(),
            Some(Err(Refused::Store(error))) => {
                self.failed(&error);
                false
            }
        }
    }

    fn failed(&self, error: &StoreError) {
        if let Some(on_error) = &self.hub.on_error {
            on_error(&Request::internal(), &error.to_string());
        }
    }

    /// Reads what there is to write into `pending`, or ends the stream (`done`), or says how
    /// long there is nothing.
    fn advance(&mut self) -> Step<()> {
        if !self.started {
            self.started = true;
            let mut out =
                format!("retry: {}\n\n", u64::from(self.hub.opts.retry) * 1000).into_bytes();
            out.extend(sse(&self.last_id, "ready", &document(&[])));
            self.pending = out;
            return Step::Done(());
        }
        // Asked first: what announces it is then told, and is among the events read next.
        let over = self.maintenance.closes(&self.seer.scopes, "events");
        self.maintenance.follow();
        let mut until = self.beat_at.min(self.ends_at);
        if let Some(next) = self.maintenance.next() {
            until = until.min(Instant::now() + next);
        }
        let found = match self
            .hub
            .look(self.last, until, &self.slot.closed, &mut self.wakes)
        {
            Step::Done(found) => found,
            Step::Wait(_) if over => {
                self.done = true;
                return Step::Done(());
            }
            Step::Wait(pause) => return Step::Wait(pause),
        };
        match found {
            // A client whose events are gone connects again, and is answered 410.
            Wait::Closed | Wait::Gone => self.done = true,
            Wait::Failed(error) => {
                self.failed(&error);
                self.done = true;
            }
            Wait::Woken => self.done = !self.holds(),
            Wait::Stopping => {
                // The last event read here: one that comes since is sent after the restart.
                self.pending = sse(
                    &self.last_id,
                    "shutdown",
                    &document(&[("retry", json!(self.hub.opts.retry))]),
                );
                self.done = true;
            }
            Wait::Timeout => {
                if Instant::now() >= self.ends_at || !self.holds() {
                    self.done = true;
                    return Step::Done(());
                }
                if Instant::now() < self.beat_at {
                    return Step::Done(()); // a maintenance begins or ends
                }
                self.pending = b": heartbeat\n\n".to_vec();
                self.beat_at = Instant::now() + self.beat;
            }
            Wait::Events(found) => {
                if !self.holds() {
                    self.done = true;
                    return Step::Done(());
                }
                let mut hiding = Hiding::new(&self.lib, self.seer.cap.clone());
                let mut out = Vec::new();
                for event in found {
                    self.last = event.seq;
                    self.last_id.clone_from(&event.id);
                    if let Some(data) =
                        can_see(&self.seer, self.platform.as_deref(), &mut hiding, &event)
                    {
                        out.extend(sse(&event.id, &event.event, &data));
                    }
                }
                self.done = over;
                if !out.is_empty() {
                    self.pending = out;
                    self.beat_at = Instant::now() + self.beat;
                }
            }
        }
        Step::Done(())
    }

    /// What the stream writes now, `None` at its end, or how long it has nothing to write: it
    /// reads the stores, and never waits for an event.
    #[cfg(feature = "axum")]
    pub(super) fn step(&mut self) -> Step<Option<Vec<u8>>> {
        while self.pending.is_empty() {
            if self.done {
                return Step::Done(None);
            }
            if let Step::Wait(pause) = self.advance() {
                return Step::Wait(pause);
            }
        }
        Step::Done(Some(std::mem::take(&mut self.pending)))
    }

    #[cfg(feature = "axum")]
    pub(super) fn hub(&self) -> Arc<Hub> {
        Arc::clone(&self.hub)
    }
}

impl Read for EventStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.pending.is_empty() {
            if self.done {
                return Ok(0);
            }
            if let Step::Wait(pause) = self.advance() {
                self.hub.wait(pause, &self.slot.closed);
            }
        }
        let count = buf.len().min(self.pending.len());
        for (slot, byte) in buf.iter_mut().zip(self.pending.drain(..count)) {
            *slot = byte;
        }
        Ok(count)
    }
}

impl Drop for EventStream {
    fn drop(&mut self) {
        self.slot.free();
    }
}

/// A long poll that has its slot, and what it has read so far.
pub(super) struct LongPoll {
    slot: PollSlot,
    caller: Caller,
    alive: Option<Alive>,
    platform: Option<String>,
    since: String,
    until: Instant,
    examined: u64,
    wakes: u64,
}

impl LongPoll {
    #[cfg(feature = "axum")]
    pub(super) fn hub(&self) -> Arc<Hub> {
        Arc::clone(&self.slot.hub)
    }
}

impl Server {
    pub(super) fn hub(&self) -> Result<&Arc<Hub>, Problem> {
        self.events
            .as_ref()
            .ok_or_else(|| Problem::not_found("This server does not offer it."))
    }

    /// The journal's epoch and position now; empty and 0 for a library without one.
    pub(super) fn journal_point(&self) -> (String, u64) {
        journal_point(self.lib.as_ref())
    }

    /// Keeps an event of the server's own (a request done, a backup kept: SPEC.md § 18.2) for
    /// the streams that may see it. It does nothing without events.
    pub(super) fn emit(&self, event: StoredEvent) {
        if let Some(hub) = &self.events {
            let _work = self.underway.begin();
            if event.user.as_deref().is_some_and(|u| !self.remains(u)) {
                return;
            }
            let (epoch, position) = self.journal_point();
            hub.emit(&epoch, position, event);
        }
    }

    /// Tells the streams that the library changed, for the event `library` (SPEC.md § 18.2),
    /// each caller being told only of the families and platforms of which it sees a change. A
    /// [`MemoryLibrary`](super::MemoryLibrary) does it by itself; a library that does not tell
    /// the server of its changes ([`Library::on_change`]) calls this.
    pub fn library_changed(&self, changes: Vec<LibraryChange>) {
        if changes.is_empty() {
            return;
        }
        if let Some(hub) = &self.events {
            let (epoch, position) = self.journal_point();
            publish_library(hub, &epoch, position, changes);
        }
    }

    /// Has the streams of a token that was revoked end at once (SPEC.md § 5.8, L-5.8-6).
    pub(super) fn wake_streams(&self) {
        if let Some(hub) = &self.events {
            hub.wake();
        }
    }

    /// Erases the events of an account that is deleted (SPEC.md § 5.7, L-5.7-7).
    pub(super) fn forget_events(&self, request: &Request, user: &str) -> Result<(), Problem> {
        let Some(hub) = &self.events else {
            return Ok(());
        };
        hub.forget(user).map_err(|e| self.store_error(request, &e))
    }

    fn frozen() -> Problem {
        Problem::new(
            403,
            "account_frozen",
            "This account may do nothing for now.",
        )
    }

    /// Tells every stream that the server stops (`shutdown`, L-18.2-2) and ends them: call it
    /// before the application stops on purpose. A stream opened after it ends at once.
    pub fn shutdown(&self) {
        if let Some(hub) = &self.events {
            hub.stop();
        }
    }

    /// Whether the request is a long poll (SPEC.md § 18.3): `changes` with a `wait`, of a
    /// server with events.
    pub(super) fn long_poll(&self, request: &Request) -> bool {
        self.events.is_some()
            && url::form_urlencoded::parse(request.query.as_bytes()).any(|(key, _)| key == "wait")
    }

    /// What `caller` may open a stream with (SPEC.md § 18): any account that is not
    /// frozen and holds a scope; an anonymous caller of a public server holds `library`.
    pub(super) fn allow_events(caller: &Caller) -> Result<(), Problem> {
        match caller.state {
            AccountState::Anonymous if caller.scopes.is_empty() => Err(Problem::unauthorized(
                "This server asks for a token: pair this device first.",
                false,
            )),
            AccountState::Frozen => Err(Self::frozen()),
            _ if !caller
                .scopes
                .iter()
                .any(|s| EVENT_SCOPES.contains(&s.as_str())) =>
            {
                Err(Problem::new(
                    403,
                    "forbidden",
                    "This token holds no scope that events are about.",
                ))
            }
            _ => Ok(()),
        }
    }

    /// The sequence number a stream or a long poll starts after: the token's, or now's
    /// without one; and the id to answer `ready` with, made again from what the token holds,
    /// never the text the client sent. A token the server never gave is a 400, one too old
    /// (another process, events dropped) a 410 (L-18.1-4).
    fn event_start(
        &self,
        request: &Request,
        since: Option<&str>,
    ) -> Result<(u64, String), Problem> {
        let hub = self.hub()?;
        let (seq, floor) = hub.state().map_err(|e| self.store_error(request, &e))?;
        let Some(since) = since else {
            let (epoch, position) = self.journal_point();
            return Ok((seq, hub.id(&epoch, position, seq)));
        };
        let token = hub.since.open_event(since)?;
        let Some(last) = token
            .events
            .filter(|(epoch, last)| *epoch == hub.store.epoch() && *last >= floor)
            .map(|(_, last)| last)
        else {
            return Err(events_gone());
        };
        if last > seq {
            return Err(Problem::bad_request(
                "Unknown event id: one this server never gave.",
            ));
        }
        Ok((last, hub.id(&token.epoch, token.position, last)))
    }

    /// What a stream's slot is counted against: the token, or an anonymous caller's address.
    pub(super) fn stream_key(&self, request: &Request) -> String {
        match request.headers.get("Authorization") {
            Some(header) if !header.trim().is_empty() => {
                // The token alone: `Bearer T`, `bearer T` and `Bearer  T` are one caller (the
                // authentication reads them alike), so they share their slots.
                let header = header.trim();
                let token = header
                    .split_once(char::is_whitespace)
                    .map_or(header, |(_, t)| t.trim());
                format!("t:{}", token_hash(token))
            }
            _ => format!(
                "a:{}",
                self.address_of(request)
                    .remote
                    .map(|ip| ip.to_string())
                    .unwrap_or_default()
            ),
        }
    }

    /// What checks again, while a stream or a long poll waits, the token it came with; `None`
    /// for an anonymous caller.
    fn alive(&self, request: &Request, caller: &Caller) -> Option<Alive> {
        let gate = self.gate.as_ref().filter(|_| caller.name.is_some())?;
        let (_, token) = request.headers.get("Authorization")?.split_once(' ')?;
        Some(Alive {
            tokens: Arc::clone(&gate.auth.tokens),
            accounts: Arc::clone(&gate.auth.accounts),
            hash: token_hash(token.trim()),
            line: self.line_caller(request, caller).key,
            clock: Arc::clone(&self.clock),
            maintenance: Arc::clone(&self.maintenance),
        })
    }

    /// `GET <base>/v1/events` (SPEC.md § 18.1): a stream of Server-Sent Events, read by a
    /// thread that waits.
    pub(super) fn handle_events(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let (mut reply, stream) = self.open_events(request, caller)?;
        if request.method != "HEAD" {
            let slot = Arc::clone(&stream.slot);
            reply.body = Body::Stream {
                reader: Box::new(stream),
                close: Arc::new(move || slot.close()),
            };
        }
        Ok(reply)
    }

    /// The answer to `GET <base>/v1/events` without its body, and the stream that is its body.
    pub(super) fn open_events(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<(Reply, EventStream), Problem> {
        let hub = self.hub()?;
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let since = q.get("since").cloned().or_else(|| {
            request
                .headers
                .get("Last-Event-ID")
                .map(|h| h.trim().to_owned())
                .filter(|h| !h.is_empty())
        });
        let wakes = hub.lock().wakes;
        let (last, ready) = self.event_start(request, since.as_deref())?;
        let key = self.stream_key(request);
        if !hub.take(&key) {
            return Err(slow_down(
                i64::from(hub.opts.heartbeat),
                &format!(
                    "At most {} event streams at once (SPEC.md § 18.4).",
                    hub.opts.streams
                ),
            ));
        }
        let alive = self.alive(request, caller);
        // `heartbeat` is the longest silence promised (L-18.1-6): the line leaves a fifth sooner,
        // which leaves a slow machine and the network the time to carry it.
        let beat = Duration::from_secs(u64::from(hub.opts.heartbeat)) * 4 / 5;
        let now = Instant::now();
        let slot = Arc::new(Slot {
            hub: Arc::clone(hub),
            key,
            held: AtomicBool::new(true),
            closed: AtomicBool::new(false),
        });
        let stream = EventStream {
            hub: Arc::clone(hub),
            lib: Arc::clone(&self.lib),
            slot,
            maintenance: Arc::clone(&self.maintenance),
            seer: Seer::of(caller, self.line_caller(request, caller).key),
            platform,
            alive,
            last,
            last_id: ready,
            wakes,
            started: false,
            done: false,
            pending: Vec::new(),
            beat,
            beat_at: now + beat,
            ends_at: now + hub.opts.lifetime,
        };
        let mut headers = Headers::new();
        headers.set("Content-Type", "text/event-stream");
        headers.set("Cache-Control", "no-store");
        headers.set("X-Accel-Buffering", "no");
        // The end of a stream is the end of its connection.
        headers.set("Connection", "close");
        headers.set("Vary", "Authorization, Lantern-Platform");
        let reply = Reply {
            status: 200,
            headers,
            body: Body::Empty,
        };
        Ok((reply, stream))
    }

    /// `GET <base>/v1/changes?since=&wait=` (SPEC.md § 18.3): the changes, and the events
    /// after `since` that the stream would send this caller, once there is one or `wait`
    /// seconds have passed. It holds the thread meanwhile.
    pub(super) fn handle_long_poll(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let mut poll = self.open_long_poll(request, caller)?;
        loop {
            match self.step_long_poll(request, &mut poll)? {
                Step::Done(reply) => return Ok(reply),
                Step::Wait(pause) => poll.slot.hub.wait(pause, &AtomicBool::new(false)),
            }
        }
    }

    /// Reads what a long poll asks for, and takes its slot.
    pub(super) fn open_long_poll(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<LongPoll, Problem> {
        let hub = self.hub()?;
        let q = query(request)?;
        let wait = q.get("wait").map(String::as_str).unwrap_or_default();
        let since = q.get("since").map(String::as_str).unwrap_or_default();
        let seconds = if !wait.is_empty() && wait.bytes().all(|b| b.is_ascii_digit()) {
            wait.parse::<u64>().ok()
        } else {
            None
        };
        let (Some(seconds), false) = (seconds, since.is_empty()) else {
            return Err(Problem::bad_request(
                "wait is a number of seconds, from 0, with since (SPEC.md § 18.3).",
            ));
        };
        let platform = platform_of(request, &q, false)?;
        let wakes = hub.lock().wakes;
        let (examined, _) = self.event_start(request, Some(since))?;
        // A waiting poll holds a slot like a stream does, as many as a stream's (SPEC.md § 18.4),
        // counted apart.
        let Some(slot) = hub.hold(&format!("p:{}", self.stream_key(request))) else {
            return Err(slow_down(
                i64::from(hub.opts.heartbeat),
                &format!(
                    "At most {} event streams at once (SPEC.md § 18.4).",
                    hub.opts.streams
                ),
            ));
        };
        Ok(LongPoll {
            slot,
            caller: caller.clone(),
            alive: self.alive(request, caller),
            platform,
            since: since.to_owned(),
            until: Instant::now() + Duration::from_secs(seconds.min(u64::from(hub.opts.wait))),
            examined,
            wakes,
        })
    }

    /// The answer of a long poll, or how long there is none: it reads the stores, and never
    /// waits for an event.
    pub(super) fn step_long_poll(
        &self,
        request: &Request,
        poll: &mut LongPoll,
    ) -> Result<Step<Reply>, Problem> {
        let hub = Arc::clone(&poll.slot.hub);
        let mut found: Vec<Event> = Vec::new();
        let never = AtomicBool::new(false);
        while found.is_empty() {
            self.maintenance.follow();
            let until = self
                .maintenance
                .next()
                .map_or(poll.until, |next| poll.until.min(Instant::now() + next));
            let waited = match hub.look(poll.examined, until, &never, &mut poll.wakes) {
                Step::Done(waited) => waited,
                Step::Wait(pause) => return Ok(Step::Wait(pause)),
            };
            // The token may be revoked since, its account frozen, or deleted and made again.
            match poll.alive.as_ref().map(Alive::check) {
                None => {}
                Some(Ok(now)) => {
                    (poll.caller.scopes, poll.caller.rating_cap) = (now.scopes, now.cap);
                    Self::allow_events(&poll.caller)?;
                }
                Some(Err(Refused::Token(problem))) => return Err(problem),
                Some(Err(Refused::Store(error))) => return Err(self.store_error(request, &error)),
            }
            let events = match waited {
                Wait::Events(events) => events,
                Wait::Woken => continue,
                Wait::Timeout if Instant::now() < poll.until => continue, // a maintenance begins or ends
                Wait::Closed | Wait::Stopping | Wait::Timeout => break,
                Wait::Gone => return Err(events_gone()),
                Wait::Failed(error) => return Err(self.store_error(request, &error)),
            };
            let line = self.line_caller(request, &poll.caller).key;
            let seer = Seer::of(&poll.caller, line);
            let mut hiding = Hiding::new(&self.lib, seer.cap.clone());
            for event in events {
                poll.examined = event.seq;
                if let Some(data) = can_see(&seer, poll.platform.as_deref(), &mut hiding, &event)
                    && let Ok(event) = serde_json::from_value::<Event>(
                        json!({"id": event.id, "event": event.event, "data": data}),
                    )
                {
                    found.push(event);
                }
            }
        }
        self.long_poll_reply(request, poll, found).map(Step::Done)
    }

    /// The document a long poll answers: the events `found`, and what the library's journal
    /// says since.
    fn long_poll_reply(
        &self,
        request: &Request,
        poll: &LongPoll,
        found: Vec<Event>,
    ) -> Result<Reply, Problem> {
        let caller = &poll.caller;
        let (epoch, position) = self.journal_point();
        let mut added: Vec<App> = Vec::new();
        let mut removed: Vec<String> = Vec::new();
        if let Some(journal) = self.lib.journal()
            && Self::allow(caller, "library").is_ok()
        {
            let after = self.since.position(
                "s",
                &poll.since,
                &journal.epoch(),
                journal.oldest(),
                journal.position(),
            )?;
            let (apps, gone) = journal
                .app_changes(after, poll.platform.as_deref())
                .map_err(|e| self.fail(request, e))?;
            let hider = self.hider(request, caller)?;
            added = apps
                .into_iter()
                .filter(|a| a.platform != "web" && !hider.hides(&a.platform, &a.title_id))
                .map(|a| self.complete(a))
                .collect();
            removed = gone;
        }
        let document = Changes {
            schema: SCHEMA,
            added,
            removed,
            since: poll.slot.hub.id(&epoch, position, poll.examined),
            events: Some(found),
            ..Changes::default()
        };
        let mut reply = json_reply(request, 200, &document)?;
        reply.headers.set("Cache-Control", "no-store");
        Ok(reply)
    }
}

fn events_gone() -> Problem {
    Problem::gone("This event id is too old for this server: read again, then connect without one.")
}

/// Keeps a `library` event of `changes`.
pub(super) fn publish_library(hub: &Hub, epoch: &str, position: u64, changes: Vec<LibraryChange>) {
    let mut event = event_of("library", document(&[]));
    event.changes = changes;
    hub.emit(epoch, position, event);
}

/// The listener a server gives its library: each change is kept as a `library` event, under
/// the journal's epoch at the position the library gives.
pub(super) fn listener(hub: &Arc<Hub>, epoch: String) -> ChangeListener {
    let hub = Arc::clone(hub);
    Arc::new(move |position, changes| {
        if !changes.is_empty() {
            publish_library(&hub, &epoch, position, changes);
        }
    })
}

/// What the server has its maintenance tell: the event `maintenance`, for every stream (L-4.4-13).
pub(super) fn maintenance_listener(
    hub: &Arc<Hub>,
    lib: &Arc<dyn Library>,
) -> super::MaintenanceListener {
    let (hub, lib) = (Arc::clone(hub), Arc::clone(lib));
    Arc::new(move |active, spread| {
        let (epoch, position) = journal_point(lib.as_ref());
        let data = document(&[("active", json!(active)), ("spread", json!(spread))]);
        hub.emit(&epoch, position, event_of("maintenance", data));
    })
}

/// A turn that has come for the device the line knows by `key`.
pub(super) fn turn_event(key: &str, hold: u32) -> StoredEvent {
    event_of(
        "turn",
        document(&[("hold", json!(hold)), ("key", json!(key))]),
    )
}

/// The data of a request event (SPEC.md § 18.2).
pub(super) fn request_data(id: &str, platform: &str, title_id: &str, status: &str) -> StoredEvent {
    let mut pairs = vec![
        ("id", json!(id)),
        ("platform", json!(platform)),
        ("title_id", json!(title_id)),
    ];
    if status == "deleted" {
        pairs.push(("deleted", json!(true)));
    } else {
        pairs.push(("status", json!(status)));
    }
    event_of("request", document(&pairs))
}

/// The data of a sync event (SPEC.md § 18.2): a collection changed, at its revision `rev`
/// (0 for one that was erased).
pub(super) fn sync_data(collection: &str, rev: i64) -> StoredEvent {
    event_of(
        "sync",
        document(&[("collection", json!(collection)), ("rev", json!(rev))]),
    )
}

/// The data of a message event (SPEC.md § 18.2): the id, the side and the level (of the server's) of a message written, or
/// nothing when only what is read or removed changed; with each account's count of unread ones.
pub(super) fn message_data(
    written: Option<(&str, &str, Option<&str>)>,
    unread: &HashMap<String, Unread>,
) -> StoredEvent {
    let mut pairs = written.map_or_else(Vec::new, |(id, from, level)| {
        let mut pairs = vec![("id", json!(id)), ("from", json!(from))];
        pairs.extend(level.map(|level| ("level", json!(level))));
        pairs
    });
    // Each account's own count, by its name: given to it alone (SPEC.md § 18.2).
    let counts = |of: fn(&Unread) -> Option<i64>| -> Map<String, Value> {
        let counted = unread.iter().filter_map(|(user, u)| Some((user, of(u)?)));
        counted.map(|(user, n)| (user.clone(), json!(n))).collect()
    };
    pairs.push(("unread", Value::Object(counts(|u| Some(u.all)))));
    let quiet = counts(|u| u.quiet);
    if !quiet.is_empty() {
        pairs.push(("unread_quiet", Value::Object(quiet)));
    }
    event_of("message", document(&pairs))
}

/// The data of a save event (SPEC.md § 18.2).
pub(super) fn save_data(
    save: &crate::generated::models::Save,
    device: Option<&str>,
) -> StoredEvent {
    let mut pairs = vec![
        ("platform", json!(save.platform)),
        ("title_id", json!(save.title_id)),
        ("save_id", json!(save.save_id)),
        ("created", json!(save.created)),
    ];
    if let Some(device) = device.or(save.device.as_deref()) {
        pairs.push(("device", json!(device)));
    }
    event_of("save", document(&pairs))
}

/// The data of a pairing event (SPEC.md § 18.2): the pairing as § 5.7 lists it.
pub(super) fn pairing_data(pairing: &super::PendingPairing) -> StoredEvent {
    let mut pairs = vec![
        ("id", json!(pairing.id)),
        ("code", json!(pairing.code)),
        ("device", json!(pairing.device)),
        ("scopes", json!(pairing.scopes)),
        (
            "created",
            json!(super::time::format_rfc3339(pairing.created)),
        ),
        (
            "expires",
            json!(super::time::format_rfc3339(pairing.expires)),
        ),
    ];
    if let Some(key) = &pairing.key_fingerprint {
        pairs.push(("key", json!(key)));
    }
    if let Some(app) = &pairing.app {
        pairs.push(("app", json!(app)));
    }
    event_of("pairing", document(&pairs))
}
