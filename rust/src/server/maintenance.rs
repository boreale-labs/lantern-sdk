//! A maintenance, on the server's side (SPEC.md § 4.4): what the server's
//! owner plans, what it closes, and when it ends by itself.

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::auth::Caller;
use super::problem::SaidMaintenance;
use super::time::format_rfc3339;
use super::{Problem, Reply, Request, Server, Text, respond};
use crate::generated::models::Maintenance as Document;
use crate::limits::printable;
use crate::maintenance::{RETRY, RETRY_LIMIT, TEXT_LIMIT};
use crate::vocabulary::FAMILIES;

/// How many readings of files are remembered, to let those begun before a maintenance end.
const READINGS: usize = 20_000;
/// How long after the last range was sent a file read in ranges is still being
/// read, in seconds, at `SLOWEST` bytes per second.
const BETWEEN_RANGES: i64 = 600;
const SLOWEST: u64 = 1_000_000;
/// The longest a stream waits before it looks again: the clock may be set meanwhile.
const LONGEST_LOOK: i64 = 30;
/// The longest a plan's own durations are, in seconds: ten years.
const LONGEST: u32 = 10 * 365 * 86_400;

/// A maintenance as planned, in Unix seconds and in seconds. The default is one
/// that starts now, for a day at most, with the events open.
/// [`Maintenance::planned`] gives the one to keep, whose JSON gives it back.
///
/// ```
/// use lantern_protocol::server::PlannedMaintenance;
///
/// let mut plan = PlannedMaintenance::default();
/// plan.text = "The shelf moves to a larger disk.".into();
/// let kept = serde_json::to_string(&plan)?;
/// assert_eq!(serde_json::from_str::<PlannedMaintenance>(&kept)?, plan);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct PlannedMaintenance {
    /// When it begins, in Unix seconds; now by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<i64>,
    /// When the server expects to be back; `None` when nobody knows: it then
    /// ends [`longest`](Self::longest) after its start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<i64>,
    /// A few words for the server's people, 512 bytes at most in each language.
    #[serde(skip_serializing_if = "Text::is_empty")]
    pub text: Text,
    /// The families that go on, `events` by default (`peers` leaves the grants, and so the mirrors).
    pub open: Vec<String>,
    /// How long after the start the files begun before it still go on, in
    /// seconds: 15 minutes by default, 0 for not at all.
    pub grace: u32,
    /// The time over which the consoles come back, 60 (the default) to 3600
    /// seconds: a minute suits a few consoles, 15 minutes a thousand.
    pub spread: u32,
    /// How long it lasts without an [`end`](Self::end), in seconds; a day by default.
    pub longest: u32,
    /// Whether everything goes on for the scope `admin`, so that the owner
    /// looks before the others come back; true by default.
    pub admin: bool,
    /// Whether the accounts can be read, true by default. When they cannot
    /// (they are being restored), a token is answered 503, never 401, on the
    /// handshake too, and nobody is known to be an administrator (L-4.4-5).
    pub accounts: bool,
}

impl Default for PlannedMaintenance {
    fn default() -> Self {
        Self {
            start: None,
            end: None,
            text: Text::default(),
            open: vec!["events".to_owned()],
            grace: 900,
            spread: 60,
            longest: 86_400,
            admin: true,
            accounts: true,
        }
    }
}

impl PlannedMaintenance {
    /// As it is kept, or the field that SPEC.md § 4.4 does not allow, and what it asks.
    fn valid(mut self, now: i64) -> Result<Kept, (&'static str, String)> {
        let start = *self.start.get_or_insert(now);
        if self.end.is_some_and(|end| end <= start) {
            return Err(("end", "a maintenance ends after its start".to_owned()));
        }
        if !(60..=3600).contains(&self.spread) {
            return Err(("spread", "60 to 3600 seconds (SPEC.md § 4.4)".to_owned()));
        }
        if !(1..=LONGEST).contains(&self.longest) {
            return Err(("longest", "from a second to ten years".to_owned()));
        }
        let mut open: Vec<String> = Vec::new();
        for family in self.open {
            if !FAMILIES.contains(&family.as_str()) {
                return Err((
                    "open",
                    format!("families of the handshake's features, not {family:?}"),
                ));
            }
            if !open.contains(&family) {
                open.push(family);
            }
        }
        self.open = open;
        let bad =
            |text: &&str| text.trim().is_empty() || printable(text, TEXT_LIMIT).as_str() != *text;
        if !self.text.is_empty() && self.text.texts().iter().any(bad) {
            return Err((
                "text",
                format!("{TEXT_LIMIT} bytes at most in each language, without control characters"),
            ));
        }
        Ok(Kept {
            start,
            ends: self
                .end
                .unwrap_or_else(|| start.saturating_add(i64::from(self.longest))),
            plan: self,
        })
    }
}

/// A plan with its start and the time it is over.
#[derive(Clone, PartialEq, Eq)]
struct Kept {
    plan: PlannedMaintenance,
    start: i64,
    ends: i64,
}

impl Kept {
    /// Whether `family` goes on for who holds `scopes`.
    fn goes_on(&self, scopes: &[String], family: &str) -> bool {
        (self.plan.admin && scopes.iter().any(|s| s == "admin"))
            || self.plan.open.iter().any(|f| f == family)
    }
}

/// The state of a maintenance.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    None,
    Planned,
    Active,
}

/// Who reads, and the file.
type Reading = (String, String);

#[derive(Default)]
struct State {
    planned: Option<Arc<Kept>>,
    /// One more for each change.
    version: u64,
    /// The version and the phase last told.
    told: (u64, Phase),
    spread: u32,
    listeners: Vec<MaintenanceListener>,
    /// Until when each file is being read, and its turn in `turns`, whose first is the oldest.
    readings: HashMap<Reading, (i64, u64)>,
    turns: BTreeMap<u64, Reading>,
    turn: u64,
}

impl State {
    fn at(&self, now: i64) -> (Option<Arc<Kept>>, Phase) {
        match &self.planned {
            Some(kept) if now < kept.start => (Some(Arc::clone(kept)), Phase::Planned),
            Some(kept) if now < kept.ends => (Some(Arc::clone(kept)), Phase::Active),
            _ => (None, Phase::None),
        }
    }
}

/// Told whether a maintenance is under way, and over how many seconds the consoles come back.
pub type MaintenanceListener = Arc<dyn Fn(bool, u32) + Send + Sync>;

/// The maintenance of a server: none, planned, or under way.
///
/// ```
/// use lantern_protocol::server::{Maintenance, PlannedMaintenance};
///
/// let maintenance = Maintenance::default(); // a server's own: Server::maintenance
/// let mut plan = PlannedMaintenance::default();
/// plan.text = "The shelf moves to a larger disk.".into();
/// maintenance.plan(plan)?;
/// assert!(maintenance.active());
/// maintenance.stop();
/// assert!(!maintenance.active());
/// # Ok::<(), lantern_protocol::Error>(())
/// ```
///
/// [`planned`](Self::planned) gives what the host keeps, to give it back to
/// [`plan`](Self::plan) when it starts again: a restart neither ends a
/// maintenance nor makes it longer (L-4.4-11). Each process of a server has a
/// maintenance of its own: plan it in every one, with the same `start`.
pub struct Maintenance {
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// Held while the listeners are told: who follows meanwhile waits until they were.
    telling: Mutex<()>,
    state: Mutex<State>,
    random: RandomState,
}

impl std::fmt::Debug for Maintenance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Maintenance")
            .field("planned", &self.planned())
            .finish_non_exhaustive()
    }
}

impl Default for Maintenance {
    /// None, by the system's clock.
    fn default() -> Self {
        Self::new(Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
        }))
    }
}

impl Maintenance {
    /// None, by `clock`, in Unix seconds. A server makes its own, by its own
    /// clock, when [`Options::maintenance`](super::Options::maintenance) is `None`.
    #[must_use]
    pub fn new(clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        Self {
            clock,
            telling: Mutex::default(),
            state: Mutex::default(),
            random: RandomState::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Plans a maintenance, or changes it, and gives it with its start.
    ///
    /// # Errors
    ///
    /// [`Error::Document`](crate::Error::Document), and nothing changes, for
    /// what SPEC.md § 4.4 does not allow.
    pub fn plan(&self, plan: PlannedMaintenance) -> crate::Result<PlannedMaintenance> {
        let kept = plan
            .valid((self.clock)())
            .map_err(|(field, expected)| crate::Error::field(expected, field))?;
        let plan = kept.plan.clone();
        self.change(Some(kept));
        Ok(plan)
    }

    /// Says that it is over, or called off.
    pub fn stop(&self) {
        self.change(None);
    }

    fn change(&self, kept: Option<Kept>) {
        let mut state = self.lock();
        if let Some(kept) = &kept {
            state.spread = kept.plan.spread;
        }
        if state.planned.as_deref() != kept.as_ref() {
            state.planned = kept.map(Arc::new);
            state.version += 1;
        }
        drop(state);
        self.follow();
    }

    fn current(&self) -> (Option<Arc<Kept>>, Phase) {
        let now = (self.clock)();
        self.lock().at(now)
    }

    /// The maintenance planned or under way, to keep; `None` without one.
    #[must_use]
    pub fn planned(&self) -> Option<PlannedMaintenance> {
        self.current().0.map(|kept| kept.plan.clone())
    }

    /// Whether one is under way.
    #[must_use]
    pub fn active(&self) -> bool {
        self.current().1 == Phase::Active
    }

    /// Has `told` called when a maintenance is planned, changed, begun, ended
    /// or called off (L-4.4-13), before any answer says so. It must not call
    /// [`plan`](Self::plan), [`stop`](Self::stop) nor [`follow`](Self::follow),
    /// which wait for it.
    pub fn listen(&self, told: MaintenanceListener) {
        self.lock().listeners.push(told);
    }

    /// Tells the listeners what began, ended or changed since they were last
    /// told. The server does it at each request, and at the time planned while a
    /// stream of events or a long poll is open. It starts no thread: a host
    /// whose own listener must hear of the time with nobody there calls this from a
    /// timer of its own.
    pub fn follow(&self) {
        let _telling = self.telling.lock().unwrap_or_else(PoisonError::into_inner);
        let now = (self.clock)();
        let mut state = self.lock();
        let (kept, phase) = state.at(now);
        if kept.is_none() {
            state.planned = None;
        }
        // Over and called off are the same.
        let news = if phase == Phase::None {
            (0, Phase::None)
        } else {
            (state.version, phase)
        };
        if news == state.told {
            return;
        }
        state.told = news;
        let (spread, listeners) = (state.spread, state.listeners.clone());
        drop(state);
        for told in listeners {
            // One that fails neither ends nor keeps a maintenance, nor keeps it from the others.
            let _ = catch_unwind(AssertUnwindSafe(|| told(phase == Phase::Active, spread)));
        }
    }

    /// How long until it begins or ends, for what waits to look again then.
    pub(super) fn next(&self) -> Option<Duration> {
        let now = (self.clock)();
        let state = self.lock();
        let (kept, phase) = state.at(now);
        if phase != state.told.1 {
            return Some(Duration::from_millis(10)); // it came since the listeners were told
        }
        drop(state);
        let kept = kept?;
        let due = if phase == Phase::Active {
            kept.ends
        } else {
            kept.start
        };
        let left = due.saturating_sub(now).clamp(1, LONGEST_LOOK);
        Some(Duration::from_secs(left.unsigned_abs()))
    }

    /// Whether one under way closes `family`, one of the routes', to who holds `scopes`.
    pub(super) fn closes(&self, scopes: &[String], family: &str) -> bool {
        let (Some(kept), Phase::Active) = self.current() else {
            return false;
        };
        let family = match family {
            "sign_out" => "account",
            other => other.split('.').next().unwrap_or(other),
        };
        !kept.goes_on(scopes, family)
    }

    /// The 503 of a token while the accounts cannot be read: nobody can say what it is worth (L-4.4-5).
    pub(super) fn accounts_unread(&self) -> Option<Problem> {
        let (Some(kept), Phase::Active) = self.current() else {
            return None;
        };
        (!kept.plan.accounts).then(|| {
            let said = Document {
                active: true,
                retry: self.document(&kept, Phase::Active).retry,
                ..Document::default()
            };
            problem_of(said, None)
        })
    }

    /// `maintenance` for one answer, without its text and what is open; its
    /// `retry` is drawn anew (L-4.4-9).
    fn document(&self, kept: &Kept, phase: Phase) -> Document {
        let now = (self.clock)();
        let active = phase == Phase::Active;
        let end = kept.plan.end.filter(|end| *end > now);
        let retry = active.then(|| {
            let (left, spread) = (kept.ends.saturating_sub(now), i64::from(kept.plan.spread));
            if left > 900 {
                // Far from the end, often enough to find a server that is back early…
                self.draw(300, 300 + spread.max(600))
            } else {
                // …near it, after it.
                self.draw(left.max(0) + 1, left.max(0) + spread)
            }
        });
        Document {
            active,
            start: Some(format_rfc3339(kept.start)),
            end: end.map(format_rfc3339),
            retry,
            ..Document::default()
        }
    }

    /// A number from `least` to `most`, [`RETRY_LIMIT`] at most. It spreads
    /// callers, and keeps no secret: the keys of the standard library's hash maps are enough.
    fn draw(&self, least: i64, most: i64) -> i64 {
        let turn = {
            let mut state = self.lock();
            state.turn += 1;
            state.turn
        };
        let wide = most.min(RETRY_LIMIT).saturating_sub(least).max(0) + 1;
        let drawn = self.random.hash_one(turn) % wide.unsigned_abs();
        least + i64::try_from(drawn).unwrap_or(0)
    }

    /// Notes that `length` bytes of `file` are sent to `caller`: it had begun it, if a maintenance starts.
    fn reads(&self, caller: String, file: &str, length: u64) {
        let slow = i64::try_from(length / SLOWEST).unwrap_or(i64::MAX);
        let until = (self.clock)()
            .saturating_add(BETWEEN_RANGES)
            .saturating_add(slow);
        let reading = (caller, file.to_owned());
        let mut state = self.lock();
        state.turn += 1;
        let turn = state.turn;
        let known = state.readings.get(&reading).copied();
        if let Some((_, before)) = known {
            state.turns.remove(&before);
        }
        let until = known.map_or(until, |(known, _)| known.max(until));
        state.readings.insert(reading.clone(), (until, turn));
        state.turns.insert(turn, reading);
        if state.readings.len() > READINGS
            && let Some((_, oldest)) = state.turns.pop_first()
        {
            state.readings.remove(&oldest);
        }
    }

    /// Whether `caller` was reading `file` when the maintenance under way
    /// started, and may go on: within its `grace` (L-4.4-10).
    fn begun(&self, caller: String, file: &str) -> bool {
        let now = (self.clock)();
        let state = self.lock();
        state.at(now).0.is_some_and(|kept| {
            now < kept.start.saturating_add(i64::from(kept.plan.grace))
                && state
                    .readings
                    .get(&(caller, file.to_owned()))
                    .is_some_and(|(until, _)| *until > kept.start)
        })
    }
}

/// The 503 of a maintenance (L-4.4-3), its detail in `language`.
fn problem_of(said: Document, language: Option<String>) -> Problem {
    let mut problem = Problem::new(
        503,
        "maintenance",
        said.text
            .as_deref()
            .unwrap_or("This server is in maintenance; try again later."),
    );
    problem.title = Some("Maintenance".to_owned());
    problem.headers.push((
        "Retry-After".to_owned(),
        said.retry.unwrap_or(RETRY).to_string(),
    ));
    problem.maintenance = Some(Box::new(SaidMaintenance {
        document: said,
        language,
    }));
    problem
}

impl Server {
    /// What the server's owner plans, starts and ends (SPEC.md § 4.4).
    #[must_use]
    pub fn maintenance(&self) -> &Arc<Maintenance> {
        &self.maintenance
    }

    /// The handshake's `maintenance` as this caller, offered `features`, reads
    /// it, and its text's language. To who is offered nothing beyond pairing,
    /// only that one is under way (L-4.4-6).
    pub(super) fn maintenance_for(
        &self,
        caller: &Caller,
        features: &BTreeMap<String, i64>,
        wanted: &[String],
    ) -> Option<(Document, Option<String>)> {
        let (kept, phase) = self.maintenance.current();
        let kept = kept?;
        let mut said = self.maintenance.document(&kept, phase);
        let offered: Vec<&str> = FAMILIES
            .iter()
            .copied()
            .filter(|f| features.get(*f).is_some_and(|level| *level > 0))
            .collect();
        if offered
            .iter()
            .all(|f| matches!(*f, "pairing" | "signatures"))
        {
            return said.active.then(|| {
                let little = Document {
                    active: true,
                    retry: said.retry,
                    ..Document::default()
                };
                (little, None)
            });
        }
        if said.active {
            let open = offered.iter().filter(|f| kept.goes_on(&caller.scopes, f));
            said.open = Some(open.map(|f| (*f).to_owned()).collect());
        }
        let text = &kept.plan.text;
        if text.is_empty() {
            return Some((said, None));
        }
        let language = text.language_for(wanted, &self.language);
        said.text = Some(text.in_language(&language).to_owned());
        Some((said, Some(language)))
    }

    /// The 503 of a maintenance that closes `family` to this caller (L-4.4-3).
    /// `sent` is a file, by its id, and how many bytes of it are about to be
    /// sent: one that was begun before goes on for a while (L-4.4-10).
    pub(super) fn go_on(
        &self,
        request: &Request,
        caller: &Caller,
        family: &str,
        sent: Option<(&str, u64)>,
    ) -> Result<(), Problem> {
        if let Some((file, length)) = sent {
            if !self.maintenance.active() {
                if length > 0 {
                    self.maintenance
                        .reads(self.stream_key(request), file, length);
                }
                return Ok(());
            }
            if self.maintenance.begun(self.stream_key(request), file) {
                return Ok(());
            }
        }
        if !self.maintenance.closes(&caller.scopes, family) {
            return Ok(());
        }
        let said = self.maintenance_for(caller, &self.features(caller), &Self::languages(request));
        match said {
            Some((said, language)) if said.active => Err(problem_of(said, language)),
            _ => Ok(()), // it has just ended
        }
    }

    /// Whether a maintenance lets `family`, one of the handshake's `features`,
    /// go on for who sent `request` (SPEC.md § 4.4, L-4.4-3). The server asks
    /// it for its own routes; a host asks it for those it adds, once it checked
    /// the caller, and before it answers. `sent` is the id of a file and how many
    /// bytes of it are about to be sent: it goes on when it was begun before
    /// (L-4.4-10).
    ///
    /// # Errors
    ///
    /// The 503 `maintenance` to answer with ([`Server::problem_reply`]), or the
    /// 401 of a token the server does not know.
    pub fn check_open(
        &self,
        request: &Request,
        family: &str,
        sent: Option<(&str, u64)>,
    ) -> Result<(), Problem> {
        self.maintenance.follow();
        let caller = self.caller(request)?;
        self.go_on(request, &caller, family, sent)
    }

    /// The answer to `request` that says `problem`, as the server answers its
    /// own errors: for a host's own routes.
    #[must_use]
    pub fn problem_reply(&self, request: &Request, problem: &Problem) -> Reply {
        let mut reply = respond::problem_reply(request, problem);
        self.decorate(request, &mut reply);
        reply
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::time::Duration;

    use super::{Maintenance, PlannedMaintenance};

    #[test]
    fn what_comes_after_the_others_were_told_is_looked_at_soon() {
        let now = Arc::new(AtomicI64::new(1000));
        let read = Arc::clone(&now);
        let maintenance = Maintenance::new(Arc::new(move || read.load(Ordering::SeqCst)));
        let plan = PlannedMaintenance {
            start: Some(1020),
            end: Some(5000),
            ..PlannedMaintenance::default()
        };
        maintenance.plan(plan).unwrap();
        assert_eq!(maintenance.next(), Some(Duration::from_secs(20)));
        for (at, after) in [(1020, Some(Duration::from_secs(30))), (5000, None)] {
            now.store(at, Ordering::SeqCst);
            assert!(maintenance.next().unwrap() < Duration::from_secs(1));
            maintenance.follow();
            assert_eq!(maintenance.next(), after);
        }
    }
}
