//! What a server keeps of its accounts' telemetry (SPEC.md § 5.10), and the
//! rules it keeps it by ([`Options::telemetry`](super::Options::telemetry)).
//!
//! A [`TelemetryStore`] holds it. [`TelemetrySettings`] is what the server's
//! owner decides: the sections it wants, the uses it makes of them, none by
//! default, and how long. [`TelemetryRecords`] does the protocol's work on the
//! store: what is in effect, what was stopped, the history, and what goes by
//! itself; [`Server::telemetry`] gives it, for a server's own pages to read
//! telemetry with.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::activity::due;
use super::admin::no_content;
use super::auth::{Auth, Caller, StoreError};
use super::messages::Mailbox;
use super::paging::{Key, scope};
use super::respond::{json_reply, platform_of, query};
use super::time::format_rfc3339;
use super::{Problem, Reply, Request, Server, document_within};
use crate::documents::SCHEMA;
use crate::generated::models::{
    HandshakeTelemetry, TelemetryEntries, TelemetryEntry, TelemetryEntryHistory,
};
use crate::sync::civil_from_days;
use crate::telemetry::{
    MAIN_USES, SECTIONS, USES, is_choice, is_console_id, read, week_day, week_of_day,
};
use crate::vocabulary::is_homebrew_id;

/// The largest `limits.telemetry_size`.
pub const TELEMETRY_MOST: usize = 4 << 20;
/// The parts of a document whose changes a history holds; `play` is held by week.
const PARTS: [&str; 4] = ["app", "system", "apps", "homebrew"];
const DAY: i64 = 86_400;

/// What the server's owner decides of telemetry (L-5.10-3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TelemetrySettings {
    /// The sections the server wants, all of them by default.
    pub sections: Vec<String>,
    /// What it does with them, each of which it must name and none that it does
    /// not make (L-5.10-2). None by default: telemetry is then off.
    pub uses: Vec<String>,
    /// The largest document, in bytes, 64 KiB to 4 MiB (1 MiB by default).
    pub size: usize,
    /// How many days an entry stays when nothing comes for it, 30 to 366 (180 by default).
    pub days: u32,
    /// How many days a history is kept, 1 or more (365 by default), `None`
    /// without a limit.
    pub history_days: Option<u32>,
    /// How many entries an account may have (64 by default): `413` beyond, and
    /// none is dropped.
    pub entries: usize,
}

impl Default for TelemetrySettings {
    /// Every section, and no use: telemetry is off until its owner names one.
    fn default() -> Self {
        Self {
            sections: SECTIONS.map(str::to_owned).to_vec(),
            uses: Vec::new(),
            size: 1 << 20,
            days: 180,
            history_days: Some(365),
            entries: 64,
        }
    }
}

impl TelemetrySettings {
    /// The settings of a server that makes these uses of telemetry.
    #[must_use]
    pub fn new(uses: &[&str]) -> Self {
        Self {
            uses: uses.iter().map(|u| (*u).to_owned()).collect(),
            ..Self::default()
        }
    }

    /// The settings with their words in the specification's order, each once;
    /// the field that is wrong and what it takes otherwise.
    pub(super) fn valid(mut self) -> Result<Self, (&'static str, &'static str)> {
        if !self.sections.iter().all(|s| SECTIONS.contains(&s.as_str())) {
            return Err((
                "telemetry_settings.sections",
                "of system, apps, homebrew and play",
            ));
        }
        if !self.uses.iter().all(|u| USES.contains(&u.as_str())) {
            return Err((
                "telemetry_settings.uses",
                "of view, statistics, messages, downloads and history",
            ));
        }
        self.sections = kept_of(&SECTIONS, |s| has(&self.sections, s));
        self.uses = kept_of(&USES, |u| has(&self.uses, u));
        if !self.uses.is_empty() && !one_main(&self.uses) {
            return Err((
                "telemetry_settings.uses",
                "one of view, statistics and messages: the others only add to them",
            ));
        }
        if !((1 << 16)..=TELEMETRY_MOST).contains(&self.size) {
            return Err((
                "telemetry_settings.size",
                "64 KiB to 4 MiB (SPEC.md § 5.10)",
            ));
        }
        if !(30..=366).contains(&self.days) {
            return Err(("telemetry_settings.days", "30 to 366 (SPEC.md § 5.10)"));
        }
        if self.history_days == Some(0) {
            return Err((
                "telemetry_settings.history_days",
                "1 or more, or None without a limit (SPEC.md § 5.10)",
            ));
        }
        if self.entries == 0 {
            return Err(("telemetry_settings.entries", "1 or more"));
        }
        Ok(self)
    }
}

/// Whose telemetry: an account's, of a console, for an app.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TelemetryKey {
    /// The account.
    pub user: String,
    /// The console's id.
    pub console: String,
    /// The app's id.
    pub homebrew: String,
}

impl TelemetryKey {
    /// The key of an account's console for an app.
    #[must_use]
    pub fn new(user: &str, console: &str, homebrew: &str) -> Self {
        Self {
            user: user.to_owned(),
            console: console.to_owned(),
            homebrew: homebrew.to_owned(),
        }
    }
}

/// An entry, as a [`TelemetryStore`] keeps it, without its document.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredTelemetry {
    /// Whose it is.
    pub key: TelemetryKey,
    /// The platform.
    pub platform: String,
    /// The word of the agreement it came with.
    pub consent: String,
    /// When it was received, in Unix seconds, to the minute.
    pub received: i64,
    /// The name of the device that sent it last.
    pub device: String,
    /// The id of that device.
    pub device_id: String,
    /// The uses in effect.
    pub uses: Vec<String>,
    /// The sections kept.
    pub sections: Vec<String>,
    /// The sections its user refused.
    pub refused: Vec<String>,
    /// What was stopped at the server.
    pub stopped: Vec<String>,
    /// The document's size, in bytes.
    pub size: i64,
    /// The first day of its history, `2026-12-22`; `None` when it has none.
    pub since: Option<String>,
    /// The days of the history its user agreed to; `None` without a limit.
    pub history_days: Option<i64>,
    /// The history's size, in bytes.
    pub history_size: i64,
    /// The order it was received in, which the store gives: a later one is larger.
    pub seq: i64,
}

impl StoredTelemetry {
    /// An entry with nothing in effect yet.
    #[must_use]
    pub fn new(key: TelemetryKey, platform: &str, consent: &str, received: i64) -> Self {
        Self {
            key,
            platform: platform.to_owned(),
            consent: consent.to_owned(),
            received,
            device: String::new(),
            device_id: String::new(),
            uses: Vec::new(),
            sections: Vec::new(),
            refused: Vec::new(),
            stopped: Vec::new(),
            size: 0,
            since: None,
            history_days: None,
            history_size: 0,
            seq: 0,
        }
    }
}

/// What changed on a console, by the day the server learned of it (L-5.10-38).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TelemetryChange {
    /// The day, `2026-12-22`.
    pub day: String,
    /// The part of the document: `app`, `system`, `apps` or `homebrew`.
    pub part: String,
    /// What was there; `None` for what is new.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Value>,
    /// What is there now; `None` for what is gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Value>,
    /// False from when the part is not known any more, with neither of the others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known: Option<bool>,
}

/// The history of a console for an app.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct TelemetryHistory {
    /// What changed, the oldest first.
    pub changes: Vec<TelemetryChange>,
    /// The minutes by game of each week that was over.
    pub play: BTreeMap<String, BTreeMap<String, i64>>,
}

impl TelemetryHistory {
    /// The history as a store keeps it.
    #[must_use]
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or_default()
    }

    /// What a store kept of [`to_json`](Self::to_json); what is not of its form is left out.
    #[must_use]
    pub fn from_json(data: &Value) -> Self {
        let changes = data.get("changes").and_then(Value::as_array);
        let play = data.get("play").and_then(Value::as_object);
        Self {
            changes: changes
                .into_iter()
                .flatten()
                .filter_map(|c| TelemetryChange::deserialize(c).ok())
                .collect(),
            play: play
                .into_iter()
                .flatten()
                .filter_map(|(week, minutes)| {
                    let games = minutes.as_object()?.iter();
                    let games = games.filter_map(|(id, n)| Some((id.clone(), n.as_i64()?)));
                    Some((week.clone(), games.collect()))
                })
                .collect(),
        }
    }

    /// The history without these sections.
    fn without(mut self, sections: &[String]) -> Self {
        self.changes.retain(|c| !has(sections, &c.part));
        if has(sections, "play") {
            self.play.clear();
        }
        self
    }
}

/// What holds the telemetry: one entry for each account, console and app, its
/// document, its history, and the agreements that ended. The server calls one
/// method at a time. [`MemoryTelemetry`] holds it in memory, `SqliteTelemetry`
/// (feature `sqlite`) in a file.
///
/// Every method fails when the store does: the server then answers 500.
#[allow(clippy::missing_errors_doc)]
pub trait TelemetryStore: Send + Sync {
    /// The account's entries, or everyone's, the first received first.
    fn entries(&self, user: Option<&str>) -> Result<Vec<StoredTelemetry>, StoreError>;
    /// An entry's document, as saved; `None` without such an entry.
    fn document(&self, key: &TelemetryKey) -> Result<Option<Map<String, Value>>, StoreError>;
    /// An entry's history; `None` when it has none.
    fn history(&self, key: &TelemetryKey) -> Result<Option<TelemetryHistory>, StoreError>;
    /// Keeps an entry whole, in place of the one of the same key, and forgets
    /// that an agreement had ended for it. A `seq` of 0 asks for the next one,
    /// which the store never gives twice; another is kept. The entry as kept.
    fn save(
        &self,
        entry: StoredTelemetry,
        document: &Map<String, Value>,
        history: Option<&TelemetryHistory>,
    ) -> Result<StoredTelemetry, StoreError>;
    /// Erases an entry, its document and its history. With `ended`, its
    /// `consent`, that alone is remembered (L-5.10-29).
    fn drop(&self, key: &TelemetryKey, ended: Option<&str>) -> Result<(), StoreError>;
    /// The `consent` of the agreement that ended for this key; `None` when none did.
    fn ended(&self, key: &TelemetryKey) -> Result<Option<String>, StoreError>;
    /// Erases all of an account, what it stopped included (SPEC.md § 5.7).
    fn forget(&self, user: &str) -> Result<(), StoreError>;
}

/// A [`TelemetryStore`] in memory, for tests, demos and small servers.
#[derive(Debug, Default)]
pub struct MemoryTelemetry {
    table: Mutex<TelemetryTable>,
}

#[derive(Debug)]
struct Kept {
    entry: StoredTelemetry,
    document: Map<String, Value>,
    history: Option<TelemetryHistory>,
}

#[derive(Debug, Default)]
struct TelemetryTable {
    kept: HashMap<TelemetryKey, Kept>,
    ended: HashMap<TelemetryKey, String>,
    seq: i64,
}

impl MemoryTelemetry {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, TelemetryTable> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl TelemetryStore for MemoryTelemetry {
    fn entries(&self, user: Option<&str>) -> Result<Vec<StoredTelemetry>, StoreError> {
        let table = self.lock();
        let mine = table.kept.values().map(|k| &k.entry);
        let mut out: Vec<StoredTelemetry> = mine
            .filter(|e| user.is_none_or(|u| e.key.user == u))
            .cloned()
            .collect();
        out.sort_by_key(|e| e.seq);
        Ok(out)
    }

    fn document(&self, key: &TelemetryKey) -> Result<Option<Map<String, Value>>, StoreError> {
        Ok(self.lock().kept.get(key).map(|k| k.document.clone()))
    }

    fn history(&self, key: &TelemetryKey) -> Result<Option<TelemetryHistory>, StoreError> {
        Ok(self.lock().kept.get(key).and_then(|k| k.history.clone()))
    }

    fn save(
        &self,
        mut entry: StoredTelemetry,
        document: &Map<String, Value>,
        history: Option<&TelemetryHistory>,
    ) -> Result<StoredTelemetry, StoreError> {
        let mut table = self.lock();
        if entry.seq == 0 {
            table.seq += 1;
            entry.seq = table.seq;
        }
        table.ended.remove(&entry.key);
        table.kept.insert(
            entry.key.clone(),
            Kept {
                entry: entry.clone(),
                document: document.clone(),
                history: history.cloned(),
            },
        );
        Ok(entry)
    }

    fn drop(&self, key: &TelemetryKey, ended: Option<&str>) -> Result<(), StoreError> {
        let mut table = self.lock();
        table.kept.remove(key);
        if let Some(consent) = ended {
            table.ended.insert(key.clone(), consent.to_owned());
        }
        Ok(())
    }

    fn ended(&self, key: &TelemetryKey) -> Result<Option<String>, StoreError> {
        Ok(self.lock().ended.get(key).cloned())
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        let mut table = self.lock();
        table.kept.retain(|k, _| k.user != user);
        table.ended.retain(|k, _| k.user != user);
        Ok(())
    }
}

// The rules.

fn has(some: &[String], word: &str) -> bool {
    some.iter().any(|x| x == word)
}

/// Those of `every` to keep, in their order.
fn kept_of(every: &[&str], keep: impl Fn(&str) -> bool) -> Vec<String> {
    let kept = every.iter().filter(|x| keep(x));
    kept.map(|x| (*x).to_owned()).collect()
}

fn one_main(uses: &[String]) -> bool {
    MAIN_USES.iter().any(|u| has(uses, u))
}

/// The fewer of two durations in days, `None` being no limit.
fn shorter(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (one, other) => one.or(other),
    }
}

/// The uses that hold (L-5.10-22): none without one of view, statistics and messages.
fn in_effect(offered: &[String], wants: impl Fn(&str) -> bool) -> Vec<String> {
    let kept = kept_of(&USES, |u| has(offered, u) && wants(u));
    if one_main(&kept) { kept } else { Vec::new() }
}

fn words(value: Option<&Value>) -> Vec<String> {
    let items = value.and_then(Value::as_array).into_iter().flatten();
    items
        .filter_map(|w| w.as_str().map(str::to_owned))
        .collect()
}

/// A date, `2026-12-22`, of a day since 1970-01-01.
fn date(day: i64) -> String {
    let (year, month, day) = civil_from_days(day);
    format!("{year:04}-{month:02}-{day:02}")
}

fn measured<T: Serialize>(value: &T) -> Result<i64, StoreError> {
    Ok(i64::try_from(serde_json::to_vec(value)?.len())?)
}

/// A part of a document by what tells its items apart.
fn items(part: &str, value: Option<&Value>) -> BTreeMap<String, Value> {
    let named = |item: &Value| {
        let text = |key: &str| item.get(key).and_then(Value::as_str);
        if part == "apps" {
            return text("app_id").unwrap_or_default().to_owned();
        }
        text("id").map_or_else(
            || format!("name:{}", text("name").unwrap_or_default()),
            str::to_owned,
        )
    };
    match value {
        Some(Value::Array(list)) => list.iter().map(|i| (named(i), i.clone())).collect(),
        Some(one @ Value::Object(_)) => BTreeMap::from([(part.to_owned(), one.clone())]),
        _ => BTreeMap::new(),
    }
}

/// The minutes by game of the weeks a document covers whole: those of a week
/// that is not over would only grow.
fn weeks_over(play: Option<&Value>) -> BTreeMap<String, BTreeMap<String, i64>> {
    let mut out = BTreeMap::new();
    let Some(play) = play else {
        return out;
    };
    let day = |key: &str| play.get(key).and_then(Value::as_str).and_then(week_day);
    let (Some(first), Some(last)) = (day("first_week"), day("last_week")) else {
        return out;
    };
    let partial = words(play.get("partial"));
    let titles = play.get("titles").and_then(Value::as_array);
    for monday in (first..=last).step_by(7) {
        let week = week_of_day(monday);
        if has(&partial, &week) {
            continue;
        }
        let played = titles.into_iter().flatten().filter_map(|title| {
            let minutes = title.get("weeks")?.get(&week)?.as_i64()?;
            let id = title.get("title_id")?.as_str()?;
            (minutes > 0).then(|| (id.to_owned(), minutes))
        });
        let played = played.collect();
        out.insert(week, played);
    }
    out
}

/// Why a document is not taken, or the store's own failure.
pub(super) enum Refused {
    Problem(Problem),
    Store(StoreError),
}

impl From<Problem> for Refused {
    fn from(problem: Problem) -> Self {
        Self::Problem(problem)
    }
}

impl From<StoreError> for Refused {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// The telemetry as the server keeps it: a store, and the settings the rules
/// are applied by, under one lock.
pub(super) struct Records {
    store: Arc<dyn TelemetryStore>,
    state: Mutex<RecordsState>,
}

struct RecordsState {
    settings: TelemetrySettings,
    swept: Option<i64>,
    /// Whether the histories may still hold a section the server no longer
    /// wants: until the next sweep.
    changed: bool,
}

impl Records {
    pub(super) fn new(store: Arc<dyn TelemetryStore>, settings: TelemetrySettings) -> Self {
        Self {
            store,
            state: Mutex::new(RecordsState {
                settings,
                swept: None,
                changed: true,
            }),
        }
    }
}

/// A document received, once checked.
struct Sent<'a> {
    platform: &'a str,
    device: &'a str,
    device_id: &'a str,
    doc: Map<String, Value>,
}

/// The telemetry of a server's accounts ([`Server::telemetry`]).
///
/// Whoever is not the account itself reads with a use: `entries`, `document`
/// and `history` then give only what that use is in effect for (L-5.10-27); a
/// server's own pages alone do. Everything old goes when something is read or
/// sent, and at [`sweep`](Self::sweep), for a server to call once a day.
///
/// Every method fails when the store does.
#[derive(Clone, Copy)]
#[allow(clippy::missing_errors_doc)]
pub struct TelemetryRecords<'a> {
    records: &'a Records,
    auth: &'a Auth,
    server: &'a Server,
}

#[allow(clippy::missing_errors_doc)]
impl TelemetryRecords<'_> {
    fn work(&self) -> Work<'_> {
        let state = &self.records.state;
        Work {
            store: self.records.store.as_ref(),
            state: state.lock().unwrap_or_else(PoisonError::into_inner),
            auth: self.auth,
            mail: self.server.messages.as_ref(),
            now: self.server.now(),
        }
    }

    /// What the server's owner decided.
    #[must_use]
    pub fn settings(&self) -> TelemetrySettings {
        self.work().state.settings.clone()
    }

    /// Changes what the server's owner decided, while it runs: what is no longer
    /// offered is erased at once (L-5.10-42). Without a use, no document is
    /// taken, and what is kept is still listed, given and erased by its user
    /// (L-5.10-5).
    ///
    /// # Errors
    ///
    /// For settings that are not what the specification allows, and nothing
    /// changes then; when the store fails, and the rest is erased as soon as it
    /// no longer does.
    pub fn set_settings(&self, settings: TelemetrySettings) -> Result<(), StoreError> {
        let settings = settings
            .valid()
            .map_err(|(field, expected)| format!("{field}: {expected}"))?;
        let mut work = self.work();
        work.state.settings = settings;
        work.state.changed = true;
        work.sweep()
    }

    /// Erases what is too old, what a device that is gone sent, and what the
    /// owner no longer offers.
    pub fn sweep(&self) -> Result<(), StoreError> {
        self.work().sweep()
    }

    /// The account's entries, or everyone's, the last received first; with
    /// `purpose`, a use, those it is in effect for.
    pub fn entries(
        &self,
        user: Option<&str>,
        purpose: Option<&str>,
    ) -> Result<Vec<StoredTelemetry>, StoreError> {
        let mut work = self.work();
        let mut found = if let Some(user) = user {
            work.of(user)?
        } else {
            work.sweep()?;
            let mut every = work.store.entries(None)?;
            every.reverse();
            every
        };
        found.retain(|e| purpose.is_none_or(|p| has(&e.uses, p)));
        Ok(found)
    }

    /// An entry; `None` when there is none.
    pub fn entry(&self, key: &TelemetryKey) -> Result<Option<StoredTelemetry>, StoreError> {
        self.work().find(key)
    }

    /// The document kept, as it would be sent, its uses those in effect; `None`
    /// without such an entry or, with `purpose`, a use, when it is not in
    /// effect. Without one, it is for the account itself alone.
    pub fn document(
        &self,
        key: &TelemetryKey,
        purpose: Option<&str>,
    ) -> Result<Option<Map<String, Value>>, StoreError> {
        let mut work = self.work();
        let found = work.find(key)?;
        match found.filter(|e| purpose.is_none_or(|p| has(&e.uses, p))) {
            Some(entry) => work.document(&entry).map(Some),
            None => Ok(None),
        }
    }

    /// The history of a console for an app; `None` when there is none or, with
    /// `purpose` (`view`, `statistics` or `messages`), when that is not in
    /// effect. Without one, it is for the account itself alone (L-5.10-39).
    pub fn history(
        &self,
        key: &TelemetryKey,
        purpose: Option<&str>,
    ) -> Result<Option<TelemetryHistory>, StoreError> {
        let mut work = self.work();
        let found = work.find(key)?.filter(|e| e.since.is_some());
        match found.filter(|e| purpose.is_none_or(|p| has(&e.uses, p))) {
            Some(entry) => work.store.history(&entry.key),
            None => Ok(None),
        }
    }

    /// Stops all of an account's telemetry: erased, and only the agreements that
    /// ended are remembered, so that a console asleep does not put it back
    /// (L-5.10-29).
    pub fn stop_all(&self, user: &str) -> Result<(), StoreError> {
        let mut work = self.work();
        for entry in work.of(user)? {
            work.erase(&entry, Some(&entry.consent))?;
        }
        Ok(())
    }

    /// Stops one entry, as [`stop_all`](Self::stop_all) does; nothing when there is none.
    pub fn stop(&self, key: &TelemetryKey) -> Result<(), StoreError> {
        let mut work = self.work();
        if let Some(entry) = work.find(key)? {
            work.erase(&entry, Some(&entry.consent))?;
        }
        Ok(())
    }

    /// Stops a use or a section, and erases what was kept for it alone
    /// (L-5.10-28); false without such an entry.
    pub fn stop_choice(&self, key: &TelemetryKey, choice: &str) -> Result<bool, StoreError> {
        self.work().stop_choice(key, choice)
    }

    fn put(&self, key: TelemetryKey, sent: Sent<'_>) -> Result<(StoredTelemetry, bool), Refused> {
        self.work().put(key, sent)
    }

    /// Gives to `write` those of an account's entries that a message may still be
    /// chosen by, as they stand now: the use `messages` is in effect, under the
    /// agreement they were read with. None stops until `write` returns, so that a
    /// message is written whole before, or not for it (L-5.9-51).
    pub(super) fn choosing<T>(
        &self,
        user: &str,
        asked: &[&StoredTelemetry],
        write: impl FnOnce(Vec<StoredTelemetry>) -> T,
    ) -> Result<T, StoreError> {
        let mut work = self.work();
        let mut chosen = work.of(user)?;
        chosen.retain(|e| {
            let same = |a: &&StoredTelemetry| a.key == e.key && a.consent == e.consent;
            has(&e.uses, "messages") && asked.iter().any(same)
        });
        let written = write(chosen);
        drop(work);
        Ok(written)
    }

    /// Whether the family is above 0: turned off, it stays there while
    /// something is kept (L-5.10-5).
    fn offered(&self) -> Result<bool, StoreError> {
        let mut work = self.work();
        if !work.state.settings.uses.is_empty() {
            return Ok(true);
        }
        work.sweep_when_due()?;
        Ok(!work.store.entries(None)?.is_empty())
    }
}

/// The records under their lock, at one moment.
struct Work<'a> {
    store: &'a dyn TelemetryStore,
    state: MutexGuard<'a, RecordsState>,
    auth: &'a Auth,
    /// The messages, whose lock is always taken after this one.
    mail: Option<&'a Mailbox>,
    now: i64,
}

impl Work<'_> {
    /// The ids of the devices of an account, or of everyone's, that still have a
    /// token: what another one sent goes (L-5.10-33).
    fn devices(&self, user: Option<&str>) -> HashSet<String> {
        let mut accounts: HashMap<String, bool> = HashMap::new();
        let mut out = HashSet::new();
        for (_, record) in self.auth.tokens.list() {
            if user.is_some_and(|u| record.account != u)
                || record.expires.is_some_and(|expires| self.now >= expires)
            {
                continue;
            }
            let account = accounts.entry(record.account);
            let name = account.key().clone();
            if *account.or_insert_with(|| self.exists(&name)) {
                out.insert(record.id);
            }
        }
        out
    }

    fn exists(&self, user: &str) -> bool {
        self.auth.accounts.account(user).is_some()
    }

    // What goes by itself.

    fn sweep(&mut self) -> Result<(), StoreError> {
        self.state.swept = Some(self.now);
        let known = self.devices(None);
        for entry in self.store.entries(None)? {
            self.settle(entry, &known)?;
        }
        self.state.changed = false;
        Ok(())
    }

    /// Once a minute at most: an entry read is settled in any case.
    fn sweep_when_due(&mut self) -> Result<(), StoreError> {
        let now = self.now;
        if due(&mut self.state.swept, now) || self.state.changed {
            return self.sweep();
        }
        Ok(())
    }

    /// The account's entries as they stand now, the last received first.
    fn of(&mut self, user: &str) -> Result<Vec<StoredTelemetry>, StoreError> {
        self.sweep_when_due()?;
        let known = self.devices(Some(user));
        let mut out = Vec::new();
        for entry in self.store.entries(Some(user))? {
            out.extend(self.settle(entry, &known)?);
        }
        out.reverse();
        Ok(out)
    }

    fn find(&mut self, key: &TelemetryKey) -> Result<Option<StoredTelemetry>, StoreError> {
        Ok(self.of(&key.user)?.into_iter().find(|e| e.key == *key))
    }

    /// The server's own days of a history.
    fn own_days(&self) -> Option<i64> {
        self.state.settings.history_days.map(i64::from)
    }

    /// An entry once what is to go is gone; `None` when all of it is.
    fn settle(
        &self,
        entry: StoredTelemetry,
        known: &HashSet<String>,
    ) -> Result<Option<StoredTelemetry>, StoreError> {
        let settings = &self.state.settings;
        if !known.contains(&entry.device_id) {
            // Signed out or revoked: as if all was stopped (L-5.10-33).
            if self.exists(&entry.key.user) {
                self.erase(&entry, Some(&entry.consent))?;
            } else {
                self.store.forget(&entry.key.user)?;
            }
            return Ok(None);
        }
        let uses = in_effect(&settings.uses, |u| has(&entry.uses, u));
        let days = shorter(entry.history_days, self.own_days());
        let keeps = has(&uses, "history");
        let endless = keeps && entry.since.is_some() && days.is_none();
        let oldest = (self.now - i64::from(settings.days) * DAY).div_euclid(60) * 60;
        if entry.received < oldest && !endless {
            self.erase(&entry, None)?; // L-5.10-34
            return Ok(None);
        }
        // A server that makes other uses of telemetry, none of which is this entry's, keeps nothing
        // of the document; the entry stays, for what was stopped is left out as long as the
        // agreement is the same (L-5.10-30).
        let nothing = uses.is_empty() && !settings.uses.is_empty();
        let unwanted = kept_of(&SECTIONS, |s| nothing || !has(&settings.sections, s));
        let first = self.first(days);
        let aged = entry.since.as_ref().is_some_and(|since| {
            self.state.changed || first.as_ref().is_some_and(|first| since < first)
        });
        if uses == entry.uses && !entry.sections.iter().any(|s| has(&unwanted, s)) && !aged {
            return Ok(Some(entry));
        }
        let mut document = self.store.document(&entry.key)?.unwrap_or_default();
        document.retain(|section, _| !has(&unwanted, section));
        let mut history = None;
        let mut since = None;
        if let Some(day) = entry.since.clone().filter(|_| keeps) {
            let held = self.store.history(&entry.key)?.unwrap_or_default();
            let (cut, day) = self.trimmed(held.without(&unwanted), day, days);
            history = Some(cut);
            since = Some(day);
        }
        let now = StoredTelemetry {
            uses,
            since,
            ..entry.clone()
        };
        self.save(Some(&entry), now, &document, history.as_ref())
            .map(Some)
    }

    /// The day it is, since 1970-01-01.
    fn today(&self) -> i64 {
        self.now.div_euclid(DAY)
    }

    /// The first day a history of `days` holds; `None` without a limit, or
    /// before anything a server could hold.
    fn first(&self, days: Option<i64>) -> Option<String> {
        days.filter(|days| *days <= self.today())
            .map(|days| date(self.today() - days))
    }

    /// The history and its first day, without what is older than `days` (L-5.10-36).
    fn trimmed(
        &self,
        mut history: TelemetryHistory,
        since: String,
        days: Option<i64>,
    ) -> (TelemetryHistory, String) {
        let Some(first) = self.first(days) else {
            return (history, since);
        };
        history.changes.retain(|c| c.day >= first);
        history
            .play
            .retain(|week, _| week_day(week).is_some_and(|monday| date(monday) >= first));
        (history, since.max(first))
    }

    /// The use `messages` of an entry stops: the messages chosen by it name its
    /// console no more (L-5.9-51), before anything of it is erased.
    fn unchosen(&self, entry: &StoredTelemetry) -> Result<(), StoreError> {
        match self.mail {
            Some(mail) if has(&entry.uses, "messages") => mail.unchosen(&entry.key),
            _ => Ok(()),
        }
    }

    /// Erases an entry; `ended`: as [`TelemetryStore::drop`].
    fn erase(&self, entry: &StoredTelemetry, ended: Option<&str>) -> Result<(), StoreError> {
        self.unchosen(entry)?;
        self.store.drop(&entry.key, ended)
    }

    /// Keeps an entry in place of `was`, `None` for a first one.
    fn save(
        &self,
        was: Option<&StoredTelemetry>,
        mut entry: StoredTelemetry,
        document: &Map<String, Value>,
        history: Option<&TelemetryHistory>,
    ) -> Result<StoredTelemetry, StoreError> {
        if let Some(was) = was.filter(|_| !has(&entry.uses, "messages")) {
            self.unchosen(was)?;
        }
        entry.sections = kept_of(&SECTIONS, |s| document.contains_key(s));
        entry.size = measured(document)?;
        entry.history_size = history.map_or(Ok(0), measured)?;
        self.store.save(entry, document, history)
    }

    /// An entry's document, with what its agreement holds now.
    fn document(&self, entry: &StoredTelemetry) -> Result<Map<String, Value>, StoreError> {
        let mut out = self.store.document(&entry.key)?.unwrap_or_default();
        out.insert("consent".to_owned(), entry.consent.as_str().into());
        out.insert("uses".to_owned(), entry.uses.clone().into());
        out.insert("refused".to_owned(), entry.refused.clone().into());
        if entry.since.is_some() {
            out.insert("history_days".to_owned(), entry.history_days.into());
        }
        Ok(out)
    }

    /// Keeps a document that [`read`] gave, in place of the one before: its
    /// entry, and whether it is the first. What was kept stays when it is refused.
    fn put(
        &mut self,
        key: TelemetryKey,
        sent: Sent<'_>,
    ) -> Result<(StoredTelemetry, bool), Refused> {
        let doc = sent.doc;
        if !self.devices(Some(&key.user)).contains(sent.device_id) {
            // Gone since its request came.
            let gone = Problem::unauthorized("Unknown, revoked or expired token.", true);
            return Err(gone.into());
        }
        let mine = self.of(&key.user)?;
        let old = mine.iter().find(|e| e.key == key);
        let consent = doc
            .get("consent")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if self.store.ended(&key)?.as_deref() == Some(consent) {
            // L-5.10-31
            let gone =
                "Its user stopped this telemetry: nothing more is taken until they agree again.";
            return Err(Problem::gone(gone).into());
        }
        let stopped = old
            .filter(|o| o.consent == consent)
            .map(|o| o.stopped.clone())
            .unwrap_or_default();
        let settings = &self.state.settings;
        let accepted = words(doc.get("uses"));
        let uses = in_effect(&settings.uses, |u| has(&accepted, u) && !has(&stopped, u));
        if uses.is_empty() {
            // L-5.10-23
            let none = "This server makes none of these uses of telemetry.";
            return Err(Problem::new(403, "forbidden", none).into());
        }
        if old.is_none() && mine.len() >= settings.entries {
            let full = format!(
                "This account has {} entries of telemetry here: stop one first.",
                settings.entries
            );
            return Err(Problem::new(413, "too_large", &full).into());
        }
        let mut refused = words(doc.get("refused"));
        refused.retain(|s| has(&settings.sections, s));
        let received = self.now.div_euclid(60) * 60;
        let mut entry = StoredTelemetry {
            device: sent.device.to_owned(),
            device_id: sent.device_id.to_owned(),
            uses,
            refused,
            ..StoredTelemetry::new(key, sent.platform, consent, received)
        };
        let told = doc.get("history_days").and_then(Value::as_i64);
        let mut document = doc;
        document.retain(|part, _| {
            part == "app" || (has(&settings.sections, part) && !has(&stopped, part))
        });
        entry.stopped = stopped;
        let mut history = None;
        if has(&entry.uses, "history") {
            entry.history_days = told;
            let (held, since) = self.history(old, &entry, &document)?;
            history = Some(held);
            entry.since = Some(since);
        }
        let entry = self.save(old, entry, &document, history.as_ref())?;
        Ok((entry, old.is_none()))
    }

    /// The history with what changed since the last document, dated by the day
    /// this one came (L-5.10-38), and its first day. It starts from nothing after
    /// a document without it (L-5.10-37).
    fn history(
        &self,
        old: Option<&StoredTelemetry>,
        entry: &StoredTelemetry,
        document: &Map<String, Value>,
    ) -> Result<(TelemetryHistory, String), StoreError> {
        let today = date(self.today());
        let mut since = today.clone();
        let mut before = Map::new();
        let mut history = TelemetryHistory::default();
        if let Some(from) = old.and_then(|o| o.since.as_ref())
            && let Some(held) = self.store.history(&entry.key)?
        {
            since.clone_from(from);
            before = self.store.document(&entry.key)?.unwrap_or_default();
            // Refused, a section goes from the history too.
            history = held.without(&entry.refused);
        }
        let change = |part: &str| TelemetryChange {
            day: today.clone(),
            part: part.to_owned(),
            before: None,
            after: None,
            known: None,
        };
        for part in PARTS {
            if has(&entry.refused, part) {
                continue;
            }
            if !document.contains_key(part) {
                // Not known is no change (L-5.10-16).
                if before.contains_key(part) {
                    history.changes.push(TelemetryChange {
                        known: Some(false),
                        ..change(part)
                    });
                }
                continue;
            }
            let mut was = items(part, before.get(part));
            let mut now = items(part, document.get(part));
            let every: BTreeSet<String> = was.keys().chain(now.keys()).cloned().collect();
            for item in every {
                let (before, after) = (was.remove(&item), now.remove(&item));
                if before != after {
                    history.changes.push(TelemetryChange {
                        before,
                        after,
                        ..change(part)
                    });
                }
            }
        }
        history.play.extend(weeks_over(document.get("play")));
        let days = shorter(entry.history_days, self.own_days());
        Ok(self.trimmed(history, since, days))
    }

    fn stop_choice(&mut self, key: &TelemetryKey, choice: &str) -> Result<bool, StoreError> {
        let Some(was) = self.find(key)? else {
            return Ok(false);
        };
        let mut entry = was.clone();
        let offered = &self.state.settings.uses;
        let uses = in_effect(offered, |u| u != choice && has(&entry.uses, u));
        if has(&entry.uses, choice) && uses.is_empty() {
            self.erase(&entry, Some(&entry.consent))?;
            return Ok(true);
        }
        let mut document = self.store.document(key)?.unwrap_or_default();
        let mut history = None;
        if has(&uses, "history") {
            history = self.store.history(key)?;
        }
        if SECTIONS.contains(&choice) {
            document.remove(choice);
            history = history.map(|h| h.without(&[choice.to_owned()]));
        }
        if !has(&entry.stopped, choice) {
            entry.stopped.push(choice.to_owned());
        }
        if history.is_none() {
            entry.since = None;
        }
        entry.uses = uses;
        self.save(Some(&was), entry, &document, history.as_ref())?;
        Ok(true)
    }
}

impl Server {
    /// The telemetry of the accounts, for the server's own pages, and to change
    /// its settings while it runs; `None` without
    /// [`Options::telemetry`](super::Options::telemetry).
    #[must_use]
    pub fn telemetry(&self) -> Option<TelemetryRecords<'_>> {
        Some(TelemetryRecords {
            records: self.telemetry.as_ref()?,
            auth: &self.gate.as_ref()?.auth,
            server: self,
        })
    }

    /// Whether telemetry is offered; a store that fails says nothing of it, and
    /// its routes then answer 500.
    pub(super) fn offers_telemetry(&self) -> bool {
        self.telemetry().is_some_and(|records| {
            records.offered().unwrap_or_else(|error| {
                self.failed(&Request::internal(), &error.to_string());
                true
            })
        })
    }

    /// The handshake's `telemetry` (L-5.10-1), and what goes in its limits:
    /// `telemetry_size`, `telemetry_days` and `telemetry_history_days`, whose
    /// absence says that there is no limit (L-5.10-35).
    pub(super) fn telemetry_said(&self) -> Option<(HandshakeTelemetry, [Option<i64>; 3])> {
        let settings = self.telemetry()?.settings();
        let history = settings
            .history_days
            .filter(|_| has(&settings.uses, "history"));
        let limits = [
            i64::try_from(settings.size).ok(),
            Some(i64::from(settings.days)),
            history.map(i64::from),
        ];
        Some((
            HandshakeTelemetry {
                sections: settings.sections,
                uses: settings.uses,
                extra: Map::new(),
            },
            limits,
        ))
    }

    /// How many entries the account has.
    pub(super) fn count_telemetry(&self, request: &Request, user: &str) -> Result<usize, Problem> {
        self.records()?
            .entries(Some(user), None)
            .map(|found| found.len())
            .map_err(|e| self.failed(request, &e.to_string()))
    }

    /// A device signed out or was revoked: what it sent last goes, as if all was
    /// stopped (L-5.10-33).
    pub(super) fn telemetry_device_gone(&self, user: &str, device_id: &str) {
        let Some(records) = self.telemetry() else {
            return;
        };
        let work = records.work();
        let gone = work.store.entries(Some(user)).and_then(|entries| {
            let mut sent = entries.iter().filter(|e| e.device_id == device_id);
            sent.try_for_each(|e| work.erase(e, Some(&e.consent)))
        });
        drop(work);
        if let Err(error) = gone {
            self.failed(&Request::internal(), &error.to_string()); // it goes at the next sweep
        }
    }

    /// An account deleted (SPEC.md § 5.7): even what it stopped.
    pub(super) fn forget_telemetry(&self, request: &Request, user: &str) -> Result<(), Problem> {
        self.telemetry().map_or(Ok(()), |records| {
            let forgotten = records.work().store.forget(user);
            forgotten.map_err(|e| self.failed(request, &e.to_string()))
        })
    }

    /// Erases what is to go of an account's telemetry, or, once a minute at most,
    /// of everyone's: for the messages chosen by it, before their lock is taken.
    pub(super) fn settle_telemetry(
        &self,
        request: &Request,
        user: Option<&str>,
    ) -> Result<(), Problem> {
        self.telemetry().map_or(Ok(()), |records| {
            let mut work = records.work();
            let settled = match user {
                Some(user) => work.of(user).map(|_| ()),
                None => work.sweep_when_due(),
            };
            drop(work);
            settled.map_err(|e| self.failed(request, &e.to_string()))
        })
    }

    pub(super) fn records(&self) -> Result<TelemetryRecords<'_>, Problem> {
        self.telemetry()
            .ok_or_else(|| Problem::not_found("This server does not offer it."))
    }

    /// An entry as its account reads it.
    fn telemetry_doc(entry: &StoredTelemetry, own_days: Option<u32>) -> TelemetryEntry {
        TelemetryEntry {
            platform: entry.platform.clone(),
            console: entry.key.console.clone(),
            homebrew: entry.key.homebrew.clone(),
            received: format_rfc3339(entry.received),
            size: entry.size,
            device: entry.device.clone(),
            device_id: entry.device_id.clone(),
            uses: entry.uses.clone(),
            sections: entry.sections.clone(),
            refused: entry.refused.clone(),
            stopped: entry.stopped.clone(),
            history: entry.since.clone().map(|since| TelemetryEntryHistory {
                since,
                days: shorter(entry.history_days, own_days.map(i64::from)),
                extra: Map::new(),
            }),
            ..TelemetryEntry::default()
        }
    }

    /// `GET` and `DELETE <base>/v1/telemetry`: the caller's account's, and
    /// nobody else's (L-5.10-25). A platform named keeps nothing out of what is
    /// listed, given or erased: a person stops from any of their devices.
    pub(super) fn handle_telemetry(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let user = Self::owner_of(caller)?;
        query(request)?;
        let records = self.records()?;
        let fail = |e: StoreError| self.failed(request, &e.to_string());
        if request.method == "DELETE" {
            records.stop_all(user).map_err(fail)?;
            return Ok(no_content(request));
        }
        let found = records.entries(Some(user), None).map_err(fail)?;
        let own_days = records.settings().history_days;
        let (items, total, next) = self.admin_page(
            request,
            &found,
            |e| vec![Key::Int(-e.seq)],
            &scope(&serde_json::json!(["telemetry", user])),
        )?;
        json_reply(
            request,
            200,
            &TelemetryEntries {
                schema: SCHEMA,
                items: items
                    .iter()
                    .map(|e| Self::telemetry_doc(e, own_days))
                    .collect(),
                total: Some(total),
                next,
                extra: Map::new(),
            },
        )
    }

    /// The key of a route, its ids checked.
    fn telemetry_key(
        caller: &Caller,
        console: &str,
        homebrew: &str,
    ) -> Result<TelemetryKey, Problem> {
        if !is_console_id(console) || !is_homebrew_id(homebrew) {
            return Err(Problem::bad_request(
                "A console's id is 22 to 64 letters, digits, _ and -, and an app's is a homebrew's (SPEC.md § 5.10).",
            ));
        }
        let user = Self::owner_of(caller)?;
        Ok(TelemetryKey::new(user, console, homebrew))
    }

    /// `GET`, `PUT` and `DELETE <base>/v1/telemetry/{console}/{homebrew}`.
    pub(super) fn handle_telemetry_one(
        &self,
        request: &Request,
        caller: &Caller,
        console: &str,
        homebrew: &str,
    ) -> Result<Reply, Problem> {
        let key = Self::telemetry_key(caller, console, homebrew)?;
        let records = self.records()?;
        let fail = |e: StoreError| self.failed(request, &e.to_string());
        if request.method == "PUT" {
            return self.telemetry_put(request, caller, key);
        }
        query(request)?;
        if request.method == "DELETE" {
            records.stop(&key).map_err(fail)?;
            return Ok(no_content(request));
        }
        // Both under one lock: a document is of the entry it is given with.
        let found = {
            let mut work = records.work();
            let entry = work.find(&key).map_err(fail)?;
            let own_days = work.state.settings.history_days;
            entry
                .map(|e| {
                    work.document(&e)
                        .map(|d| (Self::telemetry_doc(&e, own_days), d))
                })
                .transpose()
                .map_err(fail)?
        };
        let Some((entry, mut document)) = found else {
            return Err(Problem::not_found(NOTHING));
        };
        if caller.rating_cap.is_some() {
            // As the account's activity (L-5.10-26).
            let hider = self.hider(request, caller)?;
            let hidden = |game: &Value| {
                let id = game.get("title_id").and_then(Value::as_str);
                hider.hides(&entry.platform, id.unwrap_or_default())
            };
            let shown = |games: Option<&mut Value>| {
                if let Some(games) = games.and_then(Value::as_array_mut) {
                    games.retain(|game| !hidden(game));
                }
            };
            shown(document.get_mut("apps"));
            shown(document.get_mut("play").and_then(|p| p.get_mut("titles")));
        }
        document.insert("schema".to_owned(), SCHEMA.into());
        let mut out = serde_json::to_value(TelemetryEntry {
            schema: Some(SCHEMA),
            ..entry
        })
        .map_err(|e| self.failed(request, &e.to_string()))?;
        if let Some(out) = out.as_object_mut() {
            out.insert("telemetry".to_owned(), Value::Object(document));
        }
        json_reply(request, 200, &out)
    }

    fn telemetry_put(
        &self,
        request: &Request,
        caller: &Caller,
        key: TelemetryKey,
    ) -> Result<Reply, Problem> {
        let platform = platform_of(request, &query(request)?, true)?.unwrap_or_default();
        let records = self.records()?;
        let settings = records.settings();
        let raw = document_within(request, settings.size)?;
        // The error says which field, and nothing of what it held.
        let doc = read(&Value::Object(raw))
            .map_err(|e| Problem::bad_request(&format!("Not a telemetry document: {e}.")))?;
        let device_id = caller.device_id.as_deref().unwrap_or_default();
        let sent = Sent {
            platform: &platform,
            device: caller.device.as_deref().unwrap_or(device_id),
            device_id,
            doc,
        };
        let (entry, new) = records.put(key, sent).map_err(|refused| match refused {
            Refused::Problem(problem) => problem,
            Refused::Store(error) => self.failed(request, &error.to_string()),
        })?;
        let entry = TelemetryEntry {
            schema: Some(SCHEMA),
            ..Self::telemetry_doc(&entry, settings.history_days)
        };
        json_reply(request, if new { 201 } else { 200 }, &entry)
    }

    /// `DELETE <base>/v1/telemetry/{console}/{homebrew}/{choice}`.
    pub(super) fn handle_telemetry_choice(
        &self,
        request: &Request,
        caller: &Caller,
        console: &str,
        homebrew: &str,
        choice: &str,
    ) -> Result<Reply, Problem> {
        let key = Self::telemetry_key(caller, console, homebrew)?;
        query(request)?;
        if !is_choice(choice) {
            return Err(Problem::not_found(
                "Neither a use nor a section of telemetry.",
            ));
        }
        let stopped = self.records()?.stop_choice(&key, choice);
        if stopped.map_err(|e| self.failed(request, &e.to_string()))? {
            return Ok(no_content(request));
        }
        Err(Problem::not_found(NOTHING))
    }
}

const NOTHING: &str = "Nothing is kept of this console for this app.";
