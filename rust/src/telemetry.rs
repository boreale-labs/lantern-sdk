//! Telemetry (SPEC.md § 5.10): what a console tells a server about itself,
//! once its user agreed to it.
//!
//! For an app, before it sends anything: [`plan`] says what to ask its user and
//! what may leave, from what the server announces and from the [`Agreement`]
//! the app keeps; [`document`] makes what is sent, of what was agreed to and of
//! nothing else. For whoever reads a document, [`minutes_played`] tells what is
//! not known from 0, and [`read`] checks one as a server must. The client's
//! calls are [`Client::send_telemetry`](crate::client::Client::send_telemetry)
//! and its neighbours; a server's side is `Options::telemetry` (feature
//! `server`).
//!
//! In this module the days of a history are `Some(0)` when there is none, and
//! `None` when it has no limit.

use std::collections::HashSet;
use std::fmt::Display;
use std::hash::Hash;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};

use crate::client::Entropy;
use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::generated::models::{
    ClientApp, Handshake, HandshakeTelemetry, Section, Telemetry, TelemetryApp, TelemetryEntry,
    TelemetryHomebrew, TelemetryPlay, TelemetrySystem, TelemetryTransfers,
};
use crate::limits::{IJSON_INTEGER, NAME};
use crate::signatures::to_base64url;
use crate::sync::{civil_from_days, days_from_civil, days_in_month};
use crate::transfers::{self, CAUSES, LINKS, STORAGES};
use crate::vocabulary::{CORE_ID, PLATFORM, WORD, is_homebrew_id, pattern};

/// The sections this library knows, in the specification's order: a client
/// neither sends nor agrees to another (L-5.10-4).
pub const SECTIONS: [&str; 5] = ["system", "apps", "homebrew", "play", "transfers"];
/// The uses this library knows, in the specification's order.
pub const USES: [&str; 6] = [
    "view",
    "statistics",
    "messages",
    "rankings",
    "downloads",
    "history",
];
/// One of these at least: `downloads` and `history` only add to them.
pub const MAIN_USES: [&str; 4] = ["view", "statistics", "messages", "rankings"];
/// All that the use `rankings` reads of a document: accepted alone, nothing else
/// leaves nor is kept (L-5.10-44, L-5.10-45).
pub const RANKED_SECTIONS: [&str; 2] = ["apps", "play"];
/// The `kind` of a section that is a ranking (SPEC.md § 6.5), in the
/// specification's order.
pub const RANKINGS: [&str; 4] = ["most-played", "rising", "most-installed", "most-downloaded"];
/// The weeks a document covers at most.
pub const WEEKS: i64 = 12;
/// The minutes of a week.
const WEEK_MINUTES: u64 = 7 * 24 * 60;
/// The bytes of a version.
const VERSION: usize = 64;

/// Whether `consent` has the form of one: 16 to 64 letters, digits, `_` and `-`.
#[must_use]
pub fn is_consent(consent: &str) -> bool {
    static CONSENT: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[A-Za-z0-9_-]{16,64}$"));
    CONSENT.is_match(consent)
}

/// Whether `console` has the form of a console's id: 22 to 64 letters, digits, `_` and `-`.
#[must_use]
pub fn is_console_id(console: &str) -> bool {
    static CONSOLE_ID: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[A-Za-z0-9_-]{22,64}$"));
    CONSOLE_ID.is_match(console)
}

/// Whether `word` is a use or a section this library knows.
#[must_use]
pub fn is_choice(word: &str) -> bool {
    USES.contains(&word) || SECTIONS.contains(&word)
}

/// Which of [`RANKINGS`] a section is, for an app that shows it under its own
/// words, its first app being the first of the list. `None` for any other, a
/// kind of a later version included: a shelf like another, with its title
/// (L-6.5-2). Keep the order of its `apps` in both cases (L-6.5-1).
#[must_use]
pub fn ranking_of(section: &Section) -> Option<&'static str> {
    let kind = section.kind.as_deref()?;
    RANKINGS.into_iter().find(|ranking| *ranking == kind)
}

/// The sections that these uses read: [`RANKED_SECTIONS`] for `rankings` without
/// view, statistics nor messages, and every one otherwise.
#[must_use]
pub fn needed<S: AsRef<str>>(uses: &[S]) -> &'static [&'static str] {
    let made = |main: &str| uses.iter().any(|u| u.as_ref() == main);
    if MAIN_USES
        .iter()
        .all(|main| made(main) == (*main == "rankings"))
    {
        return &RANKED_SECTIONS;
    }
    &SECTIONS
}

// Weeks.

/// The Monday a week starts on, in days since 1970-01-01.
pub(crate) fn week_day(week: &str) -> Option<i64> {
    static WEEK: LazyLock<Regex> = LazyLock::new(|| pattern(r"^([0-9]{4})-W([0-9]{2})$"));
    let parts = WEEK.captures(week)?;
    let year: i64 = parts.get(1)?.as_str().parse().ok()?;
    let number: i64 = parts.get(2)?.as_str().parse().ok()?;
    if year < 1 || number < 1 {
        return None;
    }
    // The 4th of January is always in the first week.
    let monday = monday_of(days_from_civil(year, 1, 4)) + 7 * (number - 1);
    (civil_from_days(monday + 3).0 == year).then_some(monday)
}

/// The Monday of the week of a day.
pub(crate) fn monday_of(day: i64) -> i64 {
    // 1970-01-01 was a Thursday.
    day - (day + 3).rem_euclid(7)
}

/// The week of a day since 1970-01-01.
pub(crate) fn week_of_day(day: i64) -> String {
    let monday = monday_of(day);
    // The year of a week is its Thursday's.
    let year = civil_from_days(monday + 3).0;
    let first = monday_of(days_from_civil(year, 1, 4));
    format!("{year:04}-W{:02}", (monday - first) / 7 + 1)
}

/// The ISO 8601 week of a date, `2026-W52`: give the date in the console's own
/// time zone. `None` when there is no such date.
#[must_use]
pub fn week_of(year: i64, month: i64, day: i64) -> Option<String> {
    let real = (1..=9999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day);
    real.then(|| week_of_day(days_from_civil(year, month, day)))
}

/// The date (year, month, day) of the Monday of a week such as `2026-W52`;
/// `None` when there is no such week.
#[must_use]
pub fn week_start(week: &str) -> Option<(i64, i64, i64)> {
    week_day(week).map(civil_from_days)
}

/// The minutes of a game in a week.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Played {
    /// `None` when they are not known: never show it nor count it as 0 (L-5.10-17).
    pub minutes: Option<i64>,
    /// False when the week is covered in part only, or not at all.
    pub whole: bool,
}

/// What a document says of a game in a week. A week it does not cover is not
/// known (L-5.10-17).
#[must_use]
pub fn minutes_played(document: &Telemetry, title_id: &str, week: &str) -> Played {
    let unknown = Played {
        minutes: None,
        whole: false,
    };
    let Some(play) = &document.play else {
        return unknown;
    };
    let (Some(day), Some(first), Some(last)) = (
        week_day(week),
        week_day(&play.first_week),
        week_day(&play.last_week),
    ) else {
        return unknown;
    };
    if !(first..=last).contains(&day) {
        return unknown;
    }
    let title = play.titles.iter().find(|t| t.title_id == title_id);
    Played {
        minutes: Some(title.and_then(|t| t.weeks.get(week)).copied().unwrap_or(0)),
        whole: !play.partial.iter().flatten().any(|w| w == week),
    }
}

// A document, checked.

type Good = fn(&Value) -> bool;
/// A field, whether it is required, and its form.
type Field = (&'static str, bool, Good);

fn is_integer(value: &Value) -> bool {
    value.as_u64().is_some_and(|n| n <= IJSON_INTEGER)
}

fn is_positive(value: &Value) -> bool {
    is_integer(value) && value.as_u64() != Some(0)
}

fn is_text(value: &Value, limit: usize) -> bool {
    value.as_str().is_some_and(|text| {
        !text.trim().is_empty() && text.len() <= limit && !text.chars().any(char::is_control)
    })
}

fn is_version(value: &Value) -> bool {
    is_text(value, VERSION)
}

fn is_name(value: &Value) -> bool {
    is_text(value, NAME)
}

fn matches(value: &Value, form: impl Fn(&str) -> bool) -> bool {
    value.as_str().is_some_and(form)
}

/// A word of a profile: a model, a modified system. Its form is a platform's name's.
fn is_token(value: &Value) -> bool {
    matches(value, |v| PLATFORM.is_match(v))
}

fn is_id(value: &Value) -> bool {
    matches(value, |v| CORE_ID.is_match(v))
}

fn is_word(value: &Value) -> bool {
    matches(value, |v| WORD.is_match(v))
}

fn is_app(value: &Value) -> bool {
    matches(value, is_homebrew_id)
}

fn is_source(value: &Value) -> bool {
    matches(value, |v| matches!(v, "server" | "manual"))
}

fn is_week(value: &Value) -> bool {
    matches(value, |v| week_day(v).is_some())
}

fn is_consent_value(value: &Value) -> bool {
    matches(value, is_consent)
}

/// The days of a history as they are kept: `null` without a limit.
fn is_days(value: &Value) -> bool {
    value.is_null() || is_integer(value)
}

/// The members of `value` the specification defines, checked; the others are
/// dropped (L-5.10-21). An error names a field, and says nothing of what it held.
fn fields(value: &Value, at: &str, known: &[Field]) -> Result<Map<String, Value>> {
    let Some(object) = value.as_object() else {
        return Err(Error::field("not an object", at));
    };
    let mut out = Map::new();
    for (key, required, good) in known {
        match object.get(*key) {
            None if *required => return Err(Error::field(format!("no {key}"), at)),
            None => {}
            Some(found) if good(found) => {
                out.insert((*key).to_owned(), found.clone());
            }
            Some(_) => {
                return Err(Error::field(
                    "not of the form of SPEC.md § 5.10",
                    format!("{at}.{key}"),
                ));
            }
        }
    }
    Ok(out)
}

fn list<'a>(value: &'a Value, at: &str) -> Result<&'a [Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| Error::field("not a list", at))
}

fn list_of<'a>(value: &'a Value, at: &str, limit: usize) -> Result<&'a [Value]> {
    list(value, at)
        .ok()
        .filter(|items| items.len() <= limit)
        .ok_or_else(|| Error::field(format!("not a list of {limit} at most"), at))
}

fn once<T: Eq + Hash>(
    ids: impl IntoIterator<Item = T>,
    at: &str,
    what: impl Display,
) -> Result<()> {
    let mut seen = HashSet::new();
    if ids.into_iter().all(|id| seen.insert(id)) {
        return Ok(());
    }
    Err(Error::field(format!("{what} twice"), at))
}

/// A list of lower-case words, each once.
fn words(value: &Value, at: &str) -> Result<Vec<String>> {
    let items = list_of(value, at, 32)?;
    let out: Vec<String> = items
        .iter()
        .filter(|w| is_word(w))
        .filter_map(|w| w.as_str().map(str::to_owned))
        .collect();
    if out.len() != items.len() || once(&out, at, "a word").is_err() {
        return Err(Error::field("not lower-case words, each once", at));
    }
    Ok(out)
}

/// The words of a field of `document`, none when it is absent.
fn words_of(document: &Map<String, Value>, key: &str, at: &str) -> Result<Vec<String>> {
    document
        .get(key)
        .map_or_else(|| Ok(Vec::new()), |v| words(v, &format!("{at}.{key}")))
}

fn objects(items: &[Value], at: &str, known: &[Field]) -> Result<Vec<Map<String, Value>>> {
    items
        .iter()
        .enumerate()
        .map(|(i, item)| fields(item, &format!("{at}[{i}]"), known))
        .collect()
}

fn read_system(value: &Value, at: &str) -> Result<Value> {
    let mut out = fields(
        value,
        at,
        &[
            ("model", false, is_token),
            ("version", false, is_version),
            ("custom", false, Value::is_object),
            ("modules", false, Value::is_array),
        ],
    )?;
    if let Some(custom) = out.get_mut("custom") {
        *custom = Value::Object(fields(
            custom,
            &format!("{at}.custom"),
            &[("name", true, is_token), ("version", false, is_version)],
        )?);
    }
    if let Some(modules) = out.get_mut("modules") {
        let at = format!("{at}.modules");
        let known: [Field; 3] = [
            ("name", true, is_name),
            ("id", false, is_app),
            ("version", false, is_version),
        ];
        *modules = objects(list_of(modules, &at, 64)?, &at, &known)?.into();
    }
    Ok(Value::Object(out))
}

fn read_apps(value: &Value, at: &str) -> Result<Value> {
    let known: [Field; 5] = [
        ("title_id", true, is_id),
        ("app_id", true, is_id),
        ("type", true, is_word),
        ("version_code", true, is_integer),
        ("version_name", false, is_version),
    ];
    let out = objects(list(value, at)?, at, &known)?;
    once(
        out.iter().filter_map(|a| a.get("app_id")?.as_str()),
        at,
        "an app_id",
    )?;
    Ok(out.into())
}

fn read_homebrew(value: &Value, at: &str) -> Result<Value> {
    let known: [Field; 5] = [
        ("id", false, is_app),
        ("name", false, is_name),
        ("version", false, is_version),
        ("build", false, is_integer),
        ("source", false, is_source),
    ];
    let out = objects(list(value, at)?, at, &known)?;
    if out
        .iter()
        .any(|h| !h.contains_key("id") && !h.contains_key("name"))
    {
        return Err(Error::field(
            "a homebrew has its id or, without one, its name",
            at,
        ));
    }
    Ok(out.into())
}

fn read_play(value: &Value, at: &str) -> Result<Value> {
    let mut out = fields(
        value,
        at,
        &[
            ("first_week", true, is_week),
            ("last_week", true, is_week),
            ("titles", true, Value::is_array),
            ("partial", false, Value::is_array),
        ],
    )?;
    let day = |key: &str| {
        out.get(key)
            .and_then(Value::as_str)
            .and_then(week_day)
            .unwrap_or(0)
    };
    let (first, last) = (day("first_week"), day("last_week"));
    if !(0..7 * WEEKS).contains(&(last - first)) {
        return Err(Error::field(
            format!("covers 1 to {WEEKS} weeks, first_week to last_week"),
            at,
        ));
    }
    let covered = |week: &str| week_day(week).is_some_and(|day| (first..=last).contains(&day));
    if let Some(partial) = out.get("partial") {
        let at = format!("{at}.partial");
        let weeks = list(partial, &at)?;
        if !weeks.iter().all(|w| matches(w, covered)) {
            return Err(Error::field("a week that play does not cover", at));
        }
        once(weeks.iter().filter_map(Value::as_str), &at, "a week")?;
    }
    let at = format!("{at}.titles");
    let given = out.get("titles").map_or(Ok(&[][..]), |v| list(v, &at))?;
    let known: [Field; 2] = [("title_id", true, is_id), ("weeks", true, Value::is_object)];
    let titles = objects(given, &at, &known)?;
    for (i, title) in titles.iter().enumerate() {
        let weeks = title.get("weeks").and_then(Value::as_object);
        let good = weeks.into_iter().flatten().all(|(week, minutes)| {
            covered(week) && minutes.as_u64().is_some_and(|n| n <= WEEK_MINUTES)
        });
        if !good {
            return Err(Error::field(
                format!("minutes, {WEEK_MINUTES} at most, by week that play covers"),
                format!("{at}[{i}].weeks"),
            ));
        }
    }
    once(
        titles.iter().filter_map(|t| t.get("title_id")?.as_str()),
        &at,
        "a title_id",
    )?;
    out.insert("titles".to_owned(), titles.into());
    Ok(Value::Object(out))
}

/// A cause this library does not know is left out, with a group of a link or a
/// storage it does not know, and the rest is taken (L-5.10-63).
fn read_transfers(value: &Value, at: &str) -> Result<Value> {
    let mut out = fields(
        value,
        at,
        &[
            ("first_week", true, is_week),
            ("last_week", true, is_week),
            ("groups", true, Value::is_array),
        ],
    )?;
    let day = |key: &str| out.get(key).and_then(Value::as_str).and_then(week_day);
    let weeks = transfers::WEEKS;
    let covers = day("first_week").zip(day("last_week"));
    if !covers.is_some_and(|(first, last)| (0..7 * weeks).contains(&(last - first))) {
        let why = format!("covers 1 to {weeks} weeks, first_week to last_week");
        return Err(Error::field(why, at));
    }
    let at = format!("{at}.groups");
    let given = out.get("groups").map_or(Ok(&[][..]), |v| list(v, &at))?;
    let known: [Field; 6] = [
        ("link", false, is_word),
        ("bars", false, |v| v.as_u64().is_some_and(|n| n <= 3)),
        ("storage", false, is_word),
        ("downloads", true, is_positive),
        ("rate", true, is_positive),
        ("slowed_by", true, Value::is_object),
    ];
    let mut groups = Vec::new();
    for (i, mut group) in objects(given, &at, &known)?.into_iter().enumerate() {
        let at = format!("{at}[{i}]");
        let word = |key: &str| group.get(key).and_then(Value::as_str);
        let (link, storage) = (word("link"), word("storage"));
        if link.is_some_and(|l| !LINKS.contains(&l))
            || storage.is_some_and(|s| !STORAGES.contains(&s))
        {
            continue;
        }
        if group.contains_key("bars") && link != Some("wifi") {
            return Err(Error::field("bars goes with the link wifi alone", at));
        }
        let mut causes = Map::new();
        for (cause, n) in group
            .get("slowed_by")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if !WORD.is_match(cause) || !is_positive(n) {
                let why = "a number of downloads, 1 or more, by cause";
                return Err(Error::field(why, format!("{at}.slowed_by")));
            }
            if CAUSES.contains(&cause.as_str()) {
                causes.insert(cause.clone(), n.clone());
            }
        }
        // Six numbers of 53 bits at most.
        let slowed: u64 = causes.values().filter_map(Value::as_u64).sum();
        if group.get("downloads").and_then(Value::as_u64) < Some(slowed) {
            let why = "more downloads than the group has";
            return Err(Error::field(why, format!("{at}.slowed_by")));
        }
        group.insert("slowed_by".to_owned(), causes.into());
        groups.push(group);
    }
    let pair = |g: &Map<String, Value>| (g.get("link").cloned(), g.get("storage").cloned());
    once(groups.iter().map(pair), &at, "a link and storage")?;
    out.insert("groups".to_owned(), groups.into());
    Ok(Value::Object(out))
}

/// What a telemetry document says, checked as a server must (L-5.10-20) and
/// without what SPEC.md § 5.10 does not define (L-5.10-21), its `schema` with them.
///
/// # Errors
///
/// When it is not one: the error names the field, and says nothing of what it held.
pub fn read(document: &Value) -> Result<Map<String, Value>> {
    let at = "telemetry";
    let mut out = fields(
        document,
        at,
        &[
            ("consent", true, is_consent_value),
            ("uses", true, Value::is_array),
            ("app", true, Value::is_object),
            ("refused", false, Value::is_array),
        ],
    )?;
    let uses = words_of(&out, "uses", at)?;
    if !uses.iter().any(|u| MAIN_USES.contains(&u.as_str())) {
        return Err(Error::field(
            "one of view, statistics, messages and rankings at least",
            format!("{at}.uses"),
        ));
    }
    if uses.iter().any(|u| u == "rankings") {
        // L-5.10-48
        let accounts = document.get("rankings_accounts");
        let Some(accounts) = accounts.filter(|n| is_positive(n)) else {
            return Err(Error::field(
                "rankings needs the number of accounts its user was told",
                format!("{at}.rankings_accounts"),
            ));
        };
        out.insert("rankings_accounts".to_owned(), accounts.clone());
    }
    if uses.iter().any(|u| u == "history") {
        let days = document.get("history_days");
        let Some(days) = days.filter(|d| is_days(d) && d.as_u64() != Some(0)) else {
            return Err(Error::field(
                "history needs the days its user was told, or null without a limit",
                format!("{at}.history_days"),
            ));
        };
        out.insert("history_days".to_owned(), days.clone());
    }
    let refused = words_of(&out, "refused", at)?;
    if let Some(app) = out.get_mut("app") {
        let known: [Field; 2] = [("name", true, is_name), ("version", true, is_name)];
        *app = Value::Object(fields(app, &format!("{at}.app"), &known)?);
    }
    for section in SECTIONS {
        let Some(given) = document.get(section) else {
            continue;
        };
        let at = format!("{at}.{section}");
        if refused.iter().any(|r| r == section) {
            return Err(Error::field("both sent and refused", at));
        }
        let kept = match section {
            "system" => read_system(given, &at)?,
            "apps" => read_apps(given, &at)?,
            "homebrew" => read_homebrew(given, &at)?,
            "play" => read_play(given, &at)?,
            _ => read_transfers(given, &at)?,
        };
        out.insert(section.to_owned(), kept);
    }
    out.insert("refused".to_owned(), refused.into());
    Ok(out)
}

// The agreement.

/// 128 random bits as text.
fn drawn(entropy: &dyn Entropy) -> String {
    let mut raw = [0u8; 16];
    entropy.fill(&mut raw);
    to_base64url(&raw)
}

/// A console's id (L-5.10-19), of 128 random bits. Draw one for each server and
/// each account of it, never from the hardware nor from the account, and keep
/// it; the apps of one author may share it on one console.
#[must_use]
pub fn new_console_id(entropy: &dyn Entropy) -> String {
    drawn(entropy)
}

/// Whether a history of `a` days is longer than one of `b`, `None` being no limit.
#[must_use]
pub fn longer(a: Option<i64>, b: Option<i64>) -> bool {
    b.is_some_and(|b| a.is_none_or(|a| a > b))
}

/// Sections and uses.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Choice {
    /// The sections.
    pub sections: Vec<String>,
    /// The uses.
    pub uses: Vec<String>,
    /// The days a history is kept, which count only with the use `history`:
    /// `None` without a limit, which the screen says so (L-5.10-35), `Some(0)`
    /// without that use.
    pub history_days: Option<i64>,
    /// With the use `rankings`, how many accounts a game needs to be in a list
    /// that every user of the server sees; `None` without that use. The screen
    /// says both, and at 1 or 2 that others may guess who plays (L-5.10-58).
    pub rankings_accounts: Option<i64>,
}

/// What a user agreed to, for one server, one account and one app: what the app
/// keeps, and nobody else's (L-5.10-13).
///
/// Made by [`Plan::answered`], and changed by [`without`](Self::without),
/// [`taking`](Self::taking) and [`ended`](Self::ended): an agreement never grows
/// otherwise. Forget it when the user signs out (SPEC.md § 5.10): pairing again
/// asks again.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Agreement {
    /// The word drawn when they agreed; `None` before they ever did.
    pub consent: Option<String>,
    /// The sections the screen named.
    pub told_sections: Vec<String>,
    /// The uses the screen named.
    pub told_uses: Vec<String>,
    /// The days of the history the screen named: `Some(0)` when it named none.
    pub told_history_days: Option<i64>,
    /// The sections they accepted of it.
    pub sections: Vec<String>,
    /// The uses they accepted of it.
    pub uses: Vec<String>,
    /// The days of the history they accepted: `Some(0)` when there is none.
    pub history_days: Option<i64>,
    /// The number of accounts of the rankings the screen named; `None` when it
    /// named none.
    pub told_rankings_accounts: Option<i64>,
    /// The number of accounts of the rankings they accepted; `None` without them.
    pub rankings_accounts: Option<i64>,
}

impl Default for Agreement {
    /// Nothing asked, nothing agreed to.
    fn default() -> Self {
        Self {
            consent: None,
            told_sections: Vec::new(),
            told_uses: Vec::new(),
            told_history_days: Some(0),
            sections: Vec::new(),
            uses: Vec::new(),
            history_days: Some(0),
            told_rankings_accounts: None,
            rankings_accounts: None,
        }
    }
}

fn has(some: &[String], word: &str) -> bool {
    some.iter().any(|x| x == word)
}

/// Those of `every` that are in `some`, in the order of the first.
fn ordered(every: &[&str], some: impl Fn(&str) -> bool) -> Vec<String> {
    let kept = every.iter().filter(|x| some(x));
    kept.map(|x| (*x).to_owned()).collect()
}

fn one_main(uses: &[String]) -> bool {
    MAIN_USES.iter().any(|u| has(uses, u))
}

impl Agreement {
    /// Its user stopped these uses or sections: they are not asked again. Tell
    /// the server too, before anything else is sent:
    /// [`Client::stop_telemetry`](crate::client::Client::stop_telemetry)
    /// (L-5.10-11, L-5.10-12).
    #[must_use]
    pub fn without<S: AsRef<str>>(&self, choices: &[S]) -> Self {
        let stopped = |x: &String| choices.iter().any(|c| c.as_ref() == x);
        let mut out = self.clone();
        out.sections.retain(|s| !stopped(s));
        out.uses.retain(|u| !stopped(u));
        if !has(&out.uses, "history") {
            out.history_days = Some(0);
        }
        if !has(&out.uses, "rankings") {
            out.rankings_accounts = None;
        }
        out
    }

    /// Its user stopped it all, here or elsewhere: the server's `410` says so
    /// ([`ProblemKind::Gone`](crate::problem::ProblemKind::Gone), L-5.10-32).
    #[must_use]
    pub fn ended(&self) -> Self {
        self.without(&self.sections).without(&self.uses)
    }

    /// With what its user stopped at the server, as the entry says: their own
    /// choice too (L-5.10-32).
    #[must_use]
    pub fn taking(&self, entry: &TelemetryEntry) -> Self {
        self.without(&entry.stopped)
    }

    /// To keep it, on the device.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut told = json!({"sections": self.told_sections, "uses": self.told_uses});
        let mut out = json!({"schema": SCHEMA, "sections": self.sections, "uses": self.uses});
        if let (Some(told), Some(out)) = (told.as_object_mut(), out.as_object_mut()) {
            if self.told_history_days != Some(0) {
                told.insert("history_days".to_owned(), self.told_history_days.into());
            }
            if has(&self.uses, "history") {
                out.insert("history_days".to_owned(), self.history_days.into());
            }
            if let Some(accounts) = self.told_rankings_accounts {
                told.insert("rankings_accounts".to_owned(), accounts.into());
            }
            if let Some(accounts) = self
                .rankings_accounts
                .filter(|_| has(&self.uses, "rankings"))
            {
                out.insert("rankings_accounts".to_owned(), accounts.into());
            }
            if let Some(consent) = &self.consent {
                out.insert("consent".to_owned(), consent.as_str().into());
            }
            out.insert("told".to_owned(), Value::Object(std::mem::take(told)));
        }
        out
    }

    /// What [`to_json`](Self::to_json) gave.
    ///
    /// # Errors
    ///
    /// When it is not that. [`Error::NewerSchema`] for what a newer version
    /// wrote: nothing is agreed then, and it is not to be written over.
    pub fn from_json(data: &Value) -> Result<Self> {
        let at = "agreement";
        let schema = data.get("schema").and_then(Value::as_i64).unwrap_or(SCHEMA);
        if schema > SCHEMA {
            return Err(Error::NewerSchema {
                what: "telemetry agreement".to_owned(),
                schema,
            });
        }
        let doc = fields(
            data,
            at,
            &[
                ("told", true, Value::is_object),
                ("sections", true, Value::is_array),
                ("uses", true, Value::is_array),
                ("schema", false, is_integer),
                ("consent", false, is_consent_value),
                ("history_days", false, is_days),
                ("rankings_accounts", false, is_positive),
            ],
        )?;
        let in_told = format!("{at}.told");
        let told = fields(
            doc.get("told").unwrap_or(&Value::Null),
            &in_told,
            &[
                ("sections", true, Value::is_array),
                ("uses", true, Value::is_array),
                ("history_days", false, is_days),
                ("rankings_accounts", false, is_positive),
            ],
        )?;
        let days = |from: &Map<String, Value>| from.get("history_days").map(Value::as_i64);
        let kept = days(&doc).unwrap_or(Some(0));
        let accounts =
            |from: &Map<String, Value>| from.get("rankings_accounts").and_then(Value::as_i64);
        Ok(Self {
            consent: doc
                .get("consent")
                .and_then(Value::as_str)
                .map(str::to_owned),
            told_sections: words_of(&told, "sections", &in_told)?,
            told_uses: words_of(&told, "uses", &in_told)?,
            told_history_days: days(&told).unwrap_or(kept),
            sections: words_of(&doc, "sections", at)?,
            uses: words_of(&doc, "uses", at)?,
            history_days: kept,
            told_rankings_accounts: accounts(&told).or_else(|| accounts(&doc)),
            rankings_accounts: accounts(&doc),
        })
    }
}

/// What [`plan`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Plan {
    /// What to ask the user; `None` when there is nothing to.
    pub ask: Option<Choice>,
    /// What may leave; `None` when nothing may.
    pub send: Option<Choice>,
    /// The sections the server wants that they were asked for and refused.
    pub refused: Vec<String>,
    /// The agreement it was made of.
    pub agreed: Agreement,
}

impl Plan {
    /// The agreement once the user answered what [`ask`](Self::ask) named: with
    /// `sections` and `uses`, what they accepted of it; with neither, they
    /// refused, and are not asked again (L-5.10-9). What they agreed to before
    /// stands. `entropy` draws the consent, each time they agree to something
    /// and only then (L-5.10-14).
    ///
    /// The screen names the server, each section, each use, how long a history
    /// is kept, who reads it, and for the rankings that every user sees them and
    /// how many accounts a game needs (L-5.10-58); no choice is shown as already
    /// made; and refusing is on it too, in one act, with the same weight
    /// (L-5.10-6 to L-5.10-8).
    ///
    /// # Errors
    ///
    /// When there was nothing to ask, or for what the user was not asked.
    pub fn answered(
        &self,
        sections: &[&str],
        uses: &[&str],
        entropy: &dyn Entropy,
    ) -> Result<Agreement> {
        let Some(ask) = &self.ask else {
            return Err(Error::document("there was nothing to ask"));
        };
        let old = &self.agreed;
        if !sections.iter().all(|s| has(&ask.sections, s))
            || !uses.iter().all(|u| has(&ask.uses, u))
        {
            return Err(Error::document(
                "only what the user was asked can be agreed to",
            ));
        }
        let yes = !sections.is_empty() || !uses.is_empty();
        Ok(Agreement {
            consent: if yes {
                Some(drawn(entropy))
            } else {
                old.consent.clone()
            },
            told_sections: ordered(&SECTIONS, |s| {
                has(&old.told_sections, s) || has(&ask.sections, s)
            }),
            told_uses: ordered(&USES, |u| has(&old.told_uses, u) || has(&ask.uses, u)),
            told_history_days: if has(&ask.uses, "history") {
                ask.history_days
            } else {
                old.told_history_days
            },
            sections: ordered(&SECTIONS, |s| {
                has(&old.sections, s) || sections.contains(&s)
            }),
            uses: ordered(&USES, |u| has(&old.uses, u) || uses.contains(&u)),
            history_days: if uses.contains(&"history") {
                ask.history_days
            } else {
                old.history_days
            },
            told_rankings_accounts: if has(&ask.uses, "rankings") {
                ask.rankings_accounts
            } else {
                old.told_rankings_accounts
            },
            rankings_accounts: if uses.contains(&"rankings") {
                ask.rankings_accounts
            } else {
                old.rankings_accounts
            },
        })
    }
}

/// What an app asks its user, and what it may send (L-5.10-4, L-5.10-6,
/// L-5.10-10), from the handshake's `telemetry`, from
/// `limits.telemetry_history_days` (`None` when it is absent: no limit), from
/// the agreement it kept, `None` before the first, and from
/// `limits.rankings_accounts` (`None` when it is absent: read as 1, never as a
/// safer number, L-5.10-47). [`plan_of`] takes the handshake itself.
///
/// Rankings of fewer accounts than its user was told are asked again, alone, and
/// left out of what is sent until they answer (L-5.10-50).
#[must_use]
pub fn plan(
    telemetry: Option<&HandshakeTelemetry>,
    history_days: Option<i64>,
    agreed: Option<&Agreement>,
    rankings_accounts: Option<i64>,
) -> Plan {
    let agreed = agreed.cloned().unwrap_or_default();
    let accounts = rankings_accounts.unwrap_or(1);
    let wanted = ordered(&SECTIONS, |s| {
        telemetry.is_some_and(|t| has(&t.sections, s))
    });
    let offered = ordered(&USES, |u| telemetry.is_some_and(|t| has(&t.uses, u)));
    let picked = |from: &[String], keep: &dyn Fn(&str) -> bool| -> Vec<String> {
        from.iter().filter(|x| keep(x)).cloned().collect()
    };
    let refused = picked(&wanted, &|s| {
        has(&agreed.told_sections, s) && !has(&agreed.sections, s)
    });
    if !one_main(&offered) {
        return Plan {
            ask: None,
            send: None,
            refused,
            agreed,
        };
    }
    let days_of = |uses: &[String], days| {
        if has(uses, "history") { days } else { Some(0) }
    };
    let longer_now = has(&offered, "history")
        && has(&agreed.uses, "history")
        && longer(history_days, agreed.history_days)
        && longer(history_days, agreed.told_history_days); // not again what they refused
    let below = |told: Option<i64>| told.is_none_or(|told| accounts < told);
    let fewer = has(&agreed.uses, "rankings") && below(agreed.rankings_accounts);
    let fewer_now = fewer && below(agreed.told_rankings_accounts); // nor this
    let asked = picked(&offered, &|u| {
        !has(&agreed.told_uses, u)
            || (u == "history" && longer_now)
            || (u == "rankings" && fewer_now)
    });
    let ask = Choice {
        sections: picked(&wanted, &|s| !has(&agreed.told_sections, s)),
        history_days: days_of(&asked, history_days),
        rankings_accounts: has(&asked, "rankings").then_some(accounts),
        uses: asked,
    };
    let leaving = picked(&offered, &|u| {
        has(&agreed.uses, u) && !(u == "rankings" && fewer)
    });
    let read = needed(&leaving);
    let send = Choice {
        sections: picked(&wanted, &|s| has(&agreed.sections, s) && read.contains(&s)),
        history_days: days_of(&leaving, agreed.history_days),
        rankings_accounts: agreed
            .rankings_accounts
            .filter(|_| has(&leaving, "rankings")),
        uses: leaving,
    };
    Plan {
        ask: Some(ask).filter(|c| !c.sections.is_empty() || !c.uses.is_empty()),
        send: Some(send).filter(|c| agreed.consent.is_some() && one_main(&c.uses)),
        refused,
        agreed,
    }
}

/// [`plan`] for the handshake a client read: nothing is asked nor sent where the
/// family is at 0.
#[must_use]
pub fn plan_of(hello: &Handshake, agreed: Option<&Agreement>) -> Plan {
    let offered = hello.features.get("telemetry") == Some(&SCHEMA);
    let limits = hello.limits.as_ref();
    plan(
        hello.telemetry.as_ref().filter(|_| offered),
        limits.and_then(|l| l.telemetry_history_days),
        agreed,
        limits.and_then(|l| l.rankings_accounts),
    )
}

/// What an app read of its console, for [`document`]. A section that it could
/// not read stays `None`, which says that it is not known; one with nothing in
/// it is an empty list (L-5.10-16).
///
/// Never put in it a day or an hour, a user's name or which user played, a
/// serial number, an address, a region, a language or the space left (L-5.10-18).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Readings {
    /// The system.
    pub system: Option<TelemetrySystem>,
    /// The games, updates and add-ons installed.
    pub apps: Option<Vec<TelemetryApp>>,
    /// The homebrew.
    pub homebrew: Option<Vec<TelemetryHomebrew>>,
    /// The minutes by game and by week.
    pub play: Option<TelemetryPlay>,
    /// What slowed the downloads, [`transfers::section`]'s.
    pub transfers: Option<TelemetryTransfers>,
}

/// The document to send, of what `planned` lets leave and of nothing else: a
/// section read that its user did not agree to, or that the server does not
/// want, is left out. `None` when nothing may be sent.
///
/// # Errors
///
/// For what a server would refuse.
pub fn document(planned: &Plan, app: &ClientApp, read_of: Readings) -> Result<Option<Telemetry>> {
    let (Some(send), Some(consent)) = (&planned.send, &planned.agreed.consent) else {
        return Ok(None);
    };
    let may = |section: &str| has(&send.sections, section);
    let made = Telemetry {
        consent: consent.clone(),
        uses: send.uses.clone(),
        history_days: has(&send.uses, "history").then_some(send.history_days),
        rankings_accounts: send.rankings_accounts,
        refused: Some(planned.refused.clone()),
        app: app.clone(),
        system: read_of.system.filter(|_| may("system")),
        apps: read_of.apps.filter(|_| may("apps")),
        homebrew: read_of.homebrew.filter(|_| may("homebrew")),
        play: read_of.play.filter(|_| may("play")),
        transfers: read_of.transfers.filter(|_| may("transfers")),
        ..Telemetry::default()
    };
    serde_json::from_value(to_send(&made)?)
        .map(Some)
        .map_err(|e| Error::field(e.to_string(), "telemetry"))
}

/// A document as it leaves: checked, and without what the specification does not define.
pub(crate) fn to_send(document: &Telemetry) -> Result<Value> {
    let raw = serde_json::to_value(document).map_err(|e| Error::document(e.to_string()))?;
    let mut out = read(&raw)?;
    out.insert("schema".to_owned(), SCHEMA.into());
    Ok(Value::Object(out))
}
