//! The rankings of a server's games (SPEC.md § 5.10, § 6.5): the
//! specification's vectors, then how a server counts, keeps and gives them,
//! over each store and without a network; and the client that reads them.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::needless_pass_by_value,
    clippy::too_many_lines
)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::demo;
use lantern_protocol::client::{Client, ClientOptions, Entropy};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::{
    App, ClientApp, RatingCap, Section, Telemetry, TelemetrySystem,
};
use lantern_protocol::server::rankings::{Download, Game, Shared, count, period_of};
use lantern_protocol::server::{
    AccountInfo, ActivityStore, Auth, Body, File, Library, LibraryError, MemoryAccounts,
    MemoryActivity, MemoryLibrary, MemoryTelemetry, MemoryTokens, Options, Rankings, Request,
    Server, StoreError, StoredActivity, StoredTelemetry, TelemetryKey, TelemetrySettings,
    TelemetryStore, Text, TokenRecord, Tokens, token_hash,
};
use lantern_protocol::telemetry::{Readings, document as made_of, ranking_of};
use lantern_protocol::transport::{Headers, Request as ClientRequest, Response, Transport};
use serde_json::{Value, json};

const DAY: i64 = 86_400;
/// 2026-12-21T09:30:12Z, a Monday, of 2026-W52.
const MONDAY: i64 = 1_797_845_412;
const V1: &str = "/api/lantern/v1";
const SHELF: &str = "org.example.exampleshelf";
const CONSOLE: &str = "k7Xc2Rj9TqLw4VbZs81NfA";
const OTHER: &str = "Hq3mUe5YpB0dWt6KoGx9Cr";
const FIRST: &str = "Zk3vQ0s1T9bXhR7mWc2LpA";
const SECOND: &str = "b8NwYf6JrD1uEo5SaHi7Mg";

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::SeqCst).to_le_bytes();
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n[i % 8];
        }
    }
}

// The rule, on the specification's vectors.

/// A day of the vectors, `2026-12-23`, in Unix seconds: from one that is known.
fn at(day: &str) -> i64 {
    let mut parts = day.split('-').map(|n| n.parse::<i64>().unwrap());
    let (year, month, day) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    );
    assert_eq!(year, 2026, "the vectors' year");
    let months = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let before: i64 = months[..usize::try_from(month - 1).unwrap()].iter().sum();
    // The 21st of December is the 355th day of 2026.
    MONDAY.div_euclid(DAY) * DAY + (before + day - 355) * DAY
}

#[test]
fn the_rankings_of_the_vectors() {
    // L-5.10-41, L-5.10-44, L-5.10-49, L-5.10-51, L-5.10-52
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../spec/vectors/telemetry.json"
    );
    let all: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let ranked = &all["rankings"];
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let list = |value: &Value| value.as_array().unwrap().clone();
    let game = |value: &Value| Game::new(&text(&value["platform"]), &text(&value["title_id"]));
    let names: HashMap<Game, String> = list(&ranked["library"])
        .iter()
        .map(|g| (game(g), text(&g["name"])))
        .collect();
    let cases = list(&ranked["cases"]);
    assert!(!cases.is_empty());
    for case in cases {
        let shared: Vec<Shared> = list(&case["entries"])
            .iter()
            .map(|e| Shared {
                account: text(&e["account"]),
                platform: text(&e["platform"]),
                console: text(&e["console"]),
                device_id: text(&e["device_id"]),
                uses: list(&e["uses"]).iter().map(text).collect(),
                rankings_accounts: e["rankings_accounts"].as_i64(),
                play: e.get("play").cloned(),
                apps: e.get("apps").cloned(),
            })
            .collect();
        let downloads: Option<Vec<Download>> = case["downloads"].as_array().map(|every| {
            let one = |d: &Value| Download {
                account: text(&d["account"]),
                device_id: text(&d["device_id"]),
                time: at(d["day"].as_str().unwrap()),
                game: game(d),
            };
            every.iter().map(one).collect()
        });
        let found = count(
            &shared,
            u32::try_from(case["accounts"].as_u64().unwrap()).unwrap(),
            at(ranked["calculated"].as_str().unwrap()),
            &names,
            downloads.as_deref(),
        );
        let ids: BTreeMap<&String, Vec<&String>> = found
            .kinds
            .iter()
            .map(|(kind, games)| (kind, games.iter().map(|g| &g.title_id).collect()))
            .collect();
        assert_eq!(json!(ids), case["rankings"], "{}", case["name"]);
        assert_eq!(json!(found.calculated), ranked["calculated"]);
        assert_eq!(json!(found.first_week), ranked["period"]["first_week"]);
        assert_eq!(json!(found.last_week), ranked["period"]["last_week"]);
        assert_eq!(Rankings::from_json(&found.to_json()), Some(found));
    }
}

#[test]
fn a_period_is_of_weeks_that_are_over() {
    let weeks = ["2026-W48", "2026-W49", "2026-W50", "2026-W51"];
    assert_eq!(period_of(MONDAY), weeks);
    assert_eq!(period_of(MONDAY + 6 * DAY), weeks);
    assert_eq!(period_of(MONDAY + 14 * DAY)[3], "2026-W53");
    for bad in [
        json!({}),
        json!({"period": []}),
        json!({"calculated": "2026-12-21", "period": ["2026-W48"], "accounts": 1, "kinds": {}}),
    ] {
        assert_eq!(Rankings::from_json(bad.as_object().unwrap()), None);
    }
}

// The server.

type Store = Arc<dyn TelemetryStore>;

/// Runs a test over a store in memory, and over one in a file with the feature `sqlite`.
fn over_each_store(test: impl Fn(Store)) {
    test(Arc::new(MemoryTelemetry::new()));
    #[cfg(feature = "sqlite")]
    {
        let folder = file::Folder::new();
        test(folder.store());
    }
}

fn memory() -> Store {
    Arc::new(MemoryTelemetry::new())
}

fn words(of: &[&str]) -> Vec<String> {
    of.iter().map(|w| (*w).to_owned()).collect()
}

/// The settings of a server that makes these uses, and ranks from this many accounts.
fn settings(uses: &[&str], accounts: u32) -> TelemetrySettings {
    let mut out = TelemetrySettings::new(uses);
    out.rankings_accounts = accounts;
    out
}

/// A public server with `lea`, `deck` (another of her devices, without the scope
/// `account`) and `noa`, its clock in the test's hands.
struct Desk {
    server: Arc<Server>,
    library: Arc<dyn Library>,
    clock: Arc<AtomicI64>,
    accounts: Arc<MemoryAccounts>,
    tokens: Arc<MemoryTokens>,
    store: Store,
}

fn desk_of(
    library: Arc<dyn Library>,
    store: Store,
    settings: TelemetrySettings,
    before: Option<&Desk>,
    tune: impl FnOnce(&mut Options),
) -> Desk {
    let (accounts, tokens) = before.map_or_else(Default::default, |d| {
        (Arc::clone(&d.accounts), Arc::clone(&d.tokens))
    });
    if before.is_none() {
        for (user, device, scopes) in [
            ("lea", "lea", &["library", "account"][..]),
            ("lea", "deck", &["library"]),
            ("noa", "noa", &["library", "account"]),
        ] {
            accounts.insert(AccountInfo::new(user, &["library", "account"]));
            let id = format!("d_{device}");
            let record = TokenRecord::new(&id, user, device, words(scopes), MONDAY);
            tokens.insert(&token_hash(device), record).unwrap();
        }
    }
    let clock = Arc::new(AtomicI64::new(
        before.map_or(MONDAY, |d| d.clock.load(Ordering::SeqCst)),
    ));
    let mut auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::clone(&tokens) as _,
        Arc::new(Counter),
    );
    auth.public = true;
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.auth = Some(auth);
    options.telemetry = Some(Arc::clone(&store));
    options.telemetry_settings = settings;
    let now = Arc::clone(&clock);
    options.clock = Arc::new(move || now.load(Ordering::SeqCst));
    tune(&mut options);
    Desk {
        server: Arc::new(Server::new(Arc::clone(&library), options).unwrap()),
        library,
        clock,
        accounts,
        tokens,
        store,
    }
}

fn library() -> MemoryLibrary {
    demo::library(Arc::new(Counter)).unwrap()
}

fn desk(store: Store) -> Desk {
    let ranks = settings(&["view", "rankings"], 1);
    desk_of(Arc::new(library()), store, ranks, None, |_| ())
}

/// The library's Switch games, each by its newest base, in the order of their names.
fn games_of(library: &dyn Library) -> Vec<App> {
    let mut bases: BTreeMap<String, App> = BTreeMap::new();
    for app in library.apps().unwrap() {
        let older = |known: &App| app.version_code > known.version_code;
        if app.platform == "switch"
            && app.r#type == "base"
            && bases.get(&app.title_id).is_none_or(older)
        {
            bases.insert(app.title_id.clone(), app);
        }
    }
    let titles = library.titles(&[]).unwrap();
    let mut out: Vec<App> = bases.into_values().collect();
    out.sort_by_key(|app| {
        let title = titles.iter().find(|t| t.title_id == app.title_id);
        let name = title.map_or_else(|| app.name.clone().unwrap(), |t| t.name.clone());
        lantern_protocol::homebrew::caseless_key(&name)
    });
    assert!(out.len() >= 4, "enough games to rank");
    out
}

fn ids(games: &[App]) -> Vec<&str> {
    games.iter().map(|g| g.title_id.as_str()).collect()
}

/// A document for the rankings alone, of a console that played and has these
/// games, with the fields of `changes`.
fn ranked(games: &[&str], told: i64, changes: Value) -> Value {
    let apps = games
        .iter()
        .map(|t| json!({"title_id": t, "app_id": t, "type": "base", "version_code": 0}));
    let titles = games
        .iter()
        .map(|t| json!({"title_id": t, "weeks": {"2026-W51": 60}}));
    let mut out = json!({
        "schema": 1,
        "consent": FIRST,
        "uses": ["rankings"],
        "rankings_accounts": told,
        "refused": [],
        "app": {"name": "ExampleShelf", "version": "2.7.0"},
        "apps": apps.collect::<Vec<_>>(),
        "play": {
            "first_week": "2026-W43",
            "last_week": "2026-W52",
            "partial": ["2026-W43", "2026-W52"],
            "titles": titles.collect::<Vec<_>>(),
        },
    });
    for (field, value) in changes.as_object().unwrap() {
        out[field] = value.clone();
    }
    out
}

impl Desk {
    fn call(
        &self,
        who: Option<&str>,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> (u16, Value) {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let mut headers = Headers::new();
        headers.set("Host", "shelf.example.org");
        if let Some(who) = who {
            headers.set("Authorization", format!("Bearer {who}"));
        }
        if body.is_some() {
            headers.set("Content-Type", "application/json");
            headers.set("Lantern-Platform", "switch");
        }
        let reply = self.server.handle(&Request {
            method: method.to_owned(),
            path: format!("{V1}{path}"),
            query: query.to_owned(),
            headers,
            body: body.map_or_else(Vec::new, |b| serde_json::to_vec(b).unwrap()),
            secure: true,
            remote: Some("192.0.2.7".parse().unwrap()),
        });
        let status = reply.status;
        let body = reply.into_bytes().unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    fn send_as(&self, who: &str, console: &str, doc: &Value) -> (u16, Value) {
        let path = format!("/telemetry/{console}/{SHELF}");
        self.call(Some(who), "PUT", &path, Some(doc))
    }

    /// The entry of a document of `lea` that is taken.
    fn sent(&self, status: u16, doc: &Value) -> Value {
        let (found, answer) = self.send_as("lea", CONSOLE, doc);
        assert_eq!(found, status, "{answer}");
        answer
    }

    fn sent_by_noa(&self, doc: &Value) {
        let (status, answer) = self.send_as("noa", OTHER, doc);
        assert_eq!(status, 201, "{answer}");
    }

    fn entry(&self) -> Value {
        let path = format!("/telemetry/{CONSOLE}/{SHELF}");
        let (status, answer) = self.call(Some("lea"), "GET", &path, None);
        assert_eq!(status, 200, "{answer}");
        answer
    }

    fn stop(&self, choice: &str) {
        let path = format!("/telemetry/{CONSOLE}/{SHELF}/{choice}");
        assert_eq!(self.call(Some("lea"), "DELETE", &path, None).0, 204);
    }

    fn sections(&self, who: Option<&str>, query: &str) -> Vec<Value> {
        let (status, answer) = self.call(who, "GET", &format!("/sections{query}"), None);
        assert_eq!(status, 200, "{answer}");
        answer["sections"].as_array().unwrap().clone()
    }

    /// The rankings a caller gets, in the order they come.
    fn given_to(&self, who: &str, query: &str) -> Vec<Value> {
        let mut out = self.sections(Some(who), query);
        out.retain(|s| s.get("kind").is_some());
        out
    }

    /// The kinds of those that `lea` gets.
    fn kinds(&self) -> Vec<String> {
        let found = self.given_to("lea", "");
        let kinds = found.iter().map(|s| s["kind"].as_str().unwrap().to_owned());
        kinds.collect()
    }

    fn hello(&self, who: Option<&str>) -> Value {
        self.call(who, "GET", "/", None).1
    }

    fn set(&self, settings: TelemetrySettings) {
        let records = self.server.telemetry().unwrap();
        records.set_settings(settings).unwrap();
    }

    fn at(&self, days: i64) {
        self.clock.store(MONDAY + days * DAY, Ordering::SeqCst);
    }

    /// All that the store holds of the documents, as text.
    fn everything(&self) -> String {
        let whole = |e: StoredTelemetry| {
            let document = self.store.document(&e.key).unwrap();
            let history = self.store.history(&e.key).unwrap();
            format!("{e:?} {document:?} {history:?}")
        };
        let kept = self.store.entries(None).unwrap();
        kept.into_iter().map(whole).collect()
    }
}

#[test]
fn the_number_of_accounts_is_announced_and_its_owners_choice() {
    // L-5.10-46: from 1, any number; and nothing said of it without the use
    let desk = desk(memory());
    for n in [1, 3, 5, 10, 7, 250] {
        desk.set(settings(&["rankings"], n));
        let said = desk.hello(Some("lea"));
        assert_eq!(said["limits"]["rankings_accounts"], n);
        assert_eq!(said["telemetry"]["uses"], json!(["rankings"]));
    }
    assert!(
        desk.hello(None)["limits"]
            .get("rankings_accounts")
            .is_none()
    );
    desk.set(settings(&["view"], 3));
    let said = desk.hello(Some("lea"));
    assert!(said["limits"].get("rankings_accounts").is_none());
}

#[test]
fn given_to_the_accounts_in_order() {
    // L-5.10-52, L-5.10-53, L-5.10-55, L-6.5-3: beside the library's own shelves, which everyone still sees
    over_each_store(|store| {
        let desk = desk(store);
        let games = games_of(desk.library.as_ref());
        let ids = ids(&games);
        desk.sent(201, &ranked(&ids[..3], 1, json!({})));
        desk.sent_by_noa(&ranked(&ids[2..3], 1, json!({})));
        let want = json!([games[2].id, games[0].id, games[1].id]);
        let period = json!({"first_week": "2026-W48", "last_week": "2026-W51"});
        let one = |kind: &str, title: &str| {
            let mut out = json!({
                "id": format!("ranking-{kind}"),
                "title": title,
                "apps": want,
                "kind": kind,
                "calculated": "2026-12-21",
            });
            if kind != "most-installed" {
                out["period"] = period.clone();
            }
            out
        };
        let found = desk.given_to("lea", "");
        assert_eq!(
            found,
            [
                one("most-played", "Most played"),
                one("rising", "Rising"),
                one("most-installed", "Most installed"),
            ]
        );
        // Whoever may read the library, telemetry or not.
        assert_eq!(desk.given_to("deck", ""), found);
        let shelves = desk.sections(None, "");
        let shelves: Vec<&Value> = shelves.iter().map(|s| &s["id"]).collect();
        assert_eq!(shelves, ["new"]);
        assert!(desk.given_to("lea", "?platform=android").is_empty());
        assert_eq!(desk.given_to("lea", "?platform=switch"), found);
    });
}

#[test]
fn without_a_token_there_is_no_ranking_even_on_a_public_server() {
    // L-5.10-55: where the library has no shelf of its own, the family is at 0 for them
    let bare = library().with_families(&["titles"]);
    let desk = desk_of(
        Arc::new(bare),
        memory(),
        settings(&["rankings"], 1),
        None,
        |_| (),
    );
    let level = |who: Option<&str>| desk.hello(who)["features"]["sections"].clone();
    assert_eq!(level(None), 0);
    let (status, answer) = desk.call(None, "GET", "/sections", None);
    assert_eq!(
        (status, answer["code"].as_str()),
        (401, Some("unauthorized"))
    );
    assert_eq!(level(Some("lea")), 1);
    assert!(desk.sections(Some("lea"), "").is_empty());
    desk.set(settings(&["view"], 1));
    assert_eq!(level(Some("lea")), 0);
    assert_eq!(desk.call(Some("lea"), "GET", "/sections", None).0, 404);
}

#[test]
fn what_a_caller_may_not_see_is_not_counted_among_the_three() {
    let desk = desk(memory());
    let games = games_of(desk.library.as_ref());
    let titles = desk.library.titles(&[]).unwrap();
    let rated = titles
        .iter()
        .find(|t| t.platform == "switch" && t.ratings.is_some())
        .map(|t| t.title_id.as_str())
        .unwrap();
    let mut played = ids(&games);
    played.retain(|id| *id != rated);
    played.truncate(2);
    played.push(rated);
    desk.sent(201, &ranked(&played, 1, json!({})));
    assert_eq!(desk.kinds().len(), 3);
    let mut capped = AccountInfo::new("lea", &["library", "account"]);
    let mut cap = RatingCap::default();
    cap.age = Some(0);
    capped.rating_cap = Some(cap);
    desk.accounts.insert(capped);
    assert!(desk.kinds().is_empty());
}

#[test]
fn counted_once_a_week() {
    // L-5.10-54, L-5.10-51: what one person changes shows the week after; a server that starts
    // again counts no more
    over_each_store(|store| {
        let desk = desk(store);
        let games = games_of(desk.library.as_ref());
        let ids = ids(&games);
        desk.sent(201, &ranked(&ids[..3], 1, json!({})));
        let first = desk.given_to("lea", "")[0].clone();
        desk.sent_by_noa(&ranked(&ids[2..3], 1, json!({})));
        desk.at(6);
        assert_eq!(desk.given_to("lea", "")[0], first);
        let again = desk_of(
            Arc::clone(&desk.library),
            Arc::clone(&desk.store),
            settings(&["view", "rankings"], 1),
            Some(&desk),
            |_| (),
        );
        let kept = again.server.rankings().unwrap().unwrap();
        assert_eq!(kept.calculated, "2026-12-21");
        desk.at(7);
        let after = desk.given_to("lea", "")[0].clone();
        assert_eq!(after["calculated"], "2026-12-28");
        assert_eq!(
            after["period"],
            json!({"first_week": "2026-W49", "last_week": "2026-W52"})
        );
        let of = |n: usize| first["apps"][n].clone();
        assert_eq!(after["apps"], json!([of(2), of(0), of(1)]));
    });
}

#[test]
fn a_higher_number_counts_again_and_a_lower_one_waits() {
    // L-5.10-52, L-5.10-54, L-5.10-49: who was told more is not counted until they agree again
    let desk = desk(memory());
    let games = games_of(desk.library.as_ref());
    let ids = &ids(&games)[..3];
    let uses = ["view", "rankings"];
    desk.set(settings(&uses, 2));
    let both = ranked(ids, 2, json!({"uses": uses}));
    desk.sent(201, &both);
    desk.sent_by_noa(&both);
    assert_eq!(desk.kinds().len(), 3);
    desk.set(settings(&uses, 3));
    assert!(desk.kinds().is_empty(), "at once");
    desk.set(settings(&uses, 1));
    assert!(desk.kinds().is_empty(), "not before the next week");
    let entry = desk.entry();
    assert_eq!(entry["uses"], json!(["view"]));
    assert!(entry["telemetry"].get("rankings_accounts").is_none());
    // For the rankings alone, nothing is left of it.
    let told_two = ranked(ids, 2, json!({"consent": SECOND}));
    assert_eq!(desk.send_as("lea", CONSOLE, &told_two).0, 403);
    desk.sent(200, &ranked(ids, 1, json!({"consent": SECOND})));
    desk.at(7);
    // A week told in part says nothing of a rise.
    assert_eq!(desk.kinds(), ["most-played", "most-installed"]);
}

#[test]
fn for_the_rankings_alone_nothing_else_is_kept() {
    // L-5.10-44, L-5.10-22
    over_each_store(|store| {
        let desk = desk(store);
        desk.set(settings(&["view", "rankings", "history"], 1));
        let games = games_of(desk.library.as_ref());
        let ids = &ids(&games)[..1];
        let system = json!({"model": "switch-oled"});
        let entry = desk.sent(
            201,
            &ranked(ids, 1, json!({"system": system, "homebrew": []})),
        );
        assert_eq!(entry["uses"], json!(["rankings"]));
        assert_eq!(entry["sections"], json!(["apps", "play"]));
        assert_eq!(desk.entry()["telemetry"]["rankings_accounts"], 1);
        let of = |consent: &str, uses: &[&str]| {
            let more = json!({
                "consent": consent, "uses": uses, "history_days": 30, "system": system,
            });
            ranked(ids, 1, more)
        };
        let every = ["view", "rankings", "history"];
        desk.sent(200, &of(FIRST, &every));
        let records = desk.server.telemetry().unwrap();
        let key = TelemetryKey::new("lea", CONSOLE, SHELF);
        let seen = |by: &str| records.document(&key, Some(by)).unwrap().unwrap();
        let read = seen("rankings");
        assert!(!read.contains_key("system") && read.contains_key("play"));
        assert!(seen("view").contains_key("system"));
        assert_eq!(records.history(&key, Some("rankings")).unwrap(), None);
        assert!(records.history(&key, Some("view")).unwrap().is_some());
        // Each way for the other use to end takes what it alone read.
        desk.stop("view");
        assert!(!desk.everything().contains("switch-oled"));
        assert_eq!(desk.entry()["sections"], json!(["apps", "play"]));
        desk.sent(200, &of(SECOND, &every));
        assert!(desk.everything().contains("switch-oled"));
        desk.sent(200, &of(SECOND, &["rankings", "history"]));
        assert!(!desk.everything().contains("switch-oled"));
        desk.sent(200, &of(SECOND, &every));
        desk.set(settings(&["rankings", "history"], 1));
        assert!(!desk.everything().contains("switch-oled"));
    });
}

#[test]
fn stopping() {
    // L-5.10-28, L-5.10-56: a person leaves the next count, and the lists go at once with the use
    over_each_store(|store| {
        let desk = desk(store);
        let games = games_of(desk.library.as_ref());
        let ids = &ids(&games)[..3];
        desk.sent(201, &ranked(ids, 1, json!({})));
        assert_eq!(desk.kinds().len(), 3);
        desk.stop("rankings");
        assert!(desk.store.entries(None).unwrap().is_empty());
        assert_eq!(desk.kinds().len(), 3, "the lists already made name nobody");
        desk.store.forget("lea").unwrap();
        assert!(desk.store.rankings().unwrap().is_some());
        desk.at(7);
        assert!(desk.kinds().is_empty());
        desk.sent(201, &ranked(ids, 1, json!({"consent": SECOND})));
        desk.at(14);
        assert_eq!(desk.kinds(), ["most-played", "most-installed"]);
        desk.set(settings(&["view"], 1));
        assert!(desk.kinds().is_empty());
        assert_eq!(desk.store.rankings().unwrap(), None);
        assert_eq!(desk.server.rankings().unwrap(), None);
        desk.set(settings(&["view", "rankings"], 1));
        assert!(desk.kinds().is_empty());
    });
}

#[test]
fn what_its_owner_leaves_out() {
    let desk = desk(memory());
    let games = games_of(desk.library.as_ref());
    let ids = &ids(&games)[..4];
    let set = |tune: &dyn Fn(&mut TelemetrySettings)| {
        let mut changed = settings(&["view", "rankings"], 1);
        tune(&mut changed);
        desk.set(changed);
    };
    desk.sent(201, &ranked(ids, 1, json!({})));
    assert_eq!(
        desk.given_to("lea", "")[1]["apps"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    set(&|s| s.unranked = vec![Game::new("switch", ids[0])]);
    let left = desk.given_to("lea", "")[0]["apps"].clone();
    assert_eq!(left, json!([games[1].id, games[2].id, games[3].id]));
    set(&|s| s.unranked = ids[..2].iter().map(|t| Game::new("switch", t)).collect());
    assert!(desk.kinds().is_empty());
    set(&|s| s.rankings = words(&["most-installed", "most-played"]));
    assert_eq!(desk.kinds(), ["most-played", "most-installed"]);
    set(&|s| s.sections = words(&["play"]));
    assert_eq!(desk.kinds(), ["most-played", "rising"]);
}

/// An activity that notes whose it was asked for.
#[derive(Default)]
struct Spied {
    kept: MemoryActivity,
    asked: Mutex<Vec<String>>,
}

type Stored<T> = std::result::Result<T, StoreError>;

impl ActivityStore for Spied {
    fn add(&self, item: StoredActivity, since: i64) -> Stored<bool> {
        self.kept.add(item, since)
    }
    fn activity(&self, user: &str, since: i64) -> Stored<Vec<StoredActivity>> {
        self.asked.lock().unwrap().push(user.to_owned());
        self.kept.activity(user, since)
    }
    fn purge(&self, until: i64) -> Stored<()> {
        self.kept.purge(until)
    }
    fn forget(&self, user: &str) -> Stored<()> {
        self.kept.forget(user)
    }
}

#[test]
fn the_most_downloaded_are_those_of_who_agreed_to_it() {
    // L-5.10-41: and none when the activity does not go back to the first day of the period
    let uses = ["rankings", "downloads"];
    let activity = Arc::new(Spied::default());
    let with = |days: Option<u32>, before: Option<&Desk>| {
        let store = before.map_or_else(memory, |d| Arc::clone(&d.store));
        desk_of(
            Arc::new(library()),
            store,
            settings(&uses, 1),
            before,
            |o| {
                if let Some(days) = days {
                    o.activity = Some(Arc::clone(&activity) as _);
                    o.activity_days = days;
                }
                let titles = [("en", "Most downloaded"), ("fr", "Les plus téléchargés")];
                o.ranking_titles
                    .insert("most-downloaded".to_owned(), Text::by_language(titles));
            },
        )
    };
    let desk = with(Some(30), None);
    let games = games_of(desk.library.as_ref());
    for (user, console, agreed) in [("lea", CONSOLE, &uses[..]), ("noa", OTHER, &uses[..1])] {
        for game in &games[..3] {
            let (id, device) = (format!("a_{user}{}", game.title_id), format!("d_{user}"));
            let time = MONDAY - 3 * DAY;
            let mut item = StoredActivity::new(&id, user, "download", time, user, &device);
            item.platform = Some("switch".to_owned());
            item.title_id = Some(game.title_id.clone());
            assert!(activity.add(item, time).unwrap());
        }
        let doc = ranked(&[], 1, json!({"uses": agreed}));
        assert_eq!(desk.send_as(user, console, &doc).0, 201);
    }
    let found = desk.server.rankings().unwrap().unwrap();
    let want: Vec<Game> = games[..3]
        .iter()
        .map(|g| Game::new("switch", &g.title_id))
        .collect();
    assert_eq!(found.kinds["most-downloaded"], want);
    // The activity of the others is not even read.
    assert_eq!(*activity.asked.lock().unwrap(), ["lea"]);
    assert_eq!(desk.given_to("lea", "")[0]["title"], "Most downloaded");

    let has = |desk: &Desk| {
        let found = desk.server.rankings().unwrap().unwrap();
        found.kinds.contains_key("most-downloaded")
    };
    // Turned off since they were counted, it is given no more.
    assert!(!has(&with(None, Some(&desk))));
    desk.store.keep_rankings(None).unwrap();
    assert!(
        !has(&with(Some(28), Some(&desk))),
        "since the Monday, at 9:30"
    );
    desk.store.keep_rankings(None).unwrap();
    assert!(has(&with(Some(29), Some(&desk))));
}

/// A library that gives sections of its own making.
struct Shelves {
    games: MemoryLibrary,
    sections: Vec<Section>,
}

impl Library for Shelves {
    fn apps(&self) -> std::result::Result<Vec<App>, LibraryError> {
        self.games.apps()
    }
    fn file(&self, id: &str) -> std::result::Result<File, LibraryError> {
        self.games.file(id)
    }
    fn offers(&self, family: &str) -> bool {
        family == "sections"
    }
    fn sections(&self, _: &[String]) -> std::result::Result<Vec<Section>, LibraryError> {
        Ok(self.sections.clone())
    }
}

#[test]
fn a_librarys_own_shelf_is_no_ranking() {
    // L-5.10-57, L-6.5-2: a ranking comes from who agreed; another kind is given as it is
    let games = library();
    let apps: Vec<String> = games_of(&games).into_iter().map(|g| g.id).take(3).collect();
    let mine = json!({"id": "mine", "title": "Mine", "apps": apps, "kind": "a-kind-to-come"});
    let mut made_up = mine.clone();
    made_up["kind"] = "most-played".into();
    let sections = [&mine, &made_up].map(|s| serde_json::from_value(s.clone()).unwrap());
    let shelves = Shelves {
        games,
        sections: sections.to_vec(),
    };
    let ranks = settings(&["view", "rankings"], 1);
    let desk = desk_of(Arc::new(shelves), memory(), ranks, None, |_| ());
    for who in [Some("lea"), None] {
        assert_eq!(desk.sections(who, ""), std::slice::from_ref(&mine));
    }
}

// The file.

#[cfg(feature = "sqlite")]
mod file {
    use std::path::PathBuf;

    use lantern_protocol::server::SqliteTelemetry;
    use serde_json::Map;

    use super::*;

    /// A folder of the test's own, erased with it.
    pub struct Folder(PathBuf);

    impl Folder {
        pub fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let path = std::env::temp_dir().join(format!(
                "lantern-rankings-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> PathBuf {
            self.0.join("telemetry.sqlite3")
        }

        pub fn store(&self) -> Store {
            Arc::new(SqliteTelemetry::open(self.path()).unwrap())
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_file_made_before_the_rankings_is_read() {
        let folder = Folder::new();
        let before = {
            let desk = desk(folder.store());
            desk.sent(201, &ranked(&[], 1, json!({"uses": ["view"]})));
            desk.store.entries(None).unwrap()
        };
        let db = rusqlite::Connection::open(folder.path()).unwrap();
        db.execute_batch(
            "ALTER TABLE telemetry DROP COLUMN rankings_accounts; DROP TABLE telemetry_rankings",
        )
        .unwrap();
        drop(db);
        let kept: Map<String, Value> = Map::from_iter([("accounts".to_owned(), 1.into())]);
        for _ in 0..2 {
            let store = folder.store();
            assert_eq!(store.entries(None).unwrap(), before);
            assert_eq!(store.rankings().unwrap(), None);
            for _ in 0..2 {
                store.keep_rankings(Some(&kept)).unwrap();
                assert_eq!(store.rankings().unwrap().as_ref(), Some(&kept));
            }
            store.keep_rankings(None).unwrap();
        }
    }
}

// This crate's client against this crate's server.

#[derive(Clone)]
struct InMemory(Arc<Server>);

impl Transport for InMemory {
    fn send(&self, request: &ClientRequest, _timeout: Duration) -> Result<Response> {
        let url = url::Url::parse(&request.url).unwrap();
        let mut headers = Headers::new();
        for (name, value) in request.headers.iter() {
            headers.add(name, value);
        }
        headers.set("Host", url.host_str().unwrap());
        let reply = self.0.handle(&Request {
            method: request.method.clone(),
            path: url.path().to_owned(),
            query: url.query().unwrap_or("").to_owned(),
            headers,
            body: request.body.clone(),
            secure: true,
            remote: None,
        });
        Ok(Response {
            status: reply.status,
            headers: reply.headers,
            spki: Some("ab".repeat(32)),
            body: match reply.body {
                Body::Empty => Box::new(std::io::empty()),
                Body::Bytes(bytes) => Box::new(std::io::Cursor::new(bytes)),
                Body::Reader { reader, .. } | Body::Stream { reader, .. } => reader,
            },
        })
    }
}

fn client_of(desk: &Desk) -> Client<InMemory> {
    let mut options = ClientOptions::new(Arc::new(Counter));
    options.platform = Some("switch".to_owned());
    let transport = InMemory(Arc::clone(&desk.server));
    let mut client = Client::new("https://shelf.example.org", transport, options).unwrap();
    client.set_token(Some("lea"), None).unwrap();
    client
}

/// What a console read of itself, for a document of these games.
fn readings(games: &[&str]) -> Readings {
    let mut system = TelemetrySystem::default();
    system.model = Some("switch-oled".to_owned());
    let whole = ranked(games, 1, json!({}));
    Readings {
        system: Some(system),
        apps: serde_json::from_value(whole["apps"].clone()).unwrap(),
        homebrew: None,
        play: serde_json::from_value(whole["play"].clone()).unwrap(),
        transfers: None,
    }
}

#[test]
fn from_the_agreement_to_the_list() {
    let desk = desk(memory());
    let games = games_of(desk.library.as_ref());
    let mut c = client_of(&desk);
    let first = c.plan_telemetry(None).unwrap();
    assert_eq!(first.ask.as_ref().unwrap().rankings_accounts, Some(1));
    let agreed = first
        .answered(&["system", "apps", "play"], &["rankings"], &Counter)
        .unwrap();
    let plan = c.plan_telemetry(Some(&agreed)).unwrap();
    let app = ClientApp::new("ExampleShelf", "2.7.0");
    let made = made_of(&plan, &app, readings(&ids(&games)[..3]))
        .unwrap()
        .unwrap();
    assert_eq!(made.system, None);
    let entry = c
        .send_telemetry(CONSOLE, SHELF, &made, &agreed, None)
        .unwrap();
    assert_eq!(entry.sections, ["apps", "play"]);
    let sections = c.sections().unwrap().sections;
    let found = sections
        .iter()
        .find(|s| ranking_of(s) == Some("most-played"))
        .unwrap();
    let want: Vec<&String> = games[..3].iter().map(|g| &g.id).collect();
    assert_eq!(found.apps.iter().collect::<Vec<_>>(), want);
    assert_eq!(found.period.as_ref().unwrap().last_week, "2026-W51");
}

#[test]
fn only_what_the_rankings_read_leaves_for_them_alone() {
    // L-5.10-45, L-5.10-48
    let desk = desk(memory());
    let mut c = client_of(&desk);
    desk.set(settings(&["view", "rankings"], 5));
    let first = c.plan_telemetry(None).unwrap();
    let sections = ["system", "apps"];
    let agreed = first.answered(&sections, &["rankings"], &Counter).unwrap();
    let both = first
        .answered(&sections, &["view", "rankings"], &Counter)
        .unwrap();
    let plan = c.plan_telemetry(Some(&agreed)).unwrap();
    let app = ClientApp::new("ExampleShelf", "2.7.0");
    let made = made_of(&plan, &app, readings(&[])).unwrap().unwrap();
    assert_eq!((made.system.as_ref(), made.play.as_ref()), (None, None));
    assert_eq!(made.apps, Some(Vec::new()));
    assert_eq!(made.uses, ["rankings"]);
    assert_eq!(made.rankings_accounts, Some(5));
    let with = |tune: &dyn Fn(&mut Telemetry)| {
        let mut beyond = made.clone();
        tune(&mut beyond);
        beyond
    };
    let system = || readings(&[]).system;
    let alone = with(&|t| t.system = system());
    let lower = with(&|t| t.rankings_accounts = Some(1));
    let of_both = with(&|t| {
        t.system = system();
        t.consent = both.consent.clone().unwrap();
    });
    for (beyond, by) in [(alone, &agreed), (lower, &agreed), (of_both, &both)] {
        let refused = c.send_telemetry(CONSOLE, SHELF, &beyond, by, None);
        assert!(
            matches!(&refused, Err(Error::Document { message, .. }) if message.contains("not what its user agreed to")),
            "{refused:?}"
        );
    }
    assert!(desk.store.entries(None).unwrap().is_empty());
    c.send_telemetry(CONSOLE, SHELF, &made, &agreed, None)
        .unwrap();
}
