//! Telemetry on a server (SPEC.md § 5.10): the routes and the rules, over each
//! store, without a network; then this crate's client against this crate's server.

#![cfg(feature = "server")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::needless_pass_by_value,
    clippy::too_many_lines
)]

mod common;

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::demo;
use lantern_protocol::client::{AdminList, Client, ClientOptions, Entropy};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::{
    ClientApp, RatingCap, Telemetry, TelemetryApp, TelemetryPlay, TelemetrySystem,
};
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::server::{
    AccountInfo, Auth, Body, MemoryAccounts, MemoryTelemetry, MemoryTokens, Options, Request,
    Server, StoreError, StoredTelemetry, TELEMETRY_MOST, TelemetryHistory, TelemetryKey,
    TelemetryRecords, TelemetrySettings, TelemetryStore, TokenRecord, Tokens, token_hash,
};
use lantern_protocol::telemetry::{Readings, SECTIONS, USES, document as made_of, minutes_played};
use lantern_protocol::transport::{Headers, Request as ClientRequest, Response, Transport};
use serde_json::{Map, Value, json};

const DAY: i64 = 86_400;
/// 2026-12-21T09:30:12Z, a Monday, of 2026-W52.
const MONDAY: i64 = 1_797_845_412;
const V1: &str = "/api/lantern/v1";
const SHELF: &str = "org.example.exampleshelf";
const NOTES: &str = "org.example.frostline-notes";
const CONSOLE: &str = "k7Xc2Rj9TqLw4VbZs81NfA";
const OTHER: &str = "Hq3mUe5YpB0dWt6KoGx9Cr";
const FIRST: &str = "Zk3vQ0s1T9bXhR7mWc2LpA";
const SECOND: &str = "b8NwYf6JrD1uEo5SaHi7Mg";
const GAME: &str = "0100ABCD00010000";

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

type Store = Arc<dyn TelemetryStore>;
type Tune = fn(&mut TelemetrySettings);

/// Runs a test over a store in memory, and over one in a file with the feature `sqlite`.
fn over_each_store(test: impl Fn(Store)) {
    test(Arc::new(MemoryTelemetry::new()));
    #[cfg(feature = "sqlite")]
    {
        let folder = sqlite::Folder::new();
        test(folder.store());
    }
}

struct Answer {
    status: u16,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn is(&self, status: u16, code: &str) {
        let body = self.json();
        assert_eq!(
            (self.status, body["code"].as_str()),
            (status, Some(code)),
            "{body}"
        );
    }
}

/// A server with `lea` (two consoles, and one without the scope) and `noa`, its
/// clock in the test's hands.
struct Desk {
    server: Arc<Server>,
    clock: Arc<AtomicI64>,
    accounts: Arc<MemoryAccounts>,
    tokens: Arc<MemoryTokens>,
    store: Store,
    errors: Arc<Mutex<Vec<String>>>,
}

fn desk_on(desk: Option<&Desk>, store: Store, settings: TelemetrySettings) -> Desk {
    let (accounts, tokens) = desk.map_or_else(
        || {
            (
                Arc::new(MemoryAccounts::new()),
                Arc::new(MemoryTokens::new()),
            )
        },
        |d| (Arc::clone(&d.accounts), Arc::clone(&d.tokens)),
    );
    let clock = Arc::new(AtomicI64::new(MONDAY));
    let errors = Arc::new(Mutex::new(Vec::new()));
    let auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::clone(&tokens) as _,
        Arc::new(Counter),
    )
    .with_admin(Arc::clone(&accounts) as _);
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    demo::BASE.clone_into(&mut options.base);
    options.auth = Some(auth);
    options.telemetry = Some(Arc::clone(&store));
    options.telemetry_settings = settings;
    let at = Arc::clone(&clock);
    options.clock = Arc::new(move || at.load(Ordering::SeqCst));
    let told = Arc::clone(&errors);
    options.on_error = Some(Arc::new(move |_, message| {
        told.lock().unwrap().push(message.to_owned());
    }));
    let library = demo::library(Arc::new(Counter)).unwrap();
    let made = Desk {
        server: Arc::new(Server::new(Arc::new(library), options).unwrap()),
        clock,
        accounts,
        tokens,
        store,
        errors,
    };
    if desk.is_none() {
        let reads = ["library", "account"];
        made.pair("lea", "lea", &reads);
        made.pair("lea", "lea-2", &reads);
        made.pair("lea", "deck", &["library"]);
        made.pair("noa", "noa", &["library", "account", "admin"]);
    }
    made
}

fn desk_with(store: Store, tune: impl FnOnce(&mut TelemetrySettings)) -> Desk {
    let mut settings = TelemetrySettings::new(&USES);
    tune(&mut settings);
    desk_on(None, store, settings)
}

fn desk(store: Store) -> Desk {
    desk_with(store, |_| {})
}

fn words(of: &[&str]) -> Vec<String> {
    of.iter().map(|w| (*w).to_owned()).collect()
}

fn key(user: &str, console: &str) -> TelemetryKey {
    TelemetryKey::new(user, console, SHELF)
}

/// The document of the tests, with the fields of `changes`; `drop` names those it is without.
fn document_without(changes: Value, drop: &[&str]) -> Value {
    let mut out = json!({
        "schema": 1,
        "consent": FIRST,
        "uses": ["view", "messages"],
        "refused": [],
        "app": {"name": "ExampleShelf", "version": "2.7.0"},
        "system": {"model": "switch-oled", "version": "23.0.1"},
        "apps": [{"title_id": GAME, "app_id": GAME, "type": "base", "version_code": 0}],
        "play": {
            "first_week": "2026-W51",
            "last_week": "2026-W52",
            "partial": ["2026-W52"],
            "titles": [{"title_id": GAME, "weeks": {"2026-W51": 340, "2026-W52": 20}}],
        },
    });
    for (field, value) in changes.as_object().unwrap() {
        out[field] = value.clone();
    }
    out.as_object_mut()
        .unwrap()
        .retain(|field, _| !drop.contains(&field.as_str()));
    out
}

fn document(changes: Value) -> Value {
    document_without(changes, &[])
}

/// As [`document`], with a history of 365 days.
fn lasting(mut changes: Value, drop: &[&str]) -> Value {
    changes["uses"] = json!(["view", "history"]);
    changes["history_days"] = 365.into();
    document_without(changes, drop)
}

impl Desk {
    fn pair(&self, user: &str, device: &str, scopes: &[&str]) {
        if !["lea", "noa"].iter().any(|u| *u == user && self.exists(u)) {
            self.accounts
                .insert(AccountInfo::new(user, &["library", "account", "admin"]));
        }
        let scopes = words(scopes);
        let record = TokenRecord::new(&format!("d_{device}"), user, device, scopes, MONDAY);
        self.tokens.insert(&token_hash(device), record).unwrap();
    }

    fn exists(&self, user: &str) -> bool {
        lantern_protocol::server::Accounts::account(self.accounts.as_ref(), user)
            .unwrap()
            .is_some()
    }

    fn raw(
        &self,
        who: Option<&str>,
        method: &str,
        path: &str,
        platform: Option<&str>,
        body: Option<&Value>,
    ) -> Answer {
        let full = if path.starts_with("/.well") {
            path.to_owned()
        } else {
            format!("{V1}{path}")
        };
        let (path, query) = full.split_once('?').unwrap_or((&full, ""));
        let mut headers = Headers::new();
        headers.set("Host", "shelf.example.org");
        if let Some(who) = who {
            headers.set("Authorization", format!("Bearer {who}"));
        }
        if body.is_some() {
            headers.set("Content-Type", "application/json");
        }
        if let Some(platform) = platform {
            headers.set("Lantern-Platform", platform);
        }
        let reply = self.server.handle(&Request {
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers,
            body: body.map_or_else(Vec::new, |b| serde_json::to_vec(b).unwrap()),
            secure: true,
            remote: Some("192.0.2.7".parse().unwrap()),
        });
        Answer {
            status: reply.status,
            body: reply.into_bytes().unwrap(),
        }
    }

    fn get(&self, who: &str, path: &str) -> Answer {
        self.raw(Some(who), "GET", path, None, None)
    }

    fn send_as(&self, who: &str, console: &str, homebrew: &str, doc: &Value) -> Answer {
        let path = format!("/telemetry/{console}/{homebrew}");
        self.raw(Some(who), "PUT", &path, Some("switch"), Some(doc))
    }

    fn send(&self, doc: &Value) -> Answer {
        self.send_as("lea", CONSOLE, SHELF, doc)
    }

    /// The entry of a document that is taken.
    fn sent(&self, status: u16, doc: &Value) -> Value {
        let answer = self.send(doc);
        assert_eq!(answer.status, status, "{}", answer.json());
        answer.json()
    }

    fn items(&self, who: &str) -> Vec<Value> {
        let answer = self.get(who, "/telemetry");
        assert_eq!(answer.status, 200, "{}", answer.json());
        answer.json()["items"].as_array().unwrap().clone()
    }

    fn entry(&self) -> Value {
        let answer = self.get("lea", &format!("/telemetry/{CONSOLE}/{SHELF}"));
        assert_eq!(answer.status, 200, "{}", answer.json());
        answer.json()
    }

    fn erase(&self, who: &str, path: &str) -> u16 {
        let path = format!("/telemetry{path}");
        self.raw(Some(who), "DELETE", &path, None, None).status
    }

    fn hello(&self, who: Option<&str>) -> Value {
        self.raw(who, "GET", "/.well-known/lantern", None, None)
            .json()
    }

    fn records(&self) -> TelemetryRecords<'_> {
        self.server.telemetry().unwrap()
    }

    fn set(&self, tune: impl FnOnce(&mut TelemetrySettings)) {
        let mut settings = self.records().settings();
        tune(&mut settings);
        self.records().set_settings(settings).unwrap();
    }

    fn kept(&self) -> Vec<StoredTelemetry> {
        self.store.entries(None).unwrap()
    }

    fn history(&self) -> TelemetryHistory {
        self.records()
            .history(&key("lea", CONSOLE), None)
            .unwrap()
            .unwrap()
    }

    /// All that the store holds, as text.
    fn everything(&self) -> String {
        let whole = |e: StoredTelemetry| {
            let document = self.store.document(&e.key).unwrap();
            let history = self.store.history(&e.key).unwrap();
            format!("{e:?} {document:?} {history:?}")
        };
        self.kept().into_iter().map(whole).collect()
    }

    fn at(&self, days: i64) {
        self.clock.store(MONDAY + days * DAY, Ordering::SeqCst);
    }
}

fn one(rest: &str) -> String {
    format!("/{CONSOLE}/{SHELF}{rest}")
}

fn consoles(items: &[Value]) -> Vec<&str> {
    items
        .iter()
        .map(|i| i["console"].as_str().unwrap())
        .collect()
}

fn memory() -> Store {
    Arc::new(MemoryTelemetry::new())
}

// What it says of it.

#[test]
fn off_until_its_owner_names_a_use() {
    // L-5.10-1, L-5.10-3: at 0, nothing said of it, and 404 on every route
    let desk = desk_with(memory(), |s| s.uses.clear());
    let said = desk.hello(Some("lea"));
    assert_eq!(said["features"]["telemetry"], 0);
    assert!(said.get("telemetry").is_none());
    let limits = said["limits"].as_object().unwrap();
    assert!(limits.keys().all(|k| !k.starts_with("telemetry")));
    assert_eq!(desk.get("lea", "/telemetry").status, 404);
    assert_eq!(desk.send(&document(json!({}))).status, 404);
    assert_eq!(desk.erase("lea", ""), 404);
}

#[test]
fn announced() {
    // L-5.10-1, L-5.10-35: in the specification's order; no limit to the history, none said
    let desk = desk_with(memory(), |s| {
        s.uses = words(&["history", "view"]);
        s.sections = words(&["play", "system"]);
        s.days = 90;
        s.history_days = None;
    });
    let said = desk.hello(Some("lea"));
    assert_eq!(
        said["telemetry"],
        json!({"sections": ["system", "play"], "uses": ["view", "history"]})
    );
    assert_eq!(said["limits"]["telemetry_size"], 1 << 20);
    assert_eq!(said["limits"]["telemetry_days"], 90);
    let history = |desk: &Desk| desk.hello(Some("lea"))["limits"]["telemetry_history_days"].clone();
    assert_eq!(history(&desk), Value::Null);
    desk.set(|s| s.history_days = Some(7));
    assert_eq!(history(&desk), 7);
    desk.set(|s| s.uses = words(&["view"]));
    assert_eq!(history(&desk), Value::Null);
    for who in [Some("deck"), None] {
        let said = desk.hello(who);
        assert_eq!(said["features"]["telemetry"], 0);
        assert!(said.get("telemetry").is_none());
    }
}

#[test]
fn settings_that_say_what_they_may_not() {
    let started = |tune: &dyn Fn(&mut Options)| {
        let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
        options.auth = Some(Auth::new(
            Arc::new(MemoryAccounts::new()),
            Arc::new(MemoryTokens::new()),
            Arc::new(Counter),
        ));
        options.telemetry = Some(memory());
        tune(&mut options);
        Server::new(Arc::new(demo::library(Arc::new(Counter)).unwrap()), options)
    };
    assert!(started(&|_| ()).is_ok());
    let running = desk(memory());
    let good = running.records().settings();
    let bad: [(&str, Tune); 13] = [
        ("uses", |s| s.uses = words(&["history"])),
        ("uses", |s| s.uses = words(&["view", "sale"])),
        ("sections", |s| s.sections = words(&["serial"])),
        ("size", |s| s.size = 1 << 15),
        ("size", |s| s.size = TELEMETRY_MOST + 1),
        ("days", |s| s.days = 29),
        ("days", |s| s.days = 367),
        ("history_days", |s| s.history_days = Some(0)),
        ("entries", |s| s.entries = 0),
        ("uses", |s| s.uses = words(&["downloads"])),
        ("rankings_accounts", |s| s.rankings_accounts = 0),
        ("rankings", |s| s.rankings = words(&["most-hated"])),
        ("sections", |s| {
            s.uses = words(&["rankings"]);
            s.sections = words(&["system", "homebrew"]);
        }),
    ];
    for (field, tune) in bad {
        let field = format!("telemetry_settings.{field}");
        let refused = started(&|o| tune(&mut o.telemetry_settings));
        assert!(matches!(refused, Err(Error::Document { field: at, .. }) if at == field));
        let mut settings = good.clone();
        tune(&mut settings);
        let refused = running.records().set_settings(settings).unwrap_err();
        assert!(refused.to_string().starts_with(&field), "{refused}");
    }
    assert_eq!(running.records().settings(), good);
    for (kind, title) in [("most-hated", "Most hated"), ("rising", "")] {
        let refused = started(&|o| {
            o.ranking_titles.insert(kind.to_owned(), title.into());
        });
        assert!(matches!(refused, Err(Error::Document { field, .. }) if field == "ranking_titles"));
    }
    // It belongs to accounts, and needs its store.
    assert!(started(&|o| o.auth = None).is_err());
    let no_store = started(&|o| {
        o.telemetry = None;
        o.telemetry_settings = TelemetrySettings::new(&["view"]);
    });
    assert!(
        matches!(no_store, Err(Error::Document { field, .. }) if field == "telemetry_settings")
    );
    let without = started(&|o| o.telemetry = None).unwrap();
    assert!(without.telemetry().is_none());
    assert!(without.body_limit() < running.server.body_limit());
    assert_eq!(running.server.body_limit(), TELEMETRY_MOST);
}

// What it keeps.

#[test]
fn the_accounts_own_and_nobody_elses() {
    // L-5.10-25
    over_each_store(|store| {
        let desk = desk(store);
        desk.sent(201, &document(json!({})));
        assert_eq!(desk.get("deck", "/telemetry").status, 403);
        assert_eq!(desk.raw(None, "GET", "/telemetry", None, None).status, 401);
        let totals = desk.get("lea", "/account").json()["totals"].clone();
        assert_eq!(totals["telemetry"], 1);
        assert!(desk.items("noa").is_empty());
        assert_eq!(
            desk.get("noa", &format!("/telemetry{}", one(""))).status,
            404
        );
        assert_eq!(desk.erase("noa", &one("/view")), 404);
        assert_eq!(desk.erase("noa", &one("")), 204);
        assert_eq!(desk.erase("noa", ""), 204);
        assert_eq!(desk.items("lea-2").len(), 1);
    });
}

#[test]
fn kept_without_what_is_not_defined() {
    // L-5.10-16, L-5.10-21, L-5.10-22: whole, in place of the last, dated to the minute
    over_each_store(|store| {
        let desk = desk_with(store, |s| s.uses = words(&["view"]));
        let more = json!({
            "serial": "fictional",
            "system": {"model": "switch-oled", "serial": "fictional"},
        });
        let got = desk.sent(201, &document(more));
        assert_eq!(got["uses"], json!(["view"]));
        assert_eq!(got["sections"], json!(["system", "apps", "play"]));
        assert_eq!(got["received"], "2026-12-21T09:30:00Z");
        assert_eq!(
            (&got["device"], &got["device_id"]),
            (&json!("lea"), &json!("d_lea"))
        );
        assert_eq!(got["platform"], "switch");
        assert!(!desk.everything().contains("fictional"));
        let mut entry = desk.entry();
        let kept = entry.as_object_mut().unwrap().remove("telemetry").unwrap();
        assert_eq!(entry, got);
        assert_eq!(
            (&kept["schema"], &kept["uses"]),
            (&json!(1), &json!(["view"]))
        );
        assert_eq!(kept["play"], document(json!({}))["play"]);
        let mut shown = kept.as_object().unwrap().clone();
        shown.retain(|k, _| k == "app" || SECTIONS.contains(&k.as_str()));
        assert_eq!(got["size"], serde_json::to_vec(&shown).unwrap().len());
        let got = desk.sent(200, &document_without(json!({"apps": []}), &["play"]));
        assert_eq!(got["sections"], json!(["system", "apps"]));
        assert_eq!(desk.entry()["telemetry"]["apps"], json!([]));
        assert_eq!(desk.items("lea").len(), 1);
    });
}

#[test]
fn one_for_each_console_and_app() {
    // The last received first; no more than the server's own bound, and none dropped for it.
    over_each_store(|store| {
        let desk = desk_with(store, |s| s.entries = 3);
        let doc = document(json!({}));
        for (console, homebrew) in [(CONSOLE, SHELF), (OTHER, SHELF), (CONSOLE, NOTES)] {
            assert_eq!(desk.send_as("lea", console, homebrew, &doc).status, 201);
        }
        desk.sent(200, &doc);
        let items = desk.items("lea");
        assert_eq!(consoles(&items), [CONSOLE, CONSOLE, OTHER]);
        assert_eq!(
            (&items[0]["homebrew"], &items[1]["homebrew"]),
            (&json!(SHELF), &json!(NOTES))
        );
        let page = desk.get("lea", "/telemetry?page_size=2").json();
        let next = page["next"].as_str().unwrap();
        let rest = desk.get("lea", &format!("/telemetry?page_size=2&cursor={next}"));
        assert_eq!(page["total"], 3);
        assert_eq!(consoles(rest.json()["items"].as_array().unwrap()), [OTHER]);
        assert_eq!(rest.json()["next"], Value::Null);
        desk.send_as("lea", OTHER, NOTES, &doc).is(413, "too_large");
        desk.sent(200, &doc);
        assert_eq!(desk.erase("lea", ""), 204);
        assert!(desk.items("lea").is_empty());
    });
}

#[test]
fn what_is_not_taken_changes_nothing() {
    // L-5.10-20, L-5.10-23
    over_each_store(|store| {
        let desk = desk_with(store, |s| {
            s.uses = words(&["view", "history"]);
            s.size = 1 << 16;
        });
        let doc = document(json!({"uses": ["view"]}));
        desk.sent(201, &doc);
        let before = desk.everything();
        let path = format!("/telemetry{}", one(""));
        desk.raw(Some("lea"), "PUT", &path, None, Some(&doc))
            .is(400, "bad_request");
        desk.send_as("lea", "short", SHELF, &doc)
            .is(400, "bad_request");
        desk.send_as("lea", CONSOLE, "frostline", &doc)
            .is(400, "bad_request");
        let long = vec![json!({"name": "x".repeat(200)}); 400];
        for (change, status, code) in [
            (json!({"consent": "short"}), 400, "bad_request"),
            (json!({"uses": ["view", "history"]}), 400, "bad_request"),
            (json!({"uses": ["messages"]}), 403, "forbidden"),
            (json!({"homebrew": long}), 413, "too_large"),
            (json!({"schema": 2}), 422, "unsupported_schema"),
        ] {
            desk.send(&document(change)).is(status, code);
        }
        assert_eq!(desk.everything(), before);
        let refused = desk.send(&document(json!({"system": {"version": "Mira\u{7}"}})));
        refused.is(400, "bad_request");
        let said = String::from_utf8(refused.body).unwrap();
        assert!(
            !said.contains("Mira"),
            "a refusal does not say back what it was sent"
        );
        assert!(said.contains("telemetry.system.version"), "{said}");
    });
}

#[test]
fn a_cap_hides_its_games() {
    // L-5.10-26
    over_each_store(|store| {
        let desk = desk(store);
        let (rated, unknown) = ("0100AB1200010000", "0100FFFFFFFF0000");
        let apps: Vec<Value> = [rated, unknown]
            .iter()
            .map(|t| json!({"title_id": t, "app_id": t, "type": "base", "version_code": 0}))
            .collect();
        let titles: Vec<Value> = [rated, unknown]
            .iter()
            .map(|t| json!({"title_id": t, "weeks": {}}))
            .collect();
        let play = json!({"first_week": "2026-W51", "last_week": "2026-W52", "titles": titles});
        desk.sent(201, &document(json!({"apps": apps, "play": play})));
        let seen = |token: &str| {
            let path = format!("/telemetry{}", one(""));
            let kept = desk.get(token, &path).json()["telemetry"].clone();
            [&kept["apps"], &kept["play"]["titles"]].map(|games| {
                let games = games.as_array().unwrap().iter();
                let ids = games.map(|g| g["title_id"].as_str().unwrap().to_owned());
                ids.collect::<Vec<_>>()
            })
        };
        let both = words(&[rated, unknown]);
        assert_eq!(seen("lea"), [both.clone(), both]);
        let mut child = TokenRecord::new(
            "d_child",
            "lea",
            "child",
            words(&["library", "account"]),
            MONDAY,
        );
        let mut cap = RatingCap::default();
        cap.age = Some(0);
        child.rating_cap = Some(cap);
        desk.tokens.insert(&token_hash("child"), child).unwrap();
        assert_eq!(seen("child"), [words(&[unknown]), words(&[unknown])]);
    });
}

// What is stopped.

#[test]
fn a_choice_stopped() {
    // L-5.10-28, L-5.10-30: at once, and for as long as the agreement is the same
    over_each_store(|store| {
        let desk = desk(store);
        desk.sent(201, &document(json!({})));
        for choice in ["/messages", "/play", "/play"] {
            assert_eq!(desk.erase("lea", &one(choice)), 204);
        }
        assert!(!desk.everything().contains("2026-W51"));
        for _ in 0..2 {
            let entry = desk.entry();
            assert_eq!(entry["uses"], json!(["view"]));
            assert_eq!(entry["sections"], json!(["system", "apps"]));
            assert_eq!(entry["stopped"], json!(["messages", "play"]));
            desk.sent(200, &document(json!({})));
        }
        let entry = desk.sent(200, &document(json!({"consent": SECOND})));
        assert_eq!(entry["stopped"], json!([]));
        assert_eq!(entry["uses"], json!(["view", "messages"]));
        assert_eq!(desk.erase("lea", &one("/unknown_choice")), 404);
        assert_eq!(desk.erase("lea", &format!("/{OTHER}/{SHELF}/view")), 404);
    });
}

#[test]
fn the_last_use_stopped_is_all_of_it() {
    // L-5.10-29, L-5.10-31
    over_each_store(|store| {
        let desk = desk(store);
        desk.sent(201, &document(json!({"uses": ["view", "downloads"]})));
        assert_eq!(desk.erase("lea", &one("/view")), 204);
        assert!(desk.items("lea").is_empty());
        assert!(desk.kept().is_empty());
        desk.send(&document(json!({}))).is(410, "gone");
        assert!(desk.items("lea").is_empty());
        let again = document(json!({"consent": SECOND}));
        desk.sent(201, &again);
        assert_eq!(desk.erase("lea", &one("")), 204);
        assert_eq!(desk.erase("lea", &one("")), 204);
        desk.send(&again).is(410, "gone");
    });
}

#[test]
fn a_device_gone_takes_its_telemetry() {
    // L-5.10-33: signed out, or revoked whichever way; another device's stays
    over_each_store(|store| {
        let desk = desk(store);
        let doc = document(json!({}));
        desk.sent(201, &doc);
        assert_eq!(desk.send_as("lea-2", OTHER, SHELF, &doc).status, 201);
        let out = desk.raw(
            Some("lea"),
            "DELETE",
            "/account/devices/current",
            None,
            None,
        );
        assert_eq!(out.status, 204);
        let kept = desk.kept(); // at once, before anything is read
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].key, key("lea", OTHER));
        desk.send_as("lea-2", CONSOLE, SHELF, &doc).is(410, "gone");
        assert!(desk.tokens.revoke(&token_hash("lea-2")).unwrap()); // not through the server
        desk.records().sweep().unwrap();
        assert!(desk.kept().is_empty());
        let ended = desk.store.ended(&key("lea", OTHER)).unwrap();
        assert_eq!(ended.as_deref(), Some(FIRST));
    });
}

#[test]
fn a_device_whose_token_expired_is_gone_too() {
    // L-5.10-33
    let desk = desk(memory());
    let mut short = TokenRecord::new("d_s", "lea", "s", words(&["library", "account"]), MONDAY);
    short.expires = Some(MONDAY + DAY);
    desk.tokens.insert(&token_hash("s"), short).unwrap();
    assert_eq!(
        desk.send_as("s", CONSOLE, SHELF, &document(json!({})))
            .status,
        201
    );
    assert_eq!(desk.items("lea").len(), 1);
    desk.at(1);
    assert!(desk.items("lea").is_empty());
}

#[test]
fn an_account_deleted_leaves_nothing() {
    // L-5.10-33, SPEC.md § 5.7: even what it stopped
    over_each_store(|store| {
        let desk = desk(store);
        let doc = document(json!({}));
        desk.sent(201, &doc);
        assert_eq!(desk.send_as("lea", OTHER, SHELF, &doc).status, 201);
        assert_eq!(desk.erase("lea", &format!("/{OTHER}/{SHELF}")), 204);
        desk.server.delete_account("lea").unwrap();
        assert!(desk.kept().is_empty());
        assert_eq!(desk.store.ended(&key("lea", OTHER)).unwrap(), None);
        desk.pair("lea", "lea", &["library", "account"]);
        desk.sent(201, &doc);
        assert!(desk.accounts.remove("lea")); // not through the server
        desk.records().sweep().unwrap();
        assert!(desk.kept().is_empty());
        assert_eq!(desk.store.ended(&key("lea", CONSOLE)).unwrap(), None);
    });
}

#[test]
fn turned_off_still_erased() {
    // L-5.10-5, L-5.10-43: no use left, 403 for a document; what is kept is read and erased by its user; then 0
    over_each_store(|store| {
        let desk = desk(store);
        desk.sent(201, &document(json!({})));
        desk.set(|s| s.uses.clear());
        let said = desk.hello(Some("lea"));
        assert_eq!(said["features"]["telemetry"], 1);
        assert_eq!(said["telemetry"]["uses"], json!([]));
        assert_eq!(desk.entry()["uses"], json!([]));
        assert_eq!(desk.entry()["telemetry"]["uses"], json!([]));
        assert!(
            desk.records()
                .entries(None, Some("view"))
                .unwrap()
                .is_empty()
        );
        desk.send(&document(json!({}))).is(403, "forbidden");
        assert_eq!(desk.erase("lea", &one("/play")), 204);
        assert_eq!(desk.entry()["sections"], json!(["system", "apps"]));
        assert_eq!(desk.erase("lea", ""), 204);
        assert_eq!(desk.hello(Some("lea"))["features"]["telemetry"], 0);
        assert_eq!(desk.get("lea", "/telemetry").status, 404);
    });
}

#[test]
fn what_the_owner_no_longer_offers_is_erased() {
    // L-5.10-42, L-5.10-30: and what was stopped is not forgotten with it
    over_each_store(|store| {
        let desk = desk(store);
        let uses = json!({"uses": ["view", "messages", "history"], "history_days": null});
        desk.sent(201, &document(uses));
        desk.erase("lea", &one("/messages"));
        desk.set(|s| {
            s.sections = words(&["system", "apps"]);
            s.uses = words(&["view", "history"]);
        });
        assert_eq!(desk.kept()[0].sections, ["system", "apps"]);
        assert!(!desk.everything().contains("2026-W51"));
        desk.set(|s| *s = TelemetrySettings::new(&["view"]));
        assert_eq!(desk.store.history(&key("lea", CONSOLE)).unwrap(), None);
        desk.set(|s| s.uses = words(&["messages"]));
        let entry = desk.entry();
        assert_eq!(
            (&entry["uses"], &entry["sections"]),
            (&json!([]), &json!([]))
        );
        assert!(!desk.everything().contains("switch-oled"));
        // `messages` is stopped, for the same agreement.
        desk.send(&document(json!({}))).is(403, "forbidden");
        // A server that starts with other settings than the last time.
        desk.set(|s| s.uses = words(&["view", "history"]));
        desk.sent(200, &lasting(json!({}), &[]));
        let mut settings = TelemetrySettings::new(&["view", "history"]);
        settings.sections = words(&["system"]);
        let again = desk_on(Some(&desk), Arc::clone(&desk.store), settings);
        again.records().sweep().unwrap();
        let held = desk.store.history(&key("lea", CONSOLE)).unwrap().unwrap();
        let parts: Vec<&str> = held.changes.iter().map(|c| c.part.as_str()).collect();
        assert_eq!(parts, ["app", "system"]);
        assert!(held.play.is_empty());
    });
}

#[test]
fn no_history_holds_what_slows_a_console() {
    // L-5.10-64: from one document to the next, it would tell the days of its downloads
    over_each_store(|store| {
        let desk = desk_with(store, |s| s.history_days = None);
        let slowed = |downloads: i64| {
            let group = json!({"link": "wifi", "bars": 1, "downloads": downloads,
                "rate": 9_400_000, "slowed_by": {"network": 2}});
            json!({"transfers":
                {"first_week": "2026-W49", "last_week": "2026-W52", "groups": [group]}})
        };
        desk.sent(201, &lasting(slowed(3), &[]));
        desk.at(1);
        desk.sent(200, &lasting(slowed(4), &[]));
        let entry = desk.entry();
        assert_eq!(entry["telemetry"]["transfers"], slowed(4)["transfers"]);
        let held = desk.history();
        assert!(!held.to_json().to_string().contains("9400000"));
        assert!(held.changes.iter().all(|c| c.part != "transfers"));
    });
}

// How long.

#[test]
fn the_history() {
    // L-5.10-36 to L-5.10-38: what changed, by the day it came, and whole weeks of play
    over_each_store(|store| {
        let desk = desk_with(store, |s| s.history_days = None);
        let entry = desk.sent(201, &lasting(json!({}), &[]));
        assert_eq!(
            entry["history"],
            json!({"since": "2026-12-21", "days": 365})
        );
        assert_eq!(desk.entry()["telemetry"]["history_days"], 365);
        let system = json!({"model": "switch-oled", "version": "23.1.0"});
        desk.at(1);
        desk.sent(200, &lasting(json!({"system": system, "apps": []}), &[]));
        let first = document(json!({}));
        let held = desk.history().to_json();
        let of_the_day: Vec<&Value> = held["changes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["day"] == "2026-12-22")
            .collect();
        assert_eq!(
            of_the_day,
            [
                &json!({"day": "2026-12-22", "part": "system", "before": first["system"], "after": system}),
                &json!({"day": "2026-12-22", "part": "apps", "before": first["apps"][0]}),
            ]
        );
        assert_eq!(held["play"], json!({"2026-W51": {GAME: 340}}));
        let of = |purpose| desk.records().history(&key("lea", CONSOLE), Some(purpose));
        assert!(of("view").unwrap().is_some());
        assert_eq!(of("statistics").unwrap(), None);
        let kept = desk.kept().remove(0);
        let size = serde_json::to_vec(&held).unwrap().len();
        assert_eq!(kept.history_size, i64::try_from(size).unwrap());

        let unread = lasting(json!({"apps": []}), &["system"]);
        desk.sent(200, &unread);
        desk.sent(200, &unread);
        let changes = desk.history().changes;
        let last = serde_json::to_value(changes.last().unwrap()).unwrap();
        assert_eq!(
            last,
            json!({"day": "2026-12-22", "part": "system", "known": false})
        );
        assert_eq!(changes.iter().filter(|c| c.known.is_some()).count(), 1);

        assert_eq!(desk.erase("lea", &one("/play")), 204);
        assert!(desk.history().play.is_empty());
        desk.sent(200, &lasting(json!({"refused": ["apps"]}), &["apps"]));
        // Refused, a section goes from the history too.
        assert!(desk.history().changes.iter().all(|c| c.part != "apps"));
        desk.at(2);
        let without = desk.sent(200, &document(json!({"uses": ["view"]})));
        assert!(without.get("history").is_none());
        assert_eq!(desk.store.history(&key("lea", CONSOLE)).unwrap(), None);
        let again = desk.sent(200, &lasting(json!({}), &[]));
        assert_eq!(again["history"]["since"], "2026-12-23");
    });
}

#[test]
fn what_is_too_old() {
    // L-5.10-34, L-5.10-36: a console silent for too long goes, unless its history has no limit on
    // both sides
    over_each_store(|store| {
        let desk = desk_with(store, |s| {
            s.days = 30;
            s.history_days = None;
        });
        desk.sent(201, &document(json!({})));
        let endless = document(json!({"uses": ["view", "history"], "history_days": null}));
        assert_eq!(desk.send_as("lea", OTHER, SHELF, &endless).status, 201);
        desk.at(29);
        assert_eq!(desk.items("lea").len(), 2);
        desk.at(31);
        assert_eq!(consoles(&desk.items("lea")), [OTHER]);
        // Nobody stopped it.
        assert_eq!(desk.store.ended(&key("lea", CONSOLE)).unwrap(), None);
        desk.set(|s| s.history_days = Some(10)); // the server's own goes down
        assert!(desk.kept().is_empty());
    });
}

#[test]
fn a_history_is_cut_to_the_shorter_of_both() {
    // L-5.10-36
    over_each_store(|store| {
        let desk = desk_with(store, |s| s.history_days = Some(100));
        desk.sent(201, &lasting(json!({}), &[]));
        desk.at(20);
        desk.sent(200, &lasting(json!({"apps": []}), &["play"]));
        assert_eq!(
            desk.entry()["history"],
            json!({"since": "2026-12-21", "days": 100})
        );
        desk.set(|s| s.history_days = Some(15));
        let held = desk.history();
        assert!(!held.changes.is_empty());
        assert!(held.changes.iter().all(|c| c.day == "2027-01-10"));
        assert!(held.play.is_empty());
        assert_eq!(
            desk.entry()["history"],
            json!({"since": "2026-12-26", "days": 15})
        );
        let five = json!({"uses": ["view", "history"], "history_days": 5, "apps": []});
        let entry = desk.sent(200, &document_without(five, &["play"]));
        assert_eq!(entry["history"], json!({"since": "2027-01-05", "days": 5}));
    });
}

/// More days than there were since 1970: nothing is that old.
#[test]
fn a_history_of_more_days_than_a_calendar_holds() {
    // L-5.10-15, L-5.10-36
    let desk = desk_with(memory(), |s| s.history_days = None);
    for days in [30_000_i64, 9_007_199_254_740_991] {
        let long = json!({"uses": ["view", "history"], "history_days": days});
        let answer = desk.send(&document(long));
        assert!(answer.status < 300, "{}", answer.json());
        assert_eq!(
            desk.entry()["history"],
            json!({"since": "2026-12-21", "days": days})
        );
    }
}

// The server's own pages.

#[test]
fn the_servers_own_pages_read_by_use() {
    // L-5.10-22, L-5.10-27: only what is in effect for that use
    over_each_store(|store| {
        let desk = desk(store);
        desk.sent(201, &document(json!({"uses": ["view", "downloads"]})));
        let counted = document(json!({"uses": ["statistics"]}));
        assert_eq!(desk.send_as("noa", OTHER, SHELF, &counted).status, 201);
        let records = desk.records();
        let users = |purpose: Option<&str>| -> Vec<String> {
            let found = records.entries(None, purpose).unwrap();
            found.into_iter().map(|e| e.key.user).collect()
        };
        assert_eq!(users(None), ["noa", "lea"]);
        assert_eq!(users(Some("view")), ["lea"]);
        assert_eq!(users(Some("downloads")), ["lea"]);
        let mine = key("lea", CONSOLE);
        let seen = records.document(&mine, Some("view")).unwrap().unwrap();
        assert_eq!(seen["system"], document(json!({}))["system"]);
        assert_eq!(records.document(&mine, Some("statistics")).unwrap(), None);
        assert_eq!(records.document(&key("lea", OTHER), None).unwrap(), None);
        assert_eq!(records.entry(&mine).unwrap().unwrap().device_id, "d_lea");
        assert!(records.stop_choice(&mine, "downloads").unwrap());
        records.stop(&mine).unwrap();
        records.stop_all("noa").unwrap();
        assert!(desk.kept().is_empty());
    });
}

/// A store whose disk is gone.
struct Broken;

#[rustfmt::skip]
impl TelemetryStore for Broken {
    fn entries(&self, _: Option<&str>) -> std::result::Result<Vec<StoredTelemetry>, StoreError> { Err("no disk".into()) }
    fn document(&self, _: &TelemetryKey) -> std::result::Result<Option<Map<String, Value>>, StoreError> { Err("no disk".into()) }
    fn history(&self, _: &TelemetryKey) -> std::result::Result<Option<TelemetryHistory>, StoreError> { Err("no disk".into()) }
    fn save(&self, _: StoredTelemetry, _: &Map<String, Value>, _: Option<&TelemetryHistory>) -> std::result::Result<StoredTelemetry, StoreError> { Err("no disk".into()) }
    fn drop(&self, _: &TelemetryKey, _: Option<&str>) -> std::result::Result<(), StoreError> { Err("no disk".into()) }
    fn ended(&self, _: &TelemetryKey) -> std::result::Result<Option<String>, StoreError> { Err("no disk".into()) }
    fn forget(&self, _: &str) -> std::result::Result<(), StoreError> { Err("no disk".into()) }
    fn rankings(&self) -> std::result::Result<Option<Map<String, Value>>, StoreError> { Err("no disk".into()) }
    fn keep_rankings(&self, _: Option<&Map<String, Value>>) -> std::result::Result<(), StoreError> { Err("no disk".into()) }
}

#[test]
fn a_store_that_fails_is_told_and_answers_500() {
    for uses in [&["view"][..], &[]] {
        let desk = desk_on(None, Arc::new(Broken), TelemetrySettings::new(uses));
        desk.get("lea", "/telemetry").is(500, "internal");
        desk.send(&document(json!({}))).is(500, "internal");
        assert_eq!(desk.erase("lea", ""), 500);
        assert_eq!(desk.erase("lea", &one("")), 500);
        assert_eq!(desk.erase("lea", &one("/view")), 500);
        // The rest stands.
        assert_eq!(desk.hello(Some("lea"))["features"]["telemetry"], 1);
        let out = desk.raw(
            Some("lea"),
            "DELETE",
            "/account/devices/current",
            None,
            None,
        );
        assert_eq!(out.status, 204);
        let told = desk.errors.lock().unwrap();
        assert!(
            !told.is_empty() && told.iter().all(|e| e == "no disk"),
            "{told:?}"
        );
    }
}

// The file.

#[cfg(feature = "sqlite")]
mod sqlite {
    use std::path::PathBuf;

    use lantern_protocol::server::SqliteTelemetry;

    use super::*;

    /// A folder of the test's own, erased with it.
    pub struct Folder(PathBuf);

    impl Folder {
        pub fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let path = std::env::temp_dir().join(format!(
                "lantern-telemetry-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        pub fn store(&self) -> Store {
            Arc::new(SqliteTelemetry::open(self.0.join("telemetry.sqlite3")).unwrap())
        }

        /// Whether the file or its log holds this text (`-shm`, the index of the log, holds no
        /// content, and Windows does not read it while it is locked).
        fn holds(&self, text: &str) -> bool {
            std::fs::read_dir(&self.0)
                .unwrap()
                .map(|file| file.unwrap().path())
                .filter(|path| !path.to_string_lossy().ends_with("-shm"))
                .any(|path| {
                    let bytes = std::fs::read(path).unwrap();
                    bytes.windows(text.len()).any(|w| w == text.as_bytes())
                })
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_file_survives_a_restart() {
        let folder = Folder::new();
        let before = {
            let desk = desk(folder.store());
            desk.sent(201, &lasting(json!({}), &[]));
            let doc = document(json!({}));
            assert_eq!(desk.send_as("lea", OTHER, SHELF, &doc).status, 201);
            assert_eq!(desk.erase("lea", &format!("/{OTHER}/{SHELF}")), 204);
            desk.everything()
        };
        let desk = desk(folder.store());
        assert_eq!(desk.everything(), before);
        let ended = desk.store.ended(&key("lea", OTHER)).unwrap();
        assert_eq!(ended.as_deref(), Some(FIRST));
        // An order given once is never given again.
        let doc = document(json!({"consent": SECOND}));
        assert_eq!(desk.send_as("lea", OTHER, SHELF, &doc).status, 201);
        assert_eq!(desk.kept().last().unwrap().seq, 3);
    }

    #[test]
    fn what_is_erased_leaves_the_file() {
        // L-5.10-29: from its pages and from its log
        let folder = Folder::new();
        let desk = desk(folder.store());
        let marked = json!({"system": {"version": "marker-of-this-console"}});
        desk.sent(201, &lasting(marked, &[]));
        assert!(folder.holds("marker-of-this-console"));
        assert_eq!(desk.erase("lea", &one("/system")), 204);
        assert!(!folder.holds("marker-of-this-console"));
        assert!(folder.holds(GAME));
        assert_eq!(desk.erase("lea", ""), 204);
        assert!(!folder.holds(GAME));
    }
}

// This crate's client against this crate's server.

#[derive(Clone)]
struct InMemory {
    server: Arc<Server>,
    /// What left: the method, the path and the body of each request.
    sent: Arc<Mutex<Vec<(String, String, String)>>>,
}

impl Transport for InMemory {
    fn send(&self, request: &ClientRequest, _timeout: Duration) -> Result<Response> {
        let url = url::Url::parse(&request.url).unwrap();
        let mut headers = Headers::new();
        for (name, value) in request.headers.iter() {
            headers.add(name, value);
        }
        headers.set("Host", url.host_str().unwrap());
        self.sent.lock().unwrap().push((
            request.method.clone(),
            url.path().to_owned(),
            String::from_utf8(request.body.clone()).unwrap(),
        ));
        let reply = self.server.handle(&Request {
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

fn client_of(desk: &Desk, platform: Option<&str>) -> (Client<InMemory>, InMemory) {
    let mut options = ClientOptions::new(Arc::new(Counter));
    options.platform = platform.map(str::to_owned);
    let transport = InMemory {
        server: Arc::clone(&desk.server),
        sent: Arc::default(),
    };
    let mut client = Client::new("https://shelf.example.org", transport.clone(), options).unwrap();
    client.set_token(Some("lea"), None).unwrap();
    (client, transport)
}

fn app() -> ClientApp {
    ClientApp::new("ExampleShelf", "2.7.0")
}

fn readings() -> Readings {
    let mut system = TelemetrySystem::default();
    system.model = Some("switch-oled".to_owned());
    let play: TelemetryPlay = serde_json::from_value(document(json!({}))["play"].clone()).unwrap();
    Readings {
        system: Some(system),
        apps: Some(Vec::new()),
        homebrew: None,
        play: Some(play),
        transfers: None,
    }
}

fn is_problem<T>(found: Result<T>, kind: ProblemKind) -> bool {
    matches!(found, Err(Error::Problem(p)) if p.kind == kind)
}

#[test]
fn the_client_and_the_server_agree() {
    // L-5.10-11, L-5.10-12, L-5.10-16, L-5.10-32
    let desk = desk(memory());
    let (mut c, _) = client_of(&desk, Some("switch"));
    let first = c.plan_telemetry(None).unwrap();
    let ask = first.ask.as_ref().unwrap();
    assert_eq!((ask.sections.len(), ask.uses.len()), (5, 6));
    assert_eq!(ask.history_days, Some(365));
    let agreed = first.answered(&SECTIONS, &USES, &Counter).unwrap();
    let plan = c.plan_telemetry(Some(&agreed)).unwrap();
    let made = made_of(&plan, &app(), readings()).unwrap().unwrap();
    let entry = c
        .send_telemetry(CONSOLE, SHELF, &made, &agreed, None)
        .unwrap();
    assert_eq!(entry.sections, ["system", "apps", "play"]);
    assert_eq!(entry.history.unwrap().days, Some(365));
    c.send_telemetry(OTHER, SHELF, &made, &agreed, Some("switch"))
        .unwrap();
    let page = AdminList {
        page_size: Some(1),
        ..AdminList::default()
    };
    let all = c.all_telemetry(&page).unwrap();
    let all: Vec<&str> = all.iter().map(|e| e.console.as_str()).collect();
    assert_eq!(all, [OTHER, CONSOLE]);
    assert_eq!(c.telemetry(&page).unwrap().total, Some(2));
    assert_eq!(c.account().unwrap().totals.telemetry, Some(2));
    let kept = c
        .telemetry_entry(CONSOLE, SHELF)
        .unwrap()
        .telemetry
        .unwrap();
    let week = minutes_played(&kept, GAME, "2026-W51");
    assert_eq!((week.minutes, week.whole), (Some(340), true));

    c.stop_telemetry(CONSOLE, SHELF, Some("play")).unwrap();
    let agreed = agreed.taking(&c.telemetry_entry(CONSOLE, SHELF).unwrap());
    assert_eq!(agreed.sections, ["system", "apps", "homebrew", "transfers"]);
    let plan = c.plan_telemetry(Some(&agreed)).unwrap();
    assert_eq!(plan.ask, None);
    let made = made_of(&plan, &app(), readings()).unwrap().unwrap();
    assert_eq!(made.play, None);
    assert_eq!(made.refused, Some(words(&["play"])));
    c.send_telemetry(CONSOLE, SHELF, &made, &agreed, None)
        .unwrap();
    c.stop_telemetry(CONSOLE, SHELF, None).unwrap();
    let again = c.send_telemetry(CONSOLE, SHELF, &made, &agreed, None);
    assert!(is_problem(again, ProblemKind::Gone));
    let none = c.telemetry_entry(CONSOLE, SHELF);
    assert!(is_problem(none, ProblemKind::NotFound));
    let none = c.stop_telemetry(CONSOLE, SHELF, Some("view"));
    assert!(is_problem(none, ProblemKind::NotFound));
    c.stop_all_telemetry().unwrap();
    assert!(c.telemetry(&page).unwrap().items.is_empty());
}

#[test]
fn nothing_leaves_when_it_should_not() {
    // L-5.10-4, L-5.10-6: where the server does not announce it, or beyond what was agreed to
    let desk = desk_with(memory(), |s| {
        s.sections = words(&["system", "apps"]);
        s.uses = words(&["view", "messages", "history"]);
        s.history_days = Some(30);
        s.size = 1 << 16;
    });
    let (mut c, transport) = client_of(&desk, Some("switch"));
    let first = c.plan_telemetry(None).unwrap();
    let agreed = first
        .answered(&["system"], &["view", "history"], &Counter)
        .unwrap();
    let plan = c.plan_telemetry(Some(&agreed)).unwrap();
    let made = made_of(&plan, &app(), readings()).unwrap().unwrap();
    let mut other = agreed.clone();
    other.consent = Some(SECOND.to_owned());
    let mut shorter = agreed.clone();
    shorter.history_days = Some(7);
    for refused in [
        first.agreed.clone(),
        agreed.ended(),
        agreed.without(&["view"]),
        agreed.without(&["system"]),
        agreed.without(&["history"]),
        other,
        shorter,
    ] {
        let sent = c.send_telemetry(CONSOLE, SHELF, &made, &refused, None);
        assert!(matches!(sent, Err(Error::Document { .. })), "{refused:?}");
    }
    let beyond: [fn(&mut Telemetry); 4] = [
        |t| t.uses = words(&["view", "messages"]),
        |t| (t.apps, t.refused) = (Some(Vec::new()), None),
        |t| t.play = readings().play,
        |t| t.history_days = Some(None),
    ];
    for change in beyond {
        let mut more = made.clone();
        change(&mut more);
        let sent = c.send_telemetry(CONSOLE, SHELF, &more, &agreed, None);
        assert!(matches!(sent, Err(Error::Document { .. })), "{more:?}");
    }
    let all = first
        .answered(&["system", "apps"], &["view"], &Counter)
        .unwrap();
    let plan = c.plan_telemetry(Some(&all)).unwrap();
    let many = (0..900).map(|n| {
        let mut app = TelemetryApp::default();
        (app.title_id, app.app_id) = (GAME.to_owned(), format!("{n:016}"));
        app.r#type = "dlc".to_owned();
        app
    });
    let big = Readings {
        apps: Some(many.collect()),
        ..Readings::default()
    };
    let big = made_of(&plan, &app(), big).unwrap().unwrap();
    let sent = c.send_telemetry(CONSOLE, SHELF, &big, &all, None);
    assert!(
        sent.unwrap_err()
            .to_string()
            .contains("65536 bytes at most")
    );
    let (mut unnamed, silent) = client_of(&desk, None);
    let sent = unnamed.send_telemetry(CONSOLE, SHELF, &made, &agreed, None);
    assert!(sent.unwrap_err().to_string().contains("needs a platform"));
    assert!(silent.sent.lock().unwrap().is_empty());

    desk.set(|s| s.uses.clear());
    let (mut off, _) = client_of(&desk, Some("switch"));
    let plan = off.plan_telemetry(Some(&agreed)).unwrap();
    assert_eq!((plan.ask, plan.send), (None, None));
    let sent = off.send_telemetry(CONSOLE, SHELF, &made, &agreed, None);
    assert!(
        sent.unwrap_err()
            .to_string()
            .contains("no telemetry leaves")
    );

    // Names that are not.
    assert!(c.telemetry_entry("short", SHELF).is_err());
    assert!(c.stop_telemetry(CONSOLE, "shelf", None).is_err());
    assert!(c.stop_telemetry(CONSOLE, SHELF, Some("all")).is_err());
    let left = transport.sent.lock().unwrap();
    assert!(
        left.iter()
            .all(|(_, path, _)| path == "/.well-known/lantern")
    );
}

#[test]
fn what_leaves_is_the_document_alone() {
    // L-5.10-18: a field the specification does not define goes no further than the app
    let desk = desk(memory());
    let (mut c, transport) = client_of(&desk, Some("switch"));
    let first = c.plan_telemetry(None).unwrap();
    let agreed = first.answered(&["system"], &["view"], &Counter).unwrap();
    let plan = c.plan_telemetry(Some(&agreed)).unwrap();
    let mut made = made_of(&plan, &app(), readings()).unwrap().unwrap();
    made.extra.insert("user".to_owned(), "Mira".into());
    let system = made.system.as_mut().unwrap();
    system.extra.insert("serial".to_owned(), "fictional".into());
    c.send_telemetry(CONSOLE, SHELF, &made, &agreed, None)
        .unwrap();
    let left = transport.sent.lock().unwrap();
    let (method, _, body) = left.last().unwrap();
    assert_eq!(method, "PUT");
    assert!(body.contains("switch-oled"));
    assert!(!body.contains("Mira") && !body.contains("fictional"));
}
