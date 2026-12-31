//! What a server asks for (SPEC.md § 5.10) and where a pairing stands (§ 5.2),
//! on the server's side: the specification's vectors, `asks` in the handshake,
//! a pairing without what is required, a device held to it, the answers while
//! a code waits; then this crate's client against this crate's server.

#![cfg(feature = "server")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]

mod common;

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::demo;
use lantern_protocol::asks::{PairingStage, Why, pairing_plan_of};
use lantern_protocol::client::{Client, ClientOptions, Entropy};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::server::{
    AccountInfo, AppBackupsMode, Approver, Auth, Body, GRACE, MemoryAccounts, MemoryAppBackups,
    MemorySaves, MemoryTelemetry, MemoryTokens, Options, Request, SaveOptions, Server,
    ServiceLevel, ServiceLevels, StoredTelemetry, TelemetryKey, TelemetrySettings, TokenRecord,
    Tokens, chosen, held, lacking, meets, token_hash,
};
use lantern_protocol::telemetry::{SECTIONS, USES};
use lantern_protocol::transport::{Headers, Request as ClientRequest, Response, Transport};
use serde_json::{Value, json};

const DAY: i64 = 86_400;
/// 2026-12-21T09:30:12Z, a Monday.
const MONDAY: i64 = 1_797_845_412;
/// 2027-01-12T00:00:00Z.
const HELD_FROM: i64 = 1_799_712_000;
const V1: &str = "/api/lantern/v1";
const SHELF: &str = "org.example.exampleshelf";
const CONSOLE: &str = "k7Xc2Rj9TqLw4VbZs81NfA";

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

fn words(of: &[&str]) -> Vec<String> {
    of.iter().map(|w| (*w).to_owned()).collect()
}

fn list(value: &Value) -> Option<Vec<&str>> {
    let items = value.as_array()?;
    Some(items.iter().map(|w| w.as_str().unwrap()).collect())
}

fn cases(name: &str) -> Vec<Value> {
    let path = format!("{}/../spec/vectors/asks.json", env!("CARGO_MANIFEST_DIR"));
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    file[name].as_array().unwrap().clone()
}

/// A time of the vectors, `2026-12-20T10:00:00Z`, in Unix seconds.
fn when(text: &Value) -> Option<i64> {
    let text = text.as_str()?;
    let number = |from: usize, to: usize| text[from..to].parse::<i64>().unwrap();
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    // Days since 1970-01-01 (Howard Hinnant's days_from_civil).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    Some(days * DAY + number(11, 13) * 3600 + number(14, 16) * 60 + number(17, 19))
}

// The vectors.

// L-5.10-73, L-5.10-74.
#[test]
fn what_a_pairing_request_lacks() {
    let all = cases("requests");
    assert_eq!(all.len(), 6);
    for case in all {
        let name = case["name"].as_str().unwrap();
        let required = list(&case["required"]).unwrap();
        let agreed = list(&case["agreed"]);
        let lacks = lacking(&required, agreed.as_deref());
        assert_eq!(json!(lacks), case["lacks"], "{name}");
        assert_eq!(
            if lacks.is_empty() { 200 } else { 403 },
            case["status"].as_i64().unwrap(),
            "{name}"
        );
    }
}

// L-5.10-75, L-5.10-77, L-5.10-82, L-5.10-83.
#[test]
fn whether_a_device_meets_what_is_required_and_is_held() {
    let all = cases("devices");
    assert_eq!(all.len(), 11);
    for case in all {
        let name = case["name"].as_str().unwrap();
        let required = list(&case["required"]).unwrap();
        let entries: Vec<StoredTelemetry> = case["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                let key = TelemetryKey::new("lea", CONSOLE, SHELF);
                let mut entry = StoredTelemetry::new(key, "switch", "consent", 0);
                entry.uses = words(&list(&e["uses"]).unwrap());
                entry.refused = words(&list(&e["refused"]).unwrap());
                entry.stopped = words(&list(&e["stopped"]).unwrap());
                entry
            })
            .collect();
        assert_eq!(meets(&required, &entries), case["meets"], "{name}");
        let found = held(
            &required,
            &entries,
            when(&case["paired"]).unwrap(),
            when(&case["now"]).unwrap(),
            when(&case["held_from"]),
            case["account"].as_bool().unwrap(),
        );
        assert_eq!(found, case["held"], "{name}");
    }
    assert_eq!(when(&json!("2027-01-12T00:00:00Z")), Some(HELD_FROM));
    assert_eq!(GRACE, DAY);
}

// The server.

struct Answer {
    status: u16,
    headers: Headers,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn is(&self, status: u16, code: &str) -> Value {
        let body = self.json();
        assert_eq!(
            (self.status, body["code"].as_str()),
            (status, Some(code)),
            "{body}"
        );
        body
    }
}

/// Who is signed in on the approval page: the test says.
struct SignedIn(Mutex<Option<String>>);
impl Approver for SignedIn {
    fn account(&self, _: &Request) -> Option<String> {
        self.0.lock().unwrap().clone()
    }
}

/// A server with `lea` (two consoles, and one without the scope `account`) and
/// `noa`, an administrator, all paired on MONDAY; its clock in the test's hands.
struct Shelf {
    server: Arc<Server>,
    clock: Arc<AtomicI64>,
    signed_in: Arc<SignedIn>,
}

fn requiring(settings: &mut TelemetrySettings) {
    settings.uses = words(&["view", "statistics", "history"]);
    settings.required = words(&["system", "view"]);
    settings.proposed = words(&["play", "statistics"]);
}

fn shelf(tune: impl FnOnce(&mut TelemetrySettings)) -> Shelf {
    shelf_with(tune, |_| {})
}

fn shelf_with(tune: impl FnOnce(&mut TelemetrySettings), more: impl FnOnce(&mut Options)) -> Shelf {
    let accounts = Arc::new(MemoryAccounts::new());
    let tokens = Arc::new(MemoryTokens::new());
    let all = [
        "library",
        "titles",
        "account",
        "admin",
        "saves",
        "app_backups",
    ];
    for user in ["lea", "noa"] {
        accounts.insert(AccountInfo::new(user, &all));
    }
    let devices = [
        ("lea", "lea", &["library", "titles", "account"][..]),
        ("lea", "lea-2", &["library", "account"]),
        ("lea", "deck", &["library"]),
        ("lea", "lea-saves", &["library", "saves"]),
        ("noa", "noa", &["library", "account", "admin"]),
    ];
    for (user, device, scopes) in devices {
        let record = TokenRecord::new(&format!("d_{device}"), user, device, words(scopes), MONDAY);
        tokens.insert(&token_hash(device), record).unwrap();
    }
    let signed_in = Arc::new(SignedIn(Mutex::new(None)));
    let clock = Arc::new(AtomicI64::new(MONDAY));
    let mut auth =
        Auth::new(Arc::clone(&accounts) as _, tokens, Arc::new(Counter)).with_admin(accounts);
    auth.approver = Some(Arc::clone(&signed_in) as _);
    auth.pair_rate = (1000, 60);
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    demo::BASE.clone_into(&mut options.base);
    options.auth = Some(auth);
    options.telemetry = Some(Arc::new(MemoryTelemetry::new()));
    let mut settings = TelemetrySettings::new(&["view", "statistics"]);
    tune(&mut settings);
    options.telemetry_settings = settings;
    let at = Arc::clone(&clock);
    options.clock = Arc::new(move || at.load(Ordering::SeqCst));
    more(&mut options);
    let library = demo::library(Arc::new(Counter)).unwrap();
    Shelf {
        server: Arc::new(Server::new(Arc::new(library), options).unwrap()),
        clock,
        signed_in,
    }
}

impl Shelf {
    fn raw(&self, who: Option<&str>, method: &str, path: &str, body: Option<&[u8]>) -> Answer {
        let full = if path.starts_with("/.well") || path == "/pair" || path.starts_with("/pair?") {
            path.to_owned()
        } else {
            format!("{V1}{path}")
        };
        let (path, query) = full.split_once('?').unwrap_or((&full, ""));
        let mut headers = Headers::new();
        headers.set("Host", "shelf.example.org");
        headers.set("Lantern-Platform", "switch");
        if let Some(who) = who {
            headers.set("Authorization", format!("Bearer {who}"));
        }
        if let Some(body) = body {
            let form = body.first() != Some(&b'{');
            let kind = if form {
                "application/x-www-form-urlencoded"
            } else {
                "application/json"
            };
            headers.set("Content-Type", kind);
        }
        let reply = self.server.handle(&Request {
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers,
            body: body.map(<[u8]>::to_vec).unwrap_or_default(),
            secure: true,
            remote: Some("192.0.2.7".parse().unwrap()),
        });
        Answer {
            status: reply.status,
            headers: reply.headers.clone(),
            body: reply.into_bytes().unwrap(),
        }
    }

    fn get(&self, who: &str, path: &str) -> Answer {
        self.raw(Some(who), "GET", path, None)
    }

    fn hello(&self, who: Option<&str>) -> Value {
        self.raw(who, "GET", "/.well-known/lantern", None).json()
    }

    /// A pairing request with these fields more.
    #[allow(clippy::needless_pass_by_value)]
    fn ask(&self, more: Value) -> Answer {
        let mut body = json!({"schema": 1, "device": "Deck", "scopes": ["library"]});
        for (field, value) in more.as_object().unwrap() {
            body[field] = value.clone();
        }
        self.raw(None, "POST", "/pairing", Some(body.to_string().as_bytes()))
    }

    /// The poll address of a new pairing, under the base.
    fn started(&self) -> String {
        let answer = self.ask(json!({}));
        assert_eq!(answer.status, 200, "{}", answer.json());
        let poll = answer.json()["poll"].as_str().unwrap().to_owned();
        poll.strip_prefix(V1).unwrap().to_owned()
    }

    fn poll(&self, path: &str) -> Answer {
        self.raw(None, "GET", path, None)
    }

    /// Sends lea's telemetry, with these uses and these sections refused.
    fn send(&self, uses: &[&str], refused: &[&str], consent: &str) -> u16 {
        let mut doc = json!({
            "schema": 1,
            "consent": consent.repeat(22),
            "uses": uses,
            "refused": refused,
            "app": {"name": "ExampleShelf", "version": "2.7.0"},
        });
        if !refused.contains(&"system") {
            doc["system"] = json!({"model": "switch-oled", "version": "23.0.1"});
        }
        let path = format!("/telemetry/{CONSOLE}/{SHELF}");
        let answer = self.raw(Some("lea"), "PUT", &path, Some(doc.to_string().as_bytes()));
        assert!(matches!(answer.status, 200 | 201), "{}", answer.json());
        answer.status
    }

    fn held(&self, user: Option<&str>) -> Vec<String> {
        let found = self.server.held_devices(user).unwrap();
        let mut names: Vec<String> = found.into_iter().map(|d| d.device).collect();
        names.sort();
        names
    }

    fn pass(&self, seconds: i64) {
        self.clock.fetch_add(seconds, Ordering::SeqCst);
    }
}

// L-5.10-67: no `asks` by default, and a pairing as before.
#[test]
fn nothing_is_proposed_nor_required_until_the_owner_says_so() {
    let s = shelf(|_| {});
    assert!(s.hello(Some("lea")).get("asks").is_none());
    assert!(s.hello(None).get("asks").is_none());
    assert!(s.server.asks().is_none());
    let settings = TelemetrySettings::default();
    assert!(settings.required.is_empty() && settings.proposed.is_empty());
    assert_eq!(settings.held_from, None);
    assert_eq!(s.ask(json!({})).status, 200);
    s.pass(400 * DAY);
    assert_eq!(s.get("lea", "/apps").status, 200);
    assert!(s.held(None).is_empty());
}

// L-4.2-19, L-5.10-65, L-5.10-66: before any token, with what an account reads in `telemetry` and `limits`.
#[test]
fn asks_is_the_same_for_every_caller() {
    let s = shelf(|settings| {
        requiring(settings);
        settings.held_from = Some(HELD_FROM);
        settings.history_days = Some(365);
    });
    let (account, nobody, without) = (s.hello(Some("lea")), s.hello(None), s.hello(Some("deck")));
    assert_eq!(account["asks"], nobody["asks"]);
    assert_eq!(account["asks"], without["asks"]);
    assert_eq!(
        account["asks"]["telemetry"],
        json!({
            "sections": account["telemetry"]["sections"],
            "uses": ["view", "statistics", "history"],
            "required": ["system", "view"],
            "proposed": ["play", "statistics"],
            "history_days": account["limits"]["telemetry_history_days"],
            "held_from": "2027-01-12T00:00:00Z",
        })
    );
    assert_eq!(account["limits"]["telemetry_history_days"], 365);
    // What a token alone reads stays its own (L-5.10-1).
    assert!(nobody.get("telemetry").is_none());
    assert_eq!(json!(s.server.asks()), account["asks"]);
    let ranked = shelf(|settings| {
        settings.uses = words(&USES);
        settings.required = words(&["rankings", "play"]);
        settings.history_days = None;
        settings.rankings_accounts = 3;
    });
    let said = ranked.hello(None)["asks"]["telemetry"].clone();
    assert_eq!(said["rankings_accounts"], 3);
    assert_eq!(said["required"], json!(["play", "rankings"]));
    // Absent as it is in limits: no limit.
    assert!(said.get("history_days").is_none());
    // Changed while it runs, and dropped with the last choice.
    let records = ranked.server.telemetry().unwrap();
    let mut settings = records.settings();
    settings.required.clear();
    records.set_settings(settings).unwrap();
    assert!(ranked.hello(None).get("asks").is_none());
}

// L-5.10-68, and the rest of what an owner may not set.
#[test]
fn choices_that_do_not_stand() {
    type Tune = fn(&mut TelemetrySettings);
    let bad: [(&str, Tune); 5] = [
        // One of view, statistics, messages and rankings at least.
        ("no main use", |s| s.required = words(&["system"])),
        // A use the server does not make.
        ("not offered", |s| s.required = words(&["view", "messages"])),
        ("in both", |s| {
            s.required = words(&["view"]);
            s.proposed = words(&["view"]);
        }),
        ("unknown", |s| s.proposed = words(&["weather"])),
        // Telemetry off.
        ("off", |s| {
            s.required = words(&["view"]);
            s.uses.clear();
        }),
    ];
    for (name, tune) in bad {
        let mut settings = TelemetrySettings::new(&["view", "statistics"]);
        tune(&mut settings);
        let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
        options.auth = Some(Auth::new(
            Arc::new(MemoryAccounts::new()),
            Arc::new(MemoryTokens::new()),
            Arc::new(Counter),
        ));
        options.telemetry = Some(Arc::new(MemoryTelemetry::new()));
        options.telemetry_settings = settings.clone();
        let library = demo::library(Arc::new(Counter)).unwrap();
        let Err(error) = Server::new(Arc::new(library), options) else {
            panic!("{name}: a server was made");
        };
        assert!(error.to_string().contains("telemetry"), "{name}: {error}");
        // Nor while it runs, and nothing changes then.
        let s = shelf(requiring);
        let records = s.server.telemetry().unwrap();
        assert!(records.set_settings(settings).is_err(), "{name}");
        assert_eq!(records.settings().required, ["system", "view"], "{name}");
    }
    let found = chosen(&["view", "play"], &["system"], &SECTIONS, &["view"]).unwrap();
    assert_eq!(found, (words(&["play", "view"]), words(&["system"])));
}

// L-5.10-73, L-5.10-74: `403` `agreement_required` with `asks` and no code, an invitation's too, and not spent;
// never for a section.
#[test]
fn a_pairing_without_what_is_required() {
    let s = shelf(requiring);
    let invitation = json!({"schema": 1, "user": "lea", "scopes": ["library"],
                            "expires": "2026-12-23T09:30:12Z", "devices": 1});
    let made = s.raw(
        Some("noa"),
        "POST",
        "/admin/invitations",
        Some(invitation.to_string().as_bytes()),
    );
    assert_eq!(made.status, 201, "{}", made.json());
    let code = made.json()["code"].clone();
    let asked = [
        json!({}),
        json!({"agreed": []}),
        json!({"agreed": ["system"]}),
        json!({"agreed": ["system"], "invitation": code}),
    ];
    for fields in asked {
        let problem = s.ask(fields).is(403, "agreement_required");
        assert_eq!(problem["asks"], s.hello(None)["asks"]);
        assert!(problem["detail"].as_str().unwrap().contains("update"));
        assert_eq!(problem["title"], "Agreement required");
    }
    assert!(s.server.pairings().is_empty());
    // Before an invitation is spent.
    let left = s.get("noa", "/admin/invitations").json();
    assert_eq!(
        (left["total"].as_i64(), left["items"][0]["used"].as_i64()),
        (Some(1), Some(0))
    );
    for bad in [
        json!("view"),
        json!([1]),
        json!(["view", "view"]),
        json!(["View"]),
        json!(null),
    ] {
        s.ask(json!({ "agreed": bad })).is(400, "bad_request");
    }
    // Without the section, which the app may not read.
    assert_eq!(s.ask(json!({"agreed": ["view"]})).status, 200);
    let more = s.ask(json!({"agreed": ["view", "system", "play", "weather"]}));
    assert_eq!(more.status, 200);
    // What is required of it, in the text's order.
    let mut waiting: Vec<Vec<String>> = s.server.pairings().into_iter().map(|p| p.agreed).collect();
    waiting.sort();
    assert_eq!(waiting, [words(&["system", "view"]), words(&["view"])]);
    let listed = s.get("noa", "/admin/pairings").json();
    let mut agreed: Vec<Value> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["agreed"].clone())
        .collect();
    agreed.sort_by_key(Value::to_string);
    assert_eq!(agreed, [json!(["system", "view"]), json!(["view"])]);
    // The approval page shows it to whoever approves.
    let shown = more.json()["code"].as_str().unwrap().to_owned();
    let page = s.raw(None, "GET", &format!("/pair?code={shown}"), None);
    let page = String::from_utf8(page.body).unwrap();
    assert!(
        page.contains("agreed to share what this server requires: system, view."),
        "{page}"
    );
    let redeemed = s.ask(json!({"agreed": ["view"], "invitation": code}));
    assert_eq!(redeemed.status, 200, "{}", redeemed.json());
    assert_eq!(s.get("noa", "/admin/invitations").json()["total"], 0);
    // A server that requires nothing takes `agreed`, and keeps nothing of it.
    let plain = shelf(|_| {});
    assert_eq!(plain.ask(json!({"agreed": ["view"]})).status, 200);
    assert!(plain.server.pairings()[0].agreed.is_empty());
    assert!(
        plain.get("noa", "/admin/pairings").json()["items"][0]
            .get("agreed")
            .is_none()
    );
}

// L-5.10-75, L-5.10-76: `403` everywhere but on the handshake, the account's routes and telemetry, and as before
// from the moment it meets it again; nothing is erased nor revoked.
#[test]
fn a_device_is_held_to_what_is_required() {
    let s = shelf(requiring);
    // Paired today: a day is given.
    assert_eq!(s.get("lea", "/apps").status, 200);
    assert!(s.held(None).is_empty());
    // An entry, without the use `view`.
    assert_eq!(s.send(&["statistics"], &[], "b"), 201);
    let problem = s.get("lea", "/apps").is(403, "agreement_required");
    assert_eq!(problem["asks"], s.hello(Some("lea"))["asks"]);
    assert_eq!(s.held(None), ["lea"]);
    assert_eq!(s.held(Some("lea")), ["lea"]);
    assert!(s.held(Some("noa")).is_empty());
    s.get("lea", "/titles").is(403, "agreement_required");
    s.get("lea", "/files/f_unknown")
        .is(403, "agreement_required");
    // This device alone.
    assert_eq!(s.get("lea-2", "/apps").status, 200);
    assert_eq!(s.get("noa", "/apps").status, 200);
    for path in [
        "/account",
        "/account/devices",
        "/account/activity",
        "/telemetry",
    ] {
        assert_eq!(s.get("lea", path).status, 200, "{path}");
    }
    let hello = s.hello(Some("lea"));
    assert_eq!(hello["account"]["state"], "active");
    assert_eq!(
        s.get("lea", "/telemetry").json()["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // Agreed again.
    assert_eq!(s.send(&["view", "statistics"], &[], "c"), 200);
    assert_eq!(s.get("lea", "/apps").status, 200);
    assert!(s.held(None).is_empty());
    // A required section refused.
    s.send(&["view"], &["system"], "d");
    s.get("lea", "/apps").is(403, "agreement_required");
    // Nothing sent, within a day of pairing.
    assert_eq!(s.raw(Some("lea"), "DELETE", "/telemetry", None).status, 204);
    assert_eq!(s.get("lea", "/apps").status, 200);
    // Signing out is never held.
    s.send(&["statistics"], &[], "e");
    s.get("lea", "/apps").is(403, "agreement_required");
    assert_eq!(
        s.raw(Some("lea"), "DELETE", "/account/devices/current", None)
            .status,
        204
    );
}

// L-5.10-77, L-5.10-82, L-5.10-83.
#[test]
fn who_is_never_held() {
    let s = shelf(requiring);
    s.pass(DAY - 1);
    assert_eq!(s.get("lea", "/apps").status, 200);
    // Long after every pairing, with no entry.
    s.pass(400 * DAY);
    s.get("lea", "/apps").is(403, "agreement_required");
    // A token without the scope `account` can send no entry.
    assert_eq!(s.get("deck", "/apps").status, 200);
    assert_eq!(s.held(None), ["lea", "lea-2", "noa"]);
    // Pairing is never held, nor the handshake.
    assert_eq!(s.ask(json!({"agreed": ["system", "view"]})).status, 200);
    assert_eq!(
        s.raw(Some("lea"), "GET", "/.well-known/lantern", None)
            .status,
        200
    );
    // Paired before, and that time has not come.
    let later = shelf(|settings| {
        requiring(settings);
        settings.held_from = Some(MONDAY + 1000 * DAY);
    });
    later.pass(400 * DAY);
    assert_eq!(later.get("lea", "/apps").status, 200);
    assert!(later.held(None).is_empty());
    later.pass(601 * DAY);
    later.get("lea", "/apps").is(403, "agreement_required");
    // What is only proposed holds no one.
    let proposing = shelf(|settings| {
        requiring(settings);
        settings.required.clear();
    });
    proposing.pass(400 * DAY);
    assert_eq!(proposing.get("lea", "/apps").status, 200);
    assert!(proposing.held(None).is_empty());
    // A choice that is required no more holds no one from that moment.
    let records = s.server.telemetry().unwrap();
    let mut settings = records.settings();
    settings.required.clear();
    records.set_settings(settings).unwrap();
    assert_eq!(s.get("lea", "/apps").status, 200);
}

// The server: where a pairing stands.

// L-5.2-19: `waiting`, then `seen` once someone gave the code, and the seconds left; nothing of who.
#[test]
fn a_poll_says_where_the_pairing_stands() {
    let s = shelf(|_| {});
    let path = s.started();
    let answer = s.poll(&path);
    assert_eq!(answer.status, 202);
    assert_eq!(answer.headers.get("Cache-Control"), Some("no-store"));
    assert_eq!(
        answer.json(),
        json!({"schema": 1, "state": "waiting", "expires": 600})
    );
    s.pass(30);
    let waiting = s.server.pairings();
    assert_eq!((waiting[0].left, waiting[0].seen), (570, false));
    assert!(s.server.pairing_seen(&waiting[0].id));
    assert!(!s.server.pairing_seen("pr_unknown"));
    assert!(s.server.pairings()[0].seen);
    assert_eq!(
        s.poll(&path).json(),
        json!({"schema": 1, "state": "seen", "expires": 570})
    );
    s.pass(10);
    s.server
        .approve_pairing(&waiting[0].id, "lea", None, None)
        .unwrap();
    let collected = s.poll(&path);
    assert_eq!(collected.status, 200);
    assert!(collected.json()["token"].is_string());
    s.pass(5);
    // Collected: the server says nothing.
    let gone = s.poll(&path).is(410, "gone");
    assert!(gone.get("pairing").is_none());
}

// The server's own page: who opens it signed in gave the code; who is not did not.
#[test]
fn the_approval_page_says_that_someone_gave_the_code() {
    let s = shelf(|_| {});
    let path = s.started();
    let code = s.server.pairings()[0].code.clone();
    let page = s.raw(None, "GET", &format!("/pair?code={code}"), None);
    assert_eq!(page.status, 200);
    assert!(
        String::from_utf8(page.body)
            .unwrap()
            .contains("<dt>Time left</dt><dd>600 seconds</dd>")
    );
    assert_eq!(s.poll(&path).json()["state"], "waiting");
    *s.signed_in.0.lock().unwrap() = Some("lea".to_owned());
    s.pass(10);
    assert_eq!(s.raw(None, "GET", "/pair", None).status, 200);
    assert_eq!(s.poll(&path).json()["state"], "waiting");
    s.pass(10);
    assert_eq!(
        s.raw(None, "GET", &format!("/pair?code={code}"), None)
            .status,
        200
    );
    assert_eq!(
        s.poll(&path).json(),
        json!({"schema": 1, "state": "seen", "expires": 580})
    );
}

// L-5.2-20: `refused` or `expired` for as long as the server remembers, then nothing.
#[test]
fn a_410_says_how_the_pairing_ended() {
    let s = shelf(|_| {});
    let start = || {
        let path = s.started();
        let newest = s.server.pairings().into_iter().map(|p| p.id);
        (path, newest)
    };
    let mut known: Vec<String> = Vec::new();
    let mut next = || {
        let (path, ids) = start();
        let id = ids.into_iter().find(|id| !known.contains(id)).unwrap();
        known.push(id.clone());
        (path, id)
    };
    let (refused, expired, unpolled) = (next(), next(), next());
    for (_, id) in [&refused, &unpolled] {
        assert!(s.server.refuse_pairing(id));
    }
    for _ in 0..2 {
        // The poll that learns it, and those after.
        let problem = s.poll(&refused.0).is(410, "gone");
        assert_eq!(problem["pairing"], "refused");
        assert_eq!(
            problem["title"],
            if problem["detail"] == "The user refused this device." {
                "Pairing refused"
            } else {
                "Gone"
            }
        );
        s.pass(5);
    }
    s.pass(600);
    assert_eq!(s.poll(&expired.0).is(410, "gone")["pairing"], "expired");
    // Refused, though no poll came before the end.
    assert_eq!(s.poll(&unpolled.0).is(410, "gone")["pairing"], "refused");
    assert!(
        s.poll("/pairing/p_unknown")
            .is(410, "gone")
            .get("pairing")
            .is_none()
    );
    s.pass(601);
    for (path, _) in [&refused, &expired, &unpolled] {
        assert!(s.poll(path).is(410, "gone").get("pairing").is_none());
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

#[test]
fn a_client_pairs_with_a_server_that_requires() {
    let s = shelf(requiring);
    let at = Arc::clone(&s.clock);
    let mut options = ClientOptions::new(Arc::new(Counter));
    options.platform = Some("switch".to_owned());
    #[allow(clippy::cast_precision_loss)]
    let read = move || at.load(Ordering::SeqCst) as f64;
    options.clock = Arc::new(read);
    let transport = InMemory(Arc::clone(&s.server));
    let mut client = Client::new("https://shelf.example.org", transport, options).unwrap();
    let reads = ["system", "play"];
    let none: Option<&[&str]> = None;
    let plan = pairing_plan_of(&client.handshake().unwrap(), &reads, none);
    let screen = plan.screen.unwrap();
    assert!(!plan.pair);
    assert_eq!(screen.required, ["system", "view"]);
    assert_eq!(screen.proposed, ["play", "statistics"]);
    assert_eq!(screen.optional, ["history"]);
    assert_eq!(
        (screen.has_history(), screen.history_days),
        (true, Some(365))
    );
    let scopes = ["library", "account"];
    let refused = client.pair("Lea's Switch", &scopes, None, None, None);
    assert_eq!(refused.unwrap_err(), Error::NotAgreed { why: Why::Refused });
    assert!(s.server.pairings().is_empty());
    let hello = client.handshake().unwrap();
    let plan = pairing_plan_of(&hello, &reads, Some(&["system", "view"]));
    let agreed = plan.agreed.unwrap();
    let mut pairing = client
        .pair_agreed("Lea's Switch", &scopes, None, None, None, &agreed)
        .unwrap();
    let mut shown = Vec::new();
    let token = loop {
        if let Some(token) = client.follow_pairing(&mut pairing).unwrap() {
            break token;
        }
        shown.push(pairing.state);
        let waiting = s.server.pairings();
        if shown.len() == 1 {
            assert_eq!(waiting[0].agreed, ["system", "view"]);
            assert!(s.server.pairing_seen(&waiting[0].id));
        } else {
            s.server
                .approve_pairing(&waiting[0].id, "lea", None, None)
                .unwrap();
        }
        s.pass(10); // the next poll is not too soon
    };
    assert_eq!(shown, [PairingStage::Waiting, PairingStage::Seen]);
    assert_eq!(pairing.state, PairingStage::Paired);
    assert_eq!(token.scopes, ["library", "account"]);
    // Held once it lacks what is required, and told so by the kind of the error.
    s.pass(2 * DAY);
    let Err(Error::Problem(held)) = client.apps(&lantern_protocol::client::AppsOptions::default())
    else {
        panic!("not held");
    };
    assert_eq!(
        held.kind,
        lantern_protocol::problem::ProblemKind::AgreementRequired
    );
    assert_eq!(json!(held.asks()), json!(hello.asks));
}

// Services (SPEC.md § 5.12) and saves closed to new ones (§ 9.1).

const TITLE: &str = "0100000000010000";

fn levels(app_backups: ServiceLevel, saves: ServiceLevel) -> ServiceLevels {
    let mut levels = ServiceLevels::default();
    levels.app_backups = app_backups;
    levels.saves = saves;
    levels
}

/// A shelf that keeps saves and apps' backups, with these levels.
fn offering(service_levels: ServiceLevels) -> Shelf {
    shelf_with(
        |_| {},
        |options| {
            options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
            options.app_backups = Some(Arc::new(MemoryAppBackups::new()));
            options.app_backups_mode = AppBackupsMode::Open;
            options.service_levels = service_levels;
        },
    )
}

// L-4.2-19, L-5.12-1, L-5.12-2: nothing until the owner sets it, and never a service that takes nothing new.
#[test]
fn asks_says_the_services_offered_and_open() {
    use ServiceLevel::{Optional, Proposed, Required};
    let s = offering(ServiceLevels::default());
    assert!(s.hello(None).get("asks").is_none());
    s.server
        .set_service_levels(levels(Required, Proposed))
        .unwrap();
    let said = json!({"services": {"required": ["app_backups"], "proposed": ["saves"]}});
    assert_eq!(s.hello(None)["asks"], said);
    assert_eq!(s.hello(Some("lea"))["asks"], said);
    assert_eq!(s.hello(Some("deck"))["asks"], said);
    s.server
        .set_app_backups_mode(AppBackupsMode::Closed)
        .unwrap();
    s.server.set_saves_new(false);
    assert!(s.hello(None).get("asks").is_none() && s.server.asks().is_none());
    s.server.set_saves_new(true);
    s.server
        .set_service_levels(levels(Optional, Optional))
        .unwrap();
    assert!(s.hello(None).get("asks").is_none());
    // Beside what telemetry asks.
    let both = shelf_with(requiring, |options| {
        options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
        options.service_levels = levels(Optional, Required);
    });
    let asks = both.hello(None)["asks"].clone();
    assert_eq!(asks["services"]["required"], json!(["saves"]));
    assert_eq!(asks["telemetry"]["required"], json!(["system", "view"]));
    // A level without its store does not stand.
    let without = shelf(|_| {});
    assert!(
        without
            .server
            .set_service_levels(levels(Optional, Required))
            .is_err()
    );
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.service_levels = levels(Proposed, Optional);
    let library = demo::library(Arc::new(Counter)).unwrap();
    assert!(Server::new(Arc::new(library), options).is_err());
}

// L-5.12-9.
#[test]
fn what_a_pairing_request_lacks_of_the_services() {
    let all = cases("service_requests");
    assert_eq!(all.len(), 5);
    for case in all {
        let name = case["name"].as_str().unwrap();
        let required = list(&case["required"]).unwrap();
        let level = |service: &str| {
            if required.contains(&service) {
                ServiceLevel::Required
            } else {
                ServiceLevel::Optional
            }
        };
        let s = offering(levels(level("app_backups"), level("saves")));
        let mut fields = json!({"scopes": case["scopes"]});
        if !case["agreed_services"].is_null() {
            fields["agreed_services"] = case["agreed_services"].clone();
        }
        let answer = s.ask(fields);
        assert_eq!(
            i64::from(answer.status),
            case["status"].as_i64().unwrap(),
            "{name}: {}",
            answer.json()
        );
        if list(&case["lacks"]).unwrap().is_empty() {
            let waiting = s.server.pairings();
            let agreed = list(&case["agreed_services"]).unwrap_or_default();
            let kept: Vec<&&str> = required.iter().filter(|r| agreed.contains(r)).collect();
            assert_eq!(json!(waiting[0].agreed_services), json!(kept), "{name}");
        } else {
            let problem = answer.is(403, "agreement_required");
            assert_eq!(problem["asks"], s.hello(None)["asks"], "{name}");
            assert!(s.server.pairings().is_empty(), "{name}");
        }
    }
}

// L-5.12-9, L-5.12-10: an invitation is not spent, the approver reads what was agreed, no paired device is held.
#[test]
fn a_required_service_is_asked_at_pairing_alone() {
    let s = offering(levels(ServiceLevel::Optional, ServiceLevel::Required));
    assert_eq!(s.get("lea-saves", "/apps").status, 200);
    assert_eq!(s.get("lea-saves", "/saves").status, 200);
    let invitation = json!({"schema": 1, "user": "lea", "scopes": ["library", "saves"],
                            "expires": "2026-12-23T09:30:12Z", "devices": 1});
    let made = s.raw(
        Some("noa"),
        "POST",
        "/admin/invitations",
        Some(invitation.to_string().as_bytes()),
    );
    assert_eq!(made.status, 201, "{}", made.json());
    let code = made.json()["code"].clone();
    let scopes = json!(["library", "saves"]);
    s.ask(json!({"scopes": scopes, "invitation": code}))
        .is(403, "agreement_required");
    for bad in [json!("saves"), json!(["saves", "saves"]), json!(["Saves"])] {
        s.ask(json!({ "agreed_services": bad }))
            .is(400, "bad_request");
    }
    let answer = s.ask(json!({"scopes": scopes, "invitation": code, "agreed_services": ["saves"]}));
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(
        s.ask(json!({"scopes": scopes, "agreed_services": ["saves"]}))
            .status,
        200
    );
    let listed = s.get("noa", "/admin/pairings").json();
    assert_eq!(listed["items"][0]["agreed_services"], json!(["saves"]));
}

// L-9.1-4: the family stays, a save sent either way gets 403, those kept are listed.
#[test]
fn saves_closed_to_new_ones() {
    let s = offering(ServiceLevels::default());
    s.server.set_saves_new(false);
    assert!(!s.server.saves_new());
    let hello = s.hello(Some("lea-saves"));
    assert_eq!(hello["features"]["saves"], 1);
    assert_eq!(hello["limits"]["saves_new"], false);
    // Not said to whom the family is not offered.
    assert!(s.hello(Some("deck"))["limits"].get("saves_new").is_none());
    let one = format!("/saves/{TITLE}");
    s.raw(Some("lea-saves"), "POST", &one, Some(b"PK\x05\x06"))
        .is(403, "forbidden");
    let open = json!({"schema": 1, "size": 1, "sha256": "0".repeat(64)}).to_string();
    let uploads = format!("{one}/uploads");
    s.raw(Some("lea-saves"), "POST", &uploads, Some(open.as_bytes()))
        .is(403, "forbidden");
    assert_eq!(s.get("lea-saves", "/saves").status, 200);
    s.server.set_saves_new(true);
    assert!(
        s.hello(Some("lea-saves"))["limits"]
            .get("saves_new")
            .is_none()
    );
}
