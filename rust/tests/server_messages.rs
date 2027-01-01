//! One's own account and its activity (SPEC.md § 5.8), messages with the
//! administrators (§ 5.9), what the server says of itself (§ 4.2) and the
//! contracts of their stores, without a network; then this crate's client
//! against this crate's server.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::assigning_clones,
    clippy::needless_pass_by_value
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use common::demo;
use lantern_protocol::bytes::from_base64;
use lantern_protocol::client::{AdminList, AdminMessagesOptions, Client, ClientOptions, Entropy};
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::error::{Error, Result};
use lantern_protocol::events::KNOWN_EVENTS;
use lantern_protocol::generated::models::{
    AdminMessageCreate, AdminMessageCreateImage, ClientApp, MessageAction, MessageBlock,
    MessageCreate, MessageSubject, RatingCap, Save,
};
use lantern_protocol::messages::plain_rich;
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::server::{
    ACTIVITY_LIMIT, AccountInfo, ActivityStore, Auth, Body, EventOptions, Invitation,
    MemoryAccounts, MemoryActivity, MemoryMessages, MemoryRequests, MemorySaves, MemoryTokens,
    MessageLimits, MessageParts, MessageStore, NoSuchImage, Options, Recipient, Request,
    SaveOptions, Server, StoredActivity, StoredImage, StoredMessage, StoredRequest, Subject,
    Target, TelemetryKey, Text, TokenRecord, Tokens, UploadSession,
};
use lantern_protocol::transport::{Headers, Request as ClientRequest, Response, Transport};
use serde_json::{Value, json};

const NOW: i64 = 1_796_400_000;
const DAY: i64 = 86_400;
const V1: &str = "/api/lantern/v1";
const GAME: &str = "0100AB1200010000";
const UNKNOWN: &str = "0500ABCDEF120000";
const ALL: [&str; 5] = ["library", "saves", "requests", "account", "messages"];

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n.to_le_bytes()[i % 8].wrapping_add(u8::try_from(i / 8 % 251).unwrap());
        }
    }
}

fn cid() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!("client-id-{:010}", NEXT.fetch_add(1, Ordering::SeqCst))
}

fn app(name: &str, version: &str) -> ClientApp {
    ClientApp::new(name, version)
}

fn cap(age: i64) -> RatingCap {
    let mut cap = RatingCap::default();
    cap.age = Some(age);
    cap
}

struct Answer {
    status: u16,
    headers: Headers,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or("").to_owned()
    }
}

/// A server with two accounts, `lea` and `noa`, and an administrator, `ada`.
struct Shelf {
    server: Arc<Server>,
    clock: Arc<AtomicI64>,
    accounts: Arc<MemoryAccounts>,
    tokens: Arc<MemoryTokens>,
    activity: Arc<MemoryActivity>,
    messages: Arc<MemoryMessages>,
    lea: String,
    noa: String,
    ada: String,
}

fn shelf_with(tune: impl FnOnce(&mut Options)) -> Shelf {
    let clock = Arc::new(AtomicI64::new(NOW));
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("lea", &ALL));
    accounts.insert(AccountInfo::new("noa", &ALL));
    accounts.insert(AccountInfo::new("ada", &["library", "admin"]));
    let tokens = Arc::new(MemoryTokens::new());
    let mut auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::clone(&tokens) as _,
        Arc::new(Counter),
    )
    .with_admin(Arc::clone(&accounts) as _);
    auth.pair_rate = (100_000, 60);
    let activity = Arc::new(MemoryActivity::new());
    let messages = Arc::new(MemoryMessages::new());
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.about = Some(demo::about());
    options.auth = Some(auth);
    options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
    options.requests = Some(Arc::new(MemoryRequests::new()));
    options.activity = Some(Arc::clone(&activity) as _);
    options.messages = Some(Arc::clone(&messages) as _);
    options.events = Some(EventOptions::new(&Counter));
    let at = Arc::clone(&clock);
    options.clock = Arc::new(move || at.load(Ordering::SeqCst));
    tune(&mut options);
    let server = Arc::new(
        Server::new(Arc::new(demo::library(Arc::new(Counter)).unwrap()), options).unwrap(),
    );
    let mut shelf = Shelf {
        server,
        clock,
        accounts,
        tokens,
        activity,
        messages,
        lea: String::new(),
        noa: String::new(),
        ada: String::new(),
    };
    shelf.lea = shelf.pair("lea", "lea-console", &ALL, None, None);
    shelf.noa = shelf.pair("noa", "noa-console", &ALL, None, None);
    shelf.ada = shelf.pair("ada", "ada-console", &["library", "admin"], None, None);
    for user in ["lea", "noa", "ada"] {
        shelf.activity.forget(user).unwrap(); // their pairings
    }
    shelf
}

fn shelf() -> Shelf {
    shelf_with(|_| {})
}

impl Shelf {
    fn raw(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Answer {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let mut set = Headers::new();
        set.set("Host", "shelf.example.org");
        if let Some(token) = token {
            set.set("Authorization", format!("Bearer {token}"));
        }
        if !body.is_empty() {
            set.set("Content-Type", "application/json");
        }
        for (name, value) in headers {
            set.set(name, *value);
        }
        let reply = self.server.handle(&Request {
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers: set,
            body: body.to_vec(),
            secure: true,
            remote: Some("192.168.1.20".parse().unwrap()),
        });
        let mut headers = Headers::new();
        for (name, value) in reply.headers.iter() {
            headers.add(name, value);
        }
        Answer {
            status: reply.status,
            headers,
            body: reply.into_bytes().unwrap(),
        }
    }

    fn get(&self, token: &str, path: &str) -> Answer {
        self.raw("GET", &format!("{V1}{path}"), Some(token), &[], b"")
    }

    fn call(&self, token: &str, method: &str, path: &str, body: &Value) -> Answer {
        let body = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(body).unwrap()
        };
        self.raw(method, &format!("{V1}{path}"), Some(token), &[], &body)
    }

    fn hello(&self, token: &str, language: &str) -> Value {
        let headers = [("Accept-Language", language)];
        self.raw("GET", "/.well-known/lantern", Some(token), &headers, b"")
            .json()
    }

    fn pair(
        &self,
        account: &str,
        device: &str,
        scopes: &[&str],
        app: Option<&ClientApp>,
        cap: Option<RatingCap>,
    ) -> String {
        let mut body = json!({"schema": 1, "device": device, "scopes": scopes});
        if let Some(app) = app {
            body["app"] = json!(app);
        }
        let body = serde_json::to_vec(&body).unwrap();
        let started = self.raw("POST", &format!("{V1}/pairing"), None, &[], &body);
        assert_eq!(started.status, 200, "{}", started.json());
        let id = self.server.pairings().pop().unwrap().id;
        self.server
            .approve_pairing(&id, account, None, cap)
            .unwrap();
        let poll = started.json()["poll"].as_str().unwrap().to_owned();
        let polled = self.raw("GET", &poll, None, &[], b"").json();
        polled["token"].as_str().unwrap().to_owned()
    }

    fn device_id(&self, device: &str) -> String {
        let all = self.tokens.list().unwrap();
        let found = all.iter().find(|(_, r)| r.device == device);
        found.unwrap().1.id.clone()
    }

    fn write(&self, token: &str, change: Value) -> Answer {
        self.draft(token, "/messages", change)
    }

    fn answer(&self, change: Value) -> Answer {
        self.draft(&self.ada, "/admin/messages", change)
    }

    fn draft(&self, token: &str, path: &str, change: Value) -> Answer {
        let mut body = json!({"schema": 1, "client_id": cid(), "body": "Hello"});
        for (key, value) in change.as_object().unwrap() {
            body[key] = value.clone();
        }
        self.call(token, "POST", path, &body)
    }

    fn bodies(&self, token: &str) -> Vec<String> {
        strings(&self.get(token, "/messages").json(), "body")
    }
}

/// The field `key` of a page's items.
fn strings(page: &Value, key: &str) -> Vec<String> {
    let items = page["items"].as_array().unwrap();
    items
        .iter()
        .map(|i| i[key].as_str().unwrap_or("").to_owned())
        .collect()
}

fn has_any(value: &Value, keys: &[&str]) -> bool {
    keys.iter().any(|key| value.get(key).is_some())
}

// What the server says of itself (SPEC.md § 4.2).

#[test]
fn about_is_the_same_for_every_caller_in_their_language() {
    // L-4.2-11, L-4.2-13, L-4.2-14, L-2.2-1
    let shelf = shelf();
    let known = shelf.hello(&shelf.lea, "fr-CA, en;q=0.5");
    let about = &known["about"];
    assert_eq!(about["provider"], "Mira");
    assert!(about["text"].as_str().unwrap().starts_with("Une petite"));
    assert_eq!(known["language"], "fr");
    let headers = [("Accept-Language", "de")];
    let anonymous = shelf.raw("GET", "/.well-known/lantern", None, &headers, b"");
    let other = &anonymous.json()["about"];
    assert!(other["text"].as_str().unwrap().starts_with("A small shelf"));
    assert_eq!(other["icon"], about["icon"]);
    let url = about["icon"]["url"].as_str().unwrap();
    let icon = shelf.raw("GET", url, None, &[], b"");
    assert_eq!((icon.status, &icon.body), (200, &demo::png(96)));
    assert_eq!(icon.headers.get("Content-Type"), Some("image/png"));
    let tag = icon.headers.get("ETag").unwrap();
    let again = shelf.raw("GET", url, None, &[("If-None-Match", tag)], b"");
    assert_eq!(again.status, 304);
    // A dead token is no reason to refuse it: it is everyone's.
    assert_eq!(shelf.raw("GET", url, Some("et_dead"), &[], b"").status, 200);
}

#[test]
fn an_about_that_is_not_one_is_refused_at_the_start() {
    let refused = |change: &dyn Fn(&mut Options)| {
        let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
        options.about = Some(demo::about());
        change(&mut options);
        Server::new(Arc::new(demo::library(Arc::new(Counter)).unwrap()), options).is_err()
    };
    assert!(!refused(&|_| ()));
    assert!(refused(
        &|o| o.about.as_mut().unwrap().icon = Some(demo::png(32))
    ));
    assert!(refused(
        &|o| o.about.as_mut().unwrap().icon = Some(b"<svg/>".to_vec())
    ));
    assert!(refused(
        &|o| o.about.as_mut().unwrap().provider = Some("a\nb".to_owned())
    ));
    assert!(refused(
        &|o| o.about.as_mut().unwrap().text = "x".repeat(4097).into()
    ));
    assert!(refused(&|o| {
        o.about.as_mut().unwrap().website = Some("http://shelf.example.org/".to_owned());
    }));
    // Messages and activity are of accounts, which this server has none of.
    assert!(refused(
        &|o| o.messages = Some(Arc::new(MemoryMessages::new()))
    ));
}

#[test]
fn the_motd_is_in_the_callers_language() {
    let shelf = shelf_with(|o| {
        o.motd = Text::by_language([("en", "Closed tonight."), ("fr", "Fermé ce soir.")]);
        o.about = None;
    });
    assert_eq!(shelf.hello(&shelf.lea, "fr")["motd"], "Fermé ce soir.");
    assert_eq!(shelf.hello(&shelf.lea, "it")["motd"], "Closed tonight.");
    assert!(shelf.hello(&shelf.lea, "fr").get("about").is_none());
}

// The account (SPEC.md § 5.8).

#[test]
fn the_account_and_what_each_scope_reads_of_it() {
    // L-5.8-1, L-5.8-2
    let shelf = shelf();
    let phone = shelf.pair("lea", "phone", &["library"], None, None);
    let whole = shelf.get(&shelf.lea, "/account").json();
    assert_eq!(
        (&whole["name"], &whole["state"]),
        (&json!("lea"), &json!("active"))
    );
    assert_eq!(whole["scopes"], json!(ALL));
    assert_eq!(whole["device"]["device"], "lea-console");
    assert_eq!(whole["device"]["current"], true);
    assert_eq!(
        whole["totals"],
        json!({"devices": 2, "saves": 0, "requests": 0, "messages": 0, "unread": 0})
    );
    let little = shelf.get(&phone, "/account").json();
    assert!(little.get("scopes").is_none());
    assert_eq!(little["totals"], json!({}));
    assert_eq!(little["device"]["scopes"], json!(["library"]));
    let features = &shelf.hello(&phone, "en")["features"];
    assert_eq!(
        (&features["account"], &features["messages"]),
        (&json!(1), &json!(0))
    );
    assert_eq!(shelf.get(&phone, "/account/devices").code(), "forbidden");
    assert_eq!(shelf.get(&phone, "/account/activity").code(), "forbidden");
    for path in ["/account", "/account/devices", "/messages"] {
        let answer = shelf.raw("GET", &format!("{V1}{path}"), None, &[], b"");
        assert_eq!(answer.status, 401, "{path}");
    }
}

#[test]
fn the_devices_are_the_accounts_own() {
    // L-5.8-3, L-5.8-4: with when each came, to the minute, and the stricter of two rating caps
    let shelf = shelf();
    let paper = app("Paper Shelf", "2.1.0");
    shelf.clock.fetch_add(1, Ordering::SeqCst);
    shelf.pair("lea", "phone", &ALL, Some(&paper), Some(cap(12)));
    let mut lea = AccountInfo::new("lea", &ALL);
    lea.rating_cap = Some(cap(7));
    shelf.accounts.insert(lea);
    shelf.clock.fetch_add(61, Ordering::SeqCst);
    let page = shelf.get(&shelf.lea, "/account/devices").json();
    assert_eq!(page["total"], 2);
    assert_eq!(strings(&page, "device"), ["phone", "lea-console"]);
    let (phone, console) = (&page["items"][0], &page["items"][1]);
    assert!(phone.get("current").is_none());
    assert_eq!(console["current"], true);
    assert_eq!(
        phone["app"],
        json!({"name": "Paper Shelf", "version": "2.1.0"})
    );
    assert_eq!(phone["rating_cap"]["age"], 7);
    assert!(phone.get("last_used").is_none());
    assert!(console["last_used"].as_str().unwrap().ends_with(":00Z"));
    assert!(!has_any(phone, &["key", "remote", "address", "user"]));
}

#[test]
fn renaming_the_device() {
    // L-5.8-5
    let shelf = shelf();
    let path = "/account/devices/current";
    let body = json!({
        "schema": 1, "device": "Living room", "app": {"name": "Paper Shelf", "version": "3"}
    });
    let answer = shelf.call(&shelf.lea, "PATCH", path, &body);
    assert_eq!(answer.status, 200);
    let device = answer.json();
    assert_eq!(device["device"], "Living room");
    assert_eq!(device["app"]["version"], "3");
    assert_eq!(device["current"], true);
    assert_eq!(device["id"], shelf.device_id("Living room"));
    for bad in [
        json!({}),
        json!({"device": ""}),
        json!({"device": "  "}),
        json!({"device": "a\nb"}),
        json!({"device": "é".repeat(257)}),
        json!({"device": 3}),
        json!({"app": {"name": "Paper Shelf"}}),
    ] {
        let mut body = bad.clone();
        body["schema"] = json!(1);
        let answer = shelf.call(&shelf.lea, "PATCH", path, &body);
        assert_eq!(answer.code(), "bad_request", "{bad}");
    }
}

#[test]
fn signing_out() {
    // L-5.8-6, L-5.8-7: the token at once, a frozen account's too; nothing else
    for frozen in [false, true] {
        let shelf = shelf();
        let path = "/account/devices/current";
        shelf.pair("lea", "phone", &ALL, None, None);
        if frozen {
            shelf.accounts.set_frozen("lea", true);
            assert_eq!(shelf.get(&shelf.lea, "/account").code(), "account_frozen");
        }
        assert_eq!(
            shelf.call(&shelf.lea, "DELETE", path, &Value::Null).status,
            204
        );
        let again = shelf.call(&shelf.lea, "DELETE", path, &Value::Null);
        assert_eq!(again.code(), "unauthorized");
        let left = shelf.tokens.list().unwrap();
        let left: Vec<_> = left.iter().filter(|(_, r)| r.account == "lea").collect();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].1.device, "phone");
        let anonymous = shelf.raw("DELETE", &format!("{V1}{path}"), None, &[], b"");
        assert_eq!(anonymous.status, 401);
        let kept = shelf.activity.activity("lea", 0).unwrap();
        assert_eq!(kept[0].kind, "signed_out");
    }
}

#[test]
fn the_activity_of_every_device() {
    // L-5.8-10, L-5.8-11, L-5.8-14: a file read in two ranges once, a HEAD never, newest first
    let shelf = shelf();
    let phone = shelf.pair("lea", "phone", &ALL, None, None);
    let apps = shelf.get(&shelf.lea, "/apps?platform=switch").json();
    let game = &apps["items"][0];
    let file = game["file"].as_str().unwrap();
    let head = shelf.raw("HEAD", file, Some(&shelf.lea), &[], b"");
    assert_eq!(head.status, 200);
    for part in ["bytes=0-3", "bytes=4-7"] {
        let read = shelf.raw("GET", file, Some(&shelf.lea), &[("Range", part)], b"");
        assert_eq!(read.status, 206);
    }
    let asked = json!({"schema": 1, "platform": "switch", "title_id": UNKNOWN});
    assert_eq!(
        shelf.call(&shelf.lea, "POST", "/requests", &asked).status,
        201
    );
    assert!(
        shelf
            .server
            .revoke_device(&shelf.device_id("phone"))
            .unwrap()
    );
    assert_eq!(shelf.get(&phone, "/account").status, 401);
    let page = shelf.get(&shelf.lea, "/account/activity").json();
    assert_eq!(
        strings(&page, "kind"),
        ["signed_out", "request", "download", "signed_in"]
    );
    assert_eq!(page["items"][2]["title_id"], game["title_id"]);
    assert_eq!(page["items"][0]["device"], "phone");
    assert!(!has_any(&page["items"][0], &["device_id", "user"]));
    let other = shelf.get(&shelf.noa, "/account/activity").json();
    assert_eq!(other["items"], json!([]));
    let gone = shelf.call(&shelf.lea, "DELETE", "/account/activity", &Value::Null);
    assert_eq!(gone.status, 204);
    assert_eq!(
        shelf.get(&shelf.lea, "/account/activity").json()["total"],
        0
    );
}

#[test]
fn the_activity_goes_in_time_and_with_the_account() {
    // L-5.8-12, L-5.8-13
    let shelf = shelf_with(|o| o.activity_days = 2);
    assert_eq!(shelf.hello(&shelf.lea, "en")["limits"]["activity_days"], 2);
    for (days, title) in [(3, GAME), (1, UNKNOWN)] {
        let id = format!("a_{days}");
        let mut item = StoredActivity::new(&id, "lea", "download", NOW - days * DAY, "x", "d_x");
        item.platform = Some("switch".to_owned());
        item.title_id = Some(title.to_owned());
        shelf.activity.add(item, 0).unwrap();
    }
    let page = shelf.get(&shelf.lea, "/account/activity").json();
    assert_eq!(strings(&page, "id"), ["a_1"]);
    let mut strict = cap(3);
    strict.unrated = Some("hide".to_owned());
    let child = shelf.pair("lea", "child", &ALL, None, Some(strict));
    let seen = shelf.get(&child, "/account/activity").json();
    assert_eq!(strings(&seen, "kind"), ["signed_in"]); // what the cap hides stays hidden
    shelf.server.delete_account("lea").unwrap();
    assert!(shelf.activity.activity("lea", 0).unwrap().is_empty());
}

#[test]
fn no_store_no_activity_and_no_messages() {
    // L-5.8-12: the family is there, 0 days, an empty list
    let shelf = shelf_with(|o| {
        o.activity = None;
        o.messages = None;
    });
    let hello = shelf.hello(&shelf.lea, "en");
    assert_eq!(hello["limits"]["activity_days"], 0);
    assert_eq!(hello["features"]["account"], 1);
    assert_eq!(hello["features"]["messages"], 0);
    assert!(hello["limits"].get("message_size").is_none());
    let page = shelf.get(&shelf.lea, "/account/activity").json();
    assert_eq!(page["items"], json!([]));
    assert_eq!(shelf.get(&shelf.lea, "/messages").status, 404);
    let totals = shelf.get(&shelf.lea, "/account").json();
    assert!(!has_any(&totals["totals"], &["messages", "unread"]));
}

// Messages (SPEC.md § 5.9).

#[test]
fn a_conversation() {
    // L-5.9-1, L-5.9-4, L-5.9-5, L-5.9-7, L-5.9-14: what each side sees of it
    let shelf = shelf();
    let text = "Is Frostline Tales coming?\n<b>Thanks</b> \u{202e}!";
    let sent = shelf.write(
        &shelf.lea,
        json!({"body": text, "language": "en", "level": "important", "author": "Ada",
               "device": "forged", "announcement": true}),
    );
    assert_eq!(sent.status, 201);
    let mine = sent.json();
    assert_eq!(mine["body"], text);
    assert_eq!(
        (&mine["device"], &mine["from"]),
        (&json!("lea-console"), &json!("account"))
    );
    let hidden = ["level", "author", "announcement", "read", "user"];
    assert!(!has_any(&mine, &hidden), "{mine}");
    let back = shelf
        .answer(
            json!({"body": "Next week.", "user": "lea", "reply_to": mine["id"], "author": "Ada"}),
        )
        .json();
    assert_eq!(
        (&back["user"], &back["level"]),
        (&json!("lea"), &json!("info"))
    );
    assert!(back.get("read").is_none());
    let page = shelf.get(&shelf.lea, "/messages").json();
    assert_eq!(strings(&page, "body"), ["Next week.", text]);
    assert_eq!(page["unread"], 1);
    assert_eq!(page["items"][0]["read"], false);
    assert!(page["items"][0].get("user").is_none());
    for id in [&back["id"], &mine["id"]] {
        // The second never brings it back
        let read = json!({"schema": 1, "up_to": id});
        assert_eq!(
            shelf
                .call(&shelf.lea, "POST", "/messages/read", &read)
                .status,
            204
        );
        assert_eq!(shelf.get(&shelf.lea, "/messages").json()["unread"], 0);
    }
    let admin = shelf.get(&shelf.ada, "/admin/messages").json();
    assert_eq!(strings(&admin, "user"), ["lea", "lea"]);
    let nobody = shelf.get(&shelf.ada, "/admin/messages?user=nobody").json();
    assert_eq!(nobody["items"], json!([]));
    assert_eq!(shelf.bodies(&shelf.noa), Vec::<String>::new());
    let id = mine["id"].as_str().unwrap();
    let not_theirs = shelf.call(
        &shelf.noa,
        "DELETE",
        &format!("/messages/{id}"),
        &Value::Null,
    );
    assert_eq!(not_theirs.code(), "not_found");
    assert_eq!(shelf.get(&shelf.noa, "/admin/messages").code(), "forbidden");
    assert_eq!(shelf.get(&shelf.ada, "/messages").code(), "forbidden");
}

#[test]
fn messages_refused() {
    // L-5.9-6: the size in bytes of UTF-8, the form, what it names
    let shelf = shelf();
    for (change, status) in [
        (json!({"client_id": "short"}), 400),
        (json!({"client_id": null}), 400),
        (json!({"body": " \n "}), 400),
        (json!({"body": "a\tb"}), 400),
        (json!({"body": "a\u{85}b"}), 400),
        (json!({"body": 3}), 400),
        (json!({"body": "é".repeat(1025)}), 413),
        // Longer than any other text of a document may be: still too large, not malformed
        (json!({"body": "a".repeat(5000)}), 413),
        (json!({"language": "not a tag"}), 400),
        (json!({"reply_to": "m_unknown"}), 400),
        (
            json!({"subject": {"kind": "title", "platform": "switch"}}),
            400,
        ),
        (
            json!({"subject": {"kind": "title", "platform": "switch", "title_id": "zz"}}),
            400,
        ),
        (json!({"subject": "a game"}), 400),
    ] {
        let answer = shelf.write(&shelf.lea, change.clone());
        assert_eq!(answer.status, status, "{change} {}", answer.json());
    }
    let longest = shelf.write(&shelf.lea, json!({"body": "é".repeat(1024)}));
    assert_eq!(longest.status, 201);
}

#[test]
fn a_message_sent_again() {
    // L-5.9-9, L-5.9-10: one message, nothing counted; another content is a conflict
    let shelf = shelf_with(|o| o.message_limits.per_minute = 2);
    let again = json!({"client_id": cid()});
    let first = shelf.write(&shelf.lea, again.clone()).json();
    for _ in 0..3 {
        let answer = shelf.write(&shelf.lea, again.clone());
        assert_eq!((answer.status, answer.json()), (200, first.clone()));
    }
    let mut other = again.clone();
    other["body"] = json!("Else");
    assert_eq!(shelf.write(&shelf.lea, other).code(), "conflict");
    assert_eq!(shelf.write(&shelf.noa, again.clone()).status, 201); // another account's own
    assert_eq!(shelf.write(&shelf.lea, json!({})).status, 201);
    let late = shelf.write(&shelf.lea, json!({})); // L-5.9-13
    assert_eq!((late.status, late.code().as_str()), (429, "slow_down"));
    let wait: i64 = late.headers.get("Retry-After").unwrap().parse().unwrap();
    assert!((1..=60).contains(&wait));
    assert_eq!(shelf.write(&shelf.lea, again).status, 200);
    shelf.clock.fetch_add(wait, Ordering::SeqCst);
    assert_eq!(shelf.write(&shelf.lea, json!({})).status, 201);
}

#[test]
fn an_announcement() {
    // L-5.9-16, L-5.9-17: to those there are, removed by each for itself
    let shelf = shelf();
    let said = shelf
        .answer(
            json!({"body": "Maintenance tonight", "everyone": true, "level": "important",
                       "expires": "2027-01-01T00:00:00Z"}),
        )
        .json();
    assert_eq!(
        (&said["announcement"], &said["level"]),
        (&json!(true), &json!("important"))
    );
    assert!(said.get("user").is_none());
    shelf.accounts.insert(AccountInfo::new("late", &ALL));
    let late = shelf.pair("late", "late-console", &ALL, None, None);
    assert!(shelf.bodies(&late).is_empty());
    assert_eq!(shelf.bodies(&shelf.noa), ["Maintenance tonight"]);
    let path = format!("/messages/{}", said["id"].as_str().unwrap());
    assert_eq!(
        shelf.call(&shelf.lea, "DELETE", &path, &Value::Null).status,
        204
    );
    let again = shelf.call(&shelf.lea, "DELETE", &path, &Value::Null);
    assert_eq!(again.code(), "not_found");
    assert_eq!(shelf.get(&shelf.noa, "/messages").json()["total"], 1);
    let one = shelf.get(&shelf.ada, "/admin/messages?user=noa").json();
    assert_eq!(one["total"], 0);
}

#[test]
fn an_administrators_message_refused() {
    let shelf = shelf();
    for bad in [
        json!({}),
        json!({"user": "lea", "everyone": true}),
        json!({"everyone": false}),
        json!({"user": "nobody"}),
        json!({"user": "lea", "level": "urgent"}),
        json!({"user": "lea", "expires": "2020-01-01T00:00:00Z"}),
        json!({"user": "lea", "expires": "tomorrow"}),
        json!({"user": "lea", "author": "a\nb"}),
        json!({"user": "lea", "author": "é".repeat(257)}),
        json!({"everyone": true, "reply_to": "m_x"}),
    ] {
        assert_eq!(shelf.answer(bad.clone()).code(), "bad_request", "{bad}");
    }
}

#[test]
fn a_subject_and_a_rating_cap() {
    // L-5.9-12, L-5.9-20: a name for who may read it; nothing of a game the cap hides, in the
    // library or not
    let shelf = shelf();
    let mut strict = cap(3);
    strict.unrated = Some("hide".to_owned());
    let child = shelf.pair("lea", "child", &ALL, None, Some(strict));
    let mail = shelf.pair("lea", "mail", &["messages"], None, None);
    let known = json!({"kind": "title", "platform": "switch", "title_id": GAME});
    let unknown = json!({"kind": "title", "platform": "switch", "title_id": UNKNOWN});
    let named = shelf.write(&shelf.lea, json!({"subject": known})).json();
    assert_eq!(named["subject"]["title_id"], GAME);
    assert!(!named["subject"]["name"].as_str().unwrap().is_empty());
    let other = shelf.write(&shelf.lea, json!({"subject": unknown})).json();
    assert_eq!(other["subject"], unknown);
    let later = shelf.write(&shelf.lea, json!({"subject": {"kind": "album", "id": "x"}}));
    assert_eq!(later.status, 201);
    assert!(later.json().get("subject").is_none());
    let seen = shelf.get(&child, "/messages").json();
    let seen = seen["items"].as_array().unwrap();
    assert_eq!(seen.len(), 3);
    assert!(seen.iter().all(|m| m.get("subject").is_none()));
    assert_eq!(
        shelf.get(&mail, "/messages").json()["items"][2]["subject"],
        known
    );
}

#[test]
fn messages_are_erased_in_time_and_in_number() {
    // L-5.9-19
    let shelf = shelf_with(|o| {
        o.message_limits.kept = 2;
        o.message_limits.days = 1;
    });
    for text in ["one", "two", "three"] {
        shelf.write(&shelf.lea, json!({"body": text}));
    }
    assert_eq!(shelf.bodies(&shelf.lea), ["three", "two"]);
    shelf.clock.fetch_add(DAY + 1, Ordering::SeqCst);
    assert!(shelf.bodies(&shelf.lea).is_empty());
    shelf.write(&shelf.lea, json!({"body": "four"}));
    let kept = shelf.messages.every(None).unwrap();
    assert_eq!(kept.len(), 1);
    shelf.server.delete_account("lea").unwrap();
    assert!(shelf.messages.every(None).unwrap().is_empty());
}

#[test]
fn the_limits_go_to_who_writes_and_to_the_administrators() {
    // L-5.9-18
    let shelf = shelf();
    let phone = shelf.pair("lea", "phone", &["library"], None, None);
    let names = [
        "message_size",
        "messages_per_minute",
        "messages_per_day",
        "messages_kept",
        "message_days",
    ];
    for token in [&shelf.lea, &shelf.ada] {
        let limits = &shelf.hello(token, "en")["limits"];
        assert!(names.iter().all(|n| limits.get(n).is_some()), "{limits}");
    }
    assert_eq!(shelf.hello(&shelf.ada, "en")["features"]["messages"], 0);
    assert!(!has_any(&shelf.hello(&phone, "en")["limits"], &names));
    let refused = |change: fn(&mut MessageLimits)| {
        let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
        let accounts = Arc::new(MemoryAccounts::new());
        let tokens = Arc::new(MemoryTokens::new());
        options.auth = Some(Auth::new(accounts, tokens, Arc::new(Counter)));
        options.messages = Some(Arc::new(MemoryMessages::new()));
        change(&mut options.message_limits);
        Server::new(Arc::new(demo::library(Arc::new(Counter)).unwrap()), options).is_err()
    };
    assert!(!refused(|_| ()));
    assert!(refused(|l| l.size = 511));
    assert!(refused(|l| l.size = 4097));
    assert!(refused(|l| l.per_minute = 0));
    assert!(refused(|l| l.kept = 0));
    assert!(refused(|l| l.days = 366));
}

#[test]
fn the_event_tells_each_only_what_it_may_know() {
    // L-18.2-3: never the text; one's own count; whose conversation, for the administrators alone
    let shelf = shelf();
    let start = |token: &str| {
        let since = shelf.get(token, "/changes").json()["since"].clone();
        since.as_str().unwrap().to_owned()
    };
    let events = |token: &str, since: &str| {
        let answer = shelf.get(token, &format!("/changes?since={since}&wait=0"));
        assert_eq!(answer.status, 200, "{}", answer.json());
        let found = answer.json()["events"].clone();
        let found = found.as_array().unwrap().clone();
        found
            .into_iter()
            .filter(|e| e["event"] == "message")
            .map(|e| e["data"].clone())
            .collect::<Vec<_>>()
    };
    let since = start(&shelf.lea);
    let wrote = shelf.write(&shelf.lea, json!({})).json()["id"].clone();
    assert_eq!(
        events(&shelf.lea, &since),
        [json!({"schema": 1, "id": wrote, "from": "account", "unread": 0})]
    );
    assert_eq!(
        events(&shelf.ada, &since),
        [json!({"schema": 1, "id": wrote, "from": "account", "user": "lea"})]
    );
    assert!(events(&shelf.noa, &since).is_empty());
    let since = start(&shelf.lea);
    let said = shelf.answer(json!({"everyone": true})).json()["id"].clone();
    assert_eq!(
        events(&shelf.noa, &since),
        [json!({"schema": 1, "id": said, "from": "server", "level": "info", "unread": 1})]
    );
    assert_eq!(
        events(&shelf.ada, &since),
        [json!({"schema": 1, "id": said, "from": "server", "level": "info"})]
    );
    let since = start(&shelf.lea);
    let read = json!({"schema": 1, "up_to": said});
    shelf.call(&shelf.lea, "POST", "/messages/read", &read);
    assert_eq!(
        events(&shelf.lea, &since),
        [json!({"schema": 1, "unread": 0})]
    );
    assert!(events(&shelf.ada, &since).is_empty());
    assert!(events(&shelf.noa, &since).is_empty());
    assert!(KNOWN_EVENTS.contains(&"message"));
}

#[test]
fn a_servers_own_pages_write() {
    let shelf = shelf();
    let mut message = AdminMessageCreate::to("lea", "Here it is", "");
    message.subject = Some(MessageSubject::title("switch", GAME));
    message.author = Some("Ada".to_owned());
    let made = shelf.server.write_message(&message, "ada").unwrap();
    assert_eq!(shelf.messages.every(Some("lea")).unwrap(), [made]);
    let page = shelf.get(&shelf.lea, "/messages").json();
    assert_eq!(
        (&page["unread"], &page["items"][0]["author"]),
        (&json!(1), &json!("Ada"))
    );
    message.user = None;
    assert_eq!(
        shelf
            .server
            .write_message(&message, "ada")
            .unwrap_err()
            .status,
        400
    );
}

// What a message holds beyond its text (SPEC.md § 5.9).

/// The cases `key` of the specification's vectors of messages.
fn cases(key: &str) -> Vec<Value> {
    let path = format!(
        "{}/../spec/vectors/messages.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    file[key].as_array().unwrap().clone()
}

/// The bytes of an image of the vectors.
fn picture(name: &str) -> Vec<u8> {
    let found = cases("images").into_iter().find(|c| c["name"] == name);
    from_base64(found.unwrap()["data"].as_str().unwrap()).unwrap()
}

/// A server that takes everything in a message.
fn rich_shelf() -> Shelf {
    shelf_with(|o| o.message_parts = MessageParts::default())
}

fn parts(change: impl FnOnce(&mut MessageParts)) -> MessageParts {
    let mut parts = MessageParts::default();
    change(&mut parts);
    parts
}

fn yes_no() -> Value {
    json!({"kind": "answer", "choices": [
        {"id": "yes", "label": "It works"}, {"id": "no", "label": "Still broken"},
    ]})
}

fn open() -> Value {
    json!({"kind": "open_title", "platform": "switch", "title_id": GAME})
}

fn blocks() -> Value {
    json!([
        {"kind": "heading", "runs": [{"text": "Hello"}]},
        {"kind": "list", "items": [
            {"runs": [{"text": "One "}, {"text": "two", "bold": true}]}, {"runs": [{"text": "x"}]},
        ]},
    ])
}

const PLAIN: &str = "Hello\n\n- One two\n- x";

/// Two days after [`NOW`], and the minute it is of, as the documents write them.
const SOON: &str = "2026-12-06T16:00:00Z";
const MINUTE: &str = "2026-12-04T16:00:00Z";

impl Shelf {
    fn put_image(&self, token: &str, sha256: &str, data: &[u8]) -> Answer {
        let path = format!("{V1}/admin/messages/images/{sha256}");
        let headers = [("Content-Type", "image/png")];
        self.raw("PUT", &path, Some(token), &headers, data)
    }

    fn recipients(&self, id: &str) -> Value {
        let path = format!("/admin/messages/{id}/recipients");
        self.get(&self.ada, &path).json()
    }
}

#[test]
fn the_vectors_of_messages_on_the_servers_side() {
    // L-5.9-34, L-5.9-36, L-5.9-45
    let shelf = rich_shelf();
    for case in cases("rich") {
        let known: Option<String> =
            serde_json::from_value::<Vec<MessageBlock>>(case["rich"].clone())
                .ok()
                .and_then(|rich| plain_rich(&rich));
        let body = case["plain"].as_str().map(str::to_owned).or(known);
        let body = body.unwrap_or_else(|| "Hello".to_owned());
        let send =
            |body: &str| shelf.answer(json!({"user": "lea", "body": body, "rich": case["rich"]}));
        let answer = send(&body);
        assert_eq!(json!(answer.status), case["status"], "{}", case["name"]);
        if answer.status == 201 {
            assert_eq!(answer.json()["rich"], case["rich"]);
            assert_eq!(send(&format!("{body} ")).code(), "bad_request");
        }
    }
    for case in cases("links") {
        let link = json!([{"kind": "link", "url": case["url"]}]);
        let answer = shelf.answer(json!({"user": "lea", "actions": link}));
        let good = !case["host"].is_null();
        assert_eq!(answer.status == 201, good, "{}", case["name"]);
        if good {
            assert_eq!(answer.json()["actions"], link);
        }
    }
    for case in cases("images") {
        let data = from_base64(case["data"].as_str().unwrap()).unwrap();
        let kept = shelf.server.keep_message_image(&data);
        if case["problem"].is_null() {
            assert_eq!(json!(kept.unwrap()), case["image"]["sha256"]);
        } else if case["problem"] == "animated" {
            assert_eq!(kept.unwrap_err().status, 400);
        }
    }
}

#[test]
fn an_image_is_whole() {
    // L-5.9-36: read from its structure, whatever it is cut or changed
    let shelf = rich_shelf();
    let keep = |data: &[u8]| shelf.server.keep_message_image(data).map_err(|p| p.status);
    let png = picture("A PNG");
    assert!(keep(&png).is_ok());
    for cut in 0..png.len() {
        assert_eq!(keep(&png[..cut]), Err(400), "{cut}");
    }
    let mut changed = png.clone();
    changed[60] ^= 1;
    assert_eq!(keep(&changed), Err(400)); // its CRC
    let frame = b"\xff\xc0\0\x0b\x08\0\x48\0\x80\x01\x01\x11\0";
    let scan = b"\xff\xda\0\x08\x01\x01\0\0\x3f\0";
    let jpeg = |pieces: &[&[u8]]| [b"\xff\xd8", pieces.concat().as_slice()].concat();
    let whole = jpeg(&[b"\xff\xff\xe0\0\x04ab", frame, scan, b"pixels\xff\xd9"]);
    assert!(keep(&whole).is_ok());
    for cut in 0..whole.len() {
        assert_eq!(keep(&whole[..cut]), Err(400), "{cut}");
    }
    assert_eq!(keep(&jpeg(&[frame, frame, scan, b"\xff\xd9"])), Err(400));
    assert_eq!(
        keep(&jpeg(&[b"\xff\xe0\0\0", frame, scan, b"\xff\xd9"])),
        Err(400)
    );
}

#[test]
fn a_whole_message() {
    // L-5.9-24: as announced, taken and given
    let shelf = rich_shelf();
    let limits = shelf.hello(&shelf.lea, "en")["limits"].clone();
    assert_eq!(
        limits["message_levels"],
        json!(["quiet", "info", "important"])
    );
    assert_eq!(
        limits["message_displays"],
        json!(["list", "brief", "banner", "poster"])
    );
    assert_eq!(limits["message_actions"].as_array().unwrap().len(), 6);
    assert_eq!(
        (&limits["message_rich"], &limits["message_image"]),
        (&json!(32), &json!(512 << 10))
    );
    assert_eq!(limits["message_views"], true);
    let data = picture("A PNG");
    let png = sha256_hex(&data);
    assert_eq!(shelf.put_image(&shelf.ada, &png, &data).status, 204);
    let made = shelf.answer(json!({
        "user": "lea", "body": PLAIN, "level": "important", "expires": SOON, "display": "poster",
        "rich": blocks(), "image": {"sha256": png}, "actions": [open(), yes_no()],
    }));
    assert_eq!(made.status, 201, "{}", made.json());
    let mine = shelf.get(&shelf.lea, "/messages").json()["items"][0].clone();
    assert_eq!(
        (&mine["rich"], &mine["display"], &mine["level"]),
        (&blocks(), &json!("poster"), &json!("important"))
    );
    assert_eq!(
        mine["image"],
        json!({
            "url": format!("{V1}/messages/images/{png}"), "sha256": png, "type": "image/png",
            "width": 128, "height": 72, "size": data.len(),
        })
    );
    let mut opened = mine["actions"][0].clone();
    assert!(opened.as_object_mut().unwrap().remove("name").is_some());
    assert_eq!((&opened, &mine["actions"][1]), (&open(), &yes_no()));
    // Nothing beyond a text is an account's to write: ignored.
    let own = shelf.write(
        &shelf.lea,
        json!({"level": "quiet", "display": "poster", "rich": blocks(), "actions": [open()]}),
    );
    assert_eq!(own.status, 201);
    assert!(!has_any(
        &own.json(),
        &["level", "display", "rich", "image", "actions"]
    ));
}

#[test]
fn a_part_refused() {
    // L-5.9-26, L-5.9-33, L-5.9-45, L-5.9-46, L-5.9-49: 400, and nothing is written
    let shelf = rich_shelf();
    let link = "https://example.org/";
    let choice = json!({"id": "yes", "label": "It works"});
    for bad in [
        json!({"display": "popup"}),
        json!({"display": ["list"]}),
        json!({"display": "banner"}),
        json!({"display": "poster"}),
        json!({"level": "quiet", "display": "brief"}),
        json!({"level": "quiet", "display": "banner", "expires": SOON}),
        json!({"level": ["quiet"]}),
        json!({"rich": "Hello"}),
        json!({"rich": []}),
        json!({"rich": [{"kind": "heading", "runs": [{"text": "Hello", "bold": 1}]}]}),
        json!({"rich": [{"kind": "heading", "runs": [{"text": "He\tllo"}]}]}),
        json!({"rich": [{"kind": "paragraph", "runs": [{"text": "Another"}]}]}),
        json!({"image": {"sha256": "0".repeat(64)}}),
        json!({"image": {"sha256": "zz"}}),
        json!({"image": "0".repeat(64)}),
        json!({"actions": []}),
        json!({"actions": [open(), open(), open(), open()]}),
        json!({"actions": [yes_no(), yes_no()]}),
        json!({"actions": [{"kind": "run", "command": "reboot"}]}),
        json!({"actions": [{"kind": "open_title", "platform": "switch", "title_id": "zz"}]}),
        json!({"actions": [{"kind": "get_title", "platform": "switch", "title_id": GAME, "app_id": "zz"}]}),
        json!({"actions": [{"kind": "open_homebrew", "platform": "switch", "homebrew": "../x"}]}),
        json!({"actions": [{"kind": "open_screen", "screen": "store"}]}),
        json!({"actions": [{"kind": "link", "url": link, "label": "é".repeat(41)}]}),
        json!({"actions": [{"kind": "link", "url": link, "label": "a\nb"}]}),
        json!({"actions": [{"kind": "answer", "choices": [choice]}]}),
        json!({"actions": [{"kind": "answer", "choices": [choice, choice]}]}),
        json!({"actions": [{"kind": "answer", "choices": [choice, {"id": "No", "label": "y"}]}]}),
        json!({"targeted": true}),
        json!({"targets": []}),
        json!({"targeted": null}),
    ] {
        let mut message = bad.clone();
        message["user"] = json!("lea");
        assert_eq!(shelf.answer(message).code(), "bad_request", "{bad}");
    }
    assert_eq!(shelf.get(&shelf.lea, "/messages").json()["total"], 0);
}

#[test]
fn a_part_turned_off() {
    // L-5.9-24, L-5.9-25: refused, and left out of what was written before
    let shelf = rich_shelf();
    let data = picture("A PNG");
    let image = shelf.server.keep_message_image(&data).unwrap();
    let mut whole =
        AdminMessageCreate::to("lea", "", "").with_rich(serde_json::from_value(blocks()).unwrap());
    assert_eq!(whole.body, PLAIN);
    whole.display = Some("brief".to_owned());
    whole.image = Some(AdminMessageCreateImage::new(&image));
    whole.actions = Some(vec![
        MessageAction::answer(&[("yes", "It works"), ("no", "Still broken")]),
        MessageAction::open_title("switch", GAME),
    ]);
    let asked = shelf.server.write_message(&whole, "ada").unwrap().id;
    let mut quiet = AdminMessageCreate::to("lea", "Later", "");
    quiet.level = Some("quiet".to_owned());
    shelf.server.write_message(&quiet, "ada").unwrap();
    let less = parts(|p| {
        p.rich = 1;
        p.actions = vec!["open_title".to_owned()];
        p.image = 0;
        p.displays = vec!["list".to_owned()];
        p.views = false;
    });
    shelf.server.set_message_parts(less.clone()).unwrap();
    assert_eq!(shelf.server.message_parts(), less);
    let page = shelf.get(&shelf.lea, "/messages").json();
    assert_eq!(page["items"][0]["level"], "quiet");
    let old = &page["items"][1];
    assert_eq!(old["actions"].as_array().unwrap().len(), 1);
    assert_eq!(old["actions"][0]["kind"], "open_title");
    assert!(!has_any(old, &["display", "rich", "image"]));
    let yes = json!({"schema": 1, "choice": "yes"});
    let path = format!("/messages/{asked}/answer");
    assert_eq!(
        shelf.call(&shelf.lea, "PUT", &path, &yes).code(),
        "bad_request"
    );
    shelf
        .server
        .set_message_parts(MessageParts::none())
        .unwrap();
    let page = shelf.get(&shelf.lea, "/messages").json();
    assert_eq!(page["items"][0]["level"], "info");
    assert!(page["items"][1].get("actions").is_none() && page.get("unread_quiet").is_none());
    let limits = shelf.hello(&shelf.lea, "en")["limits"].clone();
    assert!(!has_any(
        &limits,
        &[
            "message_levels",
            "message_displays",
            "message_actions",
            "message_rich",
            "message_image",
            "message_views"
        ]
    ));
    let path = format!("/messages/images/{image}");
    assert_eq!(shelf.get(&shelf.lea, &path).status, 404);
    assert_eq!(shelf.put_image(&shelf.ada, &image, &data).status, 404);
    for part in [
        json!({"level": "quiet"}),
        json!({"display": "list"}),
        json!({"rich": blocks()}),
        json!({"image": {"sha256": image}}),
        json!({"actions": [open()]}),
    ] {
        let mut message = part.clone();
        message["user"] = json!("lea");
        message["body"] = json!(PLAIN);
        assert_eq!(shelf.answer(message).code(), "bad_request", "{part}");
    }
    let account = shelf.get(&shelf.lea, "/account").json();
    assert!(account.get("views").is_none() && account["totals"].get("unread_quiet").is_none());
    assert_eq!(
        shelf.server.keep_message_image(&data).unwrap_err().status,
        404
    );
    for bad in [
        parts(|p| p.rich = 65),
        parts(|p| p.image = 1),
        parts(|p| p.displays = vec!["popup".to_owned()]),
        parts(|p| p.actions = vec!["link".to_owned(); 2]),
    ] {
        assert!(shelf.server.set_message_parts(bad).is_err());
    }
}

#[test]
fn a_message_with_parts_sent_again() {
    // L-5.9-9, L-5.9-10
    let shelf = rich_shelf();
    let client = cid();
    let send = |more: Value| {
        let mut message = json!({"user": "lea", "client_id": client});
        for (key, value) in more.as_object().unwrap() {
            message[key] = value.clone();
        }
        shelf.answer(message)
    };
    let made = send(json!({"actions": [yes_no()]})).json();
    let mut unknown = yes_no();
    unknown["unknown"] = json!(1);
    let again = send(json!({"actions": [unknown]}));
    assert_eq!((again.status, &again.json()["id"]), (200, &made["id"]));
    assert_eq!(send(json!({"actions": [open()]})).code(), "conflict");
    assert_eq!(send(json!({})).code(), "conflict");
}

#[test]
fn a_quiet_message() {
    let shelf = rich_shelf();
    shelf.answer(json!({"user": "lea"}));
    let since = shelf.get(&shelf.lea, "/changes").json()["since"].clone();
    let said = shelf
        .answer(json!({"user": "lea", "level": "quiet"}))
        .json()["id"]
        .clone();
    let page = shelf.get(&shelf.lea, "/messages").json();
    assert_eq!(
        (&page["unread"], &page["unread_quiet"]),
        (&json!(2), &json!(1))
    );
    let totals = shelf.get(&shelf.lea, "/account").json()["totals"].clone();
    assert_eq!(
        (&totals["unread"], &totals["unread_quiet"]),
        (&json!(2), &json!(1))
    );
    let path = format!("/changes?since={}&wait=0", since.as_str().unwrap());
    assert_eq!(
        shelf.get(&shelf.lea, &path).json()["events"][0]["data"],
        json!({"schema": 1, "id": said, "from": "server", "level": "quiet", "unread": 2, "unread_quiet": 1})
    );
}

#[test]
fn a_rating_cap_hides_the_buttons_of_a_game() {
    // L-5.9-20: of one in the library or not alike; the text and the other buttons stay
    let shelf = rich_shelf();
    let mut strict = cap(3);
    strict.unrated = Some("hide".to_owned());
    let child = shelf.pair("lea", "child", &ALL, None, Some(strict));
    let unknown = json!({"kind": "get_title", "platform": "switch", "title_id": UNKNOWN});
    let screen = json!({"kind": "open_screen", "screen": "updates"});
    shelf.answer(json!({"user": "lea", "actions": [open(), unknown, screen]}));
    shelf.answer(json!({"user": "lea", "body": "Alone", "actions": [open()]}));
    let page = shelf.get(&child, "/messages").json();
    assert_eq!(page["items"][1]["actions"], json!([screen]));
    assert!(page["items"][0].get("actions").is_none());
    assert_eq!(page["items"][0]["body"], "Alone");
    let page = shelf.get(&shelf.lea, "/messages").json();
    assert_eq!(page["items"][1]["actions"].as_array().unwrap().len(), 3);
}

#[test]
fn an_image_is_for_who_sees_a_message_with_it() {
    // L-5.9-36, L-5.9-37, L-5.9-39
    let shelf = rich_shelf();
    let data = picture("A PNG");
    let png = sha256_hex(&data);
    let path = format!("/messages/images/{png}");
    let put = |token: &str, sha256: &str, data: &[u8]| shelf.put_image(token, sha256, data);
    assert_eq!(put(&shelf.lea, &png, &data).code(), "forbidden");
    assert_eq!(
        put(&shelf.ada, &"0".repeat(64), &data).code(),
        "bad_request"
    );
    assert_eq!(put(&shelf.ada, "zz", &data).status, 404);
    for name in ["An animated PNG", "Cut short"] {
        let bad = picture(name);
        assert_eq!(
            put(&shelf.ada, &sha256_hex(&bad), &bad).code(),
            "bad_request"
        );
    }
    let large = [data.clone(), vec![0; 512 << 10]].concat();
    let refused = put(&shelf.ada, &sha256_hex(&large), &large);
    assert_eq!(
        (refused.status, refused.code().as_str()),
        (413, "too_large")
    );
    assert_eq!(put(&shelf.ada, &png, &data).status, 204);
    assert_eq!(shelf.get(&shelf.ada, &path).status, 200);
    assert_eq!(shelf.get(&shelf.lea, &path).status, 404);
    let said = shelf.answer(json!({"user": "lea", "image": {"sha256": png}}));
    let said = said.json()["id"].as_str().unwrap().to_owned();
    let views = json!({"schema": 1, "views": true});
    shelf.call(&shelf.lea, "PATCH", "/account", &views);
    let got = shelf.get(&shelf.lea, &path);
    assert_eq!((got.status, &got.body), (200, &data));
    assert_eq!(got.headers.get("Content-Type"), Some("image/png"));
    assert_eq!(
        got.headers.get("Cache-Control"),
        Some("private, max-age=31536000, immutable")
    );
    let tag = [("If-None-Match", got.headers.get("ETag").unwrap())];
    let full = format!("{V1}{path}");
    assert_eq!(
        shelf.raw("GET", &full, Some(&shelf.lea), &tag, b"").status,
        304
    );
    let head = shelf.raw("HEAD", &full, Some(&shelf.lea), &[], b"");
    assert_eq!(
        head.headers.get("Content-Length"),
        Some(data.len().to_string().as_str())
    );
    assert_eq!(shelf.raw("GET", &full, None, &[], b"").status, 401);
    assert_eq!(shelf.get(&shelf.noa, &path).status, 404); // not of its view
    let phone = shelf.pair("noa", "phone", &["library"], None, None);
    assert_eq!(shelf.get(&phone, &path).code(), "forbidden");
    // Reading an image is no view.
    assert_eq!(
        shelf.recipients(&said)["items"],
        json!([{"user": "lea", "views": true}])
    );
    let gone = shelf.call(
        &shelf.lea,
        "DELETE",
        &format!("/messages/{said}"),
        &Value::Null,
    );
    assert_eq!(gone.status, 204);
    assert_eq!(shelf.get(&shelf.lea, &path).status, 404);
    assert_eq!(shelf.get(&shelf.ada, &path).status, 200);
    shelf.call(
        &shelf.ada,
        "DELETE",
        "/admin/users/lea?confirm=lea",
        &Value::Null,
    );
    assert_eq!(shelf.get(&shelf.ada, &path).status, 404); // erased with its last message
}

#[test]
fn an_answer() {
    // L-5.9-46
    let shelf = rich_shelf();
    let phone = shelf.pair("lea", "phone", &ALL, None, None);
    let said = shelf.answer(json!({"everyone": true, "actions": [yes_no()]}));
    let said = said.json()["id"].as_str().unwrap().to_owned();
    let plain = shelf.answer(json!({"user": "lea"})).json()["id"].clone();
    let plain = plain.as_str().unwrap();
    let choose = |token: &str, id: &str, choice: Value| {
        let body = json!({"schema": 1, "choice": choice});
        shelf.call(token, "PUT", &format!("/messages/{id}/answer"), &body)
    };
    shelf.clock.fetch_add(42, Ordering::SeqCst);
    assert_eq!(choose(&shelf.lea, &said, json!("yes")).status, 204);
    assert_eq!(choose(&phone, &said, json!("no")).status, 204);
    for token in [&shelf.lea, &phone] {
        let page = shelf.get(token, "/messages").json();
        assert_eq!(page["items"][1]["actions"][0]["chosen"], "no");
    }
    let other = shelf.get(&shelf.noa, "/messages").json();
    assert!(other["items"][0]["actions"][0].get("chosen").is_none());
    for bad in [json!("maybe"), json!(3), Value::Null] {
        assert_eq!(choose(&shelf.lea, &said, bad).code(), "bad_request");
    }
    let yes = || json!("yes");
    assert_eq!(choose(&shelf.lea, plain, yes()).code(), "bad_request");
    assert_eq!(choose(&shelf.noa, plain, yes()).code(), "not_found");
    let listed = shelf.get(&shelf.ada, "/admin/messages").json();
    assert!(listed["items"][1]["actions"][0].get("chosen").is_none());
    assert_eq!(
        shelf.recipients(&said)["items"],
        json!([
            {"user": "ada", "views": false},
            {"user": "lea", "views": false, "answer": {"choice": "no", "time": MINUTE}},
            {"user": "noa", "views": false},
        ])
    );
}

#[test]
fn what_was_seen_is_for_who_agrees() {
    // L-5.9-53, L-5.9-57 to L-5.9-59
    let shelf = rich_shelf();
    let id = |answer: Answer| answer.json()["id"].as_str().unwrap().to_owned();
    let said = id(shelf.answer(json!({"everyone": true})));
    let mine = id(shelf.write(&shelf.lea, json!({})));
    let seen = |ids: &[&str], up_to: Option<&str>| {
        let mut body = json!({"schema": 1, "seen": ids});
        if let Some(up_to) = up_to {
            body["up_to"] = json!(up_to);
        }
        shelf
            .call(&shelf.lea, "POST", "/messages/read", &body)
            .status
    };
    let share = |views: Value| {
        let body = json!({"schema": 1, "views": views});
        shelf.call(&shelf.lea, "PATCH", "/account", &body)
    };
    let lea = || {
        let page = shelf.recipients(&said);
        let items = page["items"].as_array().unwrap().clone();
        items.into_iter().find(|r| r["user"] == "lea").unwrap()
    };
    assert_eq!(shelf.get(&shelf.lea, "/account").json()["views"], false);
    assert_eq!(seen(&[&said], None), 204);
    assert_eq!(lea(), json!({"user": "lea", "views": false}));
    let agreed = share(json!(true));
    assert_eq!(
        (agreed.status, &agreed.json()["views"]),
        (200, &json!(true))
    );
    assert_eq!(lea(), json!({"user": "lea", "views": true})); // nothing of before
    shelf.clock.fetch_add(42, Ordering::SeqCst);
    assert_eq!(seen(&[&said, &mine, "m_gone"], None), 204);
    assert_eq!(lea()["seen"], json!(MINUTE));
    let unread = || shelf.get(&shelf.lea, "/messages").json()["unread"].clone();
    assert_eq!(unread(), 1); // seen is not read
    assert_eq!((seen(&[], None), seen(&["m"; 101], None)), (400, 400));
    assert_eq!(seen(&[&said], Some("m_gone")), 404);
    assert_eq!(seen(&[&said], Some(&said)), 204);
    assert_eq!(unread(), 0);
    let nothing = json!({"schema": 1});
    for (method, path) in [("PATCH", "/account"), ("POST", "/messages/read")] {
        let refused = shelf.call(&shelf.lea, method, path, &nothing);
        assert_eq!(refused.code(), "bad_request");
    }
    for bad in [json!("yes"), Value::Null] {
        assert_eq!(share(bad).code(), "bad_request");
    }
    share(json!(false));
    share(json!(true));
    assert_eq!(lea(), json!({"user": "lea", "views": true}));
    seen(&[&said], None);
    let off = parts(|p| p.views = false);
    shelf.server.set_message_parts(off).unwrap();
    assert_eq!(lea(), json!({"user": "lea"}));
    assert_eq!(share(json!(true)).code(), "forbidden");
    assert_eq!(share(json!(false)).status, 200);
    let all = MessageParts::default();
    shelf.server.set_message_parts(all).unwrap();
    assert_eq!(lea(), json!({"user": "lea", "views": false}));
}

#[test]
fn whom_a_message_went_to() {
    // L-5.9-59: who removed it as any other, nobody who is gone, and no message of an account
    let shelf = rich_shelf();
    let said = shelf.answer(json!({"everyone": true})).json()["id"].clone();
    let said = said.as_str().unwrap();
    let remove = |path: &str, token: &str| shelf.call(token, "DELETE", path, &Value::Null).status;
    assert_eq!(remove(&format!("/messages/{said}"), &shelf.lea), 204);
    assert_eq!(remove("/admin/users/noa?confirm=noa", &shelf.ada), 204);
    let path = format!("/admin/messages/{said}/recipients");
    let first = shelf.get(&shelf.ada, &format!("{path}?page_size=1")).json();
    assert_eq!(
        (strings(&first, "user"), &first["total"]),
        (vec!["ada".to_owned()], &json!(2))
    );
    let next = first["next"].as_str().unwrap();
    let rest = shelf
        .get(&shelf.ada, &format!("{path}?cursor={next}"))
        .json();
    assert_eq!(strings(&rest, "user"), ["lea"]);
    let found = shelf.server.message_recipients(said).unwrap();
    assert_eq!(
        found.iter().map(|r| r.user.as_str()).collect::<Vec<_>>(),
        ["ada", "lea"]
    );
    let mine = shelf.write(&shelf.lea, json!({})).json()["id"].clone();
    let own = format!("/admin/messages/{}/recipients", mine.as_str().unwrap());
    assert_eq!(shelf.get(&shelf.ada, &own).code(), "not_found");
    assert_eq!(shelf.get(&shelf.lea, &path).code(), "forbidden");
}

#[test]
fn an_image_no_message_names_goes_after_a_day() {
    // L-5.9-36
    let shelf = rich_shelf();
    let image = shelf.server.keep_message_image(&picture("A PNG")).unwrap();
    let path = format!("/messages/images/{image}");
    shelf.clock.fetch_add(DAY - 1, Ordering::SeqCst);
    shelf.answer(json!({"user": "lea"}));
    assert_eq!(shelf.get(&shelf.ada, &path).status, 200);
    shelf.clock.fetch_add(2, Ordering::SeqCst);
    let named = json!({"user": "lea", "image": {"sha256": image}});
    assert_eq!(shelf.answer(named).code(), "bad_request");
    assert_eq!(shelf.get(&shelf.ada, &path).status, 404);
}

// The contracts of the stores.

#[test]
fn a_device_says_its_app_and_when_it_came() {
    let shelf = shelf();
    let old = app("Paper Shelf", "2.1.0");
    shelf.pair("lea", "console", &ALL, Some(&old), None);
    let id = shelf.device_id("console");
    let newer = app("Paper Shelf", "2.2.0");
    let changed = shelf
        .tokens
        .update_device(&id, None, Some(&newer))
        .unwrap()
        .unwrap();
    assert_eq!(
        (changed.app.as_ref(), changed.device.as_str()),
        (Some(&newer), "console")
    );
    let changed = shelf
        .tokens
        .update_device(&id, Some("Salon"), None)
        .unwrap()
        .unwrap();
    assert_eq!(changed.app, Some(newer)); // not named: left as it is
    shelf.tokens.used(&id, NOW).unwrap();
    let count = shelf.tokens.list().unwrap().len();
    shelf.tokens.used("d_0000000000000000", NOW).unwrap(); // revoked meanwhile: nothing to say
    let none = shelf
        .tokens
        .update_device("d_0000000000000000", Some("x"), None);
    assert!(none.unwrap().is_none());
    let all = shelf.tokens.list().unwrap();
    assert_eq!(all.len(), count);
    let found = all.iter().find(|(_, r)| r.id == id).unwrap();
    assert_eq!(found.1.last_used, Some(NOW));
}

fn deed(n: usize, user: &str, kind: &str, time: i64) -> StoredActivity {
    let mut made = StoredActivity::new(&format!("a_{n}"), user, kind, time, "console", "d_1");
    made.platform = Some("switch".to_owned());
    made.title_id = Some(GAME.to_owned());
    made
}

fn deeds(store: &dyn ActivityStore, user: &str, since: i64) -> Vec<String> {
    let found = store.activity(user, since).unwrap();
    found.into_iter().map(|i| i.id).collect()
}

fn an_activity_store(make: &dyn Fn() -> Arc<dyn ActivityStore>) {
    let store = make();
    assert!(store.add(deed(1, "lea", "save", NOW), 0).unwrap());
    assert!(store.add(deed(2, "lea", "signed_in", NOW), 0).unwrap());
    assert!(store.add(deed(3, "ada", "save", NOW), 0).unwrap());
    assert_eq!(deeds(store.as_ref(), "lea", 0), ["a_2", "a_1"]); // the newest first
    store.forget("lea").unwrap();
    assert!(deeds(store.as_ref(), "lea", 0).is_empty());
    assert_eq!(deeds(store.as_ref(), "ada", 0), ["a_3"]);

    // L-5.8-11: a download once a day, by device and title
    let store = make();
    let get = |n, user, time| deed(n, user, "download", time);
    assert!(store.add(get(1, "lea", NOW), NOW - DAY).unwrap());
    assert!(!store.add(get(2, "lea", NOW), NOW - DAY).unwrap());
    let mut other = get(3, "lea", NOW);
    other.device_id = "d_2".to_owned();
    assert!(store.add(other, NOW - DAY).unwrap());
    let mut other = get(4, "lea", NOW);
    other.title_id = Some(UNKNOWN.to_owned());
    assert!(store.add(other, NOW - DAY).unwrap());
    assert!(store.add(get(5, "ada", NOW), NOW - DAY).unwrap());
    assert!(store.add(get(6, "lea", NOW + DAY + 1), NOW + 1).unwrap());

    // L-5.8-12: in time
    let store = make();
    store.add(deed(1, "lea", "save", NOW), 0).unwrap();
    store.add(deed(2, "lea", "save", NOW + DAY), 0).unwrap();
    assert_eq!(deeds(store.as_ref(), "lea", NOW), ["a_2"]);
    store.purge(NOW).unwrap();
    assert_eq!(deeds(store.as_ref(), "lea", 0), ["a_2"]);

    // Bounded, by account
    let store = make();
    store.add(deed(0, "ada", "save", NOW), 0).unwrap();
    for n in 1..ACTIVITY_LIMIT + 3 {
        store.add(deed(n, "lea", "save", NOW), 0).unwrap();
    }
    let found = deeds(store.as_ref(), "lea", 0);
    assert_eq!(
        (found.len(), found.last().unwrap().as_str()),
        (ACTIVITY_LIMIT, "a_3")
    );
    assert_eq!(deeds(store.as_ref(), "ada", 0), ["a_0"]);
}

fn letter(n: usize, user: Option<&str>, sender: &str) -> StoredMessage {
    let by = if sender == "account" {
        user.unwrap()
    } else {
        "ada"
    };
    let (id, client) = (n.to_string(), format!("client-{n:016}"));
    StoredMessage::new(
        &id,
        sender,
        by,
        user,
        &client,
        NOW,
        &format!("Message {n}\nof two lines"),
    )
}

fn ids(
    found: std::result::Result<Vec<StoredMessage>, lantern_protocol::server::StoreError>,
) -> Vec<String> {
    found.unwrap().into_iter().map(|m| m.id).collect()
}

fn a_message_store_keeps_whole_and_once(make: &dyn Fn() -> Arc<dyn MessageStore>) {
    // L-5.9-7, L-5.9-9
    let store = make();
    let mut full = letter(1, Some("lea"), "server");
    full.language = Some("fr".to_owned());
    full.reply_to = Some("m_0".to_owned());
    full.subject = Some(Subject {
        kind: "title".to_owned(),
        platform: "switch".to_owned(),
        ident: GAME.to_owned(),
    });
    full.level = Some("important".to_owned());
    full.expires = Some(NOW + DAY);
    full.author = Some("Ada".to_owned());
    full.device = Some("console".to_owned());
    let kept = store.add(full.clone(), &[], None).unwrap();
    assert!(kept.seq > 0);
    full.seq = kept.seq;
    assert_eq!(kept, full);
    let mut again = full.clone();
    again.id = "m_other".to_owned();
    again.body = "else".to_owned();
    assert_eq!(store.add(again, &[], None).unwrap(), kept);
    let find = |sender, by| store.find(sender, by, &full.client_id).unwrap();
    assert_eq!(find("server", "ada"), Some(kept.clone()));
    assert_eq!(
        (find("account", "ada"), find("server", "lea")),
        (None, None)
    );
    let next = store
        .add(letter(2, Some("lea"), "account"), &[], None)
        .unwrap();
    assert!(next.seq > kept.seq);
    assert_eq!(ids(store.view("lea")), ["1", "2"]);
    assert!(ids(store.view("ada")).is_empty());
}

fn a_message_store_keeps_each_accounts_own_view(make: &dyn Fn() -> Arc<dyn MessageStore>) {
    // L-5.9-14, L-5.9-15, L-5.9-17
    let store = make();
    let to = ["lea".to_owned(), "ada".to_owned()];
    let everyone = store.add(letter(1, None, "server"), &to, None).unwrap();
    let mine = store
        .add(letter(2, Some("lea"), "account"), &[], None)
        .unwrap();
    assert_eq!(ids(store.view("lea")), ["1", "2"]);
    assert_eq!(ids(store.view("ada")), ["1"]);
    assert!(ids(store.view("bob")).is_empty());
    assert_eq!(ids(store.every(Some("lea"))), ["2"]);
    assert_eq!(store.read_up_to("lea").unwrap(), 0);
    assert!(store.mark_read("lea", mine.seq).unwrap());
    assert!(!store.mark_read("lea", everyone.seq).unwrap());
    assert_eq!(store.read_up_to("lea").unwrap(), mine.seq);
    assert_eq!(store.read_up_to("ada").unwrap(), 0);
    store.hide("lea", "1").unwrap();
    store.hide("ada", "2").unwrap(); // not its own: nothing
    assert_eq!(ids(store.view("lea")), ["2"]);
    assert_eq!(ids(store.view("ada")), ["1"]);
    store.hide("lea", "2").unwrap();
    assert!(ids(store.view("lea")).is_empty());
    assert_eq!(ids(store.every(None)), ["1", "2"]);
    store.forget("lea").unwrap();
    assert_eq!(store.read_up_to("lea").unwrap(), 0);
    assert_eq!(ids(store.view("ada")), ["1"]);
    assert_eq!(ids(store.every(None)), ["1"]);
}

fn a_message_store_erases_in_number_and_in_time(make: &dyn Fn() -> Arc<dyn MessageStore>) {
    // L-5.9-19
    let store = make();
    let to = ["lea".to_owned()];
    for n in 1..5 {
        store
            .add(letter(n, Some("lea"), "account"), &[], None)
            .unwrap();
        store
            .add(letter(10 + n, None, "server"), &to, None)
            .unwrap();
    }
    store.trim(Some("lea"), 2).unwrap();
    assert_eq!(ids(store.every(None)), ["11", "12", "3", "13", "4", "14"]);
    store.trim(None, 1).unwrap();
    assert_eq!(ids(store.every(None)), ["3", "4", "14"]);
    let mut late = letter(5, Some("lea"), "account");
    late.created = NOW + DAY;
    late.expires = Some(NOW + 2 * DAY);
    let client = late.client_id.clone();
    store.add(late, &[], None).unwrap();
    store.purge(NOW, NOW + 2 * DAY - 1).unwrap();
    assert_eq!(ids(store.every(None)), ["5"]);
    store.purge(NOW, NOW + 2 * DAY).unwrap();
    assert!(ids(store.every(None)).is_empty());
    assert!(store.find("account", "lea", &client).unwrap().is_none());
}

fn a_message_store_keeps_what_is_beyond_a_text(make: &dyn Fn() -> Arc<dyn MessageStore>) {
    // L-5.9-46, L-5.9-57 to L-5.9-59
    let store = make();
    let image = StoredImage {
        sha256: "ab".repeat(32),
        media_type: "image/png".to_owned(),
        width: 128,
        height: 72,
        size: 3,
    };
    let to = ["lea".to_owned(), "noa".to_owned()];
    let mut full = letter(1, None, "server");
    full.display = Some("poster".to_owned());
    full.rich = Some(vec![MessageBlock::paragraph(&[("Hé", true)])]);
    full.actions = Some(vec![MessageAction::open_screen("updates")]);
    full.image = Some(image.sha256.clone());
    let refused = store.add(full.clone(), &to, None).unwrap_err();
    assert!(refused.is::<NoSuchImage>());
    assert!(ids(store.every(None)).is_empty());
    store.keep_image(&image, b"png", NOW).unwrap();
    full.seq = store.add(full.clone(), &to, None).unwrap().seq;
    assert_eq!(store.view("lea").unwrap(), [full.clone()]);
    let mut other = full.clone();
    assert!(full.same_content(&other));
    other.actions = None;
    assert!(!full.same_content(&other));
    assert_eq!(store.image(&image.sha256).unwrap(), Some(image.clone()));
    let data = |sha256: &str| store.image_data(sha256).unwrap();
    assert_eq!(
        (data(&image.sha256), data("cd")),
        (Some(b"png".to_vec()), None)
    );

    let mine = store
        .add(letter(2, Some("lea"), "server"), &[], None)
        .unwrap();
    let choose = |choice: &str, time: i64| store.answer("lea", "1", choice, time).unwrap();
    assert!(choose("yes", NOW));
    assert!(!choose("yes", NOW + 60));
    assert!(choose("no", NOW + 120));
    assert!(!store.answer("lea", "gone", "no", NOW).unwrap());
    let answers = store.answers("lea").unwrap();
    assert_eq!(
        answers.into_iter().collect::<Vec<_>>(),
        [("1".to_owned(), "no".to_owned())]
    );
    assert!(store.answers("noa").unwrap().is_empty());

    let seen = ["1".to_owned(), "gone".to_owned()];
    store.saw("lea", &seen, NOW).unwrap(); // not agreed: nothing
    assert!(!store.shares_views("lea").unwrap());
    store.share_views("lea", true).unwrap();
    store.share_views("lea", true).unwrap();
    assert!(store.shares_views("lea").unwrap());
    store.saw("lea", &seen, NOW + 60).unwrap();
    store.saw("lea", &seen, NOW + 120).unwrap(); // the first one is kept
    store.hide("lea", "1").unwrap();
    store.hide("lea", "1").unwrap();
    let recipient = |user: &str| Recipient {
        user: user.to_owned(),
        ..Recipient::default()
    };
    let lea = Recipient {
        views: true,
        seen: Some(NOW + 60),
        choice: Some("no".to_owned()),
        answered: Some(NOW + 120),
        ..recipient("lea")
    };
    let whom = |id: &str| store.recipients(id).unwrap();
    assert_eq!(whom("1"), [lea.clone(), recipient("noa")]);
    assert!(whom("gone").is_empty());
    let of_mine = whom(&mine.id);
    assert_eq!(
        (of_mine.len(), of_mine[0].seen, of_mine[0].views),
        (1, None, true)
    );
    store.share_views("lea", false).unwrap();
    store.share_views("lea", true).unwrap();
    assert_eq!(whom("1")[0], Recipient { seen: None, ..lea });
    store.saw("lea", &seen, NOW).unwrap();
    store.stop_views().unwrap();
    assert!(!store.shares_views("lea").unwrap() && whom("1")[0].seen.is_none());
    store.share_views("lea", true).unwrap();
    store.forget("lea").unwrap();
    assert_eq!(whom("1"), [recipient("noa")]);
    assert!(!store.shares_views("lea").unwrap() && store.answers("lea").unwrap().is_empty());

    // An image goes with its last message; one never named, once it is old.
    let unused = StoredImage {
        sha256: "cd".repeat(32),
        ..image.clone()
    };
    store.keep_image(&unused, b"new", NOW - 10).unwrap();
    store.sweep_images(NOW - 10).unwrap();
    assert!(data(&unused.sha256).is_some() && data(&image.sha256).is_some());
    store.keep_image(&unused, b"new", NOW).unwrap();
    store.sweep_images(NOW).unwrap();
    assert!(data(&unused.sha256).is_some()); // it came again
    store.sweep_images(NOW + 1).unwrap();
    assert!(data(&unused.sha256).is_none() && data(&image.sha256).is_some());
    store.purge(NOW, NOW).unwrap();
    store.sweep_images(0).unwrap();
    assert!(data(&image.sha256).is_none());
}

fn a_message_store_keeps_whom_it_was_chosen_for(make: &dyn Fn() -> Arc<dyn MessageStore>) {
    // L-5.9-48, L-5.9-51
    let store = make();
    let target = |console: &str, homebrew: &str, device: &str| Target {
        console: console.to_owned(),
        homebrew: homebrew.to_owned(),
        device: device.to_owned(),
    };
    let console = target("console-1", "org.example.shelf", "Switch");
    let notes = target("console-1", "org.example.notes", "Switch");
    let other = target("console-2", "org.example.shelf", "Deck");
    let all = [console.clone(), notes.clone(), other.clone()];
    let put = |n, user, targets| store.add(letter(n, Some(user), "server"), &[], targets);
    put(1, "lea", Some(&all[..])).unwrap();
    put(2, "ada", Some(&all[..1])).unwrap();
    put(3, "lea", None).unwrap();
    put(4, "lea", Some(&[])).unwrap(); // chosen, though it names none
    let named = |user| {
        let mut found: Vec<_> = store.targets(user).unwrap().into_iter().collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        found
    };
    let is = |n: usize, targets: &[Target]| (n.to_string(), targets.to_vec());
    assert_eq!(named(Some("lea")), [is(1, &all), is(4, &[])]);
    let key = TelemetryKey::new("lea", &console.console, &console.homebrew);
    store.untarget(Some(&key)).unwrap();
    let left = [is(1, &[notes, other]), is(2, &all[..1]), is(4, &[])];
    assert_eq!(named(None), left);
    store.untarget(None).unwrap();
    assert_eq!(named(None), [is(1, &[]), is(2, &[]), is(4, &[])]);
    store.forget("ada").unwrap();
    assert_eq!(named(None), [is(1, &[]), is(4, &[])]);
}

#[test]
fn the_stores_in_memory_keep_the_contracts() {
    an_activity_store(&|| Arc::new(MemoryActivity::new()));
    let make = || Arc::new(MemoryMessages::new()) as Arc<dyn MessageStore>;
    a_message_store_keeps_whole_and_once(&make);
    a_message_store_keeps_each_accounts_own_view(&make);
    a_message_store_erases_in_number_and_in_time(&make);
    a_message_store_keeps_what_is_beyond_a_text(&make);
    a_message_store_keeps_whom_it_was_chosen_for(&make);
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use std::path::{Path, PathBuf};

    use lantern_protocol::server::{
        SqliteAccounts, SqliteActivity, SqliteEvents, SqliteJournal, SqliteMessages,
        SqliteRequests, SqliteSync, SqliteTelemetry, StoreError, StoreSchemaError,
    };
    use rusqlite::Connection;

    use super::*;

    /// A folder of the test's own, erased with it.
    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let path = std::env::temp_dir().join(format!(
                "lantern-sqlite-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        /// A file that is not there yet.
        fn file(&self) -> PathBuf {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            self.0
                .join(format!("{}.sqlite3", NEXT.fetch_add(1, Ordering::SeqCst)))
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Opens a store and says why it did not.
    type Open = fn(&Path) -> std::result::Result<(), StoreError>;
    const OPEN: [(&str, Open); 8] = [
        ("accounts", |path| SqliteAccounts::open(path).map(drop)),
        ("activity", |path| SqliteActivity::open(path).map(drop)),
        ("events", |path| SqliteEvents::open(path).map(drop)),
        ("journal", |path| SqliteJournal::open(path).map(drop)),
        ("messages", |path| SqliteMessages::open(path).map(drop)),
        ("requests", |path| SqliteRequests::open(path).map(drop)),
        ("sync", |path| SqliteSync::open(path).map(drop)),
        ("telemetry", |path| SqliteTelemetry::open(path).map(drop)),
    ];

    /// The schema of a file of `what`.
    fn schema(what: &str) -> i64 {
        if what == "accounts" { 2 } else { 1 }
    }

    #[test]
    fn the_stores_in_a_file_keep_the_contracts() {
        let folder = Folder::new();
        an_activity_store(&|| Arc::new(SqliteActivity::open(folder.file()).unwrap()));
        let make =
            || Arc::new(SqliteMessages::open(folder.file()).unwrap()) as Arc<dyn MessageStore>;
        a_message_store_keeps_whole_and_once(&make);
        a_message_store_keeps_each_accounts_own_view(&make);
        a_message_store_erases_in_number_and_in_time(&make);
        a_message_store_keeps_what_is_beyond_a_text(&make);
        a_message_store_keeps_whom_it_was_chosen_for(&make);
    }

    #[test]
    fn what_a_file_keeps_survives_a_restart() {
        let folder = Folder::new();
        let path = folder.file();
        let mut whole = deed(1, "lea", "download", NOW);
        whole.name = Some("Frost Valley".to_owned());
        let mut homebrew = StoredActivity::new("a_2", "lea", "download", NOW, "console", "d_1");
        homebrew.platform = Some("switch".to_owned());
        homebrew.homebrew = Some("org.example.moonlit".to_owned());
        {
            let store = SqliteActivity::open(&path).unwrap();
            assert!(store.add(whole.clone(), 0).unwrap());
            assert!(store.add(homebrew.clone(), 0).unwrap());
        }
        let store = SqliteActivity::open(&path).unwrap();
        (whole.seq, homebrew.seq) = (1, 2);
        assert_eq!(store.activity("lea", 0).unwrap(), [homebrew, whole.clone()]);
        assert!(!store.add(whole, NOW - DAY).unwrap()); // still once a day

        let path = folder.file();
        let to = ["lea".to_owned(), "lea".to_owned(), "noa".to_owned()];
        let last = {
            let store = SqliteMessages::open(&path).unwrap();
            store.add(letter(1, None, "server"), &to, None).unwrap();
            let mine = store
                .add(letter(2, Some("lea"), "account"), &[], None)
                .unwrap();
            let last = store
                .add(letter(3, Some("lea"), "server"), &[], None)
                .unwrap();
            store.mark_read("lea", mine.seq).unwrap();
            store.hide("lea", "2").unwrap();
            last
        };
        let store = SqliteMessages::open(&path).unwrap();
        assert_eq!(ids(store.view("lea")), ["1", "3"]);
        assert_eq!(ids(store.view("noa")), ["1"]);
        assert_eq!(store.read_up_to("lea").unwrap(), last.seq - 1);
        // An order given once is never given again, even to the only message left.
        store.purge(NOW, NOW).unwrap();
        let next = store
            .add(letter(4, Some("lea"), "server"), &[], None)
            .unwrap();
        assert!(next.seq > last.seq);
    }

    #[test]
    fn a_file_of_a_newer_version_is_left_alone() {
        let folder = Folder::new();
        for (what, open) in OPEN {
            let path = folder.file();
            open(&path).unwrap();
            let db = Connection::open(&path).unwrap();
            db.pragma_update(None, "user_version", 99).unwrap();
            drop(db);
            let before = std::fs::read(&path).unwrap();
            let error = open(&path).unwrap_err();
            let error = error.downcast_ref::<StoreSchemaError>().unwrap();
            assert_eq!(
                (error.what, error.found, error.known),
                (what, 99, schema(what))
            );
            assert!(error.to_string().contains("schema 99"));
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_is_its_owners_and_never_a_link() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let folder = Folder::new();
        for (_, open) in OPEN {
            let path = folder.file();
            open(&path).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);

            let (link, target) = (folder.file(), folder.file());
            symlink(&target, &link).unwrap();
            assert!(open(&link).unwrap_err().to_string().contains("is a link"));
            assert!(!target.exists());
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_is_an_error() {
        let folder = Folder::new();
        for (_, open) in OPEN {
            assert!(open(&folder.0.join("nowhere").join("store")).is_err());
            let path = folder.file();
            std::fs::write(&path, "not a database, whatever its name says").unwrap();
            assert!(open(&path).is_err());
        }
        let path = folder.file();
        let store = SqliteMessages::open(&path).unwrap();
        store
            .add(letter(1, Some("lea"), "server"), &[], None)
            .unwrap();
        let db = Connection::open(&path).unwrap();
        db.execute("UPDATE messages SET created = 'yesterday'", [])
            .unwrap();
        assert!(store.view("lea").is_err());
    }

    #[test]
    fn several_openings_of_a_file_share_it() {
        let folder = Folder::new();
        let path = folder.file();
        std::thread::scope(|threads| {
            for t in 0..4 {
                let path = &path;
                threads.spawn(move || {
                    let store = SqliteActivity::open(path).unwrap();
                    for n in 0..20 {
                        let item = deed(t * 100 + n, "lea", "save", NOW);
                        assert!(store.add(item, 0).unwrap());
                    }
                });
            }
        });
        let store = SqliteActivity::open(&path).unwrap();
        assert_eq!(store.activity("lea", 0).unwrap().len(), 80);
    }

    /// The layout a file has, as `SQLite` tells it.
    fn layout(db: &Connection) -> Vec<(String, String)> {
        let mut read = db
            .prepare("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
            .unwrap();
        let rows = read.query_map([], |row| Ok((row.get(0)?, row.get(1)?)));
        rows.unwrap().map(|row| row.unwrap()).collect()
    }

    /// A version that does not know the parts opens the file as before.
    #[test]
    fn a_file_of_before_gains_the_parts_and_keeps_its_schema() {
        let folder = Folder::new();
        let path = folder.file();
        let added = [
            "message_parts",
            "message_removed",
            "message_answers",
            "message_seen",
            "message_views",
            "message_images",
            "message_targets",
        ];
        SqliteMessages::open(&path)
            .unwrap()
            .add(letter(1, Some("lea"), "server"), &[], None)
            .unwrap();
        let db = Connection::open(&path).unwrap();
        for table in added {
            db.execute(&format!("DROP TABLE {table}"), []).unwrap();
        }
        for n in 2..4 {
            let store = SqliteMessages::open(&path).unwrap();
            let mut new = letter(n, Some("lea"), "server");
            new.actions = Some(vec![MessageAction::open_screen("updates")]);
            store.add(new, &[], None).unwrap();
        }
        let kept = SqliteMessages::open(&path).unwrap().view("lea").unwrap();
        let actions: Vec<bool> = kept.iter().map(|m| m.actions.is_some()).collect();
        assert_eq!(actions, [false, true, true]);
        let number = |sql: &str| db.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
        assert_eq!(number("PRAGMA user_version"), 1);
        db.execute_batch("PRAGMA foreign_keys = ON; DELETE FROM messages")
            .unwrap(); // as that version erases
        assert_eq!(number("SELECT count(*) FROM message_parts"), 0);
    }

    /// The files are those of the Python stores (and so of the TypeScript ones, which have the
    /// same test): the layout is read from their source.
    #[test]
    fn the_files_are_those_of_the_python_stores() {
        let folder = Folder::new();
        for (what, open) in OPEN {
            let path = folder.file();
            open(&path).unwrap();
            let source = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../python/src/lantern/server/sqlite_{what}.py"));
            let source = std::fs::read_to_string(source)
                .unwrap()
                .replace("\r\n", "\n"); // as Git may check it out on Windows
            assert!(source.contains(&format!("\nSCHEMA = {}\n", schema(what))));
            let tables = source.split("_TABLES = \"\"\"").nth(1).unwrap();
            let theirs = Connection::open_in_memory().unwrap();
            theirs
                .execute_batch(tables.split("\"\"\"").next().unwrap())
                .unwrap();
            // What came since, which a file of before gains.
            for later in ["_ADDED = \"\"\"", "_TARGETS = \"\"\""] {
                if let Some(added) = source.split(later).nth(1) {
                    let added = added.split("\"\"\"").next().unwrap();
                    theirs.execute_batch(added).unwrap();
                } else {
                    assert_ne!(what, "messages");
                }
            }
            // The accounts' holds, made at each open.
            if let Some(added) = source.split("_HOLDS = \"\"\"").nth(1) {
                theirs
                    .execute_batch(added.split("\"\"\"").next().unwrap())
                    .unwrap();
            } else {
                assert_ne!(what, "accounts");
            }
            // The accounts' columns added at an open: `_LATER = (("table", "column"), …)`.
            if what == "accounts" {
                let later = source.split("\n_LATER = (").nth(1).unwrap();
                let names: Vec<&str> = later
                    .lines()
                    .next()
                    .unwrap()
                    .split('"')
                    .skip(1)
                    .step_by(2)
                    .collect();
                for pair in names.as_chunks::<2>().0 {
                    let (table, column) = (pair[0], pair[1]);
                    let there: bool = theirs
                        .query_row(
                            "SELECT EXISTS (SELECT 1 FROM pragma_table_info(?) WHERE name = ?)",
                            [table, column],
                            |row| row.get(0),
                        )
                        .unwrap();
                    if !there {
                        theirs
                            .execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} TEXT"))
                            .unwrap();
                    }
                }
            }
            // The rankings', a tuple of statements, each on its line.
            if let Some(added) = source.split("\n_RANKINGS = (\n").nth(1) {
                for line in added.split("\n)\n").next().unwrap().lines() {
                    let sql = line.trim().trim_end_matches(',').trim_matches('"');
                    theirs.execute_batch(sql).unwrap();
                }
            } else {
                assert_ne!(what, "telemetry");
            }
            let ours = Connection::open(&path).unwrap();
            assert_eq!(layout(&ours), layout(&theirs));
        }
    }
}

/// A store of the application's own builds again what it kept, from what it reads.
#[test]
fn stored_records_are_built_again() {
    let shelf = shelf();
    let mut found = shelf.tokens.list().unwrap();
    let (hash, was) = found.pop().unwrap();
    let mut again = TokenRecord::new(
        &was.id,
        &was.account,
        &was.device,
        was.scopes.clone(),
        was.created,
    );
    again.expires = was.expires;
    again.key.clone_from(&was.key);
    again.rating_cap.clone_from(&was.rating_cap);
    again.invitation.clone_from(&was.invitation);
    again.app.clone_from(&was.app);
    again.last_used = was.last_used;
    again.suspended = was.suspended;
    assert_eq!(again, was);
    assert!(shelf.tokens.revoke(&hash).unwrap());
    shelf.tokens.insert(&hash, again).unwrap();
    assert_eq!(shelf.tokens.find(&hash).unwrap(), Some(was));

    let request = StoredRequest::new("r_1", "lea", "switch", GAME, NOW);
    assert_eq!(
        (request.status.as_str(), request.updated, request.reason),
        ("open", None, None)
    );
    let session = UploadSession::new("u_1", "lea", Save::default(), NOW);
    assert_eq!((session.offset, session.expires), (0, NOW));
    let scopes = vec!["library".to_owned()];
    let invitation = Invitation::new("i_1", "ABCD-EFGH-JKMN-PQRS", "lea", scopes, NOW + DAY, NOW);
    assert!(invitation.redeemable(NOW));
    assert!(!invitation.redeemable(NOW + DAY));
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

fn client(shelf: &Shelf, token: &str) -> Client<InMemory> {
    let mut options = ClientOptions::new(Arc::new(Counter));
    options.platform = Some("switch".to_owned());
    let transport = InMemory(Arc::clone(&shelf.server));
    let mut client = Client::new("https://shelf.example.org", transport, options).unwrap();
    client.set_token(Some(token), None).unwrap();
    client
}

#[test]
fn the_client_and_the_server_agree() {
    // L-5.8-8, L-5.9-8
    let shelf = shelf();
    let mut c = client(&shelf, &shelf.lea);
    let mut ada = client(&shelf, &shelf.ada);
    let one = AdminList {
        page_size: Some(1),
        ..AdminList::default()
    };
    let me = c.account().unwrap();
    assert_eq!((me.name.as_str(), me.device.current), ("lea", Some(true)));
    let now = app("Paper Shelf", "2");
    let device = c.update_current_device(Some("Den"), Some(&now)).unwrap();
    assert_eq!(device.app, Some(now));
    shelf.pair("lea", "phone", &ALL, None, None);
    assert_eq!(c.account_devices(&one).unwrap().total, Some(2));
    let devices = c.all_account_devices(&one).unwrap();
    assert_eq!(devices.len(), 2);
    assert_eq!(
        devices.iter().filter(|d| d.current == Some(true)).count(),
        1
    );
    c.request_title(UNKNOWN, None).unwrap();
    let kinds: Vec<String> = c
        .all_account_activity(&one)
        .unwrap()
        .into_iter()
        .map(|i| i.kind)
        .collect();
    assert_eq!(kinds, ["request", "signed_in"]);
    c.erase_activity().unwrap();
    assert!(c.account_activity(&one).unwrap().items.is_empty());

    let mut draft = MessageCreate::new("Hello", &c.new_client_id());
    draft.language = Some("en".to_owned());
    draft.subject = Some(MessageSubject::title("switch", GAME));
    let sent = c.send_message(&draft).unwrap();
    assert_eq!(c.send_message(&draft).unwrap(), sent);
    draft.body = "Else".to_owned();
    let refused = c.send_message(&draft).unwrap_err();
    assert!(matches!(refused, Error::Problem(p) if p.kind == ProblemKind::Conflict));
    let mut back = AdminMessageCreate::to("lea", "Hi", &ada.new_client_id());
    back.reply_to = Some(sent.id.clone());
    let answer = ada.send_admin_message(&back).unwrap();
    let all = c.all_messages(&one).unwrap();
    let all: Vec<&str> = all.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(all, [answer.id.as_str(), sent.id.as_str()]);
    assert_eq!(c.messages(&one).unwrap().unread, 1);
    c.mark_messages_read(&answer.id).unwrap();
    assert_eq!(c.messages(&one).unwrap().unread, 0);
    c.remove_message(&sent.id).unwrap();
    assert_eq!(c.all_messages(&one).unwrap().len(), 1);
    ada.send_admin_message(&AdminMessageCreate::to_everyone(
        "Hi all",
        &ada.new_client_id(),
    ))
    .unwrap();
    let mut of = AdminMessagesOptions {
        user: Some("lea".to_owned()),
        list: one,
    };
    assert_eq!(ada.all_admin_messages(&of).unwrap().len(), 2);
    of.user = None;
    assert_eq!(ada.admin_messages(&of).unwrap().total, Some(3));

    assert_eq!(c.server_icon().unwrap(), Some(demo::png(96)));
    assert!(c.sign_out());
    let gone = c.account().unwrap_err();
    assert!(matches!(gone, Error::Problem(p) if p.kind == ProblemKind::Unauthorized));
    assert_eq!(shelf.get(&shelf.lea, "/account").status, 401);
}

#[test]
fn the_client_and_the_server_agree_on_the_parts() {
    // L-5.9-46, L-5.9-56
    let shelf = rich_shelf();
    let mut c = client(&shelf, &shelf.lea);
    let mut ada = client(&shelf, &shelf.ada);
    let data = picture("A PNG");
    let image = ada.keep_message_image(&data).unwrap();
    assert_eq!(image, sha256_hex(&data));
    let mut message = AdminMessageCreate::to_everyone("", &ada.new_client_id()).with_rich(vec![
        MessageBlock::heading(&[("Hello", false)]),
        MessageBlock::list(&[&[("One ", false), ("two", true)], &[("x", false)]]),
    ]);
    message.display = Some("banner".to_owned());
    message.expires = Some(SOON.to_owned());
    message.image = Some(AdminMessageCreateImage::new(&image));
    message.actions = Some(vec![
        MessageAction::answer(&[("yes", "It works"), ("no", "Still broken")]),
        MessageAction::get_title("switch", GAME, None),
        MessageAction::link("https://games.example.org/", Some("More")),
    ]);
    let made = ada.send_admin_message(&message).unwrap();
    let one = AdminList {
        page_size: Some(1),
        ..AdminList::default()
    };
    let mine = c.messages(&one).unwrap().items.remove(0);
    assert_eq!((&mine.id, mine.body.as_str()), (&made.id, PLAIN));
    assert_eq!(mine.rich, message.rich);
    let shown = c.message_image(mine.image.as_ref().unwrap()).unwrap();
    assert_eq!(shown, Some(data));
    c.answer_message(&mine.id, "yes").unwrap();
    let actions = c.messages(&one).unwrap().items.remove(0).actions.unwrap();
    assert_eq!(actions[0].extra["chosen"], "yes");
    assert!(!c.say_seen(&[&mine.id]).unwrap());
    assert_eq!(c.share_views(true).unwrap().views, Some(true));
    assert!(c.say_seen(&[&mine.id, &mine.id]).unwrap());
    let whom = ada.all_admin_message_recipients(&mine.id, &one).unwrap();
    let whom: Vec<_> = whom
        .iter()
        .map(|r| {
            let choice = r.answer.as_ref().map(|a| a.choice.as_str());
            (r.user.as_str(), r.views, r.seen.is_some(), choice)
        })
        .collect();
    assert_eq!(
        whom,
        [
            ("ada", Some(false), false, None),
            ("lea", Some(true), true, Some("yes")),
            ("noa", Some(false), false, None),
        ]
    );
    let page = ada.admin_message_recipients(&mine.id, &one).unwrap();
    assert_eq!((page.total, page.items.len()), (Some(3), 1));
    assert_eq!(c.share_views(false).unwrap().views, Some(false));
}
