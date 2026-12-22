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
use lantern_protocol::client::{AdminList, AdminMessagesOptions, Client, ClientOptions, Entropy};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::events::KNOWN_EVENTS;
use lantern_protocol::generated::models::{
    AdminMessageCreate, ClientApp, MessageCreate, MessageSubject, RatingCap, Save,
};
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::server::{
    ACTIVITY_LIMIT, AccountInfo, ActivityStore, Auth, Body, EventOptions, Invitation,
    MemoryAccounts, MemoryActivity, MemoryMessages, MemoryRequests, MemorySaves, MemoryTokens,
    MessageLimits, MessageStore, Options, Request, SaveOptions, Server, StoredActivity,
    StoredMessage, StoredRequest, Subject, Text, TokenRecord, Tokens, UploadSession,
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
        let all = self.tokens.list();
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
        let left = shelf.tokens.list();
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
    assert!(shelf.server.revoke_device(&shelf.device_id("phone")));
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
        [json!({"schema": 1, "id": said, "from": "server", "unread": 1})]
    );
    assert_eq!(
        events(&shelf.ada, &since),
        [json!({"schema": 1, "id": said, "from": "server"})]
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
    let count = shelf.tokens.list().len();
    shelf.tokens.used("d_0000000000000000", NOW).unwrap(); // revoked meanwhile: nothing to say
    let none = shelf
        .tokens
        .update_device("d_0000000000000000", Some("x"), None);
    assert!(none.unwrap().is_none());
    let all = shelf.tokens.list();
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
    let kept = store.add(full.clone(), &[]).unwrap();
    assert!(kept.seq > 0);
    full.seq = kept.seq;
    assert_eq!(kept, full);
    let mut again = full.clone();
    again.id = "m_other".to_owned();
    again.body = "else".to_owned();
    assert_eq!(store.add(again, &[]).unwrap(), kept);
    let find = |sender, by| store.find(sender, by, &full.client_id).unwrap();
    assert_eq!(find("server", "ada"), Some(kept.clone()));
    assert_eq!(
        (find("account", "ada"), find("server", "lea")),
        (None, None)
    );
    let next = store.add(letter(2, Some("lea"), "account"), &[]).unwrap();
    assert!(next.seq > kept.seq);
    assert_eq!(ids(store.view("lea")), ["1", "2"]);
    assert!(ids(store.view("ada")).is_empty());
}

fn a_message_store_keeps_each_accounts_own_view(make: &dyn Fn() -> Arc<dyn MessageStore>) {
    // L-5.9-14, L-5.9-15, L-5.9-17
    let store = make();
    let to = ["lea".to_owned(), "ada".to_owned()];
    let everyone = store.add(letter(1, None, "server"), &to).unwrap();
    let mine = store.add(letter(2, Some("lea"), "account"), &[]).unwrap();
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
        store.add(letter(n, Some("lea"), "account"), &[]).unwrap();
        store.add(letter(10 + n, None, "server"), &to).unwrap();
    }
    store.trim(Some("lea"), 2).unwrap();
    assert_eq!(ids(store.every(None)), ["11", "12", "3", "13", "4", "14"]);
    store.trim(None, 1).unwrap();
    assert_eq!(ids(store.every(None)), ["3", "4", "14"]);
    let mut late = letter(5, Some("lea"), "account");
    late.created = NOW + DAY;
    late.expires = Some(NOW + 2 * DAY);
    let client = late.client_id.clone();
    store.add(late, &[]).unwrap();
    store.purge(NOW, NOW + 2 * DAY - 1).unwrap();
    assert_eq!(ids(store.every(None)), ["5"]);
    store.purge(NOW, NOW + 2 * DAY).unwrap();
    assert!(ids(store.every(None)).is_empty());
    assert!(store.find("account", "lea", &client).unwrap().is_none());
}

#[test]
fn the_stores_in_memory_keep_the_contracts() {
    an_activity_store(&|| Arc::new(MemoryActivity::new()));
    let make = || Arc::new(MemoryMessages::new()) as Arc<dyn MessageStore>;
    a_message_store_keeps_whole_and_once(&make);
    a_message_store_keeps_each_accounts_own_view(&make);
    a_message_store_erases_in_number_and_in_time(&make);
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use std::path::{Path, PathBuf};

    use lantern_protocol::server::{SqliteActivity, SqliteMessages, StoreError, StoreSchemaError};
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
    const OPEN: [(&str, Open); 2] = [
        ("activity", |path| SqliteActivity::open(path).map(drop)),
        ("messages", |path| SqliteMessages::open(path).map(drop)),
    ];

    #[test]
    fn the_stores_in_a_file_keep_the_contracts() {
        let folder = Folder::new();
        an_activity_store(&|| Arc::new(SqliteActivity::open(folder.file()).unwrap()));
        let make =
            || Arc::new(SqliteMessages::open(folder.file()).unwrap()) as Arc<dyn MessageStore>;
        a_message_store_keeps_whole_and_once(&make);
        a_message_store_keeps_each_accounts_own_view(&make);
        a_message_store_erases_in_number_and_in_time(&make);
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
            store.add(letter(1, None, "server"), &to).unwrap();
            let mine = store.add(letter(2, Some("lea"), "account"), &[]).unwrap();
            let last = store.add(letter(3, Some("lea"), "server"), &[]).unwrap();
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
        let next = store.add(letter(4, Some("lea"), "server"), &[]).unwrap();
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
            assert_eq!((error.what, error.found, error.known), (what, 99, 1));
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
        store.add(letter(1, Some("lea"), "server"), &[]).unwrap();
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
            assert!(source.contains("\nSCHEMA = 1\n"));
            let tables = source.split("_TABLES = \"\"\"").nth(1).unwrap();
            let theirs = Connection::open_in_memory().unwrap();
            theirs
                .execute_batch(tables.split("\"\"\"").next().unwrap())
                .unwrap();
            let ours = Connection::open(&path).unwrap();
            assert_eq!(layout(&ours), layout(&theirs));
        }
    }
}

/// A store of the application's own builds again what it kept, from what it reads.
#[test]
fn stored_records_are_built_again() {
    let shelf = shelf();
    let mut found = shelf.tokens.list();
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
    assert_eq!(again, was);
    assert!(shelf.tokens.revoke(&hash));
    shelf.tokens.insert(&hash, again).unwrap();
    assert_eq!(shelf.tokens.find(&hash), Some(was));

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
