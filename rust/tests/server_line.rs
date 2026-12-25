//! A server whose files wait (SPEC.md § 25): what it asks of the application's
//! line, and what it says of it.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::io::Read;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use common::demo;
use common::line::Line;
use lantern_protocol::client::Entropy;
use lantern_protocol::generated::models::{App, QueuePlace};
use lantern_protocol::server::{
    AccountInfo, Auth, Body, EventOptions, FileLine, LineCaller, LineFile, MemoryAccounts,
    MemoryLibrary, MemoryTokens, Options, PlannedMaintenance, Problem, Request, Server, StoreError,
    TokenRecord, Tokens, token_hash,
};
use lantern_protocol::transfers::{Pace, PaceOn};
use lantern_protocol::transport::Headers;
use serde_json::{Value, json};

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .to_le_bytes();
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n[i % 8].wrapping_add(u8::try_from(i / 8 % 251).unwrap());
        }
    }
}

const NOW: i64 = 1_798_100_000;
const NOOR: &str = "et_reader-0123456789";
const MIRA: &str = "et_owner-0123456789";
const YES: (&str, &str) = ("Lantern-Queue", "?1");

struct Rig {
    server: Arc<Server>,
    line: Arc<Line>,
    /// Its path, and its SHA-256.
    file: String,
    sha256: String,
    pace: Arc<Mutex<Option<Pace>>>,
    failures: Arc<Mutex<Vec<String>>>,
}

struct Said {
    status: u16,
    headers: Headers,
    doc: Value,
}

/// A server whose line has one turn, which somebody else holds, and two passes.
fn rig(public: bool) -> Rig {
    let library = MemoryLibrary::new(demo::BASE, Arc::new(Counter));
    let mut app = App::default();
    app.platform = "switch".into();
    app.title_id = "0100AB1200010000".into();
    app.app_id = "0100AB1200010000".into();
    app.r#type = "base".into();
    app.format = "nsp".into();
    let bytes = demo::blob("a game that others are served before", 300_000);
    library.add_app_bytes(app, bytes).unwrap();
    let accounts = Arc::new(MemoryAccounts::new());
    let tokens = Arc::new(MemoryTokens::new());
    for (token, name) in [(MIRA, "mira"), (NOOR, "noor")] {
        accounts.insert(AccountInfo::new(name, &["library"]));
        let scopes = vec!["library".to_owned()];
        let record = TokenRecord::new(&format!("d_{name}"), name, "Console", scopes, NOW);
        tokens.insert(&token_hash(token), record).unwrap();
    }
    let mut auth = Auth::new(accounts, tokens, Arc::new(Counter));
    (auth.bearer_only, auth.public) = (true, public);
    let clock = Arc::new(AtomicI64::new(NOW));
    let now: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(move || clock.load(Ordering::SeqCst));
    let line = Arc::new(Line::new(1, 2, Arc::clone(&now)));
    let pace: Arc<Mutex<Option<Pace>>> = Arc::default();
    let failures: Arc<Mutex<Vec<String>>> = Arc::default();
    let (paced, failed) = (Arc::clone(&pace), Arc::clone(&failures));
    let mut options = Options::new(demo::UID, "Test shelf", &Counter);
    options.auth = Some(auth);
    options.events = Some(EventOptions::new(&Counter));
    options.queue = Some(Arc::clone(&line) as _);
    options.clock = now;
    options.pace = Some(Arc::new(move |_| Ok(*paced.lock().unwrap())));
    options.on_error = Some(Arc::new(move |_, what| {
        failed.lock().unwrap().push(what.to_owned());
    }));
    let server = Arc::new(Server::new(Arc::new(library), options).unwrap());
    line.joins(&server);
    line.hold();
    let mut rig = Rig {
        server,
        line,
        file: String::new(),
        sha256: String::new(),
        pace,
        failures,
    };
    let apps = rig.get("/apps", NOOR).doc;
    let app = &apps["items"][0];
    rig.file = app["file"].as_str().unwrap().into();
    rig.sha256 = app["sha256"].as_str().unwrap().into();
    rig
}

impl Rig {
    fn request(&self, method: &str, path: &str, token: &str, more: &[(&str, &str)]) -> Request {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let path = match path {
            "file" => self.file.clone(),
            path if path.starts_with("/.") => path.to_owned(),
            path => format!("{}/v1{path}", demo::BASE),
        };
        let mut headers = Headers::new();
        headers.set("Host", "shelf.example.org");
        if !token.is_empty() {
            headers.set("Authorization", format!("Bearer {token}"));
        }
        for (name, value) in more {
            headers.set(name, *value);
        }
        Request {
            method: method.to_owned(),
            path,
            query: query.to_owned(),
            headers,
            body: Vec::new(),
            secure: true,
            remote: Some("192.0.2.7".parse().unwrap()),
        }
    }

    fn ask(&self, method: &str, path: &str, token: &str, more: &[(&str, &str)]) -> Said {
        let reply = self.server.handle(&self.request(method, path, token, more));
        let (status, headers) = (reply.status, reply.headers.clone());
        let body = reply.into_bytes().unwrap();
        Said {
            status,
            headers,
            doc: serde_json::from_slice(&body).unwrap_or(Value::Null),
        }
    }

    fn get(&self, path: &str, token: &str) -> Said {
        self.ask("GET", path, token, &[])
    }

    /// The file, for a client that can wait.
    fn waits(&self, token: &str) -> Said {
        self.ask("GET", "file", token, &[YES])
    }

    fn offers(&self) -> Value {
        self.get("/.well-known/lantern", NOOR).doc["features"]["queue"].clone()
    }

    /// A line of the test's own.
    fn set(&self, fake: &Arc<Fake>) {
        self.server.set_queue(Some(Arc::clone(fake) as _));
    }
}

#[test]
// L-25.1-2, L-25.3-1
fn who_waits_is_told_its_place() {
    let rig = rig(false);
    assert_eq!(rig.offers(), 1);
    let said = rig.waits(NOOR);
    assert_eq!((said.status, &said.doc["code"]), (503, &json!("queued")));
    let place = json!({"state": "waiting", "position": 1, "retry": 10, "keep": 900, "passes": 2});
    assert_eq!(said.doc["queue"], place);
    for (name, value) in [
        ("Retry-After", "10"),
        ("Lantern-Pace", "busy"),
        ("Cache-Control", "no-store"),
    ] {
        assert_eq!(said.headers.get(name), Some(value));
    }
    let place = |token| rig.waits(token).doc["queue"]["position"].clone();
    assert_eq!((place(MIRA), place(NOOR)), (json!(2), json!(1)));
    rig.line.free();
    assert_eq!((rig.waits(NOOR).status, rig.waits(MIRA).status), (200, 503));
}

#[test]
// L-25.1-1, L-25.1-4
fn only_the_bytes_of_a_file_wait() {
    let rig = rig(false);
    assert_eq!(rig.ask("GET", "/apps", NOOR, &[YES]).status, 200);
    assert_eq!(rig.ask("HEAD", "file", NOOR, &[YES]).status, 200);
    assert_eq!(rig.ask("GET", "/files/f_none", NOOR, &[YES]).status, 404);
    assert_eq!(rig.ask("GET", "file", "", &[YES]).status, 401);
    let beyond = [YES, ("Range", "bytes=900000-")];
    assert_eq!(rig.ask("GET", "file", NOOR, &beyond).status, 416);
    let plan = PlannedMaintenance::default();
    rig.server.maintenance().plan(plan).unwrap();
    assert_eq!(rig.waits(NOOR).doc["code"], "maintenance");
    assert_eq!((rig.line.asked().len(), rig.line.places()), (0, 0));
}

#[test]
// L-25.1-3, L-25.1-5
fn a_client_that_cannot_wait_gets_its_bytes() {
    let rig = rig(false);
    let range = ("Range", "bytes=0-99");
    for headers in [&[range][..], &[range, ("Lantern-Queue", "?0")]] {
        let said = rig.ask("GET", "file", NOOR, headers);
        assert_eq!(said.status, 206);
        assert_eq!(said.headers.get("Lantern-Pace"), Some("busy"));
    }
    let asked = rig.line.asked().pop().unwrap().1;
    assert_eq!(asked.sha256, rig.sha256);
    assert_eq!((asked.size, asked.length), (300_000, 100));
    assert!(!asked.can_wait);
    assert_eq!(rig.line.places(), 1, "it took its place");
    *rig.pace.lock().unwrap() = Some(Pace::Limited {
        on: Some(PaceOn::Account),
        ends_in: Some(60),
    });
    let said = rig.get("file", NOOR).headers;
    let pace = said.get("Lantern-Pace").unwrap();
    assert!(pace.starts_with("limited"), "{pace}"); // what the application says goes first
    *rig.pace.lock().unwrap() = None;
    rig.line.free();
    let said = rig.get("file", NOOR).headers;
    assert_eq!(said.get("Lantern-Pace"), None);
}

/// A line that places as the test says.
#[derive(Default)]
struct Fake {
    says: Mutex<Option<Says>>,
    seen: Mutex<Vec<LineCaller>>,
}

type Placed = Result<Option<QueuePlace>, StoreError>;
type Says = Arc<dyn Fn() -> Placed + Send + Sync>;

impl Fake {
    fn says(&self, says: impl Fn() -> Placed + Send + Sync + 'static) {
        *self.says.lock().unwrap() = Some(Arc::new(says));
    }
}

fn state(word: &str) -> QueuePlace {
    let mut place = QueuePlace::default();
    place.state = word.into();
    place
}

impl FileLine for Fake {
    fn place(&self, _: &LineCaller, _: &LineFile) -> Placed {
        let says = self.says.lock().unwrap().clone().unwrap();
        says()
    }
    fn look(&self, caller: &LineCaller) -> Result<QueuePlace, StoreError> {
        self.seen.lock().unwrap().push(caller.clone());
        Ok(state("free"))
    }
    fn leave(&self, _: &LineCaller) -> Result<(), StoreError> {
        Err("the line is lost".into())
    }
    fn use_pass(&self, _: &LineCaller) -> Placed {
        Ok(Some(state("elsewhere")))
    }
}

#[test]
fn who_the_line_knows_a_caller_by() {
    let rig = rig(true);
    let fake = Arc::new(Fake::default());
    rig.set(&fake);
    for token in [NOOR, MIRA, "", ""] {
        assert_eq!(rig.get("/queue", token).status, 200);
    }
    let seen = fake.seen.lock().unwrap().clone();
    let accounts: Vec<_> = seen.iter().map(|c| c.account.as_deref()).collect();
    assert_eq!(accounts, [Some("noor"), Some("mira"), None, None]);
    assert_eq!(seen[0].key, "d:d_noor");
    assert_ne!(seen[0].key, seen[1].key);
    assert_eq!(seen[2].key, seen[3].key);
    assert_eq!(seen[2].address, "192.0.2.7".parse().ok());
    assert!(!seen[2].key.contains("192.0.2"));
}

#[test]
// L-25.2-1, L-25.2-2, L-25.2-3, L-25.2-4
fn where_a_device_stands() {
    let rig = rig(false);
    let said = rig.get("/queue", NOOR);
    assert_eq!(said.headers.get("Cache-Control"), Some("no-store"));
    let place = json!({"schema": 1, "state": "full", "position": 1, "passes": 2});
    assert_eq!(said.doc, place);
    assert_eq!(rig.line.places(), 0, "it takes none");
    rig.waits(NOOR);
    let doc = rig.get("/queue", NOOR).doc;
    assert_eq!(
        (&doc["state"], &doc["retry"], &doc["keep"]),
        (&json!("waiting"), &json!(10), &json!(900))
    );
    assert_eq!(rig.ask("HEAD", "/queue", NOOR, &[]).status, 200);
    rig.line.free();
    assert_eq!(rig.get("/queue", NOOR).doc["state"], "turn");
    for _ in 0..2 {
        // with or without a place
        assert_eq!(rig.ask("DELETE", "/queue", NOOR, &[]).status, 204);
    }
    assert_eq!(rig.get("/queue", NOOR).doc["state"], "free");
    assert_eq!(rig.ask("POST", "/queue", NOOR, &[]).status, 405);
}

#[test]
// L-25.4-1, L-25.4-2, L-25.4-5
fn a_pass_asked_for_twice_costs_one() {
    let rig = rig(false);
    let none = rig.ask("PUT", "/queue/pass", NOOR, &[]);
    assert_eq!((none.status, &none.doc["code"]), (409, &json!("conflict")));
    rig.waits(MIRA);
    rig.waits(NOOR);
    for _ in 0..2 {
        let doc = rig.ask("PUT", "/queue/pass", NOOR, &[]).doc;
        assert_eq!(
            (&doc["position"], &doc["priority"], &doc["passes"]),
            (&json!(1), &json!(true), &json!(1))
        );
    }
    let other = rig.get("/queue", MIRA).doc;
    assert_eq!(other["position"], 2);
    assert!(other.get("priority").is_none(), "it is not told why");
    assert_eq!(rig.get("/queue/pass", NOOR).status, 405);
}

#[test]
fn a_server_without_a_line() {
    let rig = rig(false);
    rig.server.set_queue(None);
    assert_eq!(rig.offers(), 0);
    assert_eq!(rig.get("/queue", NOOR).status, 404);
    assert_eq!(rig.ask("DELETE", "/queue", NOOR, &[]).status, 404);
    assert_eq!(rig.ask("PUT", "/queue/pass", NOOR, &[]).status, 404);
    assert_eq!(rig.waits(NOOR).status, 200);
}

#[test]
fn a_line_that_fails_costs_nobody_its_file() {
    let rig = rig(false);
    let fake = Arc::new(Fake::default());
    rig.set(&fake);
    fake.says(|| Err("the line is lost".into()));
    assert_eq!(rig.waits(NOOR).status, 200);
    fake.says(|| panic!("the line is broken"));
    assert_eq!(rig.waits(NOOR).status, 200);
    fake.says(|| Ok(Some(state("elsewhere"))));
    assert_eq!(rig.waits(NOOR).status, 200);
    assert_eq!(rig.failures.lock().unwrap().len(), 3);
    fake.says(|| Err(Problem::new(429, "slow_down", "Later.").into()));
    assert_eq!(rig.waits(NOOR).status, 429);
    fake.says(|| Ok(Some(state("turn"))));
    assert_eq!(rig.waits(NOOR).status, 200);
    assert_eq!(rig.ask("DELETE", "/queue", NOOR, &[]).status, 500);
    assert_eq!(rig.ask("PUT", "/queue/pass", NOOR, &[]).status, 500);
}

#[test]
// What a line says wrong is left out, or put within its bounds: L-25.1-2
fn what_is_said_is_within_its_bounds() {
    let rig = rig(false);
    let fake = Arc::new(Fake::default());
    rig.set(&fake);
    for (told, said) in [
        (json!({}), json!({"retry": 60, "keep": 120})),
        (
            json!({"retry": 5, "keep": 20, "position": 0, "wait": -1}),
            json!({"retry": 5, "keep": 60}),
        ),
        (
            json!({"retry": 300, "keep": 100}),
            json!({"retry": 300, "keep": 600}),
        ),
    ] {
        fake.says(move || {
            let mut place = told.clone();
            place["state"] = json!("waiting");
            Ok(Some(serde_json::from_value(place)?))
        });
        let mut got = rig.waits(NOOR).doc["queue"].clone();
        assert_eq!(
            got.as_object_mut().unwrap().remove("state").unwrap(),
            "waiting"
        );
        assert_eq!(got, said);
    }
}

#[test]
// L-25.2-5
fn a_turn_is_told_to_its_device_alone() {
    let rig = rig(false);
    rig.waits(NOOR);
    let since = rig.get("/changes", NOOR).doc["since"].clone();
    let since: String =
        url::form_urlencoded::byte_serialize(since.as_str().unwrap().as_bytes()).collect();
    rig.line.free();
    let heard = |token| -> Vec<Value> {
        let doc = rig
            .get(&format!("/changes?since={since}&wait=0"), token)
            .doc;
        let events = doc["events"].as_array().unwrap();
        events
            .iter()
            .map(|e| json!([e["event"], e["data"]]))
            .collect()
    };
    assert_eq!(heard(NOOR), [json!(["turn", {"schema": 1, "hold": 60}])]);
    assert!(heard(MIRA).is_empty());
    for hold in [9, 601] {
        assert!(rig.server.turn_came("d:any", hold).is_err());
    }
    // and on a stream
    let request = rig.request("GET", &format!("/events?since={since}"), NOOR, &[]);
    let Body::Stream { mut reader, .. } = rig.server.handle(&request).body else {
        panic!("not a stream");
    };
    let mut text = String::new();
    while !text.contains("event: turn") {
        let mut chunk = [0u8; 4096];
        let n = reader.read(&mut chunk).unwrap();
        assert!(n > 0, "{text}");
        text.push_str(std::str::from_utf8(&chunk[..n]).unwrap());
    }
    assert!(
        text.contains("\"hold\":60") && !text.contains("d_noor"),
        "{text}"
    );
}
