//! A server's maintenance (SPEC.md § 4.4): what it says, closes and lets end.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::io::Read;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::server::{
    AccountInfo, Auth, Body, EventOptions, EventStore, Maintenance, MemoryAccounts, MemoryEvents,
    MemoryRequests, MemorySaves, MemoryTokens, Options, PlannedMaintenance, Reply, Request,
    SaveOptions, Server, Text, TokenRecord, Tokens, token_hash,
};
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
const HELLO: &str = "/.well-known/lantern";
const READER: &str = "et_reader-0123456789";
const OWNER: &str = "et_owner-0123456789";
const UNKNOWN: &str = "et_unknown-0123456789";
const SOME: [&str; 3] = ["library", "saves", "requests"];

/// A server with an owner and a reader, whose maintenance reads a clock the test moves.
struct Rig {
    server: Arc<Server>,
    m: Arc<Maintenance>,
    clock: Arc<AtomicI64>,
}

fn plan(tune: impl FnOnce(&mut PlannedMaintenance)) -> PlannedMaintenance {
    let mut plan = PlannedMaintenance::default();
    tune(&mut plan);
    plan
}

fn clock() -> (Arc<AtomicI64>, Maintenance) {
    let clock = Arc::new(AtomicI64::new(NOW));
    let at = Arc::clone(&clock);
    let maintenance = Maintenance::new(Arc::new(move || at.load(Ordering::SeqCst)));
    (clock, maintenance)
}

fn rig() -> Rig {
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("mira", &demo::SCOPES));
    accounts.insert(AccountInfo::new("noor", &SOME));
    let tokens = Arc::new(MemoryTokens::new());
    for (token, name, scopes) in [
        (OWNER, "mira", &demo::SCOPES[..]),
        (READER, "noor", &SOME[..]),
    ] {
        let scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
        let record = TokenRecord::new(&format!("d_{name}"), name, "Console", scopes, NOW);
        tokens.insert(&token_hash(token), record).unwrap();
    }
    let mut auth = Auth::new(Arc::clone(&accounts) as _, tokens, Arc::new(Counter));
    auth = auth.with_admin(accounts);
    auth.bearer_only = true;
    let (clock, maintenance) = clock();
    let mut options = Options::new(demo::UID, "Test shelf", &Counter);
    options.auth = Some(auth);
    options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
    options.requests = Some(Arc::new(MemoryRequests::new()));
    options.events = Some(EventOptions::new(&Counter));
    options.about = Some(demo::about());
    options.maintenance = Some(Arc::new(maintenance));
    let at = Arc::clone(&clock);
    options.clock = Arc::new(move || at.load(Ordering::SeqCst));
    let library = demo::library(Arc::new(Counter)).unwrap();
    let server = Arc::new(Server::new(Arc::new(library), options).unwrap());
    Rig {
        m: Arc::clone(server.maintenance()),
        server,
        clock,
    }
}

struct Said {
    status: u16,
    headers: Headers,
    doc: Value,
}

impl Said {
    fn keys(&self) -> Vec<&str> {
        let said = self.doc["maintenance"].as_object();
        said.map_or(Vec::new(), |m| m.keys().map(String::as_str).collect())
    }
}

fn request(method: &str, target: &str, token: &str, headers: &[(&str, &str)]) -> Request {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = if path.starts_with("/.") || path.starts_with("/api/") {
        path.to_owned()
    } else {
        format!("{}/v1{path}", demo::BASE)
    };
    let mut set = Headers::new();
    set.set("Host", "shelf.example.org");
    if !token.is_empty() {
        set.set("Authorization", format!("Bearer {token}"));
    }
    for (name, value) in headers {
        set.set(name, *value);
    }
    Request {
        method: method.to_owned(),
        path,
        query: query.to_owned(),
        headers: set,
        body: Vec::new(),
        secure: true,
        remote: Some("192.168.1.9".parse().unwrap()),
    }
}

impl Rig {
    fn plan(&self, tune: impl FnOnce(&mut PlannedMaintenance)) {
        self.m.plan(plan(tune)).unwrap();
    }

    fn now(&self) -> i64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn pass(&self, seconds: i64) {
        self.clock.fetch_add(seconds, Ordering::SeqCst);
    }

    fn reply(&self, method: &str, path: &str, token: &str, headers: &[(&str, &str)]) -> Reply {
        self.server.handle(&request(method, path, token, headers))
    }

    fn ask(&self, path: &str, token: &str, headers: &[(&str, &str)]) -> Said {
        let reply = self.reply("GET", path, token, headers);
        let (status, headers) = (reply.status, reply.headers.clone());
        let doc = serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap_or(Value::Null);
        Said {
            status,
            headers,
            doc,
        }
    }

    #[track_caller]
    fn expect(&self, status: u16, path: &str, token: &str) {
        assert_eq!(self.ask(path, token, &[]).status, status, "{path}");
    }

    #[track_caller]
    fn range(&self, status: u16, path: &str, token: &str, range: &str) {
        let got = self.ask(path, token, &[("Range", range)]).status;
        assert_eq!(got, status, "{range}");
    }

    fn since(&self) -> String {
        let doc = self.ask("/changes", READER, &[]).doc;
        doc["since"].as_str().unwrap().to_owned()
    }

    /// A file of more than 1000 bytes.
    fn file(&self) -> String {
        let doc = self.ask("/apps", OWNER, &[]).doc;
        let items = doc["items"].as_array().unwrap();
        let app = items.iter().find(|a| a["size"].as_i64().unwrap() > 1000);
        app.unwrap()["file"].as_str().unwrap().to_owned()
    }
}

const TWO_WORDS: [&str; 2] = ["active", "retry"];

#[test]
// L-4.4-2, L-4.4-11
fn the_handshake_says_it() {
    let rig = rig();
    let before = rig.ask(HELLO, READER, &[]).doc;
    assert!(before.get("maintenance").is_none());
    let now = rig.now();
    rig.plan(|p| {
        (p.start, p.end) = (Some(now + 3600), Some(now + 7200));
        p.text = Text::by_language([("en", "A larger disk."), ("fr", "Un disque plus grand.")]);
    });
    let french = rig.ask(HELLO, READER, &[("Accept-Language", "fr")]);
    let said = &french.doc["maintenance"];
    assert_eq!(french.keys(), ["active", "end", "start", "text"]);
    assert_eq!(said["active"], false);
    assert_eq!(said["text"], "Un disque plus grand.");
    rig.expect(200, "/apps", READER);
    rig.pass(3600);
    let mut during = rig.ask(HELLO, READER, &[]).doc;
    let said = during.as_object_mut().unwrap().remove("maintenance");
    let said = said.unwrap();
    assert_eq!(said["active"], true);
    assert_eq!(said["text"], "A larger disk.");
    assert_eq!(said["open"], json!(["events"]));
    assert_eq!(during, before);
    rig.pass(3600); // it ends by itself
    assert_eq!(rig.ask(HELLO, READER, &[]).doc, before);
    rig.expect(200, "/apps", READER);
    assert!(rig.m.planned().is_none());
}

#[test]
// L-4.4-3
fn it_closes_families() {
    let rig = rig();
    let since = rig.since();
    let end = rig.now() + 1200;
    rig.plan(|p| {
        p.end = Some(end);
        p.open = vec!["requests".to_owned()];
        p.text = Text::by_language([("en", "A larger disk."), ("fr", "Un disque.")]);
    });
    let got = rig.ask("/apps", READER, &[("Accept-Language", "fr-CA")]);
    assert_eq!(got.status, 503);
    assert_eq!(got.doc["code"], "maintenance");
    assert_eq!(got.doc["title"], "Maintenance");
    assert_eq!(got.doc["detail"], "Un disque.");
    assert_eq!(got.doc["language"], "fr");
    assert_eq!(got.headers.get("Content-Language"), Some("fr"));
    let retry = got.doc["maintenance"]["retry"].to_string();
    assert_eq!(got.headers.get("Retry-After"), Some(retry.as_str()));
    assert_eq!(got.doc["maintenance"]["open"], json!(["requests"]));
    rig.expect(200, "/requests", READER);
    rig.expect(503, "/saves", READER);
    rig.expect(503, &format!("/changes?wait=0&since={since}"), READER);
    assert_eq!(rig.reply("POST", "/pairing", "", &[]).status, 503);
    let icon = rig.ask(HELLO, READER, &[]).doc["about"]["icon"]["url"].clone();
    rig.expect(200, icon.as_str().unwrap(), "");
    rig.m.stop();
    rig.expect(200, "/apps", READER);
}

#[test]
// L-4.4-4
fn it_comes_after_the_refusals() {
    let rig = rig();
    rig.plan(|_| {});
    rig.expect(401, "/apps", "");
    rig.expect(401, "/apps", UNKNOWN);
    rig.expect(403, "/admin/users", READER);
    rig.expect(404, "/holograms", READER);
    rig.expect(404, "/files/f_none", READER);
}

#[test]
// L-4.4-5
fn one_of_the_accounts_refuses_nobody() {
    let rig = rig();
    rig.plan(|p| {
        p.accounts = false;
        p.text = "The accounts are being restored.".into();
    });
    for path in [HELLO, "/apps", "/admin/users"] {
        for token in [OWNER, READER, UNKNOWN] {
            let got = rig.ask(path, token, &[]);
            assert_eq!((got.status, got.keys()), (503, TWO_WORDS.to_vec()));
        }
    }
    let got = rig.ask(HELLO, "", &[]);
    assert_eq!((got.status, got.keys()), (200, TWO_WORDS.to_vec()));
    rig.m.stop();
    rig.expect(401, "/apps", UNKNOWN);
}

#[test]
// L-4.4-6
fn its_words_are_for_the_servers_people() {
    let rig = rig();
    let start = rig.now() + 60;
    rig.plan(|p| {
        p.start = Some(start);
        p.text = "Tonight.".into();
    });
    assert!(rig.ask(HELLO, "", &[]).keys().is_empty());
    rig.pass(60);
    assert_eq!(rig.ask(HELLO, "", &[]).keys(), TWO_WORDS);
    let got = rig.ask(HELLO, READER, &[]).doc;
    assert_eq!(got["maintenance"]["text"], "Tonight.");
}

#[test]
// L-4.4-7
fn its_end_is_still_to_come() {
    let rig = rig();
    let now = rig.now();
    let at_once = plan(|p| (p.start, p.end) = (Some(now), Some(now)));
    assert!(rig.m.plan(at_once).is_err());
    rig.plan(|p| p.longest = 100);
    assert!(!rig.ask(HELLO, READER, &[]).keys().contains(&"end"));
    assert!(rig.m.active());
    rig.pass(100);
    assert!(rig.ask(HELLO, READER, &[]).keys().is_empty());
    // Kept, and over before the server was back.
    rig.plan(|p| (p.start, p.end) = (Some(now), Some(now + 99)));
    assert!(rig.m.planned().is_none());
}

#[test]
fn what_an_owner_may_not_plan() {
    let maintenance = Maintenance::default();
    let long = "x".repeat(513);
    let refused: [(&str, PlannedMaintenance); 8] = [
        ("spread", plan(|p| p.spread = 59)),
        ("spread", plan(|p| p.spread = 3601)),
        ("longest", plan(|p| p.longest = 0)),
        ("longest", plan(|p| p.longest = u32::MAX)),
        ("open", plan(|p| p.open = vec!["holograms".to_owned()])),
        ("text", plan(|p| p.text = long.into())),
        ("text", plan(|p| p.text = Text::by_language([("en", " ")]))),
        ("text", plan(|p| p.text = "a\u{1b}[2J".into())),
    ];
    for (field, plan) in refused {
        let error = maintenance.plan(plan).unwrap_err().to_string();
        assert!(error.contains(field), "{error}");
    }
    assert!(maintenance.planned().is_none());
}

#[test]
// L-4.4-8, L-4.4-9
fn its_retry_is_drawn() {
    for (left, spread) in [
        (0, 60),
        (7200, 60),
        (7200, 3600),
        (30, 60),
        (30, 900),
        (899, 3600),
    ] {
        let rig = rig();
        let now = rig.now();
        rig.plan(|p| {
            p.spread = u32::try_from(spread).unwrap();
            p.end = (left > 0).then_some(now + left);
        });
        let retries: Vec<i64> = (0..400)
            .map(|_| rig.ask(HELLO, "", &[]).doc["maintenance"]["retry"].as_i64())
            .map(Option::unwrap)
            .collect();
        let (least, most) = (
            *retries.iter().min().unwrap(),
            *retries.iter().max().unwrap(),
        );
        assert!(least >= 1 && most <= 3600, "{least} to {most}");
        let wide = spread.min(3600 - left);
        assert!((most - least) * 10 >= wide * 7, "{least} to {most}");
        assert!(!(1..=900).contains(&left) || least > left, "{least}");
    }
}

#[test]
// L-4.4-10
fn a_file_begun_goes_on_for_a_while() {
    let rig = rig();
    let (file, start) = (rig.file(), rig.now() + 300);
    rig.range(206, &file, READER, "bytes=0-99");
    rig.plan(|p| (p.start, p.grace) = (Some(start), 600));
    rig.pass(300);
    rig.range(206, &file, READER, "bytes=100-199");
    assert_eq!(rig.reply("HEAD", &file, READER, &[]).status, 200);
    rig.pass(599);
    rig.range(206, &file, READER, "bytes=200-299");
    rig.range(416, &file, READER, "bytes=99999999-");
    rig.pass(1);
    rig.range(503, &file, READER, "bytes=300-399");
}

#[test]
// L-4.4-10
fn who_had_not_begun_a_file_waits() {
    let rig = rig();
    let file = rig.file();
    let _ = rig.reply("HEAD", &file, READER, &[]); // no byte of it
    rig.plan(|p| p.admin = false);
    rig.expect(503, &file, READER);
    rig.m.stop();
    rig.expect(200, &file, OWNER);
    rig.pass(700); // and long since over
    rig.plan(|p| p.admin = false);
    rig.expect(503, &file, OWNER);
    rig.m.stop();
    rig.expect(200, &file, OWNER);
    rig.plan(|p| (p.admin, p.grace) = (false, 0));
    rig.expect(503, &file, OWNER);
}

#[test]
// L-4.4-12
fn the_owner_looks_before_the_others() {
    let rig = rig();
    rig.plan(|p| p.open = Vec::new());
    rig.expect(200, "/apps", OWNER);
    rig.expect(200, "/admin/users", OWNER);
    let got = rig.ask(HELLO, OWNER, &[]).doc;
    let features = got["features"].as_object().unwrap();
    let offered = features.values().filter(|l| l.as_i64() > Some(0)).count();
    let open = got["maintenance"]["open"].as_array().unwrap();
    assert_eq!(open.len(), offered);
    rig.plan(|p| (p.open, p.admin) = (Vec::new(), false));
    rig.expect(503, "/apps", OWNER);
}

#[test]
// L-4.4-11
fn a_restart_changes_nothing() {
    let (now, first) = clock();
    let planned = plan(|p| {
        p.text = Text::by_language([("fr", "Un disque."), ("en", "A disk.")]);
        (p.open, p.grace, p.longest, p.spread) = (Vec::new(), 0, 1000, 900);
    });
    let kept = serde_json::to_string(&first.plan(planned).unwrap()).unwrap();
    now.fetch_add(400, Ordering::SeqCst);
    let at = Arc::clone(&now);
    let again = Maintenance::new(Arc::new(move || at.load(Ordering::SeqCst)));
    again.plan(serde_json::from_str(&kept).unwrap()).unwrap();
    assert_eq!(again.planned(), first.planned());
    assert!(again.active() && first.active());
    now.fetch_add(600, Ordering::SeqCst);
    assert!(!again.active() && !first.active());
}

#[test]
// L-4.4-13
fn it_is_told_once_before_any_answer() {
    let rig = rig();
    let heard: Arc<Mutex<Vec<(bool, u32)>>> = Arc::default();
    rig.m.listen(Arc::new(|_, _| {
        panic!("one that fails keeps nothing from the others")
    }));
    let ears = Arc::clone(&heard);
    rig.m.listen(Arc::new(move |active, spread| {
        ears.lock().unwrap().push((active, spread));
    }));
    let told = |path: &str, wanted: &[(bool, u32)]| {
        if !path.is_empty() {
            rig.ask(path, READER, &[]);
        }
        assert_eq!(std::mem::take(&mut *heard.lock().unwrap()), wanted);
    };
    let now = rig.now();
    let until =
        |end: i64| plan(|p| (p.start, p.end, p.spread) = (Some(now + 100), Some(now + end), 300));
    rig.m.plan(until(200)).unwrap();
    rig.m.plan(until(250)).unwrap();
    rig.m.plan(until(250)).unwrap(); // the same
    told("/apps", &[(false, 300), (false, 300)]);
    rig.pass(100);
    told(HELLO, &[(true, 300)]);
    rig.pass(150);
    told("/apps", &[(false, 300)]);
    rig.plan(|p| p.start = Some(now + 1000));
    rig.m.stop();
    rig.m.stop();
    told("", &[(false, 60), (false, 60)]);
}

/// The lines of a stream that say something, as they come, read by a thread of its own.
struct Lines(Receiver<String>);

impl Lines {
    fn of(rig: &Rig) -> Self {
        let reply = rig.reply("GET", "/events", READER, &[]);
        assert_eq!(reply.status, 200);
        let Body::Stream { mut reader, .. } = reply.body else {
            panic!("a stream is a Body::Stream")
        };
        let (send, lines) = channel();
        std::thread::spawn(move || {
            let mut block = vec![0u8; 4096];
            while let Ok(count @ 1..) = reader.read(&mut block) {
                for line in String::from_utf8_lossy(&block[..count]).lines() {
                    if line.starts_with("event:") || line.starts_with("data:") {
                        let _ = send.send(line.to_owned());
                    }
                }
            }
        });
        let lines = Self(lines);
        lines.next(&["event: ready", r#"data: {"schema":1}"#]);
        lines
    }

    #[track_caller]
    fn next(&self, wanted: &[&str]) {
        for line in wanted {
            let got = self.0.recv_timeout(Duration::from_secs(10));
            assert_eq!(got.as_deref(), Ok(*line));
        }
    }

    #[track_caller]
    fn end(&self) {
        let got = self.0.recv_timeout(Duration::from_secs(10));
        assert_eq!(got, Err(std::sync::mpsc::RecvTimeoutError::Disconnected));
    }
}

const BEGAN: [&str; 2] = [
    "event: maintenance",
    r#"data: {"active":true,"schema":1,"spread":60}"#,
];
const NONE: [&str; 2] = [
    "event: maintenance",
    r#"data: {"active":false,"schema":1,"spread":60}"#,
];

#[test]
fn a_stream_goes_on_when_events_are_open_or_accounts_cannot_be_read() {
    for accounts in [true, false] {
        let rig = rig();
        let lines = Lines::of(&rig);
        rig.plan(|p| p.accounts = accounts);
        lines.next(&BEGAN);
        rig.m.stop();
        lines.next(&NONE);
        rig.server.shutdown();
    }
}

#[test]
fn a_stream_that_is_closed_says_why_first() {
    let rig = rig();
    let lines = Lines::of(&rig);
    rig.plan(|p| p.open = Vec::new());
    lines.next(&BEGAN);
    lines.end();
    rig.expect(503, "/events", READER);
}

#[test]
// L-4.4-13: at its time, with nobody asking.
fn a_stream_hears_it_begin_and_end_at_its_time() {
    let rig = rig();
    let lines = Lines::of(&rig);
    let now = rig.now();
    rig.plan(|p| (p.start, p.end) = (Some(now + 1), Some(now + 2)));
    lines.next(&NONE);
    rig.pass(1);
    lines.next(&BEGAN);
    rig.pass(1);
    lines.next(&NONE);
    rig.server.shutdown();
}

#[test]
fn a_long_poll_hears_it() {
    let rig = rig();
    let (since, m, start) = (rig.since(), Arc::clone(&rig.m), rig.now() + 1);
    let clock = Arc::clone(&rig.clock);
    let later = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        m.plan(plan(|p| p.start = Some(start))).unwrap();
    });
    let poll = |since: &str| {
        rig.ask(&format!("/changes?wait=20&since={since}"), READER, &[])
            .doc
    };
    let doc = poll(&since);
    later.join().unwrap();
    assert_eq!(doc["events"][0]["event"], "maintenance");
    assert_eq!(doc["events"][0]["data"]["active"], false);
    // And its start, at its time.
    let later = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        clock.fetch_add(1, Ordering::SeqCst);
    });
    let doc = poll(doc["since"].as_str().unwrap());
    later.join().unwrap();
    assert_eq!(doc["events"][0]["data"]["active"], true);
}

#[test]
fn a_host_closes_its_own_routes() {
    let rig = rig();
    let ours = request("GET", "/ours", READER, &[]);
    let open = |sent| rig.server.check_open(&ours, "library", sent);
    open(Some(("f_ours", 10))).unwrap();
    rig.plan(|_| {});
    open(Some(("f_ours", 10))).unwrap();
    for sent in [Some(("f_other", 10)), None] {
        let problem = open(sent).unwrap_err();
        assert!(problem.maintenance.is_some());
        let reply = rig.server.problem_reply(&ours, &problem);
        assert_eq!(reply.status, 503);
        assert!(reply.headers.get("Strict-Transport-Security").is_some());
        let doc: Value = serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap();
        assert_eq!(doc["maintenance"]["active"], true);
    }
    let stranger = request("GET", "/ours", UNKNOWN, &[]);
    let refused = rig.server.check_open(&stranger, "library", None);
    assert_eq!(refused.unwrap_err().status, 401);
}

#[test]
// The event is one of the hub's, with its id: a client that comes back after it reads it.
fn its_event_is_kept() {
    let store = Arc::new(MemoryEvents::new(&Counter));
    let mut events = EventOptions::new(&Counter);
    events.store = Some(Arc::clone(&store) as _);
    let mut options = Options::new(demo::UID, "Test shelf", &Counter);
    options.events = Some(events);
    let library = demo::library(Arc::new(Counter)).unwrap();
    let server = Server::new(Arc::new(library), options).unwrap();
    server.maintenance().plan(plan(|_| {})).unwrap();
    server.maintenance().stop();
    let kept = store.after(0).unwrap().unwrap();
    let said: Vec<(&str, &Value)> = kept
        .iter()
        .map(|e| (e.event.as_str(), &e.data["active"]))
        .collect();
    assert_eq!(
        said,
        [
            ("maintenance", &json!(true)),
            ("maintenance", &json!(false))
        ]
    );
    assert!(!kept[0].id.is_empty());
}
