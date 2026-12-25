//! A client of a server in maintenance (SPEC.md § 4.4): the specification's
//! vectors, what the client asks nothing of, when it looks again, and its
//! files. Nothing sleeps: the time is the test's.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::demo;
use lantern_protocol::chunks::Chunker;
use lantern_protocol::client::{
    AppsOptions, Client, ClientOptions, Entropy, EventsOptions, Heard, PaceWatch, Sources,
};
use lantern_protocol::download::{DownloadSink, FileSink, MemorySink};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::{App, Handshake, Maintenance as Said, Mirror};
use lantern_protocol::maintenance::{event_wait, family_of, may_ask, read_maintenance};
use lantern_protocol::problem::{ProblemError, ProblemKind};
use lantern_protocol::server::{
    AccountInfo, Auth, EventOptions, Maintenance, MemoryAccounts, MemoryLibrary, MemoryRequests,
    MemorySaves, MemoryTokens, Options, PeersOptions, PlannedMaintenance, Request as Asked,
    SaveOptions, Server, TokenRecord, Tokens, token_hash,
};
use lantern_protocol::signatures::DeviceKey;
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

fn read(path: &str) -> Value {
    let path = format!("{}/../spec/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
// L-4.4-14, L-4.4-16
fn the_vectors() {
    let vectors = read("vectors/maintenance.json");
    let now = vectors["now"].as_str().unwrap();
    assert_eq!(
        now, "2026-12-28T21:30:00Z",
        "the Unix seconds below are its"
    );
    let now = 1_798_493_400.0;
    let read = |said: &Value| {
        let mut hello = read("examples/v1/handshake.json");
        hello["maintenance"] = said.clone();
        let hello: Handshake = serde_json::from_value(hello).unwrap();
        read_maintenance(hello.maintenance.as_ref(), now)
    };
    let list = |name: &str| vectors[name].as_array().filter(|l| !l.is_empty()).unwrap();
    for case in list("cases") {
        let got = serde_json::to_value(read(&case["maintenance"])).unwrap();
        assert_eq!(got, case["reads"], "{}", case["name"]);
    }
    for case in list("ask") {
        let said = read(&case["maintenance"]);
        let (family, waited) = (case["family"].as_str(), case["waited"].as_f64());
        let got = may_ask(said.as_ref(), family.unwrap(), waited.unwrap());
        assert_eq!(got, case["may"], "{}", case["name"]);
    }
}

#[test]
fn the_family_of_a_route() {
    for (route, family) in [
        ("apps", Some("library")),
        ("/apps/missing", Some("library")),
        ("files/f_1", Some("library")),
        ("chunks/sha256/00", Some("deltas")),
        ("grants/sha256/00", Some("peers")),
        ("media/m_1", Some("titles")),
        ("uploads/u_1", Some("saves")),
        ("app-backups/org.example.app", Some("app_backups")),
        ("account/devices/current", Some("account")),
        ("changes", Some("changes")),
        ("server/icon/a.png", None),
        ("holograms", None),
        ("", None),
    ] {
        assert_eq!(family_of(route, false), family, "{route}");
    }
    assert_eq!(family_of("changes", true), Some("events"));
}

#[test]
#[allow(clippy::float_cmp)]
// L-18.2-4
fn the_wait_after_an_event() {
    assert_eq!(event_wait(Some(&json!(300)), 0.5), 150.0);
    assert_eq!(event_wait(Some(&json!(0)), 1.0), 0.0);
    for wrong in [
        json!(null),
        json!(true),
        json!(-1),
        json!(3601),
        json!(1.5),
        json!("60"),
    ] {
        assert_eq!(event_wait(Some(&wrong), 1.0), 60.0, "{wrong}");
    }
    assert_eq!(event_wait(None, 1.0), 60.0);
}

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

const URL: &str = "https://shelf.example.org";
const HELLO: &str = "/.well-known/lantern";
const READER: &str = "et_reader-0123456789";
const OWNER: &str = "et_owner-0123456789";
const PIECE: usize = 65_536;
/// The bytes an earlier call left of a file.
const LEFT: usize = 100_000;
const NOW: u64 = 1_798_100_000;
const HOUR: u64 = 3600;

type Before = Arc<dyn Fn(&str) -> Result<()> + Send + Sync>;

/// A server, what its client asked, and their time, in milliseconds.
#[derive(Clone)]
struct Bench {
    server: Arc<Server>,
    m: Arc<Maintenance>,
    at: Arc<AtomicU64>,
    asked: Arc<Mutex<Vec<String>>>,
    /// Of the files.
    ranges: Arc<Mutex<Vec<String>>>,
    before: Arc<Mutex<Option<Before>>>,
    data: Arc<Vec<u8>>,
    /// Whether the client's application waits, and how it was asked.
    waits: bool,
    said: Arc<AtomicU64>,
    heard: Arc<Mutex<Vec<Duration>>>,
}

fn bench_with(tune: impl FnOnce(MemoryLibrary) -> MemoryLibrary) -> Bench {
    let library = tune(MemoryLibrary::new(demo::BASE, Arc::new(Counter)));
    let data = demo::blob("sourced", 10 * PIECE + 123);
    let mut app = App::default();
    app.platform = "switch".into();
    app.title_id = "0100AB1200010000".into();
    app.app_id = "0100AB1200010000".into();
    app.r#type = "base".into();
    app.name = Some("Lumen Drift".to_owned());
    app.format = "nsp".into();
    library.add_app_bytes(app, data.clone()).unwrap();
    let some = ["library", "saves", "requests"];
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("mira", &demo::SCOPES));
    accounts.insert(AccountInfo::new("noor", &some));
    let tokens = Arc::new(MemoryTokens::new());
    for (token, name, scopes) in [
        (OWNER, "mira", &demo::SCOPES[..]),
        (READER, "noor", &some[..]),
    ] {
        let scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
        let record = TokenRecord::new(&format!("d_{name}"), name, "Console", scopes, 1);
        tokens.insert(&token_hash(token), record).unwrap();
    }
    let mut auth = Auth::new(Arc::clone(&accounts) as _, tokens, Arc::new(Counter));
    auth = auth.with_admin(accounts);
    auth.bearer_only = true;
    let at = Arc::new(AtomicU64::new(NOW * 1000));
    let clock = Arc::clone(&at);
    let mut options = Options::new(demo::UID, "Test shelf", &Counter);
    options.auth = Some(auth);
    options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
    options.requests = Some(Arc::new(MemoryRequests::new()));
    options.events = Some(EventOptions::new(&Counter));
    options.peers = Some(PeersOptions::new(DeviceKey::from_seed([7; 32])));
    options.clock = Arc::new(move || i64::try_from(clock.load(Ordering::SeqCst) / 1000).unwrap());
    let server = Arc::new(Server::new(Arc::new(library), options).unwrap());
    Bench {
        m: Arc::clone(server.maintenance()),
        server,
        at,
        asked: Arc::default(),
        ranges: Arc::default(),
        before: Arc::default(),
        data: Arc::new(data),
        waits: false,
        said: Arc::default(),
        heard: Arc::default(),
    }
}

fn bench() -> Bench {
    bench_with(|library| library)
}

/// One whose file has an index, and whose application waits or not.
fn cut(waits: bool) -> Bench {
    let mut bench = bench_with(|library| {
        let library = library.with_deltas(Some(PIECE as u64)).unwrap();
        library.with_chunker(Chunker::Fixed)
    });
    bench.waits = waits;
    bench
}

impl Transport for Bench {
    fn send(&self, request: &Request, _: Duration) -> Result<Response> {
        let target = request.url.strip_prefix(URL).unwrap();
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let short = path.strip_prefix("/api/lantern/v1").unwrap_or(path);
        self.asked.lock().unwrap().push(short.to_owned());
        if short.starts_with("/files/") {
            let range = request.headers.get("Range").unwrap_or("").to_owned();
            self.ranges.lock().unwrap().push(range);
        }
        let before = self.before.lock().unwrap().clone();
        if let Some(before) = before {
            before(short)?;
        }
        let mut headers = request.headers.clone();
        headers.set("Host", "shelf.example.org");
        let reply = self.server.handle(&Asked {
            method: request.method.clone(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers,
            body: request.body.clone(),
            secure: true,
            remote: Some("192.168.1.9".parse().unwrap()),
        });
        let (status, headers) = (reply.status, reply.headers.clone());
        Ok(Response {
            status,
            headers,
            spki: None,
            body: Box::new(Cursor::new(reply.into_bytes().unwrap())),
        })
    }
}

impl PaceWatch for Bench {
    fn heard(&self, heard: &Heard<'_>) {
        if !heard.wait.is_zero() {
            self.heard.lock().unwrap().push(heard.wait);
        }
    }

    fn pause(&self, time: Duration) -> bool {
        self.pass_ms(u64::try_from(time.as_millis()).unwrap());
        true
    }

    fn maintenance(&self, now: &Said) -> bool {
        assert!(now.active);
        self.said.fetch_add(1, Ordering::SeqCst);
        self.waits
    }
}

/// The maintenance that an error is.
#[track_caller]
fn refused<T>(done: Result<T>) -> Box<ProblemError> {
    match done {
        Err(Error::Problem(p))
            if p.kind == ProblemKind::InMaintenance && p.maintenance.is_some() =>
        {
            p
        }
        Err(other) => panic!("{other}: not a maintenance"),
        Ok(_) => panic!("it goes on"),
    }
}

impl Bench {
    fn client(&self, token: &str) -> Client<Self> {
        let mut options = ClientOptions::new(Arc::new(Counter));
        options.platform = Some("switch".to_owned());
        options.longest_wait = Duration::from_secs(10);
        options.pace = Some(Arc::new(self.clone()));
        let at = Arc::clone(&self.at);
        #[allow(clippy::cast_precision_loss)]
        let clock = move || at.load(Ordering::SeqCst) as f64 / 1000.0;
        options.clock = Arc::new(clock);
        let mut client = Client::new(URL, self.clone(), options).unwrap();
        if !token.is_empty() {
            client.set_token(Some(token), None).unwrap();
        }
        client
    }

    fn plan(&self, tune: impl FnOnce(&mut PlannedMaintenance)) {
        let mut plan = PlannedMaintenance::default();
        tune(&mut plan);
        self.m.plan(plan).unwrap();
    }

    fn pass_ms(&self, time: u64) {
        self.at.fetch_add(time, Ordering::SeqCst);
    }

    fn pass(&self, seconds: u64) {
        self.pass_ms(seconds * 1000);
    }

    /// The seconds since the bench began.
    fn passed(&self) -> u64 {
        self.at.load(Ordering::SeqCst) / 1000 - NOW
    }

    /// `seconds` after the bench began, for a plan.
    fn after(seconds: u64) -> Option<i64> {
        i64::try_from(NOW + seconds).ok()
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    /// How many requests began with `prefix`.
    fn count(&self, prefix: &str) -> usize {
        self.asked()
            .iter()
            .filter(|p| p.starts_with(prefix))
            .count()
    }

    /// Plans a maintenance of `seconds` as the first bytes of a file are asked for.
    fn closing(&self, seconds: u64) {
        let (m, done) = (Arc::clone(&self.m), AtomicU64::new(0));
        *self.before.lock().unwrap() = Some(Arc::new(move |path| {
            if path.starts_with("/files/") && done.fetch_add(1, Ordering::SeqCst) == 0 {
                let mut plan = PlannedMaintenance::default();
                (plan.end, plan.grace) = (Self::after(seconds), 0);
                m.plan(plan).unwrap();
            }
            Ok(())
        }));
    }

    /// An older version of the file, that lacks its chunks 4 to 7.
    fn older(&self) -> Vec<u8> {
        let mut out = self.data.to_vec();
        for at in 4..8 {
            out[at * PIECE] ^= 1;
        }
        out
    }
}

fn apps(client: &mut Client<Bench>) -> Result<App> {
    let page = client.apps(&AppsOptions::default())?;
    Ok(page.items[0].clone())
}

/// A folder of a test, erased at its end.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("lantern-maintenance-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn dest(&self) -> PathBuf {
        self.0.join("got.nsp")
    }

    fn part(&self) -> Vec<u8> {
        std::fs::read(self.0.join("got.nsp.part")).unwrap_or_default()
    }

    /// As an earlier call left it.
    fn stopped(self, bench: &Bench) -> Self {
        std::fs::write(self.0.join("got.nsp.part"), &bench.data[..LEFT]).unwrap();
        self
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
// L-4.4-15, L-4.4-16, L-4.4-17
fn it_waits_then_asks_the_handshake_once() {
    let bench = bench();
    let mut c = bench.client(READER);
    let first = apps(&mut c).unwrap();
    bench.plan(|p| p.text = "A larger disk.".into());
    let refusal = refused(apps(&mut c));
    assert_eq!(refusal.detail.as_deref(), Some("A larger disk."));
    let after = refusal.retry_after.unwrap();
    assert_eq!(c.handshake_due(), Some(Duration::from_secs(after)));
    assert!(c.maintenance().is_some());
    let asked = bench.asked().len();
    let others = [
        refused(apps(&mut c)),
        refused(c.saves(None, None)),
        refused(c.requests(None)),
        refused(c.changes(None, None)),
    ];
    for other in others {
        let text = other.maintenance.as_ref().unwrap().text.as_deref();
        assert_eq!(text, Some("A larger disk."));
        assert!(other.retry_after.unwrap() <= after);
    }
    assert_eq!(bench.asked().len(), asked);
    bench.pass(after);
    refused(apps(&mut c));
    assert_eq!(bench.asked()[asked..], [HELLO]);
    bench.m.stop();
    bench.pass(HOUR);
    assert_eq!(apps(&mut c).unwrap().id, first.id); // its token was not forgotten
    assert_eq!(bench.asked()[asked + 1..], [HELLO, "/apps"]);
    assert!(c.handshake_due().is_none() && c.maintenance().is_none());
}

#[test]
fn a_user_who_tries_again_is_not_kept_waiting() {
    let bench = bench();
    let mut c = bench.client(READER);
    bench.plan(|_| {});
    c.handshake().unwrap();
    assert!(c.maintenance().unwrap().active);
    bench.m.stop();
    c.handshake().unwrap();
    apps(&mut c).unwrap();
}

#[test]
fn what_is_open_goes_on() {
    let bench = bench();
    let mut c = bench.client(READER);
    bench.plan(|p| p.open = vec!["requests".to_owned()]);
    c.handshake().unwrap();
    c.requests(None).unwrap();
    refused(apps(&mut c));
}

#[test]
fn a_planned_one_stops_nothing() {
    let bench = bench();
    let mut c = bench.client(READER);
    bench.plan(|p| {
        p.start = Bench::after(100);
        p.text = "Tonight.".into();
    });
    c.handshake().unwrap();
    let said = c.maintenance().unwrap();
    assert_eq!(
        (said.active, said.text.as_deref()),
        (false, Some("Tonight."))
    );
    apps(&mut c).unwrap();
    assert!(c.handshake_due().is_none());
}

#[test]
fn another_token_is_told_what_is_its_own() {
    let bench = bench();
    let mut c = bench.client(READER);
    bench.plan(|_| {});
    c.handshake().unwrap();
    c.set_token(Some(OWNER), None).unwrap();
    apps(&mut c).unwrap();
}

#[test]
fn one_of_the_accounts_keeps_the_token() {
    let bench = bench();
    let mut c = bench.client(READER);
    bench.plan(|p| p.accounts = false);
    refused(c.handshake());
    let asked = bench.asked().len();
    refused(apps(&mut c));
    assert_eq!(bench.asked().len(), asked, "it waits without a handshake");
    bench.m.stop();
    bench.pass(HOUR);
    apps(&mut c).unwrap();
}

#[test]
// L-18.2-4
fn its_event_has_the_handshake_read_again() {
    let bench = bench();
    let mut c = bench.client(READER);
    let since = c.changes(None, None).unwrap().since;
    bench.plan(|p| p.spread = 600);
    bench.m.stop();
    c.handshake().unwrap();
    let (heard, _) = c.poll_events(&since, 0, None).unwrap();
    assert_eq!(heard.len(), 2);
    assert_eq!(heard[0].event, "maintenance");
    let due = c.handshake_due().unwrap();
    assert!(due <= Duration::from_secs(600));
    bench.pass(due.as_secs() + 1);
    let asked = bench.count(HELLO);
    apps(&mut c).unwrap();
    apps(&mut c).unwrap();
    assert_eq!(bench.count(HELLO), asked + 1);
}

#[test]
fn a_stream_waits_for_its_end() {
    let bench = bench();
    let mut c = bench.client(READER);
    c.handshake().unwrap();
    bench.plan(|p| p.open = Vec::new());
    let waits: Arc<Mutex<Vec<Duration>>> = Arc::default();
    let (slept, at) = (Arc::clone(&waits), bench.clone());
    let sleep = move |time: Duration| {
        let mut waits = slept.lock().unwrap();
        waits.push(time);
        at.pass(time.as_secs() + 1);
        if waits.len() == 3 {
            at.m.stop();
            at.server.shutdown(); // the stream has an end: its body is read whole here
        }
    };
    let options = EventsOptions {
        sleep: Arc::new(sleep),
        ..EventsOptions::default()
    };
    let first = c.events(options).next().unwrap().unwrap();
    assert_eq!(first.event, "ready");
    let waits = waits.lock().unwrap().clone();
    assert_eq!(waits.len(), 3);
    assert!(waits.iter().all(|w| *w >= Duration::from_secs(300)));
    assert_eq!(bench.count("/events"), 2); // the handshake says it, meanwhile
    bench.plan(|p| p.open = Vec::new());
    c.handshake().unwrap();
    // An application may wait by itself.
    let once = EventsOptions {
        reconnect: false,
        ..EventsOptions::default()
    };
    refused(c.events(once).next().unwrap());
}

#[test]
fn a_pairing_goes_on_after_it() {
    let bench = bench();
    let mut c = bench.client("");
    let pairing = c
        .pair("Oren's console", &["library"], None, None, None)
        .unwrap();
    bench.plan(|p| (p.open, p.end) = (Vec::new(), Bench::after(90)));
    let told = refused(c.poll_pairing(&pairing));
    assert!(told.retry_after.unwrap() > 90);
    bench.pass(told.retry_after.unwrap());
    assert!(c.poll_pairing(&pairing).unwrap().is_none());
}

#[test]
fn signing_out_looks_again_first() {
    let bench = bench();
    let mut c = bench.client(READER);
    bench.plan(|_| {});
    c.handshake().unwrap();
    bench.m.stop();
    assert!(c.sign_out());
    let mut other = bench.client(OWNER);
    bench.plan(|p| p.admin = false);
    other.handshake().unwrap();
    assert!(!other.sign_out(), "it is closed");
}

type Way = fn(&mut Client<Bench>, &App, &mut dyn DownloadSink) -> Result<()>;

/// The ways of a client to read a file that has no index.
const WAYS: [(&str, Way); 2] = [
    ("alone", |c, app, sink| c.download_app(app, sink)),
    ("via", |c, app, sink| {
        c.download_app_via(app, sink, &Sources::new()).map(|_| ())
    }),
];

#[test]
// L-4.4-18: hours later, whatever `longest_wait` says.
fn a_file_goes_on_where_it_stopped() {
    for (name, get) in WAYS {
        let mut bench = bench();
        bench.waits = true;
        let mut c = bench.client(READER);
        let app = apps(&mut c).unwrap();
        let folder = Folder::new(&format!("goes-on-{name}")).stopped(&bench);
        bench.plan(|p| p.end = Bench::after(5 * HOUR));
        let clock = bench.clone();
        *bench.before.lock().unwrap() = Some(Arc::new(move |_| {
            if (HOUR..3 * HOUR).contains(&clock.passed()) {
                return Err(Error::Transport("nobody answers".to_owned()));
            }
            Ok(())
        }));
        get(&mut c, &app, &mut FileSink::new(folder.dest())).unwrap();
        assert_eq!(std::fs::read(folder.dest()).unwrap(), *bench.data);
        assert!(bench.passed() >= 5 * HOUR && bench.said.load(Ordering::SeqCst) > 0);
        let heard = bench.heard.lock().unwrap().clone();
        assert!(heard.len() >= 5 * 3600, "{name}: heard {}", heard.len());
        // It hears the time left, and not the second that passes.
        assert!(heard.iter().max().unwrap() > &Duration::from_secs(60));
        let ranges = bench.ranges.lock().unwrap().clone();
        assert_eq!(ranges.len(), 2);
        assert!(ranges.iter().all(|r| r.starts_with("bytes=100000-")));
        assert_eq!(bench.count("/apps"), 1);
        assert!(bench.asked().len() < 80);
    }
}

#[test]
// L-4.4-18
fn without_waiting_what_there_is_is_kept() {
    for (name, get) in WAYS {
        let bench = bench();
        let mut c = bench.client(READER);
        let app = apps(&mut c).unwrap();
        let folder = Folder::new(&format!("kept-{name}")).stopped(&bench);
        bench.plan(|_| {});
        for _ in 0..3 {
            refused(get(&mut c, &app, &mut FileSink::new(folder.dest())));
        }
        assert_eq!(folder.part().len(), LEFT, "{name}");
        assert_eq!(bench.count("/files/") + bench.count("/grants/"), 1);
        bench.m.stop();
        bench.pass(HOUR);
        get(&mut c, &app, &mut FileSink::new(folder.dest())).unwrap();
        assert_eq!(std::fs::read(folder.dest()).unwrap(), *bench.data);
        let ranges = bench.ranges.lock().unwrap().clone();
        assert!(ranges.iter().all(|r| r.starts_with("bytes=100000-")));
        assert_eq!(bench.passed(), HOUR, "it waited by itself");
    }
}

#[test]
fn a_wait_that_is_stopped() {
    /// An application that says yes, then changes its mind.
    struct Stops(Bench);
    impl PaceWatch for Stops {
        fn heard(&self, _: &Heard<'_>) {}
        fn pause(&self, _: Duration) -> bool {
            false
        }
        fn maintenance(&self, now: &Said) -> bool {
            self.0.maintenance(now)
        }
    }
    let mut bench = bench();
    bench.waits = true;
    let mut options = ClientOptions::new(Arc::new(Counter));
    options.pace = Some(Arc::new(Stops(bench.clone())));
    let mut c = Client::new(URL, bench.clone(), options).unwrap();
    c.set_token(Some(READER), None).unwrap();
    let app = apps(&mut c).unwrap();
    bench.plan(|_| {});
    let done = c.download_app(&app, &mut MemorySink::new());
    assert!(matches!(done, Err(Error::Stopped(_))), "{done:?}");
}

#[test]
// § 22.5: a file read by chunks waits too, and gives no byte twice.
fn a_file_read_by_chunks_waits() {
    let bench = cut(true);
    let mut c = bench.client(READER);
    let app = apps(&mut c).unwrap();
    bench.closing(2 * HOUR);
    let mut got = Vec::new();
    c.read_app_checked(&app, &Sources::new(), &mut |chunk| {
        got.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert!(got == *bench.data && bench.passed() >= 2 * HOUR);
}

#[test]
fn an_update_waits() {
    let bench = cut(true);
    let mut c = bench.client(READER);
    let app = apps(&mut c).unwrap();
    bench.closing(2 * HOUR);
    let mut sink = MemorySink::new();
    let report = c
        .download_app_with_seeds(&app, &mut sink, &[&bench.older()])
        .unwrap()
        .unwrap();
    assert_eq!(sink.bytes(), bench.data.as_slice());
    assert!(bench.passed() >= 2 * HOUR);
    assert_eq!(report.read, 4 * PIECE as u64);
}

#[test]
// It does not read the whole file, and the next call goes on from what is there.
fn an_update_that_does_not_wait_is_kept() {
    let bench = cut(false);
    let mut c = bench.client(READER);
    let app = apps(&mut c).unwrap();
    let folder = Folder::new("update");
    bench.closing(2 * HOUR);
    let older = bench.older();
    let get = |c: &mut Client<Bench>| {
        c.download_app_with_seeds(&app, &mut FileSink::new(folder.dest()), &[&older])
    };
    refused(get(&mut c));
    let part = folder.part();
    assert!(!part.is_empty() && bench.data.starts_with(&part));
    assert_eq!(bench.count("/files/"), 1);
    bench.m.stop();
    c.handshake().unwrap();
    let report = get(&mut c).unwrap().unwrap();
    assert_eq!(std::fs::read(folder.dest()).unwrap(), *bench.data);
    assert_eq!(report.read, 4 * PIECE as u64);
}

#[test]
// A mirror's 503 is not the server's.
fn one_of_a_mirror_is_not_the_servers() {
    struct Closed(AtomicU64);
    impl Transport for Closed {
        fn send(&self, _: &Request, _: Duration) -> Result<Response> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let body = json!({"schema": 1, "status": 503, "code": "maintenance", "title": "x",
                "type": "about:blank"});
            let mut headers = Headers::new();
            headers.set("Retry-After", "600");
            headers.set("Content-Type", "application/problem+json");
            Ok(Response {
                status: 503,
                headers,
                spki: None,
                body: Box::new(Cursor::new(body.to_string().into_bytes())),
            })
        }
    }
    let bench = bench();
    let mut c = bench.client(READER);
    let mut app = apps(&mut c).unwrap();
    let mirror: Mirror =
        serde_json::from_value(json!({"url": "https://north.example.org/game.nsp"})).unwrap();
    app.mirrors = Some(vec![mirror]);
    let (closed, mut sink) = (Closed(AtomicU64::new(0)), MemorySink::new());
    c.download_app_via(&app, &mut sink, &Sources::new().with_mirrors(&closed))
        .unwrap();
    assert_eq!(sink.bytes(), bench.data.as_slice());
    assert!(closed.0.load(Ordering::SeqCst) > 0 && c.maintenance().is_none());
}
