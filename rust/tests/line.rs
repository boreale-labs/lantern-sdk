//! A client whose file waits for its turn (SPEC.md § 25.5): the specification's
//! vectors, and a file that waits however long and begins by itself. Nothing
//! sleeps: the time is the test's.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::io::Cursor;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::demo;
use common::line::Line;
use lantern_protocol::chunks::Chunker;
use lantern_protocol::client::{
    AppsOptions, Client, ClientOptions, Entropy, EventsOptions, Heard, PaceWatch, Sources,
};
use lantern_protocol::download::{DownloadSink, MemorySink};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::{App, Maintenance, QueuePlace};
use lantern_protocol::line::{FULL, WAITING, can_wait, may_take, read_place};
use lantern_protocol::problem::{ProblemError, ProblemKind, problem_error};
use lantern_protocol::server::{
    AccountInfo, Auth, EventOptions, MemoryAccounts, MemoryLibrary, MemoryTokens, Options,
    PlannedMaintenance, Request as Asked, Server, TokenRecord, Tokens, token_hash,
};
use lantern_protocol::transport::{Request, Response, Transport};
use serde_json::{Value, json};

#[test]
// L-25.5-2, L-25.5-5
fn the_vectors() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/vectors/queue.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    // a problem's `queue` is read by the library's own reader, which leaves out what it cannot read
    let problem = |queue: &Value, after: Option<&str>| {
        let mut doc = json!({"schema": 1, "title": "Waiting", "status": 503, "code": "queued"});
        if !queue.is_null() {
            doc["queue"] = queue.clone();
        }
        problem_error(503, doc.to_string().as_bytes(), after)
    };
    let read = |queue: &Value| {
        let document = problem(queue, None).problem.unwrap();
        read_place(document.queue.as_ref())
    };
    let list = |name: &str| vectors[name].as_array().filter(|l| !l.is_empty()).unwrap();
    for case in list("cases") {
        let got = if let Some(after) = case.get("retry_after") {
            let after = match after {
                Value::Null => None,
                Value::String(text) => Some(text.clone()),
                other => Some(other.to_string()),
            };
            let error = problem(&case["queue"], after.as_deref());
            assert_eq!(error.kind, ProblemKind::Queued);
            let place = error.queue.unwrap();
            let retry = place.retry.and_then(|r| u64::try_from(r).ok());
            assert_eq!(error.retry_after, retry);
            Some(place)
        } else {
            read(&case["queue"])
        };
        let got = serde_json::to_value(got).unwrap();
        assert_eq!(got, case["reads"], "{}", case["name"]);
    }
    for case in list("ask") {
        let waited = Duration::from_secs_f64(case["waited"].as_f64().unwrap());
        let told = case["told"].as_bool().unwrap_or(false);
        let got = may_take(read(&case["queue"]).as_ref(), waited, told);
        assert_eq!(got, case["may"], "{}", case["name"]);
    }
}

#[test]
fn who_says_that_it_can_wait() {
    for yes in ["?1", " ?1 ", "?1;late"] {
        assert!(can_wait(Some(yes)), "{yes}");
    }
    for no in [Some("?0"), Some("1"), Some("?11"), Some(""), None] {
        assert!(!can_wait(no), "{no:?}");
    }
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
const NOOR: &str = "et_reader-0123456789";
const MIRA: &str = "et_owner-0123456789";
const PIECE: usize = 65_536;
/// The bytes an earlier call left of a file.
const LEFT: usize = 100_000;
const NOW: u64 = 1_798_100_000;

/// Done at each pause of the client, with the seconds passed.
type Each = Box<dyn FnMut(u64) + Send>;
type Before = Arc<dyn Fn(&str) -> Result<()> + Send + Sync>;

/// A server with one turn, which somebody else holds, what its client asked,
/// and their time, in milliseconds.
#[derive(Clone)]
struct Bench {
    server: Arc<Server>,
    line: Arc<Line>,
    at: Arc<AtomicU64>,
    asked: Arc<Mutex<Vec<(u64, String)>>>,
    /// Of the files: their `Range`, and their `Lantern-Queue`.
    files: Arc<Mutex<Vec<(String, String)>>>,
    before: Arc<Mutex<Option<Before>>>,
    each: Arc<Mutex<Option<Each>>>,
    data: Arc<Vec<u8>>,
    /// What the client's application answers: whether it can wait, and does.
    can: bool,
    waits: bool,
    told: Arc<Mutex<Vec<QueuePlace>>>,
    heard: Arc<Mutex<Vec<Duration>>>,
    /// Whether it stops the wait.
    stops: Arc<AtomicBool>,
}

fn bench() -> Bench {
    let library = MemoryLibrary::new(demo::BASE, Arc::new(Counter))
        .with_deltas(Some(PIECE as u64))
        .unwrap()
        .with_chunker(Chunker::Fixed);
    let data = demo::blob("sourced", 10 * PIECE + 123);
    let mut app = App::default();
    app.platform = "switch".into();
    app.title_id = "0100AB1200010000".into();
    app.app_id = "0100AB1200010000".into();
    app.r#type = "base".into();
    app.format = "nsp".into();
    library.add_app_bytes(app, data.clone()).unwrap();
    let accounts = Arc::new(MemoryAccounts::new());
    let tokens = Arc::new(MemoryTokens::new());
    for (token, name) in [(MIRA, "mira"), (NOOR, "noor")] {
        accounts.insert(AccountInfo::new(name, &["library"]));
        let scopes = vec!["library".to_owned()];
        let record = TokenRecord::new(&format!("d_{name}"), name, "Console", scopes, 1);
        tokens.insert(&token_hash(token), record).unwrap();
    }
    let mut auth = Auth::new(accounts, tokens, Arc::new(Counter));
    auth.bearer_only = true;
    let at = Arc::new(AtomicU64::new(NOW * 1000));
    let clock = Arc::clone(&at);
    let now: Arc<dyn Fn() -> i64 + Send + Sync> =
        Arc::new(move || i64::try_from(clock.load(Ordering::SeqCst) / 1000).unwrap());
    let line = Arc::new(Line::new(1, 2, Arc::clone(&now)));
    let mut options = Options::new(demo::UID, "Test shelf", &Counter);
    options.auth = Some(auth);
    options.events = Some(EventOptions::new(&Counter));
    options.queue = Some(Arc::clone(&line) as _);
    options.clock = now;
    let server = Arc::new(Server::new(Arc::new(library), options).unwrap());
    line.joins(&server);
    line.hold();
    Bench {
        server,
        line,
        at,
        asked: Arc::default(),
        files: Arc::default(),
        before: Arc::default(),
        each: Arc::default(),
        data: Arc::new(data),
        can: true,
        waits: true,
        told: Arc::default(),
        heard: Arc::default(),
        stops: Arc::default(),
    }
}

impl Transport for Bench {
    fn send(&self, request: &Request, _: Duration) -> Result<Response> {
        let target = request.url.strip_prefix(URL).unwrap();
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let short = path.strip_prefix("/api/lantern/v1").unwrap_or(path);
        let asked = (self.passed(), short.to_owned());
        self.asked.lock().unwrap().push(asked);
        if short.starts_with("/files/") {
            let said = |name| request.headers.get(name).unwrap_or("").to_owned();
            let asked = (said("Range"), said("Lantern-Queue"));
            self.files.lock().unwrap().push(asked);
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
            remote: Some("192.0.2.7".parse().unwrap()),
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
        let time = u64::try_from(time.as_millis()).unwrap();
        self.at.fetch_add(time, Ordering::SeqCst);
        if let Some(each) = self.each.lock().unwrap().as_mut() {
            each(self.passed());
        }
        !self.stops.load(Ordering::SeqCst)
    }

    fn maintenance(&self, _: &Maintenance) -> bool {
        true
    }

    fn can_wait(&self) -> bool {
        self.can
    }

    fn queue(&self, place: &QueuePlace) -> bool {
        self.told.lock().unwrap().push(place.clone());
        self.waits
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
        client.set_token(Some(token), None).unwrap();
        client
    }

    /// The seconds since the bench began.
    fn passed(&self) -> u64 {
        self.at.load(Ordering::SeqCst) / 1000 - NOW
    }

    /// How many requests began with `prefix`.
    fn count(&self, prefix: &str) -> usize {
        let asked = self.asked.lock().unwrap();
        asked.iter().filter(|(_, p)| p.starts_with(prefix)).count()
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

fn first(client: &mut Client<Bench>) -> App {
    let page = client.apps(&AppsOptions::default()).unwrap();
    page.items[0].clone()
}

/// A sink, as an earlier call left it.
fn begun(bench: &Bench) -> MemorySink {
    let mut sink = MemorySink::new();
    sink.append(&bench.data[..LEFT]).unwrap();
    sink
}

/// The place that an error is.
#[track_caller]
fn queued<T>(done: Result<T>) -> Box<ProblemError> {
    match done {
        Err(Error::Problem(p)) if p.kind == ProblemKind::Queued && p.queue.is_some() => p,
        Err(other) => panic!("{other}: not a place"),
        Ok(_) => panic!("it goes on"),
    }
}

type Way = fn(&mut Client<Bench>, &App, &mut dyn DownloadSink) -> Result<()>;

const WAYS: [(&str, Way); 2] = [
    ("alone", |c, app, sink| c.download_app(app, sink)),
    ("via", |c, app, sink| {
        c.download_app_via(app, sink, &Sources::new()).map(|_| ())
    }),
];

#[test]
// L-25.5-1, L-25.5-2, L-25.5-3, L-25.5-4: whatever `longest_wait` says
fn it_waits_and_goes_on_by_itself() {
    for (name, get) in WAYS {
        let bench = bench();
        let mut c = bench.client(NOOR);
        let app = first(&mut c);
        let mut sink = begun(&bench);
        get(&mut c, &app, &mut sink).unwrap();
        assert_eq!(sink.bytes(), &bench.data[..], "{name}");
        assert!(bench.passed() >= 1200, "{name}: {} s", bench.passed());
        assert!(bench.heard.lock().unwrap().len() >= 1200);
        let told = bench.told.lock().unwrap().clone();
        assert!(told.len() > 1);
        assert!(told.iter().all(|p| {
            (p.state.as_str(), p.position, p.priority) == (WAITING, Some(1), Some(false))
        }));
        let files = bench.files.lock().unwrap().clone();
        assert_eq!(files.len(), 2);
        assert!(
            files
                .iter()
                .all(|f| f.0.starts_with("bytes=100000-") && f.1 == "?1")
        );
        let asked = bench.asked.lock().unwrap().clone();
        let looked: Vec<u64> = (asked.iter())
            .filter(|(_, path)| path == "/queue")
            .map(|(at, _)| *at)
            .collect();
        assert!(looked.windows(2).all(|two| two[1] - two[0] >= 10));
        assert!(c.place().is_none());
    }
}

#[test]
// L-25.5-6
fn one_that_is_given_up_gives_its_place_back() {
    for (name, get) in WAYS {
        let mut bench = bench();
        bench.waits = false;
        let mut c = bench.client(NOOR);
        let app = first(&mut c);
        let mut sink = begun(&bench);
        let place = queued(get(&mut c, &app, &mut sink)).queue.unwrap();
        assert_eq!(place.position, Some(1), "{name}");
        let asked = bench.asked.lock().unwrap().clone();
        assert_eq!(asked.last().unwrap().1, "/queue");
        assert_eq!(bench.line.places(), 0);
        assert_eq!(sink.held_size().unwrap(), LEFT as u64);
        assert_eq!(bench.count("/files/"), 1);
    }
}

#[test]
fn a_wait_that_is_stopped() {
    let bench = bench();
    let mut c = bench.client(NOOR);
    let app = first(&mut c);
    let mut sink = begun(&bench);
    bench.stops.store(true, Ordering::SeqCst);
    let done = c.download_app(&app, &mut sink);
    assert!(matches!(done, Err(Error::Stopped(_))), "{done:?}");
    assert_eq!(sink.held_size().unwrap(), LEFT as u64);
    assert!(c.place().is_some());
    c.leave_queue().unwrap();
    assert_eq!(bench.line.places(), 0);
    assert!(c.place().is_none());
}

#[test]
fn one_that_cannot_wait_gets_the_bytes() {
    let mut bench = bench();
    bench.can = false;
    let mut c = bench.client(NOOR);
    let app = first(&mut c);
    let mut sink = MemorySink::new();
    c.download_app(&app, &mut sink).unwrap();
    assert_eq!(sink.bytes(), &bench.data[..]);
    assert_eq!(bench.passed(), 0);
    let files = bench.files.lock().unwrap().clone();
    assert_eq!(files, [(String::new(), String::new())]);
    assert!(!bench.line.asked()[0].1.can_wait);
    assert!(bench.told.lock().unwrap().is_empty());
}

#[test]
fn a_file_read_by_chunks_waits() {
    let bench = bench();
    let mut c = bench.client(NOOR);
    let app = first(&mut c);
    let mut got = Vec::new();
    c.read_app_checked(&app, &Sources::new(), &mut |chunk| {
        got.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(got, *bench.data);
    assert!(bench.passed() >= 1200);
}

#[test]
fn an_update_waits() {
    let mut bench = bench();
    let older = bench.older();
    let mut c = bench.client(NOOR);
    let app = first(&mut c);
    let mut sink = MemorySink::new();
    let report = c
        .download_app_with_seeds(&app, &mut sink, &[&older])
        .unwrap();
    assert_eq!(report.unwrap().read, 4 * PIECE as u64);
    assert_eq!(sink.bytes(), &bench.data[..]);
    assert!(bench.passed() >= 1200);

    // One that is given up is not read whole.
    c.leave_queue().unwrap();
    bench.line.hold();
    bench.waits = false;
    let mut c = bench.client(NOOR);
    let before = bench.count("/files/");
    let mut sink = MemorySink::new();
    queued(c.download_app_with_seeds(&app, &mut sink, &[&older]));
    assert_eq!(bench.count("/files/"), before + 1);
    assert!(sink.held_size().unwrap() > 0);
}

#[test]
// L-25.5-2: the file is asked for at once, and nothing before it
fn the_event_ends_the_wait() {
    // told by another client of the device, whose long poll hears it
    let bench = bench();
    let mut c = bench.client(NOOR);
    let app = first(&mut c);
    let mut other = bench.client(NOOR);
    let since = other.changes(None, None).unwrap().since;
    let (line, turn) = (Arc::clone(&bench.line), c.turn());
    let mut freed = false;
    *bench.each.lock().unwrap() = Some(Box::new(move |passed| {
        if passed == 3 && !std::mem::replace(&mut freed, true) {
            line.free();
            let (events, _) = other.poll_events(&since, 0, None).unwrap();
            if events.iter().any(|e| e.event == "turn") {
                turn.came();
            }
        }
    }));
    let mut sink = MemorySink::new();
    c.download_app(&app, &mut sink).unwrap();
    assert!((3..=4).contains(&bench.passed()), "{}", bench.passed());
    assert_eq!((bench.count("/files/"), bench.count("/queue")), (2, 0));
}

#[test]
fn the_event_of_its_own_stream() {
    for polls in [true, false] {
        let mut bench = bench();
        bench.waits = false;
        let mut c = bench.client(NOOR);
        let app = first(&mut c);
        let since = c.changes(None, None).unwrap().since;
        bench.stops.store(true, Ordering::SeqCst);
        bench.waits = true;
        let mut c = bench.client(NOOR);
        let done = c.download_app(&app, &mut MemorySink::new());
        assert!(matches!(done, Err(Error::Stopped(_))));
        bench.stops.store(false, Ordering::SeqCst);
        bench.line.free();
        if polls {
            c.poll_events(&since, 0, None).unwrap();
        } else {
            bench.server.shutdown(); // the stream has an end: its body is read whole here
            let options = EventsOptions {
                since: Some(since),
                reconnect: false,
                ..EventsOptions::default()
            };
            let heard = c.events(options).map(|e| e.unwrap().event);
            assert!(heard.take(3).any(|event| event == "turn"));
        }
        let before = bench.passed();
        c.download_app(&app, &mut MemorySink::new()).unwrap();
        assert_eq!((bench.passed(), bench.count("/queue")), (before, 0));
    }
}

#[test]
// L-25.5-8
fn a_pass_is_used_when_the_application_asks() {
    let bench = bench();
    bench.stops.store(true, Ordering::SeqCst);
    let mut other = bench.client(MIRA);
    let app = first(&mut other);
    assert!(other.download_app(&app, &mut MemorySink::new()).is_err());
    let mut c = bench.client(NOOR);
    let refused = c.use_queue_pass().unwrap_err();
    assert!(matches!(&refused, Error::Problem(p) if p.kind == ProblemKind::Conflict));
    assert_eq!(c.queue_place().unwrap().unwrap().state, FULL);
    assert!(c.download_app(&app, &mut MemorySink::new()).is_err());
    let place = c.use_queue_pass().unwrap().unwrap();
    assert_eq!(
        (place.position, place.priority, place.passes),
        (Some(1), Some(true), Some(1))
    );
    assert_eq!(c.place(), Some(&place));
    c.leave_queue().unwrap();
    assert_eq!(c.queue_place().unwrap().unwrap().position, Some(2));
}

#[test]
fn a_server_that_is_off_meanwhile() {
    let bench = bench();
    let mut c = bench.client(NOOR);
    let app = first(&mut c);
    let (at, planned) = (bench.clone(), AtomicBool::new(false));
    *bench.before.lock().unwrap() = Some(Arc::new(move |_| {
        let passed = at.passed();
        if (100..400).contains(&passed) {
            return Err(Error::Transport("nobody answers".to_owned()));
        }
        if passed > 500 && !planned.swap(true, Ordering::SeqCst) {
            let mut plan = PlannedMaintenance::default();
            plan.end = i64::try_from(NOW + passed + 600).ok();
            at.server.maintenance().plan(plan).unwrap();
        }
        Ok(())
    }));
    let mut sink = MemorySink::new();
    c.download_app(&app, &mut sink).unwrap();
    assert_eq!(sink.bytes(), &bench.data[..]);
    assert!(bench.passed() >= 1100, "{}", bench.passed());
}
