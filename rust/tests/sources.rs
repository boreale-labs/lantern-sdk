//! The sources of a grant (SPEC.md § 19.7, § 22.5): the specification's
//! vectors, what a server names, and a client against mirrors that lie, stop
//! or refuse, over a real server without a network.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use std::io::{self, Cursor, Read};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::chunks::{ChunkEntry, ChunkList, Chunker, chunks_ref_for, index_file};
use lantern_protocol::client::{
    Client, ClientOptions, Entropy, Heard, PaceWatch, Source, SourceTransport, Sources,
};
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::download::{DownloadSink, FileSink, MemorySink};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::{App, Grant, GrantSource};
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::server::{
    Library, MemoryLibrary, Options, Pacer, PeersOptions, PlannedMaintenance, Problem,
    Request as Asked, Server, SourceQuery, spread,
};
use lantern_protocol::signatures::DeviceKey;
use lantern_protocol::sources::{
    AfterSource, MirrorMemory, after_source, choose_source, source_trusted, usable_sources,
};
use lantern_protocol::transfers::Pace;
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

const URL: &str = "https://shelf.example.org";
const UID: &str = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14";
const SIZE: usize = 65_536;

fn vectors() -> Value {
    let path = format!(
        "{}/../spec/vectors/sources.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn list(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}

#[test]
// L-19.7-5: the sources a client may try, in their order.
fn the_sources_of_the_vectors() {
    for case in list(&vectors()["lists"]) {
        let name = &case["name"];
        let given = &case["sources"];
        let wanted: Vec<&str> = list(&case["usable"])
            .iter()
            .map(|i| given[i.as_u64().unwrap() as usize]["url"].as_str().unwrap())
            .collect();
        let got = usable_sources(given);
        let urls: Vec<&str> = got.iter().map(|s| s.url.as_str()).collect();
        assert_eq!(urls, wanted, "{name}");
        assert!(got.iter().all(|s| {
            s.load
                .as_deref()
                .is_none_or(|l| ["low", "medium", "high"].contains(&l))
        }));
        // The grant's own reader does the same, and a wrong source never costs the grant.
        let mut doc = json!({"schema": 1, "sha256": "ab".repeat(32), "size": 1, "grant": "g",
            "expires": "2026-10-30T09:40:00Z"});
        if !given.is_null() {
            doc["sources"] = given.clone();
        }
        let grant: Grant = serde_json::from_value(doc).unwrap();
        assert_eq!(grant.sources.unwrap_or_default(), got, "{name}");
    }
}

#[test]
// L-19.7-6 L-19.7-18: the connections the grant goes over.
fn the_connections_of_the_vectors() {
    for case in list(&vectors()["connections"]) {
        let source = usable_sources(&json!([case["source"]])).remove(0);
        assert_eq!(
            source_trusted(
                &source,
                case["certificate_spki"].as_str(),
                case["ca_store_accepts"].as_bool().unwrap_or(false),
            ),
            case["sends_grant"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
// L-19.7-9 L-19.7-11 L-19.7-12: what comes after an answer.
fn the_answers_of_the_vectors() {
    for case in list(&vectors()["answers"]) {
        let status = case["status"].as_u64().map(|s| u16::try_from(s).unwrap());
        let then = match case["then"].as_str().unwrap() {
            "keep" => AfterSource::Keep,
            "drop" => AfterSource::Drop,
            "grant" => AfterSource::Grant,
            "next" => AfterSource::Next,
            other => panic!("{other}"),
        };
        let intact = case["matches"].as_bool().unwrap_or(false);
        assert_eq!(after_source(status, intact), then, "{}", case["name"]);
    }
}

#[test]
// L-19.7-21: the source a client that measured several keeps.
fn the_choices_of_the_vectors() {
    for case in list(&vectors()["choices"]) {
        let loads: Vec<Option<&str>> = list(&case["sources"])
            .iter()
            .map(|s| s["load"].as_str())
            .collect();
        let rates: Vec<Option<f64>> = list(&case["rates"]).iter().map(Value::as_f64).collect();
        assert_eq!(
            choose_source(&loads, &rates),
            case["takes"].as_u64().map(|i| i as usize),
            "{}",
            case["name"]
        );
    }
}

#[test]
// L-19.7-10: a lie is remembered an hour, by mirror and not by file.
fn a_mirror_is_remembered_for_an_hour() {
    let (memory, now) = memory();
    memory.lied("https://north.example.org/a");
    memory.measured("https://south.example.org/a", 5.0);
    assert!(memory.banned("https://north.example.org:443/b"));
    assert!(!memory.banned("https://north.example.org:8443/a"));
    assert_eq!(memory.rate("https://south.example.org/b"), Some(5.0));
    now.store(3_600, Ordering::SeqCst);
    assert!(!memory.banned("https://north.example.org/b"));
    assert_eq!(memory.rate("https://south.example.org/b"), None);
}

fn memory() -> (MirrorMemory, Arc<AtomicU64>) {
    let now = Arc::new(AtomicU64::new(0));
    let clock = Arc::clone(&now);
    #[allow(clippy::cast_precision_loss)]
    let memory = MirrorMemory::with_clock(Arc::new(move || clock.load(Ordering::SeqCst) as f64));
    (memory, now)
}

// The server.

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .to_le_bytes();
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n[i % 8].wrapping_add(u8::try_from(i % 251).unwrap());
        }
    }
}

type Named = Arc<Mutex<std::result::Result<Vec<GrantSource>, String>>>;

/// A server of one file, whose grants name what `named` holds.
#[derive(Clone)]
struct Shelf {
    server: Arc<Server>,
    named: Named,
    queries: Arc<Mutex<Vec<SourceQuery>>>,
    told: Arc<Mutex<Vec<String>>>,
    asked: Arc<Mutex<Vec<String>>>,
    app: App,
    data: Arc<Vec<u8>>,
    /// The index served instead of the library's.
    index: Arc<Mutex<Option<Vec<u8>>>>,
    /// Says what slows its file.
    pacer: Arc<Mutex<Option<Pacer>>>,
}

fn shelf() -> Shelf {
    let mut data = Vec::new();
    let mut i = 0u32;
    while data.len() < 10 * SIZE + 123 {
        data.extend_from_slice(sha256_hex(&i.to_be_bytes()).as_bytes());
        i += 1;
    }
    data.truncate(10 * SIZE + 123);
    let library = Arc::new(
        MemoryLibrary::new("/api/lantern", Arc::new(Counter))
            .with_deltas(Some(SIZE as u64))
            .unwrap()
            .with_chunker(Chunker::Fixed),
    );
    let app: App = serde_json::from_value(json!({
        "id": "", "platform": "switch", "title_id": "0100F00DCAFE0000",
        "app_id": "0100F00DCAFE0000", "type": "base", "version_code": 0,
        "format": "nsp", "name": "Frost Harbor", "size": 0, "sha256": "", "file": "",
    }))
    .unwrap();
    let app = library.add_app_bytes(app, data.clone()).unwrap();
    let named: Named = Arc::new(Mutex::new(Ok(Vec::new())));
    let queries: Arc<Mutex<Vec<SourceQuery>>> = Arc::default();
    let told: Arc<Mutex<Vec<String>>> = Arc::default();
    let mut options = Options::new(UID, "Demo shelf", &Counter);
    let (answer, seen, errors) = (named.clone(), queries.clone(), told.clone());
    options.peers = Some(
        PeersOptions::new(DeviceKey::from_seed([7; 32])).with_sources(Arc::new(move |query| {
            seen.lock().unwrap().push(query.clone());
            answer.lock().unwrap().clone()
        })),
    );
    options.on_error = Some(Arc::new(move |_, message| {
        errors.lock().unwrap().push(message.to_owned());
    }));
    let pacer: Arc<Mutex<Option<Pacer>>> = Arc::default();
    let says = pacer.clone();
    options.pace = Some(Arc::new(move |query| {
        let pacer = says.lock().unwrap().clone();
        pacer.map_or(Ok(None), |pacer| pacer(query))
    }));
    let server = Server::new(Arc::clone(&library) as Arc<dyn Library>, options).unwrap();
    Shelf {
        server: Arc::new(server),
        named,
        queries,
        told,
        asked: Arc::default(),
        app,
        data: Arc::new(data),
        index: Arc::default(),
        pacer,
    }
}

impl Shelf {
    fn ask(&self, path: &str, headers: Headers, from: &str) -> (u16, Headers, Vec<u8>) {
        let mut headers = headers;
        headers.set("Host", "shelf.example.org");
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let reply = self.server.handle(&Asked {
            method: "GET".to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers,
            body: Vec::new(),
            secure: true,
            remote: Some(from.parse().unwrap()),
        });
        let (status, headers) = (reply.status, reply.headers.clone());
        (status, headers, reply.into_bytes().unwrap())
    }

    /// The `sources` of a grant asked from `address`.
    fn sources(&self, address: &str) -> Value {
        let path = format!("/api/lantern/v1/grants/sha256/{}", self.app.sha256);
        let (status, _, body) = self.ask(&path, Headers::new(), address);
        assert_eq!(status, 200);
        serde_json::from_slice::<Value>(&body).unwrap()["sources"].clone()
    }

    fn name(&self, sources: Vec<GrantSource>) {
        *self.named.lock().unwrap() = Ok(sources);
    }

    fn asked(&self, what: &str) -> usize {
        let asked = self.asked.lock().unwrap();
        asked.iter().filter(|path| path.contains(what)).count()
    }

    fn client(&self) -> Client<Self> {
        Client::new(URL, self.clone(), ClientOptions::new(Arc::new(Counter))).unwrap()
    }

    /// A client whose application hears what slows a file.
    fn client_heard(&self, ears: &Arc<Ears>) -> Client<Self> {
        let mut options = ClientOptions::new(Arc::new(Counter));
        options.pace = Some(Arc::clone(ears) as Arc<dyn PaceWatch>);
        Client::new(URL, self.clone(), options).unwrap()
    }

    /// Asks to come back 2 seconds later `times` times, then serves from a slower place.
    fn says_later(&self, times: u64) {
        let asked = AtomicU64::new(0);
        *self.pacer.lock().unwrap() = Some(Arc::new(move |_| {
            if asked.fetch_add(1, Ordering::SeqCst) >= times {
                return Ok(Some(Pace::Cold));
            }
            let mut problem = Problem::new(429, "slow_down", "Later.");
            for (name, value) in [("Retry-After", "2"), ("Lantern-Pace", "busy")] {
                problem.headers.push((name.to_owned(), value.to_owned()));
            }
            Err(problem)
        }));
    }

    /// The app downloaded through `mirrors`.
    fn download(&self, mirrors: &Mirrors, memory: &MirrorMemory) -> Source {
        let mut sink = MemorySink::new();
        let from = self
            .client()
            .download_app_via(
                &self.app,
                &mut sink,
                &Sources::new().with_grant_sources(mirrors, memory),
            )
            .unwrap();
        assert!(sink.committed() && sink.bytes() == self.data.as_slice());
        from
    }
}

impl Transport for Shelf {
    fn send(&self, request: &Request, _timeout: Duration) -> Result<Response> {
        let path = request.url.strip_prefix(URL).unwrap();
        self.asked.lock().unwrap().push(path.to_owned());
        let (status, headers, body) = self.ask(path, request.headers.clone(), "192.168.1.9");
        let index = self.index.lock().unwrap().clone();
        let body = index.filter(|_| path.contains("/chunks/")).unwrap_or(body);
        Ok(Response {
            status,
            headers,
            spki: None,
            body: Box::new(Cursor::new(body)),
        })
    }
}

/// What an application heard, and the milliseconds it waited.
#[derive(Default)]
struct Ears {
    heard: Mutex<Vec<(Source, Option<Pace>, Duration)>>,
    waited: AtomicU64,
}

impl PaceWatch for Ears {
    fn heard(&self, heard: &Heard<'_>) {
        let said = (heard.source, heard.pace, heard.wait);
        self.heard.lock().unwrap().push(said);
    }
    fn pause(&self, time: Duration) -> bool {
        let time = u64::try_from(time.as_millis()).unwrap();
        self.waited.fetch_add(time, Ordering::SeqCst);
        true
    }
}

fn source(url: &str) -> GrantSource {
    GrantSource::new(url)
}

#[test]
// L-19.7-1 L-19.7-3 L-19.7-4: a wrong address is left out, a private one named on private networks alone.
fn a_server_names_only_usable_sources_eight_at_most() {
    let shelf = shelf();
    let (far, near) = ("https://north.example.org/f", "http://192.168.1.30:47117/f");
    let spki = "4a".repeat(32);
    assert!(shelf.sources("192.168.1.9").is_null());
    shelf.name(vec![
        source("http://north.example.org/f"),
        source("https://user:secret@north.example.org/f"),
        source(near).with_load("low"),
        source(far).with_spki("4A".repeat(32)),
        source(far).with_spki(&spki),
    ]);
    assert_eq!(
        shelf.sources("192.168.1.9"),
        json!([{"url": near, "load": "low"}, {"url": far, "spki": spki}])
    );
    assert_eq!(shelf.told.lock().unwrap().len(), 3);
    assert_eq!(
        shelf.sources("203.0.113.9"),
        json!([{"url": far, "spki": spki}])
    );
    shelf.name(vec![source(far); 12]);
    assert_eq!(list(&shelf.sources("203.0.113.9")).len(), 8);
    let query = shelf.queries.lock().unwrap()[0].clone();
    assert_eq!(query.sha256, shelf.app.sha256);
    assert_eq!(query.size, shelf.data.len() as u64);
    assert_eq!(query.address, "192.168.1.9".parse::<IpAddr>().ok());
}

#[test]
fn sources_that_cannot_be_named_cost_no_grant() {
    let shelf = shelf();
    *shelf.named.lock().unwrap() = Err("no mirror table".to_owned());
    assert!(shelf.sources("192.168.1.9").is_null());
    assert!(shelf.told.lock().unwrap()[0].contains("no mirror table"));
}

#[test]
// L-19.7-19: the same caller finds the same order, others another one, and a busy mirror comes last.
fn callers_are_spread_over_the_mirrors() {
    let mut mirrors: Vec<GrantSource> = (0..4)
        .map(|i| source(&format!("https://m{i}.example.org/f")))
        .collect();
    let from = |address: String| {
        let mut query = SourceQuery::new("ab".repeat(32), 1);
        query.address = Some(address.parse().unwrap());
        query
    };
    let firsts: Vec<String> = (0..200)
        .map(|i| {
            spread(mirrors.clone(), &from(format!("203.0.113.{i}")))[0]
                .url
                .clone()
        })
        .collect();
    for mirror in &mirrors {
        assert!(firsts.iter().filter(|url| **url == mirror.url).count() > 20);
    }
    let query = from("203.0.113.7".to_owned());
    let mut other_way = mirrors.clone();
    other_way.reverse();
    assert_eq!(spread(mirrors.clone(), &query), spread(other_way, &query));
    mirrors[0] = mirrors[0].clone().with_load("high");
    mirrors[1] = mirrors[1].clone().with_load("low");
    let order = spread(mirrors.clone(), &query);
    assert_eq!((&order[0], &order[3]), (&mirrors[1], &mirrors[0]));
}

// The client, against mirrors that misbehave.

#[derive(Debug, Clone, Copy, PartialEq)]
enum How {
    Good,
    Lies,
    /// From its fourth chunk on.
    LiesLate,
    Says(u16),
    /// Two chunks and 7 bytes, then the connection is lost.
    Cut,
    /// The same, without an error.
    Short,
    Redirect,
    /// `200` and the whole file, with a byte more.
    More,
    OtherRange,
    ForbiddenOnce,
    Unreachable,
}

/// The mirrors of a test: `https://m{i}.example.org/blob`, the i-th as `hows` says.
struct Mirrors {
    hows: Mutex<Vec<How>>,
    data: Arc<Vec<u8>>,
    seen: Mutex<Vec<(usize, Request)>>,
    /// The `Lantern-Pace` of their answers.
    pace: Option<&'static str>,
}

struct Lost;
impl Read for Lost {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::ConnectionReset, "lost"))
    }
}

impl Mirrors {
    /// The mirrors, which `shelf` names from then on.
    fn of(shelf: &Shelf, hows: &[How]) -> Self {
        let sources = (0..hows.len()).map(|i| source(&format!("https://m{i}.example.org/blob")));
        shelf.name(sources.collect());
        Self {
            hows: Mutex::new(hows.to_vec()),
            data: Arc::clone(&shelf.data),
            seen: Mutex::default(),
            pace: None,
        }
    }

    /// The ranges asked of the i-th.
    fn ranges(&self, i: usize) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        let of = seen.iter().filter(|(who, _)| *who == i);
        of.map(|(_, r)| r.headers.get("Range").unwrap_or("").to_owned())
            .collect()
    }
}

impl SourceTransport for Mirrors {
    fn send(&self, request: &Request, _: Duration, _: Option<&str>) -> Result<Response> {
        let host = request.url.strip_prefix("https://m").unwrap();
        let who = host[..1].parse::<usize>().unwrap();
        self.seen.lock().unwrap().push((who, request.clone()));
        let times = self.ranges(who).len();
        let mut how = self.hows.lock().unwrap()[who];
        if how == How::ForbiddenOnce {
            how = if times == 1 {
                How::Says(403)
            } else {
                How::Good
            };
        }
        let mut headers = Headers::new();
        if let Some(pace) = self.pace {
            headers.set("Lantern-Pace", pace);
        }
        let mut answer = |status, body: Box<dyn Read + Send>, range: Option<String>| {
            if let Some(range) = range {
                headers.set("Content-Range", range);
            }
            if status == 302 {
                headers.set("Location", "https://m9.example.org/elsewhere");
            }
            Ok(Response {
                status,
                headers: headers.clone(),
                spki: None,
                body,
            })
        };
        let range = request.headers.get("Range").unwrap().strip_prefix("bytes=");
        let (start, end) = range.unwrap().split_once('-').unwrap();
        let (start, end) = (
            start.parse::<usize>().unwrap(),
            end.parse::<usize>().unwrap(),
        );
        let mut body = self.data[start..=end].to_vec();
        let given = Some(format!("bytes {start}-{end}/{}", self.data.len()));
        let cut = || Cursor::new(self.data[start..(start + 2 * SIZE + 7).min(end)].to_vec());
        match how {
            How::Unreachable => Err(Error::Transport("no route".to_owned())),
            How::Says(status) => answer(status, Box::new(io::empty()), None),
            How::Redirect => answer(302, Box::new(io::empty()), None),
            How::Cut => answer(206, Box::new(cut().chain(Lost)), given),
            How::Short => answer(206, Box::new(cut()), given),
            How::OtherRange => answer(
                206,
                Box::new(Cursor::new(body)),
                Some(format!("bytes 0-1/{}", self.data.len())),
            ),
            How::More => {
                body.push(0);
                answer(206, Box::new(Cursor::new(body)), given)
            }
            _ => {
                let late = 3 * SIZE;
                if how == How::Lies {
                    body[0] ^= 1;
                } else if how == How::LiesLate && (start..=end).contains(&late) {
                    body[late - start] ^= 1;
                }
                answer(206, Box::new(Cursor::new(body)), given)
            }
        }
    }
}

#[test]
// L-19.7-7 L-19.1-2: with the grant and nothing else of the user or of the server.
fn a_file_comes_from_the_first_source() {
    let shelf = shelf();
    let mirrors = Mirrors::of(&shelf, &[How::Good, How::Good]);
    assert_eq!(shelf.download(&mirrors, &memory().0), Source::Named);
    let whole = format!("bytes=0-{}", shelf.data.len() - 1);
    assert_eq!(
        (mirrors.ranges(0), mirrors.ranges(1).len()),
        (vec![whole], 0)
    );
    for (_, request) in mirrors.seen.lock().unwrap().iter() {
        assert!(request.headers.get("Lantern-Grant").is_some() && request.body.is_empty());
        for (name, _) in request.headers.iter() {
            let known = ["user-agent", "accept-encoding", "range", "lantern-grant"];
            assert!(
                known.contains(&name.to_ascii_lowercase().as_str()),
                "{name}"
            );
        }
    }
    assert_eq!((shelf.asked("/grants/"), shelf.asked("/files/")), (1, 0));
}

#[test]
// L-19.7-8 L-19.7-9 L-19.7-11 L-22.5-4: without an error, from the last chunk checked.
fn a_source_that_fails_is_left_for_the_next() {
    for (how, from) in [
        (How::Lies, 0),
        (How::LiesLate, 3),
        (How::Cut, 2),
        (How::Short, 2),
        (How::Says(404), 0),
        (How::Says(429), 0),
        (How::Says(500), 0),
        (How::Says(200), 0),
        (How::Redirect, 0),
        (How::OtherRange, 0),
        (How::Unreachable, 0),
    ] {
        let shelf = shelf();
        let mirrors = Mirrors::of(&shelf, &[how, How::Good]);
        assert_eq!(
            shelf.download(&mirrors, &memory().0),
            Source::Named,
            "{how:?}"
        );
        assert_eq!(mirrors.ranges(0).len(), 1, "{how:?}");
        let rest = format!("bytes={}-{}", from * SIZE, shelf.data.len() - 1);
        assert_eq!(mirrors.ranges(1), [rest], "{how:?}");
        assert_eq!(shelf.asked("/files/"), 0, "{how:?}");
    }
}

#[test]
// L-19.7-3 L-19.7-11: the server is always the last source.
fn the_server_is_the_last_source() {
    for how in [
        How::Lies,
        How::Cut,
        How::Says(404),
        How::Says(403),
        How::More,
    ] {
        let shelf = shelf();
        let mirrors = Mirrors::of(&shelf, &[how, how]);
        let from = shelf.download(&mirrors, &memory().0);
        assert_eq!(
            (from, shelf.asked("/files/")),
            (Source::Server, 1),
            "{how:?}"
        );
        assert!((0..2).all(|i| mirrors.ranges(i).len() <= 2), "{how:?}");
    }
}

#[test]
// L-19.7-10: a liar is not asked for another file, one that did not hold the first may be.
fn a_liar_is_left_for_an_hour_and_a_404_is_not() {
    let shelf = shelf();
    let mirrors = Mirrors::of(&shelf, &[How::Lies, How::Says(404), How::Good]);
    let (memory, now) = memory();
    shelf.download(&mirrors, &memory);
    shelf.download(&mirrors, &memory);
    let asked = || [0, 1, 2].map(|i| mirrors.ranges(i).len());
    assert_eq!(asked(), [1, 2, 2]);
    now.store(3_601, Ordering::SeqCst);
    shelf.download(&mirrors, &memory);
    assert_eq!(asked(), [2, 3, 3]);
}

#[test]
// L-19.7-12
fn a_403_asks_for_another_grant_once() {
    let shelf = shelf();
    let mirrors = Mirrors::of(&shelf, &[How::ForbiddenOnce]);
    assert_eq!(shelf.download(&mirrors, &memory().0), Source::Named);
    assert_eq!((mirrors.ranges(0).len(), shelf.asked("/grants/")), (2, 2));
    let mirrors = Mirrors::of(&shelf, &[How::Says(403)]);
    assert_eq!(shelf.download(&mirrors, &memory().0), Source::Server);
    assert_eq!(mirrors.ranges(0).len(), 2);
}

#[test]
// L-19.7-9: what a liar gave is thrown away whole, and the file read again without it.
fn a_file_without_an_index_is_checked_at_its_end() {
    let mut shelf = shelf();
    shelf.app.chunks = None;
    let whole = format!("bytes=0-{}", shelf.data.len() - 1);
    let mirrors = Mirrors::of(&shelf, &[How::LiesLate, How::Good]);
    let (memory, _) = memory();
    assert_eq!(shelf.download(&mirrors, &memory), Source::Named);
    assert_eq!(mirrors.ranges(1), [whole]);
    assert!(memory.banned("https://m0.example.org/"));
    // Of two that gave a file which is wrong, no telling which one lied.
    let mirrors = Mirrors::of(&shelf, &[How::Good, How::Cut, How::LiesLate]);
    assert_eq!(shelf.download(&mirrors, &memory), Source::Server);
    assert!(!memory.banned("https://m1.example.org/") && !memory.banned("https://m2.example.org/"));
}

#[test]
fn what_was_checked_is_not_read_again() {
    let shelf = shelf();
    let mirrors = Mirrors::of(&shelf, &[How::Good]);
    let dir = std::env::temp_dir().join(format!("lantern-sources-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (dest, part) = (dir.join("got.nsp"), dir.join("got.nsp.part"));
    std::fs::write(&part, &shelf.data[..5 * SIZE + 99]).unwrap();
    let (memory, _) = memory();
    let sources = Sources::new().with_grant_sources(&mirrors, &memory);
    let mut client = shelf.client();
    client
        .download_app_via(&shelf.app, &mut FileSink::new(&dest), &sources)
        .unwrap();
    assert!(std::fs::read(&dest).unwrap() == *shelf.data && !part.exists());
    let rest = format!("bytes={}-{}", 5 * SIZE, shelf.data.len() - 1);
    assert_eq!(mirrors.ranges(0), [rest]);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
// It is taken, and read again when it was not the file's.
fn what_is_left_without_an_index_is_taken() {
    let mut shelf = shelf();
    shelf.app.chunks = None;
    let mut changed = shelf.data[..3 * SIZE].to_vec();
    changed[0] ^= 1;
    let end = shelf.data.len() - 1;
    let from = |start: usize| format!("bytes={start}-{end}");
    for (name, left, asks) in [
        (
            "its own",
            shelf.data[..SIZE + 99].to_vec(),
            vec![from(SIZE + 99)],
        ),
        ("anothers", changed, vec![from(3 * SIZE), from(0)]),
        ("too-long", shelf.data.repeat(2), vec![from(0)]),
    ] {
        let mirrors = Mirrors::of(&shelf, &[How::Good]);
        let dir = std::env::temp_dir().join(format!("lantern-left-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("got.nsp");
        std::fs::write(dir.join("got.nsp.part"), left).unwrap();
        let (memory, _) = memory();
        let sources = Sources::new().with_grant_sources(&mirrors, &memory);
        let mut sink = FileSink::new(&dest);
        let mut client = shelf.client();
        client
            .download_app_via(&shelf.app, &mut sink, &sources)
            .unwrap();
        assert!(std::fs::read(&dest).unwrap() == *shelf.data, "{name}");
        assert_eq!(mirrors.ranges(0), asks, "{name}");
        assert_eq!(shelf.asked("/files/"), 0, "{name}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
// L-4.4-18: a maintenance of the server leaves its mirrors, and what they gave.
fn the_mirrors_go_on_in_a_maintenance() {
    let shelf = shelf();
    let mirrors = Mirrors::of(&shelf, &[How::Good]);
    let mut plan = PlannedMaintenance::default();
    plan.open = vec!["peers".to_owned()];
    shelf.server.maintenance().plan(plan).unwrap();
    // Without the index, which is closed.
    let from = shelf.download(&mirrors, &memory().0);
    assert_eq!((from, shelf.asked("/files/")), (Source::Named, 0));
    let cut = Mirrors::of(&shelf, &[How::Cut]);
    let (memory, _) = memory();
    let sources = Sources::new().with_grant_sources(&cut, &memory);
    let (mut client, mut sink) = (shelf.client(), MemorySink::new());
    let done = client.download_app_via(&shelf.app, &mut sink, &sources);
    let Err(Error::Problem(problem)) = done else {
        panic!("{done:?}")
    };
    assert_eq!(problem.kind, ProblemKind::InMaintenance);
    let kept = sink.bytes().len();
    assert!(kept > 0 && !sink.committed());
    shelf.server.maintenance().stop();
    client.handshake().unwrap();
    client
        .download_app_via(&shelf.app, &mut sink, &sources)
        .unwrap();
    assert!(sink.committed() && sink.bytes() == shelf.data.as_slice());
}

#[test]
fn a_server_that_fails_last_leaves_the_checked_part() {
    /// A server that no longer serves its file.
    struct Gone(Shelf);
    impl Transport for Gone {
        fn send(&self, request: &Request, timeout: Duration) -> Result<Response> {
            if request.url.contains("/files/") {
                return Err(Error::Transport("the server is gone".to_owned()));
            }
            self.0.send(request, timeout)
        }
    }
    let shelf = shelf();
    let mirrors = Mirrors::of(&shelf, &[How::Cut]);
    let (memory, _) = memory();
    let sources = Sources::new().with_grant_sources(&mirrors, &memory);
    let options = ClientOptions::new(Arc::new(Counter));
    let mut client = Client::new(URL, Gone(shelf.clone()), options).unwrap();
    let mut sink = MemorySink::new();
    let failed = client.download_app_via(&shelf.app, &mut sink, &sources);
    assert!(matches!(failed, Err(Error::Transport(why)) if why.contains("gone")));
    assert!(!sink.committed() && sink.bytes() == &shelf.data[..2 * SIZE]);
    // Without an index, nothing says that what was kept is right.
    let mut app = shelf.app.clone();
    app.chunks = None;
    let mut sink = MemorySink::new();
    assert!(client.download_app_via(&app, &mut sink, &sources).is_err());
    assert!(sink.bytes().is_empty());
}

#[test]
fn a_disk_that_is_full_is_no_sources_fault() {
    struct Full;
    impl DownloadSink for Full {
        fn held_size(&mut self) -> Result<u64> {
            Ok(0)
        }
        fn held(&mut self) -> Result<Box<dyn Read>> {
            Ok(Box::new(io::empty()))
        }
        fn append(&mut self, _: &[u8]) -> Result<()> {
            Err(Error::Io("the disk is full".to_owned()))
        }
        fn reset(&mut self) -> Result<()> {
            Ok(())
        }
        fn commit(&mut self) -> Result<()> {
            panic!("nothing was written")
        }
    }
    let shelf = shelf();
    let mirrors = Mirrors::of(&shelf, &[How::Good, How::Good]);
    let (memory, _) = memory();
    let sources = Sources::new().with_grant_sources(&mirrors, &memory);
    let failed = shelf
        .client()
        .download_app_via(&shelf.app, &mut Full, &sources);
    assert!(matches!(failed, Err(Error::Io(_))), "{failed:?}");
    assert!(mirrors.ranges(1).is_empty() && shelf.asked("/files/") == 0);
}

// What slows it (SPEC.md § 6.7).

#[test]
// L-6.7-8, Annex B.2: from the last chunk checked, its pace told meanwhile.
fn the_server_is_waited_for_when_it_says_later() {
    for hows in [&[How::Says(404), How::Cut][..], &[]] {
        let shelf = shelf();
        let mirrors = Mirrors::of(&shelf, hows);
        shelf.says_later(3);
        let (ears, mut sink) = (Arc::new(Ears::default()), MemorySink::new());
        let (memory, _) = memory();
        let sources = Sources::new().with_grant_sources(&mirrors, &memory);
        let from = shelf
            .client_heard(&ears)
            .download_app_via(&shelf.app, &mut sink, &sources)
            .unwrap();
        assert_eq!(from, Source::Server);
        assert!(sink.committed() && sink.bytes() == shelf.data.as_slice());
        assert_eq!(shelf.asked("/files/"), 4);
        assert!(ears.waited.load(Ordering::SeqCst) >= 6_000);
        let heard = ears.heard.lock().unwrap();
        let waits = heard.iter().filter(|(_, _, wait)| !wait.is_zero());
        assert!(waits.clone().count() >= 6);
        for (source, pace, _) in waits {
            assert_eq!((*source, *pace), (Source::Server, Some(Pace::Busy)));
        }
        let last = (Source::Server, Some(Pace::Cold), Duration::ZERO);
        assert_eq!(heard.last(), Some(&last));
    }
}

#[test]
fn a_server_that_says_later_is_an_error_without_a_watch() {
    let shelf = shelf();
    let mirrors = Mirrors::of(&shelf, &[How::Cut]);
    shelf.says_later(1);
    let (memory, _) = memory();
    let sources = Sources::new().with_grant_sources(&mirrors, &memory);
    let mut sink = MemorySink::new();
    let failed = shelf
        .client()
        .download_app_via(&shelf.app, &mut sink, &sources);
    let Err(Error::Problem(problem)) = failed else {
        panic!("{failed:?}");
    };
    let said = (problem.status, problem.retry_after, problem.pace);
    assert_eq!(said, (429, Some(2), Some(Pace::Busy)));
    // What was checked stays, for the next call.
    assert_eq!(sink.bytes(), &shelf.data[..2 * SIZE]);
}

#[test]
// L-6.7-6: a mirror knows no account.
fn a_mirror_says_its_own_pace_and_no_accounts() {
    let shelf = shelf();
    let mut mirrors = Mirrors::of(&shelf, &[How::Good]);
    mirrors.pace = Some("limited;on=account;for=60");
    let (ears, mut sink) = (Arc::new(Ears::default()), MemorySink::new());
    let (memory, _) = memory();
    let sources = Sources::new().with_grant_sources(&mirrors, &memory);
    shelf
        .client_heard(&ears)
        .download_app_via(&shelf.app, &mut sink, &sources)
        .unwrap();
    let pace = Pace::Limited {
        on: None,
        ends_in: Some(60),
    };
    let wanted = (Source::Named, Some(pace), Duration::ZERO);
    assert_eq!(*ears.heard.lock().unwrap(), [wanted]);
}

// An update (SPEC.md § 22.3) from the same sources.

/// The bytes of an older version, whose chunks 2, 3 and 7 were others.
fn older(shelf: &Shelf) -> Vec<u8> {
    let mut old = shelf.data.to_vec();
    for chunk in [2, 3, 7] {
        old[chunk * SIZE] ^= 1;
    }
    old
}

/// The `Range` of the chunks `from` to `to`, that one left out.
fn chunks(from: usize, to: usize) -> String {
    format!("bytes={}-{}", from * SIZE, to * SIZE - 1)
}

#[test]
// L-19.7-9 L-22.3-2: from the last chunk checked, and from the server when no mirror is left.
fn an_update_reads_its_ranges_from_the_mirrors() {
    let shelf = shelf();
    let old = older(&shelf);
    for (hows, asked, served) in [
        (&[How::Good][..], vec![vec![chunks(2, 4), chunks(7, 8)]], 0),
        (
            &[How::LiesLate, How::Good],
            vec![vec![chunks(2, 4)], vec![chunks(3, 4), chunks(7, 8)]],
            0,
        ),
        (&[How::Says(404)], vec![vec![chunks(2, 4)]], 2),
    ] {
        shelf.asked.lock().unwrap().clear();
        let mirrors = Mirrors::of(&shelf, hows);
        let (memory, _) = memory();
        let sources = Sources::new().with_grant_sources(&mirrors, &memory);
        let mut sink = MemorySink::new();
        let report = shelf
            .client()
            .download_app_via_with_seeds(&shelf.app, &mut sink, &sources, &[&old])
            .unwrap()
            .unwrap();
        assert!(sink.committed() && sink.bytes() == shelf.data.as_slice());
        let read = 3 * SIZE as u64;
        assert_eq!((report.read, report.size), (read, shelf.data.len() as u64));
        for (i, asked) in asked.iter().enumerate() {
            assert_eq!(mirrors.ranges(i), *asked, "{hows:?}");
        }
        let made: usize = asked.iter().map(Vec::len).sum();
        assert_eq!(report.ranges, made + served, "{hows:?}");
        assert_eq!(shelf.asked("/files/"), served, "{hows:?}");
    }
}

#[test]
// L-22.3-4: without a chunk to reuse, or an index, the whole file, from a mirror too.
fn an_update_that_cannot_be_is_read_whole_from_the_mirrors() {
    let mut shelf = shelf();
    for index in [true, false] {
        if !index {
            shelf.app.chunks = None;
        }
        let mirrors = Mirrors::of(&shelf, &[How::Good]);
        let (memory, _) = memory();
        let sources = Sources::new().with_grant_sources(&mirrors, &memory);
        let mut sink = MemorySink::new();
        let report = shelf
            .client()
            .download_app_via_with_seeds(&shelf.app, &mut sink, &sources, &[b"another game"])
            .unwrap();
        assert!(report.is_none() && sink.committed());
        assert_eq!((mirrors.ranges(0).len(), shelf.asked("/files/")), (1, 0));
    }
}

#[test]
// Annex B.2: nobody asks for the whole of a file whose part is refused for now.
fn an_update_waits_as_a_download_does() {
    let shelf = shelf();
    let old = older(&shelf);
    shelf.says_later(1);
    let mut sink = MemorySink::new();
    let failed = shelf
        .client()
        .download_app_with_seeds(&shelf.app, &mut sink, &[&old]);
    assert!(matches!(&failed, Err(Error::Problem(p)) if p.status == 429));
    assert!(sink.bytes().is_empty() && shelf.asked("/files/") == 1);
    shelf.says_later(1);
    let ears = Arc::new(Ears::default());
    let report = shelf
        .client_heard(&ears)
        .download_app_with_seeds(&shelf.app, &mut sink, &[&old])
        .unwrap()
        .unwrap();
    // The real clock runs meanwhile.
    let waited = ears.waited.load(Ordering::SeqCst);
    assert!(sink.committed() && (1_500..=2_000).contains(&waited));
    assert_eq!((report.read, report.ranges), (3 * SIZE as u64, 3));
}

// Installing as it reads.

#[test]
// L-22.5-1 L-22.5-2 L-22.5-4: whole chunks, each checked, a failed one from the next source.
fn an_installer_takes_checked_chunks() {
    let mut shelf = shelf();
    let mirrors = Mirrors::of(&shelf, &[How::LiesLate, How::Cut]);
    let (memory, _) = memory();
    let sources = Sources::new().with_grant_sources(&mirrors, &memory);
    let mut given: Vec<Vec<u8>> = Vec::new();
    let from = shelf
        .client()
        .read_app_checked(&shelf.app, &sources, &mut |chunk| {
            given.push(chunk.to_vec());
            Ok(())
        })
        .unwrap();
    assert_eq!(from, Source::Server);
    assert_eq!(sha256_hex(&given.concat()), shelf.app.sha256);
    let sizes: Vec<usize> = given.iter().map(Vec::len).collect();
    assert_eq!(sizes, [vec![SIZE; 10], vec![123]].concat());
    // Its own failure stops it, and no other source is asked.
    let memory = MirrorMemory::new();
    let full = Error::Io("the disk is full".to_owned());
    let mirrors = Mirrors::of(&shelf, &[How::Good, How::Good]);
    let sources = Sources::new().with_grant_sources(&mirrors, &memory);
    let failed = shelf
        .client()
        .read_app_checked(&shelf.app, &sources, &mut |_| Err(full.clone()));
    assert!(matches!(failed, Err(Error::Io(_))) && mirrors.ranges(1).is_empty());
    // Without an index, nothing is read.
    shelf.app.chunks = None;
    shelf.asked.lock().unwrap().clear();
    let refused = shelf
        .client()
        .read_app_checked(&shelf.app, &sources, &mut |_| panic!("a byte was given"));
    assert!(
        matches!(refused, Err(Error::Document { .. })),
        "{refused:?}"
    );
    assert_eq!(shelf.asked(""), 0);
}

#[test]
// L-22.5-3: every chunk matched an index that is not the file's; a download then reads it whole.
fn an_index_that_is_not_the_files_is_found_at_the_end() {
    let mut shelf = shelf();
    let mut other = shelf.data.to_vec();
    *other.last_mut().unwrap() ^= 1;
    let (list, raw) = index_file(
        &mut other.as_slice(),
        other.len() as u64,
        Chunker::Fixed,
        Some(SIZE as u64),
    )
    .unwrap();
    let raw = String::from_utf8(raw).unwrap();
    let raw = raw.replace(&list.sha256, &shelf.app.sha256).into_bytes();
    let url = shelf.app.chunks.as_ref().unwrap().url.clone();
    shelf.app.chunks = Some(chunks_ref_for(&url, &raw));
    *shelf.index.lock().unwrap() = Some(raw);
    let mirrors = Mirrors {
        data: Arc::new(other.clone()),
        ..Mirrors::of(&shelf, &[How::Good])
    };
    let (memory, _) = memory();
    let sources = Sources::new().with_grant_sources(&mirrors, &memory);
    let mut got = Vec::new();
    let found = shelf
        .client()
        .read_app_checked(&shelf.app, &sources, &mut |chunk| {
            got.extend_from_slice(chunk);
            Ok(())
        });
    assert!(matches!(found, Err(Error::Integrity(_))), "{found:?}");
    assert_eq!(sha256_hex(&got), sha256_hex(&other));
    assert_eq!(shelf.download(&mirrors, &memory), Source::Server);
}

#[test]
fn an_index_by_hand_is_the_librarys() {
    let shelf = shelf();
    let list = ChunkList {
        sha256: shelf.app.sha256.clone(),
        size: shelf.data.len() as u64,
        chunker: Chunker::Fixed,
        chunker_size: SIZE as u64,
        chunks: shelf
            .data
            .chunks(SIZE)
            .map(|chunk| ChunkEntry {
                size: chunk.len() as u64,
                sha256: sha256_hex(chunk),
            })
            .collect(),
    };
    let length = shelf.data.len() as u64;
    let made = index_file(
        &mut shelf.data.as_slice(),
        length,
        Chunker::Fixed,
        Some(SIZE as u64),
    );
    let (made, raw) = made.unwrap();
    assert_eq!(made, list);
    let path = format!("/api/lantern/v1/chunks/sha256/{}", shelf.app.sha256);
    let (status, _, served) = shelf.ask(&path, Headers::new(), "192.168.1.9");
    assert_eq!((status, served), (200, raw));
}
