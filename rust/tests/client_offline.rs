//! A file while its server is away (SPEC.md § 27.4 to § 27.6): the client
//! against holders that take permits, and against some that steal, lie,
//! redirect or stop. The network is a table of addresses, each with the
//! certificate that a connection to it shows.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap
)]

mod common;

use std::collections::HashMap;
use std::io::{self, Cursor, Read};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::demo;
use common::peer::{Peer as Console, serve};
use lantern_protocol::bytes::to_base64;
use lantern_protocol::client::{
    Client, ClientOptions, Entropy, PeerTransport, PermitNow, Source, SourceTransport, Sources,
};
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::discovery::read_peer_reply;
use lantern_protocol::download::MemorySink;
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::{App, OfflineMirror};
use lantern_protocol::offline::{
    CardPayload, KeptPermit, erases_permit, read_withdrawn, sign_card,
};
use lantern_protocol::peer_trust::MemoryPeerPins;
use lantern_protocol::peers::Peer;
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::server::{
    AccountInfo, Auth, Holder, HolderAsk, HolderOptions, Library, MemoryAccounts, MemoryOffline,
    MemoryTokens, OfflineOptions, OfflineSettings, Options, PeersOptions, Request as Asked, Server,
    TokenRecord, Tokens, token_hash,
};
use lantern_protocol::signatures::DeviceKey;
use lantern_protocol::sources::MirrorMemory;
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

const NOW: i64 = 1_798_100_000;
const DAY: i64 = 86_400;
const SHELF: &str = "https://shelf.example.org";
const ANOTHER: &str = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23";
const UNPLUGGED: &str = "the line is unplugged";

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::SeqCst).to_string();
        let drawn = sha256_hex(n.as_bytes());
        for (byte, digit) in buffer.iter_mut().zip(drawn.bytes().cycle()) {
            *byte = digit;
        }
    }
}

fn split(url: &str) -> (String, String) {
    let at = url.find("://").unwrap() + 3;
    let end = url[at..].find('/').map_or(url.len(), |i| at + i);
    (url[..end].to_owned(), url[end..].to_owned())
}

fn bytes(status: u16, headers: &[(&str, String)], body: Vec<u8>) -> Response {
    let mut set = Headers::new();
    for (name, value) in headers {
        set.set(name, value.clone());
    }
    Response {
        status,
        headers: set,
        spki: None,
        body: Box::new(Cursor::new(body)),
    }
}

/// What a server or a peer of the library answers a client's request.
fn asked(request: &Request) -> Asked {
    let (origin, path) = split(&request.url);
    let (path, query) = path.split_once('?').unwrap_or((&path, ""));
    let mut headers = request.headers.clone();
    headers.set("Host", origin.split_once("://").unwrap().1);
    Asked {
        method: request.method.clone(),
        path: path.to_owned(),
        query: query.to_owned(),
        headers,
        body: request.body.clone(),
        secure: true,
        remote: Some("192.0.2.7".parse().unwrap()),
    }
}

fn answered(reply: lantern_protocol::server::Reply) -> Response {
    let (status, headers) = (reply.status, reply.headers.clone());
    Response {
        status,
        headers,
        spki: None,
        body: Box::new(Cursor::new(reply.into_bytes().unwrap())),
    }
}

/// The line to the server, which a test cuts.
#[derive(Clone)]
struct Line {
    server: Arc<Server>,
    /// `online`, `unplugged` or `<status> <code>`.
    said: Arc<Mutex<String>>,
    clock: Arc<AtomicI64>,
    paths: Arc<Mutex<Vec<String>>>,
    /// Put in place of the mirrors of a permit's answer.
    mirrors: Option<Value>,
}

impl Transport for Line {
    fn send(&self, request: &Request, _: Duration) -> Result<Response> {
        self.paths.lock().unwrap().push(request.url.clone());
        let said = self.said.lock().unwrap().clone();
        if said == "online" {
            let mut response = answered(self.server.handle(&asked(request)));
            if let Some(mirrors) = &self.mirrors
                && request.url.ends_with("/v1/offline")
            {
                let mut document: Value = serde_json::from_reader(&mut response.body).unwrap();
                document["mirrors"] = mirrors.clone();
                response.body = Box::new(Cursor::new(document.to_string().into_bytes()));
            }
            return Ok(response);
        }
        let Some((status, code)) = said.split_once(' ') else {
            return Err(Error::Transport(UNPLUGGED.to_owned()));
        };
        let status = status.parse().unwrap();
        let date = httpdate(self.clock.load(Ordering::SeqCst));
        let kind = "application/problem+json".to_owned();
        let body = json!({"schema": 1, "type": "about:blank", "title": "x", "status": status, "code": code});
        let headers = [("Content-Type", kind), ("Date", date)];
        Ok(bytes(status, &headers, body.to_string().into_bytes()))
    }
}

/// An HTTP date of this test's years.
fn httpdate(at: i64) -> String {
    let options = HolderOptions::new(demo::UID, grant_key().public_key(), Arc::new(|| panic!()));
    let mut options = options;
    options.now = Some(Arc::new(move || at));
    Holder::new(options).unwrap().date()
}

type Handler = Arc<dyn Fn(&Request, usize) -> Result<Response> + Send + Sync>;

/// One address of the network, over TLS with the certificate `key`.
#[derive(Clone)]
struct Host {
    key: String,
    /// Whether the CA store vouches for its certificate.
    known: Arc<AtomicBool>,
    handler: Handler,
    seen: Arc<Mutex<Vec<Request>>>,
}

#[derive(Default)]
struct Network(Mutex<HashMap<String, Host>>);

impl Network {
    /// A new address that `handler` answers, told how often it was asked.
    fn add(&self, handler: Handler) -> (String, Host) {
        let mut hosts = self.0.lock().unwrap();
        let n = hosts.len() + 1;
        let origin = format!("https://192.168.1.{n}:47116");
        let host = Host {
            key: sha256_hex(origin.as_bytes()),
            known: Arc::default(),
            handler,
            seen: Arc::default(),
        };
        hosts.insert(origin.clone(), host.clone());
        (format!("{origin}{}", demo::BASE), host)
    }

    fn host(&self, url: &str) -> Host {
        self.0.lock().unwrap()[&split(url).0].clone()
    }

    fn ask(&self, request: &Request) -> Result<Response> {
        let host = self.host(&request.url);
        let n = {
            let mut seen = host.seen.lock().unwrap();
            seen.push(request.clone());
            seen.len()
        };
        let mut response = (host.handler)(request, n)?;
        response.spki = Some(host.key);
        Ok(response)
    }
}

impl SourceTransport for Network {
    fn send(&self, request: &Request, _: Duration, spki: Option<&str>) -> Result<Response> {
        let host = self.host(&request.url);
        let trusted = spki.map_or_else(|| host.known.load(Ordering::SeqCst), |s| s == host.key);
        if !trusted {
            return Err(Error::Transport("an unknown certificate".to_owned()));
        }
        self.ask(request)
    }
}

impl PeerTransport for Network {
    fn presented_key(&self, peer: &Peer, _: Duration) -> Result<Option<String>> {
        Ok(Some(self.host(&peer.url).key))
    }

    fn send(&self, request: &Request, _: Duration, key: Option<&str>) -> Result<Response> {
        assert_eq!(key, Some(self.host(&request.url).key.as_str()));
        self.ask(request)
    }
}

fn grant_key() -> DeviceKey {
    DeviceKey::from_seed([9; 32])
}

/// A holder of the network, and what it was asked.
struct Near {
    host: Host,
    mirror: OfflineMirror,
    found: Peer,
    console: Arc<Console>,
}

impl Near {
    fn count(&self) -> usize {
        self.host.seen.lock().unwrap().len()
    }
}

fn mirror(url: &str, spki: Option<&str>) -> OfflineMirror {
    serde_json::from_value(json!({"url": url, "spki": spki}))
        .or_else(|_| serde_json::from_value(json!({ "url": url })))
        .unwrap()
}

/// The console at `url`, as discovery finds it.
fn found(url: &str) -> Peer {
    let host = split(url).0;
    let (address, port) = host
        .strip_prefix("https://")
        .unwrap()
        .split_once(':')
        .unwrap();
    let reply = json!({
        "schema": 1, "lantern": "peer", "uid": ANOTHER, "name": "Attic", "slots": 2, "tls": true,
        "port": port.parse::<u16>().unwrap(), "base": demo::BASE, "servers": [demo::UID],
    });
    read_peer_reply(reply.to_string().as_bytes(), address.parse().unwrap()).unwrap()
}

/// A server whose line a test cuts, and what a client keeps of it.
struct Shelf {
    server: Arc<Server>,
    line: Line,
    tokens: Arc<MemoryTokens>,
    clock: Arc<AtomicI64>,
    /// The time that holders and sources are measured by, in milliseconds.
    ticks: Arc<AtomicU64>,
    library: Arc<dyn Library>,
    network: Arc<Network>,
    app: App,
    /// The same, without a chunk index.
    plain: App,
    kept: KeptPermit,
}

fn shelf() -> Shelf {
    shelf_with(600_000)
}

fn shelf_with(size: usize) -> Shelf {
    let library = demo::library(Arc::new(Counter)).unwrap();
    let library = library.with_deltas(Some(65_536)).unwrap();
    let large: App = serde_json::from_value(json!({
        "id": "a_offline-large", "platform": "switch", "title_id": "0100BB9900050000",
        "app_id": "0100BB9900050000", "type": "base", "format": "nsp", "name": "Quiet Harbor",
        "version_code": 0, "size": 0, "sha256": "", "file": "", "added": "2026-09-01T10:00:00Z",
    }))
    .unwrap();
    let app = library
        .add_app_bytes(large, demo::blob("offline", size))
        .unwrap();
    assert!(app.chunks.is_some());
    let mut plain = app.clone();
    plain.chunks = None;
    let library: Arc<dyn Library> = Arc::new(library);
    let accounts = Arc::new(MemoryAccounts::new());
    for name in ["lea", "noor"] {
        accounts.insert(AccountInfo::new(name, &["library"]));
    }
    let tokens = Arc::new(MemoryTokens::new());
    let clock = Arc::new(AtomicI64::new(NOW));
    let now = Arc::clone(&clock);
    let mut options = Options::new(demo::UID, "Test shelf", &Counter);
    demo::BASE.clone_into(&mut options.base);
    options.auth = Some(Auth::new(
        accounts,
        Arc::clone(&tokens) as _,
        Arc::new(Counter),
    ));
    options.peers = Some(PeersOptions::new(grant_key()));
    let mut offline = OfflineOptions::new(Arc::new(MemoryOffline::new()));
    offline.settings.peers = true;
    options.offline = Some(offline);
    options.clock = Arc::new(move || now.load(Ordering::SeqCst));
    let server = Arc::new(Server::new(Arc::clone(&library), options).unwrap());
    let line = Line {
        server: Arc::clone(&server),
        said: Arc::new(Mutex::new("online".to_owned())),
        clock: Arc::clone(&clock),
        paths: Arc::default(),
        mirrors: None,
    };
    let key = DeviceKey::from_seed([1; 32]);
    let sha256 = app.sha256.clone();
    let payload = lantern_protocol::offline::PermitPayload {
        account: "a_0123456789".to_owned(),
        count: 1,
        exp: NOW + DAY,
        iat: NOW,
        key: *key.public_key(),
        root: lantern_protocol::offline::files_root(std::slice::from_ref(&sha256)),
        uid: demo::UID.to_owned(),
    };
    let text = lantern_protocol::offline::sign_permit(&grant_key(), &payload).unwrap();
    let shown = *grant_key().public_key();
    let mut shelf = Shelf {
        server,
        line,
        tokens,
        clock,
        ticks: Arc::default(),
        library,
        network: Arc::default(),
        app,
        plain,
        kept: KeptPermit::new(&text, demo::UID, shown, vec![sha256]).unwrap(),
    };
    shelf.pair("lea", "salon");
    shelf.pair("noor", "attic");
    shelf.kept = shelf.new_permit("salon");
    shelf
}

fn token(device: &str) -> String {
    format!("et_{device}-0123456789")
}

fn device_key(device: &str) -> DeviceKey {
    let mut seed = [3; 32];
    seed[..device.len()].copy_from_slice(device.as_bytes());
    DeviceKey::from_seed(seed)
}

impl Shelf {
    fn pair(&self, account: &str, device: &str) {
        let scopes = vec!["library".to_owned()];
        let mut record = TokenRecord::new(&format!("d_{device}"), account, device, scopes, NOW);
        record.key = Some(device_key(device).public_key().to_vec());
        self.tokens
            .insert(&token_hash(&token(device)), record)
            .unwrap();
    }

    fn say(&self, said: &str) {
        said.clone_into(&mut self.line.said.lock().unwrap());
    }

    fn paths(&self, part: &str) -> usize {
        let paths = self.line.paths.lock().unwrap();
        paths.iter().filter(|p| p.contains(part)).count()
    }

    fn client_on(&self, line: Line, device: &str) -> Client<Line> {
        let mut options = ClientOptions::new(Arc::new(Counter));
        let clock = Arc::clone(&self.clock);
        options.clock = Arc::new(move || clock.load(Ordering::SeqCst) as f64);
        options.longest_wait = Duration::from_millis(1);
        let mut client = Client::new(SHELF, line, options).unwrap();
        client
            .set_token(Some(&token(device)), Some(device_key(device)))
            .unwrap();
        client
    }

    fn client(&self, device: &str) -> Client<Line> {
        self.client_on(self.line.clone(), device)
    }

    /// A client whose line is never cut.
    fn straight(&self, device: &str) -> Client<Line> {
        let mut line = self.line.clone();
        line.said = Arc::new(Mutex::new("online".to_owned()));
        line.paths = Arc::default();
        self.client_on(line, device)
    }

    fn new_permit(&self, device: &str) -> KeptPermit {
        match self.straight(device).permit(None, None).unwrap() {
            PermitNow::New(kept) => *kept,
            other => panic!("{other:?}"),
        }
    }

    /// The permit kept, with these mirrors.
    fn keeping(&self, mirrors: &[&OfflineMirror]) -> KeptPermit {
        let mut kept = self.kept.clone();
        kept.mirrors = mirrors.iter().map(|m| (*m).clone()).collect();
        kept.peers = true;
        kept
    }

    fn memory(&self) -> MirrorMemory {
        let ticks = Arc::clone(&self.ticks);
        MirrorMemory::with_clock(Arc::new(move || {
            ticks.load(Ordering::SeqCst) as f64 / 1000.0
        }))
    }

    fn holder(&self) -> Near {
        self.holder_with(|_, _| {})
    }

    fn holder_with(&self, change: impl FnOnce(&mut HolderOptions, &mut Console)) -> Near {
        let keys = HashMap::from([(demo::UID.to_owned(), to_base64(grant_key().public_key()))]);
        let mut console = Console::new(self.library.as_ref(), keys);
        console.rate = 10_000;
        let asker = Mutex::new(self.straight("attic"));
        let ask: HolderAsk = Arc::new(move || asker.lock().unwrap().ask_withdrawn());
        let mut options = HolderOptions::new(demo::UID, grant_key().public_key(), ask);
        let clock = Arc::clone(&self.clock);
        options.now = Some(Arc::new(move || clock.load(Ordering::SeqCst)));
        // Its certificate is known once it has an address
        let served: Arc<Mutex<Option<Arc<Console>>>> = Arc::default();
        let serving = Arc::clone(&served);
        let (address, host) = self.network.add(Arc::new(move |request, _| {
            let console = serving.lock().unwrap().clone().unwrap();
            Ok(answered(console.handle(&asked(request))))
        }));
        options.spki = Some(host.key.clone());
        change(&mut options, &mut console);
        console.holder = Some(Holder::new(options).unwrap());
        let console = Arc::new(console);
        *served.lock().unwrap() = Some(Arc::clone(&console));
        Near {
            mirror: mirror(&address, Some(&host.key)),
            found: found(&address),
            host,
            console,
        }
    }

    /// A holder that `handler` stands for.
    fn other(&self, handler: Handler) -> Near {
        let mut near = self.holder();
        let (address, host) = self.network.add(handler);
        near.mirror = mirror(&address, Some(&host.key));
        near.found = found(&address);
        near.host = host;
        near
    }

    fn get(
        &self,
        client: &mut Client<Line>,
        app: &App,
        kept: Option<&KeptPermit>,
        peers: &[Peer],
    ) -> Result<Source> {
        let (memory, pins) = (self.memory(), MemoryPeerPins::default());
        let network = self.network.as_ref();
        let sources = Sources::new()
            .with_grant_sources(network, &memory)
            .with_peers(peers, network, &pins);
        let mut sink = MemorySink::new();
        let source = client.download_without_server(app, kept, &mut sink, &sources)?;
        assert_eq!(sha256_hex(sink.bytes()), app.sha256);
        Ok(source)
    }

    fn salon(&self, app: &App, mirrors: &[&OfflineMirror], peers: &[Peer]) -> Result<Source> {
        let kept = self.keeping(mirrors);
        self.get(&mut self.client("salon"), app, Some(&kept), peers)
    }
}

/// Nobody gave the file: the error is the server's own.
fn away(what: &str, got: Result<Source>) {
    match got {
        Err(Error::Transport(said)) if said == UNPLUGGED => {}
        other => panic!("{what}: {other:?}"),
    }
}

fn kind(got: &Error) -> Option<ProblemKind> {
    match got {
        Error::Problem(said) => Some(said.kind),
        _ => None,
    }
}

// L-27.2-2, L-27.6-2
#[test]
fn a_permit_is_kept_a_day() {
    let shelf = shelf();
    let raw = shelf.kept.to_json().unwrap();
    let mut back = KeptPermit::from_json(raw.as_bytes()).unwrap();
    assert!(back == shelf.kept && back.lists(&shelf.app.sha256));
    let mut client = shelf.client("salon");
    assert_eq!(client.permit(Some(&back), None).unwrap(), PermitNow::Kept);
    assert_eq!(shelf.paths("/v1/offline"), 0);
    back.asked -= DAY + 1;
    let again = client.permit(Some(&back), None).unwrap();
    let PermitNow::New(again) = again else {
        panic!("{again:?}")
    };
    assert_eq!(again.says().root, back.says().root);
    assert_eq!(shelf.paths("/offline/files/"), 0); // the same list is not read again
    for (said, gone) in [
        ("401 unauthorized", true),
        ("403 account_frozen", true),
        ("503 maintenance", false),
        ("403 forbidden", false),
    ] {
        shelf.say(said);
        let refused = shelf.client("salon").permit(None, None).unwrap_err();
        assert_eq!(erases_permit(&refused), gone, "{said}: {refused}");
    }
    shelf.say("online");
    let off = OfflineSettings {
        off: true,
        ..OfflineSettings::default()
    };
    shelf.server.set_offline(off).unwrap();
    for kept in [None, Some(&back)] {
        let none = shelf.client("salon").permit(kept, None).unwrap();
        assert_eq!(none, PermitNow::None);
    }
}

/// A mirror that this library cannot read is passed by, not its permit.
#[test]
fn a_permit_reads_its_mirrors_one_by_one() {
    let shelf = shelf();
    let mut line = shelf.line.clone();
    line.mirrors = Some(json!([
        {"url": "https://a.example.org/lantern", "spki": 5},
        "x",
        {"url": "http://b.example.org/lantern"},
        {"url": "https://c.example.org/lantern/"},
    ]));
    let kept = shelf.client_on(line, "salon").permit(None, None).unwrap();
    let PermitNow::New(kept) = kept else {
        panic!("{kept:?}")
    };
    let urls: Vec<&str> = kept.mirrors.iter().map(|m| m.url.as_str()).collect();
    assert_eq!(urls, ["https://c.example.org/lantern"]);
}

// L-27.1-2
#[test]
fn a_permit_needs_a_device_key() {
    let shelf = shelf();
    let scopes = vec!["library".to_owned()];
    let phone = TokenRecord::new("d_phone", "lea", "phone", scopes, NOW);
    shelf
        .tokens
        .insert(&token_hash(&token("phone")), phone)
        .unwrap();
    let mut client = shelf.client("salon");
    client.set_token(Some(&token("phone")), None).unwrap();
    assert_eq!(client.permit(None, None).unwrap(), PermitNow::None);
    let kept = shelf.keeping(&[]);
    let refused = shelf.get(&mut client, &shelf.app, Some(&kept), &[]);
    assert!(matches!(refused, Err(Error::Document { .. })));
}

// L-27.6-1, L-27.6-2, L-25.5-1
#[test]
fn the_server_is_asked_first() {
    let shelf = shelf();
    let near = shelf.holder();
    let got = shelf.salon(&shelf.app, &[&near.mirror], &[]).unwrap();
    assert_eq!(got, Source::Server);
    for (said, want) in [
        ("404 not_found", ProblemKind::NotFound),
        ("401 unauthorized", ProblemKind::Unauthorized),
        ("403 account_frozen", ProblemKind::AccountFrozen),
        ("503 queued", ProblemKind::Queued),
    ] {
        shelf.say(said);
        for app in [&shelf.app, &shelf.plain] {
            let error = shelf.salon(app, &[&near.mirror], &[]).unwrap_err();
            assert_eq!(kind(&error), Some(want), "{said}");
        }
    }
    assert_eq!(near.count(), 0, "a holder was asked");
}

// L-27.6-1, L-27.6-3, L-27.6-4, L-27.6-8
#[test]
fn a_mirror_gives_while_the_server_is_away() {
    let shelf = shelf();
    let near = shelf.holder();
    for said in [
        "unplugged",
        "500 internal",
        "503 unavailable",
        "503 maintenance",
    ] {
        shelf.say(said);
        for app in [&shelf.app, &shelf.plain] {
            let got = shelf.salon(app, &[&near.mirror], &[]);
            assert_eq!(got.unwrap(), Source::Named, "{said}");
        }
    }
    let memory = shelf.memory();
    let sources = Sources::new().with_grant_sources(shelf.network.as_ref(), &memory);
    let kept = shelf.keeping(&[&near.mirror]);
    let mut client = shelf.client("salon");
    let mut out = Vec::new();
    let mut write = |chunk: &[u8]| {
        out.extend_from_slice(chunk);
        Ok(())
    };
    client
        .read_without_server(&shelf.app, Some(&kept), &sources, &mut write)
        .unwrap();
    // Without an index nothing can be checked as it comes
    let refused = client.read_without_server(&shelf.plain, Some(&kept), &sources, &mut write);
    assert!(matches!(refused, Err(Error::Document { .. })));
    assert_eq!(sha256_hex(&out), shelf.app.sha256);
    // What a holder is sent names nothing of the user, the device or the server
    let allowed = [
        "user-agent",
        "accept-encoding",
        "range",
        "signature",
        "signature-input",
        "lantern-permit",
        "lantern-proof",
        "lantern-holder",
    ];
    for request in near.host.seen.lock().unwrap().iter() {
        for (name, _) in request.headers.iter() {
            assert!(
                allowed.contains(&name.to_ascii_lowercase().as_str()),
                "{name}"
            );
        }
    }
}

// L-27.6-1
#[test]
fn with_nobody_to_give_it_the_error_is_the_servers() {
    let shelf = shelf();
    let empty = shelf.holder_with(|_, console| {
        console.files.clear();
        console.indexes.clear();
    });
    let near = shelf.holder();
    shelf.say("unplugged");
    let mut client = shelf.client("salon");
    away("no permit", shelf.get(&mut client, &shelf.app, None, &[]));
    away("no mirror", shelf.salon(&shelf.app, &[], &[]));
    let got = shelf.salon(&shelf.app, &[&empty.mirror], &[]);
    away("a mirror without the file", got);
    shelf.clock.fetch_add(8 * DAY, Ordering::SeqCst);
    let got = shelf.salon(&shelf.app, &[&near.mirror], &[]);
    away("a permit that ended", got);
    assert_eq!(near.count(), 0);
}

/// The server goes on once it is back, a minute later and no sooner (§ 27.6).
#[test]
fn the_server_is_tried_again_each_minute() {
    for (step, back) in [(61_000, true), (1, false)] {
        let shelf = shelf_with(9 << 20);
        let near = shelf.holder();
        let (line, ticks) = (shelf.line.clone(), Arc::clone(&shelf.ticks));
        let console = Arc::clone(&near.console);
        let relay = shelf.other(Arc::new(move |request, _| {
            if request.url.contains("/blobs/") {
                "online".clone_into(&mut line.said.lock().unwrap());
                ticks.fetch_add(step, Ordering::SeqCst);
            }
            // As the holder it relays to would answer itself
            let sha = request.url.rsplit('/').next().unwrap();
            let (files, kind) = if request.url.contains("/chunks/") {
                (&console.indexes, "application/json")
            } else {
                (&console.files, "application/octet-stream")
            };
            let range = request.headers.get("Range");
            Ok(answered(serve(range, sha, &files[sha], kind)))
        }));
        shelf.say("unplugged");
        let got = shelf.salon(&shelf.app, &[&relay.mirror], &[]).unwrap();
        let want = if back { Source::Server } else { Source::Named };
        assert_eq!(got, want, "{step}");
        assert_eq!(shelf.paths("/files/") > 0, back, "{step}");
    }
}

// L-27.6-5
#[test]
fn a_clock_that_drifted_signs_once_more() {
    let shelf = shelf();
    let clock = Arc::clone(&shelf.clock);
    let near = shelf.holder_with(|options, _| {
        options.now = Some(Arc::new(move || clock.load(Ordering::SeqCst) + 5000));
    });
    shelf.say("unplugged");
    shelf.salon(&shelf.plain, &[&near.mirror], &[]).unwrap();
    assert_eq!(near.count(), 2);
    shelf.salon(&shelf.app, &[&near.mirror], &[]).unwrap();
    assert_eq!(near.count(), 5); // the index twice, then the file
}

// L-27.4-5, L-27.4-6: a revoked device is refused within a minute, and gets
// nothing nearby.
#[test]
fn a_revoked_device_gets_nothing() {
    let shelf = shelf();
    shelf.pair("lea", "lent");
    let mut lent = shelf.new_permit("lent");
    let elapsed = Arc::new(AtomicU64::new(0));
    let passed = Arc::clone(&elapsed);
    let near = shelf.holder_with(|options, _| {
        options.elapsed = Some(Arc::new(move || {
            Duration::from_secs(passed.load(Ordering::SeqCst))
        }));
    });
    lent.mirrors = vec![near.mirror.clone()];
    shelf.say("unplugged");
    let get = || shelf.get(&mut shelf.client("lent"), &shelf.app, Some(&lent), &[]);
    get().unwrap();
    assert!(shelf.tokens.revoke(&token_hash(&token("lent"))).unwrap());
    elapsed.store(61, Ordering::SeqCst);
    away("revoked", get());
    shelf.salon(&shelf.app, &[&near.mirror], &[]).unwrap();
}

// L-27.5-7, L-27.5-9, L-27.6-8
#[test]
fn a_console_that_the_server_vouches_for_gives() {
    let shelf = shelf();
    let near = shelf.holder();
    let spki = near.host.key.clone();
    let mut attic = shelf.straight("attic");
    let card = attic.share_card(ANOTHER, &spki).unwrap();
    *near.console.card.lock().unwrap() = Some(card);
    shelf.say("unplugged");
    let found = std::slice::from_ref(&near.found);
    assert_eq!(shelf.salon(&shelf.app, &[], found).unwrap(), Source::Peer);
    let mut said = near.found.clone();
    said.spki = Some("0".repeat(64)); // what discovery announces is not what decides
    shelf.salon(&shelf.app, &[], &[said]).unwrap();
    let mut none = shelf.keeping(&[]);
    none.peers = false;
    let mut client = shelf.client("salon");
    let got = shelf.get(&mut client, &shelf.app, Some(&none), found);
    away("consoles that may not give", got);
    let mut plain = near.found.clone();
    plain.tls = false;
    let before = near.count();
    away("over plain HTTP", shelf.salon(&shelf.app, &[], &[plain]));
    assert_eq!(near.count(), before);
    // Another device's console has this uid
    let error = shelf.straight("salon").share_card(ANOTHER, &spki);
    assert_eq!(kind(&error.unwrap_err()), Some(ProblemKind::Conflict));
    attic.drop_card().unwrap();
    for (peer, key) in [("x", spki.as_str()), (ANOTHER, "x")] {
        let refused = attic.share_card(peer, key);
        assert!(matches!(refused, Err(Error::Document { .. })));
    }
    shelf
        .server
        .set_offline(OfflineSettings::default())
        .unwrap();
    let error = attic.share_card(ANOTHER, &spki).unwrap_err();
    assert_eq!(kind(&error), Some(ProblemKind::Forbidden));
}

fn card(spki: &str) -> CardPayload {
    CardPayload {
        exp: NOW + DAY,
        iat: NOW,
        peer: ANOTHER.to_owned(),
        spki: spki.to_owned(),
        uid: demo::UID.to_owned(),
    }
}

// L-27.5-7, L-27.5-8
#[test]
fn a_console_that_nobody_vouches_for_is_sent_no_permit() {
    let shelf = shelf();
    shelf.say("unplugged");
    for what in ["none", "peer", "certificate", "ended", "server", "forged"] {
        let near = shelf.holder();
        let mut says = card(&near.host.key);
        let mut key = grant_key();
        match what {
            "peer" => demo::UID.clone_into(&mut says.peer),
            "certificate" => says.spki = "77".repeat(32),
            "ended" => says.exp = NOW - 1,
            "server" => ANOTHER.clone_into(&mut says.uid),
            "forged" => key = DeviceKey::from_seed([7; 32]),
            _ => {}
        }
        if what != "none" {
            *near.console.card.lock().unwrap() = Some(sign_card(&key, &says).unwrap());
        }
        away(
            what,
            shelf.salon(&shelf.app, &[], std::slice::from_ref(&near.found)),
        );
        let seen = near.host.seen.lock().unwrap();
        assert!(!seen.is_empty(), "{what}");
        for request in seen.iter() {
            assert!(request.url.contains("/offline/cards/"), "{what}");
            for name in ["Lantern-Permit", "Signature"] {
                assert!(request.headers.get(name).is_none(), "{what}: {name}");
            }
        }
    }
}

// L-19.5-2: two consoles without the file hide none that has it.
#[test]
fn consoles_without_the_file_hide_none_that_has_it() {
    let shelf = shelf();
    let mut peers = Vec::new();
    for has in [false, false, true] {
        let near = shelf.holder_with(|_, console| {
            if !has {
                console.files.clear();
                console.indexes.clear();
            }
        });
        let signed = sign_card(&grant_key(), &card(&near.host.key)).unwrap();
        *near.console.card.lock().unwrap() = Some(signed);
        peers.push(near.found);
    }
    shelf.say("unplugged");
    for app in [&shelf.app, &shelf.plain] {
        assert_eq!(shelf.salon(app, &[], &peers).unwrap(), Source::Peer);
    }
}

// L-27.6-3, L-27.6-8
#[test]
fn the_certificate_decides() {
    let shelf = shelf();
    let (impostor, north) = (shelf.holder(), shelf.holder());
    shelf.say("unplugged");
    let url = &impostor.mirror.url;
    let other = mirror(url, Some(&"0".repeat(64)));
    let unknown = mirror(&format!("{url}/x"), None);
    let mirrors = [&other, &unknown, &north.mirror];
    shelf.salon(&shelf.app, &mirrors, &[]).unwrap();
    assert_eq!(impostor.count(), 0);
    // One that a CA vouches for, without a key of the server's
    north.host.known.store(true, Ordering::SeqCst);
    let before = north.count();
    let known = mirror(&north.mirror.url, None);
    shelf.salon(&shelf.app, &[&known], &[]).unwrap();
    for request in &north.host.seen.lock().unwrap()[before..] {
        let signed = request.headers.get("Lantern-Holder");
        if request.method == "HEAD" {
            assert!(signed.is_none());
        } else {
            assert_eq!(signed, Some(north.host.key.as_str()));
        }
    }
}

/// A body that gives what it has, then fails as a cut connection does.
struct Cut(Cursor<Vec<u8>>);
impl Read for Cut {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buffer)? {
            0 => Err(io::Error::new(io::ErrorKind::ConnectionReset, "cut")),
            n => Ok(n),
        }
    }
}

/// A holder that gives the file, but as `how` says.
fn liar(shelf: &Shelf, how: &'static str, console: &Arc<Console>, other: &str) -> Near {
    let (console, other) = (Arc::clone(console), other.to_owned());
    shelf.other(Arc::new(move |request, n| {
        let sha = request.url.rsplit('/').next().unwrap();
        let (files, kind) = if request.url.contains("/chunks/") {
            (&console.indexes, "application/json")
        } else {
            (&console.files, "application/octet-stream")
        };
        let mut data = files[sha].clone();
        match how {
            "bytes" => data.iter_mut().for_each(|b| *b ^= 1),
            "size" => data.push(0),
            "redirect" => {
                let to = format!("{other}/v1/blobs/sha256/{sha}");
                return Ok(bytes(302, &[("Location", to)], Vec::new()));
            }
            "unauthorized" => return Ok(bytes(401, &[], Vec::new())),
            "clock" => {
                let later = httpdate(NOW + 9999 * i64::try_from(n).unwrap());
                return Ok(bytes(403, &[("Date", later)], Vec::new()));
            }
            _ => {}
        }
        let mut response = answered(serve(request.headers.get("Range"), sha, &data, kind));
        if how == "stops" {
            let mut half = Vec::new();
            response.body.read_to_end(&mut half).unwrap();
            half.truncate(half.len() / 2);
            response.body = Box::new(Cut(Cursor::new(half)));
        }
        Ok(response)
    }))
}

// L-27.6-3, L-27.6-4, L-27.6-5, L-27.6-7
#[test]
fn a_holder_that_lies_is_left() {
    let shelf = shelf();
    let north = shelf.holder();
    shelf.say("unplugged");
    for how in [
        "bytes",
        "size",
        "redirect",
        "unauthorized",
        "stops",
        "clock",
    ] {
        for app in [&shelf.app, &shelf.plain] {
            let bad = liar(&shelf, how, &north.console, &north.mirror.url);
            let got = shelf.salon(app, &[&bad.mirror, &north.mirror], &[]);
            assert_eq!(got.unwrap(), Source::Named, "{how}");
            // Signed once more, never a third time for one question
            assert!(
                bad.count() > 0 && (how != "clock" || bad.count() == 2),
                "{how}"
            );
            let before = north.count();
            away(how, shelf.salon(app, &[&bad.mirror], &[]));
            assert_eq!(north.count(), before, "{how}: a redirect was followed");
        }
    }
}

/// A body of which 64 bytes come a second.
struct Drip(Box<dyn Read + Send>, Arc<AtomicU64>);
impl Read for Drip {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.1.fetch_add(1000, Ordering::SeqCst);
        let some = buffer.len().min(64);
        self.0.read(&mut buffer[..some])
    }
}

/// A holder whose answers to the paths with `what` drip.
fn dripping(shelf: &Shelf, what: &'static str, console: &Arc<Console>) -> Near {
    let (console, ticks) = (Arc::clone(console), Arc::clone(&shelf.ticks));
    shelf.other(Arc::new(move |request, _| {
        let sha = request.url.rsplit('/').next().unwrap();
        let blank = vec![b' '; 60_000];
        let (data, kind) = if request.url.contains("/cards/") {
            (&blank, "application/json")
        } else if request.url.contains("/chunks/") {
            (&console.indexes[sha], "application/json")
        } else {
            (&console.files[sha], "application/octet-stream")
        };
        let digest = if data == &blank { "" } else { sha };
        let mut response = answered(serve(request.headers.get("Range"), digest, data, kind));
        if request.url.contains(what) {
            response.body = Box::new(Drip(response.body, Arc::clone(&ticks)));
        }
        Ok(response)
    }))
}

// Annex B.2, B.19: a holder that drips, and one that asks to wait for ever.
#[test]
fn a_holder_that_drips_is_left() {
    let shelf = shelf();
    let north = shelf.holder();
    shelf.say("unplugged");
    for what in ["/chunks/", "/blobs/"] {
        let bad = dripping(&shelf, what, &north.console);
        let before = north.count();
        shelf
            .salon(&shelf.app, &[&bad.mirror, &north.mirror], &[])
            .unwrap();
        assert!(bad.count() > 0 && north.count() > before, "{what}");
    }
    let alone = dripping(&shelf, "/blobs/", &north.console);
    let got = shelf.salon(&shelf.app, &[&alone.mirror], &[]);
    away("the only one hardly gives anything", got);
    let console = dripping(&shelf, "/cards/", &north.console);
    let began = shelf.ticks.load(Ordering::SeqCst);
    let got = shelf.salon(&shelf.app, &[], std::slice::from_ref(&console.found));
    away("a console drips its card", got);
    assert!(shelf.ticks.load(Ordering::SeqCst) - began < 15_000);

    let busy = shelf.other(Arc::new(|_, _| {
        let wait = ("Retry-After", "1000000000".to_owned());
        Ok(bytes(429, &[wait], Vec::new()))
    }));
    let got = shelf.salon(&shelf.plain, &[&busy.mirror], &[]);
    away("one that asks to wait for ever", got);
    assert_eq!(busy.count(), 1);
    shelf
        .salon(&shelf.plain, &[&busy.mirror, &north.mirror], &[])
        .unwrap();
}

// L-27.4-6: what a holder asks never fails.
#[test]
fn what_was_withdrawn_is_asked_without_an_error() {
    let shelf = shelf();
    let mut client = shelf.client("attic");
    let said = client.ask_withdrawn();
    let key = *grant_key().public_key();
    assert_eq!(said.status, Some(200));
    assert!(read_withdrawn(&said.document, demo::UID, &key).is_some());
    shelf.say("unplugged");
    for mut client in [client, shelf.client("attic")] {
        let said = client.ask_withdrawn();
        assert_eq!((said.status, said.date), (None, None));
        assert!(said.document.is_empty());
    }
    shelf.say("403 forbidden");
    let said = shelf.client("attic").ask_withdrawn();
    assert_eq!((said.status, said.date), (Some(403), Some(NOW)));
}
