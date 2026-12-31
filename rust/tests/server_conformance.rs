//! The specification's conformance suite (`spec/conformance/run.py`) against
//! the demo server over loopback, twice: as a library served to everyone, and
//! as a private one that pairs, with the token and the key of a device the test
//! pairs and approves (SPEC.md § 5). The whole of it passes, nothing the server
//! offers is skipped, and the levels reached are [`LEVELS`].
//!
//! It needs a Python with `jsonschema` and `referencing`
//! (`spec/tools/requirements.txt`): `LANTERN_PYTHON` names it, and the test is
//! skipped without it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic,
    clippy::assigning_clones,
    clippy::format_push_string,
    clippy::regex_creation_in_loops
)]

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ConnectInfo;
use common::demo;
use common::line::Line;
use common::peer::{Peer, UID as PEER_UID, announce};
use lantern_protocol::bytes::to_base64;
use lantern_protocol::client::{Client, ClientOptions, Entropy};
use lantern_protocol::error::Error;
use lantern_protocol::generated::models::GrantSource;
use lantern_protocol::offline::WithdrawnAnswer;
use lantern_protocol::server::axum_adapter::router;
use lantern_protocol::server::mdns::Responder;
use lantern_protocol::server::rankings::period_of;
use lantern_protocol::server::static_export::{
    FolderSink, StaticExportOptions, export_static_library,
};
#[cfg(feature = "sqlite")]
use lantern_protocol::server::{
    AccountAdmin, FileAppBackups, FileSaves, SqliteAccounts, SqliteActivity, SqliteEvents,
    SqliteGroups, SqliteMessages, SqliteOffline, SqliteRequests, SqliteSync, SqliteTelemetry,
};
use lantern_protocol::server::{
    AccountInfo, ActivityStore, AppBackupsMode, Auth, Discovery, EventOptions, Holder, HolderAsk,
    HolderOptions, MemoryAccounts, MemoryAppBackups, MemoryGroups, MemoryOffline, MemoryRequests,
    MemorySaves, MemorySync, MemoryTelemetry, MemoryTokens, MessageParts, MessageStore,
    OfflineOptions, Options, PeersOptions, PlannedMaintenance, Request, SaveOptions, Server,
    ServiceLevel, TelemetrySettings, TelemetryStore, TokenRecord, Tokens, spread, token_hash,
};
#[cfg(not(feature = "sqlite"))]
use lantern_protocol::server::{MemoryActivity, MemoryMessages};
use lantern_protocol::signatures::{DeviceKey, new_nonce};
use lantern_protocol::telemetry::USES;
use lantern_protocol::transfers::{Pace, PaceOn};
use lantern_protocol::transport::{Headers, Request as ClientRequest, Response, Transport};
use lantern_protocol::vocabulary::AppBackupPartsAsk;
use regex::Regex;

/// The conformance levels the demo server reaches (SPEC.md § 17), to a caller with a
/// token that may use saves, requests and the administration: `tools/site_data.py` reads
/// them from here for the site. Anonymously, it reaches [`ANONYMOUS_LEVELS`].
#[rustfmt::skip]
const LEVELS: &str = "Lantern Core +titles +homebrew +saves +cheats +requests +account +messages +admin +events +peers +sync +encrypted_saves +app_backups +telemetry +deltas +offline +groups";

/// The levels reached without a token.
const ANONYMOUS_LEVELS: &str = "Lantern Core +titles +homebrew +cheats +peers +deltas";

/// The checks of what the server offers: each must pass, not be skipped.
const REQUIRED: &[&str] = &[
    "handshake.well-known",
    "handshake.v1",
    "handshake.anonymous",
    "handshake.platforms",
    "handshake.about",
    "auth.unknown-token",
    "auth.unknown-handshake",
    "auth.basic-refused",
    "apps.first-page",
    "apps.pages.name",
    "apps.pages.added",
    "apps.pages.release",
    "apps.sha256",
    "apps.platforms",
    "apps.page-size",
    "apps.bad-cursor",
    "apps.filters",
    "apps.etag",
    "apps.search",
    "apps.empty",
    "apps.format",
    "platforms.filter",
    "platforms.query",
    "platforms.unknown",
    "platforms.bad-name",
    "missing.no-platform",
    "missing.installed",
    "missing.up-to-date",
    "missing.base",
    "missing.malformed",
    "missing.formats",
    "missing.satisfies",
    "missing.arrays",
    "missing.includes",
    "files.whole",
    "files.pace",
    "files.ranges",
    "files.unsatisfiable",
    "files.unknown",
    "files.if-range",
    "compression.etag",
    "compression.files",
    "caching.not-modified",
    "cors.preflight",
    "cors.max-age",
    "cors.responses",
    "cors.other-origin",
    "cors.credentials",
    "routes.paths",
    "routes.head",
    "routes.content-type",
    "routes.query-twice",
    "routes.query-lenient",
    "values.i-json-refused",
    "schema.refused.library",
    "errors.unknown-route",
    "errors.problem",
    "errors.never-200",
    "discovery.reply",
    "discovery.rate",
    "platforms.web",
    "budget.cold-start",
    "titles.known",
    "titles.unknown",
    "titles.bulk",
    "titles.bulk-limit",
    "titles.images",
    "titles.changes",
    "homebrew.entries",
    "homebrew.pages",
    "homebrew.filters",
    "homebrew.packages",
    "homebrew.manifests",
    "homebrew.updates",
    "cheats.sets",
    "cheats.text",
    "peers.handshake",
    "peers.grant",
    "peers.sources",
    "deltas.index",
    "deltas.cut",
    "deltas.route",
    "deltas.update",
    "values.hex-case",
    "queue.look",
    "queue.file",
    "queue.leave",
    "queue.older",
    "queue.cleanup",
];

/// What the suite checks besides those, on a server that pairs and takes a token.
const REQUIRED_WITH_TOKEN: &[&str] = &[
    "handshake.auth",
    "handshake.account",
    "auth.unknown-token",
    "auth.unknown-handshake",
    "auth.basic-refused",
    "auth.missing",
    "auth.tokens",
    "pairing.offered",
    "pairing.code",
    "pairing.state",
    "pairing.verify-complete",
    "pairing.waiting",
    "pairing.slow-down",
    "pairing.unknown",
    "pairing.key",
    "pairing.after-slow-down",
    "pairing.rate-limit",
    "signatures.unsigned",
    "signatures.invalid",
    "signatures.stale",
    "signatures.replayed",
    "signatures.digest",
    "signatures.accept-signature",
    "caching.private",
    "discovery.dns-sd",
    "discovery.reply",
    "apps.first-page",
    "saves.limits",
    "saves.list",
    "saves.no-platform",
    "saves.upload",
    "saves.read",
    "saves.upload-digest",
    "saves.upload-too-large",
    "saves.single",
    "saves.lineage",
    "saves.heads",
    "saves.cleanup",
    "e2e.upload",
    "requests.list",
    "requests.create",
    "requests.delete",
    "admin.refused",
    "admin.users",
    "admin.pairings",
    "admin.rating-cap",
    "admin.refuse",
    "admin.devices",
    "admin.invitations",
    "admin.requests",
    "admin.users-write",
    "admin.users-delete",
    "handshake.about",
    "app-backups.limits",
    "app-backups.list",
    "app-backups.refused",
    "app-backups.cycle",
    "app-backups.parts",
    "app-backups.kept",
    "app-backups.erase",
    "account.offered",
    "account.view",
    "account.devices",
    "account.activity",
    "account.device",
    "account.download",
    "account.sign-out",
    "account.own",
    "messages.limits",
    "messages.list",
    "messages.refused",
    "messages.write",
    "messages.admin",
    "messages.parts",
    "messages.quiet",
    "messages.image",
    "messages.answer",
    "messages.views",
    "messages.event",
    "messages.rate-limit",
    "telemetry.limits",
    "telemetry.list",
    "telemetry.refused",
    "telemetry.cycle",
    "telemetry.stop",
    "telemetry.uses",
    "telemetry.history",
    "telemetry.transfers",
    "telemetry.end",
    "pairing.unknown-scope",
    "sync.overview",
    "sync.write",
    "sync.future",
    "sync.if-match",
    "sync.generation",
    "sync.installed",
    "sync.malformed",
    "sync.limits",
    "invitations.rate-limit",
    "schema.refused.saves",
    "schema.refused.requests",
    "events.rating-cap",
    "queue.look",
    "queue.file",
    "queue.leave",
    "queue.older",
    "queue.cleanup",
    "groups.bound",
    "groups.cycle",
    "groups.refused",
    "groups.erase",
    "offline.handshake",
    "offline.permit",
    "offline.files",
    "offline.withdrawn",
    "offline.card",
    "offline.holder",
    "offline.restart",
    "offline.restart-withdrawn",
    "offline.restart-card",
    "features.offline",
    "peer.refused",
    "peer.serves",
    "peer.rate",
    "peer.discovery",
];

/// Never the same bytes twice, however many a run draws: two devices of a run must not get one token.
struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        // An odd factor: a different product for each count, spread over the 8 bytes.
        let n = NEXT
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .to_le_bytes();
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n[i % 8].wrapping_add(u8::try_from(i % 251).unwrap());
        }
    }
}

fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.trim_end().lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

/// The grant key is one of its own, never a device's.
fn grant_key() -> DeviceKey {
    DeviceKey::from_seed([0x6c; 32])
}

fn options() -> Options {
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.motd = "A fictional library, for tests.".into();
    // A cursor says when it was made, to a sixtieth of its lifetime: a page read
    // twice would differ, and its ETag, when that time passes in between. One
    // that never expires says nothing.
    options.cursor_lifetime = Duration::from_secs(1 << 40);
    options.pace = Some(Arc::new(|_| {
        Ok(Some(Pace::Limited {
            on: Some(PaceOn::Account),
            ends_in: Some(3600),
        }))
    }));
    options.about = Some(demo::about());
    options.cors_origins = vec![demo::ORIGIN.to_owned()];
    options.peers = Some(
        PeersOptions::new(grant_key()).with_sources(Arc::new(|query| {
            let url = format!("https://north.example.org/{}", query.sha256);
            Ok(spread(vec![GrantSource::new(url)], query))
        })),
    );
    options
}

fn demo_server(mut options: Options) -> Arc<Server> {
    let line = Arc::new(Line::wide());
    options.queue = Some(Arc::clone(&line) as _);
    let library = Arc::new(demo::library_with(Arc::new(Counter), true).unwrap());
    let server = Arc::new(Server::new(library, options).unwrap());
    line.joins(&server);
    server
}

/// Serves `server` over loopback, with the callers' addresses, and gives the port.
fn serve(server: &Arc<Server>) -> u16 {
    serve_app(router(Arc::clone(server), false))
}

fn serve_app(app: axum::Router) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
    });
    port
}

/// Answers LAN discovery on a UDP port of its own, and gives it.
fn discover(server: &Arc<Server>, port: u16) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = socket.local_addr().unwrap().port();
    let discovery = Discovery::new(Arc::clone(server), port);
    std::thread::spawn(move || {
        let _ = discovery.serve(&socket);
    });
    udp
}

/// The way of a client to a server of this process.
struct Direct(Arc<Server>);

impl Transport for Direct {
    fn send(&self, request: &ClientRequest, _: Duration) -> Result<Response, Error> {
        let url = url::Url::parse(&request.url).unwrap();
        let mut headers = request.headers.clone();
        headers.set("Host", url.authority());
        let reply = self.0.handle(&Request {
            method: request.method.clone(),
            path: url.path().to_owned(),
            query: url.query().unwrap_or("").to_owned(),
            headers,
            body: request.body.clone(),
            secure: false,
            remote: Some("127.0.0.1".parse().unwrap()),
        });
        let (status, headers) = (reply.status, reply.headers.clone());
        Ok(Response {
            status,
            headers,
            spki: None,
            body: Box::new(std::io::Cursor::new(reply.into_bytes().unwrap())),
        })
    }
}

/// Serves a peer of the demo's files, over plain HTTP on loopback, that asks
/// `server` what was withdrawn as the device of `token`: its port, and the one
/// that has it started again from what it kept, for `--peer-restart`: `POST /up`,
/// or `/down` without its server.
fn serve_peer(server: &Arc<Server>, port: u16, token: &str, key: DeviceKey) -> (u16, u16) {
    let library = demo::library_with(Arc::new(Counter), true).unwrap();
    let shown = *grant_key().public_key();
    let options = ClientOptions::new(Arc::new(Counter));
    let address = format!("http://127.0.0.1:{port}");
    let mut client = Client::new(&address, Direct(Arc::clone(server)), options).unwrap();
    client.set_token(Some(token), Some(key)).unwrap();
    let card = client.share_card(PEER_UID, &"ab".repeat(32)).unwrap();
    let client = Mutex::new(client);
    let ask: HolderAsk = Arc::new(move || client.lock().unwrap().ask_withdrawn());
    // The file a console keeps: nothing else goes through a restart
    let kept: Arc<Mutex<Option<String>>> = Arc::default();
    let start = move |ask: HolderAsk| {
        let mut options = HolderOptions::new(demo::UID, &shown, ask);
        let state = kept.lock().unwrap().clone();
        options.kept = state.map(|s| serde_json::from_str(&s).unwrap());
        let keeps = Arc::clone(&kept);
        options.save = Some(Arc::new(move |state| {
            *keeps.lock().unwrap() = Some(serde_json::to_string(state).unwrap());
            Ok(())
        }));
        let holder = Holder::new(options).unwrap();
        let keys = [(demo::UID.to_owned(), to_base64(&shown))].into();
        let mut peer = Peer::new(&library, keys);
        *peer.card.lock().unwrap() = holder.card();
        peer.holder = Some(holder);
        peer
    };
    let peer = start(Arc::clone(&ask));
    let holder = peer.holder.as_ref().unwrap();
    holder.set_card(Some(card));
    assert!(holder.follow());
    *peer.card.lock().unwrap() = holder.card();
    let running = Arc::new(Mutex::new(Arc::new(peer)));
    let console = Arc::clone(&running);
    let again = Arc::new(move |server: &str| {
        let ask = match server {
            "/up" => Arc::clone(&ask),
            _ => Arc::new(WithdrawnAnswer::default),
        };
        let peer = start(ask);
        assert!(peer.holder.as_ref().unwrap().follow());
        *console.lock().unwrap() = Arc::new(peer);
    });
    let restart = move |request: axum::extract::Request| {
        let again = Arc::clone(&again);
        async move {
            let started = move || again(request.uri().path());
            tokio::task::spawn_blocking(started).await.unwrap();
            axum::http::StatusCode::NO_CONTENT
        }
    };
    let answer = move |ConnectInfo(from): ConnectInfo<std::net::SocketAddr>,
                       request: axum::extract::Request| {
        let peer = Arc::clone(&running.lock().unwrap());
        async move {
            let mut headers = Headers::new();
            for (name, value) in request.headers() {
                headers.set(name.as_str(), value.to_str().unwrap_or(""));
            }
            let asked = Request {
                method: request.method().to_string(),
                path: request.uri().path().to_owned(),
                query: request.uri().query().unwrap_or("").to_owned(),
                headers,
                body: Vec::new(),
                secure: false,
                remote: Some(from.ip()),
            };
            let reply = tokio::task::spawn_blocking(move || peer.handle(&asked))
                .await
                .unwrap();
            let mut response = axum::http::Response::builder().status(reply.status);
            for (name, value) in reply.headers.iter() {
                response = response.header(name, value);
            }
            let body = axum::body::Body::from(reply.into_bytes().unwrap());
            response.body(body).unwrap()
        }
    };
    (
        serve_app(axum::Router::new().fallback(answer)),
        serve_app(axum::Router::new().fallback(restart)),
    )
}

/// Runs the suite with `args` and gives what it reports, without a failure.
fn report_of(args: &[String], port: u16) -> String {
    let python = std::env::var("LANTERN_PYTHON").unwrap();
    let suite = Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec/conformance/run.py");
    let output = Command::new(python)
        .arg(&suite)
        .arg(format!("http://127.0.0.1:{port}/"))
        .args(["--origin", demo::ORIGIN])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let failed: Vec<&str> = report.lines().filter(|l| l.starts_with("FAIL")).collect();
    let failed = failed.join("\n");
    assert!(
        output.status.success(),
        "the suite:\n{failed}\n{}",
        tail(&report, 60)
    );
    eprintln!("{}", tail(&report, 20));
    let count = Regex::new(r"(\d+) passed, (\d+) failed")
        .unwrap()
        .captures(&report)
        .unwrap_or_else(|| panic!("no count in:\n{}", tail(&report, 20)));
    assert_eq!(&count[2], "0", "failed checks:\n{failed}");
    report
}

/// Runs the suite with `args` and checks what it reports: no failure, the
/// `required` checks passed, the levels reached.
fn run_suite(args: &[String], port: u16, required: &[&str], levels: &str) {
    let report = report_of(args, port);
    for id in required {
        let passed = Regex::new(&format!(r"(?m)^PASS\s+§ \S+\s+{}\s", regex::escape(id))).unwrap();
        assert!(
            passed.is_match(&report),
            "{id} did not pass:\n{}",
            report
                .lines()
                .filter(|line| line.contains(id))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    let reached = Regex::new(r"(?m)^Levels reached \([^)]*\): (.*)$")
        .unwrap()
        .captures(&report)
        .unwrap_or_else(|| panic!("no levels in:\n{}", tail(&report, 14)));
    assert_eq!(&reached[1], levels, "{}", tail(&report, 14));
}

/// Where this server keeps the activity, the messages and the telemetry: in files with the
/// feature `sqlite`, so that the suite runs over them too.
#[cfg(feature = "sqlite")]
struct Kept(std::path::PathBuf);

#[cfg(feature = "sqlite")]
impl Kept {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("lantern-conformance-stores-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn activity(&self) -> Arc<dyn ActivityStore> {
        Arc::new(SqliteActivity::open(self.0.join("activity.sqlite3")).unwrap())
    }

    fn messages(&self) -> Arc<dyn MessageStore> {
        Arc::new(SqliteMessages::open(self.0.join("messages.sqlite3")).unwrap())
    }

    fn telemetry(&self) -> Arc<dyn TelemetryStore> {
        Arc::new(SqliteTelemetry::open(self.0.join("telemetry.sqlite3")).unwrap())
    }

    /// The other stores, in the place of those in memory.
    fn others(&self, options: &mut Options) {
        let accounts = SqliteAccounts::open(self.0.join("accounts.sqlite3")).unwrap();
        let lea = AccountInfo::new("lea", &demo::SCOPES);
        accounts.create_user(lea).unwrap();
        let accounts = Arc::new(accounts);
        let auth = options.auth.as_mut().unwrap();
        auth.accounts = accounts.clone();
        auth.tokens = accounts.clone();
        auth.admin = Some(accounts);
        let saves = FileSaves::open(self.0.join("saves")).unwrap();
        options.saves = Some(SaveOptions::new(Arc::new(saves)));
        let backups = FileAppBackups::open(self.0.join("app-backups")).unwrap();
        options.app_backups = Some(Arc::new(backups));
        let requests = SqliteRequests::open(self.0.join("requests.sqlite3")).unwrap();
        options.requests = Some(Arc::new(requests));
        let sync = SqliteSync::open(self.0.join("sync.sqlite3")).unwrap();
        options.sync = Some(Arc::new(sync));
        let groups = SqliteGroups::open(self.0.join("groups.sqlite3")).unwrap();
        options.groups = Some(Arc::new(groups));
        let offline = SqliteOffline::open(self.0.join("offline.sqlite3")).unwrap();
        options.offline.as_mut().unwrap().store = Arc::new(offline);
        let events = SqliteEvents::open(self.0.join("events.sqlite3")).unwrap();
        options.events.as_mut().unwrap().store = Some(Arc::new(events));
    }
}

#[cfg(feature = "sqlite")]
impl Drop for Kept {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(not(feature = "sqlite"))]
struct Kept;

#[cfg(not(feature = "sqlite"))]
#[allow(clippy::unused_self)]
impl Kept {
    fn new() -> Self {
        Self
    }

    fn activity(&self) -> Arc<dyn ActivityStore> {
        Arc::new(MemoryActivity::new())
    }

    fn messages(&self) -> Arc<dyn MessageStore> {
        Arc::new(MemoryMessages::new())
    }

    fn telemetry(&self) -> Arc<dyn TelemetryStore> {
        Arc::new(MemoryTelemetry::new())
    }

    fn others(&self, _: &mut Options) {}
}

fn python_available() -> bool {
    if std::env::var("LANTERN_PYTHON").is_err() {
        // A run that lost its Python must not pass by checking nothing
        assert!(
            std::env::var("CI").as_deref() != Ok("true")
                || std::env::var("LANTERN_PYTHON_OPTIONAL").is_ok(),
            "LANTERN_PYTHON is not set under CI: no conformance suite to run"
        );
        eprintln!("LANTERN_PYTHON is not set: no conformance suite to run");
        return false;
    }
    true
}

#[test]
fn the_suite_passes_against_the_demo_server() {
    if !python_available() {
        return;
    }
    let server = demo_server(options());
    let port = serve(&server);
    let udp = discover(&server, port);
    let args: Vec<String> = [
        "--discover",
        "127.0.0.1",
        "--discover-port",
        &udp.to_string(),
    ]
    .map(str::to_owned)
    .to_vec();
    run_suite(&args, port, REQUIRED, ANONYMOUS_LEVELS);
}

/// One HTTP/1.1 exchange over loopback, for the test to pair a device.
fn http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(b"\r\n").unwrap();
    stream.write_all(body).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let status = String::from_utf8_lossy(&raw[..split])
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, raw[split + 4..].to_vec())
}

/// A device pairs with a key, saying `agreed` when the server requires something; the
/// server's side approves for `lea`; the device collects its token. Gives the token, the
/// key, and the file that holds its seed.
fn paired(
    server: &Arc<Server>,
    port: u16,
    agreed: Option<&[&str]>,
) -> (String, DeviceKey, PathBuf) {
    let mut seed = [0u8; 32];
    Counter.fill(&mut seed);
    let key = DeviceKey::from_seed(seed);
    let mut request = serde_json::json!({
        "schema": 1, "device": "Conformance", "scopes": demo::SCOPES, "key": key.document()
    });
    if let Some(agreed) = agreed {
        request["agreed"] = serde_json::json!(agreed);
    }
    if let Some(services) = server.asks().and_then(|asks| asks.services) {
        request["agreed_services"] = serde_json::json!(services.required);
    }
    let body = serde_json::to_vec(&request).unwrap();
    let (status, answer) = http(
        port,
        "POST",
        "/api/lantern/v1/pairing",
        &[("Content-Type".to_owned(), "application/json".to_owned())],
        &body,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    let code: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    let waiting = server.pairings();
    assert_eq!(waiting.len(), 1);
    server
        .approve_pairing(&waiting[0].id, "lea", None, None)
        .unwrap();
    let poll = code["poll"].as_str().unwrap();
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut nonce = [0u8; 16];
    Counter.fill(&mut nonce);
    let signed = key
        .sign_request(
            "GET",
            &format!("http://127.0.0.1:{port}{poll}"),
            None,
            &[],
            created,
            &new_nonce(nonce),
        )
        .unwrap();
    let (status, answer) = http(
        port,
        "GET",
        poll,
        &[
            ("Signature-Input".to_owned(), signed.signature_input),
            ("Signature".to_owned(), signed.signature),
        ],
        &[],
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    let token: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    let token = token["token"].as_str().unwrap().to_owned();
    let seed_file = std::env::temp_dir().join(format!("lantern-rust-seed-{port}"));
    std::fs::write(&seed_file, key.seed_base64()).unwrap();
    (token, key, seed_file)
}

/// The suite says `agreed` in its own pairings where the server requires something.
#[test]
fn the_suite_passes_on_a_server_that_requires() {
    // L-4.2-19, L-5.2-19, L-5.10-65, L-5.10-73
    if !python_available() {
        return;
    }
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("lea", &demo::SCOPES));
    let mut auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::new(MemoryTokens::new()),
        Arc::new(Counter),
    )
    .with_admin(accounts);
    auth.public = false;
    let mut options = options();
    options.auth = Some(auth);
    options.telemetry = Some(Arc::new(MemoryTelemetry::new()));
    let mut settings = TelemetrySettings::new(&USES);
    settings.required = vec!["system".to_owned(), "view".to_owned()];
    settings.proposed = vec!["play".to_owned()];
    options.telemetry_settings = settings;
    let server = demo_server(options);
    let port = serve(&server);
    let (token, _, seed_file) = paired(&server, port, Some(&["system", "view"]));
    let args = [
        "--admin-writes",
        "--token",
        &token,
        "--key",
        seed_file.to_str().unwrap(),
    ];
    let report = report_of(&args.map(str::to_owned), port);
    std::fs::remove_file(seed_file).unwrap();
    for check in [
        "handshake.asks",
        "pairing.agreement",
        "pairing.state",
        "pairing.code",
    ] {
        let passed = Regex::new(&format!(r"(?m)^PASS\s+§ \S+\s+{}\s", regex::escape(check)));
        assert!(passed.unwrap().is_match(&report), "{check}:\n{report}");
    }
}

#[test]
fn the_suite_passes_on_a_server_that_requires_services() {
    // L-5.12-1, L-5.12-9
    if !python_available() {
        return;
    }
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("lea", &demo::SCOPES));
    let mut auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::new(MemoryTokens::new()),
        Arc::new(Counter),
    )
    .with_admin(accounts);
    auth.public = false;
    let mut options = options();
    options.auth = Some(auth);
    options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
    options.app_backups = Some(Arc::new(MemoryAppBackups::new()));
    options.app_backups_mode = AppBackupsMode::Open;
    options.service_levels.app_backups = ServiceLevel::Required;
    options.service_levels.saves = ServiceLevel::Proposed;
    let server = demo_server(options);
    let port = serve(&server);
    let (token, _, seed_file) = paired(&server, port, None);
    let args = [
        "--admin-writes",
        "--token",
        &token,
        "--key",
        seed_file.to_str().unwrap(),
    ];
    let report = report_of(&args.map(str::to_owned), port);
    std::fs::remove_file(seed_file).unwrap();
    for check in ["handshake.asks", "pairing.agreement"] {
        let passed = Regex::new(&format!(r"(?m)^PASS\s+§ \S+\s+{}\s", regex::escape(check)));
        assert!(passed.unwrap().is_match(&report), "{check}:\n{report}");
    }
}

#[test]
fn the_suite_passes_with_a_token_and_its_key_on_a_server_that_pairs() {
    if !python_available() {
        return;
    }
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("lea", &demo::SCOPES));
    let mut auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::new(MemoryTokens::new()),
        Arc::new(Counter),
    )
    .with_admin(accounts);
    auth.public = false;
    let mut options = options();
    options.auth = Some(auth);
    options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
    options.app_backups = Some(Arc::new(MemoryAppBackups::new()));
    options.app_backups_mode = AppBackupsMode::Open;
    options.app_backup_parts = Some(AppBackupPartsAsk::Required);
    options.requests = Some(Arc::new(MemoryRequests::new()));
    options.events = Some(EventOptions::new(&Counter));
    options.sync = Some(Arc::new(MemorySync::new()));
    let mut offline = OfflineOptions::new(Arc::new(MemoryOffline::new()));
    offline.settings.peers = true;
    options.offline = Some(offline);
    options.groups = Some(Arc::new(MemoryGroups::new()));
    let kept = Kept::new();
    kept.others(&mut options);
    options.activity = Some(kept.activity());
    options.messages = Some(kept.messages());
    options.message_parts = MessageParts::default();
    options.telemetry = Some(kept.telemetry());
    options.telemetry_settings = TelemetrySettings::new(&USES);
    let server = demo_server(options);
    let port = serve(&server);
    let udp = discover(&server, port);

    let (token, key, seed_file) = paired(&server, port, None);

    let responder = Responder::for_server(&server, port);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dns = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let _ = responder.serve(&socket, Some(&["127.0.0.1".parse().unwrap()]));
    });

    let (peer, restarts) = serve_peer(&server, port, &token, key);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let announced = socket.local_addr().unwrap().port();
    std::thread::spawn(move || announce(&socket, peer));

    let args: Vec<String> = [
        "--peer",
        &format!("http://127.0.0.1:{peer}{}", demo::BASE),
        "--peer-offline",
        "--peer-restart",
        &format!("http://127.0.0.1:{restarts}"),
        "--peer-discover-port",
        &announced.to_string(),
        "--admin-writes",
        "--token",
        &token,
        "--key",
        seed_file.to_str().unwrap(),
        "--discover",
        "127.0.0.1",
        "--discover-port",
        &udp.to_string(),
        "--dns-sd",
        &format!("127.0.0.1:{dns}"),
    ]
    .map(str::to_owned)
    .to_vec();
    run_suite(&args, port, REQUIRED_WITH_TOKEN, LEVELS);
    std::fs::remove_file(seed_file).unwrap();
}

/// The telemetry with other uses than every one, for an account that has an entry of the use
/// `view`, offered before.
#[test]
fn the_suite_passes_with_other_settings_of_telemetry() {
    // L-5.10-5, L-5.10-23, L-5.10-36, L-5.10-43
    if !python_available() {
        return;
    }
    for uses in [&["view", "history"][..], &["statistics"], &[]] {
        let accounts = Arc::new(MemoryAccounts::new());
        accounts.insert(AccountInfo::new("mira", &["library", "account"]));
        let tokens = Arc::new(MemoryTokens::new());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let scopes = vec!["library".to_owned(), "account".to_owned()];
        let device = TokenRecord::new("d_1", "mira", "console", scopes, now.try_into().unwrap());
        let token = "fictional-token-of-mira-0123456789abcdef";
        tokens.insert(&token_hash(token), device).unwrap();
        let mut settings = TelemetrySettings::new(&["view"]);
        settings.history_days = None;
        settings.size = 1 << 16;
        let mut options = options();
        options.auth = Some(Auth::new(accounts, tokens, Arc::new(Counter)));
        options.telemetry = Some(Arc::new(MemoryTelemetry::new()));
        options.telemetry_settings = settings.clone();
        let server = demo_server(options);
        let port = serve(&server);
        let document = serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "consent": "Zk3vQ0s1T9bXhR7mWc2LpA",
            "uses": ["view"],
            "app": {"name": "ExampleShelf", "version": "2.7.0"},
            "system": {"model": "switch-oled", "version": "23.0.1"},
        }))
        .unwrap();
        let headers = [
            ("Authorization", format!("Bearer {token}")),
            ("Content-Type", "application/json".to_owned()),
            ("Lantern-Platform", "switch".to_owned()),
        ]
        .map(|(name, value)| (name.to_owned(), value));
        let path = "/api/lantern/v1/telemetry/k7Xc2Rj9TqLw4VbZs81NfA/org.example.exampleshelf";
        let (status, answer) = http(port, "PUT", path, &headers, &document);
        assert_eq!(status, 201, "{}", String::from_utf8_lossy(&answer));
        settings.uses = uses.iter().map(|u| (*u).to_owned()).collect();
        server.telemetry().unwrap().set_settings(settings).unwrap();

        let report = report_of(&["--token".to_owned(), token.to_owned()], port);
        let passed = |id: &str| {
            Regex::new(&format!(r"(?m)^PASS\s+§ \S+\s+{}\s", regex::escape(id)))
                .unwrap()
                .is_match(&report)
        };
        assert!(passed("telemetry.list"), "{uses:?}:\n{report}");
        assert_eq!(
            passed("telemetry.cycle"),
            !uses.is_empty(),
            "{uses:?}:\n{report}"
        );
        assert_eq!(
            report.contains("1 entries, 1 without a use in effect"),
            !uses.contains(&"view"),
            "{uses:?}:\n{report}"
        );
    }
}

/// A server that has rankings to give, of the games that this many accounts played.
#[test]
fn the_suite_passes_with_rankings() {
    // L-5.10-44, L-5.10-46, L-5.10-48, L-5.10-49, L-5.10-55, L-6.5-3
    if !python_available() {
        return;
    }
    for asked in [1, 2] {
        let scopes = ["library", "account"];
        let accounts = Arc::new(MemoryAccounts::new());
        let tokens = Arc::new(MemoryTokens::new());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .try_into()
            .unwrap();
        let token = |n: u32| format!("fictional-token-of-reader{n}-0123456789abcdef");
        for n in 0..asked {
            let user = format!("reader{n}");
            accounts.insert(AccountInfo::new(&user, &scopes));
            let scopes = scopes.map(str::to_owned).to_vec();
            let device = TokenRecord::new(&format!("d_{n}"), &user, "console", scopes, now);
            tokens.insert(&token_hash(&token(n)), device).unwrap();
        }
        let mut options = options();
        options.auth = Some(Auth::new(accounts, tokens, Arc::new(Counter)));
        options.telemetry = Some(Arc::new(MemoryTelemetry::new()));
        options.telemetry_settings = TelemetrySettings::new(&["view", "rankings"]);
        options.telemetry_settings.rankings_accounts = asked;
        let server = demo_server(options);
        let port = serve(&server);
        let weeks = period_of(now);
        let titles = ["0100CD3400020000", "0100AA7800040000", "0100AB1200010000"]
            .map(|id| serde_json::json!({"title_id": id, "weeks": {&weeks[3]: 60}}));
        let document = serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "consent": "Zk3vQ0s1T9bXhR7mWc2LpA",
            "uses": ["rankings"],
            "rankings_accounts": asked,
            "app": {"name": "ExampleShelf", "version": "2.7.0"},
            "play": {"first_week": weeks[0], "last_week": weeks[3], "titles": titles},
        }))
        .unwrap();
        for n in 0..asked {
            let headers = [
                ("Authorization", format!("Bearer {}", token(n))),
                ("Content-Type", "application/json".to_owned()),
                ("Lantern-Platform", "switch".to_owned()),
            ]
            .map(|(name, value)| (name.to_owned(), value));
            let path = "/api/lantern/v1/telemetry/k7Xc2Rj9TqLw4VbZs81NfA/org.example.exampleshelf";
            let (status, answer) = http(port, "PUT", path, &headers, &document);
            assert_eq!(status, 201, "{}", String::from_utf8_lossy(&answer));
        }
        let report = report_of(&["--token".to_owned(), token(0)], port);
        for id in [
            "sections.rankings",
            "telemetry.rankings",
            "telemetry.limits",
            "telemetry.refused",
        ] {
            let passed =
                Regex::new(&format!(r"(?m)^PASS\s+§ \S+\s+{}\s", regex::escape(id))).unwrap();
            assert!(passed.is_match(&report), "{id}, {asked}:\n{report}");
        }
    }
}

/// A server in maintenance, closed to its owner too (SPEC.md § 4.4), without a token then with one.
#[test]
fn the_suite_passes_in_a_maintenance() {
    // L-4.4-1 to L-4.4-12
    if !python_available() {
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .try_into()
        .unwrap();
    for with_token in [false, true] {
        let token = "fictional-token-of-mira-0123456789abcdef";
        let mut options = options();
        let mut args = Vec::new();
        if with_token {
            let accounts = Arc::new(MemoryAccounts::new());
            accounts.insert(AccountInfo::new("mira", &demo::SCOPES));
            let tokens = Arc::new(MemoryTokens::new());
            let scopes = demo::SCOPES.map(str::to_owned).to_vec();
            let device = TokenRecord::new("d_1", "mira", "console", scopes, now);
            tokens.insert(&token_hash(token), device).unwrap();
            let auth = Auth::new(Arc::clone(&accounts) as _, tokens, Arc::new(Counter));
            options.auth = Some(auth.with_admin(accounts));
            options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
            options.requests = Some(Arc::new(MemoryRequests::new()));
            options.events = Some(EventOptions::new(&Counter));
            args = vec!["--token".to_owned(), token.to_owned()];
        }
        let server = demo_server(options);
        let mut plan = PlannedMaintenance::default();
        plan.end = Some(now + 3600);
        plan.text = "The shelf moves to a larger disk.".into();
        plan.admin = false;
        server.maintenance().plan(plan).unwrap();
        let report = report_of(&args, serve(&server));
        for id in ["maintenance.said", "maintenance.closed"] {
            let passed =
                Regex::new(&format!(r"(?m)^PASS\s+§ \S+\s+{}\s", regex::escape(id))).unwrap();
            assert!(passed.is_match(&report), "{id}, {with_token}:\n{report}");
        }
    }
}

/// The apps' own backups, few of them; closed to new ones; and off: what the run of every level
/// does not reach.
#[test]
fn the_suite_passes_with_other_settings_of_the_apps_own_backups() {
    // L-9.5-1, L-9.5-22
    if !python_available() {
        return;
    }
    let open: &[&str] = &[
        "app-backups.limits",
        "app-backups.list",
        "app-backups.refused",
        "app-backups.cycle",
        "app-backups.parts",
        "app-backups.kept",
        "app-backups.erase",
    ];
    let closed: &[&str] = &[
        "app-backups.limits",
        "app-backups.list",
        "app-backups.closed",
    ];
    for (mode, required) in [
        (AppBackupsMode::Open, open),
        (AppBackupsMode::Closed, closed),
        (AppBackupsMode::Off, &[]),
    ] {
        let scopes = ["library", "account", "app_backups"];
        let accounts = Arc::new(MemoryAccounts::new());
        accounts.insert(AccountInfo::new("mira", &scopes));
        let tokens = Arc::new(MemoryTokens::new());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let device = TokenRecord::new(
            "d_1",
            "mira",
            "console",
            scopes.map(str::to_owned).to_vec(),
            now.try_into().unwrap(),
        );
        let token = "fictional-token-of-mira-0123456789abcdef";
        tokens.insert(&token_hash(token), device).unwrap();
        let mut options = options();
        options.auth = Some(Auth::new(accounts, tokens, Arc::new(Counter)));
        options.app_backups = Some(Arc::new(MemoryAppBackups::new()));
        options.app_backups_mode = mode;
        options.app_backup_limits.size = 1 << 20;
        options.app_backup_limits.kept = 2;
        let server = demo_server(options);
        let port = serve(&server);
        let report = report_of(&["--token".to_owned(), token.to_owned()], port);
        for id in required {
            let passed =
                Regex::new(&format!(r"(?m)^PASS\s+§ \S+\s+{}\s", regex::escape(id))).unwrap();
            assert!(passed.is_match(&report), "{id}, {mode:?}:\n{report}");
        }
        assert_eq!(
            report.contains("not +app_backups: not offered to this caller"),
            mode == AppBackupsMode::Off,
            "{mode:?}:\n{report}"
        );
    }
}

/// The static library the generator writes from the demo library, read by the suite's `--static`
/// (SPEC.md § 21): its handshake, pages, titles, homebrew with their manifests, cheat sets, paths,
/// files and chunk indexes.
#[test]
fn the_suite_passes_over_the_static_library_the_generator_writes() {
    if !python_available() {
        return;
    }
    let library = demo::library_with(Arc::new(Counter), true).unwrap();
    for page_size in [100, 2] {
        let root = std::env::temp_dir().join(format!(
            "lantern-rust-static-{}-{page_size}",
            std::process::id()
        ));
        let mut sink = FolderSink::new(&root).unwrap();
        let mut options = StaticExportOptions::new(demo::UID, "Demo shelf", "2026-12-04T10:00:00Z");
        options.page_size = page_size;
        options.about = Some(demo::about());
        export_static_library(&library, &mut sink, &options).unwrap();
        let python = std::env::var("LANTERN_PYTHON").unwrap();
        let suite = Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec/conformance/run.py");
        let output = Command::new(python)
            .arg(&suite)
            .arg("--static")
            .arg(&root)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&root);
        let report = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success(), "the suite:\n{}", tail(&report, 60));
        eprintln!("{}", tail(&report, 12));
        let count = Regex::new(r"(\d+) passed, (\d+) failed")
            .unwrap()
            .captures(&report)
            .unwrap_or_else(|| panic!("no count in:\n{}", tail(&report, 20)));
        assert_eq!(&count[2], "0", "failed checks:\n{}", tail(&report, 60));
        assert!(
            report.contains("Levels reached (SPEC.md § 17, draft 0.12): Lantern Static\n"),
            "{}",
            tail(&report, 6)
        );
        for id in STATIC_REQUIRED {
            let passed =
                Regex::new(&format!(r"(?m)^PASS\s+§ \S+\s+{}\s", regex::escape(id))).unwrap();
            assert!(
                passed.is_match(&report),
                "{id} did not pass (pages of {page_size}):\n{}",
                tail(&report, 40)
            );
        }
    }
}

/// What the suite checks of a static library that holds the demo's families and chunk indexes.
const STATIC_REQUIRED: &[&str] = &[
    "static.handshake",
    "static.pages.apps",
    "static.pages.titles",
    "static.pages.homebrew",
    "static.homebrew",
    "static.cheats",
    "static.paths",
    "static.files",
    "static.manifests",
    "static.limits",
    "static.chunks",
];
