//! Mirrors, grants and peers (SPEC.md § 19): the grant vectors, the addresses
//! a client reads, and the client's sources against scripted servers: the
//! order, the checks, and what never leaves for a mirror or a peer.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cast_possible_wrap,
    clippy::unnecessary_wraps,
    clippy::panic
)]

use std::collections::HashMap;
use std::io::{self, Cursor, Read};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::bytes::from_hex;
use lantern_protocol::client::{
    Client, ClientOptions, Entropy, PeerTransport, Source, SourceTransport, Sources,
};
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::discovery::{discover_peers, peers_of, read_peer_reply};
use lantern_protocol::download::{Expected, MemorySink};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::Mirror;
use lantern_protocol::peer_trust::{
    MemoryPeerPins, PeerAsker, PeerChoice, PeerPin, PeerPins, PeerQuestion, PeerState,
};
use lantern_protocol::peers::{
    GRANT_LIMIT, Peer, blob_url, grant_contents, is_private_address, make_grant_payload,
    mirror_allowed, peer_url, plain_http_to_peer, sign_grant, usable_mirrors, verify_grant,
};
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::signatures::DeviceKey;
use lantern_protocol::sources::MirrorMemory;
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

fn mirror(url: &str) -> Mirror {
    serde_json::from_value(json!({ "url": url })).unwrap()
}

fn vectors() -> Value {
    let path = format!("{}/../spec/vectors/grants.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_grant_of_the_vectors_is_the_payload_signed_byte_for_byte() {
    let file = vectors();
    let seed: [u8; 32] = from_hex(file["key"]["seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let grant = file["grant"].as_str().unwrap();
    let contents = grant_contents(grant).unwrap();
    let key = DeviceKey::from_seed(seed);
    let signed = sign_grant(
        &key,
        &contents.uid,
        &contents.sha256,
        contents.size,
        contents.exp,
    )
    .unwrap();
    assert_eq!(signed, grant);
    let payload =
        make_grant_payload(&contents.uid, &contents.sha256, contents.size, contents.exp).unwrap();
    assert_eq!(payload, file["payload"].as_str().unwrap().as_bytes());
}

#[test]
fn what_a_peer_decides_of_each_grant() {
    for case in vectors()["cases"].as_array().unwrap() {
        let servers: HashMap<String, String> = case["servers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
            .collect();
        let got = verify_grant(
            case["grant"].as_str().unwrap(),
            &servers,
            case["peer_time"].as_i64().unwrap(),
        );
        let served = got.is_some_and(|g| g.sha256 == case["path_sha256"].as_str().unwrap());
        assert_eq!(
            served,
            case["serves"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn a_grant_is_read_only_in_its_canonical_bytes() {
    let sha = "3a7bd3e2b4c1f0a9e8d7c6b5a4938271605f4e3d2c1b0a9f8e7d6c5b4a392817";
    let key = DeviceKey::from_seed([9; 32]);
    let grant = sign_grant(&key, "u", sha, 10, 100).unwrap();
    assert!(grant_contents(&grant).is_some());
    assert!(grant_contents(&format!("{grant}.x")).is_none());
    assert!(grant_contents(&grant.replace('.', "")).is_none());
    assert!(grant_contents(&"a".repeat(GRANT_LIMIT + 1)).is_none());
    // Another spelling of the same object (a space) is not a grant.
    let (body, signature) = grant.split_once('.').unwrap();
    let text = String::from_utf8(lantern_protocol::bytes::from_base64url(body).unwrap()).unwrap();
    let spaced = text.replacen("\"exp\":", "\"exp\": ", 1);
    let respelled = format!(
        "{}.{signature}",
        lantern_protocol::signatures::to_base64url(spaced.as_bytes())
    );
    assert!(grant_contents(&respelled).is_none());
    // A padded or non-canonical base64url is not one either.
    assert!(grant_contents(&format!("{body}=.{signature}")).is_none());
    assert!(make_grant_payload("u", &sha.to_uppercase(), 1, 1).is_err());
    assert!(make_grant_payload("u", sha, -1, 1).is_err());
    assert!(make_grant_payload("u", sha, 1, 1 << 53).is_err());
}

// L-19.2-1
#[test]
fn private_addresses_and_mirrors() {
    for host in [
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.20",
        "fc00::1",
        "fd12::1",
        "fe80::1",
        "[fe80::1]",
        "fe80::1%eth0",
        "::ffff:192.168.1.2",
    ] {
        assert!(is_private_address(host), "{host} is private");
    }
    for host in [
        "8.8.8.8",
        "172.32.0.1",
        "172.15.0.1",
        "192.169.0.1",
        "11.0.0.1",
        "2001:db8::1",
        "fec0::1",
        "example.org",
        "",
        "127.0.0.1",
    ] {
        assert!(!is_private_address(host), "{host} is not private");
    }
    assert!(plain_http_to_peer("127.0.0.1") && plain_http_to_peer("::1"));
    assert!(!plain_http_to_peer("8.8.8.8"));
    for url in [
        "https://mirror.example.org/f.nsz",
        "http://192.168.1.5:8080/f",
        "http://127.0.0.1/f",
        "http://[fd00::1]/f",
    ] {
        assert!(mirror_allowed(url), "{url} is allowed");
    }
    for url in [
        "http://mirror.example.org/f",
        "http://8.8.8.8/f",
        "ftp://192.168.1.5/f",
        "https://user:pw@mirror.example.org/f",
        "https://user@mirror.example.org/f",
        "https://@mirror.example.org/f",
        "https://mirror.example.org/f#x",
        "https://mirror.example.org\\@evil.example/f",
        "https://mirror.example.org/f g",
        "https://mirror.example.org/f\r\nX-Injected: yes",
        "https://mirror.example.org/f\nx",
        "https://mirror.example.org/f\ty",
        "https://mirror.example.org/f\0",
        "https://mirror.example.org/f\x7f",
        "/relative",
        "https:///f",
        "https://",
    ] {
        assert!(!mirror_allowed(url), "{url} is refused");
    }
    let mut many: Vec<Mirror> = (0..12).map(|_| mirror("https://m.example.org/f")).collect();
    many[1].url = "http://8.8.8.8/f".to_owned();
    assert_eq!(usable_mirrors(&many).len(), 7, "of the first 8");
}

#[test]
fn a_peers_address() {
    let lan: IpAddr = "192.168.1.9".parse().unwrap();
    let url = peer_url(lan, 47116, "/lantern/", false).unwrap();
    assert_eq!(url, "http://192.168.1.9:47116/lantern");
    assert_eq!(
        peer_url("fe80::1".parse().unwrap(), 1, "/l", true).unwrap(),
        "https://[fe80::1]:1/l"
    );
    assert!(matches!(
        peer_url("8.8.8.8".parse().unwrap(), 1, "/l", false),
        Err(Error::InsecureTransport(_))
    ));
    let sha = "3a7bd3e2b4c1f0a9e8d7c6b5a4938271605f4e3d2c1b0a9f8e7d6c5b4a392817";
    assert_eq!(
        blob_url(&format!("{url}/"), sha).unwrap(),
        format!("{url}/v1/blobs/sha256/{sha}")
    );
    assert!(blob_url(&url, "ABC").is_err());
    assert!(blob_url("http://8.8.8.8:1/l", sha).is_err());
    assert!(blob_url("https://8.8.8.8:1/l", sha).is_ok());
    assert!(blob_url("http://user:pw@192.168.1.9/l", sha).is_err());
    assert!(blob_url("ftp://192.168.1.9/l", sha).is_err());
}

// Sources.

const URL: &str = "https://shelf.example.org";
const UID: &str = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14";
const NOW: f64 = 1000.0;
const PEER_REPLY: &str = r#"{"schema":1,"lantern":"peer","uid":"0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3","name":"Lea's Switch","port":47116,"base":"/lantern","tls":false,"slots":2,"servers":["6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14"]}"#;

type Handler = dyn Fn(&Request, usize) -> Result<Response> + Send + Sync;

#[derive(Clone)]
struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    handler: Arc<Handler>,
}

impl Fake {
    fn new(handler: impl Fn(&Request, usize) -> Result<Response> + Send + Sync + 'static) -> Self {
        Self {
            seen: Arc::default(),
            handler: Arc::new(handler),
        }
    }
    fn requests(&self) -> Vec<Request> {
        self.seen.lock().unwrap().clone()
    }
}

impl Transport for Fake {
    fn send(&self, request: &Request, _timeout: Duration) -> Result<Response> {
        let n = {
            let mut seen = self.seen.lock().unwrap();
            seen.push(request.clone());
            seen.len() - 1
        };
        (self.handler)(request, n)
    }
}

/// How peers are reached in these tests: the key a connection to a peer
/// presents is `key` (`None`: plain HTTP), and a request goes through `peer`
/// only if it is sent over that key, as a handshake that shows another fails
/// before anything is written.
#[derive(Clone)]
struct Lan {
    peer: Fake,
    key: Arc<Mutex<Option<String>>>,
    /// The key of each connection a request was sent over.
    sent_over: Arc<Mutex<Vec<Option<String>>>>,
    /// How often the key was read.
    probes: Arc<Mutex<usize>>,
}

impl PeerTransport for Lan {
    fn presented_key(&self, _peer: &Peer, _timeout: Duration) -> Result<Option<String>> {
        *self.probes.lock().unwrap() += 1;
        Ok(self.key.lock().unwrap().clone())
    }
    fn send(&self, request: &Request, timeout: Duration, key: Option<&str>) -> Result<Response> {
        let presented = self.key.lock().unwrap().clone();
        if presented.as_deref() != key {
            return Err(Error::PinMismatch {
                seen: presented.unwrap_or_default(),
                pinned: key.unwrap_or_default().to_owned(),
            });
        }
        self.sent_over.lock().unwrap().push(key.map(str::to_owned));
        self.peer.send(request, timeout)
    }
}

/// An asker that answers `choice` and counts the questions.
struct User {
    choice: PeerChoice,
    asked: Mutex<Vec<PeerQuestion>>,
}

impl User {
    fn new(choice: PeerChoice) -> Self {
        Self {
            choice,
            asked: Mutex::default(),
        }
    }
}

impl PeerAsker for User {
    fn ask(&self, question: &PeerQuestion) -> PeerChoice {
        self.asked.lock().unwrap().push(question.clone());
        self.choice
    }
}

/// A user who gives no answer.
struct Silent;
impl PeerAsker for Silent {
    fn ask(&self, _: &PeerQuestion) -> PeerChoice {
        PeerChoice::default()
    }
}

struct Zero;
impl Entropy for Zero {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.fill(0);
    }
}

/// A body that gives `good` bytes, then fails as a cut connection does.
struct Cut(Cursor<Vec<u8>>);
impl Read for Cut {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buffer)? {
            0 => Err(io::Error::new(io::ErrorKind::ConnectionReset, "cut")),
            n => Ok(n),
        }
    }
}

fn answer(status: u16, headers: &[(&str, &str)], body: Box<dyn Read + Send>) -> Result<Response> {
    let mut h = Headers::new();
    for (k, v) in headers {
        h.set(k, *v);
    }
    Ok(Response {
        status,
        headers: h,
        spki: None,
        body,
    })
}

fn bytes(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Result<Response> {
    answer(status, headers, Box::new(Cursor::new(body.to_vec())))
}

fn grant_key() -> DeviceKey {
    DeviceKey::from_seed([7; 32])
}

fn handshake(key: &DeviceKey, lifetime: i64) -> Value {
    let path = format!(
        "{}/../spec/examples/v1/handshake.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut hello: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    hello["peers"] = json!({"key": key.public_key_base64(), "grant_lifetime": lifetime});
    hello
}

struct World {
    sha: String,
    body: &'static [u8],
    server: Fake,
    peer: Fake,
    lan: Lan,
    pins: MemoryPeerPins,
    mirror: Fake,
}

/// A server with a grant for `body`, a peer and a mirror made by the test.
fn world(
    body: &'static [u8],
    grant: impl Fn(&str) -> Option<Value> + Send + Sync + 'static,
    peer: impl Fn(&Request, usize) -> Result<Response> + Send + Sync + 'static,
    mirror: impl Fn(&Request, usize) -> Result<Response> + Send + Sync + 'static,
) -> World {
    let sha = sha256_hex(body);
    let key = grant_key();
    let server = Fake::new(move |request, _| {
        let path = request.url.strip_prefix(URL).unwrap();
        if path == "/.well-known/lantern" {
            return bytes(
                200,
                &[("Content-Type", "application/json")],
                handshake(&key, 600).to_string().as_bytes(),
            );
        }
        if let Some(wanted) = path.strip_prefix("/api/lantern/v1/grants/sha256/") {
            return match grant(wanted) {
                Some(doc) => bytes(
                    200,
                    &[("Content-Type", "application/json")],
                    doc.to_string().as_bytes(),
                ),
                None => bytes(
                    404,
                    &[("Content-Type", "application/problem+json")],
                    br#"{"status":404,"code":"not_found"}"#,
                ),
            };
        }
        assert_eq!(path, "/files/x", "{path}");
        bytes(200, &[("Content-Type", "application/octet-stream")], body)
    });
    let peer = Fake::new(peer);
    // The peers of these tests speak plain HTTP, which their user let the client use.
    let pins = MemoryPeerPins::new();
    pins.set("0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3", PeerPin::Plain);
    World {
        sha,
        body,
        server,
        lan: Lan {
            peer: peer.clone(),
            key: Arc::default(),
            sent_over: Arc::default(),
            probes: Arc::default(),
        },
        peer,
        pins,
        mirror: Fake::new(mirror),
    }
}

fn grant_doc(sha: &str, size: i64, exp: i64) -> Value {
    json!({
        "schema": 1,
        "sha256": sha,
        "size": size,
        "grant": sign_grant(&grant_key(), UID, sha, size, exp).unwrap(),
        "expires": "2026-10-30T09:40:00Z",
    })
}

fn client(world: &World) -> Client<Fake> {
    let mut options = ClientOptions::new(Arc::new(Zero));
    options.clock = Arc::new(|| NOW);
    let mut client = Client::new(URL, world.server.clone(), options).unwrap();
    client
        .set_token(Some("et_secret"), Some(DeviceKey::from_seed([1; 32])))
        .unwrap();
    client
}

fn the_peer() -> Vec<Peer> {
    vec![read_peer_reply(PEER_REPLY.as_bytes(), "192.168.1.30".parse().unwrap()).unwrap()]
}

fn mirrors(urls: &[&str]) -> Vec<Mirror> {
    urls.iter().map(|u| mirror(u)).collect()
}

fn expected(world: &World) -> Expected<'_> {
    Expected {
        sha256: &world.sha,
        size: world.body.len() as u64,
    }
}

fn nothing_of_the_servers(request: &Request) {
    for name in [
        "Authorization",
        "Signature",
        "Signature-Input",
        "Content-Digest",
        "Cookie",
    ] {
        assert!(
            !request.headers.contains(name),
            "{name} went to {}",
            request.url
        );
    }
}

const BODY: &[u8] = b"the quick brown fox jumps over the lazy dog";

fn serving(request: &Request) -> Result<Response> {
    match request.headers.get("Range") {
        Some(range) => {
            let from: usize = range
                .strip_prefix("bytes=")
                .and_then(|r| r.strip_suffix('-'))
                .unwrap()
                .parse()
                .unwrap();
            bytes(
                206,
                &[(
                    "Content-Range",
                    &format!("bytes {from}-{}/{}", BODY.len() - 1, BODY.len()),
                )],
                &BODY[from..],
            )
        }
        None => bytes(200, &[], BODY),
    }
}

#[test]
fn a_file_comes_from_a_peer_with_a_grant_and_nothing_else() {
    let sha = sha256_hex(BODY);
    let doc = grant_doc(&sha, BODY.len() as i64, 1500);
    let w = world(
        BODY,
        move |wanted| (wanted == sha256_hex(BODY)).then(|| doc.clone()),
        |request, _| serving(request),
        |_, _| panic!("a mirror was asked"),
    );
    let mut client = client(&w);
    let peers = the_peer();
    let mut sink = MemorySink::new();
    let sources = Sources::new()
        .with_peers(&peers, &w.lan, &w.pins)
        .with_mirrors(&w.mirror);
    let got = client
        .download_via(
            "/files/x",
            &mirrors(&["https://mirror.example.org/x"]),
            expected(&w),
            &mut sink,
            &sources,
        )
        .unwrap();
    assert_eq!(got, Source::Peer);
    assert_eq!(sink.bytes(), BODY);
    assert!(sink.committed());
    let sent = w.peer.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].url,
        format!(
            "http://192.168.1.30:47116/lantern/v1/blobs/sha256/{}",
            w.sha
        )
    );
    nothing_of_the_servers(&sent[0]);
    assert!(sent[0].headers.get("Lantern-Grant").unwrap().contains('.'));
    assert!(
        !w.server
            .requests()
            .iter()
            .any(|r| r.url.ends_with("/files/x")),
        "the server was not asked for the file"
    );
}

/// The mirrors a grant names, all lost.
struct Lost(Fake);

impl SourceTransport for Lost {
    fn send(&self, request: &Request, timeout: Duration, _: Option<&str>) -> Result<Response> {
        self.0.send(request, timeout)
    }
}

#[test]
// SPEC.md § 19.7: after the sources of the grant come the peers, then the public mirrors.
fn the_sources_of_a_grant_come_before_peers_and_mirrors() {
    let ranged = |request: &Request| {
        let asked = request.headers.get("Range").unwrap();
        assert_eq!(asked, format!("bytes=0-{}", BODY.len() - 1));
        bytes(200, &[], BODY)
    };
    for (peer_has_it, from) in [(true, Source::Peer), (false, Source::Mirror)] {
        let sha = sha256_hex(BODY);
        let mut doc = grant_doc(&sha, BODY.len() as i64, 1500);
        doc["sources"] = json!([{"url": "https://north.example.org/x"}]);
        let w = world(
            BODY,
            move |wanted| (wanted == sha256_hex(BODY)).then(|| doc.clone()),
            move |request, _| {
                if peer_has_it {
                    ranged(request)
                } else {
                    bytes(404, &[], b"")
                }
            },
            move |request, _| ranged(request),
        );
        let lost = Lost(Fake::new(|_, _| bytes(404, &[], b"")));
        let (peers, memory) = (the_peer(), MirrorMemory::new());
        let sources = Sources::new()
            .with_peers(&peers, &w.lan, &w.pins)
            .with_mirrors(&w.mirror)
            .with_grant_sources(&lost, &memory);
        let mut sink = MemorySink::new();
        let got = client(&w)
            .download_via(
                "/files/x",
                &mirrors(&["https://mirror.example.org/x"]),
                expected(&w),
                &mut sink,
                &sources,
            )
            .unwrap();
        assert_eq!((got, sink.bytes()), (from, BODY));
        assert_eq!((lost.0.requests().len(), w.peer.requests().len()), (1, 1));
        for sent in w.mirror.requests() {
            nothing_of_the_servers(&sent);
            assert!(!sent.headers.contains("Lantern-Grant"));
        }
    }
}

#[test]
fn a_peer_at_a_public_address_is_sent_no_grant() {
    // The hostile server's `public-peer`: a peer found at 203.0.113.9 with `tls=1` is on no LAN.
    let sha = sha256_hex(BODY);
    let doc = grant_doc(&sha, BODY.len() as i64, 1500);
    let w = world(
        BODY,
        move |wanted| (wanted == sha256_hex(BODY)).then(|| doc.clone()),
        |_, _| panic!("a peer at a public address was asked"),
        |_, _| panic!("a mirror was asked"),
    );
    let mut client = client(&w);
    let reply = PEER_REPLY.replace("\"tls\":false", "\"tls\":true");
    let peers = vec![read_peer_reply(reply.as_bytes(), "203.0.113.9".parse().unwrap()).unwrap()];
    assert!(peers[0].tls && peers[0].url.starts_with("https://203.0.113.9:"));
    let mut sink = MemorySink::new();
    let sources = Sources::new().with_peers(&peers, &w.lan, &w.pins);
    let got = client
        .download_via("/files/x", &[], expected(&w), &mut sink, &sources)
        .unwrap();
    assert_eq!(got, Source::Server);
    assert!(w.peer.requests().is_empty());
}

#[test]
fn a_source_whose_bytes_fail_the_check_is_passed_by() {
    let sha = sha256_hex(BODY);
    let doc = grant_doc(&sha, BODY.len() as i64, 1500);
    let w = world(
        BODY,
        move |_| Some(doc.clone()),
        |_, _| bytes(200, &[], b"the quick brown fox jumps over the lazy cat"),
        |request, n| match n {
            0 => bytes(200, &[], &BODY[..BODY.len() - 1]), // short
            _ => serving(request),
        },
    );
    let mut client = client(&w);
    let peers = the_peer();
    let mut sink = MemorySink::new();
    let sources = Sources::new()
        .with_peers(&peers, &w.lan, &w.pins)
        .with_mirrors(&w.mirror);
    let got = client
        .download_via(
            "/files/x",
            &mirrors(&["https://m1.example.org/x", "https://m2.example.org/x"]),
            expected(&w),
            &mut sink,
            &sources,
        )
        .unwrap();
    assert_eq!(got, Source::Mirror);
    assert_eq!(sink.bytes(), BODY);
    let asked: Vec<String> = w.mirror.requests().iter().map(|r| r.url.clone()).collect();
    assert_eq!(
        asked,
        ["https://m1.example.org/x", "https://m2.example.org/x"]
    );
    for request in w.mirror.requests() {
        nothing_of_the_servers(&request);
        assert!(
            !request.headers.contains("Lantern-Grant"),
            "a mirror gets no grant"
        );
    }
}

#[test]
fn a_copy_a_source_left_half_done_is_resumed_from_the_next_one() {
    let sha = sha256_hex(BODY);
    let doc = grant_doc(&sha, BODY.len() as i64, 1500);
    let w = world(
        BODY,
        move |_| Some(doc.clone()),
        |_, _| answer(200, &[], Box::new(Cut(Cursor::new(BODY[..12].to_vec())))),
        |request, _| serving(request),
    );
    let mut client = client(&w);
    let peers = the_peer();
    let mut sink = MemorySink::new();
    let sources = Sources::new()
        .with_peers(&peers, &w.lan, &w.pins)
        .with_mirrors(&w.mirror);
    let got = client
        .download_via(
            "/files/x",
            &mirrors(&["https://m.example.org/x"]),
            expected(&w),
            &mut sink,
            &sources,
        )
        .unwrap();
    assert_eq!(got, Source::Mirror);
    assert_eq!(sink.bytes(), BODY);
    assert_eq!(
        w.mirror.requests()[0].headers.get("Range"),
        Some("bytes=12-")
    );
}

#[test]
fn what_a_client_may_not_read_is_never_asked_and_the_server_gives_the_file() {
    let w = world(
        BODY,
        |_| None, // no grant: the server would not serve this file to a peer
        |_, _| panic!("a peer was asked without a grant"),
        |_, _| bytes(500, &[], b""),
    );
    let mut client = client(&w);
    let peers = the_peer();
    let mut sink = MemorySink::new();
    let sources = Sources::new()
        .with_peers(&peers, &w.lan, &w.pins)
        .with_mirrors(&w.mirror);
    let got = client
        .download_via(
            "/files/x",
            &mirrors(&[
                "http://8.8.8.8/x",
                "ftp://192.168.1.2/x",
                "https://user:pw@m.example.org/x",
                "https://m.example.org/x", // asked, and it fails
            ]),
            expected(&w),
            &mut sink,
            &sources,
        )
        .unwrap();
    assert_eq!(got, Source::Server);
    assert_eq!(sink.bytes(), BODY);
    let asked: Vec<String> = w.mirror.requests().iter().map(|r| r.url.clone()).collect();
    assert_eq!(asked, ["https://m.example.org/x"]);
    // The server's own file is asked with its credentials, as ever.
    let file = w
        .server
        .requests()
        .into_iter()
        .find(|r| r.url.ends_with("/files/x"))
        .unwrap();
    assert!(file.headers.contains("Authorization"));
}

#[test]
fn a_redirect_from_a_source_is_not_followed() {
    let sha = sha256_hex(BODY);
    let doc = grant_doc(&sha, BODY.len() as i64, 1500);
    let w = world(
        BODY,
        move |_| Some(doc.clone()),
        |_, _| bytes(302, &[("Location", "https://evil.example.org/x")], b""),
        |_, _| bytes(307, &[("Location", "http://192.168.1.1/x")], b""),
    );
    let mut client = client(&w);
    let peers = the_peer();
    let mut sink = MemorySink::new();
    let sources = Sources::new()
        .with_peers(&peers, &w.lan, &w.pins)
        .with_mirrors(&w.mirror);
    let got = client
        .download_via(
            "/files/x",
            &mirrors(&["https://m.example.org/x"]),
            expected(&w),
            &mut sink,
            &sources,
        )
        .unwrap();
    assert_eq!(got, Source::Server);
    assert_eq!(w.peer.requests().len(), 1);
    assert_eq!(w.mirror.requests().len(), 1);
}

#[test]
fn no_source_means_the_server() {
    let w = world(BODY, |_| None, |_, _| panic!(), |_, _| panic!());
    let mut client = client(&w);
    let mut sink = MemorySink::new();
    let got = client
        .download_via(
            "/files/x",
            &mirrors(&["https://m.example.org/x"]),
            expected(&w),
            &mut sink,
            &Sources::new(),
        )
        .unwrap();
    assert_eq!(got, Source::Server);
    assert!(
        !w.server
            .requests()
            .iter()
            .any(|r| r.url.contains("/grants/")),
        "no grant is asked when no peer is to be tried"
    );
}

#[test]
fn a_server_that_cannot_be_trusted_with_the_file_still_fails_the_check() {
    // The server's own bytes are checked too: a source never makes it laxer.
    let w = world(BODY, |_| None, |_, _| panic!(), |_, _| panic!());
    let mut client = client(&w);
    let mut sink = MemorySink::new();
    let wrong = "0".repeat(64);
    let err = client
        .download_via(
            "/files/x",
            &[],
            Expected {
                sha256: &wrong,
                size: BODY.len() as u64,
            },
            &mut sink,
            &Sources::new(),
        )
        .unwrap_err();
    assert!(matches!(err, Error::Integrity(_)), "{err:?}");
    assert!(sink.bytes().is_empty());
}

#[test]
fn a_grant_is_checked_before_it_is_given() {
    let sha = sha256_hex(BODY);
    let size = BODY.len() as i64;
    let other = "ab".repeat(32);
    let cases: Vec<(&str, Value)> = vec![
        ("fine", grant_doc(&sha, size, 1500)),
        ("expired", grant_doc(&sha, size, 900)),
        (
            "of another key",
            json!({"schema": 1, "sha256": sha, "size": size, "expires": "x",
                "grant": sign_grant(&DeviceKey::from_seed([8; 32]), UID, &sha, size, 1500).unwrap()}),
        ),
        (
            "of another server",
            json!({"schema": 1, "sha256": sha, "size": size, "expires": "x",
                "grant": sign_grant(&grant_key(), "another", &sha, size, 1500).unwrap()}),
        ),
        ("another file", {
            let mut d = grant_doc(&other, size, 1500);
            d["sha256"] = json!(sha);
            d
        }),
        ("another size", {
            let mut d = grant_doc(&sha, size, 1500);
            d["size"] = json!(size + 1);
            d
        }),
        ("living too long", grant_doc(&sha, size, 5000)),
    ];
    for (name, doc) in cases {
        let w = world(
            BODY,
            move |_| Some(doc.clone()),
            |_, _| panic!(),
            |_, _| panic!(),
        );
        let result = client(&w).grant(&sha);
        if name == "fine" {
            assert_eq!(result.unwrap().sha256, sha);
        } else {
            assert!(
                matches!(result, Err(Error::UnexpectedResponse { .. })),
                "{name}: {result:?}"
            );
        }
    }
    // A file the server would not serve is a plain 404.
    let w = world(BODY, |_| None, |_, _| panic!(), |_, _| panic!());
    match client(&w).grant(&sha) {
        Err(Error::Problem(p)) => assert_eq!(p.kind, ProblemKind::NotFound),
        other => panic!("{other:?}"),
    }
    assert!(client(&w).grant("ABC").is_err());
}

#[test]
fn a_grant_that_is_wrong_is_no_reason_to_ask_a_peer() {
    let sha = sha256_hex(BODY);
    // A grant of another size than the document's: the peers are passed by.
    let doc = grant_doc(&sha, BODY.len() as i64 + 5, 1500);
    let w = world(
        BODY,
        move |_| Some(doc.clone()),
        |_, _| panic!("a peer was asked with a grant that does not hold"),
        |_, _| panic!(),
    );
    let mut client = client(&w);
    let peers = the_peer();
    let mut sink = MemorySink::new();
    let got = client
        .download_via(
            "/files/x",
            &[],
            expected(&w),
            &mut sink,
            &Sources::new().with_peers(&peers, &w.lan, &w.pins),
        )
        .unwrap();
    assert_eq!(got, Source::Server);
}

#[test]
fn peers_are_found_and_kept_for_a_server() {
    use lantern_protocol::discovery::{Datagram, PEERS_REQUEST, PeerFinder, UdpDatagram};
    use std::net::{Ipv4Addr, SocketAddr};

    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let responder = UdpDatagram::bind(SocketAddr::new(loopback, 0)).unwrap();
    let target = responder.local_addr().unwrap();
    let asker = UdpDatagram::bind(SocketAddr::new(loopback, 0)).unwrap();
    let asker_at = asker.local_addr().unwrap();
    let other = PEER_REPLY
        .replace(
            "\"0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3\"",
            "\"5e9a3c70-81d4-4f26-b7a5-3c0e9d12a8f4\"",
        )
        .replace(UID, "another-server");
    let server = r#"{"schema":1,"lantern":"server","uid":"u","name":"n","base":"/api","port":8443,"versions":[1]}"#;
    let helper = std::thread::spawn(move || {
        let mut buffer = [0u8; 1500];
        let (n, _) = responder
            .recv_from(&mut buffer, Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..n], PEERS_REQUEST);
        for reply in [server, PEER_REPLY, PEER_REPLY, other.as_str()] {
            responder.send_to(reply.as_bytes(), asker_at).unwrap();
        }
    });
    let peers = discover_peers(&asker, &[target], Duration::from_millis(500)).unwrap();
    helper.join().unwrap();
    assert_eq!(
        peers.len(),
        2,
        "a server's reply and a repeated one are left out"
    );
    let of = peers_of(&peers, UID);
    assert_eq!(of.len(), 1);
    assert_eq!(
        of[0].uid.as_deref(),
        Some("0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3")
    );
    assert_eq!(of[0].slots, 2);
    assert_eq!(of[0].name, "Lea's Switch");

    // A search at most once a minute (L-19.5-2).
    let clock = Arc::new(Mutex::new(Duration::ZERO));
    let searches = Arc::new(Mutex::new(0usize));
    let (c, s, found) = (clock.clone(), searches.clone(), peers.clone());
    let mut finder = PeerFinder::with_clock(
        move || {
            *s.lock().unwrap() += 1;
            Ok(found.clone())
        },
        Duration::from_secs(60),
        move || *c.lock().unwrap(),
    );
    assert_eq!(finder.peers(UID).unwrap().len(), 1);
    *clock.lock().unwrap() = Duration::from_secs(59);
    assert_eq!(finder.peers(UID).unwrap().len(), 1);
    assert_eq!(*searches.lock().unwrap(), 1);
    *clock.lock().unwrap() = Duration::from_secs(60);
    finder.peers("another-server").unwrap();
    assert_eq!(*searches.lock().unwrap(), 2);
}

// A peer's connection (SPEC.md § 19.6).

const A: &str = "79315e024cf7f6e0f2553884fd098ac59df2e2a72f139d8e03b6ee62a2d13fd0";
const B: &str = "6e0867eabff3e70661c74d0ef1d5946514a977724f33429bf4b6c704766fd71a";

fn tls_peer(spki: Option<&str>) -> Vec<Peer> {
    let mut reply: Value = serde_json::from_str(PEER_REPLY).unwrap();
    reply["tls"] = json!(true);
    if let Some(spki) = spki {
        reply["spki"] = json!(spki);
    }
    vec![
        read_peer_reply(
            reply.to_string().as_bytes(),
            "192.168.1.30".parse().unwrap(),
        )
        .unwrap(),
    ]
}

/// A world whose peer holds `BODY`, a fresh store of pins and `key` as the
/// certificate its connections present.
fn pinned_world(key: Option<&str>, pin: Option<PeerPin>) -> World {
    let sha = sha256_hex(BODY);
    let doc = grant_doc(&sha, BODY.len() as i64, 1500);
    let w = world(
        BODY,
        move |wanted| (wanted == sha256_hex(BODY)).then(|| doc.clone()),
        |request, _| serving(request),
        |_, _| panic!("a mirror was asked"),
    );
    w.pins.forget("0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3");
    if let Some(pin) = pin {
        w.pins.set("0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3", pin);
    }
    *w.lan.key.lock().unwrap() = key.map(str::to_owned);
    w
}

fn fetch(w: &World, peers: &[Peer], asker: Option<&User>) -> Source {
    let mut client = client(w);
    let mut sink = MemorySink::new();
    let mut sources = Sources::new().with_peers(peers, &w.lan, &w.pins);
    if let Some(asker) = asker {
        sources = sources.with_peer_asker(asker);
    }
    let got = client
        .download_via("/files/x", &[], expected(w), &mut sink, &sources)
        .unwrap();
    if got == Source::Peer {
        assert_eq!(sink.bytes(), BODY);
    }
    got
}

#[test]
// L-19.6-1 L-19.6-6: first sight pins by uid; the next time it is known.
fn a_peer_seen_for_the_first_time_is_pinned_and_used_without_asking() {
    let w = pinned_world(Some(A), None);
    let user = User::new(PeerChoice::Refuse);
    assert_eq!(fetch(&w, &tls_peer(Some(A)), Some(&user)), Source::Peer);
    assert!(user.asked.lock().unwrap().is_empty());
    assert_eq!(
        w.pins.get("0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3"),
        Some(PeerPin::Tls(A.to_owned()))
    );
    assert_eq!(*w.lan.sent_over.lock().unwrap(), vec![Some(A.to_owned())]);
    // The next time it is known, and still not asked.
    assert_eq!(fetch(&w, &tls_peer(None), Some(&user)), Source::Peer);
    assert!(user.asked.lock().unwrap().is_empty());
}

#[test]
// L-19.6-1 L-19.6-5: a state that asks sends no grant until the user chose; with no one to ask, refuse.
fn a_peer_that_asks_is_refused_with_no_one_to_ask_and_is_sent_nothing() {
    for (name, key, pin, peers) in [
        ("older peer", Some(A), None, tls_peer(None)),
        ("not the announced one", Some(B), None, tls_peer(Some(A))),
        (
            "changed",
            Some(B),
            Some(PeerPin::Tls(A.to_owned())),
            tls_peer(Some(B)),
        ),
        (
            "downgraded",
            None,
            Some(PeerPin::Tls(A.to_owned())),
            the_peer(),
        ),
        ("unprotected", None, None, the_peer()),
    ] {
        let w = pinned_world(key, pin.clone());
        assert_eq!(fetch(&w, &peers, None), Source::Server, "{name}");
        assert!(w.peer.requests().is_empty(), "{name}: a grant was sent");
        assert_eq!(
            w.pins.get("0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3"),
            pin,
            "{name}: nothing is kept"
        );
        // The user, asked, who gives no answer: the same.
        let mut client = client(&w);
        let mut sink = MemorySink::new();
        let sources = Sources::new()
            .with_peers(&peers, &w.lan, &w.pins)
            .with_peer_asker(&Silent);
        let got = client
            .download_via("/files/x", &[], expected(&w), &mut sink, &sources)
            .unwrap();
        assert_eq!(got, Source::Server, "{name}");
        assert!(w.peer.requests().is_empty(), "{name}");
    }
}

#[test]
// L-19.6-3 L-19.6-4: the user is told what is wrong; trust once keeps nothing.
fn the_user_is_told_what_is_wrong_and_trust_once_keeps_nothing() {
    let w = pinned_world(Some(B), Some(PeerPin::Tls(A.to_owned())));
    let user = User::new(PeerChoice::TrustOnce);
    assert_eq!(fetch(&w, &tls_peer(Some(B)), Some(&user)), Source::Peer);
    let asked = user.asked.lock().unwrap();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].state, PeerState::Changed);
    assert!(
        asked[0].reason.contains("certificate"),
        "{}",
        asked[0].reason
    );
    assert_eq!(
        asked[0].short,
        lantern_protocol::spki::short(B),
        "the short form is shown to compare"
    );
    assert_eq!(
        w.pins.get("0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3"),
        Some(PeerPin::Tls(A.to_owned()))
    );
    assert_eq!(*w.lan.sent_over.lock().unwrap(), vec![Some(B.to_owned())]);
}

#[test]
// L-19.6-4: pin replaces any former pin, refuse is the default and goes to the server.
fn pin_replaces_the_former_pin_and_refuse_goes_to_the_server() {
    let w = pinned_world(Some(B), Some(PeerPin::Tls(A.to_owned())));
    let user = User::new(PeerChoice::Pin);
    assert_eq!(fetch(&w, &tls_peer(Some(B)), Some(&user)), Source::Peer);
    assert_eq!(
        w.pins.get("0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3"),
        Some(PeerPin::Tls(B.to_owned()))
    );

    let w = pinned_world(None, None);
    let user = User::new(PeerChoice::Pin);
    assert_eq!(fetch(&w, &the_peer(), Some(&user)), Source::Peer);
    assert_eq!(
        w.pins.get("0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3"),
        Some(PeerPin::Plain)
    );
    assert_eq!(user.asked.lock().unwrap()[0].state, PeerState::Unprotected);

    let w = pinned_world(None, None);
    let user = User::new(PeerChoice::Refuse);
    assert_eq!(fetch(&w, &the_peer(), Some(&user)), Source::Server);
    assert_eq!(user.asked.lock().unwrap().len(), 1);
    assert!(w.peer.requests().is_empty());
    assert_eq!(w.pins.get("0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3"), None);
}

#[test]
// L-19.6-6 L-19.6-7: a pin is of a uid; forgetting puts the peer back in first sight.
fn a_pin_belongs_to_a_uid_not_to_an_address() {
    // Another uid at the same address has no pin: it is a first sight, not a change.
    let w = pinned_world(Some(B), Some(PeerPin::Tls(A.to_owned())));
    let mut other = tls_peer(Some(B));
    other[0].uid = Some("5e9a3c70-81d4-4f26-b7a5-3c0e9d12a8f4".to_owned());
    let user = User::new(PeerChoice::Refuse);
    assert_eq!(fetch(&w, &other, Some(&user)), Source::Peer);
    assert!(user.asked.lock().unwrap().is_empty());
    assert_eq!(
        w.pins.get("5e9a3c70-81d4-4f26-b7a5-3c0e9d12a8f4"),
        Some(PeerPin::Tls(B.to_owned()))
    );
    assert_eq!(
        w.pins.get("0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3"),
        Some(PeerPin::Tls(A.to_owned()))
    );
    // Forgetting puts the peer back in first sight.
    w.pins.forget("0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3");
    assert_eq!(w.pins.list().len(), 1);
}

// L-19.5-6, L-19.6-10: a peer with no uid has no pin: the user is asked, with two choices,
// whatever the pin table says, and nothing is kept.
#[test]
fn a_peer_with_no_uid_asks_and_nothing_is_kept_for_it() {
    // The certificate is the announced one, and a pin exists for the uid the peer would have.
    let w = pinned_world(Some(A), Some(PeerPin::Tls(A.to_owned())));
    let mut peers = tls_peer(Some(A));
    peers[0].uid = None;
    // Nobody to ask: refused, the file comes from the server.
    assert_eq!(fetch(&w, &peers, None), Source::Server);
    // Trust once: used, nothing kept (the pin of the uid it does not give is not read either).
    let once = User::new(PeerChoice::TrustOnce);
    assert_eq!(fetch(&w, &peers, Some(&once)), Source::Peer);
    let asked = once.asked.lock().unwrap();
    assert_eq!((asked.len(), asked[0].state), (1, PeerState::Unpinnable));
    assert_eq!(asked[0].uid, None);
    drop(asked);
    // "Pin" is not on offer: it is a refusal.
    let pin = User::new(PeerChoice::Pin);
    assert_eq!(fetch(&w, &peers, Some(&pin)), Source::Server);
    assert_eq!(w.pins.list().len(), 1, "the one pin was there before");
    // A fresh store keeps nothing.
    let w = pinned_world(Some(A), None);
    assert_eq!(fetch(&w, &peers, Some(&once)), Source::Peer);
    assert!(w.pins.list().is_empty());
}

#[test]
fn a_plain_peer_with_no_uid_is_unprotected_and_asks() {
    let w = pinned_world(None, Some(PeerPin::Plain));
    let mut peers =
        vec![read_peer_reply(PEER_REPLY.as_bytes(), "192.168.1.30".parse().unwrap()).unwrap()];
    peers[0].uid = None;
    let user = User::new(PeerChoice::Refuse);
    assert_eq!(fetch(&w, &peers, Some(&user)), Source::Server);
    assert_eq!(user.asked.lock().unwrap()[0].state, PeerState::Unprotected);
}

// L-19.5-5: the uid is the record's or a reply's; the instance name is a label.
#[test]
fn a_peers_uid_comes_from_its_record_or_its_reply_never_its_name() {
    use lantern_protocol::discovery::{peer_from_txt, peer_from_txt_reply};
    let lan: IpAddr = "192.168.1.30".parse().unwrap();
    let record = |uid: Option<&str>| {
        let mut m: HashMap<String, String> = [
            ("servers", ""),
            ("path", "/lantern"),
            ("v", "1"),
            ("tls", "0"),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
        if let Some(uid) = uid {
            m.insert("uid".to_owned(), uid.to_owned());
        }
        m
    };
    let uid = "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3";
    let other = "5e9a3c70-81d4-4f26-b7a5-3c0e9d12a8f4";
    // An instance named like a uid, with no uid in its record: no uid.
    assert_eq!(peer_from_txt(lan, 1, &record(None), uid).unwrap().uid, None);
    assert_eq!(
        peer_from_txt(lan, 1, &record(Some(uid)), "Lea")
            .unwrap()
            .uid
            .as_deref(),
        Some(uid)
    );
    assert_eq!(
        peer_from_txt(lan, 1, &record(Some("lea-switch")), "Lea")
            .unwrap()
            .uid,
        None
    );
    // Upper case is not the form of a uid.
    assert_eq!(
        peer_from_txt(lan, 1, &record(Some(&uid.to_uppercase())), "Lea")
            .unwrap()
            .uid,
        None
    );
    let with = |txt: Option<&str>, reply: Option<&str>| {
        peer_from_txt_reply(lan, None, 1, &record(txt), "Lea", reply)
            .unwrap()
            .uid
    };
    assert_eq!(with(None, Some(other)).as_deref(), Some(other));
    assert_eq!(with(Some(uid), Some(uid)).as_deref(), Some(uid));
    assert_eq!(with(Some(uid), Some(other)), None);
    assert_eq!(with(None, Some("p1")), None);
}

// A reply whose uid is not a UUID is no peer's.
#[test]
fn a_peers_reply_with_a_uid_that_is_not_a_uuid_is_passed_by() {
    let lan: IpAddr = "192.168.1.30".parse().unwrap();
    let uid = "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3";
    for (case, bad) in ["p1", "", &uid.to_uppercase(), &uid[..35]]
        .into_iter()
        .enumerate()
    {
        let doc = PEER_REPLY.replace(uid, bad);
        assert!(
            read_peer_reply(doc.as_bytes(), lan).is_none(),
            "case {case}"
        );
    }
    assert!(read_peer_reply(PEER_REPLY.as_bytes(), lan).is_some());
}

// L-6.1-8 L-6.1-9: an app that asks for a newer system is said before anything is read, and
// refused only when its version is exact.
mod min_system {
    use super::*;
    use lantern_protocol::generated::models::{App, MinSystem};
    use lantern_protocol::system::{DeviceSystem, SystemCheck, SystemDecision, SystemNotice};

    fn app(world: &World, min: Option<(&str, bool)>) -> App {
        let mut app: App = serde_json::from_value(json!({
            "id": "a_sys", "platform": "switch", "title_id": "0100ABCD00010000",
            "app_id": "0100ABCD00010000", "type": "base", "version_code": 0,
            "size": world.body.len(), "format": "nsp", "sha256": world.sha, "file": "/files/x"
        }))
        .unwrap();
        app.min_system = min.map(|(version, exact)| {
            serde_json::from_value::<MinSystem>(json!({"version": version, "exact": exact}))
                .unwrap()
        });
        app
    }

    struct Notice {
        go: bool,
        told: Mutex<Vec<SystemCheck>>,
    }
    impl SystemNotice for Notice {
        fn go_on(&self, check: &SystemCheck) -> bool {
            self.told.lock().unwrap().push(check.clone());
            self.go
        }
    }

    fn world_of_the_file() -> World {
        pinned_world(None, None)
    }

    #[test]
    fn an_exact_version_is_refused_before_a_byte_is_read() {
        let w = world_of_the_file();
        let app = app(&w, Some(("18.1.0", true)));
        let device = DeviceSystem::new("17.0.2");
        let mut sink = MemorySink::new();
        let err = client(&w)
            .download_app_for(&app, &mut sink, &device)
            .unwrap_err();
        assert_eq!(
            err,
            Error::SystemTooOld("system 18.1.0 or later; this device has 17.0.2".to_owned())
        );
        let sources = Sources::new().with_system(device);
        let err = client(&w)
            .download_app_via(&app, &mut sink, &sources)
            .unwrap_err();
        assert!(matches!(err, Error::SystemTooOld(_)));
        assert!(
            w.server.requests().is_empty(),
            "nothing was asked of anyone"
        );
    }

    #[test]
    fn a_floor_is_said_and_goes_on_and_the_user_may_stop() {
        let w = world_of_the_file();
        let app = app(&w, Some(("18.1.0", false)));
        let says = Notice {
            go: true,
            told: Mutex::default(),
        };
        let device = DeviceSystem::new("17.0.2").with_notice(&says);
        let mut sink = MemorySink::new();
        client(&w)
            .download_app_for(&app, &mut sink, &device)
            .unwrap();
        assert_eq!(sink.bytes(), BODY);
        assert_eq!(says.told.lock().unwrap()[0].decision, SystemDecision::Warn);
        // Without a notice a floor goes on too.
        let mut sink = MemorySink::new();
        client(&w)
            .download_app_for(&app, &mut sink, &DeviceSystem::new("17.0.2"))
            .unwrap();
        // The user stops it.
        let stop = Notice {
            go: false,
            told: Mutex::default(),
        };
        let mut sink = MemorySink::new();
        let err = client(&w)
            .download_app_for(
                &app,
                &mut sink,
                &DeviceSystem::new("17.0.2").with_notice(&stop),
            )
            .unwrap_err();
        assert!(matches!(err, Error::SystemTooOld(_)));
        // An exact version that the user lets go on.
        let exact = self::app(&w, Some(("18.1.0", true)));
        let mut sink = MemorySink::new();
        client(&w)
            .download_app_for(
                &exact,
                &mut sink,
                &DeviceSystem::new("17.0.2").with_notice(&says),
            )
            .unwrap();
        assert_eq!(
            says.told.lock().unwrap()[1].decision,
            SystemDecision::Refusable
        );
    }

    #[test]
    fn nothing_is_said_when_the_device_meets_it_or_nothing_is_known() {
        let w = world_of_the_file();
        let says = Notice {
            go: false,
            told: Mutex::default(),
        };
        for (min, device) in [
            (None, "17.0.2"),
            (Some(("17.0.2", true)), "17.0.2"),
            (Some(("18.1.0", true)), "not dotted"),
        ] {
            let mut sink = MemorySink::new();
            client(&w)
                .download_app_for(
                    &app(&w, min),
                    &mut sink,
                    &DeviceSystem::new(device).with_notice(&says),
                )
                .unwrap();
        }
        assert!(says.told.lock().unwrap().is_empty());
    }
}
