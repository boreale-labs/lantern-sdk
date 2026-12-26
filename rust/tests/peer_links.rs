//! A link between two devices (SPEC.md § 19.8): its addresses,
//! `169.254.0.0/16`, are among a device's networks over HTTPS alone, and only
//! while the application says that its user opened one. The specification's
//! vectors, then as many refusals as acceptances, on the client. The crate has
//! no peer server: what a peer answers there is the application's.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cast_possible_wrap,
    clippy::unnecessary_wraps,
    clippy::panic
)]

use std::collections::HashSet;
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::client::{
    Client, ClientOptions, Entropy, PeerTransport, Source, SourceTransport, Sources,
};
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::discovery::read_peer_reply;
use lantern_protocol::download::{Expected, MemorySink};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::peer_trust::{
    MemoryPeerPins, PeerAsker, PeerChoice, PeerPin, PeerPins, PeerQuestion, PeerState,
};
use lantern_protocol::peers::{
    OverLink, Peer, PeerAddress, blob_url, is_link_address, is_private_address, mirror_allowed,
    near_peer, peer_address, peer_over_link, peer_url, plain_http_to_peer, sign_grant,
};
use lantern_protocol::signatures::DeviceKey;
use lantern_protocol::sources::MirrorMemory;
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

const URL: &str = "https://shelf.example.org";
const UID: &str = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14";
const NOW: f64 = 1000.0;
const BODY: &[u8] = b"the quick brown fox jumps over the lazy dog";
const A: &str = "abababababababababababababababababababababababababababababababab";
const B: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const LINK: &str = "169.254.12.34";
const HOME: &str = "192.168.1.20";
const FAR: &str = "192.0.2.10";
const P1: &str = "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b1";
const P2: &str = "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b2";
const P3: &str = "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3";
const P4: &str = "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b4";

fn vectors() -> Value {
    let path = format!(
        "{}/../spec/vectors/peer-links.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

// The addresses (vectors/peer-links.json).

#[test]
// L-19.8-1 L-19.8-2 L-19.4-6: where an address stands, and what a client does of a peer there.
fn l_19_8_the_address_of_every_vector() {
    let file = vectors();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 16);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let address = case["address"].as_str().unwrap();
        let kind = case["kind"].as_str();
        let plain = case["plain_http"].as_bool().unwrap();
        assert_eq!(
            peer_address(address).map(PeerAddress::as_str),
            kind,
            "{name}"
        );
        assert_eq!(plain_http_to_peer(address), plain, "{name}");
        assert_eq!(is_link_address(address), kind == Some("link"), "{name}");
        // A private network's address is never a link's.
        assert!(
            !(is_private_address(address) && is_link_address(address)),
            "{name}"
        );
        assert_eq!(
            peer_over_link(address, false).as_str(),
            case["over_plain_http"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            peer_over_link(address, true).as_str(),
            case["over_https"].as_str().unwrap(),
            "{name}"
        );
        let bare = address.split('%').next().unwrap();
        let host = if bare.contains(':') {
            format!("[{bare}]")
        } else {
            bare.to_owned()
        };
        let file = format!("http://{host}:47116/l/v1/blobs/sha256/{A}");
        assert_eq!(mirror_allowed(&file), plain, "{name}");
        assert_eq!(
            blob_url(&format!("http://{host}:47116/l"), A).is_ok(),
            plain,
            "{name}"
        );
        // One of a device's networks to a client: a private one, or the link
        // over HTTPS once its user opened it.
        let own = matches!(kind, Some("loopback" | "private" | "link"));
        assert_eq!(near_peer(address, true, false), plain, "{name}");
        assert_eq!(near_peer(address, true, true), own, "{name}");
        assert_eq!(near_peer(address, false, true), plain, "{name}");
        assert_eq!(near_peer(address, false, false), plain, "{name}");
    }
}

#[test]
fn the_vectors_name_every_kind() {
    let file = vectors();
    let kinds: HashSet<Option<&str>> = file["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["kind"].as_str())
        .collect();
    let all = [
        Some("loopback"),
        Some("private"),
        Some("link"),
        Some("elsewhere"),
        None,
    ];
    assert_eq!(kinds, HashSet::from(all));
    assert_eq!(peer_over_link(LINK, false), OverLink::Refuse);
    assert_eq!(peer_over_link(LINK, true), OverLink::States);
}

// The client's world: a server that gives a grant and the file, and peers.

type Handler = dyn Fn(&Request) -> Result<Response> + Send + Sync;

#[derive(Clone)]
struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    handler: Arc<Handler>,
}

impl Fake {
    fn new(handler: impl Fn(&Request) -> Result<Response> + Send + Sync + 'static) -> Self {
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
        self.seen.lock().unwrap().push(request.clone());
        (self.handler)(request)
    }
}

/// How peers are reached in these tests: a peer that speaks HTTPS presents the
/// key it announces, one that speaks plain HTTP none, and every connection is
/// kept: `probes` the peers whose key was read, `asked` the requests sent.
struct Net {
    asked: Fake,
    probes: Mutex<Vec<String>>,
}

impl Net {
    /// Peers that hold the file, but for those whose address is in `without`.
    fn new(without: &'static [&'static str]) -> Self {
        let asked = Fake::new(move |request| {
            if without.iter().any(|a| request.url.contains(a)) {
                return bytes(404, &[], b"");
            }
            match request.headers.get("Range") {
                Some(range) if range.ends_with('-') => {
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
                _ => bytes(200, &[], BODY),
            }
        });
        Self {
            asked,
            probes: Mutex::default(),
        }
    }

    /// `<scheme>://<host>:<port>` of each request sent to a peer.
    fn origins(&self) -> Vec<String> {
        let origin = |r: &Request| r.url.split('/').take(3).collect::<Vec<_>>().join("/");
        self.asked.requests().iter().map(origin).collect()
    }

    /// Whether no peer was connected to at all.
    fn untouched(&self) -> bool {
        self.probes.lock().unwrap().is_empty() && self.asked.requests().is_empty()
    }
}

impl PeerTransport for Net {
    fn presented_key(&self, peer: &Peer, _timeout: Duration) -> Result<Option<String>> {
        self.probes.lock().unwrap().push(peer.url.clone());
        Ok(peer.spki.clone().filter(|_| peer.tls))
    }
    fn send(&self, request: &Request, timeout: Duration, key: Option<&str>) -> Result<Response> {
        assert_eq!(
            request.url.starts_with("https://"),
            key.is_some(),
            "{}: a key goes with HTTPS alone",
            request.url
        );
        self.asked.send(request, timeout)
    }
}

/// The mirrors a grant names, all lost.
struct Lost(Fake);

impl SourceTransport for Lost {
    fn send(&self, request: &Request, timeout: Duration, _: Option<&str>) -> Result<Response> {
        self.0.send(request, timeout)
    }
}

/// A user who must not be asked.
struct Never;
impl PeerAsker for Never {
    fn ask(&self, question: &PeerQuestion) -> PeerChoice {
        panic!("nobody is asked about {}", question.name);
    }
}

/// A user who refuses, and whose questions are kept.
#[derive(Default)]
struct Refusing(Mutex<Vec<PeerState>>);
impl PeerAsker for Refusing {
    fn ask(&self, question: &PeerQuestion) -> PeerChoice {
        self.0.lock().unwrap().push(question.state);
        PeerChoice::Refuse
    }
}

struct Zero;
impl Entropy for Zero {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.fill(0);
    }
}

fn bytes(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Result<Response> {
    let mut h = Headers::new();
    for (k, v) in headers {
        h.set(k, *v);
    }
    Ok(Response {
        status,
        headers: h,
        spki: None,
        body: Box::new(Cursor::new(body.to_vec())),
    })
}

/// The server: its handshake, a grant for `BODY` (which names a mirror when
/// `routed`), and the file.
fn server(routed: bool) -> Fake {
    let key = DeviceKey::from_seed([7; 32]);
    let sha = sha256_hex(BODY);
    let size = BODY.len() as i64;
    let mut grant = json!({
        "schema": 1,
        "sha256": sha,
        "size": size,
        "grant": sign_grant(&key, UID, &sha, size, 1500).unwrap(),
        "expires": "2026-10-30T09:40:00Z",
    });
    if routed {
        grant["sources"] = json!([{"url": "https://north.example.org/x"}]);
    }
    let path = format!(
        "{}/../spec/examples/v1/handshake.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut hello: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    hello["peers"] = json!({"key": key.public_key_base64(), "grant_lifetime": 600});
    Fake::new(move |request| {
        let path = request.url.strip_prefix(URL).unwrap();
        let json = [("Content-Type", "application/json")];
        if path == "/.well-known/lantern" {
            return bytes(200, &json, hello.to_string().as_bytes());
        }
        if path.starts_with("/api/lantern/v1/grants/sha256/") {
            return bytes(200, &json, grant.to_string().as_bytes());
        }
        assert_eq!(path, "/files/x", "{path}");
        bytes(200, &[("Content-Type", "application/octet-stream")], BODY)
    })
}

/// A peer at `address`, as its reply says it: HTTPS with the fingerprint
/// `spki`, or plain HTTP. A reply that the client does not read from there (plain
/// HTTP outside a private network) is what another finder could still hand it.
fn peer(address: &str, uid: &str, spki: Option<&str>) -> Peer {
    let mut reply = json!({
        "schema": 1, "lantern": "peer", "uid": uid, "name": "Noor's console", "port": 47116,
        "base": "/lantern", "tls": spki.is_some(), "slots": 1, "servers": [UID],
    });
    if let Some(spki) = spki {
        reply["spki"] = json!(spki);
    }
    let reply = reply.to_string();
    if let Some(read) = read_peer_reply(reply.as_bytes(), address.parse().unwrap()) {
        return read;
    }
    assert!(spki.is_none(), "{address}: a reply over HTTPS is read");
    let mut moved = read_peer_reply(reply.as_bytes(), HOME.parse().unwrap()).unwrap();
    moved.address = address.parse().unwrap();
    moved.url = format!("http://{address}:47116/lantern");
    moved
}

/// One download with `peers`, the link open or not; `routed` reads by the
/// grant's sources first (SPEC.md § 19.7), which are lost, then the peers.
fn fetch(
    peers: &[Peer],
    net: &Net,
    pins: &MemoryPeerPins,
    asker: Option<&dyn PeerAsker>,
    link: bool,
    routed: bool,
) -> Source {
    let mut options = ClientOptions::new(Arc::new(Zero));
    options.clock = Arc::new(|| NOW);
    let mut client = Client::new(URL, server(routed), options).unwrap();
    client
        .set_token(Some("et_secret"), Some(DeviceKey::from_seed([1; 32])))
        .unwrap();
    let lost = Lost(Fake::new(|_| bytes(404, &[], b"")));
    let memory = MirrorMemory::new();
    let mut sources = Sources::new().with_peers(peers, net, pins);
    if link {
        sources = sources.with_peer_links(true);
    }
    if let Some(asker) = asker {
        sources = sources.with_peer_asker(asker);
    }
    if routed {
        sources = sources.with_grant_sources(&lost, &memory);
    }
    let sha = sha256_hex(BODY);
    let expected = Expected {
        sha256: &sha,
        size: BODY.len() as u64,
    };
    let mut sink = MemorySink::new();
    let got = client
        .download_via("/files/x", &[], expected, &mut sink, &sources)
        .unwrap();
    assert_eq!(sink.bytes(), BODY);
    got
}

// The client: closed unless the application says that its user opened a link (L-19.8-3).

#[test]
// L-19.8-3: the range is closed by default: an HTTPS peer of a link is not asked, nor connected to.
fn l_19_8_3_no_client_asks_a_link_s_peer_by_itself() {
    let found = [peer(LINK, P1, Some(A)), peer(HOME, P2, Some(A))];
    for routed in [false, true] {
        let (net, pins) = (Net::new(&[]), MemoryPeerPins::new());
        assert_eq!(
            fetch(&found, &net, &pins, Some(&Never), false, routed),
            Source::Peer
        );
        assert_eq!(net.origins(), [format!("https://{HOME}:47116")]);
        assert_eq!(*net.probes.lock().unwrap(), [found[1].url.clone()]);
        assert_eq!(pins.get(P1), None, "nothing is kept of a peer not asked");

        let (net, pins) = (Net::new(&[]), MemoryPeerPins::new());
        assert_eq!(
            fetch(&found, &net, &pins, Some(&Never), true, routed),
            Source::Peer
        );
        assert_eq!(net.origins(), [format!("https://{LINK}:47116")]);
        let sent = net.asked.requests();
        assert!(sent[0].headers.get("Lantern-Grant").unwrap().contains('.'));
    }
    // Open, then closed again: what the application said last.
    let closed = Sources::new().with_peer_links(true).with_peer_links(false);
    let (net, pins) = (Net::new(&[]), MemoryPeerPins::new());
    let link_alone = [peer(LINK, P1, Some(A))];
    let sources = closed.with_peers(&link_alone, &net, &pins);
    let mut options = ClientOptions::new(Arc::new(Zero));
    options.clock = Arc::new(|| NOW);
    let mut client = Client::new(URL, server(false), options).unwrap();
    client
        .set_token(Some("et_secret"), Some(DeviceKey::from_seed([1; 32])))
        .unwrap();
    let sha = sha256_hex(BODY);
    let expected = Expected {
        sha256: &sha,
        size: BODY.len() as u64,
    };
    let got = client
        .download_via("/files/x", &[], expected, &mut MemorySink::new(), &sources)
        .unwrap();
    assert_eq!(got, Source::Server);
    assert!(net.untouched());
}

#[test]
// L-19.8-2: open or not, plain HTTP is not spoken there; elsewhere stays out too.
fn l_19_8_2_a_plain_peer_of_a_link_is_never_asked_even_once_open() {
    let found = [
        peer(LINK, P1, None),
        peer(FAR, P3, Some(A)),
        peer("169.255.0.1", P4, Some(A)),
    ];
    for (link, routed) in [(false, false), (true, false), (false, true), (true, true)] {
        let (net, pins) = (Net::new(&[]), MemoryPeerPins::new());
        assert_eq!(
            fetch(&found, &net, &pins, Some(&Never), link, routed),
            Source::Server
        );
        assert!(net.untouched(), "link {link}, routed {routed}");
        assert!(pins.list().is_empty());
    }
}

#[test]
// L-19.8-2: refused whatever its user would answer, and nothing is kept.
fn l_19_8_2_plain_http_on_a_link_is_refused_without_a_question() {
    let plain = [peer(LINK, P1, None)];
    for (link, routed) in [(false, false), (true, false), (true, true)] {
        let (net, pins) = (Net::new(&[]), MemoryPeerPins::new());
        assert_eq!(
            fetch(&plain, &net, &pins, Some(&Never), link, routed),
            Source::Server
        );
        assert_eq!(
            fetch(&plain, &net, &pins, None, link, routed),
            Source::Server
        );
        assert!(net.untouched(), "no key is read, no request is sent");
        assert!(pins.list().is_empty());
    }
    // Its reply is not even read there, and no address of a file is made for it.
    let reply = json!({
        "schema": 1, "lantern": "peer", "uid": P1, "name": "Noor's console", "port": 47116,
        "base": "/lantern", "tls": false, "slots": 1, "servers": [UID],
    })
    .to_string();
    assert!(read_peer_reply(reply.as_bytes(), LINK.parse().unwrap()).is_none());
    assert!(read_peer_reply(reply.as_bytes(), HOME.parse().unwrap()).is_some());
    assert!(matches!(
        peer_url(LINK.parse().unwrap(), 47116, "/lantern", false),
        Err(Error::InsecureTransport(_))
    ));
    assert!(peer_url(LINK.parse().unwrap(), 47116, "/lantern", true).is_ok());
    assert!(matches!(
        blob_url(&format!("http://{LINK}:47116/lantern"), A),
        Err(Error::InsecureTransport(_))
    ));
    // The same peer on a home's network still asks, as § 19.6 says.
    let at_home = [peer(HOME, P1, None)];
    let (net, pins, user) = (Net::new(&[]), MemoryPeerPins::new(), Refusing::default());
    assert_eq!(
        fetch(&at_home, &net, &pins, Some(&user), false, false),
        Source::Server
    );
    assert_eq!(*user.0.lock().unwrap(), [PeerState::Unprotected]);
    assert!(net.asked.requests().is_empty());
}

#[test]
// L-19.8-2: a `plain` pin made on a home's network lets nothing through on a link, and stays what it was.
fn l_19_8_2_a_plain_pin_is_not_used_on_a_link() {
    for routed in [false, true] {
        let (net, pins) = (Net::new(&[]), MemoryPeerPins::new());
        pins.set(P1, PeerPin::Plain);
        // Known, at home.
        let at_home = [peer(HOME, P1, None)];
        assert_eq!(
            fetch(&at_home, &net, &pins, Some(&Never), true, routed),
            Source::Peer
        );
        assert_eq!(net.origins(), [format!("http://{HOME}:47116")]);
        let on_a_link = [peer(LINK, P1, None)];
        assert_eq!(
            fetch(&on_a_link, &net, &pins, Some(&Never), true, routed),
            Source::Server
        );
        assert_eq!(net.origins(), [format!("http://{HOME}:47116")]);
        assert_eq!(net.probes.lock().unwrap().len(), 1);
        assert_eq!(pins.list(), [(P1.to_owned(), PeerPin::Plain)]);
    }
}

#[test]
// L-19.8-2: over HTTPS § 19.6 applies as it is: first sight pins, a known peer goes on, a changed one asks.
fn l_19_8_2_over_https_the_states_of_19_6_apply_as_they_are() {
    for routed in [false, true] {
        let (net, pins) = (Net::new(&[]), MemoryPeerPins::new());
        let first = [peer(LINK, P1, Some(A))];
        assert_eq!(
            fetch(&first, &net, &pins, Some(&Never), true, routed),
            Source::Peer
        );
        assert_eq!(pins.get(P1), Some(PeerPin::Tls(A.to_owned())));
        assert_eq!(
            fetch(&first, &net, &pins, Some(&Never), true, routed),
            Source::Peer
        );
        assert_eq!(net.origins(), vec![format!("https://{LINK}:47116"); 2]);
        // Another certificate: the user is asked, and refuses.
        let other = [peer(LINK, P1, Some(B))];
        let user = Refusing::default();
        assert_eq!(
            fetch(&other, &net, &pins, Some(&user), true, routed),
            Source::Server
        );
        assert_eq!(*user.0.lock().unwrap(), [PeerState::Changed]);
        // Nobody to ask: refused.
        assert_eq!(
            fetch(&other, &net, &pins, None, true, routed),
            Source::Server
        );
        assert_eq!(net.asked.requests().len(), 2, "no grant left for it");
        assert_eq!(pins.list(), [(P1.to_owned(), PeerPin::Tls(A.to_owned()))]);
    }
}

#[test]
// L-19.8-2: the grant goes to a link's peer over HTTPS, never over plain HTTP, never elsewhere.
fn l_19_8_2_no_grant_goes_in_the_clear_over_a_link() {
    let chosen = [
        peer(LINK, P1, Some(A)),
        peer(LINK, P2, None),
        peer(FAR, P3, Some(A)),
        peer(HOME, P4, None),
    ];
    for routed in [false, true] {
        // The link's peer does not hold the file: the next one that may be asked is the home's.
        let (net, pins) = (Net::new(&[LINK]), MemoryPeerPins::new());
        pins.set(P4, PeerPin::Plain);
        assert_eq!(
            fetch(&chosen, &net, &pins, Some(&Never), true, routed),
            Source::Peer
        );
        assert_eq!(
            net.origins(),
            [
                format!("https://{LINK}:47116"),
                format!("http://{HOME}:47116")
            ]
        );
        for sent in net.asked.requests() {
            assert!(sent.headers.get("Lantern-Grant").unwrap().contains('.'));
            assert!(!sent.headers.contains("Authorization"));
        }
        assert_eq!(
            *net.probes.lock().unwrap(),
            [chosen[0].url.clone(), chosen[3].url.clone()]
        );
        // Closed: the home's peer alone.
        let (net, pins) = (Net::new(&[LINK]), MemoryPeerPins::new());
        pins.set(P4, PeerPin::Plain);
        assert_eq!(
            fetch(&chosen, &net, &pins, Some(&Never), false, routed),
            Source::Peer
        );
        assert_eq!(net.origins(), [format!("http://{HOME}:47116")]);
        assert_eq!(*net.probes.lock().unwrap(), [chosen[3].url.clone()]);
    }
}
