//! Another console that has a library's files (SPEC.md § 19.4): it gives one to
//! who holds a grant of its server's, or a permit that its [`Holder`] admits
//! (§ 27.4), its chunk index too, and its card (§ 27.5).

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use lantern_protocol::digest::format_digest;
use lantern_protocol::peers::verify_grant;
use lantern_protocol::server::{Body, File, Holder, Library, Reply, Request};
use lantern_protocol::transport::Headers;
use serde_json::{Value, json};

use super::demo;

/// The requests a second that a [`Peer`] answers to one address.
pub const RATE: usize = 30;

/// The requests of one second, by address.
type Second = (Option<Instant>, HashMap<Option<IpAddr>, usize>);

/// The `uid` a [`Peer`] announces.
pub const UID: &str = "6b0e2f7a-4c1d-4e5b-9a38-7d2c5f1e0b94";

pub struct Peer {
    /// The bytes it has, by SHA-256, and the chunk indexes.
    pub files: HashMap<String, Vec<u8>>,
    pub indexes: HashMap<String, Vec<u8>>,
    /// The grant keys it knows, by its servers' `uid`.
    pub keys: HashMap<String, String>,
    /// Admits who holds a permit; `None` for a peer that takes none.
    pub holder: Option<Holder>,
    /// Its server's word for its certificate; `None` without one.
    pub card: Mutex<Option<String>>,
    pub rate: usize,
    asked: Mutex<Second>,
}

fn read(file: &File) -> Vec<u8> {
    let mut out = Vec::new();
    (file.open)().unwrap().read_to_end(&mut out).unwrap();
    out
}

fn answer(status: u16, kind: &str, body: Vec<u8>) -> Reply {
    let mut headers = Headers::new();
    headers.set("Content-Type", kind);
    headers.set("Content-Length", body.len().to_string());
    Reply {
        status,
        headers,
        body: Body::Bytes(body),
    }
}

fn refuse(status: u16, code: &str) -> Reply {
    let said =
        json!({"schema": 1, "type": "about:blank", "title": code, "status": status, "code": code});
    let kind = "application/problem+json";
    let mut reply = answer(status, kind, said.to_string().into_bytes());
    if status == 429 {
        reply.headers.set("Retry-After", "1");
    }
    reply
}

/// The bytes a `Range` of one part asks of `size`; `None` without one that can
/// be served.
fn part(header: Option<&str>, size: usize) -> Option<(usize, usize)> {
    let (start, end) = header?.strip_prefix("bytes=")?.split_once('-')?;
    let last = size.checked_sub(1)?;
    if start.is_empty() {
        let tail: usize = end.parse().ok()?;
        return Some((size.saturating_sub(tail), last));
    }
    let start: usize = start.parse().ok()?;
    let end = if end.is_empty() {
        last
    } else {
        end.parse::<usize>().ok()?.min(last)
    };
    (start <= end).then_some((start, end))
}

/// A file as it is, or the part of it that is asked.
pub fn serve(range: Option<&str>, sha: &str, data: &[u8], kind: &str) -> Reply {
    let (status, body, place) = match part(range, data.len()) {
        Some((start, end)) => (
            206,
            data[start..=end].to_vec(),
            Some(format!("bytes {start}-{end}/{}", data.len())),
        ),
        None => (200, data.to_vec(), None),
    };
    let mut reply = answer(status, kind, body);
    if let Some(place) = place {
        reply.headers.set("Content-Range", place);
    }
    if kind != "application/json" {
        reply
            .headers
            .set("Repr-Digest", format_digest(sha).unwrap());
    }
    reply
}

impl Peer {
    /// A peer that has every app of `library`, and their chunk indexes.
    pub fn new(library: &dyn Library, keys: HashMap<String, String>) -> Self {
        let mut peer = Self {
            files: HashMap::new(),
            indexes: HashMap::new(),
            keys,
            holder: None,
            card: Mutex::default(),
            rate: RATE,
            asked: Mutex::default(),
        };
        for app in library.apps().unwrap() {
            let id = app.file.rsplit('/').next().unwrap();
            let file = library.file(id).unwrap();
            if let Some(index) = library.chunk_index(&app.sha256).unwrap() {
                peer.indexes.insert(app.sha256.clone(), read(&index));
            }
            peer.files.insert(app.sha256, read(&file));
        }
        peer
    }

    fn busy(&self, address: Option<IpAddr>) -> bool {
        let mut asked = self.asked.lock().unwrap();
        if asked
            .0
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        {
            *asked = (Some(Instant::now()), HashMap::new());
        }
        let count = asked.1.entry(address).or_default();
        *count += 1;
        *count > self.rate
    }

    /// Whether the caller may have the file `sha`: its answer otherwise.
    fn admit(&self, request: &Request, sha: &str) -> Result<(), Reply> {
        if let Some(holder) = &self.holder
            && request.headers.get("Lantern-Permit").is_some()
        {
            return holder.admit(request, sha);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let grant = request.headers.get("Lantern-Grant").unwrap_or("");
        let grant = verify_grant(grant, &self.keys, i64::try_from(now).unwrap());
        if grant.is_some_and(|g| g.sha256 == sha) {
            return Ok(());
        }
        Err(refuse(403, "forbidden"))
    }

    fn route(&self, request: &Request) -> Reply {
        if self.busy(request.remote) {
            return refuse(429, "slow_down");
        }
        let base = format!("{}/v1/", demo::BASE);
        let path = request.path.strip_prefix(&base).unwrap_or("");
        let (files, sha, kind) = if let Some(sha) = path.strip_prefix("blobs/sha256/") {
            (&self.files, sha, "application/octet-stream")
        } else if let Some(sha) = path.strip_prefix("chunks/sha256/") {
            (&self.indexes, sha, "application/json")
        } else {
            let card = self.card.lock().unwrap().clone();
            let mine = path.strip_prefix("offline/cards/") == Some(demo::UID);
            return match card.filter(|_| mine) {
                Some(card) => {
                    let said = json!({"schema": 1, "card": card}).to_string();
                    answer(200, "application/json", said.into_bytes())
                }
                None => refuse(404, "not_found"),
            };
        };
        if let Err(refused) = self.admit(request, sha) {
            return refused;
        }
        match files.get(sha) {
            Some(data) => serve(request.headers.get("Range"), sha, data, kind),
            None => refuse(404, "not_found"),
        }
    }

    /// The answer to a `GET` or a `HEAD`.
    pub fn handle(&self, request: &Request) -> Reply {
        let mut reply = self.route(request);
        if let Some(holder) = &self.holder {
            reply.headers.set("Date", holder.date());
        }
        if request.method == "HEAD" {
            reply.body = Body::Empty;
        }
        reply
    }
}

/// Answers the datagrams that ask for peers (SPEC.md § 19.5), for a [`Peer`]
/// that listens on `port` in plain HTTP.
pub fn announce(socket: &UdpSocket, port: u16) {
    let said = json!({
        "schema": 1, "lantern": "peer", "uid": UID, "name": "Attic",
        "port": port, "tls": false, "base": demo::BASE, "slots": 2, "servers": [demo::UID],
    })
    .to_string();
    let mut buffer = [0; 2048];
    while let Ok((n, from)) = socket.recv_from(&mut buffer) {
        let asked: Value = serde_json::from_slice(&buffer[..n]).unwrap_or(Value::Null);
        if asked["lantern"] == "discover" && asked["peers"] == true {
            let _ = socket.send_to(said.as_bytes(), from);
        }
    }
}
