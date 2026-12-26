//! How a file is read while its server is away (SPEC.md § 27.6): the server
//! first, then the mirrors of a permit, then the consoles nearby that the
//! server vouches for, and the server again as soon as it answers.
//!
//! [`Near`] is what a [`Route`](super::reader::Route) of such a file does
//! otherwise, without its input and output; `Client::ask_holder` is the
//! latter. What comes is checked against the server's own document, whoever
//! gave it (L-27.6-4).

use std::collections::HashSet;
use std::time::Duration;

use url::Url;

use crate::chunks::{ChunkList, read_chunk_index};
use crate::download::Expected;
use crate::error::{Error, Result};
use crate::generated::models::{ChunksRef, OfflineCard};
use crate::http::is_loopback;
use crate::limits::CHUNK_INDEX;
use crate::offline::{
    HolderStep, KeptPermit, ServerStep, after_holder, vouched_for, without_server,
};
use crate::peers::{Peer, near_peer};
use crate::problem::ProblemKind;
use crate::sources::MirrorMemory;
use crate::transport::{Headers, Request, Response, Transport};

use super::reader::{Place, Reading, Route, Via};
use super::sources::{Sources, asked_failure};
use super::{Client, ERROR_BODY, document, parse_http_date};

/// A client on its permit tries its server again after these seconds at the
/// earliest, or after `SERVER_SHARE` times what the last try took: a server
/// that lets it wait does not slow the file by more than a tenth.
const SERVER_EVERY: f64 = 60.0;
const SERVER_SHARE: f64 = 10.0;
/// The bytes per second below which a holder gives nothing worth waiting for,
/// even alone.
const STALLED: f64 = 1024.0;
/// The consoles nearby that are asked for their card, of which two at most
/// then give the file (L-19.5-2).
const NEAR_CANDIDATES: usize = 8;
const NEAR_CONSOLES: usize = 2;

/// One that a permit may go to, for one file: a mirror, or a console.
struct Holder {
    /// Its address, before `/v1`.
    base: String,
    /// The file there.
    url: String,
    /// The key that the server gave for a mirror.
    spki: Option<String>,
    /// A console, by its rank among the caller's.
    peer: Option<usize>,
    /// Once its connection was checked, what is signed for it.
    met: Option<Shown>,
    /// Its time less the client's, in seconds.
    offset: f64,
}

/// The key that a holder shows; `None` over plain HTTP.
#[derive(Clone)]
struct Shown(Option<String>);

/// Where a file is read on a permit, its server away; without a holder, the
/// server alone.
pub(super) struct Near<'a> {
    kept: Option<&'a KeptPermit>,
    holders: Vec<Holder>,
    /// Those asked after the others.
    slow: Vec<usize>,
    /// How often the only one left was cut to try the server.
    cuts: u32,
    asked: f64,
    /// When to try the server again; `None` before it failed.
    server_at: Option<f64>,
    at: Option<usize>,
    /// Why the server is away: its last error.
    away: Option<Error>,
}

/// Whether `error`, of the server, has the permit used (L-27.6-1).
fn is_away(error: &Error) -> bool {
    match error {
        Error::Transport(_) => true,
        Error::Problem(p) => {
            p.kind != ProblemKind::Queued
                && without_server(Some(p.status), p.code.as_deref()) == ServerStep::Permit
        }
        _ => false,
    }
}

impl<'a> Near<'a> {
    /// `kept` is `None` when no permit is good for the file. Whom it may go to,
    /// in order: its mirrors, then `consoles` of the network, over HTTPS alone
    /// (L-27.5-7), when the server lets consoles give; plain HTTP to a mirror
    /// on loopback, for tests. `link`: the user opened or joined a link between
    /// two devices (SPEC.md § 19.8), whose consoles are then asked too
    /// (L-19.8-3).
    pub fn new(kept: Option<&'a KeptPermit>, consoles: &[Peer], sha256: &str, link: bool) -> Self {
        let mut near = Self {
            kept,
            holders: Vec::new(),
            slow: Vec::new(),
            cuts: 0,
            asked: 0.0,
            server_at: None,
            at: None,
            away: None,
        };
        let Some(kept) = kept else { return near };
        for mirror in &kept.mirrors {
            let usable = Url::parse(&mirror.url).is_ok_and(|u| {
                u.scheme() == "https"
                    || (u.scheme() == "http" && is_loopback(u.host_str().unwrap_or("")))
            });
            if usable {
                near.add(&mirror.url, mirror.spki.clone(), None, sha256);
            }
        }
        if kept.peers {
            let uid = &kept.says().uid;
            let may = |p: &Peer| {
                p.tls
                    && p.uid.is_some()
                    && p.servers.contains(uid)
                    && p.url.starts_with("https://")
                    && near_peer(&p.address.to_string(), true, link)
            };
            let some = consoles.iter().enumerate().filter(|(_, p)| may(p));
            for (rank, peer) in some.take(NEAR_CANDIDATES) {
                near.add(&peer.url, None, Some(rank), sha256);
            }
        }
        near
    }

    fn add(&mut self, base: &str, spki: Option<String>, peer: Option<usize>, sha256: &str) {
        if self.holders.iter().all(|h| h.base != base) {
            self.holders.push(Holder {
                base: base.to_owned(),
                url: format!("{base}/v1/blobs/sha256/{sha256}"),
                spki,
                peer,
                met: None,
                offset: 0.0,
            });
        }
    }

    fn place(&self, rank: usize) -> Option<Place> {
        self.holders.get(rank).map(|holder| Place {
            url: holder.url.clone(),
            via: Via::Holder {
                rank,
                console: holder.peer.is_some(),
            },
        })
    }

    /// The holders that may still be asked, the slow ones last. While two
    /// consoles that were vouched for give, no other is asked for its card
    /// (L-19.5-2).
    fn sources(&self, left: &HashSet<String>, memory: &MirrorMemory) -> Vec<usize> {
        let there: Vec<(usize, &Holder)> = self
            .holders
            .iter()
            .enumerate()
            .filter(|(_, h)| !left.contains(&h.url) && !memory.banned(&h.url))
            .collect();
        let met = |h: &Holder| h.met.is_some() && h.peer.is_some();
        let full = there.iter().filter(|(_, h)| met(h)).count() >= NEAR_CONSOLES;
        let passed = |h: &Holder| full && h.met.is_none() && h.peer.is_some();
        let first = there
            .iter()
            .filter(|(rank, h)| !passed(h) && !self.slow.contains(rank))
            .map(|(rank, _)| *rank);
        let last = self.slow.iter().copied();
        first
            .chain(last.filter(|rank| there.iter().any(|(r, _)| r == rank)))
            .collect()
    }

    fn server_due(&self, now: f64) -> bool {
        self.server_at.is_none_or(|at| now >= at)
    }

    /// The seconds before the server is to be tried again.
    pub fn server_in(&self, now: f64) -> f64 {
        self.server_at.map_or(0.0, |at| (at - now).max(0.0))
    }

    /// The server first (L-27.6-1), which is `None`, and again a minute after
    /// it failed; meanwhile a holder, the same while it serves.
    pub fn current(
        &mut self,
        left: &HashSet<String>,
        memory: &MirrorMemory,
        wait: impl Fn(&str) -> f64,
    ) -> Option<Place> {
        let now = memory.now();
        if self.server_due(now) {
            self.asked = now;
            return None;
        }
        let waits: Vec<(usize, f64)> = self
            .sources(left, memory)
            .into_iter()
            .filter_map(|rank| self.holders.get(rank).map(|h| (rank, wait(&h.url))))
            .collect();
        let same = |(rank, wait): &&(usize, f64)| Some(*rank) == self.at && *wait <= 0.0;
        let next = waits.iter().find(same).copied().or_else(|| {
            let sooner = |a: (usize, f64), b: (usize, f64)| if b.1 < a.1 { b } else { a };
            waits.iter().copied().reduce(sooner)
        });
        self.at = next.map(|(rank, _)| rank);
        self.at.and_then(|rank| self.place(rank))
    }

    /// Whether a holder found slow is left for another, or to try the server
    /// again, less and less often: what is cut is asked again. Else it is
    /// better than none, unless it hardly gives anything.
    pub fn leaves(&self, rate: f64, left: &HashSet<String>, memory: &MirrorMemory) -> bool {
        let more = f64::from((1u32 << self.cuts.min(10)) - 1);
        let again = self.server_at.unwrap_or(0.0) + SERVER_EVERY * more;
        rate < STALLED || self.sources(left, memory).len() > 1 || memory.now() >= again
    }

    /// What a holder gives in a minute, so that the server is tried again in
    /// time (L-27.6-1).
    pub fn longest(rate: Option<f64>, reading: &Reading) -> u64 {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // it saturates
        let minute = (SERVER_EVERY * rate.unwrap_or(0.0)) as u64;
        reading.range.min(reading.measure.max(minute))
    }

    /// Whether the server's `error` has the others asked.
    pub fn takes_over(error: &Error) -> bool {
        is_away(error)
    }

    /// The server is away. Its error again when no holder is left.
    pub fn server_failed(
        &mut self,
        error: Error,
        left: &HashSet<String>,
        memory: &MirrorMemory,
    ) -> Result<()> {
        let now = memory.now();
        self.server_at = Some(now + SERVER_EVERY.max(SERVER_SHARE * (now - self.asked)));
        self.away = Some(error.clone());
        if self.sources(left, memory).is_empty() {
            return Err(error);
        }
        Ok(())
    }

    /// The holder `rank` failed: whether it is left for this file. `slow` is
    /// the rate it was found too slow at.
    pub fn slowed(
        &mut self,
        rank: usize,
        slow: Option<f64>,
        left: &HashSet<String>,
        memory: &MirrorMemory,
    ) -> bool {
        if slow.is_none_or(|rate| rate < STALLED) {
            return false;
        }
        if self.sources(left, memory).len() == 1 {
            self.cuts += 1;
        }
        self.at = None;
        self.slow.retain(|r| *r != rank);
        self.slow.push(rank);
        true
    }

    /// The server's own error, when no holder is left and it is not to be tried
    /// again yet.
    pub fn nobody(&self, left: &HashSet<String>, memory: &MirrorMemory) -> Result<()> {
        match &self.away {
            Some(away)
                if self.sources(left, memory).is_empty() && !self.server_due(memory.now()) =>
            {
                Err(away.clone())
            }
            _ => Ok(()),
        }
    }
}

/// A question to a holder about one file.
struct Asked<'a> {
    address: String,
    sha256: &'a str,
    range: Option<(u64, u64)>,
}

/// Reads `response` whole, `limit` bytes and `seconds` at most.
fn read_within(
    response: &mut Response,
    limit: usize,
    seconds: f64,
    memory: &MirrorMemory,
) -> Result<Vec<u8>> {
    let until = memory.now() + seconds;
    let mut out = Vec::new();
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let n = std::io::Read::read(&mut response.body, &mut buffer)
            .map_err(|e| Error::Transport(format!("a holder: the connection failed: {e}")))?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(buffer.get(..n).unwrap_or(&[]));
        if out.len() > limit {
            return Err(Error::Integrity("a holder: more than was asked".to_owned()));
        }
        if memory.now() > until {
            return Err(Error::Transport("a holder: too slow".to_owned()));
        }
    }
}

fn no_way(url: &str) -> Error {
    Error::Transport(format!("{url}: no way to reach it"))
}

impl<T: Transport> Client<T> {
    /// The answer of the holder at `place` for the bytes `range`, checked but
    /// for its body.
    pub(super) fn open_holder(
        &self,
        route: &mut Route<'_>,
        rank: usize,
        expected: Expected<'_>,
        range: (u64, u64),
        sources: &Sources<'_>,
    ) -> Result<Response> {
        let memory = route.memory;
        let near = route.near.as_mut().ok_or_else(|| no_way("a holder"))?;
        let address = near
            .holders
            .get(rank)
            .map(|h| h.url.clone())
            .unwrap_or_default();
        let asked = Asked {
            address,
            sha256: expected.sha256,
            range: Some(range),
        };
        self.ask_holder(near, rank, &asked, sources, memory)
    }

    /// Asks a holder on the permit: once more by the holder's time, when that is
    /// why it refused (L-27.6-5).
    fn ask_holder(
        &self,
        near: &mut Near<'_>,
        rank: usize,
        asked: &Asked<'_>,
        sources: &Sources<'_>,
        memory: &MirrorMemory,
    ) -> Result<Response> {
        let url = &asked.address;
        let (Some(kept), Some(holder)) = (near.kept, near.holders.get_mut(rank)) else {
            return Err(no_way(url));
        };
        let device = self.device_key()?;
        let shown = if let Some(shown) = &holder.met {
            shown.clone()
        } else {
            let shown = Shown(self.meet(holder, kept, sources, memory)?);
            holder.met = Some(shown.clone());
            shown
        };
        let mut again = false;
        loop {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let created = (self.now() + holder.offset).max(0.0) as u64;
            let nonce = self.nonce();
            let (sha256, key) = (asked.sha256, shown.0.as_deref());
            let signed = kept.headers(device, sha256, "GET", url, key, created, &nonce)?;
            let mut request = self.plain_request("GET", url);
            for (name, value) in signed.iter() {
                request.headers.set(name, value);
            }
            if let Some((start, end)) = asked.range {
                request.headers.set("Range", format!("bytes={start}-{end}"));
            }
            let response = self.send_holder(holder, &request, key, sources)?;
            if matches!(response.status, 200 | 206) {
                return Ok(response);
            }
            let date = response.headers.get("Date").and_then(parse_http_date);
            #[allow(clippy::cast_possible_truncation)]
            let at = date.map(|d| d as i64);
            let signed_at = i64::try_from(created).unwrap_or(i64::MAX);
            let step = after_holder(Some(response.status), signed_at, at, again);
            let (HolderStep::Sign, Some(date)) = (step, date) else {
                return Err(asked_failure(url, response.status, &response.headers));
            };
            holder.offset = date - self.now();
            again = true;
        }
    }

    /// What a holder is sent besides the permit: nothing of the user, of the
    /// device nor of the server.
    fn plain_request(&self, method: &str, url: &str) -> Request {
        let mut headers = Headers::new();
        headers.set("User-Agent", self.options.user_agent.clone());
        headers.set("Accept-Encoding", "identity");
        Request {
            method: method.to_owned(),
            url: url.to_owned(),
            headers,
            body: Vec::new(),
        }
    }

    fn send_holder(
        &self,
        holder: &Holder,
        request: &Request,
        key: Option<&str>,
        sources: &Sources<'_>,
    ) -> Result<Response> {
        let timeout = self.options.timeout;
        if holder.peer.is_some() {
            let transport = sources.peer_transport.ok_or_else(|| no_way(&request.url))?;
            return transport.send(request, timeout, key);
        }
        let (transport, _) = sources.named.ok_or_else(|| no_way(&request.url))?;
        transport.send(request, timeout, key)
    }

    /// Checks a holder before anything of the permit goes to it, and gives the
    /// key to sign for: the permit goes over connections that show it alone
    /// (L-27.6-3, L-27.6-8). It is the one that the server gave for a mirror,
    /// one that the CA store vouches for when it gave none, or whatever a
    /// console shows, whose card, read over it, decides (L-27.5-7).
    fn meet(
        &self,
        holder: &Holder,
        kept: &KeptPermit,
        sources: &Sources<'_>,
        memory: &MirrorMemory,
    ) -> Result<Option<String>> {
        let Some(rank) = holder.peer else {
            if !holder.base.starts_with("https://") {
                return Ok(None);
            }
            if holder.spki.is_some() {
                return Ok(holder.spki.clone());
            }
            let look = self.plain_request("HEAD", &holder.base);
            let shown = self.send_holder(holder, &look, None, sources)?.spki;
            let shown = shown.ok_or_else(|| {
                Error::Transport(format!("{}: it shows no certificate", holder.base))
            })?;
            return Ok(Some(shown.to_ascii_lowercase()));
        };
        let (Some(peer), Some(transport)) = (sources.peers.get(rank), sources.peer_transport)
        else {
            return Err(no_way(&holder.base));
        };
        let shown = transport.presented_key(peer, self.options.timeout)?;
        let shown = shown.ok_or_else(|| no_way(&holder.base))?;
        let says = kept.says();
        let address = format!("{}/v1/offline/cards/{}", holder.base, says.uid);
        let mut request = self.plain_request("GET", &address);
        request.headers.set("Accept", crate::http::JSON_TYPE);
        let mut response = self.send_holder(holder, &request, Some(&shown), sources)?;
        if response.status != 200 {
            return Err(asked_failure(&address, response.status, &response.headers));
        }
        let seconds = sources.reading.silence;
        let body = read_within(&mut response, ERROR_BODY, seconds, memory)?;
        let card: OfflineCard = document(&body, "card")?;
        #[allow(clippy::cast_possible_truncation)]
        let now = self.now() as i64;
        let (uid, key) = (peer.uid.as_deref(), kept.server_key());
        if uid.is_none() || !vouched_for(&card.card, &says.uid, key, uid, Some(&shown), now) {
            return Err(Error::UnexpectedResponse {
                message: format!("{}: the server does not vouch for it", holder.base),
                status: None,
            });
        }
        Ok(Some(shown))
    }

    /// The file's chunk index, checked: the server's, or from a holder; `None`
    /// when nobody gives it, and the whole is checked at the end.
    pub(super) fn index_nearby(
        &mut self,
        route: &mut Route<'_>,
        chunks: Option<&ChunksRef>,
        expected: Expected<'_>,
        sources: &Sources<'_>,
    ) -> Result<Option<ChunkList>> {
        let usable =
            |c: &&ChunksRef| usize::try_from(c.size).is_ok_and(|n| (1..=CHUNK_INDEX).contains(&n));
        let Some(chunks) = chunks.filter(usable) else {
            return Ok(None);
        };
        while let Some(place) = Some(route.current()).filter(|p| p.via == Via::Server) {
            let error = match self.chunk_index(chunks, expected) {
                Ok(index) => return Ok(Some(index)),
                Err(e) => e,
            };
            match &error {
                Error::Integrity(_)
                | Error::Document { .. }
                | Error::NewerSchema { .. }
                | Error::UnexpectedResponse { .. } => return Ok(None),
                Error::Problem(p) if p.kind == ProblemKind::NotFound => return Ok(None),
                e if Near::takes_over(e) => {
                    route.server_away(error)?;
                }
                _ => {
                    if !route.holds(&place, &error, self.patience(), self.jitter()) {
                        return Err(error);
                    }
                    if let Some((source, pace, seconds)) = route.delay() {
                        self.wait_for(expected.sha256, source, pace, seconds)?;
                    }
                }
            }
        }
        for rank in route.near_sources() {
            let raw = self.index_of_holder(route, rank, chunks, expected, sources);
            let error = match raw {
                Ok(raw) => {
                    // The server's own, as it is
                    return Ok(read_chunk_index(&raw, chunks, expected.sha256, expected.size).ok());
                }
                Err(e) => e,
            };
            let status = match &error {
                Error::UnexpectedResponse { status, .. } => *status,
                Error::Problem(p) => Some(p.status),
                _ => None,
            };
            if matches!(status, Some(404 | 429)) && route.was_met(rank) {
                continue; // a holder without the index may hold the file
            }
            if let Some(place) = route.near.as_ref().and_then(|near| near.place(rank)) {
                route.failed(&place, error, None)?;
            }
        }
        Ok(None)
    }

    /// The bytes of the index from a holder, checked by the server's document,
    /// in the time that the slowest is given.
    fn index_of_holder(
        &self,
        route: &mut Route<'_>,
        rank: usize,
        chunks: &ChunksRef,
        expected: Expected<'_>,
        sources: &Sources<'_>,
    ) -> Result<Vec<u8>> {
        let memory = route.memory;
        let near = route.near.as_mut().ok_or_else(|| no_way("a holder"))?;
        let base = near
            .holders
            .get(rank)
            .map_or_else(String::new, |h| h.base.clone());
        let asked = Asked {
            address: format!("{base}/v1/chunks/sha256/{}", expected.sha256),
            sha256: expected.sha256,
            range: None,
        };
        let mut response = self.ask_holder(near, rank, &asked, sources, memory)?;
        if response.status != 200 {
            return Err(asked_failure(
                &asked.address,
                response.status,
                &response.headers,
            ));
        }
        let size = usize::try_from(chunks.size).unwrap_or(0);
        #[allow(clippy::cast_precision_loss)]
        let seconds = sources.reading.silence + size as f64 / sources.reading.slowest;
        let raw = read_within(&mut response, size, seconds, memory)?;
        if raw.len() != size || crate::digest::sha256_hex(&raw) != chunks.sha256 {
            return Err(Error::Integrity(format!("{base}: another chunk index")));
        }
        Ok(raw)
    }

    /// Runs `work` with a server that others may stand in for, which is waited
    /// for no longer than `seconds` (L-27.6-1).
    pub(super) fn hurried<R>(
        &mut self,
        seconds: f64,
        work: impl FnOnce(&mut Self) -> Result<R>,
    ) -> Result<R> {
        let timeout = self.options.timeout;
        let silence = Duration::try_from_secs_f64(seconds).unwrap_or(timeout);
        self.options.timeout = timeout.min(silence);
        let done = work(self);
        self.options.timeout = timeout;
        done
    }
}

impl Route<'_> {
    /// Whether what the server's `error` says has the others asked, for a file
    /// that is read without it.
    pub fn goes_on(&self, error: &Error) -> bool {
        self.near.is_some() && Near::takes_over(error)
    }

    /// The server is away: its error again when nobody else may give the file.
    pub fn server_away(&mut self, error: Error) -> Result<()> {
        self.begun = false;
        match &mut self.near {
            Some(near) => near.server_failed(error, &self.left, self.memory),
            None => Err(error),
        }
    }

    fn near_sources(&self) -> Vec<usize> {
        let near = self.near.as_ref();
        near.map_or_else(Vec::new, |near| near.sources(&self.left, self.memory))
    }

    fn was_met(&self, rank: usize) -> bool {
        let holder = self.near.as_ref().and_then(|near| near.holders.get(rank));
        holder.is_some_and(|h| h.met.is_some())
    }

    /// Whether a holder is slow enough to be left, at `rate`; always for any
    /// other source.
    pub fn leaves(&self, rate: f64) -> bool {
        let near = self.near.as_ref();
        near.is_none_or(|near| near.leaves(rate, &self.left, self.memory))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::generated::models::OfflineMirror;
    use crate::offline::{PermitPayload, files_root, sign_permit};
    use crate::signatures::DeviceKey;

    /// A slow holder alone is cut less and less often, so that a chunk ends
    /// between two tries of a server that stays away (L-27.6-1).
    #[test]
    fn a_slow_holder_alone_is_cut_less_and_less() {
        let clock = Arc::new(AtomicU64::new(1000));
        let now = Arc::clone(&clock);
        #[allow(clippy::cast_precision_loss)]
        let memory = MirrorMemory::with_clock(Arc::new(move || now.load(Ordering::SeqCst) as f64));
        let key = DeviceKey::from_seed([7; 32]);
        let sha256 = "11".repeat(32);
        let files = vec![sha256.clone()];
        let says = PermitPayload {
            account: "a_0123456789".to_owned(),
            count: 1,
            exp: 2000,
            iat: 1000,
            key: *key.public_key(),
            root: files_root(&files),
            uid: "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23".to_owned(),
        };
        let mirror = OfflineMirror {
            url: "https://north.example.org/lantern".to_owned(),
            ..OfflineMirror::default()
        };
        let text = sign_permit(&key, &says).unwrap();
        let mut kept = KeptPermit::new(&text, &says.uid, *key.public_key(), files).unwrap();
        kept.mirrors = vec![mirror];
        let mut route = Route::new(
            "https://shelf.example.org/f".to_owned(),
            Vec::new(),
            &memory,
        );
        route.near = Some(Near::new(Some(&kept), &[], &sha256, false));
        let mut cuts = Vec::new();
        while cuts.len() < 4 {
            let place = route.current();
            if place.via == Via::Server {
                let away = Error::Transport("away".to_owned());
                assert!(route.goes_on(&away));
                route.server_away(away).unwrap();
                continue;
            }
            while !route.leaves(20_000.0) {
                clock.fetch_add(1, Ordering::SeqCst);
            }
            cuts.push(clock.load(Ordering::SeqCst) - 1000);
            let slow = Error::Transport("slow".to_owned());
            route.failed(&place, slow, Some(20_000.0)).unwrap();
        }
        assert_eq!(cuts, [60, 180, 420, 900]);
    }

    /// L-19.8-3 L-27.5-7: without its server too, a permit goes to a console
    /// of a link between two devices only once its user opened one, and over
    /// HTTPS alone.
    #[test]
    fn l_19_8_3_a_permit_goes_to_a_link_s_console_only_once_open() {
        let key = DeviceKey::from_seed([7; 32]);
        let sha256 = "ab".repeat(32);
        let files = vec![sha256.clone()];
        let says = PermitPayload {
            account: "a_0123456789".to_owned(),
            count: 1,
            exp: 2000,
            iat: 1000,
            key: *key.public_key(),
            root: files_root(&files),
            uid: "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23".to_owned(),
        };
        let text = sign_permit(&key, &says).unwrap();
        let mut kept = KeptPermit::new(&text, &says.uid, *key.public_key(), files).unwrap();
        kept.peers = true;
        let console = |address: &str, tls: bool, uid: &str| {
            let scheme = if tls { "https" } else { "http" };
            Peer {
                address: address.parse().unwrap(),
                port: 47116,
                base: "/l".to_owned(),
                tls,
                uid: Some(uid.to_owned()),
                name: "Noor's console".to_owned(),
                slots: 1,
                servers: vec![says.uid.clone()],
                spki: tls.then(|| "ab".repeat(32)),
                url: format!("{scheme}://{address}:47116/l"),
            }
        };
        let found = [
            console(
                "169.254.12.34",
                true,
                "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b1",
            ),
            console(
                "169.254.12.34",
                false,
                "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b2",
            ),
            console("192.168.1.20", true, "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3"),
            console("192.0.2.10", true, "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b4"),
        ];
        let asked = |kept: &KeptPermit, link: bool| -> Vec<String> {
            let near = Near::new(Some(kept), &found, &sha256, link);
            near.holders.iter().map(|h| h.base.clone()).collect()
        };
        assert_eq!(asked(&kept, false), ["https://192.168.1.20:47116/l"]);
        assert_eq!(
            asked(&kept, true),
            [
                "https://169.254.12.34:47116/l",
                "https://192.168.1.20:47116/l"
            ]
        );
        // A server that does not let consoles give: none, open or not.
        kept.peers = false;
        assert!(asked(&kept, true).is_empty());
    }
}
