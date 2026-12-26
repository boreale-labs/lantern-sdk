//! Mirrors and peers (SPEC.md § 19): a file read from somewhere nearer than
//! the server, checked as if the server had served it. The mirrors a server
//! names in a grant (§ 19.7) come first, read as ranges whose chunks are
//! checked by the server's index as they come (§ 22.5).
//!
//! Mirrors and peers are untrusted: nothing they say (a size, a header, a
//! redirect) decides anything, the bytes are checked against the server's
//! document before anything is kept (L-19.1-1), and they get none of the
//! server's credentials (L-19.1-2): no token, no signature, no cookie. A peer
//! gets a grant (§ 19.3) and nothing else.
//!
//! They are reached through transports of their own: a mirror's certificate
//! is checked as any site's, a peer's is its own, which no one vouches for, so
//! the client pins it per peer (§ 19.6, [`crate::peer_trust`]) before it sends
//! the peer anything but the TLS handshake. Neither is the transport of the
//! client, which pins the server's key. An
//! [`HttpTransport`](crate::http_transport::HttpTransport) made with
//! `verify: true` and no pin is right for mirrors,
//! [`HttpPeers`](crate::http_transport::HttpPeers) for peers,
//! [`HttpMirrors`](crate::http_transport::HttpMirrors) for the mirrors of a
//! grant.

use std::collections::HashMap;

use crate::download::{DownloadSink, Expected, run_download};
use crate::error::{Error, Result};
use crate::generated::models::{App, ChunksRef, Grant, Mirror};
use crate::peer_trust::{PeerAsker, PeerDecision, PeerPins, decide_peer};
use crate::peers::{
    GRANT_HEADER, GRANT_LIFETIME_LIMIT, GRANT_LIMIT, Peer, blob_url, grant_key, lower_hex,
    near_peer, usable_mirrors, verify_grant,
};
use crate::problem::problem_error;
use crate::sources::MirrorMemory;
use crate::system::DeviceSystem;
use crate::transfers::{PACE_HEADER, Pace, read_pace};
use crate::transport::{Headers, Request, Response, Transport};
use std::time::Duration;

use super::delta::check_range;
use super::line::queued;
use super::maintenance::in_maintenance;
use super::pace::pace_of;
use super::reader::{Ask, FileReader, Place, Reading, Route, Via};
use super::{Call, Client, document};

/// The seconds a grant may live beyond `peers.grant_lifetime` before it is
/// refused: the clocks of the two sides are not the same to the second.
const GRANT_SLACK: i64 = 60;

/// Where a file came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Source {
    /// A peer of the network (§ 19.4).
    Peer,
    /// One of the file's mirrors (§ 19.2).
    Mirror,
    /// A mirror the server named in the file's grant (§ 19.7).
    Named,
    /// The server.
    Server,
}

/// How a peer is reached (SPEC.md § 19.6): its certificate is its own, so the
/// key of the connection is read before anything but the handshake is sent,
/// and the request then goes over a connection that must present that key.
pub trait PeerTransport: Send + Sync {
    /// The fingerprint (SHA-256 of the SPKI, lower-case hex) of the
    /// certificate a connection to `peer` presents, computed as SPEC.md § 5.3
    /// says and ignoring its dates, names and chain; `None` for a peer that
    /// speaks plain HTTP. It sends nothing but the TLS handshake (L-19.6-1)
    /// and offers no protocol older than TLS 1.2 (L-19.6-2).
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] when the peer cannot be reached.
    fn presented_key(&self, peer: &Peer, timeout: Duration) -> Result<Option<String>>;

    /// Sends `request` to a peer over a connection that presents `key` (`None`:
    /// plain HTTP): a handshake that shows another key fails before a byte of
    /// the request is written, with [`Error::PinMismatch`] or
    /// [`Error::Transport`].
    ///
    /// # Errors
    ///
    /// As above, and any error of the exchange.
    fn send(&self, request: &Request, timeout: Duration, key: Option<&str>) -> Result<Response>;
}

/// How the mirrors a grant names are reached (SPEC.md § 19.7).
pub trait SourceTransport: Send + Sync {
    /// Sends `request` to a mirror. Over HTTPS, the certificate of the very
    /// connection is checked before a byte of the request is written
    /// (L-19.7-6): with `spki`, its key must have that fingerprint, whatever
    /// its names, its dates and the CA store say; without, the CA store must
    /// vouch for it ([`crate::sources::source_trusted`]). Nobody is asked
    /// (L-19.7-18), no redirect is followed (L-19.7-8), and nothing is added
    /// to the request but what HTTP needs (L-19.7-7).
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] or [`Error::PinMismatch`]: the next source is tried.
    fn send(&self, request: &Request, timeout: Duration, spki: Option<&str>) -> Result<Response>;
}

/// Where [`Client::download_via`] looks for a file before it asks the server.
#[derive(Clone, Copy, Default)]
pub struct Sources<'a> {
    pub(super) peers: &'a [Peer],
    pub(super) peer_transport: Option<&'a dyn PeerTransport>,
    peer_pins: Option<&'a dyn PeerPins>,
    peer_asker: Option<&'a dyn PeerAsker>,
    mirror_transport: Option<&'a dyn Transport>,
    pub(super) system: Option<DeviceSystem<'a>>,
    pub(super) named: Option<(&'a dyn SourceTransport, &'a MirrorMemory)>,
    pub(super) chunks: Option<&'a ChunksRef>,
    pub(super) reading: Reading,
    pub(super) peer_links: bool,
}

impl std::fmt::Debug for Sources<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sources")
            .field("peers", &self.peers.len())
            .field("mirrors", &self.mirror_transport.is_some())
            .field("named", &self.named.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> Sources<'a> {
    /// No source: the server alone.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Peers to try first, in order: those that take this server's grants (see
    /// [`peers_of`](crate::discovery::peers_of)), reached through `transport`,
    /// with `pins` kept per console profile (SPEC.md § 19.6). A peer in a
    /// state that asks is passed by unless an asker is given
    /// ([`with_peer_asker`](Self::with_peer_asker)): the client never chooses
    /// for its user (L-19.6-5). A grant is asked of the server once.
    #[must_use]
    pub fn with_peers(
        mut self,
        peers: &'a [Peer],
        transport: &'a dyn PeerTransport,
        pins: &'a dyn PeerPins,
    ) -> Self {
        self.peers = peers;
        self.peer_transport = Some(transport);
        self.peer_pins = Some(pins);
        self
    }

    /// Whether this device's user opened or joined a link between two devices
    /// (SPEC.md § 19.8): its peers, at `169.254.0.0/16`, are then asked too,
    /// over HTTPS alone (L-19.8-2). Off by default, and nothing turns it on
    /// but the application, for the time of the transfer its user chose
    /// (L-19.8-3).
    #[must_use]
    pub fn with_peer_links(mut self, links: bool) -> Self {
        self.peer_links = links;
        self
    }

    /// Who is asked when a peer's connection cannot be trusted (SPEC.md
    /// § 19.6): trust once, pin, or refuse (the default).
    #[must_use]
    pub fn with_peer_asker(mut self, asker: &'a dyn PeerAsker) -> Self {
        self.peer_asker = Some(asker);
        self
    }

    /// The device's system version: [`Client::download_app_via`] checks an
    /// app's `min_system` against it before it reads anything (SPEC.md § 6.1,
    /// L-6.1-8, L-6.1-9). Without it nothing is checked.
    #[must_use]
    pub fn with_system(mut self, system: DeviceSystem<'a>) -> Self {
        self.system = Some(system);
        self
    }

    /// The file's own mirrors (SPEC.md § 19.2) are tried, after the peers,
    /// through `transport`, which must check certificates as a browser does.
    #[must_use]
    pub fn with_mirrors(mut self, transport: &'a dyn Transport) -> Self {
        self.mirror_transport = Some(transport);
        self
    }

    /// With the app's own index.
    pub(super) fn for_app(mut self, app: &'a App) -> Self {
        self.chunks = app.chunks.as_ref().or(self.chunks);
        self
    }

    /// The mirrors the server names in the file's grant (SPEC.md § 19.7) are
    /// tried before any other, in its order, through `transport`. `memory`
    /// keeps, for an hour, which one lied and how fast each was: one per
    /// server, for as long as the application runs.
    #[must_use]
    pub fn with_grant_sources(
        mut self,
        transport: &'a dyn SourceTransport,
        memory: &'a MirrorMemory,
    ) -> Self {
        self.named = Some((transport, memory));
        self
    }

    /// The file's chunk index (the `chunks` of its app or package, SPEC.md
    /// § 22.1): with it, what the grant's mirrors give is checked chunk by
    /// chunk, and not at the end alone. [`Client::download_app_via`] and
    /// [`Client::read_app_checked`] give the app's themselves.
    #[must_use]
    pub fn with_chunks(mut self, chunks: &'a ChunksRef) -> Self {
        self.chunks = Some(chunks);
        self
    }
}

/// The key each peer was let in with, asked of the user once.
pub(super) type PeerKeys = HashMap<usize, Option<String>>;

/// Where the bytes a [`FileReader`] checked go.
pub(super) trait Keep {
    /// Keeps the file's next bytes.
    fn keep(&mut self, body: &[u8]) -> Result<()>;
    /// Throws away all that was kept.
    fn restart(&mut self) -> Result<()>;
}

pub(super) struct IntoSink<'a>(pub &'a mut dyn DownloadSink);

impl Keep for IntoSink<'_> {
    fn keep(&mut self, body: &[u8]) -> Result<()> {
        self.0.append(body)
    }
    fn restart(&mut self) -> Result<()> {
        self.0.reset()
    }
}

pub(super) struct IntoWriter<'a>(pub &'a mut dyn FnMut(&[u8]) -> Result<()>);

impl Keep for IntoWriter<'_> {
    fn keep(&mut self, body: &[u8]) -> Result<()> {
        (self.0)(body)
    }
    fn restart(&mut self) -> Result<()> {
        // Only a file without an index starts again, and it is never given.
        Err(Error::Integrity("the file starts again".to_owned()))
    }
}

/// What the server answered to a client that wants a grant.
#[derive(Default)]
pub(super) struct Granted {
    /// The grant; `None` when the server gave none.
    pub grant: Option<Grant>,
    /// A maintenance kept it from answering.
    pub unanswered: bool,
}

/// Why a range stopped.
enum Stop {
    /// What takes the bytes failed: no other source would do better.
    Here(Error),
    /// The source failed, or was too slow at this rate.
    There(Error, Option<f64>),
}

fn there(error: Error) -> Stop {
    Stop::There(error, None)
}

/// What a source answered: `429` and `503` with what they say of its pace, and
/// of when to come back.
pub(super) fn asked_failure(what: &str, status: u16, headers: &Headers) -> Error {
    if status != 429 && status != 503 {
        return source_failure(what, status, headers, &[]);
    }
    let mut problem = problem_error(status, &[], headers.get("Retry-After"));
    problem.pace = read_pace(headers.get(PACE_HEADER)).map(Pace::told_to_anyone);
    problem.into()
}

fn source_failure(what: &str, status: u16, _headers: &Headers, _body: &[u8]) -> Error {
    Error::UnexpectedResponse {
        message: if (300..400).contains(&status) {
            format!("{what}: a redirect ({status}), which Lantern never sends")
        } else {
            format!("{what}: status {status}")
        },
        status: Some(status),
    }
}

impl<T: Transport> Client<T> {
    /// A grant to read a file from a peer (SPEC.md § 19.3), by its SHA-256, for
    /// the scope `library`. It is checked before it is given: it names this file
    /// and its size, it is signed by the server's grant key (the handshake's
    /// `peers.key`) for this server's `uid`, and it lives `peers.grant_lifetime`
    /// seconds at most (L-19.3-2).
    ///
    /// # Errors
    ///
    /// [`ProblemKind::NotFound`](crate::problem::ProblemKind) for a file the
    /// server would not serve; [`Error::UnexpectedResponse`] for a grant that
    /// does not hold, or from a server that offers no peers; any other error of
    /// the exchange.
    pub fn grant(&mut self, sha256: &str) -> Result<Grant> {
        if !lower_hex(sha256) {
            return Err(Error::field("64 lower-case hex digits", "sha256"));
        }
        let path = format!("/grants/sha256/{sha256}");
        let reply = self.send(&Call::get("grant", &path))?;
        let grant: Grant = document(&reply.body, "grant")?;
        self.known()?;
        let bad = |why: &str| Error::UnexpectedResponse {
            message: format!("grant: {why}"),
            status: None,
        };
        let peers = self
            .hello
            .as_ref()
            .and_then(|h| h.peers.clone().map(|p| (h.uid.clone(), p)))
            .ok_or_else(|| bad("a grant from a server that offers no peers"))?;
        let (uid, peers) = peers;
        if grant_key(&peers).is_none() {
            return Err(bad("the server's grant key is not a key"));
        }
        #[allow(clippy::cast_possible_truncation)]
        let now = self.now().floor() as i64;
        let keys: std::collections::HashMap<String, String> =
            std::iter::once((uid, peers.key.clone())).collect();
        let Some(payload) = verify_grant(&grant.grant, &keys, now) else {
            return Err(bad("it does not verify with the server's grant key"));
        };
        if grant.grant.len() > GRANT_LIMIT {
            return Err(bad("above its limit"));
        }
        if grant.sha256 != sha256 || payload.sha256 != sha256 {
            return Err(bad("it names another file"));
        }
        if payload.size != grant.size {
            return Err(bad("its size is not the document's"));
        }
        if peers.grant_lifetime > GRANT_LIFETIME_LIMIT
            || payload.exp > now + peers.grant_lifetime + GRANT_SLACK
        {
            return Err(bad("it lives longer than peers.grant_lifetime"));
        }
        Ok(grant)
    }

    /// Saves an app's file into `sink` as [`download_app`](Self::download_app)
    /// does, from a peer or a mirror when it can, and from the server when none
    /// gives the file (see [`download_via`](Self::download_via)).
    ///
    /// # Errors
    ///
    /// As [`download_via`](Self::download_via); [`Error::SystemTooOld`] before
    /// anything is read, for an app the device's system is too old for.
    pub fn download_app_via(
        &mut self,
        app: &App,
        sink: &mut dyn DownloadSink,
        sources: &Sources<'_>,
    ) -> Result<Source> {
        if let Some(system) = sources.system {
            system.require(app.min_system.as_ref())?;
        }
        let size = u64::try_from(app.size).map_err(|_| Error::field("a negative size", "size"))?;
        let mirrors = app.mirrors.clone().unwrap_or_default();
        let sources = &sources.for_app(app);
        self.download_via(
            &app.file,
            &mirrors,
            Expected {
                sha256: &app.sha256,
                size,
            },
            sink,
            sources,
        )
    }

    /// An app's file, a chunk at a time, for an installer that takes it as it
    /// comes (see [`read_checked`](Self::read_checked)).
    ///
    /// # Errors
    ///
    /// As [`read_checked`](Self::read_checked); [`Error::SystemTooOld`] before
    /// anything is read, for an app the device's system is too old for.
    pub fn read_app_checked(
        &mut self,
        app: &App,
        sources: &Sources<'_>,
        write: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<Source> {
        if let Some(system) = sources.system {
            system.require(app.min_system.as_ref())?;
        }
        let size = u64::try_from(app.size).map_err(|_| Error::field("a negative size", "size"))?;
        let mirrors = app.mirrors.clone().unwrap_or_default();
        self.read_checked(
            &app.file,
            &mirrors,
            Expected {
                sha256: &app.sha256,
                size,
            },
            &sources.for_app(app),
            write,
        )
    }

    /// A file of the library, a chunk at a time, for an installer that takes
    /// it as it comes (SPEC.md § 22.5): from the sources
    /// [`download_via`](Self::download_via) reads and the server last, each
    /// chunk held whole and checked by the server's index
    /// ([`Sources::with_chunks`]) before `write` gets it (L-22.5-1, L-22.5-2);
    /// one that fails is taken from the next source (L-22.5-4). Nothing is
    /// final before this returns `Ok`: only then was the whole file checked
    /// too (L-22.5-3).
    ///
    /// # Errors
    ///
    /// Before anything is read, [`Error::Document`] for a file without an
    /// index, or with one a client cannot use, and any error of reading it.
    /// Then those of the server and of `write`; and [`Error::Integrity`] at the
    /// end when the whole file is not its document's: undo what was installed.
    pub fn read_checked(
        &mut self,
        url: &str,
        mirrors: &[Mirror],
        expected: Expected<'_>,
        sources: &Sources<'_>,
        write: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<Source> {
        let chunks = sources
            .chunks
            .ok_or_else(|| Error::field("a file without a chunk index", "chunks"))?;
        let index = self.awaited_index(chunks, expected)?;
        let grant = self.grant_for(expected, sources)?;
        let fresh = MirrorMemory::new();
        let route = self.route(url, mirrors, expected, sources, grant, &fresh)?;
        let mut reader = FileReader::new(expected, Some(&index), route, sources.reading);
        self.read_route(&mut reader, expected, sources, &mut IntoWriter(write))
    }

    /// A file of the library (an app's, a homebrew package's) saved into `sink`
    /// from a peer or a mirror when it can, and from the server when none gives
    /// it (L-19.1-3): a source that fails, or whose bytes fail the check, is
    /// passed by. A copy a source left half done is resumed from the next one.
    /// It gives the source the file came from, or its end.
    ///
    /// With [`Sources::with_grant_sources`], and a server that names mirrors in
    /// the file's grant (SPEC.md § 19.7), those come first. The file is then
    /// read as ranges, each chunk checked by the server's index before it is
    /// kept, when [`Sources::with_chunks`] gives one, and what an interrupted
    /// call left in `sink` is taken again as far as it is right. A source that
    /// lies, refuses, stalls or slows down is left for the next one, then for
    /// the server, from the last chunk checked (L-19.7-9 to L-19.7-11): only
    /// what the server itself answers is an error.
    ///
    /// A maintenance of the server (SPEC.md § 4.4) leaves the mirrors as they
    /// are; what only the server gives is waited for as
    /// [`PaceWatch::maintenance`](super::PaceWatch::maintenance) says. Without
    /// it, the call fails with its error, and the next one goes on from what
    /// `sink` holds. The bytes that the server itself gives wait for this
    /// device's turn (§ 25) as [`PaceWatch::queue`](super::PaceWatch::queue) says.
    ///
    /// `url` is the file's route on the server, `mirrors` its own mirrors
    /// (those a client may not read are passed by), `expected` its size and
    /// SHA-256 from the server's document.
    ///
    /// # Errors
    ///
    /// As [`download`](Self::download), when the server's turn comes;
    /// [`Error::PinMismatch`] at once, whatever the source.
    pub fn download_via(
        &mut self,
        url: &str,
        mirrors: &[Mirror],
        expected: Expected<'_>,
        sink: &mut dyn DownloadSink,
        sources: &Sources<'_>,
    ) -> Result<Source> {
        let mut granted = self.grant_for(expected, sources)?;
        let elsewhere = sources.mirror_transport.is_some() && !usable_mirrors(mirrors).is_empty();
        while granted.unanswered && !elsewhere && self.holds(Some("library")).is_some() {
            let held = self.held_back().into();
            self.wait_over(expected.sha256, url, held)?;
            // Its mirrors spare a server that has just come back.
            granted = self.grant_for(expected, sources)?;
        }
        if expected.size > 0
            && let (Some((_, memory)), Some(grant)) = (sources.named, &granted.grant)
            && grant
                .sources
                .iter()
                .flatten()
                .any(|s| !memory.banned(&s.url))
        {
            return self.download_route(url, mirrors, expected, sink, sources, granted);
        }
        let mut tried = false;
        if let (Some(transport), Some(pins), Some(grant)) =
            (sources.peer_transport, sources.peer_pins, granted.grant)
        {
            // A peer is on the LAN (§ 19.5): the grant goes to no public address, `tls=1` or not,
            // and to a link between two devices only once its user opened one, over HTTPS (§ 19.8).
            for peer in sources
                .peers
                .iter()
                .filter(|p| near_peer(&p.address.to_string(), p.tls, sources.peer_links))
            {
                let Ok(target) = blob_url(&peer.url, expected.sha256) else {
                    continue;
                };
                // The key is decided before the grant leaves (L-19.6-1),
                // and the request then goes over that very key.
                let Ok(presented) = transport.presented_key(peer, self.options.timeout) else {
                    continue;
                };
                let key = match decide_peer(peer, presented.as_deref(), pins, sources.peer_asker) {
                    PeerDecision::Use(key) => key,
                    PeerDecision::Skip => continue,
                };
                tried = true;
                let mut extra = Headers::new();
                extra.set(GRANT_HEADER, grant.grant.clone());
                let send = |request: &Request, timeout: Duration| {
                    transport.send(request, timeout, key.as_deref())
                };
                if self
                    .read_source(Source::Peer, &send, &target, &extra, sink, expected)
                    .is_ok()
                {
                    return Ok(Source::Peer);
                }
            }
        }
        if let Some(transport) = sources.mirror_transport {
            for address in usable_mirrors(mirrors) {
                tried = true;
                let send = |request: &Request, timeout: Duration| transport.send(request, timeout);
                if self
                    .read_source(
                        Source::Mirror,
                        &send,
                        &address,
                        &Headers::new(),
                        sink,
                        expected,
                    )
                    .is_ok()
                {
                    return Ok(Source::Mirror);
                }
            }
        }
        let mut result = self.download(url, sink, expected, true);
        if tried && matches!(result, Err(Error::Integrity(_))) {
            // What a source left half done was not the file's: the sink is
            // clean now, and the server gives the whole.
            result = self.download(url, sink, expected, true);
        }
        result.map(|()| Source::Server)
    }

    /// The grant of a file, when a source of the caller's needs one, asked of
    /// the server once; `None` when the server gives none.
    pub(super) fn grant_for(
        &mut self,
        expected: Expected<'_>,
        sources: &Sources<'_>,
    ) -> Result<Granted> {
        let mut wanted = !sources.peers.is_empty() && sources.peer_transport.is_some();
        if !wanted && sources.named.is_some() {
            match self.known() {
                Err(e) if in_maintenance(&e).is_some() => {
                    return Ok(Granted {
                        grant: None,
                        unanswered: true,
                    });
                }
                known => known?,
            }
            wanted = self.hello.as_ref().is_some_and(|h| h.peers.is_some());
        }
        if !wanted {
            return Ok(Granted::default());
        }
        match self.grant(expected.sha256) {
            Err(e @ Error::PinMismatch { .. }) => Err(e),
            Err(e) => Ok(Granted {
                grant: None,
                unanswered: in_maintenance(&e).is_some(),
            }),
            Ok(grant) => Ok(Granted {
                grant: Some(grant).filter(|g| u64::try_from(g.size) == Ok(expected.size)),
                unanswered: false,
            }),
        }
    }

    /// Where the file is read: the sources its grant names, the peers, its
    /// mirrors, and the server last.
    pub(super) fn route<'a>(
        &self,
        url: &str,
        mirrors: &[Mirror],
        expected: Expected<'_>,
        sources: &Sources<'a>,
        granted: Granted,
        fresh: &'a MirrorMemory,
    ) -> Result<Route<'a>> {
        let mut others = Vec::new();
        if sources.peer_transport.is_some() && sources.peer_pins.is_some() {
            // A peer is on the LAN (§ 19.5): the grant goes to no public address, `tls=1` or not,
            // and to a link between two devices only once its user opened one, over HTTPS (§ 19.8).
            for (rank, peer) in sources.peers.iter().enumerate() {
                if near_peer(&peer.address.to_string(), peer.tls, sources.peer_links)
                    && let Ok(url) = blob_url(&peer.url, expected.sha256)
                {
                    others.push(Place {
                        url,
                        via: Via::Peer(rank),
                    });
                }
            }
        }
        if sources.mirror_transport.is_some() {
            others.extend(usable_mirrors(mirrors).into_iter().map(|url| Place {
                url,
                via: Via::Mirror,
            }));
        }
        let memory = sources.named.map_or(fresh, |(_, memory)| memory);
        let mut route = Route::new(self.on_origin_or_absolute(url)?, others, memory);
        route.granted(granted.grant, sources.named.is_some(), self.now());
        route.unanswered = granted.unanswered;
        Ok(route)
    }

    /// The file by the sources its grant names, then the others. What was
    /// checked chunk by chunk stays in `sink` for the next call when the server
    /// fails too, the rest is dropped.
    fn download_route(
        &mut self,
        url: &str,
        mirrors: &[Mirror],
        expected: Expected<'_>,
        sink: &mut dyn DownloadSink,
        sources: &Sources<'_>,
        grant: Granted,
    ) -> Result<Source> {
        let index = sources
            .chunks
            .and_then(|chunks| self.chunk_index(chunks, expected).ok());
        let fresh = MirrorMemory::new();
        let route = self.route(url, mirrors, expected, sources, grant, &fresh)?;
        let mut reader = FileReader::new(expected, index.as_ref(), route, sources.reading);
        reader.resume(sink)?;
        match self.read_route(&mut reader, expected, sources, &mut IntoSink(sink)) {
            Ok(from) => {
                sink.commit()?;
                Ok(from)
            }
            Err(Error::Integrity(_)) => {
                // The index does not agree with its document: the whole file (L-22.3-4).
                sink.reset()?;
                self.download(url, sink, expected, true)
                    .map(|()| Source::Server)
            }
            Err(e) => {
                if !reader.by_chunks() && in_maintenance(&e).is_none() && queued(&e).is_none() {
                    sink.reset()?;
                }
                Err(e)
            }
        }
    }

    /// Reads the file to its end, and gives the source of its last bytes.
    pub(super) fn read_route(
        &mut self,
        reader: &mut FileReader<'_>,
        expected: Expected<'_>,
        sources: &Sources<'_>,
        out: &mut dyn Keep,
    ) -> Result<Source> {
        let mut from = Source::Server;
        let mut keys = PeerKeys::new();
        loop {
            if let Some(last) = self.read_on(reader, expected, sources, &mut keys, out)? {
                from = last;
            }
            if reader.finish()? {
                return Ok(from);
            }
            out.restart()?;
        }
    }

    /// Reads all that `reader` still wants, whichever source gives it, and gives
    /// the source of its last bytes. One that asks to come back later is passed
    /// by until then, and waited for when none is left (Annex B.2).
    pub(super) fn read_on(
        &mut self,
        reader: &mut FileReader<'_>,
        expected: Expected<'_>,
        sources: &Sources<'_>,
        keys: &mut PeerKeys,
        out: &mut dyn Keep,
    ) -> Result<Option<Source>> {
        let mut from = None;
        while !reader.finished() {
            if let Some((source, pace, seconds)) = reader.route.delay() {
                self.wait_for(expected.sha256, source, pace, seconds)?;
            }
            if reader.route.needs_grant(self.now()) {
                self.renew(reader, expected, sources);
            }
            let ask = reader.next();
            match self.read_ask(reader, &ask, expected, sources, keys, out) {
                Ok(()) => from = Some(ask.place.via.source()),
                Err(Stop::Here(e)) => return Err(e),
                Err(Stop::There(e, _))
                    if ask.place.via == Via::Server && reader.route.goes_on(&e) =>
                {
                    reader.route.server_away(e)?;
                }
                Err(Stop::There(e, _))
                    if ask.place.via == Via::Server && in_maintenance(&e).is_some() =>
                {
                    self.wait_over(expected.sha256, &ask.place.url, e)?;
                    reader.route.begun = false;
                    if reader.route.unanswered {
                        self.renew(reader, expected, sources);
                    }
                }
                // Asked again, it waits first.
                Err(Stop::There(e, _))
                    if ask.place.via == Via::Server
                        && queued(&e).is_some()
                        && self.queues(&ask.place.url) => {}
                Err(Stop::There(e, slow)) => {
                    let patience = if ask.place.via == Via::Server || reader.route.near.is_some() {
                        self.patience()
                    } else {
                        self.options.longest_wait.as_secs_f64()
                    };
                    let jitter = self.jitter();
                    if !reader.route.holds(&ask.place, &e, patience, jitter) {
                        reader.route.failed(&ask.place, e, slow)?;
                    }
                }
            }
        }
        Ok(from)
    }

    /// Asks the server for another grant (L-19.7-12).
    fn renew(
        &mut self,
        reader: &mut FileReader<'_>,
        expected: Expected<'_>,
        sources: &Sources<'_>,
    ) {
        let grant = self.grant(expected.sha256);
        let now = self.now();
        if let Err(e) = &grant
            && in_maintenance(e).is_some()
        {
            reader.route.ungranted(now);
            return;
        }
        let grant = grant
            .ok()
            .filter(|g| u64::try_from(g.size) == Ok(expected.size));
        reader.route.granted(grant, sources.named.is_some(), now);
    }

    /// One range of one source, checked and kept as it comes.
    fn read_ask(
        &mut self,
        reader: &mut FileReader<'_>,
        ask: &Ask,
        expected: Expected<'_>,
        sources: &Sources<'_>,
        keys: &mut PeerKeys,
        out: &mut dyn Keep,
    ) -> std::result::Result<(), Stop> {
        let mut began = reader.now();
        let mut response = if ask.place.via == Via::Server {
            if !reader.route.begun {
                let family = self.file_family(&ask.place.url);
                self.enter(family, None).map_err(there)?;
            }
            // Before each range: a turn may end between two.
            self.wait_turn(expected.sha256, &ask.place.url, reader.route.near.is_some())
                .map_err(|e| {
                    if queued(&e).is_some() || matches!(e, Error::Stopped(_)) {
                        Stop::Here(e)
                    } else {
                        there(e)
                    }
                })?;
            let answer = self.open_range(&ask.place.url, expected, ask.start, ask.end);
            reader.route.begun |= answer.is_ok();
            answer
        } else if let Via::Holder { rank, .. } = ask.place.via {
            let range = (ask.start, ask.end);
            self.open_holder(&mut reader.route, rank, expected, range, sources)
                .and_then(|response| {
                    check_range(&ask.place.url, &response, range, expected)?;
                    Ok(response)
                })
        } else {
            self.ask_source(ask, reader.route.grant(), expected, sources, keys)
        }
        .map_err(there)?;
        let source = ask.place.via.source();
        let pace = pace_of(&response.headers, source);
        self.hear(expected.sha256, source, pace);
        if reader.route.near.is_some() {
            // What meeting a holder took says nothing of its pace
            began = reader.now();
        }
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let n = response.body.read(&mut buffer).map_err(|e| {
                there(Error::Transport(format!(
                    "{}: the connection failed: {e}",
                    ask.place.url
                )))
            })?;
            if n == 0 {
                break;
            }
            let waited = reader.now() - began;
            if let Some(rate) = reader.came(ask, n, waited).map_err(there)? {
                let slow = Error::Transport(format!("{}: too slow", ask.place.url));
                return Err(Stop::There(slow, Some(rate)));
            }
            let mut data = buffer.get(..n).unwrap_or(&[]);
            while !data.is_empty() {
                if let Some(body) = reader.take(ask, &mut data).map_err(there)? {
                    out.keep(&body).map_err(Stop::Here)?;
                }
            }
            // What is done with the bytes is not the source's time.
            began = reader.now();
        }
        reader.ended(ask).map_err(there)
    }

    /// The answer of a source for a range of the file, checked but for its
    /// body. It is sent what it needs and nothing else: no token, no
    /// signature, no language (L-19.1-2, L-19.7-7).
    fn ask_source(
        &self,
        ask: &Ask,
        grant: Option<&str>,
        expected: Expected<'_>,
        sources: &Sources<'_>,
        keys: &mut PeerKeys,
    ) -> Result<Response> {
        let url = &ask.place.url;
        let silence = Duration::try_from_secs_f64(sources.reading.silence).unwrap_or_default();
        let timeout = self.options.timeout.min(silence);
        let mut headers = Headers::new();
        headers.set("User-Agent", self.options.user_agent.clone());
        headers.set("Accept-Encoding", "identity");
        headers.set("Range", format!("bytes={}-{}", ask.start, ask.end));
        if ask.place.via != Via::Mirror
            && let Some(grant) = grant
        {
            headers.set(GRANT_HEADER, grant);
        }
        let request = Request {
            method: "GET".to_owned(),
            url: url.clone(),
            headers,
            body: Vec::new(),
        };
        let unreachable = || Error::Transport(format!("{url}: no way to reach it"));
        let response = match &ask.place.via {
            Via::Named(spki) => {
                let (transport, _) = sources.named.ok_or_else(unreachable)?;
                transport.send(&request, timeout, spki.as_deref())?
            }
            Via::Peer(rank) => {
                let transport = sources.peer_transport.ok_or_else(unreachable)?;
                let key = if let Some(key) = keys.get(rank) {
                    key.clone()
                } else {
                    // The key is decided before the grant leaves (L-19.6-1).
                    let peer = sources.peers.get(*rank).ok_or_else(unreachable)?;
                    let pins = sources.peer_pins.ok_or_else(unreachable)?;
                    let presented = transport.presented_key(peer, timeout)?;
                    match decide_peer(peer, presented.as_deref(), pins, sources.peer_asker) {
                        PeerDecision::Use(key) => {
                            keys.insert(*rank, key.clone());
                            key
                        }
                        PeerDecision::Skip => return Err(unreachable()),
                    }
                };
                transport.send(&request, timeout, key.as_deref())?
            }
            Via::Mirror | Via::Holder { .. } | Via::Server => sources
                .mirror_transport
                .ok_or_else(unreachable)?
                .send(&request, timeout)?,
        };
        if response.status != 200 && response.status != 206 {
            return Err(asked_failure(url, response.status, &response.headers));
        }
        check_range(url, &response, (ask.start, ask.end), expected)?;
        Ok(response)
    }

    /// One read of a file at an address that is not the server's: none of the
    /// server's credentials goes, a redirect is not followed, and the answer is
    /// checked as the server's is.
    fn read_source(
        &self,
        source: Source,
        send: &dyn Fn(&Request, Duration) -> Result<Response>,
        target: &str,
        extra: &Headers,
        sink: &mut dyn DownloadSink,
        expected: Expected<'_>,
    ) -> Result<()> {
        let timeout = self.options.timeout;
        let agent = self.options.user_agent.clone();
        run_download(
            target,
            sink,
            expected,
            true,
            &mut |offset| -> Result<Response> {
                let mut headers = Headers::new();
                headers.set("User-Agent", agent.clone());
                headers.set("Accept", "*/*");
                headers.set("Accept-Encoding", "identity");
                if offset > 0 {
                    headers.set("Range", format!("bytes={offset}-"));
                }
                for (name, value) in extra.iter() {
                    headers.set(name, value);
                }
                let response = send(
                    &Request {
                        method: "GET".to_owned(),
                        url: target.to_owned(),
                        headers,
                        body: Vec::new(),
                    },
                    timeout,
                )?;
                if matches!(response.status, 200 | 206) {
                    let pace = pace_of(&response.headers, source);
                    self.hear(expected.sha256, source, pace);
                }
                Ok(response)
            },
            &source_failure,
        )
    }
}
