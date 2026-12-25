//! How a file is read from several sources, without its input and output
//! (SPEC.md § 19.7, § 22.5, Annex B.19): the mirrors a grant names, the peers,
//! the public mirrors, and the server last.
//!
//! [`Route`] says which source comes next, leaves the one that lied, refused,
//! stalled or slowed down, and says when a new grant is due. [`FileReader`]
//! says which bytes to ask for, checks them, chunk by chunk with the server's
//! index or whole at the end without one, and goes on from the last bytes it
//! may keep. `Client::read_route` drives both.

use std::collections::{HashMap, HashSet, VecDeque};

use sha2::{Digest, Sha256};

use crate::bytes::to_hex;
use crate::chunks::{CheckedChunks, ChunkList};
use crate::download::{DownloadSink, Expected};
use crate::error::{Error, Result};
use crate::generated::models::{Grant, GrantSource};
use crate::peers::grant_contents;
use crate::sources::{
    AfterSource, CHANGE_SECONDS, MEASURED_LIMIT, MirrorMemory, after_source, choose_source,
};
use crate::transfers::Pace;

use super::Source;
use super::nearby::Near;
use super::pace::Later;

/// A source slower than this, in bytes per second, is left.
const SLOWEST: f64 = 32.0 * 1024.0;
/// A grant is asked for again this many seconds before it expires.
const RENEW: f64 = 60.0;

/// How a client reads from its sources (Annex B.19).
#[derive(Debug, Clone, Copy)]
pub(super) struct Reading {
    /// What a request asks of a source, unless less is left.
    pub range: u64,
    /// What it asks to measure one: bytes needed next anyway.
    pub measure: u64,
    /// The first sources of a file of this size or more are measured.
    pub measure_from: u64,
    /// The seconds after which a silent source is left, and over which its rate is judged.
    pub silence: f64,
    /// A source slower than this, in bytes per second, is left.
    pub slowest: f64,
}

impl Default for Reading {
    fn default() -> Self {
        Self {
            range: 64 << 20,
            measure: 4 << 20,
            measure_from: 100_000_000,
            silence: 10.0,
            slowest: SLOWEST,
        }
    }
}

/// What a place is, and what its connection needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Via {
    /// A mirror the grant names, with the key its server gave.
    Named(Option<String>),
    /// A peer, by its rank among the caller's.
    Peer(usize),
    /// A public mirror of the file.
    Mirror,
    /// A holder of a permit, by its rank (SPEC.md § 27.4): a mirror, or a console.
    Holder { rank: usize, console: bool },
    /// The server.
    Server,
}

impl Via {
    /// What the caller is told it is.
    pub fn source(&self) -> Source {
        match self {
            Self::Named(_) | Self::Holder { console: false, .. } => Source::Named,
            Self::Peer(_) | Self::Holder { console: true, .. } => Source::Peer,
            Self::Mirror => Source::Mirror,
            Self::Server => Source::Server,
        }
    }
}

/// Where a file may be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Place {
    pub url: String,
    pub via: Via,
}

impl Place {
    /// Whether it is sent the grant.
    fn takes_grant(&self) -> bool {
        matches!(self.via, Via::Named(_) | Via::Peer(_))
    }
}

/// Where one file is read, one place after another.
pub(super) struct Route<'a> {
    pub memory: &'a MirrorMemory,
    /// Who else gives the file, one that is read while its server may be away
    /// (§ 27.6); `None` for any other.
    pub near: Option<Near<'a>>,
    /// The file on its server.
    server: String,
    /// The peers and the public mirrors, tried after the grant's sources.
    others: Vec<Place>,
    sources: Vec<GrantSource>,
    grant: Option<String>,
    renew_at: f64,
    due: bool,
    /// A maintenance kept the server from giving a grant: it is asked again once it is over.
    pub unanswered: bool,
    /// The server began to send the file: it goes on for as long as it answers, maintenance or not.
    pub begun: bool,
    pub left: HashSet<String>,
    /// Those that answered `403` once: a second one is final.
    refused: HashSet<String>,
    current: Option<String>,
    changed: Option<f64>,
    /// The first sources, what the server says of their load, and those still to measure.
    first: Vec<(String, Option<String>)>,
    trial: VecDeque<String>,
    /// Those that asked to come back later (Annex B.2).
    later: HashMap<String, Later>,
}

impl<'a> Route<'a> {
    pub fn new(server: String, others: Vec<Place>, memory: &'a MirrorMemory) -> Self {
        Self {
            memory,
            near: None,
            server,
            others,
            sources: Vec::new(),
            grant: None,
            renew_at: 0.0,
            due: false,
            unanswered: false,
            begun: false,
            left: HashSet::new(),
            refused: HashSet::new(),
            current: None,
            changed: None,
            first: Vec::new(),
            trial: VecDeque::new(),
            later: HashMap::new(),
        }
    }

    /// Takes a grant, whose sources now count when they are wanted (`named`,
    /// L-19.7-12); `None` when the server gave none: what asks for one is then
    /// passed by. `now` is the server's time.
    pub fn granted(&mut self, grant: Option<Grant>, named: bool, now: f64) {
        self.due = false;
        self.unanswered = false;
        self.grant = None;
        self.sources = Vec::new();
        if let Some(grant) = grant {
            #[allow(clippy::cast_precision_loss)]
            let exp = grant_contents(&grant.grant).map_or(now, |g| g.exp as f64);
            self.renew_at = exp - RENEW.min((exp - now) / 4.0);
            self.grant = Some(grant.grant);
            if named {
                self.sources = grant.sources.unwrap_or_default();
            }
        }
    }

    /// A maintenance of the server gives no other grant: a mirror goes on for as
    /// long as this one lasts. `now` is the server's time.
    pub fn ungranted(&mut self, now: f64) {
        #[allow(clippy::cast_precision_loss)]
        let exp = (self.grant.as_deref())
            .and_then(grant_contents)
            .map_or(now, |g| g.exp as f64);
        if now < exp {
            self.due = false;
            self.renew_at = exp;
        } else {
            self.granted(None, false, now);
        }
        self.unanswered = true;
    }

    /// The grant to send.
    pub fn grant(&self) -> Option<&str> {
        self.grant.as_deref()
    }

    /// Whether to ask the server for another grant before the next request
    /// (L-19.7-12): it is about to expire, or a source refused it.
    pub fn needs_grant(&self, now: f64) -> bool {
        (self.due || now >= self.renew_at) && self.places().iter().any(Place::takes_grant)
    }

    /// The sources the grant names that may still be tried, in their order.
    pub fn named(&self) -> Vec<Place> {
        self.sources
            .iter()
            .filter(|s| !self.left.contains(&s.url) && !self.memory.banned(&s.url))
            .map(|s| Place {
                url: s.url.clone(),
                via: Via::Named(s.spki.clone()),
            })
            .collect()
    }

    /// What may still be asked before the server.
    fn places(&self) -> Vec<Place> {
        let mut places = self.named();
        places.extend(
            self.others
                .iter()
                .filter(|p| !self.left.contains(&p.url))
                .filter(|p| self.grant.is_some() || !p.takes_grant())
                .cloned(),
        );
        places
    }

    /// The place to ask: the same while it serves, else the next one, and the
    /// server when none is left. One that asked to come back later is passed by
    /// until then; when all did, the first that may be asked again.
    pub fn current(&mut self) -> Place {
        let server = Place {
            url: self.server.clone(),
            via: Via::Server,
        };
        if let Some(near) = &mut self.near {
            let (later, now) = (&self.later, self.memory.now());
            let wait = |url: &str| later.get(url).map_or(0.0, |later| later.left(now));
            return near
                .current(&self.left, self.memory, wait)
                .unwrap_or(server);
        }
        let mut places = self.places();
        let same = |p: &Place| Some(&p.url) == self.current.as_ref();
        let free = |p: &Place| self.left(&p.url) <= 0.0;
        let at = places
            .iter()
            .position(|p| same(p) && free(p))
            .or_else(|| places.iter().position(free));
        if let Some(at) = at {
            let place = places.swap_remove(at);
            self.current = Some(place.url.clone());
            return place;
        }
        places.into_iter().fold(server, |first, place| {
            if self.left(&place.url) < self.left(&first.url) {
                place
            } else {
                first
            }
        })
    }

    /// The seconds before `url` may be asked again.
    fn left(&self, url: &str) -> f64 {
        self.later
            .get(url)
            .map_or(0.0, |later| later.left(self.memory.now()))
    }

    /// The place to wait for before the next request, what it said of itself
    /// and for how many seconds; `None` when one may be asked now. It may be
    /// asked once this was called.
    pub fn delay(&mut self) -> Option<(Source, Option<Pace>, f64)> {
        if self.trial().is_some() {
            return None;
        }
        let place = self.current();
        let left = self.left(&place.url);
        if place.via != Via::Server
            && let Some(near) = &self.near
        {
            // Never past the time to try the server again
            let until = near.server_in(self.memory.now());
            if until < left {
                let said = self.later.get(&place.url).and_then(|later| later.pace);
                return Some((place.via.source(), said, until));
            }
        }
        let later = self.later.get_mut(&place.url).filter(|_| left > 0.0)?;
        later.over();
        Some((place.via.source(), later.pace, left))
    }

    /// Whether a source is only passed by for now: the server is then asked for
    /// a range, and not for all the rest.
    fn waiting(&self) -> bool {
        self.places().iter().any(|p| self.left(&p.url) > 0.0)
    }

    /// Whether `error` asks to come back to `place` later, which is then passed
    /// by until that time and not left (Annex B.2): never for more than
    /// `patience` seconds in all without a byte.
    pub fn holds(&mut self, place: &Place, error: &Error, patience: f64, jitter: f64) -> bool {
        let now = self.memory.now();
        let mut later = self.later.remove(&place.url).unwrap_or_default();
        let held = later.asked(error, now, patience, jitter).is_some();
        if held {
            self.later.insert(place.url.clone(), later);
        }
        held
    }

    /// Measures the first of the grant's sources, three at most, before one is
    /// kept (L-19.7-20): those whose rate is not known from another file.
    fn measure(&mut self) {
        let named = self.named();
        self.first = self
            .sources
            .iter()
            .filter(|s| named.iter().any(|p| p.url == s.url))
            .take(MEASURED_LIMIT)
            .map(|s| (s.url.clone(), s.load.clone()))
            .collect();
        if self.first.len() < 2 {
            return;
        }
        self.trial = self
            .first
            .iter()
            .filter(|(url, _)| self.memory.rate(url).is_none())
            .map(|(url, _)| url.clone())
            .collect();
        if self.trial.is_empty() {
            self.choose();
        }
    }

    /// The next source to measure; `None` once each was.
    fn trial(&mut self) -> Option<Place> {
        while let Some(url) = self.trial.front() {
            let found = self.named().into_iter().find(|p| p.url == *url);
            if found.is_some() && self.left(url) <= 0.0 {
                return found;
            }
            self.tried();
        }
        None
    }

    fn tried(&mut self) {
        self.trial.pop_front();
        if self.trial.is_empty() {
            self.choose();
        }
    }

    fn choose(&mut self) {
        let named = self.named();
        let rates: Vec<Option<f64>> = self
            .first
            .iter()
            .map(|(url, _)| {
                let open = named.iter().any(|p| p.url == *url);
                open.then(|| self.memory.rate(url)).flatten()
            })
            .collect();
        let loads: Vec<Option<&str>> = self.first.iter().map(|(_, l)| l.as_deref()).collect();
        if let Some((url, _)) = choose_source(&loads, &rates).and_then(|at| self.first.get(at)) {
            self.current = Some(url.clone());
        }
    }

    /// A range came whole and right, at `rate` bytes per second.
    fn served(&mut self, place: &Place, rate: f64) {
        self.memory.measured(&place.url, rate);
        if self.trial.front() == Some(&place.url) {
            self.tried();
        }
    }

    /// Whether a source may be left for being slower than it was: once a
    /// minute at most (L-19.7-22).
    fn may_change(&self) -> bool {
        self.changed
            .is_none_or(|when| self.memory.now() - when >= CHANGE_SECONDS)
    }

    /// What comes after a place that failed (L-19.7-9 to L-19.7-11): nothing
    /// more of this file from it, and of any other for an hour when it gave
    /// other bytes; a `403` first asks for another grant, once.
    ///
    /// # Errors
    ///
    /// `error` again when the server was the place: nothing comes after it. The
    /// server's, when no holder of a permit is left either.
    pub fn failed(&mut self, place: &Place, error: Error, slow: Option<f64>) -> Result<()> {
        if place.via == Via::Server {
            return Err(error);
        }
        if let (Via::Holder { rank, .. }, Some(near)) = (&place.via, &mut self.near)
            && near.slowed(*rank, slow, &self.left, self.memory)
        {
            self.changed = Some(self.memory.now());
            return Ok(());
        }
        if matches!(error, Error::Integrity(_)) {
            if matches!(place.via, Via::Named(_) | Via::Holder { .. }) {
                self.memory.lied(&place.url);
            }
        } else {
            let status = match &error {
                Error::UnexpectedResponse { status, .. } => *status,
                _ => None,
            };
            if place.takes_grant()
                && after_source(status, false) == AfterSource::Grant
                && self.refused.insert(place.url.clone())
            {
                self.due = true;
                return Ok(());
            }
            if slow.is_some() {
                self.changed = Some(self.memory.now());
            }
        }
        self.left.insert(place.url.clone());
        match &self.near {
            Some(near) => near.nobody(&self.left, self.memory),
            None => Ok(()),
        }
    }
}

/// The bytes `start` to `end`, inclusive, to ask of `place`.
#[derive(Debug, Clone)]
pub(super) struct Ask {
    pub place: Place,
    pub start: u64,
    pub end: u64,
}

/// How the bytes are checked.
enum Check {
    /// Chunk by chunk, by the server's index (L-22.5-2).
    Chunks(CheckedChunks),
    /// Whole, at the end.
    Whole(Sha256, u64),
}

/// A file read by a [`Route`], from its first byte.
///
/// With the server's index, what it gives is whole chunks, each checked, and a
/// source that fails costs the chunk it was sending. Without one, it gives the
/// bytes as they come, worth nothing until [`finish`](Self::finish).
pub(super) struct FileReader<'a> {
    pub route: Route<'a>,
    expected: Expected<'a>,
    reading: Reading,
    check: Check,
    /// The places that gave bytes kept.
    served: Vec<Place>,
    /// What is held was taken unchecked, without an index.
    resumed: bool,
    /// Where it stops: the file's end, or a part's.
    until: u64,
    /// Of the range asked: its length, what came of it, the seconds it was waited for.
    asked: u64,
    /// The ranges asked for.
    pub asks: usize,
    got: u64,
    waited: f64,
    window: (u64, f64),
    best: f64,
    /// The rate at which the source was found too slow.
    slow: Option<f64>,
}

#[allow(clippy::cast_precision_loss)]
fn rate_of(bytes: u64, seconds: f64) -> f64 {
    bytes as f64 / seconds.max(1e-6)
}

impl<'a> FileReader<'a> {
    pub fn new(
        expected: Expected<'a>,
        index: Option<&ChunkList>,
        mut route: Route<'a>,
        reading: Reading,
    ) -> Self {
        // Without an index, nothing would tell which of two sources lied.
        if index.is_some() && expected.size >= reading.measure_from {
            route.measure();
        }
        Self {
            route,
            expected,
            reading,
            check: index.map_or_else(
                || Check::Whole(Sha256::new(), 0),
                |index| Check::Chunks(CheckedChunks::new(index)),
            ),
            served: Vec::new(),
            resumed: false,
            until: expected.size,
            asked: 0,
            asks: 0,
            got: 0,
            waited: 0.0,
            window: (0, 0.0),
            best: 0.0,
            slow: None,
        }
    }

    /// Reads the bytes `start` to `end`, inclusive, whose chunks are `index`'s:
    /// what [`finish`](Self::finish) checks is then the caller's to check.
    pub fn part(&mut self, index: &ChunkList, start: u64, end: u64) {
        self.check = Check::Chunks(CheckedChunks::part(index, start, end));
        self.until = end + 1;
    }

    /// Whether each chunk is checked before it is given.
    pub fn by_chunks(&self) -> bool {
        matches!(self.check, Check::Chunks(_))
    }

    /// The bytes kept so far.
    pub fn offset(&self) -> u64 {
        match &self.check {
            Check::Chunks(chunks) => chunks.offset(),
            Check::Whole(_, size) => *size,
        }
    }

    pub fn finished(&self) -> bool {
        self.offset() == self.until
    }

    /// The clock its waits are counted with.
    pub fn now(&self) -> f64 {
        self.route.memory.now()
    }

    /// Takes the chunks an interrupted call left in `sink`, each checked
    /// again, and drops what follows them. Without an index they are all taken,
    /// worth nothing until the end, which starts again when they were not the
    /// file's.
    pub fn resume(&mut self, sink: &mut dyn DownloadSink) -> Result<()> {
        let size = sink.held_size()?;
        if size == 0 {
            return Ok(());
        }
        let chunks = match &mut self.check {
            Check::Chunks(chunks) => chunks,
            Check::Whole(..) if size > self.expected.size => return sink.reset(),
            Check::Whole(hasher, taken) => {
                let mut held = sink.held()?;
                let mut buffer = vec![0u8; 64 * 1024];
                loop {
                    let n = std::io::Read::read(&mut held, &mut buffer)
                        .map_err(|e| Error::Transport(format!("what was kept of a file: {e}")))?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(buffer.get(..n).unwrap_or(&[]));
                    *taken += n as u64;
                }
                self.resumed = true;
                return Ok(());
            }
        };
        let blank = chunks.clone();
        {
            let mut held = sink.held()?;
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                let n = std::io::Read::read(&mut held, &mut buffer)
                    .map_err(|e| Error::Transport(format!("what was kept of a file: {e}")))?;
                let data = buffer.get(..n).unwrap_or(&[]);
                if n == 0 || chunks.feed(data, &mut |_| Ok(())).is_err() {
                    break;
                }
            }
        }
        chunks.forget();
        if chunks.offset() < size && !sink.truncate(chunks.offset())? {
            *chunks = blank;
            return sink.reset();
        }
        Ok(())
    }

    /// What to ask, and of which place: a chunk or 4 MiB of one that is
    /// measured, 64 MiB of a source, all that is left of the server unless a
    /// source may be asked again soon.
    pub fn next(&mut self) -> Ask {
        let trial = self.route.trial();
        let measured = trial.is_some();
        let place = trial.unwrap_or_else(|| self.route.current());
        let start = self.offset();
        let limit = if measured {
            self.reading.measure
        } else if place.via == Via::Server && !self.route.waiting() {
            self.expected.size
        } else if self.route.near.is_some() {
            Near::longest(self.route.memory.rate(&place.url), &self.reading)
        } else {
            self.reading.range
        };
        let end = match &mut self.check {
            Check::Chunks(chunks) => {
                chunks.forget();
                chunks.end_of(limit)
            }
            Check::Whole(..) => start.saturating_add(limit).min(self.expected.size),
        };
        self.asked = end - start;
        self.asks += 1;
        self.got = 0;
        self.waited = 0.0;
        self.window = (0, 0.0);
        self.slow = None;
        self.best = self.route.memory.rate(&place.url).unwrap_or(0.0);
        Ask {
            place,
            start,
            end: end.saturating_sub(1),
        }
    }

    /// Counts `length` bytes of the range asked, that came after `waited`
    /// seconds: the rate of the source when it was already too slow to go on
    /// with (Annex B.19), and these bytes are not to be read.
    ///
    /// # Errors
    ///
    /// [`Error::Integrity`] for more bytes than asked (L-19.1-3).
    pub fn came(&mut self, ask: &Ask, length: usize, waited: f64) -> Result<Option<f64>> {
        if self.slow.is_some() {
            return Ok(self.slow);
        }
        let length = length as u64;
        self.got += length;
        self.waited += waited;
        if self.got > self.asked {
            return Err(Error::Integrity(format!(
                "{}: more than the {} bytes asked for",
                ask.place.url, self.asked
            )));
        }
        let (bytes, seconds) = (self.window.0 + length, self.window.1 + waited);
        if seconds < self.reading.silence {
            self.window = (bytes, seconds);
            return Ok(None);
        }
        let rate = rate_of(bytes, seconds);
        self.window = (0, 0.0);
        if ask.place.via != Via::Server {
            let slow =
                rate < self.reading.slowest || (rate < self.best / 2.0 && self.route.may_change());
            self.slow = (slow && self.route.leaves(rate)).then_some(rate);
        }
        self.best = self.best.max(rate);
        Ok(None)
    }

    /// What may be kept of `data`, once it is checked: a whole chunk with an
    /// index, the bytes as they come without one, `None` when more is needed.
    ///
    /// # Errors
    ///
    /// [`Error::Integrity`] for a chunk that is not the server's, of which
    /// nothing is given (L-22.5-4).
    pub fn take(&mut self, ask: &Ask, data: &mut &[u8]) -> Result<Option<Vec<u8>>> {
        let body = match &mut self.check {
            Check::Chunks(chunks) => chunks.take(data)?,
            Check::Whole(hasher, size) => {
                hasher.update(*data);
                *size += data.len() as u64;
                Some(std::mem::take(data).to_vec())
            }
        };
        if body.is_some() {
            self.route.later.remove(&ask.place.url);
            if !self.served.contains(&ask.place) {
                self.served.push(ask.place.clone());
            }
        }
        Ok(body)
    }

    /// The range is over.
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] unless all of it came.
    pub fn ended(&mut self, ask: &Ask) -> Result<()> {
        if self.got != self.asked {
            return Err(Error::Transport(format!(
                "{}: {} of the {} bytes asked for",
                ask.place.url, self.got, self.asked
            )));
        }
        if ask.place.via != Via::Server && self.got >= self.reading.measure.min(self.expected.size)
        {
            let rate = rate_of(self.got, self.waited);
            self.route.served(&ask.place, rate);
        }
        Ok(())
    }

    /// Whether the whole file is its document's; `false` when sources gave it
    /// unchecked, or an interrupted call left some of it, and it is not: all is to be thrown away and read again, which
    /// the next call of [`next`](Self::next) does without them (L-19.7-9).
    ///
    /// # Errors
    ///
    /// [`Error::Integrity`] when the server alone answers for it: its index
    /// does not agree with its document (L-22.5-3), or its own bytes do not.
    pub fn finish(&mut self) -> Result<bool> {
        let hasher = match &self.check {
            Check::Chunks(chunks) => return chunks.finish().map(|()| true),
            Check::Whole(hasher, _) => hasher.clone(),
        };
        let got = to_hex(&hasher.finalize());
        if got.eq_ignore_ascii_case(self.expected.sha256) {
            return Ok(true);
        }
        let error = Error::Integrity(format!(
            "SHA-256 {got}, the document says {}",
            self.expected.sha256
        ));
        let served = std::mem::take(&mut self.served);
        if std::mem::take(&mut self.resumed) {
            // No telling whether what was left was wrong, or a source now.
            self.check = Check::Whole(Sha256::new(), 0);
            return Ok(false);
        }
        if served.iter().all(|p| p.via == Via::Server) {
            return Err(error);
        }
        // Of several, no telling which one lied: none serves this file again.
        let alone = served.len() == 1;
        for place in served.iter().filter(|p| p.via != Via::Server) {
            let why = if alone {
                error.clone()
            } else {
                Error::Transport(error.to_string())
            };
            self.route.failed(place, why, None)?;
        }
        self.check = Check::Whole(Sha256::new(), 0);
        Ok(false)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::chunks::{Chunker, index_file};
    use crate::digest::sha256_hex;
    use crate::peers::sign_grant;
    use crate::problem::problem_error;
    use crate::signatures::DeviceKey;

    const SIZE: u64 = 65_536;
    const READING: Reading = Reading {
        range: 4 * SIZE,
        measure: SIZE,
        measure_from: SIZE,
        silence: 10.0,
        slowest: SLOWEST,
    };

    /// A memory whose clock is in milliseconds.
    fn memory() -> (MirrorMemory, Arc<AtomicU64>) {
        let now = Arc::new(AtomicU64::new(0));
        let clock = Arc::clone(&now);
        #[allow(clippy::cast_precision_loss)]
        let clock = move || clock.load(Ordering::SeqCst) as f64 / 1000.0;
        (MirrorMemory::with_clock(Arc::new(clock)), now)
    }

    fn url(i: usize) -> String {
        format!("https://m{i}.example.org/f")
    }

    /// A grant good for 400 s from 1000, that names `loads`.
    fn grant(data: &[u8], loads: &[Option<&str>]) -> Grant {
        let (sha256, size) = (sha256_hex(data), i64::try_from(data.len()).unwrap());
        let key = DeviceKey::from_seed([7; 32]);
        let sources = loads.iter().enumerate().map(|(i, load)| GrantSource {
            load: load.map(str::to_owned),
            ..GrantSource::new(url(i))
        });
        Grant {
            grant: sign_grant(&key, "u", &sha256, size, 1400).unwrap(),
            sha256,
            size,
            sources: Some(sources.collect()),
            ..Grant::default()
        }
    }

    fn route<'a>(memory: &'a MirrorMemory, data: &[u8], loads: &[Option<&str>]) -> Route<'a> {
        let mut route = Route::new("https://s.example.org/f".to_owned(), Vec::new(), memory);
        route.granted(Some(grant(data, loads)), true, 1000.0);
        route
    }

    /// The source and the bytes of what is asked next, answered at `rate` bytes per second.
    fn serve(reader: &mut FileReader<'_>, data: &[u8], rate: f64) -> (String, u64, u64) {
        let ask = reader.next();
        let body = &data[usize::try_from(ask.start).unwrap()..=usize::try_from(ask.end).unwrap()];
        #[allow(clippy::cast_precision_loss)]
        let seconds = body.len() as f64 / rate;
        assert_eq!(reader.came(&ask, body.len(), seconds).unwrap(), None);
        let mut rest = body;
        while !rest.is_empty() {
            reader.take(&ask, &mut rest).unwrap();
        }
        reader.ended(&ask).unwrap();
        (ask.place.url, ask.start, ask.end)
    }

    fn file() -> (Vec<u8>, ChunkList) {
        let data: Vec<u8> = (0..10 * SIZE + 123).map(|i| (i % 251) as u8).collect();
        let length = data.len() as u64;
        let index = index_file(&mut data.as_slice(), length, Chunker::Fixed, Some(SIZE));
        (data, index.unwrap().0)
    }

    #[test]
    // L-19.7-20 L-19.7-21: three at most, with bytes needed anyway; what was learnt serves the next file.
    fn the_first_sources_are_measured_and_the_fastest_kept() {
        let (data, index) = file();
        let expected = Expected {
            sha256: &index.sha256,
            size: index.size,
        };
        let (memory, _) = memory();
        let loads = [None, None, Some("high"), None];
        let mut reader = FileReader::new(
            expected,
            Some(&index),
            route(&memory, &data, &loads),
            READING,
        );
        let rates = [1e6, 3e6, 9e6];
        for (i, rate) in rates.into_iter().enumerate() {
            let start = i as u64 * SIZE;
            let asked = (url(i), start, start + SIZE - 1);
            assert_eq!(serve(&mut reader, &data, rate), asked);
        }
        // The third is the fastest, under a high load: the second, three times the first.
        let end = index.size - 1;
        let second = |start, end| (url(1), start, end);
        assert_eq!(
            serve(&mut reader, &data, 3e6),
            second(3 * SIZE, 7 * SIZE - 1)
        );
        assert_eq!(serve(&mut reader, &data, 3e6), second(7 * SIZE, end));
        assert!(reader.finished() && reader.finish().unwrap());
        let mut next = FileReader::new(
            expected,
            Some(&index),
            route(&memory, &data, &loads),
            READING,
        );
        assert_eq!(next.next().place.url, url(1));
    }

    #[test]
    // L-19.7-20: one that fails while it is measured costs nothing.
    fn a_source_that_fails_its_measure_is_passed_by() {
        let (data, index) = file();
        let expected = Expected {
            sha256: &index.sha256,
            size: index.size,
        };
        let (memory, _) = memory();
        let route = route(&memory, &data, &[None, None]);
        let mut reader = FileReader::new(expected, Some(&index), route, READING);
        let ask = reader.next();
        let lost = Error::Transport("lost".to_owned());
        reader.route.failed(&ask.place, lost, None).unwrap();
        assert_eq!(serve(&mut reader, &data, 1e6), (url(1), 0, SIZE - 1));
        assert_eq!(reader.next().place.url, url(1));
    }

    #[test]
    // L-19.7-12: the grant is asked for again before it expires, and the new answer's sources followed.
    fn a_grant_about_to_expire_is_renewed() {
        let (data, _) = file();
        let (memory, _) = memory();
        let mut route = route(&memory, &data, &[None]);
        assert!(!route.needs_grant(1339.0) && route.needs_grant(1340.0));
        route.granted(Some(grant(&data, &[None, None])), true, 1340.0);
        assert_eq!(route.named().len(), 2);
        // No grant any more: only the server is left, and asks for none.
        route.granted(None, true, 1390.0);
        assert!(!route.needs_grant(1399.0));
        assert_eq!(route.current().via, Via::Server);
    }

    #[test]
    // L-19.7-22: half the rate it had for 10 seconds; not again before a minute.
    fn a_slow_source_is_changed_once_a_minute() {
        let data = vec![7u8; 2_000_000];
        let sha256 = sha256_hex(&data);
        let expected = Expected {
            sha256: &sha256,
            size: 2_000_000,
        };
        let (memory, now) = memory();
        for i in 0..3 {
            memory.measured(&url(i), 200_000.0);
        }
        let route = route(&memory, &data, &[None, None, None]);
        let reading = Reading {
            range: 2_000_000,
            ..READING
        };
        let mut reader = FileReader::new(expected, None, route, reading);
        // 50 KB/s: above the floor, under half of what it gave.
        let slowly = |reader: &mut FileReader<'_>| {
            let ask = reader.next();
            let slow = (0..3).any(|_| {
                now.fetch_add(6_000, Ordering::SeqCst);
                reader.came(&ask, 300_000, 6.0).unwrap().is_some()
            });
            (ask.place, slow)
        };
        let (first, slow) = slowly(&mut reader);
        assert!(slow && first.url == url(0));
        let why = Error::Transport("slow".to_owned());
        reader.route.failed(&first, why, Some(50_000.0)).unwrap();
        let (second, slow) = slowly(&mut reader);
        assert!(!slow && second.url == url(1), "still within the minute");
        // One that gives next to nothing is left at any time.
        let ask = reader.next();
        assert_eq!(reader.came(&ask, 10, 11.0).unwrap(), None);
        assert!(reader.came(&ask, 10, 0.1).unwrap().is_some());
    }

    #[test]
    // Annex B.2: passed by for the time it says, the server serving meanwhile, then asked again.
    fn a_source_that_says_later_is_asked_again_then() {
        let (data, index) = file();
        let expected = Expected {
            sha256: &index.sha256,
            size: index.size,
        };
        let (memory, now) = memory();
        let route = route(&memory, &data, &[None]);
        let mut reader = FileReader::new(expected, Some(&index), route, READING);
        let holds = |reader: &mut FileReader<'_>, place: &Place, seconds: &str| {
            let later = problem_error(429, b"", Some(seconds)).into();
            reader.route.holds(place, &later, 600.0, 0.0)
        };
        let ask = reader.next();
        assert!(holds(&mut reader, &ask.place, "5"));
        assert_eq!(reader.route.delay(), None);
        // A range of the server's, and not all the rest.
        let server = "https://s.example.org/f".to_owned();
        assert_eq!(serve(&mut reader, &data, 1e6), (server, 0, 4 * SIZE - 1));
        now.fetch_add(5_000, Ordering::SeqCst);
        let mirror = (url(0), 4 * SIZE, 8 * SIZE - 1);
        assert_eq!(serve(&mut reader, &data, 1e6), mirror);
        // When all say later, the first that may be asked again is waited for.
        let ask = reader.next();
        assert!(holds(&mut reader, &ask.place, "9"));
        let ask = reader.next();
        assert_eq!(ask.place.via, Via::Server);
        assert!(holds(&mut reader, &ask.place, "7"));
        assert_eq!(reader.route.delay(), Some((Source::Server, None, 7.0)));
        assert_eq!(reader.next().place.via, Via::Server);
        // One that asks for too long in all is no longer waited for.
        assert!(!holds(&mut reader, &ask.place, "594"));
    }

    #[test]
    fn more_bytes_than_asked_are_refused() {
        let (data, index) = file();
        let expected = Expected {
            sha256: &index.sha256,
            size: index.size,
        };
        let (memory, _) = memory();
        let mut reader = FileReader::new(expected, None, route(&memory, &data, &[None]), READING);
        let ask = reader.next();
        let more = usize::try_from(4 * SIZE + 1).unwrap();
        assert!(matches!(
            reader.came(&ask, more, 0.0),
            Err(Error::Integrity(_))
        ));
    }
}
