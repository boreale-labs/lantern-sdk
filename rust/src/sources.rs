//! The sources of a grant (SPEC.md § 19.7): mirrors that serve a file to the
//! holder of a grant, which a server names in the grant's answer, in the order
//! to try them.
//!
//! A source is trusted for nothing: the size, the SHA-256 and the chunk index
//! are the server's, and the server is always the last source. What a client
//! decides of them is here, without any input or output: which it may try
//! ([`usable_sources`]), over which connection it sends the grant
//! ([`source_trusted`]), what it does of an answer ([`after_source`]), which it
//! takes when it measures several ([`choose_source`]), and what it remembers of
//! them for an hour ([`MirrorMemory`]). [`Client::download_via`] does all of it
//! with [`Sources::with_grant_sources`]; a server names them with
//! `PeersOptions::sources`. Test vectors: `vectors/sources.json`.
//!
//! [`Client::download_via`]: crate::client::Client::download_via
//! [`Sources::with_grant_sources`]: crate::client::Sources::with_grant_sources

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use serde::{Deserialize, Deserializer};
use serde_json::Value;
use url::Url;

use crate::generated::models::GrantSource;
use crate::peers::{MIRRORS_LIMIT, lower_hex, mirror_allowed};

/// The sources of a grant, at most (SPEC.md § 13).
pub const SOURCES_LIMIT: usize = MIRRORS_LIMIT;
/// The sources a client measures, at most (SPEC.md § 19.7, L-19.7-20).
pub const MEASURED_LIMIT: usize = 3;
/// How busy a mirror is, as its server says it.
pub const LOADS: [&str; 3] = ["low", "medium", "high"];
/// A source that lied is not tried for another file before this many seconds
/// (L-19.7-10).
pub const LIAR_SECONDS: f64 = 3600.0;
/// A client leaves a source for its slowness at most once in this many seconds
/// (L-19.7-22).
pub const CHANGE_SECONDS: f64 = 60.0;

/// The mirrors a [`MirrorMemory`] keeps, at most.
const MEMORY_LIMIT: usize = 256;

impl GrantSource {
    /// The mirror that serves the file at `url`, whose certificate the CA store
    /// vouches for.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Self::default()
        }
    }

    /// With the fingerprint of its certificate's key (SHA-256 of the SPKI,
    /// lower-case hex), for one no authority vouches for.
    #[must_use]
    pub fn with_spki(mut self, spki: impl Into<String>) -> Self {
        self.spki = Some(spki.into());
        self
    }

    /// With how busy it is: one of [`LOADS`].
    #[must_use]
    pub fn with_load(mut self, load: impl Into<String>) -> Self {
        self.load = Some(load.into());
        self
    }
}

fn https(url: &str) -> bool {
    url.get(..6)
        .is_some_and(|s| s.eq_ignore_ascii_case("https:"))
}

/// Of a grant answer's `sources`, those a client may try, in their order
/// (L-19.7-5): an address of a mirror's form (§ 19.2) and an `spki`, when there
/// is one, of 64 digits of lower-case hex, with HTTPS. The others are skipped,
/// one with a wrong `spki` (`null` included) never read as one without; none
/// for anything that is not a list. A `load` this library does not know is
/// dropped, and its source kept.
#[must_use]
pub fn usable_sources(value: &Value) -> Vec<GrantSource> {
    let items = value.as_array().map(Vec::as_slice).unwrap_or_default();
    items
        .iter()
        .take(SOURCES_LIMIT)
        .filter_map(|item| {
            let mut source = item.as_object()?.clone();
            let url = source.get("url")?.as_str()?;
            if !mirror_allowed(url) {
                return None;
            }
            if let Some(spki) = source.get("spki")
                && !(https(url) && spki.as_str().is_some_and(lower_hex))
            {
                return None;
            }
            let known = |load: &Value| load.as_str().is_some_and(|l| LOADS.contains(&l));
            if !source.get("load").is_none_or(known) {
                source.remove("load");
            }
            serde_json::from_value(Value::Object(source)).ok()
        })
        .collect()
}

/// The reader of a grant's `sources`: source by source, so that one a client
/// cannot use costs neither the others nor the grant.
pub(crate) fn lenient<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<GrantSource>>, D::Error> {
    let value = Option::<Value>::deserialize(d)?;
    Ok(value.filter(Value::is_array).map(|v| usable_sources(&v)))
}

/// Whether the grant may go to `source` over this connection (L-19.7-6):
/// `presented` is the fingerprint of the certificate it shows (`None` over
/// plain HTTP), `vouched` whether the CA store accepts it for that name. An
/// `spki` stands in for the CA store; without one the store alone decides, and
/// nobody is asked (L-19.7-18).
#[must_use]
pub fn source_trusted(source: &GrantSource, presented: Option<&str>, vouched: bool) -> bool {
    if !https(&source.url) {
        return true;
    }
    match &source.spki {
        Some(spki) => presented == Some(spki),
        None => vouched,
    }
}

/// What a client does of a source's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterSource {
    /// The bytes match: keep them.
    Keep,
    /// They do not: drop them, and this source for this file (L-19.7-9).
    Drop,
    /// The grant may have expired: ask the server for another, once.
    Grant,
    /// Go on with the next source, the server last (L-19.7-11).
    Next,
}

/// What a client does of a source's answer: `status` is `None` when it did not
/// answer or stopped, `intact` whether what it sent matched its SHA-256.
#[must_use]
pub fn after_source(status: Option<u16>, intact: bool) -> AfterSource {
    match status {
        Some(200 | 206) if intact => AfterSource::Keep,
        Some(200 | 206) => AfterSource::Drop,
        Some(403) => AfterSource::Grant,
        _ => AfterSource::Next,
    }
}

/// The place of the source a client that measures reads from (L-19.7-21):
/// `rates` are the bytes per second of the first ones (three at most), `None`
/// for one that failed, `loads` what the server says of each. The first that
/// answers, unless others are at least twice as fast and not under a high load:
/// then the fastest. `None` when all failed.
#[must_use]
pub fn choose_source(loads: &[Option<&str>], rates: &[Option<f64>]) -> Option<usize> {
    let mut answered = rates
        .iter()
        .take(MEASURED_LIMIT)
        .enumerate()
        .filter_map(|(place, rate)| rate.map(|rate| (place, rate)));
    let (first, base) = answered.next()?;
    let mut best: Option<(usize, f64)> = None;
    for (place, rate) in answered {
        let busy = loads.get(place).copied().flatten() == Some("high");
        if rate >= 2.0 * base && !busy && best.is_none_or(|(_, most)| rate > most) {
            best = Some((place, rate));
        }
    }
    Some(best.map_or(first, |(place, _)| place))
}

/// The mirror an address is on: its scheme, host and port.
fn origin_of(url: &str) -> String {
    Url::parse(url).map_or_else(
        |_| url.to_owned(),
        |u| {
            format!(
                "{}://{}:{}",
                u.scheme(),
                u.host_str().unwrap_or_default(),
                u.port_or_known_default().unwrap_or_default()
            )
        },
    )
}

#[derive(Debug, Clone, Copy, Default)]
struct Known {
    lied: Option<f64>,
    rate: Option<(f64, f64)>,
    used: f64,
}

/// What a client learnt of its server's mirrors, for an hour, told to nobody:
/// which one lied (L-19.7-10) and how fast each was from here. Keep one per
/// server for as long as the application runs: clients of that server may
/// share it, from several threads.
pub struct MirrorMemory {
    clock: Arc<dyn Fn() -> f64 + Send + Sync>,
    mirrors: Mutex<HashMap<String, Known>>,
}

impl std::fmt::Debug for MirrorMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MirrorMemory")
            .field("mirrors", &self.mirrors().len())
            .finish_non_exhaustive()
    }
}

impl Default for MirrorMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl MirrorMemory {
    /// An empty memory.
    #[must_use]
    pub fn new() -> Self {
        let start = Instant::now();
        Self::with_clock(Arc::new(move || start.elapsed().as_secs_f64()))
    }

    /// An empty memory whose hour, and the sources' speed, are counted with
    /// `clock`: seconds that only go up.
    #[must_use]
    pub fn with_clock(clock: Arc<dyn Fn() -> f64 + Send + Sync>) -> Self {
        Self {
            clock,
            mirrors: Mutex::default(),
        }
    }

    fn mirrors(&self) -> MutexGuard<'_, HashMap<String, Known>> {
        self.mirrors.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn now(&self) -> f64 {
        (self.clock)()
    }

    fn note(&self, url: &str, change: impl FnOnce(&mut Known, f64)) {
        let now = self.now();
        let mut mirrors = self.mirrors();
        let known = mirrors.entry(origin_of(url)).or_default();
        change(known, now);
        known.used = now;
        if mirrors.len() > MEMORY_LIMIT
            && let Some(oldest) = mirrors
                .iter()
                .min_by(|a, b| a.1.used.total_cmp(&b.1.used))
                .map(|(origin, _)| origin.clone())
        {
            mirrors.remove(&oldest);
        }
    }

    fn known(&self, url: &str) -> Known {
        let known = self.mirrors().get(&origin_of(url)).copied();
        known.unwrap_or_default()
    }

    /// The mirror at `url` gave other bytes than its server's.
    pub fn lied(&self, url: &str) {
        self.note(url, |known, now| known.lied = Some(now));
    }

    /// Whether the mirror at `url` lied within the hour.
    #[must_use]
    pub fn banned(&self, url: &str) -> bool {
        let lied = self.known(url).lied;
        lied.is_some_and(|when| self.now() - when < LIAR_SECONDS)
    }

    /// The mirror at `url` gave `rate` bytes per second.
    pub fn measured(&self, url: &str, rate: f64) {
        self.note(url, |known, now| known.rate = Some((rate, now)));
    }

    /// The bytes per second the mirror at `url` gave within the hour; `None`
    /// when it is not known.
    #[must_use]
    pub fn rate(&self, url: &str) -> Option<f64> {
        let (rate, when) = self.known(url).rate?;
        (self.now() - when < LIAR_SECONDS).then_some(rate)
    }
}
