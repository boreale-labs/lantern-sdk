//! What a holder checks before it gives a file on a permit (SPEC.md § 27.4): a
//! mirror, or a console that shares, which serves a server's files on
//! `GET <origin>/v1/blobs/sha256/{hex}` while that server is away too.

use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use super::pairing::slow_down;
use super::respond::problem_reply;
use super::time::format_http_date;
use super::{Problem, Reply, Request};
use crate::error::{Error, Result};
use crate::http::is_loopback;
use crate::offline::{
    ASK_EVERY, ASK_TIMEOUT, COVERED, HOLDER_HEADER, NO_CERTIFICATE, PERMIT_HEADER, PROOF_HEADER,
    SKEW, Withdrawn, WithdrawnAnswer, is_permit_account, proof_leads, read_permit, read_proof,
    read_withdrawn,
};
use crate::peers::is_peer_uid;
use crate::signatures::{NonceCache, Take, received_uri, verify_naming};
use crate::vocabulary::is_sha256_hex;

/// How long a request waits for the server's answer, at most: longer than its question.
const PATIENCE: Duration = Duration::from_secs(ASK_TIMEOUT.as_secs() + 5);

/// Why a request on a permit is refused, for the holder's own log alone: its
/// answer never says it (L-27.4-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Why {
    /// The holder has no list of what was withdrawn, or its server refused it one.
    Server,
    /// It came in clear from another device.
    Plain,
    /// The permit is not one of its server's, or it is past.
    Permit,
    /// It is another account's than the one served.
    Account,
    /// It was made for another holder.
    Holder,
    /// Its device did not sign it, or not now, or it was used already.
    Signature,
    /// The permit does not list the file.
    Proof,
    /// Its server took the permit, or the file, back.
    Withdrawn,
    /// Too many requests of this device are remembered: 429, and not 403.
    Busy,
}

/// What a [`Holder`] keeps through a restart (L-27.4-7), in JSON; the same in
/// every language of the SDK.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HolderState {
    /// The last time its server gave, Unix seconds.
    pub time: i64,
    /// Whether its server refused it the list.
    pub refused: bool,
    /// That list, as it was signed.
    pub withdrawn: Option<Value>,
    /// The card its server gave a console that shares (L-27.5-10).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card: Option<String>,
}

/// Asks a holder's server for what was withdrawn: `Client::ask_withdrawn`
/// (feature `client`).
pub type HolderAsk = Arc<dyn Fn() -> WithdrawnAnswer + Send + Sync>;

/// Keeps a holder's state; an error is told to [`HolderOptions::on_error`].
pub type HolderSave = Arc<dyn Fn(&HolderState) -> std::result::Result<(), String> + Send + Sync>;

/// Told why the state could not be kept.
pub type HolderError = Arc<dyn Fn(&str) + Send + Sync>;

/// What a [`Holder`] goes by.
#[derive(Clone)]
#[non_exhaustive]
pub struct HolderOptions {
    /// Its server's uid, read over a connection it authenticated (L-27.4-1).
    pub uid: String,
    /// Its server's grant key (`peers.key`), read the same way.
    pub key: Vec<u8>,
    /// Asks that server for what was withdrawn.
    pub ask: HolderAsk,
    /// What [`Holder::keep`] gave before a restart. Without it, a holder that
    /// starts while its server is away serves nobody (L-27.4-7).
    pub kept: Option<HolderState>,
    /// Keeps the state each time the server was asked, one call at a time.
    pub save: Option<HolderSave>,
    /// Told when `save` fails: what the holder may serve now is served all the same.
    pub on_error: Option<HolderError>,
    /// The value of its own account, the only one served (§ 27.5):
    /// `KeptPermit::says().account`; `None` serves all those of the server.
    pub account: Option<String>,
    /// The fingerprint of the certificate it shows; `None` over plain HTTP,
    /// which it takes on loopback alone.
    pub spki: Option<String>,
    /// The names of a mirror whose certificate another program holds, a proxy on
    /// this device, enough without the fingerprint (`north.example.org`, with its
    /// port unless it is 443).
    pub hosts: Vec<String>,
    /// Its clock, in Unix seconds; the device's by default.
    pub now: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
    /// A clock that counts the time that goes by, asleep too.
    pub elapsed: Option<Arc<dyn Fn() -> Duration + Send + Sync>>,
}

impl HolderOptions {
    /// A holder of the files of the server `uid`, whose grant key is `key`, all
    /// its accounts served, over plain HTTP.
    #[must_use]
    pub fn new(uid: &str, key: &[u8], ask: HolderAsk) -> Self {
        Self {
            uid: uid.to_owned(),
            key: key.to_vec(),
            ask,
            kept: None,
            save: None,
            on_error: None,
            account: None,
            spki: None,
            hosts: Vec::new(),
            now: None,
            elapsed: None,
        }
    }
}

struct Now {
    kept: HolderState,
    withdrawn: Option<Arc<Withdrawn>>,
    /// When the last question began, and when one last ended, by `elapsed`.
    began: Option<Duration>,
    ended: Option<Duration>,
    asking: bool,
    /// The questions that ended.
    answers: u64,
}

struct Inner {
    options: HolderOptions,
    hosts: HashSet<String>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    elapsed: Arc<dyn Fn() -> Duration + Send + Sync>,
    nonces: Mutex<NonceCache>,
    now: Mutex<Now>,
    answered: Condvar,
}

/// Answers whether a request on a permit may have a file (SPEC.md § 27.4). It
/// asks its server each minute what was withdrawn, and goes by the last answer
/// while that server is away.
///
/// ```no_run
/// # use lantern_protocol::server::{Holder, HolderAsk, HolderOptions, Reply, Request};
/// # fn serve(_: &Request, _: &str) -> Reply { unimplemented!() }
/// # fn main() -> lantern_protocol::Result<()> {
/// # let (uid, key, ask): (&str, &[u8], HolderAsk) = unimplemented!();
/// let holder = Holder::new(HolderOptions::new(uid, key, ask))?;
/// holder.watch();
/// // For GET /v1/blobs/sha256/{sha}: refused alike, whether it has the file or not
/// let answer = |request: &Request, sha: &str| match holder.admit(request, sha) {
///     Ok(()) => serve(request, sha),
///     Err(refused) => refused,
/// };
/// # Ok(())
/// # }
/// ```
pub struct Holder {
    inner: Arc<Inner>,
    /// Ends the thread of [`watch`](Self::watch) when the holder is dropped.
    watching: Mutex<Option<Sender<()>>>,
}

impl std::fmt::Debug for Holder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Holder")
            .field("uid", &self.inner.options.uid)
            .finish_non_exhaustive()
    }
}

fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn device_clock() -> i64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since.map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// A clock that goes on while the device sleeps, which the monotonic clock
/// alone may not count: a console that wakes up asked its server long ago. It
/// takes whichever moved the most, the monotonic clock or the device's; a
/// device's clock put back counts for nothing.
fn awake_and_asleep(
    steady: impl Fn() -> Duration + Send + Sync + 'static,
    wall: impl Fn() -> SystemTime + Send + Sync + 'static,
) -> Arc<dyn Fn() -> Duration + Send + Sync> {
    let last = Mutex::new((steady(), wall(), Duration::ZERO));
    Arc::new(move || {
        let mut last = held(&last);
        let (now_steady, now_wall) = (steady(), wall());
        let slept = now_wall.duration_since(last.1).unwrap_or_default();
        let total = last.2 + now_steady.saturating_sub(last.0).max(slept);
        *last = (now_steady, now_wall, total);
        total
    })
}

impl Holder {
    /// A holder of the files of one server.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for options that are not of their form.
    pub fn new(options: HolderOptions) -> Result<Self> {
        if !is_peer_uid(&options.uid) {
            return Err(Error::field("not a server's uid", "uid"));
        }
        if options.key.len() != 32 {
            return Err(Error::field("a grant key is 32 bytes", "key"));
        }
        if options
            .account
            .as_deref()
            .is_some_and(|a| !is_permit_account(a))
        {
            return Err(Error::field(
                "a permit's account is 8 to 64 characters of base64url",
                "account",
            ));
        }
        if options.spki.as_deref().is_some_and(|s| !is_sha256_hex(s)) {
            return Err(Error::field(
                "the SHA-256 of the certificate's key, in lower-case hex",
                "spki",
            ));
        }
        let mut kept = options.kept.clone().unwrap_or_default();
        let withdrawn = kept.withdrawn.as_ref().and_then(|list| {
            read_withdrawn(list.to_string().as_bytes(), &options.uid, &options.key)
        });
        if let Some(list) = &withdrawn {
            kept.time = kept.time.max(list.iat);
        }
        #[allow(clippy::cast_precision_loss)] // a few minutes
        let nonces = NonceCache::new(2.0 * SKEW as f64, 200_000);
        let start = Instant::now();
        Ok(Self {
            inner: Arc::new(Inner {
                hosts: options.hosts.iter().map(|h| h.to_lowercase()).collect(),
                clock: options
                    .now
                    .clone()
                    .unwrap_or_else(|| Arc::new(device_clock)),
                elapsed: options
                    .elapsed
                    .clone()
                    .unwrap_or_else(|| awake_and_asleep(move || start.elapsed(), SystemTime::now)),
                nonces: Mutex::new(nonces),
                now: Mutex::new(Now {
                    kept,
                    withdrawn: withdrawn.map(Arc::new),
                    began: None,
                    ended: None,
                    asking: false,
                    answers: 0,
                }),
                answered: Condvar::new(),
                options,
            }),
            watching: Mutex::default(),
        })
    }

    /// What outlives a restart (L-27.4-7), with the server's uid and key, which
    /// are its owner's to keep.
    #[must_use]
    pub fn keep(&self) -> HolderState {
        held(&self.inner.now).kept.clone()
    }

    /// Takes the card that its server gave a console that shares, by which
    /// clients know it (§ 27.5): what `Client::share_card` returned, each day;
    /// `None` once that server refuses one. `save` has it with the next question,
    /// a minute later at most, and [`keep`](Self::keep) at once. The uid and the
    /// certificate that it names are the console's to keep.
    pub fn set_card(&self, card: Option<String>) {
        held(&self.inner.now).kept.card = card;
    }

    /// That card, for `GET <origin>/v1/offline/cards/{uid}`, after a restart too
    /// (L-27.5-10); `None` without one: 404.
    #[must_use]
    pub fn card(&self) -> Option<String> {
        held(&self.inner.now).kept.card.clone()
    }

    /// The time it goes by, in Unix seconds, which the `Date` of its answers
    /// gives (L-27.4-3): its clock, never before the last time its server gave
    /// (L-27.4-2).
    #[must_use]
    pub fn now(&self) -> i64 {
        self.inner.time(&held(&self.inner.now))
    }

    /// [`now`](Self::now) as a `Date`, for the answers of a file it serves.
    #[must_use]
    pub fn date(&self) -> String {
        format_http_date(self.now())
    }

    /// Asks the server again when it is time, and says whether this holder may
    /// serve on permits (L-27.4-5). It waits for the answer when the last one is
    /// too old to go by.
    #[must_use]
    pub fn follow(&self) -> bool {
        self.inner.follow().is_some()
    }

    /// Asks each minute, in a thread that ends with this holder, so that no
    /// request waits for the answer.
    pub fn watch(&self) {
        let mut watching = held(&self.watching);
        if watching.is_some() {
            return;
        }
        let (keep, ended) = channel::<()>();
        let inner = Arc::downgrade(&self.inner);
        let watch = move || {
            loop {
                let Some(inner) = inner.upgrade() else { return };
                let left = inner.watched();
                drop(inner);
                if ended.recv_timeout(left) != Err(RecvTimeoutError::Timeout) {
                    return;
                }
            }
        };
        // Without a thread, the requests ask
        if thread::Builder::new()
            .name("lantern-holder".to_owned())
            .spawn(watch)
            .is_ok()
        {
            *watching = Some(keep);
        }
    }

    /// Why this request may not have the file `sha`, that of its path; `None`
    /// when it may. A nonce is taken once: ask it once for a request.
    #[must_use]
    pub fn why_not(&self, request: &Request, sha: &str) -> Option<Why> {
        self.inner.check(request, sha).err()
    }

    /// Whether this request, on a permit, may have the file `sha`, that of its
    /// path.
    ///
    /// # Errors
    ///
    /// The answer to give otherwise: the same 403 `forbidden` whatever the
    /// reason, whether this holder has the file or not (L-27.4-8), or 429. The
    /// 404 of a file it does not have is for a request that passed. Give
    /// [`date`](Self::date) as the `Date` of the answers to those too: with it a
    /// client whose clock is wrong signs again (L-27.4-3).
    pub fn admit(&self, request: &Request, sha: &str) -> std::result::Result<(), Reply> {
        let Some(why) = self.why_not(request, sha) else {
            return Ok(());
        };
        let problem = if why == Why::Busy {
            slow_down(60, "Too many requests on this permit.")
        } else {
            let detail = "A permit of this holder's server that lists this file, with its proof, \
                          signed by its device for this holder (SPEC.md § 27.4).";
            Problem::new(403, "forbidden", detail)
        };
        let mut reply = problem_reply(request, &problem);
        reply.headers.set("Date", self.date());
        Err(reply)
    }
}

/// Whether a question of `since` is a minute old, or there was none.
fn due(now: Duration, since: Option<Duration>) -> bool {
    since.is_none_or(|since| now < since || now.saturating_sub(since) >= ASK_EVERY)
}

impl Inner {
    fn time(&self, now: &Now) -> i64 {
        (self.clock)().max(now.kept.time)
    }

    /// Takes the server's answer in.
    fn learn(&self, now: &mut Now, said: &WithdrawnAnswer) {
        if let Some(date) = said.date {
            now.kept.time = now.kept.time.max(date); // of any answer (L-27.4-2)
        }
        match said.status {
            Some(200) => {
                let found = read_withdrawn(&said.document, &self.options.uid, &self.options.key);
                now.kept.refused = found.is_none(); // it no longer signs with the key this holder knows
                let Some(found) = found else { return };
                now.kept.time = now.kept.time.max(found.iat);
                if now.withdrawn.as_ref().is_none_or(|w| found.iat >= w.iat) {
                    // Never an older one (L-27.4-6)
                    now.kept.withdrawn = serde_json::from_slice(&said.document).ok();
                    now.withdrawn = Some(Arc::new(found));
                }
            }
            Some(status) if status < 500 && status != 408 && status != 429 => {
                now.kept.refused = true;
            }
            _ => {}
        }
    }

    /// Asks the server when it is time and nobody else does, one question at a time.
    fn question(self: &Arc<Self>, now: &mut Now) {
        let at = (self.elapsed)();
        if now.asking || !due(at, now.began) {
            return;
        }
        now.began = Some(at);
        now.asking = true;
        // Others wait for the answer: the request that asked may go away
        let inner = Arc::clone(self);
        let asked = thread::Builder::new()
            .name("lantern-holder-ask".to_owned())
            .spawn(move || inner.ask());
        now.asking = asked.is_ok();
    }

    fn ask(&self) {
        let asked = catch_unwind(AssertUnwindSafe(|| (self.options.ask)()));
        let said = asked.unwrap_or_default();
        let state = {
            let mut now = held(&self.now);
            self.learn(&mut now, &said);
            now.ended = Some((self.elapsed)());
            now.kept.clone()
        };
        if let Some(save) = &self.options.save {
            // Before the next question, so that an older state never comes after
            let saved = catch_unwind(AssertUnwindSafe(|| save(&state)));
            let saved = saved.unwrap_or_else(|_| Err("panic".to_owned()));
            if let (Err(error), Some(tell)) = (saved, &self.options.on_error) {
                let _ = catch_unwind(AssertUnwindSafe(|| tell(&error)));
            }
        }
        let mut now = held(&self.now);
        now.asking = false;
        now.answers += 1;
        self.answered.notify_all();
    }

    /// Waits for the question under way, if there is one.
    fn answer<'a>(&self, now: MutexGuard<'a, Now>) -> MutexGuard<'a, Now> {
        let answers = now.answers;
        self.answered
            .wait_timeout_while(now, PATIENCE, |n| n.asking && n.answers == answers)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }

    /// The list to go by, and the time; `None` when this holder may not serve.
    fn follow(self: &Arc<Self>) -> Option<(Arc<Withdrawn>, i64)> {
        let mut now = held(&self.now);
        self.question(&mut now);
        if due((self.elapsed)(), now.ended) {
            now = self.answer(now);
        }
        if now.kept.refused || due((self.elapsed)(), now.ended) {
            return None;
        }
        let list = now.withdrawn.clone()?;
        Some((list, self.time(&now)))
    }

    /// Asks when it is time, and says how long until the next one.
    fn watched(self: &Arc<Self>) -> Duration {
        let mut now = held(&self.now);
        self.question(&mut now);
        let now = self.answer(now);
        let gone = (self.elapsed)().saturating_sub(now.began.unwrap_or_default());
        let left = ASK_EVERY.saturating_sub(gone);
        left.max(Duration::from_millis(100))
    }

    fn check(self: &Arc<Self>, request: &Request, sha: &str) -> std::result::Result<(), Why> {
        let header = |name: &str| request.headers.get(name).unwrap_or("");
        let host = header("Host").trim();
        let mut scheme = "https";
        if !request.secure {
            // The address it came from, and not the Host it names, says whether it stayed on
            // this device (L-27.4-9)
            let from = request.remote.map(|a| a.to_canonical());
            if !from.is_some_and(|a| a.is_loopback()) {
                return Err(Why::Plain);
            }
            // Otherwise from the proxy, on this device, that holds the certificate (L-27.4-11)
            if !self.hosts.contains(&host.to_lowercase()) {
                scheme = "http";
            }
        }
        let target = if request.query.is_empty() {
            request.path.clone()
        } else {
            format!("{}?{}", request.path, request.query)
        };
        let uri = received_uri(scheme, host, &target).map_err(|_| Why::Holder)?;
        let (withdrawn, now) = self.follow().ok_or(Why::Server)?;
        let url = Url::parse(&uri).map_err(|_| Why::Holder)?;
        let secure = url.scheme() == "https";
        if !secure && !is_loopback(url.host_str().unwrap_or("")) {
            return Err(Why::Plain); // never in clear (L-27.4-9)
        }
        let permit = read_permit(header(PERMIT_HEADER), &self.options.uid, &self.options.key)
            .filter(|p| p.exp >= now)
            .ok_or(Why::Permit)?;
        if self
            .options
            .account
            .as_ref()
            .is_some_and(|a| *a != permit.account)
        {
            return Err(Why::Account);
        }
        // Without a certificate it says nothing of one: enough in clear alone, on this device
        let bare = (!secure).then_some(NO_CERTIFICATE);
        let presented = self.options.spki.as_deref().or(bare);
        let mine = presented.is_some_and(|p| header(HOLDER_HEADER) == p);
        let name = uri.split('/').nth(2).unwrap_or("").to_lowercase();
        if !mine && !self.hosts.contains(&name) {
            return Err(Why::Holder); // made for another holder, which sent it on (L-27.4-11)
        }
        let (place, path) = read_proof(header(PROOF_HEADER)).ok_or(Why::Proof)?;
        if !proof_leads(sha, place, permit.count, &path, &permit.root) {
            return Err(Why::Proof);
        }
        if withdrawn.ends(&permit, sha) {
            return Err(Why::Withdrawn);
        }
        let named = COVERED.map(|name| (name, header(name)));
        let (input, value) = (header("Signature-Input"), header("Signature"));
        let signed = verify_naming(&request.method, &uri, &named, input, value, &permit.key)
            .filter(|s| {
                i64::try_from(s.created).is_ok_and(|at| at.abs_diff(now) <= SKEW.unsigned_abs())
            })
            .ok_or(Why::Signature)?;
        // Last: a nonce is remembered for a request that may be served alone, so that others do
        // not fill the memory
        let at = (self.elapsed)().as_secs_f64();
        match held(&self.nonces).take(&signed.keyid, &signed.nonce, at) {
            Take::Taken => Ok(()),
            Take::Replayed => Err(Why::Signature),
            Take::Full => Err(Why::Busy),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// L-27.4-5: a device that slept, whose clock was put right or put back.
    #[test]
    fn counts_the_time_asleep() {
        let (steady, wall) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(1000)));
        let (s, w) = (Arc::clone(&steady), Arc::clone(&wall));
        let clock = awake_and_asleep(
            move || Duration::from_secs(s.load(Ordering::SeqCst)),
            move || SystemTime::UNIX_EPOCH + Duration::from_secs(w.load(Ordering::SeqCst)),
        );
        for (now_steady, now_wall, want) in [
            (10, 1010, 10),
            (20, 1500, 500),
            (30, 900, 510),
            (40, 910, 520),
        ] {
            steady.store(now_steady, Ordering::SeqCst);
            wall.store(now_wall, Ordering::SeqCst);
            assert_eq!(clock(), Duration::from_secs(want));
        }
    }
}
