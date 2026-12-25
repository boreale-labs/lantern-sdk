//! What slows a file while the client reads it (SPEC.md § 6.7, Annex B.2): what
//! its server or its mirror says of itself, and the waits they ask for.

use std::time::Duration;

use crate::error::{Error, Result};
use crate::events::Backoff;
use crate::generated::models::{Maintenance, QueuePlace};
use crate::problem::{ProblemError, ProblemKind};
use crate::transfers::{PACE_HEADER, Pace, read_pace};
use crate::transport::{Headers, Transport};

use super::{Client, Source};

/// The first wait after a `429` that says no time, in milliseconds, doubled each time.
const LATER: u64 = 1000;
/// The most of a wait that passes before the application may stop it.
const STEP: Duration = Duration::from_millis(200);

/// What was heard of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Heard<'a> {
    /// The file's SHA-256, as its document writes it.
    pub sha256: &'a str,
    /// Who said it. What a peer gave is not told in telemetry (L-5.10-59).
    pub source: Source,
    /// What it says of itself; `None` when it says nothing.
    pub pace: Option<Pace>,
    /// Zero as the bytes of a request begin; else it asked to come back later,
    /// and this is the time left.
    pub wait: Duration,
}

/// Hears what slows the files a client reads
/// ([`ClientOptions::pace`](super::ClientOptions::pace)), on the thread that
/// reads them.
///
/// It is a hint for people: show it only once the application saw for itself
/// that it waits for the network (SPEC.md § 6.7).
pub trait PaceWatch: Send + Sync {
    /// As the bytes of each request begin, and once a second while a wait goes on.
    fn heard(&self, heard: &Heard<'_>);

    /// Lets `time` pass, a fifth of a second at most, in a wait the server asked
    /// for. `false` gives the download up, as when its user cancels it:
    /// [`Error::Stopped`]. It sleeps unless the application has something
    /// better, which it needs in WebAssembly, where a thread cannot sleep and
    /// this gives up.
    fn pause(&self, time: Duration) -> bool {
        if cfg!(target_family = "wasm") {
            return false;
        }
        std::thread::sleep(time);
        true
    }

    /// A maintenance of the server (SPEC.md § 4.4) stopped a file, or is still
    /// there once its `retry` is over. `true` waits for its end, however long
    /// ([`longest_wait`](super::ClientOptions::longest_wait) does not count
    /// here), [`heard`](Self::heard) told of it every second, and the file goes
    /// on where it stopped. `false`, the default, gives its error
    /// ([`ProblemKind::InMaintenance`]): what arrived is kept for the next call.
    fn maintenance(&self, now: &Maintenance) -> bool {
        let _ = now;
        false
    }

    /// Whether the application can wait for its turn, on a server that serves
    /// so many devices at a time (SPEC.md § 25). `false`, the default, tells the
    /// server nothing: it sends the bytes, slowly while others wait. `true`
    /// tells it, and [`queue`](Self::queue) then hears where this device stands.
    fn can_wait(&self) -> bool {
        false
    }

    /// A file waits for its turn, and this is where the device stands: told once
    /// at first, then each time the server says it anew. `true`, the default,
    /// waits, however long ([`longest_wait`](super::ClientOptions::longest_wait)
    /// does not count here), [`heard`](Self::heard) told every second of the time
    /// before the server is asked again, and the file begins or goes on by
    /// itself. `false` gives the place back, and the file's error
    /// ([`ProblemKind::Queued`]): what arrived is kept for the next call.
    fn queue(&self, place: &QueuePlace) -> bool {
        let _ = place;
        true
    }
}

/// What a file's answer says of its pace: a mirror and a peer know no account (L-6.7-6).
pub(super) fn pace_of(headers: &Headers, source: Source) -> Option<Pace> {
    let pace = read_pace(headers.get(PACE_HEADER));
    if source == Source::Server {
        pace
    } else {
        pace.map(Pace::told_to_anyone)
    }
}

/// The waits a server or a mirror asked for since it last gave a byte (Annex B.2).
#[derive(Debug, Default)]
pub(super) struct Later {
    until: Option<f64>,
    waited: f64,
    backoff: Backoff,
    /// What it said of itself with the last one.
    pub pace: Option<Pace>,
}

impl Later {
    /// How long to leave it alone, in seconds, when `error` asks to come back
    /// later: a `429`, or a `503` with `Retry-After`, is a wait and not a
    /// failure. The wait is what `Retry-After` says, or longer: it doubles each
    /// time, with `jitter` (0 to 1). `None` too for more than `patience` in all.
    pub fn asked(&mut self, error: &Error, now: f64, patience: f64, jitter: f64) -> Option<f64> {
        let Error::Problem(problem) = error else {
            return None;
        };
        let ProblemError {
            status,
            retry_after,
            kind,
            ..
        } = **problem;
        // A maintenance has its own wait (`Client::wait_over`).
        if kind == ProblemKind::InMaintenance {
            return None;
        }
        if status != 429 && !(status == 503 && retry_after.is_some()) {
            return None;
        }
        #[allow(clippy::cast_precision_loss)]
        let said = retry_after.unwrap_or(0) as f64;
        let wait = self.backoff.next(LATER, jitter).max(said);
        if self.waited + wait > patience {
            return None;
        }
        self.waited += wait;
        self.until = Some(now + wait);
        self.pace = problem.pace;
        Some(wait)
    }

    /// The wait was waited for.
    pub fn over(&mut self) {
        self.until = None;
    }

    /// The seconds before it may be asked again.
    pub fn left(&self, now: f64) -> f64 {
        self.until.map_or(0.0, |until| (until - now).max(0.0))
    }
}

impl<T: Transport> Client<T> {
    /// How long the client waits for its server in all, without a byte: not at
    /// all when no one could stop the wait.
    pub(super) fn patience(&self) -> f64 {
        match self.options.pace {
            Some(_) => self.options.longest_wait.as_secs_f64(),
            None => 0.0,
        }
    }

    /// A number from 0 to 1.
    pub(super) fn jitter(&self) -> f64 {
        let mut drawn = [0u8; 1];
        self.options.entropy.fill(&mut drawn);
        f64::from(drawn[0]) / 255.0
    }

    /// The bytes of an answer begin.
    pub(super) fn hear(&self, sha256: &str, source: Source, pace: Option<Pace>) {
        if let Some(watch) = &self.options.pace {
            watch.heard(&Heard {
                sha256,
                source,
                pace,
                wait: Duration::ZERO,
            });
        }
    }

    /// Waits as `source` asked, the watch told of it every second.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] once the application gives up.
    pub(super) fn wait_for(
        &self,
        sha256: &str,
        source: Source,
        pace: Option<Pace>,
        seconds: f64,
    ) -> Result<()> {
        if self.options.pace.is_none() {
            return Ok(());
        }
        let mut wait = Duration::try_from_secs_f64(seconds).unwrap_or_default();
        while !wait.is_zero() {
            wait -= self.wait_second(sha256, source, pace, wait)?;
        }
        Ok(())
    }

    /// Lets the next second of a `wait` pass, or its end, and gives what passed.
    pub(super) fn wait_second(
        &self,
        sha256: &str,
        source: Source,
        pace: Option<Pace>,
        wait: Duration,
    ) -> Result<Duration> {
        let second = wait.min(Duration::from_secs(1));
        let Some(watch) = &self.options.pace else {
            return Ok(second);
        };
        watch.heard(&Heard {
            sha256,
            source,
            pace,
            wait,
        });
        let mut left = second;
        while !left.is_zero() {
            let step = left.min(STEP);
            if !watch.pause(step) {
                return Err(Error::Stopped("the download was stopped".to_owned()));
            }
            left -= step;
        }
        Ok(second)
    }
}
