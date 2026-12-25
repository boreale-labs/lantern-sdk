//! The line for the server's files (SPEC.md § 25): where this device stands in
//! it, and when the client may ask for a file again.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::error::{Error, Result};
use crate::generated::models::{Problem, QueuePlace};
use crate::line::{CAN_WAIT, QUEUE_HEADER, RETRY, WAITING, read_place, retry_of};
use crate::problem::{ProblemError, ProblemKind};
use crate::transport::Transport;

use super::{Call, Client, Reply, Source, document};

/// The longest a server that does not answer is left alone, in seconds.
const RETRY_LIMIT: u64 = 3600;

/// What the server said of this device's place.
#[derive(Debug, Default)]
pub(super) struct Line {
    /// As it last said; `None` when nothing makes it wait.
    place: Option<QueuePlace>,
    /// When it may be asked again, by the client's clock.
    again: f64,
    /// How long that was then.
    wait: f64,
    /// The event `turn` came: a file may be asked for now.
    told: Turn,
}

impl Line {
    /// The server just said this.
    pub fn keep(&mut self, place: Option<QueuePlace>, now: f64) {
        self.later(place.as_ref().map_or(Duration::ZERO, retry_of), now);
        self.place = place;
        self.told.0.store(false, Ordering::SeqCst);
    }

    fn later(&mut self, wait: Duration, now: f64) {
        self.wait = wait.as_secs_f64();
        self.again = now + self.wait;
    }

    /// The time before it may be asked again: never longer than was said, were the
    /// clock put back meanwhile.
    fn left(&self, now: f64) -> Duration {
        let left = (self.again - now).min(self.wait);
        Duration::try_from_secs_f64(left).unwrap_or_default()
    }

    fn waiting(&self) -> Option<QueuePlace> {
        self.place.clone().filter(|p| p.state == WAITING)
    }
}

/// Tells a client that waits in the line that its turn has come, from another
/// thread: the event `turn` came to the stream that another client of the same
/// device reads. A client hears by itself what comes to its own stream or long
/// poll.
#[derive(Debug, Clone, Default)]
pub struct Turn(Arc<AtomicBool>);

impl Turn {
    /// The files that wait are asked for now (L-25.5-2).
    pub fn came(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    fn has_come(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// The answer that says a file waits for its turn, in `error`.
pub(super) fn queued(error: &Error) -> Option<&ProblemError> {
    match error {
        Error::Problem(p) if p.kind == ProblemKind::Queued => Some(p),
        _ => None,
    }
}

/// The error of a file whose application chose not to wait, without asking the server.
fn not_queued(place: QueuePlace) -> Error {
    let title = "Waiting for its turn".to_owned();
    ProblemError {
        status: 503,
        kind: ProblemKind::Queued,
        code: Some("queued".to_owned()),
        detail: Some(title.clone()),
        retry_after: Some(retry_of(&place).as_secs()),
        pace: None,
        maintenance: None,
        problem: Some(Problem {
            schema: crate::documents::SCHEMA,
            r#type: Some("https://lantern.boreale.dev/errors/queued".to_owned()),
            title: Some(title),
            status: 503,
            code: "queued".to_owned(),
            queue: Some(place.clone()),
            ..Problem::default()
        }),
        queue: Some(place),
    }
    .into()
}

impl<T: Transport> Client<T> {
    /// Where this device stands in the line for the server's files (SPEC.md
    /// § 25), as the server last said; `None` when nothing makes it wait. Show
    /// `position` and `wait`, a hint in seconds, when they are there (Annex B.24).
    #[must_use]
    pub fn place(&self) -> Option<&QueuePlace> {
        self.line.place.as_ref()
    }

    /// Asks where this device stands now, on a server that offers `queue`
    /// (SPEC.md § 25.2): [`FREE`](crate::line::FREE), [`FULL`](crate::line::FULL)
    /// (a file asked now would wait), [`WAITING`] or [`TURN`](crate::line::TURN).
    /// It takes no place. `None` for a state this library does not know.
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn queue_place(&mut self) -> Result<Option<QueuePlace>> {
        let reply = self.send(&Call::get("queue", "/queue"))?;
        self.placed(&reply)
    }

    /// Has this device's place go before the others, for one of the account's
    /// `passes`: only when its user just asked for it, for this wait (L-25.5-8).
    /// Nothing is used when it has priority already.
    ///
    /// # Errors
    ///
    /// [`ProblemKind::Conflict`] without a place, or without a pass left; any
    /// other error of the exchange.
    pub fn use_queue_pass(&mut self) -> Result<Option<QueuePlace>> {
        let mut call = Call::get("queue", "/queue/pass");
        call.method = "PUT";
        let reply = self.send(&call)?;
        self.placed(&reply)
    }

    /// Gives this device's place, or its turn, back: a download was cancelled,
    /// or came from elsewhere (L-25.5-6).
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn leave_queue(&mut self) -> Result<()> {
        let mut call = Call::get("queue", "/queue");
        call.method = "DELETE";
        call.statuses = &[];
        call.empty_statuses = &[204];
        self.send(&call)?;
        self.line.keep(None, (self.options.clock)());
        Ok(())
    }

    /// What tells this client, from another thread, that its turn has come.
    #[must_use]
    pub fn turn(&self) -> Turn {
        self.line.told.clone()
    }

    fn placed(&mut self, reply: &Reply) -> Result<Option<QueuePlace>> {
        let said: QueuePlace = document(&reply.body, "queue")?;
        let place = read_place(Some(&said));
        self.line.keep(place.clone(), (self.options.clock)());
        Ok(place)
    }

    /// Whether the server's file at `url` waits in its line as the application says.
    pub(super) fn queues(&self, url: &str) -> bool {
        self.options.pace.as_ref().is_some_and(|w| w.can_wait()) && self.file_family(url).is_some()
    }

    /// Adds to a request for the bytes of the file at `url` that this client can
    /// wait, when it can.
    pub(super) fn say_waits(&self, call: &mut Call<'_>, url: &str) {
        if self.queues(url) {
            call.headers.push((QUEUE_HEADER, CAN_WAIT.to_owned()));
        }
    }

    /// The server sends a file: nobody waits any more.
    pub(super) fn served(&mut self) {
        if self.line.place.is_some() {
            self.line.keep(None, (self.options.clock)());
        }
    }

    /// Before the bytes of the file at `url` are asked of the server: waits until
    /// this device may ask (L-25.5-2), however long,
    /// [`PaceWatch::queue`](super::PaceWatch::queue) told of each place it is
    /// given. [`ProblemKind::Queued`] when that says to stop. `others`: they may
    /// give the file, and a server that does not answer is not waited for.
    pub(super) fn wait_turn(&mut self, sha256: &str, url: &str, others: bool) -> Result<()> {
        let Some(watch) = self.options.pace.clone().filter(|_| self.queues(url)) else {
            return Ok(());
        };
        let told = self.line.told.clone();
        let mut said = true;
        while let Some(place) = self.line.waiting() {
            if said && !watch.queue(&place) {
                // The client is this download's alone: nothing else waits with its place.
                let _ = self.leave_queue();
                return Err(not_queued(place));
            }
            let mut left = self.line.left((self.options.clock)());
            while !left.is_zero() && !told.has_come() {
                left -= self.wait_second(sha256, Source::Server, None, left)?;
            }
            if told.has_come() {
                return Ok(());
            }
            said = match self.queue_place() {
                Ok(_) => true,
                Err(e @ Error::Transport(_)) if others => return Err(e),
                Err(Error::Problem(p)) if others && p.status >= 500 => {
                    return Err(Error::Problem(p));
                }
                Err(Error::Transport(_)) => self.put_off(None),
                Err(Error::Problem(p))
                    if p.kind != ProblemKind::InMaintenance
                        && (p.status == 429 || p.status >= 500) =>
                {
                    self.put_off(p.retry_after)
                }
                Err(e @ (Error::PinMismatch { .. } | Error::Stopped(_))) => return Err(e),
                Err(Error::Problem(p)) if p.kind == ProblemKind::InMaintenance => {
                    return Err(Error::Problem(p));
                }
                Err(_) => return Ok(()), // the file's own answer will say
            };
        }
        Ok(())
    }

    /// The server did not answer: later, another time. It said nothing new.
    fn put_off(&mut self, after: Option<u64>) -> bool {
        let after = after.unwrap_or(0).clamp(RETRY.unsigned_abs(), RETRY_LIMIT);
        let now = (self.options.clock)();
        self.line.later(Duration::from_secs(after), now);
        false
    }
}
