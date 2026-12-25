//! The line for a server's files (SPEC.md § 25): what
//! [`Options::queue`](super::Options::queue) asks.

use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, PoisonError};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::bytes::to_hex;
use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::generated::models::QueuePlace;
use crate::line::{HOLD, QUEUE_HEADER, RETRY, WAITING, can_wait, read_place};
use crate::transfers::PACE_HEADER;

use super::admin::no_content;
use super::auth::{Caller, StoreError};
use super::events::turn_event;
use super::library::File;
use super::problem::Problem;
use super::respond::{json_reply, query};
use super::{Reply, Request, Server};

/// Who asks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LineCaller {
    /// Names its device, and holds no address nor token: it can be kept, and
    /// given to [`Server::turn_came`].
    pub key: String,
    /// Whose places are served in turn (L-25.3-3); `None` for a caller without a
    /// token.
    pub account: Option<String>,
    /// The paired device's id; `None` for a caller without a token.
    pub device_id: Option<String>,
    /// The caller's network address, as the server sees it.
    pub address: Option<IpAddr>,
}

/// What it asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LineFile {
    /// The file's SHA-256, lower-case hex.
    pub sha256: String,
    /// Its size.
    pub size: u64,
    /// The bytes of it to be sent.
    pub length: u64,
    /// Whether its client can wait.
    pub can_wait: bool,
}

/// An application's line. A server whose bytes are too few for all who want them
/// serves some at a good speed, while the others wait and are told where they
/// stand. Who waits, for how long and who goes first are the application's: the
/// server decides nothing. It asks before it sends the bytes of an app or of a
/// homebrew, says what it was told, and is told by [`Server::turn_came`] that a
/// turn has come.
///
/// What the application sees to:
///
/// - A device has one place, whatever it opens: [`LineCaller::key`] names it (L-25.3-1).
/// - [`LineFile::can_wait`] is false for a client older than the line. It takes its
///   place like another, but is never told: the bytes are sent, and holding them back
///   until its turn is the application's, around the answer's body, as for the pace
///   (L-25.1-5, [`Pacer`](super::Pacer)). So is knowing when an answer ended.
/// - An answer that began goes on to its end (L-25.1-6). `keep` holds a place whose
///   device is silent, and a maintenance does not count in it (L-25.3-4, L-25.3-6):
///   [`Server::maintenance`] says when there is one.
/// - Nothing of the others is told but `position` and `wait` (L-25.1-9, L-25.4-5);
///   `passes` is the account's own.
///
/// A [`Problem`] it fails with is the answer. When [`place`](Self::place) fails
/// otherwise, the failure goes to [`Options::on_error`](super::Options::on_error)
/// and the file is sent. It is called from several threads.
pub trait FileLine: Send + Sync {
    /// Asked when a device wants the bytes of a file, which takes a place when it
    /// has to wait: `None` when they are sent now.
    ///
    /// # Errors
    ///
    /// A [`Problem`] is the answer; anything else, and the file is sent.
    fn place(
        &self,
        caller: &LineCaller,
        file: &LineFile,
    ) -> std::result::Result<Option<QueuePlace>, StoreError>;

    /// Where a device stands. It takes no place, and keeps the one it has (L-25.2-2).
    ///
    /// # Errors
    ///
    /// A [`Problem`] is the answer, and anything else a 500.
    fn look(&self, caller: &LineCaller) -> std::result::Result<QueuePlace, StoreError>;

    /// Gives its place or its turn back, if it has one.
    ///
    /// # Errors
    ///
    /// As [`look`](Self::look).
    fn leave(&self, caller: &LineCaller) -> std::result::Result<(), StoreError>;

    /// Has its place go before the others, for one of its account's passes, and none
    /// when it does already (L-25.4-1). `None` when it has no place, when its turn
    /// has come, or when no pass is left.
    ///
    /// # Errors
    ///
    /// As [`look`](Self::look).
    fn use_pass(&self, caller: &LineCaller) -> std::result::Result<Option<QueuePlace>, StoreError>;
}

/// What a device is told of a turn: its own alone, without the key.
pub(super) fn turn_for(key: &str, data: &Map<String, Value>) -> Option<Map<String, Value>> {
    if data.get("key").and_then(Value::as_str) != Some(key) {
        return None;
    }
    let mut out = data.clone();
    out.remove("key");
    Some(out)
}

/// What is said of a place (SPEC.md § 25.1, § 25.2): only what goes with its state
/// and is of its form. One that waits always has its retry, and its keep, twice as
/// long at least.
fn said_of(place: &QueuePlace) -> std::result::Result<QueuePlace, StoreError> {
    let mut said = read_place(Some(place)).ok_or_else(|| {
        format!(
            "the state of a place is free, full, waiting or turn, not {:?}",
            place.state
        )
    })?;
    if said.state == WAITING {
        let least = said.retry.unwrap_or(RETRY).saturating_mul(2).max(60);
        said.keep = said.keep.max(Some(least));
    }
    said.priority = said.priority.filter(|first| *first);
    Ok(said)
}

/// The answer to a client that waits (L-25.1-2).
fn queued(place: QueuePlace) -> Problem {
    let mut problem = Problem::new(
        503,
        "queued",
        "Others are served first. It begins by itself when its turn comes.",
    );
    problem.title = Some("Waiting for its turn".to_owned());
    let retry = place.retry.unwrap_or(RETRY).to_string();
    for (name, value) in [
        ("Retry-After", retry.as_str()),
        (PACE_HEADER, "busy"),
        ("Cache-Control", "no-store"),
    ] {
        problem.headers.push((name.to_owned(), value.to_owned()));
    }
    problem.queue = Some(Box::new(place));
    problem
}

impl Server {
    /// The line for files, [`Options::queue`](super::Options::queue); `None` without one.
    #[must_use]
    pub fn queue(&self) -> Option<Arc<dyn FileLine>> {
        let line = self.queue.read().unwrap_or_else(PoisonError::into_inner);
        line.clone()
    }

    /// Changes the line for files while the server runs; `None` for none.
    pub fn set_queue(&self, line: Option<Arc<dyn FileLine>>) {
        *self.queue.write().unwrap_or_else(PoisonError::into_inner) = line;
    }

    /// Says that a turn has come for a device, the [`key`](LineCaller::key) of its
    /// [`LineCaller`], and waits `hold` seconds for it: it learns it by the event
    /// `turn` (SPEC.md § 18.2), when it listens, and asks for its file again without
    /// waiting. It does nothing without [`Options::events`](super::Options::events).
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for a `hold` that is not 10 to 600.
    pub fn turn_came(&self, key: &str, hold: u32) -> Result<()> {
        if !HOLD.contains(&hold) {
            return Err(Error::field("10 to 600 seconds (SPEC.md § 18.2)", "hold"));
        }
        self.emit(turn_event(key, hold));
        Ok(())
    }

    /// Who the line knows a caller by: its device, else its token, else the address
    /// it calls from (§ 25.2).
    pub(super) fn line_caller(&self, request: &Request, caller: &Caller) -> LineCaller {
        let key = if let Some(id) = &caller.device_id {
            format!("d:{id}")
        } else {
            let sum = Sha256::digest(format!("{} {}", self.uid, self.stream_key(request)));
            let mut sum = to_hex(&sum);
            sum.truncate(32);
            format!("h:{sum}")
        };
        LineCaller {
            key,
            account: caller.name.clone(),
            device_id: caller.device_id.clone(),
            address: self.address_of(request).remote,
        }
    }

    /// Asks the line before the `length` bytes of a file: the 503 that says its place
    /// to a client that can wait. `true` when the caller waits, but its client cannot,
    /// and gets the bytes (L-25.1-5).
    pub(super) fn in_line(
        &self,
        request: &Request,
        caller: &Caller,
        file: &File,
        length: u64,
    ) -> std::result::Result<bool, Problem> {
        let Some(line) = self.queue() else {
            return Ok(false);
        };
        let file = LineFile {
            sha256: file.sha256.clone(),
            size: file.size,
            length,
            can_wait: can_wait(request.headers.get(QUEUE_HEADER)),
        };
        let who = self.line_caller(request, caller);
        let place = catch_unwind(AssertUnwindSafe(|| line.place(&who, &file)))
            .unwrap_or_else(|_| Err("panic".into()))
            .and_then(|place| place.map(|p| said_of(&p)).transpose());
        match place {
            Ok(Some(place)) if place.state == WAITING => {
                if file.can_wait {
                    return Err(queued(place));
                }
                Ok(true)
            }
            Ok(_) => Ok(false),
            Err(error) => match error.downcast::<Problem>() {
                Ok(problem) => Err(*problem),
                Err(error) => {
                    self.failed(request, &error.to_string());
                    Ok(false)
                }
            },
        }
    }

    /// The line, for its routes.
    fn asked_line(&self, request: &Request) -> std::result::Result<Arc<dyn FileLine>, Problem> {
        query(request)?;
        self.queue()
            .ok_or_else(|| Problem::not_found("No such route on this server."))
    }

    /// `GET <base>/v1/queue`: where the caller's device stands.
    pub(super) fn handle_queue(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> std::result::Result<Reply, Problem> {
        let line = self.asked_line(request)?;
        let place = line.look(&self.line_caller(request, caller));
        self.say_place(request, place)
    }

    /// `DELETE <base>/v1/queue`: gives its place back.
    pub(super) fn handle_queue_leave(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> std::result::Result<Reply, Problem> {
        let line = self.asked_line(request)?;
        line.leave(&self.line_caller(request, caller))
            .map_err(|e| self.store_error(request, &e))?;
        let mut reply = no_content(request);
        reply.headers.set("Cache-Control", "no-store");
        Ok(reply)
    }

    /// `PUT <base>/v1/queue/pass`.
    pub(super) fn handle_queue_pass(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> std::result::Result<Reply, Problem> {
        let line = self.asked_line(request)?;
        let place = line.use_pass(&self.line_caller(request, caller));
        let place = place.transpose().unwrap_or_else(|| {
            let detail = "This device has no place to put forward, or no pass is left.";
            Err(Problem::new(409, "conflict", detail).into())
        });
        self.say_place(request, place)
    }

    fn say_place(
        &self,
        request: &Request,
        place: std::result::Result<QueuePlace, StoreError>,
    ) -> std::result::Result<Reply, Problem> {
        let mut said = place
            .and_then(|p| said_of(&p))
            .map_err(|e| self.store_error(request, &e))?;
        said.schema = Some(SCHEMA);
        let mut reply = json_reply(request, 200, &said)?;
        reply.headers.set("Cache-Control", "no-store"); // it is of the moment (L-25.2-4)
        Ok(reply)
    }
}
