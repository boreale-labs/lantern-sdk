//! The line for a server's files, as a client reads it (SPEC.md § 25,
//! `vectors/queue.json`).
//!
//! A server that cannot send its files to everyone at a good speed has some
//! devices wait, and tells each its place. It is no failure: the download
//! begins by itself when its turn comes. An application whose
//! [`PaceWatch`](crate::client::PaceWatch) says that it
//! [`can_wait`](crate::client::PaceWatch::can_wait) hears each place
//! ([`PaceWatch::queue`](crate::client::PaceWatch::queue)); without one the
//! server is not told that this client can wait, and sends the bytes slowly
//! while others wait. The server's side is
//! [`FileLine`](crate::server::FileLine).

use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;

use crate::generated::models::QueuePlace;
use crate::vocabulary::pattern;

/// The header by which a client says that it can wait its turn.
pub const QUEUE_HEADER: &str = "Lantern-Queue";
/// Its value.
pub const CAN_WAIT: &str = "?1";
/// The seconds before a client asks again, when an answer does not say.
pub const RETRY: i64 = 60;
/// The least and the most a turn waits for its device, in seconds (the event
/// `turn`, SPEC.md § 18.2).
pub const HOLD: std::ops::RangeInclusive<u32> = 10..=600;

/// The `state` of a [`QueuePlace`]: a file asked now is sent.
pub const FREE: &str = "free";
/// A file asked now would wait.
pub const FULL: &str = "full";
/// The device waits.
pub const WAITING: &str = "waiting";
/// Its turn has come.
pub const TURN: &str = "turn";

/// An Item of RFC 9651 that is a true boolean; its parameters, of which none is
/// known, are passed over.
static YES: LazyLock<Regex> = LazyLock::new(|| pattern(r"^\?1 *(?:;[\x20-\x7e]*)?$"));

/// Whether a request's `Lantern-Queue` says that its client can wait.
#[must_use]
pub fn can_wait(header: Option<&str>) -> bool {
    header.is_some_and(|h| YES.is_match(h.trim()))
}

/// What a client reads of its place (L-25.5-5): `None` when it is absent or of a
/// state this library does not know, and without the fields that are not of
/// their form or do not go with its state. A place that waits always has its
/// `retry`, its `keep` and its `priority`.
#[must_use]
pub fn read_place(said: Option<&QueuePlace>) -> Option<QueuePlace> {
    said.filter(|p| [FREE, FULL, WAITING, TURN].contains(&p.state.as_str()))
        .map(|p| kept_place(p, RETRY))
}

/// What a client reads of the `queue` of a 503 `queued`: it always waits.
pub(crate) fn read_queued(said: Option<&QueuePlace>, retry_after: Option<u64>) -> QueuePlace {
    let none = QueuePlace {
        state: WAITING.to_owned(),
        ..QueuePlace::default()
    };
    let retry = retry_after
        .and_then(|s| i64::try_from(s).ok())
        .filter(|s| *s > 0);
    kept_place(
        said.filter(|p| p.state == WAITING).unwrap_or(&none),
        retry.unwrap_or(RETRY),
    )
}

fn kept_place(said: &QueuePlace, retry: i64) -> QueuePlace {
    let within = |n: Option<i64>, least, most| n.filter(|n| (least..=most).contains(n));
    let waits = said.state == WAITING;
    let mut out = QueuePlace {
        state: said.state.clone(),
        passes: within(said.passes, 0, 1000),
        ..QueuePlace::default()
    };
    if waits || said.state == FULL {
        out.position = within(said.position, 1, 1_000_000);
        out.wait = within(said.wait, 0, 604_800);
    }
    if waits {
        let retry = within(said.retry, 1, 300).unwrap_or(retry);
        out.retry = Some(retry);
        out.keep = within(said.keep, 60, 86_400).or(Some(retry.saturating_mul(2)));
        out.priority = Some(said.priority == Some(true));
    }
    out
}

/// How long after it was read the server is asked again: its `retry`, or a
/// minute without one.
#[must_use]
pub fn retry_of(place: &QueuePlace) -> Duration {
    let seconds = place.retry.filter(|r| *r > 0).unwrap_or(RETRY);
    Duration::from_secs(seconds.unsigned_abs())
}

/// Whether a client may ask for a file's bytes, `waited` after it read `place`
/// ([`read_place`]); `told`: the event `turn` came since (L-25.5-2).
#[must_use]
pub fn may_take(place: Option<&QueuePlace>, waited: Duration, told: bool) -> bool {
    place.is_none_or(|p| p.state != WAITING || told || waited >= retry_of(p))
}
