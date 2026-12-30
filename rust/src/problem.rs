//! A server's problem+json answers (SPEC.md § 12), by status.
//!
//! A server's answer becomes the [`ProblemKind`] of its status (`NotFound`
//! for 404, `Gone` for 410…), whatever its `code`: a code this library does
//! not know is read by its status alone, as SPEC.md § 12 asks. `code` is then
//! `None`; `problem` keeps the document as the server sent it.

use std::fmt;

use crate::generated::models::{Asks, ERROR_CODES, Maintenance, Problem, QueuePlace};
use crate::limits::{load_json, printable};
use crate::line::{read_queued, retry_of as retry_of_place};
use crate::maintenance::{RETRY_LIMIT, read_maintenance, retry_of};
use crate::transfers::Pace;

const DETAIL_LIMIT: usize = 512;
const PROBLEM_LIMIT: usize = 1 << 16;

/// The kind of an error answer: its status, and for a 401 or a 403 its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProblemKind {
    /// 400, 405 and 416.
    BadRequest,
    /// 401: no token where one is needed, or one the server does not take.
    Unauthorized,
    /// 401 `signature_required`: the token is bound to a key, or the server takes only bound tokens.
    SignatureRequired,
    /// 401 `signature_invalid`: not the token's key, or not the form of SPEC.md § 5.4.
    SignatureInvalid,
    /// 401 `signature_expired`: `created` was outside the server's window.
    SignatureExpired,
    /// 401 `signature_replayed`: a nonce the server saw.
    SignatureReplayed,
    /// 403: a scope missing.
    Forbidden,
    /// 403 `account_frozen`: the account may do nothing for now.
    AccountFrozen,
    /// 403 `agreement_required` (SPEC.md § 5.10): a pairing without what the
    /// server requires, or a device that no longer meets it.
    /// [`ProblemError::asks`] is what the server asks for. An app that gets it
    /// calls nothing of that server but the handshake, the account's routes
    /// (§ 5.8) and telemetry, says which choice the server requires and where to
    /// agree again, and does not ask by itself (L-5.10-80).
    AgreementRequired,
    /// 404.
    NotFound,
    /// 409.
    Conflict,
    /// 410: an expired cursor or `since` token, a pairing, a file id.
    Gone,
    /// 412: a sync write whose `If-Match` is not the collection's (SPEC.md § 20.4).
    PreconditionFailed,
    /// 413.
    TooLarge,
    /// 422: `unsupported_schema` or `digest_mismatch`.
    Unprocessable,
    /// 429: wait `retry_after` seconds.
    SlowDown,
    /// 500, or another 5xx.
    ServerError,
    /// 503: scanning; `retry_after` says when to come back.
    Unavailable,
    /// 503 `maintenance`: the server is in maintenance (SPEC.md § 4.4), and that
    /// is no failure. Keep the token, the catalogue and the files (L-4.4-15), and
    /// ask nothing more of what it closes before `retry_after`, always there, as
    /// `maintenance` is.
    InMaintenance,
    /// 503 `queued`: the file waits for its turn (SPEC.md § 25), and that is no
    /// failure either (L-25.5-1). A client whose
    /// [`PaceWatch`](crate::client::PaceWatch) can wait does it by itself, and
    /// gives this only when the application stops; what is already there is kept,
    /// and the next call goes on from it. `queue` says where the device stands.
    Queued,
    /// Any other status.
    Other,
}

impl ProblemKind {
    /// Whether this is one of the signature refusals of SPEC.md § 5.4.
    #[must_use]
    pub fn is_signature(self) -> bool {
        matches!(
            self,
            Self::SignatureRequired
                | Self::SignatureInvalid
                | Self::SignatureExpired
                | Self::SignatureReplayed
        )
    }
}

/// A server's error answer (SPEC.md § 12).
#[derive(Debug, Clone, PartialEq)]
pub struct ProblemError {
    /// The HTTP status.
    pub status: u16,
    /// Its kind.
    pub kind: ProblemKind,
    /// The problem document, when the body was one.
    pub problem: Option<Problem>,
    /// The `code`, when this library knows it (otherwise act on the status).
    pub code: Option<String>,
    /// `detail` for people: bounded, without control characters.
    pub detail: Option<String>,
    /// `Retry-After`, in seconds, when the server said.
    pub retry_after: Option<u64>,
    /// What the server said of its pace with it (`Lantern-Pace`, SPEC.md § 6.7).
    pub pace: Option<Pace>,
    /// The server's maintenance (SPEC.md § 4.4), of a
    /// [`ProblemKind::InMaintenance`] alone.
    pub maintenance: Option<Maintenance>,
    /// Where this device stands in the line for files (SPEC.md § 25), of a
    /// [`ProblemKind::Queued`] alone: it always waits.
    pub queue: Option<QueuePlace>,
}

impl ProblemError {
    /// What the server asks for, of a [`ProblemKind::AgreementRequired`], as
    /// its handshake gives it ([`read_asks_of`](crate::asks::read_asks_of)
    /// reads it); `None` when the answer had none.
    #[must_use]
    pub fn asks(&self) -> Option<&Asks> {
        self.problem
            .as_ref()
            .filter(|_| self.kind == ProblemKind::AgreementRequired)
            .and_then(|p| p.asks.as_ref())
    }
}

impl fmt::Display for ProblemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}",
            self.status,
            self.code.as_deref().unwrap_or("error")
        )?;
        match &self.detail {
            Some(detail) => write!(f, ": {detail}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for ProblemError {}

fn seconds(value: Option<&str>) -> Option<u64> {
    let text = value?.trim();
    (!text.is_empty() && text.len() <= 10 && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

fn kind_of(status: u16, code: Option<&str>) -> ProblemKind {
    match (status, code) {
        (401, Some("signature_required")) => ProblemKind::SignatureRequired,
        (401, Some("signature_invalid")) => ProblemKind::SignatureInvalid,
        (401, Some("signature_expired")) => ProblemKind::SignatureExpired,
        (401, Some("signature_replayed")) => ProblemKind::SignatureReplayed,
        (401, _) => ProblemKind::Unauthorized,
        (403, Some("account_frozen")) => ProblemKind::AccountFrozen,
        (403, Some("agreement_required")) => ProblemKind::AgreementRequired,
        (403, _) => ProblemKind::Forbidden,
        (400 | 405 | 416, _) => ProblemKind::BadRequest,
        (404, _) => ProblemKind::NotFound,
        (409, _) => ProblemKind::Conflict,
        (410, _) => ProblemKind::Gone,
        (412, _) => ProblemKind::PreconditionFailed,
        (413, _) => ProblemKind::TooLarge,
        (422, _) => ProblemKind::Unprocessable,
        (429, _) => ProblemKind::SlowDown,
        (503, Some("maintenance")) => ProblemKind::InMaintenance,
        (503, Some("queued")) => ProblemKind::Queued,
        (503, _) => ProblemKind::Unavailable,
        (500..=599, _) => ProblemKind::ServerError,
        _ => ProblemKind::Other,
    }
}

/// The error for an answer: its kind by status, its problem document when the
/// body is one (an unreadable body still gives the status). `retry_after` is
/// the value of the `Retry-After` header.
///
/// The `end` of a maintenance is kept as the server said it, past or not:
/// nothing here tells the time.
#[must_use]
pub fn problem_error(status: u16, body: &[u8], retry_after: Option<&str>) -> ProblemError {
    problem_error_at(status, body, retry_after, None)
}

/// What a `503 maintenance` says of it, one that says nothing more, or says it
/// is not under way, included.
fn maintenance_of(problem: Option<&Problem>, after: Option<u64>, now: Option<f64>) -> Maintenance {
    let said = problem.and_then(|p| p.maintenance.as_ref());
    read_maintenance(said, now.unwrap_or(f64::NEG_INFINITY))
        .filter(|m| m.active)
        .unwrap_or_else(|| {
            let retry = after.and_then(|s| i64::try_from(s).ok());
            let mut found = Maintenance {
                active: true,
                open: Some(Vec::new()),
                retry: retry.filter(|r| (1..=RETRY_LIMIT).contains(r)),
                ..Maintenance::default()
            };
            found.retry = i64::try_from(retry_of(&found)).ok();
            found
        })
}

/// [`problem_error`], of an answer the server gave at `now`, in Unix seconds.
pub(crate) fn problem_error_at(
    status: u16,
    body: &[u8],
    retry_after: Option<&str>,
    now: Option<f64>,
) -> ProblemError {
    let problem: Option<Problem> = load_json(body, PROBLEM_LIMIT, "problem")
        .ok()
        .and_then(|value| serde_json::from_value(value).ok());
    let raw_code = problem.as_ref().map(|p| p.code.as_str());
    let code = raw_code
        .filter(|code| ERROR_CODES.contains(code))
        .map(str::to_owned);
    let kind = kind_of(status, raw_code);
    let text = problem
        .as_ref()
        .and_then(|p| p.detail.as_deref().or(p.title.as_deref()));
    let detail = text
        .filter(|t| !t.is_empty())
        .map(|t| printable(t, DETAIL_LIMIT));
    let after = seconds(retry_after);
    let maintenance =
        (kind == ProblemKind::InMaintenance).then(|| maintenance_of(problem.as_ref(), after, now));
    let queue = (kind == ProblemKind::Queued)
        .then(|| read_queued(problem.as_ref().and_then(|p| p.queue.as_ref()), after));
    let own = maintenance.as_ref().map(retry_of);
    let own = own.or(queue.as_ref().map(|p| retry_of_place(p).as_secs()));
    ProblemError {
        status,
        kind,
        problem,
        code,
        detail,
        retry_after: own.or(after),
        pace: None,
        maintenance,
        queue,
    }
}
