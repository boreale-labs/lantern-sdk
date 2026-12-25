//! What a client knows of its server's maintenance (SPEC.md § 4.4), and what
//! waits for its end: which families are asked nothing (L-4.4-16), and when the
//! handshake is read again (L-4.4-17, L-18.2-4).

use std::time::Duration;

use serde_json::Value;

use crate::error::{Error, Result};
use crate::generated::models::{Maintenance, Problem};
use crate::http::on_origin;
use crate::limits::printable;
use crate::maintenance::{RETRY_LIMIT, event_wait, family_of, may_ask, read_maintenance, retry_of};
use crate::problem::{ProblemError, ProblemKind};
use crate::transport::{Headers, Transport};

use super::line::queued;
use super::{Call, Client, Source, parse_http_date};

/// What the server said of its maintenance, and when, by the client's clock.
#[derive(Debug, Default)]
pub(super) struct Waiting {
    /// Planned or under way.
    pub said: Option<Maintenance>,
    /// How many times it was read.
    pub reads: u64,
    at: f64,
    /// When an event has the handshake read again.
    again: Option<f64>,
}

impl Waiting {
    /// The server just said this.
    pub fn keep(&mut self, found: Option<Maintenance>, now: f64) {
        self.said = found;
        self.reads += 1;
        self.at = now;
        self.again = None;
    }

    /// The event `maintenance` came: the handshake is read again, after a wait
    /// of its own (L-18.2-4).
    fn announced(&mut self, wait: f64, now: f64) {
        let due = now + wait;
        self.again = Some(self.again.map_or(due, |again| again.min(due)));
    }

    /// The seconds before the handshake is to be read again because of a
    /// maintenance, `0` when it is time; `None` when nothing asks for it.
    pub fn due(&self, now: f64) -> Option<f64> {
        #[allow(clippy::cast_precision_loss)]
        let (retry, limit) = (|m: &Maintenance| retry_of(m) as f64, RETRY_LIMIT as f64);
        // Never longer than was said, were the clock put back meanwhile.
        let asked = self
            .said
            .as_ref()
            .filter(|m| m.active)
            .map(|m| (self.at + retry(m) - now).min(retry(m)));
        let again = self.again.map(|again| (again - now).min(limit));
        let left = match (asked, again) {
            (Some(a), Some(b)) => a.min(b),
            (a, b) => a.or(b)?,
        };
        Some(left.max(0.0))
    }

    /// Whether a call of `family` waits, and for how many seconds: `0` when the
    /// handshake is read first.
    pub fn holds(&self, family: Option<&str>, now: f64) -> Option<f64> {
        let family = family?;
        if self.again.is_some_and(|again| now >= again) {
            return Some(0.0);
        }
        if may_ask(self.said.as_ref(), family, -1.0) {
            return None;
        }
        self.due(now)
    }
}

/// The answer that says the server is in maintenance, in `error`.
pub(super) fn in_maintenance(error: &Error) -> Option<&ProblemError> {
    match error {
        Error::Problem(p) if p.kind == ProblemKind::InMaintenance => Some(p),
        _ => None,
    }
}

impl<T: Transport> Client<T> {
    /// The server's maintenance (SPEC.md § 4.4), planned or under way, as it
    /// last said; `None` without one. Its fields are the ones it may give: show
    /// `end` as a hope and `text` as plain text (L-4.4-14).
    #[must_use]
    pub fn maintenance(&self) -> Option<&Maintenance> {
        self.waiting.said.as_ref()
    }

    /// How long before [`handshake`](Self::handshake) is to be called again
    /// because of a maintenance, by an application that shows it: zero when it
    /// is time, `None` when nothing asks for it. Calls that wait do it by
    /// themselves.
    #[must_use]
    pub fn handshake_due(&self) -> Option<Duration> {
        let left = self.waiting.due((self.options.clock)())?;
        Duration::try_from_secs_f64(left).ok()
    }

    pub(super) fn holds(&self, family: Option<&str>) -> Option<f64> {
        self.waiting.holds(family, (self.options.clock)())
    }

    /// Before a call of `family`: the error of a maintenance when it waits
    /// (L-4.4-16); the handshake first when it is time, once for all that waits
    /// (L-4.4-17). `seen`: the call waited since that reading.
    pub(super) fn enter(&mut self, family: Option<&str>, seen: Option<u64>) -> Result<()> {
        let held = self.holds(family);
        if held == Some(0.0) || seen == Some(self.waiting.reads) {
            self.handshake()?;
        } else if held.is_none() {
            return Ok(());
        }
        match self.holds(family) {
            Some(_) => Err(self.held_back().into()),
            None => Ok(()),
        }
    }

    /// The handshake, read when it was not yet: not before a server that
    /// refused it for a maintenance said.
    pub(super) fn known(&mut self) -> Result<()> {
        if self.hello.is_some() {
            return Ok(());
        }
        if self
            .waiting
            .due((self.options.clock)())
            .is_some_and(|left| left > 0.0)
        {
            return Err(self.held_back().into());
        }
        self.handshake().map(|_| ())
    }

    /// The error of a call that waits for the end of a maintenance, without
    /// asking the server.
    pub(super) fn held_back(&self) -> ProblemError {
        let left = self.waiting.due((self.options.clock)()).unwrap_or(0.0);
        #[allow(clippy::cast_possible_truncation)]
        let retry = (left.ceil() as i64).clamp(1, RETRY_LIMIT);
        let mut said = self.waiting.said.clone().unwrap_or_else(|| Maintenance {
            active: true,
            open: Some(Vec::new()),
            ..Maintenance::default()
        });
        said.retry = Some(retry);
        let title = "Maintenance".to_owned();
        ProblemError {
            status: 503,
            kind: ProblemKind::InMaintenance,
            code: Some("maintenance".to_owned()),
            detail: Some(
                said.text
                    .as_deref()
                    .map_or_else(|| title.clone(), |t| printable(t, 512)),
            ),
            retry_after: Some(retry.unsigned_abs()),
            pace: None,
            problem: Some(Problem {
                schema: crate::documents::SCHEMA,
                r#type: Some("https://lantern.boreale.dev/errors/maintenance".to_owned()),
                title: Some(title),
                status: 503,
                code: "maintenance".to_owned(),
                detail: said.text.clone(),
                maintenance: Some(said.clone()),
                ..Problem::default()
            }),
            maintenance: Some(said),
            queue: None,
        }
    }

    /// The error of an answer of the server's own, its maintenance kept when it
    /// says one. A mirror's or a peer's is never the server's.
    pub(super) fn refusal(
        &mut self,
        what: &str,
        status: u16,
        headers: &Headers,
        body: &[u8],
    ) -> Error {
        let error = Self::error(what, status, headers, body);
        self.heed(&error);
        error
    }

    /// Keeps the maintenance, or this device's place, that an answer of the server's says.
    pub(super) fn heed(&mut self, error: &Error) {
        if let Some(said) = in_maintenance(error) {
            self.waiting
                .keep(said.maintenance.clone(), (self.options.clock)());
        }
        if let Some(said) = queued(error) {
            self.line.keep(said.queue.clone(), (self.options.clock)());
        }
    }

    /// Reads what a handshake says of a maintenance.
    pub(super) fn heed_handshake(&mut self, headers: &Headers) {
        let now = headers.get("Date").and_then(parse_http_date);
        let now = now.unwrap_or_else(|| self.now());
        let said = self.hello.as_ref().and_then(|h| h.maintenance.as_ref());
        let found = read_maintenance(said, now);
        self.waiting.keep(found, (self.options.clock)());
    }

    /// The event `maintenance` came.
    pub(super) fn announced(&mut self, spread: Option<&Value>) {
        let mut drawn = [0u8; 4];
        self.options.entropy.fill(&mut drawn);
        let random = f64::from(u32::from_le_bytes(drawn)) / f64::from(u32::MAX);
        self.waiting
            .announced(event_wait(spread, random), (self.options.clock)());
    }

    /// Waits for the end of the maintenance that stopped the file at `url`, as
    /// [`PaceWatch::maintenance`](super::PaceWatch::maintenance) says; its error
    /// otherwise. A server that is off meanwhile is waited for too.
    pub(super) fn wait_over(&mut self, sha256: &str, url: &str, error: Error) -> Result<()> {
        let family = self.file_family(url);
        let mut error = error;
        loop {
            let Some(problem) = in_maintenance(&error) else {
                return Err(error);
            };
            #[allow(clippy::cast_precision_loss)]
            let left = problem.retry_after.unwrap_or(1) as f64;
            let watch = self.options.pace.clone();
            let goes_on = watch
                .zip(problem.maintenance.as_ref())
                .is_some_and(|(watch, now)| watch.maintenance(now));
            if !goes_on {
                return Err(error);
            }
            // The client is this download's alone meanwhile: nothing else hears that it is over.
            let seen = self.waiting.reads;
            self.wait_for(sha256, Source::Server, None, left)?;
            match self.enter(family, Some(seen)) {
                Ok(()) => return Ok(()),
                Err(e) if in_maintenance(&e).is_some() => error = e,
                Err(Error::Transport(_) | Error::UnexpectedResponse { .. }) => {}
                Err(Error::Problem(p)) if p.status == 429 || p.status >= 500 => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// The family of a call.
    pub(super) fn family_of_call(&self, call: &Call<'_>) -> Option<&'static str> {
        if call.well_known {
            return None;
        }
        match &call.url {
            None => family_of(call.path, call.query.iter().any(|(name, _)| name == "wait")),
            Some(url) if call.file => self.file_family(url),
            Some(url) => self.family(url),
        }
    }

    /// The family of an address of the server's; `None` for one that no
    /// maintenance closes, or of another host.
    pub(super) fn family(&self, address: &str) -> Option<&'static str> {
        let base = self.base.as_deref()?;
        let url = url::Url::parse(address).ok()?;
        if !on_origin(address, &self.server) {
            return None;
        }
        let route = url.path().strip_prefix(base)?.strip_prefix("/v1/")?;
        family_of(route, url.query_pairs().any(|(name, _)| name == "wait"))
    }

    /// The family of the address a document gives for a file: `library` for one
    /// of the server's that is not below its base.
    pub(super) fn file_family(&self, address: &str) -> Option<&'static str> {
        let target = self.on_origin_or_absolute(address).ok()?;
        if !on_origin(&target, &self.server) {
            return None;
        }
        Some(self.family(&target).unwrap_or("library"))
    }
}
