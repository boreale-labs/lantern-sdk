//! A server's maintenance, as a client reads it (SPEC.md § 4.4).
//!
//! A maintenance is no failure: the application shows the library it keeps,
//! says until when (`end`, no promise) in the server's own words (`text`, as
//! plain text), and forgets nothing: no token, no pinned key, no queue
//! (L-4.4-15). [`Client`](crate::client::Client) does the rest: it calls no
//! family that waits before the server said so, reads the handshake again
//! first, once for all that waits, and takes downloads up where they stopped.

use serde_json::Value;

use crate::generated::models::Maintenance;

/// `retry` when a maintenance under way gives none this library reads, in seconds.
pub const RETRY: i64 = 600;
/// The longest `retry` and `spread`, in seconds.
pub const RETRY_LIMIT: i64 = 3600;
/// The most `text` holds, in bytes.
pub const TEXT_LIMIT: usize = 512;
/// The most families `open` names.
pub const OPEN_LIMIT: usize = 32;

/// The Unix seconds `text` says; `None` when it is not one of the protocol's
/// times (`2026-12-24T18:00:00Z`, a fraction of a second at most), or of no day.
fn moment(text: &str) -> Option<f64> {
    let bytes = text.as_bytes();
    let form = b"0000-00-00T00:00:00";
    let head = bytes.get(..form.len())?;
    let same = |(b, f): (&u8, &u8)| {
        if *f == b'0' {
            b.is_ascii_digit()
        } else {
            b == f
        }
    };
    if !head.iter().zip(form).all(same) {
        return None;
    }
    let number = |at: std::ops::Range<usize>| text.get(at)?.parse::<i64>().ok();
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 => 28 + i64::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if !(1..=days).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let rest = text.get(form.len()..)?.strip_suffix('Z')?;
    let fraction = if rest.is_empty() {
        0.0
    } else {
        let digits = rest.strip_prefix('.')?;
        if !(1..=9).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        rest.parse::<f64>().ok()?
    };
    let whole = crate::http::days_from_civil(year, month, day) * 86_400
        + hour * 3600
        + minute * 60
        + second;
    #[allow(clippy::cast_precision_loss)]
    Some(whole as f64 + fraction)
}

/// What a client reads of a document's `maintenance`, `now` by the server's
/// clock, in Unix seconds: `None` when it is absent or cannot be read, and
/// without the fields that are not of their form, an `end` that is past
/// included (L-4.4-14). One under way always has its `open` and its `retry`.
#[must_use]
pub fn read_maintenance(said: Option<&Maintenance>, now: f64) -> Option<Maintenance> {
    let said = said?;
    let start = said.start.as_deref().and_then(moment);
    if start.is_none() && !said.active {
        return None;
    }
    let ends = said
        .end
        .as_deref()
        .and_then(moment)
        .is_some_and(|end| end > now && start.is_none_or(|start| end > start));
    let mut out = Maintenance {
        active: said.active,
        start: said.start.clone().filter(|_| start.is_some()),
        end: said.end.clone().filter(|_| ends),
        text: said
            .text
            .clone()
            .filter(|t| !t.is_empty() && t.len() <= TEXT_LIMIT),
        ..Maintenance::default()
    };
    if said.active {
        let open = said.open.clone().filter(|open| open.len() <= OPEN_LIMIT);
        out.open = Some(open.unwrap_or_default());
        out.retry = Some(
            said.retry
                .filter(|r| (1..=RETRY_LIMIT).contains(r))
                .unwrap_or(RETRY),
        );
    }
    Some(out)
}

/// How long after it was read the server is asked again, in seconds: `retry`,
/// or ten minutes without one.
#[must_use]
pub fn retry_of(maintenance: &Maintenance) -> u64 {
    maintenance
        .retry
        .filter(|r| (1..=RETRY_LIMIT).contains(r))
        .unwrap_or(RETRY)
        .unsigned_abs()
}

/// Whether a client may call a route of `family`, `waited` seconds after it
/// read `maintenance` ([`read_maintenance`]), without its user asking
/// (L-4.4-16).
#[must_use]
pub fn may_ask(maintenance: Option<&Maintenance>, family: &str, waited: f64) -> bool {
    let Some(now) = maintenance.filter(|m| m.active) else {
        return true;
    };
    let open = now.open.iter().flatten().any(|f| f == family);
    #[allow(clippy::cast_precision_loss)]
    let over = waited >= retry_of(now) as f64;
    open || over
}

/// The seconds to wait, once the event `maintenance` came, before the
/// handshake is read again: over its `spread`, as its document gives it
/// (SPEC.md § 18.2), at `random` (0 to 1), so that a server's consoles do not
/// all come at once.
#[must_use]
pub fn event_wait(spread: Option<&Value>, random: f64) -> f64 {
    let whole = |n: f64| n.fract() == 0.0;
    #[allow(clippy::cast_precision_loss)]
    let seconds = spread
        .and_then(Value::as_f64)
        .filter(|n| whole(*n) && (0.0..=RETRY_LIMIT as f64).contains(n))
        .unwrap_or(60.0);
    seconds * random.clamp(0.0, 1.0)
}

/// The family of a route, by its path below `<base>/v1/`; `None` for one that
/// no maintenance closes (the handshake, the server's icon) or that this
/// library does not know. `waits`: `changes` asked with `wait`, a long poll.
#[must_use]
pub fn family_of(route: &str, waits: bool) -> Option<&'static str> {
    Some(match route.trim_start_matches('/').split('/').next()? {
        "changes" if waits => "events",
        "apps" | "files" => "library",
        "grants" => "peers",
        "chunks" => "deltas",
        "media" => "titles",
        "uploads" => "saves",
        "app-backups" => "app_backups",
        own => [
            "changes",
            "events",
            "sync",
            "titles",
            "homebrew",
            "sections",
            "cheats",
            "saves",
            "telemetry",
            "requests",
            "account",
            "messages",
            "pickups",
            "queue",
            "offline",
            "groups",
            "pairing",
            "admin",
        ]
        .into_iter()
        .find(|f| *f == own)?,
    })
}
