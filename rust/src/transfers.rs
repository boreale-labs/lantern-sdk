//! What slows a download (SPEC.md § 5.10, § 6.7): the server, the network, the
//! console's own work, or its storage.
//!
//! [`Pace`] is what a server says of itself with the bytes of a file, in the
//! header `Lantern-Pace`: `Options::pace` sends it (feature `server`), and a
//! [`PaceWatch`](crate::client::PaceWatch) of the client hears it. [`Download`]
//! is what an app measured of one download, [`Download::slowed_by`] its cause,
//! and [`section`] makes of several the section `transfers` of telemetry, which
//! leaves only for a user who agreed to it ([`crate::telemetry`]).
//!
//! Test vectors: `vectors/transfers.json`.

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;

use crate::error::{Error, Result};
use crate::generated::models::{TelemetryTransferGroup, TelemetryTransfers};
use crate::telemetry::{week_day, week_of_day};
use crate::vocabulary::pattern;

/// The header.
pub const PACE_HEADER: &str = "Lantern-Pace";
/// A longer header is read as absent, in bytes.
pub const PACE_LIMIT: usize = 256;
/// A limit ends within a week, in seconds.
pub const PACE_LONGEST: u32 = 604_800;

/// The causes of a slow download a document may name, in the specification's order.
pub const CAUSES: [&str; 6] = [
    "network",
    "limited",
    "busy",
    "cold",
    "processing",
    "storage",
];
/// The links a document may name.
pub const LINKS: [&str; 2] = ["wifi", "wired"];
/// The storages a document may name.
pub const STORAGES: [&str; 2] = ["internal", "card"];
/// The weeks a section covers at most.
pub const WEEKS: i64 = 4;
/// What a download gave, at least, to count in a section (L-5.10-60).
pub const COUNTED_BYTES: u64 = 200_000_000;
/// How long a download lasted, at least, to count in a section (L-5.10-60).
pub const COUNTED_TIME: Duration = Duration::from_secs(60);

// The header.

/// Whose limit it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PaceOn {
    /// The account's.
    Account,
    /// The device's.
    Device,
}

impl PaceOn {
    fn word(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Device => "device",
        }
    }
}

/// What a server says of the bytes it sends (SPEC.md § 6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Pace {
    /// It holds them back.
    Limited {
        /// Whose limit it is; `None` for the server's own, or not said.
        on: Option<PaceOn>,
        /// In how many seconds it ends, 1 to [`PACE_LONGEST`]; `None` when it does not say.
        ends_in: Option<u32>,
    },
    /// Others download too.
    Busy,
    /// The file comes from a slower place.
    Cold,
}

impl Pace {
    /// A limit, and no more said.
    pub const LIMITED: Self = Self::Limited {
        on: None,
        ends_in: None,
    };

    /// The value of `Lantern-Pace`.
    ///
    /// # Errors
    ///
    /// For an `ends_in` of 0 or of more than a week.
    pub fn header(self) -> Result<String> {
        Ok(match self {
            Self::Busy => "busy".to_owned(),
            Self::Cold => "cold".to_owned(),
            Self::Limited { on, ends_in } => {
                let mut out = "limited".to_owned();
                if let Some(on) = on {
                    out.push_str(";on=");
                    out.push_str(on.word());
                }
                if let Some(seconds) = ends_in {
                    if !(1..=PACE_LONGEST).contains(&seconds) {
                        return Err(Error::field("1 second to a week", "ends_in"));
                    }
                    out.push_str(";for=");
                    out.push_str(&seconds.to_string());
                }
                out
            }
        })
    }

    /// Without whose limit it is: for a caller who has no account (L-6.7-3),
    /// and from a mirror or a peer, which know none (L-6.7-6).
    #[must_use]
    pub fn told_to_anyone(self) -> Self {
        match self {
            Self::Limited { ends_in, .. } => Self::Limited { on: None, ends_in },
            other => other,
        }
    }
}

/// The parameters of an Item of RFC 9651: a key, and a bare value when it has one.
const PARAMETER: &str = concat!(
    r";[ ]*([a-z*][a-z0-9_.*-]*)(?:=(",
    r"-?[0-9]{1,12}\.[0-9]{1,3}|-?[0-9]{1,15}",
    r"|[A-Za-z*][A-Za-z0-9!#$%&'*+.^_`|~:/-]*",
    r#"|"(?:[ !#-\[\]-~]|\\["\\])*""#,
    r"|:[A-Za-z0-9+/=]*:|\?[01]|@-?[0-9]{1,15}",
    r#"|%"(?:[ !#$&-~]|%[0-9a-f]{2})*""#,
    r"))?",
);
static PARAMETERS: LazyLock<Regex> = LazyLock::new(|| pattern(PARAMETER));
static ITEM: LazyLock<Regex> = LazyLock::new(|| {
    pattern(&format!(
        r"^[ ]*([A-Za-z*][A-Za-z0-9!#$%&'*+.^_`|~:/-]*)((?:{PARAMETER})*)[ ]*$"
    ))
});

/// What a `Lantern-Pace` says; `None` for no header, one that cannot be read,
/// one past [`PACE_LIMIT`] and a word this library does not know. A parameter
/// it does not know, or not of its form, is left out (L-6.7-7).
#[must_use]
pub fn read_pace(value: Option<&str>) -> Option<Pace> {
    let item = ITEM.captures(value.filter(|v| v.len() <= PACE_LIMIT)?)?;
    match item.get(1)?.as_str() {
        "busy" => return Some(Pace::Busy),
        "cold" => return Some(Pace::Cold),
        "limited" => {}
        _ => return None,
    }
    let (mut on, mut ends_in) = (None, None);
    // A parameter given twice: the last one counts.
    for parameter in PARAMETERS.captures_iter(item.get(2)?.as_str()) {
        let given = parameter.get(2).map_or("", |m| m.as_str());
        match parameter.get(1).map(|m| m.as_str()) {
            Some("on") => {
                on = [PaceOn::Account, PaceOn::Device]
                    .into_iter()
                    .find(|on| on.word() == given);
            }
            Some("for") => {
                ends_in = Some(given)
                    .filter(|g| g.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|g| g.parse().ok())
                    .filter(|seconds| (1..=PACE_LONGEST).contains(seconds));
            }
            _ => {}
        }
    }
    Some(Pace::Limited { on, ends_in })
}

// The section.

/// What slowed a download, in the specification's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SlowCause {
    /// It waited for bytes, and the server said nothing of itself.
    Network,
    /// It waited, and the server said that it holds the bytes back.
    Limited,
    /// It waited, and the server said that others download too.
    Busy,
    /// It waited, and the server said that it reads from a slower place.
    Cold,
    /// It decrypted, decompressed or checked.
    Processing,
    /// It wrote.
    Storage,
}

impl SlowCause {
    /// Every cause.
    pub const ALL: [Self; 6] = [
        Self::Network,
        Self::Limited,
        Self::Busy,
        Self::Cold,
        Self::Processing,
        Self::Storage,
    ];

    /// The word a document has for it, one of [`CAUSES`].
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Limited => "limited",
            Self::Busy => "busy",
            Self::Cold => "cold",
            Self::Processing => "processing",
            Self::Storage => "storage",
        }
    }
}

impl From<Option<Pace>> for SlowCause {
    /// What the time spent waiting for bytes counts as, after what their server said last.
    fn from(pace: Option<Pace>) -> Self {
        match pace {
            None => Self::Network,
            Some(Pace::Limited { .. }) => Self::Limited,
            Some(Pace::Busy) => Self::Busy,
            Some(Pace::Cold) => Self::Cold,
        }
    }
}

/// How the console is connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Link {
    /// By Wi-Fi.
    Wifi,
    /// By a cable.
    Wired,
}

/// Where the download goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Storage {
    /// The console's own memory.
    Internal,
    /// A card.
    Card,
}

/// A download that ended, as its app measured it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Download {
    /// What this server and the mirrors it names gave, never a peer
    /// ([`Heard::source`](crate::client::Heard::source) says which; L-5.10-59).
    pub bytes: u64,
    /// How long it lasted, without the pauses, the console's sleep and the
    /// waits a server asked for (`Retry-After`).
    pub lasted: Duration,
    /// The part of it that went to each of [`SlowCause::ALL`]: see
    /// [`spend`](Self::spend).
    pub spent: [Duration; 6],
    /// The week it ended, [`week_of`](crate::telemetry::week_of) of the date in
    /// the console's own time zone: the day is not kept.
    pub week: String,
    /// `None` when it is not known, or changed on the way.
    pub link: Option<Link>,
    /// The Wi-Fi's bars, 0 to 3.
    pub bars: Option<u8>,
    /// `None` when it is not known, or changed on the way.
    pub storage: Option<Storage>,
}

impl Download {
    /// Adds `time` to what went to `cause`.
    pub fn spend(&mut self, cause: SlowCause, time: Duration) {
        for (each, spent) in SlowCause::ALL.into_iter().zip(&mut self.spent) {
            if each == cause {
                *spent = spent.saturating_add(time);
            }
        }
    }

    /// Whether it is long enough to say something (L-5.10-60).
    #[must_use]
    pub fn counts(&self) -> bool {
        self.bytes >= COUNTED_BYTES && self.lasted >= COUNTED_TIME
    }

    /// The cause that took 70 % of the time or more; `None` when none did (L-5.10-62).
    #[must_use]
    pub fn slowed_by(&self) -> Option<SlowCause> {
        let lasted = self.lasted.as_nanos();
        if lasted == 0 {
            return None;
        }
        SlowCause::ALL
            .into_iter()
            .zip(&self.spent)
            .find(|(_, spent)| 10 * spent.as_nanos() >= 7 * lasted)
            .map(|(cause, _)| cause)
    }

    /// Its bytes per second.
    fn rate(&self) -> u64 {
        let nanos = self.lasted.as_nanos().max(1);
        u64::try_from(u128::from(self.bytes) * 1_000_000_000 / nanos).unwrap_or(u64::MAX)
    }
}

/// A number to two significant digits, a half up (L-5.10-61).
#[must_use]
pub fn two_digits(number: u64) -> u64 {
    let digits = number.checked_ilog10().map_or(1, |n| n + 1);
    let unit = 10u64.pow(digits.saturating_sub(2));
    number.saturating_add(unit / 2) / unit * unit
}

/// The lower of the two in the middle.
fn median<T: Ord + Copy>(mut values: Vec<T>) -> Option<T> {
    values.sort_unstable();
    values.get(values.len().checked_sub(1)? / 2).copied()
}

type Place = (Option<Link>, Option<Storage>);

fn group((link, storage): Place, of: &[&Download]) -> TelemetryTransferGroup {
    let bars = of.iter().filter(|_| link == Some(Link::Wifi));
    let mut slowed_by = BTreeMap::new();
    for cause in of.iter().filter_map(|d| d.slowed_by()) {
        *slowed_by.entry(cause.word().to_owned()).or_insert(0) += 1;
    }
    let rate = median(of.iter().map(|d| d.rate()).collect())
        .unwrap_or(1)
        .max(1);
    TelemetryTransferGroup {
        link: link.map(|link| match link {
            Link::Wifi => "wifi".to_owned(),
            Link::Wired => "wired".to_owned(),
        }),
        bars: median(bars.filter_map(|d| d.bars).collect()).map(i64::from),
        storage: storage.map(|storage| match storage {
            Storage::Internal => "internal".to_owned(),
            Storage::Card => "card".to_owned(),
        }),
        downloads: i64::try_from(of.len()).unwrap_or(i64::MAX),
        rate: i64::try_from(two_digits(rate)).unwrap_or(i64::MAX),
        slowed_by,
        ..TelemetryTransferGroup::default()
    }
}

/// The section `transfers` of `week`, the current one
/// ([`week_of`](crate::telemetry::week_of) of the date in the console's own time
/// zone), and of the three before: give it to
/// [`document`](crate::telemetry::document()), which leaves it out unless the user
/// agreed to it. `None` when `week` is not one.
///
/// The downloads that do not [count](Download::counts), or of earlier weeks, are
/// left out: an app may forget those. Give only what came from this server and
/// from the mirrors it names (L-5.10-59).
#[must_use]
pub fn section(downloads: &[Download], week: &str) -> Option<TelemetryTransfers> {
    let last = week_day(week)?;
    let first = last - 7 * (WEEKS - 1);
    let counted = downloads
        .iter()
        .filter(|d| d.counts() && week_day(&d.week).is_some_and(|w| (first..=last).contains(&w)));
    let mut groups: Vec<(Place, Vec<&Download>)> = Vec::new();
    for download in counted {
        let key = (download.link, download.storage);
        match groups.iter_mut().find(|(of, _)| *of == key) {
            Some((_, held)) => held.push(download),
            None => groups.push((key, vec![download])),
        }
    }
    Some(TelemetryTransfers {
        first_week: week_of_day(first),
        last_week: week_of_day(last),
        groups: groups.iter().map(|(place, of)| group(*place, of)).collect(),
        ..TelemetryTransfers::default()
    })
}
