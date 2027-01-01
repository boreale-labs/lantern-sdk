//! The console a package is made for, where a platform has several (SPEC.md
//! § 6.1 `consoles`, § 8.2 `console_packages`, Annex A.1: `switch1` and
//! `switch2`). Test vectors: `vectors/consoles.json`.
//!
//! A client that knows its own console asks before it downloads
//! ([`console_check`], [`pick_for_console`]), and again once it holds the
//! file, which has the last word ([`program_console`], L-6.1-14, L-6.1-15). A
//! package that names no console is one whose console is not known: nothing is
//! said, and it installs as before (L-6.1-12). A name this library does not
//! know is another console's (L-6.1-13).

use std::sync::LazyLock;

use regex::Regex;

use crate::generated::models::{App, Homebrew, Package};
use crate::limits::CONSOLES;
use crate::vocabulary::pattern;

/// A console's name (SPEC.md § 6.1).
pub static CONSOLE: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[a-z0-9][a-z0-9-]{0,31}$"));
/// How much of a program [`program_console`] needs: all of it is in its first
/// 4 KiB (Annex A.1).
pub const PROGRAM_HEAD: usize = 4096;
/// The formats of a program that may state its console (Annex A.1).
pub const PROGRAMS: &[&str] = &["nro", "ovl"];

/// What [`console_check`] says of a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsoleCheck {
    /// Made for this console.
    Listed,
    /// Nothing to say: the package names no console, or the client cannot tell its own.
    Unsaid,
    /// Made for another console: say so, then refuse it or leave the choice to the user.
    Other,
}

/// What may be made for a console: an app or a homebrew's package.
pub trait MadeFor {
    /// Its `consoles`, as the server gave them.
    fn consoles(&self) -> Option<&[String]>;
}

impl MadeFor for App {
    fn consoles(&self) -> Option<&[String]> {
        self.consoles.as_deref()
    }
}

impl MadeFor for Package {
    fn consoles(&self) -> Option<&[String]> {
        self.consoles.as_deref()
    }
}

fn word(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// The console a Switch program (`.nro`, `.ovl`) states, from its first
/// [`PROGRAM_HEAD`] bytes: `switch1`, `switch2`, or `None` when it states none,
/// as most programs of the first Switch do (Annex A.1): never read `None` as
/// `switch1`.
#[must_use]
pub fn program_console(head: &[u8]) -> Option<&'static str> {
    let head = head.get(..PROGRAM_HEAD).unwrap_or(head);
    if head.len() < 0x80 || head.get(0x10..0x14)? != b"NRO0" {
        return None;
    }
    let start = usize::try_from(word(head, 4)?).ok()?;
    if head.get(start..start.checked_add(4)?)? != b"MOD0" {
        return None;
    }
    let records = head.get(start.checked_add(0x1c)?..)?;
    for record in records.as_chunks::<12>().0.iter().take(8) {
        if record.starts_with(b"OUN0") {
            return match word(record, 4)? {
                1 => Some("switch1"),
                2 => Some("switch2"),
                _ => None,
            };
        }
        if !record.starts_with(b"LNY") {
            return None;
        }
    }
    None
}

/// The console every program of a zip archive states; `None` when it holds
/// none, when one states nothing, when they differ (L-8.2-10), or when the
/// archive cannot be read.
#[cfg(feature = "server")]
#[must_use]
pub fn archive_console(data: &[u8]) -> Option<&'static str> {
    // The end of the central directory: 22 bytes and a comment of 64 KiB at most.
    let tail = data.len().saturating_sub(22 + 0xffff);
    let end = tail
        + data
            .get(tail..)?
            .windows(4)
            .rposition(|w| w == b"PK\x05\x06")?;
    let count = short(data, end + 10)?;
    let mut at = usize::try_from(word(data, end + 16)?).ok()?;
    let mut found = None;
    for _ in 0..count {
        if data.get(at..at.checked_add(4)?)? != b"PK\x01\x02" {
            return None;
        }
        let name_end = at + 46 + short(data, at + 28)?;
        let name = data.get(at + 46..name_end)?.to_ascii_lowercase();
        if PROGRAMS.iter().any(|p| {
            name.strip_suffix(p.as_bytes())
                .is_some_and(|stem| stem.ends_with(b"."))
        }) {
            let stated = program_console(&member_head(data, at)?)?;
            if found.is_some_and(|other| other != stated) {
                return None;
            }
            found = Some(stated);
        }
        at = name_end + short(data, at + 30)? + short(data, at + 32)?;
    }
    found
}

#[cfg(feature = "server")]
fn short(data: &[u8], at: usize) -> Option<usize> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(usize::from(u16::from_le_bytes(bytes.try_into().ok()?)))
}

/// The first [`PROGRAM_HEAD`] bytes of the member whose entry of the central directory is at `at`.
#[cfg(feature = "server")]
fn member_head(data: &[u8], at: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;

    let packed = usize::try_from(word(data, at + 20)?).ok()?;
    let local = usize::try_from(word(data, at + 42)?).ok()?;
    if data.get(local..local.checked_add(4)?)? != b"PK\x03\x04" {
        return None;
    }
    let start = local + 30 + short(data, local + 26)? + short(data, local + 28)?;
    let body = data.get(start..start.checked_add(packed)?)?;
    let limit = u64::try_from(PROGRAM_HEAD).ok()?;
    let mut head = Vec::new();
    match short(data, at + 10)? {
        0 => body.take(limit).read_to_end(&mut head).ok()?,
        8 => flate2::read::DeflateDecoder::new(body)
            .take(limit)
            .read_to_end(&mut head)
            .ok()?,
        _ => return None,
    };
    Some(head)
}

/// What a server gives as a homebrew package's `consoles`: what its file
/// states, and nothing else (L-6.1-10); `None` on a platform whose profile
/// names no consoles (L-6.1-11).
#[cfg(feature = "server")]
#[must_use]
pub fn package_consoles(platform: &str, format: &str, data: &[u8]) -> Option<Vec<String>> {
    let known = crate::profiles::profile(platform)?.consoles;
    if known.is_empty() {
        return None;
    }
    let stated = if PROGRAMS.contains(&format) {
        program_console(data)
    } else if format == "zip" {
        archive_console(data)
    } else {
        None
    }?;
    known.contains(&stated).then(|| vec![stated.to_owned()])
}

/// The consoles a package gives, or `None` when it gives none that a client
/// can read (absent, empty, too many, or a name not of its form): not known,
/// never the platform's first console (L-6.1-12).
#[must_use]
pub fn consoles_of<P: MadeFor + ?Sized>(package: &P) -> Option<&[String]> {
    package.consoles().filter(|named| {
        !named.is_empty() && named.len() <= CONSOLES && named.iter().all(|c| CONSOLE.is_match(c))
    })
}

/// What a client on the console `mine` says of an app or a homebrew's package.
/// `mine` is `None` when it cannot tell its own console: it says nothing.
/// `stated`: what the file it received states ([`program_console`]), which
/// holds over the field (L-6.1-15); `None` before the download, or when the
/// file states nothing.
#[must_use]
pub fn console_check<P: MadeFor + ?Sized>(
    package: &P,
    mine: Option<&str>,
    stated: Option<&str>,
) -> ConsoleCheck {
    let Some(mine) = mine else {
        return ConsoleCheck::Unsaid;
    };
    let listed = match stated {
        Some(stated) => stated == mine,
        None => match consoles_of(package) {
            Some(named) => named.iter().any(|c| c == mine),
            None => return ConsoleCheck::Unsaid,
        },
    };
    if listed {
        ConsoleCheck::Listed
    } else {
        ConsoleCheck::Other
    }
}

/// The package of a homebrew that a client on the console `mine` takes
/// (L-8.2-13): of `package` and `console_packages`, the one that lists it, else
/// `package`, which [`console_check`] then speaks of.
#[must_use]
pub fn pick_for_console<'a>(entry: &'a Homebrew, mine: Option<&str>) -> &'a Package {
    std::iter::once(&entry.package)
        .chain(entry.console_packages.iter().flatten())
        .find(|p| console_check(*p, mine, None) == ConsoleCheck::Listed)
        .unwrap_or(&entry.package)
}
