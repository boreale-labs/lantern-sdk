//! The system version a package asks of the device (SPEC.md § 6.1 `min_system`,
//! Annex A.1): what a client says before it downloads a package the device's
//! system is too old for, and when it may refuse it. Test vectors:
//! `vectors/min-system.json`.

use std::cmp::Ordering;

use crate::error::{Error, Result};
use crate::generated::models::MinSystem;

/// What a client does about an app's `min_system` on a device (L-6.1-8, L-6.1-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SystemDecision {
    /// Nothing to say.
    Ok,
    /// Say so before the download: a floor the server worked out, never a
    /// reason to refuse.
    Warn,
    /// Say so: the package states this version itself (`exact`), so the client
    /// may refuse it.
    Refusable,
}

/// The result of [`check_min_system`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SystemCheck {
    /// What to do.
    pub decision: SystemDecision,
    /// What to tell the user, with both versions: `system 18.1.0 or later; this
    /// device has 17.0.2`. Empty for [`SystemDecision::Ok`].
    pub says: String,
}

/// Asked, before a download, whether to go on when the device is below an
/// app's `min_system` (L-6.1-8).
pub trait SystemNotice: Send + Sync {
    /// Whether to download anyway. `check` is [`SystemDecision::Warn`] or
    /// [`SystemDecision::Refusable`].
    fn go_on(&self, check: &SystemCheck) -> bool;
}

/// The device's system version, in the profile's numbering (`17.0.2`), and who
/// is told when an app asks for more. Without a notice, a floor goes on and an
/// exact version is refused ([`Error::SystemTooOld`]).
#[derive(Clone, Copy)]
pub struct DeviceSystem<'a> {
    version: &'a str,
    notice: Option<&'a dyn SystemNotice>,
}

impl std::fmt::Debug for DeviceSystem<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceSystem")
            .field("version", &self.version)
            .field("notice", &self.notice.is_some())
            .finish()
    }
}

impl<'a> DeviceSystem<'a> {
    /// A device at `version` (dotted; anything else says nothing is checked).
    #[must_use]
    pub fn new(version: &'a str) -> Self {
        Self {
            version,
            notice: None,
        }
    }

    /// Who is told before a download that the system is too old.
    #[must_use]
    pub fn with_notice(mut self, notice: &'a dyn SystemNotice) -> Self {
        self.notice = Some(notice);
        self
    }

    /// The device's version.
    #[must_use]
    pub fn version(&self) -> &str {
        self.version
    }

    /// Checks `min` before a download (L-6.1-8, L-6.1-9).
    ///
    /// # Errors
    ///
    /// [`Error::SystemTooOld`] when the user's notice said to stop, or when
    /// there is none and the version is exact.
    pub fn require(&self, min: Option<&MinSystem>) -> Result<()> {
        let check = check_min_system(min, Some(self.version));
        if check.decision == SystemDecision::Ok {
            return Ok(());
        }
        let go = match self.notice {
            Some(notice) => notice.go_on(&check),
            None => check.decision != SystemDecision::Refusable,
        };
        if go {
            Ok(())
        } else {
            Err(Error::SystemTooOld(check.says))
        }
    }
}

fn dotted(text: &str) -> Option<Vec<u64>> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() > 4
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    parts.iter().map(|p| p.parse().ok()).collect()
}

fn compare(a: &[u64], b: &[u64]) -> Ordering {
    (0..a.len().max(b.len()))
        .map(|i| {
            a.get(i)
                .copied()
                .unwrap_or(0)
                .cmp(&b.get(i).copied().unwrap_or(0))
        })
        .find(|o| *o != Ordering::Equal)
        .unwrap_or(Ordering::Equal)
}

/// Compares an app's `min_system` with the device's system version, in the
/// profile's own numbering (`device`: dotted, `18.1.0`). A client that cannot
/// read the device's version (`None`), or an app with no `min_system` or one
/// whose version is not dotted, says nothing and installs as it would without
/// the field (SPEC.md § 6.1).
#[must_use]
pub fn check_min_system(min: Option<&MinSystem>, device: Option<&str>) -> SystemCheck {
    let ok = SystemCheck {
        decision: SystemDecision::Ok,
        says: String::new(),
    };
    let (Some(min), Some(device)) = (min, device) else {
        return ok;
    };
    let (Some(want), Some(have)) = (dotted(&min.version), dotted(device)) else {
        return ok;
    };
    if compare(&have, &want) != Ordering::Less {
        return ok;
    }
    SystemCheck {
        decision: if min.exact {
            SystemDecision::Refusable
        } else {
            SystemDecision::Warn
        },
        says: format!("system {} or later; this device has {device}", min.version),
    }
}

/// The dotted version a Switch `RequiredSystemVersion` reads as (SPEC.md
/// Annex A.1): the major version in bits 26 to 31, the minor in bits 20 to 25,
/// the micro in bits 16 to 19; the release step of the low 16 bits is no part
/// of it. `None` for a value below 65536 (it asks nothing).
#[must_use]
pub fn system_version_from_packed(value: u32) -> Option<String> {
    (value >= 0x1_0000).then(|| {
        format!(
            "{}.{}.{}",
            value >> 26,
            (value >> 20) & 0x3f,
            (value >> 16) & 0xf
        )
    })
}
