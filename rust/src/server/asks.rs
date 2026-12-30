//! What a server asks for (SPEC.md § 5.10): the choices of telemetry that its
//! owner proposes or requires ([`TelemetrySettings::required`],
//! [`TelemetrySettings::proposed`]), the handshake's `asks`, the pairing
//! request that lacks one, and the device held to them.
//!
//! Nothing is proposed nor required until the owner says so (L-5.10-67). An
//! app that does not know `asks` cannot pair with a server that requires
//! something: its owner chose so. In European law a box ticked in advance is
//! no consent, nor is one that access depends on: these are the owner's to
//! decide, and to answer for.

use serde_json::Map;

use super::auth::{Caller, StoreError, TokenRecord, granted};
use super::telemetry::{StoredTelemetry, TelemetryRecords};
use super::time::format_rfc3339;
use super::{Problem, Request, Server};
use crate::generated::models::{Asks, TelemetryAsks};
use crate::telemetry::{MAIN_USES, SECTIONS, USES};

/// What a device has to send its first entry, once paired, before it may be
/// held, in seconds (L-5.10-77): a day.
pub const GRACE: i64 = 86_400;

fn has<S: AsRef<str>>(some: &[S], word: &str) -> bool {
    some.iter().any(|x| x.as_ref() == word)
}

fn choices() -> impl Iterator<Item = &'static str> {
    SECTIONS.iter().chain(USES.iter()).copied()
}

/// `required` and `proposed` as `asks` gives them, in the specification's
/// order, each once.
///
/// # Errors
///
/// What is wrong with the owner's choices when they do not stand: one that
/// the server does not offer, one in both, or a `required` without one of
/// view, statistics, messages and rankings (L-5.10-68).
pub fn chosen<S: AsRef<str>>(
    required: &[S],
    proposed: &[S],
    sections: &[S],
    uses: &[S],
) -> Result<(Vec<String>, Vec<String>), &'static str> {
    let offered: Vec<&str> = choices()
        .filter(|c| has(sections, c) || has(uses, c))
        .collect();
    let all = required.iter().chain(proposed);
    if !all.into_iter().all(|c| offered.contains(&c.as_ref())) {
        return Err("among the sections and uses that the server offers");
    }
    if required.iter().any(|c| has(proposed, c.as_ref())) {
        return Err("required or proposed, not both");
    }
    if !required.is_empty() && !MAIN_USES.iter().any(|u| has(required, u)) {
        return Err(
            "view, statistics, messages or rankings where anything is required: a document needs one",
        );
    }
    let kept = |some: &[S]| -> Vec<String> {
        let found = offered.iter().filter(|c| has(some, c));
        found.map(|c| (*c).to_owned()).collect()
    };
    Ok((kept(required), kept(proposed)))
}

/// The required uses that a pairing request's `agreed` lacks (L-5.10-73),
/// `None` being a request without it; a section never is (L-5.10-74).
#[must_use]
pub fn lacking<R: AsRef<str>, A: AsRef<str>>(required: &[R], agreed: Option<&[A]>) -> Vec<String> {
    let said = agreed.unwrap_or_default();
    let lacks = USES.iter().filter(|u| has(required, u) && !has(said, u));
    lacks.map(|u| (*u).to_owned()).collect()
}

/// Whether a device meets what its server requires, by the entries that it
/// sent last, as kept: one at least, each with every required use in effect
/// and no required section refused or stopped (L-5.10-75).
#[must_use]
pub fn meets<R: AsRef<str>>(required: &[R], entries: &[StoredTelemetry]) -> bool {
    let required = || required.iter().map(AsRef::as_ref);
    !entries.is_empty()
        && entries.iter().all(|e| {
            required().all(|c| {
                if USES.contains(&c) {
                    has(&e.uses, c)
                } else {
                    !has(&e.refused, c) && !has(&e.stopped, c)
                }
            })
        })
}

/// Whether a server may hold a device at `now` (L-5.10-77, L-5.10-82,
/// L-5.10-83), all times in Unix seconds: never one that meets what is
/// required, one whose token has not the scope `account`, which can send no
/// entry, one paired by `held_from` before that time, nor one without an
/// entry within a day of its pairing.
#[must_use]
pub fn held<R: AsRef<str>>(
    required: &[R],
    entries: &[StoredTelemetry],
    paired: i64,
    now: i64,
    held_from: Option<i64>,
    account: bool,
) -> bool {
    if required.is_empty() || !account || meets(required, entries) {
        return false;
    }
    if held_from.is_some_and(|from| paired <= from && now < from) {
        return false;
    }
    !entries.is_empty() || now - paired >= GRACE
}

impl TelemetryRecords<'_> {
    /// Whether the device is held to what the server requires (L-5.10-75):
    /// `paired`, when it was, in Unix seconds; `account`, whether its token has
    /// that scope. A held device is answered `403` `agreement_required`
    /// everywhere but on the handshake, the account's routes and telemetry,
    /// until it meets what is required again (L-5.10-76); holding erases
    /// nothing and revokes nothing.
    ///
    /// # Errors
    ///
    /// When the store fails.
    pub fn holds(
        &self,
        user: &str,
        device_id: &str,
        paired: i64,
        account: bool,
    ) -> Result<bool, StoreError> {
        let settings = self.settings();
        if settings.required.is_empty() {
            return Ok(false);
        }
        let mut entries = self.entries(Some(user), None)?;
        entries.retain(|e| e.device_id == device_id);
        let now = self.now();
        let from = settings.held_from;
        Ok(held(
            &settings.required,
            &entries,
            paired,
            now,
            from,
            account,
        ))
    }
}

impl Server {
    /// The handshake's `asks`, the same for every caller (L-4.2-19,
    /// L-5.10-65); `None` while its owner proposes and requires nothing, and
    /// on a server that does not pair.
    #[must_use]
    pub fn asks(&self) -> Option<Asks> {
        self.gate.as_ref()?;
        let settings = self.telemetry()?.settings();
        if settings.required.is_empty() && settings.proposed.is_empty() {
            return None;
        }
        // Absent as they are in `limits` (L-5.10-66).
        let (said, limits) = self.telemetry_said()?;
        let [_, _, history_days, rankings_accounts] = limits;
        Some(Asks {
            telemetry: Some(TelemetryAsks {
                sections: said.sections,
                uses: said.uses,
                required: settings.required,
                proposed: settings.proposed,
                history_days,
                rankings_accounts,
                held_from: settings.held_from.map(format_rfc3339),
                extra: Map::new(),
            }),
            extra: Map::new(),
        })
    }

    /// The `403` of a pairing without what the server requires, and of a
    /// device that no longer meets it, with `asks` as the handshake gives it
    /// (L-5.10-73, L-5.10-75).
    pub(super) fn agreement_required(&self, detail: &str) -> Problem {
        let mut problem = Problem::new(
            403,
            "agreement_required",
            &format!(
                "{detail} An app that does not ask for it is older than this server: update it."
            ),
        );
        problem.title = Some("Agreement required".into());
        problem.asks = Some(Box::new(self.asks().unwrap_or_default()));
        problem
    }

    fn holds(&self, request: &Request, caller: &Caller) -> Result<bool, Problem> {
        let (Some(records), Some(user), Some(device), Some(paired)) = (
            self.telemetry(),
            caller.name.as_deref(),
            caller.device_id.as_deref(),
            caller.paired,
        ) else {
            return Ok(false);
        };
        let account = has(&caller.scopes, "account");
        let held = records.holds(user, device, paired, account);
        held.map_err(|e| self.store_error(request, &e))
    }

    /// Answers the `403` of a held device, for every route but the
    /// handshake's, the account's (SPEC.md § 5.8) and telemetry's: there its
    /// user sees what the server has, agrees again, erases it or signs out.
    pub(super) fn hold(
        &self,
        request: &Request,
        caller: &Caller,
        family: &str,
        segments: &[&str],
    ) -> Result<(), Problem> {
        let free = matches!(
            family,
            "pairing" | "telemetry" | "account" | "account.read" | "sign_out"
        ) || segments.first() == Some(&"account");
        if free || !self.holds(request, caller)? {
            return Ok(());
        }
        Err(self.agreement_required("This device no longer shares what this server requires."))
    }

    /// The devices, of an account or of every one, that the server holds now
    /// (L-5.10-75): for its own pages.
    ///
    /// # Errors
    ///
    /// When a store fails.
    pub fn held_devices(&self, user: Option<&str>) -> Result<Vec<TokenRecord>, StoreError> {
        let (Some(records), Some(gate)) = (self.telemetry(), &self.gate) else {
            return Ok(Vec::new());
        };
        if records.settings().required.is_empty() {
            return Ok(Vec::new());
        }
        let now = self.now();
        let mut found = Vec::new();
        for (_, record) in gate.auth.tokens.list()? {
            if user.is_some_and(|u| record.account != u)
                || record.expires.is_some_and(|expires| now >= expires)
            {
                continue;
            }
            let Some(owner) = gate.auth.accounts.account(&record.account)? else {
                continue;
            };
            let account = has(&granted(&record, &owner), "account");
            if records.holds(&record.account, &record.id, record.created, account)? {
                found.push(record);
            }
        }
        Ok(found)
    }
}
