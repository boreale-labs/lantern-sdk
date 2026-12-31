//! What a server asks for of its services (SPEC.md § 5.12, [`ServiceLevels`]),
//! and (§ 5.10): the choices of telemetry that its
//! owner proposes or requires ([`TelemetrySettings::required`],
//! [`TelemetrySettings::proposed`]), the handshake's `asks`, the pairing
//! request that lacks one, and the device held to them.
//!
//! Nothing is proposed nor required until the owner says so (L-5.10-67). An
//! app that does not know `asks` cannot pair with a server that requires
//! something: its owner chose so. In European law a box ticked in advance is
//! no consent, nor is one that access depends on: these are the owner's to
//! decide, and to answer for.

use std::sync::PoisonError;
use std::sync::atomic::Ordering;

use serde_json::Map;

use super::auth::{Caller, StoreError, TokenRecord, granted};
use super::telemetry::{StoredTelemetry, TelemetryRecords};
use super::time::format_rfc3339;
use super::{AppBackupsMode, Problem, Request, Server};
use crate::generated::models::{Asks, ServicesAsks, TelemetryAsks};
use crate::telemetry::{MAIN_USES, SECTIONS, USES};

/// What a device has to send its first entry, once paired, before it may be
/// held, in seconds (L-5.10-77): a day.
pub const GRACE: i64 = 86_400;

/// The level a server's owner gives a service that may be required (SPEC.md
/// § 5.12).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServiceLevel {
    /// In neither list of `asks.services`.
    #[default]
    Optional,
    /// An app may show it as chosen, saying that the server proposes it.
    Proposed,
    /// A device that offers it does not pair without it.
    Required,
}

/// The level of each service that may have one: telemetry says its own in
/// [`TelemetrySettings`](super::TelemetrySettings), and messages admit none. A
/// level is said in `asks.services` only while the service is offered and takes
/// new ones (L-5.12-1); a required one is asked at pairing alone, and no paired
/// device is held for it (L-5.12-10).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceLevels {
    /// The apps' own backups (§ 9.5).
    pub app_backups: ServiceLevel,
    /// Save backups (§ 9).
    pub saves: ServiceLevel,
    /// One account's devices together (§ 28): proposed at most.
    pub groups: ServiceLevel,
}

impl ServiceLevels {
    /// Whether a service that the server has no store for has a level.
    pub(super) fn without_store(self, app_backups: bool, saves: bool, groups: bool) -> bool {
        (!app_backups && self.app_backups != ServiceLevel::Optional)
            || (!saves && self.saves != ServiceLevel::Optional)
            || (!groups && self.groups != ServiceLevel::Optional)
    }
}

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
    /// L-5.10-65): what telemetry asks and the services that are proposed or
    /// required; `None` while there is neither, and on a server that does not
    /// pair.
    #[must_use]
    pub fn asks(&self) -> Option<Asks> {
        self.gate.as_ref()?;
        let telemetry = self.telemetry_asks();
        let (required, proposed) = self.services_asked();
        let services = (!required.is_empty() || !proposed.is_empty()).then(|| ServicesAsks {
            required,
            proposed,
            extra: Map::new(),
        });
        if telemetry.is_none() && services.is_none() {
            return None;
        }
        Some(Asks {
            telemetry,
            services,
            extra: Map::new(),
        })
    }

    fn telemetry_asks(&self) -> Option<TelemetryAsks> {
        let settings = self.telemetry()?.settings();
        if settings.required.is_empty() && settings.proposed.is_empty() {
            return None;
        }
        // Absent as they are in `limits` (L-5.10-66).
        let (said, limits) = self.telemetry_said()?;
        let [_, _, history_days, rankings_accounts] = limits;
        Some(TelemetryAsks {
            sections: said.sections,
            uses: said.uses,
            required: settings.required,
            proposed: settings.proposed,
            history_days,
            rankings_accounts,
            held_from: settings.held_from.map(format_rfc3339),
            extra: Map::new(),
        })
    }

    /// (required, proposed) as `asks.services` says them now: what the owner
    /// set, of the services that are offered and take new ones.
    pub(super) fn services_asked(&self) -> (Vec<String>, Vec<String>) {
        let levels = self.service_levels();
        let taking = [
            (
                "app_backups",
                levels.app_backups,
                self.app_backups_mode() == AppBackupsMode::Open,
            ),
            (
                "saves",
                levels.saves,
                self.saves.is_some() && self.saves_new(),
            ),
            (
                "groups",
                levels.groups,
                self.offers("groups") && self.groups_new(),
            ),
        ];
        let at = |wanted: ServiceLevel| -> Vec<String> {
            taking
                .iter()
                .filter(|(_, level, open)| *open && *level == wanted)
                .map(|(name, ..)| (*name).to_owned())
                .collect()
        };
        (at(ServiceLevel::Required), at(ServiceLevel::Proposed))
    }

    /// What the owner set of each service (SPEC.md § 5.12).
    #[must_use]
    pub fn service_levels(&self) -> ServiceLevels {
        *self
            .service_levels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes what the owner requires or proposes of each service, from the
    /// next request.
    ///
    /// # Errors
    ///
    /// [`Error::Document`](crate::Error::Document) for a level of a service
    /// that the server has no store for, or for `groups` required.
    pub fn set_service_levels(&self, levels: ServiceLevels) -> crate::Result<()> {
        if levels.groups == ServiceLevel::Required {
            return Err(crate::Error::field(
                "groups is proposed at most (SPEC.md § 5.12)",
                "service_levels",
            ));
        }
        if levels.without_store(
            self.app_backups.is_some(),
            self.saves.is_some(),
            self.groups.is_some(),
        ) {
            return Err(crate::Error::field(
                "a level needs the store of its service",
                "service_levels",
            ));
        }
        *self
            .service_levels
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = levels;
        Ok(())
    }

    /// Whether the server takes new saves (SPEC.md § 9.1).
    #[must_use]
    pub fn saves_new(&self) -> bool {
        self.saves_new.load(Ordering::SeqCst)
    }

    /// Closes the saves to new ones, or opens them again, from the next
    /// request: those kept are listed, given and erased, and the handshake says
    /// `limits.saves_new` (L-9.1-4).
    pub fn set_saves_new(&self, open: bool) {
        self.saves_new.store(open, Ordering::SeqCst);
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
