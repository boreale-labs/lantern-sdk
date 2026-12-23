//! Telemetry (SPEC.md § 5.10): what this console says of itself, once its user
//! agreed. [`telemetry`](crate::telemetry) says what to ask them, and makes the
//! document.

use super::{AdminList, Call, Client, Error, Result, Transport, document, quote};
use crate::generated::models::{Telemetry, TelemetryEntries, TelemetryEntry};
use crate::telemetry::{
    Agreement, Plan, SECTIONS, is_choice, is_console_id, longer, needed, plan_of, to_send,
};
use crate::vocabulary::is_homebrew_id;

/// The route of an entry; what is not an id is refused before anything is sent.
fn path_of(console: &str, homebrew: &str) -> Result<String> {
    if !is_console_id(console) {
        return Err(Error::field(
            "a console's id is 22 to 64 letters, digits, '_' and '-': see telemetry::new_console_id",
            "console",
        ));
    }
    if !is_homebrew_id(homebrew) {
        return Err(Error::field("not a homebrew's id", "homebrew"));
    }
    Ok(format!("/telemetry/{}/{}", quote(console), quote(homebrew)))
}

impl<T: Transport> Client<T> {
    /// A page of what the server keeps of the account's consoles, the last
    /// received first (scope `account`).
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn telemetry(&mut self, list: &AdminList) -> Result<TelemetryEntries> {
        let reply = self.send(&Self::admin_list("telemetry", "/telemetry", list))?;
        document(&reply.body, "telemetry")
    }

    /// Every entry of the account's consoles, page by page.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, a cursor given twice, or too many pages.
    pub fn all_telemetry(&mut self, list: &AdminList) -> Result<Vec<TelemetryEntry>> {
        self.admin_pages("telemetry", list.clone(), Self::telemetry, |p| {
            (p.items, p.next)
        })
    }

    /// What the server keeps of a console for an app, its document in `telemetry`.
    ///
    /// # Errors
    ///
    /// For what is not an id, and any error of the exchange; `404` when there is none.
    pub fn telemetry_entry(&mut self, console: &str, homebrew: &str) -> Result<TelemetryEntry> {
        let path = path_of(console, homebrew)?;
        let reply = self.send(&Call::get("telemetry", &path))?;
        document(&reply.body, "telemetry")
    }

    /// What to ask the user and what may be sent, by what this server announces
    /// (its handshake read first if need be) and the agreement the app kept.
    ///
    /// # Errors
    ///
    /// When the handshake fails.
    pub fn plan_telemetry(&mut self, agreed: Option<&Agreement>) -> Result<Plan> {
        if self.hello.is_none() {
            self.handshake()?;
        }
        let hello = self.hello.as_ref();
        hello
            .map(|hello| plan_of(hello, agreed))
            .ok_or_else(|| Error::document("no handshake"))
    }

    /// Sends a document that [`telemetry::document`](crate::telemetry::document)
    /// made, in place of the last one: once a day at most, unless its user
    /// changed a choice (L-5.10-24).
    ///
    /// Keep [`agreed.taking(&entry)`](Agreement::taking): what its user stopped
    /// elsewhere is their choice here too. A `410`
    /// ([`ProblemKind::Gone`](crate::problem::ProblemKind::Gone)) says that they
    /// stopped it all: keep [`agreed.ended()`](Agreement::ended), and do not ask
    /// again (L-5.10-32).
    ///
    /// # Errors
    ///
    /// Before anything is sent: when the server does not announce telemetry, for
    /// more than `agreed` holds, above `limits.telemetry_size`, or without a
    /// platform. Then any error of the exchange.
    pub fn send_telemetry(
        &mut self,
        console: &str,
        homebrew: &str,
        telemetry: &Telemetry,
        agreed: &Agreement,
        platform: Option<&str>,
    ) -> Result<TelemetryEntry> {
        let path = path_of(console, homebrew)?;
        if platform.is_none() && self.options.platform.is_none() {
            return Err(Error::field(
                "telemetry needs a platform (SPEC.md § 4.3)",
                "platform",
            ));
        }
        // Checked again against the agreement and what the server announces: what goes beyond
        // either does not leave.
        let Some(may) = self.plan_telemetry(Some(agreed))?.send else {
            return Err(Error::document(
                "no telemetry leaves: the server does not offer it, or its user did not agree",
            ));
        };
        let made = to_send(telemetry)?;
        let read = needed(&telemetry.uses);
        let uses = |word: &str| telemetry.uses.iter().any(|u| u == word);
        let within = agreed.consent.as_deref() == Some(telemetry.consent.as_str())
            && telemetry.uses.iter().all(|u| may.uses.contains(u))
            && SECTIONS
                .iter()
                .filter(|s| made.get(**s).is_some())
                .all(|s| may.sections.iter().any(|m| m == s) && read.contains(s))
            && !(uses("history") && longer(telemetry.history_days.flatten(), may.history_days))
            && !(uses("rankings") && telemetry.rankings_accounts != may.rankings_accounts);
        if !within {
            return Err(Error::document(
                "this telemetry is not what its user agreed to: make it with telemetry::document",
            ));
        }
        let body = super::admin::json(&made)?;
        let limits = self.hello.as_ref().and_then(|h| h.limits.as_ref());
        if let Some(most) = limits.and_then(|l| l.telemetry_size)
            && i64::try_from(body.len()).map_or(true, |size| size > most)
        {
            return Err(Error::field(
                format!(
                    "a telemetry document is {most} bytes at most on this server, not {}",
                    body.len()
                ),
                "telemetry",
            ));
        }
        let mut call = Call::get("telemetry", &path);
        call.method = "PUT";
        call.query = Self::platform_query(platform);
        call.statuses = &[200, 201];
        call.body = Some(body);
        call.json_body = true;
        let reply = self.send(&call)?;
        document(&reply.body, "telemetry")
    }

    /// Stops the telemetry of every console and app of the account, and erases
    /// what the server kept of it. Send nothing before it was said to the
    /// server (L-5.10-12).
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn stop_all_telemetry(&mut self) -> Result<()> {
        self.admin_delete("telemetry", "/telemetry", Vec::new())
    }

    /// Stops the telemetry of a console for an app, and erases what the server
    /// kept: `choice`, a use or a section, or all of it. Send nothing before it
    /// was said to the server (L-5.10-12).
    ///
    /// # Errors
    ///
    /// For what is not an id, a use nor a section, and any error of the
    /// exchange; with a `choice`, `404` without such an entry.
    pub fn stop_telemetry(
        &mut self,
        console: &str,
        homebrew: &str,
        choice: Option<&str>,
    ) -> Result<()> {
        let mut path = path_of(console, homebrew)?;
        if let Some(choice) = choice {
            if !is_choice(choice) {
                return Err(Error::field(
                    "neither a use nor a section of telemetry",
                    "choice",
                ));
            }
            path = format!("{path}/{choice}");
        }
        self.admin_delete("telemetry", &path, Vec::new())
    }
}
