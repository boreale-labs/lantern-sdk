//! One's own account (SPEC.md § 5.8): who a device is signed in as, its sign-out,
//! the account's devices, and its activity to read and erase.

use serde_json::Map;

use super::admin::{no_content, typed_document};
use super::auth::{AccountInfo, Caller, State, TokenRecord};
use super::offline::needs_a_key;
use super::paging::{Key, scope};
use super::pairing::{client_app, device_name};
use super::respond::{json_reply, query};
use super::time::{format_rfc3339, parse_rfc3339};
use super::{Problem, Reply, Request, Server};
use crate::documents::SCHEMA;
use crate::generated::models::{
    AccountActivity, AccountDetails, AccountDevice, AccountDeviceUpdate, AccountDevices,
    AccountTotals, AccountUpdate, SCOPES,
};
use crate::ratings::{hidden_by_cap, stricter_cap};

fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn gone() -> Problem {
    Problem::unauthorized("Unknown, revoked or expired token.", true)
}

impl Server {
    /// The caller's account and device, as they are now.
    fn me(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<(AccountInfo, TokenRecord), Problem> {
        let gate = self.pairing_gate()?;
        let account = caller
            .name
            .as_deref()
            .map(|name| gate.auth.accounts.account(name))
            .transpose()
            .map_err(|e| self.store_error(request, &e))?
            .flatten()
            .ok_or_else(gone)?;
        let device = self
            .devices_of(request, &account.name)?
            .into_iter()
            .find(|d| Some(&d.id) == caller.device_id.as_ref())
            .ok_or_else(gone)?;
        Ok((account, device))
    }

    fn devices_of(&self, request: &Request, account: &str) -> Result<Vec<TokenRecord>, Problem> {
        let gate = self.pairing_gate()?;
        let now = self.now();
        Ok(gate
            .auth
            .tokens
            .list()
            .map_err(|e| self.store_error(request, &e))?
            .into_iter()
            .map(|(_, record)| record)
            .filter(|r| r.account == account && r.expires.is_none_or(|expires| now < expires))
            .collect())
    }

    /// A device of the caller's account, for its user: no key, no address (L-5.8-4).
    fn own_device(caller: &Caller, account: &AccountInfo, device: TokenRecord) -> AccountDevice {
        AccountDevice {
            schema: None,
            current: (Some(&device.id) == caller.device_id.as_ref()).then_some(true),
            id: device.id,
            device: device.device,
            app: device.app,
            scopes: device
                .scopes
                .into_iter()
                .filter(|s| account.scopes.contains(s))
                .collect(),
            bound: device.key.is_some(),
            created: format_rfc3339(device.created),
            last_used: device
                .last_used
                .map(|t| format_rfc3339(t.div_euclid(60) * 60)),
            expires: device.expires.map(format_rfc3339),
            rating_cap: stricter_cap(device.rating_cap, account.rating_cap.clone()),
            extra: Map::new(),
        }
    }

    /// `GET <base>/v1/account`: the account and the calling device, and only
    /// the counts of what the token may list (L-5.8-2).
    pub(super) fn handle_account(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        query(request)?;
        let (account, device) = self.me(request, caller)?;
        let may = |family: &str| self.offers(family) && Self::permit(caller, family).is_ok();
        let mut totals = AccountTotals::default();
        let mut scopes = None;
        if may("account.read") {
            scopes = Some(
                SCOPES
                    .iter()
                    .filter(|s| account.scopes.iter().any(|a| a == *s))
                    .map(|s| (*s).to_owned())
                    .collect(),
            );
            totals.devices = Some(count(self.devices_of(request, &account.name)?.len()));
        }
        if may("saves") {
            totals.saves = Some(count(self.count_saves(request, &account.name)?));
        }
        if may("app_backups") {
            totals.app_backups = Some(count(self.count_app_backups(request, &account.name)?));
        }
        if may("requests") {
            totals.requests = Some(count(self.count_requests(request, &account.name)?));
        }
        if may("telemetry") {
            totals.telemetry = Some(count(self.count_telemetry(request, &account.name)?));
        }
        let mut views = None;
        if may("messages") {
            let found = self.message_totals(request, &account.name)?;
            totals.messages = Some(found.messages);
            totals.unread = Some(found.unread);
            totals.unread_quiet = found.quiet;
            views = self.shares_views(request, &account.name)?;
        }
        json_reply(
            request,
            200,
            &AccountDetails {
                schema: SCHEMA,
                name: account.name.clone(),
                state: caller.state.word().to_owned(),
                created: account.created.map(format_rfc3339),
                scopes,
                device: Self::own_device(caller, &account, device),
                totals,
                views,
                ..AccountDetails::default()
            },
        )
    }

    /// `PATCH <base>/v1/account`: `views`, whether the account says which messages
    /// it saw (SPEC.md § 5.9), which it alone sets (L-5.9-53).
    pub(super) fn handle_account_update(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        query(request)?;
        let change: AccountUpdate = typed_document(request, "A change is {schema, views}.")?;
        self.share_views(request, Self::owner_of(caller)?, change.views)?;
        self.handle_account(request, caller)
    }

    /// `GET <base>/v1/account/devices`: the account's own, and no other's (L-5.8-3).
    pub(super) fn handle_account_devices(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let (account, _) = self.me(request, caller)?;
        let docs: Vec<AccountDevice> = self
            .devices_of(request, &account.name)?
            .into_iter()
            .map(|d| Self::own_device(caller, &account, d))
            .collect();
        let (items, total, next) = self.admin_page(
            request,
            &docs,
            |d| {
                // The last paired first.
                let created = parse_rfc3339(&d.created).unwrap_or(0);
                vec![Key::Int(-created), Key::Text(d.id.clone())]
            },
            &scope(&serde_json::json!(["account-devices", account.name])),
        )?;
        json_reply(
            request,
            200,
            &AccountDevices {
                schema: SCHEMA,
                items,
                total: Some(total),
                next,
                extra: Map::new(),
            },
        )
    }

    /// `PATCH <base>/v1/account/devices/current`: the calling device's name, its app, or both (L-5.8-5).
    pub(super) fn handle_account_device_update(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        query(request)?;
        let change: AccountDeviceUpdate =
            typed_document(request, "A change is {schema, device?, app?}.")?;
        let device = change.device.as_deref().map(device_name).transpose()?;
        let app = change.app.as_ref().map(client_app).transpose()?;
        if device.is_none() && app.is_none() {
            return Err(Problem::bad_request(
                "Give device (the device's new name), app, or both.",
            ));
        }
        let (account, before) = self.me(request, caller)?;
        let after = self
            .pairing_gate()?
            .auth
            .tokens
            .update_device(&before.id, device.as_deref(), app.as_ref())
            .map_err(|e| self.store_error(request, &e))?
            .ok_or_else(gone)?;
        let mut doc = Self::own_device(caller, &account, after);
        doc.schema = Some(SCHEMA);
        json_reply(request, 200, &doc)
    }

    /// `DELETE <base>/v1/account/devices/current`: revokes the caller's own token
    /// (L-5.8-6), a frozen account's too (L-5.8-7); nothing else goes.
    pub(super) fn handle_sign_out(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        query(request)?;
        let id = caller.device_id.as_deref().unwrap_or("");
        // A suspended device leaves its key behind, so that pairing again does not lift the
        // suspension (L-5.11-11).
        let tokens = &self.pairing_gate()?.auth.tokens;
        let failed = |e| self.store_error(request, &e);
        let devices = tokens.list().map_err(failed)?;
        if let Some((_, record)) = devices
            .iter()
            .find(|(_, r)| r.id == id && r.suspended_at(self.now()))
        {
            tokens.hold(record, self.now()).map_err(failed)?;
        }
        self.revoke_device(id)?;
        Ok(no_content(request))
    }

    /// `GET` and `DELETE <base>/v1/account/activity` (L-5.8-13, L-5.8-14).
    pub(super) fn handle_account_activity(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let user = Self::owner_of(caller)?;
        if request.method == "DELETE" {
            query(request)?;
            self.forget_activity(request, user)?;
            return Ok(no_content(request));
        }
        let mut found = self.activity_of(request, user)?;
        if let Some(cap) = &caller.rating_cap {
            let hider = self.hider(request, caller)?;
            let entries = if self.lib.offers("homebrew") {
                self.lib.homebrew(&[]).map_err(|e| self.fail(request, e))?
            } else {
                Vec::new()
            };
            found.retain(|item| {
                let platform = item.platform.as_deref().unwrap_or("");
                let title = item
                    .title_id
                    .as_deref()
                    .is_some_and(|id| hider.hides(platform, id));
                let homebrew = item.homebrew.as_deref().is_some_and(|id| {
                    let ratings = entries
                        .iter()
                        .find(|e| e.platform == platform && e.id == id)
                        .and_then(|e| e.ratings.as_deref());
                    hidden_by_cap(ratings.unwrap_or(&[]), Some(cap))
                });
                !title && !homebrew
            });
        }
        let (items, total, next) = self.admin_page(
            request,
            &found,
            |i| vec![Key::Int(-i.seq)],
            &scope(&serde_json::json!(["account-activity", user])),
        )?;
        json_reply(
            request,
            200,
            &AccountActivity {
                schema: SCHEMA,
                items: items
                    .iter()
                    .map(super::activity::StoredActivity::doc)
                    .collect(),
                total: Some(total),
                next,
                extra: Map::new(),
            },
        )
    }

    /// What `caller` may do with `family` (SPEC.md § 5.1, § 5.8): as
    /// [`Server::allow`] says of its scope, but for the routes of one's own
    /// account that ask for a token alone, and the sign-out, which a frozen
    /// account's device may do too.
    pub(super) fn permit(caller: &Caller, family: &str) -> Result<(), Problem> {
        match family {
            "events" => Self::allow_events(caller),
            // Who may see a message with it (L-5.9-37).
            "messages.image"
                if caller.state != State::Frozen && caller.scopes.iter().any(|s| s == "admin") =>
            {
                Self::allow(caller, "admin")
            }
            "messages.image" => Self::allow(caller, "messages"),
            "account" | "sign_out" => match caller.state {
                State::Active => Ok(()),
                State::Frozen if family == "sign_out" => Ok(()),
                // The scope `account` gives the 401 or the 403 of the state.
                _ => Self::allow(caller, "account"),
            },
            other => Self::allow(caller, super::families::scope_of(other)),
        }
    }

    /// As [`Server::permit`], on this server: the rankings are for the accounts,
    /// even where the library is public (L-5.10-55).
    pub(super) fn admit(&self, caller: &Caller, family: &str) -> Result<(), Problem> {
        if family == "sections" && caller.state == State::Anonymous && !self.curates() {
            return Err(Problem::unauthorized(
                "This asks for a token: pair this device first.",
                false,
            ));
        }
        Self::permit(caller, family)?;
        if family == "offline" && caller.key.is_none() {
            return Err(needs_a_key());
        }
        // L-28-2
        if family == "groups" && caller.key.is_none() {
            return Err(Problem::new(
                403,
                "forbidden",
                "A group is for a device whose token is bound to its key.",
            ));
        }
        Ok(())
    }
}
