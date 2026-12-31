//! One's own account (SPEC.md § 5.8): who this device is signed in as, its
//! sign-out, the account's devices, and what the server remembers of their
//! activity.

use super::admin::json;
use super::{AdminList, Call, Client, Error, Result, SCHEMA, Transport, document};
use crate::generated::models::{
    AccountActivity, AccountDetails, AccountDevice, AccountDeviceUpdate, AccountDevices,
    AccountUpdate, ActivityItem, ClientApp,
};
use crate::limits::NAME;
use crate::problem::ProblemKind;

/// The kinds of activity this version knows (SPEC.md § 5.8): a client skips the others (L-5.8-10).
pub const ACTIVITY_KINDS: [&str; 5] = ["signed_in", "signed_out", "download", "save", "request"];

/// A device's name, or what a client says of itself: not blank, 512 bytes at
/// most, no control character (L-5.8-5).
pub(super) fn check_name_text(text: &str, field: &str) -> Result<()> {
    if text.trim().is_empty() || text.len() > NAME || text.chars().any(char::is_control) {
        return Err(Error::field(
            "a name of 512 bytes at most, without control characters",
            field,
        ));
    }
    Ok(())
}

pub(super) fn check_app(app: &ClientApp) -> Result<()> {
    check_name_text(&app.name, "app.name")?;
    check_name_text(&app.version, "app.version")
}

impl<T: Transport> Client<T> {
    /// The account this device is of, and the device itself: for any active
    /// token, with the counts and the scopes its scopes let it read.
    ///
    /// # Errors
    ///
    /// Any error of the exchange; a `401` says that the access was removed
    /// elsewhere or expired: offer to pair again.
    pub fn account(&mut self) -> Result<AccountDetails> {
        let reply = self.send(&Call::get("account", "/account"))?;
        document(&reply.body, "account")
    }

    /// Says whether the account agrees to tell which messages it saw (`views` in
    /// [`account`](Self::account), `false` at first). Ask its user as for
    /// telemetry, naming it, and take no other agreement for it (L-5.9-54,
    /// L-5.9-55). `false` erases what the server kept.
    ///
    /// # Errors
    ///
    /// `403` for `true` on a server without `limits.message_views`, or any error
    /// of the exchange.
    pub fn share_views(&mut self, share: bool) -> Result<AccountDetails> {
        let change = AccountUpdate {
            schema: SCHEMA,
            views: share,
            ..AccountUpdate::default()
        };
        let mut call = Call::get("account", "/account");
        call.method = "PATCH";
        call.body = Some(json(&change)?);
        call.json_body = true;
        let reply = self.send(&call)?;
        document(&reply.body, "account")
    }

    /// A page of the account's devices, the last paired first (scope
    /// `account`); `current` is true on this one alone.
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn account_devices(&mut self, list: &AdminList) -> Result<AccountDevices> {
        let reply = self.send(&Self::admin_list("devices", "/account/devices", list))?;
        document(&reply.body, "devices")
    }

    /// Every device of the account, page by page.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, a cursor given twice, or too many pages.
    pub fn all_account_devices(&mut self, list: &AdminList) -> Result<Vec<AccountDevice>> {
        self.admin_pages("devices", list.clone(), Self::account_devices, |p| {
            (p.items, p.next)
        })
    }

    /// Renames this device (`device`), says which app it runs now (`app`), or
    /// both; its token stays.
    ///
    /// # Errors
    ///
    /// When neither is given or a text is not a name, or any error of the exchange.
    pub fn update_current_device(
        &mut self,
        device: Option<&str>,
        app: Option<&ClientApp>,
    ) -> Result<AccountDevice> {
        if device.is_none() && app.is_none() {
            return Err(Error::field(
                "give the device's new name, the app, or both",
                "device",
            ));
        }
        if let Some(name) = device {
            check_name_text(name, "device")?;
        }
        if let Some(app) = app {
            check_app(app)?;
        }
        let change = AccountDeviceUpdate {
            schema: SCHEMA,
            device: device.map(str::to_owned),
            app: app.cloned(),
            ..AccountDeviceUpdate::default()
        };
        let mut call = Call::get("device", "/account/devices/current");
        call.method = "PATCH";
        call.body = Some(json(&change)?);
        call.json_body = true;
        let reply = self.send(&call)?;
        document(&reply.body, "device")
    }

    /// Signs this device out: asks the server to revoke its token, whatever
    /// `features.account` says, then forgets the token and the key here,
    /// whatever the answer and even without one (L-5.8-8).
    ///
    /// True when no access is left on the server. False when one may still
    /// exist: tell the user so, and where to remove it (`about.account_url`,
    /// L-5.8-9). What the application stored of the token is its own to erase
    /// too. It keeps the device key, with the server's `uid`, address and
    /// pinned key: a later [`pair`](Self::pair) with that server is given the
    /// same one, so that a suspension is not lifted by pairing again
    /// (SPEC.md § 5.4).
    #[must_use = "false says that the access may still exist on the server"]
    pub fn sign_out(&mut self) -> bool {
        if self.holds(Some("account")).is_some() {
            // It may be over: the user asks, and the token is about to be forgotten.
            let _ = self.handshake();
        }
        let asked = self.admin_delete("sign-out", "/account/devices/current", Vec::new());
        self.token = None;
        self.key = None;
        match asked {
            Ok(()) => true,
            // The token was already dead. A 401 about the signature (a wrong clock) says nothing of it.
            Err(Error::Problem(problem)) => problem.kind == ProblemKind::Unauthorized,
            Err(_) => false,
        }
    }

    /// A page of what the account's devices did, the newest first (scope
    /// `account`), which the server keeps `limits.activity_days` days. Skip an
    /// item whose `kind` is not one of [`ACTIVITY_KINDS`] (L-5.8-10):
    /// [`all_account_activity`](Self::all_account_activity) does.
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn account_activity(&mut self, list: &AdminList) -> Result<AccountActivity> {
        let reply = self.send(&Self::admin_list("activity", "/account/activity", list))?;
        document(&reply.body, "activity")
    }

    /// Every item of the activity of a kind this version knows (L-5.8-10), page by page.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, a cursor given twice, or too many pages.
    pub fn all_account_activity(&mut self, list: &AdminList) -> Result<Vec<ActivityItem>> {
        self.admin_pages("activity", list.clone(), Self::account_activity, |p| {
            let mut items = p.items;
            items.retain(|i| ACTIVITY_KINDS.contains(&i.kind.as_str()));
            (items, p.next)
        })
    }

    /// Erases the account's activity, of every device, at once.
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn erase_activity(&mut self) -> Result<()> {
        self.admin_delete("activity", "/account/activity", Vec::new())
    }
}
