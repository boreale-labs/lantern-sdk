//! Accounts' administration and invitations (SPEC.md § 5.5, § 5.7): the
//! family `admin`, a small API for an admin app: accounts, devices, pairings
//! waiting and invitations, and the requests of every account (§ 11). Every
//! route needs the scope `admin`.

use std::collections::HashMap;
use std::error::Error as StdError;
use std::fmt;
use std::sync::{LazyLock, PoisonError};

use regex::Regex;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::auth::{AccountInfo, Caller, Gate, StoreError, Suspension, known_scope};
use super::families::Route;
use super::paging::{Key, SortKey, page_size, scope};
use super::pairing::{random, same, shown, slow_down, typed};
use super::respond::{json_reply, query};
use super::time::{format_rfc3339, parse_rfc3339};
use super::{Body, MemoryAccounts, Problem, Reply, Request, Server, arg, document};
use crate::documents::SCHEMA;
use crate::generated::models::{
    AdminDevice, AdminDevices, AdminPairing, AdminPairingDecision, AdminPairings, AdminUser,
    AdminUserCreate, AdminUserUpdate, AdminUsers, Invitation as InvitationDoc, InvitationCreate,
    Invitations, RatingCap, SCOPES, Suspension as SuspensionDoc,
};
use crate::limits::{NOTE, printable};
use crate::ratings::cap_problem;
use crate::signatures::{short_fingerprint, to_base64url};
use crate::transport::Headers;
use crate::vocabulary::{CODE_ALPHABET, pattern};

/// How many symbols an invitation's code has: 80 bits at least (SPEC.md § 5.5).
const CODE_SYMBOLS: usize = 16;
/// An invitation lives 30 days at most.
const INVITATION_DAYS: i64 = 30;
/// How many invitations can be redeemed at once.
const INVITATIONS_LIMIT: usize = 1000;

/// An account's name: 1 to 64 letters, digits, `.`, `_` and `-` (SPEC.md § 5.7).
static ACCOUNT_NAME: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[A-Za-z0-9._-]{1,64}$"));
/// The longest reason of a suspension, in bytes of UTF-8 (SPEC.md § 5.11).
const REASON_SIZE: usize = 512;
static LANGUAGE_TAG: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$"));
static TIME: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"));

/// An invitation lets a device pair without anyone signing in (SPEC.md § 5.5).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Invitation {
    /// Its id (`i_…`).
    pub id: String,
    /// The secret that redeems it: 16 symbols of the pairing alphabet, in groups of 4.
    pub code: String,
    /// The account the devices join.
    pub user: String,
    /// What they may do: some of the account's scopes.
    pub scopes: Vec<String>,
    /// When it stops, Unix seconds; 30 days ahead at most.
    pub expires: i64,
    /// How many devices may redeem it, 1 to 100.
    pub devices: u32,
    /// How many did.
    pub used: u32,
    /// The cap its devices carry (SPEC.md § 5.6).
    pub rating_cap: Option<RatingCap>,
    /// A note for people.
    pub note: Option<String>,
    /// When it was made, Unix seconds.
    pub created: i64,
}

impl Invitation {
    /// An invitation for one device that nobody redeemed: for an
    /// [`AccountAdmin`] of the application's own to build again what it kept, its
    /// other fields then set one by one. All of them count: a `rating_cap` left
    /// out gives its devices more than was meant.
    #[must_use]
    pub fn new(
        id: &str,
        code: &str,
        user: &str,
        scopes: Vec<String>,
        expires: i64,
        created: i64,
    ) -> Self {
        Self {
            id: id.to_owned(),
            code: code.to_owned(),
            user: user.to_owned(),
            scopes,
            expires,
            devices: 1,
            used: 0,
            rating_cap: None,
            note: None,
            created,
        }
    }

    /// Whether it can still pair a device at `now` (Unix seconds).
    #[must_use]
    pub fn redeemable(&self, now: i64) -> bool {
        self.used < self.devices && self.expires > now
    }
}

/// Why an administration of accounts refuses.
#[derive(Debug)]
#[non_exhaustive]
pub enum AdminError {
    /// The name is taken: the API says 409.
    Exists,
    /// The store will not delete the account (one its own configuration
    /// defines, a file it only reads): the API says 409.
    Kept,
    /// The store fails: the API says 500.
    Store(StoreError),
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exists => f.write_str("this account exists"),
            Self::Kept => f.write_str("this account is defined by the server's configuration"),
            Self::Store(error) => write!(f, "{error}"),
        }
    }
}

impl StdError for AdminError {}

impl From<StoreError> for AdminError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// What a store of accounts also implements to offer the family `admin`
/// (SPEC.md § 5.7) and invitations (§ 5.5): the accounts to list, make,
/// change and delete, and the invitations. [`MemoryAccounts`] implements it;
/// give it to [`Auth::with_admin`](super::Auth::with_admin). The server calls
/// it from several threads.
pub trait AccountAdmin: Send + Sync {
    /// The accounts, by name.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn users(&self) -> Result<Vec<AccountInfo>, StoreError>;

    /// Makes an account: [`AdminError::Exists`] for a name that is taken.
    ///
    /// # Errors
    ///
    /// As above, or when the store fails.
    fn create_user(&self, account: AccountInfo) -> Result<(), AdminError>;

    /// Freezes or thaws an account (when `frozen` is given) and gives it
    /// `scopes` (when given); `None` for an unknown name.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn update_user(
        &self,
        name: &str,
        frozen: Option<bool>,
        scopes: Option<Vec<String>>,
    ) -> Result<Option<AccountInfo>, StoreError>;
    /// Freezes the account `name` and says why (SPEC.md § 5.11), its scopes changed too when
    /// given, in one step; `None` when there is no such account. A store that keeps it also
    /// erases it on every [`update_user`](Self::update_user) that gives `frozen` (L-5.11-13).
    /// By default the store keeps none: one that says nothing is a plain freeze, another is
    /// refused (400) and changes nothing.
    ///
    /// # Errors
    ///
    /// When the store fails, or keeps no suspension.
    fn suspend_user(
        &self,
        name: &str,
        scopes: Option<Vec<String>>,
        suspension: &Suspension,
    ) -> Result<Option<AccountInfo>, StoreError> {
        if *suspension == Suspension::new() {
            return self.update_user(name, Some(true), scopes);
        }
        Err(Box::new(Problem::bad_request(
            "This server's accounts keep no suspension: freeze the account without one.",
        )))
    }

    /// Deletes the account; false for an unknown name,
    /// [`AdminError::Kept`] for one the store will not delete. Its devices,
    /// invitations, backups and requests are the server's to erase.
    ///
    /// # Errors
    ///
    /// As above, or when the store fails.
    fn delete_user(&self, name: &str) -> Result<bool, AdminError>;

    /// Every invitation kept, redeemable or not.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn invitations(&self) -> Result<Vec<Invitation>, StoreError>;

    /// Keeps an invitation, whose id and code the server made.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn create_invitation(&self, invitation: Invitation) -> Result<(), StoreError>;

    /// Revokes an invitation: its code then gives 410; false for an unknown id.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn revoke_invitation(&self, id: &str) -> Result<bool, StoreError>;

    /// Counts a device against the invitation of `code` (as the server typed
    /// it: upper case, without spaces or dashes) at once, even when devices
    /// redeem it together (L-5.5-2), and gives it; `None` when it is
    /// unknown, expired, revoked or used up at `now`.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn redeem(&self, code: &str, now: i64) -> Result<Option<Invitation>, StoreError>;
}

impl AccountAdmin for MemoryAccounts {
    fn users(&self) -> Result<Vec<AccountInfo>, StoreError> {
        Ok(self
            .table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect())
    }

    fn create_user(&self, account: AccountInfo) -> Result<(), AdminError> {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if table.contains_key(&account.name) {
            return Err(AdminError::Exists);
        }
        table.insert(account.name.clone(), account);
        Ok(())
    }

    fn update_user(
        &self,
        name: &str,
        frozen: Option<bool>,
        scopes: Option<Vec<String>>,
    ) -> Result<Option<AccountInfo>, StoreError> {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(table.get_mut(name).map(|account| {
            if let Some(frozen) = frozen {
                account.frozen = frozen;
                account.suspension = None;
            }
            if let Some(scopes) = scopes {
                account.scopes = scopes;
            }
            account.clone()
        }))
    }

    fn suspend_user(
        &self,
        name: &str,
        scopes: Option<Vec<String>>,
        suspension: &Suspension,
    ) -> Result<Option<AccountInfo>, StoreError> {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(table.get_mut(name).map(|account| {
            account.frozen = true;
            account.suspension = Some(suspension.clone());
            if let Some(scopes) = scopes {
                account.scopes = scopes;
            }
            account.clone()
        }))
    }

    fn delete_user(&self, name: &str) -> Result<bool, AdminError> {
        Ok(self
            .table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name)
            .is_some())
    }

    fn invitations(&self) -> Result<Vec<Invitation>, StoreError> {
        Ok(self
            .invitations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect())
    }

    fn create_invitation(&self, invitation: Invitation) -> Result<(), StoreError> {
        self.invitations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(invitation.id.clone(), invitation);
        Ok(())
    }

    fn revoke_invitation(&self, id: &str) -> Result<bool, StoreError> {
        Ok(self
            .invitations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id)
            .is_some())
    }

    fn redeem(&self, code: &str, now: i64) -> Result<Option<Invitation>, StoreError> {
        let known = |name: &str| {
            self.table
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(name)
        };
        let mut invitations = self
            .invitations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Every code is compared, in time that tells nothing of which matched.
        let mut found: Option<&mut Invitation> = None;
        for invitation in invitations.values_mut() {
            if same(&typed(&invitation.code), code) {
                found = Some(invitation);
            }
        }
        Ok(found
            .filter(|i| i.redeemable(now) && known(&i.user))
            .map(|i| {
                i.used += 1;
                i.clone()
            }))
    }
}

/// What redeeming an invitation gives the pairing it approves.
pub(super) struct Redeemed {
    pub(super) account: String,
    pub(super) scopes: Vec<String>,
    pub(super) rating_cap: Option<RatingCap>,
    pub(super) invitation: String,
}

fn conflict(detail: &str) -> Problem {
    Problem::new(409, "conflict", detail)
}

/// The scopes a document names: some of the specification's, each once, in its order.
fn scopes_of(values: &[String], what: &str) -> Result<Vec<String>, Problem> {
    let mut seen: Vec<&str> = Vec::new();
    for value in values {
        if !known_scope(value) || seen.contains(&value.as_str()) {
            return Err(Problem::bad_request(&format!(
                "{what} is a list of scopes, each once: {}.",
                SCOPES.join(", ")
            )));
        }
        seen.push(value);
    }
    Ok(SCOPES
        .iter()
        .filter(|s| seen.contains(s))
        .map(|s| (*s).to_owned())
        .collect())
}

fn cap_checked(cap: Option<&RatingCap>) -> Result<(), Problem> {
    match cap.and_then(cap_problem) {
        Some(why) => Err(Problem::bad_request(&format!("{why} (SPEC.md § 5.6)."))),
        None => Ok(()),
    }
}

/// A request's JSON document as a typed one; 400 with `shape` when it is not.
pub(super) fn typed_document<T: DeserializeOwned>(
    request: &Request,
    shape: &str,
) -> Result<T, Problem> {
    let raw = document(request)?;
    serde_json::from_value(Value::Object(raw)).map_err(|_| Problem::bad_request(shape))
}

pub(super) fn no_content(request: &Request) -> Reply {
    let mut headers = Headers::new();
    super::respond::set_caching(&mut headers, request);
    Reply {
        status: 204,
        headers,
        body: Body::Empty,
    }
}

/// `suspension` as the wire says it: what the operator wrote for the one suspended to read.
pub(super) fn said_suspension(of: &str, kept: &Suspension) -> SuspensionDoc {
    let mut said = SuspensionDoc::default();
    of.clone_into(&mut said.of);
    said.reason.clone_from(&kept.reason);
    said.language.clone_from(&kept.language);
    said.until = kept.until.map(format_rfc3339);
    said
}

/// The `suspension` an administrator gives with `state: frozen`; 400 on another form
/// (L-5.11-3).
fn suspension_given(value: &Value, now: i64) -> Result<Suspension, Problem> {
    let Some(given) = value.as_object() else {
        return Err(Problem::bad_request(
            "suspension is an object (SPEC.md § 5.11).",
        ));
    };
    // A member that is `null` is read as absent.
    let member = |name: &str| given.get(name).filter(|v| !v.is_null());
    let mut suspension = Suspension::new();
    if let Some(value) = member("reason") {
        let reason = value.as_str().filter(|r| {
            !r.trim().is_empty()
                && r.len() <= REASON_SIZE
                && !r.chars().any(|c| c != '\n' && c.is_control())
        });
        suspension.reason = Some(
            reason
                .ok_or_else(|| {
                    Problem::bad_request(
                        "reason is a text of 1 to 512 bytes, a line feed its only control character.",
                    )
                })?
                .to_owned(),
        );
    }
    if let Some(value) = member("language") {
        let tag = value
            .as_str()
            .filter(|t| t.len() <= 35 && LANGUAGE_TAG.is_match(t));
        let tag = tag.ok_or_else(|| Problem::bad_request("language is a language tag."))?;
        suspension.language = Some(tag.to_owned());
    }
    if let Some(value) = member("until") {
        let until = value
            .as_str()
            .filter(|t| TIME.is_match(t))
            .and_then(parse_rfc3339)
            .filter(|until| *until > now);
        suspension.until = Some(until.ok_or_else(|| {
            Problem::bad_request("until is a time to come, as 2026-12-07T00:00:00Z.")
        })?);
    }
    if let Some(value) = member("messages") {
        suspension.messages = value
            .as_bool()
            .ok_or_else(|| Problem::bad_request("messages is true or false."))?;
    }
    Ok(suspension)
}

impl Server {
    /// The routes of the family `admin`.
    pub(super) fn admin_routes(rest: &[&str]) -> Vec<Route> {
        let route =
            |family, methods, handler: super::Handler| -> Route { (family, methods, handler) };
        match rest {
            ["users"] => vec![route("admin", &["GET", "HEAD", "POST"], |s, r, c, _| {
                s.handle_admin_users(r, c)
            })],
            ["users", name] if !name.is_empty() => {
                vec![route("admin", &["PATCH", "DELETE"], |s, r, c, a| {
                    s.handle_admin_user(r, c, arg(a, 2))
                })]
            }
            ["devices"] => vec![route("admin", &["GET", "HEAD"], |s, r, _, _| {
                s.handle_admin_devices(r)
            })],
            ["devices", id] if !id.is_empty() => vec![route("admin", &["DELETE"], |s, r, _, a| {
                s.handle_admin_device(r, arg(a, 2))
            })],
            ["pairings"] => vec![route("admin", &["GET", "HEAD"], |s, r, _, _| {
                s.handle_admin_pairings(r)
            })],
            ["pairings", id] if !id.is_empty() => {
                vec![route("admin", &["POST"], |s, r, c, a| {
                    s.handle_admin_pairing(r, c, arg(a, 2))
                })]
            }
            ["invitations"] => vec![route("admin", &["GET", "HEAD", "POST"], |s, r, _, _| {
                s.handle_admin_invitations(r)
            })],
            ["invitations", id] if !id.is_empty() => {
                vec![route("admin", &["DELETE"], |s, r, _, a| {
                    s.handle_admin_invitation(r, arg(a, 2))
                })]
            }
            ["messages"] => vec![route(
                "admin.messages",
                &["GET", "HEAD", "POST"],
                |s, r, c, _| s.handle_admin_messages(r, c),
            )],
            ["messages", "images", sha256] if !sha256.is_empty() => {
                vec![route("admin.messages.image", &["PUT"], |s, r, _, a| {
                    s.handle_admin_message_image(r, arg(a, 3))
                })]
            }
            ["messages", id, "recipients"] if !id.is_empty() => {
                vec![route("admin.messages", &["GET", "HEAD"], |s, r, _, a| {
                    s.handle_admin_message_recipients(r, arg(a, 2))
                })]
            }
            ["requests"] => vec![route("admin.requests", &["GET", "HEAD"], |s, r, _, _| {
                s.handle_admin_requests(r)
            })],
            ["requests", id] if !id.is_empty() => {
                vec![route("admin.requests", &["POST"], |s, r, _, a| {
                    s.handle_admin_request(r, arg(a, 2))
                })]
            }
            _ => Vec::new(),
        }
    }

    fn admin_of(gate: &Gate) -> Result<&dyn AccountAdmin, Problem> {
        gate.auth
            .admin
            .as_deref()
            .ok_or_else(|| Problem::not_found("This server does not offer it."))
    }

    /// What an administration of accounts failed with, when it is not a refusal.
    fn admin_failed(&self, request: &Request, error: &AdminError) -> Problem {
        match error {
            AdminError::Store(error) => self.store_error(request, error),
            other => self.failed(request, &other.to_string()),
        }
    }

    /// How many devices each account has.
    fn devices_by_account(
        &self,
        request: &Request,
        gate: &Gate,
    ) -> Result<HashMap<String, usize>, Problem> {
        let mut out = HashMap::new();
        let all = gate.auth.tokens.list();
        for (_, record) in all.map_err(|e| self.store_error(request, &e))? {
            *out.entry(record.account).or_insert(0) += 1;
        }
        Ok(out)
    }

    /// A page of a list of the administration (SPEC.md § 5.7, § 6.2): the
    /// items, `total` and `next`.
    pub(super) fn admin_page<T: Clone>(
        &self,
        request: &Request,
        items: &[T],
        key: impl Fn(&T) -> SortKey,
        scope_id: &str,
    ) -> Result<(Vec<T>, i64, Option<String>), Problem> {
        let q = query(request)?;
        let size = page_size(
            q.get("page_size").map(String::as_str),
            self.size,
            self.limit,
        )?;
        let page = self.cursors.paginate(
            items,
            key,
            size,
            q.get("cursor").map(String::as_str),
            scope_id,
        )?;
        Ok((
            page.items,
            i64::try_from(page.total).unwrap_or(i64::MAX),
            page.next,
        ))
    }

    fn user_doc(&self, devices: &HashMap<String, usize>, account: &AccountInfo) -> AdminUser {
        let devices = devices.get(&account.name).copied().unwrap_or(0);
        let now = self.now();
        // While suspended (L-5.11-1), with what the one suspended is not told.
        let suspension = account.frozen_at(now).then(|| {
            let kept = account.suspension.clone().unwrap_or_default();
            let mut said = said_suspension("account", &kept);
            said.extra
                .insert("messages".to_owned(), Value::from(kept.messages));
            said
        });
        AdminUser {
            schema: None,
            name: account.name.clone(),
            state: if account.frozen_at(now) {
                "frozen"
            } else {
                "active"
            }
            .to_owned(),
            scopes: account.scopes.clone(),
            devices: Some(i64::try_from(devices).unwrap_or(i64::MAX)),
            created: account.created.map(format_rfc3339),
            suspension,
            extra: Map::new(),
        }
    }

    // Accounts.

    /// `GET` and `POST <base>/v1/admin/users` (SPEC.md § 5.7).
    fn handle_admin_users(&self, request: &Request, _caller: &Caller) -> Result<Reply, Problem> {
        let gate = self.pairing_gate()?;
        let admin = Self::admin_of(gate)?;
        if request.method == "POST" {
            return self.create_user(request, gate, admin);
        }
        let users = admin.users().map_err(|e| self.store_error(request, &e))?;
        let devices = self.devices_by_account(request, gate)?;
        let docs: Vec<AdminUser> = users.iter().map(|u| self.user_doc(&devices, u)).collect();
        let (items, total, next) = self.admin_page(
            request,
            &docs,
            |u| vec![Key::Text(u.name.clone())],
            &scope(&serde_json::json!(["admin-users"])),
        )?;
        json_reply(
            request,
            200,
            &AdminUsers {
                schema: Some(SCHEMA),
                items,
                total: Some(total),
                next,
                extra: Map::new(),
            },
        )
    }

    fn create_user(
        &self,
        request: &Request,
        gate: &Gate,
        admin: &dyn AccountAdmin,
    ) -> Result<Reply, Problem> {
        query(request)?;
        let raw = document(request)?;
        if raw.contains_key("password") {
            return Err(Problem::bad_request(
                "An account made here has no password (SPEC.md § 5.7).",
            ));
        }
        let body: AdminUserCreate = serde_json::from_value(Value::Object(raw))
            .map_err(|_| Problem::bad_request("An account is {schema, name, scopes, state?}."))?;
        let state = body.state.as_deref().unwrap_or("active");
        if !ACCOUNT_NAME.is_match(&body.name) || !matches!(state, "active" | "frozen") {
            return Err(Problem::bad_request(
                "name is 1 to 64 letters, digits, '.', '_' and '-'; state is active or frozen.",
            ));
        }
        let scopes = scopes_of(&body.scopes, "scopes")?;
        let mut account = AccountInfo::new(&body.name, &[]);
        account.scopes = scopes;
        account.frozen = state == "frozen";
        account.created = Some(self.now());
        match admin.create_user(account.clone()) {
            Ok(()) => {}
            Err(AdminError::Exists) => return Err(conflict("An account of this name exists.")),
            Err(error) => return Err(self.admin_failed(request, &error)),
        }
        let mut doc = self.user_doc(&self.devices_by_account(request, gate)?, &account);
        doc.schema = Some(SCHEMA);
        json_reply(request, 201, &doc)
    }

    /// `PATCH` and `DELETE <base>/v1/admin/users/{name}` (SPEC.md § 5.7).
    fn handle_admin_user(
        &self,
        request: &Request,
        caller: &Caller,
        name: &str,
    ) -> Result<Reply, Problem> {
        let gate = self.pairing_gate()?;
        let admin = Self::admin_of(gate)?;
        if request.method == "DELETE" {
            return self.delete_user_route(request, caller, gate, name);
        }
        query(request)?;
        let raw = document(request)?;
        let given = raw.get("suspension").cloned();
        let body: AdminUserUpdate = serde_json::from_value(Value::Object(raw))
            .map_err(|_| Problem::bad_request("A change is {schema, state?, scopes?}."))?;
        if body.state.is_none() && body.scopes.is_none() {
            return Err(Problem::bad_request(
                "Give state (active or frozen), scopes, or both.",
            ));
        }
        let frozen = match body.state.as_deref() {
            None => None,
            Some("active") => Some(false),
            Some("frozen") => Some(true),
            Some(_) => return Err(Problem::bad_request("state is active or frozen.")),
        };
        let scopes = body
            .scopes
            .as_deref()
            .map(|s| scopes_of(s, "scopes"))
            .transpose()?;
        let suspension = match given {
            None => None,
            Some(_) if frozen != Some(true) => {
                return Err(Problem::bad_request(
                    "suspension comes with state: frozen (SPEC.md § 5.11).",
                ));
            }
            Some(value) => Some(suspension_given(&value, self.now())?),
        };
        let account = match &suspension {
            None => admin.update_user(name, frozen, scopes),
            Some(suspension) => admin.suspend_user(name, scopes, suspension),
        };
        let account = account
            .map_err(|e| self.store_error(request, &e))?
            .ok_or_else(|| Problem::not_found("No such account."))?;
        self.wake_streams(); // those of an account frozen end now
        let mut doc = self.user_doc(&self.devices_by_account(request, gate)?, &account);
        doc.schema = Some(SCHEMA);
        json_reply(request, 200, &doc)
    }

    /// `DELETE <base>/v1/admin/users/{name}?confirm=<name>` (SPEC.md § 5.7):
    /// the account, its devices, invitations, pairings waiting, save and app
    /// backups and requests go at once (L-5.7-7).
    fn delete_user_route(
        &self,
        request: &Request,
        caller: &Caller,
        gate: &Gate,
        name: &str,
    ) -> Result<Reply, Problem> {
        let q = query(request)?;
        if gate
            .auth
            .accounts
            .account(name)
            .map_err(|e| self.store_error(request, &e))?
            .is_none()
        {
            return Err(Problem::not_found("No such account."));
        }
        if q.get("confirm").map(String::as_str) != Some(name) {
            return Err(Problem::bad_request(
                "confirm repeats the account's name: ?confirm=<name> (SPEC.md § 5.7).",
            ));
        }
        if caller.name.as_deref() == Some(name) {
            return Err(conflict("An admin does not delete the account they use."));
        }
        self.delete_account_checked(request, name)?;
        Ok(no_content(request))
    }

    /// Deletes an account and what is kept for it (SPEC.md § 5.7, L-5.7-7): its
    /// devices, invitations, pairings approved and not yet collected, save and
    /// app backups, requests, sync data, activity, messages, telemetry, groups and
    /// events. For an application's own pages; the
    /// administration API's `DELETE` does the same after its checks.
    ///
    /// # Errors
    ///
    /// [`Problem`] 404 for an unknown account, 409 for one the store will not
    /// delete or when this server has no administration of accounts.
    pub fn delete_account(&self, name: &str) -> Result<(), Problem> {
        self.delete_account_checked(&Request::internal(), name)
    }

    fn delete_account_checked(&self, request: &Request, name: &str) -> Result<(), Problem> {
        let gate = self.pairing_gate()?;
        let Some(admin) = gate.auth.admin.as_deref() else {
            return Err(conflict("This server's accounts cannot be deleted here."));
        };
        match admin.delete_user(name) {
            Ok(true) => {}
            Ok(false) => return Err(Problem::not_found("No such account.")),
            Err(AdminError::Kept) => {
                return Err(conflict(
                    "This account is defined by the server's configuration: it is not deleted here.",
                ));
            }
            Err(error) => return Err(self.admin_failed(request, &error)),
        }
        // A request that had read its token may still write for it.
        self.underway.settle();
        // Each of them, even when one fails: an account made again under the name finds nothing.
        let erased = [
            self.forget_invitations(request, admin, name),
            self.forget_tokens(request, gate, name),
            self.revoke_pairing_tokens_of(name),
            self.forget_saves(request, name),
            self.forget_app_backups(request, name),
            self.forget_requests(request, name),
            self.forget_sync(request, name),
            self.forget_activity(request, name),
            self.forget_messages(request, name),
            self.forget_telemetry(request, name),
            self.forget_offline(request, name),
            self.forget_groups(request, name),
            self.forget_events(request, name), // after what may still tell of the account
        ];
        self.wake_streams();
        erased.into_iter().collect()
    }

    fn forget_invitations(
        &self,
        request: &Request,
        admin: &dyn AccountAdmin,
        name: &str,
    ) -> Result<(), Problem> {
        let failed = |e: StoreError| self.store_error(request, &e);
        for invitation in admin.invitations().map_err(failed)? {
            if invitation.user == name {
                admin.revoke_invitation(&invitation.id).map_err(failed)?;
            }
        }
        Ok(())
    }

    fn forget_tokens(&self, request: &Request, gate: &Gate, name: &str) -> Result<(), Problem> {
        let failed = |e: StoreError| self.store_error(request, &e);
        for (hash, record) in gate.auth.tokens.list().map_err(failed)? {
            if record.account == name {
                gate.auth.tokens.revoke(&hash).map_err(failed)?;
            }
        }
        // And the keys held for it (SPEC.md § 5.11).
        for hold in gate.auth.tokens.holds().map_err(failed)? {
            if hold.account == name {
                gate.auth.tokens.release_hold(&hold.id).map_err(failed)?;
            }
        }
        Ok(())
    }

    // Devices.

    /// `GET <base>/v1/admin/devices?user=`.
    fn handle_admin_devices(&self, request: &Request) -> Result<Reply, Problem> {
        let gate = self.pairing_gate()?;
        let q = query(request)?;
        let user = q.get("user").map(String::as_str);
        if user.is_some_and(|u| !ACCOUNT_NAME.is_match(u)) {
            return Err(Problem::bad_request("user is an account's name."));
        }
        let docs: Vec<AdminDevice> = gate
            .auth
            .tokens
            .list()
            .map_err(|e| self.store_error(request, &e))?
            .into_iter()
            .filter(|(_, r)| user.is_none_or(|u| r.account == u))
            .map(|(_, r)| AdminDevice {
                id: r.id,
                user: r.account,
                device: r.device,
                scopes: r.scopes,
                created: format_rfc3339(r.created),
                expires: r.expires.map(format_rfc3339),
                bound: r.key.is_some(),
                key: r.key.as_deref().map(short_fingerprint),
                rating_cap: r.rating_cap,
                invitation: r.invitation,
                app: r.app,
                last_used: r.last_used.map(format_rfc3339),
                ..AdminDevice::default()
            })
            .collect();
        let (items, total, next) = self.admin_page(
            request,
            &docs,
            |d| {
                vec![
                    Key::Text(d.user.clone()),
                    Key::Text(d.created.clone()),
                    Key::Text(d.id.clone()),
                ]
            },
            &scope(&serde_json::json!(["admin-devices", user])),
        )?;
        json_reply(
            request,
            200,
            &AdminDevices {
                schema: Some(SCHEMA),
                items,
                total: Some(total),
                next,
                extra: Map::new(),
            },
        )
    }

    /// `DELETE <base>/v1/admin/devices/{id}`: the device's token stops working at once (L-5.7-3).
    fn handle_admin_device(&self, request: &Request, id: &str) -> Result<Reply, Problem> {
        query(request)?;
        if self.revoke_device(id)? {
            Ok(no_content(request))
        } else {
            Err(Problem::not_found("No such device."))
        }
    }

    // Pairings.

    /// `GET <base>/v1/admin/pairings`: the pairings waiting for approval.
    fn handle_admin_pairings(&self, request: &Request) -> Result<Reply, Problem> {
        let docs: Vec<AdminPairing> = self
            .pairings()
            .into_iter()
            .map(|p| AdminPairing {
                app: p.app,
                id: p.id,
                code: p.code,
                device: p.device,
                scopes: p.scopes,
                key: p.key_fingerprint,
                created: Some(format_rfc3339(p.created)),
                expires: format_rfc3339(p.expires),
                agreed: Some(p.agreed).filter(|agreed| !agreed.is_empty()),
                agreed_services: Some(p.agreed_services).filter(|agreed| !agreed.is_empty()),
                extra: Map::new(),
            })
            .collect();
        let (items, total, next) = self.admin_page(
            request,
            &docs,
            |p| {
                vec![
                    Key::Text(p.created.clone().unwrap_or_default()),
                    Key::Text(p.id.clone()),
                ]
            },
            &scope(&serde_json::json!(["admin-pairings"])),
        )?;
        json_reply(
            request,
            200,
            &AdminPairings {
                schema: Some(SCHEMA),
                items,
                total: Some(total),
                next,
                extra: Map::new(),
            },
        )
    }

    /// `POST <base>/v1/admin/pairings/{id}`: approve or refuse (SPEC.md § 5.7, L-5.7-4).
    fn handle_admin_pairing(
        &self,
        request: &Request,
        caller: &Caller,
        id: &str,
    ) -> Result<Reply, Problem> {
        let gate = self.pairing_gate()?;
        query(request)?;
        let body: AdminPairingDecision = typed_document(
            request,
            "A decision is {schema, decision, user?, scopes?, rating_cap?}.",
        )?;
        let waiting =
            || Problem::not_found("No such pairing waiting: approved, refused or expired.");
        match body.decision.as_str() {
            "refuse" => {
                if self.refuse_pairing(id) {
                    Ok(no_content(request))
                } else {
                    Err(waiting())
                }
            }
            "approve" => {
                let name = body
                    .user
                    .clone()
                    .or_else(|| caller.name.clone())
                    .unwrap_or_default();
                if gate
                    .auth
                    .accounts
                    .account(&name)
                    .map_err(|e| self.store_error(request, &e))?
                    .is_none()
                {
                    return Err(Problem::bad_request(&format!(
                        "No account named {}.",
                        crate::limits::clip(&name, 64)
                    )));
                }
                let scopes = body
                    .scopes
                    .as_deref()
                    .map(|s| scopes_of(s, "scopes"))
                    .transpose()?;
                cap_checked(body.rating_cap.as_ref())?;
                self.approve_pairing(id, &name, scopes.as_deref(), body.rating_cap)
                    .map_err(|problem| {
                        if problem.status == 404 && problem.detail.contains("pairing") {
                            waiting()
                        } else {
                            problem
                        }
                    })?;
                Ok(no_content(request))
            }
            _ => Err(Problem::bad_request("decision is approve or refuse.")),
        }
    }

    // Invitations.

    fn invitation_doc(
        request: &Request,
        gate: &Gate,
        invitation: &Invitation,
    ) -> Result<InvitationDoc, Problem> {
        let verify = format!("{}{}", Self::origin(request)?, gate.auth.pair_path);
        let mut link = format!("{verify}?invitation={}", invitation.code);
        if let Some(spki) = &gate.auth.spki {
            link.push_str("&spki=");
            link.push_str(&spki.to_ascii_lowercase());
        }
        Ok(InvitationDoc {
            schema: None,
            id: invitation.id.clone(),
            code: invitation.code.clone(),
            link,
            user: invitation.user.clone(),
            scopes: invitation.scopes.clone(),
            expires: format_rfc3339(invitation.expires),
            devices: i64::from(invitation.devices),
            used: i64::from(invitation.used),
            rating_cap: invitation.rating_cap.clone(),
            note: invitation.note.clone(),
            created: Some(format_rfc3339(invitation.created)),
            extra: Map::new(),
        })
    }

    /// `GET` and `POST <base>/v1/admin/invitations`.
    fn handle_admin_invitations(&self, request: &Request) -> Result<Reply, Problem> {
        let gate = self.pairing_gate()?;
        let admin = Self::admin_of(gate)?;
        if request.method == "POST" {
            return self.create_invitation(request, gate, admin);
        }
        let now = self.now();
        let docs = admin
            .invitations()
            .map_err(|e| self.store_error(request, &e))?
            .iter()
            .filter(|i| i.redeemable(now))
            .map(|i| Self::invitation_doc(request, gate, i))
            .collect::<Result<Vec<_>, _>>()?;
        let (items, total, next) = self.admin_page(
            request,
            &docs,
            |i| {
                vec![
                    Key::Text(i.created.clone().unwrap_or_default()),
                    Key::Text(i.id.clone()),
                ]
            },
            &scope(&serde_json::json!(["admin-invitations"])),
        )?;
        json_reply(
            request,
            200,
            &Invitations {
                schema: Some(SCHEMA),
                items,
                total: Some(total),
                next,
                extra: Map::new(),
            },
        )
    }

    fn create_invitation(
        &self,
        request: &Request,
        gate: &Gate,
        admin: &dyn AccountAdmin,
    ) -> Result<Reply, Problem> {
        query(request)?;
        let body: InvitationCreate = typed_document(
            request,
            "An invitation is {schema, user, scopes, expires, devices, rating_cap?, note?}.",
        )?;
        let account = gate
            .auth
            .accounts
            .account(&body.user)
            .map_err(|e| self.store_error(request, &e))?
            .ok_or_else(|| {
                Problem::bad_request("user is the account the devices join, which exists.")
            })?;
        let scopes = scopes_of(&body.scopes, "scopes")?;
        if scopes.is_empty() || scopes.iter().any(|s| !account.scopes.contains(s)) {
            return Err(Problem::bad_request(
                "scopes are some of the account's own (SPEC.md § 5.5).",
            ));
        }
        let now = self.now();
        let expires = parse_rfc3339(&body.expires)
            .filter(|t| *t > now && *t <= now + INVITATION_DAYS * 86_400)
            .ok_or_else(|| {
                Problem::bad_request(
                    "expires is an RFC 3339 time in the next 30 days (SPEC.md § 5.5).",
                )
            })?;
        let devices = u32::try_from(body.devices)
            .ok()
            .filter(|n| (1..=100).contains(n))
            .ok_or_else(|| {
                Problem::bad_request("devices is how many devices may redeem it, 1 to 100.")
            })?;
        if let Some(note) = &body.note
            && (printable(note, NOTE) != *note || note.contains('\n'))
        {
            return Err(Problem::bad_request(
                "note: 120 bytes at most, without control characters.",
            ));
        }
        cap_checked(body.rating_cap.as_ref())?;
        let open = admin
            .invitations()
            .map_err(|e| self.store_error(request, &e))?;
        if open.iter().filter(|i| i.redeemable(now)).count() >= INVITATIONS_LIMIT {
            return Err(slow_down(3600, "At most 1000 invitations at once."));
        }
        let code = loop {
            let code: String = random(gate.auth.entropy.as_ref(), CODE_SYMBOLS)
                .iter()
                .filter_map(|b| CODE_ALPHABET.as_bytes().get(usize::from(b & 31)))
                .map(|b| char::from(*b))
                .collect();
            if open.iter().all(|i| typed(&i.code) != code) {
                break shown(&code);
            }
        };
        let made = Invitation {
            id: format!("i_{}", to_base64url(&random(gate.auth.entropy.as_ref(), 9))),
            code,
            user: account.name,
            scopes,
            expires,
            devices,
            used: 0,
            rating_cap: body.rating_cap,
            note: body.note,
            created: now,
        };
        admin
            .create_invitation(made.clone())
            .map_err(|e| self.store_error(request, &e))?;
        let mut doc = Self::invitation_doc(request, gate, &made)?;
        doc.schema = Some(SCHEMA);
        json_reply(request, 201, &doc)
    }

    /// `DELETE <base>/v1/admin/invitations/{id}`: its code gives 410.
    fn handle_admin_invitation(&self, request: &Request, id: &str) -> Result<Reply, Problem> {
        let gate = self.pairing_gate()?;
        let admin = Self::admin_of(gate)?;
        query(request)?;
        if admin
            .revoke_invitation(id)
            .map_err(|e| self.store_error(request, &e))?
        {
            Ok(no_content(request))
        } else {
            Err(Problem::not_found("No such invitation."))
        }
    }

    /// Redeems the invitation of `code` for a device that asks for `asked`
    /// (SPEC.md § 5.5): its account, what it may do (what the device asked for
    /// that the invitation and the account hold), its cap and id; `None` for
    /// an invitation that is unknown, expired, revoked or used up.
    pub(super) fn redeem(
        &self,
        gate: &Gate,
        admin: &dyn AccountAdmin,
        code: &str,
        asked: &[String],
        now: i64,
    ) -> Result<Option<Redeemed>, Problem> {
        let request = Request::internal();
        let mut found: Option<Invitation> = None;
        for invitation in admin
            .invitations()
            .map_err(|e| self.store_error(&request, &e))?
        {
            if same(&typed(&invitation.code), code) && invitation.redeemable(now) {
                found = Some(invitation);
            }
        }
        let Some(invitation) = found else {
            return Ok(None);
        };
        let Some(account) = gate
            .auth
            .accounts
            .account(&invitation.user)
            .map_err(|e| self.store_error(&request, &e))?
        else {
            return Ok(None);
        };
        let scopes: Vec<String> = asked
            .iter()
            .filter(|s| invitation.scopes.contains(s) && account.scopes.contains(s))
            .cloned()
            .collect();
        if scopes.is_empty() {
            return Err(Problem::bad_request(
                "The invitation holds none of the scopes this device asks for.",
            ));
        }
        let Some(redeemed) = admin
            .redeem(code, now)
            .map_err(|e| self.store_error(&request, &e))?
        else {
            return Ok(None);
        };
        Ok(Some(Redeemed {
            account: redeemed.user,
            scopes,
            rating_cap: redeemed.rating_cap,
            invitation: redeemed.id,
        }))
    }
}
