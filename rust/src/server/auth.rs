//! Who calls (SPEC.md § 5.1, § 5.4): accounts, tokens kept as hashes, the
//! caller a request's `Authorization` and signature make, and what it may do.

use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::client::Entropy;
use crate::digest::{digest_sha256, sha256_hex};
use crate::generated::models::{ClientApp, RatingCap, SCOPES};
use crate::ratings::stricter_cap;
use crate::signatures::{
    NonceCache, RequestHeaders, SKEW, SKEW_RANGE, VerifyOptions, accept_signature, keyid,
    received_uri, verify_request,
};

use super::admin::AccountAdmin;
use super::{Problem, Request, Server};

/// What a store fails with: the server answers 500 `internal` after telling
/// [`Options::on_error`](super::Options::on_error), or the [`Problem`] it is
/// when it is one (a 503 for a while).
pub type StoreError = Box<dyn StdError + Send + Sync>;

/// An account: who it is, what it may do, whether it is frozen (SPEC.md § 4.2).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct AccountInfo {
    /// The account's name.
    pub name: String,
    /// The scopes it holds; a token never holds one the account does not (SPEC.md § 5.1).
    pub scopes: Vec<String>,
    /// A frozen account may do nothing but what a [`Suspension`] leaves it; its tokens are
    /// kept. Ask [`frozen_at`](Self::frozen_at) whether it is frozen now.
    pub frozen: bool,
    /// Why, and until when, with `frozen` (SPEC.md § 5.11).
    pub suspension: Option<Suspension>,
    /// When it was made, Unix seconds; `None` when the store does not know.
    pub created: Option<i64>,
    /// A cap that holds for every device of the account, whatever the cap its
    /// token carries: the stricter of the two applies (SPEC.md § 5.6).
    pub rating_cap: Option<RatingCap>,
}

impl AccountInfo {
    /// An account named `name` that holds `scopes`.
    #[must_use]
    pub fn new(name: &str, scopes: &[&str]) -> Self {
        Self {
            name: name.to_owned(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            frozen: false,
            suspension: None,
            created: None,
            rating_cap: None,
        }
    }

    /// Whether the account is suspended at `now` (Unix seconds): `frozen`, and its
    /// suspension not over (L-5.11-4).
    #[must_use]
    pub fn frozen_at(&self, now: i64) -> bool {
        lasting(self.frozen, self.suspension.as_ref(), now)
    }
}

/// Why an access is suspended and until when (SPEC.md § 5.11), as its account or its device
/// keeps it. The one suspended reads it: their handshake gives it, and `reason` is the
/// `detail` of their `account_frozen` errors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Suspension {
    /// What the person who runs the server wrote for the one suspended to read: never a
    /// private note (L-5.11-2). Plain text of 512 bytes at most, a line feed its only
    /// control character: the administration API refuses another, and an application that
    /// writes it itself holds to the same.
    pub reason: Option<String>,
    /// The language tag of `reason`.
    pub language: Option<String>,
    /// When it ends by itself, Unix seconds; `None` when somebody lifts it.
    pub until: Option<i64>,
    /// Whether the messages of the account stay open meanwhile (L-5.11-8); `true` by default.
    pub messages: bool,
}

impl Suspension {
    /// A suspension that says nothing, has no end and keeps the messages open.
    #[must_use]
    pub fn new() -> Self {
        Self {
            reason: None,
            language: None,
            until: None,
            messages: true,
        }
    }

    /// Whether its `until` has passed at `now` (Unix seconds): it is lifted then.
    #[must_use]
    pub fn over(&self, now: i64) -> bool {
        self.until.is_some_and(|until| until <= now)
    }
}

impl Default for Suspension {
    fn default() -> Self {
        Self::new()
    }
}

fn lasting(suspended: bool, suspension: Option<&Suspension>, now: i64) -> bool {
    suspended && !suspension.is_some_and(|s| s.over(now))
}

/// The time of the system, Unix seconds: for a store asked without one.
pub(super) fn system_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The accounts of a server, the application's to keep. The server only reads them.
pub trait Accounts: Send + Sync {
    /// The account `name`, or `None` when there is none (its tokens then
    /// give 401, as a revoked one does).
    ///
    /// # Errors
    ///
    /// When the store fails: the server then answers 500, not the 401 that
    /// would have the device forget its token.
    fn account(&self, name: &str) -> Result<Option<AccountInfo>, StoreError>;
}

/// Accounts in memory, for tests, demos and small servers.
#[derive(Debug, Default)]
pub struct MemoryAccounts {
    pub(super) table: Mutex<BTreeMap<String, AccountInfo>>,
    pub(super) invitations: Mutex<BTreeMap<String, super::admin::Invitation>>,
}

impl MemoryAccounts {
    /// No account yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `account`, or replaces the one of its name.
    pub fn insert(&self, account: AccountInfo) {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(account.name.clone(), account);
    }

    /// Freezes or thaws the account `name`, without a word of why; false when there is none.
    /// [`AccountAdmin::suspend_user`] says why.
    pub fn set_frozen(&self, name: &str, frozen: bool) -> bool {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        table
            .get_mut(name)
            .map(|a| {
                a.frozen = frozen;
                a.suspension = None;
            })
            .is_some()
    }

    /// Removes the account `name`; false when there is none.
    pub fn remove(&self, name: &str) -> bool {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name)
            .is_some()
    }
}

impl Accounts for MemoryAccounts {
    fn account(&self, name: &str) -> Result<Option<AccountInfo>, StoreError> {
        Ok(self
            .table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned())
    }
}

/// What a device's token stands for (SPEC.md § 5.1): kept under the token's
/// hash, never the token.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct TokenRecord {
    /// The device's id for the administration (`d_…`, SPEC.md § 5.7): made
    /// with the token, not derived from it, so that it tells nothing of it.
    pub id: String,
    /// The account it belongs to.
    pub account: String,
    /// The device's name, as it gave it at pairing.
    pub device: String,
    /// The scopes the user approved.
    pub scopes: Vec<String>,
    /// When it was issued, Unix seconds.
    pub created: i64,
    /// When it expires, Unix seconds; `None` for a token that does not.
    pub expires: Option<i64>,
    /// The device's public key (32 bytes) when the token is bound to it (SPEC.md § 5.4).
    pub key: Option<Vec<u8>>,
    /// The rating cap the token carries (SPEC.md § 5.6).
    pub rating_cap: Option<RatingCap>,
    /// The id of the invitation (SPEC.md § 5.5) its device paired with, if any.
    pub invitation: Option<String>,
    /// The client's name and version, as it says them (SPEC.md § 5.2): shown, trusted for nothing.
    pub app: Option<ClientApp>,
    /// When a request last came with the token, Unix seconds, to the minute (SPEC.md § 5.8).
    pub last_used: Option<i64>,
    /// The device alone is held back: it may do nothing, as one of a frozen
    /// account, and keeps its token. Ask [`suspended_at`](Self::suspended_at) whether it
    /// is now.
    pub suspended: bool,
    /// Why, and until when, with `suspended` (SPEC.md § 5.11).
    pub suspension: Option<Suspension>,
}

impl TokenRecord {
    /// The record of the device `id` of `account`: for a [`Tokens`] of the
    /// application's own to build again what it kept, its other fields then set
    /// one by one. All of them count: a `key`, an `expires` or a `rating_cap`
    /// left out gives the token more than was approved.
    #[must_use]
    pub fn new(id: &str, account: &str, device: &str, scopes: Vec<String>, created: i64) -> Self {
        Self {
            id: id.to_owned(),
            account: account.to_owned(),
            device: device.to_owned(),
            scopes,
            created,
            expires: None,
            key: None,
            rating_cap: None,
            invitation: None,
            app: None,
            last_used: None,
            suspended: false,
            suspension: None,
        }
    }

    /// Whether the device is suspended at `now` (Unix seconds): `suspended`, and its
    /// suspension not over (L-5.11-4).
    #[must_use]
    pub fn suspended_at(&self, now: i64) -> bool {
        lasting(self.suspended, self.suspension.as_ref(), now)
    }
}

/// The device key of a suspended device that signed out (SPEC.md § 5.11): no
/// key held is paired again, until the hold is released or its account
/// deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Hold {
    /// The device's former id.
    pub id: String,
    /// The account it belonged to.
    pub account: String,
    /// The device's name.
    pub device: String,
    /// Its public key (32 bytes).
    pub key: Vec<u8>,
    /// When it was held, Unix seconds.
    pub created: i64,
    /// When the suspension it keeps ends by itself, Unix seconds; `None` when it is
    /// released by hand (SPEC.md § 5.11).
    pub until: Option<i64>,
}

impl Hold {
    /// A hold, for a [`Tokens`] of the application's own to build again what it kept.
    #[must_use]
    pub fn new(id: &str, account: &str, device: &str, key: Vec<u8>, created: i64) -> Self {
        Self {
            id: id.to_owned(),
            account: account.to_owned(),
            device: device.to_owned(),
            key,
            created,
            until: None,
        }
    }

    /// Whether its `until` has passed at `now` (Unix seconds).
    #[must_use]
    pub fn over(&self, now: i64) -> bool {
        self.until.is_some_and(|until| until <= now)
    }
}

/// The tokens of a server, kept by the SHA-256 (lower-case hex) of the token
/// (SPEC.md § 5.1: the server keeps only a hash). The application's to
/// persist; [`MemoryTokens`] keeps them in memory.
pub trait Tokens: Send + Sync {
    /// Keeps `record` under `hash`.
    ///
    /// # Errors
    ///
    /// When the store fails: the pairing then fails with 500.
    fn insert(&self, hash: &str, record: TokenRecord) -> Result<(), StoreError>;
    /// The record under `hash`, when there is one (expired or not: the server decides).
    ///
    /// # Errors
    ///
    /// When the store fails: the server then answers 500, not the 401 that
    /// would have the device forget its token.
    fn find(&self, hash: &str) -> Result<Option<TokenRecord>, StoreError>;
    /// Every record, with its hash: the devices of an account's user, for
    /// listing and revoking them (SPEC.md § 5.1).
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn list(&self) -> Result<Vec<(String, TokenRecord)>, StoreError>;
    /// Forgets the token under `hash`; false when there is none.
    ///
    /// # Errors
    ///
    /// When the store fails: the token may then still work.
    fn revoke(&self, hash: &str) -> Result<bool, StoreError>;
    /// Forgets the token of the device `id` (SPEC.md § 5.7); false when there is none.
    ///
    /// # Errors
    ///
    /// As [`Tokens::revoke`].
    fn revoke_device(&self, id: &str) -> Result<bool, StoreError> {
        match self.list()?.into_iter().find(|(_, r)| r.id == id) {
            Some((hash, _)) => self.revoke(&hash),
            None => Ok(false),
        }
    }
    /// Changes the device `id`'s name, the app it says it runs, or both (SPEC.md § 5.8):
    /// what is `None` stays as it is. The record after it; `None` when there is no such
    /// device. In one step: a token revoked meanwhile must not come back.
    ///
    /// # Errors
    ///
    /// When the store fails: the server then answers 500.
    fn update_device(
        &self,
        id: &str,
        device: Option<&str>,
        app: Option<&ClientApp>,
    ) -> Result<Option<TokenRecord>, StoreError>;
    /// A request came with the token of the device `id` at `when` (Unix seconds, to the
    /// minute): its `last_used`. Called once a minute per device at most; nothing to do for a
    /// device revoked meanwhile, whose token must not come back.
    ///
    /// # Errors
    ///
    /// When the store fails: the server tells
    /// [`Options::on_error`](super::Options::on_error) and answers the request all the same.
    fn used(&self, id: &str, when: i64) -> Result<(), StoreError>;

    // Holds (SPEC.md § 5.11). A store of an application's own may leave them out: a suspended
    // device that signs out is then forgotten, and pairs again as any other.

    /// Keeps the key of `record`, a suspended device that signs out at `when` (Unix seconds);
    /// nothing without a key. By default nothing is held.
    ///
    /// # Errors
    ///
    /// When the store fails: the device is then not signed out.
    fn hold(&self, record: &TokenRecord, when: i64) -> Result<(), StoreError> {
        let _ = (record, when);
        Ok(())
    }
    /// The keys held, by `created`, then `id`; none by default.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn holds(&self) -> Result<Vec<Hold>, StoreError> {
        Ok(Vec::new())
    }
    /// Releases the hold `id`; false when there is none.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn release_hold(&self, id: &str) -> Result<bool, StoreError> {
        let _ = id;
        Ok(false)
    }
    /// Whether `key` is that of a suspended device (an expired one too), or a held one: such a
    /// key is not paired again (L-5.11-11). By default the devices of [`list`](Self::list)
    /// alone answer. The server asks [`key_suspended_at`](Self::key_suspended_at).
    ///
    /// # Errors
    ///
    /// When the store fails: nothing is then paired.
    fn key_suspended(&self, key: &[u8]) -> Result<bool, StoreError> {
        let devices = self.list()?;
        Ok(devices
            .iter()
            .any(|(_, r)| r.suspended && r.key.as_deref() == Some(key)))
    }
    /// [`key_suspended`](Self::key_suspended) at `now` (Unix seconds): a key is free once
    /// every suspension that holds it is over. By default, what `key_suspended` says, unless
    /// each suspended device of [`list`](Self::list) and each hold of [`holds`](Self::holds)
    /// with this key is over.
    ///
    /// # Errors
    ///
    /// When the store fails: nothing is then paired.
    fn key_suspended_at(&self, key: &[u8], now: i64) -> Result<bool, StoreError> {
        if !self.key_suspended(key)? {
            return Ok(false);
        }
        let same = |r: &TokenRecord| r.suspended && r.key.as_deref() == Some(key);
        let devices: Vec<bool> = self
            .list()?
            .iter()
            .filter(|(_, r)| same(r))
            .map(|(_, r)| r.suspended_at(now))
            .collect();
        let holds: Vec<bool> = self
            .holds()?
            .iter()
            .filter(|h| h.key == key)
            .map(|h| !h.over(now))
            .collect();
        // Held by something neither of them shows: the store is believed.
        let unseen = devices.is_empty() && holds.is_empty();
        Ok(unseen || devices.into_iter().chain(holds).any(|lasts| lasts))
    }
}

/// Tokens in memory, for tests, demos and small servers.
#[derive(Debug, Default)]
pub struct MemoryTokens {
    table: Mutex<BTreeMap<String, TokenRecord>>,
    holds: Mutex<BTreeMap<String, Hold>>,
}

impl MemoryTokens {
    /// No token yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Holds back the device `id` alone, or lets it go on, without a word of why; false for
    /// an unknown id.
    pub fn set_suspended(&self, id: &str, suspended: bool) -> bool {
        self.change_suspension(id, suspended, None)
    }

    /// Suspends the device `id` alone, saying why (SPEC.md § 5.11); false for an unknown id.
    pub fn suspend_device(&self, id: &str, suspension: &Suspension) -> bool {
        self.change_suspension(id, true, Some(suspension.clone()))
    }

    fn change_suspension(&self, id: &str, suspended: bool, why: Option<Suspension>) -> bool {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        table
            .values_mut()
            .find(|r| r.id == id)
            .map(|record| {
                record.suspended = suspended;
                record.suspension = why;
            })
            .is_some()
    }
}

impl Tokens for MemoryTokens {
    fn insert(&self, hash: &str, record: TokenRecord) -> Result<(), StoreError> {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(hash.to_owned(), record);
        Ok(())
    }

    fn find(&self, hash: &str) -> Result<Option<TokenRecord>, StoreError> {
        Ok(self
            .table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(hash)
            .cloned())
    }

    fn list(&self) -> Result<Vec<(String, TokenRecord)>, StoreError> {
        Ok(self
            .table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(hash, record)| (hash.clone(), record.clone()))
            .collect())
    }

    fn revoke(&self, hash: &str) -> Result<bool, StoreError> {
        Ok(self
            .table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(hash)
            .is_some())
    }

    fn update_device(
        &self,
        id: &str,
        device: Option<&str>,
        app: Option<&ClientApp>,
    ) -> Result<Option<TokenRecord>, StoreError> {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(table.values_mut().find(|r| r.id == id).map(|record| {
            if let Some(device) = device {
                device.clone_into(&mut record.device);
            }
            if let Some(app) = app {
                record.app = Some(app.clone());
            }
            record.clone()
        }))
    }

    fn used(&self, id: &str, when: i64) -> Result<(), StoreError> {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(record) = table.values_mut().find(|r| r.id == id) {
            record.last_used = Some(when);
        }
        Ok(())
    }

    fn hold(&self, record: &TokenRecord, when: i64) -> Result<(), StoreError> {
        if let Some(key) = &record.key {
            let mut hold = Hold::new(
                &record.id,
                &record.account,
                &record.device,
                key.clone(),
                when,
            );
            hold.until = record.suspension.as_ref().and_then(|s| s.until);
            self.holds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(hold.id.clone(), hold);
        }
        Ok(())
    }

    fn holds(&self) -> Result<Vec<Hold>, StoreError> {
        let holds = self.holds.lock().unwrap_or_else(PoisonError::into_inner);
        let mut all: Vec<Hold> = holds.values().cloned().collect();
        all.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        Ok(all)
    }

    fn release_hold(&self, id: &str) -> Result<bool, StoreError> {
        let mut holds = self.holds.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(holds.remove(id).is_some())
    }

    fn key_suspended(&self, key: &[u8]) -> Result<bool, StoreError> {
        self.key_suspended_at(key, system_now())
    }

    fn key_suspended_at(&self, key: &[u8], now: i64) -> Result<bool, StoreError> {
        let held = self
            .holds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .any(|h| h.key == key && !h.over(now));
        Ok(held
            || self
                .table
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .any(|r| r.suspended_at(now) && r.key.as_deref() == Some(key)))
    }
}

/// The hash a token is kept under: its SHA-256, lower-case hex.
#[must_use]
pub fn token_hash(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

/// Who signs in on the approval page (SPEC.md § 5.2, § 5.3): the application's
/// own sign-in, which the server never sees the secret of. Given what that
/// sign-in left on a request (a session cookie, a header a reverse proxy
/// sets), it names the account; the page then shows the form that approves or
/// refuses a pairing for that account. Without one the page only shows the
/// device and the key's fingerprint, and the application approves elsewhere.
pub trait Approver: Send + Sync {
    /// The account whose user sent `request`, or `None` for no one signed in.
    fn account(&self, request: &Request) -> Option<String>;
}

/// How a server knows who calls and pairs the devices that ask (SPEC.md § 5):
/// give it to [`Options::auth`](super::Options::auth). Without it, a server
/// takes no token and pairs nobody (a public library).
///
/// The approval of a pairing is the application's (SPEC.md § 5.2): with an
/// [`Approver`], the server's own page asks the user to approve or refuse the
/// device; otherwise its page or an administration the application builds
/// calls [`Server::pairing_by_code`], [`Server::approve_pairing`] and
/// [`Server::refuse_pairing`].
#[derive(Clone)]
#[non_exhaustive]
pub struct Auth {
    /// The accounts.
    pub accounts: Arc<dyn Accounts>,
    /// The tokens.
    pub tokens: Arc<dyn Tokens>,
    /// The random bytes of tokens, codes and poll addresses.
    pub entropy: Arc<dyn Entropy>,
    /// Whether an anonymous caller may read the library (a public server).
    /// Private by default: it answers 401 without a token, and the handshake
    /// is all it gives (SPEC.md § 4.2).
    pub public: bool,
    /// Whether the server still issues and takes tokens that no key binds
    /// (SPEC.md § 5.4); `true` by default. At `false`, a pairing without a
    /// `key` is a 400 `key_required`, and a token without a key a 401
    /// `signature_required`.
    pub bearer_only: bool,
    /// How many seconds a signature's `created` may differ from the clock,
    /// 60 to 900 (300 by default).
    pub skew: u64,
    /// How long a token lives; `None`, the default, for a token that never expires.
    pub token_lifetime: Option<Duration>,
    /// Where the page of approval is, on the server's origin (`/pair` by default).
    pub pair_path: String,
    /// The short fingerprint of the key of the server's TLS certificate
    /// (`3F9A 1C07 B2E4 55D0`, SPEC.md § 5.3), which the page shows; the
    /// application knows it, the server does not.
    pub fingerprint: Option<String>,
    /// Seconds between two polls (5 by default, 1 to 60).
    pub pair_interval: u32,
    /// Seconds a code lives (600 by default, 600 at most).
    pub pair_expires: u32,
    /// Pairing requests one address may make in a window: `(count, seconds)`
    /// (30 a minute by default).
    pub pair_rate: (usize, i64),
    /// Failed attempts at a code one address may make: `(count, seconds)`
    /// (10 in ten minutes by default).
    pub pair_attempts: (usize, i64),
    /// How many live nonces the server keeps (200 000 by default, at least 1),
    /// one device a tenth of them at most: past it a new nonce is refused with a
    /// 429 `slow_down`, never one forgotten before its time (SPEC.md § 5.4).
    /// Each signed request takes one for twice `skew`: a server of many devices
    /// raises it.
    pub nonce_limit: usize,
    /// How many of them one network holds (an IPv4 address, an IPv6 /64):
    /// `None`, the default, is a quarter of `nonce_limit`. Raise it where many
    /// devices come by one address; behind a proxy, name it instead
    /// ([`Options::trusted_proxies`](super::Options::trusted_proxies)). An
    /// address known to be a proxy's has no such limit.
    pub nonce_network_limit: Option<usize>,
    /// Who signs in on the approval page; `None`, the default, leaves the page
    /// without a form (it approves nothing).
    pub approver: Option<Arc<dyn Approver>>,
    /// The accounts to list, make, change and delete, and the invitations
    /// (SPEC.md § 5.5, § 5.7): the family `admin`. `None`, the default, offers
    /// neither, and an invitation is a 410. [`MemoryAccounts`] is one; give it
    /// with [`Auth::with_admin`].
    pub admin: Option<Arc<dyn AccountAdmin>>,
    /// The SHA-256 of the key of the server's TLS certificate, lower-case hex
    /// (SPEC.md § 5.3): an invitation's link carries it as `spki=`, which the
    /// application knows and the server does not.
    pub spki: Option<String>,
}

impl Auth {
    /// The same, with the administration of accounts and invitations `admin`.
    #[must_use]
    pub fn with_admin(mut self, admin: Arc<dyn AccountAdmin>) -> Self {
        self.admin = Some(admin);
        self
    }

    /// Accounts and tokens, and the entropy that makes tokens, with the defaults for the rest.
    #[must_use]
    pub fn new(
        accounts: Arc<dyn Accounts>,
        tokens: Arc<dyn Tokens>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self {
            accounts,
            tokens,
            entropy,
            public: false,
            bearer_only: true,
            skew: SKEW,
            token_lifetime: None,
            pair_path: "/pair".to_owned(),
            fingerprint: None,
            pair_interval: 5,
            pair_expires: 600,
            pair_rate: (30, 60),
            pair_attempts: (10, 600),
            nonce_limit: 200_000,
            nonce_network_limit: None,
            approver: None,
            admin: None,
            spki: None,
        }
    }

    /// Whether the settings are what SPEC.md allows.
    pub(crate) fn valid(&self) -> Result<(), (&'static str, &'static str)> {
        if !(SKEW_RANGE.0..=SKEW_RANGE.1).contains(&self.skew) {
            return Err(("auth.skew", "60 to 900 seconds (SPEC.md § 5.4)"));
        }
        if !(1..=60).contains(&self.pair_interval) {
            return Err(("auth.pair_interval", "1 to 60 seconds (SPEC.md § 5.2)"));
        }
        if !(1..=600).contains(&self.pair_expires) {
            return Err((
                "auth.pair_expires",
                "1 to 600 seconds: a code lives 10 minutes at most (SPEC.md § 5.2)",
            ));
        }
        if !self.pair_path.starts_with('/') || self.pair_path.len() < 2 {
            return Err(("auth.pair_path", "a path such as /pair"));
        }
        if self.pair_rate.0 == 0 || self.pair_rate.1 < 1 || self.pair_attempts.0 == 0 {
            return Err(("auth.pair_rate", "a count and a window above zero"));
        }
        if self.nonce_limit == 0 {
            return Err(("auth.nonce_limit", "at least one nonce"));
        }
        if self.nonce_network_limit == Some(0) {
            return Err(("auth.nonce_network_limit", "at least one nonce"));
        }
        if self.pair_attempts.1 < 1 {
            return Err(("auth.pair_attempts", "a count and a window above zero"));
        }
        if self
            .spki
            .as_deref()
            .is_some_and(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err((
                "auth.spki",
                "the 64 hex digits of a SHA-256 (SPEC.md § 5.3)",
            ));
        }
        if self.token_lifetime.is_some_and(|d| d.as_secs() == 0) {
            return Err(("auth.token_lifetime", "a lifetime above zero"));
        }
        Ok(())
    }
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth")
            .field("public", &self.public)
            .field("bearer_only", &self.bearer_only)
            .field("skew", &self.skew)
            .finish_non_exhaustive()
    }
}

/// The state of a caller's account (SPEC.md § 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Anonymous,
    Active,
    Frozen,
}

impl State {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Anonymous => "anonymous",
            Self::Active => "active",
            Self::Frozen => "frozen",
        }
    }
}

/// The scopes a token has now: those it was given that its account still has.
pub(crate) fn granted(record: &TokenRecord, account: &AccountInfo) -> Vec<String> {
    let held = record.scopes.iter();
    held.filter(|s| account.scopes.contains(s))
        .cloned()
        .collect()
}

/// What suspends a token at `now`: its account's suspension, which wins, or its device's.
pub(crate) fn suspension_of(
    account: &AccountInfo,
    record: &TokenRecord,
    now: i64,
) -> Option<(&'static str, Suspension)> {
    if account.frozen_at(now) {
        Some(("account", account.suspension.clone().unwrap_or_default()))
    } else if record.suspended_at(now) {
        Some(("device", record.suspension.clone().unwrap_or_default()))
    } else {
        None
    }
}

/// What a suspended access is answered: the operator's own words when they wrote some
/// (L-5.11-7), in their language or in none.
pub(crate) fn frozen_problem(suspension: Option<&Suspension>) -> Problem {
    let said = suspension.and_then(|s| Some((s.reason.as_deref()?, s.language.as_deref())));
    let Some((reason, language)) = said else {
        return Problem::new(
            403,
            "account_frozen",
            "This account may do nothing for now.",
        );
    };
    let mut problem = Problem::new(403, "account_frozen", reason);
    problem.headers.push((
        "Content-Language".to_owned(),
        language.unwrap_or_default().to_owned(),
    ));
    problem
}

/// Who a request is from, once its token and its signature were checked.
#[derive(Debug, Clone)]
pub(crate) struct Caller {
    pub(crate) state: State,
    /// With [`State::Frozen`]: why, and what is suspended (`account` or `device`).
    pub(crate) suspension: Option<(&'static str, Suspension)>,
    pub(crate) name: Option<String>,
    pub(crate) scopes: Vec<String>,
    pub(crate) bound: bool,
    /// The key that binds its token.
    pub(crate) key: Option<[u8; 32]>,
    pub(crate) rating_cap: Option<RatingCap>,
    /// The name of the device the token belongs to.
    pub(crate) device: Option<String>,
    /// The device's id (`d_…`, SPEC.md § 5.7).
    pub(crate) device_id: Option<String>,
    /// When the device was paired, Unix seconds: it is held to what its server
    /// requires by it (SPEC.md § 5.10).
    pub(crate) paired: Option<i64>,
}

impl Caller {
    /// Whether a suspended access keeps its own messages (L-5.11-8): it holds the scope, and
    /// its operator did not close them.
    fn keeps_messages(&self) -> bool {
        self.scopes.iter().any(|s| s == "messages")
            && self.suspension.as_ref().is_none_or(|(_, s)| s.messages)
    }

    /// Who sends no token, to a server whose library is `public` or not.
    pub(crate) fn anonymous(public: bool) -> Self {
        Self {
            state: State::Anonymous,
            suspension: None,
            name: None,
            scopes: if public {
                vec!["library".to_owned()]
            } else {
                Vec::new()
            },
            bound: false,
            key: None,
            rating_cap: None,
            device: None,
            device_id: None,
            paired: None,
        }
    }
}

/// The shared state of a server that pairs: the nonces taken, the pairings
/// waiting and the limits (SPEC.md § 5.2, § 5.4).
pub(crate) struct Gate {
    pub(crate) auth: Auth,
    pub(crate) nonces: Mutex<NonceCache>,
    pub(crate) pairings: super::pairing::Pairings,
}

impl Gate {
    pub(crate) fn new(auth: Auth) -> Self {
        #[allow(clippy::cast_precision_loss)]
        let keep = 2.0 * auth.skew as f64;
        let mut nonces = NonceCache::new(keep, auth.nonce_limit);
        if let Some(limit) = auth.nonce_network_limit {
            nonces = nonces.with_network_limit(limit);
        }
        Self {
            nonces: Mutex::new(nonces),
            pairings: super::pairing::Pairings::new(&auth),
            auth,
        }
    }
}

/// A scope the specification names.
pub(crate) fn known_scope(scope: &str) -> bool {
    SCOPES.contains(&scope)
}

impl Server {
    pub(crate) fn now(&self) -> i64 {
        (self.clock)()
    }

    /// The caller of `request`, or the 401 its token or its signature earns
    /// (SPEC.md § 5.1, § 5.4). A server without [`Auth`] takes no token: it
    /// answers whoever calls as `anonymous`, and refuses a call that carries one
    /// as it does a token it does not know (401 with the Bearer challenge,
    /// never one of Basic), the handshake's included (L-4.2-6).
    pub(crate) fn caller(&self, request: &Request) -> Result<Caller, Problem> {
        let header = request
            .headers
            .get("Authorization")
            .map(str::trim)
            .filter(|h| !h.is_empty());
        let Some(gate) = &self.gate else {
            let Some(header) = header else {
                return Ok(Caller::anonymous(true));
            };
            let (scheme, value) = header.split_once(' ').unwrap_or((header, ""));
            if !scheme.eq_ignore_ascii_case("bearer") || value.trim().is_empty() {
                return Err(Problem::unauthorized(
                    "This server takes no token: Authorization: Bearer <token> is the only scheme, and none is needed here.",
                    false,
                ));
            }
            return Err(Problem::unauthorized(
                "Unknown, revoked or expired token.",
                true,
            ));
        };
        let Some(header) = header else {
            return Ok(Caller::anonymous(gate.auth.public));
        };
        let (scheme, value) = header.split_once(' ').unwrap_or((header, ""));
        let token = value.trim();
        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
            return Err(Problem::unauthorized(
                "Send a token from pairing: Authorization: Bearer <token>.",
                false,
            ));
        }
        if let Some(problem) = self.maintenance.accounts_unread() {
            return Err(problem);
        }
        let invalid = || Problem::unauthorized("Unknown, revoked or expired token.", true);
        let record = gate
            .auth
            .tokens
            .find(&token_hash(token))
            .map_err(|e| self.store_error(request, &e))?
            .filter(|r| r.expires.is_none_or(|expires| self.now() < expires))
            .ok_or_else(invalid)?;
        let account = gate
            .auth
            .accounts
            .account(&record.account)
            .map_err(|e| self.store_error(request, &e))?
            .ok_or_else(invalid)?;
        match &record.key {
            Some(key) => self.check_signature(request, key, true)?,
            None if !gate.auth.bearer_only => {
                return Err(Self::signature_problem(
                    "signature_required",
                    "This server takes only tokens bound to a device key: pair this device again, with a key.",
                    true,
                    request,
                    None,
                ));
            }
            None => {}
        }
        check_digest(request, self.body_limit())?;
        let scopes = granted(&record, &account);
        let suspension = suspension_of(&account, &record, self.now());
        Ok(Caller {
            state: if suspension.is_some() {
                State::Frozen
            } else {
                State::Active
            },
            suspension,
            name: Some(account.name),
            scopes,
            bound: record.key.is_some(),
            key: record.key.and_then(|key| key.try_into().ok()),
            rating_cap: stricter_cap(record.rating_cap, account.rating_cap),
            device_id: Some(record.id),
            device: Some(record.device),
            paired: Some(record.created),
        })
    }

    /// The 401 of a signature (SPEC.md § 5.4): its code, the Bearer challenge
    /// and `Accept-Signature` with what the server wants.
    pub(crate) fn signature_problem(
        code: &str,
        detail: &str,
        with_token: bool,
        request: &Request,
        key: Option<&[u8]>,
    ) -> Problem {
        let mut problem = Problem::new(401, code, detail);
        problem.title = Some(
            match code {
                "signature_required" => "Signature required",
                "signature_expired" => "Signature expired",
                "signature_replayed" => "Signature replayed",
                _ => "Signature invalid",
            }
            .into(),
        );
        let challenge = if with_token {
            r#"Bearer realm="lantern", error="invalid_token""#
        } else {
            r#"Bearer realm="lantern""#
        };
        problem
            .headers
            .push(("WWW-Authenticate".to_owned(), challenge.to_owned()));
        problem.headers.push((
            "Accept-Signature".to_owned(),
            accept_signature(
                with_token,
                !request.body.is_empty(),
                key.map(keyid).as_deref(),
            ),
        ));
        problem
    }

    /// Checks the signature of `request` by `key` (SPEC.md § 5.4), or gives its 401.
    pub(crate) fn check_signature(
        &self,
        request: &Request,
        key: &[u8],
        with_token: bool,
    ) -> Result<(), Problem> {
        let Some(gate) = &self.gate else {
            return Ok(());
        };
        let host = request.headers.get("Host").unwrap_or("");
        let target = if request.query.is_empty() {
            request.path.clone()
        } else {
            format!("{}?{}", request.path, request.query)
        };
        let uri = received_uri(if request.secure { "https" } else { "http" }, host, &target)
            .map_err(|_| Problem::bad_request("A signed request names its host: send Host."))?;
        let headers = RequestHeaders {
            authorization: request.headers.get("Authorization"),
            content_digest: request.headers.get("Content-Digest"),
            signature_input: request.headers.get("Signature-Input"),
            signature: request.headers.get("Signature"),
        };
        // A proxy's address is many clients': no share is counted for it.
        let from = self.address_of(request);
        let network = from
            .remote
            .filter(|_| !from.shared)
            .map(super::pairing::limiter_key);
        let mut nonces = gate.nonces.lock().unwrap_or_else(PoisonError::into_inner);
        #[allow(clippy::cast_precision_loss)]
        let now = self.now() as f64;
        verify_request(
            &request.method,
            &uri,
            &headers,
            key,
            VerifyOptions {
                with_token,
                with_body: !request.body.is_empty(),
                nonces: &mut nonces,
                network,
                skew: gate.auth.skew,
                now,
            },
        )
        .map(|_| ())
        .map_err(|refused| {
            if refused.code == "slow_down" {
                return super::pairing::slow_down(1, &refused.detail);
            }
            Self::signature_problem(
                refused.code,
                &refused.detail,
                with_token,
                request,
                Some(key),
            )
        })
    }

    /// What `caller` may do with `family` (SPEC.md § 5.1, § 4.2): 401 for an
    /// anonymous call to a server that asks for a token, 403 `account_frozen`
    /// for a frozen account, 403 `forbidden` without the scope.
    pub(crate) fn allow(caller: &Caller, family: &str) -> Result<(), Problem> {
        // What belongs to an account asks for a token on a public server too (SPEC.md § 5.8, § 5.9, § 9.5).
        if caller.state == State::Anonymous
            && matches!(family, "account" | "messages" | "app_backups" | "groups")
        {
            return Err(Problem::unauthorized(
                "This asks for a token: pair this device first.",
                false,
            ));
        }
        match caller.state {
            State::Anonymous if caller.scopes.is_empty() => Err(Problem::unauthorized(
                "This server asks for a token: pair this device first.",
                false,
            )),
            State::Frozen if family == "messages" && caller.keeps_messages() => Ok(()),
            State::Frozen => Err(frozen_problem(caller.suspension.as_ref().map(|(_, s)| s))),
            _ if caller.scopes.iter().any(|s| s == family) => Ok(()),
            _ => Err(Problem::new(
                403,
                "forbidden",
                &format!("This account lacks the scope {family}."),
            )),
        }
    }
}

/// A body that does not match its `Content-Digest` is a 422 `digest_mismatch`
/// (SPEC.md § 5.4, § 9.2); one above the limit is the server's 413, not this.
fn check_digest(request: &Request, limit: usize) -> Result<(), Problem> {
    if request.body.is_empty() || request.body.len() > limit {
        return Ok(());
    }
    let Some(header) = request.headers.get("Content-Digest") else {
        return Ok(());
    };
    match digest_sha256(Some(header)) {
        Some(hex) if hex != sha256_hex(&request.body) => Err(Problem::new(
            422,
            "digest_mismatch",
            "The body does not match its Content-Digest.",
        )),
        _ => Ok(()),
    }
}
