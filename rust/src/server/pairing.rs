//! Pairing, the server's side (SPEC.md § 5.2, § 5.3, § 5.4): a code a device
//! shows, a poll address that gives its token once, and the calls an approval
//! makes. The approval itself is the application's: no password goes through
//! the server's routes.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::{Map, Value};

use super::asks::lacking;
use super::auth::{AccountInfo, Auth, TokenRecord, known_scope, token_hash};
use super::respond::{json_reply, problem_reply, query};
use super::{Body, PairingEnd, Problem, Reply, Request, Server, document};
use crate::bytes::{from_base64, to_hex};
use crate::client::Entropy;
use crate::documents::SCHEMA;
use crate::generated::models::{
    ClientApp, PairingCode, PairingState, PairingToken, RatingCap, SCOPES,
};
use crate::limits::NAME;
use crate::signatures::{short_fingerprint, to_base64url};
use crate::transport::Headers;
use crate::vocabulary::{CODE_ALPHABET, WORD};

/// How many pairings wait at once.
const PENDING_LIMIT: usize = 1000;
/// How many symbols a code has (40 bits).
const CODE_SYMBOLS: usize = 8;

/// A pairing that waits for its user (SPEC.md § 5.2), as the application sees it.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PendingPairing {
    /// Its id for the application's calls and the administration (SPEC.md
    /// § 5.7): not the poll address, which is the device's secret.
    pub id: String,
    /// The code the device shows, in groups of 4 (`KQ4M-7TXD`).
    pub code: String,
    /// The device's name.
    pub device: String,
    /// The scopes it asks for.
    pub scopes: Vec<String>,
    /// The short fingerprint of the device key it asks to bind, when it sent one.
    pub key_fingerprint: Option<String>,
    /// When it started, Unix seconds.
    pub created: i64,
    /// When its code expires, Unix seconds.
    pub expires: i64,
    /// The client's name and version, as it says them (SPEC.md § 5.2): trusted for nothing.
    pub app: Option<ClientApp>,
    /// The choices the server requires that the device's user agreed to
    /// (SPEC.md § 5.10): shown to who approves.
    pub agreed: Vec<String>,
    /// The required services that the device's user agreed to (SPEC.md
    /// § 5.12): shown to who approves.
    pub agreed_services: Vec<String>,
    /// Whether someone gave its code on the server's side, and decides
    /// ([`Server::pairing_seen`]): the state `seen` of its polls (L-5.2-19).
    pub seen: bool,
    /// The seconds left to its code, for a server's page to show the same time
    /// as the device.
    pub left: i64,
}

enum Phase {
    Waiting,
    Approved {
        /// The account that the device joins.
        account: String,
        token: String,
        granted: Vec<String>,
        rating_cap: Option<RatingCap>,
    },
    Refused,
}

struct Entry {
    id: String,
    code: String,
    device: String,
    scopes: Vec<String>,
    key: Option<Vec<u8>>,
    phase: Phase,
    created: i64,
    until: i64,
    polled: Option<i64>,
    app: Option<ClientApp>,
    agreed: Vec<String>,
    agreed_services: Vec<String>,
    seen: bool,
}

impl Entry {
    fn left(&self, now: i64, life: i64) -> i64 {
        (self.until - now).clamp(0, life)
    }

    fn view(&self, now: i64) -> PendingPairing {
        PendingPairing {
            id: self.id.clone(),
            code: shown(&self.code),
            device: self.device.clone(),
            scopes: self.scopes.clone(),
            key_fingerprint: self.key.as_deref().map(short_fingerprint),
            created: self.created,
            expires: self.until,
            app: self.app.clone(),
            agreed: self.agreed.clone(),
            agreed_services: self.agreed_services.clone(),
            seen: self.seen,
            left: self.left(now, self.until - self.created),
        }
    }
}

/// At most `count` events per `window` seconds for each key (an address, an account).
pub(super) struct Limiter<K> {
    count: usize,
    window: i64,
    events: HashMap<K, VecDeque<i64>>,
}

impl<K: Eq + Hash> Limiter<K> {
    pub(super) fn new(count: usize, window: i64) -> Self {
        Self {
            count,
            window,
            events: HashMap::new(),
        }
    }

    /// Seconds to wait before the next event, 0 when it may happen now.
    pub(super) fn wait(&mut self, key: &K, now: i64) -> i64 {
        if self.events.len() > 10_000 {
            let window = self.window;
            self.events
                .retain(|_, times| times.back().is_some_and(|t| now - t < window));
        }
        let Some(times) = self.events.get_mut(key) else {
            return 0;
        };
        while times.front().is_some_and(|t| now - t >= self.window) {
            times.pop_front();
        }
        match times.front() {
            Some(first) if times.len() >= self.count => (self.window - (now - first)).max(1),
            _ => 0,
        }
    }

    pub(super) fn record(&mut self, key: K, now: i64) {
        self.events.entry(key).or_default().push_back(now);
    }

    fn hit(&mut self, key: K, now: i64) -> i64 {
        let wait = self.wait(&key, now);
        if wait == 0 {
            self.record(key, now);
        }
        wait
    }
}

struct Table {
    entries: HashMap<String, Entry>,
    /// Poll address: how the pairing ended, and until when that is remembered,
    /// for its 410 (L-5.2-20). Never one that was collected.
    ended: HashMap<String, (PairingEnd, i64)>,
    rate: Limiter<Option<IpAddr>>,
    attempts: Limiter<Option<IpAddr>>,
}

/// The pairings waiting, and the limits on asking for them.
pub(crate) struct Pairings {
    table: Mutex<Table>,
    interval: i64,
    expires: i64,
}

impl Pairings {
    pub(crate) fn new(auth: &Auth) -> Self {
        Self {
            table: Mutex::new(Table {
                entries: HashMap::new(),
                ended: HashMap::new(),
                rate: Limiter::new(auth.pair_rate.0, auth.pair_rate.1),
                attempts: Limiter::new(auth.pair_attempts.0, auth.pair_attempts.1),
            }),
            interval: i64::from(auth.pair_interval),
            expires: i64::from(auth.pair_expires),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Table {
    fn purge(&mut self, now: i64) {
        let over: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.until <= now)
            .map(|(poll, _)| poll.clone())
            .collect();
        for poll in over {
            let Some(entry) = self.entries.remove(&poll) else {
                continue;
            };
            let life = entry.until - entry.created;
            match entry.phase {
                Phase::Approved { .. } => {} // a token never collected says nothing
                Phase::Refused => self.end(poll, PairingEnd::Refused, entry.until + life),
                Phase::Waiting => self.end(poll, PairingEnd::Expired, entry.until + life),
            }
        }
        self.ended.retain(|_, (_, until)| *until > now);
    }

    /// Remembers until `until`, a code's life, how a pairing ended.
    fn end(&mut self, poll: String, how: PairingEnd, until: i64) {
        if self.ended.len() < PENDING_LIMIT {
            self.ended.insert(poll, (how, until));
        }
    }
}

pub(super) fn slow_down(wait: i64, detail: &str) -> Problem {
    let mut problem = Problem::new(429, "slow_down", detail);
    problem
        .headers
        .push(("Retry-After".to_owned(), wait.max(1).to_string()));
    problem
}

/// A code in groups of 4 joined by `-` (SPEC.md § 5.2).
pub(super) fn shown(code: &str) -> String {
    code.as_bytes()
        .chunks(4)
        .map(|group| String::from_utf8_lossy(group).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// A code as a user types it: case, spaces and dashes ignored (L-5.2-14).
pub(super) fn typed(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_uppercase)
        .collect()
}

/// Whether two strings are equal, in the time of their length.
pub(super) fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

pub(super) fn random(entropy: &dyn Entropy, bytes: usize) -> Vec<u8> {
    let mut out = vec![0u8; bytes];
    entropy.fill(&mut out);
    out
}

/// A pairing request's `agreed` (SPEC.md § 5.10) or `agreed_services`
/// (§ 5.12): a list of words, each once, `most` of them at most.
fn words_of<'a>(
    raw: &'a Map<String, Value>,
    member: &str,
    most: usize,
    expected: &str,
) -> Result<Option<Vec<&'a str>>, Problem> {
    let Some(value) = raw.get(member) else {
        return Ok(None);
    };
    let words: Option<Vec<&str>> = value
        .as_array()
        .filter(|list| list.len() <= most)
        .and_then(|list| list.iter().map(Value::as_str).collect());
    let mut seen = std::collections::HashSet::new();
    words
        .filter(|words| words.iter().all(|w| WORD.is_match(w) && seen.insert(*w)))
        .map(Some)
        .ok_or_else(|| Problem::bad_request(expected))
}

/// A device's public key from a pairing request (SPEC.md § 5.4): its 32
/// bytes; `None` when it is not a canonical Ed25519 key, or is one of small
/// order (a forgery would verify for it).
fn device_key(value: &Value) -> Option<Vec<u8>> {
    let object = value.as_object()?;
    if object.get("alg").and_then(Value::as_str) != Some("ed25519") {
        return None;
    }
    let text = object.get("public_key")?.as_str()?;
    if text.len() != 44 || !text.ends_with('=') {
        return None;
    }
    let raw: [u8; 32] = from_base64(text)?.try_into().ok()?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&raw).ok()?;
    (key.to_bytes() == raw && !key.is_weak()).then(|| raw.to_vec())
}

/// A device's name as its user gives it (SPEC.md § 5.2, § 5.8), or 400.
pub(super) fn device_name(text: &str) -> Result<String, Problem> {
    let name = text.trim();
    if name.is_empty() || name.len() > NAME || name.chars().any(char::is_control) {
        return Err(Problem::bad_request(
            "device is the device's name, 512 bytes at most, without control characters.",
        ));
    }
    Ok(name.to_owned())
}

fn app_problem() -> Problem {
    Problem::bad_request(
        "app is {name, version}, two texts of 512 bytes at most, without control characters.",
    )
}

/// What a client says of itself (SPEC.md § 5.2), or 400.
pub(super) fn client_app(app: &ClientApp) -> Result<ClientApp, Problem> {
    for text in [&app.name, &app.version] {
        if text.trim().is_empty() || text.len() > NAME || text.chars().any(char::is_control) {
            return Err(app_problem());
        }
    }
    Ok(ClientApp::new(app.name.trim(), app.version.trim()))
}

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// What the page says of the device that waits: its code, its name, what it
/// asks for, the time left and what its user agreed to (L-5.2-19, L-5.10-73).
#[allow(clippy::format_push_string)]
fn pair_device(pairing: &PendingPairing) -> String {
    let mut body = String::new();
    body.push_str(&format!(
        "<dl><dt>Code</dt><dd>{}</dd><dt>Device</dt><dd>{}</dd>\
    <dt>Asks for</dt><dd>{}</dd>",
        html_escape(&pairing.code),
        html_escape(&pairing.device),
        html_escape(&pairing.scopes.join(", ")),
    ));
    if let Some(app) = &pairing.app {
        body.push_str(&format!(
            "<dt>App</dt><dd>{} {}</dd>",
            html_escape(&app.name),
            html_escape(&app.version)
        ));
    }
    if let Some(key) = &pairing.key_fingerprint {
        body.push_str(&format!("<dt>Device key</dt><dd>{}</dd>", html_escape(key)));
    }
    body.push_str(&format!(
        "<dt>Time left</dt><dd>{} seconds</dd></dl>",
        pairing.left
    ));
    if !pairing.agreed.is_empty() {
        body.push_str(&format!(
            "<p>Its user agreed to share what this server requires: {}.</p>",
            html_escape(&pairing.agreed.join(", "))
        ));
    }
    if !pairing.agreed_services.is_empty() {
        body.push_str(&format!(
            "<p>Its user agreed to the services this server requires: {}.</p>",
            html_escape(&pairing.agreed_services.join(", "))
        ));
    }
    body
}

impl Server {
    pub(super) fn pairing_gate(&self) -> Result<&super::auth::Gate, Problem> {
        self.gate
            .as_ref()
            .ok_or_else(|| Problem::not_found("This server does not pair."))
    }

    /// The pairings waiting for their user (SPEC.md § 5.2), oldest first.
    #[must_use]
    pub fn pairings(&self) -> Vec<PendingPairing> {
        let Ok(gate) = self.pairing_gate() else {
            return Vec::new();
        };
        let now = self.now();
        let mut table = gate.pairings.lock();
        table.purge(now);
        let mut found: Vec<PendingPairing> = table
            .entries
            .values()
            .filter(|e| matches!(e.phase, Phase::Waiting))
            .map(|e| e.view(now))
            .collect();
        found.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        found
    }

    /// The pairing a user's typed code names (case, spaces and dashes ignored:
    /// `kq4m 7txd` is `KQ4M-7TXD`, L-5.2-14), `None` when no waiting pairing
    /// has it. A miss counts against `from` (L-5.2-8): beyond the attempts the
    /// limit allows, this is a 429 `slow_down` with its `Retry-After`.
    ///
    /// # Errors
    ///
    /// [`Problem`] 429 `slow_down` for too many attempts; 404 on a server that does not pair.
    pub fn pairing_by_code(
        &self,
        code: &str,
        from: Option<IpAddr>,
    ) -> Result<Option<PendingPairing>, Problem> {
        let gate = self.pairing_gate()?;
        let now = self.now();
        let from = from.map(limiter_key);
        let wanted = typed(code);
        let mut table = gate.pairings.lock();
        table.purge(now);
        let wait = table.attempts.wait(&from, now);
        if wait > 0 {
            return Err(slow_down(
                wait,
                "Too many attempts at a code from this address.",
            ));
        }
        let found = table
            .entries
            .values()
            .filter(|e| matches!(e.phase, Phase::Waiting))
            .find(|e| same(&e.code, &wanted))
            .map(|e| e.view(now));
        if found.is_none() {
            table.attempts.record(from, now);
        }
        Ok(found)
    }

    /// Approves the waiting pairing `id` for `account` (SPEC.md § 5.2): its
    /// token is made now and given to the device, once, when it polls. The
    /// scopes granted are those the device asked for, among `scopes` when given,
    /// that the account holds; they are returned.
    ///
    /// # Errors
    ///
    /// [`Problem`] 404 for no such waiting pairing or account, 403 `account_frozen`,
    /// 409 `conflict` when the device's key is that of a suspended device (L-5.11-11),
    /// 400 when none of the scopes asked for can be given, 500 when the tokens
    /// cannot be kept.
    pub fn approve_pairing(
        &self,
        id: &str,
        account: &str,
        scopes: Option<&[String]>,
        rating_cap: Option<RatingCap>,
    ) -> Result<Vec<String>, Problem> {
        let gate = self.pairing_gate()?;
        let now = self.now();
        let holder = gate
            .auth
            .accounts
            .account(account)
            .map_err(|e| self.store_error(&Request::internal(), &e))?
            .ok_or_else(|| Problem::not_found("No such account."))?;
        if holder.frozen_at(now) {
            return Err(Problem::new(
                403,
                "account_frozen",
                "This account may do nothing for now.",
            ));
        }
        let mut table = gate.pairings.lock();
        table.purge(now);
        let entry = table
            .entries
            .values_mut()
            .find(|e| e.id == id && matches!(e.phase, Phase::Waiting))
            .ok_or_else(|| Problem::not_found("No such pairing is waiting."))?;
        if let Some(key) = &entry.key
            && self.key_suspended(gate, key)?
        {
            return Err(Problem::new(409, "conflict", "This device is suspended."));
        }
        let granted: Vec<String> = entry
            .scopes
            .iter()
            .filter(|s| scopes.is_none_or(|only| only.contains(s)) && holder.scopes.contains(s))
            .cloned()
            .collect();
        if granted.is_empty() {
            return Err(Problem::bad_request(
                "The account holds none of the scopes this device asks for.",
            ));
        }
        let token = self.issue_token(
            gate,
            &holder.name,
            &entry.device,
            &granted,
            entry.key.clone(),
            rating_cap.clone(),
            None,
            entry.app.clone(),
        )?;
        entry.phase = Phase::Approved {
            account: holder.name,
            token,
            granted: granted.clone(),
            rating_cap,
        };
        Ok(granted)
    }

    /// Whether `key` is that of a suspended device, signed out or not (L-5.11-11).
    fn key_suspended(&self, gate: &super::auth::Gate, key: &[u8]) -> Result<bool, Problem> {
        gate.auth
            .tokens
            .key_suspended_at(key, self.now())
            .map_err(|e| self.store_error(&Request::internal(), &e))
    }

    /// Makes the token of a device approved for `account` (SPEC.md § 5.1) and
    /// keeps its hash: the token is what the device is given, once.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn issue_token(
        &self,
        gate: &super::auth::Gate,
        account: &str,
        device: &str,
        granted: &[String],
        key: Option<Vec<u8>>,
        rating_cap: Option<RatingCap>,
        invitation: Option<String>,
        app: Option<ClientApp>,
    ) -> Result<String, Problem> {
        let now = self.now();
        let token = format!(
            "et_{}",
            to_base64url(&random(gate.auth.entropy.as_ref(), 32))
        );
        let expires = gate
            .auth
            .token_lifetime
            .map(|d| now.saturating_add(i64::try_from(d.as_secs()).unwrap_or(i64::MAX)));
        let record = TokenRecord {
            id: format!("d_{}", to_hex(&random(gate.auth.entropy.as_ref(), 8))),
            account: account.to_owned(),
            device: device.to_owned(),
            scopes: granted.to_vec(),
            created: now,
            expires,
            key,
            rating_cap,
            invitation,
            app,
            last_used: None,
            suspended: false,
            suspension: None,
        };
        let id = record.id.clone();
        gate.auth
            .tokens
            .insert(&token_hash(&token), record)
            .map_err(|error| {
                let request = Request::internal();
                self.store_error(&request, &error)
            })?;
        self.note_device(account, &id, device, "signed_in");
        Ok(token)
    }

    /// Says that someone gave the code of the waiting pairing `id` on the
    /// server's side, and decides: its polls say `seen` from now, and nothing
    /// of who they are nor from where (L-5.2-19). Call it where a page of the
    /// application shows the pairing to a signed-in user; the server's own page
    /// does. False when no such pairing waits.
    pub fn pairing_seen(&self, id: &str) -> bool {
        let Ok(gate) = self.pairing_gate() else {
            return false;
        };
        let mut table = gate.pairings.lock();
        table.purge(self.now());
        table
            .entries
            .values_mut()
            .find(|e| e.id == id && matches!(e.phase, Phase::Waiting))
            .map(|e| e.seen = true)
            .is_some()
    }

    /// Refuses the waiting pairing `id`: the device's next poll is a 410.
    /// False when no such pairing waits.
    pub fn refuse_pairing(&self, id: &str) -> bool {
        let Ok(gate) = self.pairing_gate() else {
            return false;
        };
        let mut table = gate.pairings.lock();
        table.purge(self.now());
        table
            .entries
            .values_mut()
            .find(|e| e.id == id && matches!(e.phase, Phase::Waiting))
            .map(|e| e.phase = Phase::Refused)
            .is_some()
    }

    /// Forgets the tokens of an account's devices that are not yet collected,
    /// and refuses its pairings still waiting: for an account that is deleted.
    /// Tokens already issued are the [`Tokens`](super::Tokens) store's to revoke.
    ///
    /// # Errors
    ///
    /// [`Problem`] 500 when the tokens' store fails.
    pub fn revoke_pairing_tokens_of(&self, account: &str) -> Result<(), Problem> {
        let Ok(gate) = self.pairing_gate() else {
            return Ok(());
        };
        let mut table = gate.pairings.lock();
        for entry in table.entries.values_mut() {
            if let Phase::Approved {
                account: joined,
                token,
                ..
            } = &entry.phase
                && joined == account
            {
                // The token may be gone with the account already.
                let revoked = gate.auth.tokens.revoke(&token_hash(token));
                entry.phase = Phase::Refused;
                revoked.map_err(|e| self.store_error(&Request::internal(), &e))?;
            }
        }
        Ok(())
    }

    /// `POST <base>/v1/pairing` (SPEC.md § 5.2): a device asks for a code.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn handle_pair_start(&self, request: &Request) -> Result<Reply, Problem> {
        let gate = self.pairing_gate()?;
        query(request)?;
        let raw = document(request)?;
        let device = raw
            .get("device")
            .and_then(Value::as_str)
            .map_or_else(|| device_name(""), device_name)?;
        let app = match raw.get("app").filter(|v| !v.is_null()) {
            None => None,
            Some(value) => {
                let app: ClientApp =
                    serde_json::from_value(value.clone()).map_err(|_| app_problem())?;
                Some(client_app(&app)?)
            }
        };
        let asked: Vec<&str> = raw
            .get("scopes")
            .and_then(Value::as_array)
            .and_then(|list| list.iter().map(Value::as_str).collect())
            .ok_or_else(|| Problem::bad_request("scopes is a list of scopes."))?;
        let scopes: Vec<String> = SCOPES
            .iter()
            .filter(|s| asked.contains(s) && known_scope(s))
            .map(|s| (*s).to_owned())
            .collect();
        if scopes.is_empty() {
            return Err(Problem::bad_request(&format!(
                "scopes names none of {}.",
                SCOPES.join(", ")
            )));
        }
        let key = match raw.get("key") {
            None => None,
            Some(value) => Some(device_key(value).ok_or_else(|| {
                Problem::bad_request(
                    "key is {alg: ed25519, public_key: the 32 bytes of an Ed25519 key, base64}.",
                )
            })?),
        };
        if key.is_none() && !gate.auth.bearer_only {
            return Err(Problem::new(
                400,
                "key_required",
                "This server binds every token to a device key: send one (key: {alg: ed25519, public_key}, SPEC.md § 5.4).",
            ));
        }
        let agreed = words_of(
            &raw,
            "agreed",
            64,
            "agreed is a list of sections and uses, each once.",
        )?;
        let services = words_of(
            &raw,
            "agreed_services",
            32,
            "agreed_services is a list of services, each once.",
        )?;
        let from = self.address_of(request).remote.map(limiter_key);
        let now = self.now();
        let mut table = gate.pairings.lock();
        table.purge(now);
        let wait = table.rate.hit(from, now);
        if wait > 0 {
            return Err(slow_down(
                wait,
                "Too many pairing requests from this address.",
            ));
        }
        // Before an invitation is spent, and without a code (L-5.10-73); never for a section (L-5.10-74).
        let required = self
            .telemetry()
            .map(|records| records.settings().required)
            .unwrap_or_default();
        if !lacking(&required, agreed.as_deref()).is_empty() {
            return Err(self.agreement_required(
                "This server only pairs a device whose user agreed to what it requires.",
            ));
        }
        let said = agreed.unwrap_or_default();
        let agreed: Vec<String> = required
            .into_iter()
            .filter(|c| said.contains(&c.as_str()))
            .collect();
        let said = services.unwrap_or_default();
        let services = self.services_asked().0;
        if services
            .iter()
            .any(|s| scopes.iter().any(|x| x == s) && !said.contains(&s.as_str()))
        {
            // Likewise before an invitation is spent (L-5.12-9).
            return Err(self.agreement_required(
                "This server only pairs a device whose user agreed to the services it requires.",
            ));
        }
        let agreed_services: Vec<String> = services
            .into_iter()
            .filter(|s| said.contains(&s.as_str()))
            .collect();
        let mut invited: Option<super::admin::Redeemed> = None;
        let invitation = raw.get("invitation").filter(|v| !v.is_null());
        // Before the invitation is spent (L-5.11-11).
        if invitation.is_some()
            && let Some(key) = &key
            && self.key_suspended(gate, key)?
        {
            let mut problem = Problem::new(403, "account_frozen", "This device is suspended.");
            problem.title = Some("Account frozen".into());
            return Err(problem);
        }
        if let Some(code) = invitation {
            let code = typed(code.as_str().ok_or_else(|| {
                Problem::bad_request("invitation is the code an admin gave (SPEC.md § 5.5).")
            })?);
            let wait = table.attempts.wait(&from, now);
            if wait > 0 {
                return Err(slow_down(
                    wait,
                    "Too many attempts at invitations from this address.",
                ));
            }
            let gone = || {
                Problem::new(
                    410,
                    "gone",
                    "This invitation is unknown, expired, revoked or used up (SPEC.md § 5.5).",
                )
            };
            let redeemed = match &gate.auth.admin {
                Some(admin) => self.redeem(gate, admin.as_ref(), &code, &scopes, now)?,
                None => None,
            };
            let Some(redeemed) = redeemed else {
                table.attempts.record(from, now);
                return Err(gone());
            };
            invited = Some(redeemed);
        }
        if table.entries.len() >= PENDING_LIMIT {
            return Err(slow_down(
                gate.pairings.interval,
                "Too many pairings are waiting; try again later.",
            ));
        }
        let (code, poll, id) = loop {
            let code: String = random(gate.auth.entropy.as_ref(), CODE_SYMBOLS)
                .iter()
                .filter_map(|b| CODE_ALPHABET.as_bytes().get(usize::from(b & 31)))
                .map(|b| char::from(*b))
                .collect();
            if table.entries.values().all(|e| e.code != code) {
                break (
                    code,
                    format!(
                        "p_{}",
                        to_base64url(&random(gate.auth.entropy.as_ref(), 24))
                    ),
                    format!(
                        "pr_{}",
                        to_base64url(&random(gate.auth.entropy.as_ref(), 9))
                    ),
                );
            }
        };
        // An invitation approves at once (SPEC.md § 5.5): the first poll gives the token.
        let phase = match invited {
            None => Phase::Waiting,
            Some(redeemed) => Phase::Approved {
                token: self.issue_token(
                    gate,
                    &redeemed.account,
                    &device,
                    &redeemed.scopes,
                    key.clone(),
                    redeemed.rating_cap.clone(),
                    Some(redeemed.invitation),
                    app.clone(),
                )?,
                account: redeemed.account,
                granted: redeemed.scopes,
                rating_cap: redeemed.rating_cap,
            },
        };
        let entry = Entry {
            id,
            code: code.clone(),
            device,
            scopes,
            key,
            phase,
            created: now,
            until: now + gate.pairings.expires,
            polled: None,
            app,
            agreed,
            agreed_services,
            seen: false,
        };
        let waiting = matches!(entry.phase, Phase::Waiting).then(|| entry.view(now));
        table.entries.insert(poll.clone(), entry);
        drop(table);
        if let Some(waiting) = waiting {
            // A pairing waits for approval (SPEC.md § 18.2): the administrators' streams are told.
            self.emit(super::events::pairing_data(&waiting));
        }
        let verify = format!("{}{}", Self::origin(request)?, gate.auth.pair_path);
        let shown = shown(&code);
        let document = PairingCode {
            schema: SCHEMA,
            verify_complete: format!("{verify}?code={shown}"),
            code: shown,
            verify,
            poll: format!("{}/v1/pairing/{poll}", self.base),
            interval: gate.pairings.interval,
            expires: gate.pairings.expires,
            extra: Map::new(),
        };
        let mut reply = json_reply(request, 200, &document)?;
        reply.headers.set("Cache-Control", "no-store");
        Ok(reply)
    }

    /// `GET <base>/v1/pairing/{poll}` (SPEC.md § 5.2): 202 while the user has
    /// not decided, the token once, 410 for the rest. A pairing that sent a key
    /// polls with requests signed by it (SPEC.md § 5.4).
    pub(crate) fn handle_pair_poll(&self, request: &Request, poll: &str) -> Result<Reply, Problem> {
        let gate = self.pairing_gate()?;
        query(request)?;
        let now = self.now();
        let key = {
            let mut table = gate.pairings.lock();
            table.purge(now);
            table.entries.get(poll).and_then(|e| e.key.clone())
        };
        if let Some(key) = &key {
            self.check_signature(request, key, false)?;
        }
        let mut table = gate.pairings.lock();
        table.purge(now);
        let gone = || Problem::gone("Refused, expired, already collected or unknown.");
        // How it ended, for as long as a code lives (L-5.2-20).
        let ended = table.ended.get(poll).map(|(how, _)| *how);
        let entry = table.entries.get_mut(poll).ok_or_else(|| {
            let mut problem = gone();
            problem.pairing = ended;
            problem
        })?;
        // `interval` counts from the last poll answered, never from one refused
        // (L-5.2-15): a client that waits Retry-After, the time left, is answered.
        let gap = (gate.pairings.interval * 4 + 4) / 5;
        if let Some(polled) = entry.polled
            && now - polled < gap
        {
            return Err(slow_down(
                gap - (now - polled),
                &format!("Poll every {} seconds.", gate.pairings.interval),
            ));
        }
        entry.polled = Some(now);
        match &entry.phase {
            Phase::Waiting => {
                // Where it stands, and the seconds left (L-5.2-19).
                let document = PairingState {
                    schema: SCHEMA,
                    state: if entry.seen { "seen" } else { "waiting" }.to_owned(),
                    expires: entry.left(now, gate.pairings.expires),
                    extra: Map::new(),
                };
                drop(table);
                let mut reply = json_reply(request, 202, &document)?;
                reply.headers.set("Cache-Control", "no-store");
                Ok(reply)
            }
            Phase::Refused => {
                if let Some(entry) = table.entries.remove(poll) {
                    table.end(
                        poll.to_owned(),
                        PairingEnd::Refused,
                        now + (entry.until - entry.created),
                    );
                }
                let mut problem = Problem::gone("The user refused this device.");
                problem.title = Some("Pairing refused".into());
                problem.pairing = Some(PairingEnd::Refused);
                Err(problem)
            }
            Phase::Approved { .. } => {
                let Some(Entry {
                    phase:
                        Phase::Approved {
                            token,
                            granted,
                            rating_cap,
                            ..
                        },
                    key,
                    ..
                }) = table.entries.remove(poll)
                else {
                    return Err(gone());
                };
                drop(table);
                let document = PairingToken {
                    schema: SCHEMA,
                    token,
                    scopes: granted,
                    expires: gate
                        .auth
                        .token_lifetime
                        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX)),
                    bound: Some(key.is_some()),
                    rating_cap,
                    extra: Map::new(),
                };
                let mut reply = json_reply(request, 200, &document)?;
                reply.headers.set("Cache-Control", "no-store");
                Ok(reply)
            }
        }
    }

    /// The origin of `request` as it named it (`Host`), with its scheme.
    pub(super) fn origin(request: &Request) -> Result<String, Problem> {
        let host = request.headers.get("Host").map_or("", str::trim);
        if host.is_empty() || host.contains(['/', '?', '#', '@', ' ', '\t']) {
            return Err(Problem::bad_request("Name the host you call: send Host."));
        }
        Ok(format!(
            "{}://{}",
            if request.secure { "https" } else { "http" },
            host.to_ascii_lowercase()
        ))
    }

    /// The page `verify` opens (SPEC.md § 5.2, § 5.3): it shows the code's
    /// device and the short fingerprint of the server's key, so that the user
    /// compares it with the console's. Opening it approves nothing (L-5.2-11).
    ///
    /// With an [`Approver`](super::Approver) that names the account signed in,
    /// the page also has the form that approves or refuses the device, which a
    /// `POST` to the same address carries out; without one it is the
    /// application's to approve, with its own sign-in, through
    /// [`Server::approve_pairing`] (its own page, mounted before this
    /// server's, takes this one's place).
    pub(crate) fn handle_pair_page(&self, request: &Request) -> Reply {
        let result = (|| {
            let gate = self.pairing_gate()?;
            let approver = gate.auth.approver.is_some();
            match request.method.as_str() {
                "GET" | "HEAD" => self.pair_view(request, gate),
                "POST" if approver => self.pair_decide(request, gate),
                _ => Err(Problem::method_not_allowed(if approver {
                    &["GET", "HEAD", "POST"]
                } else {
                    &["GET", "HEAD"]
                })),
            }
        })();
        match result {
            Err(problem) => problem_reply(request, &problem),
            Ok(body) => {
                let mut headers = Headers::new();
                headers.set("Content-Type", "text/html; charset=utf-8");
                headers.set("Cache-Control", "no-store");
                headers.set(
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
                );
                headers.set("X-Content-Type-Options", "nosniff");
                headers.set("Referrer-Policy", "no-referrer");
                headers.set("Content-Length", body.len().to_string());
                Reply {
                    status: 200,
                    headers,
                    body: if request.method == "HEAD" {
                        Body::Empty
                    } else {
                        Body::Bytes(body.into_bytes())
                    },
                }
            }
        }
    }

    /// The page around `inner`.
    fn pair_html(inner: &str) -> String {
        format!(
            "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta name=\"referrer\" content=\"no-referrer\"><title>Pair a device</title>\
<style>body{{font:1rem/1.5 system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem}}\
code,dd{{font-family:ui-monospace,monospace}}dt{{font-weight:600;margin-top:.75rem}}\
fieldset{{margin:1rem 0}}button{{font:inherit;margin-right:.5rem}}</style>\
</head><body><main><h1>Pair a device</h1>{inner}</main></body></html>\n"
        )
    }

    /// The account signed in on this page, when the application has an approver and one is.
    fn pair_account(
        &self,
        gate: &super::auth::Gate,
        request: &Request,
    ) -> Result<Option<AccountInfo>, Problem> {
        let approver = gate.auth.approver.as_ref();
        let Some(name) = approver.and_then(|approver| approver.account(request)) else {
            return Ok(None);
        };
        let account = gate.auth.accounts.account(&name);
        account.map_err(|e| self.store_error(request, &e))
    }

    #[allow(clippy::format_push_string)]
    fn pair_view(&self, request: &Request, gate: &super::auth::Gate) -> Result<String, Problem> {
        let q = query(request)?;
        let code = q.get("code").map_or("", String::as_str);
        let found = if typed(code).is_empty() {
            None
        } else {
            Some(self.pairing_by_code(code, self.address_of(request).remote)?)
        };
        let account = self.pair_account(gate, request)?;
        let mut body = String::new();
        match &found {
            Some(Some(pairing)) => {
                body.push_str(&pair_device(pairing));
            }
            Some(None) => body.push_str(
                "<p>No device waits with this code: it may have expired. \
Start again on the device.</p>",
            ),
            None => {}
        }
        match &gate.auth.fingerprint {
            Some(fingerprint) => body.push_str(&format!(
                "<dl><dt>This server's key</dt><dd>{}</dd></dl>\
<p>Approve the device only if this fingerprint is the one the device shows.</p>",
                html_escape(fingerprint)
            )),
            None => body.push_str(
                "<p>Approve the device only if the code and the device name are the ones it shows.</p>",
            ),
        }
        match (&account, &found) {
            (Some(account), Some(Some(pairing))) => {
                // Someone signed in gave the code, and decides (L-5.2-19).
                self.pairing_seen(&pairing.id);
                let held = &account.scopes;
                let account = &account.name;
                let token = self.since.give_form(&pairing.id, account, self.now());
                body.push_str(&format!(
                    "<p>Signed in as <b>{}</b>. Opening this page approved nothing.</p>\
<form method=\"post\"><input type=\"hidden\" name=\"form\" value=\"{}\">\
<fieldset><legend>Let this device use</legend>",
                    html_escape(account),
                    html_escape(&token),
                ));
                let mut offered = 0;
                for scope in pairing.scopes.iter().filter(|s| held.contains(s)) {
                    offered += 1;
                    body.push_str(&format!(
                        "<label><input type=\"checkbox\" name=\"scope\" value=\"{0}\" checked> {0}</label><br>",
                        html_escape(scope)
                    ));
                }
                if offered == 0 {
                    body.push_str("<p>This account holds none of what the device asks for.</p>");
                }
                body.push_str("</fieldset>");
                if offered > 0 {
                    body.push_str("<button name=\"action\" value=\"approve\">Approve</button>");
                }
                body.push_str(
                    "<button name=\"action\" value=\"refuse\">Refuse</button></form>",
                );
            }
            (Some(account), _) => body.push_str(&format!(
                "<p>Signed in as <b>{}</b>. Opening this page approves nothing.</p>",
                html_escape(&account.name)
            )),
            (None, _) if gate.auth.approver.is_some() => body.push_str(
                "<p>Opening this page approves nothing: sign in to this server to approve the device.</p>",
            ),
            (None, _) => body.push_str(
                "<p>Opening this page approves nothing: approve the device where you sign in to this server.</p>",
            ),
        }
        body.push_str(
            "<form method=\"get\"><label>Code <input name=\"code\" autocomplete=\"off\" autocapitalize=\"characters\" spellcheck=\"false\" maxlength=\"40\"></label> \
<button type=\"submit\">Show the device</button></form>",
        );
        Ok(Self::pair_html(&body))
    }

    /// The form of the page, sent: approves or refuses the pairing its token names.
    fn pair_decide(&self, request: &Request, gate: &super::auth::Gate) -> Result<String, Problem> {
        let essence = request
            .headers
            .get("Content-Type")
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if essence != "application/x-www-form-urlencoded" {
            return Err(Problem::bad_request(
                "The body is application/x-www-form-urlencoded.",
            ));
        }
        if request.body.len() > 8192 {
            return Err(Problem::new(413, "too_large", "At most 8192 bytes here."));
        }
        let account = self.pair_account(gate, request)?.ok_or_else(|| {
            Problem::new(
                401,
                "unauthorized",
                "Sign in to this server to approve a device.",
            )
        })?;
        let (mut form, mut action) = (String::new(), String::new());
        let mut scopes: Vec<String> = Vec::new();
        for (key, value) in url::form_urlencoded::parse(&request.body) {
            match key.as_ref() {
                "form" => form = value.into_owned(),
                "action" => action = value.into_owned(),
                "scope" => scopes.push(value.into_owned()),
                _ => {}
            }
        }
        let lifetime = i64::from(gate.auth.pair_expires);
        let id = self
            .since
            .form_pairing(&form, &account.name, self.now(), lifetime)
            .ok_or_else(|| {
                Problem::new(
                    403,
                    "forbidden",
                    "This form is not one this server gave you, or it is too old: open the page again.",
                )
            })?;
        match action.as_str() {
            "approve" => {
                let granted = self.approve_pairing(&id, &account.name, Some(&scopes), None)?;
                Ok(Self::pair_html(&format!(
                    "<p>Approved: the device may use {}. It collects its token by itself.</p>",
                    html_escape(&granted.join(", "))
                )))
            }
            "refuse" => {
                if self.refuse_pairing(&id) {
                    Ok(Self::pair_html("<p>Refused: the device is told so.</p>"))
                } else {
                    Err(Problem::not_found("No such pairing is waiting."))
                }
            }
            _ => Err(Problem::bad_request("The action is approve or refuse.")),
        }
    }
}

/// The address a limit counts: an IPv4-mapped IPv6 address as its IPv4 one, any other IPv6
/// address as its /64, since a network hands a host a whole /64 and a limit per full
/// address is one a client walks around.
pub(super) fn limiter_key(ip: IpAddr) -> IpAddr {
    match unmap(ip) {
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(octets.into())
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

pub(super) fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}
