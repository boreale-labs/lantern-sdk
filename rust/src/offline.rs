//! Permits, for when the server is away (SPEC.md § 27, `vectors/offline.json`):
//! what a server signs in advance, what a holder (a mirror, a console that
//! shares) checks before it gives a file on one, and what a client keeps and
//! decides.
//!
//! A permit is the server's word, for some days, that one device may read the
//! files of a list; it carries the root of a Merkle tree over that list, and the
//! device proves with a few hashes that a file is in it. A card is its word that
//! a certificate is one of its consoles'. What it takes back it says in a signed
//! list, [`Withdrawn`]. All three are signed by its grant key (`peers.key` in
//! its handshake), each with a purpose of its own.
//!
//! Nothing here reads a network or a file:
//! [`Client::permit`](crate::client::Client::permit) asks for one, and
//! [`server::Holder`](crate::server) is what a holder checks.

use std::collections::{BTreeMap, HashMap};
use std::ops::RangeInclusive;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::bytes::{from_base64, from_base64url, from_hex, to_base64, to_hex};
use crate::canonical::canonical_bytes;
use crate::digest::sha256;
use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::generated::models::{HandshakePeers, OfflineMirror, OfflineWithdrawn};
use crate::limits::{IJSON_INTEGER, JSON_DOCUMENT, load_json};
use crate::peers::{MIRRORS_LIMIT, grant_key, is_peer_uid, lower_hex, mirror_allowed};
use crate::signatures::{DeviceKey, ed25519_verify, keyid, to_base64url};
use crate::transport::Headers;
use crate::vocabulary::pattern;

/// The purpose of a permit.
pub const PERMIT_PURPOSE: &str = "lantern-permit-1";
/// The purpose of a card.
pub const CARD_PURPOSE: &str = "lantern-card-1";
/// The purpose of the list of what was withdrawn.
pub const WITHDRAWN_PURPOSE: &str = "lantern-withdrawn-1";
/// The bounds of `offline.lifetime`, in seconds.
pub const LIFETIME_RANGE: RangeInclusive<i64> = 3600..=30 * 86_400;
/// A good `offline.lifetime`: a week.
pub const LIFETIME: i64 = 7 * 86_400;
/// The files of a permit, at most (SPEC.md § 13).
pub const FILES_LIMIT: usize = 100_000;
/// The entries of each list of what was withdrawn, at most.
pub const WITHDRAWN_LIMIT: usize = 50_000;
/// A statement or a proof, in bytes, at most.
pub const STATEMENT_LIMIT: usize = 1024;
/// How often a holder asks its server for what was withdrawn (L-27.4-5).
pub const ASK_EVERY: Duration = Duration::from_secs(60);
/// How long it waits for the answer.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(10);
/// The seconds between a holder's time and that of a request on a permit, at most (L-27.4-3).
pub const SKEW: i64 = 300;
/// The header of a request on a permit (§ 27.4) that carries it.
pub const PERMIT_HEADER: &str = "Lantern-Permit";
/// The one that proves that the file is in its list.
pub const PROOF_HEADER: &str = "Lantern-Proof";
/// The one that names the certificate of the holder it is for.
pub const HOLDER_HEADER: &str = "Lantern-Holder";
/// The [`HOLDER_HEADER`] of a request over plain HTTP, on loopback.
pub const NO_CERTIFICATE: &str = "none";

/// The headers that the signature of a request on a permit covers after its address, in this order.
pub(crate) const COVERED: [&str; 3] = ["lantern-permit", "lantern-proof", "lantern-holder"];

/// The length of an Ed25519 signature, in base64url without padding.
const SIGNATURE_TEXT: usize = 86;
/// The proofs a [`KeptPermit`] remembers at most: each range of a file carries its own.
const PROOFS_KEPT: usize = 1024;

static PROOF: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^(0|[1-9][0-9]{0,5});path=:([A-Za-z0-9+/]*={0,2}):$"));

fn url_safe(text: &str, lengths: RangeInclusive<usize>) -> bool {
    lengths.contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Whether `text` is of the form of an account in a permit (§ 27.1).
#[must_use]
pub fn is_permit_account(text: &str) -> bool {
    url_safe(text, 8..=64)
}

/// A time in Unix seconds, or a number of things.
fn count(value: Option<&Value>) -> Option<i64> {
    let number = value?.as_u64().filter(|n| *n <= IJSON_INTEGER)?;
    i64::try_from(number).ok()
}

// The list of a permit, and the tree over it (SPEC.md § 27.2, RFC 9162 § 2.1).

type Hash = [u8; 32];

fn leaf(sha256_hex: &str) -> Hash {
    let mut raw = vec![0];
    raw.extend(from_hex(sha256_hex).unwrap_or_default());
    sha256(&raw)
}

fn node(left: &Hash, right: &Hash) -> Hash {
    let mut raw = [1; 65];
    let (_, hashes) = raw.split_at_mut(1);
    let (first, second) = hashes.split_at_mut(32);
    first.copy_from_slice(left);
    second.copy_from_slice(right);
    sha256(&raw)
}

/// The level above `row`: a last hash without a neighbour goes up as it is, which makes RFC 9162's tree.
fn above(row: &[Hash]) -> Vec<Hash> {
    row.chunks(2)
        .filter_map(|pair| match pair {
            [left, right] => Some(node(left, right)),
            [alone] => Some(*alone),
            _ => None,
        })
        .collect()
}

/// The root of the tree over a permit's list, in hex: the SHA-256 of its files,
/// each once, in ascending order.
#[must_use]
pub fn files_root(files: &[String]) -> String {
    let mut row: Vec<Hash> = files.iter().map(|f| leaf(f)).collect();
    while row.len() > 1 {
        row = above(&row);
    }
    to_hex(&row.first().copied().unwrap_or_else(|| sha256(b"")))
}

/// [`PROOF_HEADER`] for a file of the list (§ 27.4): its place, and the hashes
/// that lead from it to the root.
///
/// # Errors
///
/// [`Error::Document`] for a file that the list does not have.
pub fn file_proof(files: &[String], sha256_hex: &str) -> Result<String> {
    let place = files
        .binary_search_by(|f| f.as_str().cmp(sha256_hex))
        .map_err(|_| Error::document("the permit does not list this file"))?;
    let mut row: Vec<Hash> = files.iter().map(|f| leaf(f)).collect();
    let (mut at, mut path) = (place, Vec::new());
    while row.len() > 1 {
        if let Some(beside) = row.get(at ^ 1) {
            path.extend_from_slice(beside);
        }
        row = above(&row);
        at >>= 1;
    }
    Ok(format!("{place};path=:{}:", to_base64(&path)))
}

/// The place and the hashes of a [`PROOF_HEADER`]; `None` when it is not one.
#[must_use]
pub fn read_proof(text: &str) -> Option<(i64, Vec<[u8; 32]>)> {
    if text.len() > STATEMENT_LIMIT {
        return None;
    }
    let found = PROOF.captures(text.trim())?;
    let written = found.get(2)?.as_str();
    let raw = from_base64(written).filter(|raw| to_base64(raw) == written)?;
    let path = raw
        .chunks(32)
        .map(|hash| Hash::try_from(hash).ok())
        .collect::<Option<Vec<_>>>()?;
    Some((found.get(1)?.as_str().parse().ok()?, path))
}

/// Whether `path` leads from the file `sha256_hex`, at `place` of `count`, to
/// `root` (RFC 9162 § 2.1.3.2).
#[must_use]
pub fn proof_leads(
    sha256_hex: &str,
    place: i64,
    count: i64,
    path: &[[u8; 32]],
    root: &str,
) -> bool {
    if !lower_hex(sha256_hex) || place < 0 || place >= count {
        return false;
    }
    let (mut f, mut s, mut hash) = (place, count - 1, leaf(sha256_hex));
    for beside in path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            hash = node(beside, &hash);
            while f != 0 && f & 1 == 0 {
                (f, s) = (f >> 1, s >> 1);
            }
        } else {
            hash = node(&hash, beside);
        }
        (f, s) = (f >> 1, s >> 1);
    }
    s == 0 && to_hex(&hash) == root
}

// Statements (SPEC.md § 27.1, § 27.5): `<payload>.<signature>`, as a grant is written.

/// What a permit states: whose key may read which list, of which server, from
/// when until when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermitPayload {
    /// The same for the devices of one account; it says nothing else.
    pub account: String,
    /// How many files the list has.
    pub count: i64,
    /// Its end, in Unix seconds.
    pub exp: i64,
    /// When it was made.
    pub iat: i64,
    /// The public key of the device it is for.
    pub key: [u8; 32],
    /// The root of the tree over its list, in hex.
    pub root: String,
    /// The server's `uid`.
    pub uid: String,
}

/// What a card states: that the peer `peer` of the server `uid` has the
/// certificate `spki`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardPayload {
    /// Its end, in Unix seconds.
    pub exp: i64,
    /// When it was made.
    pub iat: i64,
    /// The peer's own uid.
    pub peer: String,
    /// The SHA-256 of its certificate's key, in hex.
    pub spki: String,
    /// The server's `uid`.
    pub uid: String,
}

fn sign_statement(key: &DeviceKey, document: &Value) -> Result<String> {
    let payload = canonical_bytes(document)?;
    let signature = to_base64url(&key.sign(&payload));
    Ok(format!("{}.{signature}", to_base64url(&payload)))
}

/// A permit signed by the server's grant key.
///
/// # Errors
///
/// [`Error::Document`] for an account or a root that is not of its form.
pub fn sign_permit(key: &DeviceKey, permit: &PermitPayload) -> Result<String> {
    if !is_permit_account(&permit.account) || !lower_hex(&permit.root) {
        return Err(Error::document(
            "a permit names an account by 8 to 64 characters of base64url, and a list by its root",
        ));
    }
    sign_statement(
        key,
        &json!({
            "account": permit.account, "count": permit.count, "exp": permit.exp, "iat": permit.iat,
            "key": to_base64(&permit.key), "purpose": PERMIT_PURPOSE, "root": permit.root, "uid": permit.uid,
        }),
    )
}

/// A card signed by the server's grant key.
///
/// # Errors
///
/// [`Error::Document`] for a peer or a fingerprint that is not of its form.
pub fn sign_card(key: &DeviceKey, card: &CardPayload) -> Result<String> {
    if !is_peer_uid(&card.peer) || !lower_hex(&card.spki) {
        return Err(Error::document(
            "a card names a peer by its uid, and its certificate by a SHA-256 in lower-case hex",
        ));
    }
    sign_statement(
        key,
        &json!({
            "exp": card.exp, "iat": card.iat, "peer": card.peer, "purpose": CARD_PURPOSE,
            "spki": card.spki, "uid": card.uid,
        }),
    )
}

/// The members of a statement of this purpose that the server `uid` signed, by
/// its very bytes, when it has `names` and no other.
fn read_statement(
    text: &str,
    purpose: &str,
    names: &[&str],
    uid: &str,
    key: &[u8],
) -> Option<Map<String, Value>> {
    if text.len() > STATEMENT_LIMIT {
        return None;
    }
    let (body, signature) = text.split_once('.')?;
    if signature.len() != SIGNATURE_TEXT {
        return None;
    }
    let (payload, signature) = (from_base64url(body)?, from_base64url(signature)?);
    let document = load_json(&payload, STATEMENT_LIMIT, "statement").ok()?;
    if canonical_bytes(&document).ok()? != payload {
        return None;
    }
    let Value::Object(members) = document else {
        return None;
    };
    let said = |name: &str| members.get(name).and_then(Value::as_str);
    let whole = members.len() == names.len() && names.iter().all(|n| members.contains_key(*n));
    if !whole || said("purpose") != Some(purpose) || said("uid") != Some(uid) {
        return None;
    }
    ed25519_verify(key, &payload, &signature).then_some(members)
}

/// What a permit states, when the server `uid` signed it with its grant key
/// `key`; `None` otherwise. Its end is the caller's to check, by its own time.
#[must_use]
pub fn read_permit(text: &str, uid: &str, key: &[u8]) -> Option<PermitPayload> {
    let names = [
        "account", "count", "exp", "iat", "key", "purpose", "root", "uid",
    ];
    let members = read_statement(text, PERMIT_PURPOSE, &names, uid, key)?;
    let said = |name: &str| members.get(name).and_then(Value::as_str);
    let permit = PermitPayload {
        account: said("account")?.to_owned(),
        count: count(members.get("count"))?,
        exp: count(members.get("exp"))?,
        iat: count(members.get("iat"))?,
        key: from_base64(said("key")?)?.try_into().ok()?,
        root: said("root")?.to_owned(),
        uid: uid.to_owned(),
    };
    (is_permit_account(&permit.account) && lower_hex(&permit.root)).then_some(permit)
}

/// What a card states, when the server `uid` signed it with its grant key
/// `key`; `None` otherwise.
#[must_use]
pub fn read_card(text: &str, uid: &str, key: &[u8]) -> Option<CardPayload> {
    let names = ["exp", "iat", "peer", "purpose", "spki", "uid"];
    let members = read_statement(text, CARD_PURPOSE, &names, uid, key)?;
    let said = |name: &str| members.get(name).and_then(Value::as_str);
    let card = CardPayload {
        exp: count(members.get("exp"))?,
        iat: count(members.get("iat"))?,
        peer: said("peer")?.to_owned(),
        spki: said("spki")?.to_owned(),
        uid: uid.to_owned(),
    };
    (!card.peer.is_empty() && lower_hex(&card.spki)).then_some(card)
}

// What was withdrawn (SPEC.md § 27.3).

/// What a server took back, in Unix seconds: a permit made at that time or
/// before opens nothing (of that device), or not that file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Withdrawn {
    /// When the list last changed.
    pub iat: i64,
    /// A device's `keyid`, and when.
    pub keys: BTreeMap<String, i64>,
    /// A file's SHA-256, and when.
    pub files: BTreeMap<String, i64>,
}

impl Withdrawn {
    /// Whether the permit no longer opens the file.
    #[must_use]
    pub fn ends(&self, permit: &PermitPayload, sha256_hex: &str) -> bool {
        let since = |at: Option<&i64>| at.is_some_and(|at| *at >= permit.iat);
        since(self.keys.get(&keyid(&permit.key))) || since(self.files.get(sha256_hex))
    }
}

/// The document of `GET <base>/v1/offline/withdrawn`, signed by the server's grant key.
///
/// # Errors
///
/// [`Error::Document`] when it cannot be written.
pub fn sign_withdrawn(
    key: &DeviceKey,
    uid: &str,
    withdrawn: &Withdrawn,
) -> Result<OfflineWithdrawn> {
    let pairs = |entries: &BTreeMap<String, i64>| -> Vec<Vec<Value>> {
        entries
            .iter()
            .map(|(name, at)| vec![json!(name), json!(at)])
            .collect()
    };
    let (keys, files) = (pairs(&withdrawn.keys), pairs(&withdrawn.files));
    let body = canonical_bytes(&json!({
        "schema": SCHEMA, "purpose": WITHDRAWN_PURPOSE, "uid": uid, "iat": withdrawn.iat,
        "keys": keys, "files": files,
    }))?;
    Ok(OfflineWithdrawn {
        schema: SCHEMA,
        purpose: WITHDRAWN_PURPOSE.to_owned(),
        uid: uid.to_owned(),
        iat: withdrawn.iat,
        keys,
        files,
        signature: to_base64(&key.sign(&body)),
        extra: Map::new(),
    })
}

/// The names and times of a list of pairs, each name of its form, once, in ascending order.
fn entries(value: Option<&Value>, form: fn(&str) -> bool) -> Option<BTreeMap<String, i64>> {
    let list = value?.as_array().filter(|l| l.len() <= WITHDRAWN_LIMIT)?;
    let (mut out, mut before) = (BTreeMap::new(), "");
    for entry in list {
        let [name, at] = entry.as_array()?.as_slice() else {
            return None;
        };
        let name = name.as_str().filter(|n| form(n) && *n > before)?;
        out.insert(name.to_owned(), count(Some(at))?);
        before = name;
    }
    Some(out)
}

/// What the server `uid` withdrew, when it signed `raw`, a JSON document, with
/// its grant key `key`; `None` otherwise (L-27.4-6). A newer schema than this
/// library's is read as none.
#[must_use]
pub fn read_withdrawn(raw: &[u8], uid: &str, key: &[u8]) -> Option<Withdrawn> {
    let mut document = load_json(raw, JSON_DOCUMENT, "withdrawn").ok()?;
    let members = document.as_object_mut()?;
    let signature = members.remove("signature")?;
    let written = signature.as_str()?;
    let signature = from_base64(written).filter(|raw| to_base64(raw) == written)?;
    let said = |name: &str| members.get(name).and_then(Value::as_str);
    if said("purpose") != Some(WITHDRAWN_PURPOSE)
        || said("uid") != Some(uid)
        || count(members.get("schema")) != Some(SCHEMA)
    {
        return None;
    }
    if !ed25519_verify(key, &canonical_bytes(&document).ok()?, &signature) {
        return None;
    }
    Some(Withdrawn {
        iat: count(document.get("iat"))?,
        keys: entries(document.get("keys"), |n| url_safe(n, 43..=43))?,
        files: entries(document.get("files"), lower_hex)?,
    })
}

/// The server's answer to a holder that asks what was withdrawn
/// ([`Client::ask_withdrawn`](crate::client::Client::ask_withdrawn)).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WithdrawnAnswer {
    /// `None` when it did not answer within [`ASK_TIMEOUT`].
    pub status: Option<u16>,
    /// Its body, a JSON document.
    pub document: Vec<u8>,
    /// The time it says, in Unix seconds, when it gave one.
    pub date: Option<i64>,
}

// What a client keeps and decides (SPEC.md § 27.6).

/// What a client compares a permit with.
#[derive(Debug, Clone, Copy)]
pub struct PermitTerms<'a> {
    /// The server's `uid`, from its handshake.
    pub uid: &'a str,
    /// Its grant key.
    pub key: &'a [u8],
    /// The device's public key.
    pub device_key: &'a [u8],
    /// Its `offline.lifetime`.
    pub lifetime: i64,
    /// The time, in Unix seconds.
    pub now: i64,
}

/// Checks that the permit `text` and its list `files` are what a client keeps (L-27.2-2).
///
/// # Errors
///
/// [`Error::Document`] that says why not.
pub fn check_permit(
    text: &str,
    files: &[String],
    terms: &PermitTerms<'_>,
) -> Result<PermitPayload> {
    let Some(permit) = read_permit(text, terms.uid, terms.key) else {
        return Err(Error::document(
            "the permit is not one that this server signed",
        ));
    };
    if permit.key != terms.device_key {
        return Err(Error::document("the permit is bound to another key"));
    }
    if terms.now >= permit.exp || permit.exp > permit.iat.saturating_add(terms.lifetime) {
        return Err(Error::document(
            "the permit is past its end, or longer than offline.lifetime",
        ));
    }
    list_of(&permit, files)?;
    Ok(permit)
}

fn list_of(permit: &PermitPayload, files: &[String]) -> Result<()> {
    let ordered = files.is_sorted_by(|a, b| a < b);
    if files.len() > FILES_LIMIT || !ordered || !files.iter().all(|f| lower_hex(f)) {
        return Err(Error::document(
            "the list is not of SHA-256, each once, in order",
        ));
    }
    if i64::try_from(files.len()).ok() != Some(permit.count) || files_root(files) != permit.root {
        return Err(Error::document("the list is not the permit's"));
    }
    Ok(())
}

/// Whether a client sends its permit to the peer `peer` (L-27.5-7): `card` is
/// what that peer gave for the server `uid`, whose grant key is `key`;
/// `presented` is the fingerprint of the certificate of the connection that the
/// client then uses, `None` over plain HTTP; `now` is Unix seconds.
#[must_use]
pub fn vouched_for(
    card: &str,
    uid: &str,
    key: &[u8],
    peer: Option<&str>,
    presented: Option<&str>,
    now: i64,
) -> bool {
    let (Some(peer), Some(presented)) = (peer, presented) else {
        return false;
    };
    read_card(card, uid, key)
        .is_some_and(|card| card.exp >= now && card.peer == peer && card.spki == presented)
}

/// What a client does of its server's answer (L-27.6-1, L-27.6-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerStep {
    /// It goes on with the server.
    Server,
    /// The others give the file, on the permit.
    Permit,
    /// It erases the permit with its list.
    Erase,
}

/// What a client does of its server's answer: `status` is `None` when none came
/// for ten seconds, `code` its problem's.
#[must_use]
pub fn without_server(status: Option<u16>, code: Option<&str>) -> ServerStep {
    match (status, code) {
        (Some(401), _) | (Some(403), Some("account_frozen")) => ServerStep::Erase,
        (Some(500..), Some("queued")) => ServerStep::Server,
        (None | Some(500..), _) => ServerStep::Permit,
        _ => ServerStep::Server,
    }
}

/// Whether `error`, which a client's call gave, has the server's permit and its
/// list erased (L-27.6-2).
#[must_use]
pub fn erases_permit(error: &Error) -> bool {
    matches!(error, Error::Problem(said)
        if without_server(Some(said.status), said.code.as_deref()) == ServerStep::Erase)
}

/// What a client does of a holder's answer (L-27.6-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HolderStep {
    /// It keeps what it checks.
    Keep,
    /// It signs once more, with the holder's time.
    Sign,
    /// It goes on with the next one.
    Next,
}

/// What a client does of a holder's answer: `status` is `None` when none came,
/// `signed_at` is what it signed with,
/// `date` the answer's `Date`, in Unix seconds, and `again` that it was signed
/// once more already.
#[must_use]
pub fn after_holder(
    status: Option<u16>,
    signed_at: i64,
    date: Option<i64>,
    again: bool,
) -> HolderStep {
    match status {
        Some(200 | 206) => HolderStep::Keep,
        Some(403)
            if !again && date.is_some_and(|d| d.abs_diff(signed_at) > SKEW.unsigned_abs()) =>
        {
            HolderStep::Sign
        }
        _ => HolderStep::Next,
    }
}

/// The mirrors of a permit's answer that a client may ask (§ 27.1): HTTPS alone,
/// 8 at most, one with a wrong `spki` skipped, never read as one without.
#[must_use]
pub fn permit_mirrors(mirrors: &[OfflineMirror]) -> Vec<OfflineMirror> {
    let usable = |m: &&OfflineMirror| {
        m.url.starts_with("https://")
            && !m.url.contains(['?', '#'])
            && mirror_allowed(&m.url)
            && m.spki.as_deref().is_none_or(lower_hex)
    };
    mirrors
        .iter()
        .take(MIRRORS_LIMIT)
        .filter(usable)
        .map(|m| OfflineMirror {
            url: m.url.trim_end_matches('/').to_owned(),
            spki: m.spki.clone(),
            extra: Map::new(),
        })
        .collect()
}

/// What a client keeps of a server for when it is away (§ 27.6), for each
/// profile of the console, with the catalogue: the permit, its list and the
/// mirrors that came with it, and the server's `uid` and grant key, read over
/// the connection it trusts.
/// [`Client::permit`](crate::client::Client::permit) gives one.
///
/// Keep [`Self::to_json`] where the token is kept, written with the catalogue so
/// that a power cut leaves the old ones or the new ones. Erase it when its user
/// signs out or removes the server, and when [`erases_permit`] says so.
#[derive(Debug)]
pub struct KeptPermit {
    text: String,
    says: PermitPayload,
    server_key: [u8; 32],
    files: Vec<String>,
    /// The mirrors that a client may ask ([`permit_mirrors`]).
    pub mirrors: Vec<OfflineMirror>,
    /// Whether the server lets consoles give files on a permit (`offline.peers`).
    pub peers: bool,
    /// When it was given, by the server's time, in Unix seconds.
    pub asked: i64,
    proofs: Mutex<HashMap<String, String>>,
}

impl Clone for KeptPermit {
    fn clone(&self) -> Self {
        Self {
            text: self.text.clone(),
            says: self.says.clone(),
            server_key: self.server_key,
            files: self.files.clone(),
            mirrors: self.mirrors.clone(),
            peers: self.peers,
            asked: self.asked,
            proofs: Mutex::default(),
        }
    }
}

impl PartialEq for KeptPermit {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
            && self.server_key == other.server_key
            && self.says == other.says
            && self.files == other.files
            && self.mirrors == other.mirrors
            && (self.peers, self.asked) == (other.peers, other.asked)
    }
}

/// How a [`KeptPermit`] is written, the same in every language of the SDK.
#[derive(Serialize, Deserialize)]
struct Written {
    schema: i64,
    uid: String,
    key: String,
    permit: String,
    files: Vec<String>,
    #[serde(default)]
    mirrors: Vec<OfflineMirror>,
    #[serde(default)]
    peers: bool,
    #[serde(default)]
    asked: i64,
}

impl KeptPermit {
    /// What goes with the permit `text` that the server `uid` signed with its
    /// grant key `key`, and with its list.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for a permit of another server, or another list.
    pub fn new(text: &str, uid: &str, key: [u8; 32], files: Vec<String>) -> Result<Self> {
        let says = read_permit(text, uid, &key)
            .ok_or_else(|| Error::document("the permit is not one that this server signed"))?;
        list_of(&says, &files)?;
        Ok(Self {
            text: text.to_owned(),
            says,
            server_key: key,
            files,
            mirrors: Vec::new(),
            peers: false,
            asked: 0,
            proofs: Mutex::default(),
        })
    }

    /// The permit itself.
    #[must_use]
    pub fn permit(&self) -> &str {
        &self.text
    }

    /// What it states.
    #[must_use]
    pub fn says(&self) -> &PermitPayload {
        &self.says
    }

    /// The server's grant key.
    #[must_use]
    pub fn server_key(&self) -> &[u8; 32] {
        &self.server_key
    }

    /// The files it lists.
    #[must_use]
    pub fn files(&self) -> &[String] {
        &self.files
    }

    /// Whether the permit lists this file. That is not to be shown as
    /// "available": it may be that nobody nearby holds it (L-27.6-6).
    #[must_use]
    pub fn lists(&self, sha256_hex: &str) -> bool {
        self.files
            .binary_search_by(|f| f.as_str().cmp(sha256_hex))
            .is_ok()
    }

    /// Whether the permit still opens something at `now`, in Unix seconds.
    #[must_use]
    pub fn good(&self, now: i64) -> bool {
        now < self.says.exp
    }

    /// [`PROOF_HEADER`] for a file of the list.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for another file.
    pub fn proof(&self, sha256_hex: &str) -> Result<String> {
        let mut kept = self.proofs.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(proof) = kept.get(sha256_hex) {
            return Ok(proof.clone());
        }
        let proof = file_proof(&self.files, sha256_hex)?;
        if kept.len() >= PROOFS_KEPT {
            kept.clear();
        }
        kept.insert(sha256_hex.to_owned(), proof.clone());
        Ok(proof)
    }

    /// All that a request for the file `sha256_hex` carries of its device
    /// (§ 27.4), signed for `url` and for the holder whose certificate, on this
    /// very connection, has the fingerprint `presented` (L-27.6-8), `None` over
    /// plain HTTP, on loopback. A new `nonce`
    /// ([`new_nonce`](crate::signatures::new_nonce)) for each request: a holder
    /// takes one once.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for a file that is not listed, or an address or a
    /// nonce that is not one.
    #[allow(clippy::too_many_arguments)]
    pub fn headers(
        &self,
        device: &DeviceKey,
        sha256_hex: &str,
        method: &str,
        url: &str,
        presented: Option<&str>,
        created: u64,
        nonce: &str,
    ) -> Result<Headers> {
        let proof = self.proof(sha256_hex)?;
        let holder = presented.unwrap_or(NO_CERTIFICATE);
        let [permit, proves, held] = COVERED;
        let named = [
            (permit, self.text.as_str()),
            (proves, proof.as_str()),
            (held, holder),
        ];
        let signed = device.sign_naming(method, url, &named, None, &[], created, nonce)?;
        let mut headers = Headers::new();
        headers.set(PERMIT_HEADER, self.text.clone());
        headers.set(PROOF_HEADER, proof.clone());
        headers.set(HOLDER_HEADER, holder);
        headers.set("Signature-Input", signed.signature_input);
        headers.set("Signature", signed.signature);
        Ok(headers)
    }

    /// What [`Self::from_json`] reads, in every language of the SDK.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] when it cannot be written.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(&Written {
            schema: SCHEMA,
            uid: self.says.uid.clone(),
            key: to_base64(&self.server_key),
            permit: self.text.clone(),
            files: self.files.clone(),
            mirrors: self.mirrors.clone(),
            peers: self.peers,
            asked: self.asked,
        })
        .map_err(|e| Error::field(e.to_string(), "a kept permit"))
    }

    /// What [`Self::to_json`] gave, checked again whole.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for anything else, [`Error::NewerSchema`] for one
    /// that a newer library wrote: leave it as it is.
    pub fn from_json(raw: &[u8]) -> Result<Self> {
        let value = load_json(raw, JSON_DOCUMENT, "a kept permit")?;
        let doc: Written =
            crate::documents::read(value, SCHEMA, "a kept permit")?.ok_or(Error::NewerSchema {
                what: "a kept permit".to_owned(),
                schema: SCHEMA + 1,
            })?;
        let peers = HandshakePeers {
            key: doc.key,
            ..HandshakePeers::default()
        };
        let key = grant_key(&peers).ok_or_else(|| Error::field("no grant key", "key"))?;
        let mut kept = Self::new(&doc.permit, &doc.uid, key, doc.files)?;
        kept.mirrors = permit_mirrors(&doc.mirrors);
        (kept.peers, kept.asked) = (doc.peers, doc.asked);
        Ok(kept)
    }
}
