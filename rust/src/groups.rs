//! One account's devices together (SPEC.md § 28): what a device seals for the
//! others, and what it concludes from what it reads.
//!
//! A server is a letterbox that reads nothing. Each device seals its documents
//! with the group key, made from the save key of § 9.4, sends what changed with
//! [`Client::group_exchange`](crate::client::Client::group_exchange), and takes
//! the others'. What to do with them is the app's: these functions hold the
//! rules that every app shares. The group key, which seals and opens, needs the
//! feature `e2e`. Vectors: `vectors/groups.json`.
//!
//! The library keeps nothing: the highest `seq` taken of each member and name
//! (L-28-22), the device under which a member was first taken (L-28-28) and the
//! largest count of a period (L-28-31) are the app's to keep across restarts.

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::bytes::{to_base64, to_hex};
use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::limits::load_json;
use crate::vocabulary::pattern;

/// The first bytes of a sealed document, `lantern-group-e2e-1`.
pub const MAGIC: &[u8; 8] = b"LTNGRP01";
/// The largest sealed document, in bytes (L-28-10).
pub const SEALED_LIMIT: usize = 16384;
/// The most names a device keeps for one homebrew (L-28-10).
pub const NAMES_LIMIT: usize = 16;
/// The smallest sealed document: the first bytes, the key id, the nonce and the
/// tag (L-28-9).
pub const SEALED_LEAST: usize = 56;
/// The time between two exchanges while what is shared is in use (L-28-35).
pub const IN_USE: Duration = Duration::from_secs(60);
/// The time between two exchanges otherwise (L-28-35).
pub const AT_REST: Duration = Duration::from_secs(300);
/// The least time between two exchanges otherwise (L-28-36).
pub const LEAST_INTERVAL: Duration = Duration::from_secs(30);
/// The largest `seq`.
pub const SEQ_LIMIT: i64 = 9_007_199_254_740_991;

static NAME: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[a-z][a-z0-9_]{0,31}$"));
static MEMBER: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[0-9a-z_-]{1,32}$"));

/// Whether `name` names a document of a group.
#[must_use]
pub fn is_name(name: &str) -> bool {
    NAME.is_match(name)
}

/// A document as it is sent: its name, its turn and its sealed bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedDocument {
    /// Its name.
    pub name: String,
    /// Its turn.
    pub seq: i64,
    /// The sealed bytes.
    pub sealed: Vec<u8>,
}

impl SealedDocument {
    pub(crate) fn to_json(&self) -> Value {
        serde_json::json!({ "name": self.name, "seq": self.seq, "sealed": to_base64(&self.sealed) })
    }
}

/// The key id of a sealed document, in clear; `None` for anything else.
#[must_use]
pub fn key_id_of(sealed: &[u8]) -> Option<String> {
    if sealed.len() < SEALED_LEAST || !sealed.starts_with(MAGIC) {
        return None;
    }
    sealed.get(8..16).map(to_hex)
}

/// What a document says once open.
#[derive(Debug, Clone, Default, PartialEq)]
#[non_exhaustive]
pub struct Plaintext {
    /// The app's name for the device.
    pub member: String,
    /// Of the document `presence` alone: the seconds until the sender's next
    /// exchange.
    pub every: Option<u32>,
    /// Of any other: the app's document, `None` once withdrawn.
    pub doc: Option<Map<String, Value>>,
}

fn member_ok(member: &str) -> Result<()> {
    if MEMBER.is_match(member) {
        Ok(())
    } else {
        Err(Error::field("1 to 32 of [0-9a-z_-]", "member"))
    }
}

fn written<S: Serialize + ?Sized>(value: &S) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::document("a group's document cannot be written"))
}

/// The plaintext of the document `presence`, sent anew at each exchange
/// (L-28-23).
///
/// # Errors
///
/// When `member` is not of the form, or `every` is not 30 to 900.
pub fn presence(member: &str, every: u32) -> Result<Vec<u8>> {
    #[derive(Serialize)]
    struct Presence<'a> {
        schema: i64,
        member: &'a str,
        every: u32,
    }
    member_ok(member)?;
    if !(30..=900).contains(&every) {
        return Err(Error::field("30 to 900 seconds", "every"));
    }
    written(&Presence {
        schema: SCHEMA,
        member,
        every,
    })
}

/// The plaintext of any other document; `doc` carries its own `schema` and
/// writes as a JSON object, or is `None` once the app withdraws it. Put no
/// password, PIN, token or key in it (L-28-17).
///
/// # Errors
///
/// When `member` is not of the form, or `doc` does not write as an object.
pub fn document<D: Serialize>(member: &str, doc: Option<&D>) -> Result<Vec<u8>> {
    #[derive(Serialize)]
    struct Document<'a, D> {
        schema: i64,
        member: &'a str,
        doc: Option<&'a D>,
    }
    member_ok(member)?;
    if let Some(doc) = doc
        && written(doc)?.first() != Some(&b'{')
    {
        return Err(Error::field("a JSON object", "doc"));
    }
    written(&Document {
        schema: SCHEMA,
        member,
        doc,
    })
}

/// What an open document says; `None`, as absent and without an error, for a
/// newer schema or another form (L-28-20). Read the `schema` of `doc` the same
/// way: it is the app's.
#[must_use]
pub fn read_plaintext(name: &str, plaintext: &[u8]) -> Option<Plaintext> {
    let said = load_json(plaintext, SEALED_LIMIT, "a group's document").ok()?;
    let said = said.as_object()?;
    if said.get("schema").and_then(Value::as_i64) != Some(SCHEMA) {
        return None;
    }
    let member = said.get("member")?.as_str()?;
    member_ok(member).ok()?;
    let mut read = Plaintext {
        member: member.to_owned(),
        ..Plaintext::default()
    };
    if name == "presence" {
        let every = u32::try_from(said.get("every")?.as_u64()?).ok()?;
        read.every = Some(every).filter(|e| (30..=900).contains(e));
        read.every?;
    } else {
        read.doc = match said.get("doc")? {
            Value::Null => None,
            Value::Object(doc) => Some(doc.clone()),
            _ => return None,
        };
    }
    Some(read)
}

/// The `seq` to send for a name: above every one sent before, and no less than
/// the clock's Unix time, `now` (L-28-21). `last`: the highest sent, or the one
/// the server says it keeps when higher.
#[must_use]
pub fn next_seq(last: Option<i64>, now: i64) -> i64 {
    now.max(last.unwrap_or(0).saturating_add(1))
}

/// Whether a document of turn `seq` is taken, `highest` being the highest taken
/// for its member and name (L-28-22).
#[must_use]
pub fn takes(highest: Option<i64>, seq: i64) -> bool {
    highest.is_none_or(|highest| seq > highest)
}

/// Whether a member is away (L-28-24). `every`: what its `presence` says, in
/// seconds; `quiet`: the time, by this device's own clock, since its `presence`
/// last took a higher `seq` than an earlier exchange gave since this process
/// started, `None` when it never did: what a first exchange gives says nothing.
#[must_use]
pub fn is_away(every: u32, quiet: Option<Duration>) -> bool {
    let most = Duration::from_secs((3 * u64::from(every)).max(180));
    quiet.is_none_or(|quiet| quiet >= most)
}

/// The names to send again, with a higher `seq`: those an answer does not list
/// at the `seq` last sent (L-28-40).
#[must_use]
pub fn to_resend(sent: &BTreeMap<String, i64>, listed: &BTreeMap<String, i64>) -> Vec<String> {
    sent.iter()
        .filter(|(name, seq)| listed.get(*name) != Some(*seq))
        .map(|(name, _)| name.clone())
        .collect()
}

/// What an exchange's answer is to a client ([`read_answer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// The server answered.
    Ok,
    /// The server is out of reach, which is no withdrawal (L-28-34).
    Unreachable,
    /// The server withdraws the service: stop applying what came by this
    /// channel alone, and say so (L-28-33).
    Withdrawn,
}

/// What an exchange's answer is to a client (L-28-33, L-28-34). `status` is
/// `None` when the server was not reached; `took_part`, whether this device
/// kept something there before; `offered`, `features.groups` of a handshake
/// taken with that token, `None` when none was.
#[must_use]
pub fn read_answer(
    status: Option<u16>,
    code: Option<&str>,
    took_part: bool,
    offered: Option<i64>,
) -> Answer {
    if offered == Some(0) {
        return Answer::Withdrawn;
    }
    match (status, code) {
        (Some(401), Some("unauthorized")) | (Some(403), Some("account_frozen")) => {
            Answer::Withdrawn
        }
        // `limits.groups_new`, for a device that never took part.
        (Some(403), Some("forbidden")) if took_part => Answer::Withdrawn,
        (Some(403), Some("forbidden")) | (Some(200..=299), _) => Answer::Ok,
        _ => Answer::Unreachable,
    }
}

/// What to do with a member's document ([`judge_member`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// Take it.
    Take,
    /// Ask the user to confirm the member, and apply nothing else of it.
    Ask,
    /// Say that the member's device changed, and take nothing until it is
    /// confirmed again.
    Changed,
    /// This device's own member.
    Ignore,
}

/// What to do with a member's document (L-28-26 to L-28-28). `confirmed`: the
/// members the user confirmed; `devices` maps a confirmed member to the
/// `device_id` it was first taken under.
#[must_use]
pub fn judge_member<S: AsRef<str>>(
    confirmed: &[S],
    devices: &BTreeMap<String, String>,
    own: &str,
    member: &str,
    device_id: &str,
) -> Judged {
    if member == own {
        Judged::Ignore
    } else if !confirmed.iter().any(|c| c.as_ref() == member) {
        Judged::Ask
    } else if devices.get(member).is_some_and(|d| d != device_id) {
        Judged::Changed
    } else {
        Judged::Take
    }
}

/// A count that only grows within a period, such as the minutes played in a
/// day: the largest taken, over every channel, never their sum (L-28-30,
/// L-28-31).
#[must_use]
pub fn day_count(taken: Option<u64>, told: &[Option<u64>]) -> Option<u64> {
    told.iter().copied().chain([taken]).flatten().max()
}

#[cfg(feature = "e2e")]
pub use key::GroupKey;

#[cfg(feature = "e2e")]
mod key {
    use std::fmt;

    use zeroize::Zeroizing;

    use super::{MAGIC, SEALED_LEAST, SEALED_LIMIT, SEQ_LIMIT, SealedDocument, is_name};
    use crate::bytes::{from_base64, from_hex, to_hex};
    use crate::client::Entropy;
    use crate::e2e::{
        KEY, NONCE, SaveKey, hkdf_sha256, xchacha20poly1305_open, xchacha20poly1305_seal,
    };
    use crate::error::{Error, Result};
    use crate::vocabulary::is_homebrew_id;

    const INFO: &[u8] = b"lantern-group-e2e-1 wrap ";

    fn refused(message: &str) -> Error {
        Error::RefusedBackup(message.to_owned())
    }

    /// The key of one homebrew's group, and its key id (§ 9.4's). A process
    /// that only exchanges is given these two ([`GroupKey::new`]) and never the
    /// save key nor its phrase (L-28-15). Never send it anywhere (L-28-14).
    #[derive(Clone)]
    pub struct GroupKey {
        homebrew: String,
        key: Zeroizing<Vec<u8>>,
        key_id: String,
    }

    impl fmt::Debug for GroupKey {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("GroupKey")
                .field("homebrew", &self.homebrew)
                .field("key_id", &self.key_id)
                .finish_non_exhaustive()
        }
    }

    impl GroupKey {
        /// The key from what a process that only exchanges is given.
        ///
        /// # Errors
        ///
        /// When `homebrew` is not a homebrew's id, the key is not 32 bytes or
        /// its id is not 16 lower-case hex digits.
        pub fn new(homebrew: &str, key: &[u8], key_id: &str) -> Result<Self> {
            if !is_homebrew_id(homebrew) {
                return Err(Error::field("a homebrew's id (SPEC.md § 8.1)", "homebrew"));
            }
            let id_ok = from_hex(key_id).is_some_and(|id| id.len() == 8 && to_hex(&id) == key_id);
            if key.len() != KEY || !id_ok {
                return Err(Error::field(
                    "a group key is 32 bytes and its key id 16 lower-case hex digits",
                    "key",
                ));
            }
            Ok(Self {
                homebrew: homebrew.to_owned(),
                key: Zeroizing::new(key.to_vec()),
                key_id: key_id.to_owned(),
            })
        }

        /// HKDF-SHA-256 of the save key, info
        /// `lantern-group-e2e-1 wrap <homebrew>`.
        ///
        /// # Errors
        ///
        /// When `homebrew` is not a homebrew's id.
        pub fn from_save_key(save_key: &SaveKey, homebrew: &str) -> Result<Self> {
            let info = [INFO, homebrew.as_bytes()].concat();
            let key = Zeroizing::new(hkdf_sha256(save_key.raw(), &info, KEY)?);
            Self::new(homebrew, &key, &save_key.key_id())
        }

        /// The homebrew of the group.
        #[must_use]
        pub fn homebrew(&self) -> &str {
            &self.homebrew
        }

        /// The 32 bytes, to give a process that only exchanges.
        #[must_use]
        pub fn key(&self) -> &[u8] {
            &self.key
        }

        /// The key id.
        #[must_use]
        pub fn key_id(&self) -> &str {
            &self.key_id
        }

        fn aad(&self, head: &[u8], device_id: &str, name: &str, seq: i64) -> Vec<u8> {
            let rest = format!("{}\n{device_id}\n{name}\n{seq}", self.homebrew);
            [head, rest.as_bytes()].concat()
        }

        /// Seals `plaintext` as this device's document `name` of turn `seq`,
        /// with a new nonce drawn from `entropy`, which must be a secure random
        /// source (L-28-16).
        ///
        /// # Errors
        ///
        /// When `name` or `seq` is not of the form, or the sealed document
        /// would be above [`SEALED_LIMIT`].
        pub fn seal(
            &self,
            device_id: &str,
            name: &str,
            seq: i64,
            plaintext: &[u8],
            entropy: &dyn Entropy,
        ) -> Result<SealedDocument> {
            if !is_name(name) {
                return Err(Error::field("not a document's name", "name"));
            }
            if !(1..=SEQ_LIMIT).contains(&seq) {
                return Err(Error::field("1 to 2^53-1", "seq"));
            }
            if plaintext.len() > SEALED_LIMIT - SEALED_LEAST {
                return Err(Error::field(
                    format!("a sealed document is {SEALED_LIMIT} bytes at most"),
                    "plaintext",
                ));
            }
            let mut nonce = [0u8; NONCE];
            entropy.fill(&mut nonce);
            let id = from_hex(&self.key_id).unwrap_or_default();
            let mut sealed = [MAGIC.as_slice(), &id, &nonce].concat();
            let aad = self.aad(&sealed, device_id, name, seq);
            sealed.extend(xchacha20poly1305_seal(&self.key, &nonce, plaintext, &aad)?);
            Ok(SealedDocument {
                name: name.to_owned(),
                seq,
                sealed,
            })
        }

        /// The plaintext of a sealed document.
        ///
        /// # Errors
        ///
        /// [`Error::RefusedBackup`] for another key, another device, name,
        /// homebrew or turn, or a changed byte: take nothing of it (L-28-18).
        /// [`key_id_of`](super::key_id_of) says which key it needs (L-28-19).
        pub fn open(
            &self,
            device_id: &str,
            name: &str,
            seq: i64,
            sealed: &[u8],
        ) -> Result<Vec<u8>> {
            let not_one = || refused("not a group's document");
            if sealed.len() < SEALED_LEAST || sealed.len() > SEALED_LIMIT {
                return Err(not_one());
            }
            let (head, body) = sealed.split_at_checked(40).ok_or_else(not_one)?;
            let (magic, rest) = head.split_at_checked(8).ok_or_else(not_one)?;
            let (id, nonce) = rest.split_at_checked(8).ok_or_else(not_one)?;
            if magic != MAGIC {
                return Err(not_one());
            }
            if to_hex(id) != self.key_id {
                return Err(refused("sealed with another key"));
            }
            let aad = self.aad(head, device_id, name, seq);
            xchacha20poly1305_open(&self.key, nonce, body, &aad)?
                .ok_or_else(|| refused("it does not open"))
        }

        /// [`open`](Self::open) of the base64 that an answer gives.
        ///
        /// # Errors
        ///
        /// As [`open`](Self::open).
        pub fn open_text(
            &self,
            device_id: &str,
            name: &str,
            seq: i64,
            sealed: &str,
        ) -> Result<Vec<u8>> {
            let raw = from_base64(sealed).ok_or_else(|| refused("not a group's document"))?;
            self.open(device_id, name, seq, &raw)
        }
    }
}
