//! Messages between an account and the administrators (SPEC.md § 5.9)
//! ([`Options::messages`](super::Options::messages)).
//!
//! The server does the protocol's work: the text's form, the limits, a
//! `client_id` sent again, the events (§ 18.2), what is read, and erasing what
//! is old. A [`MessageStore`] keeps them. A server's own pages answer with
//! [`Server::write_message`], and choose by telemetry whom to write to with
//! [`Server::write_to_consoles`]. What a message may hold beyond its text is in
//! `message_parts.rs`.
//!
//! The lock of telemetry is always taken before the one of messages, never while
//! that one is held.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, RwLock};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::activity::due;
use super::admin::{no_content, typed_document};
use super::auth::{Caller, StoreError};
use super::events::{Unread, message_data};
use super::message_parts::{MessageParts, read_image, read_parts};
use super::paging::{Key, scope};
use super::pairing::{Limiter, random, slow_down};
use super::respond::{etag_matches, json_reply, query};
use super::telemetry::{StoredTelemetry, TelemetryKey};
use super::time::{format_rfc3339, parse_rfc3339};
use super::{Body, DOCUMENT_LIMIT, File, Problem, Reply, Request, Server, document_but};
use crate::digest::sha256_hex;
use crate::documents::SCHEMA;
use crate::error::Error;
use crate::generated::models::{
    AdminMessageCreate, AdminMessageRecipients, AdminMessages, Homebrew, Message, MessageAction,
    MessageAnswer, MessageBlock, MessageCreate, MessageImage, MessageRead, MessageRecipient,
    MessageRecipientAnswer, MessageSubject, MessageTarget, Messages,
};
use crate::limits::{NAME, printable};
use crate::messages::SEEN_AT_ONCE;
use crate::profiles::title_id_ok;
use crate::signatures::to_base64url;
use crate::transport::Headers;
use crate::vocabulary::{WORD, is_homebrew_id, is_platform, is_sha256_hex, pattern};

const DAY: i64 = 86_400;
/// The most consoles a message names, the most its document may.
const TARGETS: usize = 64;
/// A language tag, as § 2.2 has them.
static LANGUAGE: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$"));

/// The limits of the messages (SPEC.md § 5.9, L-5.9-18), which the handshake gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MessageLimits {
    /// The bytes of UTF-8 of a body, 512 to 4096 (2048 by default).
    pub size: usize,
    /// What one account may write in a minute, all its devices together (10 by default).
    pub per_minute: usize,
    /// What one account may write in a day (100 by default).
    pub per_day: usize,
    /// How many are kept in a conversation, and as many announcements (500 by default).
    pub kept: usize,
    /// How many days they are kept, 1 to 365 (90 by default).
    pub days: u32,
}

impl Default for MessageLimits {
    fn default() -> Self {
        Self {
            size: 2048,
            per_minute: 10,
            per_day: 100,
            kept: 500,
            days: 90,
        }
    }
}

impl MessageLimits {
    pub(super) fn valid(&self) -> Result<(), (&'static str, &'static str)> {
        if !(512..=4096).contains(&self.size) {
            return Err(("message_limits.size", "512 to 4096 bytes (SPEC.md § 5.9)"));
        }
        if self.per_minute < 1 || self.per_day < 1 || self.kept < 1 {
            return Err((
                "message_limits",
                "per_minute, per_day and kept are 1 or more (SPEC.md § 5.9)",
            ));
        }
        if !(1..=365).contains(&self.days) {
            return Err(("message_limits.days", "1 to 365 days (SPEC.md § 5.9)"));
        }
        Ok(())
    }
}

/// What a message is about, as a [`MessageStore`] keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    /// `title` or `homebrew`.
    pub kind: String,
    /// The platform's name.
    pub platform: String,
    /// The title's id, or the homebrew's.
    pub ident: String,
}

/// A message, as a [`MessageStore`] keeps it. Times are Unix seconds.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct StoredMessage {
    /// Its id (`m_…`).
    pub id: String,
    /// `account` or `server`: which side wrote it.
    pub sender: String,
    /// The account that wrote it, never shown for an administrator's.
    pub by: String,
    /// The account whose conversation it is in; `None` for an announcement.
    pub user: Option<String>,
    /// The id its writer drew for it.
    pub client_id: String,
    /// When the server received it.
    pub created: i64,
    /// Its text.
    pub body: String,
    /// The language its writer gave.
    pub language: Option<String>,
    /// The id of the message it answers.
    pub reply_to: Option<String>,
    /// What it is about.
    pub subject: Option<Subject>,
    /// `quiet`, `info` or `important`, of the server's.
    pub level: Option<String>,
    /// When it stops being of use.
    pub expires: Option<i64>,
    /// The name an administrator signs with.
    pub author: Option<String>,
    /// The name, when it was sent, of the device that sent it.
    pub device: Option<String>,
    /// Its order, which the store gives: a later message has a larger one.
    pub seq: i64,
    /// The most an administrator asks that it is shown.
    pub display: Option<String>,
    /// Its text in blocks, whose plain text is `body`.
    pub rich: Option<Vec<MessageBlock>>,
    /// The SHA-256 of its image, one the store keeps.
    pub image: Option<String>,
    /// Its buttons.
    pub actions: Option<Vec<MessageAction>>,
}

/// What is kept of a message's image, its bytes apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredImage {
    /// The SHA-256 of its bytes, by which a message names it.
    pub sha256: String,
    /// `image/png` or `image/jpeg`.
    pub media_type: String,
    /// Its width, in pixels.
    pub width: u32,
    /// Its height, in pixels.
    pub height: u32,
    /// How many bytes it has.
    pub size: usize,
}

/// An account a message of the server was written to. Times are Unix seconds, to
/// the minute.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recipient {
    /// The account's name.
    pub user: String,
    /// Whether it says which messages it saw.
    pub views: bool,
    /// When it first saw this one.
    pub seen: Option<i64>,
    /// The choice of its last answer.
    pub choice: Option<String>,
    /// When it gave it.
    pub answered: Option<i64>,
}

/// A console a message was chosen for by its telemetry (L-5.9-48).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// The console's id, of its entry (SPEC.md § 5.10).
    pub console: String,
    /// The app's id, of its entry.
    pub homebrew: String,
    /// The name of the device that sent it.
    pub device: String,
}

/// What [`MessageStore::add`] fails with for an image the store does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoSuchImage;

impl Target {
    /// Whether the entry of this key chose it, in a message of its account.
    pub(super) fn is_of(&self, key: &TelemetryKey) -> bool {
        self.console == key.console && self.homebrew == key.homebrew
    }
}

impl std::fmt::Display for NoSuchImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no such image")
    }
}

impl std::error::Error for NoSuchImage {}

impl StoredMessage {
    /// A message with nothing but its text.
    #[must_use]
    pub fn new(
        id: &str,
        sender: &str,
        by: &str,
        user: Option<&str>,
        client_id: &str,
        created: i64,
        body: &str,
    ) -> Self {
        Self {
            id: id.to_owned(),
            sender: sender.to_owned(),
            by: by.to_owned(),
            user: user.map(str::to_owned),
            client_id: client_id.to_owned(),
            created,
            body: body.to_owned(),
            language: None,
            reply_to: None,
            subject: None,
            level: None,
            expires: None,
            author: None,
            device: None,
            seq: 0,
            display: None,
            rich: None,
            image: None,
            actions: None,
        }
    }

    /// Whether both say the same thing to the same account: what a `client_id`
    /// sent again must do (L-5.9-9).
    #[must_use]
    pub fn same_content(&self, other: &Self) -> bool {
        self.user == other.user
            && self.body == other.body
            && self.language == other.language
            && self.reply_to == other.reply_to
            && self.subject == other.subject
            && self.level == other.level
            && self.expires == other.expires
            && self.author == other.author
            && self.display == other.display
            && self.rich == other.rich
            && self.image == other.image
            && self.actions == other.actions
    }
}

/// What a server keeps of messages. The server calls every method under its own
/// lock of messages. [`MemoryMessages`] holds them in memory, `SqliteMessages`
/// (feature `sqlite`) in a file.
///
/// Every method fails when the store does: the server then answers 500.
#[allow(clippy::missing_errors_doc)]
pub trait MessageStore: Send + Sync {
    /// Keeps a message as the newest, and gives it with its `seq`. `to`: the
    /// accounts an announcement reaches, those that exist now (L-5.9-17);
    /// `targets`: the consoles it was chosen for by their telemetry, `None` for a
    /// message that was not. When the same `sender` and `by` already have one with
    /// this `client_id`, gives that one and keeps nothing. Fails with
    /// [`NoSuchImage`], and keeps nothing, for an `image` the store does not have.
    fn add(
        &self,
        message: StoredMessage,
        to: &[String],
        targets: Option<&[Target]>,
    ) -> Result<StoredMessage, StoreError>;
    /// The message a sender wrote with this `client_id`.
    fn find(
        &self,
        sender: &str,
        by: &str,
        client_id: &str,
    ) -> Result<Option<StoredMessage>, StoreError>;
    /// What an account sees, the oldest first: its conversation without what it
    /// removed, and the announcements that reached it.
    fn view(&self, user: &str) -> Result<Vec<StoredMessage>, StoreError>;
    /// What the administrators see, the oldest first: everything, or one
    /// account's conversation (without the announcements), with what the account
    /// removed from its own view.
    fn every(&self, user: Option<&str>) -> Result<Vec<StoredMessage>, StoreError>;
    /// The `seq` up to which an account has read; 0 at first.
    fn read_up_to(&self, user: &str) -> Result<i64, StoreError>;
    /// Read up to `seq`; false, and nothing changed, when the account had read as far (L-5.9-14).
    fn mark_read(&self, user: &str, seq: i64) -> Result<bool, StoreError>;
    /// Removes a message from the account's view alone (L-5.9-15):
    /// [`recipients`](Self::recipients) still gives the account.
    fn hide(&self, user: &str, id: &str) -> Result<(), StoreError>;
    /// Erases the oldest beyond `kept` of an account's conversation, or of the announcements (`None`).
    fn trim(&self, user: Option<&str>, kept: usize) -> Result<(), StoreError>;
    /// Erases what was created at `until` or before, and what expired at `now` or before (L-5.9-19).
    fn purge(&self, until: i64, now: i64) -> Result<(), StoreError>;
    /// Erases an account's conversation, what it read, saw and answered, whether
    /// it shares its views, and its place among an announcement's accounts, so
    /// that one made later with its name does not see it (SPEC.md § 5.7).
    fn forget(&self, user: &str) -> Result<(), StoreError>;

    // What a message holds beyond its text. Answers and views go with their message.

    /// Keeps the account's answer to a message in place of the one before
    /// (L-5.9-46); false, and nothing changed, when it is the same choice or
    /// there is no such message.
    fn answer(&self, user: &str, id: &str, choice: &str, time: i64) -> Result<bool, StoreError>;
    /// The account's choices, by the id of the message.
    fn answers(&self, user: &str) -> Result<HashMap<String, String>, StoreError>;
    /// The account agrees to say which messages it saw, or stops: every view of
    /// it is then erased (L-5.9-58).
    fn share_views(&self, user: &str, share: bool) -> Result<(), StoreError>;
    /// Whether it agreed; false at first (L-5.9-53).
    fn shares_views(&self, user: &str) -> Result<bool, StoreError>;
    /// Erases every view, and every agreement to give them (L-5.9-58).
    fn stop_views(&self) -> Result<(), StoreError>;
    /// Keeps when the account first saw these messages, all of its view; nothing
    /// for one that does not share it (L-5.9-57).
    fn saw(&self, user: &str, ids: &[String], time: i64) -> Result<(), StoreError>;
    /// The accounts a message was written to, by name, those that removed it included.
    fn recipients(&self, id: &str) -> Result<Vec<Recipient>, StoreError>;
    /// The consoles for which the messages chosen by telemetry were, by the id of
    /// the message: those of an account's conversation, or every one. A message
    /// whose consoles all stopped is there, with none.
    fn targets(&self, user: Option<&str>) -> Result<HashMap<String, Vec<Target>>, StoreError>;
    /// Takes a console, by its entry, out of the targets of its account's
    /// messages, which stay (L-5.9-51); `None`: every console out of everyone's.
    fn untarget(&self, key: Option<&TelemetryKey>) -> Result<(), StoreError>;
    /// Keeps an image a message may name; one already kept has just come again (L-5.9-36).
    fn keep_image(&self, image: &StoredImage, data: &[u8], time: i64) -> Result<(), StoreError>;
    /// What is kept of an image.
    fn image(&self, sha256: &str) -> Result<Option<StoredImage>, StoreError>;
    /// Its bytes.
    fn image_data(&self, sha256: &str) -> Result<Option<Vec<u8>>, StoreError>;
    /// Erases the images whose last message is gone, and those that came before
    /// `before` and that no message ever named.
    fn sweep_images(&self, before: i64) -> Result<(), StoreError>;
}

/// A [`MessageStore`] in memory, for tests, demos and small servers.
#[derive(Debug, Default)]
pub struct MemoryMessages {
    table: Mutex<MessageTable>,
}

#[derive(Debug, Default)]
struct MessageTable {
    /// The oldest first.
    messages: Vec<StoredMessage>,
    /// An announcement's accounts, by its id.
    to: HashMap<String, HashSet<String>>,
    hidden: HashSet<String>,
    read: HashMap<String, i64>,
    /// The accounts that removed an announcement, by its id.
    removed: HashMap<String, HashSet<String>>,
    /// The choices and when they came, by message, then by account.
    answers: HashMap<String, HashMap<String, (String, i64)>>,
    seen: HashMap<String, HashMap<String, i64>>,
    views: HashSet<String>,
    /// The consoles of the messages chosen by telemetry, by the message's id.
    targets: HashMap<String, Vec<Target>>,
    images: HashMap<String, KeptImage>,
    seq: i64,
}

#[derive(Debug)]
struct KeptImage {
    image: StoredImage,
    data: Vec<u8>,
    /// When it came last.
    came: i64,
    /// Whether a message named it.
    used: bool,
}

impl MessageTable {
    fn drop_where(&mut self, old: impl Fn(&StoredMessage) -> bool) {
        let Self {
            messages,
            to,
            hidden,
            removed,
            answers,
            seen,
            targets,
            ..
        } = self;
        messages.retain(|m| {
            let gone = old(m);
            if gone {
                to.remove(&m.id);
                hidden.remove(&m.id);
                removed.remove(&m.id);
                answers.remove(&m.id);
                seen.remove(&m.id);
                targets.remove(&m.id);
            }
            !gone
        });
    }
}

impl MemoryMessages {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, MessageTable> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl MessageStore for MemoryMessages {
    fn add(
        &self,
        mut message: StoredMessage,
        to: &[String],
        targets: Option<&[Target]>,
    ) -> Result<StoredMessage, StoreError> {
        let mut table = self.lock();
        if let Some(old) = table.messages.iter().find(|m| {
            m.sender == message.sender && m.by == message.by && m.client_id == message.client_id
        }) {
            return Ok(old.clone());
        }
        if let Some(image) = &message.image {
            table.images.get_mut(image).ok_or(NoSuchImage)?.used = true;
        }
        table.seq += 1;
        message.seq = table.seq;
        table.messages.push(message.clone());
        if message.user.is_none() {
            table
                .to
                .insert(message.id.clone(), to.iter().cloned().collect());
        }
        if let Some(targets) = targets {
            table.targets.insert(message.id.clone(), targets.to_vec());
        }
        Ok(message)
    }

    fn find(
        &self,
        sender: &str,
        by: &str,
        client_id: &str,
    ) -> Result<Option<StoredMessage>, StoreError> {
        Ok(self
            .lock()
            .messages
            .iter()
            .find(|m| m.sender == sender && m.by == by && m.client_id == client_id)
            .cloned())
    }

    fn view(&self, user: &str) -> Result<Vec<StoredMessage>, StoreError> {
        let table = self.lock();
        Ok(table
            .messages
            .iter()
            .filter(|m| match &m.user {
                None => table.to.get(&m.id).is_some_and(|to| to.contains(user)),
                Some(of) => of == user && !table.hidden.contains(&m.id),
            })
            .cloned()
            .collect())
    }

    fn every(&self, user: Option<&str>) -> Result<Vec<StoredMessage>, StoreError> {
        Ok(self
            .lock()
            .messages
            .iter()
            .filter(|m| user.is_none() || m.user.as_deref() == user)
            .cloned()
            .collect())
    }

    fn read_up_to(&self, user: &str) -> Result<i64, StoreError> {
        Ok(self.lock().read.get(user).copied().unwrap_or(0))
    }

    fn mark_read(&self, user: &str, seq: i64) -> Result<bool, StoreError> {
        let mut table = self.lock();
        let read = table.read.entry(user.to_owned()).or_insert(0);
        let further = seq > *read;
        *read = seq.max(*read);
        Ok(further)
    }

    fn hide(&self, user: &str, id: &str) -> Result<(), StoreError> {
        let mut table = self.lock();
        if let Some(to) = table.to.get_mut(id) {
            if to.remove(user) {
                let removed = table.removed.entry(id.to_owned()).or_default();
                removed.insert(user.to_owned());
            }
        } else if table
            .messages
            .iter()
            .any(|m| m.id == id && m.user.as_deref() == Some(user))
        {
            table.hidden.insert(id.to_owned());
        }
        Ok(())
    }

    fn trim(&self, user: Option<&str>, kept: usize) -> Result<(), StoreError> {
        let mut table = self.lock();
        let same: Vec<i64> = table
            .messages
            .iter()
            .filter(|m| m.user.as_deref() == user)
            .map(|m| m.seq)
            .collect();
        if let Some(last) = same
            .len()
            .checked_sub(kept + 1)
            .and_then(|at| same.get(at))
            .copied()
        {
            table.drop_where(|m| m.user.as_deref() == user && m.seq <= last);
        }
        Ok(())
    }

    fn purge(&self, until: i64, now: i64) -> Result<(), StoreError> {
        self.lock()
            .drop_where(|m| m.created <= until || m.expires.is_some_and(|e| e <= now));
        Ok(())
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        let mut table = self.lock();
        table.drop_where(|m| m.user.as_deref() == Some(user));
        table.read.remove(user);
        table.views.remove(user);
        for to in table.to.values_mut() {
            to.remove(user);
        }
        for removed in table.removed.values_mut() {
            removed.remove(user);
        }
        for answers in table.answers.values_mut() {
            answers.remove(user);
        }
        for seen in table.seen.values_mut() {
            seen.remove(user);
        }
        Ok(())
    }

    fn answer(&self, user: &str, id: &str, choice: &str, time: i64) -> Result<bool, StoreError> {
        let mut table = self.lock();
        if table.messages.iter().all(|m| m.id != id) {
            return Ok(false);
        }
        let answers = table.answers.entry(id.to_owned()).or_default();
        if answers.get(user).is_some_and(|(old, _)| old == choice) {
            return Ok(false);
        }
        answers.insert(user.to_owned(), (choice.to_owned(), time));
        Ok(true)
    }

    fn answers(&self, user: &str) -> Result<HashMap<String, String>, StoreError> {
        Ok(self
            .lock()
            .answers
            .iter()
            .filter_map(|(id, answers)| Some((id.clone(), answers.get(user)?.0.clone())))
            .collect())
    }

    fn share_views(&self, user: &str, share: bool) -> Result<(), StoreError> {
        let mut table = self.lock();
        if share {
            table.views.insert(user.to_owned());
            return Ok(());
        }
        table.views.remove(user);
        for seen in table.seen.values_mut() {
            seen.remove(user);
        }
        Ok(())
    }

    fn shares_views(&self, user: &str) -> Result<bool, StoreError> {
        Ok(self.lock().views.contains(user))
    }

    fn stop_views(&self) -> Result<(), StoreError> {
        let mut table = self.lock();
        table.views.clear();
        table.seen.clear();
        Ok(())
    }

    fn saw(&self, user: &str, ids: &[String], time: i64) -> Result<(), StoreError> {
        let mut table = self.lock();
        let MessageTable {
            messages,
            seen,
            views,
            ..
        } = &mut *table;
        if views.contains(user) {
            for m in messages.iter().filter(|m| ids.contains(&m.id)) {
                let seen = seen.entry(m.id.clone()).or_default();
                seen.entry(user.to_owned()).or_insert(time);
            }
        }
        Ok(())
    }

    fn recipients(&self, id: &str) -> Result<Vec<Recipient>, StoreError> {
        let table = self.lock();
        let Some(message) = table.messages.iter().find(|m| m.id == id) else {
            return Ok(Vec::new());
        };
        let users: BTreeSet<&String> = match &message.user {
            Some(user) => BTreeSet::from([user]),
            None => [&table.to, &table.removed]
                .into_iter()
                .filter_map(|by_message| by_message.get(id))
                .flatten()
                .collect(),
        };
        Ok(users
            .into_iter()
            .map(|user| {
                let answer = table.answers.get(id).and_then(|a| a.get(user));
                Recipient {
                    user: user.clone(),
                    views: table.views.contains(user),
                    seen: table.seen.get(id).and_then(|s| s.get(user)).copied(),
                    choice: answer.map(|(choice, _)| choice.clone()),
                    answered: answer.map(|(_, time)| *time),
                }
            })
            .collect())
    }

    fn targets(&self, user: Option<&str>) -> Result<HashMap<String, Vec<Target>>, StoreError> {
        let table = self.lock();
        let of = table
            .messages
            .iter()
            .filter(|m| user.is_none() || m.user.as_deref() == user);
        Ok(of
            .filter_map(|m| Some((m.id.clone(), table.targets.get(&m.id)?.clone())))
            .collect())
    }

    fn untarget(&self, key: Option<&TelemetryKey>) -> Result<(), StoreError> {
        let mut table = self.lock();
        let MessageTable {
            messages, targets, ..
        } = &mut *table;
        let Some(key) = key else {
            targets.values_mut().for_each(Vec::clear);
            return Ok(());
        };
        for m in messages
            .iter()
            .filter(|m| m.user.as_deref() == Some(&key.user))
        {
            if let Some(targets) = targets.get_mut(&m.id) {
                targets.retain(|t| !t.is_of(key));
            }
        }
        Ok(())
    }

    fn keep_image(&self, image: &StoredImage, data: &[u8], time: i64) -> Result<(), StoreError> {
        self.lock()
            .images
            .entry(image.sha256.clone())
            .and_modify(|kept| kept.came = time)
            .or_insert_with(|| KeptImage {
                image: image.clone(),
                data: data.to_vec(),
                came: time,
                used: false,
            });
        Ok(())
    }

    fn image(&self, sha256: &str) -> Result<Option<StoredImage>, StoreError> {
        Ok(self.lock().images.get(sha256).map(|k| k.image.clone()))
    }

    fn image_data(&self, sha256: &str) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.lock().images.get(sha256).map(|k| k.data.clone()))
    }

    fn sweep_images(&self, before: i64) -> Result<(), StoreError> {
        let mut table = self.lock();
        let MessageTable {
            messages, images, ..
        } = &mut *table;
        let held: HashSet<&String> = messages.iter().filter_map(|m| m.image.as_ref()).collect();
        images.retain(|sha256, kept| held.contains(sha256) || !(kept.used || kept.came < before));
        Ok(())
    }
}

/// The messages as the server keeps them: the store, the limits, and the lock
/// the rules are applied under.
pub(super) struct Mailbox {
    store: Arc<dyn MessageStore>,
    pub(super) limits: MessageLimits,
    /// What the administrators' messages may hold beyond a text; written under
    /// the lock of `state` alone.
    parts: RwLock<Arc<MessageParts>>,
    state: Mutex<MailState>,
}

/// How many messages an account sees, how many of the server's it has not read,
/// and how many of these are of the level `quiet`, on a server that has it.
#[derive(Debug, Clone, Copy)]
pub(super) struct MessageTotals {
    pub messages: i64,
    pub unread: i64,
    pub quiet: Option<i64>,
}

struct MailState {
    minute: Limiter<String>,
    day: Limiter<String>,
    purged: Option<i64>,
}

impl Mailbox {
    pub(super) fn new(
        store: Arc<dyn MessageStore>,
        limits: MessageLimits,
        parts: MessageParts,
        telemetry: bool,
    ) -> Result<Self, StoreError> {
        if !parts.views {
            store.stop_views()?;
        }
        if !telemetry {
            store.untarget(None)?; // nothing is shared any more (L-5.9-51)
        }
        Ok(Self {
            store,
            limits,
            parts: RwLock::new(Arc::new(parts)),
            state: Mutex::new(MailState {
                minute: Limiter::new(limits.per_minute, 60),
                day: Limiter::new(limits.per_day, DAY),
                purged: None,
            }),
        })
    }

    pub(super) fn parts(&self) -> Arc<MessageParts> {
        Arc::clone(&self.parts.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The parts from now on; without `views`, every view and every agreement to
    /// give them is erased (L-5.9-58).
    fn set_parts(&self, parts: MessageParts) -> Result<(), StoreError> {
        let _only_one = self.lock();
        let views = parts.views;
        *self.parts.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(parts);
        if views {
            return Ok(());
        }
        self.store.stop_views()
    }

    fn lock(&self) -> MutexGuard<'_, MailState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A console may be chosen no more: the messages that were for it say so no
    /// longer (L-5.9-51). Called under the lock of telemetry.
    pub(super) fn unchosen(&self, key: &TelemetryKey) -> Result<(), StoreError> {
        let _only_one = self.lock();
        self.store.untarget(Some(key))
    }

    fn until(&self, now: i64) -> i64 {
        now - i64::from(self.limits.days) * DAY
    }

    /// Those not yet to be erased: none is shown past its time, whenever it is erased.
    fn live(&self, mut found: Vec<StoredMessage>, now: i64) -> Vec<StoredMessage> {
        let until = self.until(now);
        found.retain(|m| m.created > until && m.expires.is_none_or(|e| e > now));
        found
    }

    fn purge(&self, state: &mut MailState, now: i64) -> Result<(), StoreError> {
        if due(&mut state.purged, now) {
            self.erase_old(now)?;
        }
        Ok(())
    }

    fn erase_old(&self, now: i64) -> Result<(), StoreError> {
        self.store.purge(self.until(now), now)?;
        self.sweep_images(now)
    }

    /// Erases the images whose last message is gone, and those no message named
    /// within a day (L-5.9-36).
    fn sweep_images(&self, now: i64) -> Result<(), StoreError> {
        self.store.sweep_images(now - DAY)
    }

    /// What an account sees, the oldest first. Called under the lock.
    fn view(
        &self,
        state: &mut MailState,
        user: &str,
        now: i64,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        self.purge(state, now)?;
        Ok(self.live(self.store.view(user)?, now))
    }

    /// What the administrators see, the oldest first. Called under the lock.
    fn every(
        &self,
        state: &mut MailState,
        user: Option<&str>,
        now: i64,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        self.purge(state, now)?;
        Ok(self.live(self.store.every(user)?, now))
    }

    /// The totals of an account. Called under the lock.
    fn totals(
        &self,
        state: &mut MailState,
        user: &str,
        now: i64,
    ) -> Result<MessageTotals, StoreError> {
        let seen = self.view(state, user, now)?;
        let read = self.store.read_up_to(user)?;
        let count = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
        let unread = || seen.iter().filter(|m| m.sender == "server" && m.seq > read);
        let quiet = || unread().filter(|m| m.level.as_deref() == Some("quiet"));
        Ok(MessageTotals {
            messages: count(seen.len()),
            unread: count(unread().count()),
            quiet: self.parts().quiet.then(|| count(quiet().count())),
        })
    }
}

/// The subject a message is given: its form alone is checked, never whether the
/// library has it (L-5.9-12). `None` for a kind of a later version, left out
/// while the message goes; 400 for one not of its form.
fn subject_of(value: Option<&Value>) -> Result<Option<Subject>, Problem> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let text = |key: &str| value.get(key).and_then(Value::as_str);
    let kind = text("kind").unwrap_or("");
    if let Some(platform) = text("platform").filter(|p| is_platform(p)) {
        let ident = match kind {
            "title" => text("title_id").filter(|id| title_id_ok(platform, id)),
            "homebrew" => text("homebrew").filter(|id| is_homebrew_id(id)),
            _ => None,
        };
        if let Some(ident) = ident {
            return Ok(Some(Subject {
                kind: kind.to_owned(),
                platform: platform.to_owned(),
                ident: ident.to_owned(),
            }));
        }
    }
    if WORD.is_match(kind) && !matches!(kind, "title" | "homebrew") {
        return Ok(None);
    }
    Err(Problem::bad_request(
        "subject is {kind: title, platform, title_id} or {kind: homebrew, platform, homebrew}.",
    ))
}

/// A `client_id`: 16 to 64 letters, digits, `_` and `-`.
pub(crate) fn client_id_ok(id: &str) -> bool {
    (16..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// A message as its writer gives it: its document, and its subject, read apart
/// so that one of a later version does not refuse the message.
struct Written {
    message: MessageCreate,
    subject: Option<Subject>,
}

const CLIENT_ID: &str = "client_id is 16 to 64 letters, digits, _ and -, drawn for this message.";

/// A message of the server once kept: whether it is new, and the accounts to tell.
struct Kept {
    message: StoredMessage,
    new: bool,
    to: Vec<String>,
}

/// The consoles a message names: each once, whichever of its apps it was chosen by.
fn targets_doc(targets: &[Target]) -> Option<Vec<MessageTarget>> {
    let mut out: Vec<MessageTarget> = Vec::new();
    for target in targets {
        if out.len() < TARGETS && out.iter().all(|t| t.console != target.console) {
            out.push(MessageTarget {
                console: target.console.clone(),
                device: target.device.clone(),
                extra: Map::new(),
            });
        }
    }
    Some(out).filter(|out| !out.is_empty())
}

/// Whom a message is for, and what shows it: the library's names and what a cap hides.
struct Reader<'a> {
    request: &'a Request,
    caller: &'a Caller,
    hider: super::caps::Hider,
    admin: bool,
    read: i64,
    /// The account's own answers, by message.
    chosen: HashMap<String, String>,
    /// The consoles of the messages chosen by telemetry, by message.
    targets: HashMap<String, Vec<Target>>,
    parts: Arc<MessageParts>,
}

/// The time of an answer or of a view: to the minute.
fn minute(now: i64) -> i64 {
    now.div_euclid(60) * 60
}

/// The level given of a message of the server: `info` for one that is not
/// announced (L-5.9-25).
fn level_of(m: &StoredMessage, parts: &MessageParts) -> &'static str {
    parts
        .levels()
        .into_iter()
        .find(|level| m.level.as_deref() == Some(level))
        .unwrap_or("info")
}

/// The message `id` of what an account sees; 404 for another.
fn in_view<'a>(view: &'a [StoredMessage], id: &str) -> Result<&'a StoredMessage, Problem> {
    view.iter()
        .find(|m| m.id == id)
        .ok_or_else(|| Problem::not_found("No such message."))
}

impl Server {
    fn mailbox(&self) -> Result<&Mailbox, Problem> {
        self.messages
            .as_ref()
            .ok_or_else(|| Problem::not_found("This server does not offer it."))
    }

    fn mail_failed(&self, request: &Request) -> impl Fn(StoreError) -> Problem {
        move |error| self.store_error(request, &error)
    }

    /// Erases an account's messages (SPEC.md § 5.7).
    pub(super) fn forget_messages(&self, request: &Request, user: &str) -> Result<(), Problem> {
        let Some(mail) = &self.messages else {
            return Ok(());
        };
        let _only_one = mail.lock();
        mail.store
            .forget(user)
            .and_then(|()| mail.sweep_images(self.now()))
            .map_err(self.mail_failed(request))
    }

    /// What the administrators' messages may hold beyond a text (SPEC.md § 5.9),
    /// and whether views are taken.
    #[must_use]
    pub fn message_parts(&self) -> MessageParts {
        self.parts_now().as_ref().clone()
    }

    pub(super) fn parts_now(&self) -> Arc<MessageParts> {
        self.messages
            .as_ref()
            .map_or_else(|| Arc::new(MessageParts::none()), Mailbox::parts)
    }

    /// Changes [`Options::message_parts`](super::Options::message_parts) while the
    /// server runs: a part turned off leaves every message, those written before
    /// included (L-5.9-25), and turning `views` off erases every view and every
    /// agreement to give them (L-5.9-58).
    ///
    /// # Errors
    ///
    /// When a part is not one of the specification's, or the store fails.
    pub fn set_message_parts(&self, parts: MessageParts) -> crate::Result<()> {
        parts
            .valid()
            .map_err(|(field, expected)| Error::field(expected, field))?;
        match &self.messages {
            None => Ok(()),
            Some(mail) => mail
                .set_parts(parts)
                .map_err(|error| Error::Io(error.to_string())),
        }
    }

    /// Whether an account says which messages it saw; `None` on a server that
    /// does not keep them.
    pub(super) fn shares_views(
        &self,
        request: &Request,
        user: &str,
    ) -> Result<Option<bool>, Problem> {
        let mail = self.mailbox()?;
        let _only_one = mail.lock();
        if !mail.parts().views {
            return Ok(None);
        }
        mail.store
            .shares_views(user)
            .map(Some)
            .map_err(self.mail_failed(request))
    }

    /// The account agrees to say which messages it saw, or stops (L-5.9-53).
    pub(super) fn share_views(
        &self,
        request: &Request,
        user: &str,
        share: bool,
    ) -> Result<(), Problem> {
        let mail = self.mailbox()?;
        let _only_one = mail.lock();
        if share && !mail.parts().views {
            return Err(Problem::new(
                403,
                "forbidden",
                "This server does not keep which messages were seen.",
            ));
        }
        mail.store
            .share_views(user, share)
            .map_err(self.mail_failed(request))
    }

    /// How many messages an account sees, and how many of the server's it has not read.
    pub(super) fn message_totals(
        &self,
        request: &Request,
        user: &str,
    ) -> Result<MessageTotals, Problem> {
        let mail = self.mailbox()?;
        mail.totals(&mut mail.lock(), user, self.now())
            .map_err(self.mail_failed(request))
    }

    // What is written.

    /// A message as its writer gives it, what the administrators alone may say
    /// left out; 400 or 413 when its text is not one (L-5.9-6).
    fn draft(
        &self,
        written: Written,
        sender: &str,
        by: &str,
        user: Option<&str>,
    ) -> Result<StoredMessage, Problem> {
        let gate = self.pairing_gate()?;
        let size = self.mailbox()?.limits.size;
        let Written { message, subject } = written;
        if !client_id_ok(&message.client_id) {
            return Err(Problem::bad_request(CLIENT_ID));
        }
        if message.body.trim().is_empty()
            || message.body.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(Problem::bad_request(
                "body is a plain text, not blank, its only control character the line feed.",
            ));
        }
        if message.body.len() > size {
            return Err(Problem::new(
                413,
                "too_large",
                &format!("A message is {size} bytes of UTF-8 at most."),
            ));
        }
        if message
            .language
            .as_deref()
            .is_some_and(|l| !LANGUAGE.is_match(l))
        {
            return Err(Problem::bad_request(
                "language is a language tag, such as fr or pt-BR.",
            ));
        }
        let id = format!("m_{}", to_base64url(&random(gate.auth.entropy.as_ref(), 9)));
        let mut draft = StoredMessage::new(
            &id,
            sender,
            by,
            user,
            &message.client_id,
            self.now(),
            &message.body,
        );
        draft.language = message.language;
        draft.reply_to = message.reply_to;
        draft.subject = subject;
        Ok(draft)
    }

    /// The message kept, and whether it is new. The same `client_id` again
    /// gives the one already kept, and counts for nothing (L-5.9-9); with
    /// another content, 409 (L-5.9-10). `to` and `targets`: as [`MessageStore::add`].
    fn keep_message(
        &self,
        request: &Request,
        draft: &StoredMessage,
        to: &[String],
        targets: Option<&[Target]>,
    ) -> Result<(StoredMessage, bool), Problem> {
        let mail = self.mailbox()?;
        let fail = self.mail_failed(request);
        let now = self.now();
        let replayed = |old: StoredMessage, draft: &StoredMessage| {
            if old.same_content(draft) {
                Ok((old, false))
            } else {
                Err(Problem::new(
                    409,
                    "conflict",
                    "This client_id is another message's (SPEC.md § 5.9).",
                ))
            }
        };
        let mut state = mail.lock();
        state.purged = Some(now);
        mail.erase_old(now).map_err(&fail)?;
        if let Some(old) = mail
            .store
            .find(&draft.sender, &draft.by, &draft.client_id)
            .map_err(&fail)?
        {
            return replayed(old, draft);
        }
        if let Some(answered) = &draft.reply_to {
            let view = match &draft.user {
                Some(user) if draft.sender == "account" => mail.view(&mut state, user, now),
                user => mail
                    .store
                    .every(user.as_deref())
                    .map(|all| mail.live(all, now)),
            };
            if view.map_err(&fail)?.iter().all(|m| m.id != *answered) {
                return Err(Problem::bad_request(
                    "reply_to is a message of this conversation (SPEC.md § 5.9).",
                ));
            }
        }
        if draft.sender == "account" {
            // All its devices together (L-5.9-13).
            let wait = state
                .minute
                .wait(&draft.by, now)
                .max(state.day.wait(&draft.by, now));
            if wait > 0 {
                return Err(slow_down(
                    wait,
                    &format!(
                        "At most {} messages a minute and {} a day.",
                        mail.limits.per_minute, mail.limits.per_day
                    ),
                ));
            }
            state.minute.record(draft.by.clone(), now);
            state.day.record(draft.by.clone(), now);
        }
        let kept = mail
            .store
            .add(draft.clone(), to, targets)
            .map_err(|error| {
                if error.is::<NoSuchImage>() {
                    return Problem::bad_request(
                        "image names an image sent before: send its bytes first (SPEC.md § 5.9).",
                    );
                }
                fail(error)
            })?;
        if kept.id != draft.id {
            // Another process kept it meanwhile.
            return replayed(kept, draft);
        }
        mail.store
            .trim(draft.user.as_deref(), mail.limits.kept)
            .and_then(|()| mail.sweep_images(now))
            .map_err(&fail)?;
        Ok((kept, true))
    }

    /// Writes as the administrators do, for a server's own pages (SPEC.md
    /// § 5.9): to the account `message.user`, or to everyone
    /// ([`AdminMessageCreate::to`], [`AdminMessageCreate::to_everyone`]). `by`
    /// is the administrator's account when there is one: it is never shown;
    /// `author` is the name they sign with. An empty `client_id` is drawn here.
    /// The account's devices and the administrators' get the event (§ 18.2).
    /// `display`, `rich`, `image` (what
    /// [`keep_message_image`](Self::keep_message_image) gave) and `actions` are
    /// taken only as [`Options::message_parts`](super::Options::message_parts) offers them.
    ///
    /// # Errors
    ///
    /// [`Problem`] as the route `POST <base>/v1/admin/messages` answers.
    pub fn write_message(
        &self,
        message: &AdminMessageCreate,
        by: &str,
    ) -> Result<StoredMessage, Problem> {
        let _work = self.underway.begin();
        let (message, subject) = self.own_draft(message)?;
        self.write_as_server(&Request::internal(), &message, subject, by)
            .map(|(kept, _)| kept)
    }

    /// A message of the server's own pages, with a `client_id`, and its subject.
    fn own_draft(
        &self,
        message: &AdminMessageCreate,
    ) -> Result<(AdminMessageCreate, Option<Subject>), Problem> {
        let mut message = message.clone();
        if message.client_id.is_empty() {
            let entropy = self.pairing_gate()?.auth.entropy.as_ref();
            message.client_id = to_base64url(&random(entropy, 18));
        }
        let subject = match message.subject.take() {
            None => None,
            Some(subject) => {
                let value = serde_json::to_value(subject).map_err(|_| Problem::internal())?;
                subject_of(Some(&value))?
            }
        };
        Ok((message, subject))
    }

    /// Writes to the accounts of the `consoles` chosen by their telemetry, as
    /// [`write_message`](Self::write_message) does, for a server's own pages: one
    /// message for each account, by name, that says it was chosen and for which
    /// consoles (L-5.9-48). The message
    /// ([`AdminMessageCreate::to_consoles`]) names no account and answers none.
    ///
    /// `consoles` are entries that
    /// [`TelemetryRecords::entries`](super::TelemetryRecords::entries) gave for
    /// the use `messages`: that use is the only agreement to be chosen. One that
    /// stopped it since, or agreed anew, is left out, and an account with none
    /// left gets nothing (L-5.9-51): count what is given back. The same
    /// `client_id` again gives the same messages, and writes those that an error
    /// or a cut kept from being written.
    ///
    /// # Errors
    ///
    /// [`Problem`] as the route `POST <base>/v1/admin/messages` answers, and 404
    /// without [`Options::telemetry`](super::Options::telemetry).
    pub fn write_to_consoles(
        &self,
        message: &AdminMessageCreate,
        consoles: &[StoredTelemetry],
        by: &str,
    ) -> Result<Vec<StoredMessage>, Problem> {
        let _work = self.underway.begin();
        let gate = self.pairing_gate()?;
        let records = self.records()?;
        self.mailbox()?;
        if message.user.is_some() || message.everyone.is_some() || message.reply_to.is_some() {
            return Err(Problem::bad_request(
                "A message to consoles is for their accounts: no user, everyone nor reply_to.",
            ));
        }
        let request = Request::internal();
        let (mut message, subject) = self.own_draft(message)?;
        if !client_id_ok(&message.client_id) {
            return Err(Problem::bad_request(CLIENT_ID));
        }
        let send = std::mem::take(&mut message.client_id);
        let mut by_user: BTreeMap<&str, Vec<&StoredTelemetry>> = BTreeMap::new();
        for entry in consoles {
            by_user.entry(&entry.key.user).or_default().push(entry);
        }
        let mut out = Vec::new();
        for (user, asked) in by_user {
            message.client_id = sha256_hex(format!("{send}\n{user}").as_bytes());
            message.user = Some(user.to_owned());
            let written = records
                .choosing(user, &asked, |chosen| {
                    let account = gate.auth.accounts.account(user);
                    let account = account.map_err(|e| self.store_error(&request, &e))?;
                    if chosen.is_empty() || account.is_none() {
                        return Ok(None);
                    }
                    let targets: Vec<Target> = chosen
                        .into_iter()
                        .map(|e| Target {
                            console: e.key.console,
                            homebrew: e.key.homebrew,
                            device: e.device,
                        })
                        .collect();
                    self.keep_as_server(&request, &message, subject.clone(), by, Some(&targets))
                        .map(Some)
                })
                .map_err(|e| self.failed(&request, &e.to_string()))??;
            // The event goes once the lock of telemetry is released.
            if let Some(written) = written {
                out.push(self.told(&request, written)?.0);
            }
        }
        Ok(out)
    }

    fn write_as_server(
        &self,
        request: &Request,
        message: &AdminMessageCreate,
        subject: Option<Subject>,
        by: &str,
    ) -> Result<(StoredMessage, bool), Problem> {
        let written = self.keep_as_server(request, message, subject, by, None)?;
        self.told(request, written)
    }

    /// The event of a message of the server, when it is new.
    fn told(&self, request: &Request, written: Kept) -> Result<(StoredMessage, bool), Problem> {
        let Kept { message, new, to } = written;
        if new {
            self.message_event(request, &to, Some(&message))?;
        }
        Ok((message, new))
    }

    /// Keeps a message of the server, and says nothing of it yet. `targets`: as
    /// [`MessageStore::add`].
    fn keep_as_server(
        &self,
        request: &Request,
        message: &AdminMessageCreate,
        subject: Option<Subject>,
        by: &str,
        targets: Option<&[Target]>,
    ) -> Result<Kept, Problem> {
        let gate = self.pairing_gate()?;
        if ["targeted", "targets"]
            .iter()
            .any(|key| message.extra.contains_key(*key))
        {
            // L-5.9-49
            return Err(Problem::bad_request(
                "A message says that telemetry chose it when this server chose by it (SPEC.md § 5.9).",
            ));
        }
        let offered = self.mailbox()?.parts();
        let user = message.user.as_deref();
        if message.everyone == Some(false) || user.is_none() != (message.everyone == Some(true)) {
            return Err(Problem::bad_request(
                "Give user, an account's name, or everyone: true, and not both (SPEC.md § 5.9).",
            ));
        }
        if let Some(user) = user
            && gate
                .auth
                .accounts
                .account(user)
                .map_err(|e| self.store_error(request, &e))?
                .is_none()
        {
            return Err(Problem::bad_request(&format!(
                "No account named {}.",
                crate::limits::clip(user, 64)
            )));
        }
        let level = message.level.as_deref().unwrap_or("info");
        let levels = offered.levels();
        if !levels.contains(&level) {
            return Err(Problem::bad_request(&format!(
                "level is one of {}.",
                levels.join(", ")
            )));
        }
        let author = message.author.as_deref().map(str::trim);
        if author.is_some_and(|a| a.is_empty() || a.contains('\n') || printable(a, NAME) != a) {
            return Err(Problem::bad_request(
                "author is the name to sign with, 512 bytes at most, without control characters.",
            ));
        }
        let expires = match message.expires.as_deref() {
            None => None,
            Some(text) => Some(parse_rfc3339(text).filter(|t| *t > self.now()).ok_or_else(
                || Problem::bad_request("expires is an RFC 3339 time in the future."),
            )?),
        };
        let written = Written {
            message: MessageCreate {
                client_id: message.client_id.clone(),
                body: message.body.clone(),
                language: message.language.clone(),
                reply_to: message.reply_to.clone(),
                ..MessageCreate::default()
            },
            subject,
        };
        let mut draft = self.draft(written, "server", by, user)?;
        if user.is_none() && draft.reply_to.is_some() {
            return Err(Problem::bad_request(
                "An announcement answers no one: no reply_to with everyone (SPEC.md § 5.9).",
            ));
        }
        let parts = read_parts(message, &offered, level)
            .map_err(|why| Problem::bad_request(&format!("{why} (SPEC.md § 5.9)")))?;
        draft.display = parts.display;
        draft.rich = parts.rich;
        draft.image = parts.image;
        draft.actions = parts.actions;
        draft.level = Some(level.to_owned());
        draft.expires = expires;
        draft.author = author.map(str::to_owned);
        let reached: Vec<String> = match user {
            Some(user) => vec![user.to_owned()],
            None => gate
                .auth
                .admin
                .as_ref()
                .ok_or_else(|| {
                    Problem::bad_request("This server cannot list its accounts: write to one.")
                })?
                .users()
                .map_err(|e| self.failed(request, &e.to_string()))?
                .into_iter()
                .map(|account| account.name)
                .collect(),
        };
        let to = if user.is_none() { &reached[..] } else { &[] };
        let (message, new) = self.keep_message(request, &draft, to, targets)?;
        Ok(Kept {
            message,
            new,
            to: reached,
        })
    }

    /// The event `message` (SPEC.md § 18.2): of a new one, or of what is read or
    /// removed alone; with each account's own count, which goes to it alone. Never the text.
    fn message_event(
        &self,
        request: &Request,
        users: &[String],
        message: Option<&StoredMessage>,
    ) -> Result<(), Problem> {
        if self.events.is_none() {
            return Ok(());
        }
        let mut unread = HashMap::new();
        for user in users {
            let totals = self.message_totals(request, user)?;
            let counts = Unread {
                all: totals.unread,
                quiet: totals.quiet,
            };
            unread.insert(user.clone(), counts);
        }
        let parts = self.parts_now();
        let written = message.map(|m| {
            let level = (m.sender == "server").then(|| level_of(m, &parts));
            (m.id.as_str(), m.sender.as_str(), level)
        });
        self.emit(message_data(written, &unread).about(
            message.and_then(|m| m.user.as_deref()),
            None,
            None,
        ));
        Ok(())
    }

    /// Keeps an image for the messages to come, for a day at least, and gives its
    /// SHA-256, by which a message names it (L-5.9-36).
    ///
    /// # Errors
    ///
    /// [`Problem`] 413 above [`MessageParts::image`] bytes, 400 for what is not a
    /// PNG or a JPEG, whole, not animated, of 64x64 to 1280x720 pixels, 404 when
    /// no image is offered.
    pub fn keep_message_image(&self, data: &[u8]) -> Result<String, Problem> {
        self.keep_image(&Request::internal(), data)
    }

    fn keep_image(&self, request: &Request, data: &[u8]) -> Result<String, Problem> {
        let mail = self.mailbox()?;
        let most = mail.parts().image;
        if most == 0 {
            return Err(Problem::not_found(
                "This server takes no image in a message.",
            ));
        }
        if data.len() > most {
            return Err(Problem::new(
                413,
                "too_large",
                &format!("An image is {most} bytes at most here."),
            ));
        }
        let (media_type, width, height) = read_image(data).map_err(|why| {
            Problem::bad_request(&format!("Not an image a message may hold: {why}."))
        })?;
        let image = StoredImage {
            sha256: sha256_hex(data),
            media_type: media_type.to_owned(),
            width,
            height,
            size: data.len(),
        };
        let _only_one = mail.lock();
        mail.store
            .keep_image(&image, data, self.now())
            .map_err(self.mail_failed(request))?;
        Ok(image.sha256)
    }

    /// Whom a message of the server was written to, of the accounts there still
    /// are, by name: their answers, and what those that agreed say they saw. For
    /// a server's own pages: never show as "not seen" an account that does not
    /// share its views (L-5.9-59).
    ///
    /// # Errors
    ///
    /// [`Problem`] 404 for another message.
    pub fn message_recipients(&self, id: &str) -> Result<Vec<Recipient>, Problem> {
        self.recipients(&Request::internal(), id)
    }

    fn recipients(&self, request: &Request, id: &str) -> Result<Vec<Recipient>, Problem> {
        let mail = self.mailbox()?;
        let gate = self.pairing_gate()?;
        let mut found = {
            let mut state = mail.lock();
            let all = mail.every(&mut state, None, self.now());
            let fail = self.mail_failed(request);
            if !all
                .map_err(&fail)?
                .iter()
                .any(|m| m.id == id && m.sender == "server")
            {
                return Err(Problem::not_found("No such message of the server."));
            }
            mail.store.recipients(id).map_err(&fail)?
        };
        let mut gone = HashSet::new();
        for r in &found {
            let account = gate.auth.accounts.account(&r.user);
            if account.map_err(self.mail_failed(request))?.is_none() {
                gone.insert(r.user.clone());
            }
        }
        found.retain(|r| !gone.contains(&r.user));
        Ok(found)
    }

    // What is read.

    fn homebrew_named(&self, platform: &str, id: &str) -> Option<Homebrew> {
        if !self.lib.offers("homebrew") {
            return None;
        }
        self.lib
            .homebrew(&[])
            .ok()?
            .into_iter()
            .find(|e| e.platform == platform && e.id == id)
    }

    /// A subject as this caller sees it: with its name when the library has it
    /// and the caller may read it (L-5.9-12); `None` when a rating cap would
    /// hide it, or would if the library had it (L-5.9-20).
    fn subject_doc(&self, reader: &Reader<'_>, subject: &Subject) -> Option<MessageSubject> {
        let mut doc = MessageSubject {
            kind: subject.kind.clone(),
            platform: Some(subject.platform.clone()),
            ..MessageSubject::default()
        };
        let (name, hidden) = if subject.kind == "title" {
            doc.title_id = Some(subject.ident.clone());
            (
                self.title_name(&subject.platform, &subject.ident),
                reader.hider.hides(&subject.platform, &subject.ident),
            )
        } else {
            doc.homebrew = Some(subject.ident.clone());
            let entry = self.homebrew_named(&subject.platform, &subject.ident);
            let hidden = entry
                .as_ref()
                .is_some_and(|e| reader.hider.hides_homebrew(e));
            (entry.map(|e| e.name), hidden)
        };
        if reader.caller.rating_cap.is_some() && (hidden || name.is_none()) {
            return None;
        }
        // A suspended access reads its messages as one without the scope library (L-5.11-10).
        if reader.caller.state != super::auth::State::Frozen
            && reader.caller.scopes.iter().any(|s| s == "library")
        {
            doc.name = name;
        }
        Some(doc)
    }

    /// A button as this caller sees it, with the name of what it opens; `None`
    /// when a rating cap hides that (L-5.9-20).
    fn action_doc(
        &self,
        reader: &Reader<'_>,
        action: &MessageAction,
        chosen: Option<&String>,
    ) -> Option<MessageAction> {
        let text = |key: &str| action.extra.get(key).and_then(Value::as_str);
        let mut doc = action.clone();
        let opened = match text("homebrew") {
            Some(id) => Some(("homebrew", id)),
            None => text("title_id").map(|id| ("title", id)),
        };
        if let Some((kind, ident)) = opened {
            let subject = Subject {
                kind: kind.to_owned(),
                platform: text("platform").unwrap_or("").to_owned(),
                ident: ident.to_owned(),
            };
            doc.name = self.subject_doc(reader, &subject)?.name;
        }
        if action.kind == "answer"
            && let Some(choice) = chosen
        {
            let choice = Value::from(choice.as_str());
            doc.extra.insert("chosen".to_owned(), choice);
        }
        Some(doc)
    }

    /// The document of a message's image, while the store keeps it.
    fn image_doc(
        &self,
        reader: &Reader<'_>,
        sha256: &str,
    ) -> Result<Option<MessageImage>, Problem> {
        let mail = self.mailbox()?;
        let _only_one = mail.lock();
        let image = mail
            .store
            .image(sha256)
            .map_err(self.mail_failed(reader.request))?;
        Ok(image.map(|image| MessageImage {
            url: format!("{}/v1/messages/images/{}", self.base, image.sha256),
            sha256: image.sha256,
            r#type: image.media_type,
            width: i64::from(image.width),
            height: i64::from(image.height),
            size: i64::try_from(image.size).unwrap_or(i64::MAX),
            extra: Map::new(),
        }))
    }

    /// What a message holds beyond its text, of what this server announces now (L-5.9-25).
    fn parts_doc(
        &self,
        reader: &Reader<'_>,
        m: &StoredMessage,
        doc: &mut Message,
    ) -> Result<(), Problem> {
        let offered = &reader.parts;
        doc.display = m.display.clone().filter(|d| offered.displays(d));
        doc.rich = m.rich.clone().filter(|rich| rich.len() <= offered.rich);
        if let Some(sha256) = m.image.as_deref().filter(|_| offered.image > 0) {
            doc.image = self.image_doc(reader, sha256)?;
        }
        let chosen = reader.chosen.get(&m.id);
        let actions: Vec<_> = m
            .actions
            .iter()
            .flatten()
            .filter(|action| offered.takes(&action.kind))
            .filter(|action| {
                reader.caller.state != super::auth::State::Frozen
                    || matches!(action.kind.as_str(), "answer" | "link")
            })
            .filter_map(|action| self.action_doc(reader, action, chosen))
            .collect();
        doc.actions = Some(actions).filter(|actions| !actions.is_empty());
        Ok(())
    }

    fn message_docs(
        &self,
        reader: &Reader<'_>,
        messages: &[StoredMessage],
    ) -> Result<Vec<Message>, Problem> {
        messages
            .iter()
            .map(|m| self.message_doc(reader, m))
            .collect()
    }

    /// A message as its account sees it, or as the administrators do: with whose
    /// conversation it is, and without what the account read.
    fn message_doc(&self, reader: &Reader<'_>, m: &StoredMessage) -> Result<Message, Problem> {
        let server = m.sender == "server";
        let mut doc = Message {
            schema: None,
            id: m.id.clone(),
            from: m.sender.clone(),
            announcement: m.user.is_none().then_some(true),
            author: m.author.clone(),
            body: m.body.clone(),
            language: m.language.clone(),
            created: format_rfc3339(m.created),
            level: server.then(|| level_of(m, &reader.parts).to_owned()),
            expires: m.expires.map(format_rfc3339),
            reply_to: m.reply_to.clone(),
            subject: m
                .subject
                .as_ref()
                .and_then(|subject| self.subject_doc(reader, subject)),
            read: (server && !reader.admin).then_some(m.seq <= reader.read),
            device: m.device.clone(),
            user: m.user.clone().filter(|_| reader.admin),
            ..Message::default()
        };
        if server {
            self.parts_doc(reader, m, &mut doc)?;
            if let Some(targets) = reader.targets.get(&m.id) {
                doc.targeted = Some(true);
                doc.targets = targets_doc(targets);
            }
        }
        Ok(doc)
    }

    fn reader<'a>(
        &self,
        request: &'a Request,
        caller: &'a Caller,
        admin: bool,
        read: i64,
    ) -> Result<Reader<'a>, Problem> {
        Ok(Reader {
            request,
            caller,
            hider: self.hider(request, caller)?,
            admin,
            read,
            chosen: HashMap::new(),
            targets: HashMap::new(),
            parts: self.parts_now(),
        })
    }

    /// The answer to a message sent: 201 for a new one, 200 for one sent again.
    fn sent(
        &self,
        request: &Request,
        caller: &Caller,
        admin: bool,
        (kept, new): (StoredMessage, bool),
    ) -> Result<Reply, Problem> {
        let reader = self.reader(request, caller, admin, 0)?;
        let mut doc = self.message_doc(&reader, &kept)?;
        doc.schema = Some(SCHEMA);
        json_reply(request, if new { 201 } else { 200 }, &doc)
    }

    /// `GET` and `POST <base>/v1/messages` (SPEC.md § 5.9).
    pub(super) fn handle_messages(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let mail = self.mailbox()?;
        let user = Self::owner_of(caller)?;
        if request.method == "POST" {
            query(request)?;
            let (raw, subject) = written(request)?;
            // level, expires, author, announcement and device are not the account's to give
            // (L-5.9-4, L-5.9-11): they are fields a message of an account does not have.
            let message = serde_json::from_value(Value::Object(raw)).map_err(|_| {
                Problem::bad_request(
                    "A message is {schema, client_id, body, language?, reply_to?, subject?}.",
                )
            })?;
            let mut draft =
                self.draft(Written { message, subject }, "account", user, Some(user))?;
            draft.device.clone_from(&caller.device);
            let (kept, new) = self.keep_message(request, &draft, &[], None)?;
            if new {
                self.message_event(request, &[user.to_owned()], Some(&kept))?;
            }
            return self.sent(request, caller, false, (kept, new));
        }
        self.settle_telemetry(request, Some(user))?;
        let fail = self.mail_failed(request);
        let (found, read, totals, chosen, targets) = {
            let mut state = mail.lock();
            let now = self.now();
            let found = mail.view(&mut state, user, now).map_err(&fail)?;
            let read = mail.store.read_up_to(user).map_err(&fail)?;
            let totals = mail.totals(&mut state, user, now).map_err(&fail)?;
            let chosen = mail.store.answers(user).map_err(&fail)?;
            let targets = mail.store.targets(Some(user)).map_err(&fail)?;
            (found, read, totals, chosen, targets)
        };
        let reader = Reader {
            chosen,
            targets,
            ..self.reader(request, caller, false, read)?
        };
        let (items, total, next) = self.admin_page(
            request,
            &found,
            |m| vec![Key::Int(-m.seq)], // the newest first
            &scope(&serde_json::json!(["messages", user])),
        )?;
        json_reply(
            request,
            200,
            &Messages {
                schema: SCHEMA,
                items: self.message_docs(&reader, &items)?,
                total: Some(total),
                unread: totals.unread,
                unread_quiet: totals.quiet,
                next,
                ..Messages::default()
            },
        )
    }

    /// `POST <base>/v1/messages/read`: read, up to that one and everything before
    /// it (L-5.9-14); and seen, those shown whole, from an account that agreed to
    /// say it (L-5.9-57).
    pub(super) fn handle_messages_read(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let mail = self.mailbox()?;
        let user = Self::owner_of(caller)?;
        query(request)?;
        let body: MessageRead = typed_document(
            request,
            "up_to is the id of the last message read, seen the ids of those seen.",
        )?;
        if body.up_to.is_none() && body.seen.is_none() {
            return Err(Problem::bad_request(
                "Give up_to, the id of the last message read, seen, the ids of those seen, or both.",
            ));
        }
        if body
            .seen
            .as_ref()
            .is_some_and(|seen| !(1..=SEEN_AT_ONCE).contains(&seen.len()))
        {
            return Err(Problem::bad_request(&format!(
                "seen lists 1 to {SEEN_AT_ONCE} ids of messages."
            )));
        }
        let fail = self.mail_failed(request);
        let mut changed = false;
        {
            let mut state = mail.lock();
            let now = self.now();
            let view = mail.view(&mut state, user, now).map_err(&fail)?;
            if let Some(up_to) = &body.up_to {
                let last = in_view(&view, up_to)?;
                changed = mail.store.mark_read(user, last.seq).map_err(&fail)?;
            }
            if let Some(seen) = &body.seen
                && mail.parts().views
                && mail.store.shares_views(user).map_err(&fail)?
            {
                // An id that is not of a message of the server in the view is ignored: it
                // may have gone since.
                let ids: Vec<String> = view
                    .into_iter()
                    .filter(|m| m.sender == "server" && seen.contains(&m.id))
                    .map(|m| m.id)
                    .collect();
                mail.store.saw(user, &ids, minute(now)).map_err(&fail)?;
            }
        }
        if changed {
            self.message_event(request, &[user.to_owned()], None)?;
        }
        Ok(no_content(request))
    }

    /// `PUT <base>/v1/messages/{id}/answer`: the account's answer, the last one
    /// for all its devices (L-5.9-46).
    pub(super) fn handle_message_answer(
        &self,
        request: &Request,
        caller: &Caller,
        id: &str,
    ) -> Result<Reply, Problem> {
        const UNKNOWN: &str = "choice is the id of one of the message's choices.";
        let mail = self.mailbox()?;
        let user = Self::owner_of(caller)?;
        query(request)?;
        let choice = typed_document::<MessageAnswer>(request, UNKNOWN)?.choice;
        let fail = self.mail_failed(request);
        let changed = {
            let mut state = mail.lock();
            let now = self.now();
            let view = mail.view(&mut state, user, now).map_err(&fail)?;
            let message = in_view(&view, id)?;
            let mut actions = message.actions.iter().flatten();
            let asked = actions
                .find(|a| a.kind == "answer")
                .filter(|_| mail.parts().takes("answer"))
                .ok_or_else(|| Problem::bad_request("This message asks for no answer."))?;
            let known = asked
                .extra
                .get("choices")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .any(|c| c.get("id").and_then(Value::as_str) == Some(&choice));
            if !known {
                return Err(Problem::bad_request(UNKNOWN));
            }
            mail.store
                .answer(user, id, &choice, minute(now))
                .map_err(&fail)?
        };
        if changed {
            // `chosen` changed for its other devices.
            self.message_event(request, &[user.to_owned()], None)?;
        }
        Ok(no_content(request))
    }

    /// `GET <base>/v1/messages/images/{sha256}`: for an account whose view holds
    /// a message with it, and for an administrator (L-5.9-37). Reading it is no
    /// view, and nothing is kept of it (L-5.9-39).
    pub(super) fn handle_message_image(
        &self,
        request: &Request,
        caller: &Caller,
        sha256: &str,
    ) -> Result<Reply, Problem> {
        let mail = self.mailbox()?;
        let user = Self::owner_of(caller)?;
        query(request)?;
        let fail = self.mail_failed(request);
        let found = {
            let mut state = mail.lock();
            let admin = caller.state != super::auth::State::Frozen
                && caller.scopes.iter().any(|s| s == "admin");
            let seen = admin
                || mail
                    .view(&mut state, user, self.now())
                    .map_err(&fail)?
                    .iter()
                    .any(|m| m.image.as_deref() == Some(sha256));
            if seen {
                let image = mail.store.image(sha256).map_err(&fail)?;
                image.zip(mail.store.image_data(sha256).map_err(&fail)?)
            } else {
                None
            }
        };
        let (image, data) = found.ok_or_else(|| Problem::not_found("No such image."))?;
        let mut file = File::from_bytes(data);
        file.content_type = image.media_type;
        let known = request.headers.get("If-None-Match");
        let mut reply = if known.is_some_and(|tags| etag_matches(tags, &file.etag())) {
            let mut headers = Headers::new();
            headers.set("ETag", file.etag());
            Reply {
                status: 304,
                headers,
                body: Body::Empty,
            }
        } else {
            self.serve_file(request, &file)?
        };
        reply
            .headers
            .set("Cache-Control", "private, max-age=31536000, immutable");
        Ok(reply)
    }

    /// `PUT <base>/v1/admin/messages/images/{sha256}` (L-5.9-36).
    pub(super) fn handle_admin_message_image(
        &self,
        request: &Request,
        sha256: &str,
    ) -> Result<Reply, Problem> {
        query(request)?;
        if !is_sha256_hex(sha256) {
            return Err(Problem::not_found("Not a SHA-256."));
        }
        if request.body.len() <= self.parts_now().image && sha256_hex(&request.body) != sha256 {
            return Err(Problem::bad_request("These bytes have another SHA-256."));
        }
        self.keep_image(request, &request.body)?;
        Ok(no_content(request))
    }

    /// `GET <base>/v1/admin/messages/{id}/recipients`.
    pub(super) fn handle_admin_message_recipients(
        &self,
        request: &Request,
        id: &str,
    ) -> Result<Reply, Problem> {
        let views = self.parts_now().views;
        let docs: Vec<MessageRecipient> = self
            .recipients(request, id)?
            .into_iter()
            .map(|r| MessageRecipient {
                user: r.user,
                // Never "not seen" for who does not share them (L-5.9-59).
                views: views.then_some(r.views),
                seen: r.seen.filter(|_| views && r.views).map(format_rfc3339),
                answer: r
                    .choice
                    .zip(r.answered)
                    .map(|(choice, time)| MessageRecipientAnswer {
                        choice,
                        time: format_rfc3339(time),
                        extra: Map::new(),
                    }),
                extra: Map::new(),
            })
            .collect();
        let (items, total, next) = self.admin_page(
            request,
            &docs,
            |r| vec![Key::Text(r.user.clone())],
            &scope(&serde_json::json!(["admin-message-recipients", id])),
        )?;
        json_reply(
            request,
            200,
            &AdminMessageRecipients {
                schema: SCHEMA,
                items,
                total: Some(total),
                next,
                extra: Map::new(),
            },
        )
    }

    /// `DELETE <base>/v1/messages/{id}`: from the account's view alone (L-5.9-15).
    pub(super) fn handle_message_delete(
        &self,
        request: &Request,
        caller: &Caller,
        id: &str,
    ) -> Result<Reply, Problem> {
        let mail = self.mailbox()?;
        let user = Self::owner_of(caller)?;
        query(request)?;
        let fail = self.mail_failed(request);
        {
            let mut state = mail.lock();
            let view = mail.view(&mut state, user, self.now()).map_err(&fail)?;
            in_view(&view, id)?;
            mail.store.hide(user, id).map_err(&fail)?;
        }
        self.message_event(request, &[user.to_owned()], None)?;
        Ok(no_content(request))
    }

    /// `GET` and `POST <base>/v1/admin/messages` (SPEC.md § 5.9).
    pub(super) fn handle_admin_messages(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let mail = self.mailbox()?;
        let q = query(request)?;
        if request.method == "POST" {
            let by = Self::owner_of(caller)?;
            let (raw, subject) = written(request)?;
            let message: AdminMessageCreate = serde_json::from_value(Value::Object(raw)).map_err(|_| {
                Problem::bad_request(
                    "A message is {schema, client_id, user or everyone, body, language?, reply_to?, subject?, level?, expires?, author?, display?, rich?, image?, actions?}.",
                )
            })?;
            let sent = self.write_as_server(request, &message, subject, by)?;
            return self.sent(request, caller, true, sent);
        }
        let user = q.get("user").map(String::as_str);
        self.settle_telemetry(request, None)?;
        let (found, targets) = {
            let fail = self.mail_failed(request);
            let mut state = mail.lock();
            let found = mail.every(&mut state, user, self.now()).map_err(&fail)?;
            (found, mail.store.targets(user).map_err(&fail)?)
        };
        let reader = Reader {
            targets,
            ..self.reader(request, caller, true, 0)?
        };
        let (items, total, next) = self.admin_page(
            request,
            &found,
            |m| vec![Key::Int(-m.seq)],
            &scope(&serde_json::json!(["admin-messages", user])),
        )?;
        json_reply(
            request,
            200,
            &AdminMessages {
                schema: SCHEMA,
                items: self.message_docs(&reader, &items)?,
                total: Some(total),
                next,
                extra: Map::new(),
            },
        )
    }
}

/// A message's document without its subject, and its subject. A body above
/// `limits.message_size` answers 413, not § 13's 400: its size is read later.
fn written(request: &Request) -> Result<(Map<String, Value>, Option<Subject>), Problem> {
    let mut raw = document_but(request, DOCUMENT_LIMIT, Some("body"))?;
    let subject = subject_of(raw.remove("subject").as_ref())?;
    Ok((raw, subject))
}
