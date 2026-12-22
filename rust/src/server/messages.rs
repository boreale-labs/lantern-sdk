//! Messages between an account and the administrators (SPEC.md § 5.9)
//! ([`Options::messages`](super::Options::messages)).
//!
//! The server does the protocol's work: the text's form, the limits, a
//! `client_id` sent again, the events (§ 18.2), what is read, and erasing what
//! is old. A [`MessageStore`] keeps them. A server's own pages answer with
//! [`Server::write_message`].

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use regex::Regex;
use serde_json::{Map, Value};

use super::activity::due;
use super::admin::no_content;
use super::auth::{Caller, StoreError};
use super::events::message_data;
use super::paging::{Key, scope};
use super::pairing::{Limiter, random, slow_down};
use super::respond::{json_reply, query};
use super::time::{format_rfc3339, parse_rfc3339};
use super::{DOCUMENT_LIMIT, Problem, Reply, Request, Server, document, document_but};
use crate::documents::SCHEMA;
use crate::generated::models::{
    AdminMessageCreate, AdminMessages, Homebrew, Message, MessageCreate, MessageRead,
    MessageSubject, Messages,
};
use crate::limits::{NAME, printable};
use crate::profiles::title_id_ok;
use crate::signatures::to_base64url;
use crate::vocabulary::{WORD, is_homebrew_id, is_platform, pattern};

const DAY: i64 = 86_400;
/// The parts of an administrator's message that this toolkit does not take yet,
/// so does not announce, and what no administrator writes (L-5.9-49): refused,
/// never dropped in silence (L-5.9-26).
const UNTAKEN: [&str; 6] = ["display", "rich", "image", "actions", "targeted", "targets"];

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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// `info` or `important`, of the server's.
    pub level: Option<String>,
    /// When it stops being of use.
    pub expires: Option<i64>,
    /// The name an administrator signs with.
    pub author: Option<String>,
    /// The name, when it was sent, of the device that sent it.
    pub device: Option<String>,
    /// Its order, which the store gives: a later message has a larger one.
    pub seq: i64,
}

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
    /// accounts an announcement reaches, those that exist now (L-5.9-17). When
    /// the same `sender` and `by` already have one with this `client_id`, gives
    /// that one and keeps nothing.
    fn add(&self, message: StoredMessage, to: &[String]) -> Result<StoredMessage, StoreError>;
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
    /// Removes a message from the account's view alone (L-5.9-15).
    fn hide(&self, user: &str, id: &str) -> Result<(), StoreError>;
    /// Erases the oldest beyond `kept` of an account's conversation, or of the announcements (`None`).
    fn trim(&self, user: Option<&str>, kept: usize) -> Result<(), StoreError>;
    /// Erases what was created at `until` or before, and what expired at `now` or before (L-5.9-19).
    fn purge(&self, until: i64, now: i64) -> Result<(), StoreError>;
    /// Erases an account's conversation, what it read, and its place among an
    /// announcement's accounts, so that one made later with its name does not
    /// see it (SPEC.md § 5.7).
    fn forget(&self, user: &str) -> Result<(), StoreError>;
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
    seq: i64,
}

impl MessageTable {
    fn drop_where(&mut self, old: impl Fn(&StoredMessage) -> bool) {
        let Self {
            messages,
            to,
            hidden,
            ..
        } = self;
        messages.retain(|m| {
            let gone = old(m);
            if gone {
                to.remove(&m.id);
                hidden.remove(&m.id);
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
    fn add(&self, mut message: StoredMessage, to: &[String]) -> Result<StoredMessage, StoreError> {
        let mut table = self.lock();
        if let Some(old) = table.messages.iter().find(|m| {
            m.sender == message.sender && m.by == message.by && m.client_id == message.client_id
        }) {
            return Ok(old.clone());
        }
        table.seq += 1;
        message.seq = table.seq;
        table.messages.push(message.clone());
        if message.user.is_none() {
            table
                .to
                .insert(message.id.clone(), to.iter().cloned().collect());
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
            to.remove(user);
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
        for to in table.to.values_mut() {
            to.remove(user);
        }
        Ok(())
    }
}

/// The messages as the server keeps them: the store, the limits, and the lock
/// the rules are applied under.
pub(super) struct Mailbox {
    store: Arc<dyn MessageStore>,
    pub(super) limits: MessageLimits,
    state: Mutex<MailState>,
}

struct MailState {
    minute: Limiter<String>,
    day: Limiter<String>,
    purged: Option<i64>,
}

impl Mailbox {
    pub(super) fn new(store: Arc<dyn MessageStore>, limits: MessageLimits) -> Self {
        Self {
            store,
            limits,
            state: Mutex::new(MailState {
                minute: Limiter::new(limits.per_minute, 60),
                day: Limiter::new(limits.per_day, DAY),
                purged: None,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, MailState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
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
            self.store.purge(self.until(now), now)?;
        }
        Ok(())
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

    /// How many messages an account sees, and how many of the server's it has not read.
    fn counts(
        &self,
        state: &mut MailState,
        user: &str,
        now: i64,
    ) -> Result<(i64, i64), StoreError> {
        let seen = self.view(state, user, now)?;
        let read = self.store.read_up_to(user)?;
        let unread = seen
            .iter()
            .filter(|m| m.sender == "server" && m.seq > read)
            .count();
        Ok((
            i64::try_from(seen.len()).unwrap_or(i64::MAX),
            i64::try_from(unread).unwrap_or(i64::MAX),
        ))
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

/// Whom a message is for, and what shows it: the library's names and what a cap hides.
struct Reader<'a> {
    caller: &'a Caller,
    hider: super::caps::Hider,
    admin: bool,
    read: i64,
}

impl Server {
    fn mailbox(&self) -> Result<&Mailbox, Problem> {
        self.messages
            .as_ref()
            .ok_or_else(|| Problem::not_found("This server does not offer it."))
    }

    fn mail_failed(&self, request: &Request) -> impl Fn(StoreError) -> Problem {
        move |error| self.failed(request, &error.to_string())
    }

    /// Erases an account's messages (SPEC.md § 5.7).
    pub(super) fn forget_messages(&self, request: &Request, user: &str) -> Result<(), Problem> {
        let Some(mail) = &self.messages else {
            return Ok(());
        };
        let _only_one = mail.lock();
        mail.store.forget(user).map_err(self.mail_failed(request))
    }

    /// How many messages an account sees, and how many of the server's it has not read.
    pub(super) fn message_counts(
        &self,
        request: &Request,
        user: &str,
    ) -> Result<(i64, i64), Problem> {
        let mail = self.mailbox()?;
        mail.counts(&mut mail.lock(), user, self.now())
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
            return Err(Problem::bad_request(
                "client_id is 16 to 64 letters, digits, _ and -, drawn for this message.",
            ));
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
    /// another content, 409 (L-5.9-10).
    fn keep_message(
        &self,
        request: &Request,
        draft: &StoredMessage,
        to: &[String],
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
        mail.store.purge(mail.until(now), now).map_err(&fail)?;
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
        let kept = mail.store.add(draft.clone(), to).map_err(&fail)?;
        if kept.id != draft.id {
            // Another process kept it meanwhile.
            return replayed(kept, draft);
        }
        mail.store
            .trim(draft.user.as_deref(), mail.limits.kept)
            .map_err(&fail)?;
        Ok((kept, true))
    }

    /// Writes as the administrators do, for a server's own pages (SPEC.md
    /// § 5.9): to the account `message.user`, or to everyone
    /// ([`AdminMessageCreate::to`], [`AdminMessageCreate::to_everyone`]). `by`
    /// is the administrator's account when there is one: it is never shown;
    /// `author` is the name they sign with. An empty `client_id` is drawn here.
    /// The account's devices and the administrators' get the event (§ 18.2).
    ///
    /// # Errors
    ///
    /// [`Problem`] as the route `POST <base>/v1/admin/messages` answers.
    pub fn write_message(
        &self,
        message: &AdminMessageCreate,
        by: &str,
    ) -> Result<StoredMessage, Problem> {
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
        self.write_as_server(&Request::internal(), &message, subject, by)
            .map(|(kept, _)| kept)
    }

    fn write_as_server(
        &self,
        request: &Request,
        message: &AdminMessageCreate,
        subject: Option<Subject>,
        by: &str,
    ) -> Result<(StoredMessage, bool), Problem> {
        let gate = self.pairing_gate()?;
        let given = serde_json::to_value(message).unwrap_or_default();
        if let Some(other) = UNTAKEN
            .iter()
            .find(|key| given.get(**key).is_some_and(|part| !part.is_null()))
        {
            return Err(Problem::bad_request(&format!(
                "This server takes no {other} in a message (SPEC.md § 5.9)."
            )));
        }
        let user = message.user.as_deref();
        if message.everyone == Some(false) || user.is_none() != (message.everyone == Some(true)) {
            return Err(Problem::bad_request(
                "Give user, an account's name, or everyone: true, and not both (SPEC.md § 5.9).",
            ));
        }
        if let Some(user) = user
            && gate.auth.accounts.account(user).is_none()
        {
            return Err(Problem::bad_request(&format!(
                "No account named {}.",
                crate::limits::clip(user, 64)
            )));
        }
        let level = message.level.as_deref().unwrap_or("info");
        if !matches!(level, "info" | "important") {
            return Err(Problem::bad_request("level is info or important."));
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
        let (kept, new) = self.keep_message(request, &draft, to)?;
        if new {
            self.message_event(request, &reached, Some(&kept))?;
        }
        Ok((kept, new))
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
            unread.insert(user.clone(), self.message_counts(request, user)?.1);
        }
        self.emit(
            message_data(message.map(|m| (m.id.as_str(), m.sender.as_str())), unread).about(
                message.and_then(|m| m.user.as_deref()),
                None,
                None,
            ),
        );
        Ok(())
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
        if reader.caller.scopes.iter().any(|s| s == "library") {
            doc.name = name;
        }
        Some(doc)
    }

    /// A message as its account sees it, or as the administrators do: with whose
    /// conversation it is, and without what the account read.
    fn message_doc(&self, reader: &Reader<'_>, m: &StoredMessage) -> Message {
        let server = m.sender == "server";
        Message {
            schema: None,
            id: m.id.clone(),
            from: m.sender.clone(),
            announcement: m.user.is_none().then_some(true),
            author: m.author.clone(),
            body: m.body.clone(),
            language: m.language.clone(),
            created: format_rfc3339(m.created),
            level: server.then(|| m.level.clone().unwrap_or_else(|| "info".to_owned())),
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
        }
    }

    fn reader<'a>(
        &self,
        request: &Request,
        caller: &'a Caller,
        admin: bool,
        read: i64,
    ) -> Result<Reader<'a>, Problem> {
        Ok(Reader {
            caller,
            hider: self.hider(request, caller)?,
            admin,
            read,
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
        let mut doc = self.message_doc(&reader, &kept);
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
            let (kept, new) = self.keep_message(request, &draft, &[])?;
            if new {
                self.message_event(request, &[user.to_owned()], Some(&kept))?;
            }
            return self.sent(request, caller, false, (kept, new));
        }
        let fail = self.mail_failed(request);
        let (found, read, unread) = {
            let mut state = mail.lock();
            let now = self.now();
            let found = mail.view(&mut state, user, now).map_err(&fail)?;
            let read = mail.store.read_up_to(user).map_err(&fail)?;
            let (_, unread) = mail.counts(&mut state, user, now).map_err(&fail)?;
            (found, read, unread)
        };
        let reader = self.reader(request, caller, false, read)?;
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
                items: items.iter().map(|m| self.message_doc(&reader, m)).collect(),
                total: Some(total),
                unread,
                next,
                ..Messages::default()
            },
        )
    }

    /// `POST <base>/v1/messages/read`: read, up to that one and everything before it (L-5.9-14).
    pub(super) fn handle_messages_read(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let mail = self.mailbox()?;
        let user = Self::owner_of(caller)?;
        query(request)?;
        let body: MessageRead = serde_json::from_value(Value::Object(document(request)?))
            .map_err(|_| Problem::bad_request("up_to is the id of the last message read."))?;
        let up_to = body
            .up_to
            .ok_or_else(|| Problem::bad_request("up_to is the id of the last message read."))?;
        let fail = self.mail_failed(request);
        let changed = {
            let mut state = mail.lock();
            let seq = mail
                .view(&mut state, user, self.now())
                .map_err(&fail)?
                .iter()
                .find(|m| m.id == up_to)
                .map(|m| m.seq)
                .ok_or_else(|| Problem::not_found("No such message."))?;
            mail.store.mark_read(user, seq).map_err(&fail)?
        };
        if changed {
            self.message_event(request, &[user.to_owned()], None)?;
        }
        Ok(no_content(request))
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
            if mail
                .view(&mut state, user, self.now())
                .map_err(&fail)?
                .iter()
                .all(|m| m.id != id)
            {
                return Err(Problem::not_found("No such message."));
            }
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
                    "A message is {schema, client_id, user or everyone, body, language?, reply_to?, subject?, level?, expires?, author?}.",
                )
            })?;
            let sent = self.write_as_server(request, &message, subject, by)?;
            return self.sent(request, caller, true, sent);
        }
        let user = q.get("user").map(String::as_str);
        let found = {
            let mut state = mail.lock();
            let now = self.now();
            mail.purge(&mut state, now)
                .and_then(|()| mail.store.every(user))
                .map(|all| mail.live(all, now))
                .map_err(self.mail_failed(request))?
        };
        let reader = self.reader(request, caller, true, 0)?;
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
                items: items.iter().map(|m| self.message_doc(&reader, m)).collect(),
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
