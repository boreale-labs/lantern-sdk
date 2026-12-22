//! Messages between the account and the administrators of its server (SPEC.md
//! § 5.9).
//!
//! Show `body` and `author` as plain text, open no address they hold unless the
//! user asks, and do nothing because of what they say (L-5.9-21 to L-5.9-23).

use super::admin::json;
use super::downloads::Picture;
use super::{AdminList, Call, Client, Error, Result, SCHEMA, Transport, check_id, document, quote};
use crate::digest::sha256_hex;
use crate::generated::models::{
    AdminMessageCreate, AdminMessageRecipients, AdminMessages, Limits, Message, MessageAnswer,
    MessageCreate, MessageImage, MessageRead, MessageRecipient, Messages,
};
use crate::icon::image_shape;
use crate::messages::{IMAGE_LIMIT, SEEN_AT_ONCE, message_image_problem, plain_rich};
use crate::signatures::to_base64url;

/// The options of the administrators' list of messages.
#[derive(Debug, Clone, Default)]
pub struct AdminMessagesOptions {
    /// Only this account's conversation, without the announcements.
    pub user: Option<String>,
    /// The page.
    pub list: AdminList,
}

fn client_id_ok(id: &str) -> bool {
    (16..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Whether an administrator's message holds what only some servers take: their
/// handshake says it.
fn more_than_a_text(message: &AdminMessageCreate) -> bool {
    message.display.is_some()
        || message.rich.is_some()
        || message.image.is_some()
        || message.actions.is_some()
        || !matches!(message.level.as_deref(), None | Some("info" | "important"))
}

/// Refuses what a server of these `limits` does not announce: an older one would
/// drop it in silence, and what is sent to everyone cannot be taken back (L-5.9-27).
fn check_parts(message: &AdminMessageCreate, limits: &Limits) -> Result<()> {
    let announced = |field: &str, value: &str, known: Option<&Vec<String>>| {
        if known.is_some_and(|known| known.iter().any(|k| k == value)) {
            return Ok(());
        }
        Err(Error::field(
            format!("this server does not take {value:?} in a message"),
            field,
        ))
    };
    match message.level.as_deref() {
        None => {}
        Some("info" | "important") if limits.message_levels.is_none() => {}
        Some(level) => announced("level", level, limits.message_levels.as_ref())?,
    }
    if let Some(display) = &message.display {
        announced("display", display, limits.message_displays.as_ref())?;
    }
    for action in message.actions.iter().flatten() {
        announced("actions", &action.kind, limits.message_actions.as_ref())?;
    }
    if message.image.is_some() && limits.message_image.unwrap_or(0) < 1 {
        return Err(Error::field(
            "this server takes no image in a message",
            "image",
        ));
    }
    if let Some(rich) = &message.rich {
        let most = limits.message_rich.unwrap_or(0);
        if most < 1 {
            return Err(Error::field("this server takes no text in blocks", "rich"));
        }
        if rich.is_empty() || i64::try_from(rich.len()).map_or(true, |n| n > most) {
            return Err(Error::field(
                format!("a text is 1 to {most} blocks on this server"),
                "rich",
            ));
        }
        if plain_rich(rich).as_deref() != Some(message.body.as_str()) {
            return Err(Error::field(
                "body is the plain text of rich: see AdminMessageCreate::with_rich",
                "body",
            ));
        }
    }
    if matches!(message.display.as_deref(), Some("banner" | "poster")) && message.expires.is_none()
    {
        return Err(Error::field(
            "a banner or a poster needs expires",
            "expires",
        ));
    }
    Ok(())
}

impl<T: Transport> Client<T> {
    /// The `client_id` of a message to write, from the client's [`Entropy`](super::Entropy):
    /// draw it once, keep it with the draft, and give it again when the message
    /// is sent again after a cut, so that the server keeps one message (L-5.9-8).
    #[must_use]
    pub fn new_client_id(&self) -> String {
        let mut raw = [0u8; 18];
        self.options.entropy.fill(&mut raw);
        to_base64url(&raw)
    }

    /// What a server would refuse is refused before it is sent (L-5.9-6). The
    /// size is counted in bytes of UTF-8, against the server's own limit once
    /// its handshake is read.
    fn check_message(&self, body: &str, client_id: &str) -> Result<()> {
        if body.trim().is_empty() || body.chars().any(|c| c.is_control() && c != '\n') {
            return Err(Error::field(
                "a message is a plain text, not blank, its only control character the line feed",
                "body",
            ));
        }
        let size = self
            .hello
            .as_ref()
            .and_then(|h| h.limits.as_ref())
            .and_then(|l| l.message_size)
            .and_then(|n| usize::try_from(n).ok());
        if let Some(size) = size.filter(|size| body.len() > *size) {
            return Err(Error::field(
                format!("a message is {size} bytes of UTF-8 at most on this server"),
                "body",
            ));
        }
        if !client_id_ok(client_id) {
            return Err(Error::field(
                "16 to 64 letters, digits, '_' and '-': see Client::new_client_id",
                "client_id",
            ));
        }
        Ok(())
    }

    fn write(&mut self, path: &str, body: Vec<u8>) -> Result<Message> {
        let reply = self.admin_post("message", path, body, &[200, 201], &[])?;
        document(&reply.body, "message")
    }

    /// A page of the account's conversation with the administrators and their
    /// announcements, the newest first, with the count of those not read (scope
    /// `messages`). A reader takes a `level` it does not know as `info`
    /// (L-5.9-2), and shows a message whose `subject` it does not know without
    /// it (L-5.9-3).
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn messages(&mut self, list: &AdminList) -> Result<Messages> {
        let reply = self.send(&Self::admin_list("messages", "/messages", list))?;
        document(&reply.body, "messages")
    }

    /// Every message the account sees, page by page.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, a cursor given twice, or too many pages.
    pub fn all_messages(&mut self, list: &AdminList) -> Result<Vec<Message>> {
        self.admin_pages("messages", list.clone(), Self::messages, |p| {
            (p.items, p.next)
        })
    }

    /// Writes to the administrators: [`MessageCreate::new`] with the text and an
    /// id from [`new_client_id`](Self::new_client_id), and `language`,
    /// `reply_to` and `subject` when there are some. After a cut, send the same
    /// document again (L-5.9-8).
    ///
    /// # Errors
    ///
    /// When the text or the id is not one, `409` when the id is another
    /// message's, `429` past the server's limits, or any error of the exchange.
    pub fn send_message(&mut self, message: &MessageCreate) -> Result<Message> {
        self.check_message(&message.body, &message.client_id)?;
        let mut message = message.clone();
        message.schema = SCHEMA;
        self.write("/messages", json(&message)?)
    }

    /// Marks as read the message `up_to` and all before it, on every device of the account.
    ///
    /// # Errors
    ///
    /// When `up_to` is not an id, or any error of the exchange.
    pub fn mark_messages_read(&mut self, up_to: &str) -> Result<()> {
        check_id(up_to, "up_to")?;
        self.messages_read(&MessageRead {
            schema: SCHEMA,
            up_to: Some(up_to.to_owned()),
            ..MessageRead::default()
        })
    }

    fn messages_read(&mut self, read: &MessageRead) -> Result<()> {
        let body = json(read)?;
        self.admin_post("messages read", "/messages/read", body, &[], &[204])
            .map(|_| ())
    }

    fn put(&mut self, what: &'static str, path: &str, body: Vec<u8>, media: &str) -> Result<()> {
        let mut call = Call::get(what, path);
        call.method = "PUT";
        call.statuses = &[];
        call.empty_statuses = &[204];
        call.body = Some(body);
        call.headers.push(("Content-Type", media.to_owned()));
        self.send(&call).map(|_| ())
    }

    /// Sends the choice its user picked among those of a message's button
    /// `answer`, in place of the one before, for the whole account; the message
    /// then gives it as `chosen`. Say before the press that the administrators
    /// see it, with the account's name. Nothing else tells the server that a
    /// button was pressed (L-5.9-47).
    ///
    /// # Errors
    ///
    /// When `id` is not an id, `400` for a choice the message does not have, or
    /// any error of the exchange.
    pub fn answer_message(&mut self, id: &str, choice: &str) -> Result<()> {
        check_id(id, "id")?;
        let body = json(&MessageAnswer {
            schema: SCHEMA,
            choice: choice.to_owned(),
            ..MessageAnswer::default()
        })?;
        let path = format!("/messages/{}/answer", quote(id));
        self.put("answer", &path, body, "application/json")
    }

    /// A message's image, checked before anything decodes it: from this server's
    /// origin alone, no redirect followed, its size, its SHA-256, its type and
    /// its dimensions as said (L-5.9-38). `None` when anything differs: show the
    /// message without it, and no error.
    ///
    /// # Errors
    ///
    /// Any error of the handshake, when it was not read yet.
    pub fn message_image(&mut self, image: &MessageImage) -> Result<Option<Vec<u8>>> {
        if self.base.is_none() {
            self.handshake()?;
        }
        let picture = Picture {
            what: "image",
            url: &image.url,
            size: image.size,
            media_type: &image.r#type,
            limit: IMAGE_LIMIT,
            anonymous: false,
        };
        Ok(self
            .picture(&picture)
            .filter(|data| message_image_problem(image, data).is_none()))
    }

    /// Says that these messages were seen: their whole text was on the screen,
    /// opened and read to its end, or in a poster; never one that was a notice, a
    /// banner, a line of the list, or that was seen before its user agreed
    /// (L-5.9-52, L-5.9-56). The account's `views` is read again first: `false`
    /// when it does not share them ([`share_views`](Self::share_views)), and
    /// nothing was sent; erase those you kept.
    ///
    /// # Errors
    ///
    /// When one is not an id, or any error of the exchange.
    pub fn say_seen<S: AsRef<str>>(&mut self, ids: &[S]) -> Result<bool> {
        let mut seen: Vec<String> = Vec::new();
        for id in ids.iter().map(AsRef::as_ref) {
            check_id(id, "seen")?;
            if !seen.iter().any(|s| s == id) {
                seen.push(id.to_owned());
            }
        }
        if !seen.is_empty() && self.account()?.views != Some(true) {
            return Ok(false);
        }
        for some in seen.chunks(SEEN_AT_ONCE) {
            self.messages_read(&MessageRead {
                schema: SCHEMA,
                seen: Some(some.to_vec()),
                ..MessageRead::default()
            })?;
        }
        Ok(true)
    }

    /// Removes a message from the account's view, on every device; the
    /// administrators keep theirs. Say so to the user: it takes nothing back.
    ///
    /// # Errors
    ///
    /// When `id` is not an id, or any error of the exchange.
    pub fn remove_message(&mut self, id: &str) -> Result<()> {
        check_id(id, "id")?;
        self.admin_delete("message", &format!("/messages/{}", quote(id)), Vec::new())
    }

    /// A page of every conversation and the announcements, the newest first, or
    /// of one account's conversation (scope `admin`).
    ///
    /// # Errors
    ///
    /// Any error of the exchange; `404` on a server without messages.
    pub fn admin_messages(&mut self, options: &AdminMessagesOptions) -> Result<AdminMessages> {
        let mut call = Self::admin_list("messages", "/admin/messages", &options.list);
        if let Some(user) = &options.user {
            call.query.push(("user".to_owned(), user.clone()));
        }
        let reply = self.send(&call)?;
        document(&reply.body, "messages")
    }

    /// Every message the administrators see, page by page.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, a cursor given twice, or too many pages.
    pub fn all_admin_messages(&mut self, options: &AdminMessagesOptions) -> Result<Vec<Message>> {
        let user = options.user.clone();
        self.admin_pages(
            "messages",
            options.list.clone(),
            move |client, list| {
                client.admin_messages(&AdminMessagesOptions {
                    user: user.clone(),
                    list: list.clone(),
                })
            },
            |p| (p.items, p.next),
        )
    }

    /// Writes as the administrators (scope `admin`), to one account
    /// ([`AdminMessageCreate::to`]) or to everyone
    /// ([`AdminMessageCreate::to_everyone`]). `level` is `info`, `important` or
    /// `quiet`, `expires` the RFC 3339 time it goes, `author` the name it is signed with.
    ///
    /// `display` (the most it is shown), `rich` (the same text in blocks, `body`
    /// being its [`plain_rich`]), `image` (what
    /// [`keep_message_image`](Self::keep_message_image) gave) and `actions` (1 to
    /// 3 buttons) go only to a server that announces them in `limits`, which are
    /// read first when they were not: an error otherwise, and nothing is sent
    /// (L-5.9-27). `body` says everything: older clients show it alone.
    ///
    /// # Errors
    ///
    /// When this server does not take a part of it, when it is for both or for no one, or an announcement that answers a
    /// message, then as [`send_message`](Self::send_message).
    pub fn send_admin_message(&mut self, message: &AdminMessageCreate) -> Result<Message> {
        let everyone = message.everyone == Some(true);
        if message.user.is_some() == everyone || message.everyone == Some(false) {
            return Err(Error::field(
                "a message goes to one account (user) or to everyone, not both",
                "user",
            ));
        }
        if everyone && message.reply_to.is_some() {
            return Err(Error::field(
                "an announcement answers no message",
                "reply_to",
            ));
        }
        let parts = more_than_a_text(message);
        if parts && self.hello.is_none() {
            self.handshake()?;
        }
        self.check_message(&message.body, &message.client_id)?;
        if parts {
            check_parts(message, &self.message_limits())?;
        }
        let mut message = message.clone();
        message.schema = SCHEMA;
        self.write("/admin/messages", json(&message)?)
    }

    fn message_limits(&self) -> Limits {
        self.hello
            .as_ref()
            .and_then(|h| h.limits.clone())
            .unwrap_or_default()
    }

    /// Sends an image for the messages to come (scope `admin`), and gives its
    /// SHA-256, by which a message names it
    /// ([`AdminMessageCreateImage::new`](crate::generated::models::AdminMessageCreateImage::new)):
    /// a PNG or a JPEG, not animated, of 64x64 to 1280x720 pixels,
    /// `limits.message_image` bytes at most. The server keeps it for a day at least.
    ///
    /// # Errors
    ///
    /// When this server takes no image, or not this one, or any error of the exchange.
    pub fn keep_message_image(&mut self, data: &[u8]) -> Result<String> {
        if self.hello.is_none() {
            self.handshake()?;
        }
        let most = self
            .message_limits()
            .message_image
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or_else(|| Error::field("this server takes no image in a message", "image"))?;
        if data.len() > most {
            return Err(Error::field(
                format!("an image is {most} bytes at most on this server"),
                "image",
            ));
        }
        let shape = image_shape(data)
            .ok_or_else(|| Error::field("an image is a PNG or a JPEG", "image"))?;
        let sha256 = sha256_hex(data);
        let path = format!("/admin/messages/images/{sha256}");
        self.put("image", &path, data.to_vec(), shape.media_type)?;
        Ok(sha256)
    }

    /// A page of whom a message of the server went to, by name, with their
    /// answers (scope `admin`). `views` false says that the account does not
    /// share what it saw, never that it did not see the message (L-5.9-59).
    ///
    /// # Errors
    ///
    /// When `id` is not an id, or any error of the exchange.
    pub fn admin_message_recipients(
        &mut self,
        id: &str,
        list: &AdminList,
    ) -> Result<AdminMessageRecipients> {
        check_id(id, "id")?;
        let path = format!("/admin/messages/{}/recipients", quote(id));
        let mut call = Call::get("recipients", &path);
        call.query = Self::listing(list.page_size, list.cursor.as_deref());
        let reply = self.send(&call)?;
        document(&reply.body, "recipients")
    }

    /// Every account a message of the server went to, page by page.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, a cursor given twice, or too many pages.
    pub fn all_admin_message_recipients(
        &mut self,
        id: &str,
        list: &AdminList,
    ) -> Result<Vec<MessageRecipient>> {
        self.admin_pages(
            "recipients",
            list.clone(),
            |client, list| client.admin_message_recipients(id, list),
            |p| (p.items, p.next),
        )
    }
}
