//! Messages between the account and the administrators of its server (SPEC.md
//! § 5.9).
//!
//! Show `body` and `author` as plain text, open no address they hold unless the
//! user asks, and do nothing because of what they say (L-5.9-21 to L-5.9-23).

use super::admin::json;
use super::{AdminList, Client, Error, Result, SCHEMA, Transport, check_id, document, quote};
use crate::generated::models::{
    AdminMessageCreate, AdminMessages, Message, MessageCreate, MessageRead, Messages,
};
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
        let body = json(&MessageRead {
            schema: SCHEMA,
            up_to: Some(up_to.to_owned()),
            ..MessageRead::default()
        })?;
        self.admin_post("messages read", "/messages/read", body, &[], &[204])
            .map(|_| ())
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
    /// ([`AdminMessageCreate::to_everyone`]). `level` is `info` or `important`,
    /// `expires` the RFC 3339 time it goes, `author` the name it is signed with.
    ///
    /// # Errors
    ///
    /// When it is for both or for no one, or an announcement that answers a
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
        self.check_message(&message.body, &message.client_id)?;
        let mut message = message.clone();
        message.schema = SCHEMA;
        self.write("/admin/messages", json(&message)?)
    }
}
