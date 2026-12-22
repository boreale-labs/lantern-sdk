//! Messages between an account and the administrators of its server (SPEC.md
//! § 5.9): the documents a client or a server's own page writes.
//!
//! A `client_id` is drawn for each message, and sent again with it when no
//! answer came: the server then keeps one message (L-5.9-8). A client draws it
//! with [`Client::new_client_id`](crate::client::Client::new_client_id), and
//! keeps it with the message until it is sent.

use crate::documents::SCHEMA;
use crate::generated::models::{AdminMessageCreate, MessageCreate, MessageSubject};

impl MessageCreate {
    /// A message of the account, with its text and the id drawn for it; the
    /// other fields are the caller's to set.
    #[must_use]
    pub fn new(body: &str, client_id: &str) -> Self {
        Self {
            schema: SCHEMA,
            client_id: client_id.to_owned(),
            body: body.to_owned(),
            ..Self::default()
        }
    }
}

impl AdminMessageCreate {
    /// An administrator's message to the account `user`.
    #[must_use]
    pub fn to(user: &str, body: &str, client_id: &str) -> Self {
        Self {
            schema: SCHEMA,
            client_id: client_id.to_owned(),
            body: body.to_owned(),
            user: Some(user.to_owned()),
            ..Self::default()
        }
    }

    /// An announcement to every account there is.
    #[must_use]
    pub fn to_everyone(body: &str, client_id: &str) -> Self {
        Self {
            schema: SCHEMA,
            client_id: client_id.to_owned(),
            body: body.to_owned(),
            everyone: Some(true),
            ..Self::default()
        }
    }
}

impl MessageSubject {
    /// A message about a title, which the library need not have.
    #[must_use]
    pub fn title(platform: &str, title_id: &str) -> Self {
        Self {
            kind: "title".to_owned(),
            platform: Some(platform.to_owned()),
            title_id: Some(title_id.to_owned()),
            ..Self::default()
        }
    }

    /// A message about a homebrew.
    #[must_use]
    pub fn homebrew(platform: &str, id: &str) -> Self {
        Self {
            kind: "homebrew".to_owned(),
            platform: Some(platform.to_owned()),
            homebrew: Some(id.to_owned()),
            ..Self::default()
        }
    }
}
