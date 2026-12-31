//! One account's devices together (SPEC.md § 28): [`groups`](crate::groups)
//! seals what is sent and reads what comes.

use super::{Call, Client, Error, Result, SCHEMA, json, quote};
use crate::documents::schema_of;
use crate::generated::models::GroupExchange;
use crate::groups::{NAMES_LIMIT, SEALED_LIMIT, SEQ_LIMIT, SealedDocument, is_name, key_id_of};
use crate::limits::{JSON_DOCUMENT, clip, load_json_but};
use crate::transport::Transport;
use crate::vocabulary::is_homebrew_id;

fn group_path(homebrew: &str, rest: &str) -> Result<String> {
    if !is_homebrew_id(homebrew) {
        return Err(Error::field(
            "a group is named by its homebrew's id",
            "homebrew",
        ));
    }
    Ok(format!("/groups/{}{rest}", quote(homebrew)))
}

impl<T: Transport> Client<T> {
    fn needs_groups(&mut self) -> Result<()> {
        if self.offers("groups")? {
            return Ok(());
        }
        // L-28-2
        Err(Error::document(
            "the server does not offer this account its devices' groups",
        ))
    }

    /// Sends what changed of this device's documents and takes the others'
    /// (scope `groups`). Not before its user turned it on for this server
    /// (L-28-3); `since` is what an earlier answer gave. An error says whether
    /// the service is withdrawn or the server out of reach:
    /// [`read_answer`](crate::groups::read_answer).
    ///
    /// # Errors
    ///
    /// When `homebrew` is not an id, a document is not a sealed one (nothing in
    /// clear leaves, L-28-9), the server does not offer it, or any error of the
    /// exchange.
    pub fn group_exchange(
        &mut self,
        homebrew: &str,
        documents: &[SealedDocument],
        since: Option<&str>,
    ) -> Result<GroupExchange> {
        let path = group_path(homebrew, "")?;
        let mut names: Vec<&str> = documents.iter().map(|d| d.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        if documents.len() > NAMES_LIMIT || names.len() != documents.len() {
            return Err(Error::field(
                format!("an exchange sends at most {NAMES_LIMIT} documents, each name once"),
                "documents",
            ));
        }
        let sealed = |d: &SealedDocument| {
            is_name(&d.name)
                && (1..=SEQ_LIMIT).contains(&d.seq)
                && d.sealed.len() <= SEALED_LIMIT
                && key_id_of(&d.sealed).is_some()
        };
        if !documents.iter().all(sealed) {
            return Err(Error::field(
                "not a sealed document of a group (GroupKey::seal)",
                "documents",
            ));
        }
        self.needs_groups()?;
        let sent: Vec<_> = documents.iter().map(SealedDocument::to_json).collect();
        let mut body = json!({ "schema": SCHEMA, "documents": sent });
        if let Some(since) = since {
            super::set(&mut body, "since", json!(since));
        }
        let mut call = Call::get("group exchange", &path);
        call.method = "POST";
        call.body = Some(serde_json::to_vec(&body).map_err(|e| Error::document(e.to_string()))?);
        call.json_body = true;
        let reply = self.send(&call)?;
        // `sealed` is longer than other strings: `GroupKey::open` bounds it.
        let value = load_json_but(&reply.body, JSON_DOCUMENT, "group exchange", Some("sealed"))?;
        let schema = schema_of(&value, "group exchange")?;
        if schema > SCHEMA {
            return Err(Error::NewerSchema {
                what: "group exchange".to_owned(),
                schema,
            });
        }
        serde_json::from_value(value)
            .map_err(|e| Error::field(clip(&e.to_string(), 160), "group exchange"))
    }

    fn group_delete(&mut self, path: &str) -> Result<()> {
        self.needs_groups()?;
        let mut call = Call::get("group", path);
        call.method = "DELETE";
        call.statuses = &[];
        call.empty_statuses = &[204];
        self.send(&call).map(|_| ())
    }

    /// Erases what this device keeps in the group, as when its user turns the
    /// service off (L-28-38).
    ///
    /// # Errors
    ///
    /// As [`group_exchange`](Self::group_exchange).
    pub fn group_leave(&mut self, homebrew: &str) -> Result<()> {
        self.group_delete(&group_path(homebrew, "/devices/current")?)
    }

    /// Erases what every device of the account keeps in the group.
    ///
    /// # Errors
    ///
    /// As [`group_exchange`](Self::group_exchange).
    pub fn group_erase(&mut self, homebrew: &str) -> Result<()> {
        self.group_delete(&group_path(homebrew, "")?)
    }

    /// Whether the server takes a device that keeps nothing in a group yet
    /// (L-28-5).
    ///
    /// # Errors
    ///
    /// When the handshake fails.
    pub fn groups_open(&mut self) -> Result<bool> {
        let offered = self.offers("groups")?;
        let closed = self
            .hello()
            .and_then(|h| h.limits.as_ref())
            .and_then(|l| l.groups_new)
            == Some(false);
        Ok(offered && !closed)
    }
}
