// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

//! Why an access is suspended and the messages it keeps (SPEC.md § 5.11), on
//! the server toolkit.

#![cfg(feature = "server")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::server::{
    AccountAdmin, AccountInfo, AdminError, Auth, EventOptions, Hold, Invitation, MemoryAccounts,
    MemoryMessages, MemoryTokens, MessageParts, Options, Request, Server, StoreError, Suspension,
    TokenRecord, Tokens, token_hash,
};
use lantern_protocol::transport::Headers;
use serde_json::{Value, json};

const NOW: i64 = 1_796_400_000;
const PAST: i64 = NOW - 60;
const FUTURE: i64 = NOW + 86_400;
const FUTURE_TEXT: &str = "2999-01-01T00:00:00Z";
const GAME: &str = "0100AB1200010000";
const V1: &str = "/api/lantern/v1";
const ALL: [&str; 3] = ["library", "account", "messages"];

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n.to_le_bytes()[i % 8].wrapping_add(u8::try_from(i / 8 % 251).unwrap());
        }
    }
}

struct Answer {
    status: u16,
    headers: Headers,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or("").to_owned()
    }
}

/// `lea` and her console, and `ada`, an administrator, and hers.
struct Shelf {
    server: Server,
    accounts: Arc<MemoryAccounts>,
    tokens: Arc<MemoryTokens>,
}

/// The token of a device is `et_<device>`.
fn keep(tokens: &dyn Tokens, account: &str, device: &str, scopes: &[&str]) {
    let scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
    let record = TokenRecord::new(&format!("d_{device}"), account, device, scopes, NOW);
    tokens
        .insert(&token_hash(&format!("et_{device}")), record)
        .unwrap();
}

fn server(auth: Auth) -> Server {
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    demo::BASE.clone_into(&mut options.base);
    options.auth = Some(auth);
    options.messages = Some(Arc::new(MemoryMessages::new()));
    options.message_parts = MessageParts::default();
    options.events = Some(EventOptions::new(&Counter));
    options.clock = Arc::new(|| NOW);
    Server::new(Arc::new(demo::library(Arc::new(Counter)).unwrap()), options).unwrap()
}

fn people(accounts: &MemoryAccounts) {
    accounts.insert(AccountInfo::new("lea", &ALL));
    accounts.insert(AccountInfo::new("ada", &["library", "admin", "messages"]));
}

fn shelf() -> Shelf {
    let accounts = Arc::new(MemoryAccounts::new());
    people(&accounts);
    let tokens = Arc::new(MemoryTokens::new());
    keep(tokens.as_ref(), "lea", "lea-console", &ALL);
    keep(
        tokens.as_ref(),
        "ada",
        "ada-phone",
        &["library", "admin", "messages"],
    );
    let auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::clone(&tokens) as _,
        Arc::new(Counter),
    )
    .with_admin(Arc::clone(&accounts) as _);
    Shelf {
        server: server(auth),
        accounts,
        tokens,
    }
}

fn call(server: &Server, device: &str, method: &str, path: &str, body: Option<&Value>) -> Answer {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let mut headers = Headers::new();
    headers.set("Host", "shelf.example.org");
    headers.set("Authorization", format!("Bearer et_{device}"));
    if body.is_some() {
        headers.set("Content-Type", "application/json");
    }
    let reply = server.handle(&Request {
        method: method.to_owned(),
        path: format!("{V1}{path}"),
        query: query.to_owned(),
        headers,
        body: body.map_or_else(Vec::new, |b| b.to_string().into_bytes()),
        secure: true,
        remote: Some("192.168.1.20".parse().unwrap()),
    });
    let mut headers = Headers::new();
    for (name, value) in reply.headers.iter() {
        headers.add(name, value);
    }
    Answer {
        status: reply.status,
        headers,
        body: reply.into_bytes().unwrap(),
    }
}

impl Shelf {
    fn get(&self, device: &str, path: &str) -> Answer {
        call(&self.server, device, "GET", path, None)
    }

    fn patch(&self, body: &Value) -> Answer {
        call(
            &self.server,
            "ada-phone",
            "PATCH",
            "/admin/users/lea",
            Some(body),
        )
    }

    fn freeze(&self, suspension: &Value) -> Answer {
        self.patch(&json!({"schema": 1, "state": "frozen", "suspension": suspension}))
    }

    fn hello(&self, device: &str) -> Value {
        self.get(device, "/").json()
    }

    fn write(&self, text: &str) -> Answer {
        let body = json!({"schema": 1, "client_id": "client-id-0000000001", "body": text});
        call(
            &self.server,
            "lea-console",
            "POST",
            "/messages",
            Some(&body),
        )
    }
}

fn offered(hello: &Value) -> Vec<&str> {
    let features = hello["features"].as_object().unwrap();
    let on = features
        .iter()
        .filter(|(_, level)| level.as_i64() > Some(0));
    on.map(|(family, _)| family.as_str()).collect()
}

fn why(reason: Option<&str>, until: Option<i64>) -> Suspension {
    let mut suspension = Suspension::new();
    suspension.reason = reason.map(str::to_owned);
    suspension.until = until;
    suspension
}

#[test]
fn the_handshake_says_why_and_the_messages_stay_open() {
    // L-5.11-1, L-5.11-7, L-5.11-8, L-5.11-9
    let s = shelf();
    let r = s.freeze(&json!({"reason": "Back on Monday.", "language": "en", "until": FUTURE_TEXT}));
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(
        r.json()["suspension"],
        json!({"of": "account", "reason": "Back on Monday.", "language": "en",
               "until": FUTURE_TEXT, "messages": true})
    );
    let said = s.hello("lea-console");
    assert_eq!(said["account"]["state"], "frozen");
    assert_eq!(
        said["account"]["suspension"],
        json!({"of": "account", "reason": "Back on Monday.", "language": "en", "until": FUTURE_TEXT})
    );
    assert_eq!(offered(&said), ["messages", "pairing", "signatures"]);
    assert!(said["limits"]["message_size"].is_i64());
    assert_eq!(s.get("lea-console", "/messages").status, 200);
    assert_eq!(s.write("Why?").status, 201);
    let refused = s.get("lea-console", "/apps");
    assert_eq!(
        (refused.status, refused.code()),
        (403, "account_frozen".to_owned())
    );
    assert_eq!(refused.json()["detail"], "Back on Monday.");
    assert_eq!(refused.json()["language"], "en");
    assert_eq!(refused.headers.get("Content-Language"), Some("en"));
    for closed in ["/account", "/events"] {
        assert_eq!(s.get("lea-console", closed).status, 403, "{closed}");
    }
}

#[test]
fn a_reason_in_no_language_says_none() {
    let s = shelf();
    assert_eq!(s.freeze(&json!({"reason": "Plus tard."})).status, 200);
    let refused = s.get("lea-console", "/apps");
    assert_eq!(refused.json()["detail"], "Plus tard.");
    assert!(refused.json().get("language").is_none());
    assert!(refused.headers.get("Content-Language").is_none());
}

#[test]
fn no_reason_keeps_the_servers_own_words() {
    let s = shelf();
    assert_eq!(s.freeze(&json!({})).status, 200);
    assert_eq!(
        s.hello("lea-console")["account"]["suspension"],
        json!({"of": "account"})
    );
    let refused = s.get("lea-console", "/apps").json();
    assert_eq!(refused["detail"], "This account may do nothing for now.");
    assert_eq!(refused["language"], "en");
}

#[test]
fn the_operator_may_close_the_messages() {
    // L-5.11-8
    let s = shelf();
    assert_eq!(s.freeze(&json!({"messages": false})).status, 200);
    let said = s.hello("lea-console");
    assert_eq!(offered(&said), ["pairing", "signatures"]);
    assert!(said["limits"].get("message_size").is_none());
    assert_eq!(s.get("lea-console", "/messages").code(), "account_frozen");
}

#[test]
fn a_frozen_administrator_reads_their_own_messages_alone() {
    // L-5.11-9
    let s = shelf();
    let body = json!({"schema": 1, "client_id": "client-id-0000000002", "user": "lea",
                      "body": "Look"});
    let picture = sha256_kept(&s);
    let mut body = body;
    body["image"] = json!({"sha256": picture});
    let sent = call(
        &s.server,
        "ada-phone",
        "POST",
        "/admin/messages",
        Some(&body),
    );
    assert_eq!(sent.status, 201, "{}", sent.json());
    let image = format!("/messages/images/{picture}");
    assert_eq!(s.get("ada-phone", &image).status, 200);
    assert!(s.accounts.set_frozen("ada", true));
    assert_eq!(
        offered(&s.hello("ada-phone")),
        ["messages", "pairing", "signatures"]
    );
    assert_eq!(s.get("ada-phone", "/admin/messages").status, 403);
    assert_eq!(s.get("ada-phone", "/messages").status, 200);
    // Another account's image is an administrator's to see, not a suspended one's.
    assert_eq!(s.get("ada-phone", &image).status, 404);
    assert!(s.accounts.set_frozen("lea", true));
    assert_eq!(s.get("lea-console", &image).status, 200);
}

/// The SHA-256 of an image `ada` uploaded.
fn sha256_kept(s: &Shelf) -> String {
    let data = demo::png(64);
    let sha256 = lantern_protocol::digest::sha256_hex(&data);
    let mut headers = Headers::new();
    headers.set("Host", "shelf.example.org");
    headers.set("Authorization", "Bearer et_ada-phone");
    headers.set("Content-Type", "image/png");
    let reply = s.server.handle(&Request {
        method: "PUT".to_owned(),
        path: format!("{V1}/admin/messages/images/{sha256}"),
        query: String::new(),
        headers,
        body: data,
        secure: true,
        remote: None,
    });
    assert!(reply.status < 300, "{}", reply.status);
    sha256
}

#[test]
fn the_buttons_left_to_a_suspended_account() {
    // L-5.11-10
    let s = shelf();
    let body = json!({"schema": 1, "client_id": "client-id-0000000003", "user": "lea",
    "body": "Look",
    "subject": {"kind": "title", "platform": "switch", "title_id": GAME},
    "actions": [
        {"kind": "answer", "choices": [{"id": "yes", "label": "Yes"}, {"id": "no", "label": "No"}]},
        {"kind": "get_title", "platform": "switch", "title_id": GAME},
    ]});
    let sent = call(
        &s.server,
        "ada-phone",
        "POST",
        "/admin/messages",
        Some(&body),
    );
    assert_eq!(sent.status, 201, "{}", sent.json());
    let kinds = |message: &Value| -> Vec<String> {
        let actions = message["actions"].as_array().unwrap().iter();
        actions
            .map(|a| a["kind"].as_str().unwrap().to_owned())
            .collect()
    };
    let before = s.get("lea-console", "/messages").json()["items"][0].clone();
    assert_eq!(kinds(&before), ["answer", "get_title"]);
    assert!(before["subject"]["name"].is_string());
    assert_eq!(s.freeze(&json!({"reason": "Later."})).status, 200);
    let after = s.get("lea-console", "/messages").json()["items"][0].clone();
    assert_eq!(kinds(&after), ["answer"]);
    assert!(after["subject"].get("name").is_none());
}

#[test]
fn lifting_erases_the_reason_and_another_change_keeps_it() {
    // L-5.11-13
    let s = shelf();
    assert_eq!(s.freeze(&json!({"reason": "Back on Monday."})).status, 200);
    let kept = s.patch(&json!({"schema": 1, "scopes": ["library", "messages"]}));
    assert_eq!(kept.json()["suspension"]["reason"], "Back on Monday.");
    let replaced = s.patch(&json!({"schema": 1, "state": "frozen"}));
    assert_eq!(
        replaced.json()["suspension"],
        json!({"of": "account", "messages": true})
    );
    assert_eq!(s.freeze(&json!({"reason": "Back on Monday."})).status, 200);
    let lifted = s.patch(&json!({"schema": 1, "state": "active"}));
    assert!(lifted.json().get("suspension").is_none());
    assert!(
        s.hello("lea-console")["account"]
            .get("suspension")
            .is_none()
    );
    let users = s.accounts.users().unwrap();
    assert!(users.iter().all(|u| u.suspension.is_none() && !u.frozen));
}

#[test]
fn a_suspension_ends_at_its_until() {
    // L-5.11-4
    let s = shelf();
    s.accounts
        .suspend_user("lea", None, &why(Some("Done."), Some(PAST)))
        .unwrap();
    assert_eq!(s.hello("lea-console")["account"]["state"], "active");
    assert_eq!(s.get("lea-console", "/apps").status, 200);
    assert_eq!(s.get("lea-console", "/account").json()["state"], "active");
    let users = s.get("ada-phone", "/admin/users").json();
    assert_eq!(users["items"][1]["state"], "active");
    assert!(users["items"][1].get("suspension").is_none());
}

#[test]
fn a_suspended_device_says_it_is_the_device() {
    // L-5.11-1, L-5.11-4
    let s = shelf();
    let reason = why(Some("This console only."), None);
    assert!(s.tokens.suspend_device("d_lea-console", &reason));
    assert_eq!(
        s.hello("lea-console")["account"]["suspension"],
        json!({"of": "device", "reason": "This console only."})
    );
    assert_eq!(s.get("lea-console", "/messages").status, 200);
    assert!(s.tokens.set_suspended("d_lea-console", false));
    assert!(
        s.hello("lea-console")["account"]
            .get("suspension")
            .is_none()
    );
    assert!(
        s.tokens
            .suspend_device("d_lea-console", &why(None, Some(PAST)))
    );
    assert_eq!(s.hello("lea-console")["account"]["state"], "active");
    assert_eq!(s.get("lea-console", "/apps").status, 200);
    // The account's suspension wins over the device's.
    s.accounts.set_frozen("lea", true);
    assert!(s.tokens.suspend_device("d_lea-console", &reason));
    assert_eq!(
        s.hello("lea-console")["account"]["suspension"],
        json!({"of": "account"})
    );
}

/// A record bound to a key, its device suspended until `until`.
fn suspended_record(id: &str, key: u8, until: i64) -> TokenRecord {
    let mut record = TokenRecord::new(id, "lea", "console", Vec::new(), NOW);
    record.key = Some(vec![key; 32]);
    record.suspended = true;
    record.suspension = Some(why(None, Some(until)));
    record
}

#[test]
fn a_held_key_is_released_at_the_suspensions_end() {
    // L-5.11-11
    let tokens = MemoryTokens::new();
    for (key, until, held) in [(1, FUTURE, true), (2, PAST, false)] {
        let id = format!("d_{key}");
        let record = suspended_record(&id, key, until);
        tokens.insert(&id, record.clone()).unwrap();
        assert_eq!(tokens.key_suspended_at(&[key; 32], NOW).unwrap(), held);
        tokens.hold(&record, NOW).unwrap();
        tokens.revoke(&id).unwrap();
        assert_eq!(tokens.key_suspended_at(&[key; 32], NOW).unwrap(), held);
    }
    assert_eq!(tokens.holds().unwrap()[0].until, Some(FUTURE));
}

#[test]
fn what_an_administrator_may_not_write() {
    // L-5.11-3
    for suspension in [
        json!({"reason": "x".repeat(513)}),
        json!({"reason": "é".repeat(257)}),
        json!({"reason": "a\tb"}),
        json!({"reason": " "}),
        json!({"reason": 3}),
        json!({"until": "2000-01-01T00:00:00Z"}),
        json!({"until": "2999-01-01T00:00:00+01:00"}),
        json!({"until": "2999-13-01T00:00:00Z"}),
        json!({"language": "not a tag!"}),
        json!({"language": format!("en{}", "-abcdefgh".repeat(4))}),
        json!({"messages": "no"}),
        json!(null),
        json!("later"),
    ] {
        let r = shelf().freeze(&suspension);
        assert_eq!(r.status, 400, "{suspension}");
    }
    let fine = json!({"reason": format!("{}\n{}", "é".repeat(200), "x"), "language": "pt-BR"});
    assert_eq!(shelf().freeze(&fine).status, 200);
}

#[test]
fn a_suspension_comes_with_frozen_alone() {
    let s = shelf();
    for body in [
        json!({"schema": 1, "state": "active", "suspension": {}}),
        json!({"schema": 1, "scopes": ["library"], "suspension": {}}),
    ] {
        assert_eq!(s.patch(&body).status, 400, "{body}");
    }
}

/// Stores written before suspensions said why: the required methods alone.
struct Older(Arc<MemoryAccounts>, MemoryTokens);

impl Tokens for Older {
    fn insert(&self, hash: &str, record: TokenRecord) -> Result<(), StoreError> {
        self.1.insert(hash, record)
    }
    fn find(&self, hash: &str) -> Result<Option<TokenRecord>, StoreError> {
        self.1.find(hash)
    }
    fn list(&self) -> Result<Vec<(String, TokenRecord)>, StoreError> {
        self.1.list()
    }
    fn revoke(&self, hash: &str) -> Result<bool, StoreError> {
        self.1.revoke(hash)
    }
    fn update_device(
        &self,
        id: &str,
        device: Option<&str>,
        app: Option<&lantern_protocol::generated::models::ClientApp>,
    ) -> Result<Option<TokenRecord>, StoreError> {
        self.1.update_device(id, device, app)
    }
    fn used(&self, id: &str, when: i64) -> Result<(), StoreError> {
        self.1.used(id, when)
    }
}

impl AccountAdmin for Older {
    fn users(&self) -> Result<Vec<AccountInfo>, StoreError> {
        self.0.users()
    }
    fn create_user(&self, account: AccountInfo) -> Result<(), AdminError> {
        self.0.create_user(account)
    }
    fn update_user(
        &self,
        name: &str,
        frozen: Option<bool>,
        scopes: Option<Vec<String>>,
    ) -> Result<Option<AccountInfo>, StoreError> {
        self.0.update_user(name, frozen, scopes)
    }
    fn delete_user(&self, name: &str) -> Result<bool, AdminError> {
        self.0.delete_user(name)
    }
    fn invitations(&self) -> Result<Vec<Invitation>, StoreError> {
        self.0.invitations()
    }
    fn create_invitation(&self, invitation: Invitation) -> Result<(), StoreError> {
        self.0.create_invitation(invitation)
    }
    fn revoke_invitation(&self, id: &str) -> Result<bool, StoreError> {
        self.0.revoke_invitation(id)
    }
    fn redeem(&self, code: &str, now: i64) -> Result<Option<Invitation>, StoreError> {
        self.0.redeem(code, now)
    }
}

#[test]
fn a_store_written_before_still_serves() {
    let accounts = Arc::new(MemoryAccounts::new());
    people(&accounts);
    let older = Arc::new(Older(Arc::clone(&accounts), MemoryTokens::new()));
    keep(
        older.as_ref(),
        "ada",
        "ada-phone",
        &["library", "admin", "messages"],
    );
    let auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::clone(&older) as _,
        Arc::new(Counter),
    )
    .with_admin(Arc::clone(&older) as _);
    let server = server(auth);
    let patch = |body: &Value| {
        call(
            &server,
            "ada-phone",
            "PATCH",
            "/admin/users/lea",
            Some(body),
        )
    };
    // What it cannot keep is refused, never dropped.
    let said = json!({"schema": 1, "state": "frozen", "suspension": {"reason": "Later."}});
    assert_eq!(patch(&said).status, 400);
    assert!(!accounts.users().unwrap().iter().any(|u| u.frozen));
    let bare = json!({"schema": 1, "state": "frozen", "suspension": {}});
    assert_eq!(patch(&bare).status, 200);
    // A held key without an end stays held.
    let mut record = suspended_record("d_old", 7, PAST);
    record.suspension = None;
    older.insert("old", record).unwrap();
    assert!(older.key_suspended_at(&[7; 32], NOW).unwrap());
    let _: Vec<Hold> = older.holds().unwrap();
}

#[cfg(feature = "sqlite")]
mod file {
    use super::*;
    use lantern_protocol::server::{Accounts, SqliteAccounts};
    use rusqlite::Connection;

    struct Folder(std::path::PathBuf);
    impl Folder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("lantern-suspension-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn kept() -> Suspension {
        let mut kept = why(Some("Plus tard."), Some(FUTURE));
        kept.language = Some("fr".to_owned());
        kept.messages = false;
        kept
    }

    #[test]
    fn the_file_keeps_the_suspension() {
        let folder = Folder::new("keeps");
        let path = folder.0.join("accounts.sqlite3");
        {
            let store = SqliteAccounts::open(&path).unwrap();
            store.create_user(AccountInfo::new("lea", &ALL)).unwrap();
            store.suspend_user("lea", None, &kept()).unwrap();
            let record = suspended_record("d_1", 9, FUTURE);
            store.insert("one", record).unwrap();
            assert!(store.suspend_device("d_1", &kept()).unwrap());
            let record = store.find("one").unwrap().unwrap();
            store.hold(&record, NOW).unwrap();
            store.revoke("one").unwrap();
        }
        let store = SqliteAccounts::open(&path).unwrap();
        let user = store.account("lea").unwrap().unwrap();
        assert_eq!(user.suspension, Some(kept()));
        assert!(store.key_suspended_at(&[9; 32], NOW).unwrap());
        assert!(!store.key_suspended_at(&[9; 32], FUTURE).unwrap());
        assert_eq!(store.holds().unwrap()[0].until, Some(FUTURE));
        // As every language writes it.
        let db = Connection::open(&path).unwrap();
        let text: String = db
            .query_row("SELECT suspension FROM users", [], |row| row.get(0))
            .unwrap();
        let text: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(text["reason"], "Plus tard.");
        assert_eq!(text["language"], "fr");
        assert_eq!(text["messages"], false);
        assert_eq!(text["until"], "2026-12-05T16:00:00Z"); // a day after NOW
        // A change of scopes leaves it, lifting erases it.
        let user = store.update_user("lea", None, Some(Vec::new())).unwrap();
        assert_eq!(user.unwrap().suspension, Some(kept()));
        let user = store.update_user("lea", Some(false), None).unwrap();
        assert_eq!(user.unwrap().suspension, None);
        let none: Option<String> = db
            .query_row("SELECT suspension FROM users", [], |row| row.get(0))
            .unwrap();
        assert_eq!(none, None);
    }

    #[test]
    fn a_file_without_the_columns_gains_them() {
        let folder = Folder::new("gains");
        let path = folder.0.join("accounts.sqlite3");
        drop(SqliteAccounts::open(&path).unwrap());
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "ALTER TABLE users DROP COLUMN suspension;
             ALTER TABLE devices DROP COLUMN suspension;
             ALTER TABLE holds DROP COLUMN until;",
        )
        .unwrap();
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        let store = SqliteAccounts::open(&path).unwrap();
        store.create_user(AccountInfo::new("lea", &ALL)).unwrap();
        assert!(store.suspend_user("lea", None, &kept()).unwrap().is_some());
        let record = suspended_record("d_1", 9, FUTURE);
        store.insert("one", record.clone()).unwrap();
        store.hold(&record, NOW).unwrap();
        assert_eq!(store.holds().unwrap()[0].until, Some(FUTURE));
        let after: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(after, version);
    }
}
