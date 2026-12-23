//! A request under way while its account is deleted leaves nothing to the account made next under
//! its name (L-5.7-7): each write is held between the reading of its token and the store, which is
//! when the account goes.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::digest::{format_digest, sha256_hex};
use lantern_protocol::generated::models::AdminMessageCreate;
use lantern_protocol::server::{
    AccountInfo, Accounts, AppBackupsMode, Auth, MemoryAccounts, MemoryActivity, MemoryAppBackups,
    MemoryMessages, MemoryRequests, MemorySaves, MemorySync, MemoryTokens, Options, Request,
    SaveOptions, Server, StoreError, TokenRecord, Tokens, token_hash,
};
use lantern_protocol::transport::Headers;
use serde_json::{Value, json};

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        for (i, byte) in buffer.iter_mut().enumerate() {
            let lane = n.to_le_bytes()[i % 8];
            *byte = lane.wrapping_add(u8::try_from(i / 8 % 251).unwrap());
        }
    }
}

const NOW: i64 = 1_796_400_000;
const GAME: &str = "0100AB1200010000";
const HOMEBREW: &str = "org.example.frostline";
const LONG: Duration = Duration::from_secs(10);
const EVERY: &[&str] = &[
    "library",
    "account",
    "saves",
    "requests",
    "messages",
    "sync.read",
    "sync.write",
    "app_backups",
];

/// Whom to hold, told once it is read, and what lets it go.
type Hold = (&'static str, Sender<()>, Receiver<()>);

/// Accounts that hold the next reading of one of them, once it is read, until let go.
struct Held {
    accounts: Arc<MemoryAccounts>,
    hold: Mutex<Option<Hold>>,
}

impl Accounts for Held {
    fn account(&self, name: &str) -> Result<Option<AccountInfo>, StoreError> {
        let found = self.accounts.account(name)?;
        let hold = self.hold.lock().unwrap().take_if(|h| h.0 == name);
        if let Some((_, reached, let_go)) = hold {
            reached.send(()).unwrap();
            let_go.recv_timeout(LONG).unwrap();
        }
        Ok(found)
    }
}

struct Shelf {
    server: Server,
    held: Arc<Held>,
    tokens: Arc<MemoryTokens>,
}

fn token_of(name: &str) -> String {
    format!("fictional-token-of-{name}-0123456789abcdef")
}

impl Shelf {
    fn new() -> Self {
        let accounts = Arc::new(MemoryAccounts::new());
        let held = Arc::new(Held {
            accounts: Arc::clone(&accounts),
            hold: Mutex::new(None),
        });
        let tokens = Arc::new(MemoryTokens::new());
        let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
        demo::BASE.clone_into(&mut options.base);
        options.clock = Arc::new(|| NOW);
        options.auth = Some(
            Auth::new(
                Arc::clone(&held) as _,
                Arc::clone(&tokens) as _,
                Arc::new(Counter),
            )
            .with_admin(accounts as _),
        );
        options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
        options.requests = Some(Arc::new(MemoryRequests::new()));
        options.sync = Some(Arc::new(MemorySync::new()));
        options.activity = Some(Arc::new(MemoryActivity::new()));
        options.messages = Some(Arc::new(MemoryMessages::new()));
        options.app_backups = Some(Arc::new(MemoryAppBackups::new()));
        options.app_backups_mode = AppBackupsMode::Open;
        let library = Arc::new(demo::library(Arc::new(Counter)).unwrap());
        let shelf = Self {
            server: Server::new(library, options).unwrap(),
            held,
            tokens,
        };
        shelf.make("lea", EVERY);
        shelf.make("noa", EVERY);
        shelf.make("ada", &["library", "admin"]);
        shelf
    }

    /// Makes an account, with a console whose token is always the same.
    fn make(&self, name: &str, scopes: &[&str]) {
        self.held.accounts.insert(AccountInfo::new(name, scopes));
        let scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
        let record = TokenRecord::new(&format!("d_{name}"), name, "console", scopes, NOW);
        self.tokens
            .insert(&token_hash(&token_of(name)), record)
            .unwrap();
    }

    /// Holds the next reading of `name`: told once it is read, and what lets it go.
    fn hold(&self, name: &'static str) -> (Receiver<()>, Sender<()>) {
        let (reached, is_reached) = channel();
        let (let_go, goes) = channel();
        *self.held.hold.lock().unwrap() = Some((name, reached, goes));
        (is_reached, let_go)
    }

    fn call(
        &self,
        who: &str,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, Value) {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut set = Headers::new();
        set.set("Host", "shelf.example.org");
        set.set("Authorization", format!("Bearer {}", token_of(who)));
        for (name, value) in headers {
            set.set(name, *value);
        }
        let reply = self.server.handle(&Request {
            method: method.to_owned(),
            path: format!("{}/v1{path}", demo::BASE),
            query: query.to_owned(),
            headers: set,
            body: body.to_vec(),
            secure: true,
            remote: None,
        });
        let status = reply.status;
        let body = reply.into_bytes().unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    fn json(&self, method: &str, target: &str, body: &Value) -> u16 {
        let kind = [("Content-Type", "application/json")];
        let body = body.to_string();
        self.call("lea", method, target, &kind, body.as_bytes()).0
    }

    fn bytes(&self, target: &str, kind: &str, more: &[(&str, &str)], body: &[u8]) -> u16 {
        let digest = format_digest(&sha256_hex(body)).unwrap();
        let mut headers = vec![
            ("Content-Type", kind),
            ("Content-Digest", digest.as_str()),
            ("Lantern-Platform", "switch"),
        ];
        headers.extend_from_slice(more);
        self.call("lea", "POST", target, &headers, body).0
    }

    fn total(&self, target: &str, list: &str) -> usize {
        let (status, doc) = self.call("lea", "GET", target, &[], b"");
        assert_eq!(status, 200, "{target}: {doc}");
        doc[list].as_array().unwrap().len()
    }

    /// Deletes lea while `write` is held, then makes the account again.
    fn delete_during(&self, write: impl FnOnce() + Send) {
        let (reached, let_go) = self.hold("lea");
        thread::scope(|scope| {
            let writer = scope.spawn(write);
            reached.recv_timeout(LONG).unwrap();
            let (over, is_over) = channel();
            let eraser = scope.spawn(move || {
                self.server.delete_account("lea").unwrap();
                let _ = over.send(());
            });
            // It waits for the write; one that does not wait is over by now.
            let _ = is_over.recv_timeout(Duration::from_millis(200));
            let_go.send(()).unwrap();
            writer.join().unwrap();
            eraser.join().unwrap();
        });
        self.make("lea", EVERY);
    }
}

fn save(shelf: &Shelf) -> u16 {
    let mut zip = b"PK\x03\x04".to_vec();
    zip.extend([0; 100]);
    shelf.bytes(&format!("/saves/{GAME}"), "application/zip", &[], &zip)
}

fn app_backup(shelf: &Shelf) -> u16 {
    let mut data = b"LTNAPP01".to_vec();
    data.extend([0; 192]);
    let how = "lantern-app-e2e-1; key_id=0000000000000000";
    shelf.bytes(
        &format!("/app-backups/{HOMEBREW}"),
        "application/octet-stream",
        &[("Lantern-Save-Encryption", how)],
        &data,
    )
}

fn request(shelf: &Shelf) -> u16 {
    let body = json!({"schema": 1, "platform": "switch", "title_id": "0500ABCDEF120000"});
    shelf.json("POST", "/requests", &body)
}

fn message(shelf: &Shelf) -> u16 {
    let body = json!({"schema": 1, "client_id": "client-id-0000000001", "body": "Hello"});
    shelf.json("POST", "/messages", &body)
}

#[test]
fn a_write_under_way_leaves_nothing_to_the_next_account() {
    // L-5.7-7
    type Case = (fn(&Shelf) -> u16, &'static str, &'static str);
    let cases: [Case; 4] = [
        (save, "/saves", "saves"),
        (app_backup, "/app-backups", "items"),
        (request, "/requests", "requests"),
        (message, "/messages", "items"),
    ];
    for (write, target, list) in cases {
        let shelf = Shelf::new();
        assert!(matches!(write(&shelf), 200 | 201), "{target}");
        assert_eq!(shelf.total(target, list), 1, "{target}"); // it is seen where the test looks
        let shelf = Shelf::new();
        shelf.delete_during(|| {
            write(&shelf);
        });
        assert_eq!(shelf.total(target, list), 0, "{target}");
        assert_eq!(shelf.total("/account/activity", "items"), 0, "{target}");
    }
}

#[test]
fn a_sync_under_way_leaves_nothing_to_the_next_account() {
    // L-5.7-7
    let shelf = Shelf::new();
    let write = |generation: &Value| {
        let value = json!({"platform": "switch", "title_id": GAME});
        let item = json!({
            "key": format!("switch/{GAME}"), "value": value, "updated": "2026-12-04T15:20:00Z"
        });
        let body = json!({"schema": 1, "generation": generation, "items": [item]});
        shelf.json("PATCH", "/sync/wishes", &body)
    };
    let generation = || shelf.call("lea", "GET", "/sync", &[], b"").1["generation"].clone();
    assert_eq!(write(&generation()), 200);
    assert_eq!(shelf.total("/sync/wishes", "items"), 1);
    let now = generation();
    shelf.delete_during(|| {
        write(&now);
    });
    assert_eq!(shelf.total("/sync/wishes", "items"), 0);
}

#[test]
fn a_message_of_the_servers_own_pages_goes_with_the_account() {
    // L-5.7-7
    let shelf = Shelf::new();
    shelf.delete_during(|| {
        let draft = AdminMessageCreate::to("lea", "Hello", "");
        shelf.server.write_message(&draft, "ada").unwrap();
    });
    assert_eq!(shelf.total("/messages", "items"), 0);
}

#[test]
fn a_deletion_holds_no_one_back() {
    let shelf = Shelf::new();
    let (reached, let_go) = shelf.hold("lea");
    thread::scope(|scope| {
        let writer = scope.spawn(|| save(&shelf));
        reached.recv_timeout(LONG).unwrap();
        let eraser = scope.spawn(|| shelf.server.delete_account("lea"));
        while shelf.held.accounts.account("lea").unwrap().is_some() {
            thread::yield_now();
        }
        assert_eq!(shelf.call("noa", "GET", "/saves", &[], b"").0, 200);
        // Gone at once, though what it had is still being erased.
        assert_eq!(shelf.call("lea", "GET", "/saves", &[], b"").0, 401);
        assert!(!eraser.is_finished());
        let_go.send(()).unwrap();
        assert_eq!(writer.join().unwrap(), 201);
        eraser.join().unwrap().unwrap();
    });
}

#[test]
fn two_accounts_are_deleted_at_once() {
    let shelf = Shelf::new();
    let delete = |name: &str| {
        let target = format!("/admin/users/{name}?confirm={name}");
        shelf.call("ada", "DELETE", &target, &[], b"").0
    };
    let (reached, let_go) = shelf.hold("ada");
    thread::scope(|scope| {
        let first = scope.spawn(|| delete("lea"));
        reached.recv_timeout(LONG).unwrap();
        assert_eq!(delete("noa"), 204); // it does not wait for the other
        let_go.send(()).unwrap();
        assert_eq!(first.join().unwrap(), 204);
    });
}
