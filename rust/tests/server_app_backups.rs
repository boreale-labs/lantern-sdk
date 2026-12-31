//! The server's side of an app's own backups (SPEC.md § 9.5), without a
//! network. The scheme and the client are in `app_backups.rs`, the exchanges
//! with Python in `app_backups_cross.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::type_complexity,
    clippy::assigning_clones
)]

mod common;

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::digest::{content_digest, sha256_hex};
use lantern_protocol::error::Error;
use lantern_protocol::generated::models::AppBackup;
use lantern_protocol::server::{
    AccountInfo, Accounts, AppBackupLimits, AppBackupStore, AppBackupsMode, Auth, BODY_LIMIT, File,
    MemoryAccounts, MemoryActivity, MemoryAppBackups, MemorySaves, MemoryTokens, Options, Request,
    SaveOptions, Server, StoreError, StoredAppBackup, TokenRecord, Tokens, token_hash,
};
use lantern_protocol::transport::Headers;
use lantern_protocol::vocabulary::AppBackupPartsAsk;
use serde_json::{Value, json};

const NOW: i64 = 1_797_967_800; // 2026-12-22T19:30:00Z
const FROSTLINE: &str = "org.example.frostline";
const LAMP: &str = "org.example.lamp";
const KEY_ID: &str = "0a1b2c3d4e5f6071";
const APPS: &[&str] = &["library", "account", "app_backups"];
const ADMIN: &[&str] = &["library", "account", "saves", "admin"];

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .to_le_bytes();
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n[i % 8].wrapping_add(u8::try_from(i / 8 % 251).unwrap());
        }
    }
}

/// What a server takes for an encrypted backup: it can check no more than its first bytes.
fn sealed(mark: u8, size: usize) -> Vec<u8> {
    let mut data = b"LTNAPP01\x0a\x1b\x2c\x3d\x4e\x5f\x60\x71".to_vec();
    data.resize(size, mark);
    data
}

/// A server that takes the apps' own backups, with two accounts that hold the
/// scope, lea (two consoles) and noa, and an administrator, ada, who has the
/// saves but not this scope.
struct Shelf {
    server: Server,
    clock: Arc<AtomicI64>,
    accounts: Arc<MemoryAccounts>,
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

    #[track_caller]
    fn problem(&self, status: u16, code: &str) {
        let said = String::from_utf8_lossy(&self.body);
        assert_eq!(self.status, status, "{said}");
        assert_eq!(self.json()["code"], code, "{said}");
    }
}

fn options(accounts: &Arc<MemoryAccounts>) -> Options {
    let tokens = Arc::new(MemoryTokens::new());
    for (token, account, scopes) in [
        ("lea", "lea", APPS),
        ("lea2", "lea", APPS),
        ("noa", "noa", APPS),
        ("ada", "ada", ADMIN),
    ] {
        let scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
        let record = TokenRecord::new(
            &format!("d_{token}"),
            account,
            &format!("{token}'s console"),
            scopes,
            NOW,
        );
        tokens
            .insert(&token_hash(&token_of(token)), record)
            .unwrap();
    }
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.auth = Some(
        Auth::new(Arc::clone(accounts) as _, tokens, Arc::new(Counter))
            .with_admin(Arc::clone(accounts) as _),
    );
    options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
    options.activity = Some(Arc::new(MemoryActivity::new()));
    options.app_backups = Some(Arc::new(MemoryAppBackups::new()));
    options.app_backups_mode = AppBackupsMode::Open;
    options
}

fn token_of(name: &str) -> String {
    format!("fictional-token-of-{name}-0123456789abcdef")
}

fn shelf_with(tune: impl FnOnce(&mut Options)) -> Shelf {
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("lea", APPS));
    accounts.insert(AccountInfo::new("noa", APPS));
    accounts.insert(AccountInfo::new("ada", ADMIN));
    let clock = Arc::new(AtomicI64::new(NOW));
    let mut options = options(&accounts);
    let at = Arc::clone(&clock);
    options.clock = Arc::new(move || at.load(Ordering::SeqCst));
    tune(&mut options);
    let library = demo::library(Arc::new(Counter)).unwrap();
    Shelf {
        server: Server::new(Arc::new(library), options).unwrap(),
        clock,
        accounts,
    }
}

fn shelf() -> Shelf {
    shelf_with(|_| {})
}

impl Shelf {
    /// A request of `who` (nobody's, empty), for no platform unless `headers` name one.
    fn call(
        &self,
        who: &str,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Answer {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut set = Headers::new();
        set.set("Host", "shelf.example.org");
        if !who.is_empty() {
            set.set("Authorization", format!("Bearer {}", token_of(who)));
        }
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
        let mut headers = Headers::new();
        for (name, value) in reply.headers.iter() {
            headers.add(name, value);
        }
        Answer {
            status,
            headers,
            body: reply.into_bytes().unwrap(),
        }
    }

    fn get(&self, who: &str, target: &str) -> Answer {
        self.call(who, "GET", target, &[], b"")
    }

    fn delete(&self, who: &str, target: &str) -> Answer {
        self.call(who, "DELETE", target, &[], b"")
    }

    /// Sends `data` for a homebrew; `changes` are headers over the right ones, an empty one left out.
    fn send(&self, who: &str, homebrew: &str, data: &[u8], changes: &[(&str, &str)]) -> Answer {
        let (digest, encryption) = (
            content_digest(data),
            format!("lantern-app-e2e-1; key_id={KEY_ID}"),
        );
        let headers: Vec<(&str, &str)> = [
            ("Content-Type", "application/octet-stream"),
            ("Content-Digest", digest.as_str()),
            ("Lantern-Save-Encryption", encryption.as_str()),
            ("Lantern-Platform", "switch"),
        ]
        .into_iter()
        .map(|(name, value)| {
            let other = changes.iter().find(|(n, _)| *n == name);
            (name, other.map_or(value, |(_, v)| *v))
        })
        .filter(|(_, value)| !value.is_empty())
        .collect();
        self.call(
            who,
            "POST",
            &format!("/app-backups/{homebrew}"),
            &headers,
            data,
        )
    }

    /// The id of a backup sent, which must be new.
    #[track_caller]
    fn kept_on(&self, who: &str, platform: &str, homebrew: &str, data: &[u8]) -> String {
        let answer = self.send(who, homebrew, data, &[("Lantern-Platform", platform)]);
        assert_eq!(answer.status, 201, "{}", answer.json());
        answer.json()["backup_id"].as_str().unwrap().to_owned()
    }

    #[track_caller]
    fn kept(&self, who: &str, homebrew: &str, data: &[u8]) -> String {
        self.kept_on(who, "switch", homebrew, data)
    }

    #[track_caller]
    fn listed(&self, who: &str, query: &str) -> Vec<String> {
        let answer = self.get(who, &format!("/app-backups{query}"));
        assert_eq!(answer.status, 200, "{}", answer.json());
        ids(&answer.json())
    }

    fn hello(&self, who: &str) -> Value {
        let answer = self.get(who, "/");
        assert_eq!(answer.status, 200);
        answer.json()
    }

    fn mode(&self, mode: AppBackupsMode) {
        self.server.set_app_backups_mode(mode).unwrap();
        assert_eq!(self.server.app_backups_mode(), mode);
    }
}

fn ids(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["backup_id"].as_str().unwrap().to_owned())
        .collect()
}

fn path_of(id: &str) -> String {
    format!("/app-backups/{FROSTLINE}/{id}")
}

#[test]
fn they_are_off_until_their_owner_turns_them_on() {
    // L-9.5-1
    let shelf = shelf_with(|o| o.app_backups_mode = AppBackupsMode::default());
    let hello = shelf.hello("lea");
    assert_eq!(hello["features"]["app_backups"], 0);
    assert_eq!(hello["limits"]["app_backup_size"], Value::Null);
    shelf
        .send("lea", FROSTLINE, &sealed(0, 200), &[])
        .problem(404, "not_found");
    shelf.get("lea", "/app-backups").problem(404, "not_found");

    shelf.mode(AppBackupsMode::Open);
    assert_eq!(shelf.hello("lea")["features"]["app_backups"], 1);
    let id = shelf.kept("lea", FROSTLINE, &sealed(0, 200));

    // Turned off, what was kept is no longer given, and is not erased.
    shelf.mode(AppBackupsMode::Off);
    for path in ["/app-backups", &path_of(&id)] {
        shelf.get("lea", path).problem(404, "not_found");
    }
    let account = shelf.get("lea", "/account").json();
    assert_eq!(account["totals"]["app_backups"], Value::Null);
    shelf.mode(AppBackupsMode::Open);
    assert_eq!(shelf.listed("lea", ""), [id]);
}

#[test]
fn they_need_their_own_scope() {
    // L-9.5-1, L-9.5-4: the scope saves does not give it, nor admin.
    let shelf = shelf_with(|o| o.auth.as_mut().unwrap().public = true);
    for who in ["ada", ""] {
        let hello = shelf.hello(who);
        assert_eq!(hello["features"]["app_backups"], 0, "{who}");
        for name in ["app_backup_size", "app_backups_kept", "app_backups_new"] {
            assert_eq!(hello["limits"][name], Value::Null, "{who}: {name}");
        }
    }
    shelf.get("ada", "/app-backups").problem(403, "forbidden");
    shelf.get("", "/app-backups").problem(401, "unauthorized");
    let account = shelf.get("ada", "/account").json();
    assert_eq!(account["totals"]["app_backups"], Value::Null);
}

#[test]
fn the_limits_are_announced_and_kept() {
    // L-9.5-7
    let shelf = shelf_with(|o| {
        o.app_backup_limits.size = 4 << 20;
        o.app_backup_limits.kept = 3;
        o.saves = None;
    });
    let limits = shelf.hello("lea")["limits"].clone();
    assert_eq!(limits["app_backup_size"], 4 << 20);
    assert_eq!(limits["app_backups_kept"], 3);
    assert_eq!(limits["app_backups_new"], Value::Null);
    // A listener reads a whole one, whatever the mode is now.
    const { assert!(4 << 20 > BODY_LIMIT) };
    shelf.mode(AppBackupsMode::Off);
    assert_eq!(shelf.server.body_limit(), 4 << 20);
    shelf.mode(AppBackupsMode::Open);
    shelf.kept("lea", FROSTLINE, &sealed(0, 4 << 20));
    shelf
        .send("lea", FROSTLINE, &sealed(0, (4 << 20) + 1), &[])
        .problem(413, "too_large");
    let limits = self::shelf().hello("lea")["limits"].clone();
    assert_eq!(limits["app_backup_size"], 8 << 20);
    assert_eq!(limits["app_backups_kept"], 10);
}

#[test]
fn a_backup_is_kept_as_sent() {
    // L-9.5-3, L-9.5-8
    let shelf = shelf();
    let data = sealed(1, 200);
    let answer = shelf.send("lea", FROSTLINE, &data, &[]);
    assert_eq!(answer.status, 201);
    let entry = answer.json();
    let id = entry["backup_id"].as_str().unwrap();
    assert_eq!(id.len(), 14);
    assert!(id.starts_with("b_"));
    assert_eq!(
        entry,
        json!({
            "schema": 1, "platform": "switch", "homebrew": FROSTLINE, "backup_id": id,
            "created": "2026-12-22T19:30:00Z", "size": 200, "sha256": sha256_hex(&data),
            "device": "lea's console", "device_id": "d_lea",
            "encryption": {"scheme": "lantern-app-e2e-1", "key_id": KEY_ID},
        })
    );
    let mut listed = shelf.get("lea", "/app-backups").json()["items"][0].clone();
    listed["schema"] = json!(1);
    assert_eq!(listed, entry);

    let got = shelf.get("lea", &path_of(id));
    assert_eq!((got.status, &got.body), (200, &data));
    assert_eq!(
        got.headers.get("Content-Type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        got.headers.get("Repr-Digest"),
        Some(content_digest(&data).as_str())
    );
    let head = shelf.call("lea", "HEAD", &path_of(id), &[], b"");
    assert_eq!((head.status, head.body.len()), (200, 0));
    let part = shelf.call("lea", "GET", &path_of(id), &[("Range", "bytes=100-")], b"");
    assert_eq!((part.status, part.body.as_slice()), (206, &data[100..]));

    let account = shelf.get("lea", "/account").json();
    assert_eq!(account["totals"]["app_backups"], 1);
    // Not in the account's activity.
    let activity = shelf.get("lea", "/account/activity").json();
    assert_eq!(activity["items"], json!([]));
}

#[test]
fn what_is_not_encrypted_is_refused_not_kept_and_not_said_back() {
    // L-9.5-5, L-9.5-6
    let shelf = shelf();
    let good = sealed(0, 200);
    let clear = br#"{"history": "Mira played Frostline for nine hours"}"#.repeat(4);
    let mut save = good.clone();
    save[..8].copy_from_slice(b"LTNE2E01");
    let other_id = "lantern-app-e2e-1; key_id=ffffffffffffffff";
    let encryption = "Lantern-Save-Encryption";
    let cases: &[(&str, &str, &[u8], &[(&str, &str)])] = &[
        ("in clear", FROSTLINE, &clear, &[]),
        ("no encryption", FROSTLINE, &good, &[(encryption, "")]),
        (
            "a save's scheme",
            FROSTLINE,
            &good,
            &[(encryption, "lantern-save-e2e-1; key_id=0a1b2c3d4e5f6071")],
        ),
        (
            "no key id",
            FROSTLINE,
            &good,
            &[(encryption, "lantern-app-e2e-1")],
        ),
        (
            "a key id that is none",
            FROSTLINE,
            &good,
            &[(encryption, "lantern-app-e2e-1; key_id=nine hours")],
        ),
        (
            "another key id",
            FROSTLINE,
            &good,
            &[(encryption, other_id)],
        ),
        ("a save's bytes", FROSTLINE, &save, &[]),
        ("shorter than 104 bytes", FROSTLINE, &good[..103], &[]),
        ("nothing", FROSTLINE, b"", &[]),
        ("no digest", FROSTLINE, &good, &[("Content-Digest", "")]),
        (
            "a digest of another sum",
            FROSTLINE,
            &good,
            &[("Content-Digest", "md5=:AAAA:")],
        ),
        ("no homebrew's id", "frostline", &good, &[]),
        ("no platform", FROSTLINE, &good, &[("Lantern-Platform", "")]),
        (
            "a bad platform",
            FROSTLINE,
            &good,
            &[("Lantern-Platform", "nine hours")],
        ),
    ];
    for (what, homebrew, data, changes) in cases {
        let answer = shelf.send("lea", homebrew, data, changes);
        let said = String::from_utf8_lossy(&answer.body);
        assert_eq!(answer.status, 400, "{what}: {said}");
        assert!(!said.contains("nine hours"), "{what}: {said}");
    }
    shelf
        .send(
            "lea",
            FROSTLINE,
            &good,
            &[("Content-Digest", &content_digest(&clear))],
        )
        .problem(422, "digest_mismatch");
    assert!(shelf.listed("lea", "").is_empty());
    shelf.kept("lea", FROSTLINE, &good[..104]);
}

#[test]
fn the_same_bytes_again_are_the_same_backup() {
    // L-9.5-9: for that homebrew, by that device, while they are kept.
    let shelf = shelf();
    let data = sealed(0, 200);
    let first = shelf.send("lea", FROSTLINE, &data, &[]).json();
    shelf.clock.fetch_add(3600, Ordering::SeqCst);
    let again = shelf.send("lea", FROSTLINE, &data, &[]);
    assert_eq!((again.status, again.json()), (200, first.clone()));
    shelf.kept("lea", LAMP, &data);
    shelf.kept("lea2", FROSTLINE, &data);
    shelf.kept_on("lea", "android", FROSTLINE, &data);
    shelf.kept("noa", FROSTLINE, &data);
    assert_eq!(shelf.listed("lea", "").len(), 4);
    let path = path_of(first["backup_id"].as_str().unwrap());
    assert_eq!(shelf.delete("lea", &path).status, 204);
    shelf.kept("lea", FROSTLINE, &data);
}

#[test]
fn the_oldest_goes_and_no_other_s() {
    // L-9.5-10
    let shelf = shelf_with(|o| o.app_backup_limits.kept = 2);
    let others = [
        shelf.kept("lea", LAMP, &sealed(9, 200)),
        shelf.kept("lea2", FROSTLINE, &sealed(9, 200)),
        shelf.kept_on("lea", "android", FROSTLINE, &sealed(9, 200)),
    ];
    let mine = [0, 1, 2, 3].map(|n| shelf.kept("lea", FROSTLINE, &sealed(n, 200)));
    assert_eq!(
        shelf.listed("lea", ""),
        [&mine[3], &mine[2], &others[2], &others[1], &others[0]].map(String::clone)
    );
    shelf
        .get("lea", &path_of(&mine[0]))
        .problem(404, "not_found");
}

#[test]
fn a_full_account_loses_nothing() {
    // L-9.5-10
    let shelf = shelf_with(|o| {
        o.app_backup_limits.size = 1 << 20;
        o.app_backup_limits.kept = 2;
        o.app_backup_limits.total = (1 << 20) + 500;
    });
    let small = shelf.kept("lea", LAMP, &sealed(1, 200));
    let big = shelf.kept("lea", FROSTLINE, &sealed(2, 1 << 20));
    shelf
        .send("lea", FROSTLINE, &sealed(3, 1000), &[])
        .problem(413, "too_large");
    assert_eq!(shelf.listed("lea", ""), [big, small]);
    // Another account's room is its own.
    shelf.kept("noa", FROSTLINE, &sealed(3, 1000));
    shelf.kept("lea", FROSTLINE, &sealed(4, 200));
    // The oldest that goes makes its own room.
    shelf.kept("lea", FROSTLINE, &sealed(5, 1000));
}

#[test]
fn closed_to_new_ones_it_still_lists_gives_and_erases() {
    // L-9.5-22
    let shelf = shelf();
    let one = shelf.kept("lea", FROSTLINE, &sealed(0, 200));
    let two = shelf.kept("lea", FROSTLINE, &sealed(1, 200));
    shelf.mode(AppBackupsMode::Closed);
    let hello = shelf.hello("lea");
    assert_eq!(hello["features"]["app_backups"], 1);
    assert_eq!(hello["limits"]["app_backups_new"], false);
    for data in [sealed(7, 200), sealed(0, 200), b"clear".to_vec()] {
        shelf
            .send("lea", FROSTLINE, &data, &[])
            .problem(403, "forbidden");
    }
    assert_eq!(shelf.listed("lea", ""), [two, one.clone()]);
    assert_eq!(shelf.get("lea", &path_of(&one)).status, 200);
    assert_eq!(shelf.delete("lea", &path_of(&one)).status, 204);
    let all = format!("/app-backups/{FROSTLINE}");
    assert_eq!(shelf.delete("lea", &all).status, 204);
    assert!(shelf.listed("lea", "").is_empty());
}

#[test]
fn nobody_else_sees_them() {
    // L-9.5-4, L-9.5-11: an administrator neither.
    let shelf = shelf();
    let mine = shelf.kept("lea", FROSTLINE, &sealed(0, 200));
    let path = path_of(&mine);
    assert!(shelf.listed("noa", "").is_empty());
    shelf.get("noa", &path).problem(404, "not_found");
    shelf.delete("noa", &path).problem(404, "not_found");
    let all = format!("/app-backups/{FROSTLINE}");
    assert_eq!(shelf.delete("noa", &all).status, 204);
    shelf.get("ada", &path).problem(403, "forbidden");
    // The account's own other console does.
    assert_eq!(shelf.listed("lea2", ""), std::slice::from_ref(&mine));
    let elsewhere = format!("/app-backups/{LAMP}/{mine}");
    shelf.get("lea", &elsewhere).problem(404, "not_found");
    shelf
        .get("lea", &format!("{path}?platform=android"))
        .problem(404, "not_found");
    assert_eq!(shelf.delete("lea2", &path).status, 204);
    shelf.get("lea", &path).problem(404, "not_found");
    shelf.delete("lea", &path).problem(404, "not_found");
}

#[test]
fn they_are_listed_by_pages_and_erased_by_homebrew() {
    let shelf = shelf();
    let sent: Vec<String> = (0..5u8)
        .map(|n| {
            shelf.kept(
                "lea",
                [FROSTLINE, LAMP][usize::from(n % 2)],
                &sealed(n, 200),
            )
        })
        .collect();
    let android = shelf.kept_on("lea", "android", FROSTLINE, &sealed(9, 200));
    let newest: Vec<String> = std::iter::once(&android)
        .chain(sent.iter().rev())
        .cloned()
        .collect();
    assert_eq!(shelf.listed("lea", ""), newest);
    assert_eq!(
        shelf.listed("lea", &format!("?homebrew={LAMP}")),
        [sent[3].clone(), sent[1].clone()]
    );
    assert_eq!(
        shelf.listed("lea", "?platform=android"),
        std::slice::from_ref(&android)
    );
    shelf
        .get("lea", "/app-backups?homebrew=lamp")
        .problem(400, "bad_request");

    let page = shelf.get("lea", "/app-backups?page_size=4").json();
    assert_eq!((&page["total"], ids(&page).len()), (&json!(6), 4));
    let next = page["next"].as_str().unwrap();
    // A backup that comes between two pages is not one of the next.
    shelf.kept("lea", LAMP, &sealed(10, 200));
    let rest = shelf.listed("lea", &format!("?page_size=4&cursor={next}"));
    assert_eq!(rest, newest[4..]);
    // The cursor is of this account and this list.
    for (who, query) in [("noa", ""), ("lea", "&platform=switch")] {
        shelf
            .get(
                who,
                &format!("/app-backups?page_size=4&cursor={next}{query}"),
            )
            .problem(400, "bad_request");
    }

    let all = format!("/app-backups/{FROSTLINE}");
    assert_eq!(
        shelf
            .delete("lea", &format!("{all}?platform=switch"))
            .status,
        204
    );
    assert_eq!(
        shelf.listed("lea", &format!("?homebrew={FROSTLINE}")),
        [android]
    );
    assert_eq!(shelf.delete("lea", &all).status, 204);
    assert_eq!(
        shelf.delete("lea", &all).status,
        204,
        "even when there was none"
    );
    assert_eq!(shelf.listed("lea", "").len(), 3);
    shelf
        .delete("lea", "/app-backups/frostline")
        .problem(400, "bad_request");
    assert_eq!(shelf.call("lea", "PUT", &all, &[], b"").status, 405);
}

#[test]
fn deleting_the_account_erases_them_whatever_the_mode() {
    // L-5.7-7
    for mode in [
        AppBackupsMode::Open,
        AppBackupsMode::Closed,
        AppBackupsMode::Off,
    ] {
        let store = Arc::new(MemoryAppBackups::new());
        let shelf = shelf_with(|o| o.app_backups = Some(Arc::clone(&store) as _));
        shelf.kept("lea", FROSTLINE, &sealed(0, 200));
        shelf.kept("noa", FROSTLINE, &sealed(0, 200));
        shelf.mode(mode);
        assert_eq!(
            shelf.delete("ada", "/admin/users/lea?confirm=lea").status,
            204
        );
        assert!(store.backups("lea").unwrap().is_empty(), "{mode:?}");
        assert_eq!(store.backups("noa").unwrap().len(), 1, "{mode:?}");
    }
}

/// A store that fails once told to, and that does something before it answers.
#[derive(Default)]
struct Odd {
    kept: MemoryAppBackups,
    fails: AtomicBool,
}

impl Odd {
    fn check(&self) -> Result<(), StoreError> {
        if self.fails.load(Ordering::SeqCst) {
            Err("the disk is full of Mira's lists".into())
        } else {
            Ok(())
        }
    }
}

impl AppBackupStore for Odd {
    fn backups(&self, user: &str) -> Result<Vec<StoredAppBackup>, StoreError> {
        self.check()?;
        self.kept.backups(user)
    }
    fn archive(&self, user: &str, backup_id: &str) -> Result<Option<File>, StoreError> {
        self.check()?;
        self.kept.archive(user, backup_id)
    }
    fn keep(&self, user: &str, entry: AppBackup, data: Vec<u8>) -> Result<(), StoreError> {
        self.check()?;
        self.kept.keep(user, entry, data)
    }
    fn drop_backups(&self, user: &str, backup_ids: &[String]) -> Result<(), StoreError> {
        self.check()?;
        self.kept.drop_backups(user, backup_ids)
    }
    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.check()?;
        self.kept.forget(user)
    }
    fn forget_parts(&self) -> Result<(), StoreError> {
        self.check()?;
        self.kept.forget_parts()
    }
}

#[test]
fn a_store_that_fails_is_a_500_told_to_the_owner_alone() {
    let store = Arc::new(Odd::default());
    let told = Arc::new(Mutex::new(Vec::new()));
    let shelf = shelf_with(|o| {
        o.app_backups = Some(Arc::clone(&store) as _);
        let told = Arc::clone(&told);
        o.on_error = Some(Arc::new(move |_: &Request, message: &str| {
            told.lock().unwrap().push(message.to_owned());
        }));
    });
    let id = shelf.kept("lea", FROSTLINE, &sealed(0, 200));
    store.fails.store(true, Ordering::SeqCst);
    for answer in [
        shelf.get("lea", "/app-backups"),
        shelf.get("lea", &path_of(&id)),
        shelf.delete("lea", &path_of(&id)),
        shelf.delete("lea", &format!("/app-backups/{FROSTLINE}")),
        shelf.send("lea", FROSTLINE, &sealed(1, 200), &[]),
        shelf.get("lea", "/account"),
    ] {
        answer.problem(500, "internal");
        assert!(!String::from_utf8_lossy(&answer.body).contains("Mira"));
    }
    assert_eq!(told.lock().unwrap().len(), 6);
}

/// Accounts of which one goes after its token was read.
struct Leaving {
    accounts: Arc<MemoryAccounts>,
    asked: AtomicU64,
    /// The question at which lea is gone; 0 for never.
    gone_at: AtomicU64,
}

impl Accounts for Leaving {
    fn account(&self, name: &str) -> Result<Option<AccountInfo>, StoreError> {
        let n = self.asked.fetch_add(1, Ordering::SeqCst) + 1;
        let gone_at = self.gone_at.load(Ordering::SeqCst);
        if gone_at != 0 && n >= gone_at {
            return Ok(None);
        }
        self.accounts.account(name)
    }
}

#[test]
fn an_account_deleted_meanwhile_keeps_nothing() {
    // L-5.7-7: the token was read, then the account was deleted.
    let store = Arc::new(MemoryAppBackups::new());
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("lea", APPS));
    let leaving = Arc::new(Leaving {
        accounts: Arc::clone(&accounts),
        asked: AtomicU64::new(0),
        gone_at: AtomicU64::new(0),
    });
    let shelf = shelf_with(|o| {
        o.app_backups = Some(Arc::clone(&store) as _);
        o.auth.as_mut().unwrap().accounts = Arc::clone(&leaving) as _;
    });
    shelf.kept("lea", FROSTLINE, &sealed(0, 200));
    // The last question but one that a send asks is the one under the lock: the last is its activity's.
    let each = leaving.asked.load(Ordering::SeqCst);
    leaving.gone_at.store(2 * each - 1, Ordering::SeqCst);
    shelf
        .send("lea", FROSTLINE, &sealed(1, 200), &[])
        .problem(401, "unauthorized");
    assert_eq!(leaving.asked.load(Ordering::SeqCst), 2 * each - 1);
    assert_eq!(store.backups("lea").unwrap().len(), 1);
    assert!(shelf.accounts.account("lea").unwrap().is_some());
}

#[test]
fn options_that_make_no_sense_are_refused() {
    let made = |tune: &dyn Fn(&mut Options)| {
        let accounts = Arc::new(MemoryAccounts::new());
        let mut options = options(&accounts);
        tune(&mut options);
        let library = demo::library(Arc::new(Counter)).unwrap();
        Server::new(Arc::new(library), options)
    };
    assert!(made(&|_| {}).is_ok());
    let limits = |size, kept, total| {
        let mut limits = AppBackupLimits::default();
        limits.size = size;
        limits.kept = kept;
        limits.total = total;
        limits
    };
    for bad in [
        limits((1 << 20) - 1, 10, 1 << 30),
        limits((64 << 20) + 1, 10, 1 << 30),
        limits(1 << 20, 0, 1 << 30),
        limits(1 << 20, 1, (1 << 20) - 1),
    ] {
        assert!(
            matches!(
                made(&|o| o.app_backup_limits = bad.clone()),
                Err(Error::Document { .. })
            ),
            "{bad:?}"
        );
    }
    assert!(made(&|o| o.app_backup_limits = limits(64 << 20, 1, 64 << 20)).is_ok());
    // They belong to accounts, and a mode needs a store.
    assert!(
        made(&|o| {
            o.auth = None;
            o.saves = None;
            o.activity = None;
        })
        .is_err()
    );
    for mode in [AppBackupsMode::Open, AppBackupsMode::Closed] {
        assert!(
            made(&|o| {
                o.app_backups = None;
                o.app_backups_mode = mode;
            })
            .is_err()
        );
    }
    let without = made(&|o| {
        o.app_backups = None;
        o.app_backups_mode = AppBackupsMode::Off;
    })
    .unwrap();
    assert!(without.set_app_backups_mode(AppBackupsMode::Off).is_ok());
    assert!(without.set_app_backups_mode(AppBackupsMode::Open).is_err());
    assert_eq!(without.app_backups_mode(), AppBackupsMode::Off);
}

#[test]
fn the_store_in_memory_keeps_order_and_accounts_apart() {
    let store = MemoryAppBackups::new();
    let entry = |id: &str| {
        let mut entry = AppBackup::default();
        entry.backup_id = id.to_owned();
        entry.schema = Some(1);
        entry
    };
    for (user, id) in [("lea", "b_1"), ("noa", "b_1"), ("lea", "b_2")] {
        store
            .keep(user, entry(id), format!("{user} {id}").into_bytes())
            .unwrap();
    }
    let found = store.backups("lea").unwrap();
    assert_eq!(
        found
            .iter()
            .map(|b| b.entry.backup_id.as_str())
            .collect::<Vec<_>>(),
        ["b_1", "b_2"]
    );
    assert!(found.iter().all(|b| b.entry.schema.is_none()));
    assert!(found[0].seq < found[1].seq);
    let read = |user: &str, id: &str| {
        store.archive(user, id).unwrap().map(|file| {
            let mut out = Vec::new();
            std::io::Read::read_to_end(&mut (file.open)().unwrap(), &mut out).unwrap();
            String::from_utf8(out).unwrap()
        })
    };
    assert_eq!(read("noa", "b_1").unwrap(), "noa b_1");
    assert!(read("noa", "b_2").is_none());
    store
        .drop_backups("lea", &["b_2".to_owned(), "b_9".to_owned()])
        .unwrap();
    assert!(read("lea", "b_2").is_none());
    // An order is never given twice.
    store.keep("lea", entry("b_3"), Vec::new()).unwrap();
    assert!(store.backups("lea").unwrap()[1].seq > found[1].seq);
    store.forget("lea").unwrap();
    store.forget("nobody").unwrap();
    assert!(store.backups("lea").unwrap().is_empty());
    assert_eq!(store.backups("noa").unwrap().len(), 1);
}

// What a backup holds, and reading part of one.

const TOLD: [(&str, &str); 2] = [
    ("Lantern-App-Backup-Parts", "activity, settings"),
    ("Lantern-App-Version", "1.5.0"),
];

impl Shelf {
    /// Sends `data` with these headers beside the right ones.
    fn tell(&self, data: &[u8], more: &[(&str, &str)]) -> Answer {
        let digest = content_digest(data);
        let encryption = format!("lantern-app-e2e-1; key_id={KEY_ID}");
        let mut headers = vec![
            ("Content-Type", "application/octet-stream"),
            ("Content-Digest", digest.as_str()),
            ("Lantern-Save-Encryption", encryption.as_str()),
            ("Lantern-Platform", "switch"),
        ];
        headers.extend_from_slice(more);
        let target = format!("/app-backups/{FROSTLINE}");
        self.call("lea", "POST", &target, &headers, data)
    }
}

#[test]
fn what_it_holds_is_kept_when_asked() {
    // L-9.5-32, L-9.5-33, L-9.5-35, L-9.5-37
    use AppBackupPartsAsk::{Optional, Proposed, Required};
    let many = (0..33)
        .map(|n| format!("p{n}"))
        .collect::<Vec<_>>()
        .join(",");
    let long = "a".repeat(65);
    for asked in [None, Some(Optional), Some(Proposed), Some(Required)] {
        let shelf = shelf_with(|o| o.app_backup_parts = asked);
        let limit = &shelf.hello("lea")["limits"]["app_backup_parts"];
        assert_eq!(limit, &json!(asked.map(AppBackupPartsAsk::as_str)));
        let bare = shelf.tell(&sealed(1, 200), &[]);
        if asked == Some(Required) {
            bare.problem(403, "forbidden");
            assert!(shelf.listed("lea", "").is_empty());
        } else {
            assert_eq!(bare.status, 201);
        }
        let entry = shelf.tell(&sealed(2, 200), &TOLD).json();
        let wanted = asked.map(|_| (json!(["activity", "settings"]), json!("1.5.0")));
        let (parts, version) = wanted.unwrap_or_default();
        assert_eq!((&entry["parts"], &entry["app_version"]), (&parts, &version));
        // The same bytes again give the entry there is, unchanged.
        let again = shelf.tell(
            &sealed(2, 200),
            &[
                ("Lantern-App-Backup-Parts", "profiles"),
                ("Lantern-App-Version", "2.0.0"),
            ],
        );
        assert_eq!((again.status, again.json()), (200, entry.clone()));
        let listed = shelf.get("lea", "/app-backups").json();
        assert_eq!(listed["items"][0]["parts"], parts);
        for (n, bad) in [
            vec![TOLD[1]],
            vec![TOLD[0]],
            vec![("Lantern-App-Backup-Parts", "Activity"), TOLD[1]],
            vec![("Lantern-App-Backup-Parts", "activity, activity"), TOLD[1]],
            vec![("Lantern-App-Backup-Parts", many.as_str()), TOLD[1]],
            vec![TOLD[0], ("Lantern-App-Version", long.as_str())],
        ]
        .into_iter()
        .enumerate()
        {
            let answer = shelf.tell(&sealed(u8::try_from(n).unwrap() + 10, 200), &bad);
            assert_eq!(
                answer.status,
                if asked.is_some() { 400 } else { 201 },
                "{bad:?}"
            );
        }
    }
}

#[test]
fn a_server_that_asks_no_more_erases_what_it_was_told() {
    // L-9.5-36
    let store = Arc::new(MemoryAppBackups::new());
    let shelf = shelf_with(|o| {
        o.app_backups = Some(Arc::clone(&store) as _);
        o.app_backup_parts = Some(AppBackupPartsAsk::Optional);
    });
    let told = |store: &MemoryAppBackups| {
        let kept = &store.backups("lea").unwrap()[0].entry;
        (kept.parts.is_some(), kept.app_version.is_some())
    };
    assert_eq!(shelf.tell(&sealed(1, 200), &TOLD).status, 201);
    assert_eq!(told(&store), (true, true));
    shelf.server.set_app_backup_parts(None).unwrap();
    assert_eq!(shelf.server.app_backup_parts(), None);
    assert_eq!(told(&store), (false, false));
    let limits = &shelf.hello("lea")["limits"];
    assert_eq!(limits["app_backup_parts"], Value::Null);

    // At start too.
    shelf
        .server
        .set_app_backup_parts(Some(AppBackupPartsAsk::Required))
        .unwrap();
    assert_eq!(shelf.tell(&sealed(2, 200), &TOLD).status, 201);
    let kept = Arc::clone(&store);
    let _restarted = shelf_with(|o| o.app_backups = Some(kept as _));
    assert!(
        store
            .backups("lea")
            .unwrap()
            .iter()
            .all(|b| b.entry.parts.is_none() && b.entry.app_version.is_none())
    );

    // It needs a store.
    let without = shelf_with(|o| {
        o.app_backups = None;
        o.app_backups_mode = AppBackupsMode::Off;
    });
    assert!(without.server.set_app_backup_parts(None).is_ok());
    let asked = Some(AppBackupPartsAsk::Optional);
    assert!(without.server.set_app_backup_parts(asked).is_err());
}

#[test]
fn a_browser_may_send_what_it_holds() {
    let shelf = shelf_with(|o| o.cors_origins = vec!["*".to_owned()]);
    let answer = shelf.call(
        "",
        "OPTIONS",
        &format!("/app-backups/{FROSTLINE}"),
        &[
            ("Origin", "https://app.example.org"),
            ("Access-Control-Request-Method", "POST"),
        ],
        b"",
    );
    let allowed = answer
        .headers
        .get("Access-Control-Allow-Headers")
        .unwrap_or_default();
    for name in ["Lantern-App-Backup-Parts", "Lantern-App-Version"] {
        assert!(allowed.contains(name), "{allowed}");
    }
}

/// The client against this server, without a network.
#[cfg(feature = "e2e")]
mod read_in_part {
    use std::io::Cursor;
    use std::time::Duration;

    use lantern_protocol::client::{AppBackupHolds, Client, ClientOptions};
    use lantern_protocol::e2e::{CHUNK, SaveKey, encrypt_app, new_app_header};
    use lantern_protocol::transport::{Response, Transport};

    use super::*;

    struct Direct {
        shelf: Arc<Shelf>,
        ranges: Arc<Mutex<Vec<String>>>,
    }

    impl Transport for Direct {
        fn send(
            &self,
            request: &lantern_protocol::transport::Request,
            _timeout: Duration,
        ) -> lantern_protocol::Result<Response> {
            let target = request
                .url
                .strip_prefix("https://shelf.example.org")
                .unwrap();
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let mut headers = request.headers.clone();
            headers.set("Host", "shelf.example.org");
            if let Some(range) = headers.get("Range") {
                self.ranges.lock().unwrap().push(range.to_owned());
            }
            let reply = self.shelf.server.handle(&Request {
                method: request.method.clone(),
                path: path.to_owned(),
                query: query.to_owned(),
                headers,
                body: request.body.clone(),
                secure: true,
                remote: None,
            });
            let status = reply.status;
            let mut headers = Headers::new();
            for (name, value) in reply.headers.iter() {
                headers.add(name, value);
            }
            Ok(Response {
                status,
                headers,
                spki: None,
                body: Box::new(Cursor::new(reply.into_bytes().unwrap())),
            })
        }
    }

    #[test]
    fn a_part_is_read_by_ranges() {
        // L-9.5-24
        let shelf = Arc::new(shelf_with(|o| {
            o.app_backup_parts = Some(AppBackupPartsAsk::Required);
        }));
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let transport = Direct {
            shelf,
            ranges: Arc::clone(&ranges),
        };
        let mut options = ClientOptions::new(Arc::new(Counter));
        options.platform = Some("switch".to_owned());
        let mut client = Client::new("https://shelf.example.org", transport, options).unwrap();
        client.set_token(Some(&token_of("lea")), None).unwrap();

        let key = SaveKey::generate(&Counter);
        let content: Vec<u8> = (0..3 * CHUNK + 100)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let header = new_app_header(&key, FROSTLINE, &Counter).unwrap();
        let data = encrypt_app(&key, FROSTLINE, &content, &header).unwrap();
        let holds = AppBackupHolds {
            parts: &["activity"],
            app_version: "1.5.0",
        };
        let kept = client
            .send_app_backup_with(FROSTLINE, &data, None, &holds)
            .unwrap();
        assert_eq!(kept.parts.as_deref(), Some(&["activity".to_owned()][..]));

        let asked = || ranges.lock().unwrap().len();
        let mut reader = client.app_backup_reader(FROSTLINE, &kept, &key).unwrap();
        assert_eq!((reader.size(), asked()), (content.len() as u64, 2));
        for (offset, length) in [
            (0, 10),
            (CHUNK - 5, 10),
            (content.len() - 7, 50),
            (content.len(), 4),
            (0, 0),
        ] {
            let end = content.len().min(offset + length);
            let got = reader.read(offset as u64, length).unwrap();
            assert_eq!(got, content[offset..end], "{offset} {length}");
        }
        // Chunk 0, then chunk 1: what was opened is not asked again.
        assert_eq!(asked(), 4);
        assert_eq!(reader.read(0, content.len()).unwrap(), content);
        assert_eq!(asked(), 5);
        drop(reader);

        // Contiguous chunks go in one range.
        ranges.lock().unwrap().clear();
        let mut reader = client.app_backup_reader(FROSTLINE, &kept, &key).unwrap();
        assert_eq!(reader.read(0, content.len()).unwrap(), content);
        assert_eq!(
            ranges.lock().unwrap().last().unwrap(),
            &format!("bytes=88-{}", 88 + 3 * (CHUNK + 16) - 1)
        );
        drop(reader);

        let other = SaveKey::generate(&Counter);
        let refused = client.app_backup_reader(FROSTLINE, &kept, &other);
        assert!(matches!(refused, Err(Error::RefusedBackup(_))));
        assert!(client.app_backup_reader(LAMP, &kept, &key).is_err());
    }
}
