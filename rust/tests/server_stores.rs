//! The stores of a server that outlive it: each one's contract, held by the one in memory and by
//! the one in a file or a folder alike, then a server started again over its files, an account
//! deleted and made again, and what a store that fails or that a newer version wrote gives.

#![allow(
    clippy::unwrap_used,
    clippy::assigning_clones,
    clippy::cloned_ref_to_slice_refs,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic
)]

mod common;

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::digest::{format_digest, sha256_hex};
use lantern_protocol::generated::models::{App, AppBackup, ClientApp, RatingCap, Save, SyncItem};
use lantern_protocol::server::{
    AccountAdmin, AccountInfo, Accounts, AdminError, AppBackupStore, AppBackupsMode, Auth,
    ChangeKind, ChangeLog, EventOptions, EventStore, File, FileAppBackups, FileSaves, Hold,
    Invitation, Library, LibraryChange, LoggedChange, MemoryAccounts, MemoryAppBackups,
    MemoryEvents, MemoryJournal, MemoryLibrary, MemoryRequests, MemorySaves, MemorySync,
    MemoryTokens, Options, Problem, Request, RequestStore, SaveOptions, SaveStore, Server,
    StoreError, StoredEvent, StoredRequest, SyncError, SyncStore, SyncWriteRequest, TokenRecord,
    Tokens, UploadSession, token_hash,
};
use lantern_protocol::sync::{format_sync_time, sync_value};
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
const DAY: i64 = 86_400;
const V1: &str = "/api/lantern/v1";
const GAME: &str = "0100AB1200010000";
const APP_E2E_SCHEME: &str = "lantern-app-e2e-1";
const HOMEBREW: &str = "org.example.frostline";
const SECRET: &[u8] = b"a secret of the tests, 32 bytes.";
const ALL: &[&str] = &[
    "library",
    "account",
    "saves",
    "requests",
    "sync.read",
    "sync.write",
    "app_backups",
    "admin",
];

/// A folder of the test's own, erased with it.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("lantern-stores-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// A path where nothing is yet.
    fn path(&self) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        self.0
            .join(format!("store-{}", NEXT.fetch_add(1, Ordering::SeqCst)))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bytes_of(file: &File) -> Vec<u8> {
    let mut data = Vec::new();
    (file.open)().unwrap().read_to_end(&mut data).unwrap();
    data
}

/// The names of the files of a folder, none when it is not there.
fn names(folder: &Path) -> Vec<String> {
    let Ok(found) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let name = |e: std::io::Result<std::fs::DirEntry>| e.unwrap().file_name();
    let mut names: Vec<_> = found
        .map(|e| name(e).to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn save(id: &str, data: &[u8]) -> Save {
    let mut save = Save::default();
    save.platform = "switch".to_owned();
    save.title_id = GAME.to_owned();
    save.save_id = id.to_owned();
    save.created = "2026-12-04T15:20:00Z".to_owned();
    save.size = i64::try_from(data.len()).unwrap();
    save.sha256 = sha256_hex(data);
    save.device = Some("console".to_owned());
    save
}

fn backup(id: &str, data: &[u8]) -> AppBackup {
    let mut entry = AppBackup::default();
    entry.platform = "switch".to_owned();
    entry.homebrew = HOMEBREW.to_owned();
    entry.backup_id = id.to_owned();
    entry.created = "2026-12-04T15:20:00Z".to_owned();
    entry.size = i64::try_from(data.len()).unwrap();
    entry.sha256 = sha256_hex(data);
    entry.device = "console".to_owned();
    entry.device_id = "d_1".to_owned();
    entry.encryption.scheme = APP_E2E_SCHEME.to_owned();
    entry.encryption.key_id = "00112233445566ff".to_owned();
    entry
}

// Each store's contract.

fn a_save_store(store: &dyn SaveStore) {
    assert!(store.saves("lea").unwrap().is_empty());
    store
        .keep("lea", save("s_1", b"one"), b"one".to_vec())
        .unwrap();
    let mut sealed = save("s_2", b"two");
    sealed.encryption =
        Some(serde_json::from_value(json!({"scheme": "x", "key_id": "y"})).unwrap());
    store.keep("lea", sealed.clone(), b"two".to_vec()).unwrap();
    store
        .keep("ana", save("s_3", b"three"), b"three".to_vec())
        .unwrap();
    assert_eq!(store.saves("lea").unwrap(), [save("s_1", b"one"), sealed]);
    let clear = store.archive("lea", "s_1").unwrap().unwrap();
    assert_eq!(bytes_of(&clear), b"one");
    assert_eq!(
        (clear.size, clear.sha256.as_str()),
        (3, sha256_hex(b"one").as_str())
    );
    assert_eq!(clear.content_type, "application/zip");
    let sealed = store.archive("lea", "s_2").unwrap().unwrap();
    assert_eq!(sealed.content_type, "application/octet-stream");
    assert!(store.archive("ana", "s_1").unwrap().is_none());
    assert!(!store.drop_save("ana", "s_1").unwrap());
    assert!(store.drop_save("lea", "s_1").unwrap());
    assert!(!store.drop_save("lea", "s_1").unwrap());
    assert!(store.archive("lea", "s_1").unwrap().is_none());

    // An upload, its chunks one after the other.
    let whole = b"twenty bytes at least";
    let made = UploadSession::new("u_1", "lea", save("", whole), NOW);
    store.open_upload(made.clone()).unwrap();
    assert_eq!(store.upload("u_1").unwrap(), Some(made.clone()));
    assert_eq!(store.append("u_1", &whole[..8]).unwrap(), 8);
    assert_eq!(store.append("u_1", &whole[8..]).unwrap(), 21);
    assert_eq!(store.upload("u_1").unwrap().unwrap().offset, 21);
    let digest = (sha256_hex(whole), whole[..16].to_vec());
    assert_eq!(store.upload_digest("u_1").unwrap(), digest);
    store.keep_upload("u_1", save("s_4", whole)).unwrap();
    assert_eq!(store.upload("u_1").unwrap(), None);
    assert_eq!(
        bytes_of(&store.archive("lea", "s_4").unwrap().unwrap()),
        whole
    );
    for gone in [
        store.append("u_1", b"more").is_err(),
        store.upload_digest("u_1").is_err(),
        store.keep_upload("u_1", save("s_5", b"")).is_err(),
    ] {
        assert!(gone);
    }
    for (id, user) in [("u_2", "lea"), ("u_3", "lea"), ("u_4", "ana")] {
        let session = UploadSession::new(id, user, save("", b"x"), NOW);
        store.open_upload(session).unwrap();
    }
    store.abandon("u_2").unwrap();
    store.abandon("u_2").unwrap();
    let left = |store: &dyn SaveStore| -> Vec<String> {
        let all = store.uploads().unwrap();
        all.into_iter().map(|u| u.id).collect()
    };
    assert_eq!(left(store), ["u_3", "u_4"]);
    store.forget("lea").unwrap();
    store.forget("lea").unwrap();
    assert!(store.saves("lea").unwrap().is_empty());
    assert_eq!(left(store), ["u_4"]);
    assert_eq!(store.saves("ana").unwrap().len(), 1);
}

fn an_app_backup_store(store: &dyn AppBackupStore) {
    for (n, user) in [(1, "lea"), (2, "ana"), (3, "lea"), (4, "lea")] {
        let data = [n; 5];
        let entry = backup(&format!("b_{n}"), &data);
        store.keep(user, entry, data.to_vec()).unwrap();
    }
    let mine = store.backups("lea").unwrap();
    let order: Vec<_> = mine
        .iter()
        .map(|b| (b.seq, b.entry.backup_id.as_str()))
        .collect();
    assert_eq!(order, [(1, "b_1"), (3, "b_3"), (4, "b_4")]);
    assert_eq!(mine[0].entry, backup("b_1", &[1; 5]));
    assert_eq!(
        bytes_of(&store.archive("lea", "b_3").unwrap().unwrap()),
        [3; 5]
    );
    assert!(store.archive("ana", "b_3").unwrap().is_none());
    let ids = ["b_1".to_owned(), "b_2".to_owned(), "b_9".to_owned()];
    store.drop_backups("lea", &ids).unwrap();
    assert_eq!(store.backups("lea").unwrap().len(), 2);
    assert_eq!(store.backups("ana").unwrap().len(), 1);
    store.forget("lea").unwrap();
    assert!(store.backups("lea").unwrap().is_empty());
    // An order given once is never given again.
    store
        .keep("lea", backup("b_5", b"5"), b"5".to_vec())
        .unwrap();
    assert_eq!(store.backups("lea").unwrap()[0].seq, 5);
    // L-9.5-32, L-9.5-36: what a backup holds is erased, the backup stays.
    let mut told = backup("b_6", b"6");
    told.parts = Some(vec!["activity".to_owned()]);
    told.app_version = Some("1.5.0".to_owned());
    store.keep("noa", told.clone(), b"6".to_vec()).unwrap();
    assert_eq!(store.backups("noa").unwrap()[0].entry, told);
    store.forget_parts().unwrap();
    store.forget_parts().unwrap();
    assert_eq!(store.backups("noa").unwrap()[0].entry, backup("b_6", b"6"));
    assert_eq!(
        bytes_of(&store.archive("noa", "b_6").unwrap().unwrap()),
        b"6"
    );
    assert_eq!(store.backups("lea").unwrap().len(), 1);
}

fn a_request_store(store: &dyn RequestStore) {
    let mut first = StoredRequest::new("r_1", "lea", "switch", GAME, NOW);
    first.name = Some("Frostline".to_owned());
    let second = StoredRequest::new("r_2", "ana", "ps5", "EXAM00001", NOW + 60);
    store.add(first.clone()).unwrap();
    store.add(second.clone()).unwrap();
    assert_eq!(
        store.requests(None).unwrap(),
        [first.clone(), second.clone()]
    );
    assert_eq!(store.requests(Some("lea")).unwrap(), [first.clone()]);
    let declined = store
        .set_status("r_2", "declined", Some("not this year"), NOW + 90)
        .unwrap()
        .unwrap();
    assert_eq!(declined.reason.as_deref(), Some("not this year"));
    assert_eq!(
        (declined.status.as_str(), declined.updated),
        ("declined", Some(NOW + 90))
    );
    assert_eq!(store.requests(Some("ana")).unwrap(), [declined.clone()]);
    assert_eq!(store.set_status("r_9", "done", None, NOW).unwrap(), None);
    assert_eq!(store.remove("lea", "r_2").unwrap(), None);
    assert_eq!(store.remove("ana", "r_2").unwrap(), Some(declined));
    store.forget("lea").unwrap();
    assert!(store.requests(None).unwrap().is_empty());
}

fn deletion(key: &str, at: i64) -> SyncItem {
    let mut item = sync_value(key, Value::Null, at);
    (item.value, item.deleted) = (None, Some(true));
    item
}

fn a_sync_store(store: &dyn SyncStore) {
    let now = NOW * 1000;
    let merge = |generation: &str, items: &[SyncItem], if_match: Option<&str>, now: i64| {
        let write = SyncWriteRequest {
            generation,
            items,
            if_match,
            now,
            skew: 300,
        };
        store.merge("lea", "wishes", &write)
    };
    let begun = store.overview("lea").unwrap();
    assert_eq!(begun.collections["wishes"], (0, 0));
    assert_eq!(store.overview("lea").unwrap(), begun, "it stays");
    let g = begun.generation;
    assert_eq!(store.read("lea", "wishes", None).unwrap().generation, g);
    assert_ne!(store.read("ana", "wishes", None).unwrap().generation, g);

    let sent = [
        sync_value("a", json!({"x": [1, 2]}), now - 10),
        sync_value("b", json!(1), now + 3_600_000),
    ];
    let (first, changed) = merge(&g, &sent, Some(&format!("\"{g}-0\"")), now).unwrap();
    assert!(changed);
    assert_eq!((first.rev, first.items.len()), (2, 2));
    assert_eq!(first.items[0].rev, Some(1));
    assert_eq!(
        first.items[1].updated,
        format_sync_time(now),
        "not ahead of the server"
    );
    let (again, changed) = merge(&g, &sent[..1], None, now).unwrap();
    assert!(!changed);
    assert_eq!((again.rev, &again.items[0]), (2, &first.items[0]));
    let whole = store.read("lea", "wishes", None).unwrap();
    assert_eq!(whole.items, first.items);
    assert_eq!(
        store.read("lea", "wishes", Some(1)).unwrap().items,
        first.items[1..]
    );

    let refused = |found: Result<_, SyncError>| found.map(drop).unwrap_err();
    let one = [sync_value("c", json!(3), now)];
    assert!(matches!(
        refused(merge("g_0", &one, None, now)),
        SyncError::Conflict
    ));
    let old = format!("\"{g}-1\"");
    assert!(matches!(
        refused(merge(&g, &one, Some(&old), now)),
        SyncError::Precondition
    ));
    let many: Vec<_> = (0..2)
        .map(|n| sync_value(&format!("k{n}"), json!(n), now))
        .collect();
    assert!(matches!(
        refused(merge(&g, &many, None, now)),
        SyncError::TooLarge
    ));
    assert_eq!(store.overview("lea").unwrap().collections["wishes"], (2, 2));
    let never = store.read("lea", "wishes", Some(3)).unwrap_err();
    assert!(matches!(never, SyncError::NeverGiven));

    // A deletion is told, then dropped 30 days later by the next write.
    let (_, changed) = merge(&g, &[deletion("a", now + 1)], None, now + 1).unwrap();
    assert!(changed);
    let told = store.read("lea", "wishes", Some(2)).unwrap().items;
    assert_eq!(told.len(), 1);
    assert!(told[0].is_deleted() && told[0].value.is_none());
    assert_eq!(store.overview("lea").unwrap().collections["wishes"], (3, 1));
    let later = now + 31 * DAY * 1000;
    merge(&g, &[sync_value("b", json!(2), later)], None, later).unwrap();
    let gone = store.read("lea", "wishes", Some(2)).unwrap_err();
    assert!(matches!(gone, SyncError::Gone));
    assert_eq!(store.read("lea", "wishes", Some(3)).unwrap().items.len(), 1);

    let second = store.erase("lea", Some("wishes")).unwrap();
    assert_ne!(second, g);
    assert_eq!(store.overview("lea").unwrap().generation, second);
    assert_eq!(store.read("lea", "wishes", Some(0)).unwrap().rev, 0);
    merge(&second, &one, None, now).unwrap();
    let third = store.erase("lea", None).unwrap();
    assert_ne!(third, second);
    merge(&third, &one, None, now).unwrap();
    store.forget("lea").unwrap();
    let fresh = store.overview("lea").unwrap();
    assert_eq!(fresh.collections["wishes"], (0, 0));
    assert!(![g, second, third].contains(&fresh.generation));
}

fn about(event: &str, user: Option<&str>, data: &Value) -> StoredEvent {
    let mut stored = StoredEvent::new(event, data.as_object().unwrap().clone());
    stored.user = user.map(str::to_owned);
    stored
}

fn an_event_store(store: &dyn EventStore) {
    let epoch = store.epoch();
    assert_eq!(store.state().unwrap(), (0, 0));
    let id = |seq: u64| format!("{epoch}-{seq}");
    let mut request = about("request", Some("lea"), &json!({"status": "Été"}));
    request.scope = Some("requests".to_owned());
    request.platform = Some("switch".to_owned());
    request.title_id = Some(GAME.to_owned());
    let mut library = about("library", None, &json!({"schema": 1}));
    let rating = json!([{"system": "PEGI", "rating": "7", "region": "EU"}]);
    library.changes = vec![
        LibraryChange::new("titles", "switch").title(GAME),
        LibraryChange::new("homebrew", "ps5").rated(serde_json::from_value(rating).unwrap()),
    ];
    let unread = json!({"unread": {"lea": 2, "ana": 1}, "unread_quiet": {"lea": 1}});
    let message = about("message", None, &unread);
    let sent = [
        about("sync", Some("lea"), &json!({})),
        request,
        library,
        message,
    ];
    for event in &sent {
        store.add(event.clone(), 3, &id).unwrap();
    }
    assert_eq!(store.state().unwrap(), (4, 1));
    assert_eq!(store.after(0).unwrap(), None, "the first was dropped");
    let kept = store.after(1).unwrap().unwrap();
    for (n, found) in kept.iter().enumerate() {
        let mut whole = sent[n + 1].clone();
        whole.seq = n as u64 + 2;
        whole.id = id(whole.seq);
        assert_eq!(**found, whole);
    }
    assert_eq!(store.after(3).unwrap().unwrap().len(), 1);
    assert_eq!(store.after(4).unwrap(), Some(vec![]));

    store.forget("lea").unwrap();
    let left = store.after(1).unwrap().unwrap();
    let seqs: Vec<_> = left.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, [3, 4]);
    let told = Value::Object(left[1].data.clone());
    assert_eq!(told, json!({"unread": {"ana": 1}, "unread_quiet": {}}));
    assert_eq!(store.state().unwrap(), (4, 1), "no number changes");
}

fn a_change_log(log: &dyn ChangeLog) {
    let title = format!("switch/{GAME}");
    let made = [
        LoggedChange::new(ChangeKind::Added, "a_1", "switch"),
        LoggedChange::new(ChangeKind::Title, &title, "switch"),
        LoggedChange::new(ChangeKind::Added, "a_2", "ps5"),
        LoggedChange::new(ChangeKind::Removed, "a_1", "switch"),
    ];
    assert_eq!(log.state().unwrap(), (0, 0));
    for (n, change) in made.iter().enumerate() {
        assert_eq!(log.record(change).unwrap(), n as u64 + 1);
    }
    assert_eq!(log.state().unwrap(), (4, 0));
    let apps = [ChangeKind::Added, ChangeKind::Removed];
    let found = log.since(0, &apps, None).unwrap();
    assert_eq!(found, [made[0].clone(), made[2].clone(), made[3].clone()]);
    assert_eq!(
        log.since(1, &apps, Some("switch")).unwrap(),
        [made[3].clone()]
    );
    assert_eq!(
        log.since(0, &[ChangeKind::Title], None).unwrap(),
        [made[1].clone()]
    );
    assert!(log.since(4, &apps, None).unwrap().is_empty());
}

fn cap(age: i64) -> RatingCap {
    serde_json::from_value(json!({"age": age, "unrated": "hide"})).unwrap()
}

fn scopes(of: &[&str]) -> Vec<String> {
    of.iter().map(|s| (*s).to_owned()).collect()
}

/// `accounts` and `tokens` may be one store.
fn the_accounts<A: Accounts + AccountAdmin>(accounts: &A, tokens: &dyn Tokens) {
    let mut lea = AccountInfo::new("lea", &["library", "saves"]);
    (lea.created, lea.rating_cap) = (Some(NOW), Some(cap(7)));
    accounts.create_user(lea.clone()).unwrap();
    let mut ana = AccountInfo::new("ana", &["library"]);
    (ana.created, ana.frozen) = (Some(NOW), true);
    accounts.create_user(ana.clone()).unwrap();
    let taken = accounts.create_user(AccountInfo::new("lea", &[]));
    assert!(matches!(taken, Err(AdminError::Exists)));
    assert_eq!(accounts.account("lea").unwrap(), Some(lea.clone()));
    assert_eq!(accounts.account("noa").unwrap(), None);
    assert_eq!(accounts.users().unwrap(), [ana, lea.clone()]);
    let thawed = accounts
        .update_user("ana", Some(false), None)
        .unwrap()
        .unwrap();
    assert!(!thawed.frozen);
    assert_eq!(accounts.update_user("noa", Some(true), None).unwrap(), None);

    let mut whole = TokenRecord::new("d_1", "lea", "console", lea.scopes, NOW);
    whole.key = Some(vec![7; 32]);
    whole.expires = Some(NOW + DAY);
    whole.rating_cap = Some(cap(12));
    whole.invitation = Some("i_1".to_owned());
    whole.app = Some(ClientApp::new("Étagère", "2.1.0"));
    let mut plain = TokenRecord::new("d_2", "lea", "tablet", scopes(&["library"]), NOW + 1);
    plain.suspended = true;
    let (one, two) = (token_hash("one"), token_hash("two"));
    tokens.insert(&one, whole.clone()).unwrap();
    tokens.insert(&two, plain.clone()).unwrap();
    assert_eq!(tokens.find(&one).unwrap(), Some(whole.clone()));
    assert_eq!(tokens.find(&token_hash("three")).unwrap(), None);
    let mut all = tokens.list().unwrap();
    all.sort_by(|a, b| a.1.id.cmp(&b.1.id));
    assert_eq!(all, [(one.clone(), whole.clone()), (two.clone(), plain)]);
    tokens.used("d_1", NOW + 60).unwrap();
    tokens.used("d_9", NOW + 60).unwrap();
    whole.last_used = Some(NOW + 60);
    "handheld".clone_into(&mut whole.device);
    let renamed = tokens.update_device("d_1", Some("handheld"), None).unwrap();
    assert_eq!(renamed.as_ref(), Some(&whole));
    whole.app = Some(ClientApp::new("Paper Shelf", "3.0.0"));
    let updated = tokens
        .update_device("d_1", None, whole.app.as_ref())
        .unwrap();
    assert_eq!(updated, Some(whole));
    assert_eq!(tokens.update_device("d_9", Some("x"), None).unwrap(), None);
    assert!(tokens.revoke(&one).unwrap());
    assert!(!tokens.revoke(&one).unwrap());
    assert!(tokens.revoke_device("d_2").unwrap());
    assert!(!tokens.revoke_device("d_2").unwrap());

    let code = "ABCD-EFGH-JKMN-PQRS";
    let library = scopes(&["library"]);
    let mut made = Invitation::new("i_1", code, "lea", library.clone(), NOW + DAY, NOW);
    (made.devices, made.rating_cap) = (2, Some(cap(10)));
    made.note = Some("for Noor".to_owned());
    accounts.create_invitation(made.clone()).unwrap();
    let other = Invitation::new(
        "i_2",
        "TUVW-XYZ2-3456-789A",
        "ana",
        library,
        NOW + DAY,
        NOW + 1,
    );
    accounts.create_invitation(other.clone()).unwrap();
    assert_eq!(accounts.invitations().unwrap(), [made.clone(), other]);
    let typed = "ABCDEFGHJKMNPQRS";
    assert_eq!(accounts.redeem("ABCDEFGHJKMNPQR2", NOW).unwrap(), None);
    assert_eq!(accounts.redeem(typed, NOW + DAY).unwrap(), None, "expired");
    for used in 1..=2 {
        made.used = used;
        assert_eq!(accounts.redeem(typed, NOW).unwrap(), Some(made.clone()));
    }
    assert_eq!(accounts.redeem(typed, NOW).unwrap(), None, "used up");
    assert!(accounts.revoke_invitation("i_1").unwrap());
    assert!(!accounts.revoke_invitation("i_1").unwrap());

    a_suspended_key_is_held_until_released(tokens);

    assert!(accounts.delete_user("lea").unwrap());
    assert!(!accounts.delete_user("lea").unwrap());
    assert_eq!(accounts.account("lea").unwrap(), None);
}

/// L-5.11-11, for a store that keeps holds; the account `lea` is there.
fn a_suspended_key_is_held_until_released(tokens: &dyn Tokens) {
    let key = [b'h'; 32];
    let mut device = TokenRecord::new("d_h", "lea", "console", scopes(&["library"]), NOW);
    device.key = Some(key.to_vec());
    let hash = token_hash("held");
    tokens.insert(&hash, device.clone()).unwrap();
    assert!(!tokens.key_suspended(&key).unwrap());
    device.suspended = true;
    device.expires = Some(NOW - 1);
    tokens.insert(&hash, device.clone()).unwrap();
    assert!(tokens.key_suspended(&key).unwrap(), "expired ones too");
    assert!(!tokens.key_suspended(&[b'x'; 32]).unwrap());
    tokens.hold(&device, NOW + 1).unwrap();
    assert!(tokens.revoke(&hash).unwrap());
    assert!(tokens.key_suspended(&key).unwrap());
    let held = Hold::new("d_h", "lea", "console", key.to_vec(), NOW + 1);
    let mut earlier = device.clone();
    "d_a".clone_into(&mut earlier.id);
    tokens.hold(&earlier, NOW).unwrap();
    let ids: Vec<String> = tokens.holds().unwrap().into_iter().map(|h| h.id).collect();
    assert_eq!(ids, ["d_a", "d_h"], "by created, then id");
    assert_eq!(tokens.holds().unwrap().pop(), Some(held));
    for id in ["d_a", "d_h"] {
        assert!(tokens.release_hold(id).unwrap());
        assert!(!tokens.release_hold(id).unwrap());
    }
    assert!(!tokens.key_suspended(&key).unwrap());
    let keyless = TokenRecord::new("d_n", "lea", "tablet", Vec::new(), NOW);
    tokens.hold(&keyless, NOW).unwrap();
    assert!(tokens.holds().unwrap().is_empty());
}

#[test]
fn the_stores_in_memory_keep_the_contracts() {
    a_save_store(&MemorySaves::new());
    an_app_backup_store(&MemoryAppBackups::new());
    a_request_store(&MemoryRequests::new());
    a_sync_store(&MemorySync::with_limit(3).unwrap());
    an_event_store(&MemoryEvents::new(&Counter));
    a_change_log(&MemoryJournal::new(&Counter));
    the_accounts(&MemoryAccounts::new(), &MemoryTokens::new());
}

#[test]
fn the_stores_in_a_folder_keep_the_contracts() {
    let folder = Folder::new();
    let path = folder.path();
    a_save_store(&FileSaves::open(&path).unwrap());
    assert_eq!(names(&path.join("archives")), ["s_3"]);
    assert_eq!(names(&path.join("uploads")), ["u_4"]);
    let path = folder.path();
    an_app_backup_store(&FileAppBackups::open(&path).unwrap());
    assert_eq!(names(&path.join("data")), ["b_2", "b_5", "b_6"]);
}

// The folders of the save and app backups.

fn index(folder: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(folder.join("index.json")).unwrap()).unwrap()
}

#[test]
fn a_folder_opened_again_has_what_was_kept() {
    let folder = Folder::new();
    let path = folder.path();
    {
        let store = FileSaves::open(&path).unwrap();
        store
            .keep("lea", save("s_1", b"one"), b"one".to_vec())
            .unwrap();
        let session = UploadSession::new("u_1", "lea", save("", b"two"), NOW);
        store.open_upload(session).unwrap();
        store.append("u_1", b"tw").unwrap();
    }
    let store = FileSaves::open(&path).unwrap();
    assert_eq!(store.saves("lea").unwrap(), [save("s_1", b"one")]);
    let session = store.upload("u_1").unwrap().unwrap();
    assert_eq!((session.offset, session.expires), (2, NOW));
    assert_eq!(store.append("u_1", b"o").unwrap(), 3);

    let path = folder.path();
    let keep = |id: &str| {
        let store = FileAppBackups::open(&path).unwrap();
        store
            .keep("lea", backup(id, b"one"), b"one".to_vec())
            .unwrap();
        store.backups("lea").unwrap()
    };
    keep("b_1");
    let kept = keep("b_2");
    assert_eq!((kept[0].seq, kept[1].seq), (1, 2));
}

/// L-9.5-36: erasing what backups hold keeps the keys this version does not know.
#[test]
fn erasing_the_parts_keeps_what_is_not_known() {
    let folder = Folder::new();
    let path = folder.path();
    let store = FileAppBackups::open(&path).unwrap();
    let mut told = backup("b_1", b"one");
    told.parts = Some(vec!["activity".to_owned()]);
    told.app_version = Some("1.5.0".to_owned());
    store.keep("lea", told, b"one".to_vec()).unwrap();
    let mut doc = index(&path);
    doc["later"] = json!(1);
    doc["backups"][0]["later"] = json!(2);
    std::fs::write(path.join("index.json"), doc.to_string()).unwrap();
    FileAppBackups::open(&path).unwrap().forget_parts().unwrap();
    let after = index(&path);
    assert_eq!(
        (&after["later"], &after["backups"][0]["later"]),
        (&json!(1), &json!(2))
    );
    assert_eq!(after["backups"][0]["parts"], Value::Null);
    assert_eq!(after["backups"][0]["app_version"], Value::Null);
}

/// What another writer kept beside stays, and is not told.
#[test]
fn an_index_keeps_what_this_version_does_not_know() {
    let folder = Folder::new();
    let path = folder.path();
    let store = FileSaves::open(&path).unwrap();
    store
        .keep("lea", save("s_1", b"one"), b"one".to_vec())
        .unwrap();
    let mut doc = index(&path);
    doc["later"] = json!(1);
    doc["saves"][0]["later"] = json!(2);
    doc["saves"]
        .as_array_mut()
        .unwrap()
        .push(json!("not an entry"));
    std::fs::write(path.join("index.json"), doc.to_string()).unwrap();
    let store = FileSaves::open(&path).unwrap();
    assert_eq!(store.saves("lea").unwrap(), [save("s_1", b"one")]);
    store
        .keep("lea", save("s_2", b"two"), b"two".to_vec())
        .unwrap();
    let after = index(&path);
    assert_eq!(after["later"], 1);
    assert_eq!(after["saves"][0]["later"], 2);
    assert_eq!(after["saves"][1], "not an entry");
}

#[test]
fn an_index_of_a_newer_schema_reads_as_empty_and_is_never_written() {
    let folder = Folder::new();
    let path = folder.path();
    std::fs::create_dir_all(&path).unwrap();
    let newer = json!({"schema": 2, "saves": {"other": "form"}, "backups": 3}).to_string();
    std::fs::write(path.join("index.json"), &newer).unwrap();
    let refused = |failed: StoreError| {
        let problem = failed.downcast::<Problem>().unwrap();
        assert_eq!(problem.status, 503);
    };
    let store = FileSaves::open(&path).unwrap();
    assert!(store.saves("lea").unwrap().is_empty());
    assert!(store.uploads().unwrap().is_empty());
    refused(store.keep("lea", save("s_1", b""), Vec::new()).unwrap_err());
    refused(store.drop_save("lea", "s_1").unwrap_err());
    refused(store.forget("lea").unwrap_err());
    refused(store.abandon("u_1").unwrap_err());
    let session = UploadSession::new("u_1", "lea", save("", b""), NOW);
    refused(store.open_upload(session).unwrap_err());
    let store = FileAppBackups::open(&path).unwrap();
    assert!(store.backups("lea").unwrap().is_empty());
    refused(
        store
            .keep("lea", backup("b_1", b""), Vec::new())
            .unwrap_err(),
    );
    refused(store.forget("lea").unwrap_err());
    // L-9.5-36: nothing to erase that is read, and nothing written.
    store.forget_parts().unwrap();
    assert_eq!(names(&path), ["index.json"]);
    assert_eq!(
        std::fs::read_to_string(path.join("index.json")).unwrap(),
        newer
    );
}

#[test]
fn what_is_not_an_index_is_an_error() {
    let folder = Folder::new();
    for wrong in [
        "not JSON",
        "[]",
        "{}",
        r#"{"schema": "1"}"#,
        r#"{"schema": 1.5}"#,
    ] {
        let path = folder.path();
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("index.json"), wrong).unwrap();
        assert!(FileSaves::open(&path).is_err(), "{wrong}");
        assert!(FileAppBackups::open(&path).is_err(), "{wrong}");
    }
}

/// An id that is not of this server's form never names a file.
#[test]
fn an_id_never_leaves_the_folder() {
    let folder = Folder::new();
    let path = folder.path();
    let store = FileSaves::open(&path).unwrap();
    for id in ["../s_1", "s_../../x", "s_", "S_1", ""] {
        assert!(store.keep("lea", save(id, b"x"), b"x".to_vec()).is_err());
        let session = UploadSession::new(id, "lea", save("", b"x"), NOW);
        assert!(store.open_upload(session).is_err());
        let backups = FileAppBackups::open(&path).unwrap();
        assert!(
            backups
                .keep("lea", backup(id, b"x"), b"x".to_vec())
                .is_err()
        );
    }
    assert!(!path.exists());
}

#[cfg(unix)]
#[test]
fn the_files_of_a_folder_are_their_owners_and_a_link_is_not_followed() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let folder = Folder::new();
    let path = folder.path();
    let store = FileSaves::open(&path).unwrap();
    store
        .keep("lea", save("s_1", b"one"), b"one".to_vec())
        .unwrap();
    let kept = path.join("archives/s_1");
    for file in [&kept, &path.join("index.json")] {
        let mode = std::fs::metadata(file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let victim = folder.path();
    std::fs::write(&victim, "keep").unwrap();
    std::fs::remove_file(&kept).unwrap();
    symlink(&victim, &kept).unwrap();
    assert!(store.archive("lea", "s_1").unwrap().is_none());
    // One planted where the store writes is replaced, not written through.
    std::fs::create_dir_all(path.join("uploads")).unwrap();
    symlink(&victim, path.join("uploads/u_1")).unwrap();
    symlink(&victim, path.join("uploads/u_1.part")).unwrap();
    let session = UploadSession::new("u_1", "lea", save("", b"x"), NOW);
    store.open_upload(session).unwrap();
    store.append("u_1", b"x").unwrap();
    std::fs::remove_file(path.join("uploads/u_1")).unwrap();
    symlink(&victim, path.join("uploads/u_1")).unwrap();
    assert!(store.append("u_1", b"x").is_err());
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
}

/// A write that fails leaves the store as it was, and nothing that no entry names.
#[test]
fn an_index_that_cannot_be_written_changes_nothing() {
    let folder = Folder::new();
    let path = folder.path();
    let store = FileSaves::open(&path).unwrap();
    store
        .keep("lea", save("s_1", b"one"), b"one".to_vec())
        .unwrap();
    let session = UploadSession::new("u_1", "lea", save("", b"two"), NOW);
    store.open_upload(session).unwrap();
    store.append("u_1", b"two").unwrap();
    // A folder in the place of the file that the index is written to first.
    let in_the_way = path.join("index.json.part");
    std::fs::create_dir_all(in_the_way.join("x")).unwrap();
    assert!(
        store
            .keep("lea", save("s_2", b"two"), b"two".to_vec())
            .is_err()
    );
    assert!(store.keep_upload("u_1", save("s_3", b"two")).is_err());
    let session = UploadSession::new("u_2", "lea", save("", b"x"), NOW);
    assert!(store.open_upload(session).is_err());
    assert_eq!(names(&path.join("archives")), ["s_1"]);
    assert_eq!(names(&path.join("uploads")), ["u_1"]);
    std::fs::remove_dir_all(&in_the_way).unwrap();
    assert_eq!(store.saves("lea").unwrap().len(), 1);
    store.keep_upload("u_1", save("s_3", b"two")).unwrap();
    assert_eq!(store.saves("lea").unwrap().len(), 2);
}

// A server over stores.

struct Answer {
    status: u16,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    #[track_caller]
    fn ok(self, status: u16) -> Value {
        assert_eq!(
            self.status,
            status,
            "{}",
            String::from_utf8_lossy(&self.body)
        );
        self.json()
    }
}

#[derive(Clone)]
struct Shelf {
    server: Arc<Server>,
    library: Arc<MemoryLibrary>,
    told: Arc<Mutex<Vec<String>>>,
}

impl Shelf {
    /// A server over the stores that `tune` gives, in memory for the rest, that keeps the
    /// secret of its tokens.
    fn new(library: MemoryLibrary, tune: impl FnOnce(&mut Options)) -> Self {
        let clock = Arc::new(AtomicI64::new(NOW));
        let accounts = Arc::new(MemoryAccounts::new());
        accounts.insert(AccountInfo::new("ana", ALL));
        accounts.insert(AccountInfo::new("lea", ALL));
        let auth = Auth::new(
            accounts.clone(),
            Arc::new(MemoryTokens::new()),
            Arc::new(Counter),
        );
        let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
        options.base = demo::BASE.to_owned();
        options.secret = SECRET.to_vec();
        options.auth = Some(auth.with_admin(accounts));
        options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
        options.app_backups = Some(Arc::new(MemoryAppBackups::new()));
        options.app_backups_mode = AppBackupsMode::Open;
        options.requests = Some(Arc::new(MemoryRequests::new()));
        options.sync = Some(Arc::new(MemorySync::new()));
        options.events = Some(EventOptions::new(&Counter));
        options.clock = Arc::new(move || clock.load(Ordering::SeqCst));
        let told = Arc::new(Mutex::new(Vec::new()));
        let hear = Arc::clone(&told);
        options.on_error = Some(Arc::new(move |_, error| {
            hear.lock().unwrap().push(error.to_owned());
        }));
        tune(&mut options);
        let library = Arc::new(library);
        Self {
            server: Arc::new(Server::new(Arc::clone(&library) as _, options).unwrap()),
            library,
            told,
        }
    }

    fn call(&self, method: &str, target: &str, token: &str, body: &[u8]) -> Answer {
        self.send(
            method,
            target,
            token,
            &[("Content-Type", "application/json")],
            body,
        )
    }

    fn send(
        &self,
        method: &str,
        target: &str,
        token: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Answer {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut set = Headers::new();
        set.set("Host", "shelf.example.org");
        if !token.is_empty() {
            set.set("Authorization", format!("Bearer {token}"));
        }
        for (name, value) in headers {
            set.set(name, *value);
        }
        let reply = self.server.handle(&Request {
            method: method.to_owned(),
            path: format!("{V1}{path}"),
            query: query.to_owned(),
            headers: set,
            body: body.to_vec(),
            secure: true,
            remote: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        });
        Answer {
            status: reply.status,
            body: reply.into_bytes().unwrap(),
        }
    }

    fn get(&self, target: &str, token: &str) -> Answer {
        self.call("GET", target, token, b"")
    }

    /// A device of `account` paired and approved: its token.
    fn pair(&self, account: &str) -> String {
        let asked = json!({"schema": 1, "device": "console", "scopes": ALL}).to_string();
        let started = self.call("POST", "/pairing", "", asked.as_bytes()).ok(200);
        let id = self.server.pairings().pop().unwrap().id;
        self.server
            .approve_pairing(&id, account, None, None)
            .unwrap();
        let poll = started["poll"].as_str().unwrap().replace(V1, "");
        let polled = self.get(&poll, "").ok(200);
        polled["token"].as_str().unwrap().to_owned()
    }

    fn ask(&self, token: &str, title_id: &str) -> Answer {
        let asked = json!({"schema": 1, "platform": "switch", "title_id": title_id}).to_string();
        self.call("POST", "/requests", token, asked.as_bytes())
    }

    /// The `since` of the library and the events as they are now.
    fn since(&self, token: &str) -> String {
        let read = self.get("/changes", token).ok(200);
        read["since"].as_str().unwrap().to_owned()
    }

    /// A long poll that waits, in its place since a moment.
    fn wait(&self, token: &str, since: &str) -> JoinHandle<Answer> {
        let (server, token) = (self.clone(), token.to_owned());
        let target = format!("/changes?since={since}&wait=30");
        let waiting = std::thread::spawn(move || server.get(&target, &token));
        std::thread::sleep(Duration::from_millis(200));
        waiting
    }

    /// Fills everything an account may keep.
    fn fill(&self, token: &str) {
        let zip = [b"PK\x03\x04".as_slice(), &[7; 60]].concat();
        let digest = format_digest(&sha256_hex(&zip)).unwrap();
        let headers = [
            ("Content-Type", "application/zip"),
            ("Content-Digest", digest.as_str()),
            ("Lantern-Platform", "switch"),
        ];
        let target = format!("/saves/{GAME}");
        self.send("POST", &target, token, &headers, &zip).ok(201);
        let key_id = "00112233445566ff";
        let mut sealed = b"LTNAPP01".to_vec();
        sealed.extend([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xff]);
        sealed.extend([9; 200]);
        let digest = format_digest(&sha256_hex(&sealed)).unwrap();
        let encryption = format!("{APP_E2E_SCHEME}; key_id={key_id}");
        let headers = [
            ("Content-Type", "application/octet-stream"),
            ("Content-Digest", digest.as_str()),
            ("Lantern-Platform", "switch"),
            ("Lantern-Save-Encryption", encryption.as_str()),
        ];
        let target = format!("/app-backups/{HOMEBREW}?platform=switch");
        self.send("POST", &target, token, &headers, &sealed).ok(201);
        self.ask(token, "0100BB0000010000").ok(201);
        let generation = self.get("/sync", token).ok(200)["generation"].clone();
        let write = json!({"schema": 1, "generation": generation, "items": [{
            "key": format!("switch/{GAME}"),
            "value": {"platform": "switch", "title_id": GAME, "name": "Frostline"},
            "updated": format_sync_time(NOW * 1000)}]});
        let target = "/sync/wishes";
        self.call("PATCH", target, token, write.to_string().as_bytes())
            .ok(200);
    }

    /// How much an account keeps: saves, app backups, requests and wishes.
    fn kept(&self, token: &str) -> [usize; 4] {
        [
            ("/saves", "saves"),
            ("/app-backups", "items"),
            ("/requests", "requests"),
            ("/sync/wishes", "items"),
        ]
        .map(|(target, list)| {
            let read = self.get(target, token).ok(200);
            read[list].as_array().unwrap().len()
        })
    }
}

fn library() -> MemoryLibrary {
    MemoryLibrary::new(demo::BASE, Arc::new(Counter))
}

/// The app `id`, version `version` of the game.
fn app(id: &str, version: i64) -> App {
    let mut app = App::default();
    app.id = id.to_owned();
    app.platform = "switch".to_owned();
    app.title_id = GAME.to_owned();
    app.app_id = GAME.to_owned();
    app.r#type = "base".to_owned();
    app.version_code = version;
    app.format = "nsp".to_owned();
    app
}

/// A store that fails while it is told to, and does as another one otherwise.
struct Failing<T: ?Sized> {
    down: Arc<AtomicBool>,
    inner: Box<T>,
}

impl<T: ?Sized> Failing<T> {
    fn check(&self) -> Result<(), StoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err("the disk is full".into());
        }
        Ok(())
    }
}

impl EventStore for Failing<dyn EventStore> {
    fn epoch(&self) -> String {
        self.inner.epoch()
    }
    fn state(&self) -> Result<(u64, u64), StoreError> {
        self.check()?;
        self.inner.state()
    }
    fn add(
        &self,
        event: StoredEvent,
        keep: usize,
        id: &dyn Fn(u64) -> String,
    ) -> Result<(), StoreError> {
        self.check()?;
        self.inner.add(event, keep, id)
    }
    fn after(&self, seq: u64) -> Result<Option<Vec<Arc<StoredEvent>>>, StoreError> {
        self.check()?;
        self.inner.after(seq)
    }
    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.check()?;
        self.inner.forget(user)
    }
}

impl ChangeLog for Failing<dyn ChangeLog> {
    fn epoch(&self) -> String {
        self.inner.epoch()
    }
    fn state(&self) -> Result<(u64, u64), StoreError> {
        self.check()?;
        self.inner.state()
    }
    fn record(&self, change: &LoggedChange) -> Result<u64, StoreError> {
        self.check()?;
        self.inner.record(change)
    }
    fn since(
        &self,
        after: u64,
        kinds: &[ChangeKind],
        platform: Option<&str>,
    ) -> Result<Vec<LoggedChange>, StoreError> {
        self.check()?;
        self.inner.since(after, kinds, platform)
    }
}

impl Accounts for Failing<MemoryAccounts> {
    fn account(&self, name: &str) -> Result<Option<AccountInfo>, StoreError> {
        self.check()?;
        self.inner.account(name)
    }
}

/// A device whose token cannot be read keeps it: a 401 would have it forgotten.
#[test]
fn accounts_that_cannot_be_read_are_a_500_and_never_a_401() {
    let down = Arc::new(AtomicBool::new(false));
    let accounts = MemoryAccounts::new();
    accounts.insert(AccountInfo::new("lea", ALL));
    let failing = Failing {
        down: Arc::clone(&down),
        inner: Box::new(accounts),
    };
    let shelf = Shelf::new(library(), |o| {
        o.auth.as_mut().unwrap().accounts = Arc::new(failing);
    });
    let lea = shelf.pair("lea");
    down.store(true, Ordering::SeqCst);
    for target in ["/", "/apps", "/saves"] {
        assert_eq!(shelf.get(target, &lea).ok(500)["code"], "internal");
    }
    assert!(shelf.told.lock().unwrap()[0].contains("the disk is full"));
    down.store(false, Ordering::SeqCst);
    shelf.get("/saves", &lea).ok(200);
}

/// An event that the store refused has happened: it is told once the store takes it.
#[test]
fn an_event_refused_is_kept_later_and_never_left_out() {
    let down = Arc::new(AtomicBool::new(false));
    let store: Arc<dyn EventStore> = Arc::new(Failing::<dyn EventStore> {
        down: Arc::clone(&down),
        inner: Box::new(MemoryEvents::new(&Counter)),
    });
    let shelf = Shelf::new(library(), |o| {
        o.events.as_mut().unwrap().store = Some(store);
    });
    let lea = shelf.pair("lea");
    let since = shelf.since(&lea);
    down.store(true, Ordering::SeqCst);
    shelf.ask(&lea, "0100BB0000010000").ok(201);
    let poll = format!("/changes?since={since}&wait=0");
    shelf.get(&poll, &lea).ok(500);
    down.store(false, Ordering::SeqCst);
    shelf.ask(&lea, "0100CC0000010000").ok(201);
    let read = shelf.get(&poll, &lea).ok(200);
    let told: Vec<_> = read["events"].as_array().unwrap().iter().collect();
    let titles: Vec<_> = told.iter().map(|e| &e["data"]["title_id"]).collect();
    assert_eq!(titles, ["0100BB0000010000", "0100CC0000010000"]);
}

#[test]
fn a_change_refused_is_recorded_later_and_never_left_out() {
    let down = Arc::new(AtomicBool::new(false));
    let log: Arc<dyn ChangeLog> = Arc::new(Failing::<dyn ChangeLog> {
        down: Arc::clone(&down),
        inner: Box::new(MemoryJournal::new(&Counter)),
    });
    let shelf = Shelf::new(library().with_change_log(log), |_| {});
    let lea = shelf.pair("lea");
    let since = shelf.since(&lea);
    down.store(true, Ordering::SeqCst);
    let add = |id: &str, version| {
        let made = shelf.library.add_app_bytes(app(id, version), vec![1; 8]);
        made.unwrap();
    };
    add("a_1", 1);
    assert_eq!(shelf.get("/apps", &lea).ok(200)["total"], 1);
    shelf.get(&format!("/changes?since={since}"), &lea).ok(500);
    down.store(false, Ordering::SeqCst);
    add("a_2", 2);
    let read = shelf.get(&format!("/changes?since={since}"), &lea).ok(200);
    let added: Vec<_> = read["added"].as_array().unwrap().iter().collect();
    let ids: Vec<_> = added.iter().map(|a| &a["id"]).collect();
    assert_eq!(ids, ["a_1", "a_2"]);
    assert_eq!(shelf.library.journal().unwrap().position(), 2);
}

/// A long poll that waits checks its token again when it is woken, before it tells anything
/// (L-5.8-6, L-18.1-8).
#[test]
fn a_long_poll_ends_with_its_token() {
    for (end, status) in [("revoked", 401), ("frozen", 403), ("made again", 401)] {
        let shelf = Shelf::new(library(), |_| {});
        let (ana, lea) = (shelf.pair("ana"), shelf.pair("lea"));
        let since = shelf.since(&lea);
        let begun = Instant::now();
        let waiting = shelf.wait(&lea, &since);
        let user = "/admin/users/lea";
        match end {
            "revoked" => {
                let devices = shelf.get("/admin/devices", &ana).ok(200)["items"].clone();
                let mut devices = devices.as_array().unwrap().iter();
                let mine = devices.find(|d| d["user"] == "lea").unwrap();
                let id = mine["id"].as_str().unwrap();
                assert!(shelf.server.revoke_device(id).unwrap());
            }
            "frozen" => {
                let state = json!({"schema": 1, "state": "frozen"}).to_string();
                shelf.call("PATCH", user, &ana, state.as_bytes()).ok(200);
            }
            _ => {
                let confirmed = format!("{user}?confirm=lea");
                shelf.call("DELETE", &confirmed, &ana, b"").ok(204);
                let made = json!({"schema": 1, "name": "lea", "scopes": ALL}).to_string();
                shelf
                    .call("POST", "/admin/users", &ana, made.as_bytes())
                    .ok(201);
                let again = shelf.pair("lea");
                shelf.ask(&again, "0100BB0000010000").ok(201);
            }
        }
        assert_eq!(waiting.join().unwrap().status, status, "{end}");
        assert!(begun.elapsed() < Duration::from_secs(15), "{end}");
    }
}

/// What the account may see is read again too: a scope it lost tells it nothing more.
#[test]
fn a_long_poll_tells_what_its_account_may_see_now() {
    let shelf = Shelf::new(library(), |_| {});
    let (ana, lea) = (shelf.pair("ana"), shelf.pair("lea"));
    let since = shelf.since(&lea);
    let waiting = shelf.wait(&lea, &since);
    let less = json!({"schema": 1, "scopes": ["library"]}).to_string();
    shelf
        .call("PATCH", "/admin/users/lea", &ana, less.as_bytes())
        .ok(200);
    shelf.ask(&ana, "0100BB0000010000").ok(201); // an administrator hears of it
    shelf
        .library
        .add_app_bytes(app("a_1", 1), vec![1; 8])
        .unwrap();
    let told = waiting.join().unwrap().ok(200)["events"].clone();
    let kinds: Vec<_> = told
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["event"])
        .collect();
    assert_eq!(kinds, ["library"]);
}

/// L-5.7-7.
#[test]
fn an_account_made_again_finds_nothing_of_the_one_deleted() {
    let shelf = Shelf::new(library(), |_| {});
    deleted_and_made_again(&shelf);
}

fn deleted_and_made_again(shelf: &Shelf) {
    let (ana, lea) = (shelf.pair("ana"), shelf.pair("lea"));
    let since = shelf.since(&ana);
    shelf.fill(&lea);
    shelf.fill(&ana);
    assert_eq!(shelf.kept(&lea), [1; 4]);
    let generation = shelf.get("/sync", &lea).ok(200)["generation"].clone();
    shelf
        .call("DELETE", "/admin/users/lea?confirm=lea", &ana, b"")
        .ok(204);
    shelf.get("/saves", &lea).ok(401);
    let made = json!({"schema": 1, "name": "lea", "scopes": ALL}).to_string();
    shelf
        .call("POST", "/admin/users", &ana, made.as_bytes())
        .ok(201);
    shelf.get("/saves", &lea).ok(401);
    let again = shelf.pair("lea");
    assert_eq!(shelf.kept(&again), [0; 4]);
    assert_ne!(shelf.get("/sync", &again).ok(200)["generation"], generation);
    // Nor what happened to it, told from before it was deleted.
    let poll = format!("/changes?since={since}&wait=0");
    let told = shelf.get(&poll, &again).ok(200)["events"].clone();
    let of_ana = |e: &Value| e["data"]["user"] == "ana" || e["event"] == "pairing";
    assert!(told.as_array().unwrap().iter().all(of_ana), "{told}");
    assert_eq!(shelf.kept(&ana), [1; 4], "the others keep theirs");
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use lantern_protocol::server::{
        SqliteAccounts, SqliteEvents, SqliteJournal, SqliteRequests, SqliteSync,
    };
    use rusqlite::Connection;

    use super::*;

    #[test]
    fn the_stores_in_a_file_keep_the_contracts() {
        let folder = Folder::new();
        a_request_store(&SqliteRequests::open(folder.path()).unwrap());
        let sync = SqliteSync::open(folder.path()).unwrap();
        a_sync_store(&sync.with_limit(3).unwrap().retaining_days(1));
        an_event_store(&SqliteEvents::open(folder.path()).unwrap());
        a_change_log(&SqliteJournal::open(folder.path()).unwrap());
        // Its devices go with an account, and none is kept for one that is not there.
        let accounts = SqliteAccounts::open(folder.path()).unwrap();
        the_accounts(&accounts, &accounts);
        let ana = TokenRecord::new("d_3", "ana", "console", Vec::new(), NOW);
        let lea = TokenRecord::new("d_4", "lea", "console", Vec::new(), NOW);
        accounts.insert("3", ana).unwrap();
        assert!(accounts.insert("4", lea).is_err());
        assert_eq!(accounts.invitations().unwrap().len(), 1);
        accounts.delete_user("ana").unwrap();
        assert!(accounts.list().unwrap().is_empty());
        assert!(accounts.invitations().unwrap().is_empty());
        for limit in [0, 100_001] {
            let sync = SqliteSync::open(folder.path()).unwrap();
            assert!(sync.with_limit(limit).is_err());
        }
    }

    #[test]
    fn a_journal_keeps_its_last_changes() {
        let folder = Folder::new();
        let log = SqliteJournal::open(folder.path()).unwrap().with_keep(2);
        for n in 1..=5 {
            let change = LoggedChange::new(ChangeKind::Added, &format!("a_{n}"), "switch");
            log.record(&change).unwrap();
        }
        assert_eq!(log.state().unwrap(), (5, 3));
        assert_eq!(log.since(3, &[ChangeKind::Added], None).unwrap().len(), 2);
    }

    /// What an account may do is cut back for its devices too, for good.
    #[test]
    fn the_scopes_of_an_account_bound_its_devices() {
        let folder = Folder::new();
        let store = SqliteAccounts::open(folder.path()).unwrap();
        store
            .create_user(AccountInfo::new("lea", &["library", "saves"]))
            .unwrap();
        let held = scopes(&["library", "saves"]);
        store
            .insert(
                "1",
                TokenRecord::new("d_1", "lea", "console", held.clone(), NOW),
            )
            .unwrap();
        store
            .update_user("lea", None, Some(scopes(&["library"])))
            .unwrap();
        store.update_user("lea", None, Some(held)).unwrap();
        assert_eq!(store.find("1").unwrap().unwrap().scopes, ["library"]);
        assert!(store.account("lea").unwrap().unwrap().created.is_some());
    }

    /// Everything a server keeps, in files of a folder.
    fn durable(folder: &Path) -> Shelf {
        let accounts = Arc::new(SqliteAccounts::open(folder.join("accounts.db")).unwrap());
        for name in ["ana", "lea"] {
            let _ = accounts.create_user(AccountInfo::new(name, ALL)); // there from the second time
        }
        let journal = SqliteJournal::open(folder.join("journal.db")).unwrap();
        let library = library().with_change_log(Arc::new(journal));
        Shelf::new(library, |o| {
            let auth = Auth::new(accounts.clone(), accounts.clone(), Arc::new(Counter));
            o.auth = Some(auth.with_admin(accounts));
            let saves = FileSaves::open(folder.join("saves")).unwrap();
            o.saves = Some(SaveOptions::new(Arc::new(saves)));
            let backups = FileAppBackups::open(folder.join("app-backups")).unwrap();
            o.app_backups = Some(Arc::new(backups));
            let requests = SqliteRequests::open(folder.join("requests.db")).unwrap();
            o.requests = Some(Arc::new(requests));
            o.sync = Some(Arc::new(SqliteSync::open(folder.join("sync.db")).unwrap()));
            let events = SqliteEvents::open(folder.join("events.db")).unwrap();
            let options = o.events.as_mut().unwrap();
            options.store = Some(Arc::new(events));
            options.poll = Duration::from_millis(20);
        })
    }

    #[test]
    fn a_server_started_again_goes_on_from_its_files() {
        let folder = Folder::new();
        let (lea, since) = {
            let shelf = durable(&folder.0);
            let lea = shelf.pair("lea");
            shelf
                .library
                .add_app_bytes(app("a_1", 1), vec![1; 8])
                .unwrap();
            let since = shelf.since(&lea);
            shelf.fill(&lea);
            (lea, since)
        };
        let shelf = durable(&folder.0);
        // The library is the application's to fill again, under the same ids.
        shelf
            .library
            .add_app_bytes(app("a_1", 1), vec![1; 8])
            .unwrap();
        shelf
            .library
            .add_app_bytes(app("a_2", 2), vec![2; 8])
            .unwrap();
        assert_eq!(shelf.kept(&lea), [1; 4]);
        let read = shelf
            .get(&format!("/changes?since={since}&wait=0"), &lea)
            .ok(200);
        let events = read["events"].as_array().unwrap();
        let mut kinds: Vec<_> = events
            .iter()
            .map(|e| e["event"].as_str().unwrap())
            .collect();
        kinds.dedup();
        assert_eq!(kinds, ["save", "request", "sync", "library"], "{read}");
        let added = read["added"].as_array().unwrap();
        assert!(added.iter().any(|a| a["id"] == "a_2"));
        // An id told before the restart is one to resume from.
        let id = events[0]["id"].as_str().unwrap();
        let rest = shelf
            .get(&format!("/changes?since={id}&wait=0"), &lea)
            .ok(200);
        assert_eq!(rest["events"].as_array().unwrap().len(), events.len() - 1);
    }

    #[test]
    fn an_account_made_again_finds_nothing_in_the_files() {
        let folder = Folder::new();
        deleted_and_made_again(&durable(&folder.0));
        assert_eq!(names(&folder.0.join("saves/archives")).len(), 1);
        assert_eq!(names(&folder.0.join("app-backups/data")).len(), 1);
        for (file, table, column) in [
            ("requests.db", "requests", "user"),
            ("sync.db", "items", "user"),
            ("events.db", "events", "user"),
        ] {
            let db = Connection::open(folder.0.join(file)).unwrap();
            let sql = format!("SELECT count(*) FROM {table} WHERE {column} = 'lea'");
            let left: i64 = db.query_row(&sql, [], |row| row.get(0)).unwrap();
            assert_eq!(left, 0, "{file}");
        }
    }

    /// What an account erased is no longer in the files, nor in their write-ahead logs.
    #[test]
    fn what_is_erased_leaves_the_files() {
        let folder = Folder::new();
        let secret = "Erased Valley";
        let path = |name: &str| folder.0.join(name);
        let accounts = SqliteAccounts::open(path("accounts")).unwrap();
        accounts
            .create_user(AccountInfo::new("lea", &["library"]))
            .unwrap();
        let device = TokenRecord::new("d_1", "lea", secret, Vec::new(), NOW);
        accounts.insert("1", device).unwrap();
        let requests = SqliteRequests::open(path("requests")).unwrap();
        let mut request = StoredRequest::new("r_1", "lea", "switch", GAME, NOW);
        request.name = Some(secret.to_owned());
        requests.add(request).unwrap();
        let sync = SqliteSync::open(path("sync")).unwrap();
        let generation = sync.overview("lea").unwrap().generation;
        let write = SyncWriteRequest {
            generation: &generation,
            items: &[sync_value("a", json!(secret), NOW * 1000)],
            if_match: None,
            now: NOW * 1000,
            skew: 300,
        };
        sync.merge("lea", "wishes", &write).unwrap();
        let events = SqliteEvents::open(path("events")).unwrap();
        let event = about("request", Some("lea"), &json!({"name": secret}));
        events.add(event, 10, &|seq| seq.to_string()).unwrap();

        let holds = |name: &str| {
            [name.to_owned(), format!("{name}-wal")].iter().any(|file| {
                let text = std::fs::read(path(file)).unwrap();
                text.windows(secret.len()).any(|w| w == secret.as_bytes())
            })
        };
        let files = ["accounts", "requests", "sync", "events"];
        assert!(files.iter().all(|name| holds(name)));
        accounts.delete_user("lea").unwrap();
        requests.forget("lea").unwrap();
        sync.forget("lea").unwrap();
        events.forget("lea").unwrap();
        for name in files {
            assert!(!holds(name), "{name}");
        }
    }

    /// Two processes over one file: what one keeps, the other tells whoever waits there.
    #[test]
    fn servers_that_share_a_file_tell_of_each_others_events() {
        let folder = Folder::new();
        let (one, other) = (durable(&folder.0), durable(&folder.0));
        let lea = one.pair("lea");
        let since = other.since(&lea);
        let waiting = other.wait(&lea, &since);
        one.ask(&lea, "0100BB0000010000").ok(201);
        let read = waiting.join().unwrap().ok(200);
        assert_eq!(read["events"][0]["data"]["title_id"], "0100BB0000010000");
    }

    #[test]
    fn a_device_suspended_does_nothing_and_keeps_its_token() {
        let folder = Folder::new();
        let shelf = durable(&folder.0);
        let lea = shelf.pair("lea");
        let store = SqliteAccounts::open(folder.0.join("accounts.db")).unwrap();
        let id = store.list().unwrap()[0].1.id.clone();
        assert!(store.set_suspended(&id, true).unwrap());
        assert_eq!(shelf.get("/saves", &lea).ok(403)["code"], "account_frozen");
        assert!(store.set_suspended(&id, false).unwrap());
        shelf.get("/saves", &lea).ok(200);
        assert!(!store.set_suspended("d_none", true).unwrap());
        assert!(store.set_rating_cap("lea", Some(&cap(7))).unwrap());
        assert_eq!(
            store.account("lea").unwrap().unwrap().rating_cap,
            Some(cap(7))
        );
        assert!(store.set_rating_cap("lea", None).unwrap());
        assert_eq!(store.account("lea").unwrap().unwrap().rating_cap, None);
        assert!(!store.set_rating_cap("noa", None).unwrap());
    }

    /// L-5.11-11: a hold stays in the file, and goes with its account.
    #[test]
    fn a_hold_stays_in_the_file_until_its_account_goes() {
        let folder = Folder::new();
        let path = folder.path();
        let store = SqliteAccounts::open(&path).unwrap();
        store.create_user(AccountInfo::new("lea", ALL)).unwrap();
        let mut device = TokenRecord::new("d_1", "lea", "console", scopes(ALL), NOW);
        device.key = Some(vec![7; 32]);
        store.hold(&device, NOW).unwrap();
        drop(store);
        // A file from before the holds gains the table when opened.
        let store = SqliteAccounts::open(&path).unwrap();
        assert_eq!(store.holds().unwrap().len(), 1);
        assert!(store.key_suspended(&[7; 32]).unwrap());
        assert!(store.delete_user("lea").unwrap());
        assert!(store.holds().unwrap().is_empty());
        assert!(!store.key_suspended(&[7; 32]).unwrap());
        drop(store);
        let db = Connection::open(&path).unwrap();
        db.execute_batch("DROP TABLE holds").unwrap();
        let store = SqliteAccounts::open(&path).unwrap();
        assert!(store.holds().unwrap().is_empty());
    }

    /// Files of before: of schema 1, and of schema 2 without the devices' `app`.
    #[test]
    fn accounts_of_an_older_file_are_taken_up() {
        let folder = Folder::new();
        for (schema, dropped) in [
            (
                1,
                &["users.rating_cap", "devices.suspended", "devices.app"][..],
            ),
            (2, &["devices.app"][..]),
        ] {
            let path = folder.path();
            let store = SqliteAccounts::open(&path).unwrap();
            store.create_user(AccountInfo::new("lea", ALL)).unwrap();
            let device = TokenRecord::new("d_1", "lea", "console", scopes(ALL), NOW);
            store.insert("1", device.clone()).unwrap();
            drop(store);
            let db = Connection::open(&path).unwrap();
            for name in dropped {
                let (table, column) = name.split_once('.').unwrap();
                db.execute(&format!("ALTER TABLE {table} DROP COLUMN {column}"), [])
                    .unwrap();
            }
            db.pragma_update(None, "user_version", schema).unwrap();
            for _ in 0..2 {
                let store = SqliteAccounts::open(&path).unwrap();
                assert_eq!(store.find("1").unwrap(), Some(device.clone()));
                assert!(store.set_suspended("d_1", false).unwrap());
                assert!(store.set_rating_cap("lea", None).unwrap());
            }
            let now: i64 = db
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .unwrap();
            assert_eq!(now, 2);
        }
    }
}
