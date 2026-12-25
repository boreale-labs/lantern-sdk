//! What a server signs for when it is away, and takes back (SPEC.md § 27), and
//! the holders that serve its files on it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic
)]

mod common;

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::demo;
use lantern_protocol::bytes::from_base64;
use lantern_protocol::client::Entropy;
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::error::Error;
use lantern_protocol::generated::models::{
    App, ClientApp, Homebrew, OfflineMirror, RatingCap, Title,
};
use lantern_protocol::offline::{
    PermitPayload, PermitTerms, Withdrawn, WithdrawnAnswer, check_permit, is_permit_account,
    read_withdrawn, vouched_for,
};
use lantern_protocol::server::{
    AccountInfo, Accounts, Auth, File, Holder, HolderAsk, HolderOptions, HolderState, Library,
    LibraryError, MemoryAccounts, MemoryLibrary, MemoryOffline, MemoryTokens, OfflineOptions,
    OfflineQuery, OfflineSettings, OfflineState, OfflineStore, Options, PeersOptions, Problem,
    Request, Server, StoreError, StoredCard, StoredPermit, TokenRecord, Tokens, Why, token_hash,
};
use lantern_protocol::signatures::{DeviceKey, keyid};
use lantern_protocol::transport::Headers;
use serde_json::{Value, json};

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

const NOW: i64 = 1_798_100_000;
const DAY: i64 = 86_400;
const PEER: &str = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23";
const OFFLINE: &str = "/offline";
const HELLO: &str = "/.well-known/lantern";

fn certificate() -> String {
    "77ab01c4".repeat(8)
}

fn zero() -> String {
    "0".repeat(64)
}

fn grant_key() -> DeviceKey {
    DeviceKey::from_seed([7; 32])
}

// The stores

fn change(store: &dyn OfflineStore, work: impl Fn(&mut dyn OfflineState)) {
    let changed = store.changing(&mut |state| {
        work(state);
        Ok(())
    });
    changed.unwrap();
}

fn times(pairs: &[(&str, i64)]) -> BTreeMap<String, i64> {
    pairs.iter().map(|(n, at)| ((*n).to_owned(), *at)).collect()
}

fn withdrawn(iat: i64, keys: &[(&str, i64)], files: &[(&str, i64)]) -> Withdrawn {
    Withdrawn {
        iat,
        keys: times(keys),
        files: times(files),
    }
}

fn card(peer: &str, exp: i64) -> StoredCard {
    StoredCard {
        peer: peer.to_owned(),
        device: "d_1".to_owned(),
        exp,
    }
}

/// What every store does; `open` gives an empty one.
fn an_offline_store(open: &dyn Fn() -> Arc<dyn OfflineStore>) {
    let (one, two) = ("11".repeat(32), "22".repeat(32));
    let listed: Arc<[String]> = vec![one.clone(), two].into();
    let permit = StoredPermit {
        id: 0,
        device: "d_1".to_owned(),
        platform: None,
        key: "k1".to_owned(),
        iat: 1000,
        exp: 2000,
        root: "aa".repeat(32),
    };
    let other = StoredPermit {
        device: "d_2".to_owned(),
        platform: Some("switch".to_owned()),
        key: "k2".to_owned(),
        ..permit.clone()
    };

    // A permit is followed until it is dropped (L-27.3-2)
    let store = open();
    change(&*store, |state| {
        assert_eq!(state.permits().unwrap(), []);
        assert!(state.files(&permit.root).unwrap().is_empty());
        state.add(&permit, &listed).unwrap();
        state.add(&other, &listed).unwrap();
    });
    change(&*store, |state| {
        let kept = state.permits().unwrap();
        assert!(kept.len() == 2 && kept[0].id >= 1 && kept[1].id > kept[0].id);
        let named = |permit: &StoredPermit, id| StoredPermit {
            id,
            ..permit.clone()
        };
        let (first, second) = (named(&permit, kept[0].id), named(&other, kept[1].id));
        assert_eq!(kept, [first.clone(), second.clone()]);
        state.drop_permit(&first).unwrap();
        assert_eq!(state.permits().unwrap(), std::slice::from_ref(&second));
        assert_eq!(state.files(&permit.root).unwrap(), listed);
        state.drop_permit(&second).unwrap();
        assert_eq!(state.permits().unwrap(), []);
        assert!(state.files(&permit.root).unwrap().is_empty());
        state.add(&permit, &Arc::default()).unwrap();
        assert!(state.permits().unwrap()[0].id > second.id); // an id is never given twice
    });

    // What is withdrawn is put later, never earlier (L-27.3-2, L-27.3-4)
    change(&*open(), |state| {
        assert_eq!(state.withdrawn().unwrap(), Withdrawn::default());
        let sent = withdrawn(10, &[("k1", 10)], &[(&one, 5)]);
        state.withdraw(&sent).unwrap();
        let sent = withdrawn(12, &[("k1", 9), ("k2", 12)], &[]);
        state.withdraw(&sent).unwrap();
        assert_eq!(state.withdrawn().unwrap().keys["k1"], 10);
        assert!(!state.forget_withdrawn(13, 5).unwrap());
        assert_eq!(state.withdrawn_at().unwrap(), 12);
        assert!(state.forget_withdrawn(13, 11).unwrap());
        let left = withdrawn(13, &[("k2", 12)], &[]);
        assert_eq!(state.withdrawn().unwrap(), left);
    });

    // A change that fails leaves nothing
    let store = open();
    let failed = store.changing(&mut |state| {
        state.add(&permit, &listed)?;
        state.withdraw(&withdrawn(10, &[("k1", 10)], &[]))?;
        state.keep_card(&card("p1", 100))?;
        Err("no".into())
    });
    assert_eq!(failed.unwrap_err().to_string(), "no");
    change(&*store, |state| {
        assert_eq!(state.permits().unwrap(), []);
        assert_eq!(state.cards().unwrap(), []);
        assert!(state.files(&permit.root).unwrap().is_empty());
        assert_eq!(state.withdrawn_at().unwrap(), 0);
    });

    // Cards, and an account's value (L-27.5-2, L-27.1-4)
    change(&*open(), |state| {
        for (peer, exp) in [("p1", 100), ("p2", 100), ("p1", 200)] {
            state.keep_card(&card(peer, exp)).unwrap();
        }
        assert_eq!(state.cards().unwrap(), [card("p1", 200), card("p2", 100)]);
        state.drop_card("p1").unwrap();
        assert_eq!(state.cards().unwrap(), [card("p2", 100)]);
        assert_eq!(state.account("lea", "a_1").unwrap(), "a_1");
        assert_eq!(state.account("lea", "a_2").unwrap(), "a_1");
        assert_eq!(state.account("ada", "a_3").unwrap(), "a_3");
        state.forget_account("lea").unwrap();
        assert_eq!(state.account("lea", "a_4").unwrap(), "a_4");
    });
}

#[test]
fn the_store_in_memory() {
    an_offline_store(&|| Arc::new(MemoryOffline::new()));
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use std::path::PathBuf;

    use lantern_protocol::server::{SqliteOffline, StoreSchemaError};

    use super::*;

    struct Folder(PathBuf);
    impl Folder {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let name = format!("lantern-offline-{}-{n}", std::process::id());
            let path = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn file(&self) -> PathBuf {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            self.0.join(format!("{n}.sqlite3"))
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_store_in_a_file() {
        let folder = Folder::new();
        an_offline_store(&|| Arc::new(SqliteOffline::open(folder.file()).unwrap()));
    }

    #[test]
    fn a_file_of_a_newer_version_is_refused() {
        let folder = Folder::new();
        let path = folder.file();
        drop(SqliteOffline::open(&path).unwrap());
        let db = rusqlite::Connection::open(&path).unwrap();
        db.pragma_update(None, "user_version", 99).unwrap();
        drop(db);
        let refused = SqliteOffline::open(&path).unwrap_err();
        assert!(
            refused.downcast_ref::<StoreSchemaError>().is_some(),
            "{refused}"
        );
    }

    #[test]
    // L-27.3-2
    fn what_was_signed_outlives_a_restart() {
        let folder = Folder::new();
        let path = folder.file();
        let open = || Arc::new(SqliteOffline::open(&path).unwrap());
        let mut rig = rig_with(|options| options.offline = Some(OfflineOptions::new(open())));
        let (first, _) = rig.permit("salon", "");
        rig.revoke("salon");
        rig.start(|options| options.offline = Some(OfflineOptions::new(open())));
        let found = rig.withdrawn();
        assert!(found.ends(&first, &zero()));
        rig.start(|options| options.offline = Some(OfflineOptions::new(open())));
        assert_eq!(rig.withdrawn(), found);
    }
}

// The server

/// A library that lost a file.
struct Lacking {
    inner: Arc<MemoryLibrary>,
    lost: Mutex<Option<String>>,
}

impl Library for Lacking {
    fn offers(&self, family: &str) -> bool {
        self.inner.offers(family)
    }

    fn apps(&self) -> Result<Vec<App>, LibraryError> {
        let lost = self.lost.lock().unwrap().clone();
        let mut apps = self.inner.apps()?;
        apps.retain(|a| Some(&a.sha256) != lost.as_ref());
        Ok(apps)
    }

    fn file(&self, id: &str) -> Result<File, LibraryError> {
        self.inner.file(id)
    }

    fn titles(&self, languages: &[String]) -> Result<Vec<Title>, LibraryError> {
        self.inner.titles(languages)
    }

    fn homebrew(&self, languages: &[String]) -> Result<Vec<Homebrew>, LibraryError> {
        self.inner.homebrew(languages)
    }
}

type During = Box<dyn FnOnce() + Send>;

/// Tokens that run something, once, after their list was read.
#[derive(Default)]
struct Paired {
    inner: MemoryTokens,
    during: Mutex<Option<During>>,
}

impl Tokens for Paired {
    fn insert(&self, hash: &str, record: TokenRecord) -> Result<(), StoreError> {
        self.inner.insert(hash, record)
    }
    fn find(&self, hash: &str) -> Result<Option<TokenRecord>, StoreError> {
        self.inner.find(hash)
    }
    fn list(&self) -> Result<Vec<(String, TokenRecord)>, StoreError> {
        let found = self.inner.list();
        let during = self.during.lock().unwrap().take();
        if let Some(during) = during {
            during();
        }
        found
    }
    fn revoke(&self, hash: &str) -> Result<bool, StoreError> {
        self.inner.revoke(hash)
    }
    fn update_device(
        &self,
        id: &str,
        device: Option<&str>,
        app: Option<&ClientApp>,
    ) -> Result<Option<TokenRecord>, StoreError> {
        self.inner.update_device(id, device, app)
    }
    fn used(&self, id: &str, when: i64) -> Result<(), StoreError> {
        self.inner.used(id, when)
    }
}

struct Said {
    status: u16,
    headers: Headers,
    raw: Vec<u8>,
    doc: Value,
}

#[derive(Clone)]
struct Console {
    id: String,
    key: Option<DeviceKey>,
}

/// A server that signs permits: lea with a console and a child's one, noor with
/// one, all bound to a key.
struct Rig {
    server: Arc<Server>,
    clock: Arc<AtomicI64>,
    library: Arc<Lacking>,
    accounts: Arc<MemoryAccounts>,
    tokens: Arc<Paired>,
    consoles: Mutex<BTreeMap<String, Console>>,
    remote: &'static str,
}

fn rig() -> Arc<Rig> {
    Arc::new(rig_with(|_| {}))
}

fn memory() -> OfflineOptions {
    let mut offline = OfflineOptions::new(Arc::new(MemoryOffline::new()));
    offline.settings.peers = true;
    offline
}

fn rig_with(change: impl FnOnce(&mut Options)) -> Rig {
    let library = Arc::new(Lacking {
        inner: Arc::new(demo::library(Arc::new(Counter)).unwrap()),
        lost: Mutex::default(),
    });
    let accounts = Arc::new(MemoryAccounts::new());
    for name in ["lea", "noor"] {
        accounts.insert(AccountInfo::new(name, &["library", "cheats"]));
    }
    let tokens = Arc::new(Paired::default());
    let clock = Arc::new(AtomicI64::new(NOW));
    let mut rig = Rig {
        server: Arc::new(
            Server::new(
                Arc::clone(&library) as _,
                Options::new(demo::UID, "Test shelf", &Counter),
            )
            .unwrap(),
        ),
        clock,
        library,
        accounts,
        tokens,
        consoles: Mutex::default(),
        remote: "192.0.2.7",
    };
    rig.start(change);
    rig.pair("lea", "salon", &["library"], true, |_| {});
    rig.pair("lea", "kid", &["library"], true, |r| {
        r.rating_cap = Some(young());
    });
    rig.pair("noor", "attic", &["library"], true, |_| {});
    rig
}

fn young() -> RatingCap {
    serde_json::from_value(json!({"age": 3})).unwrap()
}

impl Rig {
    fn start(&mut self, change: impl FnOnce(&mut Options)) {
        let accounts = Arc::clone(&self.accounts);
        let mut auth = Auth::new(
            Arc::clone(&accounts) as Arc<dyn Accounts>,
            Arc::clone(&self.tokens) as _,
            Arc::new(Counter),
        );
        auth.admin = Some(accounts);
        let clock = Arc::clone(&self.clock);
        let mut options = Options::new(demo::UID, "Test shelf", &Counter);
        options.auth = Some(auth);
        options.peers = Some(PeersOptions::new(grant_key()));
        options.offline = Some(memory());
        options.clock = Arc::new(move || clock.load(Ordering::SeqCst));
        change(&mut options);
        self.server = Arc::new(Server::new(Arc::clone(&self.library) as _, options).unwrap());
    }

    fn pair(
        &self,
        account: &str,
        device: &str,
        scopes: &[&str],
        bound: bool,
        change: impl FnOnce(&mut TokenRecord),
    ) {
        let scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
        let id = format!("d_{device}");
        let mut record = TokenRecord::new(&id, account, device, scopes, self.now());
        let mut seed = [0; 32];
        Counter.fill(&mut seed);
        let key = bound.then(|| DeviceKey::from_seed(seed));
        record.key = key.as_ref().map(|k| k.public_key().to_vec());
        change(&mut record);
        let hash = token_hash(&Self::token(device));
        self.tokens.insert(&hash, record).unwrap();
        let mut consoles = self.consoles.lock().unwrap();
        consoles.insert(device.to_owned(), Console { id, key });
    }

    fn token(device: &str) -> String {
        format!("et_{device}-0123456789")
    }

    fn revoke(&self, device: &str) {
        let hash = token_hash(&Self::token(device));
        assert!(self.tokens.revoke(&hash).unwrap());
    }

    fn now(&self) -> i64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn pass(&self, seconds: i64) {
        self.clock.fetch_add(seconds, Ordering::SeqCst);
    }

    fn console(&self, device: &str) -> Option<Console> {
        self.consoles.lock().unwrap().get(device).cloned()
    }

    fn call(&self, device: &str, method: &str, path: &str, body: Option<&Value>) -> Said {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let path = if path.starts_with("/.") || path.starts_with(demo::BASE) {
            path.to_owned()
        } else {
            format!("{}/v1{path}", demo::BASE)
        };
        let raw = body.map(|b| b.to_string().into_bytes());
        let mut headers = Headers::new();
        headers.set("Host", "shelf.example.org");
        if raw.is_some() {
            headers.set("Content-Type", "application/json");
        }
        if let Some(console) = self.console(device) {
            let bearer = format!("Bearer {}", Self::token(device));
            headers.set("Authorization", bearer.clone());
            if let Some(key) = &console.key {
                let mark = if query.is_empty() { "" } else { "?" };
                let url = format!("https://shelf.example.org{path}{mark}{query}");
                let mut nonce = [0; 16];
                Counter.fill(&mut nonce);
                let nonce = sha256_hex(&nonce);
                let at = u64::try_from(self.now()).unwrap();
                let signed = key
                    .sign_request(
                        method,
                        &url,
                        Some(&bearer),
                        raw.as_deref().unwrap_or(&[]),
                        at,
                        &nonce,
                    )
                    .unwrap();
                headers.set("Signature-Input", signed.signature_input);
                headers.set("Signature", signed.signature);
                if let Some(digest) = signed.content_digest {
                    headers.set("Content-Digest", digest);
                }
            }
        }
        let reply = self.server.handle(&Request {
            method: method.to_owned(),
            path,
            query: query.to_owned(),
            headers,
            body: raw.unwrap_or_default(),
            secure: true,
            remote: Some(self.remote.parse().unwrap()),
        });
        let (status, headers) = (reply.status, reply.headers.clone());
        let raw = reply.into_bytes().unwrap();
        Said {
            status,
            headers,
            doc: serde_json::from_slice(&raw).unwrap_or(Value::Null),
            raw,
        }
    }

    fn get(&self, device: &str, path: &str) -> Said {
        self.call(device, "GET", path, None)
    }

    /// What a new permit states, and its list, checked as a client does.
    fn permit(&self, device: &str, query: &str) -> (PermitPayload, Vec<String>) {
        let said = self.get(device, &format!("{OFFLINE}{query}"));
        assert_eq!(said.status, 200, "{}", said.doc);
        assert_eq!(said.headers.get("Cache-Control"), Some("no-store")); // L-27.1-6
        let url = format!("{}{query}", said.doc["files"]["url"].as_str().unwrap());
        let listed = self.get(device, &url);
        assert_eq!(listed.status, 200, "{}", listed.doc);
        assert_eq!(
            listed.headers.get("Cache-Control"),
            Some("private, max-age=31536000, immutable")
        );
        let files: Vec<String> = serde_json::from_value(listed.doc["files"].clone()).unwrap();
        let key = self.console(device).unwrap().key.unwrap();
        let grants = grant_key();
        let terms = PermitTerms {
            uid: demo::UID,
            key: grants.public_key(),
            device_key: key.public_key(),
            lifetime: self.server.offline_settings().lifetime,
            now: self.now(),
        };
        let text = said.doc["permit"].as_str().unwrap();
        (check_permit(text, &files, &terms).unwrap(), files)
    }

    fn withdrawn(&self) -> Withdrawn {
        let said = self.get("attic", "/offline/withdrawn");
        let found = read_withdrawn(&said.raw, demo::UID, grant_key().public_key());
        found.unwrap_or_else(|| panic!("not signed: {} {}", said.status, said.doc))
    }

    fn status(&self, device: &str, path: &str) -> u16 {
        self.get(device, path).status
    }
}

#[test]
// L-27-1, L-27.1-2
fn who_has_a_permit() {
    let rig = rig();
    rig.pair("lea", "phone", &["library"], false, |_| {});
    rig.pair("lea", "codes", &["cheats"], true, |_| {});
    let hello = rig.get("salon", HELLO).doc;
    assert_eq!(hello["features"]["offline"], 1);
    assert_eq!(
        hello["offline"],
        json!({"lifetime": 7 * DAY, "peers": true})
    );
    for who in ["phone", "codes"] {
        let hello = rig.get(who, HELLO).doc;
        assert_eq!(hello["features"]["offline"], 0, "{who}");
        assert!(hello.get("offline").is_none());
        for path in [OFFLINE, "/offline/withdrawn"] {
            assert_eq!(rig.get(who, path).doc["code"], "forbidden", "{who}");
        }
    }
    assert_eq!(rig.get("", OFFLINE).doc["code"], "unauthorized");
    let off = OfflineSettings {
        off: true,
        ..OfflineSettings::default()
    };
    rig.server.set_offline(off).unwrap();
    assert_eq!(rig.get("salon", HELLO).doc["features"]["offline"], 0);
    assert_eq!(rig.status("salon", OFFLINE), 404);
    let lasting = |lifetime| OfflineSettings {
        lifetime,
        ..OfflineSettings::default()
    };
    assert!(rig.server.set_offline(lasting(60)).is_err());

    let library = || Arc::clone(&rig.library) as Arc<dyn Library>;
    let auth = || {
        Auth::new(
            Arc::clone(&rig.accounts) as _,
            Arc::clone(&rig.tokens) as _,
            Arc::new(Counter),
        )
    };
    let peers = || Some(PeersOptions::new(grant_key()));
    for (what, auth, peers, lifetime) in [
        ("no accounts", None, peers(), 7 * DAY),
        ("no grant key", Some(auth()), None, 7 * DAY),
        ("too long", Some(auth()), peers(), 31 * DAY),
    ] {
        let mut options = Options::new(demo::UID, "Test shelf", &Counter);
        let mut offline = memory();
        offline.settings = lasting(lifetime);
        (options.auth, options.peers, options.offline) = (auth, peers, Some(offline));
        let refused = Server::new(library(), options);
        assert!(matches!(refused, Err(Error::Document { .. })), "{what}");
    }
    let plain = Options::new(demo::UID, "Test shelf", &Counter);
    let plain = Server::new(library(), plain).unwrap();
    assert!(plain.offline_settings().off && plain.set_offline(lasting(DAY)).is_err());
}

#[test]
// L-27.1-1, L-27.1-4, L-27.1-7, L-27.2-1
fn only_what_the_device_may_read() {
    let rig = rig();
    let (whole, all) = rig.permit("salon", "");
    let (capped, some) = rig.permit("kid", "");
    assert!(some.len() < all.len() && some.iter().all(|f| all.contains(f)));
    for sha in &all {
        let want = if some.contains(sha) { 200 } else { 404 };
        assert_eq!(rig.status("kid", &format!("/grants/sha256/{sha}")), want);
    }
    assert!(rig.permit("salon", "?platform=switch").1.len() < all.len());
    let list = |root: &str| format!("/offline/files/{root}");
    assert_eq!(rig.status("kid", &list(&whole.root)), 404);
    for root in [zero(), "x".to_owned()] {
        assert_eq!(rig.status("salon", &list(&root)), 404);
    }
    let (other, _) = rig.permit("attic", "");
    assert!(whole.account == capped.account && whole.account != other.account);
    assert!(is_permit_account(&whole.account) && !whole.account.contains("lea"));
    assert_eq!(whole.exp - whole.iat, 7 * DAY);
}

#[test]
// L-27.3-1, L-27.3-2, L-27.3-4
fn a_device_revoked() {
    let rig = rig();
    let (first, _) = rig.permit("salon", "");
    let (kid, _) = rig.permit("kid", "");
    let before = rig.withdrawn();
    assert!(before.keys.is_empty() && before.files.is_empty());
    let key = rig.console("salon").unwrap().key.unwrap();
    rig.revoke("salon");
    let now = rig.withdrawn();
    assert_eq!(now.keys, times(&[(&keyid(key.public_key()), rig.now())]));
    assert!(now.files.is_empty() && now.iat > before.iat);
    assert!(now.ends(&first, &zero()) && !now.ends(&kid, &zero()));
    assert_eq!(rig.withdrawn(), now);
    rig.pass(29 * DAY);
    assert_eq!(rig.withdrawn().keys.len(), 1);
    rig.pass(2 * DAY);
    assert!(rig.withdrawn().keys.is_empty());
}

#[test]
// L-27.3-1, L-27.3-3
fn a_right_taken_from_an_account() {
    for how in ["frozen", "deleted", "scope", "cap"] {
        let rig = rig();
        let (first, _) = rig.permit("salon", "");
        let (attic, _) = rig.permit("attic", "");
        let mut lea = AccountInfo::new("lea", &["library", "cheats"]);
        match how {
            "frozen" => assert!(rig.accounts.set_frozen("lea", true)),
            "deleted" => rig.server.delete_account("lea").unwrap(),
            "scope" => rig.accounts.insert(AccountInfo::new("lea", &["cheats"])),
            _ => {
                lea.rating_cap = Some(young());
                rig.accounts.insert(lea);
            }
        }
        let found = rig.withdrawn();
        assert!(found.ends(&first, &zero()), "{how}: {found:?}");
        assert!(!found.ends(&attic, &zero()), "{how}: {found:?}");
        if how == "cap" {
            let (again, _) = rig.permit("salon", "");
            assert!(!found.ends(&again, &zero()) && again.count < first.count);
        }
        if how == "deleted" {
            rig.accounts.insert(AccountInfo::new("lea", &["library"]));
            rig.pair("lea", "new", &["library"], true, |_| {});
            // Another account of the same name has another value
            assert_ne!(rig.permit("new", "").0.account, first.account);
        }
    }
}

#[test]
// L-27.3-1, L-27.3-2, L-27.3-3
fn a_file_that_leaves_and_comes_back() {
    type Away = Result<Vec<String>, LibraryError>;
    let away: Arc<Mutex<Box<dyn Fn() -> Away + Send>>> =
        Arc::new(Mutex::new(Box::new(|| Ok(Vec::new()))));
    let says = Arc::clone(&away);
    let rig = rig_with(|options| {
        let mut offline = memory();
        offline.away = Some(Arc::new(move || says.lock().unwrap()()));
        options.offline = Some(offline);
    });
    let (first, files) = rig.permit("salon", "");
    let gone = rig.library.apps().unwrap()[0].sha256.clone();
    *rig.library.lost.lock().unwrap() = Some(gone.clone());
    let unplugged = gone.clone();
    *away.lock().unwrap() = Box::new(move || Ok(vec![unplugged.clone()]));
    assert!(rig.withdrawn().files.is_empty()); // nothing is withdrawn for that
    *away.lock().unwrap() =
        Box::new(|| Err(Problem::unavailable("The library is being read.", 30).into()));
    let unknown = rig.get("salon", OFFLINE);
    assert_eq!(
        (unknown.status, unknown.headers.get("Retry-After")),
        (503, Some("30"))
    );
    *away.lock().unwrap() = Box::new(|| Ok(Vec::new()));
    let found = rig.withdrawn();
    assert_eq!(found.files, times(&[(&gone, rig.now())]));
    assert!(found.keys.is_empty());
    let kept = files.iter().find(|f| **f != gone).unwrap();
    assert!(found.ends(&first, &gone) && !found.ends(&first, kept));
    *rig.library.lost.lock().unwrap() = None;
    let (later, _) = rig.permit("salon", "");
    assert_eq!(later.root, first.root);
    assert!(!rig.withdrawn().ends(&later, &gone));
}

#[test]
// L-27.3-1: a shorter lifetime forgets no permit, and a device keeps one for each platform
fn the_permits_followed() {
    let store = Arc::new(MemoryOffline::new());
    let kept = Arc::clone(&store);
    let rig = rig_with(|options| {
        let mut offline = OfflineOptions::new(kept);
        offline.settings.lifetime = 30 * DAY;
        options.offline = Some(offline);
    });
    let (long, _) = rig.permit("salon", "");
    let hour = OfflineSettings {
        lifetime: 3600,
        ..OfflineSettings::default()
    };
    rig.server.set_offline(hour).unwrap();
    assert!(rig.permit("salon", "").0.exp < long.exp);
    change(&*store, |state| {
        let kept = state.permits().unwrap();
        assert!(kept.len() == 1 && kept[0].exp == long.exp, "{kept:?}");
    });
    let root = |platform| rig.permit("salon", platform).0.root;
    let roots = [root("?platform=switch"), root("?platform=android")];
    assert_ne!(roots[0], roots[1]);
    for root in roots {
        assert_eq!(rig.status("salon", &format!("/offline/files/{root}")), 200);
    }
}

#[test]
// A device paired while another asks keeps its permit: the list just read does not have it
fn a_device_paired_meanwhile() {
    let rig = rig();
    rig.permit("salon", "");
    let found: Arc<Mutex<Option<PermitPayload>>> = Arc::default();
    let (other, kept) = (Arc::clone(&rig), Arc::clone(&found));
    *rig.tokens.during.lock().unwrap() = Some(Box::new(move || {
        other.pair("noor", "new", &["library"], true, |_| {});
        *kept.lock().unwrap() = Some(other.permit("new", "").0);
    }));
    for _ in 0..2 {
        let withdrawn = rig.withdrawn();
        let permit = found.lock().unwrap().clone().unwrap();
        assert!(!withdrawn.ends(&permit, &zero()));
    }
}

#[test]
// L-27.5-1, L-27.5-2, L-27.5-3, L-27.5-4
fn a_console_asks_for_its_card() {
    let rig = rig();
    let path = "/offline/card";
    let body = json!({"schema": 1, "peer": PEER, "spki": certificate()});
    let put = |who: &str, body: &Value| rig.call(who, "PUT", path, Some(body));
    let grants = grant_key();
    let key = grants.public_key();
    for _ in 0..2 {
        let said = put("salon", &body);
        assert_eq!(said.headers.get("Cache-Control"), Some("no-store"));
        let card = said.doc["card"].as_str().unwrap();
        let vouched = |at| vouched_for(card, demo::UID, key, Some(PEER), Some(&certificate()), at);
        assert!(vouched(rig.now()) && !vouched(rig.now() + 8 * DAY));
    }
    let stolen = put("attic", &body);
    assert_eq!(stolen.status, 409);
    let told = stolen.doc.to_string();
    assert!(!told.contains("lea") && !told.contains("salon"));
    for (name, value) in [
        ("peer", json!("me")),
        ("spki", json!("77AB")),
        ("spki", json!(certificate().to_uppercase())),
        ("peer", Value::Null),
    ] {
        let mut wrong = body.clone();
        wrong[name] = value;
        assert_eq!(put("salon", &wrong).status, 400);
    }
    for who in ["attic", "salon", "salon"] {
        // The first drops nothing of another's
        assert_eq!(rig.call(who, "DELETE", path, None).status, 204);
        if who == "attic" {
            assert_eq!(put("attic", &body).status, 409);
        }
    }
    assert_eq!(put("attic", &body).status, 200);
    rig.server.set_offline(OfflineSettings::default()).unwrap();
    assert_eq!(put("attic", &body).status, 403);
}

#[test]
// L-27.1-5, L-19.7-4
fn the_mirrors_named() {
    let asked: Arc<Mutex<Vec<OfflineQuery>>> = Arc::default();
    let fails = Arc::new(AtomicBool::new(false));
    let (seen, no) = (Arc::clone(&asked), Arc::clone(&fails));
    let mut rig = rig_with(|options| {
        let mut offline = memory();
        offline.mirrors = Some(Arc::new(move |query| {
            seen.lock().unwrap().push(query.clone());
            if no.load(Ordering::SeqCst) {
                return Err("no list today".to_owned());
            }
            let mirror = |url: &str, spki: Option<&str>| {
                let mut mirror = OfflineMirror::default();
                mirror.url = url.to_owned();
                mirror.spki = spki.map(str::to_owned);
                mirror
            };
            Ok(vec![
                mirror("http://192.0.2.4/lantern", None),
                mirror("https://north.example.org/lantern", Some(&certificate())),
                mirror("https://south.example.org/lantern", Some("nope")),
                mirror("https://192.168.1.9/lantern", None),
            ])
        }));
        options.offline = Some(offline);
    });
    let north = json!({"url": "https://north.example.org/lantern", "spki": certificate()});
    let said = rig.get("salon", "/offline?platform=switch").doc;
    assert_eq!(said["mirrors"], json!([north]));
    {
        let asked = asked.lock().unwrap();
        assert_eq!(asked[0].platform.as_deref(), Some("switch"));
        assert_eq!(asked[0].address, "192.0.2.7".parse().ok());
        assert_eq!(asked[0].account, "lea");
        assert_eq!(asked[0].device_id, rig.console("salon").unwrap().id);
    }
    rig.remote = "192.168.1.20";
    let near = json!({"url": "https://192.168.1.9/lantern"});
    let said = rig.get("salon", OFFLINE).doc;
    assert_eq!(said["mirrors"], json!([north, near]));
    fails.store(true, Ordering::SeqCst);
    let said = rig.get("salon", OFFLINE).doc;
    assert!(said.get("mirrors").is_none() && said["permit"].is_string());
}

// Its holders

struct Vectors(Value);

impl Vectors {
    fn read() -> Self {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/vectors/offline.json");
        Self(serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap())
    }

    fn list(&self, name: &str) -> &[Value] {
        let list = self.0[name].as_array().unwrap();
        assert!(!list.is_empty(), "{name}");
        list
    }

    fn time(&self) -> i64 {
        self.0["time"].as_i64().unwrap()
    }

    /// Options at the vectors' time, for the certificate `case` gives.
    fn options(&self, case: &Value, ask: HolderAsk) -> HolderOptions {
        let key = from_base64(self.0["key"]["public_key"].as_str().unwrap()).unwrap();
        let mut options = HolderOptions::new(self.0["uid"].as_str().unwrap(), &key, ask);
        options.spki = case["holder_spki"].as_str().map(str::to_owned);
        let time = self.time();
        options.now = Some(Arc::new(move || time));
        options
    }
}

fn answer(document: &Value, date: Option<i64>) -> WithdrawnAnswer {
    WithdrawnAnswer {
        status: Some(200),
        document: document.to_string().into_bytes(),
        date,
    }
}

/// The request `case` states, from this device.
fn asked(case: &Value, headers: &Value) -> Request {
    let uri = url::Url::parse(case["uri"].as_str().unwrap()).unwrap();
    let mut sent = Headers::new();
    let port = uri.port().map(|p| format!(":{p}")).unwrap_or_default();
    sent.set("Host", format!("{}{port}", uri.host_str().unwrap()));
    for (name, value) in headers.as_object().into_iter().flatten() {
        sent.set(name, value.as_str().unwrap());
    }
    Request {
        method: case["method"].as_str().unwrap_or("GET").to_owned(),
        path: uri.path().to_owned(),
        query: uri.query().unwrap_or("").to_owned(),
        headers: sent,
        body: Vec::new(),
        secure: uri.scheme() == "https",
        remote: Some("127.0.0.1".parse().unwrap()),
    }
}

#[test]
// L-27.4-1, L-27.4-2, L-27.4-3, L-27.4-4, L-27.4-9, L-27.4-11, L-27.5-6
fn what_a_holder_serves() {
    let v = Vectors::read();
    for case in v.list("requests") {
        let said = answer(&case["withdrawn"], case["server_time"].as_i64());
        let mut options = v.options(case, Arc::new(move || said.clone()));
        options.account = case["account"].as_str().map(str::to_owned);
        options.hosts = serde_json::from_value(case["holder_names"].clone()).unwrap_or_default();
        let holder = Holder::new(options).unwrap();
        let sha = case["sha256"].as_str().unwrap();
        let ask = || holder.why_not(&asked(case, &case["headers"]), sha);
        let why = ask();
        assert_eq!(why.is_none(), case["serves"], "{}: {why:?}", case["name"]);
        assert!(ask().is_some(), "{}: the same nonce twice", case["name"]);
    }
}

#[test]
// L-27.4-5, L-27.4-6, L-27.4-7
fn how_a_holder_asks_its_server() {
    let v = Vectors::read();
    for (case, restarts) in v
        .list("visits")
        .iter()
        .flat_map(|c| [(c, false), (c, true)])
    {
        let after = Arc::new(AtomicI64::new(0));
        let said: Arc<Mutex<WithdrawnAnswer>> = Arc::default();
        let kept: Arc<Mutex<Option<String>>> = Arc::default();
        let time = v.time();
        let start = || {
            let answers = Arc::clone(&said);
            let mut options = v.options(case, Arc::new(move || answers.lock().unwrap().clone()));
            let state = kept.lock().unwrap().clone();
            options.kept = state.map(|s| serde_json::from_str::<HolderState>(&s).unwrap());
            let keeps = Arc::clone(&kept);
            options.save = Some(Arc::new(move |state| {
                *keeps.lock().unwrap() = Some(serde_json::to_string(state).unwrap());
                Ok(())
            }));
            let (clock, elapsed) = (Arc::clone(&after), Arc::clone(&after));
            options.now = Some(Arc::new(move || time + clock.load(Ordering::SeqCst)));
            options.elapsed = Some(Arc::new(move || {
                Duration::from_secs(elapsed.load(Ordering::SeqCst).unsigned_abs())
            }));
            Holder::new(options).unwrap()
        };
        let mut holder = start();
        for step in case["steps"].as_array().unwrap() {
            let at = step["after"].as_i64().unwrap();
            after.store(at, Ordering::SeqCst);
            let mut answered = answer(&step["withdrawn"], Some(time + at));
            answered.status = step["status"].as_u64().map(|s| u16::try_from(s).unwrap());
            *said.lock().unwrap() = answered;
            if restarts && at > 0 && at % 60 == 0 {
                holder = start();
            }
            let sha = case["sha256"].as_str().unwrap();
            let why = holder.why_not(&asked(case, &step["headers"]), sha);
            let name = &case["name"];
            assert_eq!(
                why.is_none(),
                step["serves"],
                "{name}, {at} s, {restarts}: {why:?}"
            );
        }
    }
}

#[test]
// L-27.5-10
fn a_holder_keeps_its_card() {
    let v = Vectors::read();
    let said = answer(&v.list("requests")[0]["withdrawn"], None);
    let said = Arc::new(Mutex::new(said));
    let kept: Arc<Mutex<Option<String>>> = Arc::default();
    let start = || {
        let answers = Arc::clone(&said);
        let ask: HolderAsk = Arc::new(move || answers.lock().unwrap().clone());
        let mut options = v.options(&json!({}), ask);
        let state = kept.lock().unwrap().clone();
        options.kept = state.map(|s| serde_json::from_str::<HolderState>(&s).unwrap());
        let keeps = Arc::clone(&kept);
        options.save = Some(Arc::new(move |state| {
            *keeps.lock().unwrap() = Some(serde_json::to_string(state).unwrap());
            Ok(())
        }));
        Holder::new(options).unwrap()
    };
    let mut holder = start();
    assert!(holder.follow());
    assert_eq!(holder.card(), None);
    assert!(!kept.lock().unwrap().as_ref().unwrap().contains("card"));
    holder = start();
    holder.set_card(Some("a.card".to_owned()));
    assert_eq!(holder.keep().card.as_deref(), Some("a.card"));
    assert!(holder.follow());
    *said.lock().unwrap() = WithdrawnAnswer::default();
    // Started again twice, its server away
    for _ in 0..2 {
        holder = start();
        assert_eq!(holder.card().as_deref(), Some("a.card"));
        assert!(holder.follow());
    }
    holder = start();
    holder.set_card(None);
    assert!(holder.follow());
    assert_eq!(start().card(), None);
}

#[test]
// L-27.4-3, L-27.4-8, L-27.4-9
fn every_refusal_is_the_same() {
    let v = Vectors::read();
    let served = &v.list("requests")[0];
    let late = v.time() + 1000;
    let said = answer(&served["withdrawn"], Some(late));
    let mut options = v.options(served, Arc::new(move || said.clone()));
    options.hosts = vec!["north.example.org".to_owned()];
    let holder = Holder::new(options).unwrap();
    let sha = served["sha256"].as_str().unwrap();
    let mut bodies = HashSet::new();
    let none = json!({});
    for (from, headers, why) in [
        ("192.0.2.7", &served["headers"], Why::Plain),
        ("127.0.0.1", &none, Why::Permit),
        // Signed long ago, by the server's time
        ("127.0.0.1", &served["headers"], Why::Signature),
    ] {
        let mut request = asked(served, headers);
        request.secure = false;
        request.remote = Some(from.parse().unwrap());
        assert_eq!(holder.why_not(&request, sha), Some(why));
        let refused = holder.admit(&request, sha).unwrap_err();
        assert_eq!(refused.status, 403);
        assert_eq!(refused.headers.get("WWW-Authenticate"), None);
        if from == "127.0.0.1" {
            assert_eq!(holder.now(), late);
            assert_eq!(refused.headers.get("Date"), Some(holder.date().as_str()));
        }
        bodies.insert(refused.into_bytes().unwrap());
    }
    assert_eq!(bodies.len(), 1);
}

#[test]
// L-27.4-11
fn a_holder_behind_a_proxy_of_its_device() {
    let v = Vectors::read();
    let served = &v.list("requests")[0];
    let said = answer(&served["withdrawn"], None);
    let mut options = v.options(served, Arc::new(move || said.clone()));
    options.spki = None;
    options.hosts = vec!["North.example.org".to_owned()];
    let holder = Holder::new(options).unwrap();
    let mut request = asked(served, &served["headers"]);
    request.secure = false;
    let sha = served["sha256"].as_str().unwrap();
    assert!(holder.admit(&request, sha).is_ok());
}

#[test]
// L-27.4-5
fn a_holder_that_watches_asks_by_itself() {
    let v = Vectors::read();
    let said = answer(&v.list("requests")[0]["withdrawn"], None);
    let (tell, told) = channel();
    let tell = Mutex::new(tell);
    let ask: HolderAsk = Arc::new(move || {
        tell.lock().unwrap().send(()).unwrap();
        said.clone()
    });
    let holder = Holder::new(v.options(&json!({}), Arc::clone(&ask))).unwrap();
    holder.watch();
    told.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(holder.follow());
    drop(holder);
    // An asking that breaks serves nobody, and holds nobody
    let broken = Holder::new(v.options(&json!({}), Arc::new(|| panic!("no")))).unwrap();
    assert!(!broken.follow());
}

type Change = fn(&mut HolderOptions);

#[test]
fn a_holder_is_told_whom_it_serves() {
    let v = Vectors::read();
    let ask: HolderAsk = Arc::new(WithdrawnAnswer::default);
    let good = v.options(&json!({}), ask);
    let wrong: [Change; 4] = [
        |o| o.uid = "me".to_owned(),
        |o| o.key = vec![1],
        |o| o.account = Some("a".to_owned()),
        |o| o.spki = Some("77AB".to_owned()),
    ];
    for change in wrong {
        let mut options = good.clone();
        change(&mut options);
        assert!(Holder::new(options).is_err());
    }
}
