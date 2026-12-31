//! The server's side of saves between consoles (SPEC.md § 9.6), without a
//! network.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::assigning_clones,
    clippy::unnecessary_wraps
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::demo;
use lantern_protocol::bytes::to_base64;
use lantern_protocol::client::Entropy;
use lantern_protocol::digest::{content_digest, sha256_hex};
use lantern_protocol::generated::models::Save;
use lantern_protocol::server::{
    AccountInfo, Auth, File, FileSaves, MemoryAccounts, MemorySaves, MemoryTokens, Options,
    Request, SaveOptions, SaveStore, Server, StoreError, TokenRecord, Tokens, UploadSession,
    token_hash,
};
use lantern_protocol::transport::Headers;
use serde_json::{Value, json};

const GAME: &str = "0100ABCD00010000";
const SCOPES: &[&str] = &["library", "account", "saves"];
const NOW: i64 = 1_797_967_800;

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .to_le_bytes();
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n[i % 8];
        }
    }
}

/// An application's own store, that knows nothing of lineage.
struct Plain(MemorySaves);

impl SaveStore for Plain {
    fn saves(&self, user: &str) -> Result<Vec<Save>, StoreError> {
        self.0.saves(user)
    }
    fn archive(&self, user: &str, save_id: &str) -> Result<Option<File>, StoreError> {
        self.0.archive(user, save_id)
    }
    fn keep(&self, user: &str, save: Save, data: Vec<u8>) -> Result<(), StoreError> {
        self.0.keep(user, save, data)
    }
    fn drop_save(&self, user: &str, save_id: &str) -> Result<bool, StoreError> {
        self.0.drop_save(user, save_id)
    }
    fn open_upload(&self, session: UploadSession) -> Result<(), StoreError> {
        self.0.open_upload(session)
    }
    fn upload(&self, id: &str) -> Result<Option<UploadSession>, StoreError> {
        self.0.upload(id)
    }
    fn uploads(&self) -> Result<Vec<UploadSession>, StoreError> {
        self.0.uploads()
    }
    fn append(&self, id: &str, data: &[u8]) -> Result<u64, StoreError> {
        self.0.append(id, data)
    }
    fn upload_digest(&self, id: &str) -> Result<(String, Vec<u8>), StoreError> {
        self.0.upload_digest(id)
    }
    fn keep_upload(&self, id: &str, save: Save) -> Result<(), StoreError> {
        self.0.keep_upload(id, save)
    }
    fn abandon(&self, id: &str) -> Result<(), StoreError> {
        self.0.abandon(id)
    }
    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.0.forget(user)
    }
}

/// A server with one account and two paired consoles, `one` and `two`.
fn server(store: Arc<dyn SaveStore>, tune: impl FnOnce(&mut SaveOptions)) -> Server {
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("lea", SCOPES));
    let tokens = Arc::new(MemoryTokens::new());
    for name in ["one", "two"] {
        let scopes = SCOPES.iter().map(|s| (*s).to_owned()).collect();
        let record = TokenRecord::new(&format!("d_{name}"), "lea", name, scopes, NOW);
        tokens.insert(&token_hash(&token_of(name)), record).unwrap();
    }
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.auth = Some(Auth::new(accounts, tokens, Arc::new(Counter)));
    let mut saves = SaveOptions::new(store);
    tune(&mut saves);
    options.saves = Some(saves);
    options.clock = Arc::new(|| NOW);
    let library = demo::library(Arc::new(Counter)).unwrap();
    Server::new(Arc::new(library), options).unwrap()
}

fn token_of(name: &str) -> String {
    format!("fictional-token-of-{name}-0123456789abcdef")
}

fn call(
    server: &Server,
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
    set.set("Lantern-Platform", "switch");
    for (name, value) in headers {
        set.set(name, *value);
    }
    let reply = server.handle(&Request {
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

const ZIP: &[u8] = b"PK\x05\x06 an archive";

fn post_data(server: &Server, who: &str, data: &[u8], more: &[(&str, &str)]) -> (u16, Value) {
    let digest = content_digest(data);
    let mut headers = vec![
        ("Content-Type", "application/zip"),
        ("Content-Digest", digest.as_str()),
    ];
    headers.extend_from_slice(more);
    call(
        server,
        who,
        "POST",
        &format!("/saves/{GAME}"),
        &headers,
        data,
    )
}

/// The id of a backup of `who`, with these parents (`Some("")` sent as `none`).
#[track_caller]
fn kept(server: &Server, who: &str, parents: Option<&str>) -> String {
    let headers: Vec<(&str, &str)> = parents
        .map(|p| {
            (
                "Lantern-Save-Parents",
                if p.is_empty() { "none" } else { p },
            )
        })
        .into_iter()
        .collect();
    let (status, doc) = post_data(server, who, ZIP, &headers);
    assert_eq!(status, 201, "{doc}");
    doc["save_id"].as_str().unwrap().to_owned()
}

fn listed(server: &Server) -> Vec<Value> {
    let (status, doc) = call(server, "one", "GET", "/saves", &[], b"");
    assert_eq!(status, 200);
    doc["saves"].as_array().unwrap().clone()
}

fn ids(server: &Server) -> Vec<String> {
    let mut ids: Vec<String> = listed(server)
        .iter()
        .map(|s| s["save_id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

fn sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

fn open_upload(server: &Server, data: &[u8], more: &Value) -> (u16, Value) {
    let mut doc = json!({"schema": 1, "size": data.len(), "sha256": sha256_hex(data)});
    for (name, value) in more.as_object().unwrap() {
        doc[name] = value.clone();
    }
    call(
        server,
        "one",
        "POST",
        &format!("/saves/{GAME}/uploads"),
        &[("Content-Type", "application/json")],
        &serde_json::to_vec(&doc).unwrap(),
    )
}

fn patch(server: &Server, upload: &str, data: &[u8]) -> (u16, Value) {
    let path = upload.split("/v1").nth(1).unwrap();
    call(
        server,
        "one",
        "PATCH",
        path,
        &[
            ("Content-Type", "application/offset+octet-stream"),
            ("Upload-Offset", "0"),
        ],
        data,
    )
}

/// An encrypted backup's first bytes and a sealed block's, as far as a server reads.
fn encrypted() -> (Vec<u8>, String) {
    let id = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71];
    let mut data = b"LTNE2E01".to_vec();
    data.extend(id);
    data.resize(120, 1);
    let mut block = b"LTNSEAL1".to_vec();
    block.extend(id);
    block.resize(104, 2);
    (data, to_base64(&block))
}

const ENCRYPTION: &str = "lantern-save-e2e-1; key_id=0a1b2c3d4e5f6071";

#[test]
fn parents_and_sealed_are_checked_kept_and_given_back() {
    let server = server(Arc::new(MemorySaves::new()), |_| {});
    let (_, hello) = call(&server, "one", "GET", "", &[], b"");
    assert_eq!(hello["limits"]["save_lineage"], true);
    assert_eq!(hello["limits"]["saves_total_size"], 2_147_483_648_u64);
    let first = kept(&server, "one", Some(""));
    let second = kept(&server, "one", Some(&format!("{first}, s_gone")));
    let third = kept(&server, "one", None);
    let of = |id: &str| {
        listed(&server)
            .into_iter()
            .find(|s| s["save_id"] == id)
            .unwrap()
    };
    assert_eq!(of(&first)["parents"], json!([]));
    assert_eq!(of(&second)["parents"], json!([first, "s_gone"]));
    assert!(of(&third).get("parents").is_none());
    assert!(of(&first).get("device_id").is_none());

    let (data, sealed) = encrypted();
    let both = [
        ("Lantern-Save-Encryption", ENCRYPTION),
        ("Lantern-Save-Sealed", sealed.as_str()),
    ];
    let (status, doc) = post_data(&server, "one", &data, &both);
    assert_eq!((status, &doc["sealed"]), (201, &json!(sealed)), "{doc}");

    let before = ids(&server);
    for parents in ["", "a b", "s1,s1", "1,2,3,4,5,6,7,8,9"] {
        let (status, _) = post_data(&server, "one", ZIP, &[("Lantern-Save-Parents", parents)]);
        assert_eq!(status, 400, "{parents}");
    }
    let long = "A".repeat(1540);
    let other = to_base64(&[0u8; 104]);
    let short = to_base64(&from_prefix(&sealed, 103));
    for bad in [long.as_str(), other.as_str(), short.as_str(), "not base64"] {
        let headers = [
            ("Lantern-Save-Encryption", ENCRYPTION),
            ("Lantern-Save-Sealed", bad),
        ];
        assert_eq!(post_data(&server, "one", &data, &headers).0, 400, "{bad}");
    }
    let in_clear = [("Lantern-Save-Sealed", sealed.as_str())];
    assert_eq!(post_data(&server, "one", ZIP, &in_clear).0, 400);
    let nine: Vec<String> = (0..9).map(|i| format!("s{i}")).collect();
    for more in [
        json!({"parents": nine}),
        json!({"parents": ["s1", "s1"]}),
        json!({"sealed": sealed}),
    ] {
        assert_eq!(open_upload(&server, ZIP, &more).0, 400, "{more}");
    }
    assert_eq!(ids(&server), before);

    // By an upload, the same.
    let (status, doc) = open_upload(&server, ZIP, &json!({"parents": [first]}));
    assert_eq!(status, 201, "{doc}");
    let (status, save) = patch(&server, doc["upload"].as_str().unwrap(), ZIP);
    assert_eq!((status, &save["parents"]), (201, &json!([first])), "{save}");
}

fn from_prefix(base64: &str, length: usize) -> Vec<u8> {
    let mut raw = lantern_protocol::bytes::from_base64(base64).unwrap();
    raw.truncate(length);
    raw
}

fn heads_and_newest(store: Arc<dyn SaveStore>) {
    let server = server(store, |s| s.limits.kept = 2);
    let base = kept(&server, "one", Some(""));
    let fork = kept(&server, "one", Some(&base));
    let silent = kept(&server, "one", None);
    let other = kept(&server, "two", None); // the other console's newest, no head
    let mut tip = base;
    for _ in 0..3 {
        tip = kept(&server, "one", Some(&tip));
    }
    assert_eq!(ids(&server), sorted(vec![fork, other, tip]));
    assert!(!ids(&server).contains(&silent));
}

#[test]
fn a_head_and_each_device_s_newest_are_never_dropped() {
    heads_and_newest(Arc::new(MemorySaves::new()));
    let folder = std::env::temp_dir().join(format!("lantern-lineage-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    heads_and_newest(Arc::new(FileSaves::open(&folder).unwrap()));
    // Another process over the same folder knows the senders still.
    let again = FileSaves::open(&folder).unwrap();
    let mut senders: Vec<String> = again.senders("lea").unwrap().into_values().collect();
    senders.sort();
    assert_eq!(senders, ["d_one", "d_one", "d_two"]);
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn a_full_account_gets_413_and_loses_nothing() {
    let server = server(Arc::new(MemorySaves::new()), |s| {
        s.limits.body = 64;
        s.limits.chunk = 64;
        s.limits.size = 64;
        s.limits.total = 2 * ZIP.len() as u64;
    });
    let (_, hello) = call(&server, "one", "GET", "", &[], b"");
    assert_eq!(
        hello["limits"]["saves_total_size"], 64,
        "never below save_size"
    );
    let data = [b"PK\x05\x06".as_slice(), &[0; 28]].concat();
    // Opened while there was room.
    let (status, late) = open_upload(&server, &data, &json!({}));
    assert_eq!(status, 201, "{late}");
    for _ in 0..2 {
        assert_eq!(post_data(&server, "one", &data, &[]).0, 201);
    }
    let before = ids(&server);
    let (status, problem) = post_data(&server, "one", &data, &[]);
    assert_eq!((status, &problem["code"]), (413, &json!("too_large")));
    assert_eq!(open_upload(&server, &data, &json!({})).0, 413);
    let upload = late["upload"].as_str().unwrap();
    assert_eq!(patch(&server, upload, &data).0, 413);
    assert_eq!(
        patch(&server, upload, &data).0,
        404,
        "nothing of it is kept"
    );
    assert_eq!(ids(&server), before);
}

#[test]
fn what_the_limit_per_title_drops_makes_the_room() {
    let server = server(Arc::new(MemorySaves::new()), |s| {
        s.limits.body = 32;
        s.limits.chunk = 32;
        s.limits.size = 32;
        s.limits.kept = 2;
        s.limits.total = 32;
    });
    for _ in 0..4 {
        assert_eq!(post_data(&server, "one", ZIP, &[]).0, 201);
    }
    assert_eq!(listed(&server).len(), 2);
}

#[test]
fn a_store_without_lineage_keeps_working() {
    let server = server(Arc::new(Plain(MemorySaves::new())), |s| s.limits.kept = 2);
    let (_, hello) = call(&server, "one", "GET", "", &[], b"");
    assert!(hello["limits"].get("save_lineage").is_none());
    assert_eq!(hello["limits"]["saves_total_size"], 2_147_483_648_u64);
    let first = kept(&server, "one", Some(""));
    let second = kept(&server, "one", Some(&first));
    let third = kept(&server, "one", Some(&first));
    assert_eq!(ids(&server), sorted(vec![second, third]));
    assert!(listed(&server).iter().all(|s| s.get("parents").is_none()));
}
