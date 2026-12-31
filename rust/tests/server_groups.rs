//! One account's devices together (SPEC.md § 28): the group key and what a
//! reader concludes (`vectors/groups.json`), the server's letterbox, and two
//! consoles through it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic
)]

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use lantern_protocol::asks::services_plan;
use lantern_protocol::bytes::{from_base64, from_hex, to_base64, to_hex};
use lantern_protocol::client::{Client, ClientOptions, Entropy};
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::e2e::SaveKey;
use lantern_protocol::error::{Error, Result};
use lantern_protocol::groups::{
    Answer, GroupKey, Judged, Plaintext, SealedDocument, day_count, document, is_away,
    judge_member, key_id_of, next_seq, presence, read_answer, read_plaintext, takes, to_resend,
};
use lantern_protocol::server::{
    AccountInfo, Auth, GroupStore, MemoryAccounts, MemoryGroups, MemoryLibrary, MemorySaves,
    MemoryTokens, Options, Request as Asked, SaveOptions, Server, ServiceLevel, ServiceLevels,
    TokenRecord, Tokens, token_hash,
};
use lantern_protocol::signatures::DeviceKey;
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Map, Value, json};

const UID: &str = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
const SHELF: &str = "https://shelf.example.org";
const BASE: &str = "/api/lantern";
const HOMEBREW: &str = "org.example.frostline";
const SCOPES: [&str; 3] = ["library", "saves", "groups"];

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::SeqCst).to_string();
        let drawn = sha256_hex(n.as_bytes());
        for (byte, digit) in buffer.iter_mut().zip(drawn.bytes().cycle()) {
            *byte = digit;
        }
    }
}

struct Fixed(Vec<u8>);
impl Entropy for Fixed {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.copy_from_slice(&self.0);
    }
}

fn vectors() -> Value {
    let path = format!("{}/../spec/vectors/groups.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn text<'a>(case: &'a Value, name: &str) -> &'a str {
    case[name].as_str().unwrap()
}

fn cases<'a>(file: &'a Value, section: &str) -> &'a Vec<Value> {
    let cases = file[section].as_array().unwrap();
    assert!(!cases.is_empty(), "{section}");
    cases
}

fn save_key(case: &Value) -> SaveKey {
    SaveKey::from_bytes(&from_hex(text(case, "save_key")).unwrap()).unwrap()
}

fn key_of(case: &Value) -> GroupKey {
    GroupKey::from_save_key(&save_key(case), text(case, "homebrew")).unwrap()
}

/// L-28-15
#[test]
fn the_group_key() {
    let file = vectors();
    for case in cases(&file, "keys") {
        let key = key_of(case);
        assert_eq!(to_hex(key.key()), text(case, "group_key"));
        assert_eq!(key.key_id(), text(case, "key_id"));
        assert!(!format!("{key:?}").contains(text(case, "group_key")));
        let given = GroupKey::new(key.homebrew(), key.key(), key.key_id()).unwrap();
        assert_eq!(given.key(), key.key());
    }
    let key = [0u8; 32];
    assert!(GroupKey::new("../x", &key, "0011223344556677").is_err());
    assert!(GroupKey::new(HOMEBREW, &key[1..], "0011223344556677").is_err());
    assert!(GroupKey::new(HOMEBREW, &key, "0011223344556677ZZ").is_err());
}

/// L-28-18, and the plaintext as this library writes it.
#[test]
fn a_sealed_document() {
    let file = vectors();
    for case in cases(&file, "sealed") {
        let key = key_of(case);
        let plain = text(case, "plaintext").as_bytes();
        let (device, name) = (text(case, "device_id"), text(case, "document"));
        let seq = case["seq"].as_i64().unwrap();
        let nonce = Fixed(from_hex(text(case, "nonce")).unwrap());
        let sent = key.seal(device, name, seq, plain, &nonce).unwrap();
        assert_eq!(to_base64(&sent.sealed), text(case, "sealed"));
        assert_eq!(
            key.open_text(device, name, seq, text(case, "sealed"))
                .unwrap(),
            plain
        );
        assert_eq!(key_id_of(&sent.sealed).as_deref(), Some(key.key_id()));
        let said: Value = serde_json::from_slice(plain).unwrap();
        let member = text(&said, "member");
        let every = said
            .get("every")
            .map(|e| u32::try_from(e.as_u64().unwrap()).unwrap());
        let doc = said.get("doc").and_then(Value::as_object);
        let mine = match every {
            Some(every) => presence(member, every).unwrap(),
            None => document(member, doc).unwrap(),
        };
        // The members of `doc` are written in this library's order.
        assert_eq!(serde_json::from_slice::<Value>(&mine).unwrap(), said);
        let read = read_plaintext(name, plain).unwrap();
        assert_eq!(
            (read.member.as_str(), read.every, read.doc.as_ref()),
            (member, every, doc)
        );
    }
}

/// L-28-18
#[test]
fn what_does_not_open() {
    let file = vectors();
    for case in cases(&file, "refused") {
        let seq = case["seq"].as_i64().unwrap();
        let opened = key_of(case).open_text(
            text(case, "device_id"),
            text(case, "document"),
            seq,
            text(case, "sealed"),
        );
        assert!(
            matches!(opened, Err(Error::RefusedBackup(_))),
            "{}",
            case["name"]
        );
    }
}

/// L-28-16, L-28-17 (nothing but what is given), L-28-20
#[test]
fn nonces_and_what_reads_as_absent() {
    let key = GroupKey::from_save_key(&SaveKey::from_bytes(&[7; 32]).unwrap(), HOMEBREW).unwrap();
    let one = key.seal("d_1", "state", 1, b"{}", &Counter).unwrap();
    let two = key.seal("d_1", "state", 1, b"{}", &Counter).unwrap();
    assert_ne!(one.sealed[16..40], two.sealed[16..40]);
    assert!(key.seal("d_1", "state", 1, &[0; 16384], &Counter).is_err());
    assert!(key.seal("d_1", "State", 1, b"{}", &Counter).is_err());
    assert!(key.seal("d_1", "state", 0, b"{}", &Counter).is_err());
    for plain in [
        "not json",
        r#"{"schema":2,"member":"a1","doc":null}"#,
        r#"{"schema":1,"member":"A B","doc":null}"#,
        r#"{"schema":1,"member":"a1"}"#,
        r#"{"schema":1,"member":"a1","doc":3}"#,
    ] {
        assert_eq!(read_plaintext("state", plain.as_bytes()), None, "{plain}");
    }
    let bad = br#"{"schema":1,"member":"a1","every":29}"#;
    assert_eq!(read_plaintext("presence", bad), None);
    assert!(presence("a1", 29).is_err());
    assert!(document("a1", Some(&3)).is_err());
}

fn optional<'a>(case: &'a Value, name: &str) -> Option<&'a str> {
    case[name].as_str()
}

fn numbers(value: &Value) -> BTreeMap<String, i64> {
    serde_json::from_value(value.clone()).unwrap()
}

/// L-28-21, L-28-22, L-28-24, L-28-26 to L-28-28, L-28-31, L-28-33, L-28-34,
/// L-28-40
#[test]
fn what_a_reader_concludes() {
    let file = vectors();
    for c in cases(&file, "takes") {
        let said = takes(c["highest"].as_i64(), c["seq"].as_i64().unwrap());
        assert_eq!(Some(said), c["takes"].as_bool(), "{}", c["name"]);
    }
    for c in cases(&file, "seqs") {
        let said = next_seq(c["last"].as_i64(), c["now"].as_i64().unwrap());
        assert_eq!(Some(said), c["seq"].as_i64(), "{}", c["name"]);
    }
    for c in cases(&file, "aways") {
        let every = u32::try_from(c["every"].as_u64().unwrap()).unwrap();
        let quiet = c["quiet"].as_u64().map(Duration::from_secs);
        assert_eq!(
            Some(is_away(every, quiet)),
            c["away"].as_bool(),
            "{}",
            c["name"]
        );
    }
    for c in cases(&file, "resends") {
        let said = to_resend(&numbers(&c["sent"]), &numbers(&c["listed"]));
        assert_eq!(json!(said), c["again"], "{}", c["name"]);
    }
    for c in cases(&file, "answers") {
        let said = read_answer(
            c["status"].as_u64().map(|s| u16::try_from(s).unwrap()),
            optional(c, "code"),
            c["took_part"].as_bool().unwrap(),
            c["offered"].as_i64(),
        );
        let wanted = match text(c, "is") {
            "ok" => Answer::Ok,
            "unreachable" => Answer::Unreachable,
            "withdrawn" => Answer::Withdrawn,
            other => panic!("{other}"),
        };
        assert_eq!(said, wanted, "{}", c["name"]);
    }
    for c in cases(&file, "members") {
        let confirmed: Vec<String> = serde_json::from_value(c["confirmed"].clone()).unwrap();
        let devices = serde_json::from_value(c["devices"].clone()).unwrap();
        let said = judge_member(
            &confirmed,
            &devices,
            text(c, "own"),
            text(c, "member"),
            text(c, "device_id"),
        );
        let wanted = match text(c, "does") {
            "take" => Judged::Take,
            "ask" => Judged::Ask,
            "changed" => Judged::Changed,
            "ignore" => Judged::Ignore,
            other => panic!("{other}"),
        };
        assert_eq!(said, wanted, "{}", c["name"]);
    }
    for c in cases(&file, "minutes") {
        let told: Vec<Option<u64>> = serde_json::from_value(c["told"].clone()).unwrap();
        assert_eq!(
            day_count(c["taken"].as_u64(), &told),
            c["keeps"].as_u64(),
            "{}",
            c["name"]
        );
    }
}

fn asked(request: &Request) -> Asked {
    let at = request.url.find("://").unwrap() + 3;
    let end = request.url[at..]
        .find('/')
        .map_or(request.url.len(), |i| at + i);
    let path = &request.url[end..];
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let mut headers = request.headers.clone();
    headers.set("Host", &request.url[at..end]);
    Asked {
        method: request.method.clone(),
        path: path.to_owned(),
        query: query.to_owned(),
        headers,
        body: request.body.clone(),
        secure: true,
        remote: Some("192.0.2.7".parse().unwrap()),
    }
}

#[derive(Clone)]
struct Line(Arc<Server>);

impl Transport for Line {
    fn send(&self, request: &Request, _: Duration) -> Result<Response> {
        let reply = self.0.handle(&asked(request));
        let (status, headers) = (reply.status, reply.headers.clone());
        Ok(Response {
            status,
            headers,
            spki: None,
            body: Box::new(Cursor::new(reply.into_bytes().unwrap())),
        })
    }
}

/// `lea` with two consoles bound to their keys and a token without one, `noa`
/// with one console.
struct Home {
    server: Arc<Server>,
    tokens: Arc<MemoryTokens>,
    accounts: Arc<MemoryAccounts>,
    store: Arc<dyn GroupStore>,
}

fn seed(device: &str) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&from_hex(&sha256_hex(device.as_bytes())).unwrap());
    seed
}

fn token(device: &str) -> String {
    format!("et_{device}")
}

fn server_with(
    change: impl FnOnce(&mut Options),
) -> (Arc<Server>, Arc<MemoryTokens>, Arc<MemoryAccounts>) {
    let accounts = Arc::new(MemoryAccounts::new());
    for name in ["lea", "noa"] {
        accounts.insert(AccountInfo::new(name, &SCOPES));
    }
    let tokens = Arc::new(MemoryTokens::new());
    for (account, device) in [
        ("lea", "salon"),
        ("lea", "kid"),
        ("lea", "bearer"),
        ("noa", "noas"),
    ] {
        let scopes = SCOPES.map(str::to_owned).to_vec();
        let mut record = TokenRecord::new(&format!("d_{device}"), account, device, scopes, 1);
        if device != "bearer" {
            record.key = Some(DeviceKey::from_seed(seed(device)).public_key().to_vec());
        }
        tokens.insert(&token_hash(&token(device)), record).unwrap();
    }
    let mut auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::clone(&tokens) as _,
        Arc::new(Counter),
    )
    .with_admin(Arc::clone(&accounts) as _);
    auth.bearer_only = true;
    let mut options = Options::new(UID, "Living room shelf", &Counter);
    BASE.clone_into(&mut options.base);
    options.auth = Some(auth);
    options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
    change(&mut options);
    let library = MemoryLibrary::new(BASE, Arc::new(Counter));
    let server = Arc::new(Server::new(Arc::new(library), options).unwrap());
    (server, tokens, accounts)
}

impl Home {
    fn over(store: Arc<dyn GroupStore>) -> Self {
        let kept = Arc::clone(&store);
        let (server, tokens, accounts) = server_with(|o| o.groups = Some(kept));
        Self {
            server,
            tokens,
            accounts,
            store,
        }
    }

    fn client(&self, device: &str) -> Client<Line> {
        let mut options = ClientOptions::new(Arc::new(Counter));
        options.base = Some(BASE.to_owned());
        let mut client = Client::new(SHELF, Line(Arc::clone(&self.server)), options).unwrap();
        let key = (device != "bearer").then(|| DeviceKey::from_seed(seed(device)));
        client.set_token(Some(&token(device)), key).unwrap();
        client.handshake().unwrap();
        client
    }

    fn holders(&self, user: &str) -> Vec<String> {
        let found = self.store.documents(user).unwrap();
        let mut devices: Vec<String> = found.into_iter().map(|d| d.device).collect();
        devices.sort();
        devices.dedup();
        devices
    }
}

/// Each store in turn.
fn each_store(test: impl Fn(Arc<dyn GroupStore>)) {
    test(Arc::new(MemoryGroups::new()));
    #[cfg(feature = "sqlite")]
    {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let name = format!("lantern-groups-{}-{n}.sqlite3", std::process::id());
        let path = std::env::temp_dir().join(name);
        let store = lantern_protocol::server::SqliteGroups::open(&path).unwrap();
        test(Arc::new(store));
        for end in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{end}", path.display()));
        }
    }
}

fn group_key(homebrew: &str) -> GroupKey {
    GroupKey::from_save_key(&SaveKey::from_bytes(&[7; 32]).unwrap(), homebrew).unwrap()
}

fn sealed(key: &GroupKey, device: &str, seq: i64, name: &str) -> SealedDocument {
    let plain = if name == "presence" {
        presence("a1", 60).unwrap()
    } else {
        document("a1", Some(&json!({"schema": 1, "used_min": 42}))).unwrap()
    };
    key.seal(device, name, seq, &plain, &Counter).unwrap()
}

fn forbidden(error: &Error) -> bool {
    matches!(error, Error::Problem(p) if p.status == 403)
}

/// L-28-6, L-28-7, L-28-8: each takes what the other left, since what it last
/// read.
#[test]
fn two_consoles() {
    each_store(|store| {
        let home = Home::over(store);
        let key = group_key(HOMEBREW);
        let (mut salon, mut kid, mut noas) = (
            home.client("salon"),
            home.client("kid"),
            home.client("noas"),
        );
        assert!(salon.offers("groups").unwrap() && salon.groups_open().unwrap());
        let first = salon.group_exchange(HOMEBREW, &[], None).unwrap();
        assert_eq!(first.devices.len(), 1);
        assert!(first.devices[0].current && first.devices[0].documents.is_empty());
        let salon_id = first.devices[0].device_id.clone();
        let sent = [
            sealed(&key, &salon_id, 100, "presence"),
            sealed(&key, &salon_id, 101, "day"),
        ];
        let answer = salon
            .group_exchange(HOMEBREW, &sent, Some(&first.since))
            .unwrap();
        let mine: Vec<(&str, i64, bool)> = answer.devices[0]
            .documents
            .iter()
            .map(|d| (d.name.as_str(), d.seq, d.sealed.is_none()))
            .collect();
        assert_eq!(mine, [("day", 101, true), ("presence", 100, true)]);
        let taken = kid.group_exchange(HOMEBREW, &[], None).unwrap();
        let other = &taken.devices[1];
        assert!(other.device_id == salon_id && other.seen.is_some() && !other.current);
        let opened: BTreeMap<&str, Plaintext> = other
            .documents
            .iter()
            .map(|d| {
                let bytes = d.sealed.as_deref().unwrap();
                let plain = key.open_text(&salon_id, &d.name, d.seq, bytes).unwrap();
                (d.name.as_str(), read_plaintext(&d.name, &plain).unwrap())
            })
            .collect();
        assert_eq!(opened["presence"].every, Some(60));
        let day: &Map<String, Value> = opened["day"].doc.as_ref().unwrap();
        assert_eq!(day["used_min"], 42);
        // Nothing new since: listed, without documents. An older turn is ignored, not refused.
        salon
            .group_exchange(HOMEBREW, &[sealed(&key, &salon_id, 99, "presence")], None)
            .unwrap();
        let again = kid
            .group_exchange(HOMEBREW, &[], Some(&taken.since))
            .unwrap();
        assert!(again.devices[1].documents.is_empty());
        salon
            .group_exchange(HOMEBREW, &[sealed(&key, &salon_id, 102, "presence")], None)
            .unwrap();
        let newer = kid
            .group_exchange(HOMEBREW, &[], Some(&taken.since))
            .unwrap();
        assert_eq!(newer.devices[1].documents.len(), 1);
        assert_eq!(newer.devices[1].documents[0].seq, 102);
        // A `since` it does not know: everything.
        let all = kid.group_exchange(HOMEBREW, &[], Some("g_999999")).unwrap();
        assert_eq!(all.devices[1].documents.len(), 2);
        // Another account's.
        assert_eq!(
            noas.group_exchange(HOMEBREW, &[], None)
                .unwrap()
                .devices
                .len(),
            1
        );
        salon.group_leave(HOMEBREW).unwrap();
        salon.group_leave(HOMEBREW).unwrap(); // even when there is nothing
        assert_eq!(
            kid.group_exchange(HOMEBREW, &[], None)
                .unwrap()
                .devices
                .len(),
            1
        );
        salon
            .group_exchange(HOMEBREW, &[sealed(&key, &salon_id, 103, "presence")], None)
            .unwrap();
        kid.group_erase(HOMEBREW).unwrap();
        let left = salon.group_exchange(HOMEBREW, &[], None).unwrap();
        assert!(left.devices.len() == 1 && left.devices[0].documents.is_empty());
    });
}

fn features(server: &Arc<Server>) -> Value {
    let reply = server.handle(&Asked {
        method: "GET".into(),
        path: "/.well-known/lantern".into(),
        query: String::new(),
        headers: Headers::new(),
        body: Vec::new(),
        secure: true,
        remote: None,
    });
    serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap()
}

/// L-28-1, L-28-2: the scope, a token bound to a key, a store, and the save
/// key's family.
#[test]
fn who_is_offered_it() {
    let home = Home::over(Arc::new(MemoryGroups::new()));
    let mut bearer = home.client("bearer");
    assert!(!bearer.offers("groups").unwrap());
    assert!(bearer.group_exchange(HOMEBREW, &[], None).is_err());
    let reply = home.server.handle(&Asked {
        method: "POST".into(),
        path: format!("{BASE}/v1/groups/{HOMEBREW}"),
        query: String::new(),
        headers: {
            let mut headers = Headers::new();
            headers.set("Authorization", format!("Bearer {}", token("bearer")));
            headers.set("Content-Type", "application/json");
            headers
        },
        body: br#"{"schema":1,"documents":[]}"#.to_vec(),
        secure: true,
        remote: None,
    });
    assert_eq!(reply.status, 403);
    // Without a store, without encrypted saves.
    let (none, ..) = server_with(|_| {});
    assert_eq!(features(&none)["features"]["groups"], 0);
    let (clear, ..) = server_with(|o| {
        o.groups = Some(Arc::new(MemoryGroups::new()));
        o.saves.as_mut().unwrap().encrypted = false;
    });
    assert_eq!(features(&clear)["features"]["groups"], 0);
    let mut options = Options::new(UID, "Shelf", &Counter);
    options.groups = Some(Arc::new(MemoryGroups::new()));
    let library = MemoryLibrary::new(BASE, Arc::new(Counter));
    assert!(Server::new(Arc::new(library), options).is_err());
}

/// L-28-5, L-28-12: closed to new ones, a device signed out, a token gone
/// elsewhere, an account deleted, the family turned off.
#[test]
fn the_owner_and_the_accesses() {
    each_store(|store| {
        let home = Home::over(store);
        let key = group_key(HOMEBREW);
        let (mut salon, mut kid, mut noas) = (
            home.client("salon"),
            home.client("kid"),
            home.client("noas"),
        );
        for (client, device) in [(&mut salon, "d_salon"), (&mut kid, "d_kid")] {
            let sent = [sealed(&key, device, 1, "presence")];
            client.group_exchange(HOMEBREW, &sent, None).unwrap();
        }
        home.server.set_groups_new(false);
        noas.handshake().unwrap();
        assert!(!noas.groups_open().unwrap());
        noas.group_exchange(HOMEBREW, &[], None).unwrap(); // it still reads
        let first = [sealed(&key, "d_noas", 1, "presence")];
        let refused = noas.group_exchange(HOMEBREW, &first, None).unwrap_err();
        assert!(forbidden(&refused));
        let on = [sealed(&key, "d_salon", 2, "presence")];
        salon.group_exchange(HOMEBREW, &on, None).unwrap(); // one that takes part goes on
        assert!(home.server.revoke_device("d_salon").unwrap());
        assert_eq!(home.holders("lea"), ["d_kid"]);
        // Revoked without the server's word: erased at the account's next exchange.
        home.server.set_groups_new(true);
        let mut bearer_key = home.client("kid");
        let stray = [lantern_protocol::server::StoredGroupDocument::new(
            "lea", HOMEBREW, "d_gone", "presence", 1, "x",
        )];
        home.store.keep(&stray).unwrap();
        bearer_key.group_exchange(HOMEBREW, &[], None).unwrap();
        assert_eq!(home.holders("lea"), ["d_kid"]);
        home.server.set_groups_on(false).unwrap();
        assert!(home.store.users().unwrap().is_empty());
        assert!(!kid.handshake().unwrap().features["groups"].is_positive());
        home.server.set_groups_on(true).unwrap();
        kid.handshake().unwrap();
        let again = [sealed(&key, "d_kid", 3, "presence")];
        kid.group_exchange(HOMEBREW, &again, None).unwrap();
        assert_eq!(home.holders("lea"), ["d_kid"]);
        home.accounts.insert(AccountInfo::new("lea", &SCOPES));
        home.server.delete_account("lea").unwrap();
        assert!(home.store.users().unwrap().is_empty());
        assert!(
            home.tokens
                .list()
                .unwrap()
                .iter()
                .all(|(_, r)| r.account != "lea")
        );
    });
}

/// L-28-9, L-28-10: 16 names, 8 homebrews, 16,384 bytes, and nothing in clear.
#[test]
fn the_limits() {
    each_store(|store| {
        let home = Home::over(store);
        let key = group_key(HOMEBREW);
        let mut salon = home.client("salon");
        let status = |e: Error| match e {
            Error::Problem(p) => p.status,
            other => panic!("{other}"),
        };
        let many: Vec<SealedDocument> = (0..16)
            .map(|i| sealed(&key, "d_salon", 1, &format!("n{i}")))
            .collect();
        salon.group_exchange(HOMEBREW, &many, None).unwrap();
        let more = [sealed(&key, "d_salon", 1, "one_more")];
        assert_eq!(
            status(salon.group_exchange(HOMEBREW, &more, None).unwrap_err()),
            413
        );
        for i in 0..7 {
            let other = format!("{HOMEBREW}-{i}");
            let sent = [sealed(&group_key(&other), "d_salon", 1, "presence")];
            salon.group_exchange(&other, &sent, None).unwrap();
        }
        let ninth = [sealed(
            &group_key("org.example.ninth"),
            "d_salon",
            1,
            "presence",
        )];
        let refused = salon
            .group_exchange("org.example.ninth", &ninth, None)
            .unwrap_err();
        assert_eq!(status(refused), 413);
        // The client sends nothing in clear.
        let clear = SealedDocument {
            name: "state".to_owned(),
            seq: 1,
            sealed: vec![b'{'; 60],
        };
        assert!(matches!(
            salon.group_exchange(HOMEBREW, &[clear], None),
            Err(Error::Document { .. })
        ));
        assert!(salon.group_exchange("../x", &[], None).is_err());
        // And the server keeps nothing of a request with a bad document.
        let good = to_base64(&sealed(&key, "d_kid", 1, "presence").sealed);
        let mut large = from_base64(&good).unwrap();
        large.resize(16385, 0);
        let item = |name: &str, seq: i64, sealed: &str| json!({"name": name, "seq": seq, "sealed": sealed});
        let ok = item("presence", 1, &good);
        for (bad, wanted) in [
            (item("state", 1, &to_base64(&[b'a'; 60])), 400),
            (item("state", 1, &to_base64(b"LTNGRP01")), 400),
            (item("State", 1, &good), 400),
            (item("state", 0, &good), 400),
            (item("state", 1, "not base64!"), 400),
            (ok.clone(), 400),
            (item("state", 1, &to_base64(&large)), 413),
        ] {
            let body = json!({"schema": 1, "documents": [ok.clone(), bad]});
            let body = serde_json::to_vec(&body).unwrap();
            let url = format!("{SHELF}{BASE}/v1/groups/{HOMEBREW}");
            let bearer = format!("Bearer {}", token("kid"));
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut nonce = [0u8; 16];
            Counter.fill(&mut nonce);
            let signed = DeviceKey::from_seed(seed("kid"))
                .sign_request("POST", &url, Some(&bearer), &body, now, &to_hex(&nonce))
                .unwrap();
            let mut headers = Headers::new();
            headers.set("Authorization", bearer);
            headers.set("Content-Type", "application/json");
            headers.set("Signature-Input", signed.signature_input);
            headers.set("Signature", signed.signature);
            headers.set("Content-Digest", signed.content_digest.unwrap());
            let reply = home.server.handle(&asked(&Request {
                method: "POST".into(),
                url,
                headers,
                body,
            }));
            assert_eq!(reply.status, wanted);
        }
        assert!(
            home.store
                .documents("lea")
                .unwrap()
                .iter()
                .all(|d| d.device != "d_kid")
        );
    });
}

/// L-5.12-1: proposed or left optional, never required.
#[test]
fn a_service_off_until_proposed() {
    let home = Home::over(Arc::new(MemoryGroups::new()));
    assert!(features(&home.server).get("asks").is_none());
    let mut levels = ServiceLevels::default();
    levels.groups = ServiceLevel::Proposed;
    home.server.set_service_levels(levels).unwrap();
    let asks = features(&home.server)["asks"].clone();
    assert_eq!(
        asks["services"],
        json!({"required": [], "proposed": ["groups"]})
    );
    assert!(services_plan(Some(&asks), &["groups"], None::<&[&str]>).pair);
    levels.groups = ServiceLevel::Required;
    assert!(home.server.set_service_levels(levels).is_err());
    let (none, ..) = server_with(|_| {});
    levels.groups = ServiceLevel::Proposed;
    assert!(none.set_service_levels(levels).is_err());
}
