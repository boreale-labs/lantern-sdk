//! An app's own backups (SPEC.md § 9.5): the scheme against the
//! specification's vectors, and the client against a scripted server. The
//! exchanges with Python are in `app_backups_cross.rs`, the server's own tests
//! in `server_app_backups.rs`.

#![cfg(feature = "e2e")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unnecessary_wraps
)]

use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::bytes::{from_hex, to_hex};
use lantern_protocol::client::{
    AdminList, AppBackupHolds, AppBackupsOptions, Client, ClientOptions, Entropy,
};
use lantern_protocol::digest::{content_digest, sha256_hex};
use lantern_protocol::e2e::{
    APP_MAGIC, APP_SCHEME, AppBackupChunks, CHUNK, HEADER, MAGIC, SaveKey, TAG, app_chunk_count,
    app_chunk_range, app_encryption_header, app_key_id_of, decrypt, decrypt_app, encrypt,
    encrypt_app, encrypted_size, key_id_of, make_app_header, make_header, new_app_header,
    new_header, open_app_header,
};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::AppBackup;
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use lantern_protocol::vocabulary::AppBackupPartsAsk;
use serde_json::{Value, json};

const FROSTLINE: &str = "org.example.frostline";
const LAMP: &str = "org.example.lamp";

fn vectors() -> Value {
    let path = format!(
        "{}/../spec/vectors/app-backups.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(value: &Value, key: &str) -> Vec<u8> {
    from_hex(value[key].as_str().unwrap()).unwrap()
}

/// Built at run time: a literal handed to `encrypt_app` reads as hard-coded key material.
fn text(of: &str) -> Vec<u8> {
    of.bytes().collect()
}

fn key_of(value: &Value) -> SaveKey {
    SaveKey::from_bytes(&hex(value, "save_key")).unwrap()
}

/// What a vector's backup holds: its bytes in hex, or `size` bytes of `i % 251`.
fn content_of(backup: &Value) -> Vec<u8> {
    let content = &backup["content"];
    match content.as_str() {
        Some(text) => from_hex(text).unwrap(),
        None => (0..content["size"].as_u64().unwrap())
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect(),
    }
}

/// Fresh bytes on every call: the keys of these tests are never written down.
struct Random;
impl Entropy for Random {
    fn fill(&self, buffer: &mut [u8]) {
        use std::hash::{BuildHasher, Hasher};
        for chunk in buffer.chunks_mut(8) {
            let word = std::collections::hash_map::RandomState::new()
                .build_hasher()
                .finish()
                .to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

// The scheme.

#[test]
fn the_wrapping_keys_are_the_vectors() {
    let file = vectors();
    assert_eq!(file["magic"].as_str().unwrap().as_bytes(), APP_MAGIC);
    assert_eq!(file["chunk"], CHUNK);
    assert_eq!(file["header"], HEADER);
    let cases = file["wrapping"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let (key, homebrew) = (key_of(case), case["homebrew"].as_str().unwrap());
        assert_eq!(key.key_id(), case["key_id"].as_str().unwrap());
        assert_eq!(
            to_hex(&key.app_wrapping_key(homebrew).unwrap()),
            case["wrapping_key"].as_str().unwrap(),
            "{homebrew}"
        );
    }
}

#[test]
fn the_backups_are_the_vectors() {
    let file = vectors();
    let backups = file["backups"].as_array().unwrap();
    assert!(!backups.is_empty());
    for case in backups {
        let name = case["name"].as_str().unwrap();
        let (key, homebrew) = (key_of(case), case["homebrew"].as_str().unwrap());
        let (file_key, content) = (hex(case, "file_key"), content_of(case));
        let header = make_app_header(&key, homebrew, &file_key, &hex(case, "wrap_nonce")).unwrap();
        assert_eq!(to_hex(&header), case["header"].as_str().unwrap(), "{name}");
        assert_eq!(
            open_app_header(&key, homebrew, &header).unwrap(),
            file_key,
            "{name}"
        );
        let sealed = encrypt_app(&key, homebrew, &content, &header).unwrap();
        assert_eq!(
            sealed.len() as u64,
            case["size"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            sha256_hex(&sealed),
            case["sha256"].as_str().unwrap(),
            "{name}"
        );
        if let Some(whole) = case["encrypted"].as_str() {
            assert_eq!(to_hex(&sealed), whole, "{name}");
        }
        let tags: Vec<String> = sealed[HEADER..]
            .chunks(CHUNK + TAG)
            .map(|chunk| to_hex(&chunk[chunk.len() - TAG..]))
            .collect();
        assert_eq!(json!(tags), case["chunk_tags"], "{name}");
        assert_eq!(app_key_id_of(&sealed).unwrap(), key.key_id(), "{name}");
        assert_eq!(
            decrypt_app(&key, homebrew, &sealed).unwrap(),
            content,
            "{name}"
        );
    }
}

#[test]
fn what_the_vectors_refuse_is_refused() {
    let file = vectors();
    let cases = file["refused"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let homebrew = case["homebrew"].as_str().unwrap();
        assert_eq!(case["opens"], false);
        assert!(
            matches!(
                decrypt_app(&key_of(case), homebrew, &hex(case, "data")),
                Err(Error::RefusedBackup(_))
            ),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn a_backup_opens_for_its_homebrew_alone_and_never_as_a_save() {
    let key = SaveKey::generate(&Random);
    let content = text("lists");
    let header = new_app_header(&key, FROSTLINE, &Random).unwrap();
    let sealed = encrypt_app(&key, FROSTLINE, &content, &header).unwrap();
    assert_eq!(sealed.len() as u64, encrypted_size(5));
    assert_eq!(decrypt_app(&key, FROSTLINE, &sealed).unwrap(), content);
    let refused = |result: Result<Vec<u8>>| matches!(result, Err(Error::RefusedBackup(_)));
    assert!(refused(decrypt_app(&key, LAMP, &sealed)));
    assert!(refused(decrypt_app(
        &SaveKey::generate(&Random),
        FROSTLINE,
        &sealed
    )));
    assert!(refused(decrypt(&key, &sealed)));
    assert!(refused(encrypt_app(&key, LAMP, &content, &header)));
    assert!(refused(encrypt(&key, &content, &header)));
    assert!(key_id_of(&sealed).is_err());
    // The first 8 bytes are not all that tells them apart: the wrapping keys differ.
    let mut as_save = sealed;
    as_save[..8].copy_from_slice(MAGIC);
    assert!(refused(decrypt(&key, &as_save)));
    let save = encrypt(&key, &content, &new_header(&key, &Random).unwrap()).unwrap();
    assert!(refused(decrypt_app(&key, FROSTLINE, &save)));
    assert!(app_key_id_of(&save).is_err());
    let (file_key, nonce) = ([7; 32], [9; 24]);
    assert_ne!(
        make_header(&key, &file_key, &nonce).unwrap()[40..],
        make_app_header(&key, FROSTLINE, &file_key, &nonce).unwrap()[40..]
    );
}

#[test]
fn each_header_is_new_and_a_homebrew_has_an_id() {
    // L-9.4-3
    let key = SaveKey::generate(&Random);
    let [one, two] = [(); 2].map(|()| new_app_header(&key, FROSTLINE, &Random).unwrap());
    assert_eq!(one[..16], two[..16]);
    assert_ne!(one[16..40], two[16..40]);
    assert_ne!(
        open_app_header(&key, FROSTLINE, &one).unwrap(),
        open_app_header(&key, FROSTLINE, &two).unwrap()
    );
    for bad in ["", "frostline", "Org.Example", "org.example.frostline "] {
        assert!(key.app_wrapping_key(bad).is_err(), "{bad:?}");
        assert!(new_app_header(&key, bad, &Random).is_err(), "{bad:?}");
        assert!(decrypt_app(&key, bad, &one).is_err(), "{bad:?}");
    }
}

// The client.

type Handler = dyn Fn(&Request) -> Result<Response> + Send + Sync;

#[derive(Clone)]
struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    handler: Arc<Handler>,
}

impl Transport for Fake {
    fn send(&self, request: &Request, _timeout: Duration) -> Result<Response> {
        self.seen.lock().unwrap().push(request.clone());
        (self.handler)(request)
    }
}

impl Fake {
    /// What was asked beside the handshake: `METHOD /path?query`.
    fn asked(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| !r.url.contains("/.well-known/"))
            .map(|r| {
                let path = r.url.strip_prefix(URL).unwrap();
                format!("{} {}", r.method, path.strip_prefix(V1).unwrap_or(path))
            })
            .collect()
    }
}

const URL: &str = "https://shelf.example.org";
const V1: &str = "/api/lantern/v1";

fn reply(status: u16, content_type: &str, body: &[u8]) -> Result<Response> {
    let mut headers = Headers::new();
    headers.set("Content-Type", content_type);
    Ok(Response {
        status,
        headers,
        spki: Some("ab".repeat(32)),
        body: Box::new(Cursor::new(body.to_vec())),
    })
}

fn document(status: u16, value: &Value) -> Result<Response> {
    reply(status, "application/json", value.to_string().as_bytes())
}

/// A handshake that offers the family at `level`, with these limits over the example's.
fn hello(level: i64, limits: &Value) -> Value {
    let path = format!(
        "{}/../spec/examples/v1/handshake.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut hello: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    hello["features"]["app_backups"] = json!(level);
    for name in [
        "app_backup_size",
        "app_backups_kept",
        "app_backups_new",
        "app_backup_parts",
    ] {
        hello["limits"].as_object_mut().unwrap().remove(name);
    }
    for (name, value) in limits.as_object().unwrap() {
        hello["limits"][name] = value.clone();
    }
    hello
}

fn client(
    hello: Value,
    handler: impl Fn(&Request) -> Result<Response> + Send + Sync + 'static,
) -> (Client<Fake>, Fake) {
    let fake = Fake {
        seen: Arc::new(Mutex::new(Vec::new())),
        handler: Arc::new(move |r: &Request| {
            if r.url.contains("/.well-known/") {
                document(200, &hello)
            } else {
                handler(r)
            }
        }),
    };
    let mut options = ClientOptions::new(Arc::new(Random));
    options.platform = Some("switch".to_owned());
    let mut client = Client::new(URL, fake.clone(), options).unwrap();
    client.set_token(Some("et_example"), None).unwrap();
    (client, fake)
}

fn entry(id: &str, sealed: &[u8], key_id: &str) -> Value {
    json!({
        "platform": "switch", "homebrew": FROSTLINE, "backup_id": id,
        "created": "2026-12-22T19:30:00Z", "size": sealed.len(), "sha256": sha256_hex(sealed),
        "device": "Living room Switch", "device_id": "d_4kP9",
        "encryption": {"scheme": APP_SCHEME, "key_id": key_id},
    })
}

fn seal(key: &SaveKey, content: &str) -> Vec<u8> {
    let header = new_app_header(key, FROSTLINE, &Random).unwrap();
    encrypt_app(key, FROSTLINE, &text(content), &header).unwrap()
}

#[test]
fn a_backup_is_sent_with_its_key_id_and_nothing_else_about_it() {
    // L-9.5-3, L-9.4-2
    let key = SaveKey::generate(&Random);
    let sealed = seal(&key, "Mira's lists");
    let kept = entry("b_07", &sealed, &key.key_id());
    let (mut client, fake) = client(hello(1, &json!({"app_backup_size": 1 << 20})), move |_| {
        let mut kept = kept.clone();
        kept["schema"] = json!(1);
        document(201, &kept)
    });
    let made = client.send_app_backup(FROSTLINE, &sealed, None).unwrap();
    assert_eq!(made.backup_id, "b_07");
    assert_eq!(fake.asked(), [format!("POST /app-backups/{FROSTLINE}")]);
    let sent = fake.seen.lock().unwrap().pop().unwrap();
    assert_eq!(sent.body, sealed);
    for (name, value) in [
        ("Content-Type", "application/octet-stream".to_owned()),
        ("Content-Digest", content_digest(&sealed)),
        (
            "Lantern-Save-Encryption",
            app_encryption_header(&key.key_id()),
        ),
        ("Lantern-Platform", "switch".to_owned()),
    ] {
        assert_eq!(sent.headers.get(name), Some(value.as_str()), "{name}");
    }
    let said: Vec<String> = sent
        .headers
        .iter()
        .filter(|(name, _)| name.to_ascii_lowercase().starts_with("lantern-"))
        .map(|(name, _)| name.to_owned())
        .collect();
    assert_eq!(said.len(), 2, "{said:?}");
    // Of the key, only its id leaves; of the content, nothing.
    let head = format!("{:?} {}", sent.headers.iter().collect::<Vec<_>>(), sent.url);
    let secrets = [
        to_hex(key.raw()),
        to_hex(&key.app_wrapping_key(FROSTLINE).unwrap()),
        key.phrase(),
        "Mira's lists".to_owned(),
    ];
    for secret in &secrets {
        assert!(!head.contains(secret.as_str()));
        assert!(
            !sent
                .body
                .windows(secret.len())
                .any(|w| w == secret.as_bytes())
        );
    }
    assert!(!sent.body.windows(32).any(|w| w == key.raw()));
}

#[test]
fn nothing_leaves_where_the_server_does_not_take_it() {
    // L-9.5-2, L-9.5-23
    let key = SaveKey::generate(&Random);
    let sealed = seal(&key, "lists");
    for (level, limits, open) in [
        (0, json!({}), false),
        (1, json!({"app_backups_new": false}), false),
        (1, json!({"app_backup_size": 104}), true),
    ] {
        let (mut client, fake) = client(hello(level, &limits), |r| panic!("sent {}", r.url));
        assert_eq!(client.app_backups_open().unwrap(), open, "{limits}");
        assert!(
            client.send_app_backup(FROSTLINE, &sealed, None).is_err(),
            "{limits}"
        );
        assert_eq!(client.offers("app_backups").unwrap(), level == 1);
        assert!(fake.asked().is_empty());
    }
}

#[test]
fn what_is_not_encrypted_never_leaves() {
    // L-9.5-5
    let key = SaveKey::generate(&Random);
    let sealed = seal(&key, "lists");
    let save = encrypt(&key, &text("lists"), &new_header(&key, &Random).unwrap()).unwrap();
    let (mut client, fake) = client(hello(1, &json!({})), |r| panic!("sent {}", r.url));
    let clear = text(&r#"{"schema": 1, "history": []}"#.repeat(5));
    for bytes in [clear.as_slice(), &save, &sealed[..103], b""] {
        assert!(matches!(
            client.send_app_backup(FROSTLINE, bytes, None),
            Err(Error::RefusedBackup(_))
        ));
    }
    assert!(client.send_app_backup("frostline", &sealed, None).is_err());
    assert!(client.delete_app_backups("frostline", None).is_err());
    let listing = AppBackupsOptions {
        homebrew: Some("../account".to_owned()),
        ..AppBackupsOptions::default()
    };
    assert!(client.app_backups(&listing).is_err());
    assert!(fake.asked().is_empty());
}

#[test]
fn a_backup_needs_a_platform() {
    let fake = Fake {
        seen: Arc::default(),
        handler: Arc::new(|r| panic!("sent {}", r.url)),
    };
    let mut client = Client::new(URL, fake, ClientOptions::new(Arc::new(Random))).unwrap();
    let sealed = seal(&SaveKey::generate(&Random), "lists");
    assert!(client.send_app_backup(FROSTLINE, &sealed, None).is_err());
}

#[test]
fn every_page_is_listed_and_backups_are_erased() {
    let (mut client, fake) = client(hello(1, &json!({})), |r| {
        if r.method == "DELETE" {
            return reply(204, "text/plain", b"");
        }
        let (id, next) = if r.url.contains("cursor=") {
            ("b_1", Value::Null)
        } else {
            ("b_2", json!("c2"))
        };
        let items = [entry(id, b"", "0a1b2c3d4e5f6071")];
        document(
            200,
            &json!({"schema": 1, "items": items, "total": 2, "next": next}),
        )
    });
    let options = AppBackupsOptions {
        homebrew: Some(FROSTLINE.to_owned()),
        platform: Some("android".to_owned()),
        list: AdminList {
            page_size: Some(1),
            cursor: None,
        },
    };
    let found = client.all_app_backups(&options).unwrap();
    let ids: Vec<&str> = found.iter().map(|b| b.backup_id.as_str()).collect();
    assert_eq!(ids, ["b_2", "b_1"]);
    client.delete_app_backup(&found[0]).unwrap();
    client.delete_app_backups(FROSTLINE, None).unwrap();
    client
        .delete_app_backups(FROSTLINE, Some("android"))
        .unwrap();
    let list = format!("GET /app-backups?platform=android&homebrew={FROSTLINE}&page_size=1");
    let one = format!("DELETE /app-backups/{FROSTLINE}");
    assert_eq!(
        fake.asked(),
        [
            list.clone(),
            format!("{list}&cursor=c2"),
            format!("{one}/b_2?platform=switch"),
            one.clone(),
            format!("{one}?platform=android"),
        ]
    );
}

#[test]
fn a_backup_downloads_checked_and_opened() {
    let key = SaveKey::generate(&Random);
    let sealed = seal(&key, "lists");
    let good: AppBackup = serde_json::from_value(entry("b_07", &sealed, &key.key_id())).unwrap();
    let body = sealed.clone();
    let (mut client, fake) = client(hello(1, &json!({})), move |_| {
        reply(200, "application/octet-stream", &body)
    });
    // L-9.5-15: another homebrew, scheme or key, or more than any server may take, before a byte is fetched.
    let changed = |change: &dyn Fn(&mut AppBackup)| {
        let mut backup = good.clone();
        change(&mut backup);
        backup
    };
    for backup in [
        changed(&|b| LAMP.clone_into(&mut b.homebrew)),
        changed(&|b| "lantern-save-e2e-1".clone_into(&mut b.encryption.scheme)),
        changed(&|b| "ffffffffffffffff".clone_into(&mut b.encryption.key_id)),
        changed(&|b| b.size = (64 << 20) + 1),
    ] {
        assert!(matches!(
            client.open_app_backup(FROSTLINE, &backup, &key),
            Err(Error::RefusedBackup(_))
        ));
    }
    let other = SaveKey::generate(&Random);
    assert!(client.open_app_backup(FROSTLINE, &good, &other).is_err());
    let traversal = changed(&|b| "../b_07".clone_into(&mut b.backup_id));
    assert!(client.open_app_backup(FROSTLINE, &traversal, &key).is_err());
    assert!(fake.asked().is_empty());

    assert_eq!(
        client.open_app_backup(FROSTLINE, &good, &key).unwrap(),
        b"lists"
    );
    assert_eq!(
        fake.asked(),
        [format!("GET /app-backups/{FROSTLINE}/b_07?platform=switch")]
    );
    // Bytes that are not the entry's.
    let wrong = changed(&|b| b.sha256 = "0".repeat(64));
    assert!(matches!(
        client.open_app_backup(FROSTLINE, &wrong, &key),
        Err(Error::Integrity(_))
    ));
    // Another app's backup, given for this one's by the server: it does not open.
    let mut lamp = good.clone();
    LAMP.clone_into(&mut lamp.homebrew);
    assert!(matches!(
        client.open_app_backup(LAMP, &lamp, &key),
        Err(Error::RefusedBackup(_))
    ));
}

// What a backup holds, and reading part of one.

#[test]
fn the_partial_reads_of_the_vectors() {
    // L-9.5-24
    let file = vectors();
    let cases = file["partial"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let backup = file["backups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["name"] == case["backup"])
            .unwrap();
        let (key, homebrew) = (key_of(backup), backup["homebrew"].as_str().unwrap());
        let header = make_app_header(
            &key,
            homebrew,
            &hex(backup, "file_key"),
            &hex(backup, "wrap_nonce"),
        )
        .unwrap();
        let mut data = encrypt_app(&key, homebrew, &content_of(backup), &header).unwrap();
        let size = case["size"].as_u64().unwrap();
        let length = usize::try_from(size).unwrap();
        if name == "A chunk given for another" {
            let one =
                usize::try_from(app_chunk_range(data.len() as u64, 0).unwrap().1).unwrap() + 1;
            let mut other = data[one..].to_vec();
            other.resize(other.len().max(one - HEADER), 0);
            data = [&data[..HEADER], &other, &data[one..]].concat();
        } else if length > data.len() {
            data.resize(length, 0);
        }
        let read = |range: &Value| {
            let at = |i: usize| usize::try_from(range[i].as_u64().unwrap()).unwrap();
            data[at(0)..=at(1)].to_vec()
        };
        let ranges = case["ranges"].as_object().unwrap();
        let open_all = || -> Result<Value> {
            let last = (app_chunk_count(size)? - 1).to_string();
            let Some(range) = ranges.get(&last) else {
                return Err(Error::RefusedBackup("the last chunk was not read".into()));
            };
            let mut chunks =
                AppBackupChunks::new(&key, homebrew, &data[..HEADER], size, &read(range))?;
            let mut opened = serde_json::Map::new();
            for (index, range) in ranges {
                let piece = chunks.chunk(index.parse().unwrap(), &read(range))?;
                opened.insert(index.clone(), json!(sha256_hex(&piece)));
            }
            Ok(Value::Object(opened))
        };
        if case["opens"].as_bool().unwrap() {
            assert_eq!(open_all().unwrap(), case["sha256"], "{name}");
        } else {
            assert!(matches!(open_all(), Err(Error::RefusedBackup(_))), "{name}");
        }
    }
}

#[test]
fn a_chunk_that_does_not_open_refuses_the_backup_for_good() {
    // L-9.5-24
    let key = SaveKey::generate(&Random);
    let header = new_app_header(&key, FROSTLINE, &Random).unwrap();
    let sealed = encrypt_app(&key, FROSTLINE, &vec![7; CHUNK + 1], &header).unwrap();
    let size = sealed.len() as u64;
    let (first, last) = (
        &sealed[HEADER..HEADER + CHUNK + TAG],
        &sealed[HEADER + CHUNK + TAG..],
    );
    let mut chunks = AppBackupChunks::new(&key, FROSTLINE, &sealed, size, last).unwrap();
    assert_eq!(
        (chunks.count(), chunks.content_size()),
        (2, CHUNK as u64 + 1)
    );
    assert!(chunks.chunk(2, first).is_err() && !chunks.is_refused());
    assert!(chunks.chunk(0, &first[1..]).is_err() && chunks.is_refused());
    assert!(matches!(
        chunks.chunk(0, first),
        Err(Error::RefusedBackup(_))
    ));
    for none in [
        0,
        HEADER as u64 + 15,
        HEADER as u64 + (CHUNK + TAG) as u64 + 15,
    ] {
        assert!(app_chunk_count(none).is_err(), "{none}");
    }
}

#[test]
fn what_it_holds_leaves_only_when_asked_for_and_agreed() {
    // L-9.5-26, L-9.5-28, L-9.5-31
    use AppBackupPartsAsk::{Optional, Proposed, Required};
    let key = SaveKey::generate(&Random);
    let sealed = seal(&key, "lists");
    let holds = AppBackupHolds {
        parts: &["activity", "settings"],
        app_version: "1.5.0",
    };
    let mut answer = entry("b_1", &sealed, &key.key_id());
    answer["schema"] = json!(1);
    for (limit, asked) in [
        (None, None),
        (Some("a_new_value"), None),
        (Some("optional"), Some(Optional)),
        (Some("proposed"), Some(Proposed)),
        (Some("required"), Some(Required)),
    ] {
        let limits = limit.map_or_else(|| json!({}), |v| json!({"app_backup_parts": v}));
        let kept = answer.clone();
        let (mut client, fake) = client(hello(1, &limits), move |_| document(201, &kept));
        assert_eq!(client.app_backup_parts().unwrap(), asked);
        client
            .send_app_backup_with(FROSTLINE, &sealed, None, &holds)
            .unwrap();
        let sent = fake.seen.lock().unwrap().pop().unwrap();
        assert_eq!(
            (
                sent.headers.get("Lantern-App-Backup-Parts"),
                sent.headers.get("Lantern-App-Version"),
            ),
            (asked.map(|_| "activity, settings"), asked.map(|_| "1.5.0"))
        );
        let bare = client.send_app_backup(FROSTLINE, &sealed, None);
        assert_eq!(bare.is_err(), asked == Some(Required));
    }
    assert!(Optional < Proposed && Proposed < Required);

    let (mut client, fake) = client(hello(1, &json!({"app_backup_parts": "required"})), |r| {
        panic!("sent {}", r.url)
    });
    let many: Vec<String> = (0..33).map(|n| format!("p{n}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let long = "a".repeat(65);
    for (parts, app_version) in [
        (&[][..], "1"),
        (&["Name"][..], "1"),
        (&["a", "a"][..], "1"),
        (&many[..], "1"),
        (&["activity"][..], ""),
        (&["activity"][..], " 1"),
        (&["activity"][..], long.as_str()),
    ] {
        let holds = AppBackupHolds { parts, app_version };
        let refused = client.send_app_backup_with(FROSTLINE, &sealed, None, &holds);
        assert!(refused.is_err(), "{parts:?} {app_version:?}");
    }
    assert!(client.send_app_backup(FROSTLINE, &sealed, None).is_err());
    assert!(fake.asked().is_empty());
}

#[test]
fn a_403_on_send_reads_the_handshake_again() {
    // L-9.5-34
    let key = SaveKey::generate(&Random);
    let sealed = seal(&key, "lists");
    let (mut client, fake) = client(hello(1, &json!({})), |_| {
        let problem = json!({"type": "about:blank", "title": "Forbidden", "status": 403,
            "code": "forbidden"});
        reply(
            403,
            "application/problem+json",
            problem.to_string().as_bytes(),
        )
    });
    let refused = client.send_app_backup(FROSTLINE, &sealed, None);
    assert!(matches!(refused, Err(Error::Problem(p)) if p.status == 403));
    let read = fake
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.url.contains("/.well-known/"))
        .count();
    assert_eq!(read, 2);
}

/// What a source answers to a `Range`, for a backup of one chunk.
#[test]
fn a_range_that_is_not_the_one_asked_is_refused() {
    let key = SaveKey::generate(&Random);
    let sealed = seal(&key, "lists");
    let good: AppBackup = serde_json::from_value(entry("b_07", &sealed, &key.key_id())).unwrap();
    let size = sealed.len();
    let whole = format!("bytes 0-{}/{size}", size - 1);
    let other_digest = content_digest(b"other");
    for (status, range, digest, length, opens) in [
        (206, Some(whole.clone()), None, size, true),
        (200, None, None, size, true),
        (
            206,
            Some(whole.clone()),
            Some(content_digest(&sealed)),
            size,
            true,
        ),
        (206, None, None, size, false),
        (
            206,
            Some(format!("bytes 0-{}/{size}", size - 2)),
            None,
            size,
            false,
        ),
        (
            206,
            Some(format!("bytes 0-{}/*", size - 1)),
            None,
            size,
            false,
        ),
        (206, Some(whole.clone()), None, size - 1, false),
        (206, Some(whole.clone()), None, size + 1, false),
        (206, Some(whole.clone()), Some(other_digest), size, false),
    ] {
        let mut body = sealed.clone();
        body.resize(length, 0);
        let (range_sent, digest_sent) = (range.clone(), digest.clone());
        let (mut client, _) = client(hello(1, &json!({})), move |_| {
            let mut headers = Headers::new();
            headers.set("Content-Type", "application/octet-stream");
            if let Some(range) = &range_sent {
                headers.set("Content-Range", range.clone());
            }
            if let Some(digest) = &digest_sent {
                headers.set("Repr-Digest", digest.clone());
            }
            Ok(Response {
                status,
                headers,
                spki: None,
                body: Box::new(Cursor::new(body.clone())),
            })
        });
        let reader = client.app_backup_reader(FROSTLINE, &good, &key);
        assert_eq!(
            reader.is_ok(),
            opens,
            "{status} {range:?} {digest:?} {length}"
        );
    }
}
