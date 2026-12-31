//! Saves between consoles (SPEC.md § 9.6): the specification's vectors
//! (`vectors/save-lineage.json`) and what the client sends and reads, against a
//! scripted server.

#![cfg(feature = "e2e")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::assigning_clones,
    clippy::unnecessary_wraps
)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::bytes::{from_base64, from_hex};
use lantern_protocol::client::{Client, ClientOptions, Entropy, SaveDetails, SaveMeta};
use lantern_protocol::digest::{sha256, sha256_hex};
use lantern_protocol::e2e::{SaveBlock, SaveKey, make_sealed_block, read_block, seal_block};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::Save;
use lantern_protocol::lineage::{Conclusion, SaveFile, conclude, content_sha256, new_person_id};
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

const GAME: &str = "0100ABCD00010000";

/// Different bytes on every call.
struct Counter(AtomicU64);

impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        let n = self.0.fetch_add(1, Ordering::SeqCst).to_le_bytes();
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n[i % 8];
        }
    }
}

fn counter() -> Counter {
    Counter(AtomicU64::new(1))
}

fn vectors() -> Value {
    let path = format!(
        "{}/../spec/vectors/save-lineage.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().unwrap()
}

fn parents_of(value: &Value) -> Option<Vec<String>> {
    serde_json::from_value(value["parents"].clone()).unwrap()
}

fn entry_of(value: &Value, sealed: &str) -> Save {
    let mut entry = Save::default();
    entry.platform = text(value, "platform").to_owned();
    entry.title_id = text(value, "title_id").to_owned();
    entry.sha256 = text(value, "sha256").to_owned();
    entry.parents = parents_of(value);
    entry.sealed = Some(sealed.to_owned());
    entry
}

#[test]
fn the_vectors_block_is_made_byte_for_byte_and_read() {
    let file = vectors();
    let key = SaveKey::from_bytes(&from_hex(text(&file, "save_key")).unwrap()).unwrap();
    let case = &file["sealed"];
    let entry = entry_of(&case["entry"], text(case, "sealed"));
    let made = make_sealed_block(
        &key,
        &entry.platform,
        &entry.title_id,
        text(case, "block").as_bytes(),
        &from_hex(text(case, "file_key")).unwrap(),
        &from_hex(text(case, "wrap_nonce")).unwrap(),
    )
    .unwrap();
    assert_eq!(made, text(case, "sealed"));
    let block = read_block(&key, &entry).unwrap();
    let said: Value = serde_json::from_str(text(case, "block")).unwrap();
    assert_eq!(serde_json::to_value(&block).unwrap(), said);
    let other = SaveKey::from_bytes(&[7; 32]).unwrap();
    assert_eq!(read_block(&other, &entry), None);
}

#[test]
fn the_vectors_refused_blocks_are_ignored() {
    let file = vectors();
    let key = SaveKey::from_bytes(&from_hex(text(&file, "save_key")).unwrap()).unwrap();
    let cases = file["refused"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let entry = entry_of(&case["entry"], text(case, "sealed"));
        assert_eq!(read_block(&key, &entry), None, "{}", case["name"]);
    }
}

#[test]
fn a_block_of_any_form_never_fails() {
    let key = SaveKey::from_bytes(&[3; 32]).unwrap();
    let entropy = counter();
    let mut entry = Save::default();
    entry.platform = "switch".to_owned();
    entry.title_id = GAME.to_owned();
    entry.sha256 = sha256_hex(b"backup");
    assert_eq!(read_block(&key, &entry), None);
    for sealed in ["", "AAAA", "not base64", &"A".repeat(2000)] {
        entry.sealed = Some(sealed.to_owned());
        assert_eq!(read_block(&key, &entry), None);
    }
    // Without parents, the block says none; an empty list is another thing.
    let block = SaveBlock::new(&entry.sha256, None);
    entry.sealed = Some(seal_block(&key, "switch", GAME, &block, &entropy).unwrap());
    assert_eq!(read_block(&key, &entry), Some(block.clone()));
    entry.parents = Some(Vec::new());
    assert_eq!(read_block(&key, &entry), None);
    // Two seals of one block differ.
    assert_ne!(
        seal_block(&key, "switch", GAME, &block, &entropy).unwrap(),
        seal_block(&key, "switch", GAME, &block, &entropy).unwrap()
    );
    let mut large = block;
    large.name = Some("x".repeat(1024));
    assert!(seal_block(&key, "switch", GAME, &large, &entropy).is_err());
}

#[test]
fn the_vectors_contents_and_conclusions() {
    let file = vectors();
    for case in file["contents"].as_array().unwrap() {
        let mut files: Vec<SaveFile> = case["files"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(path, data)| {
                let data = from_hex(data.as_str().unwrap()).unwrap();
                SaveFile {
                    path: path.clone(),
                    size: data.len() as u64,
                    sha256: sha256(&data),
                }
            })
            .collect();
        files.reverse(); // any order
        assert_eq!(
            content_sha256(files),
            text(case, "content_sha256"),
            "{}",
            case["name"]
        );
    }
    for case in file["cases"].as_array().unwrap() {
        let entries: Vec<Save> = case["backups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| {
                let mut save = Save::default();
                save.save_id = text(b, "save_id").to_owned();
                save.parents = parents_of(b);
                save
            })
            .collect();
        let of = &case["of"];
        let expected = match text(case, "concludes") {
            "same" => Conclusion::Same(of.as_str().unwrap().to_owned()),
            "newer" => Conclusion::Newer(of.as_str().unwrap().to_owned()),
            "ask" => Conclusion::Ask(serde_json::from_value(of.clone()).unwrap()),
            other => Conclusion::Ask(vec![other.to_owned()]),
        };
        assert_eq!(
            conclude(&entries, case["base"].as_str()),
            expected,
            "{}",
            case["name"]
        );
    }
}

#[test]
fn a_person_id_is_32_hex_digits() {
    let entropy = counter();
    let (one, two) = (new_person_id(&entropy), new_person_id(&entropy));
    assert_ne!(one, two);
    assert_eq!(one.len(), 32);
    assert!(one.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
}

/// A server that keeps what it is sent, in its requests.
#[derive(Clone, Default)]
struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    full: bool,
}

fn answer(status: u16, body: &Value) -> Result<Response> {
    let mut headers = Headers::new();
    headers.set("Content-Type", "application/json");
    Ok(Response {
        status,
        headers,
        spki: None,
        body: Box::new(std::io::Cursor::new(serde_json::to_vec(body).unwrap())),
    })
}

fn saved() -> Value {
    json!({
        "schema": 1, "platform": "switch", "title_id": GAME, "save_id": "s_09",
        "created": "2026-12-04T15:20:00Z", "size": 1, "sha256": "0".repeat(64),
        "parents": [], "sealed": "TFROU0VBTDE="
    })
}

impl Transport for Fake {
    fn send(&self, request: &Request, _timeout: Duration) -> Result<Response> {
        self.seen.lock().unwrap().push(request.clone());
        if request.url.contains("/.well-known/") {
            let path = format!(
                "{}/../spec/examples/v1/handshake.json",
                env!("CARGO_MANIFEST_DIR")
            );
            let mut hello: Value =
                serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            hello["limits"]["save_lineage"] = json!(true);
            hello["limits"]["saves_total_size"] = json!(2048);
            return answer(200, &hello);
        }
        if self.full {
            let mut reply = answer(
                413,
                &json!({"type": "about:blank", "title": "Too large", "status": 413, "code": "too_large"}),
            )?;
            reply
                .headers
                .set("Content-Type", "application/problem+json");
            return Ok(reply);
        }
        if request.method == "POST" && request.url.contains("/uploads") {
            return answer(
                201,
                &json!({
                    "schema": 1, "upload": "https://shelf.example.org/api/lantern/v1/uploads/u_1",
                    "chunk_size": 1_048_576, "offset": 0, "expires": "2026-12-05T15:20:00Z"
                }),
            );
        }
        if request.method == "GET" {
            return answer(200, &json!({"schema": 1, "saves": [saved()]}));
        }
        answer(201, &saved())
    }
}

fn client(fake: &Fake) -> Client<Fake> {
    let mut options = ClientOptions::new(Arc::new(counter()));
    options.platform = Some("switch".to_owned());
    let mut client = Client::new("https://shelf.example.org", fake.clone(), options).unwrap();
    client.set_token(Some("et_example"), None).unwrap();
    client
}

fn last(fake: &Fake) -> Request {
    fake.seen.lock().unwrap().last().unwrap().clone()
}

fn meta(parents: Option<&[&str]>) -> SaveMeta {
    SaveMeta {
        parents: parents.map(|p| p.iter().map(|s| (*s).to_owned()).collect()),
        ..SaveMeta::default()
    }
}

#[test]
fn a_request_says_its_parents_absent_empty_or_named() {
    let fake = Fake::default();
    let mut client = client(&fake);
    for (parents, header) in [
        (None, None),
        (Some(&[][..]), Some("none")),
        (Some(&["s_1", "s_2"][..]), Some("s_1,s_2")),
    ] {
        client
            .save_upload(GAME, b"PK\x03\x04", &meta(parents), None)
            .unwrap();
        assert_eq!(last(&fake).headers.get("Lantern-Save-Parents"), header);
        assert_eq!(last(&fake).headers.get("Lantern-Save-Sealed"), None);
        client
            .upload_start(GAME, b"PK\x03\x04", &meta(parents), None)
            .unwrap();
        let body: Value = serde_json::from_slice(&last(&fake).body).unwrap();
        assert_eq!(body.get("parents"), parents.map(|p| json!(p)).as_ref());
    }
    let mut sealed = meta(None);
    sealed.sealed = Some("TFROU0VBTDE=".to_owned());
    client
        .save_upload(GAME, b"PK\x03\x04", &sealed, None)
        .unwrap();
    assert_eq!(
        last(&fake).headers.get("Lantern-Save-Sealed"),
        Some("TFROU0VBTDE=")
    );
    for bad in [
        &["a", "a"][..],
        &["a b"][..],
        &["1", "2", "3", "4", "5", "6", "7", "8", "9"][..],
    ] {
        assert!(
            client
                .save_upload(GAME, b"PK\x03\x04", &meta(Some(bad)), None)
                .is_err()
        );
    }
    // Nothing is sealed of a backup in clear.
    let mut told = meta(None);
    told.details = Some(SaveDetails::default());
    assert!(
        client
            .save_upload(GAME, b"PK\x03\x04", &told, None)
            .is_err()
    );
}

#[test]
fn an_encrypted_send_seals_what_it_says_with_what_it_sends() {
    let fake = Fake::default();
    let mut client = client(&fake);
    let key = SaveKey::from_bytes(&[5; 32]).unwrap();
    let mut said = meta(Some(&["s_1"]));
    said.details = Some(SaveDetails {
        person: Some("5f0c9a1e7b3d4c2a8e6f1b9d0a4c7e35".to_owned()),
        name: Some("Lea".to_owned()),
        content_sha256: Some(content_sha256([])),
        copy: Some("a".repeat(32)),
        copy_parents: Some(vec!["b".repeat(32)]),
    });
    let mut entry = Save::default();
    entry.platform = "switch".to_owned();
    entry.title_id = GAME.to_owned();
    entry.parents = Some(vec!["s_1".to_owned()]);

    client
        .save_upload_encrypted(GAME, b"PK\x03\x04", &key, &said, None)
        .unwrap();
    let sent = last(&fake);
    entry.sha256 = sha256_hex(&sent.body);
    entry.sealed = sent.headers.get("Lantern-Save-Sealed").map(str::to_owned);
    assert!(from_base64(entry.sealed.as_deref().unwrap()).is_some());
    let block = read_block(&key, &entry).unwrap();
    assert_eq!(block.name.as_deref(), Some("Lea"));
    assert_eq!(block.copy, Some("a".repeat(32)));
    assert_eq!(block.copy_parents, Some(vec!["b".repeat(32)]));

    client
        .save_upload_encrypted_resumable(GAME, b"PK\x03\x04", &key, &said, None, 0)
        .unwrap();
    let seen = fake.seen.lock().unwrap().clone();
    let open = seen.iter().rfind(|r| r.url.ends_with("/uploads")).unwrap();
    let body: Value = serde_json::from_slice(&open.body).unwrap();
    entry.sha256 = text(&body, "sha256").to_owned();
    entry.sealed = Some(text(&body, "sealed").to_owned());
    assert_eq!(body["parents"], json!(["s_1"]));
    assert!(read_block(&key, &entry).is_some());
}

#[test]
fn a_listing_gives_both_back_the_limits_are_read_and_a_full_account_says_so() {
    let fake = Fake::default();
    let mut client = client(&fake);
    let limits = client.handshake().unwrap().limits.unwrap();
    assert_eq!(limits.save_lineage, Some(true));
    assert_eq!(limits.saves_total_size, Some(2048));
    let listed = client.saves(None, None).unwrap().saves;
    assert_eq!(listed[0].parents, Some(Vec::new()));
    assert_eq!(listed[0].sealed.as_deref(), Some("TFROU0VBTDE="));
    let mut full = fake.clone();
    full.full = true;
    let mut client = self::client(&full);
    let refused = client.save_upload(GAME, b"PK\x03\x04", &SaveMeta::default(), None);
    assert!(matches!(refused, Err(Error::Problem(p)) if p.status == 413));
}

// The copy a backup is (L-9.6-11 to L-9.6-13).
#[test]
fn the_vectors_copies_are_made_byte_for_byte_and_read() {
    let file = vectors();
    let key = SaveKey::from_bytes(&from_hex(text(&file, "save_key")).unwrap()).unwrap();
    let sealed = &file["sealed"];
    let cases = file["copies"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let entry = entry_of(&sealed["entry"], text(case, "sealed"));
        let made = make_sealed_block(
            &key,
            &entry.platform,
            &entry.title_id,
            text(case, "block").as_bytes(),
            &from_hex(text(sealed, "file_key")).unwrap(),
            &from_hex(text(sealed, "wrap_nonce")).unwrap(),
        )
        .unwrap();
        assert_eq!(made, text(case, "sealed"), "{}", case["name"]);
        let block = read_block(&key, &entry).unwrap();
        assert_eq!(block.name.as_deref(), Some("Lea"));
        assert_eq!(json!(block.copy), case["copy"], "{}", case["name"]);
        assert_eq!(
            json!(block.copy_parents),
            case["copy_parents"],
            "{}",
            case["name"]
        );
    }
}

#[test]
fn the_oldest_copy_parents_go_first_then_the_field() {
    let key = SaveKey::from_bytes(&[3; 32]).unwrap();
    let entropy = counter();
    let ids: Vec<String> = (0..10).map(|n| format!("{n:032x}")).collect();
    let mut entry = Save::default();
    entry.platform = "switch".to_owned();
    entry.title_id = GAME.to_owned();
    entry.sha256 = sha256_hex(b"backup");
    entry.parents = Some(vec!["s_03".to_owned()]);
    let mut read = |line: Vec<String>, name: usize| {
        let mut block = SaveBlock::new(&entry.sha256, entry.parents.clone());
        block.name = Some("x".repeat(name));
        block.copy = Some("a".repeat(32));
        block.copy_parents = Some(line);
        entry.sealed = Some(seal_block(&key, "switch", GAME, &block, &entropy).unwrap());
        let said = read_block(&key, &entry).unwrap();
        assert_eq!(said.copy, block.copy);
        said.copy_parents
    };
    assert_eq!(read(ids.clone(), 1), Some(ids[..8].to_vec()));
    let some = read(ids.clone(), 700).unwrap();
    assert!(!some.is_empty() && some.len() < 8 && ids.starts_with(&some));
    assert_eq!(read(ids.clone(), 840), None);
    assert_eq!(read(Vec::new(), 1), Some(Vec::new()));
    let mut bad = SaveBlock::new(&sha256_hex(b"backup"), None);
    bad.copy = Some("A".repeat(32));
    assert!(seal_block(&key, "switch", GAME, &bad, &entropy).is_err());
    bad.copy = None;
    bad.copy_parents = Some(vec!["no".to_owned()]);
    assert!(seal_block(&key, "switch", GAME, &bad, &entropy).is_err());
}
