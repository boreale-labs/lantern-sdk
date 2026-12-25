//! Permits, for when the server is away (SPEC.md § 27): the specification's
//! vectors, on the side of the rules and of what a client keeps.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use lantern_protocol::bytes::{from_base64, from_hex};
use lantern_protocol::error::Error;
use lantern_protocol::generated::models::OfflineMirror;
use lantern_protocol::offline::{
    HOLDER_HEADER, HolderStep, KeptPermit, NO_CERTIFICATE, PERMIT_HEADER, PermitTerms, ServerStep,
    after_holder, check_permit, erases_permit, file_proof, files_root, permit_mirrors, proof_leads,
    read_card, read_permit, read_proof, read_withdrawn, sign_card, sign_permit, sign_withdrawn,
    vouched_for, without_server,
};
use lantern_protocol::problem::problem_error;
use lantern_protocol::signatures::DeviceKey;
use serde_json::{Value, json};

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

    fn uid(&self) -> &str {
        self.0["uid"].as_str().unwrap()
    }

    fn time(&self) -> i64 {
        self.0["time"].as_i64().unwrap()
    }

    fn key(&self) -> [u8; 32] {
        bytes(&self.0["key"]["public_key"])
    }

    fn signer(&self) -> DeviceKey {
        let seed = from_hex(self.0["key"]["seed"].as_str().unwrap()).unwrap();
        DeviceKey::from_seed(seed.try_into().unwrap())
    }

    fn kept(&self) -> KeptPermit {
        let files = strings(&self.list("permits")[0]["files"]);
        let permit = self.0["permit"].as_str().unwrap();
        KeptPermit::new(permit, self.uid(), self.key(), files).unwrap()
    }
}

fn bytes(value: &Value) -> [u8; 32] {
    from_base64(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn strings(value: &Value) -> Vec<String> {
    serde_json::from_value(value.clone()).unwrap()
}

#[test]
// L-27.4-4
fn a_list_and_its_tree() {
    let zero = "0".repeat(64);
    for case in Vectors::read().list("trees") {
        let (files, proofs) = (strings(&case["files"]), strings(&case["proofs"]));
        let root = case["root"].as_str().unwrap();
        assert_eq!(files_root(&files), root);
        let count = i64::try_from(files.len()).unwrap();
        for (at, sha) in files.iter().enumerate() {
            assert_eq!(file_proof(&files, sha).unwrap(), proofs[at]);
            let (place, path) = read_proof(&proofs[at]).unwrap();
            assert_eq!(usize::try_from(place).unwrap(), at);
            assert!(proof_leads(sha, place, count, &path, root));
            assert!(!proof_leads(&zero, place, count, &path, root));
            assert!(!proof_leads(sha, place, place, &path, root));
        }
        assert!(file_proof(&files, &zero).is_err());
    }
    let long = "1".repeat(2000);
    for wrong in [
        "",
        "0",
        "01;path=::",
        "0;path=:AA==:",
        "0;path=:A:",
        "-1;path=::",
        &long,
    ] {
        assert_eq!(read_proof(wrong), None, "{wrong:.20}");
    }
}

#[test]
// L-27.2-2, L-27.5-7, L-27.5-8, L-27.6-1, L-27.6-2, L-27.6-5
fn what_a_client_keeps_sends_and_does() {
    let v = Vectors::read();
    let key = v.key();
    for case in v.list("permits") {
        let device_key = bytes(&case["device_key"]);
        let terms = PermitTerms {
            uid: v.uid(),
            key: &key,
            device_key: &device_key,
            lifetime: v.0["lifetime"].as_i64().unwrap(),
            now: v.time(),
        };
        let permit = case["permit"].as_str().unwrap();
        let problem = check_permit(permit, &strings(&case["files"]), &terms)
            .err()
            .map(|e| e.to_string());
        assert_eq!(
            problem.as_deref(),
            case["problem"].as_str(),
            "{}",
            case["name"]
        );
    }
    for case in v.list("cards") {
        let vouched = vouched_for(
            case["card"].as_str().unwrap_or(""),
            v.uid(),
            &key,
            case["peer"].as_str(),
            case["presented_spki"].as_str(),
            v.time(),
        );
        assert_eq!(
            Some(vouched),
            case["vouched_for"].as_bool(),
            "{}",
            case["name"]
        );
    }
    for case in v.list("server") {
        let status = case["status"].as_u64().and_then(|s| u16::try_from(s).ok());
        let status = status.filter(|s| *s != 0);
        let code = case["code"].as_str().filter(|c| !c.is_empty());
        let does = match without_server(status, code) {
            ServerStep::Server => "server",
            ServerStep::Permit => "permit",
            ServerStep::Erase => "erase",
        };
        assert_eq!(does, case["does"], "{case}");
        if let Some(status) = status {
            let body = json!({"schema": 1, "title": "No", "status": status, "code": code.unwrap_or("other")});
            let error = Error::from(problem_error(status, body.to_string().as_bytes(), None));
            assert_eq!(erases_permit(&error), does == "erase", "{case}");
        }
    }
    assert!(!erases_permit(&Error::Transport("no answer".to_owned())));
    for case in v.list("holders") {
        let does = match after_holder(
            case["status"].as_u64().and_then(|s| u16::try_from(s).ok()),
            case["signed_at"].as_i64().unwrap(),
            case["date"].as_i64().filter(|d| *d != 0),
            case["again"].as_bool().unwrap(),
        ) {
            HolderStep::Keep => "keep",
            HolderStep::Sign => "sign",
            HolderStep::Next => "next",
        };
        assert_eq!(does, case["does"], "{case}");
    }
}

#[test]
// L-27.1-1, L-27.3-1, L-27.4-6
fn the_statements_are_made_again_to_the_byte() {
    let v = Vectors::read();
    let (uid, key, signer) = (v.uid(), v.key(), v.signer());
    let text = v.0["permit"].as_str().unwrap();
    let mut permit = read_permit(text, uid, &key).unwrap();
    assert_eq!(sign_permit(&signer, &permit).unwrap(), text);
    permit.account = "north".to_owned();
    assert!(sign_permit(&signer, &permit).is_err());
    let text = v.list("cards")[0]["card"].as_str().unwrap();
    let mut card = read_card(text, uid, &key).unwrap();
    assert_eq!(sign_card(&signer, &card).unwrap(), text);
    card.spki = "nope".to_owned();
    assert!(sign_card(&signer, &card).is_err());
    let said = &v.list("requests")[0]["withdrawn"];
    let withdrawn = read_withdrawn(said.to_string().as_bytes(), uid, &key).unwrap();
    let again = sign_withdrawn(&signer, uid, &withdrawn).unwrap();
    assert_eq!(&serde_json::to_value(again).unwrap(), said);
    let mut newer = said.clone();
    newer["schema"] = json!(2);
    for wrong in [Value::Null, json!([]), json!({}), newer] {
        assert_eq!(
            read_withdrawn(wrong.to_string().as_bytes(), uid, &key),
            None
        );
    }
}

#[test]
// L-27.6-8
fn a_kept_permit_is_read_as_it_was_written_and_only_whole() {
    let v = Vectors::read();
    let mut kept = v.kept();
    let mirror = |url: &str, spki: Option<String>| {
        let mut m = OfflineMirror::default();
        (m.url, m.spki) = (url.to_owned(), spki);
        m
    };
    kept.mirrors = vec![
        mirror("https://north.example.org/lantern", None),
        mirror("https://south.example.org", Some("ab".repeat(32))),
    ];
    (kept.peers, kept.asked) = (true, v.time());
    let text = kept.to_json().unwrap();
    assert_eq!(KeptPermit::from_json(text.as_bytes()).unwrap(), kept);
    let first = kept.files()[0].clone();
    assert!(kept.lists(&first) && !kept.lists(&"0".repeat(64)));
    let end = kept.says().exp;
    assert!(kept.good(end - 1) && !kept.good(end));

    let device = DeviceKey::from_seed([9; 32]);
    let sign = |sha: &str| {
        let url = "https://north.example.org/x";
        kept.headers(
            &device,
            sha,
            "GET",
            url,
            None,
            1_793_345_400,
            &"n".repeat(22),
        )
    };
    let headers = sign(&first).unwrap();
    assert_eq!(headers.get(HOLDER_HEADER), Some(NO_CERTIFICATE));
    assert_eq!(headers.get(PERMIT_HEADER), Some(kept.permit()));
    let covered = r#"("@method" "@target-uri" "lantern-permit" "lantern-proof" "lantern-holder")"#;
    assert!(headers.get("Signature-Input").unwrap().contains(covered));
    assert!(sign(&"0".repeat(64)).is_err());

    let other = device.public_key_base64();
    for (what, from, to) in [
        ("a file less", format!("\"{first}\","), String::new()),
        (
            "another server",
            v.uid().to_owned(),
            "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23".to_owned(),
        ),
        ("another grant key", v.signer().public_key_base64(), other),
        (
            "a newer schema",
            "\"schema\":1".to_owned(),
            "\"schema\":2".to_owned(),
        ),
    ] {
        let wrong = text.replacen(&from, &to, 1);
        assert_ne!(wrong, text, "{what}");
        let error = KeptPermit::from_json(wrong.as_bytes()).unwrap_err();
        let newer = matches!(error, Error::NewerSchema { .. });
        assert_eq!(newer, what == "a newer schema", "{what}: {error}");
    }
    assert!(KeptPermit::from_json(b"null").is_err());
}

#[test]
// L-27.1-5
fn the_mirrors_a_client_may_ask() {
    let good = "ab".repeat(32);
    let said: Vec<OfflineMirror> = serde_json::from_value(json!([
        {"url": "http://192.0.2.4/lantern"},
        {"url": "https://north.example.org/lantern/", "spki": good},
        {"url": "https://south.example.org", "spki": "nope"},
        {"url": "https://east.example.org?x=1"},
        {"url": "https://west.example.org"},
    ]))
    .unwrap();
    let got = serde_json::to_value(permit_mirrors(&said)).unwrap();
    assert_eq!(
        got,
        json!([{"url": "https://north.example.org/lantern", "spki": good}, {"url": "https://west.example.org"}])
    );
}
