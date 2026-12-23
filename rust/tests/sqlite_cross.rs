//! The files of the stores in `SQLite`, on both sides: what the Python library's
//! own stores write is read here, and they read what is written here
//! (`typescript/test/fixtures/sqlite_cross.py`, which the other libraries use too).
//!
//! It needs a Python with `cryptography`: `LANTERN_PYTHON` names it, and the
//! tests are skipped without it.

#![cfg(feature = "sqlite")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::Command;

use lantern_protocol::digest::sha256_hex;
use lantern_protocol::generated::models::{MessageAction, MessageBlock};
use lantern_protocol::server::{
    ActivityStore, MessageStore, Rankings, SqliteActivity, SqliteMessages, SqliteTelemetry,
    StoredActivity, StoredImage, StoredMessage, StoredTelemetry, Subject, Target, TelemetryHistory,
    TelemetryKey, TelemetryStore,
};
use serde_json::{Map, Value, json};

/// 2026-11-07T11:00:00Z.
const ELEVEN: i64 = 1_794_049_200;
/// 2099-01-01T00:00:00Z.
const LATER: i64 = 4_070_908_800;
const GAME: &str = "0100000000000001";

fn python() -> Option<String> {
    let python = std::env::var("LANTERN_PYTHON").ok();
    if python.is_none() {
        // A run that lost its Python must not pass by checking nothing
        assert!(
            std::env::var("CI").as_deref() != Ok("true")
                || std::env::var("LANTERN_PYTHON_OPTIONAL").is_ok(),
            "LANTERN_PYTHON is not set under CI: no Python store to compare with"
        );
        eprintln!("LANTERN_PYTHON is not set: no Python store to compare with");
    }
    python
}

fn run(python: &str, action: &str, kind: &str, path: &Path) -> Vec<u8> {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../typescript/test/fixtures/sqlite_cross.py");
    let output = Command::new(python)
        .arg(fixture)
        .args([action, kind])
        .arg(path)
        .env("PYTHONUTF8", "1")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{action} {kind}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// `write` fills a file as the Python side does, and `check` reads one of theirs.
fn both_ways(kind: &str, write: impl Fn(&Path), check: impl Fn(&Path)) {
    let Some(python) = python() else {
        return;
    };
    let folder: PathBuf =
        std::env::temp_dir().join(format!("lantern-cross-{kind}-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let (theirs, ours) = (folder.join("python.sqlite3"), folder.join("rust.sqlite3"));
    run(&python, "write", kind, &theirs);
    write(&ours);
    let read = |path: &Path| -> Value {
        serde_json::from_slice(&run(&python, "read", kind, path)).unwrap()
    };
    assert_eq!(read(&ours), read(&theirs), "what Python reads of {kind}");
    check(&theirs);
    check(&ours);
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn the_activity() {
    let whole = || {
        let mut first = StoredActivity::new("a_1", "lea", "download", ELEVEN, "console", "d_1");
        first.platform = Some("switch".to_owned());
        first.title_id = Some(GAME.to_owned());
        first.name = Some("Frostline".to_owned());
        let out = StoredActivity::new("a_2", "lea", "signed_out", ELEVEN + 1800, "tablet", "d_2");
        [first, out]
    };
    both_ways(
        "activity",
        |path| {
            let store = SqliteActivity::open(path).unwrap();
            for item in whole() {
                assert!(store.add(item, 0).unwrap());
            }
        },
        |path| {
            let mut found = SqliteActivity::open(path)
                .unwrap()
                .activity("lea", 0)
                .unwrap();
            found.reverse();
            let [mut first, mut out] = whole();
            (first.seq, out.seq) = (1, 2);
            assert_eq!(found, [first, out]);
        },
    );
}

#[test]
fn the_messages() {
    let whole = || {
        let mut asked = StoredMessage::new(
            "m_1",
            "account",
            "lea",
            Some("lea"),
            "client-0000000001",
            ELEVEN,
            "Is it coming?\nThanks",
        );
        asked.language = Some("en".to_owned());
        asked.device = Some("console".to_owned());
        asked.subject = Some(Subject {
            kind: "title".to_owned(),
            platform: "switch".to_owned(),
            ident: GAME.to_owned(),
        });
        let mut said = StoredMessage::new(
            "m_2",
            "server",
            "ada",
            None,
            "client-0000000002",
            ELEVEN + 1800,
            "Tonight.",
        );
        said.level = Some("important".to_owned());
        said.expires = Some(LATER);
        said.author = Some("Ada".to_owned());
        [asked, said]
    };
    both_ways(
        "messages",
        |path| {
            let store = SqliteMessages::open(path).unwrap();
            for message in whole() {
                store
                    .add(message, &["lea".to_owned(), "ada".to_owned()], None)
                    .unwrap();
            }
            assert!(store.mark_read("lea", 1).unwrap());
            store.hide("lea", "m_1").unwrap();
        },
        |path| {
            let store = SqliteMessages::open(path).unwrap();
            let [mut asked, mut said] = whole();
            (asked.seq, said.seq) = (1, 2);
            assert_eq!(store.every(None).unwrap(), [asked, said.clone()]);
            assert_eq!(store.view("lea").unwrap(), [said.clone()]);
            assert_eq!(store.view("ada").unwrap(), [said]);
            assert_eq!(store.read_up_to("lea").unwrap(), 1);
        },
    );
}

/// What a message holds beyond a text: its parts, its image, and what the accounts
/// said of it (SPEC.md § 5.9).
#[test]
fn the_rich_messages() {
    let data = b"a picture";
    let image = StoredImage {
        sha256: sha256_hex(data),
        media_type: "image/png".to_owned(),
        width: 128,
        height: 72,
        size: data.len(),
    };
    let whole = || {
        let mut said = StoredMessage::new(
            "m_1",
            "server",
            "ada",
            None,
            "client-0000000001",
            ELEVEN + 1800,
            "Été",
        );
        said.level = Some("quiet".to_owned());
        said.display = Some("list".to_owned());
        said.rich = Some(vec![MessageBlock::paragraph(&[("Été", true)])]);
        said.image = Some(sha256_hex(data));
        said.actions = Some(vec![MessageAction::answer(&[
            ("yes", "Oui"),
            ("no", "Non"),
        ])]);
        said
    };
    both_ways(
        "rich-messages",
        |path| {
            let store = SqliteMessages::open(path).unwrap();
            store.keep_image(&image, data, ELEVEN).unwrap();
            store
                .add(whole(), &["lea".to_owned(), "ada".to_owned()], None)
                .unwrap();
            store.share_views("lea", true).unwrap();
            store
                .saw("lea", &["m_1".to_owned()], ELEVEN + 1860)
                .unwrap();
            assert!(store.answer("lea", "m_1", "yes", ELEVEN + 1920).unwrap());
            store.hide("lea", "m_1").unwrap();
        },
        |path| {
            let store = SqliteMessages::open(path).unwrap();
            let mut said = whole();
            said.seq = 1;
            assert_eq!(store.every(None).unwrap(), [said.clone()]);
            assert_eq!(store.view("ada").unwrap(), [said]);
            assert_eq!(store.view("lea").unwrap(), []);
            assert_eq!(store.image(&image.sha256).unwrap(), Some(image.clone()));
            assert_eq!(
                store.image_data(&image.sha256).unwrap().as_deref(),
                Some(&data[..])
            );
            assert_eq!(store.answers("lea").unwrap()["m_1"], "yes");
            assert!(store.shares_views("lea").unwrap());
            assert!(!store.shares_views("ada").unwrap());
            let whom: Vec<_> = store
                .recipients("m_1")
                .unwrap()
                .into_iter()
                .map(|r| (r.user, r.views, r.seen, r.choice, r.answered))
                .collect();
            assert_eq!(
                whom,
                [
                    ("ada".to_owned(), false, None, None, None),
                    (
                        "lea".to_owned(),
                        true,
                        Some(ELEVEN + 1860),
                        Some("yes".to_owned()),
                        Some(ELEVEN + 1920)
                    ),
                ]
            );
        },
    );
}

/// The consoles messages were chosen for: two, one and none, then the second stops
/// (SPEC.md § 5.9).
#[test]
fn the_consoles_of_messages() {
    let salon = Target {
        console: "k7Xc2Rj9TqLw4VbZs81NfA".to_owned(),
        homebrew: "org.example.exampleshelf".to_owned(),
        device: "Console du salon d'été".to_owned(),
    };
    let deck = Target {
        console: "Hq3mUe5YpB0dWt6KoGx9Cr".to_owned(),
        homebrew: "org.example.frostline-notes".to_owned(),
        device: "Deck".to_owned(),
    };
    both_ways(
        "message-targets",
        |path| {
            let store = SqliteMessages::open(path).unwrap();
            let both = [salon.clone(), deck.clone()];
            for (n, targets) in [Some(&both[..]), Some(&both[1..]), None]
                .into_iter()
                .enumerate()
            {
                let (id, client) = (format!("m_{}", n + 1), format!("client-{:010}", n + 1));
                let user = Some("lea");
                let at = ELEVEN + 1800;
                let said = StoredMessage::new(&id, "server", "ada", user, &client, at, "Hello");
                store.add(said, &[], targets).unwrap();
            }
            let key = TelemetryKey::new("lea", &deck.console, &deck.homebrew);
            store.untarget(Some(&key)).unwrap();
        },
        |path| {
            let store = SqliteMessages::open(path).unwrap();
            let named = store.targets(Some("lea")).unwrap();
            assert_eq!(named.len(), 2);
            assert_eq!(named["m_1"], std::slice::from_ref(&salon));
            assert!(named["m_2"].is_empty());
            assert_eq!(store.every(None).unwrap().len(), 3);
        },
    );
}

fn object(value: Value) -> Map<String, Value> {
    serde_json::from_value(value).unwrap()
}

/// What the rankings add to that file: the number of accounts a user was told, and the last count
/// (SPEC.md § 5.10).
#[test]
fn the_rankings() {
    let key = TelemetryKey::new("lea", "k7Xc2Rj9TqLw4VbZs81NfA", "org.example.exampleshelf");
    let kept = object(json!({
        "calculated": "2026-12-21",
        "period": ["2026-W48", "2026-W51"],
        "accounts": 3,
        "kinds": {"most-played": [["switch", "0100ABCD00010000"]]},
    }));
    both_ways(
        "rankings",
        |path| {
            let store = SqliteTelemetry::open(path).unwrap();
            // 2026-12-22T19:30:00Z
            let consent = "Zk3vQ0s1T9bXhR7mWc2LpA";
            let mut entry = StoredTelemetry::new(key.clone(), "switch", consent, 1_797_967_800);
            entry.uses = vec!["rankings".to_owned()];
            entry.rankings_accounts = Some(3);
            store
                .save(entry, &object(json!({"app": {}})), None)
                .unwrap();
            store.keep_rankings(Some(&kept)).unwrap();
        },
        |path| {
            let store = SqliteTelemetry::open(path).unwrap();
            let told: Vec<_> = store.entries(None).unwrap();
            let told: Vec<_> = told.iter().map(|e| e.rankings_accounts).collect();
            assert_eq!(told, [Some(3)]);
            assert_eq!(store.rankings().unwrap().as_ref(), Some(&kept));
            let read = Rankings::from_json(&kept).unwrap();
            assert_eq!(read.to_json(), kept);
            assert_eq!(read.kinds["most-played"].len(), 1);
        },
    );
}

/// An entry with its history, one without, and an agreement that ended (SPEC.md § 5.10).
#[test]
fn the_telemetry() {
    const CONSENT: &str = "Zk3vQ0s1T9bXhR7mWc2LpA";
    let words = |of: &[&str]| -> Vec<String> { of.iter().map(|w| (*w).to_owned()).collect() };
    let shelf = "org.example.exampleshelf";
    let mine = TelemetryKey::new("lea", "k7Xc2Rj9TqLw4VbZs81NfA", shelf);
    let stopped = TelemetryKey::new("lea", "Hq3mUe5YpB0dWt6KoGx9Cr", shelf);
    let document = object(json!({
        "app": {"name": "Étagère", "version": "2.7.0"},
        "system": {"version": "23.0.1"},
    }));
    let bare = object(json!({"app": {}}));
    let history = TelemetryHistory::from_json(&json!({
        "changes": [{"day": "2026-12-01", "part": "system", "after": {"version": "23.0.1"}}],
        "play": {"2026-W51": {"0100ABCD00010000": 340}},
    }));
    let whole = || {
        // 2026-12-22T19:30:00Z
        let mut entry = StoredTelemetry::new(mine.clone(), "switch", CONSENT, 1_797_967_800);
        entry.device = "Console du salon".to_owned();
        entry.device_id = "d_1".to_owned();
        entry.uses = words(&["view", "history"]);
        entry.sections = words(&["system"]);
        entry.refused = words(&["apps", "play"]);
        entry.stopped = words(&["messages"]);
        (entry.size, entry.history_size) = (75, 120);
        entry.since = Some("2026-12-01".to_owned());
        let mut plain = entry.clone();
        plain.key.homebrew = "org.example.frostline-notes".to_owned();
        (plain.since, plain.history_days, plain.history_size) = (None, Some(30), 0);
        [entry, plain]
    };
    both_ways(
        "telemetry",
        |path| {
            let store = SqliteTelemetry::open(path).unwrap();
            let [entry, plain] = whole();
            let mut gone = entry.clone();
            gone.key = stopped.clone();
            store.save(entry, &document, Some(&history)).unwrap();
            store.save(plain, &bare, None).unwrap();
            store.save(gone, &document, None).unwrap();
            store.drop(&stopped, Some(CONSENT)).unwrap();
        },
        |path| {
            let store = SqliteTelemetry::open(path).unwrap();
            let [mut entry, mut plain] = whole();
            (entry.seq, plain.seq) = (1, 2);
            assert_eq!(store.document(&mine).unwrap().as_ref(), Some(&document));
            assert_eq!(store.document(&plain.key).unwrap().as_ref(), Some(&bare));
            assert_eq!(store.history(&mine).unwrap().as_ref(), Some(&history));
            assert_eq!(store.history(&plain.key).unwrap(), None);
            assert_eq!(store.entries(None).unwrap(), [entry, plain]);
            assert_eq!(store.ended(&stopped).unwrap().as_deref(), Some(CONSENT));
            assert_eq!(store.ended(&mine).unwrap(), None);
        },
    );
}
