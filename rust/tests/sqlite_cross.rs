//! The files of the stores, on both sides: what the Python library's
//! own stores write is read here, and they read what is written here
//! (`typescript/test/fixtures/sqlite_cross.py`, which the other libraries use too, and
//! `tests/fixtures/stores.py`).
//!
//! It needs a Python with `cryptography`: `LANTERN_PYTHON` names it, and the
//! tests are skipped without it.

#![cfg(feature = "sqlite")]
#![allow(
    clippy::unwrap_used,
    clippy::assigning_clones,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use lantern_protocol::client::Entropy;
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::generated::models::{
    App, AppBackup, ClientApp, Encryption, MessageAction, MessageBlock, RatingCap, Save,
};
use lantern_protocol::offline::Withdrawn;
use lantern_protocol::server::{
    AccountAdmin, AccountInfo, Accounts, ActivityStore, AppBackupStore, Body, ChangeKind,
    ChangeLog, EventOptions, EventStore, FileAppBackups, FileSaves, Invitation, LibraryChange,
    LoggedChange, MemoryLibrary, MessageStore, Options, Rankings, Request, RequestStore, SaveStore,
    Server, SqliteAccounts, SqliteActivity, SqliteEvents, SqliteJournal, SqliteMessages,
    SqliteRequests, SqliteSync, SqliteTelemetry, StoredActivity, StoredEvent, StoredImage,
    StoredMessage, StoredRequest, StoredTelemetry, Subject, SyncStore, SyncWriteRequest, Target,
    TelemetryHistory, TelemetryKey, TelemetryStore, TokenRecord, Tokens, UploadSession, token_hash,
};
use lantern_protocol::server::{OfflineStore, SqliteOffline, StoredCard, StoredPermit};
use lantern_protocol::sync::sync_value;
use lantern_protocol::transport::Headers;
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
    let fixture = match kind {
        "events" | "saves" | "app-backups" => "tests/fixtures/stores.py",
        _ => "../typescript/test/fixtures/sqlite_cross.py",
    };
    let output = Command::new(python)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join(fixture))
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
    both_ways_but(kind, &[], write, check);
}

/// The members named in `drawn` go: each side draws them at random.
fn mask(value: &mut Value, drawn: &[&str]) {
    match value {
        Value::Object(members) => {
            members.retain(|name, _| !drawn.contains(&name.as_str()));
            members.values_mut().for_each(|v| mask(v, drawn));
        }
        Value::Array(items) => items.iter_mut().for_each(|v| mask(v, drawn)),
        _ => {}
    }
}

fn both_ways_but(kind: &str, drawn: &[&str], write: impl Fn(&Path), check: impl Fn(&Path)) {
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
        let mut found = serde_json::from_slice(&run(&python, "read", kind, path)).unwrap();
        mask(&mut found, drawn);
        found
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

fn cap(value: Value) -> RatingCap {
    serde_json::from_value(value).unwrap()
}

fn words(of: &[&str]) -> Vec<String> {
    of.iter().map(|w| (*w).to_owned()).collect()
}

/// Two accounts, a device each, bound to its key or suspended, and an invitation.
#[test]
fn the_accounts() {
    let library = || words(&["library"]);
    let console = |id: &str, created: i64| {
        let mut device =
            TokenRecord::new(id, "lea", "console", words(&["library", "saves"]), created);
        device.key = Some(vec![107; 32]);
        device.rating_cap = Some(cap(json!({"age": 12})));
        device.app = Some(ClientApp::new("Paper Shelf", "2.1.0"));
        device
    };
    let tablet = |id: &str, created: i64| {
        let mut device = TokenRecord::new(id, "ada", "tablet 2", library(), created);
        device.suspended = true;
        device.last_used = Some(ELEVEN + 3540);
        device
    };
    let invited = |id: &str, code: &str, created: i64| {
        let mut invitation = Invitation::new(id, code, "lea", library(), LATER, created);
        invitation.devices = 2;
        invitation.rating_cap = Some(cap(json!({"age": 10})));
        invitation.note = Some("for Noor".to_owned());
        invitation
    };
    both_ways_but(
        "accounts",
        &["id", "token_hash"],
        |path| {
            let store = SqliteAccounts::open(path).unwrap();
            let mut lea = AccountInfo::new("lea", &["library", "saves"]);
            lea.rating_cap = Some(cap(json!({"age": 7, "unrated": "hide"})));
            store.create_user(lea).unwrap();
            let mut ada = AccountInfo::new("ada", &["library"]);
            ada.frozen = true;
            store.create_user(ada).unwrap();
            let (one, two) = (console("d_1", ELEVEN), tablet("d_2", ELEVEN));
            store.insert(&token_hash("one"), one).unwrap();
            store.insert(&token_hash("two"), two).unwrap();
            let invitation = invited("i_1", "ABCD-EFGH-JKMN-PQRS", ELEVEN);
            store.create_invitation(invitation).unwrap();
        },
        |path| {
            let store = SqliteAccounts::open(path).unwrap();
            let lea = store.account("lea").unwrap().unwrap();
            assert_eq!(lea.scopes, ["library", "saves"]);
            assert!(!lea.frozen && lea.created.is_some());
            assert_eq!(
                lea.rating_cap,
                Some(cap(json!({"age": 7, "unrated": "hide"})))
            );
            assert!(store.account("ada").unwrap().unwrap().frozen);
            let devices = store.list().unwrap();
            let [(_, two), (hash, one)] = &devices[..] else {
                unreachable!("two devices")
            };
            assert_eq!(*one, console(&one.id, one.created));
            assert_eq!(*two, tablet(&two.id, two.created));
            assert_eq!(store.find(hash).unwrap().as_ref(), Some(one));
            let kept = store.invitations().unwrap();
            assert_eq!(kept.len(), 1);
            let expected = invited(&kept[0].id, &kept[0].code, kept[0].created);
            assert_eq!(kept[0], expected);
            let typed = kept[0].code.replace('-', "");
            assert_eq!(store.redeem(&typed, ELEVEN).unwrap().unwrap().used, 1);
        },
    );
}

#[test]
fn the_journal() {
    let whole = [
        LoggedChange::new(ChangeKind::Added, "a1", "switch"),
        LoggedChange::new(ChangeKind::Title, "switch/0100", "switch"),
        LoggedChange::new(ChangeKind::Added, "a2", "ps5"),
    ];
    both_ways(
        "journal",
        |path| {
            let log = SqliteJournal::open(path).unwrap();
            for change in &whole {
                log.record(change).unwrap();
            }
        },
        |path| {
            let log = SqliteJournal::open(path).unwrap();
            assert_eq!(log.state().unwrap(), (3, 0));
            assert_eq!(log.epoch().len(), 8);
            let kinds = [ChangeKind::Added, ChangeKind::Title];
            assert_eq!(log.since(0, &kinds, None).unwrap(), whole);
        },
    );
}

#[test]
fn the_requests() {
    let whole = || {
        let mut first = StoredRequest::new("r1", "lea", "switch", GAME, ELEVEN);
        first.name = Some("Frostline".to_owned());
        let second = StoredRequest::new("r2", "ada", "ps5", "CUSA00001", ELEVEN + 1800);
        [first, second]
    };
    let (why, at) = (Some("not this year"), ELEVEN + 2700);
    both_ways(
        "requests",
        |path| {
            let store = SqliteRequests::open(path).unwrap();
            for request in whole() {
                store.add(request).unwrap();
            }
            store.set_status("r2", "declined", why, at).unwrap();
        },
        |path| {
            let store = SqliteRequests::open(path).unwrap();
            let [first, mut second] = whole();
            "declined".clone_into(&mut second.status);
            (second.reason, second.updated) = (why.map(str::to_owned), Some(at));
            assert_eq!(store.requests(None).unwrap(), [first, second]);
        },
    );
}

#[test]
fn the_sync() {
    let sent = [
        sync_value("a", json!({"x": [1, 2]}), ELEVEN * 1000),
        sync_value("b", json!(1), ELEVEN * 1000),
    ];
    both_ways_but(
        "sync",
        &["generation"],
        |path| {
            let store = SqliteSync::open(path).unwrap();
            let generation = store.overview("mira").unwrap().generation;
            let write = SyncWriteRequest {
                generation: &generation,
                items: &sent,
                if_match: None,
                now: (ELEVEN + 3600) * 1000,
                skew: 300,
            };
            store.merge("mira", "wishes", &write).unwrap();
        },
        |path| {
            let store = SqliteSync::open(path).unwrap();
            let read = store.read("mira", "wishes", Some(0)).unwrap();
            assert_eq!(read.rev, 2);
            assert!(read.generation.starts_with("g_"));
            for (n, item) in read.items.iter().enumerate() {
                assert_eq!(item.rev, Some(i64::try_from(n).unwrap() + 1));
                assert_eq!((&item.key, &item.value), (&sent[n].key, &sent[n].value));
                assert_eq!(item.updated, sent[n].updated);
            }
        },
    );
}

struct Fixed;
impl Entropy for Fixed {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.fill(7);
    }
}

/// The ids too: a client that read one from a server in Python resumes from it here.
#[test]
fn the_offline() {
    let times = |two: &str| two.repeat(32);
    let permit = |id, device: &str, key: &str, iat, root: &str| StoredPermit {
        id,
        device: device.to_owned(),
        platform: (id == 1).then(|| "switch".to_owned()),
        key: times(key),
        iat,
        exp: iat + 100,
        root: times(root),
    };
    let permits = || {
        [
            permit(1, "t1", "aa", 100, "bb"),
            permit(2, "t2", "cc", 110, "dd"),
        ]
    };
    let files = || vec![times("11"), times("22")];
    let withdrawn = || Withdrawn {
        iat: 150,
        keys: [(times("ee"), 200)].into(),
        files: [(times("11"), 210)].into(),
    };
    let card = || StoredCard {
        peer: "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23".to_owned(),
        device: "t1".to_owned(),
        exp: 300,
    };
    both_ways_but(
        "offline",
        &["account"],
        |path| {
            let store = SqliteOffline::open(path).unwrap();
            store
                .changing(&mut |state| {
                    let [first, second] = permits();
                    state.add(&first, &files().into())?;
                    state.add(&second, &Vec::new().into())?;
                    state.withdraw(&withdrawn())?;
                    state.keep_card(&card())
                })
                .unwrap();
        },
        |path| {
            let store = SqliteOffline::open(path).unwrap();
            store
                .changing(&mut |state| {
                    assert_eq!(state.permits()?, permits());
                    assert_eq!(state.files(&times("bb"))?.to_vec(), files());
                    assert_eq!(state.withdrawn()?, withdrawn());
                    assert_eq!(state.cards()?, [card()]);
                    Ok(())
                })
                .unwrap();
        },
    );
}

#[test]
fn the_events() {
    let whole = || {
        let event = |name: &str, scope: &str, data: Value| {
            let mut event = StoredEvent::new(name, object(data));
            event.scope = Some(scope.to_owned());
            event
        };
        let sync = json!({"schema": 1, "collection": "wishes", "rev": 1});
        let mut sync = event("sync", "sync.read", sync);
        sync.user = Some("lea".to_owned());
        let request = json!({"schema": 1, "platform": "switch", "title_id": GAME, "status": "Été"});
        let mut request = event("request", "requests", request);
        request.user = Some("lea".to_owned());
        request.platform = Some("switch".to_owned());
        request.title_id = Some(GAME.to_owned());
        let unread =
            json!({"schema": 1, "unread": {"ana": 1, "lea": 2}, "unread_quiet": {"lea": 1}});
        let message = event("message", "messages", unread);
        let mut library = event("library", "library", json!({"schema": 1}));
        let rated = json!([{"system": "PEGI", "rating": "7", "region": "EU"}]);
        library.changes = vec![
            LibraryChange::new("titles", "switch").title(GAME),
            LibraryChange::new("homebrew", "ps5").rated(serde_json::from_value(rated).unwrap()),
        ];
        [sync, request, message, library]
    };
    both_ways_but(
        "events",
        &["id"], // looked at below: only a server seals them
        |path| {
            let store = SqliteEvents::open(path).unwrap();
            for event in whole() {
                store.add(event, 3, &|seq| seq.to_string()).unwrap();
            }
        },
        |path| {
            let store = SqliteEvents::open(path).unwrap();
            assert_eq!(store.state().unwrap(), (4, 1));
            assert_eq!(store.after(0).unwrap(), None);
            let kept = store.after(1).unwrap().unwrap();
            for ((n, found), mut event) in kept.iter().enumerate().zip(whole().into_iter().skip(1))
            {
                (event.seq, event.id) = (n as u64 + 2, found.id.clone());
                assert_eq!(**found, event);
            }
        },
    );

    let Some(python) = python() else {
        return;
    };
    let folder = std::env::temp_dir().join(format!("lantern-cross-ids-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let theirs = folder.join("python.sqlite3");
    run(&python, "write", "events", &theirs);
    let kept = SqliteEvents::open(&theirs).unwrap();
    let first = kept.after(1).unwrap().unwrap()[0].id.clone();
    let mut options = Options::new("3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f", "Shelf", &Fixed);
    options.secret = vec![b's'; 32];
    let mut events = EventOptions::new(&Fixed);
    events.keep = 3;
    events.store = Some(Arc::new(kept));
    options.events = Some(events);
    let library = Arc::new(MemoryLibrary::new("/api/lantern", Arc::new(Fixed)));
    let server = Server::new(Arc::clone(&library) as _, options).unwrap();
    let mut headers = Headers::new();
    headers.set("Host", "shelf.example.org");
    headers.set("Last-Event-ID", first);
    let reply = server.handle(&Request {
        method: "GET".to_owned(),
        path: "/api/lantern/v1/events".to_owned(),
        query: String::new(),
        headers,
        body: Vec::new(),
        secure: true,
        remote: None,
    });
    assert_eq!(reply.status, 200);
    let Body::Stream { mut reader, close } = reply.body else {
        unreachable!("a stream is a Body::Stream")
    };
    let mut text = String::new();
    let mut block = [0u8; 4096];
    while !text.contains("event: library") {
        let count = reader.read(&mut block).unwrap();
        assert_ne!(count, 0, "ended without the event kept: {text}");
        text.push_str(&String::from_utf8_lossy(&block[..count]));
    }
    close();
    // And Python opens those given here.
    let mut app = App::default();
    app.id = "a_1".to_owned();
    app.platform = "switch".to_owned();
    app.title_id = "0100AB1200010000".to_owned();
    app.app_id.clone_from(&app.title_id);
    app.r#type = "base".to_owned();
    app.format = "nsp".to_owned();
    library.add_app_bytes(app, vec![1; 8]).unwrap();
    drop(server);
    let read: Value = serde_json::from_slice(&run(&python, "read", "events", &theirs)).unwrap();
    let events = read["events"].as_array().unwrap();
    assert!(read["seq"].as_i64().unwrap() > 4, "{read}");
    assert_eq!(events[2]["event"], "library");
    assert!(events.iter().all(|e| e["id"] == true), "{read}");
    std::fs::remove_dir_all(&folder).unwrap();
}

fn save(id: &str, data: &[u8]) -> Save {
    let mut save = Save::default();
    save.platform = "switch".to_owned();
    save.title_id = GAME.to_owned();
    save.save_id = id.to_owned();
    save.created = "2026-11-07T11:00:00Z".to_owned();
    save.size = i64::try_from(data.len()).unwrap();
    save.sha256 = sha256_hex(data);
    save
}

/// Saves in clear and sealed, one deleted, one that came in chunks and an upload not finished.
#[test]
fn the_saves() {
    let sealed = || {
        let mut save = save("s_2", b"sealed");
        let scheme = json!({"scheme": "lantern-save-e2e-1", "key_id": "00112233445566ff"});
        save.encryption = Some(serde_json::from_value::<Encryption>(scheme).unwrap());
        save
    };
    let chunked = |id: &str| {
        let mut save = save(id, b"PK three");
        save.kind = Some("account".to_owned());
        save
    };
    both_ways(
        "saves",
        |path| {
            let store = FileSaves::open(path).unwrap();
            let mut first = save("s_1", b"PK one");
            first.slot = Some("main".to_owned());
            first.note = Some("Été".to_owned());
            first.device = Some("console".to_owned());
            store.keep("lea", first, b"PK one".to_vec()).unwrap();
            store.keep("lea", sealed(), b"sealed".to_vec()).unwrap();
            store
                .keep("ana", save("s_3", b"PK two"), b"PK two".to_vec())
                .unwrap();
            assert!(store.drop_save("lea", "s_1").unwrap());
            for (id, user) in [("u_1", "lea"), ("u_2", "ana")] {
                let session = UploadSession::new(id, user, save("", b"PK three"), ELEVEN);
                store.open_upload(session).unwrap();
                store.append(id, b"PK ").unwrap();
            }
            store.append("u_1", b"three").unwrap();
            store.keep_upload("u_1", chunked("s_4")).unwrap();
        },
        |path| {
            let store = FileSaves::open(path).unwrap();
            assert_eq!(store.saves("lea").unwrap(), [sealed(), chunked("s_4")]);
            assert_eq!(store.saves("ana").unwrap(), [save("s_3", b"PK two")]);
            let mut whole = Vec::new();
            let file = store.archive("lea", "s_4").unwrap().unwrap();
            (file.open)().unwrap().read_to_end(&mut whole).unwrap();
            assert_eq!(whole, b"PK three");
            let mut left = UploadSession::new("u_2", "ana", save("", b"PK three"), ELEVEN);
            left.offset = 3;
            assert_eq!(store.uploads().unwrap(), [left]);
            assert_eq!(store.append("u_2", b"three").unwrap(), 8);
            let digest = store.upload_digest("u_2").unwrap().0;
            assert_eq!(digest, sha256_hex(b"PK three"));
        },
    );
}

#[test]
fn the_app_backups() {
    let entry = |n: u8| {
        let mut entry = AppBackup::default();
        entry.platform = "switch".to_owned();
        entry.homebrew = "org.example.frostline".to_owned();
        entry.backup_id = format!("b_{n}");
        entry.created = "2026-11-07T11:00:00Z".to_owned();
        entry.size = 5;
        entry.sha256 = sha256_hex(&[n; 5]);
        entry.device = "Été".to_owned();
        entry.device_id = "d_1".to_owned();
        entry.encryption.scheme = "lantern-app-e2e-1".to_owned();
        entry.encryption.key_id = "00112233445566ff".to_owned();
        entry
    };
    both_ways(
        "app-backups",
        |path| {
            let store = FileAppBackups::open(path).unwrap();
            for (n, user) in [(1, "lea"), (2, "ana"), (3, "lea")] {
                store.keep(user, entry(n), vec![n; 5]).unwrap();
            }
            store.drop_backups("lea", &["b_1".to_owned()]).unwrap();
        },
        |path| {
            let store = FileAppBackups::open(path).unwrap();
            for (n, user) in [(3, "lea"), (2, "ana")] {
                let kept = store.backups(user).unwrap();
                assert_eq!(kept.len(), 1);
                assert_eq!((kept[0].seq, &kept[0].entry), (i64::from(n), &entry(n)));
                let file = store.archive(user, &format!("b_{n}")).unwrap().unwrap();
                let mut whole = Vec::new();
                (file.open)().unwrap().read_to_end(&mut whole).unwrap();
                assert_eq!(whole, [n; 5]);
            }
        },
    );
}
