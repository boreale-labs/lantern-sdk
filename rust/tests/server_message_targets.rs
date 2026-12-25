//! Messages whose readers were chosen by telemetry (SPEC.md § 5.9, § 5.10): the
//! server's own pages choose, the message says so, and whoever stops is chosen
//! no more. Over the messages in memory, then in a file, without a network.

#![cfg(feature = "server")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::generated::models::{AdminMessageCreate, Message};
use lantern_protocol::messages::{Abilities, shown};
use lantern_protocol::server::{
    AccountInfo, Auth, EventOptions, MemoryAccounts, MemoryMessages, MemoryTelemetry, MemoryTokens,
    MessageParts, MessageStore, Options, Request, Server, StoredTelemetry, TelemetrySettings,
    TokenRecord, Tokens, token_hash,
};
use lantern_protocol::telemetry::USES;
use lantern_protocol::transport::Headers;
use serde_json::{Value, json};

const DAY: i64 = 86_400;
/// 2026-12-21T09:30:12Z.
const MONDAY: i64 = 1_797_845_412;
const V1: &str = "/api/lantern/v1";
const SHELF: &str = "org.example.exampleshelf";
const NOTES: &str = "org.example.frostline-notes";
const CONSOLE: &str = "k7Xc2Rj9TqLw4VbZs81NfA";
const OTHER: &str = "Hq3mUe5YpB0dWt6KoGx9Cr";
const FIRST: &str = "Zk3vQ0s1T9bXhR7mWc2LpA";
const SECOND: &str = "b8NwYf6JrD1uEo5SaHi7Mg";
const SEND: &str = "a-client-id-of-the-page";

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::SeqCst).to_le_bytes();
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n[i % 8];
        }
    }
}

/// A server whose `lea` (three devices), `noa` and `ada`, an administrator, have
/// messages and telemetry, its clock in the test's hands.
struct Desk {
    server: Server,
    clock: Arc<AtomicI64>,
    tokens: Arc<MemoryTokens>,
    messages: Arc<dyn MessageStore>,
}

fn options(messages: &Arc<dyn MessageStore>, accounts: &Arc<MemoryAccounts>) -> Options {
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    demo::BASE.clone_into(&mut options.base);
    options.messages = Some(Arc::clone(messages));
    options.message_parts = MessageParts::default();
    let tokens = Arc::new(MemoryTokens::new());
    let auth = Auth::new(Arc::clone(accounts) as _, tokens, Arc::new(Counter));
    options.auth = Some(auth.with_admin(Arc::clone(accounts) as _));
    options
}

fn serve(options: Options) -> Server {
    Server::new(Arc::new(demo::library(Arc::new(Counter)).unwrap()), options).unwrap()
}

fn desk(messages: Arc<dyn MessageStore>) -> Desk {
    let scopes = ["library", "account", "messages", "admin"];
    let accounts = Arc::new(MemoryAccounts::new());
    let tokens = Arc::new(MemoryTokens::new());
    for (user, device) in [
        ("lea", "lea"),
        ("lea", "lea-2"),
        ("lea", "lea-3"),
        ("noa", "noa"),
        ("ada", "ada"),
    ] {
        accounts.insert(AccountInfo::new(user, &scopes));
        let held = &scopes[..if user == "ada" { 4 } else { 3 }];
        let held = held.iter().map(|s| (*s).to_owned()).collect();
        let record = TokenRecord::new(&format!("d_{device}"), user, device, held, MONDAY);
        tokens.insert(&token_hash(device), record).unwrap();
    }
    let mut options = options(&messages, &accounts);
    let auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::clone(&tokens) as _,
        Arc::new(Counter),
    );
    options.auth = Some(auth.with_admin(accounts as _));
    options.telemetry = Some(Arc::new(MemoryTelemetry::new()));
    options.telemetry_settings = TelemetrySettings::new(&USES);
    options.events = Some(EventOptions::new(&Counter));
    let clock = Arc::new(AtomicI64::new(MONDAY));
    let at = Arc::clone(&clock);
    options.clock = Arc::new(move || at.load(Ordering::SeqCst));
    Desk {
        server: serve(options),
        clock,
        tokens,
        messages,
    }
}

/// Runs a test over the messages in memory, and over those in a file with the feature `sqlite`.
fn over_each_store(test: impl Fn(Desk)) {
    test(desk(Arc::new(MemoryMessages::new())));
    #[cfg(feature = "sqlite")]
    {
        let folder = sqlite::Folder::new();
        test(desk(folder.store()));
    }
}

/// A document of telemetry that agrees to `uses`, under `consent`.
fn document(uses: &[&str], consent: &str) -> Value {
    json!({
        "schema": 1,
        "consent": consent,
        "uses": uses,
        "refused": [],
        "app": {"name": "ExampleShelf", "version": "2.7.0"},
        "system": {"model": "switch-oled", "version": "23.0.1"},
    })
}

fn both() -> Value {
    document(&["view", "messages"], FIRST)
}

fn hello(client_id: &str) -> AdminMessageCreate {
    AdminMessageCreate::to_consoles("Hello", client_id)
}

impl Desk {
    fn ask(&self, who: &str, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let mut headers = Headers::new();
        headers.set("Host", "shelf.example.org");
        headers.set("Authorization", format!("Bearer {who}"));
        headers.set("Lantern-Platform", "switch");
        if body.is_some() {
            headers.set("Content-Type", "application/json");
        }
        let reply = self.server.handle(&Request {
            method: method.to_owned(),
            path: format!("{V1}{path}"),
            query: query.to_owned(),
            headers,
            body: body.map_or_else(Vec::new, |b| serde_json::to_vec(b).unwrap()),
            secure: true,
            remote: Some("192.0.2.7".parse().unwrap()),
        });
        let status = reply.status;
        let body = reply.into_bytes().unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    fn send(&self, who: &str, console: &str, homebrew: &str, doc: &Value) {
        let path = format!("/telemetry/{console}/{homebrew}");
        let (status, answer) = self.ask(who, "PUT", &path, Some(doc));
        assert!([200, 201].contains(&status), "{status} {answer}");
    }

    fn erase(&self, who: &str, path: &str) {
        assert_eq!(self.ask(who, "DELETE", path, None).0, 204, "{path}");
    }

    fn entries(&self, purpose: Option<&str>) -> Vec<StoredTelemetry> {
        let records = self.server.telemetry().unwrap();
        records.entries(None, purpose).unwrap()
    }

    fn choose(&self) -> Vec<StoredTelemetry> {
        self.entries(Some("messages"))
    }

    fn set(&self, tune: impl FnOnce(&mut TelemetrySettings)) {
        let records = self.server.telemetry().unwrap();
        let mut settings = records.settings();
        tune(&mut settings);
        records.set_settings(settings).unwrap();
    }

    /// Writes to these consoles, and gives the ids of the messages.
    fn tell(&self, message: &AdminMessageCreate, consoles: &[StoredTelemetry]) -> Vec<String> {
        let kept = self.server.write_to_consoles(message, consoles, "ada");
        kept.unwrap().into_iter().map(|m| m.id).collect()
    }

    fn items(&self, who: &str) -> Vec<Value> {
        let (status, page) = self.ask(who, "GET", "/messages", None);
        assert_eq!(status, 200, "{page}");
        page["items"].as_array().unwrap().clone()
    }

    /// The consoles that the account's last message names, sorted, each with its
    /// device; `None` when it names none, though it was chosen.
    fn named(&self, who: &str) -> Option<Vec<(String, String)>> {
        let last = self.items(who).swap_remove(0);
        assert_eq!(
            (&last["targeted"], &last["body"]),
            (&true.into(), &"Hello".into())
        );
        let targets = last.get("targets")?.as_array().unwrap();
        let text = |t: &Value, key: &str| t[key].as_str().unwrap().to_owned();
        let mut out: Vec<_> = targets
            .iter()
            .map(|t| (text(t, "console"), text(t, "device")))
            .collect();
        out.sort();
        Some(out)
    }
}

#[allow(clippy::unnecessary_wraps)] // compared with what `named` gives
fn some(of: &[(&str, &str)]) -> Option<Vec<(String, String)>> {
    let own = |(console, device): &(&str, &str)| ((*console).to_owned(), (*device).to_owned());
    Some(of.iter().map(own).collect())
}

/// Once for an account, however many of its consoles are chosen, and by no other use.
#[test]
fn a_message_says_that_it_was_chosen_and_for_which_consoles() {
    // L-5.9-48
    over_each_store(|desk| {
        desk.send("lea", CONSOLE, SHELF, &both());
        desk.send("lea-2", OTHER, SHELF, &both());
        desk.send("lea-2", OTHER, NOTES, &both()); // the same console by another of its apps
        desk.send("noa", CONSOLE, SHELF, &document(&["view"], FIRST)); // not to be chosen by
        assert_eq!((desk.entries(None).len(), desk.choose().len()), (4, 3));
        // Whatever it is given, that use is the agreement.
        assert_eq!(desk.tell(&hello(""), &desk.entries(None)).len(), 1);
        assert!(desk.items("noa").is_empty());
        assert_eq!(
            desk.named("lea"),
            some(&[(OTHER, "lea-2"), (CONSOLE, "lea")])
        );
        assert_eq!(desk.named("lea-2"), desk.named("lea"));
        let (status, page) = desk.ask("ada", "GET", "/admin/messages", None);
        let first = &page["items"][0];
        assert_eq!((status, &first["targeted"]), (200, &true.into()));
        assert_eq!(first["targets"].as_array().unwrap().len(), 2);
        let message: Message = serde_json::from_value(desk.items("lea").swap_remove(0)).unwrap();
        assert!(shown(&message, &Abilities::default()).stop); // L-5.9-50
        let everyone = AdminMessageCreate::to_everyone("Everyone", "");
        desk.server.write_message(&everyone, "").unwrap();
        let last = desk.items("lea").swap_remove(0);
        assert!(last.get("targeted").is_none() && last.get("targets").is_none());
    });
}

#[test]
fn a_message_names_64_consoles_at_most() {
    let desk = desk(Arc::new(MemoryMessages::new()));
    desk.set(|s| s.entries = 100);
    for n in 0..70 {
        desk.send(
            "lea",
            &format!("a-console-of-the-test-{n:03}"),
            SHELF,
            &both(),
        );
    }
    desk.tell(&hello(""), &desk.choose());
    assert_eq!(desk.named("lea").unwrap().len(), 64);
}

#[test]
fn each_account_has_its_own_message() {
    over_each_store(|desk| {
        desk.send("lea", CONSOLE, SHELF, &both());
        desk.send("noa", OTHER, SHELF, &both());
        let chosen = desk.choose();
        let mut lea = chosen.clone();
        lea.retain(|e| e.key.user == "lea");
        let mut message = hello(SEND);
        message.level = Some("quiet".to_owned());
        message.author = Some("Ada".to_owned());
        let first = desk.tell(&message, &lea); // a send cut short
        let made = desk.tell(&message, &chosen);
        assert_eq!((made.len(), &made[..1]), (2, &first[..]));
        assert_eq!(desk.tell(&message, &chosen), made); // the same send again
        assert_eq!(desk.named("lea"), some(&[(CONSOLE, "lea")]));
        assert_eq!(desk.named("noa"), some(&[(OTHER, "noa")]));
        let last = desk.items("lea").swap_remove(0);
        assert_eq!(
            (&last["level"], &last["author"]),
            (&"quiet".into(), &"Ada".into())
        );

        let refused = |tune: &dyn Fn(&mut AdminMessageCreate)| {
            let mut bad = hello("");
            tune(&mut bad);
            let answer = desk.server.write_to_consoles(&bad, &chosen, "ada");
            answer.unwrap_err().status
        };
        assert_eq!(refused(&|m| SEND.clone_into(&mut m.client_id)), 409); // with another content
        assert_eq!(refused(&|m| "short".clone_into(&mut m.client_id)), 400);
        assert_eq!(refused(&|m| m.level = Some("loud".to_owned())), 400);
        assert_eq!(refused(&|m| " ".clone_into(&mut m.body)), 400);
        assert_eq!(refused(&|m| m.user = Some("lea".to_owned())), 400);
        assert_eq!(refused(&|m| m.everyone = Some(true)), 400);
        assert_eq!(refused(&|m| m.reply_to = Some(first[0].clone())), 400);
        let said = |m: &mut AdminMessageCreate| {
            m.extra.insert("targeted".to_owned(), true.into());
        };
        assert_eq!(refused(&said), 400); // L-5.9-49
        assert!(desk.tell(&hello(""), &[]).is_empty());
        assert_eq!((desk.items("lea").len(), desk.items("noa").len()), (1, 1));
    });
}

type Stop = fn(&Desk);

/// Every way the use `messages` of `lea`'s console ends.
const STOPS: [(&str, Stop); 10] = [
    ("the use", |d| {
        d.erase("lea", &format!("/telemetry/{CONSOLE}/{SHELF}/messages"));
    }),
    ("the entry", |d| {
        d.erase("lea", &format!("/telemetry/{CONSOLE}/{SHELF}"));
    }),
    ("all", |d| d.erase("lea", "/telemetry")),
    ("its only use left", |d| {
        d.erase("lea", &format!("/telemetry/{CONSOLE}/{SHELF}/view"));
        d.erase("lea", &format!("/telemetry/{CONSOLE}/{SHELF}/messages"));
    }),
    ("a new document without it", |d| {
        d.send("lea", CONSOLE, SHELF, &document(&["view"], SECOND));
    }),
    ("signing out", |d| {
        d.erase("lea", "/account/devices/current");
    }),
    ("the device revoked, not through the server", |d| {
        assert!(d.tokens.revoke_device("d_lea").unwrap());
    }),
    ("the owner", |d| d.set(|s| s.uses = vec!["view".to_owned()])),
    ("telemetry off", |d| d.set(|s| s.uses.clear())),
    ("its age", |d| {
        d.set(|s| s.days = 30); // less than the messages'
        d.clock.fetch_add(40 * DAY, Ordering::SeqCst);
    }),
];

/// Nor is it by a message prepared before; the message stays, without it.
#[test]
fn a_console_that_stops_is_chosen_no_more() {
    // L-5.9-51
    for (how, stop) in STOPS {
        over_each_store(|desk| {
            desk.send("lea", CONSOLE, SHELF, &both());
            let prepared = desk.choose();
            desk.tell(&hello(""), &prepared);
            assert_eq!(desk.named("lea-3"), some(&[(CONSOLE, "lea")]), "{how}");
            stop(&desk);
            // The administrators' list settles it too, once a minute at most.
            desk.clock.fetch_add(60, Ordering::SeqCst);
            let (_, page) = desk.ask("ada", "GET", "/admin/messages", None);
            assert!(page["items"][0].get("targets").is_none(), "{how}: {page}");
            assert_eq!(desk.named("lea-3"), None, "{how}");
            assert!(desk.tell(&hello(""), &prepared).is_empty(), "{how}");
            assert_eq!(desk.items("lea-3").len(), 1, "{how}");
        });
    }
}

#[test]
fn only_what_stopped_is_taken_out() {
    // L-5.9-51
    over_each_store(|desk| {
        desk.send("lea", CONSOLE, SHELF, &both());
        desk.send("lea", CONSOLE, NOTES, &both());
        desk.send("lea-2", OTHER, SHELF, &both());
        desk.send("noa", CONSOLE, SHELF, &both()); // the same id, for another account
        desk.tell(&hello(""), &desk.choose());
        desk.erase("lea", &format!("/telemetry/{CONSOLE}/{SHELF}/view")); // not the use
        // By one app: the other still lets it be chosen.
        desk.erase("lea", &format!("/telemetry/{CONSOLE}/{SHELF}/messages"));
        assert_eq!(
            desk.named("lea"),
            some(&[(OTHER, "lea-2"), (CONSOLE, "lea")])
        );
        desk.erase("lea", &format!("/telemetry/{CONSOLE}/{NOTES}"));
        assert_eq!(desk.named("lea"), some(&[(OTHER, "lea-2")]));
        assert_eq!(desk.named("noa"), some(&[(CONSOLE, "noa")]));
    });
}

#[test]
fn an_agreement_made_anew_is_another_choice() {
    over_each_store(|desk| {
        desk.send("lea", CONSOLE, SHELF, &both());
        let prepared = desk.choose();
        desk.tell(&hello(""), &prepared);
        desk.erase("lea", "/telemetry");
        let anew = document(&["view", "messages"], SECOND);
        desk.send("lea", CONSOLE, SHELF, &anew);
        assert_eq!(desk.named("lea"), None);
        assert!(desk.tell(&hello(""), &prepared).is_empty());
        assert_eq!(desk.tell(&hello(""), &desk.choose()).len(), 1);
        assert_eq!(desk.named("lea"), some(&[(CONSOLE, "lea")]));
    });
}

#[test]
fn an_account_deleted_gets_nothing() {
    over_each_store(|desk| {
        desk.send("lea", CONSOLE, SHELF, &both());
        let prepared = desk.choose();
        desk.tell(&hello(""), &prepared);
        desk.server.delete_account("lea").unwrap();
        assert!(desk.tell(&hello(""), &prepared).is_empty());
        assert!(desk.messages.targets(None).unwrap().is_empty());
    });
}

/// Its account is told, as of any other message.
#[test]
fn a_message_to_consoles_is_an_event() {
    let desk = desk(Arc::new(MemoryMessages::new()));
    desk.send("lea", CONSOLE, SHELF, &both());
    let since = desk.ask("lea-2", "GET", "/changes", None).1["since"].clone();
    let made = desk.tell(&hello(SEND), &desk.choose());
    desk.tell(&hello(SEND), &desk.choose()); // sent again, it is told once
    let path = format!("/changes?since={}&wait=0", since.as_str().unwrap());
    let (_, found) = desk.ask("lea-2", "GET", &path, None);
    let events = found["events"].as_array().unwrap().iter();
    let events: Vec<_> = events.filter(|e| e["event"] == "message").collect();
    assert_eq!(events.len(), 1, "{found}");
    let want = json!({"schema": 1, "id": made[0], "from": "server", "level": "info", "unread": 1, "unread_quiet": 0});
    assert_eq!(events[0]["data"], want);
}

/// A server started again without its telemetry shares nothing any more.
#[test]
fn no_target_without_telemetry() {
    // L-5.9-51
    over_each_store(|desk| {
        desk.send("lea", CONSOLE, SHELF, &both());
        let chosen = desk.choose();
        let made = desk.tell(&hello(""), &chosen);
        let accounts = Arc::new(MemoryAccounts::new());
        let without = serve(options(&desk.messages, &accounts));
        let left = desk.messages.targets(None).unwrap();
        assert_eq!((left.len(), &left[&made[0]]), (1, &Vec::new()));
        let refused = without.write_to_consoles(&hello(""), &chosen, "");
        assert_eq!(refused.unwrap_err().status, 404);
    });
}

/// No lock is waited for by two at once, and whoever stopped is in no message.
#[test]
fn writing_while_consoles_stop() {
    const ROUNDS: usize = 60;
    over_each_store(|desk| {
        let desk = Arc::new(desk);
        let (done, ended) = std::sync::mpsc::channel();
        let run = |work: fn(&Desk, usize)| {
            let (desk, done) = (Arc::clone(&desk), done.clone());
            std::thread::spawn(move || {
                for round in 0..ROUNDS {
                    work(&desk, round);
                }
                done.send(()).unwrap();
            });
        };
        run(|desk, round| {
            let consent = format!("an-agreement-of-round-{round:03}");
            desk.send(
                "lea",
                CONSOLE,
                SHELF,
                &document(&["view", "messages"], &consent),
            );
            desk.erase("lea", &format!("/telemetry/{CONSOLE}/{SHELF}/view"));
            desk.server.telemetry().unwrap().stop_all("lea").unwrap();
        });
        for _ in 0..2 {
            run(|desk, _| {
                desk.tell(&hello(""), &desk.choose());
                desk.items("lea-2");
                assert_eq!(desk.ask("ada", "GET", "/admin/messages", None).0, 200);
            });
        }
        for _ in 0..3 {
            let waited = ended.recv_timeout(Duration::from_secs(60));
            waited.expect("one failed, or two wait for each other");
        }
        let left = desk.messages.targets(None).unwrap();
        assert!(left.values().all(Vec::is_empty), "{left:?}");
    });
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use std::path::PathBuf;

    use lantern_protocol::server::SqliteMessages;

    use super::*;

    /// A folder of the test's own, erased with it.
    pub struct Folder(PathBuf);

    impl Folder {
        pub fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let path = std::env::temp_dir().join(format!(
                "lantern-targets-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn file(&self) -> PathBuf {
            self.0.join("messages.sqlite3")
        }

        pub fn store(&self) -> Arc<dyn MessageStore> {
            Arc::new(SqliteMessages::open(self.file()).unwrap())
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// What cannot be taken out of the messages is not said to be stopped: the
    /// entry stays, to be stopped again.
    #[test]
    fn a_stop_that_the_messages_did_not_take_is_not_one() {
        let folder = Folder::new();
        let desk = desk(folder.store());
        desk.send("lea", CONSOLE, SHELF, &both());
        let db = rusqlite::Connection::open(folder.file()).unwrap();
        db.execute_batch("ALTER TABLE message_targets RENAME TO away")
            .unwrap();
        let one = format!("/telemetry/{CONSOLE}/{SHELF}");
        for path in [&one, &format!("{one}/messages"), "/telemetry"] {
            assert_eq!(desk.ask("lea", "DELETE", path, None).0, 500, "{path}");
        }
        assert_eq!(desk.choose().len(), 1);
        db.execute_batch("ALTER TABLE away RENAME TO message_targets")
            .unwrap();
        desk.erase("lea", &one);
        assert!(desk.choose().is_empty());
    }
}
