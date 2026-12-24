//! The rankings of a server's games (SPEC.md § 5.10, § 6.5) between Rust and
//! Python (`tests/fixtures/rankings.py`): the Rust client on the
//! specification's reference server, and the Python library's client on the
//! Rust server.
//!
//! `LANTERN_PYTHON` names the Python, and the tests are skipped without it.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use common::demo;
use lantern_protocol::client::{Client, ClientOptions, OsEntropy};
use lantern_protocol::generated::models::{ClientApp, Section, TelemetryEntry};
use lantern_protocol::http_transport::{HttpOptions, HttpTransport};
use lantern_protocol::server::axum_adapter::router;
use lantern_protocol::server::rankings::period_of;
use lantern_protocol::server::{
    AccountInfo, Auth, MemoryAccounts, MemoryTelemetry, MemoryTokens, Options, Server,
    TelemetrySettings, TokenRecord, Tokens, token_hash,
};
use lantern_protocol::telemetry::{Readings, document, ranking_of};
use serde_json::{Value, json};

const APP: &str = "org.example.exampleshelf";
const CONSOLES: [&str; 2] = ["k7Xc2Rj9TqLw4VbZs81NfA", "Hq3mUe5YpB0dWt6KoGx9Cr"];

fn python() -> Option<String> {
    let python = std::env::var("LANTERN_PYTHON").ok();
    if python.is_none() {
        // A run that lost its Python must not pass by checking nothing
        assert!(
            std::env::var("CI").as_deref() != Ok("true")
                || std::env::var("LANTERN_PYTHON_OPTIONAL").is_ok(),
            "LANTERN_PYTHON is not set under CI: no Python to rank games with"
        );
        eprintln!("LANTERN_PYTHON is not set: no Python to rank games with");
    }
    python
}

fn command(python: &str) -> Command {
    let mut command = Command::new(python);
    command
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rankings.py"))
        .env("PYTHONUTF8", "1")
        .env("PYTHONDONTWRITEBYTECODE", "1");
    command
}

/// The specification's reference server, which ends with its standard input.
struct Reference {
    child: Child,
    said: Value,
}

impl Reference {
    fn start(python: &str, accounts: u32) -> Self {
        let mut child = command(python)
            .args(["serve", &accounts.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let said = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("the reference server said {line:?}: {e}"));
        Self { child, said }
    }
}

impl Drop for Reference {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_secs().try_into().unwrap()
}

/// The last week that is over.
fn last_week() -> String {
    period_of(now()).pop().unwrap()
}

fn client(url: &str, token: &str) -> Client<HttpTransport> {
    let mut options = ClientOptions::new(Arc::new(OsEntropy));
    options.platform = Some("switch".to_owned());
    let transport = HttpTransport::new(&HttpOptions::default()).unwrap();
    let mut client = Client::new(url, transport, options).unwrap();
    client.set_token(Some(token), None).unwrap();
    client
}

/// Agrees to the rankings alone, from `accounts`, and says what a console played last week and has.
fn agree(
    client: &mut Client<HttpTransport>,
    console: &str,
    games: &[String],
    accounts: i64,
) -> TelemetryEntry {
    let first = client.plan_telemetry(None).unwrap();
    // L-5.10-46: the number that the agreement's screen says
    assert_eq!(
        first.ask.as_ref().unwrap().rankings_accounts,
        Some(accounts)
    );
    let agreed = first
        .answered(&["apps", "play"], &["rankings"], &OsEntropy)
        .unwrap();
    let week = last_week();
    let has =
        |id: &String| json!({"title_id": id, "app_id": id, "type": "base", "version_code": 0});
    let played = |id: &String| json!({"title_id": id, "weeks": {&week: 60}});
    let apps: Vec<Value> = games.iter().map(has).collect();
    let titles: Vec<Value> = games.iter().map(played).collect();
    let play = json!({"first_week": week, "last_week": week, "titles": titles});
    let readings = Readings {
        system: None,
        apps: serde_json::from_value(json!(apps)).unwrap(),
        homebrew: None,
        play: serde_json::from_value(play).unwrap(),
        transfers: None,
    };
    let allowed = client.plan_telemetry(Some(&agreed)).unwrap();
    let app = ClientApp::new("ExampleShelf", "2.7.0");
    let made = document(&allowed, &app, readings).unwrap().unwrap();
    client
        .send_telemetry(console, APP, &made, &agreed, None)
        .unwrap()
}

fn rankings_of(client: &mut Client<HttpTransport>) -> Vec<Section> {
    let mut found = client.sections().unwrap().sections;
    found.retain(|s| ranking_of(s).is_some());
    found
}

#[test]
fn the_client_on_the_reference_server() {
    // L-5.10-44, L-5.10-49, L-5.10-52
    let Some(python) = python() else {
        return;
    };
    for accounts in [1, 2] {
        let reference = Reference::start(&python, accounts);
        let url = reference.said["url"].as_str().unwrap();
        let bases = reference.said["games"].as_object().unwrap();
        let games: Vec<String> = bases.keys().take(3).cloned().collect();
        let people = usize::try_from(accounts).unwrap();
        let mut last = None;
        for (n, console) in CONSOLES.iter().enumerate().take(people) {
            let token = reference.said["tokens"][n].as_str().unwrap();
            let mut client = client(url, token);
            let entry = agree(&mut client, console, &games, accounts.into());
            assert_eq!(entry.uses, ["rankings"]);
            assert_eq!(entry.sections, ["apps", "play"]);
            last = Some(client);
        }
        let found = rankings_of(&mut last.unwrap());
        let kinds: Vec<_> = found.iter().map(|s| ranking_of(s).unwrap()).collect();
        assert_eq!(kinds, ["most-played", "most-installed"]);
        for section in &found {
            assert_eq!(section.apps.len(), 3);
            for game in &games {
                let of = bases[game].as_array().unwrap();
                let is_it = |id: &String| of.iter().any(|base| base == id);
                assert!(section.apps.iter().any(is_it), "{game}: {:?}", section.apps);
            }
        }
        assert_eq!(found[0].period.as_ref().unwrap().last_week, last_week());
    }
}

/// Serves the demo library over loopback, with rankings from one account.
fn serve() -> (String, &'static str) {
    let token = "fictional-token-of-lea-0123456789abcdef";
    let scopes = ["library", "account"];
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("lea", &scopes));
    let tokens = Arc::new(MemoryTokens::new());
    let owned = scopes.map(str::to_owned).to_vec();
    let record = TokenRecord::new("d_1", "lea", "Lea's console", owned, now());
    tokens.insert(&token_hash(token), record).unwrap();
    let mut options = Options::new(demo::UID, "Demo shelf", &OsEntropy);
    demo::BASE.clone_into(&mut options.base);
    options.auth = Some(Auth::new(accounts, tokens, Arc::new(OsEntropy)));
    options.telemetry = Some(Arc::new(MemoryTelemetry::new()));
    options.telemetry_settings = TelemetrySettings::new(&["view", "rankings"]);
    options.telemetry_settings.rankings_accounts = 1;
    let library = demo::library(Arc::new(OsEntropy)).unwrap();
    let server = Arc::new(Server::new(Arc::new(library), options).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(listener, router(server, false)).await.unwrap();
        });
    });
    (format!("http://127.0.0.1:{port}/"), token)
}

#[test]
fn the_python_client_on_the_server() {
    let Some(python) = python() else {
        return;
    };
    let (url, token) = serve();
    let games = ["0100CD3400020000", "0100AA7800040000", "0100AB1200010000"];
    let said = command(&python)
        .args(["client", &url, token, &last_week()])
        .args(games)
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .unwrap();
    assert!(said.status.success(), "the Python client failed");
    let read: serde_json::Map<String, Value> = serde_json::from_slice(&said.stdout).unwrap();
    let found = rankings_of(&mut client(&url, token));
    assert_eq!(found.len(), 2);
    assert_eq!(read.len(), 2);
    for section in &found {
        // Python read what this library reads.
        assert_eq!(read[ranking_of(section).unwrap()], json!(section));
        assert_eq!(section.apps.len(), 3);
    }
}
