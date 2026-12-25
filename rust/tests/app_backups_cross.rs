//! An app's own backups (SPEC.md § 9.5) between Rust and Python
//! (`tests/fixtures/app_backups.py`): the Rust client on the specification's
//! reference server, and the Python library's client on the Rust server. What
//! one encrypts, the other opens.
//!
//! It needs a Python with `cryptography`: `LANTERN_PYTHON` names it, and the
//! tests are skipped without it.

#![cfg(feature = "e2e")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::assigning_clones
)]

mod common;

use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use common::demo;
use lantern_protocol::bytes::{from_base64, to_hex};
use lantern_protocol::client::{AppBackupsOptions, Client, ClientOptions, Entropy, OsEntropy};
use lantern_protocol::e2e::{SaveKey, encrypt_app, new_app_header};
use lantern_protocol::error::Error;
use lantern_protocol::http_transport::{HttpOptions, HttpTransport};
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::server::axum_adapter::router;
use lantern_protocol::server::{
    AccountInfo, AppBackupsMode, Auth, MemoryAccounts, MemoryAppBackups, MemoryTokens, Options,
    Server, TokenRecord, Tokens, token_hash,
};
use lantern_protocol::signatures::DeviceKey;
use serde_json::Value;

const FROSTLINE: &str = "org.example.frostline";

fn python() -> Option<String> {
    let python = std::env::var("LANTERN_PYTHON").ok();
    if python.is_none() {
        // A run that lost its Python must not pass by checking nothing
        assert!(
            std::env::var("CI").as_deref() != Ok("true")
                || std::env::var("LANTERN_PYTHON_OPTIONAL").is_ok(),
            "LANTERN_PYTHON is not set under CI: no Python to exchange backups with"
        );
        eprintln!("LANTERN_PYTHON is not set: no Python to exchange backups with");
    }
    python
}

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/app_backups.py")
}

fn command(python: &str) -> Command {
    let mut command = Command::new(python);
    command
        .arg(fixture())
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
    fn start(python: &str, closed: bool) -> Self {
        let mut child = command(python)
            .arg("serve")
            .args(closed.then_some("--closed"))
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

    /// A client of lea's console, whose token its key signs for.
    fn client(&self) -> Client<HttpTransport> {
        let mut options = ClientOptions::new(Arc::new(OsEntropy));
        options.platform = Some("switch".to_owned());
        let transport = HttpTransport::new(&HttpOptions::default()).unwrap();
        let mut client =
            Client::new(self.said["url"].as_str().unwrap(), transport, options).unwrap();
        let seed = from_base64(self.said["seed"].as_str().unwrap()).unwrap();
        let key = DeviceKey::from_seed(seed.try_into().unwrap());
        client
            .set_token(self.said["token"].as_str(), Some(key))
            .unwrap();
        client
    }
}

impl Drop for Reference {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

fn seal(key: &SaveKey, content: &[u8]) -> Vec<u8> {
    let header = new_app_header(key, FROSTLINE, &OsEntropy).unwrap();
    encrypt_app(key, FROSTLINE, content, &header).unwrap()
}

fn is_problem<T>(result: Result<T, Error>, expected: ProblemKind) -> bool {
    matches!(result, Err(Error::Problem(problem)) if problem.kind == expected)
}

#[test]
fn the_client_on_the_reference_server() {
    let Some(python) = python() else {
        return;
    };
    let reference = Reference::start(&python, false);
    let mut client = reference.client();
    assert!(client.app_backups_open().unwrap());
    let key = SaveKey::generate(&OsEntropy);
    let contents: [Vec<u8>; 3] = [b"one".to_vec(), Vec::new(), vec![7; 200_000]];
    for content in &contents {
        let sealed = seal(&key, content);
        let made = client.send_app_backup(FROSTLINE, &sealed, None).unwrap();
        // The same bytes sent again are the backup it has (L-9.5-9).
        let again = client.send_app_backup(FROSTLINE, &sealed, None).unwrap();
        assert_eq!(made, again);
        assert_eq!(
            client.open_app_backup(FROSTLINE, &made, &key).unwrap(),
            *content
        );
    }
    // It keeps two: the oldest went.
    let options = AppBackupsOptions {
        homebrew: Some(FROSTLINE.to_owned()),
        ..AppBackupsOptions::default()
    };
    let mut options_of_one = options.clone();
    options_of_one.list.page_size = Some(1);
    let found = client.all_app_backups(&options_of_one).unwrap();
    let opened: Vec<Vec<u8>> = found
        .iter()
        .map(|b| client.open_app_backup(FROSTLINE, b, &key).unwrap())
        .collect();
    assert_eq!(opened, [contents[2].clone(), contents[1].clone()]);
    assert_eq!(client.account().unwrap().totals.app_backups, Some(2));

    client.delete_app_backup(&found[0]).unwrap();
    assert!(is_problem(
        client.delete_app_backup(&found[0]),
        ProblemKind::NotFound
    ));
    client.delete_app_backups(FROSTLINE, None).unwrap();
    assert!(client.app_backups(&options).unwrap().items.is_empty());
}

#[test]
fn the_client_on_a_reference_server_closed_to_new_ones() {
    // L-9.5-22, L-9.5-23
    let Some(python) = python() else {
        return;
    };
    let reference = Reference::start(&python, true);
    let mut client = reference.client();
    assert!(client.offers("app_backups").unwrap());
    assert!(!client.app_backups_open().unwrap());
    let sealed = seal(&SaveKey::generate(&OsEntropy), b"lists");
    assert!(client.send_app_backup(FROSTLINE, &sealed, None).is_err());
    let listed = client.app_backups(&AppBackupsOptions::default()).unwrap();
    assert!(listed.items.is_empty());
}

/// Serves the demo library over loopback with the apps' own backups open, to
/// lea's console: its address and token.
fn serve() -> (String, &'static str) {
    let token = "fictional-token-of-lea-0123456789abcdef";
    let scopes = ["library", "account", "app_backups"];
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("lea", &scopes));
    let tokens = Arc::new(MemoryTokens::new());
    let owned = scopes.map(str::to_owned).to_vec();
    let record = TokenRecord::new("d_1", "lea", "Lea's console", owned, 1_797_967_800);
    tokens.insert(&token_hash(token), record).unwrap();
    let entropy: Arc<dyn Entropy> = Arc::new(OsEntropy);
    let mut options = Options::new(demo::UID, "Demo shelf", entropy.as_ref());
    options.base = demo::BASE.to_owned();
    options.auth = Some(Auth::new(accounts, tokens, Arc::clone(&entropy)));
    options.app_backups = Some(Arc::new(MemoryAppBackups::new()));
    options.app_backups_mode = AppBackupsMode::Open;
    let library = demo::library(entropy).unwrap();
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
    let mut options = ClientOptions::new(Arc::new(OsEntropy));
    options.platform = Some("switch".to_owned());
    let transport = HttpTransport::new(&HttpOptions::default()).unwrap();
    let mut client = Client::new(&url, transport, options).unwrap();
    client.set_token(Some(token), None).unwrap();
    let key = SaveKey::generate(&OsEntropy);
    for content in ["one, by Rust", "two, by Rust"] {
        client
            .send_app_backup(FROSTLINE, &seal(&key, content.as_bytes()), None)
            .unwrap();
    }
    let mut child = command(&python)
        .args(["client", &url, token, &to_hex(key.raw()), FROSTLINE])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    assert!(child.wait().unwrap().success(), "the Python client failed");
    let opened: Vec<String> = serde_json::from_str(&said).unwrap();
    assert_eq!(opened, ["two, by Rust", "one, by Rust"]);
    // What Python sent opens here.
    let found = client
        .all_app_backups(&AppBackupsOptions::default())
        .unwrap();
    assert_eq!(found.len(), 3);
    assert_eq!(
        client.open_app_backup(FROSTLINE, &found[0], &key).unwrap(),
        b"sent by Python"
    );
}
