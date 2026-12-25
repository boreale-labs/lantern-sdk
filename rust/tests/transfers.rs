//! What slows a download (SPEC.md § 5.10, § 6.7): the specification's vectors,
//! the header of a server, and a client that a server asks to come back later.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use std::collections::VecDeque;
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::client::{Client, ClientOptions, Entropy, Heard, PaceWatch, Source};
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::download::{Expected, MemorySink};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::TelemetryTransfers;
use lantern_protocol::telemetry::read;
use lantern_protocol::transfers::{
    Download, Link, Pace, PaceOn, SlowCause, Storage, read_pace, section, two_digits,
};
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

fn vectors(part: &str) -> Vec<Value> {
    let path = format!(
        "{}/../spec/vectors/transfers.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let all: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    all[part].as_array().unwrap().clone()
}

// The header.

#[test]
// L-6.7-7: what cannot be read, or is not known, says nothing.
fn the_headers_of_the_vectors() {
    for case in vectors("pace") {
        let reads = &case["reads"];
        let on = match reads["on"].as_str() {
            Some("account") => Some(PaceOn::Account),
            Some("device") => Some(PaceOn::Device),
            _ => None,
        };
        let wanted = match reads["word"].as_str() {
            None => None,
            Some("busy") => Some(Pace::Busy),
            Some("cold") => Some(Pace::Cold),
            Some("limited") => Some(Pace::Limited {
                on,
                ends_in: reads["for"].as_u64().map(|s| s as u32),
            }),
            Some(other) => panic!("{other}"),
        };
        assert_eq!(
            read_pace(case["value"].as_str()),
            wanted,
            "{}",
            case["name"]
        );
    }
}

fn limited(on: Option<PaceOn>, ends_in: Option<u32>) -> Pace {
    Pace::Limited { on, ends_in }
}

#[test]
fn a_header_is_read_as_it_was_written() {
    let hour = limited(Some(PaceOn::Account), Some(3600));
    assert_eq!(hour.header().unwrap(), "limited;on=account;for=3600");
    for pace in [Pace::Busy, Pace::Cold, Pace::LIMITED, hour] {
        assert_eq!(read_pace(Some(&pace.header().unwrap())), Some(pace));
    }
    for ends_in in [0, 604_801] {
        assert!(limited(None, Some(ends_in)).header().is_err());
    }
}

// The section.

fn download(of: &Value) -> Download {
    let mut out = Download {
        bytes: of["bytes"].as_u64().unwrap(),
        lasted: Duration::from_secs_f64(of["seconds"].as_f64().unwrap()),
        week: "2026-W52".to_owned(),
        link: match of["link"].as_str() {
            Some("wifi") => Some(Link::Wifi),
            Some("wired") => Some(Link::Wired),
            _ => None,
        },
        bars: of["bars"].as_u64().map(|b| b as u8),
        storage: match of["storage"].as_str() {
            Some("internal") => Some(Storage::Internal),
            Some("card") => Some(Storage::Card),
            _ => None,
        },
        ..Download::default()
    };
    for (word, seconds) in of["spent"].as_object().unwrap() {
        let cause = SlowCause::ALL.into_iter().find(|c| c.word() == word);
        let time = Duration::from_secs_f64(seconds.as_f64().unwrap());
        out.spend(cause.unwrap(), time);
    }
    out
}

#[test]
// L-5.10-62: seven tenths of the time or more.
fn the_causes_of_the_vectors() {
    for case in vectors("causes") {
        let cause = download(&case["download"]).slowed_by();
        let word = cause.map(SlowCause::word);
        assert_eq!(word, case["cause"].as_str(), "{}", case["name"]);
    }
    assert_eq!(Download::default().slowed_by(), None);
}

#[test]
// L-5.10-60 L-5.10-61: those that count, by link and storage, with two digits of their rate.
fn the_sections_of_the_vectors() {
    for case in vectors("sections") {
        let downloads: Vec<Download> = case["downloads"]
            .as_array()
            .unwrap()
            .iter()
            .map(download)
            .collect();
        let made = section(&downloads, "2026-W52").unwrap();
        let groups = serde_json::to_value(&made.groups).unwrap();
        assert_eq!(groups, case["groups"], "{}", case["name"]);
    }
    let rounded = [0, 7, 94, 95, 994, 995, 9_449_999, 9_450_000].map(two_digits);
    assert_eq!(rounded, [0, 7, 94, 95, 990, 1000, 9_400_000, 9_500_000]);
}

#[test]
fn a_section_covers_four_weeks() {
    let of = json!({"bytes": 1_000_000_000, "seconds": 100, "spent": {"network": 90}});
    let kept = ["2026-W48", "2026-W49", "2026-W52", "2027-W01"].map(|week| Download {
        week: week.to_owned(),
        ..download(&of)
    });
    let made = section(&kept, "2026-W52").unwrap();
    assert_eq!(
        (made.first_week.as_str(), made.last_week.as_str()),
        ("2026-W49", "2026-W52")
    );
    assert_eq!(made.groups[0].downloads, 2);
    assert_eq!(section(&kept, "2026-W54"), None);
}

#[test]
// L-5.10-63: words to come are left out, what is wrong is refused.
fn the_sections_a_server_receives() {
    for case in vectors("received") {
        let document = json!({
            "consent": "A".repeat(16),
            "uses": ["view"],
            "app": {"name": "Shelf", "version": "1.0"},
            "transfers": case["transfers"],
        });
        let read = read(&document);
        if let Some(kept) = case.get("kept") {
            let found = read.unwrap()["transfers"].clone();
            assert_eq!(&found, kept, "{}", case["name"]);
            serde_json::from_value::<TelemetryTransfers>(found).unwrap();
        } else {
            assert!(read.is_err(), "{}", case["name"]);
        }
    }
}

// A client.

struct Zeros;
impl Entropy for Zeros {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.fill(0);
    }
}

type Answer = (u16, Vec<(&'static str, String)>, Vec<u8>);

/// A server that gives its answers one after the other.
struct Answers(Mutex<VecDeque<Answer>>);

impl Transport for Answers {
    fn send(&self, _: &Request, _: Duration) -> Result<Response> {
        let (status, given, body) = self.0.lock().unwrap().pop_front().unwrap();
        let mut headers = Headers::new();
        for (name, value) in given {
            headers.set(name, value);
        }
        Ok(Response {
            status,
            headers,
            spki: None,
            body: Box::new(Cursor::new(body)),
        })
    }
}

/// What an app heard, and how long it waited; `patient` until it was asked to wait so long.
struct App {
    heard: Mutex<Vec<(Source, Option<Pace>, Duration)>>,
    waited: Mutex<Duration>,
    patient: Duration,
}

impl App {
    fn new(patient: u64) -> Arc<Self> {
        Arc::new(Self {
            heard: Mutex::default(),
            waited: Mutex::default(),
            patient: Duration::from_secs(patient),
        })
    }

    fn waited(&self) -> f64 {
        self.waited.lock().unwrap().as_secs_f64()
    }
}

impl PaceWatch for App {
    fn heard(&self, heard: &Heard<'_>) {
        assert_eq!(heard.sha256, sha256_hex(&file()));
        let said = (heard.source, heard.pace, heard.wait);
        self.heard.lock().unwrap().push(said);
    }
    fn pause(&self, time: Duration) -> bool {
        assert!(time <= Duration::from_millis(200));
        let mut waited = self.waited.lock().unwrap();
        *waited += time;
        *waited <= self.patient
    }
}

fn file() -> Vec<u8> {
    (0..4096u32).map(|i| (i % 251) as u8).collect()
}

fn whole() -> Answer {
    (200, Vec::new(), file())
}

fn later(status: u16, seconds: Option<u64>) -> Answer {
    let headers = seconds.map(|s| ("Retry-After", s.to_string()));
    (status, headers.into_iter().collect(), b"{}".to_vec())
}

fn fetch(answers: Vec<Answer>, app: Option<&Arc<App>>) -> Result<MemorySink> {
    let mut options = ClientOptions::new(Arc::new(Zeros));
    options.pace = app.map(|app| Arc::clone(app) as Arc<dyn PaceWatch>);
    let transport = Answers(Mutex::new(answers.into()));
    let mut client = Client::new("https://shelf.example.org", transport, options).unwrap();
    let mut sink = MemorySink::new();
    let (data, sha256) = (file(), sha256_hex(&file()));
    let expected = Expected {
        sha256: &sha256,
        size: data.len() as u64,
    };
    client.download("/f", &mut sink, expected, true)?;
    assert!(sink.committed() && sink.bytes() == data);
    Ok(sink)
}

fn status_of(failed: &Result<MemorySink>) -> (u16, Option<u64>, Option<Pace>) {
    let Err(Error::Problem(problem)) = failed else {
        panic!("{:?}", failed.as_ref().err());
    };
    (problem.status, problem.retry_after, problem.pace)
}

#[test]
// Annex B.2: not a failure, however many times, and never sooner than Retry-After.
fn a_server_that_says_later_is_waited_for() {
    for status in [429, 503] {
        let app = App::new(600);
        let mut answers = vec![later(status, Some(7)); 5];
        answers.push(whole());
        fetch(answers, Some(&app)).unwrap();
        assert!(app.waited() >= 35.0, "{}", app.waited());
    }
    // Without a time, it backs off.
    let app = App::new(600);
    fetch(
        vec![later(429, None), later(429, None), whole()],
        Some(&app),
    )
    .unwrap();
    assert!(app.waited() >= 3.0, "{}", app.waited());
}

#[test]
fn a_503_without_a_time_is_a_failure() {
    let app = App::new(600);
    let failed = fetch(vec![later(503, None)], Some(&app));
    assert_eq!(status_of(&failed), (503, None, None));
    assert!(app.waited() <= 0.0);
}

#[test]
fn a_wait_too_long_is_the_apps_to_decide() {
    let app = App::new(6000);
    let failed = fetch(vec![later(429, Some(7200))], Some(&app));
    assert_eq!(status_of(&failed), (429, Some(7200), None));
    assert!(app.waited() <= 0.0);
    let failed = fetch(vec![later(429, Some(250)); 3], Some(&app));
    assert_eq!(status_of(&failed), (429, Some(250), None));
    assert!((500.0..600.0).contains(&app.waited()), "{}", app.waited());
}

#[test]
fn nobody_waits_when_nobody_could_stop_it() {
    let mut answer = later(429, Some(2));
    answer.1.push(("Lantern-Pace", "busy".to_owned()));
    let failed = fetch(vec![answer], None);
    assert_eq!(status_of(&failed), (429, Some(2), Some(Pace::Busy)));
}

#[test]
// L-6.7-8: each answer says it again, and one without the header says that nothing slows it.
fn an_app_hears_what_slows_a_file() {
    let app = App::new(600);
    let mut answer = later(429, Some(2));
    let said = "limited;on=account;for=60".to_owned();
    answer.1.push(("Lantern-Pace", said));
    fetch(vec![answer, whole()], Some(&app)).unwrap();
    let pace = Some(limited(Some(PaceOn::Account), Some(60)));
    let wanted = [(pace, 2), (pace, 1), (None, 0)]
        .map(|(pace, left)| (Source::Server, pace, Duration::from_secs(left)));
    // Told again as it goes, so that a screen counts down.
    assert_eq!(*app.heard.lock().unwrap(), wanted);
}

#[test]
fn an_app_stops_a_wait() {
    let app = App::new(1);
    let failed = fetch(vec![later(429, Some(60)), whole()], Some(&app));
    assert!(matches!(failed, Err(Error::Stopped(_))));
    assert!(app.waited() < 2.0);
}

#[cfg(feature = "server")]
mod server {
    use lantern_protocol::server::{
        AccountInfo, Auth, MemoryAccounts, MemoryLibrary, MemoryTokens, Options, PaceQuery,
        Problem, Request, Server, TokenRecord, Tokens, token_hash,
    };

    use super::*;

    type Said = std::result::Result<Option<Pace>, Problem>;

    /// The answer for a file of a server that says `said`, and what it was asked and told.
    fn ask(
        said: Said,
        method: &str,
        token: bool,
        range: bool,
    ) -> (u16, Headers, Vec<PaceQuery>, usize) {
        let library = MemoryLibrary::new("/api/lantern", Arc::new(Zeros));
        let app = serde_json::from_value(json!({
            "id": "", "platform": "switch", "title_id": "0100F00DCAFE0000",
            "app_id": "0100F00DCAFE0000", "type": "base", "version_code": 0,
            "format": "nsp", "name": "Frost Harbor", "size": 0, "sha256": "", "file": "",
        }));
        let app = library.add_app_bytes(app.unwrap(), file()).unwrap();
        let tokens = Arc::new(MemoryTokens::new());
        let scopes = vec!["library".to_owned()];
        let record = TokenRecord::new("d_1", "lea", "Lea's console", scopes, 1);
        tokens
            .insert(&token_hash("a-token-of-lea"), record)
            .unwrap();
        let accounts = Arc::new(MemoryAccounts::new());
        accounts.insert(AccountInfo::new("lea", &["library"]));
        let (seen, told) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(0)));
        let mut options =
            Options::new("6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14", "Demo shelf", &Zeros);
        let mut auth = Auth::new(accounts, tokens, Arc::new(Zeros));
        auth.public = true;
        options.auth = Some(auth);
        options.cors_origins = vec!["https://page.example.org".to_owned()];
        let queries = Arc::clone(&seen);
        options.pace = Some(Arc::new(move |query| {
            queries.lock().unwrap().push(query.clone());
            said.clone()
        }));
        let errors = Arc::clone(&told);
        options.on_error = Some(Arc::new(move |_, _| *errors.lock().unwrap() += 1));
        let server = Server::new(Arc::new(library), options).unwrap();
        let mut headers = Headers::new();
        headers.set("Host", "shelf.example.org");
        headers.set("Origin", "https://page.example.org");
        if token {
            headers.set("Authorization", "Bearer a-token-of-lea");
        }
        if range {
            headers.set("Range", "bytes=0-9");
        }
        let reply = server.handle(&Request {
            method: method.to_owned(),
            path: app.file,
            query: String::new(),
            headers,
            body: Vec::new(),
            secure: true,
            remote: Some("192.168.1.9".parse().unwrap()),
        });
        let queries = seen.lock().unwrap().clone();
        let told = *told.lock().unwrap();
        (reply.status, reply.headers.clone(), queries, told)
    }

    const HOUR: Pace = Pace::Limited {
        on: Some(PaceOn::Account),
        ends_in: Some(3600),
    };

    #[test]
    // L-6.7-1: in a part of the file too, and to a page of a browser.
    fn a_server_says_that_it_slows_a_file() {
        for (range, status) in [(false, 200), (true, 206)] {
            let (got, headers, queries, _) = ask(Ok(Some(HOUR)), "GET", true, range);
            assert_eq!(got, status);
            let said = headers.get("Lantern-Pace");
            assert_eq!(said, Some("limited;on=account;for=3600"));
            let exposed = headers.get("Access-Control-Expose-Headers").unwrap();
            assert!(exposed.contains("Lantern-Pace"));
            assert_eq!(queries[0].size, 4096);
            assert_eq!(queries[0].sha256, sha256_hex(&file()));
            assert_eq!(queries[0].account.as_deref(), Some("lea"));
            assert_eq!(queries[0].address, "192.168.1.9".parse().ok());
        }
    }

    #[test]
    // L-6.7-3: without a token there is no account nor device to name.
    fn a_limit_on_an_account_is_said_to_nobody_else() {
        let (status, headers, queries, _) = ask(Ok(Some(HOUR)), "GET", false, false);
        assert_eq!((status, queries[0].account.as_deref()), (200, None));
        assert_eq!(headers.get("Lantern-Pace"), Some("limited;for=3600"));
    }

    #[test]
    // L-6.7-2: nothing when nothing slows, nor for a HEAD, whose answer slows nobody.
    fn nothing_is_said_without_a_reason() {
        assert_eq!(
            ask(Ok(None), "GET", true, false).1.get("Lantern-Pace"),
            None
        );
        let (_, headers, queries, _) = ask(Ok(Some(Pace::Busy)), "HEAD", true, false);
        assert!(headers.get("Lantern-Pace").is_none() && queries.is_empty());
    }

    #[test]
    fn a_pace_that_cannot_be_said_costs_no_file() {
        let (status, headers, _, told) = ask(Ok(Some(limited(None, Some(0)))), "GET", true, false);
        assert_eq!((status, headers.get("Lantern-Pace"), told), (200, None, 1));
        let mut problem = Problem::new(429, "slow_down", "Later.");
        let after = ("Retry-After".to_owned(), "30".to_owned());
        problem.headers.push(after);
        let (status, headers, _, told) = ask(Err(problem), "GET", true, false);
        assert_eq!(
            (status, headers.get("Retry-After"), told),
            (429, Some("30"), 0)
        );
    }
}
