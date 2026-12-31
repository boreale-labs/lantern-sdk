//! What a server asks for (SPEC.md § 5.10) and where a pairing stands (§ 5.2),
//! on the client's side: the specification's vectors (`vectors/asks.json`),
//! then the client before it asks for a code and while it polls, against a
//! scripted server.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]

use std::io::Cursor;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::asks::{
    AsksRead, CODE_LIFE, PAIRING_STATES, PairingProgress, PairingStage, Why, pairing_plan,
    pairing_plan_of, pairing_state, read_asks, read_asks_of, services_plan, services_plan_of,
};
use lantern_protocol::client::{Client, ClientOptions, Entropy, SaveMeta};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::Handshake;
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

fn file(folder: &str, name: &str) -> Value {
    let path = format!(
        "{}/../spec/{folder}/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn cases(list: &str) -> Vec<Value> {
    file("vectors", "asks")[list].as_array().unwrap().clone()
}

fn words(value: &Value) -> Option<Vec<&str>> {
    let list = value.as_array()?;
    Some(list.iter().map(|w| w.as_str().unwrap()).collect())
}

fn asks() -> Value {
    json!({"telemetry": {
        "sections": ["system", "apps", "play"],
        "uses": ["view", "statistics", "history"],
        "required": ["system", "view"],
        "proposed": ["play", "statistics"],
        "history_days": 365,
    }})
}

// The vectors.

// L-5.10-69 to L-5.10-72: the screen, whether a code is asked for, and `agreed`.
#[test]
fn what_a_client_does_before_it_asks_for_a_code() {
    let all = cases("pairings");
    assert_eq!(all.len(), 15);
    for case in all {
        let name = case["name"].as_str().unwrap();
        let said = Some(&case["asks"]).filter(|a| !a.is_null());
        let reads = words(&case["reads"]).unwrap();
        let answer = words(&case["answer"]);
        let plan = pairing_plan(said, &reads, answer.as_deref());
        let screen = plan
            .screen
            .as_ref()
            .map_or(Value::Null, lantern_protocol::asks::AsksScreen::to_json);
        assert_eq!(screen, case["screen"], "{name}");
        assert_eq!(plan.pair, case["pair"].as_bool().unwrap(), "{name}");
        assert_eq!(json!(plan.agreed), case["agreed"], "{name}");
        assert_eq!(plan.why.map(Why::as_str), case["why"].as_str(), "{name}");
    }
}

// L-5.2-19, L-5.2-20, L-5.2-21.
#[test]
fn what_a_client_shows_while_it_polls() {
    let all = cases("polls");
    assert_eq!(all.len(), 10);
    for case in all {
        let name = case["name"].as_str().unwrap();
        let status = u16::try_from(case["status"].as_u64().unwrap()).unwrap();
        let body = Some(&case["body"]).filter(|b| !b.is_null());
        let found = pairing_state(status, body, case["counted"].as_i64());
        assert_eq!(
            found.state.as_str(),
            case["state"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(json!(found.left), case["left"], "{name}");
        assert_eq!(
            found.over(),
            !matches!(found.state.as_str(), "waiting" | "seen")
        );
        assert!(PAIRING_STATES.contains(&found.state.as_str()));
    }
    assert_eq!(CODE_LIFE, 600);
}

// What is not known and not required is skipped; what is not a list requires nothing.
#[test]
fn asks_read_without_trust() {
    let nothing = AsksRead::default();
    assert_eq!(read_asks(None), nothing);
    assert_eq!(read_asks(Some(&json!({}))), nothing);
    assert_eq!(read_asks(Some(&json!({"telemetry": "all of it"}))), nothing);
    assert_eq!(read_asks(Some(&json!(["telemetry"]))), nothing);
    let odd = json!({"telemetry": {"sections": ["system", 7], "uses": ["view"], "required": "view", "proposed": [3]}});
    assert_eq!(read_asks(Some(&odd)), nothing);
    // A later member that is no object, or requires nothing that is a list, requires nothing.
    assert!(
        !read_asks(Some(
            &json!({"sync": "wishes", "more": {"required": "all"}})
        ))
        .older
    );
    let mut hello = file("examples/v1", "handshake");
    hello["asks"] = asks();
    let hello: Handshake = serde_json::from_value(hello).unwrap();
    let said = read_asks_of(hello.asks.as_ref());
    assert_eq!(said.required, ["system", "view"]);
    assert_eq!(said.proposed, ["play", "statistics"]);
    let none: Option<&[&str]> = None;
    assert!(pairing_plan_of(&hello, &["system"], none).screen.is_some());
}

// The client, before the code.

type Handler = dyn Fn(&Request, usize) -> Result<Response> + Send + Sync;

#[derive(Clone)]
struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    handler: Arc<Handler>,
}

impl Fake {
    fn requests(&self) -> Vec<Request> {
        self.seen.lock().unwrap().clone()
    }

    fn sent(&self) -> Value {
        serde_json::from_slice(&self.requests().last().unwrap().body).unwrap()
    }
}

impl Transport for Fake {
    fn send(&self, request: &Request, _timeout: Duration) -> Result<Response> {
        let n = {
            let mut seen = self.seen.lock().unwrap();
            seen.push(request.clone());
            seen.len() - 1
        };
        (self.handler)(request, n)
    }
}

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU8 = AtomicU8::new(1);
        buffer.fill(NEXT.fetch_add(1, Ordering::SeqCst));
    }
}

type Answer = (u16, &'static str, Vec<u8>);

fn doc(status: u16, body: &Value) -> Answer {
    (status, "application/json", body.to_string().into_bytes())
}

fn waiting(body: Option<Value>) -> Answer {
    let body = body.map_or_else(Vec::new, |b| b.to_string().into_bytes());
    (202, "application/json", body)
}

fn token() -> Answer {
    doc(200, &file("examples/v1", "pairing-token"))
}

const URL: &str = "https://shelf.example.org";

/// A client of a server whose handshake has `asks`, which answers a pairing
/// request with `pairing` (a code when `None`) and the polls with `polls`, in
/// turn; the clock is the test's, in seconds.
fn client_of(
    asks: Option<Value>,
    pairing: Option<Answer>,
    polls: Vec<Answer>,
) -> (Client<Fake>, Fake, Arc<AtomicU64>) {
    let mut hello = file("examples/v1", "handshake");
    if let Some(asks) = asks {
        hello["asks"] = asks;
    }
    let polls = Mutex::new(polls.into_iter());
    let handler = move |r: &Request, _: usize| {
        let (status, kind, body) = if r.url.ends_with("/.well-known/lantern") {
            doc(200, &hello)
        } else if r.url.ends_with("/pairing") {
            let code = doc(200, &file("examples/v1", "pairing-code"));
            pairing.clone().unwrap_or(code)
        } else if r.url.contains("/pairing/") {
            polls.lock().unwrap().next().unwrap()
        } else {
            unreachable!("{} {} should not have left", r.method, r.url);
        };
        let mut headers = Headers::new();
        headers.set("Content-Type", kind);
        Ok(Response {
            status,
            headers,
            spki: Some("ab".repeat(32)),
            body: Box::new(Cursor::new(body)),
        })
    };
    let fake = Fake {
        seen: Arc::default(),
        handler: Arc::new(handler),
    };
    let clock = Arc::new(AtomicU64::new(1000));
    let at = Arc::clone(&clock);
    let mut options = ClientOptions::new(Arc::new(Counter));
    #[allow(clippy::cast_precision_loss)]
    let read = move || at.load(Ordering::SeqCst) as f64;
    options.clock = Arc::new(read);
    options.platform = Some("switch".to_owned());
    let client = Client::new(URL, fake.clone(), options).unwrap();
    (client, fake, clock)
}

const DEVICE: &str = "Lea's Switch";

// L-5.10-72: only what is required and was accepted, and nothing where nothing is required.
#[test]
fn agreed_goes_to_a_server_that_requires_and_to_no_other() {
    let (mut client, fake, _) = client_of(Some(asks()), None, Vec::new());
    let hello = client.handshake().unwrap();
    let plan = pairing_plan_of(
        &hello,
        &["system", "play"],
        Some(&["system", "view", "play"]),
    );
    assert!(plan.pair);
    assert_eq!(plan.agreed.as_deref().unwrap(), ["system", "view"]);
    let scopes = ["library"];
    let all = ["view", "system", "play"];
    client
        .pair_agreed(DEVICE, &scopes, None, None, None, &all)
        .unwrap();
    assert_eq!(fake.sent()["agreed"], json!(["system", "view"]));
    // A section the app does not read may lack.
    client
        .pair_agreed(DEVICE, &scopes, None, None, None, &["view"])
        .unwrap();
    assert_eq!(fake.sent()["agreed"], json!(["view"]));
    let mut optional = asks();
    optional["telemetry"]["required"] = json!([]);
    for said in [None, Some(optional)] {
        let (mut client, fake, _) = client_of(said, None, Vec::new());
        let agreed = ["system", "view"];
        client
            .pair_agreed(DEVICE, &scopes, None, None, None, &agreed)
            .unwrap();
        assert!(fake.sent().get("agreed").is_none());
        client.pair(DEVICE, &scopes, None, None, None).unwrap();
        assert!(fake.sent().get("agreed").is_none());
    }
}

// L-5.10-70, L-5.10-71: refused, or required by a version this one does not know.
#[test]
fn no_code_is_asked_for_and_nothing_is_sent() {
    let mut later = asks();
    later["telemetry"]["required"] = json!(["view", "weather"]);
    let mut member = asks();
    member["sync"] = json!({"required": ["wishes"]});
    let none: Option<&[&str]> = None;
    let all: [(Value, Option<&[&str]>, Why); 5] = [
        (asks(), none, Why::Refused),
        (asks(), Some(&[]), Why::Refused),
        (asks(), Some(&["system", "statistics"]), Why::Refused),
        (later, Some(&["view", "weather"]), Why::Older),
        (member, Some(&["system", "view"]), Why::Older),
    ];
    for (said, agreed, why) in all {
        let (mut client, fake, _) = client_of(Some(said), None, Vec::new());
        let scopes = ["library"];
        let found = match agreed {
            None => client.pair(DEVICE, &scopes, None, None, None),
            Some(agreed) => client.pair_agreed(DEVICE, &scopes, None, None, None, agreed),
        };
        let Err(Error::NotAgreed { why: found }) = found else {
            panic!("{why:?}: a code was asked for");
        };
        assert_eq!(found, why);
        assert!(found_text(&Error::NotAgreed { why }).contains("this server requires"));
        // The handshake, and nothing after it.
        let urls: Vec<String> = fake.requests().into_iter().map(|r| r.url).collect();
        assert_eq!(urls, [format!("{URL}/.well-known/lantern")]);
    }
}

fn found_text(error: &Error) -> String {
    error.to_string()
}

// L-5.10-73, L-5.10-75: `403` `agreement_required` with `asks`, at the pairing and on any route after.
#[test]
fn the_servers_refusal_says_what_it_asks() {
    let mut problem = json!({
        "schema": 1,
        "status": 403,
        "code": "agreement_required",
        "title": "Agreement required",
        "detail": "This server only pairs a device whose user agreed to what it requires.",
        "asks": asks(),
    });
    // An asks that came after the handshake.
    let (mut client, _, _) = client_of(None, Some(doc(403, &problem)), Vec::new());
    let Err(Error::Problem(refused)) = client.pair(DEVICE, &["library"], None, None, None) else {
        panic!("paired");
    };
    assert_eq!(refused.kind, ProblemKind::AgreementRequired);
    assert_eq!(refused.code.as_deref(), Some("agreement_required"));
    assert_eq!(read_asks_of(refused.asks()).required, ["system", "view"]);
    let said = json!(refused.asks());
    let none: Option<&[&str]> = None;
    assert!(
        pairing_plan(Some(&said), &["system"], none)
            .screen
            .is_some()
    );
    problem.as_object_mut().unwrap().remove("asks");
    let (mut client, _, _) = client_of(None, Some(doc(403, &problem)), Vec::new());
    let Err(Error::Problem(refused)) = client.pair(DEVICE, &["library"], None, None, None) else {
        panic!("paired");
    };
    assert_eq!(refused.kind, ProblemKind::AgreementRequired);
    assert!(refused.asks().is_none());
    // Another 403 has no asks to read, whatever it holds.
    problem["code"] = json!("forbidden");
    problem["asks"] = asks();
    let (mut client, _, _) = client_of(None, Some(doc(403, &problem)), Vec::new());
    let Err(Error::Problem(refused)) = client.pair(DEVICE, &["library"], None, None, None) else {
        panic!("paired");
    };
    assert_eq!(refused.kind, ProblemKind::Forbidden);
    assert!(refused.asks().is_none());
}

// The client, while it polls.

fn progress(state: PairingStage, left: Option<i64>) -> PairingProgress {
    let mut found = PairingProgress::default();
    found.state = state;
    found.left = left;
    found
}

// L-5.2-19, L-5.2-21: the server's `expires` at each 202 that has one, the device's own count between.
#[test]
fn the_state_and_the_time_left_while_it_waits() {
    let polls = vec![
        waiting(None), // an older server: no body
        waiting(Some(
            json!({"schema": 1, "state": "waiting", "expires": 412}),
        )),
        waiting(Some(json!({"schema": 1, "state": "seen", "expires": 400}))),
        // A later state, a time that cannot be.
        waiting(Some(
            json!({"schema": 1, "state": "checked", "expires": 9000}),
        )),
        waiting(Some(json!([1, 2]))),
        (202, "application/json", b"{not json".to_vec()),
        (202, "application/json", vec![b' '; 1 << 16]),
        token(),
    ];
    let (mut client, _, clock) = client_of(None, None, polls);
    let mut pairing = client.pair(DEVICE, &["library"], None, None, None).unwrap();
    let now = || {
        #[allow(clippy::cast_precision_loss)]
        let now = clock.load(Ordering::SeqCst) as f64;
        now
    };
    assert_eq!(
        pairing.progress(now()),
        progress(PairingStage::Waiting, Some(600))
    );
    let mut shown = Vec::new();
    loop {
        if client.follow_pairing(&mut pairing).unwrap().is_some() {
            break;
        }
        shown.push(pairing.progress(now()));
        clock.fetch_add(5, Ordering::SeqCst);
    }
    let waits = |left| progress(PairingStage::Waiting, Some(left));
    assert_eq!(
        shown,
        [
            waits(600),
            waits(412),
            progress(PairingStage::Seen, Some(400)),
            waits(395),
            waits(390),
            waits(385),
            waits(380),
        ]
    );
    assert_eq!(
        pairing.progress(now()),
        progress(PairingStage::Paired, None)
    );
    assert!(pairing.progress(now()).over());
    assert_eq!(pairing.state, PairingStage::Paired);
}

// L-5.2-20: `refused` or `expired` when the server says so.
#[test]
fn the_end_says_which_it_was() {
    let gone = |more: Value| {
        let mut problem = json!({"schema": 1, "status": 410, "code": "gone", "title": "Gone"});
        for (key, value) in more.as_object().unwrap() {
            problem[key] = value.clone();
        }
        doc(410, &problem)
    };
    let all = [
        (gone(json!({"pairing": "refused"})), PairingStage::Refused),
        (gone(json!({"pairing": "expired"})), PairingStage::Expired),
        (gone(json!({"pairing": "approved"})), PairingStage::Ended),
        (gone(json!({"pairing": 7})), PairingStage::Ended),
        (gone(json!({})), PairingStage::Ended),
        ((410, "text/plain", b"gone".to_vec()), PairingStage::Ended),
    ];
    for (end, state) in all {
        let seen = waiting(Some(json!({"schema": 1, "state": "seen", "expires": 30})));
        let (mut client, fake, clock) = client_of(None, None, vec![seen, end]);
        let mut pairing = client.pair(DEVICE, &["library"], None, None, None).unwrap();
        assert!(client.follow_pairing(&mut pairing).unwrap().is_none());
        #[allow(clippy::cast_precision_loss)]
        let now = clock.load(Ordering::SeqCst) as f64;
        assert_eq!(
            pairing.progress(now),
            progress(PairingStage::Seen, Some(30))
        );
        let Err(Error::Problem(over)) = client.follow_pairing(&mut pairing) else {
            panic!("{state:?}: no end");
        };
        assert_eq!(over.kind, ProblemKind::Gone);
        assert_eq!(pairing.progress(now), progress(state, None));
        assert_eq!(pairing.state, state);
        assert_eq!(fake.requests().len(), 4);
    }
}

// L-5.2-21: counted from the last `expires` read, on the caller's clock.
#[test]
fn the_code_expires_by_the_devices_own_count() {
    let polls = vec![
        waiting(Some(json!({"schema": 1, "state": "waiting", "expires": 8}))),
        waiting(None),
    ];
    let (mut client, _, clock) = client_of(None, None, polls);
    let mut pairing = client.pair(DEVICE, &["library"], None, None, None).unwrap();
    let mut shown = Vec::new();
    let mut now = 1000.0;
    while !pairing.expired(now) {
        assert!(client.follow_pairing(&mut pairing).unwrap().is_none());
        shown.push(pairing.progress(now));
        clock.fetch_add(5, Ordering::SeqCst);
        now += 5.0;
    }
    shown.push(pairing.progress(now));
    assert_eq!(
        shown,
        [
            progress(PairingStage::Waiting, Some(8)),
            progress(PairingStage::Waiting, Some(3)),
            progress(PairingStage::Expired, None),
        ]
    );
    assert!(pairing.left(now).abs() < f64::EPSILON);
    // The plain poll reads nothing of where it stands.
    let (mut client, _, _) = client_of(None, None, vec![waiting(Some(json!({"state": "seen"})))]);
    let pairing = client.pair(DEVICE, &["library"], None, None, None).unwrap();
    assert!(client.poll_pairing(&pairing).unwrap().is_none());
    assert_eq!(pairing.state, PairingStage::Waiting);
}

// Services (SPEC.md § 5.12) and saves closed to new ones (§ 9.1).

fn services() -> Value {
    json!({"services": {"required": ["app_backups"], "proposed": ["saves"]}})
}

// L-5.12-6 to L-5.12-8, L-5.12-13: the screen, whether a code is asked for, and `agreed_services`.
#[test]
fn what_a_client_does_of_the_services_before_it_asks_for_a_code() {
    let all = cases("services");
    assert_eq!(all.len(), 9);
    for case in all {
        let name = case["name"].as_str().unwrap();
        let said = Some(&case["asks"]).filter(|a| !a.is_null());
        let offers = words(&case["offers"]).unwrap();
        let answer = words(&case["answer"]);
        let plan = services_plan(said, &offers, answer.as_deref());
        let screen = plan
            .screen
            .as_ref()
            .map_or(Value::Null, lantern_protocol::asks::ServicesScreen::to_json);
        assert_eq!(screen, case["screen"], "{name}");
        assert_eq!(plan.pair, case["pair"].as_bool().unwrap(), "{name}");
        assert_eq!(
            json!(plan.agreed_services),
            case["agreed_services"],
            "{name}"
        );
        assert_eq!(plan.why.map(Why::as_str), case["why"].as_str(), "{name}");
    }
}

// `services` is read, not taken for a member of a later version (L-5.10-71); what is no list requires nothing.
#[test]
fn services_are_not_a_member_of_a_later_version() {
    assert_eq!(read_asks(Some(&services())), AsksRead::default());
    let none: Option<&[&str]> = None;
    assert!(pairing_plan(Some(&services()), &["system"], none).pair);
    for odd in [
        json!({"services": "all of them"}),
        json!({"services": {"required": "saves"}}),
    ] {
        assert!(services_plan(Some(&odd), &["saves"], none).pair);
    }
    let mut hello = file("examples/v1", "handshake");
    hello["asks"] = services();
    let hello: Handshake = serde_json::from_value(hello).unwrap();
    let plan = services_plan_of(&hello, &["app_backups"], none);
    assert!(plan.screen.is_some() && !plan.pair);
}

// L-5.12-8: the required services whose scope is asked for, to a server that requires one, and no other.
#[test]
fn agreed_services_go_to_a_server_that_requires_and_to_no_other() {
    let none: &[&str] = &[];
    let both = ["saves", "app_backups"];
    let (mut client, fake, _) = client_of(Some(services()), None, Vec::new());
    let scopes = ["library", "app_backups", "saves"];
    client
        .pair_agreed_services(DEVICE, &scopes, None, None, None, none, &both)
        .unwrap();
    assert_eq!(fake.sent()["agreed_services"], json!(["app_backups"]));
    assert!(fake.sent().get("agreed").is_none());
    // The required one is not asked.
    let scopes = ["library", "saves"];
    client
        .pair_agreed_services(DEVICE, &scopes, None, None, None, none, &both)
        .unwrap();
    assert!(fake.sent().get("agreed_services").is_none());
    let proposed = json!({"services": {"required": [], "proposed": ["saves"]}});
    for said in [None, Some(proposed)] {
        let (mut client, fake, _) = client_of(said, None, Vec::new());
        client
            .pair_agreed_services(DEVICE, &scopes, None, None, None, none, &both)
            .unwrap();
        assert!(fake.sent().get("agreed_services").is_none());
    }
}

// L-5.12-7, L-5.12-13: nothing but the handshake leaves.
#[test]
fn no_code_is_asked_for_without_a_required_service() {
    let later = json!({"services": {"required": ["wishes"], "proposed": []}});
    let all: [(Value, &[&str], Why); 4] = [
        (services(), &[], Why::Refused),
        (services(), &["saves"], Why::Refused),
        (later.clone(), &["wishes"], Why::Older),
        (later, &[], Why::Older),
    ];
    let scopes = ["library", "app_backups"];
    for (said, agreed, why) in all {
        let (mut client, fake, _) = client_of(Some(said), None, Vec::new());
        let none: &[&str] = &[];
        let found = if agreed.is_empty() {
            client.pair(DEVICE, &scopes, None, None, None)
        } else {
            client.pair_agreed_services(DEVICE, &scopes, None, None, None, none, agreed)
        };
        let Err(Error::NotAgreed { why: found }) = found else {
            panic!("{why:?}: a code was asked for");
        };
        assert_eq!(found, why);
        assert_eq!(fake.requests().len(), 1);
    }
}

// L-9.1-5: no save leaves for a server closed to new ones.
#[test]
fn no_save_is_sent_to_a_server_closed_to_new_ones() {
    let title = "0100000000010000";
    let archive = [b"PK\x05\x06".as_slice(), &[0; 18]].concat();
    for closed in [true, false] {
        let mut hello = file("examples/v1", "handshake");
        hello["features"]["saves"] = json!(1);
        if closed {
            hello["limits"]["saves_new"] = json!(false);
        }
        let handler = move |r: &Request, _: usize| {
            assert!(r.url.ends_with("/.well-known/lantern"), "{}", r.url);
            let mut headers = Headers::new();
            headers.set("Content-Type", "application/json");
            Ok(Response {
                status: 200,
                headers,
                spki: None,
                body: Box::new(Cursor::new(hello.to_string().into_bytes())),
            })
        };
        let fake = Fake {
            seen: Arc::default(),
            handler: Arc::new(handler),
        };
        let mut options = ClientOptions::new(Arc::new(Counter));
        options.platform = Some("switch".to_owned());
        let mut client = Client::new(URL, fake.clone(), options).unwrap();
        assert_eq!(client.saves_open().unwrap(), !closed);
        if !closed {
            continue;
        }
        let meta = SaveMeta::default();
        for refused in [
            client.save_upload(title, &archive, &meta, None).map(|_| ()),
            client
                .upload_start(title, &archive, &meta, None)
                .map(|_| ()),
            client
                .save_upload_resumable(title, &archive, &meta, None, 0)
                .map(|_| ()),
        ] {
            let error = refused.unwrap_err().to_string();
            assert!(error.contains("no more saves"), "{error}");
        }
        assert_eq!(fake.requests().len(), 1);
    }
}
