//! One's own account and messages (SPEC.md § 5.8, § 5.9), and the server's icon
//! (§ 4.2), against a scripted server: what the client sends, what it reads,
//! and what it refuses before sending.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::needless_pass_by_value
)]

use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::client::{AdminList, Client, ClientOptions, Entropy};
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::{AdminMessageCreate, ClientApp, MessageCreate};
use lantern_protocol::icon::ICON_LIMIT;
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

type Handler = dyn Fn(&Request) -> Result<Response> + Send + Sync;

#[derive(Clone)]
struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    handler: Arc<Handler>,
}

impl Fake {
    /// A server whose handshake is the specification's example with `change`,
    /// and that answers the rest with `handler`.
    fn new(
        change: Value,
        handler: impl Fn(&Request) -> Result<Response> + Send + Sync + 'static,
    ) -> Self {
        let mut hello = example("handshake");
        for (key, value) in change.as_object().unwrap() {
            hello[key] = value.clone();
        }
        Self {
            seen: Arc::new(Mutex::new(Vec::new())),
            handler: Arc::new(move |r| {
                if r.url.ends_with("/.well-known/lantern") {
                    return Ok(reply(200, "application/json", hello.to_string().as_bytes()));
                }
                handler(r)
            }),
        }
    }

    /// The requests after the handshake.
    fn calls(&self) -> Vec<Request> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|r| !r.url.ends_with("/.well-known/lantern"))
            .cloned()
            .collect()
    }
}

impl Transport for Fake {
    fn send(&self, request: &Request, _timeout: Duration) -> Result<Response> {
        self.seen.lock().unwrap().push(request.clone());
        (self.handler)(request)
    }
}

struct Sevens;
impl Entropy for Sevens {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.fill(7);
    }
}

fn reply(status: u16, content_type: &str, body: &[u8]) -> Response {
    let mut headers = Headers::new();
    headers.set("Content-Type", content_type);
    Response {
        status,
        headers,
        spki: Some("ab".repeat(32)),
        body: Box::new(Cursor::new(body.to_vec())),
    }
}

fn problem(status: u16, code: &str) -> Response {
    let body =
        json!({"schema": 1, "type": "about:blank", "title": "t", "status": status, "code": code});
    reply(
        status,
        "application/problem+json",
        body.to_string().as_bytes(),
    )
}

fn example(name: &str) -> Value {
    let root = env!("CARGO_MANIFEST_DIR");
    let path = format!("{root}/../spec/examples/v1/{name}.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

const URL: &str = "https://shelf.example.org";
const CLIENT_ID: &str = "0123456789abcdef";

fn client(fake: &Fake) -> Client<Fake> {
    let mut options = ClientOptions::new(Arc::new(Sevens));
    options.platform = Some("switch".to_owned());
    let mut client = Client::new(URL, fake.clone(), options).unwrap();
    client.set_token(Some("et_example"), None).unwrap();
    client
}

fn refuses(result: Result<impl Sized>, field: &str) {
    match result {
        Err(Error::Document { field: at, .. }) => assert_eq!(at, field),
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("sent, for {field}"),
    }
}

#[test]
fn signing_out_forgets_whatever_the_answer() {
    // L-5.8-8, L-5.8-9: the server is asked even at `features.account` 0; true only when no
    // access is left
    type Make = fn() -> Result<Response>;
    let cases: [(Make, bool); 6] = [
        (|| Ok(reply(204, "text/plain", b"")), true),
        (|| Ok(problem(401, "unauthorized")), true),
        (|| Ok(problem(401, "signature_expired")), false),
        (|| Ok(problem(404, "not_found")), false),
        (|| Ok(problem(500, "internal")), false),
        (|| Err(Error::Transport("cut".to_owned())), false),
    ];
    for (n, (answer, gone)) in cases.into_iter().enumerate() {
        let mut features = example("handshake")["features"].clone();
        features["account"] = json!(0);
        let fake = Fake::new(json!({ "features": features }), move |_| answer());
        let mut client = client(&fake);
        assert_eq!(client.sign_out(), gone, "case {n}");
        let calls = fake.calls();
        assert_eq!(calls[0].method, "DELETE");
        assert!(calls[0].url.ends_with("/v1/account/devices/current"));
        assert_eq!(
            calls[0].headers.get("Authorization"),
            Some("Bearer et_example")
        );
        // What comes next is anonymous.
        let _ = client.account();
        let last = fake.calls().pop().unwrap();
        assert!(last.headers.get("Authorization").is_none(), "case {n}");
    }
}

#[test]
fn what_is_refused_before_it_is_sent() {
    let mut limits = example("handshake")["limits"].clone();
    limits["message_size"] = json!(512);
    let fake = Fake::new(json!({ "limits": limits }), |r| {
        panic!("{} was sent", r.url)
    });
    let mut c = client(&fake);
    c.handshake().unwrap();
    let draft = |body: &str| MessageCreate::new(body, CLIENT_ID);
    refuses(c.send_message(&draft(" \n")), "body");
    refuses(c.send_message(&draft("a\tb")), "body");
    refuses(c.send_message(&draft(&"é".repeat(257))), "body");
    refuses(
        c.send_message(&MessageCreate::new("a", "short")),
        "client_id",
    );
    let mut message = AdminMessageCreate::to("lea", "a", CLIENT_ID);
    message.everyone = Some(true);
    refuses(c.send_admin_message(&message), "user");
    message.everyone = None;
    message.user = None;
    refuses(c.send_admin_message(&message), "user");
    let mut message = AdminMessageCreate::to_everyone("a", CLIENT_ID);
    message.reply_to = Some("m_1".to_owned());
    refuses(c.send_admin_message(&message), "reply_to");
    refuses(c.mark_messages_read(""), "up_to");
    refuses(c.remove_message(""), "id");
    refuses(c.update_current_device(None, None), "device");
    refuses(c.update_current_device(Some("a\nb"), None), "device");
    refuses(c.update_current_device(Some(" "), None), "device");
    let nameless = ClientApp::new("Paper Shelf", "");
    refuses(
        c.update_current_device(None, Some(&nameless)),
        "app.version",
    );
    refuses(
        c.pair("Den", &["library"], None, None, Some(&nameless)),
        "app.version",
    );
}

#[test]
fn a_message_as_it_is_sent() {
    let fake = Fake::new(json!({}), |_| {
        let body = example("message").to_string();
        Ok(reply(200, "application/json", body.as_bytes()))
    });
    let mut c = client(&fake);
    let id = c.new_client_id();
    assert_eq!(id.len(), 24);
    let mut message = MessageCreate::new("Two\nlines", &id);
    message.language = Some("en".to_owned());
    let sent = c.send_message(&message).unwrap();
    assert_eq!(json!(sent), example("message"));
    let call = &fake.calls()[0];
    assert_eq!(call.method, "POST");
    assert_eq!(
        serde_json::from_slice::<Value>(&call.body).unwrap(),
        json!({"schema": 1, "client_id": id, "body": "Two\nlines", "language": "en"})
    );
}

#[test]
fn an_activity_of_a_later_version_is_skipped() {
    // L-5.8-10
    let fake = Fake::new(json!({}), |_| {
        let item = |kind: &str| {
            json!({"id": format!("a_{kind}"), "kind": kind, "time": "2026-12-22T09:00:00Z",
                   "device": "Den"})
        };
        let page = json!({"schema": 1, "items": [item("played"), item("save")], "next": null});
        Ok(reply(200, "application/json", page.to_string().as_bytes()))
    });
    let mut c = client(&fake);
    let found = c.all_account_activity(&AdminList::default()).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].kind, "save");
    // A page as it is still says it
    let page = c.account_activity(&AdminList::default()).unwrap();
    assert_eq!(page.items.len(), 2);
}

#[test]
fn pairing_says_the_app() {
    let fake = Fake::new(json!({}), |_| {
        let body = example("pairing-code").to_string();
        Ok(reply(200, "application/json", body.as_bytes()))
    });
    let app = ClientApp::new("Paper Shelf", "2.1.0");
    client(&fake)
        .pair("Den", &["library"], None, None, Some(&app))
        .unwrap();
    let body: Value = serde_json::from_slice(&fake.calls()[0].body).unwrap();
    assert_eq!(
        body["app"],
        json!({"name": "Paper Shelf", "version": "2.1.0"})
    );
}

/// The first valid icon of the specification's vectors: what it says, and its bytes.
fn icon() -> (Value, Vec<u8>) {
    let root = env!("CARGO_MANIFEST_DIR");
    let text = std::fs::read_to_string(format!("{root}/../spec/vectors/server-icon.json")).unwrap();
    let all: Value = serde_json::from_str(&text).unwrap();
    let cases = all["cases"].as_array().unwrap();
    let case = cases.iter().find(|c| c["problem"].is_null()).unwrap();
    let data = lantern_protocol::bytes::from_base64(case["data"].as_str().unwrap()).unwrap();
    let mut icon = case["icon"].clone();
    icon["url"] = json!("/icon");
    assert_eq!(icon["sha256"], sha256_hex(&data));
    (icon, data)
}

#[test]
fn a_client_reads_the_icon_without_its_token() {
    // L-4.2-15
    let (said, data) = icon();
    let served = data.clone();
    let fake = Fake::new(json!({"about": {"icon": said}}), move |_| {
        Ok(reply(200, "image/png", &served))
    });
    assert_eq!(client(&fake).server_icon().unwrap(), Some(data));
    let call = &fake.calls()[0];
    assert_eq!(call.url, format!("{URL}/icon"));
    assert!(call.headers.get("Authorization").is_none());
    assert_eq!(call.headers.get("Accept"), said["type"].as_str());
}

#[test]
fn an_icon_that_fails_is_none_and_no_error() {
    let (said, data) = icon();
    let longer = [data.as_slice(), b"x"].concat();
    let mut other = data.clone();
    *other.last_mut().unwrap() ^= 1;
    let answers: [Box<Handler>; 4] = [
        Box::new(move |_| Ok(reply(200, "image/png", &longer))),
        Box::new(move |_| Ok(reply(200, "image/png", &other))),
        Box::new(|_| Ok(problem(404, "not_found"))),
        Box::new(|_| Err(Error::Transport("cut".to_owned()))),
    ];
    for answer in answers {
        let fake = Fake::new(json!({"about": {"icon": said}}), answer);
        assert_eq!(client(&fake).server_icon().unwrap(), None);
    }
    // Not even asked for: none, one of elsewhere, one too large
    let mut elsewhere = said.clone();
    elsewhere["url"] = json!("https://elsewhere.example.org/icon");
    let mut large = said.clone();
    large["size"] = json!(ICON_LIMIT + 1);
    for about in [
        json!({}),
        json!({ "icon": elsewhere }),
        json!({ "icon": large }),
    ] {
        let fake = Fake::new(json!({ "about": about }), |r| panic!("{} was asked", r.url));
        assert_eq!(client(&fake).server_icon().unwrap(), None);
    }
}
