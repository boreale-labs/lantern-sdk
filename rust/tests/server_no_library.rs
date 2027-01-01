//! A server with no library (SPEC.md § 6): it serves homebrew and keeps
//! saves, and holds no game.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::assigning_clones
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::server::{Options, Reply, Request, Server};
use lantern_protocol::transport::Headers;
use serde_json::Value;

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU8 = AtomicU8::new(1);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n.wrapping_add(u8::try_from(i % 251).unwrap());
        }
    }
}

fn server(families: &[&str]) -> Server {
    let entropy = Arc::new(Counter);
    let library = demo::library(entropy)
        .unwrap()
        .with_families(families)
        .without_library();
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    Server::new(Arc::new(library), options).unwrap()
}

fn send(server: &Server, method: &str, path: &str) -> Reply {
    let mut headers = Headers::new();
    headers.set("Lantern-Platform", "switch");
    server.handle(&Request {
        method: method.to_owned(),
        path: path.to_owned(),
        query: String::new(),
        headers,
        body: Vec::new(),
        secure: false,
        remote: None,
    })
}

fn json_of(reply: Reply) -> Value {
    assert_eq!(reply.status, 200);
    serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap()
}

// L-6-1, L-6-2
#[test]
fn its_parts_are_not_offered() {
    let server = server(&["homebrew"]);
    let features = &json_of(send(&server, "GET", "/.well-known/lantern"))["features"];
    for family in ["library", "changes", "sections"] {
        assert_eq!(features[family], 0, "{family}");
    }
    assert_eq!(features["homebrew"], 1);
    for path in ["apps", "changes", "sections"] {
        let reply = send(&server, "GET", &format!("{}/v1/{path}", demo::BASE));
        assert_eq!(reply.status, 404, "{path}");
    }
}

// L-6-4
#[test]
fn the_files_of_homebrew_are_still_served() {
    let server = server(&["homebrew"]);
    let list = json_of(send(&server, "GET", &format!("{}/v1/homebrew", demo::BASE)));
    let url = list["items"][0]["package"]["file"].as_str().unwrap();
    assert_eq!(send(&server, "GET", url).status, 200);
    assert_eq!(send(&server, "HEAD", url).status, 200);
}

#[test]
fn no_file_without_a_family_that_names_one() {
    let server = server(&[]);
    let reply = send(
        &server,
        "GET",
        &format!("{}/v1/files/f_nothing", demo::BASE),
    );
    assert_eq!(reply.status, 404);
}
