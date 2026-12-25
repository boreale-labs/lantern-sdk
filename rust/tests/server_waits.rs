//! The streams of events and the long polls over axum (SPEC.md § 18): how many wait is not
//! bound by the threads, and one whose caller leaves frees its slot.

#![allow(clippy::unwrap_used, clippy::panic, clippy::assigning_clones)]

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::generated::models::App;
use lantern_protocol::server::axum_adapter::router;
use lantern_protocol::server::{EventOptions, MemoryLibrary, Options, Server};
use serde_json::Value;
use tokio::runtime::{Builder, Runtime};

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        for lane in buffer.chunks_mut(8) {
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let bytes = n.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes();
            lane.iter_mut().zip(bytes).for_each(|(to, from)| *to = from);
        }
    }
}

/// The threads the runtime may block: far fewer than what waits.
const THREADS: usize = 2;
/// The streams, and as many long polls, that wait at once.
const WAITING: usize = 20;
/// Long enough for a slow machine, and shorter than any wait asked for here.
const PATIENCE: Duration = Duration::from_secs(20);

struct Rig {
    server: Arc<Server>,
    library: Arc<MemoryLibrary>,
    address: SocketAddr,
    _runtime: Runtime,
}

/// A public server on loopback, where each address holds `streams` streams and as many polls.
fn rig(streams: usize) -> Rig {
    let library = Arc::new(demo::library(Arc::new(Counter)).unwrap());
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    let mut events = EventOptions::new(&Counter);
    events.streams = streams;
    events.heartbeat = 60; // no line of a stream comes before PATIENCE is over
    options.events = Some(events);
    let server = Arc::new(Server::new(Arc::clone(&library) as _, options).unwrap());
    let runtime = Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(THREADS)
        .enable_all()
        .build()
        .unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let address = listener.local_addr().unwrap();
    let app = router(Arc::clone(&server), false);
    runtime.spawn(async move { axum::serve(listener, app).await });
    Rig {
        server,
        library,
        address,
        _runtime: runtime,
    }
}

/// The runtime waits for its threads as it is dropped: a test that fails ends what holds them.
impl Drop for Rig {
    fn drop(&mut self) {
        self.server.shutdown();
    }
}

impl Rig {
    fn ask(&self, path: &str) -> TcpStream {
        let mut socket = TcpStream::connect(self.address).unwrap();
        socket.set_read_timeout(Some(PATIENCE)).unwrap();
        let request = format!(
            "GET {}/v1/{path} HTTP/1.1\r\nHost: shelf.example.org\r\nConnection: close\r\n\r\n",
            demo::BASE
        );
        socket.write_all(request.as_bytes()).unwrap();
        socket
    }

    fn stream(&self) -> TcpStream {
        let mut socket = self.ask("events");
        until(&mut socket, "event: ready");
        socket
    }

    /// A `since` to wait from: the id of `ready`.
    fn since(&self) -> String {
        let text = until(&mut self.ask("events"), "event: ready");
        let id = text.lines().find_map(|line| line.strip_prefix("id: "));
        id.unwrap().trim().to_owned()
    }

    fn change(&self) {
        let mut app = App::default();
        app.platform = "switch".to_owned();
        app.title_id = "0100AB1200010000".to_owned();
        app.app_id = "0100AB1200010800".to_owned();
        app.r#type = "update".to_owned();
        app.version_code = 777;
        app.format = "nsp".to_owned();
        self.library.add_app_bytes(app, vec![1; 8]).unwrap();
    }
}

/// Reads until the text holds `needle`.
fn until(socket: &mut TcpStream, needle: &str) -> String {
    let mut text = Vec::new();
    let mut block = [0; 4096];
    loop {
        let read = socket
            .read(&mut block)
            .unwrap_or_else(|e| panic!("no {needle:?} after {PATIENCE:?}: {e}"));
        text.extend(block.iter().take(read));
        let seen = String::from_utf8_lossy(&text);
        if seen.contains(needle) {
            return seen.into_owned();
        }
        assert_ne!(read, 0, "it ended without {needle:?}: {seen}");
    }
}

/// The document of an answer, read to its end.
fn document(mut socket: TcpStream) -> Value {
    let mut text = String::new();
    socket.read_to_string(&mut text).unwrap();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    let (from, to) = (text.find('{').unwrap(), text.rfind('}').unwrap());
    serde_json::from_str(text.get(from..=to).unwrap()).unwrap()
}

#[test]
fn what_waits_for_events_holds_no_thread() {
    let r = rig(WAITING + 1);
    let since = r.since();
    let mut streams: Vec<TcpStream> = (0..WAITING).map(|_| r.stream()).collect();
    let polls: Vec<TcpStream> = (0..WAITING)
        .map(|_| r.ask(&format!("changes?since={since}&wait=60")))
        .collect();
    // An ordinary request is answered while they all wait.
    assert!(document(r.ask("apps"))["items"].is_array());
    // They all hear of a change.
    r.change();
    for stream in &mut streams {
        until(stream, "event: library");
    }
    for poll in polls {
        assert_eq!(document(poll)["events"][0]["event"], "library");
    }
    r.server.shutdown();
    for stream in &mut streams {
        until(stream, "event: shutdown");
        let mut rest = Vec::new();
        assert!(stream.read_to_end(&mut rest).is_ok(), "the stream ends");
    }
}

#[test]
fn a_long_poll_with_nothing_to_say_answers_at_its_end() {
    let r = rig(2);
    let since = r.since();
    let asked = Instant::now();
    let answer = document(r.ask(&format!("changes?since={since}&wait=1")));
    assert_eq!(answer["events"], serde_json::json!([]));
    assert!(asked.elapsed() >= Duration::from_secs(1));
}

#[test]
fn a_caller_that_leaves_frees_its_slot() {
    let r = rig(1);
    let since = r.since();
    for path in [
        "events".to_owned(),
        format!("changes?since={since}&wait=60"),
    ] {
        let ends = Instant::now() + PATIENCE;
        // Each one is given the slot that the one before held, a moment after it left.
        for _ in 0..3 {
            loop {
                let mut socket = r.ask(&path);
                socket
                    .set_read_timeout(Some(Duration::from_millis(300)))
                    .unwrap();
                let mut start = [0; 12];
                match socket.read(&mut start) {
                    // A poll that holds the slot says nothing yet.
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                        break;
                    }
                    Ok(_) if start.ends_with(b"200") => break,
                    _ => assert!(Instant::now() < ends, "the slot of {path} is still held"),
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}
