//! The server over axum (feature `axum`): a [`Router`] an application serves
//! itself, or nests, or wraps in tower layers.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # async fn run(server: lantern_protocol::server::Server) -> std::io::Result<()> {
//! let app = lantern_protocol::server::axum_adapter::router(Arc::new(server), false);
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:8090").await?;
//! axum::serve(listener, app).await
//! # }
//! ```
//!
//! The address of the caller keys the limits on pairing (SPEC.md § 5.2): serve
//! with `app.into_make_service_with_connect_info::<SocketAddr>()` for the
//! server to see it; without it, every caller shares one limit. Behind a proxy,
//! the address is the proxy's.
//!
//! The library and its files are read on tokio's blocking threads, a file in
//! blocks of 64 KiB as it is sent. A stream of events or a long poll holds no thread while
//! it has nothing to say: it waits in the event loop, so thousands may be open at once. The
//! runtime needs its timers (`enable_time` or `enable_all`, as `#[tokio::main]` does). TLS is the listener's: say so with
//! `secure` when it ends in front of this router, so that the answers carry
//! `Strict-Transport-Security`.

use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use axum::Router;
use axum::body::{Body as AxumBody, Bytes};
use axum::extract::{ConnectInfo, Request as AxumRequest, State};
use axum::http::{HeaderName, HeaderValue, Response, StatusCode};
use futures_util::{StreamExt, stream};
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;
use tokio::time::timeout_at;

use super::events::{EventStream, LongPoll, Step};
use super::problem::Problem;
use super::respond::problem_reply;
use super::{Body, Reply, Request, Server};
use crate::transport::Headers;

/// The size of the blocks a file is sent in.
const BLOCK: usize = 64 * 1024;

/// How many streams and long polls read the stores at once. An event wakes them all: the
/// others wait for their turn without a thread, which leaves threads to the requests.
const TURNS: usize = 64;

#[derive(Clone)]
struct Shared {
    server: Arc<Server>,
    secure: bool,
    turns: Arc<Semaphore>,
}

/// A router that answers every request the server owns, and 404 `not_found` to
/// the rest (a router that is nested serves only its own). `secure`: whether
/// the connections come over TLS.
pub fn router(server: Arc<Server>, secure: bool) -> Router {
    Router::new().fallback(handle).with_state(Shared {
        server,
        secure,
        turns: Arc::new(Semaphore::new(TURNS)),
    })
}

/// Why a request's body was not read.
enum BodyError {
    /// More than the limit.
    TooLarge,
    /// The stream failed before its end.
    Broken,
}

/// The body, at most `limit` bytes of it; it stops reading at the first byte past.
async fn read_body(body: AxumBody, limit: usize) -> Result<Vec<u8>, BodyError> {
    let mut stream = body.into_data_stream();
    let mut bytes = Vec::new();
    while let Some(next) = stream.next().await {
        let chunk = next.map_err(|_| BodyError::Broken)?;
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err(BodyError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn stream_of(reader: Box<dyn Read + Send>) -> AxumBody {
    let blocks = stream::unfold(Some(reader), |reader| async move {
        let mut reader = reader?;
        let (reader, read) = spawn_blocking(move || {
            let mut block = vec![0u8; BLOCK];
            let read = reader.read(&mut block).map(|n| {
                block.truncate(n);
                block
            });
            (reader, read)
        })
        .await
        .ok()?;
        match read {
            Ok(block) if block.is_empty() => None,
            Ok(block) => Some((
                Ok::<Bytes, std::io::Error>(Bytes::from(block)),
                Some(reader),
            )),
            Err(error) => Some((Err(error), None)),
        }
    });
    AxumBody::from_stream(blocks)
}

/// What the server answers a request with, before anything waits for an event.
enum Answer {
    Reply(Reply),
    /// The answer without its body, and the stream that is its body.
    Events(Reply, Box<EventStream>),
    /// A long poll, answered once there is something to say.
    Poll(Box<LongPoll>),
}

impl From<Reply> for Answer {
    fn from(reply: Reply) -> Self {
        Self::Reply(reply)
    }
}

impl Server {
    /// As [`Server::handle`], but what waits for events is given back instead of holding the thread.
    fn answer(&self, request: &Request) -> Answer {
        if request.method == "OPTIONS" {
            return Answer::Reply(self.handle(request));
        }
        let mut answer = self.guarded(request, || {
            self.route(
                request,
                Some(|server, request, caller, long_poll| {
                    if long_poll {
                        let poll = server.open_long_poll(request, caller)?;
                        return Ok(Answer::Poll(Box::new(poll)));
                    }
                    let (reply, stream) = server.open_events(request, caller)?;
                    Ok(Answer::Events(reply, Box::new(stream)))
                }),
            )
        });
        if let Answer::Reply(reply) | Answer::Events(reply, _) = &mut answer {
            self.decorate(request, reply);
        }
        answer
    }

    /// The answer of a long poll, or how long there is none.
    fn answer_long_poll(&self, request: &Request, poll: &mut LongPoll) -> Step<Reply> {
        let mut step = self.guarded(request, || self.step_long_poll(request, poll));
        if let Step::Done(reply) = &mut step {
            self.decorate(request, reply);
        }
        step
    }

    /// What `work` gives, or the answer to its problem or its panic.
    fn guarded<T: From<Reply>>(
        &self,
        request: &Request,
        work: impl FnOnce() -> Result<T, Problem>,
    ) -> T {
        catch_unwind(AssertUnwindSafe(work))
            .unwrap_or_else(|_| Err(self.failed(request, "panic")))
            .unwrap_or_else(|problem| problem_reply(request, &problem).into())
    }
}

/// The body of a stream of events: a thread reads what there is to write, and none is held
/// until there is more. The stream frees its slot when it is dropped, with the body.
fn events_of(stream: Box<EventStream>, turns: Arc<Semaphore>) -> AxumBody {
    let hub = stream.hub();
    let blocks = stream::unfold(stream, move |mut stream| {
        let (hub, turns) = (Arc::clone(&hub), Arc::clone(&turns));
        async move {
            loop {
                let told = hub.told();
                let turn = turns.acquire().await.ok()?;
                let (kept, step) = spawn_blocking(move || {
                    let step = stream.step();
                    (stream, step)
                })
                .await
                .ok()?;
                drop(turn);
                stream = kept;
                match step {
                    Step::Done(block) => {
                        let block = Ok::<Bytes, std::io::Error>(Bytes::from(block?));
                        return Some((block, stream));
                    }
                    // Told or not, there is something to look at.
                    Step::Wait(pause) => drop(timeout_at(pause.until.into(), told).await),
                }
            }
        }
    });
    AxumBody::from_stream(blocks)
}

/// The answer of a long poll once it has one, no thread held until then; `None` when the
/// runtime stops. A caller that leaves drops this, which frees the poll's slot.
async fn reply_of(
    server: Arc<Server>,
    request: Arc<Request>,
    mut poll: Box<LongPoll>,
    turns: Arc<Semaphore>,
) -> Option<Reply> {
    let hub = poll.hub();
    loop {
        let told = hub.told();
        let turn = turns.acquire().await.ok()?;
        let (server, request) = (Arc::clone(&server), Arc::clone(&request));
        let (kept, step) = spawn_blocking(move || {
            let step = server.answer_long_poll(&request, &mut poll);
            (poll, step)
        })
        .await
        .ok()?;
        drop(turn);
        poll = kept;
        match step {
            Step::Done(reply) => return Some(reply),
            Step::Wait(pause) => drop(timeout_at(pause.until.into(), told).await),
        }
    }
}

/// The server's answer, read on a blocking thread; `None` when the runtime stops.
async fn answer_of(shared: &Shared, request: Request) -> Option<Response<AxumBody>> {
    let request = Arc::new(request);
    let (server, asked) = (Arc::clone(&shared.server), Arc::clone(&request));
    let answer = spawn_blocking(move || server.answer(&asked)).await.ok()?;
    Some(match answer {
        Answer::Reply(reply) => response_of(reply),
        Answer::Events(reply, stream) => {
            let mut response = response_of(reply);
            *response.body_mut() = events_of(stream, Arc::clone(&shared.turns));
            response
        }
        Answer::Poll(poll) => {
            let server = Arc::clone(&shared.server);
            response_of(reply_of(server, request, poll, Arc::clone(&shared.turns)).await?)
        }
    })
}

async fn handle(State(shared): State<Shared>, request: AxumRequest) -> Response<AxumBody> {
    let (parts, body) = request.into_parts();
    let mut headers = Headers::new();
    for (name, value) in &parts.headers {
        if let Ok(value) = value.to_str() {
            headers.add(name.as_str(), value);
        }
    }
    // A body above the limit is given as one byte over it: the server answers 413 without reading it.
    let limit = shared.server.body_limit();
    let (body, broken) = match read_body(body, limit).await {
        Ok(bytes) => (bytes, false),
        Err(BodyError::TooLarge) => (vec![0; limit + 1], false),
        Err(BodyError::Broken) => (Vec::new(), true),
    };
    let remote = parts
        .extensions
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip());
    let request = Request {
        method: parts.method.as_str().to_owned(),
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().unwrap_or("").to_owned(),
        headers,
        body,
        secure: shared.secure,
        remote,
    };
    // A body that could not be read (the caller left, the connection broke) is the caller's: 400, not a
    // body "too large", and nothing allocated for it.
    if broken {
        return response_of(problem_reply(
            &request,
            &Problem::bad_request("The request body could not be read."),
        ));
    }
    answer_of(&shared, request).await.unwrap_or_else(|| {
        let mut response = Response::new(AxumBody::empty());
        *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        response
    })
}

fn response_of(reply: Reply) -> Response<AxumBody> {
    let mut response = Response::new(match reply.body {
        Body::Empty => AxumBody::empty(),
        Body::Bytes(bytes) => AxumBody::from(bytes),
        Body::Reader { reader, .. } | Body::Stream { reader, .. } => stream_of(reader),
    });
    *response.status_mut() =
        StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    for (name, value) in reply.headers.iter() {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes()),
            HeaderValue::from_str(value),
        ) {
            response.headers_mut().append(name, value);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::{AxumBody, BodyError, Bytes, read_body};
    use futures_util::stream;

    fn body_of(parts: Vec<Result<&'static [u8], &'static str>>) -> AxumBody {
        AxumBody::from_stream(stream::iter(
            parts
                .into_iter()
                .map(|part| part.map(Bytes::from_static).map_err(std::io::Error::other)),
        ))
    }

    #[tokio::test]
    async fn a_body_within_the_limit_is_read() {
        let body = body_of(vec![Ok(b"abc"), Ok(b"de")]);
        assert_eq!(read_body(body, 5).await.ok().unwrap(), b"abcde");
    }

    #[tokio::test]
    async fn a_body_above_the_limit_is_too_large() {
        let body = body_of(vec![Ok(b"abc"), Ok(b"def")]);
        assert!(matches!(read_body(body, 5).await, Err(BodyError::TooLarge)));
    }

    #[tokio::test]
    async fn a_body_that_breaks_is_not_too_large() {
        // A caller that leaves is a failed read, whatever the limit.
        let body = body_of(vec![Ok(b"abc"), Err("connection reset")]);
        assert!(matches!(
            read_body(body, usize::MAX >> 1).await,
            Err(BodyError::Broken)
        ));
    }
}
