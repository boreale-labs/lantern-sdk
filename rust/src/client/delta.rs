//! Differential updates (SPEC.md § 22): a file put together from the bytes the
//! client holds of an older version and the ranges of the new one it lacks,
//! each chunk and then the whole file checked before anything is kept.

use std::io::Read as _;

use crate::chunks::{ChunkList, Piece, assemble, delta_plan, read_chunk_index};
use crate::download::{DownloadSink, Expected, Verifier};
use crate::error::{Error, Result};
use crate::generated::models::{App, ChunksRef, Homebrew, Mirror, Package};
use crate::homebrew::check_package;
use crate::http::content_range;
use crate::limits::CHUNK_INDEX;
use crate::sources::MirrorMemory;
use crate::transport::{Response, Transport, read_body};

use super::line::queued;
use super::maintenance::in_maintenance;
use super::reader::FileReader;
use super::sources::{IntoWriter, PeerKeys};
use super::{Call, Client, ERROR_BODY, Sources};

/// What a differential download saved (SPEC.md § 22.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaReport {
    /// The bytes taken from the seeds.
    pub reused: u64,
    /// The bytes read, from the server or a source, in `ranges` requests.
    pub read: u64,
    /// The range requests made.
    pub ranges: usize,
    /// The file's size.
    pub size: u64,
}

/// An answer to a request for the bytes `start` to `end` of the file at
/// `what`: `206` of exactly those, or `200` when they are the whole file
/// (RFC 9110 § 14.2), whose `Repr-Digest`, when sent, is the document's. A
/// source that sends the whole file for a part of it is not read further
/// (L-22.3-3).
pub(super) fn check_range(
    what: &str,
    response: &Response,
    (start, end): (u64, u64),
    expected: Expected<'_>,
) -> Result<()> {
    let bad = |why: String| Error::UnexpectedResponse {
        message: format!("a range of {what}: {why}"),
        status: Some(response.status),
    };
    let whole = response.status == 200 && start == 0 && end + 1 == expected.size;
    if response.status != 206 && !whole {
        return Err(bad(format!("status {}, not 206", response.status)));
    }
    if let Some(encoding) = response.headers.get("Content-Encoding")
        && !encoding.eq_ignore_ascii_case("identity")
    {
        return Err(bad(format!("served with Content-Encoding {encoding:?}")));
    }
    let given = response.headers.get("Content-Range").unwrap_or("");
    if !whole && content_range(given) != Some((start, end, expected.size)) {
        return Err(bad(format!(
            "Content-Range {given:?} is not bytes {start}-{end}/{}",
            expected.size
        )));
    }
    Verifier::new(expected, what).check_digest(response.headers.get("Repr-Digest"))
}

/// The most that an interrupted call left which is read again as a seed, held in memory as they are.
const LEFTOVER_LIMIT: u64 = 256 << 20;

/// What an interrupted call left in `sink` of a file of `size` bytes.
fn leftover(sink: &mut dyn DownloadSink, size: u64) -> Result<Vec<u8>> {
    let mut left = Vec::new();
    if (1..=size.min(LEFTOVER_LIMIT)).contains(&sink.held_size()?) {
        sink.held()?
            .read_to_end(&mut left)
            .map_err(|e| Error::Transport(format!("what was kept of a file: {e}")))?;
    }
    Ok(left)
}

/// Whether reading the whole file would do no better: nobody is to be asked
/// again, or not now.
fn final_error(error: &Error) -> bool {
    match error {
        Error::PinMismatch { .. } | Error::InsecureTransport(_) | Error::Stopped(_) => true,
        Error::Problem(p) => p.status == 429 || (p.status == 503 && p.retry_after.is_some()),
        _ => false,
    }
}

impl<T: Transport> Client<T> {
    /// The bytes of the index `chunks` names (SPEC.md § 22.1), which
    /// [`read_chunk_index`] then checks. The index is on the server's origin.
    fn chunk_index_bytes(&mut self, chunks: &ChunksRef) -> Result<Vec<u8>> {
        let target = self.on_origin_url(&chunks.url, "a chunk index")?;
        let mut call = Call::get("chunk index", "");
        call.url = Some(target);
        call.file = true;
        let reply = self.send(&call)?;
        if reply.body.len() > CHUNK_INDEX {
            return Err(Error::field(
                format!("more than {CHUNK_INDEX} bytes"),
                "chunk index",
            ));
        }
        Ok(reply.body)
    }

    /// The index `chunks` names, checked (L-22.3-1).
    pub(super) fn chunk_index(
        &mut self,
        chunks: &ChunksRef,
        expected: Expected<'_>,
    ) -> Result<ChunkList> {
        let raw = self.chunk_index_bytes(chunks)?;
        read_chunk_index(&raw, chunks, expected.sha256, expected.size)
    }

    /// [`chunk_index`](Self::chunk_index), a maintenance of the server waited
    /// for as [`PaceWatch::maintenance`](super::PaceWatch::maintenance) says.
    pub(super) fn awaited_index(
        &mut self,
        chunks: &ChunksRef,
        expected: Expected<'_>,
    ) -> Result<ChunkList> {
        loop {
            match self.chunk_index(chunks, expected) {
                Err(e) if in_maintenance(&e).is_some() => {
                    self.wait_over(expected.sha256, &chunks.url, e)?;
                }
                other => return other,
            }
        }
    }

    /// The answer of the server for the file's bytes `start` to `end`,
    /// inclusive, checked but for its body.
    pub(super) fn open_range(
        &mut self,
        target: &str,
        expected: Expected<'_>,
        start: u64,
        end: u64,
    ) -> Result<Response> {
        let mut call = Call::get("file", "");
        call.url = Some(target.to_owned());
        call.statuses = &[];
        call.headers.push(("Range", format!("bytes={start}-{end}")));
        call.headers.push(("Accept", "*/*".to_owned()));
        self.say_waits(&mut call, target);
        let request = self.prepare(&call, target)?;
        let mut response = self.transport.send(&request, self.options.timeout)?;
        self.last_spki.clone_from(&response.spki);
        if response.status >= 300 {
            let body = read_body(&mut response.body, ERROR_BODY, "file").unwrap_or_default();
            return Err(self.refusal("file", response.status, &response.headers, &body));
        }
        self.served();
        check_range(target, &response, (start, end), expected)?;
        Ok(response)
    }

    /// Saves the file at `url` into `sink` as [`download`](Self::download)
    /// does, taking from `seeds`, the bytes the caller holds of older
    /// versions, each chunk of the file's index (`chunks`, SPEC.md § 22.3) it
    /// finds there, and reading the others as ranges of the file, from the
    /// server alone ([`download_via_with_seeds`](Self::download_via_with_seeds)
    /// reads them from its mirrors too). Each chunk, and then the file, is
    /// checked before the sink commits.
    ///
    /// The whole file is read instead (L-22.3-4), and `None` is given, when
    /// the client cannot use an index: the file has none, the server withdrew
    /// the family, the index is not usable, no chunk was found in the seeds,
    /// or a range or a chunk failed. Nothing of a failed attempt stays in the
    /// sink.
    ///
    /// A maintenance of the server (SPEC.md § 4.4) is none of these: it is
    /// waited for as [`PaceWatch::maintenance`](super::PaceWatch::maintenance)
    /// says. Without it, the call fails with its error, and what was put
    /// together stays in the sink, where it counts as one more seed of the next
    /// call. This device's turn (§ 25) is waited for as
    /// [`PaceWatch::queue`](super::PaceWatch::queue) says, the same.
    ///
    /// # Errors
    ///
    /// As [`download`](Self::download), when the whole file is read;
    /// [`Error::PinMismatch`], [`Error::Stopped`] and the answer of a server
    /// that asks to come back later at once.
    pub fn download_with_seeds(
        &mut self,
        url: &str,
        chunks: Option<&ChunksRef>,
        expected: Expected<'_>,
        sink: &mut dyn DownloadSink,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        let mut alone = Sources::new();
        alone.chunks = chunks;
        self.download_via_with_seeds(url, &[], expected, sink, &alone, seeds)
    }

    /// [`download_with_seeds`](Self::download_with_seeds), whose ranges come
    /// from the sources [`download_via`](Self::download_via) reads and from the
    /// server last: a source that lies, refuses, stalls or slows down is left
    /// for the next one, from the last chunk checked. The index is the one of
    /// [`Sources::with_chunks`]. The whole file, when it is read instead, comes
    /// from them too.
    ///
    /// # Errors
    ///
    /// As [`download_with_seeds`](Self::download_with_seeds).
    pub fn download_via_with_seeds(
        &mut self,
        url: &str,
        mirrors: &[Mirror],
        expected: Expected<'_>,
        sink: &mut dyn DownloadSink,
        sources: &Sources<'_>,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        let withdrawn = self
            .hello()
            .is_some_and(|h| h.features.get("deltas") == Some(&0));
        let chunks = sources
            .chunks
            .filter(|_| !seeds.is_empty() && !withdrawn && expected.size > 0);
        if let Some(chunks) = chunks {
            match self.delta_attempt(url, mirrors, chunks, expected, sink, sources, seeds) {
                Ok(Some(report)) => return Ok(Some(report)),
                Ok(None) => {}
                Err(e) if in_maintenance(&e).is_some() || queued(&e).is_some() => return Err(e),
                Err(e) => {
                    // A source or a chunk failed: what was written is dropped, and
                    // the file is read whole (L-22.3-4).
                    sink.reset()?;
                    if final_error(&e) {
                        return Err(e);
                    }
                }
            }
            sink.reset()?;
        }
        self.download_via(url, mirrors, expected, sink, sources)
            .map(|_| None)
    }

    /// One attempt: `Ok(None)` when it finds nothing to reuse, or no index.
    #[allow(clippy::too_many_arguments)]
    fn delta_attempt(
        &mut self,
        url: &str,
        mirrors: &[Mirror],
        chunks: &ChunksRef,
        expected: Expected<'_>,
        sink: &mut dyn DownloadSink,
        sources: &Sources<'_>,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        let index = match self.awaited_index(chunks, expected) {
            Ok(index) => index,
            Err(e) if in_maintenance(&e).is_some() => return Err(e),
            Err(e @ (Error::PinMismatch { .. } | Error::InsecureTransport(_))) => return Err(e),
            Err(_) => return Ok(None),
        };
        // Its chunks are checked as any seed's.
        let left = leftover(sink, expected.size)?;
        let mut seeds = seeds.to_vec();
        if !left.is_empty() {
            seeds.push(&left);
        }
        let seeds = seeds.as_slice();
        let plan = delta_plan(&index, seeds)?;
        let reused: u64 = plan
            .iter()
            .filter(|p| matches!(p.piece, Piece::Seed { .. }))
            .map(|p| p.length)
            .sum();
        if reused == 0 {
            return Ok(None);
        }
        let grant = self.grant_for(expected, sources)?;
        let fresh = MirrorMemory::new();
        let route = self.route(url, mirrors, expected, sources, grant, &fresh)?;
        // Its ranges are too short to measure a source by.
        let mut reader = FileReader::new(expected, None, route, sources.reading);
        let mut keys = PeerKeys::new();
        sink.reset()?;
        let mut read = 0;
        assemble(
            &index,
            seeds,
            Some(&plan),
            &mut |start, end| {
                let mut data = Vec::new();
                let mut write = |chunk: &[u8]| {
                    data.extend_from_slice(chunk);
                    Ok(())
                };
                reader.part(&index, start, end);
                let out = &mut IntoWriter(&mut write);
                self.read_on(&mut reader, expected, sources, &mut keys, out)?;
                read += data.len() as u64;
                Ok(data)
            },
            &mut |piece| sink.append(piece),
            expected.sha256,
            expected.size,
        )?;
        sink.commit()?;
        Ok(Some(DeltaReport {
            reused,
            read,
            ranges: reader.asks,
            size: expected.size,
        }))
    }

    /// An app's file saved with the chunks `seeds` hold of an older version
    /// (see [`download_with_seeds`](Self::download_with_seeds)).
    ///
    /// # Errors
    ///
    /// As [`download_with_seeds`](Self::download_with_seeds).
    pub fn download_app_with_seeds(
        &mut self,
        app: &App,
        sink: &mut dyn DownloadSink,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        let size = u64::try_from(app.size).map_err(|_| Error::field("a negative size", "size"))?;
        self.download_with_seeds(
            &app.file,
            app.chunks.as_ref(),
            Expected {
                sha256: &app.sha256,
                size,
            },
            sink,
            seeds,
        )
    }

    /// [`download_app_with_seeds`](Self::download_app_with_seeds) for a device
    /// at a known system version: an app whose `min_system` is above it is said
    /// before the chunk index is read, and refused only when its version is
    /// exact (SPEC.md § 6.1, L-6.1-8, L-6.1-9).
    ///
    /// # Errors
    ///
    /// [`Error::SystemTooOld`], then as
    /// [`download_app_with_seeds`](Self::download_app_with_seeds).
    pub fn download_app_with_seeds_for(
        &mut self,
        app: &App,
        sink: &mut dyn DownloadSink,
        seeds: &[&[u8]],
        device: &crate::system::DeviceSystem<'_>,
    ) -> Result<Option<DeltaReport>> {
        device.require(app.min_system.as_ref())?;
        self.download_app_with_seeds(app, sink, seeds)
    }

    /// [`download_app_with_seeds`](Self::download_app_with_seeds), whose bytes
    /// come from a peer or a mirror when they can (see
    /// [`download_via_with_seeds`](Self::download_via_with_seeds)).
    ///
    /// # Errors
    ///
    /// As [`download_via_with_seeds`](Self::download_via_with_seeds);
    /// [`Error::SystemTooOld`] before anything is read, for an app the device's
    /// system ([`Sources::with_system`]) is too old for.
    pub fn download_app_via_with_seeds(
        &mut self,
        app: &App,
        sink: &mut dyn DownloadSink,
        sources: &Sources<'_>,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        if let Some(system) = sources.system {
            system.require(app.min_system.as_ref())?;
        }
        let size = u64::try_from(app.size).map_err(|_| Error::field("a negative size", "size"))?;
        let expected = Expected {
            sha256: &app.sha256,
            size,
        };
        let mirrors = app.mirrors.clone().unwrap_or_default();
        let sources = &sources.for_app(app);
        self.download_via_with_seeds(&app.file, &mirrors, expected, sink, sources, seeds)
    }

    /// A homebrew package's file saved with the chunks `seeds` hold of an
    /// older version, after the checks of
    /// [`check_package`] (manifest, signature) and before a byte is written.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] or [`Error::Integrity`] from the package's checks,
    /// then as [`download_with_seeds`](Self::download_with_seeds).
    pub fn download_package_with_seeds(
        &mut self,
        entry: &Homebrew,
        package: &Package,
        sink: &mut dyn DownloadSink,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        check_package(entry, package)?;
        let size =
            u64::try_from(package.size).map_err(|_| Error::field("a negative size", "size"))?;
        self.download_with_seeds(
            &package.file,
            package.chunks.as_ref(),
            Expected {
                sha256: &package.sha256,
                size,
            },
            sink,
            seeds,
        )
    }
}
