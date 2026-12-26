//! Files that go on when the server is away, on the permit it gave (SPEC.md
//! § 27).

use serde_json::Value;

use crate::documents::SCHEMA;
use crate::download::{DownloadSink, Expected};
use crate::error::{Error, Result};
use crate::generated::models::{
    App, Offline, OfflineCard, OfflineCardRequest, OfflineFiles, OfflineMirror,
};
use crate::limits::{JSON_DOCUMENT, load_json};
use crate::offline::{
    ASK_TIMEOUT, KeptPermit, PermitTerms, WithdrawnAnswer, check_permit, permit_mirrors,
    read_permit, vouched_for,
};
use crate::peers::{grant_key, is_peer_uid};
use crate::problem::ProblemKind;
use crate::signatures::DeviceKey;
use crate::sources::MirrorMemory;
use crate::transport::Transport;
use crate::vocabulary::is_sha256_hex;

use super::line::queued;
use super::maintenance::in_maintenance;
use super::nearby::Near;
use super::reader::{FileReader, Route};
use super::sources::{IntoSink, IntoWriter, Keep, Sources};
use super::{Call, Client, Source, document};

/// The seconds between two permits, at least (§ 27.6).
const PERMIT_EVERY: i64 = 86_400;

/// What [`Client::permit`] found.
#[derive(Debug, Clone, PartialEq)]
pub enum PermitNow {
    /// What is kept is still the one to use: less than a day old.
    Kept,
    /// Keep this one, in place of any other.
    New(Box<KeptPermit>),
    /// The server gives no permits, or none any more: erase what is kept.
    None,
}

/// What the server says of its permits.
struct Terms {
    uid: String,
    key: [u8; 32],
    lifetime: i64,
    peers: bool,
}

impl<T: Transport> Client<T> {
    /// `None` when the server gives no permits.
    fn permit_terms(&self) -> Option<Terms> {
        let hello = self.hello.as_ref()?;
        let offered = hello.features.get("offline").copied().unwrap_or(0);
        let offline = hello.offline.as_ref()?;
        let key = hello.peers.as_ref().and_then(grant_key)?;
        (1..=SCHEMA).contains(&offered).then(|| Terms {
            uid: hello.uid.clone(),
            key,
            lifetime: offline.lifetime,
            peers: offline.peers.unwrap_or(false),
        })
    }

    #[allow(clippy::cast_possible_truncation)]
    fn seconds(&self) -> i64 {
        self.now().floor() as i64
    }

    fn permit_due(&self, kept: Option<&KeptPermit>) -> bool {
        let (Some(kept), Some(terms)) = (kept, self.permit_terms()) else {
            return true;
        };
        let now = self.seconds();
        kept.says().uid != terms.uid
            || *kept.server_key() != terms.key
            || !kept.good(now)
            || !(0..PERMIT_EVERY).contains(&(now - kept.asked))
    }

    pub(super) fn device_key(&self) -> Result<&DeviceKey> {
        self.key.as_ref().ok_or_else(|| {
            Error::field(
                "a permit is for a device whose token is bound to its key",
                "key",
            )
        })
    }

    /// What to keep for when the server is away: its permit for this device,
    /// whose token is bound to its key ([`set_token`](Self::set_token)), with the
    /// list of files that it stands for and the mirrors that take it (SPEC.md
    /// § 27.1, § 27.2). Call it when an application starts and gets its
    /// catalogue, with what is kept, which stays for a day; the list is read
    /// again only when it changed. `platform` is the one whose files to list,
    /// `None` for all.
    ///
    /// Erase what is kept for [`PermitNow::None`], when this or any other call
    /// gives an error for which
    /// [`erases_permit`](crate::offline::erases_permit) is true, when the user
    /// signs out, and when they remove the server (L-27.6-2); keep it when the
    /// server is only away.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] without a device key; [`Error::Integrity`] for a permit
    /// that is not this server's for this device; any error of the exchange.
    pub fn permit(
        &mut self,
        kept: Option<&KeptPermit>,
        platform: Option<&str>,
    ) -> Result<PermitNow> {
        if self.hello.is_none() || self.permit_due(kept) {
            self.handshake()?;
        }
        if self.permit_terms().is_none() {
            return Ok(PermitNow::None);
        }
        if !self.permit_due(kept) {
            return Ok(PermitNow::Kept);
        }
        self.device_key()?;
        // The library may change between the two answers (L-27.2-2)
        let again = |e: &Error| match e {
            Error::Integrity(_) => true,
            Error::Problem(p) => p.kind == ProblemKind::NotFound,
            _ => false,
        };
        match self.ask_permit(kept, platform) {
            Err(e) if again(&e) => self.ask_permit(kept, platform),
            other => other,
        }
        .map(|kept| PermitNow::New(Box::new(kept)))
    }

    fn ask_permit(
        &mut self,
        kept: Option<&KeptPermit>,
        platform: Option<&str>,
    ) -> Result<KeptPermit> {
        let mut call = Call::get("permit", "/offline");
        call.query = Self::platform_query(platform);
        let reply = self.send(&call)?;
        let mut value = load_json(&reply.body, JSON_DOCUMENT, "permit")?;
        let mirrors = take_mirrors(&mut value);
        let answer: Offline = document(value.to_string().as_bytes(), "permit")?;
        let terms = self
            .permit_terms()
            .ok_or_else(|| Error::document("the server gives no permits"))?;
        let stated = read_permit(&answer.permit, &terms.uid, &terms.key);
        let same = kept.filter(|k| stated.as_ref().is_some_and(|s| s.root == k.says().root));
        let files = if let Some(kept) = same {
            kept.files().to_vec()
        } else {
            let address = answer.files.url.split('?').next().unwrap_or("");
            let root = address.rsplit('/').next().unwrap_or("");
            if !is_sha256_hex(root) {
                return Err(Error::field("without the list it stands for", "files"));
            }
            let path = format!("/offline/files/{root}");
            let mut call = Call::get("a permit's files", &path);
            call.query = Self::platform_query(platform);
            let reply = self.send(&call)?;
            document::<OfflineFiles>(&reply.body, "a permit's files")?.files
        };
        let now = self.seconds();
        let checked = PermitTerms {
            uid: &terms.uid,
            key: &terms.key,
            device_key: self.device_key()?.public_key(),
            lifetime: terms.lifetime,
            now,
        };
        check_permit(&answer.permit, &files, &checked)
            .map_err(|e| Error::Integrity(format!("the server's permit: {e}")))?;
        let mut out = KeptPermit::new(&answer.permit, &terms.uid, terms.key, files)?;
        (out.mirrors, out.peers, out.asked) = (permit_mirrors(&mirrors), terms.peers, now);
        Ok(out)
    }

    /// What a [`Holder`](crate::server::Holder) asks its server (SPEC.md
    /// § 27.3). It gives no error, and does not wait much over ten seconds:
    /// without a status, the server did not answer.
    pub fn ask_withdrawn(&mut self) -> WithdrawnAnswer {
        self.last_date = None;
        let said = self.hurried(ASK_TIMEOUT.as_secs_f64(), |client| {
            client.send(&Call::get("what was withdrawn", "/offline/withdrawn"))
        });
        #[allow(clippy::cast_possible_truncation)]
        let date = self.last_date.map(|d| d as i64);
        let (status, document) = match said {
            Ok(reply) => (Some(reply.status), reply.body),
            Err(Error::Problem(p)) => (Some(p.status), Vec::new()),
            Err(Error::UnexpectedResponse { status, .. }) => (status, Vec::new()),
            // An answer that cannot be read
            Err(Error::Document { .. } | Error::NewerSchema { .. }) => (Some(200), Vec::new()),
            Err(_) => (None, Vec::new()),
        };
        WithdrawnAnswer {
            status,
            document,
            date,
        }
    }

    /// The card of this console, which shares: its server's word that the peer
    /// `peer` (its `uid`, SPEC.md § 19.5) shows the certificate `spki` (§ 27.5).
    /// Ask once a day while it shares.
    ///
    /// # Errors
    ///
    /// [`ProblemKind::Forbidden`] when the server lets no console give files on a
    /// permit, [`ProblemKind::Conflict`] when the peer's `uid` has another
    /// device's card: stop serving then (L-27.5-9); [`Error::Document`] for a
    /// `peer` or an `spki` that is not one; any other error of the exchange.
    pub fn share_card(&mut self, peer: &str, spki: &str) -> Result<String> {
        if !is_peer_uid(peer) {
            return Err(Error::field(
                "a peer's uid is a UUID, in lower case",
                "peer",
            ));
        }
        if !is_sha256_hex(spki) {
            let what = "the SHA-256 of the certificate's key, in lower-case hex";
            return Err(Error::field(what, "spki"));
        }
        self.known()?;
        let asked = OfflineCardRequest {
            schema: SCHEMA,
            peer: peer.to_owned(),
            spki: spki.to_owned(),
            ..OfflineCardRequest::default()
        };
        let mut call = Call::get("card", "/offline/card");
        call.method = "PUT";
        call.body = Some(serde_json::to_vec(&asked).map_err(|e| Error::document(e.to_string()))?);
        call.json_body = true;
        let reply = self.hurried(ASK_TIMEOUT.as_secs_f64(), |client| client.send(&call))?;
        let card = document::<OfflineCard>(&reply.body, "card")?.card;
        let now = self.seconds();
        let good = self.permit_terms().is_some_and(|terms| {
            vouched_for(&card, &terms.uid, &terms.key, Some(peer), Some(spki), now)
        });
        if !good {
            let what = "the server's card is not one for this console";
            return Err(Error::Integrity(what.to_owned()));
        }
        Ok(card)
    }

    /// Tells the server that this console shares no more.
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn drop_card(&mut self) -> Result<()> {
        let mut call = Call::get("card", "/offline/card");
        call.method = "DELETE";
        call.statuses = &[];
        call.empty_statuses = &[204];
        self.send(&call).map(|_| ())
    }

    /// Saves an app's file into `sink`, as
    /// [`download_app_via`](Self::download_app_via) does, while the server may be
    /// away (SPEC.md § 27.6). `app` is of the catalogue kept, and what comes is
    /// checked against it, whoever gives it (L-27.6-4, L-27.6-7); `kept` is what
    /// [`permit`](Self::permit) gave, `None` without one.
    ///
    /// The server is asked first, and the permit used only when it cannot be
    /// reached, is silent for ten seconds or answers 5xx (L-27.6-1): then the
    /// permit's mirrors, by the transport of
    /// [`Sources::with_grant_sources`], then the consoles of
    /// [`Sources::with_peers`] that the server vouches for, without a question to
    /// the user and whatever is pinned. The server is tried again each minute, and
    /// goes on with the file. What was checked by the file's index stays in
    /// `sink` for the next call. It gives who sent the last bytes: a mirror is
    /// [`Source::Named`].
    ///
    /// For a homebrew package, give an [`App`] with the package's `file`, `size`,
    /// `sha256` and `chunks`.
    ///
    /// # Errors
    ///
    /// The server's own when nobody else gives the file; [`Error::Integrity`] when
    /// its index does not agree with its document; [`Error::SystemTooOld`] before
    /// anything is read; [`Error::Document`] without a device key.
    pub fn download_without_server(
        &mut self,
        app: &App,
        kept: Option<&KeptPermit>,
        sink: &mut dyn DownloadSink,
        sources: &Sources<'_>,
    ) -> Result<Source> {
        self.without_server(app, kept, sources, |client, mut route, expected| {
            let index = client.index_nearby(&mut route, app.chunks.as_ref(), expected, sources)?;
            let mut reader = FileReader::new(expected, index.as_ref(), route, sources.reading);
            reader.resume(sink)?;
            let done = client.read_route(&mut reader, expected, sources, &mut IntoSink(sink));
            match &done {
                Ok(_) => sink.commit()?,
                Err(e) => {
                    let waits = in_maintenance(e).is_some() || queued(e).is_some();
                    if matches!(e, Error::Integrity(_)) || (!reader.by_chunks() && !waits) {
                        sink.reset()?;
                    }
                }
            }
            done
        })
    }

    /// [`download_without_server`](Self::download_without_server) a chunk at a
    /// time, for an installer, as [`read_app_checked`](Self::read_app_checked)
    /// gives it (§ 22.5): each chunk is checked by the index, whoever gave the
    /// index too.
    ///
    /// # Errors
    ///
    /// As [`download_without_server`](Self::download_without_server), and those of
    /// `write`; [`Error::Document`], before anything else, for a file whose index
    /// nobody gives.
    pub fn read_without_server(
        &mut self,
        app: &App,
        kept: Option<&KeptPermit>,
        sources: &Sources<'_>,
        write: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<Source> {
        self.without_server(app, kept, sources, |client, mut route, expected| {
            let index = client
                .index_nearby(&mut route, app.chunks.as_ref(), expected, sources)?
                .ok_or_else(|| Error::field("nobody gave one for this file", "chunks"))?;
            let mut reader = FileReader::new(expected, Some(&index), route, sources.reading);
            let out: &mut dyn Keep = &mut IntoWriter(write);
            client.read_route(&mut reader, expected, sources, out)
        })
    }

    /// Has `read` read a file whose server may be away, by its route.
    fn without_server(
        &mut self,
        app: &App,
        kept: Option<&KeptPermit>,
        sources: &Sources<'_>,
        read: impl FnOnce(&mut Self, Route<'_>, Expected<'_>) -> Result<Source>,
    ) -> Result<Source> {
        self.device_key()?;
        if let Some(system) = sources.system {
            system.require(app.min_system.as_ref())?;
        }
        let size = u64::try_from(app.size).map_err(|_| Error::field("a negative size", "size"))?;
        let expected = Expected {
            sha256: &app.sha256,
            size,
        };
        let now = self.seconds();
        let kept = kept.filter(|k| k.good(now) && k.lists(&app.sha256));
        let url = self.on_origin_url(&app.file, "a file")?;
        let fresh = MirrorMemory::new();
        let memory = sources.named.map_or(&fresh, |(_, memory)| memory);
        let mut route = Route::new(url, Vec::new(), memory);
        route.near = Some(Near::new(
            kept,
            sources.peers,
            &app.sha256,
            sources.peer_links,
        ));
        let silence = sources.reading.silence;
        self.hurried(silence, |client| read(client, route, expected))
    }
}

/// Takes the mirrors out of a permit's answer, one by one: one that this
/// library cannot read is passed by, and the permit is as good without it.
fn take_mirrors(answer: &mut Value) -> Vec<OfflineMirror> {
    let entries = answer.as_object_mut().and_then(|a| a.remove("mirrors"));
    let Some(Value::Array(entries)) = entries else {
        return Vec::new();
    };
    let read = |entry| serde_json::from_value(entry).ok();
    entries.into_iter().filter_map(read).collect()
}
