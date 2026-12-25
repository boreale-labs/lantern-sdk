//! Downloads (SPEC.md § 6.6): a file into a sink, resumed and checked.

use crate::icon::{ICON_LIMIT, icon_problem};
use crate::system::DeviceSystem;
use crate::transport::read_body;

use super::line::queued;
use super::maintenance::in_maintenance;
use super::pace::{Later, pace_of};
use super::{
    Call, Client, DownloadSink, ERROR_BODY, Error, Expected, Result, Source, Transport, on_origin,
    run_download,
};

/// An image a document of the server points to.
pub(super) struct Picture<'a> {
    pub what: &'static str,
    pub url: &'a str,
    pub size: i64,
    pub media_type: &'a str,
    pub limit: usize,
    /// Whether it is asked without the token.
    pub anonymous: bool,
}

impl<T: Transport> Client<T> {
    /// Downloads `url` (a route of this server, or another host: credentials
    /// go to the server's origin alone) into `sink`: resumed with a `Range`
    /// from what the sink holds, hashed as it arrives, and committed only once
    /// its size and SHA-256 are right.
    ///
    /// A server that asks to come back later (`429`, or `503` with
    /// `Retry-After`) is waited for when the client has a
    /// [`PaceWatch`](super::PaceWatch), which hears it and may stop it.
    ///
    /// A server in maintenance (SPEC.md § 4.4) is waited for too, for as long as
    /// [`PaceWatch::maintenance`](super::PaceWatch::maintenance) says; and so is
    /// this device's turn, on a server that has files wait (§ 25), as
    /// [`PaceWatch::queue`](super::PaceWatch::queue) says.
    ///
    /// # Errors
    ///
    /// [`Error::Problem`] with its `retry_after` and its `pace` for a server
    /// that asks to come back later than the client waits;
    /// [`Error::Stopped`] for a wait the watch gave up;
    /// [`Error::Integrity`] for a file that is not what its document says (the
    /// sink is reset); [`Error::Transport`] for a cut connection (what arrived
    /// is kept for the next try); any other error of the exchange.
    pub fn download(
        &mut self,
        url: &str,
        sink: &mut dyn DownloadSink,
        expected: Expected<'_>,
        resume: bool,
    ) -> Result<()> {
        let mut later = Later::default();
        let mut held = 0;
        loop {
            let ready = self
                .enter(self.file_family(url), None)
                .and_then(|()| self.wait_turn(expected.sha256, url, false));
            let error = match ready {
                Err(e) if queued(&e).is_some() => return Err(e), // the application does not wait
                Err(e) => e,
                Ok(()) => match self.download_once(url, sink, expected, resume) {
                    Ok(()) => return Ok(()),
                    Err(e) => e,
                },
            };
            let now = sink.held_size()?;
            if now > held {
                later = Later::default();
                held = now;
            }
            if in_maintenance(&error).is_some() && self.file_family(url).is_some() {
                self.wait_over(expected.sha256, url, error)?;
                continue;
            }
            if queued(&error).is_some() && self.queues(url) {
                continue;
            }
            // Its waits are waited for here, whatever the time.
            let Some(wait) = later.asked(&error, 0.0, self.patience(), self.jitter()) else {
                return Err(error);
            };
            self.wait_for(expected.sha256, Source::Server, later.pace, wait)?;
        }
    }

    /// One try of [`download`](Self::download).
    fn download_once(
        &mut self,
        url: &str,
        sink: &mut dyn DownloadSink,
        expected: Expected<'_>,
        resume: bool,
    ) -> Result<()> {
        let target = self.on_origin_or_absolute(url)?;
        let timeout = self.options.timeout;
        let own = on_origin(&target, &self.server);
        let done = run_download(
            url,
            sink,
            expected,
            resume,
            &mut |offset| {
                let mut call = Call::get("download", "");
                call.url = Some(target.clone());
                call.statuses = &[];
                if offset > 0 {
                    call.headers.push(("Range", format!("bytes={offset}-")));
                }
                call.headers.push(("Accept", "*/*".to_owned()));
                self.say_waits(&mut call, &target);
                let request = self.prepare(&call, &target)?;
                let response = self.transport.send(&request, timeout)?;
                self.last_spki.clone_from(&response.spki);
                if matches!(response.status, 200 | 206) {
                    if own {
                        self.served();
                    }
                    let pace = pace_of(&response.headers, Source::Server);
                    self.hear(expected.sha256, Source::Server, pace);
                }
                Ok(response)
            },
            &Self::error,
        );
        if let Err(error) = &done
            && own
        {
            self.heed(error);
        }
        done
    }

    /// An app's file, checked against its `sha256` and `size` (SPEC.md § 6.1,
    /// § 6.6).
    ///
    /// # Errors
    ///
    /// As [`download`](Self::download).
    pub fn download_app(
        &mut self,
        app: &crate::generated::models::App,
        sink: &mut dyn DownloadSink,
    ) -> Result<()> {
        let size = u64::try_from(app.size).map_err(|_| Error::field("a negative size", "size"))?;
        self.download(
            &app.file,
            sink,
            Expected {
                sha256: &app.sha256,
                size,
            },
            true,
        )
    }

    /// [`download_app`](Self::download_app) for a device at a known system
    /// version: an app whose `min_system` is above it is said before anything
    /// is read, and refused only when its version is exact (SPEC.md § 6.1,
    /// L-6.1-8, L-6.1-9).
    ///
    /// # Errors
    ///
    /// [`Error::SystemTooOld`], then as [`download`](Self::download).
    pub fn download_app_for(
        &mut self,
        app: &crate::generated::models::App,
        sink: &mut dyn DownloadSink,
        device: &DeviceSystem<'_>,
    ) -> Result<()> {
        device.require(app.min_system.as_ref())?;
        self.download_app(app, sink)
    }

    /// The server's icon (SPEC.md § 4.2, `about.icon`), checked before anything
    /// decodes it: its size, its SHA-256, a PNG or a JPEG that is not animated
    /// and is as said (L-4.2-13, L-4.2-15). `None` when the server has none, or
    /// one that fails or does not come: show something of your own, and no error.
    ///
    /// It is asked without a token, on the server's origin alone. It proves
    /// nothing of who the server is: never show it as a sign of trust (L-4.2-16).
    ///
    /// # Errors
    ///
    /// Any error of the handshake, when it was not read yet.
    pub fn server_icon(&mut self) -> Result<Option<Vec<u8>>> {
        self.known()?;
        let Some(icon) = self
            .hello
            .as_ref()
            .and_then(|h| h.about.as_ref())
            .and_then(|a| a.icon.clone())
        else {
            return Ok(None);
        };
        let picture = Picture {
            what: "icon",
            url: &icon.url,
            size: icon.size,
            media_type: &icon.r#type,
            limit: ICON_LIMIT,
            anonymous: true,
        };
        Ok(self
            .picture(&picture)
            .filter(|data| icon_problem(&icon, data).is_none()))
    }

    /// The bytes of an image of this server, from its origin alone, no redirect
    /// followed, and no more than said; `None` for whatever goes wrong.
    pub(super) fn picture(&mut self, picture: &Picture<'_>) -> Option<Vec<u8>> {
        let size = usize::try_from(picture.size)
            .ok()
            .filter(|n| (1..=picture.limit).contains(n))?;
        let url = self.on_origin_url(picture.url, picture.what).ok()?;
        let mut call = Call::get(picture.what, "");
        call.anonymous = picture.anonymous;
        call.headers.push(("Accept", picture.media_type.to_owned()));
        self.enter(self.family(&url), None).ok()?;
        let request = self.prepare(&call, &url).ok()?;
        let mut response = self.transport.send(&request, self.options.timeout).ok()?;
        self.last_spki.clone_from(&response.spki);
        if response.status != 200 {
            let body = read_body(&mut response.body, ERROR_BODY, picture.what).unwrap_or_default();
            self.refusal(picture.what, response.status, &response.headers, &body);
            return None;
        }
        read_body(&mut response.body, size, picture.what).ok()
    }
}
