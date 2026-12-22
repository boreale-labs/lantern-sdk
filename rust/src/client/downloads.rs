//! Downloads (SPEC.md § 6.6): a file into a sink, resumed and checked.

use crate::icon::{ICON_LIMIT, icon_problem};
use crate::system::DeviceSystem;
use crate::transport::read_body;

use super::{Call, Client, DownloadSink, Error, Expected, Result, Transport, run_download};

impl<T: Transport> Client<T> {
    /// Downloads `url` (a route of this server, or another host: credentials
    /// go to the server's origin alone) into `sink`: resumed with a `Range`
    /// from what the sink holds, hashed as it arrives, and committed only once
    /// its size and SHA-256 are right.
    ///
    /// # Errors
    ///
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
        let target = self.on_origin_or_absolute(url)?;
        let timeout = self.options.timeout;
        run_download(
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
                let request = self.prepare(&call, &target)?;
                let response = self.transport.send(&request, timeout)?;
                self.last_spki.clone_from(&response.spki);
                Ok(response)
            },
            &Self::error,
        )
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
        if self.hello.is_none() {
            self.handshake()?;
        }
        let Some(icon) = self
            .hello
            .as_ref()
            .and_then(|h| h.about.as_ref())
            .and_then(|a| a.icon.clone())
        else {
            return Ok(None);
        };
        let Some(size) = usize::try_from(icon.size)
            .ok()
            .filter(|n| (1..=ICON_LIMIT).contains(n))
        else {
            return Ok(None);
        };
        let Ok(url) = self.on_origin_url(&icon.url, "icon") else {
            return Ok(None);
        };
        let mut call = Call::get("icon", "");
        call.anonymous = true;
        call.headers.push(("Accept", icon.r#type.clone()));
        let Ok(request) = self.prepare(&call, &url) else {
            return Ok(None);
        };
        let Ok(mut response) = self.transport.send(&request, self.options.timeout) else {
            return Ok(None);
        };
        self.last_spki.clone_from(&response.spki);
        if response.status != 200 {
            return Ok(None);
        }
        Ok(read_body(&mut response.body, size, "icon")
            .ok()
            .filter(|data| icon_problem(&icon, data).is_none()))
    }
}
