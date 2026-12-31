//! An app's own backups (SPEC.md § 9.5): what a homebrew keeps of its user,
//! encrypted on the device for that homebrew, sent, listed, opened and erased.
//! The scheme is in `e2e` (feature `e2e`), under the functions with `app` in
//! their name.

use super::{AdminList, Call, Client, Error, Result, Transport, document, quote};
use crate::documents::{APP_BACKUP_LEAST, APP_E2E_SCHEME, APP_MAGIC};
use crate::generated::models::{AppBackup, AppBackups};
use crate::problem::ProblemKind;
use crate::vocabulary::{AppBackupPartsAsk, CORE_ID, are_app_backup_parts, is_homebrew_id};

/// Which of the account's app backups to list.
#[derive(Debug, Clone, Default)]
pub struct AppBackupsOptions {
    /// Only this homebrew's.
    pub homebrew: Option<String>,
    /// The platform, when it is not the client's.
    pub platform: Option<String>,
    /// The page.
    pub list: AdminList,
}

/// What a backup holds, as its user agreed to say it to this server (SPEC.md
/// § 9.5).
#[derive(Debug, Clone, Copy)]
pub struct AppBackupHolds<'a> {
    /// The kinds of data: 1 to 32 ids, each once, of the form
    /// `[a-z][a-z0-9_]{0,31}`. Never a name, a count or a size (L-9.5-30).
    pub parts: &'a [&'a str],
    /// The app's version: 1 to 64 bytes of printable ASCII.
    pub app_version: &'a str,
}

fn homebrew_path(homebrew: &str) -> Result<String> {
    if !is_homebrew_id(homebrew) {
        return Err(Error::field("a homebrew's id (SPEC.md § 8.1)", "homebrew"));
    }
    Ok(format!("/app-backups/{}", quote(homebrew)))
}

fn backup_path(homebrew: &str, backup_id: &str) -> Result<String> {
    if !CORE_ID.is_match(backup_id) {
        return Err(Error::field("not a backup's id", "backup_id"));
    }
    Ok(format!("{}/{}", homebrew_path(homebrew)?, quote(backup_id)))
}

/// The key id an encrypted backup names, and that it is one: nothing in clear leaves.
fn key_id_of(sealed: &[u8]) -> Result<String> {
    match (sealed.get(..8), sealed.get(8..16)) {
        (Some(magic), Some(id)) if magic == APP_MAGIC && sealed.len() >= APP_BACKUP_LEAST => {
            Ok(crate::bytes::to_hex(id))
        }
        _ => Err(Error::RefusedBackup(format!(
            "not a whole backup encrypted with {APP_E2E_SCHEME}"
        ))),
    }
}

impl<T: Transport> Client<T> {
    /// A page of the account's app backups, newest first (scope
    /// `app_backups`), of one homebrew or of all, on the platform named, the
    /// client's, or every one.
    ///
    /// # Errors
    ///
    /// When `homebrew` is not a homebrew's id, or any error of the exchange.
    pub fn app_backups(&mut self, options: &AppBackupsOptions) -> Result<AppBackups> {
        let mut call = Call::get("app backups", "/app-backups");
        call.query = Self::platform_query(options.platform.as_deref());
        if let Some(homebrew) = &options.homebrew {
            homebrew_path(homebrew)?;
            call.query.push(("homebrew".to_owned(), homebrew.clone()));
        }
        call.query.extend(Self::listing(
            options.list.page_size,
            options.list.cursor.as_deref(),
        ));
        let reply = self.send(&call)?;
        document(&reply.body, "app backups")
    }

    /// Every app backup, page by page.
    ///
    /// # Errors
    ///
    /// As [`app_backups`](Self::app_backups), a cursor given twice, or too many pages.
    pub fn all_app_backups(&mut self, options: &AppBackupsOptions) -> Result<Vec<AppBackup>> {
        let mut options = options.clone();
        self.admin_pages(
            "app backups",
            options.list.clone(),
            |client, list| {
                options.list = list.clone();
                client.app_backups(&options)
            },
            |p| (p.items, p.next),
        )
    }

    /// Whether an app may send its backups here: false where the server does
    /// not offer them, and where it is closed to new ones
    /// (`offers("app_backups")` is then true: those it has can still be read
    /// and erased). Reads the handshake when it was not read yet.
    ///
    /// # Errors
    ///
    /// When the handshake fails.
    pub fn app_backups_open(&mut self) -> Result<bool> {
        Ok(self.offers("app_backups")?
            && self
                .hello
                .as_ref()
                .and_then(|h| h.limits.as_ref())
                .and_then(|l| l.app_backups_new)
                != Some(false))
    }

    /// How the server asks what an app's backup holds; `None`, offer nothing
    /// and send nothing. Where it asks, say that the server will read the kinds
    /// of data and the app's version, and name the kinds (L-9.5-27); ask again
    /// before the next backup once it asks more than when the user answered
    /// (L-9.5-29). Reads the handshake when it was not read yet.
    ///
    /// # Errors
    ///
    /// When the handshake fails.
    pub fn app_backup_parts(&mut self) -> Result<Option<AppBackupPartsAsk>> {
        self.known()?;
        Ok(self.asked_app_backup_parts())
    }

    fn asked_app_backup_parts(&self) -> Option<AppBackupPartsAsk> {
        let limits = self.hello.as_ref()?.limits.as_ref()?;
        AppBackupPartsAsk::named(limits.app_backup_parts.as_deref()?)
    }

    /// Sends an app's own backup, which `e2e::encrypt_app` encrypted: this
    /// never takes the content nor the key. After a cut, send the same `sealed`
    /// again, never a new encryption of it: the server answers with the one it
    /// has (L-9.5-9).
    ///
    /// An app asks its user before the first one, naming the server
    /// (L-9.5-12), and puts no token and no key in it (L-9.5-13).
    ///
    /// Nothing is said of what it holds:
    /// [`send_app_backup_with`](Self::send_app_backup_with) does that, and a
    /// server that requires it takes no backup from here.
    ///
    /// # Errors
    ///
    /// Before anything leaves: when the server does not take it
    /// ([`app_backups_open`](Self::app_backups_open)), [`Error::RefusedBackup`]
    /// when `sealed` is not encrypted, when it is above
    /// `limits.app_backup_size`, or without a platform. Then any error of the
    /// exchange.
    pub fn send_app_backup(
        &mut self,
        homebrew: &str,
        sealed: &[u8],
        platform: Option<&str>,
    ) -> Result<AppBackup> {
        self.post_app_backup(homebrew, sealed, platform, None)
    }

    /// [`send_app_backup`](Self::send_app_backup), saying what the backup holds:
    /// give `holds` only once the user agreed, for this server (L-9.5-26). It
    /// leaves only when [`app_backup_parts`](Self::app_backup_parts) is not
    /// `None`.
    ///
    /// # Errors
    ///
    /// As [`send_app_backup`](Self::send_app_backup), and [`Error::Document`]
    /// for `holds` of another form, before anything leaves. After a `403`
    /// `forbidden`, the handshake is read again, the server perhaps asking more
    /// now.
    pub fn send_app_backup_with(
        &mut self,
        homebrew: &str,
        sealed: &[u8],
        platform: Option<&str>,
        holds: &AppBackupHolds<'_>,
    ) -> Result<AppBackup> {
        self.post_app_backup(homebrew, sealed, platform, Some(holds))
    }

    fn post_app_backup(
        &mut self,
        homebrew: &str,
        sealed: &[u8],
        platform: Option<&str>,
        holds: Option<&AppBackupHolds<'_>>,
    ) -> Result<AppBackup> {
        let path = homebrew_path(homebrew)?;
        if platform.is_none() && self.options.platform.is_none() {
            return Err(Error::field(
                "an app's backup needs a platform (SPEC.md § 4.3)",
                "platform",
            ));
        }
        let key_id = key_id_of(sealed)?;
        if let Some(holds) = holds
            && !are_app_backup_parts(holds.parts, holds.app_version)
        {
            return Err(Error::field(
                "parts are 1 to 32 ids, each once, with app_version, 1 to 64 printable characters",
                "parts",
            ));
        }
        if !self.offers("app_backups")? {
            // L-9.5-2
            return Err(Error::document(
                "the server does not offer this account the apps' own backups",
            ));
        }
        if !self.app_backups_open()? {
            // L-9.5-23
            return Err(Error::document(
                "the server takes no new backup of an app; those it has can be read and erased",
            ));
        }
        let asked = self.asked_app_backup_parts();
        let told = holds.filter(|_| asked.is_some()); // L-9.5-26
        if told.is_none() && asked == Some(AppBackupPartsAsk::Required) {
            // L-9.5-28
            return Err(Error::document(
                "the server keeps no backup of an app unless told what kinds of data it holds",
            ));
        }
        let most = self
            .hello
            .as_ref()
            .and_then(|h| h.limits.as_ref())
            .and_then(|l| l.app_backup_size);
        if let Some(most) = most
            && i64::try_from(sealed.len()).unwrap_or(i64::MAX) > most
        {
            return Err(Error::field(
                format!("an app's backup is {most} bytes at most on this server"),
                "sealed",
            ));
        }
        let mut call = Call::get("app backup", &path);
        call.method = "POST";
        call.query = Self::platform_query(platform);
        call.statuses = &[200, 201];
        call.body = Some(sealed.to_vec());
        call.headers = vec![
            ("Content-Type", "application/octet-stream".to_owned()),
            ("Content-Digest", crate::digest::content_digest(sealed)),
            (
                "Lantern-Save-Encryption",
                format!("{APP_E2E_SCHEME}; key_id={key_id}"),
            ),
        ];
        if let Some(told) = told {
            // Both or neither (L-9.5-31).
            call.headers
                .push(("Lantern-App-Backup-Parts", told.parts.join(", ")));
            call.headers
                .push(("Lantern-App-Version", told.app_version.to_owned()));
        }
        match self.send(&call) {
            Ok(reply) => document(&reply.body, "app backup"),
            Err(error) => {
                if matches!(&error, Error::Problem(p) if p.status == 403 && p.kind == ProblemKind::Forbidden)
                {
                    let _ = self.handshake();
                }
                Err(error)
            }
        }
    }

    /// What a backup of `homebrew` holds: its key's id compared before
    /// anything is downloaded (L-9.5-15), its bytes checked against its
    /// `sha256` and `size`, then opened whole. An app asks its user before it
    /// replaces or joins what the device holds (L-9.5-18).
    ///
    /// # Errors
    ///
    /// [`Error::RefusedBackup`] for a backup of another homebrew, scheme or
    /// key, above 64 MiB, or that does not open: nothing of it is given. Any
    /// error of [`download`](Self::download).
    #[cfg(feature = "e2e")]
    pub fn open_app_backup(
        &mut self,
        homebrew: &str,
        backup: &AppBackup,
        key: &crate::e2e::SaveKey,
    ) -> Result<Vec<u8>> {
        let (url, size) = self.app_backup_file(homebrew, backup, key)?;
        let mut sink = crate::download::MemorySink::new();
        self.download(
            &url,
            &mut sink,
            super::Expected {
                sha256: &backup.sha256,
                size,
            },
            false,
        )?;
        crate::e2e::decrypt_app(key, homebrew, sink.bytes())
    }

    /// A backup read in part, to restore one kind of data without the rest
    /// (SPEC.md § 9.5): the header and the last chunk are read by ranges and
    /// opened; [`AppBackupReader::read`] then gives any bytes of what the
    /// backup holds, fetching the chunks that hold them.
    ///
    /// # Errors
    ///
    /// As [`open_app_backup`](Self::open_app_backup): the same checks before
    /// anything is asked, [`Error::RefusedBackup`] when the header or the last
    /// chunk does not open (L-9.5-24), or any error of the exchange.
    #[cfg(feature = "e2e")]
    pub fn app_backup_reader(
        &mut self,
        homebrew: &str,
        backup: &AppBackup,
        key: &crate::e2e::SaveKey,
    ) -> Result<AppBackupReader<'_, T>> {
        use crate::e2e::{AppBackupChunks, HEADER, app_chunk_count, app_chunk_range};

        let (url, size) = self.app_backup_file(homebrew, backup, key)?;
        let count = app_chunk_count(size)?;
        let (start, end) = app_chunk_range(size, count - 1)?;
        let sha256 = backup.sha256.clone();
        let expected = super::Expected {
            sha256: &sha256,
            size,
        };
        let (head, last) = if count == 1 {
            let mut head = self.fetch_app_range(&url, expected, 0, end)?;
            let last = head.split_off(head.len().min(HEADER));
            (head, last)
        } else {
            let head = self.fetch_app_range(&url, expected, 0, HEADER as u64 - 1)?;
            (head, self.fetch_app_range(&url, expected, start, end)?)
        };
        let chunks = AppBackupChunks::new(key, homebrew, &head, size, &last)?;
        let opened = std::collections::BTreeMap::from([(count - 1, chunks.last().to_vec())]);
        Ok(AppBackupReader {
            client: self,
            url,
            sha256,
            chunks,
            opened,
        })
    }

    /// What is checked of a backup before any of it is asked, and then its
    /// address and its size.
    #[cfg(feature = "e2e")]
    fn app_backup_file(
        &mut self,
        homebrew: &str,
        backup: &AppBackup,
        key: &crate::e2e::SaveKey,
    ) -> Result<(String, u64)> {
        let path = backup_path(homebrew, &backup.backup_id)?;
        let refused = |message: String| Err(Error::RefusedBackup(message));
        if backup.homebrew != homebrew {
            return refused("a backup of another homebrew".to_owned());
        }
        if backup.encryption.scheme != APP_E2E_SCHEME {
            return refused(format!("not a backup encrypted with {APP_E2E_SCHEME}"));
        }
        if backup.encryption.key_id != key.key_id() {
            return refused(format!(
                "a backup of the key {}, not of {}",
                backup.encryption.key_id,
                key.key_id()
            ));
        }
        let most = crate::documents::APP_BACKUP_MOST;
        let size =
            u64::try_from(backup.size).map_err(|_| Error::field("a negative size", "size"))?;
        if size > most {
            return refused(format!("an app's backup is {most} bytes at most"));
        }
        if self.base.is_none() {
            self.handshake()?;
        }
        let url = format!("{}?platform={}", self.v1(&path)?, quote(&backup.platform));
        Ok((url, size))
    }

    /// The bytes `start` to `end` of the server's file at `url`, whole in memory.
    #[cfg(feature = "e2e")]
    fn fetch_app_range(
        &mut self,
        url: &str,
        expected: super::Expected<'_>,
        start: u64,
        end: u64,
    ) -> Result<Vec<u8>> {
        self.enter(self.file_family(url), None)?;
        self.wait_turn(expected.sha256, url, false)?;
        let mut response = self.open_range(url, expected, start, end)?;
        let wanted = usize::try_from(end - start + 1)
            .map_err(|_| Error::field("a range too large", "size"))?;
        let bytes = crate::transport::read_body(&mut response.body, wanted, "app backup")?;
        if bytes.len() != wanted {
            return Err(Error::UnexpectedResponse {
                message: format!("app backup: {} bytes for bytes={start}-{end}", bytes.len()),
                status: Some(response.status),
            });
        }
        Ok(bytes)
    }

    /// Erases one backup.
    ///
    /// # Errors
    ///
    /// `404` when it is gone already, or any other error of the exchange.
    pub fn delete_app_backup(&mut self, backup: &AppBackup) -> Result<()> {
        let path = backup_path(&backup.homebrew, &backup.backup_id)?;
        let query = Self::platform_query(Some(&backup.platform));
        self.admin_delete("app backup", &path, query)
    }

    /// Erases every backup the account has of a homebrew, from every device: on
    /// `platform`, the client's own, or on all when neither is given. No error
    /// when there was none.
    ///
    /// # Errors
    ///
    /// When `homebrew` is not a homebrew's id, or any error of the exchange.
    pub fn delete_app_backups(&mut self, homebrew: &str, platform: Option<&str>) -> Result<()> {
        let path = homebrew_path(homebrew)?;
        self.admin_delete("app backups", &path, Self::platform_query(platform))
    }
}

/// What [`Client::app_backup_reader`] gives: random access to what a backup
/// holds, fetched and opened chunk by chunk. Restore a part only once its
/// digest, read from inside the backup, matches what was read (L-9.5-25).
#[cfg(feature = "e2e")]
pub struct AppBackupReader<'c, T: Transport> {
    client: &'c mut Client<T>,
    url: String,
    sha256: String,
    chunks: crate::e2e::AppBackupChunks,
    opened: std::collections::BTreeMap<u64, Vec<u8>>,
}

#[cfg(feature = "e2e")]
impl<T: Transport> std::fmt::Debug for AppBackupReader<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppBackupReader")
            .field("chunks", &self.chunks)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "e2e")]
impl<T: Transport> AppBackupReader<'_, T> {
    /// The bytes the backup holds.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.chunks.content_size()
    }

    /// `length` bytes from `offset` of what the backup holds, fewer at its end.
    /// Only the chunks not yet opened are asked, those that follow each other
    /// in one `Range`.
    ///
    /// # Errors
    ///
    /// [`Error::RefusedBackup`] when a chunk does not open, and from then on:
    /// restore nothing of the backup (L-9.5-24). Any error of the exchange.
    pub fn read(&mut self, offset: u64, length: usize) -> Result<Vec<u8>> {
        use crate::e2e::{CHUNK, app_chunk_range};

        if self.chunks.is_refused() {
            return Err(Error::RefusedBackup(
                "a chunk of this backup did not open: nothing of it is restored".to_owned(),
            ));
        }
        let end = self.size().min(offset.saturating_add(length as u64));
        if offset >= end {
            return Ok(Vec::new());
        }
        let chunk = CHUNK as u64;
        let (first, last) = (offset / chunk, (end - 1) / chunk);
        let size = self.chunks.size();
        let mut index = first;
        while index <= last {
            if self.opened.contains_key(&index) {
                index += 1;
                continue;
            }
            let mut stop = index;
            while stop < last && !self.opened.contains_key(&(stop + 1)) {
                stop += 1;
            }
            let (begin, _) = app_chunk_range(size, index)?;
            let (_, finish) = app_chunk_range(size, stop)?;
            let expected = super::Expected {
                sha256: &self.sha256,
                size,
            };
            let sealed = self
                .client
                .fetch_app_range(&self.url, expected, begin, finish)?;
            // Every chunk but the file's last is of one length.
            for (n, piece) in (index..=stop).zip(sealed.chunks(CHUNK + crate::e2e::TAG)) {
                let opened = self.chunks.chunk(n, piece)?;
                self.opened.insert(n, opened);
            }
            index = stop + 1;
        }
        let mut out = Vec::new();
        for (n, piece) in self.opened.range(first..=last) {
            let base = n * chunk;
            let from = usize::try_from(offset.saturating_sub(base)).unwrap_or(usize::MAX);
            let to = usize::try_from(end - base).unwrap_or(usize::MAX);
            out.extend_from_slice(piece.get(from..to.min(piece.len())).unwrap_or_default());
        }
        Ok(out)
    }
}
