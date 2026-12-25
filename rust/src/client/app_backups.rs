//! An app's own backups (SPEC.md § 9.5): what a homebrew keeps of its user,
//! encrypted on the device for that homebrew, sent, listed, opened and erased.
//! The scheme is in `e2e` (feature `e2e`), under the functions with `app` in
//! their name.

use super::{AdminList, Call, Client, Error, Result, Transport, document, quote};
use crate::documents::{APP_BACKUP_LEAST, APP_E2E_SCHEME, APP_MAGIC};
use crate::generated::models::{AppBackup, AppBackups};
use crate::vocabulary::{CORE_ID, is_homebrew_id};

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

    /// Sends an app's own backup, which `e2e::encrypt_app` encrypted: this
    /// never takes the content nor the key. After a cut, send the same `sealed`
    /// again, never a new encryption of it: the server answers with the one it
    /// has (L-9.5-9).
    ///
    /// An app asks its user before the first one, naming the server
    /// (L-9.5-12), and puts no token and no key in it (L-9.5-13).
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
        let path = homebrew_path(homebrew)?;
        if platform.is_none() && self.options.platform.is_none() {
            return Err(Error::field(
                "an app's backup needs a platform (SPEC.md § 4.3)",
                "platform",
            ));
        }
        let key_id = key_id_of(sealed)?;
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
        let reply = self.send(&call)?;
        document(&reply.body, "app backup")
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
