//! The mirrors a server names in a grant's answer (SPEC.md § 19.7): what
//! [`PeersOptions::sources`](super::PeersOptions::sources) is asked, and what is
//! checked of its answer before a client sees it.
//!
//! The server goes on serving every file itself (L-19.7-3): `sources` is a hint.

use std::net::IpAddr;
use std::sync::Arc;

use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;

use super::{Request, Server};
use crate::generated::models::GrantSource;
use crate::peers::is_private_address;
use crate::sources::{SOURCES_LIMIT, usable_sources};

/// Who asks for which file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SourceQuery {
    /// The file's SHA-256, in lower-case hex.
    pub sha256: String,
    /// Its size in bytes.
    pub size: u64,
    /// The caller's platform, when it named one.
    pub platform: Option<String>,
    /// The caller's network address, as the server sees it
    /// ([`Request::remote`], or what a trusted proxy says of it).
    pub address: Option<IpAddr>,
    /// The name of the caller's account; `None` without a token.
    pub account: Option<String>,
}

impl SourceQuery {
    /// The file of that SHA-256 and size, asked by nobody in particular.
    #[must_use]
    pub fn new(sha256: impl Into<String>, size: u64) -> Self {
        Self {
            sha256: sha256.into(),
            size,
            platform: None,
            address: None,
            account: None,
        }
    }
}

/// Names the mirrors that hold a file, in the order to try them, those the
/// server checked and no other (L-19.7-2). It is called for each grant, so it
/// answers from what it already knows. An error is told to
/// [`Options::on_error`](super::Options::on_error), and the grant goes without
/// any.
pub type SourceNamer = Arc<dyn Fn(&SourceQuery) -> Result<Vec<GrantSource>, String> + Send + Sync>;

/// Mirrors that would do as well for this caller, the least busy first and
/// those as busy in an order that differs from one caller, and one file, to the
/// next (L-19.7-19): a thousand devices that ask at once do not all go to the
/// same one, and a device that asks again goes back to its own.
#[must_use]
pub fn spread(mut sources: Vec<GrantSource>, query: &SourceQuery) -> Vec<GrantSource> {
    let address = query.address.map(|a| a.to_string()).unwrap_or_default();
    sources.sort_by_cached_key(|source| {
        let busy = match source.load.as_deref() {
            Some("low") => 0,
            Some("high") => 2,
            _ => 1,
        };
        let mixed = format!("{address}\n{}\n{}", query.sha256, source.url);
        (busy, <[u8; 32]>::from(Sha256::digest(mixed.as_bytes())))
    });
    sources
}

impl Server {
    /// The `sources` of a grant's answer: those the application names that a
    /// client may use (L-19.7-1), a private address for a caller of a private
    /// network alone (L-19.7-4), 8 at most; `None` for none.
    pub(super) fn sources_of(
        &self,
        request: &Request,
        namer: &SourceNamer,
        query: &SourceQuery,
    ) -> Option<Vec<GrantSource>> {
        let tell = |message: &str| {
            // The grant goes on without it: only the application is told.
            let _ = self.failed(request, message);
        };
        let given = match namer(query) {
            Ok(given) => given,
            Err(e) => {
                tell(&format!("the sources of a grant could not be named: {e}"));
                return None;
            }
        };
        let near = query
            .address
            .is_some_and(|a| is_private_address(&a.to_string()));
        let mut sources = Vec::new();
        for source in given {
            let url = source.url.clone();
            let found = serde_json::to_value(source)
                .map(|value| usable_sources(&Value::Array(vec![value])))
                .unwrap_or_default();
            if found.is_empty() {
                tell(&format!(
                    "a mirror whose address or spki is not one is not named: {url}"
                ));
            }
            let private = Url::parse(&url)
                .ok()
                .and_then(|u| u.host_str().map(is_private_address))
                .unwrap_or(false);
            if near || !private {
                sources.extend(found);
            }
        }
        sources.truncate(SOURCES_LIMIT);
        (!sources.is_empty()).then_some(sources)
    }
}
