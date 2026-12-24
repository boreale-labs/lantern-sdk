//! What a server says of the files it sends slower than it could (SPEC.md
//! § 6.7): what [`Options::pace`](super::Options::pace) calls.

use std::net::IpAddr;
use std::sync::Arc;

use crate::transfers::{PACE_HEADER, Pace};

use super::auth::Caller;
use super::library::File;
use super::problem::Problem;
use super::{Reply, Request, Server};

/// Who is about to get which file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PaceQuery {
    /// The file's SHA-256, lower-case hex.
    pub sha256: String,
    /// Its size.
    pub size: u64,
    /// The caller's network address, as the server sees it; `None` when the
    /// listener does not know it.
    pub address: Option<IpAddr>,
    /// The caller's account; `None` for an anonymous one.
    pub account: Option<String>,
}

/// Says what slows the file a caller is about to get, `None` for nothing: what
/// is true at this time, and nothing in place of a guess (L-6.7-2). Whose limit
/// it is is told only to a caller with a token (L-6.7-3).
///
/// It says, and slows nothing: holding the bytes back is the application's,
/// around the answer's body. One that would rather have the client come back
/// later answers with an error, `Problem::new(429, "slow_down", …)` with a
/// `Retry-After` in its `headers`: a client waits, and does not count it as a
/// failure (Annex B.2). Slowing the bytes and keeping some coming is better
/// (L-6.7-5).
pub type Pacer = Arc<dyn Fn(&PaceQuery) -> Result<Option<Pace>, Problem> + Send + Sync>;

impl Server {
    /// Says of a file's answer what slows it. A pace that cannot be told is
    /// told to `on_error`, and the file goes without.
    pub(super) fn paced(
        &self,
        request: &Request,
        caller: &Caller,
        file: &File,
        mut reply: Reply,
    ) -> Result<Reply, Problem> {
        let Some(pacer) = &self.pace else {
            return Ok(reply);
        };
        let query = PaceQuery {
            sha256: file.sha256.clone(),
            size: file.size,
            address: self.address_of(request).remote,
            account: caller.name.clone(),
        };
        let Some(mut pace) = pacer(&query)? else {
            return Ok(reply);
        };
        if query.account.is_none() {
            pace = pace.told_to_anyone();
        }
        match pace.header() {
            Ok(value) => reply.headers.set(PACE_HEADER, value),
            Err(error) => {
                self.failed(request, &format!("a file's pace: {error}"));
            }
        }
        Ok(reply)
    }
}
