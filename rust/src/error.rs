//! The errors of the library.
//!
//! A value or a document the library refuses is a [`Error::Document`]; a
//! certificate whose key it cannot find is a [`Error::Certificate`]. Nothing
//! the library reads from outside ever makes it panic.

use std::fmt;

use crate::problem::ProblemError;

/// What went wrong.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// A value or a document that is not what the specification allows.
    Document {
        /// What is wrong with it.
        message: String,
        /// Where, as the name of the field (empty when it is the value itself).
        field: String,
    },
    /// A certificate whose key could not be found.
    Certificate(String),
    /// A server's error answer (SPEC.md § 12).
    Problem(Box<ProblemError>),
    /// A document of a newer `schema` than this library reads: by SPEC.md § 3.2
    /// it is absent (the feature is unavailable), not an error of the server.
    NewerSchema {
        /// What was read.
        what: String,
        /// Its `schema`.
        schema: i64,
    },
    /// A download that is not what its document says (its SHA-256 or its size,
    /// or a `Repr-Digest` that contradicts the document): nothing of it may be installed.
    Integrity(String),
    /// An encrypted backup a reader must refuse (SPEC.md § 9.4, L-9.4-1): of
    /// another key, a header or a chunk that does not open, a last chunk not
    /// marked last, or bytes after it. Restore nothing of it.
    RefusedBackup(String),
    /// The connection failed, or the server's certificate was refused.
    Transport(String),
    /// The application gave up a wait a server asked for
    /// ([`PaceWatch::pause`](crate::client::PaceWatch::pause)): what arrived is
    /// kept for the next try.
    Stopped(String),
    /// Reading or writing a stream failed (a file, a pipe): not the protocol's fault.
    Io(String),
    /// The server's key is not the one pinned at pairing (SPEC.md § 5.3): an
    /// alarm, not an error to retry.
    PinMismatch {
        /// The key seen (SHA-256, hex).
        seen: String,
        /// The key pinned (SHA-256, hex).
        pinned: String,
    },
    /// Plain HTTP to an address that is not a loopback one (SPEC.md § 2).
    InsecureTransport(String),
    /// An app whose `min_system` (SPEC.md § 6.1) is above the device's system
    /// version, and that was not downloaded: its version is exact (the package
    /// states it) and nothing said to go on, or the user stopped it (L-6.1-9).
    /// The text says both versions.
    SystemTooOld(String),
    /// An answer the protocol does not allow here: a redirect, an unexpected
    /// status or content type.
    UnexpectedResponse {
        /// What was wrong.
        message: String,
        /// The status, when there was one.
        status: Option<u16>,
    },
    /// Sync without its user's consent (SPEC.md § 20.1): nothing of it is read
    /// or written, and the application asks first. Agreeing to one collection
    /// does not cover another (L-20.1-2).
    ConsentRequired(String),
    /// No code was asked for, and nothing was sent (L-5.10-70, L-5.10-71): the
    /// server requires choices that its user did not agree to
    /// ([`Why::Refused`](crate::asks::Why::Refused): ask them first,
    /// [`pairing_plan`](crate::asks::pairing_plan)), or one that this version
    /// does not know ([`Why::Older`](crate::asks::Why::Older): say that the app
    /// is older than what this server asks). Services likewise (L-5.12-7,
    /// L-5.12-13: [`services_plan`](crate::asks::services_plan)).
    NotAgreed {
        /// Which of the two.
        why: crate::asks::Why,
    },
    /// The generation a client kept is no longer the server's (SPEC.md § 20.3,
    /// L-20.3-2): the user's sync data was deleted. The client dropped its copy
    /// of the state and turned sync off: ask the user again before it syncs.
    GenerationChanged {
        /// The generation kept.
        kept: String,
        /// The server's now.
        now: String,
    },
}

impl Error {
    /// A document error without a field.
    #[must_use]
    pub fn document(message: impl Into<String>) -> Self {
        Self::Document {
            message: message.into(),
            field: String::new(),
        }
    }

    /// A document error at a field.
    #[must_use]
    pub fn field(message: impl Into<String>, field: impl Into<String>) -> Self {
        Self::Document {
            message: message.into(),
            field: field.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Document { message, field } if field.is_empty() => f.write_str(message),
            Self::Document { message, field } => write!(f, "{field}: {message}"),
            Self::Certificate(message) => write!(f, "certificate: {message}"),
            Self::Problem(problem) => problem.fmt(f),
            Self::NewerSchema { what, schema } => {
                write!(
                    f,
                    "{what}: schema {schema}, newer than this library reads: treated as absent"
                )
            }
            Self::Integrity(message) => write!(f, "integrity: {message}"),
            Self::RefusedBackup(message) => write!(f, "refused backup: {message}"),
            Self::Io(message) => write!(f, "io: {message}"),
            Self::Transport(message) => write!(f, "transport: {message}"),
            Self::PinMismatch { seen, pinned } => write!(
                f,
                "the server's key changed: {}, pinned {}",
                crate::spki::short(seen).unwrap_or_default(),
                crate::spki::short(pinned).unwrap_or_default()
            ),
            Self::InsecureTransport(message) => write!(f, "insecure transport: {message}"),
            Self::SystemTooOld(says) => f.write_str(says),
            Self::Stopped(message) | Self::UnexpectedResponse { message, .. } => {
                f.write_str(message)
            }
            Self::ConsentRequired(message) => {
                write!(f, "sync without the user's consent: {message}")
            }
            Self::NotAgreed {
                why: crate::asks::Why::Older,
            } => f.write_str(
                "this server requires a choice that this version does not know: update the app",
            ),
            Self::NotAgreed { .. } => f.write_str(
                "this server requires choices that its user has not agreed to: ask before pairing",
            ),
            Self::GenerationChanged { kept, now } => write!(
                f,
                "the sync data was deleted on the server (generation {kept} is now {now}): \
                 sync is off until asked again"
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<ProblemError> for Error {
    fn from(problem: ProblemError) -> Self {
        Self::Problem(Box::new(problem))
    }
}

/// The result type of the library.
pub type Result<T> = std::result::Result<T, Error>;
