//! A library served over Lantern (SPEC.md): a [`Server`] that answers a
//! [`Request`] with a [`Reply`], over a [`Library`] the application implements.
//!
//! The server does no input or output of its own: whatever listens (the
//! [`axum_adapter`], or a few lines over any HTTP server) hands it requests.
//! It draws no random bytes and reads no clock but the ones it is given
//! ([`Options`]), and starts no thread.
//!
//! ```
//! use std::sync::Arc;
//! use lantern_protocol::client::Entropy;
//! use lantern_protocol::server::{MemoryLibrary, Options, Request, Server};
//! use lantern_protocol::transport::Headers;
//!
//! struct Fixed;
//! impl Entropy for Fixed {
//!     fn fill(&self, buffer: &mut [u8]) {
//!         buffer.fill(4);
//!     }
//! }
//!
//! let options = Options::new("3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f", "Living room shelf", &Fixed);
//! let library = MemoryLibrary::new(&options.base, Arc::new(Fixed));
//! let server = Server::new(Arc::new(library), options)?;
//! let reply = server.handle(&Request {
//!     method: "GET".into(),
//!     path: "/.well-known/lantern".into(),
//!     query: String::new(),
//!     headers: Headers::new(),
//!     body: Vec::new(),
//!     secure: true,
//!     remote: None,
//! });
//! assert_eq!(reply.status, 200);
//! # Ok::<(), lantern_protocol::Error>(())
//! ```
//!
//! This version serves the family `library` (the handshake, the platforms, the
//! apps, what a device is missing, and the files with ranges and their
//! digest), the other families that read it, saves, the apps' own backups, requests, the
//! administration, events, the grants of `peers`, `sync` and telemetry, and the way to a token. Given no [`Auth`], it serves the library
//! anonymously, the scope `library` for everyone, and refuses a request that
//! carries a token with 401, as SPEC.md § 4.2 says of a token the server does
//! not know. Given an [`Auth`] (accounts and tokens the application keeps), it
//! pairs devices (SPEC.md § 5.2), takes tokens bound to a device key and checks
//! the signature of each request they carry (§ 5.4), and answers an anonymous
//! call as the library is public or private. TLS is the application's
//! (SPEC.md § 2): the server does not check that a plain request comes from a
//! loopback address, whatever listens does.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use crate::client::Entropy;
use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::generated::models::{
    Account, App, AppsPage, Handshake, HandshakeAuth, Limits, MissingRequest, Software,
};
use crate::homebrew::caseless_key;
use crate::limits::{NAME, PAGE_ITEMS, clip, load_json_but};
use crate::missing::missing;
use crate::telemetry::RANKINGS;
use crate::transfers::PACE_HEADER;
use crate::transport::Headers;
use crate::variants::{FORMAT_WORD, REQUIRES_TOKEN, WORDS_MAX};
use crate::vocabulary::{AppBackupPartsAsk, CORE_ID, FAMILIES, WORD, is_platform};

mod about;
mod account;
mod activity;
mod admin;
mod app_backups;
mod asks;
mod auth;
#[cfg(feature = "axum")]
pub mod axum_adapter;
mod caps;
mod change_log;
mod coding_cache;
mod cors;
mod deltas;
mod discovery;
mod event_store;
mod events;
mod families;
mod file_app_backups;
mod file_saves;
mod files;
mod folder;
mod groups;
mod holder;
mod library;
mod line;
mod maintenance;
pub mod mdns;
mod message_parts;
mod messages;
mod offline;
mod pace;
mod paging;
mod pairing;
mod peers;
mod problem;
mod proxies;
pub mod rankings;
mod requests;
mod respond;
mod saves;
mod sources;
#[cfg(feature = "sqlite")]
mod sqlite;
#[cfg(feature = "sqlite")]
mod sqlite_accounts;
#[cfg(feature = "sqlite")]
mod sqlite_events;
#[cfg(feature = "sqlite")]
mod sqlite_groups;
#[cfg(feature = "sqlite")]
mod sqlite_offline;
#[cfg(feature = "sqlite")]
mod sqlite_requests;
#[cfg(feature = "sqlite")]
mod sqlite_sync;
pub mod static_export;
mod sync;
mod telemetry;
mod time;
mod underway;

pub use about::{ServerAbout, Text};
pub use activity::{
    ACTIVITY_DAYS_LIMIT, ACTIVITY_LIMIT, ActivityStore, MemoryActivity, StoredActivity,
};
pub use admin::{AccountAdmin, AdminError, Invitation};
pub use app_backups::{
    AppBackupLimits, AppBackupStore, AppBackupsMode, MemoryAppBackups, StoredAppBackup,
};
pub use asks::{GRACE, ServiceLevel, ServiceLevels, chosen, held, lacking, meets};
pub use auth::{
    AccountInfo, Accounts, Approver, Auth, Hold, MemoryAccounts, MemoryTokens, StoreError,
    Suspension, TokenRecord, Tokens, token_hash,
};
pub use change_log::{ChangeKind, ChangeLog, LoggedChange, MemoryJournal};
pub use discovery::Discovery;
pub use event_store::{EventStore, MemoryEvents, StoredEvent};
pub use events::{ChangeListener, EventOptions, LibraryChange};
pub use file_app_backups::FileAppBackups;
pub use file_saves::FileSaves;
pub use groups::{GroupStore, MemoryGroups, StoredGroupDocument};
pub use holder::{Holder, HolderAsk, HolderError, HolderOptions, HolderSave, HolderState, Why};
pub use library::{
    CheatDraft, File, Journal, Library, MemoryLibrary, Source, file_path, media_path,
};
pub use line::{FileLine, LineCaller, LineFile};
pub use maintenance::{Maintenance, MaintenanceListener, PlannedMaintenance};
pub use message_parts::MessageParts;
pub use messages::{
    MemoryMessages, MessageLimits, MessageStore, NoSuchImage, Recipient, StoredImage,
    StoredMessage, Subject, Target,
};
pub use offline::{
    MemoryOffline, OfflineAway, OfflineMirrorNamer, OfflineOptions, OfflineQuery, OfflineSettings,
    OfflineState, OfflineStore, OfflineWork, StoredCard, StoredPermit,
};
pub use pace::{PaceQuery, Pacer};
pub use pairing::PendingPairing;
pub use peers::{GRANT_LIFETIME, PeersOptions};
pub use problem::{LibraryError, PROBLEM_LANGUAGE, PairingEnd, Problem, SaidMaintenance};
pub use proxies::{CallerAddress, TrustedProxies};
pub use rankings::Rankings;
pub use requests::{MemoryRequests, RequestStore, StoredRequest};
pub use saves::{MemorySaves, SAVE_SCHEME, SaveLimits, SaveOptions, SaveStore, UploadSession};
pub use sources::{SourceNamer, SourceQuery, spread};
#[cfg(feature = "sqlite")]
pub use sqlite::{SqliteActivity, SqliteMessages, SqliteTelemetry, StoreSchemaError};
#[cfg(feature = "sqlite")]
pub use sqlite_accounts::SqliteAccounts;
#[cfg(feature = "sqlite")]
pub use sqlite_events::{SqliteEvents, SqliteJournal};
#[cfg(feature = "sqlite")]
pub use sqlite_groups::SqliteGroups;
#[cfg(feature = "sqlite")]
pub use sqlite_offline::SqliteOffline;
#[cfg(feature = "sqlite")]
pub use sqlite_requests::SqliteRequests;
#[cfg(feature = "sqlite")]
pub use sqlite_sync::SqliteSync;
pub use sync::{
    MemorySync, SYNC_ITEMS, SYNC_ITEMS_LIMIT, SyncError, SyncOverview, SyncRead, SyncStore,
    SyncWriteRequest,
};
pub use telemetry::{
    MemoryTelemetry, StoredTelemetry, TELEMETRY_MOST, TelemetryChange, TelemetryHistory,
    TelemetryKey, TelemetryRecords, TelemetrySettings, TelemetryStore,
};

use auth::{Caller, Gate};
use events::Hub;
use paging::{Cursors, Key, Sealer, Since, SortKey, page_size, scope};
use respond::{json_reply, platform_of, problem_reply, query};

/// A request body above this many bytes is a 413 here, well within SPEC.md
/// § 13's 32 MiB: room for a cheat set of 1 MiB written as JSON, escapes included.
pub const BODY_LIMIT: usize = 3 << 20;

/// The most a document other than a cheat set may be here.
const DOCUMENT_LIMIT: usize = 1 << 20;

/// The path of the handshake at the root of an origin (SPEC.md § 4.2).
pub const WELL_KNOWN: &str = "/.well-known/lantern";

const HSTS_MIN: u32 = 15_552_000;

/// What is told of a failure in the server: the request, and what failed.
pub type ErrorHook = Arc<dyn Fn(&Request, &str) + Send + Sync>;

/// A request, as whatever listens gives it to the server.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    /// `GET`, `POST`…
    pub method: String,
    /// The path as it came, percent-encoded, without the query.
    pub path: String,
    /// The query as it came, without the `?`.
    pub query: String,
    /// The headers.
    pub headers: Headers,
    /// The body. A body above [`BODY_LIMIT`] may be given as [`BODY_LIMIT`] + 1
    /// bytes: the server answers 413 without reading it.
    pub body: Vec<u8>,
    /// Whether the request came over TLS: an answer then carries `Strict-Transport-Security`.
    pub secure: bool,
    /// The address the connection came from, when the listener knows it: the key
    /// of the limits on pairing (SPEC.md § 5.2) and on remembered signatures
    /// (§ 5.4), unless it is a proxy's ([`Options::trusted_proxies`]). `None`
    /// puts every caller in one for pairing.
    pub remote: Option<IpAddr>,
}

impl std::fmt::Debug for Request {
    /// Without credentials in the headers, and the body as its length.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("query", &self.query)
            .field("headers", &self.headers)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("secure", &self.secure)
            .field("remote", &self.remote)
            .finish()
    }
}

impl Request {
    /// A request of no one, for what the server tells [`Options::on_error`] of a failure outside a request.
    pub(crate) fn internal() -> Self {
        Self {
            method: String::new(),
            path: String::new(),
            query: String::new(),
            headers: Headers::new(),
            body: Vec::new(),
            secure: false,
            remote: None,
        }
    }
}

/// The body of a [`Reply`].
pub enum Body {
    /// No body.
    Empty,
    /// A body in memory.
    Bytes(Vec<u8>),
    /// A body that is not over until the reader says so, and that may wait for its
    /// bytes: a stream of events (SPEC.md § 18.1). It has no length; whatever sends it
    /// reads it on a thread that may wait (the `axum_adapter` waits without one). When the caller is gone, it calls `close` (and
    /// drops the reader once it can): the stream frees what it held, such as its slot of
    /// [`EventOptions::streams`], and its reader ends.
    Stream {
        /// The bytes, as they come.
        reader: Box<dyn Read + Send>,
        /// Told that nobody reads any more; callable more than once.
        close: Arc<dyn Fn() + Send + Sync>,
    },
    /// A body read as it is sent: a file, or a range of one.
    Reader {
        /// The bytes.
        reader: Box<dyn Read + Send>,
        /// How many there are (the answer's `Content-Length`).
        length: u64,
    },
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("Empty"),
            Self::Bytes(bytes) => write!(f, "Bytes({} bytes)", bytes.len()),
            Self::Stream { .. } => f.write_str("Stream"),
            Self::Reader { length, .. } => write!(f, "Reader({length} bytes)"),
        }
    }
}

/// An answer: its status and headers, and its body.
#[derive(Debug)]
pub struct Reply {
    /// The status.
    pub status: u16,
    /// The headers.
    pub headers: Headers,
    /// The body.
    pub body: Body,
}

impl Reply {
    /// The body whole, read to the end (for tests and small answers).
    ///
    /// # Errors
    ///
    /// When a reader fails.
    pub fn into_bytes(self) -> std::io::Result<Vec<u8>> {
        match self.body {
            Body::Empty => Ok(Vec::new()),
            Body::Bytes(bytes) => Ok(bytes),
            Body::Stream { mut reader, .. } | Body::Reader { mut reader, .. } => {
                let mut out = Vec::new();
                reader.read_to_end(&mut out)?;
                Ok(out)
            }
        }
    }
}

/// What a [`Server`] is made with.
#[derive(Clone)]
#[non_exhaustive]
#[allow(clippy::struct_excessive_bools)] // independent switches, each its own
pub struct Options {
    /// The server's `uid`, a random UUID of version 4 or 7 that never changes (SPEC.md § 4.2).
    pub uid: String,
    /// The server's name.
    pub name: String,
    /// The path every route lives under (`/api/lantern` by default).
    pub base: String,
    /// The application's name, as the handshake says it; empty is left out.
    pub software_name: String,
    /// Its version; empty is left out.
    pub software_version: String,
    /// A message for people (SPEC.md § 4.2), one in `language` or one for each
    /// language; empty is none.
    pub motd: Text,
    /// The language of the texts that name none (`en` by default).
    pub language: String,
    /// What the server says of itself (SPEC.md § 4.2): who runs it, a text, an icon, its
    /// website, the page of the accounts. Everyone reads it, with or without a token.
    pub about: Option<ServerAbout>,
    /// The most items on a page, 1 to 1000 (500 by default).
    pub page_limit: usize,
    /// What a request without `page_size` gets (100 by default).
    pub default_page_size: usize,
    /// The secret that seals cursors; the random bytes of [`Options::new`] by
    /// default, so a cursor given before a restart is then refused as one the
    /// server never gave, like the ids of the events and the `since` of the changes. Keep one
    /// for those that survive restarts, with the stores that do ([`EventOptions::store`]).
    pub secret: Vec<u8>,
    /// How long a cursor is good (one hour by default).
    pub cursor_lifetime: Duration,
    /// Fixes the handshake's list of platforms; by default, those of the library's apps.
    pub platforms: Option<Vec<String>>,
    /// The origins whose pages may read the server (`https://app.example.org`),
    /// or `*`; none until named (SPEC.md § 2.5).
    pub cors_origins: Vec<String>,
    /// Sends `Strict-Transport-Security` on every answer, over TLS or not (behind
    /// a proxy that ends it); an answer over TLS always carries it.
    pub hsts: bool,
    /// Its `max-age` in seconds (31536000 by default, six months at least).
    pub hsts_max_age: u32,
    /// The networks of the reverse proxies in front of the server
    /// (`10.0.0.0/8`): the limits by address then count a client by its
    /// `X-Forwarded-For` address, as far as these proxies vouch for it
    /// ([`TrustedProxies`]). None by default.
    pub trusted_proxies: Vec<String>,
    /// Says what slows the files of the library, in `Lantern-Pace` (SPEC.md
    /// § 6.7, [`Pacer`]); `None`, the default, says nothing.
    pub pace: Option<Pacer>,
    /// Told of what fails in the server (a library's error), before it answers 500.
    pub on_error: Option<ErrorHook>,
    /// How the server knows who calls and pairs devices (SPEC.md § 5); `None`,
    /// the default, serves the library to everyone and takes no token.
    pub auth: Option<Auth>,
    /// Save backups served (SPEC.md § 9): where they are kept and the limits;
    /// `None`, the default, serves none. They need [`Options::auth`].
    pub saves: Option<SaveOptions>,
    /// Where the apps' own backups are kept (SPEC.md § 9.5), encrypted on the device under a
    /// key the server never has, with the scope `app_backups`; `None`, the default, keeps
    /// none. They need [`Options::auth`]; [`MemoryAppBackups`] keeps them in memory.
    pub app_backups: Option<Arc<dyn AppBackupStore>>,
    /// What the owner says of the apps' own backups: [`AppBackupsMode::Off`], the default,
    /// until they turn them on (L-9.5-1). [`Server::set_app_backups_mode`] changes it while
    /// the server runs.
    pub app_backups_mode: AppBackupsMode,
    /// How the server asks what each app's backup holds (`limits.app_backup_parts`,
    /// SPEC.md § 9.5); `None`, the default, takes none of it, and erases at start what
    /// the store kept. [`Server::set_app_backup_parts`] changes it while the server runs.
    pub app_backup_parts: Option<AppBackupPartsAsk>,
    /// The limits of the apps' own backups.
    pub app_backup_limits: AppBackupLimits,
    /// Whether new saves are taken (`true`, the default). Closed, those kept are listed,
    /// given and erased, and the handshake says `limits.saves_new` (SPEC.md § 9.1).
    /// [`Server::set_saves_new`] changes it while the server runs.
    pub saves_new: bool,
    /// Where what one account's devices tell each other is kept (SPEC.md § 28), sealed
    /// under a key the server never has, with the scope `groups` and a token bound to a
    /// device key; offered only with `encrypted_saves`. `None`, the default, keeps none.
    /// It needs [`Options::auth`]; [`MemoryGroups`] keeps it in memory.
    pub groups: Option<Arc<dyn GroupStore>>,
    /// The owner's switch of that family (`true`, the default); off, what the store kept
    /// is erased. [`Server::set_groups_on`] changes it while the server runs.
    pub groups_on: bool,
    /// Whether a device that keeps nothing in a group yet is taken (`true`, the default);
    /// closed, the handshake says `limits.groups_new`. [`Server::set_groups_new`] changes
    /// it while the server runs.
    pub groups_new: bool,
    /// What the owner requires or proposes of `app_backups`, `saves` and `groups` (SPEC.md § 5.12),
    /// said in the handshake's `asks`; a required one is agreed to at pairing. Each is
    /// optional by default, and one without its store stays so.
    /// [`Server::set_service_levels`] changes them while the server runs.
    pub service_levels: ServiceLevels,
    /// Where the requests for games are kept (SPEC.md § 11); `None`, the
    /// default, serves none. They need [`Options::auth`].
    pub requests: Option<Arc<dyn RequestStore>>,
    /// Events (SPEC.md § 18): what changed, pushed on a stream at `<base>/v1/events` and
    /// read by long polling at `changes?wait=`; `None`, the default, serves none. The server
    /// keeps them in memory: [`Server::library_changed`] tells it of changes a library does
    /// not tell by itself ([`Library::on_change`]), [`Server::shutdown`] ends the streams.
    pub events: Option<EventOptions>,
    /// Mirrors and peers (SPEC.md § 19): the grant key, which the handshake's `peers` names,
    /// and how long a grant is good; `None`, the default, gives no grant. The library
    /// names its mirrors itself, in its apps' and packages' `mirrors`.
    pub peers: Option<PeersOptions>,
    /// Where the sync data of the accounts is kept (SPEC.md § 20): the collections `wishes` and
    /// `installed`, with the scopes `sync.read` and `sync.write`; `None`, the default,
    /// serves none. It needs [`Options::auth`]; [`MemorySync`] keeps it in memory.
    pub sync: Option<Arc<dyn SyncStore>>,
    /// Where what the accounts' devices did is kept (SPEC.md § 5.8), for each account to read
    /// and erase; `None`, the default, keeps nothing, and the list is empty. It needs
    /// [`Options::auth`]; [`MemoryActivity`] keeps it in memory.
    pub activity: Option<Arc<dyn ActivityStore>>,
    /// How many days the activity is kept, 0 to 90 (30 by default); 0 keeps none.
    pub activity_days: u32,
    /// Where the messages between the accounts and the administrators are kept (SPEC.md
    /// § 5.9): the scope `messages`, and the scope `admin` on the other side; `None`, the
    /// default, serves none. They need [`Options::auth`]; [`MemoryMessages`] keeps them in
    /// memory, and [`Server::write_message`] writes from the application's own pages.
    pub messages: Option<Arc<dyn MessageStore>>,
    /// The limits of the messages.
    pub message_limits: MessageLimits,
    /// What the administrators' messages may hold beyond a text (SPEC.md § 5.9):
    /// levels, displays, blocks, an image, buttons, who saw them.
    /// [`MessageParts::none`], the default, takes a text alone;
    /// [`MessageParts::default`] is everything. [`Server::set_message_parts`]
    /// changes it while the server runs.
    pub message_parts: MessageParts,
    /// Where what the accounts' consoles say of themselves is kept, once their user
    /// agreed (SPEC.md § 5.10), which this server reads: the scope `account`; `None`, the
    /// default, serves none. It needs [`Options::auth`]; [`MemoryTelemetry`] keeps it in
    /// memory. What a device that has no token left sent is erased: a [`Tokens::list`] that
    /// answers nothing when its store fails erases everyone's.
    pub telemetry: Option<Arc<dyn TelemetryStore>>,
    /// The sections of telemetry the server wants, every use it makes of them, none by
    /// default (telemetry is then off), its size and how long it is kept.
    /// [`TelemetryRecords::set_settings`] changes them while the server runs.
    pub telemetry_settings: TelemetrySettings,
    /// What the rankings are called (SPEC.md § 6.5), by kind, one of
    /// [`RANKINGS`]: each a text or one by language, which says
    /// neither who nor how many. In English for those it does not name.
    pub ranking_titles: BTreeMap<String, Text>,
    /// What the server's owner plans, starts and ends (SPEC.md § 4.4),
    /// [`Server::maintenance`] in any case. While it lasts, the handshake says
    /// so, the routes it closes answer 503 `maintenance`, and the files begun
    /// go on for a while; every stream hears when it begins, changes and ends.
    /// A host that adds routes of its own asks [`Server::check_open`] first.
    pub maintenance: Option<Arc<Maintenance>>,
    /// The application's line for the files of the library, which offers `queue`
    /// (SPEC.md § 25): asked before the bytes of an app or of a homebrew are sent,
    /// it says who waits. [`Server::turn_came`] tells a device that its turn has
    /// come, and [`Server::set_queue`] changes the line while the server runs.
    /// `None`, the default, sends the files as they are asked.
    pub queue: Option<Arc<dyn FileLine>>,
    /// What the server signs for when it is away, which offers `offline` (SPEC.md § 27)
    /// to the devices whose token a key binds: permits, with which a client goes on with a
    /// mirror or a console nearby. They need [`Options::auth`] and [`Options::peers`],
    /// whose grant key signs them. [`Server::set_offline`] changes their settings while the
    /// server runs; `None`, the default, signs none.
    pub offline: Option<OfflineOptions>,
    /// The clock, in Unix seconds, for the cursors, the signatures and the
    /// pairings; the system's by default.
    pub clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl Options {
    /// Options with the given `uid` and `name`, the random bytes of `entropy`
    /// for the cursors' secret, and the defaults for the rest.
    #[must_use]
    pub fn new(uid: &str, name: &str, entropy: &dyn Entropy) -> Self {
        let mut secret = vec![0u8; 32];
        entropy.fill(&mut secret);
        Self {
            uid: uid.to_owned(),
            name: name.to_owned(),
            base: "/api/lantern".to_owned(),
            software_name: String::new(),
            software_version: String::new(),
            motd: Text::default(),
            language: "en".to_owned(),
            about: None,
            page_limit: 500,
            default_page_size: 100,
            secret,
            cursor_lifetime: Duration::from_secs(3600),
            platforms: None,
            cors_origins: Vec::new(),
            hsts: false,
            hsts_max_age: 31_536_000,
            trusted_proxies: Vec::new(),
            pace: None,
            on_error: None,
            auth: None,
            saves: None,
            app_backups: None,
            app_backups_mode: AppBackupsMode::Off,
            app_backup_parts: None,
            app_backup_limits: AppBackupLimits::default(),
            saves_new: true,
            groups: None,
            groups_on: true,
            groups_new: true,
            service_levels: ServiceLevels::default(),
            requests: None,
            events: None,
            peers: None,
            sync: None,
            activity: None,
            activity_days: 30,
            messages: None,
            message_limits: MessageLimits::default(),
            message_parts: MessageParts::none(),
            telemetry: None,
            telemetry_settings: TelemetrySettings::default(),
            ranking_titles: BTreeMap::new(),
            maintenance: None,
            queue: None,
            offline: None,
            clock: Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
            }),
        }
    }
}

/// A random UUID of version 4 or 7 in lower case (SPEC.md § 4.2), never one from a hardware address.
pub(crate) fn valid_uid(uid: &str) -> bool {
    let bytes = uid.as_bytes();
    crate::uid::is_uuid(uid)
        && !uid.bytes().any(|b| b.is_ascii_uppercase())
        && matches!(bytes.get(14), Some(b'4' | b'7'))
        && matches!(bytes.get(19), Some(b'8' | b'9' | b'a' | b'b'))
}

/// The server: an answer for each [`Request`].
pub struct Server {
    lib: Arc<dyn Library>,
    uid: String,
    name: String,
    pub(crate) base: String,
    software: Option<(String, Option<String>)>,
    motd: Text,
    language: String,
    about: Option<about::Presented>,
    activity: activity::Activity,
    messages: Option<messages::Mailbox>,
    telemetry: Option<telemetry::Records>,
    ranking_titles: BTreeMap<String, Text>,
    limit: usize,
    size: usize,
    fixed: Option<Vec<String>>,
    cursors: Cursors,
    since: Since,
    cheats_lock: std::sync::Mutex<()>,
    pub(crate) origins: HashSet<String>,
    pub(crate) hsts: bool,
    pub(crate) hsts_age: u32,
    proxies: TrustedProxies,
    pace: Option<Pacer>,
    on_error: Option<ErrorHook>,
    pub(crate) gate: Option<Gate>,
    saves: Option<SaveOptions>,
    saves_new: AtomicBool,
    groups: Option<groups::Groups>,
    service_levels: Mutex<ServiceLevels>,
    saves_lock: std::sync::Mutex<()>,
    app_backups: Option<app_backups::Kept>,
    requests: Option<requests::Requests>,
    events: Option<Arc<Hub>>,
    peers: Option<PeersOptions>,
    sync: Option<Arc<dyn SyncStore>>,
    underway: underway::Underway,
    maintenance: Arc<Maintenance>,
    permits: Option<offline::Permits>,
    queue: std::sync::RwLock<Option<Arc<dyn FileLine>>>,
    pub(crate) clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl Server {
    /// A server over `library`.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] when an option is not what SPEC.md allows: a `uid`
    /// that is not a random UUID, a `base` that is not a path, a page limit
    /// beyond 1000, a platform or an origin that is not one.
    #[allow(clippy::too_many_lines)]
    pub fn new(library: Arc<dyn Library>, options: Options) -> Result<Self> {
        if !valid_uid(&options.uid) {
            return Err(Error::field(
                "a random UUID of version 4 or 7 in lower case (SPEC.md § 4.2), never one from a hardware address",
                "uid",
            ));
        }
        if options.name.is_empty() {
            return Err(Error::field("a server needs a name", "name"));
        }
        if !options.base.starts_with('/') || options.base.ends_with('/') {
            return Err(Error::field("a path such as /api/lantern", "base"));
        }
        if options.page_limit < 1 || options.page_limit > PAGE_ITEMS {
            return Err(Error::field(
                format!("1 to {PAGE_ITEMS} (SPEC.md § 13)"),
                "page_limit",
            ));
        }
        if options.default_page_size < 1 {
            return Err(Error::field("a positive integer", "default_page_size"));
        }
        if options.hsts_max_age < HSTS_MIN {
            return Err(Error::field(
                "15552000 seconds (six months) or more (SPEC.md § 2, L-2-11)",
                "hsts_max_age",
            ));
        }
        if options.secret.is_empty() {
            return Err(Error::field("no secret for the cursors", "secret"));
        }
        if let Some(auth) = &options.auth
            && let Err((field, expected)) = auth.valid()
        {
            return Err(Error::field(expected, field));
        }
        if options.auth.is_none()
            && (options.saves.is_some()
                || options.app_backups.is_some()
                || options.requests.is_some()
                || options.sync.is_some()
                || options.groups.is_some()
                || options.activity.is_some()
                || options.messages.is_some()
                || options.telemetry.is_some())
        {
            return Err(Error::field(
                "backups, requests, sync data, groups, activity, messages and telemetry belong to accounts: give auth",
                "auth",
            ));
        }
        if options.activity_days > ACTIVITY_DAYS_LIMIT {
            return Err(Error::field(
                "0 to 90 days (SPEC.md § 5.8)",
                "activity_days",
            ));
        }
        if let Err((field, expected)) = options
            .message_limits
            .valid()
            .and_then(|()| options.message_parts.valid())
        {
            return Err(Error::field(expected, field));
        }
        let telemetry_settings = options
            .telemetry_settings
            .valid()
            .map_err(|(field, expected)| Error::field(expected, field))?;
        if options.telemetry.is_none() && !telemetry_settings.uses.is_empty() {
            return Err(Error::field(
                "they need telemetry, a store",
                "telemetry_settings",
            ));
        }
        let bad_title = |(kind, title): (&String, &Text)| {
            !RANKINGS.contains(&kind.as_str()) || title.is_empty()
        };
        if options.ranking_titles.iter().any(bad_title) {
            return Err(Error::field(
                "a text for most-played, rising, most-installed or most-downloaded",
                "ranking_titles",
            ));
        }
        let about = options
            .about
            .map(about::Presented::new)
            .transpose()
            .map_err(|(field, expected)| Error::field(expected, field))?;
        if let Some(peers) = &options.peers {
            peers.valid()?;
        }
        let permits = match (options.offline, &options.auth, &options.peers) {
            (None, ..) => None,
            (Some(offline), Some(_), Some(peers)) => {
                Some(offline::Permits::new(offline, peers.key.clone())?)
            }
            _ => {
                return Err(Error::field(
                    "permits need auth, whose devices they are for, and peers, whose key signs them",
                    "offline",
                ));
            }
        };
        if let Some(sync) = &options.sync
            && !(1..=SYNC_ITEMS_LIMIT).contains(&sync.limit())
        {
            return Err(Error::field(
                "1 to 100000 items (SPEC.md § 13)",
                "sync.limit",
            ));
        }
        if let Some(saves) = &options.saves {
            if let Err((field, expected)) = saves.limits.valid() {
                return Err(Error::field(expected, field));
            }
            if saves.limits.chunk > BODY_LIMIT.max(saves.limits.body) {
                return Err(Error::field(
                    "a chunk fits in a request body: the save body limit or 3 MiB at most",
                    "saves.limits.chunk",
                ));
            }
        }
        let app_backups = app_backups::Kept::new(
            options.app_backups,
            options.app_backups_mode,
            options.app_backup_parts,
            options.app_backup_limits,
        )
        .map_err(|(field, expected)| Error::field(expected, field))?;
        if let Some(backups) = &app_backups {
            // A server that starts without it erases what an earlier one kept (L-9.5-36).
            backups
                .ask_parts(options.app_backup_parts)
                .map_err(|error| Error::Io(error.to_string()))?;
        }
        if options.service_levels.groups == ServiceLevel::Required {
            return Err(Error::field(
                "groups is proposed at most (SPEC.md § 5.12)",
                "service_levels",
            ));
        }
        if options.service_levels.without_store(
            app_backups.is_some(),
            options.saves.is_some(),
            options.groups.is_some(),
        ) {
            return Err(Error::field(
                "a level needs the store of its service",
                "service_levels",
            ));
        }
        if let Some(events) = &options.events
            && let Err((field, expected)) = events.valid()
        {
            return Err(Error::field(expected, field));
        }
        let groups = options
            .groups
            .map(|store| groups::Groups::new(store, options.groups_on, options.groups_new))
            .transpose()
            .map_err(|error| Error::Io(error.to_string()))?;
        let mut fixed = None;
        if let Some(platforms) = &options.platforms {
            if let Some(bad) = platforms.iter().find(|p| !is_platform(p)) {
                return Err(Error::field(
                    format!("{bad:?} is not a platform's name"),
                    "platforms",
                ));
            }
            let mut sorted = platforms.clone();
            sorted.sort();
            sorted.dedup();
            fixed = Some(sorted);
        }
        let proxies = TrustedProxies::new(&options.trusted_proxies)?;
        let mut origins = HashSet::new();
        for origin in &options.cors_origins {
            if origin != "*" && !cors::ORIGIN.is_match(origin) {
                return Err(Error::field(
                    format!("{origin:?} is not an origin (https://app.example.org) or *"),
                    "cors_origins",
                ));
            }
            origins.insert(origin.clone());
        }
        let maintenance = options
            .maintenance
            .unwrap_or_else(|| Arc::new(Maintenance::new(Arc::clone(&options.clock))));
        let lifetime = i64::try_from(options.cursor_lifetime.as_secs()).unwrap_or(i64::MAX);
        let events = options.events.map(|opts| {
            Arc::new(Hub::new(
                opts,
                Since::new(Sealer::new(options.secret.clone())),
                options.on_error.clone(),
            ))
        });
        if let Some(hub) = &events {
            let epoch = library.journal().map(Journal::epoch).unwrap_or_default();
            library.on_change(events::listener(hub, epoch));
            maintenance.listen(events::maintenance_listener(hub, &library));
        }
        Ok(Self {
            underway: underway::Underway::default(),
            maintenance,
            queue: std::sync::RwLock::new(options.queue),
            lib: library,
            uid: options.uid,
            name: clip(&options.name, NAME),
            base: options.base,
            software: (!options.software_name.is_empty()).then(|| {
                (
                    options.software_name.clone(),
                    (!options.software_version.is_empty())
                        .then(|| options.software_version.clone()),
                )
            }),
            motd: options.motd,
            language: options.language,
            about,
            activity: activity::Activity::new(options.activity, options.activity_days),
            messages: options
                .messages
                .map(|store| {
                    messages::Mailbox::new(
                        store,
                        options.message_limits,
                        options.message_parts,
                        options.telemetry.is_some(),
                    )
                })
                .transpose()
                .map_err(|error| Error::Io(error.to_string()))?,
            telemetry: options
                .telemetry
                .map(|store| telemetry::Records::new(store, telemetry_settings)),
            ranking_titles: options.ranking_titles,
            limit: options.page_limit,
            size: options.default_page_size,
            fixed,
            since: Since::new(Sealer::new(options.secret.clone())),
            cheats_lock: std::sync::Mutex::new(()),
            cursors: Cursors::new(
                Sealer::new(options.secret),
                lifetime,
                Arc::clone(&options.clock),
            ),
            origins,
            hsts: options.hsts,
            hsts_age: options.hsts_max_age,
            proxies,
            pace: options.pace,
            on_error: options.on_error,
            gate: options.auth.map(Gate::new),
            saves: options.saves,
            saves_new: AtomicBool::new(options.saves_new),
            groups,
            service_levels: Mutex::new(options.service_levels),
            saves_lock: std::sync::Mutex::new(()),
            app_backups,
            requests: options.requests.map(|store| requests::Requests {
                store,
                lock: std::sync::Mutex::new(()),
            }),
            events,
            peers: options.peers,
            permits,
            sync: options.sync,
            clock: options.clock,
        })
    }

    /// The server's `uid`.
    #[must_use]
    pub fn uid(&self) -> &str {
        &self.uid
    }

    /// The server's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The path the routes live under.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// The most a request's body may be (SPEC.md § 13): [`BODY_LIMIT`], or the
    /// largest backup sent in one request, a save's or an app's own, or telemetry's 4 MiB, when it is
    /// larger. A listener reads
    /// no more than this, and hands the server one byte over for a body
    /// that is larger, so that it answers 413 without reading it.
    #[must_use]
    pub fn body_limit(&self) -> usize {
        let saves = self.saves.as_ref().map_or(0, |saves| saves.limits.body);
        // Whatever their mode, which may change while the server runs.
        let app_backups = self.app_backups.as_ref().map_or(0, |b| b.limits.size);
        // Its own limit may change while the server runs.
        let telemetry = self.telemetry.as_ref().map_or(0, |_| TELEMETRY_MOST);
        BODY_LIMIT.max(saves).max(app_backups).max(telemetry)
    }

    /// Whether `path` is one of the server's: the handshake, or below its base.
    #[must_use]
    pub fn owns(&self, path: &str) -> bool {
        path == WELL_KNOWN
            || self.cors_route(path)
            || self.gate.as_ref().is_some_and(|g| g.auth.pair_path == path)
    }

    /// Told of a failure: it answers 500.
    pub(crate) fn failed(&self, request: &Request, message: &str) -> Problem {
        if let Some(on_error) = &self.on_error {
            on_error(request, message);
        }
        Problem::internal()
    }

    /// What a store failed with: the [`Problem`] it means, or a 500.
    pub(crate) fn store_error(&self, request: &Request, error: &StoreError) -> Problem {
        match error.downcast_ref::<Problem>() {
            Some(problem) => problem.clone(),
            None => self.failed(request, &error.to_string()),
        }
    }

    fn fail(&self, request: &Request, error: LibraryError) -> Problem {
        match error {
            LibraryError::Problem(problem) => problem,
            LibraryError::Other(other) => self.failed(request, &other.to_string()),
        }
    }

    /// The answer to `request`. It never panics: a failure of the server
    /// answers 500 `internal` (SPEC.md § 12).
    #[must_use]
    pub fn handle(&self, request: &Request) -> Reply {
        let mut reply =
            catch_unwind(AssertUnwindSafe(|| self.dispatch(request))).unwrap_or_else(|_| {
                let problem = self.failed(request, "panic");
                problem_reply(request, &problem)
            });
        self.decorate(request, &mut reply);
        reply
    }

    fn dispatch(&self, request: &Request) -> Reply {
        if request.method == "OPTIONS" && self.cors_route(&request.path) {
            return self.preflight(request);
        }
        match self.route(request, None) {
            Ok(reply) => reply,
            Err(problem) => problem_reply(request, &problem),
        }
    }

    /// The answer of the route of `request`. With `events`, the stream and the long poll of
    /// events are answered by it, and not by their handlers, which hold the thread; it is told
    /// whether the request is a long poll.
    #[allow(clippy::too_many_lines)]
    fn route<T: From<Reply>>(
        &self,
        request: &Request,
        events: Option<EventsHandler<T>>,
    ) -> std::result::Result<T, Problem> {
        self.maintenance.follow(); // what it tells is told before any answer says it (L-4.4-13)
        let path = request.path.as_str();
        let not_found = || Problem::not_found("No such route on this server.");
        if let Some(gate) = &self.gate
            && path == gate.auth.pair_path
        {
            return Ok(self.handle_pair_page(request).into());
        }
        let v1 = format!("{}/v1", self.base);
        if path == WELL_KNOWN || path == v1 || path == format!("{v1}/") {
            let caller = self.caller(request)?;
            if request.method != "GET" && request.method != "HEAD" {
                return Err(Problem::method_not_allowed(&["GET", "HEAD"]));
            }
            query(request)?;
            self.device_used(request, &caller);
            if let Err(error) = self.sweep_groups(None) {
                self.failed(request, &error.to_string()); // it goes at the next sweep
            }
            return self.handle_handshake(request, &caller).map(T::from);
        }
        let rest = path.strip_prefix(&format!("{v1}/")).ok_or_else(not_found)?;
        let segments: Vec<String> = rest
            .split('/')
            .map(percent_decode)
            .collect::<Option<_>>()
            .ok_or_else(not_found)?;
        let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
        if let ["server", "icon", name] = segments.as_slice()
            && !name.is_empty()
            && self.about.as_ref().is_some_and(|a| a.icon().is_some())
        {
            // The icon is for whoever reaches the server, whatever token comes with the request (L-4.2-14).
            if request.method != "GET" && request.method != "HEAD" {
                return Err(Problem::method_not_allowed(&["GET", "HEAD"]));
            }
            return self.handle_server_icon(request, name).map(T::from);
        }
        if let Some(gate) = &self.gate {
            // Pairing is for whoever reaches the server (SPEC.md § 4.2): it takes no token.
            let pairs = || {
                self.go_on(
                    request,
                    &Caller::anonymous(gate.auth.public),
                    "pairing",
                    None,
                )
            };
            match segments.as_slice() {
                ["pairing"] => {
                    if request.method != "POST" {
                        return Err(Problem::method_not_allowed(&["POST"]));
                    }
                    pairs()?;
                    return self.handle_pair_start(request).map(T::from);
                }
                ["pairing", poll] if !poll.is_empty() => {
                    if request.method != "GET" {
                        return Err(Problem::method_not_allowed(&["GET"]));
                    }
                    pairs()?;
                    return self.handle_pair_poll(request, poll).map(T::from);
                }
                _ => {}
            }
        }
        let route = |family, methods, handler: Handler| (family, methods, handler);
        let mut routes = match segments.as_slice() {
            ["apps"] => vec![route("library", &["GET", "HEAD"][..], |s, r, c, _| {
                s.handle_apps(r, c)
            })],
            ["apps", "missing"] => vec![route("library", &["POST"][..], |s, r, c, _| {
                s.handle_missing(r, c)
            })],
            ["files", id] if !id.is_empty() => {
                vec![route("files", &["GET", "HEAD"][..], |s, r, c, a| {
                    s.handle_file(r, c, arg(a, 1))
                })]
            }
            other => Self::family_routes(other),
        };
        // A route of a family the server does not have is not one; so a method
        // of a family it has not (writing cheat sets) is one the route does not take.
        // `changes` with a `wait` is a long poll (SPEC.md § 18.3), a route of the family events.
        let long_poll = segments.as_slice() == ["changes"] && self.long_poll(request);
        routes.retain(|(family, _, _)| {
            self.offers(family)
                && (segments.as_slice() != ["changes"] || (*family == "events") == long_poll)
        });
        if routes.is_empty() {
            return Err(not_found());
        }
        // A long poll waits, and writes nothing; deleting an account waits for the others.
        let waits = routes.iter().any(|(family, _, _)| *family == "events")
            || (request.method == "DELETE" && matches!(segments.as_slice(), ["admin", "users", _]));
        let _work = (!waits).then(|| self.underway.begin());
        let caller = self.caller(request)?;
        self.device_used(request, &caller);
        let Some((family, _, handler)) = routes
            .iter()
            .find(|(_, methods, _)| methods.contains(&request.method.as_str()))
        else {
            let mut allowed: Vec<&str> = routes.iter().flat_map(|r| r.1.iter().copied()).collect();
            allowed.dedup();
            return Err(Problem::method_not_allowed(&allowed));
        };
        self.admit(&caller, family)?;
        self.hold(request, &caller, family, &segments)?;
        if segments.first() != Some(&"files") {
            // A file begun before the maintenance goes on: `handle_file` looks.
            self.go_on(request, &caller, family, None)?;
        }
        if let Some(events) = events.filter(|_| *family == "events") {
            return events(self, request, &caller, long_poll);
        }
        handler(self, request, &caller, &segments).map(T::from)
    }

    /// The platforms the server has something for (SPEC.md § 4.2): those of its
    /// apps, titles, homebrew and cheat sets that a server may serve (all but
    /// `web`, Annex A.7).
    fn platforms(
        &self,
        request: &Request,
        apps: &[App],
    ) -> std::result::Result<Vec<String>, Problem> {
        if let Some(fixed) = &self.fixed {
            return Ok(fixed.clone());
        }
        let mut found: Vec<String> = apps.iter().map(|a| a.platform.clone()).collect();
        let fail = |e: LibraryError| self.fail(request, e);
        if self.lib.offers("titles") {
            found.extend(
                self.lib
                    .titles(&[])
                    .map_err(fail)?
                    .into_iter()
                    .map(|t| t.platform),
            );
        }
        if self.lib.offers("homebrew") {
            found.extend(
                self.lib
                    .homebrew(&[])
                    .map_err(fail)?
                    .into_iter()
                    .map(|h| h.platform),
            );
        }
        if self.lib.offers("cheats") {
            found.extend(
                self.lib
                    .cheats()
                    .map_err(fail)?
                    .into_iter()
                    .map(|c| c.platform),
            );
        }
        found.retain(|p| p != "web");
        found.sort();
        found.dedup();
        Ok(found)
    }

    /// An app with its `file` completed with the base when it holds an id alone.
    pub(crate) fn complete(&self, mut app: App) -> App {
        if !app.file.contains('/') {
            app.file = file_path(&self.base, &app.file);
        }
        app
    }

    /// The library's apps, their `file` completed with the base when it holds an id alone.
    fn apps(&self, request: &Request) -> std::result::Result<Vec<App>, Problem> {
        if !self.lib.has_library() {
            return Ok(Vec::new()); // a server with no library holds no game (SPEC.md § 6)
        }
        let apps = self.lib.apps().map_err(|e| self.fail(request, e))?;
        Ok(apps
            .into_iter()
            .filter(|a| a.platform != "web") // nothing is of `web` (Annex A.7)
            .map(|a| self.complete(a))
            .collect())
    }

    /// The levels of the families this caller is offered, 0 for the others (SPEC.md § 4.2).
    fn features(&self, caller: &Caller) -> BTreeMap<String, i64> {
        let mut features: BTreeMap<String, i64> =
            FAMILIES.iter().map(|f| ((*f).to_owned(), 0)).collect();
        for family in [
            "library",
            "titles",
            "changes",
            "sections",
            "homebrew",
            "cheats",
            "saves",
            "encrypted_saves",
            "app_backups",
            "requests",
            "account",
            "messages",
            "admin",
            "peers",
            "sync",
            "telemetry",
            "queue",
            "offline",
            "groups",
        ] {
            // A family is offered to the callers that hold its scope (SPEC.md § 4.2).
            if self.offers(family) && self.admit(caller, family).is_ok() {
                features.insert(family.to_owned(), SCHEMA);
            }
        }
        if self.offers("deltas") && Self::allow(caller, families::scope_of("deltas")).is_ok() {
            // `deltas` is the `schema` of the indexes it writes (SPEC.md § 4.2).
            features.insert("deltas".to_owned(), crate::chunks::CHUNK_INDEX_SCHEMA);
        }
        if self.events.is_some() && Self::allow_events(caller).is_ok() {
            features.insert("events".to_owned(), SCHEMA);
        }
        // Whoever reaches the server may pair, with a key (SPEC.md § 4.2).
        if self.gate.is_some() {
            features.insert("pairing".to_owned(), SCHEMA);
            features.insert("signatures".to_owned(), SCHEMA);
        }
        features
    }

    /// The handshake (SPEC.md § 4.2): the same at `/.well-known/lantern` and at
    /// `<base>/v1/`, for every caller.
    #[allow(clippy::too_many_lines)]
    fn handle_handshake(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> std::result::Result<Reply, Problem> {
        let apps = self.apps(request)?;
        let features = self.features(caller);
        let offline = (features.get("offline").is_some_and(|level| *level > 0))
            .then(|| self.offline_document());
        // One language for both texts (SPEC.md § 4.2).
        let text = Some(&self.motd)
            .filter(|motd| !motd.is_empty())
            .or_else(|| self.about.as_ref().map(about::Presented::text))
            .filter(|text| !text.is_empty());
        let wanted = Self::languages(request);
        let language = text.map(|t| t.language_for(&wanted, &self.language));
        let wanted = language.clone().map_or(wanted, |spoken| vec![spoken]);
        let (maintenance, language) = match self.maintenance_for(caller, &features, &wanted) {
            Some((said, words)) => (Some(said), words.or(language)),
            None => (None, language),
        };
        let spoken = language.as_deref().unwrap_or(&self.language);
        let mail = self.messages.as_ref().map(|m| m.limits).filter(|_| {
            Self::permit(caller, "messages").is_ok() || Self::permit(caller, "admin").is_ok()
        });
        let count = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
        // A part that is off is absent (SPEC.md § 5.9).
        let parts = mail.map(|_| self.parts_now());
        let parts = parts.as_deref();
        let offered = features.get("telemetry").is_some_and(|level| *level > 0);
        let (telemetry, telemetry_limits) = self
            .telemetry_said()
            .filter(|_| offered)
            .map_or((None, [None; 4]), |(said, limits)| (Some(said), limits));
        let [
            telemetry_size,
            telemetry_days,
            telemetry_history_days,
            rankings_accounts,
        ] = telemetry_limits;
        // Closed to new ones (§ 9.1), said to whom the family is offered.
        let saves_closed =
            !self.saves_new() && features.get("saves").is_some_and(|level| *level > 0);
        let groups_closed =
            !self.groups_new() && features.get("groups").is_some_and(|level| *level > 0);
        let backups = self
            .app_backups
            .as_ref()
            .filter(|_| features.get("app_backups").is_some_and(|level| *level > 0));
        let hello = Handshake {
            schema: SCHEMA,
            uid: self.uid.clone(),
            name: self.name.clone(),
            software: self.software.as_ref().map(|(name, version)| Software {
                name: Some(name.clone()),
                version: version.clone(),
                extra: Map::new(),
            }),
            base: self.base.clone(),
            versions: vec![1],
            platforms: self.platforms(request, &apps)?,
            motd: (!self.motd.is_empty()).then(|| self.motd.in_language(spoken).to_owned()),
            about: self.about.as_ref().map(|about| {
                about.document(spoken, |icon| {
                    format!("{}/v1/server/icon/{}", self.base, icon.name)
                })
            }),
            account: Account {
                name: caller.name.clone(),
                state: caller.state.word().to_owned(),
                scopes: caller.scopes.clone(),
                bound: caller.name.is_some().then_some(caller.bound),
                rating_cap: caller.rating_cap.clone(),
                // To who it suspends alone (L-5.11-1).
                suspension: caller
                    .suspension
                    .as_ref()
                    .map(|(of, s)| admin::said_suspension(of, s)),
                ..Account::default()
            },
            auth: self.gate.as_ref().map(|gate| HandshakeAuth {
                bearer_only: gate.auth.bearer_only,
                skew: i64::try_from(gate.auth.skew).unwrap_or(i64::MAX),
                extra: Map::new(),
            }),
            features,
            limits: Some(Limits {
                page_size: Some(i64::try_from(self.limit).unwrap_or(i64::MAX)),
                save_body: self
                    .saves
                    .as_ref()
                    .map(|s| i64::try_from(s.limits.body).unwrap_or(i64::MAX)),
                save_size: self
                    .saves
                    .as_ref()
                    .map(|s| i64::try_from(s.limits.size).unwrap_or(i64::MAX)),
                saves_kept_per_title: self
                    .saves
                    .as_ref()
                    .map(|s| i64::try_from(s.limits.kept).unwrap_or(i64::MAX)),
                save_lineage: self
                    .saves
                    .as_ref()
                    .filter(|s| s.store.keeps_lineage())
                    .map(|_| true),
                saves_total_size: self
                    .saves
                    .as_ref()
                    .map(|s| i64::try_from(s.limits.all_saves()).unwrap_or(i64::MAX)),
                heartbeat: self.events.as_ref().map(|h| i64::from(h.opts.heartbeat)),
                event_streams: self
                    .events
                    .as_ref()
                    .map(|h| i64::try_from(h.opts.streams).unwrap_or(i64::MAX)),
                wait: self.events.as_ref().map(|h| i64::from(h.opts.wait)),
                sync_items: self
                    .sync
                    .as_ref()
                    .map(|s| i64::try_from(s.limit()).unwrap_or(i64::MAX)),
                // The same for every caller (L-5.8-12).
                activity_days: self.gate.as_ref().map(|_| i64::from(self.activity.days)),
                message_size: mail.map(|m| count(m.size)),
                messages_per_minute: mail.map(|m| count(m.per_minute)),
                messages_per_day: mail.map(|m| count(m.per_day)),
                messages_kept: mail.map(|m| count(m.kept)),
                message_days: mail.map(|m| i64::from(m.days)),
                message_levels: parts
                    .filter(|p| p.quiet)
                    .map(|p| p.levels().into_iter().map(str::to_owned).collect()),
                message_displays: parts
                    .map(|p| p.displays.clone())
                    .filter(|displays| !displays.is_empty()),
                message_actions: parts
                    .map(|p| p.actions.clone())
                    .filter(|actions| !actions.is_empty()),
                message_rich: parts.map(|p| count(p.rich)).filter(|n| *n > 0),
                message_image: parts.map(|p| count(p.image)).filter(|n| *n > 0),
                message_views: parts.filter(|p| p.views).map(|_| true),
                telemetry_size,
                telemetry_days,
                telemetry_history_days,
                rankings_accounts,
                saves_new: saves_closed.then_some(false),
                groups_new: groups_closed.then_some(false),
                app_backup_size: backups.map(|b| count(b.limits.size)),
                app_backups_kept: backups.map(|b| count(b.limits.kept)),
                app_backup_parts: backups
                    .and_then(app_backups::Kept::parts)
                    .map(|asked| asked.as_str().to_owned()),
                app_backups_new: backups
                    .filter(|b| b.mode() == AppBackupsMode::Closed)
                    .map(|_| false),
                ..Limits::default()
            }),
            offline,
            // The same for every caller, before any token (L-4.2-19).
            asks: self.asks(),
            peers: self.peers_document(),
            telemetry,
            language: language.clone(),
            maintenance,
            ..Handshake::default()
        };
        let mut reply = json_reply(request, 200, &hello)?;
        if let Some(language) = language {
            reply.headers.set("Content-Language", language);
        }
        Ok(reply)
    }

    fn apps_page(
        &self,
        request: &Request,
        q: &HashMap<String, String>,
        apps: &[App],
        scope_id: &str,
        sort: Sort,
    ) -> std::result::Result<Reply, Problem> {
        let size = page_size(
            q.get("page_size").map(String::as_str),
            self.size,
            self.limit,
        )?;
        let page = self.cursors.paginate(
            apps,
            |app| sort.key(app),
            size,
            q.get("cursor").map(String::as_str),
            scope_id,
        )?;
        let document = AppsPage {
            schema: SCHEMA,
            total: Some(i64::try_from(page.total).unwrap_or(i64::MAX)),
            items: page.items,
            next: page.next,
            extra: Map::new(),
        };
        json_reply(request, 200, &document)
    }

    /// `GET <base>/v1/apps` (SPEC.md § 6.2).
    fn handle_apps(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> std::result::Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let get = |name: &str| q.get(name).map_or("", String::as_str);
        let (kind, title_id, text, format) =
            (get("type"), get("title_id"), get("q"), get("format"));
        if !kind.is_empty() && !WORD.is_match(kind) {
            return Err(Problem::bad_request(
                "type is a lower-case word, such as base, update or dlc.",
            ));
        }
        if !title_id.is_empty() && !CORE_ID.is_match(title_id) {
            return Err(Problem::bad_request(
                "title_id is 1 to 128 letters, digits, '.', '_' and '-'.",
            ));
        }
        if text.len() > 256 {
            return Err(Problem::bad_request("q is 256 bytes at most."));
        }
        let sort = Sort::of(&q)?;
        let needle = caseless_key(text);
        let found: Vec<App> = self
            .visible_apps(request, caller)?
            .into_iter()
            .filter(|a| {
                let name = a.name.as_deref().unwrap_or("");
                platform.as_deref().is_none_or(|p| a.platform == p)
                    && (kind.is_empty() || a.r#type == kind)
                    && (format.is_empty() || a.format == format)
                    && (title_id.is_empty() || a.title_id == title_id)
                    && (text.is_empty() || caseless_key(name).contains(&needle))
            })
            .collect();
        let scope_id = scope(&json!([
            "apps",
            platform.as_deref().unwrap_or(""),
            kind,
            format,
            title_id,
            text,
            sort.name()
        ]));
        self.apps_page(request, &q, &found, &scope_id, sort)
    }

    /// `POST <base>/v1/apps/missing` (SPEC.md § 6.3).
    fn handle_missing(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> std::result::Result<Reply, Problem> {
        let q = query(request)?;
        let raw = document(request)?;
        let formats = words(&raw, "formats", &FORMAT_WORD)?;
        let satisfies = words(&raw, "satisfies", &REQUIRES_TOKEN)?;
        let wanted: MissingRequest = serde_json::from_value(Value::Object(raw)).map_err(|_| {
            Problem::bad_request("installed is a list of {app_id, version_code}, want a list.")
        })?;
        let platform = platform_of(request, &q, true)?.unwrap_or_default();
        for i in &wanted.installed {
            if !CORE_ID.is_match(&i.app_id) || i.version_code < 0 {
                return Err(Problem::bad_request(
                    "installed is a list of {app_id, version_code}.",
                ));
            }
        }
        if wanted.want.is_empty()
            || wanted
                .want
                .iter()
                .any(|w| !matches!(w.as_str(), "base" | "update" | "dlc"))
        {
            return Err(Problem::bad_request("want lists base, update or dlc."));
        }
        let sort = Sort::of(&q)?;
        let all = self.visible_apps(request, caller)?;
        let found = missing(
            &all,
            &platform,
            &wanted.installed,
            &wanted.want,
            formats.as_deref(),
            satisfies.as_deref(),
        );
        let mut installed: Vec<(&str, i64)> = wanted
            .installed
            .iter()
            .map(|i| (i.app_id.as_str(), i.version_code))
            .collect();
        installed.sort_unstable();
        let mut wants = wanted.want.clone();
        wants.sort();
        wants.dedup();
        let scope_id = scope(&json!([
            "missing",
            platform,
            installed,
            wants,
            formats,
            satisfies,
            sort.name()
        ]));
        self.apps_page(request, &q, &found, &scope_id, sort)
    }

    /// `GET <base>/v1/files/{id}` (SPEC.md § 6.6).
    fn handle_file(
        &self,
        request: &Request,
        caller: &Caller,
        id: &str,
    ) -> std::result::Result<Reply, Problem> {
        if self.file_hidden(request, caller, id)? {
            return Err(Problem::not_found("No such file."));
        }
        let file = self.lib.file(id).map_err(|e| self.fail(request, e))?;
        let length = files::length_of(request, &file);
        if let Some(length) = length {
            self.go_on(request, caller, "library", Some((id, length)))?;
        }
        let reply = self.serve_file(request, &file)?;
        if request.method != "GET" {
            return Ok(reply);
        }
        let mut reply = self.paced(request, caller, &file, reply)?;
        // What the application says of its pace goes first.
        if let Some(length) = length.filter(|n| *n > 0)
            && self.in_line(request, caller, &file, length)?
            && !reply.headers.contains(PACE_HEADER)
        {
            reply.headers.set(PACE_HEADER, "busy");
        }
        self.note_download(request, caller, id);
        Ok(reply)
    }
}

/// What answers the stream of events (`false`) and the long poll (`true`).
type EventsHandler<T> = fn(&Server, &Request, &Caller, bool) -> std::result::Result<T, Problem>;

/// A route's handler: the server, the request, who calls, and the path's segments after `v1`.
type Handler = fn(&Server, &Request, &Caller, &[&str]) -> std::result::Result<Reply, Problem>;

/// The segment `n` of a route's path; empty when it has none.
fn arg<'a>(args: &[&'a str], n: usize) -> &'a str {
    args.get(n).copied().unwrap_or("")
}

/// How a list of apps is ordered (SPEC.md § 6.2).
#[derive(Debug, Clone, Copy)]
enum Sort {
    Name,
    Added,
    Release,
}

impl Sort {
    fn of(q: &HashMap<String, String>) -> std::result::Result<Self, Problem> {
        match q.get("sort").map(String::as_str) {
            None | Some("name") => Ok(Self::Name),
            Some("added") => Ok(Self::Added),
            Some("release") => Ok(Self::Release),
            Some(_) => Err(Problem::bad_request("sort is name, added, release.")),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Added => "added",
            Self::Release => "release",
        }
    }

    fn key(self, app: &App) -> SortKey {
        match self {
            Self::Added => {
                let added = app
                    .added
                    .as_deref()
                    .and_then(time::parse_rfc3339)
                    .unwrap_or(0);
                vec![Key::Int(-added), Key::Text(app.id.clone())]
            }
            // No titles here: no app has a release, so they all come last, by id.
            Self::Release => vec![Key::Int(1), Key::Int(0), Key::Text(app.id.clone())],
            Self::Name => vec![
                Key::Text(caseless_key(app.name.as_deref().unwrap_or(""))),
                Key::Text(app.id.clone()),
            ],
        }
    }
}

/// A request document read as SPEC.md § 3.2 and § 12 say: 413 above the limit,
/// 400 when it is not JSON, beyond SPEC.md § 13 or without an integer
/// `schema`, 422 `unsupported_schema` for a schema this server cannot read.
fn document(request: &Request) -> std::result::Result<Map<String, Value>, Problem> {
    document_within(request, DOCUMENT_LIMIT)
}

/// The JSON object of a request's body, within `limit` bytes: as [`document`], for a route that takes more.
fn document_within(
    request: &Request,
    limit: usize,
) -> std::result::Result<Map<String, Value>, Problem> {
    document_but(request, limit, None)
}

/// As [`document_within`], but for the texts of the field `free`, whose size the route checks itself.
fn document_but(
    request: &Request,
    limit: usize,
    free: Option<&str>,
) -> std::result::Result<Map<String, Value>, Problem> {
    let content_type = request.headers.get("Content-Type").unwrap_or("");
    let mut parts = content_type.split(';');
    let essence = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let charset_ok = parts.all(|param| match param.trim().split_once('=') {
        Some((key, value)) if key.trim().eq_ignore_ascii_case("charset") => {
            value.trim().trim_matches('"').eq_ignore_ascii_case("utf-8")
        }
        _ => true,
    });
    if essence != "application/json" || !charset_ok {
        return Err(Problem::bad_request("The body is application/json."));
    }
    if request.body.len() > limit {
        return Err(Problem::new(
            413,
            "too_large",
            &format!("At most {limit} bytes here."),
        ));
    }
    let value = load_json_but(&request.body, limit, "the body", free).map_err(|error| {
        let reason = match &error {
            Error::Document { message, .. } => format!(" {message}"),
            _ => String::new(),
        };
        Problem::bad_request(&format!(
            "The body is not a document this server can read.{reason}"
        ))
    })?;
    let schema = crate::documents::schema_of(&value, "the body")
        .map_err(|_| Problem::bad_request("The body is an object with an integer schema."))?;
    if schema > SCHEMA {
        let mut problem = Problem::new(
            422,
            "unsupported_schema",
            &format!("This server reads schema {SCHEMA} here, not {schema}."),
        );
        problem.title = Some("Unsupported schema".into());
        return Err(problem);
    }
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(Problem::bad_request(
            "The body is an object with an integer schema.",
        )),
    }
}

/// An optional array of a missing request (`formats`, `satisfies`: SPEC.md
/// § 6.3): `None` when absent; 400 when it is not an array of at most 16 words
/// of the form. An empty array is a filter, so it is not `None`.
fn words(
    doc: &Map<String, Value>,
    name: &str,
    form: &regex::Regex,
) -> std::result::Result<Option<Vec<String>>, Problem> {
    let Some(raw) = doc.get(name) else {
        return Ok(None);
    };
    let list = raw
        .as_array()
        .filter(|list| list.len() <= WORDS_MAX)
        .ok_or_else(|| Problem::bad_request(&format!("{name} is an array of at most 16 words.")))?;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        match item.as_str() {
            Some(word) if form.is_match(word) => out.push(word.to_owned()),
            _ => {
                return Err(Problem::bad_request(&format!(
                    "{name} holds a word that is not of the form {name:?} takes."
                )));
            }
        }
    }
    Ok(Some(out))
}

/// `segment` with its `%XX` escapes read; `None` for a bad escape or bytes that are not UTF-8.
fn percent_decode(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let pair = segment.get(at + 1..at + 3)?;
            out.push(u8::from_str_radix(pair, 16).ok()?);
            at += 3;
        } else {
            out.push(byte);
            at += 1;
        }
    }
    String::from_utf8(out).ok()
}
