"""The server toolkit: what a server author needs to add Lantern to an
existing app. LanternApp answers the routes over a Library the app
implements (MemoryLibrary is one) and, with an Accounts store (MemoryAccounts
is one; SqliteAccounts keeps its pairings across a restart), pairs devices,
checks signed requests, redeems invitations, applies rating caps and answers the administration API; with a SaveStore
(MemorySaveStore, FileSaveStore) it keeps save backups, encrypted ones
among them, with a RequestStore (MemoryRequests) requests for games, with an ActivityStore (MemoryActivity,
SqliteActivity) what each account's devices did, and with a MessageStore (MemoryMessages, SqliteMessages) the
messages between the accounts and the administrators, and with an AppBackupStore (MemoryAppBackups,
FileAppBackups) the apps' own backups, which it cannot read, and with a TelemetryStore (MemoryTelemetry,
SqliteTelemetry) what their consoles say of themselves once their user agreed, and with a PickupStore (MemoryPickups,
SqlitePickups) the games left for a console, and with an OfflineStore (SqliteOffline, MemoryOffline) what it signed for
when it is away. The pieces it is made of
(problem+json, cursors, files with ranges and digests, the platform filter,
the handshake, the pairing desk, LAN discovery) are usable on their own.
Flask and FastAPI adapters are in lantern.server.flask and
lantern.server.fastapi (their extras)."""

from lantern.missing import missing
from lantern.server.about import ServerAbout
from lantern.server.accounts import (
    UNSET,
    AccountError,
    Accounts,
    Device,
    Invitation,
    MemoryAccounts,
    Suspension,
    User,
)
from lantern.server.activity import ActivityStore, MemoryActivity, StoredActivity
from lantern.server.app import LanternApp, check_content_digest
from lantern.server.app_backups import (
    AppBackupLimits,
    AppBackupStore,
    FileAppBackups,
    MemoryAppBackups,
    StoredAppBackup,
)
from lantern.server.companions import CompanionAsk, CompanionAway, CompanionBook, CompanionCode
from lantern.server.deprecation import Deprecated
from lantern.server.discovery import DiscoveryResponder, advertise_dnssd, discovery_reply
from lantern.server.files import FileRef, file_response, parse_range
from lantern.server.groups import GroupStore, MemoryGroups, StoredGroupDocument
from lantern.server.http import (
    ProblemError,
    ServerRequest,
    ServerResponse,
    json_response,
    platform_of,
    problem_response,
    read_document,
)
from lantern.server.library import (
    DELTAS_MAX,
    DELTAS_MIN,
    Account,
    Authenticate,
    ChangeLog,
    CheatWriter,
    ChunkSource,
    Journal,
    Library,
    MediaSource,
    MemoryLibrary,
    SectionSource,
    check_homebrew,
    make_package,
    zip_manifest,
)
from lantern.server.line import FileLine, LineCaller, LineFile
from lantern.server.maintenance import Maintenance, Planned
from lantern.server.message_parts import MessageParts
from lantern.server.messages import (
    MemoryMessages,
    MessageLimits,
    MessageStore,
    Recipient,
    StoredImage,
    StoredMessage,
    Subject,
    Target,
)
from lantern.server.offline import (
    MemoryOffline,
    MirrorNamer,
    MirrorQuery,
    OfflineSettings,
    OfflineStore,
    SqliteOffline,
)
from lantern.server.pace import Pace, PaceQuery, Pacer
from lantern.server.paging import Cursors, Sealer, SinceTokens, page_size
from lantern.server.pairing import Limiter, PairingDesk, Pending, approval_page
from lantern.server.pickups import (
    LeftPickups,
    MemoryPickups,
    PickupLimits,
    PickupRefusal,
    PickupStore,
    SentPickups,
    StoredConsole,
    StoredPickup,
)
from lantern.server.rankings import Rankings
from lantern.server.saves import (
    FileSaveStore,
    LineageSaveStore,
    MemorySaveStore,
    SaveLimits,
    SaveStore,
    UploadSession,
)
from lantern.server.secrets_file import SecretsFile, SecretsSchemaError
from lantern.server.sources import SourceNamer, SourceQuery, spread
from lantern.server.sqlite_accounts import AccountsSchemaError, SqliteAccounts
from lantern.server.sqlite_activity import SqliteActivity
from lantern.server.sqlite_events import SqliteEventHub
from lantern.server.sqlite_groups import SqliteGroups
from lantern.server.sqlite_journal import SqliteJournal
from lantern.server.sqlite_messages import SqliteMessages
from lantern.server.sqlite_pickups import SqlitePickups
from lantern.server.sqlite_requests import SqliteRequests
from lantern.server.sqlite_sync import SqliteSync
from lantern.server.sqlite_telemetry import SqliteTelemetry
from lantern.server.telemetry import (
    MemoryTelemetry,
    StoredTelemetry,
    TelemetryHistory,
    TelemetryRecords,
    TelemetrySettings,
    TelemetryStore,
)
from lantern.server.title_requests import (
    MemoryRequests,
    RequestAnswers,
    RequestDecider,
    RequestStore,
    StoredRequest,
)
from lantern.server.views import View, Viewer

__all__ = [
    "DELTAS_MAX",
    "DELTAS_MIN",
    "UNSET",
    "Account",
    "AccountError",
    "Accounts",
    "AccountsSchemaError",
    "ActivityStore",
    "AppBackupLimits",
    "AppBackupStore",
    "Authenticate",
    "ChangeLog",
    "CheatWriter",
    "ChunkSource",
    "CompanionAsk",
    "CompanionAway",
    "CompanionBook",
    "CompanionCode",
    "Cursors",
    "Deprecated",
    "Device",
    "DiscoveryResponder",
    "FileAppBackups",
    "FileLine",
    "FileRef",
    "FileSaveStore",
    "GroupStore",
    "Invitation",
    "Journal",
    "LanternApp",
    "LeftPickups",
    "Library",
    "Limiter",
    "LineCaller",
    "LineFile",
    "LineageSaveStore",
    "Maintenance",
    "MediaSource",
    "MemoryAccounts",
    "MemoryActivity",
    "MemoryAppBackups",
    "MemoryGroups",
    "MemoryLibrary",
    "MemoryMessages",
    "MemoryOffline",
    "MemoryPickups",
    "MemoryRequests",
    "MemorySaveStore",
    "MemoryTelemetry",
    "MessageLimits",
    "MessageParts",
    "MessageStore",
    "MirrorNamer",
    "MirrorQuery",
    "OfflineSettings",
    "OfflineStore",
    "Pace",
    "PaceQuery",
    "Pacer",
    "PairingDesk",
    "Pending",
    "PickupLimits",
    "PickupRefusal",
    "PickupStore",
    "Planned",
    "ProblemError",
    "Rankings",
    "Recipient",
    "RequestAnswers",
    "RequestDecider",
    "RequestStore",
    "SaveLimits",
    "SaveStore",
    "Sealer",
    "SecretsFile",
    "SecretsSchemaError",
    "SectionSource",
    "SentPickups",
    "ServerAbout",
    "ServerRequest",
    "ServerResponse",
    "SinceTokens",
    "SourceNamer",
    "SourceQuery",
    "SqliteAccounts",
    "SqliteActivity",
    "SqliteEventHub",
    "SqliteGroups",
    "SqliteJournal",
    "SqliteMessages",
    "SqliteOffline",
    "SqlitePickups",
    "SqliteRequests",
    "SqliteSync",
    "SqliteTelemetry",
    "StoredActivity",
    "StoredAppBackup",
    "StoredConsole",
    "StoredGroupDocument",
    "StoredImage",
    "StoredMessage",
    "StoredPickup",
    "StoredRequest",
    "StoredTelemetry",
    "Subject",
    "Suspension",
    "Target",
    "TelemetryHistory",
    "TelemetryRecords",
    "TelemetrySettings",
    "TelemetryStore",
    "UploadSession",
    "User",
    "View",
    "Viewer",
    "advertise_dnssd",
    "approval_page",
    "check_content_digest",
    "check_homebrew",
    "discovery_reply",
    "file_response",
    "json_response",
    "make_package",
    "missing",
    "page_size",
    "parse_range",
    "platform_of",
    "problem_response",
    "read_document",
    "spread",
    "zip_manifest",
]
