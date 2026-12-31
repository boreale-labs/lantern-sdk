/**
 * lantern-protocol/server: the server toolkit for Node, what a server author
 * needs to add Lantern to an existing app. LanternApp answers the routes over a
 * Library the app implements (MemoryLibrary is one: sections and cheat writes
 * included) and, with an Accounts store (MemoryAccounts is one), pairs
 * devices, checks signed requests, redeems invitations, applies rating caps,
 * answers the administration API (deleting accounts included), streams
 * events, signs grants, serves chunk indexes (differential updates, § 22),
 * answers a browser's page (CORS, § 2.5), and keeps sync data, save backups (encrypted ones as
 * sent; MemorySaveStore, FileSaveStore), the apps' own backups (§ 9.5, encrypted on
 * the device; MemoryAppBackupStore, FileAppBackupStore), requests (MemoryRequestStore), each
 * account's activity (MemoryActivityStore), what one account's devices leave each other, sealed (§ 28,
 * MemoryGroupStore), its messages with the
 * administrators (MemoryMessageStore) and what its consoles say of themselves
 * once their user agreed (telemetry, MemoryTelemetryStore), from which it
 * ranks its games (countRankings());
 * PeerServer is a console's sharing (§ 19.4), or a mirror that asks for a
 * grant (§ 19.7), which a server names in its grants (spread()). The
 * pieces it is made of (problem+json, cursors, files with ranges and digests,
 * the platform filter, the pairing desk, LAN discovery) are usable on their own.
 */

export { type MissingFilters, missing } from "../missing.ts";
export * from "../variants.ts";
export { APP_BACKUP_PARTS, type AppBackupParts } from "../vocabulary.ts";
export { type AboutInit, type LocalText, ServerAbout } from "./about.ts";
export {
  ACCOUNT_NAME,
  AccountError,
  type Accounts,
  CODE_ALPHABET,
  type Device,
  type Hold,
  type Invitation,
  type IssueOptions,
  isFrozen,
  keySuspended,
  MemoryAccounts,
  newCode,
  newToken,
  orderedScopes,
  SCOPES,
  type Suspension,
  suspensionOver,
  tokenHash,
  typedCode,
  type User,
  utc,
} from "./accounts.ts";
export {
  ACTIVITY_DAYS,
  ACTIVITY_DAYS_LIMIT,
  ACTIVITY_LIMIT,
  type ActivityStore,
  MemoryActivityStore,
  type NewActivity,
  newActivityId,
  type StoredActivity,
  sameDownload,
} from "./activity.ts";
export { type AdapterOptions, fetchHandler, listen, nodeHandler } from "./adapters.ts";
export { CHEAT_BODY, checkContentDigest, LanternApp, type LanternAppOptions } from "./app.ts";
export {
  APP_BACKUPS_MODES,
  type AppBackupLimits,
  type AppBackupStore,
  type AppBackupsMode,
  appBackupLimits,
  FileAppBackupStore,
  MemoryAppBackupStore,
  newAppBackupId,
  type StoredAppBackup,
} from "./app_backups.ts";
export { SERVICE_LEVELS, type ServiceLevel, type ServiceLevels } from "./app_common.ts";
export type { WriteMessageOptions, WriteToConsolesOptions } from "./app_messages.ts";
export { archiveConsole, packageConsoles } from "./consoles.ts";
export { Deprecated, type DeprecatedOptions } from "./deprecation.ts";
export { DiscoveryResponder, discoveryReply, isLocalAddress } from "./discovery.ts";
export { advertiseDnssd, DnssdAdvertiser, type DnssdOptions, instanceLabel, localAddresses } from "./dnssd.ts";
export {
  type Audience,
  EVENT_SCOPES,
  EventHub,
  type HubEvent,
  type LibraryChange,
  sseEvent,
} from "./events.ts";
export { FileRef, fileResponse, parseRange } from "./files.ts";
export { type GroupStore, HOMEBREWS_LIMIT, MemoryGroupStore, type StoredGroupDocument } from "./groups.ts";
export {
  BODY_LIMIT,
  badRequest,
  cachingHeaders,
  contentCoding,
  emptyResponse,
  type FileBody,
  HttpProblem,
  htmlResponse,
  isStream,
  jsonResponse,
  notFound,
  platformOf,
  problemResponse,
  readDocument,
  ServerRequest,
  type ServerResponse,
  type StreamBody,
} from "./http.ts";
export {
  type Account,
  type Authenticate,
  type ChangeLog,
  type CheatInit,
  checkHomebrew,
  DELTAS_MAX,
  DELTAS_MIN,
  type Journal,
  LIBRARY_FAMILIES,
  type Library,
  MemoryJournal,
  MemoryLibrary,
  makePackage,
  zipManifest,
} from "./library.ts";
export type { FileLine, LineCaller, LineFile } from "./line.ts";
export { Maintenance, type MaintenanceListener, type PlannedMaintenance } from "./maintenance.ts";
export { type MessageParts, messageParts } from "./message_parts.ts";
export {
  MemoryMessageStore,
  type MessageLimits,
  type MessageStore,
  messageLimits,
  type NewMessage,
  newMessageId,
  type Recipient,
  type StoredImage,
  type StoredMessage,
  type Subject,
  sameContent,
  type Target,
} from "./messages.ts";
export {
  type KeptStoredPermit,
  MemoryOfflineStore,
  type MirrorNamer,
  type MirrorQuery,
  newAccountValue,
  OfflineSettings,
  type OfflineState,
  type OfflineStore,
  type StoredCard,
  type StoredPermit,
} from "./offline.ts";
export type { PaceQuery, Pacer } from "./pace.ts";
export { Cursors, compareKeys, type Page, pageSize, Sealer, SinceTokens, type SortKey } from "./paging.ts";
export { approvalPage, Limiter, PairingDesk, type Pending, SuspendedKey, slowDown } from "./pairing.ts";
export { OfflineLink, type PeerOptions, PeerServer, peerFiles } from "./peer.ts";
export { type Caller, TrustedProxies } from "./proxies.ts";
export {
  countRankings,
  FEWEST_APPS,
  type Game,
  type GameDownload,
  gameKey,
  MOST_APPS,
  type NamedGame,
  PERIOD_WEEKS,
  PLAYED_MINUTES,
  periodOf,
  RANKING_TITLES,
  type Rankings,
  rankingsDoc,
  rankingsOf,
  type Shared,
} from "./rankings.ts";
export {
  MemoryRequestStore,
  REQUEST_STATUSES,
  type RequestStatus,
  type RequestStore,
  type StoredRequest,
} from "./requests.ts";
export {
  FileSaveStore,
  MemorySaveStore,
  type SaveFields,
  type SaveStore,
  type StoredSave,
  saveContentType,
  type UploadState,
} from "./saves.ts";
export { type SourceNamer, type SourceQuery, spread } from "./sources.ts";
export { MemorySyncStore, publicItem, type SentItem, type StoredItem, type SyncStore } from "./sync.ts";
export {
  chosen as telemetryChosen,
  GRACE_MS as TELEMETRY_GRACE_MS,
  held as telemetryHeld,
  historyOf,
  lacking as telemetryLacking,
  MemoryTelemetryStore,
  meets as telemetryMeets,
  type StoredTelemetry,
  TELEMETRY_MOST,
  type TelemetryAccounts,
  type TelemetryChange,
  type TelemetryHistory,
  type TelemetryKey,
  TelemetryRecords,
  type TelemetrySender,
  type TelemetrySettings,
  type TelemetryStore,
  telemetrySettings,
} from "./telemetry.ts";
export { readZip, writeZip, type ZipFile } from "./zip.ts";
