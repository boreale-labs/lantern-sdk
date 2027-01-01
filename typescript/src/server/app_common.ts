import { createHash } from "node:crypto";
import type { RequirableService } from "../asks.ts";
import { DocumentError } from "../base.ts";
import { fromBase64 } from "../bytes.ts";
import { digestSha256 } from "../digest.ts";
import * as e2e from "../e2e.ts";
import * as ed25519 from "../ed25519.ts";
import type { ClientApp, Encryption, RatingCap } from "../generated/models.ts";
import { NAME, printable } from "../limits.ts";
import type { Check } from "../model.ts";
import * as ratings from "../ratings.ts";
import { WORDS_MAX } from "../variants.ts";
import type { AppBackupParts } from "../vocabulary.ts";
import type { LocalText, ServerAbout } from "./about.ts";
import { type Accounts, parseTime, type Suspension, suspensionOver, utc } from "./accounts.ts";
import type { ActivityStore } from "./activity.ts";
import type { AppBackupLimits, AppBackupStore, AppBackupsMode } from "./app_backups.ts";
import type { Deprecated } from "./deprecation.ts";
import type { EventHub } from "./events.ts";
import type { GroupStore } from "./groups.ts";
import { badRequest, HttpProblem, notFound, type ServerRequest, type ServerResponse } from "./http.ts";
import type { Account, Authenticate } from "./library.ts";
import type { FileLine } from "./line.ts";
import type { Maintenance } from "./maintenance.ts";
import type { MessageParts } from "./message_parts.ts";
import type { MessageLimits, MessageStore } from "./messages.ts";
import type { MirrorNamer, OfflineSettings, OfflineStore } from "./offline.ts";
import type { Pacer } from "./pace.ts";
import type { RequestStore } from "./requests.ts";
import type { SaveStore } from "./saves.ts";
import type { SourceNamer } from "./sources.ts";
import type { SyncStore } from "./sync.ts";
import type { TelemetrySettings, TelemetryStore } from "./telemetry.ts";

export const SCOPE_OF: Readonly<Record<string, string>> = {
  library: "library",
  files: "library", // not a family of `features`: see servesFiles()
  titles: "library",
  changes: "library",
  sections: "library",
  homebrew: "library",
  deltas: "library",
  cheats: "cheats",
  saves: "saves",
  encrypted_saves: "saves",
  requests: "requests",
  admin: "admin",
  "admin.messages": "admin",
  "admin.messages.image": "admin",
  peers: "library",
  sync: "sync.read",
  "account.read": "account",
  messages: "messages",
  app_backups: "app_backups",
  telemetry: "account",
  queue: "library",
  offline: "library",
  groups: "groups",
};
/** Browsers (SPEC.md § 2.5): an origin's form, what a preflight may ask for and what a page may read of an answer. */
export const ORIGIN = /^https?:\/\/(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$/;
export const CORS_METHODS = "GET, HEAD, POST, PUT, PATCH, DELETE";
export const CORS_HEADERS = [
  "Authorization",
  "Content-Type",
  "Content-Digest",
  "Signature",
  "Signature-Input",
  "Accept-Schema",
  "Lantern-Platform",
  "Lantern-Queue",
  "Lantern-Save-Kind",
  "Lantern-Save-Slot",
  "Lantern-Game-Version",
  "Lantern-Profile",
  "Lantern-Note",
  "Lantern-Save-Encryption",
  "Lantern-Save-Parents",
  "Lantern-Save-Sealed",
  "Lantern-App-Backup-Parts",
  "Lantern-App-Version",
  "Upload-Offset",
  "If-Match",
  "If-None-Match",
  "If-Range",
  "Range",
  "Last-Event-ID",
];
export const CORS_EXPOSED = [
  "Date",
  "ETag",
  "Content-Range",
  "Accept-Ranges",
  "Repr-Digest",
  "Retry-After",
  "WWW-Authenticate",
  "Accept-Signature",
  "Upload-Offset",
  "Upload-Length",
  "Lantern-Chunk-Size",
  "Allow",
  "Deprecation",
  "Sunset",
  "Link",
  "Lantern-Pace",
].join(", ");
export const CORS_MAX_AGE = 600;
/** How long an invitation may live (SPEC.md § 5.5), and how many may wait at once. */
export const INVITATION_DAYS = 30;
export const INVITATIONS_LIMIT = 1000;
export const APP_SORTS = ["name", "added", "release"];
/** The families kept per account: never offered without a token. */
export const ACCOUNT_FAMILIES = new Set([
  "admin",
  "admin.messages",
  "admin.messages.image",
  "messages.image",
  "sign_out",
  "sync",
  "saves",
  "encrypted_saves",
  "requests",
  "account",
  "account.read",
  "messages",
  "app_backups",
  "telemetry",
  "offline",
  "groups",
]);
/** Save kinds (SPEC.md § 9.1), and a slot's form. */
export const SAVE_KINDS = ["account", "device", "bcat", "cache", "other"];
export const SLOT = /^[A-Za-z0-9._-]{1,64}$/;
/** An upload's life, and how many an account may have open at once. */
export const UPLOAD_HOURS = 24;
export const UPLOADS_OPEN = 16;
/** Open requests an account may have at once. */
export const REQUESTS_OPEN = 1000;
/** A cheat set's document: its text (1 MiB at most, SPEC.md § 13), escaped in JSON. */
export const CHEAT_BODY = 3 << 20;
/** A cheat set's source: letters and digits, spaces and . ' ( ) -, a letter or a digit first, none last. */
export const CHEAT_SOURCE = /^[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}]|[ .'()-]){0,63}(?<! )$/u;
/** A line of Atmosphère's and Luma3DS's cheat formats (Annex A.1, A.2): a [name], a {master}, or words of 8 hex digits. */
export const CHEAT_LINE = /^\s*(?:\[[^\]]{0,255}\]|\{[^}]{0,255}\}|[0-9A-Fa-f]{8}(?:\s+[0-9A-Fa-f]{8})*)?\s*$/;
export const CHEAT_HEX = ["switch", "3ds"];

export type Handler = (request: ServerRequest, account: Account, args: string[]) => Promise<ServerResponse>;

export interface Route {
  pattern: string[];
  methods: string[];
  family: string;
  handler: string;
}

export const ROUTES: Route[] = [
  { pattern: ["apps"], methods: ["GET", "HEAD"], family: "library", handler: "hApps" },
  { pattern: ["apps", "missing"], methods: ["POST"], family: "library", handler: "hMissing" },
  { pattern: ["files", "{}"], methods: ["GET", "HEAD"], family: "files", handler: "hFile" },
  { pattern: ["changes"], methods: ["GET", "HEAD"], family: "changes|events", handler: "hChanges" },
  { pattern: ["events"], methods: ["GET"], family: "events", handler: "hEvents" },
  { pattern: ["queue"], methods: ["GET", "HEAD", "DELETE"], family: "queue", handler: "hQueue" },
  { pattern: ["queue", "pass"], methods: ["PUT"], family: "queue", handler: "hQueuePass" },
  { pattern: ["grants", "sha256", "{}"], methods: ["GET", "HEAD"], family: "peers", handler: "hGrant" },
  { pattern: ["chunks", "sha256", "{}"], methods: ["GET", "HEAD"], family: "deltas", handler: "hChunks" },
  { pattern: ["groups", "{}"], methods: ["POST"], family: "groups", handler: "hGroupExchange" },
  { pattern: ["groups", "{}"], methods: ["DELETE"], family: "groups", handler: "hGroupErase" },
  { pattern: ["groups", "{}", "devices", "current"], methods: ["DELETE"], family: "groups", handler: "hGroupLeave" },
  { pattern: ["offline"], methods: ["GET", "HEAD"], family: "offline", handler: "hOffline" },
  { pattern: ["offline", "files", "{}"], methods: ["GET", "HEAD"], family: "offline", handler: "hOfflineFiles" },
  { pattern: ["offline", "withdrawn"], methods: ["GET", "HEAD"], family: "offline", handler: "hOfflineWithdrawn" },
  { pattern: ["offline", "card"], methods: ["PUT", "DELETE"], family: "offline", handler: "hOfflineCard" },
  { pattern: ["sync"], methods: ["GET", "HEAD", "DELETE"], family: "sync", handler: "hSync" },
  { pattern: ["sync", "{}"], methods: ["GET", "HEAD", "PATCH", "DELETE"], family: "sync", handler: "hSyncCollection" },
  { pattern: ["media", "{}"], methods: ["GET", "HEAD"], family: "titles", handler: "hMedia" },
  { pattern: ["titles"], methods: ["GET", "HEAD"], family: "titles", handler: "hTitles" },
  { pattern: ["titles", "changes"], methods: ["GET", "HEAD"], family: "titles", handler: "hTitleChanges" },
  { pattern: ["titles", "{}"], methods: ["GET", "HEAD"], family: "titles", handler: "hTitle" },
  { pattern: ["homebrew"], methods: ["GET", "HEAD"], family: "homebrew", handler: "hHomebrewList" },
  { pattern: ["homebrew", "updates"], methods: ["POST"], family: "homebrew", handler: "hHomebrewUpdates" },
  { pattern: ["homebrew", "{}"], methods: ["GET", "HEAD"], family: "homebrew", handler: "hHomebrewEntry" },
  { pattern: ["sections"], methods: ["GET", "HEAD"], family: "sections", handler: "hSections" },
  { pattern: ["cheats"], methods: ["GET", "HEAD"], family: "cheats", handler: "hCheats" },
  { pattern: ["cheats"], methods: ["POST"], family: "cheats", handler: "hCheatPost" },
  { pattern: ["cheats", "{}"], methods: ["GET", "HEAD"], family: "cheats", handler: "hCheatText" },
  { pattern: ["cheats", "{}"], methods: ["PUT", "DELETE"], family: "cheats", handler: "hCheatWrite" },
  { pattern: ["saves"], methods: ["GET", "HEAD"], family: "saves", handler: "hSaves" },
  { pattern: ["saves", "{}"], methods: ["POST"], family: "saves", handler: "hSavePost" },
  { pattern: ["saves", "{}", "uploads"], methods: ["POST"], family: "saves", handler: "hUploadOpen" },
  { pattern: ["saves", "{}", "{}"], methods: ["GET", "HEAD", "DELETE"], family: "saves", handler: "hSave" },
  { pattern: ["uploads", "{}"], methods: ["HEAD", "PATCH", "DELETE"], family: "saves", handler: "hUpload" },
  { pattern: ["app-backups"], methods: ["GET", "HEAD"], family: "app_backups", handler: "hAppBackups" },
  { pattern: ["app-backups", "{}"], methods: ["POST"], family: "app_backups", handler: "hAppBackupPost" },
  { pattern: ["app-backups", "{}"], methods: ["DELETE"], family: "app_backups", handler: "hAppBackupsErase" },
  {
    pattern: ["app-backups", "{}", "{}"],
    methods: ["GET", "HEAD", "DELETE"],
    family: "app_backups",
    handler: "hAppBackup",
  },
  { pattern: ["requests"], methods: ["GET", "HEAD", "POST"], family: "requests", handler: "hRequests" },
  { pattern: ["requests", "{}"], methods: ["DELETE"], family: "requests", handler: "hRequest" },
  { pattern: ["server", "icon", "{}"], methods: ["GET", "HEAD"], family: "icon", handler: "hServerIcon" },
  { pattern: ["account"], methods: ["GET", "HEAD"], family: "account", handler: "hAccount" },
  { pattern: ["account"], methods: ["PATCH"], family: "messages", handler: "hAccountUpdate" },
  { pattern: ["account", "devices"], methods: ["GET", "HEAD"], family: "account.read", handler: "hAccountDevices" },
  {
    pattern: ["account", "devices", "current"],
    methods: ["PATCH"],
    family: "account",
    handler: "hAccountDeviceUpdate",
  },
  { pattern: ["account", "devices", "current"], methods: ["DELETE"], family: "sign_out", handler: "hAccountSignOut" },
  {
    pattern: ["account", "activity"],
    methods: ["GET", "HEAD", "DELETE"],
    family: "account.read",
    handler: "hAccountActivity",
  },
  { pattern: ["messages"], methods: ["GET", "HEAD", "POST"], family: "messages", handler: "hMessages" },
  { pattern: ["messages", "read"], methods: ["POST"], family: "messages", handler: "hMessagesRead" },
  { pattern: ["messages", "{}"], methods: ["DELETE"], family: "messages", handler: "hMessageDelete" },
  { pattern: ["messages", "{}", "answer"], methods: ["PUT"], family: "messages", handler: "hMessageAnswer" },
  {
    pattern: ["messages", "images", "{}"],
    methods: ["GET", "HEAD"],
    family: "messages.image",
    handler: "hMessageImage",
  },
  {
    pattern: ["admin", "messages"],
    methods: ["GET", "HEAD", "POST"],
    family: "admin.messages",
    handler: "hAdminMessages",
  },
  {
    pattern: ["admin", "messages", "{}", "recipients"],
    methods: ["GET", "HEAD"],
    family: "admin.messages",
    handler: "hAdminMessageRecipients",
  },
  {
    pattern: ["admin", "messages", "images", "{}"],
    methods: ["PUT"],
    family: "admin.messages.image",
    handler: "hAdminMessageImage",
  },
  { pattern: ["telemetry"], methods: ["GET", "HEAD", "DELETE"], family: "telemetry", handler: "hTelemetry" },
  {
    pattern: ["telemetry", "{}", "{}"],
    methods: ["GET", "HEAD", "PUT", "DELETE"],
    family: "telemetry",
    handler: "hTelemetryOne",
  },
  { pattern: ["telemetry", "{}", "{}", "{}"], methods: ["DELETE"], family: "telemetry", handler: "hTelemetryChoice" },
  { pattern: ["pairing"], methods: ["POST"], family: "pairing", handler: "hPairStart" },
  { pattern: ["pairing", "{}"], methods: ["GET"], family: "pairing", handler: "hPairPoll" },
  { pattern: ["admin", "users"], methods: ["GET", "HEAD", "POST"], family: "admin", handler: "hAdminUsers" },
  { pattern: ["admin", "users", "{}"], methods: ["PATCH", "DELETE"], family: "admin", handler: "hAdminUser" },
  { pattern: ["admin", "devices"], methods: ["GET", "HEAD"], family: "admin", handler: "hAdminDevices" },
  { pattern: ["admin", "devices", "{}"], methods: ["DELETE"], family: "admin", handler: "hAdminDevice" },
  { pattern: ["admin", "pairings"], methods: ["GET", "HEAD"], family: "admin", handler: "hAdminPairings" },
  { pattern: ["admin", "pairings", "{}"], methods: ["POST"], family: "admin", handler: "hAdminPairing" },
  { pattern: ["admin", "requests"], methods: ["GET", "HEAD"], family: "admin", handler: "hAdminRequests" },
  { pattern: ["admin", "requests", "{}"], methods: ["POST"], family: "admin", handler: "hAdminRequest" },
  {
    pattern: ["admin", "invitations"],
    methods: ["GET", "HEAD", "POST"],
    family: "admin",
    handler: "hAdminInvitations",
  },
  { pattern: ["admin", "invitations", "{}"], methods: ["DELETE"], family: "admin", handler: "hAdminInvitation" },
];

export function epoch(text: string | undefined): number | undefined {
  const t = text !== undefined ? Date.parse(text) : Number.NaN;
  return Number.isNaN(t) ? undefined : Math.trunc(t / 1000);
}

export function dayOf(text: string | undefined): number | undefined {
  if (text === undefined || !/^\d{4}-\d{2}-\d{2}$/.test(text)) return undefined;
  const t = Date.parse(`${text}T00:00:00Z`);
  return Number.isNaN(t) ? undefined : Math.trunc(t / 86400000);
}

export function fold(text: string | undefined): string {
  return (text ?? "").toLowerCase();
}

export function parse<T>(check: Check<T>, doc: unknown, what: string): T {
  try {
    return check(doc, "the body");
  } catch (e) {
    if (e instanceof DocumentError) throw badRequest(`${what}: ${e.message}`);
    throw e;
  }
}

/** An optional array of a request, as a list of words of `pattern`: undefined when absent; 400 above 16 words or on a bad one (SPEC.md § 6.3). */
export function wordList(words: string[] | undefined, name: string, pattern: RegExp): string[] | undefined {
  if (words === undefined) return undefined;
  if (words.length > WORDS_MAX || words.some((w) => !pattern.test(w)))
    throw badRequest(`${name} is an array of at most ${WORDS_MAX} words of the form ${pattern.source}.`);
  return words;
}

export function one<T>(found: T[], what: string): T {
  const [first] = found;
  if (first === undefined) throw notFound(`No such ${what} on this server.`);
  if (found.length > 1) throw badRequest("Several platforms have it: name one (Lantern-Platform).");
  return first;
}

export function cap(value: RatingCap | undefined): RatingCap | undefined {
  if (value === undefined) return undefined;
  const problem = ratings.capProblem(value);
  if (problem !== undefined) throw badRequest(`${problem} (SPEC.md § 5.6).`);
  return value;
}

/** The longest reason of a suspension, in bytes of UTF-8 (SPEC.md § 5.11). */
const REASON_SIZE = 512;
const LANGUAGE_TAG = /^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$/;

/** `account.suspension`: what the operator wrote for the one suspended to read, and no more. */
export function suspensionDoc(kept: Suspension): Record<string, unknown> {
  const doc: Record<string, unknown> = { of: kept.of ?? "account" };
  for (const name of ["reason", "language", "until"] as const) if (kept[name] !== undefined) doc[name] = kept[name];
  return doc;
}

/** Whether `text` is a reason: not blank, short enough, a line feed its only control character. */
function isReason(text: unknown): text is string {
  return (
    typeof text === "string" &&
    text.trim() !== "" &&
    Buffer.byteLength(text) <= REASON_SIZE &&
    !/[\p{Cc}\p{Cs}]/u.test(text.replaceAll("\n", ""))
  );
}

/** Whether `text` is a time to come, as 2026-12-07T00:00:00Z. */
function isUntil(text: unknown): text is string {
  if (typeof text !== "string") return false;
  const time = parseTime(text);
  // A day that is not one of its month would be read as another.
  return time !== undefined && utc(new Date(time)) === text && !suspensionOver({ until: text });
}

/** The `suspension` an administrator gives with `state: frozen`; 400 on another form (L-5.11-3). */
export function suspensionGiven(value: unknown): Suspension {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw badRequest("suspension is an object (SPEC.md § 5.11).");
  const { reason, language, until, messages } = value as Record<string, unknown>;
  const out: Suspension = {};
  if (reason != null) {
    if (!isReason(reason))
      throw badRequest(`reason is a text of 1 to ${REASON_SIZE} bytes, a line feed its only control character.`);
    out.reason = reason;
  }
  if (language != null) {
    if (typeof language !== "string" || language.length > 35 || !LANGUAGE_TAG.test(language))
      throw badRequest("language is a language tag.");
    out.language = language;
  }
  if (until != null) {
    if (!isUntil(until)) throw badRequest("until is a time to come, as 2026-12-07T00:00:00Z.");
    out.until = until;
  }
  if (messages != null) {
    if (typeof messages !== "boolean") throw badRequest("messages is true or false.");
    if (!messages) out.messages = false;
  }
  return out;
}

/** A device's public key from a pairing request (SPEC.md § 5.4): 400 unless it decodes canonically and is not of small order. */
export function deviceKey(alg: string, publicKey: string): Uint8Array {
  const raw = fromBase64(publicKey) ?? new Uint8Array();
  if (alg !== "ed25519" || !ed25519.isPublicKey(raw)) {
    throw badRequest("key is {alg: ed25519, public_key: the 32 bytes of an Ed25519 key, base64}.");
  }
  return raw;
}

/** Text of a header in UTF-8, percent-encoded (SPEC.md § 9.2), within `limit` bytes and without control characters. */
export function headerText(request: ServerRequest, name: string, limit: number): string | undefined {
  const raw = request.header(name);
  if (raw === undefined) return undefined;
  let value: string;
  try {
    value = decodeURIComponent(raw.trim());
  } catch {
    throw badRequest(`${name} is UTF-8, percent-encoded.`);
  }
  if (!plain(value, limit)) throw badRequest(`${name}: ${limit} bytes at most, without control characters.`);
  return value || undefined;
}

/** Whether `text` is within `limit` UTF-8 bytes, on one line, without control characters. */
export function plain(text: string, limit: number): boolean {
  return printable(text, limit) === text && !text.includes("\n");
}

/** A device's name as its user gives it (SPEC.md § 5.2, § 5.8), or 400. */
export function deviceName(value: string): string {
  const name = value.trim();
  if (!name || !plain(name, NAME) || Buffer.byteLength(value) > NAME)
    throw badRequest("device is the device's name, 512 bytes at most, without control characters.");
  return name;
}

/** What a client says of itself (SPEC.md § 5.2), or 400. */
export function clientApp(app: ClientApp | undefined): ClientApp | undefined {
  if (app === undefined) return undefined;
  if ([app.name, app.version].some((t) => !t.trim() || !plain(t, NAME)))
    throw badRequest("app is {name, version}, two texts of 512 bytes at most, without control characters.");
  return { name: app.name.trim(), version: app.version.trim() };
}

/** A backup's encryption (SPEC.md § 9.4): {scheme lantern-save-e2e-1, key_id}; 400 otherwise. */
export function encryptionOf(value: { scheme?: unknown; key_id?: unknown }): Encryption {
  if (value.scheme !== e2e.SCHEME || typeof value.key_id !== "string" || !e2e.KEY_ID.test(value.key_id))
    throw badRequest(`encryption is {scheme: ${e2e.SCHEME}, key_id: 16 lower-case hex digits} (SPEC.md § 9.4).`);
  return { scheme: e2e.SCHEME, key_id: value.key_id };
}

/** What Lantern-Save-Encryption says, `<scheme>; key_id=<id>`, of whatever scheme and form. */
export function encryptionField(header: string): { scheme: string; key_id: string | undefined } {
  const [scheme = "", ...params] = header.split(";");
  let keyId: string | undefined;
  for (const p of params) {
    const eq = p.indexOf("=");
    if (eq > 0 && p.slice(0, eq).trim() === "key_id") keyId = p.slice(eq + 1).trim();
  }
  return { scheme: scheme.trim(), key_id: keyId };
}

/** Lantern-Save-Encryption: lantern-save-e2e-1; key_id=<16 hex> (SPEC.md § 9.4). */
export function encryptionHeader(header: string): Encryption {
  return encryptionOf(encryptionField(header));
}

/** The bytes a backup begins with: a zip's (in clear), or lantern-save-e2e-1's header and key id (SPEC.md § 9.4). */
export function archiveStarts(start: Uint8Array, encryption: Encryption | undefined, whole: boolean): boolean {
  const same = (expected: Uint8Array): boolean => {
    const n = whole ? expected.length : Math.min(expected.length, start.length);
    return start.length >= n && expected.subarray(0, n).every((b, i) => start[i] === b);
  };
  if (encryption !== undefined) {
    const expected = new Uint8Array(16);
    expected.set(e2e.MAGIC);
    expected.set(Buffer.from(encryption.key_id, "hex"), 8);
    return same(expected);
  }
  return same(new Uint8Array([0x50, 0x4b, 3, 4])) || same(new Uint8Array([0x50, 0x4b, 5, 6]));
}

/** The levels a server's owner gives a service that may be required (SPEC.md § 5.12). */
export const SERVICE_LEVELS = ["optional", "proposed", "required"] as const;
export type ServiceLevel = (typeof SERVICE_LEVELS)[number];
/** The level of each service an owner sets, by its family's name; `groups` is never `required` (SPEC.md § 28). */
export type ServiceLevels = Readonly<Partial<Record<RequirableService | "groups", ServiceLevel>>>;

/** One exchange of a group: 16 documents in base64, and room. */
export const GROUP_BODY = 512 * 1024;

/** A body against its Content-Digest (RFC 9530): 400 when it is not one this server reads, 422 `digest_mismatch` when it does not match. */
export function checkContentDigest(request: ServerRequest): void {
  const header = request.header("Content-Digest");
  if (header === undefined) return;
  const announced = digestSha256(header);
  if (announced === undefined) throw badRequest("Content-Digest gives no sha-256 this server reads.");
  if (announced !== createHash("sha256").update(request.body).digest("hex")) {
    throw new HttpProblem(422, "digest_mismatch", "The body does not match its Content-Digest.", {
      title: "Digest mismatch",
    });
  }
}

export interface LanternAppOptions {
  /** The server's UUID, which never changes. */
  uid: string;
  /** What clients show. */
  name: string;
  base?: string;
  software?: [string, string];
  /** A line for the users of the server, in `language`, or by language. */
  motd?: LocalText;
  /** The language of the server's texts given as one string (`en`). */
  language?: string;
  /** What the server says of itself (SPEC.md § 4.2), its icon served without a token. Public. */
  about?: ServerAbout;
  /** Without `accounts`: resolves a request's Authorization to an Account, or undefined (401). */
  authenticate?: Authenticate;
  /** Whether a caller without credentials gets `anonymousScopes` (true) or nothing (false). */
  public?: boolean;
  anonymousScopes?: readonly string[];
  /** limits.page_size, 1 to 1000 (SPEC.md § 13). */
  pageLimit?: number;
  defaultPageSize?: number;
  /** Seals cursors and since tokens: the same for every process of the server, kept across restarts. */
  secret?: Uint8Array;
  cursorLifetime?: number;
  /** The platforms of the handshake, when the library should not decide them. */
  platforms?: readonly string[];
  /** The server's accounts, devices and invitations: LanternApp pairs devices and issues their tokens. */
  accounts?: Accounts;
  /** Issue and take only tokens bound to a device key (SPEC.md § 5.4). */
  boundOnly?: boolean;
  /** auth.skew, 60 to 900 seconds. */
  skew?: number;
  /**
   * How many signed requests are remembered against replays, for twice `skew` each: 200,000 by default, of which one
   * device holds a tenth at most. Past either, 429 `slow_down`: raise it for a server that is asked more.
   */
  nonceLimit?: number;
  /**
   * How many of them one network holds (an IPv4 address, an IPv6 /64), a quarter of `nonceLimit` by default. Raise it
   * where many devices come by one address; behind a proxy, name it instead (`trustedProxies` of the adapters). An
   * address known to be a proxy's has no such limit.
   */
  nonceNetworkLimit?: number;
  /** The server's approval page (a path on its origin, or an absolute URL), `/pair` by default. */
  verify?: string;
  /** The SHA-256 of the server's TLS key (hex), which invitation links carry when no CA vouches for it (§ 5.5). */
  spki?: string;
  /** Seconds a new token lives (none: until revoked). */
  tokenLifetime?: number;
  /** The scheme clients reach the server by, when a proxy in front of it changes it (a signature covers it). */
  scheme?: string;
  /**
   * Send `Strict-Transport-Security: max-age=31536000` (SPEC.md § 2, L-2-11). Off by default: tell the app it is
   * served over HTTPS (true, or `scheme: "https"`), as when a proxy ends TLS in front of it. `listen()` and
   * `nodeHandler()` add it to answers on a TLS socket by themselves.
   */
  hsts?: boolean;
  /** The server's approval page at `verify` (signing the user in, then `app.desk.approve()`). */
  pairPage?: (request: ServerRequest) => Promise<ServerResponse> | ServerResponse;
  /** Where a failure of the server goes (console.error by default); it answers 500 `internal`. */
  onError?: (error: unknown) => void;
  /**
   * Events (SPEC.md § 18), on by default: `heartbeat` (5 to 60 seconds, 15 by
   * default), `streams` a token holds at once (2), the longest `wait` of a long
   * poll (30 to 300, 60), `retry` (ms, 5000) and a stream's longest life
   * (`maxSeconds`, an hour). false turns the family off. `hub`: the journal of
   * events, in memory by default (`SqliteEventHub` of `lantern-protocol/node`
   * shares one between the processes of a server).
   */
  events?:
    | false
    | { hub?: EventHub; heartbeat?: number; streams?: number; wait?: number; retry?: number; maxSeconds?: number };
  /**
   * Grants (SPEC.md § 19.3): the seed (32 bytes) of the server's grant key,
   * kept with its secrets (a new key when absent, its grants then void at a
   * restart), and a grant's lifetime (at most 900 seconds; 600). Without it,
   * the family `peers` is off. `sources` names, in each grant's answer, the
   * mirrors that serve the file to its holder (§ 19.7).
   */
  peers?: { seed?: Uint8Array; lifetime?: number; sources?: SourceNamer };
  /**
   * Says of the bytes a caller gets that the server holds them back, is busy or reads them from a slower place
   * (Lantern-Pace, SPEC.md § 6.7).
   */
  pace?: Pacer;
  /**
   * The line of the application (SPEC.md § 25), asked before the bytes of a file are sent: who waits is told its place
   * with a 503 `queued`, and asks again at the time it is given. `app.turnCame()` tells a device that its turn has come.
   * LanternApp decides nothing. `app.queue` may be set, or removed, while the server runs.
   */
  queue?: FileLine;
  /**
   * What the server's owner plans, starts and ends (SPEC.md § 4.4), `app.maintenance` in any case. While it lasts, the
   * handshake says so, the routes it closes answer 503 `maintenance`, and the files begun go on for a while; every
   * stream hears when it begins, changes and ends. A host that adds routes of its own asks `app.checkOpen()` first.
   */
  maintenance?: Maintenance;
  /**
   * Permits, for when the server is away (SPEC.md § 27): where it keeps what it signed (true: MemoryOfflineStore, for
   * tests and demos; `SqliteOfflineStore` of `lantern-protocol/node` in a file). They need `accounts`, and `peers` with
   * a `seed` that is kept. Without it, the family is off.
   */
  offline?: OfflineStore | true;
  /** Whether permits are given, for how long, and whether consoles give files on them; it may change meanwhile. */
  offlineSettings?: OfflineSettings;
  /** Names the mirrors that take permits (they run a `Holder`), for a caller. */
  offlineMirrors?: MirrorNamer;
  /**
   * The SHA-256 of the files that are away for a moment, on a disk that was unplugged: they are not withdrawn. It gives
   * undefined while what the server holds is not known, as when it reads its folders: the permits then answer 503.
   */
  offlineAway?: () => Iterable<string> | undefined | Promise<Iterable<string> | undefined>;
  /** Sync (SPEC.md § 20): where it is kept (true: MemorySyncStore), and limits.sync_items (10,000). */
  sync?: SyncStore | true;
  syncItems?: number;
  /**
   * Save backups (SPEC.md § 9): where they are kept (true: MemorySaveStore;
   * FileSaveStore keeps them in a folder). Without it, the family `saves` is off.
   */
  saves?: SaveStore | true;
  /** limits.save_body, the largest backup sent in one request (4 MiB). */
  saveBody?: number;
  /** limits.save_size, the largest backup (1 GiB). */
  saveSize?: number;
  /** An upload's chunk_size (1 MiB). */
  saveChunk?: number;
  /** limits.saves_kept_per_title (10): beyond it, the oldest backups of a title are dropped. */
  savesKept?: number;
  /**
   * `limits.saves_total_size`, the bytes an account's save backups take in all (SPEC.md § 9.6): 2 GiB by default,
   * never below `saveSize`. Beyond it, 413, and no backup is dropped to make room.
   */
  savesTotalSize?: number;
  /** Encrypted backups (SPEC.md § 9.4), kept as sent: on with saves, unless false. */
  encryptedSaves?: boolean;
  /**
   * False: closed to new saves (SPEC.md § 9.1): those kept are listed, given and erased, and the handshake says
   * `limits.saves_new`. `app.savesNew` changes it while the server runs.
   */
  savesNew?: boolean;
  /**
   * What the owner proposes or requires of `app_backups`, `saves` and `groups` (never required) (SPEC.md § 5.12),
   * each `optional` by default:
   * said in the handshake's `asks`, and a required one is agreed to at pairing. `app.services` changes it while the
   * server runs.
   */
  services?: ServiceLevels;
  /**
   * One account's devices together (SPEC.md § 28): where their sealed documents are kept (true: MemoryGroupStore;
   * `SqliteGroupStore` of `lantern-protocol/node` in a file). Without it, or without encrypted saves, the family is off.
   */
  groups?: GroupStore | true;
  /** The owner's switch of the family, on by default; `app.setGroupsOn()` changes it, and off erases everything. */
  groupsOn?: boolean;
  /** False: closed to devices that keep nothing yet (`limits.groups_new`); `app.groupsNew` changes it. */
  groupsNew?: boolean;
  /** Requests (SPEC.md § 11): where they are kept (true: MemoryRequestStore). Without it, the family is off. */
  requests?: RequestStore | true;
  /**
   * What each account's devices did (SPEC.md § 5.8), for the account to read and erase: where it is kept (true:
   * MemoryActivityStore; `SqliteActivityStore` of `lantern-protocol/node` in a file). Without it nothing is kept, and
   * the account's list is empty: its routes come with `accounts` anyway.
   */
  activity?: ActivityStore | true;
  /** How many days an item is kept, 0 (none is) to 90 (30). */
  activityDays?: number;
  /**
   * Messages between the accounts and the administrators (SPEC.md § 5.9): where they are kept (true:
   * MemoryMessageStore; `SqliteMessageStore` of `lantern-protocol/node` in a file). Without it, the family is off.
   * With `telemetry`, `writeToConsoles()` writes to the accounts of the consoles chosen by it.
   */
  messages?: MessageStore | true;
  messageLimits?: Partial<MessageLimits>;
  /**
   * What the administrators' messages may hold beyond a text, and whether the accounts may say which ones they saw:
   * true for everything, or what differs from it (`{ views: false }`). Without it, a text alone.
   */
  messageParts?: Partial<MessageParts> | true;
  /**
   * The apps' own backups (SPEC.md § 9.5), encrypted on the device under a key this server never has: where they are
   * kept (true: MemoryAppBackupStore; FileAppBackupStore keeps them in a folder). `appBackupsMode` turns them on.
   */
  appBackups?: AppBackupStore | true;
  /**
   * `off` (the default: the family is at 0; what is kept stays, and is given to nobody), `open`, or `closed` (no new
   * one; those kept are listed, given and erased). `app.appBackupsMode` changes it while the server runs.
   */
  appBackupsMode?: AppBackupsMode;
  /**
   * Asks what each app's backup holds (SPEC.md § 9.5): `optional`, `proposed` or `required`. Without it (the default),
   * the server takes none of it, and erases what the store had kept, at start too. `app.setAppBackupParts()` changes it
   * while the server runs.
   */
  appBackupParts?: AppBackupParts;
  /** The largest backup, how many are kept per homebrew, platform and device, and an account's bytes in all. */
  appBackupLimits?: Partial<AppBackupLimits>;
  /**
   * What the accounts' consoles say of themselves, once their user agreed (SPEC.md § 5.10): where it is kept (true:
   * MemoryTelemetryStore; `SqliteTelemetryStore` of `lantern-protocol/node` in a file). `app.telemetry` gives it to
   * this server's own pages.
   */
  telemetry?: TelemetryStore | true;
  /**
   * The sections the server wants, every use it makes of them (none by default: telemetry is then off), its size and
   * how long it is kept; `app.telemetry.setSettings()` changes them while the server runs.
   */
  telemetrySettings?: Partial<TelemetrySettings>;
  /**
   * What the rankings are called, by kind (`most-played`, `rising`, `most-installed`, `most-downloaded`), each a text or
   * one by language: in English by default. A title says neither who nor how many (L-5.10-53).
   */
  rankingTitles?: Readonly<Record<string, LocalText>>;
  /**
   * Browsers (SPEC.md § 2.5): the origins whose pages may read this server (`https://app.example.org`: a scheme,
   * a host and a port, no path), or `["*"]` for every one. None by default: no origin is allowed until the owner
   * names it. Credentials never go in a cookie, and `Access-Control-Allow-Credentials` is never sent.
   */
  corsOrigins?: readonly string[];
  /**
   * Routes going away, by path below the base (`/v1/...`) and `Deprecated`: their answers, errors included,
   * carry `Deprecation`, `Sunset` and `Link` (SPEC.md § 3.4, L-3.4-1, L-3.4-2).
   */
  deprecated?: Readonly<Record<string, Deprecated>>;
}

/** What a stream counts, and a stream's account checked again at each wake. */
export interface Streams {
  heartbeat: number;
  streams: number;
  wait: number;
  retry: number;
  maxSeconds: number;
}

/** `text` without the slashes that end it (a loop: a regular expression on `/+$` is quadratic on a run of slashes). */
export function trimSlashes(text: string): string {
  let end = text.length;
  while (end > 0 && text[end - 1] === "/") end--;
  return text.slice(0, end);
}
