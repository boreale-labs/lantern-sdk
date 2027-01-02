import { SCHEMA } from "../base.ts";
import { utf8Length } from "../bytes.ts";
import type * as chunks from "../chunks.ts";
import type { SealedBlock } from "../e2e.ts";
import { UnexpectedResponse } from "../errors.ts";
import type { App, ChunksRef, Encryption, Maintenance, MinSystem, QueuePlace } from "../generated/models.ts";
import { quote } from "../http.ts";
import { PARENTS_MAX, SEALED_CHARS } from "../limits.ts";
import type { Check } from "../model.ts";
import type { Peer, PeerChoice, PeerPin, PeerState } from "../peers.ts";
import type { PeerPins } from "../pinning.ts";
import type { HasherFactory } from "../sha256.ts";
import type { DeviceKey } from "../signatures.ts";
import type { SystemCheck } from "../system.ts";
import type { Heard } from "../transfers.ts";
import { WORDS_MAX } from "../variants.ts";
import { CORE_ID, FAMILIES, isPlatform } from "../vocabulary.ts";
import type { DeltaReport } from "./delta.ts";
import type { MirrorMemory, OriginKind, SourceFailure } from "./route.ts";
import type { Credentials, RequestSigner, Transport } from "./transport.ts";

export const VERSION = "0.6.0"; // x-release-please-version (the SDK's one version: RELEASING.md)
export const USER_AGENT = `LanternTypeScript/${VERSION}`;
export const ERROR_BODY = 1 << 16;
export const MISSING_WANTS = ["base", "update", "dlc"] as const;
/** The `schema` this library reads, per family (sent as Accept-Schema, SPEC.md § 3.2). */
export const ACCEPT_SCHEMA = FAMILIES.map((f) => `${f}=${SCHEMA}`).join(", ");

/** A route or schema a server said is going away (SPEC.md § 3.4). */
export interface Deprecation {
  what: string;
  /** `Deprecation`: a Structured Fields date such as `@1793318400`. */
  since: string;
  sunset: string | undefined;
  link: string | undefined;
}

/** Makes the transport of a client that asked to pin a key, or to read one no CA vouches for. */
export type TransportFactory = (options: { pin?: string; verify: boolean }) => Transport;

export interface ClientOptions {
  /** `<Name>/<version>` (SPEC.md § 2); a browser sends its own whatever this says. */
  userAgent?: string;
  /** Sent as Lantern-Platform on every call (SPEC.md § 4.3). */
  platform?: string;
  /**
   * Name the platform with `?platform=` on the server's routes instead of the Lantern-Platform header, as a client
   * in a browser does (Annex A.7, L-4.3-5): the header would need a preflight before every read (SPEC.md § 2.5).
   */
  platformInQuery?: boolean;
  /** `Authorization: Bearer`, sent to the server's origin only. */
  token?: string;
  /** The device key the token is bound to: every request is then signed (SPEC.md § 5.4). */
  key?: DeviceKey;
  credentials?: Credentials;
  signer?: RequestSigner;
  transport?: Transport;
  /** A LAN server's key (SHA-256 of its SPKI, hex), pinned: needs a transport that can (NodeTransport). */
  pin?: string;
  /** false: talk to a server no CA vouches for, reading its key's fingerprint to pin it (needs NodeTransport). */
  verify?: boolean;
  /** Makes the transport for `pin` and `verify`; the `node` entry's client gives NodeTransport. */
  transportFactory?: TransportFactory;
  acceptLanguage?: string;
  /** The base path, when the handshake should not decide it. */
  base?: string;
  /** Seconds to wait for an answer, then between two chunks of its body. */
  timeout?: number;
  /** The SHA-256 downloads and uploads are hashed with (the `node` entry plugs node:crypto in). */
  hash?: HasherFactory;
  /** Make device keys extractable at pairing, so that a store can keep their seed (Node does; a browser keeps the CryptoKey). */
  extractableKeys?: boolean;
  /** Called once per deprecation a server announces (SPEC.md § 3.4); console.warn by default. */
  onDeprecation?: (deprecation: Deprecation) => void;
  /**
   * The transport of mirrors and peers (SPEC.md § 19), never the server's
   * pinned one: FetchTransport by default; the `node` entry's gives a
   * NodeTransport, which also reaches a peer's HTTPS that nobody pins.
   */
  elsewhere?: (options: {
    verify: boolean;
    /** Judges the certificate of each connection to a peer before anything is sent (SPEC.md § 19.6). */
    decide?: (spki: string) => void | Promise<void>;
  }) => Transport;
  /** Where the peers a user let this client use are pinned (SPEC.md § 19.6); in memory by default. */
  peerPins?: PeerPins;
  /**
   * Asks the user about a peer whose state asks (SPEC.md § 19.6, L-19.6-3 to 5): trust once, pin or refuse. Without
   * it, nobody can be asked (a transfer in the background) and the client refuses: the file comes from its server.
   */
  askPeer?: PeerAsker;
  /**
   * Whether this device's user opened or joined a link between two devices (SPEC.md § 19.8): its peers, at
   * 169.254.0.0/16, are then asked too, over HTTPS alone. Off unless the app says so, for the time of the transfer
   * its user chose (L-19.8-3); a peer that answers plain HTTP there is refused either way (L-19.8-2).
   */
  peerLinks?: boolean;
  /**
   * What this client learns of the mirrors its server names (SPEC.md § 19.7): which lied, and how fast each was. Its
   * own by default; clients of one server may share one.
   */
  mirrorMemory?: MirrorMemory;
  /**
   * Told of each mirror or peer that failed and was left, never with the grant; by default console.warn for one that
   * gave other bytes than the server's, console.debug for the others.
   */
  onSourceFailure?: (failure: SourceFailure) => void;
  /**
   * Hears what a server or a mirror says that slows a file (SPEC.md § 6.7), as the bytes of each request begin, and once
   * a second during a wait the server asked for. Throwing stops the download with that error.
   *
   * With it, a download waits for a server that asks to come back later (429, or 503 with Retry-After: Annex B.2);
   * without it the server's error is thrown at once, with its `retryAfter`, since nobody could stop the wait. A mirror
   * that asks for it is passed by until then in both cases.
   */
  onPace?: (heard: Heard) => void;
  /** The seconds a download waits for its server in all, without a byte, before its error is thrown (600). */
  patience?: number;
  /**
   * Asked when a maintenance of the server (SPEC.md § 4.4) stops a file, and each time it is still there once
   * `retryAfter` is over: `true` waits for it (`onPace` hears the seconds left) and goes on where the file stopped;
   * `false`, or a client without one, throws InMaintenance, and the next call goes on from what is kept.
   */
  onMaintenance?: (maintenance: Maintenance) => boolean | Promise<boolean>;
  /**
   * Asked when a server that serves so many devices at a time has a file wait (SPEC.md § 25), and each time it says
   * anew where this one stands: `true` waits, however long, and the file begins or goes on by itself; `false` gives the
   * place back and throws Queued. Without one the server is not told that this client can wait: it sends the bytes,
   * slowly while others wait.
   */
  onQueue?: (place: QueuePlace) => boolean | Promise<boolean>;
}

/** What a client tells its user about a peer in a state that asks (SPEC.md § 19.6, L-19.6-3). */
export interface PeerQuestion {
  peer: Peer;
  state: PeerState;
  /** What is wrong, in words. */
  warning: string;
  /** The choices, in order; the last, `refuse`, is the default (L-19.6-4). */
  choices: readonly PeerChoice[];
  default: PeerChoice;
  /** The fingerprint of the certificate the connection presents, absent over plain HTTP. */
  presented: string | undefined;
  /** The fingerprint the peer announces, absent when it announces none. */
  announced: string | undefined;
  /** The pin kept for the peer, when there is one. */
  pinned: PeerPin | undefined;
}

/** Asks the user; a rejection or any other answer than one of `choices` is a refusal. */
export type PeerAsker = (question: PeerQuestion) => Promise<PeerChoice> | PeerChoice;

/** One request below <base>/v1 (or the handshake, or an address a document gave), and how its answer reads. */
export interface Call<T> {
  method: string;
  what: string;
  path?: string;
  url?: string;
  wellKnown?: boolean;
  query?: [string, string][];
  body?: object;
  raw?: Uint8Array;
  headers?: Record<string, string>;
  read?: Check<T>;
  statuses?: readonly number[];
  emptyStatuses?: readonly number[];
  empty?: (status: number, headers: Headers) => T;
  /** In place of `empty`, for a status of `emptyStatuses` whose answer has a body (a pairing's 202). */
  emptyBody?: (body: Uint8Array) => T;
  anonymous?: boolean;
  signer?: RequestSigner;
  /** Told of the headers of each answer. */
  heard?: (headers: Headers) => void;
  /** Seconds to wait for the answer, when not the client's (a long poll). */
  timeout?: number;
}

export interface ListOptions {
  platform?: string;
  pageSize?: number;
  cursor?: string;
}

export interface AppsOptions extends ListOptions {
  type?: string;
  titleId?: string;
  q?: string;
  sort?: "name" | "added" | "release";
  /** Only the apps of this package format (SPEC.md § 6.2, L-6.2-7): a format no app has gives an empty list. */
  format?: string;
}

/**
 * What the device can install (SPEC.md § 6.3, L-6.3-3): `formats`, the package formats it reads, and `satisfies`, the
 * `requires` tokens it provides. Each is at most 16 words; absent, it filters nothing; empty, it leaves out everything
 * it can (an empty `satisfies` still passes the apps with no `requires`). installDecision() is the client's own check
 * of an app it is offered (L-6.1-3, L-6.1-4, L-6.1-5).
 */
export interface MissingOptions extends ListOptions {
  formats?: readonly string[] | undefined;
  satisfies?: readonly string[] | undefined;
}

export interface HomebrewOptions extends ListOptions {
  q?: string;
  kind?: string;
  genre?: string;
}

/** A file that may carry a chunk index (an app, a homebrew package). */
export type DeltaFileArg = { sha256: string; size: number; chunks?: ChunksRef | undefined };
export type RangeReader = { read: chunks.ReadRange; close(): Promise<void> };

export interface DownloadOptions {
  sha256: string;
  size: number;
  /** Go on from what the sink holds (true by default). */
  resume?: boolean;
  progress?: (done: number, total: number) => void;
}

export interface SaveOptions {
  /** A backup encrypted on the device (SPEC.md § 9.4): its scheme and key id, sent in clear. */
  encryption?: Encryption;
  kind?: string;
  slot?: string;
  gameVersionCode?: number;
  profile?: string;
  note?: string;
  platform?: string;
  /**
   * The `save_id`s of the backups this one was made from, 8 at most (SPEC.md § 9.6). An empty list says that it starts
   * a line of its own; absent, the backup says nothing of its line.
   */
  parents?: readonly string[];
  /** e2e.sealBlock()'s: what the backup says of itself, which the server cannot read. Only with `encryption`. */
  sealed?: string;
}

/** Where else a file may come from (SPEC.md § 19): mirrors its grant names, peers that hold it, its mirrors; the server last. */
export interface SourceOptions {
  /**
   * Read from the mirrors the server names in the file's grant (SPEC.md § 19.7): true by default, once the handshake of
   * a server that gives grants was read. `false` asks for no grant on their account.
   */
  named?: boolean;
  /** Try the file's own mirrors (§ 19.2) before the server (false by default). */
  mirrors?: boolean;
  /** Peers to ask first, with a grant of the server (at most 2 are read from). */
  peers?: readonly Peer[];
  /**
   * Told where the file came from (`source`: a mirror its grant names; the last that served, when there were several),
   * and why each one before it was passed by.
   */
  onSource?: (source: OriginKind, url: string, passed: { url: string; error: unknown }[]) => void;
  /**
   * The device's system version, dotted, in the profile's numbering (`17.0.2`). With it, an app that asks for a newer
   * system (`min_system`, SPEC.md § 6.1) is checked before anything is downloaded (L-6.1-8). Without it, or with one
   * that is not dotted, nothing is said and the app is downloaded as it would be without the field.
   */
  system?: string;
  /**
   * Told, before the download, that the device's system is below the app's `min_system`, with the words to show
   * (both versions). Returns `false` to stop (SystemTooOld is thrown); anything else goes on. With no callback, a
   * floor (`exact: false`) goes on and an exact version is refused (L-6.1-9: never `exact: false` alone).
   */
  onSystem?: (
    check: SystemCheck,
    file: { min_system?: MinSystem | undefined },
  ) => boolean | undefined | Promise<boolean | undefined>;
}

/** Differential updates (SPEC.md § 22): the seeds' use, and what it saved. */
export interface DeltaOptions extends SourceOptions {
  progress?: (done: number, total: number) => void;
  /** Told what a delta download saved: bytes reused, bytes read, ranges asked for. Not called when the file was read whole. */
  onDelta?: (report: DeltaReport) => void;
}

export interface UploadOptions extends SaveOptions {
  /** The address of an upload opened before: it goes on from where HEAD says. */
  resume?: string;
  progress?: (done: number, total: number) => void;
}

export interface EncryptedUploadOptions extends UploadOptions {
  /**
   * What the backup says of itself (SPEC.md § 9.6), sealed by the upload with the encrypted bytes' `sha256` and
   * `parents` above. In place of `sealed`, not beside it.
   */
  block?: Pick<SealedBlock, "person" | "name" | "content_sha256">;
}

export function platformQuery(platform: string | undefined): [string, string][] {
  if (platform === undefined) return [];
  if (!isPlatform(platform)) throw new RangeError(`${platform} is not a platform's name`);
  return [["platform", platform]];
}

/** `formats` or `satisfies` of a missing request: nothing when absent, else at most 16 words of `pattern` (SPEC.md § 6.3). */
export function words(name: string, list: readonly string[] | undefined, pattern: RegExp): Record<string, string[]> {
  if (list === undefined) return {};
  if (list.length > WORDS_MAX || list.some((w) => !pattern.test(w)))
    throw new RangeError(`${name} is at most ${WORDS_MAX} words of the form ${pattern.source}`);
  return { [name]: [...list] };
}

export function listing(
  pageSize: number | undefined,
  cursor: string | undefined,
  filters: Record<string, string | undefined> = {},
): [string, string][] {
  const out: [string, string][] = [];
  for (const [k, v] of Object.entries(filters)) if (v !== undefined) out.push([k, v]);
  if (pageSize !== undefined) {
    if (!Number.isInteger(pageSize) || pageSize < 1) throw new RangeError("pageSize is 1 or more");
    out.push(["page_size", String(pageSize)]);
  }
  if (cursor !== undefined) out.push(["cursor", cursor]);
  return out;
}

export function segment(value: string): string {
  if (!value || value.length > 128) throw new RangeError("an id is 1 to 128 characters");
  return quote(value);
}

/** Whether `text` has a control character (C0, or DEL). */
export function hasControl(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 32 || c === 127) return true;
  }
  return false;
}

/** A device's name (L-5.8-5): not blank, 512 bytes at most, no control character. */
export function deviceText(value: string): string {
  if (!value.trim() || utf8Length(value) > 512 || hasControl(value))
    throw new RangeError("device is the device's name, 512 bytes at most, without control characters");
  return value;
}

export function headerText(value: string, limit: number, what: string): string {
  if (utf8Length(value) > limit || hasControl(value)) {
    throw new RangeError(`${what}: at most ${limit} bytes, without control characters`);
  }
  return quote(value);
}

export function asciiWord(value: string, what: string): string {
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(value)) throw new RangeError(`${what}: 1 to 64 letters, digits, '.', '_' and '-'`);
  return value;
}

/** A save's `parents` and `sealed` (SPEC.md § 9.6), of the form a header and a document take, or a RangeError. */
export function checkLineage(parents: readonly string[] | undefined, sealed: string | undefined): void {
  if (parents !== undefined && (parents.length > PARENTS_MAX || parents.some((p) => !CORE_ID.test(p) || p === "none")))
    throw new RangeError(`parents is ${PARENTS_MAX} save_ids at most`);
  if (sealed !== undefined && (sealed.length > SEALED_CHARS || !/^[A-Za-z0-9+/]+={0,2}$/.test(sealed)))
    throw new RangeError(`sealed is Base64, ${SEALED_CHARS} characters at most`);
}

export function uploadOffset(status: number, headers: Headers): number {
  const value = headers.get("Upload-Offset")?.trim() ?? "";
  if (!/^\d{1,15}$/.test(value)) throw new UnexpectedResponse(`status ${status} without an Upload-Offset`, status);
  return Number(value);
}

export function reject(): never {
  throw new UnexpectedResponse("a document where the protocol gives none");
}

/** The apps that fit in `free` bytes, and those that do not (SPEC.md § 6.3): each by its `installed_size`, or its `size`. */
export function whatFits(apps: Iterable<App>, free: number): [App[], App[]] {
  const fit: App[] = [];
  const tooBig: App[] = [];
  for (const app of apps) ((app.installed_size ?? app.size) <= free ? fit : tooBig).push(app);
  return [fit, tooBig];
}

/** `text` without the slashes that end it (a loop: a regular expression on `/+$` is quadratic on a run of slashes). */
export function trimSlashes(text: string): string {
  let end = text.length;
  while (end > 0 && text[end - 1] === "/") end--;
  return text.slice(0, end);
}
