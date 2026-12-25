/**
 * Permits, for when the server is away (SPEC.md § 27): what a server signs in advance, what a holder (a mirror, a
 * console that shares) checks before it gives a file on one, and what a client keeps and decides.
 *
 * A **permit** is the server's word, for some days, that one device may read the files of a list; it carries the root of
 * a Merkle tree over that list, and the device proves with a few hashes that a file is in it. A **card** is its word that
 * a certificate is one of its consoles'. What it takes back it says in a signed list, the **withdrawn**. All three are
 * signed by its grant key (`peers.key` in its handshake), each with a `purpose` of its own.
 *
 *     const holder = new Holder({ uid, key, ask, kept, save, spki });                         // a holder
 *     const why = await holder.whyNot("GET", uri, headers, sha256);  // undefined: it serves; else 403, the same always
 *
 *     const kept = await client.permit();                             // a client, once a day at most
 *     await client.downloadWithoutServer(app, sink, kept);            // its server first, then the holders
 *
 * Nothing here reads or writes a network or a file: `Holder` calls the functions it is given. Test vectors:
 * `vectors/offline.json`.
 */

import { isObject, SCHEMA } from "./base.ts";
import { concat, fromBase64, fromBase64Url, fromUtf8, sameBytes, toBase64, toBase64Url, toHex } from "./bytes.ts";
import { canonicalBytes } from "./canonical.ts";
import * as ed25519 from "./ed25519.ts";
import { ProblemError } from "./errors.ts";
import { isLoopback } from "./http.ts";
import { grantKey, isUuid, mirrorAllowed } from "./peers.ts";
import { Recent } from "./recent.ts";
import { sha256 as digestOf } from "./sha256.ts";
import { type DeviceKey, keyid, NonceCache, Refused, signRequest, verifyRequest } from "./signatures.ts";
import { SHA256_HEX } from "./vocabulary.ts";

export const PERMIT_PURPOSE = "lantern-permit-1";
export const CARD_PURPOSE = "lantern-card-1";
export const WITHDRAWN_PURPOSE = "lantern-withdrawn-1";
/** `offline.lifetime` in seconds: its bounds, and a good default (SPEC.md § 27). */
export const LIFETIME_RANGE = [3600, 30 * 86400] as const;
export const LIFETIME = 7 * 86400;
/** SPEC.md § 13: the files of a permit, the entries of each list of what was withdrawn, a statement or a proof in bytes. */
export const FILES_LIMIT = 100_000;
export const WITHDRAWN_LIMIT = 50_000;
export const STATEMENT_LIMIT = 1024;
/** The mirrors a permit's answer names at most (§ 27.1). */
export const MIRRORS_LIMIT = 8;
/** A holder asks its server for what was withdrawn within these seconds (L-27.4-5), and waits for it that long. */
export const ASK_EVERY = 60;
export const ASK_TIMEOUT = 10;
/** A request on a permit is signed within these seconds of the holder's time (L-27.4-3). */
export const SKEW = 300;
/** What a request on a permit carries, and its signature covers after the method and the address (§ 27.4). */
export const PERMIT_HEADER = "Lantern-Permit";
export const PROOF_HEADER = "Lantern-Proof";
export const HOLDER_HEADER = "Lantern-Holder";
export const NAMED: readonly string[] = [PERMIT_HEADER, PROOF_HEADER, HOLDER_HEADER].map((h) => h.toLowerCase());

const STATEMENT = /^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{86})$/;
const PROOF = /^(0|[1-9][0-9]{0,5});path=:([A-Za-z0-9+/]*={0,2}):$/;
const ACCOUNT = /^[A-Za-z0-9_-]{8,64}$/;
const KEYID = /^[A-Za-z0-9_-]{43}$/;

/** A time in Unix seconds, or a count; undefined for anything else. */
function number(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

function isSha256(value: unknown): value is string {
  return typeof value === "string" && SHA256_HEX.test(value);
}

// The list of a permit, and the tree over it (SPEC.md § 27.2, RFC 9162 § 2.1).

/** The 32 bytes of a SHA-256 in lower-case hex, after a 0: what a leaf hashes. */
function leaf(sha256: string): Uint8Array {
  const raw = new Uint8Array(33);
  for (let i = 0; i < 32; i++) raw[i + 1] = Number.parseInt(sha256.slice(2 * i, 2 * i + 2), 16);
  return digestOf(raw);
}

function node(left: Uint8Array, right: Uint8Array): Uint8Array {
  const raw = new Uint8Array(65);
  raw[0] = 1;
  raw.set(left, 1);
  raw.set(right, 33);
  return digestOf(raw);
}

/** The level above `row`: a last hash without a neighbour goes up as it is, which makes RFC 9162's tree. */
function above(row: readonly Uint8Array[]): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (let i = 0; i < row.length; i += 2) {
    const left = row[i] as Uint8Array;
    const right = row[i + 1];
    out.push(right === undefined ? left : node(left, right));
  }
  return out;
}

/** The root of the tree over a permit's list: the SHA-256 of its files, each once, in ascending order. */
export function filesRoot(files: readonly string[]): string {
  let row = files.map(leaf);
  while (row.length > 1) row = above(row);
  return toHex(row[0] ?? digestOf(new Uint8Array()));
}

/** Where `sha256` is in `files`, in ascending order; undefined when it is not there. */
function placeOf(files: readonly string[], sha256: string): number | undefined {
  let low = 0;
  let high = files.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if ((files[middle] as string) < sha256) low = middle + 1;
    else high = middle;
  }
  return files[low] === sha256 ? low : undefined;
}

/**
 * `Lantern-Proof` for a file of the list (§ 27.4): its place, and the hashes that lead from it to the root. RangeError
 * for a file that the list does not have.
 */
export function fileProof(files: readonly string[], sha256: string): string {
  const place = placeOf(files, sha256);
  if (place === undefined) throw new RangeError("the permit does not list this file");
  const path: Uint8Array[] = [];
  let row = files.map(leaf);
  for (let at = place; row.length > 1; at >>= 1) {
    const beside = row[at ^ 1];
    if (beside !== undefined) path.push(beside);
    row = above(row);
  }
  return `${place};path=:${toBase64(concat(path))}:`;
}

/** The place and the hashes of a `Lantern-Proof`; undefined when it is not one. */
export function readProof(text: string | null | undefined): { place: number; path: Uint8Array[] } | undefined {
  const m = typeof text === "string" && text.length <= STATEMENT_LIMIT ? PROOF.exec(text.trim()) : null;
  const raw = m === null ? undefined : fromBase64(m[2] ?? "");
  if (m === null || raw === undefined || raw.length % 32 !== 0) return undefined;
  const path: Uint8Array[] = [];
  for (let i = 0; i < raw.length; i += 32) path.push(raw.subarray(i, i + 32));
  return { place: Number(m[1]), path };
}

/** Whether `path` leads from this file, at `place` of `count`, to `root` (RFC 9162 § 2.1.3.2). */
export function proofLeads(
  sha256: string,
  place: number,
  count: number,
  path: readonly Uint8Array[],
  root: string,
): boolean {
  if (!isSha256(sha256) || !(place >= 0 && place < count)) return false;
  // Divided, not shifted: a count may be past 32 bits in a permit that nobody made
  const half = (n: number): number => Math.floor(n / 2);
  let f = place;
  let s = count - 1;
  let r = leaf(sha256);
  for (const p of path) {
    if (s === 0) return false;
    if (f % 2 === 1 || f === s) {
      r = node(p, r);
      while (f !== 0 && f % 2 === 0) {
        f = half(f);
        s = half(s);
      }
    } else r = node(r, p);
    f = half(f);
    s = half(s);
  }
  return s === 0 && toHex(r) === root;
}

// Statements (SPEC.md § 27.1, § 27.5): <payload>.<signature>, as a grant is written.

/**
 * What a permit states: whose key may read which list, of which server, from when until when. `account` is the same for
 * the devices of one account, and says nothing else.
 */
export interface PermitPayload {
  account: string;
  count: number;
  exp: number;
  iat: number;
  key: Uint8Array;
  root: string;
  uid: string;
}

/** What a card states: that the peer `peer` of the server `uid` has the certificate `spki`. */
export interface CardPayload {
  exp: number;
  iat: number;
  peer: string;
  spki: string;
  uid: string;
}

async function make(key: CryptoKey, doc: Record<string, unknown>): Promise<string> {
  const payload = canonicalBytes(doc);
  return `${toBase64Url(payload)}.${toBase64Url(await ed25519.sign(key, payload))}`;
}

/** A permit signed by the server's grant key (its private CryptoKey). */
export async function makePermit(key: CryptoKey, permit: PermitPayload): Promise<string> {
  if (!ACCOUNT.test(permit.account) || !isSha256(permit.root) || permit.key.length !== 32)
    throw new RangeError("a permit names an account by 8 to 64 characters of base64url, a key of 32 bytes and a root");
  const { account, count, exp, iat, root, uid } = permit;
  return make(key, { account, count, exp, iat, key: toBase64(permit.key), purpose: PERMIT_PURPOSE, root, uid });
}

/** A card signed by the server's grant key. */
export async function makeCard(key: CryptoKey, card: CardPayload): Promise<string> {
  if (!isUuid(card.peer) || !isSha256(card.spki))
    throw new RangeError("a card names a peer by its uid, and its certificate by a SHA-256 in lower-case hex");
  const { exp, iat, peer, spki, uid } = card;
  return make(key, { exp, iat, peer, purpose: CARD_PURPOSE, spki, uid });
}

/** The payload of a statement of this purpose that the server `uid` signed, by its very bytes; undefined otherwise. */
async function readStatement(
  text: unknown,
  purpose: string,
  names: readonly string[],
  uid: string,
  key: Uint8Array,
): Promise<Record<string, unknown> | undefined> {
  const m = typeof text === "string" && text.length <= STATEMENT_LIMIT ? STATEMENT.exec(text) : null;
  if (m === null) return undefined;
  const payload = fromBase64Url(m[1] ?? "");
  const signature = fromBase64Url(m[2] ?? "");
  if (payload === undefined || signature === undefined) return undefined;
  let doc: unknown;
  try {
    doc = JSON.parse(fromUtf8(payload));
    if (!isObject(doc) || Object.keys(doc).sort().join() !== names.join()) return undefined;
    if (!sameBytes(payload, canonicalBytes(doc))) return undefined;
  } catch {
    return undefined;
  }
  if (doc["purpose"] !== purpose || doc["uid"] !== uid) return undefined;
  if (number(doc["exp"]) === undefined || number(doc["iat"]) === undefined) return undefined;
  return (await ed25519.verify(key, payload, signature)) ? doc : undefined;
}

const PERMIT_KEYS = ["account", "count", "exp", "iat", "key", "purpose", "root", "uid"];
const CARD_KEYS = ["exp", "iat", "peer", "purpose", "spki", "uid"];

/**
 * What a permit states, when the server `uid` signed it with its grant key `key`; undefined otherwise. Its end is the
 * caller's to check, by its own time.
 */
export async function readPermit(text: unknown, uid: string, key: Uint8Array): Promise<PermitPayload | undefined> {
  const doc = await readStatement(text, PERMIT_PURPOSE, PERMIT_KEYS, uid, key);
  if (doc === undefined) return undefined;
  const { account, root } = doc;
  const count = number(doc["count"]);
  const bound = typeof doc["key"] === "string" ? grantKey({ key: doc["key"] }) : undefined;
  if (typeof account !== "string" || !ACCOUNT.test(account) || !isSha256(root)) return undefined;
  if (bound === undefined || count === undefined) return undefined;
  return { account, count, exp: doc["exp"] as number, iat: doc["iat"] as number, key: bound, root, uid };
}

/** What a card states, when the server `uid` signed it with its grant key `key`; undefined otherwise. */
export async function readCard(text: unknown, uid: string, key: Uint8Array): Promise<CardPayload | undefined> {
  const doc = await readStatement(text, CARD_PURPOSE, CARD_KEYS, uid, key);
  if (doc === undefined) return undefined;
  const { peer, spki } = doc;
  if (typeof peer !== "string" || !isSha256(spki)) return undefined;
  return { exp: doc["exp"] as number, iat: doc["iat"] as number, peer, spki, uid };
}

// What was withdrawn (SPEC.md § 27.3).

/**
 * What a server took back: `keys` (a device's keyid, and when) and `files` (a file's SHA-256, and when). A permit made
 * at that time or before opens nothing (of that device), or not that file. `iat`: when the list last changed.
 */
export interface Withdrawn {
  iat: number;
  keys: ReadonlyMap<string, number>;
  files: ReadonlyMap<string, number>;
}

/** Whether `permit` no longer opens the file `sha256`. */
export function withdrawnEnds(withdrawn: Withdrawn, permit: PermitPayload, sha256: string): boolean {
  const { keys, files } = withdrawn;
  return (keys.get(keyid(permit.key)) ?? -1) >= permit.iat || (files.get(sha256) ?? -1) >= permit.iat;
}

/** The document of GET <base>/v1/offline/withdrawn, signed by the server's grant key. */
export async function makeWithdrawn(
  key: CryptoKey,
  uid: string,
  withdrawn: Withdrawn,
): Promise<Record<string, unknown>> {
  const sorted = (entries: ReadonlyMap<string, number>) => [...entries].sort(([a], [b]) => (a < b ? -1 : 1));
  const doc = {
    schema: SCHEMA,
    purpose: WITHDRAWN_PURPOSE,
    uid,
    iat: withdrawn.iat,
    keys: sorted(withdrawn.keys),
    files: sorted(withdrawn.files),
  };
  return { ...doc, signature: toBase64(await ed25519.sign(key, canonicalBytes(doc))) };
}

/** The names and times of a list of pairs, each of the form `ok`, each once, in ascending order; undefined otherwise. */
function entriesOf(value: unknown, ok: RegExp): Map<string, number> | undefined {
  if (!Array.isArray(value) || value.length > WITHDRAWN_LIMIT) return undefined;
  const out = new Map<string, number>();
  let last = "";
  for (const entry of value as unknown[]) {
    if (!Array.isArray(entry) || entry.length !== 2) return undefined;
    const name: unknown = entry[0];
    const at = number(entry[1]);
    if (typeof name !== "string" || !ok.test(name) || at === undefined || name <= last) return undefined;
    out.set(name, at);
    last = name;
  }
  return out;
}

/**
 * What the server `uid` withdrew, when it signed `doc` with its grant key `key`; undefined otherwise (L-27.4-6). A
 * `schema` newer than this library's is read as none.
 */
export async function readWithdrawn(doc: unknown, uid: string, key: Uint8Array): Promise<Withdrawn | undefined> {
  if (!isObject(doc) || doc["schema"] !== SCHEMA || doc["purpose"] !== WITHDRAWN_PURPOSE || doc["uid"] !== uid)
    return undefined;
  const iat = number(doc["iat"]);
  const { signature: text, ...rest } = doc;
  const signature = typeof text === "string" ? fromBase64(text) : undefined;
  if (iat === undefined || signature?.length !== 64) return undefined;
  let body: Uint8Array;
  try {
    body = canonicalBytes(rest);
  } catch {
    return undefined;
  }
  if (!(await ed25519.verify(key, body, signature))) return undefined;
  const keys = entriesOf(doc["keys"], KEYID);
  const files = entriesOf(doc["files"], SHA256_HEX);
  return keys !== undefined && files !== undefined ? { iat, keys, files } : undefined;
}

// What a holder does (SPEC.md § 27.4).

/**
 * The server's answer to a holder: its status (undefined: it did not answer within 10 seconds), its document, and the
 * time of its `Date` in Unix seconds (undefined: it gave none).
 */
export interface Asked {
  status?: number | undefined;
  doc?: unknown;
  date?: number | undefined;
}

/** Why a holder does not serve, for its own log: its answer is the same whatever the reason (L-27.4-8). */
export type Why = "server" | "plain" | "permit" | "account" | "holder" | "signature" | "proof" | "withdrawn";

/**
 * A clock of seconds that goes on while the device sleeps, which `performance.now()` alone may not count: a console that
 * wakes up asked its server long ago. It takes whichever moved the most, the monotonic clock or the device's; a device's
 * clock put forward only has the server asked sooner.
 */
export function awakeAndAsleep(
  steady: () => number = () => performance.now(),
  wall: () => number = Date.now,
): () => number {
  let total = 0;
  let [lastSteady, lastWall] = [steady(), wall()];
  return () => {
    const [nowSteady, nowWall] = [steady(), wall()];
    total += Math.max(nowSteady - lastSteady, nowWall - lastWall, 0);
    [lastSteady, lastWall] = [nowSteady, nowWall];
    return total / 1000;
  };
}

/** What a Holder keeps through a restart (L-27.4-7), in JSON; the same as the Python library's. */
export interface HolderState {
  time: number;
  refused: boolean;
  withdrawn: unknown;
}

export interface HolderOptions {
  /** Its server's `uid` and grant key (`peers.key`), read over a connection it authenticated (L-27.4-1). */
  uid: string;
  key: Uint8Array;
  /**
   * Asks that server for what was withdrawn (GET <base>/v1/offline/withdrawn): `client.askWithdrawn()`, or
   * `OfflineLink.ask()` for a console. One that fails is a server that did not answer.
   */
  ask: () => Promise<Asked>;
  /**
   * What `keep()` gave before a restart, and what keeps it each time it changes: without them, a holder that starts
   * while its server is away serves nobody (L-27.4-7).
   */
  kept?: unknown;
  save?: (kept: HolderState) => void | Promise<void>;
  /** Told when `save` fails: what the holder may serve now is served all the same. */
  onError?: (error: unknown) => void;
  /** The value of its own account, the only one served (§ 27.5); without it, all those of the server. */
  account?: string | undefined;
  /** The fingerprint of the certificate it shows; none over plain HTTP, which it takes on loopback alone. */
  spki?: string | undefined;
  /**
   * The names of a mirror whose certificate another program holds, enough without the fingerprint
   * (`north.example.org`, with its port unless it is 443).
   */
  hosts?: Iterable<string>;
  nonces?: NonceCache;
  /** Its clock, Unix seconds, and one that counts the seconds that go by, asleep too. */
  clock?: () => number;
  elapsed?: () => number;
}

/**
 * What a mirror, or a console that shares, checks of a request on a permit before it serves (SPEC.md § 27.4).
 *
 * It asks its server at most once a minute, when a request comes: at the first one, and when nothing was asked for a
 * minute, that request waits for the answer; under a steady load the question goes beside it, so that a server that is
 * down never slows a file. `watch()` asks each minute whatever the load, so that no request waits.
 */
export class Holder {
  readonly uid: string;
  readonly key: Uint8Array;
  readonly account: string | undefined;
  readonly spki: string | undefined;
  readonly hosts: ReadonlySet<string>;
  readonly #ask: () => Promise<Asked>;
  readonly #save: HolderOptions["save"];
  readonly #onError: (error: unknown) => void;
  readonly #clock: () => number;
  readonly #elapsed: () => number;
  readonly #nonces: NonceCache;
  /** The permits that verified: each chunk of a file brings its own. */
  readonly #read = new Recent<PermitPayload>(256);
  #document: unknown;
  #withdrawn: Withdrawn | undefined;
  #refused: boolean;
  #time: number;
  #began: number | undefined;
  #ended: number | undefined;
  #asking: Promise<void> | undefined;
  #taken: Promise<void> | undefined;

  constructor(options: HolderOptions) {
    const { account, spki } = options;
    if (account !== undefined && !ACCOUNT.test(account))
      throw new RangeError("account is a permit's: 8 to 64 characters of base64url");
    if (spki !== undefined && !isSha256(spki))
      throw new RangeError("spki is the SHA-256 of the certificate's key, in lower-case hex");
    this.uid = options.uid;
    this.key = options.key;
    this.account = account;
    this.spki = spki;
    this.hosts = new Set([...(options.hosts ?? [])].map((h) => h.toLowerCase()));
    this.#ask = options.ask;
    this.#save = options.save;
    this.#onError = options.onError ?? ((e) => console.error(e));
    this.#clock = options.clock ?? (() => Date.now() / 1000);
    this.#elapsed = options.elapsed ?? awakeAndAsleep();
    this.#nonces = options.nonces ?? new NonceCache(2 * SKEW, undefined, this.#elapsed);
    const kept = isObject(options.kept) ? options.kept : {};
    this.#document = kept["withdrawn"] ?? null;
    this.#refused = kept["refused"] === true;
    this.#time = number(kept["time"]) ?? 0;
  }

  /** What outlives a restart (L-27.4-7), with `uid` and `key`, which are its owner's to keep. */
  keep(): HolderState {
    return { time: this.#time, refused: this.#refused, withdrawn: this.#document };
  }

  /**
   * The time it goes by, which the `Date` of its answers gives (L-27.4-3): its clock, never before the last time its
   * server gave (L-27.4-2).
   */
  now(): number {
    return Math.max(Math.trunc(this.#clock()), this.#time);
  }

  /** Whether it has a list to go by, and its server did not refuse it one. */
  get serves(): boolean {
    return this.#withdrawn !== undefined && !this.#refused;
  }

  // The questions to its server (L-27.4-5).

  /** Takes up the list that was kept, once. */
  #takeUp(): Promise<void> {
    this.#taken ??= readWithdrawn(this.#document, this.uid, this.key).then((found) => {
      this.#withdrawn = found;
      this.#time = Math.max(this.#time, found?.iat ?? 0);
    });
    return this.#taken;
  }

  async #learn({ status, doc, date }: Asked): Promise<void> {
    if (date !== undefined) this.#time = Math.max(this.#time, number(Math.trunc(date)) ?? 0); // of any answer (L-27.4-2)
    if (status === 200) {
      const found = await readWithdrawn(doc, this.uid, this.key);
      this.#refused = found === undefined; // it no longer signs with the key this holder knows
      if (found === undefined) return;
      if (this.#withdrawn === undefined || found.iat >= this.#withdrawn.iat) {
        // never an older one (L-27.4-6)
        this.#withdrawn = found;
        this.#document = doc;
      }
      this.#time = Math.max(this.#time, found.iat);
    } else if (status !== undefined && status < 500 && status !== 408 && status !== 429) this.#refused = true;
  }

  /** Asks the server, when it is time and nobody else does: one question at a time. */
  #question(): Promise<void> {
    if (this.#asking !== undefined) return this.#asking;
    if (!this.#due(this.#began)) return Promise.resolve();
    this.#began = this.#elapsed();
    const run = async (): Promise<void> => {
      await this.#takeUp();
      let answer: Asked = {};
      try {
        answer = await this.#ask();
      } catch {
        // Whatever failed, the server gave no answer.
      }
      await this.#learn(answer);
      this.#ended = this.#elapsed();
    };
    this.#asking = run().finally(() => {
      this.#asking = undefined;
      void this.#kept();
    });
    return this.#asking;
  }

  async #kept(): Promise<void> {
    try {
      await this.#save?.(this.keep());
    } catch (e) {
      this.#onError(e);
    }
  }

  #due(since: number | undefined): boolean {
    if (since === undefined) return true;
    const gone = this.#elapsed() - since;
    return !(gone >= 0 && gone < ASK_EVERY);
  }

  /** Asks the server again when it is time, and says whether this holder may serve on permits. */
  async follow(): Promise<boolean> {
    if (this.#due(this.#ended)) await this.#question();
    else if (this.#due(this.#began)) void this.#question().catch((e) => this.#onError(e));
    return this.serves;
  }

  /** Asks each minute, so that no request waits for the answer; gives what stops it. It keeps no process alive. */
  watch(): () => void {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const run = async (): Promise<void> => {
      await this.#question().catch((e) => this.#onError(e));
      if (stopped) return;
      const left = ASK_EVERY - (this.#elapsed() - (this.#began ?? 0));
      timer = setTimeout(run, 1000 * Math.min(ASK_EVERY, Math.max(left, 0.1)));
      (timer as { unref?: () => void }).unref?.();
    };
    void run();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }

  // A request.

  async #permit(text: string | null): Promise<PermitPayload | undefined> {
    if (text === null || text.length > STATEMENT_LIMIT) return undefined;
    const known = this.#read.get(text);
    if (known !== undefined) return known;
    const found = await readPermit(text, this.uid, this.key);
    if (found !== undefined) this.#read.set(text, found);
    return found;
  }

  /**
   * Undefined when this request may have the file `sha256`, that of its path; else why not, for the holder's own log
   * alone. To every reason the answer is the same `403` `forbidden`, without `WWW-Authenticate`, whether the holder has
   * the file or not (L-27.4-8); `404` is for a request that passed. `uri` is the request's @target-uri (receivedUri()),
   * its scheme the one the request really came by. Throws NonceCacheFull when this device asked for too much: `429`.
   */
  async whyNot(method: string, uri: string, headers: Headers, sha256: string): Promise<Why | undefined> {
    if (!(await this.follow())) return "server";
    const url = new URL(uri);
    const secure = url.protocol === "https:";
    if (!secure && !isLoopback(url.hostname)) return "plain"; // never in clear (L-27.4-9)
    const now = this.now();
    const permit = await this.#permit(headers.get(PERMIT_HEADER));
    if (permit === undefined || permit.exp < now) return "permit";
    if (this.account !== undefined && permit.account !== this.account) return "account";
    // "none" says nothing of a certificate: enough in clear alone, on this device
    const presented = this.spki ?? (secure ? undefined : "none");
    if (
      (presented === undefined || headers.get(HOLDER_HEADER) !== presented) &&
      !this.hosts.has(url.host.toLowerCase())
    )
      return "holder"; // made for another holder, which sent it on (L-27.4-11)
    const proof = readProof(headers.get(PROOF_HEADER));
    if (proof === undefined || !proofLeads(sha256, proof.place, permit.count, proof.path, permit.root)) return "proof";
    if (this.#withdrawn === undefined || withdrawnEnds(this.#withdrawn, permit, sha256)) return "withdrawn";
    // Last: a nonce is remembered for a request that may be served alone, so that others do not fill the memory
    try {
      await verifyRequest(method, uri, headers, permit.key, {
        withToken: false,
        withBody: false,
        nonces: this.#nonces,
        skew: SKEW,
        now,
        named: NAMED,
      });
    } catch (e) {
      if (e instanceof Refused) return "signature";
      throw e;
    }
    return undefined;
  }
}

// What a client keeps and decides (SPEC.md § 27.6).

/** A mirror that takes permits: its base, and the fingerprint of its certificate when no CA vouches for it. */
export interface OfflineSource {
  url: string;
  spki?: string | undefined;
}

/**
 * What is wrong with the permit `text` and its list `files` (L-27.2-2), for the device whose public key is `deviceKey`;
 * undefined when a client keeps them. `uid`, `key` and `lifetime` are the server's, from its handshake.
 */
export async function permitProblem(
  text: unknown,
  files: unknown,
  terms: { uid: string; key: Uint8Array; deviceKey: Uint8Array; lifetime: number; now: number },
): Promise<string | undefined> {
  const permit = await readPermit(text, terms.uid, terms.key);
  if (permit === undefined) return "the permit is not one that this server signed";
  if (!sameBytes(permit.key, terms.deviceKey)) return "the permit is bound to another key";
  if (!(terms.now < permit.exp && permit.exp <= permit.iat + terms.lifetime))
    return "the permit is past its end, or longer than offline.lifetime";
  if (!Array.isArray(files) || files.length > FILES_LIMIT || !files.every(isSha256))
    return "the list is not of SHA-256, each once, in order";
  if (files.some((f, i) => i > 0 && (files[i - 1] as string) >= f))
    return "the list is not of SHA-256, each once, in order";
  if (files.length !== permit.count || filesRoot(files) !== permit.root) return "the list is not the permit's";
  return undefined;
}

/**
 * Whether a client sends its permit to the peer `peer` (L-27.5-7): `card` is what that peer gave for the server `uid`,
 * whose grant key is `key`; `presented`, the fingerprint of the certificate of the connection the client then uses,
 * undefined over plain HTTP.
 */
export async function vouchedFor(
  card: unknown,
  terms: { uid: string; key: Uint8Array; peer: string | undefined; presented: string | undefined; now: number },
): Promise<boolean> {
  if (!terms.peer || !terms.presented) return false;
  const found = await readCard(card, terms.uid, terms.key);
  return found !== undefined && found.exp >= terms.now && found.peer === terms.peer && found.spki === terms.presented;
}

/**
 * What a client does of its server's answer, `status` undefined when none came for 10 seconds: go on with the
 * `"server"`, use the `"permit"` (L-27.6-1), or `"erase"` it with its list (L-27.6-2).
 */
export function withoutServer(status: number | undefined, code?: string): "server" | "permit" | "erase" {
  if (status === 401 || (status === 403 && code === "account_frozen")) return "erase";
  return status === undefined || (status >= 500 && code !== "queued") ? "permit" : "server";
}

/** Whether what a server answered has its permit and its list erased (L-27.6-2). */
export function erases(error: unknown): boolean {
  return error instanceof ProblemError && withoutServer(error.status, error.code) === "erase";
}

/**
 * What a client does of a holder's answer (L-27.6-5): `"keep"` what it checks, `"sign"` once more with the holder's
 * time, or go on with the `"next"`. `signedAt`: the `created` it signed with; `date`: the answer's `Date`; `again`: it
 * signed twice already.
 */
export function afterHolder(
  status: number | undefined,
  signedAt: number,
  date: number | undefined,
  again = false,
): "keep" | "sign" | "next" {
  if (status === 200 || status === 206) return "keep";
  return status === 403 && !again && date !== undefined && Math.abs(date - signedAt) > SKEW ? "sign" : "next";
}

/**
 * The mirrors of a permit's answer that a client may ask (§ 27.1): HTTPS alone, 8 at most, one with a wrong `spki`
 * skipped, never read as one without.
 */
export function readMirrors(value: unknown): OfflineSource[] {
  const out: OfflineSource[] = [];
  for (const m of Array.isArray(value) ? (value as unknown[]).slice(0, MIRRORS_LIMIT) : []) {
    if (!isObject(m)) continue;
    const { url } = m;
    if (typeof url !== "string" || !url.startsWith("https://") || !mirrorAllowed(url) || /[?#]/.test(url)) continue;
    const base = url.replace(/(?<!\/)\/+$/, "");
    if (!("spki" in m)) out.push({ url: base });
    else if (isSha256(m["spki"])) out.push({ url: base, spki: m["spki"] });
  }
  return out;
}

/** What KeptPermit.toJSON() gives: the same as the Python library's. */
export interface KeptPermitDocument {
  schema: number;
  uid: string;
  key: string;
  permit: string;
  files: readonly string[];
  mirrors: OfflineSource[];
  peers: boolean;
  asked: number;
}

/**
 * What a client keeps of a server for when it is away (§ 27.6), for each profile of the console, with the catalogue: the
 * permit, its list and the mirrors that came with it, and the server's `uid` and grant key, read over the connection it
 * trusts. `client.permit()` gives one.
 *
 * Keep `JSON.stringify(kept)` where the token is kept, and written with the catalogue so that a power cut leaves the old
 * ones or the new ones. Erase it when its user signs out or removes the server, and when `erases()` says so.
 */
export class KeptPermit {
  readonly uid: string;
  readonly key: Uint8Array;
  readonly permit: string;
  readonly files: readonly string[];
  readonly exp: number;
  readonly iat: number;
  readonly root: string;
  readonly account: string;
  readonly mirrors: readonly OfflineSource[];
  /** Whether the server lets consoles give files on a permit (`offline.peers`). */
  readonly peers: boolean;
  /** When it was given, by the server's time. */
  readonly asked: number;
  readonly #proofs = new Recent<string>(1024);

  /** A permit that permitProblem() found right, with what goes with it. */
  constructor(
    text: string,
    permit: PermitPayload,
    key: Uint8Array,
    files: readonly string[],
    more: { mirrors?: readonly OfflineSource[]; peers?: boolean; asked?: number } = {},
  ) {
    this.uid = permit.uid;
    this.key = key;
    this.permit = text;
    this.files = files;
    this.exp = permit.exp;
    this.iat = permit.iat;
    this.root = permit.root;
    this.account = permit.account;
    this.mirrors = more.mirrors ?? [];
    this.peers = more.peers ?? false;
    this.asked = more.asked ?? 0;
  }

  /**
   * Whether the permit lists this file. That is not to be shown as "available": it may be that nobody nearby holds it
   * (L-27.6-6).
   */
  lists(sha256: string): boolean {
    return placeOf(this.files, sha256) !== undefined;
  }

  good(now: number): boolean {
    return now < this.exp;
  }

  /** `Lantern-Proof` for a file of the list; RangeError for another. */
  proof(sha256: string): string {
    let proof = this.#proofs.get(sha256);
    if (proof === undefined) {
      proof = fileProof(this.files, sha256);
      this.#proofs.set(sha256, proof);
    }
    return proof;
  }

  /**
   * All a request for the file `sha256` carries of its device (§ 27.4), signed for `url` and for the holder whose
   * certificate, on this very connection, has the fingerprint `presented` (L-27.6-8); undefined over plain HTTP, on
   * loopback. A new signature for each request: a holder takes a nonce once.
   */
  async headers(
    device: DeviceKey,
    sha256: string,
    method: string,
    url: string,
    presented: string | undefined,
    options: { created?: number; nonce?: string } = {},
  ): Promise<Headers> {
    const headers = new Headers({
      [PERMIT_HEADER]: this.permit,
      [PROOF_HEADER]: this.proof(sha256),
      [HOLDER_HEADER]: presented ?? "none",
    });
    await signRequest(device, method, url, headers, undefined, { ...options, named: NAMED });
    return headers;
  }

  toJSON(): KeptPermitDocument {
    return {
      schema: SCHEMA,
      uid: this.uid,
      key: toBase64(this.key),
      permit: this.permit,
      files: this.files,
      mirrors: this.mirrors.map(({ url, spki }) => ({ url, ...(spki !== undefined ? { spki } : {}) })),
      peers: this.peers,
      asked: this.asked,
    };
  }

  /** What toJSON() gave, checked again whole; undefined for anything else, a newer `schema` included. */
  static async fromJSON(doc: unknown): Promise<KeptPermit | undefined> {
    if (!isObject(doc) || doc["schema"] !== SCHEMA) return undefined;
    const { uid, key, files, permit: text } = doc;
    const raw = typeof key === "string" ? grantKey({ key }) : undefined;
    if (raw === undefined || typeof uid !== "string" || !Array.isArray(files)) return undefined;
    const permit = await readPermit(text, uid, raw);
    if (permit === undefined || files.length !== permit.count || !files.every(isSha256)) return undefined;
    if (filesRoot(files) !== permit.root) return undefined;
    return new KeptPermit(text as string, permit, raw, files, {
      mirrors: readMirrors(doc["mirrors"]),
      peers: doc["peers"] === true,
      asked: number(doc["asked"]) ?? 0,
    });
  }
}
