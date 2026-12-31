/**
 * End-to-end encrypted save backups, scheme `lantern-save-e2e-1` (SPEC.md
 * § 9.4): the save key and its id, the recovery phrase and its QR text, and
 * backups encrypted and decrypted in chunks of 64 KiB, as a stream. An app's
 * own backups are of the scheme `lantern-app-e2e-1` (§ 9.5), under the same
 * save key: give the homebrew's id (`{ homebrew }`) to seal or open one.
 *
 * Saves between consoles (§ 9.6): sealBlock() and readBlock() for what a backup says
 * of itself (`lantern-save-seal-1`), newPersonId(), contentSha256() and conclude().
 *
 * XChaCha20-Poly1305 is this library's own (src/chacha.ts): WebCrypto has no
 * ChaCha20. HKDF-SHA-256 is WebCrypto's. Nothing here sends anything: of the
 * key, only its id may leave the device (§ 9.4, L-9.4-2).
 *
 * **Wiping, and what JavaScript cannot promise.** The keys this module makes
 * (the wrapping key, each file key, ChaCha20's subkeys and states) live in
 * typed arrays it zeroes once it is done with them, and `SaveKey.wipe()`
 * zeroes the save key. JavaScript gives no more than that: the engine may have
 * copied a buffer while it moved it (a garbage collector compacting the
 * heap), WebCrypto keeps its own copy of the key HKDF imports until it is
 * collected, a string (a recovery phrase, a QR text) cannot be wiped at all,
 * and nothing keeps a page of memory from the swap. Keep a save key where the
 * system protects keys (a non-extractable store, the keychain), show its phrase
 * only when the user asks (L-9.4-8), and let it go out of scope as soon as a
 * backup is made or read.
 */

import { DocumentError, LanternError, Unsupported } from "./base.ts";
import { concat, fromBase64, fromHex, fromUtf8, randomBytes, toBase64, toHex, utf8 } from "./bytes.ts";
import { equalBytes, xchacha20poly1305Open, xchacha20poly1305Seal } from "./chacha.ts";
import type { Encryption, Save } from "./generated/models.ts";
import { SEALED_BLOCK, SEALED_CHARS } from "./limits.ts";
import { Sha256, sha256 } from "./sha256.ts";
import { CODE_ALPHABET, HOMEBREW_ID } from "./vocabulary.ts";

/** The scheme's name, as a backup's `encryption.scheme` says it. */
export const SCHEME = "lantern-save-e2e-1";
/** The first 8 bytes of every encrypted backup. */
export const MAGIC = utf8("LTNE2E01");
/** The scheme of an app's own backup (SPEC.md § 9.5), as its `encryption.scheme` says it. */
export const APP_SCHEME = "lantern-app-e2e-1";
/** The first 8 bytes of every app's own backup. */
export const APP_MAGIC = utf8("LTNAPP01");
/** The scheme of what a save backup says of itself between consoles (SPEC.md § 9.6). */
export const SEAL_SCHEME = "lantern-save-seal-1";
/** The first 8 bytes of every sealed block. */
export const SEAL_MAGIC = utf8("LTNSEAL1");
/** The header's length: magic, key id, wrap nonce, the file key sealed. */
export const HEADER = 88;
/** An archive's chunk, before it is sealed. */
export const CHUNK = 65536;
/** A tag's length. */
export const TAG = 16;
/** What a QR code of a save key begins with. */
export const QR_PREFIX = "LANTERN-SAVE-KEY-1:";
/** A key id: 16 lower-case hex digits. */
export const KEY_ID = /^[0-9a-f]{16}$/;

const INFO_KEY_ID = utf8("lantern-save-e2e-1 key id");
const INFO_WRAP = utf8("lantern-save-e2e-1 wrap");
const INFO_APP_WRAP = "lantern-app-e2e-1 wrap ";
const INFO_SEAL_WRAP = "lantern-save-seal-1 wrap ";
const CHECK_PREFIX = utf8("lantern-save-key");
const SYMBOLS = 56;

/** A backup that does not open (SPEC.md § 9.4, L-9.4-1): restore nothing of it. */
export class DecryptionError extends LanternError {
  override name = "DecryptionError";
}

/** A recovery phrase or a QR text whose form or check does not match (L-9.4-7): say so before anything else. */
export class KeyPhraseError extends LanternError {
  override name = "KeyPhraseError";
}

/** HKDF-SHA-256 (RFC 5869) by WebCrypto: `length` bytes of `ikm`, with `salt` and `info`. */
export async function hkdfSha256(
  ikm: Uint8Array,
  info: Uint8Array,
  length: number,
  salt: Uint8Array = new Uint8Array(),
): Promise<Uint8Array> {
  const subtle = globalThis.crypto?.subtle;
  if (subtle === undefined) throw new Unsupported("HKDF needs WebCrypto (crypto.subtle), which this platform lacks");
  const key = await subtle.importKey("raw", ikm as BufferSource, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: salt as BufferSource, info: info as BufferSource },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

/** The size of a backup of `n` bytes once encrypted: 88 + n + 16 × its chunks (one at least). */
export function encryptedSize(n: number): number {
  return HEADER + n + TAG * chunkCount(n);
}

/** How many chunks an archive of `n` bytes is cut into: an empty one is one empty chunk. */
export function chunkCount(n: number): number {
  return n === 0 ? 1 : Math.ceil(n / CHUNK);
}

/** Chunk `i`'s nonce: 16 zero bytes, `i` on 7 bytes big-endian, then 01 for the last chunk, 00 otherwise. */
export function chunkNonce(i: number, last: boolean): Uint8Array {
  if (!Number.isSafeInteger(i) || i < 0) throw new RangeError("chunk index");
  const nonce = new Uint8Array(24);
  let v = i;
  for (let at = 22; at >= 16; at--) {
    nonce[at] = v % 256;
    v = Math.floor(v / 256);
  }
  nonce[23] = last ? 1 : 0;
  return nonce;
}

function symbols(data: Uint8Array): string {
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const byte of data) {
    acc = ((acc << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CODE_ALPHABET[(acc >>> bits) & 31];
    }
  }
  if (bits > 0) out += CODE_ALPHABET[(acc << (5 - bits)) & 31];
  return out;
}

function checksum(key: Uint8Array): Uint8Array {
  const digest = sha256(concat([CHECK_PREFIX, key]));
  const out = new Uint8Array(digest.subarray(0, 3));
  digest.fill(0);
  return out;
}

/**
 * A save key (SPEC.md § 9.4): 32 random bytes, made once by the user's first
 * device that encrypts, carried to the others as a phrase or a QR code, never
 * sent to a server.
 */
export class SaveKey {
  readonly #key: Uint8Array;
  #wiped = false;

  constructor(key: Uint8Array) {
    if (!(key instanceof Uint8Array) || key.length !== 32) throw new DocumentError("32 bytes expected", "save key");
    this.#key = new Uint8Array(key);
  }

  /** A new save key, from the platform's secure random source. */
  static generate(): SaveKey {
    const raw = randomBytes(32);
    try {
      return new SaveKey(raw);
    } finally {
      raw.fill(0);
    }
  }

  /** The key a recovery phrase carries; KeyPhraseError when it is not one, or its check does not match. */
  static fromPhrase(phrase: string): SaveKey {
    const text = phrase.toUpperCase().replace(/[\s-]+/g, "");
    if (text.length !== SYMBOLS)
      throw new KeyPhraseError(`a recovery phrase has ${SYMBOLS} symbols, not ${text.length}`);
    const raw = new Uint8Array(35);
    let acc = 0;
    let bits = 0;
    let at = 0;
    for (const symbol of text) {
      const v = CODE_ALPHABET.indexOf(symbol);
      if (v < 0) throw new KeyPhraseError(`${JSON.stringify(symbol)} is not a symbol of a recovery phrase`);
      acc = ((acc << 5) | v) & 0xfff;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        raw[at++] = (acc >>> bits) & 0xff;
      }
    }
    const key = raw.subarray(0, 32);
    const check = checksum(key);
    try {
      if (!equalBytes(check, raw.subarray(32))) {
        throw new KeyPhraseError("the recovery phrase's check does not match: a symbol is mistyped");
      }
      return new SaveKey(key);
    } finally {
      raw.fill(0);
      check.fill(0);
    }
  }

  /** The key a QR code's text carries (`LANTERN-SAVE-KEY-1:` and its 56 symbols). */
  static fromQr(text: string): SaveKey {
    if (!text.startsWith(QR_PREFIX)) throw new KeyPhraseError(`a save key's QR text begins with ${QR_PREFIX}`);
    const rest = text.slice(QR_PREFIX.length);
    if (!/^[0-9A-Z]{56}$/.test(rest)) throw new KeyPhraseError("a save key's QR text is 56 symbols after its prefix");
    return SaveKey.fromPhrase(rest);
  }

  #raw(): Uint8Array {
    if (this.#wiped) throw new LanternError("this save key was wiped");
    return this.#key;
  }

  /** A copy of the key's 32 bytes, to keep where the system protects keys; wipe it after. */
  bytes(): Uint8Array {
    return new Uint8Array(this.#raw());
  }

  /** The 56 symbols of key and check. */
  #symbols(): string {
    const raw = concat([this.#raw(), checksum(this.#raw())]);
    try {
      return symbols(raw);
    } finally {
      raw.fill(0);
    }
  }

  /** The recovery phrase: 14 groups of 4 symbols. Show it only when the user asks (L-9.4-8). */
  phrase(): string {
    return (this.#symbols().match(/.{4}/g) ?? []).join("-");
  }

  /** The QR code's text, in the QR code's alphanumeric mode. Show it only when the user asks (L-9.4-8). */
  qr(): string {
    return QR_PREFIX + this.#symbols();
  }

  /** Its id: the first 8 bytes of HKDF(info `lantern-save-e2e-1 key id`), 16 hex digits, the one thing sent. */
  async keyId(): Promise<string> {
    const id = await hkdfSha256(this.#raw(), INFO_KEY_ID, 8);
    return toHex(id);
  }

  /** The wrapping key: 32 bytes of HKDF(info `lantern-save-e2e-1 wrap`). Wipe it after. */
  wrappingKey(): Promise<Uint8Array> {
    return hkdfSha256(this.#raw(), INFO_WRAP, 32);
  }

  /**
   * The wrapping key of a homebrew's own backups (SPEC.md § 9.5): 32 bytes of HKDF(info `lantern-app-e2e-1 wrap ` and
   * its id), so that no app's backup opens as another's. Wipe it after. RangeError when `homebrew` is not an id.
   */
  async appWrappingKey(homebrew: string): Promise<Uint8Array> {
    if (!HOMEBREW_ID.test(homebrew)) throw new RangeError(`${JSON.stringify(homebrew)} is not a homebrew's id`);
    return hkdfSha256(this.#raw(), utf8(INFO_APP_WRAP + homebrew), 32);
  }

  /** The `encryption` a backup made with this key is sent with: a save's, or an app's own (`app`). */
  async encryption(app = false): Promise<Encryption> {
    return { scheme: app ? APP_SCHEME : SCHEME, key_id: await this.keyId() };
  }

  /** Zeroes the key: it can no longer be used. */
  wipe(): void {
    this.#key.fill(0);
    this.#wiped = true;
  }
}

/** For the specification's test vectors alone: a backup's file key and wrap nonce, which are random otherwise. */
export interface FixedRandom {
  fileKey?: Uint8Array;
  wrapNonce?: Uint8Array;
}

/** Whose backup it is: with `homebrew`, that app's own (SPEC.md § 9.5); without, a save's (§ 9.4). */
export interface BackupOf {
  homebrew?: string;
}

/** What makes a homebrew's own backups its own, or a save's without one: the first bytes, and the wrapping key. */
function kindOf(key: SaveKey, homebrew: string | undefined): { magic: Uint8Array; wrapping: Promise<Uint8Array> } {
  return homebrew === undefined
    ? { magic: MAGIC, wrapping: key.wrappingKey() }
    : { magic: APP_MAGIC, wrapping: key.appWrappingKey(homebrew) };
}

/** The header of a backup, and its file key (wipe it after). */
async function makeHeader(
  key: SaveKey,
  fixed: FixedRandom & BackupOf = {},
): Promise<{ header: Uint8Array; fileKey: Uint8Array }> {
  const fileKey = fixed.fileKey !== undefined ? new Uint8Array(fixed.fileKey) : randomBytes(32);
  const nonce = fixed.wrapNonce !== undefined ? new Uint8Array(fixed.wrapNonce) : randomBytes(24);
  if (fileKey.length !== 32 || nonce.length !== 24) throw new RangeError("a file key of 32 bytes, a nonce of 24");
  const id = fromHex(await key.keyId());
  const kind = kindOf(key, fixed.homebrew);
  const head = concat([kind.magic, id]);
  const wrapping = await kind.wrapping;
  try {
    const sealed = xchacha20poly1305Seal(wrapping, nonce, fileKey, head);
    return { header: concat([head, nonce, sealed]), fileKey };
  } finally {
    wrapping.fill(0);
  }
}

/**
 * An encrypted backup in the making, with random access to its bytes: what a
 * resumable upload (§ 9.3) reads, again and again, to the same bytes, without
 * the encrypted file kept anywhere (L-9.4-3). It holds the file key until
 * wipe(): call it once the upload is done or given up.
 */
export class EncryptedBackup {
  readonly header: Uint8Array;
  readonly encryption: Encryption;
  /** The archive's size. */
  readonly archiveSize: number;
  /** The encrypted backup's size. */
  readonly size: number;
  readonly #fileKey: Uint8Array;
  /** The save key it was made with, the caller's own object, for sealBlock(). */
  readonly #key: SaveKey;
  readonly #archive: (offset: number, length: number) => Promise<Uint8Array>;
  /** Each chunk's tag from the first time it was sealed: the archive must not change (L-9.4-10, L-9.4-11). */
  readonly #tags = new Map<number, Uint8Array>();
  #wiped = false;

  private constructor(
    key: SaveKey,
    header: Uint8Array,
    fileKey: Uint8Array,
    encryption: Encryption,
    archiveSize: number,
    archive: (offset: number, length: number) => Promise<Uint8Array>,
  ) {
    this.#key = key;
    this.header = header;
    this.#fileKey = fileKey;
    this.encryption = encryption;
    this.archiveSize = archiveSize;
    this.size = encryptedSize(archiveSize);
    this.#archive = archive;
  }

  /**
   * A backup of an archive read by range (`read(offset, length)`, as an
   * UploadSource gives it), with a new file key and wrap nonce (L-9.4-3): a
   * save's, or with `homebrew` that app's own.
   */
  static async create(
    key: SaveKey,
    archive: { size: number; read(offset: number, length: number): Promise<Uint8Array> },
    options: FixedRandom & BackupOf = {},
  ): Promise<EncryptedBackup> {
    const { header, fileKey } = await makeHeader(key, options);
    const encryption = await key.encryption(options.homebrew !== undefined);
    return new EncryptedBackup(key, header, fileKey, encryption, archive.size, (o, l) => archive.read(o, l));
  }

  /** sealBlock() under the save key this backup was made with, which must not be wiped yet. */
  sealBlock(platform: string, titleId: string, block: Omit<SealedBlock, "schema">): Promise<string> {
    return sealBlock(this.#key, platform, titleId, block);
  }

  /** Chunk `i` sealed: its bytes, then its tag. */
  async sealedChunk(i: number): Promise<Uint8Array> {
    if (this.#wiped) throw new LanternError("this backup's file key was wiped");
    const count = chunkCount(this.archiveSize);
    if (i < 0 || i >= count) throw new RangeError("no such chunk");
    const start = i * CHUNK;
    const length = Math.min(CHUNK, this.archiveSize - start);
    const plain = length > 0 ? await this.#archive(start, length) : new Uint8Array();
    if (plain.length !== length)
      throw new LanternError(`the archive gave ${plain.length} bytes at ${start}, not ${length}`);
    const sealed = xchacha20poly1305Seal(this.#fileKey, chunkNonce(i, i === count - 1), plain, this.header);
    // The nonce is the index alone: a chunk sealed again from other bytes would give two plaintexts under one key
    // and one nonce. The tag, 16 bytes a chunk, tells it (L-9.4-10, L-9.4-11).
    const tag = sealed.subarray(sealed.length - TAG);
    const seen = this.#tags.get(i);
    if (seen === undefined) this.#tags.set(i, tag.slice());
    else if (!equalBytes(seen, tag)) throw new LanternError(`the archive changed since chunk ${i} was first sealed`);
    return sealed;
  }

  /** `length` bytes of the encrypted backup from `offset`: an UploadSource's read(). */
  async read(offset: number, length: number): Promise<Uint8Array> {
    const end = Math.min(this.size, offset + length);
    const parts: Uint8Array[] = [];
    let at = offset;
    if (at < HEADER) {
      parts.push(this.header.subarray(at, Math.min(HEADER, end)));
      at = HEADER;
    }
    const record = CHUNK + TAG;
    while (at < end) {
      const i = Math.floor((at - HEADER) / record);
      const first = HEADER + i * record;
      const sealed = await this.sealedChunk(i);
      parts.push(sealed.subarray(at - first, Math.min(sealed.length, end - first)));
      at = first + sealed.length;
    }
    return concat(parts);
  }

  /** The whole backup, chunk after chunk, header first. */
  async *stream(): AsyncGenerator<Uint8Array> {
    yield this.header;
    for (let i = 0; i < chunkCount(this.archiveSize); i++) yield await this.sealedChunk(i);
  }

  /** Zeroes the file key. */
  wipe(): void {
    this.#fileKey.fill(0);
    this.#wiped = true;
  }
}

/** An archive as chunks of any size, cut again into the scheme's chunks of 64 KiB. */
async function* rechunk(source: AsyncIterable<Uint8Array> | Iterable<Uint8Array>): AsyncGenerator<Uint8Array> {
  let buffer = new Uint8Array(CHUNK);
  let held = 0;
  for await (const piece of source) {
    let at = 0;
    while (at < piece.length) {
      const n = Math.min(CHUNK - held, piece.length - at);
      buffer.set(piece.subarray(at, at + n), held);
      held += n;
      at += n;
      if (held === CHUNK) {
        yield buffer;
        buffer = new Uint8Array(CHUNK);
        held = 0;
      }
    }
  }
  if (held > 0) yield buffer.subarray(0, held);
  else buffer.fill(0);
}

/**
 * Encrypts an archive as a stream (the header, then each chunk sealed), with
 * a new file key and wrap nonce (`fileKey` and `wrapNonce` are for the test
 * vectors alone): a save's, or with `homebrew` that app's own. Each plaintext
 * chunk is zeroed once sealed; so is the file key at the end.
 */
export async function* encrypt(
  key: SaveKey,
  archive: AsyncIterable<Uint8Array> | Iterable<Uint8Array> | Uint8Array,
  options: FixedRandom & BackupOf = {},
): AsyncGenerator<Uint8Array> {
  const { header, fileKey } = await makeHeader(key, options);
  try {
    yield header;
    const source = archive instanceof Uint8Array ? [archive] : archive;
    let i = 0;
    let pending: Uint8Array | undefined;
    for await (const chunk of rechunk(source)) {
      if (pending !== undefined) {
        yield xchacha20poly1305Seal(fileKey, chunkNonce(i++, false), pending, header);
        pending.fill(0);
      }
      pending = chunk;
    }
    yield xchacha20poly1305Seal(fileKey, chunkNonce(i, true), pending ?? new Uint8Array(), header);
    pending?.fill(0);
  } finally {
    fileKey.fill(0);
  }
}

/** encrypt() into one array. */
export async function encryptBytes(
  key: SaveKey,
  archive: Uint8Array,
  options: FixedRandom & BackupOf = {},
): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  for await (const part of encrypt(key, archive, options)) parts.push(part);
  return concat(parts);
}

/** The key id a backup's header names, or undefined when it is not a save's (with `app`, an app's own). */
export function keyIdOf(header: Uint8Array, app = false): string | undefined {
  if (header.length < 16 || !equalBytes(header.subarray(0, 8), app ? APP_MAGIC : MAGIC)) return undefined;
  return toHex(header.subarray(8, 16));
}

/**
 * Decrypts a backup as a stream, each chunk given once its tag verified. The
 * last chunk is known only at the end, so a backup cut short or that goes on
 * after its last chunk throws DecryptionError only then: keep what this gives
 * aside (a `.part` file, memory) and restore it only once the iteration ended
 * without an error (L-9.4-1); decryptBytes() does so in memory. With
 * `homebrew`, that app's own backup: neither a save's nor another app's opens.
 */
export async function* decrypt(
  key: SaveKey,
  backup: AsyncIterable<Uint8Array> | Iterable<Uint8Array> | Uint8Array,
  options: BackupOf = {},
): AsyncGenerator<Uint8Array> {
  const source = backup instanceof Uint8Array ? [backup] : backup;
  const record = CHUNK + TAG;
  let buffer: Uint8Array = new Uint8Array(0);
  let header: Uint8Array | undefined;
  let fileKey: Uint8Array | undefined;
  let i = 0;
  const take = (n: number): Uint8Array => {
    // Views, not copies: a copy of the rest at each record made a whole backup in one piece quadratic.
    const out = buffer.subarray(0, n);
    buffer = buffer.subarray(n);
    return out;
  };
  try {
    for await (const piece of source) {
      buffer = buffer.length === 0 ? new Uint8Array(piece) : concat([buffer, piece]);
      if (header === undefined) {
        if (buffer.length < HEADER) continue;
        header = take(HEADER);
        fileKey = await openHeader(key, header, options.homebrew);
      }
      // A full record followed by more bytes is not the last one.
      while (buffer.length > record) {
        const plain = xchacha20poly1305Open(fileKey as Uint8Array, chunkNonce(i, false), take(record), header);
        if (plain === undefined) throw new DecryptionError(`chunk ${i} does not open: the backup was changed`);
        i++;
        yield plain;
      }
    }
    if (header === undefined) throw new DecryptionError("not an encrypted backup: shorter than its header");
    if (buffer.length < TAG) throw new DecryptionError("the backup ends without its last chunk");
    const plain = xchacha20poly1305Open(fileKey as Uint8Array, chunkNonce(i, true), buffer, header);
    if (plain === undefined) {
      throw new DecryptionError(`the last chunk (${i}) does not open: the backup was cut, changed or goes on after it`);
    }
    yield plain;
  } finally {
    fileKey?.fill(0);
  }
}

async function openHeader(key: SaveKey, header: Uint8Array, homebrew: string | undefined): Promise<Uint8Array> {
  const app = homebrew !== undefined;
  if (keyIdOf(header, app) === undefined)
    throw new DecryptionError(`not an encrypted backup of ${app ? APP_SCHEME : SCHEME}`);
  const id = toHex(header.subarray(8, 16));
  const mine = await key.keyId();
  if (id !== mine) throw new DecryptionError(`the backup needs the key ${id}, not this one (${mine})`);
  const wrapping = await kindOf(key, homebrew).wrapping;
  try {
    const fileKey = xchacha20poly1305Open(
      wrapping,
      header.subarray(16, 40),
      header.subarray(40, 88),
      header.subarray(0, 16),
    );
    if (fileKey === undefined)
      throw new DecryptionError(
        `the backup's header does not open: it was changed${app ? ", or is another homebrew's" : ""}`,
      );
    return fileKey;
  } finally {
    wrapping.fill(0);
  }
}

/** The archive of a backup, all or nothing: DecryptionError when any of it does not open. */
export async function decryptBytes(key: SaveKey, backup: Uint8Array, options: BackupOf = {}): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  try {
    for await (const part of decrypt(key, backup, options)) parts.push(part);
  } catch (e) {
    for (const part of parts) part.fill(0);
    throw e;
  }
  const out = concat(parts);
  for (const part of parts) part.fill(0);
  return out;
}

/** The chunks of an app's encrypted backup of `size` bytes; DecryptionError when no backup has that size. */
export function appChunkCount(size: number): number {
  const body = size - HEADER;
  const count = Math.ceil(body / (CHUNK + TAG));
  if (!Number.isSafeInteger(size) || body < TAG || body - (count - 1) * (CHUNK + TAG) < TAG)
    throw new DecryptionError(`no backup is ${size} bytes long`);
  return count;
}

/** The first and last byte of chunk `index` of a backup of `size` bytes, as a Range asks for them (SPEC.md § 9.5). */
export function appChunkRange(size: number, index: number): [number, number] {
  if (!Number.isInteger(index) || index < 0 || index >= appChunkCount(size))
    throw new RangeError(`no chunk ${index} in a backup of ${size} bytes`);
  const start = HEADER + index * (CHUNK + TAG);
  return [start, Math.min(size, start + CHUNK + TAG) - 1];
}

/**
 * An app's backup opened in part (SPEC.md § 9.5): made by open() of its header, its entry's `size` and its last chunk,
 * which opens as the one marked last, so that a backup cut short, or longer than it was, is refused like a whole one
 * (L-9.5-24). Once a chunk did not open, nothing more is given. A part is restored only once it is known to be whole,
 * by a digest read from inside the backup (L-9.5-25): that is the app's format. It holds the file key and the last
 * chunk until wipe().
 */
export class AppBackupChunks {
  /** The encrypted backup's size. */
  readonly size: number;
  /** How many chunks it has. */
  readonly count: number;
  /** The bytes the backup holds, decrypted. */
  readonly contentSize: number;
  readonly #header: Uint8Array;
  readonly #fileKey: Uint8Array;
  #last: Uint8Array = new Uint8Array();
  #refused = false;
  #wiped = false;

  private constructor(header: Uint8Array, fileKey: Uint8Array, size: number) {
    this.#header = header;
    this.#fileKey = fileKey;
    this.size = size;
    this.count = appChunkCount(size);
    this.contentSize = size - HEADER - this.count * TAG;
  }

  /** DecryptionError when `size` is no backup's, or the header or the last chunk does not open. */
  static async open(
    key: SaveKey,
    header: Uint8Array,
    size: number,
    last: Uint8Array,
    options: { homebrew: string },
  ): Promise<AppBackupChunks> {
    const count = appChunkCount(size);
    const head = new Uint8Array(header.subarray(0, HEADER));
    if (head.length < HEADER) throw new DecryptionError("not an encrypted backup: shorter than its header");
    const chunks = new AppBackupChunks(head, await openHeader(key, head, options.homebrew), size);
    try {
      chunks.#last = chunks.chunk(count - 1, last);
    } catch (e) {
      chunks.wipe();
      throw e;
    }
    return chunks;
  }

  /** The last chunk, opened. */
  get last(): Uint8Array {
    return this.#last;
  }

  /** Whether a chunk did not open: nothing of the backup is then restored. */
  get refused(): boolean {
    return this.#refused;
  }

  /** Chunk `index`, from 0, opened; DecryptionError when it is not of its size or does not open, and from then on. */
  chunk(index: number, sealed: Uint8Array): Uint8Array {
    if (this.#wiped) throw new LanternError("this backup's file key was wiped");
    if (this.#refused) throw new DecryptionError("a chunk of this backup did not open: nothing of it is restored");
    const [start, end] = appChunkRange(this.size, index);
    const plain =
      sealed.length === end - start + 1
        ? xchacha20poly1305Open(this.#fileKey, chunkNonce(index, index === this.count - 1), sealed, this.#header)
        : undefined;
    if (plain === undefined) {
      this.#refused = true;
      throw new DecryptionError(`chunk ${index} does not open: cut, changed, moved, or of another backup`);
    }
    return plain;
  }

  /** Zeroes the file key and the last chunk: it opens nothing more. */
  wipe(): void {
    this.#fileKey.fill(0);
    this.#last.fill(0);
    this.#wiped = true;
  }
}

/** The `Lantern-Save-Encryption` header of a backup sent in one request: a save's (§ 9.2), or an app's own (`app`, § 9.5). */
export function encryptionHeader(encryption: Encryption, app = false): string {
  if (encryption.scheme !== (app ? APP_SCHEME : SCHEME) || !KEY_ID.test(encryption.key_id))
    throw new RangeError("not an encryption of this scheme");
  return `${encryption.scheme}; key_id=${encryption.key_id}`;
}

// Saves between consoles (SPEC.md § 9.6).

/** What a backup says of itself, encrypted (SPEC.md § 9.6). */
export interface SealedBlock {
  schema: 1;
  /** Of the backup's bytes as sent: the entry's. */
  sha256: string;
  /** The entry's; absent when the entry has none, which is not the same as empty. */
  parents?: string[];
  /** For a save of kind `account`: newPersonId(), the same on every console where the person plays. */
  person?: string;
  /** The profile's name. */
  name?: string;
  /** contentSha256() of the save's files. */
  content_sha256?: string;
  /**
   * The copy the backup is: 32 lower-case hex digits drawn at random when the copy is made, kept wherever it goes and
   * given to no other (L-9.6-11).
   */
  copy?: string;
  /**
   * The `copy` of each copy it was made from, the newest first. After a copy is written into a console, the next one
   * made of that save names it (L-9.6-14). sealBlock() keeps the 8 newest, and drops the oldest, then the field,
   * rather than pass 1,024 bytes (L-9.6-12).
   */
  copy_parents?: string[];
}

const COPY_ID = /^[0-9a-f]{32}$/;
const COPY_PARENTS = 8;

function isCopyId(value: unknown): value is string {
  return typeof value === "string" && COPY_ID.test(value);
}

/** The key of a sealed block of a platform's title: 32 bytes of HKDF. Wipe it after. */
function sealWrappingKey(key: SaveKey, platform: string, titleId: string): Promise<Uint8Array> {
  const raw = key.bytes();
  return hkdfSha256(raw, utf8(`${INFO_SEAL_WRAP}${platform} ${titleId}`), 32).finally(() => raw.fill(0));
}

/**
 * The `sealed` of a backup, in Base64, for the title it is sent to: `block` as JSON, under a new file key and wrap
 * nonce (L-9.4-3; `fileKey` and `wrapNonce` are for the test vectors alone). RangeError for a `copy` or `copy_parents`
 * of another form, or a block over 1,024 bytes once `copy_parents` is dropped.
 */
export async function sealBlock(
  key: SaveKey,
  platform: string,
  titleId: string,
  block: Omit<SealedBlock, "schema">,
  fixed: FixedRandom = {},
): Promise<string> {
  const { sha256, parents, person, name, content_sha256, copy, copy_parents } = block;
  if (copy !== undefined && !isCopyId(copy)) throw new RangeError("a copy is 32 lower-case hex digits");
  if (copy_parents !== undefined && !copy_parents.every(isCopyId))
    throw new RangeError("copy_parents are 32 lower-case hex digits each");
  let line = copy_parents?.slice(0, COPY_PARENTS);
  // In this order; JSON.stringify leaves out what is undefined.
  const document = (): Uint8Array =>
    utf8(JSON.stringify({ schema: 1, sha256, parents, person, name, content_sha256, copy, copy_parents: line }));
  let plain = document();
  // The oldest go first, then the field (L-9.6-12).
  while (plain.length > SEALED_BLOCK && line !== undefined) {
    line = line.length > 1 ? line.slice(0, -1) : undefined;
    plain = document();
  }
  if (plain.length > SEALED_BLOCK)
    throw new RangeError(`a sealed block holds ${SEALED_BLOCK} bytes at most, not ${plain.length}`);
  const fileKey = fixed.fileKey !== undefined ? new Uint8Array(fixed.fileKey) : randomBytes(32);
  const nonce = fixed.wrapNonce !== undefined ? new Uint8Array(fixed.wrapNonce) : randomBytes(24);
  try {
    if (fileKey.length !== 32 || nonce.length !== 24) throw new RangeError("a file key of 32 bytes, a nonce of 24");
    const start = concat([SEAL_MAGIC, fromHex(await key.keyId())]);
    const wrapping = await sealWrappingKey(key, platform, titleId);
    try {
      const head = concat([start, nonce, xchacha20poly1305Seal(wrapping, nonce, fileKey, start)]);
      return toBase64(concat([head, xchacha20poly1305Seal(fileKey, chunkNonce(0, true), plain, head)]));
    } finally {
      wrapping.fill(0);
    }
  } finally {
    fileKey.fill(0);
    plain.fill(0);
  }
}

/** The bytes of a sealed block; undefined when it does not open with this key, for this title. */
async function unseal(
  key: SaveKey,
  platform: string,
  titleId: string,
  data: Uint8Array,
): Promise<Uint8Array | undefined> {
  if (data.length < HEADER + TAG || data.length > HEADER + SEALED_BLOCK + TAG) return undefined;
  if (!equalBytes(data.subarray(0, 8), SEAL_MAGIC) || toHex(data.subarray(8, 16)) !== (await key.keyId()))
    return undefined;
  const head = data.subarray(0, HEADER);
  const wrapping = await sealWrappingKey(key, platform, titleId);
  let fileKey: Uint8Array | undefined;
  try {
    fileKey = xchacha20poly1305Open(wrapping, data.subarray(16, 40), data.subarray(40, HEADER), data.subarray(0, 16));
    if (fileKey === undefined) return undefined;
    return xchacha20poly1305Open(fileKey, chunkNonce(0, true), data.subarray(HEADER), head);
  } finally {
    wrapping.fill(0);
    fileKey?.fill(0);
  }
}

function sameParents(said: unknown, listed: readonly string[] | undefined): boolean {
  if (listed === undefined) return said === undefined;
  return Array.isArray(said) && said.length === listed.length && said.every((p, i) => p === listed[i]);
}

/**
 * What a listed entry's `sealed` says (SPEC.md § 9.6, L-9.6-7); undefined when it has none or a reader ignores it: it
 * does not open with this key for the entry's platform and title, is not of `schema` 1, its `sha256` or `parents` are
 * not the entry's, or it is malformed. It does not throw for any of these, so that one backup never stops a listing.
 */
export async function readBlock(
  key: SaveKey,
  entry: Pick<Save, "platform" | "title_id" | "sha256" | "parents" | "sealed">,
): Promise<SealedBlock | undefined> {
  const { sealed } = entry;
  if (typeof sealed !== "string" || sealed.length > SEALED_CHARS) return undefined;
  const data = fromBase64(sealed);
  if (data === undefined) return undefined;
  const plain = await unseal(key, entry.platform, entry.title_id, data);
  if (plain === undefined) return undefined;
  let block: unknown;
  try {
    block = JSON.parse(fromUtf8(plain));
  } catch {
    return undefined;
  }
  if (typeof block !== "object" || block === null || Array.isArray(block)) return undefined;
  const said = block as Record<string, unknown>;
  if (said["schema"] !== 1 || said["sha256"] !== entry.sha256 || !sameParents(said["parents"], entry.parents))
    return undefined;
  for (const k of ["person", "name", "content_sha256"])
    if (said[k] !== undefined && typeof said[k] !== "string") return undefined;
  // A field of another form is absent, the rest of the block read (L-9.6-13).
  if (!isCopyId(said["copy"])) delete said["copy"];
  const line = said["copy_parents"];
  if (!(Array.isArray(line) && line.length <= COPY_PARENTS && line.every(isCopyId))) delete said["copy_parents"];
  return said as unknown as SealedBlock;
}

/** A new person's id: 32 lower-case hex digits from a secure random source (L-9.6-6). */
export function newPersonId(): string {
  return toHex(randomBytes(16));
}

/** One file of a save: its path from the save's root (names joined by `/`), its size and its SHA-256 in hex. */
export interface ContentFile {
  path: string;
  size: number;
  sha256: string;
}

/**
 * The digest of what a save holds (SPEC.md § 9.6), the same on every console: of its files, in any order here, taken
 * in the order of their paths' UTF-8 bytes. Hash each file as it is read; folders count for nothing.
 */
export function contentSha256(files: Iterable<ContentFile>): string {
  const sorted = [...files].map((f) => ({ ...f, name: utf8(f.path) }));
  sorted.sort((a, b) => compareBytes(a.name, b.name));
  const h = new Sha256();
  const zero = new Uint8Array(1);
  for (const f of sorted) {
    if (!Number.isSafeInteger(f.size) || f.size < 0 || !/^[0-9a-f]{64}$/.test(f.sha256))
      throw new RangeError("a file is its size, a whole number from 0, and its SHA-256 in lower-case hex");
    for (const part of [f.name, zero, utf8(String(f.size)), zero, fromHex(f.sha256)]) h.update(part);
  }
  return toHex(h.digest());
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    const d = (a[i] as number) - (b[i] as number);
    if (d !== 0) return d;
  }
  return a.length - b.length;
}

/** What a client concludes of a title's backups (SPEC.md § 9.6): nothing newer, a newer one, or a choice to show. */
export type Conclusion =
  { kind: "same"; saveId: string } | { kind: "newer"; saveId: string } | { kind: "ask"; heads: string[] };

/**
 * What to conclude of one person's backups of a title, of one `kind` and `slot`, newest first as the server lists
 * them, given `base`: the backup last sent from this console's save or written into it.
 *
 * - `same`: the only head is the base, there is nothing newer;
 * - `newer`: the only head was made from the base; it may be offered;
 * - `ask`: several heads, no base, or a line that cannot be followed back to it: `heads`, newest first.
 *
 * Nothing is written into a console unless its user asks (L-9.6-8). Show each choice, the console's own save among
 * them (L-9.6-9); the backup sent after it names those heads in `parents`, 8 at most, newest first
 * (`heads.slice(0, 8)`, L-9.6-10), so that the choice is not asked again.
 */
export function conclude(entries: readonly Pick<Save, "save_id" | "parents">[], base?: string | null): Conclusion {
  const byId = new Map(entries.map((e) => [e.save_id, e]));
  const named = new Set(entries.flatMap((e) => e.parents ?? []));
  const heads = entries.map((e) => e.save_id).filter((id) => !named.has(id));
  const head = heads[0];
  if (heads.length === 1 && head !== undefined && base !== undefined && base !== null) {
    if (head === base) return { kind: "same", saveId: base };
    const seen = new Set<string>();
    const todo = [head];
    for (let id = todo.pop(); id !== undefined; id = todo.pop()) {
      for (const parent of byId.get(id)?.parents ?? []) {
        if (parent === base) return { kind: "newer", saveId: head };
        if (!seen.has(parent)) {
          seen.add(parent);
          todo.push(parent);
        }
      }
    }
  }
  return { kind: "ask", heads };
}
