/**
 * One account's devices together (SPEC.md § 28): what a device seals for the others, and what it concludes from what
 * it reads.
 *
 * A server is a letterbox that reads nothing. Each device seals its documents with the group key, made from the save
 * key of § 9.4, sends what changed with `client.groupExchange()`, and takes the others'. What to do with them is the
 * app's: these helpers hold the rules that every app shares. Vectors: vectors/groups.json.
 *
 *     const key = await groups.GroupKey.fromSaveKey(saveKey, "org.example.frostline");
 *     const seq = groups.nextSeq(last, Math.floor(Date.now() / 1000));
 *     const sent = key.seal(deviceId, "presence", seq, groups.presence(member, 60));
 *     const answer = await client.groupExchange(key.homebrew, [sent], { since });
 *     for (const device of answer.devices.slice(1)) {
 *       for (const entry of device.documents) {
 *         // DecryptionError: drop it (L-28-18)
 *         const plain = key.openText(device.device_id, entry.name, entry.seq, entry.sealed ?? "");
 *       }
 *     }
 *
 * The library keeps nothing: the highest `seq` taken of each member and name (L-28-22), the device under which a
 * member was first taken (L-28-28) and the largest count of a period (L-28-31) are the app's to keep across restarts.
 */

import { DocumentError, isObject, type JSONObject, SCHEMA } from "./base.ts";
import { concat, fromBase64, fromHex, randomBytes, toHex, utf8 } from "./bytes.ts";
import { xchacha20poly1305Open, xchacha20poly1305Seal } from "./chacha.ts";
import { DecryptionError, hkdfSha256, KEY_ID, type SaveKey } from "./e2e.ts";
import { loadJson } from "./limits.ts";
import { HOMEBREW_ID } from "./vocabulary.ts";

/** The first bytes of a sealed document, lantern-group-e2e-1. */
export const MAGIC = utf8("LTNGRP01");
/** The largest sealed document, and the most names a device keeps for one homebrew (L-28-10). */
export const SEALED_LIMIT = 16384;
export const NAMES_LIMIT = 16;
/** The smallest sealed document: the first bytes, the key id, the nonce and the tag (L-28-9). */
export const SEALED_LEAST = 56;
/** Seconds between two exchanges while what is shared is in use, otherwise, and at the least (L-28-35, L-28-36). */
export const IN_USE = 60;
export const AT_REST = 300;
export const LEAST_INTERVAL = 30;
/** The largest `seq`. */
export const SEQ_LIMIT = Number.MAX_SAFE_INTEGER;

const INFO = "lantern-group-e2e-1 wrap ";
const NAME = /^[a-z][a-z0-9_]{0,31}$/;
const MEMBER = /^[0-9a-z_-]{1,32}$/;

/** Whether `name` names a document of a group. */
export function isName(name: string): boolean {
  return NAME.test(name);
}

/** A document as it is sent: its name, its turn and its sealed bytes. */
export interface SealedDocument {
  readonly name: string;
  readonly seq: number;
  readonly sealed: Uint8Array;
}

function hasMagic(sealed: Uint8Array): boolean {
  return sealed.length >= SEALED_LEAST && MAGIC.every((byte, i) => sealed[i] === byte);
}

/** The key id of a sealed document, in clear; undefined for anything else. */
export function keyIdOf(sealed: Uint8Array): string | undefined {
  return hasMagic(sealed) ? toHex(sealed.subarray(8, 16)) : undefined;
}

/**
 * The key of one homebrew's group, and its key id (§ 9.4's). A process that only exchanges is given these two and
 * never the save key nor its phrase (L-28-15): `new GroupKey(homebrew, key, keyId)`. Never send it anywhere
 * (L-28-14).
 */
export class GroupKey {
  readonly homebrew: string;
  readonly keyId: string;
  readonly #key: Uint8Array;

  constructor(homebrew: string, key: Uint8Array, keyId: string) {
    if (!HOMEBREW_ID.test(homebrew)) throw new RangeError(`${JSON.stringify(homebrew.slice(0, 80))} is not an id`);
    if (key.length !== 32 || !KEY_ID.test(keyId))
      throw new RangeError("a group key is 32 bytes and its key id 16 lower-case hex digits");
    this.homebrew = homebrew;
    this.keyId = keyId;
    this.#key = new Uint8Array(key);
  }

  /** HKDF-SHA-256 of the save key, info `lantern-group-e2e-1 wrap <homebrew>`. */
  static async fromSaveKey(saveKey: SaveKey, homebrew: string): Promise<GroupKey> {
    if (!HOMEBREW_ID.test(homebrew)) throw new RangeError(`${JSON.stringify(homebrew.slice(0, 80))} is not an id`);
    const raw = saveKey.bytes();
    try {
      const key = await hkdfSha256(raw, utf8(INFO + homebrew), 32);
      try {
        return new GroupKey(homebrew, key, await saveKey.keyId());
      } finally {
        key.fill(0);
      }
    } finally {
      raw.fill(0);
    }
  }

  /** A copy of the key's 32 bytes, for the process that exchanges; keep it where the system protects keys. */
  bytes(): Uint8Array {
    return new Uint8Array(this.#key);
  }

  #aad(head: Uint8Array, deviceId: string, name: string, seq: number): Uint8Array {
    return concat([head, utf8([this.homebrew, deviceId, name, String(seq)].join("\n"))]);
  }

  /**
   * Seals `plaintext` as this device's document `name` of turn `seq`. `nonce`: the vectors' tests alone; a new one is
   * drawn each time (L-28-16).
   */
  seal(
    deviceId: string,
    name: string,
    seq: number,
    plaintext: Uint8Array,
    options: { nonce?: Uint8Array } = {},
  ): SealedDocument {
    if (!isName(name)) throw new RangeError(`${JSON.stringify(name.slice(0, 40))} is not a document's name`);
    if (!Number.isSafeInteger(seq) || seq < 1) throw new RangeError("seq is 1 to 2^53-1");
    if (plaintext.length > SEALED_LIMIT - SEALED_LEAST)
      throw new RangeError(`a sealed document is ${SEALED_LIMIT} bytes at most`);
    const nonce = options.nonce ?? randomBytes(24);
    if (nonce.length !== 24) throw new RangeError("a nonce is 24 bytes");
    const head = concat([MAGIC, fromHex(this.keyId), nonce]);
    const body = xchacha20poly1305Seal(this.#key, nonce, plaintext, this.#aad(head, deviceId, name, seq));
    return { name, seq, sealed: concat([head, body]) };
  }

  /**
   * Its plaintext. DecryptionError for another key, another device, name, homebrew or turn, or a changed byte: take
   * nothing of it (L-28-18). `keyIdOf()` says which key it needs (L-28-19).
   */
  open(deviceId: string, name: string, seq: number, sealed: Uint8Array): Uint8Array {
    if (!hasMagic(sealed) || sealed.length > SEALED_LIMIT) throw new DecryptionError("not a group's document");
    if (keyIdOf(sealed) !== this.keyId) throw new DecryptionError("sealed with another key");
    const out = xchacha20poly1305Open(
      this.#key,
      sealed.subarray(16, 40),
      sealed.subarray(40),
      this.#aad(sealed.subarray(0, 40), deviceId, name, seq),
    );
    if (out === undefined) throw new DecryptionError("it does not open");
    return out;
  }

  /** open() of the base64 that an answer gives. */
  openText(deviceId: string, name: string, seq: number, sealed: string): Uint8Array {
    const raw = fromBase64(sealed);
    if (raw === undefined) throw new DecryptionError("not a group's document");
    return this.open(deviceId, name, seq, raw);
  }
}

/**
 * What a document says once open: `member`, the app's name for the device; `every`, of the document `presence` alone,
 * the seconds until its next exchange; `doc`, of any other, the app's document, null once withdrawn.
 */
export interface Plaintext {
  readonly member: string;
  readonly every?: number;
  readonly doc?: JSONObject | null;
}

function isEvery(every: unknown): every is number {
  return Number.isInteger(every) && (every as number) >= 30 && (every as number) <= 900;
}

/** The plaintext of the document `presence`, sent anew at each exchange (L-28-23). */
export function presence(member: string, every: number): Uint8Array {
  if (!MEMBER.test(member) || !isEvery(every))
    throw new RangeError("member is 1 to 32 of [0-9a-z_-] and every is 30 to 900");
  return utf8(JSON.stringify({ schema: SCHEMA, member, every }));
}

/**
 * The plaintext of any other document; `doc` carries its own `schema`, or is null once the app withdraws it. Put no
 * password, PIN, token or key in it (L-28-17).
 */
export function document(member: string, doc: JSONObject | null): Uint8Array {
  if (!MEMBER.test(member)) throw new RangeError("member is 1 to 32 of [0-9a-z_-]");
  return utf8(JSON.stringify({ schema: SCHEMA, member, doc }));
}

/**
 * What an open document says; undefined, as absent and without an error, for a newer schema or another form
 * (L-28-20). Read `doc.schema` the same way: it is the app's.
 */
export function readPlaintext(name: string, plaintext: Uint8Array): Plaintext | undefined {
  let said: unknown;
  try {
    said = loadJson(plaintext, { where: "a group's document" });
  } catch (e) {
    if (e instanceof DocumentError) return undefined;
    throw e;
  }
  if (!isObject(said) || said["schema"] !== SCHEMA) return undefined;
  const { member, every, doc } = said;
  if (typeof member !== "string" || !MEMBER.test(member)) return undefined;
  if (name === "presence") return isEvery(every) ? { member, every } : undefined;
  if (doc !== null && !isObject(doc)) return undefined;
  return { member, doc: doc as JSONObject | null };
}

/**
 * The `seq` to send for a name: above every one sent before, and no less than the clock's Unix time (L-28-21).
 * `last`: the highest sent, or the one the server says it keeps when higher.
 */
export function nextSeq(last: number | null | undefined, now: number): number {
  return Math.max(now, (last ?? 0) + 1);
}

/** Whether a document of turn `seq` is taken, `highest` being the highest taken for its member and name (L-28-22). */
export function takes(highest: number | null | undefined, seq: number): boolean {
  return highest === null || highest === undefined || seq > highest;
}

/**
 * Whether a member is away (L-28-24). `quiet`: the seconds, by this device's own clock, since its `presence` last took
 * a higher `seq` than an earlier exchange gave since this process started; null or undefined when it never did: what a
 * first exchange gives says nothing.
 */
export function isAway(every: number, quiet: number | null | undefined): boolean {
  return quiet === null || quiet === undefined || quiet >= Math.max(3 * every, 180);
}

/** The names to send again, with a higher `seq`: those an answer does not list at the `seq` last sent (L-28-40). */
export function toResend(sent: Readonly<Record<string, number>>, listed: Readonly<Record<string, number>>): string[] {
  return Object.entries(sent)
    .filter(([name, seq]) => !Object.hasOwn(listed, name) || listed[name] !== seq)
    .map(([name]) => name);
}

/** What an exchange's answer is to a client. */
export type AnswerRead = "ok" | "unreachable" | "withdrawn";

/**
 * What an exchange's answer is to a client (L-28-33, L-28-34). `status` is null or undefined when the server was not
 * reached; `tookPart`, whether this device kept something there before; `offered`, `features.groups` of a handshake
 * taken with that token, absent when none was. Once withdrawn, stop applying what came by this channel alone, and say
 * so.
 */
export function readAnswer(
  status: number | null | undefined,
  code: string | null | undefined,
  options: { tookPart: boolean; offered?: number | null },
): AnswerRead {
  if (options.offered === 0 || (status === 401 && code === "unauthorized")) return "withdrawn";
  if (status === 403 && code === "account_frozen") return "withdrawn";
  // limits.groups_new, for a device that never took part
  if (status === 403 && code === "forbidden") return options.tookPart ? "withdrawn" : "ok";
  return typeof status === "number" && status >= 200 && status < 300 ? "ok" : "unreachable";
}

/** What to do with a member's document. */
export type MemberJudged = "take" | "ask" | "changed" | "ignore";

/**
 * What to do with a member's document (L-28-26 to L-28-28): `take` it, `ask` its user to confirm the member, say that
 * its device `changed` (and take nothing until confirmed again), or `ignore` it (this device's own member). `devices`
 * maps a confirmed member to the `device_id` it was first taken under.
 */
export function judgeMember(
  confirmed: Iterable<string>,
  devices: Readonly<Record<string, string>>,
  own: string,
  member: string,
  deviceId: string,
): MemberJudged {
  if (member === own) return "ignore";
  if (![...confirmed].includes(member)) return "ask";
  return Object.hasOwn(devices, member) && devices[member] !== deviceId ? "changed" : "take";
}

/**
 * A count that only grows within a period, such as the minutes played in a day: the largest taken, over every channel,
 * never their sum (L-28-30, L-28-31).
 */
export function dayCount(taken: number | null | undefined, ...told: (number | null | undefined)[]): number | undefined {
  const known = [taken, ...told].filter((v): v is number => typeof v === "number");
  return known.length > 0 ? Math.max(...known) : undefined;
}
