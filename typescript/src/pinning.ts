/**
 * What a client pins: the servers it paired with (SPEC.md § 5.3, § 5.4: their
 * key's fingerprint, its token and device key: `ServerStore`), and the keys
 * of each homebrew (§ 8.4: `KeyPins`). Each is an interface with a memory
 * implementation here; the `node` entry adds files (`FileServerStore`,
 * `FileKeyPins`), and a browser app keeps its own in IndexedDB.
 */

import { isObject, type JSONObject } from "./base.ts";
import type { Homebrew } from "./generated/models.ts";
import { keyChange, keyFingerprint } from "./homebrew.ts";
import { origin, sameOrigin } from "./http.ts";
import type { PeerPin } from "./peers.ts";

/** Where a client keeps the key it pinned per homebrew id and platform. */
export interface KeyPins {
  /** The pinned key (base64), "" when the id was first installed unsigned, undefined when never installed. */
  pinned(platform: string, homebrewId: string): Promise<string | undefined> | string | undefined;
  /** Pin `publicKey` ("" for none) for the id, after an install the user accepted. */
  pin(platform: string, homebrewId: string, publicKey: string): Promise<void> | void;
  /** Forget the id's key, once it is uninstalled. */
  forget(platform: string, homebrewId: string): Promise<void> | void;
}

/** checkKey()'s answer: `change` is "pin", "same" or "changed", with both keys and their short fingerprints. */
export interface KeyDecision {
  change: "pin" | "same" | "changed";
  pinned: string | undefined;
  offered: string;
  needsConsent: boolean;
  pinnedFingerprint: string | undefined;
  offeredFingerprint: string | undefined;
}

/** Whether `entry`'s key is the one pinned for its id (SPEC.md § 8.4). */
export async function checkKey(pins: KeyPins, entry: Homebrew): Promise<KeyDecision> {
  const pinned = await pins.pinned(entry.platform, entry.id);
  const offered = entry.signature?.public_key ?? "";
  const change = keyChange(pinned, entry);
  return {
    change,
    pinned,
    offered,
    needsConsent: change === "changed",
    pinnedFingerprint: pinned ? keyFingerprint(pinned) : undefined,
    offeredFingerprint: offered ? keyFingerprint(offered) : undefined,
  };
}

/** Pins kept in memory. */
export class MemoryKeyPins implements KeyPins {
  #pins = new Map<string, string>();
  pinned(platform: string, homebrewId: string): string | undefined {
    return this.#pins.get(`${platform}/${homebrewId}`);
  }
  pin(platform: string, homebrewId: string, publicKey: string): void {
    this.#pins.set(`${platform}/${homebrewId}`, publicKey);
  }
  forget(platform: string, homebrewId: string): void {
    this.#pins.delete(`${platform}/${homebrewId}`);
  }
}

/**
 * What a client keeps of a server it paired with, by its `uid`: where it is,
 * the fingerprint of the key it pinned (`spki`, SHA-256 hex; absent when a CA
 * vouches for its certificate), its token, the device key the token is bound
 * to (`key`: its secret seed, base64; absent for a bearer-only token or a key
 * kept elsewhere, such as a non-extractable CryptoKey in IndexedDB), the
 * scopes and rating cap the token carries, and when it paired. Fields this
 * library does not know are kept, and written back.
 */
export interface ServerRecord {
  uid: string;
  url: string;
  token: string;
  name: string;
  spki?: string;
  key?: string;
  scopes: string[];
  bound: boolean;
  rating_cap?: JSONObject;
  paired: string;
  [other: string]: unknown;
}

/** A record read from a store, or undefined when it is not one this library can use. */
export function readServerRecord(data: unknown): ServerRecord | undefined {
  if (!isObject(data)) return undefined;
  const { uid, url, token } = data;
  if (typeof uid !== "string" || typeof url !== "string" || typeof token !== "string") return undefined;
  const out: ServerRecord = {
    ...data,
    uid,
    url,
    token,
    name: typeof data["name"] === "string" ? data["name"] : "",
    scopes: Array.isArray(data["scopes"]) ? data["scopes"].filter((s): s is string => typeof s === "string") : [],
    bound: data["bound"] === true,
    paired: typeof data["paired"] === "string" ? data["paired"] : "",
  };
  for (const key of ["spki", "key"] as const) if (typeof data[key] !== "string") delete out[key];
  if (!isObject(data["rating_cap"])) delete out.rating_cap;
  return out;
}

/**
 * Where a client keeps the servers it paired with: their tokens and device keys
 * are secrets, kept where the system protects them when it has such a place (SPEC.md § 5.4).
 */
export interface ServerStore {
  server(uid: string): Promise<ServerRecord | undefined> | ServerRecord | undefined;
  servers(): Promise<ServerRecord[]> | ServerRecord[];
  /** Keep `record` (a new pairing replaces the server's former one). */
  save(record: ServerRecord): Promise<void> | void;
  /**
   * Forget the server's token. A store keeps the device key it was bound to (`keptKey()`), for the next pairing with
   * that server (SPEC.md § 5.4, L-5.8-8): only erasing the app's data erases it.
   */
  forget(uid: string): Promise<void> | void;
  /**
   * The device key kept for the server: its record's, else the one kept when it was forgotten. Optional: a store of
   * an app's own without it gives the key of its record alone, so it is lost with `forget()`.
   */
  keptKey?(uid: string): Promise<KeptKey | undefined> | KeptKey | undefined;
}

/**
 * The device key a client made for a server, kept after the token is gone (SPEC.md § 5.4): its secret seed (`key`,
 * base64), with the address (`url`) and the pinned key (`spki`) of the server it was made for.
 */
export interface KeptKey {
  url: string;
  key: string;
  spki?: string;
}

/** A kept key read from a store, or undefined when it is not one. */
export function readKeptKey(data: unknown): KeptKey | undefined {
  if (!isObject(data)) return undefined;
  const { url, key, spki } = data;
  if (typeof url !== "string" || typeof key !== "string") return undefined;
  return typeof spki === "string" ? { url, key, spki } : { url, key };
}

/** What a store keeps of `record`'s device key; undefined when the record has none. */
export function keyOfRecord(record: ServerRecord | undefined): KeptKey | undefined {
  return readKeptKey(record);
}

/**
 * Whether this is the server the key was made for, reached at the same origin or with the key pinned there
 * (L-5.4-18). The `uid` is what it was found by.
 */
export function keptKeyServes(kept: KeptKey, url: string, spki: string | undefined): boolean {
  if (kept.spki !== undefined && spki !== undefined && kept.spki.toLowerCase() === spki.toLowerCase()) return true;
  try {
    return sameOrigin(origin(kept.url), origin(url));
  } catch {
    return false;
  }
}

/** The key `store` keeps for the server of `uid`, a store without `keptKey()` answering from its record. */
export async function keptKey(store: ServerStore, uid: string): Promise<KeptKey | undefined> {
  if (store.keptKey !== undefined) return store.keptKey(uid);
  return keyOfRecord(await store.server(uid));
}

/** Servers kept in memory. */
export class MemoryServerStore implements ServerStore {
  #servers = new Map<string, ServerRecord>();
  #keys = new Map<string, KeptKey>();
  server(uid: string): ServerRecord | undefined {
    return this.#servers.get(uid);
  }
  servers(): ServerRecord[] {
    return [...this.#servers.values()];
  }
  save(record: ServerRecord): void {
    if (record.key !== undefined) this.#keys.delete(record.uid);
    else this.#keep(record.uid);
    this.#servers.set(record.uid, record);
  }
  forget(uid: string): void {
    this.#keep(uid);
    this.#servers.delete(uid);
  }
  keptKey(uid: string): KeptKey | undefined {
    return keyOfRecord(this.#servers.get(uid)) ?? this.#keys.get(uid);
  }
  #keep(uid: string): void {
    const former = keyOfRecord(this.#servers.get(uid));
    if (former !== undefined) this.#keys.set(uid, former);
  }
}

/**
 * Where a client keeps the peers its user let it use, by the peer's `uid`, for one console profile (SPEC.md § 19.6,
 * L-19.6-6): a pin belongs to a peer, never to an address. A client lets its user list them and forget one
 * (L-19.6-7), which puts the peer back in First sight or Unprotected.
 */
export interface PeerPins {
  pin(uid: string): Promise<PeerPin | undefined> | PeerPin | undefined;
  /** Keep `pin` for `uid`, in place of any former one. */
  save(uid: string, pin: PeerPin): Promise<void> | void;
  forget(uid: string): Promise<void> | void;
  /** Every peer pinned, for a screen of them. */
  list(): Promise<[uid: string, pin: PeerPin][]> | [uid: string, pin: PeerPin][];
}

/** Peer pins kept in memory. */
export class MemoryPeerPins implements PeerPins {
  #pins = new Map<string, PeerPin>();
  pin(uid: string): PeerPin | undefined {
    return this.#pins.get(uid);
  }
  save(uid: string, pin: PeerPin): void {
    this.#pins.set(uid, pin);
  }
  forget(uid: string): void {
    this.#pins.delete(uid);
  }
  list(): [string, PeerPin][] {
    return [...this.#pins];
  }
}
