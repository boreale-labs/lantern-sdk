/**
 * Accounts, devices and invitations (SPEC.md § 5.1, § 5.5, § 5.7): what a
 * server keeps so that LanternApp can issue tokens by pairing, check them and
 * their signatures, and answer the administration API.
 *
 * `Accounts` is the interface a server implements over its own store;
 * `MemoryAccounts` is a complete one, held in memory, for tests, demos and as a
 * reference to read. What is kept follows SPEC.md § 5: a token's hash only
 * (never the token), the device's public key when it paired with one, the
 * scopes approved (never more than its account's), its rating cap, and the
 * invitation it came by, and why an account or a device is suspended (§ 5.11).
 */

import { createHash, randomBytes, randomInt, timingSafeEqual } from "node:crypto";
import { toBase64Url, toHex } from "../bytes.ts";
import type { ClientApp, RatingCap } from "../generated/models.ts";

import { CODE_ALPHABET } from "../vocabulary.ts";

export { CODE_ALPHABET };
/** An account's name (SPEC.md § 5.7). */
export const ACCOUNT_NAME = /^[A-Za-z0-9._-]{1,64}$/;
/** The scopes, in the order the handshake lists them (SPEC.md § 4.2). */
export const SCOPES = [
  "library",
  "saves",
  "cheats",
  "cheats.write",
  "requests",
  "admin",
  "sync.read",
  "sync.write",
  "account",
  "messages",
  "app_backups",
  "groups",
] as const;
export const INVITATION_SYMBOLS = 16; // 80 bits (SPEC.md § 5.5)

/** An RFC 3339 time, in UTC, to the second. */
export function utc(when: Date = new Date()): string {
  return when.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** A time of RFC 3339 with its offset, as milliseconds; undefined otherwise. */
export function parseTime(text: string | undefined): number | undefined {
  if (!text || !/^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/.test(text)) return undefined;
  const t = Date.parse(text);
  return Number.isNaN(t) ? undefined : t;
}

/** What a server keeps of a token (SPEC.md § 5.1): its SHA-256, hex. */
export function tokenHash(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

/** A new token: `et_` and 256 random bits. */
export function newToken(): string {
  return `et_${toBase64Url(randomBytes(32))}`;
}

export function newId(prefix: string, bytes = 9): string {
  return `${prefix}${toBase64Url(randomBytes(bytes))}`;
}

/** A device's id (SPEC.md § 5.7): `d_` and 16 hex digits, its key in the sync collection `installed` (§ 20.2). */
export function newDeviceId(): string {
  return `d_${toHex(randomBytes(8))}`;
}

/** A code of the pairing alphabet, `symbols` long, in groups of 4 joined by `-` (SPEC.md § 5.2). */
export function newCode(symbols: number): string {
  let raw = "";
  for (let i = 0; i < symbols; i++) raw += CODE_ALPHABET[randomInt(CODE_ALPHABET.length)];
  return (raw.match(/.{1,4}/g) ?? []).join("-");
}

/** A code as a user typed it, compared without case, spaces or dashes. */
export function typedCode(text: string): string {
  return text.replace(/[\s-]/g, "").toUpperCase();
}

export function sameCode(a: string, b: string): boolean {
  const x = Buffer.from(typedCode(a));
  const y = Buffer.from(typedCode(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

/** The scopes this text knows among `scopes`, in their order, each once. */
export function orderedScopes(scopes: Iterable<string>): string[] {
  const wanted = new Set(scopes);
  return SCOPES.filter((s) => wanted.has(s));
}

/**
 * Why an access is suspended and until when (SPEC.md § 5.11), as its account or its device keeps it. `reason` is
 * what the person who runs the server wrote for the one suspended to read, in `language`: never a private note.
 * `messages` false closes their messages, which a suspension keeps open otherwise. `of` says what is suspended:
 * the server sets it when it answers, and no store keeps it.
 */
export interface Suspension {
  reason?: string;
  language?: string;
  until?: string;
  messages?: boolean;
  of?: "account" | "device";
}

/** Whether the `until` of a suspension has passed: it is lifted then (L-5.11-4). */
export function suspensionOver(
  suspension: { until?: string | undefined } | undefined,
  now: number = Date.now(),
): boolean {
  const until = parseTime(suspension?.until);
  return until !== undefined && until <= now;
}

/**
 * Whether an account (`state` `frozen`) or a device (`suspended`) is suspended now: ask this rather than those
 * fields, which stay after the suspension's `until`.
 */
export function isFrozen(access: User | Device, now: number = Date.now()): boolean {
  const held = "state" in access ? access.state === "frozen" : access.suspended === true;
  return held && !suspensionOver(access.suspension, now);
}

/** `user` after a change of its state or suspension, for a store to keep. */
export function suspendedUser(user: User, change: UserChange): User {
  const out: User = { ...user };
  if (change.state !== undefined) {
    out.state = change.state;
    delete out.suspension;
  }
  if (change.suspension === null) delete out.suspension;
  else if (change.suspension !== undefined) out.suspension = change.suspension;
  if (out.state !== "frozen") delete out.suspension; // its reason erased (L-5.11-13)
  return out;
}

/** `device` after a change of `suspended` or of its suspension, for a store to keep. */
export function suspendedDevice(device: Device, change: DeviceChange): Device {
  const out: Device = { ...device };
  if (change.suspended !== undefined) {
    out.suspended = change.suspended;
    delete out.suspension;
  }
  if (change.suspension === null) delete out.suspension;
  else if (change.suspension !== undefined) out.suspension = change.suspension;
  if (out.suspended !== true) delete out.suspension;
  return out;
}

/**
 * An account (SPEC.md § 5.7): its name, state and scopes. No password: a server's own means may give it one.
 * Its `ratingCap` holds for every device of the account, whatever the cap a device carries: the stricter of
 * the two applies (`ratings.stricter`).
 */
export interface User {
  name: string;
  scopes: string[];
  state: "active" | "frozen";
  created: string;
  ratingCap?: RatingCap;
  /** Why, with `state` `frozen` (SPEC.md § 5.11). */
  suspension?: Suspension;
}

/** A paired device and its token (SPEC.md § 5.1, § 5.7), as kept: the token's hash, never the token. */
export interface Device {
  id: string;
  tokenHash: string;
  user: string;
  device: string;
  scopes: string[];
  created: string;
  key?: Uint8Array;
  ratingCap?: RatingCap;
  invitation?: string;
  expires?: string;
  /** When a request last came with its token, to the minute (SPEC.md § 5.8, L-5.8-4). */
  lastUsed?: string;
  /** The client's name and version, as it says them (SPEC.md § 5.2). */
  app?: ClientApp;
  /**
   * Held back by the server's owner: the device stays paired, and is answered as a frozen account until it is
   * lifted. Not in the specification; the wire shows it as `frozen` (SPEC.md § 5.1, § 5.7). Absent is false.
   */
  suspended?: boolean;
  /** Why, with `suspended` (SPEC.md § 5.11). */
  suspension?: Suspension;
}

/** An invitation (SPEC.md § 5.5). */
export interface Invitation {
  id: string;
  code: string;
  user: string;
  scopes: string[];
  expires: string;
  devices: number;
  used: number;
  ratingCap?: RatingCap;
  note?: string;
  created: string;
}

/**
 * The device key of a suspended device that signed out (SPEC.md § 5.11): no key held is paired again, until the
 * hold is released or its account deleted. `id` is the device's former id.
 */
export interface Hold {
  id: string;
  user: string;
  device: string;
  key: Uint8Array;
  created: string;
  /** When the suspension it keeps ends by itself; absent: when it is released (SPEC.md § 5.11). */
  until?: string;
}

/**
 * Whether `key` is that of a suspended device, signed out or not (L-5.11-11). A store of an app's own without
 * `keySuspended()` answers from the devices `devices()` gives alone.
 */
export async function keySuspended(accounts: Accounts, key: Uint8Array): Promise<boolean> {
  if (accounts.keySuspended !== undefined) return accounts.keySuspended(key);
  return (await accounts.devices()).some((d) => isFrozen(d) && d.key !== undefined && Buffer.from(d.key).equals(key));
}

export function live(device: Device, now: number = Date.now()): boolean {
  if (device.expires === undefined) return true;
  const until = parseTime(device.expires);
  return until !== undefined && until > now;
}

export function redeemable(inv: Invitation, now: number = Date.now()): boolean {
  const until = parseTime(inv.expires);
  return until !== undefined && until > now && inv.used < inv.devices;
}

/** A change the store refuses: `status` (404, 409…) and why. */
export class AccountError extends Error {
  override name = "AccountError";
  readonly status: number;
  readonly code: string;
  readonly detail: string;

  constructor(status: number, code: string, detail: string) {
    super(detail);
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

type Maybe<T> = T | Promise<T>;

/**
 * What changes in an account: what is not named is left as it is; a `ratingCap` of `null` removes the cap. `state`
 * given replaces the suspension with `suspension` (none when absent); an active account keeps none (L-5.11-13).
 * LanternApp names `suspension` only when an administrator gave one.
 */
export interface UserChange {
  state?: "active" | "frozen";
  scopes?: readonly string[];
  ratingCap?: RatingCap | null;
  suspension?: Suspension | null;
}

/**
 * What changes in a device: its name, the scopes it keeps (never more than it has: the others are ignored),
 * its own cap (`null` removes it: its account's still holds), whether it is held back, and its client's name and
 * version. What is not named is left as it is. `suspended` given replaces the suspension with `suspension` (none
 * when absent); a device that is not held back keeps none.
 */
export interface DeviceChange {
  device?: string;
  scopes?: readonly string[];
  ratingCap?: RatingCap | null;
  suspended?: boolean;
  suspension?: Suspension | null;
  app?: ClientApp;
}

export interface IssueOptions {
  /** The client's name and version, as it says them (SPEC.md § 5.2). */
  app?: ClientApp;
  key?: Uint8Array;
  ratingCap?: RatingCap;
  invitation?: string;
  /** Seconds the token lives; until revoked without it. */
  lifetime?: number;
}

/** Where a server keeps its accounts, devices and invitations. Every method may be async (a database). */
export interface Accounts {
  user(name: string): Maybe<User | undefined>;
  users(): Maybe<User[]>;
  /** A new account; AccountError 409 `conflict` when the name is taken. */
  createUser(name: string, scopes: readonly string[], state?: "active" | "frozen"): Maybe<User>;
  /** An account changed; AccountError 404 when there is none. Its devices' scopes are cut back with its own. */
  updateUser(name: string, change: UserChange): Maybe<User>;
  /**
   * Deletes an account, at once and whole (SPEC.md § 5.7): its devices (their
   * tokens give 401 from their next request) and invitations; false when there
   * is none. Optional: without it, a deletion answers 409 (the server's
   * accounts are defined elsewhere). AccountError 409 to refuse one.
   */
  deleteUser?(name: string): Maybe<boolean>;
  /** The live device whose token is `token`, or undefined (unknown, revoked or expired). */
  deviceOf(token: string): Maybe<Device | undefined>;
  /** A new token for a device, and the device as kept (its hash only). */
  issue(user: string, device: string, scopes: readonly string[], options?: IssueOptions): Maybe<[string, Device]>;
  devices(user?: string): Maybe<Device[]>;
  /** A device changed, at once, its token, key and id kept; AccountError 404 when there is none. */
  updateDevice(deviceId: string, change: DeviceChange): Maybe<Device>;
  /**
   * A request came with the device's token at `when`, to the minute: its `lastUsed`. Called once a minute per device
   * at most; nothing for a device that is not there. Optional: without it, no `last_used` is ever given.
   */
  used?(deviceId: string, when: string): Maybe<void>;
  /** Revokes a device's token, at once; false when there is none. */
  revoke(deviceId: string): Maybe<boolean>;
  /**
   * Holds (SPEC.md § 5.11), optional: without `hold`, a suspended device that signs out is forgotten, and pairs
   * again as any other. `hold` keeps the key of a suspended device that signs out (nothing without a key).
   */
  hold?(device: Device): Maybe<void>;
  /** The holds, by `created` then `id`. */
  holds?(): Maybe<Hold[]>;
  /** False when there is none. */
  releaseHold?(holdId: string): Maybe<boolean>;
  /** Whether `key` is held, or is that of a suspended device, an expired one too. */
  keySuspended?(key: Uint8Array): Maybe<boolean>;
  createInvitation(
    user: string,
    scopes: readonly string[],
    expires: string,
    devices: number,
    options?: { ratingCap?: RatingCap; note?: string },
  ): Maybe<Invitation>;
  /** The invitations that can still be redeemed. */
  invitations(): Maybe<Invitation[]>;
  revokeInvitation(invitationId: string): Maybe<boolean>;
  /**
   * The invitation of `code` (as typed), its use counted at once, so that devices
   * redeeming it together never pass `devices`; undefined when it is unknown,
   * expired, revoked or used up.
   */
  redeem(code: string): Maybe<Invitation | undefined>;
}

/** Accounts, devices and invitations held in memory. */
export class MemoryAccounts implements Accounts {
  readonly #users = new Map<string, User>();
  readonly #devices = new Map<string, Device>(); // by token hash
  readonly #invitations = new Map<string, Invitation>();
  readonly #holds = new Map<string, Hold>();

  constructor(users: Iterable<{ name: string; scopes: readonly string[]; state?: "active" | "frozen" }> = []) {
    for (const u of users)
      this.#users.set(u.name, {
        name: u.name,
        scopes: orderedScopes(u.scopes),
        state: u.state ?? "active",
        created: utc(),
      });
  }

  user(name: string): User | undefined {
    return this.#users.get(name);
  }

  users(): User[] {
    return [...this.#users.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }

  createUser(name: string, scopes: readonly string[], state: "active" | "frozen" = "active"): User {
    if (!ACCOUNT_NAME.test(name))
      throw new AccountError(400, "bad_request", "name is 1 to 64 letters, digits, '.', '_' and '-'.");
    if (this.#users.has(name)) throw new AccountError(409, "conflict", `An account named ${name} exists.`);
    const user: User = { name, scopes: orderedScopes(scopes), state, created: utc() };
    this.#users.set(name, user);
    return user;
  }

  updateUser(name: string, change: UserChange): User {
    const found = this.#users.get(name);
    if (found === undefined) throw new AccountError(404, "not_found", "No such account.");
    const user = suspendedUser(found, change);
    if (change.ratingCap === null) delete user.ratingCap;
    else if (change.ratingCap !== undefined) user.ratingCap = change.ratingCap;
    if (change.scopes !== undefined) {
      user.scopes = orderedScopes(change.scopes);
      for (const [h, d] of this.#devices) {
        if (d.user === name) this.#devices.set(h, { ...d, scopes: d.scopes.filter((s) => user.scopes.includes(s)) });
      }
    }
    this.#users.set(name, user);
    return user;
  }

  deleteUser(name: string): boolean {
    if (!this.#users.delete(name)) return false;
    for (const [h, d] of this.#devices) if (d.user === name) this.#devices.delete(h);
    for (const [id, inv] of this.#invitations) if (inv.user === name) this.#invitations.delete(id);
    for (const [id, held] of this.#holds) if (held.user === name) this.#holds.delete(id);
    return true;
  }

  deviceOf(token: string): Device | undefined {
    const found = this.#devices.get(tokenHash(token));
    return found !== undefined && live(found) ? found : undefined;
  }

  issue(user: string, device: string, scopes: readonly string[], options: IssueOptions = {}): [string, Device] {
    const token = newToken();
    const record = this.#record(token, user, device, scopes, options);
    if (options.lifetime) record.expires = utc(new Date(Date.now() + options.lifetime * 1000));
    if (options.invitation !== undefined) record.invitation = options.invitation;
    this.#devices.set(record.tokenHash, record);
    return [token, record];
  }

  #record(token: string, user: string, device: string, scopes: readonly string[], options: IssueOptions): Device {
    const record: Device = {
      id: newDeviceId(),
      tokenHash: tokenHash(token),
      user,
      device,
      scopes: orderedScopes(scopes),
      created: utc(),
    };
    if (options.key !== undefined) record.key = options.key;
    if (options.ratingCap !== undefined) record.ratingCap = options.ratingCap;
    if (options.app !== undefined) record.app = options.app;
    return record;
  }

  /** Keeps a token the server did not issue here (a demo's, or one moved from another store): its hash. */
  addToken(token: string, user: string, device: string, scopes: readonly string[], options: IssueOptions = {}): Device {
    const record = this.#record(token, user, device, scopes, options);
    this.#devices.set(record.tokenHash, record);
    return record;
  }

  devices(user?: string): Device[] {
    return [...this.#devices.values()]
      .filter((d) => live(d) && (user === undefined || d.user === user))
      .sort((a, b) => (a.user + a.created + a.id < b.user + b.created + b.id ? -1 : 1));
  }

  updateDevice(deviceId: string, change: DeviceChange): Device {
    for (const [h, d] of this.#devices) {
      if (d.id !== deviceId) continue;
      const record = suspendedDevice(d, change);
      if (change.device !== undefined) record.device = change.device;
      if (change.scopes !== undefined) record.scopes = d.scopes.filter((s) => change.scopes?.includes(s));
      if (change.ratingCap === null) delete record.ratingCap;
      else if (change.ratingCap !== undefined) record.ratingCap = change.ratingCap;
      if (change.app !== undefined) record.app = change.app;
      this.#devices.set(h, record);
      return record;
    }
    throw new AccountError(404, "not_found", "No such device.");
  }

  used(deviceId: string, when: string): void {
    for (const [h, d] of this.#devices) if (d.id === deviceId) this.#devices.set(h, { ...d, lastUsed: when });
  }

  revoke(deviceId: string): boolean {
    let found = false;
    for (const [h, d] of this.#devices) {
      if (d.id === deviceId) {
        this.#devices.delete(h);
        found = true;
      }
    }
    return found;
  }

  hold(device: Device): void {
    if (device.key === undefined) return;
    const held: Hold = {
      id: device.id,
      user: device.user,
      device: device.device,
      key: device.key,
      created: utc(),
    };
    const until = device.suspension?.until;
    if (until !== undefined) held.until = until;
    this.#holds.set(device.id, held);
  }

  holds(): Hold[] {
    return [...this.#holds.values()].sort((a, b) => (a.created + a.id < b.created + b.id ? -1 : 1));
  }

  releaseHold(holdId: string): boolean {
    return this.#holds.delete(holdId);
  }

  keySuspended(key: Uint8Array): boolean {
    const same = (other: Uint8Array | undefined): boolean => other !== undefined && Buffer.from(other).equals(key);
    return (
      [...this.#holds.values()].some((h) => !suspensionOver(h) && same(h.key)) ||
      [...this.#devices.values()].some((d) => isFrozen(d) && same(d.key))
    );
  }

  createInvitation(
    user: string,
    scopes: readonly string[],
    expires: string,
    devices: number,
    options: { ratingCap?: RatingCap; note?: string } = {},
  ): Invitation {
    const codes = new Set([...this.#invitations.values()].map((i) => typedCode(i.code)));
    let code = newCode(INVITATION_SYMBOLS);
    while (codes.has(typedCode(code))) code = newCode(INVITATION_SYMBOLS);
    const inv: Invitation = {
      id: newId("i_"),
      code,
      user,
      scopes: orderedScopes(scopes),
      expires,
      devices,
      used: 0,
      created: utc(),
    };
    if (options.ratingCap !== undefined) inv.ratingCap = options.ratingCap;
    if (options.note !== undefined) inv.note = options.note;
    this.#invitations.set(inv.id, inv);
    return inv;
  }

  invitations(): Invitation[] {
    return [...this.#invitations.values()]
      .filter((i) => redeemable(i))
      .sort((a, b) => (a.created + a.id < b.created + b.id ? -1 : 1));
  }

  revokeInvitation(invitationId: string): boolean {
    return this.#invitations.delete(invitationId);
  }

  redeem(code: string): Invitation | undefined {
    for (const inv of this.#invitations.values()) {
      if (sameCode(inv.code, code)) {
        if (!redeemable(inv)) return undefined;
        const used = { ...inv, used: inv.used + 1 };
        this.#invitations.set(inv.id, used);
        return used;
      }
    }
    return undefined;
  }
}
