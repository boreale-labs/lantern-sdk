/**
 * What a server signs for when it is away (SPEC.md § 27), and what it keeps to take it back: `LanternApp`'s `offline`.
 *
 * A permit cannot be called back. So the server remembers the list of each one that is still good, and compares it, at
 * each request of the family, with what its device may read now: whatever took a right away (a device revoked, an
 * account frozen, a file hidden or removed, a rating cap), what changed is withdrawn, without a hook in each place that
 * changes a right.
 *
 *     new LanternApp(library, { …, accounts, peers: { seed }, offline: new SqliteOfflineStore("offline.db") });
 *
 * An `OfflineStore` keeps it: `SqliteOfflineStore` of `lantern-protocol/node` in a file, which a real server needs,
 * since a server that forgot what it signed would never withdraw it (L-27.3-2); `MemoryOfflineStore` for tests and
 * demos.
 */

import { createHash } from "node:crypto";
import { randomBytes, toBase64Url } from "../bytes.ts";
import type { KeyPair } from "../ed25519.ts";
import {
  type CardPayload,
  FILES_LIMIT,
  filesRoot,
  LIFETIME,
  LIFETIME_RANGE,
  makeCard,
  makePermit,
  makeWithdrawn,
  type OfflineSource,
  type PermitPayload,
  readMirrors,
  WITHDRAWN_LIMIT,
  type Withdrawn,
} from "../offline.ts";
import { plainHttpToPeer } from "../peers.ts";
import { Recent } from "../recent.ts";
import { keyid } from "../signatures.ts";
import type { Account } from "./library.ts";

/** The permits followed for one device and one platform: more than one only while a file is away for a moment. */
const FOLLOWED = 8;
/** The consoles one device may have a card for. */
const CARDS = 4;

/** What the server's owner chose, which may change while it runs. */
export class OfflineSettings {
  /** Whether the family is offered. */
  on: boolean;
  /** Whether consoles give files on a permit too (§ 27.5). */
  peers: boolean;
  #lifetime = LIFETIME;

  constructor(options: { on?: boolean; lifetime?: number; peers?: boolean } = {}) {
    this.on = options.on ?? true;
    this.peers = options.peers ?? false;
    this.lifetime = options.lifetime ?? LIFETIME;
  }

  /**
   * How many seconds a permit is good, an hour to 30 days (a week by default): the longest that a right withdrawn can
   * last at a holder cut off from the server, which an owner is told where they set it (L-27.7-1).
   */
  get lifetime(): number {
    return this.#lifetime;
  }

  set lifetime(value: number) {
    if (!Number.isInteger(value) || value < LIFETIME_RANGE[0] || value > LIFETIME_RANGE[1])
      throw new RangeError("offline lifetime is 3600 to 2592000 seconds (SPEC.md § 27)");
    this.#lifetime = value;
  }
}

/** A permit still good, as the server follows it: whose, and the list it stands for. */
export interface StoredPermit {
  device: string;
  platform: string | undefined;
  key: string;
  iat: number;
  /** The latest end of the permits this one stands for. */
  exp: number;
  root: string;
}

/** A permit that is kept. `id`: what the store calls it, from 1, higher for each one added. */
export interface KeptStoredPermit extends StoredPermit {
  id: number;
}

/** The card of a console that shares: its peer's uid, the device it was given to, and when it ends. */
export interface StoredCard {
  peer: string;
  device: string;
  exp: number;
}

/** What is kept, inside one change of it. */
export interface OfflineState {
  permits(): KeptStoredPermit[];
  /** The list of this root, in ascending order; empty when no permit has it. */
  files(root: string): readonly string[];
  /** Follows a permit, whose list is `files`, in ascending order. */
  add(permit: StoredPermit, files: readonly string[]): void;
  /** Follows it no more; its list goes with the last permit that has it. */
  drop(permit: KeptStoredPermit): void;
  /** When what was withdrawn last changed, 0 at first. */
  withdrawnAt(): number;
  withdrawn(): Withdrawn;
  /** Adds these entries, or puts them later, and says that the list changed at `iat`. */
  withdraw(iat: number, keys: ReadonlyMap<string, number>, files: ReadonlyMap<string, number>): void;
  /** Drops the entries of before that time, and says that the list changed at `iat` if there were any. */
  forgetWithdrawn(iat: number, before: number): boolean;
  cards(): StoredCard[];
  keepCard(card: StoredCard): void;
  dropCard(peer: string): void;
  /** The value of an account in a permit: drawn at random the first time, the same after (L-27.1-4). */
  account(user: string): string;
  forgetAccount(user: string): void;
}

/**
 * Where a server keeps what it signed. One change at a time, for all the processes of the server, whole or not at all
 * (a `work` that throws leaves nothing); and once made, it outlives a power cut.
 */
export interface OfflineStore {
  changing<T>(work: (state: OfflineState) => T): T | Promise<T>;
}

/** A new value of an account, which says nothing of it. */
export function newAccountValue(): string {
  return `a_${toBase64Url(randomBytes(16))}`;
}

/** What a MemoryOfflineStore holds. */
class Memory implements OfflineState {
  #next = 1;
  #at = 0;
  #permits = new Map<number, KeptStoredPermit>();
  #lists = new Map<string, readonly string[]>();
  #keys = new Map<string, number>();
  #files = new Map<string, number>();
  #cards = new Map<string, StoredCard>();
  #accounts = new Map<string, string>();

  copy(): Memory {
    const out = new Memory();
    out.#next = this.#next;
    out.#at = this.#at;
    out.#permits = new Map(this.#permits);
    out.#lists = new Map(this.#lists);
    out.#keys = new Map(this.#keys);
    out.#files = new Map(this.#files);
    out.#cards = new Map(this.#cards);
    out.#accounts = new Map(this.#accounts);
    return out;
  }

  permits(): KeptStoredPermit[] {
    return [...this.#permits.values()];
  }

  files(root: string): readonly string[] {
    return this.#lists.get(root) ?? [];
  }

  add(permit: StoredPermit, files: readonly string[]): void {
    if (!this.#lists.has(permit.root)) this.#lists.set(permit.root, [...files]);
    const id = this.#next++;
    this.#permits.set(id, { ...permit, id });
  }

  drop(permit: KeptStoredPermit): void {
    this.#permits.delete(permit.id);
    if (![...this.#permits.values()].some((p) => p.root === permit.root)) this.#lists.delete(permit.root);
  }

  withdrawnAt(): number {
    return this.#at;
  }

  withdrawn(): Withdrawn {
    return { iat: this.#at, keys: new Map(this.#keys), files: new Map(this.#files) };
  }

  withdraw(iat: number, keys: ReadonlyMap<string, number>, files: ReadonlyMap<string, number>): void {
    for (const [kept, added] of [
      [this.#keys, keys],
      [this.#files, files],
    ] as const)
      for (const [name, at] of added) kept.set(name, Math.max(at, kept.get(name) ?? 0));
    this.#at = iat;
  }

  forgetWithdrawn(iat: number, before: number): boolean {
    let gone = false;
    for (const kept of [this.#keys, this.#files])
      for (const [name, at] of kept)
        if (at < before) {
          kept.delete(name);
          gone = true;
        }
    if (gone) this.#at = iat;
    return gone;
  }

  cards(): StoredCard[] {
    return [...this.#cards.values()];
  }

  keepCard(card: StoredCard): void {
    this.#cards.set(card.peer, { ...card });
  }

  dropCard(peer: string): void {
    this.#cards.delete(peer);
  }

  account(user: string): string {
    const value = this.#accounts.get(user) ?? newAccountValue();
    this.#accounts.set(user, value);
    return value;
  }

  forgetAccount(user: string): void {
    this.#accounts.delete(user);
  }
}

/**
 * What a server signed, held in memory, for tests and demos: a server that restarts with it forgets the permits it
 * signed, and never withdraws them.
 */
export class MemoryOfflineStore implements OfflineStore {
  #state = new Memory();

  changing<T>(work: (state: OfflineState) => T): T {
    const next = this.#state.copy();
    const out = work(next);
    this.#state = next;
    return out;
  }
}

// What a device may read.

/**
 * The files a device may read now: `every` one, and `files`, those its permit lists, 100,000 at most, in ascending
 * order, whose tree has the `root`.
 */
export interface Readable {
  every: ReadonlySet<string>;
  files: readonly string[];
  root: string;
}

const roots = new Recent<string>(64);

/** filesRoot(), remembered: the tree of a large library is long to make, and changes only with it. */
function rootOf(files: readonly string[]): string {
  const name = createHash("sha256").update(files.join("")).digest("hex");
  let found = roots.get(name);
  if (found === undefined) {
    found = filesRoot(files);
    roots.set(name, found);
  }
  return found;
}

export function readable(every: Iterable<string>): Readable {
  const found = new Set(every);
  const files = [...found].sort().slice(0, FILES_LIMIT);
  return { every: found, files, root: rootOf(files) };
}

/** Who may read what, at one moment. */
export interface Rights {
  /** Every file the server serves to someone. */
  held: ReadonlySet<string>;
  /** The files that are away for a moment, on a disk that was unplugged, which need not be withdrawn. */
  away: ReadonlySet<string>;
  /**
   * What this device may read, for this platform (undefined: all); undefined when it is no longer one of the server's,
   * with this key and the right to read the library.
   */
  of(device: string, key: string, platform: string | undefined): Readable | undefined;
}

/** The rights, now, of these devices alone. */
export type RightsReader = (devices: ReadonlySet<string>) => Promise<Rights>;

/** Who asks for a permit. */
export interface PermitCaller {
  device: string;
  public: Uint8Array;
  platform: string | undefined;
}

/** What `LanternApp` signs in advance (SPEC.md § 27.1 to § 27.3, § 27.5), over an OfflineStore. */
export class Permits {
  store: OfflineStore;
  readonly settings: OfflineSettings;
  readonly uid: string;
  readonly #key: Promise<KeyPair>;
  #signed: { at: number; doc: Record<string, unknown> } | undefined;
  /** The lists, by their roots, of which nothing is missing in another. */
  readonly #whole = new Recent<true>(1024);

  constructor(store: OfflineStore, settings: OfflineSettings, uid: string, key: Promise<KeyPair>) {
    this.store = store;
    this.settings = settings;
    this.uid = uid;
    this.#key = key;
  }

  /**
   * One change of the store, with what each device may read. That is read just before it, once the permits to judge are
   * known: one that another request, or another process, adds meanwhile is not judged by it, since it may be of a device
   * paired since. It is at the next request.
   */
  async #changing<T>(
    read: RightsReader,
    device: string,
    now: number,
    work: (state: OfflineState, rights: Rights) => T,
  ): Promise<T> {
    const known = await this.store.changing((state) => state.permits());
    const rights = await read(new Set([device, ...known.map((p) => p.device)]));
    const last = known.reduce((most, p) => Math.max(most, p.id), 0);
    return this.store.changing((state) => {
      this.#sweep(state, rights, last, now);
      return work(state, rights);
    });
  }

  // What is taken back (L-27.3-1).

  /** Withdraws what is no longer allowed, before any answer of the family: of the permits up to `last`. */
  #sweep(state: OfflineState, rights: Rights, last: number, now: number): void {
    const keys = new Map<string, number>();
    const files = new Map<string, number>();
    const later = (into: Map<string, number>, name: string, at: number) =>
      into.set(name, Math.max(at, into.get(name) ?? 0));
    let before: Withdrawn | undefined;
    const missed = new Map<Readable, Map<string, readonly string[]>>();
    for (const permit of state.permits()) {
      if (permit.exp < now) {
        state.drop(permit);
        continue;
      }
      if (permit.id > last) continue;
      const allowed = rights.of(permit.device, permit.key, permit.platform);
      const at = Math.max(now, permit.iat);
      if (allowed === undefined) {
        later(keys, permit.key, at);
        continue;
      }
      if (allowed.root === permit.root) continue;
      const pair = `${permit.root} ${allowed.root}`;
      const complete = allowed.every.size === allowed.files.length;
      if (complete && this.#whole.get(pair)) continue; // each list is compared once with what is read now
      const seen = missed.get(allowed) ?? new Map<string, readonly string[]>();
      missed.set(allowed, seen);
      let missing = seen.get(permit.root);
      if (missing === undefined) {
        missing = state.files(permit.root).filter((f) => !allowed.every.has(f));
        seen.set(permit.root, missing);
      }
      if (missing.length === 0 && complete) this.#whole.set(pair, true);
      const gone = new Set(missing.filter((f) => !rights.away.has(f)));
      if (gone.size === 0) continue;
      before ??= state.withdrawn();
      const listed = new Set([...before.files.keys(), ...files.keys(), ...gone]).size;
      if ([...gone].some((f) => rights.held.has(f)) || listed > WITHDRAWN_LIMIT) {
        later(keys, permit.key, at);
        continue;
      }
      for (const f of gone) later(files, f, at);
      const rest = state.files(permit.root).filter((f) => !gone.has(f));
      state.drop(permit);
      if (rest.length > 0) state.add({ ...permit, root: rootOf(rest) }, rest);
    }
    if (keys.size > 0 || files.size > 0) Permits.#withdraw(state, now, keys, files);
    // An entry stays until the permits that it ends have all expired (L-27.3-2)
    state.forgetWithdrawn(Math.max(state.withdrawnAt() + 1, now), now - LIFETIME_RANGE[1]);
    for (const card of state.cards()) if (card.exp < now) state.dropCard(card.peer);
  }

  static #withdraw(
    state: OfflineState,
    now: number,
    keys: ReadonlyMap<string, number>,
    files: ReadonlyMap<string, number>,
  ): void {
    state.withdraw(Math.max(state.withdrawnAt() + 1, now), keys, files); // `iat` grows (L-27.3-4)
    for (const permit of state.permits()) if ((keys.get(permit.key) ?? -1) >= permit.iat) state.drop(permit); // ended
  }

  // What is given.

  /**
   * A permit for this device, and what it states; undefined when the server could not take it back, its lists of what
   * was withdrawn being full.
   */
  async permit(
    read: RightsReader,
    caller: PermitCaller,
    user: string,
    now: number,
  ): Promise<{ permit: string; payload: PermitPayload } | undefined> {
    const { device, platform } = caller;
    const key = keyid(caller.public);
    const payload = await this.#changing(read, device, now, (state, rights): PermitPayload | undefined => {
      const allowed = rights.of(device, key, platform) ?? readable([]);
      const listed = new Set(allowed.files);
      let exp = now;
      const followed = state.permits().filter((p) => {
        if (p.device !== device || p.platform !== platform) return false;
        // The new one stands for those whose list it holds; it is followed until the last of them ends
        if (p.root !== allowed.root && !state.files(p.root).every((f) => listed.has(f))) return true;
        exp = Math.max(exp, p.exp);
        state.drop(p);
        return false;
      });
      if (followed.length >= FOLLOWED)
        Permits.#withdraw(state, now, new Map([[key, Math.min(...followed.map((p) => p.iat))]]), new Map());
      const withdrawn = state.withdrawn();
      if (new Set([...withdrawn.keys.keys(), ...state.permits().map((p) => p.key), key]).size > WITHDRAWN_LIMIT)
        return undefined;
      // Later than what ended others, of this device or of these files (L-27.3-3)
      let ended = withdrawn.keys.get(key) ?? -1;
      for (const f of allowed.files) ended = Math.max(ended, withdrawn.files.get(f) ?? -1);
      const iat = Math.max(now, ended + 1);
      const made: PermitPayload = {
        account: state.account(user),
        count: allowed.files.length,
        exp: iat + this.settings.lifetime,
        iat,
        key: caller.public,
        root: allowed.root,
        uid: this.uid,
      };
      // One that lists nothing opens nothing
      if (allowed.files.length > 0)
        state.add({ device, platform, key, iat, exp: Math.max(exp, made.exp), root: allowed.root }, allowed.files);
      return made;
    });
    if (payload === undefined) return undefined;
    return { permit: await makePermit((await this.#key).privateKey, payload), payload };
  }

  /**
   * The list of `root`, when a permit made now for this device has it, for this platform or for one that it asked a
   * permit for (L-27.2-1); undefined otherwise.
   */
  async listed(
    read: RightsReader,
    root: string,
    caller: PermitCaller,
    now: number,
  ): Promise<readonly string[] | undefined> {
    const { device } = caller;
    return this.#changing(read, device, now, (state, rights) => {
      const asked = state.permits().filter((p) => p.device === device);
      for (const wanted of new Set([caller.platform, ...asked.map((p) => p.platform)])) {
        const allowed = rights.of(device, keyid(caller.public), wanted);
        if (allowed?.root === root) return allowed.files;
      }
      return undefined;
    });
  }

  /** What was withdrawn, signed (§ 27.3), for the caller `device`. */
  async withdrawn(read: RightsReader, device: string, now: number): Promise<Record<string, unknown>> {
    const signed = this.#signed;
    const found = await this.#changing(read, device, now, (state) =>
      signed?.at === state.withdrawnAt() ? undefined : state.withdrawn(),
    );
    if (found === undefined && signed !== undefined) return signed.doc;
    const withdrawn = found as Withdrawn;
    const doc = await makeWithdrawn((await this.#key).privateKey, this.uid, withdrawn);
    this.#signed = { at: withdrawn.iat, doc };
    return doc;
  }

  /**
   * A card for the console `device`, whose peer is `peer`, with the certificate `spki`; undefined when one that is still
   * good names that peer for another device (L-27.5-2), or when this one has a few already.
   */
  async card(
    device: string,
    peer: string,
    spki: string,
    now: number,
  ): Promise<{ card: string; payload: CardPayload } | undefined> {
    const exp = now + this.settings.lifetime;
    const kept = await this.store.changing((state) => {
      const good = state.cards().filter((c) => c.exp >= now);
      const before = good.find((c) => c.peer === peer);
      if (before !== undefined && before.device !== device) return false;
      if (before === undefined && good.filter((c) => c.device === device).length >= CARDS) return false;
      state.keepCard({ peer, device, exp: Math.max(exp, before?.exp ?? 0) });
      return true;
    });
    if (!kept) return undefined;
    const payload: CardPayload = { exp, iat: now, peer, spki, uid: this.uid };
    return { card: await makeCard((await this.#key).privateKey, payload), payload };
  }

  /** The console shares no more (L-27.5-3). */
  async dropCards(device: string): Promise<void> {
    await this.store.changing((state) => {
      for (const card of state.cards()) if (card.device === device) state.dropCard(card.peer);
    });
  }

  /**
   * An account was deleted: another of the same name gets another value. Its permits are withdrawn at the next request
   * of the family, with its devices.
   */
  async forget(user: string): Promise<void> {
    await this.store.changing((state) => state.forgetAccount(user));
  }
}

// The mirrors that take permits (SPEC.md § 27.1).

/** Who asks for a permit. */
export interface MirrorQuery {
  platform: string | undefined;
  /** The caller's network address, as the server sees it behind the proxies it trusts; "" when it is not known. */
  address: string;
  account: Account;
}

/** Names the mirrors that take permits, for a caller. */
export type MirrorNamer = (query: MirrorQuery) => Iterable<OfflineSource> | Promise<Iterable<OfflineSource>>;

/**
 * The `mirrors` of a permit's answer: those `namer` gives that a client may ask (HTTPS, L-27.1-5, an `spki` that is
 * one), a private address for a caller of a private network alone (L-19.7-4), 8 at most. `shared`: the caller's address
 * is a proxy's, which says nothing of who is behind it. When naming them fails, that is told to `onError`, and the
 * permit goes without any.
 */
export async function answerMirrors(
  namer: MirrorNamer,
  query: MirrorQuery,
  shared: boolean,
  onError: (error: unknown) => void,
): Promise<OfflineSource[]> {
  const out: OfflineSource[] = [];
  try {
    const near = !shared && plainHttpToPeer(query.address.replace(/^::ffff:(?=\d+\.)/i, ""));
    for (const { url, spki } of await namer(query)) {
      const [found] = readMirrors([{ url, ...(spki !== undefined ? { spki } : {}) }]);
      if (found === undefined)
        onError(
          new RangeError(
            `a mirror whose address or spki is not one is not named: ${JSON.stringify(url).slice(0, 200)}`,
          ),
        );
      else if (near || !plainHttpToPeer(new URL(found.url).hostname)) out.push(found);
    }
  } catch (e) {
    onError(e);
    return [];
  }
  return out.slice(0, 8);
}
