/**
 * How a file is read while its server is away (SPEC.md § 27.6): the server first, then the mirrors of a permit, then the
 * consoles nearby that the server vouches for, and the server again as soon as it answers. `Nearby` is the Route of such
 * a file: FileReader reads by it as by the sources of a grant, and checks what comes against the server's own document,
 * whoever gave it (L-27.6-4). `ClientOffline` gives it its connections.
 */

import { LanternError } from "../base.ts";
import {
  IntegrityError,
  PinMismatch,
  ProblemError,
  Queued,
  SignatureExpired,
  TransportError,
  UnexpectedResponse,
} from "../errors.ts";
import type { ChunksRef } from "../generated/models.ts";
import { isLoopback } from "../http.ts";
import { afterHolder, type KeptPermit, withoutServer } from "../offline.ts";
import { nearPeer, type Peer } from "../peers.ts";
import { type Origin, patient, Route, type RouteHost, TooSlow } from "./route.ts";
import type { Transport, TransportResponse } from "./transport.ts";

/**
 * A client on its permit tries its server again after these seconds at the earliest, or after this many times what the
 * last try took: a server that lets it wait does not slow the file by more than a tenth.
 */
const SERVER_EVERY = 60;
const SERVER_SHARE = 10;
/** Below these bytes per second, a holder gives nothing worth waiting for, even alone. */
const STALLED = 1 << 10;
/** The consoles nearby that are asked for their card, of which two at most then give the file (L-19.5-2). */
const CANDIDATES = 8;
const CONSOLES = 2;

/** A holder that a permit may go to: a mirror, with the `spki` that the server gave for it, or a console. */
export interface NearHolder {
  base: string;
  spki?: string | undefined;
  peer?: Peer | undefined;
}

/** A connection to a holder, once it was checked, and what to sign for it: a fingerprint, undefined for `none`. */
export interface Met {
  transport: Transport;
  presented: string | undefined;
}

/**
 * Whom a permit may go to, in order (§ 27.6): its mirrors, then consoles of the network, over HTTPS alone (L-27.5-7),
 * when the server lets consoles give; plain HTTP to a mirror on loopback, for tests. `link`: the user opened or joined
 * a link between two devices (§ 19.8), whose consoles are then asked too.
 */
export function holdersOf(kept: KeptPermit, peers: readonly Peer[], link = false): NearHolder[] {
  const mirrors = kept.mirrors.filter((m) => m.url.startsWith("https://") || isLoopback(new URL(m.url).hostname));
  const near = peers.filter(
    (p) => p.tls && p.uid !== undefined && p.servers.includes(kept.uid) && nearPeer(p.address, true, link),
  );
  return [
    ...mirrors.map(({ url, spki }) => ({ base: url, spki })),
    ...(kept.peers ? near.slice(0, CANDIDATES).map((peer) => ({ base: peer.url, peer })) : []),
  ];
}

/** What this route asks of its client, more than another. */
export interface NearbyHost extends RouteHost {
  /** Checks the connection of a holder before anything of the permit goes to it (L-27.6-3), and a console's card. */
  meet(holder: NearHolder): Promise<Met>;
  /** What a request for `url` carries of the permit, signed at `created` for the holder that shows `presented`. */
  sign(url: string, presented: string | undefined, created: number): Promise<Headers>;
  /** The request itself, over a connection that was checked. */
  ask(transport: Transport, url: string, headers: Headers): Promise<TransportResponse>;
  /** The error of an answer that gives nothing. */
  refused(url: string, response: TransportResponse): Promise<LanternError>;
  /** The time an answer says, Unix seconds. */
  date(headers: Headers): number | undefined;
  /** The SHA-256 of `data`, in hex. */
  hash(data: Uint8Array): string;
  /** The seconds a holder that asks to come back later is waited for in all, without a byte. */
  holderPatience: number;
  /** Takes the server's time from its refusal; false when that changes nothing. */
  adjustClock(headers: Headers): boolean;
}

/** One holder, for one file. */
class Near implements Origin {
  readonly kind: "source" | "peer";
  readonly url: string;
  readonly grant = false;
  readonly bounded = true;
  readonly #host: NearbyHost;
  readonly #holder: NearHolder;
  #met: Met | undefined;
  /** What to add to this client's time to have the holder's, once it said that they differ (L-27.6-5). */
  #offset = 0;

  constructor(host: NearbyHost, holder: NearHolder) {
    this.kind = holder.peer === undefined ? "source" : "peer";
    this.url = this.#at("blobs", holder, host);
    this.#host = host;
    this.#holder = holder;
  }

  get met(): boolean {
    return this.#met !== undefined;
  }

  #at(route: string, holder: NearHolder, host: NearbyHost): string {
    return `${holder.base}/v1/${route}/sha256/${host.file.sha256}`;
  }

  open(start: number, end: number): Promise<TransportResponse> {
    return this.#ask(this.url, { Range: `bytes=${start}-${end}` });
  }

  /** The bytes of the file's chunk index, checked by the server's document; in the time that the slowest is given. */
  async index(ref: ChunksRef): Promise<Uint8Array> {
    const { reading, hash } = this.#host;
    let response: TransportResponse | undefined;
    const read = async (): Promise<Uint8Array> => {
      response = await this.#ask(this.#at("chunks", this.#holder, this.#host), {});
      if (response.status !== 200) throw new UnexpectedResponse(`${this.url}: its chunk index`, response.status);
      const out = new Uint8Array(ref.size);
      let size = 0;
      for await (const piece of response.body()) {
        if (size + piece.length > ref.size) throw new IntegrityError(`${this.url}: a longer chunk index`);
        out.set(piece, size);
        size += piece.length;
      }
      if (size < ref.size) throw new IntegrityError(`${this.url}: a shorter chunk index`);
      if (hash(out) !== ref.sha256) throw new IntegrityError(`${this.url}: another chunk index`);
      return out;
    };
    try {
      return await patient(read(), reading.silence + ref.size / reading.slowest);
    } finally {
      await response?.cancel();
    }
  }

  /** Signed once more by the holder's time, when that is why it refused (L-27.6-5). */
  async #ask(url: string, more: Record<string, string>): Promise<TransportResponse> {
    const host = this.#host;
    this.#met ??= await host.meet(this.#holder);
    const { transport, presented } = this.#met;
    for (let again = false; ; again = true) {
      const created = Math.trunc(host.now() + this.#offset);
      const headers = await host.sign(url, presented, created);
      for (const [name, value] of Object.entries(more)) headers.set(name, value);
      const response = await host.ask(transport, url, headers);
      if (response.status < 300) return response;
      try {
        const date = host.date(response.headers);
        if (date === undefined || afterHolder(response.status, created, date, again) !== "sign")
          throw await host.refused(url, response);
        this.#offset = date - host.now();
      } finally {
        await response.cancel();
      }
    }
  }

  async close(): Promise<void> {
    await this.#met?.transport.close?.();
  }
}

/** Where a file is read on a permit, its server away; without a holder, the server alone. */
export class Nearby extends Route {
  declare readonly host: NearbyHost;
  readonly #near: Near[];
  readonly #left = new Set<string>();
  #slow: string[] = []; // after the others
  #cuts = 0; // how often the only one left was cut to try the server
  #asked = Number.NEGATIVE_INFINITY;
  #serverAt = Number.NEGATIVE_INFINITY;
  #at: string | undefined;
  #signedAgain = false;
  /** Why the server is away: its last error. */
  #away: LanternError | undefined;

  constructor(host: NearbyHost, holders: readonly NearHolder[]) {
    super(host);
    const near = new Map(holders.map((h) => [h.base, new Near(host, h)]));
    this.#near = [...near.values()];
  }

  /**
   * The holders that may still be asked, the slow ones last. While two consoles that were vouched for give, no other is
   * asked for its card (L-19.5-2).
   */
  override sources(): Near[] {
    const there = this.#near.filter((h) => !this.#left.has(h.url));
    const full = there.filter((h) => h.met && h.kind === "peer").length >= CONSOLES;
    const left = there.filter((h) => !this.host.memory.banned(h.url) && (h.met || h.kind === "source" || !full));
    const slow = this.#slow.flatMap((url) => left.filter((h) => h.url === url));
    return [...left.filter((h) => !slow.includes(h)), ...slow];
  }

  #serverDue(): boolean {
    return this.host.memory.clock() >= this.#serverAt;
  }

  override get alone(): boolean {
    return this.sources().length === 0;
  }

  /** The server first (L-27.6-1), and again a minute after it failed; meanwhile a holder, the same while it serves. */
  override current(): Origin {
    if (this.#serverDue()) {
      this.#asked = this.host.memory.clock();
      return this.host.server;
    }
    const all = this.sources();
    const wait = (o: Origin): number => this.later.left(o.url);
    const free = all.filter((o) => wait(o) === 0);
    const o = free.find((a) => a.url === this.#at) ?? free[0] ?? all.sort((a, b) => wait(a) - wait(b))[0];
    this.#at = o?.url;
    return o ?? this.host.server;
  }

  override waiting(): boolean {
    return false; // the server gives all the rest, once it answers
  }

  override needsGrant(): boolean {
    return false;
  }

  /** As another route's, but never past the time to try the server again. */
  override async ready(): Promise<void> {
    const o = this.current();
    let wait = this.later.left(o.url);
    if (o.kind !== "server") wait = Math.min(wait, Math.max(0, this.#serverAt - this.host.memory.clock()));
    if (wait > 0) await this.host.pause(this.host.file.sha256, o.kind, this.later.pace(o.url), wait);
  }

  override measure(): void {} // a holder is there or not

  /**
   * A slow holder is left for another, or to try the server again, less and less often: what is cut is asked again. Else
   * it is better than none, unless it hardly gives anything.
   */
  override leaves(o: Origin, rate: number, best: number): boolean {
    if (!super.leaves(o, rate, best)) return false;
    const again = this.#serverAt + SERVER_EVERY * (2 ** Math.min(this.#cuts, 10) - 1);
    return rate < STALLED || this.sources().length > 1 || this.host.memory.clock() >= again;
  }

  /** What a holder gives in a minute, so that the server is tried again in time (L-27.6-1). */
  override longest(o: Origin): number {
    const { reading, memory } = this.host;
    return Math.min(reading.range, Math.max(reading.measure, Math.trunc(SERVER_EVERY * (memory.rate(o.url) ?? 0))));
  }

  /**
   * What comes after a failure. Throws the server's own error when no holder is left, or when that error is an answer:
   * its caller then erases the permit if `offline.erases()` says so (L-27.6-2).
   */
  override async failed(o: Origin, error: unknown, offset: number): Promise<void> {
    if (this.host.stopped(error) || !(error instanceof LanternError)) throw error;
    if (o.kind === "server") return this.#serverFailed(o, error, offset);
    const { memory, file } = this.host;
    if (this.later.holds(o.url, error, false) !== undefined) {
      if (this.later.asked(o.url) <= this.host.holderPatience) return;
    } else if (error instanceof TooSlow && error.rate >= STALLED) {
      if (this.sources().length === 1) this.#cuts++;
      this.changed = memory.clock();
      this.#at = undefined;
      this.#slow = [...this.#slow.filter((url) => url !== o.url), o.url];
      return;
    }
    const lied = error instanceof IntegrityError;
    if (lied) memory.lied(o.url);
    this.#left.add(o.url);
    this.passed.push({ url: o.url, error });
    this.host.failure({ kind: o.kind, url: o.url, lied, sha256: file.sha256, offset, error });
    await o.close?.();
    if (this.alone && !this.#serverDue() && this.#away !== undefined) throw this.#away;
  }

  async #serverFailed(o: Origin, error: LanternError, offset: number): Promise<void> {
    if (error instanceof SignatureExpired && !this.#signedAgain) {
      // A clock that drifted while the server was away is no reason to erase a permit.
      this.#signedAgain = true;
      if (this.host.adjustClock(error.headers)) return;
    }
    const gone =
      error instanceof ProblemError
        ? !(error instanceof Queued) && withoutServer(error.status, error.code) === "permit"
        : error instanceof TransportError && !(error instanceof PinMismatch);
    if (!gone) return super.failed(o, error, offset); // its answer: a wait that it asks for, or its error
    const now = this.host.memory.clock();
    this.#away = error;
    this.begun = false;
    this.#serverAt = now + Math.max(SERVER_EVERY, SERVER_SHARE * (now - this.#asked));
    if (this.alone) throw error;
  }

  override async close(): Promise<void> {
    for (const o of this.#near) await o.close();
  }
}
