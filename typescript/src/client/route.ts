/**
 * Where a file is read, one origin after another (SPEC.md § 19.7, Annex B.19): the mirrors its grant names, in the
 * server's order or the fastest of the first ones when they are measured, then the peers and the public mirrors, and
 * the server last. `Route` says which one is asked, and when another grant is due; `FileReader` says which bytes, checks
 * them, chunk by chunk with the server's index or whole at the end without one, and goes on from the last bytes it may
 * keep (§ 22.5). `ClientSources` gives them their connections.
 */

import { LanternError } from "../base.ts";
import { toHex } from "../bytes.ts";
import { ChunkCollector, type ChunkList, ChunkRefused } from "../chunks.ts";
import { digestSha256 } from "../digest.ts";
import { InMaintenance, IntegrityError, problemError, Queued, TransportError, UnexpectedResponse } from "../errors.ts";
import type { Grant, GrantSource } from "../generated/models.ts";
import { origin as originOf } from "../http.ts";
import type { GrantPayload, Peer } from "../peers.ts";
import type { Hasher, HasherFactory } from "../sha256.ts";
import { afterSource, chooseSource, SOURCES_MEASURED } from "../sources.ts";
import type { Heard, Pace } from "../transfers.ts";
import { Later, paceOf } from "./later.ts";
import type { TransportResponse } from "./transport.ts";

/** Seconds a mirror that lied is left for other files too (L-19.7-10), and a rate is remembered. */
const REMEMBERED = 3600;
/** Seconds between two changes for slowness, at least (L-19.7-22). */
const CHANGE = 60;

/** What Annex B.19 advises to a client that reads from mirrors: bytes, seconds, and bytes per second. */
export interface Reading {
  /** What a request asks of a mirror, unless less is left. */
  range: number;
  /** What is asked of one that is measured. */
  measure: number;
  /** The size of the files whose first sources are measured. */
  measureFrom: number;
  /** A source silent for this long is left, as one that is slow for as long. */
  silence: number;
  /** The rate under which a source is slow. */
  slowest: number;
  /** A grant is asked for again this long before it expires. */
  renew: number;
}

export const READING: Readonly<Reading> = {
  range: 64 << 20,
  measure: 4 << 20,
  measureFrom: 100_000_000,
  silence: 10,
  slowest: 32 << 10,
  renew: 60,
};

function place(url: string): string {
  try {
    const o = originOf(url);
    return `${o.scheme}://${o.host}:${o.port}`;
  } catch {
    return url;
  }
}

/**
 * What a client learnt of its server's mirrors, kept an hour and told to nobody: which one lied (SPEC.md § 19.7,
 * L-19.7-10), and how fast each was from here. Clients of one server may share one (`ClientOptions.mirrorMemory`).
 */
export class MirrorMemory {
  /** The mirrors it knows, at most. */
  static readonly LIMIT = 256;
  /** Its clock, in seconds. */
  readonly clock: () => number;
  readonly #liars = new Map<string, number>();
  readonly #rates = new Map<string, { rate: number; at: number }>();

  constructor(options: { clock?: () => number } = {}) {
    this.clock = options.clock ?? (() => performance.now() / 1000);
  }

  /** A mirror gave other bytes than its server's: it is left for an hour. */
  lied(url: string): void {
    keep(this.#liars, place(url), this.clock());
  }

  /** Whether the mirror `url` is on lied within the hour. */
  banned(url: string): boolean {
    const at = this.#liars.get(place(url));
    return at !== undefined && this.clock() - at < REMEMBERED;
  }

  /** The mirror gave its bytes at `rate` bytes per second. */
  measured(url: string, rate: number): void {
    keep(this.#rates, place(url), { rate, at: this.clock() });
  }

  /** The bytes per second the mirror gave within the hour, undefined when that is not known. */
  rate(url: string): number | undefined {
    const known = this.#rates.get(place(url));
    return known !== undefined && this.clock() - known.at < REMEMBERED ? known.rate : undefined;
  }
}

function keep<V>(map: Map<string, V>, key: string, value: V): void {
  map.delete(key); // put back last: the oldest come first
  map.set(key, value);
  for (const oldest of map.keys()) {
    if (map.size <= MirrorMemory.LIMIT) break;
    map.delete(oldest);
  }
}

/** Where a file came from: a mirror its grant names, a peer, a public mirror, or the server. */
export type OriginKind = "source" | "peer" | "mirror" | "server";

/** An origin that failed, and why it was left for a file (`ClientOptions.onSourceFailure`). */
export interface SourceFailure {
  kind: Exclude<OriginKind, "server">;
  url: string;
  /** Whether it gave other bytes than the server's: a mirror a grant names is then left for an hour. */
  lied: boolean;
  /** The file's SHA-256, and the offset in it of the bytes it was asked for. */
  sha256: string;
  offset: number;
  error: unknown;
}

/** A place a file is read from: `open` asks it for the bytes `start` to `end`, inclusive. */
export interface Origin {
  kind: OriginKind;
  url: string;
  /** Asked with the grant. */
  grant: boolean;
  load?: string | undefined;
  /** Its `open` keeps to a time of its own. */
  bounded?: boolean;
  open(start: number, end: number): Promise<TransportResponse>;
  /** Ends its connections, once it is left. */
  close?(): Promise<void>;
}

/** What a route asks of its client. */
export interface RouteHost {
  file: { sha256: string; size: number };
  reading: Reading;
  memory: MirrorMemory;
  /** The server's time, Unix seconds. */
  now(): number;
  /** Asks the server for a grant for the file; a LanternError when it gives none. */
  askGrant(): Promise<Grant & { payload: GrantPayload }>;
  source(source: GrantSource, grant: () => string): Origin;
  /** The peers, each asked with the grant, and the public mirrors. */
  others: readonly { needsGrant: boolean; origin: (grant: () => string) => Origin }[];
  server: Origin;
  /** The peers among `others`. */
  peers: readonly Peer[];
  /** Whether the sources the grant names are read. */
  named: boolean;
  failure(failure: SourceFailure): void;
  /** The seconds the server is waited for when it asks to come back later (Annex B.2). */
  patience: number;
  /** Tells the app what an origin says of itself; what it throws stops the download. */
  hear(heard: Heard): void;
  /** Waits `seconds`, as `source` asked, and tells the app of it. */
  pause(sha256: string, source: OriginKind, pace: Pace | undefined, seconds: number): Promise<void>;
  /** Whether an error is the app's own, which stops the download. */
  stopped(error: unknown): boolean;
  /** Whether the server's file at `url` waits for its turn (SPEC.md § 25). */
  queues(url: string): boolean;
  /** Waits for the end of the server's maintenance (SPEC.md § 4.4), as the app says; `error` when it does not wait. */
  waitOver(url: string, error: InMaintenance): Promise<void>;
}

/** A source that sends too slowly to go on with (Annex B.19). */
export class TooSlow extends TransportError {
  /** The bytes per second it gave. */
  readonly rate: number;

  constructor(message: string, rate: number) {
    super(message);
    this.rate = rate;
  }
}

/** Says where to read one file. It is of one download. */
export class Route {
  readonly host: RouteHost;
  /** Who asked to come back later (Annex B.2). */
  readonly later: Later;
  /** The origins passed by, and why. */
  readonly passed: { url: string; error: unknown }[] = [];
  /** Why the server gave no grant when it was last asked. */
  refusal: unknown;
  /** A maintenance kept the server from giving a grant: it is asked again once it is over. */
  unanswered = false;
  /** The server began to send the file: it goes on for as long as it answers, maintenance or not. */
  begun = false;
  #grant: (Grant & { payload: GrantPayload }) | undefined;
  readonly #origins = new Map<string, Origin>();
  readonly #left = new Set<string>(); // the origins this file is not read from any more
  readonly #refused = new Set<string>(); // those whose 403 asked for another grant already
  #at: string | undefined;
  /** When a source was last left for being slow. */
  protected changed: number | undefined;
  #due = false;
  #renewAt = Number.POSITIVE_INFINITY;
  #first: { url: string; load: string | undefined }[] = [];
  #trial: string[] = [];

  constructor(host: RouteHost) {
    this.host = host;
    this.later = new Later(host.patience, host.memory.clock);
  }

  get peers(): readonly Peer[] {
    return this.host.peers;
  }

  get grant(): string | undefined {
    return this.#grant?.grant;
  }

  /** Asks the server for a grant, whose sources then count (L-19.7-12); none when it gives none. */
  async renew(): Promise<void> {
    const before = this.#grant;
    this.#due = false;
    this.#grant = undefined;
    this.#renewAt = Number.POSITIVE_INFINITY;
    this.refusal = undefined;
    this.unanswered = false;
    try {
      const grant = await this.host.askGrant();
      if (grant.size !== this.host.file.size)
        throw new IntegrityError(`grant: a file of ${grant.size} bytes, the document says ${this.host.file.size}`);
      this.#grant = grant;
      const left = grant.payload.exp - this.host.now();
      this.#renewAt = grant.payload.exp - Math.min(this.host.reading.renew, left / 4);
    } catch (e) {
      if (!(e instanceof LanternError)) throw e;
      this.refusal = e;
      if (e instanceof InMaintenance) {
        // The server gives no other grant: a mirror goes on for as long as this one lasts.
        this.unanswered = true;
        if (before !== undefined && this.host.now() < before.payload.exp) {
          this.#grant = before;
          this.#renewAt = before.payload.exp;
        }
      }
    }
  }

  /** Whether the server is all there is to ask. */
  get alone(): boolean {
    return this.#before().length === 0;
  }

  /** Whether to ask for another grant first (L-19.7-12): this one is about to expire, or a source refused it. */
  needsGrant(): boolean {
    if (this.#grant === undefined || !this.#before().some((o) => o.grant)) return false;
    return this.#due || this.host.now() >= this.#renewAt;
  }

  #make(url: string, make: () => Origin): Origin {
    let made = this.#origins.get(url);
    if (made === undefined) {
      made = make();
      this.#origins.set(url, made);
    }
    return made;
  }

  readonly #given = (): string => this.#grant?.grant ?? "";

  /** The mirrors the grant names that may still be read for this file, in their order. */
  sources(): Origin[] {
    if (!this.host.named) return [];
    return (this.#grant?.sources ?? [])
      .filter((s) => !this.#left.has(s.url) && !this.host.memory.banned(s.url))
      .map((s) => {
        // Two grants may name one address with another certificate: another connection.
        const made = this.#make(`${s.spki ?? ""} ${s.url}`, () => this.host.source(s, this.#given));
        made.load = s.load;
        return made;
      });
  }

  /** What may still be asked before the server. */
  #before(): Origin[] {
    const others = this.host.others
      .map((o, i) => ({ ...o, i }))
      .filter((o) => !o.needsGrant || this.#grant !== undefined)
      .map((o) => this.#make(`${o.i}`, () => o.origin(this.#given)));
    return [...this.sources(), ...others.filter((o) => !this.#left.has(o.url))];
  }

  /**
   * The origin to ask: the same while it serves, else the next one, and the server when none is left. One that asked to
   * come back later is passed by until then; when all did, the first that may be asked again.
   */
  current(): Origin {
    const all = this.#before();
    const free = all.filter((o) => this.later.left(o.url) === 0);
    const soonest = (a: Origin, b: Origin): Origin => (this.later.left(b.url) < this.later.left(a.url) ? b : a);
    const o = free.find((a) => a.url === this.#at) ?? free[0] ?? all.reduce(soonest, this.host.server);
    if (o.kind !== "server") this.#at = o.url;
    return o;
  }

  /** Whether an origin is only passed by for now: the server is then asked for a range, not for all the rest. */
  waiting(): boolean {
    return this.#before().some((o) => this.later.left(o.url) > 0);
  }

  /** Before each request: another grant when one is due, and the wait that everyone asked for. */
  async ready(): Promise<void> {
    if (this.needsGrant()) await this.renew();
    if (this.onTrial() !== undefined) return;
    const o = this.current();
    const wait = this.later.left(o.url);
    if (wait > 0) await this.host.pause(this.host.file.sha256, o.kind, this.later.pace(o.url), wait);
  }

  /**
   * Has the first of the grant's sources, three at most, measured before one is kept (L-19.7-20): those whose rate is
   * not known from another file of the hour.
   */
  measure(): void {
    const first = this.sources().slice(0, SOURCES_MEASURED);
    if (first.length < 2) return;
    this.#first = first.map((o) => ({ url: o.url, load: o.load }));
    this.#trial = first.map((o) => o.url).filter((url) => this.host.memory.rate(url) === undefined);
    if (this.#trial.length === 0) this.#choose();
  }

  /** The next source to measure, undefined once each was. */
  onTrial(): Origin | undefined {
    while (this.#trial.length > 0) {
      const o = this.sources().find((s) => s.url === this.#trial[0]);
      if (o !== undefined && this.later.left(o.url) === 0) return o;
      this.#tried();
    }
    return undefined;
  }

  #tried(): void {
    this.#trial.shift();
    if (this.#trial.length === 0) this.#choose();
  }

  #choose(): void {
    const there = new Set(this.sources().map((o) => o.url));
    const at = chooseSource(
      this.#first.map((s) => s.load),
      this.#first.map((s) => (there.has(s.url) ? this.host.memory.rate(s.url) : undefined)),
    );
    if (at !== undefined) this.#at = this.#first[at]?.url;
  }

  /** Told of a range that came whole and right, at `rate` bytes per second. */
  served(o: Origin, rate: number): void {
    this.host.memory.measured(o.url, rate);
    if (this.#trial[0] === o.url) this.#tried();
  }

  /** Whether a source may be left for being slower than it was (L-19.7-22). */
  mayChange(): boolean {
    return this.changed === undefined || this.host.memory.clock() - this.changed >= CHANGE;
  }

  /** Whether an origin that gives `rate` bytes per second is left; `best`: what it gave at its best. */
  leaves(_o: Origin, rate: number, best: number): boolean {
    return rate < this.host.reading.slowest || (rate < best / 2 && this.mayChange());
  }

  /** The most to ask of an origin that is not the server in one request. */
  longest(_o: Origin): number {
    return this.host.reading.range;
  }

  /**
   * What comes after an origin that failed (L-19.7-9 to L-19.7-11): one that asks to come back later is passed by until
   * then, the server too, which is waited for; any other gives nothing more of this file, and nothing of another for an
   * hour when it gave other bytes than the server's; a 403 first asks for another grant, once. Throws `error` again
   * when the server was the one, as nothing comes after it, or when the app stopped the download.
   */
  async failed(o: Origin, error: unknown, offset: number): Promise<void> {
    if (this.host.stopped(error)) throw error;
    if (o.kind === "server" && error instanceof InMaintenance) {
      await this.host.waitOver(o.url, error);
      this.begun = false;
      if (this.unanswered) await this.renew();
      return;
    }
    if (o.kind === "server" && error instanceof Queued && this.host.queues(o.url)) {
      if (error.left) throw error;
      return; // asked again, its open() waits first
    }
    if (this.later.holds(o.url, error, o.kind === "server") !== undefined) return;
    if (o.kind === "server" || !(error instanceof LanternError)) throw error;
    const lied = error instanceof IntegrityError;
    const status = error instanceof UnexpectedResponse ? error.status : undefined;
    if (!lied && o.grant && afterSource(status, false) === "grant" && !this.#refused.has(o.url)) {
      this.#refused.add(o.url);
      this.#due = true;
      return;
    }
    if (lied && o.kind === "source") this.host.memory.lied(o.url);
    if (error instanceof TooSlow) this.changed = this.host.memory.clock();
    this.#left.add(o.url);
    this.passed.push({ url: o.url, error });
    this.host.failure({ kind: o.kind, url: o.url, lied, sha256: this.host.file.sha256, offset, error });
    await o.close?.();
  }

  /** Ends the connections made for this route. */
  async close(): Promise<void> {
    for (const o of this.#origins.values()) await o.close?.();
  }

  /**
   * The bytes `start` to `end` of the file, inclusive, from `o`: each chunk of `chunks` once it is whole and checked,
   * or, without any, the bytes as they come. Exactly those bytes, or an error after those that were right.
   */
  async *pull(
    o: Origin,
    start: number,
    end: number,
    chunks: readonly (readonly [number, string])[] | undefined,
    hash: HasherFactory,
  ): AsyncGenerator<Uint8Array, void, undefined> {
    const { file, reading, memory } = this.host;
    const watch = new Watch(this, o);
    const wait = o.kind === "server" ? undefined : reading.silence; // the server's own timeout is its transport's
    const asked = end - start + 1;
    let since = memory.clock();
    // A peer's first connection may ask the user (§ 19.6): that wait is not the peer's.
    const own = o.kind === "peer" || o.bounded === true;
    const opened = own ? o.open(start, end) : patient(o.open(start, end), wait, (r) => void r.cancel());
    const response = await opened;
    if (own) since = memory.clock();
    const body = response.body()[Symbol.asyncIterator]();
    try {
      if (o.kind !== "server" && (response.status === 429 || response.status === 503))
        throw problemError(response.status, new Uint8Array(), response.headers);
      checkRange(o.url, response, start, end, file);
      const pace = paceOf(response.headers, o.kind === "server");
      this.host.hear({ sha256: file.sha256, source: o.kind, pace, wait: 0 });
      const collector = chunks === undefined ? undefined : new ChunkCollector(chunks, { hash });
      for (;;) {
        const next = await patient(body.next(), wait);
        if (next.done) break;
        const data = next.value;
        watch.count(data.length, memory.clock() - since);
        if (watch.got > asked) throw new ChunkRefused(`${o.url}: more than the ${asked} bytes asked for`);
        if (collector === undefined) yield data;
        else yield* collector.take(data);
        if (watch.slow && watch.got < asked) throw new TooSlow(`${o.url}: too slow`, watch.rate);
        since = memory.clock();
      }
      if (watch.got < asked) throw new TransportError(`${o.url}: ${watch.got} of the ${asked} bytes asked for`);
    } finally {
      // Not waited for: a source that stalls would answer it at its next bytes.
      void Promise.resolve(body.return?.()).catch(() => undefined);
      await response.cancel();
    }
    watch.done();
  }
}

/** `promise`, or a TransportError after `seconds` without it; `late` is then given what it resolves to. */
export async function patient<T>(
  promise: Promise<T>,
  seconds: number | undefined,
  late?: (value: T) => void,
): Promise<T> {
  if (seconds === undefined) return promise;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let gone = false;
  const silence = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      gone = true;
      reject(new TransportError(`nothing within ${seconds} s`));
    }, seconds * 1000);
  });
  promise.then(
    (value) => (gone ? late?.(value) : undefined),
    () => undefined,
  );
  try {
    return await Promise.race([promise, silence]);
  } finally {
    clearTimeout(timer);
  }
}

/** Counts what an origin sends in the time spent waiting for it, and says when it is too slow (Annex B.19). */
class Watch {
  readonly #route: Route;
  readonly #from: Origin;
  got = 0;
  slow = false;
  /** What it gave in the last window, in bytes per second. */
  rate = 0;
  #waited = 0;
  #best: number;
  #window = { got: 0, waited: 0 };

  constructor(route: Route, from: Origin) {
    this.#route = route;
    this.#from = from;
    this.#best = route.host.memory.rate(from.url) ?? 0;
  }

  count(n: number, waited: number): void {
    const { reading } = this.#route.host;
    this.got += n;
    this.#waited += waited;
    this.#window.got += n;
    this.#window.waited += waited;
    if (this.#from.kind === "server" || this.#window.waited < reading.silence) return;
    const rate = this.#window.got / this.#window.waited;
    this.#window = { got: 0, waited: 0 };
    this.rate = rate;
    this.slow = this.#route.leaves(this.#from, rate, this.#best);
    this.#best = Math.max(this.#best, rate);
  }

  /** Records the rate of an origin that gave all it was asked for, when that was enough to tell. */
  done(): void {
    const { reading, file } = this.#route.host;
    if (this.#from.kind === "server" || this.got < Math.min(reading.measure, file.size)) return;
    this.#route.served(this.#from, this.got / Math.max(this.#waited, 1e-6));
  }
}

/**
 * Checks an answer to a request for the bytes `start` to `end` of a file, before one is read: 206 of exactly that
 * range, or 200 when the range is the whole file (RFC 9110 § 14.2), no Content-Encoding, and a Repr-Digest, if there is
 * one, that is the document's. An origin that sends the whole file for a part of it is not read further (L-22.3-3).
 */
export function checkRange(
  url: string,
  response: TransportResponse,
  start: number,
  end: number,
  file: { sha256: string; size: number },
): void {
  const { status, headers } = response;
  const bad = (what: string): UnexpectedResponse => new UnexpectedResponse(`${url}: ${what}`, status);
  const whole = status === 200 && start === 0 && end === file.size - 1;
  if (!whole && status !== 206) throw bad(`status ${status} for the bytes ${start}-${end}`);
  const encoding = headers.get("Content-Encoding")?.trim().toLowerCase() ?? "";
  if (encoding !== "" && encoding !== "identity") throw bad("a file served with a Content-Encoding");
  if (!whole) {
    const given = headers.get("Content-Range") ?? "";
    const m = /^\s*bytes\s+(\d+)-(\d+)\/(\d+)\s*$/.exec(given);
    if (m === null || Number(m[1]) !== start || Number(m[2]) !== end || Number(m[3]) !== file.size)
      throw bad(`Content-Range ${JSON.stringify(given.slice(0, 60))}, asked bytes ${start}-${end}/${file.size}`);
  }
  const length = headers.get("Content-Length")?.trim();
  if (length !== undefined && /^\d+$/.test(length) && Number(length) !== end - start + 1)
    throw bad(`${length} bytes announced for the ${end - start + 1} asked for`);
  const digest = digestSha256(headers.get("Repr-Digest"));
  if (digest !== undefined && digest !== file.sha256)
    throw new ChunkRefused(`${url}: its Repr-Digest is ${digest}, the document says ${file.sha256}`);
}

/** All that was given is to be thrown away: without an index, the whole file was not its document's. */
export const RESTART = Symbol("restart");

/** Reads a whole file by a route, in order. */
export class FileReader {
  readonly #route: Route;
  readonly #index: ChunkList | undefined;
  readonly #factory: HasherFactory;
  #hash: Hasher; // of the bytes given
  #next = 0; // the chunk of the index to read next
  #resumed = false; // what is held was taken unchecked, without an index
  #from = new Map<string, Origin>(); // the origins that gave some of them
  /** The last origin that did. */
  last: Origin | undefined;

  constructor(route: Route, index: ChunkList | undefined, hash: HasherFactory) {
    this.#route = route;
    this.#index = index;
    this.#factory = hash;
    this.#hash = hash();
    // Without an index, nothing would tell which of two sources lied.
    if (index !== undefined && route.host.file.size >= route.host.reading.measureFrom) route.measure();
  }

  /** The bytes given. */
  get done(): number {
    return this.#hash.size;
  }

  /**
   * Takes the chunks an interrupted call left, each checked again: how many bytes of it to keep. Without an index they
   * are all taken, worth nothing until the end, which starts again when they were not the file's.
   */
  async resume(held: AsyncIterable<Uint8Array>): Promise<number> {
    if (this.#index === undefined) {
      const { size } = this.#route.host.file;
      for await (const piece of held) {
        if (this.done + piece.length > size) {
          this.#hash = this.#factory();
          return 0;
        }
        this.#hash.update(piece);
      }
      this.#resumed = this.done > 0;
      return this.done;
    }
    const collector = new ChunkCollector(this.#index.chunks, { hash: this.#factory });
    try {
      for await (const piece of held) {
        for (const chunk of collector.take(piece)) this.#keep(chunk);
      }
    } catch (e) {
      if (!(e instanceof ChunkRefused)) throw e;
    }
    return this.done;
  }

  #keep(chunk: Uint8Array): void {
    this.#hash.update(chunk);
    this.#next++;
  }

  /**
   * What to ask next, and of which origin: a chunk or 4 MiB of a source that is measured, 64 MiB of a mirror, all that
   * is left of the server, unless a mirror may be asked again soon.
   */
  #ask(): { o: Origin; start: number; end: number; chunks: [number, string][] | undefined } {
    const { reading, file } = this.#route.host;
    const trial = this.#route.onTrial();
    const o = trial ?? this.#route.current();
    const rest = o.kind === "server" && !this.#route.waiting();
    const limit = trial !== undefined ? reading.measure : rest ? file.size : this.#route.longest(o);
    const start = this.done;
    if (this.#index === undefined) return { o, start, end: Math.min(start + limit, file.size) - 1, chunks: undefined };
    let end = start;
    let last = this.#next;
    for (; last < this.#index.chunks.length && end - start < limit; last++)
      end += (this.#index.chunks[last] as [number, string])[0];
    return { o, start, end: end - 1, chunks: this.#index.chunks.slice(this.#next, last) };
  }

  /**
   * The file, in order: with an index whole chunks, each checked. Without one, RESTART says that all that was given is to
   * be thrown away, as the whole file was not its document's and its mirrors served it. An error is the server's own
   * answer, or IntegrityError when the whole file is not its document's and the server alone answers for it: its index
   * does not agree with its document (L-22.5-3), or its own bytes do not.
   */
  async *read(): AsyncGenerator<Uint8Array | typeof RESTART, void, undefined> {
    const { file } = this.#route.host;
    for (;;) {
      while (this.done < file.size) {
        await this.#route.ready();
        const { o, start, end, chunks } = this.#ask();
        const pieces = this.#route.pull(o, start, end, chunks, this.#factory);
        try {
          for (;;) {
            let next: IteratorResult<Uint8Array, void>;
            try {
              next = await pieces.next();
            } catch (e) {
              await this.#route.failed(o, e, this.done);
              break;
            }
            if (next.done) break;
            this.#keep(next.value);
            this.#route.later.came(o.url);
            this.#from.set(o.url, o);
            this.last = o;
            yield next.value;
          }
        } finally {
          await pieces.return(); // the caller stopped
        }
      }
      const got = toHex(this.#hash.digest());
      if (got === file.sha256) return;
      const error = new IntegrityError(`SHA-256 ${got}, the document says ${file.sha256}`);
      // What was resumed tells nothing: no telling whether it was what an earlier call left, or a source now.
      if (this.#index !== undefined || !(this.#resumed || (await this.#blame(error)))) throw error;
      this.#resumed = false;
      this.#hash = this.#factory();
      this.#next = 0;
      this.#from = new Map();
      yield RESTART;
    }
  }

  /**
   * Leaves the mirrors that gave a file which is not its document's; false when there is none. Of several, no telling
   * which one lied: none serves this file again, and none is said to have lied.
   */
  async #blame(error: IntegrityError): Promise<boolean> {
    const others = [...this.#from.values()].filter((o) => o.kind !== "server");
    const said = this.#from.size > 1 ? new UnexpectedResponse("one of several sources gave other bytes") : error;
    for (const o of others) await this.#route.failed(o, said, 0);
    return others.length > 0;
  }
}
