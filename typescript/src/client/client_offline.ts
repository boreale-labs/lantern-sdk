import { DocumentError, LanternError, SCHEMA } from "../base.ts";
import { toHex } from "../bytes.ts";
import * as chunks from "../chunks.ts";
import {
  IntegrityError,
  NewerSchema,
  NotFound,
  PinMismatch,
  ProblemError,
  TransportError,
  UnexpectedResponse,
} from "../errors.ts";
import type { HandshakeOffline } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { JSON_TYPE } from "../http.ts";
import { ASK_TIMEOUT, type Asked, KeptPermit, permitProblem, readMirrors, readPermit, vouchedFor } from "../offline.ts";
import { grantKey, isUuid, type Peer } from "../peers.ts";
import { SHA256_HEX } from "../spki.ts";
import { type DownloadOptions, ERROR_BODY } from "./client_common.ts";
import { ClientSources, type LibraryFile } from "./client_sources.ts";
import type { DownloadSink } from "./download.ts";
import { PATIENCE } from "./later.ts";
import { holdersOf, type Met, Nearby, type NearHolder } from "./nearby.ts";
import { FileReader, patient, RESTART } from "./route.ts";
import { readBody, type TransportResponse } from "./transport.ts";

/** Seconds between two permits, at least (§ 27.6). */
const PERMIT_EVERY = 86400;

export interface WithoutServerOptions extends Pick<DownloadOptions, "progress" | "resume"> {
  /** The consoles found on the network (`lantern-protocol/node`), of which those the server vouches for may give. */
  peers?: readonly Peer[];
}

/** Files that go on when the server is away, on the permit it gave (SPEC.md § 27). */
export abstract class ClientOffline extends ClientSources {
  /** What the server says of its permits; undefined when it gives none. */
  #permits(): { uid: string; key: Uint8Array; offline: HandshakeOffline } | undefined {
    const { hello } = this;
    const key = grantKey(hello?.peers);
    const level = hello?.features["offline"] ?? 0;
    if (hello?.offline === undefined || key === undefined || level < 1 || level > SCHEMA) return undefined;
    return { uid: hello.uid, key, offline: hello.offline };
  }

  #permitDue(kept: KeptPermit | undefined): boolean {
    const terms = this.#permits();
    if (kept === undefined || terms === undefined) return true;
    if (kept.uid !== terms.uid || toHex(kept.key) !== toHex(terms.key) || !kept.good(this.now())) return true;
    const since = this.now() - kept.asked;
    return since < 0 || since >= PERMIT_EVERY;
  }

  /** The device key the token is bound to, which a permit needs. */
  #device(): NonNullable<typeof this.key> {
    if (this.key === undefined)
      throw new RangeError("a permit is for a device whose token is bound to its key: give the client its key");
    return this.key;
  }

  /**
   * What to keep for when the server is away: its permit for this device, whose token is bound to its key, with the list
   * of files that it stands for and the mirrors that take it (§ 27.1, § 27.2). Call it when an app starts and gets its
   * catalogue, with what is `kept`, which comes back unchanged for a day; the list is read again only when it changed.
   *
   * Undefined when the server gives no permits (any more): erase what is kept. Erase it too when this or any other call
   * throws an error for which `offline.erases()` is true, when the user signs out, and when they remove the server
   * (L-27.6-2); keep it when the server is only away.
   */
  async permit(kept?: KeptPermit, options: { platform?: string } = {}): Promise<KeptPermit | undefined> {
    if (this.hello === undefined || this.#permitDue(kept)) await this.handshake();
    const terms = this.#permits();
    if (terms === undefined) return undefined;
    if (kept !== undefined && !this.#permitDue(kept)) return kept;
    const deviceKey = this.#device().publicKey;
    const query: [string, string][] = options.platform === undefined ? [] : [["platform", options.platform]];
    for (let last = false; ; last = true) {
      // The library may change between the two answers (L-27.2-2)
      const answer = await this.send({
        method: "GET",
        path: "/offline",
        query,
        what: "permit",
        read: models.readOffline,
      });
      const permit = await readPermit(answer.permit, terms.uid, terms.key);
      try {
        let files: unknown = kept?.files;
        if (permit === undefined || kept?.root !== permit.root) files = await this.#files(answer.files.url, query);
        const now = this.now();
        const { lifetime, peers } = terms.offline;
        const wrong = await permitProblem(answer.permit, files, { ...terms, deviceKey, lifetime, now });
        if (wrong !== undefined || permit === undefined) throw new IntegrityError(`permit: ${wrong}`);
        return new KeptPermit(answer.permit, permit, terms.key, files as string[], {
          mirrors: readMirrors(answer.mirrors),
          peers: peers === true,
          asked: Math.trunc(now),
        });
      } catch (e) {
        if (last || !(e instanceof NotFound || e instanceof IntegrityError)) throw e;
      }
    }
  }

  /** The list that a permit stands for, at the address that § 27.2 gives it. */
  async #files(url: string, query: [string, string][]): Promise<unknown> {
    const root = url.split("?", 1)[0]?.split("/").at(-1) ?? "";
    if (!SHA256_HEX.test(root)) throw new DocumentError("without the list it stands for", "permit");
    const path = `/offline/files/${root}`;
    return this.send({
      method: "GET",
      path,
      query,
      what: "a permit's files",
      read: (doc) => (doc as { files?: unknown }).files,
    });
  }

  /**
   * What a `Holder` asks its server (§ 27.3). It never throws, nor waits much over ten seconds.
   */
  async askWithdrawn(): Promise<Asked> {
    const ask = async (): Promise<Asked> => {
      if (this.base === undefined)
        await this.send({
          method: "GET",
          what: "handshake",
          wellKnown: true,
          read: models.readHandshake,
          timeout: ASK_TIMEOUT,
        });
      let date: number | undefined;
      try {
        const doc = await this.send<unknown>({
          method: "GET",
          path: "/offline/withdrawn",
          what: "what was withdrawn",
          read: (doc) => doc,
          heard: (headers) => {
            date = dateOf(headers);
          },
          timeout: ASK_TIMEOUT,
        });
        return { status: 200, doc, date };
      } catch (e) {
        if (e instanceof ProblemError) return { status: e.status, date };
        if (e instanceof DocumentError || e instanceof NewerSchema) return { status: 200, date };
        if (e instanceof UnexpectedResponse) return { status: e.status, date };
        throw e;
      }
    };
    try {
      return await patient(ask(), ASK_TIMEOUT);
    } catch (e) {
      if (e instanceof ProblemError) return { status: e.status };
      if (e instanceof LanternError) return {};
      throw e;
    }
  }

  /**
   * The card of this console, which shares: its server's word that the peer `peer` (its uid, § 19.5) shows the
   * certificate `spki` (§ 27.5). Ask once a day while it shares. Forbidden when the server lets no console give files on
   * a permit, Conflict when the peer's uid has another device's card: stop serving then (L-27.5-9).
   */
  async shareCard(peer: string, spki: string): Promise<string> {
    if (!isUuid(peer)) throw new RangeError("a peer's uid is a UUID, in lower case");
    if (!SHA256_HEX.test(spki)) throw new RangeError("spki is the SHA-256 of the certificate's key, in lower-case hex");
    if (this.hello === undefined) await this.handshake();
    const { card } = await this.send({
      method: "PUT",
      path: "/offline/card",
      what: "card",
      body: { schema: SCHEMA, peer, spki },
      read: models.readOfflineCard,
      timeout: ASK_TIMEOUT,
    });
    const terms = this.#permits();
    if (terms === undefined || !(await vouchedFor(card, { ...terms, peer, presented: spki, now: this.now() })))
      throw new IntegrityError("the server's card is not one for this console");
    return card;
  }

  /** Tells the server that this console shares no more. */
  async dropCard(): Promise<void> {
    await this.send<void>({
      method: "DELETE",
      path: "/offline/card",
      what: "card",
      statuses: [],
      emptyStatuses: [204],
      empty: () => undefined,
    });
  }

  /**
   * An app's or a package's file into `sink` while the server may be away (§ 27.6). `file` is of the catalogue kept, and
   * what comes is checked against it, whoever gives it (L-27.6-4, L-27.6-7); `kept` is what permit() gave.
   *
   * The server is asked first, and the permit used only when it cannot be reached, is silent for ten seconds or answers
   * 5xx (L-27.6-1): then the permit's mirrors, then the consoles among `peers` that the server vouches for, without a
   * question to the user. The server is tried again each minute, and goes on with the file. What was checked stays in
   * the sink for the next call. Throws the server's own error when nobody else gives the file.
   *
   * A transport that shows no certificate (a browser's) reaches the mirrors that a CA vouches for, and no console.
   */
  async downloadWithoutServer(
    file: LibraryFile,
    sink: DownloadSink,
    kept: KeptPermit | undefined,
    options: WithoutServerOptions = {},
  ): Promise<void> {
    const route = this.#nearby(file, kept, options.peers);
    try {
      const index = await this.#indexNear(file, route);
      if ((await this.saveBy(route, index, file, sink, options)) === undefined)
        throw new IntegrityError(`${file.file}: not the file of its document`);
    } finally {
      await route.close();
    }
  }

  /**
   * The same, a chunk at a time, for an installer, as readChecked() gives it (§ 22.5): each chunk is checked by the
   * index, whoever gave the index too. UnusableIndex, before anything is read, for a file without one.
   */
  async *readWithoutServer(
    file: LibraryFile,
    kept: KeptPermit | undefined,
    options: Pick<WithoutServerOptions, "peers"> = {},
  ): AsyncGenerator<Uint8Array, void, undefined> {
    const route = this.#nearby(file, kept, options.peers);
    try {
      const index = await this.#indexNear(file, route);
      if (index === undefined) throw new chunks.UnusableIndex("nobody gave a chunk index for this file");
      for await (const piece of new FileReader(route, index, this.hash).read()) if (piece !== RESTART) yield piece;
    } finally {
      await route.close();
    }
  }

  #nearby(file: LibraryFile, kept: KeptPermit | undefined, peers: readonly Peer[] = []): Nearby {
    const device = this.#device();
    const usable = kept?.good(this.now()) && kept.lists(file.sha256) ? kept : undefined;
    const { silence } = this.reading;
    const route: Nearby = new Nearby(
      {
        file,
        reading: this.reading,
        memory: this.mirrorMemory,
        named: false,
        peers: [],
        others: [],
        now: () => this.now(),
        askGrant: () => Promise.reject(new LanternError("no grant goes to a holder of permits")),
        source: () => {
          throw new TypeError("no source is named without a grant");
        },
        server: this.serverOrigin(file, () => route, Math.min(this.timeout, silence)),
        ...this.routeEars(file),
        holderPatience: this.onPace === undefined ? PATIENCE : this.patience,
        meet: (holder) => this.#meet(holder, usable as KeptPermit),
        sign: (url, presented, created) =>
          (usable as KeptPermit).headers(device, file.sha256, "GET", url, presented, { created }),
        ask: (transport, url, headers) => {
          const extra = Object.fromEntries(headers.entries());
          return transport.send(this.elsewhereRequest("GET", url, extra), { timeout: silence });
        },
        refused: (url, response) => this.#refused(url, response),
        date: dateOf,
        hash: (data) => {
          const hasher = this.hash();
          hasher.update(data);
          return toHex(hasher.digest());
        },
        adjustClock: (headers) => this.adjustClock(headers),
      },
      usable === undefined ? [] : holdersOf(usable, peers, this.peerLinks),
    );
    return route;
  }

  async #refused(url: string, response: TransportResponse): Promise<LanternError> {
    let body: Uint8Array = new Uint8Array();
    try {
      body = await readBody(response, ERROR_BODY, url);
    } catch (e) {
      if (!(e instanceof DocumentError)) throw e;
    }
    return this.error(url, response.status, response.headers, body);
  }

  /**
   * The connection to a holder, which goes to the certificate that it shows alone (L-27.6-3, L-27.6-8): the one that the
   * server gave for a mirror, one that the CA store vouches for when it gave none, or whatever a console shows, whose
   * card, read over it, decides (L-27.5-7).
   */
  async #meet(holder: NearHolder, kept: KeptPermit): Promise<Met> {
    const { base, spki, peer } = holder;
    if (!base.startsWith("https://")) return { transport: this.elsewhere({ verify: true }), presented: undefined };
    let seen = spki;
    const free = spki !== undefined || peer !== undefined;
    const transport = this.elsewhere({
      verify: !free,
      decide: (presented) => {
        const first = seen === undefined;
        seen ??= presented;
        if (presented !== seen) throw new PinMismatch(presented, seen, base);
        // Nothing is signed yet for a mirror: this connection was only to see its certificate.
        if (first && peer === undefined) throw new Seen(base);
      },
    });
    try {
      if (transport.decidesPeers !== true) {
        if (peer !== undefined) throw new TransportError(`${base}: this transport cannot read a console's certificate`);
        await transport.close?.();
        return { transport: this.elsewhere({ verify: true }), presented: spki }; // a CA vouches for it
      }
      await patient(
        this.#look(holder, kept, transport, () => seen),
        this.reading.silence,
      );
      return { transport, presented: seen };
    } catch (e) {
      await transport.close?.();
      throw e;
    }
  }

  /** Sees a mirror's certificate when nobody said which it is, or a console's and its card. */
  async #look(
    { base, spki, peer }: NearHolder,
    kept: KeptPermit,
    transport: Met["transport"],
    presented: () => string | undefined,
  ): Promise<void> {
    if (peer === undefined) {
      if (spki !== undefined) return; // each connection is compared with it
      try {
        const response = await transport.send(this.elsewhereRequest("HEAD", base), { timeout: this.reading.silence });
        await response.cancel();
      } catch (e) {
        if (!(e instanceof Seen)) throw e;
        return;
      }
      throw new TransportError(`${base}: it shows no certificate`);
    }
    const url = `${base}/v1/offline/cards/${kept.uid}`;
    const response = await transport.send(this.elsewhereRequest("GET", url, { Accept: JSON_TYPE }), {
      timeout: this.reading.silence,
    });
    try {
      if (response.status !== 200) throw await this.#refused(url, response);
      const doc: unknown = JSON.parse(new TextDecoder().decode(await readBody(response, ERROR_BODY, url)));
      const card = typeof doc === "object" && doc !== null ? (doc as { card?: unknown }).card : undefined;
      const { uid, key } = kept;
      if (!(await vouchedFor(card, { uid, key, peer: peer.uid, presented: presented(), now: this.now() })))
        throw new UnexpectedResponse(`${base}: its server does not vouch for this console`);
    } catch (e) {
      if (e instanceof SyntaxError) throw new DocumentError("not JSON", url);
      throw e;
    } finally {
      await response.cancel();
    }
  }

  /** The chunk index of a file read by `route`; undefined when nobody gives it: the whole is checked at the end. */
  async #indexNear(file: LibraryFile, route: Nearby): Promise<chunks.ChunkList | undefined> {
    const ref = file.chunks;
    if (ref === undefined || !(ref.size > 0 && ref.size <= chunks.INDEX_LIMIT)) return undefined;
    for (let o = route.current(); o.kind === "server"; o = route.current()) {
      try {
        return (await this._chunkIndex(file, Math.min(this.timeout, this.reading.silence)))?.index;
      } catch (e) {
        await route.failed(o, e, 0);
        await route.ready();
      }
    }
    for (const holder of route.sources()) {
      try {
        const raw = await holder.index(ref);
        return chunks.readChunkIndex(raw, ref, file.sha256, file.size, { hash: this.hash });
      } catch (e) {
        if (e instanceof chunks.UnusableIndex) return undefined; // the server's own, as it is
        // A holder without the index may hold the file
        const without = e instanceof ProblemError && (e.status === 404 || e.status === 429);
        if (!(without && holder.met)) await route.failed(holder, e, 0);
      }
    }
    return undefined;
  }
}

/** A connection made to see a certificate, ended before anything was sent. */
class Seen extends TransportError {}

/** The time an answer says, Unix seconds. */
function dateOf(headers: Headers): number | undefined {
  const date = Date.parse(headers.get("Date") ?? "");
  return Number.isNaN(date) ? undefined : date / 1000;
}
