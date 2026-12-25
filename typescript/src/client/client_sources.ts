import { DocumentError, LanternError } from "../base.ts";
import * as chunks from "../chunks.ts";
import { InMaintenance, IntegrityError, NewerSchema, ProblemError, Queued, TransportError } from "../errors.ts";
import type { App, ChunksRef, GrantSource, MinSystem, Package } from "../generated/models.ts";
import { JSON_TYPE } from "../http.ts";
import { blobUrl, GRANT_HEADER, peerOnLan, usableMirrors } from "../peers.ts";
import { sourceTrusted } from "../sources.ts";
import {
  type DeltaFileArg,
  type DownloadOptions,
  ERROR_BODY,
  type RangeReader,
  type SourceOptions,
} from "./client_common.ts";
import { ClientPeers } from "./client_peers.ts";
import type { DownloadSink } from "./download.ts";
import { FileReader, type Origin, READING, RESTART, type Reading, Route, type RouteHost } from "./route.ts";
import { readBody, type Transport, type TransportResponse } from "./transport.ts";

/** A file of the library: an app's, a homebrew package's. */
export interface LibraryFile {
  file: string;
  sha256: string;
  size: number;
  chunks?: ChunksRef | undefined;
  mirrors?: readonly { url: string }[] | undefined;
  min_system?: MinSystem | undefined;
}

/** Files read from the mirrors a grant names (SPEC.md § 19.7), from peers and public mirrors, and from the server. */
export abstract class ClientSources extends ClientPeers {
  /** The ranges asked for and the waits (Annex B.19). */
  protected readonly reading: Reading = { ...READING };

  /**
   * The bytes of a file's chunk index, read at `file.chunks.url` (a route of this server) and checked before
   * anything else (SPEC.md § 22.3, L-22.3-1): their size and SHA-256 those `chunks` gives, a schema this library
   * reads, a chunker it knows, the file's own sha256 and size, chunks of the right sizes. Undefined when the file
   * carries none or the index cannot be used (the whole file is then read, L-22.3-4); LanternError for a server
   * that fails.
   */
  async chunkIndexBytes(file: DeltaFileArg): Promise<Uint8Array | undefined> {
    return (await this._chunkIndex(file))?.raw;
  }

  /** A file's chunk index, checked (see chunkIndexBytes()); undefined when it has none or cannot be used. */
  async chunkIndex(file: DeltaFileArg): Promise<chunks.ChunkList | undefined> {
    return (await this._chunkIndex(file))?.index;
  }

  protected async _chunkIndex(
    file: DeltaFileArg,
    timeout?: number,
  ): Promise<{ raw: Uint8Array; index: chunks.ChunkList } | undefined> {
    const ref = file.chunks;
    if (ref === undefined) return undefined;
    try {
      const raw = await this.readIndex(ref, timeout);
      return { raw, index: chunks.readChunkIndex(raw, ref, file.sha256, file.size, { hash: this.hash }) };
    } catch (e) {
      if (e instanceof chunks.UnusableIndex || e instanceof NewerSchema) return undefined;
      if (e instanceof ProblemError && e.status === 404) return undefined;
      throw e;
    }
  }

  /** _chunkIndex(), a maintenance waited for as `onMaintenance` says. */
  protected async _awaitedIndex(file: DeltaFileArg): Promise<{ raw: Uint8Array; index: chunks.ChunkList } | undefined> {
    for (;;) {
      try {
        return await this._chunkIndex(file);
      } catch (e) {
        if (!(e instanceof InMaintenance)) throw e;
        await this.waitOver(file.sha256, file.chunks?.url ?? "", e);
      }
    }
  }

  protected async readIndex(ref: ChunksRef, timeout = this.timeout): Promise<Uint8Array> {
    const url = this.onOrigin(ref.url, "chunk index");
    if (!Number.isInteger(ref.size) || ref.size < 0 || ref.size > chunks.INDEX_LIMIT)
      throw new chunks.UnusableIndex(`an index of ${ref.size} bytes`);
    await this.enter(this.fileFamily(url));
    const request = await this.prepare("GET", url, { headers: { Accept: JSON_TYPE } });
    const response = await this.transport.send(request, { timeout });
    this.lastSpki = response.spki;
    try {
      if (response.status !== 200) {
        let body: Uint8Array = new Uint8Array();
        try {
          body = await readBody(response, ERROR_BODY, url);
        } catch (e) {
          if (!(e instanceof DocumentError)) throw e;
        }
        throw this.refusal(url, response.status, response.headers, body);
      }
      // Never more than the document says it is (L-22.3-3): a longer answer is not the index.
      return await readBody(response, ref.size, url);
    } finally {
      await response.cancel();
    }
  }

  /** A file's index to check it by as it comes; undefined when there is none to use, whatever the reason. */
  protected async indexToRead(file: DeltaFileArg): Promise<chunks.ChunkList | undefined> {
    if (this.hello?.features["deltas"] === 0) return undefined; // the server withdrew the family
    try {
      return await this.chunkIndex(file);
    } catch (e) {
      if (!(e instanceof LanternError)) throw e;
      return undefined;
    }
  }

  /**
   * The way to a file (SPEC.md § 19): the server is asked for a grant, once, when there are peers, or when its
   * handshake says that it gives some and the caller does not leave their sources out.
   */
  protected async routeOf(file: LibraryFile, options: SourceOptions): Promise<Route> {
    const named = options.named ?? true;
    let peers = options.peers ?? [];
    if (peers.length > 0) {
      const { uid } = this.hello ?? (await this.handshake());
      peers = peers.filter((p) => p.servers.includes(uid) && peerOnLan(p)).slice(0, 2);
    }
    const route: Route = new Route({
      file,
      reading: this.reading,
      memory: this.mirrorMemory,
      named,
      peers,
      now: () => this.now(),
      askGrant: () => this.grant(file.sha256),
      source: (source, grant) => this.#origin("source", source.url, async () => this.#toSource(source), grant),
      others: [
        ...peers.map((peer) => ({
          needsGrant: true,
          origin: (grant: () => string) =>
            this.#origin("peer", blobUrl(peer.url, file.sha256), () => this.openPeer(peer), grant),
        })),
        ...(options.mirrors ? usableMirrors(file) : []).map((url) => ({
          needsGrant: false,
          origin: () => this.#origin("mirror", url, async () => this.elsewhere({ verify: true })),
        })),
      ],
      server: this.serverOrigin(file, () => route),
      ...this.routeEars(file),
    });
    if (peers.length > 0 || (named && this.hello?.peers !== undefined)) await route.renew();
    return route;
  }

  /** The server, as the origin of a file. `away`: for how long it may be silent, when others may give it (§ 27.6). */
  protected serverOrigin(file: LibraryFile, route: () => Route, away?: number): Origin {
    return {
      kind: "server",
      url: this.url(file.file),
      grant: false,
      open: async (start, end) => {
        if (!route().begun) await this.enter(this.fileFamily(file.file));
        const who = {};
        try {
          await this.waitTurn(who, file.sha256, file.file, away !== undefined); // each range: a turn may end between two
          const response = await this.#fromServer(file.file, start, end, away);
          route().begun = true;
          this.line.served(who);
          return response;
        } finally {
          this.line.release(who);
        }
      },
    };
  }

  /** What a route tells its client, and what it has it wait for. */
  protected routeEars(
    file: LibraryFile,
  ): Pick<RouteHost, "failure" | "patience" | "hear" | "pause" | "stopped" | "queues" | "waitOver"> {
    return {
      failure: (f) => this.onSourceFailure(f),
      patience: this.patience,
      hear: (heard) => this.hear(heard),
      pause: (...wait) => this.pause(...wait),
      stopped: (error) => this.stopped(error),
      queues: (url) => this.queues(url),
      waitOver: (url, error) => this.waitOver(file.sha256, url, error),
    };
  }

  /** An origin that is not the server: nothing of the server's goes to it but a grant (L-19.1-2, L-19.7-7). */
  #origin(kind: Origin["kind"], url: string, connect: () => Promise<Transport>, grant?: () => string): Origin {
    let opened: Promise<Transport> | undefined; // a peer's connection is judged once for the whole download (§ 19.6)
    return {
      kind,
      url,
      grant: grant !== undefined,
      open: async (start, end) => {
        opened ??= connect();
        const transport = await opened;
        const headers: Record<string, string> = { Range: `bytes=${start}-${end}` };
        if (grant !== undefined) headers[GRANT_HEADER] = grant();
        return transport.send(this.elsewhereRequest("GET", url, headers), { timeout: this.timeout });
      },
      close: async () => {
        const transport = await opened?.catch(() => undefined);
        await transport?.close?.();
      },
    };
  }

  /**
   * A transport to a source, which checks the certificate of each connection before it sends a byte (L-19.7-6): by the
   * source's `spki`, which stands in for the CA store, or by that store. Nobody is asked (L-19.7-18).
   */
  #toSource(source: GrantSource): Transport {
    if (source.spki === undefined) return this.elsewhere({ verify: true });
    const transport = this.elsewhere({
      verify: false,
      decide: (presented) => {
        if (!sourceTrusted(source, presented, false))
          throw new TransportError(`${source.url}: its certificate is not the one its server named`);
      },
    });
    if (transport.decidesPeers === true) return transport;
    void transport.close?.();
    throw new TransportError(`${source.url}: this transport cannot read a certificate, to compare it with an spki`);
  }

  /** The server's own file, read with the client's credentials. */
  async #fromServer(file: string, start: number, end: number, timeout = this.timeout): Promise<TransportResponse> {
    const url = this.url(file);
    const headers = { Accept: "*/*", Range: `bytes=${start}-${end}`, ...this.queueHeaders(url) };
    const request = await this.prepare("GET", url, { headers });
    const response = await this.transport.send(request, { timeout });
    this.lastSpki = response.spki;
    if (response.status === 200 || response.status === 206) return response;
    try {
      let body: Uint8Array = new Uint8Array();
      try {
        body = await readBody(response, ERROR_BODY, url);
      } catch (e) {
        if (!(e instanceof DocumentError)) throw e;
      }
      throw this.refusal(url, response.status, response.headers, body);
    } finally {
      await response.cancel();
    }
  }

  /**
   * A reader of ranges of `file`, whole chunks of its `index`, where downloadFile() reads a file: each chunk is
   * checked as it comes, and an origin that fails is left for the next one, which is asked for the rest alone. The
   * error is the server's. `close()` ends the connections it opened.
   */
  protected async rangeReader(
    file: LibraryFile,
    index: chunks.ChunkList,
    options: SourceOptions,
  ): Promise<RangeReader> {
    const places = new Map<number, number>();
    let offset = 0;
    index.chunks.forEach(([size], i) => {
      places.set(offset, i);
      offset += size;
    });
    const route = await this.routeOf(file, options);
    const read = async (start: number, end: number): Promise<Uint8Array> => {
      const out = new Uint8Array(end - start + 1);
      let place = places.get(start);
      if (place === undefined) throw new RangeError(`no chunk starts at ${start}`);
      const expected: [number, string][] = [];
      for (let total = 0; total < out.length; place++) {
        const chunk = index.chunks[place] as [number, string];
        expected.push(chunk);
        total += chunk[0];
      }
      let got = 0;
      let done = 0;
      while (done < expected.length) {
        await route.ready();
        const o = route.current();
        try {
          for await (const chunk of route.pull(o, start + got, end, expected.slice(done), this.hash)) {
            out.set(chunk, got);
            route.later.came(o.url);
            got += chunk.length;
            done++;
          }
        } catch (e) {
          await route.failed(o, e, start + got);
        }
      }
      return out;
    };
    return { read, close: () => route.close() };
  }

  /**
   * A file of the library (an app's, a package's) into `sink`: from the mirrors the server names in the file's grant
   * (SPEC.md § 19.7, once the handshake of a server that gives grants was read), then peers holding it (with that
   * grant), then its public mirrors, then the server. Whatever serves it, the file is checked by the size and SHA-256
   * of its document before anything is kept (§ 19.1); a source that fails is passed by, and the server is the last.
   *
   * When the grant names mirrors, the file is read as ranges of 64 MiB: each chunk is checked by the server's index
   * before it is kept, when the file has one, and what an interrupted call left in the sink is taken again. A source
   * that lies, refuses, stalls for ten seconds or slows down is left for the next one, then for the server, from the
   * last chunk checked: the only error is what the server itself answers. A file of 100 MB or more with an index is
   * read from the fastest of the first three when it is twice as fast as the first, measured with bytes it needs
   * anyway. What was learnt of the mirrors is kept in `mirrorMemory`, and each failure told to `onSourceFailure`.
   *
   * A mirror that asks to come back later (429, or 503 with Retry-After: Annex B.2) is passed by until then, and asked
   * again; the server is waited for when the client has an `onPace`, for `patience` seconds.
   *
   * A maintenance of the server (SPEC.md § 4.4) leaves the mirrors as they are; what only the server gives is waited for
   * as `onMaintenance` says. Without one, InMaintenance is thrown, and the next call goes on from what the sink holds.
   * The bytes that the server itself gives wait for this device's turn (§ 25) as `onQueue` says.
   */
  async downloadFile(
    file: LibraryFile,
    sink: DownloadSink,
    options: Omit<DownloadOptions, "sha256" | "size"> & SourceOptions = {},
  ): Promise<void> {
    await this.checkSystem(file, options);
    const route = await this.routeOf(file, options);
    const { passed } = route;
    try {
      while (route.unanswered && route.alone && this.waiting.holds("library") !== undefined) {
        await this.waitOver(file.sha256, file.file, this.inMaintenance());
        await route.renew(); // its mirrors spare a server that has just come back
      }
      if (file.size > 0 && route.sources().length > 0) {
        const from = await this.saveBy(route, await this.indexToRead(file), file, sink, options);
        if (from !== undefined) {
          options.onSource?.(from.kind, from.url, passed);
          return;
        }
      } else if (await this.#fromElsewhere(route, file, sink, options)) return;
    } finally {
      await route.close();
    }
    if (passed.length > 0) await sink.reset();
    const { peers: _p, mirrors: _m, named: _n, onSource: _o, system: _s, onSystem: _y, ...rest } = options;
    await this.download(file.file, sink, { ...rest, sha256: file.sha256, size: file.size });
    options.onSource?.("server", this.url(file.file), passed);
  }

  /** The whole file from a peer or a public mirror, one after another; false when none gave it. */
  async #fromElsewhere(
    route: Route,
    file: LibraryFile,
    sink: DownloadSink,
    options: Omit<DownloadOptions, "sha256" | "size"> & SourceOptions,
  ): Promise<boolean> {
    const progress = options.progress !== undefined ? { progress: options.progress } : {};
    const { passed, grant } = route;
    const from = async (kind: "peer" | "mirror", url: string, read: () => Promise<void>): Promise<boolean> => {
      try {
        await read();
      } catch (error) {
        if (!(error instanceof LanternError) || this.stopped(error)) throw error;
        passed.push({ url, error });
        const lied = error instanceof IntegrityError;
        this.onSourceFailure({ kind, url, lied, sha256: file.sha256, offset: 0, error });
        return false;
      }
      options.onSource?.(kind, url, passed);
      return true;
    };
    for (const peer of route.peers) {
      if (grant === undefined) {
        // No grant, or one that does not verify (IntegrityError): it goes to no peer; the server serves the file.
        passed.push({ url: this.v1(`/grants/sha256/${file.sha256}`), error: route.refusal });
        break;
      }
      const url = blobUrl(peer.url, file.sha256);
      const headers = { [GRANT_HEADER]: grant };
      const read = () => this.downloadElsewhere(url, sink, file, { kind: "peer", peer, headers, ...progress });
      if (await from("peer", url, read)) return true;
    }
    for (const url of options.mirrors ? usableMirrors(file) : []) {
      if (await from("mirror", url, () => this.downloadElsewhere(url, sink, file, { kind: "mirror", ...progress })))
        return true;
    }
    return false;
  }

  /**
   * Reads the file by `route` into `sink`: what was checked chunk by chunk stays there for the next call when the
   * server fails too, the rest is dropped. Gives the last origin that served; undefined, the sink empty, when the file
   * made is not its document's: the server's index does not agree with it, and the file is read whole (L-22.3-4).
   */
  protected async saveBy(
    route: Route,
    index: chunks.ChunkList | undefined,
    file: LibraryFile,
    sink: DownloadSink,
    options: Pick<DownloadOptions, "resume" | "progress">,
  ): Promise<Origin | undefined> {
    let reader = new FileReader(route, index, this.hash);
    const kept = options.resume === false ? 0 : await reader.resume(sink.held());
    if ((await sink.heldSize()) !== kept) {
      if (kept > 0 && sink.truncate !== undefined) await sink.truncate(kept);
      else {
        await sink.reset();
        reader = new FileReader(route, index, this.hash);
      }
    }
    try {
      for await (const piece of reader.read()) {
        if (piece === RESTART) await sink.reset();
        else {
          await sink.append(piece);
          options.progress?.(reader.done, file.size);
        }
      }
    } catch (e) {
      const wrong = e instanceof IntegrityError;
      if (wrong || (index === undefined && !(e instanceof InMaintenance || e instanceof Queued))) await sink.reset();
      if (wrong) return undefined;
      throw e;
    }
    await sink.commit();
    return reader.last ?? route.host.server;
  }

  /**
   * A file of the library a chunk at a time, for an installer that takes it as it comes (SPEC.md § 22.5): read where
   * downloadFile() reads it, each chunk held whole and checked by the server's index before it is given (L-22.5-1,
   * L-22.5-2); one that fails is taken from the next source (L-22.5-4).
   *
   * UnusableIndex, before anything else, for a file without an index: use downloadFile(). IntegrityError at the end when
   * the whole file is not its document's: undo what was installed, and make nothing final before the loop ended without
   * an error (L-22.5-3).
   */
  async *readChecked(file: LibraryFile, options: SourceOptions = {}): AsyncGenerator<Uint8Array, void, undefined> {
    await this.checkSystem(file, options);
    const index = this.hello?.features["deltas"] === 0 ? undefined : (await this._awaitedIndex(file))?.index;
    if (index === undefined) throw new chunks.UnusableIndex("the file has no chunk index to check it by as it comes");
    const route = await this.routeOf(file, options);
    try {
      const reader = new FileReader(route, index, this.hash);
      for await (const piece of reader.read()) if (piece !== RESTART) yield piece; // never restarted with an index
      const from = reader.last ?? route.host.server;
      options.onSource?.(from.kind, from.url, route.passed);
    } finally {
      await route.close();
    }
  }

  downloadApp(
    app: App,
    sink: DownloadSink,
    options: Omit<DownloadOptions, "sha256" | "size"> & SourceOptions = {},
  ): Promise<void> {
    return this.downloadFile(app, sink, options);
  }

  /** A homebrew package, checked against its sha256 (SPEC.md § 8.2). */
  downloadPackage(
    p: Package,
    sink: DownloadSink,
    options: Omit<DownloadOptions, "sha256" | "size"> & SourceOptions = {},
  ): Promise<void> {
    return this.downloadFile(p, sink, options);
  }
}
