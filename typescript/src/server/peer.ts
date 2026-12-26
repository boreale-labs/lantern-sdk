/**
 * A peer (SPEC.md § 19.4): a paired console's sharing, the files it holds
 * served to the other devices of its network, by their SHA-256, to the holders
 * of a grant of its server. Off until its user turns it on.
 *
 *     const peer = new PeerServer({ files, keys: { [hello.uid]: grantKey } });
 *     const { url } = await peer.listen({ host: "192.168.1.20" });
 *
 * One route, `GET <base>/v1/blobs/sha256/<hex>` with `Lantern-Grant`, served as
 * § 6.6 says (ranges, a strong ETag, Repr-Digest), and HEAD alike:
 *
 * - a grant that does not verify by the `peers.key` of the server it names,
 *   names another file, or expired: 403 (L-19.4-1);
 * - a file it does not hold whole, checked: 404 (L-19.4-2);
 * - an address outside its own networks: 403 (L-19.4-3);
 * - an address of a link between two devices (169.254.0.0/16, § 19.8): 403 unless its user opened one (`links`),
 *   and over plain HTTP always (L-19.8-1, L-19.8-3);
 * - beyond `slots` downloads at once, or a few requests a second per
 *   address: 429 with Retry-After (L-19.4-4);
 * - errors as problem+json, never WWW-Authenticate: a peer takes no token (L-19.4-5).
 *
 * With a `holder` it also takes the permits that its server signed in advance (§ 27.4), and so gives its files while
 * that server is away: over HTTPS (loopback apart, for tests), once the user agreed to it (L-27.5-5). It then serves
 * the chunk `indexes` of its files, on a permit or on the file's grant, and a console's `card`, its server's word for
 * its certificate:
 *
 *     const link = new OfflineLink(client, { peer: uid, spki });
 *     const holder = new Holder({ uid: hello.uid, key: grantKey, ask: () => link.ask(), account, spki });
 *     const peer = new PeerServer({ files, keys, uid, holder, card: () => link.card });
 *
 * `peerFiles()` reads, as a client, which of a folder's files are its
 * server's apps and packages; `PeerServer.discovery()` answers the datagrams
 * that ask for peers (§ 19.5).
 */

import { randomUUID } from "node:crypto";
import * as dgram from "node:dgram";
import { readdir, stat } from "node:fs/promises";
import * as http from "node:http";
import * as https from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { isObject, LanternError, SCHEMA } from "../base.ts";
import { fromUtf8, utf8 } from "../bytes.ts";
import type { LanternClient } from "../client/client.ts";
import { PEER_SERVICE } from "../dnssd.ts";
import { ProblemError } from "../errors.ts";
import { packagesOf } from "../homebrew.ts";
import { isLoopback } from "../http.ts";
import { DATAGRAM, NAME, printable } from "../limits.ts";
import { type Asked, awakeAndAsleep, type Holder, PERMIT_HEADER } from "../offline.ts";
import { GRANT_HEADER, grantKey, isLinkAddress, plainHttpToPeer, verifyGrant } from "../peers.ts";
import { NonceCacheFull } from "../signatures.ts";
import { short, spkiSha256 } from "../spki.ts";
import { trimTrailingSlashes } from "../text.ts";
import { sendFile } from "./adapters.ts";
import { isLocalAddress } from "./discovery.ts";
import { DnssdAdvertiser, type DnssdOptions } from "./dnssd.ts";
import { FileRef, fileResponse } from "./files.ts";
import { checkUid, HttpProblem, isStream, problemResponse, ServerRequest, type ServerResponse } from "./http.ts";
import { Limiter, slowDown } from "./pairing.ts";

export interface PeerOptions {
  /** The files it holds and checked, by SHA-256: each one's path and size. */
  files: ReadonlyMap<string, { path: string; size: number }>;
  /** The grant keys of the servers it paired with: {uid: their `peers.key`, 32 bytes or base64}. */
  keys: Readonly<Record<string, Uint8Array | string>>;
  /**
   * Serve as a mirror its server names in its grants (SPEC.md § 19.7) instead of a peer of the LAN: any network is
   * answered, still to the holder of a grant alone, with up to 256 slots (8), and nothing is found by discovery. Reached
   * from the Internet, it speaks HTTPS: listen() keeps plain HTTP to a private network.
   */
  mirror?: boolean;
  /**
   * Its user opened or joined a link between two devices (SPEC.md § 19.8), whose addresses (169.254.0.0/16) are
   * then among its networks, over HTTPS alone (L-19.8-1). Off unless the app says so (L-19.8-3): a peer answers no
   * such address by itself, and never one over plain HTTP; listen() then needs `tls`.
   */
  links?: boolean;
  /** Downloads at once, 1 to 8 (2). */
  slots?: number;
  /** Its base path (`/lantern`). */
  base?: string;
  /** What its discovery reply calls it. */
  name?: string;
  /** Its own uid (a new one by default). */
  uid?: string;
  /** Requests per address per second (10). */
  rate?: number;
  /** Its clock, Unix seconds (a grant's exp is read by it). */
  clock?: () => number;
  /** It takes permits too (SPEC.md § 27.4), which this Holder checks: ask the user first (L-27.5-5). */
  holder?: Holder;
  /** The card that its server gave this console (§ 27.5); undefined without one. */
  card?: () => string | undefined;
  /** The chunk index of files, by the files' SHA-256 (§ 27.4). */
  indexes?: ReadonlyMap<string, Uint8Array>;
}

/** What a mirror may serve at once. */
const MIRROR_SLOTS = 256;
const ROUTE = /^\/v1\/(blobs|chunks)\/sha256\/([0-9a-f]{64})$/;
const CARD_ROUTE = /^\/v1\/offline\/cards\/([0-9a-f-]{36})$/;
/** Seconds between two questions for a console's card, or half of what it is good for when that is less (§ 27.5). */
const CARD_EVERY = 86400;
/** Seconds between two readings of whether consoles may still give files. */
const HANDSHAKE_EVERY = 600;

/** The fingerprint of the certificate a peer serves: `cert` is the PEM (text or bytes) or the DER, or a list whose first is the leaf's. */
function certificateSpki(cert: https.ServerOptions["cert"]): string {
  const first = Array.isArray(cert) ? cert[0] : cert;
  if (first === undefined)
    throw new RangeError(
      "a peer that speaks HTTPS gives its certificate (tls.cert, PEM or DER) and its key: a pfx alone does not tell the fingerprint it must announce (SPEC.md § 19.5)",
    );
  if (typeof first === "string") return spkiSha256(first);
  const bytes = new Uint8Array(first.buffer, first.byteOffset, first.byteLength);
  return spkiSha256(bytes[0] === 0x30 ? bytes : fromUtf8(bytes));
}

/** A peer: answers its route over node:http (listen()), and discovery datagrams that ask for peers. */
export class PeerServer {
  readonly files: ReadonlyMap<string, { path: string; size: number }>;
  readonly keys: Readonly<Record<string, Uint8Array | string>>;
  readonly slots: number;
  /** Whether it is a mirror its server names, not a peer of the LAN. */
  readonly mirror: boolean;
  /** Whether its user opened or joined a link between two devices, which it then answers over HTTPS (SPEC.md § 19.8). */
  readonly links: boolean;
  readonly base: string;
  readonly name: string;
  readonly uid: string;
  readonly clock: () => number;
  readonly holder: Holder | undefined;
  readonly indexes: ReadonlyMap<string, Uint8Array>;
  readonly #card: () => string | undefined;
  readonly #limiter: Limiter;
  #active = 0;
  #port = 0;
  #tls = false;
  #spki: string | undefined;

  constructor(options: PeerOptions) {
    this.mirror = options.mirror ?? false;
    this.links = options.links ?? false;
    const slots = options.slots ?? (this.mirror ? 8 : 2);
    if (!Number.isInteger(slots) || slots < 1 || slots > (this.mirror ? MIRROR_SLOTS : 8))
      throw new RangeError(`slots is 1 to 8 (SPEC.md § 19.4), to ${MIRROR_SLOTS} for a mirror`);
    this.files = options.files;
    this.keys = options.keys;
    this.slots = slots;
    this.base = trimTrailingSlashes(options.base ?? "/lantern");
    this.name = printable(options.name ?? "Lantern peer", NAME);
    this.uid = options.uid === undefined ? randomUUID() : checkUid(options.uid);
    this.clock = options.clock ?? (() => Date.now() / 1000);
    this.holder = options.holder;
    this.indexes = options.indexes ?? new Map();
    this.#card = options.card ?? (() => undefined);
    this.#limiter = new Limiter(options.rate ?? 10, 1);
  }

  /** The fingerprint of the certificate it serves, once it listens over HTTPS (SPEC.md § 19.5, L-19.5-3); undefined over plain HTTP. */
  get spki(): string | undefined {
    return this.#spki;
  }

  /** The short form of `spki`, to show where its user turns sharing on (L-19.6-8). */
  get shortSpki(): string | undefined {
    return this.#spki === undefined ? undefined : short(this.#spki);
  }

  #problem(
    request: ServerRequest,
    status: number,
    code: string,
    detail: string,
    headers: Record<string, string> = {},
  ): ServerResponse {
    const response = problemResponse(request, new HttpProblem(status, code, detail, { headers }));
    response.headers.set("Cache-Control", "no-store");
    response.headers.delete("Vary");
    return response;
  }

  /** The answer to a request; `release()` once its body is sent (a slot is held while it is). */
  async handle(request: ServerRequest): Promise<{ response: ServerResponse; release: () => void }> {
    const answer = await this.#answer(request);
    // The time that this holder goes by, which a client whose clock is wrong signs again with (L-27.4-3)
    if (this.holder !== undefined)
      answer.response.headers.set("Date", new Date(this.holder.now() * 1000).toUTCString());
    return answer;
  }

  /** A document of a peer, which nothing keeps. */
  #document(body: Uint8Array): ServerResponse {
    const headers = new Headers({
      "Content-Type": "application/json",
      "Content-Length": String(body.length),
      "Cache-Control": "no-store",
    });
    return { status: 200, headers, body };
  }

  /** Lets a request on a permit through (SPEC.md § 27.4), or refuses it without a word of why (L-27.4-8). */
  async #permitted(holder: Holder, request: ServerRequest, sha: string): Promise<ServerResponse | undefined> {
    const tls = request.scheme === "https";
    const host = request.header("Host")?.trim() ?? "";
    // The address it came from, and not the Host it names, says whether it stayed on this device (L-27.4-9)
    let allowed = tls || isLoopback(request.remote.replace(/^::ffff:/i, ""));
    try {
      // A mirror's proxy, on this device, which holds the certificate for that name (L-27.4-11)
      const proxied = !tls && holder.hosts.has(host.toLowerCase());
      const uri = allowed ? request.targetUri(proxied ? "https" : request.scheme) : "";
      allowed &&= (await holder.whyNot(request.method, uri, request.headers, sha)) === undefined;
    } catch (e) {
      if (e instanceof NonceCacheFull)
        return this.#problem(request, 429, "slow_down", "Too many requests on this permit.", { "Retry-After": "60" });
      if (!(e instanceof TypeError)) throw e;
      allowed = false; // no address this peer can read
    }
    if (allowed) return undefined;
    const detail =
      "A permit of this holder's server that lists this file, with its proof, signed by its device for this holder " +
      "(SPEC.md § 27.4).";
    return this.#problem(request, 403, "forbidden", detail);
  }

  /**
   * An address of this device's networks; one of a link between two devices only when its user opened one (`links`),
   * and over HTTPS alone (SPEC.md § 19.4, L-19.8-1, L-19.8-3).
   */
  #near(address: string, tls: boolean): boolean {
    return isLocalAddress(address) && (!isLinkAddress(address) || (this.links && tls));
  }

  async #answer(request: ServerRequest): Promise<{ response: ServerResponse; release: () => void }> {
    const none = (): void => undefined;
    const tls = request.scheme === "https";
    if (!this.mirror && !this.#near(request.remote, tls)) {
      const detail =
        isLinkAddress(request.remote) && !tls // L-19.8-1
          ? "A peer speaks HTTPS on a link between two devices."
          : "A peer answers its own networks only.";
      return { response: this.#problem(request, 403, "forbidden", detail), release: none };
    }
    const wait = this.#limiter.hit(request.remote);
    if (wait > 0) {
      const slow = slowDown(wait, "Too many requests from this address.");
      return { response: this.#problem(request, 429, "slow_down", slow.detail ?? "", slow.headers), release: none };
    }
    const path = request.path.startsWith(`${this.base}/`) ? request.path.slice(this.base.length) : "";
    const named = CARD_ROUTE.exec(path);
    const m = ROUTE.exec(path);
    if (m === null && named === null)
      return {
        response: this.#problem(request, 404, "not_found", "A peer serves <base>/v1/blobs/sha256/<hex> alone."),
        release: none,
      };
    if (request.method !== "GET" && request.method !== "HEAD") {
      const response = this.#problem(request, 405, "bad_request", "GET or HEAD.", { Allow: "GET, HEAD" });
      return { response, release: none };
    }
    if (m === null) {
      // To whoever asks: it names nobody (SPEC.md § 27.5)
      const card = this.holder !== undefined && this.holder.uid === named?.[1] ? this.#card() : undefined;
      const response =
        card === undefined
          ? this.#problem(request, 404, "not_found", "This peer has no card of that server.")
          : this.#document(utf8(JSON.stringify({ schema: SCHEMA, card })));
      return { response, release: none };
    }
    const sha = m[2] as string;
    let size: number | undefined;
    if (this.holder !== undefined && request.header(PERMIT_HEADER) && !request.header(GRANT_HEADER)) {
      const refused = await this.#permitted(this.holder, request, sha);
      if (refused !== undefined) return { response: refused, release: none };
    } else {
      const grant = await verifyGrant(request.header(GRANT_HEADER) ?? "", this.keys, this.clock());
      if (grant === undefined || grant.sha256 !== sha) {
        const detail = "A grant of a server this peer paired with, for this file, not expired (SPEC.md § 19.4).";
        return { response: this.#problem(request, 403, "forbidden", detail), release: none };
      }
      size = grant.size;
    }
    const index = m[1] === "chunks" ? this.indexes.get(sha) : undefined;
    if (m[1] === "chunks" && index === undefined)
      return {
        response: this.#problem(request, 404, "not_found", "This peer has no chunk index of that file."),
        release: none,
      };
    const held = this.files.get(sha);
    if (index === undefined && (held === undefined || held.size !== (size ?? held.size)))
      return {
        response: this.#problem(request, 404, "not_found", "This peer does not hold that file."),
        release: none,
      };
    if (this.#active >= this.slots) {
      const detail = `${this.slots} downloads at once at most.`;
      return { response: this.#problem(request, 429, "slow_down", detail, { "Retry-After": "5" }), release: none };
    }
    this.#active++;
    let released = false;
    const release = (): void => {
      if (!released) this.#active--;
      released = true;
    };
    if (index !== undefined || held === undefined) return { response: this.#document(index ?? utf8("")), release };
    try {
      const response = fileResponse(request, new FileRef({ path: held.path, size: held.size, sha256: sha }));
      response.headers.set("Cache-Control", "no-store");
      response.headers.delete("Vary");
      return { response, release };
    } catch (e) {
      release();
      if (e instanceof HttpProblem)
        return { response: this.#problem(request, e.status, e.code, e.detail ?? "", e.headers), release: none };
      throw e;
    }
  }

  /** A node:http handler. */
  handler(): (req: http.IncomingMessage, res: http.ServerResponse) => void {
    return (req, res) => {
      req.resume();
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (v === undefined) continue;
        for (const one of Array.isArray(v) ? v : [v]) headers.append(k, one);
      }
      const request = ServerRequest.fromTarget(req.method ?? "GET", req.url ?? "/", {
        headers,
        scheme: (req.socket as { encrypted?: boolean }).encrypted === true ? "https" : "http",
        remote: req.socket.remoteAddress ?? "",
      });
      this.handle(request).then(
        ({ response, release }) => {
          res.statusCode = response.status;
          response.headers.forEach((value, key) => {
            res.setHeader(key, value);
          });
          const body = response.body;
          // A response closed before this point never says "close" again: its slot is given back now.
          const whenDone = (): void => (res.destroyed ? release() : void res.once("close", release));
          if (body instanceof Uint8Array) {
            whenDone();
            res.end(body.length > 0 && request.method !== "HEAD" ? body : undefined);
          } else if (isStream(body)) {
            whenDone();
            res.destroy();
          } else sendFile(res, body, release);
        },
        () => res.destroy(),
      );
    };
  }

  /**
   * Serves over plain HTTP, on a loopback or private address, or every
   * address of the device, answering its own networks alone (a grant goes
   * nowhere else in clear, L-19.4-6); resolves with its URL and a close().
   * With `tls` (a key and a certificate), it speaks HTTPS instead, on any
   * address of the device, never below TLS 1.2 (L-2-10), and its discovery
   * reply says `tls: true` and gives the `spki` of its certificate (§ 19.5, L-19.5-3).
   * A peer whose user opened a link between two devices (`links`), or one at
   * such a link's address, speaks HTTPS alone: RangeError without `tls` (L-19.8-1).
   */
  async listen(
    options: { host?: string; port?: number; tls?: https.ServerOptions } = {},
  ): Promise<{ url: string; port: number; close(): Promise<void> }> {
    const host = options.host ?? "127.0.0.1";
    if (options.tls === undefined && (this.links || isLinkAddress(host)))
      throw new RangeError(`${host}: HTTPS only on a link between two devices (169.254.0.0/16): give tls`);
    // Every address of the device ("0.0.0.0", "::") is allowed: a request from outside its networks is refused (403).
    if (options.tls === undefined && !plainHttpToPeer(host) && host !== "0.0.0.0" && host !== "::")
      throw new RangeError(`${host}: a peer speaks plain HTTP on a private network only`);
    const spki = options.tls === undefined ? undefined : certificateSpki(options.tls.cert); // before any socket is bound
    if (this.holder !== undefined && this.holder.spki !== spki)
      throw new RangeError("a holder checks that a request is for the certificate served here: give it its spki");
    const server =
      options.tls === undefined
        ? http.createServer(this.handler())
        : https.createServer({ ...options.tls, minVersion: "TLSv1.2" }, this.handler());
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(options.port ?? 0, host, () => resolve());
    });
    const address = server.address() as AddressInfo;
    this.#port = address.port;
    this.#tls = options.tls !== undefined;
    this.#spki = spki;
    const shown = address.family === "IPv6" ? `[${address.address}]` : address.address;
    return {
      url: `${this.#tls ? "https" : "http"}://${shown}:${address.port}${this.base}`,
      port: address.port,
      close: () =>
        new Promise<void>((resolve) => {
          server.close(() => resolve());
          server.closeAllConnections();
        }),
    };
  }

  /**
   * Advertises the peer as `_lantern-peer._tcp` (SPEC.md § 19.5), with the TXT
   * keys `uid`, `servers`, `path`, `v` and `tls` (and `spki` over HTTPS), at the addresses of the device on
   * local networks, IPv4 and IPv6 (or `addresses`); the `port` of `listen()`
   * unless one is given. An advertisement says no `slots`.
   */
  advertiseDnssd(
    options: Omit<DnssdOptions, "service" | "name" | "port" | "txt"> & { port?: number } = {},
  ): Promise<DnssdAdvertiser> {
    if (this.mirror) throw new RangeError("a mirror is named by its server, not found on the network");
    const { port, ...rest } = options;
    const served = port ?? this.#port;
    if (served === 0) throw new RangeError("advertiseDnssd() needs a port: listen() first, or give one");
    return DnssdAdvertiser.start({
      ...rest,
      service: PEER_SERVICE,
      name: this.name,
      port: served,
      txt: {
        uid: this.uid,
        servers: Object.keys(this.keys).sort().join(","),
        path: this.base,
        v: "1",
        tls: this.#tls ? "1" : "0",
        ...(this.#spki !== undefined ? { spki: this.#spki } : {}),
      },
    });
  }

  /** Its reply to a discovery datagram (§ 19.5): only to one that asks for peers, from its own networks. */
  reply(data: Uint8Array, address: string): Uint8Array | undefined {
    if (this.mirror || data.length > DATAGRAM || !this.#near(address, this.#tls)) return undefined; // a mirror is named, not found
    let doc: unknown;
    try {
      doc = JSON.parse(fromUtf8(data));
    } catch {
      return undefined;
    }
    if (!isObject(doc) || doc["schema"] !== 1 || doc["lantern"] !== "discover" || doc["peers"] !== true)
      return undefined;
    return utf8(
      JSON.stringify({
        schema: 1,
        lantern: "peer",
        uid: this.uid,
        name: this.name,
        port: this.#port,
        base: this.base,
        tls: this.#tls,
        slots: this.slots,
        servers: Object.keys(this.keys).sort().slice(0, 16),
        ...(this.#spki !== undefined ? { spki: this.#spki } : {}),
      }),
    );
  }

  /** Answers discovery datagrams that ask for peers on UDP `port` (47115), a few a second per address. */
  async discovery(port = 47115, host = "0.0.0.0"): Promise<{ close(): void; port: number }> {
    const socket = dgram.createSocket({ type: "udp4", reuseAddr: true });
    const limiter = new Limiter(5, 1);
    socket.on("message", (data, remote) => {
      const out = this.reply(new Uint8Array(data), remote.address);
      if (out !== undefined && limiter.hit(remote.address) === 0) socket.send(out, remote.port, remote.address);
    });
    await new Promise<void>((resolve, reject) => {
      socket.once("error", reject);
      socket.bind(port, host, () => resolve());
    });
    return { close: () => socket.close(), port: socket.address().port };
  }
}

/**
 * What a holder keeps asking its server, through `client` (SPEC.md § 27): `ask()` is what a `Holder` calls, `card` what
 * a PeerServer gives. With a `peer`, its uid, and its `spki`, it is a console, whose card is asked for once a day, and
 * which reads in the handshake every 10 minutes whether consoles may still give; without a card it serves nobody on a
 * permit (L-27.5-9).
 */
export class OfflineLink {
  readonly #client: LanternClient;
  readonly #console: { peer: string; spki: string } | undefined;
  readonly #elapsed: () => number;
  #card: string | undefined;
  #due = Number.NEGATIVE_INFINITY;
  #read = Number.NEGATIVE_INFINITY;

  /** `card`: the one kept through a restart. */
  constructor(
    client: LanternClient,
    options: { peer?: string; spki?: string; card?: string | undefined; elapsed?: () => number } = {},
  ) {
    const { peer, spki } = options;
    this.#client = client;
    this.#console = peer !== undefined && spki !== undefined ? { peer, spki } : undefined;
    this.#card = options.card;
    this.#elapsed = options.elapsed ?? awakeAndAsleep();
  }

  get card(): string | undefined {
    return this.#card;
  }

  async ask(): Promise<Asked> {
    if (this.#console !== undefined && this.#elapsed() >= Math.min(this.#due, this.#read)) {
      try {
        const { offline } = await this.#client.handshake();
        if (offline?.peers !== true) {
          this.#card = undefined;
          this.#due = Number.NEGATIVE_INFINITY;
          return { status: 403 };
        }
        this.#read = this.#elapsed() + HANDSHAKE_EVERY;
        if (this.#elapsed() >= this.#due) {
          this.#card = await this.#client.shareCard(this.#console.peer, this.#console.spki);
          this.#due = this.#elapsed() + Math.min(CARD_EVERY, offline.lifetime / 2);
        }
      } catch (e) {
        if (!(e instanceof LanternError)) throw e;
        if (!(e instanceof ProblemError) || e.status >= 500 || e.status === 408 || e.status === 429) return {}; // away
        this.#card = undefined; // its owner, or its server, no longer wants it
        return { status: e.status };
      }
    }
    return this.#client.askWithdrawn();
  }
}

/**
 * Which files of `folder` a peer may share for a server: those whose SHA-256
 * and size are an app's or a homebrew package's of that server, read as a
 * client (with the device's token and key when it is private); and the
 * server's uid and grant key, for `PeerServer`'s `keys`.
 */
export async function peerFiles(
  client: LanternClient,
  folder: string,
  sha256File: (path: string) => Promise<string>,
): Promise<{ uid: string; key: Uint8Array; files: Map<string, { path: string; size: number }> }> {
  const hello = await client.handshake();
  const key = grantKey(hello.peers);
  if (key === undefined) throw new RangeError("the server gives no peers.key: it gives no grants (SPEC.md § 19.3)");
  const wanted = new Set<string>();
  if (await client.offers("library"))
    for await (const a of client.iterApps({ pageSize: 500 })) wanted.add(`${a.sha256}/${a.size}`);
  if (await client.offers("homebrew")) {
    for await (const e of client.iterHomebrew({ pageSize: 500 })) {
      for (const p of packagesOf(e)) wanted.add(`${p.sha256}/${p.size}`);
    }
  }
  const files = new Map<string, { path: string; size: number }>();
  const walk = async (dir: string): Promise<void> => {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      if (entry.name.startsWith(".")) continue;
      const path = join(dir, entry.name);
      if (entry.isDirectory()) await walk(path);
      else if (entry.isFile()) {
        const size = (await stat(path)).size;
        const sha = await sha256File(path);
        if (wanted.has(`${sha}/${size}`)) files.set(sha, { path, size });
      }
    }
  };
  await walk(folder);
  return { uid: hello.uid, key, files };
}
