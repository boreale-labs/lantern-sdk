/**
 * A file while its server is away (SPEC.md § 27.4 to § 27.6): the client against the peers of this library over TLS, and
 * against holders that steal, relay, lie, redirect or stop.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, beforeEach, describe, test } from "node:test";
import { utf8 } from "../../src/bytes.ts";
import type { ClientOptions } from "../../src/client/client.ts";
import type { WithoutServerOptions } from "../../src/client/client_offline.ts";
import { MemorySink } from "../../src/client/download.ts";
import { Nearby, type NearbyHost } from "../../src/client/nearby.ts";
import { MirrorMemory, READING, type Reading, TooSlow } from "../../src/client/route.ts";
import type { SendOptions, TransportRequest, TransportResponse } from "../../src/client/transport.ts";
import * as ed25519 from "../../src/ed25519.ts";
import { AccountFrozen, Conflict, Forbidden, ProblemError, TransportError, Unauthorized } from "../../src/errors.ts";
import type { App, QueuePlace } from "../../src/generated/models.ts";
import { FetchTransport } from "../../src/index.ts";
import { NodeLanternClient, NodeTransport } from "../../src/node/index.ts";
import * as offline from "../../src/offline.ts";
import { type Asked, Holder, type HolderOptions, KeptPermit, type OfflineSource } from "../../src/offline.ts";
import type { Peer } from "../../src/peers.ts";
import {
  type LanternApp,
  listen,
  type MemoryAccounts,
  type MemoryLibrary,
  OfflineLink,
  OfflineSettings,
  type PeerOptions,
  PeerServer,
  ServerRequest,
} from "../../src/server/index.ts";
import { DeviceKey } from "../../src/signatures.ts";
import { spkiSha256 } from "../../src/spki.ts";
import { demoAccounts, GRANT_SEED, makeLantern, UID } from "../demo.ts";
import { AGENT } from "../helpers.ts";
import { DemoLine } from "../line.ts";

/** What a transport says in place of the server: a status and a code; "unplugged": nobody answers. */
type Said = "online" | "unplugged" | readonly [number, string];
type Kept = Partial<Pick<KeptPermit, "mirrors" | "asked" | "peers">> & { exp?: number };
interface Certificate {
  key: Buffer;
  cert: Buffer;
  spki: string;
}

const DAY = 86400;
const time = (): number => Math.floor(Date.now() / 1000);
const sha = (data: Uint8Array): string => createHash("sha256").update(data).digest("hex");
const GRANT = await ed25519.fromSeed(GRANT_SEED);
const OTHER = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23";

/** The line to the server, which a test cuts; and what went over it. */
class Line {
  said: Said = "online";
  asked: string[] = [];
}

class Cut extends NodeTransport {
  readonly line: Line;

  constructor(line: Line) {
    super({ keepAlive: false });
    this.line = line;
  }

  override async send(request: TransportRequest, options: SendOptions): Promise<TransportResponse> {
    this.line.asked.push(request.url);
    const { said } = this.line;
    if (said === "online") return super.send(request, options);
    if (said === "unplugged") throw new TransportError("the server is unplugged");
    const [status, code] = said;
    return {
      status,
      headers: new Headers({ "Content-Type": "application/problem+json", Date: new Date().toUTCString() }),
      async *body() {
        yield utf8(JSON.stringify({ schema: 1, type: "about:blank", title: code, status, code }));
      },
      cancel: async () => undefined,
    };
  }
}

describe("a file while its server is away", () => {
  const folder = mkdtempSync(join(tmpdir(), "lantern-offline-"));
  const certificates = new Map<string, Certificate>();
  const settings = new OfflineSettings({ peers: true });
  const line = new Line();
  const who = new Map<string, { token: string; key: DeviceKey; id: string }>();
  const files = new Map<string, { path: string; size: number }>();
  const bodies = new Map<string, Uint8Array>();
  const stops: (() => Promise<void> | void)[] = [];
  let accounts: MemoryAccounts;
  let lantern: LanternApp;
  let served: Awaited<ReturnType<typeof listen>>;
  let app: App; // it has a chunk index
  let plain: App; // it has none
  let index: Uint8Array;
  let kept: KeptPermit;
  let ready = true;

  function certificate(name: string): Certificate {
    let made = certificates.get(name);
    if (made === undefined) {
      const [key, cert] = [join(folder, `${name}.key`), join(folder, `${name}.crt`)];
      execFileSync(
        "openssl",
        ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"].concat([
          ...["-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert],
        ]),
        { stdio: "ignore" },
      );
      made = { key: readFileSync(key), cert: readFileSync(cert), spki: spkiSha256(readFileSync(cert, "utf8")) };
      certificates.set(name, made);
    }
    return made;
  }

  const of = (device: string) => {
    const found = who.get(device);
    assert.ok(found !== undefined);
    return found;
  };

  async function pair(user: string, device: string): Promise<void> {
    const key = await DeviceKey.generate();
    const [token, made] = await accounts.issue(user, device, ["library"], { key: key.publicKey });
    who.set(device, { token, key, id: made.id });
  }

  /** A client of `device`, over the line that is cut unless `straight`. */
  function client(device = "salon", options: ClientOptions = {}, straight = false): NodeLanternClient {
    const { token, key } = of(device);
    const transport = straight ? new NodeTransport({ keepAlive: false }) : new Cut(line);
    const c = new NodeLanternClient(served.url, {
      userAgent: AGENT,
      token,
      key,
      transport,
      onSourceFailure: () => undefined,
      ...options,
    });
    stops.push(() => c.close());
    return c;
  }

  before(async () => {
    try {
      certificate("north");
    } catch {
      ready = false; // no openssl here: the tests that need a certificate skip
    }
    accounts = await demoAccounts();
    lantern = await makeLantern({ accounts, offlineSettings: settings }, { deltas: true });
    served = await listen(lantern);
    await accounts.createUser("lea", ["library"]);
    await pair("lea", "salon");
    await pair("noor", "attic");
    const lib = lantern.library as MemoryLibrary;
    const c = client("salon", {}, true);
    const apps: App[] = [];
    for await (const a of c.iterApps()) apps.push(a);
    app = apps.find((a) => a.chunks !== undefined && a.size > 100_000) as App;
    plain = apps.find((a) => a.chunks === undefined && a.size > 3000) as App;
    index = (await c.chunkIndexBytes(app)) as Uint8Array;
    kept = (await c.permit()) as KeptPermit;
    for (const a of [app, plain]) {
      const data = lib.file(a.file.split("/").at(-1) as string)?.data as Uint8Array;
      const path = join(folder, a.sha256);
      writeFileSync(path, data);
      files.set(a.sha256, { path, size: data.length });
      bodies.set(a.sha256, data);
    }
  });

  beforeEach(async () => {
    for (const stop of stops.splice(0)) await stop();
    line.said = "online";
    line.asked = [];
  });

  after(async () => {
    for (const stop of stops.splice(0)) await stop();
    await served?.close();
    rmSync(folder, { recursive: true, force: true });
  });

  const needs = (t: { skip: (m: string) => void }): boolean => {
    if (!ready) t.skip("openssl is not here to make a certificate");
    return ready;
  };

  /** What the server says to a holder, over a line of the holder's own. */
  const withdrawn = (): Promise<Asked> => client("attic", {}, true).askWithdrawn();

  interface HolderIn extends Partial<Pick<HolderOptions, "account" | "clock" | "ask">> {
    peer?: Partial<PeerOptions>;
  }

  /** A holder of this library, over TLS: what a permit says of it, and what it was asked. */
  async function holder(name = "north", more: HolderIn = {}) {
    const { key, cert, spki } = certificate(name);
    const { peer: options, ...rest } = more;
    const checks = new Holder({ uid: UID, key: GRANT.publicKey, ask: withdrawn, spki, ...rest });
    const peer = new PeerServer({
      files,
      keys: {},
      indexes: new Map([[app.sha256, index]]),
      rate: 1000,
      holder: checks,
      ...options,
    });
    const asked: ServerRequest[] = [];
    const handle = peer.handle.bind(peer);
    const gave = { times: 0 };
    peer.handle = async (request) => {
      asked.push(request);
      const answer = await handle(request);
      if (answer.response.status < 300) gave.times++;
      return answer;
    };
    const listening = await peer.listen({ tls: { key, cert } });
    stops.push(() => listening.close());
    const near: Peer = {
      address: "127.0.0.1",
      port: listening.port,
      base: "/lantern",
      tls: true,
      uid: peer.uid,
      name: "Attic",
      slots: 2,
      servers: [UID],
      url: listening.url,
    };
    return { peer, gave, asked, near, checks, source: { url: listening.url, spki } satisfies OfflineSource };
  }

  /** A holder that a test writes. */
  async function stranger(
    answer: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>,
    name = "liar",
  ): Promise<OfflineSource> {
    const { key, cert, spki } = certificate(name);
    const server = createServer({ key, cert }, (req, res) => void answer(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    stops.push(() => {
      server.closeAllConnections();
      server.close();
    });
    return { url: `https://127.0.0.1:${(server.address() as AddressInfo).port}/lantern`, spki };
  }

  /** The permit kept, with other mirrors, or past its end. */
  async function keeping(more: Kept, from = kept): Promise<KeptPermit> {
    const permit = await offline.readPermit(from.permit, UID, GRANT.publicKey);
    assert.ok(permit !== undefined);
    return new KeptPermit(from.permit, { ...permit, exp: more.exp ?? permit.exp }, from.key, from.files, {
      mirrors: from.mirrors,
      peers: from.peers,
      asked: from.asked,
      ...more,
    });
  }

  interface Get extends WithoutServerOptions {
    file?: App;
    client?: ClientOptions;
    reading?: Partial<Reading>;
    kept?: KeptPermit | undefined;
  }

  /** The file, on the permit kept with these mirrors. */
  async function get(mirrors: readonly OfflineSource[], more: Get = {}): Promise<Uint8Array> {
    const { file = app, client: options, reading, kept: own, ...rest } = more;
    const permit = "kept" in more ? own : await keeping({ mirrors });
    const c = client("salon", options);
    Object.assign((c as unknown as { reading: Reading }).reading, reading ?? {});
    const sink = new MemorySink();
    await c.downloadWithoutServer(file, sink, permit, rest);
    return sink.bytes();
  }

  const right = (got: Uint8Array, file = app): void => assert.equal(sha(got), file.sha256);
  const unplugged = { name: "TransportError", message: /unplugged/ };

  // What a client keeps.

  test("what is kept is read back whole (L-27.2-2)", async () => {
    const doc = JSON.parse(JSON.stringify(kept)) as Record<string, unknown>;
    assert.deepEqual((await KeptPermit.fromJSON(doc))?.toJSON(), kept.toJSON());
    assert.ok(kept.lists(app.sha256) && !kept.lists("0".repeat(64)));
    for (const changed of [
      { files: kept.files.slice(1) },
      { uid: "x" },
      { key: "x" },
      { permit: "a.b" },
      { schema: 2 },
      { files: null },
    ])
      assert.equal(await KeptPermit.fromJSON({ ...doc, ...changed }), undefined);
  });

  test("a permit is asked for once a day, and its list when it changed (§ 27.6)", async () => {
    const c = client();
    assert.equal(await c.permit(kept), kept);
    assert.ok(!line.asked.some((u) => u.includes("/v1/offline")));
    const yesterday = await keeping({ asked: kept.asked - DAY - 1 });
    const again = await c.permit(yesterday);
    assert.ok(again !== undefined && again.asked > yesterday.asked);
    assert.deepEqual(again.files, kept.files);
    assert.ok(!line.asked.some((u) => u.includes("/offline/files/"))); // the list has the same root
  });

  test("a server without permits, and one that says no (L-27.6-2)", async () => {
    assert.equal((await client().permit())?.root, kept.root);
    settings.on = false;
    try {
      assert.equal(await client().permit(), undefined);
    } finally {
      settings.on = true;
    }
    const answers: [Said, boolean][] = [
      [[401, "unauthorized"], true],
      [[403, "account_frozen"], true],
      [[503, "maintenance"], false],
    ];
    for (const [said, gone] of answers) {
      line.said = said;
      await assert.rejects(client().permit(), (e) => e instanceof ProblemError && offline.erases(e) === gone);
    }
    assert.ok(!offline.erases(new TransportError("x")));
  });

  test("a client without a device key has no permit (L-27.1-2)", async () => {
    const [token] = await accounts.issue("lea", "phone", ["library"], {});
    const c = new NodeLanternClient(served.url, { userAgent: AGENT, token });
    assert.equal(await c.permit(), undefined);
    await assert.rejects(c.downloadWithoutServer(app, new MemorySink(), kept), RangeError);
    await c.close();
  });

  // The server first, then the holders.

  test("the server is asked first (L-27.6-1, L-27.6-2)", async (t) => {
    if (!needs(t)) return;
    const { asked, source } = await holder();
    right(await get([source]));
    const answers = [
      [[404, "not_found"], ProblemError],
      [[401, "unauthorized"], Unauthorized],
      [[403, "account_frozen"], AccountFrozen],
    ] as const;
    for (const [said, error] of answers) {
      line.said = said;
      await assert.rejects(get([source]), error);
    }
    assert.equal(asked.length, 0);
  });

  for (const said of ["unplugged", [500, "internal"], [503, "unavailable"], [503, "maintenance"]] as Said[]) {
    test(`a mirror gives the file: ${String(said)} (L-27.6-1, L-27.6-3, L-27.6-4, L-27.6-8)`, async (t) => {
      if (!needs(t)) return;
      const { source } = await holder();
      line.said = said;
      for (const file of [app, plain]) right(await get([source], { file }), file);
    });
  }

  test("a chunk at a time, for an installer (L-27.6-4)", async (t) => {
    if (!needs(t)) return;
    const { source } = await holder();
    line.said = "unplugged";
    const c = client();
    const permit = await keeping({ mirrors: [source] });
    const hash = createHash("sha256");
    for await (const piece of c.readWithoutServer(app, permit)) hash.update(piece);
    assert.equal(hash.digest("hex"), app.sha256);
    await assert.rejects(c.readWithoutServer(plain, permit).next(), { name: "UnusableIndex" });
  });

  for (const then of ["online", "unplugged", [503, "maintenance"]] as Said[]) {
    test(`a server that has the file wait is not away: ${String(then)} (L-27.6-1, L-25.5-1)`, async (t) => {
      if (!needs(t)) return;
      const { source } = await holder();
      let looks = 0;
      const waiting: QueuePlace = { state: "waiting", position: 1, retry: 1 };
      class Full extends DemoLine {
        override async place(): Promise<QueuePlace | undefined> {
          return looks < 2 ? waiting : undefined;
        }

        override async look(): Promise<QueuePlace> {
          looks++;
          if (looks === 2) line.said = then;
          return looks < 2 ? waiting : { state: "turn" };
        }
      }
      const before = lantern.queue;
      (lantern as { queue: unknown }).queue = new Full();
      try {
        const told: QueuePlace[] = [];
        const onQueue = (place: QueuePlace): boolean => told.push(place) > 0;
        right(await get([source], { client: { onQueue, onMaintenance: () => true } }));
        assert.ok(told.length > 0 && looks === 2);
        if (then === "online") assert.match(line.asked.at(-1) as string, /\/files\//); // the server gave it
      } finally {
        (lantern as { queue: unknown }).queue = before;
      }
    });
  }

  test("without a holder, the server's own error is thrown (L-27.6-1)", async (t) => {
    if (!needs(t)) return;
    const { source, gave } = await holder("north", { peer: { files: new Map(), indexes: new Map() } });
    line.said = "unplugged";
    await assert.rejects(get([], { kept: undefined }), unplugged);
    await assert.rejects(get([], { kept: await keeping({ mirrors: [source], exp: time() - 1 }) }), unplugged);
    await assert.rejects(get([]), unplugged);
    await assert.rejects(get([source]), unplugged); // it holds nothing: 404
    assert.equal(gave.times, 0);
  });

  test("the server goes on once it is back, a minute later and no sooner (§ 27.6)", async (t) => {
    if (!needs(t)) return;
    const { source } = await holder();
    for (const [step, back] of [
      [61, true],
      [0.001, false],
    ] as const) {
      let now = 0;
      let done = 0;
      line.said = "unplugged";
      line.asked = [];
      const progress = (got: number): void => {
        done = got;
        now += step;
        line.said = "online";
      };
      const mirrorMemory = new MirrorMemory({ clock: () => now });
      const reading = { range: 16384, measure: 16384 };
      right(await get([source], { client: { mirrorMemory }, reading, progress }));
      assert.equal(done, app.size);
      assert.equal(
        line.asked.some((u) => u.endsWith(app.file)),
        back,
      );
    }
  });

  test("a drifted clock signs once more, with the holder's time (L-27.6-5)", async (t) => {
    if (!needs(t)) return;
    const { asked, source } = await holder("north", { clock: () => time() + 5000 });
    line.said = "unplugged";
    right(await get([source], { file: plain }), plain);
    assert.equal(asked.length, 2);
    asked.length = 0;
    right(await get([source]));
    assert.equal(asked.length, 3); // the index twice, then the file
  });

  // A console nearby.

  async function card(peer: PeerServer, spki: string, more: Partial<offline.CardPayload> = {}, seed = GRANT_SEED) {
    const { privateKey } = await ed25519.fromSeed(seed);
    const now = time();
    return offline.makeCard(privateKey, { exp: now + DAY, iat: now, peer: peer.uid, spki, uid: UID, ...more });
  }

  test("a console that its server vouches for (L-27.5-7, L-27.6-8)", async (t) => {
    if (!needs(t)) return;
    let own: string | undefined;
    const { peer, near, source } = await holder("attic", { peer: { card: () => own } });
    const c = client("attic", {}, true);
    own = await c.shareCard(peer.uid, source.spki);
    line.said = "unplugged";
    let questions = 0;
    const askPeer = (): "refuse" => {
      questions++;
      return "refuse";
    };
    right(await get([], { peers: [near], client: { askPeer } }));
    // What discovery announces is not what decides
    right(await get([], { peers: [{ ...near, spki: "0".repeat(64) }], client: { askPeer } }));
    assert.equal(questions, 0);
    // A server that lets no console give
    await assert.rejects(get([], { peers: [near], kept: await keeping({ peers: false }) }), unplugged);
    await assert.rejects(client("salon", {}, true).shareCard(peer.uid, source.spki), Conflict); // another's uid
    await c.dropCard();
  });

  test("two consoles without the file hide none that has it (L-19.5-2)", async (t) => {
    if (!needs(t)) return;
    const peers: Peer[] = [];
    for (const name of ["north", "south", "attic"]) {
      let own: string | undefined;
      const held = name === "attic" ? {} : { files: new Map(), indexes: new Map() };
      const { peer, near, source } = await holder(name, { peer: { card: () => own, ...held } });
      own = await card(peer, source.spki);
      peers.push(near);
    }
    line.said = "unplugged";
    const { chunks: _, ...whole } = app;
    right(await get([], { file: whole, peers }));
  });

  for (const wrong of ["none", "another peer", "another certificate", "ended", "another server", "forged"]) {
    test(`a console that nobody vouches for gets no permit: ${wrong} (L-27.5-7, L-27.5-8)`, async (t) => {
      if (!needs(t)) return;
      let own: string | undefined;
      const { peer, near, source, asked } = await holder("attic", { peer: { card: () => own } });
      const { spki } = source;
      if (wrong === "another peer") own = await card(peer, spki, { peer: OTHER });
      if (wrong === "another certificate") own = await card(peer, "77".repeat(32));
      if (wrong === "ended") own = await card(peer, spki, { exp: time() - 1 });
      if (wrong === "another server") own = await card(peer, spki, { uid: OTHER });
      if (wrong === "forged") own = await card(peer, spki, {}, new Uint8Array(32).fill(7));
      line.said = "unplugged";
      await assert.rejects(get([], { peers: [near] }), unplugged);
      assert.deepEqual(
        asked.map((r) => r.path),
        [`/lantern/v1/offline/cards/${UID}`],
      );
      assert.ok(asked.every((r) => !r.header("Lantern-Permit") && !r.header("Signature")));
    });
  }

  test("a console over plain HTTP is not even asked (L-27.5-7)", async (t) => {
    if (!needs(t)) return;
    const { near, asked } = await holder("attic");
    line.said = "unplugged";
    await assert.rejects(get([], { peers: [{ ...near, tls: false }] }), unplugged);
    assert.equal(asked.length, 0);
  });

  // A holder, and hostile requests.

  interface Theft {
    sha256?: string;
    lists?: string;
    key?: DeviceKey;
    created?: number;
    uri?: string;
    spki?: string | undefined;
  }

  /** Headers made for a holder, some of them taken from others. */
  function made({ url, spki }: OfflineSource, more: Theft = {}): Promise<Headers> {
    const { sha256 = app.sha256, lists = sha256, key = of("salon").key, created } = more;
    const uri = more.uri ?? `${url}/v1/blobs/sha256/${sha256}`;
    const presented = "spki" in more ? more.spki : spki;
    return kept.headers(key, lists, "GET", uri, presented, created !== undefined ? { created } : {});
  }

  async function ask({ url }: OfflineSource, headers: Headers, sha256 = app.sha256, method = "GET") {
    const transport = new NodeTransport({ verify: false, keepAlive: false });
    const r = await transport.send({ method, url: `${url}/v1/blobs/sha256/${sha256}`, headers }, { timeout: 10 });
    const parts: Uint8Array[] = [];
    for await (const part of r.body()) parts.push(part);
    return { status: r.status, headers: r.headers, body: Buffer.concat(parts) };
  }

  test("what is stolen, copied or changed opens nothing (L-27.4-1 to L-27.4-4, L-27.4-8, L-27.4-11)", async (t) => {
    if (!needs(t)) return;
    const { source, gave } = await holder();
    const good = await made(source);
    assert.equal((await ask(source, good)).status, 200);
    const other = kept.files.find((f) => !files.has(f)) as string;
    const [payload = "", signature = ""] = kept.permit.split(".");
    const now = time();
    const changed = async (name: string, value?: string): Promise<Headers> => {
      const headers = await made(source);
      if (value === undefined) headers.delete(name);
      else headers.set(name, value);
      return headers;
    };
    const none = "0".repeat(64);
    const tries: [string, Headers, string?][] = [
      ["replayed", good],
      ["copied, signed by another device", await made(source, { key: of("attic").key })],
      ["signed an hour ago", await made(source, { created: now - 3600 })],
      ["signed for later", await made(source, { created: now + 3600 })],
      ["another file's proof", await made(source, { lists: other })],
      ["a file that is not listed", await made(source, { sha256: none, lists: app.sha256 }), none],
      ["altered", await changed("Lantern-Permit", `${payload.slice(0, -1)}A.${signature}`)],
      ["unsigned", await changed("Signature")],
      ["a proof changed after", await changed("Lantern-Proof", "0;path=::")],
      ["another holder's", await made(source, { spki: none })],
      ["no holder named", await made(source, { spki: undefined })],
      ["another address", await made(source, { uri: `https://north.example.org/v1/blobs/sha256/${app.sha256}` })],
    ];
    const said = new Set<string>();
    for (const [what, headers, sha256] of tries) {
      const r = await ask(source, headers, sha256);
      assert.equal(r.status, 403, what);
      assert.equal(r.headers.get("WWW-Authenticate"), null, what);
      said.add(r.body.toString());
    }
    assert.equal(said.size, 1); // nothing says which check failed
    assert.equal((await ask(source, new Headers())).status, 403);
    const missing = await ask(source, await made(source, { sha256: other }), other);
    assert.equal(missing.status, 404); // once they all passed
    assert.ok([403, 405].includes((await ask(source, await made(source), app.sha256, "POST")).status));
    assert.equal(gave.times, 1);
  });

  test("a permit that ended, and one of another account (L-27.4-2, L-27.5-6)", async (t) => {
    if (!needs(t)) return;
    const ended = kept.exp + 10;
    // A holder's late clock is set right by what its server last said
    const late = await holder("late", {
      ask: async () => ({ ...(await withdrawn()), date: ended }),
      clock: () => 1000,
    });
    assert.equal((await ask(late.source, await made(late.source, { created: ended }))).status, 403);
    const own = await holder("own", { account: kept.account });
    assert.equal((await ask(own.source, await made(own.source))).status, 200);
    const others = await holder("others", { account: "a_another-account" });
    assert.equal((await ask(others.source, await made(others.source))).status, 403);
  });

  test("a revoked device is refused within a minute, and gets nothing nearby (L-27.4-5, L-27.4-6)", async (t) => {
    if (!needs(t)) return;
    await pair("lea", "lent");
    const lent = (await client("lent").permit()) as KeptPermit;
    let now = 0;
    const { key, cert, spki } = certificate("north");
    const checks = new Holder({ uid: UID, key: GRANT.publicKey, ask: withdrawn, spki, elapsed: () => now });
    const peer = new PeerServer({
      files,
      keys: {},
      indexes: new Map([[app.sha256, index]]),
      rate: 1000,
      holder: checks,
    });
    const listening = await peer.listen({ tls: { key, cert } });
    stops.push(() => listening.close());
    const permit = await keeping({ mirrors: [{ url: listening.url, spki }] }, lent);
    const read = async (): Promise<Uint8Array> => {
      const sink = new MemorySink();
      await client("lent").downloadWithoutServer(app, sink, permit);
      return sink.bytes();
    };
    line.said = "unplugged";
    right(await read());
    await accounts.revoke(of("lent").id);
    right(await read()); // asked less than a minute ago
    now = 61;
    await assert.rejects(read(), unplugged);
  });

  test("plain HTTP, on this device alone (L-27.4-9, L-27.4-11)", async () => {
    const hosts = ["north.example.org"];
    const answers = async (hosts: string[], remote: string, host: string, scheme: string, presented?: string) => {
      const checks = new Holder({ uid: UID, key: GRANT.publicKey, ask: withdrawn, hosts });
      const peer = new PeerServer({ files, keys: {}, holder: checks });
      const path = `/lantern/v1/blobs/sha256/${app.sha256}`;
      const signer = of("salon").key;
      const headers = await kept.headers(signer, app.sha256, "GET", `${scheme}://${host}${path}`, presented);
      headers.set("Host", host);
      const request = ServerRequest.fromTarget("GET", path, { headers, remote, scheme: "http" });
      return (await peer.handle(request)).response.status;
    };
    const local = "localhost:47116";
    const north = "north.example.org";
    const spki = "4a".repeat(32);
    assert.equal(await answers([], "127.0.0.1", local, "http"), 200);
    assert.equal(await answers([], "192.168.1.20", local, "http"), 403);
    // A proxy on this device holds the certificate of that name
    assert.equal(await answers([], "127.0.0.1", north, "https", spki), 403);
    assert.equal(await answers(hosts, "127.0.0.1", north, "https", spki), 200);
    assert.equal(await answers(hosts, "192.168.1.20", north, "https", spki), 403);
  });

  // Holders that lie.

  test("a holder whose certificate is not the one named (L-27.6-3)", async (t) => {
    if (!needs(t)) return;
    const wrong = await holder("impostor");
    const north = await holder();
    line.said = "unplugged";
    // Nor one that no CA vouches for
    right(await get([{ ...wrong.source, spki: "0".repeat(64) }, { url: wrong.source.url }, north.source]));
    assert.equal(wrong.asked.length, 0);
  });

  test("a mirror that a CA vouches for (L-27.6-3, L-27.6-8)", async (t) => {
    if (!needs(t)) return;
    const { source, asked } = await holder();
    const elsewhere: ClientOptions["elsewhere"] = (o) =>
      new NodeTransport({ ...o, keepAlive: false, ca: certificate("north").cert });
    line.said = "unplugged";
    right(await get([{ url: source.url }], { client: { elsewhere } }));
    assert.ok(asked.every((r) => r.header("Lantern-Holder") === source.spki));
  });

  test("a transport that shows no certificate signs what the server named (L-27.6-8)", async (t) => {
    if (!needs(t)) return;
    const { source, asked, near } = await holder();
    // As a browser: the CA store decides, and the page sees nothing of it
    class Blind extends FetchTransport {
      readonly #over = new NodeTransport({ keepAlive: false, ca: certificate("north").cert });
      override send(request: TransportRequest, options: SendOptions): Promise<TransportResponse> {
        return this.#over.send(request, options);
      }
    }
    const elsewhere = (): Blind => new Blind();
    line.said = "unplugged";
    right(await get([source], { client: { elsewhere } }));
    assert.ok(asked.length > 0 && asked.every((r) => r.header("Lantern-Holder") === source.spki));
    asked.length = 0;
    await assert.rejects(get([{ url: source.url }], { client: { elsewhere }, file: plain }), unplugged);
    assert.deepEqual(
      asked.map((r) => r.header("Lantern-Holder")),
      ["none"],
    ); // which this holder refuses: its server named its certificate
    asked.length = 0;
    await assert.rejects(get([], { client: { elsewhere }, peers: [near] }), unplugged);
    assert.equal(asked.length, 0);
  });

  function liar(how: string, seen: IncomingMessage[], other = "") {
    return (req: IncomingMessage, res: ServerResponse): void => {
      seen.push(req);
      const path = req.url ?? "";
      const body = path.includes("/blobs/") ? (bodies.get(path.split("/").at(-1) ?? "") ?? new Uint8Array()) : index;
      const range = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range ?? "");
      const [start, end] = range === null ? [0, body.length - 1] : [Number(range[1]), Number(range[2])];
      const part = body.slice(start, end + 1);
      const status = range === null ? 200 : 206;
      const headers = { "Content-Range": `bytes ${start}-${end}/${body.length}`, "Content-Length": part.length };
      if (how === "bytes") res.writeHead(status, headers).end(part.map((b) => b ^ 1));
      else if (how === "size")
        res.writeHead(status, { ...headers, "Content-Range": `bytes ${start}-${end}/${body.length + 1}` }).end(part);
      else if (how === "redirect") res.writeHead(302, { Location: other }).end();
      else if (how === "unauthorized") res.writeHead(401).end("{}");
      else if (how === "clock")
        res.writeHead(403, { Date: new Date(Date.now() + 9_999_000 * seen.length).toUTCString() }).end("{}");
      else {
        res.writeHead(status, headers);
        res.write(part.slice(0, part.length >> 1), () => res.destroy());
      }
    };
  }

  for (const how of ["bytes", "size", "redirect", "unauthorized", "stops", "clock"]) {
    for (const which of ["app", "plain"]) {
      const ids = "(L-27.6-3, L-27.6-4, L-27.6-5, L-27.6-7)";
      test(`a holder that lies is left for the next: ${how}, ${which} ${ids}`, async (t) => {
        if (!needs(t)) return;
        const seen: IncomingMessage[] = [];
        const north = await holder();
        const bad = await stranger(liar(how, seen, `${north.source.url}/v1/blobs/sha256/${app.sha256}`));
        const file = which === "app" ? app : plain;
        line.said = "unplugged";
        right(await get([bad, north.source], { file }), file);
        // What it is sent names nothing of the user, the device or the server
        const allowed = ["host", "user-agent", "accept", "accept-encoding", "connection", "range"];
        const names = new Set([...allowed, "signature", "signature-input", ...offline.NAMED]);
        assert.ok(seen.length > 0);
        for (const { headers } of seen)
          assert.deepEqual(
            Object.keys(headers).filter((h) => !names.has(h)),
            [],
          );
        if (how === "clock") assert.equal(seen.length, 2); // signed once more, never a third time for one question
        if (how === "redirect") await assert.rejects(get([bad], { file }), unplugged); // which is not followed
      });
    }
  }

  /** A holder that sends `what` a little at a time, never silent for long: "chunks", "blobs" or "cards". */
  function dripper(what: string, seen: string[], piece = 1) {
    return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
      const path = req.url ?? "";
      const kind = path.includes("/cards/") ? "cards" : path.includes("/chunks/") ? "chunks" : "blobs";
      seen.push(kind);
      const body =
        kind === "cards" ? utf8(`{${" ".repeat(999)}`) : kind === "chunks" ? index : (bodies.get(app.sha256) ?? index);
      const range = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range ?? "");
      const [start, end] = range === null ? [0, body.length - 1] : [Number(range[1]), Number(range[2])];
      res.writeHead(range === null ? 200 : 206, {
        "Content-Range": `bytes ${start}-${end}/${body.length}`,
        "Content-Length": end - start + 1,
      });
      const part = body.slice(start, end + 1);
      if (kind !== what) {
        res.end(part);
        return;
      }
      for (let i = 0; i < part.length && !res.destroyed; i += piece) {
        res.write(part.slice(i, i + piece));
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      res.end();
    };
  }

  const hurried = { silence: 0.5, slowest: 1 << 20 }; // only so that the tests are shorter

  for (const what of ["chunks", "blobs"]) {
    test(`a holder that drips is left for the next: ${what} (Annex B.19)`, async (t) => {
      if (!needs(t)) return;
      const seen: string[] = [];
      const bad = await stranger(dripper(what, seen));
      const { source } = await holder();
      line.said = "unplugged";
      right(await get([bad, source], { reading: hurried }));
      assert.ok(seen.includes(what));
    });
  }

  test("a console that drips its card (Annex B.19)", async (t) => {
    if (!needs(t)) return;
    const seen: string[] = [];
    const { url } = await stranger(dripper("cards", seen));
    const near = { address: "127.0.0.1", port: Number(new URL(url).port), base: "/lantern", tls: true, uid: OTHER };
    line.said = "unplugged";
    const peers: Peer[] = [{ ...near, name: "Drip", slots: 2, servers: [UID], url }];
    await assert.rejects(get([], { peers, reading: hurried }), unplugged);
    assert.deepEqual(seen, ["cards"]);
  });

  test("the only holder hardly gives anything (Annex B.19)", async (t) => {
    if (!needs(t)) return;
    const bad = await stranger(dripper("blobs", []));
    line.said = "unplugged";
    await assert.rejects(get([bad], { reading: hurried }), unplugged);
  });

  test("the only holder is slow: it does not keep the file from a server that is back (L-27.6-1)", async (t) => {
    if (!needs(t)) return;
    const bad = await stranger(dripper("blobs", [], 4000));
    line.said = "unplugged";
    const start = performance.now();
    const mirrorMemory = new MirrorMemory({ clock: () => ((performance.now() - start) / 1000) * 60 });
    const back = setTimeout(() => {
      line.said = "online";
    }, 800);
    try {
      right(await get([bad], { client: { mirrorMemory } }));
      assert.ok(line.asked.some((u) => u.endsWith(app.file)));
    } finally {
      clearTimeout(back);
    }
  });

  test("a slow holder alone is cut less and less often (L-27.6-1)", async () => {
    // So that a chunk ends between two tries of a server that stays away.
    let now = 0;
    const server = { kind: "server", url: served.url, grant: false } as const;
    const host = {
      file: app,
      reading: READING,
      memory: new MirrorMemory({ clock: () => now }),
      server,
      patience: 0,
      stopped: () => false,
    } as unknown as NearbyHost;
    const route = new Nearby(host, [{ base: "https://north.example.org/lantern" }]);
    const cuts: number[] = [];
    while (cuts.length < 4) {
      const o = route.current();
      if (o.kind === "server") {
        await route.failed(o, new TransportError("away"), 0);
        continue;
      }
      while (!route.leaves(o, 20_000, 0)) now++; // one request, for as long as it is not cut
      cuts.push(now);
      await route.failed(o, new TooSlow("slow", 20_000), 0);
    }
    assert.deepEqual(cuts, [60, 180, 420, 900]);
  });

  test("a holder that asks to wait for ever (Annex B.2)", async (t) => {
    if (!needs(t)) return;
    let seen = 0;
    const bad = await stranger((_, res) => {
      seen++;
      res.writeHead(429, { "Retry-After": "1000000000" }).end();
    });
    line.said = "unplugged";
    await assert.rejects(get([bad], { file: plain }), unplugged);
    assert.equal(seen, 1);
    const { source } = await holder();
    right(await get([bad, source], { file: plain }), plain);
  });

  test("a relayed request opens nothing elsewhere (L-27.4-11)", async (t) => {
    if (!needs(t)) return;
    // A mirror that a client asked passes the request on to another holder, with the Host it likes
    const seen: IncomingMessage[] = [];
    const greedy = await stranger(liar("unauthorized", seen));
    line.said = "unplugged";
    await assert.rejects(get([greedy], { file: plain }), unplugged);
    const north = await holder();
    const taken = new Headers();
    for (const [name, value] of Object.entries(seen[0]?.headers ?? {}))
      if (/^(lantern|signature|host)/.test(name)) taken.set(name, String(value));
    assert.equal((await ask(north.source, taken, plain.sha256)).status, 403);
    assert.equal(north.gave.times, 0);
  });

  // A console that shares.

  test("a console stops when its server refuses its card (L-27.5-9)", async () => {
    let now = 0;
    const c = client("attic", {}, true);
    const link = new OfflineLink(c, { peer: OTHER, spki: "4a".repeat(32), elapsed: () => now });
    const checks = new Holder({ uid: UID, key: GRANT.publicKey, ask: () => link.ask(), elapsed: () => now });
    assert.ok((await checks.follow()) && link.card !== undefined);
    settings.peers = false;
    try {
      now = 300;
      assert.ok(await checks.follow()); // the handshake is read every ten minutes
      now = 700;
      assert.ok(!(await checks.follow()) && link.card === undefined);
      await assert.rejects(c.shareCard(OTHER, "4a".repeat(32)), Forbidden);
    } finally {
      settings.peers = true;
    }
    now += 100;
    assert.ok((await checks.follow()) && link.card !== undefined);
    await c.dropCard();
  });

  test("what a holder asks never throws (L-27.4-6)", async () => {
    const c = client("attic");
    assert.equal((await c.askWithdrawn()).status, 200);
    line.said = "unplugged";
    assert.deepEqual(await c.askWithdrawn(), {});
    assert.deepEqual(await client("attic").askWithdrawn(), {});
    line.said = [503, "unavailable"];
    const said = await c.askWithdrawn();
    assert.ok(said.status === 503 && said.date !== undefined && said.doc === undefined);
  });

  test("a card that is not for this console is refused (L-27.5-8)", async () => {
    const c = client("attic", {}, true);
    await assert.rejects(c.shareCard("x", "4a".repeat(32)), RangeError);
    await assert.rejects(c.shareCard(OTHER, "x"), RangeError);
  });
});
