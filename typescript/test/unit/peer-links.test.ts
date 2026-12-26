/**
 * A link between two devices (SPEC.md § 19.8): its addresses, 169.254.0.0/16, are among a device's networks over HTTPS
 * alone, and only while the app says that its user opened one. The specification's vectors, then as many refusals as
 * acceptances, on the client and on the peer.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { fromUtf8, utf8 } from "../../src/bytes.ts";
import type { PeerQuestion } from "../../src/client/client_common.ts";
import { MemorySink } from "../../src/client/download.ts";
import { holdersOf } from "../../src/client/nearby.ts";
import type { Transport, TransportRequest } from "../../src/client/transport.ts";
import { PeerRefused, TransportError } from "../../src/errors.ts";
import { NodeLanternClient } from "../../src/node/index.ts";
import type { KeptPermit } from "../../src/offline.ts";
import {
  isLinkAddress,
  mirrorAllowed,
  nearPeer,
  type Peer,
  type PeerAddress,
  type PeerChoice,
  peerAddress,
  peerOnLan,
  peerOverLink,
  peersToAsk,
  plainHttpToPeer,
} from "../../src/peers.ts";
import { MemoryPeerPins } from "../../src/pinning.ts";
import { type LanternApp, listen, type MemoryLibrary, PeerServer, ServerRequest } from "../../src/server/index.ts";
import { DeviceKey } from "../../src/signatures.ts";
import { DEMO_SEED, DEMO_TOKEN, makeLantern } from "../demo.ts";
import { AGENT, vectors } from "../helpers.ts";

interface Case {
  name: string;
  address: string;
  kind: PeerAddress | null;
  plain_http: boolean;
  over_plain_http: "refuse" | "states";
  over_https: "refuse" | "states";
}

const A = "ab".repeat(32);
const OTHER = "cd".repeat(32);
const [LINK, HOME, FAR] = ["169.254.12.34", "192.168.1.20", "192.0.2.10"] as const;
const SERVER = "5a1f0c1e-7b1d-4c58-9d55-1f6a3c0e9b21";

function found(address: string, more: Partial<Peer> = {}): Peer {
  const tls = more.tls ?? true;
  return {
    address,
    port: 47116,
    base: "/l",
    tls,
    uid: "p1",
    name: "Noor's console",
    slots: 1,
    servers: [SERVER],
    spki: tls ? A : undefined,
    url: `${tls ? "https" : "http"}://${address}:47116/l`,
    ...more,
  };
}

describe("the addresses of a peer (vectors/peer-links.json)", () => {
  const doc = vectors<{ cases: Case[] }>("peer-links");
  for (const c of doc.cases) {
    test(`[L-19.8-1] [L-19.8-2] [L-19.4-6] ${c.name}`, () => {
      const { address } = c;
      assert.equal(peerAddress(address) ?? null, c.kind);
      assert.equal(plainHttpToPeer(address), c.plain_http);
      assert.equal(peerOnLan({ address }), c.plain_http);
      assert.equal(isLinkAddress(address), c.kind === "link");
      assert.equal(peerOverLink(address, false), c.over_plain_http);
      assert.equal(peerOverLink(address, true), c.over_https);
      const host = address.includes(":") ? `[${address.split("%")[0]}]` : address;
      assert.equal(mirrorAllowed(`http://${host}:47116/l/v1/blobs/sha256/${A}`), c.plain_http);
      // one of a device's networks to a client: a private one, or the link over HTTPS once its user opened it
      assert.equal(nearPeer(address, true), c.plain_http);
      assert.equal(nearPeer(address, true, true), c.kind === "loopback" || c.kind === "private" || c.kind === "link");
      assert.equal(nearPeer(address, false, true), c.plain_http);
    });
  }

  test("the vectors name every kind", () => {
    assert.deepEqual(
      new Set(doc.cases.map((c) => c.kind)),
      new Set(["loopback", "private", "link", "elsewhere", null]),
    );
  });

  test("[L-19.8-1] an address in brackets or shown by a socket bound to `::` stands where it does", () => {
    assert.equal(peerAddress(`::ffff:${LINK}`), "link");
    assert.equal(peerAddress(`::ffff:${HOME}`), "private");
    assert.equal(peerAddress("[fe80::1]"), "private");
    assert.equal(peerAddress("::ffff:127.0.0.1"), "loopback");
    for (const no of ["localhost", "169.254.12", "169.254.12.256", "1::2::3", "12345::1", ""]) {
      assert.equal(peerAddress(no), undefined, no);
      assert.equal(isLinkAddress(no), false, no);
    }
  });
});

/** A client whose connections to mirrors and peers are kept in `sent`, and never made: each shows the certificate `shows`. */
function linked(options: { peerLinks?: boolean; answer?: PeerChoice; ask?: boolean; shows?: () => string } = {}) {
  const sent: TransportRequest[] = [];
  const asked: PeerQuestion["state"][] = [];
  const pins = new MemoryPeerPins();
  let opened = 0;
  class Client extends NodeLanternClient {
    /** What a connection to `peer` is, before anything goes over it: its state settled, or PeerRefused. */
    vet(peer: Peer, presented: string | undefined): Promise<PeerChoice | "go-on"> {
      return this.settlePeer(peer, presented);
    }
    open(peer: Peer): Promise<Transport> {
      return this.openPeer(peer);
    }
  }
  const client = new Client("https://shelf.example.org/", {
    userAgent: "Links/1.0",
    peerPins: pins,
    ...(options.peerLinks === undefined ? {} : { peerLinks: options.peerLinks }),
    ...(options.ask === false
      ? {}
      : {
          askPeer: (q: PeerQuestion) => {
            asked.push(q.state);
            return options.answer ?? "refuse";
          },
        }),
    elsewhere: ({ decide }) => {
      opened++;
      return {
        decidesPeers: true,
        send: async (request) => {
          if (request.url.startsWith("https://")) await decide?.(options.shows?.() ?? A);
          sent.push(request);
          return { status: 200, headers: new Headers(), body: async function* () {}, cancel: async () => undefined };
        },
      };
    },
  });
  return { client, pins, asked, sent, opened: () => opened };
}

describe("a client and a link between two devices (SPEC.md § 19.8)", () => {
  test("[L-19.8-3] no client asks a link's peer by itself", async () => {
    // The range is closed by default: an HTTPS peer of a link is not asked, nor connected to.
    assert.equal(linked().client.peerLinks, false);
    assert.equal(new NodeLanternClient("https://shelf.example.org/", { userAgent: "Links/1.0" }).peerLinks, false);
    const peers = [found(LINK), found(HOME, { uid: "p2" })];
    assert.deepEqual(
      peersToAsk(undefined, peers).map((p) => p.address),
      [HOME],
    );
    assert.deepEqual(
      peersToAsk(SERVER, peers).map((p) => p.address),
      [HOME],
    );
    assert.deepEqual(
      peersToAsk(undefined, peers, true).map((p) => p.address),
      [LINK, HOME],
    );
    assert.deepEqual(peersToAsk("another-server", peers, true), []);
    const closed = linked();
    assert.equal(await closed.client.peerHolds(found(LINK), A, "g"), false);
    assert.equal(closed.opened(), 0);
    assert.deepEqual(closed.sent, []);
    assert.deepEqual(closed.pins.list(), []);
  });

  test("[L-19.8-3] a client asks a link's peer once the app says that its user opened one", async () => {
    const open = linked({ peerLinks: true });
    assert.equal(open.client.peerLinks, true);
    assert.equal(await open.client.peerHolds(found(LINK), A, "g"), true);
    assert.deepEqual(
      open.sent.map((r) => r.url),
      [`https://${LINK}:47116/l/v1/blobs/sha256/${A}`],
    );
    // for the time of the transfer: closed again, nothing more goes there
    open.client.peerLinks = false;
    assert.equal(await open.client.peerHolds(found(LINK), A, "g"), false);
    assert.equal(open.sent.length, 1);
  });

  test("[L-19.8-2] a plain peer of a link is never asked, even once open", async () => {
    // Open or not, plain HTTP is not spoken there; elsewhere stays out too.
    const peers = [found(LINK, { tls: false }), found(FAR, { uid: "p3" }), found("169.255.0.1", { uid: "p4" })];
    assert.deepEqual(peersToAsk(undefined, peers), []);
    assert.deepEqual(peersToAsk(undefined, peers, true), []);
    for (const peerLinks of [false, true]) {
      const s = linked({ peerLinks, answer: "pin" });
      for (const peer of peers) assert.equal(await s.client.peerHolds(peer, A, "g"), false);
      assert.equal(s.opened(), 0);
      assert.deepEqual(s.asked, []);
      assert.deepEqual(s.pins.list(), []);
    }
  });

  test("[L-19.8-2] plain HTTP on a link is refused without a question", async () => {
    // Refused whatever its user would answer, and nothing is kept.
    const plain = found(LINK, { tls: false });
    for (const s of [
      linked({ peerLinks: true, answer: "pin" }),
      linked({ answer: "trust-once" }),
      linked({ ask: false }),
    ]) {
      await assert.rejects(s.client.vet(plain, undefined), PeerRefused);
      await assert.rejects(s.client.open(plain), PeerRefused);
      assert.deepEqual(s.asked, []);
      assert.deepEqual(s.pins.list(), []);
      assert.equal(s.opened(), 0); // no connection is made, no certificate is read
    }
    // the same peer on a home's network still asks, as § 19.6 says
    const home = linked();
    await assert.rejects(home.client.vet(found(HOME, { tls: false }), undefined), PeerRefused);
    assert.deepEqual(home.asked, ["unprotected"]);
  });

  test("[L-19.8-2] a `plain` pin is not used on a link", async () => {
    // A `plain` pin made on a home's network lets nothing through on a link, and stays what it was.
    const s = linked({ peerLinks: true });
    s.pins.save("p1", { mode: "plain" });
    assert.equal(await s.client.vet(found(HOME, { tls: false }), undefined), "go-on"); // known, at home
    await assert.rejects(s.client.vet(found(LINK, { tls: false }), undefined), PeerRefused);
    assert.deepEqual(s.asked, []);
    assert.deepEqual(s.pins.list(), [["p1", { mode: "plain" }]]);
  });

  test("[L-19.8-2] over HTTPS the states of § 19.6 apply as they are", async () => {
    // First sight pins, a known peer goes on, a changed one asks and is refused by default.
    const s = linked({ peerLinks: true });
    assert.equal(await s.client.vet(found(LINK), A), "go-on");
    assert.deepEqual(s.pins.list(), [["p1", { mode: "tls", spki: A }]]); // first sight
    assert.equal(await s.client.vet(found(LINK), A), "go-on"); // known
    assert.deepEqual(s.asked, []);
    await assert.rejects(s.client.vet(found(LINK, { spki: OTHER }), OTHER), (e: unknown) => {
      return e instanceof PeerRefused && e.state === "changed";
    });
    assert.deepEqual(s.asked, ["changed"]);
    const nobody = linked({ peerLinks: true, ask: false }); // nobody to ask
    nobody.pins.save("p1", { mode: "tls", spki: A });
    await assert.rejects(nobody.client.vet(found(LINK, { spki: OTHER }), OTHER), PeerRefused);
    assert.deepEqual(s.pins.list(), [["p1", { mode: "tls", spki: A }]]);
    assert.deepEqual(nobody.pins.list(), [["p1", { mode: "tls", spki: A }]]);
  });

  test("[L-19.8-2] no grant goes in the clear over a link", async () => {
    // The grant goes to a link's peer over HTTPS, never over plain HTTP, never elsewhere.
    const s = linked({ peerLinks: true, answer: "trust-once" });
    const chosen = [
      found(LINK),
      found(LINK, { tls: false, uid: "p2" }),
      found(FAR, { uid: "p3" }),
      found(HOME, { tls: false, uid: "p4" }),
    ];
    const holds: boolean[] = [];
    for (const peer of chosen) holds.push(await s.client.peerHolds(peer, A, "g"));
    assert.deepEqual(holds, [true, false, false, true]);
    assert.deepEqual(
      s.sent.map((r) => new URL(r.url).host),
      [`${LINK}:47116`, `${HOME}:47116`],
    );
    assert.ok(s.sent[0]?.url.startsWith("https://"));
    assert.deepEqual(
      s.sent.map((r) => r.headers.get("Lantern-Grant")),
      ["g", "g"],
    );
    assert.deepEqual(s.asked, ["unprotected"]); // the one at home, as § 19.6 says
  });

  test("[L-19.8-3] [L-27.5-7] a permit goes to a link's console only once open", () => {
    // Without its server too: closed by default, HTTPS alone.
    const kept = { uid: SERVER, mirrors: [], peers: true } as unknown as KeptPermit;
    const peers = [found(LINK), found(LINK, { tls: false, uid: "p2" }), found(HOME, { uid: "p3" })];
    const to = (link?: boolean): (string | undefined)[] => holdersOf(kept, peers, link).map((h) => h.peer?.address);
    assert.deepEqual(to(), [HOME]);
    assert.deepEqual(to(false), [HOME]);
    assert.deepEqual(to(true), [LINK, HOME]);
    assert.deepEqual(holdersOf({ ...kept, peers: false } as unknown as KeptPermit, peers, true), []);
  });
});

describe("a download and a link between two devices (SPEC.md § 19.8)", () => {
  let app: LanternApp;
  let served: Awaited<ReturnType<typeof listen>>;

  before(async () => {
    app = await makeLantern({}, { deltas: true });
    served = await listen(app);
  });

  after(async () => {
    await served?.close();
  });

  /** The peers that a download of an app connected to, when `peers` are found around it; they give nothing. */
  async function connected(peers: (uid: string) => Peer[], peerLinks?: boolean): Promise<string[]> {
    const hosts: string[] = [];
    const client = new NodeLanternClient(served.url, {
      userAgent: AGENT,
      token: DEMO_TOKEN,
      key: await DeviceKey.fromSeed(DEMO_SEED),
      platform: "switch",
      ...(peerLinks === undefined ? {} : { peerLinks }),
      askPeer: () => assert.fail("nobody is asked"),
      elsewhere: () => ({
        decidesPeers: true,
        send: async (request) => {
          hosts.push(`${new URL(request.url).protocol}//${new URL(request.url).hostname}`);
          throw new TransportError("this peer is not there");
        },
      }),
    });
    try {
      const hello = await client.handshake();
      const one = (app.library as MemoryLibrary).apps().find((a) => a.size > 1000 && a.platform === "switch");
      assert.ok(one);
      const sources: string[] = [];
      await client.downloadApp(one, new MemorySink(), { peers: peers(hello.uid), onSource: (s) => sources.push(s) });
      assert.deepEqual(sources, ["server"]);
    } finally {
      await client.close();
    }
    return hosts.filter((h) => h.includes("169.254."));
  }

  test("[L-19.8-3] a download asks a link's peer only once the app says that its user opened one", async () => {
    const peers = (uid: string): Peer[] => [found(LINK, { servers: [uid] })];
    assert.deepEqual(await connected(peers), []);
    assert.deepEqual(await connected(peers, false), []);
    assert.deepEqual(await connected(peers, true), [`https://${LINK}`]);
  });

  test("[L-19.8-2] a download never speaks plain HTTP to a link's peer, open or not", async () => {
    const peers = (uid: string): Peer[] => [found(LINK, { tls: false, servers: [uid] })];
    assert.deepEqual(await connected(peers), []);
    assert.deepEqual(await connected(peers, true), []);
  });
});

describe("a peer and a link between two devices (SPEC.md § 19.8)", () => {
  const folder = mkdtempSync(join(tmpdir(), "lantern-peer-links-"));
  const ASK = utf8(JSON.stringify({ schema: 1, lantern: "discover", peers: true }));
  const options = { files: new Map(), keys: { [SERVER]: new Uint8Array(32) }, rate: 1000 };

  after(() => rmSync(folder, { recursive: true, force: true }));

  /** A certificate and its key, or undefined where openssl is not there to make one. */
  function certificate(): { key: Buffer; cert: Buffer } | undefined {
    const key = join(folder, "peer-key.pem");
    const cert = join(folder, "peer-cert.pem");
    try {
      execFileSync(
        "openssl",
        ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"].concat([
          ...["-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert],
        ]),
        { stdio: "ignore" },
      );
    } catch {
      return undefined;
    }
    return { key: readFileSync(key), cert: readFileSync(cert) };
  }

  /**
   * Why a peer turns `remote` away before it reads its grant: "link" (HTTPS alone there), "networks" (not one of its
   * own); undefined when it goes on to judge the grant.
   */
  async function refusal(peer: PeerServer, remote: string, scheme: "http" | "https"): Promise<string | undefined> {
    const target = `/lantern/v1/blobs/sha256/${A}`;
    const { response, release } = await peer.handle(ServerRequest.fromTarget("GET", target, { scheme, remote }));
    release();
    assert.equal(response.status, 403); // no grant was given: refused either way
    assert.ok(response.body instanceof Uint8Array);
    const problem = JSON.parse(fromUtf8(response.body)) as { code: string; detail: string };
    assert.equal(problem.code, "forbidden");
    if (problem.detail.includes("link between two devices")) return "link";
    return problem.detail.includes("own networks") ? "networks" : undefined;
  }

  test("[L-19.8-1] a peer without a certificate neither starts nor answers on a link", async () => {
    // Plain HTTP: no start at a link's address, no start with `links`, 403 and no reply to its devices.
    await assert.rejects(new PeerServer(options).listen({ host: LINK }), /HTTPS only on a link/);
    await assert.rejects(new PeerServer({ ...options, links: true }).listen(), /HTTPS only on a link/);
    await assert.rejects(new PeerServer({ ...options, links: true }).listen({ host: "0.0.0.0" }), RangeError);
    for (const links of [false, true]) {
      const plain = new PeerServer({ ...options, links });
      assert.equal(plain.links, links);
      assert.equal(await refusal(plain, LINK, "http"), "link");
      assert.equal(await refusal(plain, `::ffff:${LINK}`, "http"), "link");
      assert.equal(await refusal(plain, HOME, "http"), undefined);
      assert.equal(plain.reply(ASK, LINK), undefined);
      assert.ok(plain.reply(ASK, HOME));
    }
    assert.equal(new PeerServer(options).links, false);
  });

  test("[L-19.8-1] [L-19.8-3] a peer answers a link only once its user opened one", async (t) => {
    // HTTPS: closed by default, open with `links`; elsewhere stays out either way.
    const closed = new PeerServer(options);
    assert.equal(await refusal(closed, LINK, "https"), "networks");
    assert.equal(await refusal(closed, HOME, "https"), undefined);
    const opened = new PeerServer({ ...options, links: true });
    assert.equal(await refusal(opened, LINK, "https"), undefined); // then judged as any caller: by its grant
    assert.equal(await refusal(opened, `::ffff:${LINK}`, "https"), undefined);
    assert.equal(await refusal(opened, LINK, "http"), "link"); // a request that reached it in the clear
    for (const out of ["169.253.255.255", "169.255.0.1", FAR])
      assert.equal(await refusal(opened, out, "https"), "networks");
    assert.equal(opened.reply(ASK, LINK), undefined); // it does not listen over HTTPS yet
    const tls = certificate();
    if (tls === undefined) {
      t.skip("openssl is not here to make a certificate");
      return;
    }
    for (const peer of [closed, opened]) {
      const listening = await peer.listen({ tls });
      try {
        assert.equal(peer.reply(ASK, LINK) !== undefined, peer.links);
        assert.ok(peer.reply(ASK, HOME));
        assert.equal(peer.reply(ASK, FAR), undefined);
        assert.equal(peer.reply(ASK, "169.255.0.1"), undefined);
      } finally {
        await listening.close();
      }
    }
  });
});
