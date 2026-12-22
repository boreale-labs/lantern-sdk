/**
 * Pinning a peer's connection (SPEC.md § 19.5, § 19.6): the states of vectors/peer-pinning.json, the `spki` a peer
 * announces in its reply and its advertisement, and a client that decides before a grant goes over the connection.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { fromUtf8, utf8 } from "../../src/bytes.ts";
import type { LanternClient } from "../../src/client/client.ts";
import { MemorySink } from "../../src/client/download.ts";
import { PEERS_REQUEST, readPeerReply } from "../../src/discovery.ts";
import { PEER_SERVICE, peerFromTxt } from "../../src/dnssd.ts";
import { PeerRefused } from "../../src/errors.ts";
import type { DeltaReport } from "../../src/index.ts";
import { NodeLanternClient } from "../../src/node/index.ts";
import {
  PEER_CHOICES,
  type Peer,
  type PeerChoice,
  type PeerPin,
  type PeerState,
  peerIdentity,
  peerState,
  peerWarning,
} from "../../src/peers.ts";
import { MemoryPeerPins } from "../../src/pinning.ts";
import { type LanternApp, listen, type MemoryLibrary, PeerServer } from "../../src/server/index.ts";
import { DeviceKey } from "../../src/signatures.ts";
import { short, spkiSha256 } from "../../src/spki.ts";
import { DEMO_SEED, DEMO_TOKEN, makeLantern } from "../demo.ts";
import { AGENT, vectors } from "../helpers.ts";

interface Case {
  name: string;
  pin: PeerPin | null;
  tls: boolean;
  announced_spki: string | null;
  presented_spki: string | null;
  state: PeerState;
  asks: boolean;
  choices: PeerChoice[];
  default: PeerChoice | null;
}

describe("the states of a peer's connection (vectors/peer-pinning.json)", () => {
  const doc = vectors<{ cases: Case[]; a: string; b: string }>("peer-pinning");
  for (const c of doc.cases) {
    test(c.name, () => {
      const v = peerState({ pin: c.pin, tls: c.tls, announced: c.announced_spki, presented: c.presented_spki });
      assert.equal(v.state, c.state);
      assert.equal(v.asks, c.asks);
      assert.deepEqual([...v.choices], c.choices);
      assert.equal(v.default, c.default);
    });
  }

  test("a state that asks says what is wrong, with the short forms", () => {
    const text = peerWarning("changed", { name: "Lea's Switch" }, { pinned: doc.a, presented: doc.b });
    assert.match(text, /Lea's Switch/);
    assert.ok(text.includes(short(doc.a)) && text.includes(short(doc.b)));
    assert.match(peerWarning("unprotected", { name: "Lea" }), /in the clear/);
    assert.match(peerWarning("downgraded", { name: "Lea" }, { pinned: doc.a }), /plain HTTP/);
    assert.match(peerWarning("unpinnable", { name: "Lea" }), /no fingerprint/);
    assert.equal(peerWarning("known", { name: "Lea" }), "");
    assert.deepEqual([...PEER_CHOICES], ["trust-once", "pin", "refuse"]);
  });

  test("the case of the hex does not change a state", () => {
    const v = peerState({
      pin: { mode: "tls", spki: doc.a },
      tls: true,
      announced: doc.a.toUpperCase(),
      presented: doc.a.toUpperCase(),
    });
    assert.equal(v.state, "known");
  });
});

interface NoUidCase extends Case {
  pin: PeerPin | null;
}

interface IdentityCase {
  name: string;
  instance: string;
  txt_uid: string | null;
  reply_uid: string | null;
  uid: string | null;
}

describe("a peer with no uid (SPEC.md § 19.5, § 19.6; vectors/peer-pinning.json, no_uid)", () => {
  const doc = vectors<{ no_uid: NoUidCase[] }>("peer-pinning");
  for (const c of doc.no_uid) {
    test(`[L-19.6-10] ${c.name}`, () => {
      const v = peerState({
        pin: c.pin,
        identified: false,
        tls: c.tls,
        announced: c.announced_spki,
        presented: c.presented_spki,
      });
      assert.equal(v.state, c.state);
      assert.equal(v.asks, c.asks);
      assert.deepEqual([...v.choices], c.choices);
      assert.equal(v.default, c.default);
    });
  }

  test("[L-19.6-10] a pin that exists for some other peer does not matter: it is Unpinnable or Unprotected", () => {
    const pin: PeerPin = { mode: "tls", spki: "79315e024cf7f6e0f2553884fd098ac59df2e2a72f139d8e03b6ee62a2d13fd0" };
    const https = peerState({ pin, identified: false, tls: true, announced: pin.spki, presented: pin.spki });
    assert.equal(https.state, "unpinnable");
    assert.deepEqual([...https.choices], ["trust-once", "refuse"]);
    const plain = peerState({ pin: { mode: "plain" }, identified: false, tls: false });
    assert.equal(plain.state, "unprotected");
    assert.deepEqual([...plain.choices], ["trust-once", "refuse"]);
  });
});

describe("who a peer is: its uid (SPEC.md § 19.5; vectors/peer-pinning.json, identity)", () => {
  const doc = vectors<{ identity: IdentityCase[] }>("peer-pinning");
  const txt = (o: Record<string, string>) => new Map(Object.entries(o).map(([k, v]) => [k, utf8(v)]));
  for (const c of doc.identity) {
    test(`[L-19.5-5] [L-19.5-6] ${c.name}`, () => {
      assert.equal(peerIdentity(c.txt_uid ?? undefined, c.reply_uid ?? undefined) ?? null, c.uid);
      // The record alone, as the browser reads it, with the instance name of the vector.
      const record: Record<string, string> = { servers: "6f1c2a8e", path: "/lantern", v: "1", tls: "0" };
      if (c.txt_uid !== null) record["uid"] = c.txt_uid;
      const peer = peerFromTxt("192.168.1.5", 47116, txt(record), c.instance, c.reply_uid ?? undefined);
      assert.ok(peer, "the record is a peer; its uid is what is in question");
      assert.equal(peer.uid ?? null, c.uid);
      assert.equal(peer.name, c.instance);
    });
  }

  test("[L-19.5-4] a peer that advertises itself gives its own uid in the record", () => {
    const peer = new PeerServer({ files: new Map(), keys: {}, uid: "6a3f0c1e-7b52-4d98-8e14-2f90a7c5d3b8" });
    assert.equal(peerIdentity("6a3f0c1e-7b52-4d98-8e14-2f90a7c5d3b8"), peer.uid);
  });
});

describe("what a peer announces (SPEC.md § 19.5)", () => {
  const spki = "79315e024cf7f6e0f2553884fd098ac59df2e2a72f139d8e03b6ee62a2d13fd0";
  const reply = (extra: Record<string, unknown>, tls = true): Uint8Array =>
    utf8(
      JSON.stringify({
        schema: 1,
        lantern: "peer",
        uid: "6a3f0c1e-7b52-4d98-8e14-2f90a7c5d3b8",
        name: "Lea's Switch",
        port: 47116,
        base: "/lantern",
        tls,
        slots: 2,
        servers: ["6f1c2a8e"],
        ...extra,
      }),
    );

  test("its reply gives spki over HTTPS; a malformed one, or one over plain HTTP, is no announcement", () => {
    assert.equal(readPeerReply(reply({ spki }), "192.168.1.5")?.spki, spki);
    assert.equal(readPeerReply(reply({}), "192.168.1.5")?.spki, undefined);
    assert.equal(readPeerReply(reply({ spki: spki.toUpperCase() }), "192.168.1.5")?.spki, undefined);
    assert.equal(readPeerReply(reply({ spki: "abc" }), "192.168.1.5")?.spki, undefined);
    assert.equal(readPeerReply(reply({ spki: 3 }), "192.168.1.5")?.spki, undefined);
    assert.equal(readPeerReply(reply({ spki }, false), "192.168.1.5")?.spki, undefined);
  });

  test("[L-19.5-5] a reply whose uid is not a UUID in lower case leaves the peer kept, without a uid", () => {
    assert.equal(readPeerReply(reply({}), "192.168.1.5")?.uid, "6a3f0c1e-7b52-4d98-8e14-2f90a7c5d3b8");
    for (const uid of ["peer-1", "6A3F0C1E-7B52-4D98-8E14-2F90A7C5D3B8", "Den console"]) {
      const peer = readPeerReply(reply({ uid }), "192.168.1.5");
      assert.ok(peer);
      assert.equal(peer.uid, undefined);
    }
  });

  test("its DNS-SD record gives spki= when tls=1", () => {
    const txt = (o: Record<string, string>) => new Map(Object.entries(o).map(([k, v]) => [k, utf8(v)]));
    const base = { servers: "6f1c2a8e", path: "/lantern", v: "1" };
    assert.equal(peerFromTxt("192.168.1.5", 47116, txt({ ...base, tls: "1", spki }), "Lea")?.spki, spki);
    assert.equal(peerFromTxt("192.168.1.5", 47116, txt({ ...base, tls: "1" }), "Lea")?.spki, undefined);
    assert.equal(peerFromTxt("192.168.1.5", 47116, txt({ ...base, tls: "0", spki }), "Lea")?.spki, undefined);
    assert.equal(peerFromTxt("192.168.1.5", 47116, txt({ ...base, tls: "1", spki: "zz" }), "Lea")?.spki, undefined);
    assert.equal(PEER_SERVICE, "_lantern-peer._tcp.local.");
  });
});

describe("a client and a peer over HTTPS", () => {
  const folder = mkdtempSync(join(tmpdir(), "lantern-peer-pin-"));
  const certs: { key: Buffer; cert: Buffer; spki: string }[] = [];
  let app: LanternApp;
  let served: Awaited<ReturnType<typeof listen>>;
  let adminKey: DeviceKey;
  let ready = true;

  before(async () => {
    for (const n of [0, 1]) {
      const key = join(folder, `key${n}.pem`);
      const cert = join(folder, `cert${n}.pem`);
      try {
        execFileSync(
          "openssl",
          ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"].concat([
            ...["-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert],
          ]),
          { stdio: "ignore" },
        );
      } catch {
        ready = false; // no openssl here: the tests that need a certificate skip
        return;
      }
      // Reading the fingerprint is not skipped: if it fails, the setup fails.
      certs.push({ key: readFileSync(key), cert: readFileSync(cert), spki: spkiSha256(readFileSync(cert, "utf8")) });
    }
    app = await makeLantern({}, { deltas: true });
    served = await listen(app);
    adminKey = await DeviceKey.fromSeed(DEMO_SEED);
  });

  after(async () => {
    if (served !== undefined) await served.close();
    rmSync(folder, { recursive: true, force: true });
  });

  /** A peer holding the demo's apps, and the client's view of it: who is asked, what the peer saw. */
  async function setup(options: { tls: number | false; announce: boolean }) {
    const lib = app.library as MemoryLibrary;
    const questions: { state: PeerState; presented: string | undefined; choices: readonly PeerChoice[] }[] = [];
    const answers: (PeerChoice | Error)[] = [];
    const pins = new MemoryPeerPins();
    const c: LanternClient = new NodeLanternClient(served.url, {
      userAgent: AGENT,
      token: DEMO_TOKEN,
      key: adminKey,
      platform: "switch",
      peerPins: pins,
      askPeer: (q) => {
        questions.push({ state: q.state, presented: q.presented, choices: q.choices });
        const answer = answers.shift() ?? "refuse";
        if (answer instanceof Error) throw answer;
        return answer;
      },
    });
    const hello = await c.handshake();
    const files = new Map<string, { path: string; size: number }>();
    for (const a of lib.apps()) {
      const ref = lib.file(/\/files\/([^/]+)$/.exec(a.file)?.[1] ?? "");
      if (ref?.data === undefined) continue;
      const path = join(folder, a.sha256);
      writeFileSync(path, ref.data);
      files.set(a.sha256, { path, size: ref.size });
    }
    const appOf = lib.apps().find((a) => a.size > 1000 && a.platform === "switch");
    assert.ok(appOf);
    const peer = new PeerServer({ files, keys: { [hello.uid]: hello.peers?.key ?? "" } });
    const seen: string[] = [];
    const handle = peer.handle.bind(peer);
    peer.handle = (r) => {
      seen.push(r.method);
      return handle(r);
    };
    const tls = options.tls === false ? undefined : { key: certs[options.tls]?.key, cert: certs[options.tls]?.cert };
    const listening = await peer.listen(tls === undefined ? {} : { tls });
    const found: Peer = {
      address: "127.0.0.1",
      port: listening.port,
      base: "/lantern",
      tls: tls !== undefined,
      uid: peer.uid,
      name: "Lea's Switch",
      slots: 2,
      servers: [hello.uid],
      spki: options.announce ? peer.spki : undefined,
      url: listening.url,
    };
    const get = async (): Promise<string[]> => {
      const sources: string[] = [];
      const sink = new MemorySink();
      await c.downloadApp(appOf, sink, { peers: [found], onSource: (s) => sources.push(s) });
      assert.equal(createHash("sha256").update(sink.bytes()).digest("hex"), appOf.sha256);
      return sources;
    };
    return {
      c,
      found,
      uid: peer.uid,
      peer,
      pins,
      questions,
      answers,
      seen,
      get,
      close: async () => {
        await c.close();
        await listening.close();
      },
    };
  }

  const needs = (t: { skip: (m: string) => void }): boolean => {
    if (!ready) t.skip("openssl is not here to make a certificate");
    return ready;
  };

  test("the peer announces the fingerprint of the certificate it serves, in its reply and its record", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: 0, announce: true });
    try {
      assert.equal(s.peer.spki, certs[0]?.spki);
      assert.equal(s.peer.shortSpki, short(certs[0]?.spki ?? ""));
      const out = s.peer.reply(PEERS_REQUEST, "192.168.1.5");
      assert.ok(out);
      assert.equal((JSON.parse(fromUtf8(out)) as { spki: string }).spki, certs[0]?.spki);
      const found = readPeerReply(out, "192.168.1.5");
      assert.equal(found?.spki, certs[0]?.spki);
    } finally {
      await s.close();
    }
    const plain = await setup({ tls: false, announce: false });
    try {
      assert.equal(plain.peer.spki, undefined);
      const out = plain.peer.reply(PEERS_REQUEST, "192.168.1.5");
      assert.ok(out);
      assert.equal("spki" in (JSON.parse(fromUtf8(out)) as object), false);
    } finally {
      await plain.close();
    }
  });

  test("first sight pins what it announced, without asking; then it is known", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: 0, announce: true });
    try {
      assert.deepEqual(await s.get(), ["peer"]);
      assert.deepEqual(s.questions, []);
      assert.deepEqual(await s.pins.pin(s.uid), { mode: "tls", spki: certs[0]?.spki });
      assert.deepEqual(await s.get(), ["peer"]);
      assert.deepEqual(s.questions, []);
    } finally {
      await s.close();
    }
  });

  test("unpinnable (no announcement): asked; refused by default and by a failing question; the peer sees nothing", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: 0, announce: false });
    try {
      s.answers.push("refuse");
      const passed: unknown[] = [];
      const sink = new MemorySink();
      const sources: string[] = [];
      await s.c.downloadApp(await appFor(s.c), sink, {
        peers: [s.found],
        onSource: (src, _u, p) => {
          sources.push(src);
          passed.push(...p.map((x) => x.error));
        },
      });
      assert.deepEqual(sources, ["server"]);
      assert.ok(passed.some((e) => e instanceof PeerRefused && e.state === "unpinnable"));
      assert.deepEqual(s.seen, []); // not a request: the grant went nowhere (L-19.6-1)
      assert.equal(s.questions[0]?.state, "unpinnable");
      assert.deepEqual([...(s.questions[0]?.choices ?? [])], ["trust-once", "pin", "refuse"]);
      assert.equal(await s.pins.pin(s.uid), undefined);
      // A question that throws is a refusal; one that answers nonsense too.
      s.answers.push(new Error("the screen closed"));
      assert.deepEqual(await sourcesOf(s), ["server"]);
      s.answers.push("yes" as PeerChoice);
      assert.deepEqual(await sourcesOf(s), ["server"]);
      assert.deepEqual(s.seen, []);
    } finally {
      await s.close();
    }
  });

  const DELTAS: {
    name: string;
    tls: number | false;
    announce: boolean;
    pinned?: number;
    answer?: PeerChoice;
    asked: PeerState[];
    serves: boolean;
  }[] = [
    { name: "plain HTTP, refused", tls: false, announce: false, asked: ["unprotected"], serves: false },
    { name: "no fingerprint announced, refused", tls: 0, announce: false, asked: ["unpinnable"], serves: false },
    { name: "another key pinned, refused", tls: 0, announce: true, pinned: 1, asked: ["changed"], serves: false },
    {
      name: "a pinned certificate, now plain HTTP, refused",
      tls: false,
      announce: false,
      pinned: 0,
      asked: ["downgraded"],
      serves: false,
    },
    {
      name: "another key pinned, trusted once",
      tls: 0,
      announce: true,
      pinned: 1,
      answer: "trust-once",
      asked: ["changed"],
      serves: true,
    },
    { name: "first sight", tls: 0, announce: true, asked: [], serves: true },
    { name: "known", tls: 0, announce: true, pinned: 0, asked: [], serves: true },
  ];
  for (const d of DELTAS) {
    test(`[L-19.6-1] a differential update judges a peer before the grant: ${d.name}`, async (t) => {
      if (!needs(t)) return;
      const s = await setup({ tls: d.tls, announce: d.announce });
      try {
        if (d.pinned !== undefined) {
          s.pins.save(s.uid, { mode: "tls", spki: certs[d.pinned]?.spki ?? "" });
        }
        if (d.answer !== undefined) s.answers.push(d.answer);
        const [older, newer] = (app.library as MemoryLibrary)
          .apps()
          .filter((a) => a.chunks !== undefined)
          .sort((a, b) => a.version_code - b.version_code);
        assert.ok(older && newer);
        const seed = new MemorySink();
        await s.c.downloadApp(older, seed);
        const sink = new MemorySink();
        let report: DeltaReport | undefined;
        await s.c.downloadAppWithSeeds(newer, sink, [seed.bytes()], {
          peers: [s.found],
          onDelta: (r) => {
            report = r;
          },
        });
        assert.equal(createHash("sha256").update(sink.bytes()).digest("hex"), newer.sha256);
        assert.ok(report && report.ranges > 0, "put together from ranges, not read whole");
        assert.deepEqual(
          s.questions.map((q) => q.state),
          d.asked,
        );
        // Not a request, so not a grant, to a peer that was refused.
        assert.equal(s.seen.length, d.serves ? report.ranges : 0);
      } finally {
        await s.close();
      }
    });
  }

  test("a peer that cannot be asked about (no askPeer) is refused", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: 0, announce: false });
    try {
      const quiet = new NodeLanternClient(served.url, {
        userAgent: AGENT,
        token: DEMO_TOKEN,
        key: adminKey,
        platform: "switch",
      });
      try {
        const appOf = await appFor(quiet);
        const sources: string[] = [];
        await quiet.downloadApp(appOf, new MemorySink(), { peers: [s.found], onSource: (x) => sources.push(x) });
        assert.deepEqual(sources, ["server"]);
        assert.deepEqual(s.seen, []);
      } finally {
        await quiet.close();
      }
    } finally {
      await s.close();
    }
  });

  test("trust once: this transfer only, nothing kept; pin: kept, then known", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: 0, announce: false });
    try {
      s.answers.push("trust-once");
      assert.deepEqual(await s.get(), ["peer"]);
      assert.equal(await s.pins.pin(s.uid), undefined);
      s.answers.push("pin");
      assert.deepEqual(await s.get(), ["peer"]);
      assert.deepEqual(await s.pins.pin(s.uid), { mode: "tls", spki: certs[0]?.spki });
      assert.equal(s.questions.length, 2);
      assert.deepEqual(await s.get(), ["peer"]); // known: no third question
      assert.equal(s.questions.length, 2);
    } finally {
      await s.close();
    }
  });

  test("changed: a pin of another certificate asks; pin replaces it; the old fingerprint announced is an impostor still", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: 1, announce: true });
    try {
      await s.pins.save(s.uid, { mode: "tls", spki: certs[0]?.spki ?? "" });
      assert.deepEqual(await s.get(), ["server"]); // refused by default
      assert.equal(s.questions[0]?.state, "changed");
      assert.deepEqual(s.seen, []);
      assert.deepEqual(await s.pins.pin(s.uid), { mode: "tls", spki: certs[0]?.spki });
      s.answers.push("pin");
      assert.deepEqual(await s.get(), ["peer"]);
      assert.deepEqual(await s.pins.pin(s.uid), { mode: "tls", spki: certs[1]?.spki });
      // An announcement of another fingerprint than the certificate's: changed, though the pin matches the certificate.
      s.found.spki = certs[0]?.spki;
      assert.deepEqual(await s.get(), ["server"]);
      assert.equal(s.questions.at(-1)?.state, "changed");
    } finally {
      await s.close();
    }
  });

  test("a pin belongs to a peer: another uid at the same address has none (L-19.6-6)", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: 0, announce: false });
    try {
      await s.pins.save("another-peer", { mode: "tls", spki: certs[0]?.spki ?? "" });
      assert.deepEqual(await s.get(), ["server"]);
      assert.equal(s.questions[0]?.state, "unpinnable");
      assert.deepEqual(
        (await s.pins.list()).map(([uid]) => uid),
        ["another-peer"],
      );
      await s.pins.forget("another-peer");
      assert.deepEqual(await s.pins.list(), []);
    } finally {
      await s.close();
    }
  });

  test("plain HTTP: unprotected asks; a plain pin is known; a tls pin is downgraded", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: false, announce: false });
    try {
      assert.deepEqual(await s.get(), ["server"]);
      assert.equal(s.questions[0]?.state, "unprotected");
      assert.equal(s.questions[0]?.presented, undefined);
      s.answers.push("pin");
      assert.deepEqual(await s.get(), ["peer"]);
      assert.deepEqual(await s.pins.pin(s.uid), { mode: "plain" });
      assert.deepEqual(await s.get(), ["peer"]);
      assert.equal(s.questions.length, 2);
      await s.pins.save(s.uid, { mode: "tls", spki: certs[0]?.spki ?? "" });
      assert.deepEqual(await s.get(), ["server"]);
      assert.equal(s.questions.at(-1)?.state, "downgraded");
    } finally {
      await s.close();
    }
  });

  test("peerHolds judges the connection too, before the grant goes", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: 0, announce: false });
    try {
      const appOf = await appFor(s.c);
      const grant = await s.c.grant(appOf.sha256);
      await assert.rejects(s.c.peerHolds(s.found, appOf.sha256, grant.grant), PeerRefused);
      assert.deepEqual(s.seen, []);
      s.answers.push("trust-once");
      assert.equal(await s.c.peerHolds(s.found, appOf.sha256, grant.grant), true);
      assert.deepEqual(s.seen, ["HEAD"]);
    } finally {
      await s.close();
    }
  });

  test("a transport that cannot read the certificate trusts no peer's HTTPS", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: 0, announce: true });
    try {
      const blind = new NodeLanternClient(served.url, {
        userAgent: AGENT,
        token: DEMO_TOKEN,
        key: adminKey,
        platform: "switch",
        elsewhere: () => ({ send: () => Promise.reject(new Error("never")) }),
        askPeer: () => "pin",
      });
      try {
        const appOf = await appFor(blind);
        const sources: string[] = [];
        await blind.downloadApp(appOf, new MemorySink(), { peers: [s.found], onSource: (x) => sources.push(x) });
        assert.deepEqual(sources, ["server"]);
        assert.deepEqual(s.seen, []);
      } finally {
        await blind.close();
      }
    } finally {
      await s.close();
    }
  });

  test("a pin store that fails keeps the peer refused: the file comes from the server", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: 0, announce: true });
    try {
      const failing = {
        pin: () => {
          throw new Error("disk gone");
        },
        save: () => undefined,
        forget: () => undefined,
        list: () => [],
      };
      const c = new NodeLanternClient(served.url, {
        userAgent: AGENT,
        token: DEMO_TOKEN,
        key: adminKey,
        platform: "switch",
        peerPins: failing,
        askPeer: () => "pin",
      });
      try {
        const sources: string[] = [];
        await c.downloadApp(await appFor(c), new MemorySink(), { peers: [s.found], onSource: (x) => sources.push(x) });
        assert.deepEqual(sources, ["server"]);
        assert.deepEqual(s.seen, []);
      } finally {
        await c.close();
      }
    } finally {
      await s.close();
    }
  });

  test("two first sights of one peer are settled one after the other", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: 0, announce: true });
    try {
      const saved: string[] = [];
      const slow = new MemoryPeerPins();
      const save = slow.save.bind(slow);
      slow.save = async (uid, pin) => {
        await new Promise((r) => setTimeout(r, 30));
        saved.push(JSON.stringify(pin));
        save(uid, pin);
      };
      const c = new NodeLanternClient(served.url, {
        userAgent: AGENT,
        token: DEMO_TOKEN,
        key: adminKey,
        platform: "switch",
        peerPins: slow,
      });
      try {
        const appOf = await appFor(c);
        const out: string[] = [];
        await Promise.all(
          [1, 2].map(() => c.downloadApp(appOf, new MemorySink(), { peers: [s.found], onSource: (x) => out.push(x) })),
        );
        assert.deepEqual(out, ["peer", "peer"]);
        assert.equal(saved.length, 1); // the second found the pin the first kept: known, not a second first sight
      } finally {
        await c.close();
      }
    } finally {
      await s.close();
    }
  });

  test("[L-19.5-6] [L-19.6-10] a peer with no uid has no pin looked up or kept, and is offered two choices", async (t) => {
    if (!needs(t)) return;
    const s = await setup({ tls: 0, announce: true });
    try {
      const lookups: string[] = [];
      const pin = s.pins.pin.bind(s.pins);
      s.pins.pin = (uid: string) => {
        lookups.push(uid);
        return pin(uid);
      };
      // Not First sight, though the certificate is the announced one: there is nothing to pin it to.
      const nobody: Peer = { ...s.found, uid: undefined };
      const run = async (): Promise<string[]> => {
        const sources: string[] = [];
        await s.c.downloadApp(await appFor(s.c), new MemorySink(), {
          peers: [nobody],
          onSource: (x) => sources.push(x),
        });
        return sources;
      };
      assert.deepEqual(await run(), ["server"]); // refused by default
      assert.equal(s.questions[0]?.state, "unpinnable");
      assert.deepEqual([...(s.questions[0]?.choices ?? [])], ["trust-once", "refuse"]);
      assert.deepEqual(s.seen, []);
      s.answers.push("pin"); // not offered: it is a refusal
      assert.deepEqual(await run(), ["server"]);
      s.answers.push("trust-once");
      assert.deepEqual(await run(), ["peer"]);
      assert.deepEqual(await s.pins.list(), []);
      assert.deepEqual(lookups, []);
    } finally {
      await s.close();
    }
  });

  test("a peer given a pfx alone is refused before a socket is bound", async () => {
    const peer = new PeerServer({ files: new Map(), keys: {} });
    await assert.rejects(peer.listen({ tls: { pfx: Buffer.alloc(8) } }), RangeError);
  });

  async function appFor(c: LanternClient) {
    const lib = app.library as MemoryLibrary;
    const appOf = lib.apps().find((a) => a.size > 1000 && a.platform === "switch");
    assert.ok(appOf);
    await c.handshake();
    return appOf;
  }

  async function sourcesOf(s: Awaited<ReturnType<typeof setup>>): Promise<string[]> {
    const sources: string[] = [];
    await s.c.downloadApp(await appFor(s.c), new MemorySink(), { peers: [s.found], onSource: (x) => sources.push(x) });
    return sources;
  }
});
