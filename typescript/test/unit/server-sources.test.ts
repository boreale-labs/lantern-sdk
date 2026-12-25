/** The mirrors a server names in its grants (SPEC.md § 19.7), and PeerServer as one of them. */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import * as ed25519 from "../../src/ed25519.ts";
import { chunks as chunkTools, type Grant, type GrantSource, isValid, peers } from "../../src/index.ts";
import {
  FileRef,
  LanternApp,
  MemoryLibrary,
  PeerServer,
  ServerRequest,
  type SourceNamer,
  type SourceQuery,
  spread,
} from "../../src/server/index.ts";
import { BASE, blob, GRANT_SEED, makeLantern, UID } from "../demo.ts";

const folder = mkdtempSync(join(tmpdir(), "lantern-server-sources-"));
after(() => rmSync(folder, { recursive: true, force: true }));

const DATA = blob("held by mirrors", 200_000);
const APP = {
  platform: "switch",
  title_id: "0100AB1200010000",
  app_id: "0100AB1200010000",
  type: "base",
  version_code: 0,
  name: "Lumen Drift",
  format: "nsp",
};

/** A grant's answer to the caller at `address`, and what the server reported. */
async function granted(
  sources: SourceNamer,
  address: string,
  shared = false,
): Promise<{ grant: Grant; errors: unknown[]; text: string }> {
  const library = new MemoryLibrary({ base: BASE });
  const { sha256 } = library.addAppFile({ ...APP, data: DATA });
  const errors: unknown[] = [];
  const app = new LanternApp(library, {
    uid: UID,
    name: "Demo shelf",
    base: BASE,
    peers: { seed: GRANT_SEED, sources },
    onError: (e) => errors.push(e),
  });
  const request = ServerRequest.fromTarget("GET", `${BASE}/v1/grants/sha256/${sha256}?platform=switch`, {
    headers: new Headers({ "User-Agent": "Test/1.0" }),
    remote: address,
    remoteShared: shared,
  });
  const response = await app.handle(request);
  app.shutdown(1);
  assert.equal(response.status, 200);
  const text = new TextDecoder().decode(response.body as Uint8Array);
  const grant = JSON.parse(text) as Grant;
  assert.ok(isValid("grant", grant), text);
  return { grant, errors, text };
}

const urls = (grant: Grant): string[] => (grant.sources ?? []).map((s) => s.url);
const at = (host: string): GrantSource => ({ url: `https://${host}.example.org/f` });

describe("the sources a server names in a grant (SPEC.md § 19.7)", () => {
  test("[L-19.7-1] only those a client can use, eight at most", async () => {
    let asked: SourceQuery | undefined;
    const { grant, errors } = await granted((q) => {
      asked = q;
      return [
        { url: "http://mirror.example.org/f" },
        { ...at("a"), spki: "4A".repeat(32) },
        { url: "ftp://b.example.org/f" },
        { ...at("c"), spki: "4a".repeat(32), load: "low" },
        { url: "https://user:secret@d.example.org/f" },
        ...Array.from({ length: 9 }, (_, i) => at(`m${i}`)),
      ];
    }, "203.0.113.7");
    assert.equal(grant.sources?.length, 8);
    assert.deepEqual(grant.sources?.[0], { ...at("c"), spki: "4a".repeat(32), load: "low" });
    assert.equal(grant.sources?.[1]?.url, at("m0").url);
    assert.equal(errors.length, 4);
    const { sha256, size } = grant;
    const caller = { platform: "switch", address: "203.0.113.7", account: undefined, device: undefined };
    assert.deepEqual(asked, { sha256, size, ...caller });
  });

  test("[L-19.7-4] a private address is named to a caller of a private network alone", async () => {
    const named = () => [{ url: "http://192.168.1.4:8080/f" }, { url: "https://[fd00::4]/f" }, at("m")];
    for (const [address, count] of [
      ["203.0.113.7", 1],
      ["2001:db8::7", 1],
      ["::ffff:203.0.113.7", 1],
      ["", 1],
      ["192.168.1.9", 3],
      ["::ffff:192.168.1.9", 3],
      ["fd00::9", 3],
      ["127.0.0.1", 3],
    ] as const)
      assert.equal(urls((await granted(named, address)).grant).length, count, address);
    // A proxy's address says nothing of who is behind it.
    assert.deepEqual(urls((await granted(named, "127.0.0.1", true)).grant), [at("m").url]);
  });

  test("a namer that fails costs no grant, and an empty list is not sent", async () => {
    const boom = new Error("the list of mirrors");
    for (const [namer, reported] of [
      [() => Promise.reject(boom), [boom]],
      [
        () => {
          throw boom;
        },
        [boom],
      ],
      [() => [], []],
    ] as [SourceNamer, unknown[]][]) {
      const { text, errors } = await granted(namer, "203.0.113.7");
      assert.ok(!text.includes("sources"));
      assert.deepEqual(errors, reported);
    }
  });

  test("[L-19.7-19] callers are spread over the mirrors, and each goes back to its own", () => {
    const all: GrantSource[] = [
      { ...at("busy"), load: "high" },
      at("a"),
      { ...at("b"), load: "someday" },
      at("c"),
      { ...at("free"), load: "low" },
    ];
    const second = new Map<string, number>();
    for (let i = 0; i < 256; i++) {
      const query = { sha256: "0".repeat(64), size: 1, address: `192.0.2.${i}` } as SourceQuery;
      const got = spread(all, query).map((s) => s.url);
      assert.deepEqual([got[0], got[4]], [at("free").url, at("busy").url]);
      assert.deepEqual(
        spread([...all].reverse(), query).map((s) => s.url),
        got,
      );
      second.set(got[1] ?? "", (second.get(got[1] ?? "") ?? 0) + 1);
    }
    assert.equal(second.size, 3);
    for (const [url, n] of second) assert.ok(n > 40, `${url} is first for ${n} callers of 256`);
  });

  test("[L-22.4-1] a library cuts its files by lantern-fixed-1, from memory or from disk", async () => {
    const path = join(folder, "game.nsp");
    writeFileSync(path, DATA);
    const documents = await Promise.all(
      [FileRef.ofBytes(DATA), await FileRef.of(path)].map(async (file) => {
        const library = new MemoryLibrary({ base: BASE, deltas: { fixed: 65536 } });
        const ref = library.chunkReference(file);
        const raw = library.chunks(file.sha256);
        assert.ok(ref !== undefined && raw !== undefined);
        return chunkTools.readChunkIndex(raw, ref, file.sha256, file.size);
      }),
    );
    assert.deepEqual(documents[0], documents[1]);
    assert.deepEqual([documents[0]?.chunker.alg, documents[0]?.chunks.length], [chunkTools.FIXED, 4]);
    const library = new MemoryLibrary({ base: BASE, deltas: { fixed: true } });
    const wrong = new FileRef({ data: DATA, size: DATA.length, sha256: "0".repeat(64) });
    assert.equal(library.chunkReference(wrong), undefined);
    const missing = new FileRef({ path: join(folder, "none"), size: 1 << 20, sha256: "1".repeat(64) });
    assert.equal(library.chunkReference(missing), undefined);
    assert.throws(() => new MemoryLibrary({ deltas: { fixed: 100 } }), RangeError);
  });
});

describe("PeerServer as a mirror its server names (SPEC.md § 19.7)", () => {
  test("[L-19.7-13][L-19.7-14][L-19.7-16] it answers any network, to the holder of a grant for that file alone", async () => {
    const path = join(folder, "mirrored.nsp");
    writeFileSync(path, DATA);
    const { sha256, size } = await FileRef.of(path);
    const key = await ed25519.fromSeed(GRANT_SEED);
    const files = new Map([[sha256, { path, size }]]);
    const options = { files, keys: { [UID]: key.publicKey } };
    const mirror = new PeerServer({ ...options, mirror: true, slots: 32 });
    const now = Math.trunc(Date.now() / 1000);
    const grant = await peers.signGrant(key.privateKey, UID, sha256, size, now + 60);
    const old = await peers.signGrant(key.privateKey, UID, sha256, size, now - 60);
    const ask = async (server: PeerServer, given: string | undefined): Promise<number> => {
      const headers = new Headers(given === undefined ? {} : { "Lantern-Grant": given });
      const target = `/lantern/v1/blobs/sha256/${sha256}`;
      const request = ServerRequest.fromTarget("GET", target, { headers, remote: "203.0.113.7" });
      const { response, release } = await server.handle(request);
      release();
      assert.equal(response.headers.get("WWW-Authenticate"), null);
      return response.status;
    };
    assert.deepEqual([await ask(mirror, grant), await ask(mirror, undefined), await ask(mirror, old)], [200, 403, 403]);
    assert.equal(await ask(new PeerServer(options), grant), 403); // a peer answers its own networks only
    // It is named, not found on the network.
    const question = new TextEncoder().encode(JSON.stringify({ schema: 1, lantern: "discover", peers: true }));
    assert.equal(mirror.reply(question, "192.168.1.9"), undefined);
    assert.throws(() => mirror.advertiseDnssd({ port: 1 }), RangeError);
    assert.throws(() => new PeerServer({ ...options, slots: 32 }), RangeError);
    assert.throws(() => new PeerServer({ ...options, mirror: true, slots: 257 }), RangeError);
  });

  test("the demo names no source by itself", async () => {
    const app = await makeLantern();
    assert.equal((app as unknown as { sourceNamer: unknown }).sourceNamer, undefined);
    app.shutdown(1);
  });
});
