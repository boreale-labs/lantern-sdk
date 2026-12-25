/**
 * Permits, for when the server is away (SPEC.md § 27): the vectors, what a holder makes of hostile requests, and what a
 * server withdraws. The clients that go on with a mirror or a console nearby: offline-download.test.ts.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { fromBase64, fromHex, fromUtf8, utf8 } from "../../src/bytes.ts";
import * as ed25519 from "../../src/ed25519.ts";
import { contentDigest, validate } from "../../src/index.ts";
import { SqliteOfflineStore } from "../../src/node/index.ts";
import * as offline from "../../src/offline.ts";
import { type Asked, Holder, type HolderState } from "../../src/offline.ts";
import {
  type Accounts,
  type IssueOptions,
  type LanternApp,
  type LanternAppOptions,
  type MemoryAccounts,
  MemoryOfflineStore,
  type MirrorQuery,
  OfflineSettings,
  type OfflineStore,
  ServerRequest,
} from "../../src/server/index.ts";
import { DeviceKey, keyid, signRequest } from "../../src/signatures.ts";
import { BASE, demoAccounts, GRANT_SEED, makeLantern, UID } from "../demo.ts";
import { vectors } from "../helpers.ts";

type Headers_ = Record<string, string>;

interface Vectors {
  time: number;
  uid: string;
  lifetime: number;
  key: { seed: string; public_key: string };
  permit: string;
  trees: { files: string[]; root: string; proofs: string[] }[];
  permits: { name: string; permit: string; files: string[]; device_key: string; problem: string | null }[];
  requests: {
    name: string;
    method: string;
    uri: string;
    sha256: string;
    headers: Headers_;
    withdrawn: unknown;
    server_time: number | null;
    account: string | null;
    holder_spki: string | null;
    holder_names: string[] | null;
    serves: boolean;
  }[];
  visits: {
    name: string;
    holder_spki: string;
    uri: string;
    sha256: string;
    steps: { after: number; status: number | null; withdrawn: unknown; headers: Headers_; serves: boolean }[];
  }[];
  cards: { name: string; card: string; peer: string | null; presented_spki: string | null; vouched_for: boolean }[];
  server: { status: number | null; code: string | null; does: string }[];
  holders: { status: number | null; signed_at: number; date: number | null; again: boolean; does: string }[];
}

const V = vectors<Vectors>("offline");
const SERVER = V.uid;
const KEY = fromBase64(V.key.public_key) as Uint8Array;
const NOW = V.time;
const seedKey = (await ed25519.fromSeed(fromHex(V.key.seed))).privateKey;

describe("the vectors", () => {
  test("a tree (L-27.4-4)", () => {
    for (const { files, root, proofs } of V.trees) {
      assert.equal(offline.filesRoot(files), root);
      for (const [i, sha] of files.entries()) {
        assert.equal(offline.fileProof(files, sha), proofs[i]);
        const proof = offline.readProof(proofs[i]);
        assert.ok(proof !== undefined && proof.place === i);
        assert.ok(offline.proofLeads(sha, i, files.length, proof.path, root));
        assert.ok(!offline.proofLeads("0".repeat(64), i, files.length, proof.path, root));
      }
      assert.throws(() => offline.fileProof(files, "0".repeat(64)), /does not list/);
    }
  });

  for (const c of V.permits) {
    test(`what a client keeps: ${c.name} (L-27.2-2)`, async () => {
      const deviceKey = fromBase64(c.device_key) as Uint8Array;
      const terms = { uid: SERVER, key: KEY, deviceKey, lifetime: V.lifetime, now: NOW };
      assert.equal((await offline.permitProblem(c.permit, c.files, terms)) ?? null, c.problem);
    });
  }

  for (const c of V.requests) {
    // L-27.4-1, L-27.4-2, L-27.4-4, L-27.4-5, L-27.4-6, L-27.4-9, L-27.4-11, L-27.5-6
    test(`what a holder serves: ${c.name} (L-27.4-1, L-27.4-4, L-27.4-9, L-27.4-11, L-27.5-6)`, async () => {
      const holder = new Holder({
        uid: SERVER,
        key: KEY,
        ask: async () => ({ status: 200, doc: c.withdrawn, date: c.server_time ?? undefined }),
        account: c.account ?? undefined,
        spki: c.holder_spki ?? undefined,
        hosts: c.holder_names ?? [],
        clock: () => NOW,
      });
      const asked = () => holder.whyNot(c.method, c.uri, new Headers(c.headers), c.sha256);
      const why = await asked();
      assert.equal(why === undefined, c.serves, why);
      assert.notEqual(await asked(), undefined, "the same nonce twice");
    });
  }

  for (const c of V.visits)
    for (const restart of [false, true])
      test(`a holder asks its server: ${c.name}${restart ? ", through a restart" : ""} (L-27.4-5, L-27.4-6, L-27.4-7)`, async () => {
        let after = 0;
        let answer: Asked = {};
        let kept: HolderState | undefined;
        const make = () =>
          new Holder({
            uid: SERVER,
            key: KEY,
            ask: async () => answer,
            kept: JSON.parse(JSON.stringify(kept ?? null)),
            save: (k) => {
              kept = k;
            },
            spki: c.holder_spki,
            clock: () => NOW + after,
            elapsed: () => after,
          });
        let holder = make();
        for (const step of c.steps) {
          after = step.after;
          answer = { status: step.status ?? undefined, doc: step.withdrawn, date: NOW + after };
          if (restart && after && after % 60 === 0) holder = make();
          const why = await holder.whyNot("GET", c.uri, new Headers(step.headers), c.sha256);
          assert.equal(why === undefined, step.serves, `${after} ${why}`);
        }
      });

  for (const c of V.cards)
    test(`a card: ${c.name} (L-27.5-7, L-27.5-8)`, async () => {
      const presented = c.presented_spki ?? undefined;
      const terms = { uid: SERVER, key: KEY, peer: c.peer ?? undefined, presented, now: NOW };
      assert.equal(await offline.vouchedFor(c.card, terms), c.vouched_for);
    });

  test("what a client does (L-27.6-1, L-27.6-2, L-27.6-5)", () => {
    for (const c of V.server) assert.equal(offline.withoutServer(c.status ?? undefined, c.code ?? undefined), c.does);
    for (const c of V.holders)
      assert.equal(offline.afterHolder(c.status ?? undefined, c.signed_at, c.date ?? undefined, c.again), c.does);
  });

  test("the statements of the vectors are made again", async () => {
    const permit = await offline.readPermit(V.permit, SERVER, KEY);
    assert.ok(permit !== undefined);
    assert.equal(await offline.makePermit(seedKey, permit), V.permit);
    const card = await offline.readCard(V.cards[0]?.card, SERVER, KEY);
    assert.ok(card !== undefined);
    assert.equal(await offline.makeCard(seedKey, card), V.cards[0]?.card);
    const doc = V.requests[0]?.withdrawn;
    const withdrawn = await offline.readWithdrawn(doc, SERVER, KEY);
    assert.ok(withdrawn !== undefined);
    assert.deepEqual(await offline.makeWithdrawn(seedKey, SERVER, withdrawn), doc);
  });
});

test("a console that slept asks its server again (L-27.4-5)", () => {
  let steady = 0;
  let wall = 0;
  const clock = offline.awakeAndAsleep(
    () => steady,
    () => wall,
  );
  [steady, wall] = [1000, 3_600_000]; // asleep, the monotonic clock stood still
  assert.equal(clock(), 3600);
  [steady, wall] = [3000, 0]; // the device's clock was put back
  assert.equal(clock(), 3602);
});

// The server.

const DAY = 86400;
const GRANT = await ed25519.fromSeed(GRANT_SEED);
const PEER = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23";
const SPKI = "77ab01c4".repeat(8);
const ZERO = "0".repeat(64);
const OFFLINE = `${BASE}/v1/offline`;
const time = (): number => Math.trunc(Date.now() / 1000);

type Doc = Record<string, unknown>;

/** A server that signs permits: `lea` with a console and a child's one, `noor` with one, all bound to a key. */
class Shelf {
  readonly app: LanternApp;
  readonly accounts: MemoryAccounts;
  readonly settings: OfflineSettings;
  readonly who = new Map<string, { token: string; key: DeviceKey | undefined; id: string }>();

  private constructor(app: LanternApp, accounts: MemoryAccounts, settings: OfflineSettings) {
    this.app = app;
    this.accounts = accounts;
    this.settings = settings;
  }

  static async open(options: Partial<LanternAppOptions> = {}): Promise<Shelf> {
    const accounts = await demoAccounts();
    const offlineSettings = new OfflineSettings({ peers: true });
    const app = await makeLantern({ accounts, offlineSettings, offline: true, ...options });
    const shelf = new Shelf(app, accounts, offlineSettings);
    await accounts.createUser("lea", ["library", "cheats"]);
    await shelf.pair("lea", "salon");
    await shelf.pair("lea", "kid", { ratingCap: { age: 3 } });
    await shelf.pair("noor", "attic");
    return shelf;
  }

  async pair(user: string, device: string, more: IssueOptions & { bound?: boolean; scopes?: string[] } = {}) {
    const { bound = true, scopes = ["library"], ...options } = more;
    const key = bound ? await DeviceKey.generate() : undefined;
    const [token, made] = await this.accounts.issue(user, device, scopes, {
      ...options,
      ...(key !== undefined ? { key: key.publicKey } : {}),
    });
    this.who.set(device, { token, key, id: made.id });
  }

  of(device: string) {
    const found = this.who.get(device);
    assert.ok(found !== undefined);
    return found;
  }

  async call(device: string | undefined, path: string, method = "GET", body?: Doc, remote = "192.0.2.7") {
    const who = device !== undefined ? this.of(device) : undefined;
    const headers = new Headers({ Host: "shelf.example.org" });
    if (who !== undefined) headers.set("Authorization", `Bearer ${who.token}`);
    const raw = body !== undefined ? utf8(JSON.stringify(body)) : undefined;
    if (raw !== undefined) {
      headers.set("Content-Type", "application/json");
      headers.set("Content-Digest", contentDigest(raw));
    }
    if (who?.key !== undefined) await signRequest(who.key, method, `https://shelf.example.org${path}`, headers, raw);
    const r = await this.app.handle(
      ServerRequest.fromTarget(method, path, { headers, remote, ...(raw !== undefined ? { body: raw } : {}) }),
    );
    const text = r.body instanceof Uint8Array ? fromUtf8(r.body) : "";
    const doc = text.startsWith("{") ? (JSON.parse(text) as Doc) : {};
    return { status: r.status, headers: r.headers, doc, text };
  }

  /** What a new permit states, its list and its text, checked as a client does. */
  async permit(device: string, query = "") {
    const r = await this.call(device, OFFLINE + query);
    assert.equal(r.status, 200, r.text);
    assert.equal(r.headers.get("Cache-Control"), "no-store"); // L-27.1-6
    assert.deepEqual(validate("offline", r.doc), []);
    const permit = r.doc["permit"] as string;
    const listed = await this.call(device, (r.doc["files"] as { url: string }).url + query);
    assert.equal(listed.headers.get("Cache-Control"), "private, max-age=31536000, immutable");
    assert.deepEqual(validate("offline-files", listed.doc), []);
    const files = listed.doc["files"] as string[];
    const deviceKey = (this.of(device).key as DeviceKey).publicKey;
    const { lifetime } = this.settings;
    const terms = { uid: UID, key: GRANT.publicKey, deviceKey, lifetime, now: time() };
    assert.equal(await offline.permitProblem(permit, files, terms), undefined);
    const payload = await offline.readPermit(permit, UID, GRANT.publicKey);
    assert.ok(payload !== undefined);
    return { payload, files, permit };
  }

  async withdrawn(device = "attic"): Promise<offline.Withdrawn> {
    const { doc } = await this.call(device, `${OFFLINE}/withdrawn`);
    assert.deepEqual(validate("offline-withdrawn", doc), []);
    const found = await offline.readWithdrawn(doc, UID, GRANT.publicKey);
    assert.ok(found !== undefined);
    return found;
  }
}

describe("the server", () => {
  test("who has a permit (L-27-1, L-27.1-2)", async () => {
    const shelf = await Shelf.open();
    await shelf.pair("lea", "phone", { bound: false });
    await shelf.pair("lea", "codes", { scopes: ["cheats"] });
    const hello = (await shelf.call("salon", "/.well-known/lantern")).doc;
    assert.deepEqual(validate("handshake", hello), []);
    assert.equal((hello["features"] as Doc)["offline"], 1);
    assert.deepEqual(hello["offline"], { lifetime: 7 * DAY, peers: true });
    for (const who of ["phone", "codes"]) {
      const { doc } = await shelf.call(who, "/.well-known/lantern");
      assert.equal((doc["features"] as Doc)["offline"], 0);
      assert.ok(!("offline" in doc));
      for (const path of [OFFLINE, `${OFFLINE}/withdrawn`])
        assert.equal((await shelf.call(who, path)).doc["code"], "forbidden");
    }
    assert.equal((await shelf.call(undefined, OFFLINE)).doc["code"], "unauthorized");
    assert.ok(!("offline" in (await shelf.call(undefined, "/.well-known/lantern")).doc));
    shelf.settings.on = false;
    assert.equal(((await shelf.call("salon", "/.well-known/lantern")).doc["features"] as Doc)["offline"], 0);
    assert.equal((await shelf.call("salon", OFFLINE)).status, 404);
    await assert.rejects(makeLantern({ peers: {}, offline: true }), /seed/);
    assert.throws(() => {
      shelf.settings.lifetime = 60;
    }, RangeError);
  });

  test("only what the device may read (L-27.1-1, L-27.1-4, L-27.1-7, L-27.2-1)", async () => {
    const shelf = await Shelf.open();
    const whole = await shelf.permit("salon");
    const capped = await shelf.permit("kid");
    assert.ok(capped.files.length < whole.files.length && capped.files.every((f) => whole.files.includes(f)));
    for (const sha of whole.files) {
      const { status } = await shelf.call("kid", `${BASE}/v1/grants/sha256/${sha}`);
      assert.equal(status, capped.files.includes(sha) ? 200 : 404);
    }
    assert.ok((await shelf.permit("salon", "?platform=switch")).files.length < whole.files.length);
    assert.equal((await shelf.call("kid", `${OFFLINE}/files/${whole.payload.root}`)).status, 404);
    for (const root of [ZERO, "x"]) assert.equal((await shelf.call("salon", `${OFFLINE}/files/${root}`)).status, 404);
    assert.equal(whole.payload.account, capped.payload.account);
    assert.notEqual(whole.payload.account, (await shelf.permit("attic")).payload.account);
    assert.ok(!whole.payload.account.includes("lea"));
    assert.equal(whole.payload.exp - whole.payload.iat, 7 * DAY);
  });

  test("a device revoked (L-27.3-1, L-27.3-2, L-27.3-4)", async () => {
    const store = new MemoryOfflineStore();
    const shelf = await Shelf.open({ offline: store });
    const { payload } = await shelf.permit("salon");
    const kid = (await shelf.permit("kid")).payload;
    const before = await shelf.withdrawn();
    assert.equal(before.keys.size + before.files.size, 0);
    await shelf.accounts.revoke(shelf.of("salon").id);
    const now = await shelf.withdrawn();
    assert.deepEqual([...now.keys.keys()], [keyid((shelf.of("salon").key as DeviceKey).publicKey)]);
    assert.ok(now.files.size === 0 && now.iat > before.iat);
    assert.ok(offline.withdrawnEnds(now, payload, ZERO) && !offline.withdrawnEnds(now, kid, ZERO));
    assert.deepEqual(await shelf.withdrawn(), now);
    for (const [days, left] of [
      [29, 1],
      [31, 0],
    ] as const)
      store.changing((state) => {
        state.forgetWithdrawn(time(), time() + (days - 30) * DAY);
        assert.equal(state.withdrawn().keys.size, left);
      });
  });

  for (const how of ["frozen", "deleted", "scope", "cap"])
    test(`a right taken from an account: ${how} (L-27.3-1, L-27.3-3)`, async () => {
      const shelf = await Shelf.open();
      const first = (await shelf.permit("salon")).payload;
      const attic = (await shelf.permit("attic")).payload;
      if (how === "frozen") await shelf.accounts.updateUser("lea", { state: "frozen" });
      else if (how === "deleted") await shelf.app.deleteAccount("lea");
      else if (how === "scope") await shelf.accounts.updateUser("lea", { scopes: ["cheats"] });
      else await shelf.accounts.updateUser("lea", { ratingCap: { age: 3 } });
      const found = await shelf.withdrawn();
      assert.ok(offline.withdrawnEnds(found, first, ZERO) && !offline.withdrawnEnds(found, attic, ZERO));
      if (how === "cap") {
        const again = (await shelf.permit("salon")).payload;
        assert.ok(!offline.withdrawnEnds(found, again, ZERO) && again.count < first.count);
      }
      if (how === "deleted") {
        await shelf.accounts.createUser("lea", ["library"]);
        await shelf.pair("lea", "new");
        assert.notEqual((await shelf.permit("new")).payload.account, first.account);
      }
    });

  test("a file that leaves and comes back (L-27.3-1, L-27.3-2, L-27.3-3)", async () => {
    const shelf = await Shelf.open();
    const { payload: first, files } = await shelf.permit("salon");
    const { library } = shelf.app;
    const apps = await library.apps();
    const gone = apps.find((a) => a.size > 0 && apps.filter((b) => b.sha256 === a.sha256).length === 1);
    assert.ok(gone !== undefined);
    const real = library.apps.bind(library);
    library.apps = async () => (await real()).filter((a) => a.sha256 !== gone.sha256);
    shelf.app.offlineAway = () => [gone.sha256];
    assert.equal((await shelf.withdrawn()).files.size, 0); // its disk was unplugged: nothing is withdrawn for that
    shelf.app.offlineAway = () => undefined; // a scan is under way: what is held is not known
    const unknown = await shelf.call("salon", OFFLINE);
    assert.ok(unknown.status === 503 && unknown.headers.get("Retry-After") === "30");
    shelf.app.offlineAway = undefined;
    const found = await shelf.withdrawn();
    assert.deepEqual([[...found.files.keys()], found.keys.size], [[gone.sha256], 0]);
    assert.ok(offline.withdrawnEnds(found, first, gone.sha256));
    assert.ok(!offline.withdrawnEnds(found, first, files.find((f) => f !== gone.sha256) as string));
    library.apps = real;
    const later = (await shelf.permit("salon")).payload;
    assert.equal(later.root, first.root);
    assert.ok(!offline.withdrawnEnds(await shelf.withdrawn(), later, gone.sha256));
  });

  test("what was signed outlives a restart (L-27.3-2)", async () => {
    const folder = mkdtempSync(join(tmpdir(), "lantern-offline-"));
    try {
      const path = join(folder, "offline.db");
      let store = new SqliteOfflineStore(path);
      const shelf = await Shelf.open({ offline: store });
      const again = () => {
        store.close();
        store = new SqliteOfflineStore(path);
        (shelf.app.permits as { store: OfflineStore }).store = store;
      };
      const { payload } = await shelf.permit("salon");
      await shelf.accounts.revoke(shelf.of("salon").id);
      again();
      const found = await shelf.withdrawn();
      assert.ok(offline.withdrawnEnds(found, payload, ZERO));
      again();
      assert.deepEqual(await shelf.withdrawn(), found);
      store.close();
    } finally {
      rmSync(folder, { recursive: true, force: true });
    }
  });

  test("a shorter lifetime forgets no permit (L-27.3-1)", async () => {
    const store = new MemoryOfflineStore();
    const shelf = await Shelf.open({ offline: store });
    shelf.settings.lifetime = 30 * DAY;
    const long = (await shelf.permit("salon")).payload;
    shelf.settings.lifetime = 3600;
    assert.ok((await shelf.permit("salon")).payload.exp < long.exp);
    assert.deepEqual(
      store.changing((state) => state.permits()).map((p) => p.exp),
      [long.exp],
    );
  });

  test("the same device keeps a permit for each platform", async () => {
    const shelf = await Shelf.open();
    const roots = [];
    for (const p of ["switch", "3ds"]) roots.push((await shelf.permit("salon", `?platform=${p}`)).payload.root);
    assert.notEqual(roots[0], roots[1]);
    for (const root of roots) assert.equal((await shelf.call("salon", `${OFFLINE}/files/${root}`)).status, 200);
  });

  test("a device paired while another asks keeps its permit", async () => {
    const shelf = await Shelf.open();
    await shelf.permit("salon");
    const { accounts } = shelf;
    const real = accounts.devices.bind(accounts);
    let during: Awaited<ReturnType<Shelf["permit"]>> | undefined;
    (accounts as Accounts).devices = async (user) => {
      const found = await real(user);
      accounts.devices = real;
      await shelf.pair("noor", "new");
      during = await shelf.permit("new"); // the list just read does not have it
      return found;
    };
    const found = await shelf.withdrawn();
    assert.ok(during !== undefined);
    assert.ok(!offline.withdrawnEnds(found, during.payload, ZERO));
    assert.ok(!offline.withdrawnEnds(await shelf.withdrawn(), during.payload, ZERO));
  });

  test("a console asks for its card (L-27.5-1, L-27.5-2, L-27.5-3, L-27.5-4)", async () => {
    const shelf = await Shelf.open();
    const path = `${OFFLINE}/card`;
    const body = { schema: 1, peer: PEER, spki: SPKI };
    for (let i = 0; i < 2; i++) {
      const { doc } = await shelf.call("salon", path, "PUT", body);
      assert.deepEqual(validate("offline-card", doc), []);
      const terms = { uid: UID, key: GRANT.publicKey, peer: PEER, presented: SPKI };
      assert.ok(await offline.vouchedFor(doc["card"], { ...terms, now: time() }));
      assert.ok(!(await offline.vouchedFor(doc["card"], { ...terms, now: time() + 8 * DAY })));
    }
    const stolen = await shelf.call("attic", path, "PUT", body);
    assert.ok(stolen.status === 409 && !/salon|lea/.test(stolen.text));
    for (const wrong of [{ peer: "me" }, { spki: "77AB" }, { spki: SPKI.toUpperCase() }, { peer: null }])
      assert.equal((await shelf.call("salon", path, "PUT", { ...body, ...wrong })).status, 400);
    for (const who of ["attic", "salon", "salon"]) assert.equal((await shelf.call(who, path, "DELETE")).status, 204);
    assert.equal((await shelf.call("attic", path, "PUT", body)).status, 200);
    shelf.settings.peers = false;
    assert.equal((await shelf.call("attic", path, "PUT", body)).status, 403);
  });

  test("the mirrors named (L-27.1-5, L-19.7-4)", async () => {
    const named: offline.OfflineSource[] = [
      { url: "http://192.0.2.4/lantern" },
      { url: "https://north.example.org/lantern", spki: SPKI },
      { url: "https://south.example.org/lantern", spki: "nope" },
      { url: "https://192.168.1.9/lantern" },
    ];
    const asked: MirrorQuery[] = [];
    const wrong: unknown[] = [];
    const shelf = await Shelf.open({
      onError: (e) => wrong.push(e),
      offlineMirrors: (query) => {
        asked.push(query);
        return named;
      },
    });
    const north = { url: "https://north.example.org/lantern", spki: SPKI };
    assert.deepEqual((await shelf.call("salon", `${OFFLINE}?platform=switch`)).doc["mirrors"], [north]);
    assert.deepEqual([asked[0]?.platform, asked[0]?.address, wrong.length], ["switch", "192.0.2.7", 2]);
    const near = await shelf.call("salon", OFFLINE, "GET", undefined, "192.168.1.20");
    assert.deepEqual(near.doc["mirrors"], [north, { url: "https://192.168.1.9/lantern" }]);
    shelf.app.offlineMirrors = () => {
      throw new Error("no list today");
    };
    assert.ok(!("mirrors" in (await shelf.call("salon", OFFLINE)).doc));
  });
});

for (const make of [() => new MemoryOfflineStore(), () => new SqliteOfflineStore(":memory:")]) {
  describe(`what a store keeps: ${make().constructor.name}`, () => {
    const listed = ["11".repeat(32), "22".repeat(32)];
    const permit = { device: "d_1", platform: undefined, key: "k1", iat: 1000, exp: 2000, root: "aa".repeat(32) };
    const none = new Map<string, number>();

    test("a permit is followed until it is dropped (L-27.3-2)", () => {
      const store = make();
      const other = { ...permit, device: "d_2", platform: "switch", key: "k2" };
      store.changing((state) => {
        assert.deepEqual([state.permits(), state.files(permit.root)], [[], []]);
        state.add(permit, listed);
        state.add(other, listed);
      });
      store.changing((state) => {
        const [one, two] = state.permits();
        assert.ok(one !== undefined && two !== undefined && one.id > 0 && two.id > one.id);
        assert.deepEqual(
          [one, two],
          [
            { ...permit, id: one.id },
            { ...other, id: two.id },
          ],
        );
        state.drop(one);
        assert.deepEqual([state.permits(), state.files(permit.root)], [[two], listed]);
        state.drop(two);
        assert.deepEqual([state.permits(), state.files(permit.root)], [[], []]);
      });
    });

    test("what is withdrawn is put later, never earlier (L-27.3-2, L-27.3-4)", () => {
      const store = make();
      store.changing((state) => {
        assert.deepEqual(state.withdrawn(), { iat: 0, keys: none, files: none });
        state.withdraw(10, new Map([["k1", 10]]), new Map([["11".repeat(32), 5]]));
        state.withdraw(
          12,
          new Map([
            ["k1", 9],
            ["k2", 12],
          ]),
          none,
        );
        assert.deepEqual([state.withdrawn().keys.get("k1"), state.withdrawnAt()], [10, 12]);
        assert.ok(!state.forgetWithdrawn(13, 5) && state.withdrawnAt() === 12);
        assert.ok(state.forgetWithdrawn(13, 11));
        assert.deepEqual(state.withdrawn(), { iat: 13, keys: new Map([["k2", 12]]), files: none });
      });
    });

    test("a change that fails leaves nothing", () => {
      const store = make();
      assert.throws(() =>
        store.changing((state) => {
          state.add(permit, listed);
          state.withdraw(10, new Map([["k1", 10]]), none);
          state.keepCard({ peer: "p1", device: "d_1", exp: 100 });
          throw new Error("no");
        }),
      );
      store.changing((state) => assert.deepEqual([state.permits(), state.cards(), state.withdrawnAt()], [[], [], 0]));
    });

    test("cards, and an account's value (L-27.5-2, L-27.1-4)", () => {
      make().changing((state) => {
        state.keepCard({ peer: "p1", device: "d_1", exp: 100 });
        state.keepCard({ peer: "p2", device: "d_1", exp: 100 });
        state.keepCard({ peer: "p1", device: "d_1", exp: 200 });
        assert.deepEqual(state.cards()[0], { peer: "p1", device: "d_1", exp: 200 });
        state.dropCard("p1");
        assert.deepEqual(state.cards(), [{ peer: "p2", device: "d_1", exp: 100 }]);
        const lea = state.account("lea");
        assert.ok(!lea.includes("lea") && state.account("lea") === lea && state.account("ada") !== lea);
        state.forgetAccount("lea");
        assert.notEqual(state.account("lea"), lea);
      });
    });
  });
}
