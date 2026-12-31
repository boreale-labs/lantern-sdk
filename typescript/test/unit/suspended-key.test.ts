/**
 * A suspended console is recognised when it pairs again (SPEC.md § 5.4, § 5.11): the client keeps its device key
 * after the token is forgotten (L-5.4-17, L-5.4-18, L-5.8-8), and the server keeps that of a suspended device that
 * signs out (L-5.11-11).
 */

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import {
  AccountFrozen,
  Conflict,
  DeviceKey,
  keptKey,
  keptKeyServes,
  LanternClient,
  MemoryServerStore,
  type ServerRecord,
  type ServerStore,
} from "../../src/index.ts";
import { FileServerStore, type Keyring, KeyringServerStore } from "../../src/node/index.ts";
import { LanternApp, listen, MemoryAccounts, MemoryLibrary } from "../../src/server/index.ts";
import { AGENT } from "../helpers.ts";

const folder = mkdtempSync(join(tmpdir(), "lantern-kept-"));
after(() => rmSync(folder, { recursive: true, force: true }));
let counter = 0;

const UID = "3f6c2a9e-8b1d-4c7a-9e52-0d4b6a1f8c33";
const URL_ = "https://shelf.example.org/";

function record(extra: Partial<ServerRecord> = {}): ServerRecord {
  return { uid: UID, url: URL_, token: "et_old", name: "Shelf", scopes: [], bound: true, paired: "", ...extra };
}

class FakeKeyring implements Keyring {
  entries = new Map<string, string>();
  async getPassword(service: string, username: string): Promise<string | null> {
    return this.entries.get(`${service}\n${username}`) ?? null;
  }
  async setPassword(service: string, username: string, password: string): Promise<void> {
    this.entries.set(`${service}\n${username}`, password);
  }
  async deletePassword(service: string, username: string): Promise<void> {
    this.entries.delete(`${service}\n${username}`);
  }
}

const stores: [string, () => () => ServerStore][] = [
  [
    "memory",
    () => {
      const store = new MemoryServerStore();
      return () => store;
    },
  ],
  [
    "file",
    () => {
      const path = join(folder, `servers-${++counter}.json`);
      return () => new FileServerStore(path);
    },
  ],
  [
    "keyring",
    () => {
      const ring = new FakeKeyring();
      return () => new KeyringServerStore(ring);
    },
  ],
];

for (const [kind, make] of stores) {
  test(`a forgotten server keeps its device key (${kind}, L-5.4-17, L-5.8-8)`, async () => {
    const open = make();
    await open().save(record({ key: "c2VlZA==", spki: "ab".repeat(32) }));
    await open().forget(UID);
    assert.equal(await open().server(UID), undefined);
    assert.deepEqual(await open().servers(), []);
    const kept = { url: URL_, key: "c2VlZA==", spki: "ab".repeat(32) };
    assert.deepEqual(await keptKey(open(), UID), kept);
    // A token no key is bound to does not take the place of the key kept.
    await open().save(record({ bound: false }));
    assert.deepEqual(await keptKey(open(), UID), kept);
    await open().forget(UID);
    assert.deepEqual(await keptKey(open(), UID), kept);
    // Nor does one that takes the place of a record with a key.
    await open().save(record({ key: "b3RoZXI=" })); // a new key takes the place of the one kept
    await open().save(record({ bound: false }));
    assert.deepEqual(await keptKey(open(), UID), { url: URL_, key: "b3RoZXI=" });
  });
}

test("the file keeps the keys as the Python store does, and unknown keys", async () => {
  const path = join(folder, "layout.json");
  const store = new FileServerStore(path);
  await store.save(record({ key: "c2VlZA==" }));
  await store.forget(UID);
  const doc = JSON.parse(readFileSync(path, "utf8"));
  assert.deepEqual(doc, { schema: 1, servers: {}, keys: { [UID]: { url: URL_, key: "c2VlZA==" } } });
});

test("a server that moved keeps its key by its pinned one (L-5.4-18)", () => {
  const kept = { url: "https://192.0.2.10/", key: "c2VlZA==", spki: "ab".repeat(32) };
  assert.ok(keptKeyServes(kept, URL_, "AB".repeat(32)));
  assert.ok(!keptKeyServes(kept, URL_, "cd".repeat(32)));
  assert.ok(!keptKeyServes(kept, URL_, undefined));
});

describe("pairing again, against the toolkit's server", () => {
  async function shelf() {
    const accounts = new MemoryAccounts([
      { name: "noor", scopes: ["library", "account"] },
      { name: "mira", scopes: ["library", "admin"] },
    ]);
    const app = new LanternApp(new MemoryLibrary({ base: "/api/lantern" }), { uid: UID, name: "Shelf", accounts });
    const served = await listen(app);
    return { app, accounts, served };
  }
  const client = (url: string, options: ConstructorParameters<typeof LanternClient>[1] = {}) =>
    new LanternClient(url, { userAgent: AGENT, extractableKeys: true, ...options });

  test("the key is sent again after forget, never to another server (L-5.4-17, L-5.4-18)", async () => {
    const { served } = await shelf();
    try {
      const key = await DeviceKey.generate({ extractable: true });
      const seed = await key.seedBase64();
      const sent = async (store: ServerStore): Promise<string | undefined> =>
        (await client(served.url).pair("Lea's console", ["library"], { store })).key?.publicKeyBase64;
      const store = new MemoryServerStore();
      store.save(record({ url: served.url, key: seed }));
      assert.equal(await sent(store), key.publicKeyBase64);
      store.forget(UID);
      assert.equal(await sent(store), key.publicKeyBase64);
      // Another origin, and no pinned key to say it is the same server.
      const moved = new MemoryServerStore();
      moved.save(record({ url: "https://192.0.2.10/", key: seed }));
      assert.notEqual(await sent(moved), key.publicKeyBase64);
      // Another uid.
      const another = new MemoryServerStore();
      another.save(record({ uid: "0a1b2c3d-0000-4000-8000-000000000000", url: served.url, key: seed }));
      assert.notEqual(await sent(another), key.publicKeyBase64);
      // A store of an app's own, without keptKey().
      const own: ServerStore = {
        server: () => record({ url: served.url, key: seed }),
        servers: () => [],
        save: () => undefined,
        forget: () => undefined,
      };
      assert.equal(await sent(own), key.publicKeyBase64);
    } finally {
      await served.close();
    }
  });

  test("a suspension lasts past sign-out, until released (L-5.11-11)", async () => {
    const { app, accounts, served } = await shelf();
    try {
      const desk = app.desk;
      assert.ok(desk);
      desk.interval = 1;
      const key = await DeviceKey.generate({ extractable: true });
      const [token, device] = accounts.issue("noor", "Noor's console", ["library", "account"], { key: key.publicKey });
      accounts.updateDevice(device.id, { suspended: true });
      assert.equal(await client(served.url, { token, key }).signOut(), true);
      assert.equal(accounts.deviceOf(token), undefined);
      assert.deepEqual(
        accounts.holds().map((h) => h.id),
        [device.id],
      );

      // A code is still shown: whoever approves is told.
      const pairing = await client(served.url).pair("Noor's console", ["library"], { key });
      const entry = desk.byCode(pairing.code);
      assert.ok(entry);
      const [adminToken] = accounts.issue("mira", "page", ["library", "admin"]);
      const admin = client(served.url, { token: adminToken });
      await assert.rejects(admin.approvePairing(entry.id, { user: "noor" }), Conflict);

      const invitation = accounts.createInvitation("noor", ["library"], "2999-01-01T00:00:00Z", 1);
      const redeem = () => client(served.url).pair("x", ["library"], { key, invitation: invitation.code });
      await assert.rejects(redeem(), (e) => e instanceof AccountFrozen);
      assert.equal(accounts.invitations()[0]?.used, 0);

      assert.ok(accounts.releaseHold(device.id));
      await redeem();
      assert.equal(accounts.invitations().length, 0);
    } finally {
      await served.close();
    }
  });
});
