// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/**
 * Why an access is suspended and the messages it keeps (SPEC.md § 5.11): the server toolkit, its SQLite file and the
 * client. The same cases as python/tests/test_suspension.py.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, describe, test } from "node:test";
import { validate } from "../../src/index.ts";
import { SqliteAccounts } from "../../src/node/index.ts";
import {
  isFrozen,
  keySuspended,
  LanternApp,
  MemoryAccounts,
  MemoryLibrary,
  ServerRequest,
  type Suspension,
} from "../../src/server/index.ts";
import { BASE, UID } from "../demo.ts";
import { ALL, type Doc, GAME, Shelf, stub } from "../shelf.ts";

const PAST = "2000-01-01T00:00:00Z";
const FUTURE = "2999-01-01T00:00:00Z";
const folder = mkdtempSync(join(tmpdir(), "lantern-suspension-"));
after(() => rmSync(folder, { recursive: true, force: true }));

const open = () => Shelf.open({ messageParts: true });
const freeze = (s: Shelf, suspension: unknown) =>
  s.call("ada", "PATCH", "/admin/users/lea", { schema: 1, state: "frozen", suspension });
const hello = async (s: Shelf, who = "lea") => (await s.call(who, "GET", "/")).json;
const account = async (s: Shelf, who = "lea") => (await hello(s, who))["account"] as Doc;
const offered = (said: Doc) =>
  Object.entries(said["features"] as Record<string, number>)
    .filter(([, v]) => v > 0)
    .map(([f]) => f)
    .sort();

describe("a suspension on the server toolkit (SPEC.md § 5.11)", () => {
  test("the handshake says why and the messages stay open (L-5.11-1, -7, -8, -9)", async () => {
    const s = await open();
    const said = { reason: "Back on Monday.", language: "en", until: FUTURE };
    const r = await freeze(s, said);
    assert.equal(r.status, 200, JSON.stringify(r.json));
    assert.deepEqual(r.json["suspension"], { of: "account", ...said, messages: true });
    const got = await hello(s);
    assert.deepEqual(validate("handshake", got), []);
    assert.equal((got["account"] as Doc)["state"], "frozen");
    assert.deepEqual((got["account"] as Doc)["suspension"], { of: "account", ...said });
    assert.deepEqual(offered(got), ["messages", "pairing", "signatures"]);
    assert.ok("message_size" in (got["limits"] as Doc));
    assert.equal((await s.call("lea", "GET", "/messages")).status, 200);
    assert.equal((await s.write("lea", { body: "Why?" })).status, 201);
    const refused = await s.call("lea", "GET", "/apps");
    assert.deepEqual([refused.status, refused.code], [403, "account_frozen"]);
    assert.deepEqual([refused.json["detail"], refused.json["language"]], ["Back on Monday.", "en"]);
    assert.equal(refused.headers.get("Content-Language"), "en");
    assert.equal((await s.call("lea", "GET", "/account")).status, 403);
  });

  test("a reason in no said language names none", async () => {
    const s = await open();
    await freeze(s, { reason: "Plus tard." });
    const refused = await s.call("lea", "GET", "/apps");
    assert.equal(refused.json["detail"], "Plus tard.");
    assert.equal("language" in refused.json, false);
    assert.equal(refused.headers.get("Content-Language"), null);
  });

  test("no reason keeps the server's own words", async () => {
    const s = await open();
    assert.equal((await freeze(s, undefined)).status, 200);
    assert.deepEqual((await account(s))["suspension"], { of: "account" });
    const refused = await s.call("lea", "GET", "/apps");
    assert.equal(refused.json["detail"], "This account may do nothing for now.");
    assert.equal(refused.json["language"], "en");
  });

  test("the operator may close the messages (L-5.11-8)", async () => {
    const s = await open();
    assert.equal((await freeze(s, { messages: false })).status, 200);
    const got = await hello(s);
    assert.deepEqual(offered(got), ["pairing", "signatures"]);
    assert.equal("message_size" in (got["limits"] as Doc), false);
    assert.equal("messages" in ((got["account"] as Doc)["suspension"] as Doc), false);
    assert.equal((await s.call("lea", "GET", "/messages")).code, "account_frozen");
  });

  test("a frozen administrator reads their own messages alone (L-5.11-9)", async () => {
    const s = await open();
    await s.accounts.updateUser("ada", { scopes: ["library", "admin", "messages"] });
    await s.pair("ada", "ada-phone", ["library", "admin", "messages"]);
    await s.accounts.updateUser("ada", { state: "frozen" });
    assert.equal(((await hello(s, "ada-phone"))["features"] as Doc)["admin"], 0);
    assert.equal((await s.call("ada-phone", "GET", "/admin/messages")).status, 403);
    assert.equal((await s.call("ada-phone", "GET", "/messages")).status, 200);
  });

  test("the buttons left to a suspended account (L-5.11-10)", async () => {
    const s = await open();
    const title = { platform: "switch", title_id: GAME };
    const sent = await s.answer({
      body: "Look",
      user: "lea",
      subject: { kind: "title", ...title },
      actions: [
        {
          kind: "answer",
          choices: [
            { id: "yes", label: "Yes" },
            { id: "no", label: "No" },
          ],
        },
        { kind: "get_title", ...title },
        { kind: "link", url: "https://example.org/rules" },
      ],
    });
    assert.equal(sent.status, 201, JSON.stringify(sent.json));
    const first = async () => (await s.call("lea", "GET", "/messages")).items[0] as Doc;
    const kinds = (m: Doc) => (m["actions"] as Doc[]).map((a) => a["kind"]);
    const before = await first();
    assert.deepEqual(kinds(before), ["answer", "get_title", "link"]);
    assert.ok("name" in (before["subject"] as Doc));
    await freeze(s, { reason: "Later." });
    const later = await first();
    assert.deepEqual(kinds(later), ["answer", "link"]);
    assert.equal("name" in (later["subject"] as Doc), false);
  });

  test("lifting erases the reason, a change without state keeps it (L-5.11-13)", async () => {
    const s = await open();
    await freeze(s, { reason: "Back on Monday." });
    await s.call("ada", "PATCH", "/admin/users/lea", { schema: 1, scopes: ALL });
    assert.equal((await s.accounts.user("lea"))?.suspension?.reason, "Back on Monday.");
    await freeze(s, undefined); // frozen again, with none given: replaced
    assert.equal((await s.accounts.user("lea"))?.suspension, undefined);
    await freeze(s, { reason: "Back on Monday." });
    const lifted = await s.call("ada", "PATCH", "/admin/users/lea", { schema: 1, state: "active" });
    assert.equal("suspension" in lifted.json, false);
    assert.equal("suspension" in (await account(s)), false);
    assert.equal((await s.accounts.user("lea"))?.suspension, undefined);
  });

  test("a suspension ends at its until (L-5.11-4)", async () => {
    const s = await open();
    await s.accounts.updateUser("lea", { state: "frozen", suspension: { reason: "Done.", until: PAST } });
    assert.equal((await account(s))["state"], "active");
    assert.equal("suspension" in (await account(s)), false);
    assert.equal((await s.call("lea", "GET", "/apps")).status, 200);
    const listed = (await s.call("ada", "GET", "/admin/users")).items.find((u) => u["name"] === "lea") as Doc;
    assert.equal(listed["state"], "active");
    assert.equal("suspension" in listed, false);
  });

  test("a suspended device says it is the device (L-5.11-1, L-5.11-4)", async () => {
    const s = await open();
    const id = s.ids.get("lea-console") as string;
    await s.accounts.updateDevice(id, { suspended: true, suspension: { reason: "This console only." } });
    assert.deepEqual((await account(s))["suspension"], { of: "device", reason: "This console only." });
    assert.equal((await s.call("lea", "GET", "/messages")).status, 200);
    await s.accounts.updateDevice(id, { device: "Salon" }); // not named: left as it is
    assert.equal((await account(s))["state"], "frozen");
    await s.accounts.updateDevice(id, { suspended: false });
    assert.equal("suspension" in (await account(s)), false);
    await s.accounts.updateDevice(id, { suspended: true, suspension: { until: PAST } });
    assert.equal((await account(s))["state"], "active");
  });

  test("the account's suspension wins over the device's", async () => {
    const s = await open();
    const id = s.ids.get("lea-console") as string;
    await s.accounts.updateDevice(id, { suspended: true, suspension: { reason: "Console." } });
    await s.accounts.updateUser("lea", { state: "frozen", suspension: { reason: "Account." } });
    assert.deepEqual((await account(s))["suspension"], { of: "account", reason: "Account." });
    await s.accounts.updateUser("lea", { state: "frozen", suspension: { until: PAST } });
    assert.deepEqual((await account(s))["suspension"], { of: "device", reason: "Console." });
  });

  test("a host that resolves its callers says why", async () => {
    const app = new LanternApp(new MemoryLibrary({ base: BASE }), {
      uid: UID,
      name: "Shelf",
      authenticate: () => ({
        scopes: new Set(["library"]),
        state: "frozen",
        suspension: { of: "device", reason: "Ask at the desk.", language: "en" },
      }),
    });
    const headers = { Host: "shelf.example.org", Authorization: "Bearer et_x" };
    const get = async (path: string) => {
      const r = await app.handle(ServerRequest.fromTarget("GET", `${BASE}/v1${path}`, { headers }));
      return JSON.parse(new TextDecoder().decode(r.body as Uint8Array)) as Doc;
    };
    assert.deepEqual(((await get("/"))["account"] as Doc)["suspension"], {
      of: "device",
      reason: "Ask at the desk.",
      language: "en",
    });
    assert.equal((await get("/apps"))["detail"], "Ask at the desk.");
  });

  for (const [kind, make] of [
    ["memory", () => new MemoryAccounts()],
    ["sqlite", () => new SqliteAccounts(join(folder, "held.sqlite3"))],
  ] as const) {
    test(`a held key is released at the suspension's end (${kind}, L-5.11-11)`, async () => {
      const accounts = make();
      accounts.createUser("noa", ["library"]);
      for (const [when, held] of [
        [FUTURE, true],
        [PAST, false],
      ] as const) {
        const key = new Uint8Array(32).fill(held ? 1 : 2);
        const [, issued] = accounts.issue("noa", "console", ["library"], { key });
        const device = accounts.updateDevice(issued.id, { suspended: true, suspension: { until: when } });
        assert.equal(isFrozen(device), held);
        assert.equal(await keySuspended(accounts, key), held);
        accounts.hold(device);
        accounts.revoke(device.id);
        assert.equal(await keySuspended(accounts, key), held);
      }
      // Windows keeps an open file from being removed
      if (accounts instanceof SqliteAccounts) accounts.close();
    });
  }

  test("what an administrator may not write (L-5.11-3)", async () => {
    const s = await open();
    for (const suspension of [
      { reason: "x".repeat(513) },
      { reason: "é".repeat(257) },
      { reason: "a\tb" },
      { reason: " " },
      { reason: 1 },
      { until: PAST },
      { until: "2999-02-30T00:00:00Z" },
      { until: "2999-01-01T00:00:00+01:00" },
      { language: "not a tag!" },
      { messages: "no" },
      "text",
      null,
    ])
      assert.equal((await freeze(s, suspension)).status, 400, JSON.stringify(suspension));
    assert.equal((await freeze(s, { reason: `${"é".repeat(255)}\nz` })).status, 200);
    const active = { schema: 1, state: "active", suspension: {} };
    assert.equal((await s.call("ada", "PATCH", "/admin/users/lea", active)).status, 400);
    const scopes = { schema: 1, scopes: ALL, suspension: {} };
    assert.equal((await s.call("ada", "PATCH", "/admin/users/lea", scopes)).status, 400);
  });
});

describe("a suspension in the SQLite file", () => {
  const kept: Suspension = { reason: "Plus tard.", language: "fr", until: FUTURE, messages: false };
  const key = new Uint8Array(32).fill(107);
  const raw = <T>(path: string, run: (db: DatabaseSync) => T): T => {
    const db = new DatabaseSync(path);
    try {
      return run(db);
    } finally {
      db.close();
    }
  };
  const suspend = (path: string): string => {
    const store = new SqliteAccounts(path);
    store.createUser("lea", ALL);
    store.updateUser("lea", { state: "frozen", suspension: { ...kept, of: "account" } });
    const [, issued] = store.issue("lea", "console", ALL, { key });
    const device = store.updateDevice(issued.id, { suspended: true, suspension: kept });
    store.hold(device);
    store.close();
    return device.id;
  };

  test("reopening keeps it, in the layout the other toolkits read", () => {
    const path = join(folder, "kept.sqlite3");
    const id = suspend(path);
    const store = new SqliteAccounts(path);
    assert.deepEqual(store.user("lea")?.suspension, kept);
    assert.deepEqual(store.devices("lea")[0]?.suspension, kept);
    assert.equal(store.holds()[0]?.until, FUTURE);
    store.revoke(id);
    assert.equal(store.keySuspended(key), true);
    store.updateUser("lea", { state: "active" });
    store.close();
    raw(path, (db) => {
      assert.equal(db.prepare("SELECT suspension FROM users").get()?.["suspension"], null);
      assert.equal(db.prepare("SELECT until FROM holds").get()?.["until"], FUTURE);
      assert.equal(db.prepare("PRAGMA user_version").get()?.["user_version"], 2);
    });
  });

  test("the text kept leaves out what is absent, and `messages` unless closed", () => {
    const path = join(folder, "text.sqlite3");
    const store = new SqliteAccounts(path);
    store.createUser("lea", ALL);
    store.createUser("noa", ALL);
    store.updateUser("lea", { state: "frozen", suspension: { ...kept, of: "account" } });
    store.updateUser("noa", { state: "frozen", suspension: { reason: "Later.", messages: true } });
    store.close();
    const texts = raw(path, (db) => db.prepare("SELECT suspension FROM users ORDER BY name").all());
    assert.deepEqual(
      texts.map((r) => JSON.parse(String(r["suspension"]))),
      [kept, { reason: "Later." }],
    );
  });

  test("a file without the columns gains them, and keeps its schema", () => {
    const path = join(folder, "older.sqlite3");
    const first = new SqliteAccounts(path);
    first.createUser("lea", ALL);
    const [, device] = first.issue("lea", "console", ALL, { key });
    first.hold(device);
    first.close();
    raw(path, (db) => {
      db.exec("ALTER TABLE users DROP COLUMN suspension");
      db.exec("ALTER TABLE devices DROP COLUMN suspension");
      db.exec("ALTER TABLE holds DROP COLUMN until");
    });
    const again = new SqliteAccounts(path);
    assert.equal(again.holds()[0]?.until, undefined);
    assert.equal(again.keySuspended(key), true);
    again.updateUser("lea", { state: "frozen", suspension: kept });
    assert.deepEqual(again.user("lea")?.suspension, kept);
    again.close();
    assert.equal(
      raw(path, (db) => db.prepare("PRAGMA user_version").get()?.["user_version"]),
      2,
    );
  });
});

test("the client gives the suspension, of a kind it does not know too, and still reads the messages", async () => {
  const said = { of: "household", reason: "Back on Monday.", language: "en", until: FUTURE };
  const { client, seen } = stub(() => Response.json({ schema: 1, items: [], total: 0, next: null, unread: 0 }), {
    account: { state: "frozen", scopes: ["messages"], name: "lea", suspension: said },
    features: { messages: 1 },
  });
  const got = await client.handshake();
  assert.deepEqual(got.account.suspension, said);
  await client.messages();
  assert.ok(seen.some((r) => new URL(r.url).pathname.endsWith("/v1/messages")));
});
