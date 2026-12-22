/**
 * The stores of an account's activity (SPEC.md § 5.8) and of messages (§ 5.9): one contract each, run on the memory
 * store and on the file. The same contracts as Python's (lantern.server.contracts).
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, describe, test } from "node:test";
import { SqliteActivityStore, SqliteMessageStore, StoreSchemaError } from "../../src/node/index.ts";
import {
  ACTIVITY_LIMIT,
  type ActivityStore,
  MemoryActivityStore,
  MemoryMessageStore,
  type MessageStore,
  type NewActivity,
  type NewMessage,
  type StoredMessage,
} from "../../src/server/index.ts";

const folder = mkdtempSync(join(tmpdir(), "lantern-letters-"));
const open: { close(): void }[] = [];
after(() => {
  for (const store of open) store.close();
  rmSync(folder, { recursive: true, force: true });
});
let counter = 0;
const file = (): string => join(folder, `store-${++counter}.db`);
function kept<T extends { close(): void }>(store: T): T {
  open.push(store);
  return store;
}

const DAY = "2026-12-22T09:00:00Z";
const id = (prefix: string, n: number): string => `${prefix}_${String(n).padStart(16, "0")}`;

function deed(n: number, more: Partial<NewActivity> = {}): NewActivity {
  const base = { user: "lea", kind: "save", time: DAY, device: "console", deviceId: "d_1", platform: "switch" };
  return { id: id("a", n), ...base, ...more };
}

const activityStores: [string, () => ActivityStore][] = [
  ["memory", () => new MemoryActivityStore()],
  ["sqlite", () => kept(new SqliteActivityStore(file()))],
];

for (const [kind, make] of activityStores) {
  describe(`ActivityStore (${kind})`, () => {
    test("kept per account, the newest first", async () => {
      const store = make();
      const first = deed(1, { titleId: "0100ABCD00010000", name: "Frostline Tales" });
      assert.equal(await store.add(first, ""), true);
      assert.equal(await store.add(deed(2, { kind: "signed_in" }), ""), true);
      assert.equal(await store.add(deed(3, { user: "ada", homebrew: "org.example.paperlamp" }), ""), true);
      const found = await store.activity("lea", "");
      assert.deepEqual(
        found.map((i) => i.id),
        [id("a", 2), id("a", 1)],
      );
      assert.ok((found[0]?.seq ?? 0) > (found[1]?.seq ?? 0));
      assert.deepEqual(found[1], { ...first, seq: found[1]?.seq });
      await store.forget("lea");
      assert.deepEqual(await store.activity("lea", ""), []);
      assert.equal((await store.activity("ada", ""))[0]?.homebrew, "org.example.paperlamp");
    });

    test("a download is kept once a day (L-5.8-11)", async () => {
      const store = make();
      const get = { kind: "download", titleId: "0100ABCD00010000" };
      const since = "2026-12-21T09:00:00Z";
      const added: boolean[] = [];
      for (const [n, more] of [
        {},
        {},
        { deviceId: "d_2" },
        { titleId: "0100ABCD00020000" },
        { user: "ada" },
        { kind: "save" },
      ].entries())
        added.push(await store.add(deed(n, { ...get, ...more }), since));
      assert.deepEqual(added, [true, false, true, true, true, true]);
      assert.equal(await store.add(deed(9, { ...get, time: "2026-12-23T10:00:00Z" }), "2026-12-22T10:00:00Z"), true);
    });

    test("erased in time (L-5.8-12)", async () => {
      const store = make();
      const old = "2026-12-20T09:00:00Z";
      await store.add(deed(1, { time: old }), "");
      await store.add(deed(2), "");
      assert.equal((await store.activity("lea", old)).length, 1);
      assert.equal((await store.activity("lea", "")).length, 2);
      await store.purge(old);
      assert.deepEqual(
        (await store.activity("lea", "")).map((i) => i.time),
        [DAY],
      );
    });

    test("bounded per account", async () => {
      const store = make();
      await store.add(deed(0, { user: "ada" }), "");
      for (let n = 1; n < ACTIVITY_LIMIT + 3; n++) await store.add(deed(n), "");
      const found = await store.activity("lea", "");
      assert.equal(found.length, ACTIVITY_LIMIT);
      assert.equal(found.at(-1)?.id, id("a", 3));
      assert.equal((await store.activity("ada", "")).length, 1);
    });
  });
}

/** A message of `lea`'s conversation. */
function letter(n: number, more: Partial<NewMessage> = {}): NewMessage {
  return {
    id: id("m", n),
    sender: "account",
    by: "lea",
    user: "lea",
    clientId: `client-${n}`,
    created: DAY,
    body: `Message ${n}\nof two lines`,
    ...more,
  };
}
/** An announcement of `ada`'s. */
function said(n: number): NewMessage {
  const { user: _user, ...rest } = letter(n, { sender: "server", by: "ada" });
  return rest;
}
const ids = (found: readonly StoredMessage[]): number[] => found.map((m) => Number(m.id.slice(2)));

const messageStores: [string, () => MessageStore][] = [
  ["memory", () => new MemoryMessageStore()],
  ["sqlite", () => kept(new SqliteMessageStore(file()))],
];

for (const [kind, make] of messageStores) {
  describe(`MessageStore (${kind})`, () => {
    test("a message is kept whole, and once (L-5.9-7, L-5.9-9)", async () => {
      const store = make();
      const full = letter(1, {
        sender: "server",
        by: "ada",
        language: "fr",
        replyTo: "m_0",
        subject: { kind: "title", platform: "switch", ident: "0100ABCD00010000" },
        level: "important",
        expires: "2027-01-01T00:00:00Z",
        author: "Ada",
        device: "console",
      });
      const first = await store.add(full);
      assert.deepEqual(first, { ...full, seq: first.seq });
      assert.ok(first.seq > 0);
      assert.deepEqual(await store.add({ ...full, id: "m_other", body: "else" }), first);
      assert.deepEqual(await store.find("server", "ada", full.clientId), first);
      assert.equal(await store.find("account", "ada", full.clientId), undefined);
      assert.equal(await store.find("server", "lea", full.clientId), undefined);
      assert.ok((await store.add(letter(2))).seq > first.seq);
      assert.deepEqual(ids(await store.view("lea")), [1, 2]);
      assert.deepEqual(await store.view("ada"), []);
    });

    test("an announcement reaches the accounts there are (L-5.9-17)", async () => {
      const store = make();
      const one = await store.add(said(1), ["lea", "ada", "lea"]);
      assert.equal("user" in one, false);
      await store.add(letter(2));
      assert.deepEqual(ids(await store.view("lea")), [1, 2]);
      assert.deepEqual(ids(await store.view("ada")), [1]);
      assert.deepEqual(await store.view("bob"), []);
      assert.deepEqual(ids(await store.every()), [1, 2]);
      assert.deepEqual(ids(await store.every("lea")), [2]);
    });

    test("removing and reading are the account's own (L-5.9-14, L-5.9-15)", async () => {
      const store = make();
      const everyone = await store.add(said(1), ["lea", "ada"]);
      const mine = await store.add(letter(2));
      assert.equal(await store.readUpTo("lea"), 0);
      assert.equal(await store.markRead("lea", mine.seq), true);
      assert.equal(await store.markRead("lea", everyone.seq), false);
      assert.equal(await store.readUpTo("lea"), mine.seq);
      assert.equal(await store.readUpTo("ada"), 0);
      await store.hide("lea", everyone.id);
      await store.hide("ada", mine.id); // not its own: nothing
      assert.deepEqual(ids(await store.view("lea")), [2]);
      assert.deepEqual(ids(await store.view("ada")), [1]);
      await store.hide("lea", mine.id);
      assert.deepEqual(await store.view("lea"), []);
      assert.deepEqual(ids(await store.every()), [1, 2]);
    });

    test("erased in number and in time (L-5.9-19)", async () => {
      const store = make();
      for (let n = 1; n < 5; n++) {
        await store.add(letter(n));
        await store.add(said(10 + n), ["lea"]);
      }
      await store.trim("lea", 2);
      assert.deepEqual(ids(await store.every()), [11, 12, 3, 13, 4, 14]);
      await store.trim(undefined, 1);
      assert.deepEqual(ids(await store.every()), [3, 4, 14]);
      await store.add(letter(5, { created: "2026-12-23T09:00:00Z", expires: "2026-12-24T00:00:00Z" }));
      await store.purge(DAY, "2026-12-23T23:59:59Z");
      assert.deepEqual(ids(await store.every()), [5]);
      await store.purge(DAY, "2026-12-24T00:00:00Z");
      assert.deepEqual(await store.every(), []);
      assert.equal(await store.find("account", "lea", letter(5).clientId), undefined);
    });

    test("an account deleted leaves no message", async () => {
      const store = make();
      await store.add(letter(1));
      const last = await store.add(said(2), ["lea", "ada"]);
      await store.markRead("lea", last.seq);
      await store.forget("lea");
      assert.deepEqual(await store.view("lea"), []);
      assert.equal(await store.readUpTo("lea"), 0);
      assert.deepEqual(ids(await store.view("ada")), [2]);
      assert.deepEqual(ids(await store.every()), [2]);
    });
  });
}

test("a file of a newer schema is refused and left alone", () => {
  for (const make of [
    (path: string) => new SqliteActivityStore(path),
    (path: string) => new SqliteMessageStore(path),
  ]) {
    const path = file();
    make(path).close();
    const db = new DatabaseSync(path);
    db.exec("PRAGMA user_version = 99");
    assert.throws(() => make(path), StoreSchemaError);
    assert.equal(db.prepare("PRAGMA user_version").get()?.["user_version"], 99);
    db.close();
  }
});
