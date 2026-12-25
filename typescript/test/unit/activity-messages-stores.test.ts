/**
 * The stores of an account's activity (SPEC.md § 5.8) and of messages (§ 5.9): one contract each, run on the memory
 * store and on the file. The same contracts as Python's (lantern.server.contracts).
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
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
  type StoredImage,
  type StoredMessage,
  type Target,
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

/** A message kept: never undefined for one without an image. */
async function add(store: MessageStore, message: NewMessage, to?: readonly string[]): Promise<StoredMessage> {
  const made = await store.add(message, to);
  assert.ok(made);
  return made;
}
const users = async (store: MessageStore, message: string): Promise<string[]> =>
  (await store.recipients(message)).map((r) => r.user);
/** An image of `text`'s bytes, which a store does not read. */
function picture(text: string): [StoredImage, Uint8Array] {
  const data = new TextEncoder().encode(text);
  const sha256 = createHash("sha256").update(data).digest("hex");
  return [{ sha256, type: "image/png", width: 128, height: 72, size: data.length }, data];
}

const [IMAGE, BYTES] = picture("a picture");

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
        display: "banner",
        rich: [{ kind: "paragraph", runs: [{ text: "Message 1\nof two lines", bold: true }] }],
        image: IMAGE.sha256,
        actions: [{ kind: "answer", choices: [{ id: "yes", label: "Été" }] }],
      });
      assert.equal(await store.add(full), undefined); // its image is not there
      assert.deepEqual(await store.every(), []);
      await store.keepImage(IMAGE, BYTES, DAY);
      const first = await add(store, full);
      assert.deepEqual(first, { ...full, seq: first.seq });
      assert.ok(first.seq > 0);
      assert.deepEqual(await add(store, { ...full, id: "m_other", body: "else" }), first);
      assert.deepEqual(await store.find("server", "ada", full.clientId), first);
      assert.equal(await store.find("account", "ada", full.clientId), undefined);
      assert.equal(await store.find("server", "lea", full.clientId), undefined);
      assert.ok((await add(store, letter(2))).seq > first.seq);
      assert.deepEqual(ids(await store.view("lea")), [1, 2]);
      assert.deepEqual(await store.view("ada"), []);
    });

    test("an announcement reaches the accounts there are (L-5.9-17)", async () => {
      const store = make();
      const one = await add(store, said(1), ["lea", "ada", "lea"]);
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
      const everyone = await add(store, said(1), ["lea", "ada"]);
      const mine = await add(store, letter(2));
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
      const last = await add(store, said(2), ["lea", "ada"]);
      await store.markRead("lea", last.seq);
      await store.forget("lea");
      assert.deepEqual(await store.view("lea"), []);
      assert.equal(await store.readUpTo("lea"), 0);
      assert.deepEqual(ids(await store.view("ada")), [2]);
      assert.deepEqual(ids(await store.every()), [2]);
      assert.deepEqual(await users(store, last.id), ["ada"]);
    });

    test("an answer is the account's last one (L-5.9-46)", async () => {
      const store = make();
      const one = await add(store, said(1), ["lea", "ada"]);
      assert.equal(await store.answer("lea", one.id, "yes", "t1"), true);
      assert.equal(await store.answer("lea", one.id, "yes", "t2"), false); // the same one keeps its time
      assert.equal(await store.answer("ada", one.id, "no", "t2"), true);
      assert.equal(await store.answer("lea", "m_gone", "yes", "t2"), false);
      assert.deepEqual([...(await store.answers("lea"))], [[one.id, "yes"]]);
      assert.deepEqual(await store.recipients(one.id), [
        { user: "ada", views: false, answer: { choice: "no", time: "t2" } },
        { user: "lea", views: false, answer: { choice: "yes", time: "t1" } },
      ]);
      assert.equal(await store.answer("lea", one.id, "no", "t3"), true);
      assert.deepEqual([...(await store.answers("lea"))], [[one.id, "no"]]);
      await store.forget("lea");
      assert.deepEqual([...(await store.answers("lea"))], []);
      await store.trim(undefined, 0);
      assert.deepEqual([...(await store.answers("ada"))], []);
    });

    test("views are kept of who agrees, and erased when it stops (L-5.9-53, L-5.9-57, L-5.9-58)", async () => {
      const store = make();
      const one = await add(store, said(1), ["lea", "ada"]);
      await store.saw("lea", [one.id], "t0");
      assert.equal(await store.sharesViews("lea"), false);
      for (const user of ["lea", "ada", "lea"]) await store.shareViews(user, true);
      assert.equal(await store.sharesViews("lea"), true);
      await store.saw("lea", [one.id, "m_gone"], "t1");
      await store.saw("lea", [one.id], "t2"); // the first time stays
      await store.saw("ada", [one.id], "t2");
      const seen = async (): Promise<unknown[]> => (await store.recipients(one.id)).map((r) => [r.views, r.seen]);
      assert.deepEqual(await seen(), [
        [true, "t2"],
        [true, "t1"],
      ]);
      await store.shareViews("lea", false);
      await store.shareViews("lea", true);
      assert.deepEqual(await seen(), [
        [true, "t2"],
        [true, undefined],
      ]);
      await store.stopViews();
      assert.deepEqual(await seen(), [
        [false, undefined],
        [false, undefined],
      ]);
    });

    test("whom a message went to, who removed it included (L-5.9-59)", async () => {
      const store = make();
      const all = await add(store, said(1), ["noa", "lea", "ada"]);
      const mine = await add(store, letter(2, { sender: "server", by: "ada" }));
      for (const id of [all.id, all.id, mine.id]) await store.hide("lea", id);
      assert.deepEqual(await users(store, all.id), ["ada", "lea", "noa"]);
      assert.deepEqual(await users(store, mine.id), ["lea"]);
      assert.deepEqual(await users(store, "m_gone"), []);
    });

    test("an image goes with its last message, or after its day (L-5.9-36)", async () => {
      const store = make();
      const [other, bytes] = picture("another");
      await store.keepImage(IMAGE, BYTES, "2026-12-22T09:00:00Z");
      await store.keepImage(other, bytes, "2026-12-22T09:00:00Z");
      assert.deepEqual(await store.image(IMAGE.sha256), IMAGE);
      assert.deepEqual(Uint8Array.from((await store.imageData(IMAGE.sha256)) ?? []), BYTES);
      assert.equal(await store.image("0".repeat(64)), undefined);
      assert.equal(await store.imageData("0".repeat(64)), undefined);
      for (const n of [1, 2]) await store.add(letter(n, { sender: "server", by: "ada", image: IMAGE.sha256 }));
      await store.trim("lea", 1);
      await store.sweepImages("2026-12-22T09:00:00Z");
      assert.ok((await store.image(IMAGE.sha256)) && (await store.image(other.sha256)));
      await store.keepImage(other, bytes, "2026-12-22T10:00:00Z"); // it came again
      await store.sweepImages("2026-12-22T10:00:00Z");
      assert.ok(await store.image(other.sha256));
      await store.sweepImages("2026-12-22T10:00:01Z");
      assert.equal(await store.image(other.sha256), undefined);
      await store.trim("lea", 0);
      await store.sweepImages("2026-12-22T09:00:00Z"); // used once: gone at once
      assert.equal(await store.image(IMAGE.sha256), undefined);
    });

    test("the consoles a message was chosen for (L-5.9-48, L-5.9-51)", async () => {
      const store = make();
      const shelf: Target = { console: "console-1", homebrew: "org.example.shelf", device: "Switch" };
      const notes: Target = { ...shelf, homebrew: "org.example.notes" };
      const other: Target = { console: "console-2", homebrew: "org.example.shelf", device: "Deck" };
      const targets = async (user?: string) => Object.fromEntries(await store.targets(user));
      const server = { sender: "server", by: "" } as const;
      const [one, two] = [id("m", 1), id("m", 2)];
      await store.add(letter(1, server), [], [shelf, notes, other]);
      await store.add(letter(2, { ...server, user: "ada" }), [], [shelf]);
      await store.add(letter(3, server));
      assert.deepEqual(await targets("lea"), { [one]: [shelf, notes, other] });
      assert.deepEqual(Object.keys(await targets()).sort(), [one, two]);
      await store.untarget({ user: "lea", console: shelf.console, homebrew: shelf.homebrew });
      assert.deepEqual(await targets(), { [one]: [notes, other], [two]: [shelf] });
      await store.untarget();
      assert.deepEqual(await targets(), { [one]: [], [two]: [] });
      await store.forget("ada");
      assert.deepEqual(await targets(), { [one]: [] });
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
