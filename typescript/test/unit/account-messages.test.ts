/**
 * One's own account and its activity (SPEC.md § 5.8), and messages with the administrators (§ 5.9): the toolkit called
 * directly, then the client over HTTP. The same cases as python/tests/test_account_messages.py.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { Conflict, DeviceKey, newClientId, type ServerEvent, Unauthorized, validate } from "../../src/index.ts";
import { NodeLanternClient, SqliteActivityStore, SqliteEventHub, SqliteMessageStore } from "../../src/node/index.ts";
import {
  EventHub,
  HttpProblem,
  LanternApp,
  listen,
  MemoryActivityStore,
  MemoryLibrary,
  MemoryMessageStore,
  messageLimits,
  ServerRequest,
} from "../../src/server/index.ts";
import { BASE, DEMO_SEED, DEMO_TOKEN, demoAccounts, makeLantern, UID } from "../demo.ts";
import { AGENT } from "../helpers.ts";
import { ALL, type Answer, cid, type Doc, GAME, NEW, Shelf, stub } from "../shelf.ts";

const valid = (name: string, doc: Doc): void => assert.deepEqual(validate(name, doc), []);
const at = (seconds: number): string => new Date(Date.now() + seconds * 1000).toISOString().replace(/\.\d+Z$/, "Z");

describe("the account (SPEC.md § 5.8)", () => {
  test("the account, and what each scope reads of it (L-5.8-1, L-5.8-2)", async () => {
    const shelf = await Shelf.open();
    await shelf.pair("lea", "phone", ["library"]);
    const whole = (await shelf.call("lea", "GET", "/account")).json;
    valid("account", whole);
    assert.equal(whole["name"], "lea");
    assert.equal(whole["state"], "active");
    assert.deepEqual(whole["scopes"], ALL);
    assert.equal((whole["device"] as Doc)["current"], true);
    assert.equal((whole["device"] as Doc)["device"], "lea-console");
    assert.deepEqual(whole["totals"], {
      devices: 2,
      saves: 0,
      requests: 0,
      messages: 0,
      unread: 0,
      unread_quiet: 0,
      telemetry: 0,
    });
    const little = (await shelf.call("phone", "GET", "/account")).json;
    assert.equal("scopes" in little, false);
    assert.deepEqual(little["totals"], {});
    const features = (await shelf.call("phone", "GET", "/")).json["features"] as Doc;
    assert.equal(features["account"], 1);
    assert.equal(features["messages"], 0);
    for (const path of ["/account/devices", "/account/activity"])
      assert.equal((await shelf.call("phone", "GET", path)).code, "forbidden");
    assert.equal((await shelf.call(undefined, "GET", "/account")).code, "unauthorized");
  });

  test("the devices are the account's own, with when each came and the stricter cap (L-5.8-3, L-5.8-4)", async () => {
    const shelf = await Shelf.open();
    const app = { name: "Paper Shelf", version: "2.1.0" };
    await shelf.pair("lea", "phone", ALL, { app, ratingCap: { age: 12 } });
    await shelf.accounts.updateUser("lea", { ratingCap: { age: 7 } });
    const page = await shelf.call("lea", "GET", "/account/devices");
    valid("account-devices", page.json);
    assert.equal(page.json["total"], 2);
    const by = new Map(page.items.map((d) => [d["device"], d]));
    const [phone, own] = [by.get("phone") as Doc, by.get("lea-console") as Doc];
    assert.equal(own["current"], true);
    assert.match(String(own["last_used"]), /:00Z$/);
    assert.deepEqual(phone["app"], app);
    assert.deepEqual(phone["rating_cap"], { age: 7 });
    for (const absent of ["current", "last_used", "key", "remote", "address", "user"])
      assert.equal(absent in phone, false, absent);
  });

  test("renaming the device, and what is not a name (L-5.8-5)", async () => {
    const shelf = await Shelf.open();
    const patch = (body: Doc): Promise<Answer> =>
      shelf.call("lea", "PATCH", "/account/devices/current", { schema: 1, ...body });
    for (const bad of [
      {},
      { device: "" },
      { device: "  " },
      { device: "a\nb" },
      { device: "é".repeat(257) },
      { device: 3 },
      { app: { name: " ", version: "1" } },
    ])
      assert.equal((await patch(bad)).code, "bad_request", JSON.stringify(bad));
    const r = await patch({ device: "Living room", app: { name: "Paper Shelf", version: "3" } });
    assert.equal(r.status, 200);
    valid("account-device", r.json);
    assert.equal(r.json["device"], "Living room");
    assert.equal((r.json["app"] as Doc)["version"], "3");
    assert.equal(r.json["id"], shelf.ids.get("lea-console"));
    const me = (await shelf.call("lea", "GET", "/account")).json["device"] as Doc;
    assert.equal(me["device"], "Living room");
  });

  for (const frozen of [false, true])
    test(`signing out${frozen ? ", a frozen account's device too" : ""} (L-5.8-6, L-5.8-7)`, async () => {
      const shelf = await Shelf.open();
      await shelf.pair("lea", "phone");
      if (frozen) {
        await shelf.accounts.updateUser("lea", { state: "frozen" });
        assert.equal((await shelf.call("lea", "GET", "/account")).code, "account_frozen");
      }
      assert.equal((await shelf.call("lea", "DELETE", "/account/devices/current")).status, 204);
      assert.equal((await shelf.call("lea", "DELETE", "/account/devices/current")).code, "unauthorized");
      assert.deepEqual(
        (await shelf.accounts.devices("lea")).map((d) => d.device),
        ["phone"],
      );
      assert.equal((await shelf.call(undefined, "DELETE", "/account/devices/current")).code, "unauthorized");
    });

  test("the activity of every device: a file read in two ranges once, a HEAD never (L-5.8-10, L-5.8-11)", async () => {
    const shelf = await Shelf.open();
    await shelf.pair("lea", "phone");
    const app = (await shelf.app.library.apps()).find((a) => a.platform === "switch");
    const file = app?.file.split(`${BASE}/v1`)[1] ?? "";
    assert.equal((await shelf.call("lea", "HEAD", file)).status, 200);
    assert.deepEqual((await shelf.call("lea", "GET", "/account/activity")).items, []);
    for (const Range of ["bytes=0-3", "bytes=4-7"])
      assert.equal((await shelf.call("lea", "GET", file, undefined, { Range })).status, 206);
    const asked = await shelf.call("lea", "POST", "/requests", { schema: 1, platform: "switch", title_id: NEW });
    assert.equal(asked.status, 201);
    assert.equal(await shelf.app.revokeDevice(shelf.ids.get("phone") ?? ""), true);
    assert.equal(await shelf.app.revokeDevice("d_unknown"), false);
    const page = await shelf.call("lea", "GET", "/account/activity");
    valid("account-activity", page.json);
    assert.deepEqual(
      page.items.map((i) => i["kind"]),
      ["signed_out", "request", "download"],
    );
    assert.equal(page.items[2]?.["title_id"], app?.title_id);
    assert.equal(page.items[0]?.["device"], "phone");
    assert.deepEqual((await shelf.call("noa", "GET", "/account/activity")).items, []);
    assert.equal((await shelf.call("lea", "DELETE", "/account/activity")).status, 204);
    assert.equal((await shelf.call("lea", "GET", "/account/activity")).json["total"], 0);
  });

  test("a homebrew downloaded is named, and hidden with its ratings", async () => {
    const shelf = await Shelf.open();
    const entry = (await shelf.app.library.homebrew([]))[0];
    assert.ok(entry);
    await shelf.call("lea", "GET", entry.package.file.split(`${BASE}/v1`)[1] ?? "");
    const [item] = (await shelf.call("lea", "GET", "/account/activity")).items;
    assert.equal(item?.["homebrew"], entry.id);
    assert.equal(item?.["name"], entry.name);
    await shelf.pair("lea", "child", ALL, { ratingCap: { age: 3, unrated: "hide" } });
    assert.deepEqual((await shelf.call("child", "GET", "/account/activity")).items, []);
  });

  test("it goes in time and with the account (L-5.8-12, L-5.8-13)", async () => {
    const store = new MemoryActivityStore();
    const shelf = await Shelf.open({ activity: store, activityDays: 2 });
    assert.equal(((await shelf.call("lea", "GET", "/")).json["limits"] as Doc)["activity_days"], 2);
    for (const [days, titleId] of [
      [3, GAME],
      [1, NEW],
    ] as const)
      store.add(
        {
          id: `a_${days}`,
          user: "lea",
          kind: "download",
          time: at(-days * 86400),
          device: "x",
          deviceId: "d_x",
          platform: "switch",
          titleId,
        },
        "",
      );
    assert.deepEqual(
      (await shelf.call("lea", "GET", "/account/activity")).items.map((i) => i["id"]),
      ["a_1"],
    );
    await shelf.pair("lea", "child", ALL, { ratingCap: { age: 3, unrated: "hide" } });
    assert.deepEqual((await shelf.call("child", "GET", "/account/activity")).items, []); // what the cap hides
    assert.equal((await shelf.call("ada", "DELETE", "/admin/users/lea?confirm=lea")).status, 204);
    assert.deepEqual(store.activity("lea", ""), []);
  });

  test("without a store nothing is kept: 0 days, an empty list (L-5.8-12)", async () => {
    const accounts = await demoAccounts();
    const [token] = accounts.issue("mira", "x", ["account"]);
    const app = new LanternApp(new MemoryLibrary(), { uid: UID, name: "n", accounts });
    const get = async (path: string): Promise<{ status: number; json: Doc }> => {
      const headers = { Host: "shelf.example.org", Authorization: `Bearer ${token}` };
      const r = await app.handle(ServerRequest.fromTarget("GET", `${BASE}/v1${path}`, { headers }));
      return { status: r.status, json: JSON.parse(new TextDecoder().decode(r.body as Uint8Array)) as Doc };
    };
    const hello = (await get("/")).json;
    assert.equal((hello["limits"] as Doc)["activity_days"], 0);
    assert.equal((hello["limits"] as Doc)["message_size"], undefined);
    assert.equal((hello["features"] as Doc)["account"], 1);
    assert.equal((hello["features"] as Doc)["messages"], 0);
    assert.deepEqual((await get("/account/activity")).json["items"], []);
    assert.equal((await get("/messages")).status, 404);
    const lib = new MemoryLibrary();
    assert.throws(() => new LanternApp(lib, { uid: UID, name: "n", messages: true }), /accounts/);
    assert.throws(() => new LanternApp(lib, { uid: UID, name: "n", accounts, activityDays: 91 }), /activityDays/);
  });

  test("an administrator sees each device's app, and a pairing's", async () => {
    const shelf = await Shelf.open();
    const app = { name: "Paper Shelf", version: "2" };
    const ask = (more: Doc): Promise<Answer> =>
      shelf.call(undefined, "POST", "/pairing", { schema: 1, device: "tablet", scopes: ["library"], ...more });
    assert.equal((await ask({ app: { name: "a\nb", version: "1" } })).code, "bad_request");
    assert.ok([200, 201].includes((await ask({ app })).status));
    const [waiting] = (await shelf.call("ada", "GET", "/admin/pairings")).items;
    assert.deepEqual(waiting?.["app"], app);
    const decision = { schema: 1, decision: "approve", user: "lea" };
    assert.equal((await shelf.call("ada", "POST", `/admin/pairings/${waiting?.["id"]}`, decision)).status, 204);
    const [made] = (await shelf.call("ada", "GET", "/admin/devices?user=lea")).items.filter((d) => "app" in d);
    assert.deepEqual(made?.["app"], app);
    assert.equal((await shelf.app.activityOf("lea"))[0]?.kind, "signed_in");
    assert.equal((await shelf.call("ada", "DELETE", `/admin/devices/${made?.["id"]}`)).status, 204);
    assert.equal((await shelf.app.activityOf("lea"))[0]?.kind, "signed_out");
  });
});

describe("messages (SPEC.md § 5.9)", () => {
  test("a conversation, and what each side sees of it (L-5.9-1, L-5.9-4, L-5.9-5, L-5.9-7, L-5.9-14)", async () => {
    const shelf = await Shelf.open();
    const body = "Is Frostline Tales coming?\n<b>Thanks</b> \u202e!";
    const forged = { level: "important", author: "Ada", device: "forged", announcement: true };
    const sent = await shelf.write("lea", { body, language: "en", ...forged });
    assert.equal(sent.status, 201);
    valid("message", sent.json);
    const mine = sent.json;
    assert.equal(mine["body"], body);
    assert.equal(mine["device"], "lea-console");
    assert.equal(mine["from"], "account");
    for (const absent of ["level", "author", "announcement", "read", "user"]) assert.equal(absent in mine, false);
    const back = (await shelf.answer({ user: "lea", reply_to: mine["id"], author: "Ada" })).json;
    assert.equal(back["user"], "lea");
    assert.equal(back["level"], "info");
    assert.equal("read" in back, false);
    const page = await shelf.call("lea", "GET", "/messages");
    valid("messages", page.json);
    assert.deepEqual(
      page.items.map((m) => m["id"]),
      [back["id"], mine["id"]],
    );
    assert.equal(page.json["unread"], 1);
    assert.equal(page.items[0]?.["read"], false);
    assert.equal("user" in (page.items[0] as Doc), false);
    for (const up_to of [back["id"], mine["id"]]) // the second never takes it back
      assert.equal((await shelf.call("lea", "POST", "/messages/read", { schema: 1, up_to })).status, 204);
    assert.equal((await shelf.call("lea", "GET", "/messages")).json["unread"], 0);
    const admin = await shelf.call("ada", "GET", "/admin/messages");
    valid("admin-messages", admin.json);
    assert.deepEqual(
      admin.items.map((m) => m["user"]),
      ["lea", "lea"],
    );
    assert.deepEqual((await shelf.call("ada", "GET", "/admin/messages?user=nobody")).items, []);
    assert.deepEqual((await shelf.call("noa", "GET", "/messages")).items, []);
    assert.equal((await shelf.call("noa", "DELETE", `/messages/${mine["id"]}`)).code, "not_found");
    assert.equal((await shelf.call("noa", "GET", "/admin/messages")).code, "forbidden");
    assert.equal((await shelf.call("ada", "GET", "/messages")).code, "forbidden");
  });

  test("a message refused: its size in bytes of UTF-8, its form, what it names (L-5.9-6)", async () => {
    const shelf = await Shelf.open({ messageLimits: { perMinute: 100 } });
    const title = { kind: "title", platform: "switch" };
    for (const [change, status, code] of [
      [{ client_id: "short" }, 400, "bad_request"],
      [{ client_id: null }, 400, "bad_request"],
      [{ body: " \n " }, 400, "bad_request"],
      [{ body: "a\tb" }, 400, "bad_request"],
      [{ body: "a\u0085b" }, 400, "bad_request"],
      [{ body: 3 }, 400, "bad_request"],
      [{ body: "é".repeat(1025) }, 413, "too_large"],
      [{ body: "a".repeat(5000) }, 413, "too_large"],
      [{ language: "not a tag" }, 400, "bad_request"],
      [{ reply_to: "m_unknown" }, 400, "bad_request"],
      [{ subject: title }, 400, "bad_request"],
      [{ subject: { ...title, title_id: "zz" } }, 400, "bad_request"],
      [{ subject: "a game" }, 400, "bad_request"],
    ] as const) {
      const r = await shelf.write("lea", change);
      assert.deepEqual([r.status, r.code], [status, code], JSON.stringify(change).slice(0, 80));
    }
    assert.equal((await shelf.write("lea", { body: "é".repeat(1024) })).status, 201);
  });

  test("a message sent again is one message; another content is a conflict (L-5.9-9, L-5.9-10)", async () => {
    const shelf = await Shelf.open({ messageLimits: { perMinute: 2 } });
    const again = { client_id: cid() };
    const first = await shelf.write("lea", again);
    for (let i = 0; i < 3; i++) {
      const r = await shelf.write("lea", again);
      assert.equal(r.status, 200);
      assert.deepEqual(r.json, first.json);
    }
    assert.equal((await shelf.write("lea", { ...again, body: "Else" })).code, "conflict");
    assert.equal((await shelf.write("noa", again)).status, 201); // another account's own
    assert.equal((await shelf.write()).status, 201);
    const late = await shelf.write();
    assert.equal(late.status, 429); // L-5.9-13
    assert.equal(late.code, "slow_down");
    assert.ok(Number(late.headers.get("Retry-After")) > 0);
    assert.equal((await shelf.write("lea", again)).status, 200);
  });

  test("the same message sent twice at once is kept once, over a store that answers later", async () => {
    const memory = new MemoryMessageStore();
    const later = new Proxy(memory, {
      get: (target, key) => {
        const value = Reflect.get(target, key, target) as unknown;
        if (typeof value !== "function") return value;
        return async (...args: unknown[]) => {
          await new Promise((r) => setTimeout(r, 1));
          return (value as (...a: unknown[]) => unknown).apply(target, args);
        };
      },
    });
    const shelf = await Shelf.open({ messages: later as never });
    const again = { client_id: cid() };
    const both = await Promise.all([shelf.write("lea", again), shelf.write("lea", again)]);
    assert.deepEqual(both.map((r) => r.status).sort(), [200, 201]);
    assert.equal(memory.every().length, 1);
  });

  test("an announcement: to those there are, removed by each for itself (L-5.9-16, L-5.9-17)", async () => {
    const shelf = await Shelf.open();
    const expires = at(3600);
    const said = (await shelf.answer({ everyone: true, level: "important", expires })).json;
    assert.equal(said["announcement"], true);
    assert.equal("user" in said, false);
    assert.equal(said["expires"], expires);
    await shelf.accounts.createUser("late", ALL);
    await shelf.pair("late", "late-console");
    assert.deepEqual((await shelf.call("late", "GET", "/messages")).items, []);
    assert.equal((await shelf.call("noa", "GET", "/messages")).items[0]?.["id"], said["id"]);
    assert.equal((await shelf.call("lea", "DELETE", `/messages/${said["id"]}`)).status, 204);
    assert.equal((await shelf.call("lea", "DELETE", `/messages/${said["id"]}`)).code, "not_found");
    assert.equal((await shelf.call("noa", "GET", "/messages")).json["total"], 1);
    assert.equal((await shelf.call("ada", "GET", "/admin/messages?user=noa")).json["total"], 0);
  });

  test("an administrator's message refused", async () => {
    const shelf = await Shelf.open();
    for (const bad of [
      {},
      { user: "lea", everyone: true },
      { everyone: false },
      { user: "nobody" },
      { user: "lea", level: "urgent" },
      { user: "lea", expires: "2020-01-01T00:00:00Z" },
      { user: "lea", expires: "tomorrow" },
      { user: "lea", author: "a\nb" },
      { user: "lea", author: "é".repeat(257) },
      { everyone: true, reply_to: "m_x" },
    ])
      assert.equal((await shelf.answer(bad)).code, "bad_request", JSON.stringify(bad).slice(0, 80));
  });

  test("a subject: a name for who may read it, nothing the cap hides (L-5.9-12, L-5.9-20)", async () => {
    const shelf = await Shelf.open();
    await shelf.pair("lea", "child", ALL, { ratingCap: { age: 3, unrated: "hide" } });
    await shelf.pair("lea", "mail", ["messages"]);
    const known = { kind: "title", platform: "switch", title_id: GAME };
    const { name, ...named } = (await shelf.write("lea", { subject: known })).json["subject"] as Doc;
    assert.ok(name);
    assert.deepEqual(named, known);
    const unknown = { ...known, title_id: NEW };
    assert.deepEqual((await shelf.write("lea", { subject: unknown })).json["subject"], unknown);
    const later = await shelf.write("lea", { subject: { kind: "album", id: "x" } });
    assert.equal(later.status, 201);
    assert.equal("subject" in later.json, false);
    for (const m of (await shelf.call("child", "GET", "/messages")).items) assert.equal("subject" in m, false);
    assert.deepEqual((await shelf.call("mail", "GET", "/messages")).items[2]?.["subject"], known);
  });

  test("erased in time and in number, and with the account (L-5.9-19)", async () => {
    const store = new MemoryMessageStore();
    const shelf = await Shelf.open({ messages: store, messageLimits: { kept: 2, days: 1 } });
    for (const body of ["one", "two", "three"]) await shelf.write("lea", { body });
    const seen = async (key: string): Promise<unknown[]> =>
      (await shelf.call("lea", "GET", "/messages")).items.map((m) => m[key]);
    assert.deepEqual(await seen("body"), ["three", "two"]);
    const [first] = store.every();
    assert.ok(first);
    store.add({ ...first, id: "m_old", clientId: cid(), created: "2026-01-01T00:00:00Z" });
    assert.ok(!(await seen("id")).includes("m_old"));
    await shelf.write();
    assert.ok(!store.every().some((m) => m.id === "m_old"));
    assert.equal((await shelf.call("ada", "DELETE", "/admin/users/lea?confirm=lea")).status, 204);
    assert.deepEqual(store.every(), []);
  });

  test("the limits go to who writes and to the administrators (L-5.9-18)", async () => {
    const shelf = await Shelf.open();
    await shelf.pair("lea", "phone", ["library"]);
    const names = ["message_size", "messages_per_minute", "messages_per_day", "messages_kept", "message_days"];
    for (const [who, told] of [
      ["lea", true],
      ["ada", true],
      ["phone", false],
    ] as const) {
      const limits = (await shelf.call(who, "GET", "/")).json["limits"] as Doc;
      for (const n of names) assert.equal(n in limits, told, `${who} ${n}`);
    }
    for (const bad of [{ size: 500 }, { size: 5000 }, { perMinute: 0 }, { kept: 0 }, { days: 366 }])
      assert.throws(() => messageLimits(bad), RangeError);
  });

  test("the event tells each only what it may know, never the text (§ 18.2)", async () => {
    const hub = new EventHub();
    const shelf = await Shelf.open({ events: { hub, heartbeat: 5 } });
    let from = hub.seq;
    const events = async (who: string): Promise<Doc[]> => {
      const account = await shelf.app.account(shelf.request(who, "GET", "/events"));
      const seen = shelf.app as unknown as {
        visible(a: unknown, p: undefined, after: number): Promise<[unknown, Doc][]>;
      };
      return (await seen.visible(account, undefined, from)).map(([, data]) => data);
    };
    const wrote = (await shelf.write()).json["id"];
    assert.deepEqual(await events("lea"), [{ schema: 1, id: wrote, from: "account", unread: 0, unread_quiet: 0 }]);
    assert.deepEqual(await events("ada"), [{ schema: 1, id: wrote, from: "account", user: "lea" }]);
    assert.deepEqual(await events("noa"), []);
    from = hub.seq;
    const said = (await shelf.answer({ everyone: true })).json["id"];
    assert.deepEqual(await events("noa"), [
      { schema: 1, id: said, from: "server", level: "info", unread: 1, unread_quiet: 0 },
    ]);
    assert.deepEqual(await events("ada"), [{ schema: 1, id: said, from: "server", level: "info" }]);
    from = hub.seq;
    await shelf.call("lea", "POST", "/messages/read", { schema: 1, up_to: said });
    assert.deepEqual(await events("lea"), [{ schema: 1, unread: 0, unread_quiet: 0 }]);
    assert.deepEqual(await events("ada"), []);
    assert.deepEqual(await events("noa"), []);
    from = hub.seq;
    await shelf.call("lea", "POST", "/messages/read", { schema: 1, up_to: said }); // nothing changed: no event
    assert.equal(hub.seq, from);
    await shelf.call("lea", "POST", "/requests", { schema: 1, platform: "switch", title_id: NEW });
    assert.equal((await events("ada"))[0]?.["user"], "lea"); // whose request, for the administrators alone
    assert.equal("user" in ((await events("lea"))[0] as Doc), false);
  });

  test("a server's own pages write", async () => {
    const shelf = await Shelf.open();
    const subject = { kind: "title", platform: "switch", ident: GAME } as const;
    const made = await shelf.app.writeMessage("Here it is", { user: "lea", subject, author: "Ada", by: "ada" });
    assert.deepEqual(await shelf.app.everyMessage("lea"), [made]);
    assert.deepEqual(await shelf.app.messageCounts("lea"), { messages: 1, unread: 1, unreadQuiet: 0 });
    await assert.rejects(shelf.app.writeMessage("To whom?", {}), HttpProblem);
  });

  test("stores in files survive a restart", async () => {
    const folder = mkdtempSync(join(tmpdir(), "lantern-messages-"));
    try {
      let counts: number[] = [];
      for (let i = 0; i < 2; i++) {
        const messages = new SqliteMessageStore(join(folder, "m.db"));
        const activity = new SqliteActivityStore(join(folder, "a.db"));
        const shelf = await Shelf.open({ messages, activity });
        await shelf.write();
        await shelf.app.revokeDevice(shelf.ids.get("lea-console") ?? "");
        counts = [(await shelf.app.messageCounts("lea")).messages, (await shelf.app.activityOf("lea")).length];
        messages.close();
        activity.close();
      }
      assert.deepEqual(counts, [2, 2]);
    } finally {
      rmSync(folder, { recursive: true, force: true });
    }
  });
});

async function all<T>(items: AsyncIterable<T>): Promise<T[]> {
  const out: T[] = [];
  for await (const item of items) out.push(item);
  return out;
}

describe("the events of an account that ends (SPEC.md § 5.7, § 18)", () => {
  const since = async (shelf: Shelf, who: string): Promise<string> =>
    encodeURIComponent(String((await shelf.call(who, "GET", "/changes")).json["since"]));
  const again = async (shelf: Shelf): Promise<void> => {
    await shelf.accounts.createUser("lea", ALL);
    await shelf.pair("lea", "lea-console");
  };
  const events = (answer: Answer): [unknown, unknown][] =>
    (answer.json["events"] as Doc[]).map((e) => {
      const data = e["data"] as Doc;
      return [e["event"], data["user"] ?? data["unread"]];
    });

  for (const where of ["memory", "a file"])
    test(`an account made again reads none of the one deleted, in ${where} (L-5.7-7)`, async () => {
      const folder = mkdtempSync(join(tmpdir(), "lantern-events-"));
      const hub = where === "memory" ? new EventHub() : new SqliteEventHub(join(folder, "events.db"));
      try {
        const shelf = await Shelf.open({ events: { hub } });
        const told = async (who: string): Promise<[unknown, unknown][]> =>
          events(await shelf.call(who, "GET", `/changes?since=${old}&wait=0`));
        const old = await since(shelf, "lea");
        hub.emit("save", { save_id: "s_1" }, { user: "lea" });
        hub.emit("request", { id: "r_1" }, { user: "lea" });
        await shelf.write("lea");
        await shelf.answer({ body: "To all", everyone: true });
        assert.deepEqual(
          (await told("lea")).map(([event]) => event),
          ["save", "request", "message", "message"],
        );
        assert.ok((await told("ada")).some(([, user]) => user === "lea"));
        const place = hub.seq;

        assert.equal((await shelf.call("ada", "DELETE", "/admin/users/lea?confirm=lea")).status, 204);
        await again(shelf);
        assert.deepEqual(await told("lea"), []);
        assert.ok((await told("ada")).every(([, user]) => user !== "lea"));
        assert.deepEqual(await told("noa"), [["message", 1]]); // the announcement, to who still has it
        assert.equal(hub.seq, place);
        hub.emit("save", { save_id: "s_2" }, { user: "lea" });
        assert.deepEqual(await told("lea"), [["save", undefined]]);
      } finally {
        if (hub instanceof SqliteEventHub) hub.close();
        rmSync(folder, { recursive: true });
      }
    });

  for (const [what, end, status, code] of [
    ["revoked", (s: Shelf) => s.app.revokeDevice(s.ids.get("lea-console") as string), 401, "unauthorized"],
    [
      "frozen",
      (s: Shelf) => s.call("ada", "PATCH", "/admin/users/lea", { schema: 1, state: "frozen" }),
      403,
      "account_frozen",
    ],
    [
      "deleted and made again",
      async (s: Shelf) => {
        // As another process does it: this one is woken by the event alone
        await s.accounts.deleteUser?.("lea");
        await again(s);
        s.app.hub?.emit("save", { save_id: "s_2" }, { user: "lea" });
      },
      401,
      "unauthorized",
    ],
  ] as const)
    test(`a long poll and a stream left open end, ${what} (L-18.1-8)`, { timeout: 10_000 }, async () => {
      const shelf = await Shelf.open({ events: {} });
      const poll = shelf.request("lea", "GET", `/changes?since=${await since(shelf, "lea")}&wait=30`);
      const waiting = shelf.app.handle(poll);
      const opened = await shelf.app.handle(shelf.request("lea", "GET", "/events"));
      let streamed = "";
      const reading = (async () => {
        const { stream } = opened.body as { stream: AsyncIterable<Uint8Array> };
        for await (const chunk of stream) streamed += new TextDecoder().decode(chunk);
      })();
      await new Promise((resolve) => setTimeout(resolve, 50));
      assert.match(streamed, /event: ready/);
      await end(shelf);
      const answer = await waiting;
      assert.equal(answer.status, status);
      assert.equal(JSON.parse(new TextDecoder().decode(answer.body as Uint8Array)).code, code);
      await reading;
      assert.doesNotMatch(streamed, /"s_2"/);
    });

  // `heartbeat` is the longest silence a client may see, so the line leaves before it, not at it. 20 seconds and not the
  // least of 5, so that a slow machine keeps some seconds of margin.
  test("a stream left open says a heartbeat before its limit (L-18.1-6)", { timeout: 60_000 }, async () => {
    const shelf = await Shelf.open({ events: { heartbeat: 20 } });
    const started = performance.now();
    const opened = await shelf.app.handle(shelf.request("lea", "GET", "/events"));
    const { stream } = opened.body as { stream: AsyncIterable<Uint8Array> };
    let streamed = "";
    for await (const chunk of stream) {
      streamed += new TextDecoder().decode(chunk);
      if (streamed.includes(": heartbeat")) break;
    }
    const silence = (performance.now() - started) / 1000;
    assert.match(streamed, /: heartbeat/);
    assert.ok(silence < 20, `the heartbeat came after ${silence.toFixed(2)} s`);
  });
});

describe("the client", () => {
  test("its account and its messages, over HTTP and signed (L-5.8-8, L-5.9-8)", async () => {
    const app = await makeLantern();
    const served = await listen(app);
    const key = await DeviceKey.fromSeed(DEMO_SEED);
    const c = new NodeLanternClient(served.url, { userAgent: AGENT, token: DEMO_TOKEN, key, platform: "switch" });
    try {
      const me = await c.account();
      assert.equal(me.name, "mira");
      assert.equal(me.device.current, true);
      const now = { name: "Paper Shelf", version: "2" };
      assert.deepEqual((await c.updateCurrentDevice({ device: "Den", app: now })).app, now);
      const devices = await all(c.iterAccountDevices({ pageSize: 1 }));
      assert.deepEqual(
        devices.filter((d) => d.current).map((d) => d.device),
        ["Den"],
      );
      assert.equal((await c.accountDevices()).items.length, devices.length);
      await c.requestTitle(NEW);
      assert.deepEqual(
        (await all(c.iterAccountActivity())).map((i) => i.kind),
        ["request"],
      );
      assert.equal((await c.accountActivity()).total, 1);
      await c.eraseActivity();
      assert.deepEqual((await c.accountActivity()).items, []);
      const draft = {
        clientId: newClientId(),
        language: "en",
        subject: { kind: "title", platform: "switch", title_id: GAME },
      };
      const sent = await c.sendMessage("Hello", draft);
      assert.deepEqual(await c.sendMessage("Hello", draft), sent);
      await assert.rejects(c.sendMessage("Else", { clientId: draft.clientId }), Conflict);
      const answer = await c.sendAdminMessage("Hi", {
        clientId: newClientId(),
        user: "mira",
        replyTo: sent.id,
        author: "Ada",
      });
      assert.deepEqual(
        (await all(c.iterMessages({ pageSize: 1 }))).map((m) => m.id),
        [answer.id, sent.id],
      );
      assert.equal((await c.messages()).unread, 1);
      await c.markMessagesRead(answer.id);
      assert.equal((await c.messages()).unread, 0);
      await c.removeMessage(sent.id);
      assert.deepEqual(
        (await c.messages()).items.map((m) => m.id),
        [answer.id],
      );
      assert.equal((await all(c.iterAdminMessages({ user: "mira" }))).length, 2);
      assert.equal((await c.adminMessages()).total, 2);
      const said = await c.sendAdminMessage("All", { clientId: newClientId(), everyone: true, level: "important" });
      assert.equal(said.announcement, true);
      assert.ok((await c.serverIcon()) !== undefined);
      assert.equal(await c.signOut(), true);
      assert.equal(c.key, undefined);
      await assert.rejects(c.account(), Unauthorized);
    } finally {
      await c.close();
      app.shutdown(1);
      await served.close();
    }
  });

  test("a pairing carries the app, and a message comes on the stream", async () => {
    const shelf = await Shelf.open();
    const served = await listen(shelf.app);
    const c = new NodeLanternClient(served.url, { userAgent: AGENT, platform: "switch" });
    try {
      const pairing = await c.pair("tablet", ALL, { app: { name: "Paper Shelf", version: "2" } });
      const entry = shelf.app.desk?.waiting()[0];
      assert.deepEqual(entry?.app, { name: "Paper Shelf", version: "2" });
      await shelf.app.desk?.approve(entry as never, "lea");
      await c.waitForPairing(pairing, { sleep: async () => undefined });
      assert.equal((await c.account()).device.app?.version, "2");
      const stream = await c.events();
      const events = stream[Symbol.asyncIterator]();
      assert.equal(((await events.next()).value as ServerEvent).event, "ready"); // connected
      const made = await shelf.app.writeMessage("Hi", { user: "lea" });
      const event = (await events.next()).value as ServerEvent;
      assert.equal(event.event, "message");
      assert.deepEqual(event.data, {
        schema: 1,
        id: made.id,
        from: "server",
        level: "info",
        unread: 1,
        unread_quiet: 0,
      });
      await stream.close();
    } finally {
      await c.close();
      shelf.app.shutdown(1);
      await served.close();
    }
  });

  const refused = (status: number, code: string): Response =>
    Response.json(
      { schema: 1, status, code, title: "t", type: "about:blank" },
      { status, headers: { "Content-Type": "application/problem+json" } },
    );

  for (const [name, answer, gone] of [
    ["204", () => new Response(null, { status: 204 }), true],
    ["401", () => refused(401, "unauthorized"), true],
    ["a wrong clock", () => refused(401, "signature_expired"), false],
    ["404", () => refused(404, "not_found"), false],
    [
      "a cut",
      () => {
        throw new TypeError("cut");
      },
      false,
    ],
  ] as const)
    test(`signing out forgets the token whatever the answer: ${name} (L-5.8-8, L-5.8-9)`, async () => {
      const { client, seen } = stub(answer, { features: {} });
      assert.equal(await client.signOut(), gone);
      assert.equal(seen[0]?.method, "DELETE");
      assert.ok(seen[0]?.url.endsWith("/v1/account/devices/current"));
      assert.equal(seen[0]?.headers.get("Authorization"), "Bearer et_secret");
      await client.account().catch(() => undefined);
      assert.equal(seen.at(-1)?.headers.get("Authorization"), null);
    });

  test("what it refuses before it sends", async () => {
    const { client: c, seen } = stub(() => refused(500, "internal"), { limits: { message_size: 512 } });
    await c.handshake();
    const clientId = newClientId();
    assert.match(clientId, /^[A-Za-z0-9_-]{24}$/);
    for (const one of [
      () => c.sendMessage(" ", { clientId }),
      () => c.sendMessage("a\tb", { clientId }),
      () => c.sendMessage("é".repeat(257), { clientId }),
      () => c.sendMessage("a", { clientId: "short" }),
      () => c.sendAdminMessage("a", { clientId }),
      () => c.sendAdminMessage("a", { clientId, user: "lea", everyone: true }),
      () => c.sendAdminMessage("a", { clientId, everyone: true, replyTo: "m_1" }),
      () => c.updateCurrentDevice({}),
      () => c.updateCurrentDevice({ device: "a\nb" }),
    ])
      await assert.rejects(one, RangeError);
    assert.equal(seen.length, 0);
  });

  test("an activity of a later version is skipped (L-5.8-10)", async () => {
    const items = ["played", "save"].map((kind) => ({
      id: `a_${kind}`,
      kind,
      time: "2026-12-22T09:00:00Z",
      device: "Den",
    }));
    const { client } = stub(() => Response.json({ schema: 1, items, next: null }));
    assert.deepEqual(
      (await all(client.iterAccountActivity())).map((i) => i.kind),
      ["save"],
    );
  });
});
