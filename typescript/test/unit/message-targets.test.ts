/**
 * Messages whose readers were chosen by telemetry (SPEC.md § 5.9, § 5.10): the server's own pages choose, the message
 * says so, and whoever stops is chosen no more. The same cases as python/tests/test_message_targets.py.
 */

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { type Message, messages, validate } from "../../src/index.ts";
import {
  LanternApp,
  MemoryLibrary,
  MemoryMessageStore,
  type MessageStore,
  type StoredTelemetry,
  type TelemetryRecords,
  type TelemetrySettings,
  type WriteToConsolesOptions,
} from "../../src/server/index.ts";
import { UID } from "../demo.ts";
import { type Doc, Shelf } from "../shelf.ts";

const [SHELF, NOTES] = ["org.example.exampleshelf", "org.example.frostline-notes"];
const [CONSOLE, OTHER] = ["k7Xc2Rj9TqLw4VbZs81NfA", "Hq3mUe5YpB0dWt6KoGx9Cr"];
const [FIRST, SECOND] = ["Zk3vQ0s1T9bXhR7mWc2LpA", "b8NwYf6JrD1uEo5SaHi7Mg"];
const CLIENT_ID = "a-client-id-of-the-page";
const DAY = 86_400_000;

const document = (more: Doc = {}): Doc => ({
  schema: 1,
  consent: FIRST,
  uses: ["view", "messages"],
  refused: [],
  app: { name: "ExampleShelf", version: "2.7.0" },
  system: { model: "switch-oled", version: "23.0.1" },
  ...more,
});

interface Sent {
  who?: string;
  console?: string;
  homebrew?: string;
}

/** A server where `lea` (three devices), `noa` and an administrator, `ada`, have messages and telemetry. */
class Desk {
  readonly shelf: Shelf;
  at = Date.parse("2026-12-21T09:30:12Z");

  private constructor(shelf: Shelf) {
    this.shelf = shelf;
    this.records.now = () => new Date(this.at);
  }

  static async open(
    messages: MessageStore = new MemoryMessageStore(),
    telemetrySettings: Partial<TelemetrySettings> = { uses: ["view", "messages"] },
  ): Promise<Desk> {
    const desk = new Desk(await Shelf.open({ messages, telemetry: true, telemetrySettings }));
    await desk.shelf.pair("lea", "lea-2");
    await desk.shelf.pair("lea", "lea-3");
    return desk;
  }

  get records(): TelemetryRecords {
    return this.shelf.app.telemetry as TelemetryRecords;
  }
  id(device: string): string {
    return this.shelf.ids.get(device) as string;
  }
  async send(doc: Doc = document(), to: Sent = {}): Promise<number> {
    const { who = "lea", console: id = CONSOLE, homebrew = SHELF } = to;
    const headers = { "Lantern-Platform": "switch" };
    return (await this.shelf.call(who, "PUT", `/telemetry/${id}/${homebrew}`, doc, headers)).status;
  }
  async sent(to?: Sent, doc?: Doc): Promise<void> {
    assert.equal(await this.send(doc, to), 201);
  }
  async erase(path = ""): Promise<void> {
    assert.equal((await this.shelf.call("lea-3", "DELETE", `/telemetry${path}`)).status, 204);
  }

  choose(): Promise<StoredTelemetry[]> {
    return this.records.entries({ use: "messages" });
  }
  async write(consoles?: readonly StoredTelemetry[], options?: WriteToConsolesOptions): Promise<string[]> {
    const kept = await this.shelf.app.writeToConsoles("Hello", consoles ?? (await this.choose()), options);
    return kept.map((m) => m.id);
  }
  async messages(who = "lea-3"): Promise<Doc[]> {
    const page = await this.shelf.call(who, "GET", "/messages");
    assert.deepEqual([page.status, validate("messages", page.json)], [200, []]);
    return page.items;
  }
  /** The consoles the account's last message names; undefined when it names none, though it was chosen. */
  async targets(who?: string): Promise<[string, string][] | undefined> {
    const last = (await this.messages(who))[0];
    assert.deepEqual([last?.["targeted"], last?.["body"]], [true, "Hello"]);
    const targets = last?.["targets"] as { console: string; device: string }[] | undefined;
    return targets?.map((t): [string, string] => [t.console, t.device]).sort();
  }
}

const problem = (detail: RegExp) => (e: unknown) => {
  assert.deepEqual([(e as { status: number }).status, detail.test(String((e as Error).message))], [400, true]);
  return true;
};

describe("messages chosen by telemetry", () => {
  test("a message says that it was chosen, and for which consoles (L-5.9-48, L-5.9-50)", async () => {
    const desk = await Desk.open();
    await desk.sent();
    await desk.sent({ who: "lea-2", console: OTHER });
    await desk.sent({ who: "lea-2", console: OTHER, homebrew: NOTES }); // the same console by another of its apps
    await desk.sent({ who: "noa" }, document({ uses: ["view"] })); // shared, and not to be chosen by
    const every = await desk.records.entries();
    assert.deepEqual([every.length, (await desk.choose()).length], [4, 3]);
    assert.equal((await desk.write(every)).length, 1); // whatever it is given, that use is the agreement
    assert.deepEqual(await desk.messages("noa"), []);
    assert.deepEqual(await desk.targets("lea"), [
      [OTHER, "lea-2"],
      [CONSOLE, "lea-console"],
    ]);
    assert.deepEqual(await desk.targets("lea-2"), await desk.targets("lea"));
    const page = await desk.shelf.call("ada", "GET", "/admin/messages");
    assert.deepEqual([validate("admin-messages", page.json), page.items[0]?.["targeted"]], [[], true]);
    const [last] = await desk.messages();
    assert.equal(messages.shown(last as unknown as Message, {}).stop, true);
    await desk.shelf.app.writeMessage("Everyone", { everyone: true });
    const [everyone] = await desk.messages();
    assert.deepEqual([everyone?.["targeted"], everyone?.["targets"]], [undefined, undefined]);
  });

  test("each account has its own message, and the same send again is the same ones", async () => {
    const desk = await Desk.open();
    await desk.sent();
    await desk.sent({ who: "noa", console: OTHER });
    await desk.shelf.app.setMessageParts(true);
    const options = { clientId: CLIENT_ID, level: "quiet", author: "Ada" };
    const made = await desk.write(undefined, options);
    assert.equal(made.length, 2);
    assert.deepEqual(await desk.targets(), [[CONSOLE, "lea-console"]]);
    assert.deepEqual(await desk.targets("noa"), [[OTHER, "noa-console"]]);
    const [mine] = await desk.messages();
    assert.deepEqual([mine?.["level"], mine?.["author"]], ["quiet", "Ada"]);
    assert.deepEqual(await desk.write(undefined, options), made);
    await assert.rejects(desk.write(undefined, { clientId: CLIENT_ID }), { status: 409, code: "conflict" });
    await assert.rejects(desk.write(undefined, { clientId: "short" }), problem(/client_id/));
    await assert.rejects(desk.write(undefined, { level: "loud" }), problem(/level/));
    assert.deepEqual([(await desk.messages()).length, await desk.write([])], [1, []]);
  });

  test("a send cut short is finished by the same one", async () => {
    const desk = await Desk.open();
    await desk.sent();
    await desk.sent({ who: "noa", console: OTHER });
    const chosen = await desk.choose();
    const first = await desk.write(
      chosen.filter((e) => e.user === "lea"),
      { clientId: CLIENT_ID },
    );
    const both = await desk.write(chosen, { clientId: CLIENT_ID });
    assert.deepEqual([both.length, both[0]], [2, first[0]]);
    assert.deepEqual([(await desk.messages()).length, (await desk.messages("noa")).length], [1, 1]);
  });

  const stops: Record<string, (desk: Desk) => Promise<unknown>> = {
    "the use": (d) => d.erase(`/${CONSOLE}/${SHELF}/messages`),
    "the last use": async (d) => {
      await d.erase(`/${CONSOLE}/${SHELF}/view`);
      await d.erase(`/${CONSOLE}/${SHELF}/messages`);
    },
    "the entry": (d) => d.erase(`/${CONSOLE}/${SHELF}`),
    all: (d) => d.erase(),
    "a new document without it": (d) => d.send(document({ uses: ["view"], consent: SECOND })),
    "signing out": (d) => d.shelf.call("lea", "DELETE", "/account/devices/current"),
    "the device revoked": (d) => d.shelf.app.revokeDevice(d.id("lea-console")),
    "the device revoked, not through the app": async (d) => d.shelf.accounts.revoke(d.id("lea-console")),
    "the owner": (d) => d.records.setSettings({ uses: ["view"] }),
    "its age": async (d) => {
      d.at += 200 * DAY;
    },
  };
  for (const [how, stop] of Object.entries(stops))
    test(`a console that stops is chosen no more: ${how} (L-5.9-51)`, async () => {
      const desk = await Desk.open();
      await desk.sent();
      const prepared = await desk.choose();
      await desk.write();
      assert.deepEqual(await desk.targets(), [[CONSOLE, "lea-console"]]);
      await stop(desk);
      assert.equal(await desk.targets(), undefined); // the message stays, without it
      const all = await desk.shelf.call("ada", "GET", "/admin/messages");
      assert.deepEqual([all.items[0]?.["targeted"], all.items[0]?.["targets"]], [true, undefined]);
      assert.deepEqual([await desk.write(prepared), (await desk.messages()).length], [[], 1]);
    });

  test("only what stopped is taken out (L-5.9-51)", async () => {
    const desk = await Desk.open();
    await desk.sent();
    await desk.sent({ homebrew: NOTES });
    await desk.sent({ who: "lea-2", console: OTHER });
    await desk.sent({ who: "noa" }); // the same id, for another account
    await desk.write();
    await desk.erase(`/${CONSOLE}/${SHELF}/view`); // not the use
    await desk.erase(`/${CONSOLE}/${SHELF}/messages`); // by one app: the other still lets it be chosen
    assert.deepEqual(await desk.targets(), [
      [OTHER, "lea-2"],
      [CONSOLE, "lea-console"],
    ]);
    await desk.erase(`/${CONSOLE}/${NOTES}`);
    assert.deepEqual(await desk.targets(), [[OTHER, "lea-2"]]);
    assert.deepEqual(await desk.targets("noa"), [[CONSOLE, "noa-console"]]);
  });

  test("an agreement made anew is another choice", async () => {
    const desk = await Desk.open();
    await desk.sent();
    const prepared = await desk.choose();
    await desk.write();
    await desk.erase();
    await desk.sent({}, document({ consent: SECOND }));
    assert.deepEqual([await desk.targets(), await desk.write(prepared)], [undefined, []]);
    assert.equal((await desk.write()).length, 1);
    assert.deepEqual(await desk.targets(), [[CONSOLE, "lea-console"]]);
  });

  test("an account deleted gets nothing", async () => {
    const store = new MemoryMessageStore();
    const desk = await Desk.open(store);
    await desk.sent();
    const prepared = await desk.choose();
    await desk.write();
    assert.equal((await desk.shelf.call("ada", "DELETE", "/admin/users/lea?confirm=lea")).status, 204);
    assert.deepEqual([await desk.write(prepared), store.targets().size], [[], 0]);
  });

  test("a message names 64 consoles at most", async () => {
    const desk = await Desk.open(undefined, { uses: ["messages"], entries: 70 });
    for (let n = 10; n < 76; n++)
      await desk.sent({ console: `${CONSOLE.slice(0, -2)}${n}` }, document({ uses: ["messages"] }));
    assert.equal((await desk.write()).length, 1);
    assert.equal((await desk.targets())?.length, 64);
  });

  test("a server started again without its telemetry shares nothing any more", async () => {
    const store = new MemoryMessageStore();
    const desk = await Desk.open(store);
    await desk.sent();
    const chosen = await desk.choose();
    const [made] = await desk.write(chosen);
    assert.equal(store.targets("lea").get(made ?? "")?.[0]?.device, "lea-console");
    const without = new LanternApp(new MemoryLibrary(), {
      uid: UID,
      name: "Without",
      accounts: desk.shelf.accounts,
      messages: store,
    });
    await without.handle(desk.shelf.request("lea", "GET", "/messages"));
    assert.deepEqual([...store.targets()], [[made, []]]);
    await assert.rejects(without.writeToConsoles("Hello", chosen), TypeError);
  });

  test("a console that stops while its message is written is not named by it (L-5.9-51)", async () => {
    const desk = await Desk.open();
    await desk.sent();
    const chosen = await desk.choose();
    const accounts = desk.shelf.accounts;
    const user = accounts.user.bind(accounts);
    let stopped: Promise<void> | undefined;
    accounts.user = async (name) => {
      // The console was found to share still, and its message is not kept yet.
      stopped ??= desk.records.stop("lea");
      await new Promise((done) => setTimeout(done, 20));
      return user(name);
    };
    const made = await desk.write(chosen);
    accounts.user = user;
    await stopped;
    assert.deepEqual([made.length, await desk.targets()], [1, undefined]);
  });

  test("writing while consoles stop, over stores that answer later: nobody waits for ever (L-5.9-51)", async () => {
    const memory = new MemoryMessageStore();
    const later = new Proxy(memory, {
      get(target, name) {
        const method = Reflect.get(target, name, target) as (...args: unknown[]) => unknown;
        return async (...args: unknown[]) => {
          await new Promise((done) => setImmediate(done));
          return method.apply(target, args);
        };
      },
    });
    const desk = await Desk.open(later as unknown as MessageStore);
    let written = 0;
    const stop = async (): Promise<void> => {
      for (let n = 0; n < 40; n++) {
        await desk.sent();
        await new Promise((done) => setTimeout(done, n % 5));
        await desk.erase(`/${CONSOLE}/${SHELF}/view`);
        await desk.records.stop("lea");
        assert.equal(await desk.send(), 410);
        await desk.records.forget("lea");
      }
    };
    const write = async (): Promise<void> => {
      for (let n = 0; n < 40; n++) {
        written += (await desk.write()).length;
        await desk.messages("lea-2");
      }
    };
    await Promise.all([stop(), write(), write()]);
    assert.ok(written > 0);
    assert.deepEqual(
      [...memory.targets().values()].filter((t) => t.length > 0),
      [],
    );
  });
});
