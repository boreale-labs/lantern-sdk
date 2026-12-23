/**
 * Telemetry (SPEC.md § 5.10): the vectors, what an app asks and sends, the server called directly, its stores, and the
 * client. The same cases as python/tests/test_telemetry.py.
 */

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, describe, test } from "node:test";
import { Worker } from "node:worker_threads";
import {
  Agreement,
  DeviceKey,
  DocumentError,
  Gone,
  type HandshakeTelemetry,
  LanternClient,
  LanternError,
  NewerSchema,
  NotFound,
  readTelemetryEntry,
  type Telemetry,
  type TelemetryEntry,
  type TelemetryPlay,
  telemetry as tm,
  validate,
} from "../../src/index.ts";
import { NodeLanternClient, SqliteTelemetryStore, StoreSchemaError } from "../../src/node/index.ts";
import { writeAhead } from "../../src/node/sqlite.ts";
import {
  LanternApp,
  listen,
  MemoryLibrary,
  MemoryTelemetryStore,
  type StoredTelemetry,
  type TelemetryHistory,
  type TelemetryRecords,
  type TelemetrySettings,
  type TelemetryStore,
  telemetrySettings,
} from "../../src/server/index.ts";
import { DEMO_SEED, DEMO_TOKEN, makeLantern, UID } from "../demo.ts";
import { AGENT, vectors } from "../helpers.ts";
import { type Answer, type Doc, GAME as RATED, Shelf, stub } from "../shelf.ts";

type Kept = { sections: string[]; uses: string[]; history_days?: number | null };
const VECTORS = vectors<{
  sent: Record<string, Telemetry>;
  minutes: { name: string; document: string; title_id: string; week: string; minutes: number | null; whole: boolean }[];
  plans: {
    name: string;
    telemetry: HandshakeTelemetry;
    history_days: number | null;
    agreed: Doc | null;
    ask: Kept | null;
    send: Kept | null;
  }[];
  documents: { name: string; document: unknown; kept?: Doc; status?: number; code?: string }[];
  entries: { name: string; entry: Doc & { uses: string[]; telemetry: Doc } }[];
}>("telemetry");
const [SHELF, NOTES] = ["org.example.exampleshelf", "org.example.frostline-notes"];
const [CONSOLE, OTHER] = ["k7Xc2Rj9TqLw4VbZs81NfA", "Hq3mUe5YpB0dWt6KoGx9Cr"];
const [FIRST, SECOND] = ["Zk3vQ0s1T9bXhR7mWc2LpA", "b8NwYf6JrD1uEo5SaHi7Mg"];
const GAME = "0100ABCD00010000";
const MONDAY = Date.parse("2026-12-21T09:30:12Z"); // of 2026-W52
const DAY = 86_400_000;
const APP = { name: "ExampleShelf", version: "2.7.0" };
const SYSTEM = { model: "switch-oled", version: "23.0.1" };
const HISTORY = { uses: ["view", "history"], history_days: 365 };
const ONE = `/${CONSOLE}/${SHELF}`;
const LEA = { user: "lea", console: CONSOLE, homebrew: SHELF };

const folder = mkdtempSync(join(tmpdir(), "lantern-telemetry-"));
after(() => {
  try {
    rmSync(folder, { recursive: true, force: true });
  } catch {
    // Windows refuses to delete a file a store of a test left open; the system's temporary folder is cleaned anyway.
  }
});
let counter = 0;
const file = (): string => {
  const own = join(folder, String(++counter));
  mkdirSync(own);
  return join(own, "telemetry.db");
};

// What an app asks and sends, by the vectors.

const kept = (c: tm.Choice | undefined): Kept | null =>
  c === undefined
    ? null
    : {
        sections: [...c.sections],
        uses: [...c.uses],
        ...(c.uses.includes("history") ? { history_days: c.historyDays } : {}),
      };

describe("what an app asks and sends (SPEC.md § 5.10)", () => {
  for (const v of VECTORS.minutes)
    test(`the minutes of a week: ${v.name} (L-5.10-17)`, () => {
      const document = VECTORS.sent[v.document] as Telemetry;
      assert.deepEqual(tm.minutesPlayed(document, v.title_id, v.week), {
        minutes: v.minutes ?? undefined,
        whole: v.whole,
      });
    });

  // Those of the use `rankings` wait for it here: this library does not know it yet, and asks nothing of it (L-5.10-4).
  for (const v of VECTORS.plans.filter((p) => !p.telemetry.uses.includes("rankings")))
    test(`the plan: ${v.name} (L-5.10-4, L-5.10-6, L-5.10-10)`, () => {
      const agreed = v.agreed !== null ? Agreement.fromJSON({ consent: FIRST, ...v.agreed }) : undefined;
      const found = tm.plan(v.telemetry, v.history_days, agreed);
      assert.deepEqual([kept(found.ask), kept(found.send)], [v.ask, v.send]);
    });

  for (const v of VECTORS.documents)
    test(`the document: ${v.name} (L-5.10-15, L-5.10-20, L-5.10-21)`, () => {
      if (v.kept !== undefined) assert.deepEqual({ schema: 1, ...tm.read(v.document) }, v.kept);
      else {
        assert.deepEqual([v.status, v.code], [400, "bad_request"]);
        assert.throws(() => tm.read(v.document), DocumentError);
      }
    });

  for (const { name, entry } of VECTORS.entries)
    test(`the entry: ${name} (L-5.10-43)`, () => {
      const found = readTelemetryEntry(entry);
      assert.deepEqual([found.uses, found.telemetry?.uses], [entry.uses, entry.uses]);
      assert.deepEqual(validate("telemetry-entry", entry), []);
      // A document that is sent needs a use.
      assert.equal(validate("telemetry", { schema: 1, ...entry.telemetry }).length === 0, entry.uses.length > 0);
    });

  const OFFER = { sections: ["system", "apps", "play"], uses: ["view", "statistics", "history"] };

  test("what was refused is not asked again; a new consent only for a yes (L-5.10-9, L-5.10-10, L-5.10-14)", () => {
    const first = tm.plan(OFFER, 30);
    assert.equal(first.send, undefined);
    const none = first.answered();
    assert.equal(none.consent, undefined);
    const quiet = tm.plan(OFFER, 30, none);
    assert.deepEqual([quiet.ask, quiet.send], [undefined, undefined]);

    const some = first.answered({ sections: ["system"], uses: ["view", "history"] });
    assert.match(some.consent ?? "", tm.CONSENT);
    const then = tm.plan(OFFER, 30, some);
    assert.equal(then.ask, undefined);
    assert.deepEqual(then.refused, ["apps", "play"]);
    assert.deepEqual(then.send, { sections: ["system"], uses: ["view", "history"], historyDays: 30 });

    const more = tm.plan(OFFER, null, some); // the history is now kept without a limit
    assert.deepEqual(more.ask, { sections: [], uses: ["history"], historyDays: null });
    assert.deepEqual(more.send, then.send, "until they answer, as it was");
    const refused = more.answered();
    assert.equal(refused.consent, some.consent);
    assert.equal(tm.plan(OFFER, null, refused).ask, undefined);
    assert.equal(refused.historyDays, 30);
    const accepted = more.answered({ uses: ["history"] });
    assert.notEqual(accepted.consent, some.consent);
    assert.deepEqual(tm.plan(OFFER, null, accepted).send, {
      sections: ["system"],
      uses: ["view", "history"],
      historyDays: null,
    });
    assert.throws(() => then.answered({ uses: ["view"] }), /nothing to ask/);
    assert.throws(() => first.answered({ uses: ["messages"] }), /only what the user was asked/);
  });

  test("an agreement is kept as JSON", () => {
    const first = tm.plan(OFFER, null);
    for (const agreed of [
      new Agreement(),
      first.answered(),
      first.answered({ sections: ["system"], uses: ["view"] }),
      first.answered({ sections: ["system"], uses: ["view", "history"] }),
      tm
        .plan(OFFER, 30)
        .answered({ sections: ["apps"], uses: ["statistics", "history"] })
        .without("history"),
    ])
      assert.deepEqual(Agreement.fromJSON(JSON.parse(JSON.stringify(agreed))), agreed);
    const kept = first.answered({ sections: ["system"], uses: ["view"] }).toJSON();
    assert.throws(() => Agreement.fromJSON({ ...kept, schema: 2 }), NewerSchema);
    assert.throws(() => Agreement.fromJSON({ schema: 2 }), NewerSchema);
    for (const bad of [
      {},
      [],
      { ...kept, consent: "short" },
      { ...kept, uses: ["view", "view"] },
      { ...kept, history_days: -1 },
    ])
      assert.throws(() => Agreement.fromJSON(bad), DocumentError, JSON.stringify(bad));
  });

  test("what was stopped is the user's own choice (L-5.10-11, L-5.10-32)", () => {
    const agreed = tm.plan(OFFER, 30).answered({ sections: ["system", "play"], uses: ["view", "history"] });
    const after = agreed.taking({ stopped: ["play", "history"] } as unknown as TelemetryEntry);
    assert.deepEqual(
      [after.sections, after.uses, after.historyDays, after.consent],
      [["system"], ["view"], 0, agreed.consent],
    );
    assert.equal(tm.plan(OFFER, 30, after).ask, undefined);
    const over = tm.plan(OFFER, 30, agreed.ended());
    assert.deepEqual([over.ask, over.send], [undefined, undefined]);
  });

  test("a document holds what was agreed to alone (L-5.10-4, L-5.10-16)", () => {
    const agreed = tm.plan(OFFER, null).answered({ sections: ["system", "apps"], uses: ["view", "history"] });
    const planned = tm.plan(OFFER, null, agreed);
    const play = { first_week: "2026-W52", last_week: "2026-W52", titles: [] };
    const made = tm.document(planned, APP, { system: SYSTEM, apps: [], homebrew: [{ name: "Radio" }], play });
    assert.deepEqual(made, {
      schema: 1,
      consent: agreed.consent,
      uses: ["view", "history"],
      history_days: null,
      refused: ["play"],
      app: APP,
      system: SYSTEM,
      apps: [],
    });
    assert.deepEqual(validate("telemetry", made), []);
    const unread = tm.document(planned, APP, { system: SYSTEM, apps: undefined });
    assert.equal("apps" in (unread ?? {}), false, "not known is not empty");
    assert.equal(tm.document(tm.plan(OFFER, null), APP, { system: SYSTEM }), undefined);
    assert.throws(() => tm.document(planned, APP, { system: { version: "x".repeat(65) } }), /version/);
  });

  test("weeks and ids", () => {
    assert.deepEqual(
      [tm.weekOf(new Date(2026, 11, 21)), tm.weekOf(new Date(2027, 0, 3, 23))],
      ["2026-W52", "2026-W53"],
    );
    assert.equal(tm.weekOf(new Date(2027, 0, 4)), "2027-W01");
    assert.equal(tm.weekStart("2026-W52"), "2026-12-21");
    assert.equal(tm.weekStart("0001-W01"), "0001-01-01");
    for (const bad of ["2026-W54", "2027-W53", "2026-W00", "0000-W10", "2026-W52\n", "2026-12-21", undefined])
      assert.equal(tm.weekStart(bad), undefined, bad);
    assert.deepEqual(tm.weeksBetween("2026-W52", "2027-W01"), ["2026-W52", "2026-W53", "2027-W01"]);
    const ids = new Set(Array.from({ length: 50 }, tm.newConsoleId));
    assert.equal(ids.size, 50);
    for (const id of ids) assert.match(id, tm.CONSOLE_ID);
  });
});

// The server.

function document(changes: Doc = {}): Doc {
  const out: Doc = {
    schema: 1,
    consent: FIRST,
    uses: ["view", "messages"],
    refused: [],
    app: APP,
    system: SYSTEM,
    apps: [{ title_id: GAME, app_id: GAME, type: "base", version_code: 0 }],
    play: {
      first_week: "2026-W51",
      last_week: "2026-W52",
      partial: ["2026-W52"],
      titles: [{ title_id: GAME, weeks: { "2026-W51": 340, "2026-W52": 20 } }],
    },
    ...changes,
  };
  return Object.fromEntries(Object.entries(out).filter(([, v]) => v !== undefined));
}

interface Sent {
  who?: string;
  console?: string;
  homebrew?: string;
  platform?: string | null;
}

/** A server with `lea` (two consoles, and one without the scope) and `noa`, its clock in the test's hands. */
class Desk {
  readonly shelf: Shelf;
  readonly store: TelemetryStore;
  at = MONDAY;

  private constructor(shelf: Shelf, store: TelemetryStore) {
    this.shelf = shelf;
    this.store = store;
    this.records.now = () => new Date(this.at);
  }

  static async open(store: TelemetryStore, settings: Partial<TelemetrySettings> = {}): Promise<Desk> {
    const telemetrySettings = { uses: tm.USES, ...settings };
    const desk = new Desk(await Shelf.open({ telemetry: store, telemetrySettings }), store);
    await desk.shelf.pair("lea", "lea-2");
    await desk.shelf.pair("lea", "deck", ["library"]);
    return desk;
  }

  get records(): TelemetryRecords {
    return this.shelf.app.telemetry as TelemetryRecords;
  }
  id(device: string): string {
    return this.shelf.ids.get(device) as string;
  }

  call(who: string | undefined, method: string, path = "", body?: unknown): Promise<Answer> {
    return this.shelf.call(who, method, `/telemetry${path}`, body);
  }
  send(doc: Doc = document(), to: Sent = {}): Promise<Answer> {
    const { who = "lea", console: id = CONSOLE, homebrew = SHELF, platform = "switch" } = to;
    const headers: Record<string, string> = platform !== null ? { "Lantern-Platform": platform } : {};
    return this.shelf.call(who, "PUT", `/telemetry/${id}/${homebrew}`, doc, headers);
  }
  async sent(status: number, doc?: Doc, to?: Sent): Promise<Doc> {
    const r = await this.send(doc, to);
    assert.equal(r.status, status, JSON.stringify(r.json));
    assert.deepEqual(validate("telemetry-entry", r.json), []);
    return r.json;
  }
  async refused(status: number, code: string, doc?: Doc, to?: Sent): Promise<Answer> {
    const r = await this.send(doc, to);
    assert.deepEqual([r.status, r.code], [status, code], JSON.stringify([doc, to]));
    return r;
  }
  async items(who = "lea"): Promise<Doc[]> {
    const r = await this.call(who, "GET");
    assert.equal(r.status, 200);
    assert.deepEqual(validate("telemetry-entries", r.json), []);
    return r.items;
  }
  async entry(path = ONE): Promise<Doc> {
    const r = await this.call("lea", "GET", path);
    assert.equal(r.status, 200, JSON.stringify(r.json));
    assert.deepEqual(validate("telemetry-entry", r.json), []);
    return r.json;
  }
  async erase(path = "", who = "lea"): Promise<number> {
    return (await this.call(who, "DELETE", path)).status;
  }
  async hello(who?: string): Promise<{ features: Doc; limits: Doc; telemetry?: Doc }> {
    const { json } = await this.shelf.call(who, "GET", "/");
    return json as unknown as { features: Doc; limits: Doc; telemetry?: Doc };
  }
  /** All that the store holds, as text. */
  async everything(): Promise<string> {
    const out: unknown[] = [];
    for (const e of await this.store.entries())
      out.push([e, await this.store.document(e), await this.store.history(e)]);
    return JSON.stringify(out);
  }
}

describe("telemetry, its owner's settings", () => {
  test("off until its owner names a use: at 0, nothing said of it, and 404 on every route (L-5.10-1, L-5.10-3)", async () => {
    const desk = await Desk.open(new MemoryTelemetryStore(), { uses: [] });
    const said = await desk.hello("lea");
    assert.equal(said.features["telemetry"], 0);
    assert.equal("telemetry" in said, false);
    assert.deepEqual(
      Object.keys(said.limits).filter((k) => k.startsWith("telemetry")),
      [],
    );
    const statuses = [(await desk.call("lea", "GET")).status, (await desk.send()).status, await desk.erase()];
    assert.deepEqual(statuses, [404, 404, 404]);
  });

  test("announced in the specification's order; no limit to the history, none said (L-5.10-1, L-5.10-35)", async () => {
    const desk = await Desk.open(new MemoryTelemetryStore(), {
      uses: ["history", "view"],
      sections: ["play", "system"],
      days: 90,
      historyDays: null,
    });
    const said = await desk.hello("lea");
    assert.deepEqual(validate("handshake", said), []);
    assert.deepEqual(said.telemetry, { sections: ["system", "play"], uses: ["view", "history"] });
    assert.deepEqual([said.limits["telemetry_size"], said.limits["telemetry_days"]], [1 << 20, 90]);
    assert.equal("telemetry_history_days" in said.limits, false);
    await desk.records.setSettings({ historyDays: 7 });
    assert.equal((await desk.hello("lea")).limits["telemetry_history_days"], 7);
    await desk.records.setSettings({ uses: ["view"] });
    assert.equal("telemetry_history_days" in (await desk.hello("lea")).limits, false);
    for (const who of ["deck", undefined]) {
      const other = await desk.hello(who);
      assert.deepEqual([other.features["telemetry"], "telemetry" in other], [0, false]);
    }
  });

  test("settings that say what they may not", async () => {
    for (const bad of [
      { uses: ["history"] },
      { uses: ["view", "sale"] },
      { uses: "view" as unknown as string[] },
      { sections: ["serial"] },
      { size: 1 << 15 },
      { size: (4 << 20) + 1 },
      { days: 29 },
      { days: 367 },
      { days: 30.5 },
      { historyDays: 0 },
      { entries: 0 },
    ])
      assert.throws(() => telemetrySettings(bad), /telemetry/, JSON.stringify(bad));
    const desk = await Desk.open(new MemoryTelemetryStore());
    const before = desk.records.settings;
    await assert.rejects(desk.records.setSettings({ days: 5 }), RangeError);
    assert.equal(desk.records.settings, before);
  });

  test("telemetry needs accounts, and settings a store", async () => {
    const init = { uid: UID, name: "Bare shelf" };
    const library = new MemoryLibrary({ families: ["library"] });
    assert.throws(() => new LanternApp(library, { ...init, telemetry: true }), /give accounts too/);
    assert.throws(() => new LanternApp(library, { ...init, telemetrySettings: {} }), /needs telemetry/);
  });
});

const stores: [string, () => TelemetryStore][] = [
  ["memory", () => new MemoryTelemetryStore()],
  ["sqlite", () => new SqliteTelemetryStore(file())],
];

for (const [kind, make] of stores) {
  const opened: TelemetryStore[] = [];
  after(() => {
    for (const store of opened) if (store instanceof SqliteTelemetryStore) store.close();
  });
  const store = (): TelemetryStore => {
    const made = make();
    opened.push(made);
    return made;
  };

  describe(`telemetry kept by the server (${kind})`, () => {
    test("the account's own, and nobody else's (L-5.10-25)", async () => {
      const desk = await Desk.open(store());
      await desk.sent(201);
      assert.deepEqual(
        [(await desk.call("deck", "GET")).status, (await desk.call(undefined, "GET")).status],
        [403, 401],
      );
      assert.equal(((await desk.shelf.call("lea", "GET", "/account")).json["totals"] as Doc)["telemetry"], 1);
      assert.deepEqual(await desk.items("noa"), []);
      assert.equal((await desk.call("noa", "GET", ONE)).status, 404);
      const erased = [];
      for (const path of [`${ONE}/view`, ONE, ""]) erased.push(await desk.erase(path, "noa"));
      assert.deepEqual(erased, [404, 204, 204]);
      assert.equal((await desk.items("lea-2")).length, 1);
    });

    test("kept whole, in place of the last, without what is not defined (L-5.10-16, L-5.10-21, L-5.10-22)", async () => {
      const desk = await Desk.open(store(), { uses: ["view"] });
      const odd = document({ serial: "fictional", system: { model: "switch-oled", serial: "fictional" } });
      let got = await desk.sent(201, odd);
      assert.deepEqual(got["uses"], ["view"]);
      assert.deepEqual(got["sections"], ["system", "apps", "play"]);
      assert.equal(got["received"], "2026-12-21T09:30:00Z");
      assert.deepEqual(
        [got["device"], got["device_id"], got["platform"]],
        ["lea-console", desk.id("lea-console"), "switch"],
      );
      assert.equal((await desk.everything()).includes("fictional"), false);
      const { telemetry, ...entry } = await desk.entry();
      assert.deepEqual(entry, got);
      const { schema, consent, uses, refused, ...shown } = telemetry as Doc;
      assert.deepEqual([schema, consent, uses, refused, shown["play"]], [1, FIRST, ["view"], [], document()["play"]]);
      assert.equal(got["size"], JSON.stringify(shown).length);
      got = await desk.sent(200, document({ play: undefined, apps: [] }));
      assert.deepEqual(got["sections"], ["system", "apps"]);
      assert.deepEqual(((await desk.entry())["telemetry"] as Doc)["apps"], []);
      assert.equal((await desk.items()).length, 1);
    });

    test("one for each console and app, the last received first, and none dropped for the bound", async () => {
      const desk = await Desk.open(store(), { entries: 3 });
      for (const to of [{}, { console: OTHER }, { homebrew: NOTES }]) await desk.sent(201, undefined, to);
      await desk.sent(200);
      assert.deepEqual(
        (await desk.items()).map((i) => [i["console"], i["homebrew"]]),
        [
          [CONSOLE, SHELF],
          [CONSOLE, NOTES],
          [OTHER, SHELF],
        ],
      );
      const page = await desk.call("lea", "GET", "?page_size=2");
      const rest = await desk.call("lea", "GET", `?page_size=2&cursor=${page.json["next"]}`);
      assert.deepEqual([page.json["total"], page.items.length, rest.items.length, rest.json["next"]], [3, 2, 1, null]);
      await desk.refused(413, "too_large", undefined, { console: OTHER, homebrew: NOTES });
      await desk.sent(200);
      assert.equal(await desk.erase(), 204);
      assert.deepEqual(await desk.items(), []);
    });

    test("documents sent at once are kept one after the other", async () => {
      const desk = await Desk.open(store(), { entries: 2 });
      await desk.hello("lea"); // the first request of a device writes when it came, and would be passed by the others
      const answers = await Promise.all(
        [{}, { console: OTHER }, { homebrew: NOTES }, {}].map((to) => desk.send(document(HISTORY), to)),
      );
      assert.deepEqual(answers.map((a) => a.status).sort(), [200, 201, 201, 413]);
      assert.equal((await desk.items()).length, 2);
    });

    test("what is not taken changes nothing (L-5.10-20, L-5.10-23)", async () => {
      const desk = await Desk.open(store(), { uses: ["view", "history"], size: 1 << 16 });
      await desk.sent(201, document({ uses: ["view"] }));
      const before = await desk.everything();
      await desk.refused(400, "bad_request", undefined, { platform: null });
      await desk.refused(400, "bad_request", undefined, { console: "short" });
      await desk.refused(400, "bad_request", undefined, { homebrew: "frostline" });
      await desk.refused(400, "bad_request", document({ consent: "short" }));
      await desk.refused(400, "bad_request", document({ uses: ["view", "history"] }));
      await desk.refused(403, "forbidden", document({ uses: ["messages"] }));
      await desk.refused(413, "too_large", document({ homebrew: Array(400).fill({ name: "x".repeat(200) }) }));
      await desk.refused(422, "unsupported_schema", document({ schema: 2 }));
      assert.equal(await desk.everything(), before);
      const r = await desk.refused(400, "bad_request", document({ system: { version: "Mira\u0007" } }));
      assert.equal(JSON.stringify(r.json).includes("Mira"), false, "a refusal does not say back what it was sent");
    });

    test("a cap hides its games (L-5.10-26)", async () => {
      const desk = await Desk.open(store());
      const unknown = "0100FFFFFFFF0000";
      const games = [RATED, unknown];
      await desk.sent(
        201,
        document({
          apps: games.map((t) => ({ title_id: t, app_id: t, type: "base", version_code: 0 })),
          play: { ...(document()["play"] as Doc), titles: games.map((t) => ({ title_id: t, weeks: {} })) },
        }),
      );
      const seen = async (): Promise<unknown[]> => {
        const { apps, play } = (await desk.entry())["telemetry"] as Telemetry;
        return [apps?.map((a) => a.title_id), play?.titles.map((t) => t.title_id)];
      };
      assert.deepEqual(await seen(), [games, games]);
      await desk.shelf.accounts.updateDevice(desk.id("lea-console"), { ratingCap: { age: 0 } });
      assert.deepEqual(await seen(), [[unknown], [unknown]]);
    });

    test("a choice stopped, for as long as the agreement is the same (L-5.10-28, L-5.10-30)", async () => {
      const desk = await Desk.open(store());
      await desk.sent(201);
      for (const choice of ["messages", "play", "play"]) assert.equal(await desk.erase(`${ONE}/${choice}`), 204);
      assert.equal((await desk.everything()).includes(":340"), false);
      for (let i = 0; i < 2; i++) {
        const entry = await desk.entry();
        assert.deepEqual(
          [entry["uses"], entry["sections"], entry["stopped"]],
          [["view"], ["system", "apps"], ["messages", "play"]],
        );
        await desk.sent(200);
      }
      const entry = await desk.sent(200, document({ consent: SECOND }));
      assert.deepEqual([entry["stopped"], entry["uses"]], [[], ["view", "messages"]]);
      assert.equal(await desk.erase(`${ONE}/unknown_choice`), 404);
      assert.equal(await desk.erase(`/${OTHER}/${SHELF}/view`), 404);
    });

    test("the last use stopped is all of it (L-5.10-29, L-5.10-31)", async () => {
      const desk = await Desk.open(store());
      await desk.sent(201, document({ uses: ["view", "downloads"] }));
      assert.equal(await desk.erase(`${ONE}/view`), 204);
      assert.deepEqual([await desk.items(), await desk.everything()], [[], "[]"]);
      await desk.refused(410, "gone");
      assert.deepEqual(await desk.items(), []);
      await desk.sent(201, document({ consent: SECOND }));
      assert.deepEqual([await desk.erase(ONE), await desk.erase(ONE)], [204, 204]);
      await desk.refused(410, "gone", document({ consent: SECOND }));
    });

    test("a device gone takes its telemetry, another's stays (L-5.10-33)", async () => {
      const desk = await Desk.open(store());
      await desk.sent(201);
      await desk.sent(201, undefined, { who: "lea-2", console: OTHER });
      assert.equal((await desk.shelf.call("lea", "DELETE", "/account/devices/current")).status, 204);
      assert.deepEqual(
        (await desk.store.entries()).map((e) => e.console),
        [OTHER],
        "at once, before anything is read",
      );
      await desk.refused(410, "gone", undefined, { who: "lea-2" });
      await desk.shelf.accounts.revoke(desk.id("lea-2")); // not through the app
      await desk.records.sweep();
      assert.deepEqual(await desk.store.entries(), []);
      assert.equal(await desk.store.ended({ ...LEA, console: OTHER }), FIRST);
    });

    test("a document of a device revoked while it was sent is not kept (L-5.10-33)", async () => {
      const desk = await Desk.open(store());
      const doc = tm.read(document());
      const from = { platform: "switch", device: "Gone", deviceId: "d_gone" };
      await assert.rejects(desk.records.put(LEA, doc, from), { status: 401, code: "unauthorized" });
      assert.deepEqual(await desk.store.entries(), []);
    });

    test("an account deleted leaves nothing, even what it stopped (L-5.10-33)", async () => {
      const desk = await Desk.open(store());
      await desk.sent(201);
      await desk.sent(201, undefined, { console: OTHER });
      await desk.erase(`/${OTHER}/${SHELF}`);
      assert.equal((await desk.shelf.call("ada", "DELETE", "/admin/users/lea?confirm=lea")).status, 204);
      assert.deepEqual(await desk.store.entries(), []);
      assert.equal(await desk.store.ended({ ...LEA, console: OTHER }), undefined);
      await desk.shelf.accounts.createUser("lea", ["library", "account"]);
      await desk.shelf.pair("lea", "lea-console");
      await desk.sent(201);
      await desk.shelf.accounts.deleteUser?.("lea"); // not through the app
      await desk.records.sweep();
      assert.deepEqual(await desk.store.entries(), []);
      assert.equal(await desk.store.ended(LEA), undefined);
    });

    test("turned off, it is still read and erased by its user, then at 0 (L-5.10-5)", async () => {
      const desk = await Desk.open(store());
      await desk.sent(201);
      await desk.records.setSettings({ uses: [] });
      const said = await desk.hello("lea");
      assert.deepEqual([said.features["telemetry"], said.telemetry?.["uses"]], [1, []]);
      assert.deepEqual([(await desk.entry())["uses"], await desk.records.entries({ use: "view" })], [[], []]);
      assert.deepEqual((await desk.entry())["telemetry"], document({ uses: [] }));
      await desk.refused(403, "forbidden");
      assert.equal(await desk.erase(`${ONE}/play`), 204);
      assert.deepEqual((await desk.entry())["sections"], ["system", "apps"]);
      assert.equal(await desk.erase(), 204);
      assert.equal((await desk.hello("lea")).features["telemetry"], 0);
      assert.equal((await desk.call("lea", "GET")).status, 404);
    });

    test("what the owner no longer offers is erased, not what was stopped (L-5.10-42, L-5.10-30)", async () => {
      const desk = await Desk.open(store());
      await desk.sent(201, document({ uses: ["view", "messages", "history"], history_days: null }));
      await desk.erase(`${ONE}/messages`);
      await desk.records.setSettings({ sections: ["system", "apps"], uses: ["view", "history"] });
      const [entry] = await desk.store.entries();
      assert.deepEqual(entry?.sections, ["system", "apps"]);
      assert.equal((await desk.everything()).includes(":340"), false);
      await desk.records.setSettings({ sections: tm.SECTIONS, uses: ["view"] });
      assert.equal(await desk.store.history(LEA), undefined);
      await desk.records.setSettings({ uses: ["messages"] });
      const bare = await desk.entry();
      assert.deepEqual([bare["uses"], bare["sections"]], [[], []]);
      assert.equal((await desk.everything()).includes("switch-oled"), false);
      await desk.refused(403, "forbidden"); // messages is stopped, for the same agreement
      // A server that starts with other settings than the last time.
      await desk.records.setSettings({ uses: ["view", "history"] });
      await desk.sent(200, document(HISTORY));
      const accounts = desk.shelf.accounts;
      const again = await makeLantern({
        accounts,
        telemetry: desk.store,
        telemetrySettings: { sections: ["system"], uses: ["view", "history"] },
      });
      (again.telemetry as TelemetryRecords).now = desk.records.now;
      await again.telemetry?.sweep();
      const held = (await desk.store.history(LEA)) as TelemetryHistory;
      assert.deepEqual([...new Set(held.changes.map((c) => c.part))].sort(), ["app", "system"]);
      assert.deepEqual(held.play, {});
    });

    test("the history: what changed, by the day it came, and whole weeks of play (L-5.10-36 to L-5.10-38)", async () => {
      const desk = await Desk.open(store(), { historyDays: null });
      const held = async (): Promise<TelemetryHistory> => (await desk.records.history(LEA)) as TelemetryHistory;
      const first = await desk.sent(201, document(HISTORY));
      assert.deepEqual(first["history"], { since: "2026-12-21", days: 365 });
      assert.equal(((await desk.entry())["telemetry"] as Doc)["history_days"], 365);
      const newer = { model: "switch-oled", version: "23.1.0" };
      desk.at += DAY;
      await desk.sent(200, document({ ...HISTORY, system: newer, apps: [] }));
      const now = (await desk.records.history(LEA, { use: "view" })) as TelemetryHistory;
      assert.deepEqual(
        now.changes.filter((c) => c.day === "2026-12-22"),
        [
          { day: "2026-12-22", part: "system", before: SYSTEM, after: newer },
          { day: "2026-12-22", part: "apps", before: (document()["apps"] as Doc[])[0] },
        ],
      );
      assert.deepEqual(now.play, { "2026-W51": { [GAME]: 340 } });
      assert.equal(await desk.records.history(LEA, { use: "statistics" }), undefined);
      const [entry] = await desk.records.entries({ user: "lea" });
      assert.equal(entry?.historySize, JSON.stringify(now).length);
      const unread = document({ ...HISTORY, system: undefined, apps: [] });
      await desk.sent(200, unread);
      await desk.sent(200, unread);
      const { changes } = await held();
      assert.deepEqual(changes.at(-1), { day: "2026-12-22", part: "system", known: false });
      assert.equal(changes.filter((c) => "known" in c).length, 1);
      assert.equal(await desk.erase(`${ONE}/play`), 204);
      assert.deepEqual((await held()).play, {});
      await desk.sent(200, document({ ...HISTORY, refused: ["apps"], apps: undefined }));
      const parts = (await held()).changes.map((c) => c.part);
      assert.equal(parts.includes("apps"), false, "refused, a section goes from the history too");
      desk.at += DAY;
      assert.equal("history" in (await desk.sent(200, document({ uses: ["view"] }))), false);
      assert.equal((await desk.everything()).includes("before"), false);
      const again = await desk.sent(200, document(HISTORY));
      assert.equal((again["history"] as Doc)["since"], "2026-12-23");
    });

    test("a history without a real limit, and names that are JavaScript's own", async () => {
      const desk = await Desk.open(store(), { historyDays: null });
      const days = Number.MAX_SAFE_INTEGER;
      const titles = [{ title_id: "__proto__", weeks: { "2026-W51": 7 } }];
      const play = { first_week: "2026-W51", last_week: "2026-W51", titles };
      const entry = await desk.sent(
        201,
        document({ uses: ["view", "history"], history_days: days, play, homebrew: [{ name: "__proto__" }] }),
      );
      assert.deepEqual(entry["history"], { since: "2026-12-21", days });
      const held = (await desk.records.history(LEA)) as TelemetryHistory;
      assert.deepEqual(Object.entries(held.play["2026-W51"] ?? {}), [["__proto__", 7]]);
      assert.deepEqual(held.changes.at(-1), { day: "2026-12-21", part: "homebrew", after: { name: "__proto__" } });
    });

    test("what is too old goes, unless its history has no limit on both sides (L-5.10-34, L-5.10-36)", async () => {
      const desk = await Desk.open(store(), { days: 30, historyDays: null });
      await desk.sent(201);
      const endless = document({ uses: ["view", "history"], history_days: null });
      await desk.sent(201, endless, { console: OTHER });
      desk.at = MONDAY + 29 * DAY;
      assert.equal((await desk.items()).length, 2);
      desk.at = MONDAY + 31 * DAY;
      assert.deepEqual(
        (await desk.items()).map((i) => i["console"]),
        [OTHER],
      );
      assert.equal(await desk.store.ended(LEA), undefined, "nobody stopped it");
      await desk.records.setSettings({ historyDays: 10 }); // the server's own goes down
      assert.deepEqual(await desk.store.entries(), []);
    });

    test("a history is cut to the shorter of both (L-5.10-36)", async () => {
      const desk = await Desk.open(store(), { historyDays: 100 });
      await desk.sent(201, document(HISTORY));
      desk.at = MONDAY + 20 * DAY;
      await desk.sent(200, document({ ...HISTORY, apps: [], play: undefined }));
      assert.deepEqual((await desk.entry())["history"], { since: "2026-12-21", days: 100 });
      await desk.records.setSettings({ historyDays: 15 });
      const held = (await desk.records.history(LEA)) as TelemetryHistory;
      assert.deepEqual([...new Set(held.changes.map((c) => c.day))], ["2027-01-10"]);
      assert.deepEqual(held.play, {});
      assert.deepEqual((await desk.entry())["history"], { since: "2026-12-26", days: 15 });
      const short = { uses: ["view", "history"], history_days: 5, apps: [], play: undefined };
      assert.deepEqual((await desk.sent(200, document(short)))["history"], { since: "2027-01-05", days: 5 });
    });

    test("the server's own pages read by use (L-5.10-22, L-5.10-27)", async () => {
      const desk = await Desk.open(store());
      await desk.sent(201, document({ uses: ["view", "downloads"] }));
      await desk.sent(201, document({ uses: ["statistics"] }), { who: "noa", console: OTHER });
      const { records } = desk;
      const users = async (of: { use?: string } = {}): Promise<string[]> =>
        (await records.entries(of)).map((e) => e.user);
      assert.deepEqual([await users(), await users({ use: "view" })], [["noa", "lea"], ["lea"]]);
      assert.deepEqual(
        (await records.entries({ use: "downloads" })).map((e) => e.deviceId),
        [desk.id("lea-console")],
      );
      assert.deepEqual((await records.document(LEA, { use: "view" }))?.["system"], SYSTEM);
      assert.equal(await records.document(LEA, { use: "statistics" }), undefined);
      assert.equal(await records.document({ ...LEA, console: OTHER }), undefined);
    });
  });

  describe(`TelemetryStore (${kind})`, () => {
    const ENTRY: StoredTelemetry = {
      ...LEA,
      platform: "switch",
      consent: FIRST,
      received: "2026-12-22T19:30:00Z",
      device: "Living room Switch",
      deviceId: "d_1",
      uses: ["view", "history"],
      sections: ["system"],
      refused: ["play"],
      stopped: ["messages"],
      size: 64,
      since: "2026-12-01",
      historyDays: null,
      historySize: 32,
      seq: 0,
    };
    const DOCUMENT = { app: { name: "Étagère", version: "2.7.0" }, system: { version: "23.0.1" } };
    const PAST: TelemetryHistory = {
      changes: [{ day: "2026-12-01", part: "system", after: { version: "23.0.1" } }],
      play: { "2026-W51": { [GAME]: 340 } },
    };
    const ADA = { ...LEA, user: "ada" };

    test("an entry is kept whole", async () => {
      const s = store();
      const entry = await s.save(ENTRY, DOCUMENT, PAST);
      assert.ok(entry.seq > 0);
      assert.deepEqual(entry, { ...ENTRY, seq: entry.seq });
      assert.deepEqual([await s.entries(), await s.entries("lea"), await s.entries("ada")], [[entry], [entry], []]);
      assert.deepEqual(await s.document(entry), DOCUMENT);
      assert.deepEqual(await s.history(entry), PAST);
      assert.deepEqual([await s.document(ADA), await s.history(ADA)], [undefined, undefined]);
      const { since: _since, ...rest } = entry;
      const limited = { ...rest, historyDays: 30, refused: [], stopped: [] };
      assert.deepEqual(await s.save(limited, { app: {} }), limited);
      assert.deepEqual(await s.entries(), [limited]);
      assert.deepEqual(await s.document(entry), { app: {} });
      assert.equal(await s.history(entry), undefined);
    });

    test("an entry received again comes last", async () => {
      const s = store();
      const first = await s.save(ENTRY, {});
      const second = await s.save({ ...ENTRY, homebrew: NOTES }, {});
      assert.ok(second.seq > first.seq);
      const changed = await s.save({ ...first, uses: ["view"] }, {}); // a choice stopped: received no later
      assert.deepEqual(
        (await s.entries()).map((e) => e.seq),
        [first.seq, second.seq],
      );
      const again = await s.save({ ...changed, seq: 0 }, {});
      assert.ok(again.seq > second.seq);
      assert.deepEqual(
        (await s.entries("lea")).map((e) => e.homebrew),
        [NOTES, SHELF],
      );
      await s.drop(again);
      assert.ok((await s.save(ENTRY, {})).seq > again.seq, "an order given once is not given again");
    });

    test("an agreement that ended is remembered (L-5.10-29)", async () => {
      const s = store();
      await s.save(ENTRY, DOCUMENT, PAST);
      await s.drop(LEA);
      assert.equal(await s.ended(LEA), undefined);
      await s.save(ENTRY, DOCUMENT, PAST);
      await s.drop(LEA, FIRST);
      assert.deepEqual([await s.entries(), await s.document(LEA), await s.history(LEA)], [[], undefined, undefined]);
      assert.deepEqual([await s.ended(LEA), await s.ended(ADA)], [FIRST, undefined]);
      await s.save({ ...ENTRY, consent: SECOND }, {});
      assert.equal(await s.ended(LEA), undefined);
    });

    test("an account deleted leaves no telemetry", async () => {
      const s = store();
      await s.save(ENTRY, {});
      await s.save({ ...ENTRY, homebrew: NOTES }, {});
      const hers = await s.save({ ...ENTRY, user: "ada" }, {});
      await s.drop(LEA, FIRST);
      await s.forget("lea");
      assert.deepEqual(await s.entries(), [hers]);
      assert.equal(await s.ended(LEA), undefined);
    });
  });
}

test("nothing of telemetry is logged", async (t) => {
  const said: unknown[] = [];
  for (const level of ["log", "info", "warn", "error", "debug"] as const)
    t.mock.method(console, level, (...args: unknown[]) => said.push(args));
  const desk = await Desk.open(new MemoryTelemetryStore());
  await desk.sent(201);
  await desk.send(document({ consent: "short" }));
  await desk.entry();
  await desk.erase();
  assert.deepEqual(said, []);
});

// The SQLite file.

describe("the SQLite file of telemetry", () => {
  test("it survives a restart, and a newer one is left alone", async () => {
    const path = file();
    const first = new SqliteTelemetryStore(path);
    await (await Desk.open(first)).sent(201, document(HISTORY));
    const all = (s: SqliteTelemetryStore): unknown[] => s.entries().map((e) => [e, s.document(e), s.history(e)]);
    const before = all(first);
    first.close();
    const again = new SqliteTelemetryStore(path);
    assert.equal(before.length, 1);
    assert.deepEqual(all(again), before);
    again.close();
    const db = new DatabaseSync(path);
    db.exec("PRAGMA user_version = 2");
    db.close();
    const held = readFileSync(path);
    assert.throws(() => new SqliteTelemetryStore(path), StoreSchemaError);
    assert.deepEqual(readFileSync(path), held);
  });

  test("what is erased leaves the file, its pages and its log (L-5.10-29)", async () => {
    const path = file();
    const store = new SqliteTelemetryStore(path);
    try {
      const desk = await Desk.open(store);
      const system = { version: "marker-of-this-console" };
      await desk.sent(201, document({ system, ...HISTORY }));
      const own = join(path, "..");
      const held = (text: string): boolean => readdirSync(own).some((f) => readFileSync(join(own, f)).includes(text));
      assert.equal(held(system.version), true);
      await desk.erase(`${ONE}/system`);
      assert.deepEqual([held(system.version), held(GAME)], [false, true]);
      await desk.erase();
      assert.equal(held(GAME), false);
    } finally {
      store.close();
    }
  });

  test("several that create the same file at once: SQLite does not wait for the switch to WAL", async () => {
    const [base, workers, files] = [file(), 4, 12];
    const work = `
      import { workerData } from "node:worker_threads";
      const { SqliteTelemetryStore } = await import(workerData.store);
      const gate = new Int32Array(workerData.gate);
      for (let n = 0; n < ${files}; n++) {
        // All of them start on each file together.
        if (Atomics.add(gate, n, 1) === ${workers} - 1) Atomics.notify(gate, n);
        for (let held; (held = Atomics.load(gate, n)) < ${workers}; ) Atomics.wait(gate, n, held, 1000);
        new SqliteTelemetryStore(workerData.base + n).close();
      }`;
    const workerData = {
      base,
      gate: new SharedArrayBuffer(4 * files),
      store: new URL("../../src/node/sqlite-telemetry.ts", import.meta.url).href,
    };
    const run = (): Promise<unknown> =>
      new Promise((resolve, reject) => {
        const worker = new Worker(new URL(`data:text/javascript,${encodeURIComponent(work)}`), { workerData });
        worker.once("error", reject);
        worker.once("exit", resolve);
      });
    assert.deepEqual(await Promise.all(Array.from({ length: workers }, run)), Array(workers).fill(0));
    for (let n = 0; n < files; n++) {
      const store = new SqliteTelemetryStore(base + n);
      assert.deepEqual(store.entries(), []);
      store.close();
    }
  });

  test("the switch to WAL waits, then says why", () => {
    const path = file();
    const holder = new DatabaseSync(path);
    holder.exec("CREATE TABLE t (x)");
    holder.exec("BEGIN EXCLUSIVE");
    const db = new DatabaseSync(path, { timeout: 0 });
    try {
      assert.throws(() => writeAhead(db, 100), /locked/);
      holder.exec("COMMIT");
      writeAhead(db, 100);
      assert.deepEqual({ ...db.prepare("PRAGMA journal_mode").get() }, { journal_mode: "wal" });
      let asked = 0;
      const broken = { exec: () => assert.fail(`asked ${++asked}`) };
      assert.throws(() => writeAhead(broken, 100), /asked 1/, "another failure is not waited for");
    } finally {
      db.close();
      holder.close();
    }
  });
});

// The client.

describe("the client's telemetry", () => {
  const server = (uses: string[], limits: Doc = {}) =>
    stub((r) => assert.fail(`${r.method} ${r.url} should not have left`), {
      features: { library: 1, telemetry: 1 },
      telemetry: { sections: ["system", "apps"], uses },
      limits: { telemetry_size: 1 << 16, telemetry_days: 180, ...limits },
    });
  const platform = { platform: "switch" };

  test("nothing leaves where it is not announced, nor beyond what was agreed to (L-5.10-4, L-5.10-6)", async () => {
    const { client, seen } = server(["view", "messages", "history"], { telemetry_history_days: 30 });
    const first = await client.planTelemetry();
    const every = { sections: ["system", "apps"], uses: ["view", "messages", "history"], historyDays: 30 };
    assert.deepEqual(first.ask, every);
    const agreed = first.answered({ sections: ["system"], uses: ["view", "history"] });
    const made = tm.document(await client.planTelemetry(agreed), APP, { system: SYSTEM }) as Telemetry;
    const refused = /no telemetry leaves|not what its user agreed to/;
    for (const less of [
      first.agreed,
      agreed.ended(),
      agreed.without("view"),
      agreed.without("system"),
      agreed.without("history"),
      new Agreement({ ...agreed, consent: SECOND }),
      new Agreement({ ...agreed, historyDays: 7 }),
    ])
      await assert.rejects(client.sendTelemetry(CONSOLE, SHELF, made, less, platform), (e) => {
        assert.ok(e instanceof LanternError);
        assert.match(e.message, refused);
        return true;
      });
    const { play } = document() as { play: TelemetryPlay };
    for (const beyond of [{ uses: ["view", "messages"] }, { apps: [], refused: [] }, { play }])
      await assert.rejects(
        client.sendTelemetry(CONSOLE, SHELF, { ...made, ...beyond }, agreed, platform),
        /not what its user agreed to/,
      );
    const all = first.answered({ sections: ["system", "apps"], uses: ["view"] });
    const apps = Array.from({ length: 900 }, (_, n) => ({
      title_id: GAME,
      app_id: String(n).padStart(16, "0"),
      type: "dlc",
      version_code: 0,
    }));
    const big = tm.document(await client.planTelemetry(all), APP, { apps }) as Telemetry;
    await assert.rejects(client.sendTelemetry(CONSOLE, SHELF, big, all, platform), /65536 bytes at most/);
    await assert.rejects(client.sendTelemetry(CONSOLE, SHELF, made, agreed), /needs a platform/);
    for (const off of [server([]).client, stub(() => assert.fail()).client]) {
      const nothing = await off.planTelemetry(agreed);
      assert.deepEqual([nothing.ask, nothing.send], [undefined, undefined]);
      await assert.rejects(off.sendTelemetry(CONSOLE, SHELF, made, agreed, platform), /no telemetry leaves/);
    }
    assert.deepEqual(seen, []);
  });

  test("names the client refuses", async () => {
    const { client } = server(["view"]);
    for (const args of [
      [CONSOLE],
      [undefined, SHELF],
      [undefined, undefined, "view"],
      ["short", SHELF],
      [CONSOLE, "shelf"],
      [CONSOLE, SHELF, "all"],
    ] as Parameters<LanternClient["stopTelemetry"]>[])
      await assert.rejects(client.stopTelemetry(...args), RangeError, JSON.stringify(args));
  });

  test("what leaves is the document alone (L-5.10-18)", async () => {
    const bodies: string[] = [];
    const { client } = stub(() => assert.fail(), {
      features: { telemetry: 1 },
      telemetry: { sections: ["system"], uses: ["view"] },
    });
    const send = client.transport.send.bind(client.transport);
    client.transport.send = async (request, options) => {
      if (request.method !== "PUT") return send(request, options);
      bodies.push(new TextDecoder().decode(request.body as Uint8Array));
      throw new LanternError("read");
    };
    const agreed = (await client.planTelemetry()).answered({ sections: ["system"], uses: ["view"] });
    const made = tm.document(await client.planTelemetry(agreed), APP, { system: SYSTEM }) as Telemetry;
    const more = { ...made, user: "Mira", system: { ...made.system, serial: "fictional-serial" } } as Telemetry;
    await assert.rejects(client.sendTelemetry(CONSOLE, SHELF, more, agreed, platform), /read/);
    assert.deepEqual(
      bodies.map((b) => JSON.parse(b)),
      [made],
    );
  });

  for (const [kind, Client] of [
    ["fetch()", LanternClient],
    ["Node", NodeLanternClient],
  ] as const)
    test(`from the first question to the last erased, over ${kind}`, async () => {
      const app = await makeLantern();
      const served = await listen(app);
      try {
        const key = await DeviceKey.fromSeed(DEMO_SEED);
        const c = new Client(served.url, { token: DEMO_TOKEN, key, platform: "switch", userAgent: AGENT });
        const { ask } = await c.planTelemetry();
        assert.ok(ask !== undefined);
        let agreed = (await c.planTelemetry()).answered(ask);
        const { play } = document() as { play: TelemetryPlay };
        const make = async (sections: tm.TelemetrySections): Promise<Telemetry> =>
          tm.document(await c.planTelemetry(agreed), APP, sections) as Telemetry;
        let made = await make({ system: SYSTEM, apps: [], play });
        const entry = await c.sendTelemetry(CONSOLE, SHELF, made, agreed);
        assert.deepEqual([entry.sections, entry.history !== undefined], [["system", "apps", "play"], true]);
        await c.sendTelemetry(OTHER, SHELF, made, agreed);
        const listed: string[] = [];
        for await (const e of c.iterTelemetry({ pageSize: 1 })) listed.push(e.console);
        assert.deepEqual(listed, [OTHER, CONSOLE]);
        assert.equal((await c.telemetry({ pageSize: 1 })).total, 2);
        assert.equal((await c.account()).totals.telemetry, 2);
        const document_ = (await c.telemetryEntry(CONSOLE, SHELF)).telemetry as Telemetry;
        assert.deepEqual(tm.minutesPlayed(document_, GAME, "2026-W51"), { minutes: 340, whole: true });
        assert.deepEqual(tm.minutesPlayed(document_, GAME, "2026-W40"), { minutes: undefined, whole: false });
        await c.stopTelemetry(CONSOLE, SHELF, "play");
        agreed = agreed.taking(await c.telemetryEntry(CONSOLE, SHELF));
        assert.deepEqual(agreed.sections, ["system", "apps", "homebrew"]);
        made = await make({ system: SYSTEM, play });
        assert.deepEqual([made.play, made.refused], [undefined, ["play"]]);
        await c.sendTelemetry(CONSOLE, SHELF, made, agreed);
        await c.stopTelemetry(CONSOLE, SHELF);
        await assert.rejects(c.sendTelemetry(CONSOLE, SHELF, made, agreed), Gone);
        await assert.rejects(c.telemetryEntry(CONSOLE, SHELF), NotFound);
        await assert.rejects(c.stopTelemetry(CONSOLE, SHELF, "view"), NotFound);
        await c.stopTelemetry();
        assert.deepEqual((await c.telemetry()).items, []);
      } finally {
        await served.close();
      }
    });
});
