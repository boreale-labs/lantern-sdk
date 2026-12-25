/**
 * The rankings of a server's games (SPEC.md § 5.10, § 6.5): the vectors, what an app asks and sends for them, how the
 * server counts, keeps and gives them, and the client that reads them. The same cases as python/tests/test_rankings.py.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, describe, test } from "node:test";
import {
  Agreement,
  type App,
  DeviceKey,
  LanternClient,
  LanternError,
  rankingOf,
  type Section,
  type Sections,
  type Telemetry,
  type TelemetryPlay,
  telemetry as tm,
  validate,
} from "../../src/index.ts";
import { SqliteTelemetryStore } from "../../src/node/index.ts";
import {
  type ActivityStore,
  countRankings,
  type GameDownload,
  type LanternApp,
  listen,
  MemoryActivityStore,
  type MemoryLibrary,
  MemoryTelemetryStore,
  periodOf,
  rankingsDoc,
  rankingsOf,
  type TelemetryStore,
  telemetrySettings,
  utc,
} from "../../src/server/index.ts";
import { DEMO_SEED, DEMO_TOKEN, makeLantern } from "../demo.ts";
import { APP, CONSOLE, Desk, document, HISTORY, LEA, MONDAY, ONE, OTHER, SECOND, SHELF, SYSTEM } from "../desk.ts";
import { AGENT, example, vectors } from "../helpers.ts";
import { type Doc, Shelf, stub } from "../shelf.ts";

interface Entry {
  account: string;
  platform: string;
  console: string;
  device_id: string;
  uses: string[];
  rankings_accounts?: number;
  play?: unknown;
  apps?: unknown;
}
const RANKED = vectors<{
  rankings: {
    calculated: string;
    period: { first_week: string; last_week: string };
    library: { platform: string; title_id: string; name: string }[];
    cases: {
      name: string;
      accounts: number;
      entries: Entry[];
      downloads: { account: string; device_id: string; day: string; platform: string; title_id: string }[] | null;
      rankings: Record<string, string[]>;
    }[];
  };
}>("telemetry").rankings;
const PERIOD = { first_week: "2026-W48", last_week: "2026-W51" };
const DAY = 86_400_000;

const folder = mkdtempSync(join(tmpdir(), "lantern-rankings-"));
after(() => {
  try {
    rmSync(folder, { recursive: true, force: true });
  } catch {
    // Windows refuses to delete a file a store of a test left open; the system's temporary folder is cleaned anyway.
  }
});
let counter = 0;
const file = (): string => join(folder, `${++counter}.db`);

describe("the count (SPEC.md § 5.10)", () => {
  for (const v of RANKED.cases)
    test(`${v.name} (L-5.10-41, L-5.10-44, L-5.10-49, L-5.10-51, L-5.10-52)`, () => {
      const found = countRankings(
        v.entries.map((e) => ({ ...e, deviceId: e.device_id, rankingsAccounts: e.rankings_accounts })),
        v.accounts,
        RANKED.calculated,
        RANKED.library.map((g) => ({ ...g, titleId: g.title_id })),
        v.downloads?.map((d): GameDownload => ({ ...d, deviceId: d.device_id, titleId: d.title_id })),
      );
      const ids = Object.entries(found.kinds).map(([kind, games]) => [kind, games.map((g) => g.titleId)]);
      assert.deepEqual(Object.fromEntries(ids), v.rankings);
      assert.deepEqual(found.period, [RANKED.period.first_week, RANKED.period.last_week]);
      assert.deepEqual(rankingsOf(JSON.parse(JSON.stringify(rankingsDoc(found)))), found);
    });

  test("a period is of weeks that are over", () => {
    const weeks = ["2026-W48", "2026-W49", "2026-W50", "2026-W51"];
    assert.deepEqual([periodOf("2026-12-27"), periodOf("2026-12-21")], [weeks, weeks]);
    assert.equal(periodOf("2027-01-04", 1)[0], "2026-W46");
    for (const bad of [undefined, null, [], {}, { period: [] }]) assert.equal(rankingsOf(bad), undefined);
  });
});

describe("what an app asks and sends for the rankings", () => {
  const OFFER = { sections: ["system", "apps", "play"], uses: ["view", "rankings"] };

  test("a lower number is another agreement (L-5.10-10, L-5.10-47, L-5.10-50)", () => {
    const first = tm.plan(OFFER, null, undefined, 5);
    assert.equal(first.ask?.rankingsAccounts, 5);
    const agreed = first.answered({ sections: ["system", "apps"], uses: ["view", "rankings"] });
    const again = (a: Agreement): Agreement => Agreement.fromJSON(JSON.parse(JSON.stringify(a)));
    assert.deepEqual(again(agreed), agreed);
    const lower = tm.plan(OFFER, null, agreed, 3);
    assert.deepEqual(lower.ask, { sections: [], uses: ["rankings"], historyDays: 0, rankingsAccounts: 3 });
    assert.deepEqual(lower.send, { sections: ["system", "apps"], uses: ["view"], historyDays: 0 });
    // What they refused is not asked again, and the number they agreed to holds when the server comes back to it.
    const refused = lower.answered();
    assert.deepEqual(again(refused), refused);
    assert.deepEqual([refused.consent, refused.rankingsAccounts], [agreed.consent, 5]);
    assert.deepEqual(
      [3, 4].map((n) => tm.plan(OFFER, null, refused, n).ask),
      [undefined, undefined],
    );
    const back = tm.plan(OFFER, null, refused, 5).send;
    assert.deepEqual([back?.uses, back?.rankingsAccounts], [["view", "rankings"], 5]);
    assert.equal(tm.plan(OFFER, null, refused).ask?.rankingsAccounts, 1, "absent, it is 1");
    const accepted = lower.answered({ uses: ["rankings"] });
    assert.ok(accepted.consent !== undefined && accepted.consent !== agreed.consent);
    const then = tm.plan(OFFER, null, accepted, 3);
    assert.deepEqual([then.ask, then.send?.rankingsAccounts], [undefined, 3]);
    const stopped = accepted.without("rankings");
    assert.deepEqual([stopped.rankingsAccounts, tm.plan(OFFER, null, stopped, 1).ask], [undefined, undefined]);
    const unknown = new Agreement({
      ...agreed,
      rankingsAccounts: undefined,
      told: { ...agreed.told, rankingsAccounts: undefined },
    });
    assert.deepEqual(tm.plan(OFFER, null, unknown, 50).ask?.uses, ["rankings"]);
    for (const bad of [0, 1.5, "5"])
      assert.throws(() => Agreement.fromJSON({ ...agreed.toJSON(), rankings_accounts: bad }), /rankings_accounts/);
  });

  test("only what the rankings read leaves for them alone (L-5.10-45, L-5.10-48)", async () => {
    const { client, seen } = stub((r) => assert.fail(`${r.method} ${r.url} should not have left`), {
      features: { library: 1, telemetry: 1 },
      telemetry: { sections: ["system", "apps"], uses: ["view", "rankings"] },
      limits: { telemetry_size: 1 << 16, telemetry_days: 180, rankings_accounts: 5 },
    });
    const first = await client.planTelemetry();
    const agreed = first.answered({ sections: ["system", "apps"], uses: ["rankings"] });
    const made = tm.document(await client.planTelemetry(agreed), APP, { system: SYSTEM, apps: [] }) as Telemetry;
    assert.deepEqual(made, {
      schema: 1,
      consent: agreed.consent,
      uses: ["rankings"],
      rankings_accounts: 5,
      refused: [],
      app: APP,
      apps: [],
    });
    assert.deepEqual(validate("telemetry", made), []);
    const both = first.answered({ sections: ["system", "apps"], uses: ["view", "rankings"] });
    const system = { model: "switch-oled" };
    for (const [beyond, by] of [
      [{ system }, agreed],
      [{ rankings_accounts: 1 }, agreed],
      [{ system, consent: both.consent as string }, both],
    ] as const)
      await assert.rejects(
        client.sendTelemetry(CONSOLE, SHELF, { ...made, ...beyond }, by, { platform: "switch" }),
        (e) => e instanceof LanternError && /not what its user agreed to/.test(e.message),
      );
    assert.deepEqual(seen, []);
  });

  test("a ranking is told from a shelf, whose order is kept (L-6.5-1, L-6.5-2)", async () => {
    const said = example<Sections>("sections");
    const { client } = stub(() => Response.json(said), { features: { library: 1, sections: 1 } });
    const found = await client.sections();
    assert.deepEqual(found, said);
    assert.deepEqual(found.sections.map(rankingOf), [undefined, "most-played", "most-installed", undefined]);
  });
});

// The server.

function played(games: readonly string[], week = "2026-W51"): TelemetryPlay {
  return {
    first_week: "2026-W43",
    last_week: "2026-W52",
    partial: ["2026-W43", "2026-W52"],
    titles: games.map((title_id) => ({ title_id, weeks: { [week]: 60 } })),
  };
}

/** A document for the rankings, of a console that played and has these games; its user was told 1 account. */
function ranked(games: readonly string[], changes: Doc = {}): Doc {
  const apps = games.map((id) => ({ title_id: id, app_id: id, type: "base", version_code: 0 }));
  return document({
    uses: ["rankings"],
    rankings_accounts: 1,
    apps,
    play: played(games),
    system: undefined,
    ...changes,
  });
}

/** The library's Switch games, each by its base, in the order of their names. */
async function gamesOf(app: LanternApp): Promise<App[]> {
  const bases = (await app.library.apps()).filter((a) => a.platform === "switch" && a.type === "base");
  return bases.sort((a, b) => ((a.name ?? "") < (b.name ?? "") ? -1 : 1));
}

const open = (store: TelemetryStore): Promise<Desk> =>
  Desk.open(store, { uses: ["view", "rankings"], rankingsAccounts: 1 });

/** The rankings a caller gets, by kind; every answer is checked against its schema. */
async function given(desk: Desk, who = "lea", query = ""): Promise<Record<string, Section>> {
  const r = await desk.shelf.call(who, "GET", `/sections${query}`);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.deepEqual(validate("sections", r.json), []);
  const kinds = (r.json as unknown as Sections).sections.filter((s) => s.kind !== undefined);
  return Object.fromEntries(kinds.map((s) => [s.kind, s]));
}
const kindsOf = async (desk: Desk): Promise<string[]> => Object.keys(await given(desk));

describe("the rankings' settings", () => {
  test("the number of accounts is its owner's choice, from 1, and announced with the use (L-5.10-46)", async () => {
    assert.equal(telemetrySettings({ uses: ["rankings"] }).rankingsAccounts, 5);
    const desk = await open(new MemoryTelemetryStore());
    for (const n of [1, 3, 5, 10, 7, 250]) {
      await desk.records.setSettings({ rankingsAccounts: n });
      const said = await desk.hello("lea");
      assert.equal(said.limits["rankings_accounts"], n);
      assert.deepEqual(validate("handshake", said), []);
    }
    await desk.records.setSettings({ uses: ["view"] });
    assert.equal("rankings_accounts" in (await desk.hello("lea")).limits, false);
  });

  test("what they may not say", async () => {
    for (const bad of [
      { rankingsAccounts: 0 },
      { rankingsAccounts: 2.5 },
      { rankings: ["most-hated"] },
      { uses: ["rankings"], sections: ["system", "homebrew"] },
    ])
      assert.throws(() => telemetrySettings(bad), /telemetry/, JSON.stringify(bad));
    await assert.rejects(makeLantern({ rankingTitles: { "most-hated": "Most hated" } }), /rankingTitles/);
  });
});

for (const [kind, make] of [
  ["memory", () => new MemoryTelemetryStore()],
  ["sqlite", () => new SqliteTelemetryStore(file())],
] as [string, () => TelemetryStore][])
  describe(`the rankings a server gives (${kind})`, () => {
    const opened: TelemetryStore[] = [];
    after(() => {
      for (const s of opened) if (s instanceof SqliteTelemetryStore) s.close();
    });
    const store = (): TelemetryStore => {
      const made = make();
      opened.push(made);
      return made;
    };
    const ready = async (): Promise<{ desk: Desk; games: App[]; ids: string[] }> => {
      const desk = await open(store());
      const games = await gamesOf(desk.shelf.app);
      assert.equal(games.length, 3);
      return { desk, games, ids: games.map((g) => g.title_id) };
    };

    test("to the accounts, in order, beside the library's shelves (L-5.10-52, L-5.10-53, L-5.10-55, L-6.5-3)", async () => {
      const { desk, games, ids } = await ready();
      await desk.sent(201, ranked(ids));
      await desk.sent(201, ranked(ids.slice(2)), { who: "noa", console: OTHER });
      const apps = [2, 0, 1].map((n) => games[n]?.id as string);
      const ranking = (of: string, title: string): Section => ({
        id: `ranking-${of}`,
        title,
        kind: of,
        calculated: "2026-12-21",
        apps,
        ...(of !== "most-installed" ? { period: PERIOD } : {}),
      });
      const found = await given(desk);
      // All that is said: neither who, nor how many, nor how much.
      assert.deepEqual(found, {
        "most-played": ranking("most-played", "Most played"),
        rising: ranking("rising", "Rising"),
        "most-installed": ranking("most-installed", "Most installed"),
      });
      assert.deepEqual(await given(desk, "deck"), found, "whoever may read the library, telemetry or not");
      const { json } = await desk.shelf.call(undefined, "GET", "/sections");
      assert.deepEqual(
        (json as unknown as Sections).sections.map((s) => s.id),
        ["new", "together"],
      );
      assert.deepEqual(await given(desk, "lea", "?platform=android"), {});
    });

    test("without a token there is none, even on a public server (L-5.10-55)", async () => {
      const { desk } = await ready();
      const { app } = desk.shelf;
      // Where the library has no shelf of its own, the family is at 0 for them.
      const families = new Set([...app.library.families].filter((f) => f !== "sections"));
      Object.defineProperty(app.library, "families", { value: families });
      const said = async (who?: string): Promise<unknown[]> => {
        const r = await desk.shelf.call(who, "GET", "/sections");
        return [(await desk.hello(who)).features["sections"], r.status];
      };
      assert.deepEqual(
        [await said(), await said("lea")],
        [
          [0, 401],
          [1, 200],
        ],
      );
      await desk.records.setSettings({ uses: ["view"] });
      assert.deepEqual(await said("lea"), [0, 404]);
    });

    test("what a caller may not see is not among the three", async () => {
      const { desk, ids } = await ready();
      await desk.sent(201, ranked(ids));
      assert.equal((await given(desk))["most-played"]?.apps.length, 3);
      await desk.shelf.accounts.updateDevice(desk.id("lea-console"), { ratingCap: { age: 0 } });
      assert.deepEqual(await given(desk), {});
      assert.equal((await given(desk, "noa"))["most-played"]?.apps.length, 3);
    });

    test("counted once a week, a restart included (L-5.10-51, L-5.10-54)", async () => {
      const { desk, ids } = await ready();
      await desk.sent(201, ranked(ids));
      const first = (await given(desk))["most-played"] as Section;
      await desk.sent(201, ranked(ids.slice(2)), { who: "noa", console: OTHER });
      desk.at += 6 * DAY;
      assert.deepEqual((await given(desk))["most-played"], first);
      const again = await makeLantern({
        accounts: desk.shelf.accounts,
        telemetry: desk.store,
        telemetrySettings: desk.records.settings,
      });
      assert.ok(again.telemetry !== undefined);
      again.telemetry.now = () => new Date(desk.at);
      assert.equal((await again.rankings())?.calculated, "2026-12-21");
      desk.at += DAY;
      const next = (await given(desk))["most-played"];
      assert.deepEqual(
        [next?.calculated, next?.period],
        ["2026-12-28", { first_week: "2026-W49", last_week: "2026-W52" }],
      );
      assert.deepEqual(
        next?.apps,
        [2, 0, 1].map((n) => first.apps[n]),
      );
    });

    test("a higher number counts again, a lower one waits (L-5.10-49, L-5.10-52, L-5.10-54)", async () => {
      const { desk, ids } = await ready();
      await desk.records.setSettings({ rankingsAccounts: 2 });
      const told = { rankings_accounts: 2 };
      await desk.sent(201, ranked(ids, { ...told, uses: ["view", "rankings"] }));
      await desk.sent(201, ranked(ids, { ...told, uses: ["view", "rankings"] }), { who: "noa", console: OTHER });
      assert.equal((await kindsOf(desk)).length, 3);
      await desk.records.setSettings({ rankingsAccounts: 3 });
      assert.deepEqual(await kindsOf(desk), [], "at once");
      await desk.records.setSettings({ rankingsAccounts: 1 });
      assert.deepEqual(await kindsOf(desk), [], "not before the next week");
      const entry = await desk.entry();
      assert.deepEqual([entry["uses"], "rankings_accounts" in (entry["telemetry"] as Doc)], [["view"], false]);
      await desk.refused(403, "forbidden", ranked(ids, { ...told, consent: SECOND }));
      await desk.sent(200, ranked(ids, { consent: SECOND }));
      desk.at += 7 * DAY;
      assert.deepEqual(
        await kindsOf(desk),
        ["most-played", "most-installed"],
        "a week told in part says nothing of a rise",
      );
    });

    test("for the rankings alone nothing else is kept (L-5.10-22, L-5.10-44)", async () => {
      const { desk, ids } = await ready();
      const settings = { uses: ["view", "rankings", "history"] };
      await desk.records.setSettings(settings);
      const [system, one] = [{ model: "switch-oled" }, ids.slice(0, 1)];
      const alone = await desk.sent(201, ranked(one, { system, homebrew: [] }));
      assert.deepEqual([alone["uses"], alone["sections"]], [["rankings"], ["apps", "play"]]);
      assert.equal(((await desk.entry())["telemetry"] as Doc)["rankings_accounts"], 1);
      const both = { ...HISTORY, uses: ["view", "rankings", "history"], system };
      await desk.sent(200, ranked(one, both));
      const { records } = desk;
      assert.equal("system" in ((await records.document(LEA, { use: "rankings" })) ?? { system }), false);
      assert.equal("system" in ((await records.document(LEA, { use: "view" })) ?? {}), true);
      assert.equal(await records.history(LEA, { use: "rankings" }), undefined);
      assert.ok((await records.history(LEA, { use: "view" })) !== undefined);
      const held = async (): Promise<boolean> => (await desk.everything()).includes("switch-oled");
      // Each way for the other use to end takes what it alone read, from the history too.
      assert.equal(await desk.erase(`${ONE}/view`), 204);
      assert.deepEqual([await held(), (await desk.entry())["sections"]], [false, ["apps", "play"]]);
      await desk.sent(200, ranked(one, { ...both, consent: SECOND }));
      assert.equal(await held(), true);
      await desk.sent(200, ranked(one, { ...both, consent: SECOND, uses: ["rankings", "history"] }));
      assert.equal(await held(), false);
      await desk.sent(200, ranked(one, { ...both, consent: SECOND }));
      assert.equal(await held(), true);
      await records.setSettings({ uses: ["rankings", "history"] });
      assert.equal(await held(), false);
    });

    test("stopping: out of the next count, and all gone with the use (L-5.10-28, L-5.10-56)", async () => {
      const { desk, ids } = await ready();
      await desk.sent(201, ranked(ids));
      assert.equal((await kindsOf(desk)).length, 3);
      assert.equal(await desk.erase(`${ONE}/rankings`), 204);
      assert.deepEqual([await desk.items(), (await kindsOf(desk)).length], [[], 3], "they name nobody");
      desk.at += 7 * DAY;
      assert.deepEqual(await kindsOf(desk), []);
      await desk.sent(201, ranked(ids, { consent: SECOND }));
      desk.at += 7 * DAY;
      assert.equal((await kindsOf(desk)).length, 2);
      await desk.records.setSettings({ uses: ["view"] });
      assert.deepEqual(
        [await kindsOf(desk), await desk.store.rankings(), await desk.shelf.app.rankings()],
        [[], undefined, undefined],
      );
      await desk.records.setSettings({ uses: ["view", "rankings"] });
      assert.deepEqual(await kindsOf(desk), []);
    });

    test("what its owner leaves out", async () => {
      const { desk, ids } = await ready();
      await desk.sent(201, ranked(ids));
      const { settings } = desk.records;
      const shown = async (change: Parameters<typeof telemetrySettings>[0]): Promise<string[]> => {
        await desk.records.setSettings({ ...settings, ...change });
        return kindsOf(desk);
      };
      assert.equal((await shown({})).length, 3);
      assert.deepEqual(await shown({ rankings: ["most-installed", "most-played"] }), ["most-played", "most-installed"]);
      assert.deepEqual(await shown({ sections: ["play"] }), ["most-played", "rising"]);
      assert.deepEqual(await shown({ unranked: [{ platform: "switch", titleId: ids[0] as string }] }), []);
    });
  });

test("the most downloaded are those of who agreed to it (L-5.10-41)", async () => {
  const activity = new MemoryActivityStore();
  const uses = ["rankings", "downloads"];
  const shelf = await Shelf.open({
    activity,
    telemetry: true,
    telemetrySettings: { uses, rankingsAccounts: 1 },
    rankingTitles: { "most-downloaded": { en: "Most downloaded", fr: "Les plus téléchargés" } },
  });
  const { app } = shelf;
  assert.ok(app.telemetry !== undefined);
  let at = MONDAY;
  app.telemetry.now = () => new Date(at);
  const ids = (await gamesOf(app)).map((g) => g.title_id);
  for (const [user, console, agreed] of [
    ["lea", CONSOLE, uses],
    ["noa", OTHER, ["rankings"]],
  ] as const) {
    const deviceId = shelf.ids.get(`${user}-console`) as string;
    for (const titleId of ids) {
      const time = utc(new Date(at - 3 * DAY));
      const id = `a_${user}${titleId}`;
      activity.add({ id, user, kind: "download", time, device: "Switch", deviceId, platform: "switch", titleId }, time);
    }
    const doc = tm.read(ranked([], { uses: [...agreed] }));
    await app.telemetry.put({ user, console, homebrew: SHELF }, doc, {
      platform: "switch",
      device: "Switch",
      deviceId,
    });
  }
  const asked: string[] = [];
  const plain = activity.activity.bind(activity);
  activity.activity = (user, since) => {
    asked.push(user);
    return plain(user, since);
  };
  const kinds = async (of: LanternApp = app) => (await of.rankings())?.kinds ?? {};
  assert.deepEqual(
    (await kinds())["most-downloaded"]?.map((g) => g.titleId),
    ids,
  );
  assert.deepEqual(asked, ["lea"], "the activity of the others is not even read");
  const { json } = await shelf.call("lea", "GET", "/sections", undefined, { "Accept-Language": "fr" });
  assert.deepEqual(
    (json as unknown as Sections).sections.filter((s) => s.kind !== undefined).map((s) => s.title),
    ["Les plus téléchargés"],
  );

  // The same telemetry with another activity: none that does not reach back to the first day of the period.
  const other = async (options: { activity?: ActivityStore; activityDays?: number }): Promise<LanternApp> => {
    const made = await makeLantern({
      accounts: shelf.accounts,
      activity: undefined as never,
      ...options,
      telemetry: app.telemetry?.store as TelemetryStore,
      telemetrySettings: { uses, rankingsAccounts: 1 },
    });
    assert.ok(made.telemetry !== undefined);
    made.telemetry.now = () => new Date(at);
    return made;
  };
  assert.equal("most-downloaded" in (await kinds(await other({}))), false, "turned off, it is given no more");
  for (const [activityDays, there] of [
    [27, false],
    [30, true],
  ] as const) {
    await app.telemetry.store.keepRankings(undefined);
    assert.equal("most-downloaded" in (await kinds(await other({ activity, activityDays }))), there);
  }
  at += 3 * DAY; // of the week, asked for the first time too late
  await app.telemetry.store.keepRankings(undefined);
  assert.equal("most-downloaded" in (await kinds()), false);
});

test("a library's own shelf is no ranking (L-5.10-57, L-6.5-2)", async () => {
  const desk = await open(new MemoryTelemetryStore());
  const apps = (await gamesOf(desk.shelf.app)).map((g) => g.id);
  const mine: Section = { id: "mine", title: "Mine", apps, kind: "a-kind-to-come" };
  const not: Section = { id: "false", title: "Most played", apps, kind: "most-played", calculated: "2026-12-21" };
  (desk.shelf.app.library as MemoryLibrary).sections = () => [mine, not];
  for (const who of ["lea", undefined])
    assert.deepEqual((await desk.shelf.call(who, "GET", "/sections")).json["sections"], [mine]);
});

test("a file made before the rankings is read", async () => {
  const path = file();
  const first = new SqliteTelemetryStore(path);
  await (await Desk.open(first)).sent(201);
  const before = first.entries();
  first.close();
  const db = new DatabaseSync(path);
  db.exec("ALTER TABLE telemetry DROP COLUMN rankings_accounts");
  db.exec("DROP TABLE telemetry_rankings");
  db.close();
  for (let n = 0; n < 2; n++) {
    const store = new SqliteTelemetryStore(path);
    assert.deepEqual([store.entries(), store.rankings()], [before, undefined]);
    store.keepRankings({ accounts: 1 });
    assert.deepEqual(store.rankings(), { accounts: 1 });
    store.keepRankings(undefined);
    store.close();
  }
});

test("from the agreement to the list", async () => {
  const app = await makeLantern({ telemetry: true, telemetrySettings: { uses: ["rankings"], rankingsAccounts: 1 } });
  assert.ok(app.telemetry !== undefined);
  app.telemetry.now = () => new Date(MONDAY);
  const games = await gamesOf(app);
  const served = await listen(app);
  try {
    const key = await DeviceKey.fromSeed(DEMO_SEED);
    const c = new LanternClient(served.url, { token: DEMO_TOKEN, key, platform: "switch", userAgent: AGENT });
    const first = await c.planTelemetry();
    assert.ok(first.ask !== undefined);
    assert.deepEqual([first.ask.uses, first.ask.rankingsAccounts], [["rankings"], 1]);
    const agreed = first.answered(first.ask);
    const play = played(games.map((g) => g.title_id));
    const made = tm.document(await c.planTelemetry(agreed), APP, { system: SYSTEM, play }) as Telemetry;
    assert.deepEqual((await c.sendTelemetry(CONSOLE, SHELF, made, agreed)).sections, ["play"]);
    const found = (await c.sections()).sections.find((s) => rankingOf(s) === "most-played");
    assert.deepEqual([found?.apps, found?.period], [games.map((g) => g.id), PERIOD]);
  } finally {
    await served.close();
  }
});
