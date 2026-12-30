/**
 * What a server asks for (SPEC.md § 5.10) and where a pairing stands (§ 5.2): the vectors, the client before it asks
 * for a code and while it polls, and the server: `asks`, a pairing without what is required, a device held to it, and
 * the desk's answers while a code waits. The same cases as python/tests/test_asks.py.
 */

import assert from "node:assert/strict";
import { describe, type TestContext, test } from "node:test";
import {
  AgreementRequired,
  type AsksScreen,
  asks,
  FetchTransport,
  Forbidden,
  Gone,
  LanternClient,
  NotAgreed,
  PairingProgress,
  readAsks as readAsksDocument,
  readHandshake,
  telemetry as tm,
  validate,
} from "../../src/index.ts";
import { NodeLanternClient } from "../../src/node/index.ts";
import {
  listen,
  MemoryTelemetryStore,
  type PairingDesk,
  type TelemetrySettings,
  telemetryChosen,
  telemetryHeld,
  telemetryLacking,
  telemetryMeets,
  telemetrySettings,
} from "../../src/server/index.ts";
import { demoAccounts, makeLantern } from "../demo.ts";
import { Desk, document, MONDAY } from "../desk.ts";
import { AGENT, example, vectors } from "../helpers.ts";
import type { Answer, Doc } from "../shelf.ts";

const { pairingPlan, pairingPlanOf, pairingState, readAsks } = asks;

interface Vectors {
  pairings: {
    name: string;
    asks: Doc | null;
    reads: string[];
    answer: string[] | null;
    screen: Doc | null;
    pair: boolean;
    agreed: string[] | null;
    why: string | null;
  }[];
  requests: { name: string; required: string[]; agreed: unknown; lacks: string[]; status: number }[];
  devices: {
    name: string;
    required: string[];
    entries: { uses: string[]; refused: string[]; stopped: string[] }[];
    paired: string;
    now: string;
    held_from: string | null;
    account: boolean;
    meets: boolean;
    held: boolean;
  }[];
  polls: { name: string; status: number; body: unknown; counted: number; state: string; left: number | null }[];
}

const VECTORS = vectors<Vectors>("asks");
const ROOT = "https://lantern.example.org/";
const ASKS = {
  telemetry: {
    sections: ["system", "apps", "play"],
    uses: ["view", "statistics", "history"],
    required: ["system", "view"],
    proposed: ["play", "statistics"],
    history_days: 365,
  },
};
const CODE = {
  schema: 1,
  code: "KQ4M-7TXD",
  verify: "https://lantern.example.org/pair",
  verify_complete: "https://lantern.example.org/pair?code=KQ4M-7TXD",
  poll: "/api/lantern/v1/pairing/p_1",
  interval: 5,
  expires: 600,
};
const REQUIRING: Partial<TelemetrySettings> = {
  uses: ["view", "statistics", "history"],
  required: ["system", "view"],
  proposed: ["play", "statistics"],
};
const DAY = 86_400_000;

/** A screen as the specification's vectors write it. */
function written(screen: AsksScreen | undefined): Doc | null {
  if (screen === undefined) return null;
  const { historyDays, rankingsAccounts, ...lists } = screen;
  return {
    ...lists,
    ...(historyDays !== undefined ? { history_days: historyDays } : {}),
    ...(rankingsAccounts !== undefined ? { rankings_accounts: rankingsAccounts } : {}),
  };
}

// The vectors.

describe("what a server asks for, by the vectors (SPEC.md § 5.10, § 5.2)", () => {
  for (const c of VECTORS.pairings) {
    test(`before the code: ${c.name} (L-5.10-69, L-5.10-70, L-5.10-71, L-5.10-72)`, () => {
      const plan = pairingPlan(c.asks, c.reads, c.answer);
      assert.deepEqual(written(plan.screen), c.screen);
      assert.deepEqual([plan.pair, plan.why ?? null, plan.agreed ?? null], [c.pair, c.why, c.agreed]);
      // The same from the handshake's model, which keeps the members of a later version.
      if (c.asks !== null) assert.deepEqual(pairingPlan(readAsksDocument(c.asks), c.reads, c.answer), plan);
    });
  }

  for (const c of VECTORS.requests) {
    test(`what a pairing request lacks: ${c.name} (L-5.10-73, L-5.10-74)`, () => {
      const lacks = telemetryLacking(c.required, c.agreed);
      assert.deepEqual(lacks, c.lacks);
      assert.equal(lacks.length > 0 ? 403 : 200, c.status);
    });
  }

  for (const c of VECTORS.devices) {
    test(`a device, met and held: ${c.name} (L-5.10-75, L-5.10-77, L-5.10-82, L-5.10-83)`, () => {
      assert.equal(telemetryMeets(c.required, c.entries), c.meets);
      const heldFrom = c.held_from !== null ? new Date(c.held_from) : undefined;
      const found = telemetryHeld(c.required, c.entries, new Date(c.paired), new Date(c.now), {
        heldFrom,
        account: c.account,
      });
      assert.equal(found, c.held);
    });
  }

  for (const c of VECTORS.polls) {
    test(`while it polls: ${c.name} (L-5.2-19, L-5.2-20, L-5.2-21)`, () => {
      const found = pairingState(c.status, c.body ?? undefined, c.counted);
      assert.deepEqual([found.state, found.left ?? null], [c.state, c.left]);
      assert.equal(found.over, c.state !== "waiting" && c.state !== "seen");
    });
  }

  test("asks read without trust: what is not known and not required is skipped", () => {
    assert.deepEqual(readAsks(undefined), readAsks({}));
    assert.deepEqual(readAsks(null), readAsks({ telemetry: "all of it" }));
    const said = readAsks({
      telemetry: { sections: ["system", 7], uses: ["view"], required: "view", proposed: [3] },
    });
    assert.deepEqual(said, { required: [], proposed: [], older: false });
    const hello = readHandshake({ ...example<Doc>("handshake"), asks: ASKS });
    assert.notEqual(pairingPlanOf(hello, ["system"]).screen, undefined);
  });
});

// The client, before the code.

type Reply = () => Response;

const answerDoc = (body: unknown, status = 200, type = "application/json"): Reply => {
  return () => new Response(JSON.stringify(body), { status, headers: { "Content-Type": type } });
};
const problemDoc = (status: number, body: Doc): Reply => answerDoc(body, status, "application/problem+json");
const waiting = (body?: unknown): Reply =>
  body === undefined ? () => new Response(null, { status: 202 }) : answerDoc(body, 202);
const TOKEN = answerDoc({ schema: 1, token: "et_new", scopes: ["library"], bound: false });

interface Fake {
  client: LanternClient;
  /** Every request that left, the handshake's too. */
  seen: Request[];
}

function fake(of: { asks?: unknown; pairing?: Reply; polls?: Reply[] } = {}): Fake {
  const { asks: _, ...hello } = example<Doc>("handshake");
  const said = { ...hello, ...(of.asks !== undefined ? { asks: of.asks } : {}) };
  const polls = [...(of.polls ?? [])];
  const seen: Request[] = [];
  const fetch = (async (input: string, init: RequestInit) => {
    const request = new Request(input, init);
    seen.push(request);
    const { pathname } = new URL(request.url);
    if (pathname === "/.well-known/lantern") return Response.json(said);
    if (pathname.endsWith("/pairing")) return (of.pairing ?? answerDoc(CODE))();
    const next = pathname.includes("/pairing/") ? polls.shift() : undefined;
    if (next === undefined) throw new Error(`${request.method} ${request.url} should not have left`);
    return next();
  }) as typeof globalThis.fetch;
  const client = new LanternClient(ROOT, {
    transport: new FetchTransport({ fetch }),
    userAgent: AGENT,
    platform: "switch",
  });
  return { client, seen };
}

async function sent({ seen }: Fake): Promise<Doc> {
  return (await (seen.at(-1) as Request).clone().json()) as Doc;
}

/** The device's clock, in the test's hands: seconds. */
function clock(t: TestContext, start: number): { now: number } {
  const at = { now: start };
  t.mock.method(performance, "now", () => at.now * 1000);
  return at;
}

describe("the client, before the code (SPEC.md § 5.10)", () => {
  test("agreed goes to a server that requires, and to no other (L-5.10-72)", async () => {
    const f = fake({ asks: ASKS });
    const plan = pairingPlanOf(await f.client.handshake(), ["system", "play"], ["system", "view", "play"]);
    assert.deepEqual([plan.pair, plan.agreed], [true, ["system", "view"]]);
    await f.client.pair("Lea's Switch", ["library"], { key: false, agreed: ["view", "system", "play"] });
    assert.deepEqual((await sent(f))["agreed"], ["system", "view"]);
    // A section the app does not read may lack.
    await f.client.pair("Lea's Switch", ["library"], { key: false, agreed: ["view"] });
    assert.deepEqual((await sent(f))["agreed"], ["view"]);
    for (const none of [undefined, { telemetry: { ...ASKS.telemetry, required: [] } }]) {
      const other = fake({ asks: none });
      await other.client.pair("Lea's Switch", ["library"], { key: false, agreed: ["system", "view"] });
      assert.equal("agreed" in (await sent(other)), false);
    }
  });

  const refusals: [string, unknown, string[] | undefined, string][] = [
    ["not asked", ASKS, undefined, "refused"],
    ["refused", ASKS, [], "refused"],
    ["a use refused", ASKS, ["system", "statistics"], "refused"],
    [
      "a later choice",
      { telemetry: { ...ASKS.telemetry, required: ["view", "weather"] } },
      ["view", "weather"],
      "older",
    ],
    ["a later member", { ...ASKS, sync: { required: ["wishes"] } }, ["system", "view"], "older"],
  ];
  for (const [name, said, agreed, why] of refusals) {
    test(`no code is asked for, and nothing is sent: ${name} (L-5.10-70, L-5.10-71)`, async () => {
      const f = fake({ asks: said });
      await assert.rejects(
        f.client.pair("Lea's Switch", ["library"], { key: false, agreed }),
        (e) => e instanceof NotAgreed && e.why === why,
      );
      // The handshake, and nothing after it.
      assert.deepEqual(
        f.seen.map((r) => new URL(r.url).pathname),
        ["/.well-known/lantern"],
      );
    });
  }

  test("the server's refusal says what it asks (L-5.10-73, L-5.10-75)", async () => {
    const problem: Doc = {
      schema: 1,
      status: 403,
      code: "agreement_required",
      title: "Agreement required",
      detail: "This server only pairs a device whose user agreed to what it requires.",
      asks: ASKS,
    };
    assert.deepEqual(validate("problem", problem), []);
    // An asks that came after the handshake.
    let f = fake({ pairing: problemDoc(403, problem) });
    const refused = async (): Promise<AgreementRequired> => {
      try {
        await f.client.pair("Lea's Switch", ["library"], { key: false });
      } catch (e) {
        assert.ok(e instanceof AgreementRequired && e instanceof Forbidden, String(e));
        return e;
      }
      return assert.fail("the pairing was taken");
    };
    let e = await refused();
    assert.equal(e.code, "agreement_required");
    assert.deepEqual(readAsks(e.asks).required, ["system", "view"]);
    assert.notEqual(pairingPlan(e.asks, ["system"]).screen, undefined);
    const { asks: _, ...without } = problem;
    f = fake({ pairing: problemDoc(403, without) });
    e = await refused();
    assert.equal(e.asks, undefined);
  });
});

// The client, while it polls.

describe("the client, while it polls (SPEC.md § 5.2)", () => {
  test("the state and the time left while it waits (L-5.2-19, L-5.2-21)", async (t) => {
    const at = clock(t, 1000);
    const polls = [
      waiting(), // an older server: no body
      waiting({ schema: 1, state: "waiting", expires: 412 }),
      waiting({ schema: 1, state: "seen", expires: 400 }),
      waiting({ schema: 1, state: "checked", expires: 9000 }), // a later state, a time that cannot be
      waiting([1, 2]),
      () => new Response("{not json", { status: 202, headers: { "Content-Type": "application/json" } }),
      TOKEN,
    ];
    const f = fake({ polls });
    const pairing = await f.client.pair("Lea's Switch", ["library"], { key: false });
    assert.deepEqual(pairing.progress, new PairingProgress("waiting", 600));
    const shown: PairingProgress[] = [];
    await f.client.waitForPairing(pairing, {
      sleep: async (seconds) => {
        at.now += seconds;
      },
      onProgress: (p) => shown.push(p),
    });
    assert.deepEqual(shown, [
      new PairingProgress("waiting", 600),
      new PairingProgress("waiting", 412),
      new PairingProgress("seen", 400),
      new PairingProgress("waiting", 395),
      new PairingProgress("waiting", 390),
      new PairingProgress("waiting", 385),
    ]);
    assert.deepEqual(pairing.progress, new PairingProgress("paired"));
    assert.ok(pairing.progress.over);
  });

  const ends: [string, Doc | undefined, "refused" | "expired" | "ended"][] = [
    ["refused", { pairing: "refused" }, "refused"],
    ["expired", { pairing: "expired" }, "expired"],
    ["not said", {}, "ended"],
    ["no document", undefined, "ended"],
  ];
  for (const [name, problem, state] of ends) {
    test(`the end says which it was: ${name} (L-5.2-20)`, async () => {
      const gone: Reply =
        problem === undefined
          ? () => new Response("gone", { status: 410, headers: { "Content-Type": "text/plain" } })
          : problemDoc(410, { schema: 1, status: 410, code: "gone", title: "Gone", ...problem });
      const f = fake({ polls: [waiting({ schema: 1, state: "seen", expires: 30 }), gone] });
      const pairing = await f.client.pair("Lea's Switch", ["library"], { key: false });
      const shown: PairingProgress[] = [];
      await assert.rejects(
        f.client.waitForPairing(pairing, { sleep: async () => undefined, onProgress: (p) => shown.push(p) }),
        Gone,
      );
      assert.deepEqual(shown, [new PairingProgress("seen", 30), new PairingProgress(state)]);
      assert.deepEqual([pairing.state, f.seen.length], [state, 4]); // and the polls stop

      const again = fake({ polls: [waiting({ schema: 1, state: "seen", expires: 30 }), gone] });
      const underWay = await again.client.pair("Lea's Switch", ["library"], { key: false });
      assert.equal(await again.client.pollPairing(underWay), undefined);
      assert.deepEqual(underWay.progress, new PairingProgress("seen", 30));
      await assert.rejects(again.client.pollPairing(underWay), Gone);
      assert.deepEqual(underWay.progress, new PairingProgress(state));
    });
  }

  test("the code expires by the device's own count (L-5.2-21)", async (t) => {
    const at = clock(t, 50);
    const f = fake({ polls: [waiting({ schema: 1, state: "waiting", expires: 8 }), waiting()] });
    const pairing = await f.client.pair("Lea's Switch", ["library"], { key: false });
    const shown: PairingProgress[] = [];
    await assert.rejects(
      f.client.waitForPairing(pairing, {
        sleep: async (seconds) => {
          at.now += seconds;
        },
        onProgress: (p) => shown.push(p),
      }),
      Gone,
    );
    assert.deepEqual(shown, [
      new PairingProgress("waiting", 8),
      new PairingProgress("waiting", 3),
      new PairingProgress("expired"),
    ]);
    assert.deepEqual([pairing.left, f.seen.length], [0, 4]); // two polls: the third never left
  });
});

// The server: what it asks for.

const requiring = (settings: Partial<TelemetrySettings> = {}): Promise<Desk> =>
  Desk.open(new MemoryTelemetryStore(), { ...REQUIRING, ...settings });

const ask = (desk: Desk, fields: Doc = {}): Promise<Answer> =>
  desk.shelf.call(undefined, "POST", "/pairing", { schema: 1, device: "Deck", scopes: ["library"], ...fields });

const apps = async (desk: Desk, who: string, path = "/apps"): Promise<number> =>
  (await desk.shelf.call(who, "GET", path, undefined, { "Lantern-Platform": "switch" })).status;

const deskOf = (desk: Desk): PairingDesk => desk.shelf.app.desk as PairingDesk;

describe("the server: what it asks for (SPEC.md § 5.10)", () => {
  test("nothing is proposed nor required until the owner says so (L-5.10-67)", async () => {
    const desk = await Desk.open(new MemoryTelemetryStore());
    assert.equal("asks" in (await desk.hello("lea")), false);
    assert.equal("asks" in (await desk.hello()), false);
    assert.equal(desk.records.asks(), undefined);
    assert.deepEqual([telemetrySettings().required, telemetrySettings().proposed], [[], []]);
    assert.equal((await ask(desk)).status, 200);
  });

  test("asks is the same for every caller (L-4.2-19, L-5.10-65, L-5.10-66)", async () => {
    const desk = await requiring({ heldFrom: new Date("2027-01-12T00:00:00Z"), historyDays: 365 });
    const [account, nobody, without] = [await desk.hello("lea"), await desk.hello(), await desk.hello("deck")];
    const said = (hello: object): unknown => (hello as { asks?: { telemetry: Doc } }).asks;
    assert.deepEqual(said(nobody), said(account));
    assert.deepEqual(said(without), said(account));
    assert.deepEqual(said(account), {
      telemetry: {
        sections: account.telemetry?.["sections"],
        uses: ["view", "statistics", "history"],
        required: ["system", "view"],
        proposed: ["play", "statistics"],
        history_days: account.limits["telemetry_history_days"],
        held_from: "2027-01-12T00:00:00Z",
      },
    });
    assert.equal("telemetry" in nobody, false); // what a token alone reads stays its own (L-5.10-1)
    assert.deepEqual(validate("handshake", nobody), []);
    const ranked = await requiring({
      uses: tm.USES,
      required: ["rankings", "play"],
      proposed: [],
      historyDays: null,
      rankingsAccounts: 3,
    });
    const telemetry = (said(await ranked.hello()) as { telemetry: Doc }).telemetry;
    assert.equal(telemetry["rankings_accounts"], 3);
    assert.equal("history_days" in telemetry, false); // absent as it is in limits: no limit
  });

  const bad: [string, Doc][] = [
    ["no main use", { required: ["system"] }], // L-5.10-68: one of view, statistics, messages and rankings at least
    ["not offered", { required: ["view", "messages"] }], // a use the server does not make
    ["in both", { required: ["view"], proposed: ["view"] }],
    ["unknown", { proposed: ["weather"] }],
    ["a string", { required: "view" }],
    ["off", { required: ["view"], uses: [] }],
    ["no time", { heldFrom: new Date("soon") }],
    ["a text for a time", { heldFrom: "2027-01-12T00:00:00Z" }],
  ];
  for (const [name, settings] of bad) {
    test(`choices that do not stand: ${name} (L-5.10-68)`, () => {
      assert.throws(
        () => telemetrySettings({ uses: ["view", "statistics"], ...settings } as Partial<TelemetrySettings>),
        (e) => e instanceof RangeError && /telemetry/.test(e.message),
      );
    });
  }

  test("the choices in the text's order", () => {
    assert.deepEqual(telemetryChosen(["view", "play"], ["system"], tm.SECTIONS, ["view"]), [
      ["play", "view"],
      ["system"],
    ]);
  });

  test("a pairing without what is required (L-5.10-73, L-5.10-74)", async () => {
    const desk = await requiring();
    const accounts = desk.shelf.accounts;
    const invitation = await accounts.createInvitation("lea", ["library"], "2099-01-01T00:00:00Z", 1);
    const asked: Doc[] = [
      {},
      { agreed: [] },
      { agreed: ["system"] },
      { agreed: ["system"], invitation: invitation.code },
    ];
    for (const fields of asked) {
      const r = await ask(desk, fields);
      assert.deepEqual([r.status, r.code], [403, "agreement_required"], JSON.stringify(r.json));
      assert.deepEqual(r.json["asks"], ((await desk.hello()) as Doc)["asks"]);
      assert.match(String(r.json["detail"]), /update/);
      assert.deepEqual(validate("problem", r.json), []);
    }
    assert.deepEqual(deskOf(desk).waiting(), []);
    // Before an invitation is spent.
    assert.deepEqual(
      (await accounts.invitations()).map((i) => i.id),
      [invitation.id],
    );
    assert.equal((await ask(desk, { agreed: "view" })).status, 400);
    assert.equal((await ask(desk, { agreed: [1] })).status, 400);
    assert.equal((await ask(desk, { agreed: ["view"] })).status, 200); // without the section, which the app may not read
    assert.equal((await ask(desk, { agreed: ["view", "system", "play", "weather"] })).status, 200);
    // What is required of it, in the text's order.
    const kept = deskOf(desk)
      .waiting()
      .map((e) => e.agreed.join(" "))
      .sort();
    assert.deepEqual(kept, ["system view", "view"]);
    const listed = await desk.shelf.call("ada", "GET", "/admin/pairings");
    assert.deepEqual(listed.items.map((p) => (p["agreed"] as string[]).join(" ")).sort(), ["system view", "view"]);
    assert.deepEqual(validate("admin-pairings", listed.json), []);
    const redeemed = await ask(desk, { agreed: ["view"], invitation: invitation.code });
    assert.equal(redeemed.status, 200);
    assert.deepEqual(await accounts.invitations(), []);
  });

  test("a device is held to what is required (L-5.10-75, L-5.10-76)", async () => {
    const desk = await requiring();
    const { app } = desk.shelf;
    // Paired today: a day is given.
    assert.equal(await apps(desk, "lea"), 200);
    assert.deepEqual(await app.heldDevices(), []);
    await desk.sent(201, document({ uses: ["statistics"], consent: "b".repeat(22) })); // an entry, without the use `view`
    const r = await desk.shelf.call("lea", "GET", "/apps", undefined, { "Lantern-Platform": "switch" });
    assert.deepEqual([r.status, r.code], [403, "agreement_required"]);
    assert.deepEqual(r.json["asks"], ((await desk.hello("lea")) as Doc)["asks"]);
    assert.deepEqual(validate("problem", r.json), []);
    const ids = async (user?: string): Promise<string[]> => (await app.heldDevices(user)).map((d) => d.id);
    assert.deepEqual(await ids(), [desk.id("lea-console")]);
    assert.deepEqual(await ids("lea"), [desk.id("lea-console")]);
    assert.equal(await apps(desk, "lea", "/titles"), 403);
    // This device alone.
    assert.deepEqual([await apps(desk, "lea-2"), await apps(desk, "noa")], [200, 200]);
    for (const path of ["/account", "/account/devices", "/telemetry"])
      assert.equal(await apps(desk, "lea", path), 200, path);
    const hello = (await desk.hello("lea")) as unknown as { account: { state: string } };
    assert.deepEqual([hello.account.state, (await desk.items()).length], ["active", 1]);
    await desk.sent(200, document({ uses: ["view", "statistics"], consent: "c".repeat(22) })); // agreed again
    assert.equal(await apps(desk, "lea"), 200);
    assert.deepEqual(await app.heldDevices(), []);
    // A required section refused.
    await desk.sent(200, document({ uses: ["view"], refused: ["system"], system: undefined, consent: "d".repeat(22) }));
    assert.equal(await apps(desk, "lea"), 403);
    // Nothing sent, within a day of pairing.
    assert.deepEqual([await desk.erase(), await apps(desk, "lea")], [204, 200]);
    // Signing out is never held.
    assert.equal((await desk.shelf.call("lea", "DELETE", "/account/devices/current")).status, 204);
  });

  test("who is never held (L-5.10-77, L-5.10-82, L-5.10-83)", async () => {
    const desk = await requiring();
    desk.at = Date.now() + 400 * DAY; // long after every pairing, with no entry
    assert.equal(await apps(desk, "lea"), 403);
    assert.equal(await apps(desk, "deck"), 200); // a token without the scope `account` can send no entry
    const names = (await desk.shelf.app.heldDevices()).map((d) => d.device);
    for (const name of ["lea-console", "lea-2", "noa-console"]) assert.ok(names.includes(name), name);
    assert.equal(names.includes("deck"), false);
    const later = await requiring({ heldFrom: new Date(Date.now() + 500 * DAY) }); // paired before, and that time has not come
    later.at = Date.now() + 400 * DAY;
    assert.equal(await apps(later, "lea"), 200);
    later.at = Date.now() + 501 * DAY;
    assert.equal(await apps(later, "lea"), 403);
    const proposing = await requiring({ required: [] }); // what is only proposed holds no one
    proposing.at = Date.now() + 400 * DAY;
    assert.equal(await apps(proposing, "lea"), 200);
    assert.deepEqual(await proposing.shelf.app.heldDevices(), []);
    assert.ok(MONDAY < Date.now() + 400 * DAY);
  });
});

// The server: where a pairing stands.

describe("the server: where a pairing stands (SPEC.md § 5.2)", () => {
  const started = async (desk: Desk): Promise<{ code: string; path: string }> => {
    const { json } = await ask(desk);
    return { code: String(json["code"]), path: String(json["poll"]).replace("/api/lantern/v1", "") };
  };
  const poll = (desk: Desk, path: string): Promise<Answer> => desk.shelf.call(undefined, "GET", path);

  test("a poll says where the pairing stands (L-5.2-19)", async () => {
    const desk = await Desk.open(new MemoryTelemetryStore());
    const pairings = deskOf(desk);
    let now = 100;
    pairings.clock = () => now;
    const { code, path } = await started(desk);
    const r = await poll(desk, path);
    assert.deepEqual([r.status, r.headers.get("Cache-Control")], [202, "no-store"]);
    assert.deepEqual(r.json, { schema: 1, state: "waiting", expires: 600 });
    assert.deepEqual(validate("pairing-state", r.json), []);
    now += 30.5;
    const entry = pairings.byCode(code);
    assert.ok(entry !== undefined);
    assert.equal(pairings.left(entry), 570);
    pairings.saw(entry);
    // Nothing of who gave the code.
    assert.deepEqual((await poll(desk, path)).json, { schema: 1, state: "seen", expires: 570 });
    now += 5;
    assert.equal(pairings.poll(path.split("/").at(-1) as string), undefined); // as before, for who calls the desk itself
    now += 5;
    await pairings.approve(entry, "lea");
    const done = await poll(desk, path);
    assert.equal(done.status, 200);
    assert.ok(done.json["token"]);
    now += 5;
    const gone = await poll(desk, path);
    assert.deepEqual([gone.status, "pairing" in gone.json], [410, false]); // collected: the server says nothing
  });

  test("a 410 says how the pairing ended (L-5.2-20)", async () => {
    const desk = await Desk.open(new MemoryTelemetryStore());
    const pairings = deskOf(desk);
    let now = 100;
    pairings.clock = () => now;
    const [refused, expired, unpolled] = [
      (await started(desk)).path,
      (await started(desk)).path,
      (await started(desk)).path,
    ];
    for (const path of [refused, unpolled]) {
      const entry = pairings.peek(path.split("/").at(-1) as string);
      assert.ok(entry !== undefined);
      pairings.refuse(entry);
    }
    // The poll that learns it, and those after.
    for (let i = 0; i < 2; i++) {
      const { json } = await poll(desk, refused);
      assert.deepEqual([json["status"], json["pairing"]], [410, "refused"]);
      assert.deepEqual(validate("problem", json), []);
      now += 5;
    }
    now += 600;
    assert.equal((await poll(desk, expired)).json["pairing"], "expired");
    assert.equal((await poll(desk, unpolled)).json["pairing"], "refused"); // refused, though no poll came before the end
    assert.equal("pairing" in (await poll(desk, "/pairing/p_unknown")).json, false);
    now += 601;
    for (const path of [refused, expired, unpolled]) {
      const { json } = await poll(desk, path);
      assert.deepEqual([json["status"], "pairing" in json], [410, false]);
    }
  });
});

// Both, over HTTP.

describe("a client and a server that requires, over HTTP", () => {
  test("the screen first, then the code, its state, and the token", async () => {
    const app = await makeLantern({
      accounts: await demoAccounts(),
      telemetry: new MemoryTelemetryStore(),
      telemetrySettings: REQUIRING,
    });
    const desk = app.desk as PairingDesk;
    const served = await listen(app);
    const c = new NodeLanternClient(served.url, { userAgent: AGENT, platform: "switch" });
    try {
      let plan = pairingPlanOf(await c.handshake(), ["system", "play"]);
      assert.equal(plan.pair, false);
      assert.deepEqual(written(plan.screen), {
        required: ["system", "view"],
        unread: [],
        proposed: ["play", "statistics"],
        optional: ["history"],
        history_days: 365,
      });
      await assert.rejects(c.pair("Lea's Switch", ["library", "account"]), NotAgreed);
      assert.deepEqual(desk.waiting(), []);
      plan = pairingPlanOf(await c.handshake(), ["system", "play"], ["system", "view"]);
      let now = 0;
      desk.clock = () => now;
      const pairing = await c.pair("Lea's Switch", ["library", "account"], { agreed: plan.agreed });
      const shown: string[] = [];
      await c.waitForPairing(pairing, {
        sleep: async () => {
          const entry = desk.byCode(pairing.code);
          if (entry !== undefined && shown.length === 1) {
            assert.deepEqual(entry.agreed, ["system", "view"]);
            desk.saw(entry);
          } else if (entry !== undefined) await desk.approve(entry, "mira");
          now += 10; // the next poll is not too soon
        },
        onProgress: (p) => shown.push(p.state),
      });
      assert.deepEqual([shown, pairing.progress.state], [["waiting", "seen"], "paired"]);
      assert.deepEqual([...((await c.handshake()).account?.scopes ?? [])].sort(), ["account", "library"]);
    } finally {
      await c.close();
      await served.close();
    }
  });
});
