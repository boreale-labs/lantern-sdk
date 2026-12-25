/**
 * A server's maintenance (SPEC.md § 4.4): the specification's vectors, what the server says, closes and lets end, and
 * what the client does of it: nothing forgotten, one handshake for all that waits, files that go on where they stopped.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import { problemError, ServerError, Unavailable } from "../../src/errors.ts";
import { readHandshake, readProblem } from "../../src/generated/models.ts";
import {
  type App,
  type ClientOptions,
  FetchTransport,
  InMaintenance,
  LanternClient,
  type Maintenance as MaintenanceDocument,
  MemorySink,
} from "../../src/index.ts";
import { eventWait, familyOf, mayAsk, understood } from "../../src/maintenance.ts";
import { FileSink } from "../../src/node/index.ts";
import {
  fetchHandler,
  HttpProblem,
  type LanternApp,
  type LanternAppOptions,
  Maintenance,
  MemoryAccounts,
  MemoryLibrary,
  type PlannedMaintenance,
  ServerRequest,
} from "../../src/server/index.ts";
import { addDeltaApps, BASE, blob, EVERY_SCOPE, makeLantern } from "../demo.ts";
import { example, vectors } from "../helpers.ts";

type Doc = Record<string, unknown>;
interface Vectors {
  now: string;
  cases: { name: string; maintenance: unknown; reads: MaintenanceDocument | null }[];
  ask: { name: string; maintenance: unknown; family: string; waited: number; may: boolean }[];
}
const VECTORS = vectors<Vectors>("maintenance");
const NOW = new Date(VECTORS.now);
const FILE = blob("a game that a maintenance stops", 300_000);
const READER = "et_reader-0123456789";
const OWNER = "et_owner-0123456789";
const ROOT = "https://shelf.example.org";
const HELLO = "/.well-known/lantern";

describe("the vectors", () => {
  for (const c of VECTORS.cases)
    test(`[L-4.4-14] what a client reads: ${c.name}`, () => {
      const read = understood(c.maintenance, NOW);
      assert.deepEqual(read ?? null, c.reads);
      const typed = readHandshake({ ...example<Doc>("handshake"), maintenance: c.maintenance }).maintenance;
      assert.deepEqual(understood(typed, NOW), read);
    });
  for (const c of VECTORS.ask)
    test(`[L-4.4-16] what a client asks: ${c.name}`, () => {
      assert.equal(mayAsk(understood(c.maintenance, NOW), c.family, c.waited), c.may);
    });

  test("the family of a route", () => {
    const routes: Record<string, string | undefined> = {
      apps: "library",
      "/apps/missing": "library",
      "files/f_1": "library",
      "chunks/sha256/00": "deltas",
      "grants/sha256/00": "peers",
      "media/m_1": "titles",
      "uploads/u_1": "saves",
      "app-backups/org.example.app": "app_backups",
      "account/devices/current": "account",
      "server/icon/a.png": undefined,
      holograms: undefined,
      "": undefined,
    };
    for (const [route, family] of Object.entries(routes)) assert.equal(familyOf(route), family, route);
    assert.equal(familyOf("changes"), "changes");
    assert.equal(familyOf("changes", true), "events");
  });

  test("[L-18.2-4] the wait after an event is drawn", () => {
    const drawn = Array.from({ length: 200 }, () => eventWait(300));
    assert.ok(Math.min(...drawn) >= 0 && Math.max(...drawn) <= 300 && Math.max(...drawn) - Math.min(...drawn) > 150);
    assert.equal(eventWait(0), 0);
    for (const wrong of [undefined, null, true, -1, 3601, 1.5, "60"]) {
      const wait = eventWait(wrong);
      assert.ok(wait >= 0 && wait <= 60);
    }
  });
});

/** The server's clock and the client's, in Unix seconds, moved together by the test. */
class Clock {
  now = Math.floor(Date.now() / 1000);
  readonly read = (): number => this.now;
}

function library(): MemoryLibrary {
  const lib = new MemoryLibrary({ base: BASE });
  lib.addAppFile({
    data: FILE,
    platform: "switch",
    title_id: "0100AB1200010000",
    app_id: "0100AB1200010000",
    type: "base",
    version_code: 0,
    version_name: "1.0.0",
    name: "Harbour of Paper Boats",
    format: "nsp",
    added: "2026-10-10T12:00:00Z",
  });
  return lib;
}

async function server(clock: Clock, options: Partial<LanternAppOptions> = {}, lib = library()): Promise<LanternApp> {
  const some = ["library", "saves", "requests"];
  const accounts = new MemoryAccounts([
    { name: "mira", scopes: EVERY_SCOPE },
    { name: "noor", scopes: some },
  ]);
  accounts.addToken(OWNER, "mira", "Mira's console", EVERY_SCOPE);
  accounts.addToken(READER, "noor", "Noor's console", some);
  const maintenance = new Maintenance({ clock: clock.read });
  return makeLantern({ accounts, public: false, maintenance, ...options }, {}, lib);
}

interface Said {
  status: number;
  headers: Headers;
  doc: Doc;
  maintenance: Doc | undefined;
}

function request(
  path: string,
  token: string | undefined = READER,
  headers: Record<string, string> = {},
  method = "GET",
): ServerRequest {
  return ServerRequest.fromTarget(method, path.startsWith("/.") ? path : `${BASE}/v1${path}`, {
    headers: { Host: "shelf.example.org", ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
  });
}

async function ask(app: LanternApp, ...args: Parameters<typeof request>): Promise<Said> {
  const { status, headers, body } = await app.handle(request(...args));
  const json = body instanceof Uint8Array && (headers.get("Content-Type") ?? "").includes("json") && body.length > 0;
  const doc = json ? (JSON.parse(new TextDecoder().decode(body)) as Doc) : {};
  return { status, headers, doc, maintenance: doc["maintenance"] as Doc | undefined };
}

async function status(app: LanternApp, ...args: Parameters<typeof request>): Promise<number> {
  return (await ask(app, ...args)).status;
}

/** Where the changes are, for `since`. */
const position = async (app: LanternApp): Promise<string> => (await ask(app, "/changes")).doc["since"] as string;

const keys = (doc: Doc | undefined): string[] => Object.keys(doc ?? {}).sort();

describe("a server's maintenance", () => {
  test("[L-4.4-2] the handshake says it and keeps its features", async () => {
    const clock = new Clock();
    const app = await server(clock);
    const before = (await ask(app, HELLO)).doc;
    assert.ok(!("maintenance" in before));
    const text = { en: "A larger disk.", fr: "Un disque plus grand." };
    app.maintenance.plan({ start: clock.now + 3600, end: clock.now + 7200, text });
    let said = (await ask(app, HELLO, READER, { "Accept-Language": "fr" })).maintenance;
    assert.deepEqual(keys(said), ["active", "end", "start", "text"]);
    assert.equal(said?.["active"], false);
    assert.equal(said?.["text"], "Un disque plus grand.");
    assert.equal(await status(app, "/apps"), 200);
    clock.now += 3600;
    const { maintenance, ...during } = (await ask(app, HELLO)).doc;
    assert.deepEqual(during, before);
    said = maintenance as Doc;
    assert.equal(said["active"], true);
    assert.deepEqual(said["open"], ["events"]);
    assert.equal(said["text"], "A larger disk.");
    clock.now += 3600; // it ends by itself (L-4.4-11)
    assert.deepEqual((await ask(app, HELLO)).doc, before);
    assert.equal(await status(app, "/apps"), 200);
    assert.equal(app.maintenance.planned, undefined);
  });

  test("[L-4.4-3] a closed family answers 503", async () => {
    const clock = new Clock();
    const app = await server(clock);
    const text = { en: "A larger disk.", fr: "Un disque." };
    app.maintenance.plan({ end: clock.now + 1200, text, open: ["requests"] });
    const said = await ask(app, "/apps", READER, { "Accept-Language": "fr-CA" });
    assert.equal(said.status, 503);
    assert.equal(said.doc["code"], "maintenance");
    assert.equal(said.doc["detail"], "Un disque.");
    assert.equal(said.doc["language"], "fr");
    assert.equal(said.headers.get("Content-Language"), "fr");
    assert.equal(said.headers.get("Retry-After"), String(said.maintenance?.["retry"]));
    assert.deepEqual(said.maintenance?.["open"], ["requests"]);
    readProblem(said.doc);
    assert.equal(await status(app, "/requests"), 200);
    assert.equal(await status(app, "/saves"), 503);
    const since = encodeURIComponent(await position(app));
    assert.equal(await status(app, `/changes?since=${since}&wait=0`), 503);
    const icon = ((await ask(app, HELLO)).doc["about"] as { icon: { url: string } }).icon.url;
    assert.equal((await app.handle(ServerRequest.fromTarget("GET", icon, {}))).status, 200);
    app.maintenance.stop();
    assert.equal(await status(app, "/apps"), 200);
  });

  test("[L-4.4-4] the refusals come first", async () => {
    const app = await server(new Clock());
    app.maintenance.plan();
    assert.equal(await status(app, "/apps", ""), 401);
    assert.equal(await status(app, "/apps", "et_unknown-0123456789"), 401);
    assert.equal(await status(app, "/admin/users"), 403);
    assert.equal(await status(app, "/holograms"), 404);
    assert.equal(await status(app, "/files/f_none"), 404);
  });

  test("[L-4.4-5] accounts that cannot be read refuse nobody", async () => {
    const app = await server(new Clock());
    app.maintenance.plan({ accounts: false, text: "The accounts are being restored." });
    for (const path of [HELLO, "/apps", "/admin/users"])
      for (const token of [OWNER, READER, "et_unknown-0123456789"]) {
        const said = await ask(app, path, token);
        assert.equal(said.status, 503);
        assert.deepEqual(keys(said.maintenance), ["active", "retry"]);
      }
    assert.deepEqual(keys((await ask(app, HELLO, "")).maintenance), ["active", "retry"]);
    app.maintenance.stop();
    assert.equal(await status(app, "/apps", "et_unknown-0123456789"), 401);
  });

  test("[L-4.4-6] its words are for the server's people", async () => {
    const clock = new Clock();
    const app = await server(clock);
    app.maintenance.plan({ start: clock.now + 60, text: "Tonight." });
    assert.equal((await ask(app, HELLO, "")).maintenance, undefined);
    clock.now += 60;
    assert.deepEqual(keys((await ask(app, HELLO, "")).maintenance), ["active", "retry"]);
    assert.equal((await ask(app, HELLO)).maintenance?.["text"], "Tonight.");
  });

  test("[L-4.4-7] an end is still to come", async () => {
    const clock = new Clock();
    const app = await server(clock);
    assert.throws(() => app.maintenance.plan({ start: clock.now, end: clock.now }), /after its start/);
    app.maintenance.plan({ longest: 100 });
    const said = (await ask(app, HELLO)).maintenance;
    assert.ok(said !== undefined && !("end" in said));
    clock.now += 100;
    assert.equal((await ask(app, HELLO)).maintenance, undefined);
    app.maintenance.plan({ start: clock.now - 100, end: clock.now - 1 }); // kept, and over before the server was back
    assert.equal(app.maintenance.planned, undefined);
  });

  test("what an owner may not plan", () => {
    const wrong: Partial<PlannedMaintenance>[] = [
      { spread: 59 },
      { spread: 3601 },
      { grace: -1 },
      { longest: 0 },
      { start: Number.NaN },
      { open: ["holograms"] },
      { text: "x".repeat(513) },
      { text: {} },
      { text: "a\x1b[2J" },
    ];
    const m = new Maintenance();
    for (const w of wrong) assert.throws(() => m.plan(w), RangeError, JSON.stringify(w));
    assert.equal(m.planned, undefined);
  });

  test("[L-4.4-8, L-4.4-9] retry is drawn for each answer, after an end that is near", () => {
    for (const [left, spread] of [
      [undefined, 60],
      [7200, 60],
      [7200, 3600],
      [30, 60],
      [30, 900],
      [899, 3600],
    ] as const) {
      const clock = new Clock();
      const m = new Maintenance({ clock: clock.read });
      m.plan({ ...(left !== undefined ? { end: clock.now + left } : {}), spread });
      const drawn = Array.from({ length: 400 }, () => m.document()?.retry as number);
      const [least, most] = [Math.min(...drawn), Math.max(...drawn)];
      assert.ok(least >= 1 && most <= 3600);
      assert.ok(most - least >= Math.min(spread, 3600 - (left ?? 0)) * 0.7, `${left} ${spread}: ${least} to ${most}`);
      if (left !== undefined && left <= 900) assert.ok(least > left);
      m.stop();
    }
  });

  const filePath = async (app: LanternApp): Promise<string> => {
    const file = (await ask(app, "/apps", OWNER)).doc["items"] as { file: string }[];
    return (file[0]?.file ?? "").slice(`${BASE}/v1`.length);
  };

  test("[L-4.4-10] a file begun goes on for a while", async () => {
    const clock = new Clock();
    const app = await server(clock);
    const path = await filePath(app);
    const part = (range: string) => status(app, path, READER, { Range: `bytes=${range}` });
    assert.equal(await part("0-99"), 206);
    app.maintenance.plan({ start: clock.now + 300, grace: 600 });
    clock.now += 300;
    assert.equal(await part("100-199"), 206);
    assert.equal(await status(app, path, READER, {}, "HEAD"), 200);
    clock.now += 599;
    assert.equal(await part("200-299"), 206);
    clock.now += 1;
    assert.equal(await part("300-399"), 503);
  });

  test("[L-4.4-10] who had not begun it waits", async () => {
    const clock = new Clock();
    const app = await server(clock);
    const path = await filePath(app);
    assert.equal(await status(app, path, READER, {}, "HEAD"), 200); // no byte of it
    app.maintenance.plan({ admin: false });
    assert.equal(await status(app, path), 503);
    app.maintenance.stop();
    assert.equal(await status(app, path, OWNER), 200);
    clock.now += 700; // and long since over
    app.maintenance.plan({ admin: false });
    assert.equal(await status(app, path, OWNER), 503);
  });

  test("[L-4.4-12] its owner looks before the others", async () => {
    const app = await server(new Clock());
    app.maintenance.plan({ open: [] });
    assert.equal(await status(app, "/apps", OWNER), 200);
    assert.equal(await status(app, "/admin/users", OWNER), 200);
    const { doc, maintenance } = await ask(app, HELLO, OWNER);
    const offered = Object.entries(doc["features"] as Record<string, number>).filter(([, level]) => level > 0);
    assert.deepEqual(new Set(maintenance?.["open"] as string[]), new Set(offered.map(([f]) => f)));
    app.maintenance.plan({ open: [], admin: false });
    assert.equal(await status(app, "/apps", OWNER), 503);
  });

  test("[L-4.4-11] a restart changes nothing", () => {
    const clock = new Clock();
    const first = new Maintenance({ clock: clock.read });
    const kept = JSON.stringify(first.plan({ text: { en: "A disk." }, longest: 1000, spread: 900 }));
    clock.now += 400;
    const again = new Maintenance({ clock: clock.read });
    again.plan(JSON.parse(kept) as PlannedMaintenance);
    assert.deepEqual(again.planned, first.planned);
    assert.ok(again.active && first.active);
    clock.now += 600;
    assert.ok(!again.active && !first.active);
  });

  test("[L-4.4-13] every stream hears of it, once each, before any answer says it", async () => {
    const clock = new Clock();
    const app = await server(clock);
    const m = app.maintenance;
    const heard = async (path = "/apps") => {
      await ask(app, path);
      return app.hub?.after(0).map((e) => [e.data["active"], e.data["spread"]]);
    };
    m.plan({ start: clock.now + 100, end: clock.now + 200, spread: 300 });
    m.plan({ start: clock.now + 100, end: clock.now + 250, spread: 300 });
    m.plan({ start: clock.now + 100, end: clock.now + 250, spread: 300 }); // the same
    const all: [boolean, number][] = [
      [false, 300],
      [false, 300],
    ];
    assert.deepEqual(await heard(), all);
    clock.now += 100;
    all.push([true, 300]);
    assert.deepEqual(await heard(HELLO), all);
    clock.now += 150;
    all.push([false, 300]);
    assert.deepEqual(await heard(), all);
    m.plan({ start: clock.now + 100 });
    m.stop();
    m.stop();
    all.push([false, 60], [false, 60]);
    assert.deepEqual(await heard(), all);
  });

  test("it begins and ends with nobody asking", async (t) => {
    t.mock.method(console, "error", () => undefined);
    const told: [boolean, number][] = [];
    const m = new Maintenance();
    m.listen(() => {
      throw new Error("one that fails keeps nothing from the others");
    });
    m.listen((active) => told.push([active, Date.now() / 1000]));
    const start = Date.now() / 1000 + 0.2;
    m.plan({ start, end: start + 2 }); // long enough that a slow machine does not sleep through it
    for (let i = 0; i < 400 && told.length < 3; i++) await new Promise((r) => setTimeout(r, 25));
    assert.deepEqual(
      told.map(([active]) => active),
      [false, true, false],
    );
    assert.ok((told[1]?.[1] ?? 0) >= start && (told[2]?.[1] ?? 0) >= start + 2);
    m.plan({ start: Date.now() / 1000 + 60 });
    m.stop();
    assert.equal(told.length, 5);
  });

  test("what comes while the others are told is told too", async () => {
    let now = 1000;
    const told: boolean[] = [];
    const m = new Maintenance({ clock: () => now });
    m.listen((active) => {
      told.push(active);
      now = active ? 5000 : 1060; // it begins, then ends, before the next look
    });
    m.plan({ start: 1060, end: 5000 });
    for (let i = 0; i < 200 && told.length < 3; i++) await new Promise((r) => setTimeout(r, 25));
    assert.deepEqual(told, [false, true, false]);
  });

  /** The lines of a stream, as they come. */
  async function stream(app: LanternApp): Promise<AsyncGenerator<string>> {
    const { status: code, body } = await app.handle(request("/events"));
    assert.equal(code, 200);
    assert.ok(body !== undefined && "stream" in (body as object));
    const { stream: chunks } = body as unknown as { stream: AsyncIterable<Uint8Array> };
    return (async function* () {
      for await (const chunk of chunks) yield new TextDecoder().decode(chunk);
    })();
  }
  const next = async (lines: AsyncGenerator<string>): Promise<string> => (await lines.next()).value as string;

  test("a stream goes on when events are open", async () => {
    const app = await server(new Clock());
    const lines = await stream(app);
    assert.match(await next(lines), /^retry/);
    assert.match(await next(lines), /event: ready/);
    app.maintenance.plan();
    assert.match(await next(lines), /event: maintenance\ndata: \{"schema":1,"active":true,"spread":60\}/);
    app.maintenance.stop();
    assert.match(await next(lines), /"active":false/);
    await lines.return(undefined);
  });

  test("a stream that is closed says why first", async () => {
    const app = await server(new Clock());
    const lines = await stream(app);
    await next(lines);
    await next(lines);
    app.maintenance.plan({ open: [] });
    const rest: string[] = [];
    for await (const line of lines) rest.push(line);
    assert.equal(rest.length, 1);
    assert.match(rest[0] ?? "", /event: maintenance/);
    assert.equal(await status(app, "/events"), 503);
  });

  test("a stream outlives accounts that cannot be read", async () => {
    const app = await server(new Clock());
    const lines = await stream(app);
    await next(lines);
    await next(lines);
    app.maintenance.plan({ accounts: false });
    assert.match(await next(lines), /event: maintenance/);
    app.maintenance.stop();
    assert.match(await next(lines), /"active":false/);
    await lines.return(undefined);
  });

  test("a long poll hears of it", async () => {
    const app = await server(new Clock());
    const since = encodeURIComponent(await position(app));
    setTimeout(() => app.maintenance.plan(), 50);
    const { doc } = await ask(app, `/changes?since=${since}&wait=30`);
    assert.deepEqual(
      (doc["events"] as { event: string }[]).map((e) => e.event),
      ["maintenance"],
    );
    app.maintenance.stop();
  });

  test("a host closes its own routes", async () => {
    const app = await server(new Clock());
    const ours = ServerRequest.fromTarget("GET", "/ours", { headers: { Authorization: `Bearer ${READER}` } });
    const account = await app.account(ours);
    app.checkOpen(ours, account, "library", { file: "f_ours", length: 10 });
    app.maintenance.plan();
    app.checkOpen(ours, account, "library", { file: "f_ours", length: 10 });
    assert.throws(
      () => app.checkOpen(ours, account, "library", { file: "f_other", length: 10 }),
      (e: unknown) => e instanceof HttpProblem && e.status === 503,
    );
  });
});

/** A client of `app`, what it asked, and their time: nothing sleeps. */
class Bench {
  readonly clock: Clock;
  readonly app: LanternApp;
  readonly client: LanternClient;
  readonly asked: string[] = [];
  slept = 0;
  before: (r: Request) => void = () => undefined;

  constructor(clock: Clock, app: LanternApp, options: ClientOptions = {}) {
    this.clock = clock;
    this.app = app;
    const handler = fetchHandler(app, { remote: () => "192.0.2.7" });
    const fetch = (async (input: string, init: RequestInit) => {
      const r = new Request(input, init);
      this.asked.push(new URL(r.url).pathname.replace(`${BASE}/v1`, ""));
      this.before(r);
      return handler(r);
    }) as typeof globalThis.fetch;
    this.client = new LanternClient(ROOT, {
      token: READER,
      platform: "switch",
      transport: new FetchTransport({ fetch }),
      ...options,
    });
    this.client["waiting"].clock = clock.read;
    Object.assign(this.client, {
      sleep: async (seconds: number) => {
        this.slept += seconds;
        clock.now += seconds;
      },
    });
  }

  static async open(options: ClientOptions = {}): Promise<Bench> {
    const clock = new Clock();
    return new Bench(clock, await server(clock), options);
  }

  async theApp(): Promise<App> {
    return (await this.client.apps()).items[0] as App;
  }

  handshakes(): number {
    return this.asked.filter((p) => p === HELLO).length;
  }

  async refused(call: Promise<unknown>): Promise<InMaintenance> {
    const e: unknown = await call.then(
      () => assert.fail("it was answered"),
      (error: unknown) => error,
    );
    assert.ok(e instanceof InMaintenance, String(e));
    return e;
  }
}

describe("a client of a server in maintenance", () => {
  test("[L-4.4-15, L-4.4-16, L-4.4-17] it waits, then asks the handshake once", async () => {
    const b = await Bench.open();
    const theApp = await b.theApp();
    b.app.maintenance.plan({ text: "A larger disk." });
    const error = await b.refused(b.client.apps());
    assert.ok(!(error instanceof ServerError));
    assert.equal(error.detail, "A larger disk.");
    assert.deepEqual(error.maintenance, b.client.maintenance);
    assert.equal(b.client.handshakeDue, error.retryAfter);
    const asked = b.asked.length;
    for (const call of [
      () => b.client.apps(),
      () => b.client.saves(),
      () => b.client.requests(),
      () => b.client.changes(),
    ]) {
      const e = await b.refused(call());
      assert.equal(e.maintenance.text, "A larger disk.");
      assert.ok(e.retryAfter <= error.retryAfter);
    }
    assert.equal(b.asked.length, asked); // none is asked
    b.clock.now += error.retryAfter;
    await b.refused(b.client.apps());
    assert.deepEqual(b.asked.slice(asked), [HELLO]);
    b.app.maintenance.stop();
    b.clock.now += 3600;
    assert.deepEqual(await b.theApp(), theApp); // its token was not forgotten
    assert.deepEqual(b.asked.slice(asked + 1), [HELLO, "/apps"]);
    assert.equal(b.client.maintenance, undefined);
    assert.equal(b.client.handshakeDue, undefined);
  });

  test("a user who tries again is not kept waiting", async () => {
    const b = await Bench.open();
    b.app.maintenance.plan();
    await b.client.handshake();
    assert.equal(b.client.maintenance?.active, true);
    b.app.maintenance.stop();
    await b.client.handshake();
    assert.ok(await b.theApp());
  });

  test("what is open goes on", async () => {
    const b = await Bench.open();
    b.app.maintenance.plan({ open: ["requests"] });
    await b.client.handshake();
    await b.client.requests();
    await b.refused(b.client.apps());
  });

  test("a planned one stops nothing", async () => {
    const b = await Bench.open();
    b.app.maintenance.plan({ start: b.clock.now + 100, text: "Tonight." });
    await b.client.handshake();
    assert.equal(b.client.maintenance?.active, false);
    assert.equal(b.client.maintenance?.text, "Tonight.");
    assert.ok(await b.theApp());
    assert.equal(b.client.handshakeDue, undefined);
  });

  test("another token is told what is its own", async () => {
    const b = await Bench.open();
    b.app.maintenance.plan();
    await b.client.handshake();
    b.client.setToken(OWNER);
    assert.ok(await b.theApp());
  });

  test("accounts that cannot be read keep the token", async () => {
    const b = await Bench.open();
    b.app.maintenance.plan({ accounts: false });
    await b.refused(b.client.handshake());
    b.app.maintenance.stop();
    b.clock.now += 3600;
    assert.ok(await b.theApp());
  });

  test("calls that wait share one handshake", async () => {
    const b = await Bench.open();
    b.app.maintenance.plan();
    await b.client.handshake();
    b.app.maintenance.stop();
    b.clock.now += 3600;
    const asked = b.handshakes();
    await Promise.all(Array.from({ length: 12 }, () => b.theApp()));
    assert.equal(b.handshakes(), asked + 1);
  });

  test("[L-18.2-4] the event has the handshake read again, once, after a wait of its own", async () => {
    const b = await Bench.open();
    await b.theApp();
    const since = await position(b.app);
    b.app.maintenance.plan({ spread: 600 });
    await b.client.handshake();
    b.app.maintenance.stop();
    await b.client.handshake();
    const { events } = await b.client.poll(since, 0);
    assert.deepEqual(
      events.map((e) => e.event),
      ["maintenance", "maintenance"],
    );
    const due = b.client.handshakeDue;
    assert.ok(due !== undefined && due >= 0 && due <= 600);
    b.clock.now += due;
    const asked = b.handshakes();
    await b.theApp();
    await b.theApp();
    assert.equal(b.handshakes(), asked + 1);
  });

  test("a stream waits for the end, without counting a failure", async () => {
    const b = await Bench.open();
    await b.client.handshake();
    b.app.maintenance.plan({ open: [] });
    const waits: number[] = [];
    const events = await b.client.events({
      tries: 2,
      onReconnect: (e, wait) => {
        assert.ok(e instanceof InMaintenance);
        waits.push(wait);
        events.retry = 0;
        // The time the server asked for, without waiting for it.
        b.clock.now += e.retryAfter;
        if (waits.length === 3) b.app.maintenance.stop();
      },
    });
    events.retry = 0;
    // One second is the least a server may ask for: the answers say it.
    b.app.maintenance.document = () => ({ active: b.app.maintenance.active, retry: 1 });
    const { value } = await events[Symbol.asyncIterator]().next();
    assert.equal(value?.event, "ready");
    assert.deepEqual(waits, [1, 1, 1]);
    assert.equal(b.asked.filter((p) => p === "/events").length, 2); // the handshake says it, meanwhile
    await events.close();
    b.app.maintenance.plan({ open: [] });
    await b.client.handshake();
    const once = await b.client.events({ tries: 1 }); // an app may wait by itself
    await b.refused(once[Symbol.asyncIterator]().next());
    b.app.maintenance.stop();
  });

  test("a pairing goes on after it", async () => {
    const b = await Bench.open({});
    const client = new LanternClient(ROOT, { transport: b.client.transport });
    client["waiting"].clock = b.clock.read;
    const pairing = await client.pair("Oren's console", ["library"]);
    b.app.maintenance.plan({ open: [], end: b.clock.now + 90 });
    const waits: number[] = [];
    await assert.rejects(
      client.waitForPairing(pairing, {
        sleep: async (seconds) => {
          waits.push(seconds);
          b.clock.now += seconds;
          if (waits.length === 3) throw new Error("the test stops it");
        },
      }),
      /the test stops it/,
    );
    assert.ok((waits[0] ?? 0) > 90 && (waits[1] ?? 0) < 60, String(waits));
  });

  test("signing out looks at the server again first", async () => {
    const b = await Bench.open();
    b.app.maintenance.plan();
    await b.client.handshake();
    b.app.maintenance.stop();
    assert.equal(await b.client.signOut(), true);
    assert.equal(await status(b.app, "/apps"), 401);
    const other = new Bench(b.clock, b.app, { token: OWNER });
    b.app.maintenance.plan({ admin: false });
    await other.client.handshake();
    assert.equal(await other.client.signOut(), false);
  });
});

describe("a file that a maintenance stops", () => {
  const folder = mkdtempSync(join(tmpdir(), "lantern-maintenance-"));
  after(() => rmSync(folder, { recursive: true, force: true }));
  let made = 0;
  /** Where the file goes, and what an earlier call left of it: its first 100,000 bytes. */
  async function stopped(): Promise<FileSink> {
    const sink = new FileSink(join(folder, `${++made}.nsp`));
    await sink.append(FILE.subarray(0, 100_000));
    await sink.close();
    return sink;
  }
  const ways: [string, (b: Bench, app: App, sink: FileSink, progress?: (done: number) => void) => Promise<void>][] = [
    [
      "download",
      (b, app, sink, progress) =>
        b.client.download(app.file, sink, { sha256: app.sha256, size: app.size, ...(progress ? { progress } : {}) }),
    ],
    ["downloadFile", (b, app, sink, progress) => b.client.downloadFile(app, sink, progress ? { progress } : {})],
  ];

  for (const [name, get] of ways) {
    test(`[L-4.4-18] ${name}: it goes on where it stopped, hours later, whatever patience says`, async () => {
      const said: MaintenanceDocument[] = [];
      const heard: number[] = [];
      const b = await Bench.open({
        patience: 10,
        onPace: (h) => void (h.wait > 0 && heard.push(h.wait)),
        onMaintenance: (m) => said.push(m) > 0,
      });
      const app = await b.theApp();
      const sink = await stopped();
      b.app.maintenance.plan({ end: b.clock.now + 5 * 3600, text: "A larger disk." });
      const ranges: (string | null)[] = [];
      b.before = (r) => {
        if (r.url.includes("/files/")) ranges.push(r.headers.get("Range"));
        if (b.slept > 3600 && b.slept < 3 * 3600) throw new TypeError("nobody answers");
      };
      await get(b, app, sink);
      assert.deepEqual(new Uint8Array(readFileSync(sink.dest)), FILE);
      assert.ok(b.slept >= 5 * 3600 && heard.length >= 5 * 3600);
      assert.ok(said.every((m) => m.text === "A larger disk."));
      // downloadFile() learns it from the grant.
      assert.deepEqual(ranges, name === "download" ? ["bytes=100000-", "bytes=100000-"] : ["bytes=100000-"]);
      assert.equal(b.asked.filter((p) => p === "/apps").length, 1);
      assert.ok(b.asked.length < 80);
    });

    test(`${name}: without waiting, what there is is kept`, async () => {
      const b = await Bench.open();
      const app = await b.theApp();
      const sink = await stopped();
      b.app.maintenance.plan();
      for (let i = 0; i < 3; i++) await b.refused(get(b, app, sink));
      assert.equal(b.asked.filter((p) => /^\/(files|grants)\//.test(p)).length, 1);
      assert.equal(statSync(`${sink.dest}.part`).size, 100_000);
      b.app.maintenance.stop();
      b.clock.now += 3600;
      const seen: number[] = [];
      await get(b, app, sink, (done) => seen.push(done));
      assert.deepEqual(new Uint8Array(readFileSync(sink.dest)), FILE);
      assert.ok((seen[0] ?? 0) > 100_000);
    });
  }

  test("an app that says no is told, and one that throws stops it", async () => {
    for (const [onMaintenance, expected] of [
      [async () => false, InMaintenance],
      [() => assert.fail("no more"), assert.AssertionError],
    ] as const) {
      const b = await Bench.open({ onMaintenance });
      const app = await b.theApp();
      b.app.maintenance.plan();
      await assert.rejects(b.client.downloadFile(app, new MemorySink()), expected);
    }
  });

  test("a small file is not waited for", async () => {
    const b = await Bench.open({ onMaintenance: () => true });
    const app = await b.theApp();
    b.app.maintenance.plan();
    await b.refused(b.client.fetchFile(app.file, app));
    assert.equal(b.slept, 0);
  });

  /** The two versions of an update that carry indexes, and a maintenance as the first range of the file is asked for. */
  async function chunked(options: ClientOptions, end: number): Promise<{ b: Bench; app: App; old: Uint8Array }> {
    const clock = new Clock();
    const lib = new MemoryLibrary({ base: BASE });
    addDeltaApps(lib);
    const b = new Bench(clock, await server(clock, {}, lib), options);
    const app = (await b.client.apps()).items.find((a) => a.version_code === 131072) as App;
    let planned = false;
    b.before = (r) => {
      if (!r.url.includes("/files/") || planned) return;
      planned = true;
      b.app.maintenance.plan({ end: clock.now + end, grace: 0 });
    };
    return { b, app, old: blob("ferry-v1", 600000) };
  }
  const sha256 = (data: Uint8Array): string => createHash("sha256").update(data).digest("hex");

  test("a file read by chunks waits too, and gives no byte twice (§ 22.5)", async () => {
    const { b, app } = await chunked({ onMaintenance: () => true }, 7200);
    const got: Uint8Array[] = [];
    for await (const chunk of b.client.readChecked(app)) got.push(chunk);
    assert.equal(sha256(Buffer.concat(got)), app.sha256);
    assert.ok(b.slept >= 7200);
  });

  test("a delta waits too", async () => {
    const { b, app, old } = await chunked({ onMaintenance: () => true }, 7200);
    const sink = new MemorySink();
    const reports: unknown[] = [];
    await b.client.downloadWithSeeds(app, sink, [old], { onDelta: (r) => reports.push(r) });
    assert.equal(sha256(sink.bytes()), app.sha256);
    assert.ok(b.slept >= 7200);
    assert.equal(reports.length, 1);
  });

  test("a delta that does not wait keeps what is there, and does not read the whole file", async () => {
    const { b, app, old } = await chunked({}, 7200);
    const sink = new FileSink(join(folder, "delta.nsp"));
    await b.refused(b.client.downloadWithSeeds(app, sink, [old]));
    assert.ok((await sink.heldSize()) > 0);
    await sink.close();
    assert.equal(b.asked.filter((p) => p.startsWith("/files/")).length, 1);
  });

  test("a mirror's 503 is not the server's", async () => {
    const theApp = (await (await Bench.open()).theApp()) as App;
    const asked: string[] = [];
    const fetch = (async (input: string) => {
      asked.push(input);
      if (input.includes("mirror"))
        return Response.json(
          { schema: 1, status: 503, code: "maintenance" },
          { status: 503, headers: { "Retry-After": "600" } },
        );
      if (input.endsWith(HELLO)) return Response.json(example<Doc>("handshake"));
      return new Response(FILE.slice(), { headers: { "Content-Length": String(FILE.length) } });
    }) as typeof globalThis.fetch;
    const side = new FetchTransport({ fetch });
    const client = new LanternClient(ROOT, {
      transport: side,
      elsewhere: () => side,
      onSourceFailure: () => undefined,
    });
    const sink = new MemorySink();
    const mirrors = [{ url: "https://mirror.example.org/game.nsp" }];
    await client.downloadFile({ ...theApp, mirrors } as App, sink, { mirrors: true });
    assert.deepEqual(sink.bytes(), FILE);
    assert.ok(asked.some((a) => a.includes("mirror")));
    assert.equal(client.maintenance, undefined);
  });
});

describe("the error", () => {
  const encoded = (doc: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify(doc));

  test("a 503 maintenance that says nothing more is one under way", () => {
    const problem = { schema: 1, type: "about:blank", title: "Maintenance", status: 503, code: "maintenance" };
    for (const [after, retry] of [
      ["120", 120],
      ["0", 600],
      ["999999999", 600],
      ["soon", 600],
    ] as const) {
      const found = problemError(503, encoded(problem), new Headers({ "Retry-After": after }));
      assert.ok(found instanceof InMaintenance);
      assert.deepEqual(found.maintenance, { active: true, open: [], retry });
      assert.equal(found.retryAfter, retry);
    }
    const planned = problemError(503, encoded({ ...problem, maintenance: { active: false } }));
    assert.ok(planned instanceof InMaintenance && planned.retryAfter === 600);
    assert.ok(problemError(503, new TextEncoder().encode("<html>")) instanceof Unavailable);
  });
});
