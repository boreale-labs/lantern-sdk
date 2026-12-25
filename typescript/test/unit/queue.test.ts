/**
 * The line for a server's files (SPEC.md § 25): the specification's vectors, what LanternApp asks of the application's
 * line and says of it, and what the client does: it waits however long, one asks for all, the file begins by itself.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, test } from "node:test";
import { problemError } from "../../src/errors.ts";
import {
  type App,
  type ClientOptions,
  Conflict,
  FetchTransport,
  LanternClient,
  MemorySink,
  Queued,
  type QueuePlace,
  ServerError,
} from "../../src/index.ts";
import { canWait, mayTake, readPlace } from "../../src/line.ts";
import {
  type FileLine,
  fetchHandler,
  HttpProblem,
  type LanternApp,
  type LanternAppOptions,
  type LineCaller,
  Maintenance,
  MemoryAccounts,
  MemoryLibrary,
  ServerRequest,
} from "../../src/server/index.ts";
import { placeDocument } from "../../src/server/line.ts";
import { addDeltaApps, BASE, blob, makeLantern } from "../demo.ts";
import { vectors } from "../helpers.ts";
import { DemoLine } from "../line.ts";

type Doc = Record<string, unknown>;
interface Vectors {
  cases: { name: string; queue: unknown; retry_after?: unknown; reads: Doc | null }[];
  ask: { name: string; queue: unknown; waited: number; told?: boolean; may: boolean }[];
}
const VECTORS = vectors<Vectors>("queue");
const FILE = blob("a game that others are served before", 300_000);
const NOOR = "et_reader-0123456789";
const MIRA = "et_owner-0123456789";
const WAITS = { "Lantern-Queue": "?1" };
const encoded = (doc: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify(doc));

describe("the vectors", () => {
  for (const c of VECTORS.cases)
    test(`[L-25.5-5] what a client reads: ${c.name}`, () => {
      if (!("retry_after" in c)) {
        assert.deepEqual(readPlace(c.queue) ?? null, c.reads);
        return;
      }
      // Through a 503's own answer, as the client does.
      const said = { schema: 1, type: "about:blank", title: "Waiting", status: 503, code: "queued" };
      const headers = new Headers(c.retry_after === null ? {} : { "Retry-After": String(c.retry_after) });
      const error = problemError(503, encoded(c.queue === null ? said : { ...said, queue: c.queue }), headers);
      assert.ok(error instanceof Queued && !(error instanceof ServerError));
      assert.deepEqual(error.place, c.reads);
      assert.equal(error.retryAfter, c.reads?.["retry"]);
    });
  for (const c of VECTORS.ask)
    test(`[L-25.5-2] when a client asks: ${c.name}`, () => {
      assert.equal(mayTake(readPlace(c.queue), c.waited, c.told), c.may);
    });

  test("who says that it can wait", () => {
    for (const yes of ["?1", " ?1 ", "?1;late"]) assert.ok(canWait(yes), yes);
    for (const no of ["?0", "1", "?11", "", undefined, null]) assert.ok(!canWait(no), String(no));
  });
});

/** The server's clock, the client's and the line's, in Unix seconds. */
class Clock {
  now = Math.floor(Date.now() / 1000);
  readonly read = (): number => this.now;
}

function shelf(): MemoryLibrary {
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

async function server(
  clock: Clock,
  queue: FileLine,
  options: Partial<LanternAppOptions> = {},
  lib = shelf(),
): Promise<LanternApp> {
  const accounts = new MemoryAccounts([
    { name: "mira", scopes: ["library"] },
    { name: "noor", scopes: ["library"] },
  ]);
  accounts.addToken(MIRA, "mira", "Mira's console", ["library"]);
  accounts.addToken(NOOR, "noor", "Noor's console", ["library"]);
  const maintenance = new Maintenance({ clock: clock.read });
  return makeLantern({ accounts, public: false, maintenance, queue, ...options }, {}, lib);
}

/** A line of one turn, which somebody else holds, and its server. */
async function busy(options: Partial<LanternAppOptions> = {}, lib = shelf()) {
  const clock = new Clock();
  const line = new DemoLine({ slots: 1, passes: 2, clock: clock.read });
  line.hold();
  const app = await server(clock, line, options, lib);
  const [first] = await app.library.apps();
  return { clock, line, app, path: (first?.file ?? "").slice(`${BASE}/v1`.length) };
}

async function ask(app: LanternApp, method: string, path: string, token = NOOR, headers: Record<string, string> = {}) {
  const request = ServerRequest.fromTarget(method, path.startsWith("/.") ? path : `${BASE}/v1${path}`, {
    headers: { Host: "shelf.example.org", ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    remote: "192.0.2.7",
  });
  const answer = await app.handle(request);
  const json = answer.body instanceof Uint8Array && (answer.headers.get("Content-Type") ?? "").includes("json");
  const text = json ? new TextDecoder().decode(answer.body as Uint8Array) : "";
  return { status: answer.status, headers: answer.headers, doc: (text ? JSON.parse(text) : {}) as Doc };
}

describe("a server whose files wait", () => {
  test("[L-25.1-2, L-25.3-1] who waits is told its place, and has one", async () => {
    const { app, line, path } = await busy();
    assert.equal(((await ask(app, "GET", "/.well-known/lantern")).doc["features"] as Doc)["queue"], 1);
    const { status, headers, doc } = await ask(app, "GET", path, NOOR, WAITS);
    assert.equal(status, 503);
    assert.equal(doc["code"], "queued");
    assert.deepEqual(doc["queue"], { state: "waiting", position: 1, retry: 10, keep: 900, passes: 2 });
    assert.equal(headers.get("Retry-After"), "10");
    assert.equal(headers.get("Lantern-Pace"), "busy");
    assert.equal(headers.get("Cache-Control"), "no-store");
    const place = async (token: string) =>
      ((await ask(app, "GET", path, token, WAITS)).doc["queue"] as Doc)["position"];
    assert.equal(await place(MIRA), 2);
    assert.equal(await place(NOOR), 1);
    await line.free();
    assert.equal((await ask(app, "GET", path, NOOR, WAITS)).status, 200);
    assert.equal((await ask(app, "GET", path, MIRA, WAITS)).status, 503);
  });

  test("[L-25.1-1, L-25.1-4] only the bytes of a file wait, and what is refused takes no place", async () => {
    const { app, line, path } = await busy();
    const status = async (...args: Parameters<typeof ask> extends [unknown, ...infer R] ? R : never) =>
      (await ask(app, ...args)).status;
    assert.equal(await status("GET", "/apps", NOOR, WAITS), 200);
    assert.equal(await status("HEAD", path, NOOR, WAITS), 200);
    assert.equal(await status("GET", "/files/f_none", NOOR, WAITS), 404);
    assert.equal(await status("GET", path, "", WAITS), 401);
    assert.equal(await status("GET", path, NOOR, { ...WAITS, Range: "bytes=900000-" }), 416);
    app.maintenance.plan({ admin: false });
    assert.equal((await ask(app, "GET", path, NOOR, WAITS)).doc["code"], "maintenance");
    app.maintenance.stop();
    assert.equal(line.asked.length, 0);
    assert.equal(line.places.size, 0);
  });

  test("[L-25.1-3, L-25.1-5] a client that cannot wait gets its bytes, and is never told", async () => {
    let limited = false;
    const pace = () => (limited ? ({ word: "limited", on: "account", endsIn: 60 } as const) : undefined);
    const { app, line, path } = await busy({ pace });
    for (const headers of [{}, { "Lantern-Queue": "?0" }]) {
      const said = await ask(app, "GET", path, NOOR, { Range: "bytes=0-99", ...headers });
      assert.equal(said.status, 206);
      assert.equal(said.headers.get("Lantern-Pace"), "busy");
    }
    const sha256 = createHash("sha256").update(FILE).digest("hex");
    assert.deepEqual(line.asked.at(-1)?.file, { sha256, size: FILE.length, length: 100, canWait: false });
    assert.equal(line.places.size, 1); // it took its place
    limited = true; // what the application says of it goes first
    assert.match((await ask(app, "GET", path)).headers.get("Lantern-Pace") ?? "", /^limited/);
    limited = false;
    await line.free();
    assert.equal((await ask(app, "GET", path)).headers.get("Lantern-Pace"), null);
  });

  test("who the line knows a caller by: its device, else its address, which is not in the key", async () => {
    const callers: LineCaller[] = [];
    const line = new DemoLine();
    line.look = async (caller) => {
      callers.push(caller);
      return { state: "free" };
    };
    const app = await server(new Clock(), line, { public: true });
    for (const token of [NOOR, MIRA, "", ""]) assert.equal((await ask(app, "GET", "/queue", token)).status, 200);
    const [noor, mira, nobody, again] = callers as [LineCaller, LineCaller, LineCaller, LineCaller];
    assert.deepEqual([noor.user, mira.user, nobody.user], ["noor", "mira", undefined]);
    assert.equal(noor.key, `d:${noor.account.device}`);
    assert.notEqual(noor.key, mira.key);
    assert.equal(nobody.key, again.key);
    assert.equal(nobody.address, "192.0.2.7");
    assert.ok(!nobody.key.includes("192.0.2"));
  });

  test("[L-25.2-1, L-25.2-2, L-25.2-3, L-25.2-4] where a device stands", async () => {
    const { app, line, path } = await busy();
    const said = await ask(app, "GET", "/queue");
    assert.equal(said.headers.get("Cache-Control"), "no-store");
    assert.deepEqual(said.doc, { schema: 1, state: "full", position: 1, passes: 2 });
    assert.equal(line.places.size, 0); // it takes none
    await ask(app, "GET", path, NOOR, WAITS);
    const waiting = (await ask(app, "GET", "/queue")).doc;
    assert.deepEqual([waiting["state"], waiting["retry"], waiting["keep"]], ["waiting", 10, 900]);
    assert.equal((await ask(app, "HEAD", "/queue")).status, 200);
    await line.free();
    assert.equal((await ask(app, "GET", "/queue")).doc["state"], "turn");
    for (let i = 0; i < 2; i++) assert.equal((await ask(app, "DELETE", "/queue")).status, 204); // with or without one
    assert.equal((await ask(app, "GET", "/queue")).doc["state"], "free");
    assert.equal((await ask(app, "POST", "/queue")).status, 405);
  });

  test("[L-25.4-1, L-25.4-2, L-25.4-5] a pass asked for twice costs one, and nobody is told", async () => {
    const { app, path } = await busy();
    const none = await ask(app, "PUT", "/queue/pass");
    assert.deepEqual([none.status, none.doc["code"]], [409, "conflict"]);
    for (const token of [MIRA, NOOR]) await ask(app, "GET", path, token, WAITS);
    for (let i = 0; i < 2; i++) {
      const { doc } = await ask(app, "PUT", "/queue/pass");
      assert.deepEqual([doc["position"], doc["priority"], doc["passes"]], [1, true, 1]);
    }
    const other = (await ask(app, "GET", "/queue", MIRA)).doc;
    assert.equal(other["position"], 2);
    assert.ok(!("priority" in other));
    assert.equal((await ask(app, "GET", "/queue/pass")).status, 405);
  });

  test("a server without a line", async () => {
    const { app, path } = await busy();
    app.queue = undefined;
    assert.equal(((await ask(app, "GET", "/.well-known/lantern")).doc["features"] as Doc)["queue"], 0);
    for (const [method, route] of [
      ["GET", "/queue"],
      ["DELETE", "/queue"],
      ["PUT", "/queue/pass"],
    ] as const)
      assert.equal((await ask(app, method, route)).status, 404);
    assert.equal((await ask(app, "GET", path, NOOR, WAITS)).status, 200);
  });

  test("a line that fails costs nobody its file", async () => {
    const failures: unknown[] = [];
    const { app, line, path } = await busy({ onError: (e) => failures.push(e) });
    line.place = () => Promise.reject(new Error("the line is lost"));
    assert.equal((await ask(app, "GET", path, NOOR, WAITS)).status, 200);
    assert.equal(String(failures[0]), "Error: the line is lost");
    line.place = () => Promise.reject(new HttpProblem(429, "slow_down", "Later.", { headers: { "Retry-After": "5" } }));
    assert.equal((await ask(app, "GET", path, NOOR, WAITS)).status, 429);
    line.place = async () => ({ state: "turn" });
    assert.equal((await ask(app, "GET", path, NOOR, WAITS)).status, 200);
  });

  test("[L-25.1-2, L-25.2-1] retry and keep are always there, within their bounds, keep twice retry", () => {
    assert.deepEqual(placeDocument({ state: "waiting" }), { state: "waiting", retry: 60, keep: 120 });
    const wrong = { state: "waiting", retry: 5, keep: 20, position: 0, wait: -1, priority: false };
    assert.deepEqual(placeDocument(wrong), { state: "waiting", retry: 5, keep: 60 });
    assert.equal(placeDocument({ state: "waiting", retry: 300, keep: 100 }).keep, 600);
    assert.deepEqual(placeDocument({ state: "free", position: 3, retry: 5 }), { state: "free" });
    assert.throws(() => placeDocument({ state: "paused" }), /paused/);
  });

  test("[L-25.2-5] a turn is told to its device alone", async () => {
    const { app, line, path } = await busy();
    await ask(app, "GET", path, NOOR, WAITS);
    const since = encodeURIComponent((await ask(app, "GET", "/changes")).doc["since"] as string);
    await line.free();
    const heard = async (token: string) =>
      ((await ask(app, "GET", `/changes?since=${since}&wait=0`, token)).doc["events"] as Doc[]).map((e) => [
        e["event"],
        e["data"],
      ]);
    assert.deepEqual(await heard(NOOR), [["turn", { schema: 1, hold: 60 }]]);
    assert.deepEqual(await heard(MIRA), []);
    const { body } = await app.handle(
      ServerRequest.fromTarget("GET", `${BASE}/v1/events?since=${since}`, {
        headers: { Host: "shelf.example.org", Authorization: `Bearer ${NOOR}` },
      }),
    );
    const lines = (body as unknown as { stream: AsyncGenerator<Uint8Array> }).stream;
    let text = "";
    for (let i = 0; i < 3; i++) text += new TextDecoder().decode((await lines.next()).value as Uint8Array);
    await lines.return(undefined);
    assert.match(text, /event: turn\ndata: \{"schema":1,"hold":60\}/);
    for (const hold of [9, 601, 60.5]) await assert.rejects(app.turnCame("d:any", hold), RangeError);
  });
});

/** A client of a server whose files wait, what it asked, and their time: nothing sleeps. */
class Bench {
  readonly client: LanternClient;
  readonly asked: string[] = [];
  readonly slept: number[] = [];
  before: (r: Request) => void = () => undefined;
  onSleep: () => Promise<void> = async () => undefined;

  constructor(clock: Clock, app: LanternApp, options: ClientOptions = {}) {
    const handler = fetchHandler(app, { remote: () => "192.0.2.7" });
    const fetch = (async (input: string, init: RequestInit) => {
      const r = new Request(input, init);
      this.asked.push(new URL(r.url).pathname.replace(`${BASE}/v1`, ""));
      this.before(r);
      return handler(r);
    }) as typeof globalThis.fetch;
    this.client = new LanternClient("https://shelf.example.org", {
      token: NOOR,
      transport: new FetchTransport({ fetch }),
      ...options,
    });
    this.client["waiting"].clock = clock.read;
    this.client["line"].clock = clock.read;
    Object.assign(this.client, {
      sleep: async (seconds: number) => {
        clock.now += seconds;
        this.slept.push(seconds);
        await this.onSleep();
      },
    });
  }

  get waited(): number {
    return this.slept.reduce((a, b) => a + b, 0);
  }

  async theApp(): Promise<App> {
    return (await this.client.apps()).items[0] as App;
  }

  files(): number {
    return this.asked.filter((p) => p.startsWith("/files/")).length;
  }
}

type Get = (c: LanternClient, app: App, sink: MemorySink) => Promise<void>;
const WAYS: [string, Get][] = [
  ["download", (c, app, sink) => c.download(app.file, sink, { sha256: app.sha256, size: app.size })],
  ["downloadFile", (c, app, sink) => c.downloadFile(app, sink)],
];

async function waiting(options: ClientOptions = {}) {
  const all = await busy();
  return { ...all, b: new Bench(all.clock, all.app, options) };
}

describe("a client whose file waits", () => {
  for (const [name, get] of WAYS) {
    test(`[L-25.5-1, L-25.5-2, L-25.5-4] ${name}: it waits, whatever patience says, and goes on by itself`, async () => {
      const told: QueuePlace[] = [];
      const heard: number[] = [];
      const { b, clock } = await waiting({
        onQueue: (place) => told.push(place) > 0,
        onPace: (h) => void (h.wait > 0 && heard.push(h.wait)),
        patience: 10,
      });
      const app = await b.theApp();
      await b.client.handshake();
      const sink = new MemorySink();
      await sink.append(FILE.subarray(0, 100_000));
      const looked: number[] = [];
      const ranges: (string | null)[] = [];
      b.before = (r) => {
        if (r.url.endsWith("/queue")) looked.push(clock.now);
        if (r.url.includes("/files/")) ranges.push(r.headers.get("Range"));
      };
      await get(b.client, app, sink);
      assert.deepEqual(sink.bytes(), FILE);
      assert.ok(b.waited >= 1200 && Math.max(...b.slept) <= 1); // the event may come meanwhile
      assert.equal(heard.length, b.slept.length);
      assert.ok(told.length > 1 && told.every((p) => p.state === "waiting" && p.position === 1 && !p.priority));
      assert.equal(ranges.length, 2);
      assert.match(ranges[1] ?? "", /^bytes=100000-/);
      assert.ok(looked.every((at, i) => i === 0 || at - (looked[i - 1] ?? 0) >= 10));
      assert.equal(b.client.place, undefined);
    });

    test(`[L-25.5-6] ${name}: one that is given up gives its place back, and keeps what is there`, async () => {
      const { b, line } = await waiting({ onQueue: async () => false });
      const app = await b.theApp();
      const sink = new MemorySink();
      await sink.append(FILE.subarray(0, 100_000));
      await assert.rejects(
        get(b.client, app, sink),
        (e: unknown) => e instanceof Queued && e.left && e.place.position === 1,
      );
      assert.equal(b.asked.at(-1), "/queue");
      assert.equal(line.places.size, 0);
      assert.equal(await sink.heldSize(), 100_000);
    });
  }

  test("without onQueue the server is not told, and sends the bytes", async () => {
    const { b, line } = await waiting();
    const sent: (string | null)[] = [];
    b.before = (r) => sent.push(r.headers.get("Lantern-Queue"));
    const sink = new MemorySink();
    await b.client.downloadFile(await b.theApp(), sink);
    assert.deepEqual(sink.bytes(), FILE);
    assert.deepEqual(new Set(sent), new Set([null]));
    assert.deepEqual([b.slept.length, line.asked[0]?.file.canWait], [0, false]);
  });

  test("only a file that waits says that it can: not a small one read whole, nor a document", async () => {
    const { b, line } = await waiting({ onQueue: () => true });
    await line.free();
    const sent: [boolean, string | null][] = [];
    b.before = (r) => sent.push([r.url.includes("/files/"), r.headers.get("Lantern-Queue")]);
    const app = await b.theApp();
    await b.client.downloadFile(app, new MemorySink());
    assert.ok(sent.every(([file, said]) => said === (file ? "?1" : null)));
    sent.length = 0;
    await b.client.fetchFile(app.file, app);
    assert.deepEqual(sent, [[true, null]]);
  });

  test("a file read by chunks waits too, checked as it comes or with seeds", async () => {
    for (const way of ["readChecked", "downloadWithSeeds"] as const) {
      const lib = new MemoryLibrary({ base: BASE });
      addDeltaApps(lib);
      const { clock, app } = await busy({}, lib);
      const b = new Bench(clock, app, { onQueue: () => true });
      const update = (await b.client.apps()).items.find((a) => a.version_code === 131072) as App;
      const sink = new MemorySink();
      if (way === "downloadWithSeeds") await b.client.downloadWithSeeds(update, sink, [blob("ferry-v1", 600000)]);
      else {
        for await (const chunk of b.client.readChecked(update)) await sink.append(chunk);
        await sink.commit();
      }
      assert.equal(createHash("sha256").update(sink.bytes()).digest("hex"), update.sha256);
      assert.ok(b.waited >= 1200);
    }
  });

  test("a delta that is given up is not read whole instead", async () => {
    const lib = new MemoryLibrary({ base: BASE });
    addDeltaApps(lib);
    const { clock, app } = await busy({}, lib);
    const b = new Bench(clock, app, { onQueue: () => false });
    const update = (await b.client.apps()).items.find((a) => a.version_code === 131072) as App;
    const seeds = [blob("ferry-v1", 600000)];
    await assert.rejects(b.client.downloadWithSeeds(update, new MemorySink(), seeds), Queued);
    assert.equal(b.files(), 1);
  });

  test("[L-25.5-2] the event ends the wait: the file is asked for at once, and nothing before it", async () => {
    const { b, app, line } = await waiting({ onQueue: () => true });
    const theApp = await b.theApp();
    const since = (await ask(app, "GET", "/changes")).doc["since"] as string;
    b.onSleep = async () => {
      if (b.slept.length !== 3) return;
      await line.free();
      await b.client.poll(since, 0);
    };
    await b.client.downloadFile(theApp, new MemorySink());
    assert.equal(b.slept.length, 3);
    assert.equal(b.files(), 2);
    assert.ok(!b.asked.includes("/queue"));
  });

  test("[L-25.5-3] one asks for all", async () => {
    const { b, clock } = await waiting({ onQueue: () => true });
    const app = await b.theApp();
    const began = clock.now;
    const sinks = Array.from({ length: 6 }, () => new MemorySink());
    await Promise.all(sinks.map((sink) => b.client.downloadFile(app, sink)));
    for (const sink of sinks) assert.deepEqual(sink.bytes(), FILE);
    assert.ok(b.asked.filter((p) => p === "/queue").length <= (clock.now - began) / 10 + 1);
    assert.ok(b.files() <= 12); // each may have been on its way when the first was told; none twice since
  });

  test("[L-25.5-8] a pass is used when the app asks", async () => {
    const { b, app, path } = await waiting();
    await ask(app, "GET", path, MIRA, WAITS);
    await assert.rejects(b.client.useQueuePass(), Conflict);
    assert.equal((await b.client.queuePlace())?.state, "full");
    await ask(app, "GET", path, NOOR, WAITS);
    const place = await b.client.useQueuePass();
    assert.deepEqual([place?.priority, place?.position, place?.passes], [true, 1, 1]);
    assert.deepEqual(b.client.place, place);
    await b.client.leaveQueue();
    assert.equal(b.client.place, undefined);
    assert.equal((await b.client.queuePlace())?.position, 2);
  });

  test("a server that is off, or in maintenance, meanwhile", async () => {
    const { b, app, clock } = await waiting({ onQueue: () => true, onMaintenance: () => true });
    const theApp = await b.theApp();
    b.before = () => {
      if (b.waited > 100 && b.waited < 400) throw new TypeError("nobody answers");
      if (b.waited > 500 && b.waited < 600 && app.maintenance.planned === undefined)
        app.maintenance.plan({ end: clock.now + 600 });
    };
    const sink = new MemorySink();
    await b.client.downloadFile(theApp, sink);
    assert.deepEqual(sink.bytes(), FILE);
    assert.ok(b.waited >= 1100);
  });

  test("[L-25.5-5] a 503 without a place to read is a wait of its Retry-After", async () => {
    const { b, line, app } = await waiting({ onQueue: () => true });
    line.place = () => {
      const headers = { "Retry-After": "40" };
      return Promise.reject(new HttpProblem(503, "queued", undefined, { headers, members: { queue: "4th" } }));
    };
    const theApp = await b.theApp();
    b.before = () => {
      if (b.waited >= 40) app.queue = undefined;
    };
    await b.client.downloadFile(theApp, new MemorySink());
    assert.equal(b.waited, 40);
  });
});
