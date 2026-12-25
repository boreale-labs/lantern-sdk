/**
 * The mirrors a grant names (SPEC.md § 19.7, vectors/sources.json), and the client against some that misbehave: whatever
 * they do, the file is the server's, each byte is checked before it is kept, and the server has the last word.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, afterEach, describe, test } from "node:test";
import type { Reading } from "../../src/client/route.ts";
import {
  type App,
  chunks as chunkTools,
  type DeltaReport,
  type GrantSource,
  type Heard,
  InMaintenance,
  IntegrityError,
  LanternClient,
  MemorySink,
  MirrorMemory,
  NotFound,
  type Pace,
  type Package,
  ProblemError,
  readGrant,
  type SourceFailure,
  type SourceOptions,
  sources,
  spkiSha256,
} from "../../src/index.ts";
import { NodeLanternClient } from "../../src/node/index.ts";
import {
  HttpProblem,
  LanternApp,
  listen,
  MemoryLibrary,
  type PaceQuery,
  type ServerRequest,
  type ServerResponse,
} from "../../src/server/index.ts";
import { BASE, blob, GRANT_SEED, UID } from "../demo.ts";
import { AGENT, vectors } from "../helpers.ts";

interface SourceVectors {
  lists: { name: string; sources?: unknown; usable: number[] }[];
  connections: {
    name: string;
    source: GrantSource;
    certificate_spki: string | null;
    ca_store_accepts: boolean;
    sends_grant: boolean;
  }[];
  answers: { name: string; status: number | null; matches: boolean | null; then: string }[];
  choices: { name: string; sources: GrantSource[]; rates: (number | null)[]; takes: number | null }[];
}

describe("sources.json (SPEC.md § 19.7)", () => {
  const v = vectors<SourceVectors>("sources");
  const base = { schema: 1, sha256: "0".repeat(64), size: 1, grant: "x.y", expires: "2026-12-24T00:00:00Z" };

  for (const c of v.lists) {
    test(`[L-19.7-5] ${c.name}`, () => {
      const given = c.sources === undefined ? base : { ...base, sources: c.sources };
      const read = readGrant(structuredClone(given)).sources ?? [];
      const list = Array.isArray(c.sources) ? (c.sources as (GrantSource | null)[]) : [];
      assert.deepEqual(
        read.map((s) => s.url),
        c.usable.map((i) => list[i]?.url),
      );
      for (const s of read) assert.ok(s.load === undefined || ["low", "medium", "high"].includes(s.load));
    });
  }
  for (const c of v.connections)
    test(`[L-19.7-6][L-19.7-18] ${c.name}`, () =>
      assert.equal(
        sources.sourceTrusted(c.source, c.certificate_spki ?? undefined, c.ca_store_accepts),
        c.sends_grant,
      ));
  for (const c of v.answers)
    test(`[L-19.7-8][L-19.7-9][L-19.7-11] ${c.name}`, () =>
      assert.equal(sources.afterSource(c.status ?? undefined, c.matches ?? false), c.then));
  for (const c of v.choices)
    test(`[L-19.7-20][L-19.7-21] ${c.name}`, () =>
      assert.equal(
        sources.chooseSource(
          c.sources.map((s) => s.load),
          c.rates.map((r) => r ?? undefined),
        ),
        c.takes ?? undefined,
      ));
});

const PIECE = 65536; // the chunks of the tests' file
const DATA = blob("a file that mirrors hold", 10 * PIECE + 123);
const folder = mkdtempSync(join(tmpdir(), "lantern-sources-"));
let closing: (() => Promise<void> | void)[] = [];
let files = 0;

after(() => rmSync(folder, { recursive: true, force: true }));
afterEach(async () => {
  for (const close of closing.reverse()) await close();
  closing = [];
});

const changed = (...at: number[]): Uint8Array => {
  const out = new Uint8Array(DATA);
  for (const i of at) out[i] = (out[i] as number) ^ 1;
  return out;
};

/** A mirror that answers as `how` says. */
class Mirror {
  how: string;
  readonly data: Uint8Array;
  readonly seen: http.IncomingHttpHeaders[] = [];
  readonly paths: string[] = [];
  /** Its Lantern-Pace. */
  pace: string | undefined;
  /** What a grant says of it. */
  source: GrantSource = { url: "" };

  constructor(how: string, data: Uint8Array) {
    this.how = how;
    this.data = data;
  }

  get ranges(): string[] {
    return this.seen.map((h) => String(h.range));
  }

  /** Where its `i`th range starts. */
  start(i = 0): number {
    return Number(/^bytes=(\d+)-/.exec(this.ranges[i] ?? "")?.[1]);
  }

  answer(req: http.IncomingMessage, res: http.ServerResponse): void {
    this.seen.push(req.headers);
    this.paths.push(req.url ?? "");
    let how = this.how;
    if (how === "forbidden once" && this.seen.length === 1) how = "403";
    if (how === "later once" && this.seen.length === 1) {
      res.writeHead(429, { "Retry-After": "5" }).end();
      return;
    }
    if (how === "gone later" && this.seen.length > 1) how = "404";
    if (/^\d+$/.test(how)) {
      res.writeHead(Number(how)).end();
      return;
    }
    if (how === "redirect") {
      res.writeHead(302, { Location: "/elsewhere" }).end();
      return;
    }
    if (how === "silent") return;
    const m = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range ?? "");
    if (m === null) {
      res.writeHead(400).end();
      return;
    }
    const [start, end] = [Number(m[1]), Number(m[2])];
    let body = new Uint8Array(this.data.subarray(start, end + 1));
    const headers: http.OutgoingHttpHeaders = { "Content-Range": `bytes ${start}-${end}/${this.data.length}` };
    if (this.pace !== undefined) headers["Lantern-Pace"] = this.pace;
    if (how === "lies") body[0] = (body[0] as number) ^ 1;
    if (how === "lies late" && start <= 3 * PIECE && 3 * PIECE <= end)
      body[3 * PIECE - start] = (body[3 * PIECE - start] as number) ^ 1;
    if (how === "another range") headers["Content-Range"] = `bytes ${start + 1}-${end + 1}/${this.data.length}`;
    if (how === "encoded") headers["Content-Encoding"] = "gzip";
    if (how === "digest")
      headers["Repr-Digest"] = `sha-256=:${createHash("sha256").update("another").digest("base64")}:`;
    if (how === "more") body = new Uint8Array([...body, 1, 2, 3]);
    else headers["Content-Length"] = body.length;
    if (how === "whole") {
      res.writeHead(200, { "Content-Length": this.data.length }).end(this.data);
      return;
    }
    res.writeHead(206, headers);
    if (how === "cut" || how === "stalls") {
      res.write(body.subarray(0, 2 * PIECE + 7), () => {
        // Once the client, in this process too, has read them: what a closed connection still held is lost to it. In
        // short waits, for it to read between them: after a pause of the machine, a single one ends before it could.
        let waits = 20;
        const wait = (): unknown => (waits-- > 0 ? setTimeout(wait, 5) : res.destroy());
        if (how === "cut") wait();
      });
    } else if (how === "drips") {
      let at = 0;
      const timer = setInterval(() => res.write(body.subarray(at, ++at)), 20);
      res.on("close", () => clearInterval(timer));
    } else res.end(body);
  }
}

/** A server of one file, the mirrors its grants name, and what it sees of a client. */
class Shelf {
  app!: App;
  url = "";
  server!: LanternApp;
  named: GrantSource[] = [];
  grants = 0;
  /** The requests for the file that the server had. */
  whole = 0;
  /** The server has lost the file. */
  gone = false;
  index: Uint8Array | undefined;
  /** What the server says of its own pace. */
  pace: (query: PaceQuery) => Pace | undefined = () => undefined;

  static async open(): Promise<Shelf> {
    const shelf = new Shelf();
    const library = new MemoryLibrary({ base: BASE, deltas: { min: 0, fixed: PIECE } });
    shelf.app = library.addAppFile({
      data: DATA,
      platform: "switch",
      title_id: "0100AB1200010000",
      app_id: "0100AB1200010000",
      type: "base",
      version_code: 0,
      name: "Lumen Drift",
      format: "nsp",
    });
    class Watched extends LanternApp {
      override async handle(request: ServerRequest): Promise<ServerResponse> {
        const response = await super.handle(request);
        if (request.path.includes("/files/")) {
          shelf.whole++;
          if (shelf.gone) response.status = 404;
        }
        if (request.path.includes("/chunks/") && shelf.index !== undefined) {
          response.body = shelf.index;
          response.headers.set("Content-Length", String(shelf.index.length));
        }
        return response;
      }
    }
    const app = new Watched(library, {
      uid: UID,
      name: "Demo shelf",
      base: BASE,
      pace: (query) => shelf.pace(query),
      peers: {
        seed: GRANT_SEED,
        lifetime: 300,
        sources: () => {
          shelf.grants++;
          return shelf.named;
        },
      },
    });
    shelf.server = app;
    const served = await listen(app);
    closing.push(async () => {
      app.shutdown(1);
      await served.close();
    });
    shelf.url = served.url;
    return shelf;
  }

  /** Names one more mirror, which behaves as `how` says. */
  async mirror(
    how: string,
    more: { data?: Uint8Array; tls?: https.ServerOptions; spki?: string; load?: string } = {},
  ): Promise<Mirror> {
    const m = new Mirror(how, more.data ?? DATA);
    const answer = (req: http.IncomingMessage, res: http.ServerResponse) => m.answer(req, res);
    const server = more.tls !== undefined ? https.createServer(more.tls, answer) : http.createServer(answer);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    closing.push(() => {
      server.closeAllConnections();
      server.close();
    });
    const url = `${more.tls !== undefined ? "https" : "http"}://127.0.0.1:${(server.address() as AddressInfo).port}/blobs`;
    const { spki, load } = more;
    m.source = { url, ...(spki !== undefined ? { spki } : {}), ...(load !== undefined ? { load } : {}) };
    this.named.push(m.source);
    return m;
  }

  async client(
    options: {
      memory?: MirrorMemory;
      reading?: Partial<Reading>;
      failures?: SourceFailure[];
      fetch?: boolean;
      onPace?: (h: Heard) => void;
      waits?: number[];
      patience?: number;
    } = {},
  ): Promise<NodeLanternClient> {
    const given = {
      userAgent: AGENT,
      platform: "switch",
      onSourceFailure: (f: SourceFailure) => void options.failures?.push(f),
      ...(options.onPace !== undefined ? { onPace: options.onPace } : {}),
      ...(options.patience !== undefined ? { patience: options.patience } : {}),
      ...(options.memory !== undefined ? { mirrorMemory: options.memory } : {}),
    };
    const c = (
      options.fetch ? new LanternClient(this.url, given) : new NodeLanternClient(this.url, given)
    ) as NodeLanternClient;
    closing.push(() => c.close());
    await c.handshake();
    Object.assign((c as unknown as { reading: Reading }).reading, {
      range: 4 * PIECE,
      measure: PIECE,
      ...options.reading,
    });
    // Nobody waits here: what would have been is noted.
    Object.assign(c, { sleep: async (seconds: number) => void options.waits?.push(seconds) });
    return c;
  }

  /** Reads the file, and fails when it is not the server's; gives where it came from. */
  async download(c: LanternClient, options: SourceOptions = {}): Promise<string | undefined> {
    const dest = join(folder, `got-${files++}.nsp`);
    let from: string | undefined;
    await (c as NodeLanternClient).downloadAppTo(this.app, dest, {
      ...options,
      onSource: (kind) => {
        from = kind;
      },
    });
    assert.ok(readFileSync(dest).equals(DATA), "the file is the server's");
    assert.ok(!existsSync(`${dest}.part`), "no .part is left");
    return from;
  }
}

describe("a file read from the mirrors its grant names (SPEC.md § 19.7)", { timeout: 60_000 }, () => {
  test("[L-19.7-7][L-19.1-2] the first serves it, and is sent the grant and nothing else", async () => {
    const k = await Shelf.open();
    const [first, second] = [await k.mirror("good"), await k.mirror("good")];
    const c = await k.client();
    c.setToken(undefined);
    const steps: number[] = [];
    const sink = new MemorySink();
    let from: [string, string] | undefined;
    await c.downloadApp(k.app, sink, {
      progress: (done, total) => {
        assert.ok(done > (steps.at(-1) ?? 0) && total === DATA.length);
        steps.push(done);
      },
      onSource: (kind, url) => {
        from = [kind, url];
      },
    });
    assert.deepEqual(sink.bytes(), DATA);
    assert.equal(steps.at(-1), DATA.length);
    assert.deepEqual(from, ["source", k.named[0]?.url]);
    const last = `bytes=524288-${DATA.length - 1}`;
    assert.deepEqual(first.ranges, ["bytes=0-262143", "bytes=262144-524287", last]);
    assert.deepEqual([k.grants, k.whole, second.seen.length], [1, 0, 0]);
    for (const h of first.seen) {
      const sent = Object.keys(h).sort();
      assert.deepEqual(sent, ["accept-encoding", "connection", "host", "lantern-grant", "range", "user-agent"]);
    }
  });

  const starts: Record<string, number> = { "lies late": 3 * PIECE, cut: 2 * PIECE, "gone later": 4 * PIECE };
  const failing = ["lies", "404", "503", "500", "redirect", "whole", "another range", "encoded", "digest"];
  for (const how of [...failing, ...Object.keys(starts)]) {
    test(`[L-19.7-8][L-19.7-9][L-19.7-11] one that fails (${how}) is left for the next, from the last chunk checked`, async () => {
      const k = await Shelf.open();
      const [bad, good] = [await k.mirror(how), await k.mirror("good")];
      const failures: SourceFailure[] = [];
      assert.equal(await k.download(await k.client({ failures })), "source");
      assert.equal(bad.seen.length, how === "gone later" ? 2 : 1);
      assert.ok(!bad.paths.includes("/elsewhere"));
      assert.equal(good.start(), starts[how] ?? 0);
      assert.equal(k.whole, 0);
      assert.equal(failures.length, 1);
      const [f] = failures;
      assert.equal(f?.lied, ["lies", "lies late", "digest"].includes(how));
      assert.deepEqual([f?.url, f?.kind, f?.offset], [k.named[0]?.url, "source", starts[how] ?? 0]);
      assert.ok(!String(f?.error).includes(String(bad.seen[0]?.["lantern-grant"])), "the grant is not told");
    });
  }

  test("[L-19.1-3] more bytes than asked for: not read further, and the rest is right", async () => {
    const k = await Shelf.open();
    const bad = await k.mirror("more");
    assert.equal(await k.download(await k.client()), "server");
    assert.equal(bad.seen.length, 1);
  });

  for (const how of ["lies", "404", "cut", "403"]) {
    test(`[L-19.7-3][L-19.7-11] every one fails (${how}): the server is the last`, async () => {
      const k = await Shelf.open();
      const bad = [await k.mirror(how), await k.mirror(how)];
      assert.equal(await k.download(await k.client()), "server");
      for (const m of bad) assert.ok(m.seen.length === 1 || m.seen.length === 2, `asked ${m.seen.length} times`);
    });
  }

  test("[L-19.7-10] one that lied is left for an hour, for other files too; one that does not hold a file is not", async () => {
    const k = await Shelf.open();
    const [liar, gone, good] = [await k.mirror("lies"), await k.mirror("404"), await k.mirror("good")];
    let now = 1000;
    const memory = new MirrorMemory({ clock: () => now });
    await k.download(await k.client({ memory }));
    await k.download(await k.client({ memory })); // another client of the same server
    assert.deepEqual([liar.seen.length, gone.seen.length, good.seen.length], [1, 2, 6]);
    now += 3601;
    await k.download(await k.client({ memory }));
    assert.equal(liar.seen.length, 2);
  });

  test("a memory of mirrors is bounded, and forgets the oldest", () => {
    const memory = new MirrorMemory();
    for (let i = 0; i <= MirrorMemory.LIMIT; i++) memory.lied(`https://m${i}.example.org/f`);
    assert.ok(!memory.banned("https://m0.example.org/f"));
    assert.ok(memory.banned("https://m1.example.org/another"));
  });

  test("[L-19.7-12] a 403 asks the server for another grant, once", async () => {
    const k = await Shelf.open();
    const mirror = await k.mirror("forbidden once");
    assert.equal(await k.download(await k.client()), "source");
    assert.deepEqual([k.grants, mirror.seen.length, mirror.ranges[1]], [2, 4, "bytes=0-262143"]);
  });

  test("[L-19.7-12] a grant about to expire is renewed, and the sources of the new one followed", async () => {
    const k = await Shelf.open();
    const [first, second] = [await k.mirror("good"), await k.mirror("good")];
    k.named = [first.source];
    const c = await k.client();
    const sink = new MemorySink();
    await c.downloadApp(k.app, sink, {
      progress: (done) => {
        if (done !== 4 * PIECE) return;
        k.named = [second.source];
        c.clockOffset += 290; // of the 300 seconds the grant lives
      },
    });
    assert.deepEqual(sink.bytes(), DATA);
    assert.deepEqual([k.grants, first.seen.length, second.seen.length], [2, 1, 2]);
  });

  for (const [how, start] of [
    ["stalls", 2 * PIECE],
    ["drips", 0],
    ["silent", 0],
  ] as const) {
    for (const fetch of [false, true]) {
      test(`[L-19.7-11] one that ${how} is left${fetch ? " (over fetch)" : ""}`, async () => {
        const k = await Shelf.open();
        const [bad, good] = [await k.mirror(how), await k.mirror("good")];
        const c = await k.client({ reading: { silence: 0.3 }, fetch });
        const sink = new MemorySink();
        const began = Date.now();
        await c.downloadApp(k.app, sink);
        assert.ok(Date.now() - began < 5000, `left after ${Date.now() - began} ms`);
        assert.deepEqual(sink.bytes(), DATA);
        assert.deepEqual([bad.seen.length, good.start()], [1, start]);
      });
    }
  }

  test("[L-19.7-20] the first three are measured with bytes needed anyway, once an hour", async () => {
    const k = await Shelf.open();
    const mirrors: Mirror[] = [];
    for (let i = 0; i < 4; i++) mirrors.push(await k.mirror("good"));
    const memory = new MirrorMemory();
    const c = await k.client({ memory, reading: { measureFrom: PIECE } });
    await k.download(c);
    const first = mirrors.map((m) => m.ranges[0]);
    const trials = [0, 1, 2].map((i) => `bytes=${i * PIECE}-${(i + 1) * PIECE - 1}`);
    assert.deepEqual(first, [...trials, undefined]);
    const asked = mirrors.flatMap((m) => m.ranges).map((r) => /^bytes=(\d+)-(\d+)$/.exec(r) as RegExpExecArray);
    assert.equal(
      asked.reduce((n, m) => n + Number(m[2]) - Number(m[1]) + 1, 0),
      DATA.length,
    );
    const before = asked.length;
    await k.download(c);
    assert.equal(mirrors.flatMap((m) => m.ranges).length - before, 3, "measured again");
  });

  test("[L-19.7-21] one known to be twice as fast is taken, unless its load is high", async () => {
    for (const [load, taken] of [
      ["medium", 1],
      ["high", 0],
    ] as const) {
      const k = await Shelf.open();
      const mirrors = [await k.mirror("good"), await k.mirror("good", { load })];
      const memory = new MirrorMemory();
      mirrors.forEach((m, i) => {
        memory.measured(m.source.url, 1000 * (i + 1) * 2);
      });
      await k.download(await k.client({ memory, reading: { measureFrom: PIECE } }));
      assert.deepEqual(
        mirrors.map((m) => m.seen.length > 0),
        [taken === 0, taken === 1],
      );
    }
  });

  test("[L-19.7-22] one slower than it was is left, but not twice within a minute", async () => {
    const k = await Shelf.open();
    const mirrors = [await k.mirror("good"), await k.mirror("good"), await k.mirror("good")];
    let now = 1000;
    // Each look at the clock is a second later: every wait is a second, and each window of a second is judged.
    const memory = new MirrorMemory({ clock: () => ++now });
    for (const m of mirrors) memory.measured(m.source.url, 1e12);
    const c = await k.client({ memory, reading: { silence: 1, slowest: 1 } });
    await k.download(c);
    assert.ok(mirrors[0]?.seen.length === 1 && (mirrors[1]?.seen.length ?? 0) > 1, "changed once");
    assert.equal(mirrors[2]?.seen.length, 0);
  });

  test("[L-19.7-9] a file without an index is checked at its end, and read again without the one that lied", async () => {
    const k = await Shelf.open();
    delete k.app.chunks;
    const [liar, good] = [await k.mirror("lies late"), await k.mirror("good")];
    const failures: SourceFailure[] = [];
    assert.equal(await k.download(await k.client({ failures })), "source");
    assert.deepEqual([liar.seen.length, good.start(), failures[0]?.lied], [3, 0, true]);
    good.how = "cut"; // what it gave is right, and the server gives the rest
    assert.equal(await k.download(await k.client()), "server");
  });

  test("[L-19.7-9] without an index, of several sources none is said to have lied", async () => {
    const k = await Shelf.open();
    delete k.app.chunks;
    k.named = [];
    const first = await k.mirror("gone later", { data: changed(5) });
    await k.mirror("good");
    const memory = new MirrorMemory();
    assert.equal(await k.download(await k.client({ memory })), "server");
    assert.ok(k.named.every((s) => !memory.banned(s.url)));
    assert.equal(first.seen.length, 2);
  });

  test("what an interrupted call left is checked, and not read again", async () => {
    const k = await Shelf.open();
    const good = await k.mirror("good");
    const c = await k.client();
    const dest = join(folder, "resumed.nsp");
    writeFileSync(`${dest}.part`, DATA.subarray(0, 5 * PIECE + 99));
    await c.downloadAppTo(k.app, dest);
    assert.ok(readFileSync(dest).equals(DATA));
    assert.equal(good.start(), 5 * PIECE);
    // A part that is not the file's; one held in memory; one not to be resumed.
    writeFileSync(`${dest}.part`, changed(0).subarray(0, 3 * PIECE));
    await c.downloadAppTo(k.app, dest);
    assert.ok(readFileSync(dest).equals(DATA));
    for (const resume of [true, false]) {
      const sink = new MemorySink();
      await sink.append(DATA.slice(0, PIECE + 7));
      await sink.append(DATA.slice(PIECE + 7, 2 * PIECE + 9));
      const asked = good.seen.length;
      await c.downloadApp(k.app, sink, { resume });
      assert.deepEqual(sink.bytes(), DATA);
      assert.equal(good.start(asked), resume ? 2 * PIECE : 0);
    }
  });

  test("what an interrupted call left without an index is taken, and read again when it was not the file's", async () => {
    const k = await Shelf.open();
    delete k.app.chunks;
    const good = await k.mirror("good");
    const c = await k.client();
    const dest = join(folder, "resumed-whole.nsp");
    for (const [left, starts] of [
      [DATA.subarray(0, PIECE + 99), [PIECE + 99]],
      [changed(0).subarray(0, 3 * PIECE), [3 * PIECE, 0]],
      [Buffer.concat([DATA, DATA]), [0]],
    ] as const) {
      const asked = good.seen.length;
      writeFileSync(`${dest}.part`, left);
      await c.downloadAppTo(k.app, dest);
      assert.ok(readFileSync(dest).equals(DATA));
      assert.equal(good.start(asked), starts[0]);
      assert.equal(k.whole, 0);
    }
  });

  test("[L-4.4-18] a maintenance of the server leaves its mirrors, and what they gave", async () => {
    const k = await Shelf.open();
    const mirror = await k.mirror("good");
    const c = await k.client();
    k.server.maintenance.plan({ open: ["peers"] });
    assert.equal(await k.download(c), "source"); // without the index, which is closed
    assert.ok(k.whole === 0 && mirror.seen.length > 1);
    k.named = [];
    await k.mirror("gone later");
    const dest = join(folder, "maintenance.nsp");
    const again = await k.client();
    await assert.rejects(again.downloadAppTo(k.app, dest), InMaintenance);
    const kept = readFileSync(`${dest}.part`);
    assert.ok(kept.length > 0 && kept.equals(DATA.subarray(0, kept.length)));
    k.server.maintenance.stop();
    await again.handshake();
    await again.downloadAppTo(k.app, dest);
    assert.ok(readFileSync(dest).equals(DATA));
  });

  test("every source and the server failed: the server's answer, and the checked part kept", async () => {
    const k = await Shelf.open();
    const cut = await k.mirror("cut");
    k.gone = true;
    const c = await k.client();
    const dest = join(folder, "gone.nsp");
    await assert.rejects(c.downloadAppTo(k.app, dest), NotFound);
    assert.ok(readFileSync(`${dest}.part`).equals(DATA.subarray(0, 2 * PIECE)));
    assert.ok(cut.seen.length === 1 && !existsSync(dest));
  });

  test("they can be left out: no grant is asked for", async () => {
    const k = await Shelf.open();
    const mirror = await k.mirror("good");
    assert.equal(await k.download(await k.client(), { named: false }), "server");
    assert.deepEqual([k.grants, mirror.seen.length], [0, 0]);
  });

  test("[L-19.7-6][L-19.7-18] the spki stands in for the CA store, and nobody is asked", async (t) => {
    const [key, cert] = [join(folder, "key.pem"), join(folder, "cert.pem")];
    try {
      const args = ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"];
      const made = ["-days", "2", "-subj", "/CN=another.example.org", "-keyout", key, "-out", cert];
      execFileSync("openssl", [...args, ...made], { stdio: "ignore" });
    } catch {
      t.skip("openssl is not here to make a certificate");
      return;
    }
    const tls = { key: readFileSync(key), cert: readFileSync(cert) };
    const spki = spkiSha256(readFileSync(cert, "utf8"));
    const k = await Shelf.open();
    const unvouched = await k.mirror("good", { tls });
    const impostor = await k.mirror("good", { tls, spki: "4a".repeat(32) });
    const right = await k.mirror("good", { tls, spki });
    const seen = () => [unvouched, impostor, right].map((m) => m.seen.length);
    assert.equal(await k.download(await k.client()), "source");
    assert.deepEqual(seen(), [0, 0, 3]);
    // fetch() cannot read a certificate: none is sent the grant, and the server serves the file.
    const sink = new MemorySink();
    const from: string[] = [];
    await (await k.client({ fetch: true })).downloadApp(k.app, sink, { onSource: (kind) => from.push(kind) });
    assert.deepEqual([from, seen()], [["server"], [0, 0, 3]]);
  });

  test("[L-22.5-1][L-22.5-2][L-22.5-4] readChecked() gives checked chunks, one that fails from the next source", async () => {
    const k = await Shelf.open();
    await k.mirror("lies late");
    await k.mirror("cut");
    const c = await k.client();
    const got: Uint8Array[] = [];
    for await (const chunk of c.readChecked(k.app)) got.push(chunk);
    assert.deepEqual(
      got.map((g) => g.length),
      [...Array<number>(10).fill(PIECE), 123],
    );
    assert.ok(Buffer.concat(got).equals(DATA));
    for await (const _ of c.readChecked(k.app)) break; // a caller may stop
    delete k.app.chunks;
    await assert.rejects(c.readChecked(k.app).next(), chunkTools.UnusableIndex);
  });

  test("[L-22.5-3] an index that is not the file's is found at the end; the file is then read whole", async () => {
    const k = await Shelf.open();
    const other = changed(DATA.length - 1);
    const { document } = chunkTools.fixedChunkIndexSync(other, PIECE);
    k.index = new TextEncoder().encode(
      new TextDecoder()
        .decode(chunkTools.fixedChunkIndexSync(other, PIECE).bytes)
        .replace(document.sha256, k.app.sha256),
    );
    k.app.chunks = chunkTools.chunksRef(k.app.chunks?.url ?? "", k.index);
    await k.mirror("good", { data: other });
    const c = await k.client();
    let size = 0;
    await assert.rejects(async () => {
      for await (const chunk of c.readChecked(k.app)) size += chunk.length;
    }, IntegrityError);
    assert.equal(size, other.length);
    assert.equal(await k.download(c), "server");
  });

  test("[L-22.3-3] an update reads what it lacks from them too, and goes on from the last chunk checked", async () => {
    const k = await Shelf.open();
    const [cut, good] = [await k.mirror("cut"), await k.mirror("good")];
    const c = await k.client();
    const sink = new MemorySink();
    let report: DeltaReport | undefined;
    const older = changed(4 * PIECE, 5 * PIECE, 6 * PIECE, 7 * PIECE);
    await c.downloadAppWithSeeds(k.app, sink, [older], {
      onDelta: (r) => {
        report = r;
      },
    });
    assert.deepEqual(sink.bytes(), DATA);
    assert.equal(report?.read, 4 * PIECE);
    assert.deepEqual([cut.seen.length, good.ranges], [1, [`bytes=${6 * PIECE}-${8 * PIECE - 1}`]]);
  });

  test("Annex B.2: one that says later is passed by, the server serving meanwhile, then asked again", async () => {
    const k = await Shelf.open();
    const mirror = await k.mirror("later once");
    let now = 0;
    const heard: Heard[] = [];
    const onPace = (h: Heard) => {
      heard.push(h);
      now += 3; // as long as each request takes
    };
    const failures: SourceFailure[] = [];
    const memory = new MirrorMemory({ clock: () => now });
    assert.equal(await k.download(await k.client({ memory, onPace, failures })), "source");
    assert.deepEqual(
      heard.map((h) => [h.source, h.wait]),
      [
        ["server", 0],
        ["server", 0],
        ["source", 0],
      ],
    );
    assert.deepEqual([mirror.seen.length, k.whole, failures], [2, 2, []]);
  });

  /** A server that says later to its first `times` requests for the file. */
  const later = (k: Shelf, times: number, seconds = 2): (() => number) => {
    let asked = 0;
    k.pace = () => {
      if (++asked > times) return { word: "cold" };
      throw new HttpProblem(429, "slow_down", "Later.", {
        headers: { "Retry-After": String(seconds), "Lantern-Pace": "busy" },
      });
    };
    return () => asked;
  };

  for (const mirrored of [true, false])
    test(`Annex B.2: the server is waited for when it says later${mirrored ? ", its mirror gone" : ""}`, async () => {
      const k = await Shelf.open();
      if (mirrored) await k.mirror("404");
      const asked = later(k, 3);
      const heard: Heard[] = [];
      const waits: number[] = [];
      assert.equal(await k.download(await k.client({ onPace: (h) => void heard.push(h), waits })), "server");
      assert.equal(asked(), 4);
      const waited = waits.reduce((a, b) => a + b, 0);
      assert.ok(waited > 5.9 && waited < 12, `${waited}`);
      const told = heard.filter((h) => h.wait > 0);
      assert.ok(told.length >= 6 && told.every((h) => h.pace?.word === "busy" && h.source === "server"));
      assert.deepEqual(heard.at(-1), { sha256: k.app.sha256, source: "server", pace: { word: "cold" }, wait: 0 });
    });

  for (const mirrored of [true, false])
    test(`a client that nobody can stop does not wait${mirrored ? ", its mirror gone" : ""}`, async () => {
      const k = await Shelf.open();
      if (mirrored) await k.mirror("404");
      const asked = later(k, 1);
      const waits: number[] = [];
      await assert.rejects(k.download(await k.client({ waits })), (e: unknown) => {
        assert.ok(e instanceof ProblemError);
        assert.deepEqual([e.status, e.retryAfter], [429, 2]);
        return true;
      });
      assert.deepEqual([asked(), waits], [1, []]);
    });

  for (const stop of [new Error("stopped"), new NotFound(404)])
    test(`what onPace throws (${stop.name}) stops the download, and no other place is asked`, async () => {
      const k = await Shelf.open();
      const mirrors = [await k.mirror("good"), await k.mirror("good")];
      const onPace = () => {
        throw stop;
      };
      const c = await k.client({ onPace });
      const same = (e: unknown) => e === stop;
      await assert.rejects(k.download(c), same);
      await assert.rejects(c.readChecked(k.app).next(), same);
      await assert.rejects(c.downloadAppWithSeeds(k.app, new MemorySink(), [changed(0)]), same);
      assert.deepEqual([mirrors.map((m) => m.seen.length), k.whole], [[3, 0], 0]);
    });

  test("an update whose server says later: its error, and the whole file is not asked for", async () => {
    const k = await Shelf.open();
    const asked = later(k, 9);
    const c = await k.client();
    await assert.rejects(c.downloadAppWithSeeds(k.app, new MemorySink(), [changed(0)]), { status: 429 });
    assert.equal(asked(), 1);
    const waiting = await k.client({ onPace: () => undefined });
    const sink = new MemorySink();
    let report: DeltaReport | undefined;
    later(k, 2);
    await waiting.downloadAppWithSeeds(k.app, sink, [changed(0)], {
      onDelta: (r) => {
        report = r;
      },
    });
    assert.deepEqual([sink.bytes(), report?.read], [DATA, PIECE]);
  });

  test("[L-6.7-6] [L-6.7-8] each answer says it again, and a mirror knows no account", async () => {
    const k = await Shelf.open();
    (await k.mirror("good")).pace = "limited;on=account;for=60";
    const heard: Heard[] = [];
    await k.download(await k.client({ onPace: (h) => void heard.push(h) }));
    assert.equal(heard.length, 3);
    for (const h of heard) assert.deepEqual([h.source, h.pace], ["source", { word: "limited", endsIn: 60 }]);
  });

  test("a homebrew package comes from them as an app does", async () => {
    const k = await Shelf.open();
    const mirror = await k.mirror("good");
    const { file, size, sha256, chunks } = k.app;
    const sink = new MemorySink();
    const from: string[] = [];
    const p = { file, size, sha256, chunks, format: "nro" } as Package;
    await (await k.client()).downloadPackage(p, sink, { onSource: (kind) => from.push(kind) });
    assert.deepEqual(sink.bytes(), DATA);
    assert.deepEqual([from, mirror.seen.length], [["source"], 3]);
  });

  test("one left is logged on one line, whatever its address holds", async (t) => {
    const lines: string[] = [];
    t.mock.method(console, "warn", (text: string) => lines.push(`warn ${text}`));
    t.mock.method(console, "debug", (text: string) => lines.push(`debug ${text}`));
    class Logging extends LanternClient {
      say(failure: SourceFailure): void {
        this.onSourceFailure(failure);
      }
    }
    const c = new Logging("https://shelf.example.org/");
    const failure = { kind: "source", sha256: "ab".repeat(32), offset: 7 } as const;
    c.say({
      ...failure,
      url: "https://m.example.org/a\nb\u001b[31m",
      lied: true,
      error: new Error("x\ny"),
    });
    c.say({ ...failure, url: "https://m.example.org/", lied: false, error: "gone" });
    assert.deepEqual(lines, [
      "warn lantern: the source https://m.example.org/a b[31m gave other bytes than its server's, at byte 7 of abababababab…: x y",
      "debug lantern: the source https://m.example.org/ is left, at byte 7 of abababababab…: gone",
    ]);
    await c.close();
  });
});
