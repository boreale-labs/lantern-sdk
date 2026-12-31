/**
 * The specification's conformance suite (spec/conformance/run.py) against the
 * demo server built from the toolkit (test/demo.ts), served by node:http and
 * through fetchHandler() (web Requests, as Hono hands them over), anonymously
 * and with a token bound to its key, with `--admin-writes` (accounts made,
 * then deleted) and `--peer` (a PeerServer of the toolkit's, holding the
 * demo's files). The demo offers every family of draft 0.11: sections, save
 * backups (encrypted ones too), the apps' own backups, cheat writes, requests,
 * messages, telemetry and the line for files among them, which the suite writes then deletes. With its token, which holds every scope, the
 * demo reaches every level LEVELS says. Then lantern-static writes
 * the demo as a static library, which the suite's `--static` checks.
 */

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { after, describe, test } from "node:test";
import { promisify } from "node:util";
import * as ed25519 from "../../src/ed25519.ts";
import { bytes, peers } from "../../src/index.ts";
import { NodeLanternClient, SqliteTelemetryStore } from "../../src/node/index.ts";
import { Holder, type HolderState } from "../../src/offline.ts";
import {
  DiscoveryResponder,
  fetchHandler,
  type LanternApp,
  listen,
  type MemoryLibrary,
  MemoryTelemetryStore,
  OfflineLink,
  PeerServer,
  periodOf,
  type SourceQuery,
} from "../../src/server/index.ts";
import { DeviceKey } from "../../src/signatures.ts";
import { spkiSha256 } from "../../src/spki.ts";
import { read as readTelemetry, USES } from "../../src/telemetry.ts";
import { DEMO_ORIGIN, DEMO_SEED, DEMO_TOKEN, demoAccounts, GRANT_SEED, makeLantern, UID } from "../demo.ts";
import { PACKAGE, PYTHON, SPEC } from "../helpers.ts";

const run = promisify(execFile);
const folder = mkdtempSync(join(tmpdir(), "lantern-conformance-"));
const keyFile = join(folder, "demo.key");
writeFileSync(keyFile, bytes.toBase64(DEMO_SEED));
after(() => rmSync(folder, { recursive: true, force: true }));

// The read-side checks of the families the toolkit offers, and pairing: each must pass, not be skipped.
const REQUIRED = [
  "handshake.well-known",
  "handshake.v1",
  "handshake.anonymous",
  "handshake.platforms",
  "handshake.auth",
  "auth.unknown-token",
  "auth.unknown-handshake",
  "auth.basic-refused",
  "auth.no-basic",
  "apps.first-page",
  "apps.pages.name",
  "apps.pages.added",
  "apps.pages.release",
  "apps.sha256",
  "apps.platforms",
  "apps.page-size",
  "apps.bad-cursor",
  "apps.filters",
  "apps.etag",
  "platforms.filter",
  "platforms.query",
  "platforms.unknown",
  "platforms.bad-name",
  "platforms.vary",
  "missing.no-platform",
  "missing.installed",
  "missing.up-to-date",
  "missing.base",
  "missing.malformed",
  // Draft 0.11 (the TLS and HSTS checks skip over plain HTTP; the unit tests cover them).
  "handshake.uid",
  "cache.immutable",
  "handshake.about",
  "pairing.unknown-scope",
  "features.account",
  "features.messages",
  // Draft 0.9.
  "apps.format",
  "missing.formats",
  "missing.satisfies",
  "missing.arrays",
  "missing.includes",
  "files.whole",
  "files.pace",
  "queue.look",
  "queue.file",
  "queue.leave",
  "queue.older",
  "queue.cleanup",
  "files.ranges",
  "files.unsatisfiable",
  "files.unknown",
  "changes.token",
  "changes.bad-token",
  "titles.known",
  "titles.unknown",
  "titles.bulk",
  "titles.bulk-limit",
  "titles.changes",
  "titles.bad-token",
  "homebrew.pages",
  "homebrew.entries",
  "homebrew.manifests",
  "homebrew.kinds",
  "homebrew.filters",
  "homebrew.requires",
  "homebrew.ports",
  "homebrew.packages",
  "homebrew.signatures",
  "homebrew.updates",
  "homebrew.updates-platform",
  "homebrew.unknown",
  "cheats.sets",
  "cheats.text",
  "cheats.unknown",
  "schema.refused.library",
  "schema.refused.homebrew",
  "errors.unknown-route",
  "errors.problem",
  "errors.never-200",
  "errors.www-authenticate",
  "documents.type",
  "documents.date",
  "pairing.offered",
  "pairing.code",
  "pairing.state",
  "pairing.verify-complete",
  "pairing.waiting",
  "pairing.slow-down",
  "pairing.unknown",
  "pairing.key",
  "admin.refused",
  "language.problem",
  "compression.files",
  "compression.json",
  ...["library", "titles", "changes", "sections", "homebrew", "saves", "cheats", "requests", "pairing", "admin"].map(
    (f) => `features.${f}`,
  ),
  // Draft 0.7: differential updates, the answers to a browser's page (with --origin), the web platform.
  "features.deltas",
  "deltas.index",
  "deltas.cut",
  "deltas.route",
  "deltas.update",
  "cors.preflight",
  "cors.max-age",
  "cors.responses",
  "cors.other-origin",
  "cors.credentials",
  "platforms.web",
  "pairing.after-slow-down",
];
// Anonymously: the writes a caller without cheats.write is refused.
const ANONYMOUS = ["cheats.write"];
// With the demo's token, bound to its key, and every scope the demo serves.
const WITH_TOKEN = [
  "handshake.account",
  "features.anonymous",
  "caching.private",
  "signatures.unsigned",
  "signatures.invalid",
  "signatures.stale",
  "signatures.replayed",
  "signatures.digest",
  "signatures.accept-signature",
  "admin.users",
  "admin.pairings",
  "admin.rating-cap",
  "admin.refuse",
  "admin.devices",
  "admin.invitations",
  "admin.users-write",
  "admin.users-delete",
  "compression.etag",
  "cheats.write-cycle",
  "requests.list",
  "requests.create",
  "requests.delete",
  "saves.limits",
  "saves.list",
  "saves.no-platform",
  "saves.upload",
  "saves.read",
  "saves.upload-digest",
  "saves.upload-too-large",
  "saves.single",
  "saves.lineage",
  "saves.heads",
  "saves.cleanup",
  "schema.refused.saves",
  "schema.refused.requests",
  "account.offered",
  "account.view",
  "account.devices",
  "account.activity",
  "account.device",
  "account.download",
  "account.sign-out",
  "account.own",
  "messages.limits",
  "messages.list",
  "messages.refused",
  "messages.write",
  "messages.admin",
  "messages.parts",
  "messages.quiet",
  "messages.image",
  "messages.answer",
  "messages.views",
  "messages.event",
  "app-backups.limits",
  "app-backups.list",
  "app-backups.refused",
  "app-backups.cycle",
  "app-backups.erase",
  "telemetry.limits",
  "telemetry.list",
  "telemetry.refused",
  "telemetry.cycle",
  "telemetry.stop",
  "telemetry.uses",
  "telemetry.history",
  "telemetry.transfers",
  "telemetry.end",
  // Draft 0.5.
  "e2e.upload",
  "events.stream",
  "events.resume",
  "events.bad-token",
  "events.long-poll",
  "events.heartbeat",
  "events.limit",
  "events.revoked",
  "events.rating-cap",
  "peers.handshake",
  "peers.grant",
  "peers.sources",
  "peers.sources-fetch",
  "peer.refused",
  "peer.serves",
  "peer.rate",
  "sync.overview",
  "sync.write",
  "sync.future",
  "sync.if-match",
  "sync.generation",
  "sync.installed",
  "sync.malformed",
  "sync.limits",
  "offline.handshake",
  "offline.permit",
  "offline.files",
  "offline.withdrawn",
  "offline.card",
  "offline.holder",
  "offline.restart",
  "offline.restart-withdrawn",
  "offline.restart-card",
  "groups.bound",
  "groups.cycle",
  "groups.refused",
  "groups.erase",
  ...["events", "peers", "sync", "app_backups", "telemetry", "offline"].map((f) => `features.${f}`),
];
/** The levels the demo reaches with its token (SPEC.md § 17). */
const LEVELS =
  "Lantern Core +titles +homebrew +saves +cheats +requests +account +messages +admin +events +peers +sync +encrypted_saves +app_backups +telemetry +deltas +offline +groups";

/**
 * A peer of the toolkit's holding the demo's files (written to disk), taking the demo's grants (SPEC.md § 19.4) and its
 * permits. `restarts` has it started again from what it kept: POST /up, or /down without its server (--peer-restart;
 * L-27.4-7, L-27.5-10).
 */
async function demoPeer(
  app: LanternApp,
  server: string,
): Promise<{ url: string; restarts: string; mirror: string; discoveryPort: number; close(): Promise<void> }> {
  const lib = app.library as MemoryLibrary;
  const files = new Map<string, { path: string; size: number }>();
  for (const a of lib.apps()) {
    const ref = lib.file(/\/files\/([^/]+)$/.exec(a.file)?.[1] ?? "");
    if (ref?.data === undefined) continue;
    const path = join(folder, a.sha256);
    writeFileSync(path, ref.data);
    files.set(a.sha256, { path, size: ref.size });
  }
  const key = (await ed25519.fromSeed(GRANT_SEED)).publicKey;
  // It holds permits too (§ 27.4), and asks the server what was withdrawn: offline.holder
  const device = { token: DEMO_TOKEN, key: await DeviceKey.fromSeed(DEMO_SEED) };
  const client = new NodeLanternClient(server, device);
  const gone = new NodeLanternClient("http://127.0.0.1:1/", device);
  const uid = randomUUID();
  let kept: string | undefined; // the file a console keeps: nothing else goes through a restart
  const start = async (asked: NodeLanternClient, port: number) => {
    const state = kept === undefined ? undefined : (JSON.parse(kept) as HolderState & { card?: string });
    const link = new OfflineLink(asked, { peer: uid, spki: "ab".repeat(32), card: state?.card });
    const holder = new Holder({
      uid: UID,
      key,
      ask: () => link.ask(),
      kept: state,
      save: (known) => {
        kept = JSON.stringify({ ...known, card: link.card });
      },
    });
    const peer = new PeerServer({ files, keys: { [UID]: key }, uid, holder, card: () => link.card });
    assert.ok(await holder.follow());
    return { peer, served: await peer.listen({ port }) };
  };
  const { peer, served: first } = await start(client, 0);
  let served = first;
  const restarts = http.createServer((req, res) => {
    void (async () => {
      await served.close();
      served = (await start(req.url === "/up" ? client : gone, first.port)).served;
      res.writeHead(204).end();
    })().catch((e: unknown) => res.writeHead(500).end(String(e)));
  });
  await new Promise<void>((resolve) => restarts.listen(0, "127.0.0.1", resolve));
  // The same files on a mirror the demo names in its grants (§ 19.7): peers.sources, peers.sources-fetch
  const mirror = await new PeerServer({ files, keys: { [UID]: key }, mirror: true }).listen();
  // It answers discovery datagrams that ask for peers (§ 19.5), on a port of its own: peer.discovery
  const datagrams = await peer.discovery(0, "127.0.0.1");
  return {
    url: first.url,
    restarts: `http://127.0.0.1:${(restarts.address() as AddressInfo).port}`,
    mirror: mirror.url,
    discoveryPort: datagrams.port,
    close: async () => {
      datagrams.close();
      await mirror.close();
      restarts.close();
      restarts.closeAllConnections();
      await served.close();
      await client.close();
      await gone.close();
    },
  };
}

/** The demo served through fetchHandler(), bridged from node:http as a framework's server does. */
async function overFetch(app: LanternApp): Promise<{ url: string; close(): Promise<void> }> {
  const handler = fetchHandler(app, { remote: () => "127.0.0.1" });
  const server = http.createServer((req, res) => {
    const url = `http://${req.headers.host ?? "127.0.0.1"}${req.url ?? "/"}`;
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers))
      for (const one of Array.isArray(v) ? v : v !== undefined ? [v] : []) headers.append(k, one);
    const init: RequestInit & { duplex?: "half" } = { method: req.method ?? "GET", headers };
    if (req.method !== "GET" && req.method !== "HEAD") {
      init.body = Readable.toWeb(req) as ReadableStream<Uint8Array>;
      init.duplex = "half";
    }
    handler(new Request(url, init)).then(
      async (response) => {
        res.statusCode = response.status;
        response.headers.forEach((v, k) => {
          res.setHeader(k, v);
        });
        if (response.body === null) res.end();
        else {
          // As a framework's server does: a client gone cancels the body (an event stream frees its slot).
          const body = Readable.fromWeb(response.body as never);
          res.on("close", () => body.destroy());
          body.pipe(res);
        }
      },
      () => res.destroy(),
    );
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}/`,
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

async function suite(
  url: string,
  token: boolean,
  peer?: string,
  extra: string[] = [],
): Promise<{ code: number; report: string }> {
  const args = [
    join(SPEC, "conformance", "run.py"),
    url,
    ...(token ? ["--token", DEMO_TOKEN, "--key", keyFile, "--admin-writes"] : []),
    ...(peer !== undefined ? ["--peer", peer, "--peer-offline", "--fetch-mirrors"] : []),
    "--origin",
    DEMO_ORIGIN,
    ...extra,
  ];
  try {
    const { stdout } = await run(PYTHON, args, { maxBuffer: 1 << 24, timeout: 300_000 });
    return { code: 0, report: stdout };
  } catch (e) {
    const failed = e as { code?: number; stdout?: string };
    return { code: failed.code ?? 1, report: failed.stdout ?? String(e) };
  }
}

describe("the conformance suite against the demo in maintenance", () => {
  for (const token of [false, true])
    test(token ? "with a token bound to its key" : "anonymously", async () => {
      const app = await makeLantern();
      const text = "The shelf moves to a larger disk.";
      app.maintenance.plan({ end: Date.now() / 1000 + 3600, text, admin: false });
      const served = await listen(app);
      try {
        const args = token ? ["--token", DEMO_TOKEN, "--key", keyFile] : [];
        const { stdout } = await run(PYTHON, [join(SPEC, "conformance", "run.py"), served.url, ...args], {
          maxBuffer: 1 << 24,
          timeout: 300_000,
        });
        assert.doesNotMatch(stdout, /^FAIL/m);
        for (const check of ["maintenance.said", "maintenance.closed"])
          assert.match(stdout, new RegExp(`^PASS\\s+§ \\S+\\s+${check.replace(".", "\\.")}`, "m"));
      } finally {
        app.shutdown(1);
        await served.close();
      }
    });
});

/** Told without `on` to a caller who has no account. */
const pace = () => ({ word: "limited", on: "account", endsIn: 3600 }) as const;

for (const adapter of ["node:http", "fetchHandler"]) {
  describe(`the conformance suite against the demo, through ${adapter}`, () => {
    for (const token of [false, true]) {
      test(token ? "with a token bound to its key" : "anonymously", async () => {
        let mirror: string | undefined;
        const sources = (q: SourceQuery) => (mirror === undefined ? [] : [{ url: peers.blobUrl(mirror, q.sha256) }]);
        const app = await makeLantern({ peers: { seed: GRANT_SEED, sources }, pace }, { deltas: true, variants: true });
        const served = adapter === "node:http" ? await listen(app) : await overFetch(app);
        const peer = token ? await demoPeer(app, served.url) : undefined;
        mirror = peer?.mirror;
        const responder =
          peer !== undefined
            ? await DiscoveryResponder.start(app, {
                httpsPort: Number(new URL(served.url).port),
                port: 0,
                host: "127.0.0.1",
              })
            : undefined;
        let result: { code: number; report: string };
        try {
          // The peer's discovery (peer.discovery) needs an address for the suite's datagrams: the peer's own port
          result = await suite(
            served.url,
            token,
            peer?.url,
            peer !== undefined
              ? [
                  "--discover",
                  "127.0.0.1",
                  "--discover-port",
                  String(responder?.port),
                  "--peer-discover-port",
                  String(peer.discoveryPort),
                  "--peer-restart",
                  peer.restarts,
                ]
              : [],
          );
        } finally {
          app.shutdown(1);
          await served.close();
          await responder?.stop();
          await peer?.close();
        }
        const { code, report } = result;
        const status = new Map(
          [...report.matchAll(/^(PASS|FAIL|WARN|SKIP)\s+§ \S+\s+(\S+)/gm)].map((m) => [m[2], m[1]]),
        );
        const failed = report.split("\n").filter((l) => l.startsWith("FAIL"));
        assert.equal(code, 0, report);
        assert.deepEqual(failed, [], report);
        for (const check of [
          ...REQUIRED,
          ...(token ? WITH_TOKEN : ANONYMOUS),
          "documents.schema",
          "documents.limits",
          ...(token ? ["discovery.reply", "peer.discovery"] : []),
        ]) {
          assert.equal(status.get(check), "PASS", `${check}\n${report}`);
        }
        // Plain HTTP on loopback.
        assert.deepEqual(
          [...status].filter(([, s]) => s === "WARN").map(([c]) => c),
          ["transport.https"],
          report,
        );
        if (token) assert.ok(report.includes(`Levels reached (SPEC.md § 17, draft 0.12): ${LEVELS}`), report);
      });
    }
  });
}

describe("the conformance suite against the demo, with other settings of telemetry", () => {
  for (const uses of [["view", "history"], ["statistics"], []])
    test(`${uses.join(", ") || "off"} (L-5.10-5, L-5.10-23, L-5.10-36, L-5.10-43)`, async () => {
      const telemetry = new SqliteTelemetryStore(join(folder, `telemetry-${uses.length}.db`));
      const accounts = await demoAccounts();
      const telemetrySettings = { uses: ["view"], historyDays: null, size: 1 << 16 };
      const app = await makeLantern({ accounts, telemetry, telemetrySettings });
      // The account has an entry for the use `view`, offered before.
      const [device] = accounts.devices("mira");
      assert.ok(device !== undefined && app.telemetry !== undefined);
      await app.telemetry.put(
        { user: "mira", console: "k7Xc2Rj9TqLw4VbZs81NfA", homebrew: "org.example.exampleshelf" },
        readTelemetry({
          schema: 1,
          consent: "Zk3vQ0s1T9bXhR7mWc2LpA",
          uses: ["view"],
          app: { name: "ExampleShelf", version: "2.7.0" },
          system: { model: "switch-oled", version: "23.0.1" },
        }),
        { platform: "switch", device: device.device, deviceId: device.id },
      );
      await app.telemetry.setSettings({ uses });
      const served = await listen(app);
      let report: string;
      try {
        ({ report } = await suite(served.url, true));
      } finally {
        app.shutdown(1);
        await served.close();
        telemetry.close();
      }
      const mine = new Map(
        [...report.matchAll(/^(\w+)\s+§ \S+\s+(telemetry\.\S+|features\.telemetry)/gm)].map((m) => [m[2], m[1]]),
      );
      assert.ok(mine.size > 0, report);
      assert.equal([...mine.values()].includes("FAIL"), false, report);
      assert.equal(mine.get("telemetry.cycle") === "PASS", uses.length > 0, report);
      assert.equal(mine.get("telemetry.list"), "PASS", report);
      assert.equal(report.includes("1 entries, 1 without a use in effect"), !uses.includes("view"), report);
    });
});

describe("the conformance suite against a server that requires a choice of telemetry", () => {
  test("the suite says agreed in its own pairings, and nothing fails (L-4.2-19, L-5.2-19, L-5.10-73)", async () => {
    const telemetrySettings = { uses: USES, required: ["system", "view"], proposed: ["play"] };
    const app = await makeLantern({
      accounts: await demoAccounts(),
      telemetry: new MemoryTelemetryStore(),
      telemetrySettings,
    });
    const served = await listen(app);
    let code: number;
    let report: string;
    try {
      ({ code, report } = await suite(served.url, true));
    } finally {
      app.shutdown(1);
      await served.close();
    }
    const status = new Map([...report.matchAll(/^(PASS|FAIL|WARN|SKIP)\s+§ \S+\s+(\S+)/gm)].map((m) => [m[2], m[1]]));
    assert.equal(code, 0, report);
    assert.equal([...status.values()].includes("FAIL"), false, report);
    for (const check of ["handshake.asks", "pairing.agreement", "pairing.state", "pairing.code"])
      assert.equal(status.get(check), "PASS", `${check}\n${report}`);
  });
});

describe("the conformance suite against a server that requires services", () => {
  test("the suite says agreed_services in its own pairings, and nothing fails (L-5.12-1, L-5.12-9)", async () => {
    const app = await makeLantern({ services: { app_backups: "required", saves: "proposed" } });
    const served = await listen(app);
    let code: number;
    let report: string;
    try {
      ({ code, report } = await suite(served.url, true));
    } finally {
      app.shutdown(1);
      await served.close();
    }
    const status = new Map([...report.matchAll(/^(PASS|FAIL|WARN|SKIP)\s+§ \S+\s+(\S+)/gm)].map((m) => [m[2], m[1]]));
    assert.equal(code, 0, report);
    assert.equal([...status.values()].includes("FAIL"), false, report);
    for (const check of ["handshake.asks", "pairing.agreement"])
      assert.equal(status.get(check), "PASS", `${check}\n${report}`);
  });
});

describe("the conformance suite against the demo, the apps' own backups closed or off", () => {
  for (const appBackupsMode of ["closed", "off"] as const)
    test(`${appBackupsMode} (L-9.5-1, L-9.5-22)`, async () => {
      const app = await makeLantern({ appBackupsMode });
      const served = await listen(app);
      let report: string;
      try {
        ({ report } = await suite(served.url, true));
      } finally {
        app.shutdown(1);
        await served.close();
      }
      const mine = new Map(
        [...report.matchAll(/^(\w+)\s+§ \S+\s+(app-backups\.\S+|features\.app_backups)/gm)].map((m) => [m[2], m[1]]),
      );
      assert.ok(mine.size > 0, report);
      assert.equal([...mine.values()].includes("FAIL"), false, report);
      assert.equal(mine.get("app-backups.closed") === "PASS", appBackupsMode === "closed", report);
      assert.equal(mine.get("app-backups.list") === "PASS", appBackupsMode === "closed", report);
    });
});

describe("the conformance suite against the demo, served over TLS", () => {
  test("§ 2's transport checks and the fingerprint on the approval page pass", async () => {
    const cert = join(folder, "cert.pem");
    const key = join(folder, "key.pem");
    await run("openssl", [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-days",
      "1",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
      "-keyout",
      key,
      "-out",
      cert,
    ]);
    const pem = readFileSync(cert, "utf8");
    // The approval page shows the short fingerprint of the key the certificate carries (§ 5.3)
    const app = await makeLantern({ spki: spkiSha256(pem) }, { deltas: true, variants: true });
    const served = await listen(app, { tls: { key: readFileSync(key), cert: pem } });
    let result: { code: number; report: string };
    try {
      assert.ok(served.url.startsWith("https://"));
      result = await suite(served.url, false, undefined, ["--cafile", cert]);
    } finally {
      app.shutdown(1);
      await served.close();
    }
    const { code, report } = result;
    const status = new Map([...report.matchAll(/^(PASS|FAIL|WARN|SKIP)\s+§ \S+\s+(\S+)/gm)].map((m) => [m[2], m[1]]));
    assert.equal(code, 0, report);
    assert.deepEqual(
      report.split("\n").filter((l) => l.startsWith("FAIL")),
      [],
      report,
    );
    for (const check of ["transport.https", "transport.tls", "transport.hsts", "pairing.verify-page"])
      assert.equal(status.get(check), "PASS", `${check}\n${report}`);
  });
});

describe("lantern-static: the demo as a static library, checked by the suite's --static", () => {
  test("Lantern Static reached, nothing failed", async () => {
    const app = await makeLantern({}, { deltas: true, variants: true });
    const served = await listen(app);
    const out = join(folder, "static");
    try {
      await run(process.execPath, [
        join(PACKAGE, "src", "node", "lantern-static.ts"),
        "--from",
        served.url,
        "--out",
        out,
        "--token",
        DEMO_TOKEN,
        "--key",
        keyFile,
        "--page-size",
        "2",
      ]);
    } finally {
      app.shutdown(1);
      await served.close();
    }
    let report: string;
    try {
      ({ stdout: report } = await run(PYTHON, [join(SPEC, "conformance", "run.py"), "--static", out], {
        maxBuffer: 1 << 24,
        timeout: 300_000,
      }));
    } catch (e) {
      report = String((e as { stdout?: string }).stdout ?? e);
    }
    assert.deepEqual(
      report.split("\n").filter((l) => l.startsWith("FAIL")),
      [],
      report,
    );
    assert.match(report, /Levels reached.*Lantern Static/, report);
  });
});

describe("the conformance suite against a server that has rankings to give", () => {
  for (const accounts of [1, 2])
    test(`from ${accounts} (L-5.10-44, L-5.10-46, L-5.10-48, L-5.10-49, L-5.10-55, L-6.5-3)`, async () => {
      const owners = await demoAccounts();
      const app = await makeLantern({
        accounts: owners,
        telemetry: true,
        telemetrySettings: { uses: ["view", "rankings"], rankingsAccounts: accounts },
      });
      assert.ok(app.telemetry !== undefined);
      const weeks = periodOf(new Date().toISOString().slice(0, 10));
      const last = weeks.at(-1) as string;
      const games = (await app.library.apps()).filter((a) => a.platform === "switch" && a.type === "base").slice(0, 3);
      for (let n = 0; n < accounts; n++) {
        await owners.createUser(`reader${n}`, ["library", "account"]);
        const [, device] = await owners.issue(`reader${n}`, "Switch", ["library", "account"]);
        await app.telemetry.put(
          { user: device.user, console: "k7Xc2Rj9TqLw4VbZs81NfA", homebrew: "org.example.exampleshelf" },
          readTelemetry({
            schema: 1,
            consent: "Zk3vQ0s1T9bXhR7mWc2LpA",
            uses: ["rankings"],
            rankings_accounts: accounts,
            refused: [],
            app: { name: "Example Shelf", version: "2.7.0" },
            apps: games.map((g) => ({ title_id: g.title_id, app_id: g.title_id, type: "base", version_code: 0 })),
            play: {
              first_week: weeks[0],
              last_week: last,
              titles: games.map((g) => ({ title_id: g.title_id, weeks: { [last]: 60 } })),
            },
          }),
          { platform: "switch", device: "Switch", deviceId: device.id },
        );
      }
      const served = await listen(app);
      try {
        const { report } = await suite(served.url, true);
        const status = new Map(
          [...report.matchAll(/^(PASS|FAIL|WARN|SKIP)\s+§ \S+\s+(\S+)/gm)].map((m) => [m[2], m[1]]),
        );
        assert.ok(![...status.values()].includes("FAIL"), report);
        for (const check of ["sections.rankings", "telemetry.rankings", "telemetry.limits", "telemetry.refused"])
          assert.equal(status.get(check), "PASS", `${check}\n${report}`);
      } finally {
        app.shutdown(1);
        await served.close();
      }
    });
});
