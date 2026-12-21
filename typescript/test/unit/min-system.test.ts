/**
 * The system version a package asks of the device (SPEC.md § 6.1 `min_system`, Annex A.1): the vectors of
 * vectors/min-system.json, and a client that says so before it downloads and refuses only an exact version.
 */

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { MemorySink } from "../../src/client/download.ts";
import { SystemTooOld } from "../../src/errors.ts";
import { readApp } from "../../src/generated/models.ts";
import { NodeLanternClient } from "../../src/node/index.ts";
import { listen, type MemoryLibrary } from "../../src/server/index.ts";
import { DeviceKey } from "../../src/signatures.ts";
import { checkMinSystem, systemVersionFromPacked } from "../../src/system.ts";
import { DEMO_SEED, DEMO_TOKEN, makeLantern } from "../demo.ts";
import { AGENT, vectors } from "../helpers.ts";

interface Doc {
  packing: { value: number; version: string | null }[];
  cases: {
    name: string;
    app: { min_system?: { version?: unknown; exact?: unknown } };
    device: string | null;
    decision: "ok" | "warn" | "refusable";
    says: string;
  }[];
}

const doc = vectors<Doc>("min-system");

describe("min-system.json (SPEC.md § 6.1, Annex A.1)", () => {
  for (const c of doc.cases) {
    test(`[L-6.1-8] [L-6.1-9] ${c.name}`, () => {
      const got = checkMinSystem(c.app, c.device);
      assert.equal(got.decision, c.decision);
      assert.equal(got.says, c.says);
    });
  }

  for (const p of doc.packing) {
    test(`RequiredSystemVersion ${p.value} reads as ${p.version ?? "nothing"}`, () => {
      assert.equal(systemVersionFromPacked(p.value) ?? null, p.version);
    });
  }

  test("a min_system whose exact is not a boolean, or whose version is not dotted, says nothing", () => {
    assert.equal(checkMinSystem({ min_system: { version: "18.1.0", exact: "yes" } }, "9.0.0").decision, "ok");
    assert.equal(checkMinSystem({ min_system: { version: "eighteen", exact: true } }, "9.0.0").decision, "ok");
    assert.equal(checkMinSystem({ min_system: { version: "18.1.0", exact: true } }, "nine").decision, "ok");
  });

  test("an app whose min_system cannot be read is read as if it had none", () => {
    for (const c of doc.cases.filter((x) => x.decision === "ok" && x.app.min_system !== undefined)) {
      const read = readApp(structuredClone({ ...c.app, sha256: "0".repeat(64), file: "/f", name: "x" }));
      const bad = typeof c.app.min_system?.exact !== "boolean";
      assert.equal(read.min_system === undefined, bad);
    }
  });

  test("[L-6.1-9] a floor is never refused, whatever the device", () => {
    const app = { min_system: { version: "99.0.0", exact: false } };
    assert.equal(checkMinSystem(app, "1.0.0").decision, "warn");
    assert.equal(checkMinSystem({ min_system: { version: "99.0.0", exact: true } }, "1.0.0").decision, "refusable");
  });
});

describe("a client and an app that asks for a newer system", () => {
  async function setup() {
    const app = await makeLantern();
    const served = await listen(app);
    const lib = app.library as MemoryLibrary;
    const base = lib.apps().find((a) => a.platform === "switch");
    assert.ok(base);
    const adminKey = await DeviceKey.fromSeed(DEMO_SEED);
    const client = new NodeLanternClient(served.url, {
      userAgent: AGENT,
      token: DEMO_TOKEN,
      key: adminKey,
      platform: "switch",
    });
    await client.handshake();
    return {
      client,
      base,
      close: async () => {
        await client.close();
        await served.close();
      },
    };
  }

  test("[L-6.1-8] it says so before it downloads; [L-6.1-9] an exact version is refused when nothing says to go on", async () => {
    const s = await setup();
    try {
      const floor = { ...s.base, min_system: { version: "99.0.0", exact: false } };
      const exact = { ...s.base, min_system: { version: "99.0.0", exact: true } };
      const said: string[] = [];
      const options = { system: "17.0.2", onSystem: (c: { says: string }) => void said.push(c.says) };
      await s.client.downloadApp(floor, new MemorySink(), options); // said, and goes on
      assert.deepEqual(said, ["system 99.0.0 or later; this device has 17.0.2"]);
      await assert.rejects(s.client.downloadApp(exact, new MemorySink(), { system: "17.0.2" }), SystemTooOld);
      // The user may go on past an exact version, or stop at a floor.
      await s.client.downloadApp(exact, new MemorySink(), { system: "17.0.2", onSystem: () => true });
      await assert.rejects(
        s.client.downloadApp(floor, new MemorySink(), { system: "17.0.2", onSystem: () => false }),
        SystemTooOld,
      );
      // No system version given: nothing is said and it is downloaded.
      await s.client.downloadApp(exact, new MemorySink(), {});
    } finally {
      await s.close();
    }
  });
});
