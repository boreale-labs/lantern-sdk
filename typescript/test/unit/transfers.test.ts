/** What slows a download (SPEC.md § 5.10, § 6.7, vectors/transfers.json), and the Lantern-Pace of a server. */

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { DocumentError, telemetry, transfers } from "../../src/index.ts";
import { HttpProblem, type PaceQuery, type Pacer } from "../../src/server/index.ts";
import { DEMO_ORIGIN } from "../demo.ts";
import { vectors } from "../helpers.ts";
import { Shelf } from "../shelf.ts";

type Measured = Omit<transfers.Download, "week">;

const v = vectors<{
  pace: { name: string; value: string | null; reads: { word: string; on?: string; for?: number } | null }[];
  causes: { name: string; download: Measured; cause: string | null }[];
  sections: { name: string; downloads: Measured[]; groups: unknown[] }[];
  received: { name: string; transfers: unknown; kept?: unknown }[];
}>("transfers");
const THURSDAY = new Date(2026, 11, 24);
const done = (d: Measured, week = "2026-W52"): transfers.Download => ({ ...d, week });

describe("transfers.json", () => {
  for (const c of v.pace)
    test(`[L-6.7-7] the header: ${c.name}`, () => {
      const { word, on, for: endsIn } = c.reads ?? {};
      const want = {
        word,
        ...(on !== undefined ? { on } : {}),
        ...(endsIn !== undefined ? { endsIn } : {}),
      };
      assert.deepEqual(transfers.readPace(c.value), c.reads === null ? undefined : want);
    });
  for (const c of v.causes)
    test(`[L-5.10-62] the cause: ${c.name}`, () =>
      assert.equal(transfers.slowedBy(done(c.download)), c.cause ?? undefined));
  for (const c of v.sections)
    test(`[L-5.10-60] [L-5.10-61] the groups: ${c.name}`, () => {
      const made = transfers.section(
        c.downloads.map((d) => done(d)),
        THURSDAY,
      );
      assert.deepEqual(made, { first_week: "2026-W49", last_week: "2026-W52", groups: c.groups });
    });
  for (const c of v.received)
    test(`[L-5.10-63] received: ${c.name}`, () => {
      const app = { name: "Shelf", version: "1.0" };
      const read = () =>
        telemetry.read({ consent: "A".repeat(16), uses: ["view"], app, transfers: c.transfers }).transfers;
      if (c.kept !== undefined) assert.deepEqual(read(), c.kept);
      else assert.throws(read, DocumentError);
    });
});

test("a header is read as it was written, and one the text does not have is not written", () => {
  for (const pace of [
    { word: "busy" },
    { word: "limited" },
    { word: "limited", on: "device" },
    { word: "limited", on: "account", endsIn: 604800 },
  ] as const)
    assert.deepEqual(transfers.readPace(transfers.paceHeader(pace)), pace);
  for (const pace of [
    { word: "slow" },
    { word: "busy", on: "account" },
    { word: "limited", on: "town" },
    { word: "limited", endsIn: 0 },
    { word: "limited", endsIn: 1.5 },
    { word: "limited", endsIn: 604801 },
  ])
    assert.throws(() => transfers.paceHeader(pace as transfers.Pace), RangeError);
});

test("a section covers this week and the three before, over a change of year too", () => {
  const d: Measured = { bytes: 1e9, seconds: 100, spent: { network: 90 } };
  const kept = ["2026-W48", "2026-W49", "2026-W52"].map((week) => done(d, week));
  assert.equal(transfers.section(kept, THURSDAY).groups[0]?.downloads, 2);
  const { first_week, last_week, groups } = transfers.section(kept, new Date(2027, 0, 5));
  assert.deepEqual([first_week, last_week, groups[0]?.downloads], ["2026-W51", "2027-W01", 1]);
});

describe("a server that says what slows a file (SPEC.md § 6.7)", () => {
  const limited: Pacer = () => ({ word: "limited", on: "account", endsIn: 3600 });

  async function ask(
    pace: Pacer,
    given: { token?: boolean; method?: string; range?: string } = {},
    errors?: unknown[],
  ) {
    const onError = (e: unknown) => void errors?.push(e);
    const shelf = await Shelf.open({ pace, corsOrigins: [DEMO_ORIGIN], onError });
    const path = (await shelf.app.library.apps())[0]?.file.split("/v1")[1] ?? "";
    const { status, headers: got } = await shelf.call(
      given.token === false ? undefined : "lea",
      given.method ?? "GET",
      path,
      undefined,
      { Origin: DEMO_ORIGIN, ...(given.range !== undefined ? { Range: given.range } : {}) },
    );
    return { status, said: got.get("Lantern-Pace"), exposed: got.get("Access-Control-Expose-Headers") ?? "", got };
  }

  test("[L-6.7-1] with the file or a part of it, and to a page too", async () => {
    const seen: PaceQuery[] = [];
    const pace: Pacer = async (q) => {
      seen.push(q);
      return limited(q);
    };
    for (const [range, status] of [
      [undefined, 200],
      ["bytes=0-9", 206],
    ] as const) {
      const answer = await ask(pace, range !== undefined ? { range } : {});
      assert.deepEqual([answer.status, answer.said], [status, "limited;on=account;for=3600"]);
      assert.ok(answer.exposed.includes("Lantern-Pace"));
    }
    assert.ok(seen[0]?.sha256.length === 64 && seen[0].size > 0 && seen[0].account !== undefined);
  });

  test("[L-6.7-3] whose limit it is, to nobody without a token", async () => {
    assert.equal((await ask(limited, { token: false })).said, "limited;for=3600");
  });

  test("[L-6.7-2] nothing for a HEAD, nor when nothing slows", async () => {
    assert.equal((await ask(limited, { method: "HEAD" })).said, null);
    assert.equal((await ask(() => undefined)).said, null);
  });

  test("one that fails costs no file; a problem is the answer", async () => {
    const errors: unknown[] = [];
    const broken: Pacer = () => {
      throw new Error("no meter");
    };
    const wrong: Pacer = () => ({ word: "busy", on: "account" });
    for (const pace of [broken, wrong]) {
      const { status, said } = await ask(pace, {}, errors);
      assert.deepEqual([status, said], [200, null]);
    }
    assert.equal(errors.length, 2);
    const later: Pacer = () => {
      throw new HttpProblem(429, "slow_down", "Later.", { headers: { "Retry-After": "30" } });
    };
    const { status, got } = await ask(later);
    assert.deepEqual([status, got.get("Retry-After")], [429, "30"]);
  });
});
