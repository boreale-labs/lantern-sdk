/**
 * The services a server requires and proposes (SPEC.md § 5.12) and saves closed to new ones (§ 9.1): the vectors, the
 * client before it asks for a code and before it sends a save, and the server. The same cases as
 * python/tests/test_services.py.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, test } from "node:test";
import {
  asks,
  FetchTransport,
  LanternClient,
  LanternError,
  NotAgreed,
  readAsks as readAsksDocument,
  validate,
} from "../../src/index.ts";
import type { LanternAppOptions, ServiceLevels } from "../../src/server/index.ts";
import { AGENT, example, vectors } from "../helpers.ts";
import { type Doc, Shelf } from "../shelf.ts";

const { pairingPlan, readAsks, servicesPlan } = asks;

interface Vectors {
  services: {
    name: string;
    asks: Doc | null;
    offers: string[];
    answer: string[] | null;
    screen: Doc | null;
    pair: boolean;
    agreed_services: string[] | null;
    why: string | null;
  }[];
  service_requests: {
    name: string;
    required: string[];
    scopes: string[];
    agreed_services: string[] | null;
    lacks: string[];
    status: number;
  }[];
}

const VECTORS = vectors<Vectors>("asks");
const ROOT = "https://lantern.example.org/";
const TITLE = "0100000000010000";
const ASKS = { services: { required: ["app_backups"], proposed: ["saves"] } };
const ZIP = Uint8Array.of(0x50, 0x4b, 5, 6, ...new Array<number>(18).fill(0));

describe("the services, by the vectors (SPEC.md § 5.12)", () => {
  for (const c of VECTORS.services) {
    test(`before the code: ${c.name} (L-5.12-6, L-5.12-7, L-5.12-8, L-5.12-13)`, () => {
      const plan = servicesPlan(c.asks, c.offers, c.answer);
      assert.deepEqual(plan.screen ?? null, c.screen);
      assert.deepEqual([plan.pair, plan.why ?? null, plan.agreedServices ?? null], [c.pair, c.why, c.agreed_services]);
      // The same from the handshake's model.
      if (c.asks !== null) assert.deepEqual(servicesPlan(readAsksDocument(c.asks), c.offers, c.answer), plan);
    });
  }

  test("`services` is not a member of a later version, and is read without trust (L-5.10-71)", () => {
    assert.deepEqual(readAsks(ASKS), readAsks(undefined));
    assert.equal(pairingPlan(ASKS, ["system"]).pair, true);
    assert.equal(servicesPlan({ services: "all of them" }, ["saves"]).pair, true);
    assert.equal(servicesPlan({ services: { required: "saves" } }, ["saves"]).pair, true);
  });
});

// The client.

function fake(of: { asks?: unknown; limits?: Doc } = {}): { client: LanternClient; seen: Request[] } {
  const { asks: _, ...hello } = example<Doc>("handshake");
  const said = {
    ...hello,
    limits: { ...(hello["limits"] as Doc), ...of.limits },
    ...(of.asks !== undefined ? { asks: of.asks } : {}),
  };
  const code = {
    schema: 1,
    code: "KQ4M-7TXD",
    verify: `${ROOT}pair`,
    verify_complete: `${ROOT}pair?code=KQ4M-7TXD`,
    poll: "/api/lantern/v1/pairing/p_1",
    interval: 5,
    expires: 600,
  };
  const seen: Request[] = [];
  const fetch = (async (input: string, init: RequestInit) => {
    const request = new Request(input, init);
    seen.push(request);
    const { pathname } = new URL(request.url);
    if (pathname === "/.well-known/lantern") return Response.json(said);
    if (pathname.endsWith("/pairing")) return Response.json(code);
    throw new Error(`${request.method} ${request.url} should not have left`);
  }) as typeof globalThis.fetch;
  const client = new LanternClient(ROOT, {
    transport: new FetchTransport({ fetch }),
    userAgent: AGENT,
    platform: "switch",
  });
  return { client, seen };
}

const sent = async (seen: Request[]): Promise<Doc> => (await seen.at(-1)?.clone().json()) as Doc;
const left = (seen: Request[]): string[] => seen.map((r) => new URL(r.url).pathname.split("/").at(-1) as string);

describe("the client and the services", () => {
  test("agreed_services goes to a server that requires, the scopes asked alone (L-5.12-8)", async () => {
    const { client, seen } = fake({ asks: ASKS });
    await client.pair("Lea's Switch", ["library", "app_backups", "saves"], {
      key: false,
      agreedServices: ["saves", "app_backups"],
    });
    assert.deepEqual((await sent(seen))["agreed_services"], ["app_backups"]);
    // The required one is not asked for.
    await client.pair("Lea's Switch", ["library", "saves"], { key: false, agreedServices: ["saves"] });
    assert.equal("agreed_services" in (await sent(seen)), false);
    for (const said of [undefined, { services: { required: [], proposed: ["saves"] } }]) {
      const other = fake({ asks: said });
      await other.client.pair("Lea's Switch", ["library", "saves"], { key: false, agreedServices: ["saves"] });
      assert.equal("agreed_services" in (await sent(other.seen)), false);
    }
  });

  const refusals: [string, unknown, string[] | undefined, "older" | "refused"][] = [
    ["not asked", ASKS, undefined, "refused"],
    ["refused", ASKS, ["saves"], "refused"],
    ["a later service", { services: { required: ["wishes"], proposed: [] } }, ["wishes"], "older"],
  ];
  for (const [name, said, agreedServices, why] of refusals) {
    test(`no code is asked for without a required service: ${name} (L-5.12-7, L-5.12-13)`, async () => {
      const { client, seen } = fake({ asks: said });
      await assert.rejects(
        client.pair("Lea's Switch", ["library", "app_backups"], { key: false, agreedServices }),
        (e) => e instanceof NotAgreed && e.why === why,
      );
      assert.deepEqual(left(seen), ["lantern"]);
    });
  }

  test("no save is sent to a server closed to new ones (L-9.1-5)", async () => {
    const { client, seen } = fake({ limits: { saves_new: false } });
    const refused = (e: unknown): boolean => e instanceof LanternError && /no more saves/.test(e.message);
    await assert.rejects(client.save(TITLE, ZIP), refused); // the handshake read first
    const source = { size: ZIP.length, read: async () => ZIP };
    await assert.rejects(client.uploadSave(TITLE, source), refused);
    assert.deepEqual(left(seen), ["lantern"]);
    assert.equal(await client.savesOpen(), false);
    assert.equal(await fake().client.savesOpen(), true);
  });
});

// The server.

const open = (options: Partial<LanternAppOptions> = {}): Promise<Shelf> => Shelf.open(options);
const said = async (shelf: Shelf, who?: string): Promise<Doc> => (await shelf.call(who, "GET", "/")).json;
const ask = (shelf: Shelf, request: Doc) =>
  shelf.call(undefined, "POST", "/pairing", { schema: 1, device: "Deck", ...request });
const required = (names: string[]): ServiceLevels => Object.fromEntries(names.map((n) => [n, "required"]));

describe("the server and the services", () => {
  test("asks says the services offered and open (L-4.2-19, L-5.12-1)", async () => {
    const shelf = await open();
    const { app } = shelf;
    assert.deepEqual([(await said(shelf))["asks"], app.services], [undefined, {}]);
    app.services = { app_backups: "required", saves: "proposed" };
    assert.deepEqual((await said(shelf))["asks"], ASKS);
    assert.deepEqual((await said(shelf, "lea"))["asks"], ASKS);
    assert.deepEqual(validate("handshake", await said(shelf)), []);
    app.appBackupsMode = "closed";
    app.savesNew = false;
    assert.equal("asks" in (await said(shelf)), false);
    app.services = { saves: "optional" };
    assert.deepEqual(app.services, {});
  });

  test("telemetry's asks and the services are said together", async () => {
    const shelf = await open({
      services: { saves: "proposed" },
      telemetrySettings: { uses: ["view"], required: ["view"] },
    });
    const both = (await said(shelf))["asks"] as Doc;
    assert.deepEqual(Object.keys(both), ["telemetry", "services"]);
  });

  for (const bad of [{ telemetry: "required" }, { messages: "proposed" }, { wishes: "optional" }, { saves: "off" }]) {
    test(`a level that does not stand: ${JSON.stringify(bad)}`, async () => {
      await assert.rejects(open({ services: bad as ServiceLevels }), RangeError);
    });
  }

  test("a service without its store is neither proposed nor required", async () => {
    const options = { saves: undefined, services: { saves: "required" } } as unknown as Partial<LanternAppOptions>;
    await assert.rejects(open(options), TypeError);
  });

  for (const c of VECTORS.service_requests) {
    test(`what a pairing request lacks of the services: ${c.name} (L-5.12-9)`, async () => {
      const shelf = await open({ services: required(c.required) });
      const desk = shelf.app.desk;
      assert.ok(desk !== undefined);
      const r = await ask(shelf, {
        scopes: c.scopes,
        ...(c.agreed_services !== null ? { agreed_services: c.agreed_services } : {}),
      });
      assert.equal(r.status, c.status, JSON.stringify(r.json));
      if (c.lacks.length > 0) {
        assert.equal(r.code, "agreement_required");
        assert.deepEqual(r.json["asks"], (await said(shelf))["asks"]);
        assert.deepEqual(validate("problem", r.json), []);
        assert.deepEqual(desk.waiting(), []);
      } else {
        const [entry] = desk.waiting();
        assert.deepEqual(
          entry?.agreedServices,
          c.required.filter((s) => c.agreed_services?.includes(s)),
        );
      }
    });
  }

  test("an invitation is not spent, and who approves reads what was agreed (L-5.12-9)", async () => {
    const shelf = await open({ services: { saves: "required" } });
    const { accounts } = shelf;
    const invitation = await accounts.createInvitation("lea", ["library", "saves"], "2099-01-01T00:00:00Z", 1);
    const request = { scopes: ["library", "saves"], invitation: invitation.code };
    assert.equal((await ask(shelf, request)).status, 403);
    assert.deepEqual(
      (await accounts.invitations()).map((i) => i.id),
      [invitation.id],
    );
    assert.equal((await ask(shelf, { ...request, agreed_services: ["saves"] })).status, 200);
    assert.deepEqual(await accounts.invitations(), []);
    assert.equal((await ask(shelf, { scopes: ["library", "saves"], agreed_services: ["saves"] })).status, 200);
    const listed = await shelf.call("ada", "GET", "/admin/pairings");
    assert.deepEqual(validate("admin-pairings", listed.json), []);
    assert.deepEqual(
      listed.items.map((p) => p["agreed_services"]),
      [["saves"]],
    );
  });

  test("saves closed to new ones (L-9.1-4)", async () => {
    const shelf = await open({ savesNew: false });
    const hello = (await said(shelf, "lea")) as { features: Doc; limits: Doc };
    assert.deepEqual([hello.features["saves"], hello.limits["saves_new"]], [1, false]);
    const headers = {
      "Content-Type": "application/zip",
      "Lantern-Platform": "switch",
      "Content-Digest": `sha-256=:${createHash("sha256").update(ZIP).digest("base64")}:`,
    };
    const one = await shelf.call("lea", "POST", `/saves/${TITLE}`, ZIP, headers);
    const upload = await shelf.call(
      "lea",
      "POST",
      `/saves/${TITLE}/uploads`,
      { schema: 1, size: 1, sha256: "0".repeat(64) },
      { "Lantern-Platform": "switch" },
    );
    for (const r of [one, upload]) assert.deepEqual([r.status, r.code], [403, "forbidden"], JSON.stringify(r.json));
    assert.equal((await shelf.call("lea", "GET", "/saves")).status, 200);
    shelf.app.savesNew = true;
    assert.equal("saves_new" in ((await said(shelf, "lea"))["limits"] as Doc), false);
    assert.equal((await shelf.call("lea", "POST", `/saves/${TITLE}`, ZIP, headers)).status, 201);
  });
});
