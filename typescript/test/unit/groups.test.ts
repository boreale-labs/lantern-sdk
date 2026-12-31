/**
 * One account's devices together (SPEC.md § 28): the group key and what a reader concludes (vectors/groups.json),
 * the server's letterbox, and two consoles through it.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { toBase64 } from "../../src/bytes.ts";
import { LanternClient } from "../../src/client/client.ts";
import { DecryptionError, SaveKey } from "../../src/e2e.ts";
import { Forbidden, LanternError } from "../../src/errors.ts";
import * as groups from "../../src/groups.ts";
import { asks } from "../../src/index.ts";
import { SqliteGroupStore } from "../../src/node/sqlite-groups.ts";
import { isValid } from "../../src/schema.ts";
import {
  type GroupStore,
  type LanternApp,
  listen,
  MemoryAccounts,
  MemoryGroupStore,
  ServerRequest,
} from "../../src/server/index.ts";
import { DeviceKey } from "../../src/signatures.ts";
import { makeLantern } from "../demo.ts";
import { vectors } from "../helpers.ts";

interface Where {
  name: string;
  save_key: string;
  homebrew: string;
  device_id: string;
  document: string;
  seq: number;
  sealed: string;
}

interface Vectors {
  keys: { save_key: string; homebrew: string; group_key: string; key_id: string }[];
  sealed: (Where & { nonce: string; plaintext: string })[];
  refused: Where[];
  takes: { name: string; highest: number | null; seq: number; takes: boolean }[];
  seqs: { name: string; last: number | null; now: number; seq: number }[];
  aways: { name: string; every: number; quiet: number | null; away: boolean }[];
  resends: { name: string; sent: Record<string, number>; listed: Record<string, number>; again: string[] }[];
  answers: {
    name: string;
    status: number | null;
    code: string | null;
    took_part: boolean;
    offered: number | null;
    is: string;
  }[];
  members: {
    name: string;
    confirmed: string[];
    devices: Record<string, string>;
    own: string;
    member: string;
    device_id: string;
    does: string;
  }[];
  minutes: { name: string; taken: number | null; told: (number | null)[]; keeps: number | null }[];
}

const V = vectors<Vectors>("groups");
const HOMEBREW = "org.example.frostline";
const SAVE_KEY = new SaveKey(Uint8Array.from({ length: 32 }, (_, i) => i));
const KEY = await groups.GroupKey.fromSaveKey(SAVE_KEY, HOMEBREW);
const SCOPES = ["library", "saves", "groups"];

const hex = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, "hex"));
const keyOf = (c: { save_key: string; homebrew: string }): Promise<groups.GroupKey> =>
  groups.GroupKey.fromSaveKey(new SaveKey(hex(c.save_key)), c.homebrew);
const text = (b: Uint8Array): string => Buffer.from(b).toString("utf8");

describe("vectors/groups.json", () => {
  test("keys", async () => {
    for (const c of V.keys) {
      const key = await keyOf(c);
      assert.equal(Buffer.from(key.bytes()).toString("hex"), c.group_key);
      assert.equal(key.keyId, c.key_id);
      assert.ok(!JSON.stringify(key).includes(c.group_key));
    }
  });

  test("sealed, and the plaintext as this library writes it (L-28-18)", async () => {
    for (const c of V.sealed) {
      const key = await keyOf(c);
      const plain = Buffer.from(c.plaintext, "utf8");
      const sent = key.seal(c.device_id, c.document, c.seq, plain, { nonce: hex(c.nonce) });
      assert.equal(toBase64(sent.sealed), c.sealed, c.name);
      assert.equal(text(key.openText(c.device_id, c.document, c.seq, c.sealed)), c.plaintext);
      assert.equal(groups.keyIdOf(sent.sealed), key.keyId);
      const said = JSON.parse(c.plaintext);
      const mine = "every" in said ? groups.presence(said.member, said.every) : groups.document(said.member, said.doc);
      assert.equal(text(mine), c.plaintext);
      const { schema: _, ...rest } = said;
      assert.deepEqual(groups.readPlaintext(c.document, plain), rest);
    }
  });

  test("refused: what does not open (L-28-18)", async () => {
    for (const c of V.refused) {
      const key = await keyOf(c);
      assert.throws(() => key.openText(c.device_id, c.document, c.seq, c.sealed), DecryptionError, c.name);
    }
  });

  test("takes and seqs (L-28-21, L-28-22)", () => {
    for (const c of V.takes) assert.equal(groups.takes(c.highest, c.seq), c.takes, c.name);
    for (const c of V.seqs) assert.equal(groups.nextSeq(c.last, c.now), c.seq, c.name);
  });

  test("aways and resends (L-28-24, L-28-40)", () => {
    for (const c of V.aways) assert.equal(groups.isAway(c.every, c.quiet), c.away, c.name);
    for (const c of V.resends) assert.deepEqual(groups.toResend(c.sent, c.listed), c.again, c.name);
  });

  test("answers (L-28-33, L-28-34)", () => {
    for (const c of V.answers)
      assert.equal(groups.readAnswer(c.status, c.code, { tookPart: c.took_part, offered: c.offered }), c.is, c.name);
  });

  test("members and minutes (L-28-26 to L-28-28, L-28-30, L-28-31)", () => {
    for (const c of V.members)
      assert.equal(groups.judgeMember(c.confirmed, c.devices, c.own, c.member, c.device_id), c.does, c.name);
    for (const c of V.minutes) assert.equal(groups.dayCount(c.taken, ...c.told), c.keeps ?? undefined, c.name);
  });
});

test("a new nonce each time (L-28-16)", () => {
  const one = KEY.seal("d_1", "state", 1, new Uint8Array(2));
  const two = KEY.seal("d_1", "state", 1, new Uint8Array(2));
  assert.notDeepEqual(one.sealed.subarray(16, 40), two.sealed.subarray(16, 40));
});

test("a document read as absent (L-28-20)", () => {
  for (const plain of [
    "not json",
    '{"schema":2,"member":"a1","doc":null}',
    '{"schema":1,"member":"A B","doc":null}',
    '{"schema":1,"member":"a1"}',
    '{"schema":1,"member":"a1","doc":3}',
  ])
    assert.equal(groups.readPlaintext("state", Buffer.from(plain)), undefined, plain);
});

interface Home {
  app: LanternApp;
  accounts: MemoryAccounts;
  url: string;
  ids: Record<string, string>;
  store: GroupStore;
  client(name: string): LanternClient;
  close(): Promise<void>;
}

/** `lea` with two consoles bound to their keys and a token without one, `noa` with a console. */
async function home(store: GroupStore): Promise<Home> {
  const accounts = new MemoryAccounts([
    { name: "lea", scopes: SCOPES },
    { name: "noa", scopes: SCOPES },
  ]);
  const tokens: Record<string, string> = {};
  const ids: Record<string, string> = {};
  const keys: Record<string, DeviceKey> = {};
  for (const [user, name] of [
    ["lea", "salon"],
    ["lea", "kid"],
    ["noa", "noas"],
  ] as const) {
    const key = await DeviceKey.generate();
    const [token, device] = accounts.issue(user, name, SCOPES, { key: key.publicKey });
    tokens[name] = token;
    ids[name] = device.id;
    keys[name] = key;
  }
  const [bearer] = accounts.issue("lea", "bearer", SCOPES);
  tokens["bearer"] = bearer;
  const app = await makeLantern({ accounts, groups: store });
  const served = await listen(app);
  return {
    app,
    accounts,
    url: served.url,
    ids,
    store,
    client: (name) =>
      new LanternClient(served.url, {
        token: tokens[name] as string,
        ...(keys[name] !== undefined ? { key: keys[name] } : {}),
      }),
    close: async () => {
      app.shutdown(1);
      await served.close();
    },
  };
}

function sealed(device: string, seq: number, name = "presence", key = KEY): groups.SealedDocument {
  const plain = name === "presence" ? groups.presence("a1", 60) : groups.document("a1", { schema: 1, used_min: 42 });
  return key.seal(device, name, seq, plain);
}

const folder = mkdtempSync(join(tmpdir(), "lantern-groups-"));
const opened: SqliteGroupStore[] = [];
// Closed first: Windows does not remove a file that is still open.
process.on("exit", () => {
  for (const store of opened) store.close();
  rmSync(folder, { recursive: true, force: true });
});

const STORES: [string, () => GroupStore][] = [
  ["memory", () => new MemoryGroupStore()],
  [
    "sqlite",
    () => {
      const store = new SqliteGroupStore(join(folder, `${Math.random()}.db`));
      opened.push(store);
      return store;
    },
  ],
];

for (const [kind, store] of STORES) {
  describe(`the server's letterbox, ${kind}`, () => {
    test("two consoles (L-28-6, L-28-7, L-28-8)", async () => {
      const h = await home(store());
      try {
        const [salon, kid, noas] = [h.client("salon"), h.client("kid"), h.client("noas")];
        assert.ok(await salon.groupsOpen());
        const first = await salon.groupExchange(HOMEBREW);
        assert.equal(first.devices.length, 1);
        assert.deepEqual(first.devices[0]?.documents, []);
        const id = first.devices[0]?.device_id as string;
        const answer = await salon.groupExchange(HOMEBREW, [sealed(id, 100), sealed(id, 101, "day")], {
          since: first.since,
        });
        assert.ok(isValid("group-exchange", answer));
        assert.deepEqual(answer.devices[0]?.documents, [
          { name: "day", seq: 101 },
          { name: "presence", seq: 100 },
        ]);
        const taken = await kid.groupExchange(HOMEBREW);
        const other = taken.devices[1];
        assert.equal(other?.device_id, id);
        assert.ok(other?.seen && !other.current);
        const opened = Object.fromEntries(
          (other?.documents ?? []).map((d) => [
            d.name,
            groups.readPlaintext(d.name, KEY.openText(id, d.name, d.seq, d.sealed ?? "")),
          ]),
        );
        assert.deepEqual(opened["presence"], { member: "a1", every: 60 });
        assert.deepEqual(opened["day"], { member: "a1", doc: { schema: 1, used_min: 42 } });
        const next = async (since: string) => (await kid.groupExchange(HOMEBREW, [], { since })).devices[1];
        await salon.groupExchange(HOMEBREW, [sealed(id, 99)]); // older: ignored, not refused
        assert.deepEqual((await next(taken.since))?.documents, []);
        await salon.groupExchange(HOMEBREW, [sealed(id, 102)]);
        assert.deepEqual(
          (await next(taken.since))?.documents.map((d) => d.seq),
          [102],
        );
        assert.equal((await next("g_999999"))?.documents.length, 2); // unknown: everything
        assert.equal((await noas.groupExchange(HOMEBREW)).devices.length, 1); // another account's
        await salon.groupLeave(HOMEBREW);
        assert.equal((await kid.groupExchange(HOMEBREW)).devices.length, 1);
        await salon.groupExchange(HOMEBREW, [sealed(id, 103)]);
        await kid.groupErase(HOMEBREW);
        assert.deepEqual((await salon.groupExchange(HOMEBREW)).devices[0]?.documents, []);
        await salon.groupLeave(HOMEBREW); // nothing there: 204 too
      } finally {
        await h.close();
      }
    });

    test("who is offered it (L-28-1, L-28-2)", async () => {
      const h = await home(store());
      try {
        assert.equal((await h.client("bearer").handshake()).features["groups"], 0);
        await assert.rejects(h.client("bearer").groupExchange(HOMEBREW), LanternError);
        assert.ok((await makeLantern({ accounts: h.accounts })).offered("groups")); // the demo's own store
        assert.ok(!(await makeLantern({ accounts: h.accounts, groups: undefined } as object)).offered("groups"));
        assert.ok(!(await makeLantern({ accounts: h.accounts, encryptedSaves: false })).offered("groups"));
        await assert.rejects(
          makeLantern({ accounts: undefined, authenticate: async () => undefined, groups: true } as object),
          /account/,
        );
      } finally {
        await h.close();
      }
    });

    test("closed to new ones, sign out, account deleted, family off (L-28-5, L-28-12)", async () => {
      const h = await home(store());
      try {
        const [salon, kid, noas] = [h.client("salon"), h.client("kid"), h.client("noas")];
        for (const [name, client] of [
          ["salon", salon],
          ["kid", kid],
        ] as const)
          await client.groupExchange(HOMEBREW, [sealed(h.ids[name] as string, 1)]);
        h.app.groupsNew = false;
        assert.equal((await noas.handshake()).limits?.groups_new, false);
        assert.ok(!(await noas.groupsOpen()));
        await noas.groupExchange(HOMEBREW); // it still reads
        await assert.rejects(noas.groupExchange(HOMEBREW, [sealed(h.ids["noas"] as string, 1)]), Forbidden);
        await salon.groupExchange(HOMEBREW, [sealed(h.ids["salon"] as string, 2)]); // one that takes part goes on
        assert.ok(await h.app.revokeDevice(h.ids["salon"] as string));
        const left = async () => (await h.store.documents("lea")).map((d) => d.device);
        assert.deepEqual(await left(), [h.ids["kid"]]);
        await h.app.setGroupsOn(false);
        assert.deepEqual(await h.store.users(), []);
        assert.ok(!h.app.offered("groups"));
        await h.app.setGroupsOn(true);
        h.app.groupsNew = true;
        await kid.groupExchange(HOMEBREW, [sealed(h.ids["kid"] as string, 3)]);
        h.accounts.revoke(h.ids["kid"] as string); // revoked elsewhere: swept at the account's next exchange
        await noas.groupExchange(HOMEBREW, [sealed(h.ids["noas"] as string, 1)]);
        await h.app.deleteAccount("noa");
        await h.app.deleteAccount("lea");
        assert.deepEqual(await h.store.users(), []);
      } finally {
        await h.close();
      }
    });

    test("the limits (L-28-9, L-28-10)", async () => {
      const h = await home(store());
      try {
        const salon = h.client("salon");
        const id = h.ids["salon"] as string;
        await salon.groupExchange(
          HOMEBREW,
          Array.from({ length: 16 }, (_, i) => sealed(id, 1, `n${i}`)),
        );
        await assert.rejects(salon.groupExchange(HOMEBREW, [sealed(id, 1, "one_more")]), /16/);
        for (let i = 0; i < 7; i++) {
          const other = `${HOMEBREW}-${i}`;
          const key = await groups.GroupKey.fromSaveKey(SAVE_KEY, other);
          await salon.groupExchange(other, [sealed(id, 1, "presence", key)]);
        }
        const ninth = await groups.GroupKey.fromSaveKey(SAVE_KEY, "org.example.ninth");
        await assert.rejects(salon.groupExchange(ninth.homebrew, [sealed(id, 1, "presence", ninth)]), /8 homebrews/);
        await assert.rejects(
          salon.groupExchange(HOMEBREW, [{ name: "state", seq: 1, sealed: new Uint8Array(60) }]),
          /not sealed/,
        );
        await assert.rejects(salon.groupExchange("../x"), RangeError);
        assert.throws(() => KEY.seal(id, "state", 1, new Uint8Array(16384)), /bytes at most/);
      } finally {
        await h.close();
      }
    });

    test("what the server refuses, keeping nothing of the request (L-28-9, L-28-10)", async () => {
      const h = await home(store());
      try {
        const key = await DeviceKey.generate();
        const [, device] = h.accounts.issue("lea", "raw", SCOPES, { key: key.publicKey });
        // Past the signature, which the client's tests cover: the route itself.
        const account = { scopes: new Set(SCOPES), state: "active" as const, name: "lea", device: device.id };
        const post = (documents: unknown): Promise<{ status: number }> =>
          h.app.hGroupExchange(
            new ServerRequest({
              method: "POST",
              path: `/api/lantern/v1/groups/${HOMEBREW}`,
              headers: new Headers({ "Content-Type": "application/json" }),
              body: Buffer.from(JSON.stringify({ schema: 1, documents })),
            }),
            account,
            [HOMEBREW],
          );
        const good = toBase64(sealed(device.id, 1).sealed);
        const one = { name: "presence", seq: 1, sealed: good };
        for (const [bad, status] of [
          [{ ...one, name: "Bad" }, 400],
          [{ ...one, name: "other", seq: 0 }, 400],
          [{ ...one, name: "other", seq: 1.5 }, 400],
          [{ ...one, name: "other", sealed: toBase64(new Uint8Array(60)) }, 400],
          [{ ...one, name: "other", sealed: good.slice(0, 72) }, 400],
          [{ ...one, name: "other", sealed: toBase64(new Uint8Array(16385)) }, 413],
          [one, 400], // the name twice
        ] as const)
          await assert.rejects(post([one, bad]), { status });
        assert.deepEqual(await h.store.documents("lea"), []);
        assert.equal((await post([one])).status, 200);
      } finally {
        await h.close();
      }
    });
  });
}

test("a service off until proposed, never required (L-5.12-1)", async () => {
  const app = await makeLantern({ accounts: new MemoryAccounts(), groups: true });
  assert.deepEqual(app.servicesAsked(), { required: [], proposed: [] });
  app.services = { groups: "proposed" };
  assert.deepEqual(app.servicesAsked(), { required: [], proposed: ["groups"] });
  assert.deepEqual(app.asks()?.["services"], { required: [], proposed: ["groups"] });
  assert.ok(asks.servicesPlan(app.asks(), ["groups"]).pair);
  assert.throws(() => {
    app.services = { groups: "required" };
  }, /never required/);
});
