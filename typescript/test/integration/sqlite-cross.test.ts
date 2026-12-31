/**
 * The same SQLite file opens on both sides: what the TypeScript stores of `lantern-protocol/node` write, the
 * Python library's stores read as it is, and the other way round (accounts, activity, journal, messages,
 * requests, sync, telemetry, rankings, permits, groups). The Python side is test/fixtures/sqlite_cross.py, which uses the stores of python/src/lantern/server.
 * `SqliteEventHub`'s table is TypeScript's own, and has no Python side to read.
 */

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import { promisify } from "node:util";
import {
  SqliteAccounts,
  SqliteActivityStore,
  SqliteGroupStore,
  SqliteJournal,
  SqliteMessageStore,
  SqliteOfflineStore,
  SqliteRequestStore,
  SqliteSyncStore,
  SqliteTelemetryStore,
} from "../../src/node/index.ts";
import {
  type NewActivity,
  type NewMessage,
  type Rankings,
  rankingsDoc,
  rankingsOf,
  type StoredImage,
  type StoredTelemetry,
  type Target,
  type TelemetryHistory,
} from "../../src/server/index.ts";
import { PACKAGE, PYTHON } from "../helpers.ts";

const run = promisify(execFile);
const FIXTURE = join(PACKAGE, "test", "fixtures", "sqlite_cross.py");
const folder = mkdtempSync(join(tmpdir(), "lantern-cross-"));
after(() => {
  try {
    rmSync(folder, { recursive: true, force: true });
  } catch {
    // A file a store left open on Windows; the system's temporary folder is cleaned anyway.
  }
});
let counter = 0;
const file = (name: string): string => join(folder, `${name}-${++counter}.db`);

async function python(action: "read" | "write", kind: string, path: string): Promise<unknown> {
  const { stdout } = await run(PYTHON, [FIXTURE, action, kind, path], { env: { ...process.env, PYTHONUTF8: "1" } });
  return action === "read" ? JSON.parse(stdout) : undefined;
}

const KEY = new Uint8Array(32).fill(107);
const APP = { name: "Paper Shelf", version: "2.1.0" };
const LATER = "2099-01-01T00:00:00Z";
const NOW = Date.parse("2026-11-07T12:00:00Z");

/** What write_message_targets of the Python side keeps, before the second console stops. */
const SALON: Target = {
  console: "k7Xc2Rj9TqLw4VbZs81NfA",
  homebrew: "org.example.exampleshelf",
  device: "Console du salon d'été",
};
const DECK: Target = { console: "Hq3mUe5YpB0dWt6KoGx9Cr", homebrew: "org.example.frostline-notes", device: "Deck" };
const CHOSEN = [[SALON, DECK], [DECK], undefined];
const chosenMessage = (n: number): NewMessage => ({
  id: `m_${n}`,
  sender: "server",
  by: "ada",
  user: "lea",
  clientId: `client-000000000${n}`,
  created: "2026-11-07T11:30:00Z",
  body: "Hello",
});

/** What write_activity of the Python side keeps, the newest first. */
const DEEDS: NewActivity[] = [
  {
    id: "a_2",
    user: "lea",
    kind: "signed_out",
    time: "2026-11-07T11:30:00Z",
    device: "tablet",
    deviceId: "d_2",
  },
  {
    id: "a_1",
    user: "lea",
    kind: "download",
    time: "2026-11-07T11:00:00Z",
    device: "console",
    deviceId: "d_1",
    platform: "switch",
    titleId: "0100000000000001",
    name: "Frostline",
  },
];
/** What write_messages of the Python side keeps: a message of lea's, and an announcement. */
const LETTER: NewMessage = {
  id: "m_1",
  sender: "account",
  by: "lea",
  user: "lea",
  clientId: "client-0000000001",
  created: "2026-11-07T11:00:00Z",
  body: "Is it coming?\nThanks",
  language: "en",
  subject: { kind: "title", platform: "switch", ident: "0100000000000001" },
  device: "console",
};
const SAID: NewMessage = {
  id: "m_2",
  sender: "server",
  by: "ada",
  clientId: "client-0000000002",
  created: "2026-11-07T11:30:00Z",
  body: "Tonight.",
  level: "important",
  expires: LATER,
  author: "Ada",
};

/** A message that holds more than a text, and its image. */
const PICTURE = new TextEncoder().encode("a picture");
const IMAGE: StoredImage = {
  sha256: createHash("sha256").update(PICTURE).digest("hex"),
  type: "image/png",
  width: 128,
  height: 72,
  size: PICTURE.length,
};
const RICH: NewMessage = {
  id: "m_1",
  sender: "server",
  by: "ada",
  clientId: "client-0000000001",
  created: "2026-11-07T11:30:00Z",
  body: "Été",
  level: "quiet",
  display: "list",
  rich: [{ kind: "paragraph", runs: [{ text: "Été", bold: true }] }],
  image: IMAGE.sha256,
  actions: [
    {
      kind: "answer",
      choices: [
        { id: "yes", label: "Oui" },
        { id: "no", label: "Non" },
      ],
    },
  ],
};
const [SEEN, ANSWERED] = ["2026-11-07T11:31:00Z", "2026-11-07T11:32:00Z"];

/** What write_telemetry of the Python side keeps: an entry with its history, one without, and one that ended. */
const ENTRY: Omit<StoredTelemetry, "seq"> = {
  user: "lea",
  console: "k7Xc2Rj9TqLw4VbZs81NfA",
  homebrew: "org.example.exampleshelf",
  platform: "switch",
  consent: "Zk3vQ0s1T9bXhR7mWc2LpA",
  received: "2026-12-22T19:30:00Z",
  device: "Console du salon",
  deviceId: "d_1",
  uses: ["view", "history"],
  sections: ["system"],
  refused: ["apps", "play"],
  stopped: ["messages"],
  size: 75,
  since: "2026-12-01",
  historyDays: null,
  historySize: 120,
};
const { since: _since, ...LIMITED } = {
  ...ENTRY,
  homebrew: "org.example.frostline-notes",
  historyDays: 30,
  historySize: 0,
};
const ENDED = { ...ENTRY, console: "Hq3mUe5YpB0dWt6KoGx9Cr" };
const DOCUMENT = { app: { name: "Étagère", version: "2.7.0" }, system: { version: "23.0.1" } };
const PAST: TelemetryHistory = {
  changes: [{ day: "2026-12-01", part: "system", after: { version: "23.0.1" } }],
  play: { "2026-W51": { "0100ABCD00010000": 340 } },
};

/** What write_rankings of the Python side keeps. */
const { since: _never, ...PLAIN } = ENTRY;
const RANKED = {
  ...PLAIN,
  uses: ["rankings"],
  sections: ["play"],
  historyDays: 0,
  historySize: 0,
  rankingsAccounts: 3,
};
const RANKINGS: Rankings = {
  calculated: "2026-12-21",
  period: ["2026-W48", "2026-W51"],
  accounts: 3,
  kinds: { "most-played": [{ platform: "switch", titleId: "0100ABCD00010000" }] },
};

describe("a file of the TypeScript stores is read by Python's", () => {
  test("accounts: caps, suspension, keys and invitations", async () => {
    const path = file("accounts");
    const accounts = new SqliteAccounts(path);
    accounts.createUser("lea", ["saves", "library"]);
    accounts.updateUser("lea", { ratingCap: { age: 7, unrated: "hide" } });
    accounts.createUser("ada", ["library"], "frozen");
    accounts.issue("lea", "console", ["library", "saves"], { key: KEY, ratingCap: { age: 12 }, app: APP });
    const [, other] = accounts.issue("ada", "tablet", ["library"]);
    accounts.updateDevice(other.id, { suspended: true, device: "tablet 2" });
    accounts.used(other.id, "2026-11-07T11:59:00Z");
    accounts.createInvitation("lea", ["library"], LATER, 2, { ratingCap: { age: 10 }, note: "for Noor" });
    const hashes = new Map(accounts.devices().map((d) => [d.user, d.tokenHash]));
    accounts.close();
    const seen = (await python("read", "accounts", path)) as Record<string, Record<string, unknown>[]>;
    assert.deepEqual(seen["users"], [
      { name: "ada", scopes: ["library"], state: "frozen", rating_cap: null },
      { name: "lea", scopes: ["library", "saves"], state: "active", rating_cap: { age: 7, unrated: "hide" } },
    ]);
    const devices = (seen["devices"] ?? []).map(({ id: _id, ...rest }) => rest);
    assert.deepEqual(devices, [
      {
        user: "ada",
        device: "tablet 2",
        scopes: ["library"],
        key: null,
        rating_cap: null,
        suspended: true,
        app: null,
        last_used: "2026-11-07T11:59:00Z",
        token_hash: hashes.get("ada"),
      },
      {
        user: "lea",
        device: "console",
        scopes: ["library", "saves"],
        key: "6b".repeat(32),
        rating_cap: { age: 12 },
        suspended: false,
        app: APP,
        last_used: null,
        token_hash: hashes.get("lea"),
      },
    ]);
    assert.deepEqual(seen["invitations"], [
      { user: "lea", scopes: ["library"], devices: 2, rating_cap: { age: 10 }, note: "for Noor" },
    ]);
  });

  test("an account's activity", async () => {
    const path = file("activity");
    const store = new SqliteActivityStore(path);
    for (const deed of DEEDS.toReversed()) store.add(deed, "");
    store.close();
    assert.deepEqual(await python("read", "activity", path), [
      {
        id: "a_2",
        user: "lea",
        kind: "signed_out",
        time: "2026-11-07T11:30:00Z",
        device: "tablet",
        device_id: "d_2",
      },
      {
        id: "a_1",
        user: "lea",
        kind: "download",
        time: "2026-11-07T11:00:00Z",
        device: "console",
        device_id: "d_1",
        platform: "switch",
        title_id: "0100000000000001",
        name: "Frostline",
      },
    ]);
  });

  test("messages: to one, to everyone, read and removed", async () => {
    const path = file("messages");
    const store = new SqliteMessageStore(path);
    store.add(LETTER);
    store.add(SAID, ["lea", "ada"]);
    store.markRead("lea", 1);
    store.hide("lea", "m_1");
    store.close();
    const unsaid = { language: null, reply_to: null, subject: null, level: null, expires: null };
    assert.deepEqual(await python("read", "messages", path), {
      every: [
        {
          ...unsaid,
          id: "m_1",
          sender: "account",
          by: "lea",
          user: "lea",
          client_id: "client-0000000001",
          created: "2026-11-07T11:00:00Z",
          body: "Is it coming?\nThanks",
          language: "en",
          subject: LETTER.subject,
          author: null,
          device: "console",
          seq: 1,
        },
        {
          ...unsaid,
          id: "m_2",
          sender: "server",
          by: "ada",
          user: null,
          client_id: "client-0000000002",
          created: "2026-11-07T11:30:00Z",
          body: "Tonight.",
          level: "important",
          expires: LATER,
          author: "Ada",
          device: null,
          seq: 2,
        },
      ],
      lea: ["m_2"],
      ada: ["m_2"],
      read: 1,
    });
  });

  test("permits, what was withdrawn, and cards (L-27.3-2)", async () => {
    const path = file("offline");
    const [a, b, c, d, e] = ["aa", "bb", "cc", "dd", "ee"].map((x) => x.repeat(32)) as [string, ...string[]];
    const [one, two] = ["11".repeat(32), "22".repeat(32)];
    const card = { peer: "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23", device: "t1", exp: 300 };
    const first = { device: "t1", platform: "switch", key: a, iat: 100, exp: 200, root: b as string };
    const second = { device: "t2", platform: undefined, key: c as string, iat: 110, exp: 210, root: d as string };
    const store = new SqliteOfflineStore(path);
    const account = await store.changing((state) => {
      state.add(first, [one, two]);
      state.add(second, []);
      state.withdraw(150, new Map([[e as string, 200]]), new Map([[one, 210]]));
      state.keepCard(card);
      return state.account("lea");
    });
    store.close();
    assert.deepEqual(await python("read", "offline", path), {
      permits: [
        ["t1", "switch", a, 100, 200, b, 1, [one, two]],
        ["t2", null, c, 110, 210, d, 2, []],
      ],
      withdrawn: [150, { [e as string]: 200 }, { [one]: 210 }],
      cards: [[card.peer, "t1", 300]],
      account,
    });
    const theirs = file("offline-python");
    await python("write", "offline", theirs);
    const read = new SqliteOfflineStore(theirs);
    await read.changing((state) => {
      assert.deepEqual(state.permits(), [
        { ...first, id: 1 },
        { ...second, id: 2 },
      ]);
      assert.deepEqual(state.files(b as string), [one, two]);
      assert.deepEqual(state.withdrawn(), {
        iat: 150,
        keys: new Map([[e as string, 200]]),
        files: new Map([[one, 210]]),
      });
      assert.deepEqual(state.cards(), [card]);
    });
    read.close();
  });

  test("the journal", async () => {
    const path = file("journal");
    const journal = new SqliteJournal(path, 10);
    journal.record("added", "a1", "switch");
    journal.record("title", "switch/0100", "switch");
    journal.record("added", "a2", "ps5");
    journal.close();
    assert.deepEqual(await python("read", "journal", path), {
      seq: 3,
      floor: 0,
      changes: [
        ["added", "a1"],
        ["title", "switch/0100"],
        ["added", "a2"],
      ],
      switch: [
        ["added", "a1"],
        ["title", "switch/0100"],
      ],
    });
  });

  test("groups: a sealed document and when its device passed", async () => {
    const path = file("groups");
    const store = new SqliteGroupStore(path);
    const one = { user: "lea", homebrew: "org.example.frostline", device: "d1", name: "presence", seq: 7 };
    store.keep([{ ...one, sealed: "TFROR1JQMDE=" }]);
    store.saw("d1", "2026-11-07T11:00:00Z");
    store.close();
    assert.deepEqual(await python("read", "groups", path), {
      documents: [["org.example.frostline", "d1", "presence", 7, "TFROR1JQMDE=", 1]],
      change: 1,
      seen: "2026-11-07T11:00:00Z",
    });
  });

  test("requests", async () => {
    const path = file("requests");
    const store = new SqliteRequestStore(path);
    store.add({
      id: "r1",
      user: "lea",
      platform: "switch",
      title_id: "0100000000000001",
      status: "open",
      created: "2026-11-07T11:00:00Z",
    });
    store.add({
      id: "r2",
      user: "ada",
      platform: "ps5",
      title_id: "CUSA00001",
      status: "open",
      created: "2026-11-07T11:30:00Z",
    });
    store.setStatus("r2", "declined", { reason: "not this year", updated: "2026-11-07T11:45:00Z" });
    store.close();
    const seen = (await python("read", "requests", path)) as Record<string, unknown>[];
    assert.deepEqual(
      seen.map((r) => [r["id"], r["user"], r["status"], r["reason"] ?? null, r["updated"]]),
      [
        ["r1", "lea", "open", null, "2026-11-07T11:00:00Z"],
        ["r2", "ada", "declined", "not this year", "2026-11-07T11:45:00Z"],
      ],
    );
  });

  test("sync", async () => {
    const path = file("sync");
    const store = new SqliteSyncStore(path);
    const { generation } = await store.overview("mira", ["wishes"]);
    await store.merge(
      "mira",
      "wishes",
      generation,
      [
        { key: "a", value: { x: [1, 2] }, updated: "2026-11-07T11:00:00.000Z" },
        { key: "b", value: 1, updated: "2026-11-07T11:00:00.000Z" },
      ],
      { now: NOW, skew: 300, limit: 100 },
    );
    store.close();
    assert.deepEqual(await python("read", "sync", path), {
      generation,
      collections: { wishes: [2, 2] },
      rev: 2,
      items: [
        { key: "a", value: { x: [1, 2] }, updated: "2026-11-07T11:00:00.000Z", rev: 1 },
        { key: "b", value: 1, updated: "2026-11-07T11:00:00.000Z", rev: 2 },
      ],
    });
  });

  test("messages that hold more than a text", async () => {
    const path = file("rich-messages");
    const store = new SqliteMessageStore(path);
    store.keepImage(IMAGE, PICTURE, RICH.created);
    store.add(RICH, ["lea", "ada"]);
    store.shareViews("lea", true);
    store.saw("lea", ["m_1"], SEEN);
    store.answer("lea", "m_1", "yes", ANSWERED);
    store.hide("lea", "m_1");
    store.close();
    const { display, rich, image, actions } = RICH;
    assert.deepEqual(await python("read", "rich-messages", path), {
      parts: [{ display, rich, image, actions }],
      images: [{ ...IMAGE, data: "a picture" }],
      recipients: [
        [
          { user: "ada", views: false, seen: null, choice: null, answered: null },
          { user: "lea", views: true, seen: SEEN, choice: "yes", answered: ANSWERED },
        ],
      ],
      lea: { m_1: "yes" },
    });
  });

  test("the consoles messages were chosen for, and one that stopped", async () => {
    const path = file("message-targets");
    const store = new SqliteMessageStore(path);
    for (const [n, targets] of CHOSEN.entries()) store.add(chosenMessage(n + 1), [], targets);
    store.untarget({ user: "lea", ...DECK });
    store.close();
    assert.deepEqual(await python("read", "message-targets", path), { m_1: [SALON], m_2: [] });
  });

  test("telemetry: an entry, its document and its history, and an agreement that ended", async () => {
    const path = file("telemetry");
    const store = new SqliteTelemetryStore(path);
    store.save({ ...ENTRY, seq: 0 }, DOCUMENT, PAST);
    store.save({ ...LIMITED, seq: 0 }, { app: {} });
    store.save({ ...ENDED, seq: 0 }, DOCUMENT);
    store.drop(ENDED, ENDED.consent);
    store.close();
    const asPython = ({
      deviceId,
      historyDays,
      historySize,
      since,
      rankingsAccounts,
      ...e
    }: Omit<StoredTelemetry, "seq">) => ({
      ...e,
      device_id: deviceId,
      history_days: historyDays,
      history_size: historySize,
      since: since ?? null,
      rankings_accounts: rankingsAccounts ?? null,
    });
    assert.deepEqual(await python("read", "telemetry", path), {
      entries: [
        { ...asPython(ENTRY), seq: 1 },
        { ...asPython(LIMITED), seq: 2 },
      ],
      documents: [DOCUMENT, { app: {} }],
      histories: [PAST, null],
      ended: ENDED.consent,
    });
  });

  test("rankings: the number of accounts its user was told, and the last count", async () => {
    const path = file("rankings");
    const store = new SqliteTelemetryStore(path);
    store.save({ ...RANKED, seq: 0 }, { app: {} });
    store.keepRankings(rankingsDoc(RANKINGS));
    store.close();
    assert.deepEqual(await python("read", "rankings", path), { told: [3], rankings: rankingsDoc(RANKINGS) });
  });
});

describe("a file of Python's stores is read by the TypeScript ones", () => {
  test("accounts: caps, suspension, keys and invitations", async () => {
    const path = file("accounts");
    await python("write", "accounts", path);
    const accounts = new SqliteAccounts(path);
    try {
      assert.deepEqual(
        accounts.users().map((u) => [u.name, u.state, u.ratingCap ?? null]),
        [
          ["ada", "frozen", null],
          ["lea", "active", { age: 7, unrated: "hide" }],
        ],
      );
      const [tablet, console_] = accounts.devices();
      assert.equal(tablet?.device, "tablet 2");
      assert.equal(tablet?.suspended, true);
      assert.equal(console_?.suspended, undefined);
      assert.deepEqual(console_?.ratingCap, { age: 12 });
      assert.deepEqual(console_?.key, KEY);
      assert.deepEqual(console_?.app, APP);
      assert.equal(console_?.lastUsed, undefined);
      assert.equal(tablet?.app, undefined);
      assert.equal(tablet?.lastUsed, "2026-11-07T11:59:00Z");
      assert.deepEqual(console_?.scopes, ["library", "saves"]);
      const [invitation] = accounts.invitations();
      assert.deepEqual(
        [invitation?.user, invitation?.devices, invitation?.ratingCap, invitation?.note],
        ["lea", 2, { age: 10 }, "for Noor"],
      );
      // What the TypeScript store changes, the Python one keeps reading as it is
      accounts.updateDevice(tablet?.id ?? "", { suspended: false });
      accounts.updateUser("lea", { ratingCap: null });
    } finally {
      accounts.close();
    }
    const seen = (await python("read", "accounts", path)) as Record<string, Record<string, unknown>[]>;
    assert.equal(seen["users"]?.[1]?.["rating_cap"], null);
    assert.equal(seen["devices"]?.[0]?.["suspended"], false);
  });

  test("an account's activity", async () => {
    const path = file("activity");
    await python("write", "activity", path);
    const store = new SqliteActivityStore(path);
    try {
      assert.deepEqual(
        store.activity("lea", "").map(({ seq: _seq, ...rest }) => rest),
        DEEDS,
      );
    } finally {
      store.close();
    }
  });

  test("messages: to one, to everyone, read and removed", async () => {
    const path = file("messages");
    await python("write", "messages", path);
    const store = new SqliteMessageStore(path);
    try {
      assert.deepEqual(store.every(), [
        { ...LETTER, seq: 1 },
        { ...SAID, seq: 2 },
      ]);
      assert.deepEqual(
        store.view("lea").map((m) => m.id),
        ["m_2"],
      );
      assert.equal(store.readUpTo("lea"), 1);
      assert.equal(store.readUpTo("ada"), 0);
    } finally {
      store.close();
    }
  });

  test("the journal", async () => {
    const path = file("journal");
    await python("write", "journal", path);
    const journal = new SqliteJournal(path, 10);
    try {
      assert.equal(journal.seq, 3);
      assert.deepEqual(journal.since(0, ["added", "title"], "switch"), [
        ["added", "a1"],
        ["title", "switch/0100"],
      ]);
      journal.record("added", "a3", "switch");
    } finally {
      journal.close();
    }
    assert.equal(((await python("read", "journal", path)) as { seq: number }).seq, 4);
  });

  test("groups: a sealed document and when its device passed", async () => {
    const path = file("groups");
    await python("write", "groups", path);
    const store = new SqliteGroupStore(path);
    try {
      assert.deepEqual(
        store.documents("lea").map((d) => [d.homebrew, d.device, d.name, d.seq, d.sealed, d.change]),
        [["org.example.frostline", "d1", "presence", 7, "TFROR1JQMDE=", 1]],
      );
      assert.equal(store.change(), 1);
      assert.equal(store.seen("d1"), "2026-11-07T11:00:00Z");
    } finally {
      store.close();
    }
  });

  test("requests", async () => {
    const path = file("requests");
    await python("write", "requests", path);
    const store = new SqliteRequestStore(path);
    try {
      assert.deepEqual(
        store.requests().map((r) => [r.id, r.user, r.status, r.reason ?? null]),
        [
          ["r1", "lea", "open", null],
          ["r2", "ada", "declined", "not this year"],
        ],
      );
    } finally {
      store.close();
    }
  });

  test("sync", async () => {
    const path = file("sync");
    await python("write", "sync", path);
    const store = new SqliteSyncStore(path);
    try {
      const got = await store.read("mira", "wishes", undefined);
      assert.equal(got.rev, 2);
      assert.deepEqual(
        got.items.map((i) => [i.key, i.value, i.rev]),
        [
          ["a", { x: [1, 2] }, 1],
          ["b", 1, 2],
        ],
      );
      assert.deepEqual((await store.overview("mira", ["wishes"])).collections["wishes"], { rev: 2, items: 2 });
    } finally {
      store.close();
    }
  });

  test("messages that hold more than a text", async () => {
    const path = file("rich-messages");
    await python("write", "rich-messages", path);
    const store = new SqliteMessageStore(path);
    try {
      assert.deepEqual(store.every(), [{ ...RICH, seq: 1 }]);
      assert.deepEqual(store.view("lea"), []);
      assert.deepEqual(store.image(IMAGE.sha256), IMAGE);
      assert.deepEqual(Uint8Array.from(store.imageData(IMAGE.sha256) ?? []), PICTURE);
      assert.deepEqual(store.recipients("m_1"), [
        { user: "ada", views: false },
        { user: "lea", views: true, seen: SEEN, answer: { choice: "yes", time: ANSWERED } },
      ]);
      assert.deepEqual([...store.answers("lea")], [["m_1", "yes"]]);
    } finally {
      store.close();
    }
  });

  test("the consoles messages were chosen for, and one that stopped", async () => {
    const path = file("message-targets");
    await python("write", "message-targets", path);
    const store = new SqliteMessageStore(path);
    try {
      assert.deepEqual(Object.fromEntries(store.targets("lea")), { m_1: [SALON], m_2: [] });
      assert.equal(store.every().length, 3);
    } finally {
      store.close();
    }
  });

  test("telemetry: an entry, its document and its history, and an agreement that ended", async () => {
    const path = file("telemetry");
    await python("write", "telemetry", path);
    const store = new SqliteTelemetryStore(path);
    try {
      assert.deepEqual(store.entries(), [
        { ...ENTRY, seq: 1 },
        { ...LIMITED, seq: 2 },
      ]);
      assert.deepEqual([store.document(ENTRY), store.document(LIMITED)], [DOCUMENT, { app: {} }]);
      assert.deepEqual([store.history(ENTRY), store.history(LIMITED)], [PAST, undefined]);
      assert.deepEqual([store.ended(ENDED), store.ended(ENTRY)], [ENDED.consent, undefined]);
    } finally {
      store.close();
    }
  });

  test("rankings: the number of accounts its user was told, and the last count", async () => {
    const path = file("rankings");
    await python("write", "rankings", path);
    const store = new SqliteTelemetryStore(path);
    try {
      assert.deepEqual(
        store.entries().map((e) => [e.uses, e.rankingsAccounts]),
        [[["rankings"], 3]],
      );
      assert.deepEqual(rankingsOf(store.rankings()), RANKINGS);
    } finally {
      store.close();
    }
  });
});
