/**
 * What a message holds beyond its text (SPEC.md § 5.9): its level, its blocks, its image, its buttons, its answers and
 * what was seen of it. The specification's vectors, the toolkit called directly, then the client over HTTP. The same
 * cases as python/tests/test_message_parts.py.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, test } from "node:test";
import {
  DeviceKey,
  LanternError,
  type MessageRecipient,
  messages as m,
  newClientId,
  validate,
} from "../../src/index.ts";
import { NodeLanternClient, SqliteMessageStore } from "../../src/node/index.ts";
import { HttpProblem, listen, messageParts, type WriteMessageOptions } from "../../src/server/index.ts";
import { readActions, readImage, readRich } from "../../src/server/message_parts.ts";
import { DEMO_SEED, DEMO_TOKEN, makeLantern } from "../demo.ts";
import { AGENT, example, vectors } from "../helpers.ts";
import { cid, type Doc, GAME, Shelf, stub } from "../shelf.ts";

interface Vectors {
  rich: { name: string; rich: m.RichBlock[]; readable: boolean; plain: string | null; status: number }[];
  links: { name: string; url: string; host: string | null }[];
  shown: { name: string; message: Parameters<typeof m.shown>[0]; client: m.Abilities; shown: m.Shown }[];
  images: {
    name: string;
    data: string;
    image: Omit<Parameters<typeof m.messageImageProblem>[0], "url">;
    problem: string | null;
  }[];
}
const VECTORS = vectors<Vectors>("messages");
const sha256 = (data: Uint8Array): string => createHash("sha256").update(data).digest("hex");
const PICTURES = new Map(VECTORS.images.map((v) => [v.name, new Uint8Array(Buffer.from(v.data, "base64"))]));
const picture = (name: string): Uint8Array => {
  const data = PICTURES.get(name);
  assert.ok(data, name);
  return data;
};
const PICTURE = picture("A PNG");
const PNG = sha256(PICTURE);
const SOON = `${new Date(Date.now() + 2 * 86400_000).toISOString().slice(0, 19)}Z`;
const YES_NO: m.MessageButton & { kind: "answer" } = {
  kind: "answer",
  choices: [
    { id: "yes", label: "It works" },
    { id: "no", label: "Still broken" },
  ],
};
const OPEN: m.MessageButton = { kind: "open_title", platform: "switch", title_id: GAME };
const BLOCKS: m.RichBlock[] = [
  { kind: "heading", runs: [{ text: "Hello" }] },
  { kind: "list", items: [{ runs: [{ text: "One " }, { text: "two", bold: true }] }, { runs: [{ text: "x" }] }] },
];
const PLAIN = "Hello\n\n- One two\n- x";
const buttons = (message: Doc | undefined): Doc[] => (message?.["actions"] ?? []) as Doc[];
const kinds = (message: Doc | undefined): unknown[] => buttons(message).map((a) => a["kind"]);
const has = (doc: Doc | undefined, ...keys: string[]): string[] => keys.filter((k) => k in (doc ?? {}));
const valid = (name: string, doc: Doc): void => assert.deepEqual(validate(name, doc), []);

describe("the specification's vectors", () => {
  for (const c of VECTORS.rich)
    test(`the plain text of blocks: ${c.name} (L-5.9-34, L-5.9-35)`, async () => {
      const text = m.plainRich(c.rich);
      assert.equal(text !== undefined, c.readable);
      const body = c.plain ?? (text || "Hello");
      const shelf = await Shelf.open();
      assert.equal((await shelf.answer({ body, user: "lea", rich: c.rich })).status, c.status);
      if (c.status !== 201) return;
      assert.equal(text, c.plain);
      assert.deepEqual(readRich(c.rich, 32, body), c.rich);
      assert.equal((await shelf.answer({ body: `${body} `, user: "lea", rich: c.rich })).code, "bad_request");
    });

  for (const c of VECTORS.links)
    test(`the host of a link: ${c.name} (L-5.9-44, L-5.9-45)`, () => {
      assert.equal(m.linkHost(c.url), c.host ?? undefined);
      const link = [{ kind: "link", url: c.url }];
      if (c.host === null) assert.throws(() => readActions(link, ["link"]), /HTTPS/);
      else assert.deepEqual(readActions(link, ["link"]), link);
    });

  for (const c of VECTORS.shown)
    test(`what is shown: ${c.name} (L-5.9-28 to L-5.9-32, L-5.9-42, L-5.9-50)`, () => {
      assert.deepEqual(m.shown(c.message, c.client), c.shown);
    });

  for (const c of VECTORS.images)
    test(`the image of a message: ${c.name} (L-5.9-36, L-5.9-38)`, () => {
      const data = picture(c.name);
      assert.equal(m.messageImageProblem({ url: "/x", ...c.image }, data), c.problem ?? undefined);
      const { type, width, height } = c.image;
      if (c.problem === null) assert.deepEqual(readImage(data), { type, width, height });
      else if (c.problem === "animated") assert.throws(() => readImage(data), /animated/);
    });
});

test("a client never fails on a part it cannot read (L-5.9-28, L-5.9-35)", () => {
  const odd: { kind: string }[] = [
    { kind: "paragraph" },
    ...[{ runs: [3] }, { runs: [{ text: 3 }] }].map((block) => ({ kind: "paragraph", ...block })),
    ...[{ items: 3 }, { items: ["x"] }].map((block) => ({ kind: "list", ...block })),
  ];
  for (const block of odd) assert.equal(m.plainRich([block]), undefined);
  const message = {
    ...{ id: "m_1", from: "server", created: SOON, body: "Hello", rich: odd.slice(0, 1) },
    actions: [{ kind: "link" }, { kind: "link", url: 3 }, { kind: "open_screen", screen: ["updates"] }],
  };
  assert.deepEqual(m.shown(message, { actions: m.ACTION_KINDS, screens: m.SCREENS, most: "unknown" }), {
    level: "info",
    badge: true,
    display: "brief",
    text: "body",
    actions: [],
    stop: false,
  });
});

test("an image cut anywhere is refused, and never read past its end (L-5.9-36)", () => {
  for (const [name, data] of PICTURES)
    for (let end = 0; end < data.length; end += 7)
      assert.throws(() => readImage(data.subarray(0, end)), RangeError, `${name}, ${end} bytes`);
  const changed = PICTURE.slice();
  changed[changed.length - 20] = (changed[changed.length - 20] ?? 0) ^ 1;
  assert.throws(() => readImage(changed), /CRC|cut short/);
});

describe("the server", () => {
  test("a whole message, as announced, taken and given (L-5.9-24)", async () => {
    const shelf = await Shelf.open();
    const hello = (await shelf.call("lea", "GET", "/")).json;
    valid("handshake", hello);
    const limits = hello["limits"] as Doc;
    assert.deepEqual(limits["message_levels"], ["quiet", "info", "important"]);
    assert.deepEqual(limits["message_displays"], ["list", "brief", "banner", "poster"]);
    assert.deepEqual(limits["message_actions"], m.ACTION_KINDS);
    assert.deepEqual(
      ["message_views", "message_rich", "message_image"].map((k) => limits[k]),
      [true, 32, 512 << 10],
    );
    assert.equal((await shelf.call("ada", "PUT", `/admin/messages/images/${PNG}`, PICTURE)).status, 204);
    const parts = { display: "poster", rich: BLOCKS, image: { sha256: PNG }, actions: [OPEN, YES_NO] };
    const made = await shelf.answer({ body: PLAIN, user: "lea", level: "important", expires: SOON, ...parts });
    assert.equal(made.status, 201);
    valid("message", made.json);
    const page = await shelf.call("lea", "GET", "/messages");
    valid("messages", page.json);
    const mine = page.items[0] as Doc;
    assert.deepEqual([mine["rich"], mine["display"], mine["level"]], [BLOCKS, "poster", "important"]);
    assert.deepEqual(mine["image"], {
      url: `/api/lantern/v1/messages/images/${PNG}`,
      sha256: PNG,
      type: "image/png",
      width: 128,
      height: 72,
      size: PICTURE.length,
    });
    const [open, answer] = mine["actions"] as Doc[];
    assert.ok(open?.["name"]);
    assert.deepEqual({ ...open, name: undefined }, { ...OPEN, name: undefined });
    assert.deepEqual(answer, YES_NO);
    // Nothing beyond a text is an account's to write: ignored.
    const own = (await shelf.write("lea", { level: "quiet", ...parts })).json;
    assert.deepEqual(has(own, "level", "display", "rich", "image", "actions"), []);
  });

  const link = (label: string): Doc => ({ actions: [{ kind: "link", url: "https://example.org/", label }] });
  const heading = (run: Doc): Doc => ({ rich: [{ kind: "heading", runs: [run] }] });
  const [yes] = YES_NO.choices;
  for (const bad of [
    { display: "popup" },
    { display: ["list"] },
    { display: "banner" },
    { display: "poster" },
    { level: "quiet", display: "brief" },
    { level: "quiet", display: "banner", expires: SOON },
    { level: ["quiet"] },
    { rich: "Hello" },
    heading({ text: "Hello", bold: 1 }),
    heading({ text: "He\tllo" }),
    { rich: [{ kind: "paragraph", runs: [{ text: "Another" }] }] },
    { image: { sha256: "0".repeat(64) } },
    { image: { sha256: "zz" } },
    { image: PNG },
    { actions: [] },
    { actions: [OPEN, OPEN, OPEN, OPEN] },
    { actions: [YES_NO, YES_NO] },
    { actions: [{ kind: "run", command: "reboot" }] },
    { actions: [{ kind: "open_title", platform: "switch", title_id: "zz" }] },
    { actions: [{ kind: "get_title", platform: "switch", title_id: GAME, app_id: "zz" }] },
    { actions: [{ kind: "open_homebrew", platform: "switch", homebrew: "../x" }] },
    { actions: [{ kind: "open_screen", screen: "store" }] },
    link("é".repeat(41)),
    link("a\nb"),
    { actions: [{ kind: "answer", choices: [yes] }] },
    { actions: [{ kind: "answer", choices: [yes, yes] }] },
    { actions: [{ kind: "answer", choices: [{ id: "Yes", label: "x" }, yes] }] },
    { targeted: true },
    { targets: [] },
    { targeted: null },
  ])
    test(`refused, and nothing written: ${JSON.stringify(bad).slice(0, 90)} (L-5.9-26, L-5.9-33, L-5.9-45, L-5.9-46, L-5.9-49)`, async () => {
      const shelf = await Shelf.open();
      assert.equal((await shelf.answer({ body: "Hello", user: "lea", ...bad })).code, "bad_request");
      assert.equal((await shelf.call("lea", "GET", "/messages")).json["total"], 0);
    });

  test("a part turned off is refused, and left out of what was written before (L-5.9-24, L-5.9-25)", async () => {
    const shelf = await Shelf.open();
    const image = await shelf.app.keepMessageImage(PICTURE);
    const whole: WriteMessageOptions = { user: "lea", display: "brief", rich: BLOCKS, image, expires: SOON };
    const asked = await shelf.app.writeMessage(PLAIN, { ...whole, actions: [YES_NO, OPEN] });
    await shelf.app.writeMessage("Later", { user: "lea", level: "quiet" });
    await shelf.app.setMessageParts({ rich: 1, actions: ["open_title"], image: 0, displays: ["list"], views: false });
    let [quiet, given] = (await shelf.call("lea", "GET", "/messages")).items;
    assert.equal(quiet?.["level"], "quiet");
    assert.deepEqual(kinds(given), ["open_title"]);
    assert.deepEqual(has(given, "display", "rich", "image"), []);
    const choice = { schema: 1, choice: "yes" };
    assert.equal((await shelf.call("lea", "PUT", `/messages/${asked.id}/answer`, choice)).code, "bad_request");
    await shelf.app.setMessageParts();
    const page = await shelf.call("lea", "GET", "/messages");
    [quiet, given] = page.items;
    assert.equal(quiet?.["level"], "info");
    assert.deepEqual([...has(given, "actions"), ...has(page.json, "unread_quiet")], []);
    const limits = (await shelf.call("lea", "GET", "/")).json["limits"] as Doc;
    const names = ["levels", "displays", "actions", "rich", "image", "views"].map((k) => `message_${k}`);
    assert.deepEqual(has(limits, ...names), []);
    assert.equal((await shelf.call("lea", "GET", `/messages/images/${image}`)).status, 404);
    assert.equal((await shelf.call("ada", "PUT", `/admin/messages/images/${image}`, PICTURE)).status, 404);
    for (const part of [{ level: "quiet" }, { display: "list" }, { rich: BLOCKS }, { image: { sha256: image } }])
      assert.equal((await shelf.answer({ body: PLAIN, user: "lea", ...part })).code, "bad_request");
    const account = (await shelf.call("lea", "GET", "/account")).json;
    assert.deepEqual([...has(account, "views"), ...has(account["totals"] as Doc, "unread_quiet")], []);
    await assert.rejects(shelf.app.keepMessageImage(PICTURE), HttpProblem);
    for (const bad of [{ rich: 65 }, { image: 1 }, { displays: ["popup"] }, { actions: ["link", "link"] }]) {
      assert.throws(() => messageParts(bad), RangeError);
      await assert.rejects(shelf.app.setMessageParts(bad), RangeError);
      await assert.rejects(Shelf.open({ messageParts: bad }), RangeError);
    }
  });

  test("a message with parts sent again (L-5.9-9, L-5.9-10)", async () => {
    const shelf = await Shelf.open();
    const again = { body: "Hello", user: "lea", client_id: cid() };
    const made = (await shelf.answer({ ...again, actions: [YES_NO] })).json;
    const twice = await shelf.answer({ ...again, actions: [{ ...YES_NO, unknown: 1 }] });
    assert.deepEqual([twice.status, twice.json["id"]], [200, made["id"]]);
    assert.equal((await shelf.answer({ ...again, actions: [OPEN] })).code, "conflict");
    assert.equal((await shelf.answer(again)).code, "conflict");
  });

  test("a quiet message counts apart too", async () => {
    const shelf = await Shelf.open();
    await shelf.answer({ user: "lea" });
    await shelf.answer({ user: "lea", level: "quiet" });
    const totals = (await shelf.call("lea", "GET", "/account")).json["totals"] as Doc;
    for (const doc of [(await shelf.call("lea", "GET", "/messages")).json, totals])
      assert.deepEqual([doc["unread"], doc["unread_quiet"]], [2, 1]);
    assert.deepEqual(await shelf.app.messageCounts("lea"), { messages: 2, unread: 2, unreadQuiet: 1 });
  });

  test("a rating cap hides the buttons of a game, in the library or not (L-5.9-20)", async () => {
    const shelf = await Shelf.open();
    await shelf.pair("lea", "child", undefined, { ratingCap: { age: 3, unrated: "hide" } });
    const unknown = { kind: "get_title", platform: "switch", title_id: "0500ABCDEF120000" };
    const updates = { kind: "open_screen", screen: "updates" };
    await shelf.answer({ user: "lea", actions: [OPEN, unknown, updates] });
    await shelf.answer({ body: "Alone", user: "lea", actions: [OPEN] });
    const [alone, several] = (await shelf.call("child", "GET", "/messages")).items;
    assert.deepEqual(kinds(several), ["open_screen"]);
    assert.deepEqual([has(alone, "actions"), alone?.["body"]], [[], "Alone"]);
    assert.equal(kinds((await shelf.call("lea", "GET", "/messages")).items[1]).length, 3);
  });

  test("an image is for who sees a message with it (L-5.9-36, L-5.9-37, L-5.9-39)", async () => {
    const shelf = await Shelf.open();
    const path = `/messages/images/${PNG}`;
    const put = (who: string, name: string, data: Uint8Array) =>
      shelf.call(who, "PUT", `/admin/messages/images/${name}`, data);
    const status = async (who: string): Promise<number> => (await shelf.call(who, "GET", path)).status;
    assert.equal((await put("lea", PNG, PICTURE)).code, "forbidden");
    assert.equal((await put("ada", "0".repeat(64), PICTURE)).code, "bad_request");
    assert.equal((await put("ada", "zz", PICTURE)).code, "not_found");
    for (const name of ["An animated PNG", "Cut short"])
      assert.equal((await put("ada", sha256(picture(name)), picture(name))).code, "bad_request");
    const large = new Uint8Array(PICTURE.length + (512 << 10));
    large.set(PICTURE);
    const refused = await put("ada", sha256(large), large);
    assert.deepEqual([refused.status, refused.code], [413, "too_large"]);
    assert.equal((await put("ada", PNG, PICTURE)).status, 204);
    assert.deepEqual([await status("ada"), await status("lea")], [200, 404]);
    const said = (await shelf.answer({ user: "lea", image: { sha256: PNG } })).json["id"];
    await shelf.call("lea", "PATCH", "/account", { schema: 1, views: true });
    const got = await shelf.app.handle(shelf.request("lea", "GET", path));
    assert.equal(got.status, 200);
    assert.deepEqual(new Uint8Array(await new Response(got.body as BodyInit).arrayBuffer()), PICTURE);
    assert.equal(got.headers.get("Content-Type"), "image/png");
    assert.equal(got.headers.get("Cache-Control"), "private, max-age=31536000, immutable");
    const known = { "If-None-Match": got.headers.get("ETag") ?? "" };
    assert.equal((await shelf.call("lea", "GET", path, undefined, known)).status, 304);
    assert.equal((await shelf.call("lea", "HEAD", path)).headers.get("Content-Length"), String(PICTURE.length));
    assert.equal(await status("noa"), 404); // not of its view
    await shelf.pair("noa", "phone", ["library"]);
    assert.equal((await shelf.call("phone", "GET", path)).code, "forbidden");
    const whom = await shelf.call("ada", "GET", `/admin/messages/${said}/recipients`);
    assert.deepEqual(whom.items, [{ user: "lea", views: true }]); // reading an image is no view
    await shelf.call("lea", "DELETE", `/messages/${said}`);
    assert.deepEqual([await status("lea"), await status("ada")], [404, 200]);
    assert.equal((await shelf.call("ada", "DELETE", "/admin/users/lea?confirm=lea")).status, 204);
    assert.equal(await status("ada"), 404); // erased with its last message
  });

  test("an answer is one of the choices, the last for the whole account (L-5.9-46)", async () => {
    const shelf = await Shelf.open();
    await shelf.pair("lea", "phone");
    const said = (await shelf.answer({ everyone: true, actions: [YES_NO] })).json["id"];
    const plain = (await shelf.answer({ user: "lea" })).json["id"];
    const choose = (who: string, choice: unknown, of = said) =>
      shelf.call(who, "PUT", `/messages/${of}/answer`, { schema: 1, choice });
    const chosen = async (who: string, place: number): Promise<unknown> =>
      buttons((await shelf.call(who, "GET", "/messages")).items[place])[0]?.["chosen"];
    assert.equal((await choose("lea", "yes")).status, 204);
    assert.equal((await choose("phone", "no")).status, 204);
    for (const who of ["lea", "phone"]) assert.equal(await chosen(who, 1), "no");
    assert.equal(await chosen("noa", 0), undefined);
    for (const [who, choice, of, code] of [
      ["lea", "maybe", said, "bad_request"],
      ["lea", 3, said, "bad_request"],
      ["lea", "yes", plain, "bad_request"],
      ["noa", "yes", plain, "not_found"],
    ] as const)
      assert.equal((await choose(who, choice, of)).code, code);
    const listed = (await shelf.call("ada", "GET", "/admin/messages")).items;
    assert.deepEqual(has(buttons(listed[1])[0], "chosen"), []);
    const whom = await shelf.call("ada", "GET", `/admin/messages/${said}/recipients`);
    valid("admin-message-recipients", whom.json);
    const answers = new Map(whom.items.map((r) => [r["user"], r["answer"] as Doc | undefined]));
    assert.equal(answers.get("lea")?.["choice"], "no");
    assert.match(String(answers.get("lea")?.["time"]), /:00Z$/);
    assert.equal(answers.get("noa"), undefined);
  });

  test("what was seen is for who agrees (L-5.9-53, L-5.9-57 to L-5.9-59)", async () => {
    const shelf = await Shelf.open();
    const said = (await shelf.answer({ everyone: true })).json["id"];
    const mine = (await shelf.write()).json["id"];
    const seen = async (ids: unknown[], more: Doc = {}): Promise<number> =>
      (await shelf.call("lea", "POST", "/messages/read", { schema: 1, seen: ids, ...more })).status;
    const lea = async (): Promise<Doc | undefined> =>
      (await shelf.call("ada", "GET", `/admin/messages/${said}/recipients`)).items.find((r) => r["user"] === "lea");
    const share = (views?: unknown) => shelf.call("lea", "PATCH", "/account", { schema: 1, views });
    const unread = async (): Promise<unknown> => (await shelf.call("lea", "GET", "/messages")).json["unread"];
    assert.equal((await shelf.call("lea", "GET", "/account")).json["views"], false);
    assert.equal(await seen([said]), 204);
    assert.deepEqual(await lea(), { user: "lea", views: false });
    const agreed = await share(true);
    assert.deepEqual([agreed.status, agreed.json["views"]], [200, true]);
    valid("account", agreed.json);
    assert.deepEqual(await lea(), { user: "lea", views: true }); // nothing of before
    assert.equal(await seen([said, mine, "m_gone"]), 204);
    assert.match(String((await lea())?.["seen"]), /:00Z$/);
    assert.equal(await unread(), 1); // seen is not read
    assert.equal(await seen([]), 400);
    assert.equal(await seen(Array.from({ length: 101 }, () => "m")), 400);
    assert.equal((await shelf.call("lea", "POST", "/messages/read", { schema: 1 })).status, 400);
    assert.equal(await seen([said], { up_to: "m_gone" }), 404);
    assert.equal(await seen([said], { up_to: said }), 204);
    assert.equal(await unread(), 0);
    for (const bad of [undefined, "yes", null]) assert.equal((await share(bad)).code, "bad_request");
    await share(false);
    await share(true);
    assert.deepEqual(has(await lea(), "seen"), []);
    await seen([said]);
    await shelf.app.setMessageParts({ views: false });
    assert.deepEqual(await lea(), { user: "lea" });
    assert.equal((await share(true)).code, "forbidden");
    assert.equal((await share(false)).status, 200);
    await shelf.app.setMessageParts(true);
    assert.deepEqual(await lea(), { user: "lea", views: false });
  });

  test("whom a message went to: who removed it as any other, nobody who is gone (L-5.9-59)", async () => {
    const shelf = await Shelf.open();
    const said = (await shelf.answer({ everyone: true })).json["id"];
    await shelf.call("lea", "DELETE", `/messages/${said}`);
    await shelf.call("ada", "DELETE", "/admin/users/noa?confirm=noa");
    const path = `/admin/messages/${said}/recipients`;
    const first = await shelf.call("ada", "GET", `${path}?page_size=1`);
    const rest = await shelf.call("ada", "GET", `${path}?cursor=${first.json["next"]}`);
    const users = [...first.items, ...rest.items].map((r) => String(r["user"]));
    assert.deepEqual(users, [...users].sort());
    assert.deepEqual([users.includes("lea"), users.includes("noa")], [true, false]);
    assert.equal(first.json["total"], users.length);
    const own = (await shelf.write()).json["id"];
    assert.equal((await shelf.call("ada", "GET", `/admin/messages/${own}/recipients`)).code, "not_found");
    assert.equal((await shelf.call("lea", "GET", path)).code, "forbidden");
  });

  test("a file of before gains the parts and keeps its schema", async () => {
    const folder = mkdtempSync(join(tmpdir(), "lantern-parts-"));
    try {
      const path = join(folder, "messages.db");
      new SqliteMessageStore(path).close();
      let db = new DatabaseSync(path);
      for (const name of ["parts", "removed", "answers", "seen", "views", "images", "targets"])
        db.exec(`DROP TABLE message_${name}`);
      db.prepare(
        `INSERT INTO messages (id, sender, by, user, client_id, created, body)
         VALUES ('m_old', 'server', 'ada', 'lea', 'client-id-of-before', ?, 'Hello')`,
      ).run(`${new Date().toISOString().slice(0, 19)}Z`);
      db.close();
      for (const times of [1, 2]) {
        const store = new SqliteMessageStore(path);
        const shelf = await Shelf.open({ messages: store });
        const image = await shelf.app.keepMessageImage(PICTURE);
        await shelf.app.writeMessage("New", { user: "lea", image, actions: [YES_NO] });
        const found = store.view("lea").map((one) => [one.body, one.actions]);
        store.close();
        assert.deepEqual(found, [["Hello", undefined], ...Array.from({ length: times }, () => ["New", [YES_NO]])]);
      }
      db = new DatabaseSync(path);
      assert.equal(db.prepare("PRAGMA user_version").get()?.["user_version"], 1);
      db.exec("PRAGMA foreign_keys = ON; DELETE FROM messages"); // as a version without the parts erases
      assert.equal(db.prepare("SELECT count(*) AS n FROM message_parts").get()?.["n"], 0);
      db.close();
    } finally {
      rmSync(folder, { recursive: true, force: true });
    }
  });
});

describe("the client", () => {
  test("over HTTP: written, read, answered and seen", async () => {
    const app = await makeLantern();
    const served = await listen(app);
    const c = new NodeLanternClient(served.url, {
      userAgent: AGENT,
      platform: "switch",
      token: DEMO_TOKEN,
      key: await DeviceKey.fromSeed(DEMO_SEED),
    });
    try {
      const image = await c.keepMessageImage(PICTURE);
      assert.equal(image, PNG);
      assert.equal(m.plainRich(BLOCKS), PLAIN);
      const made = await c.sendAdminMessage(PLAIN, {
        clientId: newClientId(),
        everyone: true,
        display: "banner",
        expires: SOON,
        rich: BLOCKS,
        image,
        actions: [YES_NO],
      });
      const mine = (await c.messages()).items[0];
      assert.ok(mine?.image);
      assert.equal(mine.id, made.id);
      assert.deepEqual(new Uint8Array((await c.messageImage(mine.image)) ?? []), PICTURE);
      assert.equal(await c.messageImage({ ...mine.image, width: 64 }), undefined);
      await c.answerMessage(mine.id, "yes");
      const [answered] = (await c.messages()).items[0]?.actions ?? [];
      assert.equal((answered as unknown as Doc)["chosen"], "yes");
      assert.equal(await c.saySeen([mine.id]), false); // L-5.9-56
      assert.equal((await c.shareViews(true)).views, true);
      assert.equal(await c.saySeen([mine.id, mine.id]), true);
      const whom = new Map<string, MessageRecipient>();
      for await (const r of c.iterAdminMessageRecipients(mine.id, { pageSize: 1 })) whom.set(r.user, r);
      assert.ok(whom.get("mira")?.seen);
      assert.equal(whom.get("mira")?.answer?.choice, "yes");
      assert.equal(whom.get("noor")?.views, false);
      assert.equal((await c.adminMessageRecipients(mine.id)).total, 2);
      assert.equal((await c.shareViews(false)).views, false);
    } finally {
      await c.close();
      app.shutdown(1);
      await served.close();
    }
  });

  const hello = (limits: Doc): Doc => ({ limits: { page_size: 100, message_size: 2048, ...limits } });
  const nothing = (): Response => new Response(null, { status: 204 });

  test("it sends only what the server announces (L-5.9-27)", async () => {
    const link: m.MessageButton = { kind: "link", url: "https://games.example.org/" };
    const block: m.RichBlock[] = [{ kind: "paragraph", runs: [{ text: "Hello" }] }];
    const send = (c: ReturnType<typeof stub>["client"], part: Doc, body = "Hello") =>
      c.sendAdminMessage(body, { clientId: newClientId(), user: "lea", ...part });
    const old = stub(nothing, hello({}));
    for (const part of [{ level: "quiet" }, { display: "brief" }, { rich: block }, { image: PNG }, { actions: [link] }])
      await assert.rejects(send(old.client, part), LanternError);
    await assert.rejects(old.client.keepMessageImage(PICTURE), LanternError);
    const some = stub(
      nothing,
      hello({
        message_rich: 1,
        message_image: 65536,
        message_displays: ["list", "banner"],
        message_actions: ["answer"],
      }),
    );
    for (const bad of [{ rich: [...block, ...block] }, { rich: block }, { display: "banner" }])
      await assert.rejects(send(some.client, bad, "Hello!"), RangeError);
    for (const part of [{ display: "poster", expires: SOON }, { actions: [link] }])
      await assert.rejects(send(some.client, part), LanternError);
    for (const data of [new Uint8Array(65537), new TextEncoder().encode("GIF89a")])
      await assert.rejects(some.client.keepMessageImage(data), RangeError);
    assert.deepEqual([old.seen.length, some.seen.length], [0, 0]); // the handshake, and nothing else
  });

  test("messages are said seen a hundred at once", async () => {
    const account = { ...example<Doc>("account"), views: true };
    const { client: c, seen } = stub((r) => (r.method === "GET" ? Response.json(account) : nothing()));
    assert.equal(await c.saySeen([]), true);
    assert.equal(seen.length, 0);
    assert.equal(await c.saySeen(Array.from({ length: 150 }, (_, n) => `m_${n}`)), true);
    const sent = (await Promise.all(seen.filter((r) => r.method === "POST").map((r) => r.json()))) as Doc[];
    assert.deepEqual(
      sent.map((d) => [Object.keys(d).sort(), (d["seen"] as unknown[]).length]),
      [
        [["schema", "seen"], 100],
        [["schema", "seen"], 50],
      ],
    );
  });
});
