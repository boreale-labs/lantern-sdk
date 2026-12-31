/**
 * Saves between consoles (SPEC.md § 9.6): the specification's vectors (vectors/save-lineage.json), what the client
 * sends, and the toolkit's server, over HTTP on loopback: what it keeps, what it refuses, what it never drops and the
 * account's bound.
 */

import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, type TestContext, test } from "node:test";
import { BadRequest, bytes, bytesSource, e2e, LanternClient, type Save, SaveKey, TooLarge } from "../../src/index.ts";
import {
  FileSaveStore,
  type LanternAppOptions,
  listen,
  MemoryAccounts,
  MemorySaveStore,
  type SaveStore,
  writeZip,
} from "../../src/server/index.ts";
import { makeLantern } from "../demo.ts";
import { AGENT, vectors } from "../helpers.ts";

const { fromHex, utf8 } = bytes;

interface Vectors {
  save_key: string;
  contents: { name: string; files: Record<string, string>; content_sha256: string }[];
  sealed: {
    entry: Pick<Save, "platform" | "title_id" | "sha256" | "parents">;
    block: string;
    file_key: string;
    wrap_nonce: string;
    sealed: string;
  };
  refused: { name: string; entry: Pick<Save, "platform" | "title_id" | "sha256" | "parents">; sealed: string }[];
  cases: {
    name: string;
    backups: Pick<Save, "save_id" | "parents">[];
    base: string | null;
    concludes: "same" | "newer" | "ask";
    of: string | string[];
  }[];
  copies: { name: string; sealed: string; copy: string | null; copy_parents: string[] | null }[];
}

const V = vectors<Vectors>("save-lineage");
const KEY = new SaveKey(fromHex(V.save_key));
const sha = (data: Uint8Array): string => createHash("sha256").update(data).digest("hex");

describe("vectors/save-lineage.json", () => {
  test("content_sha256 of a save's files, whatever their order", () => {
    for (const c of V.contents) {
      const files = Object.entries(c.files).map(([path, hex]) => {
        const data = fromHex(hex);
        return { path, size: data.length, sha256: sha(data) };
      });
      assert.equal(e2e.contentSha256(files), c.content_sha256, c.name);
      assert.equal(e2e.contentSha256(files.reverse()), c.content_sha256, c.name);
    }
  });

  test("paths in the order of their UTF-8 bytes, not of UTF-16 units", () => {
    const empty = sha(new Uint8Array());
    const expected = createHash("sha256");
    for (const path of ["\uffff", "\u{10000}"]) expected.update(`${path}\x000\x00`, "utf8").update(fromHex(empty));
    const files = ["\u{10000}", "\uffff"].map((path) => ({ path, size: 0, sha256: empty }));
    assert.equal(e2e.contentSha256(files), expected.digest("hex").toString());
  });

  test("the block sealed byte for byte, and read back", async () => {
    const s = V.sealed;
    const block = JSON.parse(s.block) as e2e.SealedBlock;
    const fixed = { fileKey: fromHex(s.file_key), wrapNonce: fromHex(s.wrap_nonce) };
    assert.equal(await e2e.sealBlock(KEY, s.entry.platform, s.entry.title_id, block, fixed), s.sealed);
    assert.deepEqual(await e2e.readBlock(KEY, { ...s.entry, sealed: s.sealed }), block);
  });

  test("what a reader ignores", async () => {
    for (const r of V.refused)
      assert.equal(await e2e.readBlock(KEY, { ...r.entry, sealed: r.sealed }), undefined, r.name);
    const entry = V.sealed.entry;
    const good = V.sealed.sealed;
    assert.equal(await e2e.readBlock(SaveKey.generate(), { ...entry, sealed: good }), undefined);
    assert.equal(await e2e.readBlock(KEY, { ...entry, platform: "steam", sealed: good }), undefined);
    for (const sealed of [undefined, "", "not Base64!", "TFROU0VBTDE=", "A".repeat(4000)])
      assert.equal(await e2e.readBlock(KEY, { ...entry, ...(sealed !== undefined ? { sealed } : {}) }), undefined);
    const { parents: _, ...without } = entry;
    assert.equal(await e2e.readBlock(KEY, { ...without, sealed: good }), undefined);
    assert.equal(await e2e.readBlock(KEY, { ...entry, parents: [], sealed: good }), undefined);
  });

  test("a new file key and nonce each time; an empty line is not an absent one; 1,024 bytes at most", async () => {
    const block = { sha256: "0".repeat(64), parents: [] };
    const one = await e2e.sealBlock(KEY, "switch", "0100ABCD00010000", block);
    assert.notEqual(one, await e2e.sealBlock(KEY, "switch", "0100ABCD00010000", block));
    const entry = { platform: "switch", title_id: "0100ABCD00010000", sha256: block.sha256, sealed: one };
    assert.deepEqual(await e2e.readBlock(KEY, { ...entry, parents: [] }), { schema: 1, ...block });
    assert.equal(await e2e.readBlock(KEY, entry), undefined);
    await assert.rejects(
      e2e.sealBlock(KEY, "switch", "0100ABCD00010000", { ...block, name: "a".repeat(1000) }),
      RangeError,
    );
  });

  test("a person's id", () => {
    const one = e2e.newPersonId();
    assert.match(one, /^[0-9a-f]{32}$/);
    assert.notEqual(one, e2e.newPersonId());
  });

  test("what a client concludes", () => {
    for (const c of V.cases) {
      const expected =
        c.concludes === "ask" ? { kind: "ask", heads: c.of } : { kind: c.concludes, saveId: c.of as string };
      assert.deepEqual(e2e.conclude(c.backups, c.base), expected, c.name);
    }
    assert.deepEqual(e2e.conclude([]), { kind: "ask", heads: [] });
  });
});

const TITLE = "0500AB12CD010000";
const zip = (label: string, size = 100): Uint8Array =>
  writeZip([{ name: `save/${label}.bin`, data: new Uint8Array(randomBytes(size)) }]);

/** A server over loopback, and a client of each of its two consoles. */
async function serve(t: TestContext, options: Partial<LanternAppOptions> = {}) {
  const accounts = new MemoryAccounts([{ name: "lea", scopes: ["library", "saves"] }]);
  const tokens = ["et_test-first-0123456789abcdef0123456789abcde", "et_test-second-0123456789abcdef0123456789abcd"];
  tokens.forEach((token, i) => {
    accounts.addToken(token, "lea", `Lea's console ${i + 1}`, ["library", "saves"]);
  });
  const app = await makeLantern({ accounts, ...options });
  const served = await listen(app);
  // Installed before the clients are made: a transport keeps the fetch() it was made with.
  const sent: { method: string; headers: Headers; body: unknown }[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    sent.push({ method: init?.method ?? "GET", headers: new Headers(init?.headers), body: init?.body });
    return real(input, init);
  };
  const [first, second] = tokens.map(
    (token) => new LanternClient(served.url, { token, userAgent: AGENT, platform: "switch" }),
  ) as [LanternClient, LanternClient];
  globalThis.fetch = real;
  t.after(async () => {
    await first.close();
    await second.close();
    await served.close();
  });
  await first.handshake();
  await second.handshake();
  const listed = async (): Promise<Map<string, Save>> =>
    new Map((await first.saves({ titleId: TITLE })).saves.map((s) => [s.save_id, s]));
  return { served, first, second, sent, listed };
}

const tmp = (t: TestContext): string => {
  const dir = mkdtempSync(join(tmpdir(), "lantern-lineage-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
};

describe("the client sends parents and sealed (SPEC.md § 9.6)", () => {
  test("in one request and in an upload; absent, empty and a list are not the same", async (t) => {
    const { first, sent, listed } = await serve(t);
    const hello = await first.handshake();
    assert.equal(hello.limits?.save_lineage, true);
    assert.equal(hello.limits?.saves_total_size, 2 ** 31);

    const silent = await first.save(TITLE, zip("a"));
    const root = await first.save(TITLE, zip("b"), { parents: [] });
    const next = await first.save(TITLE, zip("c"), { parents: [root.save_id, "gone"] });
    const posts = sent.filter((s) => s.method === "POST").map((s) => s.headers.get("Lantern-Save-Parents"));
    assert.deepEqual(posts, [null, "none", `${root.save_id},gone`]);

    const key = SaveKey.generate();
    const data = await e2e.encryptBytes(key, zip("d"));
    const block = { sha256: sha(data), parents: [next.save_id], person: e2e.newPersonId(), name: "Lea" };
    const sealed = await e2e.sealBlock(key, "switch", TITLE, block);
    const encryption = await key.encryption();
    const options = { encryption, sealed, parents: block.parents };
    const one = await first.save(TITLE, data, options);
    assert.equal(sent.at(-1)?.headers.get("Lantern-Save-Sealed"), sealed);
    const chunked = await first.uploadSave(TITLE, bytesSource(data), options);
    const opened = sent.filter((s) => s.method === "POST").at(-1)?.body;
    assert.deepEqual(JSON.parse(new TextDecoder().decode(opened as Uint8Array)).parents, block.parents);
    const empty = await first.uploadSave(TITLE, bytesSource(zip("e")), { parents: [] });
    const absent = await first.uploadSave(TITLE, bytesSource(zip("f")));

    const all = await listed();
    for (const s of [silent, absent]) assert.equal("parents" in (all.get(s.save_id) as Save), false);
    for (const s of [root, empty]) assert.deepEqual(all.get(s.save_id)?.parents, []);
    assert.deepEqual(all.get(next.save_id)?.parents, [root.save_id, "gone"]);
    for (const s of [one, chunked]) {
      const entry = all.get(s.save_id) as Save;
      assert.equal(entry.sealed, sealed);
      assert.deepEqual(await e2e.readBlock(key, entry), { schema: 1, ...block });
    }
    for (const s of [...all.values(), root, chunked]) assert.equal("device_id" in s, false);
  });

  test("an encrypted upload seals the block with the sha256 it sends and the parents", async (t) => {
    const { first, listed } = await serve(t);
    const key = SaveKey.generate();
    const backup = await e2e.EncryptedBackup.create(key, bytesSource(zip("sealed")));
    const block = { person: e2e.newPersonId(), name: "Lea" };
    const sent = await first.uploadEncryptedSave(TITLE, backup, { parents: [], block });
    const entry = (await listed()).get(sent.save_id) as Save;
    assert.deepEqual(await e2e.readBlock(key, entry), { schema: 1, sha256: entry.sha256, parents: [], ...block });
    await assert.rejects(first.uploadEncryptedSave(TITLE, backup, { block, sealed: entry.sealed ?? "" }), RangeError);
    backup.wipe();
  });

  test("another form is refused before anything is sent", async (t) => {
    const { first } = await serve(t);
    for (const options of [{ parents: ["a,b"] }, { parents: ["none"] }, { sealed: "a b" }]) {
      assert.throws(() => first.save(TITLE, zip("x"), options), RangeError);
      await assert.rejects(first.uploadSave(TITLE, bytesSource(zip("x")), options), RangeError);
    }
  });
});

describe("the server keeps lineage (SPEC.md § 9.6)", () => {
  test("400, and nothing kept, to parents or sealed of another form", async (t) => {
    const { served, first, listed } = await serve(t);
    const data = zip("x");
    const post = async (headers: Record<string, string>): Promise<number> =>
      (
        await fetch(`${served.url}api/lantern/v1/saves/${TITLE}`, {
          method: "POST",
          headers: {
            Authorization: "Bearer et_test-first-0123456789abcdef0123456789abcde",
            "Lantern-Platform": "switch",
            "Content-Type": "application/zip",
            "Content-Digest": `sha-256=:${createHash("sha256").update(data).digest("base64")}:`,
            ...headers,
          },
          body: data as BodyInit,
        })
      ).status;
    const nine = Array.from({ length: 9 }, (_, i) => `s${i}`).join(",");
    for (const parents of [nine, "s1,s1", "s1,,s2", "s 1", ""])
      assert.equal(await post({ "Lantern-Save-Parents": parents }), 400, parents);
    const clear = bytes.toBase64(new Uint8Array([...utf8("LTNSEAL1"), ...new Uint8Array(100)]));
    assert.equal(await post({ "Lantern-Save-Sealed": clear }), 400);
    await assert.rejects(first.uploadSave(TITLE, bytesSource(data), { sealed: clear }), BadRequest);

    const key = SaveKey.generate();
    const encrypted = await e2e.encryptBytes(key, data);
    const encryption = await key.encryption();
    const start = [...utf8("LTNSEAL1"), ...fromHex(encryption.key_id)];
    for (const [what, raw] of [
      ["103 bytes", [...start, ...new Uint8Array(87)]],
      ["another key id", [...utf8("LTNSEAL1"), ...new Uint8Array(96)]],
      ["above 1,536 characters", [...start, ...new Uint8Array(1140)]],
    ] as const) {
      const sealed = bytes.toBase64(new Uint8Array(raw));
      const sending =
        sealed.length > 1536
          ? fetch(`${served.url}api/lantern/v1/saves/${TITLE}/uploads`, {
              method: "POST",
              headers: {
                Authorization: "Bearer et_test-first-0123456789abcdef0123456789abcde",
                "Lantern-Platform": "switch",
                "Content-Type": "application/json",
              },
              body: JSON.stringify({ schema: 1, size: encrypted.length, sha256: sha(encrypted), encryption, sealed }),
            }).then((r) => assert.equal(r.status, 400, what))
          : assert.rejects(first.save(TITLE, encrypted, { encryption, sealed }), BadRequest, what);
      await sending;
    }
    assert.equal((await listed()).size, 0);
  });

  for (const store of ["memory", "folder"]) {
    test(`beyond the limit per title, the heads and each device's newest stay (${store})`, async (t) => {
      const saves = store === "memory" ? new MemorySaveStore() : await FileSaveStore.open(tmp(t));
      const { first, second, listed } = await serve(t, { saves, savesKept: 2 });
      const other = await second.save(TITLE, zip("other"));
      const base = await first.save(TITLE, zip("base"), { parents: [] });
      const fork = await first.uploadSave(TITLE, bytesSource(zip("fork")), { parents: [base.save_id] });
      const middle = await first.save(TITLE, zip("middle"), { parents: [base.save_id] });
      const tip = await first.save(TITLE, zip("tip"), { parents: [middle.save_id] });
      // The second console's only backup and the older head stay; what others name goes.
      assert.deepEqual(new Set((await listed()).keys()), new Set([other, fork, tip].map((s) => s.save_id)));
      await first.deleteSave(tip);
      assert.equal((await listed()).size, 2);
    });
  }

  test("a folder keeps lineage and the device across a restart, under `device_id`", async (t) => {
    const dir = tmp(t);
    const before = await serve(t, { saves: await FileSaveStore.open(dir) });
    const root = await before.first.save(TITLE, zip("root"), { parents: [] });
    const index = JSON.parse(readFileSync(join(dir, "index.json"), "utf8")) as { saves: Record<string, unknown>[] };
    assert.equal(typeof index.saves[0]?.["device_id"], "string");
    const again = await FileSaveStore.open(dir);
    assert.deepEqual(again.saves("lea")[0]?.parents, []);
    assert.equal(again.saves("lea")[0]?.save_id, root.save_id);
  });

  test("413 at the request, the opening and the last chunk, keeping nothing and dropping nothing", async (t) => {
    const store = new MemorySaveStore();
    const { first, listed } = await serve(t, { saves: store, saveSize: 1000, savesTotalSize: 1500, savesKept: 2 });
    const one = await first.save(TITLE, zip("one", 500));
    const two = await first.save(TITLE, zip("two", 500));
    // What the limit per title drops is gone first: a third of the same size fits.
    const three = await first.save(TITLE, zip("three", 500));
    assert.deepEqual([...(await listed()).keys()].sort(), [two.save_id, three.save_id].sort());
    assert.ok(one.save_id);
    await assert.rejects(first.save(TITLE, zip("big", 800)), TooLarge);
    await assert.rejects(first.uploadSave(TITLE, bytesSource(zip("big", 800))), TooLarge);
    assert.equal(store.uploads("lea").length, 0);
    // Opened while there was room, refused at its last chunk once there is none.
    const data = zip("late", 500);
    await first.deleteSave(three);
    const append = store.append.bind(store);
    store.append = (id, chunk) => {
      const at = append(id, chunk);
      store.add("lea", { ...two, save_id: "s_meanwhile", title_id: "0500AB12CD020000", size: 900 }, new Uint8Array());
      return at;
    };
    await assert.rejects(first.uploadSave(TITLE, bytesSource(data)), TooLarge);
    assert.equal(store.uploads("lea").length, 0);
    assert.deepEqual([...(await listed()).keys()], [two.save_id]);
  });

  test("saves_total_size is never below save_size", async (t) => {
    const { first } = await serve(t, { saveSize: 5000, savesTotalSize: 10 });
    assert.equal((await first.handshake()).limits?.saves_total_size, 5000);
  });

  test("a browser may send both headers", async () => {
    const app = await makeLantern({ corsOrigins: ["https://app.example.org"] });
    const served = await listen(app);
    try {
      const r = await fetch(`${served.url}api/lantern/v1/saves/${TITLE}`, {
        method: "OPTIONS",
        headers: {
          Origin: "https://app.example.org",
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": "lantern-save-parents, lantern-save-sealed",
        },
      });
      assert.equal(r.headers.get("Access-Control-Allow-Headers"), "Lantern-Save-Parents, Lantern-Save-Sealed");
    } finally {
      await served.close();
    }
  });

  test("a store of one's own that keeps no lineage works as before, and none is offered", async (t) => {
    const inner = new MemorySaveStore();
    const given: object[] = [];
    const own: SaveStore = {
      saves: (user) => inner.saves(user),
      file: (user, id) => inner.file(user, id),
      add: (user, save, data) => {
        given.push(save);
        inner.add(user, save, data);
      },
      delete: (user, id) => inner.delete(user, id),
      open: (upload) => inner.open(upload),
      upload: (id) => inner.upload(id),
      uploads: (user) => inner.uploads(user),
      append: (id, chunk) => inner.append(id, chunk),
      finish: (id, save) => inner.finish(id, save),
      abandon: (id) => inner.abandon(id),
      forget: (user) => inner.forget(user),
    };
    const { first, listed } = await serve(t, { saves: own, savesKept: 2 });
    assert.equal((await first.handshake()).limits?.save_lineage, undefined);
    for (const label of ["a", "b", "c"]) await first.save(TITLE, zip(label), { parents: [] });
    assert.equal((await listed()).size, 2);
    for (const save of given) for (const k of ["parents", "sealed", "device_id"]) assert.equal(k in save, false, k);
  });
});

// The copy a backup is (L-9.6-11 to L-9.6-13).
test("the vectors' copies are read, and made byte for byte", async () => {
  const { entry, file_key, wrap_nonce } = V.sealed;
  const fixed = { fileKey: fromHex(file_key), wrapNonce: fromHex(wrap_nonce) };
  for (const c of V.copies) {
    const block = await e2e.readBlock(KEY, { ...entry, sealed: c.sealed });
    assert.ok(block, c.name);
    assert.equal(block.name, "Lea", c.name);
    assert.deepEqual([block.copy ?? null, block.copy_parents ?? null], [c.copy, c.copy_parents], c.name);
    if (block.copy !== undefined && block.copy_parents?.length)
      assert.equal(await e2e.sealBlock(KEY, entry.platform, entry.title_id, block, fixed), c.sealed, c.name);
  }
});

test("the oldest copy_parents go first, then the field", async () => {
  const ids = Array.from({ length: 10 }, (_, n) => n.toString(16).padStart(32, "0"));
  const sha256 = "0".repeat(64);
  const copy = "a".repeat(32);
  const where = { platform: "switch", title_id: "0100ABCD00010000", sha256, parents: ["s_03"] };
  const read = async (more: { copy_parents: string[]; name?: string }): Promise<string[] | undefined> => {
    const block = { sha256, parents: ["s_03"], copy, ...more };
    const sealed = await e2e.sealBlock(KEY, where.platform, where.title_id, block);
    const said = await e2e.readBlock(KEY, { ...where, sealed });
    assert.equal(said?.copy, copy);
    return said?.copy_parents;
  };
  assert.deepEqual(await read({ copy_parents: ids }), ids.slice(0, 8));
  assert.deepEqual(await read({ copy_parents: ids, name: "x".repeat(700) }), ids.slice(0, 4));
  assert.equal(await read({ copy_parents: ids, name: "x".repeat(840) }), undefined);
  assert.deepEqual(await read({ copy_parents: [] }), []);
  for (const bad of [{ copy: "A".repeat(32) }, { copy_parents: [...ids.slice(0, 8), "no"] }])
    await assert.rejects(e2e.sealBlock(KEY, where.platform, where.title_id, { sha256, ...bad }), RangeError);
});
