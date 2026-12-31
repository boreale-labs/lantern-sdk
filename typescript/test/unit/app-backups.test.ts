/**
 * An app's own backups (SPEC.md § 9.5): the vectors of lantern-app-e2e-1, the server called directly, its stores,
 * and the client over HTTP.
 */

import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import * as e2e from "../../src/e2e.ts";
import {
  type AppBackup,
  bytes,
  bytesSource,
  contentDigest,
  FetchTransport,
  type Handshake,
  LanternClient,
  LanternError,
  sha256Hex,
} from "../../src/index.ts";
import {
  appBackupLimits,
  FileAppBackupStore,
  HttpProblem,
  LanternApp,
  type LanternAppOptions,
  listen,
  MemoryAppBackupStore,
} from "../../src/server/index.ts";
import { buildLibrary, demoAccounts, UID } from "../demo.ts";
import { vectors } from "../helpers.ts";
import { type Answer, type Doc, Shelf, stub } from "../shelf.ts";

const { fromHex, toBase64, toHex, utf8 } = bytes;
const FROSTLINE = "org.example.frostline";
const LAMP = "org.example.lamp";
const KEY_ID = "0a1b2c3d4e5f6071";
const APPS = ["library", "account", "app_backups"];

interface Case {
  name: string;
  homebrew: string;
  save_key: string;
}
interface Sealed extends Case {
  file_key: string;
  wrap_nonce: string;
  content: string | { size: number };
  header: string;
  size: number;
  sha256: string;
  chunk_tags: string[];
  encrypted?: string;
}
const VECTORS = vectors<{
  magic: string;
  chunk: number;
  header: number;
  wrapping: (Case & { key_id: string; wrapping_key: string })[];
  backups: Sealed[];
  refused: (Case & { data: string })[];
  partial: {
    name: string;
    backup: string;
    size: number;
    ranges: Record<string, [number, number]>;
    opens: boolean;
    sha256?: Record<string, string>;
  }[];
}>("app-backups");

const keyOf = (c: Case): e2e.SaveKey => new e2e.SaveKey(fromHex(c.save_key));

/** What a server takes for an encrypted backup: it can check no more than its first bytes. */
function looksSealed(mark = 0, size = 200, keyId = KEY_ID): Uint8Array {
  const out = new Uint8Array(size).fill(mark);
  out.set(utf8("LTNAPP01"));
  out.set(fromHex(keyId), 8);
  return out;
}

const folders: string[] = [];
function folder(): string {
  const made = mkdtempSync(join(tmpdir(), "lantern-app-backups-"));
  folders.push(made);
  return made;
}
after(() => {
  for (const f of folders) rmSync(f, { recursive: true, force: true });
});

describe("lantern-app-e2e-1, by the vectors", () => {
  test("the constants", () => {
    assert.deepEqual([utf8(VECTORS.magic), VECTORS.chunk, VECTORS.header], [e2e.APP_MAGIC, e2e.CHUNK, e2e.HEADER]);
    assert.equal(e2e.APP_SCHEME, "lantern-app-e2e-1");
  });

  for (const c of VECTORS.wrapping)
    test(`the wrapping key of ${c.homebrew} under ${c.key_id}`, async () => {
      const key = keyOf(c);
      assert.equal(await key.keyId(), c.key_id);
      assert.equal(toHex(await key.appWrappingKey(c.homebrew)), c.wrapping_key);
      assert.notEqual(toHex(await key.wrappingKey()), c.wrapping_key);
    });

  for (const c of VECTORS.backups)
    test(`sealed: ${c.name}`, async () => {
      const { homebrew, content: given } = c;
      const content =
        typeof given === "string" ? fromHex(given) : Uint8Array.from({ length: given.size }, (_, i) => i % 251);
      const options = { homebrew, fileKey: fromHex(c.file_key), wrapNonce: fromHex(c.wrap_nonce) };
      const data = await e2e.encryptBytes(keyOf(c), content, options);
      assert.equal(toHex(data.subarray(0, e2e.HEADER)), c.header);
      assert.deepEqual([data.length, sha256Hex(data)], [c.size, c.sha256]);
      if (c.encrypted !== undefined) assert.equal(toHex(data), c.encrypted);
      const tags: string[] = [];
      for (let at = e2e.HEADER; at < data.length; at += e2e.CHUNK + e2e.TAG)
        tags.push(toHex(data.subarray(at, at + e2e.CHUNK + e2e.TAG).slice(-e2e.TAG)));
      assert.deepEqual(tags, c.chunk_tags);
      assert.equal(e2e.keyIdOf(data, true), await keyOf(c).keyId());
      assert.equal(e2e.keyIdOf(data), undefined);
      assert.deepEqual(await e2e.decryptBytes(keyOf(c), data, { homebrew }), content);
      const backup = await e2e.EncryptedBackup.create(keyOf(c), bytesSource(content), options);
      assert.deepEqual(await backup.read(0, backup.size), data);
      assert.equal(backup.encryption.scheme, e2e.APP_SCHEME);
    });

  for (const c of VECTORS.refused)
    test(`L-9.4-1: refused: ${c.name}`, async () => {
      const out: Uint8Array[] = [];
      await assert.rejects(async () => {
        for await (const part of e2e.decrypt(keyOf(c), fromHex(c.data), { homebrew: c.homebrew })) out.push(part);
      }, e2e.DecryptionError);
      assert.deepEqual(out, []);
    });

  test("L-9.4-3: a new file key and nonce for each; no save's, and no other app's", async () => {
    const key = e2e.SaveKey.generate();
    const seal = (homebrew: string) => e2e.encryptBytes(key, utf8("play history"), { homebrew });
    const [one, two] = [await seal(FROSTLINE), await seal(FROSTLINE)];
    assert.deepEqual(one.subarray(0, 16), two.subarray(0, 16));
    assert.notDeepEqual(one.subarray(16, 88), two.subarray(16, 88));
    await assert.rejects(e2e.decryptBytes(key, one), /not an encrypted backup of lantern-save-e2e-1/);
    await assert.rejects(e2e.decryptBytes(key, one, { homebrew: LAMP }), /another homebrew/);
    for (const bad of ["frostline", "org.example.Frost line", ""]) await assert.rejects(seal(bad), RangeError);
    const encryption = await key.encryption(true);
    assert.equal(e2e.encryptionHeader(encryption, true), `lantern-app-e2e-1; key_id=${await key.keyId()}`);
    assert.throws(() => e2e.encryptionHeader(encryption), RangeError); // never sent as a save's
  });
});

/** The bytes a vector's backup holds. */
const contentOf = ({ content }: Sealed): Uint8Array =>
  typeof content === "string" ? fromHex(content) : Uint8Array.from({ length: content.size }, (_, i) => i % 251);

/** Byte i is i % 251: `n` of them. */
const counted = (n: number): Uint8Array => Uint8Array.from({ length: n }, (_, i) => i % 251);

describe("a backup read in part, by the vectors", () => {
  for (const c of VECTORS.partial)
    test(`L-9.5-24: ${c.name}`, async () => {
      const b = VECTORS.backups.find((v) => v.name === c.backup) as Sealed;
      const { homebrew } = b;
      const fixed = { homebrew, fileKey: fromHex(b.file_key), wrapNonce: fromHex(b.wrap_nonce) };
      let data = await e2e.encryptBytes(keyOf(b), contentOf(b), fixed);
      if (c.name === "A chunk given for another") {
        const one = e2e.appChunkRange(data.length, 0)[1] + 1;
        const moved = new Uint8Array(one - e2e.HEADER);
        moved.set(data.subarray(one));
        data = bytes.concat([data.subarray(0, e2e.HEADER), moved, data.subarray(one)]);
      } else if (c.size > data.length) data = bytes.concat([data, new Uint8Array(c.size - data.length)]);
      const chunks = new Map(Object.entries(c.ranges).map(([i, [a, z]]) => [Number(i), data.subarray(a, z + 1)]));
      const open = async (): Promise<Record<string, string>> => {
        const last = chunks.get(e2e.appChunkCount(c.size) - 1);
        if (last === undefined) throw new e2e.DecryptionError("the last chunk was not read");
        const header = data.subarray(0, e2e.HEADER);
        const reader = await e2e.AppBackupChunks.open(keyOf(b), header, c.size, last, { homebrew });
        return Object.fromEntries([...chunks].map(([i, sealed]) => [String(i), sha256Hex(reader.chunk(i, sealed))]));
      };
      if (c.opens) assert.deepEqual(await open(), c.sha256);
      else await assert.rejects(open(), e2e.DecryptionError);
    });

  test("L-9.5-24: the sizes a backup may have, and nothing more once a chunk did not open", async () => {
    const record = e2e.CHUNK + e2e.TAG;
    for (const size of [0, 88, 103, 88 + record + 15, 104.5])
      assert.throws(() => e2e.appChunkCount(size), e2e.DecryptionError);
    assert.deepEqual([104, 88 + record, 88 + record + 16].map(e2e.appChunkCount), [1, 1, 2]);
    assert.deepEqual(e2e.appChunkRange(88 + record + 16, 1), [88 + record, 88 + record + 15]);
    assert.throws(() => e2e.appChunkRange(104, 1), RangeError);

    const key = e2e.SaveKey.generate();
    const data = await e2e.encryptBytes(key, counted(e2e.CHUNK + 5), { homebrew: FROSTLINE });
    const part = (i: number) => {
      const [a, z] = e2e.appChunkRange(data.length, i);
      return data.slice(a, z + 1);
    };
    const chunks = await e2e.AppBackupChunks.open(key, data, data.length, part(1), { homebrew: FROSTLINE });
    assert.deepEqual([chunks.count, chunks.contentSize, chunks.last.length], [2, e2e.CHUNK + 5, 5]);
    assert.equal(chunks.chunk(0, part(0)).length, e2e.CHUNK);
    assert.throws(() => chunks.chunk(0, part(0).subarray(1)), e2e.DecryptionError);
    assert.throws(() => chunks.chunk(0, part(0)), e2e.DecryptionError); // refused for good
    assert.equal(chunks.refused, true);
    await assert.rejects(
      e2e.AppBackupChunks.open(key, data, data.length, part(1), { homebrew: LAMP }),
      e2e.DecryptionError,
    );
    await assert.rejects(
      e2e.AppBackupChunks.open(key, data.subarray(0, 40), data.length, part(1), { homebrew: FROSTLINE }),
      e2e.DecryptionError,
    );
  });
});

/** Two accounts with the scope, `lea` (two consoles) and `noa`, and `sam`, who has saves but not this scope. */
class Apps {
  readonly shelf: Shelf;
  constructor(shelf: Shelf) {
    this.shelf = shelf;
  }

  static async open(options: Partial<LanternAppOptions> = {}): Promise<Apps> {
    const shelf = await Shelf.open(options);
    await shelf.accounts.createUser("sam", ["library", "saves", "admin"]);
    for (const user of ["lea", "noa"]) await shelf.accounts.updateUser(user, { scopes: APPS });
    for (const device of ["lea", "lea-2"]) await shelf.pair("lea", device, APPS);
    await shelf.pair("noa", "noa", APPS);
    await shelf.pair("sam", "sam", ["library", "saves", "admin"]);
    return new Apps(shelf);
  }

  get app(): LanternApp {
    return this.shelf.app;
  }

  call(who: string | undefined, method: string, path: string, headers: Record<string, string> = {}): Promise<Answer> {
    return this.shelf.call(who, method, `/app-backups${path}`, undefined, headers);
  }

  send(
    who: string,
    data: Uint8Array,
    o: { homebrew?: string; platform?: string; headers?: Record<string, string | undefined> } = {},
  ): Promise<Answer> {
    const headers: Record<string, string | undefined> = {
      "Content-Type": "application/octet-stream",
      "Content-Digest": contentDigest(data),
      "Lantern-Save-Encryption": `lantern-app-e2e-1; key_id=${KEY_ID}`,
      "Lantern-Platform": o.platform ?? "switch",
      ...o.headers,
    };
    const given = Object.entries(headers).filter((h): h is [string, string] => h[1] !== undefined);
    return this.shelf.call(who, "POST", `/app-backups/${o.homebrew ?? FROSTLINE}`, data, Object.fromEntries(given));
  }

  /** The id of a backup it must keep. */
  async kept(...args: Parameters<Apps["send"]>): Promise<string> {
    const r = await this.send(...args);
    assert.equal(r.status, 201);
    return r.json["backup_id"] as string;
  }

  async ids(who: string, query = ""): Promise<unknown[]> {
    const r = await this.call(who, "GET", query);
    assert.equal(r.status, 200);
    return r.items.map((i) => i["backup_id"]);
  }

  async hello(who?: string): Promise<{ features: Record<string, number>; limits: Doc }> {
    const r = await this.shelf.call(who, "GET", "/");
    return r.json as unknown as { features: Record<string, number>; limits: Doc };
  }
}

describe("the server", () => {
  test("L-9.5-1: off until its owner turns it on", async () => {
    const plain = new LanternApp(await buildLibrary(), {
      uid: UID,
      name: "S",
      accounts: await demoAccounts(),
      appBackups: true,
    });
    assert.equal(plain.appBackupsMode, "off");
    const apps = await Apps.open({ appBackupsMode: "off" });
    assert.equal((await apps.hello("lea")).features["app_backups"], 0);
    assert.ok(!("app_backup_size" in (await apps.hello("lea")).limits));
    assert.equal((await apps.send("lea", looksSealed())).status, 404);
    assert.equal((await apps.call("lea", "GET", "")).status, 404);

    apps.app.appBackupsMode = "open";
    assert.equal((await apps.hello("lea")).features["app_backups"], 1);
    const kept = await apps.kept("lea", looksSealed());

    apps.app.appBackupsMode = "off"; // what was kept is no longer given, and is not erased
    for (const path of ["", `/${FROSTLINE}/${kept}`]) assert.equal((await apps.call("lea", "GET", path)).status, 404);
    apps.app.appBackupsMode = "open";
    assert.deepEqual(await apps.ids("lea"), [kept]);
  });

  test("L-9.5-1: the scope saves does not give it", async () => {
    const apps = await Apps.open();
    for (const who of ["sam", undefined]) {
      const said = await apps.hello(who);
      assert.equal(said.features["app_backups"], 0);
      assert.deepEqual(
        Object.keys(said.limits).filter((k) => k.startsWith("app_backup")),
        [],
      );
    }
    assert.equal((await apps.call("sam", "GET", "")).status, 403);
    assert.equal((await apps.call(undefined, "GET", "")).status, 401);
  });

  test("L-9.5-7: the limits it gives", async () => {
    const apps = await Apps.open({ appBackupLimits: { size: 1 << 20, kept: 3 } });
    const { limits } = await apps.hello("lea");
    assert.deepEqual([limits["app_backup_size"], limits["app_backups_kept"]], [1 << 20, 3]);
    assert.ok(!("app_backups_new" in limits));
    assert.ok((await Apps.open({ appBackupLimits: { size: 64 << 20 } })).app.bodyLimit >= 64 << 20);
    await apps.kept("lea", looksSealed(0, 1 << 20));
    const r = await apps.send("lea", looksSealed(0, (1 << 20) + 1));
    assert.deepEqual([r.status, r.code], [413, "too_large"]);
    for (const bad of [{ size: 1000 }, { size: 65 << 20 }, { kept: 0 }, { kept: 1.5 }, { total: 1 << 20 }])
      assert.throws(() => appBackupLimits(bad), /app backup limits/);
  });

  test("L-9.5-8: an entry says no more than the specification, and the bytes come back as sent", async () => {
    const apps = await Apps.open();
    const data = looksSealed(1);
    const r = await apps.send("lea", data);
    assert.equal(r.status, 201);
    const { created, backup_id, ...rest } = r.json;
    assert.match(created as string, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
    assert.deepEqual(rest, {
      schema: 1,
      platform: "switch",
      homebrew: FROSTLINE,
      size: data.length,
      sha256: sha256Hex(data),
      device: "lea",
      device_id: apps.shelf.ids.get("lea"),
      encryption: { scheme: "lantern-app-e2e-1", key_id: KEY_ID },
    });
    const got = await apps.app.handle(
      apps.shelf.request("lea", "GET", `/app-backups/${FROSTLINE}/${backup_id as string}`),
    );
    assert.deepEqual([got.status, got.headers.get("Content-Type")], [200, "application/octet-stream"]);
    assert.deepEqual(got.body, data);
  });

  test("L-9.5-5, L-9.5-6: what is not encrypted is refused, not kept, and not said back", async () => {
    const apps = await Apps.open();
    const good = looksSealed();
    const encrypted = (value: string | undefined) => ({ headers: { "Lantern-Save-Encryption": value } });
    const save = looksSealed();
    save.set(utf8("LTNE2E01"));
    const bad: [Uint8Array, Parameters<Apps["send"]>[2]?][] = [
      [utf8('{"history": "Mira played Frostline for nine hours"}'.repeat(4))],
      [good, encrypted(undefined)],
      [good, encrypted(`lantern-save-e2e-1; key_id=${KEY_ID}`)],
      [good, encrypted("lantern-app-e2e-1")],
      [good, encrypted("lantern-app-e2e-1; key_id=nine hours")],
      [good, encrypted("lantern-app-e2e-1; key_id=ffffffffffffffff")],
      [save],
      [good.subarray(0, 103)],
      [new Uint8Array()],
      [good, { headers: { "Content-Digest": undefined } }],
      [good, { headers: { "Content-Digest": "md5=:AAAA:" } }],
      [good, { homebrew: "frostline" }],
      [good, { platform: "" }],
    ];
    for (const [data, options] of bad) {
      const r = await apps.send("lea", data, options);
      assert.equal(r.status, 400, JSON.stringify(r.json));
      assert.ok(!JSON.stringify(r.json).includes("nine hours"));
    }
    const wrong = await apps.send("lea", good, { headers: { "Content-Digest": contentDigest(utf8("other")) } });
    assert.deepEqual([wrong.status, wrong.code], [422, "digest_mismatch"]);
    assert.deepEqual(await apps.ids("lea"), []);
    await apps.kept("lea", good.subarray(0, 104));
  });

  test("L-9.5-9: the same bytes again are the same backup, for that homebrew and device", async () => {
    const apps = await Apps.open();
    const first = await apps.send("lea", looksSealed());
    const again = await apps.send("lea", looksSealed());
    assert.deepEqual([first.status, again.status], [201, 200]);
    assert.deepEqual(again.json, first.json);
    await apps.kept("lea", looksSealed(), { homebrew: LAMP });
    await apps.kept("lea-2", looksSealed());
    await apps.kept("noa", looksSealed());
    assert.equal((await apps.ids("lea")).length, 3);
    const path = `/${FROSTLINE}/${first.json["backup_id"] as string}`;
    assert.equal((await apps.call("lea", "DELETE", path)).status, 204);
    await apps.kept("lea", looksSealed());
  });

  test("L-9.5-9: two sendings at once keep one", async () => {
    const apps = await Apps.open({ appBackups: await FileAppBackupStore.open(folder()) });
    const both = await Promise.all([apps.send("lea", looksSealed()), apps.send("lea", looksSealed())]);
    assert.deepEqual(both.map((r) => r.status).sort(), [200, 201]);
    assert.equal((await apps.ids("lea")).length, 1);
  });

  test("L-9.5-10: the oldest of one homebrew, platform and device goes", async () => {
    const apps = await Apps.open({ appBackupLimits: { kept: 2 } });
    const other = [
      await apps.kept("lea", looksSealed(9), { homebrew: LAMP }),
      await apps.kept("lea-2", looksSealed(9)),
      await apps.kept("lea", looksSealed(9), { platform: "android" }),
    ];
    const mine: string[] = [];
    for (let n = 0; n < 4; n++) mine.push(await apps.kept("lea", looksSealed(n)));
    assert.deepEqual(await apps.ids("lea"), [mine[3], mine[2], ...other.reverse()]);
    assert.equal((await apps.call("lea", "GET", `/${FROSTLINE}/${mine[0]}`)).status, 404);
  });

  test("L-9.5-10: an account that is full loses nothing", async () => {
    const apps = await Apps.open({ appBackupLimits: { size: 1 << 20, kept: 2, total: (1 << 20) + 500 } });
    const small = await apps.kept("lea", looksSealed(1), { homebrew: LAMP });
    const big = await apps.kept("lea", looksSealed(2, 1 << 20));
    const r = await apps.send("lea", looksSealed(3, 1000));
    assert.deepEqual([r.status, r.code], [413, "too_large"]);
    assert.deepEqual(await apps.ids("lea"), [big, small]);
    await apps.kept("noa", looksSealed(3, 1000)); // another account's room is its own
    await apps.kept("lea", looksSealed(4, 200));
  });

  test("L-9.5-22: closed to new ones, what is there is still listed, given and erased", async () => {
    const apps = await Apps.open();
    const kept = [await apps.kept("lea", looksSealed(0)), await apps.kept("lea", looksSealed(1))];
    apps.app.appBackupsMode = "closed";
    const said = await apps.hello("lea");
    assert.deepEqual([said.features["app_backups"], said.limits["app_backups_new"]], [1, false]);
    for (const data of [looksSealed(7), looksSealed(0), utf8("clear")]) {
      const r = await apps.send("lea", data);
      assert.deepEqual([r.status, r.code], [403, "forbidden"]);
    }
    assert.deepEqual(await apps.ids("lea"), [...kept].reverse());
    assert.equal((await apps.call("lea", "GET", `/${FROSTLINE}/${kept[0]}`)).status, 200);
    assert.equal((await apps.call("lea", "DELETE", `/${FROSTLINE}/${kept[0]}`)).status, 204);
    assert.equal((await apps.call("lea", "DELETE", `/${FROSTLINE}`)).status, 204);
    assert.deepEqual(await apps.ids("lea"), []);
  });

  test("L-9.5-4, L-9.5-11: no one else's is listed, given or erased, by an administrator neither", async () => {
    const apps = await Apps.open();
    const mine = await apps.kept("lea", looksSealed());
    const path = `/${FROSTLINE}/${mine}`;
    assert.deepEqual(await apps.ids("noa"), []);
    for (const method of ["GET", "HEAD", "DELETE"])
      assert.equal((await apps.call("noa", method, path)).status, 404, method);
    assert.equal((await apps.call("noa", "DELETE", `/${FROSTLINE}`)).status, 204);
    assert.equal((await apps.call("sam", "GET", path)).status, 403);
    assert.deepEqual(await apps.ids("lea-2"), [mine]); // the account's own other console sees it
    assert.equal((await apps.call("lea", "GET", `/${LAMP}/${mine}`)).status, 404);
    assert.equal((await apps.call("lea", "GET", path, { "Lantern-Platform": "android" })).status, 404);
    assert.equal((await apps.call("lea-2", "DELETE", path)).status, 204);
    for (const method of ["GET", "DELETE"]) assert.equal((await apps.call("lea", method, path)).status, 404);
  });

  test("L-9.5-4, L-9.5-11: the listing, and erasing a homebrew's", async () => {
    const apps = await Apps.open();
    const ids: string[] = [];
    for (let n = 0; n < 5; n++)
      ids.push(await apps.kept("lea", looksSealed(n), { homebrew: n % 2 ? LAMP : FROSTLINE }));
    const android = await apps.kept("lea", looksSealed(9), { platform: "android" });
    assert.deepEqual(await apps.ids("lea"), [android, ...[...ids].reverse()]);
    assert.deepEqual(await apps.ids("lea", `?homebrew=${LAMP}`), [ids[3], ids[1]]);
    assert.deepEqual(await apps.ids("lea", "?platform=android"), [android]);
    assert.equal((await apps.call("lea", "GET", "?homebrew=lamp")).status, 400);
    const page = await apps.call("lea", "GET", "?page_size=4");
    assert.deepEqual([page.json["total"], page.items.length], [6, 4]);
    const next = page.json["next"] as string;
    assert.deepEqual(await apps.ids("lea", `?page_size=4&cursor=${next}`), [ids[1], ids[0]]);
    assert.equal((await apps.call("lea", "GET", `?homebrew=${LAMP}&cursor=${next}`)).status, 400);
    const erased = await apps.call("lea", "DELETE", `/${FROSTLINE}`, { "Lantern-Platform": "switch" });
    assert.equal(erased.status, 204);
    assert.deepEqual(await apps.ids("lea"), [android, ids[3], ids[1]]);
    for (let n = 0; n < 2; n++) assert.equal((await apps.call("lea", "DELETE", `/${FROSTLINE}`)).status, 204); // then none left
    assert.deepEqual(await apps.ids("lea"), [ids[3], ids[1]]);
  });

  for (const mode of ["open", "closed", "off"] as const)
    test(`L-5.7-6: an account deleted takes them along, ${mode}`, async () => {
      const store = new MemoryAppBackupStore();
      const apps = await Apps.open({ appBackups: store });
      await apps.kept("lea", looksSealed());
      await apps.kept("noa", looksSealed());
      apps.app.appBackupsMode = mode;
      assert.equal((await apps.shelf.call("sam", "DELETE", "/admin/users/lea?confirm=lea")).status, 204);
      assert.deepEqual([store.backups("lea").length, store.backups("noa").length], [0, 1]);
    });

  test("the account counts them", async () => {
    const apps = await Apps.open();
    await apps.kept("lea", looksSealed());
    const totals = async () => (await apps.shelf.call("lea", "GET", "/account")).json["totals"] as Doc;
    assert.equal((await totals())["app_backups"], 1);
    apps.app.appBackupsMode = "off";
    assert.ok(!("app_backups" in (await totals())));
  });

  test("the options of the server", async () => {
    const library = await buildLibrary();
    const base = { uid: UID, name: "S" };
    assert.throws(() => new LanternApp(library, { ...base, appBackups: true }), /give accounts too/);
    const accounts = await demoAccounts();
    assert.throws(() => new LanternApp(library, { ...base, accounts, appBackupsMode: "open" }), /needs appBackups/);
    const app = new LanternApp(library, { ...base, accounts, appBackups: true });
    assert.throws(() => {
      app.appBackupsMode = "on" as "open";
    }, /off, open or closed/);
  });
});

describe("the store in a folder", () => {
  test("it survives a restart, and keeps what it does not know", async () => {
    const at = folder();
    const apps = await Apps.open({ appBackups: await FileAppBackupStore.open(at) });
    const first = await apps.kept("lea", looksSealed(1));
    const index = join(at, "index.json");
    const read = () => JSON.parse(readFileSync(index, "utf8"));
    const doc = read();
    assert.equal(doc.schema, 1);
    assert.deepEqual(new Uint8Array(readFileSync(join(at, "data", first))), looksSealed(1));
    doc.later = { a: 1 };
    doc.backups[0].colour = "amber";
    doc.backups.push("not an entry");
    writeFileSync(index, JSON.stringify(doc));

    const store = await FileAppBackupStore.open(at);
    const [held] = store.backups("lea");
    assert.equal(held?.entry.backup_id, first);
    assert.ok(!("colour" in held.entry));
    await store.keep("lea", { ...held.entry, backup_id: "b_second" }, looksSealed(2));
    const now = read();
    assert.deepEqual([now.later, now.backups[0].colour, now.backups[1]], [{ a: 1 }, "amber", "not an entry"]);
    await store.drop("lea", new Set([first]));
    assert.deepEqual(readdirSync(join(at, "data")), ["b_second"]);
    await store.drop("lea", new Set(["b_second"]));
    await (await FileAppBackupStore.open(at)).keep("lea", held.entry, looksSealed(1));
    assert.equal(read().backups[1].seq, 3); // an order is never given again
  });

  test("an index of a newer schema is never written over", async () => {
    const at = folder();
    const newer = JSON.stringify({ schema: 2, backups: { in: "another form" } });
    writeFileSync(join(at, "index.json"), newer);
    const store = await FileAppBackupStore.open(at);
    assert.deepEqual(store.backups("lea"), []);
    assert.equal(await store.archive("lea", "b_1"), undefined);
    const apps = await Apps.open({ appBackups: store });
    const r = await apps.send("lea", looksSealed());
    assert.deepEqual([r.status, r.headers.get("Retry-After")], [503, "3600"]);
    await assert.rejects(store.forget("lea"), HttpProblem);
    assert.equal(readFileSync(join(at, "index.json"), "utf8"), newer);
    assert.deepEqual(readdirSync(at), ["index.json"]);
  });

  for (const text of ["{", "[]", '{"schema": "1"}', '{"schema": true}'])
    test(`an index that is none is said: ${text}`, async () => {
      const at = folder();
      writeFileSync(join(at, "index.json"), text);
      await assert.rejects(FileAppBackupStore.open(at), /index\.json/);
    });

  test("a backup whose bytes are gone gives 404", async () => {
    const at = folder();
    const apps = await Apps.open({ appBackups: await FileAppBackupStore.open(at) });
    const kept = await apps.kept("lea", looksSealed());
    unlinkSync(join(at, "data", kept));
    assert.equal((await apps.call("lea", "GET", `/${FROSTLINE}/${kept}`)).status, 404);
  });

  test("an id that is no file's name of this store never reaches the disk", async () => {
    const at = folder();
    const store = await FileAppBackupStore.open(at);
    const apps = await Apps.open({ appBackups: store });
    await apps.kept("lea", looksSealed());
    const [held] = store.backups("lea");
    assert.ok(held);
    await assert.rejects(store.keep("lea", { ...held.entry, backup_id: "../index.json" }, looksSealed()), RangeError);
    const doc = JSON.parse(readFileSync(join(at, "index.json"), "utf8"));
    doc.backups[0].backup_id = "../index.json";
    writeFileSync(join(at, "index.json"), JSON.stringify(doc));
    const again = await FileAppBackupStore.open(at);
    assert.deepEqual(again.backups("lea"), []);
    await again.forget("lea");
    assert.ok(readdirSync(at).includes("index.json"));
  });
});

/** A client of a server that says these limits, and that nothing should reach. */
function closedDoor(limits: Doc, app_backups = 1): LanternClient {
  const { client } = stub(
    (request) => {
      throw new Error(`${request.method} ${request.url} should not have left`);
    },
    { features: { library: 1, app_backups }, limits },
  );
  client.platform = "switch";
  return client;
}

describe("the client", () => {
  test("L-9.5-2, L-9.5-23: nothing leaves when it should not", async () => {
    const size = { app_backup_size: 1 << 20, app_backups_kept: 2 };
    const absent = closedDoor({}, 0);
    assert.equal(await absent.appBackupsOpen(), false);
    await assert.rejects(absent.sendAppBackup(FROSTLINE, looksSealed()), /does not offer/);
    const closed = closedDoor({ ...size, app_backups_new: false });
    assert.equal(await closed.offers("app_backups"), true);
    assert.equal(await closed.appBackupsOpen(), false);
    await assert.rejects(closed.sendAppBackup(FROSTLINE, looksSealed()), /takes no new backup/);
    const c = closedDoor(size);
    assert.equal(await c.appBackupsOpen(), true);
    const save = looksSealed();
    save.set(utf8("LTNE2E01"));
    for (const clear of [utf8("{}"), utf8("Mira's lists".repeat(20)), save, looksSealed(0, 103)])
      await assert.rejects(c.sendAppBackup(FROSTLINE, clear), e2e.DecryptionError);
    await assert.rejects(c.sendAppBackup(FROSTLINE, looksSealed(0, (1 << 20) + 1)), /1048576 bytes at most/);
    for (const bad of ["frostline", "../saves", ""]) {
      await assert.rejects(c.sendAppBackup(bad, looksSealed()), RangeError);
      await assert.rejects(c.deleteAppBackups(bad), RangeError);
      await assert.rejects(c.appBackups({ homebrew: bad }), RangeError);
    }
    c.platform = undefined;
    await assert.rejects(c.sendAppBackup(FROSTLINE, looksSealed()), /needs a platform/);
  });

  test("L-9.5-15: nothing is downloaded that this key cannot open for this homebrew", async () => {
    const key = e2e.SaveKey.generate();
    const c = closedDoor({});
    const entry: AppBackup = {
      platform: "switch",
      homebrew: FROSTLINE,
      backup_id: "b_1",
      created: "2026-12-22T10:00:00Z",
      size: 200,
      sha256: "0".repeat(64),
      device: "Lea's console",
      device_id: "d_1",
      encryption: { scheme: e2e.APP_SCHEME, key_id: await key.keyId() },
    };
    await assert.rejects(c.openAppBackup(LAMP, entry, key), /another homebrew/);
    await assert.rejects(c.openAppBackup(FROSTLINE, entry, e2e.SaveKey.generate()), /of the key/);
    const save = { ...entry, encryption: { ...entry.encryption, scheme: e2e.SCHEME } };
    await assert.rejects(c.openAppBackup(FROSTLINE, save, key), e2e.DecryptionError);
    await assert.rejects(c.openAppBackup(FROSTLINE, { ...entry, size: (64 << 20) + 1 }, key), e2e.DecryptionError);
  });

  test("L-9.4-2, L-9.5-3: against the server; neither the key, its phrase nor the content leaves", async () => {
    const key = e2e.SaveKey.generate();
    const content = utf8("Mira's fictional play history".repeat(9));
    const apps = await Apps.open();
    const served = await listen(apps.app);
    const sent: { method: string; headers: Headers; all: Buffer }[] = [];
    const fetch = (async (input: string, init: RequestInit) => {
      const request = new Request(input, init);
      const body = new Uint8Array(await request.clone().arrayBuffer());
      const head = `${request.url}\n${JSON.stringify([...request.headers])}\n`;
      sent.push({ method: request.method, headers: request.headers, all: Buffer.concat([Buffer.from(head), body]) });
      return globalThis.fetch(request);
    }) as typeof globalThis.fetch;
    try {
      const c = new LanternClient(served.url, {
        platform: "switch",
        token: apps.shelf.tokens.get("lea") as string,
        transport: new FetchTransport({ fetch }),
      });
      const hello: Handshake = await c.handshake();
      assert.equal(hello.features["app_backups"], 1);
      const sealed = await e2e.encryptBytes(key, content, { homebrew: FROSTLINE });
      const kept = await c.sendAppBackup(FROSTLINE, sealed);
      assert.deepEqual(await c.sendAppBackup(FROSTLINE, sealed), kept);
      assert.deepEqual(await c.openAppBackup(FROSTLINE, kept, key), content);

      const post = sent.find((r) => r.method === "POST");
      assert.equal(post?.headers.get("Lantern-Save-Encryption"), `lantern-app-e2e-1; key_id=${await key.keyId()}`);
      assert.equal(post?.headers.get("Content-Digest"), contentDigest(sealed));
      const raw = key.bytes();
      const secrets = [raw, toHex(raw), toBase64(raw).replace(/=+$/, ""), key.phrase(), key.qr(), "fictional play"];
      for (const r of sent) for (const secret of secrets) assert.ok(!r.all.includes(secret), r.method);

      const elsewhere = await c.sendAppBackup(FROSTLINE, sealed, { platform: "android" }); // this client is a switch
      assert.deepEqual(await c.openAppBackup(FROSTLINE, elsewhere, key), content);
      await c.deleteAppBackup(elsewhere);

      for (let n = 0; n < 3; n++)
        await c.sendAppBackup(LAMP, await e2e.encryptBytes(key, Uint8Array.of(n), { homebrew: LAMP }));
      assert.equal((await c.appBackups({ pageSize: 2 })).total, 4);
      const listed: string[] = [];
      for await (const b of c.iterAppBackups({ pageSize: 2 })) listed.push(b.homebrew);
      assert.deepEqual(listed, [LAMP, LAMP, LAMP, FROSTLINE]);
      assert.deepEqual((await c.appBackups({ homebrew: FROSTLINE })).items[0]?.backup_id, kept.backup_id);
      assert.equal((await c.account()).totals?.app_backups, 4);

      apps.app.appBackupsMode = "closed";
      await c.handshake();
      assert.equal(await c.appBackupsOpen(), false);
      await c.deleteAppBackup(kept);
      await c.deleteAppBackups(LAMP);
      await c.deleteAppBackups(LAMP);
      assert.deepEqual((await c.appBackups()).items, []);
    } finally {
      await served.close();
    }
  });
});

const TOLD = { "Lantern-App-Backup-Parts": "activity, settings", "Lantern-App-Version": "1.5.0" };

describe("what a backup holds", () => {
  for (const asked of [undefined, "optional", "proposed", "required"] as const)
    test(`L-9.5-32, L-9.5-33, L-9.5-35, L-9.5-37: asked ${asked ?? "nothing"}`, async () => {
      const apps = await Apps.open(asked !== undefined ? { appBackupParts: asked } : {});
      assert.equal((await apps.hello("lea")).limits["app_backup_parts"], asked);
      assert.equal((await apps.send("lea", looksSealed(1))).status, asked === "required" ? 403 : 201);
      const r = await apps.send("lea", looksSealed(2), { headers: TOLD });
      assert.equal(r.status, 201);
      assert.deepEqual(r.json["parts"], asked && ["activity", "settings"]);
      assert.equal(r.json["app_version"], asked && "1.5.0");
      const [listed] = (await apps.call("lea", "GET", "")).items;
      assert.deepEqual([listed?.["parts"], listed?.["app_version"]], [r.json["parts"], r.json["app_version"]]);
      // The same bytes again, without them or with others: the entry as it was (L-9.5-9).
      if (asked !== "required") assert.deepEqual((await apps.send("lea", looksSealed(2))).json, r.json);
      const bad: Record<string, string>[] = [
        { "Lantern-App-Version": "1.5.0" },
        { "Lantern-App-Backup-Parts": "activity" },
        { ...TOLD, "Lantern-App-Backup-Parts": "Activity" },
        { ...TOLD, "Lantern-App-Backup-Parts": "activity, activity" },
        { ...TOLD, "Lantern-App-Backup-Parts": Array.from({ length: 33 }, (_, n) => `p${n}`).join(",") },
        { ...TOLD, "Lantern-App-Version": "a".repeat(65) },
      ];
      for (const [n, headers] of bad.entries())
        assert.equal((await apps.send("lea", looksSealed(3 + n), { headers })).status, asked ? 400 : 201);
    });

  for (const inFolder of [false, true])
    test(`L-9.5-36: a server that asks no more erases what it was told, ${inFolder ? "file" : "memory"}`, async () => {
      const at = folder();
      const store = inFolder ? await FileAppBackupStore.open(at) : new MemoryAppBackupStore();
      const apps = await Apps.open({ appBackups: store, appBackupParts: "optional" });
      const id = await apps.kept("lea", looksSealed(1), { headers: TOLD });
      await apps.kept("noa", looksSealed(1), { headers: TOLD });
      await apps.app.setAppBackupParts(undefined);
      for (const user of ["lea", "noa"]) {
        const [held] = await store.backups(user);
        assert.deepEqual([held?.entry.parts, held?.entry.app_version], [undefined, undefined]);
      }
      assert.deepEqual(await apps.ids("lea"), [id]);
      assert.equal((await apps.call("lea", "GET", `/${FROSTLINE}/${id}`)).status, 200);
      await assert.rejects(apps.app.setAppBackupParts("always" as "optional"), RangeError);
      assert.equal(apps.app.appBackupParts, undefined);
    });

  test("L-9.5-36: a server that starts without asking erases too, keeping what it does not know", async () => {
    const at = folder();
    const asking = await Apps.open({ appBackups: await FileAppBackupStore.open(at), appBackupParts: "proposed" });
    await asking.kept("lea", looksSealed(1), { headers: TOLD });
    const index = join(at, "index.json");
    const doc = JSON.parse(readFileSync(index, "utf8"));
    doc.later = { a: 1 };
    doc.backups[0].colour = "amber";
    writeFileSync(index, JSON.stringify(doc));
    const apps = await Apps.open({ appBackups: await FileAppBackupStore.open(at) });
    await apps.ids("lea"); // in turn after the erasing
    const now = JSON.parse(readFileSync(index, "utf8"));
    assert.deepEqual([now.later, now.backups[0].colour], [{ a: 1 }, "amber"]);
    assert.ok(!("parts" in now.backups[0]) && !("app_version" in now.backups[0]));
  });

  test("L-9.5-36: an index of a newer schema is not written over to erase", async () => {
    const at = folder();
    const newer = JSON.stringify({ schema: 2, backups: [{ parts: ["activity"] }] });
    writeFileSync(join(at, "index.json"), newer);
    await (await FileAppBackupStore.open(at)).forgetParts();
    assert.equal(readFileSync(join(at, "index.json"), "utf8"), newer);
  });

  test("the option needs a store and one of the three values", async () => {
    const library = await buildLibrary();
    const base = { uid: UID, name: "S", accounts: await demoAccounts() };
    assert.throws(() => new LanternApp(library, { ...base, appBackupParts: "optional" }), /needs appBackups/);
    assert.throws(
      () => new LanternApp(library, { ...base, appBackups: true, appBackupParts: "always" as "optional" }),
      RangeError,
    );
  });

  test("L-9.5-26, L-9.5-28, L-9.5-31: they leave only when asked for, and agreed to", async () => {
    const limits = { app_backup_size: 1 << 20, app_backups_kept: 2 };
    const agreed = { parts: ["activity"], appVersion: "1.5.0" };
    const features = { library: 1, app_backups: 1 };
    for (const [asked, told] of [
      [undefined, false],
      ["a_new_value", false],
      ["optional", true],
      ["proposed", true],
      ["required", true],
    ] as const) {
      const { client, seen } = stub(() => new Response(null, { status: 500 }), {
        features,
        limits: { ...limits, ...(asked !== undefined ? { app_backup_parts: asked } : {}) },
      });
      client.platform = "switch";
      await assert.rejects(client.sendAppBackup(FROSTLINE, looksSealed(), agreed));
      assert.equal(seen[0]?.headers.get("Lantern-App-Backup-Parts"), told ? "activity" : null);
      assert.equal(seen[0]?.headers.get("Lantern-App-Version"), told ? "1.5.0" : null);
      assert.equal(await client.appBackupParts(), told ? asked : undefined);
    }
    const required = closedDoor({ ...limits, app_backup_parts: "required" });
    await assert.rejects(required.sendAppBackup(FROSTLINE, looksSealed()), /unless told/);
    for (const bad of [
      { parts: ["activity"] },
      { appVersion: "1" },
      { parts: [], appVersion: "1" },
      { parts: ["Name"], appVersion: "1" },
      { parts: ["a", "a"], appVersion: "1" },
      { parts: ["a"], appVersion: " 1" },
    ])
      await assert.rejects(required.sendAppBackup(FROSTLINE, looksSealed(), bad), RangeError);
  });

  test("L-9.5-29, L-9.5-33, L-9.5-34: after a 403 the handshake is read again", async () => {
    const apps = await Apps.open({ appBackupParts: "optional" });
    const served = await listen(apps.app);
    try {
      const c = new LanternClient(served.url, { platform: "switch", token: apps.shelf.tokens.get("lea") as string });
      assert.equal(await c.appBackupParts(), "optional");
      await apps.app.setAppBackupParts("required");
      const key = e2e.SaveKey.generate();
      const sealed = await e2e.encryptBytes(key, utf8("history"), { homebrew: FROSTLINE });
      await assert.rejects(c.sendAppBackup(FROSTLINE, sealed), { status: 403, code: "forbidden" });
      assert.equal(await c.appBackupParts(), "required");
      const kept = await c.sendAppBackup(FROSTLINE, sealed, { parts: ["activity"], appVersion: "1.5.0" });
      assert.deepEqual([kept.parts, kept.app_version], [["activity"], "1.5.0"]);
      assert.equal((await c.appBackups()).total, 1);
    } finally {
      await served.close();
    }
  });
});

describe("a part read by ranges", () => {
  test("L-9.5-24: only the chunks that hold the bytes asked for, once each", async () => {
    const key = e2e.SaveKey.generate();
    const content = counted(3 * e2e.CHUNK + 100);
    const apps = await Apps.open();
    const served = await listen(apps.app);
    const ranges: string[] = [];
    const fetch = (async (input: string, init: RequestInit) => {
      const request = new Request(input, init);
      const range = request.headers.get("Range");
      if (range !== null) ranges.push(range);
      return globalThis.fetch(request);
    }) as typeof globalThis.fetch;
    try {
      const token = apps.shelf.tokens.get("lea") as string;
      const transport = new FetchTransport({ fetch });
      const c = new LanternClient(served.url, { platform: "switch", token, transport });
      const kept = await c.sendAppBackup(FROSTLINE, await e2e.encryptBytes(key, content, { homebrew: FROSTLINE }));
      const reader = await c.appBackupReader(FROSTLINE, kept, key);
      assert.deepEqual([reader.size, ranges.length], [content.length, 2]);
      for (const [offset, length] of [
        [0, 10],
        [e2e.CHUNK - 5, 10],
        [content.length - 7, 50],
        [content.length, 4],
        [0, 0],
      ] as const)
        assert.deepEqual(await reader.read(offset, length), content.slice(offset, offset + length));
      assert.equal(ranges.length, 4); // chunk 0, then chunk 1: what was opened is not asked again
      assert.deepEqual(await reader.read(0, reader.size), content);
      assert.equal(ranges.length, 5);
      await assert.rejects(reader.read(-1, 1), RangeError);
      reader.wipe();
      await assert.rejects(reader.read(0, 1), /wiped/);

      ranges.length = 0;
      const fresh = await c.appBackupReader(FROSTLINE, kept, key);
      await fresh.read(0, content.length);
      assert.equal(ranges[2], `bytes=88-${88 + 3 * (e2e.CHUNK + e2e.TAG) - 1}`); // contiguous ones in one request

      const small = await c.sendAppBackup(LAMP, await e2e.encryptBytes(key, utf8("history"), { homebrew: LAMP }));
      ranges.length = 0;
      const one = await c.appBackupReader(LAMP, small, key); // the whole file is one range
      assert.deepEqual([ranges.length, await one.read(2, 3)], [1, utf8("sto")]);
      await assert.rejects(c.appBackupReader(FROSTLINE, kept, e2e.SaveKey.generate()), /of the key/);
      await assert.rejects(c.appBackupReader(LAMP, kept, key), /another homebrew/);
    } finally {
      await served.close();
    }
  });

  test("L-9.5-24: an answer that is not the range asked for, or bytes that do not open, give nothing", async () => {
    const key = e2e.SaveKey.generate();
    const data = await e2e.encryptBytes(key, counted(e2e.CHUNK + 100), { homebrew: FROSTLINE });
    const entry: AppBackup = {
      platform: "switch",
      homebrew: FROSTLINE,
      backup_id: "b_1",
      created: "2026-12-22T10:00:00Z",
      size: data.length,
      sha256: sha256Hex(data),
      device: "Lea's console",
      device_id: "d_1",
      encryption: { scheme: e2e.APP_SCHEME, key_id: await key.keyId() },
    };
    type Spoil = "none" | "whole" | "shifted" | "short" | "digest" | "changed";
    const reading = (spoil: () => Spoil) =>
      stub((request) => {
        const [, a, z] = /bytes=(\d+)-(\d+)/.exec(request.headers.get("Range") ?? "") as unknown as string[];
        const how = spoil();
        const body = data.slice(Number(a), Number(z) + 1);
        if (how === "changed") body[0] = (body[0] as number) ^ 1;
        const headers = new Headers({ "Content-Range": `bytes ${a}-${z}/${data.length}` });
        if (how === "shifted") headers.set("Content-Range", `bytes 0-${z}/${data.length}0`);
        if (how === "digest") headers.set("Repr-Digest", `sha-256=:${toBase64(new Uint8Array(32))}:`);
        if (how === "whole") return new Response(data.slice(), { status: 200 });
        return new Response(how === "short" ? body.subarray(1) : body, { status: 206, headers });
      }).client;
    for (const how of ["whole", "shifted", "short", "digest", "changed"] as const)
      await assert.rejects(reading(() => how).appBackupReader(FROSTLINE, entry, key), LanternError, how);

    let how: Spoil = "none";
    const reader = await reading(() => how).appBackupReader(FROSTLINE, entry, key);
    how = "changed";
    await assert.rejects(reader.read(0, 10), e2e.DecryptionError);
    how = "none";
    await assert.rejects(reader.read(e2e.CHUNK, 10), e2e.DecryptionError); // not even what was already open
  });
});
