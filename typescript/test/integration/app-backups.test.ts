/**
 * An app's own backups (SPEC.md § 9.5) with what TypeScript did not write: what one library sealed, the other opens;
 * the client against the specification's reference server, open and closed; the Python library's client against this
 * toolkit's server; and the folder of FileAppBackupStore, the same as the Python toolkit's.
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import * as e2e from "../../src/e2e.ts";
import { bytes, DeviceKey, sha256Hex } from "../../src/index.ts";
import { NodeLanternClient } from "../../src/node/index.ts";
import { FileAppBackupStore, listen } from "../../src/server/index.ts";
import { AGENT, PACKAGE, PYTHON, servePython } from "../helpers.ts";
import { Shelf } from "../shelf.ts";

const { fromHex, toHex, utf8 } = bytes;
const FIXTURE = join(PACKAGE, "test", "fixtures", "app_backups.py");
const FROSTLINE = "org.example.frostline";
const LAMP = "org.example.lamp";
const SCOPES = ["library", "account", "app_backups"];
const key = new e2e.SaveKey(Uint8Array.from({ length: 32 }, (_, i) => i));
const KEY = toHex(key.bytes());
/** Nothing, a line, and two chunks. */
const CONTENTS = [new Uint8Array(), utf8("Mira's fictional lists"), new Uint8Array(70_000).fill(7)];

const folder = mkdtempSync(join(tmpdir(), "lantern-app-backups-"));
after(() => rmSync(folder, { recursive: true, force: true }));

/** What the fixture prints, given `input` (hex). */
async function python(args: string[], input = ""): Promise<string> {
  const child = spawn(PYTHON, [FIXTURE, ...args], { stdio: ["pipe", "pipe", "inherit"] });
  let out = "";
  child.stdout.setEncoding("utf8").on("data", (text: string) => {
    out += text;
  });
  child.stdin.end(input);
  const code = await new Promise<number | null>((resolve) => child.once("close", resolve));
  assert.equal(code, 0, `${args[0]}: exit ${code}`);
  return out.trim();
}

describe("lantern-app-e2e-1, between TypeScript and Python", () => {
  for (const content of CONTENTS)
    test(`${content.length} bytes, both ways`, async () => {
      const here = await e2e.encryptBytes(key, content, { homebrew: FROSTLINE });
      assert.equal(await python(["open", KEY, FROSTLINE], toHex(here)), toHex(content));
      const there = fromHex(await python(["seal", KEY, FROSTLINE], toHex(content)));
      assert.deepEqual(await e2e.decryptBytes(key, there, { homebrew: FROSTLINE }), content);
      await assert.rejects(e2e.decryptBytes(key, there, { homebrew: LAMP }), e2e.DecryptionError);
    });
});

describe("the client against the reference server", () => {
  for (const mode of ["open", "closed"])
    test(mode, async () => {
      const server = await servePython<{ url: string; token: string; seed: string }>([FIXTURE, "serve", mode]);
      const c = new NodeLanternClient(server.info.url, {
        userAgent: AGENT,
        platform: "switch",
        token: server.info.token,
        key: await DeviceKey.fromBase64(server.info.seed),
      });
      try {
        assert.equal(await c.offers("app_backups"), true);
        assert.equal(await c.appBackupsOpen(), mode === "open");
        const sealed = await e2e.encryptBytes(key, CONTENTS[2] as Uint8Array, { homebrew: FROSTLINE });
        if (mode === "closed") {
          await assert.rejects(c.sendAppBackup(FROSTLINE, sealed), /takes no new backup/);
          assert.deepEqual((await c.appBackups()).items, []);
          return;
        }
        const kept = await c.sendAppBackup(FROSTLINE, sealed);
        assert.equal(kept.sha256, sha256Hex(sealed));
        assert.equal((await c.sendAppBackup(FROSTLINE, sealed)).backup_id, kept.backup_id);
        await c.sendAppBackup(LAMP, await e2e.encryptBytes(key, utf8("x"), { homebrew: LAMP }));
        const listed: string[] = [];
        for await (const b of c.iterAppBackups({ pageSize: 1 })) listed.push(b.homebrew);
        assert.deepEqual(listed, [LAMP, FROSTLINE]);
        assert.equal((await c.account()).totals?.app_backups, 2);
        assert.deepEqual(await c.openAppBackup(FROSTLINE, kept, key), CONTENTS[2]);
        await c.deleteAppBackup(kept);
        await c.deleteAppBackups(LAMP);
        await c.deleteAppBackups(LAMP);
        assert.deepEqual((await c.appBackups()).items, []);
      } finally {
        await c.close();
        await server.stop();
      }
    });
});

test("the Python library's client against this server", async () => {
  const shelf = await Shelf.open();
  await shelf.accounts.updateUser("lea", { scopes: SCOPES });
  await shelf.pair("lea", "lea", SCOPES);
  const token = shelf.tokens.get("lea") as string;
  const served = await listen(shelf.app);
  const c = new NodeLanternClient(served.url, { userAgent: AGENT, platform: "switch", token });
  try {
    const content = utf8("From TypeScript");
    await c.sendAppBackup(FROSTLINE, await e2e.encryptBytes(key, content, { homebrew: FROSTLINE }));
    const read = await python(["client", served.url, token, KEY, FROSTLINE], toHex(utf8("From Python")));
    assert.deepEqual(JSON.parse(read), [toHex(content)]);
    const [newest] = (await c.appBackups()).items;
    assert.ok(newest);
    assert.deepEqual(await c.openAppBackup(FROSTLINE, newest, key), utf8("From Python"));
  } finally {
    await c.close();
    await served.close();
  }
});

test("the folder of the store is the Python toolkit's", async () => {
  const sealed = await e2e.encryptBytes(key, utf8("history"), { homebrew: FROSTLINE });
  await python(["keep", folder, FROSTLINE], toHex(sealed));
  const store = await FileAppBackupStore.open(folder);
  const [held] = store.backups("lea");
  assert.ok(held);
  assert.deepEqual([held.seq, held.entry.backup_id, held.entry.device], [1, "b_python", "Lea's console"]);
  assert.equal((await store.archive("lea", "b_python"))?.sha256, sha256Hex(sealed));
  const second = await e2e.encryptBytes(key, utf8("lists"), { homebrew: LAMP });
  await store.keep(
    "lea",
    { ...held.entry, homebrew: LAMP, backup_id: "b_typescript", size: second.length, sha256: sha256Hex(second) },
    second,
  );
  assert.deepEqual(JSON.parse(await python(["held", folder])), [
    [1, FROSTLINE, toHex(sealed)],
    [2, LAMP, toHex(second)],
  ]);
});
