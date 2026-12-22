/**
 * The console a package is made for (SPEC.md § 6.1, § 8.2) and the server's icon (§ 4.2), against the vectors of the
 * specification and the demo server.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import { ICON_LIMIT, iconProblem } from "../../src/icon.ts";
import {
  bytes,
  consoleCheck,
  consolesOf,
  FetchTransport,
  type Homebrew,
  homebrew as hb,
  LanternClient,
  type Package,
  pickForConsole,
  preferVariant,
  programConsole,
  StaticLibrary,
} from "../../src/index.ts";
import { FileStaticSource, libraryInput, writeStatic } from "../../src/node/index.ts";
import {
  LanternApp,
  MemoryLibrary,
  makePackage,
  packageConsoles,
  ServerAbout,
  ServerRequest,
  type ServerResponse,
  writeZip,
} from "../../src/server/index.ts";
import { buildLibrary, demoAbout, demoPng, makeLantern, UID } from "../demo.ts";
import { example, vectors } from "../helpers.ts";

type Case = Record<string, unknown> & { name: string };
const CONSOLES = vectors<{ programs: Case[]; cases: Case[]; picks: Case[] }>("consoles");
const ICONS = vectors<{ cases: Case[] }>("server-icon").cases;
const unpack = (text: string): Uint8Array => bytes.fromBase64(text) ?? assert.fail("not base64");
const SHA = "0".repeat(64);

function pack(more: Record<string, unknown> = {}): Package {
  return { file: "/f", format: "zip", sha256: SHA, size: 1, manifest_sha256: SHA, ...more } as Package;
}

describe("the console a package is for", () => {
  for (const c of CONSOLES.programs)
    test(`what a program states: ${c.name} (L-6.1-10)`, () => {
      assert.equal(programConsole(unpack(String(c["head"]))) ?? null, c["console"]);
    });

  for (const c of CONSOLES.cases)
    test(`before and after the download: ${c.name} (L-6.1-12, L-6.1-15)`, () => {
      const given = pack(c["package"] as Record<string, unknown>);
      const device = (c["device"] as string | null) ?? undefined;
      assert.equal(consoleCheck(given, device), c["before"]);
      assert.equal(consoleCheck(given, device, (c["file"] as string | null) ?? undefined), c["after"]);
    });

  for (const c of CONSOLES.picks)
    test(`the package picked: ${c.name} (L-8.2-13)`, () => {
      const given = c["entry"] as { package: object; console_packages?: object[] };
      const entry = {
        platform: "switch",
        id: "org.example.a",
        name: "A",
        version: "1",
        build: 1,
        ...given,
        package: pack({ ...given.package }),
        ...(given.console_packages !== undefined
          ? { console_packages: given.console_packages.map((p) => pack({ ...p })) }
          : {}),
      } as unknown as Homebrew;
      const device = (c["device"] as string | null) ?? undefined;
      const picked = pickForConsole(entry, device);
      assert.equal(picked.sha256, c["takes"]);
      assert.equal(consoleCheck(picked, device), c["says"]);
    });

  test("one not of its form is not known, and never the first console (L-6.1-12)", () => {
    assert.equal(consolesOf(pack()), undefined);
    assert.equal(consolesOf(pack({ consoles: ["Switch 2!"] })), undefined);
    assert.equal(consoleCheck(pack({ consoles: ["steam-box"] }), "switch1"), "other");
  });

  test("a variant of this console comes before one that says nothing, then the others", () => {
    const of = (consoles?: string[]) => ({
      format: "nsp",
      size: 1,
      version_code: 0,
      ...(consoles !== undefined ? { consoles } : {}),
    });
    const [two, unsaid, one] = [of(["switch2"]), of(), of(["switch1"])];
    assert.equal(preferVariant([two, unsaid, one] as never[], "switch1"), one);
    assert.equal(preferVariant([two, unsaid] as never[], "switch1"), unsaid);
  });
});

describe("what a server says of its packages' consoles", () => {
  const head = (console: string | null): Uint8Array => {
    const found = CONSOLES.programs.find((p) => p["console"] === console);
    assert.ok(found, `no program for ${console}`);
    return unpack(String(found["head"]));
  };

  test("what its programs state, and nothing else (L-6.1-10, L-8.2-10)", () => {
    const [one, two] = [head("switch1"), head("switch2")];
    assert.deepEqual(packageConsoles("switch", "nro", two), ["switch2"]);
    assert.equal(packageConsoles("linux", "nro", two), undefined);
    assert.equal(packageConsoles("switch", "nsp", two), undefined);
    const zip = (...programs: Uint8Array[]): Uint8Array =>
      writeZip([
        { name: "readme.txt", data: new Uint8Array(3) },
        ...programs.map((data, i) => ({ name: `switch/${i}.nro`, data })),
      ]);
    const options = { platform: "switch", homebrewId: "org.example.a" };
    assert.deepEqual(makePackage(zip(two, two), "zip", options)[0].consoles, ["switch2"]);
    for (const mixed of [zip(one, two), zip()]) assert.equal(makePackage(mixed, "zip", options)[0].consoles, undefined);
  });

  test("an app's: those of its platform alone, once each (L-6.1-11)", () => {
    const lib = new MemoryLibrary();
    const init = (platform: string, consoles: string[]) => ({
      data: new Uint8Array(4),
      platform,
      title_id: "0500ABCDEF120000",
      app_id: "0500ABCDEF120000",
      type: "base",
      version_code: 0,
      name: "A",
      format: "nsp",
      consoles,
    });
    assert.throws(() => lib.addAppFile(init("switch", ["switch3"])), /consoles/);
    assert.throws(() => lib.addAppFile(init("linux", ["switch2"])), /consoles/);
    assert.deepEqual(lib.addAppFile(init("switch", ["switch2", "switch2"])).consoles, ["switch2"]);
    assert.equal(lib.addAppFile(init("switch", [])).consoles, undefined);
  });

  test("the packages for other consoles are listed without their manifests, and checked", async () => {
    const lib = await buildLibrary();
    const entry = lib.homebrew().find((e) => e.platform === "switch" && e.package.manifest !== undefined);
    assert.ok(entry);
    const { signature: _signature, ...rest } = structuredClone(entry);
    const { signature: _own, ...own } = rest.package;
    const more = { ...rest, package: { ...own, consoles: ["switch1"] } } as Homebrew;
    more.console_packages = [{ ...own, consoles: ["switch2"] }];
    assert.equal(hb.packagesOf(more).length, 2);
    await lib.addHomebrew(more);
    const other = new LanternApp(lib, { uid: UID, name: "Shelf" });
    const page = json(await call(other, "GET", "/api/lantern/v1/homebrew"))["items"] as Homebrew[];
    const listed = page.find((e) => e.id === more.id && e.platform === "switch");
    assert.deepEqual(listed?.console_packages?.[0]?.consoles, ["switch2"]);
    assert.equal(listed?.console_packages?.[0]?.manifest, undefined);
    const same = { ...more, console_packages: [{ ...own, consoles: ["switch1"] }] };
    await assert.rejects(lib.addHomebrew(same as Homebrew), /console in two packages/);
  });
});

async function call(
  app: LanternApp,
  method: string,
  path: string,
  headers: Record<string, string> = {},
): Promise<ServerResponse> {
  return app.handle(ServerRequest.fromTarget(method, path, { headers: { Host: "shelf.example.org", ...headers } }));
}
function json(r: ServerResponse): Record<string, unknown> {
  assert.ok(r.body instanceof Uint8Array);
  return JSON.parse(new TextDecoder().decode(r.body)) as Record<string, unknown>;
}
type Hello = { about: { provider: string; text: string; icon: { url: string } }; language: string };

describe("what a server says of itself (SPEC.md § 4.2)", () => {
  for (const c of ICONS)
    test(`an icon is checked before it is decoded: ${c.name} (L-4.2-13, L-4.2-15)`, () => {
      const icon = { url: "/i", ...(c["icon"] as object) } as Parameters<typeof iconProblem>[0];
      assert.equal(iconProblem(icon, unpack(String(c["data"]))) ?? null, c["problem"]);
    });

  test("the same with and without a token, in the language asked for (L-4.2-11)", async () => {
    const app = await makeLantern();
    const plain = json(await call(app, "GET", "/.well-known/lantern")) as unknown as Hello;
    assert.equal(plain.about.provider, "Mira");
    assert.equal(plain.language, "en");
    assert.ok(plain.about.text.startsWith("A small shelf"));
    const french = json(
      await call(app, "GET", "/.well-known/lantern", { "Accept-Language": "fr-CA, en;q=0.5" }),
    ) as unknown as Hello;
    assert.equal(french.language, "fr");
    assert.ok(french.about.text.startsWith("Une petite"));
    const both = await makeLantern({ motd: { fr: "Bonsoir" }, language: "fr" });
    const said = json(await call(both, "GET", "/.well-known/lantern")) as unknown as Hello & { motd: string };
    assert.equal(said.motd, "Bonsoir");
    assert.equal(said.language, "fr");
    assert.ok(said.about.text.startsWith("Une petite")); // one language for both
  });

  test("the icon is served to whoever asks, whatever token it sends (L-4.2-14)", async () => {
    const app = await makeLantern({ public: false });
    const hello = json(await call(app, "GET", "/.well-known/lantern")) as unknown as Hello;
    const url = hello.about.icon.url;
    for (const headers of [{}, { Authorization: "Bearer et_unknown" }]) {
      const r = await call(app, "GET", url, headers);
      assert.equal(r.status, 200);
      assert.equal(r.headers.get("Content-Type"), "image/png");
      assert.equal(r.headers.get("Cache-Control"), "public, max-age=31536000, immutable");
      assert.ok(!(r.headers.get("Vary") ?? "").includes("Authorization"));
      const again = await call(app, "GET", url, { ...headers, "If-None-Match": `W/${r.headers.get("ETag")}` });
      assert.equal(again.status, 304);
      assert.ok(again.headers.get("Cache-Control")?.startsWith("public"));
    }
    assert.equal((await call(app, "GET", url.replace(".png", ".jpg"))).status, 404);
    assert.equal((await call(app, "POST", url)).status, 405);
  });

  test("an `about` no client would read is refused", () => {
    for (const bad of [
      { provider: "a\nb" },
      { provider: " " },
      { text: {} },
      { text: "x".repeat(5000) },
      { website: "http://shelf.example.org/" },
      { accountUrl: "javascript:alert(1)" },
      { icon: new TextEncoder().encode("<svg/>") },
      { icon: demoPng(32) },
    ])
      assert.throws(() => new ServerAbout(bad), RangeError, JSON.stringify(Object.keys(bad)));
  });
});

describe("a client reads the icon (L-4.2-13, L-4.2-15)", () => {
  const data = demoPng();
  const icon = {
    url: "/i.png",
    sha256: createHash("sha256").update(data).digest("hex"),
    type: "image/png",
    width: 96,
    size: data.length,
  };

  function client(about: object | undefined, body: Uint8Array): { client: LanternClient; seen: Request[] } {
    const seen: Request[] = [];
    const fetch = (async (input: string, init: RequestInit) => {
      const request = new Request(input, init);
      seen.push(request);
      if (!request.url.endsWith("/.well-known/lantern"))
        return new Response(body as BodyInit, { headers: { "Content-Type": "image/png" } });
      const { about: _about, ...hello } = example("handshake");
      return Response.json(about !== undefined ? { ...hello, about: { icon: about } } : hello);
    }) as typeof globalThis.fetch;
    const transport = new FetchTransport({ fetch });
    return { client: new LanternClient("https://lantern.example.org/", { transport, token: "et_secret" }), seen };
  }

  test("checked, asked without the token, and never an error", async () => {
    const good = client(icon, data);
    assert.deepEqual(await good.client.serverIcon(), data);
    assert.equal(good.seen.at(-1)?.headers.get("Authorization"), null);
    assert.equal(await client(icon, new Uint8Array([...data, 1])).client.serverIcon(), undefined);
    assert.equal(await client(icon, data.with(60, 7)).client.serverIcon(), undefined);
    assert.equal(await client(undefined, data).client.serverIcon(), undefined);
    for (const refused of [
      { ...icon, url: "https://elsewhere.example.org/i.png" },
      { ...icon, size: ICON_LIMIT + 1 },
    ]) {
      const { client: c, seen } = client(refused, data);
      assert.equal(await c.serverIcon(), undefined);
      assert.equal(seen.length, 1); // not even asked for
    }
  });
});

describe("a static library's (SPEC.md § 21)", () => {
  const folder = mkdtempSync(join(tmpdir(), "lantern-about-"));
  after(() => rmSync(folder, { recursive: true, force: true }));

  test("`about` without the page of the accounts, the icon among the files; gone when not given again", async () => {
    const lib = await buildLibrary();
    const input = await libraryInput(lib, { uid: UID, name: "Shelf", about: demoAbout(), language: "fr" });
    await writeStatic(input, folder, { language: "fr" });
    const statik = await StaticLibrary.open(new FileStaticSource(folder));
    const about = statik.hello.about;
    assert.equal(about?.provider, "Mira");
    assert.ok(about?.text?.startsWith("Une petite"));
    assert.equal(about?.account_url, undefined);
    assert.equal(statik.hello.features["account"], 0);
    assert.equal(statik.hello.features["messages"], 0);
    assert.deepEqual(await statik.serverIcon(), demoPng());
    writeFileSync(join(folder, about?.icon?.url ?? ""), new Uint8Array([0x89, 0x50]));
    assert.equal(await statik.serverIcon(), undefined);
    await writeStatic(await libraryInput(lib, { uid: UID, name: "Shelf" }), folder);
    assert.equal((await StaticLibrary.open(new FileStaticSource(folder))).hello.about, undefined);
  });
});
