/** A server with no library (SPEC.md § 6): it serves homebrew and keeps saves, and holds no game. */

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { type LanternApp, ServerRequest, type ServerResponse } from "../../src/server/index.ts";
import { buildLibrary, makeLantern } from "../demo.ts";

async function withoutGames(...also: string[]): Promise<LanternApp> {
  const library = await buildLibrary();
  for (const family of ["library", ...also]) (library.families as Set<string>).delete(family);
  return makeLantern({}, {}, library);
}

async function call(app: LanternApp, path: string, method = "GET"): Promise<ServerResponse> {
  const headers = { Host: "shelf.example.org", "Lantern-Platform": "switch" };
  return app.handle(new ServerRequest({ method, path, headers }));
}

interface Answer {
  account: { scopes: string[] };
  features: Record<string, number>;
  package: { file: string; sha256: string; size: number };
  size: number;
}

async function json(app: LanternApp, path: string): Promise<Answer> {
  const answer = await call(app, path);
  assert.equal(answer.status, 200, path);
  return JSON.parse(new TextDecoder().decode(answer.body as Uint8Array)) as Answer;
}

describe("a server with no library", () => {
  // L-6-1, L-6-2, L-6-3
  test("offers none of its parts", async () => {
    const app = await withoutGames();
    const hello = await json(app, "/.well-known/lantern");
    assert.ok(hello.account.scopes.includes("library"));
    const features = hello.features;
    assert.deepEqual([features.library, features.changes, features.sections, features.homebrew], [0, 0, 0, 1]);
    for (const path of ["apps", "changes", "sections"])
      assert.equal((await call(app, `/api/lantern/v1/${path}`)).status, 404, path);
  });

  // L-6-4
  test("still serves the files of homebrew, with their line and grants", async () => {
    const app = await withoutGames();
    const features = (await json(app, "/.well-known/lantern")).features;
    assert.deepEqual([features.queue, features.peers], [1, 1]);
    const entry = await json(app, "/api/lantern/v1/homebrew/org.example.starjar");
    const url = new URL(entry.package.file, "https://shelf.example.org").pathname;
    assert.equal((await call(app, url)).status, 200);
    assert.equal((await call(app, url, "HEAD")).status, 200);
    const grant = await json(app, `/api/lantern/v1/grants/sha256/${entry.package.sha256}`);
    assert.equal(grant.size, entry.package.size);
  });

  test("serves no file when no family names one", async () => {
    const app = await withoutGames("homebrew");
    assert.equal((await call(app, "/api/lantern/v1/files/f_nothing")).status, 404);
  });
});
