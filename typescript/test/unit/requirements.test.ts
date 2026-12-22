/** Requirements of the specification that no other test names: what every request says, what never leaves the
 * device, what an answer is read by, and the documents a server takes. */

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { toBase64, toHex } from "../../src/bytes.ts";
import * as e2e from "../../src/e2e.ts";
import { DeviceKey, FetchTransport, Gone, LanternClient, ProblemError } from "../../src/index.ts";
import { HttpProblem, readDocument, ServerRequest } from "../../src/server/index.ts";
import { AGENT, example } from "../helpers.ts";

const ROOT = "https://shelf.example.org/";

interface Sent {
  method: string;
  path: string;
  headers: Headers;
  body: Uint8Array;
}

/** A client of a server that `answer` plays (the handshake is the specification's example), and what it sent. */
function recorded(
  answer: (sent: Sent) => Response,
  options: ConstructorParameters<typeof LanternClient>[1] = {},
): { client: LanternClient; seen: Sent[] } {
  const seen: Sent[] = [];
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const sent = {
      method: request.method,
      path: new URL(request.url).pathname,
      headers: request.headers,
      body: new Uint8Array(await request.arrayBuffer()),
    };
    seen.push(sent);
    return sent.path === "/.well-known/lantern" ? json(200, example("handshake")) : answer(sent);
  };
  const client = new LanternClient(ROOT, { userAgent: AGENT, transport: new FetchTransport({ fetch }), ...options });
  return { client, seen };
}

const json = (status: number, doc: unknown): Response =>
  new Response(JSON.stringify(doc), { status, headers: { "Content-Type": "application/json" } });

/** That no request holds `secret`: its bytes, its hex or its base64, in an address, a header or a body. */
function neverSent(seen: readonly Sent[], secret: Uint8Array): void {
  for (const s of seen) {
    const all = Buffer.concat([Buffer.from(`${s.path}\n${JSON.stringify([...s.headers])}\n`), Buffer.from(s.body)]);
    for (const form of [Buffer.from(secret), toHex(secret), toBase64(secret).replace(/=+$/, "")])
      assert.ok(!all.includes(form), `${s.method} ${s.path}`);
  }
}

describe("what a client sends", () => {
  test("[L-2-5] [L-2-6] [L-2-7] its name, its language and its platform, with every request", async () => {
    const { client, seen } = recorded(() => json(200, example("apps")), {
      userAgent: "PaperLamp/1.2",
      acceptLanguage: "fr, en;q=0.5",
      platform: "switch",
    });
    await client.apps();
    assert.equal(seen.length, 2);
    for (const { headers } of seen) {
      assert.equal(headers.get("User-Agent"), "PaperLamp/1.2");
      assert.equal(headers.get("Accept-Language"), "fr, en;q=0.5");
      assert.equal(headers.get("Lantern-Platform"), "switch");
    }
  });

  test("[L-5.4-2] [L-5.4-4] a pairing gives the public key, and the private one goes nowhere", async () => {
    const seed = new Uint8Array(32).fill(7);
    const key = await DeviceKey.fromSeed(seed);
    const { client, seen } = recorded((s) =>
      json(200, example(s.method === "POST" ? "pairing-code" : "pairing-token")),
    );
    const pairing = await client.pair("Test console", ["library"], { key });
    assert.ok(await client.pollPairing(pairing));
    const [, asked, polled] = seen;
    assert.equal(JSON.parse(Buffer.from(asked?.body ?? []).toString()).key.public_key, key.publicKeyBase64);
    assert.ok(polled?.headers.get("Signature"));
    neverSent(seen, seed);
  });

  test("[L-9.4-2] of a save key, only its id leaves the device", async () => {
    const saveKey = e2e.SaveKey.generate();
    const { client, seen } = recorded(() => json(201, example("save")), { token: "et_example", platform: "switch" });
    const archive = new TextEncoder().encode("PK archive");
    // the answer is of another save: what matters here is what was sent
    await client
      .save("0100ABCD00010000", await e2e.encryptBytes(saveKey, archive), { encryption: await saveKey.encryption() })
      .catch(() => undefined);
    const upload = seen.at(-1);
    assert.equal(upload?.method, "POST");
    assert.ok(JSON.stringify([...(upload?.headers ?? [])]).includes(await saveKey.keyId()));
    neverSent(seen, saveKey.bytes());
    neverSent(seen, await saveKey.wrappingKey());
    neverSent(seen, new TextEncoder().encode(saveKey.phrase()));
    neverSent(seen, new TextEncoder().encode(saveKey.phrase().replaceAll("-", "")));
    neverSent(seen, archive);
  });
});

test("[L-12-4] a code this library does not know: the status alone says what it is", async () => {
  const problem = { schema: 1, type: "about:blank", title: "x", status: 410, code: "cursor_moved_to_the_moon" };
  const { client } = recorded(
    () =>
      new Response(JSON.stringify(problem), { status: 410, headers: { "Content-Type": "application/problem+json" } }),
  );
  await assert.rejects(client.apps(), (e: unknown) => {
    assert.ok(e instanceof Gone && e instanceof ProblemError);
    assert.equal(e.code, undefined);
    return true;
  });
});

test("[L-2.4-7] a server reads a document sent as JSON in UTF-8, and no other", () => {
  const read = (type: string | undefined) =>
    readDocument(
      new ServerRequest({
        method: "POST",
        path: "/",
        headers: type === undefined ? {} : { "Content-Type": type },
        body: new TextEncoder().encode('{"schema":1}'),
      }),
    );
  for (const type of ["application/json", "Application/JSON; charset=utf-8", 'application/json; Charset="UTF-8"'])
    assert.deepEqual(read(type), { schema: 1 });
  for (const type of [undefined, "", "text/plain", "application/jsonp", "application/json; charset=iso-8859-1"])
    assert.throws(
      () => read(type),
      (e: unknown) => e instanceof HttpProblem && e.status === 400 && e.code === "bad_request",
      `${type}`,
    );
});
