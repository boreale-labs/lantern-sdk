/**
 * SPEC.md § 2, L-2-12: the Node transport leaves its TLS library able to offer the hybrid post-quantum exchange.
 * It sets a version floor and no group (no `ecdhCurve`), so the ClientHello names `X25519MLKEM768` (0x11EC) whenever
 * the OpenSSL Node is built with has it: OpenSSL 3.5 and later, which Node 22.20, 24.5 and later bundle. Nothing is
 * asserted of an older one, whose lack is the platform's.
 */

import assert from "node:assert/strict";
import * as net from "node:net";
import { test } from "node:test";
import { NodeTransport } from "../../src/node/index.ts";

const X25519MLKEM768 = 0x11ec;
const SUPPORTED_GROUPS = 0x000a;

function openssl35(): boolean {
  const [major = 0, minor = 0] = (process.versions.openssl ?? "").split(".").map(Number);
  return major > 3 || (major === 3 && minor >= 5);
}

/** The supported_groups of a ClientHello record (RFC 8446 § 4.1.2, § 4.2.7). */
function groups(hello: Buffer): number[] {
  assert.equal(hello[0], 0x16, "a TLS handshake record");
  assert.equal(hello[5], 0x01, "a ClientHello");
  let at = 9 + 2 + 32; // record header, handshake header, legacy_version, random
  at += 1 + (hello[at] ?? 0); // session id
  at += 2 + hello.readUInt16BE(at); // cipher suites
  at += 1 + (hello[at] ?? 0); // compression methods
  const end = at + 2 + hello.readUInt16BE(at);
  at += 2;
  while (at < end) {
    const kind = hello.readUInt16BE(at);
    const size = hello.readUInt16BE(at + 2);
    if (kind === SUPPORTED_GROUPS) {
      const list: number[] = [];
      for (let i = at + 6; i < at + 4 + size; i += 2) list.push(hello.readUInt16BE(i));
      return list;
    }
    at += 4 + size;
  }
  return [];
}

test(
  "[L-2-12] the Node transport offers the hybrid post-quantum exchange",
  { skip: openssl35() ? false : `OpenSSL ${process.versions.openssl} has no ML-KEM: the platform's limit` },
  async () => {
    const server = net.createServer();
    const seen = new Promise<Buffer>((resolve) => {
      server.on("connection", (socket) => {
        socket.once("data", (data) => {
          resolve(data);
          socket.destroy();
        });
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as net.AddressInfo).port;
    const transport = new NodeTransport({ verify: false });
    try {
      await assert.rejects(
        transport.send({ method: "GET", url: `https://127.0.0.1:${port}/`, headers: new Headers() }, { timeout: 5 }),
      );
      const list = groups(await seen);
      assert.ok(list.includes(X25519MLKEM768), `supported_groups ${list.map((g) => g.toString(16))}`);
    } finally {
      transport.close();
      server.close();
    }
  },
);
