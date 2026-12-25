/**
 * The fast path of a verification refuses exactly what the full checks
 * refuse (SPEC.md § 8.4), a public key is checked and imported once, few
 * enough of them are kept, and a server sets how many signed requests it
 * remembers.
 */

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as ed25519 from "../../src/ed25519.ts";
import { bytes, DeviceKey, signatures as sig } from "../../src/index.ts";
import { Recent } from "../../src/recent.ts";
import { LanternApp, MemoryAccounts, MemoryLibrary } from "../../src/server/index.ts";

const { concat, fromHex, utf8 } = bytes;

const SMALL_ORDER = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
].map(fromHex);
/** p, p + 1 and 2^255 - 1 (a y that is not reduced), then x = 0 with its sign bit, for y = 1 and y = -1. */
const NOT_CANONICAL = [
  `ed${"ff".repeat(30)}7f`,
  `ee${"ff".repeat(30)}7f`,
  `${"ff".repeat(31)}7f`,
  "ff".repeat(32),
  `01${"00".repeat(30)}80`,
  `ec${"ff".repeat(31)}`,
].map(fromHex);
const L = fromHex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");

/** The bytes of a small y, little-endian. */
function small(y: number): Uint8Array {
  const raw = new Uint8Array(32);
  new DataView(raw.buffer).setUint32(0, y, true);
  return raw;
}

/** Runs `body` with WebCrypto's importKey counted. */
async function imports(body: (count: () => number) => Promise<void>): Promise<void> {
  const { subtle } = globalThis.crypto;
  const original = subtle.importKey;
  let n = 0;
  subtle.importKey = ((...args: Parameters<typeof original>) => {
    n++;
    return original.apply(subtle, args);
  }) as typeof original;
  try {
    await body(() => n);
  } finally {
    subtle.importKey = original;
  }
}

describe("verify, without decoding R", async () => {
  const pair = await ed25519.fromSeed(new Uint8Array(32).fill(9));
  const message = utf8("a request");
  const good = await ed25519.sign(pair.privateKey, message);
  const [goodR, goodS] = [good.slice(0, 32), good.slice(32)];
  const noPoint = Array.from({ length: 100 }, (_, i) => small(i + 2)).find((y) => !ed25519.isPublicKey(y));
  assert.ok(noPoint);

  test("nothing the full checks refuse verifies, whatever the key, R and S", async () => {
    const odd = [...SMALL_ORDER, ...NOT_CANONICAL, noPoint];
    const overL = L.slice();
    overL[0] = (overL[0] ?? 0) + 1;
    for (const key of [...odd, pair.publicKey])
      for (const r of [...odd, goodR])
        for (const s of [new Uint8Array(32), goodS, L, overL, new Uint8Array(32).fill(0xff)]) {
          const expected = key === pair.publicKey && r === goodR && s === goodS;
          const signature = concat([r, s]);
          assert.equal(await ed25519.verify(key, message, signature), expected);
          if (expected) assert.ok(ed25519.strictlyEncoded(key, signature));
        }
  });

  test("S + L, the same signature for a lax library, is refused", async () => {
    const s = goodS.slice();
    let carry = 0;
    for (let i = 0; i < 32; i++) {
      const sum = (s[i] ?? 0) + (L[i] ?? 0) + carry;
      s[i] = sum & 0xff;
      carry = sum >> 8;
    }
    assert.equal(carry, 0);
    assert.equal(await ed25519.verify(pair.publicKey, message, concat([goodR, s])), false);
  });

  test("a wrong length, a changed message and any changed byte are refused", async () => {
    assert.equal(await ed25519.verify(pair.publicKey, message, good.slice(1)), false);
    assert.equal(await ed25519.verify(pair.publicKey, message, concat([good, new Uint8Array(1)])), false);
    assert.equal(await ed25519.verify(pair.publicKey.slice(1), message, good), false);
    assert.equal(await ed25519.verify(pair.publicKey, utf8("another"), good), false);
    for (let i = 0; i < 64; i++) {
      const bad = good.slice();
      bad[i] = (bad[i] ?? 0) ^ 1;
      assert.equal(await ed25519.verify(pair.publicKey, message, bad), false, `byte ${i}`);
    }
  });
});

describe("the public keys kept", () => {
  test("a key is imported once, and its caller may write over its bytes", async () => {
    const pair = await ed25519.fromSeed(new Uint8Array(32).fill(10));
    const other = await ed25519.fromSeed(new Uint8Array(32).fill(11));
    const message = utf8("m");
    const signature = await ed25519.sign(pair.privateKey, message);
    await imports(async (count) => {
      const raw = pair.publicKey.slice();
      for (let i = 0; i < 3; i++) assert.ok(await ed25519.verify(raw, message, signature));
      assert.equal(count(), 1);
      raw.set(other.publicKey);
      assert.equal(await ed25519.verify(raw, message, signature), false);
      assert.equal(count(), 2);
    });
  });

  test("a key of small order is never imported", async () => {
    await imports(async (count) => {
      for (const key of SMALL_ORDER)
        assert.equal(await ed25519.verify(key, utf8("m"), new Uint8Array(64).fill(3, 0, 32)), false);
      assert.equal(count(), 0);
    });
  });

  test("past the limit, the one used longest ago goes", () => {
    const recent = new Recent<number>(2);
    recent.set("a", 1);
    recent.set("b", 2);
    assert.equal(recent.get("a"), 1);
    recent.set("c", 3);
    assert.deepEqual([recent.get("a"), recent.get("b"), recent.get("c"), recent.size], [1, undefined, 3, 2]);
  });
});

describe("nonceLimit", () => {
  const app = (nonceLimit?: number): LanternApp =>
    new LanternApp(new MemoryLibrary(), {
      uid: "2b9e4d71-0c3a-4f6e-8a15-7d2c9e0b1f43",
      name: "Nonces",
      accounts: new MemoryAccounts(),
      ...(nonceLimit !== undefined ? { nonceLimit } : {}),
    });

  test("is 200,000 unless told, a tenth of it for one key", () => {
    assert.deepEqual([app().nonces.limit, app().nonces.perKey], [200_000, 20_000]);
    assert.deepEqual([app(1000).nonces.limit, app(1000).nonces.perKey], [1000, 100]);
    assert.deepEqual([app(5).nonces.limit, app(5).nonces.perKey], [5, 1]);
    for (const bad of [0, -1, 1.5, Number.NaN]) assert.throws(() => app(bad), RangeError);
  });

  test("a key past its tenth is refused, never an older nonce forgotten", async () => {
    const { nonces } = app(20);
    const id = sig.keyid((await DeviceKey.fromSeed(new Uint8Array(32).fill(13))).publicKey);
    assert.ok(nonces.take(id, "1") && nonces.take(id, "2"));
    assert.throws(() => nonces.take(id, "3"), sig.NonceCacheFull);
    assert.equal(nonces.take(id, "1"), false);
    assert.ok(nonces.take("another", "1"));
  });
});
