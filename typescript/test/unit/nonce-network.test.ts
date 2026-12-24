/**
 * What one network holds of the signatures a server remembers, and the
 * address a client has behind reverse proxies: a fleet behind a proxy is not
 * held to one network's share, and no client chooses its own address.
 */

import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { DeviceKey, signatures as sig } from "../../src/index.ts";
import {
  type AdapterOptions,
  fetchHandler,
  LanternApp,
  listen,
  MemoryAccounts,
  MemoryLibrary,
  TrustedProxies,
} from "../../src/server/index.ts";

const UID = "2b9e4d71-0c3a-4f6e-8a15-7d2c9e0b1f43";
const NO_HEADERS = new Headers();
const via = (value: string): Headers => new Headers({ "X-Forwarded-For": value });

describe("NonceCache, by network", () => {
  test("a network is refused past its share, whatever its keys, and the others get in", () => {
    let now = 0;
    const cache = new sig.NonceCache(10, 100, () => now, 10, 3);
    for (const k of ["a", "b", "c"]) assert.ok(cache.take(k, "1", "192.0.2.1"));
    assert.throws(() => cache.take("d", "1", "192.0.2.1"), sig.NonceCacheFull);
    assert.equal(cache.take("a", "1", "192.0.2.1"), false); // a replay is still told as one
    assert.equal(cache.take("a", "1", "192.0.2.2"), false); // from elsewhere too
    assert.ok(cache.take("d", "1", "192.0.2.2"));
    assert.ok(cache.take("e", "1")); // no network known: no such share
    now = 11;
    assert.ok(cache.take("d", "2", "192.0.2.1")); // the share frees with the nonces
    assert.equal(cache.size, 1);
  });
});

describe("TrustedProxies", () => {
  const caller = (networks: string[], remote: string, headers: Headers): [string, boolean] => {
    const c = new TrustedProxies(networks).caller(remote, headers);
    return [c.remote, c.shared];
  };

  test("the rightmost address no trusted proxy owns, from a trusted proxy alone", () => {
    const named = ["10.0.0.0/8", "2001:db8:ff::/48", "192.0.2.7"];
    assert.deepEqual(caller(named, "10.1.2.3", via("198.51.100.4")), ["198.51.100.4", false]);
    assert.deepEqual(caller(named, "::ffff:10.1.2.3", via("198.51.100.4")), ["198.51.100.4", false]);
    assert.deepEqual(caller(named, "2001:db8:ff::1", via("2001:db8:0:1::5")), ["2001:db8:0:1::5", false]);
    // What the client wrote itself is on the left, and is not read.
    assert.deepEqual(caller(named, "10.1.2.3", via("203.0.113.9, 198.51.100.4, 192.0.2.7")), ["198.51.100.4", false]);
    assert.deepEqual(caller(named, "10.1.2.3", via("198.51.100.4:4431")), ["198.51.100.4", false]);
    assert.deepEqual(caller(named, "10.1.2.3", via("[2001:db8:0:1::5]:443")), ["2001:db8:0:1::5", false]);
    // A client at home behind the proxy is one client, not a proxy.
    assert.deepEqual(caller(named, "10.1.2.3", via("192.168.1.20")), ["192.168.1.20", false]);
    // Not from a trusted proxy: the header is nothing.
    assert.deepEqual(caller(named, "198.51.100.9", via("203.0.113.1")), ["198.51.100.9", false]);
    assert.deepEqual(caller(named, "192.168.1.5", via("203.0.113.1")), ["192.168.1.5", false]);
  });

  test("a trusted proxy that does not say who asks is known to be shared", () => {
    for (const headers of [NO_HEADERS, via(""), via("unknown"), via("198.51.100.4, unknown"), via("10.0.0.9")])
      assert.deepEqual(caller(["10.0.0.0/8"], "10.1.2.3", headers), ["10.1.2.3", true]);
  });

  test("with no proxy named, only a local address that forwards is one, and its header is not believed", () => {
    assert.deepEqual(caller([], "172.17.0.1", via("198.51.100.4")), ["172.17.0.1", true]);
    assert.deepEqual(caller([], "::1", new Headers({ Forwarded: "for=198.51.100.4" })), ["::1", true]);
    assert.deepEqual(caller([], "192.168.1.5", NO_HEADERS), ["192.168.1.5", false]);
    assert.deepEqual(caller([], "198.51.100.9", via("203.0.113.1")), ["198.51.100.9", false]);
    assert.deepEqual(caller([], "", via("203.0.113.1")), ["", false]);
  });

  test("a network that is not one is refused", () => {
    for (const bad of ["", "proxy", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/8/8", "10.0.0/8", "::/129", "::1/x"])
      assert.throws(() => new TrustedProxies([bad]), RangeError, bad);
    assert.deepEqual(caller(["10.9.9.9/8"], "10.1.2.3", via("198.51.100.4")), ["198.51.100.4", false]); // host bits
  });
});

describe("a server's share for a network", () => {
  const DEVICES = 12;
  const keys: DeviceKey[] = [];
  before(async () => {
    for (let i = 0; i < DEVICES; i++) keys.push(await DeviceKey.fromSeed(new Uint8Array(32).fill(i + 1)));
  });

  /** 40 signatures remembered: 10 for one network, 4 for one device. */
  function makeApp(options: { nonceNetworkLimit?: number } = {}): LanternApp {
    const accounts = new MemoryAccounts([{ name: "lea", scopes: ["library"] }]);
    for (const [i, key] of keys.entries())
      accounts.addToken(token(i), "lea", `Console ${i}`, ["library"], { key: key.publicKey });
    return new LanternApp(new MemoryLibrary(), { uid: UID, name: "Fleet", accounts, nonceLimit: 40, ...options });
  }
  const token = (i: number): string => `et_${String(i).padStart(40, "0")}`;

  async function signed(i: number, url: string, extra: Record<string, string>): Promise<Request> {
    const headers = new Headers({ Authorization: `Bearer ${token(i)}`, ...extra });
    await sig.signRequest(keys[i] as DeviceKey, "GET", url, headers, undefined);
    return new Request(url, { headers });
  }

  /** The answers to one signed request of each device, as `address` gives where it comes from. */
  async function fleet(
    app: LanternApp,
    options: AdapterOptions,
    remote: (i: number) => string,
    header: (i: number) => Record<string, string> = () => ({}),
  ): Promise<number[]> {
    const out: number[] = [];
    for (let i = 0; i < DEVICES; i++) {
      const handler = fetchHandler(app, { ...options, remote: () => remote(i) });
      out.push((await handler(await signed(i, "http://shelf.example.org/.well-known/lantern", header(i)))).status);
    }
    return out;
  }
  const refused = (statuses: number[]): number => statuses.filter((s) => s === 429).length;
  const forwarded = (i: number): Record<string, string> => ({ "X-Forwarded-For": `198.51.100.${i + 1}` });

  test("is a quarter unless told, and refuses a value that is not one", () => {
    assert.equal(makeApp().nonces.perNetwork, 10);
    assert.equal(makeApp({ nonceNetworkLimit: 40 }).nonces.perNetwork, 40);
    for (const bad of [0, -1, 1.5, Number.NaN]) assert.throws(() => makeApp({ nonceNetworkLimit: bad }), RangeError);
  });

  test("holds one address, and one IPv6 /64, to it", async () => {
    assert.equal(refused(await fleet(makeApp(), {}, () => "198.51.100.1")), 2);
    assert.equal(refused(await fleet(makeApp(), {}, (i) => `2001:db8:0:1::${i + 1}`)), 2);
    assert.equal(refused(await fleet(makeApp(), {}, (i) => `2001:db8:0:${i + 1}::1`)), 0);
    assert.equal(refused(await fleet(makeApp({ nonceNetworkLimit: 40 }), {}, () => "198.51.100.1")), 0);
  });

  test("never holds a fleet behind a proxy, named or not", async () => {
    const proxy = (): string => "172.17.0.1";
    assert.equal(refused(await fleet(makeApp(), { trustedProxies: ["172.17.0.0/16"] }, proxy, forwarded)), 0);
    assert.equal(refused(await fleet(makeApp(), { trustedProxies: ["172.17.0.0/16"] }, proxy)), 0);
    assert.equal(refused(await fleet(makeApp(), {}, proxy, forwarded)), 0);
  });

  test("holds one client of a named proxy, and one that writes the header itself", async () => {
    const same = (i: number): Record<string, string> => ({ "X-Forwarded-For": `203.0.113.${i + 1}, 198.51.100.1` });
    assert.equal(refused(await fleet(makeApp(), { trustedProxies: ["172.17.0.1"] }, () => "172.17.0.1", same)), 2);
    assert.equal(refused(await fleet(makeApp(), {}, () => "198.51.100.1", forwarded)), 2);
  });

  describe("on node:http", () => {
    let served: Awaited<ReturnType<typeof listen>>;
    before(async () => {
      served = await listen(makeApp(), { trustedProxies: ["127.0.0.0/8"] });
    });
    after(() => served.close());

    test("the client's address is the one the proxy gives", async () => {
      const statuses: number[] = [];
      for (let i = 0; i < DEVICES; i++)
        statuses.push(
          (await fetch(await signed(i, `${served.url}.well-known/lantern`, { "X-Forwarded-For": "198.51.100.1" })))
            .status,
        );
      assert.equal(refused(statuses), 2);
      const other = await signed(11, `${served.url}.well-known/lantern`, { "X-Forwarded-For": "198.51.100.2" });
      assert.equal((await fetch(other)).status, 200);
    });
  });
});
