/**
 * The address of a client behind reverse proxies. The limits of pairing, of
 * event streams and of remembered signatures count by address: behind a proxy
 * the socket's address is the proxy's, so every client would share one
 * allowance. `X-Forwarded-For` is believed only from the proxies the operator
 * names, and only as far as they vouch for it (the rightmost address no
 * trusted proxy owns): a client's own header never chooses its address.
 */

import { BlockList, isIP } from "node:net";
import { isLocalAddress } from "./discovery.ts";

/** Who asks: an address, and whether it is known to be a proxy's, which many clients share. */
export interface Caller {
  remote: string;
  shared: boolean;
}

/** An address alone, without a port, brackets or a zone, an IPv4-mapped one as the IPv4 address; undefined for anything else. */
function parse(text: string): string | undefined {
  let address = text.trim().toLowerCase();
  if (address.startsWith("[") && address.includes("]")) address = address.slice(1, address.indexOf("]"));
  else if (address.split(":").length === 2) address = address.slice(0, address.indexOf(":"));
  address = address.split("%")[0] ?? "";
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(address)?.[1];
  if (mapped !== undefined) address = mapped;
  return isIP(address) === 0 ? undefined : address;
}

const family = (address: string): "ipv4" | "ipv6" => (isIP(address) === 4 ? "ipv4" : "ipv6");

/** The networks (`"10.0.0.0/8"`, `"192.0.2.7"`, `"::1"`) of the proxies in front of the server. */
export class TrustedProxies {
  // Made for the first network alone: a page or an edge runtime, which has no node:net, names none.
  #networks: BlockList | undefined;

  constructor(networks: Iterable<string> = []) {
    for (const network of networks) {
      const [address = "", bits, ...rest] = network.split("/");
      const kind = isIP(address);
      const most = kind === 4 ? 32 : 128;
      if (kind === 0 || rest.length > 0 || (bits !== undefined && (!/^\d{1,3}$/.test(bits) || Number(bits) > most)))
        throw new RangeError(
          `${JSON.stringify(network.slice(0, 80))} is not an address or a network, such as 10.0.0.0/8`,
        );
      this.#networks ??= new BlockList();
      this.#networks.addSubnet(address, bits === undefined ? most : Number(bits), family(address));
    }
  }

  #trusts(address: string): boolean {
    return this.#networks?.check(address, family(address)) ?? false;
  }

  /**
   * Who asks, for a connection from `remote`: `remote` itself, unless it is a trusted proxy; then the rightmost
   * address of `X-Forwarded-For` that is not a trusted proxy's, or the proxy's, shared, when there is none or one is
   * unreadable. With no proxy named, a local address that forwards for another is one all the same: its header is not
   * believed, but it is known to be shared. A client from outside cannot pass for one, its address not being local.
   */
  caller(remote: string, headers: Headers): Caller {
    const forwarded = headers.get("X-Forwarded-For");
    if (this.#networks === undefined)
      return { remote, shared: (forwarded !== null || headers.has("Forwarded")) && isLocalAddress(remote) };
    const peer = parse(remote);
    if (peer === undefined || !this.#trusts(peer)) return { remote, shared: false };
    for (const part of (forwarded ?? "").split(",").reverse()) {
      const address = parse(part);
      if (address === undefined) break; // a hop that is not an address: nothing past it can be believed
      if (!this.#trusts(address)) return { remote: address, shared: false };
    }
    return { remote, shared: true };
  }
}
