/**
 * The mirrors a server names in a grant's answer (SPEC.md § 19.7): what `peers.sources` gives, and what the toolkit
 * checks of it before a client sees it. The server goes on serving every file itself (L-19.7-3): `sources` is a hint.
 */

import { createHash } from "node:crypto";
import type { GrantSource } from "../generated/models.ts";
import { plainHttpToPeer } from "../peers.ts";
import { SOURCES_LIMIT, sourceUsable } from "../sources.ts";

/** Who asks for a grant, and for which file. */
export interface SourceQuery {
  sha256: string;
  size: number;
  /** The platform the caller named, undefined when it named none. */
  platform: string | undefined;
  /** The caller's network address, as the server sees it behind the proxies it trusts; "" when it is not known. */
  address: string;
  /** The caller's account and device, undefined for an anonymous one. */
  account: string | undefined;
  device: string | undefined;
}

/**
 * Names the mirrors that hold a file, in the order to try them. Name only one that was checked to hold these bytes
 * (L-19.7-2), and spread() them so that a thousand devices that ask at once do not all go to the first:
 *
 *     sources: async (q) => spread(await mirrorsThatHold(q.sha256), q)
 *
 * To force a mirror (an operator's choice, one site's own), give it alone, or first: a client follows the order,
 * unless another is twice as fast. A client that cannot use it reads the next one, then the server.
 */
export type SourceNamer = (query: SourceQuery) => readonly GrantSource[] | Promise<readonly GrantSource[]>;

/**
 * Mirrors that would do as well for this caller, the least busy first and those as busy in an order that differs from
 * one caller, and one file, to the next (L-19.7-19); a device that asks again goes back to its own.
 */
export function spread(sources: readonly GrantSource[], query: SourceQuery): GrantSource[] {
  const busy = (load: string | undefined): number => (load === "low" ? 0 : load === "high" ? 2 : 1);
  const mixed = (url: string): string =>
    createHash("sha256").update(`${query.address}\n${query.sha256}\n${url}`).digest("hex");
  return sources
    .map((source) => ({ source, busy: busy(source.load), mixed: mixed(source.url) }))
    .sort((a, b) => a.busy - b.busy || (a.mixed < b.mixed ? -1 : a.mixed > b.mixed ? 1 : 0))
    .map((ranked) => ranked.source);
}

/**
 * The `sources` of a grant's answer: those `namer` gives that a client may use (L-19.7-1), one at a private address for
 * a caller of a private network alone (L-19.7-4), 8 at most. `shared`: the caller's address is a proxy's, which says
 * nothing of who is behind it. When naming them fails, that is told to `onError`, and the grant goes without any.
 */
export async function namedSources(
  namer: SourceNamer,
  query: SourceQuery,
  shared: boolean,
  onError: (error: unknown) => void,
): Promise<GrantSource[]> {
  const out: GrantSource[] = [];
  try {
    const near = !shared && plainHttpToPeer(query.address.replace(/^::ffff:(?=\d+\.)/i, ""));
    for (const source of await namer(query)) {
      if (!sourceUsable(source)) {
        const url = JSON.stringify(String(source.url).slice(0, 200));
        onError(new RangeError(`a mirror whose address or spki is not one is not named: ${url}`));
        continue;
      }
      if (!near && plainHttpToPeer(new URL(source.url).hostname)) continue;
      const { url, spki, load } = source;
      out.push({ url, ...(spki !== undefined ? { spki } : {}), ...(load !== undefined ? { load } : {}) });
      if (out.length === SOURCES_LIMIT) break;
    }
  } catch (e) {
    onError(e);
    return [];
  }
  return out;
}
