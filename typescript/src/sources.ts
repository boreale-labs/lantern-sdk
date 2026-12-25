/**
 * The sources of a grant: mirrors that ask for one (SPEC.md § 19.7). A server names them in the answer to a grant, in
 * the order to try them, for this caller at this moment. What a client decides about them is here, without any I/O:
 * which it may try, over which connection it sends the grant, what it does of an answer, and which it takes when it
 * measures several. A source is trusted for nothing: the size, the SHA-256 and the chunk index are the server's, and
 * the server is always the last source. `LanternClient.downloadFile()` does all of it; the toolkit's
 * `peers.sources` names them.
 */

import type { GrantSource } from "./generated/models.ts";
import { MIRRORS_LIMIT, mirrorAllowed } from "./peers.ts";
import { checkPin } from "./spki.ts";
import { SHA256_HEX } from "./vocabulary.ts";

/** The sources of a grant, at most (SPEC.md § 13). */
export const SOURCES_LIMIT = MIRRORS_LIMIT;
/** The sources a client measures, at most (SPEC.md § 19.7, L-19.7-20). */
export const SOURCES_MEASURED = 3;
/** How busy a mirror is, as its server says it. */
export const LOADS = ["low", "medium", "high"] as const;

const overHttps = (url: string): boolean => /^https:/i.test(url);

/**
 * Whether a client may try a source (SPEC.md § 19.7, L-19.7-5), and a server name it (L-19.7-1): an address of a
 * mirror's form and, when it has an `spki`, 64 digits of lower-case hex with an https address.
 */
export function sourceUsable(source: GrantSource): boolean {
  if (!mirrorAllowed(source.url)) return false;
  if (source.spki === undefined) return true;
  return typeof source.spki === "string" && SHA256_HEX.test(source.spki) && overHttps(source.url);
}

/**
 * The `sources` of a grant's answer that a client may try, in their order (L-19.7-5): one that cannot be used is
 * skipped and the others kept, never read as one without its `spki`; a `load` this library does not know is dropped
 * and its source kept. Anything but a list is none; only the first 8 are read.
 */
export function readSources(value: unknown): GrantSource[] {
  if (!Array.isArray(value)) return [];
  const out: GrantSource[] = [];
  for (const item of value.slice(0, SOURCES_LIMIT) as unknown[]) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
    const source = { ...item } as GrantSource;
    if (!(LOADS as readonly unknown[]).includes(source.load)) delete source.load;
    if (sourceUsable(source)) out.push(source);
  }
  return out;
}

/**
 * Whether the grant may go to a source over this connection (SPEC.md § 19.7, L-19.7-6): `presented` is the
 * fingerprint of the certificate it shows (undefined over plain HTTP), `vouched` whether the CA store accepts it for
 * that name. An `spki` stands in for the CA store; without one the store alone decides, and nobody is asked
 * (L-19.7-18).
 */
export function sourceTrusted(source: GrantSource, presented: string | undefined, vouched: boolean): boolean {
  if (!overHttps(source.url)) return true;
  if (source.spki !== undefined) return presented !== undefined && checkPin(presented, source.spki);
  return vouched;
}

/**
 * What a client does after a source's answer: `keep` the bytes; `drop` them, and the source (L-19.7-9); ask the
 * server once for another `grant`, this one may have expired; go on with the `next` source, the server last
 * (L-19.7-11).
 */
export type SourceStep = "keep" | "drop" | "grant" | "next";

/**
 * What a client does of a source's answer: `status` is undefined when it did not answer or stopped, `intact` whether
 * the chunk or the file matched its SHA-256.
 */
export function afterSource(status: number | undefined, intact: boolean): SourceStep {
  if (status === 200 || status === 206) return intact ? "keep" : "drop";
  return status === 403 ? "grant" : "next";
}

/**
 * The place of the source that a client which measures reads from (SPEC.md § 19.7, L-19.7-21): `rates` are the bytes
 * per second of the first ones (three at most), undefined for one that failed, `loads` what the server says of each.
 * It is the first that answers, unless others are at least twice as fast and not under a high load: then the fastest
 * of them. Undefined when all failed.
 */
export function chooseSource(
  loads: readonly (string | undefined)[],
  rates: readonly (number | undefined)[],
): number | undefined {
  const measured = rates.slice(0, SOURCES_MEASURED);
  const first = measured.findIndex((rate) => rate !== undefined);
  if (first < 0) return undefined;
  const floor = 2 * (measured[first] as number);
  let best = first;
  measured.forEach((rate, i) => {
    if (i <= first || rate === undefined || rate < floor || loads[i] === "high") return;
    if (best === first || rate > (measured[best] as number)) best = i;
  });
  return best;
}
