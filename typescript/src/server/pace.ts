/**
 * What a server says of the files it sends slower than it could (SPEC.md § 6.7): what `LanternApp`'s option `pace`
 * calls.
 */

import { type Pace, paceHeader, toldToAnyone } from "../transfers.ts";
import { HttpProblem } from "./http.ts";

/** Who is about to get which file. */
export interface PaceQuery {
  sha256: string;
  size: number;
  /** The caller's network address, as the server sees it behind the proxies it trusts; "" when it is not known. */
  address: string;
  /** The caller's account and device, undefined for an anonymous one. */
  account: string | undefined;
  device: string | undefined;
}

/**
 * Says what slows the file a caller is about to get, undefined for nothing: what is true at this time, and nothing in
 * place of a guess (L-6.7-2). Whose limit it is is told only to a caller with a token (L-6.7-3).
 *
 *     pace: (q) => (limits.reached(q.account) ? { word: "limited", on: "account", endsIn: 3600 } : undefined)
 *
 * It says, and slows nothing: holding the bytes back is the application's, around the answer's body. One that would
 * rather have the client come back later throws `new HttpProblem(429, "slow_down", …, { headers: { "Retry-After": "30" } })`:
 * a client waits, and does not count it as a failure (Annex B.2). Slowing the bytes and keeping some coming is better
 * (L-6.7-5).
 */
export type Pacer = (query: PaceQuery) => Pace | undefined | Promise<Pace | undefined>;

/**
 * The Lantern-Pace of a file's answer, undefined for none. A pace is a hint: one that fails is told to `onError`, and
 * the file goes without; an HttpProblem is the answer. `known`: the caller has a token.
 */
export async function saidPace(
  pacer: Pacer,
  query: PaceQuery,
  known: boolean,
  onError: (error: unknown) => void,
): Promise<string | undefined> {
  try {
    const pace = await pacer(query);
    if (pace === undefined) return undefined;
    return paceHeader(known ? pace : toldToAnyone(pace));
  } catch (e) {
    if (e instanceof HttpProblem) throw e;
    onError(e);
    return undefined;
  }
}
