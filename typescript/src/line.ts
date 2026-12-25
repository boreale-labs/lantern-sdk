/**
 * The line for a server's files, as a client reads it (SPEC.md § 25, vectors/queue.json).
 *
 * A server that cannot send its files to everyone at a good speed has some devices wait, and tells each its place. It
 * is no failure: the download begins by itself when its turn comes.
 *
 *     const client = new LanternClient(url, {
 *       onQueue: (place) => {
 *         screen.waiting(place.position, place.wait); // "4th in line, about 6 minutes"
 *         return !screen.cancelled;
 *       },
 *     });
 *
 * Without `onQueue` the server is not told that this client can wait, and sends the bytes slowly while others wait. The
 * server's side is `FileLine` of `lantern-protocol/server`.
 */

import { DocumentError } from "./base.ts";
import { type QueuePlace, readQueuePlace } from "./generated/models.ts";

/** The header by which a client says that it can wait its turn, and its value. */
export const QUEUE_HEADER = "Lantern-Queue";
export const CAN_WAIT = "?1";
export const STATES = ["free", "full", "waiting", "turn"] as const;
/** The seconds before a client asks again, when an answer does not say. */
export const RETRY = 60;
/** For how long a turn waits for its device, in seconds (the event `turn`, SPEC.md § 18.2). */
export const HOLD: readonly [number, number] = [10, 600];

/** What goes with a place, its bounds, and the states it goes with (any, when none is said). */
const FIELDS: readonly ["position" | "wait" | "retry" | "keep" | "passes", number, number, (readonly string[])?][] = [
  ["position", 1, 1_000_000, ["full", "waiting"]],
  ["wait", 0, 604_800, ["full", "waiting"]],
  ["retry", 1, 300, ["waiting"]],
  ["keep", 60, 86_400, ["waiting"]],
  ["passes", 0, 1000],
];
// An Item of RFC 9651 that is a boolean; its parameters, of which none is known, are passed over.
const TRUE = /^\?1 *(?:;[\x20-\x7e]*)?$/;

/** Whether a request's Lantern-Queue says that its client can wait. */
export function canWait(header: string | null | undefined): boolean {
  return TRUE.test(header?.trim() ?? "");
}

function form(said: unknown): QueuePlace | undefined {
  try {
    // The reader leaves out what it cannot read from the object it is given: a copy.
    return readQueuePlace(typeof said === "object" && said !== null && !Array.isArray(said) ? { ...said } : said);
  } catch (e) {
    if (e instanceof DocumentError) return undefined;
    throw e;
  }
}

/**
 * What a client reads of its place (L-25.5-5): undefined when it is absent or cannot be read, and without the fields
 * that are not of their form or do not go with its state. A place that waits always has its `retry` and its `keep`.
 */
export function readPlace(said: unknown): QueuePlace | undefined {
  const read = form(said);
  return read !== undefined && (STATES as readonly string[]).includes(read.state) ? kept(read, RETRY) : undefined;
}

/** What a client reads of the member `queue` of a 503 `queued`, whose Retry-After is `retryAfter`: it always waits. */
export function readQueued(said: unknown, retryAfter?: number): QueuePlace {
  const read = form(said);
  const retry = retryAfter !== undefined && retryAfter >= 1 ? retryAfter : RETRY;
  return kept(read?.state === "waiting" ? read : { state: "waiting" }, retry);
}

function kept(read: QueuePlace, retry: number): QueuePlace {
  const { state } = read;
  const out: QueuePlace = { state };
  for (const [name, least, most, states] of FIELDS) {
    const n = read[name];
    if (n !== undefined && n >= least && n <= most && states?.includes(state) !== false) out[name] = n;
  }
  if (state === "waiting") {
    out.retry ??= retry;
    out.keep ??= 2 * out.retry;
    out.priority = read.priority === true;
  }
  return out;
}

/**
 * Whether a client may ask for a file's bytes, `waited` seconds after it read `place`, what readPlace() gave; `told`:
 * the event `turn` came since (L-25.5-2).
 */
export function mayTake(place: QueuePlace | undefined, waited: number, told = false): boolean {
  return place?.state !== "waiting" || told || waited >= (place.retry ?? RETRY);
}
