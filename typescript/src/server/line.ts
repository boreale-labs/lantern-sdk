/**
 * The line for a server's files (SPEC.md § 25): what `LanternApp`'s option `queue` asks.
 *
 * A server whose bytes are too few for all who want them serves some at a good speed, while the others wait and are
 * told where they stand. Who waits, for how long and who goes first are the application's: LanternApp decides nothing.
 * It asks before it sends the bytes of an app or of a homebrew, and says what it was told:
 *
 *     const queue: FileLine = {
 *       place: (caller, file) => undefined, // it is served; else where it stands
 *       look: (caller) => ({ state: "free" }), // free, full, waiting or turn
 *       leave: (caller) => undefined, // it gives its place, or its turn, back
 *       usePass: (caller) => undefined, // no place, or no pass left
 *     };
 *     const app = new LanternApp(library, { uid, name, queue });
 *     await app.turnCame(caller.key, 60); // a turn has come: its device is told at once
 *
 * What the application sees to:
 *
 * - A device has one place, whatever it opens: `caller.key` names it (L-25.3-1).
 * - `file.canWait` is false for a client older than the line. It takes its place like another, but is never told: the
 *   bytes are sent, and holding them back until its turn is the application's, around the answer's body, as for the
 *   pace (L-25.1-5, `Pacer`). So is knowing when an answer ended.
 * - An answer that began goes on to its end (L-25.1-6). `keep` holds a place whose device is silent, and a maintenance
 *   does not count in it (L-25.3-4, L-25.3-6): `app.maintenance.active` says when there is one.
 * - Nothing of the others is told but `position` and `wait` (L-25.1-9, L-25.4-5). `passes` is the account's own.
 */

import type { QueuePlace } from "../generated/models.ts";
import { HOLD, RETRY, readPlace } from "../line.ts";
import { HttpProblem } from "./http.ts";
import type { Account } from "./library.ts";

/** Who asks. */
export interface LineCaller {
  /** Names its device, and holds no address nor token: it can be kept, and given to `turnCame()`. */
  readonly key: string;
  /** Whose places are served in turn (L-25.3-3), undefined for a caller without a token. */
  readonly user: string | undefined;
  /** Its network address, as the server sees it; "" when it is not known. */
  readonly address: string;
  readonly account: Account;
}

/** What it asks for: a file, the `length` bytes of it to be sent, and whether its client can wait. */
export interface LineFile {
  readonly sha256: string;
  readonly size: number;
  readonly length: number;
  readonly canWait: boolean;
}

type Awaitable<T> = T | Promise<T>;

/**
 * An application's line. An HttpProblem it throws is the answer; when place() fails otherwise, the failure goes to
 * `onError` and the file is sent.
 */
export interface FileLine {
  /** A device asks for the bytes of a file, and takes a place when it has to wait: undefined when they are sent now. */
  place(caller: LineCaller, file: LineFile): Awaitable<QueuePlace | undefined>;
  /** Where a device stands. It takes no place, and keeps the one it has (L-25.2-2). */
  look(caller: LineCaller): Awaitable<QueuePlace>;
  /** It gives its place or its turn back, if it has one. */
  leave(caller: LineCaller): Awaitable<void>;
  /**
   * Has its place go before the others, for one of its account's passes, and none when it does already (L-25.4-1).
   * Undefined when it has no place, when its turn has come, or when no pass is left.
   */
  usePass(caller: LineCaller): Awaitable<QueuePlace | undefined>;
}

/** The bounds of `keep`, in seconds (SPEC.md § 25.1). */
const KEEP = [60, 86_400] as const;

/**
 * What is said of a place (SPEC.md § 25.1, § 25.2): only what goes with its state and is of its form. A place that
 * waits always has its `retry` and its `keep`, twice as long at least.
 */
export function placeDocument(place: QueuePlace): QueuePlace {
  const said = readPlace(place);
  if (said === undefined)
    throw new RangeError(`the state of a place is free, full, waiting or turn, not ${JSON.stringify(place.state)}`);
  if (said.state === "waiting") {
    const least = Math.max(KEEP[0], 2 * (said.retry ?? RETRY));
    said.keep = Math.max(least, Math.min(place.keep ?? least, KEEP[1]));
  }
  if (said.priority !== true) delete said.priority;
  return said;
}

/** The answer to a client that waits (L-25.1-2). */
export function queuedProblem(place: QueuePlace): HttpProblem {
  const queue = placeDocument(place);
  return new HttpProblem(503, "queued", "Others are served first. It begins by itself when its turn comes.", {
    title: "Waiting for its turn",
    headers: { "Retry-After": String(queue.retry), "Lantern-Pace": "busy", "Cache-Control": "no-store" },
    members: { queue },
  });
}

/** `hold`, or a RangeError outside the bounds of the event `turn` (SPEC.md § 18.2). */
export function checkHold(hold: number): number {
  if (!Number.isInteger(hold) || hold < HOLD[0] || hold > HOLD[1])
    throw new RangeError(`hold is ${HOLD[0]} to ${HOLD[1]} seconds (SPEC.md § 18.2)`);
  return hold;
}
