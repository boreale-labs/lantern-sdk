/**
 * What a client knows of its place in a server's line (SPEC.md § 25.5): when it may ask for a file again, and which of
 * the downloads that wait does it for all.
 */

import type { QueuePlace } from "../generated/models.ts";
import { mayTake, RETRY } from "../line.ts";

/** How long a download that waits sleeps before it looks again, while another one asks for all, in seconds. */
export const LOOK = 1;

export class Line {
  /** Its clock, in seconds. */
  clock: () => number = () => performance.now() / 1000;
  /** Where this device stands, as the server last said; undefined when nothing makes it wait. */
  place: QueuePlace | undefined;
  /** How many times it was read: a download sees that another one read it since. */
  reads = 0;
  /** How many downloads wait. */
  waiting = 0;
  /** Whether the event `turn` came: a file may be asked for now. */
  told = false;
  #again = 0;
  #asker: object | undefined;

  /** What the server just said. */
  said(place: QueuePlace | undefined): void {
    this.place = place;
    this.told = false;
    this.reads++;
    if (place?.state === "waiting") this.#again = this.clock() + (place.retry ?? RETRY);
    // When all would wait again, one asks first.
    if (place?.state !== "full") this.#asker = undefined;
  }

  /**
   * Before `who` asks for a file: undefined when it may, else the seconds until it looks again; 0 when it is the one
   * that asks now, for all that wait (L-25.5-3), until said(), served() or release().
   */
  left(who: object): number | undefined {
    if (this.#asker !== undefined && this.#asker !== who) return LOOK;
    if (this.place?.state !== "waiting") {
      if (this.place?.state === "full") this.#asker = who;
      return undefined;
    }
    const left = this.#again - this.clock();
    if (!mayTake(this.place, 0, this.told || left <= 0)) return left;
    this.#asker = who;
    return 0;
  }

  /** The server sends `who` a file: nobody waits any more. */
  served(who: object): void {
    if (this.#asker !== who && (this.place === undefined || this.place.state === "waiting")) return;
    this.place = undefined;
    this.told = false;
    this.#asker = undefined;
    this.reads++;
  }

  /** The server did not answer who asked for all: later, another time. */
  putOff(seconds: number): void {
    this.#again = this.clock() + seconds;
    this.told = false;
    this.#asker = undefined;
  }

  /** `who` has done asking, whatever came of it. */
  release(who: object): void {
    if (this.#asker === who) this.#asker = undefined;
  }
}
