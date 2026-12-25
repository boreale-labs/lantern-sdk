/**
 * A line for files (SPEC.md § 25), in memory: what an application writes behind LanternApp's `queue`, after the
 * reference server's (spec/server/line.py). For the demo and the tests.
 */

import type { QueuePlace } from "../src/index.ts";
import type { FileLine, LanternApp, LineCaller, LineFile } from "../src/server/index.ts";

/** Seconds: a turn when others wait, a turn nobody uses, a turn that waits for its device, a place kept. */
const [TURN, IDLE, HOLD, KEEP] = [1200, 15, 60, 900];

interface Place {
  user: string | undefined;
  heard: number;
  priority: boolean;
  /** Until when a turn waits for it. */
  held: number;
}

export class DemoLine implements FileLine {
  readonly places = new Map<string, Place>();
  /** What each device asked, for the tests. */
  readonly asked: { key: string; file: LineFile }[] = [];
  /** The application that tells the turns, once it is made. */
  app: LanternApp | undefined;
  readonly #turns = new Map<string, { began: number; used: number; open: boolean }>();
  readonly #spent = new Map<string, number>();
  readonly #slots: number;
  readonly #passes: number;
  readonly #clock: () => number;

  constructor(options: { slots?: number; passes?: number; clock?: () => number } = {}) {
    this.#slots = options.slots ?? 1000;
    this.#passes = options.passes ?? 0;
    this.#clock = options.clock ?? (() => Date.now() / 1000);
  }

  /** Somebody else takes a turn, and gives it back. */
  hold(): void {
    const now = this.#clock();
    this.#turns.set("somebody", { began: now, used: now, open: true });
  }

  async free(): Promise<void> {
    this.#turns.delete("somebody");
    await this.#settle();
  }

  async place(caller: LineCaller, file: LineFile): Promise<QueuePlace | undefined> {
    const { key, user } = caller;
    this.asked.push({ key, file });
    const now = this.#clock();
    if (!this.#turns.has(key)) {
      const place = this.places.get(key) ?? { user, heard: now, priority: false, held: 0 };
      place.heard = now;
      this.places.set(key, place);
    }
    await this.#settle(key);
    if ((this.places.get(key)?.held ?? 0) >= now) {
      this.places.delete(key);
      this.#turns.set(key, { began: now, used: now, open: false }); // a real one waits for the answer's end
    }
    const turn = this.#turns.get(key);
    if (turn === undefined) return this.#said(key, user);
    turn.used = now;
    return undefined;
  }

  async look(caller: LineCaller): Promise<QueuePlace> {
    const place = this.places.get(caller.key);
    if (place !== undefined) place.heard = this.#clock();
    await this.#settle(caller.key);
    return this.#said(caller.key, caller.user);
  }

  async leave(caller: LineCaller): Promise<void> {
    this.places.delete(caller.key);
    this.#turns.delete(caller.key);
    await this.#settle();
  }

  async usePass(caller: LineCaller): Promise<QueuePlace | undefined> {
    const { key, user = "" } = caller;
    const place = this.places.get(key);
    if (place === undefined || place.held >= this.#clock()) return undefined;
    if (!place.priority) {
      const spent = this.#spent.get(user) ?? 0;
      if (spent >= this.#passes) return undefined;
      this.#spent.set(user, spent + 1);
      place.priority = true;
    }
    return this.look(caller);
  }

  #order(): [string, Place][] {
    const waiting = [...this.places].filter(([, p]) => p.held < this.#clock());
    return [...waiting.filter(([, p]) => p.priority), ...waiting.filter(([, p]) => !p.priority)];
  }

  #room(): number {
    const held = [...this.places.values()].filter((p) => p.held >= this.#clock()).length;
    return this.#slots - this.#turns.size - held;
  }

  /** Ends the turns and the places that are over, and gives what is free to the next ones; `asking` is not told. */
  async #settle(asking?: string): Promise<void> {
    const now = this.#clock();
    for (const [key, turn] of this.#turns)
      if ((!turn.open && now - turn.used > IDLE) || (this.places.size > 0 && now - turn.began > TURN))
        this.#turns.delete(key);
    for (const [key, place] of this.places) if (now - place.heard > KEEP) this.places.delete(key);
    for (const [key, place] of this.#order()) {
      if (this.#room() <= 0) break;
      place.held = now + HOLD;
      if (key !== asking) await this.app?.turnCame(key, HOLD);
    }
  }

  #said(key: string, user: string | undefined): QueuePlace {
    const passes = this.#passes > 0 && user !== undefined ? this.#passes - (this.#spent.get(user) ?? 0) : undefined;
    const more = passes !== undefined ? { passes } : {};
    const place = this.places.get(key);
    if (this.#turns.has(key) || (place !== undefined && place.held >= this.#clock())) return { state: "turn", ...more };
    const waiting = this.#order();
    if (place !== undefined) {
      const position = waiting.findIndex(([k]) => k === key) + 1;
      return { state: "waiting", position, retry: 10, keep: KEEP, priority: place.priority, ...more };
    }
    return this.#room() > 0 ? { state: "free", ...more } : { state: "full", position: waiting.length + 1, ...more };
  }
}
