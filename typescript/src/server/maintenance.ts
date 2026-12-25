/**
 * A maintenance, on the server's side (SPEC.md § 4.4): what the server's owner plans, and when it ends by itself.
 *
 *     const app = new LanternApp(library, { uid, name });
 *     app.maintenance.plan({ end: Date.now() / 1000 + 3600, text: { en: "The shelf moves to a larger disk." } });
 *     …
 *     app.maintenance.stop();
 *
 * `app.maintenance.planned` is what the host keeps, to give it back to `plan()` when it starts again: a restart neither
 * ends a maintenance nor makes it longer (L-4.4-11).
 *
 *     const kept = JSON.stringify(app.maintenance.planned ?? null);
 *     const again = JSON.parse(kept);
 *     if (again !== null) app.maintenance.plan(again); // at the next start
 *
 * Each process of a server has a `Maintenance` of its own: plan it in every one, with the same `start`.
 */

import { randomInt } from "node:crypto";
import type { Maintenance as MaintenanceDocument } from "../generated/models.ts";
import { NAME, printable } from "../limits.ts";
import { RETRY_LIMIT } from "../maintenance.ts";
import { FAMILIES } from "../vocabulary.ts";
import type { LocalText } from "./about.ts";

/** How many readings of files are remembered, to let those begun before a maintenance end. */
const READINGS = 20_000;
/** A file read in ranges is still being read this long after the last one was sent, at SLOWEST bytes per second. */
const BETWEEN_RANGES = 600;
const SLOWEST = 1_000_000;
/** The longest delay of a timer, in seconds: the clock may be set meanwhile. */
const LOOK = 30;

/** A maintenance as planned; times in Unix seconds. */
export interface PlannedMaintenance {
  readonly start: number;
  /** When the server expects to be back; without it, it ends `longest` seconds after its start. */
  readonly end?: number | undefined;
  /** A few words for the server's people, 512 bytes at most; one text, or one by language. */
  readonly text?: LocalText | undefined;
  /** The families that go on (`peers` leaves the grants, and so the mirrors). */
  readonly open: readonly string[];
  /** For how many seconds after the start the files begun before it still go on. */
  readonly grace: number;
  /** Over how many seconds the consoles come back, 60 to 3600: 60 suits a few, 900 a thousand. */
  readonly spread: number;
  readonly longest: number;
  /** Everything goes on for the scope admin, so that the owner looks before the others come back. */
  readonly admin: boolean;
  /**
   * False while the accounts cannot be read (they are being restored): a token is then answered 503, never 401, on the
   * handshake too, and nobody is known to be an administrator (L-4.4-5).
   */
  readonly accounts: boolean;
}

/** Told when a maintenance is planned, changed, begun, ended or called off. */
export type MaintenanceListener = (active: boolean, spread: number) => void;

const endOf = (p: PlannedMaintenance): number => p.end ?? p.start + p.longest;
/** True while it lasts, false before, undefined once it is over. */
const underWay = (p: PlannedMaintenance, now: number): boolean | undefined =>
  now >= endOf(p) ? undefined : now >= p.start;

/** The maintenance of a server: none, planned, or under way. */
export class Maintenance {
  readonly #clock: () => number;
  #planned: PlannedMaintenance | undefined;
  #told = "";
  #state: boolean | undefined; // the one last told
  #spread = 60;
  readonly #listeners: MaintenanceListener[] = [];
  #timer: ReturnType<typeof setTimeout> | undefined;
  readonly #readings = new Map<string, number>(); // until when each is being read

  /** `clock` is in Unix seconds. */
  constructor(options: { clock?: () => number } = {}) {
    this.#clock = options.clock ?? (() => Date.now() / 1000);
  }

  /**
   * Plans a maintenance, or changes it: from `start` (now without one) to `end`. By default `open` is `["events"]`,
   * `grace` 900, `spread` 60, `longest` a day, `admin` and `accounts` true. A RangeError, and nothing changes, for what
   * SPEC.md § 4.4 does not allow.
   */
  plan(options: Partial<PlannedMaintenance> = {}): PlannedMaintenance {
    const start = options.start ?? this.#clock();
    const end = options.end ?? undefined;
    const { grace = 900, spread = 60, longest = 86400, admin = true, accounts = true } = options;
    if (!Number.isFinite(start) || (end !== undefined && !(Number.isFinite(end) && end > start)))
      throw new RangeError("a maintenance ends after its start, both in Unix seconds");
    if (!(grace >= 0 && longest > 0 && Number.isInteger(spread) && spread >= 60 && spread <= RETRY_LIMIT))
      throw new RangeError("grace is 0 or more, longest above 0, and spread 60 to 3600 seconds (SPEC.md § 4.4)");
    const open = [...new Set(options.open ?? ["events"])];
    const unknown = open.find((f) => !(FAMILIES as readonly string[]).includes(f));
    if (unknown !== undefined)
      throw new RangeError(`open names families of the handshake's features, not ${JSON.stringify(unknown)}`);
    let text = options.text ?? undefined;
    if (text !== undefined) {
      const texts = typeof text === "string" ? [text] : Object.values(text);
      if (texts.length === 0 || texts.some((t) => !t.trim() || printable(t, NAME) !== t))
        throw new RangeError(`text: ${NAME} bytes at most in each language, without control characters`);
      if (typeof text !== "string") text = { ...text };
    }
    const planned: PlannedMaintenance = Object.freeze({
      start,
      ...(end !== undefined ? { end } : {}),
      ...(text !== undefined ? { text } : {}),
      open,
      grace,
      spread,
      longest,
      admin,
      accounts,
    });
    this.#planned = planned;
    this.#spread = spread;
    this.follow();
    this.#watch();
    return planned;
  }

  /** It is over, or called off. */
  stop(): void {
    this.#planned = undefined;
    this.follow();
    this.#watch();
  }

  /** The maintenance planned or under way; undefined without one. */
  get planned(): PlannedMaintenance | undefined {
    this.follow();
    return this.#planned;
  }

  /** Whether one is under way. */
  get active(): boolean {
    const planned = this.planned;
    return planned !== undefined && underWay(planned, this.#clock()) === true;
  }

  /**
   * Calls `told(active, spread)` when a maintenance is planned, changed, begun, ended or called off (L-4.4-13), before
   * any answer says so.
   */
  listen(told: MaintenanceListener): void {
    this.#listeners.push(told);
    this.#watch();
  }

  /**
   * Tells what began, ended or changed since it was last told. The server does it at each request, and a timer at the
   * time planned.
   */
  follow(): void {
    const state = this.#planned !== undefined ? underWay(this.#planned, this.#clock()) : undefined;
    if (state === undefined) this.#planned = undefined;
    const now = state === undefined ? "" : JSON.stringify([this.#planned, state]);
    if (now === this.#told) return;
    this.#told = now;
    this.#state = state;
    for (const told of this.#listeners) {
      try {
        told(state === true, this.#spread);
      } catch (e) {
        console.error(e); // a listener that fails neither ends nor keeps a maintenance
      }
    }
  }

  /** Tells the start and the end at their time, whoever asks something of the server; it keeps no process alive. */
  #watch(): void {
    clearTimeout(this.#timer);
    if (this.#planned === undefined || this.#listeners.length === 0) return;
    const now = this.#clock();
    const state = underWay(this.#planned, now);
    // What came since the listeners were told is told at once
    const due = state !== this.#state ? now : state ? endOf(this.#planned) : this.#planned.start;
    this.#timer = setTimeout(
      () => {
        this.follow();
        this.#watch();
      },
      Math.min(Math.max(due - now, 0.01), LOOK) * 1000,
    );
    this.#timer.unref();
  }

  /** `maintenance` for one answer, without its text and what is open; its `retry` is drawn anew (L-4.4-9). */
  document(): MaintenanceDocument | undefined {
    const planned = this.planned;
    const now = this.#clock();
    const active = planned !== undefined ? underWay(planned, now) : undefined;
    if (planned === undefined || active === undefined) return undefined;
    const doc: MaintenanceDocument = { active, start: utc(planned.start) };
    if (planned.end !== undefined && Math.trunc(planned.end) > Math.max(now, Math.trunc(planned.start)))
      doc.end = utc(planned.end);
    if (active) {
      const left = Math.ceil(endOf(planned) - now);
      // Far from the end, often enough to find a server that is back early; near it, after it.
      if (left > 900) doc.retry = draw(300, 300 + Math.max(600, planned.spread));
      else doc.retry = draw(left + 1, left + planned.spread);
    }
    return doc;
  }

  /** Notes that `length` bytes of `file` are sent to `caller`: it had begun it, if a maintenance starts. */
  reads(caller: string, file: string, length: number): void {
    const key = JSON.stringify([caller, file]);
    const until = this.#clock() + BETWEEN_RANGES + length / SLOWEST;
    const before = this.#readings.get(key) ?? 0;
    this.#readings.delete(key); // put back last: the oldest come first
    this.#readings.set(key, Math.max(until, before));
    if (this.#readings.size > READINGS) this.#readings.delete(this.#readings.keys().next().value as string);
  }

  /**
   * Whether `caller` was reading `file` when the maintenance under way started, and may go on: within its `grace`
   * (L-4.4-10).
   */
  begun(caller: string, file: string): boolean {
    const planned = this.#planned;
    if (planned === undefined || this.#clock() >= planned.start + planned.grace) return false;
    return (this.#readings.get(JSON.stringify([caller, file])) ?? 0) > planned.start;
  }
}

function draw(least: number, most: number): number {
  return randomInt(least, Math.min(most, RETRY_LIMIT) + 1);
}

function utc(when: number): string {
  return `${new Date(Math.trunc(when) * 1000).toISOString().slice(0, 19)}Z`;
}
