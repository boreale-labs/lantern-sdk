/**
 * What slows a file while the client reads it (SPEC.md § 6.7, Annex B.2): what its server or its mirror says of itself,
 * and the waits they ask for.
 */

import { InMaintenance, ProblemError } from "../errors.ts";
import { PACE_HEADER, type Pace, readPace, toldToAnyone } from "../transfers.ts";

/** How long a client waits for its server without a byte, in seconds, before it leaves its caller to decide. */
export const PATIENCE = 600;

/** Whether an error is an answer that asks to come back later: a `429`, or a `503` with Retry-After. */
export function isLater(error: unknown): error is ProblemError {
  return (
    error instanceof ProblemError && (error.status === 429 || (error.status === 503 && error.retryAfter !== undefined))
  );
}

/** What a file's answer says of its pace: a mirror and a peer know no account (L-6.7-6). */
export function paceOf(headers: Headers, server: boolean): Pace | undefined {
  const pace = readPace(headers.get(PACE_HEADER));
  return pace === undefined || server ? pace : toldToAnyone(pace);
}

interface Wait {
  until: number;
  times: number;
  /** The seconds asked for in all. */
  asked: number;
  pace: Pace | undefined;
}

/**
 * Who asked to come back later, and when (Annex B.2): it is a wait and not a failure. The wait is what Retry-After says,
 * or longer: it doubles each time, from a second to a minute, with some jitter.
 */
export class Later {
  readonly #patience: number;
  readonly #clock: () => number;
  readonly #waits = new Map<string, Wait>();

  /** `patience`: the seconds the server is waited for, without a byte. `clock` is in seconds. */
  constructor(patience: number, clock: () => number) {
    this.#patience = patience;
    this.#clock = clock;
  }

  /**
   * How long to leave `url` alone, undefined when `error` asks for no wait. Nor for the server's own once it asked for
   * more than `patience`: when to come back is then the caller's to say.
   */
  holds(url: string, error: unknown, server: boolean): number | undefined {
    // The end of a maintenance is waited for as the app says, however long (SPEC.md § 4.4).
    if (!isLater(error) || (server && error instanceof InMaintenance)) return undefined;
    const { times, asked } = this.#waits.get(url) ?? { times: 0, asked: 0 };
    const wait = Math.max(Math.min(60, 2 ** times) * (1 + Math.random() / 4), error.retryAfter ?? 0);
    if (server && asked + wait > this.#patience) return undefined;
    this.#waits.set(url, {
      until: this.#clock() + wait,
      times: Math.min(times + 1, 6),
      asked: asked + wait,
      pace: paceOf(error.headers, server),
    });
    return wait;
  }

  /** The seconds before `url` may be asked again. */
  left(url: string): number {
    const wait = this.#waits.get(url);
    return wait === undefined ? 0 : Math.max(0, wait.until - this.#clock());
  }

  /** The seconds it asked for in all, since its last bytes. */
  asked(url: string): number {
    return this.#waits.get(url)?.asked ?? 0;
  }

  /** What it said of itself when it asked for its last wait. */
  pace(url: string): Pace | undefined {
    return this.#waits.get(url)?.pace;
  }

  /** Bytes came from it. */
  came(url: string): void {
    this.#waits.delete(url);
  }
}
