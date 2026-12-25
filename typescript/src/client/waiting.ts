/**
 * What a client knows of its server's maintenance (SPEC.md § 4.4), and what waits for its end: which families are asked
 * nothing (L-4.4-16), and when the handshake is read again (L-4.4-17, L-18.2-4).
 */

import { SCHEMA } from "../base.ts";
import { InMaintenance } from "../errors.ts";
import type { Maintenance } from "../generated/models.ts";
import { eventWait, mayAsk, RETRY, RETRY_LIMIT } from "../maintenance.ts";

export class Waiting {
  /** Its clock, in seconds. */
  clock: () => number = () => performance.now() / 1000;
  /** Planned or under way, as the server last said; undefined without one. */
  said: Maintenance | undefined;
  /** How many times it was read: who waited for the end of one sees that another call read it since. */
  reads = 0;
  #at = 0;
  #again: number | undefined;

  /** What the server just said of its maintenance. */
  keep(found: Maintenance | undefined): void {
    this.said = found;
    this.#at = this.clock();
    this.#again = undefined;
    this.reads++;
  }

  /** The event `maintenance` came: the handshake is read again, after a wait of its own. */
  announced(spread: unknown): void {
    const due = this.clock() + eventWait(spread);
    this.#again = Math.min(due, this.#again ?? due);
  }

  /**
   * In how many seconds the handshake is to be read again because of a maintenance, 0 when it is time; undefined when
   * nothing asks for it.
   */
  due(): number | undefined {
    const found: number[] = [];
    if (this.#again !== undefined) found.push(this.#again);
    if (this.said?.active) found.push(this.#at + (this.said.retry ?? RETRY));
    return found.length > 0 ? Math.max(0, Math.min(...found) - this.clock()) : undefined;
  }

  /** Undefined when `family` may be called; else the seconds it waits, 0 when the handshake is read first. */
  holds(family: string | undefined): number | undefined {
    if (family === undefined) return undefined;
    if (this.#again !== undefined && this.clock() >= this.#again) return 0;
    return mayAsk(this.said, family, -1) ? undefined : this.due();
  }

  /** The error of a call that waits, without asking the server; `now` by the server's clock. */
  error(now: Date): InMaintenance {
    const said: Maintenance = {
      ...(this.said ?? { active: true, open: [] }),
      retry: Math.min(RETRY_LIMIT, Math.max(1, Math.ceil(this.due() ?? 0))),
    };
    const problem = {
      schema: SCHEMA,
      type: "https://lantern.boreale.dev/errors/maintenance",
      title: "Maintenance",
      status: 503,
      code: "maintenance",
      ...(said.text !== undefined ? { detail: said.text } : {}),
      maintenance: said,
    };
    return new InMaintenance(503, problem, new Headers({ Date: now.toUTCString() }));
  }
}
