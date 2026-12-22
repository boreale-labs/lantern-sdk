/**
 * The console a package is made for, where a platform has several (SPEC.md § 6.1 `consoles`, § 8.2
 * `console_packages`, Annex A.1: `switch1` and `switch2`). Test vectors: `vectors/consoles.json`.
 *
 * A client that knows its own console asks before it downloads, and again once it holds the file, which has the
 * last word (L-6.1-14, L-6.1-15):
 *
 *     const p = pickForConsole(entry, "switch2");
 *     if (consoleCheck(p, "switch2") === "other") …                      // say so, then refuse or let the user choose
 *     const stated = programConsole(data.subarray(0, PROGRAM_HEAD));
 *     if (consoleCheck(p, "switch2", stated) === "other") …              // say so before it installs
 *
 * A package that names no console is one whose console is not known: nothing is said, and it installs as before
 * (L-6.1-12). A name this library does not know is another console's (L-6.1-13).
 *
 * The same rules as python/src/lantern/consoles.py.
 */

import type { Homebrew, Package } from "./generated/models.ts";
import { CONSOLES } from "./limits.ts";

/** A console's name (SPEC.md § 6.1). */
export const CONSOLE = /^[a-z0-9][a-z0-9-]{0,31}$/;
/** How much of a program programConsole() needs: all of it is in its first 4 KiB (Annex A.1). */
export const PROGRAM_HEAD = 4096;

/**
 * What consoleCheck() says: `unsaid` (nothing to say), `listed` (made for this console), `other` (made for another
 * one: say so, then refuse it or leave the choice to the user).
 */
export type ConsoleCheck = "unsaid" | "listed" | "other";

/** What names its consoles: an app, or a homebrew's package. */
export interface MadeFor {
  consoles?: readonly string[] | undefined;
}

/**
 * The console a Switch program (`.nro`, `.ovl`) states, from its first PROGRAM_HEAD bytes: `switch1`, `switch2`, or
 * undefined when it states none, as most programs of the first Switch do (Annex A.1): never read that as `switch1`.
 */
export function programConsole(head: Uint8Array): string | undefined {
  const data = head.subarray(0, PROGRAM_HEAD);
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const text = (at: number, length: number): string =>
    at + length <= data.length ? String.fromCharCode(...data.subarray(at, at + length)) : "";
  if (data.length < 0x80 || text(0x10, 4) !== "NRO0") return undefined;
  const mod = view.getUint32(4, true);
  if (text(mod, 4) !== "MOD0") return undefined;
  for (let i = 0; i < 8; i++) {
    const at = mod + 0x1c + 12 * i;
    if (at + 12 > data.length) return undefined;
    if (text(at, 4) === "OUN0") {
      const generation = view.getUint32(at + 4, true);
      return generation === 1 ? "switch1" : generation === 2 ? "switch2" : undefined;
    }
    if (text(at, 3) !== "LNY") return undefined;
  }
  return undefined;
}

/**
 * The consoles a package gives, or undefined when it gives none that a client can read (absent, empty, too many, or
 * a name not of its form): not known, never the platform's first console (L-6.1-12).
 */
export function consolesOf(made: MadeFor): readonly string[] | undefined {
  const named: unknown = made.consoles; // a document read as it came: its form is not known yet
  if (!Array.isArray(named) || named.length === 0 || named.length > CONSOLES) return undefined;
  return named.every((c) => typeof c === "string" && CONSOLE.test(c)) ? named : undefined;
}

/**
 * What a client on the console `mine` says of an app or a homebrew's package. `mine` undefined: it cannot tell its
 * own console, and says nothing. `stated`: what the file it received states (programConsole()), which holds over the
 * field (L-6.1-15); undefined before the download, or when the file states nothing.
 */
export function consoleCheck(made: MadeFor, mine: string | undefined, stated?: string): ConsoleCheck {
  const named = stated !== undefined ? [stated] : consolesOf(made);
  if (mine === undefined || named === undefined) return "unsaid";
  return named.includes(mine) ? "listed" : "other";
}

/**
 * The package of a homebrew that a client on the console `mine` takes (L-8.2-13): of `package` and
 * `console_packages`, the one that lists it, else `package`, which consoleCheck() then speaks of.
 */
export function pickForConsole(entry: Homebrew, mine: string | undefined): Package {
  if (mine === undefined) return entry.package;
  return (
    [entry.package, ...(entry.console_packages ?? [])].find((p) => consolesOf(p)?.includes(mine) === true) ??
    entry.package
  );
}
