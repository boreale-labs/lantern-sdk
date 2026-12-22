/**
 * The consoles a server gives for a homebrew's package (SPEC.md § 6.1 `consoles`, Annex A.1): what its file states,
 * and nothing else. A client's side is ../consoles.ts.
 */

import { PROGRAM_HEAD, programConsole } from "../consoles.ts";
import { profile } from "../profiles.ts";
import { readZip } from "./zip.ts";

/** The formats of a program that may state its console (Annex A.1). */
const PROGRAMS = ["nro", "ovl"];

/**
 * The console every program of a zip archive states; undefined when it holds none, when one states nothing, or when
 * they differ (L-8.2-10).
 */
export function archiveConsole(data: Uint8Array): string | undefined {
  const found = new Set(
    readZip(data)
      .filter((f) => PROGRAMS.some((p) => f.name.toLowerCase().endsWith(`.${p}`)))
      .map((f) => programConsole(f.data.subarray(0, PROGRAM_HEAD))),
  );
  return found.size === 1 ? [...found][0] : undefined;
}

/**
 * What a server gives as a homebrew package's `consoles`: what its file states, and nothing else (L-6.1-10);
 * undefined on a platform whose profile names no consoles (L-6.1-11).
 */
export function packageConsoles(platform: string, format: string, data: Uint8Array): string[] | undefined {
  const known = profile(platform)?.consoles ?? [];
  if (known.length === 0) return undefined;
  const stated = PROGRAMS.includes(format)
    ? programConsole(data.subarray(0, PROGRAM_HEAD))
    : format === "zip"
      ? archiveConsole(data)
      : undefined;
  return stated !== undefined && known.includes(stated) ? [stated] : undefined;
}
