/**
 * Packages a device cannot use, and variants of one game (SPEC.md § 6.1,
 * Annex A.1 and B.15): whether a client installs an app, the update an
 * installed app already includes, which variant it prefers by default, and
 * the `requires` of a Switch `.nsp` stored with the firmware's compression layer.
 */

import { type ConsoleCheck, consoleCheck } from "./consoles.ts";
import type { App } from "./generated/models.ts";

/** A package format (SPEC.md § 6.1): the words of `formats`, and of the listing's `format` filter. */
export const FORMAT_WORD = /^[a-z0-9]{1,16}$/;
/** A token of an app's `requires` (SPEC.md § 6.1), and of a request's `satisfies`. */
export const REQUIRES_TOKEN = /^[a-z0-9][a-z0-9-]{0,31}$/;
/** At most this many tokens in an app's `requires` (§ 6.1). */
export const REQUIRES_MAX = 8;
/** At most this many entries in an app's `includes` (§ 6.1). */
export const INCLUDES_MAX = 16;
/** At most this many words in a missing request's `formats` or `satisfies` (§ 6.3). */
export const WORDS_MAX = 16;
/** What a Switch `.nsp` stored with the firmware's compression layer takes (Annex A.1). */
export const SWITCH_LZ4_REQUIRES: readonly string[] = ["fs-compression", "sigpatch"];

/** A file on FAT32 holds 4 GiB - 1 bytes at most (Annex A.1, L-A.1-4). */
export const NUP_PART = 4294967295;
/** The formats a client may place for a launcher (L-A.1-7). */
export const LAUNCHER_FORMATS: readonly string[] = ["nsp", "nsz", "xci", "xcz"];

/** What a file system forbids in a name: `/ \\ : " * ? < > |` and control characters (L-A.1-2). */
// biome-ignore lint/suspicious/noControlCharactersInRegex: the control characters are what is taken out
const NUP_FORBIDDEN = /[/\\:"*?<>|\u0000-\u001f\u007f]/g;

/** A file a client writes for a `nup`: its path on the card and its size. */
export interface NupFile {
  path: string;
  size: number;
}

/** The apps' fields these helpers read: a document as listed, or less. */
export type VariantApp = Pick<App, "app_id" | "version_code" | "size" | "id"> &
  Partial<Pick<App, "type" | "format" | "requires" | "includes" | "consoles">>;

export interface InstallDecision {
  decision: "install" | "unavailable";
  /** Why the app is unavailable; empty when it is installed. */
  reasons: string[];
}

/**
 * Whether an update that an installed app `includes`, at its version or above, is `app` (L-6.1-5): only an app of
 * type `update` is ever one.
 */
export function included(app: VariantApp, installed: Iterable<VariantApp>): boolean {
  if (app.type !== "update") return false;
  for (const a of installed)
    for (const i of a.includes ?? [])
      if (i.app_id === app.app_id && Number.isInteger(i.version_code) && i.version_code >= app.version_code)
        return true;
  return false;
}

/**
 * Whether a client installs `app` (SPEC.md § 6.1). `formats`: the package formats the client knows; `satisfies`: the
 * `requires` tokens it knows and the device provides; `installed`: the apps the device has installed. A format or a
 * token the client does not know is refused as one it cannot satisfy (L-6.1-3, L-6.1-4), and so is an update that an
 * installed app includes (L-6.1-5). The reasons are those of the reference client.
 */
export function installDecision(
  app: VariantApp,
  formats: Iterable<string>,
  satisfies: Iterable<string>,
  installed: Iterable<VariantApp> = [],
): InstallDecision {
  const known = new Set(formats);
  const provided = new Set(satisfies);
  const reasons: string[] = [];
  if (app.format === undefined || !known.has(app.format)) reasons.push(`format ${quote(app.format)}`);
  for (const t of app.requires ?? []) if (!provided.has(t)) reasons.push(`requires ${quote(t)}`);
  if (included(app, installed)) reasons.push("already included by an installed app");
  return reasons.length > 0 ? { decision: "unavailable", reasons } : { decision: "install", reasons };
}

const BY_CONSOLE: Readonly<Record<ConsoleCheck, number>> = { listed: 0, unsaid: 1, other: 2 };

function quote(value: string | undefined): string {
  return value === undefined ? "None" : `'${value}'`;
}

/**
 * The variant a client installs by default among apps that share an app_id and a version_code (Annex B.15): on the
 * device's `console` (`switch2`; undefined when the client cannot tell), one whose `consoles` lists it, then one
 * without `consoles`, then the others (which consoleCheck() warns of); among those, the fewest `requires`, then the
 * smallest `size`, then the smaller `id`, so that two clients agree. A RangeError for no variant.
 */
export function preferVariant<T extends VariantApp>(variants: Iterable<T>, console?: string): T {
  const rank = (v: T): [number, number, number] => [
    BY_CONSOLE[consoleCheck(v, console)],
    v.requires?.length ?? 0,
    v.size,
  ];
  const before = (v: T, w: T): boolean => {
    const [a, b] = [rank(v), rank(w)];
    const i = a.findIndex((n, k) => n !== b[k]);
    return i < 0 ? v.id < w.id : (a[i] ?? 0) < (b[i] ?? 0);
  };
  let best: T | undefined;
  for (const v of variants) if (best === undefined || before(v, best)) best = v;
  if (best === undefined) throw new RangeError("no variant to choose from");
  return best;
}

/**
 * The `requires` of a package a toolkit finds by its file name (Annex A.1): a Switch `.nsp` whose name holds `[LZ4]`
 * (any case) is stored with the firmware's compression layer and takes fs-compression and sigpatch; undefined for any
 * other file.
 */
export function requiresOfName(platform: string, fileName: string): string[] | undefined {
  const name = fileName.slice(fileName.lastIndexOf("/") + 1);
  return platform === "switch" && /\.nsp$/i.test(name) && /\[LZ4\]/i.test(name) ? [...SWITCH_LZ4_REQUIRES] : undefined;
}

/** `requires` without duplicates, in order (§ 6.1). */
export function uniqueTokens(tokens: readonly string[]): string[] {
  return [...new Set(tokens)];
}

const bytes = (text: string): number => new TextEncoder().encode(text).length;

/** The spaces and dots at both ends of `text`, in one linear pass (a regex on a title of spaces backtracks). */
function trimName(text: string): string {
  let from = 0;
  let to = text.length;
  while (from < to && (text[from] === " " || text[from] === ".")) from++;
  while (to > from && (text[to - 1] === " " || text[to - 1] === ".")) to--;
  return text.slice(from, to);
}

/** `title` as a file name of `budget` bytes at most (L-A.1-2): `game` when nothing is left. */
function fileName(title: string, budget: number): string {
  let name = [...trimName(title.replace(NUP_FORBIDDEN, ""))];
  while (name.length > 0 && bytes(name.join("")) > budget) name = name.slice(0, -1);
  return trimName(name.join("")) || "game";
}

/** The parts of a file over {@link NUP_PART} bytes: `base.001`, `.002`…, or `base/00`, `01`… (`asFolder`). */
function parts(base: string, size: number, asFolder: boolean): NupFile[] {
  const files: NupFile[] = [];
  for (let left = size, n = 0; left > 0; left -= NUP_PART, n += 1) {
    const path = asFolder ? `${base}/${String(n).padStart(2, "0")}` : `${base}.${String(n + 1).padStart(3, "0")}`;
    files.push({ path, size: Math.min(left, NUP_PART) });
  }
  return files;
}

/**
 * Where a client writes a `nup` and in which parts (Annex A.1): one file `/Games/<name> [<app_id>][v<version_code>].nup`,
 * or on FAT32 (`fat32`) a file over {@link NUP_PART} bytes in parts of at most that many bytes, `….nup.001`, `….nup.002`
 * and so on, in order (L-A.1-2, L-A.1-4). With `asFolder` the parts are `….nup/00`, `01` and so on, in a folder of that
 * name, for a launcher that reads no `.001`. `<name>` is `title` without the characters the file systems forbid, the
 * spaces and dots at its ends trimmed, and cut so that every name stays under 255 bytes (`game` when nothing is left).
 * The file is written as `<path>.part` first (the folder itself, in that form) and renamed once its SHA-256 is checked
 * (L-A.1-3, not in this list).
 */
export function nupFiles(
  title: string,
  appId: string,
  versionCode: number,
  size: number,
  fat32: boolean,
  asFolder = false,
): NupFile[] {
  const suffix = ` [${appId}][v${versionCode}].nup`;
  const split = fat32 && size > NUP_PART;
  const extra = split ? (asFolder ? ".part" : ".001").length : 0;
  const base = `/Games/${fileName(title, 255 - bytes(suffix) - extra)}${suffix}`;
  return split ? parts(base, size, asFolder) : [{ path: base, size }];
}

/**
 * Whether a client may place `app` in a launcher's folder instead of installing it (Annex A.1, L-A.1-7): only where it
 * cannot install (`canInstall` false), an `nsp`, `nsz`, `xci` or `xcz` of the first Switch with no `requires`.
 */
export function launcherPlaceable(app: VariantApp, canInstall: boolean): boolean {
  return (
    !canInstall &&
    app.format !== undefined &&
    LAUNCHER_FORMATS.includes(app.format) &&
    !app.requires?.length &&
    app.app_id.startsWith("01") &&
    (!app.consoles?.length || app.consoles.includes("switch1"))
  );
}

/** What {@link launcherFiles} places: a package, and where. */
export interface LauncherPackage {
  /** The folder the launcher reads, which the user agreed to (L-A.1-8). */
  folder: string;
  /** The title of the base game, for its updates and add-ons too (L-A.1-9). */
  title: string;
  appId: string;
  versionCode: number;
  format: string;
  size: number;
  /** Whether the card is in FAT32. */
  fat32: boolean;
  /** Whether the launcher reads a folder of parts (`00`, `01`…) rather than `.001`, `.002`… */
  asFolder?: boolean;
}

/**
 * Where a client places a package for a launcher (Annex A.1, L-A.1-8 to L-A.1-11): one file
 * `<folder>/<name> [<app_id>][v<version_code>].<format>`, or on FAT32 a file over {@link NUP_PART} bytes in parts,
 * `….001`, `….002` and so on, or with `asFolder` `00`, `01`… in a folder of that name. What is written keeps `.part`
 * until the SHA-256 of the whole file is checked, which these paths do not show (L-A.1-10, L-A.1-11).
 */
export function launcherFiles(pkg: LauncherPackage): NupFile[] {
  const { folder, title, appId, versionCode, format, size, fat32, asFolder = false } = pkg;
  const suffix = ` [${appId}][v${versionCode}].${format}`;
  const split = fat32 && size > NUP_PART;
  const extra = ".part".length + (split && !asFolder ? ".001".length : 0);
  let end = folder.length;
  while (end > 0 && folder[end - 1] === "/") end--;
  const base = `${folder.slice(0, end)}/${fileName(title, 255 - bytes(suffix) - extra)}${suffix}`;
  return split ? parts(base, size, asFolder) : [{ path: base, size }];
}
