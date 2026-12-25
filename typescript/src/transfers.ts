/**
 * What slows a download (SPEC.md § 5.10, § 6.7): the server, the network, the console's own work, or its storage.
 *
 * `Pace` is what a server says of itself with the bytes of a file, in the header Lantern-Pace: `LanternApp`'s option
 * `pace` sends it, and a client's `onPace` hears it. `Download` is what an app measured of one download, slowedBy() its
 * cause, and section() makes of several the section `transfers` of telemetry, which leaves only for a user who agreed
 * to it (telemetry.document()). Nothing here does any input or output.
 */

import { utf8Length } from "./bytes.ts";
import type { TelemetryTransferGroup, TelemetryTransfers } from "./generated/models.ts";
import { weekOf } from "./weeks.ts";

export { weekOf };

/** The header, the words this library knows of it, and whom a limit is placed on. */
export const PACE_HEADER = "Lantern-Pace";
export const PACES = ["limited", "busy", "cold"] as const;
export const PACE_ON = ["account", "device"] as const;
/** A longer header is read as absent (bytes), and a limit ends within a week (seconds). */
export const PACE_LIMIT = 256;
export const PACE_LONGEST = 604_800;

/** The causes of a slow download, in the specification's order, and the links and storages it knows. */
export const CAUSES = ["network", ...PACES, "processing", "storage"] as const;
export const LINKS = ["wifi", "wired"] as const;
export const STORAGES = ["internal", "card"] as const;
/** The weeks a section covers at most, and what a download gave and lasted, at least, to count in it (L-5.10-60). */
export const WEEKS = 4;
export const COUNTED_BYTES = 200_000_000;
export const COUNTED_SECONDS = 60;

/** One of CAUSES. */
export type Cause = (typeof CAUSES)[number];

/**
 * What a server says of the bytes it sends (SPEC.md § 6.7): `limited`, it holds them back; `busy`, others download too;
 * `cold`, the file comes from a slower place. With `limited` alone, `on` says whose limit it is (absent for the
 * server's), and `endsIn` in how many seconds it ends, absent when it does not say.
 */
export interface Pace {
  readonly word: (typeof PACES)[number];
  readonly on?: (typeof PACE_ON)[number] | undefined;
  readonly endsIn?: number | undefined;
}

/** The value of Lantern-Pace; RangeError for what the specification does not have. */
export function paceHeader(pace: Pace): string {
  const { word, on, endsIn } = pace;
  const good =
    PACES.includes(word) &&
    (on === undefined || PACE_ON.includes(on)) &&
    (endsIn === undefined || (Number.isInteger(endsIn) && endsIn >= 1 && endsIn <= PACE_LONGEST)) &&
    (word === "limited" || (on === undefined && endsIn === undefined));
  if (!good) throw new RangeError(`not a pace of SPEC.md § 6.7: ${JSON.stringify(pace)}`);
  return `${word}${on !== undefined ? `;on=${on}` : ""}${endsIn !== undefined ? `;for=${endsIn}` : ""}`;
}

/**
 * A pace without whose limit it is: for a caller who has no account (L-6.7-3), and from a mirror or a peer, which know
 * none (L-6.7-6).
 */
export function toldToAnyone(pace: Pace): Pace {
  const { on: _, ...rest } = pace;
  return rest;
}

// An Item of RFC 9651, a token and its parameters; groups 1 and 2.
const KEY = "[a-z*][a-z0-9_.*-]*";
const TOKEN = "[A-Za-z*][A-Za-z0-9!#$%&'*+.^_`|~:/-]*";
const BARE = [
  "-?[0-9]{1,12}\\.[0-9]{1,3}",
  "-?[0-9]{1,15}",
  TOKEN,
  '"(?:[ !#-\\[\\]-~]|\\\\["\\\\])*"',
  ":[A-Za-z0-9+/=]*:",
  "\\?[01]",
  "@-?[0-9]{1,15}",
  '%"(?:[ !#$&-~]|%[0-9a-f]{2})*"',
].join("|");
const PARAMETER = `;[ ]*(${KEY})(?:=(${BARE}))?`;
const ITEM = new RegExp(`^[ ]*(${TOKEN})((?:${PARAMETER})*)[ ]*$`);
const PARAMETERS = new RegExp(PARAMETER, "g");

/**
 * What a Lantern-Pace says; undefined for no header, one that cannot be read, one too long, and a word this library does
 * not know. A parameter it does not know, or not of its form, is left out (L-6.7-7).
 */
export function readPace(value: string | null | undefined): Pace | undefined {
  if (typeof value !== "string" || value.length > PACE_LIMIT || utf8Length(value) > PACE_LIMIT) return undefined;
  const item = ITEM.exec(value);
  const word = PACES.find((w) => w === item?.[1]);
  if (item === null || word === undefined) return undefined;
  if (word !== "limited") return { word };
  // The last of two with one name counts (RFC 9651 § 4.2.3.2).
  const given = new Map([...(item[2] ?? "").matchAll(PARAMETERS)].map((m) => [m[1], m[2] ?? ""]));
  const on = PACE_ON.find((who) => who === given.get("on"));
  const ends = given.get("for") ?? "";
  const seconds = /^[0-9]{1,15}$/.test(ends) ? Number(ends) : 0;
  return {
    word,
    ...(on !== undefined ? { on } : {}),
    ...(seconds >= 1 && seconds <= PACE_LONGEST ? { endsIn: seconds } : {}),
  };
}

/**
 * What a client's `onPace` is given of the file `sha256`: what its `source` says of itself with the bytes it begins to
 * send, `pace` undefined when it says nothing and `wait` 0; or that it asked to come back later, and `wait`, the seconds
 * left until then.
 *
 * A hint for people: show it once the app saw for itself that it waits for the network (§ 6.7). Whether a file came
 * from a `peer` matters too: such a download is not told in telemetry (L-5.10-59).
 */
export interface Heard {
  readonly sha256: string;
  /** A mirror its grant names (`source`), a peer, a public mirror, or the server. */
  readonly source: "source" | "peer" | "mirror" | "server";
  readonly pace: Pace | undefined;
  readonly wait: number;
}

/**
 * A download that ended, as its app measured it.
 *
 * `bytes` are those this server and the mirrors it names gave, `seconds` how long it lasted, without the pauses, the
 * console's sleep and the waits a server asked for (Retry-After), `spent` the seconds of it on each of CAUSES: waiting
 * for bytes counts as the word the server said then, `network` when it said none. `week` is the week it ended
 * (weekOf()). `link` and `storage` are left out when they are not known or changed on the way; `bars` are the Wi-Fi's,
 * 0 to 3.
 */
export interface Download {
  readonly bytes: number;
  readonly seconds: number;
  readonly spent: Readonly<Partial<Record<Cause, number>>>;
  readonly week: string;
  readonly link?: (typeof LINKS)[number] | undefined;
  readonly bars?: number | undefined;
  readonly storage?: (typeof STORAGES)[number] | undefined;
}

/** Whether a download is long enough to say something (L-5.10-60). */
export function counts(download: Download): boolean {
  return download.bytes >= COUNTED_BYTES && download.seconds >= COUNTED_SECONDS;
}

/** The one of CAUSES that took 70 % of the time or more, undefined when none did (L-5.10-62). */
export function slowedBy(download: Download): Cause | undefined {
  const { seconds, spent } = download;
  return seconds > 0 ? CAUSES.find((c) => 10 * (spent[c] ?? 0) >= 7 * seconds) : undefined;
}

/** A whole number to two significant digits, a half up (L-5.10-61). */
export function twoDigits(n: number): number {
  const unit = 10 ** Math.max(0, String(n).length - 2);
  return Math.floor((n + Math.floor(unit / 2)) / unit) * unit;
}

/** The lower of the two in the middle when they are even. */
function median(values: readonly number[]): number {
  return [...values].sort((a, b) => a - b)[Math.floor((values.length - 1) / 2)] as number;
}

function group(of: readonly [Download, ...Download[]]): TelemetryTransferGroup {
  const [{ link, storage }] = of;
  const bars = link === "wifi" ? of.map((d) => d.bars).filter((b) => b !== undefined) : [];
  const causes = of.map(slowedBy);
  const slowed: Record<string, number> = {};
  for (const cause of CAUSES) {
    const n = causes.filter((c) => c === cause).length;
    if (n > 0) slowed[cause] = n;
  }
  return {
    ...(link !== undefined ? { link } : {}),
    ...(bars.length > 0 ? { bars: median(bars) } : {}),
    ...(storage !== undefined ? { storage } : {}),
    downloads: of.length,
    rate: twoDigits(median(of.map((d) => Math.floor(d.bytes / d.seconds)))),
    slowed_by: slowed,
  };
}

/**
 * The section `transfers` of the week of `today`, in this device's own time zone, and of the three before: give it to
 * telemetry.document(), which leaves it out unless the user agreed to it. An app may forget the downloads of earlier
 * weeks, and those that do not count (counts()). Give only what came from this server and from the mirrors it names
 * (L-5.10-59).
 */
export function section(downloads: Iterable<Download>, today: Date): TelemetryTransfers {
  const weeks = Array.from({ length: WEEKS }, (_, i) =>
    weekOf(new Date(today.getFullYear(), today.getMonth(), today.getDate() - 7 * (WEEKS - 1 - i))),
  );
  const groups = new Map<string, [Download, ...Download[]]>();
  for (const d of downloads) {
    if (!counts(d) || !weeks.includes(d.week)) continue;
    const key = `${d.link} ${d.storage}`;
    const held = groups.get(key);
    if (held === undefined) groups.set(key, [d]);
    else held.push(d);
  }
  return {
    first_week: weeks[0] as string,
    last_week: weeks[WEEKS - 1] as string,
    groups: [...groups.values()].map(group),
  };
}
