/**
 * A server's maintenance, as a client reads it (SPEC.md § 4.4, vectors/maintenance.json).
 *
 * A maintenance is no failure: the app shows the library it keeps, says until when (`end`, no promise) in the server's
 * own words (`text`, as plain text), and forgets nothing: no token, no pinned key, no queue (L-4.4-15).
 *
 *     const now = client.maintenance; // undefined, planned (`active` false) or under way
 *     if (now?.active) banner(now.text, now.end);
 *
 * LanternClient does the rest: it calls no family that waits before the server said so, reads the handshake again
 * first, once for all that waits, and takes downloads up where they stopped.
 */

import { DocumentError } from "./base.ts";
import { utf8Length } from "./bytes.ts";
import { type Maintenance, readMaintenance } from "./generated/models.ts";

/** `retry` when a maintenance under way gives none this library reads, in seconds, and the longest one. */
export const RETRY = 600;
export const RETRY_LIMIT = 3600;
/** `text`, in bytes, and the families of `open`. */
export const TEXT_LIMIT = 512;
export const OPEN_LIMIT = 32;

const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/;
/** The family of a route's first segment below <base>/v1/, where it is not the segment itself. */
const FAMILY_OF: ReadonlyMap<string, string> = new Map([
  ["apps", "library"],
  ["files", "library"],
  ["grants", "peers"],
  ["chunks", "deltas"],
  ["media", "titles"],
  ["uploads", "saves"],
  ["app-backups", "app_backups"],
]);
const OWN: ReadonlySet<string> = new Set([
  "changes",
  "events",
  "sync",
  "titles",
  "homebrew",
  "sections",
  "cheats",
  "saves",
  "telemetry",
  "requests",
  "account",
  "messages",
  "pickups",
  "queue",
  "offline",
  "groups",
  "pairing",
  "admin",
]);

/** The time of `text` in milliseconds; undefined when it is not one of the protocol's, or of no day. */
function moment(text: string | undefined): number | undefined {
  if (text === undefined || !TIME.test(text)) return undefined;
  const at = Date.parse(text);
  // An engine may read 30 February as 2 March: the day must come back as it was written.
  return Number.isNaN(at) || new Date(at).toISOString().slice(0, 19) !== text.slice(0, 19) ? undefined : at;
}

/**
 * What a client reads of a document's `maintenance`, `now` by the server's clock: undefined when it is absent or cannot
 * be read, and without the fields that are not of their form, an `end` that is past included (L-4.4-14). One under way
 * always has its `open` and its `retry`.
 */
export function understood(said: unknown, now: Date): Maintenance | undefined {
  let read: Maintenance;
  try {
    // The reader leaves out what it cannot read from the object it is given: a copy.
    read = readMaintenance(typeof said === "object" && said !== null && !Array.isArray(said) ? { ...said } : said);
  } catch (e) {
    if (e instanceof DocumentError) return undefined;
    throw e;
  }
  const { active, text, open, retry } = read;
  const start = moment(read.start);
  const end = moment(read.end);
  if (start === undefined && !active) return undefined;
  const out: Maintenance = { active };
  if (start !== undefined) out.start = read.start as string;
  if (end !== undefined && end > now.getTime() && (start === undefined || end > start)) out.end = read.end as string;
  if (text && utf8Length(text) <= TEXT_LIMIT) out.text = text;
  if (active) {
    out.open = open !== undefined && open.length <= OPEN_LIMIT ? [...open] : [];
    out.retry = retry !== undefined && retry >= 1 && retry <= RETRY_LIMIT ? retry : RETRY;
  }
  return out;
}

/**
 * Whether a client may call a route of `family`, `waited` seconds after it read `maintenance`, without its user asking
 * (L-4.4-16). `maintenance` is what understood() gave.
 */
export function mayAsk(maintenance: Maintenance | undefined, family: string, waited: number): boolean {
  if (maintenance === undefined || !maintenance.active || maintenance.open?.includes(family)) return true;
  return waited >= (maintenance.retry ?? RETRY);
}

/**
 * How long to wait, in seconds, once the event `maintenance` came, before the handshake is read again: drawn at random
 * over its `spread` (SPEC.md § 18.2), so that a server's consoles do not all come at once.
 */
export function eventWait(spread: unknown): number {
  const known = typeof spread === "number" && Number.isInteger(spread) && spread >= 0 && spread <= RETRY_LIMIT;
  return Math.random() * (known ? spread : 60);
}

/**
 * The family of a route, by its path below <base>/v1/; undefined for one that no maintenance closes (the handshake, the
 * server's icon) or that this library does not know. `waits`: changes asked with `wait`, a long poll.
 */
export function familyOf(route: string, waits = false): string | undefined {
  const first = route.split("/").find((s) => s !== "") ?? "";
  if (first === "changes" && waits) return "events";
  return FAMILY_OF.get(first) ?? (OWN.has(first) ? first : undefined);
}
