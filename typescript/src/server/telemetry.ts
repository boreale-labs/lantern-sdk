/**
 * What a server keeps of its accounts' telemetry (SPEC.md § 5.10), and the rules it keeps it by.
 *
 * `TelemetryStore` is what holds it; `MemoryTelemetryStore` keeps it in memory, `SqliteTelemetryStore` (of
 * `lantern-protocol/node`) in a file. `TelemetrySettings` is what the server's owner decides: the sections it wants,
 * the uses it makes of them, none by default, and how long. `TelemetryRecords` does the protocol's work on a store:
 * what is in effect, what was stopped, the history, and what goes by itself; LanternApp makes one, `app.telemetry`,
 * whose methods a server's own pages read telemetry with.
 */

import { isObject } from "../base.ts";
import { utf8Length } from "../bytes.ts";
import { canonicalJson } from "../canonical.ts";
import {
  hasMainUse,
  MAIN_USES,
  needed,
  RANKED_SECTIONS,
  RANKINGS,
  type read,
  SECTIONS,
  USES,
  weekStart,
  weeksBetween,
} from "../telemetry.ts";
import { HttpProblem, unauthorized } from "./http.ts";
import {
  countRankings,
  type Game,
  type GameDownload,
  gameKey,
  type NamedGame,
  periodOf,
  type Rankings,
  rankingsDoc,
  rankingsOf,
  type Shared,
} from "./rankings.ts";

type Maybe<T> = T | Promise<T>;
type Doc = Record<string, unknown>;

/** The largest `limits.telemetry_size`. */
export const TELEMETRY_MOST = 4 << 20;
/** The parts of a document whose changes a history holds; `play` it holds by week. */
const PARTS = ["app", "system", "apps", "homebrew"] as const;
const DAY_MS = 86_400_000;
/** About two thousand years: a longer history is as good as one without a limit, and a date holds it. */
const DAYS_MOST = 730_000;

/** What a device has to send its first entry, once paired, before it may be held (L-5.10-77): a day. */
export const GRACE_MS = DAY_MS;

/**
 * [`required`, `proposed`] as `asks` gives them, in the text's order; a RangeError when the owner's choices do not
 * stand: one that the server does not offer, one in both, or a `required` without one of MAIN_USES (L-5.10-68).
 */
export function chosen(
  required: readonly string[],
  proposed: readonly string[],
  sections: readonly string[],
  uses: readonly string[],
): [string[], string[]] {
  if (!Array.isArray(required) || !Array.isArray(proposed))
    throw new RangeError("telemetry required and proposed are lists of sections and uses");
  const offered = [...SECTIONS, ...USES].filter((c) => sections.includes(c) || uses.includes(c));
  if (![...required, ...proposed].every((c) => offered.includes(c)))
    throw new RangeError("telemetry required and proposed are among the sections and uses that the server offers");
  if (required.some((c) => proposed.includes(c)))
    throw new RangeError("a telemetry choice is required or proposed, not both");
  if (required.length > 0 && !hasMainUse(required))
    throw new RangeError(`telemetry required holds one of ${MAIN_USES.join(", ")}: a document needs one`);
  return [offered.filter((c) => required.includes(c)), offered.filter((c) => proposed.includes(c))];
}

/** The required uses that a pairing request's `agreed` lacks (L-5.10-73); a section never is (L-5.10-74). */
export function lacking(required: readonly string[], agreed: unknown): string[] {
  const said: unknown[] = Array.isArray(agreed) ? agreed : [];
  return USES.filter((u) => required.includes(u) && !said.includes(u));
}

/**
 * Whether a device meets what its server requires, by the entries that it sent last, as kept: one at least, each with
 * every required use in effect and no required section refused or stopped (L-5.10-75).
 */
export function meets(
  required: readonly string[],
  entries: readonly Pick<StoredTelemetry, "uses" | "refused" | "stopped">[],
): boolean {
  const uses = required.filter((c) => (USES as readonly string[]).includes(c));
  const sections = required.filter((c) => (SECTIONS as readonly string[]).includes(c));
  return (
    entries.length > 0 &&
    entries.every(
      (e) =>
        uses.every((u) => e.uses.includes(u)) && !sections.some((x) => e.refused.includes(x) || e.stopped.includes(x)),
    )
  );
}

/**
 * Whether a server may hold a device (L-5.10-77, L-5.10-82, L-5.10-83): never one that meets what is required, one
 * whose token has not the scope `account`, which can send no entry, one paired by `heldFrom` before that time, nor
 * one without an entry within a day of its pairing.
 */
export function held(
  required: readonly string[],
  entries: readonly Pick<StoredTelemetry, "uses" | "refused" | "stopped">[],
  paired: Date,
  now: Date,
  options: { heldFrom?: Date | undefined; account?: boolean } = {},
): boolean {
  const { heldFrom, account = true } = options;
  if (required.length === 0 || !account || meets(required, entries)) return false;
  if (heldFrom !== undefined && paired.getTime() <= heldFrom.getTime() && now.getTime() < heldFrom.getTime())
    return false;
  return entries.length > 0 || now.getTime() - paired.getTime() >= GRACE_MS;
}

/**
 * What the server's owner decides (L-5.10-3).
 *
 * What the server asks for (L-5.10-65 to L-5.10-83): `required`, the sections and uses without which no device uses
 * the server, and `proposed`, those a client may show as already chosen, saying that the server proposes them. Both
 * are empty by default, and stay so until the owner sets them (L-5.10-67): every choice is then optional, as before.
 * Each names sections and uses that the server offers, none is in both, and `required` holds one of view, statistics,
 * messages and rankings at least (L-5.10-68). An app that does not know `asks` cannot pair with a server that requires
 * something: its owner chose so. In European law a box ticked in advance is no consent, nor is one that access
 * depends on: these are the owner's to decide, and to answer for.
 */
export interface TelemetrySettings {
  /** The sections the server wants: all of them by default. */
  readonly sections: readonly string[];
  /**
   * What the server does with them, each of which it must name and none that it does not make (L-5.10-2). None by
   * default: telemetry is then off.
   */
  readonly uses: readonly string[];
  /** `limits.telemetry_size`: 64 KiB to 4 MiB (1 MiB). */
  readonly size: number;
  /** `limits.telemetry_days`: 30 to 366 (180). */
  readonly days: number;
  /** `limits.telemetry_history_days`: 1 or more, null to keep a history without a limit (365). */
  readonly historyDays: number | null;
  /** How many entries an account may have: 413 beyond, and none is dropped (64). */
  readonly entries: number;
  /**
   * `limits.rankings_accounts`, with the use `rankings`: how many accounts a game needs to be in a list, any number
   * from 1, which suits people who know each other; 10 is a fair one where they do not (5). Who agreed to a higher
   * number is not counted until they agree again (L-5.10-49).
   */
  readonly rankingsAccounts: number;
  /** The lists given: all of `telemetry.RANKINGS` by default. */
  readonly rankings: readonly string[];
  /** The games that no list shows. */
  readonly unranked: readonly Game[];
  /** The sections and uses without which no device uses the server: none by default. */
  readonly required: readonly string[];
  /** The sections and uses that a client may show as already chosen: none by default. */
  readonly proposed: readonly string[];
  /**
   * The devices paired by then are held to what is required only from then; give it where a choice becomes required
   * on a server that already has devices (L-5.10-78).
   */
  readonly heldFrom: Date | undefined;
}

/** `settings` checked, with what they leave out: a RangeError outside § 5.10. */
export function telemetrySettings(settings: Partial<TelemetrySettings> = {}): TelemetrySettings {
  const { sections = SECTIONS, uses = [], size = 1 << 20, days = 180, historyDays = 365, entries = 64 } = settings;
  const { rankingsAccounts = 5, rankings = RANKINGS, unranked = [] } = settings;
  const { required = [], proposed = [], heldFrom } = settings;
  const some = (what: string, every: readonly string[], given: readonly string[]): string[] => {
    if (!Array.isArray(given) || given.some((x) => !every.includes(x)))
      throw new RangeError(`telemetry ${what} are of ${every.join(", ")}`);
    return every.filter((x) => given.includes(x));
  };
  const out = {
    sections: some("sections", SECTIONS, sections),
    uses: some("uses", USES, uses),
    size,
    days,
    historyDays,
    entries,
    rankingsAccounts,
    rankings: some("rankings", RANKINGS, rankings),
    unranked: unranked.map(({ platform, titleId }) => ({ platform, titleId })),
    required: [] as string[],
    proposed: [] as string[],
    heldFrom: heldFrom !== undefined ? new Date(heldFrom) : undefined,
  };
  if (out.uses.length > 0 && !hasMainUse(out.uses))
    throw new RangeError(`telemetry uses hold one of ${MAIN_USES.join(", ")}: the others only add to them`);
  if (out.uses.includes("rankings") && !RANKED_SECTIONS.some((s) => out.sections.includes(s)))
    throw new RangeError("telemetry sections hold play or apps for the use rankings, which reads no other");
  [out.required, out.proposed] = chosen(required, proposed, out.sections, out.uses);
  if (heldFrom !== undefined && (!(heldFrom instanceof Date) || Number.isNaN(heldFrom.getTime())))
    throw new RangeError("telemetry heldFrom is a time (a Date)");
  const within = (n: number, least: number, most = Number.MAX_SAFE_INTEGER): boolean =>
    Number.isSafeInteger(n) && n >= least && n <= most;
  if (
    !(
      within(size, 1 << 16, TELEMETRY_MOST) &&
      within(days, 30, 366) &&
      (historyDays === null || within(historyDays, 1)) &&
      within(entries, 1) &&
      within(rankingsAccounts, 1)
    )
  )
    throw new RangeError(
      "telemetry limits: size 64 KiB to 4 MiB, days 30 to 366, historyDays 1 or more, or null, entries and rankingsAccounts 1 or more (SPEC.md § 5.10)",
    );
  return Object.freeze(out);
}

/** What names an entry: one for each account, console and app. */
export interface TelemetryKey {
  readonly user: string;
  readonly console: string;
  readonly homebrew: string;
}

/** An entry, as kept, without its document. */
export interface StoredTelemetry extends TelemetryKey {
  readonly platform: string;
  readonly consent: string;
  /** When it came, to the minute. */
  readonly received: string;
  /** The name and the id of the device that sent it. */
  readonly device: string;
  readonly deviceId: string;
  /** The uses in effect. */
  readonly uses: readonly string[];
  /** The sections kept. */
  readonly sections: readonly string[];
  readonly refused: readonly string[];
  /** What its user stopped at the server since they agreed. */
  readonly stopped: readonly string[];
  /** The document's size, in bytes. */
  readonly size: number;
  /** The first day of its history; absent when it has none. */
  readonly since?: string;
  /** The days of history its user agreed to, null without a limit. */
  readonly historyDays: number | null;
  /** The history's size, in bytes. */
  readonly historySize: number;
  /** The number of accounts its user was told; absent without the use `rankings`. */
  readonly rankingsAccounts?: number;
  /** The order it was received in, which the store gives. */
  readonly seq: number;
}

/** What changed in a part of a document, by the day the server learned of it (L-5.10-38). */
export interface TelemetryChange {
  day: string;
  part: string;
  /** What was there; absent when it is new. */
  before?: unknown;
  /** What is there now; absent when it is gone. */
  after?: unknown;
  /** false from when the part is not known any more. */
  known?: false;
}

/** The history of a console for an app. */
export interface TelemetryHistory {
  /** The oldest first. */
  readonly changes: readonly TelemetryChange[];
  /** The minutes by game of each week that was over. */
  readonly play: Readonly<Record<string, Readonly<Record<string, number>>>>;
}

/**
 * What holds the telemetry: one entry for each account, console and app, its document, its history, and the
 * agreements that ended. Every method may be async (a database); TelemetryRecords calls them one after the other.
 */
export interface TelemetryStore {
  /** The account's entries, or everyone's, the first received first. */
  entries(user?: string): Maybe<readonly StoredTelemetry[]>;
  /** An entry's document, as saved, the caller's to change; undefined without such an entry. */
  document(key: TelemetryKey): Maybe<Doc | undefined>;
  /** An entry's history; undefined when it has none. */
  history(key: TelemetryKey): Maybe<TelemetryHistory | undefined>;
  /**
   * Keeps an entry whole, in place of the one of the same key, and forgets that an agreement had ended for it. A `seq`
   * of 0 asks for the next one, which the store never gives twice; another is kept.
   */
  save(entry: StoredTelemetry, document: Doc, history?: TelemetryHistory): Maybe<StoredTelemetry>;
  /**
   * Erases an entry, its document and its history. With `ended`, its `consent`, that alone is remembered (L-5.10-29).
   */
  drop(key: TelemetryKey, ended?: string): Maybe<void>;
  /** The `consent` of the agreement that ended for this key; undefined when none did. */
  ended(key: TelemetryKey): Maybe<string | undefined>;
  /** Erases all of an account, what it stopped included (SPEC.md § 5.7). */
  forget(user: string): Maybe<void>;
  /**
   * The rankings last kept, undefined when there are none: kept with the rest, so that a server that starts again does
   * not count twice in a week (L-5.10-54).
   */
  rankings(): Maybe<Doc | undefined>;
  /** Keeps these rankings in place of the last; undefined erases them. */
  keepRankings(rankings: Doc | undefined): Maybe<void>;
}

/** What a store kept of a history as JSON; what is not of its form is left out. */
export function historyOf(data: unknown): TelemetryHistory {
  const { changes, play } = isObject(data) ? (data as Doc) : {};
  const weeks = isObject(play) ? Object.entries(play) : [];
  return {
    changes: Array.isArray(changes) ? (changes.filter(isObject) as unknown as TelemetryChange[]) : [],
    play: Object.fromEntries(
      weeks
        .filter(([, minutes]) => isObject(minutes))
        .map(([week, minutes]) => [
          week,
          Object.fromEntries(Object.entries(minutes as Doc).filter(([, n]) => Number.isSafeInteger(n))) as Record<
            string,
            number
          >,
        ]),
    ),
  };
}

/** A key as one text: neither a console's id nor an app's has a space. */
function keyText({ user, console: id, homebrew }: TelemetryKey): string {
  return `${id} ${homebrew} ${user}`;
}

function sameKey(a: TelemetryKey, b: TelemetryKey): boolean {
  return a.user === b.user && a.console === b.console && a.homebrew === b.homebrew;
}

/** The telemetry, held in memory. */
export class MemoryTelemetryStore implements TelemetryStore {
  // As texts, so that nobody changes what is kept through what was given.
  readonly #kept = new Map<string, { entry: StoredTelemetry; document: string; history: string | undefined }>();
  readonly #ended = new Map<string, { user: string; consent: string }>();
  #seq = 0;
  #rankings: string | undefined;

  entries(user?: string): StoredTelemetry[] {
    return [...this.#kept.values()]
      .map((k) => k.entry)
      .filter((e) => user === undefined || e.user === user)
      .sort((a, b) => a.seq - b.seq);
  }

  document(key: TelemetryKey): Doc | undefined {
    const found = this.#kept.get(keyText(key));
    return found !== undefined ? (JSON.parse(found.document) as Doc) : undefined;
  }

  history(key: TelemetryKey): TelemetryHistory | undefined {
    const history = this.#kept.get(keyText(key))?.history;
    return history !== undefined ? historyOf(JSON.parse(history)) : undefined;
  }

  save(entry: StoredTelemetry, document: Doc, history?: TelemetryHistory): StoredTelemetry {
    const kept = Object.freeze({ ...entry, seq: entry.seq || ++this.#seq });
    this.#kept.set(keyText(entry), {
      entry: kept,
      document: JSON.stringify(document),
      history: history !== undefined ? JSON.stringify(history) : undefined,
    });
    this.#ended.delete(keyText(entry));
    return kept;
  }

  drop(key: TelemetryKey, ended?: string): void {
    this.#kept.delete(keyText(key));
    if (ended !== undefined) this.#ended.set(keyText(key), { user: key.user, consent: ended });
  }

  ended(key: TelemetryKey): string | undefined {
    return this.#ended.get(keyText(key))?.consent;
  }

  forget(user: string): void {
    for (const [key, { entry }] of this.#kept) if (entry.user === user) this.#kept.delete(key);
    for (const [key, ended] of this.#ended) if (ended.user === user) this.#ended.delete(key);
  }

  rankings(): Doc | undefined {
    return this.#rankings !== undefined ? (JSON.parse(this.#rankings) as Doc) : undefined;
  }

  keepRankings(rankings: Doc | undefined): void {
    this.#rankings = rankings !== undefined ? JSON.stringify(rankings) : undefined;
  }
}

// The rules.

/** The fewer of two durations in days, null being no limit. */
function shorter(a: number | null, b: number | null): number | null {
  return a === null ? b : b === null ? a : Math.min(a, b);
}

/**
 * The uses that hold (L-5.10-22): none without one of MAIN_USES, and not `rankings` where its user was `told` more
 * accounts than the server asks for now (L-5.10-49).
 */
function inEffect(uses: readonly string[], settings: TelemetrySettings, told: number | undefined): string[] {
  const ranked = told !== undefined && told <= settings.rankingsAccounts;
  const kept = USES.filter((u) => uses.includes(u) && settings.uses.includes(u) && (u !== "rankings" || ranked));
  return hasMainUse(kept) ? kept : [];
}

/** The sections that these uses do not read (L-5.10-44). */
function unread(uses: readonly string[]): string[] {
  const read = needed(uses);
  return SECTIONS.filter((s) => !read.includes(s));
}

/** A part of a document by what tells its items apart. */
function itemsOf(part: string, value: unknown): Map<string, unknown> {
  if (!Array.isArray(value)) return new Map(isObject(value) ? [[part, value]] : []);
  return new Map(
    value
      .filter(isObject)
      .map((x: Doc) => [part === "apps" ? String(x["app_id"]) : String(x["id"] ?? `name:${x["name"]}`), x]),
  );
}

/** The history without these sections. */
function historyWithout(history: TelemetryHistory, sections: readonly string[]): TelemetryHistory {
  return {
    changes: history.changes.filter((c) => !sections.includes(c.part)),
    play: sections.includes("play") ? {} : history.play,
  };
}

/** The minutes by game of the weeks a document covers whole: those of a week that is not over would only grow. */
function weeksOver(play: unknown): [string, Record<string, number>][] {
  if (!isObject(play)) return [];
  const { first_week: first, last_week: last, partial, titles } = play as Doc;
  const kept = weeksBetween(first, last).filter((w) => !(Array.isArray(partial) && partial.includes(w)));
  const games = Array.isArray(titles) ? titles.filter(isObject) : [];
  return kept.map((week) => [
    week,
    Object.fromEntries(
      games.flatMap(({ title_id: id, weeks }: Doc): [string, number][] => {
        const minutes = isObject(weeks) ? (weeks as Doc)[week] : undefined;
        return typeof minutes === "number" && minutes > 0 ? [[String(id), minutes]] : [];
      }),
    ),
  ]);
}

/** What TelemetryRecords asks of the server's accounts, and the clock. */
export interface TelemetryAccounts {
  /** The ids of the devices of an account, or of everyone's, that still have a token. */
  devices: (user?: string) => Maybe<ReadonlySet<string>>;
  /** Whether there is such an account. */
  exists: (user: string) => Maybe<boolean>;
  /**
   * Called when the use `messages` of an entry stops, by whatever way, before anything of it is erased: the messages
   * chosen by it name its console no more (L-5.9-51). It must not wait for a method of TelemetryRecords.
   */
  unchosen?: (entry: StoredTelemetry) => Maybe<void>;
  now?: () => Date;
}

/** Whom an entry comes from. */
export interface TelemetrySender {
  platform: string;
  device: string;
  deviceId: string;
}

/**
 * The telemetry of a server's accounts, on a `store`, by its owner's `settings`, which may be changed while the server
 * runs. What a device sent goes once it has no token any more (L-5.10-33).
 *
 * Whoever is not the account itself reads through `entries({ use })`, `document(key, { use })` and
 * `history(key, { use })`, which give only what that use is in effect for (L-5.10-27); a server's own pages alone do.
 * Everything old goes when something is read or sent, and at `sweep()`, for a server to call once a day.
 */
export class TelemetryRecords {
  readonly store: TelemetryStore;
  /** The clock. */
  now: () => Date;
  readonly #accounts: TelemetryAccounts;
  #settings: TelemetrySettings;
  #work: Promise<unknown> = Promise.resolve();
  #swept: number | undefined;
  /** Whether the histories may still hold a section the server no longer wants: until the next sweep. */
  #changed = true;
  /** Whether something was kept when the store was last asked. */
  #kept = false;

  constructor(store: TelemetryStore, accounts: TelemetryAccounts, settings: Partial<TelemetrySettings> = {}) {
    this.store = store;
    this.#accounts = accounts;
    this.now = accounts.now ?? (() => new Date());
    this.#settings = telemetrySettings(settings);
  }

  /** Runs `work` once what came before is done: a store may be async, and what is read is then written. */
  #alone<T>(work: () => Promise<T>): Promise<T> {
    const done = this.#work.then(work);
    this.#work = done.catch(() => undefined);
    return done;
  }

  /** What the server's owner decided; `setSettings()` changes it. */
  get settings(): TelemetrySettings {
    return this.#settings;
  }

  /**
   * Changes these settings, the others staying: what is no longer offered is erased once the promise settles
   * (L-5.10-42). Without a use, no document is taken, and what is kept is still listed, given and erased by its user
   * (L-5.10-5). It rejects with a RangeError, and nothing changes, outside § 5.10.
   */
  async setSettings(settings: Partial<TelemetrySettings>): Promise<void> {
    await this.#alone(async () => {
      this.#settings = telemetrySettings({ ...this.#settings, ...settings });
      this.#changed = true;
      await this.#sweep();
    });
  }

  /**
   * Whether the family is above 0: turned off, it stays there while something is kept (L-5.10-5), as of the last
   * `refresh()`.
   */
  get offered(): boolean {
    return this.#settings.uses.length > 0 || this.#kept;
  }

  /** Asks the store whether something is kept, for `offered`: LanternApp does before it answers. */
  async refresh(): Promise<void> {
    if (this.#settings.uses.length > 0) return;
    await this.#alone(async () => {
      await this.#sweepWhenDue();
      this.#kept = (await this.store.entries()).length > 0;
    });
  }

  /** The handshake's `telemetry` (L-5.10-1). */
  announce(): { sections: string[]; uses: string[] } {
    return { sections: [...this.#settings.sections], uses: [...this.#settings.uses] };
  }

  /** The handshake's limits: no telemetry_history_days says that there is no limit (L-5.10-35). */
  limits(): Record<string, number> {
    const { uses, size, days, historyDays } = this.#settings;
    const history = uses.includes("history") && historyDays !== null;
    return {
      telemetry_size: size,
      telemetry_days: days,
      ...(history ? { telemetry_history_days: historyDays } : {}),
      ...(uses.includes("rankings") ? { rankings_accounts: this.#settings.rankingsAccounts } : {}), // L-5.10-46
    };
  }

  // What the server asks for.

  /**
   * The handshake's `asks`, the same for every caller (L-4.2-19, L-5.10-65); undefined while its owner proposes and
   * requires nothing.
   */
  asks(): { telemetry: Doc } | undefined {
    const s = this.#settings;
    if (s.required.length === 0 && s.proposed.length === 0) return undefined;
    const said: Doc = { ...this.announce(), required: [...s.required], proposed: [...s.proposed] };
    const limits = this.limits();
    // Absent as they are in `limits` (L-5.10-66).
    if (limits["telemetry_history_days"] !== undefined) said["history_days"] = limits["telemetry_history_days"];
    if (limits["rankings_accounts"] !== undefined) said["rankings_accounts"] = limits["rankings_accounts"];
    if (s.heldFrom !== undefined) said["held_from"] = s.heldFrom.toISOString().replace(/\.\d{3}Z$/, "Z");
    return { telemetry: said };
  }

  /** The uses the server requires that a pairing request's `agreed` lacks: with any, no code (L-5.10-73). */
  lacking(agreed: unknown): string[] {
    return lacking(this.#settings.required, agreed);
  }

  /**
   * Whether the device is held to what the server requires (L-5.10-75): `paired`, when it was; `account`, whether
   * its token has that scope. A held device is answered `403` `agreement_required` everywhere but on the handshake,
   * the account's routes and telemetry, until it meets what is required again (L-5.10-76); holding erases nothing
   * and revokes nothing.
   */
  async holds(user: string, deviceId: string, paired: Date, account = true): Promise<boolean> {
    const { required, heldFrom } = this.#settings;
    if (required.length === 0) return false;
    const entries = (await this.#alone(() => this.#of(user))).filter((e) => e.deviceId === deviceId);
    return held(required, entries, paired, this.now(), { heldFrom, account });
  }

  // What goes by itself.

  /** Erases what is too old, what a device that is gone sent, and what the owner no longer offers. */
  async sweep(): Promise<void> {
    await this.#alone(() => this.#sweep());
  }

  async #sweep(): Promise<void> {
    this.#swept = this.now().getTime();
    const known = await this.#accounts.devices();
    for (const e of await this.store.entries()) await this.#settle(e, known);
    // At once (L-5.10-56).
    if (!this.#settings.uses.includes("rankings") && (await this.store.rankings()) !== undefined)
      await this.store.keepRankings(undefined);
    this.#changed = false;
  }

  /** Once a minute at most: an entry read is settled in any case. */
  async #sweepWhenDue(): Promise<void> {
    if (this.#changed || this.#swept === undefined || Math.abs(this.now().getTime() - this.#swept) >= 60_000)
      await this.#sweep();
  }

  /**
   * Erases what is to go of an account's telemetry, or, once a minute at most, of everyone's: for what depends on it.
   */
  async settle(user?: string): Promise<void> {
    await this.#alone(async () => {
      if (user === undefined) await this.#sweepWhenDue();
      else await this.#of(user);
    });
  }

  /** The account's entries as they stand now, the last received first. */
  async #of(user: string): Promise<StoredTelemetry[]> {
    await this.#sweepWhenDue();
    const known = await this.#accounts.devices(user);
    const out: StoredTelemetry[] = [];
    for (const e of await this.store.entries(user)) {
      const kept = await this.#settle(e, known);
      if (kept !== undefined) out.push(kept);
    }
    return out.reverse();
  }

  async #find(key: TelemetryKey): Promise<StoredTelemetry | undefined> {
    return (await this.#of(key.user)).find((e) => sameKey(e, key));
  }

  /** An entry once what is to go is gone; undefined when all of it is. */
  async #settle(e: StoredTelemetry, known: ReadonlySet<string>): Promise<StoredTelemetry | undefined> {
    const s = this.#settings;
    if (!known.has(e.deviceId)) {
      // Signed out or revoked: as if all was stopped (L-5.10-33).
      if (await this.#accounts.exists(e.user)) await this.#drop(e, e.consent);
      else await this.store.forget(e.user);
      return undefined;
    }
    const uses = inEffect(e.uses, s, e.rankingsAccounts);
    const days = shorter(e.historyDays, s.historyDays);
    const endless = uses.includes("history") && e.since !== undefined && days === null;
    if (e.received < this.#minute(s.days) && !endless) {
      await this.#drop(e); // L-5.10-34
      return undefined;
    }
    // A server that makes other uses of telemetry, none of which is this entry's, keeps nothing of the document; the
    // entry stays, for what was stopped is left out as long as the agreement is the same (L-5.10-30).
    const wanted = uses.length > 0 || s.uses.length === 0 ? s.sections : [];
    const unwanted = SECTIONS.filter((x) => !wanted.includes(x) || !needed(uses).includes(x));
    const first = this.#firstDay(days);
    const aged = e.since !== undefined && (this.#changed || (first !== undefined && e.since < first));
    if (uses.join() === e.uses.join() && !unwanted.some((x) => e.sections.includes(x)) && !aged) return e;
    const document = (await this.store.document(e)) ?? {};
    for (const section of unwanted) delete document[section];
    const { since, ...rest } = e;
    if (since === undefined || !uses.includes("history")) return this.#save({ ...rest, uses }, document, undefined, e);
    const held = (await this.store.history(e)) ?? historyOf(undefined);
    const [history, from] = this.#trimmed(historyWithout(held, unwanted), since, days);
    return this.#save({ ...rest, uses, since: from }, document, history, e);
  }

  /** A time, `days` ago, to the minute. */
  #minute(days = 0): string {
    return `${new Date(this.now().getTime() - days * DAY_MS).toISOString().slice(0, 17)}00Z`;
  }

  /** The first day a history of `days` holds; undefined without a limit. */
  #firstDay(days: number | null): string | undefined {
    return days === null ? undefined : this.#minute(Math.min(days, DAYS_MOST)).slice(0, 10);
  }

  /** The history and its first day, without what is older than `days` (L-5.10-36). */
  #trimmed(history: TelemetryHistory, since: string, days: number | null): [TelemetryHistory, string] {
    const first = this.#firstDay(days);
    if (first === undefined) return [history, since];
    const play = Object.entries(history.play).filter(([week]) => (weekStart(week) ?? "") >= first);
    return [
      { changes: history.changes.filter((c) => c.day >= first), play: Object.fromEntries(play) },
      since > first ? since : first,
    ];
  }

  async #drop(e: StoredTelemetry, ended?: string): Promise<void> {
    if (e.uses.includes("messages")) await this.#accounts.unchosen?.(e);
    await this.store.drop(e, ended);
  }

  /** Keeps an entry in place of `was`. */
  async #save(
    entry: StoredTelemetry,
    document: Doc,
    history: TelemetryHistory | undefined,
    was: StoredTelemetry | undefined,
  ): Promise<StoredTelemetry> {
    if (was?.uses.includes("messages") && !entry.uses.includes("messages")) await this.#accounts.unchosen?.(was);
    const { rankingsAccounts: told, ...rest } = entry;
    const measured = {
      ...rest,
      ...(told !== undefined && entry.uses.includes("rankings") ? { rankingsAccounts: told } : {}),
      sections: SECTIONS.filter((s) => Object.hasOwn(document, s)),
      size: utf8Length(JSON.stringify(document)),
      historySize: history !== undefined ? utf8Length(JSON.stringify(history)) : 0,
    };
    return this.store.save(measured, document, history);
  }

  // Reading.

  /** The account's entries, or everyone's, the last received first; with `use`, those it is in effect for. */
  async entries(of: { user?: string; use?: string } = {}): Promise<StoredTelemetry[]> {
    const { user, use } = of;
    const found = await this.#alone(async () => {
      if (user !== undefined) return this.#of(user);
      await this.#sweep();
      return [...(await this.store.entries())].reverse();
    });
    return use === undefined ? found : found.filter((e) => e.uses.includes(use));
  }

  async entry(key: TelemetryKey): Promise<StoredTelemetry | undefined> {
    return this.#alone(() => this.#find(key));
  }

  /**
   * The document kept, as it would be sent, its uses those in effect; undefined without such an entry, or, with `use`,
   * when it is not in effect, and for `rankings` what that use reads (L-5.10-44). Without `use`, it is for the account
   * itself alone.
   */
  async document(key: TelemetryKey, of: { use?: string } = {}): Promise<Doc | undefined> {
    return this.#alone(async () => {
      const e = await this.#find(key);
      if (e === undefined || (of.use !== undefined && !e.uses.includes(of.use))) return undefined;
      const kept = (await this.store.document(e)) ?? {};
      if (of.use !== undefined) for (const section of unread([of.use])) delete kept[section];
      return {
        consent: e.consent,
        uses: [...e.uses],
        refused: [...e.refused],
        ...(e.since !== undefined ? { history_days: e.historyDays } : {}),
        ...(e.rankingsAccounts !== undefined ? { rankings_accounts: e.rankingsAccounts } : {}),
        ...kept,
      };
    });
  }

  /**
   * The history of a console for an app; undefined when there is none, or, with `use` (`view`, `statistics` or
   * `messages`), when that is not in effect; the rankings read none. Without `use`, it is for the account itself alone
   * (L-5.10-39).
   */
  async history(key: TelemetryKey, of: { use?: string } = {}): Promise<TelemetryHistory | undefined> {
    return this.#alone(async () => {
      const e = await this.#find(key);
      if (e?.since === undefined || of.use === "rankings" || (of.use !== undefined && !e.uses.includes(of.use)))
        return undefined;
      return this.store.history(e);
    });
  }

  /**
   * Gives to `write` those of an account's `entries` that a message may still be chosen by, as they stand now: the use
   * `messages` is in effect, under the agreement they were read with. None stops until `write` settles, so that a
   * message is written whole before, or not for it (L-5.9-51). `write` must not wait for another method of this class,
   * which would wait for it.
   */
  async chosen<T>(
    user: string,
    entries: readonly StoredTelemetry[],
    write: (chosen: StoredTelemetry[]) => Promise<T>,
  ): Promise<T> {
    return this.#alone(async () => {
      const now = await this.#of(user);
      return write(
        now.filter((e) => e.uses.includes("messages") && entries.some((a) => sameKey(a, e) && a.consent === e.consent)),
      );
    });
  }

  /** An entry as its account reads it. */
  entryDoc(e: StoredTelemetry): Doc {
    return {
      platform: e.platform,
      console: e.console,
      homebrew: e.homebrew,
      received: e.received,
      size: e.size,
      device: e.device,
      device_id: e.deviceId,
      uses: [...e.uses],
      sections: [...e.sections],
      refused: [...e.refused],
      stopped: [...e.stopped],
      ...(e.since !== undefined
        ? { history: { since: e.since, days: shorter(e.historyDays, this.#settings.historyDays) } }
        : {}),
    };
  }

  // The rankings.

  /**
   * The rankings of the week, as the settings show them; undefined without the use `rankings`. They are counted the
   * first time they are asked for in a week and kept until the next (L-5.10-54), but counted again when the owner
   * raised the number of accounts; a lower one waits for the next week, and people agree to it first.
   *
   * `library` holds the only games ranked. `downloads(first, users)` gives what these accounts downloaded since that day
   * (YYYY-MM-DD), and is asked only of those who agreed to it (L-5.10-41); undefined when the activity does not go back
   * that far. It must not wait for another method of this class, which would wait for it. LanternApp.rankings() gives
   * both.
   */
  async rankings(
    library: Iterable<NamedGame>,
    downloads: (first: string, users: readonly string[]) => Maybe<Iterable<GameDownload> | undefined> = () => undefined,
  ): Promise<Rankings | undefined> {
    return this.#alone(async () => {
      const s = this.#settings;
      if (!s.uses.includes("rankings")) {
        await this.#sweepWhenDue();
        return undefined;
      }
      const today = this.#minute().slice(0, 10);
      const weeks = periodOf(today);
      let kept = rankingsOf(await this.store.rankings());
      if (kept?.period.join() !== [weeks[0], weeks.at(-1)].join() || kept.accounts < s.rankingsAccounts) {
        await this.#sweep();
        const shared = await this.#shared();
        const users = new Set(shared.filter((x) => x.uses.includes("downloads")).map((x) => x.account));
        const found = await downloads(weekStart(weeks[0]) as string, [...users]);
        kept = countRankings(shared, s.rankingsAccounts, today, library, found);
        await this.store.keepRankings(rankingsDoc(kept));
      }
      const readable: Record<string, boolean> = {
        "most-played": s.sections.includes("play"),
        rising: s.sections.includes("play"),
        "most-installed": s.sections.includes("apps"),
        "most-downloaded": s.uses.includes("downloads"),
      };
      const hidden = new Set(s.unranked.map(gameKey));
      const shown = s.rankings.flatMap((kind): [string, Game[]][] => {
        const games = readable[kind] ? kept.kinds[kind] : undefined;
        return games !== undefined ? [[kind, games.filter((g) => !hidden.has(gameKey(g)))]] : [];
      });
      return { ...kept, kinds: Object.fromEntries(shown) };
    });
  }

  /** What the consoles sent for the rankings. */
  async #shared(): Promise<Shared[]> {
    const out: Shared[] = [];
    for (const e of await this.store.entries()) {
      if (!e.uses.includes("rankings")) continue;
      const { play, apps } = (await this.store.document(e)) ?? {};
      const { user: account, platform, console: id, deviceId, uses, rankingsAccounts } = e;
      out.push({ account, platform, console: id, deviceId, uses, rankingsAccounts, play, apps });
    }
    return out;
  }

  // Writing.

  /**
   * Keeps a document that telemetry.read() gave, in place of the one before: its entry, and whether it is the first.
   * HttpProblem for one that is not taken, and what was kept stays.
   */
  async put(
    key: TelemetryKey,
    doc: ReturnType<typeof read>,
    from: TelemetrySender,
  ): Promise<[StoredTelemetry, boolean]> {
    return this.#alone(async () => {
      const s = this.#settings;
      const { user, console: id, homebrew } = key;
      // Gone since its request came.
      if (!(await this.#accounts.devices(user)).has(from.deviceId))
        throw unauthorized("Unknown, revoked or expired token.", true);
      const mine = await this.#of(user);
      const old = mine.find((e) => sameKey(e, key));
      // L-5.10-31
      if ((await this.store.ended(key)) === doc.consent)
        throw new HttpProblem(
          410,
          "gone",
          "Its user stopped this telemetry: nothing more is taken until they agree again.",
        );
      const stopped = old?.consent === doc.consent ? old.stopped : [];
      const uses = inEffect(
        doc.uses.filter((u) => !stopped.includes(u)),
        s,
        doc.rankings_accounts,
      );
      // L-5.10-23
      if (uses.length === 0)
        throw new HttpProblem(403, "forbidden", "This server makes none of these uses of telemetry.");
      if (old === undefined && mine.length >= s.entries)
        throw new HttpProblem(
          413,
          "too_large",
          `This account has ${s.entries} entries of telemetry here: stop one first.`,
        );
      const given = doc as unknown as Doc;
      const document: Doc = { app: doc.app };
      for (const section of s.sections)
        if (given[section] !== undefined && !stopped.includes(section) && needed(uses).includes(section))
          document[section] = given[section];
      const entry: StoredTelemetry = {
        user,
        console: id,
        homebrew,
        platform: from.platform,
        consent: doc.consent,
        received: this.#minute(),
        device: from.device,
        deviceId: from.deviceId,
        uses,
        sections: [],
        refused: doc.refused.filter((x) => s.sections.includes(x)),
        stopped,
        size: 0,
        historyDays: uses.includes("history") ? (doc.history_days ?? null) : null,
        historySize: 0,
        ...(doc.rankings_accounts !== undefined ? { rankingsAccounts: doc.rankings_accounts } : {}),
        seq: 0,
      };
      if (!uses.includes("history")) return [await this.#save(entry, document, undefined, old), old === undefined];
      const [history, since] = await this.#historyWith(old, entry, document);
      return [await this.#save({ ...entry, since }, document, history, old), old === undefined];
    });
  }

  /**
   * The history with what changed since the last document, dated by the day this one came (L-5.10-38), and its first
   * day. It starts from nothing after a document without it (L-5.10-37).
   */
  async #historyWith(
    old: StoredTelemetry | undefined,
    entry: StoredTelemetry,
    document: Doc,
  ): Promise<[TelemetryHistory, string]> {
    const day = this.#minute().slice(0, 10);
    const kept = old?.since !== undefined ? await this.store.history(old) : undefined;
    const before = kept !== undefined ? ((await this.store.document(entry)) ?? {}) : {};
    // Refused or read no more, a section goes from the history too.
    const out = [...entry.refused, ...unread(entry.uses)];
    const had = historyWithout(kept ?? historyOf(undefined), out);
    const changes = [...had.changes];
    for (const part of PARTS) {
      if (out.includes(part)) continue;
      if (document[part] === undefined) {
        if (before[part] !== undefined) changes.push({ day, part, known: false }); // not known is no change (L-5.10-16)
        continue;
      }
      const [was, now] = [itemsOf(part, before[part]), itemsOf(part, document[part])];
      for (const item of [...new Set([...was.keys(), ...now.keys()])].sort()) {
        const [a, b] = [was.get(item), now.get(item)];
        if (a !== undefined && b !== undefined && canonicalJson(a) === canonicalJson(b)) continue;
        changes.push({
          day,
          part,
          ...(a !== undefined ? { before: a } : {}),
          ...(b !== undefined ? { after: b } : {}),
        });
      }
    }
    const weeks = new Map([...Object.entries(had.play), ...weeksOver(document["play"])]);
    const play = Object.fromEntries([...weeks].sort(([a], [b]) => (a < b ? -1 : 1)));
    const since = kept !== undefined && old?.since !== undefined ? old.since : day;
    return this.#trimmed({ changes, play }, since, shorter(entry.historyDays, this.#settings.historyDays));
  }

  // Stopping.

  /**
   * Stops one entry, or all of the account's: erased, and only the agreement that ended is remembered, so that a
   * console asleep does not put it back (L-5.10-29).
   */
  async stop(user: string, only?: Omit<TelemetryKey, "user">): Promise<void> {
    await this.#alone(async () => {
      for (const e of await this.#of(user))
        if (only === undefined || sameKey(e, { ...only, user })) await this.#drop(e, e.consent);
    });
  }

  /** Stops a use or a section, and erases what was kept for it alone (L-5.10-28); false without such an entry. */
  async stopChoice(key: TelemetryKey, choice: string): Promise<boolean> {
    return this.#alone(async () => {
      const e = await this.#find(key);
      if (e === undefined) return false;
      const uses = inEffect(
        e.uses.filter((u) => u !== choice),
        this.#settings,
        e.rankingsAccounts,
      );
      if (e.uses.includes(choice) && uses.length === 0) {
        await this.#drop(e, e.consent);
        return true;
      }
      const document = (await this.store.document(e)) ?? {};
      let history = uses.includes("history") ? await this.store.history(e) : undefined;
      const over = SECTIONS.filter((s) => s === choice || !needed(uses).includes(s));
      for (const section of over) delete document[section];
      if (history !== undefined) history = historyWithout(history, over);
      const { since, ...rest } = e;
      const stopped = e.stopped.includes(choice) ? e.stopped : [...e.stopped, choice];
      await this.#save(
        { ...rest, uses, stopped, ...(history !== undefined && since !== undefined ? { since } : {}) },
        document,
        history,
        e,
      );
      return true;
    });
  }

  /** A device signed out or was revoked: what it sent last goes, as if all was stopped (L-5.10-33). */
  async deviceGone(user: string, deviceId: string): Promise<void> {
    await this.#alone(async () => {
      for (const e of await this.store.entries(user)) if (e.deviceId === deviceId) await this.#drop(e, e.consent);
    });
  }

  /** An account deleted (SPEC.md § 5.7): even what it stopped. */
  async forget(user: string): Promise<void> {
    await this.#alone(async () => this.store.forget(user));
  }
}
