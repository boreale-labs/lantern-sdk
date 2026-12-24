/**
 * Telemetry (SPEC.md § 5.10): what a console tells a server about itself, once its user agreed to it.
 *
 * For an app, before it sends anything: plan() says what to ask its user and what may leave, from what the server
 * announces and from the `Agreement` the app keeps; document() makes what is sent, of what was agreed to and of
 * nothing else. For whoever reads a document, minutesPlayed() tells what is not known from 0, and read() checks one as
 * a server must. The client's calls are LanternClient.sendTelemetry() and its neighbours; a server's side is in
 * server/telemetry.ts.
 */

import { DocumentError, isObject, type JSONObject, SCHEMA } from "./base.ts";
import { randomBytes, toBase64Url, utf8Length } from "./bytes.ts";
import { NewerSchema } from "./errors.ts";
import type {
  ClientApp,
  Handshake,
  HandshakeTelemetry,
  Section,
  Telemetry,
  TelemetryApp,
  TelemetryEntry,
  TelemetryHomebrew,
  TelemetryPlay,
  TelemetrySystem,
  TelemetryTransfers,
} from "./generated/models.ts";
import { CAUSES, LINKS, STORAGES, WEEKS as TRANSFER_WEEKS } from "./transfers.ts";
import { CORE_ID, HOMEBREW_ID, WORD } from "./vocabulary.ts";
import { dayAt, weekOf, weekOfUtc } from "./weeks.ts";

export { weekOf, weekOfUtc };

/**
 * The sections and the uses this library knows, in the specification's order: a client neither sends nor agrees to
 * another (L-5.10-4).
 */
export const SECTIONS = ["system", "apps", "homebrew", "play", "transfers"] as const;
export const USES = ["view", "statistics", "messages", "rankings", "downloads", "history"] as const;
/** One of these at least: `downloads` and `history` only add to them. */
export const MAIN_USES = ["view", "statistics", "messages", "rankings"] as const;
/**
 * All that the use `rankings` reads of a document: accepted alone, nothing else leaves nor is kept (L-5.10-44,
 * L-5.10-45).
 */
export const RANKED_SECTIONS = ["apps", "play"] as const;
/** The `kind` of a section that is a ranking (SPEC.md § 6.5), in the specification's order. */
export const RANKINGS = ["most-played", "rising", "most-installed", "most-downloaded"] as const;
/** The weeks a document covers at most. */
export const WEEKS = 12;
/** The minutes of a week. */
export const WEEK_MINUTES = 7 * 24 * 60;
/** The form of a `consent`, of a console's id, and of a word of a profile (a model, a modified system). */
export const CONSENT = /^[A-Za-z0-9_-]{16,64}$/;
export const CONSOLE_ID = /^[A-Za-z0-9_-]{22,64}$/;
const TOKEN = /^[a-z0-9][a-z0-9-]{0,31}$/;
const WEEK = /^([0-9]{4})-W([0-9]{2})$/;
const CONTROL = /\p{Cc}/u;
const DAY_MS = 86_400_000;

/** Whether one of MAIN_USES is among `uses`: without one, nothing may be sent nor kept. */
export function hasMainUse(uses: readonly string[]): boolean {
  return MAIN_USES.some((use) => uses.includes(use));
}

/** The sections that these uses read: RANKED_SECTIONS for `rankings` without view, statistics nor messages. */
export function needed(uses: readonly string[]): readonly string[] {
  const main = MAIN_USES.filter((use) => uses.includes(use));
  return main.length === 1 && main[0] === "rankings" ? RANKED_SECTIONS : SECTIONS;
}

/**
 * Which of RANKINGS a section is, for an app that shows it under its own words, its first app being the first of the
 * list; undefined for any other, a kind of a later version included: a shelf like another, with its title (L-6.5-2).
 * Keep the order of its `apps` in both cases (L-6.5-1).
 */
export function rankingOf(section: Section): (typeof RANKINGS)[number] | undefined {
  return RANKINGS.find((kind) => kind === section.kind);
}

// Weeks.

/** The Monday of a week such as `2026-W52`, as a day (`2026-12-21`); undefined when there is no such week. */
export function weekStart(week: unknown): string | undefined {
  const m = typeof week === "string" ? WEEK.exec(week) : null;
  if (m === null || Number(m[1]) < 1) return undefined;
  const monday = dayAt(Number(m[1]), 1, 4); // always in the first week
  monday.setUTCDate(monday.getUTCDate() + 1 - (monday.getUTCDay() || 7) + 7 * (Number(m[2]) - 1));
  return weekOfUtc(monday) === week ? monday.toISOString().slice(0, 10) : undefined;
}

/** The weeks from one to another, both included, in order; none when either is not a week. */
export function weeksBetween(first: unknown, last: unknown): string[] {
  const [start, end] = [weekStart(first), weekStart(last)];
  const out: string[] = [];
  if (start === undefined || end === undefined) return out;
  for (let at = Date.parse(start); at <= Date.parse(end); at += 7 * DAY_MS) out.push(weekOfUtc(new Date(at)));
  return out;
}

/** The minutes of a game in a week, undefined when they are not known; `whole` is false when the week is covered in part only. */
export interface Played {
  minutes: number | undefined;
  whole: boolean;
}

/**
 * What a document says of a game in a week. A week it does not cover is not known: never show it nor count it as 0
 * (L-5.10-17).
 */
export function minutesPlayed(document: Telemetry, titleId: string, week: string): Played {
  const { play } = document;
  const [day, first, last] = [week, play?.first_week, play?.last_week].map(weekStart);
  if (play === undefined || day === undefined || first === undefined || last === undefined || day < first || day > last)
    return { minutes: undefined, whole: false };
  const weeks = play.titles.find((t) => t.title_id === titleId)?.weeks ?? {};
  return { minutes: weeks[week] ?? 0, whole: !(play.partial ?? []).includes(week) };
}

// A document, checked.

type Good = (value: unknown) => boolean;
type Doc = Record<string, unknown>;

const upTo =
  (top: number): Good =>
  (v) =>
    Number.isSafeInteger(v) && (v as number) >= 0 && (v as number) <= top;
const integer = upTo(Number.MAX_SAFE_INTEGER);
const positive: Good = (v) => integer(v) && v !== 0;
const text =
  (limit: number): Good =>
  (v) =>
    typeof v === "string" && v.trim() !== "" && utf8Length(v) <= limit && !CONTROL.test(v);
const matches =
  (pattern: RegExp): Good =>
  (v) =>
    typeof v === "string" && pattern.test(v);
const isList: Good = (v) => Array.isArray(v);
const isWeek: Good = (v) => weekStart(v) !== undefined;
/** Days a history is kept, null without a limit. */
const isDays: Good = (v) => v === null || integer(v);
const [version, name] = [text(64), text(512)];

/** The members of `value` the specification defines, checked; the others are dropped (L-5.10-21). */
function fields(
  value: unknown,
  where: string,
  required: Readonly<Record<string, Good>>,
  optional: Readonly<Record<string, Good>> = {},
): Doc {
  if (!isObject(value)) throw new DocumentError("not an object", where);
  const out: Doc = {};
  for (const [key, good] of Object.entries({ ...required, ...optional })) {
    const member = Object.hasOwn(value, key) ? value[key] : undefined;
    if (member === undefined) {
      if (Object.hasOwn(required, key)) throw new DocumentError(`no ${key}`, where);
    } else if (!good(member)) throw new DocumentError("not of the form of SPEC.md § 5.10", `${where}.${key}`);
    else out[key] = member;
  }
  return out;
}

function list(value: unknown, where: string, limit?: number): unknown[] {
  if (!Array.isArray(value) || (limit !== undefined && value.length > limit))
    throw new DocumentError(`not a list${limit !== undefined ? ` of ${limit} at most` : ""}`, where);
  return value;
}

function words(value: unknown, where: string): string[] {
  const out = list(value, where, 32);
  if (!out.every(matches(WORD)) || new Set(out).size !== out.length)
    throw new DocumentError("not lower-case words, each once", where);
  return [...(out as string[])];
}

function once(ids: readonly unknown[], where: string, what: string): void {
  if (new Set(ids).size !== ids.length) throw new DocumentError(`${what} twice`, where);
}

function readSystem(value: unknown, where: string): Doc {
  const out = fields(value, where, {}, { model: matches(TOKEN), version, custom: isObject, modules: isList });
  if (out["custom"] !== undefined)
    out["custom"] = fields(out["custom"], `${where}.custom`, { name: matches(TOKEN) }, { version });
  if (out["modules"] !== undefined)
    out["modules"] = list(out["modules"], `${where}.modules`, 64).map((m, i) =>
      fields(m, `${where}.modules[${i}]`, { name }, { id: matches(HOMEBREW_ID), version }),
    );
  return out;
}

function readApps(value: unknown, where: string): Doc[] {
  const required = {
    title_id: matches(CORE_ID),
    app_id: matches(CORE_ID),
    type: matches(WORD),
    version_code: integer,
  };
  const out = list(value, where).map((a, i) => fields(a, `${where}[${i}]`, required, { version_name: version }));
  once(
    out.map((a) => a["app_id"]),
    where,
    "an app_id",
  );
  return out;
}

function readHomebrew(value: unknown, where: string): Doc[] {
  const optional = {
    id: matches(HOMEBREW_ID),
    name,
    version,
    build: integer,
    source: (v: unknown) => v === "server" || v === "manual",
  };
  const out = list(value, where).map((h, i) => fields(h, `${where}[${i}]`, {}, optional));
  if (out.some((h) => h["id"] === undefined && h["name"] === undefined))
    throw new DocumentError("a homebrew has its id or, without one, its name", where);
  return out;
}

function readPlay(value: unknown, where: string): Doc {
  const out = fields(value, where, { first_week: isWeek, last_week: isWeek, titles: isList }, { partial: isList });
  const [first, last] = [weekStart(out["first_week"]) ?? "", weekStart(out["last_week"]) ?? ""];
  const long = Date.parse(last) - Date.parse(first);
  if (!(long >= 0 && long < WEEKS * 7 * DAY_MS))
    throw new DocumentError(`covers 1 to ${WEEKS} weeks, first_week to last_week`, where);
  const covered: Good = (week) => {
    const day = weekStart(week);
    return day !== undefined && first <= day && day <= last;
  };
  const partial = list(out["partial"] ?? [], `${where}.partial`);
  if (!partial.every(covered)) throw new DocumentError("a week that play does not cover", `${where}.partial`);
  once(partial, `${where}.partial`, "a week");
  const minutes = upTo(WEEK_MINUTES);
  const titles = list(out["titles"], `${where}.titles`).map((t, i) => {
    const at = `${where}.titles[${i}]`;
    const title = fields(t, at, { title_id: matches(CORE_ID), weeks: isObject });
    const weeks = title["weeks"] as Doc;
    if (!Object.entries(weeks).every(([week, n]) => covered(week) && minutes(n)))
      throw new DocumentError(`minutes, ${WEEK_MINUTES} at most, by week that play covers`, `${at}.weeks`);
    return { ...title, weeks: { ...weeks } };
  });
  once(
    titles.map((t) => (t as Doc)["title_id"]),
    `${where}.titles`,
    "a title_id",
  );
  return { ...out, titles };
}

/**
 * A cause this library does not know is left out, with a group of a link or a storage it does not know, and the rest is
 * taken (L-5.10-63).
 */
function readTransfers(value: unknown, where: string): Doc {
  const out = fields(value, where, { first_week: isWeek, last_week: isWeek, groups: isList });
  const [first, last] = [weekStart(out["first_week"]) ?? "", weekStart(out["last_week"]) ?? ""];
  const long = Date.parse(last) - Date.parse(first);
  if (!(long >= 0 && long < TRANSFER_WEEKS * 7 * DAY_MS))
    throw new DocumentError(`covers 1 to ${TRANSFER_WEEKS} weeks, first_week to last_week`, where);
  const known = (words: readonly string[], word: unknown): boolean =>
    word === undefined || words.includes(word as string);
  const groups: Doc[] = [];
  for (const [i, g] of list(out["groups"], `${where}.groups`).entries()) {
    const at = `${where}.groups[${i}]`;
    const group = fields(
      g,
      at,
      { downloads: positive, rate: positive, slowed_by: isObject },
      { link: matches(WORD), storage: matches(WORD), bars: upTo(3) },
    );
    if (!known(LINKS, group["link"]) || !known(STORAGES, group["storage"])) continue;
    if (group["bars"] !== undefined && group["link"] !== "wifi")
      throw new DocumentError("bars goes with the link wifi alone", at);
    const slowed = Object.entries(group["slowed_by"] as Doc);
    if (!slowed.every(([cause, n]) => WORD.test(cause) && positive(n)))
      throw new DocumentError("a number of downloads, 1 or more, by cause", `${at}.slowed_by`);
    const causes = slowed.filter(([cause]) => known(CAUSES, cause)) as [string, number][];
    if (causes.reduce((sum, [, n]) => sum + n, 0) > (group["downloads"] as number))
      throw new DocumentError("more downloads than the group has", `${at}.slowed_by`);
    groups.push({ ...group, slowed_by: Object.fromEntries(causes) });
  }
  once(
    groups.map((g) => `${g["link"]} ${g["storage"]}`),
    `${where}.groups`,
    "a link and storage",
  );
  return { ...out, groups };
}

const READERS = {
  system: readSystem,
  apps: readApps,
  homebrew: readHomebrew,
  play: readPlay,
  transfers: readTransfers,
} as const;

/**
 * What a telemetry document says, checked as a server must (L-5.10-20) and without what SPEC.md § 5.10 does not define
 * (L-5.10-21), its `schema` with them; DocumentError otherwise.
 */
export function read(doc: unknown): Omit<Telemetry, "schema"> & { refused: string[] } {
  const where = "telemetry";
  const out = fields(doc, where, { consent: matches(CONSENT), uses: isList, app: isObject }, { refused: isList });
  const given = doc as Doc;
  const uses = words(out["uses"], `${where}.uses`);
  if (!hasMainUse(uses))
    throw new DocumentError("one of view, statistics, messages and rankings at least", `${where}.uses`);
  out["uses"] = uses;
  if (uses.includes("history")) {
    const days = given["history_days"];
    if (!isDays(days) || days === 0)
      throw new DocumentError(
        "history needs the days its user was told, or null without a limit",
        `${where}.history_days`,
      );
    out["history_days"] = days;
  }
  if (uses.includes("rankings")) {
    const accounts = given["rankings_accounts"];
    if (!positive(accounts))
      // L-5.10-48
      throw new DocumentError("rankings needs the number of accounts its user was told", `${where}.rankings_accounts`);
    out["rankings_accounts"] = accounts;
  }
  const refused = words(out["refused"] ?? [], `${where}.refused`);
  out["refused"] = refused;
  out["app"] = fields(out["app"], `${where}.app`, { name, version: name });
  for (const section of SECTIONS) {
    if (!Object.hasOwn(given, section) || given[section] === undefined) continue;
    if (refused.includes(section)) throw new DocumentError("both sent and refused", `${where}.${section}`);
    out[section] = READERS[section](given[section], `${where}.${section}`);
  }
  return out as unknown as ReturnType<typeof read>;
}

// The agreement.

/** 128 random bits, in base64url. */
function drawn(): string {
  return toBase64Url(randomBytes(16));
}

/**
 * A console's id (L-5.10-19), of 128 random bits. Draw one for each server and each account of it, never from the
 * hardware nor from the account, and keep it; the apps of one author may share it on one console.
 */
export function newConsoleId(): string {
  return drawn();
}

/** Whether a history of `a` days is longer than one of `b`, null being no limit. */
export function longer(a: number | null, b: number | null): boolean {
  return b !== null && (a === null || a > b);
}

/**
 * Sections and uses; `historyDays` counts only with the use `history`: the days it is kept, null without a limit, which
 * the screen says so (L-5.10-35). `rankingsAccounts` is there with the use `rankings`: how many accounts a game needs to
 * be in a list that every user of the server sees. The screen says both, and at 1 or 2 that others may guess who plays
 * (L-5.10-58).
 */
export interface Choice {
  readonly sections: readonly string[];
  readonly uses: readonly string[];
  readonly historyDays: number | null;
  readonly rankingsAccounts?: number | undefined;
}

const NOTHING: Choice = Object.freeze({ sections: [], uses: [], historyDays: 0, rankingsAccounts: undefined });

/**
 * What a user agreed to, for one server, one account and one app: what the app keeps, and nobody else's (L-5.10-13).
 * `told` is what the screen named, `sections` and `uses` what they accepted of it, `consent` the word drawn when they
 * did; the days of a history are 0 when there is none, null without a limit; the accounts of the rankings are undefined
 * when there is none.
 *
 * Made by `Plan.answered()`, and changed by `without()`, `taking()` and `ended()`: an agreement never grows otherwise.
 * Forget it when the user signs out (§ 5.10): pairing again asks again.
 */
export class Agreement implements Choice {
  readonly consent: string | undefined;
  readonly told: Choice;
  readonly sections: readonly string[];
  readonly uses: readonly string[];
  readonly historyDays: number | null;
  readonly rankingsAccounts: number | undefined;

  constructor(of: Partial<Choice> & { consent?: string | undefined; told?: Choice } = {}) {
    this.consent = of.consent;
    this.told = of.told ?? NOTHING;
    this.sections = of.sections ?? [];
    this.uses = of.uses ?? [];
    this.historyDays = of.historyDays === undefined ? 0 : of.historyDays;
    this.rankingsAccounts = of.rankingsAccounts;
  }

  /**
   * Its user stopped these uses or sections: they are not asked again. Tell the server too, before anything else is
   * sent: LanternClient.stopTelemetry() (L-5.10-11, L-5.10-12).
   */
  without(...choices: readonly string[]): Agreement {
    const uses = this.uses.filter((u) => !choices.includes(u));
    return new Agreement({
      consent: this.consent,
      told: this.told,
      sections: this.sections.filter((s) => !choices.includes(s)),
      uses,
      historyDays: uses.includes("history") ? this.historyDays : 0,
      rankingsAccounts: uses.includes("rankings") ? this.rankingsAccounts : undefined,
    });
  }

  /** Its user stopped it all, here or elsewhere: the server's `410` says so (Gone, L-5.10-32). */
  ended(): Agreement {
    return this.without(...this.sections, ...this.uses);
  }

  /** With what its user stopped at the server, as the entry says: their own choice too (L-5.10-32). */
  taking(entry: TelemetryEntry): Agreement {
    return this.without(...entry.stopped);
  }

  /** To keep it, on the device: JSON.stringify() calls it. */
  toJSON(): JSONObject {
    const { consent, told, sections, uses, historyDays, rankingsAccounts } = this;
    return {
      schema: SCHEMA,
      told: {
        sections: [...told.sections],
        uses: [...told.uses],
        ...(told.historyDays !== 0 ? { history_days: told.historyDays } : {}),
        ...(told.rankingsAccounts !== undefined ? { rankings_accounts: told.rankingsAccounts } : {}),
      },
      sections: [...sections],
      uses: [...uses],
      ...(consent !== undefined ? { consent } : {}),
      ...(uses.includes("history") ? { history_days: historyDays } : {}),
      ...(uses.includes("rankings") && rankingsAccounts !== undefined ? { rankings_accounts: rankingsAccounts } : {}),
    };
  }

  /**
   * What toJSON() gave; DocumentError otherwise. NewerSchema for what a newer version wrote: nothing is agreed then,
   * and it is not to be written over.
   */
  static fromJSON(data: unknown): Agreement {
    const where = "agreement";
    const schema = isObject(data) ? data["schema"] : undefined;
    if (Number.isInteger(schema) && (schema as number) > SCHEMA)
      throw new NewerSchema("telemetry agreement", schema as number);
    const doc = fields(
      data,
      where,
      { told: isObject, sections: isList, uses: isList },
      { schema: integer, consent: matches(CONSENT), history_days: isDays, rankings_accounts: positive },
    );
    const told = fields(
      doc["told"],
      `${where}.told`,
      { sections: isList, uses: isList },
      { history_days: isDays, rankings_accounts: positive },
    );
    const days = (value: unknown, absent: number | null): number | null =>
      value === undefined ? absent : (value as number | null);
    const historyDays = days(doc["history_days"], 0);
    const rankingsAccounts = doc["rankings_accounts"] as number | undefined;
    return new Agreement({
      consent: doc["consent"] as string | undefined,
      told: {
        sections: words(told["sections"], `${where}.told.sections`),
        uses: words(told["uses"], `${where}.told.uses`),
        historyDays: days(told["history_days"], historyDays),
        rankingsAccounts: (told["rankings_accounts"] as number | undefined) ?? rankingsAccounts,
      },
      sections: words(doc["sections"], `${where}.sections`),
      uses: words(doc["uses"], `${where}.uses`),
      historyDays,
      rankingsAccounts,
    });
  }
}

function ordered(every: readonly string[], ...some: (readonly string[])[]): string[] {
  return every.filter((x) => some.some((of) => of.includes(x)));
}

/**
 * What plan() found: `ask`, what to ask the user, undefined when there is nothing to; `send`, what may leave, undefined
 * when nothing may; `refused`, the sections the server wants that they were asked for and refused.
 */
export class Plan {
  readonly ask: Choice | undefined;
  readonly send: Choice | undefined;
  readonly refused: readonly string[];
  readonly agreed: Agreement;

  constructor(of: {
    ask: Choice | undefined;
    send: Choice | undefined;
    refused: readonly string[];
    agreed: Agreement;
  }) {
    this.ask = of.ask;
    this.send = of.send;
    this.refused = of.refused;
    this.agreed = of.agreed;
  }

  /**
   * The agreement once the user answered what `ask` named: with `sections` and `uses`, what they accepted of it; with
   * neither, they refused, and are not asked again (L-5.10-9). What they agreed to before stands.
   *
   * The screen names the server, each section, each use, how long a history is kept, who reads it, and for the rankings
   * that every user sees them and how many accounts a game needs (L-5.10-58); no choice is shown as already made; and
   * refusing is on it too, in one act, with the same weight (L-5.10-6 to L-5.10-8).
   */
  answered(accepted: { sections?: readonly string[]; uses?: readonly string[] } = {}): Agreement {
    const { ask, agreed: old } = this;
    const { sections = [], uses = [] } = accepted;
    if (ask === undefined) throw new RangeError("there was nothing to ask");
    if (!sections.every((s) => ask.sections.includes(s)) || !uses.every((u) => ask.uses.includes(u)))
      throw new RangeError("only what the user was asked can be agreed to");
    return new Agreement({
      // Drawn each time they agree to something, and only then (L-5.10-14).
      consent: sections.length > 0 || uses.length > 0 ? drawn() : old.consent,
      told: {
        sections: ordered(SECTIONS, old.told.sections, ask.sections),
        uses: ordered(USES, old.told.uses, ask.uses),
        historyDays: ask.uses.includes("history") ? ask.historyDays : old.told.historyDays,
        rankingsAccounts: ask.uses.includes("rankings") ? ask.rankingsAccounts : old.told.rankingsAccounts,
      },
      sections: ordered(SECTIONS, old.sections, sections),
      uses: ordered(USES, old.uses, uses),
      historyDays: uses.includes("history") ? ask.historyDays : old.historyDays,
      rankingsAccounts: uses.includes("rankings") ? ask.rankingsAccounts : old.rankingsAccounts,
    });
  }
}

/**
 * What an app asks its user, and what it may send (L-5.10-4, L-5.10-6, L-5.10-10), from the handshake's `telemetry`,
 * from `limits.telemetry_history_days` (null when it is absent: no limit), from the agreement it kept, none before the
 * first, and from `limits.rankings_accounts` (undefined when it is absent: read as 1, never as a safer number,
 * L-5.10-47). planOf() takes the handshake itself.
 *
 * Rankings of fewer accounts than its user was told are asked again, alone, and left out of what is sent until they
 * answer (L-5.10-50).
 */
export function plan(
  telemetry: HandshakeTelemetry | undefined,
  historyDays: number | null,
  agreed: Agreement = new Agreement(),
  rankingsAccounts = 1,
): Plan {
  const wanted = ordered(SECTIONS, telemetry?.sections ?? []);
  const offered = ordered(USES, telemetry?.uses ?? []);
  const { told } = agreed;
  const refused = wanted.filter((s) => told.sections.includes(s) && !agreed.sections.includes(s));
  if (!hasMainUse(offered)) return new Plan({ ask: undefined, send: undefined, refused, agreed });
  const extended =
    agreed.uses.includes("history") && longer(historyDays, agreed.historyDays) && longer(historyDays, told.historyDays); // not again what they refused
  const fewer =
    agreed.uses.includes("rankings") &&
    (agreed.rankingsAccounts === undefined || rankingsAccounts < agreed.rankingsAccounts);
  const lowered = fewer && (told.rankingsAccounts === undefined || rankingsAccounts < told.rankingsAccounts); // nor this
  const ask: Choice = {
    sections: wanted.filter((s) => !told.sections.includes(s)),
    uses: offered.filter(
      (u) => !told.uses.includes(u) || (u === "history" && extended) || (u === "rankings" && lowered),
    ),
    historyDays,
    rankingsAccounts,
  };
  const uses = offered.filter((u) => agreed.uses.includes(u) && !(u === "rankings" && fewer));
  const send: Choice = {
    sections: wanted.filter((s) => agreed.sections.includes(s) && needed(uses).includes(s)),
    uses,
    historyDays: agreed.historyDays,
    rankingsAccounts: agreed.rankingsAccounts,
  };
  const keeping = ({ rankingsAccounts: accounts, ...c }: Choice): Choice => ({
    ...c,
    historyDays: c.uses.includes("history") ? c.historyDays : 0,
    ...(c.uses.includes("rankings") ? { rankingsAccounts: accounts } : {}),
  });
  return new Plan({
    ask: ask.sections.length > 0 || ask.uses.length > 0 ? keeping(ask) : undefined,
    send: agreed.consent !== undefined && hasMainUse(send.uses) ? keeping(send) : undefined,
    refused,
    agreed,
  });
}

/** plan() for the handshake a client read: nothing is asked nor sent where the family is at 0. */
export function planOf(hello: Handshake, agreed?: Agreement): Plan {
  const offered = (hello.features as Record<string, unknown>)["telemetry"] === SCHEMA;
  const { telemetry_history_days: historyDays, rankings_accounts: accounts } = hello.limits ?? {};
  return plan(offered ? hello.telemetry : undefined, historyDays ?? null, agreed, accounts);
}

/** What an app read of its console, by section. */
export interface TelemetrySections {
  system?: TelemetrySystem | undefined;
  apps?: readonly TelemetryApp[] | undefined;
  homebrew?: readonly TelemetryHomebrew[] | undefined;
  play?: TelemetryPlay | undefined;
  /** What slows the downloads: transfers.section(). */
  transfers?: TelemetryTransfers | undefined;
}

/**
 * The document to send, of what `planned` lets leave and of nothing else: a section given that its user did not agree
 * to, or that the server does not want, is left out. Undefined when nothing may be sent. A section that the app could
 * not read stays undefined, which says that it is not known; one with nothing in it is an empty list (L-5.10-16).
 *
 * DocumentError for what a server would refuse. Never put in it a day or an hour, a user's name or which user played, a
 * serial number, an address, a region, a language or the space left (L-5.10-18).
 */
export function document(planned: Plan, app: ClientApp, sections: TelemetrySections = {}): Telemetry | undefined {
  const { send, refused } = planned;
  const { consent } = planned.agreed;
  if (send === undefined || consent === undefined) return undefined;
  const made: Doc = { consent, uses: send.uses, refused, app };
  if (send.uses.includes("history")) made["history_days"] = send.historyDays;
  if (send.uses.includes("rankings")) made["rankings_accounts"] = send.rankingsAccounts;
  for (const section of SECTIONS) if (send.sections.includes(section)) made[section] = sections[section];
  return { schema: SCHEMA, ...read(made) };
}
