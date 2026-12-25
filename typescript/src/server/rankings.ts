/**
 * The rankings of a server's games (SPEC.md § 5.10, § 6.5): what its accounts play, have and download the most, counted
 * from those who agreed to it, once a week.
 *
 * `countRankings()` is the rule, on plain values; TelemetryRecords.rankings() keeps the week's, and LanternApp gives
 * them as sections. Accounts are counted, never their minutes nor their consoles (L-5.10-51), and what is kept is the
 * order alone: neither who, nor how many, nor how much (L-5.10-53).
 */

import { isObject, type JSONObject } from "../base.ts";
import { type RANKINGS, weekOfUtc, weekStart, weeksBetween } from "../telemetry.ts";
import { caseless } from "../text.ts";

type Doc = Record<string, unknown>;

/** The weeks of a ranking's period, all of them over. */
export const PERIOD_WEEKS = 4;
/** The minutes over the period from which an account counts for a game. */
export const PLAYED_MINUTES = 30;
/** The apps of a ranking, as a caller gets it: with fewer than FEWEST_APPS, it is not given. */
export const FEWEST_APPS = 3;
export const MOST_APPS = 20;
/** What a server's rankings are called until it says otherwise. */
export const RANKING_TITLES: Readonly<Record<(typeof RANKINGS)[number], string>> = {
  "most-played": "Most played",
  rising: "Rising",
  "most-installed": "Most installed",
  "most-downloaded": "Most downloaded",
};
const DAY_MS = 86_400_000;

/** A game. */
export interface Game {
  readonly platform: string;
  readonly titleId: string;
}

/** A game of the server's library, by the name that orders it among its equals. */
export interface NamedGame extends Game {
  readonly name: string;
}

/** What tells a game from another. */
export function gameKey(game: Game): string {
  return `${game.platform}/${game.titleId}`;
}

/** What a console sent, for the rankings. */
export interface Shared {
  readonly account: string;
  readonly platform: string;
  readonly console: string;
  readonly deviceId: string;
  /** Those in effect. */
  readonly uses: readonly string[];
  /** The number of accounts its user was told. */
  readonly rankingsAccounts?: number | undefined;
  /** These sections of its document; undefined when they are not known. */
  readonly play?: unknown;
  readonly apps?: unknown;
}

/** A game that a device of an account downloaded, from its activity (SPEC.md § 5.8). */
export interface GameDownload extends Game {
  readonly account: string;
  readonly deviceId: string;
  /** YYYY-MM-DD, in UTC. */
  readonly day: string;
}

/** The rankings of a week. */
export interface Rankings {
  /** The day of the count, YYYY-MM-DD, in UTC. */
  readonly calculated: string;
  /** The first and the last week counted. */
  readonly period: readonly [first: string, last: string];
  /** How many accounts each game had at least. */
  readonly accounts: number;
  /** By kind, the games in order. */
  readonly kinds: Readonly<Record<string, readonly Game[]>>;
}

/** What a store keeps of rankings. */
export function rankingsDoc(rankings: Rankings): JSONObject {
  const { calculated, period, accounts, kinds } = rankings;
  return {
    calculated,
    period: [...period],
    accounts,
    kinds: Object.fromEntries(
      Object.entries(kinds).map(([kind, games]) => [kind, games.map((g) => [g.platform, g.titleId])]),
    ),
  };
}

/** The rankings that a store kept of `rankingsDoc()`; undefined for anything else, which is counted again. */
export function rankingsOf(kept: unknown): Rankings | undefined {
  if (!isObject(kept)) return undefined;
  const { calculated, period, accounts, kinds } = kept as Doc;
  if (
    typeof calculated !== "string" ||
    !Array.isArray(period) ||
    period.length !== 2 ||
    typeof accounts !== "number" ||
    !isObject(kinds)
  )
    return undefined;
  return {
    calculated,
    period: [String(period[0]), String(period[1])],
    accounts,
    kinds: Object.fromEntries(
      Object.entries(kinds).map(([kind, games]) => [
        kind,
        listed(games).flatMap((g): Game[] =>
          Array.isArray(g) && g.length === 2 ? [{ platform: String(g[0]), titleId: String(g[1]) }] : [],
        ),
      ]),
    ),
  };
}

/**
 * The weeks of the period of what is counted on `day` (YYYY-MM-DD, in UTC), all over by then; with `back`, of the one
 * so many periods before.
 */
export function periodOf(day: string, back = 0): string[] {
  const monday = Date.parse(weekStart(weekOfUtc(new Date(day))) as string);
  return Array.from({ length: PERIOD_WEEKS }, (_, n) =>
    weekOfUtc(new Date(monday - ((back + 1) * PERIOD_WEEKS - n) * 7 * DAY_MS)),
  );
}

function listed(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

/** By game, the accounts that count for it. */
type Counted = Map<string, Set<string>>;

function add(counted: Counted, game: string, account: string): void {
  const accounts = counted.get(game);
  if (accounts === undefined) counted.set(game, new Set([account]));
  else accounts.add(account);
}

/** What the apps of one console tell of its play. */
interface Console {
  readonly account: string;
  /** The minutes of each game, by week. */
  readonly minutes: Map<string, Map<string, number>>;
  /** The weeks that each app covers whole. */
  readonly covered: ReadonlySet<string>[];
}

function consolesOf(shared: readonly Shared[]): Console[] {
  const out = new Map<string, Console>();
  for (const { account, platform, console: id, play } of shared) {
    if (!isObject(play)) continue;
    const { first_week: first, last_week: last, partial, titles } = play as Doc;
    const key = JSON.stringify([account, platform, id]);
    const own: Console = out.get(key) ?? { account, minutes: new Map(), covered: [] };
    out.set(key, own);
    const inPart = listed(partial);
    own.covered.push(new Set(weeksBetween(first, last).filter((week) => !inPart.includes(week))));
    for (const title of listed(titles)) {
      if (!isObject(title) || !isObject(title["weeks"])) continue;
      const game = gameKey({ platform, titleId: String(title["title_id"]) });
      const weeks = own.minutes.get(game) ?? new Map<string, number>();
      own.minutes.set(game, weeks);
      // Two apps of one console tell the same minutes: the greater.
      for (const [week, n] of Object.entries(title["weeks"]))
        if (typeof n === "number") weeks.set(week, Math.max(weeks.get(week) ?? 0, n));
    }
  }
  return [...out.values()];
}

/** By game, the accounts that played it for PLAYED_MINUTES or more in these weeks, all their consoles added up. */
function playersOf(consoles: readonly Console[], weeks: readonly string[]): Counted {
  const sums = new Map<string, Map<string, number>>();
  for (const { account, minutes } of consoles)
    for (const [game, played] of minutes) {
      const accounts = sums.get(game) ?? new Map<string, number>();
      sums.set(game, accounts);
      const sum = weeks.reduce((n, week) => n + (played.get(week) ?? 0), 0);
      accounts.set(account, (accounts.get(account) ?? 0) + sum);
    }
  const out: Counted = new Map();
  for (const [game, accounts] of sums) for (const [who, n] of accounts) if (n >= PLAYED_MINUTES) add(out, game, who);
  return out;
}

/**
 * The rankings counted on `day` (YYYY-MM-DD, in UTC), of the games that `accounts` accounts or more count for
 * (L-5.10-52).
 *
 * Of `shared`, only what has the use `rankings` in effect is read, from a user who was told `accounts` or fewer
 * (L-5.10-49). `library` holds the only games ranked: those that are equal come in the order of their names.
 * `downloads` count for the devices with the use `downloads` too; undefined says that the activity does not go back to
 * the first day of the period, and there is then no `most-downloaded`.
 */
export function countRankings(
  shared: Iterable<Shared>,
  accounts: number,
  day: string,
  library: Iterable<NamedGame>,
  downloads?: Iterable<GameDownload>,
): Rankings {
  const agreed = [...shared].filter(
    (s) => s.uses.includes("rankings") && s.rankingsAccounts !== undefined && s.rankingsAccounts <= accounts,
  );
  const games = new Map([...library].map((g) => [gameKey(g), { ...g, order: caseless(g.name) }]));
  const [now, before] = [periodOf(day), periodOf(day, 1)];

  /** Those with enough accounts, by how many they are, or by `worth`, of which only what is above 0. */
  const ordered = (counted: Counted, worth = (_game: string, who: ReadonlySet<string>): number => who.size): Game[] =>
    [...counted]
      .flatMap(([key, who]) => {
        const game = games.get(key);
        const by = worth(key, who);
        return game !== undefined && who.size >= accounts && by > 0 ? [{ game, by, key }] : [];
      })
      .sort((a, b) => b.by - a.by || compare(a.game.order, b.game.order) || compare(a.key, b.key))
      .map(({ game: { platform, titleId } }) => ({ platform, titleId }));

  const consoles = consolesOf(agreed);
  // Whoever's document does not say all of both periods would rise, or fall, for that alone. Of two apps of one
  // console, one that covers all of it is enough.
  const whole = consoles.filter((c) => c.covered.some((weeks) => [...now, ...before].every((w) => weeks.has(w))));
  const past = playersOf(whole, before);
  const installed: Counted = new Map();
  for (const s of agreed)
    for (const a of listed(s.apps))
      if (isObject(a) && a["type"] === "base")
        add(installed, gameKey({ platform: s.platform, titleId: String(a["title_id"]) }), s.account);
  const kinds: Record<string, readonly Game[]> = {
    "most-played": ordered(playersOf(consoles, now)),
    rising: ordered(playersOf(whole, now), (game, who) => who.size - (past.get(game)?.size ?? 0)),
    "most-installed": ordered(installed),
  };
  if (downloads !== undefined) {
    const deviceKey = (account: string, deviceId: string): string => JSON.stringify([account, deviceId]);
    const devices = new Set(
      agreed.filter((s) => s.uses.includes("downloads")).map((s) => deviceKey(s.account, s.deviceId)),
    );
    const got: Counted = new Map();
    for (const d of downloads)
      if (devices.has(deviceKey(d.account, d.deviceId)) && now.includes(weekOfUtc(new Date(d.day))))
        add(got, gameKey(d), d.account);
    kinds["most-downloaded"] = ordered(got);
  }
  return { calculated: day, period: [now[0] as string, now.at(-1) as string], accounts, kinds };
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
