/**
 * What a server asks for (SPEC.md § 5.10), and where a pairing stands (§ 5.2), on the client's side.
 *
 * A server's owner may **propose** a choice of telemetry, a section or a use, or **require** it: the handshake says so
 * to every caller in `asks`, before any token. A client then asks its user before it asks for a code:
 *
 *     let plan = asks.pairingPlanOf(await client.handshake(), ["system", "play"]);
 *     if (plan.why === "older") {
 *       // this server requires what this version does not know: update the app
 *     } else if (plan.screen !== undefined) {         // the server requires something: the screen first
 *       const accepted = await show(plan.screen);     // the choices accepted; [] when they refused
 *       plan = asks.pairingPlanOf(await client.handshake(), ["system", "play"], accepted);
 *     }
 *     if (plan.pair) {
 *       const pairing = await client.pair("Lea's Switch", ["library"], { agreed: plan.agreed });
 *     }
 *
 * A server may also require a **service** (§ 5.12), `app_backups` or `saves` (`groups` is never required): `servicesPlan()` says what to ask first,
 * of the services the app offers, and `agreedServices` is what goes with the pairing:
 *
 *     const services = asks.servicesPlanOf(await client.handshake(), ["saves"], accepted);
 *     if (plan.pair && services.pair) {
 *       await client.pair("Lea's Switch", scopes, { agreed: plan.agreed, agreedServices: services.agreedServices });
 *     }
 *
 * While the code is shown, `Pairing.progress` says the state in words and the seconds left (`pairingState()` is the
 * rule behind it).
 */

import { isObject } from "./base.ts";
import type { Asks, Handshake } from "./generated/models.ts";
import { SECTIONS, USES } from "./telemetry.ts";

/** The services of SPEC.md § 5.12 that this version knows. */
export const SERVICES = ["app_backups", "saves", "telemetry", "messages", "groups"] as const;
/** Those that may be required: telemetry says its own in `asks.telemetry`, and messages admit no level. */
export const SERVICES_REQUIRABLE = ["app_backups", "saves"] as const;
export type RequirableService = (typeof SERVICES_REQUIRABLE)[number];

/** The longest life of a code, in seconds (SPEC.md § 5.2): an `expires` beyond it is not read. */
export const CODE_LIFE = 600;

/** The states a client shows while a device pairs: the first two while it waits, the others once it is over. */
export const PAIRING_STATES = ["waiting", "seen", "paired", "refused", "expired", "ended"] as const;
export type PairingStateName = (typeof PAIRING_STATES)[number];

/**
 * What a client reads of `asks`: the choices of telemetry that the server requires and those it proposes, among the
 * ones this version knows, and `older`: whether it requires one that this version does not know, in telemetry or in a
 * member that came later (L-5.10-71).
 */
export interface AsksRead {
  readonly required: readonly string[];
  readonly proposed: readonly string[];
  readonly older: boolean;
}

type Said = Asks | Readonly<Record<string, unknown>> | null | undefined;

const KNOWN: readonly string[] = [...SECTIONS, ...USES];

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((x): x is string => typeof x === "string") : [];
}

/**
 * `asks` as a client reads it, from the handshake's (`Handshake.asks`) or from a problem's (`AgreementRequired.asks`);
 * nothing is asked where it is absent. What is not known and not required is skipped.
 */
export function readAsks(asks: Said): AsksRead {
  let required: string[] = [];
  let proposed: string[] = [];
  let older = false;
  if (!isObject(asks)) return { required, proposed, older };
  for (const [member, said] of Object.entries(asks)) {
    if (member === "services") continue; // read by servicesPlan() (§ 5.12)
    const wanted = isObject(said) ? said["required"] : undefined;
    if (member !== "telemetry" || !isObject(said)) {
      // A later member requires something when its `required` is there and holds anything.
      older ||= Array.isArray(wanted)
        ? wanted.length > 0
        : isObject(wanted)
          ? Object.keys(wanted).length > 0
          : !!wanted;
      continue;
    }
    const needed = strings(wanted);
    const offeredToo = strings(said["proposed"]);
    const named = [...strings(said["sections"]), ...strings(said["uses"])];
    const offered = KNOWN.filter((c) => named.includes(c));
    older ||= needed.some((c) => !KNOWN.includes(c));
    required = offered.filter((c) => needed.includes(c));
    proposed = offered.filter((c) => offeredToo.includes(c) && !needed.includes(c));
  }
  return { required, proposed, older };
}

/**
 * What a client asks before the code, where the server requires something (L-5.10-69): `required`, the lines it marks
 * and locks, saying that to refuse one is not to use this server; `unread`, the required sections that this app does
 * not read, which are not asked and are no refusal; `proposed`, the lines that may start at "Yes", saying that the
 * server proposes them; `optional`, the others, which start at "No" as before.
 *
 * `historyDays` is there only with the choice `history` on the screen: the days it is kept, null without a limit,
 * which the screen says. `rankingsAccounts` is there with `rankings`: how many accounts a game needs to be in a list
 * (absent in `asks`, 1: L-5.10-47).
 */
export interface AsksScreen {
  readonly required: readonly string[];
  readonly unread: readonly string[];
  readonly proposed: readonly string[];
  readonly optional: readonly string[];
  readonly historyDays?: number | null;
  readonly rankingsAccounts?: number;
}

/**
 * What a client does before it asks for a code (L-5.10-69 to L-5.10-72): `screen`, what to ask first, undefined where
 * the server requires nothing and the client asks once paired, as before; `pair`, whether it asks for a code now;
 * `agreed`, what it sends with the request, undefined for nothing; `why` it never will: `older` (the server requires a
 * choice that this version does not know: say that the app is older than what this server asks) or `refused` (its
 * user refused a required choice: no code is asked for, and nothing is sent, L-5.10-70).
 */
export interface PairingPlan {
  readonly screen: AsksScreen | undefined;
  readonly pair: boolean;
  readonly agreed: readonly string[] | undefined;
  readonly why: "older" | "refused" | undefined;
}

/**
 * The plan, from the handshake's `asks` (absent: undefined or null), the sections its app reads, and its user's answer
 * on the screen: the choices they accepted, an empty list when they refused, undefined while they have not answered.
 *
 * Nothing is agreed to before the act that closes the screen (L-5.10-7), and `agreed` is sent only after it, to a
 * server that requires something (L-5.10-72).
 */
export function pairingPlan(asks: Said, reads: readonly string[], answer?: readonly string[] | null): PairingPlan {
  const said = readAsks(asks);
  if (said.older) return { screen: undefined, pair: false, agreed: undefined, why: "older" };
  if (said.required.length === 0) return { screen: undefined, pair: true, agreed: undefined, why: undefined };
  const all = isObject(asks) ? asks["telemetry"] : undefined;
  const telemetry: Readonly<Record<string, unknown>> = isObject(all) ? all : {};
  const sections = strings(telemetry["sections"]);
  const uses = strings(telemetry["uses"]);
  const mine = KNOWN.filter((c) => (sections.includes(c) && reads.includes(c)) || uses.includes(c));
  const needed = said.required.filter((c) => mine.includes(c));
  const days = telemetry["history_days"];
  const accounts = telemetry["rankings_accounts"];
  const screen: AsksScreen = {
    required: needed,
    unread: said.required.filter((c) => !mine.includes(c)),
    proposed: said.proposed.filter((c) => mine.includes(c)),
    optional: mine.filter((c) => !said.required.includes(c) && !said.proposed.includes(c)),
    // null: without a limit, which the screen says
    ...(mine.includes("history") ? { historyDays: Number.isInteger(days) ? (days as number) : null } : {}),
    ...(mine.includes("rankings")
      ? { rankingsAccounts: Number.isInteger(accounts) && (accounts as number) >= 1 ? (accounts as number) : 1 }
      : {}),
  };
  if (answer === undefined || answer === null) return { screen, pair: false, agreed: undefined, why: undefined };
  if (!needed.every((c) => answer.includes(c))) return { screen, pair: false, agreed: undefined, why: "refused" };
  return { screen, pair: true, agreed: needed, why: undefined };
}

/** `pairingPlan()` for the handshake a client read, with or without a token. */
export function pairingPlanOf(
  hello: Handshake,
  reads: readonly string[],
  answer?: readonly string[] | null,
): PairingPlan {
  return pairingPlan(hello.asks, reads, answer);
}

/**
 * What a client asks before the code, where a service that its app offers is required (L-5.12-6): `required`, the lines
 * it marks, saying that to refuse one is not to use this server; `proposed`, those that may be shown as made, saying
 * that the server proposes them; `optional`, the others.
 */
export interface ServicesScreen {
  readonly required: readonly string[];
  readonly proposed: readonly string[];
  readonly optional: readonly string[];
}

/**
 * What a client does of `asks.services` before it asks for a code (L-5.12-6 to L-5.12-8): `screen`, what to ask first,
 * undefined where nothing its app offers is required; `pair`, whether it asks for a code now; `agreedServices`, what it
 * sends with the request, undefined for nothing; `why` it never will: `older` (the server requires a service that this
 * version does not know) or `refused` (its user refused a required one). A client asks for a code when this plan and
 * `pairingPlan()` both say so.
 */
export interface ServicesPlan {
  readonly screen: ServicesScreen | undefined;
  readonly pair: boolean;
  readonly agreedServices: readonly string[] | undefined;
  readonly why: "older" | "refused" | undefined;
}

/**
 * The plan, from the handshake's `asks` (absent: undefined or null), the services its app offers (those it has and asks
 * the scope of), and its user's answer on the screen: the services they accepted, an empty list when they refused,
 * undefined while they have not answered. A service in `proposed` that this version does not know is skipped; one in
 * `required`, or that admits no requirement, means an app older than the server (L-5.12-7).
 *
 * Nothing is sent for `saves` or `app_backups` before an act of its user for this server, proposed or required
 * (L-5.12-3): that is the app's to hold, each service on its own (L-5.12-5).
 */
export function servicesPlan(asks: Said, offers: readonly string[], answer?: readonly string[] | null): ServicesPlan {
  const all = isObject(asks) ? asks["services"] : undefined;
  const said: Readonly<Record<string, unknown>> = isObject(all) ? all : {};
  const required = strings(said["required"]);
  const proposed = strings(said["proposed"]);
  const requirable: readonly string[] = SERVICES_REQUIRABLE;
  if (required.some((s) => !requirable.includes(s)))
    return { screen: undefined, pair: false, agreedServices: undefined, why: "older" };
  const mine = requirable.filter((s) => offers.includes(s));
  const needed = mine.filter((s) => required.includes(s));
  if (needed.length === 0) return { screen: undefined, pair: true, agreedServices: undefined, why: undefined };
  const screen: ServicesScreen = {
    required: needed,
    proposed: mine.filter((s) => proposed.includes(s) && !needed.includes(s)),
    optional: mine.filter((s) => !needed.includes(s) && !proposed.includes(s)),
  };
  if (answer === undefined || answer === null)
    return { screen, pair: false, agreedServices: undefined, why: undefined };
  if (!needed.every((s) => answer.includes(s)))
    return { screen, pair: false, agreedServices: undefined, why: "refused" };
  return { screen, pair: true, agreedServices: needed, why: undefined };
}

/** `servicesPlan()` for the handshake a client read, with or without a token. */
export function servicesPlanOf(
  hello: Handshake,
  offers: readonly string[],
  answer?: readonly string[] | null,
): ServicesPlan {
  return servicesPlan(hello.asks, offers, answer);
}

/**
 * What a client shows while a device pairs (L-5.2-21): `state`, one of PAIRING_STATES, to say in words; `left`, the
 * seconds left to the code, undefined once it is over.
 */
export class PairingProgress {
  readonly state: PairingStateName;
  readonly left: number | undefined;

  constructor(state: PairingStateName, left?: number) {
    this.state = state;
    this.left = left;
  }

  /** Whether the client stops polling: it says which end it was, and offers a new code. */
  get over(): boolean {
    return this.state !== "waiting" && this.state !== "seen";
  }
}

/**
 * What a client shows from a poll's `status` and its body (`doc`, undefined without one), and `left`, the seconds it
 * counts itself since the last `expires` it read (L-5.2-19 to L-5.2-21). A `202` without a body, or with a state that
 * this version does not know, is `waiting`; an `expires` that cannot be (not 0 to 600) is not read, and the client
 * keeps its own count. A `410` says `refused` or `expired` when the server told, `ended` otherwise.
 */
export function pairingState(status: number, doc?: unknown, left?: number | null): PairingProgress {
  const said: Readonly<Record<string, unknown>> = isObject(doc) ? doc : {};
  if (status === 200) return new PairingProgress("paired");
  if (status === 410) {
    const how = said["pairing"];
    return new PairingProgress(how === "refused" || how === "expired" ? how : "ended");
  }
  const seconds = said["expires"];
  let counted = left ?? undefined;
  if (typeof seconds === "number" && Number.isInteger(seconds) && seconds >= 0 && seconds <= CODE_LIFE)
    counted = seconds;
  if (counted !== undefined && counted <= 0) return new PairingProgress("expired");
  return new PairingProgress(said["state"] === "seen" ? "seen" : "waiting", counted);
}
