/**
 * What a message of a server may hold beyond its text (SPEC.md § 5.9), for the client that shows it: how much to
 * show, its text in blocks, its image, its buttons. Nothing here draws or opens anything. Test vectors:
 * `vectors/messages.json`.
 *
 * `body` is always the whole text: a part that is not known, not wanted or not well formed is left out, never the
 * text (L-5.9-28). Show `body`, `author` and every text of `rich` as plain text (L-5.9-21).
 */

import { isObject } from "./base.ts";
import type { Message, MessageAction, MessageBlock, MessageImage } from "./generated/models.ts";
import { type IconProblem, pictureProblem } from "./icon.ts";

/** The levels of a server's message: `quiet` counts in no badge. */
export const LEVELS = ["quiet", "info", "important"] as const;
/** The ways to be shown, from the least to the most. */
export const DISPLAYS = ["list", "brief", "banner", "poster"] as const;
/** The kinds of buttons. */
export const ACTION_KINDS = ["open_title", "open_homebrew", "get_title", "open_screen", "answer", "link"] as const;
/** The screens `open_screen` opens. */
export const SCREENS = ["updates", "downloads", "requests", "account", "telemetry"] as const;
/** The largest image, in bytes. */
export const IMAGE_LIMIT = 512 * 1024;
/** Its smallest and its largest width, then height, in pixels. */
export const IMAGE_SIDES = [
  [64, 1280],
  [64, 720],
] as const;
/** The most ids one request says were seen. */
export const SEEN_AT_ONCE = 100;
/** The longest address of a link, in bytes. */
export const LINK_LIMIT = 512;

export type Level = (typeof LEVELS)[number];
export type Display = (typeof DISPLAYS)[number];
export type ActionKind = (typeof ACTION_KINDS)[number];
export type Screen = (typeof SCREENS)[number];

/** A piece of a block's text. */
export interface MessageRun {
  text: string;
  bold?: boolean;
}

/** A block of `rich`, of a kind this library knows: what plainRich() gives a text for. */
export type RichBlock =
  | { kind: "heading" | "paragraph"; runs: MessageRun[] }
  | { kind: "list"; items: { runs: MessageRun[] }[] };

/** A button, of a kind this library knows. The server adds `name`, and `chosen`: the account's own answer. */
export type MessageButton =
  | { kind: "open_title"; platform: string; title_id: string; name?: string }
  | { kind: "get_title"; platform: string; title_id: string; app_id?: string; name?: string }
  | { kind: "open_homebrew"; platform: string; homebrew: string; name?: string }
  | { kind: "open_screen"; screen: Screen }
  | { kind: "answer"; choices: { id: string; label: string }[]; chosen?: string }
  | { kind: "link"; url: string; label?: string };

/** HTTPS, in ASCII, no user or password, a host that is a name or an address (L-5.9-45). */
const LINK = /^https:\/\/([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?(?:[/?#][!-[\]-~]*)?$/;

/**
 * The host of a link, in lower case and with its port when it has one, to show beside its label before anything opens
 * (L-5.9-44). Undefined for an address of another form: show no button for it (L-5.9-45).
 */
export function linkHost(url: unknown): string | undefined {
  const found = typeof url === "string" && url.length <= LINK_LIMIT ? LINK.exec(url) : null;
  return found !== null ? (found[1] ?? "").toLowerCase() + (found[2] ?? "") : undefined;
}

/** The texts of a block's runs, one after another; undefined when they are not runs. */
function runsText(holder: unknown): string | undefined {
  const runs = isObject(holder) ? holder["runs"] : undefined;
  if (!Array.isArray(runs)) return undefined;
  let out = "";
  for (const run of runs as unknown[]) {
    const text = isObject(run) ? run["text"] : undefined;
    if (typeof text !== "string") return undefined;
    out += text;
  }
  return out;
}

function blockText(block: unknown): string | undefined {
  if (!isObject(block)) return undefined;
  const { kind, items } = block;
  if (kind === "heading" || kind === "paragraph") return runsText(block);
  if (kind !== "list" || !Array.isArray(items)) return undefined;
  const lines: string[] = [];
  for (const item of items as unknown[]) {
    const text = runsText(item);
    if (text === undefined) return undefined;
    lines.push(`- ${text}`);
  }
  return lines.join("\n");
}

/**
 * The plain text of a message's blocks (L-5.9-34): what an administrator's app writes as `body`. Undefined when a
 * block is of a kind that is not known, or not well formed: show `body` in place of them all (L-5.9-35).
 */
export function plainRich(rich: readonly (MessageBlock | RichBlock)[]): string | undefined {
  const out: string[] = [];
  for (const block of rich) {
    const text = blockText(block);
    if (text === undefined) return undefined;
    out.push(text);
  }
  return out.join("\n\n");
}

/**
 * The first thing wrong with the bytes `data` of a message's image, before anything decodes them (L-5.9-38); undefined
 * when a client may show it. With a problem it shows the message without it, and no error.
 * `LanternClient.messageImage()` reads and checks it.
 */
export function messageImageProblem(image: MessageImage, data: Uint8Array): IconProblem | undefined {
  const found = pictureProblem(image, data, IMAGE_LIMIT);
  if (typeof found === "string") return found;
  const { width, height } = found;
  return width === image.width && height === image.height && imageSidesOk(width, height) ? undefined : "dimensions";
}

/** Whether a message's image may be of these dimensions. */
export function imageSidesOk(width: number, height: number): boolean {
  const [[narrow, wide], [low, high]] = IMAGE_SIDES;
  return width >= narrow && width <= wide && height >= low && height <= high;
}

/** What an app can do with a message, now. */
export interface Abilities {
  /** The kinds of buttons it has, without `get_title` when it downloads nothing (none). */
  actions?: readonly string[];
  /** The screens it has, for this device and this user (none). */
  screens?: readonly string[];
  /** The most its user lets this server show: `banner` until they allow a poster for it (L-5.9-30). */
  most?: string;
  /** Whether the app is opening, the only moment for a poster (false). */
  opening?: boolean;
  /** Whether a game runs: nothing is shown over it (L-5.9-32) (false). */
  playing?: boolean;
}

/** What to show of a message. */
export interface Shown {
  /** `info` for one that is not known. */
  level: Level;
  /** Whether it counts among the unread ones. */
  badge: boolean;
  /** How, at most. */
  display: Display;
  /** Whether to show its blocks or its `body`. */
  text: "rich" | "body";
  /** The places in `message.actions` of the buttons to show. */
  actions: number[];
  /** Whether to say that telemetry chose it, and lead to stopping that (L-5.9-50). */
  stop: boolean;
}

function known<T extends string>(value: unknown, among: readonly T[], otherwise: T): T {
  return among.find((v) => v === value) ?? otherwise;
}

/**
 * What an app shows of a message of the server: never more than the message asks, nor than its user allows
 * (L-5.9-29).
 */
export function shown(message: Message, abilities: Abilities = {}): Shown {
  const rank = (display: Display): number => DISPLAYS.indexOf(display);
  const level = known(message.level, LEVELS, "info");
  const unread = message.read !== true;
  let display: Display = "list";
  if (level !== "quiet" && unread && abilities.playing !== true) {
    const asked = known(message.display, DISPLAYS, "brief");
    const most = known(abilities.most, DISPLAYS, "banner");
    display = rank(asked) <= rank(most) ? asked : most;
  }
  if (display === "poster" && abilities.opening !== true) display = "banner";
  if (rank(display) > rank("brief") && message.expires === undefined) display = "brief";
  return {
    level,
    badge: unread && level !== "quiet",
    display,
    text: message.rich !== undefined && plainRich(message.rich) !== undefined ? "rich" : "body",
    actions: (message.actions ?? []).flatMap((action, place) => (usable(action, abilities) ? [place] : [])),
    stop: message.targeted === true,
  };
}

/** Whether to show a button (L-5.9-42, L-5.9-45). */
function usable(action: MessageAction, abilities: Abilities): boolean {
  const { kind, screen, url } = action as MessageAction & Record<string, unknown>;
  if (!(ACTION_KINDS as readonly string[]).includes(kind) || abilities.actions?.includes(kind) !== true) return false;
  if (kind === "open_screen")
    return SCREENS.some((s) => s === screen) && abilities.screens?.includes(screen as Screen) === true;
  return kind !== "link" || linkHost(url) !== undefined;
}
