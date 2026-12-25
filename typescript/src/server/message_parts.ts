/**
 * What an administrator's message may hold beyond a text (SPEC.md § 5.9), on the server's side: what the server's
 * owner offers of it, and its readers. Each reader gives back what the text defines, without the rest, or throws a
 * RangeError with why: a part is refused, never dropped in silence (L-5.9-26).
 */

import { crc32 } from "node:zlib";
import { isObject } from "../base.ts";
import { utf8Length } from "../bytes.ts";
import type { ImageShape } from "../icon.ts";
import {
  ACTION_KINDS,
  DISPLAYS,
  IMAGE_LIMIT,
  imageSidesOk,
  LEVELS,
  LINK_LIMIT,
  linkHost,
  type MessageButton,
  type MessageRun,
  plainRich,
  type RichBlock,
  SCREENS,
} from "../messages.ts";
import { appIdOk, titleIdOk } from "../profiles.ts";
import { HOMEBREW_ID, isPlatform, SHA256_HEX } from "../vocabulary.ts";

/** The displays that need an `expires` (L-5.9-33). */
const ENDED: readonly unknown[] = ["banner", "poster"];
const [BLOCKS, BUTTONS, RUNS, ITEMS, LABEL] = [32, 3, 64, 32, 80];
const CHOICE = /^[a-z0-9_-]{1,32}$/;
const CONTROL = /\p{Cc}/u;
/** A control character other than the line feed. */
const CONTROL_IN_LINES = /(?!\n)\p{Cc}/u;

type Doc = Record<string, unknown>;

/**
 * What a server takes in its administrators' messages beyond a text, each part of which its owner may turn off
 * (L-5.9-24): what `limits` announces.
 */
export interface MessageParts {
  /** The level `quiet` (`message_levels`). */
  quiet: boolean;
  /** The ways to be shown, among `list`, `brief`, `banner` and `poster`. */
  displays: readonly string[];
  /** The most blocks of a text in blocks, 1 to 64 (32), or 0. */
  rich: number;
  /** The most bytes of an image, 65536 to 524288 (524288), or 0. */
  image: number;
  /** The kinds of buttons. */
  actions: readonly string[];
  /** Whether the accounts that agree may say which messages they saw. */
  views: boolean;
}

/** A text alone, with the levels `info` and `important`. */
export const TEXT_ALONE: Readonly<MessageParts> = Object.freeze({
  quiet: false,
  displays: [],
  rich: 0,
  image: 0,
  actions: [],
  views: false,
});

/** `parts` over the defaults, which offer everything; a RangeError outside SPEC.md § 5.9. */
export function messageParts(parts: Partial<MessageParts> = {}): MessageParts {
  const out: MessageParts = {
    quiet: true,
    displays: DISPLAYS,
    rich: BLOCKS,
    image: IMAGE_LIMIT,
    actions: ACTION_KINDS,
    views: true,
    ...parts,
  };
  for (const [what, values, among] of [
    ["displays", out.displays, DISPLAYS],
    ["actions", out.actions, ACTION_KINDS],
  ] as const)
    if (new Set(values).size !== values.length || !values.every((v) => (among as readonly string[]).includes(v)))
      throw new RangeError(`messageParts: ${what} are among ${among.join(", ")}, each once`);
  const { rich, image } = out;
  if (
    !(Number.isInteger(rich) && rich >= 0 && rich <= 64) ||
    !(image === 0 || (Number.isInteger(image) && image >= 65536 && image <= IMAGE_LIMIT))
  )
    throw new RangeError("messageParts: rich 1 to 64 and image 65536 to 524288, or 0 (SPEC.md § 5.9)");
  return out;
}

/** What the option `messageParts` offers: everything for true, a text alone without it. */
export function partsOffered(option?: Partial<MessageParts> | true): Readonly<MessageParts> {
  return option === undefined ? TEXT_ALONE : messageParts(option === true ? {} : option);
}

/** The levels a server takes, and gives. */
export function levelsOf(parts: MessageParts): readonly string[] {
  return parts.quiet ? LEVELS : LEVELS.filter((level) => level !== "quiet");
}

/** The handshake's limits of these parts: a part that is off is absent. */
export function partsLimits(parts: MessageParts): Doc {
  const out: Doc = {};
  if (parts.quiet) out["message_levels"] = levelsOf(parts);
  if (parts.displays.length > 0) out["message_displays"] = parts.displays;
  if (parts.actions.length > 0) out["message_actions"] = parts.actions;
  if (parts.rich > 0) out["message_rich"] = parts.rich;
  if (parts.image > 0) out["message_image"] = parts.image;
  if (parts.views) out["message_views"] = true;
  return out;
}

function objects(value: unknown, what: string, least: number, most: number): Doc[] {
  if (!Array.isArray(value) || value.length < least || value.length > most)
    throw new RangeError(`${what} is a list of ${least} to ${most}.`);
  if (!value.every(isObject)) throw new RangeError(`${what} is a list of objects.`);
  return value;
}

function readRuns(holder: Doc, control: RegExp): MessageRun[] {
  const out = objects(holder["runs"], "runs", 1, RUNS).map(({ text, bold }): MessageRun => {
    if (typeof text !== "string" || text === "" || control.test(text))
      throw new RangeError("A run has a text, not empty, without control characters; a line feed is for a paragraph.");
    if (bold !== undefined && typeof bold !== "boolean") throw new RangeError("bold is true or false.");
    return bold === true ? { text, bold } : { text };
  });
  if (out.every((run) => run.text.trim() === "")) throw new RangeError("The runs are blank together.");
  return out;
}

/** The blocks of `rich`, `most` at most, whose plain text is `body` (L-5.9-34). */
export function readRich(value: unknown, most: number, body: string): RichBlock[] {
  const out = objects(value, "rich", 1, most).map((block): RichBlock => {
    const { kind } = block;
    if (kind === "heading") return { kind, runs: readRuns(block, CONTROL) };
    if (kind === "paragraph") return { kind, runs: readRuns(block, CONTROL_IN_LINES) };
    if (kind !== "list") throw new RangeError("A block is a heading, a paragraph or a list.");
    return { kind, items: objects(block["items"], "items", 1, ITEMS).map((i) => ({ runs: readRuns(i, CONTROL) })) };
  });
  if (plainRich(out) !== body) throw new RangeError("The plain text of rich is not body.");
  return out;
}

function readLabel(value: unknown): string {
  if (typeof value !== "string" || CONTROL.test(value) || value.trim() === "" || utf8Length(value) > LABEL)
    throw new RangeError(`A label is one line of ${LABEL} bytes at most, not blank.`);
  return value;
}

function readChoices(value: unknown): { id: string; label: string }[] {
  const ids = new Set<string>();
  return objects(value, "choices", 2, 4).map(({ id, label }) => {
    if (typeof id !== "string" || !CHOICE.test(id) || ids.has(id))
      throw new RangeError("Each choice has an id of its own: 1 to 32 lower-case letters, digits, _ and -.");
    ids.add(id);
    return { id, label: readLabel(label) };
  });
}

function readAction(action: Doc): MessageButton {
  const { platform, title_id, app_id, homebrew, screen, url, label } = action;
  const kind = action["kind"] as MessageButton["kind"];
  const on = typeof platform === "string" && isPlatform(platform) ? platform : undefined;
  switch (kind) {
    case "open_title":
    case "get_title": {
      if (on === undefined || typeof title_id !== "string" || !titleIdOk(on, title_id))
        throw new RangeError(`${kind} needs a platform and a title_id.`);
      if (kind === "open_title" || app_id === undefined || app_id === null) return { kind, platform: on, title_id };
      if (typeof app_id !== "string" || !appIdOk(on, app_id)) throw new RangeError("app_id is an app's id.");
      return { kind, platform: on, title_id, app_id };
    }
    case "open_homebrew":
      if (on === undefined || typeof homebrew !== "string" || !HOMEBREW_ID.test(homebrew))
        throw new RangeError("open_homebrew needs a platform and a homebrew's id.");
      return { kind, platform: on, homebrew };
    case "open_screen": {
      const known = SCREENS.find((s) => s === screen);
      if (known === undefined) throw new RangeError(`screen is ${SCREENS.join(", ")}.`);
      return { kind, screen: known };
    }
    case "answer":
      return { kind, choices: readChoices(action["choices"]) };
    case "link":
      if (typeof url !== "string" || linkHost(url) === undefined)
        throw new RangeError(
          `url is an HTTPS address, in ASCII, of ${LINK_LIMIT} bytes at most, without a user or a password.`,
        );
      return label === undefined || label === null ? { kind, url } : { kind, url, label: readLabel(label) };
  }
}

/** 1 to 3 buttons of `kinds`, an answer once at most (L-5.9-46). */
export function readActions(value: unknown, kinds: readonly string[]): MessageButton[] {
  const out = objects(value, "actions", 1, BUTTONS).map((action) => {
    const { kind } = action;
    if (typeof kind !== "string" || !kinds.includes(kind))
      throw new RangeError(`This server takes these buttons: ${kinds.join(", ")}.`);
    return readAction(action);
  });
  if (out.filter((a) => a.kind === "answer").length > 1) throw new RangeError("A message asks for one answer at most.");
  return out;
}

/** The parts of a message, read; `image` is the SHA-256 of one sent before. */
export interface ReadParts {
  display?: string;
  rich?: RichBlock[];
  image?: string;
  actions?: MessageButton[];
}

/** What an administrator's message holds beyond its text, of what this server offers; a RangeError for the rest. */
export function readParts(
  doc: Doc,
  offered: MessageParts,
  text: { body: string; level: string; expires?: string | undefined },
): ReadParts {
  const given = (part: string, on: boolean): unknown => {
    const value = doc[part] ?? undefined;
    if (value !== undefined && !on) throw new RangeError(`This server takes no ${part} in a message.`);
    return value;
  };
  const display = given("display", offered.displays.length > 0);
  const rich = given("rich", offered.rich > 0);
  const image = given("image", offered.image > 0);
  const actions = given("actions", offered.actions.length > 0);
  const out: ReadParts = {};
  if (display !== undefined) {
    if (typeof display !== "string" || !offered.displays.includes(display))
      throw new RangeError(`display is one of ${offered.displays.join(", ")}.`);
    if (ENDED.includes(display) && text.expires === undefined)
      throw new RangeError("A banner or a poster needs expires.");
    if (text.level === "quiet" && display !== "list") throw new RangeError("A quiet message stays in the list.");
    out.display = display;
  }
  if (image !== undefined) {
    const sha256 = isObject(image) ? image["sha256"] : undefined;
    if (typeof sha256 !== "string" || !SHA256_HEX.test(sha256))
      throw new RangeError("image is {sha256}, that of an image sent before.");
    out.image = sha256;
  }
  if (rich !== undefined) out.rich = readRich(rich, offered.rich, text.body);
  if (actions !== undefined) out.actions = readActions(actions, offered.actions);
  return out;
}

// An image, read from its structure without decoding a pixel.

type Size = Pick<ImageShape, "width" | "height">;

const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/** The size of a whole, still PNG: its chunks, their CRC, IEND last. */
function pngSize(data: Uint8Array, view: DataView): Size {
  let size: Size | undefined;
  let pixels = false;
  for (let at = PNG.length; ; ) {
    const end = at + 12 <= data.length ? at + 12 + view.getUint32(at) : Number.POSITIVE_INFINITY;
    if (end > data.length) throw new RangeError("a PNG cut short");
    const kind = String.fromCharCode(...data.subarray(at + 4, at + 8));
    if (crc32(data.subarray(at + 4, end - 4)) !== view.getUint32(end - 4))
      throw new RangeError("a PNG chunk whose CRC is wrong");
    if ((size === undefined) !== (kind === "IHDR")) throw new RangeError("a PNG has one IHDR, its first chunk");
    if (kind === "IHDR") {
      if (end - at !== 25) throw new RangeError("an IHDR is 13 bytes");
      size = { width: view.getUint32(at + 8), height: view.getUint32(at + 12) };
    }
    if (kind === "acTL") throw new RangeError("an animated PNG");
    if (kind === "IDAT") pixels = true;
    if (kind === "IEND") {
      if (!pixels || size === undefined) throw new RangeError("a PNG without pixels");
      return size;
    }
    at = end;
  }
}

/** Whether a marker begins a JPEG's frame header; DHT, JPG and DAC do not. */
function isFrame(marker: number): boolean {
  return marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
}

/** The size of a JPEG, from its frame header; its scan and its end marker must be there. */
function jpegSize(data: Uint8Array, view: DataView): Size {
  let size: Size | undefined;
  for (let at = 2; ; ) {
    if (data[at] !== 0xff) throw new RangeError("a JPEG cut short, or not one");
    while (data[at + 1] === 0xff) at++; // fill bytes
    const length = at + 4 <= data.length ? view.getUint16(at + 2) : 0;
    const end = at + 2 + length;
    if (length < 2 || end > data.length) throw new RangeError("a JPEG cut short");
    const marker = view.getUint8(at + 1);
    if (isFrame(marker)) {
      if (length < 8 || size !== undefined) throw new RangeError("a JPEG has one frame header");
      size = { width: view.getUint16(at + 7), height: view.getUint16(at + 5) };
    }
    if (marker === 0xda) {
      // The scan: what follows is pixels, up to the end marker.
      const ended = data.subarray(end).some((byte, i, scan) => byte === 0xff && scan[i + 1] === 0xd9);
      if (size === undefined || !ended) throw new RangeError("a JPEG cut short");
      return size;
    }
    at = end;
  }
}

/**
 * The type and size of an image a message may hold (L-5.9-36): a whole PNG or JPEG, not animated, 64x64 to 1280x720
 * pixels; a RangeError for another.
 */
export function readImage(data: Uint8Array): Omit<ImageShape, "animated"> {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let out: Omit<ImageShape, "animated">;
  if (PNG.every((byte, i) => data[i] === byte)) out = { type: "image/png", ...pngSize(data, view) };
  else if (data[0] === 0xff && data[1] === 0xd8 && data[2] === 0xff)
    out = { type: "image/jpeg", ...jpegSize(data, view) };
  else throw new RangeError("neither a PNG nor a JPEG");
  if (!imageSidesOk(out.width, out.height))
    throw new RangeError(`${out.width}x${out.height}: a message's image is 64x64 to 1280x720 pixels`);
  return out;
}
