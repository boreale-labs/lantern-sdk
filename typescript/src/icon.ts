/**
 * A server's icon (SPEC.md § 4.2, `about.icon`), checked from its bytes without decoding it, by the server that
 * gives it (L-4.2-13) and by the client that shows it (L-4.2-15). Test vectors: `vectors/server-icon.json`.
 *
 * `LanternClient.serverIcon()` reads and checks it. An icon proves nothing about the server: a client never shows it
 * as a verification (L-4.2-16).
 */

import type { MessageImage, ServerIcon } from "./generated/models.ts";
import { sha256Hex } from "./sha256.ts";

/** The largest icon, in bytes. */
export const ICON_LIMIT = 256 * 1024;
/** Its smallest and its largest side, in pixels. */
export const ICON_SIDES = [64, 512] as const;

/** The first thing wrong with an icon, in the order a client looks. */
export type IconProblem = "size" | "sha256" | "type" | "animated" | "dimensions";

/** What an image's first bytes say of it. */
export interface ImageShape {
  type: "image/png" | "image/jpeg";
  width: number;
  height: number;
  animated: boolean;
}

const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

function chunkName(data: Uint8Array, at: number): string {
  return String.fromCharCode(...data.subarray(at + 4, at + 8));
}

function png(data: Uint8Array, view: DataView): ImageShape | undefined {
  if (data.length < 24 || view.getUint32(8) !== 13 || chunkName(data, 8) !== "IHDR") return undefined;
  let animated = false;
  // An APNG's acTL comes before its pixels.
  for (let at = 8; at + 8 <= data.length; at += 12 + view.getUint32(at)) {
    const name = chunkName(data, at);
    if (name === "IDAT" || name === "IEND") break;
    if (name === "acTL") animated = true;
  }
  return { type: "image/png", width: view.getUint32(16), height: view.getUint32(20), animated };
}

function jpeg(data: Uint8Array, view: DataView): ImageShape | undefined {
  let at = 2;
  while (at + 9 <= data.length && data[at] === 0xff) {
    const marker = data[at + 1] ?? 0;
    if (marker === 0xff) {
      at++; // a fill byte
      continue;
    }
    if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc)
      // the frame's header
      return { type: "image/jpeg", width: view.getUint16(at + 7), height: view.getUint16(at + 5), animated: false };
    at += 2 + view.getUint16(at + 2);
  }
  return undefined;
}

/** The type and size of an image, read from its headers; undefined when it is neither a PNG nor a JPEG. */
export function imageShape(data: Uint8Array): ImageShape | undefined {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if (data.length >= PNG.length && PNG.every((b, i) => data[i] === b)) return png(data, view);
  if (data[0] === 0xff && data[1] === 0xd8 && data[2] === 0xff) return jpeg(data, view);
  return undefined;
}

/**
 * The first thing wrong with the bytes `data` of an image a document describes, its dimensions apart; its shape when
 * nothing is.
 */
export function pictureProblem(
  said: ServerIcon | MessageImage,
  data: Uint8Array,
  limit: number,
): IconProblem | ImageShape {
  if (data.length !== said.size || data.length > limit) return "size";
  if (sha256Hex(data) !== said.sha256) return "sha256";
  const shape = imageShape(data);
  if (shape === undefined || shape.type !== said.type) return "type";
  return shape.animated ? "animated" : shape;
}

/**
 * The first thing wrong with the bytes `data` an icon's address gave, before anything decodes them; undefined when a
 * client may show it. With a problem it shows something of its own, and no error.
 */
export function iconProblem(icon: ServerIcon, data: Uint8Array): IconProblem | undefined {
  const found = pictureProblem(icon, data, ICON_LIMIT);
  if (typeof found === "string") return found;
  const { width, height } = found;
  if (width !== height || width !== icon.width || width < ICON_SIDES[0] || width > ICON_SIDES[1]) return "dimensions";
  return undefined;
}
