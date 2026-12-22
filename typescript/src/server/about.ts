/**
 * What a server says of itself in its handshake (SPEC.md § 4.2, `about`): its provider, a text, an icon, its website
 * and the page where a person signs in to their account.
 *
 *     const about = new ServerAbout({
 *       provider: "Mira",
 *       text: { en: "The family's shelf.", fr: "L'étagère de la famille." },
 *       icon: readFileSync("shelf.png"),
 *     });
 *     new LanternApp(library, { uid, name, about });
 *
 * It is public, with or without a token (L-4.2-11): put in it only what the server's owner chose to publish
 * (L-4.2-12).
 */

import { utf8Length } from "../bytes.ts";
import type { About, ServerIcon } from "../generated/models.ts";
import { ICON_LIMIT, ICON_SIDES, type ImageShape, iconProblem, imageShape } from "../icon.ts";
import { NAME, printable, STRING } from "../limits.ts";
import { plain } from "./app_common.ts";
import { FileRef } from "./files.ts";

export const ICON_EXTENSIONS = { "image/png": "png", "image/jpeg": "jpg" } as const;

/** A text of the server's: one string, in the server's `language`, or one by language. */
export type LocalText = string | Readonly<Record<string, string>>;

/**
 * The language a text is given in to a caller that accepts `wanted`, the best first (L-2.2-1): one it has, the same
 * tag or the same first part (`fr` for `fr-CA`), else English, else `fallback`, else its first.
 */
export function languageOf(text: LocalText, wanted: readonly string[], fallback: string): string {
  if (typeof text === "string") return fallback;
  const have = Object.keys(text);
  const part = (tag: string): string => tag.toLowerCase().split("-")[0] ?? "";
  for (const tag of wanted) {
    const found = have.find((h) => h.toLowerCase() === tag.toLowerCase()) ?? have.find((h) => part(h) === part(tag));
    if (found !== undefined) return found;
  }
  return ["en", fallback].find((tag) => have.includes(tag)) ?? have[0] ?? fallback;
}

/** The text in `language`, or in the first it has when it lacks it. */
export function inLanguage(text: LocalText, language: string): string {
  if (typeof text === "string") return text;
  return (Object.hasOwn(text, language) ? text[language] : undefined) ?? Object.values(text)[0] ?? "";
}

function isHttps(url: string): boolean {
  try {
    const u = new URL(url);
    return u.protocol === "https:" && u.username === "" && u.password === "" && utf8Length(url) <= STRING;
  } catch {
    return false;
  }
}

export interface AboutInit {
  /** Who runs the server, as they want to be named. */
  provider?: string;
  text?: LocalText;
  /** The bytes of a PNG or a JPEG, not animated, square, of 64 to 512 pixels a side and 256 KiB at most (L-4.2-13). */
  icon?: Uint8Array;
  /** HTTPS. */
  website?: string;
  /** Where a person signs in to their account, HTTPS. */
  accountUrl?: string;
}

/** The server's `about`; a RangeError for a field that is not as SPEC.md § 4.2 asks. */
export class ServerAbout {
  readonly provider: string | undefined;
  readonly text: LocalText | undefined;
  readonly website: string | undefined;
  readonly accountUrl: string | undefined;
  /** The icon as served. */
  readonly iconFile: FileRef | undefined;
  readonly #shape: ImageShape | undefined;

  constructor(init: AboutInit) {
    const { provider, text, icon, website, accountUrl } = init;
    if (provider !== undefined && (!provider.trim() || !plain(provider, NAME)))
      throw new RangeError(`about.provider: ${NAME} bytes at most, without control characters`);
    if (text !== undefined) {
      const texts = typeof text === "string" ? [text] : Object.values(text);
      if (texts.length === 0 || texts.some((t) => !t || printable(t, STRING) !== t))
        throw new RangeError(`about.text: ${STRING} bytes at most in each language, without control characters`);
    }
    for (const [name, url] of [
      ["website", website],
      ["accountUrl", accountUrl],
    ] as const)
      if (url !== undefined && !isHttps(url)) throw new RangeError(`about.${name} is an HTTPS address`);
    if (icon !== undefined) {
      this.#shape = imageShape(icon);
      if (this.#shape !== undefined) this.iconFile = FileRef.ofBytes(icon, this.#shape.type);
      const described = this.iconDocument("");
      if (described === undefined || iconProblem(described, icon) !== undefined)
        throw new RangeError(
          `about.icon is a PNG or a JPEG, not animated, square, of ${ICON_SIDES[0]} to ${ICON_SIDES[1]} pixels a side and ${ICON_LIMIT} bytes at most`,
        );
    }
    this.provider = provider;
    this.text = text;
    this.website = website;
    this.accountUrl = accountUrl;
  }

  /** `about.icon`, at the address `url`. */
  iconDocument(url: string): ServerIcon | undefined {
    const file = this.iconFile;
    const shape = this.#shape;
    if (file === undefined || shape === undefined) return undefined;
    return { url, sha256: file.sha256, type: shape.type, width: shape.width, size: file.size };
  }

  /** The icon's name in its address: its SHA-256 and its extension (L-4.2-14). */
  get iconName(): string | undefined {
    const file = this.iconFile;
    return file !== undefined && this.#shape !== undefined
      ? `${file.sha256}.${ICON_EXTENSIONS[this.#shape.type]}`
      : undefined;
  }

  /** The handshake's `about`, its text in `language`, its icon at `iconUrl`. */
  document(iconUrl: string, language: string): About {
    const doc: About = {};
    if (this.provider !== undefined) doc.provider = this.provider;
    if (this.text !== undefined) doc.text = inLanguage(this.text, language);
    const icon = this.iconDocument(iconUrl);
    if (icon !== undefined) doc.icon = icon;
    if (this.website !== undefined) doc.website = { url: this.website, external: true };
    if (this.accountUrl !== undefined) doc.account_url = this.accountUrl;
    return doc;
  }
}
