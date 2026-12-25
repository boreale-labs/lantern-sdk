import { DocumentError, isObject, SCHEMA } from "../base.ts";
import { CONSOLE_ID, read, SECTIONS, USES } from "../telemetry.ts";
import { HOMEBREW_ID } from "../vocabulary.ts";
import { AppBase } from "./app_base.ts";
import { AppMessages } from "./app_messages.ts";
import {
  badRequest,
  emptyResponse,
  jsonResponse,
  notFound,
  platformOf,
  readDocument,
  type ServerRequest,
  type ServerResponse,
} from "./http.ts";
import type { Account } from "./library.ts";
import type { TelemetryKey, TelemetryRecords } from "./telemetry.ts";

const NOTHING = "Nothing is kept of this console for this app.";

/** The entry a route names, of the caller's own account. */
function keyOf(account: Account, args: readonly string[]): TelemetryKey {
  const [id = "", homebrew = ""] = args;
  if (!CONSOLE_ID.test(id) || !HOMEBREW_ID.test(homebrew))
    throw badRequest(
      "A console's id is 22 to 64 letters, digits, _ and -, and an app's is a homebrew's (SPEC.md § 5.10).",
    );
  return { user: AppBase.owner(account), console: id, homebrew };
}

/**
 * The routes of telemetry (SPEC.md § 5.10): the caller's account's, and nobody else's (L-5.10-25). A platform named
 * keeps nothing out of what they list, give or erase: a person stops from any of their devices.
 */
export abstract class AppTelemetry extends AppMessages {
  private get records(): TelemetryRecords {
    return this.telemetry as TelemetryRecords;
  }

  async hTelemetry(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const user = AppBase.owner(account);
    if (request.method === "DELETE") {
      await this.records.stop(user);
      return emptyResponse(request);
    }
    const page = this.cursors.page(await this.records.entries({ user }), (e) => [-e.seq], {
      size: this.size(request),
      cursor: request.query.get("cursor"),
      scope: this.cursors.scope("telemetry", user),
    });
    const items = page.items.map((e) => this.records.entryDoc(e));
    return jsonResponse(request, { schema: SCHEMA, items, total: page.total, next: page.next });
  }

  async hTelemetryOne(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const key = keyOf(account, args);
    if (request.method === "DELETE") {
      await this.records.stop(key.user, key);
      return emptyResponse(request);
    }
    if (request.method === "PUT") return this.putTelemetry(request, account, key);
    const entry = await this.records.entry(key);
    const document = await this.records.document(key);
    if (entry === undefined || document === undefined) throw notFound(NOTHING);
    // As the account's activity (L-5.10-26).
    if (account.ratingCap !== undefined) await this.hideGames(account, entry.platform, document);
    return jsonResponse(request, {
      schema: SCHEMA,
      ...this.records.entryDoc(entry),
      telemetry: { schema: SCHEMA, ...document },
    });
  }

  private async putTelemetry(request: ServerRequest, account: Account, key: TelemetryKey): Promise<ServerResponse> {
    const platform = platformOf(request, true) as string;
    const deviceId = account.device as string;
    const raw = readDocument(request, this.records.settings.size);
    let doc: ReturnType<typeof read>;
    try {
      doc = read(raw);
    } catch (e) {
      // It says which field, and nothing of what it held.
      if (e instanceof DocumentError) throw badRequest(`Not a telemetry document: ${e.message}.`);
      throw e;
    }
    const [entry, fresh] = await this.records.put(key, doc, {
      platform,
      device: account.deviceName ?? deviceId,
      deviceId,
    });
    return jsonResponse(request, { schema: SCHEMA, ...this.records.entryDoc(entry) }, fresh ? 201 : 200);
  }

  /** Leaves out of a document the games that the caller's rating cap hides, in `apps` and in `play`. */
  private async hideGames(account: Account, platform: string, document: Record<string, unknown>): Promise<void> {
    const hide = await this.hides(account);
    const shown = (games: unknown): unknown[] =>
      (Array.isArray(games) ? games : []).filter((g) => isObject(g) && !hide(platform, String(g["title_id"])));
    const play = document["play"];
    if (document["apps"] !== undefined) document["apps"] = shown(document["apps"]);
    if (isObject(play)) document["play"] = { ...play, titles: shown(play["titles"]) };
  }

  async hTelemetryChoice(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const key = keyOf(account, args);
    const choice = args[2] ?? "";
    if (![...USES, ...SECTIONS].some((x) => x === choice)) throw notFound("Neither a use nor a section of telemetry.");
    if (!(await this.records.stopChoice(key, choice))) throw notFound(NOTHING);
    return emptyResponse(request);
  }
}
