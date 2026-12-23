import { LanternError, SCHEMA } from "../base.ts";
import { utf8Length } from "../bytes.ts";
import type { Telemetry, TelemetryEntries, TelemetryEntry } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import * as telemetering from "../telemetry.ts";
import { HOMEBREW_ID } from "../vocabulary.ts";
import { ClientAppBackups } from "./client_app_backups.ts";
import { type Call, type ListOptions, listing, platformQuery, segment } from "./client_common.ts";

/** Where a console's telemetry for an app is; every one's without them. A RangeError for ids no server takes. */
function telemetryPath(console?: string, homebrew?: string, choice?: string): string {
  if (console === undefined || homebrew === undefined) {
    if (console !== undefined || homebrew !== undefined || choice !== undefined)
      throw new RangeError("telemetry is named by a console's id and an app's, both, or by neither for all of it");
    return "/telemetry";
  }
  if (!telemetering.CONSOLE_ID.test(console))
    throw new RangeError("a console's id is 22 to 64 letters, digits, '_' and '-': see newConsoleId()");
  if (!HOMEBREW_ID.test(homebrew)) throw new RangeError(`${JSON.stringify(homebrew)} is not a homebrew's id`);
  if (choice !== undefined && ![...telemetering.USES, ...telemetering.SECTIONS].some((x) => x === choice))
    throw new RangeError(`${JSON.stringify(choice)} is neither a use nor a section of telemetry`);
  const path = `/telemetry/${segment(console)}/${segment(homebrew)}`;
  return choice === undefined ? path : `${path}/${choice}`;
}

/** Whether every one of `some` is among `all`. */
function within(some: readonly string[], all: readonly string[]): boolean {
  return some.every((x) => all.includes(x));
}

/**
 * Telemetry (SPEC.md § 5.10): what this console says of itself, once its user agreed; `telemetry` (telemetry.ts) says
 * what to ask them and makes the document.
 */
export abstract class ClientTelemetry extends ClientAppBackups {
  protected _telemetry(o: ListOptions): Call<TelemetryEntries> {
    return {
      method: "GET",
      path: telemetryPath(),
      what: "telemetry",
      query: listing(o.pageSize, o.cursor),
      read: models.readTelemetryEntries,
    };
  }
  /** What the server keeps of the account's consoles, the last received first (scope account). */
  async telemetry(options: ListOptions = {}): Promise<TelemetryEntries> {
    return this.send(this._telemetry(options));
  }
  iterTelemetry(options: Omit<ListOptions, "cursor"> = {}): AsyncGenerator<TelemetryEntry> {
    return this.pages(
      this._telemetry(options),
      (p) => p.items,
      (p) => p.next,
    );
  }

  /** What the server keeps of a console for an app, its document in `telemetry`; NotFound when there is none. */
  async telemetryEntry(console: string, homebrew: string): Promise<TelemetryEntry> {
    return this.send({
      method: "GET",
      path: telemetryPath(console, homebrew),
      what: "telemetry",
      read: models.readTelemetryEntry,
    });
  }

  /** What to ask the user and what may be sent, by what this server announces and the agreement the app kept. */
  async planTelemetry(agreed?: telemetering.Agreement): Promise<telemetering.Plan> {
    return telemetering.planOf(this.hello ?? (await this.handshake()), agreed);
  }

  /**
   * Sends a document that telemetry.document() made, in place of the last one: once a day at most, unless its user
   * changed a choice (L-5.10-24). Nothing leaves when the server does not announce telemetry, or for more than `agreed`
   * holds (LanternError), nor above `limits.telemetry_size` (RangeError).
   *
   * Keep `agreed.taking(entry)`: what its user stopped elsewhere is their choice here too. Gone says that they stopped
   * it all: keep `agreed.ended()`, and do not ask again (L-5.10-32).
   */
  async sendTelemetry(
    console: string,
    homebrew: string,
    document: Telemetry,
    agreed: telemetering.Agreement,
    options: { platform?: string } = {},
  ): Promise<TelemetryEntry> {
    const path = telemetryPath(console, homebrew);
    this.needsPlatform(options.platform, "telemetry");
    const hello = this.hello ?? (await this.handshake());
    const { send } = telemetering.planOf(hello, agreed);
    if (send === undefined)
      throw new LanternError("no telemetry leaves: the server does not offer it, or its user did not agree");
    // Checked again: what goes beyond the agreement, or what the server announces, does not leave.
    const body = { schema: SCHEMA, ...telemetering.read(document) };
    const sections = telemetering.SECTIONS.filter((s) => body[s] !== undefined);
    if (
      body.consent !== agreed.consent ||
      !within(body.uses, send.uses) ||
      !within(sections, send.sections) ||
      !within(sections, telemetering.needed(body.uses)) ||
      (body.uses.includes("rankings") && body.rankings_accounts !== send.rankingsAccounts) ||
      (body.uses.includes("history") && telemetering.longer(body.history_days ?? null, send.historyDays))
    )
      throw new LanternError("this telemetry is not what its user agreed to: make it with telemetry.document()");
    const most = hello.limits?.telemetry_size;
    const size = utf8Length(JSON.stringify(body));
    if (most !== undefined && size > most)
      throw new RangeError(`a telemetry document is ${most} bytes at most on this server, not ${size}`);
    return this.send({
      method: "PUT",
      path,
      what: "telemetry",
      query: platformQuery(options.platform),
      body,
      statuses: [200, 201],
      read: models.readTelemetryEntry,
    });
  }

  /**
   * Stops telemetry, and erases what the server kept: a use or a section of a console for an app (`choice`; NotFound
   * without such an entry), all of it, or, with no argument, every console and app of the account. Send nothing before
   * it was said to the server (L-5.10-12).
   */
  async stopTelemetry(console?: string, homebrew?: string, choice?: string): Promise<void> {
    await this.send(this._deletion(telemetryPath(console, homebrew, choice), "telemetry"));
  }
}
