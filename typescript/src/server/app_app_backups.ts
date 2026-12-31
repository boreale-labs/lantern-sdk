import { SCHEMA } from "../base.ts";
import * as e2e from "../e2e.ts";
import type { AppBackup } from "../generated/models.ts";
import { sha256Hex } from "../sha256.ts";
import { HOMEBREW_ID, isAppBackupTold } from "../vocabulary.ts";
import { utc } from "./accounts.ts";
import { type AppBackupStore, newAppBackupId, type StoredAppBackup } from "./app_backups.ts";
import { AppBase } from "./app_base.ts";
import { checkContentDigest, encryptionField } from "./app_common.ts";
import { AppSaves } from "./app_saves.ts";
import { fileResponse } from "./files.ts";
import {
  badRequest,
  emptyResponse,
  HttpProblem,
  jsonResponse,
  notFound,
  platformOf,
  type ServerRequest,
  type ServerResponse,
} from "./http.ts";
import type { Account } from "./library.ts";

/** The least an app's backup may be: a header, and the tag of an empty chunk. */
const LEAST = e2e.HEADER + e2e.TAG;

function homebrewId(homebrew: string | undefined): string {
  if (homebrew === undefined || !HOMEBREW_ID.test(homebrew)) throw badRequest("Not a homebrew's id (SPEC.md § 8.1).");
  return homebrew;
}

/** `Lantern-App-Backup-Parts` and `Lantern-App-Version`, both or neither; 400 otherwise (L-9.5-37). */
function toldBy(request: ServerRequest): { parts: string[]; app_version: string } | undefined {
  const said = request.header("Lantern-App-Backup-Parts");
  const version = request.header("Lantern-App-Version");
  if (said === undefined && version === undefined) return undefined;
  const parts = (said ?? "").split(",").map((p) => p.replace(/^[ \t]+|[ \t]+$/g, ""));
  if (said === undefined || version === undefined || !isAppBackupTold(parts, version))
    throw badRequest(
      "Lantern-App-Backup-Parts is 1 to 32 ids, each once, and goes with Lantern-App-Version, 1 to 64 printable characters (SPEC.md § 9.5).",
    );
  return { parts, app_version: version };
}

/** The routes of the apps' own backups (SPEC.md § 9.5): the caller's account's, and nobody else's (L-9.5-4). */
export abstract class AppAppBackups extends AppSaves {
  private get appBackups(): AppBackupStore {
    return this.appBackupStore as AppBackupStore;
  }

  /** The account's, the oldest first. */
  private async appBackupsOf(
    account: Account,
    homebrew: string | undefined,
    platform: string | undefined,
  ): Promise<StoredAppBackup[]> {
    return (await this.appBackups.backups(AppBase.owner(account))).filter(
      ({ entry }) =>
        (homebrew === undefined || entry.homebrew === homebrew) &&
        (platform === undefined || entry.platform === platform),
    );
  }

  async hAppBackups(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const platform = platformOf(request);
    const asked = request.query.get("homebrew") ?? undefined;
    const homebrew = asked !== undefined ? homebrewId(asked) : undefined;
    // In turn with the changes: what is being erased is not listed.
    const mine = await this.changingAppBackups(() => this.appBackupsOf(account, homebrew, platform));
    const page = this.cursors.page(mine, (b) => [-b.seq], {
      size: this.size(request),
      cursor: request.query.get("cursor"),
      scope: this.cursors.scope("app-backups", AppBase.owner(account), homebrew, platform),
    });
    const items = page.items.map((b) => b.entry);
    return jsonResponse(request, { schema: SCHEMA, items, total: page.total, next: page.next });
  }

  /**
   * Keeps a backup as sent (L-9.5-8), once it says it is encrypted and begins so: what an app sends in clear by
   * mistake is not kept, nor said back (L-9.5-5).
   */
  async hAppBackupPost(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const homebrew = homebrewId(args[0]);
    this.checkAppBackupsOpen();
    const platform = platformOf(request, true) as string;
    if (request.header("Content-Digest") === undefined)
      throw badRequest("Content-Digest: sha-256 is required (SPEC.md § 9.5).");
    const { scheme, key_id } = encryptionField(request.header("Lantern-Save-Encryption") ?? "");
    if (scheme !== e2e.APP_SCHEME || key_id === undefined || !e2e.KEY_ID.test(key_id))
      throw badRequest(
        `An app's backup is encrypted on the device: Lantern-Save-Encryption is ${e2e.APP_SCHEME}; key_id=<16 hex digits> (SPEC.md § 9.5).`,
      );
    this.appBackupTold(request); // refused before anything is read further
    const data = request.body;
    const limits = this.appBackupLimits;
    if (data.length > limits.size)
      throw new HttpProblem(413, "too_large", `An app's backup is ${limits.size} bytes at most here.`);
    checkContentDigest(request);
    if (data.length < LEAST || e2e.keyIdOf(data, true) !== key_id)
      throw badRequest("An app's backup begins with LTNAPP01 and its key id; this one was not kept.");
    const sha256 = sha256Hex(data);
    const owner = AppBase.owner(account);
    const deviceId = account.device as string;
    return this.changingAppBackups(async () => {
      this.checkAppBackupsOpen(); // it may have changed while others were kept
      const told = this.appBackupTold(request); // as may what is asked
      const every = (await this.appBackups.backups(owner)).map((b) => b.entry);
      const same = every.filter((e) => e.homebrew === homebrew && e.platform === platform && e.device_id === deviceId);
      const again = same.find((e) => e.sha256 === sha256);
      // The client did not get the answer (L-9.5-9).
      if (again !== undefined) return jsonResponse(request, { schema: SCHEMA, ...again });
      const going = new Set(same.slice(0, Math.max(0, same.length + 1 - limits.kept)).map((e) => e.backup_id)); // L-9.5-10
      const held = every.reduce((n, e) => (going.has(e.backup_id) ? n : n + e.size), 0);
      if (held + data.length > limits.total)
        throw new HttpProblem(
          413,
          "too_large",
          `An account keeps ${limits.total} bytes of apps' backups here: erase some.`,
        );
      const entry: AppBackup = {
        platform,
        homebrew,
        backup_id: newAppBackupId(),
        created: utc(),
        size: data.length,
        sha256,
        device: account.deviceName || deviceId,
        device_id: deviceId,
        encryption: { scheme: e2e.APP_SCHEME, key_id },
        ...told,
      };
      await this.appBackups.keep(owner, entry, data);
      if (going.size > 0) await this.appBackups.drop(owner, going);
      return jsonResponse(request, { schema: SCHEMA, ...entry }, 201);
    });
  }

  /** What the request says the backup holds, as far as the server asks; 400 or 403 as it must. */
  private appBackupTold(request: ServerRequest): { parts: string[]; app_version: string } | undefined {
    if (this.appBackupParts === undefined) return undefined; // the headers are ignored (L-9.5-35)
    const told = toldBy(request);
    if (told === undefined && this.appBackupParts === "required")
      // L-9.5-33
      throw new HttpProblem(
        403,
        "forbidden",
        "This server keeps a backup of an app only when it is told what kinds of data it holds: allow it in the app, or update the app.",
      );
    return told;
  }

  /** 403 unless new ones are taken (L-9.5-22). */
  private checkAppBackupsOpen(): void {
    if (this.appBackupsMode !== "open")
      throw new HttpProblem(
        403,
        "forbidden",
        "This server takes no new backup of an app; those it has can be read and erased.",
      );
  }

  /** Every one of a homebrew's, from every device: 204 even when there was none. */
  async hAppBackupsErase(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const homebrew = homebrewId(args[0]);
    const platform = platformOf(request);
    await this.changingAppBackups(async () => {
      const gone = new Set((await this.appBackupsOf(account, homebrew, platform)).map((b) => b.entry.backup_id));
      if (gone.size > 0) await this.appBackups.drop(AppBase.owner(account), gone);
    });
    return emptyResponse(request);
  }

  /** One backup: its bytes as sent, or erased. */
  async hAppBackup(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const homebrew = homebrewId(args[0]);
    const backupId = args[1] as string;
    const platform = platformOf(request);
    const owner = AppBase.owner(account);
    const file = await this.changingAppBackups(async () => {
      const found = await this.appBackupsOf(account, homebrew, platform);
      if (!found.some((b) => b.entry.backup_id === backupId)) throw notFound("No such backup.");
      if (request.method !== "DELETE") return this.appBackups.archive(owner, backupId);
      await this.appBackups.drop(owner, new Set([backupId]));
      return undefined;
    });
    if (request.method === "DELETE") return emptyResponse(request);
    if (file === undefined) throw notFound("No such backup.");
    return fileResponse(request, file);
  }
}
