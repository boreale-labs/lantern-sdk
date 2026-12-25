import { LanternError } from "../base.ts";
import { contentDigest } from "../digest.ts";
import * as e2e from "../e2e.ts";
import type { AppBackup, AppBackups } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { APP_BACKUP } from "../limits.ts";
import { HOMEBREW_ID } from "../vocabulary.ts";
import { type Call, type ListOptions, listing, platformQuery, segment } from "./client_common.ts";
import { ClientMessages } from "./client_messages.ts";
import { MemorySink } from "./download.ts";

/** Which of the account's apps' backups to list: of one homebrew, of one platform (the client's own by default). */
export interface AppBackupsOptions extends ListOptions {
  homebrew?: string;
  platform?: string;
}

function appBackupPath(homebrew: string, backupId?: string): string {
  if (!HOMEBREW_ID.test(homebrew)) throw new RangeError(`${JSON.stringify(homebrew)} is not a homebrew's id`);
  return `/app-backups/${segment(homebrew)}${backupId !== undefined ? `/${segment(backupId)}` : ""}`;
}

/**
 * An app's own backups (SPEC.md § 9.5): what a homebrew holds of its user, encrypted on the device (e2e.ts, with
 * `{ homebrew }`) before anything leaves.
 */
export abstract class ClientAppBackups extends ClientMessages {
  protected _appBackups(o: AppBackupsOptions): Call<AppBackups> {
    if (o.homebrew !== undefined) appBackupPath(o.homebrew); // an id, or a RangeError
    return {
      method: "GET",
      path: "/app-backups",
      what: "app backups",
      query: [...platformQuery(o.platform), ...listing(o.pageSize, o.cursor, { homebrew: o.homebrew })],
      read: models.readAppBackups,
    };
  }
  /** The account's backups of its apps, from every device, the newest first (scope app_backups). */
  async appBackups(options: AppBackupsOptions = {}): Promise<AppBackups> {
    return this.send(this._appBackups(options));
  }
  iterAppBackups(options: Omit<AppBackupsOptions, "cursor"> = {}): AsyncGenerator<AppBackup> {
    return this.pages(
      this._appBackups(options),
      (p) => p.items,
      (p) => p.next,
    );
  }

  /**
   * Whether an app may send its backups here: false where the server does not offer them, and where it is closed to new
   * ones (`offers("app_backups")` is then true: those it has can still be read and erased).
   */
  async appBackupsOpen(): Promise<boolean> {
    return (await this.offers("app_backups")) && this.hello?.limits?.app_backups_new !== false;
  }

  /**
   * Sends an app's own backup, which `sealed = await e2e.encryptBytes(key, content, { homebrew })` encrypted: this never
   * takes the content nor the key. After a cut, send the same `sealed` again, never a new encryption of it: the server
   * answers with the one it has (L-9.5-9). Nothing leaves when the server does not take it (appBackupsOpen();
   * LanternError), when `sealed` is not encrypted (DecryptionError) or is above `limits.app_backup_size` (RangeError).
   * An app asks its user before the first one, naming the server (L-9.5-12), and puts no token and no key in it
   * (L-9.5-13).
   */
  async sendAppBackup(homebrew: string, sealed: Uint8Array, options: { platform?: string } = {}): Promise<AppBackup> {
    const path = appBackupPath(homebrew);
    this.needsPlatform(options.platform, "an app's backup");
    if (!(await this.offers("app_backups")))
      throw new LanternError("the server does not offer this account the apps' own backups"); // L-9.5-2
    if (!(await this.appBackupsOpen()))
      throw new LanternError("the server takes no new backup of an app; those it has can be read and erased"); // L-9.5-23
    const keyId = e2e.keyIdOf(sealed, true);
    if (keyId === undefined || sealed.length < e2e.HEADER + e2e.TAG)
      throw new e2e.DecryptionError(`not a whole backup encrypted with ${e2e.APP_SCHEME}: nothing was sent`);
    const most = this.hello?.limits?.app_backup_size;
    if (most !== undefined && sealed.length > most)
      throw new RangeError(`an app's backup is ${most} bytes at most on this server`);
    return this.send({
      method: "POST",
      path,
      what: "app backup",
      query: platformQuery(options.platform),
      raw: sealed,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Digest": contentDigest(sealed),
        "Lantern-Save-Encryption": e2e.encryptionHeader({ scheme: e2e.APP_SCHEME, key_id: keyId }, true),
      },
      statuses: [200, 201],
      read: models.readAppBackup,
    });
  }

  /**
   * What a backup of `homebrew` holds: its key's id compared before anything is downloaded (L-9.5-15), its bytes checked
   * against its sha256, then decrypted whole; DecryptionError otherwise, and nothing is given. An app asks its user
   * before it replaces what the device holds (L-9.5-18).
   */
  async openAppBackup(homebrew: string, backup: AppBackup, key: e2e.SaveKey): Promise<Uint8Array> {
    const path = appBackupPath(homebrew, backup.backup_id);
    if (backup.homebrew !== homebrew) throw new e2e.DecryptionError("a backup of another homebrew");
    if (backup.encryption.scheme !== e2e.APP_SCHEME)
      throw new e2e.DecryptionError(`not a backup encrypted with ${e2e.APP_SCHEME}`);
    const mine = await key.keyId();
    if (backup.encryption.key_id !== mine)
      throw new e2e.DecryptionError(`a backup of the key ${backup.encryption.key_id}, not of ${mine}`);
    if (backup.size > APP_BACKUP) throw new e2e.DecryptionError(`an app's backup is ${APP_BACKUP} bytes at most`);
    await this.ensureBase();
    const sink = new MemorySink();
    // Its own platform: the client may be of another.
    const url = `${this.v1(path)}?platform=${segment(backup.platform)}`;
    await this.download(url, sink, { sha256: backup.sha256, size: backup.size, resume: false });
    return e2e.decryptBytes(key, sink.bytes(), { homebrew });
  }

  /** Erases one backup of the account. */
  async deleteAppBackup(backup: AppBackup): Promise<void> {
    const call = this._deletion(appBackupPath(backup.homebrew, backup.backup_id), "app backup");
    await this.send({ ...call, query: platformQuery(backup.platform) });
  }

  /**
   * Erases every backup the account has of a homebrew, from every device: on `platform`, the client's own, or on all
   * when neither is given. No error when there was none.
   */
  async deleteAppBackups(homebrew: string, options: { platform?: string } = {}): Promise<void> {
    const call = this._deletion(appBackupPath(homebrew), "app backups");
    await this.send({ ...call, query: platformQuery(options.platform) });
  }
}
