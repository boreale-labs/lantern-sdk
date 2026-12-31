import { DocumentError, LanternError } from "../base.ts";
import { contentDigest } from "../digest.ts";
import * as e2e from "../e2e.ts";
import { ProblemError, UnexpectedResponse } from "../errors.ts";
import type { AppBackup, AppBackups } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { APP_BACKUP } from "../limits.ts";
import { APP_BACKUP_PARTS, type AppBackupParts, HOMEBREW_ID, isAppBackupTold } from "../vocabulary.ts";
import { type Call, ERROR_BODY, type ListOptions, listing, platformQuery, segment } from "./client_common.ts";
import { ClientMessages } from "./client_messages.ts";
import { MemorySink } from "./download.ts";
import { checkRange } from "./route.ts";
import { readBody } from "./transport.ts";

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
 * What appBackupReader() gives: random access to what a backup holds, fetched and opened chunk by chunk. Restore a part
 * only once its digest, read from inside the backup, matches what was read (L-9.5-25). wipe() it once done.
 */
export class AppBackupReader {
  /** The bytes the backup holds. */
  readonly size: number;
  readonly #chunks: e2e.AppBackupChunks;
  readonly #fetch: (start: number, end: number) => Promise<Uint8Array>;
  readonly #opened = new Map<number, Uint8Array>();
  #wiped = false;

  /** Made by appBackupReader(). */
  constructor(chunks: e2e.AppBackupChunks, fetch: (start: number, end: number) => Promise<Uint8Array>) {
    this.#chunks = chunks;
    this.#fetch = fetch;
    this.#opened.set(chunks.count - 1, chunks.last);
    this.size = chunks.contentSize;
  }

  #check(): void {
    if (this.#wiped) throw new LanternError("this backup's reader was wiped");
    if (this.#chunks.refused)
      throw new e2e.DecryptionError("a chunk of this backup did not open: nothing of it is restored");
  }

  /**
   * `length` bytes from `offset` of what the backup holds, fewer at its end; DecryptionError when a chunk does not open,
   * and from then on: nothing of the backup is then restored.
   */
  async read(offset: number, length: number): Promise<Uint8Array> {
    if (![offset, length].every((n) => Number.isSafeInteger(n) && n >= 0))
      throw new RangeError("an offset and a length are whole numbers from 0");
    this.#check();
    const end = Math.min(this.size, offset + length);
    if (offset >= end) return new Uint8Array();
    const first = Math.floor(offset / e2e.CHUNK);
    const last = Math.floor((end - 1) / e2e.CHUNK);
    const size = this.#chunks.size;
    for (let index = first; index <= last; index++) {
      if (this.#opened.has(index)) continue;
      // The chunks not held yet that follow each other are one request.
      let stop = index;
      while (stop < last && !this.#opened.has(stop + 1)) stop++;
      const begin = e2e.appChunkRange(size, index)[0];
      const sealed = await this.#fetch(begin, e2e.appChunkRange(size, stop)[1]);
      this.#check(); // it may have been wiped, or a chunk refused, while this waited
      for (let n = index; n <= stop; n++) {
        const [a, z] = e2e.appChunkRange(size, n);
        this.#opened.set(n, this.#chunks.chunk(n, sealed.subarray(a - begin, z - begin + 1)));
      }
      index = stop;
    }
    const out = new Uint8Array(end - offset);
    for (let n = first; n <= last; n++) {
      const at = n * e2e.CHUNK;
      const piece = (this.#opened.get(n) as Uint8Array).subarray(Math.max(0, offset - at), end - at);
      out.set(piece, Math.max(0, at - offset));
    }
    return out;
  }

  /** Zeroes the file key and the chunks held: nothing more is read. */
  wipe(): void {
    this.#chunks.wipe();
    for (const piece of this.#opened.values()) piece.fill(0);
    this.#opened.clear();
    this.#wiped = true;
  }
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
   * How the server asks what an app's backup holds: "optional" (offer it, nothing ticked), "proposed" (it may be ticked,
   * saying that the server proposes it), "required" (no backup without it here), or undefined (offer nothing). Where it
   * asks, say that the server will read the kinds of data and the app's version, and name the kinds (L-9.5-27); ask again
   * before the next backup once it asks more than when the user answered (L-9.5-29).
   */
  async appBackupParts(): Promise<AppBackupParts | undefined> {
    if (this.hello === undefined) await this.handshake();
    return this.#partsAsked();
  }

  #partsAsked(): AppBackupParts | undefined {
    const asked = this.hello?.limits?.app_backup_parts;
    return APP_BACKUP_PARTS.find((level) => level === asked);
  }

  /**
   * Sends an app's own backup, which `sealed = await e2e.encryptBytes(key, content, { homebrew })` encrypted: this never
   * takes the content nor the key. After a cut, send the same `sealed` again, never a new encryption of it: the server
   * answers with the one it has (L-9.5-9). Nothing leaves when the server does not take it (appBackupsOpen();
   * LanternError), when `sealed` is not encrypted (DecryptionError) or is above `limits.app_backup_size` (RangeError).
   * An app asks its user before the first one, naming the server (L-9.5-12), and puts no token and no key in it
   * (L-9.5-13).
   *
   * `parts` (ids of kinds of data, never a name, a count or a size) and `appVersion` are given only once the user agreed
   * for this server (L-9.5-26, L-9.5-30), both or neither, else RangeError; they leave only when appBackupParts() is not
   * undefined. At "required", nothing is sent without them (LanternError). After a 403 `forbidden`, the handshake is read
   * again, the server perhaps asking more now.
   */
  async sendAppBackup(
    homebrew: string,
    sealed: Uint8Array,
    options: { platform?: string; parts?: readonly string[]; appVersion?: string } = {},
  ): Promise<AppBackup> {
    const path = appBackupPath(homebrew);
    this.needsPlatform(options.platform, "an app's backup");
    if (!(await this.offers("app_backups")))
      throw new LanternError("the server does not offer this account the apps' own backups"); // L-9.5-2
    if (!(await this.appBackupsOpen()))
      throw new LanternError("the server takes no new backup of an app; those it has can be read and erased"); // L-9.5-23
    const keyId = e2e.keyIdOf(sealed, true);
    if (keyId === undefined || sealed.length < e2e.HEADER + e2e.TAG)
      throw new e2e.DecryptionError(`not a whole backup encrypted with ${e2e.APP_SCHEME}: nothing was sent`);
    const told: Record<string, string> = {};
    const { parts, appVersion } = options;
    if (parts !== undefined || appVersion !== undefined) {
      if (parts === undefined || appVersion === undefined || !isAppBackupTold(parts, appVersion))
        // L-9.5-30, L-9.5-31
        throw new RangeError("parts are 1 to 32 ids, each once, with appVersion, 1 to 64 printable characters");
      if (this.#partsAsked() !== undefined) {
        told["Lantern-App-Backup-Parts"] = parts.join(", ");
        told["Lantern-App-Version"] = appVersion;
      }
    }
    if (this.#partsAsked() === "required" && parts === undefined)
      // L-9.5-28
      throw new LanternError("the server keeps no backup of an app unless told what kinds of data it holds");
    const most = this.hello?.limits?.app_backup_size;
    if (most !== undefined && sealed.length > most)
      throw new RangeError(`an app's backup is ${most} bytes at most on this server`);
    const call: Call<AppBackup> = {
      method: "POST",
      path,
      what: "app backup",
      query: platformQuery(options.platform),
      raw: sealed,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Digest": contentDigest(sealed),
        "Lantern-Save-Encryption": e2e.encryptionHeader({ scheme: e2e.APP_SCHEME, key_id: keyId }, true),
        ...told,
      },
      statuses: [200, 201],
      read: models.readAppBackup,
    };
    try {
      return await this.send(call);
    } catch (error) {
      // Best effort: the refusal is what the caller is told.
      if (error instanceof ProblemError && error.status === 403 && error.code === "forbidden")
        await this.handshake().catch(() => undefined);
      throw error;
    }
  }

  /**
   * What a backup of `homebrew` holds: its key's id compared before anything is downloaded (L-9.5-15), its bytes checked
   * against its sha256, then decrypted whole; DecryptionError otherwise, and nothing is given. An app asks its user
   * before it replaces what the device holds (L-9.5-18).
   */
  async openAppBackup(homebrew: string, backup: AppBackup, key: e2e.SaveKey): Promise<Uint8Array> {
    const url = await this.#appBackupUrl(homebrew, backup, key);
    const sink = new MemorySink();
    await this.download(url, sink, { sha256: backup.sha256, size: backup.size, resume: false });
    return e2e.decryptBytes(key, sink.bytes(), { homebrew });
  }

  /**
   * A backup read in part, to restore one kind of data without the rest (SPEC.md § 9.5): the header and the last chunk
   * are read by ranges and opened, DecryptionError otherwise (L-9.5-24); read() then gives any bytes of what it holds,
   * fetching the chunks that hold them. Refused before anything is downloaded as openAppBackup() refuses.
   */
  async appBackupReader(homebrew: string, backup: AppBackup, key: e2e.SaveKey): Promise<AppBackupReader> {
    const url = await this.#appBackupUrl(homebrew, backup, key);
    const { size, sha256 } = backup;
    const fetch = (start: number, end: number) => this.#fetchRange(url, start, end, { sha256, size });
    const count = e2e.appChunkCount(size);
    const [start, end] = e2e.appChunkRange(size, count - 1);
    let head: Uint8Array;
    let last: Uint8Array;
    if (count === 1) {
      const whole = await fetch(0, end);
      head = whole.subarray(0, e2e.HEADER);
      last = whole.subarray(e2e.HEADER);
    } else {
      head = await fetch(0, e2e.HEADER - 1);
      last = await fetch(start, end);
    }
    return new AppBackupReader(await e2e.AppBackupChunks.open(key, head, size, last, { homebrew }), fetch);
  }

  /** Where a backup of `homebrew` is read, once this key can open it for this homebrew (L-9.5-15). */
  async #appBackupUrl(homebrew: string, backup: AppBackup, key: e2e.SaveKey): Promise<string> {
    const path = appBackupPath(homebrew, backup.backup_id);
    if (backup.homebrew !== homebrew) throw new e2e.DecryptionError("a backup of another homebrew");
    if (backup.encryption.scheme !== e2e.APP_SCHEME)
      throw new e2e.DecryptionError(`not a backup encrypted with ${e2e.APP_SCHEME}`);
    const mine = await key.keyId();
    if (backup.encryption.key_id !== mine)
      throw new e2e.DecryptionError(`a backup of the key ${backup.encryption.key_id}, not of ${mine}`);
    if (backup.size > APP_BACKUP) throw new e2e.DecryptionError(`an app's backup is ${APP_BACKUP} bytes at most`);
    await this.ensureBase();
    // Its own platform: the client may be of another.
    return `${this.v1(path)}?platform=${segment(backup.platform)}`;
  }

  /** The bytes `start` to `end` of the server's file at `url`, whole in memory. */
  async #fetchRange(
    url: string,
    start: number,
    end: number,
    file: { sha256: string; size: number },
  ): Promise<Uint8Array> {
    await this.enter(this.fileFamily(url));
    const headers = { Accept: "*/*", "Accept-Encoding": "identity", Range: `bytes=${start}-${end}` };
    const request = await this.prepare("GET", this.url(url), { headers });
    const response = await this.transport.send(request, { timeout: this.timeout });
    this.lastSpki = response.spki;
    try {
      if (response.status >= 400) {
        let body: Uint8Array = new Uint8Array();
        try {
          body = await readBody(response, ERROR_BODY, url);
        } catch (e) {
          if (!(e instanceof DocumentError)) throw e;
        }
        throw this.refusal(url, response.status, response.headers, body);
      }
      checkRange(url, response, start, end, file);
      const out = new Uint8Array(end - start + 1);
      let got = 0;
      for await (const chunk of response.body()) {
        if (got + chunk.length > out.length) {
          got += chunk.length;
          break;
        }
        out.set(chunk, got);
        got += chunk.length;
      }
      if (got !== out.length)
        throw new UnexpectedResponse(`${url}: ${got} bytes for bytes=${start}-${end}`, response.status);
      return out;
    } finally {
      await response.cancel();
    }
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
