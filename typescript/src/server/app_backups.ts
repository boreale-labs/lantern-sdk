/**
 * The apps' own backups, on the server's side (SPEC.md § 9.5): what LanternApp keeps of what a homebrew holds of its
 * user, encrypted on the device under a key this server never has.
 *
 * `AppBackupStore` is what LanternApp needs; `MemoryAppBackupStore` keeps them in memory, `FileAppBackupStore` in a
 * folder. LanternApp does the protocol's work: the scheme and the key id a backup must begin with, Content-Digest, the
 * limits (`AppBackupLimits`), the same bytes sent again, the oldest dropped, and erasing an account's when it is
 * deleted. A store keeps bytes and documents, and has nothing to open them with.
 */

import { randomBytes } from "node:crypto";
import { readFile, rm, stat } from "node:fs/promises";
import { join } from "node:path";
import { DocumentError, isObject, SCHEMA } from "../base.ts";
import { type AppBackup, readAppBackup } from "../generated/models.ts";
import { APP_BACKUP } from "../limits.ts";
import { writeFileAtomic } from "../node/fsafe.ts";
import { FileRef } from "./files.ts";
import { HttpProblem } from "./http.ts";

/** What a server's owner may say of the family: at 0, open, or closed to new backups. */
export const APP_BACKUPS_MODES = ["off", "open", "closed"] as const;
export type AppBackupsMode = (typeof APP_BACKUPS_MODES)[number];
/** The ids this toolkit gives (safe as file names). */
const BACKUP_ID = /^b_[A-Za-z0-9_-]{1,64}$/;

export function newAppBackupId(): string {
  return `b_${randomBytes(9).toString("base64url")}`;
}

/**
 * `limits.app_backup_size` (`size`, the largest backup, 1 to 64 MiB; 8 by default) and `limits.app_backups_kept`
 * (`kept`, how many per homebrew, platform and device; 10); `total`, the bytes one account keeps in all (256 MiB; 413
 * beyond, and nothing is dropped to make room).
 */
export interface AppBackupLimits {
  size: number;
  kept: number;
  total: number;
}

/** `limits` over the defaults; a RangeError outside SPEC.md § 9.5. */
export function appBackupLimits(limits: Partial<AppBackupLimits> = {}): AppBackupLimits {
  const out: AppBackupLimits = { size: 8 << 20, kept: 10, total: 256 << 20, ...limits };
  if (
    ![out.size, out.kept, out.total].every((n) => Number.isSafeInteger(n) && n >= 1) ||
    out.size < 1 << 20 ||
    out.size > APP_BACKUP ||
    out.total < out.size
  )
    throw new RangeError("app backup limits: size 1 to 64 MiB, kept 1 or more, total size or more (SPEC.md § 9.5)");
  return out;
}

/** A backup, as kept: its document, and `seq`, its order, which the store gives and never gives again. */
export interface StoredAppBackup {
  seq: number;
  entry: AppBackup;
}

type Maybe<T> = T | Promise<T>;

/** What LanternApp keeps of the apps' own backups. It makes one change at a time. */
export interface AppBackupStore {
  /** The account's backups, of every homebrew, the oldest kept first. */
  backups(user: string): Maybe<readonly StoredAppBackup[]>;
  /** A backup's bytes, as sent; undefined when the account has none of that id. */
  archive(user: string, backupId: string): Maybe<FileRef | undefined>;
  /** Keeps a new backup. */
  keep(user: string, entry: AppBackup, data: Uint8Array): Maybe<void>;
  /** Erases backups of the account, their bytes with them; an id it has not is nothing. */
  drop(user: string, backupIds: ReadonlySet<string>): Maybe<void>;
  /** Erases every backup of an account (SPEC.md § 5.7). */
  forget(user: string): Maybe<void>;
  /** Erases the parts and versions kept of every backup, of every account; the backups stay (SPEC.md § 9.5). */
  forgetParts(): Maybe<void>;
}

/** A backup as clients see it: without what another writer kept beside it. */
function publicEntry(e: AppBackup): AppBackup {
  return {
    platform: e.platform,
    homebrew: e.homebrew,
    backup_id: e.backup_id,
    created: e.created,
    size: e.size,
    sha256: e.sha256,
    device: e.device,
    device_id: e.device_id,
    encryption: { scheme: e.encryption.scheme, key_id: e.encryption.key_id },
    ...(e.parts !== undefined ? { parts: [...e.parts] } : {}),
    ...(e.app_version !== undefined ? { app_version: e.app_version } : {}),
  };
}

/** The apps' own backups, held in memory. */
export class MemoryAppBackupStore implements AppBackupStore {
  readonly #kept = new Map<string, (StoredAppBackup & { data: Uint8Array })[]>();
  #seq = 0;

  backups(user: string): StoredAppBackup[] {
    return (this.#kept.get(user) ?? []).map(({ seq, entry }) => ({ seq, entry }));
  }

  archive(user: string, backupId: string): FileRef | undefined {
    const found = this.#kept.get(user)?.find((b) => b.entry.backup_id === backupId);
    return found !== undefined ? FileRef.ofBytes(found.data) : undefined;
  }

  keep(user: string, entry: AppBackup, data: Uint8Array): void {
    const mine = this.#kept.get(user) ?? [];
    this.#kept.set(user, [...mine, { seq: ++this.#seq, entry: publicEntry(entry), data: new Uint8Array(data) }]);
  }

  drop(user: string, backupIds: ReadonlySet<string>): void {
    const mine = this.#kept.get(user) ?? [];
    this.#kept.set(
      user,
      mine.filter((b) => !backupIds.has(b.entry.backup_id)),
    );
  }

  forget(user: string): void {
    this.#kept.delete(user);
  }

  forgetParts(): void {
    for (const kept of this.#kept.values())
      for (const b of kept) {
        const { parts: _p, app_version: _v, ...entry } = b.entry;
        b.entry = entry;
      }
  }
}

/**
 * The apps' own backups in a folder, for one process: `index.json` (their documents, with its `schema`) and
 * `data/<backup id>`, the bytes as sent. The Python toolkit's FileAppBackups reads and writes the same folder.
 *
 * The index follows the rule of versioned formats: one of a newer `schema` than this toolkit's reads as no backup at
 * all and is never written over (every write then answers 503); one this toolkit rewrites keeps the keys it does not
 * know, its own and each entry's.
 */
export class FileAppBackupStore implements AppBackupStore {
  readonly folder: string;
  /** False when the index is of a newer schema: nothing is listed, nothing written. */
  readonly writable: boolean;
  #index: Record<string, unknown>;

  private constructor(folder: string, index: Record<string, unknown> | undefined) {
    this.folder = folder;
    this.writable = index !== undefined;
    this.#index = index ?? {};
  }

  /** The store of `folder`, made when absent; a DocumentError names an index that is not one. */
  static async open(folder: string): Promise<FileAppBackupStore> {
    const path = join(folder, "index.json");
    let text: string;
    try {
      text = await readFile(path, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      return new FileAppBackupStore(folder, { schema: SCHEMA, count: 0, backups: [] });
    }
    let doc: unknown;
    try {
      doc = JSON.parse(text);
    } catch {
      throw new DocumentError("not JSON", path);
    }
    const schema = isObject(doc) ? doc["schema"] : undefined;
    if (!isObject(doc) || !Number.isInteger(schema)) throw new DocumentError("an object with an integer schema", path);
    return new FileAppBackupStore(folder, (schema as number) > SCHEMA ? undefined : doc);
  }

  get #entries(): readonly unknown[] {
    const entries = this.#index["backups"];
    return Array.isArray(entries) ? entries : [];
  }

  #data(backupId: string): string {
    if (!BACKUP_ID.test(backupId)) throw new RangeError("unsafe backup id");
    return join(this.folder, "data", backupId);
  }

  #checkWritable(): void {
    if (!this.writable)
      throw new HttpProblem(
        503,
        "unavailable",
        "The index of the apps' backups is of a newer schema than this server: it keeps none now.",
        { headers: { "Retry-After": "3600" } },
      );
  }

  /** The index with `changes`, on the disk, then here. */
  async #write(changes: Record<string, unknown>): Promise<void> {
    const index = { ...this.#index, ...changes };
    await writeFileAtomic(join(this.folder, "index.json"), JSON.stringify(index), 0o600);
    this.#index = index;
  }

  /** The account's entries this version reads, each with the record it is in. */
  #mine(user: string): (StoredAppBackup & { raw: unknown })[] {
    const out: (StoredAppBackup & { raw: unknown })[] = [];
    for (const raw of this.#entries) {
      if (!isObject(raw) || raw["user"] !== user) continue;
      const { seq } = raw;
      try {
        const entry = publicEntry(readAppBackup(raw));
        if (Number.isInteger(seq) && BACKUP_ID.test(entry.backup_id)) out.push({ seq: seq as number, entry, raw });
      } catch (e) {
        if (!(e instanceof DocumentError)) throw e; // a record not of this version's form is left as it is
      }
    }
    return out;
  }

  backups(user: string): StoredAppBackup[] {
    return this.#mine(user).map(({ seq, entry }) => ({ seq, entry }));
  }

  async archive(user: string, backupId: string): Promise<FileRef | undefined> {
    const entry = this.#mine(user).find((b) => b.entry.backup_id === backupId)?.entry;
    if (entry === undefined) return undefined;
    const path = this.#data(backupId);
    try {
      if ((await stat(path)).size !== entry.size) return undefined;
    } catch {
      return undefined;
    }
    return new FileRef({ path, size: entry.size, sha256: entry.sha256 });
  }

  async keep(user: string, entry: AppBackup, data: Uint8Array): Promise<void> {
    this.#checkWritable();
    await writeFileAtomic(this.#data(entry.backup_id), data, 0o600);
    const last = this.#index["count"];
    const seq = (Number.isInteger(last) ? (last as number) : 0) + 1;
    await this.#write({ count: seq, backups: [...this.#entries, { user, seq, ...publicEntry(entry) }] });
  }

  drop(user: string, backupIds: ReadonlySet<string>): Promise<void> {
    return this.#erase(user, (id) => backupIds.has(id));
  }

  forget(user: string): Promise<void> {
    return this.#erase(user, () => true);
  }

  async forgetParts(): Promise<void> {
    if (!this.writable) return; // a newer writer's index is never written over
    let told = false;
    const backups = this.#entries.map((raw) => {
      if (!isObject(raw) || (!("parts" in raw) && !("app_version" in raw))) return raw;
      told = true;
      const { parts: _p, app_version: _v, ...rest } = raw;
      return rest;
    });
    if (told) await this.#write({ backups });
  }

  async #erase(user: string, chosen: (backupId: string) => boolean): Promise<void> {
    this.#checkWritable();
    const gone = this.#mine(user).filter((b) => chosen(b.entry.backup_id));
    if (gone.length === 0) return;
    // The bytes first: a crash here leaves an entry to erase again, never bytes.
    for (const { entry } of gone) await rm(this.#data(entry.backup_id), { force: true });
    const raws = new Set(gone.map((b) => b.raw));
    await this.#write({ backups: this.#entries.filter((e) => !raws.has(e)) });
  }
}
