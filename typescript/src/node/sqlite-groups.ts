/** One account's devices together kept in a SQLite file (SPEC.md § 28): `MemoryGroupStore`, surviving a restart. */

import type { GroupStore, StoredGroupDocument } from "../server/groups.ts";
import { SqliteFile, type SqlRow } from "./sqlite.ts";

/** The schema this version writes (SQLite's `user_version`). */
export const GROUPS_SCHEMA = 1;

const TABLES = `
CREATE TABLE group_documents (
    user TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    device TEXT NOT NULL,
    name TEXT NOT NULL,
    seq INTEGER NOT NULL,
    sealed TEXT NOT NULL,
    change INTEGER NOT NULL,
    PRIMARY KEY (user, homebrew, device, name)
);
CREATE TABLE group_seen (
    device TEXT PRIMARY KEY,
    at TEXT NOT NULL
);
CREATE TABLE group_change (
    last INTEGER NOT NULL
);
INSERT INTO group_change (last) VALUES (0)`;

function stored(row: SqlRow): StoredGroupDocument {
  return {
    user: String(row["user"]),
    homebrew: String(row["homebrew"]),
    device: String(row["device"]),
    name: String(row["name"]),
    seq: Number(row["seq"]),
    sealed: String(row["sealed"]),
    change: Number(row["change"]),
  };
}

/** The same groups as `MemoryGroupStore`, in a SQLite file; the file is the Python store's too. */
export class SqliteGroupStore implements GroupStore {
  readonly #file: SqliteFile;

  /** `path` is the file (created readable by its owner alone) or ":memory:"; StoreSchemaError for a newer one. */
  constructor(path: string) {
    this.#file = new SqliteFile(path, {
      what: "groups",
      schema: GROUPS_SCHEMA,
      tables: TABLES,
      sentinel: "group_documents",
    });
  }

  documents(user: string): StoredGroupDocument[] {
    return this.#file.db
      .prepare("SELECT user, homebrew, device, name, seq, sealed, change FROM group_documents WHERE user = ?")
      .all(user)
      .map(stored);
  }

  keep(documents: readonly Omit<StoredGroupDocument, "change">[]): void {
    this.#file.transaction((db) => {
      let last = Number(db.prepare("SELECT last FROM group_change").get()?.["last"] ?? 0);
      const insert = db.prepare(
        `INSERT OR REPLACE INTO group_documents (user, homebrew, device, name, seq, sealed, change)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const d of documents) {
        last += 1;
        insert.run(d.user, d.homebrew, d.device, d.name, d.seq, d.sealed, last);
      }
      db.prepare("UPDATE group_change SET last = ?").run(last);
    });
  }

  change(): number {
    return Number(this.#file.db.prepare("SELECT last FROM group_change").get()?.["last"] ?? 0);
  }

  saw(device: string, at: string): void {
    this.#file.transaction((db) =>
      db.prepare("INSERT OR REPLACE INTO group_seen (device, at) VALUES (?, ?)").run(device, at),
    );
  }

  seen(device: string): string | undefined {
    const row = this.#file.db.prepare("SELECT at FROM group_seen WHERE device = ?").get(device);
    return row === undefined ? undefined : String(row["at"]);
  }

  users(): string[] {
    return this.#file.db
      .prepare("SELECT DISTINCT user FROM group_documents")
      .all()
      .map((row) => String(row["user"]));
  }

  erase(user: string, homebrew?: string, device?: string): void {
    let where = "user = ?";
    const values = [user];
    if (homebrew !== undefined) {
      where += " AND homebrew = ?";
      values.push(homebrew);
    }
    if (device !== undefined) {
      where += " AND device = ?";
      values.push(device);
    }
    this.#file.transaction((db) => {
      db.prepare(`DELETE FROM group_documents WHERE ${where}`).run(...values);
      db.exec("DELETE FROM group_seen WHERE device NOT IN (SELECT device FROM group_documents)");
    });
  }

  clear(): void {
    this.#file.transaction((db) => db.exec("DELETE FROM group_documents; DELETE FROM group_seen"));
  }

  close(): void {
    this.#file.close();
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
