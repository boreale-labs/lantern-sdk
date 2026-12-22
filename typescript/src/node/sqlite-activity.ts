/** What an account's devices did, kept in a SQLite file (SPEC.md § 5.8): `MemoryActivityStore`, surviving a restart. */

import { ACTIVITY_LIMIT, type ActivityStore, type NewActivity, type StoredActivity } from "../server/activity.ts";
import { SqliteFile, type SqlRow, text } from "./sqlite.ts";

/** The schema this version writes (SQLite's `user_version`). */
export const ACTIVITY_SCHEMA = 1;

const TABLES = `
CREATE TABLE activity (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL,
    user TEXT NOT NULL,
    kind TEXT NOT NULL,
    time TEXT NOT NULL,
    device TEXT NOT NULL,
    device_id TEXT NOT NULL,
    platform TEXT,
    title_id TEXT,
    homebrew TEXT,
    name TEXT
);
CREATE INDEX activity_by_user ON activity(user, seq);
CREATE INDEX activity_by_time ON activity(time)`;

const COLUMNS = "id, user, kind, time, device, device_id, platform, title_id, homebrew, name";

function item(row: SqlRow): StoredActivity {
  const out: StoredActivity = {
    id: String(row["id"]),
    user: String(row["user"]),
    kind: String(row["kind"]),
    time: String(row["time"]),
    device: String(row["device"]),
    deviceId: String(row["device_id"]),
    seq: Number(row["seq"]),
  };
  const platform = text(row["platform"]);
  const titleId = text(row["title_id"]);
  const homebrew = text(row["homebrew"]);
  const name = text(row["name"]);
  if (platform !== undefined) out.platform = platform;
  if (titleId !== undefined) out.titleId = titleId;
  if (homebrew !== undefined) out.homebrew = homebrew;
  if (name !== undefined) out.name = name;
  return out;
}

/** The same activity as `MemoryActivityStore`, in a SQLite file. */
export class SqliteActivityStore implements ActivityStore {
  readonly #file: SqliteFile;

  /** `path` is the file (created readable by its owner alone) or ":memory:"; StoreSchemaError for a newer one. */
  constructor(path: string) {
    this.#file = new SqliteFile(path, {
      what: "activity",
      schema: ACTIVITY_SCHEMA,
      tables: TABLES,
      sentinel: "activity",
    });
  }

  add(i: NewActivity, since: string): boolean {
    const of = [i.platform ?? null, i.titleId ?? null, i.homebrew ?? null];
    return this.#file.transaction((db) => {
      if (i.kind === "download") {
        const same = db
          .prepare(
            `SELECT 1 FROM activity WHERE user = ? AND kind = 'download' AND time > ? AND device_id = ?
             AND platform IS ? AND title_id IS ? AND homebrew IS ?`,
          )
          .get(i.user, since, i.deviceId, ...of);
        if (same !== undefined) return false;
      }
      db.prepare(`INSERT INTO activity (${COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
        i.id,
        i.user,
        i.kind,
        i.time,
        i.device,
        i.deviceId,
        ...of,
        i.name ?? null,
      );
      db.prepare(
        `DELETE FROM activity WHERE user = ? AND seq <=
         (SELECT seq FROM activity WHERE user = ? ORDER BY seq DESC LIMIT 1 OFFSET ?)`,
      ).run(i.user, i.user, ACTIVITY_LIMIT);
      return true;
    });
  }

  activity(user: string, since: string): StoredActivity[] {
    return this.#file.db
      .prepare(`SELECT ${COLUMNS}, seq FROM activity WHERE user = ? AND time > ? ORDER BY seq DESC`)
      .all(user, since)
      .map(item);
  }

  purge(until: string): void {
    this.#file.transaction((db) => db.prepare("DELETE FROM activity WHERE time <= ?").run(until));
  }

  forget(user: string): void {
    this.#file.transaction((db) => db.prepare("DELETE FROM activity WHERE user = ?").run(user));
  }

  close(): void {
    this.#file.close();
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
