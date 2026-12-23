/**
 * Telemetry kept in a SQLite file (SPEC.md § 5.10): what `MemoryTelemetryStore` is, surviving a restart.
 *
 * What is erased is erased from the file too: its pages are overwritten, and its log emptied. Keep the file out of the
 * server's own backups, which would bring back what a person erased (L-5.10-40).
 */

import type { DatabaseSync } from "node:sqlite";
import {
  historyOf,
  type StoredTelemetry,
  type TelemetryHistory,
  type TelemetryKey,
  type TelemetryStore,
} from "../server/telemetry.ts";
import { SqliteFile, type SqlRow, type SqlValue, text } from "./sqlite.ts";

/** The schema this version writes (SQLite's `user_version`). */
export const TELEMETRY_SCHEMA = 1;

const TABLES = `
CREATE TABLE telemetry (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    user TEXT NOT NULL,
    console TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    platform TEXT NOT NULL,
    consent TEXT NOT NULL,
    received TEXT NOT NULL,
    device TEXT NOT NULL,
    device_id TEXT NOT NULL,
    uses TEXT NOT NULL,
    sections TEXT NOT NULL,
    refused TEXT NOT NULL,
    stopped TEXT NOT NULL,
    size INTEGER NOT NULL,
    since TEXT,
    history_days INTEGER,
    history_size INTEGER NOT NULL,
    document TEXT NOT NULL,
    history TEXT,
    UNIQUE (user, console, homebrew)
);
CREATE TABLE telemetry_ended (
    user TEXT NOT NULL,
    console TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    consent TEXT NOT NULL,
    PRIMARY KEY (user, console, homebrew)
)`;

/**
 * What the rankings add, to a new file as to one made before them. The schema stays the same: who does not know them
 * reads the file all the same.
 */
const WITH_RANKINGS = [
  "ALTER TABLE telemetry ADD COLUMN rankings_accounts INTEGER",
  "CREATE TABLE telemetry_rankings (one INTEGER PRIMARY KEY CHECK (one = 1), rankings TEXT NOT NULL)",
];

const COLUMNS =
  "user, console, homebrew, platform, consent, received, device, device_id, uses, sections, refused, stopped, size, " +
  "since, history_days, history_size, rankings_accounts";
const KEY = "user = ? AND console = ? AND homebrew = ?";

function keyValues(key: TelemetryKey): [string, string, string] {
  return [key.user, key.console, key.homebrew];
}

function entryOf(row: SqlRow): StoredTelemetry {
  const words = (column: string): string[] => String(row[column]).split(" ").filter(Boolean);
  const since = text(row["since"]);
  return {
    user: String(row["user"]),
    console: String(row["console"]),
    homebrew: String(row["homebrew"]),
    platform: String(row["platform"]),
    consent: String(row["consent"]),
    received: String(row["received"]),
    device: String(row["device"]),
    deviceId: String(row["device_id"]),
    uses: words("uses"),
    sections: words("sections"),
    refused: words("refused"),
    stopped: words("stopped"),
    size: Number(row["size"]),
    ...(since !== undefined ? { since } : {}),
    historyDays: row["history_days"] === null ? null : Number(row["history_days"]),
    historySize: Number(row["history_size"]),
    ...(row["rankings_accounts"] !== null ? { rankingsAccounts: Number(row["rankings_accounts"]) } : {}),
    seq: Number(row["seq"]),
  };
}

/** The same telemetry as `MemoryTelemetryStore`, in a SQLite file. */
export class SqliteTelemetryStore implements TelemetryStore {
  readonly #file: SqliteFile;

  /** `path` is the file (created readable by its owner alone) or ":memory:"; StoreSchemaError for a newer one. */
  constructor(path: string) {
    this.#file = new SqliteFile(path, {
      what: "telemetry",
      schema: TELEMETRY_SCHEMA,
      tables: TABLES,
      sentinel: "telemetry",
    });
    this.#file.db.exec("PRAGMA secure_delete = ON");
    this.#addRankings();
  }

  #addRankings(): void {
    const ranked = (): boolean =>
      this.#file.db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'telemetry_rankings'").get() !== undefined;
    if (ranked()) return;
    this.#file.transaction((db) => {
      if (!ranked()) for (const statement of WITH_RANKINGS) db.exec(statement); // another process may have meanwhile
    });
  }

  /** What was erased leaves the write-ahead log too; another connection that reads puts it off, no more. */
  #emptyLog(): void {
    this.#file.db.prepare("PRAGMA wal_checkpoint(TRUNCATE)").all();
  }

  #erase(work: (db: DatabaseSync) => void): void {
    this.#file.transaction(work);
    this.#emptyLog();
  }

  #one(column: string, table: string, key: TelemetryKey): string | undefined {
    const row = this.#file.db.prepare(`SELECT ${column} FROM ${table} WHERE ${KEY}`).get(...keyValues(key));
    return text(row?.[column]);
  }

  entries(user?: string): StoredTelemetry[] {
    const [where, args] = user !== undefined ? ["WHERE user = ?", [user]] : ["", []];
    return this.#file.db
      .prepare(`SELECT ${COLUMNS}, seq FROM telemetry ${where} ORDER BY seq`)
      .all(...args)
      .map(entryOf);
  }

  document(key: TelemetryKey): Record<string, unknown> | undefined {
    const kept = this.#one("document", "telemetry", key);
    return kept !== undefined ? (JSON.parse(kept) as Record<string, unknown>) : undefined;
  }

  history(key: TelemetryKey): TelemetryHistory | undefined {
    const kept = this.#one("history", "telemetry", key);
    return kept !== undefined ? historyOf(JSON.parse(kept)) : undefined;
  }

  save(entry: StoredTelemetry, document: Record<string, unknown>, history?: TelemetryHistory): StoredTelemetry {
    const values: SqlValue[] = [
      ...keyValues(entry),
      entry.platform,
      entry.consent,
      entry.received,
      entry.device,
      entry.deviceId,
      ...[entry.uses, entry.sections, entry.refused, entry.stopped].map((words) => words.join(" ")),
      entry.size,
      entry.since ?? null,
      entry.historyDays,
      entry.historySize,
      entry.rankingsAccounts ?? null,
      JSON.stringify(document),
      history !== undefined ? JSON.stringify(history) : null,
      entry.seq || null,
    ];
    const seq = this.#file.transaction((db) => {
      for (const table of ["telemetry", "telemetry_ended"])
        db.prepare(`DELETE FROM ${table} WHERE ${KEY}`).run(...keyValues(entry));
      return db
        .prepare(
          `INSERT INTO telemetry (${COLUMNS}, document, history, seq) VALUES (${values.map(() => "?").join(", ")})`,
        )
        .run(...values).lastInsertRowid;
    });
    this.#emptyLog();
    return { ...entry, seq: Number(seq) };
  }

  drop(key: TelemetryKey, ended?: string): void {
    this.#erase((db) => {
      db.prepare(`DELETE FROM telemetry WHERE ${KEY}`).run(...keyValues(key));
      if (ended !== undefined)
        db.prepare("INSERT OR REPLACE INTO telemetry_ended VALUES (?, ?, ?, ?)").run(...keyValues(key), ended);
    });
  }

  ended(key: TelemetryKey): string | undefined {
    return this.#one("consent", "telemetry_ended", key);
  }

  forget(user: string): void {
    this.#erase((db) => {
      for (const table of ["telemetry", "telemetry_ended"]) db.prepare(`DELETE FROM ${table} WHERE user = ?`).run(user);
    });
  }

  rankings(): Record<string, unknown> | undefined {
    const kept = text(this.#file.db.prepare("SELECT rankings FROM telemetry_rankings").get()?.["rankings"]);
    return kept !== undefined ? (JSON.parse(kept) as Record<string, unknown>) : undefined;
  }

  keepRankings(rankings: Record<string, unknown> | undefined): void {
    this.#erase((db) => {
      db.exec("DELETE FROM telemetry_rankings");
      if (rankings !== undefined)
        db.prepare("INSERT INTO telemetry_rankings VALUES (1, ?)").run(JSON.stringify(rankings));
    });
  }

  close(): void {
    this.#file.close();
  }
}
