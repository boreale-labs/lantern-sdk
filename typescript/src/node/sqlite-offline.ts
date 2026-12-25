/**
 * What a server signed for when it is away (SPEC.md § 27), in a SQLite file, which outlives a restart as it must
 * (L-27.3-2): the same file as the Python library's `SqliteOffline`.
 */

import type { DatabaseSync } from "node:sqlite";
import { toHex } from "../bytes.ts";
import type { Withdrawn } from "../offline.ts";
import {
  type KeptStoredPermit,
  newAccountValue,
  type OfflineState,
  type OfflineStore,
  type StoredCard,
  type StoredPermit,
} from "../server/offline.ts";
import { SqliteFile, text } from "./sqlite.ts";

/** The schema this version writes (SQLite's `user_version`). */
export const OFFLINE_SCHEMA = 1;

const TABLES = `
CREATE TABLE permits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device TEXT NOT NULL,
    platform TEXT,
    key TEXT NOT NULL,
    iat INTEGER NOT NULL,
    exp INTEGER NOT NULL,
    root TEXT NOT NULL
);
CREATE INDEX permits_by_root ON permits(root);
CREATE TABLE lists (
    root TEXT NOT NULL PRIMARY KEY,
    files BLOB NOT NULL
);
CREATE TABLE withdrawn (
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (kind, name)
);
CREATE TABLE changed (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    at INTEGER NOT NULL
);
CREATE TABLE cards (
    peer TEXT NOT NULL PRIMARY KEY,
    device TEXT NOT NULL,
    exp INTEGER NOT NULL
);
CREATE TABLE accounts (
    user TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
)`;

/** What the file holds, inside a transaction. */
class State implements OfflineState {
  readonly #db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.#db = db;
  }

  permits(): KeptStoredPermit[] {
    return this.#db
      .prepare("SELECT device, platform, key, iat, exp, root, id FROM permits ORDER BY id")
      .all()
      .map((row) => ({
        device: String(row["device"]),
        platform: text(row["platform"]),
        key: String(row["key"]),
        iat: Number(row["iat"]),
        exp: Number(row["exp"]),
        root: String(row["root"]),
        id: Number(row["id"]),
      }));
  }

  files(root: string): string[] {
    const raw = this.#db.prepare("SELECT files FROM lists WHERE root = ?").get(root)?.["files"];
    const out: string[] = [];
    if (raw instanceof Uint8Array) for (let i = 0; i < raw.length; i += 32) out.push(toHex(raw.subarray(i, i + 32)));
    return out;
  }

  add(permit: StoredPermit, files: readonly string[]): void {
    this.#db
      .prepare("INSERT OR IGNORE INTO lists (root, files) VALUES (?, ?)")
      .run(permit.root, Buffer.from(files.join(""), "hex"));
    this.#db
      .prepare("INSERT INTO permits (device, platform, key, iat, exp, root) VALUES (?, ?, ?, ?, ?, ?)")
      .run(permit.device, permit.platform ?? null, permit.key, permit.iat, permit.exp, permit.root);
  }

  drop(permit: KeptStoredPermit): void {
    this.#db.prepare("DELETE FROM permits WHERE id = ?").run(permit.id);
    this.#db
      .prepare("DELETE FROM lists WHERE root = ? AND NOT EXISTS (SELECT 1 FROM permits WHERE root = ?)")
      .run(permit.root, permit.root);
  }

  withdrawnAt(): number {
    return Number(this.#db.prepare("SELECT at FROM changed").get()?.["at"] ?? 0);
  }

  withdrawn(): Withdrawn {
    const keys = new Map<string, number>();
    const files = new Map<string, number>();
    for (const row of this.#db.prepare("SELECT kind, name, at FROM withdrawn").all())
      (row["kind"] === "key" ? keys : files).set(String(row["name"]), Number(row["at"]));
    return { iat: this.withdrawnAt(), keys, files };
  }

  #changed(iat: number): void {
    this.#db.prepare("INSERT OR REPLACE INTO changed (one, at) VALUES (1, ?)").run(iat);
  }

  withdraw(iat: number, keys: ReadonlyMap<string, number>, files: ReadonlyMap<string, number>): void {
    const add = this.#db.prepare(
      "INSERT INTO withdrawn (kind, name, at) VALUES (?, ?, ?) " +
        "ON CONFLICT(kind, name) DO UPDATE SET at = max(at, excluded.at)",
    );
    for (const [name, at] of keys) add.run("key", name, at);
    for (const [name, at] of files) add.run("file", name, at);
    this.#changed(iat);
  }

  forgetWithdrawn(iat: number, before: number): boolean {
    const gone = Number(this.#db.prepare("DELETE FROM withdrawn WHERE at < ?").run(before).changes) > 0;
    if (gone) this.#changed(iat);
    return gone;
  }

  cards(): StoredCard[] {
    return this.#db
      .prepare("SELECT peer, device, exp FROM cards ORDER BY peer")
      .all()
      .map((row) => ({ peer: String(row["peer"]), device: String(row["device"]), exp: Number(row["exp"]) }));
  }

  keepCard(card: StoredCard): void {
    this.#db
      .prepare("INSERT OR REPLACE INTO cards (peer, device, exp) VALUES (?, ?, ?)")
      .run(card.peer, card.device, card.exp);
  }

  dropCard(peer: string): void {
    this.#db.prepare("DELETE FROM cards WHERE peer = ?").run(peer);
  }

  account(user: string): string {
    this.#db.prepare("INSERT OR IGNORE INTO accounts (user, value) VALUES (?, ?)").run(user, newAccountValue());
    return String(this.#db.prepare("SELECT value FROM accounts WHERE user = ?").get(user)?.["value"]);
  }

  forgetAccount(user: string): void {
    this.#db.prepare("DELETE FROM accounts WHERE user = ?").run(user);
  }
}

/** What a server signed for when it is away, in a SQLite file; safe from several processes of one server. */
export class SqliteOfflineStore implements OfflineStore {
  readonly #file: SqliteFile;

  /** `path` is the file (created readable by its owner alone) or ":memory:"; StoreSchemaError for a newer one. */
  constructor(path: string) {
    this.#file = new SqliteFile(path, {
      what: "offline",
      schema: OFFLINE_SCHEMA,
      tables: TABLES,
      sentinel: "permits",
    });
    // A permit that a power cut made the server forget would never be withdrawn: here each change is synced
    this.#file.db.exec("PRAGMA synchronous = FULL");
  }

  changing<T>(work: (state: OfflineState) => T): T {
    return this.#file.transaction((db) => work(new State(db)));
  }

  close(): void {
    this.#file.close();
  }
}
