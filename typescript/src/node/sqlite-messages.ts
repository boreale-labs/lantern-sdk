/** Messages kept in a SQLite file (SPEC.md § 5.9): what `MemoryMessageStore` is, surviving a restart. */

import type { MessageStore, NewMessage, StoredMessage } from "../server/messages.ts";
import { SqliteFile, type SqlRow, type SqlValue, text } from "./sqlite.ts";

/** The schema this version writes (SQLite's `user_version`). */
export const MESSAGES_SCHEMA = 1;

const TABLES = `
CREATE TABLE messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    sender TEXT NOT NULL,
    by TEXT NOT NULL,
    user TEXT,
    client_id TEXT NOT NULL,
    created TEXT NOT NULL,
    body TEXT NOT NULL,
    language TEXT,
    reply_to TEXT,
    subject_kind TEXT,
    subject_platform TEXT,
    subject_ident TEXT,
    level TEXT,
    expires TEXT,
    author TEXT,
    device TEXT,
    hidden INTEGER NOT NULL DEFAULT 0,
    UNIQUE (sender, by, client_id)
);
CREATE INDEX messages_by_user ON messages(user, seq);
CREATE TABLE message_to (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE INDEX message_to_by_user ON message_to(user);
CREATE TABLE message_read (user TEXT PRIMARY KEY, seq INTEGER NOT NULL)`;

const COLUMNS =
  "id, sender, by, user, client_id, created, body, language, reply_to, subject_kind, subject_platform, subject_ident, level, expires, author, device";

/** The columns a message may lack, by its field's name. */
const OPTIONAL = {
  user: "user",
  language: "language",
  replyTo: "reply_to",
  level: "level",
  expires: "expires",
  author: "author",
  device: "device",
} as const;

function message(row: SqlRow): StoredMessage {
  const out: StoredMessage = {
    id: String(row["id"]),
    sender: row["sender"] === "server" ? "server" : "account",
    by: String(row["by"]),
    clientId: String(row["client_id"]),
    created: String(row["created"]),
    body: String(row["body"]),
    seq: Number(row["seq"]),
  };
  for (const [field, column] of Object.entries(OPTIONAL) as [keyof typeof OPTIONAL, string][]) {
    const value = text(row[column]);
    if (value !== undefined) out[field] = value;
  }
  const kind = text(row["subject_kind"]);
  const platform = text(row["subject_platform"]);
  const ident = text(row["subject_ident"]);
  if ((kind === "title" || kind === "homebrew") && platform !== undefined && ident !== undefined)
    out.subject = { kind, platform, ident };
  return out;
}

/** The same messages as `MemoryMessageStore`, in a SQLite file. */
export class SqliteMessageStore implements MessageStore {
  readonly #file: SqliteFile;

  /** `path` is the file (created readable by its owner alone) or ":memory:"; StoreSchemaError for a newer one. */
  constructor(path: string) {
    this.#file = new SqliteFile(path, {
      what: "messages",
      schema: MESSAGES_SCHEMA,
      tables: TABLES,
      sentinel: "messages",
    });
    this.#file.db.exec("PRAGMA foreign_keys = ON"); // an announcement's accounts go with it
  }

  #select(where: string, ...args: SqlValue[]): StoredMessage[] {
    return this.#file.db
      .prepare(`SELECT ${COLUMNS}, seq FROM messages m WHERE ${where} ORDER BY seq`)
      .all(...args)
      .map(message);
  }

  add(m: NewMessage, to: readonly string[] = []): StoredMessage {
    return this.#file.transaction((db) => {
      const old = this.find(m.sender, m.by, m.clientId);
      if (old !== undefined) return old;
      db.prepare(`INSERT INTO messages (${COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
        m.id,
        m.sender,
        m.by,
        m.user ?? null,
        m.clientId,
        m.created,
        m.body,
        m.language ?? null,
        m.replyTo ?? null,
        m.subject?.kind ?? null,
        m.subject?.platform ?? null,
        m.subject?.ident ?? null,
        m.level ?? null,
        m.expires ?? null,
        m.author ?? null,
        m.device ?? null,
      );
      if (m.user === undefined) {
        const reach = db.prepare("INSERT INTO message_to (message, user) VALUES (?, ?)");
        for (const user of new Set(to)) reach.run(m.id, user);
      }
      return this.#select("id = ?", m.id)[0] as StoredMessage;
    });
  }

  find(sender: string, by: string, clientId: string): StoredMessage | undefined {
    return this.#select("sender = ? AND by = ? AND client_id = ?", sender, by, clientId)[0];
  }

  view(user: string): StoredMessage[] {
    return this.#select(
      `(user = ? AND NOT hidden) OR
       (user IS NULL AND EXISTS (SELECT 1 FROM message_to t WHERE t.message = m.id AND t.user = ?))`,
      user,
      user,
    );
  }

  every(user?: string): StoredMessage[] {
    return user === undefined ? this.#select("1") : this.#select("user = ?", user);
  }

  readUpTo(user: string): number {
    return Number(this.#file.db.prepare("SELECT seq FROM message_read WHERE user = ?").get(user)?.["seq"] ?? 0);
  }

  markRead(user: string, seq: number): boolean {
    return this.#file.transaction((db) => {
      if (seq <= this.readUpTo(user)) return false;
      db.prepare(
        "INSERT INTO message_read (user, seq) VALUES (?, ?) ON CONFLICT(user) DO UPDATE SET seq = excluded.seq",
      ).run(user, seq);
      return true;
    });
  }

  hide(user: string, messageId: string): void {
    this.#file.transaction((db) => {
      db.prepare("UPDATE messages SET hidden = 1 WHERE id = ? AND user = ?").run(messageId, user);
      db.prepare("DELETE FROM message_to WHERE message = ? AND user = ?").run(messageId, user);
    });
  }

  trim(user: string | undefined, kept: number): void {
    const of = user ?? null;
    this.#file.transaction((db) =>
      db
        .prepare(
          `DELETE FROM messages WHERE user IS ? AND seq <=
           (SELECT seq FROM messages WHERE user IS ? ORDER BY seq DESC LIMIT 1 OFFSET ?)`,
        )
        .run(of, of, kept),
    );
  }

  purge(until: string, now: string): void {
    this.#file.transaction((db) =>
      db.prepare("DELETE FROM messages WHERE created <= ? OR expires <= ?").run(until, now),
    );
  }

  forget(user: string): void {
    this.#file.transaction((db) => {
      db.prepare("DELETE FROM messages WHERE user = ?").run(user);
      db.prepare("DELETE FROM message_to WHERE user = ?").run(user);
      db.prepare("DELETE FROM message_read WHERE user = ?").run(user);
    });
  }

  close(): void {
    this.#file.close();
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
