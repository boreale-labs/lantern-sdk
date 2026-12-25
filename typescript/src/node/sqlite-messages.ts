/** Messages kept in a SQLite file (SPEC.md § 5.9): what `MemoryMessageStore` is, surviving a restart. */

import type { MessageButton, RichBlock } from "../messages.ts";
import {
  type MessageStore,
  type NewMessage,
  type Recipient,
  type StoredImage,
  type StoredMessage,
  type Target,
  targetsWithout,
} from "../server/messages.ts";
import type { TelemetryKey } from "../server/telemetry.ts";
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

/**
 * What came after the tables above, with the messages that hold more than a text. They are made when they are not
 * there, and the schema stays: a version that does not know them opens the file as before, reads the texts, and what
 * hangs on a message goes with it.
 */
const ADDED = `
CREATE TABLE IF NOT EXISTS message_parts (
    message TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    display TEXT,
    rich TEXT,
    image TEXT,
    actions TEXT
);
CREATE TABLE IF NOT EXISTS message_removed (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_answers (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    choice TEXT NOT NULL,
    time TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_seen (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    time TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_views (user TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS message_images (
    sha256 TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    size INTEGER NOT NULL,
    added TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    data BLOB NOT NULL
)`;

/** What came after those, in the same way: the messages chosen by telemetry, with their consoles as a JSON list. */
const TARGETS = `
CREATE TABLE IF NOT EXISTS message_targets (
    message TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    targets TEXT NOT NULL
)`;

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
  display: "display",
  image: "image",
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
  const rich = text(row["rich"]);
  const actions = text(row["actions"]);
  if (rich !== undefined) out.rich = JSON.parse(rich) as RichBlock[];
  if (actions !== undefined) out.actions = JSON.parse(actions) as MessageButton[];
  return out;
}

function json(value: unknown): string | null {
  return value !== undefined ? JSON.stringify(value) : null;
}

function targetsText(targets: readonly Target[]): string {
  return JSON.stringify(targets.map(({ console: id, homebrew, device }) => ({ console: id, homebrew, device })));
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
    try {
      this.#file.db.exec("PRAGMA foreign_keys = ON"); // an announcement's accounts go with it
      for (const [last, tables] of [
        ["message_images", ADDED],
        ["message_targets", TARGETS],
      ] as const)
        if (this.#file.db.prepare("SELECT 1 FROM sqlite_master WHERE name = ?").get(last) === undefined)
          this.#file.transaction((db) => db.exec(tables));
    } catch (e) {
      this.#file.close();
      throw e;
    }
  }

  #select(where: string, ...args: SqlValue[]): StoredMessage[] {
    return this.#file.db
      .prepare(
        `SELECT ${COLUMNS}, seq, p.display, p.rich, p.image, p.actions FROM messages m
         LEFT JOIN message_parts p ON p.message = m.id WHERE ${where} ORDER BY seq`,
      )
      .all(...args)
      .map(message);
  }

  add(m: NewMessage, to: readonly string[] = [], targets?: readonly Target[]): StoredMessage | undefined {
    return this.#file.transaction((db) => {
      const old = this.find(m.sender, m.by, m.clientId);
      if (old !== undefined) return old;
      if (
        m.image !== undefined &&
        db.prepare("UPDATE message_images SET used = 1 WHERE sha256 = ?").run(m.image).changes === 0
      )
        return undefined;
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
      const parts = [m.display ?? null, json(m.rich), m.image ?? null, json(m.actions)];
      if (parts.some((p) => p !== null))
        db.prepare("INSERT INTO message_parts (message, display, rich, image, actions) VALUES (?, ?, ?, ?, ?)").run(
          m.id,
          ...parts,
        );
      if (targets !== undefined)
        db.prepare("INSERT INTO message_targets (message, targets) VALUES (?, ?)").run(m.id, targetsText(targets));
      return this.#select("id = ?", m.id)[0];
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
      if (db.prepare("DELETE FROM message_to WHERE message = ? AND user = ?").run(messageId, user).changes !== 0)
        db.prepare("INSERT INTO message_removed (message, user) VALUES (?, ?)").run(messageId, user);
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
      for (const table of ["to", "read", "removed", "answers", "seen", "views"])
        db.prepare(`DELETE FROM message_${table} WHERE user = ?`).run(user);
    });
  }

  answer(user: string, messageId: string, choice: string, time: string): boolean {
    return this.#file.transaction((db) => {
      const { changes } = db
        .prepare(
          `INSERT INTO message_answers (message, user, choice, time) SELECT id, ?, ?, ? FROM messages WHERE id = ?
           ON CONFLICT(message, user) DO UPDATE SET choice = excluded.choice, time = excluded.time
           WHERE choice != excluded.choice`,
        )
        .run(user, choice, time, messageId);
      return changes !== 0;
    });
  }

  answers(user: string): Map<string, string> {
    const rows = this.#file.db.prepare("SELECT message, choice FROM message_answers WHERE user = ?").all(user);
    return new Map(rows.map((row) => [String(row["message"]), String(row["choice"])]));
  }

  shareViews(user: string, share: boolean): void {
    this.#file.transaction((db) => {
      if (share) db.prepare("INSERT OR IGNORE INTO message_views (user) VALUES (?)").run(user);
      else for (const table of ["views", "seen"]) db.prepare(`DELETE FROM message_${table} WHERE user = ?`).run(user);
    });
  }

  sharesViews(user: string): boolean {
    return this.#file.db.prepare("SELECT 1 FROM message_views WHERE user = ?").get(user) !== undefined;
  }

  stopViews(): void {
    this.#file.transaction((db) => db.exec("DELETE FROM message_views; DELETE FROM message_seen"));
  }

  saw(user: string, messageIds: readonly string[], time: string): void {
    this.#file.transaction((db) => {
      if (!this.sharesViews(user)) return;
      const see = db.prepare(
        `INSERT INTO message_seen (message, user, time) SELECT id, ?, ? FROM messages WHERE id = ?
         ON CONFLICT(message, user) DO NOTHING`,
      );
      for (const id of messageIds) see.run(user, time, id);
    });
  }

  recipients(messageId: string): Recipient[] {
    const rows = this.#file.db
      .prepare(
        `SELECT u.user, v.user IS NOT NULL AS views, s.time AS seen, a.choice, a.time AS answered FROM (
           SELECT user FROM messages WHERE id = $id AND user IS NOT NULL UNION
           SELECT user FROM message_to WHERE message = $id UNION
           SELECT user FROM message_removed WHERE message = $id) u
         LEFT JOIN message_views v ON v.user = u.user
         LEFT JOIN message_seen s ON s.message = $id AND s.user = u.user
         LEFT JOIN message_answers a ON a.message = $id AND a.user = u.user ORDER BY u.user`,
      )
      .all({ $id: messageId });
    return rows.map((row) => {
      const seen = text(row["seen"]);
      const choice = text(row["choice"]);
      const time = text(row["answered"]);
      return {
        user: String(row["user"]),
        views: row["views"] === 1,
        ...(seen !== undefined ? { seen } : {}),
        ...(choice !== undefined && time !== undefined ? { answer: { choice, time } } : {}),
      };
    });
  }

  targets(user?: string): Map<string, Target[]> {
    const rows = this.#file.db
      .prepare(
        `SELECT t.message, t.targets FROM message_targets t JOIN messages m ON m.id = t.message
         WHERE $user IS NULL OR m.user = $user`,
      )
      .all({ $user: user ?? null });
    return new Map(rows.map((row) => [String(row["message"]), JSON.parse(String(row["targets"])) as Target[]]));
  }

  untarget(entry?: TelemetryKey): void {
    this.#file.transaction((db) => {
      const update = db.prepare("UPDATE message_targets SET targets = ? WHERE message = ?");
      for (const [id, found] of this.targets(entry?.user)) {
        const left = targetsWithout(found, entry);
        if (left.length !== found.length) update.run(targetsText(left), id);
      }
    });
  }

  keepImage(image: StoredImage, data: Uint8Array, time: string): void {
    this.#file.transaction((db) =>
      db
        .prepare(
          `INSERT INTO message_images (sha256, type, width, height, size, added, data) VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(sha256) DO UPDATE SET added = excluded.added`,
        )
        .run(image.sha256, image.type, image.width, image.height, image.size, time, data),
    );
  }

  image(sha256: string): StoredImage | undefined {
    const row = this.#file.db
      .prepare("SELECT type, width, height, size FROM message_images WHERE sha256 = ?")
      .get(sha256);
    if (row === undefined) return undefined;
    const [width, height, size] = [Number(row["width"]), Number(row["height"]), Number(row["size"])];
    return { sha256, type: String(row["type"]), width, height, size };
  }

  imageData(sha256: string): Uint8Array | undefined {
    const data = this.#file.db.prepare("SELECT data FROM message_images WHERE sha256 = ?").get(sha256)?.["data"];
    return data instanceof Uint8Array ? data : undefined;
  }

  sweepImages(before: string): void {
    this.#file.transaction((db) =>
      db
        .prepare(
          `DELETE FROM message_images WHERE (used OR added < ?) AND NOT EXISTS
           (SELECT 1 FROM message_parts p WHERE p.image = message_images.sha256)`,
        )
        .run(before),
    );
  }

  close(): void {
    this.#file.close();
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
