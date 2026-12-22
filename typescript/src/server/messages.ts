/**
 * Messages between an account and the administrators (SPEC.md § 5.9), on the server's side: what LanternApp keeps of
 * the conversations.
 *
 * `MessageStore` is what LanternApp needs; `MemoryMessageStore` keeps them in memory, `SqliteMessageStore`
 * (`lantern-protocol/node`) in a file. LanternApp does the protocol's work: the text's form, the limits, a
 * `client_id` sent again, the events (§ 18.2), what is read, and erasing what is old. A server's own pages answer
 * with `LanternApp.writeMessage()`.
 */

import { newId } from "./accounts.ts";

/** A message's `client_id` (SPEC.md § 5.9). */
export const CLIENT_ID = /^[A-Za-z0-9_-]{16,64}$/;
/** The levels of a server's message. */
export const LEVELS = ["info", "important"] as const;

export function newMessageId(): string {
  return newId("m_");
}

/** What the handshake's `limits` say of messages (L-5.9-18). */
export interface MessageLimits {
  /** `message_size`: the bytes of UTF-8 of a body, 512 to 4096 (2048). */
  size: number;
  /** `messages_per_minute`: what one account may write, all its devices together (10). */
  perMinute: number;
  /** `messages_per_day` (100). */
  perDay: number;
  /** `messages_kept`: per conversation, and as many announcements (500). */
  kept: number;
  /** `message_days`, 1 to 365 (90). */
  days: number;
}

/** `limits` over the defaults; a RangeError outside SPEC.md § 5.9. */
export function messageLimits(limits: Partial<MessageLimits> = {}): MessageLimits {
  const out: MessageLimits = { size: 2048, perMinute: 10, perDay: 100, kept: 500, days: 90, ...limits };
  if (
    !Object.values(out).every((n) => Number.isSafeInteger(n) && n >= 1) ||
    out.size < 512 ||
    out.size > 4096 ||
    out.days > 365
  )
    throw new RangeError(
      "messageLimits: size 512 to 4096, perMinute, perDay and kept 1 or more, days 1 to 365 (SPEC.md § 5.9)",
    );
  return out;
}

/** What a message is about: `ident` is a title's id, or a homebrew's. */
export interface Subject {
  kind: "title" | "homebrew";
  platform: string;
  ident: string;
}

/**
 * A message, as kept. `sender` is `account` or `server`, `by` the account that wrote it, `user` the account whose
 * conversation it is in, absent for an announcement; `seq` is its order, which the store gives.
 */
export interface StoredMessage {
  id: string;
  sender: "account" | "server";
  by: string;
  user?: string;
  clientId: string;
  created: string;
  body: string;
  language?: string;
  replyTo?: string;
  subject?: Subject;
  level?: string;
  expires?: string;
  author?: string;
  device?: string;
  seq: number;
}

/** A message to keep: the store gives its `seq`. */
export type NewMessage = Omit<StoredMessage, "seq">;

/** Whether both say the same thing to the same account: what a `client_id` sent again must do (L-5.9-9). */
export function sameContent(a: NewMessage, b: NewMessage): boolean {
  return (
    (["user", "body", "language", "replyTo", "level", "expires", "author"] as const).every((k) => a[k] === b[k]) &&
    (["kind", "platform", "ident"] as const).every((k) => a.subject?.[k] === b.subject?.[k])
  );
}

type Maybe<T> = T | Promise<T>;

/**
 * What LanternApp keeps of messages. Every method may be async (a database); LanternApp writes one message at a
 * time. Times are RFC 3339, in UTC, to the second: they compare as texts.
 */
export interface MessageStore {
  /**
   * Keeps a message as the newest, and gives it with its `seq`; `to`: the accounts an announcement reaches, those
   * that exist now (L-5.9-17). When the same `sender` and `by` already have one with this `clientId`, gives that
   * one and keeps nothing.
   */
  add(message: NewMessage, to?: readonly string[]): Maybe<StoredMessage>;
  /** The message a sender wrote with this `clientId`. */
  find(sender: string, by: string, clientId: string): Maybe<StoredMessage | undefined>;
  /** What an account sees, the oldest first: its conversation without what it removed, and the announcements that reached it. */
  view(user: string): Maybe<readonly StoredMessage[]>;
  /**
   * What the administrators see, the oldest first: everything, or one account's conversation (without the
   * announcements), with what the account removed from its own view.
   */
  every(user?: string): Maybe<readonly StoredMessage[]>;
  /** The `seq` up to which an account has read; 0 at first. */
  readUpTo(user: string): Maybe<number>;
  /** Read up to `seq`; false, and nothing changed, when the account had read as far (L-5.9-14). */
  markRead(user: string, seq: number): Maybe<boolean>;
  /** Removes a message from the account's view alone (L-5.9-15). */
  hide(user: string, messageId: string): Maybe<void>;
  /** Erases the oldest beyond `kept` of an account's conversation, or of the announcements (undefined). */
  trim(user: string | undefined, kept: number): Maybe<void>;
  /** Erases what was created at `until` or before, and what expired at `now` or before (L-5.9-19). */
  purge(until: string, now: string): Maybe<void>;
  /**
   * Erases an account's conversation, what it read, and its place among an announcement's accounts, so that one
   * made later with its name does not see it (SPEC.md § 5.7).
   */
  forget(user: string): Maybe<void>;
}

/** Messages held in memory. */
export class MemoryMessageStore implements MessageStore {
  #messages: StoredMessage[] = []; // the oldest first
  readonly #to = new Map<string, Set<string>>(); // an announcement's accounts, by its id
  readonly #hidden = new Set<string>();
  readonly #read = new Map<string, number>();
  #seq = 0;

  add(message: NewMessage, to: readonly string[] = []): StoredMessage {
    const old = this.find(message.sender, message.by, message.clientId);
    if (old !== undefined) return old;
    const kept: StoredMessage = { ...message, seq: ++this.#seq };
    this.#messages.push(kept);
    if (kept.user === undefined) this.#to.set(kept.id, new Set(to));
    return kept;
  }

  find(sender: string, by: string, clientId: string): StoredMessage | undefined {
    return this.#messages.find((m) => m.sender === sender && m.by === by && m.clientId === clientId);
  }

  view(user: string): StoredMessage[] {
    return this.#messages.filter((m) =>
      m.user === undefined ? this.#to.get(m.id)?.has(user) === true : m.user === user && !this.#hidden.has(m.id),
    );
  }

  every(user?: string): StoredMessage[] {
    return this.#messages.filter((m) => user === undefined || m.user === user);
  }

  readUpTo(user: string): number {
    return this.#read.get(user) ?? 0;
  }

  markRead(user: string, seq: number): boolean {
    if (seq <= this.readUpTo(user)) return false;
    this.#read.set(user, seq);
    return true;
  }

  hide(user: string, messageId: string): void {
    const accounts = this.#to.get(messageId);
    if (accounts !== undefined) accounts.delete(user);
    else if (this.#messages.some((m) => m.id === messageId && m.user === user)) this.#hidden.add(messageId);
  }

  trim(user: string | undefined, kept: number): void {
    const same = this.#messages.filter((m) => m.user === user);
    this.#drop(same.slice(0, Math.max(0, same.length - kept)));
  }

  purge(until: string, now: string): void {
    this.#drop(this.#messages.filter((m) => m.created <= until || (m.expires !== undefined && m.expires <= now)));
  }

  forget(user: string): void {
    this.#drop(this.#messages.filter((m) => m.user === user));
    this.#read.delete(user);
    for (const accounts of this.#to.values()) accounts.delete(user);
  }

  #drop(messages: readonly StoredMessage[]): void {
    if (messages.length === 0) return;
    const ids = new Set(messages.map((m) => m.id));
    this.#messages = this.#messages.filter((m) => !ids.has(m.id));
    for (const id of ids) {
      this.#hidden.delete(id);
      this.#to.delete(id);
    }
  }
}
