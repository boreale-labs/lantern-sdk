/**
 * Messages between an account and the administrators (SPEC.md § 5.9), on the server's side: what LanternApp keeps of
 * the conversations.
 *
 * `MessageStore` is what LanternApp needs; `MemoryMessageStore` keeps them in memory, `SqliteMessageStore`
 * (`lantern-protocol/node`) in a file. LanternApp does the protocol's work: the text's form, the limits, a
 * `client_id` sent again, the events (§ 18.2), what is read, and erasing what is old. A server's own pages answer
 * with `LanternApp.writeMessage()`. What a message may hold beyond its text is in message_parts.ts.
 */

import { canonicalJson } from "../canonical.ts";
import type { MessageButton, RichBlock } from "../messages.ts";
import { newId } from "./accounts.ts";
import { compareKeys } from "./paging.ts";
import type { TelemetryKey } from "./telemetry.ts";

/** A message's `client_id` (SPEC.md § 5.9). */
export const CLIENT_ID = /^[A-Za-z0-9_-]{16,64}$/;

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
 * conversation it is in, absent for an announcement; `seq` is its order, which the store gives. `display`, `rich`,
 * `image` (the SHA-256 of one kept) and `actions` are what an administrator's message holds beyond its text, in the
 * text's own form.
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
  display?: string;
  rich?: RichBlock[];
  image?: string;
  actions?: MessageButton[];
}

/** A message to keep: the store gives its `seq`. */
export type NewMessage = Omit<StoredMessage, "seq">;

/** Whether both say the same thing to the same account: what a `client_id` sent again must do (L-5.9-9). */
export function sameContent(a: NewMessage, b: NewMessage): boolean {
  return (
    (["user", "body", "language", "replyTo", "level", "expires", "author", "display", "image"] as const).every(
      (k) => a[k] === b[k],
    ) &&
    (["kind", "platform", "ident"] as const).every((k) => a.subject?.[k] === b.subject?.[k]) &&
    (["rich", "actions"] as const).every((k) => canonicalJson(a[k] ?? null) === canonicalJson(b[k] ?? null))
  );
}

/** What is kept of a message's image, its bytes apart. */
export interface StoredImage {
  sha256: string;
  type: string;
  width: number;
  height: number;
  size: number;
}

/**
 * An account a message of the server was written to. Times are to the minute. Never show as "not seen" an account
 * whose `views` is false (L-5.9-59).
 */
export interface Recipient {
  user: string;
  /** Whether it says which messages it saw. */
  views: boolean;
  /** When it first saw this one. */
  seen?: string;
  /** Its last answer, and when. */
  answer?: { choice: string; time: string };
}

/**
 * A console a message was chosen for by its telemetry (L-5.9-48): `console` and `homebrew`, those of its entry
 * (SPEC.md § 5.10), and `device`, the name of the device that sent it.
 */
export interface Target {
  console: string;
  homebrew: string;
  device: string;
}

type Maybe<T> = T | Promise<T>;

/**
 * What LanternApp keeps of messages. Every method may be async (a database); LanternApp writes one message at a
 * time. Times are RFC 3339, in UTC, to the second: they compare as texts.
 */
export interface MessageStore {
  /**
   * Keeps a message as the newest, and gives it with its `seq`; `to`: the accounts an announcement reaches, those
   * that exist now (L-5.9-17); `targets`: the consoles it was chosen for by their telemetry, undefined for a message
   * that was not. When the same `sender` and `by` already have one with this `clientId`, gives that one and keeps
   * nothing. Undefined, and nothing kept, for an `image` the store does not have.
   */
  add(message: NewMessage, to?: readonly string[], targets?: readonly Target[]): Maybe<StoredMessage | undefined>;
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
  /** Removes a message from the account's view alone (L-5.9-15): `recipients()` still gives the account. */
  hide(user: string, messageId: string): Maybe<void>;
  /** Erases the oldest beyond `kept` of an account's conversation, or of the announcements (undefined). */
  trim(user: string | undefined, kept: number): Maybe<void>;
  /** Erases what was created at `until` or before, and what expired at `now` or before (L-5.9-19). */
  purge(until: string, now: string): Maybe<void>;
  /**
   * Erases an account's conversation, what it read, saw and answered, whether it shares its views, and its place
   * among an announcement's accounts, so that one made later with its name does not see it (SPEC.md § 5.7).
   */
  forget(user: string): Maybe<void>;

  // What a message holds beyond its text. Answers and views go with their message.

  /**
   * Keeps the account's answer to a message in place of the one before (L-5.9-46); false, and nothing changed, when
   * it is the same choice or there is no such message.
   */
  answer(user: string, messageId: string, choice: string, time: string): Maybe<boolean>;
  /** The account's choices, by the id of the message. */
  answers(user: string): Maybe<ReadonlyMap<string, string>>;
  /** The account agrees to say which messages it saw, or stops: every view of it is then erased (L-5.9-58). */
  shareViews(user: string, share: boolean): Maybe<void>;
  /** Whether it agreed; false at first (L-5.9-53). */
  sharesViews(user: string): Maybe<boolean>;
  /** Erases every view, and every agreement to give them (L-5.9-58). */
  stopViews(): Maybe<void>;
  /**
   * Keeps when the account first saw these messages, all of its view; nothing for one that does not share it
   * (L-5.9-57).
   */
  saw(user: string, messageIds: readonly string[], time: string): Maybe<void>;
  /** The accounts a message was written to, by name, those that removed it included. */
  recipients(messageId: string): Maybe<readonly Recipient[]>;
  /**
   * The consoles for which the messages chosen by telemetry were, by the id of the message: those of an account's
   * conversation, or every one. A message whose consoles all stopped is there, with none.
   */
  targets(user?: string): Maybe<ReadonlyMap<string, readonly Target[]>>;
  /**
   * Takes a console, by its entry, out of the targets of its account's messages, which stay (L-5.9-51); without
   * `entry`, every console of everyone's.
   */
  untarget(entry?: TelemetryKey): Maybe<void>;
  /** Keeps an image a message may name; one already kept has just come again (L-5.9-36). */
  keepImage(image: StoredImage, data: Uint8Array, time: string): Maybe<void>;
  /** What is kept of an image. */
  image(sha256: string): Maybe<StoredImage | undefined>;
  /** Its bytes. */
  imageData(sha256: string): Maybe<Uint8Array | undefined>;
  /** Erases the images whose last message is gone, and those that came before `before` and that no message ever named. */
  sweepImages(before: string): Maybe<void>;
}

interface KeptImage {
  image: StoredImage;
  data: Uint8Array;
  /** When it came last. */
  added: string;
  /** Whether a message named it. */
  used: boolean;
}

/** Messages held in memory. */
export class MemoryMessageStore implements MessageStore {
  #messages: StoredMessage[] = []; // the oldest first
  readonly #to = new Map<string, Set<string>>(); // an announcement's accounts, by its id
  readonly #hidden = new Set<string>();
  readonly #read = new Map<string, number>();
  readonly #removed = new Map<string, Set<string>>(); // the accounts that removed an announcement, by its id
  readonly #answers = new Map<string, Map<string, { choice: string; time: string }>>(); // by message, then account
  readonly #seen = new Map<string, Map<string, string>>();
  readonly #views = new Set<string>();
  readonly #targets = new Map<string, readonly Target[]>(); // of the messages chosen by telemetry, by their id
  readonly #images = new Map<string, KeptImage>();
  #seq = 0;

  add(message: NewMessage, to: readonly string[] = [], targets?: readonly Target[]): StoredMessage | undefined {
    const old = this.find(message.sender, message.by, message.clientId);
    if (old !== undefined) return old;
    if (message.image !== undefined) {
      const image = this.#images.get(message.image);
      if (image === undefined) return undefined;
      image.used = true;
    }
    const kept: StoredMessage = { ...message, seq: ++this.#seq };
    this.#messages.push(kept);
    if (kept.user === undefined) this.#to.set(kept.id, new Set(to));
    if (targets !== undefined) this.#targets.set(kept.id, [...targets]);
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
    if (accounts !== undefined) {
      if (accounts.delete(user)) at(this.#removed, messageId, () => new Set()).add(user);
    } else if (this.#messages.some((m) => m.id === messageId && m.user === user)) this.#hidden.add(messageId);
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
    this.#views.delete(user);
    for (const byMessage of [this.#to, this.#removed, this.#answers, this.#seen])
      for (const accounts of byMessage.values()) accounts.delete(user);
  }

  answer(user: string, messageId: string, choice: string, time: string): boolean {
    if (!this.#has(messageId)) return false;
    const answers = at(this.#answers, messageId, () => new Map());
    if (answers.get(user)?.choice === choice) return false;
    answers.set(user, { choice, time });
    return true;
  }

  answers(user: string): Map<string, string> {
    const out = new Map<string, string>();
    for (const [id, answers] of this.#answers) {
      const answer = answers.get(user);
      if (answer !== undefined) out.set(id, answer.choice);
    }
    return out;
  }

  shareViews(user: string, share: boolean): void {
    if (share) this.#views.add(user);
    else {
      this.#views.delete(user);
      for (const seen of this.#seen.values()) seen.delete(user);
    }
  }

  sharesViews(user: string): boolean {
    return this.#views.has(user);
  }

  stopViews(): void {
    this.#views.clear();
    this.#seen.clear();
  }

  saw(user: string, messageIds: readonly string[], time: string): void {
    if (!this.#views.has(user)) return;
    for (const id of messageIds) {
      if (!this.#has(id)) continue;
      const seen = at(this.#seen, id, () => new Map());
      if (!seen.has(user)) seen.set(user, time);
    }
  }

  recipients(messageId: string): Recipient[] {
    const found = this.#messages.find((m) => m.id === messageId);
    if (found === undefined) return [];
    const users =
      found.user !== undefined
        ? [found.user]
        : [...(this.#to.get(messageId) ?? []), ...(this.#removed.get(messageId) ?? [])];
    return users
      .sort((a, b) => compareKeys([a], [b]))
      .map((user) => {
        const seen = this.#seen.get(messageId)?.get(user);
        const answer = this.#answers.get(messageId)?.get(user);
        return {
          user,
          views: this.#views.has(user),
          ...(seen !== undefined ? { seen } : {}),
          ...(answer !== undefined ? { answer: { ...answer } } : {}),
        };
      });
  }

  targets(user?: string): Map<string, readonly Target[]> {
    const out = new Map<string, readonly Target[]>();
    for (const { id } of this.every(user)) {
      const found = this.#targets.get(id);
      if (found !== undefined) out.set(id, found);
    }
    return out;
  }

  untarget(entry?: TelemetryKey): void {
    for (const [id, found] of this.targets(entry?.user)) this.#targets.set(id, targetsWithout(found, entry));
  }

  keepImage(image: StoredImage, data: Uint8Array, time: string): void {
    const kept = this.#images.get(image.sha256);
    if (kept !== undefined) kept.added = time;
    else this.#images.set(image.sha256, { image, data: data.slice(), added: time, used: false });
  }

  image(sha256: string): StoredImage | undefined {
    return this.#images.get(sha256)?.image;
  }

  imageData(sha256: string): Uint8Array | undefined {
    return this.#images.get(sha256)?.data;
  }

  sweepImages(before: string): void {
    const held = new Set(this.#messages.map((m) => m.image));
    for (const [sha256, { used, added }] of this.#images)
      if (!held.has(sha256) && (used || added < before)) this.#images.delete(sha256);
  }

  #has(messageId: string): boolean {
    return this.#messages.some((m) => m.id === messageId);
  }

  #drop(messages: readonly StoredMessage[]): void {
    if (messages.length === 0) return;
    const ids = new Set(messages.map((m) => m.id));
    this.#messages = this.#messages.filter((m) => !ids.has(m.id));
    for (const id of ids) {
      this.#hidden.delete(id);
      for (const byMessage of [this.#to, this.#removed, this.#answers, this.#seen, this.#targets]) byMessage.delete(id);
    }
  }
}

/** The targets but the console of `entry`; none without `entry`. */
export function targetsWithout(targets: readonly Target[], entry?: TelemetryKey): Target[] {
  if (entry === undefined) return [];
  return targets.filter((t) => t.console !== entry.console || t.homebrew !== entry.homebrew);
}

/** The value of `key`, made when there is none. */
function at<K, V>(map: Map<K, V>, key: K, make: () => V): V {
  let value = map.get(key);
  if (value === undefined) {
    value = make();
    map.set(key, value);
  }
  return value;
}
