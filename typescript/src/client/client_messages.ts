import { SCHEMA } from "../base.ts";
import { toBase64Url, utf8Length } from "../bytes.ts";
import type { AdminMessages, Message, MessageSubject, Messages } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { ClientAccount } from "./client_account.ts";
import { type Call, type ListOptions, listing, segment } from "./client_common.ts";

/** The form of a message's `client_id` (SPEC.md § 5.9). */
const CLIENT_ID = /^[A-Za-z0-9_-]{16,64}$/;
/** A control character other than the line feed. */
const CONTROL = /(?!\n)\p{Cc}/u;

/**
 * The `client_id` of a message to write (SPEC.md § 5.9): draw it once, keep it with the draft, and give it again when
 * the message is sent again after a cut, so that the server keeps one message (L-5.9-8).
 */
export function newClientId(): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(18)));
}

/** What goes with a message's text. */
export interface MessageOptions {
  /** Drawn once per message, with newClientId(). */
  clientId: string;
  /** The text's language, a tag such as `fr`. */
  language?: string;
  /** The message it answers. */
  replyTo?: string;
  /** The title or the homebrew it is about. */
  subject?: MessageSubject;
}

/** An administrator's message: to the account `user`, or to `everyone`. */
export interface AdminMessageOptions extends MessageOptions {
  user?: string;
  everyone?: boolean;
  level?: "info" | "important";
  /** The RFC 3339 time it goes. */
  expires?: string;
  /** The name it is signed with. */
  author?: string;
}

/**
 * Messages (SPEC.md § 5.9). Show `body` and `author` as plain text, open no address they hold unless the user asks,
 * and do nothing because of what they say (L-5.9-21 to L-5.9-23).
 */
export abstract class ClientMessages extends ClientAccount {
  /**
   * A message's document. What a server would refuse is refused before it is sent (L-5.9-6); the size is counted in
   * bytes of UTF-8, against the server's own limit once its handshake is read.
   */
  private messageBody(body: string, options: MessageOptions): Record<string, unknown> {
    if (!body.trim() || CONTROL.test(body))
      throw new RangeError("a message is a plain text, not blank, its only control character the line feed");
    const size = this.hello?.limits?.message_size;
    if (size !== undefined && utf8Length(body) > size)
      throw new RangeError(`a message is ${size} bytes of UTF-8 at most on this server`);
    if (!CLIENT_ID.test(options.clientId))
      throw new RangeError("clientId is 16 to 64 letters, digits, '_' and '-': see newClientId()");
    const doc: Record<string, unknown> = { schema: SCHEMA, client_id: options.clientId, body };
    if (options.language !== undefined) doc["language"] = options.language;
    if (options.replyTo !== undefined) doc["reply_to"] = options.replyTo;
    if (options.subject !== undefined) doc["subject"] = options.subject;
    return doc;
  }

  protected _messages(o: ListOptions): Call<Messages> {
    return {
      method: "GET",
      path: "/messages",
      what: "messages",
      query: listing(o.pageSize, o.cursor),
      read: models.readMessages,
    };
  }
  /**
   * The account's conversation with the administrators and their announcements, the newest first, with the count of
   * those not read (scope messages).
   */
  messages(options: ListOptions = {}): Promise<Messages> {
    return this.send(this._messages(options));
  }
  iterMessages(options: Omit<ListOptions, "cursor"> = {}): AsyncGenerator<Message> {
    return this.pages(
      this._messages(options),
      (p) => p.items,
      (p) => p.next,
    );
  }

  /**
   * Writes to the administrators. After a cut, send again with the same `clientId`, and the server keeps one message
   * (L-5.9-8). Conflict (409) when it is another message's; SlowDown (429) past the server's limits. A `body` above
   * `limits.message_size` bytes of UTF-8 is a RangeError once the handshake is read, TooLarge (413) otherwise.
   */
  async sendMessage(body: string, options: MessageOptions): Promise<Message> {
    return this.send({
      method: "POST",
      path: "/messages",
      what: "message",
      body: this.messageBody(body, options),
      statuses: [200, 201],
      read: models.readMessage,
    });
  }

  /** Marks as read the message `upTo` and all before it, on every device of the account. */
  markMessagesRead(upTo: string): Promise<void> {
    return this.send<void>({
      method: "POST",
      path: "/messages/read",
      what: "messages read",
      body: { schema: SCHEMA, up_to: upTo },
      statuses: [],
      emptyStatuses: [204],
      empty: () => undefined,
    });
  }

  /** Removes a message from the account's view, on every device; the administrators keep theirs. */
  async removeMessage(messageId: string): Promise<void> {
    await this.send(this._deletion(`/messages/${segment(messageId)}`, "message"));
  }

  protected _adminMessages(o: ListOptions & { user?: string }): Call<AdminMessages> {
    return {
      method: "GET",
      path: "/admin/messages",
      what: "messages",
      query: listing(o.pageSize, o.cursor, { user: o.user }),
      read: models.readAdminMessages,
    };
  }
  /**
   * Every conversation and the announcements, the newest first, or the conversation of `user` alone (scope admin).
   */
  adminMessages(options: ListOptions & { user?: string } = {}): Promise<AdminMessages> {
    return this.send(this._adminMessages(options));
  }
  iterAdminMessages(options: Omit<ListOptions, "cursor"> & { user?: string } = {}): AsyncGenerator<Message> {
    return this.pages(
      this._adminMessages(options),
      (p) => p.items,
      (p) => p.next,
    );
  }

  /** Writes as the administrators (scope admin), to one account or to everyone; `clientId` as in sendMessage(). */
  async sendAdminMessage(body: string, options: AdminMessageOptions): Promise<Message> {
    if ((options.user === undefined) !== (options.everyone === true))
      throw new RangeError("a message goes to one account (user) or to everyone, not both");
    if (options.everyone === true && options.replyTo !== undefined)
      throw new RangeError("an announcement answers no message");
    const doc = this.messageBody(body, options);
    if (options.user !== undefined) doc["user"] = options.user;
    else doc["everyone"] = true;
    if (options.level !== undefined) doc["level"] = options.level;
    if (options.expires !== undefined) doc["expires"] = options.expires;
    if (options.author !== undefined) doc["author"] = options.author;
    return this.send({
      method: "POST",
      path: "/admin/messages",
      what: "message",
      body: doc,
      statuses: [200, 201],
      read: models.readMessage,
    });
  }
}
