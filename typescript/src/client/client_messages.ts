import { LanternError, SCHEMA } from "../base.ts";
import { toBase64Url, utf8Length } from "../bytes.ts";
import type {
  AdminMessageRecipients,
  AdminMessages,
  Message,
  MessageImage,
  MessageRecipient,
  MessageSubject,
  Messages,
} from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { imageShape } from "../icon.ts";
import {
  type Display,
  IMAGE_LIMIT,
  type Level,
  type MessageButton,
  messageImageProblem,
  plainRich,
  type RichBlock,
  SEEN_AT_ONCE,
} from "../messages.ts";
import { sha256Hex } from "../sha256.ts";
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
  level?: Level;
  /** The RFC 3339 time it goes; a banner or a poster needs one. */
  expires?: string;
  /** The name it is signed with. */
  author?: string;
  /** The most it is shown. */
  display?: Display;
  /** The same text in blocks: `body` is their plainRich(). */
  rich?: readonly RichBlock[];
  /** The SHA-256 that keepMessageImage() gave. */
  image?: string;
  /** 1 to 3 buttons, an `answer` once at most. */
  actions?: readonly MessageButton[];
}

/** Whether an administrator's message holds what only some servers take: their handshake says it. */
function moreThanAText(o: AdminMessageOptions): boolean {
  return (
    [o.display, o.rich, o.image, o.actions].some((part) => part !== undefined) ||
    !(o.level === undefined || o.level === "info" || o.level === "important")
  );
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

  /** A call answered without a document (204). */
  private emptyCall(method: string, path: string, what: string, sent: Pick<Call<void>, "body" | "raw" | "headers">) {
    const call: Call<void> = {
      method,
      path,
      what,
      ...sent,
      statuses: [],
      emptyStatuses: [204],
      empty: () => undefined,
    };
    return this.send(call);
  }

  /** Marks as read the message `upTo` and all before it, on every device of the account. */
  markMessagesRead(upTo: string): Promise<void> {
    return this.emptyCall("POST", "/messages/read", "messages read", { body: { schema: SCHEMA, up_to: upTo } });
  }

  /**
   * Sends the choice its user picked among those of a message's button `answer`, in place of the one before, for the
   * whole account; the message then gives it as `chosen`. Say before the press that the administrators see it, with the
   * account's name. Nothing else tells the server that a button was pressed (L-5.9-47).
   */
  async answerMessage(messageId: string, choice: string): Promise<void> {
    await this.emptyCall("PUT", `/messages/${segment(messageId)}/answer`, "answer", {
      body: { schema: SCHEMA, choice },
    });
  }

  /**
   * A message's image, checked before anything decodes it: from this server's origin alone, no redirect followed, its
   * size, its SHA-256, its type and its dimensions as said (L-5.9-38). Undefined when anything differs: show the
   * message without it, and no error.
   */
  async messageImage(image: MessageImage): Promise<Uint8Array | undefined> {
    if (!(image.size > 0 && image.size <= IMAGE_LIMIT)) return undefined;
    await this.ensureBase();
    const data = await this.image(image, "image", false);
    return data !== undefined && messageImageProblem(image, data) === undefined ? data : undefined;
  }

  /**
   * Says that these messages were seen: their whole text was on the screen, opened and read to its end, or in a
   * poster; never one that was a notice, a banner, a line of the list, or that was seen before its user agreed
   * (L-5.9-52, L-5.9-56). The account's `views` is read again first: false when it does not share them, and nothing
   * was sent; erase those you kept.
   */
  async saySeen(messageIds: Iterable<string>): Promise<boolean> {
    const ids = [...new Set(messageIds)];
    if (ids.length > 0 && (await this.account()).views !== true) return false;
    for (let at = 0; at < ids.length; at += SEEN_AT_ONCE)
      await this.emptyCall("POST", "/messages/read", "messages read", {
        body: { schema: SCHEMA, seen: ids.slice(at, at + SEEN_AT_ONCE) },
      });
    return true;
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

  /**
   * Refuses what this server does not announce: an older one would drop it in silence, and what is sent to everyone
   * cannot be taken back (L-5.9-27).
   */
  private messageParts(body: string, o: AdminMessageOptions): Record<string, unknown> {
    const limits = this.hello?.limits ?? {};
    const announced = (what: string, value: string | undefined, taken: readonly string[] = []): void => {
      if (value !== undefined && !taken.includes(value))
        throw new LanternError(`this server does not take the ${what} ${JSON.stringify(value)} in a message`);
    };
    announced("level", o.level, limits.message_levels ?? ["info", "important"]);
    announced("display", o.display, limits.message_displays);
    for (const action of o.actions ?? []) announced("button", action.kind, limits.message_actions);
    if (o.image !== undefined && !limits.message_image)
      throw new LanternError("this server takes no image in a message");
    if (o.rich !== undefined) {
      const most = limits.message_rich;
      if (!most) throw new LanternError("this server takes no text in blocks");
      if (o.rich.length < 1 || o.rich.length > most)
        throw new RangeError(`a text is 1 to ${most} blocks on this server`);
      if (plainRich(o.rich) !== body) throw new RangeError("body is the plain text of rich: see plainRich()");
    }
    if ((o.display === "banner" || o.display === "poster") && o.expires === undefined)
      throw new RangeError("a banner or a poster needs expires");
    const doc: Record<string, unknown> = {};
    if (o.display !== undefined) doc["display"] = o.display;
    if (o.rich !== undefined) doc["rich"] = o.rich;
    if (o.image !== undefined) doc["image"] = { sha256: o.image };
    if (o.actions !== undefined) doc["actions"] = o.actions;
    return doc;
  }

  /**
   * Writes as the administrators (scope admin), to one account or to everyone; `clientId` as in sendMessage().
   * `display`, `rich`, `image`, `actions` and the level `quiet` go only to a server that announces them in `limits`:
   * a LanternError otherwise, and nothing is sent (L-5.9-27). `body` says everything: older clients show it alone.
   */
  async sendAdminMessage(body: string, options: AdminMessageOptions): Promise<Message> {
    if ((options.user === undefined) !== (options.everyone === true))
      throw new RangeError("a message goes to one account (user) or to everyone, not both");
    if (options.everyone === true && options.replyTo !== undefined)
      throw new RangeError("an announcement answers no message");
    const more = moreThanAText(options);
    if (more && this.hello === undefined) await this.handshake();
    const doc = { ...this.messageBody(body, options), ...(more ? this.messageParts(body, options) : {}) };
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

  /**
   * Sends an image for the messages to come (scope admin), and gives its SHA-256, by which sendAdminMessage() names
   * it: a PNG or a JPEG, not animated, of 64x64 to 1280x720 pixels, `limits.message_image` bytes at most. The server
   * keeps it for a day at least.
   */
  async keepMessageImage(data: Uint8Array): Promise<string> {
    const most = (this.hello ?? (await this.handshake())).limits?.message_image;
    if (!most) throw new LanternError("this server takes no image in a message");
    if (data.length > most) throw new RangeError(`an image is ${most} bytes at most on this server`);
    const shape = imageShape(data);
    if (shape === undefined) throw new RangeError("an image is a PNG or a JPEG");
    const sha256 = sha256Hex(data);
    await this.emptyCall("PUT", `/admin/messages/images/${sha256}`, "image", {
      raw: data,
      headers: { "Content-Type": shape.type },
    });
    return sha256;
  }

  protected _adminMessageRecipients(messageId: string, o: ListOptions): Call<AdminMessageRecipients> {
    return {
      method: "GET",
      path: `/admin/messages/${segment(messageId)}/recipients`,
      what: "recipients",
      query: listing(o.pageSize, o.cursor),
      read: models.readAdminMessageRecipients,
    };
  }
  /**
   * Whom a message of the server went to, by name, with their answers (scope admin). `views` false says that the
   * account does not share what it saw, never that it did not see the message (L-5.9-59).
   */
  async adminMessageRecipients(messageId: string, options: ListOptions = {}): Promise<AdminMessageRecipients> {
    return this.send(this._adminMessageRecipients(messageId, options));
  }
  iterAdminMessageRecipients(
    messageId: string,
    options: Omit<ListOptions, "cursor"> = {},
  ): AsyncGenerator<MessageRecipient> {
    return this.pages(
      this._adminMessageRecipients(messageId, options),
      (p) => p.items,
      (p) => p.next,
    );
  }
}
