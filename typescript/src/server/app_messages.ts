import { randomBytes } from "node:crypto";
import { isObject, SCHEMA } from "../base.ts";
import { utf8Length } from "../bytes.ts";
import * as models from "../generated/models.ts";
import { NAME, printable } from "../limits.ts";
import { titleIdOk } from "../profiles.ts";
import * as ratings from "../ratings.ts";
import { HOMEBREW_ID, isPlatform, WORD } from "../vocabulary.ts";
import { type Accounts, parseTime, utc } from "./accounts.ts";
import { AppAccount } from "./app_account.ts";
import { AppBase } from "./app_base.ts";
import { parse } from "./app_common.ts";
import {
  BODY_LIMIT,
  badRequest,
  emptyResponse,
  HttpProblem,
  jsonResponse,
  notFound,
  readDocument,
  type ServerRequest,
  type ServerResponse,
} from "./http.ts";
import type { Account } from "./library.ts";
import {
  CLIENT_ID,
  LEVELS,
  type NewMessage,
  newMessageId,
  type StoredMessage,
  type Subject,
  sameContent,
} from "./messages.ts";
import { slowDown } from "./pairing.ts";

const LANGUAGE = /^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$/;
/** A control character other than the line feed. */
const CONTROL = /(?!\n)\p{Cc}/u;
/** A body above `limits.message_size` answers 413, not § 13's 400: its size is read here, not there. */
const CAPS = { body: BODY_LIMIT };

/** The parts of an administrator's message that this toolkit does not take yet, so does not announce, and what no
 *  administrator writes (L-5.9-49): refused, never dropped in silence (L-5.9-26). */
const UNTAKEN = ["display", "rich", "image", "actions", "targeted", "targets"] as const;

/**
 * The subject a message is given: its form alone is checked, never whether the library has it (L-5.9-12). Undefined
 * for a kind of a later version, left out while the message goes; 400 for one not of its form.
 */
function subjectOf(value: unknown): Subject | undefined {
  if (value === undefined || value === null) return undefined;
  if (isObject(value)) {
    const { kind, platform, title_id: titleId, homebrew } = value;
    if (typeof platform === "string" && isPlatform(platform)) {
      if (kind === "title" && typeof titleId === "string" && titleIdOk(platform, titleId))
        return { kind, platform, ident: titleId };
      if (kind === "homebrew" && typeof homebrew === "string" && HOMEBREW_ID.test(homebrew))
        return { kind, platform, ident: homebrew };
    }
    if (typeof kind === "string" && WORD.test(kind) && kind !== "title" && kind !== "homebrew") return undefined;
  }
  throw badRequest("subject is {kind: title, platform, title_id} or {kind: homebrew, platform, homebrew}.");
}

function text(doc: Record<string, unknown>, key: string): string | undefined {
  const value = doc[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") throw badRequest(`${key} is a text.`);
  return value;
}

/** What `LanternApp.writeMessage()` takes beside the text: `user`, or `everyone`. */
export interface WriteMessageOptions {
  /** The account it is for. */
  user?: string;
  /** An announcement, to every account there is now. */
  everyone?: boolean;
  /** The administrator's account, when there is one: never shown. */
  by?: string;
  clientId?: string;
  language?: string;
  replyTo?: string;
  subject?: Subject;
  /** `info` (the default) or `important`. */
  level?: string;
  /** When it is erased, RFC 3339. */
  expires?: string;
  /** The name it is signed with. */
  author?: string;
}

/** The routes of messages between an account and the administrators (SPEC.md § 5.9). */
export abstract class AppMessages extends AppAccount {
  // What is written.

  /**
   * A message as its writer gives it, what the administrators alone may say left out; 400 or 413 when its text is
   * not one (L-5.9-6).
   */
  private draft(doc: Record<string, unknown>, from: Pick<NewMessage, "sender" | "by" | "user">): NewMessage {
    const clientId = text(doc, "client_id");
    const body = text(doc, "body");
    const language = text(doc, "language");
    const replyTo = text(doc, "reply_to");
    if (clientId === undefined || !CLIENT_ID.test(clientId))
      throw badRequest("client_id is 16 to 64 letters, digits, _ and -, drawn for this message.");
    if (body === undefined || !body.trim() || CONTROL.test(body))
      throw badRequest("body is a plain text, not blank, its only control character the line feed.");
    const size = this.messageLimits.size;
    if (utf8Length(body) > size)
      throw new HttpProblem(413, "too_large", `A message is ${size} bytes of UTF-8 at most.`);
    if (language !== undefined && !LANGUAGE.test(language))
      throw badRequest("language is a language tag, such as fr or pt-BR.");
    const subject = subjectOf(doc["subject"]);
    return {
      id: newMessageId(),
      ...from,
      clientId,
      created: utc(),
      body,
      ...(language !== undefined ? { language } : {}),
      ...(replyTo !== undefined ? { replyTo } : {}),
      ...(subject !== undefined ? { subject } : {}),
    };
  }

  /**
   * The message kept, and whether it is new. The same `client_id` again gives the one already kept, and counts for
   * nothing (L-5.9-9); with another content, 409 (L-5.9-10).
   */
  private keepMessage(
    draft: NewMessage,
    view: () => Promise<readonly StoredMessage[]>,
    to: readonly string[] = [],
  ): Promise<[StoredMessage, boolean]> {
    const replayed = (old: StoredMessage): [StoredMessage, boolean] => {
      if (!sameContent(old, draft))
        throw new HttpProblem(409, "conflict", "This client_id is another message's (SPEC.md § 5.9).");
      return [old, false];
    };
    return this.writingMessages(async () => {
      await this.purgeMessages(true);
      const old = await this.messages.find(draft.sender, draft.by, draft.clientId);
      if (old !== undefined) return replayed(old);
      if (draft.replyTo !== undefined && !(await view()).some((m) => m.id === draft.replyTo))
        throw badRequest("reply_to is a message of this conversation (SPEC.md § 5.9).");
      if (draft.sender === "account") {
        // All its devices together (L-5.9-13).
        const wait = Math.max(this.messageMinute.wait(draft.by), this.messageDay.wait(draft.by));
        const { perMinute, perDay } = this.messageLimits;
        if (wait > 0) throw slowDown(wait, `At most ${perMinute} messages a minute and ${perDay} a day.`);
        this.messageMinute.record(draft.by);
        this.messageDay.record(draft.by);
      }
      const kept = await this.messages.add(draft, to);
      if (kept.id !== draft.id) return replayed(kept); // another process kept it meanwhile
      await this.messages.trim(draft.user, this.messageLimits.kept);
      return [kept, true];
    });
  }

  /**
   * Writes as the administrators do, for a server's own pages: to the account `user`, or to `everyone`. The account's
   * devices and the admins' get the event (§ 18.2). An HttpProblem as the route answers.
   */
  async writeMessage(body: string, options: WriteMessageOptions): Promise<StoredMessage> {
    const { subject } = options;
    const doc: Record<string, unknown> = {
      client_id: options.clientId ?? randomBytes(18).toString("base64url"),
      body,
      user: options.user,
      everyone: options.everyone === true ? true : undefined,
      level: options.level,
      language: options.language,
      reply_to: options.replyTo,
      expires: options.expires,
      author: options.author,
    };
    if (subject !== undefined)
      doc["subject"] = {
        kind: subject.kind,
        platform: subject.platform,
        [subject.kind === "title" ? "title_id" : "homebrew"]: subject.ident,
      };
    return (await this.writeAsServer(doc, options.by ?? ""))[0];
  }

  private async writeAsServer(doc: Record<string, unknown>, by: string): Promise<[StoredMessage, boolean]> {
    const accounts = this.accounts as Accounts;
    const other = UNTAKEN.find((key) => (doc[key] ?? undefined) !== undefined);
    if (other !== undefined) throw badRequest(`This server takes no ${other} in a message (SPEC.md § 5.9).`);
    const user = text(doc, "user");
    const everyone = doc["everyone"] ?? undefined;
    const level = text(doc, "level") ?? "info";
    if ((everyone !== undefined && everyone !== true) || (user === undefined) !== (everyone === true))
      throw badRequest("Give user, an account's name, or everyone: true, and not both (SPEC.md § 5.9).");
    if (user !== undefined && (await accounts.user(user)) === undefined)
      throw badRequest(`No account named ${user.slice(0, 64)}.`);
    if (!(LEVELS as readonly string[]).includes(level)) throw badRequest("level is info or important.");
    const author = text(doc, "author")?.trim();
    if (author !== undefined && (!author || author.includes("\n") || printable(author, NAME) !== author))
      throw badRequest("author is the name to sign with, 512 bytes at most, without control characters.");
    let expires = text(doc, "expires");
    if (expires !== undefined) {
      const when = parseTime(expires);
      if (when === undefined || when <= Date.now()) throw badRequest("expires is an RFC 3339 time in the future.");
      expires = utc(new Date(when));
    }
    const draft: NewMessage = {
      ...this.draft(doc, { sender: "server", by, ...(user !== undefined ? { user } : {}) }),
      level,
      ...(expires !== undefined ? { expires } : {}),
      ...(author !== undefined ? { author } : {}),
    };
    if (user === undefined && draft.replyTo !== undefined)
      throw badRequest("An announcement answers no one: no reply_to with everyone (SPEC.md § 5.9).");
    const to = user !== undefined ? [user] : (await accounts.users()).map((u) => u.name);
    const [kept, isNew] = await this.keepMessage(draft, () => this.everyMessage(user), user === undefined ? to : []);
    if (isNew) await this.messageEvent(to, kept);
    return [kept, isNew];
  }

  // What is read.

  /**
   * The event `message` (SPEC.md § 18.2): of a new one, or of what is read or removed alone; with each account's own
   * count, which visible() gives to it alone. Never the text.
   */
  private async messageEvent(users: readonly string[], message?: StoredMessage): Promise<void> {
    if (this.hub === undefined) return;
    const data: Record<string, unknown> = { schema: SCHEMA };
    if (message !== undefined) {
      data["id"] = message.id;
      data["from"] = message.sender;
    }
    const unread: [string, number][] = [];
    for (const user of users) unread.push([user, (await this.messageCounts(user)).unread]);
    data["unread"] = Object.fromEntries(unread);
    await this.emit("message", data, message?.user !== undefined ? { user: message.user } : {});
  }

  /**
   * A subject as this caller sees it: with its name when the library has it and the caller may read it (L-5.9-12);
   * undefined when a rating cap would hide it, or would if the library had it (L-5.9-20).
   */
  private async subjectDoc(account: Account, subject: Subject): Promise<models.MessageSubject | undefined> {
    const { kind, platform, ident } = subject;
    const doc: models.MessageSubject = { kind, platform };
    let name: string | undefined;
    let hidden: boolean;
    if (kind === "title") {
      doc.title_id = ident;
      name = await this.titleName(platform, ident);
      hidden = (await this.hides(account))(platform, ident);
    } else {
      doc.homebrew = ident;
      const entry = await this.homebrewNamed(platform, ident);
      name = entry?.name;
      hidden = ratings.hidden(entry?.ratings, account.ratingCap);
    }
    if (account.ratingCap !== undefined && (hidden || name === undefined)) return undefined;
    if (name !== undefined && account.scopes.has("library")) doc.name = name;
    return doc;
  }

  /**
   * A message as its account sees it, `read` up to that `seq`; or, without `read`, as the administrators do: with
   * whose conversation it is, and without what the account read.
   */
  private async messageDoc(account: Account, m: StoredMessage, read?: number): Promise<Record<string, unknown>> {
    const doc: Record<string, unknown> = { id: m.id, from: m.sender, created: m.created, body: m.body };
    for (const [key, value] of [
      ["author", m.author],
      ["language", m.language],
      ["reply_to", m.replyTo],
      ["expires", m.expires],
      ["device", m.device],
    ] as const)
      if (value !== undefined) doc[key] = value;
    if (m.user === undefined) doc["announcement"] = true;
    else if (read === undefined) doc["user"] = m.user;
    if (m.sender === "server") {
      doc["level"] = m.level ?? "info";
      if (read !== undefined) doc["read"] = m.seq <= read;
    }
    const subject = m.subject !== undefined ? await this.subjectDoc(account, m.subject) : undefined;
    if (subject !== undefined) doc["subject"] = subject;
    return doc;
  }

  /** The newest first. */
  private async messagePage(
    request: ServerRequest,
    account: Account,
    found: readonly StoredMessage[],
    scope: string,
    read?: number,
  ): Promise<Record<string, unknown>> {
    const page = this.cursors.page(found, (m) => [-m.seq], {
      size: this.size(request),
      cursor: request.query.get("cursor"),
      scope,
    });
    const items: Record<string, unknown>[] = [];
    for (const m of page.items) items.push(await this.messageDoc(account, m, read));
    return { schema: SCHEMA, items, total: page.total, next: page.next };
  }

  async hMessages(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const user = AppBase.owner(account);
    if (request.method !== "POST") {
      const read = await this.messages.readUpTo(user);
      const found = await this.messagesOf(user);
      const doc = await this.messagePage(request, account, found, this.cursors.scope("messages", user), read);
      doc["unread"] = found.filter((m) => m.sender === "server" && m.seq > read).length;
      return jsonResponse(request, doc);
    }
    // level, expires, author, announcement and device are not the account's to give (L-5.9-4, L-5.9-11).
    const draft = this.draft(readDocument(request, BODY_LIMIT, CAPS), { sender: "account", by: user, user });
    if (account.deviceName !== undefined) draft.device = account.deviceName;
    const [kept, isNew] = await this.keepMessage(draft, () => this.messagesOf(user));
    if (isNew) await this.messageEvent([user], kept);
    const shown = await this.messageDoc(account, kept, 0);
    return jsonResponse(request, { schema: SCHEMA, ...shown }, isNew ? 201 : 200);
  }

  private async messageInView(user: string, id: string): Promise<StoredMessage> {
    const found = (await this.messagesOf(user)).find((m) => m.id === id);
    if (found === undefined) throw notFound("No such message.");
    return found;
  }

  async hMessagesRead(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const { up_to } = parse(models.readMessageRead, readDocument(request), "up_to is the id of the last message read");
    if (up_to === undefined) throw badRequest("up_to is the id of the last message read.");
    const user = AppBase.owner(account);
    const changed = await this.writingMessages(async () =>
      this.messages.markRead(user, (await this.messageInView(user, up_to)).seq),
    );
    if (changed) await this.messageEvent([user]);
    return emptyResponse(request);
  }

  async hMessageDelete(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const user = AppBase.owner(account);
    await this.writingMessages(async () =>
      this.messages.hide(user, (await this.messageInView(user, args[0] ?? "")).id),
    );
    await this.messageEvent([user]);
    return emptyResponse(request);
  }

  async hAdminMessages(request: ServerRequest, account: Account): Promise<ServerResponse> {
    if (request.method !== "POST") {
      const user = request.query.get("user");
      const found = await this.everyMessage(user);
      return jsonResponse(
        request,
        await this.messagePage(request, account, found, this.cursors.scope("admin-messages", user)),
      );
    }
    const [kept, isNew] = await this.writeAsServer(readDocument(request, BODY_LIMIT, CAPS), AppBase.owner(account));
    return jsonResponse(request, { schema: SCHEMA, ...(await this.messageDoc(account, kept)) }, isNew ? 201 : 200);
  }
}
