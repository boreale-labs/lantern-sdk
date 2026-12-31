import { randomBytes } from "node:crypto";
import { isObject, SCHEMA } from "../base.ts";
import { utf8, utf8Length } from "../bytes.ts";
import * as models from "../generated/models.ts";
import { NAME, printable } from "../limits.ts";
import { type MessageButton, type RichBlock, SEEN_AT_ONCE } from "../messages.ts";
import { titleIdOk } from "../profiles.ts";
import * as ratings from "../ratings.ts";
import { sha256Hex } from "../sha256.ts";
import { HOMEBREW_ID, isPlatform, SHA256_HEX, WORD } from "../vocabulary.ts";
import { type Accounts, parseTime, utc } from "./accounts.ts";
import { AppAccount } from "./app_account.ts";
import { AppBase } from "./app_base.ts";
import { parse } from "./app_common.ts";
import { FileRef, fileResponse } from "./files.ts";
import {
  BODY_LIMIT,
  badRequest,
  emptyResponse,
  HttpProblem,
  IMMUTABLE,
  jsonResponse,
  notFound,
  readDocument,
  type ServerRequest,
  type ServerResponse,
} from "./http.ts";
import type { Account } from "./library.ts";
import { levelsOf, type ReadParts, readImage, readParts } from "./message_parts.ts";
import {
  CLIENT_ID,
  type NewMessage,
  newMessageId,
  type Recipient,
  type StoredMessage,
  type Subject,
  sameContent,
  type Target,
} from "./messages.ts";
import { compareKeys } from "./paging.ts";
import { slowDown } from "./pairing.ts";
import type { StoredTelemetry } from "./telemetry.ts";

const LANGUAGE = /^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$/;
/** A control character other than the line feed. */
const CONTROL = /(?!\n)\p{Cc}/u;
/** A body above `limits.message_size` answers 413, not § 13's 400: its size is read here, not there. */
const CAPS = { body: BODY_LIMIT };
/** The most consoles a message names, the most its document may. */
const TARGETS = 64;

/** When an answer or a view came: to the minute. */
function thisMinute(): string {
  return `${utc().slice(0, 17)}00Z`;
}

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
  /** `info` (the default), `important`, or `quiet` when `messageParts` offers it. */
  level?: string;
  /** When it is erased, RFC 3339. */
  expires?: string;
  /** The name it is signed with. */
  author?: string;
  // What it holds beyond the text, in the text's own form, and only of what `messageParts` offers (§ 5.9).
  /** How it asks to be shown: `list`, `brief`, or `banner` and `poster`, which need `expires`. */
  display?: string;
  /** The same text in blocks: `plainRich()` of them is the body. */
  rich?: readonly RichBlock[];
  /** An image: what `keepMessageImage()` gave. */
  image?: string;
  /** 1 to 3 buttons. */
  actions?: readonly MessageButton[];
}

/** What `LanternApp.writeToConsoles()` takes beside the text and the consoles. */
export type WriteToConsolesOptions = Omit<WriteMessageOptions, "user" | "everyone" | "replyTo">;

/** What an administrator's message says, as their request would give it. */
function administeredDoc(body: string, options: WriteMessageOptions): Record<string, unknown> {
  const { subject } = options;
  const doc: Record<string, unknown> = {
    client_id: options.clientId,
    body,
    user: options.user,
    everyone: options.everyone === true ? true : undefined,
    level: options.level,
    language: options.language,
    reply_to: options.replyTo,
    expires: options.expires,
    author: options.author,
    display: options.display,
    rich: options.rich,
    image: options.image !== undefined ? { sha256: options.image } : undefined,
    actions: options.actions,
  };
  if (subject !== undefined)
    doc["subject"] = {
      kind: subject.kind,
      platform: subject.platform,
      [subject.kind === "title" ? "title_id" : "homebrew"]: subject.ident,
    };
  return doc;
}

function newClientId(): string {
  return randomBytes(18).toString("base64url");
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
    targets?: readonly Target[],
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
      const kept = await this.messages.add(draft, to, targets);
      if (kept === undefined)
        throw badRequest("image names an image sent before: send its bytes first (SPEC.md § 5.9).");
      if (kept.id !== draft.id) return replayed(kept); // another process kept it meanwhile
      await this.messages.trim(draft.user, this.messageLimits.kept);
      await this.sweepMessageImages();
      return [kept, true];
    });
  }

  /**
   * Writes as the administrators do, for a server's own pages: to the account `user`, or to `everyone`. The account's
   * devices and the admins' get the event (§ 18.2). An HttpProblem as the route answers.
   */
  async writeMessage(body: string, options: WriteMessageOptions): Promise<StoredMessage> {
    const doc = administeredDoc(body, { ...options, clientId: options.clientId ?? newClientId() });
    return (await this.underway.run(() => this.writeAsServer(doc, options.by ?? "")))[0];
  }

  /**
   * Writes to the accounts of the `consoles` chosen by their telemetry, as writeMessage() does, for a server's own
   * pages: one message for each account, by name, that says it was chosen and for which consoles (L-5.9-48).
   *
   * `consoles` are entries that `telemetry.entries({ use: "messages" })` gave: that use is the only agreement to be
   * chosen. One that stopped it since, or agreed anew, is left out, and an account with none left gets nothing
   * (L-5.9-51): count what is given back. The same `clientId` again gives the same messages, and writes those that a
   * cut kept from being written.
   */
  async writeToConsoles(
    body: string,
    consoles: Iterable<StoredTelemetry>,
    options: WriteToConsolesOptions = {},
  ): Promise<StoredMessage[]> {
    const { telemetry } = this;
    if (telemetry === undefined || this.messageStore === undefined)
      throw new TypeError("writeToConsoles() needs messages and telemetry, a store of each");
    const send = options.clientId ?? newClientId();
    if (!CLIENT_ID.test(send))
      throw badRequest("client_id is 16 to 64 letters, digits, _ and -, drawn for this message.");
    const byUser = new Map<string, StoredTelemetry[]>();
    for (const e of consoles) byUser.set(e.user, [...(byUser.get(e.user) ?? []), e]);
    const out: StoredMessage[] = [];
    for (const [user, asked] of [...byUser].sort(([a], [b]) => compareKeys([a], [b]))) {
      const clientId = sha256Hex(utf8(`${send}\n${user}`));
      const doc = administeredDoc(body, { ...options, clientId, user });
      await this.underway.run(() =>
        telemetry.chosen(user, asked, async (chosen) => {
          if (chosen.length === 0 || (await (this.accounts as Accounts).user(user)) === undefined) return;
          const targets = chosen.map(({ console: id, homebrew, device }) => ({ console: id, homebrew, device }));
          out.push((await this.writeAsServer(doc, options.by ?? "", targets))[0]);
        }),
      );
    }
    return out;
  }

  private async writeAsServer(
    doc: Record<string, unknown>,
    by: string,
    targets?: readonly Target[],
  ): Promise<[StoredMessage, boolean]> {
    const accounts = this.accounts as Accounts;
    if ("targeted" in doc || "targets" in doc)
      // L-5.9-49
      throw badRequest("A message says that telemetry chose it when this server chose by it (SPEC.md § 5.9).");
    const user = text(doc, "user");
    const everyone = doc["everyone"] ?? undefined;
    const level = text(doc, "level") ?? "info";
    if ((everyone !== undefined && everyone !== true) || (user === undefined) !== (everyone === true))
      throw badRequest("Give user, an account's name, or everyone: true, and not both (SPEC.md § 5.9).");
    if (user !== undefined && (await accounts.user(user)) === undefined)
      throw badRequest(`No account named ${user.slice(0, 64)}.`);
    const levels = levelsOf(this.messageParts);
    if (!levels.includes(level)) throw badRequest(`level is one of ${levels.join(", ")}.`);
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
    let parts: ReadParts;
    try {
      parts = readParts(doc, this.messageParts, { body: draft.body, level, expires });
    } catch (e) {
      if (e instanceof RangeError) throw badRequest(`${e.message} (SPEC.md § 5.9)`);
      throw e;
    }
    Object.assign(draft, parts);
    const to = user !== undefined ? [user] : (await accounts.users()).map((u) => u.name);
    const reached = user === undefined ? to : [];
    const [kept, isNew] = await this.keepMessage(draft, () => this.everyMessage(user), reached, targets);
    if (isNew) await this.messageEvent(to, kept);
    return [kept, isNew];
  }

  /**
   * Keeps an image for the messages to come, for a day at least, and gives its SHA-256, by which a message names it
   * (L-5.9-36). An HttpProblem 413 above `messageParts.image` bytes, 400 for what is not a PNG or a JPEG, whole, not
   * animated, of 64x64 to 1280x720 pixels, 404 when no image is offered.
   */
  async keepMessageImage(data: Uint8Array): Promise<string> {
    const most = this.messageParts.image;
    if (this.messageStore === undefined || most === 0) throw notFound("This server takes no image in a message.");
    if (data.length > most) throw new HttpProblem(413, "too_large", `An image is ${most} bytes at most here.`);
    let read: ReturnType<typeof readImage>;
    try {
      read = readImage(data);
    } catch (e) {
      if (e instanceof RangeError) throw badRequest(`Not an image a message may hold: ${e.message}.`);
      throw e;
    }
    const sha256 = sha256Hex(data);
    await this.writingMessages(async () =>
      this.messages.keepImage({ sha256, ...read, size: data.length }, data, utc()),
    );
    return sha256;
  }

  /**
   * Whom a message of the server was written to, of the accounts there still are, by name: their answers, and what
   * those that agreed say they saw. An HttpProblem 404 for another message. For a server's own pages: never show as
   * "not seen" an account that does not share its views (L-5.9-59).
   */
  async messageRecipients(id: string): Promise<Recipient[]> {
    if (!(await this.everyMessage()).some((m) => m.id === id && m.sender === "server"))
      throw notFound("No such message of the server.");
    const users = new Set((await (this.accounts as Accounts).users()).map((u) => u.name));
    return (await this.messages.recipients(id)).filter((r) => users.has(r.user));
  }

  // What is read.

  /**
   * The event `message` (SPEC.md § 18.2): of a new one, or of what is read or removed alone; with each account's own
   * counts, which visible() gives to it alone. Never the text.
   */
  private async messageEvent(users: readonly string[], message?: StoredMessage): Promise<void> {
    if (this.hub === undefined) return;
    const data: Record<string, unknown> = { schema: SCHEMA };
    if (message !== undefined) {
      data["id"] = message.id;
      data["from"] = message.sender;
      if (message.sender === "server") data["level"] = this.levelOf(message);
    }
    const unread: [string, number][] = [];
    const quiet: [string, number][] = [];
    for (const user of users) {
      const counts = await this.messageCounts(user);
      unread.push([user, counts.unread]);
      if (counts.unreadQuiet !== undefined) quiet.push([user, counts.unreadQuiet]);
    }
    data["unread"] = Object.fromEntries(unread);
    if (this.messageParts.quiet) data["unread_quiet"] = Object.fromEntries(quiet);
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
    // A suspended access reads its messages as one without the scope library (L-5.11-10).
    if (name !== undefined && account.scopes.has("library") && account.state !== "frozen") doc.name = name;
    return doc;
  }

  /** The level given of a message of the server: `info` for one that is not announced (L-5.9-25). */
  private levelOf(m: StoredMessage): string {
    return m.level !== undefined && levelsOf(this.messageParts).includes(m.level) ? m.level : "info";
  }

  /** A button as this caller sees it, with the name of what it opens; undefined when a rating cap hides that (L-5.9-20). */
  private async actionDoc(account: Account, action: MessageButton): Promise<Record<string, unknown> | undefined> {
    let subject: Subject;
    if ("title_id" in action) subject = { kind: "title", platform: action.platform, ident: action.title_id };
    else if ("homebrew" in action) subject = { kind: "homebrew", platform: action.platform, ident: action.homebrew };
    else return { ...action };
    const found = await this.subjectDoc(account, subject);
    if (found === undefined) return undefined;
    return { ...action, ...(found.name !== undefined ? { name: found.name } : {}) };
  }

  /** What a message holds beyond its text, of what this server announces now (L-5.9-25). */
  private async partsDoc(account: Account, m: StoredMessage, chosen?: string): Promise<Record<string, unknown>> {
    const offered = this.messageParts;
    const out: Record<string, unknown> = {};
    if (m.display !== undefined && offered.displays.includes(m.display)) out["display"] = m.display;
    if (m.rich !== undefined && m.rich.length <= offered.rich) out["rich"] = m.rich;
    if (m.image !== undefined && offered.image > 0) {
      const image = await this.messages.image(m.image);
      if (image !== undefined) out["image"] = { url: `${this.base}/v1/messages/images/${image.sha256}`, ...image };
    }
    const actions: Record<string, unknown>[] = [];
    for (const action of m.actions ?? []) {
      if (!offered.actions.includes(action.kind)) continue;
      if (account.state === "frozen" && action.kind !== "answer" && action.kind !== "link") continue; // L-5.11-10
      const doc = await this.actionDoc(account, action);
      if (doc === undefined) continue;
      if (action.kind === "answer" && chosen !== undefined) doc["chosen"] = chosen;
      actions.push(doc);
    }
    if (actions.length > 0) out["actions"] = actions;
    return out;
  }

  /**
   * A message as its account sees it, `read` up to that `seq`, `chosen` being its own answer; or, without `read`, as
   * the administrators do: with whose conversation it is, and without what the account read. `targets`: the consoles it
   * was chosen for by telemetry, undefined when it was not.
   */
  private async messageDoc(
    account: Account,
    m: StoredMessage,
    read?: number,
    chosen?: string,
    targets?: readonly Target[],
  ): Promise<Record<string, unknown>> {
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
      doc["level"] = this.levelOf(m);
      if (read !== undefined) doc["read"] = m.seq <= read;
      Object.assign(doc, await this.partsDoc(account, m, chosen));
      if (targets !== undefined) {
        doc["targeted"] = true;
        // Each console once, whichever of its apps it was chosen by.
        const devices = new Map<string, string>();
        for (const t of targets) if (!devices.has(t.console)) devices.set(t.console, t.device);
        const named = [...devices].slice(0, TARGETS).map(([id, device]) => ({ console: id, device }));
        if (named.length > 0) doc["targets"] = named;
      }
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
    const user = read !== undefined ? AppBase.owner(account) : undefined;
    const chosen = user !== undefined ? await this.messages.answers(user) : undefined;
    // In its turn: once what stopped before is taken out (L-5.9-51).
    const targets = await this.writingMessages(async () => this.messages.targets(user));
    for (const m of page.items)
      items.push(await this.messageDoc(account, m, read, chosen?.get(m.id), targets.get(m.id)));
    return { schema: SCHEMA, items, total: page.total, next: page.next };
  }

  async hMessages(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const user = AppBase.owner(account);
    if (request.method !== "POST") {
      await this.telemetry?.settle(user);
      const read = await this.messages.readUpTo(user);
      const found = await this.messagesOf(user);
      const doc = await this.messagePage(request, account, found, this.cursors.scope("messages", user), read);
      const { unread, unreadQuiet } = await this.messageCounts(user);
      doc["unread"] = unread;
      if (unreadQuiet !== undefined) doc["unread_quiet"] = unreadQuiet;
      return jsonResponse(request, doc);
    }
    // level, expires, author, announcement, device and the parts beyond a text are not the account's to give (L-5.9-4,
    // L-5.9-11).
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
    const { up_to: upTo, seen } = parse(
      models.readMessageRead,
      readDocument(request),
      "up_to is the id of the last message read, seen the ids of those seen",
    );
    if (upTo === undefined && seen === undefined)
      throw badRequest("Give up_to, the id of the last message read, seen, the ids of those seen, or both.");
    if (seen !== undefined && (seen.length < 1 || seen.length > SEEN_AT_ONCE))
      throw badRequest(`seen lists 1 to ${SEEN_AT_ONCE} ids of messages.`);
    const user = AppBase.owner(account);
    const changed = await this.writingMessages(async () => {
      const moved =
        upTo !== undefined && (await this.messages.markRead(user, (await this.messageInView(user, upTo)).seq));
      if (seen !== undefined && this.messageParts.views && (await this.messages.sharesViews(user))) {
        // An id that is not of a message of the server in the view is ignored: it may have gone since (L-5.9-57).
        const mine = (await this.messagesOf(user)).filter((m) => m.sender === "server" && seen.includes(m.id));
        await this.messages.saw(
          user,
          mine.map((m) => m.id),
          thisMinute(),
        );
      }
      return moved;
    });
    if (changed) await this.messageEvent([user]);
    return emptyResponse(request);
  }

  /** The account's answer, the last one for all its devices (L-5.9-46). */
  async hMessageAnswer(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const { choice } = parse(
      models.readMessageAnswer,
      readDocument(request),
      "choice is the id of one of the message's choices",
    );
    const user = AppBase.owner(account);
    const changed = await this.writingMessages(async () => {
      const m = await this.messageInView(user, args[0] ?? "");
      const asked = m.actions?.find((a) => a.kind === "answer");
      if (asked === undefined || !this.messageParts.actions.includes("answer"))
        throw badRequest("This message asks for no answer.");
      if (!asked.choices?.some((c) => c.id === choice))
        throw badRequest("choice is the id of one of the message's choices.");
      return this.messages.answer(user, m.id, choice, thisMinute());
    });
    if (changed) await this.messageEvent([user]); // `chosen` changed for its other devices
    return emptyResponse(request);
  }

  /**
   * A message's image, for an account whose view holds a message with it, and for an admin (L-5.9-37). Reading it is no
   * view, and nothing is kept of it (L-5.9-39).
   */
  async hMessageImage(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const sha256 = args[0] ?? "";
    const seen =
      account.scopes.has("admin") || (await this.messagesOf(AppBase.owner(account))).some((m) => m.image === sha256);
    const image = seen ? await this.messages.image(sha256) : undefined;
    const data = image !== undefined ? await this.messages.imageData(sha256) : undefined;
    if (image === undefined || data === undefined) throw notFound("No such image.");
    const file = new FileRef({ size: image.size, sha256, contentType: image.type, data });
    const known = (request.header("If-None-Match") ?? "").split(",").map((t) => t.trim().replace(/^W\//, ""));
    const response: ServerResponse = known.includes(file.etag)
      ? { status: 304, headers: new Headers({ ETag: file.etag }), body: new Uint8Array() }
      : fileResponse(request, file);
    response.headers.set("Cache-Control", `private, ${IMMUTABLE}`);
    return response;
  }

  async hAdminMessageImage(request: ServerRequest, _account: Account, args: string[]): Promise<ServerResponse> {
    const sha256 = args[0] ?? "";
    if (!SHA256_HEX.test(sha256)) throw notFound("Not a SHA-256.");
    if (request.body.length <= this.messageParts.image && sha256Hex(request.body) !== sha256)
      throw badRequest("These bytes have another SHA-256.");
    await this.keepMessageImage(request.body);
    return emptyResponse(request);
  }

  async hAdminMessageRecipients(request: ServerRequest, _account: Account, args: string[]): Promise<ServerResponse> {
    const id = args[0] ?? "";
    const docs = (await this.messageRecipients(id)).map(({ user, views, seen, answer }) => {
      const doc: Record<string, unknown> = { user };
      if (this.messageParts.views) {
        doc["views"] = views; // and never "not seen" for who does not share them (L-5.9-59)
        if (views && seen !== undefined) doc["seen"] = seen;
      }
      if (answer !== undefined) doc["answer"] = answer;
      return doc;
    });
    return this.adminPage(request, docs, this.cursors.scope("admin-message-recipients", id), (d) => [
      String(d["user"]),
    ]);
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
      await this.telemetry?.settle();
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
