import { SCHEMA } from "../base.ts";
import type { RatingCap } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { NOTE, printable } from "../limits.ts";
import * as sig from "../signatures.ts";
import {
  ACCOUNT_NAME,
  AccountError,
  type Accounts,
  type Device,
  type Invitation,
  isFrozen,
  keySuspended,
  orderedScopes,
  parseTime,
  SCOPES,
  type UserChange,
  utc,
} from "./accounts.ts";
import {
  cap,
  clientApp,
  deviceKey,
  deviceName,
  INVITATION_DAYS,
  INVITATIONS_LIMIT,
  parse,
  suspensionDoc,
  suspensionGiven,
} from "./app_common.ts";
import { AppTelemetry } from "./app_telemetry.ts";
import {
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
import { type PairingDesk, SuspendedKey, slowDown } from "./pairing.ts";

/** The pairing and administration routes (SPEC.md § 5.2, § 5.7). */
export abstract class AppAdmin extends AppTelemetry {
  // Pairing (SPEC.md § 5.2, § 5.4, § 5.5).

  verifyUrl(request: ServerRequest): string {
    if (this.verify.includes("://")) return this.verify;
    try {
      return request.origin(this.scheme) + this.verify;
    } catch {
      throw badRequest("No Host this server can read.");
    }
  }

  async hPairStart(request: ServerRequest): Promise<ServerResponse> {
    const desk = this.desk;
    const accounts = this.accounts;
    if (desk === undefined || accounts === undefined) throw notFound("This server does not offer it.");
    const doc = parse(
      models.readPairingRequest,
      readDocument(request),
      "A pairing request is {schema, device, scopes, key?, invitation?, app?, agreed?, agreed_services?}",
    );
    const device = deviceName(doc.device);
    const app = clientApp(doc.app);
    const known = orderedScopes(doc.scopes);
    if (known.length === 0) throw badRequest(`scopes names none of ${SCOPES.join(", ")}.`);
    let key: Uint8Array | undefined;
    if (doc.key !== undefined) key = deviceKey(doc.key.alg, doc.key.public_key);
    else if (this.boundOnly) {
      throw new HttpProblem(
        400,
        "key_required",
        "This server binds every token to a device key: send one (key: {alg: ed25519, public_key}).",
        {
          title: "Device key required",
        },
      );
    }
    const wait = this.pairLimiter.hit(request.remote);
    if (wait > 0) throw slowDown(wait, "Too many pairing requests from this address.");
    const required = this.telemetry?.settings.required ?? [];
    // Before an invitation is spent, and without a code (L-5.10-73); never for a section (L-5.10-74).
    if (this.telemetry !== undefined && this.telemetry.lacking(doc.agreed).length > 0)
      throw this.agreementRequired("This server only pairs a device whose user agreed to what it requires.");
    const agreed = required.filter((c) => doc.agreed?.includes(c));
    const services = this.servicesAsked().required;
    // Likewise before an invitation is spent (L-5.12-9).
    if (services.some((s) => known.includes(s) && !doc.agreed_services?.includes(s)))
      throw this.agreementRequired("This server only pairs a device whose user agreed to the services it requires.");
    const agreedServices = services.filter((s) => doc.agreed_services?.includes(s));
    // Before the invitation is spent (L-5.11-11).
    if (doc.invitation !== undefined && key !== undefined && (await keySuspended(accounts, key)))
      throw new HttpProblem(403, "account_frozen", "This device is suspended.", { title: "Account frozen" });
    let invitation: Invitation | undefined;
    if (doc.invitation !== undefined) {
      const attempts = this.attempts.wait(request.remote);
      if (attempts > 0) throw slowDown(attempts, "Too many attempts at invitations from this address.");
      invitation = await accounts.redeem(doc.invitation);
      if (invitation === undefined) {
        this.attempts.record(request.remote);
        throw new HttpProblem(410, "gone", "This invitation is unknown, expired, revoked or used up.", {
          title: "Invitation gone",
        });
      }
    }
    const entry = desk.start(device, known, key, app, agreed, agreedServices);
    if (invitation !== undefined) {
      // Approved at once, as the invitation says (SPEC.md § 5.5).
      await desk.approve(entry, invitation.user, invitation.scopes, invitation.ratingCap, invitation.id);
    } else {
      const data: Record<string, unknown> = { id: entry.id, code: entry.code, device: entry.device };
      if (entry.key !== undefined) data["key"] = sig.shortFingerprint(entry.key);
      data["expires"] = entry.expires;
      await this.emit("pairing", data);
    }
    const verify = this.verifyUrl(request);
    const response = jsonResponse(request, {
      schema: SCHEMA,
      code: entry.code,
      verify,
      verify_complete: `${verify}${verify.includes("?") ? "&" : "?"}code=${entry.code}`,
      poll: `${this.base}/v1/pairing/${entry.poll}`,
      interval: entry.interval,
      expires: desk.expires,
    });
    response.headers.set("Cache-Control", "no-store");
    return response;
  }

  async hPairPoll(request: ServerRequest, _account: Account, args: string[]): Promise<ServerResponse> {
    const desk = this.desk;
    if (desk === undefined) throw notFound("This server does not offer it.");
    const poll = args[0] ?? "";
    const entry = desk.peek(poll);
    if (entry?.key !== undefined) await this.verifySignature(request, entry.key, false); // a pairing with a key polls signed by it
    const doc = desk.answer(poll);
    // While it waits, 202: where it stands, and the seconds left (L-5.2-19).
    const response = jsonResponse(request, doc, "token" in doc ? 200 : 202);
    response.headers.set("Cache-Control", "no-store");
    return response;
  }

  // Administration (SPEC.md § 5.7).

  protected async userDoc(name: string): Promise<Record<string, unknown>> {
    const accounts = this.accounts as Accounts;
    const user = await accounts.user(name);
    if (user === undefined) throw notFound("No such account.");
    const doc: Record<string, unknown> = {
      name: user.name,
      state: isFrozen(user) ? "frozen" : "active",
      scopes: [...user.scopes],
      devices: (await accounts.devices(user.name)).length,
      created: user.created,
    };
    if (isFrozen(user))
      doc["suspension"] = {
        ...suspensionDoc({ ...user.suspension, of: "account" }),
        messages: user.suspension?.messages !== false,
      };
    return doc;
  }

  static scopes(values: readonly string[] | undefined, what = "scopes"): string[] {
    if (
      values === undefined ||
      values.some((v) => !(SCOPES as readonly string[]).includes(v)) ||
      new Set(values).size !== values.length
    ) {
      throw badRequest(`${what} is a list of scopes: ${SCOPES.join(", ")}.`);
    }
    return orderedScopes(values);
  }

  async hAdminUsers(request: ServerRequest): Promise<ServerResponse> {
    const accounts = this.accounts as Accounts;
    if (request.method !== "POST") {
      const docs = await Promise.all((await accounts.users()).map((u) => this.userDoc(u.name)));
      return this.adminPage(request, docs, this.cursors.scope("admin-users"), (d) => [String(d["name"])]);
    }
    const raw = readDocument(request);
    if ("password" in raw) throw badRequest("An account made here has no password (SPEC.md § 5.7).");
    const doc = parse(models.readAdminUserCreate, raw, "An account is {schema, name, scopes, state?}");
    const state = doc.state ?? "active";
    if (!ACCOUNT_NAME.test(doc.name) || (state !== "active" && state !== "frozen")) {
      throw badRequest("name is 1 to 64 letters, digits, '.', '_' and '-'; state is active or frozen.");
    }
    try {
      await accounts.createUser(doc.name, AppAdmin.scopes(doc.scopes), state);
    } catch (e) {
      if (e instanceof AccountError) throw new HttpProblem(e.status, e.code, e.detail);
      throw e;
    }
    return jsonResponse(request, { schema: SCHEMA, ...(await this.userDoc(doc.name)) }, 201);
  }

  async hAdminUser(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const accounts = this.accounts as Accounts;
    if (request.method === "DELETE") return this.deleteUser(request, account, args[0] ?? "");
    const raw = readDocument(request);
    const given = Object.hasOwn(raw, "suspension") ? raw["suspension"] : undefined;
    const doc = parse(models.readAdminUserUpdate, raw, "A change is {schema, state?, scopes?}");
    if (doc.state === undefined && doc.scopes === undefined)
      throw badRequest("Give state (active or frozen), scopes, or both.");
    if (doc.state !== undefined && doc.state !== "active" && doc.state !== "frozen")
      throw badRequest("state is active or frozen.");
    const change: UserChange = {};
    if (doc.state !== undefined) change.state = doc.state as "active" | "frozen";
    if (doc.scopes !== undefined) change.scopes = AppAdmin.scopes(doc.scopes);
    if (given !== undefined) {
      if (doc.state !== "frozen") throw badRequest("suspension comes with state: frozen (SPEC.md § 5.11).");
      change.suspension = suspensionGiven(given);
    }
    const name = args[0] ?? "";
    try {
      await accounts.updateUser(name, change);
    } catch (e) {
      if (e instanceof AccountError) throw new HttpProblem(e.status, e.code, e.detail);
      throw e;
    }
    this.hub?.wake(); // a frozen account's streams end (SPEC.md § 18.1)
    return jsonResponse(request, { schema: SCHEMA, ...(await this.userDoc(name)) });
  }

  /**
   * Deletes an account and what is kept for it (SPEC.md § 5.7): its devices, invitations, pairings not yet collected,
   * save backups, uploads, requests, activity, telemetry, messages, sync data, events and its apps' own backups
   * (whatever their mode). Its tokens end at once; the rest goes when the requests under way have ended, which this
   * waits for, and its streams end. For a server's own pages; the administration API's DELETE does the same after its
   * checks. AccountError 404 for an unknown account, 409 for one the store will not delete, or when it deletes none.
   */
  async deleteAccount(name: string): Promise<void> {
    const accounts = this.accounts;
    if (accounts === undefined) throw new TypeError("this server keeps no accounts");
    if (accounts.deleteUser === undefined)
      throw new AccountError(
        409,
        "conflict",
        "This server's accounts are not deleted here: remove it where it is defined.",
      );
    if (!(await accounts.deleteUser(name))) throw new AccountError(404, "not_found", "No such account.");
    await this.underway.settle(); // a request that had read its token may still write for it
    // All that is kept of it (L-5.7-6, L-5.7-7).
    this.desk?.forgetUser(name);
    await this.syncStore?.forget(name);
    await this.saveStore?.forget(name);
    await this.requestStore?.forget(name);
    await this.activityStore?.forget(name);
    await this.telemetry?.forget(name);
    await this.permits?.forget(name);
    await this.changingGroups(async () => this.groupStore?.erase(name));
    if (this.messageStore !== undefined)
      await this.writingMessages(async () => {
        await this.messages.forget(name);
        await this.sweepMessageImages();
      });
    this.hub?.forget(name);
    this.hub?.wake(); // its streams end (SPEC.md § 18.1)
    // Last: a store in a folder says 503 when its index is of a newer schema.
    await this.changingAppBackups(async () => this.appBackupStore?.forget(name));
  }

  /**
   * DELETE an account (SPEC.md § 5.7): `confirm` repeats its name (400
   * otherwise), never the caller's own (409); the rest is deleteAccount().
   */
  protected async deleteUser(request: ServerRequest, account: Account, name: string): Promise<ServerResponse> {
    if (request.query.get("confirm") !== name)
      throw badRequest("confirm repeats the account's name: ?confirm=<name> (SPEC.md § 5.7).");
    if (account.name === name) throw new HttpProblem(409, "conflict", "An account cannot delete itself.");
    if ((await (this.accounts as Accounts).user(name)) === undefined) throw notFound("No such account.");
    try {
      await this.deleteAccount(name);
    } catch (e) {
      if (e instanceof AccountError) throw new HttpProblem(e.status, e.code, e.detail);
      throw e;
    }
    return emptyResponse(request);
  }

  /** A device as the administration API shows it: never its token, nor the token's hash. */
  static deviceDoc(device: Device): Record<string, unknown> {
    const doc: Record<string, unknown> = {
      id: device.id,
      user: device.user,
      device: device.device,
      scopes: [...device.scopes],
      created: device.created,
      bound: device.key !== undefined,
    };
    if (device.key !== undefined) doc["key"] = sig.shortFingerprint(device.key);
    if (device.ratingCap !== undefined) doc["rating_cap"] = device.ratingCap;
    if (device.invitation !== undefined) doc["invitation"] = device.invitation;
    if (device.expires !== undefined) doc["expires"] = device.expires;
    if (device.app !== undefined) doc["app"] = device.app;
    if (device.lastUsed !== undefined) doc["last_used"] = device.lastUsed;
    return doc;
  }

  async hAdminDevices(request: ServerRequest): Promise<ServerResponse> {
    const accounts = this.accounts as Accounts;
    const user = request.query.get("user");
    const docs = (await accounts.devices(user)).map(AppAdmin.deviceDoc);
    return this.adminPage(request, docs, this.cursors.scope("admin-devices", user), (d) => [
      String(d["user"]),
      String(d["created"]),
      String(d["id"]),
    ]);
  }

  async hAdminDevice(request: ServerRequest, _account: Account, args: string[]): Promise<ServerResponse> {
    if (!(await this.revokeDevice(args[0] ?? ""))) throw notFound("No such device.");
    return emptyResponse(request);
  }

  async hAdminPairings(request: ServerRequest): Promise<ServerResponse> {
    const desk = this.desk as PairingDesk;
    const docs = desk.waiting().map((e) => {
      const doc: Record<string, unknown> = {
        id: e.id,
        code: e.code,
        device: e.device,
        scopes: [...e.scopes],
        created: e.created,
        expires: e.expires,
      };
      if (e.key !== undefined) doc["key"] = sig.shortFingerprint(e.key);
      if (e.app !== undefined) doc["app"] = e.app;
      if (e.agreed.length > 0) doc["agreed"] = [...e.agreed];
      if (e.agreedServices.length > 0) doc["agreed_services"] = [...e.agreedServices];
      return doc;
    });
    return this.adminPage(request, docs, this.cursors.scope("admin-pairings"), (d) => [
      String(d["created"]),
      String(d["id"]),
    ]);
  }

  async hAdminPairing(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const desk = this.desk as PairingDesk;
    const accounts = this.accounts as Accounts;
    const doc = parse(
      models.readAdminPairingDecision,
      readDocument(request),
      "A decision is {schema, decision, user?, scopes?, rating_cap?}",
    );
    const entry = desk.byId(args[0] ?? "");
    if (entry === undefined) throw notFound("No such pairing waiting: approved, refused or expired.");
    if (doc.decision === "refuse") {
      desk.refuse(entry);
      return emptyResponse(request);
    }
    if (doc.decision !== "approve") throw badRequest("decision is approve or refuse.");
    const name = doc.user ?? account.name;
    if (name === undefined || (await accounts.user(name)) === undefined)
      throw badRequest(`No account named ${String(name).slice(0, 64)}.`);
    const scopes = doc.scopes === undefined ? undefined : AppAdmin.scopes(doc.scopes);
    try {
      await desk.approve(entry, name, scopes, cap(doc.rating_cap));
    } catch (e) {
      if (e instanceof SuspendedKey) throw new HttpProblem(409, "conflict", e.message);
      throw e;
    }
    return emptyResponse(request);
  }

  invitationDoc(request: ServerRequest, inv: Invitation): Record<string, unknown> {
    const verify = this.verifyUrl(request);
    const query = `invitation=${inv.code}${this.spki !== undefined ? `&spki=${this.spki}` : ""}`;
    const doc: Record<string, unknown> = {
      id: inv.id,
      code: inv.code,
      link: `${verify}${verify.includes("?") ? "&" : "?"}${query}`,
      user: inv.user,
      scopes: [...inv.scopes],
      expires: inv.expires,
      devices: inv.devices,
      used: inv.used,
      created: inv.created,
    };
    if (inv.ratingCap !== undefined) doc["rating_cap"] = inv.ratingCap;
    if (inv.note !== undefined) doc["note"] = inv.note;
    return doc;
  }

  async hAdminInvitations(request: ServerRequest): Promise<ServerResponse> {
    const accounts = this.accounts as Accounts;
    if (request.method !== "POST") {
      const docs = (await accounts.invitations()).map((i) => this.invitationDoc(request, i));
      return this.adminPage(request, docs, this.cursors.scope("admin-invitations"), (d) => [
        String(d["created"]),
        String(d["id"]),
      ]);
    }
    const doc = parse(
      models.readInvitationCreate,
      readDocument(request),
      "An invitation is {schema, user, scopes, expires, devices, …}",
    );
    const user = await accounts.user(doc.user);
    if (user === undefined) throw badRequest("user is the account the devices join, which exists.");
    const scopes = AppAdmin.scopes(doc.scopes);
    if (scopes.length === 0 || scopes.some((s) => !user.scopes.includes(s)))
      throw badRequest("scopes are some of the account's own (SPEC.md § 5.5).");
    const expires = parseTime(doc.expires);
    const now = Date.now();
    if (expires === undefined || !(now < expires && expires <= now + INVITATION_DAYS * 86400000)) {
      throw badRequest(`expires is an RFC 3339 time in the next ${INVITATION_DAYS} days (SPEC.md § 5.5).`);
    }
    const devices = doc.devices ?? 1;
    if (!Number.isInteger(devices) || devices < 1 || devices > 100)
      throw badRequest("devices is how many devices may redeem it, 1 to 100.");
    if (doc.note !== undefined && (printable(doc.note, NOTE) !== doc.note || doc.note.includes("\n"))) {
      throw badRequest("note: 120 bytes at most, without control characters.");
    }
    if ((await accounts.invitations()).length >= INVITATIONS_LIMIT)
      throw slowDown(3600, `At most ${INVITATIONS_LIMIT} invitations at once.`);
    const options: { ratingCap?: RatingCap; note?: string } = {};
    const capOf = cap(doc.rating_cap);
    if (capOf !== undefined) options.ratingCap = capOf;
    if (doc.note !== undefined) options.note = doc.note;
    const inv = await accounts.createInvitation(user.name, scopes, utc(new Date(expires)), devices, options);
    return jsonResponse(request, { schema: SCHEMA, ...this.invitationDoc(request, inv) }, 201);
  }

  async hAdminInvitation(request: ServerRequest, _account: Account, args: string[]): Promise<ServerResponse> {
    if (!(await (this.accounts as Accounts).revokeInvitation(args[0] ?? ""))) throw notFound("No such invitation.");
    return emptyResponse(request);
  }
}
