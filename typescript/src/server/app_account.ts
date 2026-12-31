import { SCHEMA } from "../base.ts";
import * as models from "../generated/models.ts";
import * as ratings from "../ratings.ts";
import {
  AccountError,
  type Accounts,
  type Device,
  type DeviceChange,
  isFrozen,
  orderedScopes,
  type User,
} from "./accounts.ts";
import { activityDoc } from "./activity.ts";
import { AppBase } from "./app_base.ts";
import { clientApp, deviceName, epoch, parse } from "./app_common.ts";
import { AppRequests } from "./app_requests.ts";
import { fileResponse } from "./files.ts";
import {
  badRequest,
  emptyResponse,
  HttpProblem,
  IMMUTABLE,
  jsonResponse,
  notFound,
  readDocument,
  type ServerRequest,
  type ServerResponse,
  unauthorized,
} from "./http.ts";
import type { Account } from "./library.ts";

/** One's own account and its activity (SPEC.md § 5.8), and the server's icon (§ 4.2). */
export abstract class AppAccount extends AppRequests {
  /** The server's icon, for whoever reaches it (L-4.2-14): its address holds its SHA-256, and never changes. */
  protected hServerIcon(request: ServerRequest, name: string): ServerResponse {
    const icon = this.about?.iconFile;
    if (icon === undefined || name !== this.about?.iconName) throw notFound("No such image.");
    const known = (request.header("If-None-Match") ?? "").split(",").map((t) => t.trim().replace(/^W\//, ""));
    const response: ServerResponse = known.includes(icon.etag)
      ? { status: 304, headers: new Headers({ ETag: icon.etag }), body: new Uint8Array() }
      : fileResponse(request, icon);
    response.headers.delete("Vary"); // the same for every caller
    response.headers.set("Cache-Control", `public, ${IMMUTABLE}`);
    return response;
  }

  /** The caller's account and device, as they are now. */
  private async me(account: Account): Promise<[User, Device, readonly Device[]]> {
    const accounts = this.accounts as Accounts;
    const user = await accounts.user(account.name ?? "");
    const devices = user !== undefined ? await accounts.devices(user.name) : [];
    const device = devices.find((d) => d.id === account.device);
    if (user === undefined || device === undefined) throw unauthorized("Unknown, revoked or expired token.", true);
    return [user, device, devices];
  }

  /** A device of the caller's account, for its user: no key, no address (L-5.8-4). */
  private static ownDevice(account: Account, user: User, device: Device): models.AccountDevice {
    const doc: models.AccountDevice = {
      id: device.id,
      device: device.device,
      scopes: device.scopes.filter((s) => user.scopes.includes(s)),
      bound: device.key !== undefined,
      created: device.created,
    };
    if (device.id === account.device) doc.current = true;
    if (device.app !== undefined) doc.app = device.app;
    if (device.lastUsed !== undefined) doc.last_used = device.lastUsed;
    if (device.expires !== undefined) doc.expires = device.expires;
    const cap = ratings.stricter(device.ratingCap, user.ratingCap);
    if (cap !== undefined) doc.rating_cap = cap;
    return doc;
  }

  /** The account and the calling device; only the counts of what the token may list (L-5.8-2). */
  async hAccount(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const [user, device, devices] = await this.me(account);
    const doc: Record<string, unknown> = {
      schema: SCHEMA,
      name: user.name,
      state: account.state,
      created: user.created,
    };
    const totals: models.AccountTotals = {};
    if (this.may(account, "account.read")) {
      doc["scopes"] = orderedScopes(user.scopes);
      totals.devices = devices.length;
    }
    if (this.may(account, "saves")) totals.saves = (await this.saves.saves(user.name)).length;
    if (this.may(account, "requests")) totals.requests = (await this.requests.requests(user.name)).length;
    if (this.may(account, "messages")) {
      const { messages, unread, unreadQuiet } = await this.messageCounts(user.name);
      Object.assign(totals, { messages, unread, ...(unreadQuiet !== undefined ? { unread_quiet: unreadQuiet } : {}) });
      if (this.messageParts.views) doc["views"] = await this.messages.sharesViews(user.name);
    }
    if (this.appBackupStore !== undefined && this.may(account, "app_backups"))
      totals.app_backups = (await this.appBackupStore.backups(user.name)).length;
    if (this.telemetry !== undefined && this.may(account, "telemetry"))
      totals.telemetry = (await this.telemetry.entries({ user: user.name })).length;
    doc["device"] = AppAccount.ownDevice(account, user, device);
    doc["totals"] = totals;
    return jsonResponse(request, doc);
  }

  /** `views`: whether the account says which messages it saw (SPEC.md § 5.9), which it alone sets (L-5.9-53). */
  async hAccountUpdate(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const { views } = parse(models.readAccountUpdate, readDocument(request), "A change is {schema, views}");
    await this.writingMessages(async () => {
      if (views && !this.messageParts.views)
        throw new HttpProblem(403, "forbidden", "This server does not keep which messages were seen.");
      await this.messages.shareViews(AppBase.owner(account), views);
    });
    return this.hAccount(request, account);
  }

  async hAccountDevices(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const [user, , devices] = await this.me(account);
    const docs = devices.map((d) => ({ ...AppAccount.ownDevice(account, user, d) }));
    return this.adminPage(request, docs, this.cursors.scope("account-devices", user.name), (d) => [
      -(epoch(String(d["created"])) ?? 0), // the last paired first
      String(d["id"]),
    ]);
  }

  async hAccountDeviceUpdate(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const doc = parse(models.readAccountDeviceUpdate, readDocument(request), "A change is {schema, device?, app?}");
    const change: DeviceChange = {};
    if (doc.device !== undefined) change.device = deviceName(doc.device);
    const app = clientApp(doc.app);
    if (app !== undefined) change.app = app;
    if (change.device === undefined && app === undefined)
      throw badRequest("Give device (the device's new name), app, or both.");
    const [user, device] = await this.me(account);
    try {
      const changed = await (this.accounts as Accounts).updateDevice(device.id, change);
      return jsonResponse(request, { schema: SCHEMA, ...AppAccount.ownDevice(account, user, changed) });
    } catch (e) {
      if (e instanceof AccountError) throw unauthorized("Unknown, revoked or expired token.", true);
      throw e;
    }
  }

  /** Revokes the caller's own token (L-5.8-6), a frozen account's too (L-5.8-7); nothing else goes. */
  async hAccountSignOut(request: ServerRequest, account: Account): Promise<ServerResponse> {
    // A suspended device leaves its key behind, so that pairing again does not lift the suspension (L-5.11-11).
    const accounts = this.accounts as Accounts;
    if (accounts.hold !== undefined) {
      const [, device] = await this.me(account);
      if (isFrozen(device)) await accounts.hold(device);
    }
    await this.revokeDevice(account.device ?? "");
    return emptyResponse(request);
  }

  async hAccountActivity(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const user = AppBase.owner(account);
    if (request.method === "DELETE") {
      await this.activityStore?.forget(user);
      return emptyResponse(request);
    }
    const cap = account.ratingCap;
    const hide = await this.hides(account);
    const rated = new Map<string, readonly models.Rating[] | undefined>();
    if (cap !== undefined && this.library.families.has("homebrew"))
      for (const e of await this.library.homebrew([])) rated.set(`${e.platform}/${e.id}`, e.ratings);
    // Within the token's rating cap (L-5.8-13).
    const found = (await this.activityOf(user)).filter(
      (i) =>
        !(i.titleId !== undefined && hide(i.platform ?? "", i.titleId)) &&
        !(i.homebrew !== undefined && ratings.hidden(rated.get(`${i.platform ?? ""}/${i.homebrew}`), cap)),
    );
    const page = this.cursors.page(found, (i) => [-i.seq], {
      size: this.size(request),
      cursor: request.query.get("cursor"),
      scope: this.cursors.scope("account-activity", user),
    });
    return jsonResponse(request, {
      schema: SCHEMA,
      items: page.items.map(activityDoc),
      total: page.total,
      next: page.next,
    });
  }
}
