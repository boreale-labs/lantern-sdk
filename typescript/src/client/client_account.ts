import { DocumentError, LanternError, SCHEMA } from "../base.ts";
import { ProblemError, SignatureRefused, TransportError, Unauthorized, UnexpectedResponse } from "../errors.ts";
import type {
  AccountActivity,
  AccountDetails,
  AccountDevice,
  AccountDevices,
  ActivityItem,
  ClientApp,
  MessageImage,
  ServerIcon,
} from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { ICON_LIMIT, iconProblem } from "../icon.ts";
import { type Call, deviceText, type ListOptions, listing } from "./client_common.ts";
import { ClientRequests } from "./client_requests.ts";
import { readBody } from "./transport.ts";

/** The kinds of activity of this version (SPEC.md § 5.8); a later one may add others, which a reader skips. */
export const ACTIVITY_KINDS: readonly string[] = ["download", "save", "request", "signed_in", "signed_out"];

/** One's own account (SPEC.md § 5.8), and the server's icon (§ 4.2). */
export abstract class ClientAccount extends ClientRequests {
  /**
   * The server's icon (SPEC.md § 4.2, `about.icon`), checked before anything decodes it: its size, its SHA-256, a PNG
   * or a JPEG that is not animated and is as said (L-4.2-13, L-4.2-15). Undefined when the server has none, or one
   * that fails: show something of your own, and no error. Asked without a token. It proves nothing of who the server
   * is: never show it as a sign of trust.
   */
  async serverIcon(): Promise<Uint8Array | undefined> {
    const icon = (this.hello ?? (await this.handshake())).about?.icon;
    if (icon === undefined || !(icon.size > 0 && icon.size <= ICON_LIMIT)) return undefined;
    const data = await this.image(icon, "icon", true);
    return data !== undefined && iconProblem(icon, data) === undefined ? data : undefined;
  }

  /**
   * The bytes of an image a document describes, `size` at most, from this server's origin alone, no redirect followed;
   * undefined for any failure.
   */
  protected async image(
    said: ServerIcon | MessageImage,
    what: string,
    anonymous: boolean,
  ): Promise<Uint8Array | undefined> {
    try {
      const url = this.onOrigin(said.url, what);
      await this.enter(this.family(url));
      const request = await this.prepare("GET", url, { headers: { Accept: said.type }, anonymous });
      const response = await this.transport.send(request, { timeout: this.timeout });
      try {
        return response.status === 200 ? await readBody(response, said.size, url) : undefined;
      } finally {
        await response.cancel();
      }
    } catch (e) {
      if (
        e instanceof TransportError ||
        e instanceof UnexpectedResponse ||
        e instanceof DocumentError ||
        e instanceof ProblemError
      )
        return undefined;
      throw e;
    }
  }

  /**
   * The account this device is of, and the device itself (SPEC.md § 5.8): for any active token, with the counts and
   * the scopes its scopes let it read.
   */
  account(): Promise<AccountDetails> {
    return this.send({ method: "GET", path: "/account", what: "account", read: models.readAccountDetails });
  }

  /**
   * Says whether the account agrees to tell which messages it saw (§ 5.9; `views` in account(), `false` at first). Ask
   * its user as for telemetry, naming it, and take no other agreement for it (L-5.9-54, L-5.9-55). `false` erases what
   * the server kept. Forbidden (403) for `true` on a server without `limits.message_views`.
   */
  shareViews(share: boolean): Promise<AccountDetails> {
    return this.send({
      method: "PATCH",
      path: "/account",
      what: "account",
      body: { schema: SCHEMA, views: share },
      read: models.readAccountDetails,
    });
  }

  protected _accountDevices(o: ListOptions): Call<AccountDevices> {
    return {
      method: "GET",
      path: "/account/devices",
      what: "devices",
      query: listing(o.pageSize, o.cursor),
      read: models.readAccountDevices,
    };
  }
  /** The account's devices, the last paired first; `current` is true on this one alone (scope account). */
  accountDevices(options: ListOptions = {}): Promise<AccountDevices> {
    return this.send(this._accountDevices(options));
  }
  iterAccountDevices(options: Omit<ListOptions, "cursor"> = {}): AsyncGenerator<AccountDevice> {
    return this.pages(
      this._accountDevices(options),
      (p) => p.items,
      (p) => p.next,
    );
  }

  /** Renames this device (`device`), says which app it runs now (`app`), or both; its token stays. */
  async updateCurrentDevice(change: { device?: string; app?: ClientApp }): Promise<AccountDevice> {
    if (change.device === undefined && change.app === undefined)
      throw new RangeError("give the device's new name, the app, or both");
    const body: Record<string, unknown> = { schema: SCHEMA };
    if (change.device !== undefined) body["device"] = deviceText(change.device);
    if (change.app !== undefined) body["app"] = change.app;
    return this.send({
      method: "PATCH",
      path: "/account/devices/current",
      what: "device",
      body,
      read: models.readAccountDevice,
    });
  }

  /**
   * Signs this device out: asks the server to revoke its token, then forgets the token and the key here, whatever the
   * answer and even without one (L-5.8-8). Whatever `features.account` says, the server is asked. True when no access
   * is left on the server; false when it may still exist: tell the user, and where to remove it (L-5.8-9). Forget
   * the ServerRecord too (`ServerStore.forget`, which keeps the device key for the next pairing with this server):
   * the store is the app's own.
   */
  async signOut(): Promise<boolean> {
    try {
      // The user asks: the server is looked at again before it is given up.
      if (this.waiting.holds("account") !== undefined) await this.handshake();
      await this.send(this._deletion("/account/devices/current", "sign-out"));
      return true;
    } catch (e) {
      if (!(e instanceof LanternError)) throw e;
      // Its 401 says the token was already dead; one about the signature (a wrong clock) says nothing of the token.
      return e instanceof Unauthorized && !(e instanceof SignatureRefused);
    } finally {
      this.setToken(undefined);
    }
  }

  protected _accountActivity(o: ListOptions): Call<AccountActivity> {
    return {
      method: "GET",
      path: "/account/activity",
      what: "activity",
      query: listing(o.pageSize, o.cursor),
      read: models.readAccountActivity,
    };
  }
  /**
   * What the account's devices did, the newest first, for `limits.activity_days` days (scope account). Skip an item
   * whose `kind` is not known (L-5.8-10); iterAccountActivity() does.
   */
  accountActivity(options: ListOptions = {}): Promise<AccountActivity> {
    return this.send(this._accountActivity(options));
  }
  /** Every item of the activity of a kind this library knows (L-5.8-10). */
  iterAccountActivity(options: Omit<ListOptions, "cursor"> = {}): AsyncGenerator<ActivityItem> {
    return this.pages(
      this._accountActivity(options),
      (p) => p.items.filter((i) => ACTIVITY_KINDS.includes(i.kind)),
      (p) => p.next,
    );
  }

  /** Erases the account's activity, of every device, at once. */
  eraseActivity(): Promise<void> {
    return this.send(this._deletion("/account/activity", "activity"));
  }

  protected _deletion(path: string, what: string): Call<void> {
    return {
      method: "DELETE",
      path,
      what,
      statuses: [],
      emptyStatuses: [204],
      empty: () => undefined,
    };
  }
}
