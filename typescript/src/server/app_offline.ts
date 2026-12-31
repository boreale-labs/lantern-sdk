import { SCHEMA } from "../base.ts";
import type { Homebrew, RatingCap } from "../generated/models.ts";
import { packagesOf } from "../homebrew.ts";
import { isUuid } from "../peers.ts";
import * as ratings from "../ratings.ts";
import { keyid } from "../signatures.ts";
import { SHA256_HEX } from "../vocabulary.ts";
import { type Accounts, isFrozen, live, type User, utc } from "./accounts.ts";
import { AppBase } from "./app_base.ts";
import { AppSync } from "./app_sync.ts";
import {
  badRequest,
  emptyResponse,
  HttpProblem,
  IMMUTABLE,
  jsonResponse,
  notFound,
  platformOf,
  readDocument,
  type ServerRequest,
  type ServerResponse,
} from "./http.ts";
import type { Account } from "./library.ts";
import { answerMirrors, type PermitCaller, type Permits, type Readable, type Rights, readable } from "./offline.ts";

const seconds = (): number => Math.trunc(Date.now() / 1000);

/**
 * Permits, for when the server is away (SPEC.md § 27): for a device whose token is bound to a key, and nobody else
 * (L-27-1).
 */
export abstract class AppOffline extends AppSync {
  /** What each of these devices may read at this moment, each answer worked out once. */
  async #rights(devices: ReadonlySet<string>): Promise<Rights> {
    const away = this.offlineAway !== undefined ? await this.offlineAway() : [];
    if (away === undefined)
      throw new HttpProblem(503, "unavailable", "The library is being read; try again in a moment.", {
        headers: { "Retry-After": "30" },
      });
    const accounts = this.accounts as Accounts;
    const apps = await this.library.apps();
    const homebrew = this.library.families.has("homebrew") ? await this.library.homebrew([]) : [];
    const packages = homebrew.map((e): [Homebrew, string[]] => [e, packagesOf(e).map((p) => p.sha256)]);
    const users = new Map<string, User | undefined>();
    const hides = new Map<string, (platform: string, titleId: string) => boolean>();
    const callers = new Map<string, { key: string; cap: RatingCap | undefined }>();
    for (const device of await accounts.devices()) {
      if (!devices.has(device.id) || device.key === undefined || !live(device) || isFrozen(device)) continue;
      if (!users.has(device.user)) users.set(device.user, await accounts.user(device.user));
      const user = users.get(device.user);
      if (user === undefined || isFrozen(user)) continue;
      if (!device.scopes.includes("library") || !user.scopes.includes("library")) continue;
      const cap = ratings.stricter(device.ratingCap, user.ratingCap);
      callers.set(device.id, { key: keyid(device.key), cap });
      const name = JSON.stringify(cap ?? null);
      if (!hides.has(name))
        hides.set(
          name,
          await this.hides({ scopes: new Set(), state: "active", ...(cap !== undefined ? { ratingCap: cap } : {}) }),
        );
    }
    const found = new Map<string, Readable>();
    const work = (cap: RatingCap | undefined, platform: string | undefined): Readable => {
      const hide = hides.get(JSON.stringify(cap ?? null));
      const every: string[] = [];
      for (const a of apps)
        if ((platform === undefined || a.platform === platform) && hide?.(a.platform, a.title_id) === false)
          every.push(a.sha256);
      for (const [entry, files] of packages)
        if (platform === undefined || entry.platform === platform)
          if (cap === undefined || !ratings.hidden(entry.ratings, cap)) every.push(...files);
      return readable(every);
    };
    return {
      held: new Set([...apps.map((a) => a.sha256), ...packages.flatMap(([, files]) => files)]),
      away: new Set(away),
      of: (device, key, platform) => {
        const caller = callers.get(device);
        if (caller === undefined || caller.key !== key) return undefined;
        const name = JSON.stringify([platform ?? null, caller.cap ?? null]);
        let one = found.get(name);
        if (one === undefined) {
          one = work(caller.cap, platform);
          found.set(name, one);
        }
        return one;
      },
    };
  }

  readonly #read = (devices: ReadonlySet<string>): Promise<Rights> => this.#rights(devices);

  static #caller(request: ServerRequest, account: Account): PermitCaller {
    // allow() let in a device with a key alone
    return { device: account.device as string, public: account.key as Uint8Array, platform: platformOf(request) };
  }

  /** Of the moment, and of one device (L-27.1-6). */
  static #notKept(response: ServerResponse): ServerResponse {
    response.headers.set("Cache-Control", "no-store");
    return response;
  }

  /** A permit (SPEC.md § 27.1). */
  async hOffline(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const caller = AppOffline.#caller(request, account);
    const made = await (this.permits as Permits).permit(this.#read, caller, AppBase.owner(account), seconds());
    if (made === undefined)
      throw new HttpProblem(503, "unavailable", "Too many devices have a permit; try again later.");
    const { permit, payload } = made;
    const doc: Record<string, unknown> = {
      schema: SCHEMA,
      permit,
      expires: utc(new Date(payload.exp * 1000)),
      files: { url: `${this.base}/v1/offline/files/${payload.root}`, count: payload.count },
    };
    if (this.offlineMirrors !== undefined) {
      const query = { platform: caller.platform, address: request.remote, account };
      const named = await answerMirrors(this.offlineMirrors, query, request.remoteShared, this.onError);
      if (named.length > 0) doc["mirrors"] = named;
    }
    return AppOffline.#notKept(jsonResponse(request, doc));
  }

  /** The list that a permit stands for (SPEC.md § 27.2). */
  async hOfflineFiles(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const root = args[0] ?? "";
    const caller = AppOffline.#caller(request, account);
    const files = SHA256_HEX.test(root)
      ? await (this.permits as Permits).listed(this.#read, root, caller, seconds())
      : undefined;
    if (files === undefined)
      throw notFound("Not the list that a permit of this device would have now: ask for a new one.");
    const response = jsonResponse(request, { schema: SCHEMA, files });
    response.headers.set("Cache-Control", `private, ${IMMUTABLE}`); // its address names it (SPEC.md § 14, L-14-5)
    return response;
  }

  /** What was withdrawn (SPEC.md § 27.3). */
  async hOfflineWithdrawn(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const permits = this.permits as Permits;
    return jsonResponse(request, await permits.withdrawn(this.#read, account.device as string, seconds()));
  }

  /** The card of a console that shares (SPEC.md § 27.5). */
  async hOfflineCard(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const permits = this.permits as Permits;
    const device = account.device as string;
    if (request.method === "DELETE") {
      await permits.dropCards(device);
      return emptyResponse(request);
    }
    // L-27.5-1
    if (!permits.settings.peers)
      throw new HttpProblem(403, "forbidden", "This server does not let consoles give files.");
    const { peer, spki } = readDocument(request);
    if (typeof peer !== "string" || !isUuid(peer) || typeof spki !== "string" || !SHA256_HEX.test(spki))
      throw badRequest("peer is a UUID in lower case, version 4 or 7, and spki 64 lower-case hex digits.");
    const made = await permits.card(device, peer, spki, seconds());
    // L-27.5-2, without a word of whose it is (L-27.5-4)
    if (made === undefined)
      throw new HttpProblem(409, "conflict", "Another device has a card for this peer, or this one has too many.");
    const expires = utc(new Date(made.payload.exp * 1000));
    return AppOffline.#notKept(jsonResponse(request, { schema: SCHEMA, card: made.card, expires }));
  }
}
