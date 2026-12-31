import { type PairingProgress, readAsks, servicesPlan } from "../asks.ts";
import { DocumentError, isObject, SCHEMA } from "../base.ts";
import { Gone, InMaintenance, NotAgreed, SlowDown } from "../errors.ts";
import type { ClientApp, PairingCode, PairingToken } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { loadJson } from "../limits.ts";
import { keptKey, keptKeyServes, type ServerRecord, type ServerStore } from "../pinning.ts";
import { DeviceKey } from "../signatures.ts";
import { USES } from "../telemetry.ts";
import { type Call, type ClientOptions, deviceText } from "./client_common.ts";
import { ClientTitles } from "./client_titles.ts";
import { checkPairingCode, invitationLink, Pairing } from "./pairing.ts";
import { DeviceSigner } from "./transport.ts";

/** A poll's 202 (SPEC.md § 5.2): `doc`, its body, undefined without one or with one that is not a small JSON object. */
class Waiting {
  readonly doc: Record<string, unknown> | undefined;

  constructor(doc?: Record<string, unknown>) {
    this.doc = doc;
  }
}

/** A 202's body, read without trust: one that is not a small JSON object is none (L-5.2-19). */
function waitingWith(body: Uint8Array): Waiting {
  try {
    const doc = loadJson(body, { limit: 1 << 12, where: "pairing state" });
    return new Waiting(isObject(doc) ? doc : undefined);
  } catch (e) {
    if (!(e instanceof DocumentError)) throw e;
    return new Waiting();
  }
}

/** Pairing (SPEC.md § 5.2 to § 5.5). */
export abstract class ClientPairing extends ClientTitles {
  // Pairing (SPEC.md § 5.2 to § 5.5).

  /**
   * Asks to pair: makes a device key (`key: true`, a new one; a DeviceKey given;
   * or false for a bearer-only token), sends it with the device's name, the
   * scopes asked for, an invitation's code when there is one and the app (`app`,
   * its name and version, that the account's user will see), and gives what the
   * device shows. The key of the server's connection is pinned from then on
   * when no CA vouched for it.
   *
   * `agreed`: where the server requires something (the handshake's `asks`, SPEC.md § 5.10), the required choices
   * that its user accepted on the screen shown first, `asks.pairingPlan().agreed`. It is sent only to such a server;
   * NotAgreed, and nothing sent, when a required use is not in it, or when the server requires a choice that this
   * version does not know.
   *
   * `agreedServices`: where the server requires a service whose scope is asked for (§ 5.12), those that its user
   * accepted, `asks.servicesPlan().agreedServices`; NotAgreed likewise.
   *
   * `store`: where the app keeps its servers. With `key: true`, the key it keeps for this server is sent again, so
   * that a suspension is not lifted by pairing again (SPEC.md § 5.4, § 5.11); a new one is made for a server it has
   * none for.
   */
  async pair(
    device: string,
    scopes: readonly string[],
    options: {
      key?: DeviceKey | boolean;
      invitation?: string;
      app?: ClientApp;
      agreed?: readonly string[] | undefined;
      agreedServices?: readonly string[] | undefined;
      store?: ServerStore;
    } = {},
  ): Promise<Pairing> {
    if (this.hello === undefined) await this.handshake();
    deviceText(device);
    if (scopes.length === 0) throw new RangeError("ask for one scope at least");
    const agreed = this.agreedFor(options.agreed);
    const agreedServices = this.agreedServicesFor(scopes, options.agreedServices);
    const want = options.key ?? true;
    const key = want === true ? await this.deviceKeyFor(options.store) : want === false ? undefined : want;
    const body: Record<string, unknown> = { schema: SCHEMA, device, scopes: [...new Set(scopes)] };
    if (key !== undefined) body["key"] = key.document();
    if (options.invitation !== undefined) body["invitation"] = options.invitation;
    if (options.app !== undefined) body["app"] = options.app;
    if (agreed !== undefined) body["agreed"] = agreed;
    if (agreedServices !== undefined) body["agreed_services"] = agreedServices;
    const doc = await this.send<PairingCode>({
      method: "POST",
      path: "/pairing",
      what: "pairing",
      body,
      anonymous: true,
      read: models.readPairingCode,
    });
    checkPairingCode(doc, this.root);
    const spki = this.lastSpki;
    if (spki !== undefined) this.transport.pinSeen?.(spki);
    return new Pairing(doc, key, spki, this.onOrigin(doc.poll, "pairing poll"));
  }

  /**
   * The key to pair with: the one `store` keeps for this server when it was made for it (same `uid`, then the same
   * origin or pinned key: L-5.4-17, L-5.4-18), a new one otherwise.
   */
  private async deviceKeyFor(store: ServerStore | undefined): Promise<DeviceKey> {
    const options = { extractable: this.extractable };
    if (store !== undefined && this.hello !== undefined) {
      const kept = await keptKey(store, this.hello.uid);
      if (kept !== undefined && keptKeyServes(kept, this.serverUrl(), this.lastSpki)) {
        try {
          return await DeviceKey.fromBase64(kept.key, options);
        } catch (e) {
          if (!(e instanceof RangeError)) throw e; // a seed that cannot be read: a new key
        }
      }
    }
    return DeviceKey.generate(options);
  }

  /**
   * What a pairing request says in `agreed`, by the handshake's `asks`: nothing to a server that requires nothing
   * (L-5.10-72), the required choices its user agreed to otherwise. NotAgreed, before anything is sent, where the
   * server requires a choice that this version does not know (L-5.10-71), or a use that `agreed` lacks (L-5.10-70):
   * a section may lack, which the app may not read.
   */
  agreedFor(agreed?: readonly string[]): string[] | undefined {
    const said = readAsks(this.hello?.asks);
    if (said.older) throw new NotAgreed("older");
    if (said.required.length === 0) return undefined;
    const uses: readonly string[] = USES;
    if (agreed === undefined || said.required.some((c) => uses.includes(c) && !agreed.includes(c)))
      throw new NotAgreed("refused");
    return said.required.filter((c) => agreed.includes(c));
  }

  /**
   * What a pairing request says in `agreed_services`: nothing to a server that requires no service of those asked for
   * (L-5.12-8), the required ones its user agreed to otherwise. NotAgreed, before anything is sent, where the server
   * requires a service that this version does not know (L-5.12-7), or one that `agreedServices` lacks (L-5.12-13).
   */
  agreedServicesFor(scopes: readonly string[], agreedServices?: readonly string[]): string[] | undefined {
    const plan = servicesPlan(this.hello?.asks, scopes, agreedServices ?? []);
    if (plan.why !== undefined) throw new NotAgreed(plan.why);
    return plan.agreedServices === undefined ? undefined : [...plan.agreedServices];
  }

  /**
   * One poll: the token's document once approved (the client then uses it), undefined while waiting; Gone when
   * refused, expired or collected. `pairing.progress` then says where it stands (L-5.2-19 to L-5.2-21).
   */
  async pollPairing(pairing: Pairing): Promise<PairingToken | undefined> {
    const signer = pairing.key !== undefined ? new DeviceSigner(pairing.key, () => this.now()) : undefined;
    const call: Call<PairingToken | Waiting> = {
      method: "GET",
      what: "pairing poll",
      url: this.onOrigin(pairing.pollUrl, "pairing poll"),
      read: models.readPairingToken,
      emptyStatuses: [202],
      empty: () => new Waiting(),
      emptyBody: waitingWith,
      anonymous: true,
    };
    if (signer !== undefined) call.signer = signer;
    let answer: PairingToken | Waiting;
    try {
      answer = await this.send(call);
    } catch (e) {
      // Refused or expired when the server says which, ended otherwise (L-5.2-20).
      if (e instanceof Gone) pairing.read(410, e.problem);
      throw e;
    }
    if (answer instanceof Waiting) {
      pairing.read(202, answer.doc);
      return undefined;
    }
    pairing.read(200);
    this.setToken(answer.token, answer.bound !== false ? pairing.key : undefined);
    return answer;
  }

  /**
   * Polls every `interval` until the user approves (or refuses: Gone), within the
   * code's life; then keeps the server in `store` and gives its record. A 429
   * slows the polls down (RFC 8628 § 3.5). `onProgress` is told after each poll where the pairing stands and the
   * seconds left (L-5.2-21), and at the end which one it was: `refused`, `expired`, or `ended` when the server did
   * not say.
   */
  async waitForPairing(
    pairing: Pairing,
    options: {
      store?: ServerStore;
      sleep?: (seconds: number) => Promise<void>;
      onProgress?: (progress: PairingProgress) => unknown;
    } = {},
  ): Promise<ServerRecord> {
    const sleep = options.sleep ?? ((s: number) => new Promise<void>((r) => setTimeout(r, s * 1000)));
    let interval = pairing.interval;
    for (;;) {
      if (pairing.expired) {
        pairing.state = "expired";
        await options.onProgress?.(pairing.progress);
        throw new Gone(410);
      }
      let token: PairingToken | undefined;
      try {
        token = await this.pollPairing(pairing);
      } catch (e) {
        if (e instanceof Gone) await options.onProgress?.(pairing.progress);
        if (e instanceof InMaintenance) {
          await sleep(Math.max(interval, e.retryAfter)); // the code lives on, if the server is back before it expires
          continue;
        }
        if (!(e instanceof SlowDown)) throw e;
        interval = Math.max(interval + 5, e.retryAfter ?? 0);
      }
      if (token !== undefined) {
        const hello = await this.handshake();
        const record: ServerRecord = {
          uid: hello.uid,
          url: this.serverUrl(),
          token: token.token,
          name: hello.name,
          scopes: [...token.scopes],
          bound: token.bound !== false && pairing.key !== undefined,
          paired: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
        };
        if (pairing.spki !== undefined) record.spki = pairing.spki;
        if (pairing.key !== undefined && token.bound !== false && pairing.key.extractable)
          record.key = await pairing.key.seedBase64();
        if (token.rating_cap !== undefined) record.rating_cap = { ...token.rating_cap } as never;
        await options.store?.save(record);
        return record;
      }
      await options.onProgress?.(pairing.progress);
      await sleep(interval);
    }
  }

  /**
   * Redeems an invitation's link (SPEC.md § 5.5): the key it names is pinned
   * without asking the user, and the pairing is approved at once.
   */
  static async fromInvitation<C extends ClientPairing>(
    this: new (
      url: string,
      options?: ClientOptions,
    ) => C,
    link: string,
    device: string,
    scopes: readonly string[],
    options: ClientOptions & {
      store?: ServerStore;
      app?: ClientApp;
      agreed?: readonly string[] | undefined;
      agreedServices?: readonly string[] | undefined;
    } = {},
  ): Promise<[C, ServerRecord]> {
    const found = invitationLink(link);
    const { store, app, agreed, agreedServices, ...rest } = options;
    const client = new this(
      found.url,
      found.spki !== undefined && rest.transport === undefined ? { ...rest, pin: found.spki } : rest,
    );
    const pairing = await client.pair(device, scopes, {
      invitation: found.code,
      ...(store !== undefined ? { store } : {}),
      ...(app !== undefined ? { app } : {}),
      ...(agreed !== undefined ? { agreed } : {}),
      ...(agreedServices !== undefined ? { agreedServices } : {}),
    });
    const record = await client.waitForPairing(pairing, {
      ...(store !== undefined ? { store } : {}),
      sleep: (s) => new Promise((r) => setTimeout(r, Math.min(s, 1) * 1000)),
    });
    return [client, record];
  }
}
