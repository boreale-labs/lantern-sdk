/** A server with accounts and their devices, called directly, for the tests of accounts and messages. */

import { FetchTransport, LanternClient } from "../src/index.ts";
import { type IssueOptions, type LanternApp, type LanternAppOptions, ServerRequest } from "../src/server/index.ts";
import { BASE, demoAccounts, makeLantern } from "./demo.ts";
import { example } from "./helpers.ts";

export const ALL = ["library", "saves", "requests", "account", "messages"];
/** The demo's, rated PEGI 7. */
export const GAME = "0100AB1200010000";
/** A title the library does not have. */
export const NEW = "0500ABCDEF120000";
let drawn = 0;
/** A `client_id` never given before. */
export const cid = (): string => `client-id-${String(++drawn).padStart(10, "0")}`;

export type Doc = Record<string, unknown>;
export interface Answer {
  status: number;
  headers: Headers;
  json: Doc;
  items: Doc[];
  code: unknown;
}

/** A server with two accounts, `lea` and `noa`, each with a device, and an administrator, `ada`. */
export class Shelf {
  readonly app: LanternApp;
  readonly tokens = new Map<string, string>();
  readonly ids = new Map<string, string>();

  private constructor(app: LanternApp) {
    this.app = app;
  }

  static async open(options: Partial<LanternAppOptions> = {}): Promise<Shelf> {
    const shelf = new Shelf(await makeLantern({ accounts: await demoAccounts(), ...options }));
    for (const [name, scopes] of [
      ["lea", ALL],
      ["noa", ALL],
      ["ada", ["library", "admin"]],
    ] as const) {
      await shelf.accounts.createUser(name, scopes);
      await shelf.pair(name, `${name}-console`, scopes);
    }
    return shelf;
  }

  get accounts(): NonNullable<LanternApp["accounts"]> {
    return this.app.accounts as NonNullable<LanternApp["accounts"]>;
  }

  async pair(user: string, device: string, scopes: readonly string[] = ALL, more: IssueOptions = {}): Promise<void> {
    const [token, made] = await this.accounts.issue(user, device, scopes, more);
    this.tokens.set(device, token);
    this.ids.set(device, made.id);
  }

  /**
   * A request of the device `who`, or of the console of the account `who`; undefined: without a token. A body is a
   * document, or bytes sent as they are.
   */
  request(who: string | undefined, method: string, path: string, body?: unknown, headers: Record<string, string> = {}) {
    const all: Record<string, string> = { Host: "shelf.example.org", ...headers };
    if (who !== undefined) all["Authorization"] = `Bearer ${this.tokens.get(who) ?? this.tokens.get(`${who}-console`)}`;
    const document = body !== undefined && !(body instanceof Uint8Array);
    if (document) all["Content-Type"] = "application/json";
    const raw = document ? new TextEncoder().encode(JSON.stringify(body)) : (body as Uint8Array | undefined);
    return ServerRequest.fromTarget(method, `${BASE}/v1${path}`, {
      headers: all,
      ...(raw !== undefined ? { body: raw } : {}),
    });
  }

  async call(...args: Parameters<Shelf["request"]>): Promise<Answer> {
    const r = await this.app.handle(this.request(...args));
    let json: Doc = {};
    if (r.body instanceof Uint8Array && (r.headers.get("Content-Type") ?? "").includes("json") && r.body.length > 0)
      json = JSON.parse(new TextDecoder().decode(r.body)) as Doc;
    return { status: r.status, headers: r.headers, json, items: (json["items"] ?? []) as Doc[], code: json["code"] };
  }

  write(who = "lea", more: Doc = {}): Promise<Answer> {
    return this.call(who, "POST", "/messages", { schema: 1, client_id: cid(), body: "Hello", ...more });
  }

  answer(more: Doc = {}): Promise<Answer> {
    return this.call("ada", "POST", "/admin/messages", { schema: 1, client_id: cid(), body: "Hello back", ...more });
  }
}

/** A client of a server that answers `answer`, after its handshake. */
export function stub(
  answer: (request: Request) => Response,
  hello: Doc = {},
): { client: LanternClient; seen: Request[] } {
  const seen: Request[] = [];
  const fetch = (async (input: string, init: RequestInit) => {
    const request = new Request(input, init);
    if (request.url.endsWith("/.well-known/lantern")) return Response.json({ ...example<Doc>("handshake"), ...hello });
    seen.push(request);
    return answer(request);
  }) as typeof globalThis.fetch;
  const transport = new FetchTransport({ fetch });
  return { client: new LanternClient("https://lantern.example.org/", { transport, token: "et_secret" }), seen };
}
