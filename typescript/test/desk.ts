/** A server that takes telemetry, called directly, and what its tests send, for those of telemetry and of rankings. */

import assert from "node:assert/strict";
import { telemetry as tm, validate } from "../src/index.ts";
import type { TelemetryRecords, TelemetrySettings, TelemetryStore } from "../src/server/index.ts";
import { type Answer, type Doc, Shelf } from "./shelf.ts";

export const [SHELF, NOTES] = ["org.example.exampleshelf", "org.example.frostline-notes"];
export const [CONSOLE, OTHER] = ["k7Xc2Rj9TqLw4VbZs81NfA", "Hq3mUe5YpB0dWt6KoGx9Cr"];
export const [FIRST, SECOND] = ["Zk3vQ0s1T9bXhR7mWc2LpA", "b8NwYf6JrD1uEo5SaHi7Mg"];
export const GAME = "0100ABCD00010000";
export const MONDAY = Date.parse("2026-12-21T09:30:12Z"); // of 2026-W52
export const APP = { name: "ExampleShelf", version: "2.7.0" };
export const SYSTEM = { model: "switch-oled", version: "23.0.1" };
export const HISTORY = { uses: ["view", "history"], history_days: 365 };
export const ONE = `/${CONSOLE}/${SHELF}`;
export const LEA = { user: "lea", console: CONSOLE, homebrew: SHELF };

export function document(changes: Doc = {}): Doc {
  const out: Doc = {
    schema: 1,
    consent: FIRST,
    uses: ["view", "messages"],
    refused: [],
    app: APP,
    system: SYSTEM,
    apps: [{ title_id: GAME, app_id: GAME, type: "base", version_code: 0 }],
    play: {
      first_week: "2026-W51",
      last_week: "2026-W52",
      partial: ["2026-W52"],
      titles: [{ title_id: GAME, weeks: { "2026-W51": 340, "2026-W52": 20 } }],
    },
    ...changes,
  };
  return Object.fromEntries(Object.entries(out).filter(([, v]) => v !== undefined));
}

export interface Sent {
  who?: string;
  console?: string;
  homebrew?: string;
  platform?: string | null;
}

/** A server with `lea` (two consoles, and one without the scope) and `noa`, its clock in the test's hands. */
export class Desk {
  readonly shelf: Shelf;
  readonly store: TelemetryStore;
  at = MONDAY;

  private constructor(shelf: Shelf, store: TelemetryStore) {
    this.shelf = shelf;
    this.store = store;
    this.records.now = () => new Date(this.at);
  }

  static async open(store: TelemetryStore, settings: Partial<TelemetrySettings> = {}): Promise<Desk> {
    const telemetrySettings = { uses: tm.USES, ...settings };
    const desk = new Desk(await Shelf.open({ telemetry: store, telemetrySettings }), store);
    await desk.shelf.pair("lea", "lea-2");
    await desk.shelf.pair("lea", "deck", ["library"]);
    return desk;
  }

  get records(): TelemetryRecords {
    return this.shelf.app.telemetry as TelemetryRecords;
  }
  id(device: string): string {
    return this.shelf.ids.get(device) as string;
  }

  call(who: string | undefined, method: string, path = "", body?: unknown): Promise<Answer> {
    return this.shelf.call(who, method, `/telemetry${path}`, body);
  }
  send(doc: Doc = document(), to: Sent = {}): Promise<Answer> {
    const { who = "lea", console: id = CONSOLE, homebrew = SHELF, platform = "switch" } = to;
    const headers: Record<string, string> = platform !== null ? { "Lantern-Platform": platform } : {};
    return this.shelf.call(who, "PUT", `/telemetry/${id}/${homebrew}`, doc, headers);
  }
  async sent(status: number, doc?: Doc, to?: Sent): Promise<Doc> {
    const r = await this.send(doc, to);
    assert.equal(r.status, status, JSON.stringify(r.json));
    assert.deepEqual(validate("telemetry-entry", r.json), []);
    return r.json;
  }
  async refused(status: number, code: string, doc?: Doc, to?: Sent): Promise<Answer> {
    const r = await this.send(doc, to);
    assert.deepEqual([r.status, r.code], [status, code], JSON.stringify([doc, to]));
    return r;
  }
  async items(who = "lea"): Promise<Doc[]> {
    const r = await this.call(who, "GET");
    assert.equal(r.status, 200);
    assert.deepEqual(validate("telemetry-entries", r.json), []);
    return r.items;
  }
  async entry(path = ONE): Promise<Doc> {
    const r = await this.call("lea", "GET", path);
    assert.equal(r.status, 200, JSON.stringify(r.json));
    assert.deepEqual(validate("telemetry-entry", r.json), []);
    return r.json;
  }
  async erase(path = "", who = "lea"): Promise<number> {
    return (await this.call(who, "DELETE", path)).status;
  }
  async hello(who?: string): Promise<{ features: Doc; limits: Doc; telemetry?: Doc }> {
    const { json } = await this.shelf.call(who, "GET", "/");
    return json as unknown as { features: Doc; limits: Doc; telemetry?: Doc };
  }
  /** All that the store holds, as text. */
  async everything(): Promise<string> {
    const out: unknown[] = [];
    for (const e of await this.store.entries())
      out.push([e, await this.store.document(e), await this.store.history(e)]);
    return JSON.stringify(out);
  }
}
