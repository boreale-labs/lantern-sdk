/**
 * What an account's devices did (SPEC.md § 5.8), on the server's side: what LanternApp remembers for the account to
 * read and erase.
 *
 * `ActivityStore` is what LanternApp needs; `MemoryActivityStore` keeps it in memory, `SqliteActivityStore`
 * (`lantern-protocol/node`) in a file. LanternApp does the protocol's work: it notes a pairing, a sign-out, a file
 * read, a backup and a request as they happen, keeps one download per device and per title or homebrew within a day
 * (L-5.8-11), erases what is older than `activityDays` (L-5.8-12), and forgets an account that is deleted.
 *
 * What is kept holds no address, key or token (L-5.8-4): a device's name and id, and the title.
 */

import type { ActivityItem } from "../generated/models.ts";
import { newId } from "./accounts.ts";

/** The items kept per account, the oldest erased beyond. */
export const ACTIVITY_LIMIT = 1000;
/** How many days a server may keep an item (SPEC.md § 5.8). */
export const ACTIVITY_DAYS_LIMIT = 90;
/** How many it keeps one by default. */
export const ACTIVITY_DAYS = 30;

export function newActivityId(): string {
  return newId("a_");
}

/** An item, as kept: `deviceId` and `seq` (its order, which the store gives) beside what clients read. */
export interface StoredActivity {
  id: string;
  user: string;
  kind: string;
  time: string;
  device: string;
  deviceId: string;
  platform?: string;
  titleId?: string;
  homebrew?: string;
  name?: string;
  seq: number;
}

/** An item to keep: the store gives its `seq`. */
export type NewActivity = Omit<StoredActivity, "seq">;

/** Whether both are a download of the same thing by the same device. */
export function sameDownload(a: NewActivity, b: NewActivity): boolean {
  return (
    a.kind === "download" &&
    (["user", "kind", "deviceId", "platform", "titleId", "homebrew"] as const).every((k) => a[k] === b[k])
  );
}

/** An item as its account reads it. */
export function activityDoc(item: StoredActivity): ActivityItem {
  const doc: ActivityItem = { id: item.id, kind: item.kind, time: item.time, device: item.device };
  if (item.platform !== undefined) doc.platform = item.platform;
  if (item.titleId !== undefined) doc.title_id = item.titleId;
  if (item.homebrew !== undefined) doc.homebrew = item.homebrew;
  if (item.name !== undefined) doc.name = item.name;
  return doc;
}

type Maybe<T> = T | Promise<T>;

/**
 * What LanternApp keeps of the accounts' activity. Every method may be async (a database). Times are RFC 3339, in
 * UTC, to the second: they compare as texts.
 */
export interface ActivityStore {
  /**
   * Keeps an item as its account's newest; false, and nothing kept, for a download already kept after `since`
   * (sameDownload()). Beyond ACTIVITY_LIMIT items, the account's oldest go.
   */
  add(item: NewActivity, since: string): Maybe<boolean>;
  /** An account's items of after `since`, the newest first. */
  activity(user: string, since: string): Maybe<readonly StoredActivity[]>;
  /** Erases every account's items of `until` or before. */
  purge(until: string): Maybe<void>;
  /** Erases an account's items (its own DELETE, or its account deleted). */
  forget(user: string): Maybe<void>;
}

/** The accounts' activity held in memory. */
export class MemoryActivityStore implements ActivityStore {
  readonly #items = new Map<string, StoredActivity[]>(); // by account, the oldest first
  #seq = 0;

  add(item: NewActivity, since: string): boolean {
    const mine = this.#items.get(item.user) ?? [];
    if (mine.some((i) => i.time > since && sameDownload(i, item))) return false;
    mine.push({ ...item, seq: ++this.#seq });
    this.#items.set(item.user, mine.slice(-ACTIVITY_LIMIT));
    return true;
  }

  activity(user: string, since: string): StoredActivity[] {
    return (this.#items.get(user) ?? []).filter((i) => i.time > since).reverse();
  }

  purge(until: string): void {
    for (const [user, items] of this.#items) {
      const kept = items.filter((i) => i.time > until);
      if (kept.length > 0) this.#items.set(user, kept);
      else this.#items.delete(user);
    }
  }

  forget(user: string): void {
    this.#items.delete(user);
  }
}
