/**
 * One account's devices together (SPEC.md § 28), on the server's side: what LanternApp keeps of them.
 *
 * `GroupStore` is what LanternApp needs; `MemoryGroupStore` keeps in memory, `SqliteGroupStore` of
 * `lantern-protocol/node` in a file. A store holds, for each account, homebrew, device and name, the last sealed
 * document taken, as sent, and reads none: it has no key. LanternApp does the protocol's work: who may take part, the
 * turns, the limits and what is erased.
 */

type Maybe<T> = T | Promise<T>;

/** The most homebrews whose groups one device takes part in (L-28-10). */
export const HOMEBREWS_LIMIT = 8;

/**
 * A sealed document as it was sent (`sealed`, its base64), and `change`, the store's count when it was kept: what an
 * answer's `since` is compared with.
 */
export interface StoredGroupDocument {
  user: string;
  homebrew: string;
  device: string;
  name: string;
  seq: number;
  sealed: string;
  change: number;
}

/** Where LanternApp keeps groups. Every method may be async; LanternApp calls them one at a time. */
export interface GroupStore {
  /** What an account's devices keep, every homebrew. */
  documents(user: string): Maybe<readonly StoredGroupDocument[]>;
  /** Keeps each in place of the one of its account, homebrew, device and name, with the next `change`, set here. */
  keep(documents: readonly Omit<StoredGroupDocument, "change">[]): Maybe<void>;
  /** The `change` of the last document kept, never one given before; 0 at first. */
  change(): Maybe<number>;
  /** Notes when a device last passed, to the minute. */
  saw(device: string, at: string): Maybe<void>;
  seen(device: string): Maybe<string | undefined>;
  /** The accounts whose devices keep something. */
  users(): Maybe<readonly string[]>;
  /** Erases an account's documents, of one homebrew or all, of one device or all. */
  erase(user: string, homebrew?: string, device?: string): Maybe<void>;
  /** Erases everything: its owner turned the family off (L-28-12). */
  clear(): Maybe<void>;
}

/** Groups held in memory: gone with the process, which L-28-40 has its devices send again. */
export class MemoryGroupStore implements GroupStore {
  readonly #documents = new Map<string, StoredGroupDocument>();
  #seen = new Map<string, string>();
  // From the clock: a `since` from before a restart stays behind what is kept after it.
  #change = Date.now();

  documents(user: string): StoredGroupDocument[] {
    return [...this.#documents.values()].filter((d) => d.user === user).map((d) => ({ ...d }));
  }

  keep(documents: readonly Omit<StoredGroupDocument, "change">[]): void {
    for (const d of documents) {
      this.#change += 1;
      this.#documents.set(JSON.stringify([d.user, d.homebrew, d.device, d.name]), { ...d, change: this.#change });
    }
  }

  change(): number {
    return this.#change;
  }

  saw(device: string, at: string): void {
    this.#seen.set(device, at);
  }

  seen(device: string): string | undefined {
    return this.#seen.get(device);
  }

  users(): string[] {
    return [...new Set([...this.#documents.values()].map((d) => d.user))];
  }

  erase(user: string, homebrew?: string, device?: string): void {
    for (const [key, d] of this.#documents)
      if (
        d.user === user &&
        (homebrew === undefined || d.homebrew === homebrew) &&
        (device === undefined || d.device === device)
      )
        this.#documents.delete(key);
    const still = new Set([...this.#documents.values()].map((d) => d.device));
    this.#seen = new Map([...this.#seen].filter(([id]) => still.has(id)));
  }

  clear(): void {
    this.#documents.clear();
    this.#seen.clear();
  }
}
