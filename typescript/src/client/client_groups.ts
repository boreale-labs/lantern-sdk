/** One account's devices together (SPEC.md § 28): `groups` seals what is sent and reads what comes. */

import { LanternError, SCHEMA } from "../base.ts";
import { toBase64 } from "../bytes.ts";
import type { GroupExchange } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { isName, keyIdOf, NAMES_LIMIT, SEALED_LIMIT, type SealedDocument } from "../groups.ts";
import { HOMEBREW_ID } from "../vocabulary.ts";
import { segment } from "./client_common.ts";
import { ClientSync } from "./client_sync.ts";

/** The exchange of a group (SPEC.md § 28). */
export abstract class ClientGroups extends ClientSync {
  private groupPath(homebrew: string): string {
    if (!HOMEBREW_ID.test(homebrew)) throw new RangeError("a group is named by its homebrew's id");
    return `/groups/${segment(homebrew)}`;
  }

  private async needsGroups(): Promise<void> {
    if (!(await this.offers("groups")))
      throw new LanternError("the server does not offer this account its devices' groups"); // L-28-2
  }

  /** Whether the server takes a device that keeps nothing in a group yet (L-28-5). */
  async groupsOpen(): Promise<boolean> {
    return (await this.offers("groups")) && this.hello?.limits?.groups_new !== false;
  }

  /**
   * Sends what changed of this device's documents and takes the others' (scope groups). Not before its user turned it
   * on for this server (L-28-3), and `since` is what an earlier answer gave. An error says whether the service is
   * withdrawn or the server out of reach: `groups.readAnswer()`.
   */
  async groupExchange(
    homebrew: string,
    documents: readonly SealedDocument[] = [],
    options: { since?: string } = {},
  ): Promise<GroupExchange> {
    const path = this.groupPath(homebrew);
    await this.needsGroups();
    if (documents.length > NAMES_LIMIT || new Set(documents.map((d) => d.name)).size !== documents.length)
      throw new RangeError(`an exchange sends at most ${NAMES_LIMIT} documents, each name once`);
    // Nothing in clear leaves (L-28-9).
    const sent = documents.map(({ name, seq, sealed }) => {
      if (!isName(name) || !Number.isSafeInteger(seq) || seq < 1 || sealed.length > SEALED_LIMIT)
        throw new RangeError("not a document of a group");
      if (keyIdOf(sealed) === undefined) throw new RangeError(`${name}: not sealed (GroupKey.seal)`);
      return { name, seq, sealed: toBase64(sealed) };
    });
    const body: Record<string, unknown> = { schema: SCHEMA, documents: sent };
    if (options.since !== undefined) body["since"] = options.since;
    return this.send({ method: "POST", path, what: "group exchange", body, read: models.readGroupExchange });
  }

  /** Erases what this device keeps in the group, as when its user turns the service off (L-28-38). */
  async groupLeave(homebrew: string): Promise<void> {
    await this.groupDelete(`${this.groupPath(homebrew)}/devices/current`);
  }

  /** Erases what every device of the account keeps in the group. */
  async groupErase(homebrew: string): Promise<void> {
    await this.groupDelete(this.groupPath(homebrew));
  }

  private async groupDelete(path: string): Promise<void> {
    await this.needsGroups();
    await this.ensureBase();
    await this.delete(this.v1(path), "group");
  }
}
