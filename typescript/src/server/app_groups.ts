/** One account's devices together (SPEC.md § 28): the routes `LanternApp` mounts for them. */

import { SCHEMA } from "../base.ts";
import { fromBase64 } from "../bytes.ts";
import { isName, keyIdOf, NAMES_LIMIT, SEALED_LIMIT, SEQ_LIMIT } from "../groups.ts";
import { HOMEBREW_ID } from "../vocabulary.ts";
import { utc } from "./accounts.ts";
import { GROUP_BODY } from "./app_common.ts";
import { AppQueue } from "./app_queue.ts";
import { type GroupStore, HOMEBREWS_LIMIT, type StoredGroupDocument } from "./groups.ts";
import {
  badRequest,
  emptyResponse,
  HttpProblem,
  jsonResponse,
  readDocument,
  type ServerRequest,
  type ServerResponse,
} from "./http.ts";
import type { Account } from "./library.ts";

const SEALED_TEXT = Math.ceil(SEALED_LIMIT / 3) * 4;

/** A document sent: what the server keeps of it. */
type Sent = Pick<StoredGroupDocument, "name" | "seq" | "sealed">;

function bad(): HttpProblem {
  return badRequest("documents is 0 to 16 of {name, seq, sealed}, each name once (SPEC.md § 28).");
}

function tooLarge(detail: string): HttpProblem {
  return new HttpProblem(413, "too_large", detail);
}

function homebrewOf(args: string[]): string {
  const id = args[0] ?? "";
  if (!HOMEBREW_ID.test(id)) throw badRequest("Not a homebrew's id (SPEC.md § 8.1).");
  return id;
}

/** One document sent. What is not sealed is refused, and never kept (L-28-9). */
function sentOf(value: unknown): Sent {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw bad();
  const { name, seq, sealed } = value as Record<string, unknown>;
  if (typeof name !== "string" || !isName(name) || typeof seq !== "number" || typeof sealed !== "string") throw bad();
  if (!Number.isInteger(seq) || seq < 1 || seq > SEQ_LIMIT) throw bad();
  const large = `A sealed document is ${SEALED_LIMIT} bytes at most (SPEC.md § 28).`;
  if (sealed.length > SEALED_TEXT) throw tooLarge(large);
  const raw = fromBase64(sealed);
  if (raw === undefined) throw bad();
  if (raw.length > SEALED_LIMIT) throw tooLarge(large);
  if (keyIdOf(raw) === undefined) throw badRequest("A group's document begins with LTNGRP01 (SPEC.md § 28).");
  return { name, seq, sealed };
}

const byName = (a: StoredGroupDocument, b: StoredGroupDocument): number => (a.name < b.name ? -1 : 1);

/**
 * The routes of one account's groups (SPEC.md § 28): the caller's account's and no other's, administrators included
 * (L-28-8). Nothing here is in the account's activity, and no event tells of it.
 */
export abstract class AppGroups extends AppQueue {
  async hGroupExchange(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const homebrew = homebrewOf(args);
    const body = readDocument(request, GROUP_BODY, { sealed: GROUP_BODY });
    const since = body["since"] ?? undefined;
    const documents = body["documents"];
    if (since !== undefined && typeof since !== "string") throw badRequest("since is a string (SPEC.md § 28).");
    if (!Array.isArray(documents) || documents.length > NAMES_LIMIT) throw bad();
    const sent = documents.map(sentOf);
    if (new Set(sent.map((d) => d.name)).size !== sent.length) throw bad();
    const user = account.name as string;
    const device = account.device as string;
    await this.sweepGroups(user); // a token revoked or expired elsewhere (L-28-12)
    const answer = await this.changingGroups(() => this.exchange(user, device, homebrew, since, sent));
    return jsonResponse(request, answer);
  }

  private async exchange(
    user: string,
    device: string,
    homebrew: string,
    since: string | undefined,
    sent: readonly Sent[],
  ): Promise<Record<string, unknown>> {
    const store = this.groupStore as GroupStore;
    const count = await store.change();
    const after = since !== undefined ? /^g_([0-9]{1,19})$/.exec(since)?.[1] : undefined;
    // A `since` this server no longer knows gives everything, and no error.
    const seenUpTo = after !== undefined && Number(after) <= count ? Number(after) : 0;
    let kept = await store.documents(user);
    const mine = new Map(kept.filter((d) => d.homebrew === homebrew && d.device === device).map((d) => [d.name, d]));
    if (sent.length > 0) {
      if (mine.size === 0 && !this.groupsNew)
        // L-28-5
        throw new HttpProblem(403, "forbidden", "This server takes no new device in a group (SPEC.md § 28).");
      const others = new Set(kept.filter((d) => d.device === device && d.homebrew !== homebrew).map((d) => d.homebrew));
      if (others.size >= HOMEBREWS_LIMIT)
        throw tooLarge(`A device takes part in ${HOMEBREWS_LIMIT} homebrews' groups at most.`);
      if (new Set([...mine.keys(), ...sent.map((d) => d.name)]).size > NAMES_LIMIT)
        throw tooLarge(`A device keeps ${NAMES_LIMIT} names for one homebrew at most.`);
    }
    // One sent again, or older, is ignored, not refused (L-28-7).
    const newer = sent
      .filter((d) => d.seq > (mine.get(d.name)?.seq ?? 0))
      .map((d) => ({ user, homebrew, device, ...d }));
    if (newer.length > 0) {
      await store.keep(newer);
      kept = await store.documents(user);
    }
    const group = kept.filter((d) => d.homebrew === homebrew);
    const own = group.filter((d) => d.device === device).sort(byName);
    const now = `${utc().slice(0, 17)}00Z`;
    if (own.length > 0 && (await store.seen(device)) !== now) await store.saw(device, now);
    const devices: Record<string, unknown>[] = [
      { device_id: device, current: true, documents: own.map(({ name, seq }) => ({ name, seq })) },
    ];
    for (const other of [...new Set(group.map((d) => d.device))].filter((d) => d !== device).sort()) {
      const seen = await store.seen(other);
      devices.push({
        device_id: other,
        current: false,
        ...(seen !== undefined ? { seen } : {}),
        documents: group
          .filter((d) => d.device === other && d.change > seenUpTo)
          .sort(byName)
          .map(({ name, seq, sealed }) => ({ name, seq, sealed })),
      });
    }
    return { schema: SCHEMA, since: `g_${await store.change()}`, devices };
  }

  async hGroupLeave(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const homebrew = homebrewOf(args);
    await this.changingGroups(async () =>
      this.groupStore?.erase(account.name as string, homebrew, account.device as string),
    );
    return emptyResponse(request);
  }

  async hGroupErase(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const homebrew = homebrewOf(args);
    await this.changingGroups(async () => this.groupStore?.erase(account.name as string, homebrew));
    return emptyResponse(request);
  }
}
