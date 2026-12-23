/**
 * A request under way while its account is deleted leaves nothing to the account made next under its name (L-5.7-7):
 * each write is held between the reading of its token and the store, which is when the account goes.
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { contentDigest } from "../../src/index.ts";
import { AccountError } from "../../src/server/index.ts";
import { ALL, type Answer, cid, GAME, NEW, Shelf } from "../shelf.ts";

const EVERY = [...ALL, "sync.read", "sync.write", "app_backups"];
const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

async function open(): Promise<Shelf> {
  const shelf = await Shelf.open();
  await shelf.accounts.updateUser("lea", { scopes: EVERY });
  await shelf.pair("lea", "lea-console", EVERY);
  return shelf;
}

/** Holds the next reading of the account `name`, once it is read, until let go. */
function hold(shelf: Shelf, name: string): { reached: Promise<void>; letGo: () => void } {
  const { accounts } = shelf;
  const real = accounts.user.bind(accounts);
  let isReached = (): void => {};
  const reached = new Promise<void>((resolve) => {
    isReached = resolve;
  });
  let letGo = (): void => {};
  const going = new Promise<void>((resolve) => {
    letGo = resolve;
  });
  let armed = true;
  accounts.user = async (asked) => {
    const found = await real(asked);
    if (armed && asked === name) {
      armed = false;
      isReached();
      await going;
    }
    return found;
  };
  return { reached, letGo };
}

const erase = async (shelf: Shelf, name: string): Promise<number> =>
  (await shelf.call("ada", "DELETE", `/admin/users/${name}?confirm=${name}`)).status;

/** What `write` gave, held while `lea` was deleted; `lea` is there anew when it returns. */
async function deleteDuring<T>(shelf: Shelf, write: () => Promise<T>): Promise<T> {
  const { reached, letGo } = hold(shelf, "lea");
  const written = write();
  await reached;
  const erased = erase(shelf, "lea");
  await Promise.race([erased, sleep(100)]); // it waits for the write; one that does not wait is over by now
  letGo();
  const answer = await written;
  assert.equal(await erased, 204);
  await shelf.accounts.createUser("lea", EVERY);
  await shelf.pair("lea", "lea-console", EVERY);
  return answer;
}

const send = (shelf: Shelf, path: string, type: string, data: Uint8Array, more: Record<string, string> = {}) =>
  shelf.call("lea", "POST", path, data, {
    "Content-Type": type,
    "Content-Digest": contentDigest(data),
    "Lantern-Platform": "switch",
    ...more,
  });

const sealed = new Uint8Array(200);
sealed.set(utf8("LTNAPP01"));
const zip = new Uint8Array(100);
zip.set([0x50, 0x4b, 3, 4]);

const WRITES: Record<string, [path: string, list: string, ready: (shelf: Shelf) => Promise<() => Promise<Answer>>]> = {
  save: ["/saves", "saves", async (s) => () => send(s, `/saves/${GAME}`, "application/zip", zip)],
  "app backup": [
    "/app-backups",
    "items",
    async (s) => () =>
      send(s, "/app-backups/org.example.frostline", "application/octet-stream", sealed, {
        "Lantern-Save-Encryption": "lantern-app-e2e-1; key_id=0000000000000000",
      }),
  ],
  request: [
    "/requests",
    "requests",
    async (s) => () => s.call("lea", "POST", "/requests", { schema: 1, platform: "switch", title_id: NEW }),
  ],
  message: ["/messages", "items", async (s) => () => s.write()],
  sync: [
    "/sync/wishes",
    "items",
    async (s) => {
      const { generation } = (await s.call("lea", "GET", "/sync")).json;
      const updated = new Date().toISOString().replace(/\.\d+Z$/, "Z");
      const items = [{ key: `switch/${GAME}`, value: { platform: "switch", title_id: GAME }, updated }];
      return () => s.call("lea", "PATCH", "/sync/wishes", { schema: 1, generation, items });
    },
  ],
};

for (const [what, [path, list, ready]] of Object.entries(WRITES))
  test(`${what}: a write under way leaves nothing to the next account (L-5.7-7)`, async () => {
    const kept = async (shelf: Shelf, from: string, name: string): Promise<number> =>
      ((await shelf.call("lea", "GET", from)).json[name] as unknown[]).length;
    let shelf = await open();
    const seen = await (await ready(shelf))();
    assert.ok(seen.status === 200 || seen.status === 201, JSON.stringify(seen.json));
    assert.equal(await kept(shelf, path, list), 1); // it is seen where the test looks
    shelf = await open();
    const { status } = await deleteDuring(shelf, await ready(shelf));
    assert.equal(status, seen.status); // it had begun: it ends as it would have
    assert.equal(await kept(shelf, path, list), 0);
    assert.equal(await kept(shelf, "/account/activity", "items"), 0);
  });

test("a message of the server's own pages goes with the account (L-5.7-7)", async () => {
  const shelf = await open();
  await deleteDuring(shelf, () => shelf.app.writeMessage("Hello", { user: "lea", clientId: cid() }));
  assert.deepEqual((await shelf.call("lea", "GET", "/messages")).items, []);
});

test("nothing is noted nor told for an account that is gone (L-5.7-7)", async () => {
  const shelf = await open();
  assert.equal(await erase(shelf, "lea"), 204);
  const { hub } = shelf.app;
  assert.ok(hub !== undefined);
  const { seq } = hub;
  await shelf.app.emit("request", { id: "r_1" }, { user: "lea" });
  await shelf.app.noteActivity({ user: "lea", deviceId: "d", device: "console", kind: "download" });
  assert.equal(hub.seq, seq);
  assert.deepEqual(await shelf.app.activityOf("lea"), []);
});

test("a deletion holds no one back", async () => {
  const shelf = await open();
  const { reached, letGo } = hold(shelf, "lea");
  const written = send(shelf, `/saves/${GAME}`, "application/zip", zip);
  await reached;
  let over = false;
  const erased = erase(shelf, "lea").then((status) => {
    over = true;
    return status;
  });
  while ((await shelf.accounts.user("lea")) !== undefined) await sleep(1);
  assert.equal((await shelf.call("noa", "GET", "/saves")).status, 200);
  assert.equal((await shelf.call("lea", "GET", "/saves")).status, 401); // gone at once, though it is still being erased
  assert.equal(over, false);
  letGo();
  assert.equal((await written).status, 201);
  assert.equal(await erased, 204);
});

test("two accounts are deleted at once", async () => {
  const shelf = await open();
  const { reached, letGo } = hold(shelf, "ada");
  const first = erase(shelf, "lea");
  await reached;
  assert.equal(await erase(shelf, "noa"), 204); // it does not wait for the other
  letGo();
  assert.equal(await first, 204);
});

test("the server's own pages delete an account and all it has (L-5.7-6, L-5.7-7)", async () => {
  const shelf = await open();
  for (const [what, [, , ready]] of Object.entries(WRITES)) {
    const { status, json } = await (await ready(shelf))();
    assert.ok(status === 200 || status === 201, `${what}: ${JSON.stringify(json)}`);
  }
  await shelf.write("noa");
  await shelf.app.deleteAccount("lea");
  assert.equal((await shelf.call("lea", "GET", "/account")).status, 401);
  await shelf.accounts.createUser("lea", EVERY);
  await shelf.pair("lea", "lea-console", EVERY);
  for (const [what, [path, list]] of Object.entries(WRITES))
    assert.deepEqual((await shelf.call("lea", "GET", path)).json[list], [], what);
  assert.deepEqual((await shelf.call("lea", "GET", "/account/activity")).items, []);
  assert.equal((await shelf.call("noa", "GET", "/messages")).items.length, 1); // the others keep theirs
});

test("deleteAccount() waits for the writes under way (L-5.7-7)", async () => {
  const shelf = await open();
  const { reached, letGo } = hold(shelf, "lea");
  const written = shelf.write();
  await reached;
  const erased = shelf.app.deleteAccount("lea");
  await Promise.race([erased, sleep(100)]);
  letGo();
  assert.equal((await written).status, 201);
  await erased;
  await shelf.accounts.createUser("lea", EVERY);
  await shelf.pair("lea", "lea-console", EVERY);
  assert.deepEqual((await shelf.call("lea", "GET", "/messages")).items, []);
});

test("a token approved and not yet collected goes with its account, for whoever takes its name", async () => {
  const shelf = await open();
  const { desk } = shelf.app;
  assert.ok(desk !== undefined);
  const [hers, his] = [desk.start("tablet", ["library"], undefined), desk.start("phone", ["library"], undefined)];
  await desk.approve(hers, "lea");
  await desk.approve(his, "noa");
  await shelf.app.deleteAccount("lea");
  assert.equal(desk.peek(hers.poll), undefined);
  assert.equal(typeof desk.poll(his.poll)?.["token"], "string");
});

test("an account that is not there, and one the store does not delete", async () => {
  const shelf = await open();
  const refused = (status: number, code: string) => (e: unknown) =>
    e instanceof AccountError && e.status === status && e.code === code;
  await assert.rejects(shelf.app.deleteAccount("nobody"), refused(404, "not_found"));
  Object.defineProperty(shelf.accounts, "deleteUser", { value: undefined });
  await assert.rejects(shelf.app.deleteAccount("lea"), refused(409, "conflict"));
  assert.equal((await shelf.call("ada", "DELETE", "/admin/users/lea?confirm=lea")).status, 409);
  assert.equal((await shelf.call("lea", "GET", "/account")).status, 200); // it is still there
});
