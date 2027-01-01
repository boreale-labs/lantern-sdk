# lantern-protocol (TypeScript)

The TypeScript library of the [Lantern protocol](https://github.com/boreale-labs/lantern),
the open REST/JSON protocol between console homebrews and the library
servers people run at home for their own games
([lantern.boreale.dev](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme)):
a client for the browser and Node, a toolkit to add Lantern to a Node
server, and the checks both sides share. It follows the specification's
**draft 0.11**, as the [Python library](../python/README.md) does, whose
scope and names it mirrors.

**Status: early, complete for draft 0.11, client and server toolkit.** The client speaks every
route of the protocol: pairing with a device key, requests signed by it
(RFC 9421), the writes, LAN discovery (Node), events (a stream over fetch
and long polls), grants, peers and mirrors, those a grant names included, sync, telemetry once its user
agreed to it, a place in the line for a server's files, downloads that go on while the server is away, end-to-end encrypted
saves, the apps' own backups, static libraries and differential updates (a newer version put
together from the bytes of an older one, § 22). The server toolkit pairs devices, checks signed
requests, and serves the read routes, sections, save backups (encrypted ones
kept as sent), the apps' own backups, cheat writes, requests, invitations, rating caps, the
administration API (deleting accounts included), each account's devices and
what they did, messages between accounts and administrators, the telemetry their users agreed to, a line for its files, permits for when it is away, events, grants and sync,
chunk indexes and the answers a browser's page needs (CORS), with a peer server and a static library generator beside it; it reaches
every level of draft 0.11, **Lantern Core +titles +homebrew +saves +cheats
+requests +account +messages +admin +events +peers +sync +encrypted_saves
+app_backups +telemetry +deltas +offline +groups**, every level of the
specification's conformance suite, whose checks of the line for files (§ 25) it passes too, through `node:http` and through web
Requests, and its static libraries reach **Lantern Static**. See
[What is not there yet](#what-is-not-there-yet). The versions
are on [the releases page](https://github.com/boreale-labs/lantern-sdk/releases), and not on npm yet (`"private": true` until then).

## TLS floor, HSTS and immutable caching (draft 0.11)

- The Node client never offers a protocol older than TLS 1.2 (`minVersion: "TLSv1.2"` on every agent it builds,
  pinning included); a browser sets this floor itself. `listen(app, { tls })` serves TLS with the same floor.
- `Strict-Transport-Security: max-age=31536000` is sent when the app is told it is served over HTTPS
  (`hsts: true` or `scheme: "https"`), and by `listen()`/`nodeHandler()` on a TLS socket; never over plain HTTP.
- Images of the server's own origin (§ 7.1): `library.addMedia(FileRef, "png")` returns the name
  `<sha256>.png` of `<base>/v1/media/<name>`, which a title's `icon`, `banner` or `screenshots` gives as its
  `url` (with `sha256`); a library of the server's own gives `media(name)`. Served for a year, immutable, to
  whoever may see a title that shows it.
- Chunk indexes (`/v1/chunks/sha256/{hex}`) carry `Cache-Control: public, max-age=31536000, immutable`
  (`private` for an authenticated caller). A static library's host should do the same for `files/sha256/*`
  and `chunks/sha256/*`.
- A configured `uid` must be a lower-case UUID v4 or v7, else the constructor throws.

## Families

The families of the specification (SPEC.md § 4.2) this library reads as a client, and serves:
✓ yes, ◐ in part, – not yet. CI checks the table
([`tools/check_matrix.py`](../tools/check_matrix.py)).

<!-- families:start -->
| Family            | Client | Server |
| ----------------- | ------ | ------ |
| `library`         | ✓      | ✓      |
| `titles`          | ✓      | ✓      |
| `changes`         | ✓      | ✓      |
| `sections`        | ✓      | ✓      |
| `homebrew`        | ✓      | ✓      |
| `saves`           | ✓      | ✓      |
| `cheats`          | ✓      | ✓      |
| `requests`        | ✓      | ✓      |
| `pairing`         | ✓      | ✓      |
| `signatures`      | ✓      | ✓      |
| `admin`           | ✓      | ✓      |
| `events`          | ✓      | ✓      |
| `peers`           | ✓      | ✓      |
| `sync`            | ✓      | ✓      |
| `encrypted_saves` | ✓      | ✓      |
| `deltas`          | ✓      | ✓      |
| `account`         | ✓      | ✓      |
| `messages`        | ✓      | ✓      |
| `app_backups`     | ✓      | ✓      |
| `telemetry`       | ✓      | ✓      |
| `pickups`         | –      | –      |
| `queue`           | ✓      | ✓      |
| `companions`      | –      | –      |
| `offline`         | ✓      | ✓      |
| `groups`          | ✓      | ✓      |
<!-- families:end -->

A server may have no library of games (SPEC.md § 6), and keep saves or serve homebrew: leave `library` out of your library's `families`. `library`, `changes` and `sections` are then at 0, and the files of its homebrew are still served.

## Installing

Node 22.20 or later (its OpenSSL 3.5 offers the hybrid post-quantum
TLS exchange X25519MLKEM768), or a browser of 2025 (Chrome 137, Firefox 129,
Safari 17: Ed25519 in WebCrypto). **No runtime dependency.** ESM only, typed.

It is not on npm yet: take `lantern-protocol-<version>.tgz` from
[the releases page](https://github.com/boreale-labs/lantern-sdk/releases).

```sh
npm install ./lantern-protocol-<version>.tgz
```

Three entries:

| Import                    | Where                                                      | What                                                                                                                                                                                                                           |
| ------------------------- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `lantern-protocol`        | browser and Node                                           | the client over `fetch()`, the documents and their checks, signatures, pinning, profiles, homebrew rules                                                                                                                       |
| `lantern-protocol/node`   | Node                                                       | `NodeLanternClient` (the server's key pinned), files (downloads through a `.part`, uploads, stores), LAN discovery of servers and peers, static libraries in a folder and their generator, encrypted saves decrypted to a file |
| `lantern-protocol/server` | Node (and any runtime of web Requests, for `fetchHandler`) | `LanternApp` and its pieces, `PeerServer`                                                                                                                                                                                      |

And one command, `lantern-static` (the package's `bin`), which writes a
server's library as a static library (below).

## A client

```ts
import { homebrew as hb } from "lantern-protocol";
import { NodeLanternClient } from "lantern-protocol/node";

const client = new NodeLanternClient("https://shelf.example.org/", {
  platform: "switch",
  userAgent: "MyShelf/1.0",
  token: TOKEN,
});
const hello = await client.handshake(); // the server, the account, the families offered
for await (const app of client.iterApps({ type: "base" })) console.log(app.name, app.version_code);

// What the device is missing (SPEC.md § 6.3)
for await (const app of client.iterMissing([["0100ABCD00010000", 0]], ["update", "dlc"])) {
  await client.downloadAppTo(app, `downloads/${app.app_id}.${app.format}`);
}

const titles = await client.titles(["0100ABCD00010000", "0100EFEF00020000"]); // by 100 per request
const entry = await client.homebrewEntry("org.example.frostline");
if ((await hb.verifySignature(entry)) === false) throw new Error("a signature that does not verify");
const plan = hb.installPlan(entry); // paths free to write, and those that need consent
const pkg = hb.pickPackage(entry, "aarch64");
```

In a browser, the same calls on `LanternClient` (from `lantern-protocol`),
over `fetch()`; a download goes into a `DownloadSink` (`MemorySink`, or one
of the app's own over OPFS or IndexedDB).

- `platform` is sent as `Lantern-Platform` on every call; `platform:` on a
  call sends `?platform=` instead.
- `token` sets `Authorization: Bearer`, sent to the server's origin only,
  never to another host a document points at; so is the signature.
- Plain HTTP is refused unless the server is on a loopback address
  (SPEC.md § 2).
- A download is hashed as it arrives (SHA-256 in TypeScript in a browser,
  `node:crypto` in Node), its `Repr-Digest` checked against the document's,
  resumed with a `Range` from what the sink holds, and committed (the `.part`
  renamed) only when its size and SHA-256 are right. One that is not throws
  `IntegrityError`, and the sink is emptied.
- A server's error throws the `ProblemError` of its status (below); a
  document of a newer `schema` throws `NewerSchema`: treat it as absent.

### Pairing, and signed requests

```ts
import { FileServerStore, NodeLanternClient } from "lantern-protocol/node";

const store = new FileServerStore("servers.json"); // its owner's alone; or `await KeyringServerStore.open()`, below
const client = new NodeLanternClient("https://192.0.2.10:8443/", { verify: false, platform: "switch" });
const pairing = await client.pair("Lea's console", ["library", "saves"]);
show(pairing.code, pairing.verify, pairing.fingerprint); // and pairing.verifyComplete as a QR code
const record = await client.waitForPairing(pairing, { store }); // the token, its key, the pinned SPKI

// Later, from what was kept:
const again = await NodeLanternClient.paired(record);
(await again.handshake()).account.bound; // true: signed with the device key
```

- `verify: false` is for a LAN server whose certificate no CA vouches for:
  the client reads its key's fingerprint (`pairing.fingerprint`) for the
  user to compare, pins it as soon as the pairing starts, and from then on
  talks only over that key (`pin:`). Another key throws `PinMismatch`
  before a byte of the request is sent: an alarm, not an error to retry.
- The device key is a WebCrypto `CryptoKey`. In a browser it is made
  **non-extractable**: the app keeps the `CryptoKey` itself in IndexedDB
  (`DeviceKey.fromCryptoKey()`), never its bytes, and the record it keeps has
  no `key`. In Node, `NodeLanternClient` makes it extractable so that a file
  store keeps its seed (`record.key`); keep that store where the system
  protects secrets.
- The clock: the client takes the offset of the server's `Date` from the
  handshake when it is off by half the server's `auth.skew` or more, and
  signs again once, with the server's `Date`, after `signature_expired`;
  once, with a new nonce, after `signature_replayed`. Any other refusal
  (`SignatureRequired`, `SignatureInvalid`, with the server's
  `Accept-Signature` in `e.acceptSignature`) means pairing again.
- An invitation's link (§ 5.5) pairs at once, and pins the key it names:
  `NodeLanternClient.fromInvitation(link, "Ines's console", ["library"])`.
- The rating cap the token carries (§ 5.6): `client.ratingCap`.

#### What a server asks for, and where a pairing stands

A server's owner may **propose** a choice of telemetry, or **require** it (§ 5.10): its handshake says so to every
caller in `asks`, before any token. The `asks` namespace holds what a client does with it, and does no input or output:

```ts
import { asks, NotAgreed } from "lantern-protocol";

const READS = ["system", "play"]; // the sections this app can read on its console
let plan = asks.pairingPlanOf(await client.handshake(), READS);
if (plan.why === "older") {
  say("This app is older than what this server asks: update it."); // a required choice this version does not know
} else if (plan.screen !== undefined) {
  const accepted = await show(plan.screen); // the choices accepted; [] when its user refused
  plan = asks.pairingPlanOf(await client.handshake(), READS, accepted);
}
if (plan.pair) {
  const pairing = await client.pair("Lea's console", ["library", "account"], { agreed: plan.agreed });
  const record = await client.waitForPairing(pairing, { store, onProgress: draw }); // draw(progress): state, seconds left
}
```

- `plan.screen` names the lines: `required`, marked and locked, under words that say that to refuse one is not to use
  this server and that refusing sends nothing; `unread`, the required sections that this app does not read, which are
  not asked and are no refusal; `proposed`, which may start at "Yes" and say that the server proposes them;
  `optional`, which start at "No" as before; `historyDays` (`null`: without a limit) and `rankingsAccounts`, to say
  on the lines of `history` and `rankings`. Nothing is agreed to before the act that closes the screen.
- Where the server requires nothing, `plan.screen` is `undefined` and the app asks once paired, as before
  ([Telemetry](#telemetry)); what the server only proposes is then read with `asks.readAsks(hello.asks).proposed`.
- `pair(…, { agreed })` sends `agreed` only to a server that requires something. It throws `NotAgreed`, and sends
  nothing, when a required use is not in it (`why` is `refused`) or when the server requires a choice that this
  version does not know (`older`): no code is asked for.
- `AgreementRequired` (403 `agreement_required`) is a server's own refusal, at the pairing or later on any route when
  the device no longer shares what is required; `e.asks` is what it asks for. The app then calls nothing of that
  server but the handshake, the account's routes and telemetry, says which choice is required and where to agree
  again, and does not ask by itself. Before a required choice is stopped, say that the server requires it and that
  the app will no longer use that server.
- `pairing.progress` is what to show under the code: `state` (`waiting`; `seen` once someone gave the code on the
  server's page; then `paired`, `refused`, `expired`, or `ended` when the server did not say which) and `left`, the
  seconds left to the code, counted by a clock that does not jump from the last time the server said. An older
  server says neither: the state stays `waiting`, and the count starts from the code's own `expires`. At the end,
  stop, say which end it was and offer a new code: ask for none without that press.

#### Services

A server may propose or require a **service** (§ 5.12), `app_backups` or `saves`, in `asks.services`; it may also
propose `groups`, never require it. Before it asks
for a code, a client asks its user about the required ones that its app offers, and sends what they accepted in
`agreedServices`, beside `agreed`:

```ts
const services = asks.servicesPlanOf(await client.handshake(), ["app_backups", "saves"], accepted);
if (services.why !== undefined) {
  say("Pair without this server, or update the app."); // "refused" or "older": no code is asked for
} else if (services.pair) {
  await client.pair("Lea's console", scopes, { agreed: plan.agreed, agreedServices: services.agreedServices });
}
```

`pair()` throws `NotAgreed`, and sends nothing, where a required service whose scope it asks is not in
`agreedServices`. A requirement is for pairing alone: nothing holds a paired device. Send nothing for `saves` or
`app_backups` before an act of the user for this server, proposed or required. No new save is sent to a server closed
to them (`await client.savesOpen()`, `limits.saves_new`).

### Writing

```ts
await client.save("0100ABCD00010000", zip, { kind: "account", profile: "Lea" }); // one request, Content-Digest
await client.uploadSaveFile("0100ABCD00010000", "big.zip"); // resumable: chunks, HEAD, { resume }
await client.downloadSaveTo(save, "back.zip"); // checked against its sha256
await client.createCheat("switch", "0100ABCD00010000", text, { buildId: "4A1B…", source: "Lea" });
const request = await client.requestTitle("0100FFFF00090000");
await client.withdrawRequest(request.id);
```

`uploadSave(titleId, source)` takes any `UploadSource` (`bytesSource()`,
`blobSource()` for a `File` in a browser). With the scope `admin`, the
administration API (§ 5.7): `iterAdminUsers()`, `createUser()`,
`updateUser()`, `iterAdminDevices()`, `revokeDevice()`,
`iterAdminPairings()` (show each code next to the server's fingerprint),
`approvePairing(id, { ratingCap })`, `refusePairing()`,
`createInvitation()`, `revokeInvitation()`, and `deleteUser(name, confirm)`,
whose `confirm` is the name as the user typed it again (§ 5.7: at once and
whole, its devices, invitations, backups, requests and sync data with it).

### The account, its devices and its messages

Any active device reads its own account (§ 5.8); the devices of the account and what they did ask for the scope
`account`, messages with the administrators (§ 5.9) for the scope `messages`.

```ts
import { newClientId } from "lantern-protocol";

const app = { name: "Paper Shelf", version: "2.1.0" };
const pairing = await client.pair("Lea's console", ["library", "account", "messages"], { app });
// …
const me = await client.account(); // its name, its state, this device, and the counts its scopes let it read
await client.updateCurrentDevice({ device: "Living room", app });
for await (const device of client.iterAccountDevices()) show(device); // `current` is true on this one
for await (const item of client.iterAccountActivity()) show(item); // downloads, backups…; client.eraseActivity()
if (!(await client.signOut()))
  // the token and the key are forgotten here whatever the answer (L-5.8-8)
  warn("This device may still have access: remove it from the server's page"); // L-5.8-9
await store.forget(record.uid); // the store keeps the device key, and only it, for the next pairing with this server
await client.pair("Living room", ["library"], { store }); // the same key: a suspension is not lifted by pairing again

const clientId = newClientId(); // kept with the draft: after a cut, the same one again gives one message (L-5.9-8)
await client.sendMessage("Is it coming?", {
  clientId,
  subject: { kind: "title", platform: "switch", title_id: "0100ABCD00010000" },
});
const page = await client.messages(); // the newest first, with `unread`; client.iterMessages() for all of them
await client.markMessagesRead(page.items[0].id); // it and every older one, on every device
await client.removeMessage(messageId); // from the account's view alone
```

A message's size is counted in bytes of UTF-8 (`hello.limits.message_size`), not in characters. Show `body` and
`author` as plain text, open no address found in them unless the user asks, and do nothing because of what they
say (L-5.9-21 to L-5.9-23). With the scope `admin`, `iterAdminMessages({ user })` reads the conversations and
`sendAdminMessage(body, { clientId, user: "lea" })` (or `everyone: true`) answers; the event `message` says when to
read again, and never holds the text. After `signOut()`, forget the server's record in your `ServerStore` too:
`forget()` erases the token and keeps the device key (`keptKey()`), which `pair(…, { store })` and
`fromInvitation(…, { store })` send again to the same server: same `uid`, then the same origin or the same pinned
key. A `ServerStore` of your own may add `keptKey()`; without it the key goes with the record.

A message of the server may hold more than its text (§ 5.9): a level, a display, blocks, an image, buttons. Say what
your app can do, and `shown` says what to draw; a part it does not know is never an error, and the text is always
enough to read the message:

```ts
import { linkHost, shown } from "lantern-protocol";

const able = { actions: ["open_title", "link", "answer"], screens: [], most: "poster", opening: true };
for (const message of page.items) {
  const s = shown(message, able); // level, badge, display ("list" … "poster"), text ("rich" or "body"), actions, stop
  const picture = message.image && (await client.messageImage(message.image)); // checked; undefined: show it without
  // a link: ask first, with linkHost(url), and open nothing by yourself (L-5.9-44)
}
await client.answerMessage(message.id, "yes"); // one of the choices of its action "answer"; the last one counts

await client.shareViews(true); // only when the user says so: the administrators then see when a message was seen
await client.saySeen([message.id]); // sends nothing, and gives false, while the account did not agree (L-5.9-56)
```

`playing: true` while a game runs keeps a message out of its way. An administrator's app writes the same parts. What the
server does not announce in `hello.limits` rejects with a `LanternError` before anything is sent, since an older server
would drop it in silence (L-5.9-27):

```ts
import { newClientId, plainRich, type RichBlock } from "lantern-protocol";

const blocks: RichBlock[] = [{ kind: "heading", runs: [{ text: "Moon Garden is here" }] }];
const image = await client.keepMessageImage(await readFile("poster.jpg")); // PNG or JPEG; its SHA-256
const sent = await client.sendAdminMessage(plainRich(blocks) ?? "", {
  clientId: newClientId(),
  everyone: true,
  level: "important",
  display: "poster",
  expires: "2027-01-10T00:00:00Z",
  rich: blocks, // the text is their plain text (L-5.9-34)
  image,
  actions: [
    {
      kind: "answer",
      choices: [
        { id: "yes", label: "Thanks" },
        { id: "no", label: "Not mine" },
      ],
    },
  ],
});
for await (const who of client.iterAdminMessageRecipients(sent.id)) show(who); // `answer`, `seen` for who agreed
```

What a server says of itself is `hello.about` (§ 4.2: `provider`, `text`, `website`, `account_url`), and
`client.serverIcon()` gives its icon's bytes once checked, or `undefined`: then show something of your own. It
proves nothing of who the server is.

### Telemetry

What a console says of itself (its system, its installed apps, its homebrew, its play time), to a server that asks for
it and once its user agreed, each section and each use on its own (§ 5.10). `telemetry` holds the rules, and does no
input or output; the client sends nothing outside of them.

```ts
import { Agreement, Gone, newConsoleId, telemetry } from "lantern-protocol";

const APP = "org.example.shelf"; // the app's own homebrew id
const id = kept.console ?? newConsoleId(); // drawn at random, never from the hardware: keep it
let agreed = kept.agreement ? Agreement.fromJSON(JSON.parse(kept.agreement)) : undefined;
let plan = await client.planTelemetry(agreed);
if (plan.ask) {
  // Name the server, each section, each use, how long a history is kept, from how many accounts a game is ranked;
  // nothing is ticked beforehand.
  agreed = plan.answered(await myScreen(plan.ask)); // { sections, uses } they accepted; {}: refused, for good
  kept.agreement = JSON.stringify(agreed);
  plan = await client.planTelemetry(agreed);
}

const week = telemetry.weekOf(new Date(2026, 11, 14));
const document = telemetry.document(
  plan,
  { name: "Paper Shelf", version: "2.7.0" },
  {
    system: { model: "switch-oled", version: "23.0.1" }, // leaves only if its user agreed to it
    play: { first_week: week, last_week: week, titles: [{ title_id: "0100ABCD00010000", weeks: { [week]: 95 } }] },
  },
);
if (document && agreed) {
  // once a day at most
  try {
    agreed = agreed.taking(await client.sendTelemetry(id, APP, document, agreed));
  } catch (e) {
    if (!(e instanceof Gone)) throw e;
    agreed = agreed.ended(); // stopped from elsewhere: their choice here too, and nothing asks again
  }
  kept.agreement = JSON.stringify(agreed);
}

await client.stopTelemetry(id, APP, "play"); // one section or use; without it, all of the app's; without any, everything
agreed = agreed?.without("play");
```

- `planTelemetry()` asks for what is new only: a refused section is not asked again, and a longer history than the one
  agreed to is asked once, as are rankings from fewer accounts. A server that does not announce telemetry gets nothing:
  `ask` and `send` are `undefined`.
- With the use `rankings`, the screen gives `plan.ask.rankingsAccounts`, and says so when it is 1: a game that one
  person plays may then show in a list. The rankings themselves are sections (§ 6.5): `rankingOf(section)` says which
  one a shelf is, to title it in the user's language, and nothing for a kind it does not know.
- `document()` leaves out what was not agreed to, says what was refused, gives `undefined` when nothing may be sent, and
  throws `DocumentError` for what a server would not take. A section not given is not known, which is not the same as an
  empty one.
- All of it asks for the scope `account`, sending included: ask for it when pairing. `iterTelemetry()` and
  `telemetryEntry(id, APP)` give back what the server keeps, and `minutesPlayed()` tells the minutes of a week from a
  week that is not known.
- What only the app can do is the app's: the screen (L-5.10-6 to L-5.10-8), forgetting the agreement at sign-out, and
  keeping telemetry out of its own backups.

The section `transfers` says how fast the console downloads from this server and what slows it, without a game, a
network or a day. The app measures its downloads; `transfers` picks the cause of each and makes the section:

```ts
import { telemetry, transfers } from "lantern-protocol";

const done: transfers.Download = {
  bytes: 4_200_000_000, // what this server and its mirrors gave, never a peer (`source` in onPace says which)
  seconds: 512, // without the pauses, the console's sleep and the waits the server asked for
  spent: { limited: 430, storage: 60 }, // by transfers.CAUSES; waiting for bytes is `network` when no pace was said
  week: transfers.weekOf(new Date()),
  link: "wifi",
  bars: 2,
  storage: "card",
};
transfers.slowedBy(done); // "limited": 70 % of the time or more
if (transfers.counts(done)) kept.downloads.push(done); // 200 MB and 60 s at least; four weeks of them, on the device
telemetry.document(plan, app, { transfers: transfers.section(kept.downloads, new Date()) });
```

### Events

```ts
const stream = await client.events({ since: kept.lastId }); // Last-Event-ID, when the app kept one
for await (const e of stream) {
  if (e.event === "request") notify(e.data); // ready, library, request, message, pairing, save…
  kept.lastId = stream.lastId;
}
const later = await client.poll(kept.lastId, 60); // long polling: the changes, and the events after it
```

- A browser's `EventSource` cannot send `Authorization` nor a signature
  (§ 5.4): the stream is read over the client's transport (`fetch()`'s
  streaming body in a browser), by a bounded Server-Sent Events reader: a
  line beyond 5 KiB, or an event's data beyond § 13's 4 KiB, throws
  `DocumentError` as soon as the bound is passed, without holding the rest.
- The stream is opened again as it ends or fails: after the server's `retry`
  at least, with `Last-Event-ID`, backing off with full jitter while
  connecting fails (Annex B.2: five failures in a row end it), and when
  nothing came for twice `limits.heartbeat` (the transport's timeout).
  `shutdown` waits its `retry`; `stream.close()` ends it.
- An event of a type or a schema this library does not read is left out
  (§ 18.1); `Gone` means the id is too old: read the library again, then
  open a stream without `since`.

### A maintenance of the server

A server may say that it is in maintenance (§ 4.4): it still answers, and closes some families for a while.

```ts
import { InMaintenance, type Maintenance } from "lantern-protocol";

await client.handshake(); // an error only while the server cannot read its accounts
const now = client.maintenance; // undefined, or { active, start, end, text, open, retry }
if (now !== undefined) screen.banner(now.text, now.active, now.end); // plain text; `end` is a hope, not a promise

try {
  for await (const app of client.iterApps()) show(app);
} catch (e) {
  if (!(e instanceof InMaintenance)) throw e; // neither ServerError nor Unauthorized: keep the catalogue, the token, the files
  screen.pause(e.maintenance, e.retryAfter);
}
```

- What is closed is not asked for: after a first refusal the calls of those families throw `InMaintenance` at once, and
  those of the families in `now.open` go on.
- Once `retry` seconds have passed, the next call reads the handshake first, once for all that waits. An app that shows
  the maintenance does it by itself: `client.handshakeDue` says in how many seconds (0: now, `undefined`: nothing asks
  for it). The event `maintenance`, on the stream or in a long poll, sets it at random over the time the server gives,
  so that a thousand consoles do not come back together. A stream that a maintenance closes waits for its end.
- A user who presses "try again" is never held back: call `client.handshake()`.
- A file keeps what arrived of it. `onMaintenance` has downloads wait for the end and go on where they stopped, however
  long it takes (`patience` does not count here); without it they throw `InMaintenance`, and the next call resumes:

```ts
const client = new NodeLanternClient(url, {
  onMaintenance: (now: Maintenance) => {
    screen.pause(now); // each time the maintenance is still there; `onPace` hears the seconds left
    return !cancelled;
  },
});
```

A mirror's `503` is never the server's maintenance, and mirrors go on with the grants already given.

### One account's devices together

A household's consoles can tell each other what they know, such as the day's play time, through the server
(§ 28, feature and scope `groups`). The server keeps the latest **sealed** document of each device and reads none:
the key is made from the save key of § 9.4, which the user carries between consoles by its recovery phrase. Ask for
the scope `groups` when pairing, and send nothing before the user turned the service on for that server.

```ts
import { groups } from "lantern-protocol";

const key = await groups.GroupKey.fromSaveKey(saveKey, "org.example.frostline"); // a background process gets this alone
let answer = await client.groupExchange(key.homebrew, [], { since }); // the first device listed is this one
const deviceId = answer.devices[0].device_id;
const seq = groups.nextSeq(last, Math.floor(Date.now() / 1000));
const sent = key.seal(deviceId, "presence", seq, groups.presence("5a0c3e11", 60));
answer = await client.groupExchange(key.homebrew, [sent], { since });
for (const device of answer.devices.slice(1)) {
  for (const entry of device.documents) {
    const plain = key.openText(device.device_id, entry.name, entry.seq, entry.sealed ?? ""); // drop what does not open
    const said = groups.readPlaintext(entry.name, plain); // undefined: newer or of another form, as absent
  }
}
```

`groups` holds the rules every app shares: `nextSeq()`, `takes()`, `isAway()`, `toResend()`, `judgeMember()`,
`dayCount()` and `readAnswer()`, which tells a service withdrawn from a server out of reach. The library keeps
nothing between runs: what `takes()` and `judgeMember()` are given is the app's to keep. `client.groupLeave()`
erases what this device keeps there, `client.groupErase()` what every device of the account keeps, and
`client.groupsOpen()` says whether the server takes a device that keeps nothing there yet.

### Waiting one's turn

A server whose bytes are too few for all may serve some while the others wait in a line (§ 25). A file that waits has
not failed: it begins by itself when its turn comes. An app that shows it gives `onQueue`:

```ts
import type { QueuePlace } from "lantern-protocol";

const client = new NodeLanternClient(url, {
  onQueue: (place: QueuePlace) => {
    screen.waiting(place.position, place.wait, place.priority); // "4th in line, about 6 minutes"
    return !cancelled;
  },
});
await client.downloadAppTo(app, "game.nsp"); // waits however long: `patience` does not count here
```

- `position` and `wait`, in seconds, are hints: either may be absent, and both may grow. `client.place` holds the last
  one, `undefined` when nothing waits.
- The server is asked again after `place.retry` seconds, or at once when the event `turn` comes to the client's stream
  or long poll; once for all the downloads of this client. Only files wait: the catalogue goes on.
- `false` gives the place back and throws `Queued`, neither a `ServerError` nor an `Unavailable`; what arrived of the
  file is kept.
- **Without `onQueue`** the server is not told that this client can wait: it sends the bytes, slowly while others wait.
  Nor is it by `fetchFile()`, for the small files that are read whole.

`client.queuePlace()` says where this device stands before it downloads, on a server that offers `queue`: `free`, `full`
(a file asked now would wait, about `wait` seconds), `waiting` or `turn`; it takes no place. `client.leaveQueue()` gives
back the place of this device. `client.useQueuePass()` has it go before the others for one of the account's
`place.passes`: only when the user presses the button, for this wait. `Conflict` says that there is no place, or no pass
left.

### Mirrors, grants and peers

```ts
const grant = await client.grant(app.sha256); // verified by the handshake's peers.key, or IntegrityError
const peers = await discoverPeers([directedBroadcast("192.168.1.20", 24)], { server: hello.uid }); // Node
await client.downloadAppTo(app, "frostline.nsp", { peers, mirrors: true, onSource: (s) => console.log(s) });
```

- A file comes from the mirrors the grant names (below), then peers holding it (with a grant, two at most), then the
  app's mirrors, then the server: whatever a source serves is checked by
  the file's size and SHA-256 before anything is kept, a source that gives
  more bytes than the size is stopped, and one that fails is passed by
  (§ 19.1). Mirrors and peers get no token, no signature, no cookie; they
  are reached over a transport of their own (`elsewhere`), never the
  server's pinned one.
- A mirror is read over HTTPS, or plain HTTP at an address of a private
  network (or loopback, for testing); a grant goes over plain HTTP to a
  private network only (§ 19.2, § 19.4).
- A grant is checked before it goes to any peer: the file's, this server's
  `uid`, not expired by the client's clock (corrected by the server's
  `Date`), signed by `peers.key`, Ed25519's strict checks first
  (`peers.verifyGrant()`).
- A peer's connection is judged before a grant or anything but the TLS
  handshake goes over it (§ 19.6). A peer that speaks HTTPS announces `spki`
  (its certificate's fingerprint) in its reply and its DNS-SD record
  (`PeerServer` does, from `tls.cert`; `peer.shortSpki` is the form to show
  where its user turns sharing on). The client keeps a pin per peer `uid` in
  `peerPins` (`MemoryPeerPins` by default; implement `PeerPins` to keep them
  per console profile, list and forget them) and `peers.peerState()` puts the
  peer in one state: known, first sight (pinned, no question), unpinnable,
  changed, downgraded or unprotected. The last four ask `askPeer`, which
  shows `question.warning` and the fingerprints and answers `"trust-once"`,
  `"pin"` or `"refuse"`. Without `askPeer` (a transfer in the background)
  the client refuses: the file comes from the next source, and the peer
  saw nothing (`PeerRefused`). The node transport reads the certificate
  of each connection (`decide`) before the request is written; a transport
  that cannot (`fetch`, a browser) trusts no peer's HTTPS. Plain HTTP peers
  are Unprotected: ask, or pin `plain`.
- Two consoles can join each other by a radio link of their own, with no
  router (§ 19.8). Its addresses (`169.254.0.0/16`) are among a device's
  networks over HTTPS alone, and only while the app says that its user opened
  or joined one: `new NodeLanternClient(url, { peerLinks: true })` (or
  `client.peerLinks = true` for the time of the transfer) lets the client ask
  the link's peers, and `new PeerServer({ …, links: true })` lets a peer
  answer them; both are off by default (L-19.8-3). A peer that answers plain
  HTTP there is refused without a question (`PeerRefused`), whatever
  `peerLinks` says, and a `plain` pin is neither used nor kept for it
  (L-19.8-2); a `PeerServer` without `tls` neither listens on such an address
  nor answers one (L-19.8-1). `peers.peerAddress()` says where an address
  stands (`"loopback"`, `"private"`, `"link"`, `"elsewhere"`),
  `peers.peerOverLink()` what a client does of a peer there (test vectors:
  `vectors/peer-links.json`). Opening the link itself, on its user's
  request, is the app's.
- A peer's `uid` is the one it says itself: its reply's, or the `uid=` of its
  DNS-SD record (`PeerServer.advertiseDnssd()` gives it), never the instance
  name, `name` or the address (§ 19.5, L-19.5-4 to 6). A record whose `uid`
  is not a UUID, or that a reply from the same address contradicts, leaves
  `peer.uid` undefined (`peers.peerIdentity()`, which also takes the `uid` of
  a reply you asked an older peer for: `peerFromTxt(…, replyUid)`). A peer
  with no `uid` has no pin: the client looks none up and keeps none, it is
  Unpinnable (HTTPS) or Unprotected (plain HTTP) whatever it announces, and
  `askPeer` is offered `"trust-once"` and `"refuse"` only (`question.choices`;
  a `"pin"` answer is a refusal) (L-19.6-10).

```ts
const client = new NodeLanternClient(url, {
  askPeer: async (q) => (await dialog(q.warning, q.presented)) ?? "refuse", // "trust-once" | "pin" | "refuse"
});
```

### Mirrors that ask for a grant

A server may name, in the answer to a file's grant, mirrors that serve it to whoever holds the grant (§ 19.7). Once the
handshake is read, every download of an app or a package asks for a grant and tries those first; the server is always the
last source, so its own answer is the only error:

```ts
const mirrorMemory = new MirrorMemory(); // what is learnt of the mirrors, for an hour: share one between the clients of a server
const client = new NodeLanternClient(url, {
  mirrorMemory,
  onSourceFailure: (f) => log(f.kind, f.url, f.lied, f.error),
});
await client.handshake();
await client.downloadAppTo(app, "frostline.nsz", { onSource: (from) => console.log(from) }); // "source", "peer", "mirror" or "server"
```

- The file is read as ranges of 64 MiB, and each chunk checked by the server's index (`app.chunks`) before it is
  written: a mirror that fails costs one chunk, and the next one goes on from there. After a cut, the next call checks
  what the sink holds (the `.part`) and reads the rest. A file without an index is checked at its end, and read again
  without the mirrors that gave it when it is wrong.
- A mirror that lies is left at once, and for an hour for other files; one that refuses, redirects, stops, says nothing
  for 10 seconds or slows down is left for this file. After a `403`, another grant is asked for, once.
- From 100 MB, the first three are measured with bytes the file needs anyway, and another than the first is kept only
  when it is twice as fast.
- A mirror gets the grant and nothing else. When the server gives its `spki`, that key is what its certificate must have
  (the node transport checks it before it sends a byte; `fetch()` cannot, and leaves that mirror out); otherwise the CA
  store decides, and nobody is asked.
- `{ named: false }` leaves them out. `downloadWithSeeds()` and `downloadPackage()` read from the same places.
- One that answers `429`, or `503` with `Retry-After`, asks to come back later, which is no failure (Annex B.2): it is
  passed by until then and asked again, the server serving meanwhile, and `onSourceFailure` hears nothing of it.
- Each one left is told to `onSourceFailure`; without it, a mirror that lied goes to `console.warn`, the others to
  `console.debug`. A sink of your own may have `truncate(size)`, to keep what was right of a cut download.

An installer that takes a file as it comes (§ 22.5) uses `readChecked()`: whole chunks, each checked before it is given.
What it installs becomes final only once the loop ended without an error:

```ts
try {
  for await (const chunk of client.readChecked(app)) await install.write(chunk);
  await install.commit();
} catch (e) {
  await install.undo(); // IntegrityError: the whole file is not the document's
  throw e; // chunks.UnusableIndex, before any chunk: no index, use downloadApp()
}
```

### While the server is away

A server may sign in advance what a device may read (`features.offline`, § 27): with this _permit_, mirrors, and
consoles nearby when its owner allows it, go on giving games while it is unreachable. Only a token bound to a device
key has one.

```ts
import { KeptPermit, offline } from "lantern-protocol";

// At each refresh of the catalogue; it asks the server once a day at most, and gives back what is kept otherwise.
let kept = await KeptPermit.fromJSON(store.permit); // undefined when it is absent, altered, or of a later schema
try {
  kept = await client.permit(kept); // undefined: this server gives none any more, so erase it
} catch (e) {
  if (offline.erases(e)) kept = undefined; // the token was revoked, or the account frozen (L-27.6-2)
}
store.save(catalogue, JSON.stringify(kept)); // both in one write, where the token is kept

// A file of the catalogue kept, whether the server answers or not.
await client.downloadWithoutServer(app, sink, kept, { peers: foundPeers });
```

- the server is asked first, always. The permit serves when it cannot be reached, says nothing for 10 seconds, or
  answers `5xx` other than a waiting line; an answer such as `404` or `401` is thrown as usual. While a holder gives,
  the server is tried again each minute, and goes on with the file from where it stands;
- the permit's mirrors come first, then two consoles at most, of a private network, over HTTPS. One that drips, or asks
  to wait for longer than `patience`, is left; a slow one alone is cut now and then to try the server. A mirror is known
  by its `spki`, or by the CA store; a console by the card its server signed for its certificate, so it asks the user
  nothing and changes no pin (L-27.5-7). Until then it is sent no permit;
- each request is signed by the device key for the certificate the holder shows, so what a holder receives opens
  nothing elsewhere. It holds no name, token or server address;
- sizes, hashes and chunk indexes are the server's own, from the catalogue kept: a holder that lies is left, and the
  next one goes on from the last chunk checked. A clock that drifted is put right by the holder's `Date`, once, for
  these requests alone (L-27.6-5);
- without anyone to give the file, the server's own error is thrown. `readWithoutServer()` is the same for an
  installer, as `readChecked()`;
- in a browser, which shows no certificate, only the mirrors that a CA vouches for are asked, and no console.

A console that shares gives its server's _card_ (`client.shareCard(peerUid, spki)`, `dropCard()` once it stops), and
asks each minute what was withdrawn: `PeerServer` does it with a `holder`, [below](#adding-lantern-to-a-node-server).

### Sync

```ts
// The app asks its user first ("Keep your wishes on Living room shelf?"), then:
client.setSyncConsent({ ...sync.syncOff(hello.uid, "Lea"), consent: ["wishes"] });
await client.syncPull("wishes"); // since the revision last read; the whole collection the first time
await client.syncPush("wishes", [
  sync.item("switch/0100ABCD00010000", { platform: "switch", title_id: "0100ABCD00010000" }, Date.now()),
]);
keep(client.syncState); // the app keeps it, per console profile and per server
```

- Nothing of `<base>/v1/sync` is read or written before the app set a
  consent, nor a collection the user did not agree to by name:
  `ConsentRequired` (§ 20.1). `installed` needs its own consent.
- A generation other than the one kept (the user deleted their data) drops
  the state's revisions, turns sync off and throws `GenerationChanged`
  (§ 20.3); so does a write answered `409`.
- `syncPush(…, { whole: true })` sends `If-Match` (a write made from the
  whole collection): `PreconditionFailed` (412) when it changed since.
  `sync.merge()` is § 20.4's rule as a server applies it (the vectors pass);
  `syncErase()` deletes what the server keeps.
- A sync state is a document of its own `schema`: `sync.readSyncState()`
  reads one by the `schema` rule.

### Saves between consoles

A server with `limits.save_lineage` keeps what each backup was made from, so that a client can tell which one is the
newer, and when two consoles each went their own way (§ 9.6). `limits.saves_total_size` is what an account's backups
take in all; beyond it, `TooLarge` (413): say that the server is full, and that backups can be erased.

```ts
// Sending: the digest of what the save holds (hash each file as you read it), who it is, and what it was made from.
const content_sha256 = e2e.contentSha256(files); // [{ path: "slots/1.sav", size, sha256 }, …], in any order
const data = await e2e.encryptBytes(key, zip);
const parents = base === undefined ? [] : [base]; // base: last sent from, or written into, this console's save
const sealed = await e2e.sealBlock(key, "switch", titleId, {
  sha256: sha256Hex(data), // of the bytes as sent
  parents,
  person, // e2e.newPersonId(), once for each person, the same on their every console
  name: "Lea",
  content_sha256,
});
await client.save(titleId, data, { encryption: await key.encryption(), kind: "account", parents, sealed });

// Reading: one person's backups of one kind and slot, newest first.
const listed = (await client.saves({ titleId })).saves;
const blocks = await Promise.all(listed.map((s) => e2e.readBlock(key, s))); // undefined: nothing to show of it
const mine = listed.filter((s, i) => s.kind === "account" && blocks[i]?.person === person);
const found = e2e.conclude(mine, base); // { kind: "same" | "newer", saveId } or { kind: "ask", heads }
```

- By resumable upload, the library has the encrypted bytes' `sha256`: give
  `uploadEncryptedSave(titleId, backup, { parents, block: { person, name, content_sha256 } })` and it seals the block.
- `parents` absent and `parents: []` differ: an empty list starts a line of its own; absent, the backup says nothing
  of its line. Both travel with `save()` (`Lantern-Save-Parents`, `Lantern-Save-Sealed`) and `uploadSave()`.
- `readBlock()` never throws for a block it cannot use: one that does not open, of another title, of a higher schema,
  or whose `sha256` or `parents` are not the entry's.
- Nothing is written into a console unless its user asks (L-9.6-8). On `ask`, show each choice, the console's own
  save among them; the backup sent after it names them in `parents`, `heads.slice(0, 8)` (L-9.6-10).

A block can also name the copy itself (`copy` and `copy_parents`, 32 lower-case hex digits each, drawn at random when a copy is made), so that it stays the same from one console or server to another. After writing a copy into a console, name it in the next one's `copy_parents`. Sealing keeps the 8 newest and drops the oldest, then the field, rather than pass 1,024 bytes.

### End-to-end encrypted saves

```ts
const key = SaveKey.generate(); // once, on the user's first device; keep it where the system keeps keys
show(key.phrase()); // 14 groups of 4 symbols, only when the user asks; key.qr() for a QR code
const backup = await EncryptedBackup.create(key, bytesSource(zip)); // or await fileSource("save.zip") in Node
try {
  await client.uploadEncryptedSave("0100ABCD00010000", backup); // resumable: chunks encrypted again as read
} finally {
  backup.wipe();
}
const archive = await e2e.decryptBytes(SaveKey.fromPhrase(typed), await client.fetchSave(save));
```

- Scheme `lantern-save-e2e-1` (§ 9.4), byte for byte against
  `vectors/encrypted-saves.json`: the key id and the wrapping key by
  HKDF-SHA-256 (WebCrypto's), the file key wrapped and the archive sealed in
  chunks of 64 KiB by XChaCha20-Poly1305. WebCrypto has no ChaCha20: the
  library carries ChaCha20, HChaCha20 and Poly1305 in TypeScript (RFC 8439,
  draft-irtf-cfrg-xchacha-03), tested against those texts' vectors and
  against `node:crypto`.
- The archive an `UploadSource` gives (`bytesSource`, `fileSource`) is read
  more than once, for the digest, the sending and each resumption, and it must
  be the same, byte for byte, each time: a chunk's nonce is its index alone, so
  a changed archive would put two plaintexts under one key and one nonce
  (L-9.4-10). Read a snapshot, or a file nothing writes. `EncryptedBackup`
  keeps each chunk's 16-byte tag from its first sealing and throws a
  `LanternError` when a chunk seals to another (L-9.4-11): stop the upload and
  start another backup, with a new file key.
- `e2e.encrypt()` and `e2e.decrypt()` stream; a backup that does not open,
  is cut, extended or reordered throws `DecryptionError`, and the last
  chunk is known only at the end: restore only once the iteration ended
  (`decryptBytes()` in memory, `decryptSaveFile()` through a `.part` in
  Node). A new file key and wrap nonce for every backup; `EncryptedBackup`
  gives a resumed upload the same bytes again, without keeping them.
- A phrase or a QR text whose check does not match throws
  `KeyPhraseError` (case, spaces and dashes ignored).
- **Wiping.** The keys this library makes (the wrapping key, file keys,
  ChaCha20's subkeys and states, each plaintext chunk once sealed) live in
  typed arrays it zeroes once done; `SaveKey.wipe()` zeroes the save key.
  JavaScript promises no more: the engine may have copied a buffer while it
  moved it, WebCrypto keeps its own copy of the key HKDF imports until it
  is collected, a string (a phrase, a QR text) cannot be wiped, and nothing
  keeps memory from the swap.

### An app's own backups

What an app holds of its user and is no game's save (a play history, settings, lists), kept on a server that cannot
read it (§ 9.5): the same save key and phrase as the saves', under a wrapping key of each homebrew's own.

```ts
const APP = "org.example.frostline"; // the app's own homebrew id
if (await client.appBackupsOpen()) {
  // offered to this account, and not closed to new ones
  const sealed = await e2e.encryptBytes(key, content, { homebrew: APP });
  await client.sendAppBackup(APP, sealed); // after a cut, the same `sealed` again: one backup is kept
}

for await (const backup of client.iterAppBackups({ homebrew: APP })) {
  // the newest first
  if (backup.encryption.key_id !== (await key.keyId())) continue; // ask for the phrase of that key
  restore(await client.openAppBackup(APP, backup, key)); // DecryptionError: nothing given
  break;
}
await client.deleteAppBackup(old);
await client.deleteAppBackups(APP); // all of them, from every device
```

- `sendAppBackup()` takes bytes already encrypted, never the content nor the key: it refuses, before anything leaves,
  what does not begin as a backup of this scheme, is above `limits.app_backup_size`, or goes to a server that does not
  offer the family (L-9.5-2) or is closed to new ones (L-9.5-23). It tells the server the scheme and the key's id, and
  nothing else (L-9.5-3).
- A closed server still gives and erases what it has: `client.offers("app_backups")` is `true` there, and
  `appBackupsOpen()` `false`.
- `openAppBackup()` compares the key's id before it downloads anything (L-9.5-15). A backup of another homebrew, or a
  save's, does not open.
- **What a backup holds** is said only once the user agreed, for this server: `await client.appBackupParts()` is how it
  asks (`"optional"`, `"proposed"`, `"required"`, or `undefined`: offer nothing). Where it asks, say that the server
  will read the kinds of data and the app's version, name them (L-9.5-27), and ask again once it asks more than when the
  user answered (L-9.5-29). Then `sendAppBackup(APP, sealed, { parts: ["activity", "settings"], appVersion: "1.5.0" })`:
  ids of kinds of data, never a name, a count or a size. At `"required"` nothing leaves without them.
- **One part at a time.** `const reader = await client.appBackupReader(APP, backup, key)` opens the header and the last
  chunk; `await reader.read(offset, length)` then fetches only the chunks that hold those bytes, `reader.size` being all
  of them; `reader.wipe()` once done. Where the parts are is the app's format: restore one only once its digest, read
  from inside the backup, matches (L-9.5-25).
- What only the app can do is the app's: ask before the first backup, naming the server (L-9.5-12), and before a
  restored one replaces what the device holds (L-9.5-18); show the phrase of a key it made before the first backup
  (L-9.5-16); ask for the phrase before it makes a new key when backups are already there (L-9.5-15); put no token and
  no key in the content (L-9.5-13).
- The scope is `app_backups`; `saves` does not give it, so a device paired before asks for it by pairing again.

### Static libraries

```ts
const lib = await StaticLibrary.open("https://lea.example.org/library/"); // or new FileStaticSource(folder) in Node
for await (const app of lib.apps("switch")) console.log(app.name);
const missing = await lib.missing("switch", [["0100ABCD00010000", 0]]); // § 6.3's rules, client-side
await lib.downloadApp(missing[0], sink); // checked by its size and SHA-256
```

Given an address that may be a server or a static library, `findLibrary()`
looks in § 21.3's order (L-21.3-3): the origin's `/.well-known/lantern` first,
where a handshake without `static` is a server, then `<address>/lantern.json`.
It gives `{ kind: "server", root, handshake }`, `{ kind: "static", root, library }`
or undefined; an error or a document it cannot read is passed over.

- Documents are read as JSON whatever their `Content-Type`, by the
  `schema` rule; pages are chained as § 21.1 says; a path not below the
  root (a scheme, a leading `/`, `..`, `\`, a query) is refused, and a
  folder is never read outside itself (no link out).
- Over HTTP, § 2 holds: HTTPS, plain HTTP on loopback only.

### Packages a device cannot use, and variants

An app says its package `format`, the device features it `requires`
(tokens such as `fs-compression`, `sigpatch`, `ncz-sparse`, `ncz-lz4`) and the
updates it `includes` (SPEC.md § 6.1). One game may be listed in several
variants: the same `app_id` and `version_code` in other formats or with other
`requires`. The client keeps to the rules, with no network involved:

```ts
const formats = ["nsp", "nsz", "xci", "xcz"]; // what this client installs
const satisfies = ["fs-compression"]; // what it knows and the device provides
const { decision, reasons } = installDecision(app, formats, satisfies, installedApps);
// "install", or "unavailable" with why: an unknown format or token (L-6.1-3, L-6.1-4),
// or an update an installed app already includes (L-6.1-5, see included())
const pick = preferVariant(variantsOfOneGame); // Annex B.15: fewest requires, smallest, smaller id
await client.apps({ format: "nsz" }); // L-6.2-7
await client.missing(installed, ["update"], { formats, satisfies }); // L-6.3-3
```

An app may say the oldest system it asks of the device, `min_system`
(`{ version, exact }`, § 6.1): a warning that comes before the download, never a
`requires` token. Give the device's system version, in the profile's numbering,
and the client says so before it reads a byte, and refuses only a version the
package states itself (`exact: true`), never a floor the server worked out:

```ts
await client.downloadAppTo(app, "frostline.nsp", {
  system: "17.0.2",
  onSystem: (check) => confirm(check.says), // "system 18.1.0 or later; this device has 17.0.2"; false stops (SystemTooOld)
});
checkMinSystem(app, "17.0.2"); // { decision: "ok" | "warn" | "refusable", says } (L-6.1-8, L-6.1-9), with no network
systemVersionFromPacked(1209008128); // "18.1.0": a Switch RequiredSystemVersion, for a server that reads a package's cnmt
```

Without `system` (or with one that is not dotted) nothing is checked, as without
the field. With `system` and no `onSystem`, an exact version is refused
(`SystemTooOld`) and a floor goes on. `downloadWithSeeds()` asks before it reads
the chunk index.

A `nup` is a package a launcher runs from the SD card (Annex A.1): the client places it and never installs it, and
its app always says `requires` `sd-launcher`, a token the user gives in the client's settings. `nupFiles()` says where
to write it and in which parts; write each file as `<path>.part`, check the SHA-256 of the whole, then rename it (L-A.1-3):

```ts
for (const { path, size } of nupFiles(app.name, app.app_id, app.version_code, app.size, true)) {
  // /Games/<name> [<app_id>][v<version_code>].nup, then .nup.001, .nup.002 on FAT32 (L-A.1-2, L-A.1-4)
}
```

With a sixth argument `true` the parts are `….nup/00`, `01` in a folder (that folder then takes `.part`), for a
launcher that reads no `.001`. A client that cannot install may also place an `nsp`, `nsz`, `xci` or `xcz` of the
first Switch with no `requires` in a launcher's folder, chosen or accepted by its user (L-A.1-7 to L-A.1-11):

```ts
if (launcherPlaceable(app, false)) {
  const files = launcherFiles({
    folder,
    title: baseGameTitle,
    appId: app.app_id,
    versionCode: app.version_code,
    format: app.format,
    size: app.size,
    fat32: true,
    asFolder: false,
  });
}
```

The toolkit's server lists every variant, filters `GET /v1/apps?format=` (an
unknown format gives an empty list), reads `formats` and `satisfies` in a
missing request (400 unless an array of at most 16 words), counts what an
installed app `includes` as installed (L-6.3-4), and keeps both filters in
its cursors. `MemoryLibrary` drops duplicate `requires` and refuses more than 8
tokens or 16 `includes`; a static export keeps both fields, and
`StaticLibrary.missing()` takes the same filters. `requiresOfName()` gives what
a Switch `.nsp` named with `[LZ4]` takes (`fs-compression`, `sigpatch`, Annex A.1)
for a library that scans files.

### Which console a package is for

An app, and a homebrew's package, may say the consoles they are made for (`consoles`, § 6.1: `switch1`, `switch2`).
Absent, it is not known, never the first one; a name the client does not know is another console. What the file
itself states holds over the field.

```ts
import { consoleCheck, pickForConsole, programConsole } from "lantern-protocol";

const pack = pickForConsole(entry, "switch2"); // of `package` and `console_packages`, the one for this console
if (consoleCheck(pack, "switch2") === "other") {
  // "listed", or "unsaid": nothing to say; else say so before the download, then refuse or let the user choose
}
const stated = programConsole(head); // the first bytes of the .nro received: a console, or undefined
consoleCheck(pack, "switch2", stated); // again, after it
```

`preferVariant(variants, "switch2")` puts first the variants of an app made for this console. On the server,
`makePackage()` gives the console the file states, and `addAppFile({ consoles })` an app's.

### What slows a download

A server or a mirror may say with a file's bytes that it holds them back, is busy or reads them from a slower place
(`Lantern-Pace`, § 6.7), and a server may ask to come back later (`429`, or `503` with `Retry-After`). Both go to
`onPace`:

```ts
const client = new NodeLanternClient(url, {
  onPace: ({ source, pace, wait }) => {
    if (cancelled) throw new Cancelled(); // stops the download with this error
    if (wait > 0)
      screen.later(wait); // once a second during a wait
    else screen.pace = pace; // { word: "limited", on: "account", endsIn: 3600 }, "busy", "cold", or undefined
  },
});
```

- It is a hint for people: show it only once your app saw that the download waits for the network.
- With `onPace`, a download waits for its server, the time it says or longer, and goes on from there. When the server
  asks for more than `patience` seconds (600) without having given a byte, its error is thrown, with its `retryAfter`,
  for your app to say when to try again.
- Without `onPace`, nobody could stop that wait: the error is thrown at once.

### Differential updates

A newer version of a package holds much of the version a device has
(SPEC.md § 22). The `chunks` module cuts a file into chunks by
`lantern-cdc-1` (a gear hash over 64 bits kept as two halves of 32, so it
runs in a browser, and quickly: 64 MiB in under a second), reads and checks a
chunk index, and puts a file together from seeds (bytes the caller holds) and
ranges:

```ts
const sink = new MemorySink();
await client.downloadWithSeeds(newer, sink, [olderBytes], {
  onDelta: (r) => console.log(`read ${r.read} of ${r.size} bytes`),
});
```

The index (`client.chunkIndex(app)`) is checked before it is used (its bytes
are the size and SHA-256 `chunks` gives, a schema and a chunker this library
reads, the file's own `sha256` and `size`, chunks of the right sizes); each
chunk is checked by its SHA-256 wherever it comes from, then the whole file,
before the sink commits; the ranges come from peers, mirrors and the server
in the order of `downloadFile()`, a source that does not honour a range or
gives more or less than it was asked is passed by; and on any failure, or
when no chunk is found in the seeds, the file is read whole, as without the
family. What the sink still holds of a download cut before counts as one more
seed: with a `FileSink`, the `<dest>.part` of verified pieces (moved to
`<dest>.seed` while the call runs, the larger of the two kept when a resume was
cut in turn, and deleted when the call ends) lets a retry take those chunks
from the file instead of reading them again, even with no seeds of the caller's;
each is still checked by its SHA-256, so a stale or foreign part is harmless
(dropped when none of its chunks is the file's). `onDelta`'s report says how many
bytes came from it (`resumed`, part of `reused`). `StaticLibrary.downloadWithSeeds()` does the same over a static
library whose source gives ranges (`HttpStaticSource`, `FileStaticSource`).
The pieces are public in `chunks`: `cut`, `chunkSizeFor`, `chunkIndex`,
`chunksRef`, `readChunkIndex`, `deltaPlan`, `rangesOf`, `assemble`,
`assembleInto`; `fixedChunkIndex` makes an index by `lantern-fixed-1` from any
async iterable, and `checkedChunks` checks a stream by an index, with no network.

### In a browser

A client in a browser (Annex A.7) names the platform in the query, as the
header would need a preflight before every read: `new LanternClient(url, {
platform: "switch", platformInQuery: true })`. The server must answer CORS
(below); `web` is no platform a server lists. A resumable upload that
resumes asks the upload's `Lantern-Chunk-Size` with `HEAD`
(`client.uploadOffset()` gives it as its third value).

### On the LAN

```ts
import { directedBroadcast, discover } from "lantern-protocol/node";

for (const found of await discover([directedBroadcast("192.168.1.20", 24)])) console.log(found.name, found.url);
```

A reply is a hint, never a proof: the client then reads the handshake over
TLS and pairs. A browser has no UDP, so none of this is there.

DNS-SD (§ 4.1, § 19.5) is `browseDnssd()` and `browseDnssdPeers()`, from
`lantern-protocol/node`, with no dependency: the client asks once, from a port
of its own, and responders answer straight back (RFC 6762 § 6.7, "legacy
unicast"), so it joins no multicast group and keeps nothing between two
browses. An instance whose answer came without its port or its TXT is asked
for them once. It asks over IPv4 and IPv6 (`ipVersion: "all"`, `"v4"` or
`"v6"`; a host with no IPv6 stack goes on with IPv4 alone on `"all"`, and fails
on `"v6"`), and a server or a peer comes once for each address it advertises; an
IPv6 link-local address comes with its zone (`fe80::1%eth0`, which `url` writes
`[fe80::1%25eth0]`, RFC 6874). A network that carries no multicast, or a
responder that ignores such a question, is the datagram's. The reading of the
answers (`dnssd.Browse`, `fromTxt()`, `peerFromTxt()`) has no socket and runs
anywhere.

```ts
import { browseDnssd } from "lantern-protocol/node";

for (const found of await browseDnssd()) console.log(found.name, found.url);
```

A server advertises itself with `advertiseDnssd()` (`lantern-protocol/server`),
a peer with `peer.advertiseDnssd()`: a responder of multicast DNS with no
dependency, which answers on IPv4 and IPv6 (`ipVersion`) with every address of
the device on a local network, or the `addresses` given, so that a dual-stack
device is found on both. It announces itself when it starts and says goodbye
when it stops. Before it announces, it probes for its name (RFC 6762 § 8.1):
a name another device answers for with other records is not taken, and the
instance becomes `Name (2)`, `Name (3)`… (`advert.advertised.instance` says
which; `probe: false` skips it). It does not settle two devices that start
together on one name, nor watch for a conflict once announced, and keeps no
list of the answers a querier knows already.

```ts
import { advertiseDnssd } from "lantern-protocol/server";

const advert = await advertiseDnssd(app, { httpsPort: 443 });
// …
await advert.stop();
```

A server found at a link-local address is reached with its zone: give the
client `https://[fe80::1%25eth0]:8443/` (`%eth0` unescaped reads too). A URL
has no zone, so the client keeps `client.zone` apart, hands it to
`NodeTransport` (which connects to `fe80::1%eth0`), and writes it back in the
record (`client.serverUrl()`); a transport that cannot, `FetchTransport` for
one, refuses such an address with `Unsupported`.

Multicast is not testable in CI: the tests cover the logic (addresses, zones,
versions, the fallback to IPv4), the responder's answers read back by the
client, and a browse against a responder over loopback, on IPv6 too where the
host has it. Not checked on a real dual-stack network.

### Transports and pinning

A request is built, then given its credentials and its signer (both for the
server's origin only), then sent by a `Transport`: `FetchTransport` (the
platform's `fetch()`, which follows no redirect and sends no cookie),
`NodeTransport`, or any object with the same `send()`.

- **Node**: `NodeTransport({ pin })` makes each TLS connection with an agent
  of its own, which reads the certificate's key on `secureConnect`, before a
  byte of the request is written. Node calls `checkServerIdentity` only for
  a chain its CA store accepted (and not on a resumed session), so a LAN
  server's self-signed key never reaches it: the agent checks the key
  itself, and keeps no TLS session.
- **Browser**: pinning is impossible. A page cannot see the certificate of
  its connections, nor trust a key no CA vouches for; a browser client talks
  to servers its CA store accepts (or a LAN server behind a certificate of
  the user's own CA), and `pin`/`verify: false` throw `Unsupported`. The
  browser also decides `User-Agent` and `Accept-Encoding`, and a server on
  another origin than the page's must answer CORS (preflight included, for
  `Authorization`, `Lantern-Platform`, `Signature-Input`, `Signature` and
  `Content-Digest`).

### Ed25519

WebCrypto signs and verifies (Node 22 and the browsers above). Before any
verification, the library refuses what SPEC.md § 8.4 refuses, itself, in
BigInt arithmetic over public data: a key or an R that does not decode
canonically, or is of small order, and an S of L or more
(`vectors/ed25519-refused.json` passes). A platform without Ed25519 in its
WebCrypto gets `Unsupported`, with no fallback: the library carries no
Ed25519 of its own for secret keys. `ed25519.available()` says beforehand.

The client records what a server deprecates (`Deprecation`, `Sunset`,
§ 3.4) in `client.deprecations`, and calls `onDeprecation` once each
(`console.warn` by default); `whatFits(apps, free)` says which apps fit in
the device's free space (§ 6.3).

## Examples

[`examples/`](examples/) holds files run as they are, in CI, against the demo server or from their command line (`test/unit/examples.test.ts`): [`read-library.ts`](examples/read-library.ts) (handshake, apps, `missing`, a verified download), [`serve-node.ts`](examples/serve-node.ts) (a server on `node:http`, and the line that puts it behind Hono) and [`static-library.ts`](examples/static-library.ts) (written, then read). From a checkout, run one with `node --conditions=source examples/read-library.ts <url>`.

## What both sides check

- The documents of `spec/schemas/v1`, as types and readers generated by
  `tools/generate.ts` (`readHomebrew()`, `DOCUMENTS.apps`…). A reader checks
  the type of every field it knows and gives back the object it was given,
  so the fields it does not know stay on it and are written back.
- `read()`, `readNamed()`, `parse()`: the `schema` rule. A document of a
  newer `schema` is absent (`undefined`; the client throws `NewerSchema`),
  never an error and never written back. `homebrew.effectiveKind()` reads an
  unknown kind as `app`; `effectiveAssets()` and `effectiveGenres()` likewise.
- `validate(name, doc)`: the strict check against the JSON Schemas, without
  a dependency.
- `limits`: SPEC.md § 13, which `loadJson()` keeps to (the depth is read
  before parsing).
- `homebrew`: manifest paths, the canonical bytes of § 8.2 and § 8.4,
  signatures, install plans, architectures, ports' data (`launchCheck()`)
  and requirements (`offer()`); `profiles`: Annex A, per platform.
- `signatures`: device keys, and requests signed and checked as § 5.4 says;
  `spkiSha256()`: a certificate's key fingerprint (§ 5.3); `ratings`: rating
  caps (§ 5.6); `peers`: grants and mirrors (§ 19); `sync`: the merge rule
  (§ 20.4); `canonicalJson()`: RFC 8785's canonical JSON (§ 2.3), which it
  compares by; `chunks`: differential updates (§ 22, below); `e2e` and `chacha`: encrypted saves (§ 9.4); `staticLibrary`:
  the layout (§ 21.1). The specification's vectors (`signatures`,
  `ed25519-refused`, `spki`, `rating-caps`, `paths`, `homebrew-signatures`,
  `version-codes`, `requires`, `min-system`, `consoles`, `server-icon`, `peer-pinning`, `peer-links`, `encrypted-saves`, `grants`, `sync-merge`,
  `canonical-json`, `chunks`, `static-layout`, `app-backups`) pass byte for byte.
- Stores (`lantern-protocol/node`): `FileServerStore` and `FileKeyPins` keep
  their files by the `schema` rule (a newer file is never written over,
  unknown keys are kept, a file is written whole or not at all).
  `KeyringServerStore` keeps the servers in the system's keyring (Keychain,
  Credential Manager, Secret Service) through the optional
  `@napi-rs/keyring` package (`npm install @napi-rs/keyring`; SPEC.md § 5.4,
  L-5.4-5): `await KeyringServerStore.open()`, or `new KeyringServerStore(keyring)`
  over any object with `getPassword`, `setPassword` and `deletePassword`. A
  machine with no keyring throws `StoreUnavailable`: nothing falls back to a
  file silently. The same `schema` rule holds, entry by entry.

## Adding Lantern to a Node server

```ts
import { createServer } from "node:http";
import { FileSaveStore, LanternApp, MemoryAccounts, MemoryLibrary, nodeHandler } from "lantern-protocol/server";

const library = new MemoryLibrary({ base: "/api/lantern" });
library.addAppFile({
  data: await readFile("games/frostline.nsp"),
  platform: "switch",
  title_id: "0100ABCD00010000",
  app_id: "0100ABCD00010000",
  type: "base",
  version_code: 0,
  name: "Frostline Tales",
  format: "nsp",
});
const accounts = new MemoryAccounts([
  { name: "lea", scopes: ["library", "saves", "requests"] },
  { name: "ada", scopes: ["library", "admin"] },
]);
const saves = await FileSaveStore.open("/var/lib/shelf/saves");
const app = new LanternApp(library, {
  uid: SERVER_UID,
  name: "Living room shelf",
  accounts,
  saves,
  requests: true,
  public: false,
  spki: MY_TLS_KEY_SHA256,
  secret: SECRET,
});
createServer(nodeHandler(app)).listen(8080);
```

A server implements `Library` over what it has (its database, its scan),
and `Accounts` over its own store; `MemoryLibrary` and `MemoryAccounts` are
complete ones, in memory. Every method may be async. An account has a
`ratingCap` (`updateUser(name, { ratingCap })`; `null` removes it), and a
device a cap of its own and a suspension (`updateDevice(id, { device, scopes,
ratingCap, suspended })`): a token's caller holds the stricter of the two caps
(`ratings.stricter`), and a suspended device is answered as a frozen account
until it is lifted (SPEC.md § 5.11). Its key is not paired again while the suspension lasts, by an approval
(`409`; `desk.approve()` throws `SuspendedKey`) or by an invitation (`403`), even after it signed out: the store
then holds the key (`holds()`, `releaseHold()`; a store of your own adds `hold()`, `holds()`, `releaseHold()` and
`keySuspended()`). Deleting the account, or the administrator revoking a device still paired, ends it.

A suspension may say why (§ 5.11): `updateUser(name, { state: "frozen", suspension: { reason: "Back on Monday.",
language: "en", until: "2026-12-07T00:00:00Z" } })`, and the same on `updateDevice()` with `suspended: true`. The
handshake gives it to the one suspended (`account.suspension`, `of` `account` or `device`), the reason is also the
`detail` of their `account_frozen` errors, and the suspension ends by itself at `until` (ask `isFrozen(user)` and
`isFrozen(device)` rather than `state` and `suspended`). Their messages stay open (`messages: false` closes them),
with no button but `answer` and `link`; nothing else does. Write in `reason` only what that person may read. The
administration API takes and gives the same `suspension`, and an `authenticate` hook may give one on its `Account`. A
store of your own keeps `suspension` on its accounts and devices (and `until` on its holds); one that does not still
serves, its suspensions without a reason or an end.

Without `accounts`, an
`authenticate(request)` hook resolves the server's own tokens to an
`Account` (one with a `key` is still checked for its signature).

A server that must remember its pairings, requests, messages, activity, telemetry, sync data and library
changes across a restart takes the stores that keep them in SQLite files
(`node:sqlite`, Node 22.20 or later; nothing to install) from
`lantern-protocol/node`:

```ts
import {
  SqliteAccounts,
  SqliteActivityStore,
  SqliteEventHub,
  SqliteJournal,
  SqliteMessageStore,
  SqliteRequestStore,
  SqliteSyncStore,
  SqliteTelemetryStore,
} from "lantern-protocol/node";

const app = new LanternApp(new MemoryLibrary({ journal: new SqliteJournal("journal.db") }), {
  accounts: new SqliteAccounts("accounts.db"), // tokens' hashes, devices, invitations
  activity: new SqliteActivityStore("activity.db"),
  messages: new SqliteMessageStore("messages.db"),
  requests: new SqliteRequestStore("requests.db"),
  sync: new SqliteSyncStore("sync.db"),
  telemetry: new SqliteTelemetryStore("telemetry.db"), // off until telemetrySettings names a use, below
  events: { hub: new SqliteEventHub("events.db") }, // one hub for the processes of a server
  secret: SECRET, // the same in each process, or one's `since` tokens are refused by the others
});
```

Each is its memory counterpart in a file, created readable by its owner alone
(an invitation's code is kept as it was shown). The file carries its `schema`
as SQLite's `user_version`: a newer one is refused (`StoreSchemaError`) and
never written, and a column or table this version does not know is left as it
is. What a message holds beyond its text is in tables of its own, added to a file
made before, which an older version still opens. The layouts are the Python stores', so the same file opens on both sides
(`SqliteEventHub`'s excepted). `SqliteJournal` records the library's own
changes (what `/v1/changes` answers); `SqliteEventHub` holds the events of
requests, saves, pairings and sync, and wakes a stream or long poll of one
process for an event of another within `poll` milliseconds (200). One process
owns an accounts file at a time for `LanternApp`'s locks to mean anything.
`node:sqlite` is loaded when a store is made, not when the package is.

With **Hono**, or any framework of web Requests (Deno, Bun):

```ts
import { fetchHandler } from "lantern-protocol/server";

const lantern = fetchHandler(app, { remote: (request) => addressOf(request) });
hono.all("*", (c) => lantern(c.req.raw));
```

Give `remote`: without it every caller has the same address and shares the
limits of pairing (a `LanternWarning` says so once; outside Node, on the console). Limits count an IPv6
address by its /64.

Behind a reverse proxy, name it: `nodeHandler(app, { trustedProxies:
["10.0.0.0/8"] })`, and the same for `listen()` and `fetchHandler()` (whose
`remote` then gives the connection's address). The limits of pairing, of event
streams and of remembered signatures then count a client by its
`X-Forwarded-For` address, as far as these proxies vouch for it. By default
none is trusted: every client shares the proxy's allowance, and a client's own
header never picks its address. Two cases have no limit of signatures by
network: a proxy you did not name, when its address is local and it sends
`X-Forwarded-For` or `Forwarded`, and a named one that does not say who its
client is.

What `LanternApp` serves, with `accounts`:

- pairing (§ 5.2): codes of the unambiguous alphabet that expire within 10
  minutes, unguessable poll addresses, `verify_complete`, limits per address
  (`429 slow_down`); a device key that is not canonical or of small order is
  refused; `boundOnly` refuses tokens without a key (`key_required`);
- signed requests (§ 5.4): every request of a bound token is checked
  (components, parameters, the token's key, the window `skew`, a replay
  cache of nonces kept twice the window, `nonceLimit` of them, 200,000
  unless told (some 200 bytes each), of which one key may hold a tenth and one
  network, an IPv6 /64 or an IPv4 address, a quarter or `nonceNetworkLimit`:
  past any, `429 slow_down`), then its body against its `Content-Digest`; a
  refusal carries `Accept-Signature`;
- the approval: the server's own page at `verify` (`pairPage`, which signs
  the user in and calls `app.desk.approve()`); without it, a page that shows
  the code and the server's fingerprint and approves nothing, approval then
  going through the administration API;
- where a pairing stands (§ 5.2): a poll that waits answers `202` with `{state, expires}`. A `pairPage` calls
  `app.desk.saw(entry)` once a signed-in user has given the code, which turns the state to `seen`, shows
  `entry.agreed` (what the device's user agreed to of what the server requires) and `entry.agreedServices` (the
  required services they agreed to) next to the device's name, and
  `app.desk.left(entry)`, the seconds left to the code, to count down the same time as the device. A pairing that
  was refused or that expired answers `410` with `pairing: refused` or `expired` for ten minutes; one that was
  collected says nothing. `desk.poll()` is as before (`undefined` while waiting), and `desk.answer()` gives the state;
- invitations (§ 5.5), redeemed at pairing and approved at once, counted so
  that devices redeeming one together never pass its `devices`; a link that
  carries the server's `spki`;
- rating caps (§ 5.6): what is above a token's cap is left out of every
  listing and answers `404`;
- the administration API (§ 5.7): accounts, devices (never their token or
  its hash), waiting pairings, invitations;
- the handshake, `library` (filters, sorts, sealed cursors, what is missing,
  files with `ETag`, `Repr-Digest` and ranges), `changes` with a journal,
  `sections` (§ 6.5: a Library's `sections()`, `MemoryLibrary.addSection()`;
  their apps of the caller's platform and within its rating cap; the
  [rankings](#rankings) come after them), `titles`,
  `homebrew`, `cheats`; problem+json for every error; `ETag` and `304`,
  `Cache-Control` and `Vary`; JSON compressed as `Accept-Encoding` asks
  (zstd, gzip); `Date` on every response;
- cheats written (§ 10, scope `cheats.write`), over a Library with
  `writeCheat()` and `deleteCheat()` (MemoryLibrary has them; without them,
  `405`): `POST`, `PUT` and `DELETE`, a set of the same platform, title,
  build and source `409`, the platform's form checked (a build id where the
  profile wants one, Atmosphère's and Luma3DS's lines), 1 MiB at most
  (`413`), a title above the caller's rating cap refused;
- save backups (§ 9, with `saves: true`, a `FileSaveStore` or a `SaveStore`
  of the server's own): in one request (`Content-Digest` required and
  checked, `Lantern-Save-*` headers, `limits.save_body`), by resumable upload
  (`chunk_size`, `Upload-Offset`, `409` with the server's offset, `HEAD`,
  `DELETE`, a chunk's own digest, the whole archive's SHA-256 checked then
  `422 digest_mismatch`, `limits.save_size`, 24 hours to finish), listed
  newest first per title, read with ranges, deleted; `kind` (of the
  platform's profile), `slot`, `profile` and `note` within § 13, the
  device's name kept; `limits.saves_kept_per_title` (`savesKept`) drops the
  oldest; with a store whose `lineage` is `true` (both of this library's),
  `limits.save_lineage`: `parents` and `sealed` are checked, kept and given
  back, the sending device is remembered and never shown, and beyond the limit
  per title neither a head nor a device's newest is dropped (§ 9.6);
  `limits.saves_total_size` (`savesTotalSize`, 2 GiB by default, never below
  `saveSize`) bounds an account's backups, `413` beyond it, nothing dropped; A `SaveStore` of your own without `lineage` keeps
  working, no lineage offered: set it to `true` once it gives back `parents`,
  `sealed`, `device_id` and an upload's `fields` whole; an archive in clear must be a zip. Encrypted backups (§ 9.4, on
  unless `encryptedSaves: false`, which then answers `400`) are kept as sent
  with their `encryption`, checked only to begin with `LTNE2E01` and their
  key id. `FileSaveStore` keeps them in a folder, its `index.json` read by
  the `schema` rule (a newer one turns the family off and is never written
  over; fields it does not know are kept);
- the apps' own backups (§ 9.5, with `appBackups` and `appBackupsMode`): see [below](#the-apps-own-backups);
- requests (§ 11, with `requests: true` or a `RequestStore`): made (`201`,
  or `200` with the open one), listed newest first with the title's name
  when the caller may see it, withdrawn by their account; done when their
  title comes into the library, or as the server decides
  (`app.setRequestStatus(id, "declined")`);
- deleting an account (§ 5.7): `?confirm=` repeating its name, never the
  caller's own, its devices, invitations, save backups, uploads, its apps' own backups, requests,
  activity, telemetry, messages, sync data and events with it, at once (`Accounts.deleteUser`; a store without it
  answers 409). `await app.deleteAccount(name)` does it from the server's own pages, for an account your page
  confirmed: `AccountError` 404 when there is none, 409 when the store does not delete it. Calling the store's
  `deleteUser` alone would leave the rest to whoever takes the name next. A `SqliteEventHub` overwrites what it erases, in its file and in its log;
- the account (§ 5.8): `GET /account` for any active token, its devices and its activity for the scope `account`,
  the device's new name, and signing out, a frozen account's device too. When each device last came is kept to
  the minute; its key and its address are never shown. Activity is kept only with `activity` (`true`, or an
  `ActivityStore`): pairings, sign-outs, files read (once a day per device and title), backups and requests, for
  `activityDays` days (30; 0 to 90), erased by its account at any time. Without a store the list is empty and
  `limits.activity_days` is 0. `app.revokeDevice(id)` signs a device out from the server's side and notes it;
- messages (§ 5.9, with `messages: true` or a `MessageStore`), between the accounts with the scope `messages` and
  those with the scope `admin`, within `messageLimits` (`size` 2048, `perMinute` 10, `perDay` 100, `kept` 500, `days`
  90): the same `client_id` sent again gives the message already kept, `429 slow_down` past the limits, what is old
  or expired erased, an announcement seen by the accounts there are when it is written. The event `message` gives
  each account its own count of unread ones, and never the text. `app.writeMessage(body, { user, author })`,
  `app.everyMessage()` and `app.messageCounts()` are for the server's own pages. Give both scopes to the accounts
  that should have them (`updateUser(name, { scopes })`); a device paired before asks for them by pairing again;
- what the administrators may put beyond the text is `messageParts`: `true` offers everything, `{ quiet, displays,
  rich, image, actions, views }` what differs from it, nothing a text alone; `limits` announces each part. A part turned
  off, which `await app.setMessageParts(…)` may do while the server runs, is refused, and left out of the messages
  written before; turning `views` off erases what was seen. `app.writeMessage()` takes the same parts, with the
  SHA-256 `await app.keepMessageImage(data)` gives, and `app.messageRecipients(id)` says who answered, and who saw it
  among those who agreed. An image is given to those who see a message with it, and erased with the last one. An
  account with a rating cap gets no button to a game (L-5.9-20);
- telemetry (§ 5.10, with `telemetry: true` or a `TelemetryStore`): what the consoles say of themselves, for the
  accounts that agreed; see [below](#telemetry-on-a-server);
- events (§ 18, on by default; `events: false` turns them off): a stream of
  Server-Sent Events, never compressed, `retry` then `ready`, every event
  after `Last-Event-ID` or `?since=` (400 for an id never given, 410 for
  one too old), a heartbeat every `limits.heartbeat` seconds,
  `limits.event_streams` per token (429 beyond; as many waiting long polls, counted apart), the stream of a token
  revoked or of an account frozen or deleted ended at once; long polls
  (`changes?since=&wait=`). Each caller gets what its token may read: of
  its scopes, account, platform and rating cap. LanternApp writes
  `pairing`, `sync`, `request` and `save`, and (from a Library with
  `subscribe()`, as MemoryLibrary, or by `app.libraryChanged()`) `library`;
  `app.emit()` writes the server's own, and `app.shutdown()` sends
  `shutdown`;
- grants (§ 19.3, with `peers: { seed }`): the server's own Ed25519 key,
  `peers.key` in the handshake, a grant for a file the caller may read,
  404 otherwise;
- sync (§ 20, with `sync: true` or a `SyncStore` of the server's own):
  `wishes` and `installed`, § 20.4's merge item by item, an `updated` too
  far ahead taken as the server's time, `If-Match` (412), another
  generation (409), another device's `installed` (403), items of another
  form (400), `limits.sync_items` (413), deletions kept 30 days, `DELETE`
  giving a new generation; `MemorySyncStore` keeps it in memory.

A family it is not given (no `saves`, no `requests`, no `messages`, no `telemetry`, a Library without
`sections()` and no rankings) is at 0 in the handshake, and its routes answer `404`. The
adapters read a body up to `app.bodyLimit` (a backup in one request, an
upload's chunk, an app's own backup, a cheat set, a telemetry document), and answer `413` beyond it. Each piece is usable on its own:
`jsonResponse()`, `problemResponse()`, `fileResponse()`, `platformOf()`,
`readDocument()`, `Cursors` and `SinceTokens` (sealed with the server's
secret, nothing kept), `checkHomebrew()`, `makePackage()`, `zipManifest()`.
`DiscoveryResponder.start(app, { httpsPort })` answers LAN discovery on UDP
47115 (local networks only, a few times a second per address).

#### The apps' own backups

```ts
import { FileAppBackupStore, LanternApp } from "lantern-protocol/server";

const app = new LanternApp(library, {
  uid: SERVER_UID,
  name: "Living room shelf",
  accounts,
  appBackups: await FileAppBackupStore.open("/var/lib/shelf/app-backups"), // or true, in memory, or an AppBackupStore
  appBackupsMode: "open", // "off" by default: the server's owner decides
  appBackupLimits: { size: 8 << 20, kept: 10, total: 256 << 20 },
});
app.appBackupsMode = "closed"; // later, from the server's own settings
```

What a homebrew keeps of its user (§ 9.5), for the accounts with the scope `app_backups`, which `saves` does not give:

- the server cannot read them. It takes none in clear: `400` without `Lantern-Save-Encryption: lantern-app-e2e-1;
  key_id=…`, or for bytes that do not begin with `LTNAPP01` and that key id, and nothing of them is kept or said back.
  It never asks for the key nor the phrase, and has no field for them;
- `appBackupsMode` is the owner's switch, and may change while the server runs: `"off"` (the family is at 0 and its
  routes answer `404`; what was kept stays, given to nobody), `"open"`, or `"closed"` (every new backup gives `403`,
  `limits.app_backups_new` is `false`, and those kept are still listed, given and erased);
- `kept` per homebrew, platform and device: beyond it, the oldest of those goes, and no other's; `total` bounds an
  account (`413`, and nothing is dropped). The same bytes sent again by the same device give the backup already kept
  (`200`);
- an account sees its own, from all its devices, and nobody sees another's, an administrator included. They are in no
  activity and no event. Deleting the account erases them, whatever the mode;
- `FileAppBackupStore` keeps an `index.json` with its `schema` (one of a newer schema is read as empty and never
  written over) and the bytes as sent, in the same folder as the Python toolkit's `FileAppBackups`.

`appBackupParts: "optional"` (or `"proposed"`, `"required"`) asks what each backup holds, and may be set while the
server runs (`await app.setAppBackupParts("required")`); without it, the server takes none of it and erases what its
store kept, at start too. A store of your own now has `forgetParts()`.

#### Services, and saves closed to new ones

```ts
const app = new LanternApp(library, {
  uid: SERVER_UID,
  name: "Living room shelf",
  accounts,
  saves: true,
  appBackups: true,
  appBackupsMode: "open",
  services: { app_backups: "required", saves: "proposed" }, // "optional" by default
});
app.savesNew = false; // no new save; those kept are listed, given and erased
```

`services` is said to every caller in the handshake's `asks`, only for a service that is offered and takes new ones.
A pairing that asks the scope of a required service without naming it in `agreed_services` gets `403`
`agreement_required`, an invitation's too, and the invitation is not spent. Show `entry.agreedServices` on your
approval page; `/v1/admin/pairings` lists it. A paired device is never held for a service (§ 5.12).

#### Telemetry on a server

```ts
const app = new LanternApp(library, {
  uid: SERVER_UID,
  name: "Living room shelf",
  accounts,
  telemetry: new SqliteTelemetryStore("telemetry.db"), // or true, in memory, or a TelemetryStore of the server's own
  telemetrySettings: {
    uses: ["view", "statistics", "history"], // none by default: off until the owner says what it is for
    days: 180,
    historyDays: null, // a history without a limit; 365 by default
  },
});
for (const entry of await app.telemetry.entries({ use: "statistics" })) // of the accounts that agreed to that use alone
  count(await app.telemetry.document(entry, { use: "statistics" }));
await app.telemetry.setSettings({ uses: ["view"] }); // later, from the server's own settings
await app.telemetry.sweep(); // once a day
```

- A document is kept only for the uses and the sections both announced and agreed to; one entry by account, console and
  app, the last document in place of the one before. The server's own pages read it with `use`, which gives nothing to a
  use that is not in effect.
- `history` keeps what changed from a document to the next, and the play time of the weeks that are over, for the
  shorter of the owner's days and the days its user agreed to (`null`: no limit); an entry's `historySize` says what it
  weighs.
- Stopping erases, at once: one use, one section, one app of a console, or everything, from any device of the account. A
  document sent later under an agreement that ended gets `410`. A device's sign-out erases what it sent last, an
  account's deletion everything, and the owner's withdrawing of a use or a section what was kept for it.
  `SqliteTelemetryStore` overwrites what it erases, in its file and in its journal: keep the file out of your backups.
- The section `transfers` (what slows a console's downloads) is asked for with the others unless `sections` leaves it out,
  and no history holds it (L-5.10-64).
- What is older than `days` goes when something is read or sent, and at `sweep()`.
- Nothing of a document is logged, or said in an error. An entry past `entries` (64) for one account gets `413`, and none
  is dropped.
- Turned off, the family stays above 0 while something is kept, so that its owner can still read it and erase it.
- **What the server asks for**: `required` names the sections and uses without which no device uses the server, and
  `proposed` those an app may show as already chosen, saying that the server proposes them. Both are empty by default,
  so every choice is optional and nothing is ticked, until the owner sets them:

  ```ts
  await app.telemetry.setSettings({
    uses: ["view", "statistics", "history"],
    required: ["system", "view"], // with one of view, statistics, messages and rankings at least
    proposed: ["play", "statistics"],
    heldFrom: new Date("2027-01-12T00:00:00Z"), // the devices paired by then keep their access until then
  });
  await app.heldDevices(); // the devices that no longer share what is required, for the server's own pages
  ```

  The handshake then gives `asks` to every caller. A pairing request whose `agreed` lacks a required use gets `403`
  `agreement_required` and no code, before an invitation is spent, and never for a section, which an app may not
  read. A device that sent an entry without what is required, or none within a day of its pairing, is **held**: the
  same `403` on every route but the handshake, the account's and telemetry's, until it sends a document that meets
  it; nothing is erased nor revoked, a token without the scope `account` is never held, and what is only proposed
  holds no one. A `RangeError` says which choice does not stand: one that the server does not offer, one in both
  lists, or a `required` without a main use. An app that does not know `asks` cannot pair with a server that
  requires something: say so next to the setting. A box ticked in advance is no consent in European law, nor is
  access that depends on one: these two settings are the owner's to decide.
- With the use `messages`, the server's own pages may choose by it whom to write to (§ 5.9), and by nothing else:

  ```ts
  const old: StoredTelemetry[] = [];
  for (const entry of await app.telemetry.entries({ use: "messages" }))
    if (runsAnOldSystem(await app.telemetry.document(entry, { use: "messages" }))) old.push(entry); // your own condition
  const sent = await app.writeToConsoles("System 23.0.1 is out.", old, { clientId: keptWithTheDraft }); // one an account
  ```

  Each message says that it was chosen, and for which consoles of its account. A console that stopped since it was
  chosen, or agreed anew, is left out: compare what was sent with what was asked. Whenever the use stops, by its user,
  by a sign-out, by its age or by the owner, the messages kept name the console no more (L-5.9-51). A message posted
  to the route with `targeted` or `targets` is refused (L-5.9-49). A `MessageStore` of the server's own keeps them with
  `targets()`, `untarget()` and what `add()` is given.

#### Rankings

The most played, rising, most installed and most downloaded games, as sections of the library (§ 5.10, § 6.5):

```ts
const app = new LanternApp(library, {
  uid: SERVER_UID,
  name: "Living room shelf",
  accounts,
  activity: new SqliteActivityStore("activity.db"), // for the most downloaded; without it, the three others
  telemetry: new SqliteTelemetryStore("telemetry.db"),
  telemetrySettings: {
    uses: ["view", "rankings"],
    rankingsAccounts: 5, // from how many accounts a game is ranked: 1 or more, 5 by default
    rankings: ["most-played", "rising", "most-installed", "most-downloaded"], // those the owner wants
    unranked: [{ platform: "switch", titleId: "0100ABCD00010000" }], // games the owner leaves out
  },
  rankingTitles: { "most-played": { en: "Most played", fr: "Les plus joués" } }, // in English by default
});
await app.rankings(); // every Monday (UTC), and for the server's own pages: the lists, whole
```

- A game counts the accounts that agreed to `rankings`, one each whatever their consoles, over the four weeks that are
  over; it is ranked from `rankingsAccounts` of them. No list, page or log says how many, or who.
- The count is kept with the telemetry and made once a week, by whoever asks first: call `app.rankings()` on Mondays,
  or the activity, kept for `activityDays`, may no longer hold what the most downloaded need. Raising the number counts
  again at once; lowering it asks the users again, and counts only those who agreed to it.
- A list has 3 to 20 games of the library, and a caller gets those it may see; under 3, it has none. Only accounts get
  them, even where the library is public.
- Turning the use off erases the lists. What a person stops is out of the next count.
- `countRankings()` is the rule alone, without a store. A `TelemetryStore` of the server's own keeps the last count with
  `rankings()` and `keepRankings()`.

`PeerServer` is a console's sharing (§ 19.4): one route, a file served by
its SHA-256 to the holder of a grant that verifies by its server's
`peers.key`, to its own networks only, `slots` downloads at once and a few
requests a second per address (429 beyond), problem+json without
`WWW-Authenticate`; `peerFiles()` finds which of a folder's files are its
server's, and `discovery()` answers the datagrams that ask for peers. With
`mirror: true` it is a mirror its server names (below): any network, up to 256
`slots`, still a grant for each file, and no answer to discovery. `listen({ tls: { key, cert } })` serves over HTTPS;
without `tls` it speaks plain HTTP: on the internet, put it behind a proxy that has a certificate.

With a `holder`, it also gives on the permits of a server that is away (§ 27), once its user said so:

```ts
import { Holder, type HolderState } from "lantern-protocol";
import { OfflineLink, PeerServer } from "lantern-protocol/server";

// `state`: what `save` kept before a restart. A mirror gives no `peer`, `spki` nor `card`
const link = new OfflineLink(client, { peer: peerUid, spki, card: state?.card });
const save = (known: HolderState) => keepState({ ...known, card: link.card });
const holder = new Holder({ uid, key: grantKey, ask: () => link.ask(), account, spki, kept: state, save });
const peer = new PeerServer({ files, keys, uid: peerUid, holder, card: () => link.card, indexes });
await peer.listen({ host: "192.168.1.20", tls: { key, cert } });
const stop = holder.watch(); // asks each minute what was withdrawn
```

- `account` has a console give to the devices of its own account alone. It needs HTTPS and a card, which the link asks
  for each day; it stops when its server refuses one, or says in its handshake that consoles give no more (L-27.5-9);
- `save` hears what the holder must keep, and `kept` gives it back, so that it starts again while its server is away
  and never takes an older list; keep `link.card` with it, without which no client sends it a permit (L-27.5-10), and the
  server's `uid` and grant key (`peers.grantKey(hello.peers)`), your `peerUid` and the certificate;
- a mirror behind a proxy of the same device that holds the certificate listens on loopback, with `hosts:
  ["north.example.org"]`;
- one refusal, `403 forbidden`, answers every permit that is stolen, altered, expired, withdrawn, signed for another
  holder or used twice, and never says which.

### One account's devices together, served

```ts
import { SqliteGroupStore } from "lantern-protocol/node";

const app = new LanternApp(library, { uid, name, accounts, saves, groups: new SqliteGroupStore("groups.db") });
```

With `groups` (a `GroupStore`: `SqliteGroupStore`, `MemoryGroupStore`, `true` for the latter, or the server's own),
accounts with the scope `groups` and a token bound to a key leave sealed documents for their other devices (§ 28).
The server has no key. It is offered only with encrypted saves, and is a service: `services: { groups: "proposed" }`
proposes it, and it is never required. `groupsNew: false` closes it to devices that keep nothing yet;
`await app.setGroupsOn(false)` turns it off and erases everything. What a device left goes when it signs out or is
revoked, and with its account.

### Mirrors the server names

`peers.sources` names, in the answer to a grant, mirrors that serve the file to its holder (§ 19.7):

```ts
import { LanternApp, spread } from "lantern-protocol/server";

new LanternApp(library, {
  uid: SERVER_UID,
  name: "Living room shelf",
  peers: {
    seed: GRANT_SEED, // for grants alone
    sources: (q) => {
      // Name only a mirror that holds these bytes and checked them
      const held = mirrors.filter((m) => m.checked.has(q.sha256));
      const named = held.map((m) => ({ url: `${m.url}/v1/blobs/sha256/${q.sha256}`, spki: m.spki, load: m.load }));
      return spread(named, q); // the least busy first, and not the same one for everybody
    },
  },
});
```

The first one named is the default: to have a mirror used, name it first, or alone. The server keeps eight at most,
leaves out (and tells `onError`) an address or an `spki` that is not one, and names a private address to a caller of a
private network alone. A function that fails costs no grant.

### Saying what slows a file

```ts
import { LanternApp } from "lantern-protocol/server";

new LanternApp(library, {
  uid: SERVER_UID,
  name: "Fleet shelf",
  pace: (q) => {
    // sha256, size, address, account, device: only what is true of these bytes, a limit not reached slows nobody
    if (limits.slows(q.account)) return { word: "limited", on: "account", endsIn: limits.secondsLeft(q.account) };
    return downloads.many() ? { word: "busy" } : undefined;
  },
});
```

The toolkit sends it as `Lantern-Pace` (§ 6.7) with the bytes of a file, never with a `HEAD`, shows it to the pages of
`corsOrigins`, and tells whose limit it is to a caller with a token alone. It holds nothing back: the limit is your
server's. Slow the bytes rather than refuse them; to have a client come back later all the same, throw
`new HttpProblem(429, "slow_down", "Later.", { headers: { "Retry-After": "30" } })` in the function. One that fails in
another way is told to `onError`, and costs no file.

### What the server says of itself

```ts
import { LanternApp, ServerAbout } from "lantern-protocol/server";

const about = new ServerAbout({
  provider: "Lea",
  text: { en: "The games I lend.", fr: "Les jeux que je prête." },
  icon: await readFile("shelf.png"), // a square PNG or JPEG, not animated, 64 to 512 pixels, 256 KiB at most
  website: "https://lea.example.org/",
  accountUrl: "https://lea.example.org/account",
});
new LanternApp(library, { uid: SERVER_UID, name: "Living room shelf", about, motd: { en: "Closed on Sunday." } });
```

It is in the handshake of every caller, with or without a token (§ 4.2): put in it only what may be public. The
icon is served at an address that holds its SHA-256, without a token. `motd` and `text` are one text, in `language`,
or one per language, given in the best the caller accepts.

### A maintenance

```ts
const now = Date.now() / 1000;
app.maintenance.plan({
  start: now + 3600, // now without it; planned, it is announced and closes nothing yet
  end: now + 3 * 3600, // without it, it ends by itself after `longest` (a day)
  text: { en: "The shelf moves to a larger disk.", fr: "Les jeux changent de disque." },
  open: ["events", "saves"], // the families that go on; `peers` leaves the grants, and so the mirrors
  spread: 900, // over how many seconds the consoles come back: 60 for a few, 900 for a thousand
});
app.maintenance.stop(); // over, or called off
```

The handshake says it, the streams of events hear of it, and what is closed answers `503` with the code `maintenance`
and a `Retry-After` drawn for each answer (§ 4.4). It begins and ends by itself, and:

- **the owner is never locked out**: everything goes on for the scope `admin` (`admin: false` changes it), and `plan()`
  and `stop()` are calls of your program, which needs no token;
- **the files begun before it go on** for `grace` seconds (900);
- **`accounts: false`** says that the accounts cannot be read, while they are restored: a token gets `503`, never a
  `401` that would have the consoles forget it. Nobody is known as an administrator then;
- **a restart forgets it, unless you keep it**, and one kept ends at the time it had:

```ts
await writeFile("maintenance.json", JSON.stringify(app.maintenance.planned ?? null)); // undefined once it is over

const kept = JSON.parse(await readFile("maintenance.json", "utf8")); // at the next start
if (kept !== null) app.maintenance.plan(kept);
```

Each process of a server has a `Maintenance` of its own (the option `maintenance` takes one you made): plan it in every
one, with the same `start`. A host that adds routes, or serves the files itself, calls
`app.checkOpen(request, account, "library", { file: id, length: size })` once it knows the caller: it throws the `503`
when the family is closed.

### A line for the files

A server that cannot send its files to everyone at a good speed serves some while the others wait (§ 25). The line is
yours, and the toolkit decides nothing: it asks before the bytes of an app or of a homebrew, and says what it was told.

```ts
import { type FileLine, LanternApp } from "lantern-protocol/server";

const queue: FileLine = {
  place: async (caller, file) => {
    if (slots.take(caller.key)) return undefined; // it is served now
    const { position, wait } = slots.standing(caller.key);
    return { state: "waiting", position, wait, retry: 30, keep: 900 };
  },
  look: (caller) => slots.look(caller.key), // GET /v1/queue: free, full, waiting or turn; takes no place
  leave: (caller) => slots.leave(caller.key), // it gives its place, or its turn, back
  usePass: (caller) => slots.usePass(caller.key, caller.user), // undefined: no place, or no pass left (409)
};
const app = new LanternApp(library, { uid, name: "Fleet shelf", queue });
await app.turnCame(callerKey, 60); // a turn has come: its device hears the event `turn`, and need not ask often
```

- `caller.key` names the device, whatever it opens, and holds no address nor token; `caller.user` is whose places are
  served in turn. A device has one place.
- `file.canWait` is false for a client older than the line: it takes its place like another, but its bytes are sent,
  with `Lantern-Pace: busy`. Holding them back until its turn is your server's, around the answer's body, as for the
  pace; so is knowing when an answer ends, which frees a turn.
- What is refused anyway takes no place, a maintenance included; its time does not count in `keep`:
  `app.maintenance.active` says when there is one.
- A line that fails goes to `onError`, and the file is sent. `app.queue` may be set, or removed, while the server runs.

### Permits, for when the server is away

```ts
import { SqliteOfflineStore } from "lantern-protocol/node";
import { LanternApp, OfflineSettings } from "lantern-protocol/server";

const offlineSettings = new OfflineSettings({ lifetime: 7 * 86400, peers: false });
const app = new LanternApp(library, {
  uid: SERVER_UID,
  name: "Living room shelf",
  accounts,
  peers: { seed: GRANT_SEED }, // signs the permits too
  offline: new SqliteOfflineStore("offline.sqlite3"), // what it signed, to take it back: never in memory on a real server
  offlineSettings,
  offlineMirrors: () => [{ url: "https://north.example.org/lantern", spki: NORTH_SPKI }],
});
offlineSettings.peers = true; // its owner's switches, while it runs
```

- a permit cannot be called back from a holder that is cut off too: `lifetime` (an hour to 30 days) is the longest that
  a right taken away can last there. Say so where the owner sets it (L-27.7-1);
- what is withdrawn needs no call of yours. At each request of the family, the lists it signed are compared with what
  each device may read now: a device revoked, an account frozen or deleted, a scope or a rating cap, a file hidden or
  removed are found there, and mirrors learn of them within a minute;
- `offlineAway` gives the SHA-256 of the files that are away for a moment (a disk unplugged), which are not withdrawn
  for that; `undefined` while the library is being read, which answers `503` rather than withdraw everything;
- `offlineMirrors` is asked at each permit with a `MirrorQuery`: only HTTPS mirrors are named, and one of a private
  address to a caller of a private network alone;
- the SQLite file is the one of the Python library, and an `OfflineStore` of your own keeps the same promises: what it
  was told is on the disk when `changing()` ends.

### Differential updates and browsers, served

`MemoryLibrary` cuts every app and package of 128 KiB to 64 MiB into chunks
when it is added (`new MemoryLibrary({ deltas: { min, max } })`, or `deltas:
false` for none), once per SHA-256, and gives it `chunks`; `deltas: { fixed:
true }` cuts every 4 MiB instead (`lantern-fixed-1`, § 22.4), files of any size
and in one read, which is enough to check what a mirror sends, but finds far
less of what a device already holds; the toolkit serves
the index at `GET <base>/v1/chunks/sha256/{hex}` (scope `library`, the
caller's platform and rating cap as for the file, `404` otherwise) and offers
`features.deltas`. A library of your own implements `chunks(sha256)` (the
index's canonical bytes) and puts `chunks` in its documents
(`chunksRef()`, `chunkIndex()`), and lists `deltas` among its `families`.

Routes going away carry `Deprecation`, `Sunset` and `Link` on every answer,
errors included (SPEC.md § 3.4, L-3.4-1, L-3.4-2); the longest key that covers
a path wins. `since` and `sunset` are `Date`s, `link` an https URL:

```ts
new LanternApp(library, {
  uid,
  name,
  deprecated: { "/v1/legacy-list": new Deprecated({ since: new Date("2026-12-01"), sunset: new Date("2027-08-01") }) },
});
```

Answering until the `Sunset` (L-3.4-3) is the server's own duty.

CORS is off until you name the origins whose pages may read the server:

```ts
new LanternApp(library, { uid, name, corsOrigins: ["https://app.example.org"] }); // or ["*"]
```

An allowed origin gets `Access-Control-Allow-Origin` (with `Vary: Origin`, or
`*`) and `Access-Control-Expose-Headers` on every answer, errors included;
its preflights (`OPTIONS` with `Access-Control-Request-Method`, on any route,
without a token) get `204` with the methods, the headers asked that Lantern
gives a client (`Authorization` named), `Access-Control-Max-Age: 600` and,
when asked, `Access-Control-Allow-Private-Network`. Any other origin gets the
answer it would get without one, and no header of CORS. The toolkit never
sends `Access-Control-Allow-Credentials`, sets a cookie, or reads a
credential from one. An adapter of your own calls `app.withCors(request, response)` for the
answers it makes itself (the built-in ones do).

### Static libraries, written

```sh
lantern-static --from https://shelf.example.org/ --out ./library --token "$TOKEN" --key device.key
python3 spec/conformance/run.py --static ./library    # Lantern Static
```

It reads the server as a client does (what the token may read is what is
written), checks every file by its SHA-256, and writes `lantern.json` and
`v1/` as § 21.1 lays them out, replacing those of an earlier export and
nothing else; the handshake last, so that a reader never sees it before its
pages; the chunk index of each file that has one goes to
`v1/chunks/sha256/<hex>.json` as the server keeps it, and `features.deltas`
is then 1. In code: `writeStatic(await libraryInput(library, { uid, name }), out)`
from a toolkit Library (`about` in its options), or `clientInput(client)`; the server's `about` goes with its
icon among the files. An image is kept only
when it is external or below the root.

## Errors

A server's error answer throws the `ProblemError` of its status:
`BadRequest` (400, 405, 416), `Unauthorized` and its signature refusals
(`SignatureRequired`, `SignatureInvalid`, `SignatureExpired`,
`SignatureReplayed`), `Forbidden`, `AccountFrozen` and `AgreementRequired`
([what a server requires](#what-a-server-asks-for-and-where-a-pairing-stands)), `NotFound`,
`Conflict`, `Gone` (an expired cursor or token: read again from the start),
`PreconditionFailed` (a sync write's `If-Match`), `TooLarge`,
`Unprocessable`, `SlowDown`, `ServerError` and `Unavailable`, and
`InMaintenance` (a `503` that says so, [apart from the others](#a-maintenance-of-the-server)),
and `Queued` ([a file that waits](#waiting-ones-turn)).
`e.status` is always there; `e.code` is the code when this library knows it,
`undefined` otherwise (act on the status alone, SPEC.md § 12); `e.detail` is
bounded and without control characters; `e.retryAfter` is in seconds.

The client's own: `DocumentError` (a malformed document, or one beyond
§ 13), `NewerSchema` (treat as absent), `IntegrityError` (a download that is
not its document's), `TransportError`, `InsecureTransport` and
`PinMismatch`, `UnexpectedResponse` (a redirect, an unexpected status or
content type), `Unsupported` (what this platform cannot do),
`DecryptionError` and `KeyPhraseError` (encrypted saves), `ConsentRequired`
and `GenerationChanged` (sync), `NotAgreed` (a pairing that the server's
requirements rule out, before anything is sent). All derive from `LanternError`.

## What is not there yet

- DNS-SD in a browser, which has no UDP; and, on the responder, the
  tie-break of two probers of one name (RFC 6762 § 8.2) and the watch for a
  conflict once announced (§ 9).
- Pinning in a browser: impossible (above).
- Images of a library's folder served on the server's own origin (SPEC.md
  § 7.1's `media` route): a title's `icon` and the like stay external.
- A mirror program: `PeerServer` serves files it is given, and fetches none.
  `python -m lantern.peer --mirror` is one.
- Drawing the QR code of `verifyComplete` or of a save key: the client gives
  their text.
- Installing: the library says what to write and where, and checks it; it
  writes nothing on a device.

## Developing

From `typescript/`, with the specification's submodule checked out
(`git submodule update --init`), and Node 22.20 or later (the tests and the
tools run as TypeScript, by Node's type stripping):

```sh
npm ci
node tools/generate.ts --check       # the types are those of spec/schemas/v1
npx biome ci .                       # lint and format
npx tsc -p tsconfig.json             # strict, exactOptionalPropertyTypes, noUncheckedIndexedAccess
npm test                             # unit tests and the specification's vectors
npm run build                        # dist/, with declarations
```

The integration tests need Python 3.11 or later: `PYTHON=python3 npm run
test:integration` runs the client against the malicious test server
(`python/tools/hostile_server.py`, every scenario its `--list` gives, from
its command line; `cryptography` for its TLS ones; `LANTERN_HOSTILE` names
another checkout's script), against the specification's reference server
(`test/fixtures/reference.py`: plain HTTP, and TLS with a pinned self-signed
key; `--v05` adds draft 0.5: events, sync, encrypted saves, the reference
peer `spec/server/peer.py`, its static export; `reference-v07` reads its
chunk indexes and updates a file from its older version), and the conformance suite
against the demo server (`test/demo.ts`, through `node:http` and
`fetchHandler`, with a PeerServer, `--origin` for the answers to a page, and
`lantern-static`'s output through `--static`; the suite's
`spec/tools/requirements.txt`). `npm run test:browser` builds `dist/` and
runs it in Chromium (Playwright; `PLAYWRIGHT_CHROMIUM` names a Chromium of
your own): reading, pairing, signing, an event stream and decryption.
Examples and tests use made-up games and names.

## Licence

[MIT](LICENSE).
