# lantern_protocol (Dart)

The Dart library of the [Lantern protocol](https://lantern.boreale.dev/), the
open protocol between console homebrews and the library servers people run at
home. Pure Dart: it runs on the Dart VM, in Flutter (Android, iOS, desktop, web)
and, for what does not touch the network, anywhere Dart compiles. Draft 0.11: the API
changes until 1.0. The versions are on
[the releases page](https://github.com/boreale-labs/lantern-sdk/releases), and
not on pub.dev yet: name the tag of one in `pubspec.yaml`.

```yaml
dependencies:
  lantern_protocol:
    git:
      url: https://github.com/boreale-labs/lantern-sdk
      ref: v<version>
      path: dart
```

## Families

The families of the specification (SPEC.md § 4.2) this library reads as a client, and serves:
✓ yes, ◐ in part, – not yet. CI checks the table
([`tools/check_matrix.py`](../tools/check_matrix.py)).

<!-- families:start -->
| Family | Client | Server |
|---|---|---|
| `library` | ✓ | ✓ |
| `titles` | ✓ | ✓ |
| `changes` | ✓ | ✓ |
| `sections` | ✓ | ✓ |
| `homebrew` | ✓ | ✓ |
| `saves` | ✓ | ✓ |
| `cheats` | ✓ | ✓ |
| `requests` | ✓ | ✓ |
| `pairing` | ✓ | ✓ |
| `signatures` | ✓ | ✓ |
| `admin` | ✓ | ✓ |
| `events` | ✓ | ✓ |
| `peers` | ✓ | ✓ |
| `sync` | ✓ | ✓ |
| `encrypted_saves` | ✓ | ✓ |
| `deltas` | ✓ | ✓ |
| `account` | ✓ | ✓ |
| `messages` | ✓ | ✓ |
| `app_backups` | ✓ | ✓ |
| `telemetry` | ✓ | ✓ |
| `pickups` | – | – |
| `queue` | ✓ | ✓ |
| `companions` | – | – |
| `offline` | ✓ | ✓ |
| `groups` | ✓ | ✓ |
<!-- families:end -->

A server may have no library of games (SPEC.md § 6), and keep saves or serve homebrew: override `LanternLibrary.hasLibrary` (`MemoryLibrary(base, hasLibrary: false)`). `library`, `changes` and `sections` are then at 0, and the files of its homebrew are still served.

## What is there

- **The documents** as typed classes, generated from the specification's JSON
  Schemas (`spec/schemas/v1`) by `tools/generate.py`: a class per object, every
  field it does not know kept in `extra` and written back (SPEC.md § 3.2), a
  `null` kept as `null` and an absence as an absence. `roundTrip(name, json)`
  reads a document by its schema's name and writes it back. The vocabularies
  the schemas enumerate (genres, scopes, error codes…) are constants (`genres`,
  `scopes`, `errorCodes`…), and the schemas themselves are embedded (`schemas`).
- A document of the wrong shape is refused with a `FormatException` that says
  where (`AppsPage.items[2].size: expected an integer, got a string`).
- Every example of the specification reads and writes back unchanged
  (`test/examples_test.dart`).

- **The core, with no input or output** (the same tables as the other
  languages, the same test vectors of `spec/vectors/`):
  - canonical JSON (`canonicalJson`, `canonicalBytes`, RFC 8785, SPEC.md § 2.3),
    numbers as ECMAScript writes them, on the VM and on the web;
  - digests: `sha256`, `Sha256Sink` (as the bytes come), `contentDigest`,
    `formatDigest`, `parseDigest`, `digestSha256` (RFC 9530);
  - a server's key: `spkiSha256Pem` and `spkiSha256` (the SHA-256 of the
    certificate's `SubjectPublicKeyInfo`, read with a small DER reader of its
    own), `shortFingerprint`, `checkPin`;
  - the `uid`: `uuidV4`, `uuidV7`, `isUuid`; the random bytes and the clock are
    the caller's;
  - the `schema` rule (SPEC.md § 3.2): `readDocument` and `parseDocument` give
    `null` for a document of a newer `schema` (absent, never written back);
  - error answers (SPEC.md § 12): `problemError` reads a status, a body and a
    `Retry-After` into a `ProblemException` with its `ProblemKind`; a code this
    library does not know is read by its status; a `Lantern-Pace` (§ 6.7) given
    to it is kept too (`pace`);
  - the limits of SPEC.md § 13 (`package:lantern_protocol/limits.dart`):
    `loadJson` reads a document within them, as I-JSON (no name given twice, no
    integer beyond 2^53 - 1, no lone surrogate, nested 16 deep at most);
  - the open vocabularies and what a reader makes of a value it does not know:
    `effectiveKind`, `effectiveAssets` and `effectiveGenres` on the documents,
    `package:lantern_protocol/vocabulary.dart`;
  - the platform profiles of Annex A (`package:lantern_protocol/profiles.dart`):
    id forms, version codes, cheat and homebrew paths; whether a client installs
    an app and which variant it prefers, and where a `nup` is placed, in which parts
    (`nupFiles`, `asFolder` for parts in a folder; `launcherPlaceable` and
    `launcherFiles` for a package placed for a launcher by a client that
    cannot install; Annex A.1; `package:lantern_protocol/variants.dart`);
    rating caps (`hiddenByCap`, `stricterCap`, SPEC.md § 5.6).
- **Device keys and signed requests** (SPEC.md § 5.4, RFC 9421):
  `SigningKey` (from a seed the caller drew; `signRequest` gives
  `Content-Digest`, `Signature-Input` and `Signature`), `verifyRequest` for a
  server (the refusals of § 5.4 in their order, with a `NonceCache`),
  `targetUri`, `acceptSignature`. Ed25519 is the library's own, in pure Dart, the
  same on the VM and on the web, with the strict equation of § 8.4: keys and
  points of small order, non-canonical encodings and an `S` not reduced are
  refused, as the vectors `signatures` and `ed25519-refused` check. Compiled, a
  signature takes about 0.1 ms and a check 0.2 ms; the 1,024 keys used last stay
  decoded. The operations answer with a `Future`; nothing draws random bytes or
  reads a clock. The code is this library's and no outside expert has audited it.
  Signing takes no branch and no table index from the secret key, but Dart promises
  no constant time, least of all in JavaScript: a device where someone hostile
  can time each signature finely should not hold a key.
- **The client** (`Client`, SPEC.md § 4 to § 7), over a `Transport` it is
  given: the handshake (`handshake`, `offers`), the library (`apps`, `allApps`,
  `missing`, `changes`, `sections`), titles (`title`, `titles`, `titleChanges`)
  and verified downloads (`download`, `downloadApp`: a `DownloadSink` holds what
  arrived, a `Range` resumes it from there, the SHA-256 is computed as the
  bytes come, and nothing is kept as the file until its size and digest are
  right). A token and its device key (`setToken`) sign every request to the
  server's origin and to no other; a clock that was off, or a nonce taken
  twice, is mended once from the server's `Date`, never in a loop; a redirect
  is never followed, plain HTTP goes to a loopback address only, a document
  of a newer `schema` is a `NewerSchemaException`. The client does no input or
  output, draws its random bytes from `ClientOptions.entropy` and reads
  `ClientOptions.clock`.
- **Pairing** (SPEC.md § 5.2 to § 5.5): `pair` starts one anonymous, with the
  device key that will bind the token and, for an invitation, its code
  (`invitationLink` reads the link, with the key it carries); the code it
  gets is checked before anything is shown (`checkPairingCode`: `verify` over
  HTTPS, `verify_complete` and the poll address on the right origin), and the
  key of the server it came over is pinned (`Pairing.fingerprint` is what the
  user compares). `pollPairing` signs with the device key, gives `null` while
  the user has not decided and sets the token on the client once approved.
- **What a server asks for, and where a pairing stands** (SPEC.md § 5.10,
  § 5.2): a server's owner may **propose** a choice of telemetry, or
  **require** it; its handshake says so to every caller in `asks`, before any
  token. `pairingPlan` is what a client does with it, and does no input or
  output:

  ```dart
  const reads = ['system', 'play']; // the sections this app reads on its console
  var plan = pairingPlanOf(await client.handshake(), reads);
  if (plan.why == 'older') {
    // The server requires a choice that this version does not know: no pairing
    say('This app is older than what this server asks: update it.');
  } else if (plan.screen case final screen?) {
    // The server requires something: ask before the code
    final accepted = await show(screen); // empty when its user refused
    plan = pairingPlanOf(await client.handshake(), reads, accepted);
  }
  if (plan.pair) {
    final pairing = await client.pair("Lea's console", [
      'library',
      'account',
    ], agreed: plan.agreed);
    while (await client.pollPairing(pairing) == null) {
      draw(pairing.progress(now())); // the state in words, the seconds left
      await Future<void>.delayed(Duration(seconds: pairing.document.interval));
    }
  }
  ```

  - `plan.screen` names the lines: `required`, marked and locked, under words
    that say that to refuse one is not to use this server and that refusing
    sends nothing; `unread`, the required sections that this app does not read,
    which are not asked and are no refusal; `proposed`, which may start at
    "Yes" and say that the server proposes them; `optional`, which start at
    "No" as before; `historyDays` (`null`: without a limit) and
    `rankingsAccounts`, to say on the lines of `history` and `rankings`.
    Nothing is agreed to before the act that closes the screen.
  - Where the server requires nothing, `plan.screen` is `null` and the app asks
    once paired, as before (telemetry, below); what the server only proposes is
    then read with `readAsks(hello.asks).proposed`.
  - `pair(agreed: …)` sends `agreed` only to a server that requires something.
    It throws a `NotAgreedException`, and sends nothing, when a required use is
    not in it (`why` is `refused`) or when the server requires a choice that
    this version does not know (`older`): no code is asked for.
  - `ProblemKind.agreementRequired` (403 `agreement_required`) is a server's
    own refusal, at the pairing or later on any route when the device no longer
    shares what is required; `ProblemException.asks` is what it asks for. The
    app then calls nothing of that server but the handshake, the account's
    routes and telemetry, says which choice is required and where to agree
    again, and does not ask by itself. Before a required choice is stopped, say
    that the server requires it and that the app will no longer use that
    server.
  - `Pairing.progress(now)` is what to show under the code: `state` (`waiting`;
    `seen` once someone gave the code on the server's page; then `paired`,
    `refused`, `expired`, or `ended` when the server did not say which) and
    `left`, the seconds left to the code, counted on the caller's clock from
    the last time the server said (give it one that does not jump). An older
    server says neither: the state stays `waiting`, and the count starts from
    the code's own `expires`. At the end (`over`), stop, say which end it was
    and offer a new code: ask for none without that press. `pairingState` is
    the rule behind it, for a client that polls by itself.
- **Services** (SPEC.md § 5.12): a server may propose or require
  `app_backups` or `saves`, in `asks.services`; it may also propose `groups`,
  never require it. Before it asks for a code, a
  client asks its user about the required ones that its app offers, and sends
  what they accepted in `agreedServices`, beside `agreed`:

  ```dart
  final services = servicesPlanOf(hello, ['app_backups', 'saves'], accepted);
  if (services.why != null) {
    say('Pair without this server, or update the app.'); // no code is asked for
  } else if (services.pair) {
    await client.pair("Lea's console", scopes,
        agreed: plan.agreed, agreedServices: services.agreedServices);
  }
  ```

  `pair` throws a `NotAgreedException`, and sends nothing, where a required
  service whose scope it asks is not in `agreedServices`. A requirement is for
  pairing alone: nothing holds a paired device. Send nothing for `saves` or
  `app_backups` before an act of the user for this server, proposed or
  required; the same for `groups`. No save is sent to a server closed to new ones
  (`client.savesOpen()`, `limits.saves_new`).
- **Homebrew** (SPEC.md § 8): `homebrewList`, `homebrewEntry`,
  `homebrewUpdates`, `downloadPackage`. Before it installs anything, a client
  asks `checkPackage` (the manifest follows § 8.2 and is the one
  `manifest_sha256` names, the author's signature verifies by the strict
  equation, a package of the entry is signed by the entry's key) and
  `installPlan` (where each path goes by the roots of the platform's profile,
  those under consent apart; a path outside every root, a `..`, a drive letter
  refuse the whole package with a `RefusedHomebrewException`). `checkAuthorPin`
  says whether the key is the one pinned at the first install of an `id`.
  Two paths that differ only by case or by a decomposed letter are refused
  (`caselessKey`: NFD and case folding).
- **Saves, cheats, requests, administration** (SPEC.md §§ 9 to 11, 5.7):
  `saves`, `saveUpload`, `saveUploadResumable` (chunks, `uploadState` after a
  cut connection, a conflict asks the server's offset), `saveDownload`,
  `saveDelete`; `cheatSets`, `cheatText` (checked), `cheatAdd`,
  `cheatReplace`, `cheatDelete`; `requests`, `requestTitle`,
  `requestWithdraw`; `adminUsers`, `adminDevices`, `adminPairings`,
  `adminInvitations`, `adminRequests` with their `all…` forms and the writes.
  The client sends nothing it knows the specification refuses (a slot, a
  note, a scope, a name that does not fit): a `DocumentException` first.
- **Saves between consoles** (SPEC.md § 9.6): `SaveMeta.parents` (the
  `save_id`s a backup was made from, 8 at most; an empty list starts a line,
  `null` says nothing) and `SaveMeta.sealed` go with every way of sending a
  save, and each listed `Save` gives them back; `limits.saveLineage` and
  `limits.savesTotalSize` say what the server keeps (a full account is a
  `ProblemKind.tooLarge`). `sealSaveBlock` and `readSaveBlock` (`null` for a
  block to ignore) make and read what an encrypted backup says of itself
  (`SaveBlock`), `newPersonId` draws a person's id, `saveContentSha256` digests
  a save from each file's path, size and SHA-256 (`SaveFile`), and
  `concludeSaves` answers `SaveSame`, `SaveNewer` or `SaveAsk`. With the `saveUploadEncrypted…` calls, give
  `SaveMeta.block` (a `SaveBlock` without `sha256`) rather than `sealed`: they
  seal it with the SHA-256 of the bytes they send and `parents`. Nothing is
  written into a console unless its user asks; the backup sent after a choice
  names the heads shown in `parents` (`SaveAsk.parents`, the newest 8 at most).

  A block can also name the copy itself (`copy` and `copyParents`, 32 lower-case hex digits each, drawn at random when a copy is made), so that it stays the same from one console or server to another. After writing a copy into a console, name it in the next one's `copyParents`. Sealing keeps the 8 newest and drops the oldest, then the field, rather than pass 1,024 bytes.

  ```dart
  switch (concludeSaves(mine, base)) {
    case SaveSame():
      break; // nothing newer
    case SaveNewer(:final saveId):
      offer(saveId);
    case SaveAsk(:final heads, :final parents):
      await letTheUserChoose(heads);
      // then: SaveMeta(parents: parents, sealed: …)
  }
  ```

- **The account, its devices and its messages** (SPEC.md §§ 5.8, 5.9): any
  active device reads its own `account`; the scope `account` gives
  `accountDevices` and `accountActivity` (with their `all…` forms) and
  `eraseActivity`. `updateCurrentDevice` renames this device or says which app
  it runs (`pair` says it too, `app:`). `signOut` asks the server, forgets the
  token on this client whatever the answer, and gives `false` when the device
  may still have access: say so (L-5.8-9), and forget the token the app kept.
  Keep the device key: a suspended console is recognised when it pairs again,
  if the app sends the same one (SPEC.md §§ 5.4, 5.11). Keep it with the
  server's `uid` and address, as a `KeptKey`; `reusableKey` gives it back for
  that server alone (the same `uid`, then the same origin or pinned key):

  ```dart
  final kept = KeptKey(
    uid: client.hello!.uid,
    url: url,
    seed: deviceKey.seedBase64,
    spki: client.lastSpki,
  );
  // signed out; later, to pair with that server again
  final key = await client.reusableKey(kept) ??
      await SigningKey.fromSeed(newSeed); // 32 bytes drawn at random
  await client.pair("Lea's console", ['library'], key: key);
  ```

  Erasing the app's data erases the key. The scope `messages` gives `messages`, `allMessages`, `sendMessage`,
  `markMessagesRead` (it and every older one, on every device) and
  `removeMessage` (from the account's view alone); `newClientId` gives the
  `clientId` to keep with a draft, so that sending it again after a cut makes
  one message (L-5.9-8). With the scope `admin`, `adminMessages`,
  `allAdminMessages` and `sendAdminMessage` (`user:`, or `everyone: true`). A
  message's size is counted in bytes of UTF-8 (`limits.message_size`). Show
  `body` and `author` as plain text, open no address found in them unless the
  user asks, and do nothing because of what they say (L-5.9-21 to L-5.9-23).
  The event `message` says when to read again and never holds the text.

  A message of the server may hold more than its text: a level, a display,
  blocks, an image, buttons. `shown` says what to show of it from what your app
  can do (`Abilities`): the level, whether it counts in the badge, the display,
  its blocks or its `body`, the buttons. A part it does not know is never an
  error, and the text is always enough:

  ```dart
  const able = Abilities(actions: {'open_title', 'link', 'answer'});
  for (final message in (await client.messages()).items) {
    final seen = shown(message, able);
    // Checked before anything decodes it; null: show the message without it.
    final image = message.image;
    final picture = image == null ? null : await client.messageImage(image);
  }
  await client.answerMessage(id, 'yes'); // a choice of its button `answer`
  ```

  Before a link opens, ask, with its host (`linkHost`). `shareViews(true)`,
  only when the user says so, lets the administrators see when a message was
  seen; `saySeen` then says it, and sends nothing while the account did not
  agree. An administrator's app writes the same parts with `sendAdminMessage`
  (`rich:`, `plainRich` giving the text of `body`, `display:`, `actions:`, and
  `image:`, which `keepMessageImage` sends first): they are refused before they
  are sent when the server does not announce them in `limits`.
  `adminMessageRecipients` gives whom a message went to and their answers: an
  account whose `views` is false does not share what it saw, never show it as
  "not seen".
- **Telemetry** (SPEC.md § 5.10, scope `account`): what a console says of
  itself (its system, its installed apps, its homebrew, its play time), to a
  server that asks for it and once its user agreed, each section and each use
  on its own. The rules are apart from the client, without input or output; the
  client sends nothing outside of them.

  ```dart
  var plan = await client.planTelemetry(agreed);
  if (plan.ask case final ask?) {
    // Name the server, each section, each use, how long a history is kept;
    // nothing ticked beforehand. Both empty: refused, for good.
    final (sections, uses) = await myScreen(ask);
    agreed = plan.answered(sections: sections, uses: uses);
    await keep(agreed.toJson()); // `TelemetryAgreement.fromJson` reads it back
    plan = await client.planTelemetry(agreed);
  }
  // Once a day at most. `null`: nothing may leave.
  final made = plan.document(app, system: system, play: play);
  if (made != null && agreed != null) {
    // `console`: drawn once with `newConsoleId`, never from the hardware, and
    // kept.
    final entry = await client.sendTelemetry(console, myApp, made, agreed);
    agreed = agreed.taking(entry); // what its user stopped from elsewhere
  }
  await client.stopTelemetry(console, myApp, 'play'); // no choice: all of it
  ```

  `planTelemetry` asks for what is new only: a refused section is not asked
  again, and a longer history is asked once. `document` leaves out what was not
  agreed to and says what was refused; a section it is not given is not known,
  which is not the same as an empty one. A `410` (`ProblemKind.gone`) means that
  its user stopped it from elsewhere: `agreed.ended()`, and nothing asks again.
  `telemetry`, `allTelemetry` and `telemetryEntry` give back what the server
  keeps, `stopAllTelemetry` erases it for every console, and `weekOf` and
  `minutesPlayed` count the weeks of play. The screen, forgetting the agreement
  at sign-out and keeping telemetry out of backups are the app's.

  The section `transfers` says how fast the console downloads from this server
  and what slows it, without a game, a network or a day. The app measures its
  downloads; the library picks the cause of each and makes the section:

  ```dart
  final done = Download(
    bytes: 4200000000, // what this server and its mirrors gave, never a peer (`Heard.source` says which)
    lasted: const Duration(seconds: 512), // without the pauses, the console's sleep and the waits the server asked for
    spent: const { // waiting for bytes is `SlowCause.of(pace)`: `network` when no pace was said
      SlowCause.limited: Duration(seconds: 430),
      SlowCause.storage: Duration(seconds: 60),
    },
    week: weekOf(DateTime.now()),
    link: TransferLink.wifi,
    bars: 2,
    storage: TransferStorage.card,
  );
  done.slowedBy; // SlowCause.limited: 70 % of the time or more
  if (done.counts) downloads.add(done); // 200 MB and 60 s at least; four weeks of them, on the device
  plan.document(app, transfers: transfersSection(downloads, DateTime.now()));
  ```
- **Rankings** (SPEC.md § 5.10, § 6.5): `rankings` puts games in lists that every
  user of the server sees. The screen of the agreement says so, and that a game
  needs `ask.rankingsAccounts` accounts to be in one, the server owner's own
  number; at 1 or 2, that others may guess who plays (L-5.10-58). Lowered since,
  it is asked again, once. Agreed to without `view`, `statistics` nor `messages`,
  only the play time and the installed apps leave. To read them, the scope
  `library` is enough: they come with the other sections, and `rankingOf` tells
  which is one, and which. The first app of `apps` is the first of the list.

  ```dart
  for (final section in (await client.sections()).sections) {
    switch (rankingOf(section)) {
      case 'most-played': // your own words, or section.title
        showNumbered('The most played', section.apps, section.period);
      default: // a shelf like another, or a kind of a later version
        showShelf(section.title, section.apps);
    }
  }
  ```
- **What a server says of itself** (SPEC.md § 4.2): `about` in the handshake,
  and `serverIcon` (of `Client` and `StaticLibrary`) gives its icon's bytes once
  checked (size, SHA-256, PNG or JPEG, a square of 64 to 512 pixels, not
  animated: `iconProblem`, `imageShape`, the vectors of `server-icon.json`), or
  `null`: then show something of your own. It proves nothing of who the server
  is.
- **Which console a package is for** (SPEC.md § 6.1, § 8.2): an app and a
  homebrew's package may name their `consoles` (`switch1`, `switch2`). Absent, it
  is not known, never the first one. `consoleCheck(package.consoles, 'switch2')`
  says `listed`, `unsaid` or `other`, before the download;
  `pickForConsole(entry, 'switch2')` picks among `package` and
  `console_packages`; `programConsole(head)` reads what the `.nro` received
  states, which holds over the field; `preferVariant(variants, console:)` puts
  first the variants made for this console (the vectors of `consoles.json`).
- **Events, peers, sync** (SPEC.md §§ 18, 8.4, 15): `events` is a `Stream` of
  `ServerEvent` that reconnects with `Last-Event-ID`, waits for the server's
  `retry`, and ends on `shutdown`; `waitChanges` and `pollEvents` are the long
  poll. `grant`, `downloadVia` and `downloadAppVia` fetch from peers and
  mirrors (a grant is verified, a mirror's bytes are checked against the
  digest, a private address is the only one a peer may be at over plain HTTP).
  `syncer(state)` pulls, pushes and deletes the collections of § 15 with
  `If-Match`.
- **Encrypted saves and deltas** (SPEC.md §§ 9.4, 6.7): `SaveKey` (from a
  recovery phrase, a QR text or fresh entropy), `saveUploadEncrypted`,
  `saveUploadEncryptedResumable`, `saveDownloadEncrypted` (XChaCha20-Poly1305,
  nothing sent for a key that does not match), and for a large backup
  `saveUploadEncryptedResumableFrom` (the archive read by range, sealed one
  chunk at a time; [read] is called more than once for a chunk, for the digest
  and the sending, and must give the same bytes each time (L-9.4-10): a
  `SealedSource` keeps each chunk's tag and throws a `RefusedBackupException` when
  a chunk seals to another, L-9.4-11) and `saveDownloadEncryptedTo` (a `FileSink` for the encrypted
  bytes, the archive given to a callback a chunk at a time); `downloadWithSeeds`,
  `downloadAppWithSeeds` and `downloadPackageWithSeeds` read only the chunks
  a file lacks, by `Range`, and fall back to the whole file when the index or
  an answer cannot be trusted.
- **An app's own backups** (SPEC.md § 9.5, scope `app_backups`): what a homebrew
  holds of its user (lists, settings), under the same `SaveKey` as the saves,
  always encrypted, and never read by the server:

  ```dart
  const app = 'org.example.frostline-notes';
  if (await client.appBackupsOpen()) { // offered, and not closed to new ones
    final header = await newHeader(key, secureEntropy, homebrew: app);
    final sealed = await encryptBackup(key, content, header, homebrew: app);
    await client.sendAppBackup(app, sealed);
  }
  final page = await client.appBackups(const AppBackupFilter(homebrew: app));
  final back = await client.openAppBackup(app, page.items.first, key);
  ```

  `sendAppBackup` takes bytes already sealed, never the content nor the key, and
  refuses before anything leaves what is not sealed so, what is above the
  server's limit, and a server that offers none. After a cut, send the same bytes
  again: the server answers with the backup it has. `openAppBackup` downloads
  nothing that `key` cannot open, and a backup made for one homebrew opens for no
  other. `allAppBackups`, `deleteAppBackup` and `deleteAppBackups` do the rest.
  - **What a backup holds** is said only once the user agreed, for this server:
    `client.appBackupParts()` is how it asks (`AppBackupParts.optional`,
    `proposed`, `required`, or `null`: offer nothing). Where it asks, say that
    the server will read the kinds of data and the app's version, name them
    (L-9.5-27), and ask again once it asks more than when the user answered
    (L-9.5-29). Then `sendAppBackup(app, sealed, parts: ['activity',
    'settings'], appVersion: '1.5.0')`: ids of kinds of data, never a name, a
    count or a size. At `required` nothing leaves without them.
  - **One part at a time.** `final reader = await client.appBackupReader(app,
    backup, key)` opens the header and the last chunk; `await
    reader.read(offset, length)` then fetches only the chunks that hold those
    bytes, `reader.size` being all of them. Where the parts are is the app's
    format: restore one only once its digest, read from inside the backup,
    matches (L-9.5-25).

  Asking the user before the first one and before a restore, and keeping tokens
  and keys out of it, are the app's; a console paired before must be paired again
  to hold the scope.
- **What slows a download** (SPEC.md § 6.7, Annex B.2): a server or a mirror may
  say with a file's bytes that it holds them back, is busy or reads them from a
  slower place (`Lantern-Pace`), and a server may ask to come back later (`429`,
  or `503` with `Retry-After`). Both go to `ClientOptions.onPace`:

  ```dart
  final client = Client(url, transport, ClientOptions(
    onPace: (heard) {
      if (cancelled) throw const Cancelled(); // stops the download with this error
      if (heard.wait > Duration.zero) {
        screen.later(heard.wait); // once a second during a wait
      } else {
        screen.pace = heard.pace; // its word, whose limit it is, when it ends; or null
      }
    },
  ));
  ```

  - It is a hint for people: show it only once your app saw that the download
    waits for the network.
  - With `onPace`, a download waits for its server, the time it says or longer,
    and goes on from there. When the server asks for more than
    `ClientOptions.patience` (10 minutes) without having given a byte, its
    `ProblemException` is thrown, with its `retryAfter`, for your app to say when
    to try again.
  - Without `onPace`, nobody could stop that wait: the error is thrown at once.
- **A maintenance of the server** (SPEC.md § 4.4): it still answers, and closes
  some families for a while. Its error is `ProblemKind.inMaintenance`, neither a
  failure nor a refused token: keep the catalogue, the token and the files.

  ```dart
  try {
    page = await client.apps();
  } on ProblemException catch (said) {
    if (said.kind != ProblemKind.inMaintenance) rethrow;
    screen.pause(said.maintenance!, said.retryAfter!);
  }
  if (client.maintenance case final now?) {
    // planned or under way, as the server last said
    screen.banner(now.text, now.active, now.end); // plain text; `end` is no promise
  }
  ```

  - What is closed is not asked for: after a first refusal the calls of those
    families throw at once, and those of the families in `open` go on.
  - Once `retry` seconds have passed, the next call reads the handshake first,
    once for all that waits. An app that shows the maintenance does it by itself:
    `handshakeDue` says when. The event `maintenance`, on the stream or in a long
    poll, sets it at random over the time the server gives, so that a thousand
    consoles do not come back together. A stream that a maintenance closes waits
    for its end.
  - A user who presses "try again" is never held back: call `handshake`.
  - A file keeps what arrived of it. With `ClientOptions.onMaintenance`,
    downloads wait for the end and go on where they stopped, however long it
    takes (`patience` does not count here); without it they throw, and the next
    call resumes. A mirror's `503` is never the server's maintenance, and mirrors
    go on with the grants already given.

  ```dart
  final client = Client(url, transport, ClientOptions(
    onMaintenance: (now) {
      screen.pause(now); // each time it is still there; onPace hears the time left
      return !cancelled;
    },
  ));
  ```
- **Waiting one's turn** (SPEC.md § 25): a server whose bytes are too few for all
  may serve some while the others wait in a line. A file that waits has not
  failed: it begins by itself when its turn comes. An app that shows it gives
  `ClientOptions.onQueue`:

  ```dart
  final client = Client(url, transport, ClientOptions(
    onQueue: (place) {
      // "4th in line, about 6 minutes"
      screen.waiting(place.position, place.wait, place.priority);
      return !screen.cancelled;
    },
  ));
  await client.downloadApp(app, sink); // waits however long: `patience` does not count here
  ```

  - `position` and `wait`, in seconds, are hints: either may be `null`, and both
    may grow. `client.place` gives the last one, `null` when nothing waits.
  - The server is asked again after `retry` seconds, or at once when the event
    `turn` comes to the client's stream or long poll; once for all the downloads
    of this client. Only files wait: the catalogue goes on.
  - `false` gives the place back, and the error is a `ProblemKind.queued`, neither
    `serverError` nor `unavailable`, with the place in `queue`; what arrived of
    the file is kept. A download stopped in another way keeps its place:
    `leaveQueue` gives it back.
  - **Without `onQueue`** the server is not told that this client can wait: it
    sends the bytes, slowly while others wait.
  - `queuePlace` says where this device stands before it downloads, on a server
    that offers `queue`: `queueFree`, `queueFull` (a file asked now would wait,
    about `wait` seconds), `queueWaiting` or `queueTurn`; it takes no place.
    `useQueuePass` has it go before the others for one of the account's `passes`:
    only when the user presses the button, for this wait. `ProblemKind.conflict`
    says that there is no place, or no pass left.
- **Mirrors that ask for a grant** (SPEC.md § 19.7): a server may name, in the
  answer to a file's grant, mirrors that serve it to whoever holds the grant.
  With `Sources.sourceTransport`, `downloadAppVia` tries those first; the server
  is always the last source, so its own answer is the only error:

  ```dart
  final mirrors = IoSourceTransport();  // one for the application (io.dart)
  final memory = MirrorMemory();        // one per server: what is learnt of them, for an hour
  final from = await client.downloadAppVia(
    app,
    FileSink('frostline.nsz'),
    Sources(sourceTransport: mirrors, memory: memory),
  ); // Source.named, peer, mirror or server
  ```

  - The file is read as ranges of 64 MiB, and each chunk checked by the server's
    index (the app's `chunks`) before it is written: a mirror that fails costs
    one chunk, and the next one goes on from there. After a cut, the next call
    checks what the sink holds and reads the rest (a sink of your own says it can
    drop its end with `TruncatingSink`; another one starts again). A file without
    an index is checked at its end, and read again without the mirrors that gave
    it when it is wrong.
  - A mirror that lies is left at once, and for an hour for other files; one that
    refuses, redirects, stops, says nothing for 10 seconds or slows down is left
    for this file. After a `403`, another grant is asked for, once.
  - One that answers `429`, or `503` with `Retry-After`, asks to come back later,
    which is no failure (Annex B.2): it is passed by until then and asked again,
    the server serving meanwhile.
  - From 100 MB, the first three are measured with bytes the file needs anyway,
    and another than the first is kept only when it is twice as fast.
  - A mirror gets the grant and nothing else. When the server gives its `spki`,
    that key is what its certificate must have; otherwise the CA store decides,
    and nobody is asked. A browser cannot check an `spki`: on the web, implement
    `SourceTransport` and refuse a mirror that has one.
  - `downloadPackageVia`, and the `sources` of `downloadAppWithSeeds` and
    `downloadPackageWithSeeds`, read from the same places.

  An installer that takes a file as it comes (§ 22.5) uses `readAppChecked`:
  whole chunks, each checked before it is given. What it installs becomes final
  only once the call is done:

  ```dart
  try {
    await client.readAppChecked(app, sources, install.write);
    await install.commit();
  } on DocumentException {
    // before any chunk: no index to check by, use downloadAppVia
  } on LanternException {
    await install.undo(); // IntegrityException: the whole file is not the document's
  }
  ```
- **While the server is away** (SPEC.md § 27): a server may sign in advance what a
  device may read. With this _permit_, mirrors, and consoles nearby when its owner
  allows it, go on giving games while it is unreachable. Only a token bound to a
  device key (`setToken` with a `SigningKey`) has one:

  ```dart
  // At each refresh of the catalogue; it asks the server once a day at most, and
  // gives back what is kept otherwise
  try {
    kept = await client.permit(kept, platform: 'switch'); // null: this server gives none any more, erase it
  } on LanternException catch (error) {
    if (erasesPermit(error)) {
      kept = null; // the token was revoked, or the account frozen
    } // else keep it: the server is only away
  }
  store.save(catalogue, kept?.toJson()); // both in one write, where the token is kept

  // A file of the catalogue kept, whether the server answers or not
  final from = await client.downloadWithoutServer(
    app,
    kept,
    FileSink('frostline.nsz'),
    Sources(
      sourceTransport: mirrors,
      memory: memory,
      peers: found,
      peerTransport: IoPeerTransport(),
    ),
  );
  ```

  - `KeptPermit.fromJson` reads what was kept, checked again whole: `null` for
    anything else.
  - The server is asked first, always. The permit serves when it cannot be
    reached, says nothing for 10 seconds, or answers `5xx` other than a waiting
    line; an answer such as `404` or `401` is thrown as usual. While a holder
    gives, the server is tried again each minute, and goes on with the file from
    where it stands.
  - The permit's mirrors come first, then two consoles at most, of a private
    network, over HTTPS. One that drips, or asks to wait for longer than
    `ClientOptions.patience`, is left; a slow one alone is cut now and then to try
    the server. A mirror is known by its `spki`, or by the CA store; a console by
    the card its server signed for its certificate, so the user is asked nothing
    and no pin changes (L-27.5-7). Until then it is sent no permit.
  - Each request is signed by the device key for the certificate the holder shows,
    so what a holder receives opens nothing elsewhere. It holds no name, token or
    server address.
  - Sizes, hashes and chunk indexes are the server's own, from the catalogue kept:
    a holder that lies is left, and the next one goes on from the last chunk
    checked. A clock that drifted is put right by the holder's `Date`, once, for
    these requests alone (L-27.6-5).
  - Without anyone to give the file, the server's own error is thrown.
    `readWithoutServer` is the same for an installer, as `readAppChecked`.
- **Static libraries** (SPEC.md § 21): `StaticLibrary.open` reads one from a
  `TransportSource` (a web host) or a `FolderSource` (`io.dart`); `findLibrary`
  tells a server from a static library at an address. A newer `schema` is a
  `NewerSchemaException`, never written over.
- **Peer pinning** (SPEC.md § 19.5 and § 19.6): a `Peer` carries the `spki` it
  announces; `assessPeer` puts a peer's connection in one of six states
  (`PeerState`: known, first sight, unpinnable, changed, downgraded,
  unprotected; the vectors of `peer-pinning.json`). `Sources.trust`
  (`PeerTrust`: its `PeerPins`, and whom to `ask`) decides before a grant
  leaves: a state that asks offers `trustOnce`, `pin` or `refuse`, refuse
  being the default and what a client with no one to ask takes. `IoPeerTransport`
  (`package:lantern_protocol/io.dart`) reads a peer's key after the handshake
  alone and carries a request only over the key allowed. A peer's side:
  `peerReply` and `peerTxt` announce `spki` (required over HTTPS), and
  `peerTxt` its own `uid`.
- **A link between two devices** (SPEC.md § 19.8): two consoles can join each
  other by a radio link of their own, with no router. Its addresses
  (`169.254.0.0/16`) are among a device's networks over HTTPS alone, and only
  while the app says that its user opened or joined one:
  `Sources(…, peerLinks: true)`, for the time of the transfer, lets the client
  ask the link's peers (`downloadVia`, and `downloadWithoutServer` on a
  permit), and `peerReply(…, links: true)` lets a peer answer their datagrams;
  both are off by default (L-19.8-3). A peer that answers plain HTTP there is
  refused without a question, whatever `peerLinks` says, and a `plain` pin is
  neither used nor kept for it (L-19.8-2); `peerReply` throws for `links`
  without `tls`, and a peer without a certificate stays silent to a link's
  devices (L-19.8-1). `peerAddress` says where an address stands
  (`PeerAddress`: loopback, private, link, elsewhere), `peerOverLink` what a
  client does of a peer there, `nearPeer` whether it is one of the device's
  networks, and `blobUrl(…, link: true)` gives a grant's address on a link
  (test vectors: `vectors/peer-links.json`). `isPrivateAddress` is what it
  was: never true on a link. Opening the link itself, on its user's request,
  is the app's.
- **Who a peer is** (SPEC.md § 19.5, L-19.5-4 to 6): a peer's `uid` is the one
  it says itself, the `uid=` of its DNS-SD record or its reply's, never the
  instance name, `name` or the address. `peerFromTxt(…, replyUid)` reads it
  (`peerIdentity`, the vectors of `peer-pinning.json`, `identity`); a record
  whose `uid` is not a UUID in lower case, or that a reply from the same address
  contradicts, leaves `Peer.uid` `null`, and so does a record with no `uid`
  and no reply (an older peer). A reply whose `uid` is not a UUID in lower case is a peer with no `uid`.
  A peer with no `uid` has no pin: the client looks none up and keeps none,
  `assessPeer(identified: false)` says unpinnable (HTTPS) or unprotected (plain
  HTTP) whatever the peer announces, and `PeerAssessment.choices` are `trustOnce`
  and `refuse` only (a `pin` answer is a refusal, L-19.6-10).
- **`min_system`** (SPEC.md § 6.1, Annex A.1): an app may say the oldest system
  it asks of the device, a warning that comes before the download and never a
  `requires` token. `downloadApp`, `downloadAppVia` and `downloadAppWithSeeds`
  (of `Client` and `StaticLibrary`) take the device's `system` version, in the
  profile's numbering (`17.0.2`), and say so through `onSystem` before a byte
  is read, with both versions (`SystemCheck.says`); it answers `false` to stop
  (`SystemTooOldException`). With no `onSystem`, an exact version is refused and
  a floor goes on (L-6.1-8, L-6.1-9). Without `system`, nothing is checked.
  `checkMinSystem` decides with no network, and `systemVersionFromPacked` reads
  a Switch `RequiredSystemVersion` (the vectors of `min-system.json`). A
  `min_system` the model cannot read (an `exact` that is not a boolean) is read
  as none, so the app is installed as it would be without the field.
- **Discovery** (SPEC.md § 14): `discover` and `discoverPeers` over a
  `Datagram` (`UdpDatagram` in `io.dart`), and DNS-SD over mDNS, IPv4 and IPv6
  (`browse`); what is not understood is ignored and nothing reads beyond its
  buffer.
- **On the Dart VM** (`package:lantern_protocol/io.dart`): `IoTransport`,
  over `dart:io`'s `HttpClient`, with the server's key pinned (SPEC.md § 5.3:
  checked as the handshake ends, before a byte of the request is written;
  `verify: false` shows the key of a server no CA vouches for, so that a client
  pins it), and `FileSink` (`<path>.part`, renamed on commit).
  `example/read_library.dart` reads a library with them; CI runs it.
- **On the web** (`package:lantern_protocol/web.dart`): `FetchTransport`, over
  the platform's `fetch()` (Flutter web, a browser, Node). It follows no
  redirect (a redirect is an `UnexpectedResponseException`), sends no cookie
  and no cached answer, cuts an answer that is silent past the client's
  timeout, and reads the body as it arrives. A browser cannot pin a key and
  tells a page nothing of the one it used (`Response.spki` is null): it is
  HTTPS to a server whose certificate the browser's authorities vouch for;
  pinning a server on the local network is `IoTransport`'s, off the web. The
  browser also applies CORS: a server answering a page of another origin must
  allow it and expose the headers the client reads (`Repr-Digest`,
  `Content-Range`, `Retry-After`, `Date`). The signing key is asynchronous
  (`SigningKey`), in pure Dart on the web too. `IoTransport` and `dart:io` are not for the web.
- **The server** (`package:lantern_protocol/server.dart`, not for the web): a
  `LanternServer` over a `LanternLibrary` the application implements
  (`MemoryLibrary` holds apps and their bytes for demos, tests and small
  servers). It answers a `ServerRequest` with a `ServerReply`, listens to
  nothing and reads no clock but the one it is given. It serves the family
  `library` (the handshake, the apps with their sealed cursors, `missing`, the
  files with ranges and `Repr-Digest`), `titles` (one by one or many at once, the
  images a title shows, the title changes), `changes` (the apps added and
  removed, by a sealed token of the library's journal), `sections`, `homebrew`
  (the pages, the entry with its manifests, the updates) and `cheats` (the sets,
  their text and, to a token that holds `cheats.write`, writing, replacing and
  deleting them), each leaving out what the caller's rating cap hides (§ 5.6),
  and a `MemoryLibrary` that holds them all (`addTitle`, `addHomebrew`,
  `addCheat`, `addSection`, `addMedia`, and the journal that `changes` reads, in
  memory or in a `ChangeLog` that outlives the server).
  Given accounts (`ServerAuth`), it also keeps what belongs to them: `saves`
  (SPEC.md § 9: a backup in one request, or an upload in chunks that survives a
  lost connection, kept ten to a title by default, a zip that is checked or,
  for `encrypted_saves`, an encrypted backup kept as it comes) in the
  `SaveStore` of `ServerOptions.saves` (`MemorySaves` for the tests, `FileSaves` of `lantern_protocol_sqlite` to keep them),
  with what each was made from where that store is a `SaveLineageStore` (both
  are): `parents` and `sealed` given back, a head and each device's newest
  never dropped to make room, `limits.save_lineage` said (§ 9.6); a store of
  your own that is only a `SaveStore` works as before, without them. Whatever
  the store, an account's backups take `SaveLimits.total` bytes at most (2 GiB
  by default, never below `size`): `413` beyond,
  `requests` (§ 11) in a `RequestStore` (`MemoryRequests`) and the family
  `admin` (§ 5.7: accounts, devices, pairings waiting, invitations and the
  requests of every account) over an `AccountAdmin` (`MemoryAccounts` is one),
  with invitations a device pairs with (§ 5.5) and `deleteAccount`, which
  erases an account's devices, backups, its apps' own ones, requests, activity,
  messages, telemetry, sync data and events together. Every account also sees its own devices (`account`, § 5.8: their
  names, renaming, signing out, a frozen account's device too; a device's key
  and address are never shown) and, given an `ActivityStore`
  (`ServerOptions.activity`, `MemoryActivity`), what they did, for
  `activityDays` days (0 to 90, 30 by default), which it erases when it likes.
  Given a `MessageStore` (`ServerOptions.messages`, `MemoryMessages`), it
  exchanges `messages` with the administrators (§ 5.9), within
  `MessageLimits`; `writeMessage`, `messagesOf`, `everyMessage` and
  `messageCounts` are for the server's own pages, `revokeDevice` and
  `activityOf` too. `ServerOptions.messageParts` says what the administrators may
  put beyond a text: `MessageParts()` is everything (the level `quiet`, displays,
  text in blocks, an image, buttons, who saw it), `MessageParts.none()`, the
  default, a text alone. `setMessageParts` changes it while the server runs: a
  part turned off leaves every message, those written before included, and
  turning `views` off erases what was seen. `keepMessageImage` and
  `messageRecipients` are for the server's own pages. A `MessageStore` of the
  application's own has these methods to add (`answer`, `saw`, `recipients`,
  `keepImage`, `targets`, `untarget`…, and what `add` is given).

  Given an `AppBackupStore` (`ServerOptions.appBackups`, `AppBackupOptions`), it
  keeps the apps' own backups (`app_backups`, § 9.5), which it cannot read, for
  the accounts that hold the scope. It is `AppBackupsMode.off` until the owner
  says `open`; `closed` takes no new one, and still lists, gives and erases those
  kept. `LanternServer.appBackupsMode` changes it while the server runs.
  `AppBackupLimits` says the largest one (8 MiB; up to 64), how many are kept for
  one homebrew, platform and device (10, the oldest dropped) and what one account
  keeps in all (256 MiB, refused beyond). `MemoryAppBackups` loses them at a
  restart; `FileAppBackups`, of the package `lantern_protocol_sqlite`, does not.
  `AppBackupOptions(parts: AppBackupParts.optional)` (or `proposed`,
  `required`) asks what each backup holds, and `setAppBackupParts` changes it
  while the server runs; without it, the server takes none of it and erases what
  its store kept, at start too. A store of your own now has `forgetParts()`.

  `ServerOptions.services` says what the owner proposes or requires of
  `app_backups`, `saves` and `groups` (§ 5.12; `groups` is never required), `{'saves': ServiceLevel.proposed}`, each
  optional by default; `LanternServer.services` changes it while the server
  runs. It is said to every caller in the handshake's `asks`, only for a
  service that is offered and takes new ones. A pairing that asks the scope of
  a required service without naming it in `agreed_services` gets `403`
  `agreement_required`, an invitation's too, which is not spent;
  `PendingPairing.agreedServices` is for your approval page, and
  `/v1/admin/pairings` lists it. A paired device is never held for a service.
  `SaveOptions(savesNew: false)`, or `LanternServer.savesNew`, takes no new
  save and still lists, gives and erases those kept (§ 9.1).

  Given a `TelemetryStore` (`ServerOptions.telemetry`, `MemoryTelemetry`), it
  keeps the consoles' `telemetry` (§ 5.10) for the accounts that agreed. It is
  off until the owner names a use in `ServerOptions.telemetrySettings`:
  `TelemetrySettings(uses: ['view', 'statistics', 'history'])`, whose fields say
  the sections, the days an entry is kept (180), those of its history (365;
  `null`: no limit), the size of a document and the entries of one account. A
  document is kept only for the uses and the sections both announced and agreed
  to, the last in place of the one before. Stopping erases at once: one use, one
  section, one app of a console, or everything; so do a sign-out, the end of the
  account and the owner's withdrawing of a use or a section.
  `LanternServer.telemetry` is for the server's own pages:
  `entries(use: 'statistics')` and `document(key, use: 'statistics')` give
  nothing to a use that is not in effect; `setSettings` changes the settings
  while the server runs, and `sweep`, called once a day, erases what is too old.
  With the use `messages`, those pages may choose by it whom to write to
  (§ 5.9), and by nothing else:

  ```dart
  final records = server.telemetry!;
  final old = <StoredTelemetry>[];
  for (final e in await records.entries(use: 'messages')) {
    final said = await records.document(e.key, use: 'messages');
    if (said != null && runsAnOldSystem(said)) old.add(e); // your own condition
  }
  final sent = await server.writeToConsoles('System 23.0.1 is out.', old,
      clientId: keptWithTheDraft); // one an account
  ```

  Each message says that it was chosen, and for which consoles of its account. A
  console that stopped since it was chosen, or agreed anew, is left out: compare
  what was sent with what was asked. Whenever the use stops, by its user, by a
  sign-out, by its age or by the owner, the messages kept name the console no
  more (L-5.9-51). A message posted to the route with `targeted` or `targets` is
  refused (L-5.9-49).

  With the use `rankings`, the server makes the most played, rising, most
  installed and most downloaded games, as sections of the library (§ 6.5):

  ```dart
  final server = LanternServer(library, ServerOptions(
    // … with `auth`, and `activity` for the most downloaded
    telemetry: telemetry,
    telemetrySettings: const TelemetrySettings(
      uses: ['view', 'rankings'],
      rankingsAccounts: 5, // from how many accounts a game is ranked: 1 or more
      rankings: ['most-played', 'rising', 'most-installed'], // all by default
      unranked: [('switch', '0100ABCD00010000')], // games the owner leaves out
    ),
    rankingTitles: {
      'most-played': {'en': 'Most played', 'fr': 'Les plus joués'},
    },
  ));
  final rankings = await server.rankings(); // every Monday (UTC)
  ```

  A game counts the accounts that agreed to it, one each whatever their consoles,
  over the four weeks that are over, and is ranked from `rankingsAccounts` of them
  (5 by default). No list says how many, or who. The count is kept with the
  telemetry and made once a week, by whoever asks first: call `server.rankings()`
  on Mondays, since the activity, kept for `activityDays`, may no longer hold what
  the most downloaded need (they also ask for the use `downloads`). Raising the
  number counts again at once; lowering it asks the users again, and counts only
  those who agreed to it. A list has 3 to 20 games of the library, of which a
  caller gets those it may see; under 3, it has none. Only accounts get them, even
  where the library is public, and a ranking that the library gives by itself is
  left out. Turning the use off erases the lists; what a person stops is out of
  the next count. `countRankings` is the rule alone, without a store. A
  `TelemetryStore` of the application's own keeps the lists with `rankings` and
  `keepRankings`, and the number each user was told with
  `StoredTelemetry.rankingsAccounts`.

  The section `transfers` (what slows a console's downloads) is asked for with the
  others unless `TelemetrySettings.sections` leaves it out, and no history holds
  it (L-5.10-64).

  Nothing of a document is said in an error. An expired token, or one your
  `Tokens` no longer lists, is a device gone: what it sent is erased, so its list
  must not come back empty when it only failed.

  **What the server asks for** (L-5.10-65 to L-5.10-83):
  `TelemetrySettings.required` names the sections and uses without which no
  device uses the server, and `proposed` those an app may show as already
  chosen, saying that the server proposes them. Both are empty by default, so
  every choice is optional and nothing is ticked, until the owner sets them:

  ```dart
  await server.telemetry!.setSettings(
    TelemetrySettings(
      uses: const ['view', 'statistics', 'history'],
      // With one of view, statistics, messages and rankings at least
      required: const ['system', 'view'],
      proposed: const ['play', 'statistics'],
      // The devices paired by then keep their access until then (Unix seconds)
      heldFrom: DateTime.utc(2027, 1, 12).millisecondsSinceEpoch ~/ 1000,
    ),
  );
  await server.heldDevices(); // those that no longer share what is required
  ```

  The handshake then gives `asks` to every caller. A pairing request whose
  `agreed` lacks a required use gets `403` `agreement_required` and no code,
  before an invitation is spent, and never for a section, which an app may not
  read. A device that sent an entry without what is required, or none within a
  day of its pairing, is **held**: the same `403` on every route but the
  handshake, the account's and telemetry's, until it sends a document that
  meets it; nothing is erased nor revoked, a token without the scope `account`
  is never held, and what is only proposed holds no one. `server.held(caller)`
  and `server.heldDevices()` say who is, for the server's own pages;
  `telemetryAsked`, `lackingUses`, `meetsRequired` and `heldToRequired` are the
  rules, without a store. An app that does not know `asks` cannot pair with a
  server that requires something: say so next to the setting. A box ticked in
  advance is no consent in European law, nor is access that depends on one:
  these two settings are the owner's to decide.

  **Where a pairing stands** (L-5.2-19, L-5.2-20): a poll that waits answers
  `202` with `{state, expires}`. The server's own page turns the state to
  `seen` once a signed-in user has given the code, and shows what the device's
  user agreed to and the time left; a page of the application's calls
  `sawPairing(id)` for the first, reads `PendingPairing.agreed` for the second
  and `pairingLeft(id)` for the third, to count down the same time as the
  device. A pairing that was refused or that expired answers `410` with
  `pairing: refused` or `expired` for as long as a code lives; one that was
  collected says nothing.

  Give the scopes `account` and `messages` to the accounts
  that should have them; a device paired before asks for them by pairing again.
  A `Tokens` of the application's own implements `update` (the device's name,
  its app, when it last came), which must not bring back a token revoked
  meanwhile. A `TokenRecord` that is `suspended` is a device its server's owner
  holds back: it stays paired, and is answered as a frozen account's would be.
  Its key is not paired again while that lasts, by an approval (`409`
  `conflict`) or by an invitation (`403` `account_frozen`, the invitation not
  spent), even after it signed out: a `Tokens` that also implements `Holds`, as
  `MemoryTokens` does, then holds the key (`holds()`, `releaseHold()`).
  Deleting the account, or revoking a device still paired, ends it.

  A suspension may say why (§ 5.11): `suspendUser('lea',
  AccessSuspension(reason: 'Back on Monday.', language: 'en', until: seconds))`
  (`SuspensionAdmin`, which a store of accounts implements beside
  `AccountAdmin`; without it a `suspension` given to the administration API is
  a 409), and for one device `TokenRecord.suspension` or `setSuspended`. The
  handshake gives it to the one suspended (`account.suspension`, `of`
  `account` or `device`), the reason is also the `detail` of their
  `account_frozen` errors, and the suspension ends by itself at `until` (ask
  `frozen` and `suspended`, which know). Their messages stay open
  (`messages: false` closes them), with no button but `answer` and `link`;
  nothing else does. Write in `reason` only what that person may read. The
  administration API takes and gives the same `suspension`.

  `ServerOptions.about` (`ServerAbout`: who runs the server, a text in
  one or several languages, an icon, a site, the account's page) is given to
  every caller, with or without a token: put in it only what may be public;
  `motds` gives the message of the day in several languages. A `MemoryLibrary`
  reads the console each homebrew program states and keeps the `consoles` and
  `console_packages` given. CORS for the
  origins it is told (SPEC.md
  § 2.5), HSTS, gzip, and, given a `ServerAuth` (the accounts and tokens the
  application keeps, `MemoryAccounts` and `MemoryTokens` for the tests), the way
  to a token: pairing (code, poll address, the page where a person types the
  code and, where the application signs them in (`Approver`), approves; limits
  per address; `approvePairing`, `refusePairing`), tokens kept as hashes, bound
  to a device key, and the signature of every request they carry checked in the
  order of § 5.4. A server remembers `ServerAuth.nonceLimit` signed requests
  (200,000 unless told): one key may hold a tenth of them, and one network, an
  IPv4 address or an IPv6 /64, a quarter or `ServerAuth.nonceNetworkLimit`; past
  any, `429 slow_down`. Without a `ServerAuth` it serves everyone and refuses a token
  with 401. What listens is `server_io.dart` (`serve`, over `dart:io`) or
  `shelf.dart` (`lanternHandler`, for a shelf application); TLS is the
  application's. `example/serve_io.dart`, `example/serve_shelf.dart` and the
  demo (`example/demo_server.dart`, over a fictional library) show them, and CI
  runs the specification's conformance suite against the demo, in the tests and
  as a program (Lantern Core with titles, homebrew and cheats), and, with a
  device paired and the scopes of a household, over the families of accounts
  (`example/serve_accounts.dart` shows them: an invitation, an admin's token,
  activity and messages). The stores the library brings are in memory. The
  package [`lantern_protocol_sqlite`](sqlite/README.md), apart so that SQLite
  stays optional, keeps in files that survive a restart the accounts with their
  devices and invitations (`SqliteAccounts.open`), the requests
  (`SqliteRequests.open`), the sync data (`SqliteSync.open`), the activity, the
  messages and the telemetry (`SqliteActivity.open`, `SqliteMessages.open`,
  `SqliteTelemetry.open`), the events (`SqliteEvents.open`), the permits
  (`SqliteOffline.open`), the
  changes of a library (`SqliteJournal.open`), and, each in a
  folder, the save backups with their uploads under way (`FileSaves.open`) and
  the apps' own backups (`FileAppBackups.open`), all in the Python stores' own
  format. To keep them elsewhere, a server implements the interfaces over its own
  storage: every field of a
  `TokenRecord`, a `StoredRequest`, an `UploadSession` and an
  `AccountInvitation` is given to its constructor, so it can make again what it
  reads. Give them all: an `expires`, a `key` or a `ratingCap` left out gives a
  device more than was approved.
  Past the library and the accounts, the server also offers `events` (SPEC.md
  § 18: the stream `GET /events` and the long poll `GET /changes?wait=`, each
  event seen only by a caller whose scope and rating cap allow it, once
  `ServerOptions.events` turns them on; `EventOptions.store` says where they are
  kept, in memory by default, and `ServerOptions.secret`, the same each time,
  makes their ids hold after a restart; `LanternServer.emit` adds an
  event of the application's own, `shutdown` ends the streams with `shutdown`),
  `peers` (§ 19: the signed grants, from a seed or a key it draws), `sync`
  (§ 20: the collections of an account, merged item by item, over a `SyncStore`
  that `MemorySyncStore` implements) and `deltas` (§ 22: the chunk indexes a
  `MemoryLibrary` cuts with `addChunkIndex`; `fixed: true` cuts by
  `lantern-fixed-1` (§ 22.4), in one read of the file, which is enough to check
  what a mirror sends, while `lantern-cdc-1` finds far more of what a device
  already holds). Answers are coded in br, zstd or
  gzip, the client's choice. `server_io.dart` also has the two answers of
  discovery (§ 4.1): `DiscoveryResponder` (UDP 47115, local addresses only, ten
  replies a second at most to an address) and `DnssdAdvertiser`
  (`_lantern._tcp`, with probing, announcing and goodbyes), and `io.dart` the
  generator of static libraries (§ 21): `exportStatic(library, folder, uid:,
  name:)`, which the specification's suite then checks (`--static`). The
  conformance suite passes against the demo at every level, anonymous and
  paired, with discovery asked for. A stream that the client closed is noticed at
  the next heartbeat when it runs over `shelf`.
  `PeersOptions.sources` names the mirrors of a grant (§ 19.7):

  ```dart
  PeersOptions(
    seed: seed, // for grants alone
    sources: (q) => spread([ // the least busy first, and not the same one for everybody
      for (final m in mirrors)
        if (m.checked.contains(q.sha256)) // only one that holds these bytes and checked them
          GrantSource(url: '${m.url}/v1/blobs/sha256/${q.sha256}', spki: m.spki, load: m.load),
    ], q),
  )
  ```

  The server keeps eight at most, leaves out an address or an `spki` that is not
  one (`onError` is told), and names a private address to a caller of a private
  network alone, by `ServerRequest.remote` (behind a proxy, name it: see below).
  A function that throws costs no
  grant. This library has no mirror program; `python -m lantern.peer --mirror` is
  one.
- **Saying what slows a file** (SPEC.md § 6.7), with `ServerOptions.pace`:

  ```dart
  ServerOptions(
    // …
    pace: (q) { // sha256, size, address, account, deviceId
      // only what is true of these bytes: a limit not reached slows nobody
      if (limits.slows(q.account)) {
        return Pace.limited(on: PaceOn.account, endsIn: limits.left(q.account));
      }
      return downloads.many ? const Pace.busy() : null;
    },
  )
  ```

  The server sends it as `Lantern-Pace` with the bytes of a file, never with a
  `HEAD`, shows it to the pages of `corsOrigins`, and tells whose limit it is to a
  caller with a token alone. It holds nothing back: the limit is your
  application's. Slow the bytes rather than refuse them; to have a client come
  back later all the same, throw a `ServerProblem(429, 'slow_down', 'Later.')`
  with a `Retry-After` in its `headers`. A function that throws anything else is
  told to `onError`, and costs no file.
- **A maintenance** (SPEC.md § 4.4), with `LanternServer.maintenance`:

  ```dart
  server.maintenance.plan(PlannedMaintenance(
    start: DateTime.now().add(const Duration(hours: 1)), // now without it
    end: DateTime.now().add(const Duration(hours: 3)), // without it, a day at most
    texts: {
      'en': 'The shelf moves to a larger disk.',
      'fr': 'Les jeux changent de disque.',
    },
    open: ['events', 'saves'], // what goes on; `peers` leaves the grants, so the mirrors
    spread: const Duration(minutes: 15), // over how long the consoles come back
  ));
  server.maintenance.stop(); // over, or called off
  ```

  Planned, it is announced and closes nothing yet. Then the handshake says it, the
  streams of events hear of it, and what is closed answers `503` with the code
  `maintenance` and a `Retry-After` drawn for each answer. It begins and ends by
  itself, and:
  - the owner is never locked out: everything goes on for the scope `admin`
    (`admin: false` changes it), and `plan` and `stop` are calls of your program,
    which needs no token;
  - the files begun before it go on for `grace` (15 minutes; `Duration.zero` for
    none);
  - `accounts: false` says that the accounts cannot be read, while they are
    restored: a token gets `503`, never a `401` that would have the consoles
    forget it. Nobody is known as an administrator then;
  - a restart forgets it, unless you keep it: `planned?.toJson()` gives what to
    write (`null` once it is over), and `plan(PlannedMaintenance.fromJson(…))`
    takes it back at the next start, with the end it had.

  Each process, and each isolate, that serves has a `ServerMaintenance` of its own
  (`ServerOptions.maintenance` takes one you made): plan it in every one, with the
  same `start`. An application that adds routes, or serves the files itself, asks
  `LanternServer.checkOpen` before it answers, or `checkOpen` of `shelf.dart` in a
  handler: `null`, or the answer to give.
- **A line for the files** (SPEC.md § 25), with `ServerOptions.queue`. Who waits is
  yours to say, and the library decides nothing: it asks your `FileLine` before
  the bytes of an app or of a homebrew, and says what it was told.

  ```dart
  final class Line implements FileLine {
    @override // null when it is served now
    QueuePlace? place(LineCaller caller, LineFile file) =>
        take(caller.key) ? null : standing(caller.key); // QueuePlace(state: queueWaiting, position: …, wait: …, retry: …, keep: …)
    // and look, leave, usePass
  }

  final server = LanternServer(library, ServerOptions(uid: uid, name: 'Fleet shelf', queue: line));
  server.turnCame(callerKey, 60); // a turn has come: its device hears the event `turn`, and need not ask often
  ```

  - `look` answers `GET /v1/queue` and takes no place, `leave` gives a place or a
    turn back, and `usePass` gives `null` when there is no place, or no pass left
    (`409`).
  - `LineCaller.key` names the device, whatever it opens, and holds no address nor
    token; `account` is whose places are served in turn. A device has one place.
  - `LineFile.canWait` is false for a client older than the line: it takes its
    place like another, but its bytes are sent, with `Lantern-Pace: busy`. Holding
    them back until its turn is your application's, in what its library streams, as
    for the pace; so is knowing when an answer ends, which frees a turn.
  - What is refused anyway takes no place, a maintenance included; its time does
    not count in `keep`: `server.maintenance` says when there is one.
  - A line that fails goes to `onError`, and the file is sent. `server.queue` sets
    it, or removes it, while the server runs.
- **One account's devices together** (SPEC.md § 28), with `ServerOptions.groups`
  (`MemoryGroups`, or `SqliteGroups` of `lantern_protocol_sqlite`): accounts with
  the scope `groups` and a token bound to a key leave sealed documents for their
  other devices. The server has no key. It is offered only with encrypted saves,
  and is a service: `services: {'groups': ServiceLevel.proposed}` proposes it.
  `groupsNew: false` (or `server.groupsNew`) closes it to devices that keep
  nothing yet; `server.setGroupsOn(false)` turns it off and erases everything.
  What a device left goes when it signs out or is revoked, and with its account.
- **While the server is away** (SPEC.md § 27), with `ServerOptions.offline`: the
  server signs in advance what each device may read, and mirrors and consoles give
  files on it. It needs accounts and `ServerOptions.peers`, whose key signs
  permits too:

  ```dart
  final server = LanternServer(
    library,
    ServerOptions(
      uid: uid,
      name: 'My shelf',
      auth: auth,
      peers: PeersOptions(seed: seed),
      offline: OfflineOptions(
        store: SqliteOffline.open('offline.sqlite3'), // what it signed, to take it back: never in memory on a real server
        settings: const OfflineSettings(lifetime: 7 * 86400),
        mirrors: (query) => north.of(query), // the mirrors that take permits, each with its spki
      ),
    ),
  );
  // Its owner's switches, while it runs
  server.offlineSettings = const OfflineSettings(peers: true);
  ```

  - A permit cannot be called back from a holder that is cut off too: `lifetime`
    (an hour to 30 days) is the longest that a right taken away can last there.
    Say so where the owner sets it (L-27.7-1).
  - What is withdrawn needs no call of yours. At each request of the family, the
    lists it signed are compared with what each device may read now: a device
    revoked, an account frozen or deleted, a scope or a rating cap, a file hidden
    or removed are found there, and mirrors learn of them within a minute.
  - `OfflineOptions.away` gives the SHA-256 of the files that are away for a
    moment (a disk unplugged), which are not withdrawn for that; it throws while
    the library is being read, rather than withdraw everything.

  Who gives on permits, a mirror or a console that shares, asks a `Holder` before
  each file. The library has no peer server: the route is yours.

  ```dart
  final holder = await Holder.open(HolderOptions(
    uid: uid,
    key: grantKey,
    ask: client.askWithdrawn,
    spki: spki,
    account: kept.says.account, // a console: the devices of its own account alone
    kept: state, // to start again while its server is away
    save: keepState,
  ));
  holder.watch(); // asks each minute what was withdrawn; `stop` ends it

  // GET <base>/v1/blobs/sha256/{sha}, with Lantern-Permit: 403, the same whatever the reason
  final reply = await holder.refuse(request, sha) ?? give(sha);
  reply.headers.set('Date', holder.date); // for a client whose clock is wrong
  ```

  - A console that shares needs HTTPS and its server's card (`shareCard`, asked
    each day: set `holder.card`, and give it at `/v1/offline/cards/{uid}`). It
    stops when its server refuses one, or says in its handshake that consoles
    give no more (L-27.5-9), and says so with `dropCard`.
  - `save` hears what the holder must keep, and `kept` gives it back: started
    again while its server is away, it serves as before, never takes an older
    list and still gives its card (L-27.4-7, L-27.5-10). The server's `uid` and
    grant key, and the console's own `uid` and certificate, are yours to keep
    too.
  - A mirror behind a proxy of the same device that holds the certificate listens
    on loopback, with its name in `HolderOptions.hosts`.
- **Behind a reverse proxy.** The limits of pairing, of event streams and of
  remembered signatures count by address, and behind a proxy every client has
  the proxy's. Name it, and they count a client by its `X-Forwarded-For`
  address, as far as these proxies vouch for it:

  ```dart
  await serve(
    server,
    trustedProxies: ['10.0.0.0/8'], // networks or addresses; none is trusted by default
    secure: true, // when the proxy ends TLS
  );
  ```

  `lanternHandler` takes the same two. Two cases have no limit by network, so
  that a fleet behind a proxy is never locked out: a proxy you did not name,
  when its address is local and it sends `X-Forwarded-For` or `Forwarded` (or
  speaks over a Unix socket), and a named one that does not say who its client
  is. A client's own header never picks its address. What listens in another way
  gives `ServerRequest.remote` and `remoteShared` itself, with
  `TrustedProxies.caller`.
- **The errors** are all a `LanternException` (`DocumentException`,
  `ProblemException`, `PinMismatchException`…); nothing else is thrown on
  purpose.

The core, the client and `FetchTransport` compile for the web too
(`tools/web_smoke.dart` is compiled to JavaScript and run in CI by
`tools/web_smoke_run.cjs`, against a real HTTP server, and fails if it does not
reach its end; `test/web_transport_test.dart` runs under Node with
`dart test -p node`). The server does not (it needs `dart:io`).

## One account's devices together

A household's consoles can tell each other what they know, such as the day's
play time, through the server (SPEC.md § 28, feature and scope `groups`). The
server keeps the latest **sealed** document of each device and reads none: the
key is made from the save key of § 9.4, which the user carries between consoles
by its recovery phrase. Ask for the scope `groups` when pairing with a device
key, and send nothing before the user turned the service on for that server.

```dart
// A background process is given this key alone: GroupKey(homebrew, key, keyId)
final key = await GroupKey.fromSaveKey(saveKey, 'org.example.frostline');
var answer = await client.groupExchange(key.homebrew, since: since);
final deviceId = answer.devices.first.deviceId; // the first one is this one
final seq = nextSeq(last, DateTime.now().millisecondsSinceEpoch ~/ 1000);
answer = await client.groupExchange(
  key.homebrew,
  documents: [
    await key.seal(deviceId, 'presence', seq, groupPresence('5a0c3e11', 60)),
  ],
  since: since,
);
for (final device in answer.devices.skip(1)) {
  for (final entry in device.documents) {
    try {
      final plain = await key.openText(
        device.deviceId,
        entry.name,
        entry.seq,
        entry.sealed!,
      );
      // null: newer or of another form, as absent
      final said = readGroupPlaintext(entry.name, plain);
    } on RefusedBackupException {
      // take nothing of it
    }
  }
}
```

The rules every app shares are `nextSeq`, `takesSeq`, `isAway`, `toResend`,
`judgeMember`, `dayCount` and `readGroupAnswer`, which tells a service
withdrawn from a server out of reach. The library keeps nothing between runs:
what `takesSeq` and `judgeMember` are given is the app's to keep.
`client.groupLeave` erases what this device keeps there, and `client.groupErase`
what every device of the account keeps.

## Post-quantum TLS

`dart:io` uses the TLS library built into the Dart SDK and has no way to choose
the key-exchange groups, so the library cannot ask for the hybrid post-quantum
exchange `X25519MLKEM768` (SPEC.md § 2, `L-2-12`): it depends on the Dart
version. CI found it absent in Dart 3.10.0 (the oldest supported) and present in
Dart 3.14.2. An older Dart falls back to the classical exchange, which still
protects the connection against anyone who cannot break it today; it does not
protect recordings kept to be decrypted later. Pinning a peer's key does not
change that. The test `test/hybrid_tls_test.dart` runs where the SDK offers the
group.

## Working on it

```sh
git submodule update --init          # the specification
cd dart
dart pub get
python3 tools/generate.py            # the classes, after the specification moved
dart format . && dart analyze --fatal-infos && dart test
```

The tests that need a server (the reference server, the malicious one in
`python/tools/hostile_server.py`) run when `LANTERN_PYTHON` names a Python with
the `cryptography` package, and are skipped without it:
`LANTERN_PYTHON=python3 dart test --concurrency=1`. Add
`--coverage-path=lantern.lcov` to see what they cover; CI writes it in the
summary of its newest SDK's tests.

Dart 3.10 or newer. Its cryptography comes from two packages, both pure Dart: [`crypto`](https://pub.dev/packages/crypto) (SHA-256 and SHA-512, by the Dart team) and [`cryptography`](https://pub.dev/packages/cryptography) (XChaCha20-Poly1305, for the encrypted saves). The other runtime dependencies are [`unorm_dart`](https://pub.dev/packages/unorm_dart) (Unicode normalization, for the paths of a manifest), [`shelf`](https://pub.dev/packages/shelf) (only `shelf.dart` uses it), [`libcompress`](https://pub.dev/packages/libcompress) (the server's compressed answers) and [`web`](https://pub.dev/packages/web) (`web.dart`); `lints` and `test` for development.

## Licence

MIT, like the rest of the SDK.
