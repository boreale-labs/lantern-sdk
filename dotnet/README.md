# Lantern for C#

[Lantern](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme) on .NET: the documents of the protocol as typed values, and (being built, a family at a time) a client and a server that mounts on ASP.NET Core.

> [!NOTE]
> **The core and most of the client, not all of it.** There: the documents of the protocol as typed classes generated from the specification's JSON Schemas (each keeps the fields it does not know, and writes them back), a validator of those schemas, the limits of SPEC.md § 13 and a JSON reader that keeps to them, canonical JSON (RFC 8785), the digests (`Repr-Digest`), error answers, rating caps and platform profiles; the device keys and signed requests (Ed25519, RFC 9421, with the strict equation of SPEC.md § 8.4); and a client that finds a server on the LAN, reads its handshake, pairs with it, keeps its token and signs what it sends, over a transport that pins the server's key; and the library's reads (apps page by page as `IAsyncEnumerable`, what is missing, titles, what changed, the shelves) with downloads that resume with a `Range` and are kept only once their size and SHA-256 are right; homebrew (device paths, manifests, the author's signature and its pinned key, where a package writes, what a device can run), cheats, requests, saves (in one request or in resumable chunks, and end-to-end encrypted backups), an app's own encrypted backups, one's own account (its devices, what they did, signing out), telemetry (once its user agreed), messages with the administrators and the administration; and the rest of the client: events (`Events`, a Server-Sent Events stream that reconnects from the last id, and `PollEventsAsync`), mirrors (those a grant names included) and peers with the grants that open them (`GrantAsync`, `DownloadViaAsync`), sync of wishes and installed titles (`Syncer`: merge, consent, generations, `If-Match`) differential downloads (`DownloadWithSeedsAsync`, § 22) and static libraries (§ 21: read from a folder or a web host, and written from a library), all of it run in CI against the specification's vectors and against the malicious test server. And the server: the `library` family (apps, what is missing, files with `Range` and `Repr-Digest`) with its titles, changes (a journal of what was added and removed, with a token to resume from), sections, homebrew (entries, packages, manifests, updates) and cheats (read, and written with the `cheats.write` scope), saves (in one request or in resumable chunks, with their limits; end-to-end encrypted ones too), the apps' own encrypted backups, requests, each account's devices and activity, messages, telemetry, and the administration (users, devices, pairings, invitations, requests, with the rating cap), events (the stream, with its heartbeat, resume and `shutdown`, and the long poll of `changes?wait=`), grants for peers and the mirrors they name, sync (`ISyncStore`) and chunk indexes, with br, zstd and gzip, written without a web framework (`LanternServer`) and mounted on ASP.NET Core by `Lantern.Server.AspNetCore` (`MapLantern`), with stores in memory or on the disk (accounts, tokens, requests, sync, events, the journal of `changes`, activity, messages and telemetry in SQLite files, saves and the apps' backups in folders), accounts and tokens kept as hashes, pairing (the code, the poll that gives the token once, an approval the application makes or its page makes, with the limits on an address), invitations, tokens bound to a device key and the signed requests that check them (§ 5.4), the datagram and DNS-SD announcement of SPEC.md § 4.1 and a demo that reaches Lantern Core +titles +homebrew +cheats without a token and, with a device's token and key, also +saves +requests +account +messages +admin +events +peers +sync +encrypted_saves +app_backups +telemetry +deltas +offline +groups in the conformance suite.

The packages are not on nuget.org yet. Download the `.nupkg` files from [the releases page](https://github.com/boreale-labs/lantern-sdk/releases) into a folder, and add that folder as a source:

```sh
dotnet nuget add source <folder> --name lantern
dotnet add package Lantern.Protocol
```

One version for every language ([RELEASING.md](../RELEASING.md)); each package is attached to its release, attested, with its SBOM. Version 0.5.0 has `Lantern.Protocol` and `Lantern.Server.AspNetCore`; `Lantern.Server.Sqlite` is newer and is not in it.

.NET 10 or later (the LTS). Two dependencies, for what the base class library does not have: `BouncyCastle.Cryptography` (MIT), for Ed25519 and XChaCha20-Poly1305, and `ZstdSharp.Port` (MIT), for zstd. A program that adds `Lantern.Server.Sqlite`, and only that one, also gets `Microsoft.Data.Sqlite` (MIT) and the SQLite it carries ([notices](THIRD_PARTY_NOTICES.md)).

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

A server may have no library of games (SPEC.md § 6), and keep saves or serve homebrew: override `LanternLibrary.HasLibrary` (`new MemoryLibrary(baseUrl) { WithoutLibrary = true }`). `library`, `changes` and `sections` are then at 0, and the files of its homebrew are still served.

## What is there

| Type | What it does |
|---|---|
| `Lantern.Homebrew`, `App`, `Title`, `Problem`… | One class per object of the schemas (`Models.g.cs`, generated by `tools/generate.py`). `FromJson(JsonElement)` checks what it reads and says where it fails (`DocumentException`); `ToJson()` writes it back, with every field it did not know (`Extra`) and every `null` as it came (SPEC.md § 3.2). `Homebrew.EffectiveKind`, `Port.EffectiveAssets` and `EffectiveGenres` read an open vocabulary as the specification says |
| `Lantern.Documents` | The `schema` rule (SPEC.md § 3.2): `Read` and `Parse` give `null` for a document of a newer `schema` (absent, never written back); `RoundTrip` reads any document of the specification by its name |
| `Lantern.Schemas` | `Validate` / `IsValid` check a document against the specification's schema, `Definition` a value against a definition of `common.json`: the writer's strict check, without a dependency |
| `Lantern.Vocabulary` | The vocabularies: genres, scopes, save kinds, error codes (from the schemas), kinds, assets, architectures, families, the forms of ids and words |
| `Lantern.Profiles`, `Lantern.Variants` | Annex A's profiles per platform (id forms, formats, roots, cheat paths, version codes), and which app a client installs and which variant it prefers (SPEC.md § 6.1, Annex B.15), and `Variants.NupFiles`, where a client places a `nup` and in which parts, and `LauncherPlaceable` and `LauncherFiles`, a package placed for a launcher by a client that cannot install (Annex A.1) |
| `Lantern.Ratings` | Rating caps (SPEC.md § 5.6): the age of a rating, `StricterCap`, `HiddenByCap` |
| `Lantern.ProblemException` | A server's error answer, by status (`ProblemKind`); a `code` the library does not know is read by its status alone (SPEC.md § 12) |
| `Lantern.Uid` | A server's `uid`: `IsUuid`, `V4`, `V7` (the random bytes and the clock are the caller's) |
| `Lantern.Limits` | The limits of SPEC.md § 13 (depth, strings, pages, manifests…) |
| `Lantern.LanternJson` | `Load` reads a JSON document within those limits: UTF-8, 16 deep at most, I-JSON (no integer beyond 2^53 - 1, no member name twice, no lone surrogate), strings within their bounds; a `DocumentException` otherwise |
| `Lantern.Canonical` | The canonical JSON of a value (`Serialize`), and a number as ECMAScript writes it (`Number`) |
| `Lantern.Digests` | SHA-256 (`Sha256Hex`, `Sha256` for a stream), and the `Repr-Digest` / `Content-Digest` field (`FormatDigest`, `ParseDigest`, `DigestSha256`) |
| `Lantern.Text` | What a client shows of a server's text: `Clip` to a number of UTF-8 bytes, `Printable` without control characters |
| `Lantern.LanternClient` | A client of one server: `HandshakeAsync`, `OffersAsync`, `SetToken(token, key)`, `PairAsync`, `PollPairingAsync` and `WaitForPairingAsync`, then `AppsPageAsync`, `AppsAsync`, `MissingPageAsync`, `MissingAsync`, `TitleAsync`, `TitlesAsync`, `ChangesAsync`, `TitleChangesAsync`, `SectionsAsync`, `DownloadAsync` and `DownloadAppAsync` (into an `IDownloadSink`: `MemorySink`, or `FileSink`, which keeps a `.part` for the next try). It does no input or output of its own (bytes go through the `ITransport` it is given; the clock and the random bytes are `ClientOptions`), refuses plain HTTP to anything but a loopback address, sends the token and the signature to the server's own origin alone, signs again once with the server's `Date` after `signature_expired` (SPEC.md § 5.4), and notes the deprecations a server announces (`Deprecations`) |
| `Lantern.LanternClient` (contents) | `HomebrewPageAsync`, `HomebrewAsync`, `HomebrewEntryAsync`, `HomebrewUpdatesPageAsync`, `HomebrewUpdatesAsync` and `DownloadPackageAsync` (it checks the manifest and the author's signature before a byte is fetched); `CheatSetsAsync`, `CheatTextAsync`, `CheatAddAsync`, `CheatReplaceAsync`, `CheatDeleteAsync`; `RequestsAsync`, `RequestTitleAsync`, `RequestWithdrawAsync`; `SavesAsync`, `SaveDownloadAsync`, `SaveUploadAsync`, `SaveDeleteAsync` and the resumable upload (`SaveUploadResumableAsync`, or `UploadStartAsync`, `UploadStateAsync`, `UploadChunkAsync`, `UploadAbandonAsync`); `SaveUploadEncryptedAsync`, `SaveUploadEncryptedResumableAsync` (also from a seekable `Stream`, sealed one chunk at a time; the stream is read for the digest, then to send, and must give the same bytes each time, SPEC.md § 9.4 L-9.4-10, as a chunk's nonce is its index alone: `E2e.SealedSource` keeps each chunk's 16-byte tag and throws a `RefusedBackupException` when a chunk seals to another, L-9.4-11), `SaveDownloadEncryptedAsync` (also into a sink and an output `Stream`, a chunk at a time, for large backups); the administration (`AdminUsersAsync`, `AdminDevicesAsync`, `AdminPairingsAsync`, `AdminInvitationsAsync`, `AdminRequestsAsync`, each with its `AllAdmin…Async` and the calls that create, change, approve, decline or revoke) |
| `Lantern.LanternClient` (account and messages) | `AccountAsync`, `AccountDevicesAsync`, `UpdateCurrentDeviceAsync`, `SignOutAsync`, `AccountActivityAsync` and `EraseActivityAsync` (SPEC.md § 5.8); `NewClientId`, `SendMessageAsync`, `MessagesAsync`, `MarkMessagesReadAsync`, `RemoveMessageAsync`, `AnswerMessageAsync`, `MessageImageAsync`, `ShareViewsAsync`, `SaySeenAsync`, and for an administrator `AdminMessagesAsync`, `SendAdminMessageAsync`, `KeepMessageImageAsync` and `AdminMessageRecipientsAsync` (§ 5.9); `All…Async` reads every page. `ServerIconAsync` gives the server's icon once checked, or `null` |
| `Lantern.LanternClient` (an app's own backups) | What a homebrew holds of its user, always encrypted (SPEC.md § 9.5, below): `AppBackupsOpenAsync`, `AppBackupPartsAsync`, `SendAppBackupAsync`, `AppBackupsAsync`, `AllAppBackupsAsync`, `OpenAppBackupAsync`, `ReadAppBackupAsync`, `DeleteAppBackupAsync`, `DeleteAppBackupsAsync` |
| `Lantern.RichMessages`, `Abilities`, `MessageButton`, `TextBlock` | What a message of the server holds beyond its text (SPEC.md § 5.9, below), without input or output: `Abilities.Show` says what to show of it, `ReadRich` and `PlainRich` read its blocks, `MessageButton.Read` a button, `LinkHost` the host of a link, `CheckImage` its image before anything decodes it |
| `Lantern.Transfers`, `Pace`, `PaceHeard`, `MeasuredDownload` | What slows a download (SPEC.md § 6.7, § 5.10, [below](#what-slows-a-download)): `ReadPace` reads a `Lantern-Pace`, `Section` makes the telemetry section `transfers` |
| `LanternClient.Maintenance`, `HandshakeDue`, `MaintenanceRules`, `Lantern.Server.ServerMaintenance`, `PlannedMaintenance` | A maintenance of the server, on both sides (SPEC.md § 4.4, [below](#a-maintenance)): what is closed is not asked for, a file waits and goes on where it stopped, and a server plans, says and ends it |
| `LanternClient.Place`, `QueuePlaceAsync`, `UseQueuePassAsync`, `LeaveQueueAsync`, `QueueRules`, `Lantern.Server.IFileLine` | A line for the files of a server whose bytes are too few for all, on both sides (SPEC.md § 25, [below](#waiting-ones-turn)): a file waits for its turn and begins by itself |
| `LanternClient.PermitAsync`, `DownloadWithoutServerAsync`, `ReadWithoutServerAsync`, `KeptPermit`, `OfflineRules`, `Lantern.Server.Holder`, `OfflineOptions` | Files that go on while the server is away, on a permit it signed in advance, on both sides (SPEC.md § 27, [below](#while-the-server-is-away)) |
| `Lantern.AsksRules`, `PairingPlan`, `AsksScreen`, `PairingProgress` | What a server proposes and requires before a device pairs (SPEC.md § 5.10), and where a pairing stands (§ 5.2, [below](#what-a-server-asks-for-and-where-a-pairing-stands)): `Read`, `Plan` and `PlanOf` say what to ask before the code and what to send in `PairOptions.Agreed`, `PlanServices` and `PlanServicesOf` (`ServicesPlan`, `ServicesScreen`) the same for the [services](#services) and `PairOptions.AgreedServices`; `State` reads a poll, and `Pairing.Progress` is what to show under the code |
| `Lantern.LanternClient` (telemetry), `TelemetryRules`, `TelemetryAgreement`, `TelemetryPlan` | What a console says of itself, once its user agreed (SPEC.md § 5.10, below): `PlanTelemetryAsync`, `SendTelemetryAsync`, `TelemetryAsync`, `AllTelemetryAsync`, `TelemetryEntryAsync`, `StopTelemetryAsync`, `StopAllTelemetryAsync`; the rules, the weeks and the console's id are in `TelemetryRules`, with `RankingOf`, which tells a ranking (§ 6.5) from another section |
| `Lantern.Consoles`, `ServerIcons` | The console a package is made for (SPEC.md § 6.1): `Consoles.Check` (`Unsaid`, `Listed`, `Other`), `Pick` (a homebrew's package for this console), `ProgramConsole`, `ArchiveConsole` and `OfFile` (what a file states); `ServerIcons.Check`, a server's icon checked before it is decoded (§ 4.2) |
| `Lantern.HomebrewRules` | Homebrew's rules (SPEC.md § 8) without input or output: `PathProblem` and `CheckPath` (device paths), `CaselessKey` and `CheckManifest`, `ManifestDigest`, `SignedBytes` and `SignatureOk`, `CheckPackage`, `CheckAuthorPin` (the key pinned at the first install of an `id`), `PlanInstall` (the paths a package writes freely and those it shows first, by the profile's roots), `PackagesFor` (by architecture), `Offer` (what a device can run: offer, warn or refuse, SPEC.md § 8.7) |
| `Lantern.SaveKey`, `E2e` | End-to-end encrypted backups (SPEC.md § 9.4): a save key (its id, recovery phrase and QR text), and `E2e.Encrypt`, `E2e.Decrypt` (every chunk must open and the last must be marked last; a `RefusedBackupException` otherwise), over HKDF-SHA-256 and XChaCha20-Poly1305; given a `homebrew`, the same calls seal and open that app's own backups (§ 9.5); `E2e.AppChunkCount`, `E2e.AppChunkRange` and `AppBackupChunks` open one in part |
| `Lantern.SaveLineage`, `SaveBlock`, `SaveFile`, `SaveConclusion` | Saves between consoles (SPEC.md § 9.6, [below](#saves-between-consoles)): `NewPersonId`, `SealBlock` and `ReadBlock` (`lantern-save-seal-1`), `ContentSha256` and `Conclude` (`SaveVerdict.Same`, `Newer` or `Ask`) |
| `Lantern.HttpTransport` | The `ITransport` over `HttpClient`: no redirect, no content coding, the key of the connection reported with each answer (`Spki`). A key pinned by its SHA-256 (`pin`) replaces the chain, so a changed key fails (`PinMismatchException`) whatever certificate carries it; `verify: false` takes any key and lets the client pin the one it saw at pairing (SPEC.md § 5.3) |
| `Lantern.Pairing`, `Pairings` | A pairing under way (SPEC.md § 5.2): the code, the address to open, the QR text and the short fingerprint of the server's key to show next to them; `Pairings.CheckCode` makes the checks a client makes before it shows anything, `ParseInvitationLink` reads an invitation's link (SPEC.md § 5.5) |
| `Lantern.PeerPinning`, `PinningPeerTransport`, `PeerDiscovery` | Peers' connections (SPEC.md § 19.5, § 19.6): `PeerPinning.Classify` puts a peer in one of six states (`Known`, `FirstSight`, `Unpinnable`, `Changed`, `Downgraded`, `Unprotected`) from its pin (`IPeerPinStore`, `MemoryPeerPinStore`, by the peer's `uid`), its announced `spki` and the certificate it presents; `PinningPeerTransport` (give it as `Sources.PeerTransport`, one per transfer) reads that certificate first, asks through a `PeerPrompt` (trust once, pin, refuse; refuse by default, and with no prompt) and sends a peer nothing, the grant included, until it is allowed. `PeerDiscovery` reads a peer's reply and DNS-SD record (`ReadReply`, `FromTxt`) and writes them for a peer (`MakeReply`, `MakeTxt`), with `uid=` (a lower-case UUID) and, when it speaks HTTPS, `spki`. A peer's `uid` is its reply's or the record's `uid=`, never the instance name, `name` or the address (`PeerDiscovery.Identify`, `FromTxt(…, replyUid)`; L-19.5-4 to 6): a record whose `uid` is not a UUID, or that a reply from the same address contradicts, leaves `Peer.Uid` `null`. A peer with no `uid` has no pin (the store is never asked, nothing is kept), is `Unpinnable` (HTTPS) or `Unprotected` (plain HTTP) whatever it announces, and the `PeerPrompt` is offered trust once and refuse only (`PeerQuestion.Offered`; an answer of pin is a refusal, L-19.6-10) |
| `Lantern.PeerRules.AddressKind`, `OverLink`, `NearPeer`, `Sources.PeerLinks` | Two consoles can join each other by a radio link of their own, with no router (SPEC.md § 19.8). Its addresses (`169.254.0.0/16`) are among a device's networks over HTTPS alone, and only while the app says that its user opened or joined one: `new Sources { …, PeerLinks = true }`, for the time of the transfer, lets the client ask the link's peers, and the consoles of a permit without its server (`DownloadWithoutServerAsync`); it is off by default (L-19.8-3). A peer that answers plain HTTP there is refused without a question, whatever `PeerLinks` says, and a `plain` pin is neither used nor kept for it (L-19.8-2): `PeerPinning.DecideAsync` and `PinningPeerTransport` refuse it before any state (`PeerDecision.Allowed` false, no `Choice`), and `PeerRules.BlobUrl` gives no address for a grant in the clear there. `PeerRules.AddressKind` says where an address stands (`PeerAddressKind.Loopback`, `Private`, `Link`, `Elsewhere`; `null` for a name), `OverLink` what a client does of a peer there (`PeerOverLink.Refuse` or `States`), `NearPeer` whether it is of the device's networks, `IsLinkAddress` the range; `IsPrivateAddress` and `PlainHttpToPeer` are never true there (test vectors: `vectors/peer-links.json`). A `Holder` answers plain HTTP from such an address with its `403`, as from any other device (L-19.8-1). Opening the link itself, on its user's request, is the app's, and so is the listener of a console that shares: this library has no peer server of its own |
| `Lantern.SystemRules`, `SystemOptions`, `SystemTooOldException` | An app's `min_system` (SPEC.md § 6.1): `SystemRules.Check(app.MinSystem, "17.0.2")` says `Ok`, `Warn` (a floor: said, never refused) or `Refusable` (`exact`: the package states the version), with the words to show (`system 18.1.0 or later; this device has 17.0.2`), and `VersionFromPacked` reads a Switch `RequiredSystemVersion`. `DownloadAppAsync`, `DownloadAppWithSeedsAsync` and `DownloadAppViaAsync` (and the static library's) take `new SystemOptions(version, prompt)` and say so before a byte is read (L-6.1-8): with a prompt, `false` stops it (`SystemTooOldException`); with none, an exact version is refused and a floor goes on (L-6.1-9). With no version (or one that is not dotted) nothing is said, as without the field |
| `Lantern.ServerRecord`, `IServerStore` | What a client keeps of a server it paired with: its `uid`, the key it pinned, the token and the device key, which outlives the token (`ForgetAsync` keeps it, `GetKeptKeyAsync` gives it, `PairOptions.Store` sends it again: SPEC.md § 5.4). `MemoryServerStore`, and `FileServerStore`, a JSON file only its owner reads, which keeps the keys it does not know and never writes over a file of a newer `schema` |
| `Lantern.SigningKey`, `Signatures` | A device's Ed25519 key (`Generate`, `FromSeed`, `Sign`, `SignRequest`), the signature base, `Ed25519Verify` (a key or an R of small order, or an S of L or more, never verifies), and what a server checks (`VerifyRequest`, `NonceCache`, `ParseAcceptSignature`) |
| `Lantern.Spki` | A server's key (SPEC.md § 5.3): the SHA-256 of a certificate's `SubjectPublicKeyInfo`, whole and short, read with a small DER reader of its own |
| `Lantern.LanternClient` (network) | `Events` (an `EventSubscription`: read it with `ReadAsync`, which reconnects from the last id, gives up at a refused stream and keeps a `410` resumable) and `PollEventsAsync`; `GrantAsync` (checked against the server's grant key before it is given), `DownloadViaAsync`, `DownloadAppViaAsync` and `DownloadPackageViaAsync` (the mirrors the grant names, then peers, then the file's own mirrors, then the server, each checked by size and SHA-256 and given none of the server's credentials, in `Sources`; [below](#mirrors-that-ask-for-a-grant)); `ReadAppCheckedAsync`, for an installer that takes a file as it comes (§ 22.5); `Syncer(state)`, with `InfoAsync`, `PullAsync`, `PushAsync` and `DeleteAsync` (nothing leaves the device without the user's consent kept in `SyncState`); `DownloadWithSeedsAsync`, `DownloadAppWithSeedsAsync` and `DownloadPackageWithSeedsAsync` (the chunks the device already holds are reused, the others read as ranges, from the same places when given `Sources`, and the file is read whole when anything fails) |
| `Lantern.StaticLibrary`, `StaticLayout`, `FolderSource`, `HttpStaticSource` | A static library (SPEC.md § 21): a library served as files, with no server. `StaticLibrary.OpenAsync(source)` reads its handshake; `AppsAsync`, `TitlesAsync`, `TitleAsync`, `HomebrewAsync`, `HomebrewEntryAsync`, `CheatsAsync` and `CheatTextAsync` read its pages (a chain that does not run `1, 2, 3…`, a `file` that leaves the root or a newer `schema` is refused); `MissingAsync` and `HomebrewUpdatesAsync` compute what a server would answer (L-21.3-2); `DownloadAsync`, `DownloadAppAsync`, `DownloadPackageAsync` and the `…WithSeedsAsync` ones check size and SHA-256 before a sink commits. `FolderSource` (a link out of the folder is refused) and `HttpStaticSource` (no credential, no redirect, `Accept-Encoding: identity`) are the sources; `StaticLibrary.FindLibraryAsync(address, transport)` tells a server from a static library (L-21.3-3) |
| `Lantern.Server.StaticExport`, `StaticWriter` | `ExportStaticAsync(library, folder, uid, name)` writes a `LanternLibrary` as a static library: pages, titles, homebrew with manifests, cheats, files named by their SHA-256 and chunk indexes, the handshake last; it replaces the earlier export's `lantern.json` and `v1/` and nothing else |
| `Lantern.ServerDiscovery` | Finding servers on the LAN (SPEC.md § 4.1): the datagram (`DiscoverAsync`), a reply (`ReadReply`), a DNS-SD record (`FromTxt`, the program's own mDNS library browses `_lantern._tcp`), `DirectedBroadcast`. A hint only: trust comes from TLS and pairing |
| `Lantern.Server.LanternServer` | A server of one library, with no web framework: `HandleAsync(ServerRequest)` gives a `ServerReply` (handshake, `apps`, `apps/missing`, `files/{id}` with `Range`), with ETag and `304`, gzip, CORS, HSTS, cursors sealed by HMAC and errors as `application/problem+json`. `ServerOptions` carries its identity, limits, clock and random bytes; `LanternLibrary` is what it serves (`MemoryLibrary` keeps apps in memory) |
| `Lantern.Server.ServerAuth` | How the server knows who calls (`ServerOptions.Auth`, none by default: the library is then served to everyone and a token is a `401`): `IAccounts` and `ITokens` (`MemoryAccounts` and `MemoryTokens`, or `SqliteAccounts` for both; a token is kept by its SHA-256, `TokenStore.Hash`; `TokenRecord.Suspended` holds a device back as if its account were frozen), `Public`, `BearerOnly` (`false` asks every token to be bound to a device key), `Skew`, `TokenLifetime`, the limits on pairing (`PairRate`, `PairAttempts`, `PairInterval`, `PairExpires`), `Admin` (`IAccountAdmin`: the invitations a device pairs with, SPEC.md § 5.5) and `Approver` (`IApprover`: who is signed in on the pairing page, `PairPath`) |
| `LanternServer` (pairing) | `PendingPairings`, `PairingByCode` (a wrong code counts against the address), `ApprovePairingAsync` (narrowed by what the device asked, what the approver gives and what the account holds), `RefusePairing`, and `SawPairing` and `PairingLeft` for what a device shows [while it waits](#what-a-server-asks-for-and-where-a-pairing-stands): no password goes through the server's routes, the application approves, or its `IApprover` lets the page do it |
| `LanternServer` (account and messages) | With `ServerOptions.Auth`, any device reads its own account; `Activity` (`IActivityStore`, `MemoryActivity`) and `ActivityDays` keep what its devices did, `Messages` (`IMessageStore`, `MemoryMessages`) and `MessageLimits` carry messages with the administrators, and `MessageParts` what these may put beyond a text. `WriteMessageAsync`, `EveryMessageAsync`, `MessageCountsAsync`, `SetMessagePartsAsync`, `KeepMessageImageAsync`, `MessageRecipientsAsync`, `WriteToConsolesAsync` (to those chosen by telemetry, below), `NoteActivityAsync`, `ActivityOfAsync` and `RevokeDeviceAsync` are for the application's own pages |
| `LanternServer` (saves, requests and sync) | `ServerOptions.Saves` (`SaveOptions`: an `ISaveStore`, or `ISaveLineageStore` to keep lineage, `MemorySaves` or `FileSaves`, and `SaveLimits`), `ServerOptions.Requests` (`IRequestStore`, `MemoryRequests` or `SqliteRequests`) and `ServerOptions.Sync` (`ISyncStore`, `MemorySyncStore` or `SqliteSync`) each open their family to the accounts that hold its scope |
| `LanternServer` (the apps' own backups) | `ServerOptions.AppBackups` (`AppBackupOptions`: an `IAppBackupStore`, `MemoryAppBackups` or `FileAppBackups`, a mode, `AppBackupLimits` and what it asks each to say it holds) keeps what the server cannot read; `LanternServer.AppBackupsMode` and `SetAppBackupPartsAsync` change these while it runs (below) |
| `LanternServer` (telemetry) | `ServerOptions.Telemetry` (`ITelemetryStore`, `MemoryTelemetry`) and `TelemetrySettings` keep what the accounts' consoles say, for the uses the server's owner names; `LanternServer.Telemetry` (`TelemetryRecords`) reads it by use, changes the settings and erases (below); `RankingsAsync` gives the week's rankings of the server's games, which are sections for its accounts |
| `Lantern.Server.ServerAbout`, `ServerText` | What the server says of itself (SPEC.md § 4.2, `ServerOptions.About`): who provides it, a text in one or several languages, a square icon, a website, the page of the accounts; checked when the server is made |
| `Lantern.Server.DiscoveryResponder`, `DnssdAdvertiser` | The server's announcement (SPEC.md § 4.1): the UDP datagram on port 47115 (it answers local addresses only, and not more than five a second), and the DNS-SD records of `_lantern._tcp` (probe, announce, conflict, goodbye) written to the wire by hand |
| `Lantern.Server.AspNetCore` | `app.MapLantern(server)` mounts the server on `/.well-known/lantern` and `<base>/v1/`; the raw request target is read from Kestrel so a percent-encoded id reaches the server as it was sent; `trustedProxies` and `secure` are for a server [behind a reverse proxy](#behind-a-reverse-proxy) |
| `Lantern.GroupKey`, `GroupRules`, `SealedDocument` | One account's devices together (SPEC.md § 28, [below](#one-accounts-devices-together)): the group key, sealing and opening, the rules every app shares, and `LanternClient.GroupExchangeAsync`, `GroupLeaveAsync`, `GroupEraseAsync`, `GroupsOpenAsync` |
| `Lantern.Server.Sqlite` | What a server holds, kept in SQLite files that survive a restart: `SqliteAccounts` (the accounts, their devices and the invitations) for `ServerAuth`, `SqliteRequests` for `ServerOptions.Requests`, `SqliteSync` for `ServerOptions.Sync`, `SqliteEvents` for `EventOptions.Store`, `SqliteJournal` for the changes of a library, `SqliteActivity` for `ServerOptions.Activity`, `SqliteMessages` for `ServerOptions.Messages`, `SqliteTelemetry` for `ServerOptions.Telemetry`, `SqliteGroups` for `ServerOptions.Groups`, `SqliteOffline` for `ServerOptions.Offline` (below) |

```csharp
using Lantern;

using var transport = new HttpTransport(verify: false);   // a LAN server's own certificate: pinned at pairing
var client = new LanternClient("https://192.168.1.20:8443/", transport, new ClientOptions { Platform = "switch" });

var pairing = await client.PairAsync("Lea's Switch", ["library", "saves"]);
Console.WriteLine($"{pairing.Code}  {pairing.Verify}  {pairing.Fingerprint}");   // the user compares the fingerprint

ServerRecord record = await client.WaitForPairingAsync(pairing, new FileServerStore("servers.json"));
Console.WriteLine($"{record.Name}: paired, key pinned {record.Spki}");
```

### What a server asks for, and where a pairing stands

A server's owner may **propose** a choice of telemetry, or **require** it (SPEC.md § 5.10): its handshake says so to every caller in `asks`, before any token. `AsksRules` holds what a client does with it, and does no input or output:

```csharp
string[] reads = ["system", "play"];   // the sections this app can read on its console
var plan = AsksRules.PlanOf(await client.HandshakeAsync(), reads);
if (plan.Why == "older")   // the server requires a choice that this version does not know: no pairing
{
    Say("This app is older than what this server asks: update it.");
}
else if (plan.Screen is { } screen)   // the server requires something: ask before the code
{
    IReadOnlyList<string> accepted = Show(screen);   // the choices accepted; none when its user refused
    plan = AsksRules.PlanOf(client.Hello!, reads, accepted);
}

if (plan.Pair)
{
    var pairing = await client.PairAsync("Lea's console", ["library", "account"], new PairOptions { Agreed = plan.Agreed });
    pairing.OnProgress = Draw;   // Draw(progress): the state and the seconds left, after each poll
    var record = await client.WaitForPairingAsync(pairing, store);
}
```

- `plan.Screen` names the lines: `Required`, marked and locked, under words that say that to refuse one is not to use this server and that refusing sends nothing; `Unread`, the required sections that this app does not read, which are not asked and are no refusal; `Proposed`, which may start at "Yes" and say that the server proposes them; `Optional`, which start at "No" as before; with `History`, `HistoryDays` (`null`: without a limit), and `RankingsAccounts`, to say on the lines of `history` and `rankings`. Nothing is agreed to before the act that closes the screen.
- Where the server requires nothing, `plan.Screen` is `null` and the app asks once paired, as before ([Telemetry](#telemetry)); what the server only proposes is then read with `AsksRules.Read(hello.Asks).Proposed`.
- `PairOptions.Agreed` is sent only to a server that requires something. `PairAsync` throws `NotAgreedException`, and sends nothing, when a required use is not in it (`Why` is `refused`) or when the server requires a choice that this version does not know (`older`): no code is asked for.
- A `ProblemException` of kind `AgreementRequired` (403 `agreement_required`) is a server's own refusal, at the pairing or later on any route when the device no longer shares what is required; its `Asks` is what the server asks for. The app then calls nothing of that server but the handshake, the account's routes and telemetry, says which choice is required and where to agree again, and does not ask by itself. Before a required choice is stopped, say that the server requires it and that the app will no longer use that server.
- `pairing.Progress` is what to show under the code: `State` (`waiting`; `seen` once someone gave the code on the server's page; then `paired`, `refused`, `expired`, or `ended` when the server did not say which) and `Left`, the seconds left to the code, counted by a clock that does not jump from the last time the server said. An older server says neither: the state stays `waiting`, and the count starts from the code's own `expires`. At the end, stop, say which end it was and offer a new code: ask for none without that press.

### Services

A server may propose or require a **service** (SPEC.md § 5.12), `app_backups` or `saves`, in `asks.services`; it may also propose `groups`, never require it. Before it asks for a code, a client asks its user about the required ones that its app offers, and sends what they accepted in `AgreedServices`, beside `Agreed`:

```csharp
var services = AsksRules.PlanServicesOf(client.Hello!, ["app_backups", "saves"]);   // the services this app offers
if (services.Screen is { } wanted)
{
    services = AsksRules.PlanServicesOf(client.Hello!, ["app_backups", "saves"], Show(wanted));   // the services accepted
}

if (plan.Pair && services.Pair)
{
    await client.PairAsync("Lea's console", ["library", "saves"], new PairOptions { Agreed = plan.Agreed, AgreedServices = services.AgreedServices });
}
```

`services.Why` is `refused` or `older` when no code is to be asked for. `PairAsync` throws `NotAgreedException`, and sends nothing, where a required service whose scope it asks is not in `AgreedServices`. A requirement is for pairing alone: nothing holds a paired device. Send nothing for `saves` or `app_backups` before an act of the user for this server, proposed or required. No new save is sent to a server closed to them (`SavesOpenAsync`, `limits.saves_new`).

On the server:

```csharp
var options = new ServerOptions
{
    // …
    Saves = new SaveOptions(new FileSaves("/var/lib/shelf/saves")),
    Services = new Dictionary<string, ServiceLevel> { ["saves"] = ServiceLevel.Proposed },   // optional by default
};
server.SavesNew = false;   // no new save; those kept are listed, given and erased
```

`Services` (which `server.Services` changes while the server runs) is said to every caller in the handshake's `asks`, only for a service that is offered and takes new ones. A pairing that asks the scope of a required service without naming it in `agreed_services` gets `403` `agreement_required`, an invitation's too, and the invitation is not spent. Show `PendingPairing.AgreedServices` on your approval page; the page at `auth.pair_path` and `/v1/admin/pairings` do. `SaveOptions.TakesNew` sets `SavesNew` at the start.

### The account, its devices and its messages

Any active device reads its own account; its devices and what they did ask for the scope `account`, messages with the administrators for the scope `messages` (SPEC.md § 5.8, § 5.9).

```csharp
var pairing = await client.PairAsync("Lea's console", ["library", "account", "messages"], new PairOptions { App = new ClientApp { Name = "Paper Shelf", Version = "2.1.0" } });

AccountDetails me = await client.AccountAsync();   // its name, its state, this device, and the counts its scopes let it read
await foreach (var device in client.AllAccountDevicesAsync()) { }   // Current is true on this one
await foreach (var item in client.AllAccountActivityAsync()) { }    // downloads, backups, requests, sign-ins

string draftId = client.NewClientId();   // kept with the draft: after a cut, the same one again gives one message (L-5.9-8)
await client.SendMessageAsync("Is it coming?", draftId, new MessageOptions { Subject = new MessageSubject { Kind = "title", Platform = "switch", TitleId = titleId } });
Messages page = await client.MessagesAsync();   // the newest first, with Unread
await client.MarkMessagesReadAsync(page.Items[0].Id);   // it and every older one, on every device

bool gone = await client.SignOutAsync();   // false: the access may still exist on the server, tell the user (L-5.8-9)
await store.ForgetAsync(client.Hello!.Uid);   // the store keeps the device key, and only it, for the next pairing with this server
pairing = await client.PairAsync("Lea's console", ["library"], new PairOptions { Store = store });   // the same key: a suspension is not lifted by pairing again
```

A message's size is counted in bytes of UTF-8 (`Handshake.Limits.MessageSize`). Show `Body` and `Author` as plain text, open nothing in them by itself and do nothing because of them (L-5.9-21 to L-5.9-23). `SignOutAsync` forgets the token and the key whatever the answer; erase the `ServerRecord` too, with `ForgetAsync`: the store is the application's. A store of your own keeps the key after `ForgetAsync` by implementing `GetKeptKeyAsync`; without it, the next pairing makes a new one.

A message of the server may hold more than its text: a level, a display, blocks, an image, buttons. `Abilities.Show` says what to show of it from what your app can do: the level, whether it counts in the badge, the display, its blocks or its `Body`, the buttons. A part it does not know is never an error, and the text is always enough:

```csharp
var able = new Abilities { Actions = ["open_title", "link", "answer"] };
await foreach (Message message in client.AllMessagesAsync())
{
    Shown shown = able.Show(message);   // shown.Rich: RichMessages.ReadRich(message.Rich!) gives the blocks
    byte[]? picture = message.Image is { } image ? await client.MessageImageAsync(image) : null;   // checked before anything decodes it; null: show the message without it
    foreach (int i in shown.Actions)
    {
        MessageButton button = MessageButton.Read(message.Actions![i]);
    }
}

await client.AnswerMessageAsync(id, "yes");   // a choice of its button `answer`
```

Before a link opens, ask, with its host (`RichMessages.LinkHost`). `ShareViewsAsync(true)`, only when the user says so, lets the administrators see when a message was seen; `SaySeenAsync` then says it, and sends nothing while the account did not agree. An administrator's app writes the same parts in `AdminMessageCreate` (`Rich`, of which `RichMessages.PlainRich` gives the text of the body, `Display`, `Actions`, and `Image`, which `KeepMessageImageAsync` sends first): they are refused before they are sent when the server does not announce them in `Limits`. `AdminMessageRecipientsAsync` gives whom a message went to and their answers: an account whose `Views` is false does not share what it saw, never show it as "not seen".

On the server, the stores make the families:

```csharp
using var activity = new SqliteActivity("activity.sqlite3");   // the package Lantern.Server.Sqlite
using var messages = new SqliteMessages("messages.sqlite3");
var server = new LanternServer(library, new ServerOptions
{
    Uid = uid,
    Name = "Lea's shelf",
    About = new ServerAbout { Provider = "Lea", Text = "A small shelf.", Icon = File.ReadAllBytes("shelf.png") },
    Auth = new ServerAuth(accounts, tokens) { Admin = accounts },
    Activity = activity,               // or new MemoryActivity(), or your own IActivityStore
    ActivityDays = 30,                 // 0 to 90; its account erases it at any time
    Messages = messages,               // or new MemoryMessages(), or your own IMessageStore
    MessageLimits = new MessageLimits { Size = 2048, PerMinute = 10, PerDay = 100, Kept = 500, Days = 90 },
    MessageParts = new MessageParts(),   // what the administrators may put beyond a text (below)
});
await server.WriteMessageAsync(new AdminMessageCreate { Schema = 1, ClientId = client.NewClientId(), Body = "It arrives on Friday.", User = "lea", Author = "Ada" });
```

`ServerOptions.MessageParts` says what the administrators may put in a message beyond a text: `new MessageParts()` is everything (the level `quiet`, displays, text in blocks, an image, buttons, who saw it), `MessageParts.None`, or nothing given, a text alone. `SetMessagePartsAsync` changes it while the server runs: a part turned off leaves every message, those written before included, and turning `Views` off erases what was seen. An `IMessageStore` of your own has these methods to add (`AnswerAsync`, `SawAsync`, `RecipientsAsync`, `KeepImageAsync`, `TargetsAsync`, `UntargetAsync`…, and what `AddAsync` is given).

**What survives a restart.** A server that remembers everything has a store on the disk for each family:

```csharp
using var accounts = new SqliteAccounts("accounts.sqlite3");   // the accounts, their devices' tokens and the invitations
using var requests = new SqliteRequests("requests.sqlite3");
using var sync = new SqliteSync("sync.sqlite3");               // deletions kept 30 days, or more: retentionDays
using var events = new SqliteEvents("events.sqlite3");
var options = new ServerOptions
{
    Uid = uid,
    Name = "Lea's shelf",
    Auth = new ServerAuth(accounts, accounts) { Admin = accounts },
    Requests = requests,
    Sync = sync,
    Events = new EventOptions { Store = events },
    Secret = secret,                                           // seals the ids of the events: 32 random bytes, kept with the files
    Saves = new SaveOptions(new FileSaves("saves")),           // a folder, in Lantern.Protocol itself
    AppBackups = new AppBackupOptions(new FileAppBackups("app-backups")) { Mode = AppBackupsMode.Open },
    // Activity, Messages and Telemetry as above and below
};
```

- **The files** are those of the Python stores, and of the other languages' where they have the same one: a server written again in another language keeps its own. Each is made readable by its owner alone (on Unix). A link in its place is refused, and so is a file written by a newer version (`StoreSchemaException`), which is left as it is; one of an earlier version gains what it lacks. Several processes may open a new file at the same moment: each waits for the others, about 5 seconds at most. Dispose the stores once the server no longer uses them.
- **`SqliteAccounts`** keeps a token by its hash, never itself; an invitation's code is there as it was shown, since an administrator may see it again. A device goes with its account, and the scopes taken from an account are taken from its devices, for good. `SetRatingCap` gives an account the most it may see, `SetSuspended` holds one device back without unpairing it.
- **A suspended device** is answered as a frozen account (SPEC.md § 5.11). Its key is not paired again while the suspension lasts, by an approval (`409`, `SuspendedKeyException`) or by an invitation (`403`), even after it signed out: the store then holds the key (`IDeviceHolds`: `HoldsAsync`, `ReleaseHoldAsync`; `SqliteAccounts` and `MemoryAccounts` implement it, a store of your own may add it, and without it only the devices still paired are refused). Deleting the account, or the administrator revoking a device still paired, ends it.
- **Why a suspension** (SPEC.md § 5.11): `SuspendUserAsync("mila", new KeptSuspension { Reason = "Back on Monday.", Language = "en", Until = … })` freezes an account with what its devices read, and `TokenRecord.Suspension`, or `SqliteAccounts.SetSuspended(id, true, suspension)`, does the same for one device. The handshake gives it to the one suspended (`account.suspension`, `of` `account` or `device`), the reason is also the `detail` of their `account_frozen` errors, and the suspension ends by itself at `Until` (ask `FrozenAt(now)` and `SuspendedAt(now)` rather than `Frozen` and `Suspended`). Their messages stay open (`Messages = false` closes them), with no button but `answer` and `link`; nothing else does. Write in `Reason` only what that person may read. The administration API takes and gives the same `suspension`; a store of accounts of your own keeps it by adding `IAccountSuspensions`, and without it the API refuses a reason, a date or closed messages rather than drop them.
- **`FileSaves` and `FileAppBackups`** keep a folder each, for one process and one store at a time: an `index.json` and the bytes, those of an upload under way included, which goes on after a restart. The folders are those of the Python library (and, for the apps' backups, of the Dart one). An index of a newer `schema` reads as empty and is never written over: what would be kept is answered `503`. What a rewritten index holds that this version does not know stays there.
- **`SqliteEvents`** keeps the last `EventOptions.Keep` events: a device that comes back with the last id it read gets what it missed. Give `ServerOptions.Secret` the same bytes each time, or the ids from before are refused. Several processes may serve over one file, with the same secret: each sends what the others write, within `poll` (200 ms). The events of a deleted account are erased with it, from the file too.
- **`SqliteJournal`** keeps what `changes` answers from. A library that is a database of its own records each change there (`Record`) and reads them back (`Since`) for its `IJournal`; a `MemoryLibrary` takes it as `journal`. It knows only what is recorded: in a library filled again at each start, give each app the same id every time, and record as `removed` the ones that left meanwhile, or devices keep them listed. Without that, leave the journal in memory: a `since` token from before the restart then gets `410`, from `changes` and from the long poll, and the device reads the library again, once. The stream goes on all the same. Processes that share their events share this file too.
- **What does not**: everything named `Memory…`, which is what a server and a `MemoryLibrary` use unless they are given another.

An application that already has a database implements the interfaces over its own. Every record they hold (`TokenRecord`, `StoredRequest`, `StoredEvent`, `UploadSession`, `AccountInvitation`…) can be made again from what it reads there. `IEventStore` and `IChangeLog` answer at once, without a `Task`, and from any thread. An `ITokens` of your own also has `UpdateAsync` (the device's name and app) and `UsedAsync` (when it last came, once a minute at most).

### One account's devices together

A household's consoles can tell each other what they know, such as the day's play time, through the server (SPEC.md § 28, feature and scope `groups`). The server keeps the latest **sealed** document of each device and reads none: the key is made from the save key of § 9.4, which the user carries between consoles by its recovery phrase. Ask for the scope `groups` when pairing with a device key, and send nothing before the user turned the service on for that server.

```csharp
var key = GroupKey.FromSaveKey(saveKey, "org.example.frostline");   // a background process gets key.Key and key.KeyId alone
var answer = await client.GroupExchangeAsync(key.Homebrew, since: since);   // the first device listed is this one
var deviceId = answer.Devices[0].DeviceId;
var seq = GroupRules.NextSeq(last, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
answer = await client.GroupExchangeAsync(key.Homebrew, [key.Seal(deviceId, "presence", seq, GroupRules.Presence("5a0c3e11", 60))], since);
foreach (var device in answer.Devices.Skip(1))
{
    foreach (var entry in device.Documents)
    {
        var plain = key.OpenText(device.DeviceId, entry.Name, entry.Seq, entry.Sealed!);   // drop what throws RefusedBackupException
        var said = GroupRules.ReadPlaintext(entry.Name, plain);   // null: newer or of another form, as absent
    }
}
```

`GroupRules` holds the rules every app shares: `NextSeq`, `Takes`, `IsAway`, `ToResend`, `JudgeMember`, `DayCount` and `ReadAnswer`, which tells a service withdrawn from a server out of reach. The library keeps nothing between runs: what `Takes` and `JudgeMember` are given is the app's to keep. `GroupLeaveAsync` erases what this device keeps there, `GroupEraseAsync` what every device of the account keeps, and `GroupsOpenAsync` says whether the server takes a new device.

On the server, `ServerOptions.Groups = new GroupOptions(new SqliteGroups("groups.sqlite3"))` (an `IGroupStore`: `MemoryGroups`, `SqliteGroups` or your own) lets accounts with the scope `groups` and a token bound to a key leave sealed documents for their other devices; the server has no key. It is offered only with encrypted saves, and is a service: `ServiceLevel.Proposed` for `groups` proposes it, and it is never required. `GroupOptions.TakesNew` (or `LanternServer.GroupsNew` while running) closes it to devices that keep nothing yet; `SetGroupsOnAsync(false)` turns it off and erases everything. What a device left goes when it signs out or is revoked, and with its account.

### Saves between consoles

A server with `limits.save_lineage` keeps what each backup was made from (`SaveMeta.Parents`, given back as `Save.Parents`) and a block that only the holders of the save key read. `null` says nothing of its line; an empty list starts one.

```csharp
var saves = await client.SavesAsync(titleId);                 // newest first
var mine = saves.SavesValue                                   // one person's, one kind, one slot
    .Where(s => s.Kind == "account" && SaveLineage.ReadBlock(key, s)?.Person == person)
    .ToList();
var concluded = SaveLineage.Conclude(mine, baseId);           // Same, Newer or Ask; write nothing unless the user asks

await client.SaveUploadEncryptedAsync(titleId, archive, key, new SaveMeta
{
    Kind = "account",
    Parents = [.. concluded.Heads.Take(SaveLineage.MaxParents)],   // after a choice: every head shown, newest first
    Block = new SaveBlock { Person = person, Name = "Lea", ContentSha256 = SaveLineage.ContentSha256(files) },
});
```

`person` comes from `SaveLineage.NewPersonId()`, once for each person, never from an account or a console. `Block` is sealed by the upload, which alone knows the SHA-256 of the encrypted bytes. `files` is a `SaveFile(path, size, sha256)` per file, in any order; `Digests` reads a large one as a stream. A full account gets a `ProblemException` of 413 `too_large`: say that the server is full and that its user can erase backups.

`Block` can also name the copy itself (`Copy` and `CopyParents`, 32 lower-case hex digits each, drawn at random when a copy is made), so that it stays the same from one console or server to another. After writing a copy into a console, name it in the next one's `CopyParents`. Sealing keeps the 8 newest and drops the oldest, then the field, rather than pass 1,024 bytes.

On the server, `MemorySaves` and `FileSaves` keep lineage (`ISaveLineageStore`): beyond `SaveLimits.Kept` they never drop a head nor each device's newest backup, and `SaveLimits.TotalSize` (2 GiB, never below `Size`) bounds an account. A store of your own that implements `ISaveStore` alone works as before: `parents` and `sealed` are ignored and `limits.save_lineage` is not said; the bound on an account applies all the same.

### An app's own backups

What a homebrew holds of its user (lists, settings), under the same `SaveKey` as the saves, always encrypted on the device and never read by the server (SPEC.md § 9.5, scope `app_backups`).

```csharp
const string App = "org.example.frostline-notes";   // the app's own homebrew id
if (await client.AppBackupsOpenAsync())   // offered, and not closed to new ones
{
    var header = E2e.NewHeader(key, RandomNumberGenerator.Fill, App);   // drawn anew for each backup
    await client.SendAppBackupAsync(App, E2e.Encrypt(key, content, header, App));
}

var page = await client.AppBackupsAsync(new AppBackupsOptions { Homebrew = App });   // the newest first
byte[] back = await client.OpenAppBackupAsync(App, page.Items[0], key);
```

- `SendAppBackupAsync` takes bytes already sealed, never the content nor the key. It refuses, before anything leaves, what is not sealed so, what is above the server's limit, and a server that offers none or is closed to new ones. After a cut, send the same bytes again, not a new encryption: the server answers with the backup it has.
- `OpenAppBackupAsync` downloads nothing that `key` cannot open, and a backup made for one homebrew opens for no other.
- **What a backup holds** is said only once the user agreed, for this server: `AppBackupPartsAsync` is how it asks (`Optional`, `Proposed`, `Required`, or `None`: offer nothing). Where it asks, say that the server will read the kinds of data and the app's version, name them (L-9.5-27), and ask again once it asks more than when the user answered (L-9.5-29). Then `SendAppBackupAsync(App, sealed, ["activity", "settings"], "1.5.0")`: ids of kinds of data, never a name, a count or a size. At `Required` nothing leaves without them.
- **One part at a time.** `var reader = await client.ReadAppBackupAsync(App, backup, key)` opens the header and the last chunk; `await reader.ReadAsync(offset, length)` then fetches only the chunks that hold those bytes, `reader.Size` being all of them. Where the parts are is the app's format: restore one only once its digest, read from inside the backup, matches (L-9.5-25).
- What only the app can do is the app's: asking its user before the first one and before a restore, and keeping tokens and keys out of it. A device paired before must be paired again to hold the scope.

On the server, `ServerOptions.AppBackups` keeps them for the accounts that hold the scope:

```csharp
AppBackups = new AppBackupOptions(new FileAppBackups("app-backups")) { Mode = AppBackupsMode.Open },
```

`Off` is the default; `Closed` takes no new one, and still lists, gives and erases those kept. `AppBackupLimits` says the largest one (`Size`, 8 MiB; up to 64), how many are kept for one homebrew, platform and device (`Kept`, 10, the oldest dropped) and what one account keeps in all (`Total`, 256 MiB, refused beyond). Erasing an account erases them. `FileAppBackups` keeps them in a folder, `MemoryAppBackups` until the server stops.

`Parts = AppBackupPartsAsked.Optional` (or `Proposed`, `Required`) asks what each backup holds, and `LanternServer.SetAppBackupPartsAsync` changes it while the server runs; without it, the server takes none of it and erases what its store kept, at start too. A store of your own now has `ForgetPartsAsync`.

### Telemetry

What a console says of itself (its system, its installed apps, its homebrew, its play time, how fast it downloads), to a server that asks for it and once its user agreed, each section and each use on its own (SPEC.md § 5.10). `TelemetryRules`, `TelemetryAgreement` and `TelemetryPlan` hold the rules, with no input or output; the client sends nothing outside of them.

```csharp
const string App = "org.example.shelf";   // the app's own homebrew id
kept.Console ??= TelemetryRules.NewConsoleId();   // drawn at random, never from the hardware: keep it
TelemetryAgreement? agreed = kept.Agreement;   // kept as JSON (ToJson, FromJson); null when never asked
var plan = await client.PlanTelemetryAsync(agreed);
if (plan.Ask is { } ask)   // name the server, each section, each use, how long a history is kept, from how many accounts a game is ranked; nothing is ticked beforehand
{
    var (sections, uses) = MyScreen(ask);   // what they accepted; both empty: refused, for good
    agreed = plan.Answered(sections, uses);
    Keep(agreed);
    plan = await client.PlanTelemetryAsync(agreed);
}

if (plan.Send is not null)   // once a day at most
{
    string week = TelemetryRules.WeekOf(new DateOnly(2026, 12, 14));
    var document = plan.Document(new ClientApp { Name = "Paper Shelf", Version = "2.7.0" }, new TelemetryContent
    {
        System = new TelemetrySystem { Model = "switch-oled", Version = "23.0.1" },   // leaves only if its user agreed to it
        Play = new TelemetryPlay
        {
            FirstWeek = week,
            LastWeek = week,
            Titles = [new TelemetryPlayTitles { TitleId = "0100ABCD00010000", Weeks = new Dictionary<string, long> { [week] = 95 } }],
        },
    });
    try
    {
        agreed = agreed!.Taking(await client.SendTelemetryAsync(kept.Console, App, document!, agreed, "switch"));
    }
    catch (ProblemException gone) when (gone.Status == 410)   // stopped from elsewhere: their choice here too, and nothing asks again
    {
        agreed = agreed!.Ended();
    }

    Keep(agreed);
}

await client.StopTelemetryAsync(kept.Console, App, "play");   // one section or use; without it, all of the app's; StopAllTelemetryAsync: everything
agreed = agreed?.Without("play");
```

- `PlanTelemetryAsync` asks for what is new only: a refused section is not asked again, and a longer history than the one agreed to is asked once (`HistoryDays` is `null` for one without a limit). So are rankings of fewer accounts (`RankingsAccounts`), which leave what is sent until they answer: say that every user of the server sees the lists, and at 1 or 2 that others may guess who plays (L-5.10-58). A server that does not announce telemetry gets nothing: `Ask` and `Send` are `null`.
- `Document` leaves out what was not agreed to, says what was refused, and throws a `DocumentException` for what a server would not take. A section left `null` is not known, which is not the same as an empty one; `TelemetryRules.MinutesPlayed` keeps the two apart when reading.
- All of it asks for the scope `account`, sending included: ask for it when pairing. `TelemetryAsync`, `AllTelemetryAsync` and `TelemetryEntryAsync` give back what the server keeps.
- With the use `rankings` alone, only the installed apps and the play time leave. The lists come back in `SectionsAsync`: `TelemetryRules.RankingOf(section)` says which one a section is, for an app that shows it under its own words, and `null` for any other shelf.
- The section `transfers` is [what slows a console's downloads](#what-slows-a-download): a server asks for it with the others unless `TelemetrySettings.Sections` leaves it out, and no history holds it (L-5.10-64).
- What only the app can do is the app's: the screen (L-5.10-6 to L-5.10-8), forgetting the agreement at sign-out, and keeping telemetry out of its own backups.

On the server:

```csharp
using var telemetry = new SqliteTelemetry("telemetry.sqlite3");   // or new MemoryTelemetry(), or your own ITelemetryStore
var server = new LanternServer(library, new ServerOptions
{
    Uid = uid,
    Name = "Lea's shelf",
    Auth = new ServerAuth(accounts, tokens),
    Telemetry = telemetry,
    TelemetrySettings = new TelemetrySettings
    {
        Uses = ["view", "statistics", "history"],   // none by default: off until the owner says what it is for
        Days = 180,
        HistoryDays = null,                         // no limit; 365 by default
    },
});
foreach (var entry in await server.Telemetry!.EntriesAsync(use: "statistics"))   // of the accounts that agreed to that use, and no other
{
    Telemetry? document = await server.Telemetry.DocumentAsync(entry.Key, "statistics");
}

await server.Telemetry.SetSettingsAsync(new TelemetrySettings { Uses = ["view"] });   // later, from the server's own settings
await server.Telemetry.SweepAsync();   // once a day
```

- A document is kept only for the uses and the sections both announced and agreed to; one entry by account, console and app, the last document in place of the one before. The server's own pages read it with a use, which gives nothing to one that is not in effect; without a use is for the account itself.
- `history` keeps what changed from a document to the next, and the play time of the weeks that are over, for the shorter of the owner's days and the days its user agreed to; `StoredTelemetry.HistorySize` says what it weighs.
- Stopping erases, at once: one use, one section, one app of a console, or everything, from any device of the account. A document sent later under an agreement that ended gets `410`. So do a device's sign-out for what it sent last, an account's deletion, and the owner's withdrawing of a use or a section. `SqliteTelemetry` overwrites what it erases, in its file and in its journal.
- What is older than `Days` goes when something is read or sent, and at `SweepAsync`. An entry past `Entries` for one account gets `413`, and none is dropped. Nothing of a document is logged, or said in an error.
- Turned off, the family stays above 0 while something is kept, so that its owner can still read it and erase it.
- **What the server asks for**: `Required` names the sections and uses without which no device uses the server, and `Proposed` those an app may show as already chosen, saying that the server proposes them. Both are empty by default, so every choice is optional and nothing is ticked, until the owner sets them:

  ```csharp
  await server.Telemetry.SetSettingsAsync(new TelemetrySettings
  {
      Uses = ["view", "statistics", "history"],
      Required = ["system", "view"],   // with one of view, statistics, messages and rankings at least
      Proposed = ["play", "statistics"],
      HeldFrom = new DateTimeOffset(2027, 1, 12, 0, 0, 0, TimeSpan.Zero),   // the devices paired by then keep their access until then
  });
  var held = await server.HeldDevicesAsync();   // the devices that no longer share what is required, for the server's own pages
  ```

  The handshake then gives `asks` to every caller. A pairing request whose `agreed` lacks a required use gets `403` `agreement_required` and no code, before an invitation is spent, and never for a section, which an app may not read. A device that sent an entry without what is required, or none within a day of its pairing, is **held**: the same `403` on every route but the handshake, the account's and telemetry's, until it sends a document that meets it; nothing is erased nor revoked, a token without the scope `account` is never held, and what is only proposed holds no one. A setting that does not stand (a choice the server does not offer, one in both lists, a `Required` without a main use) is a `DocumentException`, and changes nothing. An app that does not know `asks` cannot pair with a server that requires something: say so next to the setting. A box ticked in advance is no consent in European law, nor is access that depends on one: these two settings are the owner's to decide. `RequiredTelemetry` holds the rules (`Chosen`, `Lacking`, `Meets`, `Held`), with no input or output.
- **Where a pairing stands** (§ 5.2): a poll that waits answers `202` with `{state, expires}`. An application's own approval page calls `server.SawPairing(id)` once a signed-in user has given the code, which turns the state to `seen` (the page at `auth.pair_path` does it by itself), shows `PendingPairing.Agreed` (what the device's user agreed to of what the server requires) next to the device's name, and `server.PairingLeft(id)`, the seconds left to the code, to count down the same time as the device. A pairing that was refused or that expired answers `410` with `pairing: refused` or `expired` for as long as a code lives; one that was collected says nothing.
- With the use `messages`, the server's own pages may choose by it whom to write to (§ 5.9), and by nothing else:

  ```csharp
  var old = new List<StoredTelemetry>();
  foreach (var entry in await server.Telemetry.EntriesAsync(use: "messages"))
  {
      if (await server.Telemetry.DocumentAsync(entry.Key, "messages") is { System.Version: "22.5.0" })   // your own condition
      {
          old.Add(entry);
      }
  }

  var draft = new AdminMessageCreate { Schema = 1, ClientId = keptWithTheDraft, Body = "System 23.0.1 is out." };
  var sent = await server.WriteToConsolesAsync(draft, old);   // one an account
  ```

  Each message says that it was chosen, and for which consoles of its account. A console that stopped since it was chosen, or agreed anew, is left out: compare what was sent with what was asked. The same `ClientId` again finishes a send that failed midway, and writes nothing twice. Whenever the use stops, by its user, by a sign-out, by its age or by the owner, the messages kept name the console no more (L-5.9-51). A message posted to the route with `targeted` or `targets` is refused (L-5.9-49).

### Rankings

The most played, rising, most installed and most downloaded games, as sections of the library (SPEC.md § 5.10, § 6.5):

```csharp
var server = new LanternServer(library, new ServerOptions
{
    Uid = uid,
    Name = "Lea's shelf",
    Auth = new ServerAuth(accounts, tokens),
    Activity = activity,   // for the most downloaded; without it, the three others
    Telemetry = telemetry,
    TelemetrySettings = new TelemetrySettings
    {
        Uses = ["view", "rankings", "downloads"],   // downloads: for the most downloaded, of who agreed to it too
        RankingsAccounts = 5,                       // from how many accounts a game is ranked: 1 or more, 5 by default
        Rankings = ["most-played", "rising", "most-installed", "most-downloaded"],   // those the owner wants: all by default
        Unranked = [new RankedGame("switch", "0100ABCD00010000")],                   // games the owner leaves out
    },
    RankingTitles = new Dictionary<string, ServerText> { ["most-played"] = "Les plus joués" },   // in English by default
});
Rankings? week = await server.RankingsAsync();   // every Monday (UTC), and for the server's own pages: the lists, whole
```

- A game counts the accounts that agreed to `rankings`, one each whatever their consoles, over the four weeks that are over; it is ranked from `RankingsAccounts` of them. No list, page or error says how many, or who.
- The count is kept with the telemetry (`ITelemetryStore.RankingsAsync`, `KeepRankingsAsync`) and made once a week, by whoever asks first: call `RankingsAsync` on Mondays, or the activity, kept for `ActivityDays`, may no longer hold what the most downloaded need. Raising the number counts again at once; lowering it asks the users again, and counts only those who agreed to it.
- A list has 3 to 20 games of the library, and a caller gets those it may see; under 3, it has none. Only accounts get them, even where the library is public. A section that a library gives with the `kind` of a ranking is left out.
- Turning the use off erases the lists. What a person stops is out of the next count.
- A `SqliteTelemetry` file made before the rankings gains what they need when it is opened.

### Mirrors that ask for a grant

A server may name, in the answer to a file's grant, mirrors that serve it to whoever holds the grant (§ 19.7). With a `SourceTransport`, once the handshake is read, `DownloadAppViaAsync` asks for a grant and tries those first; the server is always the last source, so its own answer is the only error:

```csharp
using var mirrors = new HttpSourceTransport();
var memory = new MirrorMemory(); // what is learnt of the mirrors, for an hour: share one between the clients of a server
await client.HandshakeAsync();
var from = await client.DownloadAppViaAsync(
    app, new FileSink("frostline.nsz"), new Sources { SourceTransport = mirrors, Memory = memory }); // Source.Named, Peer, Mirror or Server
```

- The file is read as ranges of 64 MiB, and each chunk checked by the server's index (`App.Chunks`) before it is written: a mirror that fails costs one chunk, and the next one goes on from there. After a cut, the next call checks the `.part` and reads the rest. A file without an index is checked at its end, and read again without the mirrors that gave it when it is wrong.
- A sink of your own implements `ITruncatingSink` to keep what was checked of a file cut in the middle of a chunk; one that does not is started again.
- A mirror that lies is left at once, and for an hour for other files; one that refuses, redirects, stops, says nothing for 10 seconds or slows down is left for this file. After a `403`, another grant is asked for, once.
- From 100 MB, the first three are measured with bytes the file needs anyway, and another than the first is kept only when it is twice as fast.
- One that asks to come back later (`429`, or `503` with `Retry-After`) is passed by until then, while the next one serves, and is asked again (Annex B.2).
- A mirror gets the grant and nothing else. When the server gives its `spki`, that key is what its certificate must have; otherwise the CA store decides, and nobody is asked.
- Without a `SourceTransport` they are left out. The `…WithSeedsAsync` methods that take `Sources` and `DownloadPackageViaAsync` read from the same places.

An installer that takes a file as it comes (§ 22.5) uses `ReadAppCheckedAsync`: whole chunks, each checked before it is given. What it installs becomes final only once the loop ended without an exception:

```csharp
try
{
    await foreach (var chunk in client.ReadAppCheckedAsync(app, sources))
    {
        await install.WriteAsync(chunk); // valid until the next one
    }

    await install.CommitAsync();
}
catch (Exception)
{
    await install.UndoAsync(); // IntegrityException: the whole file is not the document's
    throw;                     // DocumentException, before any chunk: no usable index, use DownloadAppViaAsync
}
```

On the server's side, `PeersOptions.Sources` names them:

```csharp
var server = new LanternServer(library, new ServerOptions
{
    Uid = uid,
    Name = "My shelf",
    Peers = new PeersOptions
    {
        Seed = seed, // a key for grants alone
        Sources = (query, _) => Task.FromResult(LanternServer.Spread( // the least busy first, and not the same one for everybody
            mirrors
                .Where(m => m.Checked.Contains(query.Sha256)) // only a mirror that holds these bytes and checked them
                .Select(m => new GrantSource { Url = $"{m.Url}/v1/blobs/sha256/{query.Sha256}", Spki = m.Spki, Load = m.Load }),
            query)),
    },
});
```

The server keeps eight at most, leaves out (and tells `OnError`) an address or an `spki` that is not one, and names a private address to a caller of a private network alone: behind a proxy, [name it](#behind-a-reverse-proxy). A function that fails costs no grant. This library has no mirror program; `python -m lantern.peer --mirror` is one.

`MemoryLibrary.AddFixedChunkIndexAsync` gives a file an index by `lantern-fixed-1` (§ 22.4), chunks of 4 MiB made in one read of the file, and `ChunkRules.BuildFixedIndexAsync` makes one from any `Stream`. It is enough to check what a mirror sends; for updates, `AddChunkIndexAsync` (`lantern-cdc-1`) finds far more of what a device already holds. `ChunkRules.CheckedChunksAsync` checks a stream by an index, with no network.

### What slows a download

A server that asks to come back later (`429`, or `503` with `Retry-After`) has not failed: a download waits the time it says or longer (Annex B.2), ten minutes in all without a byte unless `ClientOptions.Patience` says otherwise. Past that its `ProblemException` comes at once, with `RetryAfter`, for your application to say when to try again. Cancelling the call ends a wait.

`ClientOptions.OnPace` hears those waits, and what the server and its mirrors say of their own pace (`Lantern-Pace`, § 6.7):

```csharp
var client = new LanternClient(url, transport, new ClientOptions
{
    OnPace = new Progress<PaceHeard>(heard =>
    {
        if (heard.Wait > TimeSpan.Zero)
        {
            screen.Later(heard.Wait); // every second of a wait
        }
        else
        {
            screen.Pace = heard.Pace; // new Pace("limited", "account", 3600), "busy", "cold"; null when it says nothing
        }
    }),
});
```

It is a hint for people: show it only once your application saw for itself that the download waits for the network, and not for its own work or the storage.

An application that measures its downloads has the cause of each, for its own advice, and the section `transfers` of telemetry, for a user who agreed to it. It says how fast the console downloads and what slows it, without a game, a network or a day:

```csharp
var done = new MeasuredDownload
{
    Bytes = 4_200_000_000,               // what this server and its mirrors gave, never a peer (PaceHeard.Source says which)
    Lasted = TimeSpan.FromSeconds(512),  // without the pauses, the console's sleep and the waits the server asked for
    Spent = new Dictionary<string, TimeSpan> // by Transfers.Causes; waiting for bytes is "network" when no pace was said
    {
        ["limited"] = TimeSpan.FromSeconds(430),
        ["storage"] = TimeSpan.FromSeconds(60),
    },
    Week = TelemetryRules.WeekOf(today), // the console's own time zone
    Link = "wifi",
    Bars = 2,
    Storage = "card",
};
string? cause = done.SlowedBy;           // "limited": 70 % of the time or more
if (done.Counts)                         // 200 MB and 60 s at least
{
    kept.Add(done);                      // four weeks of them, on the device
}

var content = new TelemetryContent { Transfers = Transfers.Section(kept, today) }; // for TelemetryPlan.Document
```

On the server's side, `ServerOptions.Pace` says what is true of the bytes a caller is about to get, or nothing:

```csharp
Pace = (query, _) => Task.FromResult( // the file's SHA-256 and size, the caller's address, account and device
    limits.Slows(query.Account) ? new Pace("limited", "account", limits.SecondsLeft(query.Account))
    : downloads.Many ? new Pace("busy")
    : null),
```

The header goes with the bytes of a file, never with a `HEAD`, is shown to the pages of `CorsOrigins`, and names whose limit it is to a caller with a token alone. It holds nothing back: the limit is your server's. Slow the bytes rather than refuse them; to have a client come back later all the same, throw `ServerProblemException.SlowDown(30, "…")` in the function. A function that fails is told to `OnError` and costs no file.

### A maintenance

A server may say that it is in maintenance (SPEC.md § 4.4): it still answers, and closes some families for a while. The client:

```csharp
try
{
    apps = await client.AppsPageAsync();
}
catch (ProblemException said) when (said.Kind == ProblemKind.InMaintenance)
{
    // neither ServerError nor Unauthorized: keep the catalogue, the token and the files
    screen.Pause(said.Maintenance!, said.RetryAfter);
}

if (client.Maintenance is { } now) // planned or under way, as the server last said
{
    screen.Banner(now.Text, now.Active, now.End); // plain text; End is a hope, not a promise
}
```

- What is closed is not asked for: after a first refusal the calls of those families throw `InMaintenance` at once, and those of the families in `Open` go on.
- Once `Retry` seconds have passed, the next call reads the handshake first, once for all that waits. An application that shows the maintenance does it by itself: `HandshakeDue` says when. The event `maintenance`, on the stream or in a long poll, sets it at random over the time the server gives, so that a thousand consoles do not come back together. A stream that a maintenance closes waits for its end.
- A user who presses "try again" is never held back: call `HandshakeAsync`.
- A file keeps what arrived of it. `ClientOptions.OnMaintenance` has downloads wait for the end and go on where they stopped, however long it takes (`Patience` does not count here); without it they throw `InMaintenance`, and the next call resumes. A mirror's `503` is never the server's maintenance, and mirrors go on with the grants already given.

```csharp
var client = new LanternClient(url, transport, new ClientOptions
{
    OnMaintenance = (now, _) =>
    {
        screen.Pause(now, null); // each time it is still there; OnPace hears the time left
        return Task.FromResult(!cancelled);
    },
});
```

The server:

```csharp
server.Maintenance.Plan(new()
{
    Start = DateTimeOffset.UtcNow.AddHours(1), // now without it; planned, it is announced and closes nothing yet
    End = DateTimeOffset.UtcNow.AddHours(3), // without it, it ends by itself after Longest (a day)
    Text = new(new Dictionary<string, string> { ["en"] = "The shelf moves to a larger disk.", ["fr"] = "Les jeux changent de disque." }),
    Open = ["events", "saves"], // the families that go on; "peers" leaves the grants, and so the mirrors
    Spread = TimeSpan.FromMinutes(15), // over how long the consoles come back: a minute for a few, 15 for a thousand
});
server.Maintenance.Stop(); // over, or called off
```

The handshake says it, the streams of events hear of it, and what is closed answers `503` with the code `maintenance` and a `Retry-After` drawn for each answer. It begins and ends by itself, and:

- **the owner is never locked out**: everything goes on for the scope `admin` (`Admin = false` changes it), and `Plan` and `Stop` are calls of your program, which needs no token;
- **the files begun before it go on** for `Grace` (15 minutes; `TimeSpan.Zero` for none);
- **`Accounts = false`** says that the accounts cannot be read, while they are restored: a token gets `503`, never a `401` that would have the consoles forget it. Nobody is known as an administrator then;
- **a restart forgets it, unless you keep it**: `Planned?.ToJson()` gives what to write (`null` once it is over), and `Plan(PlannedMaintenance.FromJson(…))` takes it back at the next start, with the end it had.

Each process of a server has a `ServerMaintenance` of its own (`ServerOptions.Maintenance` takes one you made): plan it in every one, with the same `Start`. An application that adds endpoints, or serves the files itself, begins with `if (!await LanternEndpoints.CheckOpenAsync(server, context, "library", file, size)) return;`, which answers by itself what is closed (`LanternServer.CheckOpenAsync` without ASP.NET Core).

### Waiting one's turn

A server whose bytes are too few for all may serve some while the others wait in a line (SPEC.md § 25). A file that waits has not failed: it begins by itself when its turn comes. An application that shows it gives `ClientOptions.OnQueue`:

```csharp
var client = new LanternClient(url, transport, new ClientOptions
{
    OnQueue = (place, _) =>
    {
        screen.Waiting(place.Position, place.Wait, place.Priority); // "4th in line, about 6 minutes"
        return Task.FromResult(!screen.Cancelled);
    },
});
await client.DownloadAppAsync(app, sink); // waits however long: Patience does not count here
```

- `Position` and `Wait`, in seconds, are hints: either may be `null`, and both may grow. `client.Place` gives the last one, `null` when nothing waits.
- The server is asked again after `Retry` seconds, or at once when the event `turn` comes to the client's stream or long poll; once for all the downloads of this client. Only files wait: the catalogue goes on.
- `false` gives the place back, and the error is a `ProblemKind.Queued`, neither `ServerError` nor `Unavailable`, with the place in `Queue`; what arrived of the file is kept. A cancelled download keeps its place: `LeaveQueueAsync` gives it back.
- **Without `OnQueue`** the server is not told that this client can wait: it sends the bytes, slowly while others wait.

`QueuePlaceAsync` says where this device stands before it downloads, on a server that offers `queue`: `QueueRules.Free`, `Full` (a file asked now would wait, about `Wait` seconds), `Waiting` or `Turn`; it takes no place. `UseQueuePassAsync` has it go before the others for one of the account's `Passes`: only when the user presses the button, for this wait. `ProblemKind.Conflict` says that there is no place, or no pass left.

The server's side is yours, and the library decides nothing: it asks your `IFileLine` before the bytes of an app or of a homebrew, and says what it was told.

```csharp
// PlaceAsync, one of the four methods of an IFileLine: null when it is served now
public Task<QueuePlace?> PlaceAsync(LineCaller caller, LineFile file, CancellationToken cancellationToken) =>
    Task.FromResult(Take(caller.Key) ? null : Standing(caller.Key)); // new QueuePlace { State = QueueRules.Waiting, Position = …, Wait = …, Retry = …, Keep = … }

var server = new LanternServer(library, new ServerOptions { Uid = uid, Name = "Fleet shelf", Queue = line });
server.TurnCame(callerKey, 60); // a turn has come: its device hears the event `turn`, and need not ask often
```

- `LookAsync` answers `GET /v1/queue` and takes no place, `LeaveAsync` gives a place or a turn back, and `UsePassAsync` gives `null` when there is no place, or no pass left (`409`).
- `LineCaller.Key` names the device, whatever it opens, and holds no address nor token; `Account` is whose places are served in turn. A device has one place.
- `LineFile.CanWait` is false for a client older than the line: it takes its place like another, but its bytes are sent, with `Lantern-Pace: busy`. Holding them back until its turn is your server's, around the answer's body, as for the pace; so is knowing when an answer ends, which frees a turn.
- What is refused anyway takes no place, a maintenance included; its time does not count in `Keep`: `server.Maintenance` says when there is one.
- A line that fails goes to `ServerOptions.OnError`, and the file is sent. `server.Queue` sets it, or removes it, while the server runs.

### While the server is away

A server may sign in advance what a device may read (SPEC.md § 27). With this _permit_, mirrors, and consoles nearby when its owner allows it, go on giving games while it is unreachable. Only a token bound to a device key (`SetToken` with a `SigningKey`) has one.

```csharp
// At each refresh of the catalogue; it asks the server once a day at most, and gives back what is kept otherwise
try
{
    kept = await client.PermitAsync(kept, "switch"); // null: this server gives none any more, erase it
}
catch (LanternException error) when (OfflineRules.Erases(error))
{
    kept = null; // the token was revoked, or the account frozen
}
catch (LanternException)
{
    // Keep it: the server is only away
}

store.Save(catalogue, kept?.ToJson()); // both in one write, where the token is kept

// A file of the catalogue kept, whether the server answers or not
using var consoles = new PinningPeerTransport(found, pins);
var from = await client.DownloadWithoutServerAsync(
    app, kept, new FileSink("frostline.nsz"), new Sources { SourceTransport = mirrors, Memory = memory, Peers = found, PeerTransport = consoles });
```

- `KeptPermit.FromJson` reads what was kept, checked again whole: `null` for anything else.
- The server is asked first, always. The permit serves when it cannot be reached, says nothing for 10 seconds, or answers `5xx` other than a waiting line; an answer such as `404` or `401` is thrown as usual. While a holder gives, the server is tried again each minute, and goes on with the file from where it stands.
- The permit's mirrors come first, then two consoles at most, of a private network, over HTTPS. One that drips, or asks to wait for longer than `ClientOptions.Patience`, is left; a slow one alone is cut now and then to try the server. A mirror is known by its `spki`, or by the CA store; a console by the card its server signed for its certificate, so the user is asked nothing and no pin changes (L-27.5-7). Until then it is sent no permit. A `PeerTransport` of your own implements `IPeerKeys` for that.
- Each request is signed by the device key for the certificate the holder shows, so what a holder receives opens nothing elsewhere. It holds no name, token or server address.
- Sizes, hashes and chunk indexes are the server's own, from the catalogue kept: a holder that lies is left, and the next one goes on from the last chunk checked. A clock that drifted is put right by the holder's `Date`, once, for these requests alone (L-27.6-5).
- Without anyone to give the file, the server's own error is thrown. `ReadWithoutServerAsync` is the same for an installer, as `ReadAppCheckedAsync`.

The server's side needs accounts (`ServerOptions.Auth`) and `ServerOptions.Peers`, whose key signs permits too:

```csharp
var server = new LanternServer(library, new ServerOptions
{
    Uid = uid,
    Name = "My shelf",
    Auth = auth,
    Peers = new PeersOptions { Seed = seed },
    Offline = new OfflineOptions
    {
        Store = new SqliteOffline("offline.sqlite3"), // what it signed, to take it back: never in memory on a real server
        Settings = new OfflineSettings { Lifetime = 7 * 86400 },
        Mirrors = (query, _) => Task.FromResult(north.For(query)), // the mirrors that take permits, each with its spki
    },
});
server.OfflineSettings = server.OfflineSettings with { Peers = true }; // its owner's switches, while it runs
```

- A permit cannot be called back from a holder that is cut off too: `Lifetime` (an hour to 30 days) is the longest that a right taken away can last there. Say so where the owner sets it (L-27.7-1).
- What is withdrawn needs no call of yours. At each request of the family, the lists it signed are compared with what each device may read now: a device revoked, an account frozen or deleted, a scope or a rating cap, a file hidden or removed are found there, and mirrors learn of them within a minute.
- `OfflineOptions.Away` gives the SHA-256 of the files that are away for a moment (a disk unplugged), which are not withdrawn for that; it throws while the library is being read, rather than withdraw everything.

Who gives on permits, a mirror or a console that shares, asks a `Holder` before each file. The library has no peer server: the route is yours.

```csharp
var holder = new Holder(new HolderOptions
{
    Uid = uid,
    Key = grantKey,
    Ask = client.AskWithdrawnAsync,
    Spki = spki,
    Account = kept.Says.Account, // a console: the devices of its own account alone
    Kept = state,                // to start again while its server is away
    Save = KeepStateAsync,
});
_ = holder.WatchAsync(stopping); // asks each minute what was withdrawn

// GET <base>/v1/blobs/sha256/{sha}, with Lantern-Permit: 403, the same whatever the reason
var reply = await holder.RefuseAsync(request, sha) ?? Give(sha, holder.Date); // this Date, for a client whose clock is wrong
```

- A console that shares needs HTTPS and its server's card (`ShareCardAsync`, asked each day: set `holder.Card`, and give it at `/v1/offline/cards/{uid}`). It stops when its server refuses one, or says in its handshake that consoles give no more (L-27.5-9), and says so with `DropCardAsync`.
- `Save` hears what the holder must keep, and `Kept` gives it back: started again while its server is away, it serves as before, never takes an older list and still gives its card (L-27.4-7, L-27.5-10). The server's `uid` and grant key, and the console's own `uid` and certificate, are yours to keep too.
- A mirror behind a proxy of the same device that holds the certificate listens on loopback, with its name in `HolderOptions.Hosts`.

### Behind a reverse proxy

A server remembers `ServerAuth.NonceLimit` signed requests (200,000 unless told): one key may hold a tenth of them, and one network, an IPv4 address or an IPv6 /64, a quarter or `ServerAuth.NonceNetworkLimit`; past any, `429 slow_down`. The limits of pairing and of event streams count by address too, and behind a proxy every client has the proxy's. Name it, and they count a client by its `X-Forwarded-For` address, as far as these proxies vouch for it:

```csharp
app.MapLantern(
    server,
    trustedProxies: ["10.0.0.0/8"], // networks or addresses; none is trusted by default
    secure: true);                  // when the proxy ends TLS
```

An application that already calls `UseForwardedHeaders` needs neither. Two cases have no limit by network, so that a fleet behind a proxy is never locked out: a proxy you did not name, when its address is local and it sends `X-Forwarded-For` or `Forwarded` (or speaks over a Unix socket), and a named one that does not say who its client is. A client's own header never picks its address. What mounts `LanternServer` in another way gives `ServerRequest.Remote` and `RemoteShared` itself, with `TrustedProxies.Caller`.

## Examples

Files of `examples/`, run with `dotnet run examples/<name>.cs -- <arguments>` (.NET 10 runs a file as a program) and shown on the [SDK's site](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme). The tests run each one against the demo server, so they cannot drift from the library.

| File | What it does |
|---|---|
| `read_library.cs` | Reads a library: its handshake, its apps, what a console is missing, one verified download |
| `watch_library.cs` | Follows a server's events (`Events`) until the first one |
| `pair.cs` | Pairs the device with a server, pinning its key, and keeps the token in a file |
| `serve_aspnetcore.cs` | Serves a folder of `.nsp` files with `MapLantern` |
| `static_library.cs` | Writes a library as plain files (SPEC.md § 21), then reads it back with a verified download |

```csharp
using System.Text;
using Lantern;

var raw = Encoding.UTF8.GetBytes("""{ "schema": 1, "items": [], "next": null, "from_a_later_version": true }""");

// A page of apps: null when its schema is newer than this library reads
AppsPage? page = Documents.Parse(raw, AppsPage.FromJson);

// What it did not know is kept, and written back
string json = page!.ToJson().ToJsonString();   // ..."from_a_later_version":true

// The strict check a server runs on what it is about to serve
var problems = Schemas.Validate("apps", LanternJson.Load(raw));   // none
```

```csharp
using System.Security.Cryptography;
using Lantern;
using Lantern.Server;

var library = new MemoryLibrary();
library.AddAppBytes(app, File.ReadAllBytes("game.nsp"));   // an App, as the apps schema describes it, and its file

var server = new LanternServer(library, new ServerOptions { Uid = Uid.V4(RandomNumberGenerator.GetBytes(16)), Name = "My shelf" });

var builder = WebApplication.CreateSlimBuilder();   // TLS is the application's, as for any Lantern server
var app = builder.Build();
app.MapLantern(server);
await app.RunAsync();
```

`src/Lantern.Demo` serves a fictional library this way (`dotnet run --project src/Lantern.Demo -- --addr 127.0.0.1:8090`), and CI runs the specification's conformance suite against it: it reaches Lantern Core +titles +homebrew +cheats without a token, and Lantern Core +titles +homebrew +saves +cheats +requests +account +messages +admin +events +peers +sync +encrypted_saves +app_backups +telemetry +deltas +offline with a paired device's token and key (`--pairing`).

The models are generated: `python3 tools/generate.py` writes them from the specification (the submodule), `--check` fails when what is committed is stale (CI runs it).

## Building

```sh
git submodule update --init   # the specification, for its vectors
cd dotnet
dotnet test
```

Warnings are errors, `dotnet format` is checked, and NuGet packages are restored from their lock files (`packages.lock.json`): a dependency is changed by restoring again (`dotnet restore --force-evaluate`) and committing the new lock file.

What the tests run of the libraries: `dotnet test --coverlet --coverlet-output-format lcov --coverlet-include '[Lantern.Protocol]*' --coverlet-include '[Lantern.Server.AspNetCore]*' --coverlet-include '[Lantern.Server.Sqlite]*'`. CI writes it in the summary of its Linux tests.

MIT.
