# Lantern for Go

[Lantern](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme) in Go: the documents of the protocol as typed values, and (being built, a family at a time) a client and a server that mounts on any `http.Handler` router.

> [!NOTE]
> **A client that pairs and reads the library, not a whole one yet.** The documents, the handshake, discovery, pairing, the pinned key, signed requests, the library with its titles and changes, and verified downloads are there; the contents, the events, the mirrors (those of a grant included), the peers, sync and differential updates are there; the server has its `library`, `titles`, `changes`, `sections`, `homebrew`, `cheats`, `saves` (with `encrypted_saves`), `app_backups`, `requests`, `admin`, `account`, `messages`, `telemetry`, `events`, `peers`, `sync`, `deltas`, `offline` and `groups` families, with tokens, `pairing` (and invitations) and `signatures`, and a line for its files, so that it reaches the level `+account +messages +app_backups +telemetry +events +peers +sync +deltas +offline +groups` of the conformance suite; the README's table says which family each language has.

```sh
go get github.com/boreale-labs/lantern-sdk/go
```

The module has no version tag yet (`go/vX.Y.Z`), although the SDK has releases: this command takes the latest commit of `main`. To stay on a release, name the commit of its `v<version>` tag instead: `go get github.com/boreale-labs/lantern-sdk/go@<commit>`.

Go 1.26 or later. The standard library and three modules: `golang.org/x/crypto` for the XChaCha20-Poly1305 of encrypted backups, `github.com/klauspost/compress` and `github.com/andybalholm/brotli` for the `zstd` and `br` codings of JSON responses (the client asks for `br, zstd, gzip` and reads any; the server answers with the one the client weighs most, `br` then `zstd` then `gzip` on a tie). A program that imports `lantern/server/sqlitestore`, and only that one, also gets `modernc.org/sqlite`: SQLite in Go, with no C compiler. Their licences: [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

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

A server may have no library of games (SPEC.md § 6), and keep saves or serve homebrew: implement `server.LibrarySource` (`NewMemoryLibrary(base, server.WithoutLibrary())`). `library`, `changes` and `sections` are then at 0, and the files of its homebrew are still served.

## What is there

| Package | What it does |
|---|---|
| `lantern` | The specification's documents (`Handshake`, `Homebrew`, `AppsPage`…) generated from its JSON Schemas, with every field they do not know kept and written back; the vocabularies; the errors (`ProblemError`, tested with `errors.Is`); the `schema` rule; canonical JSON (RFC 8785); digests (`Repr-Digest`); the limits of SPEC.md § 13 and a JSON reader that keeps to them |
| `lantern/client` | The handshake, pairing (a code the user approves on the server's side), the token and the device key, the server's key pinned by its SHA-256 (or read on the first use and pinned), requests signed as SPEC.md § 5.4 says, signed again once after `signature_expired` with the server's clock, deprecations noticed; the library: apps by pages (`iter.Seq2`), what a device is `missing`, `changes`, `sections`, titles one by one, a hundred at a time and by their changes, images, and files read and saved checked against their SHA-256 and `Repr-Digest`, resumed with `Range`; the homebrew: entries, updates, packages checked (manifest, roots of the profile, Ed25519 signature with the strict checks of L-8.4-4) before a byte is fetched, the key to pin, a port's data and the requirements; the cheat sets (listed, read checked against their SHA-256, written, replaced, deleted) and the requests for games; the admin API (accounts, devices, waiting pairings, invitations, every account's requests and their decisions); one's own account, its devices and what they did, and the messages with the administrators; the telemetry its user agreed to (below); the save backups (listed, read and saved checked against their SHA-256, sent in one request or in resumable chunks, and encrypted on the device with a save key and a recovery phrase that never leave it) and the app's own backups (below); the events: a stream read over the client's own transport (token and signature sent), bounded as SPEC.md § 13 says, opened again after `retry` with `Last-Event-ID`, backed off while connecting fails and when nothing came for twice `limits.heartbeat`, and long polling; a maintenance of the server, waited for without asking what is closed, one's turn on a server that has files wait, and downloads that go on while it is away (below); the mirrors and peers: grants asked of the server and checked, mirrors and peers read with none of the server's credentials, and every byte checked against the document's size and SHA-256, the mirrors a server names in a grant (§ 19.7) read by checked chunks and left when they lie or slow down, `ReadChecked` for an installer that takes a file as it comes (§ 22.5), peers found by datagram or DNS-SD, and `DownloadVia`, which passes a bad source by and ends at the server; peers pinned as SPEC.md § 19.6 says (`lantern.ClassifyPeer`, the six states; `Options.PeerPins` keeps one pin per peer uid; `Options.PeerDecide` asks the user to trust once, pin or refuse, and without it a peer in a state that asks is refused; the certificate is read in the handshake of the connection the grant goes over), a peer's identity is its `uid`, taken from its reply or the `uid=` of its DNS-SD record (`lantern.PeerIdentity`, `discovery.PeerFromTXTWithReply`) and never from the instance name, a peer with no `uid` has no pin (`PeerObservation.NoUID`, `lantern.PeerChoicesFor(false)`: trust once or refuse), and `discovery.PeerReply` and `discovery.PeerTXT` announce a peer's `uid` and `spki`; the peers of a link between two devices (§ 19.8, `169.254.0.0/16`) asked over HTTPS alone, and only with `Options.PeerLinks` ([below](#a-link-between-two-devices)); `Options.System` and `Options.SystemDecide` warn before a download that the device's system is below the app's `min_system`, and refuse (`ErrSystemTooOld`) only an exact version (`lantern.CheckMinSystem`, `lantern.SystemVersionFromPacked`); sync: a `Syncer` that reads and writes nothing before the user agreed to a collection by name, reads the changes since a revision (or all of it when the server no longer keeps the deletions), writes all or nothing with `If-Match`, and turns sync off when the server's generation is not the one kept; the merge rule of SPEC.md § 20.4 for a server; differential updates: the chunker `lantern-cdc-1` and the chunk index (written and read, with the checks of L-22.3-1), the plan of what a device takes from the bytes it holds, and `DownloadWithSeeds` (and `DownloadWithSeedsVia`, which reads the ranges from the mirrors of the grant, then peers, then the app's mirrors, then the server), which reads only the other chunks as ranges, checks each chunk and then the file, and reads the whole file when anything fails; the version codes of Annex A (`SwitchVersionCode`, `AppVerCode`, `N3DSVersionName`); CI runs the client against every scenario of the malicious test server |
| `lantern/server` | A server that mounts on any `http.Handler` router: `server.New(library, options)` gives a handler for `/.well-known/lantern` and `<base>/v1/` (`Patterns()` lists them). The `library` family, anonymous or for the devices that paired (`Options.Accounts`): the handshake, platforms, apps by keyset pages (`400` for a foreign cursor, `410` for an expired one), `q` and name sort by canonical caseless match, `POST apps/missing`, files with `Range`, `If-Range`, `416`, a strong `ETag` and `Repr-Digest`, problem+json errors, CORS and its preflight, and the `schema` rule (`422 unsupported_schema`). With `Options.Accounts` (an `Accounts` you implement over your store, or `NewMemoryAccounts`): tokens by pairing (SPEC.md § 5.2: a code the user approves on your page through `Server.Pairing()`, the token made at the device's poll and given once, only its hash kept), bound to the device's key, and every request signed as § 5.4 says (strict form, `created` within `Skew`, nonces kept per key for twice the window, `NonceLimit` of them, 200 000 unless told, of which one key may hold a tenth, `Content-Digest` of a body, `Accept-Signature` on each refusal), the scopes cut back to the account's, frozen accounts, `BoundOnly` for a server that takes no bearer-only token, and a minimal approval page (`Verify`, `SPKI`) that shows the server's fingerprint and approves nothing. A maintenance, planned or at once (`Server.Maintenance`), a line for the files (`Options.Queue`), and permits for when the server is away (`Options.Offline`, and `NewHolder` for who gives on them), below. The families `titles`, `changes`, `sections`, `homebrew` and `cheats` (SPEC.md § 6.4, § 6.5, § 7, § 8, § 10): a `Library` offers each by implementing its interface (`TitleSource`, `HomebrewSource`, `CheatSource` and `CheatWriter`, `SectionSource`, `Journaled`, `MediaSource`), and `FamilySource` narrows them; titles one by one, a hundred at a time and by their changes (`since` tokens over the journal: `400` for one never given, `410` for one too old), the images of titles on the origin, homebrew listed without its manifests, with its filters and its updates, cheat sets listed, read and, with `Options.CheatWrites` and the scope `cheats.write`, written, replaced and deleted, and, with `Options.Saves` (`NewMemorySaves`, or your own `SaveStore`; `Options.EncryptedSaves` keeps end-to-end encrypted backups as sent, SPEC.md § 9.4) and `Options.Requests` (`NewMemoryRequests` or a `RequestStore`), the save backups (SPEC.md § 9: one request with its `Content-Digest`, or resumable uploads with `PATCH`, `HEAD` and `DELETE`, within `SaveLimits`) and the requests for games (§ 11); with an `Accounts` that also implements `AccountAdmin` (`MemoryAccounts` does), the `admin` family (§ 5.7: accounts, devices, waiting pairings, invitations, rating caps, every account's requests and their decisions, deleting an account), the `account` family (§ 5.8, with a store that also implements `DeviceKeeper`, as `MemoryAccounts` does; what the devices did needs `Options.Activity`), the `messages` family (§ 5.9: `Options.Messages`, within `MessageLimits`), the `app_backups` family (§ 9.5: `Options.AppBackups`, by the owner's `AppBackupsMode`), the `telemetry` family (§ 5.10: `Options.Telemetry`, by the owner's `TelemetrySettings`) and invitations that pair a device without a sign-in (§ 5.5); and the rating caps of SPEC.md § 5.6 (`lantern.HiddenByCap`): a token with a cap does not see the titles above it, nor their apps, files, cheat sets, images and shelves, nor the homebrew above it, in listings, in `missing`, in updates and in changes. You bring a `Library` (a memory one, `NewMemoryLibrary`, is there for tests and demos: `AddTitle`, `AddHomebrew` with `MakePackage`, `AddCheat`, `AddSection`, `AddMedia`, and `WithJournal`, or `WithChangeLog` for a journal kept elsewhere); announcements: `NewDiscovery` answers the UDP datagram and `NewDNSSD` advertises `_lantern._tcp` over mDNS. The families `events`, `peers`, `sync` and `deltas` (SPEC.md § 18 to § 20, § 22): `Options.Events` offers the stream (`text/event-stream`, ids that are `changes` tokens so that `Last-Event-ID` and `?since=` resume, `retry` and heartbeats, `event_streams` per caller with `429 slow_down`, streams ended when an account is revoked, frozen or deleted) and the long poll `changes?since=&wait=`, of the library (`ChangeSource`, which `MemoryLibrary` is), requests, save backups, waiting pairings and sync data, each event only to who may read it (scopes, platform, rating cap); `Options.GrantKey` signs grants (`/grants/sha256/{hex}`, `GrantLifetime`) and the `peers.key` of the handshake, and an app lists its `Mirrors`; `Options.Sync` is a `SyncStore` (`NewMemorySync`) of the wishes and installed apps of each account, merged by `lantern.SyncMerge`, written with `If-Match`, with generation, revisions, `409`, `412`, `413`, deletions kept 30 days (`410` beyond) and erased with the account; a `Library` that implements `ChunkSource` (`WithChunks` for `NewMemoryLibrary`) serves the chunk indexes `lantern-cdc-1` as immutable files. Plain `gzip` only: the standard library has no `zstd` or `br` |
| `lantern/server/sqlitestore` | What a server holds, kept in SQLite files that survive a restart: `OpenAccounts` for `Options.Accounts`, `OpenRequests` for `Options.Requests`, `OpenSync` for `Options.Sync`, `OpenActivity` for `Options.Activity`, `OpenMessages` for `Options.Messages`, `OpenTelemetry` for `Options.Telemetry`, `OpenOffline` for `Options.Offline`, `OpenGroups` for `Options.Groups`, `OpenEvents` for `EventOptions.Store`, `OpenJournal` for `WithChangeLog` (below) |
| `lantern/discovery` | The UDP datagram on port 47115 and the replies it reads, and the TXT record of a DNS-SD advertisement |
| `lantern/static` | Static libraries (SPEC.md § 21): a library as plain files, on a web host, a NAS, a USB key or an SD card. `static.Open` reads one from an address (HTTPS, or HTTP on loopback), a `file://` URL or a folder, with no credential and no token: the handshake, the apps, titles, homebrew and cheat sets page by page, `Missing` and `HomebrewUpdates` computed from the pages (L-21.3-2), the chunk indexes checked as L-22.3-1 asks, and files read and saved checked by their size and SHA-256 once decoded. `static.Export` writes one from a `Source` (apps, titles, homebrew, cheat sets and their files; `static.FromServer` takes a `server.Library`), every document checked against its schema and every file against its SHA-256, the same library giving the same pages; `static.FromFolder` builds a `Source` from a folder of files and a metadata file |
| `lantern/schema` | The specification's JSON Schemas, embedded, and a validator for them |

```go
lib := server.NewMemoryLibrary("/lantern") // or your own server.Library
srv, _ := server.New(lib, server.Options{})
mux := http.NewServeMux()
for _, pattern := range srv.Patterns() {
	mux.Handle(pattern, srv)
}
http.ListenAndServe(":8080", mux) // or: go run ./cmd/lantern-demo
```

A server that gives its library to devices that paired (the page that asks the user to sign in, compare the fingerprint and approve is yours; `Pairing()` is how it approves):

```go
accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: []string{"library"}}) // or your own server.Accounts
srv, _ := server.New(lib, server.Options{Accounts: accounts, SPKI: spkiHex, Verify: "/pair", Approval: myPairPage})
// myPairPage, once lea signed in and the code matches what the device shows:
granted, err := srv.Pairing().Approve(r.Context(), r.FormValue("code"), "lea", server.ApproveOptions{})
```

```go
c, _ := client.New("https://nas.local:8443/", client.Options{TrustOnFirstUse: true})
p, _ := c.Pair(ctx, "Living room console", []string{"library"}, client.PairOptions{})
fmt.Println(p.Code(), p.Verify(), p.Fingerprint()) // the user approves on the server's page
record, _ := c.WaitForPairing(ctx, p, store)       // keep it: the token, the device key, the pinned key
later, _ := client.Paired(record, client.Options{})
```

Reading, and downloading a file that is checked as it comes (a `.part` file is resumed; only a file with the right size and SHA-256 is renamed to its name):

```go
for app, err := range later.Missing(ctx, client.MissingOptions{
	Platform: "switch", Want: []string{"update", "dlc"},
	Installed: []lantern.InstalledApp{{AppID: "0100ABCD00010000", VersionCode: 0}},
}) {
	if err != nil { return err }
	err = later.Download(ctx, app, app.ID+".nsp", func(done, total int64) { /* progress */ })
}
```

Reading a static library, and writing one (`go run ./cmd/lantern-static FOLDER --out OUT` does it from a folder and a `lantern-static.json`, as Python's `lantern-static` does):

```go
lib, _ := static.Open("https://lea.example.org/library/", static.Options{}) // or file:///media/usb/library, or a folder
for app, err := range lib.Apps(ctx, "switch") { /* … */ }
todo, _ := lib.Missing(ctx, "switch", installed, []string{"update", "dlc"}, nil, nil) // computed from the pages
err := lib.DownloadApp(ctx, todo[0], "frostline.nsz", nil)                          // checked as it comes
parts := lantern.NupFiles("Frostline Tales", app.AppID, app.VersionCode, app.Size, true)        // where a `nup` is placed, and in which parts (Annex A.1)
// NupFolderFiles: the parts as a folder. LauncherPlaceable and LauncherFiles: a package placed for a launcher
// by a client that cannot install (L-A.1-7 to L-A.1-11)

src, _ := static.FromServer(ctx, library) // a server.Library; or static.Source{Apps: …, Titles: …, File: …}
_, err = static.Export("out/", src, static.ExportOptions{UID: uid, Name: "Living room shelf"})
```

An encrypted backup sent in resumable chunks (`UploadEncryptedSaveResumable`) reads its archive (an `io.ReaderAt`) more than once, for the digest, the sending and each resumption, and the archive must stay the same, byte for byte (SPEC.md § 9.4, L-9.4-10: a snapshot, or a file nothing writes), as a chunk's nonce is its index alone. A `SaveBackup` keeps each chunk's 16-byte tag from its first sealing, and `EncryptedReaderAt` fails with `lantern.ErrArchiveChanged` when a chunk seals to another (L-9.4-11): stop the upload and start another backup, with a new file key.

### Saves between consoles

A backup says what it was made from and, encrypted, whose it is and what it holds (SPEC.md § 9.6), where the server's handshake gives `limits.save_lineage`. The client compares, and its user decides.

```go
person := lantern.NewPersonID() // once for each person, then the same on every console they play on
sum, err := lantern.ContentSHA256([]lantern.SaveFile{{Path: "slots/1.sav", Size: size, SHA256: digest}}) // each file, read as a stream

meta := client.SaveMeta{Kind: "account", Parents: []string{base}, // nil: says nothing; []string{}: starts a line
	Block: &lantern.SaveBlock{Person: person, Name: "Lea", ContentSHA256: sum}} // sealed once the backup is encrypted
saved, err := c.UploadEncryptedSave(ctx, titleID, meta, key, archive)

block, ok := lantern.ReadSaveBlock(key, &saved) // false: nothing to read, never an error that stops a listing
conclusion := lantern.ConcludeSaves(mine, base) // one person's, kind's and slot's backups, newest first
switch conclusion.Verdict {
case lantern.SaveSame: // nothing newer
case lantern.SaveNewer: // conclusion.SaveID may be offered
case lantern.SaveAsk: // show conclusion.Heads and the console's own save
}
```

A client writes a backup into a console only when its user asks (L-9.6-8). Where it asks them to choose, the backup it sends afterwards names in `Parents` every head it showed, 8 at most, the newest first (L-9.6-10), so that the choice is not asked again. `SaveMeta.Sealed` with `lantern.SealSaveBlock` sends a block you sealed yourself.

A block can also name the copy itself (`Copy` and `CopyParents`, 32 lower-case hex digits each, drawn at random when a copy is made), so that it stays the same from one console or server to another. After writing a copy into a console, name it in the next one's `CopyParents`. Sealing keeps the 8 newest and drops the oldest, then the field, rather than pass 1,024 bytes.

The server (`server.MemorySaves`, `server.OpenFileSaves`, or a `SaveStore` of your own that also implements `server.LineageSaveStore`) keeps both fields, and beyond `SaveLimits.Kept` never drops a head nor the newest backup of each device. `SaveLimits.Total` (`limits.saves_total_size`, 2 GiB) bounds an account's backups: `413` `too_large` beyond it, nothing being dropped to make room. With a store that keeps no lineage, the server ignores `parents` and `sealed` and does not announce `save_lineage`.

The token and the key are secrets: `lantern.FileServerStore` keeps them in a file only its owner reads; an application with a keychain implements `lantern.ServerStore` on it, and `lantern.KeyKeeper` to keep a server's device key after `Forget`. Give the store to `Pair` (`PairOptions.Store`): the kept key is then sent again to the same server (same `uid`, at the same origin or with the pinned key). Plain HTTP is spoken to a loopback address only, and the client never follows a redirect.

```go
raw := []byte(`{"schema": 1, "uid": "…", …}`)

h, err := lantern.Parse[lantern.Handshake](raw)
switch {
case errors.Is(err, lantern.ErrNewerSchema):
    // a document of a newer schema is absent, not an error (SPEC.md § 3.2)
case err != nil:
    // not a Handshake, or beyond SPEC.md § 13
default:
    fmt.Println(h.Name, h.Features["library"])
}

v, _ := lantern.LoadJSON(raw, lantern.LoadOptions{})
problems, _ := schema.Validate("handshake", v) // none when the document is valid
```

An optional field is a pointer (`nil` when absent), a required one a value. The fields a version does not know are in `Extra`, and `json.Marshal` writes them back.

### The account, its devices and its messages

Any active device reads its own account (§ 5.8); the devices of the account and what they did ask for the scope `account`, messages with the administrators (§ 5.9) for the scope `messages`.

```go
p, _ := c.Pair(ctx, "Lea's console", []string{"library", "account", "messages"}, client.PairOptions{
	App: &lantern.ClientApp{Name: "Paper Shelf", Version: "2.1.0"},
})
// … once paired:
me, _ := c.Account(ctx) // its name, its state, this device, and the counts its scopes let it read
_, err := c.UpdateCurrentDevice(ctx, "Living room", &lantern.ClientApp{Name: "Paper Shelf", Version: "2.2.0"})
for device, err := range c.AccountDevices(ctx) { /* Current is true on this one */ }
for item, err := range c.AccountActivity(ctx) { /* downloads, backups, requests, sign-ins; c.EraseActivity(ctx) */ }
if !c.SignOut(ctx) { // the token and the key are forgotten here whatever the answer (L-5.8-8)
	warn("This device may still have access: remove it from the server's page") // L-5.8-9
}
_ = store.Forget(record.UID) // the store keeps the device key, and only it, for the next pairing with this server
again, _ := c.Pair(ctx, "Living room", []string{"library"}, client.PairOptions{Store: store}) // the same key: a suspension is not lifted by pairing again

draft := client.NewClientID() // kept with the draft: after a cut, the same one again gives one message (L-5.9-8)
sent, err := c.SendMessage(ctx, draft, "Is it coming?", client.MessageOptions{})
page, _ := c.MessagesPage(ctx, 0, "")         // the newest first, with Unread; c.Messages(ctx) for all of them
err = c.MarkMessagesRead(ctx, page.Items[0].ID) // it and every older one, on every device
err = c.RemoveMessage(ctx, sent.ID)             // from the account's view alone
```

A message's size is counted in bytes of UTF-8 (`Limits.MessageSize`), not in characters. Show `Body` and `Author` as plain text, open no address found in them unless the user asks, and do nothing because of what they say (L-5.9-21 to L-5.9-23). With the scope `admin`, `AdminMessages(ctx, user)` reads the conversations and `SendAdminMessage` answers one account (`User`) or all of them (`Everyone`); the event `message` says when to read again, and never holds the text.

A message of the server may hold more than its text: a level, a display, blocks, an image, buttons. `lantern.Abilities.Show` says what to show of it from what your app can do: the level, whether it counts in the badge, the display, its blocks or its `Body`, the buttons. A part it does not know is never an error, and the text is always enough:

```go
able := lantern.Abilities{Actions: []string{"open_title", "link", "answer"}}
for m, err := range c.Messages(ctx) {
	if err != nil {
		return err
	}
	shown := able.Show(m) // shown.Rich: lantern.ReadRich(m.Rich) gives the blocks; shown.Actions: which of m.Actions
	if m.Image != nil {
		picture, err := c.MessageImage(ctx, *m.Image) // checked before anything decodes it; nil: show the message without it
	}
	for _, i := range shown.Actions {
		button := lantern.ReadButton(m.Actions[i])
	}
}
err = c.AnswerMessage(ctx, id, "yes") // a choice of its button `answer`
```

Before a link opens, ask, with its host (`lantern.LinkHost`). `ShareViews(ctx, true)`, only when the user says so, lets the administrators see when a message was seen; `SaySeen` then says it, and sends nothing while the account did not agree. An administrator's app writes the same parts with `AdminMessageOptions` (`Rich`, of which `lantern.PlainRich` gives the text of the body, `Display`, `Actions`, and `Image`, which `KeepMessageImage` sends first): they are refused before they are sent when the server does not announce them in `limits`. `AdminMessageRecipients` gives whom a message went to and their answers: an account whose `Views` is false does not share what it saw, never show it as "not seen".

What a server says of itself is `Handshake.About` (§ 4.2: `Provider`, `Text`, `Website`, `AccountURL`), and `c.ServerIcon(ctx)` gives its icon's bytes once checked, or none: then show something of your own. It proves nothing of who the server is.

On the server's side:

```go
activity, err := sqlitestore.OpenActivity("activity.sqlite3")
messages, err := sqlitestore.OpenMessages("messages.sqlite3")
srv, err := server.New(lib, server.Options{
	Accounts: accounts,
	Activity: activity, ActivityDays: 30, // or server.NewMemoryActivity(), or your own ActivityStore; 90 days at most
	Messages: messages,                   // or server.NewMemoryMessages(), or your own MessageStore
	MessageParts: server.AllMessageParts(), // what the administrators may put beyond a text (below)
	About: &server.ServerAbout{
		Provider: "Lea",
		TextIn:   map[string]string{"en": "The games I lend.", "fr": "Les jeux que je prête."},
		Icon:     icon, // a square PNG or JPEG, not animated, 64 to 512 pixels, 256 KiB at most
		Website:  "https://lea.example.org/",
	},
	MotdIn: map[string]string{"en": "Closed on Sunday."},
})
_, err = srv.WriteMessage(ctx, server.MessageDraft{User: "lea", Author: "Ada", Body: "It is there now."}) // from your own page
all, err := srv.EveryMessage(ctx, "")
revoked, err := srv.RevokeDevice(ctx, id) // what the account's activity then says
```

`Options.MessageParts` says what the administrators may put in a message beyond a text: `server.AllMessageParts()` is everything (the level `quiet`, displays, text in blocks, an image, buttons, who saw it), the zero value a text alone. `SetMessageParts` changes it while the server runs: a part turned off leaves every message, those written before included, and turning `Views` off erases what was seen. `KeepMessageImage` and `MessageRecipients` are for your own pages. A `MessageStore` of your own has these methods to add (`Answer`, `Saw`, `Recipients`, `KeepImage`…).

`About` is in the handshake of every caller, with or without a token: put in it only what may be public.

**What survives a restart.** The stores `NewMemory…` forget everything. These keep it, in the same files as the Python library's, so a server may be written again in the other language and keep its own:

| Store | What it keeps | Where |
|---|---|---|
| `sqlitestore.OpenAccounts` | the accounts, their devices (a token's hash, never the token) and their invitations | a SQLite file |
| `sqlitestore.OpenRequests` | the requests for games | a SQLite file |
| `sqlitestore.OpenSync` | the sync data | a SQLite file |
| `sqlitestore.OpenActivity` | what the devices did | a SQLite file |
| `sqlitestore.OpenMessages` | the messages | a SQLite file |
| `sqlitestore.OpenTelemetry` | the telemetry | a SQLite file |
| `sqlitestore.OpenEvents` | the events of the streams and the long polls, the last `EventOptions.Keep` | a SQLite file |
| `sqlitestore.OpenJournal` | the changes of a `MemoryLibrary`, for `/v1/changes` and `/v1/titles/changes` | a SQLite file |
| `server.OpenFileSaves` | the save backups, and the uploads under way, which go on after the restart | a folder |
| `server.OpenFileAppBackups` | the apps' own backups | a folder |

```go
accounts, err := sqlitestore.OpenAccounts("accounts.sqlite3")
requests, err := sqlitestore.OpenRequests("requests.sqlite3")
sync, err := sqlitestore.OpenSync("sync.sqlite3", 0) // 10,000 items a collection, or your own limit
saves, err := server.OpenFileSaves("saves")
srv, err := server.New(lib, server.Options{Accounts: accounts, Requests: requests, Sync: sync, Saves: saves})
```

The events and the changes are in memory unless you say otherwise. With these, a client resumes after a restart from the last id or `since` token it has, in place of a `410` and a full read:

```go
events, err := sqlitestore.OpenEvents("events.sqlite3")
journal, err := sqlitestore.OpenJournal("journal.sqlite3", 0) // the last 10,000 changes, or your own number
lib := server.NewMemoryLibrary("/lantern", server.WithChangeLog(journal))
srv, err := server.New(lib, server.Options{
	Secret: secret, // 32 random bytes that you keep: it seals the ids and the tokens, and another one refuses them
	Events: &server.EventOptions{Store: events},
})
```

- The processes of a server may share the events' file, with the same `Secret`: a stream of one sends the events of the others, within `EventOptions.Poll` (200 ms).
- A `MemoryLibrary` is filled anew at each start. Give each app the `ID` it had, or a client takes it for another one; and `Record` in the journal, as `removed`, what went while the server was stopped.
- When a file cannot be written (a full disk), the change itself is made, and what tells of it waits in memory: streams end and reads of events or changes get `500`, told to `OnError`, until the file takes it.
- Deleting an account erases its events, and its name from those told to several accounts: a `MemoryEvents` and the file both do, and a store of your own does it in `Forget`.
- The TypeScript library's file of events has another layout: only Python's is read here.

- A SQLite file is made readable by its owner alone (on Unix). A link in its place is refused, and so is a file written by a newer version (`*sqlitestore.SchemaError`), which is left as it is. Several processes may open the same one. `Close` it once the server has stopped.
- A folder is for one process at a time. An `index.json` of a newer schema is read as empty and never written over: every write then gets `503`.
- `OpenAccounts` also gives an account a rating cap (`SetRatingCap`) and holds one device back without unpairing it (`SetSuspended`, on `MemoryAccounts` too). The key of a suspended device is not paired again while the suspension lasts, by an approval (`server.ErrSuspendedKey`, `409` in the administration API) or by an invitation (`403`), even after it signed out: the store then holds the key (`Holds`, `ReleaseHold`; a store of your own implements `server.HoldKeeper`). Deleting the account, or the administrator revoking a device still paired, ends it. Cutting an account's scopes back cuts its devices', for good. A revocation is on the disk before the call returns.
- A suspension may say why (§ 5.11): `SetSuspension(ctx, name, &server.Suspension{Reason: "Back on Monday.", Language: "en", Until: until})` on a frozen account, `SuspendDevice(ctx, id, &server.Suspension{…})` on one device. The handshake gives it to the one suspended (`account.suspension`, `of` `account` or `device`), the reason is also the `detail` of their `account_frozen` errors, and the suspension ends by itself at `Until` (ask `user.Frozen(now)` and `device.Frozen(now)` rather than `State` and `Suspended`). Their messages stay open (`NoMessages` closes them), with no button but `answer` and `link`; nothing else does. Write in `Reason` only what that person may read. The administration API takes and gives the same `suspension`. A store of your own implements `server.SuspensionKeeper`; without it, the API refuses a suspension that says anything.
- A file from an earlier version gains what it lacks when it is opened: one of accounts of schema 1 becomes one of schema 2; those of messages from before their parts, and of telemetry from before the rankings, keep their schema.
- The package registers the `database/sql` driver `sqlite`: a program cannot also import another driver of that name.

A server may also implement these interfaces over a store of its own. Every field of what it keeps (`User`, `Device`, `Invitation`, `StoredRequest`, `UploadSession`) is exported, so it can set again what it reads; set them all, since a `Key`, an `Expires` or a `RatingCap` left out gives a device more than was approved.

### One account's devices together

A household's consoles can tell each other what they know, such as the day's play time, through the server (§ 28, feature and scope `groups`). The server keeps the latest **sealed** document of each device and reads none: the key is made from the save key of § 9.4, which the user carries between consoles by its recovery phrase. Ask for the scope `groups` when pairing, and send nothing before the user turned the service on for that server.

```go
key, err := lantern.GroupKeyFromSaveKey(saveKey, "org.example.frostline") // a background process gets NewGroupKey alone
answer, err := c.GroupExchange(ctx, key.Homebrew(), nil, since)          // the first device listed is this one
deviceID := answer.Devices[0].DeviceID

plain, err := lantern.EncodeGroupPresence("5a0c3e11", 60)
sent, err := key.Seal(deviceID, "presence", lantern.NextGroupSeq(last, time.Now().Unix()), plain)
answer, err = c.GroupExchange(ctx, key.Homebrew(), []lantern.GroupDocument{sent}, since)
for _, device := range answer.Devices[1:] {
	for _, entry := range device.Documents {
		open, err := key.OpenText(device.DeviceID, entry.Name, entry.Seq, *entry.Sealed) // drop what does not open
		said, ok := lantern.ReadGroupPlaintext(entry.Name, open)                          // false: as absent
	}
}
```

Package `lantern` holds the rules every application shares: `NextGroupSeq`, `GroupTakes`, `GroupAway`, `GroupToResend`, `JudgeGroupMember`, `GroupDayCount` and `ReadGroupAnswer`, which tells a service withdrawn from a server out of reach. The library keeps nothing between runs: what `GroupTakes` and `JudgeGroupMember` are given is the application's to keep. `c.GroupLeave` erases what this device keeps there, `c.GroupErase` what every device of the account keeps, and `c.GroupsOpen` says whether a new device is still taken.

On a server, `Options.Groups` (a `GroupStore`: `NewMemoryGroups`, `sqlitestore.OpenGroups` or your own) offers the family to accounts with the scope `groups` and a token bound to a key, and only with `EncryptedSaves`. It is a service: `Options.Services` may propose it, never require it. `Options.GroupsClosed` (or `SetGroupsNew(false)`) takes no device that keeps nothing yet; `Options.GroupsOff` (or `SetGroupsOn(ctx, false)`) turns it off and erases everything. What a device left goes when it signs out or is revoked, and with its account.

### Behind a reverse proxy

The limits of pairing, of event streams and of remembered signatures count by address, and behind a proxy every client has the proxy's. Name it, and they count a client by its `X-Forwarded-For` address, as far as these proxies vouch for it:

```go
srv, err := server.New(lib, server.Options{
	Accounts:       accounts,
	TrustedProxies: []string{"10.0.0.0/8"}, // networks or addresses; none is trusted by default
	Scheme:         "https",                // when the proxy ends TLS
})
```

A server remembers `Options.NonceLimit` signed requests (200,000 unless told). One key may hold a tenth of them, and one network, an IPv4 address or an IPv6 /64, a quarter or `Options.NonceNetworkLimit`: past any, `429 slow_down`. Two cases have no limit by network, so that a fleet behind a proxy is never locked out: a proxy you did not name, when its address is local and it sends `X-Forwarded-For` or `Forwarded` (or speaks over a Unix socket), and a named one that does not say who its client is. A client's own header never picks its address.

`Options.ClientAddr` replaces `TrustedProxies` for a proxy that says it otherwise. It must give the client's address, never the proxy's.

### What a server asks for, and where a pairing stands

A server's owner may **propose** a choice of telemetry, or **require** it (§ 5.10): its handshake says so to every caller in `asks`, before any token. Package `lantern` holds what a client does with it, and does no input or output:

```go
reads := []string{"system", "play"} // the sections this app can read on its console
hello, err := c.Handshake(ctx)
plan := lantern.PlanPairingOf(hello, reads)
switch {
case plan.Why == "older": // the server requires a choice that this version does not know: no pairing
	say("This app is older than what this server asks: update it.")
case plan.Screen != nil: // the server requires something: ask before the code
	plan = plan.Answered(show(plan.Screen)) // the choices accepted; none when its user refused
}
if plan.Pair {
	p, err := c.Pair(ctx, "Lea's console", []string{"library", "account"}, client.PairOptions{Agreed: plan.Agreed})
	p.OnProgress = draw // draw(progress): the state and the seconds left
	record, err := c.WaitForPairing(ctx, p, store)
}
```

- `plan.Screen` names the lines: `Required`, marked and locked, under words that say that to refuse one is not to use this server and that refusing sends nothing; `Unread`, the required sections that this app does not read, which are not asked and are no refusal; `Proposed`, which may start at "Yes" and say that the server proposes them; `Optional`, which start at "No" as before; `HistoryDays` (`lantern.NoLimit`: without a limit; 0 without the line) and `RankingsAccounts`, to say on the lines of `history` and `rankings`. Nothing is agreed to before the act that closes the screen.
- Where the server requires nothing, `plan.Screen` is nil and the app asks once paired, as before ([Telemetry](#telemetry)); what the server only proposes is then read with `lantern.ReadAsks(hello.Asks).Proposed`.
- `PairOptions.Agreed` is sent only to a server that requires something. `Pair` gives a `*lantern.NotAgreedError` (`errors.Is(err, lantern.ErrNotAgreed)`), and sends nothing, when a required use is not in it (`Why` is `refused`) or when the server requires a choice that this version does not know (`older`): no code is asked for.
- `lantern.ErrAgreementRequired` (403 `agreement_required`, a `lantern.ErrForbidden`) is a server's own refusal, at the pairing or later on any route when the device no longer shares what is required; the `*lantern.ProblemError`'s `Asks` is what it asks for. The app then calls nothing of that server but the handshake, the account's routes and telemetry, says which choice is required and where to agree again, and does not ask by itself. Before a required choice is stopped, say that the server requires it and that the app will no longer use that server.
- `p.Progress()` is what to show under the code: `State` (`waiting`; `seen` once someone gave the code on the server's page; then `paired`, `refused`, `expired`, or `ended` when the server did not say which) and `Left`, the seconds left to the code, counted by a clock that does not jump from the last time the server said. An older server says neither: the state stays `waiting`, and the count starts from the code's own `expires`. At the end (`Over()`), stop, say which end it was and offer a new code: ask for none without that press.

On the server's side, nothing is proposed nor required until its owner says so:

```go
srv, err := server.New(lib, server.Options{
	Accounts:  accounts,
	Telemetry: telemetry,
	TelemetrySettings: server.TelemetrySettings{
		Uses:     []string{"view", "statistics", "history"},
		Required: []string{"system", "view"},     // no device uses the server without them
		Proposed: []string{"play", "statistics"}, // a client may show them as chosen, saying that the server proposes them
		HeldFrom: time.Date(2027, 1, 12, 0, 0, 0, 0, time.UTC), // the devices paired by then are held only from then
	},
})
// myPairPage, once lea signed in and gave the code: the device then shows that someone decides
waiting := srv.Pairing().ByCode(r.FormValue("code")) // waiting.Agreed: what its user agreed to; waiting.Left(time.Now()): the same count
err = srv.Pairing().Saw(r.FormValue("code"))
held, err := srv.HeldDevices(ctx, "") // for the server's own pages: the devices that no longer share what is required
```

- `Required` and `Proposed` name sections and uses that the server offers, none is in both, and `Required` holds one of `view`, `statistics`, `messages` and `rankings` at least; `server.New` and `SetSettings` refuse anything else. The handshake then gives `asks` to every caller, with or without a token.
- A pairing request whose `agreed` lacks a required use gets `403` `agreement_required`, with `asks`, before an invitation is spent and without a code; a section never refuses one, since an app may not read it. `Pairing.Agreed` and the administration's list of pairings show what was agreed to.
- A device that no longer meets what is required (an entry without a required use, or with a required section refused or stopped; no entry a day after it paired) is held: `403` `agreement_required` on every route but the handshake, the account's and telemetry's, until it sends a document that meets it again. Holding erases nothing and revokes nothing; a token without the scope `account`, which can send no entry, is never held, nor is a device paired by `HeldFrom` before that time. Give `HeldFrom` where a choice becomes required on a server that already has devices.
- An app that does not know `asks` cannot pair with a server that requires something: its owner chose so. In European law a box ticked in advance is no consent, nor is one that access depends on: these are the owner's to decide, and to answer for.
- A poll's `202` says where the pairing stands (`waiting`, then `seen` once `Saw` was called) and the seconds left to the code; the `410` of a pairing that was refused or that expired says which, for as long as a code lives, and one that was collected says nothing.

#### Services

A server may propose or require a **service** (§ 5.12), `app_backups` or `saves`, in `asks.services`; it may also propose `groups`, never require it. Before it asks for a code, a client asks its user about the required ones that its app offers, and sends what they accepted, beside `Agreed`:

```go
services := lantern.PlanServicesOf(c.Hello(), []string{"app_backups", "saves"})
if services.Screen != nil {
	services = services.Answered(show(services.Screen)) // the services accepted; none when they refused
}
if services.Why != "" {
	say("Pair without this server, or update the app.") // "refused" or "older": no code is asked for
} else if plan.Pair {
	p, err := c.Pair(ctx, "Lea's console", scopes, client.PairOptions{Agreed: plan.Agreed, AgreedServices: services.AgreedServices})
}
```

`Pair` gives a `*lantern.NotAgreedError`, and sends nothing, where a required service whose scope it asks is not in `AgreedServices`; an invitation is redeemed with the same options. A requirement is for pairing alone: nothing holds a paired device. Send nothing for `saves` or `app_backups` before an act of the user for this server, proposed or required. No new save is sent to a server closed to them (`c.SavesOpen(ctx)`, `limits.saves_new`).

On a server, `Options.Services` (or `SetServices`) gives each of the two, and `groups`, a level (`groups` never required), `server.ServiceOptional` (the default), `ServiceProposed` or `ServiceRequired`, said to every caller in the handshake's `asks` only while the service is offered and takes new ones. A pairing that asks the scope of a required service without naming it in `agreed_services` gets `403` `agreement_required`, an invitation's too, and the invitation is not spent. Show `Pairing.AgreedServices` on your approval page; `/v1/admin/pairings` lists it. `Options.SavesClosed` (or `SetSavesNew(false)`) takes no new save: those kept are still listed, given and erased.

### Telemetry

What a console says of itself (its system, its installed apps, its homebrew, its play time), to a server that asks for it and once its user agreed, each section and each use on its own (§ 5.10). Package `lantern` holds the rules, with no input or output; the client sends nothing outside of them.

```go
const app = "org.example.shelf" // the app's own homebrew id
if kept.Console == "" {
	kept.Console = lantern.NewConsoleID() // drawn at random, never from the hardware: keep it
}
agreed := kept.Agreement // a lantern.TelemetryAgreement, kept as JSON; the zero value when never asked
plan, err := c.PlanTelemetry(ctx, agreed)
if plan.Ask != nil { // name the server, each section, each use, how long a history is kept; nothing is ticked beforehand
	sections, uses := myScreen(plan.Ask) // what they accepted; both empty: refused, for good
	agreed, err = plan.Answered(sections, uses)
	keep(agreed)
	plan, err = c.PlanTelemetry(ctx, agreed)
}

if plan.Send != nil { // once a day at most
	week := lantern.WeekOf(time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC))
	model, version := "switch-oled", "23.0.1"
	document, err := plan.Document(lantern.ClientApp{Name: "Paper Shelf", Version: "2.7.0"}, lantern.TelemetryContent{
		System: &lantern.TelemetrySystem{Model: &model, Version: &version}, // leaves only if its user agreed to it
		Play: &lantern.TelemetryPlay{FirstWeek: week, LastWeek: week, Titles: []lantern.TelemetryPlayTitles{
			{TitleID: "0100ABCD00010000", Weeks: map[string]int64{week: 95}},
		}},
	})
	entry, err := c.SendTelemetry(ctx, kept.Console, app, document, agreed, "switch")
	switch {
	case errors.Is(err, lantern.ErrGone): // stopped from elsewhere: their choice here too, and nothing asks again
		agreed = agreed.Ended()
	case err == nil:
		agreed = agreed.Taking(entry)
	}
	keep(agreed)
}

err = c.StopTelemetry(ctx, kept.Console, app, "play") // one section or use; "": all of the app's; c.StopAllTelemetry: everything
agreed = agreed.Without("play")
```

- `PlanTelemetry` asks for what is new only: a refused section is not asked again, and a longer history than the one agreed to is asked once (`HistoryDays` is `lantern.NoLimit` for one without a limit). A server that does not announce telemetry gets nothing: `Ask` and `Send` are nil.
- `rankings` puts games in lists that every user of the server sees: the screen says so, and that a game needs `Ask.RankingsAccounts` accounts to be in one, the server owner's own number; at 1 or 2, that others may guess who plays (L-5.10-58). Lowered since, it is asked again, once. Agreed to without `view`, `statistics` nor `messages`, only the play time and the installed apps leave.
- `Document` leaves out what was not agreed to, says what was refused, and gives an error for what a server would not take. A section left nil is not known, which is not the same as an empty one; `lantern.MinutesPlayed` keeps the two apart when reading.
- All of it asks for the scope `account`, sending included: ask for it when pairing (the rankings, sections of the library, ask for `library` alone). `c.Telemetry(ctx)` and `c.TelemetryEntry(ctx, console, homebrew)` give back what the server keeps.
- What only the app can do is the app's: the screen (L-5.10-6 to L-5.10-8), forgetting the agreement at sign-out, and keeping telemetry out of its own backups.

On the server's side:

```go
telemetry, err := sqlitestore.OpenTelemetry("telemetry.sqlite3")
srv, err := server.New(lib, server.Options{
	Accounts:  accounts,
	Telemetry: telemetry, // or server.NewMemoryTelemetry(), or your own TelemetryStore
	TelemetrySettings: server.TelemetrySettings{
		Uses:        []string{"view", "statistics", "history"}, // none by default: off until the owner says what it is for
		Days:        180,
		HistoryDays: lantern.NoLimit, // 365 by default
	},
})
entries, err := srv.Telemetry().Entries(ctx, "", "statistics") // of the accounts that agreed to that use, and no other
for _, entry := range entries {
	document, err := srv.Telemetry().Document(ctx, entry.TelemetryKey, "statistics")
}
err = srv.Telemetry().SetSettings(ctx, server.TelemetrySettings{Uses: []string{"view"}}) // later, from the server's own settings
err = srv.Telemetry().Sweep(ctx)                                                         // once a day
```

- A document is kept only for the uses and the sections both announced and agreed to; one entry by account, console and app, the last document in place of the one before. The server's own pages read it with a use, which gives nothing to one that is not in effect; without a use (`""`) is for the account itself.
- The section `transfers` ([what slows a console's downloads](#what-slows-a-download)) is asked for with the others unless `Sections` leaves it out, and no history holds it (L-5.10-64).
- `history` keeps what changed from a document to the next, and the play time of the weeks that are over, for the shorter of the owner's days and the days its user agreed to; `StoredTelemetry.HistorySize` says what it weighs.
- Stopping erases, at once: one use, one section, one app of a console, or everything, from any device of the account. A document sent later under an agreement that ended gets `410`. So do a device's sign-out for what it sent last, an account's deletion, and the owner's withdrawing of a use or a section. The SQLite store overwrites what it erases, in its file and in its journal.
- What is older than `Days` goes when something is read or sent, and at `Sweep`. An entry past `Entries` for one account gets `413`, and none is dropped. Nothing of a document is logged, or said in an error.
- Turned off, the family stays above 0 while something is kept, so that its owner can still read it and erase it.
- With the use `messages`, the server's own pages may choose by it whom to write to (§ 5.9), and by nothing else:

  ```go
  chosen, err := srv.Telemetry().Entries(ctx, "", "messages")
  old := slices.DeleteFunc(chosen, func(e server.StoredTelemetry) bool {
  	document, err := srv.Telemetry().Document(ctx, e.TelemetryKey, "messages")
  	return err != nil || document == nil || !runsAnOldSystem(document) // your own condition
  })
  sent, err := srv.WriteToConsoles(ctx, server.MessageDraft{Body: "System 23.0.1 is out.", ClientID: keptWithTheDraft}, old) // one an account
  ```

  Each message says that it was chosen, and for which consoles of its account. A console that stopped since it was chosen, or agreed anew, is left out: compare what was sent with what was asked. Whenever the use stops, by its user, by a sign-out, by its age or by the owner, the messages kept name the console no more (L-5.9-51). A message posted to the route with `targeted` or `targets` is refused (L-5.9-49). A `MessageStore` of your own keeps them with `Targets`, `Untarget` and what `Add` is given.

### Rankings

The most played, rising, most installed and most downloaded games, as sections of the library (§ 5.10, § 6.5):

```go
srv, err := server.New(lib, server.Options{
	Accounts:  accounts,
	Activity:  activity,  // for the most downloaded; without it, the three others
	Telemetry: telemetry, // sqlitestore.OpenTelemetry keeps the week's lists with the rest
	TelemetrySettings: server.TelemetrySettings{
		Uses:             []string{"view", "rankings"},
		RankingsAccounts: 5, // from how many accounts a game is ranked: 1 or more, 5 by default
		Rankings:         []string{"most-played", "rising", "most-installed"}, // those the owner wants: all by default
		Unranked:         []server.Game{{Platform: "switch", TitleID: "0100ABCD00010000"}}, // games the owner leaves out
	},
	RankingTitles: map[string]map[string]string{"most-played": {"en": "Most played", "fr": "Les plus joués"}}, // in English by default
})
rankings, err := srv.Rankings(ctx) // every Monday (UTC), and for the server's own pages: the lists, whole
```

- A game counts the accounts that agreed to `rankings`, one each whatever their consoles, over the four weeks that are over; it is ranked from `RankingsAccounts` of them. No list, page or log says how many, or who.
- The count is kept with the telemetry and made once a week, by whoever asks first: call `srv.Rankings` on Mondays, or the activity, kept for `Options.ActivityDays`, may no longer hold what the most downloaded need, which also ask for the use `downloads`. Raising the number counts again at once; lowering it asks the users again, and counts only those who agreed to it.
- A list has 3 to 20 games of the library, and a caller gets those it may see; under 3, it has none. Only accounts get them, even where the library is public. A `SectionSource` that gives a ranking of its own is not listened to for that one.
- Turning the use off erases the lists. What a person stops is out of the next count.
- `server.CountRankings` is the rule alone, without a store. A `TelemetryStore` of your own keeps the lists with `Rankings` and `KeepRankings`, and the number each user was told with `StoredTelemetry.RankingsAccounts`.

In an app, they come with the other sections. `lantern.RankingOf` tells which is one, and which: the first app of `Apps` is the first of the list.

```go
sections, err := c.Sections(ctx)
for _, section := range sections.Sections {
	switch lantern.RankingOf(&section) { // "" for a shelf like another, or for a kind of a later version: show its Title
	case "most-played":
		showNumbered("The most played", section.Apps, section.Period) // your own words, or section.Title
	}
}
```

### The apps' own backups

What an app holds of its user and no game's save does (a play history, settings, lists), kept on a server and encrypted on the device under the same `SaveKey` and the same recovery phrase as the saves (§ 9.5): there is no form in clear. The scope is `app_backups`, which `saves` does not give: a device that paired without it pairs again.

```go
const app = "org.example.shelf" // the app's own homebrew id
open, err := c.AppBackupsOpen(ctx) // offered to this account, and not closed to new ones
if open && theyAgreed(serverName) { // asked before the first one, for this server alone (L-9.5-12)
	sealed, err := lantern.EncryptAppBytes(key, app, content)
	kept, err := c.SendAppBackup(ctx, app, "", sealed) // after a cut, the same `sealed` again: one backup is kept
}

for backup, err := range c.AppBackups(ctx, app, "") { // the newest first, from every device
	if err != nil {
		return err
	}
	if backup.Encryption.KeyID != keyID { // key.KeyID()
		continue // ask for the recovery phrase of that key, before making a new one (L-9.5-15)
	}
	content, err := c.OpenAppBackup(ctx, key, app, backup) // whole, or nothing and lantern.ErrDecryption
	break
}
err = c.DeleteAppBackup(ctx, backup)
err = c.DeleteAppBackups(ctx, app, "") // all of them, from every device
```

- `SendAppBackup` takes bytes already encrypted, never the content nor the key: it refuses, before anything leaves, what is not an app's encrypted backup, one larger than `limits.app_backup_size`, and any where the family is absent or closed. It sends the digest, the scheme and the key's id, and nothing else about it.
- Where the server takes no new one, `AppBackupsOpen` is false while `c.Offers(ctx, "app_backups")` is still true: offer to restore and to erase those it has.
- `OpenAppBackup` compares the homebrew, the scheme and the key's id before it downloads. A backup opens for the homebrew it was made for alone: another's, or a game's save, does not.
- **What a backup holds** is said only once the user agreed, for this server: `c.AppBackupParts(ctx)` is how it asks (`"optional"`, `"proposed"`, `"required"`, or `""`: offer nothing). Where it asks, say that the server will read the kinds of data and the app's version, name them (L-9.5-27), and ask again once it asks more than when the user answered (L-9.5-29). Then `c.SendAppBackup(ctx, app, "", sealed, client.AppBackupTold{Parts: []string{"activity", "settings"}, Version: "1.5.0"})`: ids of kinds of data, never a name, a count or a size. At `"required"` nothing leaves without them.
- **One part at a time.** `reader, err := c.AppBackupReader(ctx, key, app, backup)` opens the header and the last chunk; `reader.ReadRange(ctx, offset, length)` then fetches only the chunks that hold those bytes, `reader.Size()` being all of them. Where the parts are is the app's format: restore one only once its digest, read from inside the backup, matches (L-9.5-25).
- What only the app can do is the app's: showing the phrase before the first backup under a new key (L-9.5-16), asking before a restored one replaces anything (L-9.5-18), and putting no token and no key in the content (L-9.5-13).

On the server's side:

```go
backups, err := server.OpenFileAppBackups("app-backups") // a folder
srv, err := server.New(lib, server.Options{
	Accounts:        accounts,
	AppBackups:      backups, // or server.NewMemoryAppBackups(), or your own AppBackupStore
	AppBackupsMode:  server.AppBackupsOpen, // off by default: the server's owner decides
	AppBackupLimits: server.AppBackupLimits{Size: 8 << 20, Kept: 10, Total: 256 << 20}, // these by default
})
err = srv.SetAppBackupsMode(server.AppBackupsClosed) // later, from the server's own settings
```

- The server cannot read them. It takes none in clear: `400` without `Lantern-Save-Encryption: lantern-app-e2e-1; key_id=…`, or for bytes that do not begin with `LTNAPP01` and that key id, and nothing of them is kept, said back or logged.
- `AppBackupsOff` puts the family at 0 and its routes at `404`: what was kept stays on the disk, given to nobody. `AppBackupsClosed` refuses every new one with `403` and says `limits.app_backups_new: false`; those kept are still listed, given and erased.
- Beyond `Kept` per homebrew, platform and device, the oldest of those goes, and no other's. `Total` bounds an account: `413`, and nothing is dropped. The same bytes sent again by the same device give the backup already kept (`200`).
- An account sees its own, from all its devices, and nobody sees another's, an administrator included. Deleting the account erases them, whatever the mode.
- `OpenFileAppBackups` keeps an `index.json` with its `schema` and the bytes as sent, in the folder that the Python library's `FileAppBackups` keeps too; one process at a time. An index of a newer schema is read as empty and never written over: a backup sent gets `503`.

`AppBackupParts: server.AppBackupPartsOptional` (or `Proposed`, `Required`) asks what each backup holds, and `srv.SetAppBackupParts` changes it while the server runs; without it, the server takes none of it and erases what its store kept, at start too. An `AppBackupStore` of your own now has `ForgetParts`.

### Mirrors that ask for a grant

A server may name, in the answer to a file's grant, mirrors that serve it to whoever holds the grant (§ 19.7). Once the handshake is read, `DownloadVia` asks for a grant and tries those first; the server is always the last source, so its own answer is the only error:

```go
memory := &client.MirrorMemory{} // what is learnt of the mirrors, for an hour: share one between the clients of a server
c, _ := client.New(address, client.Options{MirrorMemory: memory})
_, err := c.Handshake(ctx)
from, err := c.DownloadVia(ctx, app, "frostline.nsz", client.Sources{}, progress) // "source", "peer", "mirror" or "server"
```

- The file is read as ranges of 64 MiB, and each chunk checked by the server's index (`App.Chunks`) before it is written: a mirror that fails costs one chunk, and the next one goes on from there. After a cut, the next call checks the `.part` and reads the rest. A file without an index is checked at its end, and read again without the mirrors that gave it when it is wrong.
- A mirror that lies is left at once, and for an hour for other files; one that refuses, redirects, stops, says nothing for 10 seconds or slows down is left for this file. After a `403`, another grant is asked for, once.
- One that asks to come back later (`429`, or `503` with `Retry-After`) is passed by until then, while the next one serves, and is asked again (Annex B.2). The server itself is waited for: [below](#what-slows-a-download).
- From 100 MB, the first three are measured with bytes the file needs anyway, and another than the first is kept only when it is twice as fast.
- A mirror gets the grant and nothing else. When the server gives its `spki`, that key is what its certificate must have; otherwise the CA store decides, and nobody is asked.
- `Sources{SkipNamed: true}` leaves them out. `DownloadWithSeedsVia` and `DownloadPackageVia` read from the same places.

An installer that takes a file as it comes (§ 22.5) uses `ReadChecked`: whole chunks, each checked before it is given. What it installs becomes final only once the loop ended without an error:

```go
for chunk, err := range c.ReadChecked(ctx, app, client.Sources{}) {
	if err != nil {
		install.Undo() // lantern.ErrIntegrity: the whole file is not the document's
		return err     // lantern.ErrUnusableIndex, before any chunk: no index, use DownloadVia
	}
	install.Write(chunk) // valid until the next one
}
install.Commit()
```

On the server's side, `Options.Sources` names them, for a server that gives grants:

```go
srv, err := server.New(lib, server.Options{
	GrantKey: ed25519.NewKeyFromSeed(seed), // for grants alone
	Sources: func(ctx context.Context, q server.SourceQuery) ([]lantern.GrantSource, error) {
		var held []lantern.GrantSource
		for _, m := range mirrors {
			if m.Checked[q.SHA256] { // name only a mirror that holds these bytes and checked them
				held = append(held, lantern.GrantSource{URL: m.URL + "/v1/blobs/sha256/" + q.SHA256, SPKI: m.SPKI, Load: m.Load})
			}
		}
		return server.Spread(held, q), nil // the least busy first, and not the same one for everybody
	},
})
```

The server keeps eight at most, leaves out (and logs) an address or an `spki` that is not one, and names a private address to a caller of a private network alone: behind a proxy, [name it](#behind-a-reverse-proxy). A function that fails costs no grant. This library has no mirror program; `python -m lantern.peer --mirror` is one.

`server.WithFixedChunks(0)` gives a `MemoryLibrary`'s files an index by `lantern-fixed-1` (§ 22.4), chunks of 4 MiB made in one read of the file, and `lantern.BuildFixedIndex` makes one from any `io.Reader`. It is enough to check what a mirror sends; for updates, `WithChunks` (`lantern-cdc-1`) finds far more of what a device already holds. `lantern.CheckedChunks` checks a stream by an index, with no network.

### A link between two devices

Two consoles can join each other by a radio link of their own, with no router (§ 19.8). Its addresses (`169.254.0.0/16`) are among a device's networks over HTTPS alone, and only while the app says that its user opened or joined one: `client.Options{PeerLinks: true}` (or `c.SetPeerLinks(true)` for the time of the transfer, `c.SetPeerLinks(false)` after it) lets the client ask the link's peers, with a grant (`OpenPeer`, `DownloadVia`) or on a permit (`DownloadWithoutServer`); it is off by default (L-19.8-3), and such a peer is then not even connected to. A peer that answers plain HTTP there is refused without a question, whatever `PeerLinks` says, and a `plain` pin is neither used nor kept for it (L-19.8-2): `discovery.ReadPeerReply` and `discovery.PeerFromTXT` do not read it. Over HTTPS the states of § 19.6 apply as they are. `lantern.PeerAddress` says where an address stands (`AddressLoopback`, `AddressPrivate`, `AddressLink`, `AddressElsewhere`; `AddressNone` for a name), `lantern.PeerOverLink` what a client does of a peer there, and `lantern.NearPeer` whether it is one of the device's networks (test vectors: `vectors/peer-links.json`); `lantern.IsPrivateAddress` and `lantern.PlainHTTPToPeer` stay false for the link's addresses. This package has no peer program: a peer that answers a link (L-19.8-1) is `python -m lantern.peer --links`. Opening the link itself, on its user's request, is the app's.

### What slows a download

A server or a mirror may say, with the bytes of a file, that it slows them (`Lantern-Pace`, § 6.7), or ask to come back later (`429`, or `503` with `Retry-After`), which is no failure (Annex B.2). Every download waits for its server, the time it says or longer, until its `ctx` ends; `OnPace` hears both:

```go
c, _ := client.New(address, client.Options{
	OnPace: func(h client.Heard) { // on the goroutine that downloads
		if h.Wait > 0 {
			screen.Later(h.Wait) // once a second while it waits
		} else if h.Source != "peer" {
			screen.Pace(h.Pace) // Word: limited, busy or cold; nil when it says nothing
		}
	},
	LongestWait: 5 * time.Minute, // in all, without a byte: ten minutes by default, not at all when negative
})
```

Past `LongestWait`, the server's error is given at once: a `*lantern.ProblemError` with its `RetryAfter` and its `Pace`, for your app to say when to try again. A pace is a hint for people: show it only once your app saw for itself that it waits for the network, and not its own work or the storage.

An app that measures its downloads has the cause of each, for its own advice, and the section `transfers` of [telemetry](#telemetry), for a user who agreed to it (§ 5.10): how fast the console downloads from this server and what slows it, without a game, a network or a day.

```go
done := lantern.Download{
	Bytes:  received, // from this server and its mirrors, never from a peer
	Lasted: lasted,   // without the pauses, the sleep and the waits asked for
	Week:   lantern.WeekOf(time.Now()), // in the console's own time zone
	Link:   "wifi", Bars: &bars, Storage: "card",
}
done.Spend(pace.SlowCause(), waitingForBytes) // the word the server said then, else the network
done.Spend(lantern.SlowProcessing, decrypting)
done.Spend(lantern.SlowStorage, writing)
if done.SlowedBy() == lantern.SlowStorage { // 70 % of the time or more
	adviseAnotherCard()
}
if done.Counts() { // 200 MB and a minute at least
	kept = append(kept, done) // four weeks of them, on the device
}
content.Transfers = lantern.TransfersOf(kept, time.Now()) // then TelemetryPlan.Document
```

On the server's side, `Options.Pace` is asked for each file, and says what is true of these bytes, or nothing:

```go
srv, err := server.New(lib, server.Options{
	Pace: func(ctx context.Context, q server.PaceQuery) (*lantern.Pace, error) { // SHA256, Size, Address, Account, DeviceID
		if limits.Slows(q.Account) { // a limit that is not reached slows nobody
			return &lantern.Pace{Word: lantern.PaceLimited, On: lantern.PaceOnAccount, EndsIn: limits.SecondsLeft(q.Account)}, nil
		}
		return nil, nil
	},
})
```

It goes with the bytes of a file, never with a `HEAD`, is shown to the pages of `CORSOrigins`, and tells whose limit it is to a caller with a token alone (L-6.7-3). It holds nothing back: the limit is your server's. Slow the bytes rather than refuse them; to have a client come back later all the same, return `server.NewProblem(429, "slow_down", …)` with a `Retry-After` in its `Header`.

### A maintenance

A server may say that it is in maintenance (SPEC.md § 4.4): it still answers, and closes some families for a while. The
client:

```go
apps, err := c.AppsPage(ctx, client.ListOptions{}, "")
var said *lantern.ProblemError
if errors.As(err, &said) && errors.Is(err, lantern.ErrInMaintenance) {
	// neither ErrServer nor ErrUnauthorized: keep the catalogue, the token and the files
	screen.Pause(said.Maintenance, said.RetryAfter)
}
if now := c.Maintenance(); now != nil { // planned or under way, as the server last said
	screen.Banner(now.Text, now.Active, now.End) // plain text; End is a hope, not a promise
}
```

- What is closed is not asked for: after a first refusal the calls of those families give `ErrInMaintenance` at once,
  and those of the families in `Open` go on.
- Once `Retry` seconds have passed, the next call reads the handshake first, once for all that waits. An app that shows
  the maintenance does it by itself: `HandshakeDue` says when. The event `maintenance`, on the stream or in a long poll,
  sets it at random over the time the server gives, so that a thousand consoles do not come back together. A stream that
  a maintenance closes waits for its end.
- A user who presses "try again" is never held back: call `Handshake`.
- A file keeps what arrived of it. `Options.OnMaintenance` has downloads wait for the end and go on where they stopped,
  however long it takes (`LongestWait` does not count here); without it they give `ErrInMaintenance`, and the next call
  resumes. A mirror's `503` is never the server's maintenance, and mirrors go on with the grants already given.

```go
c, err := client.New(url, client.Options{OnMaintenance: func(now *lantern.Maintenance) bool {
	screen.Pause(now, 0) // each time it is still there; OnPace hears the time left
	return !cancelled()
}})
```

The server:

```go
planned, err := s.Maintenance().Plan(server.PlannedMaintenance{
	Start:  time.Now().Add(time.Hour), // now without it; planned, it is announced and closes nothing yet
	End:    time.Now().Add(3 * time.Hour), // without it, it ends by itself after Longest (a day)
	TextIn: map[string]string{"en": "The shelf moves to a larger disk.", "fr": "Les jeux changent de disque."},
	Open:   []string{"events", "saves"}, // the families that go on; "peers" leaves the grants, and so the mirrors
	Spread: 15 * time.Minute, // over how long the consoles come back: a minute for a few, 15 for a thousand
})
s.Maintenance().Stop() // over, or called off
```

The handshake says it, the streams of events hear of it, and what is closed answers `503` with the code `maintenance` and
a `Retry-After` drawn for each answer. It begins and ends by itself, and:

- **the owner is never locked out**: everything goes on for the scope `admin` (`CloseToAdmin` changes it), and `Plan` and
  `Stop` are calls of your program, which needs no token;
- **the files begun before it go on** for `Grace` (15 minutes; negative for none);
- **`AccountsUnread`** says that the accounts cannot be read, while they are restored: a token gets `503`, never a `401`
  that would have the consoles forget it. Nobody is known as an administrator then;
- **a restart forgets it, unless you keep it**: `Planned` gives what to write as JSON (nil once it is over), and `Plan`
  takes it back at the next start, with the end it had.

Each process of a server has a `Maintenance` of its own (`Options.Maintenance` takes one you made): plan it in every one,
with the same `Start`. A host that adds routes, or serves the files itself, calls
`s.CheckOpen(r, "library", file, size)`, and answers with `s.WriteProblem(w, r, problem)` when it gives one.

### Waiting one's turn

A server whose bytes are too few for all may serve some while the others wait in a line (SPEC.md § 25). A file that waits
has not failed: it begins by itself when its turn comes. An app that shows it gives `Options.OnQueue`:

```go
c, err := client.New(url, client.Options{OnQueue: func(place *lantern.QueuePlace) bool {
	screen.Waiting(place.Position, place.Wait, place.Priority) // "4th in line, about 6 minutes"
	return !cancelled()
}})
err = c.Download(ctx, app, "game.nsp", nil) // waits however long: LongestWait does not count here
```

- `Position` and `Wait`, in seconds, are hints: either may be nil, and both may grow. `c.Place()` gives the last one, nil
  when nothing waits.
- The server is asked again after `Retry` seconds, or at once when the event `turn` comes to the client's stream or long
  poll; once for all the downloads of this client. Only files wait: the catalogue goes on.
- `false` gives the place back, and the error is `ErrQueued`, neither `ErrServer` nor `ErrUnavailable`; what arrived of
  the file is kept.
- **Without `OnQueue`** the server is not told that this client can wait: it sends the bytes, slowly while others wait.
  Nor is it by `OpenFile`, which asks once.

`c.QueuePlace(ctx)` says where this device stands before it downloads, on a server that offers `queue`: `QueueFree`,
`QueueFull` (a file asked now would wait, about `Wait` seconds), `QueueWaiting` or `QueueTurn`; it takes no place.
`c.LeaveQueue(ctx)` gives back the place of this device. `c.UseQueuePass(ctx)` has it go before the others for one of the
account's `Passes`: only when the user presses the button, for this wait. `ErrConflict` says that there is no place, or no
pass left.

The server's side is yours, and the package decides nothing: it asks your `server.FileLine` before the bytes of an app or
of a homebrew, and says what it was told.

```go
// Place, one of the four methods of a server.FileLine: nil when it is served now.
func (q *line) Place(ctx context.Context, caller server.LineCaller, file server.LineFile) (*lantern.QueuePlace, error) {
	if q.take(caller.Key) {
		return nil, nil
	}
	position, wait, retry, keep := q.standing(caller.Key)
	return &lantern.QueuePlace{State: lantern.QueueWaiting, Position: &position, Wait: &wait, Retry: &retry, Keep: &keep}, nil
}

s, err := server.New(library, server.Options{UID: uid, Name: "Fleet shelf", Queue: queue})
err = s.TurnCame(callerKey, 60) // a turn has come: its device hears the event `turn`, and need not ask often
```

- `Look` answers `GET /v1/queue` and takes no place, `Leave` gives a place or a turn back, and `UsePass` gives nil when
  there is no place, or no pass left (`409`).
- `caller.Key` names the device, whatever it opens, and holds no address nor token; `caller.Account` is whose places are
  served in turn. A device has one place.
- `file.CanWait` is false for a client older than the line: it takes its place like another, but its bytes are sent, with
  `Lantern-Pace: busy`. Holding them back until its turn is your server's, around the answer's body, as for the pace; so
  is knowing when an answer ends, which frees a turn.
- What is refused anyway takes no place, a maintenance included; its time does not count in `Keep`: `s.Maintenance()` says
  when there is one.
- A line that fails goes to `Options.OnError`, and the file is sent. `s.SetQueue` sets it, or removes it, while the server
  runs.

### While the server is away

A server may sign in advance what a device may read (`offline`, SPEC.md § 27): with this _permit_, mirrors, and consoles
nearby when its owner allows it, go on giving games while it is unreachable. Only a token bound to a device key
(`Options.Key`) has one.

```go
// At each refresh of the catalogue; it asks the server once a day at most, and gives back what is kept otherwise.
kept, err := lantern.ReadKeptPermit(store.Permit) // an error when it is altered, or of a later schema: start from nil
fresh, err := c.Permit(ctx, kept, "switch")
switch {
case err == nil:
	kept = fresh // nil: this server gives none any more, so erase it
case lantern.ErasesPermit(err):
	kept = nil // the token was revoked, or the account frozen (L-27.6-2)
}
raw, err := json.Marshal(kept)
err = store.Save(catalogue, raw) // both in one write, where the token is kept

// A file of the catalogue kept, whether the server answers or not.
err = c.DownloadWithoutServer(ctx, app, "game.nsp", kept, foundPeers, progress)
```

- The server is asked first, always. The permit serves when it cannot be reached, says nothing for 10 seconds, or answers
  `5xx` other than a waiting line; an answer such as `404` or `401` is the error as usual. While a holder gives, the
  server is tried again each minute, and goes on with the file from where it stands.
- The permit's mirrors come first, then two consoles at most, of a private network, over HTTPS. One that drips, or asks to
  wait for longer than `Options.LongestWait`, is left; a slow one alone is cut now and then to try the server. A mirror is
  known by its `spki`, or by the CA store; a console by the card its server signed for its certificate, so
  `Options.PeerDecide` is asked nothing and no pin changes (L-27.5-7). Until then it is sent no permit.
- Each request is signed by the device key for the certificate the holder shows, so what a holder receives opens nothing
  elsewhere. It holds no name, token or server address.
- Sizes, hashes and chunk indexes are the server's own, from the catalogue kept: a holder that lies is left, and the next
  one goes on from the last chunk checked. A clock that drifted is put right by the holder's `Date`, once, for these
  requests alone (L-27.6-5).
- Without anyone to give the file, the error is the server's own. `c.ReadWithoutServer` is the same for an installer, as
  `ReadChecked`.

The server's side needs `Options.Accounts` and `Options.GrantKey`, which signs the permits too:

```go
permits, err := sqlitestore.OpenOffline("offline.sqlite3") // what it signed, to take it back: never in memory on a real server
s, err := server.New(library, server.Options{UID: uid, Name: "Living room shelf", Accounts: accounts, GrantKey: key,
	Offline: permits, OfflineSettings: server.OfflineSettings{Lifetime: 7 * 86400},
	OfflineMirrors: north, // the mirrors that take permits, each with its spki
})
err = s.SetOffline(server.OfflineSettings{Lifetime: 7 * 86400, Peers: true}) // its owner's switches, while it runs
```

- A permit cannot be called back from a holder that is cut off too: `Lifetime` (an hour to 30 days) is the longest that a
  right taken away can last there. Say so where the owner sets it (L-27.7-1).
- What is withdrawn needs no call of yours. At each request of the family, the lists it signed are compared with what each
  device may read now: a device revoked, an account frozen or deleted, a scope or a rating cap, a file hidden or removed
  are found there, and mirrors learn of them within a minute.
- `OfflineAway` gives the SHA-256 of the files that are away for a moment (a disk unplugged), which are not withdrawn for
  that; it fails while the library is being read, rather than withdraw everything.
- The SQLite file is the one of the Python library, and an `OfflineStore` of your own keeps the same promises.

Who gives on permits, a mirror or a console that shares, asks a `server.Holder` before each file. This package has no peer
server: the handler is yours.

```go
holder, err := server.NewHolder(server.HolderOptions{UID: hello.UID, Key: lantern.GrantKey(hello.Peers), Ask: c.AskWithdrawn,
	SPKI: spki, Account: kept.Account, Kept: state, Save: keepState})
go holder.Watch(ctx) // asks each minute what was withdrawn
mux.HandleFunc("GET /lantern/v1/blobs/sha256/{sha}", func(w http.ResponseWriter, r *http.Request) {
	if sha := r.PathValue("sha"); holder.Admits(w, r, sha) { // else 403 was written, the same whatever the reason
		give(w, r, sha)
	}
})
```

- `Account` has a console give to the devices of its own account alone. It needs HTTPS and its server's card
  (`c.ShareCard(ctx, peerUID, spki)`, asked each day; hand it to `holder.SetCard`, and give `holder.Card()` at
  `/v1/offline/cards/{uid}`); it stops when its server refuses
  one, or says in its handshake that consoles give no more (L-27.5-9), and says so with `c.DropCard(ctx)`.
- `Save` hears what the holder must keep, and `Kept` gives it back, so that it starts again while its server is away,
  never takes an older list and still gives its card (L-27.4-7, L-27.5-10). The server's `uid` and grant key, and the
  console's own `uid` and certificate, are yours to keep too.
- A mirror behind a proxy of the same device that holds the certificate listens on loopback, with `Hosts:
  []string{"north.example.org"}`.

### Which console a package is for

An app, and a homebrew's package, may say the consoles they are made for (`Consoles`, § 6.1: `switch1`, `switch2`). Absent, it is not known, never the first one; a name the client does not know is another console. What the file itself states holds over the field.

```go
const mine = "switch2"
pkg := lantern.PickForConsole(entry, mine) // of Package and ConsolePackages, the one for this console
if lantern.ConsoleCheck(pkg.Consoles, mine, "") == lantern.ConsoleOther {
	// say so before the download, then refuse or let the user choose
}
stated := lantern.ProgramConsole(head) // the first bytes of the .nro received: a console, or ""
verdict := lantern.ConsoleCheck(pkg.Consoles, mine, stated) // again, after it
```

`PreferVariant(variants, console)` gives the variant of an app made for this console first. `MemoryLibrary` reads what the files state (`lantern.PackageConsoles`), and refuses a console the platform has not.

## Developing

```sh
git submodule update --init   # the specification
go generate ./...             # the documents, after the schemas change
go test ./...
```

`go run ./internal/gen -check` fails when the generated files are not those of the pinned specification (CI runs it). The module's tags are `go/vX.Y.Z`, the SDK's version ([RELEASING.md](../RELEASING.md)).

MIT, like the rest of the SDK.
