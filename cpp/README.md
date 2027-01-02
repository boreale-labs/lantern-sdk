# Lantern for C++

The C++23 client library of the [Lantern protocol](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme),
for the consoles and the apps built with [Aurore](https://github.com/boreale-labs/Aurore):
`Lantern::lantern`, and two optional TLS transports, `Lantern::curl` and
`Lantern::mbedtls`. It follows the specification's **draft 0.11**
(`spec/`, pinned as a submodule of this repository).

**Status: draft 0.11, the client whole.** Pairing with a device key, signed
requests, invitations, the routes that write and the administration API,
over TLS with the server's key pinned; events, grants with mirrors and
peers, sync, end-to-end encrypted saves, static libraries, and, since
draft 0.7, differential updates (a newer package put together from the
chunks of an older one) and canonical JSON as RFC 8785 writes it, and, since
draft 0.9, variants of one game and packages a device cannot use (`requires`,
`includes`, the `format` filter, `formats` and `satisfies`), and, since
draft 0.11, a TLS floor of 1.2 in both transports, `is_valid_server_uid()`
(a `uid` is a lower case UUID, version 4 or 7), one's own account and its messages
with the administrators, the telemetry its user agreed to, what a server says of
itself, and the consoles a package is made for. Of a
server, a peer's side, and the first slices of a server core
(Lantern Core, read-only, with its changes, sections, titles, homebrew and
cheat sets, the
tokens, pairing, invitations and signed requests that give a device its access,
the save backups, encrypted ones included, the requests for games, each account's devices, activity and
messages, and the administration API with the rating caps, the events, a stream and the long poll of `changes`, and the grants
for peers and the sync: see
[Server core](#server-core); the other families come in later steps); the C API is in [`../c/`](../c/README.md).

## Families

The families of the specification (SPEC.md § 4.2) this library reads as a client, and serves:
✓ yes, ◐ in part, – not yet. The server is a core, shown by the runs of ctest's `conformance` against the demo server; beside it there is a peer's side (`PeerGate`, SPEC.md § 19.4). CI checks the table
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
| `pickups` | ✓ | – |
| `queue` | ✓ | ✓ |
| `companions` | ✓ | – |
| `offline` | ✓ | ✓ |
| `groups` | ✓ | ✓ |
<!-- families:end -->

A server may have no library of games (SPEC.md § 6), and keep saves or serve homebrew: return `false` from `Library::has_library()` (`MemoryLibrary::without_library()`). `library`, `changes` and `sections` are then at 0, and the files of its homebrew are still served.

## What it does

- **Pairing** (SPEC.md § 5.2): the device flow, with `verify_complete` for
  a QR code the app draws next to the code and the server's short
  fingerprint; an Ed25519 **device key** made from the app's random source
  (§ 5.4), whose polls are signed; an **invitation**'s code or link
  (§ 5.5), approved at once. The token, the key and the pinned server key
  go to a `CredentialStore` the app implements, as homebrew pins do, and
  come back from it by the server's `uid`. A page to approve on that is plain
  `http://` is refused, and `Error::reason()` says so
  (`Reason::insecure_verify`): it is often a proxy that does not tell the
  server that people come over https.
- **Signed requests** (§ 5.4, RFC 9421): every request that carries a
  bound token signed by the `RequestSigner` the client fills,
  `DeviceSigner`, exactly as § 5.4 writes it: the label `lantern`,
  `"@method" "@target-uri" "authorization"`, then `"content-digest"` with a
  body (and its `Content-Digest`), `created`, a new nonce from the app's
  random source, `keyid` and `alg`. Its bytes are those of
  `spec/vectors/signatures.json`, which the unit tests pass byte for byte,
  and a server's check (`check_signature`) refuses each of the vectors'
  refused requests with its code. The device's clock is set by the
  server's `Date` (Annex B.9); a signature refused as `signature_expired`
  is signed again with the server's clock, once (L-5.4-8); a 401 for a
  signature says, from `Accept-Signature`, when only pairing again mends
  it. A token and a signature go to the server's origin alone (§ 2). A
  signature refused as `signature_replayed` is signed again too, once,
  with a new nonce.
- **The server's key** (§ 5.3): a `ServerTrust` the transport asks for
  each connection, with the leaf certificate's SPKI: the CA store decides,
  or a pin does, whatever the certificate; before pairing, any key is taken
  and recorded, to show its short form next to the code, then pinned for
  the polls. No token goes over a connection nobody verified.
- **The read side of the protocol**: the handshake and its `features`, the
  apps' listing with its cursors, what a device is missing, `changes`,
  `sections`, titles (one, many, their changes), homebrew (the listing, an
  entry, the updates of what is installed), cheat sets and their text, with
  `Lantern-Platform` on every call.
- **The routes that write**: save backups (§ 9) listed, downloaded,
  removed, sent in one request with their `Content-Digest` and § 9.2's
  headers, or resumably (§ 9.3): `POST` the upload, `PATCH` chunks with
  `Upload-Offset`, `HEAD` to resume after a cut or a `409` (its
  `Lantern-Chunk-Size` gives the chunks back to an app that kept the
  upload's address alone: `Client::upload_head()`), the whole archive's
  SHA-256 checked by the server; cheat sets written, replaced and
  removed (§ 10); requests made, listed and withdrawn (§ 11).
- **The administration API** (§ 5.7): accounts, devices, the pairings
  waiting (each with its code and key, to compare with the console's
  screen), invitations, and deleting an account, its name typed again.
- **One's own account** (§ 5.8): what the account is, its devices, the name and
  the app of this one, signing out, and what its devices did, erased at once.
- **Messages** (§ 5.9) with those who run the server, sent once however many
  times a cut makes the app send them, and an administrator's answers and
  announcements; the event `message` says when to read again. An administrator's
  message may also hold blocks of text, an image, buttons, a level and a way to
  be shown (`rich_messages.hpp`), and ask for an answer.
- **Telemetry** (§ 5.10, `telemetry.hpp`): what this console says of itself (its system,
  its games, its homebrew, the minutes played by week) to a server that asks for it, once
  its user agreed to each section and each use, counting in the server's rankings of games
  being one; nothing leaves outside of that agreement. `ranking_of()` says which ranking a
  section is (§ 6.5). A server keeps it, with its history, for the uses its owner named and
  each user agreed to, and makes the rankings, from as many accounts as its owner chooses.
- **What a server asks for** (§ 5.10, `asks.hpp`): the choices of telemetry that its owner proposes or
  requires, read in the handshake before any token; the screen to show before the code where something is
  required, `agreed` in the pairing request, no code asked for when its user refuses or when the app is older
  than what the server asks, and a device held to it (`403` `agreement_required`). While a code is shown
  (§ 5.2): where the pairing stands (`waiting`, `seen`, `refused`, `expired`) and the time left, counted by
  the device's own clock.
- **Games left for a console** (§ 23, `pickups.hpp`): what this console does with one left from elsewhere
  (`none`, `ask` or `auto`, its user's choice), those that wait for it, what became of each, and leaving some for the
  account's consoles. A pickup gives no right and skips no check.
- **The server's companions** (§ 26, `companions.hpp`): the other servers of the same owner, an invitation there for
  this console, and which one to offer, to trust, or to follow at another address
  ([below](#the-servers-companions)).
- **What a server says of itself** (§ 4.2, `icon.hpp`): `about` in the
  handshake, and its icon, checked before anything decodes it.
- **A maintenance of the server** (§ 4.4, `maintenance.hpp`): the families it
  closes are asked nothing until it is time, one client reads the handshake for
  all, and a download goes on where it stopped
  ([below](#a-maintenance-of-the-server)).
- **A server's line for its files** (§ 25, `line.hpp`): a download waits for its
  turn when the server sends as many files as it can, the app shows its place
  and may use a pass ([below](#waiting-ones-turn)).
- **The consoles a package is made for** (§ 6.1, § 8.2, `consoles.hpp`): said
  before the download and read from the file after it, and the build of a
  homebrew for this console.
- **Events** (§ 18, `events.hpp`): the stream of Server-Sent Events, read
  as the transport hands the body over by a parser of our own (lines and
  events bounded, `retry`, `id`, heartbeats, fuzzed), resumed with
  `Last-Event-ID`; each event the client knows, of a schema it reads, goes
  to the app, the others are skipped; long polling with `wait` for a
  console that cannot keep a connection open. The library has no timers:
  `event_silence_limit()` gives the transport's read timeout, and
  `reconnect_delay()` how long to wait before connecting again.
- **Mirrors and peers** (§ 19, `peers.hpp`): a file taken from a mirror
  or a paired console of the LAN is checked by the server's size and
  SHA-256 like any, with nothing of the server's sent to it but a grant to
  a peer, plain HTTP on a private network only; grants asked of the server
  and checked on a peer's side as § 19.3 writes them (the canonical
  payload, strict Ed25519); peers found by the discovery datagram; and
  `PeerGate`, a peer's side without networking of its own (below).
  The mirrors a server names in a grant (§ 19.7, `sources.hpp`), measured,
  left when they lie or slow down, passed by while they ask to come back
  later, each chunk checked as it comes (§ 22.5), by the server's index or the
  one that another server of the same file gave (`use_index()`, § 22.6).
- **While the server is away** (§ 27, `offline.hpp`, `nearby.hpp`): the permit
  it signed in advance, kept with the catalogue, on which its mirrors and the
  consoles it vouches for give the same files; and the side of a console that
  shares, `OfflineHolder` (below). A `Server` signs those permits and takes
  them back (`offline_store.hpp`).
- **What slows a download** (`transfers.hpp`): what a server says of itself
  (`Lantern-Pace`, § 6.7), the waits it asks for, and the section `transfers`
  of telemetry (§ 5.10) made from what the app measured ([below](#what-slows-a-download)).
- **Sync** (§ 20, `sync.hpp`): wishes and what a console has installed,
  read and written only once the app set the user's consent (`installed`
  by name), the account's `generation` kept so that data deleted is never
  written back, `If-Match` for a write all or nothing (`412`), and
  § 20.4's merge rule with its canonical JSON, for an app that keeps a copy.
- **Encrypted save backups** (§ 9.4, `encrypted_save.hpp`):
  `lantern-save-e2e-1`, XChaCha20-Poly1305 from Monocypher (the IETF
  construction, which the vectors check byte for byte), HKDF-SHA-256 over
  our HMAC-SHA-256, 64 KiB chunks streamed both ways with one chunk in
  memory, an upload that resumes by encrypting again to the same bytes (the
  archive an `UploadSource` gives must stay the same, byte for byte, from the
  digest's pass to the end of the upload, L-9.4-10: a snapshot, or a file nothing
  writes; `EncryptingSource` keeps each chunk's 16-byte tag from its first
  sealing and `read` fails with `Category::integrity` when a chunk seals to
  another, L-9.4-11), the recovery phrase and the QR text, and every secret wiped.
- **An app's own backups** (§ 9.5, `app_backups`): what an app holds of its user (a play history, its
  settings), sealed on the device under `lantern-app-e2e-1` with a wrapping key of each homebrew's own, listed, sent,
  opened and erased. Sending and opening keep one 64 KiB chunk in memory, whatever the backup's size. The server core
  keeps them once its owner turned them on, without ever being able to read one ([below](#server-core)).
- **Static libraries** (§ 21, `static_library.hpp`): a library read as
  files, over HTTP(S) or through the app's own file I/O, its pages
  chained, its files checked, and what a server would answer computed on
  the device (what is missing, homebrew updates). `find_library()` looks
  for one at an address in § 21.3's order: the origin's
  `/.well-known/lantern` (a server's handshake, not a static library's),
  then `<address>/lantern.json`.
- **Writing a static library** (§ 21, `static_export.hpp`):
  `export_static_library()` writes any `Library` (what a server would
  serve: apps, titles, homebrew, cheat sets, and their files) as
  `lantern.json` and `v1/` into a `StaticSink`, the app's own storage (a
  USB key, an SD card; `adapters/posix/posix_static.hpp` has a folder).
  The documents are a server's, the listings sorted by name as § 2.3
  compares names (`caseless.hpp`: NFD, case folding, NFD, Unicode's own
  tables, checked against Python's `unicodedata` over every code point),
  cut into pages with their cursors fixed; every file is copied and checked
  again by its SHA-256, and never left in the library when it fails. An
  export replaces an earlier one and nothing else of the folder, keeps the
  members of its `lantern.json` it does not know, and writes nothing over a
  `lantern.json` of a newer schema. `StaticExportOptions::about` says who
  runs the shelf, its icon among the files. The same library gives the same
  files each time, in the order and the pages of the Python and Go
  generators.
- **Variants and packages a device cannot use** (§ 6.1 to § 6.3,
  `variants.hpp`): an app's `requires` tokens and `includes`; the listing's
  `format` filter (`AppsQuery::format`); `formats` and `satisfies` of what
  is missing (`MissingRequest`, `std::optional` so that an empty array,
  which leaves out every app, differs from none), applied by
  `StaticLibrary::missing` as a server does, the versions an installed app
  includes counted as installed (L-6.3-4). `install_decision()` says whether
  a client installs an app (`Install::install`, or `unavailable` with
  reasons: its format, a token it lacks, an update an installed app already
  `included()`, L-6.1-3 to L-6.1-5), and `prefer_variant()` picks the
  variant among those of one `app_id` and `version_code` (Annex B.15: the
  fewest `requires`, the smallest `size`, the smaller `id`). A `nup` is a
  package a launcher runs from the SD card (Annex A.1): a client places it,
  never installs it, and its app says `requires` `sd-launcher`;
  `nup_files()` says where to write it and in which parts (`/Games/<name>
  [<app_id>][v<version_code>].nup`, on FAT32 `nup_part` bytes at most each,
  `.nup.001`, `.nup.002`; L-A.1-2, L-A.1-4). `PartsForm::folder` gives the
  parts as a folder (`….nup/00`, `01`), for a launcher that reads no `.001`.
  A client that cannot install may place an `nsp`, `nsz`, `xci` or `xcz` of the
  first Switch with no `requires` for a launcher: `launcher_placeable()` says
  whether, and `launcher_files()` where and in which parts, under the folder
  the user agreed to (L-A.1-7 to L-A.1-11). The unit tests
  pass `vectors/app-requires.json` and `vectors/nup-placement.json` and
  `vectors/launcher-placement.json`; the integration tests list the
  reference server's `[LZ4]` variants.
- **Discovery** (§ 4.1): the datagram to UDP 47115, the replies read
  bounded and with the `schema` rule, each server once, through a
  `UdpSocket` the app gives (`adapters/posix` has one); with `peers`, the
  consoles that share their files too (§ 19.5). **DNS-SD** (`_lantern._tcp`
  and `_lantern-peer._tcp`, `browse_dnssd()`, `lantern/dnssd.hpp`) over the
  same `UdpSocket`: one question to `224.0.0.251:5353` (`ff02::fb` on an IPv6
  socket, `UdpSocket::is_ipv6()`; the overload with two sockets asks on both)
  from a port of the app's own, which responders answer straight back
  (RFC 6762 § 6.7), so no group is joined; an instance whose answer came
  without its port or TXT is asked for them once, and a server's advertisement
  is held to the rules of its datagram reply. `DnssdOptions::ip_version` says
  which address of a host is offered (`all`: its IPv4 one, else its IPv6 one);
  a link-local IPv6 address keeps the zone of its answer's source
  (`fe80::1%eth0`, `%25eth0` in the origin, RFC 6874) and is not offered
  without one.
- **The server's announcement** (§ 4.1, L-4.1-1 to L-4.1-4, `lantern/announce.hpp`):
  `DiscoveryResponder` answers the datagram (a request of schema 1 only, from
  a local address only, five answers a second at most for an address, the
  uid, name, port, base and versions of the handshake), and `DnssdResponder`
  advertises `_lantern._tcp` (`for_server()`: `uid`, `path`, `v`) or, for a
  console that shares its files, `_lantern-peer._tcp` (`for_peer()`: `uid`,
  `servers`, `path`, `v`, `tls`). It probes for the instance's name and takes `Name (2)`
  when another holds it, announces twice, answers a question on the group, one
  that wants a unicast answer and a one-shot question (RFC 6762 § 6.7), and
  says goodbye. `DiscoveryResponder::for_peer()` answers for such a console the
  requests that ask for the peers, and those alone. Both work over the `UdpSocket` the app gives, one datagram at
  a time (`serve_once()`, called from the app's loop or thread); the POSIX
  adapter's `UdpServerSocket` binds the port and, for mDNS, joins the group on
  each of the device's addresses (`local_ipv4_addresses()`); an IPv6 socket
  (`UdpServerOptions::address` `::`, group `ff02::fb`, `local_ipv6_addresses()`)
  is one more, the responder serving both: its AAAA records go beside the A ones.
- **Deprecation** (§ 3.4): each `Deprecation` and `Sunset` a server sends
  goes to the app's `DeprecationLog`.
- **Downloads that are checked**: `Range` and `If-Range` to resume, the
  SHA-256 computed as the bytes come, `Repr-Digest`, `Content-Range` and
  `Content-Length` checked against the listing. Nothing is done until the
  whole file's digest matches; the hash's state can be saved with a partial
  file and taken up after a restart.
- **The `schema` rule** (SPEC.md § 3.2): every reader gives an empty
  optional for a document of a newer schema, never an error; a document
  without `schema` is an error; unknown fields are skipped; `rewrite()`
  rewrites a document and keeps the keys it does not know, and refuses to
  write over a newer one.
- **Homebrew, as § 8 asks a client**: manifest paths checked (no `..`, no
  absolute data path, no drive letter, backslash, colon, quote or control
  character, nothing outside the profile's roots), an install plan that
  splits the paths that need no consent from those that do, the package for
  the device's architecture, ed25519 signatures (Monocypher) over the
  canonical bytes of § 8.4, key pinning through a store the app keeps, a
  port's data checked before it launches, and § 8.7's offer, warn or refuse.
- **The platform profiles** of Annex A: ids (checked by hand, no
  `<regex>`), `version_code`, formats, roots, architectures.
- **The TLS transports**, optional targets: `Lantern::curl` (libcurl and
  the TLS it was built with) and `Lantern::mbedtls` (mbedTLS 2.28 or 3, for
  the consoles), both pinning through `ServerTrust`.

## Server core

`lantern/server.hpp`: what answers the protocol's routes, with no HTTP
framework and no socket of its own, as `PeerGate` is for a peer. Eleven slices so
far: **Lantern Core, read-only**, **tokens, pairing and signatures**, the
library's **changes, sections, titles, homebrew and cheat sets**, the
**save backups**, the **apps' own backups**, the **requests and the administration**, the **events**, and the
**peers and sync**, the **chunk indexes** of differential updates, and the
**compression** of JSON answers.

- gzip (§ 2.1, L-2.1-1 to L-2.1-3): a JSON answer of `compression_min` bytes
  (256) or more goes out with `Content-Encoding: gzip` when the client's
  `Accept-Encoding` allows it (q-values, `*` and `identity` read as RFC 9110
  says; `accepts_gzip()`), written by `gzip()` (`lantern/deflate.hpp`: LZ77 over
  a 32 KiB window and the fixed Huffman code, CRC-32, no zlib, the same bytes
  for the same input, read back by `gunzip()`). It carries `Vary:
  Accept-Encoding` and an ETag of its own (`"tag-gzip"`, which answers
  If-None-Match; a HEAD says what the GET would). A file, a range, a stream, a
  304 and an answer that would not be smaller are never encoded.
  `ServerOptions::compression` turns it off.
- br and zstd (§ 2.1), when the build links libbrotli and libzstd
  (`LANTERN_BROTLI`, `LANTERN_ZSTD`: `AUTO`, `ON` or `OFF`, `AUTO` by default
  when Lantern is the project being built, `OFF` for an app that adds this
  folder, which asks with `ON`; `cmake/LanternCompression.cmake`). Nothing of
  them is written here. `choose_coding()` (`lantern/coding.hpp`) reads
  `Accept-Encoding` and picks the coding of the highest weight among those the
  build writes, br before zstd before gzip on a tie, as the Rust server does;
  `compress()` writes it (zstd level 3, br quality 4 over a 4 MiB window). Each
  coding has its own ETag suffix (`"tag-br"`, `"tag-zstd"`, `"tag-gzip"`). A
  build without the libraries offers gzip, and the suite's `compression.json`
  check warns; with them it passes (the conformance test asks for it).
  `coding_available()` says what a build writes. An installed package keeps the
  absolute paths of the libraries it was built with.

- the handshake at `/.well-known/lantern` and `<base>/v1` (§ 4.2), which lists
  only what the server serves: `features` says `library`, `titles`, `changes`,
  `sections`, `homebrew` and `cheats` when the library offers them (the last for
  a caller with the scope `cheats`, which anonymous callers hold on a public
  server), `saves` and `encrypted_saves` for a caller with the scope `saves`
  when the server has a `SaveStore`, `app_backups` for a caller with that scope
  once they are turned on, `requests` for a caller with that scope
  when the server has a `RequestStore`, `admin` for a caller with that scope
  when the account store administers, and `pairing` and `signatures`
  when the server has accounts, and nothing else; the account is
  the caller's (`anonymous`, `active` or `frozen`, its scopes, whether its
  token is bound), `limits.page_size` is the largest page, and, with saves,
  `save_body`, `save_size`, `saves_kept_per_title`,
  `saves_total_size` and, with a store that keeps lineage, `save_lineage`, with the apps' own backups,
  `app_backup_size` and `app_backups_kept`; with telemetry, what it asks for, `telemetry_size`,
  `telemetry_days`, `telemetry_history_days` and `rankings_accounts`;
- the platforms (§ 4.3), the listing of apps (§ 6.2) with `platform`, `type`,
  `format`, `title_id`, `q`, the sorts `name`, `added` and `release`,
  `page_size` and cursors that are sealed (HMAC-SHA-256, a secret drawn from
  the app's `RandomSource`) and neither skip nor repeat an app, and
  what a device is missing (§ 6.3), computed by the same `missing_apps()` as
  a client does over a static library;
- the files (§ 6.6): `Range`, `If-Range`, 206, 416 with `Content-Range`,
  `Repr-Digest` of the whole file on every answer, HEAD, a strong ETag; a
  file is read piece by piece through a `FileReader`, never held whole; the
  strong ETag answers `If-None-Match` (or `*`) with 304, before any `Range`;
- `ETag` and `If-None-Match` (304), `Vary` and `Cache-Control` (§ 14),
  errors as `application/problem+json` (§ 12), request documents read with
  the `schema` rule (§ 3.2), I-JSON and § 13's bounds (§ 2.3), a parameter
  given twice refused (§ 2.4);
- browsers (§ 2.5): CORS for the origins the app allows, with preflights
  answered without a token, and `Strict-Transport-Security` over HTTPS (§ 2).

```cpp
lantern::MemoryLibrary library("/api/lantern");          // or the app's own lantern::Library
library.add_app(draft, package_bytes);                   // size and SHA-256 from the bytes
lantern::ServerOptions options;
options.uid  = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";   // a lower case UUID, version 4 or 7
options.name = "Lea's shelf";
options.cors_origins = origins;                          // {"https://app.example.org"}
auto server = lantern::Server::create(library, options, random, clock);

// In the app's HTTP server, for each request it parsed:
lantern::ServerRequest request;                          // method, decoded path and query, headers, body, scheme, target, remote
const lantern::ServerResponse response = server->handle(request);
// response.status, response.headers, response.body, or response.file: the
// bytes [offset, offset + length) of file->reader, to read as they are sent
```

`Library` is the app's: its platforms, its apps (every variant, at least those
a filter keeps; the server applies the filter itself) and the file of a name.
`MemoryLibrary` is a complete one, for tests and demos; it refuses an app that
breaks § 6.1 or its platform's profile. `Server::handle()` may be called from
several threads when the library's and the account store's methods can be.
`parse_target()` splits and decodes a request target for an adapter;
`problem_response()` answers what an adapter cannot read.

### Changes, sections, titles, homebrew and cheat sets

A `Library` offers these families by overriding methods that, by default,
offer none, so that a library written for the first slice keeps working:

- **Titles** (§ 7): `offers_titles()` and `titles(languages)`, every title (the
  server narrows by platform and id itself): `GET <base>/v1/titles/{title_id}`
  (404 for an unknown one, 400 when several platforms have the id and the client
  named none), `GET <base>/v1/titles?ids=` for 1 to 100 ids at once (each id in
  `titles` or in `unknown`, once), and the images of `GET <base>/v1/media/{name}`,
  which `media(name)` reads, served only if a title shows them, with
  `Cache-Control: public, max-age=31536000, immutable` (`private` with a
  token). `languages` is the request's `Accept-Language`, as written; a library
  with texts in several languages picks the best (§ 2.2).
- **Changes** (§ 6.4, § 7.3): `journal()` returns a `Journal` (its `position()`
  with an `epoch`, the position now and the oldest it answers from; the apps
  added and removed, the titles changed and removed, since a position). The
  server seals each position into a `since` token (HMAC-SHA-256, like the
  cursors, of a kind of its own for the apps' and the titles' changes):
  without `since`, `GET <base>/v1/changes` gives no app and the token of now;
  a token the server never gave is a `400`, one of another epoch or older than
  the journal a `410`. `GET <base>/v1/titles/changes` follows the same rules,
  with `more` for a journal that gives part of them (`TitleDelta::more`, and `through`, the position
  its token goes on from; `MemoryLibrary::limit_title_changes()`); without a journal, it
  gives a token that no one can use (`410`). With the events, `wait` makes it
  a long poll (see **Events** below).
- **Sections** (§ 6.5): `offers_sections()` and `sections(languages)`; the
  server leaves out the apps of another platform and the ids the library does
  not have, and a shelf left empty.
- **Homebrew** (§ 8): `offers_homebrew()` and `homebrew(languages)`, every entry
  with the manifests of its packages. `GET <base>/v1/homebrew` is a page sorted
  by name with `platform`, `q`, `kind` (a kind the library does not know is
  read as `app`, § 8.1) and `genre`, and no manifest; `GET .../homebrew/{id}`
  gives the entry with them (404 for an unknown id, 400 when several platforms
  have it and the client named none); `POST .../homebrew/updates` (a platform
  required) pages the entries newer than the builds installed. The packages
  are files, served by `file(name)` like an app's. The signature (§ 8.4) is the
  author's: the library holds it, the server serves it as it is, and
  `MemoryLibrary::add_homebrew()` refuses one that does not verify.
- **Cheat sets** (§ 10): `offers_cheats()`, `cheats()` and `cheat_file(id)`;
  `GET <base>/v1/cheats` (filters `platform`, `title_id`, `build_id`) and
  `GET .../cheats/{id}`, the set's text as a file, need the scope `cheats`.
  A library that returns true from `writes_cheats()` also takes `POST`, `PUT`
  and `DELETE` from tokens with `cheats.write`: the server checks the set
  (§ 10, § 13, Annex A: the platform's build_id and text format, 1 MiB at most,
  409 for a set that exists) and calls `write_cheat()` and `delete_cheat()`
  one request at a time. A library that does not answers 405. A body above
  1 MiB needs an adapter that takes it: `ListenOptions::max_body`, 3 MiB for
  the largest set once escaped.

`MemoryLibrary` serves them once told to: `add_title()` (refuses what § 7.1
and Annex A do not allow), `add_media()` (an image on the server's origin,
named by its SHA-256), `add_section()`, `add_homebrew()` (the entry and the
bytes of its packages, whose `size`, `sha256` and `manifest_sha256` must be
right; it refuses what § 8 and the profile do not allow: paths, roots,
architectures, signatures, a port's data, requirements), `add_cheat()` and
`accept_cheat_writes()`, `keep_journal(n)` for the last `n` changes (call it
before the first one), and `remove_app()`, `remove_title()`, `remove_section()`,
`remove_homebrew()` and `remove_cheat()`; the journal records the apps and the
titles.

```cpp
library.keep_journal();
auto icon = library.add_media(png_bytes, "png");         // an Image: url and sha256
lantern::Title title;
title.platform = "switch"; title.title_id = "0100AB1200010000"; title.name = "Lumen Drift";
title.icon = *icon;
library.add_title(title);
library.add_section("new", "New this month", app_ids);
```

### Tokens, pairing and signatures

Give the server an `AccountStore` (`lantern/accounts.hpp`) and it takes
`Authorization: Bearer` tokens, pairs devices and checks signed requests:

```cpp
lantern::MemoryAccountStore accounts;                    // or the app's own lantern::AccountStore
accounts.add_account("lea", {"library", "saves"});       // an account and its scopes (§ 5.7)
options.accounts = &accounts;
options.require_auth = false;                            // true: a private server, 401 without a token
options.spki = sha256_of_the_tls_key;                    // the approval page shows its short form (§ 5.3)

// The app's approval page, once the user is signed in there (§ 5.2):
server->approve_pairing(typed_code, "lea");              // the scopes asked for that the account holds
```

- **Tokens** (§ 5.1): 256 random bits, `et_` and base64url. The store keeps
  the SHA-256 of a token, never the token; the server hashes what it is sent
  and asks the store for the device by that hash, which the memory store
  compares in constant time. A device's scopes are cut back to its account's at
  every request. An unknown, revoked or expired token, another scheme and an
  empty token give `401` with `WWW-Authenticate: Bearer` (and
  `error="invalid_token"` when a token was sent); a valid token without the
  scope, `403 forbidden`; one of a frozen account, `403 account_frozen`, but for its messages (below).
  `options.token_lifetime` makes new tokens expire. A server without accounts
  takes no token at all. Secrets are never written to an error, and the
  library keeps no log.
- **Suspension** (§ 5.11): `accounts.suspend_account("lea", why, nullptr)`, with a `Suspension` of a `reason`, its
  `language`, an `until` (Unix seconds) and `messages`, or `PATCH .../admin/users/{name}` with `state: frozen` and
  `suspension`. The handshake says it to the one suspended (`account.suspension`: `of`, `reason`, `language`,
  `until`, which a `Client` reads into `Handshake::account.suspension`), the reason is also the `detail` of their
  `account_frozen` errors, and it ends by itself at `until`. Their messages stay open (`messages = false` closes
  them), with no button but `answer` and `link`; nothing else does. Write in `reason` only what that person may
  read. A store of your own keeps it by overriding `suspend_account()`, and erases it in `change_account()` when given
  a state; a store without them serves as before.
- **Pairing** (§ 5.2): `POST <base>/v1/pairing` gives a code of the specified
  alphabet (8 symbols, 40 bits, in groups of 4), the approval address with the
  code in it (`verify_complete`), and a poll address of 192 random bits;
  `GET` on it answers `202` while waiting, then the token once, then `410`. A
  code lives 10 minutes at most; the polls are counted from the last one
  answered (`429 slow_down` with the seconds left); pairing requests per
  address and wrong invitation codes per address are limited
  (`options.pairing_requests`, `invitation_attempts`). A key of small order
  or that does not decode is a `400` (L-5.4-12). `Server::waiting_pairing()`,
  `approve_pairing()` and `refuse_pairing()` are the app's side: approval
  never goes through the device.
- **The approval page** (§ 5.3): `GET <verify>` (`/pair`) shows the code and
  the short fingerprint of `options.spki`, and approves nothing. An app with a
  page of its own gives `options.verify` an absolute address.
- **Signed requests** (§ 5.4): a request with a bound token carries a
  signature of `@method`, `@target-uri`, `authorization` and, with a body,
  `content-digest`, checked in the specified order (`signature_required`,
  `signature_invalid`, `signature_expired`, `signature_replayed`) and answered
  with `Accept-Signature`; a body that does not match its `Content-Digest` is a
  `422 digest_mismatch`. The window (`options.skew`, 300 s) and the replay
  memory (a nonce is kept per key for twice the window, in `options.nonce_limit`
  entries, 200,000 unless told, a tenth of them at most for one key and a quarter for
  one network, or `options.nonce_network_limit`; full, the server answers `429` rather than forget) are read from the
  `Clock` given to `Server::create()`. A pairing made with a key polls with
  requests signed by it. `options.bound_only` refuses tokens without a key.

**Behind a reverse proxy.** The limits of pairing, of event streams and of the signatures remembered count by
address, an IPv4 one or an IPv6 /64, and behind a proxy every client has the proxy's. Name it, and they count a
client by its `X-Forwarded-For` address, as far as these proxies vouch for it:

```cpp
constexpr std::array<std::string_view, 1> proxies { "10.0.0.0/8" };   // networks or addresses; none by default
options.trusted_proxies = proxies;
```

`ServerRequest::remote` stays the connection's address: the server reads the header itself. Two cases have no limit
of remembered signatures by network, so that a fleet behind a proxy is never locked out: a proxy you did not name,
when its address is local and it sends `X-Forwarded-For` or `Forwarded` (or speaks over a Unix socket: `remote` is
empty), and a named one that does not say who its client is. A client's own header never picks its address. An app
that learns the address another way gives it in `remote`, and says with `remote_shared` when it is only a proxy's.

**Save backups** (§ 9, the scope `saves`; `options.saves`, which needs accounts).
A backup belongs to the account whose token wrote it, and no other sees it.

- the listing (§ 9.1), newest first per title, filtered by `platform` and
  `title_id`, with its ETag; a backup's archive as a file (§ 6.6: `Range`,
  `Repr-Digest`) and its removal (204, then 404);
- a save in one request (§ 9.2): the `Content-Digest` is required (400) and
  checked as the body is read (422 `digest_mismatch`), the fields of the
  `Lantern-*` headers are held to § 13, a body above `save_limits.body` is a
  413, and an archive that is no zip a 400;
- the resumable upload (§ 9.3): open (413 above `save_limits.size`), `HEAD`
  for `Upload-Offset`, `Upload-Length` and `Lantern-Chunk-Size`, `PATCH` a
  chunk (409 with the server's offset, 413 above the chunk size, the chunk's
  own `Content-Digest` checked and a chunk that fails it taken back), `DELETE`;
  the last chunk checks the whole archive's SHA-256, and an upload not
  finished by `options.save_limits.upload_hours` is gone. An account holds
  `uploads_per_account` (8) uploads open and `upload_bytes` (4 GiB) announced
  at once, the server `uploads_total` (256): past them, 429 with `Retry-After`
  (413 for one upload above `upload_bytes`). A chunk cut by a
  lost connection stays as far as it came (HEAD says how far), unless it
  carried its digest. Resuming appends from the server's offset; this server
  does no delta of its own, as the Python one does none;
- the oldest backups beyond `save_limits.kept` per title, platform and account
  are dropped;
- `encrypted_saves` (§ 9.4, `options.encrypted_saves`, on by default): a backup
  with an `encryption` (`lantern-save-e2e-1` and a key id of 16 hex digits,
  in the upload's document or in `Lantern-Save-Encryption`) is kept as sent,
  never read, its `sha256` and `size` those of the encrypted bytes, only
  checked to begin with `LTNE2E01` and its key id; the listing gives its
  `encryption` and the archive is `application/octet-stream`. With the option
  off, such a backup is a 400 (L-9.4-5) and the handshake does not offer it.

`SaveStore` (`lantern/saves.hpp`) is the app's own store, behind a few
methods: the backups and the uploads per account. A body never reaches it
whole: `append()` takes it piece by piece (a save sent in one request goes
through an upload of the store's too), and `upload_state()` gives the
SHA-256 of what the upload holds. `MemorySaveStore` is a complete one, for
tests and demos. To keep a large save out of memory, an adapter that does
not buffer a body sets `ServerRequest::stream` (a `BodyReader`) and
`stream_length` and leaves `body` empty; the server reads it on the upload
routes alone and answers 413 on any other. The POSIX listener does so for a
body above `max_body` and up to `ListenOptions::max_stream`. A streamed body and a
response have `ListenOptions::deadline` in all, plus what their size needs at
`min_rate` (4096 bytes per second by default): a client that reads or sends a
byte at a time is dropped. Pairing and invitation limits count an IPv6 address
as its /64 and an IPv4-mapped one as its IPv4 address.

`AccountStore` is the app's own store behind a few methods (accounts, devices
by token hash, pairings); each must be atomic and safe from several threads.
`MemoryAccountStore` is a complete one, for tests and demos. The `random`
given to `Server::create()` must outlive the server: it draws the tokens, the
codes and the poll addresses.

**Requests for games** (§ 11, the scope `requests`; `options.requests`, which needs
accounts). `GET <base>/v1/requests` lists the account's own, newest first, of the
platform named; `POST` asks for a title (`201`, or `200` with the open request for
the same title; the platform defaults to the client's), `DELETE <base>/v1/requests/{id}`
withdraws one (`204`, `404` for another account's). `done` and `declined` are final
(L-11-3): an admin decides an open request through `POST <base>/v1/admin/requests/{id}`
(below), a declined one gives its `reason` to its requester. The server leaves its
library to the app, which reads it when asked, so a request is marked `done` by the
first request or step of a stream after the library changed (a library that tells the
server, `Library::observe()`, or `Server::library_changed()`) and after `create()`, which
catches what changed while the server was down (`options.settle_requests`, on by
default; the library is never read from its own call). An app that turns it off, or
wants it at once, calls `Server::settle_requests()` (it marks those whose title has an
app now). `RequestStore` (`lantern/requests.hpp`) keeps the documents;
`MemoryRequestStore` is a complete one, `DurableRequestStore` one that survives a
restart (below). At most 1000 requests are open
per account (`429`).

**What the server says of itself** (§ 4.2; `options.about`, a `ServerAbout`). Who runs it, a text, its icon (a
square PNG or JPEG, not animated, 64 to 512 pixels, 256 KiB at most: `Server::create()` refuses another), its site
and the account's page, in the handshake of every caller, with or without a token: put in it only what may be
public. The icon is served without a token at an address that holds its SHA-256. `motd` and `text` are one text, in
`options.language`, or one per language (`motds`, `texts`), given in the best the caller accepts.

**Each account's devices and activity** (§ 5.8, the scope `account`). The family comes with `accounts`: `GET
<base>/v1/account` for any active token, `GET .../account/devices`, `PATCH` and `DELETE .../account/devices/current`
(the device's new name and its app; signing out, a frozen account's device too). When each device last came is kept to
the minute; its key and its address are never shown. Activity is kept only with `options.activity`: pairings, sign-outs,
files read (once a day per device and title), backups and requests, for `activity_days` days (0 to 90, 30 by default),
erased by its account at any time (`DELETE .../account/activity`). Without a store the list is empty and
`limits.activity_days` is 0. `ActivityStore` (`lantern/activity.hpp`) keeps them: `MemoryActivityStore`, or
`DurableActivityStore` (below). `Server::revoke_device()` signs a device out from the server's side and notes it.

An `AccountStore` of the app's own implements two more methods for it, `update_device()` (the name and the app) and
`used()` (when a device last came), and keeps `app` and `last_used` with a device and `app` with a pairing.
A store that does not still works: renaming a device is then a `500`, and `last_used` is not said.

**Messages** (§ 5.9; `options.messages`, which needs accounts), between the accounts with the scope `messages` and
those with the scope `admin`: `GET`/`POST <base>/v1/messages`, `POST .../messages/read`, `DELETE .../messages/{id}`,
and `GET`/`POST <base>/v1/admin/messages`. The same `client_id` sent again gives the message already kept; past
`options.message_limits` (`MessageLimits`: a text's size in bytes, a minute, a day, how many are kept and for how
long) an account gets `429`; what is old or expired is erased; an announcement is seen by the accounts there are when it
is written. The event `message` gives each account its own count of unread ones, and never the text.
`Server::write_message()` and `Server::messages()` are for the server's own pages.

What the administrators may put beyond a text is `options.message_parts`, nothing by default:

```cpp
options.message_parts       = lantern::MessageParts::all();   // or some of them:
options.message_parts.image = 0;                              // no image (512 KiB at most otherwise)
options.message_parts.views = false;                          // nobody says what they saw
```

`MessageParts` holds the level `quiet`, the ways to be shown (`displays`), the blocks of `rich`, the bytes of an
`image`, the kinds of `actions` and the `views`; the handshake announces them and what is not announced is refused.
`Server::set_message_parts()` changes it while the server runs: a part turned off leaves the messages written before
too, and turning `views` off erases what was seen. `Server::keep_message_image()` keeps a PNG or a JPEG for the messages
to come (a day when none names it, then as long as its last message), and `Server::message_recipients()` gives the
answers and, of the accounts that agreed alone, what they saw. The routes are `PUT .../messages/{id}/answer`,
`GET .../messages/images/{sha256}`, `PATCH .../account` (`views`), `PUT .../admin/messages/images/{sha256}` and
`GET .../admin/messages/{id}/recipients`. With telemetry, the server's own pages may choose by it whom to write to:
`Server::write_to_consoles()`, below.

`MessageStore`
(`lantern/messages.hpp`) keeps them: `MemoryMessageStore`, or `DurableMessageStore` (below). Give the scopes `account`
and `messages` to the accounts that should have them: a device paired before asks for them by pairing again. Deleting an
account erases its activity and its messages with the rest. `unit/account_messages_tests.cpp` plays both families, and
the contract of the stores; `unit/server_message_parts_tests.cpp` does it for what a message holds beyond its text. A
`MessageStore` of the app's own keeps working as it is, for texts alone: to take the parts, it says `keeps_parts()` and
implements what follows it in the class.

**Services** (§ 5.12) and saves closed to new ones (§ 9.1):

```cpp
options.services = { .app_backups = lantern::ServiceLevel::required, .saves = lantern::ServiceLevel::proposed };
server->set_saves_new(false);   // no new save; those kept are listed, given and erased
```

`ServerOptions::services` (`optional` by default) is said to every caller in the handshake's `asks`, only for a
service that is offered and takes new ones; `Server::set_service_levels()` changes it while the server runs. A
pairing that asks the scope of a required service without naming it in `agreed_services` gets `403`
`agreement_required`, an invitation's too, and the invitation is not spent. Show `PendingPairing::agreed_services`
on your approval page, and keep it in your `AccountStore`; `/v1/admin/pairings` lists it. A paired device is never
held for a service.

**The apps' own backups** (§ 9.5; `options.app_backups`, an `AppBackupStore`, which needs accounts), for the scope
`app_backups`, which `saves` does not give. A server does not take them until its owner says so:
`options.app_backups_mode` is `AppBackupsMode::off` by default, `open`, or `closed` (those kept are still listed, given
and erased, a new one is a `403`), and `Server::set_app_backups_mode()` changes it while the server runs.

```cpp
lantern::MemoryAppBackupStore kept;                      // or a DurableAppBackupStore, below
options.accounts          = &accounts;
options.app_backups       = &kept;
options.app_backups_mode  = lantern::AppBackupsMode::open;
options.app_backup_limits = {.size = 8U << 20U, .kept = 10, .total = 256U << 20U};   // the defaults
```

`options.app_backup_parts` (`AppBackupParts::optional`, `proposed` or `required`) asks what each backup holds, and
`Server::set_app_backup_parts()` changes it while the server runs; at `none`, the default, the server takes none of it
and erases what its store kept, at start too. A store of your own now has `forget_parts()`.

`POST <base>/v1/app-backups/{homebrew}` keeps what the device encrypted, byte for byte. Its size, its digest, the first
bytes and key id of `lantern-app-e2e-1` are checked, and what is not encrypted is refused (`400`), not kept, and never
repeated in the error. The same bytes from the same device are answered with the backup already there (`200`). Past
`kept` for one homebrew, platform and device, the oldest goes; past `total` for the account, the new one is a `413` and
nothing goes. `GET <base>/v1/app-backups` lists the account's own (`?homebrew=`, the platform, in pages), `GET` and
`DELETE .../{homebrew}/{id}` give and erase one, `DELETE .../{homebrew}` all of a homebrew's. Another account's is a
`404`, for an administrator too, and nothing in the administration API names them. Deleting an account erases them in
any mode, `off` included. A body is at most `app_backup_limits.size` (64 MiB at most) and is held in memory while it is
checked: an adapter that streams bodies (`ServerRequest::stream`) must let that size through.
`unit/server_app_backups_tests.cpp` plays the routes, both stores, and this library's client against the server.

**Telemetry** (§ 5.10; `options.telemetry`, a `TelemetryStore`, which needs accounts), for the scope `account`: what
consoles say of themselves, for the accounts that agreed. A server asks for none until its owner says what it is for:
`options.telemetry_settings.uses` is empty by default, and `Server::set_telemetry_settings()` changes the settings while
the server runs.

```cpp
using lantern::TelemetryUse;
lantern::MemoryTelemetryStore kept;                      // or a DurableTelemetryStore, below
options.accounts                        = &accounts;
options.telemetry                       = &kept;
options.telemetry_settings.uses         = {TelemetryUse::view, TelemetryUse::statistics, TelemetryUse::history};
options.telemetry_settings.days         = 180;           // the defaults: what is older goes
options.telemetry_settings.history_days = 365;           // std::nullopt: a history without a limit

// The server's own pages, of the accounts that agreed to that use and no other
for (const auto& entry : *server->telemetry(TelemetryUse::statistics))
    auto document = server->telemetry_document(TelemetryUse::statistics, entry.key());
server->sweep_telemetry();                               // once a day
```

- A document is kept only for the uses and the sections both announced and agreed to: one entry by account, console and
  app, the last document in place of the one before, without the fields § 5.10 does not define.
- `history` keeps what changed from a document to the next and the play time of the weeks that are over, for the shorter
  of the owner's days and the days its user agreed to; `StoredTelemetry::history_size` says what it weighs, and
  `Server::telemetry_history()` gives it.
- Stopping erases, at once: one use, one section, one app of a console, or everything, from any device of the account. A
  document sent later under an agreement that ended gets `410`. A device signed out or revoked takes what it sent last, an
  account's deletion all of it, and so does the owner's withdrawing of a use or a section. A device revoked in the
  `AccountStore` itself, not through the server, is seen at the next `sweep_telemetry()`.
- Turned off, the family stays above 0 while something is kept, so that its user can still read it and erase it.
- Nothing of a document is said in an error. An entry past `entries` (64) for one account gets `413`, and none is dropped.

With the use `messages`, the server's own pages may choose by it whom to write to (§ 5.9), and by nothing else:

```cpp
auto chosen = server->telemetry(TelemetryUse::messages);
std::erase_if(*chosen, [&](const auto& entry) {          // your own condition
    const auto document = server->telemetry_document(TelemetryUse::messages, entry.key());
    return !document || !*document || !runs_an_old_system(**document);
});
lantern::ServerMessage message;
message.body      = "System 23.0.1 is out.";
message.client_id = kept_with_the_draft;
auto sent = server->write_to_consoles(message, *chosen);  // one an account
```

Each message says that it was chosen, and for which consoles of its account. A console that stopped since it was chosen,
or agreed anew, is left out: compare what was sent with what was asked. After an error, the same `client_id` finishes the
send without a second message. Whenever the use stops, by its user, by a sign-out, by its age or by the owner, the
messages kept name the console no more (L-5.9-51); when the messages cannot be written then, stopping is a `500` and the
entry stays, to stop again. A message posted to the route with `targeted` or `targets` is refused (L-5.9-49). A
`MessageStore` of your own needs `keeps_targets()` and `untarget()` for it, and keeps `StoredMessage::targeted` and
`targets`.

With the use `rankings`, the server ranks its games (§ 6.5): the most played, rising, most installed and most
downloaded, as sections of the library, for every account that reads it.

```cpp
using lantern::Ranking;
auto& settings             = options.telemetry_settings;
settings.uses              = {TelemetryUse::view, TelemetryUse::rankings, TelemetryUse::downloads};
settings.rankings_accounts = 5;                          // from how many accounts a game is ranked: 1 or more
settings.rankings          = {Ranking::most_played, Ranking::rising};      // all four by default
settings.unranked.emplace_back("switch", "0100ABCD00010000");              // left out by the owner
const std::array words{lantern::LocalizedText{"en", "Most played"}, lantern::LocalizedText{"fr", "Les plus joués"}};
const std::array titles{lantern::RankingTitle{Ranking::most_played, {}, words}};
options.ranking_titles = titles;                         // in English by default

auto week = server->rankings();                          // every Monday (UTC): the lists, whole
```

- A game counts the accounts that agreed to it, one each whatever their consoles, over the four weeks that are over (30
  minutes at least to have played it), and is ranked from `rankings_accounts` of them. No list, nor what is kept, says
  how many, or who.
- The count is made once a week, by whoever asks first, and kept with the telemetry: call `Server::rankings()` on
  Mondays, since the activity, kept for `options.activity_days`, may no longer hold the four weeks that the most
  downloaded need. `most-downloaded` also asks for the use `downloads`, and 29 days of activity or more.
- A higher number counts again at once. A lower one is for the week after, and counts only the users who agreed to it:
  the apps ask them again.
- A list has 3 to 20 games of the library, of which a caller gets those it may see; under 3, it has none. Only accounts
  get them, even where the library is public. A ranking that the `Library` gives by itself is left out.
- Each `title_id` is a game of its own: two editions of one game are counted apart, here as in the other languages'
  servers. The specification lets a server that knows them count them as one; none does so far.
- Turning the use off erases the lists. What a person stops is out of the next count.
- A `TelemetryStore` of your own keeps them with `keeps_rankings()`, `rankings()` and `keep_rankings()`, and the number
  that each user was told, `StoredTelemetry::rankings_accounts`. One without them still works: the use `rankings` is then
  refused in the settings.

**What the server requires or proposes** (§ 5.10, L-5.10-65 to L-5.10-83) is its owner's too, in the same settings:

```cpp
using lantern::TelemetrySection;
options.telemetry_settings.required = {{TelemetrySection::system}, {TelemetryUse::view}};  // no device without them
options.telemetry_settings.proposed = {{TelemetrySection::play}, {}};                      // offered as made
```

- A choice is required or proposed, never both, and only among what the server offers; a required use comes with one
  of `view`, `statistics`, `messages` or `rankings` (`telemetry_settings_problem()` says what is wrong). The handshake
  then says both in `asks`, before any token.
- **Pairing**: a request whose `agreed` lacks a required use is answered `403` `agreement_required`, with `asks`,
  before an invitation is spent. What its user agreed to is kept with the pairing (`PendingPairing::agreed`), for the
  page that approves it.
- **Holding a device** (L-5.10-75): once something is required, a device whose telemetry does not hold it gets `403`
  `agreement_required` on every route but the handshake, pairing, the account and telemetry, a day after it was paired
  (`telemetry_grace`), or from `telemetry_settings.held_from` for those paired before the server required it. A token
  without the scope `account` is never held. `Server::held_devices()` lists them, for a page of the administration.
- **While a code waits** (§ 5.2, L-5.2-19 to L-5.2-21): each `202` of a poll says `state` (`waiting`, then `seen`) and
  the seconds left, and the `410` that ends it says `pairing` (`refused` or `expired`). Call `Server::saw_pairing()`
  when someone gives the code on your page, and `Server::pairing_left()` to show there the time the console shows.

`unit/server_asks_tests.cpp` plays the vectors of `asks.json`, the routes, and this library's client against the server.
`unit/server_rankings_tests.cpp` plays the specification's vectors, then the server over both stores.
`unit/server_telemetry_tests.cpp` plays the routes over both stores, this library's client against the server, and what
the server asks of a `TelemetryStore`. An app that never makes a `Server` links none of it.

**Administration, invitations and rating caps** (§ 5.5-5.7, the scope `admin`). They
are offered when the `AccountStore` administers (`administers()`; `MemoryAccountStore`
does) and `options.admin` is not false. `GET`/`POST <base>/v1/admin/users`,
`PATCH`/`DELETE <base>/v1/admin/users/{name}` (a frozen account loses its access at
once; deleting asks `?confirm=<name>`, refuses the caller's own account, and erases
the account's devices, invitations, pairings waiting, save backups, the apps' own ones, requests, activity, messages, telemetry and sync data),
`GET <base>/v1/admin/devices?user=` and `DELETE .../devices/{id}`, the pairings waiting
and their approval or refusal (`POST .../pairings/{id}`: the scopes granted are at
most those asked and the account's, with an optional `rating_cap`), the invitations
(`GET`/`POST .../invitations`, `DELETE .../invitations/{id}`) and the requests of every
account. No document of the family holds a token, the hash of one or a password. A
device pairs with an invitation's code (typed with any case, spaces or dashes) and is
approved at once for the invitation's account, the scopes it holds and its cap; each
device is counted and the wrong codes per address are limited. A **rating cap** (§ 5.6)
is carried by the device's token: the handshake's `account.rating_cap` shows it, and
the titles above it (or unrated, with `unrated: hide`), their apps, the homebrew above
it, the cheat sets of a hidden title and their files are left out of the listings, what
is missing, the updates and the changes, and give `404` (a title, a homebrew, a file, a
set) or `unknown` (many titles). The ages come from § 5.6's table; a title is read
through the library's `titles()`.

**Events** (§ 18; `options.events`, off by default, with `heartbeat` (15 s), `event_streams`
(2), `wait_limit` (60 s), `events_kept` (10,000) and `stream_lifetime` (an hour), the
handshake's `limits`; a held long poll takes one of the `event_streams` slots too, counted apart from the streams'). The server keeps its events in a bounded journal in memory (`options.event_log`: also in a log, below); an
event's id is a token of `changes`, so a stream resumes with `Last-Event-ID` or `?since=`
(the query wins) and the long poll `GET <base>/v1/changes?since=&wait=` takes the same
token: a token the server never gave is a `400`, one older than the journal, or past
the last event it still holds, a `410`. Each
caller gets only what it may read (§ 18.2): the scopes it holds, its own account (the scope
`admin` reads every account's requests, with their `user`), the platform it named, and its
rating cap. The server records `request` events (asked, decided, withdrawn, and by
`Server::settle_requests()`), `save` events and `pairing` events itself, `library` events
when the library tells it (`Library::observe()`, which `MemoryLibrary` implements for its
apps, titles, homebrew and cheat sets; `Server::library_changed()` for any other) and
`shutdown` on `Server::shutdown()`. The core starts no thread and keeps no timer: a stream
is an `EventStream` that the adapter steps with its own clock
(`step(now_ms, out)`: `retry` and `ready` first, the events after the id resumed from before
the first heartbeat, a comment after four fifths of `heartbeat` without a word, the end of the stream
once its token is revoked or its account frozen, at the next heartbeat), and a long poll
with nothing to say yet is a `ServerResponse` with `hold_ms`: the adapter waits until
`Server::event_mark()` changes or the time is up, then calls `handle()` again with the same
request (`resumed`, `waited_ms`), whose token is looked at again: `401` once it is revoked or its account
deleted, `403` once the account is frozen. An adapter that does neither must leave `events` off. An account deleted
takes its events with it, so that one made again with its name reads none of them.
The deletion first waits for the requests being handled, so that none of them writes for the account after it is
erased; it waits for no client: a save whose body comes slowly has its token looked at again once it is there.
Your own pages delete an account with `Server::delete_account(name)`, which does all of this. An `AccountStore` knows
nothing of the other stores: after an account was deleted straight in it, or in your database, call it all the same, for
it then erases what is left (and gives `false`).
`unit/server_events_tests.cpp` plays both with a clock of its own, so that no test sleeps.

**Peers** (§ 19.3; `options.grant_seed`, the 32 bytes of an Ed25519 key, and `grant_lifetime`,
600 s by default, 1 to 900). The server's side of the family is the **grant**: the handshake
gives the grant key's public half (`peers.key`, `peers.grant_lifetime`, the same for every
caller) and `GET <base>/v1/grants/sha256/{hex}`, for the scope `library`, answers with a
grant (`make_grant()` in `peers.hpp`, `<payload>.<signature>`) for an app or a homebrew
package the caller may read (its platform, its rating cap), and `404` for any other file,
upper case hex included; the answer is `no-store`. Keep the seed for grants alone. The
peers themselves (§ 19.4, `PeerGate`) are consoles, and mirrors (§ 19.2) are the library's
`mirrors` members: neither is a server's route. The demo server runs a mirror of its own (a second
server of the same files, with no token, on another port) for the android app, and the conformance
run reads it (`--fetch-mirrors`).

**Mirrors a grant names** (§ 19.7; `options.sources`, a `SourceNamer` of `mirrors.hpp`, which needs `grant_seed`).
Mirrors that hold a file and ask for a grant can serve it in the server's place:

```cpp
class Mirrors final : public lantern::SourceNamer
{
    lantern::Result<lantern::Vector<lantern::GrantSource>> sources(
        const lantern::SourceQuery& query, const lantern::Allocator& allocator) override
    {
        // Those that were checked to hold these bytes, and no other (L-19.7-2)
        return lantern::spread(mirrors_with(query.sha256), query, allocator);
    }
};
```

It is called for each grant, with the file, the platform, the address and the account of who asks, and answers from what
it already knows. `spread()` puts the least busy first (`GrantSource::load`: `low`, `medium`, `high`), and those as
busy in an order that differs from one caller to the next, so that a thousand consoles that ask at once do not all go to
the same one. The server names eight at most, leaves out (and tells `left_out()`) an address or an `spki` that a client
could not use, and names a private address to a caller of a private network alone: behind a proxy, name it
(`options.trusted_proxies`). An error costs no grant, which goes without sources. The server goes on serving every file itself.
This library has no mirror program; `python -m lantern.peer --mirror` is one.

**What slows a file** (§ 6.7; `options.pace`, a `PaceTeller` of `pace.hpp`). It is asked for each file about to be
sent, with who asks, and says what is true of these bytes, or nothing:

```cpp
class Limits final : public lantern::PaceTeller
{
    lantern::PaceTold pace(const lantern::PaceQuery& query) override
    {
        if (!limits.slows(query.account))                // a limit that is not reached slows nobody
            return {};
        return { .pace = lantern::Pace { lantern::PaceWord::limited, lantern::PaceOn::account, limits.seconds_left() } };
    }
};
```

The header `Lantern-Pace` goes with the bytes of a file, never with a `HEAD`, is shown to the pages of
`options.cors_origins`, and tells whose limit it is to a caller with a token alone (L-6.7-3). It holds nothing back: the
limit is your app's, as it reads `ServerResponse::file`. Slow the bytes rather than refuse them; to have a client come
back later all the same, give `retry_after`, which makes the answer a `429 slow_down`.

**Deltas** (§ 22; `options.deltas`). The server's side of the family is the **chunk index**:
`MemoryLibrary::offer_deltas({.chunker_size, .min_file_size, .chunker})` (call it before adding) gives
`chunks` (`url`, `size`, `sha256`) to each app and homebrew package whose file is at least
`min_file_size` bytes (1 MiB by default), cut once by `lantern-cdc-1` with the library's own
chunker (`chunks.hpp`: `chunker_size` 0 chooses the smallest that keeps its chunks about 16,384
at most) and its index written once, in canonical JSON, cached by the file's SHA-256 and dropped
with the last app that names the file. With `options.deltas` the handshake says `deltas` (for
a caller who reads the library) and `GET <base>/v1/chunks/sha256/{hex}`, for the scope
`library`, answers with the index of a file the caller may read (its platform, its rating cap),
`immutable` for a year and with `Range` like any file, and `404` for any other, upper case hex
and a file without `chunks` included. The chunks themselves are ranges of the file. Another
`Library` gives its own indexes with `Library::chunk_index()`: `FixedIndexer` makes one by `lantern-fixed-1` (§ 22.4,
`Chunker::fixed` for a `MemoryLibrary`), chunks of 4 MiB unless told, in the read that gives a file its SHA-256, and
`write_chunk_index()` writes it. It is enough to check what a mirror sends; for updates, `lantern-cdc-1` finds far more of
what a device already holds. `unit/server_deltas_tests.cpp`
plays `vectors/chunks.json` against the library.

**Sync** (§ 20; `options.sync`, a `SyncStore`, which needs accounts; `limits.sync_items` is the
store's `item_limit()`). `GET <base>/v1/sync` (the scope `sync.read`) gives the account's
`generation`, the revision and live items of `wishes` and `installed`, and the caller's own
`device` (`d_…`, its key in `installed`); `GET .../sync/{collection}` reads it whole (no
deletion) or `?since=<rev>` (every item changed since, deletions included, `410` when they
were dropped, `400` for a revision never given), in pages like the apps'. `PATCH` (the scope
`sync.write`) merges 1 to 1000 items by § 20.4's rule (`sync_merge()` in `sync.hpp`; an
`updated` more than `auth.skew` ahead is the server's time), with `If-Match` (`412`), the
`generation` checked (`409`), the form of the items (`400`: a wish's key and value, a device's
id), a device writing its own item of `installed` only (`403`) and the limit (`413`);
`DELETE .../sync/{collection}` and `DELETE .../sync` erase at once and give a new
generation, and deleting an account erases its data (L-20.5-3). The event `sync`
(`{collection, rev}`, rev 0 for an erase) goes to the account's devices with the scope
`sync.read`. `SyncStore` (`lantern/sync_store.hpp`) keeps each collection's items and
deletions, revision and the dropped-deletions floor; `MemorySyncStore` is a complete one
(deletions kept 30 days by default), `DurableSyncStore` one that survives a restart
(below). `unit/server_sync_tests.cpp` plays both.

**Durable state** (`lantern/persist.hpp`, `lantern/durable_stores.hpp`). The core does no
file I/O: a `BlobStore` is the one thing it asks of a platform (named blobs, replaced whole,
appended to, removed), and the stores, the event log and the secret are built on it.
`adapters/posix/posix_blobs.hpp` is a folder of files (mode 0600, written to a temporary
file, synced and renamed over the old one); a console has its own over the SD card. What a
server keeps across a restart, each its own blob:

- `DurableAccountStore`: the accounts, the devices with the SHA-256 of their token (never the
  token) and the invitations, whose code is a secret while it can be redeemed (the folder
  is the app's to protect). Not the pairings: they live ten minutes at most and hold the
  token they are about to hand over, so a restart cuts them and the device starts again.
- `DurableRequestStore`: the requests.
- `DurableActivityStore` and `DurableMessageStore`: what each account's devices did; the messages, who
  sees each, how far each account read, the answers, what the accounts that agreed saw, the
  consoles telemetry chose, and the images, each in a blob of its own (`<name>.<sha256>`; with a name of more than 31 bytes
  the store keeps texts alone).
- `DurableSyncStore`: per account, the generation, the collections, their items and
  deletions (`<name>.<account>`), read the first time the account is asked for.
- `DurableAppBackupStore`: the list of the apps' own backups (`<name>`), and the bytes of each in a blob of its own
  (`<name>.<backup id>`), written before the list names them and removed before it stops naming them.
- `DurableOfflineStore`: what was signed for when the server is away, and what was withdrawn since (`<name>`), with the list of files of each
  permit still good in a blob of its own. A server that forgot it would never take a right back (L-27.3-2).
- `DurableTelemetryStore`: the list of what is kept and of the agreements that ended, with the week's rankings (`<name>`), and each entry with its
  history in a blob of its own (`<name>.<SHA-256 of whose it is>`). A change that fails is not kept in memory either, and
  what was stopped before a crash is erased at the next `open()`.
- `options.secret` (`durable_secret()` draws one and keeps it): what cursors and `since`
  tokens are sealed with. Without one the server draws its own, and every cursor and token it
  gave dies with it.
- `options.event_log` (`DurableEventLog`): the journal of events, so that a stream or a long
  poll resumes with an id of a previous run (`Last-Event-ID`, `?since=`). The epoch, the
  events and their order come back; a line a crash cut short goes; an id past the last event
  the log got is a `410`. An account deleted has its events erased from it too, for good. The library's own journal (`Journal`) is the library's to keep: a
  `MemoryLibrary` starts a new one, so `changes` answers `410` to an id of the run before
  and the client reads the library again.

A store saves its whole snapshot before the call that changed it returns; one that fails
(`Category::storage`) fails the call (a `500`) and the change stays in memory, written by the
next save. Every blob is a JSON object with an integer `schema` (1): a reader skips the keys
it does not know and writes them back, and a blob of a later `schema` counts as absent
(`state()` is `DurableState::newer`), is never written over, and its store refuses changes. A
blob that is not one of ours is an error at `open()`, never replaced. They suit a household's
server (hundreds of devices, thousands of items), not a database's load. The nonces of signed
requests are not kept: after a restart a request signed just before may be replayed within the
signature's window (`auth.skew`).
`unit/persist_tests.cpp` plays the stores, the log and a server that restarts over them;
`integration/blobs_tests.cpp` the folder of files.

`adapters/posix/server_posix.hpp` is an HTTP/1.1 listener for the demo
and the conformance run: a thread for each connection (`ListenOptions::max_connections`, 64, then a
429), a whole-request `deadline` (30 s) on top of the `timeout` of each read, `Connection: close`, a body
of `Content-Length` bytes, plain HTTP on loopback by default; the connections the
server holds (event streams, long polls) go on in their thread, 64 at most. It is not for an app, and has no TLS. `lantern_demo_server [port] [--private] [--no-encrypted-saves] [--app-backups open|closed|off] [--app-backup-parts optional|proposed|required] [--telemetry USES] [--rankings-accounts N] [--state DIR] [--maintenance]`
(`examples/`) serves a small fictional library through it, says who runs it (`examples/demo_about.hpp`), keeps backups
(`MemorySaveStore`), the apps' own ones (`MemoryAppBackupStore`), activity, messages and telemetry (`--telemetry view,history`, or `off`; `--rankings-accounts N`), requests (`MemoryRequestStore`) and sync data (`MemorySyncStore`) in
memory (`--state DIR`: the accounts, their activity, messages, telemetry and apps' backups, requests, sync data, journal of events and secret in
files of DIR, so that a restart finds them), gives grants for peers (a fixed demo key), with the accounts of
`examples/demo_accounts.hpp` (mira, noor and the token of mira's console,
bound to a key made from a fixed phrase), and prints its URL; the conformance
suite runs against it:

```sh
build/dev/examples/lantern_demo_server 8080 &
python3 ../spec/conformance/run.py http://127.0.0.1:8080/ --origin https://app.example.org
```

`ctest -R conformance` plays the suite ten times, each against a demo of its
own: anonymously, with the console's token and its device key (and
`--admin-writes`: the suite makes an account of its own and deletes it), with
the token against `--private --telemetry view,history --app-backup-parts required`, with the token against
`--no-encrypted-saves --app-backups off --telemetry off --fixed-chunks`, with the token against `--app-backups closed --telemetry statistics,rankings --rankings-accounts 1`, with the token against `--telemetry-required system,view --telemetry-proposed play` (what a server asks for, and where a pairing stands), twice with it against `--state` (on an empty folder, then on
the folder the first left: a restart), and against `--maintenance`, without and with it (what a maintenance says and closes). In the second, a console that shares the same files (`examples/demo_peer.cpp`: `PeerGate` and
`OfflineHolder`) gives them on grants and permits, then again once started again from its file while the server is away (L-27.4-7, L-27.5-10). No check fails; the two warnings are plain HTTP on
loopback and JSON that is not compressed; with the token the run reaches
**Lantern Core**, +titles, +homebrew, +saves, +cheats (a set written, replaced
and deleted), +requests, +account (its devices and activity, its own alone, a download
noted once, signing out), +messages (kept once, refused beyond the limits, answered, the
event; blocks, buttons, displays, the level `quiet`, an image, an answer to choose, what was seen), +admin (accounts, pairings approved with a rating cap
that hides what is above it, devices revoked, an invitation redeemed, requests
decided, an account deleted), +events (the stream and its resuming, the
heartbeat, the streams a token holds, a revoked device's stream ended, the
long poll), +peers (the grant key, grants that verify, the mirrors announced and those a grant names, and their bytes; the checks of a peer program
need `--peer` and are left out), +sync (the overview, the merge rule, a date far ahead,
If-Match, another generation, another device's item, malformed items), +deltas (the demo's two updates of one game carry chunk indexes: their bytes, their cut
again, the route, a newer version put together from the older), +encrypted_saves (except without it, where a backup with an
encryption must be a 400), +app_backups (sent, sent again, listed, opened, the oldest dropped, erased; closed, a new
one is a 403) and +telemetry (what is refused, a document kept and read back, a choice stopped, the uses in effect, the section `transfers`, the
history, the rankings and what is kept for them alone, what ends it; except when off); anonymously the suite leaves out the signed requests it has no key
for and the writing of a set. `ctest -R server` plays the library read by this library's own
client over the listener, `ctest -R unit` (five tests, one per group of source files, run side by side) the server's cases in memory.

Not in this slice, and so not offered by the handshake: discovery; chunks and differential updates for the homebrew
packages (§ 22); compression of the JSON (§ 2.1: the
library can read gzip, not write it); a `release` sort that means anything (it
needs titles: every app is without a release for now). Text search folds ASCII
case only, not Unicode's.

## Building

CMake 3.28 or later, Ninja, and a C++23 compiler with `std::expected`:
GCC 13 or later, clang 19 or later with libstdc++, or clang 17 or later
with libc++, MSVC 19.36 or later, Xcode 15 or later. (clang 18 with
libstdc++ 13 has no `std::expected`.)

```sh
cd cpp
cmake --workflow --preset dev        # configure, build, run the tests
```

| Preset | What |
|---|---|
| `dev` | Debug, the tests and the example, hardened |
| `release` | Optimised, the tests and the example, hardened |
| `noexcept` | Everything, tests included, with `-fno-exceptions -fno-rtti`, hardened |
| `asan` | AddressSanitizer and UndefinedBehaviorSanitizer |
| `ubsan` | UndefinedBehaviorSanitizer alone, every report fatal |
| `tsan` | ThreadSanitizer |
| `coverage` | clang's source-based coverage (`CC=clang CXX=clang++`); the profiles go to `build/coverage/profiles/` |
| `fuzz` | The libFuzzer targets (clang: `CC=clang CXX=clang++`) |

Hardened (`LANTERN_HARDENING`, `cmake/LanternHardening.cmake`, GCC and
clang): the stack protector, stack clash and control-flow protection, full
RELRO; `_FORTIFY_SOURCE=3` when optimised; in Debug, the standard
library's own checks (`_GLIBCXX_ASSERTIONS`, libc++'s debug hardening
mode) and uninitialised variables filled with a pattern. Off by default,
so an app that adds this folder keeps its own flags.

`-DLANTERN_WERROR=ON` makes warnings errors, as the CI does. The tests need
the `spec/` submodule (`git submodule update --init`); the integration
tests also need Python 3, which runs the specification's reference server,
and the TLS adapters' tests need `openssl`, which makes a self-signed
certificate for the run. The integration tests also run every scenario of
`python/tools/hostile_server.py`, the repository's malicious server, when
it is there; its TLS scenarios need Python's `cryptography`.

| Option | What |
|---|---|
| `LANTERN_CURL` | `Lantern::curl`, over libcurl 7.85 or later: `AUTO` (built when found), `ON` (required) or `OFF` |
| `LANTERN_MBEDTLS` | `Lantern::mbedtls`, over mbedTLS 2.28 or 3: `AUTO`, `ON` or `OFF` |

Both are `AUTO` when this folder is the project built for the machine it
runs on, `OFF` otherwise: an app that adds this folder, or a cross build,
asks for one with `ON`. The library itself needs neither.

### Before pushing

The CI (`.github/workflows/cpp.yml`, through `ci.yml`) checks all of these; run what you can:

```sh
cd cpp
cmake --preset dev -DLANTERN_WERROR=ON && cmake --build --preset dev && ctest --preset dev
python3 tools/gen_types.py --check     # the generated types match spec/schemas
python3 tools/gen_unicode.py --check   # the Unicode tables match Python's unicodedata (same Unicode version only)
git ls-files '*.cpp' '*.hpp' ':!:third_party/**' ':!:src/generated/**' ':!:include/lantern/types.hpp' \
  | xargs clang-format --dry-run --Werror   # clang-format 18 (pip install clang-format==18.1.8)
run-clang-tidy -p build/dev 'cpp/src/[^g].*\.cpp$' 'cpp/adapters/.*\.cpp$'   # clang-tidy 22 (pip install clang-tidy)
reuse lint                             # at the repository's root
actionlint                             # at the repository's root, for .github/workflows
```

## In an app

### As a submodule

Lantern's C++ library needs nothing but `cpp/`; `spec/` serves its tests
and its generator only, and `python/tools/hostile_server.py` its
integration tests. A sparse checkout keeps the rest out:

```sh
git submodule add https://github.com/boreale-labs/lantern-sdk library/lantern-sdk
git -C library/lantern-sdk sparse-checkout set cpp
```

```cmake
set(LANTERN_MBEDTLS ON)                       # or LANTERN_CURL, for its transport
add_subdirectory(library/lantern-sdk/cpp)
target_link_libraries(my_app PRIVATE Lantern::lantern Lantern::mbedtls)
```

Added this way, it builds the library alone, and the adapters asked for:
no tests, no example, no install rules of its own unless `LANTERN_INSTALL`
is set.

### Installed

```sh
cmake -S cpp -B build -DCMAKE_BUILD_TYPE=Release -DLANTERN_BUILD_TESTS=OFF
cmake --build build && cmake --install build --prefix /opt/lantern
```

<!-- x-release-please-start-version -->

```cmake
find_package(Lantern 0.6.0 REQUIRED)
target_link_libraries(my_app PRIVATE Lantern::lantern Lantern::curl)   # the adapters installed with it
```

<!-- x-release-please-end -->

## The transport

The library has no networking of its own: it speaks HTTP through the
app's `lantern::Transport` (`transport.hpp`), which sends one request and
hands the answer to a `ResponseHandler` as it comes: the status, each
header, then the body in chunks. The transport does TLS (and pins a
server's key, § 5.3), follows no redirect and adds no header but `Host`
and its framing.

```cpp
class MyTransport final : public lantern::Transport
{
  public:
    lantern::Result<void> send(const lantern::Request& request, lantern::ResponseHandler& handler) override
    {
        // request.method, request.url, request.headers, request.body (or request.source, see below)
        // ...then, as the answer comes:
        //   if (!handler.on_status(status)) return {};
        //   if (!handler.on_header(name, value)) return {};
        //   if (!handler.on_body(chunk)) return {};
        // A handler that returns false wants the transfer stopped.
        // A connection that could not be made, or was cut:
        //   return lantern::fail(lantern::Category::transport, "…");
        return {};
    }
};
```

A transport that can read a body a piece at a time says so with `streams_bodies()`: it is then given `request.source`
and `request.source_size` instead of `request.body` for an encrypted backup of an app, which is never whole in memory.
One that does not say so keeps working and gets the whole body. The library's own transports stream.

Two transports come with the library, each an optional target:

- **`Lantern::curl`** (`adapters/curl`): libcurl and the TLS library it
  was built with (OpenSSL, GnuTLS, Schannel, Secure Transport), for
  desktops and phones. The app calls `curl_global_init()` once; one
  transport is one easy handle, its connection kept between requests.
- **`Lantern::mbedtls`** (`adapters/mbedtls`): mbedTLS 2.28 or 3 over
  POSIX sockets (the Switch's libnx and the 3DS's libctru have them), its
  connections kept between requests (below); its randomness is the app's
  `RandomSource`, so no entropy module of the platform is needed. The CI builds it for the
  Switch and the 3DS with devkitPro's `switch-mbedtls` and `3ds-mbedtls`.

```cpp
lantern::ServerTrust trust;                   // the server's key (SPEC.md § 5.3)
lantern::mbedtls::Options options;
options.random = &random;                     // the platform's generator
options.trust  = &trust;
options.ca_pem = bundled_cas;                 // or nothing: pinned keys only
auto transport = lantern::mbedtls::MbedTlsTransport::create(options);
```

Each asks the `ServerTrust` for each connection it makes, with the SPKI of the
certificate the server showed (libcurl's `CURLOPT_CERTINFO` before the
request is sent; mbedTLS's verification callback): with a pin, the pin
decides and the CA store is not asked; in its CA mode, the chain and the
name must verify; before pairing, any key is taken and recorded. A key
refused is `Category::refused`.

**Connections kept by `Lantern::mbedtls`.** After an answer read to its end, the
connection waits for the next request, which then needs no TLS handshake. It is
taken again only for the same host, port and `Authorization`, by a `GET` or a
`HEAD`, while the `ServerTrust` has not changed since it was made; the
key it showed is put to the `ServerTrust` (or to a peer's `ConnectionCheck`)
again. If the server had closed it, the request is sent once more on a new
connection; every other method starts on a new one, since it must not reach the
server twice. `Options::kept_connections` (2; 0 for none) and
`Options::idle_timeout` (15 seconds) bound them. Call
`transport->close_idle()` before the console sleeps and when its network changes;
without it, a connection older than `idle_timeout`, the time asleep included, is
not taken.

**Several ranges at once.** To read a file by pieces over several connections,
share one `MbedTlsTransport` between the threads and give each thread a `Client`
of its own (a `Client` is not to be used from two threads at once):

```cpp
options.kept_connections = 4;                 // as many as there are threads
auto transport = lantern::mbedtls::MbedTlsTransport::create(options);
// in each thread, over the same `transport`, with the same token and device key:
auto client = lantern::Client::create(*transport, config);
client->handshake();
client->read_range(target, piece, buffer);    // then the next piece not yet taken
```

Each request has a connection to itself, so with four threads four connections
serve the whole file. The `RandomSource`, and whatever else the configurations
share, must then be safe to use from several threads, and the `ServerTrust` must
not be changed while they run. One `CurlTransport` is one easy handle: give each
thread its own.

`adapters/posix` is a blocking HTTP/1.1 client over POSIX sockets, plain
HTTP to a loopback address only, `/dev/urandom` and a UDP socket, built
for the tests and the examples and never installed.

A `RequestSigner` (`ClientConfig::signer`) sees every request's method,
target, headers and body digest and may add headers. The client's own,
`DeviceSigner`, signs with the device key (below); an app's runs after
it.

**The TLS floor** (SPEC.md § 2, L-2-9): neither transport offers a protocol
older than TLS 1.2. `Lantern::curl` sets `CURLOPT_SSLVERSION` to
`CURL_SSLVERSION_TLSv1_2` (a minimum; no maximum), `Lantern::mbedtls` sets
`MBEDTLS_SSL_VERSION_TLS1_2` as the configuration's minimum; each reports it
as `minimum_tls()`. A transport of the app's own must do the same.

**What a request may ask of the transport**: `Request::check` (a peer's or a
mirror's key, § 19.6, § 19.7), `Request::by_ca` (the CA store decides, not the
`ServerTrust`) and `Request::patience` (a silence after which to give up, when
it is shorter than the transport's own), `Request::witness` (shown the key of a
mirror that the CA store vouched for) and `Request::within` (the time the whole
exchange has). Both adapters do them all; a transport of the app's own that
ignored `by_ca` would refuse such a mirror while the server's key is pinned.

**The hybrid post-quantum exchange** (SPEC.md § 2, L-2-12, a SHOULD): the
adapters set no list of key-exchange groups, so what they offer is what the TLS
library offers. `Lantern::curl` negotiates `X25519MLKEM768` when libcurl is
built over OpenSSL 3.5 or later (or another TLS backend that has it).
`Lantern::mbedtls` cannot: mbedTLS has no ML-KEM (it is on the library's
roadmap, not released), so a connection through it keeps a classical exchange
(X25519, secp256r1, ...). Pinning the server's key (§ 5.3) still authenticates
the peer, but a recorder of that traffic could read it once a quantum computer
exists. Where that matters, build with `LANTERN_CURL` over a recent OpenSSL.

## Plain HTTP on a local network

A server at home often has no certificate. SPEC.md § 2.6 lets a person choose
plain HTTP for it, on the local network only, and the client refuses it
otherwise. Whoever is on that network can read what passes and change what the
device downloads and installs, so the app asks first:

- `plain_http_decision(address, source, choice, signatures)` (url.hpp) says
  `refuse`, `ask` (warn, and let the person refuse) or `connect`. `address` is
  what the name resolved to; only an address that the person typed counts.
  `is_local_network_address()` says which addresses are local.
- `ClientConfig::plain_http` is set only for the host and port that the person
  chose. The app keeps that choice and lets them withdraw it.
- The transport must check addresses (`Transport::checks_addresses()`): the
  libcurl and mbedTLS adapters do, before anything is sent, on every
  connection, without a proxy. A transport of the app's own gives
  `Request::plain` the numeric address it connects to.
- The client then pairs with a device key only, never sends a token without its
  signature, and uses no credential that was not got at that origin over plain
  HTTP. `Pairing::fingerprint_view()` is the device's own key's, to compare
  with the one the server shows.

Show that such a connection is not encrypted wherever the server is shown.

## Pairing and signed requests

`examples/pair_device.cpp`, in short:

```cpp
config.random = &random;                      // device key and nonces
config.trust  = &trust;                       // the transport's ServerTrust
auto client   = lantern::Client::create(transport, config);
client->handshake();
if (!client->sign_in(store).value_or(false))  // nothing kept for this uid
{
    trust.allow_unverified();                 // a LAN server, self-signed
    lantern::PairingOptions options;
    options.device = "Lea's Switch";
    options.scopes = scopes;                  // {"library", "saves"}
    options.store  = &store;                  // the device key it had for this server is sent again
    auto pairing   = client->start_pairing(options);
    // Show pairing->code.code, a QR code of pairing->code.verify_complete,
    // and pairing->fingerprint_view(), side by side (Annex B.6)
    while (client->poll_pairing(*pairing, &store) == lantern::PollState::waiting
        && !pairing->standing.over())
        sleep(pairing->wait);                 // and show pairing->standing and pairing->left()
}
client->apps();                               // signed with the device key
```

**Pairing again** (§ 5.4, § 5.11). A device that pairs again with a server sends the key it had there, so that a
suspension is not lifted by pairing again. Give `PairingOptions::store`, and in your `CredentialStore` keep
`Credentials::origin` with the rest and override `keep_key()` and `kept_key()`: `forget()` and `sign_out()` then keep
the key, apart from the token they erase. `erase()` leaves it; only erasing the app's data erases it. A store without
the two keeps the key only while it keeps the record. The key is sent to the server of the same `uid` at the same
origin, or with the same pinned key, and to no other.

**Where a pairing stands** (§ 5.2, Annex B.27). Each poll moves `Pairing::standing`: `waiting`, then `seen`
once someone gave the code on the server's side, then `paired`, or how it ended: `refused`, `expired`, or
`ended` when the server does not say (an older one never does). `Pairing::left()` is the time left to the
code, in seconds, counted by a clock that does not jump from the `expires` of the code, then of each `202`
that has one: show it every second, under the code and the fingerprint, which stay. A `410` is still an
error of `poll_pairing()`, and `standing` says which end it was; once `standing.over()`, stop polling and
offer a new code, which the app asks for only when its user presses.

### What a server asks for

A server's owner may **propose** a choice of telemetry (a section, a use) or **require** it: no device then
uses the server without it (§ 5.10). The handshake says so before any token, in `asks`, and the client asks
its user before it asks for a code ([`asks.hpp`](include/lantern/asks.hpp)):

```cpp
const lantern::TelemetrySections reads { lantern::TelemetrySection::system, lantern::TelemetrySection::play };
auto plan = client->plan_pairing(reads);              // `reads`: the sections this app can read
if (plan->why == lantern::PairingRefusal::older)      // it requires a choice of a later version
    return say("This app is older than what this server asks. Update it.");
if (plan->screen)                                     // something is required: the screen first
{
    // plan->screen->required: locked, "Required by this server"; ->unread: required sections this app
    // does not read, said on their line; ->proposed: start at "Yes", "Proposed by this server";
    // ->optional: start at "No"; ->history_days and ->rankings_accounts as on the agreement's screen
    const lantern::TelemetryChoices accepted = ask(*plan->screen);  // nothing at all: refused
    plan = client->plan_pairing(reads, accepted);
    if (!plan->pair)                                  // PairingRefusal::refused: no code, nothing sent
        return;
}
options.agreed = plan->agreed;                        // the required choices they agreed to, or nothing
auto pairing   = client->start_pairing(options);
```

- A line shown as made is no agreement: nothing is agreed to, and nothing leaves, before the act that closes
  the screen. Refusing stays one press, and sends nothing, not even the refusal.
- `start_pairing()` asks a server that requires something for a code only with `agreed`
  (`Reason::agreement_needed` otherwise, and nothing sent), and never one that requires what this library
  does not know (`Reason::asks_older`). `agreed` goes to no server that requires nothing.
- Once paired, ask for telemetry as before ([Telemetry](#telemetry)): `plan_telemetry()` then
  `TelemetryPlan::answered()` with what its user accepted on that screen, and send the first document at
  once. Each app of a console keeps its own agreement, even where they share a token.
- A server answers `403` `agreement_required` (`Code::agreement_required`) to a pairing without what it
  requires, and may **hold** a device that no longer meets it: every call then fails with that code but the
  handshake, the account and telemetry. `Client::held()` says so and `Client::asks()` what it requires now;
  the app calls nothing else, says which choice the server requires and where to agree again, and does not
  ask by itself. `asks()->telemetry->held_from` is the time from which the server holds the devices paired
  before a choice became required (`parse_sync_time()` reads it).
- Before its user stops a required choice, the app says that this server requires it and that the app will
  no longer use the server (Annex B.18); stopping stays as easy.

### Services

A server may propose or require a **service** (§ 5.12), `app_backups` or `saves`, in `asks.services`. Before it asks
for a code, a client asks its user about the required ones that its app offers, beside what `plan_pairing()` says,
and asks for its code when both plans say so:

```cpp
const lantern::Services offers { lantern::Service::app_backups, lantern::Service::saves };
auto services = client->plan_services(offers);
if (services->why == lantern::PairingRefusal::older)  // it requires a service of a later version
    return say("This app is older than what this server asks. Update it.");
if (services->screen)                                 // one of them is required: the screen first
    services = client->plan_services(offers, ask(*services->screen));  // what they accepted; nothing: refused
if (!services->pair)                                  // no code, nothing sent
    return;
options.agreed_services = services->agreed_services;  // the required ones, or nothing
```

`start_pairing()` sends only the required services among the scopes asked, and nothing to a server that requires
none; without them it sends nothing (`Reason::agreement_needed`, or `Reason::asks_older` for one it does not know).
A requirement is for pairing alone: nothing holds a paired device. Send nothing for `saves` or `app_backups` before
an act of the user for this server, proposed or required. No new save is sent to a server closed to them
(`client->saves_open()`, `limits.saves_new`).

An invitation's link gives its code and the server's whole fingerprint:

```cpp
const auto link = lantern::parse_invitation_link(scanned);
if (link->spki)
    trust.pin(*link->spki);                   // pinned without asking the user to compare
options.invitation = link->code;              // approved at once: the first poll gives the token
```

## The account, its devices and its messages

Any active device reads its own account (§ 5.8); the devices of the account and what they did ask for the
scope `account`, messages with the administrators (§ 5.9) for the scope `messages`.

```cpp
lantern::ClientApp app;
app.name    = "Paper Shelf";
app.version = "2.1.0";
options.app = &app;                           // of PairingOptions: shown next to the device's name

const auto me = client->account();            // its name, its state, this device, the counts its scopes let it read
lantern::AccountDeviceUpdate change;
change.device = "Living room";
client->update_current_device(change);
client->account_devices();                    // a page; `current` is true on this one
client->account_activity();                   // downloads, backups, requests, sign-ins; client->erase_activity()
if (!client->sign_out(&store).value_or(false))   // the token is forgotten here whatever the answer; the store keeps the key
    warn("This device may still have access: remove it from the server's page");   // L-5.8-9

lantern::MessageCreate draft;
draft.client_id = *client->new_client_id();   // kept with the draft: after a cut, the same one again gives
draft.body      = "Is it coming?";            // one message (L-5.9-8)
client->send_message(draft);
const auto page = client->messages();         // the newest first, with `unread`
client->mark_messages_read(page.value()->items.front().id);   // it and every older one, on every device
client->remove_message(id);                   // from the account's view alone
```

`new_client_id()` draws from `ClientConfig::random`. A message's size is counted in bytes of UTF-8
(`limits.message_size`), not in characters. Show `body` and `author` as plain text, open no address found in them
unless the user asks, and do nothing because of what they say (L-5.9-21 to L-5.9-23). With the scope `admin`,
`admin_messages(user)` reads the conversations and `send_admin_message()` answers one account (`user`) or tells
all of them (`everyone`). The event `message` (`read_message_event()`) says when to read again, and never holds
the text; `level` lets an app ring for nothing `quiet`.

A message of the server may hold more than its text (`rich_messages.hpp`): a level, a way to be shown, blocks, an
image, buttons. `shown_message()` says what to show of it from what the app can do and what its user allows; a part
that is not known is never an error, and `body` is always enough. It draws nothing and allocates only the list of the
buttons, so that an app on a small console shows what it has a screen for and leaves the rest:

```cpp
constexpr std::string_view buttons[] = {"open_title", "open_screen", "answer", "link"};   // those the app has
constexpr std::string_view screens[] = {"downloads", "updates"};
lantern::MessageAbilities able;
able.actions = buttons;
able.screens = screens;
able.opening = true;                          // the only moment for a poster
able.most    = "poster";                      // "banner" until the user allows posters for this server
able.playing = false;                         // a game runs: nothing over it

for (const auto& message : page.value()->items) {
    const auto shown = lantern::shown_message(message, able);   // level, badge, display, rich, actions
    if (message.image && shown.display != "list")
        draw(client->message_image(*message.image));   // checked before it is decoded; nothing: show it without
}
client->answer_message(id, "yes");            // one of the choices of its button `answer`
```

Show one poster at a time, and let one press close it at once (L-5.9-31). An image is 512 KiB and 1280x720 at most: read it when the message is opened, not with the list. Before a link opens,
ask, with its host (`link_host()`). Leave `get_title` out of `actions` where the app downloads nothing. The badge is
`unread - unread_quiet`.

`share_views(true)`, only when the user says so, lets the administrators see when a message was seen; `say_seen(ids)`
then says it, for a text that was opened and read to its end or shown in a poster, and sends nothing while the account
did not agree. An administrator's app writes the same parts, refused before they are sent when `limits` does not
announce them:

```cpp
lantern::AdminMessageCreate message;
message.client_id = *client->new_client_id();
message.everyone  = true;
lantern::Vector<lantern::MessageBlock> rich;
rich.push_back(lantern::heading_block({{"Frostline Tales 1.3.0"}}));
rich.push_back(lantern::paragraph_block({{"It repairs "}, {"the saves", true}, {"."}}));
lantern::set_rich(message, std::move(rich));  // writes `body` too
message.display = "banner";
message.expires = "2027-01-05T18:00:00Z";     // a banner or a poster needs it
message.image.emplace().sha256 = *client->keep_message_image(png);
message.actions.push_back(lantern::answer_action({{"yes", "It works"}, {"no", "Still broken"}}));
client->send_admin_message(message);
client->admin_message_recipients(id);         // whom it went to and their answers
```

A recipient whose `views` is false does not share what it saw: never show it as "not seen" (L-5.9-59).

What a server says of itself is the handshake's `about` (§ 4.2: `provider`, `text`, `website`, `account_url`), and
`client->server_icon()` gives its icon's bytes once checked (size, SHA-256, PNG or JPEG, a square of 64 to 512
pixels, not animated), or nothing: then show something of your own. It proves nothing of who the server is.

## Telemetry

What a console says of itself, to a server that asks for it and once its user agreed, each section and each use on
its own (§ 5.10). `telemetry.hpp` holds the rules and does no input or output; the client sends nothing outside of
them. All of it asks for the scope `account`, sending included: ask for it when pairing.

```cpp
constexpr std::string_view app = "org.example.shelf";   // the app's own homebrew id
if (kept.console.empty())
    kept.console = *lantern::new_console_id(random);    // drawn at random, never from the hardware: keep it
lantern::TelemetryAgreement agreed;                     // nothing agreed to yet
if (!kept.agreement.empty())
{
    const auto read = lantern::read_telemetry_agreement(kept.agreement);
    if (!read || !*read)
        return;                                         // unreadable, or a newer version's: send nothing, write nothing over it
    agreed = **read;
}

auto plan = client->plan_telemetry(agreed);             // after the handshake
if (plan->ask)                                          // what is new alone; what was refused is not asked again
{
    // The screen names the server, each section, each use, how long a history is kept (ask->history_days: nothing
    // is no limit), from how many accounts a game is ranked, and who reads it; no choice is ticked beforehand, and
    // refusing is as easy as accepting
    const Answer answer = my_screen(*plan->ask);
    agreed = *plan->answered(answer.sections, answer.uses, random);   // both empty: refused, for good
    keep(agreed);                                       // lantern::write_telemetry_agreement()
    plan = client->plan_telemetry(agreed);
}

if (plan->send)                                         // once a day at most
{
    lantern::Telemetry document(&memory);
    document.app.name    = "Paper Shelf";
    document.app.version = "2.7.0";
    if (plan->send->sections.contains(lantern::TelemetrySection::play))   // read only what may leave
    {
        auto& play      = document.play.emplace(&memory);
        play.first_week = lantern::iso_week(monday);    // a day in the console's own time zone
        play.last_week  = lantern::iso_week(today);
        play.partial.push_back(play.last_week);         // the week that is not over
        auto& title     = play.titles.emplace_back();
        title.title_id  = "0100ABCD00010000";
        title.weeks.emplace_back(play.last_week, 95);   // minutes
    }
    if (lantern::prepare_telemetry(*plan, document).value_or(false))
    {
        const auto entry = client->send_telemetry(kept.console, app, document, agreed);
        if (entry && *entry)
            agreed.take(**entry);                       // stopped from elsewhere: their choice here too
        else if (!entry && entry.error().effective_code() == lantern::Code::gone)
            agreed.stop_all();                          // all of it was: nothing asks again
        keep(agreed);
    }
}

agreed.stop(lantern::TelemetrySection::play);           // one section or one use
keep(agreed);
client->stop_telemetry(kept.console, app, lantern::TelemetrySection::play);   // before anything else is sent
```

- `plan_telemetry()` asks for what is new only: a refused section is not asked again, and a longer history than the
  one agreed to is asked once, as are rankings from fewer accounts.
- With the use `rankings`, the screen says that every user of the server sees these lists, and gives
  `ask->rankings_accounts`: a game needs so many accounts to be in one. At 1 or 2, it says that others may guess who
  plays (L-5.10-58). Accepted alone, only `apps` and `play` leave.
- The rankings themselves are sections (§ 6.5) that `client->sections()` gives: `ranking_of(section)` says which one a
  shelf is, to title it in the user's language, and nothing for a kind it does not know. Keep the order of its `apps`.
- `prepare_telemetry()` completes the document in place, without a copy: it removes each section that was not agreed
  to, writes what was refused, and gives `Category::usage` for what a server would not take. A section left absent is
  not known, which is not the same as an empty one.
- `send_telemetry()` checks the document against the agreement and the handshake again: `Category::refused` for more
  than was agreed to, `limit` above `limits.telemetry_size`.
- `stop_telemetry(console, app)` stops all of the app's, `stop_all_telemetry()` every console's and every app's.
  `telemetry()` and `telemetry_entry()` give back what the server keeps, and `minutes_played()` tells a week that is
  not known from 0.
- What only the app can do is the app's: the screen, telling the server of a stop made offline as soon as it can
  (L-5.10-12), and forgetting the agreement and the console's id at sign-out.
- Memory: a document of 600 apps and 300 games over 12 weeks takes 340 KB, and its JSON
  135 KB; checking it takes 12 KB more, and writing it brings the peak to 710 KB, all from the app's allocator.
  Measured on a 64-bit desktop, not on a console: release the document as soon as it is sent.

## Games left for a console

A game chosen elsewhere, on a phone or on a page of the server, waits on the server until the console comes for it
(§ 23, scopes `pickups` and `library`). It is no order: the console, and whoever holds it, has the last word.
`pickup_action()` says what to do with one, without input or output.

```cpp
// Once its user chose, on this console: "none", "ask" (where an app starts) or "auto" (L-23.1-1 to L-23.1-3)
const auto me = client->say_what_pickups_do("ask");

// When the app opens, when the console wakes and at the event `pickup`, and no other than these (L-23.4-1)
const auto page = client->pickups({.console = "current", .state = "open"});
for (const lantern::Pickup& left : page.value()->items)
    switch (lantern::pickup_action(left, {.console = me.value()->id, .accept = "ask", .held = is_installed(left.title_id)}))
    {
        case lantern::PickupAction::skip: break;                                   // nothing to do, nothing to say
        case lantern::PickupAction::decline: client->say_pickup(left.id, "declined"); break;
        case lantern::PickupAction::installed: client->say_pickup(left.id, "installed"); break;
        case lantern::PickupAction::ask: ask_its_user(left); break;                // the game and `left.by`
        case lantern::PickupAction::queue: enqueue(left); client->say_pickup(left.id, "queued"); break;
    }
client->say_pickup(id, "failed", "space");    // later: "installed", or why not (lantern::pickup_failures)
```

- `accept` is what the user chose on this console, kept by the app, never what the server says; `capped` is set when
  the token has a rating cap, with which `auto` asks. Say `none` as soon as the server answers once its user stops
  (L-23.4-6).
- A game put in the queue meets all that one its user asked for there meets: its title and its packages read from the
  server's own routes, the settings, the parental control and every question (L-23.4-3). Nothing is deleted, moved,
  launched or replaced because of a pickup (L-23.4-4).
- `say_pickup()` fails with `Code::conflict` for a step the state does not allow, and with a 404 once the game was
  withdrawn: drop it then.
- A token given before the server had this family lacks the scope `pickups`: the device pairs again to have it.

From an app that leaves games, `pickup_consoles()` lists the consoles that take some, with `last_used`: a console takes
a game at its next visit (L-23.2-6).

```cpp
lantern::PickupCreate games;
games.client_id = *client->new_client_id();   // one per press: after a cut, the same one again leaves them once
games.platform  = "switch";
games.title_ids.emplace_back("0100ABCD00010000");
games.all       = true;                       // or `consoles`, 1 to 32 ids
const auto left = client->leave_pickups(games);   // `items`, and `refused` with why: no error for these
client->withdraw_pickup(left.value()->items.front().id);
```

## The server's companions

A person who runs several servers may have one name the others to its devices, each with an invitation (§ 26): the user
says yes once, types nothing, and the console goes on from one when the other is down.

```cpp
const auto list = client->companions();              // once a day at most, while all goes well, and kept
for (const lantern::Companion& there : list.value()->items)
{
    if (!lantern::may_offer(there, {.known = my_uids, .refused = said_no_to}))
        continue;
    if (!ask_its_user(there.name, there.urls.front(), client->server()->name))   // before anything is asked
    {
        remember_the_no(there.uid);                  // not asked again by itself
        continue;
    }
    const auto invited = client->companion_invitation(there.uid);   // this device alone, an hour at most
    lantern::ServerTrust trust;
    if (there.spki)
        trust.pin(*there.spki);                      // otherwise the CA store vouches for it
    // a Client at one of there.urls, over that trust, and its handshake; then:
    if (lantern::may_redeem(there, its_handshake.uid, trust.seen(), !there.spki))
        pair_with(there, invited.value()->code);     // PairingOptions::invitation and ::store
}
```

- Where `may_redeem()` says no, stop and say so: there is no way to go on anyway (L-26.3-6).
- Set `by_companion` when the server that names them is itself known only as a companion: none is offered.
- What was agreed to on one server is not on the other (L-26.3-7), and one that leaves the list stays (L-26.3-8).
- A server that no longer answers may be in a companion's list at another address: `at_new_address()` says to `use` it,
  to `ask` its user first, or to `stop`. Send it nothing of that server's before.

## One account's devices together

The devices of one account may tell each other small documents through the server, which reads none of them (§ 28):
each is sealed with a group key made from the save key and a homebrew's id (`groups.hpp`).

```cpp
const auto key = lantern::GroupKey::from_save_key(save_key, "org.example.frostline");
const std::uint64_t seq = lantern::next_group_seq(last, now);
const auto text = lantern::group_presence("mira", 60);
const auto sent = key->seal(device_id, "presence", seq, std::as_bytes(std::span(*text)), random);
const auto answer = client->group_exchange(key->homebrew(), std::span(&*sent, 1), since);
// each document of the other devices: an error is one to drop
const auto plain = key->open_text(device.device_id, entry.name, entry.seq, entry.sealed);
```

- A process that only exchanges, such as a background one, is given the group key and its key id alone
  (`GroupKey::create()`), never the save key nor its phrase.
- `GroupKey::seal()` and `open()`, `group_presence()`, `group_document()` and `read_group_plaintext()` make and read
  what is sealed; nothing unsealed is sent.
- The rules every app shares: `next_group_seq()`, `group_takes()`, `group_member_away()`, `group_to_resend()`,
  `read_group_answer()`, `judge_group_member()`, `group_day_count()`. The library keeps nothing: the highest `seq`
  taken, the device a member was first seen under and a period's count are the app's to keep.
- `Client::group_exchange()`, `group_leave()`, `group_erase()` and `groups_open()`.
- A server takes a `GroupStore` (`MemoryGroupStore`, or `DurableGroupStore` over a `BlobStore`) in
  `ServerOptions::groups`, offered to a device with the scope `groups` where encrypted saves are.
  `set_groups_on(false)` erases everything kept; `set_groups_new()` closes it to devices that keep nothing yet; the
  service's level is optional or proposed, never required.

## Which console a package is for

An app, and a homebrew's package, may say the consoles they are made for (`consoles`, § 6.1: `switch1`,
`switch2`). Absent, it is not known, never the first one; a name the client does not know is another console. What
the file itself states holds over the field.

```cpp
const lantern::Package& package = lantern::pick_for_console(entry, "switch2");   // of `package` and `console_packages`
if (lantern::console_check(package, "switch2") == lantern::ConsoleCheck::other)  // `listed`, or `unsaid`: nothing to say
    ask_first();                              // say so before the download, then refuse or let the user choose
const auto stated = lantern::program_console(head);   // the first bytes of the .nro received (program_head of them)
lantern::console_check(package, "switch2", stated);   // again, after it
```

`prefer_variant(variants, "switch2")` puts first the variants of an app made for this console.

## Events

```cpp
struct Shown final : lantern::EventHandler
{
    bool on_event(const lantern::StreamEvent& event) override
    {
        if (event.kind == lantern::EventKind::request)
            notify(lantern::read_request_event(event.data));   // "Frostline Tales is there"
        return true;                                           // false closes the stream
    }
};
lantern::EventStreamState state;              // kept: last_id resumes after a restart
for (;;)
{
    const auto ended = client->events(state, shown);           // until the server or the network ends it
    if (!ended && ended.error().effective_code() == lantern::Code::gone)
        read_library_again();                 // a position too old: read again, then go on
    sleep(state.reconnect_delay());           // retry at least, more after each failure (L-18.1-9)
}
```

The transport's read timeout is `client->event_silence_limit()`: twice the
server's heartbeat. A console that sleeps asks
`wait_changes(state.last_id_view(), 0)` on waking, then opens its stream
again (Annex B.10).

### A maintenance of the server

A server in maintenance (§ 4.4) still answers, and closes some families for a
while. It is no failure: keep the library on the screen, the token and the
queue, and say what the server says.

```cpp
if (const auto said = client->maintenance())             // planned, or under way (`active`)
    banner(said->text, said->start, said->end);          // plain text; `end` is no promise
if (const auto due = client->handshake_due(); due && due->count() == 0)
    client->handshake();                                 // an app that only shows it; and when its user tries again
```

The client does the rest. A call of a closed family fails at once with
`Code::maintenance`, without asking the server, until `retry_after()` seconds
have passed; the next call then reads the handshake first by itself. The event
`maintenance`, on the stream or in a long poll, has the handshake read again
at a random moment of the time the server gives, so that a thousand consoles
do not come back together. A pairing is only `waiting`. What the server
leaves open, for everyone or for this account, goes on, and so does a file it
still sends.

A download waits for the end when the app's watch says so, however long
(`longest_wait` does not count), and goes on from the byte where it stopped;
mirrors with a grant still valid are used meanwhile:

```cpp
bool maintenance(const lantern::Maintenance& said) override   // of the PaceWatch, see below
{
    screen.maintenance(said.text, said.end);
    return true;                                         // false: Code::maintenance, and the next call goes on from there
}
```

An app with several clients of one server and one token (a list, a queue of
downloads) gives them one `ServerMaintenance` (`ClientConfig::maintenance`):
one of them reads the handshake for all. After `sign_out()` or another token,
the handshake is read again, since a server may let its administrators in.

A `Server` plans its own:

```cpp
lantern::PlannedMaintenance plan;
plan.start  = now + 3600;                                // 0: now; planned, it is announced and closes nothing yet
plan.end    = now + 3 * 3600;                            // 0: it ends by itself after `longest` (a day)
plan.texts  = texts;                                     // { "en", "The shelf moves to a larger disk." }, { "fr", ... }
plan.open   = open;                                      // "events", "saves": the families that go on
plan.spread = 15 * 60;                                   // over how long the consoles come back
if (auto planned = server->plan_maintenance(plan); !planned)
    return planned.error();
server->stop_maintenance();                              // over, or called off
```

The handshake says it, the streams of events hear of it, and what is closed
answers `503` with the code `maintenance` and a `Retry-After` drawn for each
answer. It begins and ends by itself, and:

- **the owner is never locked out**: everything goes on for the scope `admin`
  (`admin = false` changes it), and the calls above are your program's, which
  needs no token;
- **the files begun before it go on** for `grace` seconds (15 minutes; 0 for none);
- **`accounts`** set to false says that the accounts cannot be read, while they
  are restored: a token gets `503`, never a `401` that would have the consoles
  forget it. Nobody is known as an administrator then;
- **a restart forgets it, unless you keep it**: write what you planned, with the
  start `plan_maintenance()` gives, and plan it again at the next start.

It moves on with the requests, the streams and the long polls. A server that
nobody asks anything may call `follow_maintenance()` from a timer, for
`ServerOptions::maintenance_observer` to hear of its beginning and end on time.
Each process has its own: plan it in every one, with the same `start`. A host
that adds routes, or serves the files itself, calls
`check_open(request, "library", { file, length })` and sends the answer it
gives, if any.

### Waiting one's turn

A server that sends as many files as it can (§ 25) may have the others wait
for their turn instead of slowing everyone down. It has a client wait only if
that client says that it can: one with a `ServerLine` and a `PaceWatch`.

```cpp
lantern::ServerLine line;                                // one for all the clients of a server and a token
config.line = &line;
config.pace = &watch;

bool queued(const lantern::QueuePlace& place) override   // of the PaceWatch, see below
{
    screen.waiting(place.position, place.wait);          // both optional; `wait`, in seconds, is an estimate
    return true;                                         // false: Code::queued, and the place is given back
}
```

The download then waits, however long (`longest_wait` does not count), asks
where it stands when the server says to and never sooner, and goes on from
the byte where it stopped once its turn has come. The event `turn`, on the
stream or in a long poll, ends the wait at once. Of the clients that share a
line, one asks for all. When the last of them gives up, the place is given
back.

`queue_place()` says where the device stands, for a screen that shows it
outside of a download, `leave_queue()` leaves the line, and
`use_queue_pass()` uses one of the passes the server gives
(`QueuePlace::passes`) to go ahead of the others; `Code::conflict` when there
is none left. A server without a line has them fail with
`Category::unsupported`.

Without a line in the config, nothing is said to the server, and the files of
a full one come slowly. `read_range()` waits for its turn too, and for nothing
else. The flag that it and `download()` take, set by another thread, ends that
wait and keeps the place, for an app that closes and goes on later.

A `Server` asks a `FileLine` of yours (`file_line.hpp`), before it sends the
bytes of an app or of a homebrew, and says what it was told:

```cpp
class Turns final : public lantern::FileLine
{
    // Nothing: the file is sent now. A place that waits: a 503, with where the device stands
    lantern::Result<std::optional<lantern::QueuePlace>> place(const lantern::LineCaller& caller,
        const lantern::LineFile& file, const lantern::Allocator& allocator) override
    {
        if (serves(caller.key))
            return std::nullopt;
        lantern::QueuePlace said(allocator);
        said.state    = lantern::place_waiting;
        said.position = join(caller.key, caller.account);
        said.retry    = 30;                              // when to ask again, in seconds
        said.keep     = 900;                             // how long a silent device keeps its place
        return said;
    }
    // look(): where a device stands; leave(): it gives its place back; use_pass(): it goes ahead of the others
};

options.line = &turns;                                   // the family `queue`; set_line() changes it later
server->turn_came(key, 60);                              // its turn has come, and waits 60 seconds for it
```

The line is yours, and the server decides nothing:

- **a device has one place**, whatever it opens. `caller.key` names it, and holds no address nor token: keep it, and
  serve the accounts in turn;
- **an answer that began goes on to its end**, which you know when its file has been sent;
- **a client older than the line** is asked for too, with `can_wait` false. It is never told: its bytes are sent, and
  holding them back until its turn is yours, as you read the file;
- **`keep`** holds the place of a device that says nothing. The time of a maintenance does not count in it;
- **a line that fails costs nobody its file**, unless its error has an HTTP status of 400 or more, which is then the answer.

`examples/demo_line.hpp` is a whole one, in memory.

## Mirrors and peers

```cpp
// A mirror of the app's (§ 19.2), then the server: what a mirror served
// that fails the app's size and SHA-256 is dropped
client->download_with_mirrors(app.mirrors, {app.file, app.size, app.sha256}, state, sink);

// A peer found by discovery (DiscoveryOptions::peers, on_peer), with a grant.
// Its connection is trusted as § 19.6 says: the app keeps the pins per profile
// (PeerPinStore) and asks its user (PeerPrompter); with no one to ask, a peer
// that is not known is refused
lantern::PeerTrust trust(pins, &prompter);
const auto grant = client->grant(app.sha256);             // scope library
if (client->peer_holds(found.endpoint, **grant, trust).value_or(false))
    client->download_from_peer(found.endpoint, **grant, {app.file, app.size, app.sha256}, state, sink, trust);
```

A peer's certificate is its own, so the client pins it (`peer_trust.hpp`,
§ 19.6), by the peer's `uid`, as it pins its server's. Before the grant goes
to a peer, over the very connection it then uses, `peer_holds`,
`download_from_peer` and `DeltaOptions::peer_trust` put the peer in one of
six states: *known* and *first sight* go on (the second pins the key the peer
announces as `spki` and shows), *unpinnable*, *changed*, *downgraded* and
*unprotected* ask. `PeerPrompter::choose` gets the state, what is wrong in
words (`peer_state_words`) and the key to compare (`short_form`), and returns
`trust_once`, `pin` or `refuse`; refuse is the default, and the answer when
the app has no prompter (a transfer in the background). Over HTTPS the
transport gives the key to the request's `ConnectionCheck` after the
handshake and before anything else is sent, ignoring the certificate's dates,
names and chain; both adapters do. `assess_peer` is the table of § 19.6 on its
own, tested with `vectors/peer-pinning.json`.

Two consoles can join each other by a radio link of their own, with no router
(§ 19.8). Its addresses (`169.254.0.0/16`) are among a device's networks over
HTTPS alone, and only while the app says that its user opened or joined one:
`ClientConfig::peer_links` (or `client.set_peer_links(true)` for the time of
the transfer) lets `peer_holds`, `download_from_peer` and `DeltaOptions::peers`
ask the link's peers, the last argument of `NearbyFile` those a permit goes to,
and `PeerGate::set_links(true)` with `DiscoveryResponder::set_links(true)` lets
a peer answer them; all are off by default (L-19.8-3). A peer that answers
plain HTTP there is refused without a question, whatever `peer_links` says,
and a `plain` pin is neither used nor kept for it (L-19.8-2); a `PeerGate`
answers `403` to a request that came from such an address without
`PeerRequest::tls`, and a peer without a certificate stays silent to its
datagrams (L-19.8-1). `peer_address()` says where an address stands
(`loopback`, `private_network`, `link`, `elsewhere`), `peer_over_link()` what
a client does of a peer there (test vectors: `vectors/peer-links.json`), and
`is_private_host()` is never true for the link. Opening the link itself, on
its user's request, is the app's.

A peer announces itself with `DiscoveryResponder::for_peer` (the datagram,
`peer_reply_text`, answering a discovery request that asks for peers) and
`DnssdResponder::for_peer`; an app that announces with the system's own service
gives it the pairs of `peer_txt`. A
peer that speaks HTTPS gives `spki`, the SHA-256 of its certificate's SPKI
(`spki_sha256`), in both, and a plain one gives none. A peer's `uid` is its
own, in its reply and in the `uid=` of its DNS-SD record (§ 19.5): the browse
takes it from there, never from the instance name, `name` or the address
(`peer_identity()` applies L-19.5-5 and L-19.5-6, with the vectors'
`identity`), and a `uid` that is not a UUID in lower case, or that a reply
contradicts, is none. A peer with no `uid` (an older one) has no pin looked up
or kept: `PeerEndpoint::uid` is empty, it is always asked about (*unpinnable*
over HTTPS, *unprotected* over plain HTTP), `peer_choices(false)` offers
*trust once* and *refuse* only, and a `pin` answer is a refusal.

### The mirrors a grant names

A server may name, in the answer to a file's grant, mirrors that serve it to
the holder of that grant (§ 19.7, `sources.hpp`). Nothing is taken on their
word, and the server is asked last, so a mirror that lies, stalls or lost the
file costs time, never an error:

```cpp
lantern::SourceMemory memory;                         // one per server, for as long as the app runs
lantern::FileSources file(memory, {app.file, app.size, app.sha256});
client->find_sources(file, app.chunks ? &*app.chunks : nullptr);   // the index and the grant, if the server has them
client->download_with_sources(file, state, sink);     // whole, resumed from `state` like download()
```

- A source gets the grant, the range and the `User-Agent`. Over HTTPS the
  certificate is checked on that very connection first: by its `spki`, or by
  the CA store (`Request::by_ca`: never by the pin of the server's key). No
  redirect is followed, nobody is asked.
- With the server's index (`lantern-cdc-1`, or `lantern-fixed-1` of § 22.4),
  each chunk is checked before the sink sees it. Without one the whole file
  is, at its end, and it is read again (`restart()`) if a source lied.
- A source that gives other bytes is left at once, and for an hour for every
  file (`SourceMemory`); one that refuses, stops, sends nothing for 10
  seconds or slows down is left for this file. The next goes on from the last
  chunk checked. One that asks to come back later (`429`, or `503` with
  `Retry-After`) is passed by until then, ten minutes at most, while the
  next one serves, and is asked again. A `403` asks for a new grant once, and a grant is renewed a
  minute before it expires.
- For a file of 100 MB or more with an index, the first three are measured
  with 4 MiB each that the file needs anyway, and the first is kept unless
  another is twice as fast and not under a high load.

An installer that reads as it installs (§ 22.5) asks for chunks, from as many
clients and threads as it has connections; they share the `FileSources` and
what each learns:

```cpp
const auto wanted = file.chunks_of({first_byte, last_byte});      // {0, 0} without an index
client->read_chunks(file, wanted.first, wanted.count, sink, &stop);  // whole chunks, checked, in order
```

Make nothing final before the whole file's SHA-256 is checked too, when every
chunk was read (L-22.5-3). `DeltaOptions::sources` gives the same sources to a
differential update, `FileSources::add_mirrors()` tries the document's public
mirrors after them, and `FileSources::read()` says how much came from where.
Peers are not among them: `download_from_peer()` stays the app's to call.

### While the server is away

A server may sign in advance what a device may read (`features.offline`, § 27, `offline.hpp`, `nearby.hpp`): with this
*permit*, mirrors, and consoles nearby when its owner allows it, go on giving games while it is unreachable. Only a
token bound to a device key has one.

```cpp
// At each refresh of the catalogue; the server is asked once a day at most
auto now = client->permit(kept ? &*kept : nullptr);   // what is kept otherwise; nothing: it gives none, so erase it
if (now)
    kept = std::move(*now);
else if (lantern::offline_erases(now.error()))        // the token was revoked, or the account frozen (L-27.6-2)
    kept.reset();
// kept->write(json) with the catalogue, in one write, where the token is; KeptPermit::read() checks it all again

// A file of the catalogue kept, whether the server answers or not
lantern::NearbyFile file(memory, {app.file, app.size, app.sha256}, kept ? &*kept : nullptr, peers,
    client->server_time());
client->find_index(file, app.chunks ? &*app.chunks : nullptr);
client->download_without_server(file, state, sink);   // or read_chunks(), for an installer
```

- The server is asked first, always. The permit serves when it cannot be reached, says nothing for 10 seconds, or
  answers `5xx` other than a waiting line; a `404` or a `401` is its answer. While a holder gives, the server is tried
  again each minute, and goes on with the file from where it stands. Without anyone to give it, the error is the
  server's own.
- The permit's mirrors come first, then two consoles at most, over HTTPS. A mirror is known by its `spki`, or by the
  CA store; a console by the card its server signed for its certificate, so nobody is asked anything and no pin
  changes (L-27.5-7). Until then it is sent no permit.
- Each request is signed by the device key for the certificate the holder shows: what a holder receives opens nothing
  elsewhere, and holds no name, token or server address.
- Sizes, hashes and chunk indexes are those of the catalogue kept. A holder that lies, drips or stalls is left, and
  the next one goes on from the last chunk checked.
- Both adapters do what this needs. A transport of the app's own shows the certificate's key to `Request::witness`
  once the CA store vouched for a mirror, and ends the exchange at `Request::within`; one that never asks the witness
  goes without those mirrors.

A console that shares gives on the same permits, once its user agreed (L-27.5-5):

```cpp
lantern::OfflineHolderOptions options;
options.server  = kept->server();
options.spki    = my_certificate_spki;
options.account = kept->claims.account();             // its own account's devices, or `everyone`
options.kept    = saved;                              // what OfflineHome::keep() was given before a restart
lantern::OfflineHolder holder(options, home, clock);  // `home` asks with Client::ask_withdrawn()
gate.set_offline(&holder);                            // the PeerGate that takes the grants
holder.set_card(*client->share_card(my_peer_uid, my_certificate_spki));   // again each day
while (sharing)
    holder.follow();                                  // every few seconds, from a thread of its own
```

The app fills the members `host`, `permit`, `proof`, `holder`, `signature_input`, `signature` and `tls` of a
`PeerRequest`, and sends the headers `PeerAnswer` gives, `Date` included. `403 forbidden` answers every permit that is
stolen, altered, expired, withdrawn, made for another holder or used twice, and never says which. A console keeps
its own `uid`: a card asked for under another one than its last is refused.

A `Server` signs these permits (`offline_store.hpp`). It needs `accounts` and `grant_seed`, which signs them too:

```cpp
auto signed_for = lantern::DurableOfflineStore::open(blobs);   // to take it back: never in memory on a real server
options.offline          = signed_for->get();                  // the family `offline`
options.offline_settings = { .lifetime = 7 * 86400 };
options.offline_app      = &shelf;                             // an OfflineApp: mirrors(), away(); null: neither
// Its owner's switches, while it runs: consoles may give files too
server->set_offline_settings({ .lifetime = 7 * 86400, .peers = true });
```

- A permit cannot be called back from a holder that is cut off too: `lifetime` (an hour to 30 days) is the longest that a
  right taken away can last there. Say so where the owner sets it (L-27.7-1).
- What is withdrawn needs no call of yours. At each request of the family, the lists it signed are compared with what each
  device may read now: a device revoked, an account frozen or deleted, a scope or a rating cap, a file removed are found
  there, and mirrors learn of them within a minute.
- `OfflineApp::mirrors()` names the mirrors that take permits, each with its `spki`.
- `OfflineApp::away()` gives the SHA-256 of the files that are away for a moment (a disk unplugged), which are not
  withdrawn for that; it fails while the library is being read, rather than withdraw everything.
- A server whose store cannot be written signs nothing: the request is a `500`.

### What slows a download

`ClientConfig::pace` hears what the server and its mirrors say of their own
pace (§ 6.7) as the bytes of each request begin. With it, a download also
waits for a server that asks to come back later (`429`, or `503` with
`Retry-After`: Annex B.2), the time it says or longer, `longest_wait` in all
without a byte (ten minutes; a [maintenance](#a-maintenance-of-the-server) and
[one's turn](#waiting-ones-turn) are another matter). Without it, or past that, the call fails with
`status()` and `retry_after()`, since nobody could cancel the wait.

```cpp
struct Watch final : lantern::PaceWatch                  // on the thread that downloads
{
    void heard(const lantern::PaceHeard& said) override
    {
        if (said.wait.count() > 0)
            screen.later(said.wait);                     // once a second while it waits
        else if (said.from != lantern::BytesFrom::peer)
            screen.pace = said.pace;                     // limited, busy, cold; nothing when it says nothing
    }
    bool pause(std::chrono::milliseconds time) override  // 200 ms at most; false gives the download up
    {
        std::this_thread::sleep_for(time);
        return !cancelled;
    }
};
```

It is a hint for people: show it only once the app saw for itself that it waits
for the network, and not its own work or the storage.

An app that measures its downloads has the cause of each, for its own advice,
and the section `transfers` of telemetry, for a user who agreed to it:

```cpp
lantern::MeasuredDownload done;
done.bytes  = received;                                  // from this server and its mirrors, never from a peer
done.lasted = lasted;                                    // without the pauses, the sleep and the waits asked for
done.spent_on(lantern::slow_cause_of(screen.pace)) = waiting_for_bytes;
done.spent_on(lantern::SlowCause::processing)      = decrypting;
done.spent_on(lantern::SlowCause::storage)         = writing;
done.link    = lantern::TransferLink::wifi;
done.bars    = 2;
done.storage = lantern::TransferStorage::card;
done.week    = lantern::iso_monday(today);               // the console's own time zone
if (lantern::slowed_by(done) == lantern::SlowCause::storage)
    advise_another_card();                               // 70 % of the time or more
if (lantern::counts(done))                               // 200 MB and 60 s at least
    keep(done);                                          // four weeks of them, on the device

if (plan->send->sections.contains(lantern::TelemetrySection::transfers))
    document.transfers = lantern::transfers_section(kept, today, &memory);
```

## The device's system (`min_system`)

An app's `min_system` (§ 6.1, `{version, exact}`) is said before it is
downloaded, never after. Give the client the device's version
(`ClientConfig::system`, dotted, in the profile's numbering;
`system_version_from_packed()` reads a Switch's `RequiredSystemVersion`) and
point `DownloadTarget::min_system` at the app's: `download`,
`download_from_mirror`, `download_with_mirrors`, `download_from_peer` and
`download_with_seeds`/`_index` then call the app's `SystemDecider`
(`ClientConfig::system_decide`) once per call, before they read anything. With
none, a floor goes on and an exact version is refused (`Category::refused`).
`check_min_system()` is the decision alone (vectors `min-system.json`). A
`min_system` that is not `{version: string, exact: boolean}` is ignored when the
app is read, and so is a version that is not dotted.

A console that shares its files answers with `PeerGate`: the app's HTTP
server gives it each request (method, target, `Lantern-Grant`, `Range`,
the client's address), sends the status and headers it answers, then
streams the bytes of the file it names from its own storage, and calls
`release()` once done. The gate checks the grant against the servers the
console paired with (`GrantKey`: uid and `peers.key`), serves only the
files `HeldFiles` says it holds whole, its own networks only, `slots`
downloads at once and a few requests a second per address; it holds no
socket, as the library holds none.

## Sync

```cpp
// After asking the user (§ 20.1, Annex B.12), kept per profile and server
client->set_sync_consent({.sync = true, .installed = false}, kept_generation);
const auto state = client->sync_state();      // refused: sync off, ask again (the data was deleted)
lantern::SyncItem wish;
wish.key = *lantern::wish_key("switch", "0100ABCD00010000");
lantern::write_wish(chosen, wish.value);
lantern::format_sync_time(now_ms + client->clock_offset() * 1000, wish.updated);
client->sync_write(lantern::sync_wishes, std::span(&wish, 1));
keep(client->sync_consent(), client->sync_generation());
```

## Encrypted saves

```cpp
auto key = lantern::SaveKey::generate(random);   // once; kept as a device key is
show_once(key->phrase());                         // "96PA-S67D-…", and key->qr_text()
const auto header = lantern::make_save_header(*key, random);   // kept to resume
auto source = lantern::EncryptingSource::create(*key, *header, archive, archive_size);
lantern::UploadRequest request;
source->describe(request);                        // size, sha256, encryption {scheme, key_id}
client->upload_resumable(title_id, request, *source, progress);

lantern::DecryptingSink opening(*key, file);      // chunk by chunk, each once it opened
client->download_save(save, state, opening);
if (opening.finish())
    restore(file);                                // only now
```

### Saves between consoles

A backup says what it was made from and, sealed, whose it is and what it holds (SPEC.md § 9.6,
`lantern/save_lineage.hpp`). `SaveInfo` and `UploadRequest` take `parents` (absent says nothing of its line, an
empty list starts one) and `sealed`; a listed `Save` gives both back, and the handshake's `limits.save_lineage`
and `limits.saves_total_size` say what the server keeps. A full account is a 413 `too_large`.

```cpp
lantern::SaveBlock block;
block.sha256 = request.sha256;                    // of the bytes sent
block.parents.emplace({ lantern::String(base) });
block.person.assign(person);                      // new_person_id(), once for each person
block.content_sha256 = lantern::save_content_sha256(files);   // path, size, SHA-256 of each
auto sealed = lantern::seal_save_block(*key, "switch", title_id, block, random);
request.parents = block.parents;
request.sealed = *sealed;

auto read = lantern::read_save_block(*key, entry);   // nothing for one to ignore, never an error
auto said = lantern::conclude_saves(entries, base);  // same, newer(save_id) or ask(heads)
```

Write a backup into a console only when its user asks. Where `conclude_saves()` says `ask`, show each choice;
the backup sent after it names every head shown in `parents`, 8 at most, newest first.

`copy` and `copy_parents` name the copy itself, so that it stays the same from one console or server to another:
32 lower-case hex digits drawn at random when a copy is made, and those of the copies it was made from, the newest
first. After writing a copy into a console, name it in the next one's `copy_parents`. Sealing keeps the 8 newest
and drops the oldest, then the field, rather than pass 1,024 bytes; a reader takes a field of another form as absent.

On a server, a `SaveStore` that `keeps_lineage()` (`MemorySaveStore` does) keeps both fields and, from
`senders()`, the device that sent each backup, never given to a client: only then does the handshake say
`save_lineage`, and beyond `SaveLimits::kept` neither a head nor a device's newest is dropped. An app's own store
that does not override them works as before. `SaveLimits::total` (2 GiB, `size` at least) bounds what an account
keeps either way.

### An app's own backups

What an app holds of its user (§ 9.5), under the same `SaveKey` and the same phrase, for the scope `app_backups` (a
device paired without it pairs again to get it):

```cpp
constexpr std::string_view self = "org.example.frostline";       // the homebrew's own id
if (client->app_backups_open() && user_agreed(server_name))       // asked before the first one (L-9.5-12)
{
    const auto header = lantern::make_save_header(*key, random, self);   // kept, with the content, until it is sent
    auto sealed       = lantern::EncryptingSource::create(*key, *header, content, content_size, {}, self);
    client->send_app_backup(self, *sealed, sealed->size());      // after a cut: the same header and content again
}

lantern::AppBackupsQuery query;
query.homebrew   = self;
const auto page  = client->app_backups(query);                    // the newest first, from every device
if (client->open_app_backup(self, page.value()->items.front(), *key, file))
    ask_then_restore(file);                                       // only on success, and once the user agrees (L-9.5-18)
client->delete_app_backups(self);                                 // all of them, from every device
```

Put no token and no key in the content (L-9.5-13). `app_backups_open()` is false on a server that takes no new one,
while `offers(Family::app_backups)` still says that those it has can be read and erased. A backup of another homebrew,
scheme or key is refused before anything is downloaded, and `open_app_backup()` tells `file` to `restart()` when it
fails.

- **What a backup holds** is said only once the user agreed, for this server: `client->app_backup_parts()` is how it
  asks (`optional`, `proposed`, `required`, or `none`: offer nothing). Where it asks, say that the server will read the
  kinds of data and the app's version, name them (L-9.5-27), and ask again once it asks more than when the user
  answered (L-9.5-29). Then `send_app_backup(self, *sealed, sealed->size(), {}, {parts, "1.5.0"})`, `parts` being ids
  of kinds of data (`activity`, `settings`), never a name, a count or a size. At `required` nothing leaves without them.
- **One part at a time.** `auto reader = client->app_backup_reader(self, backup, *key)` opens the header and the last
  chunk; `reader->read(offset, buffer)` then fetches only the chunks that hold those bytes, `reader->size()` being all
  of them. The chunks opened are kept in memory until the reader goes. Where the parts are is the app's format:
  restore one only once its digest, read from inside the backup, matches (L-9.5-25).

## Differential updates

```cpp
std::vector<lantern::Seed> seeds { lantern::Seed(older_package) };   // bytes the app holds
lantern::DeltaOptions options;                                        // sources, peers, mirrors, the gap between ranges
auto report = client.download_with_seeds({ app.file, app.size, app.sha256 }, *app.chunks, seeds, sink, options);
// report->from_seeds, report->from_ranges, report->whole_file (read whole after a failure)
```

Resuming an interrupted run is the app's: keep the bytes already written (a
verified prefix) and pass them as one more seed. The chunks found there are
not read again, and are still checked (SPEC.md Annex B.4); a stale or foreign
prefix shares nothing and is harmless.

## Static libraries

```cpp
auto files   = lantern::HttpStaticFiles::create(transport, "https://lea.example.org/library/", "MyShelf/1.0");
auto library = lantern::StaticLibrary::open(*files);   // or the app's own StaticFiles: a USB key
const auto page    = (*library)->apps("switch");        // then its `next`: "2", "3", …
const auto missing = (*library)->missing("switch", request);   // § 6.3, computed here
```

Writing one, from any `Library` (a `MemoryLibrary`, or the app's own):

```cpp
auto folder = lantern::posix::DirectoryStaticSink::open("out/");   // or the app's own StaticSink
lantern::StaticExportOptions options;
options.uid       = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";   // never changes
options.name      = "Shelf on a stick";
options.generated = "2026-12-04T10:00:00Z";                    // the core has no clock
const auto done   = lantern::export_static_library(library, *folder, options);
```

`examples/export_static.cpp` does it for the demo's library, and `ctest`
reads what it wrote with the conformance suite (`run.py --static`).

## Errors

Nothing throws: the library builds and runs with `-fno-exceptions
-fno-rtti`. A call that can fail returns `lantern::Result<T>`, a
`std::expected<T, lantern::Error>`; a call that reads a document returns
`lantern::Read<T>`, a `Result<std::optional<T>>` whose optional is empty
for a document of a newer schema.

An `Error` has:

- a `category()`: `protocol` (the server answered with an error),
  `transport`, `invalid_response`, `limit`, `integrity`, `signature`,
  `refused` (a server key refused among them, a grant a peer refuses, sync
  without consent), `unsupported`, `usage`, `storage` or `memory`;
- for a server's error, its `status()`, the `code()` of its problem+json
  (`Code::unknown` for a code of a later version, with `code_text()`),
  and `effective_code()`, the code to act on: the server's, or the one its
  status implies (§ 12); draft 0.4's `key_required`, `signature_required`,
  `signature_invalid`, `signature_expired` and `signature_replayed`, and
  draft 0.5's `precondition_failed` (412), draft 0.11's `maintenance`
  and `queued` (503) and `agreement_required` (403, § 5.10) included;
- `detail()` and `title()`, for people, bounded and without control
  characters, and `retry_after()`.

## Memory

Every allocation goes through a `std::pmr::memory_resource` the app gives
(`ClientConfig::decode.memory`; the default resource otherwise), and each
document read stays within `json::Limits::max_memory`, checked before each
allocation: a document that needs more is `Category::memory`, not a crash.
On a console, a `std::pmr::monotonic_buffer_resource` over a static buffer
of that size does. Documents are bounded by § 13 (32 MiB, depth 16,
4 KiB strings), which an app may lower.

## An example

`examples/read_library.cpp`, in short:

```cpp
lantern::ClientConfig config;
config.origin     = "https://shelf.example.org";
config.user_agent = "MyShelf/1.0";
config.platform   = "switch";
auto client = lantern::Client::create(transport, config);
if (!client)
    return report(client.error());

const auto server = client->handshake();      // name, base path, features
if (!server || !*server)
    return 1;

lantern::AppsQuery query;
for (std::string cursor;;)                    // every page, by its cursor
{
    query.cursor    = cursor;
    const auto page = client->apps(query);
    if (!page || !*page)
        break;
    for (const lantern::App& app : (*page)->items)
        show(app);
    if ((*page)->next.empty())
        break;
    cursor = (*page)->next;
}

const lantern::App& app = chosen;             // one of the listing's
lantern::DownloadState state;                 // keep it to resume
const auto done = client->download({app.file, app.size, app.sha256}, state, sink);
if (done)
    install(sink);                            // only now: the SHA-256 matched
```

## Choices

- **`std::pmr` for memory.** It is in the standard library of every Aurore
  toolchain (devkitA64, devkitARM and VitaSDK's libstdc++; the NDK's,
  Xcode's, Emscripten's and the PS4's libc++; MSVC's), it needs neither
  exceptions nor RTTI, and it keeps allocators out of the types. Since a
  resource cannot fail without throwing, the library counts what it asks
  for against a budget first.
- **Our own JSON.** A pull tokenizer that does not allocate (a string with
  escapes is decoded into a scratch buffer), so the generated readers bind
  documents straight into structs; a DOM on top for what has no struct.
  Bounded by § 13, strict RFC 8259, UTF-8 checked (overlong forms,
  surrogates), fuzzed. A response's body is read whole, up to the limit,
  then parsed: the `schema` is read first wherever it is, so a newer
  document is never bound.
- **Generated types.** `tools/gen_types.py` turns `spec/schemas/v1` into
  structs and binders (`include/lantern/types.hpp`, `src/generated/`),
  committed; the CI fails when they are stale. Values a later version may
  add (a `kind`, a genre, a GPU name) are kept as strings; `requires.min`
  and unknown members of `requires` are kept raw, for § 8.7.
- **Unicode tables.** `tools/gen_unicode.py` writes `src/generated/unicode_tables.cpp`
  from Python's `unicodedata` (the full canonical decompositions, the case
  foldings and the combining classes): what `caseless()` needs to sort
  and compare names as § 2.3 says, the same tables the conformance suite
  uses. The table says which Unicode version it is; the CI check only
  compares when its Python has the same one.
- **doctest** for the tests: one header, vendored, fast to build, and it
  runs with `-fno-exceptions`, which the CI tests.
- **A push transport** (a handler called as the answer comes) rather than
  a response object: it fits libcurl's callbacks and a blocking socket
  alike, allocates nothing, and lets a download stream to storage.
- **Monocypher** for ed25519, small and audited, behind checks of our own:
  a public key or an R of small order, a non-canonical encoding (y ≥ p) and
  an S ≥ L are refused before Monocypher's equation, so the forgeries a
  cofactorless check lets through (a small-order key, R and S = 0) never
  verify.
- **Strict RFC 9421, as § 5.4 writes it.** One form, built and checked
  whole, rather than a general Structured Fields engine; a server's check
  takes nothing else (another order, another label, a parameter more).
- **The certificate read by the library.** A bounded DER walk to the
  SPKI, fuzzed, so that libcurl's and mbedTLS's adapters pin the same
  bytes, and `spec/vectors/spki.json` tests both.
- **No randomness of its own.** A key or a nonce from a generator that is
  not cryptographic is no key at all, and each platform has its own; the
  app gives one (`RandomSource`).

## Not there yet

- **DNS-SD, what is left**: the browse sends a one-shot question and joins no
  group, and the datagram of § 4.1 (UDP 47115) stays on IPv4. The
  IPv6 sockets of `UdpServerSocket` have run on loopback only (CI), never on a
  LAN with a link-local address. The announcement does not settle two
  hosts that probe for one name at once (RFC 6762 § 8.2), watch for a conflict
  once announced (§ 9), keep the answers a querier knows (§ 7.1) or answer an
  AAAA (or A) question with an NSEC record. The multicast join of
  `UdpServerSocket` has been run on loopback only, never on a LAN.
- **Compression** (§ 2.1) on the client: it asks for `gzip` on its JSON
  calls (never on a file or a stream) and reads it with `gunzip()`
  (`lantern/inflate.hpp`, no dependency, the limits of § 13 applying once
  decompressed); it does not read `zstd` or `br`, which a platform brings by
  an adapter later. The server writes them (see above).
- **The server's side of § 23, § 24 and § 26**: `lantern::Server` takes no game for a console, has no page a web site
  may link to and names no companion; the Python library has all three.
- **The server's side of § 19.7**: `lantern::Server` names no source in the
  grants it gives, and cuts its indexes by `lantern-cdc-1` only.
- **Annex B's retries** (backoff with jitter, `Retry-After` as a floor) are
  made for a file alone; elsewhere the errors carry what they need, the app retries.
- The rest of the server core (see [Server core](#server-core)): peers,
  sync and discovery, and compressed JSON. The C API is in [`../c/`](../c/README.md).

## Layout

| Path | What |
|---|---|
| `include/lantern/` | The public headers; `lantern.hpp` includes them all |
| `src/` | The library; `src/generated/` from `tools/gen_types.py` and `tools/gen_unicode.py` |
| `adapters/curl/`, `adapters/mbedtls/` | The TLS transports, `Lantern::curl` and `Lantern::mbedtls` |
| `adapters/http1/` | HTTP/1.1 over a byte stream, and POSIX TCP, for the mbedTLS and loopback adapters |
| `adapters/posix/` | The loopback HTTP adapter, `/dev/urandom`, a UDP socket that listens and joins the mDNS group (`UdpServerSocket`), the demo's HTTP listener (`server_posix.hpp`) and a folder as a static library's sink (`posix_static.hpp`), tests and examples only |
| `third_party/` | Monocypher and doctest, as published (`THIRD_PARTY_NOTICES.md`) |
| `tests/unit/`, `tests/integration/` | doctest; the integration tests start `spec/server`, its peer and a static export, over HTTPS too for the adapters, and every scenario of `python/tools/hostile_server.py` |
| `tests/fuzz/` | libFuzzer targets (twenty: the readers, the signed requests, the durable blobs, the differential download, request targets and the server core) and their seed corpus |
| `tests/consumer/` | An app using the library, both ways |
| `examples/` | `read_library`, `pair_device` and `export_static`, the examples above; `lantern_demo_server`, the server core over a fictional library |
