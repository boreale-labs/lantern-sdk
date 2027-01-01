# Lantern for C

The C API of the [Lantern protocol](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme)'s
client library: a thin, stable C ABI over the C++23 library of
[`cpp/`](../cpp/README.md), for Swift (iOS, macOS), Kotlin (Android,
through JNI) and any language with a C FFI. One header,
`include/lantern/lantern.h` (C11 or later, and C++), and one library,
`Lantern::c` (shared) or `Lantern::c_static`. It follows the
specification's **draft 0.11** (C API version 68).

**Status: draft 0.11, the C++ client whole.** The handshake, pairing with a
device key, signed requests, invitations, the library and its cursors,
`missing`, `changes`, titles, homebrew (manifest and path checks, install
plans, signatures and pins, ports' data, requirements), cheat sets, verified
downloads, saves (single and resumable), requests, the administration API
(requests decided and accounts deleted included), LAN discovery, and the server key's
fingerprint; and since draft 0.5, events (a stream, or long polling),
grants, mirrors and peers (a peer's gate included), sync with its consent,
end-to-end encrypted saves, and static libraries; and since draft 0.7,
differential updates (a chunk index, a file put together from seeds and
ranges), a library found at an address, the upload's HEAD with its chunk
size, and canonical JSON as RFC 8785 writes it; and since draft 0.9,
packages a device cannot use (an app's `requires` and `includes`, the
format filter, `formats` and `satisfies` of what is missing, the install
decision, the preferred variant): each a C function. Draft 0.11 changes
nothing in the C API (still version 7): `lantern_transport_create_curl()` and
`lantern_transport_create_mbedtls()` offer no protocol older than TLS 1.2
(SPEC.md § 2), as the C++ adapters do; the `uid` shape check of the C++
`is_valid_server_uid()` is not exported. Since C API version 8, a server too
(below): so far Lantern Core, the library of apps and their files, and, since
version 10, the accounts of § 5: tokens, pairing, invitations and signed
requests, and, since version 11, the titles (§ 7) with their images, and the
sections (§ 6.5), and, since version 12, the change journal (§ 6.4, § 7.3), and, since version 13, the homebrew (§ 8), and, since version 14, the cheat sets (§ 10), and, since version 15, the requests for games (§ 11) with the administration API's decisions on them, and, since version 16, the save backups (§ 9), the encrypted ones too, and, since version 17, the differential updates (§ 22) and the peers' grants (§ 19.3), with the mirrors of an app (§ 19.2), and, since version 18, the events (§ 18), and, since version 19, the sync data (§ 20), and, since version 20, the mirrors and chunk indexes of a homebrew's packages. Since version 9, that library can also be written as a static library. Since version 23, a peer's connection is trusted by the pins the app keeps and the choice of its user (§ 19.6), and an app's `min_system` is said before its download (§ 6.1): [below](#peers-and-the-devices-system). Since version 27, the client and the server have the account of a device (§ 5.8), the messages with the administrators (§ 5.9), what a server says of itself with its icon (§ 4.2) and the console a package is made for (§ 6.1): [below](#the-account-its-messages-and-the-console). Since version 30, the client has an app's own encrypted backups (§ 9.5), and since version 32 the server keeps them: [below](#an-apps-own-encrypted-backups). Since version 34, the client has the telemetry a user agrees to send (§ 5.10), and since version 35 the server takes it, ranks its games and writes to consoles chosen by it: [below](#telemetry-on-a-server). Since version 36, a server's accounts, requests, sync data and events may be kept across a restart: [below](#what-survives-a-restart). Since version 39, the client reads a file from the mirrors its grant names (§ 19.7), whole or by checked chunks (§ 22.5): [below](#the-mirrors-a-grant-names).

## Families

The families of the specification (SPEC.md § 4.2) this library reads as a client, and serves:
✓ yes, ◐ in part, – not yet. The client wraps the C++ one, and the server (`lantern_server_*`) is a library of callbacks over the C++ server core. CI checks the table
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

A server may have no library of games (SPEC.md § 6), and keep saves or serve homebrew: set `no_library` in `lantern_library_callbacks` (since API 69). `library`, `changes` and `sections` are then at 0, and the files of its homebrew are still served.

## Building

CMake 3.28 or later, Ninja, a C11 compiler and the C++23 compiler `cpp/`
asks for (GCC 13, clang 19 with libstdc++ or 17 with libc++, MSVC 19.36,
Xcode 15).

```sh
cd c
cmake --workflow --preset dev        # configure, build, run the tests
```

| Preset | What |
|---|---|
| `dev` | Debug, the tests and the example |
| `release` | Optimised, the tests |
| `noexcept` | The C++ inside with `-fno-exceptions -fno-rtti`, as on a console |
| `asan` | AddressSanitizer and UndefinedBehaviorSanitizer |
| `ubsan` | UndefinedBehaviorSanitizer alone, every report fatal |
| `fuzz` | The libFuzzer target of `tests/fuzz/` under ASan and UBSan (clang: `CC=clang CXX=clang++`), no tests |

Built on its own, `c/` adds `../cpp` as a subdirectory, with its libcurl
and mbedTLS transports when it finds them (`LANTERN_CURL`,
`LANTERN_MBEDTLS`: `AUTO`, `ON` or `OFF`, as in `cpp/`), and with libzstd and
libbrotli for the server's JSON (`LANTERN_ZSTD`, `LANTERN_BROTLI`, the same
three values). Without them the server offers gzip, which the library writes
itself; an installed package keeps the absolute paths of the libraries it was
linked with. An app that adds
`cpp/` itself first keeps its `Lantern::lantern`; `-DLANTERN_C_CPP=PACKAGE`
takes an installed one (`find_package(Lantern)`).

| Option | What |
|---|---|
| `LANTERN_C_SHARED` | `Lantern::c`, the shared library (`ON`, but on a console) |
| `LANTERN_C_BUILD_TESTS` | The tests (on when `c/` is the project built for this machine) |
| `LANTERN_C_INSTALL` | Install rules and the CMake package `LanternC` |
| `LANTERN_WERROR` | Warnings are errors, as the CI builds |

The tests need the `spec/` submodule (`git submodule update --init`) and
Python 3, which writes the specification's vectors as a C header and runs
its reference server for the integration tests.

### Before pushing

The CI (`.github/workflows/c.yml`, through `ci.yml`) checks all of these; run what you can:

```sh
cd c
cmake --preset dev -DLANTERN_WERROR=ON && cmake --build --preset dev && ctest --preset dev
python3 tools/gen_c.py --check          # the documents' accessors match the C++ types
python3 tools/abi_dump.py --check       # the ABI is the one kept in abi/lantern.abi
# the compiled library against another build's (RelWithDebInfo, libabigail's abidiff):
python3 tools/abi_compare.py --old-library OLD/liblantern_c.so --old-include OLD/c/include \
  --new-library build/liblantern_c.so --new-include include
python3 -m unittest discover -s tools   # what that comparison lets pass and refuses
git ls-files '*.c' '*.h' '*.cpp' '*.hpp' ':!:src/generated/**' ':!:include/lantern/lantern_documents.h' \
  | xargs clang-format --dry-run --Werror      # clang-format 18, with .clang-format
run-clang-tidy -config-file .clang-tidy -p build/dev 'c/src/[^g].*\.cpp$'   # clang-tidy 22
```

## In an app

<!-- x-release-please-start-version -->

```cmake
add_subdirectory(library/lantern-sdk/c)            # or find_package(LanternC 0.5.0)
target_link_libraries(my_app PRIVATE Lantern::c)   # or Lantern::c_static
```

<!-- x-release-please-end -->

`liblantern_c.so.1` (`lantern_c.dll`, `liblantern_c.1.dylib`) exports the
functions of `lantern.h` and nothing else; the C++ library and its standard
library are inside, hidden. `Lantern::c_static` is a C++ library inside: a
C program links it with the C++ runtime (CMake does, `LINKER_LANGUAGE CXX`).

### Apple: an XCFramework

`c/tools/xcframework.sh`, from a Mac with Xcode, builds `Lantern.xcframework`
(the C API and the C++ library under it, one static library for iOS, the iOS
simulator and macOS, with the headers) and checks its slices. The CI runs it
(`xcframework` in `c.yml`, not required) and keeps the result for the run.

```sh
c/tools/xcframework.sh [build/xcframework]
```

`bindings/swift` is a Swift package over the library, with a module map
(`module CLantern`): an example of a binding, built and tested by the CI on
Linux and macOS against the library installed (see its `Package.swift`). An app on
iOS brings its own transport (URLSession) and keeps credentials in the
keychain through the callbacks below. Its `Client` reads the handshake and the
server's icon, a page of apps with whether each is for the console the app
runs on, the account and its messages, writes one, and signs out. Beside it:

- `Messages.swift`: what a message holds beyond its text (blocks, an image,
  buttons), what this app may show of it (`message.shown()`), an answer, and the
  views its user agreed to share. A message sent to chosen consoles says so
  (`targeted`), and `shown().stop` leads to stopping that.
- `Saves.swift`: a save key and its phrase, an archive sealed on the device,
  sent, listed and opened again, with what a backup says of itself and what
  to conclude from the list (saves between consoles).
- `Sections.swift`: the shelves, and which of them are lists of games
  (`ranking`), with their weeks.
- `Sources.swift`: a file from the mirrors its grant names, then from the
  server: whole, stopped and resumed, or by the chunks an installer needs. The
  app's `MirrorTransport` asks the mirrors, apart from its `Transport`.
- `Offline.swift`: what goes on while the server is away: the device's key, the
  permit the app keeps as JSON, and the consoles of the same network. With them
  `openNearby` reads a file from the server, and once it is away from the
  mirrors of the permit, then from those consoles. A transport that does not
  show a mirror's or a console's certificate to `accepts` gets no permit to
  send.
- `Sharing.swift`: the other side, [a phone that gives its
  files](#a-phone-that-gives-its-files) to the consoles nearby. Off when made;
  a `Sharing` answers what the app's HTTPS server receives, asks the server
  what it withdrew and for the card of each day, and says what to announce.
- `Transfers.swift`: what the server and its mirrors say of their own pace, to
  the app's `PaceWatch`, which can also cancel the wait for a server that asks
  to come back later, or for its turn in the line of a `ServerLine`; a `MeasuredDownload`, its cause and what telemetry tells
  of several.
- `Telemetry.swift`: what to ask, the agreement as the JSON the app keeps, a
  document with only what was agreed to, and the stop of a use, of a section or
  of all of it.

```swift
let plan = try client.planTelemetry(kept)              // kept: nil when never asked
if let ask = plan.ask {                                // show the screen, nothing ticked beforehand
    kept = try client.answerTelemetry(kept, sections: ticked.sections, uses: ticked.uses)
}
```

`LibraryServer.swift` is the server side of it: a `LibraryServer` over a few
apps held in memory, whose `handle(method:target:headers:body:)` is
`lantern_server_handle()` and sends back an `HTTPResponse`. The app's HTTP
server (`NWListener`, Hummingbird, Vapor) parses a request and hands it over;
`ServerTests.swift` has the client of the package read it through a transport
that calls `handle()` in the process. Like the C server, it must not call
`lantern_library_observer_changed()` from one of the server's own callbacks
(a library that changes by itself tells the observer after the request).

### Android: JNI

`bindings/kotlin` is an example: `Lantern.kt` (a client over the app's HTTP
stack, errors as exceptions), with `Messages.kt`, `Saves.kt`, `Sections.kt`,
`Sources.kt`, `Offline.kt`, `Sharing.kt`, `Transfers.kt` and `Telemetry.kt` for the same calls as the Swift
files of these names, and its JNI side (`lantern_jni.c`, `lantern_jni_account.c`,
`lantern_jni_sources.c`, `lantern_jni_offline.c`, `lantern_jni_sharing.c`, `lantern_jni_telemetry.c`, `lantern_jni_transfers.c`), one native method per call. Names and messages
cross it as UTF-8 bytes: a JNI string is modified UTF-8, which writes an emoji
another way. It is a Gradle
build too: the CI (`kotlin` in `c.yml`) compiles the files with warnings as
errors and runs `src/test` on the JVM against the real library (the
specification's examples answered by a Kotlin `Transport`), and builds the JNI
library with the NDK for `arm64-v8a` and `x86_64`. Nothing of it is published.

`LibraryServer.kt` is the server side: a `LibraryServer` over a few apps held
in memory, one native method per C call (`lantern_server_create()`,
`lantern_server_handle()`), and `HttpServerExample.kt`, the JDK's own HTTP
server handing each request to it (on Android, Ktor or NanoHTTPD call the same
`handle()`). `ServerTest.kt` starts it on the loopback and reads it with the
Kotlin `Client`, a plain download and a `Range`, and an unknown route.
`HttpsServerExample.kt` is the same for a phone that gives its files: the JDK's
HTTPS server asks a `Sharing` and sends the bytes it names. `SharingTest.kt`
has a console's client download from it.

```sh
cmake -S c/bindings/kotlin/src/main/c -B build/jni -G Ninja && cmake --build build/jni
cd c/bindings/kotlin && gradle test -PlanternJniDir=$PWD/../../../build/jni
```

```sh
cmake -S c/bindings/kotlin/src/main/c -B build/jni -G Ninja -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26 \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK/build/cmake/android.toolchain.cmake"
cmake --build build/jni                     # liblantern_jni.so, for jniLibs/arm64-v8a
```

## The rules every function keeps

### Errors

A function that can fail returns a `lantern_status`: `LANTERN_OK` (0), or a
negative `LANTERN_ERROR_*`, one per category of the C++ library's errors
(`PROTOCOL` when the server answered with an error, `TRANSPORT`,
`INVALID_RESPONSE`, `LIMIT`, `INTEGRITY`, `SIGNATURE`, `REFUSED`,
`UNSUPPORTED`, `USAGE`, `STORAGE`, `MEMORY`). Its last argument is a
`lantern_error*`, which may be NULL; when given, it is filled on failure and
cleared on success:

| Member | What |
|---|---|
| `status` | The category |
| `http_status` | The HTTP status, 0 for a local error |
| `code`, `effective_code` | § 12's code as the server wrote it (`LANTERN_CODE_UNKNOWN` for a later version's), and the one to act on (the server's, or what its status implies) |
| `code_text` | The code exactly as written |
| `title`, `detail` | For people: bounded, NUL-terminated, without control characters |
| `retry_after` | Seconds, on a 429 or a 503 |

`LANTERN_ABSENT` (1) is not an error: a document of a newer `schema` than
the library reads (§ 3.2). Its `*out` is NULL, and the app treats the
feature as unavailable. Nothing throws, nothing aborts but an allocator
that returns NULL (below); a NULL where an object is needed is
`LANTERN_ERROR_USAGE`.

### Strings

- **Given to the library**: UTF-8, NUL-terminated `const char*`, borrowed
  for the call; NULL is the empty string. Where a size goes with a text
  (`lantern_read_*`, `lantern_check_device_path`, a transport's headers), the
  size decides and no NUL is needed.
- **Given by the library**: a `lantern_str` (`data`, `size`), UTF-8, also
  NUL-terminated at `data[size]`, `data` never NULL. It is borrowed from the
  object it came from and lives as long as that object (a document, a plan,
  the request a transport was given). A text the library makes for the app
  is a `lantern_string*`, owned, freed with `lantern_string_free()`.

### Ownership

| What | Who frees it |
|---|---|
| An object given through `**out` (a document, a client, a pairing, a plan, a key, a string) | The caller, with its `lantern_*_free()`; each takes NULL |
| A `const T*` a function returns (a nested document, `lantern_client_server()`, `lantern_pairing_get_key()`) | Nobody: borrowed from its owner, valid while the owner lives and is not changed |
| A `lantern_str` | Nobody: borrowed |
| Objects the app passes in (transport, random, clock, trust, stores, sinks) | The app, after everything that holds them: a client holds its transport, random source, clock, trust and log |
| Structs the app passes by pointer (configurations, queries, requests) | The app; the library copies what it keeps |

A document holds a reference to the allocator it was made with, not to the
client: it may outlive the client it came from.

### Memory

Every allocation goes through a `lantern_allocator` (`allocate`,
`deallocate`, a `user` context), given in the client's configuration or to
each function that makes an object, or, when none is given, through the
C++ default resource (`operator new`). It matches the C++ library's
`std::pmr` design: the app's allocator becomes the `memory_resource` of
every document read, and each read stays within `lantern_limits.max_memory`
(SPEC.md § 13), counted before each allocation, so that a document too
large is `LANTERN_ERROR_MEMORY`, not an allocation that fails. An allocator
that returns NULL anyway ends the program (`abort()`), as a C++ allocation
without exceptions does. The allocator is copied; whatever it allocates
from must outlive every object made with it.

### Threads

A `lantern_client` is **not** thread-safe: one thread at a time uses it
(calls may move from one thread to another when the app serializes them).
Two clients are independent and may run at once on two threads, sharing
nothing but an allocator (which must then be thread-safe) and documents.
A document is immutable once given: any number of threads may read it at
once; it is freed once, by one of them, after the others are done. A
callback is called on the thread that called the library, during that call
and never later; a transport's `send()` blocks until the answer is there,
so an app calls the client off its main thread. A `lantern_trust` is used
by the client and its transport, on the client's thread.

## The ABI policy

- **Versions.** `LANTERN_C_API_VERSION` (the header) and
  `lantern_version()` (the library) go up by one with each release that adds
  to the API; an app compiled against version N checks
  `lantern_version() >= N` before it calls what N added.
  `LANTERN_C_ABI_VERSION` is the shared library's SONAME
  (`liblantern_c.so.1`) and its symbols' version node (`LANTERN_C_1`): it
  goes up only when something is removed or changes meaning, which the
  library avoids.
- **Append only.** Functions, constants and enum values are added, never
  removed nor changed. Every enum is a fixed-size `int32_t` typedef with
  explicit values.
- **`struct_size` first.** Every struct passed by pointer begins with
  `size_t struct_size`, set by the caller to the size it was compiled with
  (`LANTERN_INIT(type)` does, the rest zero). A later version only appends
  members, and reads or writes no further than `struct_size`: an old app's
  shorter struct keeps its defaults (zero is always the default), and an
  output struct of an old app gets only what it has room for.
- **Frozen arrays.** Structs passed in arrays (`lantern_header`,
  `lantern_installed_app`, `lantern_version_fact`, `lantern_save_file`…) and `lantern_pin`,
  `lantern_datagram`, `lantern_str` never change; a new member makes a new
  struct and new functions.
- **Opaque everything else.** Clients, documents, plans and callbacks
  objects are opaque pointers, made and freed by the library, read through
  functions.
- **Checked.** `tools/abi_dump.py` writes the ABI as text, every
  function's prototype, constant, typedef and struct member, into
  `abi/lantern.abi`. The CI fails when the headers differ from it, says
  whether the change breaks the ABI or only adds to it, and that the right
  version went up; the shared library must export exactly the functions it
  lists. A change to the ABI is a change to that file, reviewed with it. The
compiled library is checked too: `tools/abi_compare.py` runs libabigail's
`abidiff` between the base's build and this one (the `abi` job), and fails on
a removal or a changed type while `LANTERN_C_ABI_VERSION` stays.

## Documents: accessors, and the `schema` rule

The protocol's documents are opaque, read through generated accessor
functions, not exposed as C structs:

```c
const lantern_app* app = lantern_apps_page_get_items_at(page, 0);
lantern_str name       = lantern_app_get_name(app);
uint64_t size          = 0;
bool has_size          = lantern_app_get_size(app, &size);
const lantern_title_players* players = lantern_title_get_players(title);  /* NULL when absent */
```

Why accessors: SPEC.md § 3.2 lets a document gain members without a new
`schema`, and the C++ structs gain them with it. A C struct of a document
would change size with each, and every array of them its stride: each
addition would break the ABI. An accessor is one more function, appended;
an old app never sees the new member and keeps working, as § 3.2 asks of a
reader. They are also what keeps a member a later schema makes optional
from changing a signature: every number, boolean and SHA-256 is read as
`bool get(const T*, X* out)`, false when absent; a string is empty when
absent; an object is NULL. An array has `_count()` and `_at(index)`.
`tools/gen_c.py` generates them from `cpp/tools/gen_types.py`'s own model of
`spec/schemas`, so that each reads the very member the C++ binder fills;
the CI fails when they are stale.

The rule itself is the C++ library's: a document of a newer `schema` is
`LANTERN_ABSENT`, never an error and never bound; one without `schema` is
`LANTERN_ERROR_INVALID_RESPONSE`; unknown members are skipped. Each
document also has a reader from text, `lantern_read_<document>(text, size,
limits, allocator, &out, &error)`, for one an app kept.

What the app keeps to resume after a restart, a download's state and an
upload's progress, is saved by the library as a JSON document with
`schema` 1 (`lantern_download_state_save()`, `lantern_upload_progress_save()`)
and read back with the same rule: a newer one is `LANTERN_ABSENT` (the
download starts over) and is never written over (`save()` then refuses
with `LANTERN_ABSENT`); a member a later version added is kept when the
state is saved again.

## Callbacks

Each callback interface is an opaque object made from a struct of function
pointers and a `user` context the library passes back, with an optional
`release(user)` called when the object is freed. A callback returns
`LANTERN_OK` or an error status, and may say why with `lantern_error_set()`
where it is given a `lantern_error`.

| Object | For |
|---|---|
| `lantern_transport` | HTTP: URLSession, OkHttp, a console's sockets; `send()` gets the request and pushes the answer with `lantern_response_status()`, `_header()`, `_body()` |
| `lantern_random` | Cryptographic bytes: a device key and a nonce per signed request; `lantern_random_create_system()` takes the system's |
| `lantern_clock` | The time a signature says, corrected by the server's `Date` |
| `lantern_request_signer` | The app's own signer of requests (§ 5.4), for a key the library cannot read: `sign()` sees each request and adds its headers with `lantern_header_sink_add()`; given as `signer` in the client's configuration (rarely needed: the client signs with the device key by itself) |
| `lantern_credential_store` | The token, the device key's seed, the pinned server key and the origin, by server uid, and the key kept after them (`kept_key`, `keep_key`): the keychain, the keystore |
| `lantern_pin_store` | Homebrew authors' keys (§ 8.4) |
| `lantern_peer_trust` | The peers' pins, by peer uid, and the user's choice for a peer that is not known (§ 19.6); without one, every peer is refused |
| `lantern_system_decider` | Told that the device's system is older than an app's `min_system` (§ 6.1), before its download |
| `lantern_pace_watch` | What slows the files a client reads, and the waits a server asks for ([below](#what-slows-a-download)) |
| `lantern_server_maintenance` | What the clients of one server and one token share of its maintenance (§ 4.4, [below](#a-maintenance-of-the-server)); without one, each client has its own |
| `lantern_server_line` | Where the clients of one server and one token stand in the line for its files (§ 25, [below](#waiting-ones-turn)); without one, the server is not told that they can wait |
| `lantern_deprecation_log` | Each `Deprecation` a server sends (§ 3.4) |
| `lantern_download_sink`, `lantern_upload_source` | Where a download goes, where an upload reads |
| `lantern_data_probe` | What a port finds of its data on the device (§ 8.6) |
| `lantern_udp_socket` | Discovery's datagrams (§ 4.1), servers' and peers', and DNS-SD's one-shot question (`lantern_browse_dnssd()`; `lantern_browse_dnssd_dual()` on an IPv4 and an IPv6 socket, `is_ipv6` in the callbacks) |
| `lantern_event_callbacks` | Each event of a stream (§ 18), for the call of `lantern_client_events()` only |
| `lantern_held_files_callbacks` | What a console that shares holds whole, for its `lantern_peer_gate` (§ 19.4) |
| `lantern_offline_home_callbacks` | What a console that shares asks of its app: the server's list of what it withdrew, and to keep it ([below](#while-the-server-is-away)) |
| `lantern_library` | What a server serves (§ 17): its platforms, apps and files; `apps()` and `platforms()` put what they answer in the sink they are given (`lantern_app_sink_add()`), `file()` a file and its reader (`lantern_file_sink_set()`) |
| `lantern_account_store` | Where a server keeps its accounts, devices, pairings and invitations (§ 5): the library's own, in memory (`lantern_account_store_create_memory()`) or kept over a `lantern_blob_store`, or your database through `lantern_account_callbacks`; each callback answers in a sink (`lantern_account_sink_add()`, `lantern_device_sink_add()`…) |
| `lantern_activity_store`, `lantern_message_store` | Where a server keeps what the accounts' devices did (§ 5.8) and the messages (§ 5.9): the library's own, in memory or kept over a `lantern_blob_store`, or your database |
| `lantern_app_backup_store` | Where a server keeps the apps' own encrypted backups (§ 9.5): the library's own, in memory or kept over a `lantern_blob_store`, or your disk |
| `lantern_group_key`, `lantern_group_store` | A homebrew's group key (§ 28), and where a server keeps its accounts' sealed documents ([below](#one-accounts-devices-together)) |
| `lantern_offline_store`, `lantern_offline_app` | Where a server keeps what it signed for when it is away (§ 27): in memory, or over a `lantern_blob_store`; and what it asks of its app for it, the mirrors that take permits and the files that are away for a moment ([below](#while-the-server-is-away)) |
| `lantern_blob_store` | Named blobs, read, replaced whole, added to and removed, where the library's own stores, the event log and the server's secret are kept across a restart ([below](#what-survives-a-restart)) |
| `lantern_static_files` | A static library's files (§ 21): the app's own (a USB key, an SD card), pushed into the sink it is lent with `lantern_download_sink_write()`; or `lantern_static_files_create_http()` |
| `lantern_static_sink` | Where a static library is written (§ 21): a folder, a card, memory; `begin()`, `append()`, `end()` for each file, so that a reader never sees half of one |

The library's own transports, `lantern_transport_create_curl()` (libcurl
and its TLS) and `lantern_transport_create_mbedtls()` (mbedTLS, for the
consoles), are there when the build has them (`lantern_has_transport()`);
their functions always are, and give `LANTERN_ERROR_UNSUPPORTED` otherwise.
A transport of the app's that does TLS itself checks the server's key with
`lantern_trust_accept_certificate(trust, leaf_der, size, ca_verified)` once
per connection, and shows `lantern_pairing_get_fingerprint()` (or
`lantern_short_form()` of a pinned SPKI) next to a pairing code.

## One account's devices together

Since C API version 68 (SPEC.md § 28), the devices of one account may tell each other small documents through the
server, which reads none of them: each is sealed with a group key made from the save key and a homebrew's id.

```c
lantern_group_key_from_save_key(save_key, "org.example.frostline", NULL, &key, &error);
lantern_group_presence("mira", 60, NULL, &text, &error);
lantern_group_seal(key, random, device_id, "presence", seq, bytes, size, NULL, &sealed, &error);
lantern_client_group_exchange(client, "org.example.frostline", &document, 1, since, &answer, &error);
/* each document of the other devices; an error: drop it */
lantern_group_open_text(key, device_id, name, seq, sealed_text, NULL, &plain, &error);
```

A process that only exchanges, such as a background one, is given the group key and its key id alone
(`lantern_group_key_create()`): never the save key nor its phrase.

- The key: `lantern_group_key_create()`, `_from_save_key()`, `_bytes()`, `_id_text()`, `_homebrew()`.
- Sealing: `lantern_group_seal()` (`_seal_with()` for the vectors), `lantern_group_open()`, `_open_text()`,
  `lantern_group_sealed_key_id()`.
- The plaintext: `lantern_group_presence()`, `lantern_group_document()`, `lantern_read_group_plaintext()`.
- The rules every app shares: `lantern_next_group_seq()`, `lantern_group_takes()`, `lantern_group_member_away()`,
  `lantern_group_to_resend()`, `lantern_read_group_answer()` and `lantern_group_answer_of()`,
  `lantern_judge_group_member()`, `lantern_group_day_count()`. The library keeps nothing: the highest `seq` taken,
  the device a member was first seen under and a period's count are the app's to keep.
- The calls: `lantern_client_group_exchange()`, `lantern_client_group_leave()`, `lantern_client_group_erase()`,
  `lantern_client_groups_open()`.
- A server: a `lantern_group_store` (in memory, over a `lantern_blob_store`, or the app's `lantern_group_callbacks`)
  in the options' `groups`, offered to a device with the scope `groups` where encrypted saves are;
  `lantern_server_set_groups_on()` (off erases everything), `lantern_server_set_groups_new()` and
  `lantern_server_set_groups_level()` (optional or proposed, never required).

## Plain HTTP on a local network

SPEC.md § 2.6, since API 64. Ask with `lantern_plain_http_decision_of()`, warn,
and set `lantern_client_config.plain_http` only for the host and port that the
person chose. The library's own transports check the address of every
connection; a transport of the app's says `checks_addresses` and gives
`lantern_address_check_accept()` the numeric address before it sends a byte.
The C++ library's [README](../cpp/README.md#plain-http-on-a-local-network) says
what the client then does and does not do.

## A server

`lantern_server` is the C++ server core (`cpp/include/lantern/server.hpp`:
routes, filters, cursors, ranges, validators, errors, CORS, gzip, and zstd and
br when libzstd and libbrotli are linked) behind your
library, with no HTTP framework and no socket of its own: an HTTP server of
yours (a console's, an embedded one, libmicrohttpd, a few lines of sockets)
hands `lantern_server_handle()` each request as it parsed it, and sends what
the answer holds. It serves every family of the specification (the optional
ones, each offered by a callback set or an option, are described below), starting
with **Lantern Core**: the
handshake (`/.well-known/lantern` and `<base>/v1`, which lists only what the
server serves), the platforms, the apps with their filters, sorts, pages and
cursors, what a device is missing, and the files with `Range` and
`Repr-Digest`; anonymously, or, with an account store (below), with the tokens,
the pairing, the invitations and the signed requests of § 5 (`pairing` and
`signatures`). The administration API (§ 5.7) is there too, as the C++ core
offers it with a store that administers. Since version 15 the server also keeps
the requests for games (§ 11, the family `requests`) in a request store, and the
administrators list and decide them (the family `admin` is then whole). Since version 11 the library
may also give `titles` (with `media` for their images) and `sections`: a callback
set is a family offered, none is a family left out (404). Since version 12 it may
give the change journal too, which is the family `changes` and the titles' changes
(`titles/changes`): `journal_position`, `app_changes` and `title_changes` are
offered together (without them `changes` is a 404 and `titles/changes` answers 410
to any token). The library answers by position: `journal_position` says the epoch
(it changes when the journal starts over), the position now and the oldest one it
still answers from (`lantern_journal_position_set`), `app_changes` and
`title_changes` what changed after a position (`lantern_app_changes_sink_added` and
`_removed`, `lantern_title_changes_sink_added`, `_removed` and `_more` for a part of
them); the server seals the positions into the `since` tokens it gives. Since
version 13 it may give homebrew (§ 8, the family `homebrew`) with a `homebrew`
callback: every entry, put with `lantern_homebrew_sink_add` as a `lantern_homebrew_entry`
(its packages as `lantern_package_entry`: the file's name under `<base>/v1/files/`, its
size and SHA-256, the manifest of an archive or the `path` of a single file, the
architectures, the signature; its requirements, its port's data, its ratings). The
package files are served by the library's `file` callback like an app's; the server
names them under its own base, works out `manifest_sha256` when it is not given (a
single file's manifest is itself), reads a kind left out as `app`, and narrows the
entries by platform, kind, genre and name itself. Since version 14 it may give the
cheat sets (§ 10, the family `cheats`) with `cheats` and `cheat_file`, offered together:
`cheats` puts every set with `lantern_cheat_sink_add` as a `lantern_cheat_entry` (its
platform, title, build and source, the size and SHA-256 of its text), `cheat_file` gives
the text of the set of an id as `file` does a package. The server narrows the sets by
platform, title and build, and by the caller's rating cap. A library that also sets
`write_cheat` and `delete_cheat` takes the writes of a client with the scope
`cheats.write` (POST, PUT and DELETE; without them: 405): the server has checked the set
(§ 10, Annex A) and that no other has the same platform, title, build and source, and
`write_cheat` keeps it, new or as the text and note of the set it is told to replace, and
puts the set it kept (its id, size, SHA-256 and time) in its sink; `delete_cheat` says
whether there was a set. The server calls the four one at a time, but a text it has begun
to send is read after the call that gave it: keep it, or a copy, until the library is freed.
Since version 15, `lantern_server_options.requests` is a request store, which also needs
`accounts`: the library's own, in memory (`lantern_request_store_create_memory()`) or over blobs, or the
app's callbacks over its database (`lantern_request_store_create()`: `requests`, `request`,
`add`, `set_status`, `remove` and `forget`, each putting what it finds with
`lantern_request_sink_add()` as a `lantern_request_info`). The server does the protocol's
work (the platform and title id, one open request per title, withdrawing, the states of § 11's
table, the limit of open requests, erasing an account's requests with the account); the store
keeps documents, per account, atomically. The open requests whose title arrives in the library
are marked done by the server itself, unless `no_settle_requests`
(`lantern_server_settle_requests()` does it on demand).
Since version 16, `lantern_server_options.saves` is a save store, which also needs `accounts`
and gives the accounts with the scope `saves` their backups (§ 9: the listing, a backup's archive
with its ranges, its removal, a save sent in one request and the resumable upload) and the
encrypted ones (§ 9.4, the family `encrypted_saves`, kept as sent and never decrypted;
`no_encrypted_saves` refuses them with a 400). The store is the library's own in memory
(`lantern_save_store_create_memory()`) or the app's callbacks over its disk or database
(`lantern_save_store_create()`: `saves`, `archive`, `drop`, `open_upload`, `upload`, `uploads`,
`append`, `truncate`, `upload_state`, `keep_upload`, `abandon` and `forget`; the backups and the
uploads go into their sinks as `lantern_stored_save` and `lantern_stored_upload`, an archive is
put with `lantern_file_sink_set()` so that it is read by pieces). The server does the protocol's
work (the platform and the fields, the Content-Digest of a request and the SHA-256 of the whole
archive, the limits `save_body`, `save_size`, `save_chunk`, `saves_kept` and `upload_hours`,
the backups kept per title, erasing an account's backups with the account); the store keeps
bytes and documents, per account, and a body reaches it piece by piece (`append`), so that a
large save is never held in memory by the server.
Since version 17, `lantern_server_options.deltas` offers the chunk indexes of § 22 (the route
`<base>/v1/chunks/sha256/<hex>` and `features.deltas`): an app (`lantern_app_entry`) says `has_chunks` with the `chunks_size` and `chunks_sha256` of its index, the
server names the index's address after the file's SHA-256, and the library's `chunk_index` callback gives
its bytes (put with `lantern_file_sink_set()`, read by pieces). `lantern_chunk_index_cut()` makes one from a file
read by pieces (lantern-cdc-1, the chunker chosen or given): cut it once per file and keep it, as the demo does at
start. `grant_seed` (32 bytes of an Ed25519 key) offers `peers`: the grant key in the handshake and the grants
for the files of the library (`grant_lifetime`, 1 to 900 seconds); `mirrors` (8 at most) of an app
are the other addresses of its bytes (§ 19.2). Since version 20 a homebrew package has them too: `lantern_homebrew_entry.package_extra` and `packages_extra` (one `lantern_package_extra` per package, in order) carry its `mirrors` and its index, because `lantern_package_entry` is passed in an array and stays frozen. The demo serves all of them, and a second server of the same files as the
mirror of its android app and of one homebrew.
Since version 18, `lantern_server_options.events` offers the events of § 18: the stream at `<base>/v1/events`
and the long poll of `changes?since=&wait=`, with `features.events` and the limits `heartbeat`, `event_streams`,
`wait_limit`, `events_kept` and `stream_lifetime` in the handshake. The events of the server's own families
(`request`, `pairing`, `save`, `shutdown`) are recorded by the server; the event `library` is the library's to
tell. A library that changes by itself gives its `observe` callback: the server hands it a
`lantern_library_observer` (and `NULL` when it is freed), and the app calls
`lantern_library_observer_changed()` with what changed (`lantern_library_change`: the family, the platform and the
title, or a homebrew's own ratings), from any thread but never from one of the server's own callbacks; an
app that has no observer to keep calls `lantern_server_library_changed()`. The server does not own a socket, so
the app's HTTP server does two things for events, as the C++ POSIX adapter does: a response that
`lantern_server_response_is_stream()` is stepped (`lantern_server_response_step()`, every few tens of
milliseconds, writing what it says until it gives false or the client leaves), and one that
`lantern_server_response_hold()` is a long poll to hold until `lantern_server_event_mark()` changes or its time is
up, then handed to `lantern_server_handle()` again with `resumed` and `waited_ms` set; its token is looked at
again, and is a 401 or a 403 once revoked, or its account deleted or frozen.
`lantern_server_shutdown()` ends the streams (`shutdown`) and frees the held requests before the server stops. The
events are kept in memory, where an id of a previous run is a 410, or since version 36 in `event_log` too, and those of an account that is deleted are erased
with it. The demo does all of this (a cheat set written
or deleted is a `library` event).
Since version 19, `lantern_server_options.sync` offers the sync data of § 20 for the scopes `sync.read` and `sync.write`:
the overview with the device's id, the collections `wishes` and `installed` read whole or after a revision, written with
the merge rule of § 20.4 (`If-Match`, the generation, the limit of items), erased by collection or whole, with `features.sync`
and `limits.sync_items` in the handshake and the event `sync` for the account's devices. It needs `accounts`. Where it is
kept is the app's `lantern_sync_store`: the library's own, in memory (`lantern_sync_store_create_memory()`: it draws its
generations from the server's `lantern_random`, which outlives it) or over blobs, or `lantern_sync_callbacks` (an overview, a
collection read, items written with the collection's new revision, an erasure that gives the new generation, an account
forgotten) over the app's disk or database, each answering through a `lantern_sync_sink`. The server does the
protocol's work; the store keeps each account's items, deletions included. Deleting an account erases its sync data.
The demo serves it in memory with `--accounts`, and in files with `--state DIR`.
Since version 27, `lantern_server_options.activity` and `.messages` offer what an account's devices did and its messages
with the administrators, `.about` and `.motds` what the server says of itself, and an app or a homebrew's package says the
consoles it is made for: [below](#on-the-server).

```c
lantern_library_callbacks callbacks = LANTERN_INIT(lantern_library_callbacks);
callbacks.platforms = my_platforms;   /* lantern_platform_sink_add(sink, "switch") */
callbacks.apps      = my_apps;        /* lantern_app_sink_add(sink, &entry), once per app */
callbacks.file      = my_file;        /* lantern_file_sink_set(sink, &info, &reader) */
lantern_library* library = NULL;
lantern_library_create(&callbacks, NULL, &library, &error);

lantern_server_options options = LANTERN_INIT(lantern_server_options);
options.uid  = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";  /* a UUID, which never changes */
options.name = "My shelf";
lantern_server* server = NULL;
lantern_server_create(&options, library, random, clock, NULL, &server, &error);

/* In the HTTP server, for each request */
lantern_server_request request = LANTERN_INIT(lantern_server_request);
/* …method, target ("/api/lantern/v1/apps?platform=switch", as sent), headers, body… */
lantern_server_response* response = NULL;
lantern_server_handle(server, &request, &response, &error);
/* lantern_server_response_status(), _header_count() and _header(), then _body()
 * or, for a package, lantern_server_response_file() and _read_file() piece by piece */
lantern_server_response_free(response);
```

- **The library** is yours: every callback is called per request, from
  whichever thread calls `lantern_server_handle()`, and answers with what is
  there now. The server filters, sorts and pages itself, so `apps()` may give
  every app. An app is a `lantern_app_entry` (§ 6.1: its `id`, platform, ids,
  type, version, name, size, format, `requires`, `includes`, SHA-256, `added`,
  and the `file_name` its package is read from; its `file` becomes
  `<base>/v1/files/<file_name>`). A file is its size, its SHA-256 and a reader
  (`read(user, offset, out, size, &read)`), so that a large file is never held
  whole; `release` is called when the answer that holds the file is freed.
  `file()` that puts nothing is a 404. A failing callback is a 500
  `internal` (§ 12), and a reader that fails in `lantern_server_response_read_file()`
  gives its status.
- **The HTTP server** is yours too. It gives the request target as sent (the
  server decodes it, and answers 400 for one it cannot read), the headers
  and, for a route that takes one, the body; it sends the status, the headers
  (`Content-Length` among them, always) and then the body or the file's
  bytes (not for HEAD), and adds `Date` and its own connection headers.
  `examples/demo_server.c` is one, in plain POSIX sockets.
- **Threads.** `lantern_server_handle()` may be called from several threads
  when the library's callbacks can be; nothing of the server changes while
  it serves. `random` and `clock` are borrowed, like the library, and outlive
  the server; a library serves one server (the base it gives its files).

### Accounts, tokens and pairing

An account store (`lantern_account_store`, passed as `options.accounts`) is
where the server keeps its accounts, the devices paired to them, the pairings
waiting for their user and the invitations. Without one the server is anonymous.
Three kinds:

- **The library's own, in memory**, behind a mutex:
  `lantern_account_store_create_memory()`; you set the accounts up with
  `lantern_account_store_add_account()` and, for a token that did not come by
  pairing, `lantern_account_store_add_token()` (a key binds it to a device,
  § 5.4); the server adds the devices and the pairings. All is lost with the
  store, which is for a demo, a test, or a server whose accounts are few and
  set up at start.
- **The same, kept over blobs**, since version 36: `lantern_account_store_create_durable()`
  ([What survives a restart](#what-survives-a-restart)). Set the accounts up when
  `lantern_account_store_state()` is `LANTERN_DURABLE_NOTHING`: a store that is `LOADED` has them.
- **Your own database**, through `lantern_account_callbacks`: the accounts, the
  devices (by the SHA-256 of their token: the server never keeps a token), the
  pairings and, when you also give the administration callbacks (all of them or
  none), the invitations. Every callback puts what it finds in the sink it is
  given (`lantern_account_sink_add()`, `lantern_device_sink_add()`,
  `lantern_pairing_sink_add()`, `lantern_invitation_sink_add()`,
  `lantern_pairing_poll_sink_set()`): nothing found, nothing added; a callback
  that fails makes the request a 500. They are called from whichever thread calls
  `lantern_server_handle()`: the store must be safe for that, and
  `redeem_invitation()` and `poll_pairing()` atomic (L-5.5-2, L-5.2-15).

```c
lantern_account_store* accounts = NULL;
lantern_account_store_create_memory(NULL, &accounts, &error);
lantern_account_info mira = LANTERN_INIT(lantern_account_info);
mira.name = "mira"; mira.scopes = scopes; mira.scope_count = scope_count;
lantern_account_store_add_account(accounts, &mira, &error);

options.accounts     = accounts;   /* borrowed: it outlives the server */
options.require_auth = false;      /* true: a private server, a token on the library */
options.bound_only   = false;      /* true: only tokens bound to a device key */
```

The server answers `POST <base>/v1/pairing` and the polls itself, and checks the
signed requests (RFC 9421). The approval is the app's: its page, once the user is
signed in there, reads the code the user typed with
`lantern_server_waiting_pairing()` (the device, the scopes it asks for and, with
`lantern_waiting_pairing_get_bound()`, whether it has a key), shows the server's
short fingerprint beside it (`options.spki` says the key), and calls
`lantern_server_approve_pairing()` for an account (and the scopes it agrees to)
or `lantern_server_refuse_pairing()`. The token waits for the device's next poll.
The two functions answer `LANTERN_ABSENT` when nothing waits under that code.

`examples/demo_server.c` serves ten fictional apps, and with `--accounts` the
accounts of the C++ demo (mira, noor and a console's token), kept in files with `--state DIR`;  ctest's `c_conformance`
starts it and runs the specification's conformance suite against it
(`tests/conformance/run_conformance.py`): the checks of Lantern Core must
pass, anonymously, with accounts, with a token on a private server, after a restart, and in a maintenance. Every check
of what it serves passes, the journal's included.

## Draft 0.5

Each family maps onto the C++ client's, with the rules above:

- **Events (§ 18).** `lantern_client_events()` reads the stream through
  `lantern_event_callbacks` until the server ends it, a callback returns
  false, or the transport is cut: the transport's read timeout is what
  notices a silent stream, `lantern_client_event_silence_limit()` (twice the
  heartbeat). A `lantern_event_stream_state` keeps the last id, the server's
  `retry` and the failures in a row (`_reconnect_delay_ms()`); a 410 forgets
  the position. `lantern_client_wait_changes()` is the long poll. Each
  event's document is read with `lantern_read_<kind>_event()` and the schema
  rule (`LANTERN_ABSENT`: ignore it).
- **Grants, mirrors and peers (§ 19).** `lantern_client_grant()`, then
  `lantern_client_peer_holds_with_trust()` and
  `_download_from_peer_with_trust()` with the grant alone, once the peer's
  connection is trusted ([below](#peers-and-the-devices-system)); `_download_from_mirror()` and `_download_with_mirrors()`, nothing
  of the server's sent, every byte checked by the server's document. A
  peer's own check is `lantern_verify_grant()`; a console that shares runs
  a `lantern_peer_gate` (synchronous, no networking of its own: the app's
  HTTP server asks it, then streams the file it names, and gives the slot
  back). Discovery finds peers with `lantern_discovery_options.peers` and
  `on_peer`, which gives each one's `uid` and `spki`.
- **Sync (§ 20).** Nothing before `lantern_client_set_sync_consent()`, which
  the app keeps per profile and server with `lantern_client_sync_generation()`;
  `installed` only with its own consent; a generation that changed turns
  sync off (`LANTERN_ERROR_REFUSED`). Items are written as
  `lantern_sync_item_input`, their values made with `lantern_write_wish()`
  and `lantern_write_installed()`, read back with `lantern_read_wish()` and
  `lantern_read_installed()`; `lantern_sync_merge_items()` is § 20.4's rule
  for an app that keeps a copy.
- **Encrypted saves (§ 9.4).** A `lantern_save_key` (generated, or from its
  recovery phrase or QR text; a secret, never sent), a header per backup
  (`lantern_make_save_header()`, kept to resume), then
  `lantern_encrypting_source_create()` as the upload source of
  `lantern_client_upload_resumable()` (`_describe()` fills the request's
  size, SHA-256 and `encryption`; the archive your read callback gives is read
  more than once and must be the same, byte for byte, each time, L-9.4-10: a
  chunk that seals to another tag fails with the category `integrity`, L-9.4-11), and `lantern_decrypting_sink_create()` as
  the download sink of `lantern_client_download_save()`: nothing is the
  archive until `lantern_decrypting_sink_finish()` succeeds.
- **Static libraries (§ 21).** `lantern_static_library_open()` over
  `lantern_static_files`, then its pages, titles, homebrew, cheats and
  files; `missing` and homebrew updates computed on the device
  (`lantern_app_list`, `lantern_homebrew_list`).

- **Differential updates (§ 22).** `lantern_client_chunk_index()` (by an
  app's or package's `chunks`) and `lantern_client_chunk_index_of()` (by the
  file's SHA-256) give a `lantern_chunk_index`, checked as L-22.3-1 asks
  (`LANTERN_ABSENT` for a schema or a chunker this version does not know);
  `lantern_client_download_with_seeds()` takes `lantern_seed`s (bytes of an
  older version, borrowed) and reads the other chunks as ranges from the
  `lantern_delta_options`' peers (with `peer_trust`; none is asked without
  it) and mirrors, then the server, each chunk
  and the file checked; any failure empties the sink and reads the file
  whole (`lantern_delta_report.whole_file`). To resume an interrupted run,
  keep the bytes already written (a verified prefix) and pass them as one
  more seed: the chunks found there are not read again and are still
  checked (Annex B.4). `lantern_read_chunk_index()`
  reads one the app kept; `lantern_static_library_chunk_index()` and
  `lantern_static_library_download_with_seeds()` do it over files.
- **Writing a static library (§ 21).** `lantern_export_static_library()` reads
  a `lantern_library` (the one of a server's callbacks, no server needed) and
  writes `lantern.json` and `v1/` into a `lantern_static_sink`: the same files
  as the C++ library's `export_static_library()`, in the same order, with
  every package copied by its SHA-256 and checked again once copied, and
  `lantern.json` last. An export replaces an earlier one's files and nothing
  else of the folder, and never writes over a `lantern.json` of a newer
  schema. The app gives the time (`generated`: the core has no clock); the
  summary says how many documents, files and chunk indexes were written, and
  for which platforms. `examples/demo_server.c --export OUT` is a complete
  folder sink in plain POSIX.
- **Where an address leads (§ 21.3).** `lantern_find_library()`: the
  origin's server, else the address's static library
  (`lantern_found_library`).
- **Canonical JSON (§ 2.3).** `lantern_canonical_json()` is RFC 8785's since
  draft 0.7 (before, keys were sorted by their UTF-8 bytes and numbers kept
  as written); `lantern_canonical_number()` writes one number.
- **The upload's HEAD.** `lantern_client_upload_head()` gives its offset,
  length and `Lantern-Chunk-Size`; the resumable upload uses the last when
  the app kept the upload's address alone.

- **Variants and packages a device cannot use (§ 6.1, § 6.2, § 6.3).** An
  app carries `format`, `requires` (`lantern_app_get_requires_*`) and
  `includes` (`lantern_app_get_includes_*`). `lantern_apps_query.format`
  keeps one format; `lantern_missing_request.formats` and `.satisfies` say
  what the device reads and provides (NULL: not sent; not NULL with a count
  of 0: an empty array, which leaves out every app).
  `lantern_app_install_decision()` says whether to install an app (and why
  not: its format or a token it lacks, an update an installed app already
  `lantern_app_included()`), `lantern_prefer_variant()` picks among variants
  of one version (Annex B.15). `lantern_static_library_missing()` applies the
  same filters and the versions an installed app includes.
- **Placed packages (Annex A.1, since version 21).** A `nup` is a package a
  launcher runs from the SD card: a client places it and never installs it,
  and its app says `requires` `sd-launcher`. `lantern_nup_files_create()`
  says where to write one and in which parts (`/Games/<name>
  [<app_id>][v<version_code>].nup`, and on FAT32 parts of
  `LANTERN_NUP_PART` bytes at most, `.nup.001`, `.nup.002`; L-A.1-2,
  L-A.1-4), read with `lantern_nup_files_get_count()`, `_get_path_at()` and
  `_get_size_at()`. The file is written as `<path>.part` and renamed once its
  SHA-256 is checked (L-A.1-3).
- **Since API 67.** `lantern_nup_folder_files_create()` gives a `nup`'s parts
  as a folder (`….nup/00`, `01`), for a launcher that reads no `.001`. A
  client that cannot install may place an `nsp`, `nsz`, `xci` or `xcz` of the
  first Switch with no `requires` for a launcher:
  `lantern_app_launcher_placeable()` says whether, and
  `lantern_launcher_files_create()` where and in which parts, under the folder
  the user agreed to (L-A.1-7 to L-A.1-11). Both file lists are read with the
  `lantern_nup_files_*` functions.

Version 56 of the API only added to version 55, for a fuller sheet of a game (SPEC.md § 7.1): the members `scores`,
`popularity_score`, `popularity_trend`, `similar`, `also_on` and `credits` of `lantern_title_entry`, with
`lantern_title_score_entry`, `lantern_title_store_entry` and `lantern_title_credit_entry`, and the getters of the same
fields of a `lantern_title`. The server names in `similar` only the titles it serves to the caller. A program built for
version 55 gives none of these.

Version 57 of the API only added to version 56 the getters of what the specification's documents gained (SPEC.md
§ 5.2, § 5.10): `lantern_handshake_get_asks()` and `lantern_problem_get_asks()`, with `lantern_handshake_asks`,
`lantern_problem_asks` and `lantern_handshake_asks_telemetry` (the sections and uses a server proposes or requires),
`lantern_problem_get_pairing()` (how a pairing ended) and `lantern_admin_pairing_get_agreed_count()` and `_at()`. The
client's and the server's own calls for them come later.

Version 58 of the API only added to version 57 the members of `asks` that came with a later version of the
specification, kept as they were written: `lantern_handshake_asks_get_extra_count()` and `_get_extra_at()`, and the same
of a `lantern_problem_asks`. A client that reads there a `required` that is not empty cannot agree to it for its user,
and does not pair (L-5.10-71).

Version 61 of the API added to version 60 why an access is suspended (SPEC.md § 5.11) on a server:
`lantern_suspension_input`, `lantern_account_info.suspension`, the optional `suspend_account` member of
`lantern_account_callbacks`, `lantern_account_store_suspend()` and `lantern_account_store_unsuspend()`. The handshake
says it to the one suspended (`lantern_handshake_account_get_suspension()`), the reason is also the detail of their
`account_frozen` errors, and it ends by itself at `until`. Their messages stay open (`closes_messages` closes them),
with no button but `answer` and `link`; nothing else does. Write in `reason` only what that person may read. A client
of a suspended account calls the messages as usual: `lantern_client_messages()`, `lantern_client_send_message()`.
An app's own account store erases the suspension when `change_account` is given a state.

Version 63 of the API added to version 62 saves between consoles (SPEC.md § 9.6): `has_parents`, `parents`,
`parent_count` and `sealed` of `lantern_save_info` and `lantern_upload_request`, and the accessors of a listed
save's `parents` and `sealed` (`lantern_save_has_parents()` tells none from an empty list); `lantern_seal_save_block()`,
`lantern_read_save_block()` (`LANTERN_ABSENT` for a block to ignore), `lantern_new_person_id()`,
`lantern_save_content_sha256()` and `lantern_conclude_saves()`. A client writes a backup into a console only when
its user asks; the backup sent after a choice names the heads shown in `parents`, 8 at most. On a server,
`lantern_server_options.saves_total_size` (2 GiB by default) bounds what an account keeps; a save store of the
app's that sets `lantern_save_callbacks.keeps_lineage` keeps `lantern_stored_save`'s new members, `device_id`
among them, and the server then says `limits.save_lineage` and never drops a head nor a device's newest backup.
One that does not works as before.

Version 66 of the API added to version 65 the services a server requires and proposes (SPEC.md § 5.12) and saves
closed to new ones (§ 9.1). On a client: `lantern_client_plan_services()`, asked beside `lantern_client_plan_pairing()`
before a code, `lantern_pairing_options.agreed_services` and `lantern_client_saves_open()`. A required service is asked
at pairing alone, and nothing is sent for `saves` or `app_backups` before an act of the user for that server. On a
server: `lantern_server_options.saves_closed`, `app_backups_level` and `saves_level`
(`LANTERN_SERVICE_LEVEL_OPTIONAL`, `_PROPOSED`, `_REQUIRED`), `lantern_server_set_saves_new()`,
`lantern_server_set_service_levels()`, `lantern_waiting_pairing_get_agreed_services()` for the approval page and
`lantern_pairing_info.agreed_services`, which an account store keeps.

```c
lantern_services_plan services = LANTERN_INIT(lantern_services_plan);
const uint32_t offers = LANTERN_SERVICE_SAVES | LANTERN_SERVICE_APP_BACKUPS;
lantern_client_plan_services(client, offers, NULL, &services, &error);
if (services.has_screen) {
    uint32_t accepted = ask(&services); /* 0: refused */
    lantern_client_plan_services(client, offers, &accepted, &services, &error);
}
if (services.pair) /* and lantern_pairing_plan.pair */
    options.agreed_services = services.agreed_services;
```

Version 65 added to version 64 the copy a backup is (SPEC.md § 9.6): `copy`, `has_copy_parents`, `copy_parents` and
`copy_parent_count` of `lantern_save_block_info`. `copy` is 32 lower-case hex digits drawn at random when the copy is
made and kept wherever it goes; `copy_parents` names the copies it was made from, the newest first, and after a copy is
written into a console the next one made of that save names it. Sealing keeps the 8 newest and drops the oldest, then
the field, rather than pass `LANTERN_SAVE_BLOCK_MAX`.

Version 62 of the API added to version 61 what an app's backup holds and reading one in part (SPEC.md § 9.5):
`lantern_client_app_backup_parts()`, `lantern_client_send_app_backup_told()`, `lantern_client_app_backup_reader()`,
`lantern_app_backup_chunks`, and on a server `lantern_server_options.app_backup_parts`,
`lantern_server_set_app_backup_parts()` and the optional `forget_parts` member of `lantern_app_backup_callbacks`
([below](#an-apps-own-encrypted-backups)).

Version 60 of the API added to version 59 what keeps a device's key after its token, so that pairing again does not lift
a suspension (SPEC.md § 5.4, § 5.11): `lantern_pairing_options.store`, `lantern_credentials.origin`, the `kept_key` and
`keep_key` members of `lantern_credential_callbacks`, both optional, `lantern_kept_key` and
`lantern_kept_key_sink_set()`; and the accessors of the account's `suspension`. A program built for version 59 makes a
new key at each pairing.

Version 59 of the API added to version 58 the client's and the server's own calls for what a server asks for (SPEC.md
§ 5.10) and for where a pairing stands (§ 5.2), [below](#what-a-server-asks-for): `LANTERN_CODE_AGREEMENT_REQUIRED`,
`lantern_telemetry_choices`, `lantern_pairing_options.agreed`, `lantern_client_plan_pairing()`,
`lantern_client_get_asks()`, `lantern_client_get_held()`, `lantern_pairing_get_stage()`, `lantern_pairing_get_left()`
and `lantern_read_pairing_state()`; on a server, `lantern_telemetry_asks` (`required`, `proposed`, `held_from`) with
`lantern_server_options.telemetry_asks`, `lantern_telemetry_asks_problem()`, `lantern_server_get_telemetry_asks()` and
`lantern_server_set_telemetry_asks()`, `lantern_pairing_info.agreed`, `lantern_waiting_pairing_get_agreed()`,
`lantern_server_saw_pairing()`, `lantern_server_pairing_left()` and `lantern_server_held_devices()`. A program built for
version 58 sends no `agreed`: a server that requires something refuses its pairing, and it reads the code as
`LANTERN_CODE_UNKNOWN`, with its status 403. Its account store's pairings carry nothing agreed, and its server asks for
nothing.

Version 55 of the API only added to version 54, for a link between two devices (SPEC.md § 19.8,
[below](#peers-and-the-devices-system)): `lantern_peer_address_of()`, `lantern_is_link_host()`,
`lantern_peer_over_link_of()`, `lantern_near_peer()` with their constants, `lantern_client_set_peer_links()` and
`lantern_client_peer_links()`, `lantern_nearby_file_create_with_links()`, `lantern_peer_gate_set_links()` and
`lantern_peer_responder_set_links()`. A program built for version 54 asks no peer of such a link and answers none.

Version 54 of the API only added to version 53, to read a server's companions (§ 26) from the JSON an app fetched itself:
`lantern_read_companions()`, `lantern_read_companion_invitation()`, their getters and their `_free()`. No call of
`lantern_client` asks for them yet.

Version 53 of the API only added to version 52, for a phone that gives its files ([below](#a-phone-that-gives-its-files)):
`lantern_peer_announcement`, `lantern_peer_txt()`, `lantern_peer_responder_create()`, `_reply()` and `_free()`,
`lantern_kept_permit_server()` and `lantern_offline_holder_kept()`.

Version 52 of the API only added to version 51, for the permits a `lantern_server` signs for when it is away
(SPEC.md § 27, [below](#while-the-server-is-away)): `lantern_offline_store`, in memory or durable,
`lantern_offline_app` and its callbacks, `lantern_offline_settings`, `offline`, `offline_settings` and `offline_app` in
the server's options, `lantern_server_offline_settings()` and `lantern_server_set_offline_settings()`.

Version 51 of the API only added to version 50, for the line of a `lantern_server` for its files (SPEC.md § 25,
[below](#waiting-ones-turn)): `lantern_file_line` and `lantern_file_line_create()`, `line` in the server's options,
`lantern_server_set_line()` and `lantern_server_turn_came()`.

Version 50 of the API only added to version 49, for the maintenance of a `lantern_server` (SPEC.md § 4.4,
[below](#a-maintenance-of-the-server)): `lantern_planned_maintenance`, `lantern_server_plan_maintenance()`,
`lantern_server_stop_maintenance()`, `lantern_server_planned_maintenance()`, `lantern_server_follow_maintenance()`,
`lantern_server_check_open()`, and `maintenance_told` in the server's options.

Version 49 of the API only added to version 48, for a server's line for its files (SPEC.md § 25,
[below](#waiting-ones-turn)): `lantern_server_line` and `lantern_client_config.line`, the callback `queued` of a
`lantern_pace_watch`, `lantern_client_queue_place()`, `lantern_client_use_queue_pass()` and
`lantern_client_leave_queue()`.

Version 48 of the API only added to version 47, for a server's maintenance (SPEC.md § 4.4,
[below](#a-maintenance-of-the-server)): the callback `maintenance` of a `lantern_pace_watch`, which has a download wait
for its end, `lantern_client_maintenance()` and `lantern_client_handshake_due()`, and `lantern_server_maintenance`,
which the clients of one server share.

Version 47 of the API only added to version 46: a file read, and given, while its server is away
([below](#while-the-server-is-away)): the permit a client keeps, `lantern_nearby_file`, `lantern_offline_holder`,
`LANTERN_FAMILY_OFFLINE`, and members at the end of `lantern_request` (`witness`, `within_ms`), of
`lantern_peer_request`, of `lantern_held_files_callbacks` and of the two structs of a signature. `patience_ms` now
bounds the headers of an answer too. A gate and a client without a permit do what they did.

Version 46 of the API only added to version 45: a server's line for its files (SPEC.md § 25): `LANTERN_CODE_QUEUED`,
`LANTERN_EVENT_TURN` and `LANTERN_FAMILY_QUEUE`, beside the accessors of a place that version 45 brought. A client of
the C API does not wait in the line yet, nor tells the server that it could: a full server sends it its files slowly,
as before.

Version 45 of the API only added to version 44: the accessors of what a handshake says of permits for when a server is
away (SPEC.md § 27: `lantern_handshake_get_offline()`), of a waiting line (§ 25: `lantern_problem_get_queue()`) and of
companion apps (§ 26). The client acts on the permits alone, since version 47.

Version 44 of the API only added to version 43: `LANTERN_FAMILY_PICKUPS`, for `lantern_client_offers()`, and
`LANTERN_EVENT_PICKUP`, which an event stream gives when a game is left for a console (SPEC.md § 23), and the accessors
of that family's documents. The client's calls are the C++ library's alone for now.

Version 43 of the API only added to version 42: `LANTERN_CODE_MAINTENANCE` and `LANTERN_EVENT_MAINTENANCE`. The client
now acts on a server's maintenance (SPEC.md § 4.4): the calls of the families it closes fail with that code at once,
without asking the server, until `retry_after` seconds have passed; the next one then reads the handshake first. A
download fails with it too, keeps what it has and goes on from there.

Version 42 of the API only added to version 41: the accessors of what a handshake says of the games left for a console
(SPEC.md § 23) and of the pages a web site may link to (§ 24): `lantern_handshake_features_get_pickups()`, its three
limits, and `lantern_handshake_get_pages_count()` with `_at()`.

Version 41 of the API only added to version 40: the accessors of a server's maintenance (SPEC.md § 4.4), which the
handshake and a problem may hold (`lantern_handshake_get_maintenance()`, `lantern_problem_get_maintenance()`).

Version 35 of the API only added to version 34: telemetry on a server ([below](#telemetry-on-a-server)), with a store
for it, its owner's settings, what the app's own pages read, the lists of games of the week, and
`lantern_server_write_to_consoles()`. A message store of yours adds `untarget`, with `targeted` and `targets`, to have
its messages sent by it; one written before keeps working.

Version 34 of the API only added to version 33: telemetry for a client ([below](#telemetry)), from what to ask the user
to what is sent and stopped, with the accessors of its documents; and `lantern_section_ranking()`, which list of games a
section is.

Version 33 of the API only added to version 32: what an administrator's message holds beyond its text, on both sides
([below](#rich-messages)): what to show of it, its image, its answer and whom it reached for a client;
`lantern_message_content` to write one; and for a server `lantern_message_parts`, off by default. A message store of
yours written before it keeps working, and its server offers none of the parts.

Version 32 of the API only added to version 31: the server's side of the apps' own encrypted backups
([below](#on-a-server)), with `lantern_blob_callbacks.remove`, and `lantern_server_delete_account()`.

Version 31 of the API only added to version 30: the accessors of what a message holds beyond its text (the runs and
items of its blocks, `lantern_message_rich`, and what each button opens or asks), and whom an administrator's message
went to (`lantern_read_admin_message_recipients()`).

Version 30 of the API only added to version 29: the client's functions for an app's own encrypted backups
([below](#an-apps-own-encrypted-backups)), and `LANTERN_FAMILY_APP_BACKUPS`.

Version 29 of the API only added to version 28: the accessors of the apps' own backups' documents
(`lantern_app_backup`, `lantern_app_backups`), read from their JSON by `lantern_read_…()`.

Version 28 of the API only added to version 27: the accessors of what those documents say of telemetry
(`features.telemetry`, what the handshake announces of it and its limits, and an account's total)
and of a message's new parts (its display, rich text, image, actions and targets, with the handshake's limits of them).

Version 27 of the API only added to version 26: the client's and the server's functions for the account, the
messages, the server's icon and the consoles ([below](#the-account-its-messages-and-the-console)), and members
appended to `lantern_pairing_options`, `lantern_pairing_info` and `lantern_device_info` (`app`; `last_used` for the last),
`lantern_account_callbacks` (`update_device`, `used`), `lantern_app_entry` (`consoles`), `lantern_homebrew_entry`
(`package_consoles`, `packages_consoles`, `console_packages`…), `lantern_server_options` (`about`, `motds`, `activity`,
`messages`…) and `lantern_static_export_options` (`about`). A program built for version 26 has none of them: its
server offers neither activity nor messages, and a device that renames itself through its own account store gets a 500.

Version 26 of the API only added to version 25: the accessors of what those documents say of the apps' own backups
(`features.app_backups`, the handshake's three limits of them, and an account's total).

Version 25 of the API only added to version 24: the accounts' and the messages' documents (`lantern_account_details`,
`lantern_account_devices`, `lantern_account_activity`, `lantern_messages`, `lantern_admin_messages`), read from their
JSON by `lantern_read_…()`.

Version 24 of the API only added to version 23: the accessors of the fields draft 0.11
gained in the documents it already read: the handshake's `about` (its icon and website), `features.account`,
`features.messages` and their limits, the consoles of an app and of a homebrew's packages, and a device's `app`.

Version 23 of the API only added to version 22: `lantern_peer_trust`,
`lantern_peer_identity`, the two `_with_trust()` functions,
`lantern_connection_check` and `lantern_system_decider` with what goes with
them, and members appended to `lantern_discovered_peer` (`uid`, `has_spki`,
`spki`), `lantern_delta_options` (`peer_trust`, `peer_identities`),
`lantern_download_target` (`min_system`), `lantern_client_config` (`system`,
`system_decide`), `lantern_request` (`check`) and
`lantern_transport_callbacks` (`checks_peers`). A program built for version 22
has none of them: every peer is refused, and no `min_system` is looked at
(`abi/lantern.abi` shows each).

Version 7 of the API (draft 0.9) only added to version 6: the variant
functions above (`lantern_app_install_decision()`, `lantern_app_included()`,
`lantern_prefer_variant()`, `lantern_install_decision_*`, `lantern_install`)
and members appended at the end of `lantern_apps_query` (`format`) and
`lantern_missing_request` (`formats`, `formats_count`, `satisfies`,
`satisfies_count`); a program built for version 6 sends neither, as before
(`abi/lantern.abi` shows each).

Version 6 of the API (draft 0.7) only added to version 5: `LANTERN_FAMILY_DELTAS`
(15), `lantern_upload_head`, the differential-update and library-discovery
functions and structs above, and `lantern_canonical_number()`; no existing
struct changed (`abi/lantern.abi` shows each).

Version 2 of the API only added to version 1: functions, the families
`LANTERN_FAMILY_EVENTS` to `_ENCRYPTED_SAVES`, `LANTERN_CODE_PRECONDITION_FAILED`
(20: the C++ library put it among its codes, the C API's values do not
move), and members appended to `lantern_save_info`, `lantern_upload_request`
and `lantern_discovery_options` (`abi/lantern.abi` shows each).

## Peers and the device's system

A peer's certificate is its own, so no authority vouches for it (§ 19.6). The
library decides, before it sends the peer a grant or anything but the TLS
handshake; the app keeps the pins and asks its user:

```c
lantern_peer_trust_callbacks callbacks = LANTERN_INIT(lantern_peer_trust_callbacks);
callbacks.user   = app;
callbacks.load   = load_pin;   /* the pin kept for a peer's uid, or *found = false */
callbacks.store  = store_pin;  /* replaces it */
callbacks.choose = ask_user;   /* LANTERN_PEER_TRUST_ONCE, _PIN or _REFUSE; NULL: nobody to ask */
lantern_peer_trust* trust = NULL;
lantern_peer_trust_create(&callbacks, NULL, &trust, &error);

/* In on_peer: what the peer says it is, copied (it is borrowed for the call) */
lantern_peer_identity identity = LANTERN_INIT(lantern_peer_identity);
identity.uid                   = kept_uid;   /* found->uid */
identity.has_spki              = found->has_spki;
memcpy(identity.spki, found->spki, 32);

lantern_client_download_from_peer_with_trust(
    client, &endpoint, &identity, grant, &target, state, sink, trust, &error);
```

- **Refused unless the app says otherwise.** Without a `lantern_peer_trust`,
  without `choose`, or for an answer that is not one of the choices, a peer
  that is not known is refused (`LANTERN_ERROR_REFUSED`) and nothing is sent
  to it. `lantern_client_peer_holds()` and `_download_from_peer()`, which take
  no trust, refuse every peer.
- **What is asked.** A peer whose key is the pinned one goes on; one seen for
  the first time that shows the key it announces is pinned and goes on. The
  other states (*unpinnable*, *changed*, *downgraded*, *unprotected*) call
  `choose` with the state, what is wrong in words, the choices to show and the
  fingerprints to compare (`lantern_short_form()`). `choose` runs while the
  connection waits. "Trust once" lasts for the transfer; after a question
  alone, `lantern_peer_trust_end_transfer()` ends it. To forget a peer, the
  app deletes the pin it keeps.
- **By uid.** A pin belongs to the peer's `uid`, never to its name or its
  address. A peer with none (an older one) is asked about each time, without
  the choice to pin. An app that browses DNS-SD by itself (Bonjour,
  `NsdManager`) gets it from the record with `lantern_peer_identity_uid()`.
- **The app's own transport.** The library's transports check a peer's key by
  themselves. One of callbacks says it does with `checks_peers`, and then, when
  `lantern_request.check` is not NULL, accepts any certificate in the TLS
  handshake, gives it to `lantern_connection_check_accept_certificate()` (or
  its key to `lantern_connection_check_accept()`) before it sends the request,
  and closes the connection on false. A transport that does not say so never
  gets the request of a peer over HTTPS (`LANTERN_ERROR_UNSUPPORTED`), and an
  answer given before the key was accepted is not read.

Two consoles can join each other by a radio link of their own, with no router
(§ 19.8). Its addresses (`169.254.0.0/16`) are among a device's networks over
HTTPS alone, and only while the app says that its user opened or joined one:
`lantern_client_set_peer_links(client, true)`, for the time of the transfer,
lets the client ask the link's peers, `lantern_nearby_file_create_with_links()`
those a permit goes to, and `lantern_peer_gate_set_links(gate, true)` with
`lantern_peer_responder_set_links(responder, true)` lets a peer answer them;
all are off by default (L-19.8-3). A peer that answers plain HTTP there is
refused (`LANTERN_ERROR_REFUSED`) without a question, whatever the client was
told, and a `plain` pin is neither used nor kept for it (L-19.8-2); a gate
answers `403` to a request that came from such an address without
`lantern_peer_request.tls`, and a responder without a certificate stays silent
to its datagrams (L-19.8-1). `lantern_peer_address_of()` says where an address
stands (`LANTERN_PEER_ADDRESS_LOOPBACK`, `_PRIVATE`, `_LINK`, `_ELSEWHERE`),
`lantern_peer_over_link_of()` what a client does of a peer there (test
vectors: `vectors/peer-links.json`), and `lantern_is_private_host()` is never
true for the link. Opening the link itself, on its user's request, is the
app's. The Swift and Kotlin bindings do not open the range yet.

An app's `min_system` (§ 6.1) is said before its download, never after. With
the device's version in `lantern_client_config.system`
(`lantern_system_version_from_packed()` reads a Switch's
`RequiredSystemVersion`) and the app's in
`lantern_download_target.min_system` (`lantern_app_get_min_system()`), every
download of the client compares them once. When the device is too old it calls
the `lantern_system_decider`, whose false stops it; with none, an exact version
is refused and a floor goes on. A `min_system` that is malformed is ignored.
`lantern_check_min_system()` is the decision alone, which an app also needs for
a static library's downloads: nothing checks those.

`examples/download_from_peer.c` does all of it: pins in files, the user asked
on the terminal.

## The mirrors a grant names

Since version 39. A server may name, in the answer to a file's grant, mirrors
that serve it to the holder of that grant (§ 19.7). Nothing is taken on their
word, and the server is asked last, so a mirror that lies, stalls or lost the
file costs time, never an error:

```c
lantern_source_memory* memory = NULL;   /* one per server, for as long as the app runs */
lantern_source_memory_create(NULL, &memory, &error);

lantern_file_sources* file = NULL;      /* one per file; `target` as for lantern_client_download() */
lantern_file_sources_create(memory, &target, NULL, &file, &error);
lantern_client_find_sources(client, file, lantern_app_get_chunks(app), &error);
lantern_client_download_with_sources(client, file, state, sink, stop, &error);   /* `stop` may be NULL */
```

- **What is checked.** A mirror gets the grant, the range and the
  `User-Agent`, over a connection its `spki` or the CA store vouches for. With
  the server's chunk index each chunk is checked before the sink gets it;
  without one the whole file is, at its end, and the sink is emptied
  (`restart`) if a mirror lied. One that lied is left for an hour, for every
  file (`lantern_source_memory`).
- **Chunks as they are needed (§ 22.5).** An installer that reads as it
  installs asks `lantern_file_sources_chunks_of()` which chunks hold a range of
  bytes, then `lantern_client_read_chunks()`, from as many clients and threads
  as it has connections: they share the `lantern_file_sources`. Make nothing
  final before the whole file's SHA-256 is checked too (L-22.5-3).
- **Stopping.** `lantern_stop_set()`, from any thread, ends the calls that were
  given the `lantern_stop`; `lantern_download_state` keeps where a download is.
- **With the rest.** `lantern_delta_options.sources` gives the same sources to a
  differential update, `lantern_file_sources_add_mirrors()` tries the document's
  public mirrors after them, and `lantern_file_sources_read()` says how much
  came from where. An app that kept a file in a queue, and not its document,
  makes the `lantern_app_chunks` again with `lantern_app_chunks_create()`.
- **The app's own transport.** The library's transports do all of it. One of
  callbacks says what it can judge, and a mirror it cannot is passed by:
  `checks_peers` for those with an `spki` ([as for a peer](#peers-and-the-devices-system)),
  `judges_mirrors` for the others. Then, when `lantern_request.by_ca` is true,
  the connection is one of the CA store's and the host name's, never of the
  `lantern_trust`'s pin, which is the server's own key. It follows no redirect,
  and gives up after `patience_ms` without a byte.

## While the server is away

Since version 47. A server may sign in advance what a device may read (§ 27): with this *permit*, mirrors, and
consoles nearby when its owner allows it, go on giving games while it is unreachable. Only a token bound to a device
key has one.

```c
/* At each refresh of the catalogue; the server is asked once a day at most */
lantern_kept_permit* now = NULL;
if (lantern_client_permit(client, kept, NULL, NULL, &now, &error) == LANTERN_OK
    || lantern_offline_erases(&error)) {
    lantern_kept_permit_free(kept);
    kept = now;                         /* NULL: erase what is kept */
}
/* lantern_kept_permit_write() with the catalogue, in one write; lantern_kept_permit_read() checks it all again */

lantern_nearby_file* file = NULL;       /* `target` as for lantern_client_download() */
lantern_nearby_file_create(memory, &target, kept, peers, identities, peer_count,
    lantern_client_server_time(client), NULL, &file, &error);
lantern_client_find_index(client, file, lantern_app_get_chunks(app), &error);
lantern_client_download_without_server(client, file, state, sink, stop, &error);
```

- The server is asked first, and again each minute; the error is its own. Free the `lantern_nearby_file` before its
  permit.
- A mirror is known by its `spki` or the CA store, a console by the card the server signed for its certificate: nobody
  is asked anything (L-27.5-7). Until then it is sent no permit.
- A transport of callbacks shows the certificate's key to `lantern_request.witness`, with
  `lantern_connection_check_accept()`, once the CA store vouched for a mirror, and gives up after `within_ms` in all.
- A console that shares makes a `lantern_offline_holder`, gives it to its gate (`lantern_peer_gate_set_offline()`),
  its card each day (`lantern_client_share_card()`, `lantern_offline_holder_set_card()`), and calls
  `lantern_offline_holder_follow()` every few seconds from a thread of its own. It fills the members of
  `lantern_peer_request` from `host` on, and sends every header of the answer.

Since version 52, a `lantern_server` signs these permits. It needs `accounts` and `grant_seed`, which signs them too:

```c
lantern_offline_store* store = NULL;      /* what it signed, to take it back: never in memory on a real server */
lantern_offline_store_create_durable(blobs, NULL, NULL, &store, &error);

lantern_offline_app_callbacks callbacks = LANTERN_INIT(lantern_offline_app_callbacks);
callbacks.user    = &shelf;
callbacks.mirrors = mirrors;              /* those that take permits: lantern_offline_mirror_sink_add(sink, url, spki) */
callbacks.away    = away;                 /* the files on a disk that was unplugged */
lantern_offline_app* app = NULL;          /* or none: each callback is optional */
lantern_offline_app_create(&callbacks, NULL, &app, &error);

options.offline     = store;              /* the family `offline`; both are freed after the server */
options.offline_app = app;

lantern_offline_settings settings = LANTERN_INIT(lantern_offline_settings);
settings.peers = true;                    /* consoles may give files too; lifetime 0: 7 days */
lantern_server_set_offline_settings(server, &settings, &error);   /* or options.offline_settings */
```

- A permit cannot be called back from a holder that is cut off too: `lifetime` (an hour to 30 days) is the longest that a
  right taken away can last there. Say so where the owner sets it (L-27.7-1).
- What is withdrawn needs no call of yours. At each request of the family, the lists it signed are compared with what each
  device may read now: a device revoked, an account frozen or deleted, a scope or a rating cap, a file removed are found
  there, and mirrors learn of them within a minute.
- `away` gives the SHA-256 of the files that are away for a moment, which are not withdrawn for that; let it fail while
  your library is being read, rather than withdraw everything.
- A server whose store cannot be written signs nothing: the request is a `500`.

[The C++ README](../cpp/README.md#while-the-server-is-away) says more of what is checked, and by whom.

### A phone that gives its files

Since version 53 in Swift and Kotlin (`Sharing.swift`, `Sharing.kt`): a phone, or any device with an app, gives the
files it holds to the consoles of its network while the server is away, on the permits above. One object holds the gate,
the `lantern_offline_holder` and their callbacks.

```kotlin
val sharing = Sharing(permit, uid, certificate, files, client, state = kept) { state -> save(state) }
if (userAgreed && sharing.start()) {                    // false: the server's owner does not allow it
    val https = serveFiles(sharing, InetSocketAddress(47116), keys, password) { part -> open(part) }
    sharing.announce("Pocket phone", 47116)             // its type and TXT pairs, for NsdManager
}
sharing.follow()                                        // every few seconds, from one thread
```

```swift
let sharing = try Sharing(permit: permit, uid: uid, certificate: der, files: files, client: client, state: kept) { save($0) }
let answer = try sharing.answer(method: method, target: target, headers: headers, remote: address, tls: true)
defer { answer.finish() }                               // sent, or cut: its place back
```

- **Ask its user first** (L-27.5-5). It is off when made, `stop()` takes effect before the server is told, and it turns
  itself off when the server refuses the card (L-27.5-9): `follow()` then throws why. Cut the transfers under way when
  `isOn` turns false.
- **The HTTP server stays the app's**, as the port. It speaks HTTPS with a certificate of its own, whose key is kept from
  one run to the next, as is `uid`: the card that the server signs names both. It sends every header of the answer, the
  `Date` included, in place of its own (L-27.4-3), and says itself whether a request came over TLS.
- **Close each answer** (`close()`, `finish()`), even when the connection was cut: it holds one of the two downloads that
  go on at once. The calls to the gate are made one at a time inside; `answer()` may come from several threads.
- **Keep what `keep` gives**: the last list of what was withdrawn, and the card. A phone that starts while the server is
  away gives nothing without it.
- `client` is for `Sharing` alone, and its transport gives up after ten seconds.
- **What to announce**, only while it is on: a DNS-SD record of type `_lantern-peer._tcp` with the pairs given, through
  `NsdManager` or Bonjour, and, where the app may listen on UDP port 47115, the reply to a datagram. In C,
  `lantern_peer_txt()` and `lantern_peer_responder_create()` give both.
- It gives to the devices of its user's account alone, unless they choose everyone's (L-27.5-6). The grants of a server
  that answers (§ 19.3) do not say whose device asks, so they are taken in that case only.
- **A phone that sleeps cuts its connections**, most of the time: expect it to give files while its app is open. This has
  not been measured on a phone.

In C, the same is made of `lantern_offline_holder_create()`, with `lantern_kept_permit_server()` and
`lantern_kept_permit_account()` when no handshake is at hand, `lantern_peer_gate_create()` and
`lantern_peer_gate_set_offline()`. Call `lantern_offline_holder_kept()` once the card changed, to keep it at once.

## What slows a download

Since version 40. `lantern_client_config.pace` hears what the server and its
mirrors say of their own pace (`Lantern-Pace`, § 6.7) as the bytes of each
request begin. With it, a download also waits for a server that asks to come
back later (`429`, or `503` with `Retry-After`: Annex B.2), the time it says or
longer, `longest_wait_s` in all without a byte (ten minutes). Without it, or
past that, the call fails with `http_status` and `retry_after`, since nobody
could cancel the wait.

```c
static void heard(void* user, const lantern_pace_heard* said)    /* on the thread that downloads */
{
    screen* s = user;
    if (said->wait_ms != 0)
        screen_later(s, said->wait_ms);          /* once a second while it waits */
    else if (said->from != LANTERN_BYTES_FROM_PEER)
        s->pace = said->pace;                    /* LANTERN_PACE_NONE when it says nothing */
}

lantern_pace_callbacks callbacks = LANTERN_INIT(lantern_pace_callbacks);
callbacks.user  = screen;
callbacks.heard = heard;
callbacks.pause = NULL;                          /* it sleeps; yours returns false to give the download up */
lantern_pace_watch* watch = NULL;
lantern_pace_watch_create(&callbacks, NULL, &watch, &error);
config.pace = watch;                             /* borrowed: it outlives the client */
```

It is a hint for people: show it only once the app saw for itself that it waits
for the network, and not its own work or the storage. A `lantern_stop` ends a
wait too. For a server in maintenance, or whose files
wait for their turn, see [below](#a-maintenance-of-the-server).

An app that measures its downloads has the cause of each, for its own advice,
and the section `transfers` of [telemetry](#telemetry), for a user who agreed
to it:

```c
lantern_measured_download done = { 0 };
done.bytes     = received;                       /* from this server and its mirrors, never from a peer */
done.lasted_ms = lasted;                         /* without the pauses, the sleep and the waits asked for */
done.spent_ms[lantern_slow_cause_of(&screen->pace)] = waiting_for_bytes;
done.spent_ms[LANTERN_SLOW_PROCESSING]              = decrypting;
done.spent_ms[LANTERN_SLOW_STORAGE]                 = writing;
done.week    = week;                             /* lantern_iso_week() of the day it ended */
done.link    = LANTERN_TRANSFER_LINK_WIFI;
done.storage = LANTERN_TRANSFER_STORAGE_CARD;

lantern_slow_cause cause;
if (lantern_download_slowed_by(&done, &cause) && cause == LANTERN_SLOW_STORAGE)
    advise_another_card();                       /* 70 % of the time or more */
if (lantern_download_counts(&done))              /* 200 MB and 60 s at least */
    keep(&done);                                 /* LANTERN_TRANSFER_WEEKS of them, on the device */

lantern_telemetry_draft_set_transfers(draft, this_week, kept, kept_count, &error);
```

## A maintenance of the server

Since version 48. A server in maintenance (§ 4.4) still answers, and closes some
families for a while. It is no failure: keep the library on the screen, the
token and the queue, and say what the server says.

```c
lantern_maintenance* said = NULL;
if (lantern_client_maintenance(client, &said, &error) == LANTERN_OK)   /* LANTERN_ABSENT: none */
{
    bool active = false;                         /* under way, or only planned */
    lantern_maintenance_get_active(said, &active);
    banner(s, active, lantern_maintenance_get_text(said),    /* plain text */
        lantern_maintenance_get_end(said));                  /* no promise */
    lantern_maintenance_free(said);
}
uint64_t due = 0;                                /* an app that only shows it; and when its user tries again */
if (lantern_client_handshake_due(client, &due) && due == 0)
    read_the_handshake_again(client);
```

The client does the rest. A call of a closed family fails at once with
`LANTERN_CODE_MAINTENANCE`, without asking the server, until `retry_after`
seconds have passed; the next call then reads the handshake first by itself. The
event `LANTERN_EVENT_MAINTENANCE` has it read again at a random moment of the
time the server gives. What the server leaves open goes on.

A download waits for the end when the app's watch says so, however long
(`longest_wait_s` does not count), and goes on from the byte where it stopped:

```c
static bool maintenance(void* user, const lantern_maintenance* said)   /* `said` is borrowed */
{
    screen_maintenance(user, lantern_maintenance_get_text(said));
    return true;                                 /* false: the error, and the next call goes on from there */
}
callbacks.maintenance = maintenance;             /* of the lantern_pace_watch, above */
```

An app with several clients of one server and one token (a list, a queue of
downloads) gives them one `lantern_server_maintenance`
(`lantern_client_config.maintenance`), made with
`lantern_server_maintenance_create()` and freed after them: one of them reads
the handshake for all.

Since version 50, a `lantern_server` plans its own:

```c
const lantern_localized_text texts[] = {
    { "en", "The shelf moves to a larger disk." }, { "fr", "Les jeux changent de disque." } };
const char* const open[] = { "events", "saves" };        /* the families that go on */
lantern_planned_maintenance plan = LANTERN_INIT(lantern_planned_maintenance);
plan.start      = time(NULL) + 3600;                     /* 0: now; planned, it is announced and closes nothing yet */
plan.end        = time(NULL) + 3 * 3600;                 /* 0: it ends by itself after `longest` (a day) */
plan.texts      = texts;
plan.text_count = 2;
plan.open       = open;                                  /* NULL: the events only */
plan.open_count = 2;
plan.spread     = 15 * 60;                               /* over how long the consoles come back */
int64_t start   = 0;                                     /* when it begins, to keep with the rest */
if (lantern_server_plan_maintenance(server, &plan, &start, &error) != LANTERN_OK)
    return fail(&error);
lantern_server_stop_maintenance(server);                 /* over, or called off */
```

The handshake says it, the streams of events hear of it, and what is closed
answers `503` with the code `maintenance` and a `Retry-After` drawn for each
answer. It begins and ends by itself, and:

- **the owner is never locked out**: everything goes on for the scope `admin`
  (`closed_to_admin` changes it), and the calls above need no token;
- **the files begun before it go on** for `grace` seconds (0: 15 minutes;
  `no_grace` for none);
- **`accounts_unread`** says that the accounts cannot be read, while they are
  restored: a token gets `503`, never a `401` that would have the consoles
  forget it. Nobody is known as an administrator then;
- **a restart forgets it, unless you keep it**: write what you planned, with
  the start you were given, and plan it again at the next start.

`lantern_server_planned_maintenance()` says where it is, and
`lantern_server_options.maintenance_told` hears of each change. It moves on
with the requests, the streams and the long polls: a server that nobody asks
anything may call `lantern_server_follow_maintenance()` from a timer. Each
process has its own: plan it in every one, with the same `start`. A host that
adds routes, or serves the files itself, calls `lantern_server_check_open()`
and sends the answer it gives, if any.

## Waiting one's turn

Since version 49. A server that sends as many files as it can (§ 25) may have
the others wait for their turn instead of slowing everyone down. It has a client
wait only if that client says that it can: one with a `lantern_server_line` and
a `lantern_pace_watch`.

```c
static bool queued(void* user, const lantern_queue_place* place)       /* `place` is borrowed */
{
    uint64_t position = 0;
    uint64_t wait     = 0;                       /* seconds: an estimate, which may grow */
    if (lantern_queue_place_get_position(place, &position) && lantern_queue_place_get_wait(place, &wait))
        screen_waiting(user, position, wait);
    return true;                                 /* false: LANTERN_CODE_QUEUED, and the place is given back */
}
callbacks.queued = queued;                       /* of the lantern_pace_watch, above; NULL waits */

lantern_server_line* line = NULL;                /* one for all the clients of a server and a token */
lantern_server_line_create(NULL, &line, &error);
config.line = line;                              /* borrowed: freed after them */
```

The download then waits, however long (`longest_wait_s` does not count), asks
where it stands when the server says to and never sooner, and goes on from the
byte where it stopped once its turn has come. The event `LANTERN_EVENT_TURN`, on
the stream or in a long poll, ends the wait at once. Of the clients that share a
line, one asks for all. When the last of them gives up, the place is given back.

`lantern_client_queue_place()` says where the device stands, for a screen that
shows it outside of a download, `lantern_client_leave_queue()` leaves the line,
and `lantern_client_use_queue_pass()` uses one of the account's passes
(`lantern_queue_place_get_passes()`) to go ahead of the others, when the user
asks for it: `LANTERN_CODE_CONFLICT` when there is none left.

Without a line, nothing is said to the server, and the files of a full one come
slowly.

Since version 51, a `lantern_server` asks a line of yours, before it sends the
bytes of an app or of a homebrew, and says what it was told:

```c
static lantern_status place(void* user, const lantern_line_caller* caller, const lantern_line_file* file,
    lantern_line_place* place, lantern_error* error)
{
    turns* mine = user;
    if (turns_serve(mine, caller->key))
        return LANTERN_OK;                       /* it is FREE as given: the file is sent now */
    place->state    = LANTERN_PLACE_WAITING;     /* a 503, with where the device stands */
    place->position = turns_join(mine, caller->key, caller->account);
    place->retry    = 30;                        /* when to ask again, in seconds */
    place->keep     = 900;                       /* how long a silent device keeps its place */
    return LANTERN_OK;
}

lantern_file_line_callbacks callbacks = LANTERN_INIT(lantern_file_line_callbacks);
callbacks.user     = &mine;
callbacks.place    = place;
callbacks.look     = look;                       /* where a device stands, without taking a place */
callbacks.leave    = leave;                      /* it gives its place or its turn back */
callbacks.use_pass = use_pass;                   /* it goes ahead of the others; NULL: no passes */
lantern_file_line* line = NULL;
lantern_file_line_create(&callbacks, NULL, &line, &error);
options.line = line;                             /* the family `queue`; freed after the server */

lantern_server_turn_came(server, key, 60, &error);  /* its turn has come, and waits 60 seconds for it */
```

The line is yours, and the server decides nothing:

- **a device has one place**, whatever it opens. `caller->key` names it, and holds no address nor token: keep it, and
  serve the accounts in turn;
- **an answer that began goes on to its end**, which you know when its file has been sent;
- **a client older than the line** is asked for too, with `can_wait` false. It is never told: its bytes are sent, and
  holding them back until its turn is yours, as you read the file;
- **`keep`** holds the place of a device that says nothing. The time of a maintenance does not count in it;
- **a line that fails costs nobody its file**, unless its error has an HTTP status of 400 or more, which is then the answer.

`lantern_server_set_line()` changes the line while the server runs.

## The account, its messages and the console

Since version 27.

### On the client

- **The account (§ 5.8).** `lantern_client_account()` is the account of this device and what its scopes let it
  read; `lantern_client_account_devices()` its devices, `lantern_client_account_activity()` what they did, erased
  with `lantern_client_erase_activity()`. `lantern_client_update_current_device()` renames this device or says which
  app it runs; `lantern_pairing_options.app` says it at the pairing. `lantern_client_sign_out()` revokes the token on
  the server, then forgets it here and in the credential store whatever the answer; when `*revoked` is false, tell the
  user that the access may still exist, and where to remove it.
- **Pairing again (§ 5.4, § 5.11).** Set `lantern_pairing_options.store`, so that the device sends the key it had and a
  suspension is not lifted by pairing again. In the store, keep `lantern_credentials.origin` with the rest, and give
  `kept_key` and `keep_key` in `lantern_credential_callbacks`: `lantern_client_forget()` and
  `lantern_client_sign_out()` then keep the key, apart from the token they erase. `erase` leaves it.
- **Messages (§ 5.9).** `lantern_client_messages()` is the conversation with the administrators and their
  announcements, with the count of those not read. To write, draw a `client_id` once per message with
  `lantern_client_new_client_id()`, keep it with the draft, and send again with the same one after a cut: the server
  keeps one message. `lantern_client_mark_messages_read()` and `lantern_client_remove_message()` change the account's
  own view; an administrator reads with `lantern_client_admin_messages()` and writes with
  `lantern_client_send_admin_message()`, to one account or to everyone. A message is plain text by somebody else: show
  it as such, and do nothing because of what it says. The event `message` (`lantern_read_message_event()`) never holds
  the text: read the messages again.
- **What a server says of itself (§ 4.2).** `lantern_handshake_get_about()` gives who runs it, a text and its
  addresses; `lantern_client_server_icon()` the bytes of its icon, checked before anything decodes them
  (`lantern_check_icon()` checks those of your own cache). `LANTERN_ABSENT`: show an icon of your own. It is never a
  sign of trust.
- **The console a package is made for (§ 6.1, § 8.2).** `lantern_app_console_check()` and
  `lantern_package_console_check()` say whether a package is for the console the app runs on, before the download, and
  again with what the file states (`lantern_program_console()`, `lantern_archive_console()`), which has the last word.
  `lantern_pick_for_console()` picks among the packages of a homebrew, `lantern_prefer_variant_for_console()` among
  the variants of an app. A package that names no console says nothing: it installs as before.

```c
char client_id[LANTERN_CLIENT_ID_SIZE];
lantern_client_new_client_id(client, client_id, &error); /* once per message */
lantern_message_create draft = LANTERN_INIT(lantern_message_create);
draft.client_id = client_id;
draft.body      = "Frostline Tales stops after the first scene.";
lantern_message* sent = NULL;
if (lantern_client_send_message(client, &draft, &sent, &error) == LANTERN_ERROR_TRANSPORT)
    ; /* cut: the same draft again, the server keeps it once */
lantern_message_free(sent);
```

### Rich messages

Since version 33. A message of the administrators may ask to be shown in a way, and hold its text in blocks, an image
and buttons (§ 5.9). `body` is always the whole text: what is not known, not wanted or not well formed is left out, and
the text stays. `lantern_show_message()` says what an app shows, from what it can do and what its user allows:

```c
lantern_message_abilities able = LANTERN_INIT(lantern_message_abilities);
able.actions = LANTERN_MESSAGE_ANSWER | LANTERN_MESSAGE_LINK; /* the buttons this app has */
able.playing = game_runs;                                     /* nothing is shown over a game */
lantern_shown_message shown = LANTERN_INIT(lantern_shown_message);
lantern_show_message(message, &able, &shown); /* level, badge, display, blocks or body, buttons */
```

- **The image**: `lantern_client_message_image()` gives its bytes once checked, from this server alone.
  `LANTERN_ABSENT`: show the message without it, and no error.
- **The buttons**: nothing happens before the user presses one. `lantern_link_host()` is the host to show beside a link,
  and `lantern_client_answer_message()` sends the choice, which the administrators see.
- **Who saw it**: `lantern_client_share_views()` when the user agrees, `false` when they take it back; then
  `lantern_client_say_seen()` for the messages whose whole text was read. An account that does not share is never one
  that did not see.
- **To write one**, fill a `lantern_message_content` and give it to `lantern_client_send_admin_message()` or, on the
  server, to `lantern_server_write_message()`: with no `body`, the plain text of the blocks is sent as such. A client
  refuses what the server does not announce, because an older one would drop it in silence.

```c
const lantern_text_run title[]     = { { "Frostline Tales 1.3.0", false } };
const lantern_text_choice answers[] = { { "yes", "It works" }, { "no", "Still broken" } };
lantern_message_content* content = NULL;
lantern_message_content_create(NULL, &content, &error);
lantern_message_content_add_heading(content, title, 1, &error);
lantern_message_content_add_answer(content, answers, 2, &error);
post.content = content; /* a lantern_admin_message_create, or a lantern_server_message */
```

A server offers none of it until `options.message_parts` says so: `lantern_message_parts_all()` for every part, or
those its owner chooses, which `lantern_server_set_message_parts()` changes while it runs. An image is kept first
(`lantern_server_keep_message_image()`), and named by its SHA-256. `lantern_server_message_recipients()` gives whom a
message reached, with their answers. The library's own message stores keep all of it; over blobs, images need the
blobs' `remove`. A store of yours gives the last eleven callbacks of `lantern_message_callbacks`, all or none.

### Telemetry

Since version 34. A server may ask what a console is, what it runs and what was played on it (§ 5.10), and none of it
leaves before its user agreed, section by section and use by use. The app keeps their agreement, for this server, this
account and this app:

```c
lantern_telemetry_plan* plan = NULL;
lantern_client_plan_telemetry(client, agreed, &plan, &error); /* agreed: NULL when they were never asked */
lantern_telemetry_choice ask = LANTERN_INIT(lantern_telemetry_choice);
if (lantern_telemetry_plan_ask(plan, &ask)) {
    /* A screen that names the server, each section, each use, how long the history is kept and from how many
     * accounts a game is ranked, with nothing ticked; then what they ticked, or 0 and 0 when they refused */
    lantern_telemetry_plan_answer(plan, sections, uses, random, NULL, &agreed, &error);
    /* write it (lantern_telemetry_agreement_write()), then plan again */
}
bool may_send = false;
lantern_telemetry_plan_prepare(plan, draft, &may_send, &error);
if (may_send && lantern_client_send_telemetry(client, console, "org.example.shelf",
                    lantern_telemetry_draft_document(draft), agreed, NULL, &entry, &error) == LANTERN_OK)
    lantern_telemetry_agreement_take(agreed, entry); /* what they stopped elsewhere */
```

- **The document** is a `lantern_telemetry_draft`, filled with what the console could read: a section that is not set is
  not known, and one set to nothing is empty. `lantern_telemetry_plan_prepare()` removes what the user did not agree to.
  Send it once a day at most.
- **How fast it downloads** is the section `transfers`, since version 40, for an app that
  [measures its downloads](#what-slows-a-download). One that does not leaves it out of what it asks its user for.
- **To stop** a use, a section or all of it: `lantern_client_stop_telemetry()`, which erases what the server kept, then
  `lantern_telemetry_agreement_stop()`. `LANTERN_CODE_GONE` to a document that is sent says that they stopped it
  elsewhere: `lantern_telemetry_agreement_stop_all()`, and nothing asks again.
- **The console's id** is drawn (`lantern_new_console_id()`) for each server and each account, never made from the
  hardware. `lantern_iso_week()` gives the week of a day, and `lantern_minutes_played()` what a document says of a game,
  which may be that it is not known.
- **The lists of games** come among the sections: `lantern_section_ranking()` says which one a section is.

### What a server asks for

Since version 59. A server's owner may propose some choices of telemetry, or require them: no device pairs with it or
uses it without them (§ 5.10). The handshake says so before any token, and the client asks its user before it asks for
a code:

```c
lantern_pairing_plan plan = LANTERN_INIT(lantern_pairing_plan);
lantern_client_plan_pairing(client, reads, NULL, &plan, &error); /* `reads`: the sections this app can read */
if (plan.why == LANTERN_PAIRING_REFUSAL_OLDER)
    return say("This app is older than what this server asks. Update it.");
if (plan.has_screen)
{
    /* Show plan.required locked and marked, plan.proposed as made and marked, plan.optional not made; say that
     * refusing sends nothing. Then, with what they accepted: */
    lantern_client_plan_pairing(client, reads, &answer, &plan, &error);
    if (!plan.pair)
        return; /* LANTERN_PAIRING_REFUSAL_REFUSED: ask for no code */
}
lantern_pairing_options options = LANTERN_INIT(lantern_pairing_options);
options.agreed = plan.has_agreed ? &plan.agreed : NULL;
lantern_client_start_pairing(client, &options, &pairing, &error);
```

- `lantern_client_start_pairing()` asks a server that requires something for a code only with `agreed`
  (`LANTERN_ERROR_USAGE` without it, and nothing is sent), and not at all one that requires what this library does not
  know. A line shown as made is no agreement: nothing is agreed to before the act that closes the screen.
- **While the code is shown**, each poll moves `lantern_pairing_get_stage()` (`WAITING`, then `SEEN` once someone gave
  the code on the server's page; then how it ended) and `lantern_pairing_get_left()`, the seconds left, counted by a
  clock that does not jump. `lantern_read_pairing_state()` reads one answer alone, for an app that polls by itself.
- **A device held** to what the server requires gets `403` `LANTERN_CODE_AGREEMENT_REQUIRED` everywhere but the
  handshake, the account and telemetry. `lantern_client_get_held()` says so, and `lantern_client_get_asks()` what the
  server requires now: say which choice it is and where to agree again, and do not ask by itself (L-5.10-80).

On a server, the owner says it beside the settings of telemetry ([below](#telemetry-on-a-server)):

```c
lantern_telemetry_asks asks = LANTERN_INIT(lantern_telemetry_asks);
asks.required.sections = LANTERN_TELEMETRY_SECTION_SYSTEM; /* no device without them */
asks.required.uses     = LANTERN_TELEMETRY_USE_VIEW;
asks.proposed.sections = LANTERN_TELEMETRY_SECTION_PLAY; /* offered as made */
options.telemetry_asks = &asks; /* copied */
```

A choice is required or proposed, never both, among what the settings offer (`lantern_telemetry_asks_problem()`).
`lantern_server_set_telemetry_asks()` changes it while the server runs, and `lantern_server_set_telemetry_settings()`
keeps it: settings that no longer offer a required or proposed choice are refused, so change what is asked for first.
A pairing whose `agreed` lacks a required use is refused (`403`), and a device whose telemetry does not hold what is
required is held a day after it was paired, or from `held_from` for those paired before; `lantern_server_held_devices()`
lists them. Your page calls `lantern_server_saw_pairing()` when someone gives a code, shows what the device's user
agreed to (`lantern_waiting_pairing_get_agreed()`) and the time the console shows (`lantern_server_pairing_left()`). A
store of yours keeps `lantern_pairing_info.agreed` with each pairing.

### On the server

`options.activity` and `options.messages` need `accounts`, and are borrowed: they outlive the server. Each store is

- the library's own in memory (`lantern_activity_store_create_memory()`, `lantern_message_store_create_memory()`),
  lost with it;
- the same with a snapshot in a `lantern_blob_store` (`_create_durable()`), written before the change returns and read
  back at the next start: [What survives a restart](#what-survives-a-restart);
- or the app's callbacks over its database (`lantern_activity_store_create()`, `lantern_message_store_create()`).

The server does the protocol's work: the text's form, the limits (`message_size`, `messages_per_minute`,
`messages_per_day`, `messages_kept`, `message_days`, `activity_days`), one message per `client_id`, the events, what is
too old, erasing an account's with the account. The app's own pages write with `lantern_server_write_message()` and read
with `lantern_server_messages()` (a `lantern_kept_messages`, freed by the caller), and revoke a device with
`lantern_server_revoke_device()`. An account store of the app's adds `update_device` and `used` to have devices that
rename themselves and the time each last came.

`options.about` (`lantern_server_about`) is public, with or without a token: only what the owner chose to publish. Its
icon is a square PNG or JPEG of 64 to 512 pixels, and what no client would read is refused when the server is made.
`lantern_static_export_options.about` writes it in a static library, without `account_url`. A package's `consoles` are
what its file states, from `lantern_package_consoles()`, never a guess.

### Telemetry, on a server

Since version 35. A server asks for telemetry once its owner names what it is for, and never before. `options.telemetry`
says where it is kept, and `options.telemetry_settings` what the owner decided:

```c
lantern_telemetry_store* store = NULL;
lantern_telemetry_store_create_durable(blobs, NULL, NULL, &store, &error); /* or _create_memory(), or your callbacks */
lantern_telemetry_settings settings = LANTERN_INIT(lantern_telemetry_settings);
settings.uses     = LANTERN_TELEMETRY_USE_VIEW | LANTERN_TELEMETRY_USE_MESSAGES | LANTERN_TELEMETRY_USE_RANKINGS;
settings.sections = LANTERN_TELEMETRY_SECTION_SYSTEM | LANTERN_TELEMETRY_SECTION_PLAY; /* 0: all of them */
options.telemetry          = store; /* borrowed: it outlives the server */
options.telemetry_settings = &settings;
```

- **The settings** name each use the server makes and none that it does not. `lantern_server_set_telemetry_settings()`
  changes them while it runs, and erases at once what is no longer offered. Without a use, telemetry is off, and its
  users still read and erase what is kept. Your HTTP server must take a body of `size` bytes (1 MiB by default).
- **What slows the consoles' downloads** is the section `LANTERN_TELEMETRY_SECTION_TRANSFERS` (since version 38), asked
  for with the others when `sections` is 0. A client fills it [from what it measured](#what-slows-a-download).
- **Your own pages** read for one use, and get only what each user agreed to it: `lantern_server_telemetry()` the
  entries, `lantern_server_telemetry_document()` a document, `lantern_server_telemetry_history()` what changed. Call
  `lantern_server_sweep_telemetry()` once a day: it erases what is too old on a server that nobody asks.
- **To write to some consoles**, give the entries read for `LANTERN_TELEMETRY_USE_MESSAGES`, and which of them, to
  `lantern_server_write_to_consoles()`. Each account gets one message, that says it was chosen and for which consoles.
  One that stopped since gets none.
- **The lists of games** of the week (§ 6.5) come among the sections with the use `RANKINGS`, from
  `settings.rankings_accounts` accounts (5), without the games of `settings.unranked`, and named by
  `options.ranking_titles`. `lantern_server_rankings()` gives them whole: call it each Monday (UTC), or the activity may
  no longer hold the four weeks that the most downloaded need. Each `title_id` is a game of its own: two editions of one
  game are counted apart, as in the other languages' servers.
- **A store of yours** (`lantern_telemetry_callbacks`) keeps entries and texts it never reads, and erases for good what
  it is told to. Without `rankings` and `keep_rankings`, the use `RANKINGS` is refused in the settings.

## An app's own encrypted backups

Since version 30, the client. What an app holds of its user and no game's save does (a play history, its settings,
§ 9.5) is sealed on the device under the same `lantern_save_key` and phrase as the saves', and kept by the server
without being able to read it.

```c
const char* self = "org.example.frostline";       /* this homebrew's own id */
uint8_t header[LANTERN_SAVE_HEADER_SIZE];
lantern_app_backup* sent      = NULL;
lantern_upload_source* sealed = NULL;
if (lantern_client_app_backups_open(client) && user_agreed(server_name)) /* asked before the first one (L-9.5-12) */
{
    lantern_make_app_backup_header(key, random, self, header, &error);   /* kept with the content until it is sent */
    lantern_app_backup_source_create(key, header, self, content, size, NULL, &sealed, &error);
    lantern_client_send_app_backup(client, self, sealed, lantern_encrypted_save_size(size), NULL, &sent, &error);
}
```

- **After a cut**, make the source again from the same header and content: the same bytes, and the server answers with
  the entry it has. A new header would make a second backup.
- **`content`** is an upload source of the app's, in clear; no token and no key belongs in it (L-9.5-13). It is read a
  chunk of 64 KiB at a time. The library's own transports send the body as it is sealed; a transport of the app's
  callbacks is given it whole, in memory.
- **`lantern_client_app_backups()`** lists them, the newest first, from every device.
  `lantern_client_open_app_backup()` downloads one and gives its content to a sink: a backup of another homebrew,
  scheme or key is refused before anything is asked, and the sink holds the content only on `LANTERN_OK`. Ask the user
  before it replaces what the device has (L-9.5-18).
- **`lantern_client_app_backups_open()`** is false on a server that takes no new one, while
  `lantern_client_offers(client, LANTERN_FAMILY_APP_BACKUPS)` still says that those it has can be read and erased, with
  `lantern_client_delete_app_backup()` or, all of a homebrew's, `lantern_client_delete_app_backups()`.
- **In memory**, `lantern_encrypt_app_backup()` and `lantern_decrypt_app_backup()`, for a backup kept elsewhere than
  on a server.
- **What a backup holds** is said only once the user agreed, for this server: `lantern_client_app_backup_parts()` is
  how it asks (`OPTIONAL`, `PROPOSED`, `REQUIRED`, or `NONE`: offer nothing). Where it asks, say that the server will
  read the kinds of data and the app's version, name them (L-9.5-27), and ask again once it asks more than when the
  user answered (L-9.5-29). Then `lantern_client_send_app_backup_told()` with a `lantern_app_backup_told`: `parts`
  being ids of kinds of data (`activity`, `settings`), never a name, a count or a size. At `REQUIRED` nothing leaves
  without them.
- **One part at a time.** `lantern_client_app_backup_reader()` opens the header and the last chunk;
  `lantern_app_backup_reader_read()` then fetches only the chunks that hold the bytes asked for,
  `lantern_app_backup_reader_size()` being all of them. The chunks opened are kept in memory until
  `lantern_app_backup_reader_free()`; free the reader before its client. Where the parts are is the app's format:
  restore one only once its digest, read from inside the backup, matches (L-9.5-25).

### On a server

Since version 32. A server keeps them, for the accounts with the scope `app_backups`, once its owner says so: the
family is off by default.

```c
lantern_app_backup_store* apps = NULL;
lantern_app_backup_store_create_durable(blobs, NULL, NULL, &apps, &error);   /* or _create_memory(), or _create() */
options.accounts         = accounts;
options.app_backups      = apps;                       /* borrowed: it outlives the server */
options.app_backups_mode = LANTERN_APP_BACKUPS_OPEN;   /* the owner's own choice */
```

- **`lantern_server_set_app_backups_mode()`** changes it while the server runs. `CLOSED` takes no new one, while those
  kept are listed, given and erased; `OFF` offers none, and erases nothing.
- **The server checks** that a backup begins with its scheme and its key id, and its Content-Digest; it drops the
  oldest beyond `app_backups_kept` per homebrew, platform and device, and refuses what is above `app_backup_size` or
  `app_backups_total`. Your HTTP server must take a body of `app_backup_size` (8 MiB by default).
- **The store** keeps bytes and entries, and has nothing to open them with: in memory, over a `lantern_blob_store`
  (a blob per backup, so it needs the blobs' `remove`), or your callbacks (`backups`, `archive`, `keep`, `drop` and
  `forget`).
- **An account deleted takes them along**, whatever the mode.
- **What each backup holds** is asked with `options.app_backup_parts` (`LANTERN_APP_BACKUP_PARTS_OPTIONAL`,
  `PROPOSED` or `REQUIRED`), and `lantern_server_set_app_backup_parts()` changes it while the server runs; at `NONE`,
  the default, the server takes none of it and erases what its store kept, at start too. A store of your callbacks
  needs `forget_parts` for the server to ask.

## What survives a restart

The library's own stores are in memory, or kept in a `lantern_blob_store`: named blobs your app reads and writes, in a
folder, on an SD card or in a database. The C++ library's `BlobStore` is the same thing, and the blobs have the same
form: a server may be written again in the other language and keep its own.

```c
lantern_blob_callbacks files = LANTERN_INIT(lantern_blob_callbacks);
files.read = my_read; files.write = my_write; files.append = my_append; files.remove = my_remove;
lantern_blob_store* blobs = NULL;
lantern_blob_store_create(&files, NULL, &blobs, &error);

lantern_account_store_create_durable(blobs, NULL, NULL, &accounts, &error);
lantern_request_store_create_durable(blobs, NULL, NULL, &requests, &error);
lantern_sync_store_create_durable(blobs, NULL, random, 0, NULL, &sync, &error);
lantern_event_log_create_durable(blobs, NULL, NULL, &event_log, &error);
uint8_t secret[32];
lantern_durable_secret(blobs, NULL, random, secret, NULL, &error);

options.accounts = accounts; options.requests = requests; options.sync = sync;
options.events = true; options.event_log = event_log; options.secret = secret;   /* copied */
```

| What | Made by | Since | Needs |
|---|---|---|---|
| The accounts, their devices (a token's SHA-256, never the token) and the invitations | `lantern_account_store_create_durable()` | 36 | |
| The requests for games | `lantern_request_store_create_durable()` | 36 | |
| The sync data, a blob per account | `lantern_sync_store_create_durable()` | 36 | `remove` |
| The journal of the events | `lantern_event_log_create_durable()` | 36 | `append` |
| What the cursors, the `since` tokens and the event ids are sealed with | `lantern_durable_secret()` | 36 | |
| What the devices did, the messages | `lantern_activity_store_create_durable()`, `lantern_message_store_create_durable()` | 27 | `remove` for the messages' images |
| The apps' own backups, the telemetry | `lantern_app_backup_store_create_durable()`, `lantern_telemetry_store_create_durable()` | 32, 35 | `remove` |
| What was signed for when the server is away, a blob more for each list of files | `lantern_offline_store_create_durable()` | 52 | `remove` |

- **A change is written before the call that made it returns**; a write that fails makes the request a 500. An event
  that could not be written fails nothing: only a restart loses it.
- **`write` replaces a blob whole, all or nothing** (another file, then a rename). The blobs hold people's data, the
  invitations' codes and the secret: keep them readable by the server alone. `examples/folder_blobs.h` is a folder of
  files, in plain POSIX.
- **A blob that a later version wrote is never written over**: `_state()` says `LANTERN_DURABLE_NEWER` and every
  change fails (for the sync data, `lantern_sync_store_state()` says it account by account). The event log then goes
  on in memory, and the secret is good for that run alone (`*kept` is false). A blob that is not the library's is an
  error, and is left as it is.
- **An event id goes on after a restart** with `event_log` and the same `secret`: a stream or a long poll gives what was
  missed. `changes` itself answers from your library's journal, which is yours to keep.
- **Not kept**: the pairings under way (ten minutes at most: the device starts again), the nonces of the signed requests,
  and the save backups (§ 9), which are in memory or your callbacks'.

## Deleting an account

`lantern_server_delete_account()`, since version 32, deletes an account from the app's own pages with everything the
server keeps of it, as the administration API does: its devices, requests, saves, sync data, activity, messages,
telemetry, the apps' backups and events. The account store's own `delete_account` callback knows nothing of the other stores. An
account that was deleted straight in your database still has all of that: call it then too, before the name is taken
again; it erases what is left and gives `LANTERN_ABSENT`.

## An example

`examples/read_library.c`, built with the tests, in full: the server's
name, every page of its library by its cursor, and its first app,
downloaded and checked.

```c
/* Reads a Lantern server's library, page by page, and downloads its first
 * app, checked, over libcurl: c/README.md's example.
 *   read_library https://shelf.example.org [TOKEN SEED_HEX] */
#include <lantern/lantern.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static lantern_status write_file(void* user, const uint8_t* bytes, size_t size)
{
    return fwrite(bytes, 1, size, (FILE*)user) == size ? LANTERN_OK : LANTERN_ERROR_STORAGE;
}

/* The server sends the file from its start again */
static lantern_status restart_file(void* user)
{
    return fseek((FILE*)user, 0, SEEK_SET) == 0 ? LANTERN_OK : LANTERN_ERROR_STORAGE;
}

static int report(const char* what, const lantern_error* error)
{
    fprintf(stderr, "%s: %s (%s, HTTP %u, %s)\n", what, error->detail, lantern_status_name(error->status),
        (unsigned)error->http_status, error->code_text);
    return EXIT_FAILURE;
}

static bool seed_of(const char* hex, uint8_t seed[32])
{
    return lantern_digest_from_hex(hex, seed); /* 64 lower-case hex digits, as a digest */
}

int main(int argc, char** argv)
{
    if (argc != 2 && argc != 4)
    {
        fprintf(stderr, "usage: %s ORIGIN [TOKEN SEED_HEX]\n", argv[0]);
        return EXIT_FAILURE;
    }
    if (lantern_version() < LANTERN_C_API_VERSION)
    {
        fprintf(stderr, "liblantern_c is older than its header\n");
        return EXIT_FAILURE;
    }
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_trust* trust         = NULL;
    lantern_transport* transport = NULL;
    lantern_random* random       = NULL;
    lantern_client* client       = NULL;
    lantern_handshake* server    = NULL;
    lantern_apps_page* first     = NULL;
    int status                   = EXIT_FAILURE;

    /* libcurl's TLS, the server's key checked by the trust (SPEC.md 5.3) */
    lantern_curl_options options = LANTERN_INIT(lantern_curl_options);
    if (lantern_trust_create(NULL, &trust, &error) != LANTERN_OK
        || lantern_curl_global_init(&error) != LANTERN_OK)
        goto done;
    options.trust = trust;
    if (lantern_transport_create_curl(&options, NULL, &transport, &error) != LANTERN_OK
        || lantern_random_create_system(NULL, &random, &error) != LANTERN_OK)
        goto done;

    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = argv[1];
    config.user_agent            = "ReadLibrary/1.0";
    config.platform              = "switch";
    config.transport             = transport;
    config.random                = random;
    config.trust                 = trust;
    if (lantern_client_create(&config, &client, &error) != LANTERN_OK)
        goto done;
    if (argc == 4)
    {
        /* A token bound to a device key (SPEC.md 5.4): every request is signed */
        uint8_t seed[32];
        lantern_device_key* key = NULL;
        if (!seed_of(argv[3], seed) || lantern_device_key_from_seed(seed, NULL, &key, &error) != LANTERN_OK)
            goto done;
        const lantern_status set = lantern_client_set_credentials(client, argv[2], key, &error);
        lantern_device_key_free(key); /* the client keeps a copy */
        if (set != LANTERN_OK)
            goto done;
    }

    const lantern_status shake = lantern_client_handshake(client, &server, &error);
    if (shake == LANTERN_ABSENT)
    {
        fprintf(stderr, "a server of a newer protocol: update the app\n");
        goto done;
    }
    if (shake != LANTERN_OK)
        goto done;
    printf("%s\n", lantern_handshake_get_name(server).data);

    /* Every page, by its cursor; the first page is kept for its first app */
    char cursor[512] = "";
    do
    {
        lantern_apps_query query = LANTERN_INIT(lantern_apps_query);
        query.cursor             = cursor;
        lantern_apps_page* page  = NULL;
        if (lantern_client_apps(client, &query, &page, &error) != LANTERN_OK)
            goto done;
        for (size_t i = 0; i < lantern_apps_page_get_items_count(page); ++i)
        {
            const lantern_app* app = lantern_apps_page_get_items_at(page, i);
            printf("  %s (%s)\n", lantern_app_get_name(app).data, lantern_app_get_app_id(app).data);
        }
        snprintf(cursor, sizeof(cursor), "%s", lantern_apps_page_get_next(page).data);
        if (first == NULL)
            first = page;
        else
            lantern_apps_page_free(page);
    } while (cursor[0] != '\0');

    const lantern_app* app = lantern_apps_page_get_items_at(first, 0);
    if (app == NULL)
    {
        status = EXIT_SUCCESS;
        goto done;
    }
    /* The file, its size and SHA-256 as the listing gave them */
    lantern_download_target target = LANTERN_INIT(lantern_download_target);
    target.url                     = lantern_app_get_file(app).data;
    lantern_app_get_size(app, &target.size);
    lantern_app_get_sha256(app, target.sha256);
    FILE* file = fopen("first-app.part", "wb");
    if (file == NULL)
        goto done;
    lantern_download_callbacks callbacks = LANTERN_INIT(lantern_download_callbacks);
    callbacks.user                       = file;
    callbacks.write                      = write_file;
    callbacks.restart                    = restart_file;
    lantern_download_sink* sink          = NULL;
    lantern_download_state* state        = NULL;
    lantern_status got                   = lantern_download_sink_create(&callbacks, NULL, &sink, &error);
    if (got == LANTERN_OK)
        got = lantern_download_state_create(NULL, &state, &error);
    if (got == LANTERN_OK)
        got = lantern_client_download(client, &target, state, sink, &error);
    lantern_download_sink_free(sink);
    lantern_download_state_free(state);
    fclose(file);
    /* Only now, with the SHA-256 checked, is the file the app's */
    if (got == LANTERN_OK && rename("first-app.part", "first-app.bin") == 0)
        status = EXIT_SUCCESS;

done:
    if (status != EXIT_SUCCESS && error.status != LANTERN_OK)
        report("lantern", &error);
    lantern_apps_page_free(first);
    lantern_handshake_free(server);
    lantern_client_free(client);
    lantern_transport_free(transport);
    lantern_random_free(random);
    lantern_trust_free(trust);
    return status;
}
```

Pairing, in short (`lantern_client_start_pairing()`, then
`lantern_client_poll_pairing()` every `lantern_pairing_get_wait()` seconds
until `LANTERN_POLL_PAIRED`, the token and the device key then kept through
the app's `lantern_credential_store`, and `lantern_client_sign_in()` on the
next start), and every other call, are in `tests/integration/`, against
the reference server.

## Tests

- **Unit** (`tests/unit/`, C11, a small harness of their own): every family
  of functions, against a scripted server of callbacks serving the
  specification's examples; the `schema` rule for every document reader
  (absent, newer, an unknown member); `spec/vectors` (signatures byte for
  byte, refused requests with their codes, SPKI fingerprints, paths, and
  draft 0.5's grants, sync-merge, static-layout and encrypted-saves, app-backups, and
  draft 0.7's canonical-json and chunks, draft 0.9's app-requires, the
  peers' peer-pinning and min-system, draft 0.11's consoles and server-icon) written
  as a C header by `tests/support/vectors.py`; an allocator that counts,
  back to zero; structs of an older header; and the mirrors of a grant that
  serve, lie, refuse or show another key (`sources_tests.c`); what slows a
  download, by the vectors, and a server that says later (`transfers_tests.c`).
  Linked once against the shared library (what it exports is enough) and once against the static one.
- **Integration** (`tests/integration/`): the C API against the
  specification's reference server on loopback, started by
  `cpp/tests/integration/run_server.py`, through a transport of callbacks:
  pairing approved by an admin, signed requests and the clock's
  correction, invitations, saves whole and resumable, cheat sets, requests,
  downloads cut and resumed, homebrew, discovery; and draft 0.5's events and
  long polling, a grant and the reference peer's file (refused, then pinned), a mirror, the peer's
  discovery, sync, an encrypted backup sent resumably and opened back, an app's own backup, an
  account deleted, and the library as a static library over HTTP and from
  its folder; and draft 0.7's differential update of the reference library
  (an older package as the seed, the ranges read from the server) and the
  library found at an address; and draft 0.9's variants of one game (the
  format filter, `formats` and `satisfies`, the install decision) against
  the same server and the library as files.
- **The server** (`tests/unit/server_tests.c`): the handshake, the apps and
  their files over a library of callbacks (whole, a range, HEAD, unknown), errors as
  problems, CORS, a failing library and reader, a misuse, and nothing left
  live or released twice; the account and the messages (`account_messages_tests.c`), the C API's client against its
  server in one process, over each kind of store; the apps' own backups (`app_backups_server_tests.c`) and the rich messages (`rich_messages_tests.c`), over each kind too; and **the conformance suite** of the specification
  (`spec/conformance/run.py`) against `examples/demo_server.c`, which must
  reach Lantern Core (`tests/conformance/run_conformance.py`, ctest's
  `c_conformance`).
- **Telemetry** (`tests/unit/telemetry_tests.c`): the specification's vectors, an agreement from the first question to
  the last, what a document may hold, and what never leaves; and on a server (`telemetry_server_tests.c`), over each
  kind of store: sent, read by use, stopped and erased, its owner's settings, the lists of games, a failing store.
- **The static library's generator** (`tests/unit/static_export_tests.c`): a
  library written into a sink of memory, and again over itself, what is
  never written over (a `v1/` no export wrote, a `lantern.json` of a newer
  schema), a package that is missing or lies about its bytes, a failing
  sink, a misuse; and the specification's `run.py --static` over the demo's
  folder (`examples/demo_server.c --export`, in pages of 100 and of 2, a
  second export over the first giving the same files), which must reach
  Lantern Static (ctest's `c_static_export`).
- **The header** compiled alone as C11, C17 and C++23 with every warning,
  and **the ABI** (`tools/abi_dump.py --check`, with the library's exports;
  `tools/abi_compare.py` against the base's build).
- **The bindings**: the Kotlin files compiled and their JVM tests run through
  the JNI library, the Swift package's tests on Linux and macOS, the
  XCFramework built.
- **Fuzzing** (`tests/fuzz/`, libFuzzer, the `fuzz` preset): one target,
  `lantern_c_fuzz_readers`, gives the C functions that read bytes they did
  not write (a digest field, an invitation link, a date, discovery and peer
  datagrams, the six events, a chunk index, a sync time, a wish and an
  installed record) any input; what is read is freed and a chunk index adds
  up. Seeds in `tests/fuzz/corpus/readers`; the `fuzz` job of `c.yml` runs it
  for three minutes. The C++ library's own targets are `cpp/tests/fuzz`.
- ASan and UBSan builds (`asan`, `ubsan` presets), and clang-tidy with
  `.clang-tidy` (`cpp/.clang-tidy`'s checks, the C ABI's arrays aside).

## Not there yet

- What the C++ library leaves for later (DNS-SD, Annex B's retries).
- The server's other slices: the `chunks` and `mirrors` of homebrew packages; a port's `one_of` data groups.
  Until they are there, `lantern_server_*` offers the families listed above, not these.
- The Swift and Kotlin bindings are examples, not packages: an app copies
  the pattern, or a later binding builds on it. Their `LibraryServer` is
  anonymous, over apps in memory: the server's side of the accounts (messages
  written to chosen consoles, the telemetry kept, the rankings made) is in the C
  API alone.

## Layout

| Path | What |
|---|---|
| `include/lantern/lantern.h` | The API; it includes `lantern_documents.h`, generated |
| `src/` | The library, C++ over `cpp/`; `src/generated/` from `tools/gen_c.py` |
| `abi/lantern.abi` | The ABI as kept, from `tools/abi_dump.py` |
| `examples/` | The example above, `download_from_peer.c` (a peer trusted, `min_system` said), and `demo_server.c`, the server over a library of callbacks, which also writes it as a static library (`--export`) and keeps its state in a folder (`--state`, `folder_blobs.h`) |
| `tests/` | Unit, integration and conformance tests, in C (and the Python that runs the suite), and the fuzz target |
| `bindings/swift`, `bindings/kotlin` | The bindings' examples (handshake, icon, a page of apps, account, messages, encrypted saves, sections, downloads from mirrors and while the server is away, a phone that gives its files then, what slows them, telemetry, a small server), tested in CI |
| `tools/abi_compare.py`, `tools/xcframework.sh` | The binary-interface check against the base; the XCFramework's build |
