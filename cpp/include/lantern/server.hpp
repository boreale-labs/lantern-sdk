// The server core (SPEC.md § 17, Lantern Core): what answers a request of
// the protocol's routes, with no HTTP framework and no socket of its own.
// An adapter (adapters/posix/server_posix.hpp for tests and demos, an app's
// own HTTP server) hands `Server::handle()` a ServerRequest, as the framework
// parsed it, and sends the ServerResponse it gets back.
//
// What it serves so far is Lantern Core, read-only, the families that give a
// device its token, the save backups, the requests and the administration:
//
// - the handshake, at /.well-known/lantern and at <base>/v1 (§ 4.2), which
//   lists only the families the server serves (`library`, those the library
//   offers, and `pairing` and `signatures` when it has accounts) and says who
//   calls;
// - the platforms (§ 4.3), the apps' listing with its filters, sorts, pages
//   and cursors (§ 6.2) and what a device is missing (§ 6.3);
// - the files, with `Range` and `Repr-Digest` (§ 6.6);
// - the families a Library offers beside the apps: changes (§ 6.4) with
//   `since` tokens sealed like cursors, sections (§ 6.5), and the titles
//   (§ 7): one, many at once, their changes and their images (`media`);
// - the homebrew (§ 8): the listing with its filters, an entry with its
//   manifests, and the updates of what a device has installed; the packages
//   are files like an app's (§ 6.6);
// - the cheat sets (§ 10): the listing, a set's text, and, for a token with
//   the scope `cheats.write`, writing them when the library takes writes;
// - with an AccountStore (accounts.hpp): Bearer tokens kept as hashes and
//   checked with their scopes (§ 5.1), pairing (§ 5.2: the code, the poll
//   address, the limits per address), the approval page that shows the
//   server's key (§ 5.3), and device-bound tokens, whose requests carry an
//   HTTP message signature checked as § 5.4 says, with the replay window of
//   the injected Clock;
// - with a SaveStore (saves.hpp) and accounts: the save backups of § 9, for
//   the scope `saves`: the listing, a backup's archive and its removal, a
//   save sent in one request, and the resumable upload (open, HEAD for where
//   it stands, PATCH a chunk, DELETE), the whole archive's SHA-256 and every
//   Content-Digest checked, the backups kept per title, the limits in the
//   handshake; and `encrypted_saves` (§ 9.4), a backup encrypted on the
//   device kept as sent, never read. A large body reaches the store piece
//   by piece: an adapter that does not buffer it gives the request a
//   `BodyReader` (see ServerRequest::stream).
// - with an AppBackupStore (app_backups.hpp) and accounts, once the server's
//   owner turns them on (ServerOptions::app_backups_mode): the apps' own
//   backups of § 9.5, for the scope `app_backups`: the listing, sending one,
//   its bytes, erasing one or all of a homebrew's. They are encrypted on the
//   device: the server takes none in clear and cannot read those it has;
// - with a TelemetryStore (telemetry_store.hpp) and accounts, once the
//   server's owner says what it is for (ServerOptions::telemetry_settings):
//   the telemetry of § 5.10, for the scope `account`: an account's entries,
//   sending one, reading it back, stopping a use, a section or all of it;
//   the history, and what goes by itself. The server's own pages read it by
//   use (Server::telemetry()). With the use `rankings`, the games its
//   accounts play, have and download the most, counted once a week, are
//   among the sections of those with an account (§ 6.5, Server::rankings());
// - with a RequestStore (requests.hpp) and accounts: the requests for games of
//   § 11, for the scope `requests`: the account's own, asking (the same open
//   title gives the open request), withdrawing; the admin decides them
//   (below). Server::settle_requests() marks done those whose title has an
//   app now;
// - with an AccountStore that administers (accounts.hpp): the invitations of
//   § 5.5 (a device pairs with one and is approved at once, for the account
//   and the scopes it holds, the number of devices counted, the attempts per
//   address limited), the rating caps of § 5.6 (a capped token does not see
//   the titles, apps, homebrew and cheat sets above its cap, nor their
//   files), and the administration API of § 5.7, for the scope `admin`:
//   accounts, devices, the pairings waiting, the invitations, deleting an
//   account (its backups and requests included) and deciding requests.
// - the validators and caching headers of § 14, errors as problem+json
//   (§ 12), the `schema` rule and the bounds of § 13 on the documents it
//   reads (§ 3.2), and browsers (§ 2.5): CORS for the origins the app
//   allows, preflights, Strict-Transport-Security over HTTPS (§ 2).
//
// - with ServerOptions::events (§ 18): the stream at <base>/v1/events and the
//   long poll `changes?since=&wait=`, one journal of events in memory whose
//   ids are tokens of `changes` (resuming with Last-Event-ID or ?since=, a
//   410 for an id too old), a heartbeat, the streams a token may hold, and
//   each caller told only of what it may read (its scopes, account,
//   platform and rating cap). The server records `request`, `save` and
//   `pairing` events itself, `library` events when the Library tells it
//   (Library::observe(); MemoryLibrary does, Server::library_changed() is
//   for any other) and `shutdown` on Server::shutdown(). The core has no
//   thread and no timer: a stream is an EventStream the adapter steps with
//   its own clock, a long poll a response with `hold_ms` that the adapter
//   waits out (see ServerResponse).
// - with ServerOptions::grant_seed (§ 19.3), the family `peers` of a server:
//   the grant key's public half in the handshake (`peers.key`,
//   `peers.grant_lifetime`) and the grants at <base>/v1/grants/sha256/<hex>,
//   signed for an app or a homebrew package the caller may read. The peers
//   themselves (§ 19.4) are consoles, not servers: PeerGate (peers.hpp). With
//   ServerOptions::sources, a grant names the mirrors that hold the file
//   (§ 19.7, mirrors.hpp). ServerOptions::pace says with a file's bytes what
//   slows them (`Lantern-Pace`, § 6.7, pace.hpp);
// - with a SyncStore (sync_store.hpp) and accounts: the sync of § 20, for the
//   scopes `sync.read` and `sync.write`: the overview with the device's id,
//   the collections `wishes` and `installed` read whole or after a revision
//   (pages, `410` for deletions gone), written item by item by the merge
//   rule with `If-Match`, the generation and the limit of items checked, a
//   device writing its own item of `installed` only, and erasing a
//   collection or all of them. The event `sync` tells the account's devices.
//
// - the maintenance of § 4.4, whenever the server's owner plans one
//   (Server::plan_maintenance()): the handshake says it, the routes of the
//   families it closes answer 503 `maintenance` with when to come back, the
//   files begun before it go on for a while, and the streams of events are
//   told when it begins and ends, by itself or with stop_maintenance();
// - with ServerOptions::deltas (§ 22), the family `deltas`: the chunk index of
//   a file at <base>/v1/chunks/sha256/<hex>, for the apps and homebrew
//   packages a Library gives `chunks` (MemoryLibrary::offer_deltas() writes
//   them once per file); the chunks themselves are ranges of the file;
// - with an OfflineStore (offline_store.hpp), accounts and a grant key, the
//   family `offline` of § 27: the permits that let a mirror or a console
//   nearby give a device its games while this server is away, the list each
//   one stands for, what was withdrawn, compared at each request of the family
//   with what each device may read now, and the cards of the consoles that
//   share when the server's owner lets them;
//
// Approving a pairing is the app's, or an admin's: the app's own page, once
// the user is signed in there, calls Server::approve_pairing(); an admin app
// uses the administration API. A family that is not offered is a route the
// server does not have (404), and the handshake says so (`features`). Its announcement on the LAN is
// announce.hpp's. JSON is sent as it is written, never compressed (§ 2.1 asks a server to, as a SHOULD).
//
// A Server keeps nothing that a request changes but what the AccountStore
// keeps, the replay window and the limits per address, which it guards
// itself: handle() may be called from several threads when the Library's and
// the AccountStore's methods can be. The one that deletes an account (§ 5.7)
// waits for the requests being handled in the others, which may be writing for
// it, then erases what the account had; it never waits for a client.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/accounts.hpp>
#include <lantern/activity.hpp>
#include <lantern/app_backup_parts.hpp>
#include <lantern/chunks.hpp>
#include <lantern/device_key.hpp>
#include <lantern/error.hpp>
#include <lantern/http_signature.hpp>
#include <lantern/memory.hpp>
#include <lantern/messages.hpp>
#include <lantern/offline_store.hpp>
#include <lantern/persist.hpp>
#include <lantern/rankings.hpp>
#include <lantern/sha256.hpp>
#include <lantern/telemetry_store.hpp>
#include <lantern/transport.hpp>
#include <lantern/types.hpp>

namespace lantern
{

class SaveStore;
class AppBackupStore;
class GroupStore;
class RequestStore;
class FileLine;
class PaceTeller;
class SourceNamer;
class SyncStore;

// A request, as the adapter hands it over. It only looks at what the
// adapter owns: every view stays valid while handle() runs.
struct QueryParam
{
    std::string_view name; // percent-decoded, "+" a space
    std::string_view value;
};

// A request's body, read from where the adapter keeps it (a socket, a file)
// piece by piece, for the routes that take bodies too large to buffer.
class BodyReader
{
  public:
    BodyReader()                             = default;
    BodyReader(const BodyReader&)            = default;
    BodyReader(BodyReader&&)                 = default;
    BodyReader& operator=(const BodyReader&) = default;
    BodyReader& operator=(BodyReader&&)      = default;
    virtual ~BodyReader()                    = default;

    // Fills `buffer` with the next bytes, as many as are there now: the bytes
    // read, 0 at the body's end. An error (the connection was cut) ends the request.
    [[nodiscard]] virtual Result<std::size_t> read(std::span<std::byte> buffer) = 0;
};

struct ServerRequest
{
    std::string_view method; // upper case: "GET"
    std::string_view path; // percent-decoded, without the query
    // The query's parameters in the order they were sent, a name given
    // twice twice (§ 2.4: a 400); empty values are read as absent.
    std::span<const QueryParam> query;
    std::span<const Header> headers;
    std::span<const std::byte> body; // read only for the routes that take one
    // A body the adapter did not buffer: `body` is then empty, `stream_length`
    // bytes (Content-Length) are to be read from `stream`, which the server
    // reads only on the routes that take a body of that size (the save
    // uploads of § 9.2 and § 9.3, an app's backup of § 9.5, telemetry) and answers 413 on every other;
    // nothing read, the adapter closes the connection after the answer. Null: the body is `body`.
    BodyReader* stream          = nullptr;
    std::uint64_t stream_length = 0;
    std::string_view scheme; // "https" or "http", the one the request came by; empty: ServerOptions::scheme
    std::string_view target; // the request target as sent, path and query
    // The caller's address, as text: the connection's. Behind a reverse proxy that is the proxy's: name it in
    // ServerOptions::trusted_proxies, or give here the address it vouches for.
    std::string_view remote;
    // `remote` is known to be a proxy's, which many clients share: it has no share of the nonces of its own
    // (ServerOptions::nonce_network_limit) and is not told of mirrors at private addresses. The server
    // sees by itself that a proxy is one when it is named, or local and sends X-Forwarded-For or Forwarded.
    bool remote_shared = false;
    // For a request the server held (ServerResponse::hold_ms), which the
    // adapter calls handle() with again, unchanged: `resumed` is true (the
    // signature of the first call was checked, and its nonce taken once) and
    // `waited_ms` the milliseconds it has been held so far. Never set from
    // what a client sent.
    bool resumed            = false;
    std::uint64_t waited_ms = 0;

    // The first header of that name (compared ignoring case).
    [[nodiscard]] std::optional<std::string_view> header(std::string_view name) const noexcept;
    // The first parameter of that name with a value.
    [[nodiscard]] std::optional<std::string_view> param(std::string_view name) const noexcept;
    // The body's size in bytes, buffered or not.
    [[nodiscard]] std::uint64_t body_size() const noexcept
    {
        return stream != nullptr ? stream_length : static_cast<std::uint64_t>(body.size());
    }
};

// A request target split: the path, then the query's parameters, each
// percent-decoded (the query's "+" is a space). Refused (Category::invalid_response)
// for a target that is not a path, or a path or a parameter with a bad escape
// or a control character: an adapter answers 400.
struct ParsedTarget
{
    using allocator_type = Allocator;

    String path;
    Vector<std::pair<String, String>> query;

    ParsedTarget()
        : ParsedTarget(allocator_type {})
    {
    }
    explicit ParsedTarget(const allocator_type& allocator)
        : path(allocator)
        , query(allocator)
    {
    }
};

[[nodiscard]] Result<ParsedTarget> parse_target(std::string_view target, const Allocator& allocator = {});

// A response's headers, in the order they were set, names as written.
class ResponseHeaders
{
  public:
    using allocator_type = Allocator;

    ResponseHeaders()
        : ResponseHeaders(allocator_type {})
    {
    }
    explicit ResponseHeaders(const allocator_type& allocator)
        : entries_(allocator)
    {
    }

    // Sets the header, replacing those of that name (ignoring case).
    void set(std::string_view name, std::string_view value);
    // Adds one, keeping those of that name.
    void add(std::string_view name, std::string_view value);
    void erase(std::string_view name);
    [[nodiscard]] std::optional<std::string_view> get(std::string_view name) const noexcept;
    [[nodiscard]] const Vector<std::pair<String, String>>& entries() const noexcept { return entries_; }

  private:
    Vector<std::pair<String, String>> entries_;
};

// Reads a file's bytes where they are (a drive, a card, memory), so that a
// large file is never held whole.
class FileReader
{
  public:
    FileReader()                             = default;
    FileReader(const FileReader&)            = default;
    FileReader(FileReader&&)                 = default;
    FileReader& operator=(const FileReader&) = default;
    FileReader& operator=(FileReader&&)      = default;
    virtual ~FileReader()                    = default;

    // Fills `buffer` from `offset` on, as far as the file goes: the bytes
    // read, fewer than asked only at the file's end (0 beyond it).
    [[nodiscard]] virtual Result<std::size_t> read(std::uint64_t offset, std::span<std::byte> buffer) = 0;
};

// A file in memory, for the files that are small and for the tests.
class MemoryFileReader final : public FileReader
{
  public:
    MemoryFileReader(std::span<const std::byte> bytes, const Allocator& allocator)
        : bytes_(bytes.begin(), bytes.end(), allocator)
    {
    }

    [[nodiscard]] Result<std::size_t> read(std::uint64_t offset, std::span<std::byte> buffer) override;
    [[nodiscard]] std::span<const std::byte> bytes() const noexcept { return bytes_; }

  private:
    Vector<std::byte> bytes_;
};

// A file the library serves: its size and SHA-256 are known beforehand (a
// server hashes a file before it lists it, § 6.1).
struct LibraryFile
{
    using allocator_type = Allocator;

    std::uint64_t size = 0;
    Digest sha256 {};
    String content_type;
    std::shared_ptr<FileReader> reader;

    LibraryFile()
        : LibraryFile(allocator_type {})
    {
    }
    explicit LibraryFile(const allocator_type& allocator)
        : content_type("application/octet-stream", allocator)
    {
    }
};

// What the listing of apps may be narrowed by (§ 6.2); empty: not narrowed.
// The server applies every one itself, so a library may ignore them.
struct AppsFilter
{
    std::string_view platform;
    std::string_view type;
    std::string_view format;
    std::string_view title_id;
    std::string_view q; // a part of the name, ignoring case
};

// Where a journal stands (§ 6.4): the epoch changes when the journal starts
// over (a token of another epoch is too old), positions grow with each
// change, and `oldest` is the oldest position it still answers from.
struct JournalPosition
{
    using allocator_type = Allocator;

    String epoch;
    std::uint64_t position = 0;
    std::uint64_t oldest   = 0;

    JournalPosition()
        : JournalPosition(allocator_type {})
    {
    }
    explicit JournalPosition(const allocator_type& allocator)
        : epoch(allocator)
    {
    }
};

// What changed in the apps since a position (§ 6.4): the apps added and
// still there, and the ids of those removed.
struct AppChanges
{
    using allocator_type = Allocator;

    Vector<App> added;
    Vector<String> removed;

    AppChanges()
        : AppChanges(allocator_type {})
    {
    }
    explicit AppChanges(const allocator_type& allocator)
        : added(allocator)
        , removed(allocator)
    {
    }
};

// What changed in the titles since a position (§ 7.3): the titles added or
// changed, those removed, and whether the journal gives only a part of them
// (`more`: the client asks again with the new token).
struct TitleDelta
{
    using allocator_type = Allocator;

    Vector<Title> titles;
    Vector<RemovedTitle> removed;
    bool more = false;
    // With `more`: the journal position this part reaches, which the server seals into the
    // `since` it gives (the client asks again from there). Without it, `since` is the journal's position now.
    std::uint64_t through = 0;

    TitleDelta()
        : TitleDelta(allocator_type {})
    {
    }
    explicit TitleDelta(const allocator_type& allocator)
        : titles(allocator)
        , removed(allocator)
    {
    }
};

// A library's change journal, for <base>/v1/changes and
// <base>/v1/titles/changes (§ 6.4, § 7.3). The server seals its positions
// into the `since` tokens it gives.
class Journal
{
  public:
    Journal()                          = default;
    Journal(const Journal&)            = default;
    Journal(Journal&&)                 = default;
    Journal& operator=(const Journal&) = default;
    Journal& operator=(Journal&&)      = default;
    virtual ~Journal()                 = default;

    [[nodiscard]] virtual Result<JournalPosition> position(const Allocator& allocator) = 0;
    // `platform` empty: every platform.
    [[nodiscard]] virtual Result<AppChanges> app_changes(
        std::uint64_t after, std::string_view platform, const Allocator& allocator)
        = 0;
    // `languages`: the request's Accept-Language, as written (empty: none).
    [[nodiscard]] virtual Result<TitleDelta> title_changes(std::uint64_t after, std::string_view platform,
        std::string_view languages, const Allocator& allocator)
        = 0;
};

// What changed in a library, for the event `library` (§ 18.2): the family
// (`apps`, `titles`, `homebrew` or `cheats`), the platform, and what a rating
// cap reads it by: its title (apps, titles and cheat sets), or its own
// ratings (homebrew). A caller gets the event only for the changes it may see.
struct LibraryChange
{
    std::string_view family;
    std::string_view platform;
    std::string_view title_id; // empty: none
    // The ratings a cap reads when there is no title (homebrew); null: read by the title.
    const Vector<Rating>* ratings = nullptr;
};

// Told by a Library that its content changed. The server registers itself
// when it offers events (ServerOptions::events); it may be called from any
// thread the library changes on, and must not be called back from.
class LibraryObserver
{
  public:
    LibraryObserver()                                  = default;
    LibraryObserver(const LibraryObserver&)            = default;
    LibraryObserver(LibraryObserver&&)                 = default;
    LibraryObserver& operator=(const LibraryObserver&) = default;
    LibraryObserver& operator=(LibraryObserver&&)      = default;
    virtual ~LibraryObserver()                         = default;

    virtual void library_changed(std::span<const LibraryChange> changes) = 0;
};

// What a server serves. Every method is called per request: answer with
// what is there now (a database query, a folder scanned and kept...). The
// families beyond the apps (titles, sections, changes, homebrew, cheats) are
// offered when the library says so: by default it offers none.
class Library
{
  public:
    Library()                          = default;
    Library(const Library&)            = default;
    Library(Library&&)                 = default;
    Library& operator=(const Library&) = default;
    Library& operator=(Library&&)      = default;
    virtual ~Library()                 = default;

    // The platforms the library has something for (§ 4.3), served ones
    // only (not `web`), each once.
    [[nodiscard]] virtual Result<Vector<String>> platforms(const Allocator& allocator) = 0;
    // The apps, every variant of every game: at least those `filter` keeps.
    // Each app's `file` is a path of the server, <base>/v1/files/<name>.
    [[nodiscard]] virtual Result<Vector<App>> apps(const AppsFilter& filter, const Allocator& allocator) = 0;
    // The file of <base>/v1/files/<name>: an app's package. Nothing for a
    // name it does not have.
    [[nodiscard]] virtual Result<std::optional<LibraryFile>> file(
        std::string_view name, const Allocator& allocator)
        = 0;

    // Titles (§ 7), the family `titles`: offered when this is true.
    [[nodiscard]] virtual bool offers_titles() { return false; }
    // Every title, its texts in the best of `languages` it has (the request's
    // Accept-Language as written, or empty). The server narrows them by
    // platform and id itself.
    [[nodiscard]] virtual Result<Vector<Title>> titles(
        std::string_view /*languages*/, const Allocator& allocator)
    {
        return Vector<Title>(allocator);
    }
    // The image of <base>/v1/media/<name> that a title shows: nothing for a
    // name it does not have.
    [[nodiscard]] virtual Result<std::optional<LibraryFile>> media(
        std::string_view /*name*/, const Allocator& /*allocator*/)
    {
        return std::optional<LibraryFile> {};
    }

    // Whether there is a library of games (§ 6): false for a server with no library, which keeps saves or
    // serves homebrew and holds no game. The handshake then gives `library`, `changes` and `sections` at 0
    // and their routes answer 404. The files of its homebrew are still served, with their line, grants and
    // permits: give no app from apps() nor an app's file from file() then.
    [[nodiscard]] virtual bool has_library() { return true; }

    // Sections (§ 6.5), the family `sections`: offered when this is true.
    [[nodiscard]] virtual bool offers_sections() { return false; }
    // Every shelf the library curates, its title in the best of `languages`.
    // The server leaves out the apps a caller does not see (another platform)
    // and the shelves left empty. A ranking (ranking_of()) is not a shelf to give here, and is left out: the
    // server makes its own (TelemetryUse::rankings), from the accounts that agreed to it (L-5.10-57).
    [[nodiscard]] virtual Result<Vector<Section>> sections(
        std::string_view /*languages*/, const Allocator& allocator)
    {
        return Vector<Section>(allocator);
    }

    // Homebrew (§ 8), the family `homebrew`: offered when this is true. The
    // packages are files, served by file() like an app's.
    [[nodiscard]] virtual bool offers_homebrew() { return false; }
    // Every entry with the manifests of its packages (the server leaves them
    // out of listings), its texts in the best of `languages`. The server
    // narrows them by platform, kind, genre and name itself, and reads a
    // kind it does not know as `app` (§ 8.1).
    [[nodiscard]] virtual Result<Vector<Homebrew>> homebrew(
        std::string_view /*languages*/, const Allocator& allocator)
    {
        return Vector<Homebrew>(allocator);
    }

    // Cheat sets (§ 10), the family `cheats`: offered when this is true.
    [[nodiscard]] virtual bool offers_cheats() { return false; }
    // Every set, whatever its platform and title.
    [[nodiscard]] virtual Result<Vector<CheatSet>> cheats(const Allocator& allocator)
    {
        return Vector<CheatSet>(allocator);
    }
    // The text of <base>/v1/cheats/<id>: nothing for an id it does not have.
    [[nodiscard]] virtual Result<std::optional<LibraryFile>> cheat_file(
        std::string_view /*id*/, const Allocator& /*allocator*/)
    {
        return std::optional<LibraryFile> {};
    }
    // Whether clients may write sets (POST, PUT and DELETE, with the scope
    // `cheats.write`); a server that does not answers 405 (§ 10).
    [[nodiscard]] virtual bool writes_cheats() { return false; }
    // Keeps `set` (the server has checked it, § 10 and Annex A; `source` is
    // never empty) under a new id, or, when `replacing` is not empty, as the
    // text and note of that set. The set it answers has the id, `size`,
    // `sha256` and `updated` of what is kept.
    [[nodiscard]] virtual Result<CheatSet> write_cheat(
        const CheatWrite& /*set*/, std::string_view /*replacing*/, const Allocator& /*allocator*/)
    {
        return fail(Category::unsupported, "this library takes no cheat set");
    }
    // Forgets the set of that id; false when there is none.
    [[nodiscard]] virtual Result<bool> delete_cheat(std::string_view /*id*/)
    {
        return fail(Category::unsupported, "this library takes no cheat set");
    }

    // The chunk index (§ 22.1) of the file whose SHA-256 is `file_sha256`, in canonical JSON: the bytes that
    // the `chunks` of the app or package gives (the `size` and `sha256` of the returned file are those of the
    // index). Nothing for a file it has no index for. Only asked when ServerOptions::deltas is set, for a
    // file the caller may read.
    [[nodiscard]] virtual Result<std::optional<LibraryFile>> chunk_index(
        const Digest& /*file_sha256*/, const Allocator& /*allocator*/)
    {
        return std::optional<LibraryFile> {};
    }

    // The change journal (§ 6.4): the family `changes` is offered when there
    // is one, and /v1/titles/changes answers 410 to any token when there is
    // none. It must outlive the server.
    [[nodiscard]] virtual Journal* journal() { return nullptr; }

    // Who is told of the changes the library makes by itself (§ 18.2); null
    // for none. A library that never changes by itself, or whose app calls
    // Server::library_changed(), ignores it.
    virtual void observe(LibraryObserver* /*observer*/) { }
};

// An app a MemoryLibrary is given: its identity (§ 6.1). The library fills
// `id`, `size`, `sha256` and `file` from the package's bytes.
struct AppDraft
{
    std::string_view platform;
    std::string_view title_id;
    std::string_view app_id;
    std::string_view type;
    std::uint64_t version_code = 0;
    std::string_view version_name;
    std::string_view name;
    std::string_view format;
    std::string_view added; // a UTC time: 2026-10-10T12:00:00Z
    std::span<const std::string_view> requires_; // the tokens a device must provide, 8 at most
    std::span<const AppInclude> includes; // the versions it contains, 16 at most
    std::span<const std::string_view> mirrors; // other addresses of its bytes, 8 at most (§ 19.2)
    // The consoles of the platform the package itself states it is made for (`switch2`, Annex A.1), where the
    // profile names several: never guessed from a name or a missing mark (§ 6.1). package_consoles() reads
    // what an executable or an archive states.
    std::span<const std::string_view> consoles;
};

// How a MemoryLibrary writes chunk indexes (§ 22.1).
struct ChunkingOptions
{
    // The chunker's size (§ 22.2): a power of two from 65,536 to 4,194,304; 0 chooses, for each file, the
    // smallest that keeps its chunks about 16,384 at most (cdc_size_for()).
    std::uint64_t chunker_size = 0;
    // A file below this many bytes gets no `chunks` (a small one gains nothing).
    std::uint64_t min_file_size = std::uint64_t { 1 } << 20U;
    // Chunker::fixed: `lantern-fixed-1` (§ 22.4), chunks of `chunker_size` bytes (0: 4 MiB), cheaper to make:
    // enough to check what a mirror sends, while an update finds little of what a device already holds.
    Chunker chunker = Chunker::cdc;
};

// A Library held in memory: a reference to read, the base of tests and
// demos. It refuses an app that breaks § 6.1 or its platform's profile
// (Annex A), a title that breaks § 7.1, a homebrew that breaks § 8 and a
// cheat set that breaks § 10. It serves the apps; the titles, the sections,
// the homebrew, the cheat sets and the journal only once it is told to
// (offer_titles(), add_title(), add_section(), add_homebrew(), add_cheat(),
// keep_journal(): call the last before the first change, which is all a
// journal knows). Not thread-safe while anything is being added; the server
// calls its cheat methods one at a time.
class MemoryLibrary final : public Library, public Journal
{
  public:
    // `base`: the server's, "/api/lantern": the `file` of each app is
    // <base>/v1/files/<name>.
    explicit MemoryLibrary(std::string_view base = "/api/lantern", const Allocator& allocator = {});

    // Serves the package `content` as an app. Its id comes from what
    // identifies it (platform, app_id, version_code, format, requires, consoles), so
    // that the same call gives the same app.
    [[nodiscard]] Result<App> add_app(const AppDraft& draft, std::span<const std::byte> content);
    // Stops serving the app of that id; false when there is none.
    bool remove_app(std::string_view id);
    [[nodiscard]] std::size_t size() const noexcept { return apps_.size(); }

    // Gives `chunks` (§ 22.1) to the apps and homebrew packages added from now on whose file is large enough,
    // and keeps their indexes, each written once. Call it before adding them, and set ServerOptions::deltas
    // so that the server serves the indexes and says so. Refuses a chunker's size that is not 0 or one of §
    // 22.2's.
    [[nodiscard]] Result<void> offer_deltas(const ChunkingOptions& options = {});

    // Keeps a change journal of the last `keep` changes (1 to 1,000,000):
    // the family `changes`.
    [[nodiscard]] Result<void> keep_journal(std::size_t keep = 10000);
    // Gives at most `titles` titles, and removed titles together, to one answer of `titles/changes` (§ 7.3,
    // `more`); 0 (the default): all of them. Call it before the first change.
    void limit_title_changes(std::size_t titles) noexcept { title_changes_limit_ = titles; }

    // The family `titles`, with no title yet (add_title() offers it too).
    void offer_titles() noexcept { titles_offered_ = true; }
    // Serves the title; one of that platform and id is replaced. It refuses
    // what § 7.1 or Annex A do not allow.
    [[nodiscard]] Result<Title> add_title(const Title& title);
    // False when there is none of that platform and id.
    bool remove_title(std::string_view platform, std::string_view title_id);
    // Serves an image on this server's origin, by its content: `extension` is
    // png, jpg, webp or gif. The Image it gives (url, sha256) goes into a
    // title; the caller adds its width and height.
    [[nodiscard]] Result<Image> add_media(std::span<const std::byte> content, std::string_view extension);

    // A shelf (§ 6.5): its id, its title and its apps' ids in order; one of
    // that id is replaced. Offers the family `sections`.
    [[nodiscard]] Result<Section> add_section(
        std::string_view id, std::string_view title, std::span<const std::string_view> apps);
    // False when there is none of that id.
    bool remove_section(std::string_view id);

    // A library of no game (see Library::has_library()): add no app to it.
    void without_library() noexcept { has_library_ = false; }
    [[nodiscard]] bool has_library() override { return has_library_; }

    // The family `homebrew`, with no entry yet (add_homebrew() offers it too).
    void offer_homebrew() noexcept { homebrew_offered_ = true; }
    // Serves the entry; one of that platform and id is replaced. `contents`
    // holds the bytes of `entry.package`, then of each of `entry.packages`,
    // then of each of `entry.console_packages`.
    // Each package has the `size` and `sha256` of its bytes (they are
    // signed, § 8.4) and the `manifest_sha256` of its manifest; the library
    // gives it the `file` it serves it at. It refuses what § 8 or Annex A do
    // not allow: paths, roots, architectures, a signature that does not
    // verify (or by several keys), a port's data, requirements.
    [[nodiscard]] Result<Homebrew> add_homebrew(
        const Homebrew& entry, std::span<const std::span<const std::byte>> contents);
    // False when there is none of that platform and id.
    bool remove_homebrew(std::string_view platform, std::string_view id);

    // The family `cheats`, with no set yet (add_cheat() offers it too).
    void offer_cheats() noexcept { cheats_offered_ = true; }
    // Takes writes from clients with the scope `cheats.write` (§ 10).
    void accept_cheat_writes(bool accept = true) noexcept { cheat_writes_ = accept; }
    // Serves a set from its text; `set.source` empty is "Lantern". One of the
    // same platform, title, build and source is replaced. It refuses what
    // § 10 and the platform's profile (Annex A) do not allow.
    [[nodiscard]] Result<CheatSet> add_cheat(const CheatWrite& set);
    // False when there is none of that id.
    bool remove_cheat(std::string_view id);

    [[nodiscard]] Result<Vector<String>> platforms(const Allocator& allocator) override;
    [[nodiscard]] Result<Vector<App>> apps(const AppsFilter& filter, const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<LibraryFile>> file(
        std::string_view name, const Allocator& allocator) override;
    [[nodiscard]] bool offers_titles() override { return titles_offered_; }
    [[nodiscard]] Result<Vector<Title>> titles(
        std::string_view languages, const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<LibraryFile>> media(
        std::string_view name, const Allocator& allocator) override;
    [[nodiscard]] bool offers_sections() override { return sections_offered_; }
    [[nodiscard]] Result<Vector<Section>> sections(
        std::string_view languages, const Allocator& allocator) override;
    [[nodiscard]] bool offers_homebrew() override { return homebrew_offered_; }
    [[nodiscard]] Result<Vector<Homebrew>> homebrew(
        std::string_view languages, const Allocator& allocator) override;
    [[nodiscard]] bool offers_cheats() override { return cheats_offered_; }
    [[nodiscard]] Result<Vector<CheatSet>> cheats(const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<LibraryFile>> cheat_file(
        std::string_view id, const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<LibraryFile>> chunk_index(
        const Digest& file_sha256, const Allocator& allocator) override;
    [[nodiscard]] bool writes_cheats() override { return cheat_writes_; }
    [[nodiscard]] Result<CheatSet> write_cheat(
        const CheatWrite& set, std::string_view replacing, const Allocator& allocator) override;
    [[nodiscard]] Result<bool> delete_cheat(std::string_view id) override;
    [[nodiscard]] Journal* journal() override { return keep_ > 0 ? this : nullptr; }
    // Tells the observer of each app, title, homebrew entry and cheat set added or removed.
    void observe(LibraryObserver* observer) override { observer_ = observer; }

    [[nodiscard]] Result<JournalPosition> position(const Allocator& allocator) override;
    [[nodiscard]] Result<AppChanges> app_changes(
        std::uint64_t after, std::string_view platform, const Allocator& allocator) override;
    [[nodiscard]] Result<TitleDelta> title_changes(std::uint64_t after, std::string_view platform,
        std::string_view languages, const Allocator& allocator) override;

  private:
    struct Stored
    {
        String name;
        Digest sha256 {};
        std::shared_ptr<MemoryFileReader> reader;
        String content_type;
    };

    // One change: an app added or removed, or a title put or removed.
    struct Entry
    {
        using allocator_type = Allocator;

        enum class Kind : std::uint8_t
        {
            app_added,
            app_removed,
            title,
        };
        std::uint64_t position = 0;
        Kind kind              = Kind::title;
        String platform;
        String key; // the app's id, the title's title_id

        explicit Entry(const allocator_type& allocator)
            : platform(allocator)
            , key(allocator)
        {
        }
        Entry(const Entry& other, const allocator_type& allocator)
            : position(other.position)
            , kind(other.kind)
            , platform(other.platform, allocator)
            , key(other.key, allocator)
        {
        }
        Entry(Entry&& other, const allocator_type& allocator)
            : position(other.position)
            , kind(other.kind)
            , platform(std::move(other.platform), allocator)
            , key(std::move(other.key), allocator)
        {
        }
        Entry(const Entry&)            = default;
        Entry(Entry&&)                 = default;
        Entry& operator=(const Entry&) = default;
        Entry& operator=(Entry&&)      = default;
        ~Entry()                       = default;
    };

    void record(Entry::Kind kind, std::string_view platform, std::string_view key);
    void notify(std::string_view family, std::string_view platform, std::string_view title_id,
        const Vector<Rating>* ratings = nullptr) const;
    // Serves `content` as a file of this library, once; the address it is served at.
    String keep_file(std::span<const std::byte> content, const Digest& sha256);
    // Whether an app or a package of a homebrew is served from that file.
    [[nodiscard]] bool uses_file(std::string_view name) const;
    // Stops serving the files only `gone` used.
    void drop_unused_files(const Homebrew& gone);
    // The `chunks` of a file of `content`, with its index kept; nothing when the file is too small or deltas
    // are not offered.
    [[nodiscard]] Result<std::optional<AppChunks>> chunks_of(
        std::span<const std::byte> content, const Digest& sha256);
    // Forgets the indexes of the files that no app and no package uses.
    void prune_indexes();
    [[nodiscard]] Result<CheatSet> put_cheat(const CheatWrite& given, std::string_view replacing);
    [[nodiscard]] bool has_app(std::string_view id) const noexcept;
    [[nodiscard]] const Title* find_title(
        std::string_view platform, std::string_view title_id) const noexcept;

    Allocator allocator_;
    String base_;
    Vector<App> apps_;
    Vector<Stored> files_;
    Vector<Stored> media_;
    Vector<Title> titles_;
    Vector<Section> sections_;
    Vector<Homebrew> homebrew_;
    Vector<CheatSet> cheats_;
    Vector<Stored> cheat_files_;
    // Chunk indexes (§ 22.1), by the SHA-256 of their file (`name`, 64 hex digits)
    Vector<Stored> indexes_;
    bool deltas_offered_ = false;
    ChunkingOptions deltas_;
    bool has_library_      = true;
    bool titles_offered_   = false;
    bool sections_offered_ = false;
    bool homebrew_offered_ = false;
    bool cheats_offered_   = false;
    bool cheat_writes_     = false;
    // The journal, kept when `keep_` is above 0
    std::size_t keep_                = 0;
    std::size_t title_changes_limit_ = 0;
    String epoch_;
    Vector<Entry> entries_;
    std::uint64_t sequence_    = 0;
    std::uint64_t floor_       = 0;
    LibraryObserver* observer_ = nullptr;
};

// An event stream (§ 18.1) an adapter sends, a step at a time: the core has
// no thread and no timer, the adapter keeps the clock.
class EventStream
{
  public:
    EventStream()                              = default;
    EventStream(const EventStream&)            = delete;
    EventStream& operator=(const EventStream&) = delete;
    EventStream(EventStream&&)                 = delete;
    EventStream& operator=(EventStream&&)      = delete;
    // Frees the stream's slot (§ 18.4): drop it when the client leaves.
    virtual ~EventStream() = default;

    // Appends to `out` what the stream says at `now_ms`, a count of
    // milliseconds from a steady clock of the adapter's (any origin, never
    // going back). The first step gives `retry`, `ready` and the events
    // after the id the client came with; then events as they are recorded,
    // and a comment before `heartbeat` seconds of silence (at four fifths
    // of them). False once the
    // stream is over (the server stops, the token no longer holds, the
    // stream's hour is up): `out` then holds its last bytes, and the adapter
    // closes the connection. Call it again within a tenth of a heartbeat at
    // most, or the comment comes too late (L-18.1-6); every few tens of
    // milliseconds gives events in good time.
    [[nodiscard]] virtual bool step(std::uint64_t now_ms, String& out) = 0;
};

struct ServerFile
{
    std::shared_ptr<FileReader> reader;
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
};

// The answer, for the adapter to send. `Content-Length` is always among
// the headers, HEAD's and 304's included (whose body is empty), but for a
// stream's; `Date` and the connection's own headers are the adapter's. A file
// is read by the adapter from `file->reader`, `file->length` bytes from
// `file->offset`, never held whole.
//
// With the events of ServerOptions::events, two more cases are the adapter's:
//
// - `stream` is set (status 200, no Content-Length, no body): after the
//   head, the adapter calls stream->step() as often as its clock lets it and
//   writes what it appends, until it gives false or the client leaves, then
//   closes the connection and drops the stream.
// - `hold_ms` is not 0 (a long poll, § 18.3, with nothing to say yet): it is
//   not an answer. The adapter holds the request until Server::event_mark()
//   is not `hold_mark` any more, or `hold_ms` milliseconds have passed, then
//   calls handle() again with the same request, `resumed` and
//   ServerRequest::waited_ms the time held; the new response may hold again.
struct ServerResponse
{
    using allocator_type = Allocator;

    std::uint16_t status = 200;
    ResponseHeaders headers;
    String body;
    std::optional<ServerFile> file;
    std::shared_ptr<EventStream> stream;
    std::uint32_t hold_ms   = 0;
    std::uint64_t hold_mark = 0;
    // What the server needs kept for as long as the response is: a held long poll's place among the streams
    // (§ 18.4). The adapter keeps the response while it holds it, and drops it with the answer.
    std::shared_ptr<const void> keep;

    ServerResponse()
        : ServerResponse(allocator_type {})
    {
    }
    explicit ServerResponse(const allocator_type& allocator)
        : headers(allocator)
        , body(allocator)
    {
    }
};

// "OK", "Not Found"...: the reason phrase of a status.
[[nodiscard]] std::string_view status_text(std::uint16_t status) noexcept;

// An error as problem+json (§ 12) with no request to look at: for an
// adapter that cannot read the request (a malformed head, a body beyond its
// limit). `code` is § 12's: the status gives the others.
[[nodiscard]] ServerResponse problem_response(
    std::uint16_t status, Code code, std::string_view detail, const Allocator& allocator = {});

// The limits of the saves (§ 4.2, § 9), the handshake's `limits.save_body`,
// `save_size`, `saves_kept_per_title` and `saves_total_size`, and an upload's `chunk_size`.
struct SaveLimits
{
    // The largest save sent in one request.
    std::uint64_t body = std::uint64_t { 8 } << 20U;
    // The largest save at all (an upload's `size`).
    std::uint64_t size = std::uint64_t { 1 } << 30U;
    // The backups kept per title, platform and account; the oldest beyond are dropped. With a store that
    // keeps lineage (§ 9.6), never a head nor a device's newest.
    std::uint32_t kept = 10;
    // An upload's chunk_size.
    std::uint64_t chunk = std::uint64_t { 1 } << 20U;
    // How long an upload may take before it is gone.
    std::uint32_t upload_hours = 24;
    // The uploads one account holds open at once, and the bytes they announce (their `size`) together;
    // past either, opening another is a 429 until one is finished, dropped or expired. A single upload
    // above `upload_bytes` is a 413. A 1 GiB `size` costs nothing to announce, so the memory or the disk
    // an open upload may take is bounded by these, not by what the client sends.
    std::uint32_t uploads_per_account = 8;
    std::uint64_t upload_bytes        = std::uint64_t { 4 } << 30U;
    // The uploads open on the whole server, accounts together.
    std::uint32_t uploads_total = 256;
    // The bytes an account's backups take in all (§ 9.6), `size` at least (a smaller value counts as
    // `size`): beyond, a 413, and nothing is dropped to make room.
    std::uint64_t total = std::uint64_t { 2 } << 30U;
};

// What the server's owner says of the apps' own backups (§ 9.5).
enum class AppBackupsMode : std::uint8_t
{
    off, // the family is at 0; what is kept stays, and is given to nobody
    open,
    closed, // no new one; those kept are listed, given and erased
};

// The level the server's owner gives a service that may be required (§ 5.12). Disabled is no level of its
// own: that is the family at 0.
enum class ServiceLevel : std::uint8_t
{
    optional, // said nowhere
    proposed, // in `asks.services.proposed`: an app may show it as chosen
    required, // in `asks.services.required`: a device that offers it does not pair without it
};

// The levels of the services that may be required. A level is said in `asks.services` only while the service
// is offered and takes new ones (L-5.12-1). A required one is asked at pairing alone: no paired device is
// held for it (L-5.12-10). Telemetry says its own in TelemetrySettings, and messages admit no level.
struct ServiceLevels
{
    ServiceLevel app_backups = ServiceLevel::optional;
    ServiceLevel saves       = ServiceLevel::optional;

    friend bool operator==(const ServiceLevels&, const ServiceLevels&) = default;
    ServiceLevel groups = ServiceLevel::optional; // never required (§ 28)
};

// The limits of the apps' own backups (§ 9.5): the handshake's `limits.app_backup_size` and
// `app_backups_kept`, and what an account keeps in all.
struct AppBackupLimits
{
    // The largest backup, 1 to 64 MiB: an adapter must take a body of that size, buffered or streamed.
    std::uint64_t size = std::uint64_t { 8 } << 20U;
    // The backups kept per homebrew, platform and device; the oldest beyond are dropped.
    std::uint32_t kept = 10;
    // The bytes one account keeps in all, `size` at least: beyond, a 413, and nothing is dropped to make
    // room.
    std::uint64_t total = std::uint64_t { 256 } << 20U;
};

// A text in one of the languages it is written in: `fr`, `pt-BR`.
struct LocalizedText
{
    std::string_view language;
    std::string_view text;
};

// What the server says of itself in its handshake (§ 4.2, `about`): every
// field may be left empty. It is public, with or without a token (L-4.2-11):
// put in it only what the server's owner chose to publish (L-4.2-12).
struct ServerAbout
{
    // Who provides the server: 512 bytes at most, one line.
    std::string_view provider;
    // A text of 4096 bytes at most, in ServerOptions::language; or, when `texts` holds some, one per
    // language: the caller gets the best for its Accept-Language.
    std::string_view text;
    std::span<const LocalizedText> texts;
    // The bytes of a PNG or a JPEG, not animated, square, of 64 to 512 pixels a side and 256 KiB at most
    // (L-4.2-13): the server serves them at an address that holds their SHA-256.
    std::span<const std::byte> icon;
    // The server's website, and the page where a person signs in to their account: HTTPS addresses.
    std::string_view website;
    std::string_view account_url;
};

// What a ranking is called (§ 6.5), one line of 512 bytes at most: `title` in ServerOptions::language, or
// `titles`, one per language.
struct RankingTitle
{
    Ranking ranking = Ranking::most_played;
    std::string_view title;
    std::span<const LocalizedText> titles;
};

// A text of a maintenance, in one language.
struct MaintenanceText
{
    String language;
    String text;

    friend bool operator==(const MaintenanceText&, const MaintenanceText&) = default;
};

// A maintenance as the server's owner plans it (§ 4.4, Server::plan_maintenance()). The default is one that
// starts now, for a day at most, with the events open.
struct PlannedMaintenance
{
    // When it begins, in Unix seconds; now when there is none.
    std::optional<std::int64_t> start;
    // When the server expects to be back; none when nobody knows: it then ends `longest` after its start.
    std::optional<std::int64_t> end;
    // A few words for the server's people, 512 bytes at most: `text` in ServerOptions::language, or, when
    // `texts` holds some, one per language.
    String text;
    Vector<MaintenanceText> texts;
    // The families that go on (`peers` leaves the grants, and so the mirrors).
    Vector<String> open { "events" };
    // How long after the start the files begun before it still go on, in seconds; 0 for not at all.
    std::uint32_t grace = 900;
    // The time over which the consoles come back, 60 to 3600 seconds: a minute suits a few consoles, 15
    // minutes a thousand.
    std::uint32_t spread = 60;
    // How long it lasts without an `end`, in seconds.
    std::uint32_t longest = 86'400;
    // Whether everything goes on for the scope `admin`, so that the owner looks before the others come back.
    bool admin = true;
    // Whether the accounts can be read. When they cannot (they are being restored), a token is answered 503,
    // never 401, on the handshake too, and nobody is known to be an administrator (L-4.4-5).
    bool accounts = true;

    friend bool operator==(const PlannedMaintenance&, const PlannedMaintenance&) = default;
};

// Told of the server's maintenance (ServerOptions::maintenance_observer).
class MaintenanceObserver
{
  public:
    MaintenanceObserver()                                      = default;
    MaintenanceObserver(const MaintenanceObserver&)            = delete;
    MaintenanceObserver& operator=(const MaintenanceObserver&) = delete;
    MaintenanceObserver(MaintenanceObserver&&)                 = delete;
    MaintenanceObserver& operator=(MaintenanceObserver&&)      = delete;
    virtual ~MaintenanceObserver()                             = default;

    // One is planned, changed, begun, ended or called off, before any answer says so: whether it is under
    // way, and over how many seconds the consoles come back. From any thread that asks the server something,
    // one at a time. It must not throw, nor call plan_maintenance(), stop_maintenance(),
    // follow_maintenance(), check_open() or handle(), which wait for it.
    virtual void maintenance(bool active, std::uint32_t spread) = 0;
};

// A file about to be sent, for Server::check_open(): what names it, and how many bytes of it.
struct SentFile
{
    std::string_view file;
    std::uint64_t length = 0;
};

struct ServerOptions
{
    // The server's UUID, which never changes: lower case, version 4 or 7 (§ 4.2).
    std::string_view uid;
    // What clients show.
    std::string_view name;
    // The routes' prefix: a path, "/api/lantern".
    std::string_view base = "/api/lantern";
    // The scheme a request came by when its own says none.
    std::string_view scheme = "https";
    // The origins whose pages may read this server (§ 2.5): "https://app.example.org",
    // or "*" for every one; none by default. An allowed origin gets
    // Access-Control-Allow-Origin on every answer, errors included, and its
    // preflights are answered without a token. No cookie is ever read or set,
    // and Access-Control-Allow-Credentials is never sent.
    std::span<const std::string_view> cors_origins;
    // Strict-Transport-Security (§ 2, L-2-11) goes on every answer that came
    // over HTTPS; `hsts` sends it too when TLS ends before the server (a
    // proxy). `hsts_max_age`: 15552000 seconds (six months) or more.
    bool hsts = false;

    // JSON answers of `compression_min` bytes or more go out as gzip
    // (`Content-Encoding`, `Vary: Accept-Encoding` and an ETag of their own,
    // § 2.1) to a client whose Accept-Encoding allows it. Never a file, a
    // stream, a range or a 304.
    bool compression              = true;
    std::uint32_t hsts_max_age    = 31536000;
    std::uint32_t compression_min = 256;
    // The largest page, 1 to 1000 (§ 13); `limits.page_size` says it.
    std::uint32_t page_limit        = 500;
    std::uint32_t default_page_size = 100;
    // How long a cursor lives, in seconds; then 410.
    std::uint32_t cursor_lifetime = 3600;
    // The handshake's `software`.
    std::string_view software_name;
    std::string_view software_version;
    // The message of the day, in `language`; or, when `motds` holds some, one per language.
    std::string_view motd;
    std::span<const LocalizedText> motds;
    // The language of `motd` and of `about.text` when each has one alone.
    std::string_view language = "en";
    // What the server says of itself; its texts are copied.
    std::optional<ServerAbout> about;

    // Tokens, pairing and signatures (§ 5). The store of the accounts, the
    // devices and the pairings; without it the server is anonymous, takes
    // no token and offers neither `pairing` nor `signatures`. It must
    // outlive the server.
    AccountStore* accounts = nullptr;
    // A server that is private answers a call without a token with 401 on
    // the routes that need one; the handshake and pairing stay open to every
    // caller (§ 4.2). Public (the default): an anonymous caller reads the
    // library. Needs `accounts`.
    bool require_auth = false;
    // Issue and take only tokens bound to a device key (§ 5.4): a pairing
    // without `key` is a 400 `key_required`, a token without one a 401
    // `signature_required`. `auth.bearer_only` in the handshake says it.
    bool bound_only = false;

    // Keep backups encrypted on the device (§ 9.4, `encrypted_saves`); false:
    // a backup sent with an `encryption` is a 400 (L-9.4-5).
    bool encrypted_saves = true;
    // How many seconds a signature's `created` may differ from the clock
    // (`auth.skew`), 60 to 900. A nonce is kept twice as long.
    std::uint32_t skew = default_skew;
    // The most nonces kept at once; past it, a signed request is a 429 until
    // the oldest expire; one device key (`keyid`) holds a tenth of it at most, so that one device
    // that signs without end is refused alone. A nonce is never forgotten early (L-5.4-9). Each takes some
    // 250 bytes while it is kept: a server with little memory gives less.
    std::uint32_t nonce_limit = 200'000;
    // The most of them one network holds, an IPv4 address or an IPv6 /64, so that one who pairs many keys
    // does not fill the memory alone; 0: a quarter of `nonce_limit`. An address known to be a proxy's
    // (ServerRequest::remote_shared) has no limit of its own.
    std::uint32_t nonce_network_limit = 0;
    // The addresses and networks ("10.0.0.0/8", "192.0.2.7", "::1") of the reverse proxies in front of this
    // server. The limits of pairing, of event streams and of nonces count by address: from one of these
    // proxies, the caller is the rightmost address of X-Forwarded-For that is not a proxy's of the list, and
    // from anyone else the header is not believed. An entry that is neither is a Category::usage. Read
    // by create(), and not kept.
    std::span<const std::string_view> trusted_proxies;
    // The approval page (§ 5.2, § 5.3): a path of this server, which then
    // shows the code and the short fingerprint of `spki` and approves
    // nothing, or an absolute URL of the app's own page.
    std::string_view verify = "/pair";
    // The SHA-256 of the server's TLS key, its DER SubjectPublicKeyInfo
    // (§ 5.3): the approval page shows its short form. None when the server
    // is plain HTTP on loopback, or a CA vouches for it.
    std::optional<Digest> spki;

    // The secret the cursors and `since` tokens are sealed with, 32 bytes. None: one is drawn at create(),
    // and every cursor and token the server gave dies with it. Keep one (durable_secret(), persist.hpp) for
    // them to outlive a restart: a cursor then answers again, and an event id (see `event_log`) resumes.
    std::optional<std::array<std::uint8_t, 32>> secret;
    // Peers (§ 19.3): the seed of the server's grant key, 32 bytes of an Ed25519 key; with it the server
    // offers `peers` (it also needs a library that serves files, which every Library does). Keep it, for
    // grants alone: peers learn its public key from the handshake. None: no `peers`.
    std::optional<std::array<std::uint8_t, 32>> grant_seed;
    // `peers.grant_lifetime`: the seconds a grant lives, 1 to 900.
    std::uint32_t grant_lifetime = 600;
    // Names, in the answer to a grant, the mirrors that hold the file (§ 19.7, mirrors.hpp). Needs
    // `grant_seed`; null: none. It must outlive the server.
    SourceNamer* sources = nullptr;
    // Says what slows the file a caller is about to get, which its answer tells the client (`Lantern-Pace`,
    // § 6.7, pace.hpp); null: nothing. It must outlive the server.
    PaceTeller* pace = nullptr;
    // The line for the files of the apps and of the homebrews (§ 25, file_line.hpp), which offers the family
    // `queue`; null: none. Server::set_line() changes it while the server runs. It must outlive the server.
    FileLine* line = nullptr;
    // What the server signs for when it is away (§ 27, offline_store.hpp), which offers the family `offline`
    // to the devices whose token is bound to a key: where it keeps what it signed. Needs `accounts` and
    // `grant_seed`, which signs; null: none. Server::set_offline_settings() changes the settings while the
    // server runs. `offline_app` names the mirrors that take permits and the files that are away for a
    // moment; null: none. Both must outlive the server.
    OfflineStore* offline = nullptr;
    OfflineSettings offline_settings;
    OfflineApp* offline_app = nullptr;
    // Told when a maintenance is planned, begins or ends (§ 4.4, Server::plan_maintenance()), as the streams
    // of events are; null: nobody. It must outlive the server.
    MaintenanceObserver* maintenance_observer = nullptr;
    // Seconds a new token lives; 0: until it is revoked.
    std::uint32_t token_lifetime = 0;
    // A pairing's code: seconds between two polls (1 to 60), seconds it
    // lives (1 to 600).
    std::uint32_t pairing_interval = 5;
    std::uint32_t pairing_expires  = 600;
    // Pairing requests per address in a window of seconds (L-5.2-8), then 429.
    std::uint32_t pairing_requests = 30;
    std::uint32_t pairing_window   = 60;
    // Wrong invitation codes per address in a window of seconds, then 429.
    std::uint32_t invitation_attempts = 10;
    std::uint32_t invitation_window   = 600;

    // Save backups (§ 9), for the accounts with the scope `saves`: where they
    // are kept. Needs `accounts`; without it the server offers no `saves`.
    // It must outlive the server.
    SaveStore* saves = nullptr;
    SaveLimits save_limits;

    // The apps' own backups (§ 9.5), for the accounts with the scope `app_backups`: where they are kept, and
    // whether the server offers them, which its owner alone decides (L-9.5-1): `off` until they say so.
    // Server::set_app_backups_mode() changes it while the server runs. Needs `accounts`. Whatever the mode,
    // an account deleted takes its backups along. It must outlive the server.
    AppBackupStore* app_backups     = nullptr;
    AppBackupsMode app_backups_mode = AppBackupsMode::off;
    // How it asks what a backup holds (`limits.app_backup_parts`); `none` takes none of it, and erases what
    // the store kept when the server is made. Anything else needs `app_backups`.
    AppBackupParts app_backup_parts = AppBackupParts::none;
    // False: closed to new saves (§ 9.1): those kept are listed, given and erased, the handshake says
    // `limits.saves_new`, and a new one is a 403 `forbidden`. Server::set_saves_new() changes it while the
    // server runs.
    bool saves_new = true;
    // What the server proposes and requires of `app_backups` and `saves` (§ 5.12): said in the handshake's
    // `asks`, and a required one is agreed to at pairing (PendingPairing::agreed_services, for the approval
    // page). A level other than `optional` needs the service's store. Server::set_service_levels() changes it
    // while the server runs.
    ServiceLevels services;
    AppBackupLimits app_backup_limits;

    // The telemetry of the accounts' consoles, once their user agreed to it (§ 5.10), for the scope
    // `account`: where it is kept, and what the server's owner decides, each use they make of it above all:
    // without one it is off, no document is taken, and what is kept is still listed, given and erased by its
    // user (L-5.10-5). Server::set_telemetry_settings() changes it while the server runs. Needs `accounts`.
    // It must outlive the server.
    TelemetryStore* telemetry = nullptr;
    TelemetrySettings telemetry_settings;
    // The rankings' titles, "Most played", "Rising", "Most installed" and "Most downloaded" otherwise; an app
    // may show its own words (ranking_of()). Copied.
    std::span<const RankingTitle> ranking_titles;

    // Requests for games (§ 11), for the accounts with the scope `requests`:
    // where they are kept. Needs `accounts`; without it the server offers no
    // `requests`. It must outlive the server.
    RequestStore* requests = nullptr;

    // What the accounts' devices did (§ 5.8), for each account to read and erase: where it is kept, and for
    // how many days (0 to 90; 0 keeps nothing). Needs `accounts`; without it `limits.activity_days` is 0. An
    // item that cannot be kept fails no request. It must outlive the server.
    ActivityStore* activity     = nullptr;
    std::uint32_t activity_days = activity_days_default;

    // Messages between an account and the administrators (§ 5.9), for the accounts with the scope
    // `messages`: where they are kept, and the limits. Needs `accounts`; without it the server offers no
    // `messages`. The app's own pages write with Server::write_message(). It must outlive the server.
    MessageStore* messages = nullptr;
    MessageLimits message_limits;
    // What the administrators' messages may hold beyond a text, and whether the accounts that agree may say
    // which ones they saw (L-5.9-24): nothing by default, MessageParts::all() for everything.
    // Server::set_message_parts() changes it while the server runs. Needs `messages`, a store that
    // keeps_parts(); without `views`, the store's are erased (L-5.9-58).
    MessageParts message_parts;

    // Sync (§ 20), for the accounts with the scopes `sync.read` and `sync.write`: where it is kept. Needs
    // `accounts`; without it the server offers no `sync`. It must outlive the server.
    SyncStore* sync = nullptr;

    // Where the journal of events is kept, so that an event id outlives a restart: the stream and
    // `changes?since=` resume after it, as long as `secret` is kept too and the library's own journal
    // (Journal) is. Without it the journal is in memory and an id of a previous run is a 410. The log is
    // read at create() (Category::storage when it cannot be); one that fails afterwards loses events to
    // the next restart only. It must outlive the server.
    EventLog* event_log = nullptr;

    // Differential updates (§ 22): the route <base>/v1/chunks/sha256/<hex>, for the scope `library`, and
    // `features.deltas` in the handshake. The Library gives the files their `chunks` (MemoryLibrary does
    // after offer_deltas()). Without it, a file that carries `chunks` names an index that 404s and the
    // handshake does not say `deltas`.
    bool deltas = false;

    // Mark `done` the open requests whose title has an app in the library, by itself: at the first request
    // after create() (the library may have changed while the server was down) and after each change of the
    // library it learns of (a Library that tells it, or Server::library_changed()). The library is read from
    // a request or a step of a stream, never from the library's own call. false: only settle_requests().
    bool settle_requests = true;

    // The administration API (§ 5.7) and the invitations (§ 5.5), when the
    // account store administers (AccountStore::administers()); false: neither.
    bool admin = true;

    // Events (§ 18): the stream at <base>/v1/events and the long poll of
    // `changes`. Only for an adapter that steps streams and holds requests
    // (see ServerResponse): the POSIX one does. Streams and held requests
    // use the library and the account store while they last: drop them
    // before either.
    bool events = false;
    // `limits.heartbeat`: the most seconds between two lines of a stream,
    // 5 to 60.
    std::uint32_t heartbeat = 15;
    // `limits.event_streams`: the streams a token may hold at once (an
    // anonymous caller: an address), 1 at least.
    std::uint32_t event_streams = 2;
    // `limits.wait`: the longest wait of a long poll, in seconds, 30 to 300.
    std::uint32_t wait_limit = 60;
    // The events kept for resuming, 1 to 1,000,000; an id older than the
    // last of them is a 410.
    std::uint32_t events_kept = 10000;
    // How long a stream lives before the server ends it (the client resumes
    // with the last id it read), in seconds, 60 at least.
    std::uint32_t stream_lifetime = 3600;

    // One account's devices together (§ 28), for the accounts with the scope `groups`: what they leave one
    // another, sealed by a key the server never has (group_store.hpp). Offered to a device whose token is
    // bound to a key, and only where `saves` takes encrypted backups. Needs `accounts`. It must outlive the
    // server.
    GroupStore* groups = nullptr;
    // The owner's switch: false erases all they left (L-28-12). Server::set_groups_on() changes it.
    bool groups_on = true;
    // False: closed to devices that keep nothing yet: the handshake says `limits.groups_new`, and their first
    // document is a 403 `forbidden` (L-28-5). Server::set_groups_new() changes it.
    bool groups_new = true;
};

namespace detail
{
struct ServerState;
}

// A message the administrators write (Server::write_message()): to one account, `user`, or to `everyone`.
// With Server::write_to_consoles(), to neither.
struct ServerMessage
{
    std::string_view body; // plain text: 1 to `message_limits.size` bytes, not blank
    std::string_view user;
    bool everyone = false; // the accounts that exist now
    std::string_view by; // the administrator's account, when there is one: never shown
    std::string_view client_id; // 16 to 64 letters, digits, '_' and '-'; empty: one is drawn
    std::string_view language;
    std::string_view reply_to; // a message of that account's conversation
    std::optional<StoredSubject> subject;
    std::string_view level = "info"; // or `important`, or `quiet` where ServerOptions::message_parts has it
    std::optional<std::int64_t> expires; // Unix seconds, in the future
    std::string_view author; // the name to sign with
    // Beyond the text, of what ServerOptions::message_parts offers (rich_messages.hpp makes them); empty:
    // none
    std::string_view display; // the most it is shown: a banner and a poster need `expires`
    std::span<const MessageBlock> rich; // the text in blocks: `body` is its plain_rich()
    std::optional<Digest> image; // what Server::keep_message_image() gave
    std::span<const MessageAction> actions; // 1 to 3 buttons
};

class Server
{
  public:
    // Checks the options (the uid, the base, the origins, the limits); the
    // cursors are sealed with a secret drawn now from `random`, which also
    // draws the tokens, the codes and the nonces' keys of a server with
    // accounts. `library`, `random` and `clock` must outlive the server.
    [[nodiscard]] static Result<Server> create(Library& library, const ServerOptions& options,
        RandomSource& random, Clock& clock, const Allocator& allocator = {});

    // The answer to `request`: never an error, a failure of the library is
    // a 500 `internal` (§ 12).
    [[nodiscard]] ServerResponse handle(const ServerRequest& request) const;

    [[nodiscard]] std::string_view base() const noexcept;

    // The app's side of a pairing (§ 5.2): its approval page, once the user
    // is signed in there, looks the code up as the user typed it (case,
    // spaces and dashes ignored), shows the device, the scopes it asks for
    // and this server's fingerprint, and approves or refuses. Nothing waits
    // under that code: nothing. Needs `accounts`.
    [[nodiscard]] Result<std::optional<PendingPairing>> waiting_pairing(
        std::string_view code, const Allocator& allocator = {}) const;
    // Approves the pairing for the account `user`: the scopes it asked for
    // (those of `scopes` among them, or all when `scopes` is empty) that the
    // account holds. The token waits for the device's next poll. Gives the
    // scopes granted; nothing when no pairing waits under that code;
    // Category::usage for an account that does not exist.
    [[nodiscard]] Result<std::optional<Vector<String>>> approve_pairing(std::string_view code,
        std::string_view user, std::span<const std::string_view> scopes = {},
        const Allocator& allocator = {}) const;
    // Refuses it: the device's next poll is a 410. False when no pairing waits under that code.
    [[nodiscard]] Result<bool> refuse_pairing(std::string_view code) const;
    // Someone gave this pairing's code on the server's side, and decides: the device's polls say `seen`
    // from now, and nothing of who they are nor from where (L-5.2-19). Call it where the approval page
    // shows the pairing to a signed-in user; PendingPairing::agreed is what the device's user agreed to of
    // what the server requires, to show there (§ 5.10). False when no pairing waits under that code.
    [[nodiscard]] Result<bool> saw_pairing(std::string_view code) const;
    // The seconds left to the code, for the page to show the same time as the device; nothing when no
    // pairing waits under that code.
    [[nodiscard]] Result<std::optional<std::uint32_t>> pairing_left(std::string_view code) const;
    // The devices, of an account or of every one when `user` is empty, that the server holds now to what
    // it requires (TelemetrySettings::required, L-5.10-75): for its own pages. Each is answered 403
    // `agreement_required` everywhere but on the handshake, the account's routes and telemetry, until it
    // meets what is required again; holding erases nothing and revokes nothing. Every one needs a store
    // that lists them (AccountStore::administers()).
    [[nodiscard]] Result<Vector<PairedDevice>> held_devices(
        std::string_view user = {}, const Allocator& allocator = {}) const;

    // Revokes a device's token, at once (§ 5.8): its next request is a 401 and its streams end. Its account's
    // activity says it signed out. For the app's own pages; false when there is no such device.
    [[nodiscard]] Result<bool> revoke_device(std::string_view id) const;
    // Deletes an account and all that is kept of it (§ 5.7), as DELETE /admin/users/{name} does after its
    // checks: for the app's own pages, in place of AccountStore::delete_account(), which knows nothing of the
    // other stores. False for an account the store does not have, what is left of it being erased all the
    // same: call it after an account was deleted straight in the store or in your database, or again after an
    // error. Category::usage without `accounts`, and for an account that a store which does not administer
    // still has. It waits for the requests being handled: never call it from a method of a store or a
    // library.
    [[nodiscard]] Result<bool> delete_account(std::string_view name) const;

    // Whether the server takes new saves (§ 9.1), from the next request on.
    [[nodiscard]] bool saves_new() const noexcept;
    void set_saves_new(bool taken) const noexcept;
    // The owner's switch of one account's devices together (§ 28), from the next request on. Turned off, all
    // they left is erased (L-28-12): an error says that it could not be, and calling again tries again.
    [[nodiscard]] bool groups_on() const noexcept;
    [[nodiscard]] Result<void> set_groups_on(bool on) const;
    // Whether the server takes a device that keeps nothing in a group yet (L-28-5), from the next request on.
    [[nodiscard]] bool groups_new() const noexcept;
    void set_groups_new(bool taken) const noexcept;
    // The levels of the services (§ 5.12), from the next request on. Category::usage for a level other than
    // `optional` without the service's store.
    [[nodiscard]] ServiceLevels service_levels() const noexcept;
    [[nodiscard]] Result<void> set_service_levels(const ServiceLevels& levels) const;

    // What the server's owner says of the apps' own backups (§ 9.5), from the next request on.
    // Category::usage for a mode other than `off` without `app_backups`.
    [[nodiscard]] AppBackupsMode app_backups_mode() const noexcept;
    [[nodiscard]] Result<void> set_app_backups_mode(AppBackupsMode mode) const;
    // How the server asks what an app's backup holds, from the next request on. At `none` what the store kept
    // of it is erased (L-9.5-36): an error says that it could not be, and calling again tries again.
    // Category::usage for anything else without a store.
    [[nodiscard]] AppBackupParts app_backup_parts() const noexcept;
    [[nodiscard]] Result<void> set_app_backup_parts(AppBackupParts asked) const;

    // What the server's owner says of telemetry (§ 5.10), from the next request on: what is no longer offered
    // is erased at once (L-5.10-42). Category::usage for settings a server does not take, or without a store.
    [[nodiscard]] TelemetrySettings telemetry_settings() const;
    [[nodiscard]] Result<void> set_telemetry_settings(const TelemetrySettings& settings) const;
    // What the server's owner chose of the permits (§ 27), from the next request on; `off` without a store.
    // The permits given already stay good until they end: a shorter lifetime is for the next ones.
    // Category::usage for a lifetime out of 3600 to 2592000 seconds, or without ServerOptions::offline.
    [[nodiscard]] OfflineSettings offline_settings() const;
    [[nodiscard]] Result<void> set_offline_settings(const OfflineSettings& settings) const;

    // Erases what is too old, and what a device that is gone sent. Reading and sending do too: call it once a
    // day, for a server that nobody asks.
    [[nodiscard]] Result<void> sweep_telemetry() const;
    // For the app's own pages, which read telemetry for a use and get only what that use is in effect for
    // (L-5.10-27): `view` for what is shown console by console, `statistics` for what is counted with the
    // others', `messages` to choose whom to write to, `rankings` for what they are counted from, `apps` and
    // `play` alone. The entries of an account, or of everyone when `user`
    // is empty, the last received first.
    [[nodiscard]] Result<Vector<StoredTelemetry>> telemetry(
        TelemetryUse use, std::string_view user = {}, const Allocator& allocator = {}) const;
    // An entry's document, its uses those in effect, and its history; nothing when there is none for that
    // use.
    [[nodiscard]] Read<Telemetry> telemetry_document(
        TelemetryUse use, const TelemetryKey& key, const Allocator& allocator = {}) const;
    [[nodiscard]] Read<TelemetryHistory> telemetry_history(
        TelemetryUse use, const TelemetryKey& key, const Allocator& allocator = {}) const;
    // The rankings of the week, whole, for the server's own pages: a caller gets of each the 20 first apps
    // it may see, and none of fewer than 3. Nothing without the use `rankings`. The first call of a week
    // counts them, here or for a caller: make one each Monday (UTC), or the activity, kept for
    // `activity_days`, may no longer hold the four weeks that Ranking::most_downloaded needs.
    [[nodiscard]] Read<GameRankings> rankings(const Allocator& allocator = {}) const;

    // Writes as the administrators do (§ 5.9), for the app's own pages; the account's devices and the
    // administrators' get the event `message`. The same `client_id` again gives the message already kept.
    // Category::usage for what POST /admin/messages refuses. Needs `messages`.
    [[nodiscard]] Result<StoredMessage> write_message(
        const ServerMessage& message, const Allocator& allocator = {}) const;
    // Writes to the accounts of the `consoles` chosen by their telemetry, as write_message() does: one
    // message for each account, by name, that says it was chosen and for which consoles (L-5.9-48).
    // `consoles` are entries that telemetry(TelemetryUse::messages) gave: that use is the only agreement to
    // be chosen. One that stopped it since, or agreed anew, is left out, and an account with none left gets
    // nothing (L-5.9-51): compare what is given back with what was asked. The same `client_id` again gives
    // the same messages, and writes those that an error or a cut kept from being written. Category::usage for
    // a `user`, `everyone` or `reply_to`, and for what write_message() refuses. Needs `telemetry`, and
    // `messages`, a store that keeps_targets().
    [[nodiscard]] Result<Vector<StoredMessage>> write_to_consoles(const ServerMessage& message,
        std::span<const StoredTelemetry> consoles, const Allocator& allocator = {}) const;
    // What the administrators' messages may hold beyond a text, from the next request on: a part turned off
    // leaves every message, those written before included (L-5.9-25), and turning `views` off erases every
    // view and every agreement to give them (L-5.9-58). Category::usage for a part that is not of SPEC.md
    // § 5.9.
    [[nodiscard]] MessageParts message_parts(const Allocator& allocator = {}) const;
    [[nodiscard]] Result<void> set_message_parts(const MessageParts& parts) const;
    // Keeps an image for the messages to come, for a day at least, and gives its SHA-256, by which a message
    // names it (L-5.9-36): a PNG or a JPEG, whole, not animated, of 64x64 to 1280x720 pixels.
    [[nodiscard]] Result<Digest> keep_message_image(std::span<const std::byte> data) const;
    // Whom a message of the server was written to, of the accounts there still are, by name: their answers,
    // and what those that agreed say they saw. Never show as "not seen" an account whose `views` is false
    // (L-5.9-59).
    [[nodiscard]] Result<Vector<StoredRecipient>> message_recipients(
        std::string_view id, const Allocator& allocator = {}) const;
    // What the administrators see, the oldest first: every conversation and the announcements when `user` is
    // empty, or that account's conversation. Needs `messages`.
    [[nodiscard]] Result<Vector<StoredMessage>> messages(
        std::string_view user = {}, const Allocator& allocator = {}) const;

    // Marks `done` (§ 11) the open requests for a title that has an app in
    // the library now; the number marked. The library is read when asked;
    // ServerOptions::settle_requests does it by itself when the library
    // changes. Needs `requests`.
    [[nodiscard]] Result<std::size_t> settle_requests() const;

    // Plans a maintenance (§ 4.4), or changes the one there is, and gives it as it is kept: with its start,
    // its words by language. Keep that, and plan it again when the server starts: a restart neither ends a
    // maintenance nor makes it longer (L-4.4-11). Each process of a server has its own: plan it in every
    // one, with the same `start`. Category::usage, and nothing changes, for what § 4.4 does not allow.
    [[nodiscard]] Result<PlannedMaintenance> plan_maintenance(
        const PlannedMaintenance& plan, const Allocator& allocator = {}) const;
    // Says that it is over, or called off. One ends by itself too.
    void stop_maintenance() const;
    // The maintenance planned or under way; nothing without one, or once it is over.
    [[nodiscard]] std::optional<PlannedMaintenance> planned_maintenance(
        const Allocator& allocator = {}) const;
    // Whether one is under way.
    [[nodiscard]] bool in_maintenance() const;
    // Tells the streams and the MaintenanceObserver what began or ended since. The server does it at each
    // request, at each step of a stream and while a long poll waits; the core has no timer: an app whose
    // observer must hear of the time with nobody there calls this from one of its own.
    void follow_maintenance() const;
    // For the routes an app adds beside the server's: the answer to send, instead of its own, when a
    // maintenance closes `family` (one of the handshake's features) to who sent `request`, or when the
    // server does not know their token; nothing when the route may answer. Ask it once the caller was
    // checked. `sent` is a file about to be sent: one begun before the maintenance goes on for a while.
    [[nodiscard]] std::optional<ServerResponse> check_open(const ServerRequest& request,
        std::string_view family, std::optional<SentFile> sent = std::nullopt) const;

    // The line for the files (§ 25), from the next request on; null: none. The line before must outlive the
    // requests that began with it.
    [[nodiscard]] FileLine* line() const noexcept;
    void set_line(FileLine* line) const noexcept;
    // Says that its turn has come to the device the line knows as `key` (LineCaller::key): the event `turn`,
    // to it alone, when the server has events. `hold` is how long the turn waits for it, in seconds, from 10
    // to 600 (Category::usage otherwise). FileLine's methods may call it.
    [[nodiscard]] Result<void> turn_came(std::string_view key, std::uint32_t hold) const;

    // Events (§ 18). The library changed, for a Library that does not tell
    // the server itself (Library::observe()): the event `library` goes to the
    // callers who may see a change. Nothing without `events`.
    void library_changed(std::span<const LibraryChange> changes) const;
    // The server stops on purpose (L-18.2-2): every stream gives `shutdown`
    // and ends, and the held long polls answer at once. Later streams begin
    // with `shutdown`.
    void shutdown() const;
    // A number that changes whenever an event is recorded, a device is
    // revoked, an account is changed or deleted, or the server shuts down: the
    // adapter compares it with ServerResponse::hold_mark.
    [[nodiscard]] std::uint64_t event_mark() const noexcept;

  private:
    explicit Server(std::shared_ptr<const detail::ServerState> state) noexcept
        : state_(std::move(state))
    {
    }

    std::shared_ptr<const detail::ServerState> state_;
};

} // namespace lantern
