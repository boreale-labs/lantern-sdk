// The client of draft 0.11: the handshake, pairing (with a device key, an
// invitation, a QR code), signed requests, the apps' listing with its
// cursors, what the device is missing, changes, titles, homebrew (the
// listing, an entry, the updates), save backups (listed, downloaded, sent
// in one request or resumably, removed, encrypted on the device), cheat
// sets (read and written), requests, the administration API, events (a
// stream, or long polling), grants, mirrors and peers, sync, verified
// downloads, and differential updates from the chunks of what the app
// holds. Everything goes through the app's Transport.
#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/app_backup_parts.hpp>
#include <lantern/asks.hpp>
#include <lantern/chunks.hpp>
#include <lantern/credentials.hpp>
#include <lantern/device_key.hpp>
#include <lantern/document.hpp>
#include <lantern/download.hpp>
#include <lantern/error.hpp>
#include <lantern/events.hpp>
#include <lantern/http_signature.hpp>
#include <lantern/line.hpp>
#include <lantern/maintenance.hpp>
#include <lantern/memory.hpp>
#include <lantern/nearby.hpp>
#include <lantern/offline.hpp>
#include <lantern/peer_trust.hpp>
#include <lantern/peers.hpp>
#include <lantern/sources.hpp>
#include <lantern/sync.hpp>
#include <lantern/system.hpp>
#include <lantern/telemetry.hpp>
#include <lantern/tls.hpp>
#include <lantern/transfers.hpp>
#include <lantern/transport.hpp>
#include <lantern/types.hpp>
#include <lantern/url.hpp>

namespace lantern
{

class SaveKey; // encrypted_save.hpp

// § 3.4: a route, a parameter or a schema going away.
class DeprecationLog
{
  public:
    DeprecationLog()                                 = default;
    DeprecationLog(const DeprecationLog&)            = default;
    DeprecationLog(DeprecationLog&&)                 = default;
    DeprecationLog& operator=(const DeprecationLog&) = default;
    DeprecationLog& operator=(DeprecationLog&&)      = default;
    virtual ~DeprecationLog()                        = default;

    // `deprecation` as sent ("@1793318400"), `sunset` an HTTP date or empty.
    virtual void deprecated(std::string_view url, std::string_view deprecation, std::string_view sunset) = 0;
};

// Whether `uid` has the form SPEC.md § 4.2 asks of a server's identity
// (L-4.2-9): a random UUID, version 4 or 7, RFC 9562 variant, in lower case.
// The client does not refuse a handshake over it (an older server's uid is
// tolerated): an app that wants to warn about a server that does not follow
// the rule calls this on `Handshake::uid`.
[[nodiscard]] bool is_valid_server_uid(std::string_view uid) noexcept;

struct ClientConfig
{
    // The server's origin: "https://shelf.example.org" or
    // "https://192.0.2.10:8443"; plain HTTP only on loopback (SPEC.md § 2),
    // or with `plain_http`.
    std::string_view origin;
    // "Name/version" (§ 2, required).
    std::string_view user_agent;
    // Lantern-Platform (§ 4.3), sent on every call: the platform the client
    // runs on. Empty: none sent, and the server answers for every platform.
    std::string_view platform;
    // Accept-Language, as the app builds it ("fr, en;q=0.5"), or empty.
    std::string_view accept_language;
    // Limits and memory of every document read (§ 13).
    DecodeOptions decode {};
    // The most of a problem+json body read for an error.
    std::size_t max_error_body = std::size_t { 64 } * 1024;
    // Cryptographic random bytes (device_key.hpp): for a device key at
    // pairing and a nonce per signed request. Required to pair with a key
    // or to sign; without it, the client takes bearer-only tokens alone.
    RandomSource* random = nullptr;
    // The time a signature is made at; the system's clock when null. The
    // client corrects it with the server's Date (§ 5.4, Annex B.9).
    Clock* clock = nullptr;
    // The transport's view of the server's key (tls.hpp), when the app gave
    // the transport one: the client then pins the key it pairs over, and
    // sends no token over a connection it has not verified (§ 5.3).
    ServerTrust* trust = nullptr;
    // An app's own signer, called after the client's (rarely needed: the
    // client signs with its device key itself).
    RequestSigner* signer = nullptr;
    // Told of each Deprecation a server announces (§ 3.4, L-3.4-5), for the
    // app's log; nothing is done otherwise.
    DeprecationLog* deprecations = nullptr;
    // The device's system version, dotted ("18.1.0"), in the profile's own
    // numbering (system_version_from_packed() reads a Switch's): a download
    // whose DownloadTarget::min_system is above it is said before anything is
    // read (§ 6.1, L-6.1-8), once per call. Empty: the device's version is
    // not known, and nothing is said.
    std::string_view system;
    // Told of it (system.hpp); without one, an exact version is refused
    // (Category::refused) and a floor goes on (L-6.1-9).
    SystemDecider* system_decide = nullptr;
    // Hears what a server or a mirror says that slows a file (transfers.hpp,
    // § 6.7). With one, a download waits for a server that asks to come back
    // later (429, or 503 with Retry-After: Annex B.2), `longest_wait` in all
    // without a byte; without one, or past it, the call fails with its status
    // and Error::retry_after(), since nobody could cancel the wait. A mirror
    // that asks for it is passed by until then in both cases.
    PaceWatch* pace = nullptr;
    std::chrono::seconds longest_wait { 600 };
    // What the clients of one server, with the same token, share of its maintenance (maintenance.hpp, § 4.4),
    // so that they wait together. It must outlive them. Null: the client has its own.
    ServerMaintenance* maintenance = nullptr;
    // What the clients of one server, with the same token, share of its line for files (line.hpp, § 25): with
    // one, and `pace`, the server is told that they can wait, and a download waits for its turn, however long
    // (`longest_wait` does not count). It must outlive them. Null: the server sends the bytes, slowly while
    // others wait.
    ServerLine* line = nullptr;
    // Whether this device's user opened or joined a link between two devices (SPEC.md § 19.8): its peers, at
    // 169.254.0.0/16, are then asked too, over HTTPS alone. Off unless the app says so, for the time of the
    // transfer its user chose (L-19.8-3; Client::set_peer_links()); a peer that answers plain HTTP there is
    // refused either way, without a question (L-19.8-2).
    bool peer_links = false;
    // § 2.6: the person typed this address and chose plain HTTP for this host
    // and port, after the warning (plain_http_decision(), url.hpp): set it for
    // nothing else, and never because HTTPS failed (L-2.6-10). `origin` is then
    // "http://…" of a local network. The client checks the address of every
    // connection (Transport::checks_addresses() is required), pairs with a
    // device key only, never sends a token without its signature, and uses no
    // credential that was not got at this origin. What passes can be read and
    // changed on the way: show that the connection is not encrypted. Ignored
    // for "https://".
    bool plain_http = false;
};

// § 5.2: how a device asks to pair.
struct PairingOptions
{
    std::string_view device; // the name the user sees ("Lea's Switch")
    std::span<const std::string_view> scopes; // "library", "saves", …
    // An invitation's code (§ 5.5): the pairing is approved at once.
    std::string_view invitation;
    // Make a device key and bind the token to it (§ 5.4, L-5.4-2). Off
    // only for a server that still takes bearer-only tokens.
    bool bind_key = true;
    // The app and its version (§ 5.2), shown beside the device to its user and to the administrators.
    const ClientApp* app = nullptr;
    // What its user agreed to of what the server requires (§ 5.10): PairingPlan::agreed, once they answered
    // the screen that asks.hpp describes. Needed for a server whose `asks` requires something, and sent to
    // such a server alone (L-5.10-72).
    std::optional<TelemetryChoices> agreed;
    // The services its user agreed to (§ 5.12): ServicesPlan::agreed_services. Needed for a server that
    // requires a service whose scope is asked for; only the required ones are sent, to such a server alone.
    std::optional<Services> agreed_services;
    // Where the app keeps its credentials. With `bind_key`, the device key it has for this server is sent
    // again, so that a suspension is not lifted by pairing again (§ 5.4, § 5.11, L-5.4-17): the key of
    // load(uid), else of kept_key(uid), when KeptKey::serves() this server. A new key is made for a server it
    // has none for. An error of the store is start_pairing()'s. Null: always a new key.
    CredentialStore* store = nullptr;
};

// A pairing in progress, kept by the app while it polls.
struct Pairing
{
    using allocator_type = Allocator;

    PairingCode code; // code, verify, verify_complete (a QR code), poll, interval, expires
    std::optional<DeviceKey> key; // the device key, when bound
    // The server's key seen at pairing (when the app gave a ServerTrust):
    // its short form is shown next to the code and the QR code (§ 5.3).
    std::optional<Digest> spki;
    std::array<char, 19> fingerprint {};
    // Over plain HTTP (§ 2.6) there is no key of the server: `fingerprint` is
    // then the device's own, to compare with the one the server shows (L-2.6-15).
    bool own_key = false;
    // Seconds to wait before the next poll (`interval`, more after a 429).
    std::uint32_t wait = 5;
    // `wait` as it was before a maintenance made it longer (§ 4.4), and will be again.
    std::optional<std::uint32_t> usual_wait;
    // Where it stands, as the last poll read it (§ 5.2): say it in words under the code, and stop polling
    // once standing.over(). A server of before says nothing: it stays `waiting`, then ends as `ended`.
    PairingStanding standing;
    // The time left to the code, from the `expires` of the code, then of each 202 that has one.
    PairingCountdown countdown;

    // The seconds left to show now, 0 once the code expired; nothing once the pairing is over.
    [[nodiscard]] std::optional<std::uint32_t> left(
        PairingCountdown::Time now = std::chrono::steady_clock::now()) const noexcept
    {
        return standing.over() ? std::nullopt : countdown.left(now);
    }

    explicit Pairing(const allocator_type& allocator = {})
        : code(allocator)
    {
    }
    [[nodiscard]] std::string_view fingerprint_view() const noexcept
    {
        return spki || own_key ? std::string_view(fingerprint.data(), fingerprint.size())
                               : std::string_view {};
    }
};

enum class PollState : std::uint8_t
{
    waiting, // 202: poll again after Pairing::wait seconds, unless Pairing::standing is over (expired here)
    paired, // 200: the client holds its token (and key) now
};

// § 9.2: what goes with a save sent in one request.
struct SaveInfo
{
    std::string_view platform; // overrides the configuration's
    std::string_view kind; // account, device, bcat, cache, other
    std::string_view slot;
    std::optional<std::uint64_t> game_version_code;
    std::string_view profile; // UTF-8, 64 bytes at most
    std::string_view note; // UTF-8, 120 bytes at most
    // An archive encrypted on the device (§ 9.4, encrypted_save.hpp): its
    // save key's id, sent as Lantern-Save-Encryption. Leave `profile` and
    // `note` out unless the user wants them shown (L-9.4-6).
    std::string_view encryption_key_id;
    // § 9.6: the save_ids this backup was made from, 8 at most, each once.
    // Absent says nothing of its line; an empty list starts a line of its
    // own. After a choice between several, name every head shown, the newest
    // first, 8 at most (L-9.6-10).
    std::optional<std::span<const std::string_view>> parents;
    // § 9.6: the sealed block in Base64 (seal_save_block(), save_lineage.hpp),
    // on an encrypted backup only.
    std::string_view sealed;
};

// An upload in progress: the app keeps it to resume after a restart.
struct UploadProgress
{
    std::array<char, 512> url {}; // the upload's address, empty before it is opened
    std::size_t url_size     = 0;
    std::uint64_t offset     = 0; // what the server has
    std::uint64_t chunk_size = 0;

    [[nodiscard]] std::string_view url_view() const noexcept { return { url.data(), url_size }; }
    void reset() noexcept { *this = UploadProgress {}; }
};

// An upload's chunk_size, in bytes, at most: the largest chunk SPEC.md § 13
// allows anywhere. A server that announces more is refused where it is read.
inline constexpr std::uint64_t max_upload_chunk = std::uint64_t { 16 } << 20U;

// What a HEAD of an upload says (§ 9.3, L-9.3-3).
struct UploadHead
{
    std::uint64_t offset = 0; // Upload-Offset
    std::optional<std::uint64_t> length; // Upload-Length
    std::optional<std::uint64_t> chunk_size; // Lantern-Chunk-Size
};

// A chunk sent: where the server is, and the save once the last chunk is in.
struct ChunkResult
{
    using allocator_type = Allocator;

    std::uint64_t offset = 0;
    std::optional<Save> save;

    explicit ChunkResult(const allocator_type& /*allocator*/ = {}) { }
};

// § 22.3: where a file's chunks to read come from, besides the server.
struct DeltaPeer
{
    PeerEndpoint endpoint;
    // The grant for this file (Client::grant()), which must outlive the call.
    const Grant* grant = nullptr;
};

struct DeltaOptions
{
    // A peer is asked first, then the mirrors in turn, then the server
    // (what failed is dropped, L-19.1-3).
    std::span<const DeltaPeer> peers;
    // § 19.6: how each peer's connection is trusted, which the call ends once
    // the file is read. Without it no peer is asked: a client with no one to
    // ask refuses (L-19.6-5).
    PeerTrust* peer_trust = nullptr;
    std::span<const Mirror> mirrors;
    // § 19.7: the file's sources (Client::find_sources()), asked before any
    // of those.
    FileSources* sources = nullptr;
    // Chunks to read are joined into one range when at most this many bytes
    // of chunks found in a seed lie between them (Annex B.13).
    std::uint64_t gap = 16384;
};

// § 5.7's pages.
struct PageQuery
{
    std::optional<std::uint32_t> page_size;
    std::string_view cursor;
};

// Client::pickups(). `console`: a console's id, or "current" for this one. `state`: "open", or one of the
// states of pickups.hpp. Empty: every one.
struct PickupsQuery
{
    // `{}`: GCC warns of a member left out of a designated initialiser otherwise
    // NOLINTBEGIN(readability-redundant-member-init)
    std::string_view console {};
    std::string_view state {};
    std::string_view platform {}; // overrides Lantern-Platform
    std::optional<std::uint32_t> page_size {};
    std::string_view cursor {};
    // NOLINTEND(readability-redundant-member-init)
};

struct AppsQuery
{
    std::string_view platform; // overrides Lantern-Platform
    std::string_view type;
    std::string_view title_id;
    std::string_view q;
    std::string_view format; // § 6.2: keeps the apps of one format; an unknown one gives an empty list
    std::string_view sort; // "name", "added" or "release"
    std::optional<std::uint32_t> page_size;
    std::string_view cursor; // a page's `next`
};

struct HomebrewQuery
{
    std::string_view platform;
    std::string_view q;
    std::string_view kind;
    std::string_view genre;
    std::optional<std::uint32_t> page_size;
    std::string_view cursor;
};

struct CheatsQuery
{
    std::string_view platform;
    std::string_view title_id;
    std::string_view build_id;
};

// § 9.5's list of an account's own backups of its apps.
struct AppBackupsQuery
{
    std::string_view homebrew; // its id: that homebrew's alone
    std::string_view platform; // overrides Lantern-Platform
    std::optional<std::uint32_t> page_size;
    std::string_view cursor;
};

// The families of § 4.2, for Client::offers().
enum class Family : std::uint8_t
{
    library,
    titles,
    changes,
    sections,
    homebrew,
    saves,
    cheats,
    requests,
    pairing,
    signatures,
    admin,
    events,
    peers,
    sync,
    encrypted_saves,
    deltas,
    account,
    messages,
    app_backups,
    telemetry,
    pickups,
    queue,
    offline,
    companions, // after offline: the C API has these numbers
    groups,
};

// What Client::events() and Client::wait_changes() take.
struct EventsQuery
{
    // A platform for the `library` events (§ 18.2): the configuration's
    // Lantern-Platform otherwise.
    std::string_view platform;
};

class AppBackupChunks; // encrypted_save.hpp
struct SealedGroupDocument; // groups.hpp
class AppBackupReader; // encrypted_save.hpp

class Client
{
  public:
    // Whether this client speaks plain HTTP as § 2.6 allows (ClientConfig::plain_http).
    [[nodiscard]] bool plain_http() const noexcept { return plain_; }
    // Checks the configuration: an origin of HTTPS (or HTTP on loopback, or of
    // a local network with `plain_http`)
    // with no path, a User-Agent of the form Name/version, a platform name.
    [[nodiscard]] static Result<Client> create(Transport& transport, const ClientConfig& config);

    // `Authorization: Bearer <token>` on every call to the server's origin,
    // and to no other (§ 2, § 5.1): a bearer-only token, or one bound to
    // `key`, with which every request that carries it is then signed (§ 5.4).
    [[nodiscard]] Result<void> set_bearer_token(std::string_view token);
    [[nodiscard]] Result<void> set_credentials(std::string_view token, const DeviceKey& key);
    void clear_bearer_token() noexcept;
    [[nodiscard]] bool has_token() const noexcept { return !token_.empty(); }
    [[nodiscard]] const DeviceKey* device_key() const noexcept { return signer_ ? &signer_->key() : nullptr; }
    // Seconds the client adds to its clock for `created` (the server's Date
    // minus the device's time).
    [[nodiscard]] std::int64_t clock_offset() const noexcept { return clock_offset_; }

    // What the app kept for this server (by its uid, so after handshake()):
    // the token, the key, the pin (given to the ServerTrust). False when it
    // kept nothing: the device pairs.
    [[nodiscard]] Result<bool> sign_in(CredentialStore& store);
    // Forgets this server's credentials, here and in the store. The device key is kept first
    // (CredentialStore::keep_key, L-5.8-8), for the next pairing; a store that cannot keep it still erases.
    [[nodiscard]] Result<void> forget(CredentialStore& store);

    // § 5.2: asks for a code, with the device key PairingOptions::store has for this server, a new one
    // otherwise.
    // Over a certificate no CA vouches for, the ServerTrust's key is taken
    // (it sends nothing secret yet), shown in Pairing::fingerprint and
    // pinned for the polls (§ 5.3). Needs the handshake.
    //
    // A server whose `asks` requires something (§ 5.10) is asked for a code only with PairingOptions::agreed:
    // without it, Category::usage and Reason::agreement_needed, and nothing is sent (L-5.10-70). One that
    // requires what this library does not know is not asked at all: Category::unsupported and
    // Reason::asks_older (L-5.10-71). A server answers 403 `agreement_required` to an `agreed` that lacks
    // what it requires: asks() is then what its problem says.
    //
    // Likewise for a required service (§ 5.12) whose scope is asked for and that
    // PairingOptions::agreed_services lacks: Category::usage (Reason::agreement_needed without any); for one
    // this library does not know, Reason::asks_older. Nothing is sent.
    [[nodiscard]] Result<Pairing> start_pairing(const PairingOptions& options);
    // What to do before asking for a code, from asks() (asks.hpp): the screen to show first
    // where the server requires something, then, with its user's answer, what start_pairing() sends. `reads`:
    // the sections of telemetry this app can read. Needs the handshake.
    [[nodiscard]] Result<PairingPlan> plan_pairing(
        TelemetrySections reads, const std::optional<TelemetryChoices>& answer = std::nullopt) const;
    // The same for the services (§ 5.12): `offers`, those this app has and asks the scope of. Needs the
    // handshake.
    [[nodiscard]] Result<ServicesPlan> plan_services(
        Services offers, const std::optional<Services>& answer = std::nullopt) const;
    // What the server proposes and requires, as its handshake said it, or the last 403 `agreement_required`
    // since; null when it asks for nothing, or before any handshake.
    [[nodiscard]] const ServerAsks* asks() const noexcept;
    // Whether the server holds this device to what it requires: its last answer to this token was 403
    // `agreement_required` (L-5.10-75). The app then calls nothing of this server but the handshake, the
    // account (§ 5.8) and telemetry (§ 5.10), says which choice the server requires and where to agree
    // again, and does not ask by itself (L-5.10-80). False again once a document of telemetry was taken, or
    // with other credentials.
    [[nodiscard]] bool held() const noexcept { return held_; }
    // GET poll, signed by the pairing's key (§ 5.4): `waiting` until the
    // user approves; `paired` once, with the token set on this client and
    // kept in `store` when one is given. 410 (gone): refused, expired or
    // collected; 429 (slow_down) makes Pairing::wait longer. Each poll moves Pairing::standing and
    // Pairing::countdown; a 410 says there which end it was (`refused`, `expired`, or `ended` when the server
    // does not say), and is still an error here.
    [[nodiscard]] Result<PollState> poll_pairing(Pairing& pairing, CredentialStore* store = nullptr);

    // GET /.well-known/lantern (§ 4.2). Every other call needs it first: it
    // gives the base path and the families offered to this caller. Absent
    // (an empty optional) for a handshake of a newer schema.
    [[nodiscard]] Read<Handshake> handshake();
    [[nodiscard]] const Handshake* server() const noexcept { return handshake_ ? &*handshake_ : nullptr; }
    // The schema the server writes for a family, 0 when it does not offer
    // it to this caller (or before the handshake).
    [[nodiscard]] std::uint64_t offers(Family family) const noexcept;

    // § 4.4: the server's maintenance, planned or under way, as it last said; nothing without one. Its fields
    // are checked: show `text` as plain text, and `end` as no promise. While one is under way, the calls of
    // the families it closes fail with Code::maintenance without asking the server, until it is time to ask
    // again; one then reads the handshake first by itself. When the user asks to try again, call handshake().
    [[nodiscard]] std::optional<Maintenance> maintenance() const;
    // In how long an app that shows it calls handshake() again: 0 when it is time, nothing when nothing asks
    // for it. The event `maintenance` draws it at random over the time the server gives.
    [[nodiscard]] std::optional<std::chrono::milliseconds> handshake_due() const;

    // § 25.2: where this device stands in the line for the server's files, before a download or during one:
    // `free`, `full` (a file asked now would wait, about `wait` seconds), `waiting` or `turn`. It takes no
    // place. Absent for a state this library does not know.
    [[nodiscard]] Read<QueuePlace> queue_place();
    // Gives its place, or its turn, back: its downloads were cancelled, or came from elsewhere (L-25.5-6).
    [[nodiscard]] Result<void> leave_queue();
    // Has it go before the others, for one of the account's `passes`: only when its user just asked for it,
    // for this wait (L-25.5-8). Code::conflict without a place, or without a pass left.
    [[nodiscard]] Read<QueuePlace> use_queue_pass();

    // The server's icon (§ 4.2, `about.icon`), checked before anything decodes it: its size, its SHA-256, a
    // PNG or a JPEG that is not animated and is as said (L-4.2-15). Nothing when the server has none, or one
    // that fails: show something of your own, and no error. Asked on the server's origin alone, without the
    // token. It proves nothing of who the server is: never show it as a sign of trust (L-4.2-16).
    [[nodiscard]] std::optional<Vector<std::byte>> server_icon();

    // § 6.2: a page; pass its `next` as the next query's cursor. A 410
    // (Code::gone) means the cursor expired: read the list from its start.
    [[nodiscard]] Read<AppsPage> apps(const AppsQuery& query = {});
    // § 6.3: needs a platform (the configuration's, or `platform`).
    [[nodiscard]] Read<AppsPage> missing(
        const MissingRequest& request, std::string_view cursor = {}, std::string_view platform = {});
    // § 6.4: without `since`, no apps and the current token.
    [[nodiscard]] Read<Changes> changes(std::string_view since = {});
    [[nodiscard]] Read<Sections> sections();
    // § 7.1, § 7.2 (100 ids at most), § 7.3.
    [[nodiscard]] Read<Title> title(std::string_view title_id);
    [[nodiscard]] Read<Titles> titles(std::span<const std::string_view> ids);
    [[nodiscard]] Read<TitleChanges> title_changes(std::string_view since = {});
    // § 8.5.
    [[nodiscard]] Read<HomebrewPage> homebrew(const HomebrewQuery& query = {});
    [[nodiscard]] Read<Homebrew> homebrew_entry(std::string_view id);
    [[nodiscard]] Read<HomebrewPage> homebrew_updates(
        const HomebrewUpdatesRequest& request, std::string_view cursor = {}, std::string_view platform = {});
    // § 10.
    [[nodiscard]] Read<CheatSets> cheats(const CheatsQuery& query = {});
    // A set's text (1 MiB at most), checked against its size and SHA-256.
    [[nodiscard]] Result<String> cheat_text(const CheatSet& set);
    // With scope cheats.write: POST (201, the new set; 409 conflict when it
    // exists), PUT (204) and DELETE (204).
    [[nodiscard]] Read<CheatSet> create_cheat_set(const CheatWrite& set);
    [[nodiscard]] Result<void> replace_cheat_set(std::string_view id, const CheatWrite& set);
    [[nodiscard]] Result<void> delete_cheat_set(std::string_view id);

    // § 9: the account's backups, newest first per title.
    [[nodiscard]] Read<Saves> saves(std::string_view title_id = {}, std::string_view platform = {});
    // The archive, checked as any file (§ 6.6).
    [[nodiscard]] Result<void> download_save(const Save& save, DownloadState& state, DownloadSink& sink);
    [[nodiscard]] Result<void> delete_save(const Save& save);
    // Whether the server takes new saves from this caller (§ 9.1): false where it does not offer them, and
    // where it is closed to new ones (offers(Family::saves) is then above 0: those it has are still listed,
    // read and erased). upload_save(), open_upload() and upload_resumable() then send nothing
    // (Category::unsupported); an upload already open goes on.
    [[nodiscard]] bool saves_open() const noexcept;
    // § 9.2: a save of at most limits.save_body bytes, in one request, with
    // its Content-Digest.
    [[nodiscard]] Read<Save> upload_save(
        std::string_view title_id, std::span<const std::byte> archive, const SaveInfo& info);
    // § 9.3, one step at a time.
    [[nodiscard]] Read<UploadSession> open_upload(
        std::string_view title_id, const UploadRequest& request, std::string_view platform = {});
    // HEAD: what the server has of the upload.
    [[nodiscard]] Result<std::uint64_t> upload_offset(std::string_view upload);
    // HEAD: the same, with Upload-Length and Lantern-Chunk-Size (L-9.3-3),
    // for a client that kept only the upload's address.
    [[nodiscard]] Result<UploadHead> upload_head(std::string_view upload);
    // PATCH: a chunk at `offset`; a 409 gives the server's offset in the
    // error's detail and in `progress` through upload_resumable().
    [[nodiscard]] Result<ChunkResult> upload_chunk(
        std::string_view upload, std::uint64_t offset, std::span<const std::byte> chunk);
    [[nodiscard]] Result<void> abandon_upload(std::string_view upload);
    // § 9.3 whole: opens the upload when `progress` has none, or asks the
    // server where it is (HEAD) when it has one, then sends the rest in
    // chunks of at most `max_chunk` bytes (and the server's chunk_size, which
    // the HEAD gives again when `progress` has lost it).
    // A lost connection leaves `progress` where the server is: call again
    // to resume. Success is the save entry, once the server checked the
    // whole archive's SHA-256.
    [[nodiscard]] Read<Save> upload_resumable(std::string_view title_id, const UploadRequest& request,
        UploadSource& source, UploadProgress& progress, std::size_t max_chunk = std::size_t { 1024 } * 1024,
        std::string_view platform = {});

    // § 9.5: what an app holds of its user (a play history, its settings), encrypted on the device
    // (encrypted_save.hpp, with the homebrew's id) and kept where the server cannot read it. An app asks its
    // user before the first one, naming the server (L-9.5-12), puts no token and no key in it (L-9.5-13), and
    // asks again before a restored one replaces what the device holds (L-9.5-18).
    //
    // The account's, the newest first.
    [[nodiscard]] Read<AppBackups> app_backups(const AppBackupsQuery& query = {});
    // Whether the server takes new ones from this caller: false where it does not offer them, and where it is
    // closed to new ones (offers(Family::app_backups) is then above 0: those it has are still read and
    // erased).
    [[nodiscard]] bool app_backups_open() const noexcept;
    // Sends one, already encrypted: this never takes the content nor the key. After a cut, send the same
    // bytes again, never a new encryption: the server answers with the entry it has (L-9.5-9). Nothing leaves
    // when the server takes none (Category::unsupported), when the bytes are not an app's encrypted backup
    // (unsupported), or above limits.app_backup_size (Category::limit).
    //
    // `told`: what the backup holds, given only once the user agreed for this server (L-9.5-26). It leaves
    // only when app_backup_parts() is not none; one of its two members alone, or a wrong form, is
    // Category::usage. At `required` nothing is sent without it (unsupported). After a 403 `forbidden`, the
    // handshake is read again, the server perhaps asking more now.
    [[nodiscard]] Read<AppBackup> send_app_backup(std::string_view homebrew,
        std::span<const std::byte> sealed, std::string_view platform = {}, const AppBackupTold& told = {});
    // The same read a piece at a time, such as from an EncryptingSource made with the homebrew's id: with an
    // adapter that streams bodies (the three of adapters/ do), neither the content nor its encryption is
    // whole in memory. To send the same bytes again, make the source again from the header kept and the same
    // content.
    [[nodiscard]] Read<AppBackup> send_app_backup(std::string_view homebrew, UploadSource& sealed,
        std::uint64_t size, std::string_view platform = {}, const AppBackupTold& told = {});
    // How the server asks what an app's backup holds, as the last handshake() said (`none` before one, and
    // for a value this library does not know). Where it asks, say that the server will read the kinds of data
    // and the app's version, and name the kinds (L-9.5-27); ask again before the next backup once it asks
    // more than when the user answered (L-9.5-29).
    [[nodiscard]] AppBackupParts app_backup_parts() const noexcept;
    // A backup read in part, to restore one kind of data without the rest: the header and the last chunk are
    // fetched by ranges and opened first, so a backup cut short, or longer than it was, is refused like a
    // whole one (L-9.5-24). The same checks as open_app_backup() before anything is asked. The reader keeps a
    // reference to this Client, which must outlive it. Include <lantern/encrypted_save.hpp>.
    [[nodiscard]] Result<AppBackupReader> app_backup_reader(
        std::string_view homebrew, const AppBackup& backup, const SaveKey& key);
    // Downloads a backup of `homebrew` and hands what it holds to `out`, a chunk at a time. A backup of
    // another homebrew, scheme or key is refused before anything is downloaded (L-9.5-15; Category::refused).
    // Only a success says that `out` holds the content: on an error, `out` is told to restart() and nothing
    // of it is to be used (L-9.4-1).
    [[nodiscard]] Result<void> open_app_backup(
        std::string_view homebrew, const AppBackup& backup, const SaveKey& key, DownloadSink& out);
    [[nodiscard]] Result<void> delete_app_backup(const AppBackup& backup);
    // Erases all the account has of a homebrew, from every device: on `platform` (or the configuration's), or
    // on all when neither is given. No error when there was none.
    [[nodiscard]] Result<void> delete_app_backups(std::string_view homebrew, std::string_view platform = {});

    // § 11.
    [[nodiscard]] Read<TitleRequests> requests(std::string_view platform = {});
    // 201 for a new request, 200 for the open one of the same title.
    [[nodiscard]] Read<TitleRequest> request_title(const RequestCreate& request);
    [[nodiscard]] Result<void> withdraw_request(std::string_view id);

    // § 5.8: the account this device is of, and the device itself, for any active token, with the counts and
    // the scopes its scopes let it read.
    [[nodiscard]] Read<AccountDetails> account();
    // Agrees, for the whole account, that the administrators know which of their messages were seen, or takes
    // it back, which erases what was kept of it (L-5.9-55, scope messages). `account().views` says it, and
    // has no value where the server does not keep it: ask nothing then. Ask the user first, `false` by
    // default.
    [[nodiscard]] Read<AccountDetails> share_views(bool share);
    // The account's devices, the last paired first; `current` is true on this one alone (scope account).
    [[nodiscard]] Read<AccountDevices> account_devices(const PageQuery& page = {});
    // Renames this device, says which app it runs now, or both; its token stays.
    [[nodiscard]] Read<AccountDevice> update_current_device(const AccountDeviceUpdate& change);
    // Signs this device out: asks the server to revoke its token, whatever `features.account` says, then
    // forgets the token and the key here, and the token in `store`, whatever the answer and even without one
    // (L-5.8-8); `store` keeps the key, as forget() does.
    // True when no access is left on the server; false when it may still exist: tell the user, and where to
    // remove it (L-5.8-9). An error only when the store could not forget them, or before any handshake.
    [[nodiscard]] Result<bool> sign_out(CredentialStore* store = nullptr);
    // What the account's devices did, the newest first, for `limits.activity_days` days (scope account).
    // Skip an item whose kind is_activity_kind() does not know (L-5.8-10).
    [[nodiscard]] Read<AccountActivity> account_activity(const PageQuery& page = {});
    // Erases it, for every device, at once.
    [[nodiscard]] Result<void> erase_activity();

    // § 5.9: the conversation with the administrators and their announcements, the newest first, with the
    // count of those not read (scope messages). Show `body` and `author` as plain text, open no address they
    // hold unless the user asks, and do nothing because of what they say (L-5.9-21 to L-5.9-23).
    [[nodiscard]] Read<Messages> messages(const PageQuery& page = {});
    // A message's `client_id`, drawn once per message (needs ClientConfig::random).
    [[nodiscard]] Result<String> new_client_id() const;
    // Writes to the administrators. After a cut, send again with the same `client_id`: the server keeps one
    // message (L-5.9-8). 409 conflict when it is another message's, 429 slow_down past the server's limits.
    [[nodiscard]] Read<Message> send_message(const MessageCreate& message);
    // Marks as read the message `up_to` and all before it, on every device of the account.
    [[nodiscard]] Result<void> mark_messages_read(std::string_view up_to);
    // Removes a message from the account's view, on every device; the administrators keep theirs.
    [[nodiscard]] Result<void> remove_message(std::string_view id);
    // Answers a message whose button is `answer`: the id of one of its choices. The last answer is the
    // account's, on every device, and the administrators see it (L-5.9-46, L-5.9-47).
    [[nodiscard]] Result<void> answer_message(std::string_view id, std::string_view choice);
    // A message's image, checked before anything decodes it: from this server's origin alone, no redirect
    // followed, its size, its SHA-256, its type and its dimensions as said (L-5.9-38). Nothing when anything
    // differs: show the message without it, and no error. 512 KiB at most, held in memory once.
    [[nodiscard]] std::optional<Vector<std::byte>> message_image(const MessageImage& image);
    // Says that these messages were seen: their whole text was on the screen, opened and read to its end, or
    // in a poster; never one that was a notice, a banner or a line of the list, or that was seen before its
    // user agreed (L-5.9-52, L-5.9-56). The account's `views` is read again first: false when it does not
    // share them, and nothing was sent: erase those you kept.
    [[nodiscard]] Result<bool> say_seen(std::span<const std::string_view> ids);
    // Scope admin: every conversation and the announcements, the newest first, or that of `user` alone; and
    // writing as the administrators, to the account `user` or to `everyone`. rich_messages.hpp makes what a
    // message holds beyond its text; what the server does not announce is refused here, because an older one
    // would drop it in silence (L-5.9-27).
    [[nodiscard]] Read<AdminMessages> admin_messages(std::string_view user = {}, const PageQuery& page = {});
    [[nodiscard]] Read<Message> send_admin_message(const AdminMessageCreate& message);
    // Sends an image for the messages to come and gives its SHA-256, by which AdminMessageCreate::image names
    // it: a PNG or a JPEG, not animated, of 64x64 to 1280x720 pixels, `limits.message_image` bytes at most.
    // The server keeps it for a day at least.
    [[nodiscard]] Result<Digest> keep_message_image(std::span<const std::byte> data);
    // Whom a message of the server went to, by name, with their answers. `views` false says that the account
    // does not share what it saw, never that it did not see the message (L-5.9-59).
    [[nodiscard]] Read<AdminMessageRecipients> admin_message_recipients(
        std::string_view id, const PageQuery& page = {});

    // § 28: what one account's devices tell each other, sealed (scope groups; groups.hpp seals what is sent
    // and reads what comes). Not before its user turned it on for this server (L-28-3). `since` is what an
    // earlier answer gave. An error says whether the service is withdrawn or the server out of reach:
    // read_group_answer(). Nothing that is not sealed is sent.
    [[nodiscard]] Read<GroupExchange> group_exchange(std::string_view homebrew,
        std::span<const SealedGroupDocument> documents = {}, std::string_view since = {});
    // Erases what this device keeps in the group, as when its user turns the service off (L-28-38).
    [[nodiscard]] Result<void> group_leave(std::string_view homebrew);
    // Erases what every device of the account keeps in the group.
    [[nodiscard]] Result<void> group_erase(std::string_view homebrew);
    // Whether the server takes a device that keeps nothing in a group yet (L-28-5).
    [[nodiscard]] bool groups_open() const noexcept;

    // § 23: games left for a console (scopes pickups and library; pickups.hpp says what a console does with
    // one).
    //
    // The account's consoles that said what they do with one. One whose `accept` is "none" takes none; show
    // `last_used`: a console takes a game at its next visit (L-23.2-6).
    [[nodiscard]] Read<PickupConsoles> pickup_consoles(
        std::string_view platform = {}, const PageQuery& page = {});
    // Says what this console does with a game left for it: "none", "ask" (where an app starts, L-23.1-1) or
    // "auto", which only its user chooses, on this console, told that the server learns what becomes of each
    // game (L-23.1-2, L-23.1-3). It needs a platform, the configuration's or this one. 403 forbidden for
    // "auto" with a rating cap. Once its user stops, say "none" as soon as the server answers (L-23.4-6).
    [[nodiscard]] Read<PickupConsole> say_what_pickups_do(
        std::string_view accept, std::string_view platform = {});
    // The games left for the account's consoles, the newest first. A console reads `{ .console = "current",
    // .state = "open" }` and acts on no other (L-23.4-1): when the app opens, when the console wakes and at
    // the event `pickup`. Those that name no game this library can read are left out (L-23.3-7).
    [[nodiscard]] Read<Pickups> pickups(const PickupsQuery& query = {});
    // Leaves 1 to 8 games for 1 to 32 consoles (`consoles`), or for every one that takes some (`all`, true).
    // `items` are those left, `refused` the others with why: no error for them. `client_id` is drawn once per
    // press, with new_client_id(): after a cut, send again with the same one, and the games are left once.
    [[nodiscard]] Read<PickupCreated> leave_pickups(const PickupCreate& games);
    // Says what became of a game left for this console: "seen", "queued", "installed", "declined", or
    // "failed" with a `reason` of pickup_failures. 409 conflict for a step its state does not allow, 404
    // not_found once it was withdrawn: drop it then.
    [[nodiscard]] Read<Pickup> say_pickup(
        std::string_view id, std::string_view state, std::string_view reason = {});
    // Withdraws a game left for a console, whatever its state, from any device of the account.
    [[nodiscard]] Result<void> withdraw_pickup(std::string_view id);

    // § 26: the server's companions (scope library, a token bound to a key; companions.hpp says what to offer
    // of them, and to whom an invitation's code may go).
    //
    // The other servers of the same owner where this account has a place, in the order advised: those a
    // client can use (L-26.3-1). Read it while all goes well, once a day at most, and keep it.
    [[nodiscard]] Read<Companions> companions();
    // An invitation to the companion `uid`, for this device alone and an hour at most. Ask its user first
    // (L-26.3-3), and use it at once. 503 unavailable, with Error::retry_after(), when the companion is away;
    // 404 not_found once it is no longer named; 429 slow_down after ten in an hour.
    [[nodiscard]] Read<CompanionInvitation> companion_invitation(std::string_view uid);

    // § 5.10: what this console tells the server of itself, once its user agreed (telemetry.hpp says what to
    // ask them and prepares the document). Scope account.
    //
    // What to ask the user and what may be sent, by what the server announced and the agreement the app kept.
    // Neither where it does not offer the family. Needs the handshake.
    [[nodiscard]] Result<TelemetryPlan> plan_telemetry(const TelemetryAgreement& agreed = {}) const;
    // Sends a document that prepare_telemetry() completed, in place of the last one: once a day at most,
    // unless the user changed a choice (L-5.10-24). Nothing leaves where the server does not announce
    // telemetry (Category::unsupported), for more than `agreed` holds (refused), of another form than
    // § 5.10's (usage), or above limits.telemetry_size (limit).
    //
    // Then keep `agreed` after agreed.take(entry): what the user stopped elsewhere is their choice here too.
    // An error whose effective_code() is Code::gone says that they stopped it all: agreed.stop_all(), and
    // nothing asks again (L-5.10-32).
    [[nodiscard]] Read<TelemetryEntry> send_telemetry(std::string_view console, std::string_view homebrew,
        const Telemetry& document, const TelemetryAgreement& agreed, std::string_view platform = {});
    // What the server keeps of the account's consoles, the last received first, without the documents; and
    // one of them with its document (404 not_found when there is none).
    [[nodiscard]] Read<TelemetryEntries> telemetry(const PageQuery& page = {});
    [[nodiscard]] Read<TelemetryEntry> telemetry_entry(std::string_view console, std::string_view homebrew);
    // Stops one use or one section of a console for an app (404 without such an entry), or all of it, and
    // erases what the server kept. Send nothing before the server was told (L-5.10-12).
    [[nodiscard]] Result<void> stop_telemetry(
        std::string_view console, std::string_view homebrew, TelemetryUse use);
    [[nodiscard]] Result<void> stop_telemetry(
        std::string_view console, std::string_view homebrew, TelemetrySection section);
    [[nodiscard]] Result<void> stop_telemetry(std::string_view console, std::string_view homebrew);
    // The same for every console and every app of the account.
    [[nodiscard]] Result<void> stop_all_telemetry();

    // § 5.7, scope admin.
    [[nodiscard]] Read<AdminUsers> admin_users(const PageQuery& page = {});
    [[nodiscard]] Read<AdminUser> admin_create_user(const AdminUserCreate& user);
    [[nodiscard]] Read<AdminUser> admin_update_user(std::string_view name, const AdminUserUpdate& change);
    [[nodiscard]] Read<AdminDevices> admin_devices(std::string_view user = {}, const PageQuery& page = {});
    [[nodiscard]] Result<void> admin_revoke_device(std::string_view id);
    // Each waiting pairing's code and key, to compare with the console's
    // screen next to the server's short fingerprint as pinned (L-5.7-5).
    [[nodiscard]] Read<AdminPairings> admin_pairings(const PageQuery& page = {});
    [[nodiscard]] Result<void> admin_decide_pairing(
        std::string_view id, const AdminPairingDecision& decision);
    // Every account's requests, newest first (SPEC.md § 11), filtered by
    // status (open, done, declined), user and platform when given; and an
    // admin's decision on an open one: "decline" (with a reason its requester
    // reads, or none) or "done". A request no longer open is a 409 `conflict`.
    [[nodiscard]] Read<AdminRequests> admin_requests(std::string_view status = {}, std::string_view user = {},
        std::string_view platform = {}, const PageQuery& page = {});
    [[nodiscard]] Read<TitleRequest> admin_decide_request(
        std::string_view id, const AdminRequestDecision& decision);
    [[nodiscard]] Read<Invitations> admin_invitations(const PageQuery& page = {});
    [[nodiscard]] Read<Invitation> admin_create_invitation(const InvitationCreate& invitation);
    [[nodiscard]] Result<void> admin_revoke_invitation(std::string_view id);
    // Deletes an account and everything it holds (L-5.7-7): `confirm` is the
    // name as the user typed it again, which must be the account's; the
    // server refuses the caller's own (409).
    [[nodiscard]] Result<void> admin_delete_user(std::string_view name, std::string_view confirm);

    // § 18.1: the stream of events, from `state.last_id` (Last-Event-ID) on,
    // until the server ends it, the handler stops it, or the transport is
    // cut. Each event read moves `state.last_id`; a 410 forgets it (read
    // again what is shown); `state.failures` counts the connections that
    // failed in a row, for EventStreamState::reconnect_delay().
    [[nodiscard]] Result<void> events(
        EventStreamState& state, EventHandler& handler, const EventsQuery& query = {});
    // § 18.3: changes?since=&wait=, the events after `since` (its `events`),
    // answered as soon as one comes or after `wait` seconds (lowered to the
    // server's limits.wait). The transport's timeout must be longer.
    [[nodiscard]] Read<Changes> wait_changes(
        std::string_view since, std::uint32_t wait, const EventsQuery& query = {});
    // Twice the server's heartbeat: a stream silent that long is dead (§ 18.1).
    [[nodiscard]] std::chrono::seconds event_silence_limit() const noexcept;

    // § 19.3: a grant for a file the caller may read, for a peer.
    [[nodiscard]] Read<Grant> grant(const Digest& sha256);
    // § 19.2: the file from a mirror, checked by `target`'s size and
    // SHA-256 (the server's document's); nothing of the server's sent to it.
    [[nodiscard]] Result<void> download_from_mirror(
        std::string_view mirror, const DownloadTarget& target, DownloadState& state, DownloadSink& sink);
    // Each mirror in turn, then the server: what a mirror served that fails
    // its check is dropped, and the next source tried (L-19.1-3).
    [[nodiscard]] Result<void> download_with_mirrors(std::span<const Mirror> mirrors,
        const DownloadTarget& target, DownloadState& state, DownloadSink& sink);
    // § 19.7: finds where `file` may be read before it is: its chunk index,
    // when the app or package gives one (`chunks`), and a grant with the
    // mirrors its server names. Neither is needed: what the server does not
    // give, or answers with an error, is passed by, and the file then comes
    // from the server alone.
    void find_sources(FileSources& file, const AppChunks* chunks);
    // The file whole into `sink`, from `state.received` on, as download():
    // from the sources, each chunk checked by its SHA-256 before it is
    // written (§ 22.5), then from the server, which is asked last and alone
    // may fail. The first sources are measured for a file of 100 MB or more
    // (L-19.7-20). Without an index the bytes are written as they come and
    // the whole file is checked; it starts again (restart()) when a source
    // lied. `stop`, once true, ends it with Category::usage.
    [[nodiscard]] Result<void> download_with_sources(
        FileSources& file, DownloadState& state, DownloadSink& sink, const std::atomic<bool>* stop = nullptr);
    // The `count` chunks of the index from `first` on (FileSources::chunks_of()
    // for a range), each written whole and checked, in their order: what an
    // installer that reads as it installs asks (§ 22.5), from several clients
    // and threads at once if it wants. It takes the memory of one chunk. An
    // error is the server's, or the sink's: the chunks written before it are
    // good. An installer that read every chunk still checks the whole file's
    // SHA-256 before it makes anything final (L-22.5-3).
    [[nodiscard]] Result<void> read_chunks(FileSources& file, std::size_t first, std::size_t count,
        DownloadSink& sink, const std::atomic<bool>* stop = nullptr);
    // § 19.4: whether a peer holds the file (HEAD), and the file from it,
    // with the grant alone; checked by `target`'s size and SHA-256.
    //
    // § 19.6: before it sends the peer the grant, over the very connection it
    // then uses, the client puts the peer in one of six states with `trust`
    // (peer_trust.hpp) and, in those that ask, lets the user choose. Refused
    // (Category::refused) is the answer when the user refused or nobody could
    // be asked: the file then comes from its server or another source
    // (§ 19.1). `peer.uid` and, for HTTPS, `peer.spki` are the peer's reply's.
    // download_from_peer ends the "trust once" of `trust`; after peer_holds
    // alone, the app calls PeerTrust::end_transfer().
    [[nodiscard]] Result<bool> peer_holds(const PeerEndpoint& peer, const Grant& grant, PeerTrust& trust);
    [[nodiscard]] Result<void> download_from_peer(const PeerEndpoint& peer, const Grant& grant,
        const DownloadTarget& target, DownloadState& state, DownloadSink& sink, PeerTrust& trust);
    // § 19.8: while this device's user opened or joined a link between two
    // devices, its peers (169.254.0.0/16) are asked too, by the calls above
    // and as DeltaOptions::peers, over HTTPS alone. Off unless the app says so
    // (ClientConfig::peer_links, L-19.8-3): such a peer is then refused
    // (Category::refused) and nothing is sent to it; one that answers plain
    // HTTP there is refused either way (L-19.8-2). A NearbyFile is told the
    // same when it is made.
    void set_peer_links(bool links) noexcept { peer_links_ = links; }
    [[nodiscard]] bool peer_links() const noexcept { return peer_links_; }

    // § 27: permits, for when the server is away (offline.hpp, nearby.hpp).
    //
    // What to keep for that time: the server's permit for this device, whose
    // token is bound to its key, with the list of files it stands for and the
    // mirrors that take it. Call it when an app starts and gets its catalogue,
    // with what is `kept` (null for nothing), which comes back unchanged for a
    // day; the list is read again only when it changed. Nothing when the server
    // gives no permits, or no more: erase what is kept. Erase it too when this
    // or another call fails with an error for which offline_erases() is true
    // (L-27.6-2); keep it when the server is only away.
    [[nodiscard]] Result<std::optional<KeptPermit>> permit(
        const KeptPermit* kept, std::string_view platform = {});
    // What an OfflineHolder asks its server (§ 27.3), for
    // OfflineHome::ask_withdrawn(): it takes ten seconds at most.
    [[nodiscard]] WithdrawnAnswer ask_withdrawn();
    // The card of this console, which shares (§ 27.5), for
    // OfflineHolder::set_card(): its server's word that the peer `peer` (its
    // uid) shows the certificate `spki`. Ask the console's user before it
    // shares, and for a card once a day while it does. 403: the server lets no
    // console give files on a permit; 409: this uid has another console's card.
    // Stop serving on both (L-27.5-9).
    [[nodiscard]] Result<String> share_card(std::string_view peer, const Digest& spki);
    // Tells the server that this console shares no more.
    [[nodiscard]] Result<void> drop_card();
    // The server's time, in Unix seconds, as its last Date says it.
    [[nodiscard]] std::int64_t server_time() const { return clock_->unix_seconds() + clock_offset_; }
    // The chunk index of `file`, from its server or a holder of the permit: as
    // find_sources() does. Without one the file is only checked whole.
    void find_index(NearbyFile& file, const AppChunks* chunks);
    // The file whole into `sink`, from `state.received` on, while its server may
    // be away (§ 27.6): as download_with_sources(), the server first. An error
    // is the server's.
    [[nodiscard]] Result<void> download_without_server(
        NearbyFile& file, DownloadState& state, DownloadSink& sink, const std::atomic<bool>* stop = nullptr);
    // Chunks of it, as of a FileSources.
    [[nodiscard]] Result<void> read_chunks(NearbyFile& file, std::size_t first, std::size_t count,
        DownloadSink& sink, const std::atomic<bool>* stop = nullptr);

    // § 20: nothing of sync before the user's consent (L-20.1-1). The app
    // gives what it kept for this profile and server: the consent and the
    // generation the client reported last (empty the first time).
    [[nodiscard]] Result<void> set_sync_consent(const SyncConsent& consent, std::string_view generation = {});
    [[nodiscard]] const SyncConsent& sync_consent() const noexcept { return sync_consent_; }
    // The account's sync generation, as the client last read it: kept by
    // the app with the consent.
    [[nodiscard]] std::string_view sync_generation() const noexcept { return sync_generation_; }
    // GET /v1/sync. A generation other than the one kept means the data was
    // deleted: the client turns sync off (Category::refused) and the app
    // asks its user again (L-20.3-2).
    [[nodiscard]] Read<SyncState> sync_state();
    // GET /v1/sync/{collection}: with `since`, the items changed after that
    // rev, deletions included (410: read the collection whole).
    [[nodiscard]] Read<SyncCollection> sync_items(
        std::string_view collection, std::optional<std::uint64_t> since = {}, const PageQuery& page = {});
    // PATCH /v1/sync/{collection}: items merged by § 20.4's rule, each
    // answered as the server keeps it. With `if_match`, the collection's
    // rev as read: all or nothing, 412 (precondition_failed) when it
    // changed. 409: the data was deleted since (sync turned off).
    [[nodiscard]] Read<SyncCollection> sync_write(std::string_view collection,
        std::span<const SyncItem> items, std::optional<std::uint64_t> if_match = {});
    // DELETE /v1/sync/{collection}, or every collection with an empty name.
    [[nodiscard]] Result<void> sync_delete(std::string_view collection = {});

    // § 6.6: downloads `target` into `sink`, from `state.received` on (a
    // Range request), hashing as it goes; success only when the whole file
    // is there and its SHA-256 is the target's. A transport error leaves
    // `state` at what was received: call again to resume. A digest or size
    // that does not match is Category::integrity: the sink holds nothing to
    // install, and `state` is reset. With ClientConfig::line, and `pace`, it
    // waits for its turn first (§ 25); `stop`, set by another thread, ends
    // that wait and keeps the place: the app closes, and goes on later.
    // PaceWatch::queued() or pause() gives the place back.
    [[nodiscard]] Result<void> download(const DownloadTarget& target, DownloadState& state,
        DownloadSink& sink, const std::atomic<bool>* stop = nullptr);

    // § 6.6: reads `range` of `target`'s file (a signed Range request) into
    // `out`, which must hold range.length() bytes; the number of bytes
    // written is the length asked or an error. Nothing is hashed: the file's
    // SHA-256 is the caller's to check if it reads the file whole, or it
    // checks what it reads by its own means (an installer that verifies each
    // piece it parses). The range must lie inside the file: `target.size`.
    // It waits for its turn as download() does; any other wait is the caller's.
    [[nodiscard]] Result<std::size_t> read_range(const DownloadTarget& target, const ByteRange& range,
        std::span<std::byte> out, const std::atomic<bool>* stop = nullptr);

    // § 22.1: the chunk index `chunks` points to (an app's or a package's),
    // read within 8 MiB and checked as L-22.3-1 asks against `chunks` and
    // `target` (the file's size and SHA-256). Absent for an index of a newer
    // schema or a chunker this library does not know: read the file whole.
    [[nodiscard]] Read<ChunkIndex> chunk_index(const AppChunks& chunks, const DownloadTarget& target);
    // GET <base>/v1/chunks/sha256/{hex} (feature `deltas`): the index of a
    // file the app holds, by its SHA-256 alone; `size` is the file's.
    [[nodiscard]] Read<ChunkIndex> chunk_index_of(const Digest& sha256, std::uint64_t size);
    // § 22.3: puts `target` together from `seeds` (bytes of an older version
    // the app holds, which must outlive the call) and ranges of the file
    // read from `options`' peers and mirrors, then the server; each chunk is
    // checked by its SHA-256 and the file by `target`'s before the call
    // succeeds. The sink is written in the file's order, never more than the
    // file's size. An index that cannot be used, a source that fails or a
    // chunk that does not match: the sink is emptied (restart()) and the file
    // is read whole, as download_with_mirrors() would (L-22.3-4); an error
    // only when that fails too. On success the sink holds the whole file.
    // Resuming is the app's: it keeps the bytes already written (a verified
    // prefix) and passes them as one more seed; the chunks found there are
    // not read again, and are still checked (Annex B.4).
    [[nodiscard]] Result<DeltaReport> download_with_seeds(const DownloadTarget& target,
        const AppChunks& chunks, std::span<const Seed> seeds, DownloadSink& sink,
        const DeltaOptions& options = {});
    // The same with an index already read (kept by the app, say).
    [[nodiscard]] Result<DeltaReport> download_with_index(const DownloadTarget& target,
        const ChunkIndex& index, std::span<const Seed> seeds, DownloadSink& sink,
        const DeltaOptions& options = {});

    [[nodiscard]] Allocator allocator() const noexcept { return allocator_; }

    // Wipes the bearer token before its memory is freed; a Client holds references: no assignment
    ~Client();
    Client(const Client&)            = default;
    Client(Client&&)                 = default;
    Client& operator=(const Client&) = delete;
    Client& operator=(Client&&)      = delete;

  private:
    Client(Transport& transport, const ClientConfig& config);

    struct Response;
    struct SystemScope;
    struct Call;
    struct Asker;
    class Collector;
    class Retry;
    class EventReceiver;

    [[nodiscard]] Result<void> ready(Family family) const;
    [[nodiscard]] Result<String> api_url(std::string_view path) const;
    [[nodiscard]] Result<void> exchange(const Call& call, ResponseHandler& handler);
    [[nodiscard]] Result<void> send_once(const Call& call, ResponseHandler& handler);
    [[nodiscard]] Result<Response> fetch(const Call& call);
    [[nodiscard]] Result<Response> fetch(Method method, std::string_view url, std::string_view body = {});
    template <class T, class Reader>
    [[nodiscard]] Read<T> read(
        Method method, std::string_view url, Reader reader, std::string_view body = {});
    template <class T, class Reader> [[nodiscard]] Read<T> read(const Call& call, Reader reader);
    // A call whose answer is a status alone (204): an error for anything but 2xx.
    [[nodiscard]] Result<Response> expect(const Call& call);
    // `whole`: the same bytes as `sealed`, when they are in memory already.
    [[nodiscard]] Read<AppBackup> post_app_backup(std::string_view homebrew, UploadSource& sealed,
        std::uint64_t size, std::span<const std::byte> whole, std::string_view platform,
        const AppBackupTold& told);
    friend class AppBackupReader;
    // The bytes `range` of a backup of `size` bytes at `url`, into `sink` as they come: a 206 of that very
    // range (or a 200 when it is the whole file), of that length, its Repr-Digest the entry's.
    [[nodiscard]] Result<void> fetch_backup_range(std::string_view url, std::uint64_t size,
        const Digest& sha256, const ByteRange& range, DownloadSink& sink);
    // One of a homebrew's backups, or all of them.
    [[nodiscard]] Result<void> erase_app_backups(
        std::string_view homebrew, std::optional<std::string_view> backup_id, std::string_view platform);
    [[nodiscard]] Result<void> erase_group(std::string_view homebrew, std::string_view rest);
    [[nodiscard]] Result<void> erase_telemetry(
        std::string_view console, std::string_view homebrew, std::string_view choice);
    [[nodiscard]] Result<void> check_message(std::string_view body, std::string_view client_id) const;
    [[nodiscard]] Error problem(const Response& response);
    [[nodiscard]] Error problem(
        std::uint16_t status, std::string_view body, std::string_view retry_after, bool untrusted = false);
    void refine_signature_error(Error& error) const;
    void take_server_date(std::string_view date);
    void update_accept_schema();
    [[nodiscard]] UrlParts origin() const noexcept;
    [[nodiscard]] Result<std::optional<DeviceKey>> kept_device_key(CredentialStore& store) const;
    void keep_former_key(CredentialStore& store, std::string_view uid) const;
    [[nodiscard]] Result<void> use_key(const DeviceKey& key);
    [[nodiscard]] Result<void> sync_ready(std::string_view collection, bool writing) const;
    [[nodiscard]] Result<void> sync_generation_seen(std::string_view generation);
    [[nodiscard]] Result<void> transfer(const Call& base, const DownloadTarget& target, DownloadState& state,
        DownloadSink& sink, const std::atomic<bool>* stop = nullptr);
    [[nodiscard]] Result<void> transfer_once(
        const Call& base, const DownloadTarget& target, DownloadState& state, DownloadSink& sink);
    // Waits as `said` asks, the watch told of it; false once the app gives up.
    [[nodiscard]] bool wait_for(PaceHeard said, const std::atomic<bool>* stop = nullptr);
    // § 4.4 (maintenance.cpp). The family of an address, "" for one that no maintenance closes.
    [[nodiscard]] std::string_view family_at(std::string_view url, bool file) const;
    [[nodiscard]] Error in_maintenance() const;
    [[nodiscard]] Result<void> enter(std::string_view family, std::optional<std::uint64_t> seen = {});
    // `device`: whether the server takes this client for another one than before.
    void another_caller(bool device) noexcept;
    void maintenance_seen(const std::optional<Maintenance>& said);
    [[nodiscard]] std::uint32_t maintenance_refused(
        const std::optional<Maintenance>& said, std::uint32_t retry_after);
    void maintenance_event(std::string_view data);
    void maintenance_announced(std::optional<std::uint64_t> spread);
    [[nodiscard]] Result<void> wait_over(Error error, std::string_view family, const Digest& file,
        const std::atomic<bool>* stop = nullptr, std::optional<std::chrono::milliseconds> at_most = {});
    // § 25 (line.cpp).
    [[nodiscard]] Read<QueuePlace> ask_queue(Method method, std::string_view path);
    [[nodiscard]] bool queues() const noexcept;
    [[nodiscard]] std::uint32_t queued_refused(
        const std::optional<QueuePlace>& said, std::uint32_t retry_after);
    [[nodiscard]] Result<bool> wait_turn(const Asker& asker, const Digest& file,
        const std::atomic<bool>* stop = nullptr, std::optional<std::chrono::milliseconds> at_most = {});
    void turn_answered(const void* who, std::uint16_t status);
    // chunk_index(), a maintenance waited for when the watch says so.
    [[nodiscard]] Read<ChunkIndex> chunk_index(
        const AppChunks& chunks, const DownloadTarget& target, std::chrono::milliseconds patience);
    // handshake(), given up after `within`, 0 for the transport's own time.
    [[nodiscard]] Read<Handshake> handshake(std::chrono::milliseconds within);
    [[nodiscard]] Result<KeptPermit> permit_once(const GrantKey& server, const HandshakeOffline& said,
        const KeptPermit* kept, std::string_view platform);
    [[nodiscard]] Read<ChunkIndex> index_of(const AppChunks& chunks, const DownloadTarget& target);
    [[nodiscard]] Result<std::size_t> read_range_once(
        const Call& call, const DownloadTarget& target, const ByteRange& range, std::span<std::byte> out);
    struct RangeSource;
    class RangeHandler;
    [[nodiscard]] Result<void> fetch_range(DeltaAssembler& assembler, const ByteRange& range,
        const DownloadTarget& target, const RangeSource& source);
    [[nodiscard]] Result<void> read_range(DeltaAssembler& assembler, const ByteRange& range,
        const DownloadTarget& target, Vector<RangeSource>& sources, DeltaReport& report, FileSources* file);
    class SourceFeed;
    class SourceHandler;
    // Asks the sources, then the server when `server`, for the bytes from
    // `feed`'s place to `end`.
    [[nodiscard]] std::optional<Error> failure_of(
        SourceHandler& handler, const Result<void>& sent, bool untrusted);
    [[nodiscard]] Result<void> read_sources(FileSources& file, SourceFeed& feed, bool server);
    [[nodiscard]] Result<void> read_whole(FileSources& file, DownloadState& state, DownloadSink& sink,
        const std::atomic<bool>* stop, bool server);
    // Reads `file` whole: `read` asks for what a feed wants, `blame` tells who
    // gave bytes that are not the server's (sourced_reads_internal.hpp).
    template <class File, class ReadFeed, class Blame>
    [[nodiscard]] Result<void> read_whole(File& file, DownloadState& state, DownloadSink& sink,
        const std::atomic<bool>* stop, ReadFeed read, Blame blame);
    struct PermitHeaders;
    // Checks who a holder is, once, before anything of the permit goes to it.
    [[nodiscard]] Result<void> meet(NearbyFile& file, NearbyFile::Turn& turn);
    [[nodiscard]] Result<void> sign_permit(const NearbyFile& file, const NearbyFile::Turn& turn,
        std::string_view url, std::string_view proof, PermitHeaders& out);
    [[nodiscard]] Result<void> read_nearby(NearbyFile& file, SourceFeed& feed);
    [[nodiscard]] Read<ChunkIndex> index_from(
        NearbyFile& file, NearbyFile::Turn& turn, const AppChunks& chunks);
    // What signs its grants and permits, as the handshake says it.
    [[nodiscard]] Result<GrantKey> grant_key() const;
    void ask_grant(FileSources& file);
    [[nodiscard]] Result<void> download_whole(
        const DownloadTarget& target, DownloadSink& sink, const DeltaOptions& options);

    Transport* transport_;
    Allocator allocator_;
    DecodeOptions decode_;
    std::size_t max_error_body_;
    RequestSigner* app_signer_;
    RandomSource* random_;
    Clock* clock_;
    ServerTrust* trust_;
    DeprecationLog* deprecations_;
    // The device key's signer, when the token is bound (or a pairing polls)
    std::optional<DeviceSigner> signer_;
    std::int64_t clock_offset_ = 0;
    String accept_signature_;
    String origin_text_;
    String user_agent_;
    String platform_;
    String system_;
    SystemDecider* system_decide_ = nullptr;
    unsigned system_depth_        = 0;
    PaceWatch* watch_             = nullptr;
    std::chrono::seconds longest_wait_ { 0 };
    std::optional<Pace> last_pace_; // of the last answer
    std::shared_ptr<ServerMaintenance> own_maintenance_; // what copies of this client share too
    ServerMaintenance* maintenance_ = nullptr;
    ServerLine* line_               = nullptr;
    bool peer_links_                = false;
    bool plain_                     = false; // § 19.8, L-19.8-3
    String accept_language_;
    void wipe_token() noexcept; // overwrites the token before it is dropped
    String token_;
    String base_;
    String accept_schema_;
    std::optional<Handshake> handshake_;
    // What a 403 `agreement_required` said since the handshake, and whether it was to this token
    std::optional<ServerAsks> asks_said_;
    bool held_ = false;
    SyncConsent sync_consent_;
    String sync_generation_;
    String sync_device_;
};

} // namespace lantern
