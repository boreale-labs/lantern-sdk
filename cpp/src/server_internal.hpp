// What the server's source files share: its configuration, the error a
// handler answers with, the helpers that build a response, the sealed
// cursors of § 6.2, and who calls (tokens, signatures, pairing: § 5). Not
// installed.
#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <expected>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

#include "compression_cache.hpp"
#include "message_parts_internal.hpp"
#include "underway.hpp"

#include <lantern/accounts.hpp>
#include <lantern/activity.hpp>
#include <lantern/app_backups.hpp>
#include <lantern/document.hpp>
#include <lantern/error.hpp>
#include <lantern/file_line.hpp>
#include <lantern/group_store.hpp>
#include <lantern/http_signature.hpp>
#include <lantern/memory.hpp>
#include <lantern/messages.hpp>
#include <lantern/offline_store.hpp>
#include <lantern/rankings.hpp>
#include <lantern/requests.hpp>
#include <lantern/saves.hpp>
#include <lantern/server.hpp>
#include <lantern/sync_store.hpp>
#include <lantern/telemetry_store.hpp>

namespace lantern::detail
{

// An address, or a network of them: `bits` of `base`, whose addresses have `size` bits (32 or 128).
struct Network
{
    std::array<std::uint8_t, 16> base {};
    std::uint32_t bits = 0;
    std::uint32_t size = 0;
};

// What a request changes in the server itself, behind one mutex: the nonces
// taken (§ 5.4) and the requests per address (§ 5.2). Time is the injected
// Clock's, in Unix seconds.
struct AuthRuntime
{
    using Count = std::pair<const String, std::uint32_t>;
    // When a nonce may be forgotten, and who it counts for: entries of the tables below, which stay in place
    struct NonceEnd
    {
        std::int64_t until  = 0;
        const String* nonce = nullptr;
        Count* of_key       = nullptr;
        Count* of_network   = nullptr; // null: an address that many clients share
    };
    std::pmr::unordered_set<String> nonces; // "<keyid> <nonce>"
    std::pmr::unordered_map<String, std::uint32_t> nonce_counts; // keyid -> how many of `nonces` are its
    std::pmr::unordered_map<String, std::uint32_t> nonce_networks; // limiter_key() -> how many are its
    Vector<NonceEnd> nonce_ends; // a heap, the first to forget in front
    // address -> the seconds its recent events happened at
    std::pmr::unordered_map<String, Vector<std::int64_t>> pairing_hits;
    std::pmr::unordered_map<String, Vector<std::int64_t>> invitation_hits;
    // When each table was last swept of the addresses whose events are over
    std::int64_t pairing_swept    = 0;
    std::int64_t invitation_swept = 0;
    // What the server remembers of a pairing beside its store, by its poll address: whether someone gave
    // its code, and how it ended, for its 410 to say so as long as a code lives (L-5.2-19, L-5.2-20). One
    // that was approved has none.
    struct PairingMark
    {
        std::int64_t expires = 0; // Unix seconds: the code's end
        bool seen            = false;
        bool refused         = false;
        std::int64_t forget  = 0; // Unix seconds
    };
    std::pmr::unordered_map<String, PairingMark> pairing_marks;
    std::mutex mutex;

    explicit AuthRuntime(const Allocator& memory)
        : nonces(memory)
        , nonce_counts(memory)
        , nonce_networks(memory)
        , nonce_ends(memory)
        , pairing_hits(memory)
        , invitation_hits(memory)
        , pairing_marks(memory)
    {
    }
};

// What the accounts' devices do (§ 5.8), behind one mutex: which ones came this minute, the app or the
// homebrew of the files read lately, and when the old items were last erased.
struct UsageRuntime
{
    struct Owner
    {
        String platform;
        String title_id;
        String homebrew;
        String name;
    };

    std::int64_t minute = 0;
    std::pmr::unordered_set<String> used; // the devices whose `last_used` is this minute already
    std::pmr::unordered_map<String, Owner> owners; // by the file's name, which never names another
    std::optional<std::int64_t> activity_purged;
    std::mutex mutex;

    explicit UsageRuntime(const Allocator& memory)
        : used(memory)
        , owners(memory)
    {
    }
};

// What the accounts wrote lately (L-5.9-13), all their devices together, under the messages' mutex.
struct MessageRuntime
{
    std::pmr::unordered_map<String, Vector<std::int64_t>> minute_hits;
    std::pmr::unordered_map<String, Vector<std::int64_t>> day_hits;
    std::int64_t minute_swept = 0;
    std::int64_t day_swept    = 0;
    std::optional<std::int64_t> purged;

    explicit MessageRuntime(const Allocator& memory)
        : minute_hits(memory)
        , day_hits(memory)
    {
    }
};

// A text of the server's, in each language it has.
struct ServerText
{
    using allocator_type = Allocator;

    String language;
    String text;

    explicit ServerText(const allocator_type& allocator)
        : language(allocator)
        , text(allocator)
    {
    }
    ServerText(const ServerText& other, const allocator_type& allocator)
        : language(other.language, allocator)
        , text(other.text, allocator)
    {
    }
    ServerText(ServerText&& other, const allocator_type& allocator)
        : language(std::move(other.language), allocator)
        , text(std::move(other.text), allocator)
    {
    }
    ServerText(const ServerText&)            = default;
    ServerText(ServerText&&)                 = default;
    ServerText& operator=(const ServerText&) = default;
    ServerText& operator=(ServerText&&)      = default;
    ~ServerText()                            = default;

    friend bool operator==(const ServerText&, const ServerText&) = default;
};

// A maintenance as the server keeps it (§ 4.4): PlannedMaintenance checked, with its start and the time it is
// over.
struct MaintenancePlan
{
    std::int64_t start = 0;
    std::int64_t ends  = 0;
    std::optional<std::int64_t> end;
    Vector<ServerText> texts;
    Vector<String> open;
    std::uint32_t grace   = 0;
    std::uint32_t spread  = 0;
    std::uint32_t longest = 0;
    bool admin            = false;
    bool accounts         = false;

    explicit MaintenancePlan(const Allocator& memory)
        : texts(memory)
        , open(memory)
    {
    }

    friend bool operator==(const MaintenancePlan&, const MaintenancePlan&) = default;
};

enum class MaintenancePhase : std::uint8_t
{
    none,
    planned,
    active,
};

// The server's maintenance, which changes while it runs, and the files read lately, which may go on when one
// starts (L-4.4-10).
struct MaintenanceRuntime
{
    struct Reading
    {
        std::int64_t until = 0;
        std::uint64_t turn = 0;
    };

    // Nothing planned, nothing left to tell: what every request looks at first.
    std::atomic<bool> idle { true };
    std::shared_ptr<const MaintenancePlan> planned;
    std::uint64_t version       = 0; // one more for each change
    std::uint64_t told_version  = 0; // the version and the phase last told
    MaintenancePhase told_phase = MaintenancePhase::none;
    std::uint32_t spread        = 60;
    // Until when each file is being read, by who reads it, and their turns, the oldest first: they point to
    // the keys, which stay in place.
    std::pmr::unordered_map<String, Reading> readings;
    std::pmr::map<std::uint64_t, const String*> turns;
    std::uint64_t turn = 0;
    std::mutex mutex;
    // Held while the streams and the app are told, and taken before `mutex`
    std::mutex telling;

    explicit MaintenanceRuntime(const Allocator& memory)
        : readings(memory)
        , turns(memory)
    {
    }
};

// The handshake's `about` (§ 4.2), as kept.
struct AboutState
{
    String provider;
    Vector<ServerText> texts;
    String website;
    String account_url;
    std::optional<ServerIcon> icon; // its `url` is where it is served
    String icon_name; // <sha256>.png or .jpg
    LibraryFile icon_file;

    explicit AboutState(const Allocator& memory)
        : provider(memory)
        , texts(memory)
        , website(memory)
        , account_url(memory)
        , icon_name(memory)
        , icon_file(memory)
    {
    }
};

// The messages of the server an account has not read, as the event `message` keeps them.
struct UnreadCount
{
    using allocator_type = Allocator;

    String user;
    std::uint64_t unread = 0;
    std::optional<std::uint64_t> quiet; // of these, those of the level `quiet`, on a server that has it

    explicit UnreadCount(const allocator_type& allocator)
        : user(allocator)
    {
    }
    UnreadCount(const UnreadCount& other, const allocator_type& allocator)
        : user(other.user, allocator)
        , unread(other.unread)
        , quiet(other.quiet)
    {
    }
    UnreadCount(UnreadCount&& other, const allocator_type& allocator)
        : user(std::move(other.user), allocator)
        , unread(other.unread)
        , quiet(other.quiet)
    {
    }
    UnreadCount(const UnreadCount&)            = default;
    UnreadCount(UnreadCount&&)                 = default;
    UnreadCount& operator=(const UnreadCount&) = default;
    UnreadCount& operator=(UnreadCount&&)      = default;
    ~UnreadCount()                             = default;
};

// What changed in a library, as an event keeps it.
struct EventChange
{
    using allocator_type = Allocator;

    String family;
    String platform;
    String title_id;
    bool by_ratings = false; // a cap reads `ratings`, not the title
    Vector<Rating> ratings;

    explicit EventChange(const allocator_type& allocator)
        : family(allocator)
        , platform(allocator)
        , title_id(allocator)
        , ratings(allocator)
    {
    }
    EventChange(const EventChange& other, const allocator_type& allocator)
        : family(other.family, allocator)
        , platform(other.platform, allocator)
        , title_id(other.title_id, allocator)
        , by_ratings(other.by_ratings)
        , ratings(other.ratings, allocator)
    {
    }
    EventChange(EventChange&& other, const allocator_type& allocator)
        : family(std::move(other.family), allocator)
        , platform(std::move(other.platform), allocator)
        , title_id(std::move(other.title_id), allocator)
        , by_ratings(other.by_ratings)
        , ratings(std::move(other.ratings), allocator)
    {
    }
    EventChange(const EventChange&)            = default;
    EventChange(EventChange&&)                 = default;
    EventChange& operator=(const EventChange&) = default;
    EventChange& operator=(EventChange&&)      = default;
    ~EventChange()                             = default;
};

// An event as kept (§ 18.2): its place in the journal, its type, its document
// as JSON text, and who may see it. `ready` and `shutdown` are not kept.
struct EventRecord
{
    using allocator_type = Allocator;

    std::uint64_t seq = 0;
    String event;
    String data; // the document, one line of JSON
    String scope; // the scope a caller needs
    String user; // the account it is about, when it is about one
    String platform;
    String title_id;
    Vector<EventChange> changes; // the event `library`
    Vector<UnreadCount> counts; // the event `message`: each account it is about, with its own count
    // The library journal's position when it was recorded: its id resumes `changes` from there.
    String journal_epoch;
    std::uint64_t journal_position = 0;

    explicit EventRecord(const allocator_type& allocator)
        : event(allocator)
        , data(allocator)
        , scope(allocator)
        , user(allocator)
        , platform(allocator)
        , title_id(allocator)
        , changes(allocator)
        , counts(allocator)
        , journal_epoch(allocator)
    {
    }
    EventRecord(EventRecord&& other, const allocator_type& allocator)
        : seq(other.seq)
        , event(std::move(other.event), allocator)
        , data(std::move(other.data), allocator)
        , scope(std::move(other.scope), allocator)
        , user(std::move(other.user), allocator)
        , platform(std::move(other.platform), allocator)
        , title_id(std::move(other.title_id), allocator)
        , changes(std::move(other.changes), allocator)
        , counts(std::move(other.counts), allocator)
        , journal_epoch(std::move(other.journal_epoch), allocator)
        , journal_position(other.journal_position)
    {
    }
    EventRecord(EventRecord&&)                 = default;
    EventRecord(const EventRecord&)            = default;
    EventRecord& operator=(EventRecord&&)      = default;
    EventRecord& operator=(const EventRecord&) = default;
    ~EventRecord()                             = default;
};

// The journal of events, in memory, behind one mutex: the last `keep` events,
// where they begin, and the streams open per token or address (§ 18.4).
struct EventHub
{
    mutable std::mutex mutex;
    // Changes with the process: an id of another epoch is too old.
    String epoch;
    std::uint64_t seq   = 0;
    std::uint64_t floor = 0; // the ids at or below it are gone
    std::size_t keep    = 0;
    bool stopping       = false;
    bool log_behind     = false; // the event log still has what forget_events() erased here
    std::pmr::deque<EventRecord> events;
    std::pmr::unordered_map<String, std::uint32_t> streams;
    // Changes with each event and when the server stops: what an adapter waits on.
    std::atomic<std::uint64_t> mark { 0 };

    explicit EventHub(const Allocator& memory)
        : epoch(memory)
        , events(memory)
        , streams(memory)
    {
    }
};

// What was worked out of the permits (§ 27), behind their mutex: the roots of the lists, by the SHA-256 of
// each, since the tree of a large library is long to make and changes only with it; the pairs of roots of
// which nothing of the first is missing in the second; and the last list of what was withdrawn, signed.
struct OfflineRuntime
{
    static constexpr std::size_t roots_kept    = 64;
    static constexpr std::size_t complete_kept = 1024;

    std::pmr::map<Digest, Digest> roots;
    std::pmr::set<std::pair<Digest, Digest>> complete;
    std::optional<std::int64_t> signed_iat;
    String signed_text;

    explicit OfflineRuntime(const Allocator& memory)
        : roots(memory)
        , complete(memory)
        , signed_text(memory)
    {
    }
};

// The server's configuration, fixed at create(): every request reads it.
struct ServerState final : LibraryObserver, std::enable_shared_from_this<ServerState>
{
    Library* library       = nullptr;
    Clock* clock           = nullptr;
    RandomSource* random   = nullptr;
    AccountStore* accounts = nullptr;
    Allocator allocator;
    String uid;
    String name;
    String base;
    String scheme;
    String software_name;
    String software_version;
    String language; // of a text of the server's that has one alone
    Vector<ServerText> motd;
    Vector<std::pair<Ranking, Vector<ServerText>>> ranking_titles; // those the server's owner chose
    std::optional<AboutState> about;
    Vector<String> cors_origins;
    bool cors_any                     = false;
    bool hsts                         = false;
    bool compression                  = false;
    std::uint32_t compression_min     = 0;
    std::uint32_t hsts_max_age        = 0;
    std::uint32_t page_limit          = 0;
    std::uint32_t default_page_size   = 0;
    std::uint32_t cursor_lifetime     = 0;
    bool require_auth                 = false;
    bool bound_only                   = false;
    std::uint32_t skew                = 0;
    std::uint32_t nonce_limit         = 0;
    std::uint32_t nonce_network_limit = 0;
    Vector<Network> trusted_proxies; // the reverse proxies whose X-Forwarded-For is believed
    String verify; // a path of this server (starting with /), or an absolute URL
    std::optional<Digest> spki;
    std::uint32_t token_lifetime      = 0;
    std::uint32_t pairing_interval    = 0;
    std::uint32_t pairing_expires     = 0;
    std::uint32_t pairing_requests    = 0;
    std::uint32_t pairing_window      = 0;
    std::uint32_t invitation_attempts = 0;
    std::uint32_t invitation_window   = 0;
    // Seals the cursors (HMAC-SHA-256); wiped with the server.
    std::array<std::uint8_t, 32> secret {};
    mutable AuthRuntime runtime;
    // What reads an account then writes for it: a request from before its token is read, the messages of the
    // server's own pages, the activity. An account's deletion waits for it, and holds none of the mutexes
    // below.
    mutable Underway underway;
    // The cheat sets are read and written one request at a time (§ 10: a set
    // that exists answers 409, which two writes at once would miss).
    mutable std::mutex cheats_mutex;
    // The save backups (§ 9): where they are kept, the limits, whether encrypted ones are taken. A store's
    // calls are atomic; this mutex makes a check and the change it leads to one step (a backup kept, then
    // the oldest dropped), and guards `writing`, the uploads a request writes now: a second chunk of the
    // same upload meanwhile is a 409.
    SaveStore* saves = nullptr;
    SaveLimits save_limits;
    bool encrypted_saves = false;
    mutable std::mutex saves_mutex;
    mutable Vector<String> writing;
    // The apps' own backups (§ 9.5) and their store; the mode changes while the server runs, and this mutex
    // makes a backup's checks (sent before, the oldest, the account's room) and its keeping one step.
    AppBackupStore* app_backups = nullptr;
    AppBackupLimits app_backup_limits;
    mutable std::atomic<AppBackupsMode> app_backups_mode { AppBackupsMode::off };
    mutable std::atomic<AppBackupParts> app_backup_parts { AppBackupParts::none };
    mutable std::atomic<bool> saves_new { true };
    mutable std::atomic<ServiceLevel> app_backups_level { ServiceLevel::optional };
    mutable std::atomic<ServiceLevel> saves_level { ServiceLevel::optional };
    mutable std::mutex app_backups_mutex;
    // One account's devices together (§ 28): their store, the owner's switches, and the mutex that makes an
    // exchange's checks and its keeping one step. `groups_swept`: when every account was last swept.
    GroupStore* groups = nullptr;
    mutable std::atomic<bool> groups_on { true };
    mutable std::atomic<bool> groups_new { true };
    mutable std::atomic<ServiceLevel> groups_level { ServiceLevel::optional };
    mutable std::atomic<std::int64_t> groups_swept { 0 };
    mutable std::mutex groups_mutex;
    // The requests for games (§ 11) and their store; this mutex makes the check (an open request for the
    // title already?) and the change it leads to one step.
    RequestStore* requests = nullptr;
    mutable std::mutex requests_mutex;
    // Settle the open requests by itself (ServerOptions::settle_requests): set at create() and whenever
    // the library changes, cleared by the next request or step of a stream that settles.
    bool auto_settle = false;
    mutable std::atomic<bool> settle_pending { false };
    // What the accounts' devices did (§ 5.8); `activity` is null when nothing is kept (0 days).
    ActivityStore* activity     = nullptr;
    std::uint32_t activity_days = 0;
    mutable UsageRuntime usage;
    // The messages (§ 5.9) and their store; this mutex makes the checks of a message (its `client_id`, what
    // it answers, the limits) and its keeping one step, and guards `message_runtime`.
    MessageStore* messages = nullptr;
    MessageLimits message_limits;
    mutable std::mutex messages_mutex;
    mutable MessageRuntime message_runtime;
    // What the administrators' messages may hold beyond a text, which changes while the server runs: read
    // with parts_now(). Taken after `messages_mutex` when both are.
    mutable OfferedParts message_parts;
    mutable std::mutex parts_mutex;
    // The telemetry (§ 5.10) and its store. This mutex makes an entry's checks and the change they lead to
    // one step, and guards what follows: the owner's settings, which change while the server runs, when
    // everything was last swept, and whether the settings changed since. Taken before `messages_mutex` when
    // both are.
    TelemetryStore* telemetry = nullptr;
    mutable TelemetrySettings telemetry_settings;
    mutable std::optional<std::int64_t> telemetry_swept;
    mutable bool telemetry_changed = true;
    mutable std::mutex telemetry_mutex;
    // The sync data (§ 20) and its store; this mutex makes a write's checks (generation, If-Match, the
    // limit) and the changes they lead to one step.
    SyncStore* sync = nullptr;
    mutable std::mutex sync_mutex;
    // The grant key (§ 19.3), when the server offers peers: its seed and public key, the grants' lifetime.
    bool peers = false;
    std::array<std::uint8_t, 32> grant_seed {};
    std::array<std::uint8_t, 32> grant_public {};
    std::uint32_t grant_lifetime = 0;
    SourceNamer* sources         = nullptr; // the mirrors a grant names (§ 19.7)
    PaceTeller* pace             = nullptr; // what slows a file, said with its bytes (§ 6.7)
    // The line for the files (§ 25), which the app may change while the server runs; null: none.
    mutable std::atomic<FileLine*> line { nullptr };
    // What the server signs for when it is away (§ 27), and its store: `offline_mutex` makes a comparison
    // with what the devices may read, what it withdraws and what is signed then one step, and guards
    // `offline_runtime`. The settings change while the server runs, behind a mutex of their own.
    OfflineStore* offline   = nullptr;
    OfflineApp* offline_app = nullptr;
    mutable std::mutex offline_mutex;
    mutable OfflineRuntime offline_runtime;
    mutable OfflineSettings offline_settings;
    mutable std::mutex offline_settings_mutex;
    // The maintenance (§ 4.4), and whom the app has told of it.
    mutable MaintenanceRuntime maintenance;
    MaintenanceObserver* maintenance_observer = nullptr;
    // Differential updates (§ 22): the chunk indexes are served.
    bool deltas = false;
    // The administration API (§ 5.7) and the invitations (§ 5.5): the account store keeps what they need.
    bool admin = false;
    // Events (§ 18): offered, the limits, and the journal.
    EventLog* event_log           = nullptr;
    bool events                   = false;
    bool observing                = false; // the library tells this state of its changes
    std::uint32_t heartbeat       = 0;
    std::uint32_t event_streams   = 0;
    std::uint32_t wait_limit      = 0;
    std::uint32_t stream_lifetime = 0;
    mutable EventHub hub;
    // The documents compressed lately (§ 2.1): the same list is served again and again.
    mutable CompressionCache compressed;

    // Told by the library (LibraryObserver).
    void library_changed(std::span<const LibraryChange> changes) override;

    explicit ServerState(const Allocator& memory)
        : allocator(memory)
        , uid(memory)
        , name(memory)
        , base(memory)
        , scheme(memory)
        , software_name(memory)
        , software_version(memory)
        , language(memory)
        , motd(memory)
        , ranking_titles(memory)
        , cors_origins(memory)
        , trusted_proxies(memory)
        , verify(memory)
        , runtime(memory)
        , writing(memory)
        , usage(memory)
        , message_runtime(memory)
        , telemetry_settings { .uses = {}, .unranked = Vector<RankedGame>(memory) }
        , offline_runtime(memory)
        , maintenance(memory)
        , hub(memory)
        , compressed(memory)
    {
    }
    ServerState(const ServerState&)            = delete;
    ServerState& operator=(const ServerState&) = delete;
    ServerState(ServerState&&)                 = delete;
    ServerState& operator=(ServerState&&)      = delete;
    ~ServerState();
};

// `maintenance` as one caller reads it (§ 4.4).
struct SaidMaintenance
{
    Maintenance document;
    String language; // of its text
    bool little = false; // that one is under way and when to come back, and nothing else (L-4.4-6)

    explicit SaidMaintenance(const Allocator& allocator)
        : document(allocator)
        , language(allocator)
    {
    }
};

// An error a handler answers with (§ 12). `title` is a static text.
struct ProblemError
{
    std::uint16_t status = 500;
    Code code            = Code::internal;
    std::string_view title;
    String detail;
    String language; // of `detail`; empty: the server's own words
    bool unsaid_language = false; // somebody's words in a language nobody said: none is given
    ResponseHeaders headers;
    std::optional<SaidMaintenance> maintenance; // with Code::maintenance (L-4.4-3)
    std::optional<QueuePlace> queue; // with Code::queued (L-25.1-2)
    String asks; // with Code::agreement_required: the handshake's `asks`, in JSON (L-5.10-73)
    std::string_view
        pairing; // with a 410 at a poll address: `refused` or `expired` (L-5.2-20); empty: unsaid

    explicit ProblemError(const Allocator& allocator)
        : detail(allocator)
        , language(allocator)
        , headers(allocator)
        , asks(allocator)
    {
    }
};

using Answer = std::expected<ServerResponse, ProblemError>;

[[nodiscard]] ProblemError make_problem(const ServerState& state, std::uint16_t status, Code code,
    std::string_view detail, std::string_view title = {});
[[nodiscard]] ProblemError bad_request(const ServerState& state, std::string_view detail);
[[nodiscard]] ProblemError not_found(const ServerState& state, std::string_view detail);
[[nodiscard]] ProblemError gone(const ServerState& state, std::string_view detail);
[[nodiscard]] ProblemError method_not_allowed(const ServerState& state, std::string_view allowed);
[[nodiscard]] ProblemError internal_error(const ServerState& state);
// The answer that something of the app's gives by failing with a status; nothing when it gives none.
[[nodiscard]] std::optional<ProblemError> refused_by_app(
    const ServerState& state, const Error& error, std::string_view title);

// The problem+json response of `error`, with the caching headers of § 14.
[[nodiscard]] ServerResponse problem_response(
    const ServerState& state, const ServerRequest& request, const ProblemError& error);

// A JSON document: a strong ETag on a 200 to GET or HEAD, If-None-Match
// honoured with a 304 (§ 14), the caching headers, Vary on what the answer
// depends on.
// `validators` false: no ETag and no 304, for a document given once (a token).
[[nodiscard]] ServerResponse json_response(const ServerState& state, const ServerRequest& request,
    String&& body, std::uint16_t status = 200, bool validators = true);

// Whether an If-None-Match holds `etag` (weakly) or is `*` (§ 14).
[[nodiscard]] bool etag_matches(std::string_view header, std::string_view etag) noexcept;

// Vary and Cache-Control of an answer to `request` (§ 14).
void caching_headers(ResponseHeaders& headers, const ServerRequest& request);

// Browsers (§ 2.5) and HSTS (§ 2).
[[nodiscard]] bool is_cors_route(const ServerState& state, std::string_view path) noexcept;
[[nodiscard]] Answer preflight(const ServerState& state, const ServerRequest& request);
void add_cors_headers(const ServerState& state, const ServerRequest& request, ServerResponse& response);
void add_hsts_header(const ServerState& state, const ServerRequest& request, ServerResponse& response);
[[nodiscard]] bool is_cors_origin(std::string_view origin) noexcept;

// A request's JSON document (§ 3.2, § 12), checked before it is bound: 413
// above the limit, 400 when it is not JSON, not I-JSON, beyond § 13 or has no
// integer `schema`, 422 `unsupported_schema` for a schema this server cannot
// read. The text is the body's.
struct RequestDocument
{
    std::string_view text;
    DecodeOptions options;
};

// `limit` is the body's largest size: above the usual one only for a cheat
// set (§ 10), whose text is one string as long as the body allows; `long_texts`
// lets one be as long under the usual limit (a message, whose size is a 413).
[[nodiscard]] std::expected<RequestDocument, ProblemError> request_document(
    const ServerState& state, const ServerRequest& request, std::size_t limit = 0, bool long_texts = false);
[[nodiscard]] String number_text(std::uint64_t value, const Allocator& allocator);

// Text helpers.
[[nodiscard]] bool equal_fold(std::string_view a, std::string_view b) noexcept;
[[nodiscard]] std::string_view trim(std::string_view text) noexcept;
// ASCII case folded; the bytes of other characters are kept (a UTF-8 text
// is searched as it was written).
[[nodiscard]] String fold(std::string_view text, const Allocator& allocator);
// "2026-10-10T12:00:00Z" (a fraction is allowed) as Unix seconds.
[[nodiscard]] std::optional<std::int64_t> parse_time(std::string_view text) noexcept;

// The key an apps' listing is sorted by: unique, because it ends with the id.
struct SortKey
{
    std::int64_t major = 0;
    String minor;
    String id;

    explicit SortKey(const Allocator& allocator)
        : minor(allocator)
        , id(allocator)
    {
    }
};

[[nodiscard]] int compare(const SortKey& a, const SortKey& b) noexcept;

// What a cursor holds once opened: where the page before it ended.
struct CursorPosition
{
    SortKey key;
    // The key's `minor` was too long for a cursor: the position is found by
    // `key.id` among the items.
    bool by_id = false;

    explicit CursorPosition(const Allocator& allocator)
        : key(allocator)
    {
    }
};

// The identity of a listing (its route and filters): a cursor of another
// listing is refused.
[[nodiscard]] String scope_of(std::span<const std::string_view> parts, const Allocator& allocator);
[[nodiscard]] String seal_cursor(const ServerState& state, std::string_view scope, const SortKey& key);
// 400 for a cursor the server never gave or of another listing, 410 for one
// that expired.
[[nodiscard]] std::expected<CursorPosition, ProblemError> open_cursor(
    const ServerState& state, std::string_view cursor, std::string_view scope);

// A `since` token (§ 6.4, § 7.3): a position of the library's journal, sealed
// like a cursor. `kind` is 's' for <base>/v1/changes, 't' for the titles'.
[[nodiscard]] String seal_since(
    const ServerState& state, char kind, std::string_view epoch, std::uint64_t position);
// The position a token names: 400 for a token the server never gave (or of
// the other kind), 410 for one of another epoch or older than the journal.
[[nodiscard]] std::expected<std::uint64_t, ProblemError> open_since(
    const ServerState& state, char kind, std::string_view token, const JournalPosition& journal);

// A token of `changes` with its place among the events (§ 18.1: the stream's
// ids and `changes?since=` share their tokens): the journal's position, and
// the events' (the hub's epoch, the last event it covers).
[[nodiscard]] String seal_event_since(const ServerState& state, std::string_view journal_epoch,
    std::uint64_t journal_position, std::uint64_t event_seq);
// The event a token of `changes` comes after, and the epoch of the events it
// counts from: 400 for a token the server never gave; the caller checks the
// epoch and the floor (410).
struct EventPlace
{
    String epoch;
    std::uint64_t seq = 0;

    explicit EventPlace(const Allocator& allocator)
        : epoch(allocator)
    {
    }
};
[[nodiscard]] std::expected<EventPlace, ProblemError> open_event_since(
    const ServerState& state, std::string_view token);

// The platform a caller names (§ 4.3): ?platform=, else the Lantern-Platform
// header; nothing for every platform. 400 for what is not a name.
[[nodiscard]] std::expected<std::optional<std::string_view>, ProblemError> platform_param(
    const ServerState& state, const ServerRequest& request);
// A sort named by a request (§ 6.2): name, added or release; 400 for the rest.
[[nodiscard]] std::expected<std::string_view, ProblemError> sort_param(
    const ServerState& state, const ServerRequest& request);
// I-JSON's largest integer (§ 2.3): 2^53 - 1.
inline constexpr std::uint64_t max_safe_integer = 9007199254740991ULL;
// An app as a document lists it (§ 6.1).
void write_app_json(json::Writer& w, const App& app);
// A page of the apps in `items` (any order) after the cursor (§ 6.2).
[[nodiscard]] Answer apps_page(const ServerState& state, const ServerRequest& request,
    std::span<const App* const> items, std::string_view scope, std::string_view sort);
// A title's members (§ 7.1), a homebrew entry's (§ 8.1, with the manifests of its packages or without) and a
// cheat set's (§ 10), in an object the caller has opened: the documents of a static library (§ 21).
void write_title_document_members(json::Writer& w, const Title& title);

// `similar` cut to the other titles of the platform that `served` has (SPEC.md § 7.1, L-7.1-6).
template <class Served> void cut_similar(Title& title, Served served)
{
    Vector<String> kept(title.similar.get_allocator());
    for (const String& id : title.similar)
    {
        if (id != title.title_id && served(std::string_view(id)) && !std::ranges::contains(kept, id))
            kept.push_back(id);
    }
    title.similar = std::move(kept);
}
void write_homebrew_document_members(json::Writer& w, const Homebrew& entry, bool with_manifest);
void write_cheat_document_members(json::Writer& w, const CheatSet& set);
// An image (§ 7.1) and the ratings (§ 7.1) as documents write them.
void write_image_object(json::Writer& w, const Image& image);
void write_ratings(json::Writer& w, const Vector<Rating>& ratings);

// A page of a listing sorted by `keys` (one per item; `id` of each is the
// item's own, unique): where it starts and ends in the sorted order and the
// cursor of the next page, from the request's page_size and cursor (§ 6.2).
// `scope` is the listing's identity (scope_of()).
struct PageWindow
{
    Vector<std::size_t> order; // the items' indexes, sorted by their keys
    std::size_t from  = 0; // the first item of the page, in `order`
    std::size_t count = 0;
    String next; // the cursor of the next page; empty after the last

    explicit PageWindow(const Allocator& allocator)
        : order(allocator)
        , next(allocator)
    {
    }
};

[[nodiscard]] std::expected<PageWindow, ProblemError> page_window(const ServerState& state,
    const ServerRequest& request, std::span<const SortKey> keys, std::string_view scope);

// The document of a listing: {schema, items, total, next}, `write` writing the members of an item by its
// index, `more` those a listing adds.
template <typename Write, typename More>
[[nodiscard]] Answer page_of(const ServerState& state, const ServerRequest& request,
    std::span<const SortKey> keys, std::string_view scope, Write write, More more)
{
    const auto window = page_window(state, request, keys, scope);
    if (!window)
        return std::unexpected(window.error());
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("items");
    w.begin_array();
    for (std::size_t i = window->from; i < window->from + window->count; ++i)
    {
        w.begin_object();
        write(w, window->order[i]);
        w.end_object();
    }
    w.end_array();
    w.key("total");
    w.number(static_cast<std::uint64_t>(keys.size()));
    w.key("next");
    if (window->next.empty())
        w.null();
    else
        w.string(window->next);
    more(w);
    w.end_object();
    return json_response(state, request, std::move(out));
}

template <typename Write>
[[nodiscard]] Answer page_of(const ServerState& state, const ServerRequest& request,
    std::span<const SortKey> keys, std::string_view scope, Write write)
{
    return page_of(state, request, keys, scope, write, [](json::Writer&) {});
}

// The sort key of a document: by `major`, then by its id.
[[nodiscard]] SortKey key_of(std::int64_t major, std::string_view id, const Allocator& allocator);

// A file of the library served whole or by range (§ 6.6), as <base>/v1/files.
[[nodiscard]] Answer serve_library_file(
    const ServerState& state, const ServerRequest& request, const LibraryFile& file);

// An answer with no body (§ 10, § 11: DELETE answers 204).
[[nodiscard]] ServerResponse no_content(const ServerState& state, const ServerRequest& request);

struct Caller;

// Rating caps (§ 5.6): what a capped caller does not see. The age a rating is
// read as, the age of a title for a cap, and whether it is above the cap.
[[nodiscard]] std::optional<std::uint64_t> rating_age(
    std::string_view system, std::string_view rating) noexcept;
// Whether a caller of `cap` must not see what has `ratings`: above the cap's age, or unrated with `unrated`
// `hide`. A cap the table cannot read hides everything rated, so that it never loosens.
[[nodiscard]] bool above_cap(const RatingCap& cap, const Vector<Rating>& ratings) noexcept;
// Why `cap` is not a rating cap of § 5.6; empty when it is.
[[nodiscard]] std::string_view cap_problem(const RatingCap& cap) noexcept;
// A rating cap as a document writes it.
void write_rating_cap(json::Writer& w, const RatingCap& cap);

// What one caller does not see: the titles above its cap, looked up in the library's titles. Without a cap
// it hides nothing and asks the library nothing.
class CapFilter
{
  public:
    explicit CapFilter(const Allocator& allocator)
        : titles_(allocator)
        , none_(allocator)
    {
    }

    // A caller's filter: the library's titles are read once when the caller has a cap.
    [[nodiscard]] static std::expected<CapFilter, ProblemError> of(
        const ServerState& state, const Caller& caller);

    [[nodiscard]] bool active() const noexcept { return cap_.has_value(); }
    // What has these ratings (a homebrew's, a title's).
    [[nodiscard]] bool hides(const Vector<Rating>& ratings) const noexcept;
    // A title, and so its apps and cheat sets; a title the library does not describe is unrated.
    [[nodiscard]] bool hides_title(std::string_view platform, std::string_view title_id) const noexcept;

  private:
    std::optional<RatingCap> cap_;
    Vector<Title> titles_;
    Vector<Rating> none_;
};

// Whether the file <base>/v1/files/<name> belongs to an app or a homebrew the filter hides.
[[nodiscard]] std::expected<bool, ProblemError> file_hidden(
    const ServerState& state, const CapFilter& filter, std::string_view name);

// Changes (§ 6.4), titles (§ 7) and sections (§ 6.5): each 404 when the
// library does not offer the family.
// The handshake (§ 4.2), the apps (§ 6.2), what a device is missing (§ 6.3), a file (§ 6.6) and an image
// (§ 7.1).
[[nodiscard]] Answer handshake(const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer apps_route(const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer missing_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer file_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view name);
[[nodiscard]] Answer media_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view name);

[[nodiscard]] Answer changes_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer titles_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer title_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view title_id);
[[nodiscard]] Answer title_changes_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer sections_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);

// Homebrew (§ 8) and cheats (§ 10): each 404 when the library does not offer
// the family.
[[nodiscard]] Answer homebrew_list_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer homebrew_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view id);
[[nodiscard]] Answer homebrew_updates_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer cheats_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer cheat_text_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view id);
[[nodiscard]] Answer cheat_post_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer cheat_write_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view id);

// What § 10 and Annex A say a set to write must be, as a text for a 400; empty
// when the set is fine. The set's `source` is already filled in.
[[nodiscard]] std::string_view cheat_problem(const CheatWrite& set);
// The largest cheat set (§ 13), and what a body holding one may weigh.
inline constexpr std::size_t cheat_limit = std::size_t { 1 } << 20U;
inline constexpr std::size_t cheat_body  = std::size_t { 3 } << 20U;

// Save backups (§ 9) and encrypted ones (§ 9.4), for a caller with the scope
// `saves`: each 404 when the server keeps none.
[[nodiscard]] Answer saves_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer save_post_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view title_id);
[[nodiscard]] Answer upload_open_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view title_id);
[[nodiscard]] Answer upload_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view upload_id);
[[nodiscard]] Answer save_route(const ServerState& state, const ServerRequest& request, const Caller& caller,
    std::string_view title_id, std::string_view save_id);

// What the save backups and the apps' own share. A key id of § 9.4: 16 hex digits, lower case.
[[nodiscard]] bool is_key_id(std::string_view text) noexcept;
// `Lantern-Save-Encryption: <scheme>; key_id=<id>`, as written: what is missing is empty.
[[nodiscard]] SaveEncryption encryption_field(std::string_view text, const Allocator& allocator);
// Whether an encrypted backup begins with `magic` then the bytes of `key_id` (one is_key_id() takes).
[[nodiscard]] bool begins_with_key(
    std::span<const std::byte> bytes, std::string_view magic, std::string_view key_id) noexcept;
// `prefix` ("s_", "u_", "b_") and a random token of `bytes` bytes, 18 at most (letters, digits, `_` and `-`).
[[nodiscard]] std::expected<String, ProblemError> new_id(
    const ServerState& state, std::string_view prefix, std::size_t bytes);
// The sha-256 a Content-Digest announces: 400 for one this server cannot read.
[[nodiscard]] std::expected<Digest, ProblemError> announced_digest(
    const ServerState& state, std::string_view header);
// 422 `digest_mismatch`.
[[nodiscard]] ProblemError digest_problem(const ServerState& state);

// The pieces a streamed body is read in.
inline constexpr std::size_t piece_size = std::size_t { 32 } * 1024;

enum class Pumped : std::uint8_t
{
    done,
    cut, // the body ended before its length
    refused, // the sink failed
};

// Hands the request's body to `sink` (a bool(span) that says whether to go on), whole when the adapter
// buffered it, in pieces when it did not.
template <class Sink> Pumped pump(const ServerState& state, const ServerRequest& request, const Sink& sink)
{
    if (request.stream == nullptr)
        return request.body.empty() || sink(request.body) ? Pumped::done : Pumped::refused;
    Vector<std::byte> buffer(piece_size, std::byte {}, state.allocator);
    std::uint64_t left = request.stream_length;
    while (left != 0)
    {
        const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(left, buffer.size()));
        const auto got         = request.stream->read(std::span(buffer.data(), want));
        if (!got || *got == 0 || *got > want)
            return Pumped::cut;
        if (!sink(std::span<const std::byte>(buffer.data(), *got)))
            return Pumped::refused;
        left -= *got;
    }
    return Pumped::done;
}

// One account's devices together (§ 28): offered while the server's owner lets it, where encrypted saves are
// taken (L-28-2).
[[nodiscard]] inline bool offers_groups(const ServerState& state) noexcept
{
    return state.groups != nullptr && state.groups_on.load() && state.saves != nullptr
        && state.encrypted_saves;
}
// Erases what devices without an access left (L-28-12): of one account, or of all, once a minute at most
// (`user` empty).
[[nodiscard]] Result<void> sweep_groups(const ServerState& state, std::string_view user);
// What a device keeps, when it signs out or its access is revoked (`user` empty), or what an account keeps.
[[nodiscard]] Result<void> forget_groups(
    const ServerState& state, std::string_view user, std::string_view device);
[[nodiscard]] Answer group_exchange_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view homebrew);
[[nodiscard]] Answer group_erase_route(const ServerState& state, const ServerRequest& request,
    const Caller& caller, std::string_view homebrew, bool every_device);

// The apps' own backups (§ 9.5), for a caller with the scope `app_backups`: each 404 while the server's owner
// has not turned them on.
[[nodiscard]] inline bool offers_app_backups(const ServerState& state) noexcept
{
    return state.app_backups != nullptr && state.app_backups_mode.load() != AppBackupsMode::off;
}
[[nodiscard]] Answer app_backups_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer app_backup_post_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view homebrew);
[[nodiscard]] Answer app_backups_erase_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view homebrew);
[[nodiscard]] Answer app_backup_route(const ServerState& state, const ServerRequest& request,
    const Caller& caller, std::string_view homebrew, std::string_view backup_id);

// Telemetry (§ 5.10), for a caller with the scope `account`: what its owner decided, whether the family is
// offered (turned off, it still is while something is kept), and how many entries an account has.
[[nodiscard]] TelemetrySettings telemetry_now(const ServerState& state);
[[nodiscard]] Result<bool> offers_telemetry(const ServerState& state);
[[nodiscard]] Result<std::size_t> telemetry_count(const ServerState& state, std::string_view user);
// Whether the server ranks its games, and the week's rankings of those of `names`, as the settings show
// them; nothing when it does not.
[[nodiscard]] bool ranks_games(const ServerState& state);
// Whether a family that names files is offered: the library, or homebrew, whose packages a server with no
// library serves too (L-6-4).
[[nodiscard]] inline bool serves_files(const ServerState& state)
{
    return state.library->has_library() || state.library->offers_homebrew();
}
[[nodiscard]] Read<GameRankings> week_rankings(
    const ServerState& state, const std::pmr::map<RankedGame, String>& names);
// What a caller with an account gets of them among the sections: those of enough apps it may see (L-6.5-3).
[[nodiscard]] Result<Vector<Section>> ranking_sections(const ServerState& state, const ServerRequest& request,
    const CapFilter& cap, std::optional<std::string_view> platform);
// Erases what is to go of an account's entries, or, once a minute at most, of everyone's when `user` is
// empty: for what depends on it. Nothing without a store. Never called with `messages_mutex` held.
[[nodiscard]] Result<void> settle_telemetry(const ServerState& state, std::string_view user);
// Those of an account's entries (`asked`) that a message may still be chosen by; none stops while `lock`, the
// telemetry's, is held.
struct ChosenConsoles
{
    std::unique_lock<std::mutex> lock;
    Vector<StoredTelemetry> entries;
};
[[nodiscard]] Result<ChosenConsoles> chosen_consoles(
    const ServerState& state, std::string_view user, std::span<const StoredTelemetry> asked);
// What a device signed out or revoked sent last, and all of an account deleted.
[[nodiscard]] Result<void> telemetry_device_gone(const ServerState& state, std::string_view device_id);
[[nodiscard]] Result<void> forget_telemetry(const ServerState& state, std::string_view user);
// What the server asks for (§ 5.10). The handshake's `asks` in JSON, the same for every caller (L-4.2-19);
// empty while its owner proposes and requires nothing, or without accounts or telemetry.
[[nodiscard]] String asks_text(const ServerState& state);
// The services that `asks.services` names now (§ 5.12): what the owner set, of those offered that take new
// ones.
struct ServicesAsked
{
    Services required;
    Services proposed;
};
[[nodiscard]] ServicesAsked services_asked(const ServerState& state);
// The 403 of a pairing without what the server requires, and of a device that no longer meets it, with
// `asks` (L-5.10-73, L-5.10-75).
[[nodiscard]] ProblemError agreement_required(const ServerState& state, std::string_view detail);
// Whether the device is held to what the server requires (L-5.10-75 to L-5.10-83): `paired`, when it was;
// `account`, whether its token has that scope.
[[nodiscard]] Result<bool> device_held(const ServerState& state, std::string_view user,
    std::string_view device_id, std::int64_t paired, bool account);
// The 403 of a caller whose device is held, for every route but the handshake's, the account's and
// telemetry's; nothing for anyone else.
[[nodiscard]] std::optional<ProblemError> check_held(const ServerState& state, const Caller& caller);
// A pairing's marks (AuthRuntime::PairingMark): a code was given, someone gave it on the server's side,
// it was approved (forgotten) or refused; and what a poll says of them.
void pairing_began(const ServerState& state, std::string_view poll, std::int64_t expires);
bool pairing_seen(const ServerState& state, std::string_view poll);
void pairing_decided(const ServerState& state, std::string_view poll, bool refused);
struct PairingSaid
{
    bool seen = false;
    std::string_view ended; // `refused` or `expired`; empty while it lives, or when it is not remembered
};
[[nodiscard]] PairingSaid pairing_said(const ServerState& state, std::string_view poll);
[[nodiscard]] Answer telemetry_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer telemetry_one_route(const ServerState& state, const ServerRequest& request,
    const Caller& caller, std::string_view console, std::string_view homebrew);
[[nodiscard]] Answer telemetry_choice_route(const ServerState& state, const ServerRequest& request,
    const Caller& caller, std::string_view console, std::string_view homebrew, std::string_view choice);

// Who calls (§ 4.2, § 5.1): no token (anonymous), a token of an account, or
// of an account that is frozen. A token is checked against the store; its
// scopes are the device's, cut back to the account's.
struct Caller
{
    enum class State : std::uint8_t
    {
        anonymous,
        active,
        frozen,
    };

    State state = State::anonymous;
    String name; // the account's, when there is one
    String device; // what the user calls the paired device, when there is one
    String device_id; // the paired device's id (`d_…`, § 5.7), when there is one
    Vector<String> scopes; // in the order of known_scopes
    std::optional<PublicKey> key; // the token is bound to it
    std::optional<RatingCap> rating_cap; // what its device may see (§ 5.6)
    std::int64_t paired = 0; // Unix seconds: when its device paired, by which it is held (§ 5.10)
    std::optional<Suspension> suspension; // why, with `state` frozen, when the store says (§ 5.11)

    // Whether a suspended access keeps its own messages (L-5.11-8), and nothing else (L-5.11-9).
    [[nodiscard]] bool keeps_messages() const noexcept
    {
        return has("messages") && (!suspension || suspension->messages);
    }

    explicit Caller(const Allocator& allocator)
        : name(allocator)
        , device(allocator)
        , device_id(allocator)
        , scopes(allocator)
    {
    }

    [[nodiscard]] bool has(std::string_view scope) const noexcept;
};

// The caller of `request`: 401 `unauthorized` for a token the store does not
// know (revoked and expired included), for another scheme, or for an empty
// token. A server with no AccountStore takes no token.
[[nodiscard]] std::expected<Caller, ProblemError> identify(
    const ServerState& state, const ServerRequest& request);
// The signature of a request that carries a token bound to a key (§ 5.4);
// nothing for a caller whose token has no key (unless the server takes only
// bound tokens). 401 with the code § 5.4 gives, 422 `digest_mismatch`.
[[nodiscard]] std::optional<ProblemError> check_request_signature(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
// The members of `suspension` as the handshake and the administration API give them (§ 5.11): `of` account,
// then what the operator wrote for the one suspended to read, and no more.
void write_suspension_members(json::Writer& w, const Suspension* why, const Allocator& allocator);
// The 403 `account_frozen` of a suspended access: the operator's words when they wrote some (L-5.11-7).
[[nodiscard]] ProblemError frozen_problem(const ServerState& state, const Caller& caller);
// Whether the caller may read the library (§ 5.1): nothing, or the problem.
[[nodiscard]] std::optional<ProblemError> check_library(const ServerState& state, const Caller& caller);
// The same for another scope of § 4.2: anonymous callers hold `library` and
// `cheats` on a server that asks for no token, nothing else.
// After a body that came at the client's pace, during which no work was open (Underway): opens `work`, then
// reads the token again. Whoever it was no longer is, their token revoked or their account deleted, writes
// nothing (§ 5.7). Nothing to do for a body the adapter held whole: the request's own work is still open.
[[nodiscard]] std::optional<ProblemError> check_again(const ServerState& state, const ServerRequest& request,
    std::string_view scope, std::optional<Underway::Work>& work);

[[nodiscard]] std::optional<ProblemError> check_scope(
    const ServerState& state, const Caller& caller, std::string_view scope);

// A 401 (§ 5.1); `invalid_token`: for a token the server does not know.
[[nodiscard]] ProblemError token_problem(
    const ServerState& state, std::string_view detail, bool invalid_token);
// A 429 with its Retry-After.
[[nodiscard]] ProblemError slow_problem(const ServerState& state, std::int64_t wait, std::string_view detail);
// The seconds to wait before `key` has another event, or 0 when it may, and then the event is recorded when
// `record`: `count` events at most in `window` seconds. The caller holds the mutex of `hits`.
[[nodiscard]] std::int64_t rate_wait(std::pmr::unordered_map<String, Vector<std::int64_t>>& hits,
    std::int64_t& swept, std::string_view key, std::uint32_t count, std::uint32_t window, std::int64_t now,
    bool record, const Allocator& allocator);

// The texts people write in a document (§ 5.2, § 5.8), or a 400: a device's name, and what a client says of
// itself, each without the spaces around it.
[[nodiscard]] std::expected<String, ProblemError> device_name_of(
    const ServerState& state, std::string_view given);
[[nodiscard]] std::expected<std::optional<ClientApp>, ProblemError> client_app_of(
    const ServerState& state, const std::optional<ClientApp>& given);
void write_client_app(json::Writer& w, const ClientApp& app);
void write_scopes(json::Writer& w, const Vector<String>& scopes);

// The families of the handshake's `features` that this server knows (§ 4.2), and those a caller is offered.
inline constexpr std::array served_families { std::string_view { "library" }, std::string_view { "titles" },
    std::string_view { "changes" }, std::string_view { "sections" }, std::string_view { "homebrew" },
    std::string_view { "saves" }, std::string_view { "cheats" }, std::string_view { "requests" },
    std::string_view { "pairing" }, std::string_view { "signatures" }, std::string_view { "admin" },
    std::string_view { "events" }, std::string_view { "peers" }, std::string_view { "sync" },
    std::string_view { "encrypted_saves" }, std::string_view { "deltas" }, std::string_view { "account" },
    std::string_view { "messages" }, std::string_view { "app_backups" }, std::string_view { "telemetry" },
    std::string_view { "queue" }, std::string_view { "offline" }, std::string_view { "groups" } };
struct Offered
{
    std::array<bool, served_families.size()> on {}; // in the order of `served_families`
    // One reading of the mode, which may change meanwhile
    AppBackupsMode backups_mode = AppBackupsMode::off;

    [[nodiscard]] bool has(std::string_view family) const noexcept;
};
[[nodiscard]] std::expected<Offered, ProblemError> offered_to(const ServerState& state, const Caller& caller);

// A maintenance (§ 4.4). What began, ended or changed since the streams and the app were last told is told
// now: at each request, and at each step of a stream.
void follow_maintenance(const ServerState& state);
// In how long a held request looks again, because one begins or ends then.
[[nodiscard]] std::optional<std::uint32_t> next_maintenance_ms(const ServerState& state);
// Whether one under way closes `family` to the caller.
[[nodiscard]] bool maintenance_closes(
    const ServerState& state, const Caller& caller, std::string_view family);
// The 503 of a token while the accounts cannot be read: nobody can say what it is worth (L-4.4-5).
[[nodiscard]] std::optional<ProblemError> accounts_unread(const ServerState& state);
// The handshake's `maintenance` as the caller reads it, in the best of the languages it wants.
[[nodiscard]] std::optional<SaidMaintenance> maintenance_for(const ServerState& state, const Caller& caller,
    const Offered& offered, std::span<const std::string_view> wanted);
void write_maintenance(json::Writer& w, const SaidMaintenance& said);
// The 503 of one that closes `family` to the caller (L-4.4-3); `sent` is a file about to be sent, which goes
// on for a while when it was begun before (L-4.4-10), and is noted as begun otherwise.
[[nodiscard]] std::optional<ProblemError> check_maintenance(const ServerState& state,
    const ServerRequest& request, const Caller& caller, std::string_view family,
    std::optional<SentFile> sent = std::nullopt);

// The line for the files (§ 25). Who it knows a caller by: its device, else its token, else its address.
[[nodiscard]] String line_key(const ServerState& state, const ServerRequest& request, const Caller& caller);
// The members of a place, in an object the caller has opened.
void write_place(json::Writer& w, const QueuePlace& said);
// Asked before the bytes of `file`, which `response` carries: the 503 that says its place to a client that
// can wait. One that cannot gets them, and is told that the server is busy (L-25.1-5).
[[nodiscard]] std::optional<ProblemError> check_line(const ServerState& state, const ServerRequest& request,
    const Caller& caller, const LibraryFile& file, ServerResponse& response);
[[nodiscard]] Answer queue_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer queue_pass_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
// The event `turn`, for the caller that line_key() names `key` and nobody else (L-25.2-5).
void record_turn(const ServerState& state, std::string_view key, std::uint32_t hold);

// Whether an address is of a private network or of this machine (L-19.7-4).
[[nodiscard]] bool on_private_network(std::string_view host) noexcept;

// What the server signs for when it is away (§ 27). The settings in force: `off` without a store.
[[nodiscard]] OfflineSettings offline_now(const ServerState& state);
// Why settings are not of § 27; empty when they are.
[[nodiscard]] std::string_view offline_settings_problem(const OfflineSettings& settings) noexcept;
// Whether a permit can be made for the caller: a device of an account, whose token is bound to its key.
[[nodiscard]] bool may_have_permit(const Caller& caller) noexcept;
[[nodiscard]] std::optional<ProblemError> check_bound(const ServerState& state, const Caller& caller);
[[nodiscard]] Answer offline_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer offline_files_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view root);
[[nodiscard]] Answer offline_withdrawn_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer offline_card_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
// Forgets the value of an account that was deleted: another of the same name gets another. Its permits are
// withdrawn at the next request of the family, with its devices.
[[nodiscard]] Result<void> forget_offline(const ServerState& state, std::string_view user);

// What the server says of itself (§ 4.2): `about`, `motd` and `language` of the handshake, checked at
// create(), and the icon, for whoever reaches the server.
// about_of() checks `about` alone, its icon without an address, and write_about() writes it in `language`.
[[nodiscard]] Result<AboutState> about_of(
    const ServerAbout& given, std::string_view language, const Allocator& allocator);
void write_about(json::Writer& w, const AboutState& about, std::string_view language);
[[nodiscard]] Result<void> take_presentation(ServerState& state, const ServerOptions& options);
// A ranking's title, in the best language for the caller.
[[nodiscard]] std::string_view ranking_title(
    const ServerState& state, const ServerRequest& request, Ranking ranking);
// The languages a caller accepts, the best first; the one its text is given in (L-2.2-1), and that text.
[[nodiscard]] Vector<std::string_view> wanted_languages(std::string_view header, const Allocator& allocator);
[[nodiscard]] std::string_view language_of(
    const Vector<ServerText>& texts, std::span<const std::string_view> wanted, std::string_view server);
[[nodiscard]] std::string_view in_language(const Vector<ServerText>& texts, std::string_view language);
void write_presentation(json::Writer& w, const ServerState& state, const ServerRequest& request,
    const Caller& caller, const Offered& offered);
[[nodiscard]] Answer icon_route(
    const ServerState& state, const ServerRequest& request, std::string_view name);

// One's own account (§ 5.8): `what` is empty for the account itself, `devices`, `current` or `activity`.
// Whether the caller may call it is checked before.
[[nodiscard]] Answer account_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view what);
// Whether the caller has an account that may do something: nothing, or the problem.
[[nodiscard]] std::optional<ProblemError> check_account(const ServerState& state, const Caller& caller);

// Notes when the caller's device came, once a minute at most (L-5.8-4).
void note_used(const ServerState& state, const Caller& caller);
// Keeps an item of an account's activity; what cannot be kept is lost, and fails nothing.
void note_activity(const ServerState& state, StoredActivity item);
// The same, of the caller's device and a title.
void note_title(const ServerState& state, const Caller& caller, std::string_view kind,
    std::string_view platform, std::string_view title_id);
// A device read a file of an app or of a homebrew (L-5.8-11).
void note_download(const ServerState& state, const Caller& caller, std::string_view file_name);
// Revokes a device's token (§ 5.8, L-5.8-6), notes it, and wakes the streams: its own end. `user`: its
// account, when the caller knows it. False when there is none.
[[nodiscard]] Result<bool> revoke_device(
    const ServerState& state, std::string_view id, std::string_view user);

// A title's name, from the library's titles, else its apps; empty when it knows none.
[[nodiscard]] Result<String> title_name(
    const ServerState& state, std::string_view platform, std::string_view title_id);

// Messages (§ 5.9), for a caller with the scope `messages`: the conversation, what is read, and one message.
[[nodiscard]] Answer messages_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer messages_read_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer message_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view id);
// The account's answer to one, and the image one holds.
[[nodiscard]] Answer message_answer_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view id);
[[nodiscard]] Answer message_image_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view sha256);
// The administrators' side of them, for a caller with the scope `admin`: the messages, whom one was written
// to, and the images to come.
[[nodiscard]] Answer admin_messages_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer message_recipients_route(
    const ServerState& state, const ServerRequest& request, std::string_view id);
[[nodiscard]] Answer admin_message_image_route(
    const ServerState& state, const ServerRequest& request, std::string_view sha256);
// What the administrators' messages may hold now; nothing beyond a text on a server without messages.
[[nodiscard]] OfferedParts parts_now(const ServerState& state);
// Whether the account says which messages it saw (L-5.9-53); nothing on a server that does not keep them.
[[nodiscard]] Result<std::optional<bool>> shares_views(const ServerState& state, std::string_view user);
// The account agrees, or stops; 403 where they are not kept.
[[nodiscard]] std::optional<ProblemError> share_views(
    const ServerState& state, std::string_view user, bool share);
// The messages an account sees, and those of the server it has not read.
struct MessageCounts
{
    std::uint64_t seen   = 0;
    std::uint64_t unread = 0;
    std::optional<std::uint64_t> quiet; // the unread ones of the level `quiet`, on a server that has it
};
[[nodiscard]] Result<MessageCounts> message_counts(const ServerState& state, std::string_view user);
// Erases the images whose last message is gone, and those no message named within a day (L-5.9-36). The
// caller holds the messages' mutex.
[[nodiscard]] Result<void> sweep_message_images(const ServerState& state);
// Erases an account's activity and messages (§ 5.7).
[[nodiscard]] Result<void> forget_account_data(const ServerState& state, std::string_view user);

// Events (§ 18): an event recorded for the callers who may see it. `data` is its
// document, a JSON object; `scope` the scope a caller needs; `user`, `platform`
// and `title_id` what it is about, each empty for none. Nothing without `events`.
void record_event(const ServerState& state, std::string_view event, std::string_view data,
    std::string_view scope, std::string_view user, std::string_view platform, std::string_view title_id,
    std::span<const LibraryChange> changes = {});
// The events that follow what a route did: a backup kept, a request made, changed or withdrawn, a
// pairing waiting.
void record_library_event(const ServerState& state, std::span<const LibraryChange> changes);
void record_save_event(const ServerState& state, std::string_view user, const Save& save);
void record_request_event(const ServerState& state, const StoredRequest& request, bool deleted);
// The event `message` (§ 18.2): of a new message, or, without one, of what an account read or removed; with
// each account's own count, given to it alone.
void record_message_event(
    const ServerState& state, const StoredMessage* message, std::span<const UnreadCount> counts);
// Erases what the events say of an account that is deleted (L-5.7-7), in the event log too; the other
// accounts' events and every id stay good.
[[nodiscard]] Result<void> forget_events(const ServerState& state, std::string_view user);
// Makes the streams and the held long polls look at their token again.
void wake_streams(const ServerState& state);
// An event as a line of the event log (persist.hpp).
[[nodiscard]] String event_line(const EventRecord& record, const Allocator& allocator);
// Marks `done` the open requests whose title has an app in the library now (Server::settle_requests()).
[[nodiscard]] Result<std::size_t> settle_open_requests(const ServerState& state);
// The library changed: a request or a step of a stream settles the open requests
// (ServerOptions::settle_requests).
void note_library_changed(const ServerState& state) noexcept;
void settle_if_pending(const ServerState& state);
// Reads the events of a previous run from the log (ServerOptions::event_log), or starts the log; the hub's
// epoch, floor and events are then those of the log.
[[nodiscard]] Result<void> open_event_log(ServerState& state, RandomSource& random);
void record_pairing_event(const ServerState& state, const PendingPairing& pairing);
// "10.0.0.0/8", "192.0.2.7", "::1"; none for anything else.
[[nodiscard]] std::optional<Network> parse_network(std::string_view text);
// The request with `remote` the address of who asks: the caller's behind a trusted proxy, and `remote_shared`
// when it is known to be a proxy's, or nobody's.
[[nodiscard]] ServerRequest seen_by(const ServerState& state, const ServerRequest& request);
// The address as text, an IPv4-mapped IPv6 one as its IPv4 address.
[[nodiscard]] String plain_address(std::string_view remote, const Allocator& allocator);
// The address a limit counts: an IPv4-mapped IPv6 address as its IPv4 one, any other IPv6 address as its /64
// (a network hands a host a whole /64, so a count per full address is one a client walks around), an IPv4
// address as it is. Text that is not an address is its own key.
[[nodiscard]] String limiter_key(std::string_view remote, const Allocator& allocator);
// The event `sync` (§ 18.2): a collection of the account `user` changed to revision `rev` (0: erased).
void record_sync_event(
    const ServerState& state, std::string_view user, std::string_view collection, std::uint64_t rev);
// Whether the caller may read any kind of event (§ 18.2): nothing, or the problem.
[[nodiscard]] std::optional<ProblemError> check_events(const ServerState& state, const Caller& caller);
// Who a caller is to what counts by caller: its token (a hash of its header), or its address (§ 18.4).
[[nodiscard]] String slot_key(const ServerState& state, const ServerRequest& request);
// The stream (§ 18.1) and the long poll of `changes` (§ 18.3).
[[nodiscard]] Answer events_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer long_poll_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
// The token of `changes` for now, with the events' place when the server offers them.
[[nodiscard]] String changes_token(const ServerState& state, const JournalPosition& journal);
// The members `added` and `removed` of the document of `changes` (§ 6.4).
void write_app_changes(json::Writer& w, const AppChanges& changes);

// Requests for games (§ 11), for a caller with the scope `requests`: each 404 when the server keeps none.
[[nodiscard]] Answer requests_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller);
[[nodiscard]] Answer request_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view id);

// Sync (§ 20), for a caller with the scope `sync.read` (reading) or `sync.write`: each 404 when the server
// keeps no sync data. `collection` is the name after /v1/sync/, empty for /v1/sync itself.
[[nodiscard]] Answer sync_route(const ServerState& state, const ServerRequest& request, const Caller& caller,
    std::string_view collection, bool whole);
// Erases an account's sync data (§ 5.7, L-20.5-3); nothing without a store.
[[nodiscard]] Result<void> forget_sync(const ServerState& state, std::string_view user);

// Grants for peers (§ 19.3), for a caller with the scope `library`: 404 when the server offers none.
[[nodiscard]] Answer grant_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view hex);

// The chunk index of a file (§ 22.1), for a caller with the scope `library`: 404 when the caller may not read
// the file or the library gives it no `chunks`. `hex` is the file's SHA-256.
[[nodiscard]] Answer chunks_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view hex);

// The admin's side of the requests (§ 11): every account's, and deciding an open one.
[[nodiscard]] Answer admin_requests_route(const ServerState& state, const ServerRequest& request);
[[nodiscard]] Answer admin_request_route(
    const ServerState& state, const ServerRequest& request, std::string_view id);

// The administration API (§ 5.7), for a caller with the scope `admin`: `resource` is users, devices,
// pairings, invitations or requests, `id` the name or the id after it, if any.
[[nodiscard]] Answer admin_route(const ServerState& state, const ServerRequest& request, const Caller& caller,
    std::string_view resource, std::string_view id);
// Whether the administration API has that route, and the methods it takes.
[[nodiscard]] std::string_view admin_methods(std::string_view resource, bool has_id) noexcept;

// Unix seconds as "2026-10-10T12:00:00Z".
[[nodiscard]] String utc_text(std::int64_t seconds, const Allocator& allocator);
// <verify> of a request: the approval page's address, absolute.
[[nodiscard]] std::expected<String, ProblemError> pairing_verify_url(
    const ServerState& state, const ServerRequest& request);
// Approves `entry` for the account `account` (§ 5.2, § 5.5, § 5.7): the scopes it asked for that `only` holds
// (all of them when `restrict` is false) and the account holds, the cap and the invitation it came by. The
// token waits for the device's next poll. Nothing when the pairing was decided meanwhile.
[[nodiscard]] Result<std::optional<Vector<String>>> approve_entry(const ServerState& state,
    const PendingPairing& entry, const StoredAccount& account, bool restrict,
    std::span<const std::string_view> only, const std::optional<RatingCap>& cap, std::string_view invitation,
    const Allocator& allocator);

// Pairing (§ 5.2): POST <base>/v1/pairing, GET <base>/v1/pairing/<poll>, and
// the approval page at ServerState::verify.
[[nodiscard]] Answer pairing_start(const ServerState& state, const ServerRequest& request);
[[nodiscard]] Answer pairing_poll(
    const ServerState& state, const ServerRequest& request, std::string_view poll);
[[nodiscard]] bool is_approval_path(const ServerState& state, std::string_view path) noexcept;
[[nodiscard]] Answer approval_page(const ServerState& state, const ServerRequest& request);

} // namespace lantern::detail
