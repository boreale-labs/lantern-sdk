// When the server is away (SPEC.md § 27): what it signs in advance, for some
// days, and what a client and a console that shares do with it.
//
// - A permit says that one device, by its key, may read the files of a list;
//   it carries the root of a Merkle tree over that list, and the device proves
//   with a few hashes that a file is in it. A card says that a certificate is
//   one of the server's consoles'. What the server takes back, it says in a
//   signed list, Withdrawn. All three are signed by its grant key (the
//   handshake's peers.key), each for a purpose of its own.
// - A client keeps a KeptPermit (Client::permit(), once a day), and reads with
//   it by a NearbyFile (nearby.hpp).
// - A console that shares checks each request with an OfflineHolder, which a
//   PeerGate (peers.hpp) asks.
//
// Nothing here has networking of its own. Test vectors: vectors/offline.json.
#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/document.hpp>
#include <lantern/ed25519.hpp>
#include <lantern/error.hpp>
#include <lantern/http_signature.hpp>
#include <lantern/memory.hpp>
#include <lantern/peers.hpp>
#include <lantern/sha256.hpp>

namespace lantern
{

// § 13: the files of a permit, the entries of each list of what was
// withdrawn, the mirrors of a permit, and a statement or a proof in bytes.
inline constexpr std::size_t offline_files_limit     = 100'000;
inline constexpr std::size_t offline_withdrawn_limit = 50'000;
inline constexpr std::size_t offline_mirrors_limit   = 8;
inline constexpr std::size_t offline_statement_limit = 1024;
// A request on a permit is signed within this long of the holder's time
// (L-27.4-3), in seconds.
inline constexpr std::int64_t offline_skew = 300;
// A holder asks its server what was withdrawn within this long (L-27.4-5),
// and waits for it no longer than that; a client waits for its own as long
// (L-27.6-1).
inline constexpr std::chrono::seconds offline_ask_every { 60 };
inline constexpr std::chrono::seconds offline_ask_timeout { 10 };
// A client asks for a permit once in this long at most (§ 27.6), in seconds.
inline constexpr std::int64_t offline_permit_every = 86400;
// For how long a permit and a card are good (`offline.lifetime`), in seconds:
// a good default, the least and the most.
inline constexpr std::uint32_t offline_lifetime       = 604'800;
inline constexpr std::uint32_t offline_lifetime_least = 3600;
inline constexpr std::uint32_t offline_lifetime_most  = 2'592'000;

// What a permit states (§ 27.1).
struct PermitClaims
{
    std::array<char, 64> account_text {};
    std::size_t account_size = 0;
    std::uint64_t count      = 0; // the files of its list
    std::int64_t exp         = 0;
    std::int64_t iat         = 0;
    PublicKey key {}; // the device's
    Digest root {};

    // The same for the devices of one account; it says nothing else.
    [[nodiscard]] std::string_view account() const noexcept { return { account_text.data(), account_size }; }
};

// What a card states (§ 27.5).
struct CardClaims
{
    std::int64_t exp = 0;
    std::int64_t iat = 0;
    std::array<char, 36> peer {};
    Digest spki {};

    [[nodiscard]] std::string_view peer_view() const noexcept { return { peer.data(), peer.size() }; }
};

// A permit, or a card, that `server` signed, in the one form it may have;
// Category::refused otherwise. Its end is the caller's to check, by its own
// time.
[[nodiscard]] Result<PermitClaims> verify_permit(std::string_view permit, const GrantKey& server) noexcept;
[[nodiscard]] Result<CardClaims> verify_card(std::string_view card, const GrantKey& server) noexcept;

// The root of the tree over a permit's list (§ 27.2, RFC 9162 § 2.1.1).
[[nodiscard]] Digest files_root(std::span<const Digest> files) noexcept;
// `Lantern-Proof` for a file of the list, which is in ascending order;
// Category::usage for a file it does not have.
[[nodiscard]] Result<String> file_proof(
    std::span<const Digest> files, const Digest& sha256, const Allocator& allocator = {});
// Whether `proof`, as received, leads from the file to `root` (L-27.4-4).
[[nodiscard]] bool proof_leads(
    std::string_view proof, const Digest& sha256, std::uint64_t count, const Digest& root) noexcept;

// What a server took back (§ 27.3): each list in ascending order, with a time.
struct Withdrawn
{
    using allocator_type = Allocator;
    using Keyid          = std::array<char, 43>;

    std::int64_t iat = 0; // when it last changed
    Vector<std::pair<Keyid, std::int64_t>> keys;
    Vector<std::pair<Digest, std::int64_t>> files;

    explicit Withdrawn(const Allocator& allocator = {})
        : keys(allocator)
        , files(allocator)
    {
    }
    Withdrawn(const Withdrawn& other, const allocator_type& allocator)
        : iat(other.iat)
        , keys(other.keys, allocator)
        , files(other.files, allocator)
    {
    }
    Withdrawn(Withdrawn&& other, const allocator_type& allocator)
        : iat(other.iat)
        , keys(std::move(other.keys), allocator)
        , files(std::move(other.files), allocator)
    {
    }
    Withdrawn(const Withdrawn&)            = default;
    Withdrawn(Withdrawn&&)                 = default;
    Withdrawn& operator=(const Withdrawn&) = default;
    Withdrawn& operator=(Withdrawn&&)      = default;
    ~Withdrawn()                           = default;
    // Whether `permit` no longer opens the file `sha256`.
    [[nodiscard]] bool ends(const PermitClaims& permit, const Digest& sha256) const noexcept;
};

// The document of GET <base>/v1/offline/withdrawn, when `server` signed it;
// an error otherwise, a newer schema included (L-27.4-6).
[[nodiscard]] Result<Withdrawn> read_withdrawn(
    std::string_view text, const GrantKey& server, const DecodeOptions& options = {});

// A server's side: the permit, the card and the document of what was withdrawn
// that `claims` or `what` state, signed by the grant key of `seed` for the
// server `uid`, in the one form each may have. Category::usage for what that
// form cannot state. A Server (server.hpp) does it all by itself, with
// ServerOptions::offline.
[[nodiscard]] Result<String> sign_permit(const Ed25519Seed& seed, std::string_view uid,
    const PermitClaims& claims, const Allocator& allocator = {});
[[nodiscard]] Result<String> sign_card(
    const Ed25519Seed& seed, std::string_view uid, const CardClaims& claims, const Allocator& allocator = {});
[[nodiscard]] Result<String> sign_withdrawn(
    const Ed25519Seed& seed, std::string_view uid, const Withdrawn& what, const Allocator& allocator = {});

// A client's side.

// A mirror that takes permits: its base, and the fingerprint of its
// certificate when no CA vouches for it.
struct OfflineMirror
{
    using allocator_type = Allocator;

    String url;
    std::optional<Digest> spki;

    explicit OfflineMirror(const allocator_type& allocator = {})
        : url(allocator)
    {
    }
    OfflineMirror(const OfflineMirror& other, const allocator_type& allocator)
        : url(other.url, allocator)
        , spki(other.spki)
    {
    }
    OfflineMirror(OfflineMirror&& other, const allocator_type& allocator)
        : url(std::move(other.url), allocator)
        , spki(other.spki)
    {
    }
    OfflineMirror(const OfflineMirror&)            = default;
    OfflineMirror(OfflineMirror&&) noexcept        = default;
    OfflineMirror& operator=(const OfflineMirror&) = default;
    OfflineMirror& operator=(OfflineMirror&&)      = default;
    ~OfflineMirror()                               = default;
};

// What a client keeps of a server for when it is away (§ 27.6), for each
// profile of the console.
//
// Keep what write() gives where the token is kept, and write it with the
// catalogue so that a power cut leaves the old ones or the new ones. Erase it
// when its user signs out or removes the server, and when a call fails with an
// error for which offline_erases() is true (L-27.6-2); never because the
// server is away. Do not show a file as available because it is listed: it may
// be that nobody nearby holds it (L-27.6-6).
struct KeptPermit
{
    String uid; // the server's
    PublicKey key {}; // its grant key
    String permit;
    PermitClaims claims;
    Vector<Digest> files; // in ascending order
    Vector<OfflineMirror> mirrors;
    bool peers         = false; // whether the server lets consoles give files on a permit
    std::int64_t asked = 0; // when it was given, by the server's time

    explicit KeptPermit(const Allocator& allocator = {})
        : uid(allocator)
        , permit(allocator)
        , files(allocator)
        , mirrors(allocator)
    {
    }

    [[nodiscard]] GrantKey server() const noexcept { return { .uid = uid, .key = key }; }
    [[nodiscard]] bool lists(const Digest& sha256) const noexcept;
    [[nodiscard]] bool good(std::int64_t now) const noexcept { return now < claims.exp; }

    // As JSON, appended to `out`; and back, checked again whole. An error for
    // anything else, a newer schema included: treat it as none kept.
    void write(String& out) const;
    [[nodiscard]] static Result<KeptPermit> read(std::string_view text, const DecodeOptions& options = {});
};

// What a client checks of a permit and its list before it keeps them
// (L-27.2-2): `lifetime` is the handshake's, `now` the server's time.
// Category::integrity says what is wrong.
[[nodiscard]] Result<PermitClaims> check_permit(std::string_view permit, std::span<const Digest> files,
    const GrantKey& server, const PublicKey& device, std::uint64_t lifetime, std::int64_t now) noexcept;

// Whether a permit may go to the peer `peer` (L-27.5-7): `card` is what it
// gave, `presented` the fingerprint of the certificate of the connection then
// used, nothing over plain HTTP.
[[nodiscard]] bool vouched_for(std::string_view card, const GrantKey& server, std::string_view peer,
    const std::optional<Digest>& presented, std::int64_t now) noexcept;

enum class WithoutServer : std::uint8_t
{
    server, // its answer: go by it
    permit, // it is away: the permit may be used (L-27.6-1)
    erase, // the permit and its list are to be erased (L-27.6-2)
};
// What a client does of its server's answer; `status` is nothing when none
// came for 10 seconds, `code` the problem's as written.
[[nodiscard]] WithoutServer without_server(
    std::optional<std::uint16_t> status, std::string_view code = {}) noexcept;
// Whether what a server answered has its permit erased.
[[nodiscard]] bool offline_erases(const Error& error) noexcept;

enum class AfterHolder : std::uint8_t
{
    keep, // what it gives, once checked
    sign, // once more, by the holder's time
    next, // the next holder
};
// What a client does of a holder's answer (L-27.6-5): `signed_at` is the
// `created` it signed with, `date` the answer's Date, `again` whether it
// signed twice already.
[[nodiscard]] AfterHolder after_holder(std::optional<std::uint16_t> status, std::int64_t signed_at,
    std::optional<std::int64_t> date, bool again) noexcept;

// A holder's side (§ 27.4): a console that shares.

// What its server answered to the question of what was withdrawn.
struct WithdrawnAnswer
{
    std::optional<std::uint16_t> status; // nothing: no whole answer within 10 seconds
    String body; // of a 200
    std::optional<std::int64_t> date; // its Date, in Unix seconds

    explicit WithdrawnAnswer(const Allocator& allocator = {})
        : body(allocator)
    {
    }
};

// What a holder asks of its app.
class OfflineHome
{
  public:
    OfflineHome()                              = default;
    OfflineHome(const OfflineHome&)            = default;
    OfflineHome(OfflineHome&&)                 = default;
    OfflineHome& operator=(const OfflineHome&) = default;
    OfflineHome& operator=(OfflineHome&&)      = default;
    virtual ~OfflineHome()                     = default;

    // Client::ask_withdrawn(), by a client of its own: called from the thread
    // of OfflineHolder::follow().
    [[nodiscard]] virtual WithdrawnAnswer ask_withdrawn() = 0;
    // Keeps `kept` through a restart (L-27.4-7), for OfflineHolderOptions::kept.
    // A failure is not a reason to refuse what the holder may serve now.
    virtual void keep(std::string_view kept) = 0;
};

struct OfflineHolderOptions
{
    // Its server, read over a connection that was authenticated (L-27.4-1).
    // Copied, as all of this is.
    GrantKey server;
    // The certificate it shows; nothing over plain HTTP, which it takes on
    // loopback alone, for tests (L-27.4-9).
    std::optional<Digest> spki;
    // Whom its user lets it serve (L-27.5-6): the devices of the account of its
    // own permit (KeptPermit::claims.account()), or all those of the server.
    std::string_view account;
    bool everyone = false;
    // What OfflineHome::keep() was given before a restart; empty the first
    // time. Without it, a holder that starts while its server is away serves
    // nobody.
    std::string_view kept;
    // The names of a mirror whose certificate another program holds, with
    // their port unless it is 443: enough without the fingerprint (L-27.4-11).
    std::span<const std::string_view> hosts;
    DecodeOptions decode {};
};

// Why a holder does not serve: for its own log, the answer is the same
// whatever the reason (L-27.4-8).
enum class OfflineRefusal : std::uint8_t
{
    none, // it serves
    server, // its server refused it, or never gave it a list; or its user shares no more
    plain, // in clear, off loopback
    permit, // not its server's, or past its end
    account, // another account's than its own
    holder, // made for another holder
    proof, // the file is not of the permit's list
    withdrawn,
    signature, // not the device's, too old, or seen before
    busy, // too many requests of this device to remember: 429
};

struct HolderRequest
{
    std::string_view method;
    std::string_view url; // absolute, as target_uri() takes it
    Digest sha256 {}; // the file of its path
    std::string_view permit; // Lantern-Permit
    std::string_view proof; // Lantern-Proof
    std::string_view holder; // Lantern-Holder
    std::string_view signature_input;
    std::string_view signature;
};

// It asks its server once a minute. Call follow() every few seconds from a
// thread of the app's while it shares, so that no request waits for the answer;
// without it, a request that comes a minute after the last answer asks itself,
// and waits ten seconds at most. It may be used from several threads.
class OfflineHolder
{
  public:
    // `home` and `clock` must outlive it.
    OfflineHolder(const OfflineHolderOptions& options, OfflineHome& home, Clock& clock);
    OfflineHolder(const OfflineHolder&)            = delete;
    OfflineHolder& operator=(const OfflineHolder&) = delete;
    OfflineHolder(OfflineHolder&&)                 = delete;
    OfflineHolder& operator=(OfflineHolder&&)      = delete;
    virtual ~OfflineHolder()                       = default;

    // Asks the server again when it is time, and returns at once when it is not:
    // whether this holder may serve.
    bool follow();
    [[nodiscard]] OfflineRefusal check(const HolderRequest& request);

    // The card its server gave it (Client::share_card()), which it gives to
    // whoever connects; empty: none. Ask for one each day while it shares.
    // OfflineHome::keep() is given it from the next minute on; keep kept() to
    // have it through a restart at once.
    void set_card(std::string_view card);
    [[nodiscard]] String card(const Allocator& allocator = {}) const;
    [[nodiscard]] std::string_view server_uid() const noexcept { return uid_; }
    // Whether `host`, as a request's Host names it, is one of
    // OfflineHolderOptions::hosts.
    [[nodiscard]] bool fronted(std::string_view host) const noexcept;

    // Off: it serves nothing on a permit and gives no card. To call when its
    // user stops sharing, when the server says that `offline.peers` is not
    // true, and when it refuses a card (L-27.5-9). On when made.
    void set_enabled(bool enabled);
    // The time it goes by: its clock, never before the last its server gave
    // (L-27.4-2). Its answers' Date must be this one (L-27.4-3).
    [[nodiscard]] std::int64_t now() const;
    // What OfflineHome::keep() is given: the last list, the time and the card.
    // Empty when what was kept is of a newer version, not to be written over.
    [[nodiscard]] String kept() const;

  protected:
    // What the minutes are counted with. The wall clock counts too: a console
    // that slept asks again whatever this one says.
    [[nodiscard]] virtual std::chrono::steady_clock::time_point elapsed() const noexcept
    {
        return std::chrono::steady_clock::now();
    }

  private:
    using Time = std::chrono::steady_clock::time_point;
    struct Moment
    {
        Time steady;
        std::int64_t wall = 0;
    };
    struct Seen
    {
        Digest nonce {};
        std::uint64_t device = 0;
        Time at;
    };

    [[nodiscard]] Moment moment() const;
    [[nodiscard]] bool due(const std::optional<Moment>& since) const;
    void ask();
    [[nodiscard]] bool serves() const;
    void learn(const WithdrawnAnswer& answer);
    [[nodiscard]] OfflineRefusal take_nonce(std::string_view keyid, std::string_view nonce);

    Allocator allocator_;
    DecodeOptions decode_;
    String uid_;
    PublicKey key_;
    std::optional<Digest> spki_;
    bool everyone_;
    String account_;
    Vector<String> hosts_;
    OfflineHome* home_;
    Clock* clock_;

    mutable std::mutex mutex_; // what it knows
    std::mutex asking_; // one question at a time
    bool enabled_ = true;
    bool refused_ = false;
    bool keeps_   = true; // false over what a newer version kept
    String card_;
    String document_; // the last list, as received
    std::optional<Withdrawn> withdrawn_;
    std::int64_t given_ = 0; // the last time its server gave
    std::optional<Moment> began_; // the last question
    std::optional<Moment> ended_;
    Vector<Seen> seen_; // the nonces of the last ten minutes, the oldest first
};

} // namespace lantern
