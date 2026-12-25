// What a server signs for when it is away (SPEC.md § 27), and what it keeps
// to take it back: ServerOptions::offline.
//
// A permit cannot be called back. So the server remembers the list of each one
// that is still good, and compares it, at each request of the family, with what
// its device may read now: whatever took a right away (a device revoked, an
// account frozen, a file removed, a rating cap), what changed is withdrawn
// before the answer (L-27.3-1), without a hook in each place that changes a
// right.
//
// A server that forgot what it signed would never withdraw it (L-27.3-2): a
// real one keeps it with DurableOfflineStore (durable_stores.hpp).
#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/error.hpp>
#include <lantern/memory.hpp>
#include <lantern/offline.hpp>
#include <lantern/sha256.hpp>

namespace lantern
{

// What the server's owner chose of the permits: Server::set_offline_settings()
// changes it while the server runs.
struct OfflineSettings
{
    // Offers the family to nobody.
    bool off = false;
    // How many seconds a permit is good, 3600 to 2592000: the longest that a
    // right withdrawn can last at a holder cut off from the server, which an
    // owner is told where they set it (L-27.7-1).
    std::uint32_t lifetime = offline_lifetime;
    // Whether consoles give files on a permit too (§ 27.5).
    bool peers = false;

    friend bool operator==(const OfflineSettings&, const OfflineSettings&) = default;
};

// Who asks for a permit. The views are valid during the call.
struct OfflineQuery
{
    std::string_view platform; // the one the caller named; empty: none
    // The caller's network address, behind the proxies the server trusts too
    // (ServerOptions::trusted_proxies).
    std::string_view address;
    std::string_view account;
    std::string_view device_id;
};

// What a server asks of its app for the permits, each optional. Called from
// the threads that call Server::handle(), one at a time for away(): it answers
// from what it already knows, and calls no method of the server.
class OfflineApp
{
  public:
    OfflineApp()                             = default;
    OfflineApp(const OfflineApp&)            = default;
    OfflineApp(OfflineApp&&)                 = default;
    OfflineApp& operator=(const OfflineApp&) = default;
    OfflineApp& operator=(OfflineApp&&)      = default;
    virtual ~OfflineApp()                    = default;

    // The mirrors that take permits (§ 27.1), in the order to try them: each
    // checks them with an OfflineHolder. The server names 8 at most, and one
    // at a private address to a caller of a private network alone. An error
    // costs no permit: it goes without any.
    [[nodiscard]] virtual Result<Vector<OfflineMirror>> mirrors(
        const OfflineQuery& /*query*/, const Allocator& allocator)
    {
        return Vector<OfflineMirror>(allocator);
    }
    // Told of one that is not named, because its address is not HTTPS or is
    // not one: a mistake in the app's settings, for its log.
    virtual void left_out(const OfflineMirror& /*mirror*/) { }
    // The files that are away for a moment, on a disk that was unplugged, in
    // any order: the library does not list them now, and their permits stay
    // good. An error whose status() is 400 or more is the answer to whoever
    // asked, with its code and its retry_after(); a 500 otherwise. Nothing is
    // withdrawn then.
    [[nodiscard]] virtual Result<Vector<Digest>> away(const Allocator& allocator)
    {
        return Vector<Digest>(allocator);
    }
};

// A permit still good, as the server follows it: whose, and the list it stands
// for.
struct FollowedPermit
{
    using allocator_type = Allocator;

    String device; // the device's id
    String user; // its account
    String platform; // the one it asked for; empty: all
    Withdrawn::Keyid key {}; // the thumbprint of its key
    std::int64_t iat = 0;
    std::int64_t exp = 0; // the latest end of the permits this one stands for
    Digest root {};

    explicit FollowedPermit(const allocator_type& allocator = {})
        : device(allocator)
        , user(allocator)
        , platform(allocator)
    {
    }
    FollowedPermit(const FollowedPermit& other, const allocator_type& allocator)
        : device(other.device, allocator)
        , user(other.user, allocator)
        , platform(other.platform, allocator)
        , key(other.key)
        , iat(other.iat)
        , exp(other.exp)
        , root(other.root)
    {
    }
    FollowedPermit(FollowedPermit&& other, const allocator_type& allocator)
        : device(std::move(other.device), allocator)
        , user(std::move(other.user), allocator)
        , platform(std::move(other.platform), allocator)
        , key(other.key)
        , iat(other.iat)
        , exp(other.exp)
        , root(other.root)
    {
    }
    FollowedPermit(const FollowedPermit&)            = default;
    FollowedPermit(FollowedPermit&&)                 = default;
    FollowedPermit& operator=(const FollowedPermit&) = default;
    FollowedPermit& operator=(FollowedPermit&&)      = default;
    ~FollowedPermit()                                = default;
};

// The card of a console that shares: its peer's uid, the device it was given to,
// and when it ends.
struct KeptCard
{
    using allocator_type = Allocator;

    String peer;
    String device;
    std::int64_t exp = 0;

    explicit KeptCard(const allocator_type& allocator = {})
        : peer(allocator)
        , device(allocator)
    {
    }
    KeptCard(const KeptCard& other, const allocator_type& allocator)
        : peer(other.peer, allocator)
        , device(other.device, allocator)
        , exp(other.exp)
    {
    }
    KeptCard(KeptCard&& other, const allocator_type& allocator)
        : peer(std::move(other.peer), allocator)
        , device(std::move(other.device), allocator)
        , exp(other.exp)
    {
    }
    KeptCard(const KeptCard&)            = default;
    KeptCard(KeptCard&&)                 = default;
    KeptCard& operator=(const KeptCard&) = default;
    KeptCard& operator=(KeptCard&&)      = default;
    ~KeptCard()                          = default;
};

// The value of an account in a permit, which says nothing of it (L-27.1-4).
struct PermitAccount
{
    using allocator_type = Allocator;

    String user;
    String value;

    explicit PermitAccount(const allocator_type& allocator = {})
        : user(allocator)
        , value(allocator)
    {
    }
    PermitAccount(const PermitAccount& other, const allocator_type& allocator)
        : user(other.user, allocator)
        , value(other.value, allocator)
    {
    }
    PermitAccount(PermitAccount&& other, const allocator_type& allocator)
        : user(std::move(other.user), allocator)
        , value(std::move(other.value), allocator)
    {
    }
    PermitAccount(const PermitAccount&)            = default;
    PermitAccount(PermitAccount&&)                 = default;
    PermitAccount& operator=(const PermitAccount&) = default;
    PermitAccount& operator=(PermitAccount&&)      = default;
    ~PermitAccount()                               = default;
};

// All that an OfflineStore keeps, less the lists.
struct OfflineRecords
{
    using allocator_type = Allocator;

    Withdrawn withdrawn;
    Vector<FollowedPermit> permits;
    Vector<KeptCard> cards; // one for each peer
    Vector<PermitAccount> accounts;

    explicit OfflineRecords(const allocator_type& allocator = {})
        : withdrawn(allocator)
        , permits(allocator)
        , cards(allocator)
        , accounts(allocator)
    {
    }
    OfflineRecords(const OfflineRecords& other, const allocator_type& allocator)
        : withdrawn(other.withdrawn, allocator)
        , permits(other.permits, allocator)
        , cards(other.cards, allocator)
        , accounts(other.accounts, allocator)
    {
    }
    OfflineRecords(OfflineRecords&& other, const allocator_type& allocator)
        : withdrawn(std::move(other.withdrawn), allocator)
        , permits(std::move(other.permits), allocator)
        , cards(std::move(other.cards), allocator)
        , accounts(std::move(other.accounts), allocator)
    {
    }
    OfflineRecords(const OfflineRecords&)            = default;
    OfflineRecords(OfflineRecords&&)                 = default;
    OfflineRecords& operator=(const OfflineRecords&) = default;
    OfflineRecords& operator=(OfflineRecords&&)      = default;
    ~OfflineRecords()                                = default;
};

// The list a permit stands for, in ascending order, and its root.
struct PermitList
{
    Digest root {};
    std::span<const Digest> files;
};

// Where a server keeps what it signed. A method that fails gives
// Category::storage: the request is then a 500, and nothing was signed. The
// server makes one change at a time; two servers do not share a store.
class OfflineStore
{
  public:
    OfflineStore()                               = default;
    OfflineStore(const OfflineStore&)            = delete;
    OfflineStore& operator=(const OfflineStore&) = delete;
    OfflineStore(OfflineStore&&)                 = delete;
    OfflineStore& operator=(OfflineStore&&)      = delete;
    virtual ~OfflineStore()                      = default;

    // What keep() was last given; empty at first.
    [[nodiscard]] virtual Result<OfflineRecords> records(const Allocator& allocator) = 0;
    // The list of this root; nothing when it has none: what its permits opened
    // is then withdrawn whole.
    [[nodiscard]] virtual Result<std::optional<Vector<Digest>>> list(
        const Digest& root, const Allocator& allocator)
        = 0;
    // Keeps `records` in place of the last ones, and the lists of `added`,
    // whole or not at all, and through a power cut once it returned. The lists
    // that no permit of `records` names go.
    [[nodiscard]] virtual Result<void> keep(const OfflineRecords& records, std::span<const PermitList> added)
        = 0;
};

// Held in memory, behind a mutex, for tests and demos: a server that restarts
// with it forgets the permits it signed, and never withdraws them.
class MemoryOfflineStore final : public OfflineStore
{
  public:
    explicit MemoryOfflineStore(const Allocator& allocator = {});

    [[nodiscard]] Result<OfflineRecords> records(const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<Vector<Digest>>> list(
        const Digest& root, const Allocator& allocator) override;
    [[nodiscard]] Result<void> keep(
        const OfflineRecords& records, std::span<const PermitList> added) override;

  private:
    Allocator allocator_;
    std::mutex mutex_;
    OfflineRecords records_;
    std::pmr::map<Digest, Vector<Digest>> lists_;
};

} // namespace lantern
