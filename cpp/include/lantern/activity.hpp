// What an account's devices did (SPEC.md § 5.8), on the server's side: the
// interface the server core asks, and a complete store held in memory.
//
// The server does the protocol's work: it notes a pairing, a sign-out, a file
// read, a backup and a request as they happen, keeps one download per device
// and per title or homebrew within a day (L-5.8-11), erases what is older
// than `activity_days` (L-5.8-12) and forgets an account that is deleted.
// What is kept holds no address, key or token (L-5.8-4): a device's name and
// id, and the title. Every method is atomic; several threads call them.
#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string_view>
#include <utility>

#include <lantern/error.hpp>
#include <lantern/memory.hpp>

namespace lantern
{

// The items kept per account, the oldest erased beyond.
inline constexpr std::size_t activity_limit = 1000;
// How many days a server may keep an item (§ 5.8), and a fair default.
inline constexpr std::uint32_t activity_days_limit   = 90;
inline constexpr std::uint32_t activity_days_default = 30;

// Whether this library knows a kind of item: a client skips the others (L-5.8-10).
[[nodiscard]] constexpr bool is_activity_kind(std::string_view kind) noexcept
{
    return kind == "download" || kind == "save" || kind == "request" || kind == "signed_in"
        || kind == "signed_out";
}

// An item, as kept: `user`, `device_id` and `seq` beside what clients read. An empty text is one it has not.
struct StoredActivity
{
    using allocator_type = Allocator;

    String id; // `a_` and letters, digits, `_` and `-`
    String user; // the account
    String kind; // `download`, `save`, `request`, `signed_in` or `signed_out`
    std::int64_t time = 0; // Unix seconds
    String device; // the device's name, as it was then
    String device_id;
    String platform;
    String title_id;
    String homebrew; // the homebrew's id
    String name; // the name of the title or of the homebrew, when the library knows it
    std::uint64_t seq = 0; // its order, which the store gives

    StoredActivity()
        : StoredActivity(allocator_type {})
    {
    }
    explicit StoredActivity(const allocator_type& allocator)
        : id(allocator)
        , user(allocator)
        , kind(allocator)
        , device(allocator)
        , device_id(allocator)
        , platform(allocator)
        , title_id(allocator)
        , homebrew(allocator)
        , name(allocator)
    {
    }
    StoredActivity(const StoredActivity& other, const allocator_type& allocator)
        : id(other.id, allocator)
        , user(other.user, allocator)
        , kind(other.kind, allocator)
        , time(other.time)
        , device(other.device, allocator)
        , device_id(other.device_id, allocator)
        , platform(other.platform, allocator)
        , title_id(other.title_id, allocator)
        , homebrew(other.homebrew, allocator)
        , name(other.name, allocator)
        , seq(other.seq)
    {
    }
    StoredActivity(StoredActivity&& other, const allocator_type& allocator)
        : id(std::move(other.id), allocator)
        , user(std::move(other.user), allocator)
        , kind(std::move(other.kind), allocator)
        , time(other.time)
        , device(std::move(other.device), allocator)
        , device_id(std::move(other.device_id), allocator)
        , platform(std::move(other.platform), allocator)
        , title_id(std::move(other.title_id), allocator)
        , homebrew(std::move(other.homebrew), allocator)
        , name(std::move(other.name), allocator)
        , seq(other.seq)
    {
    }
    StoredActivity(const StoredActivity&)            = default;
    StoredActivity(StoredActivity&&)                 = default;
    StoredActivity& operator=(const StoredActivity&) = default;
    StoredActivity& operator=(StoredActivity&&)      = default;
    ~StoredActivity()                                = default;

    // Whether both are a download of the same thing by the same device.
    [[nodiscard]] bool same_download(const StoredActivity& other) const noexcept;
};

// Where a server keeps the accounts' activity. A method that fails
// (Category::storage) makes the request that reads or erases it a 500; an
// item that could not be kept fails nothing.
class ActivityStore
{
  public:
    ActivityStore()                                = default;
    ActivityStore(const ActivityStore&)            = default;
    ActivityStore(ActivityStore&&)                 = default;
    ActivityStore& operator=(const ActivityStore&) = default;
    ActivityStore& operator=(ActivityStore&&)      = default;
    virtual ~ActivityStore()                       = default;

    // Keeps an item as its account's newest (the store gives its `seq`); false, and nothing kept, for a
    // download already kept after `since` (same_download()). Beyond activity_limit items, the account's
    // oldest go.
    [[nodiscard]] virtual Result<bool> add(const StoredActivity& item, std::int64_t since) = 0;
    // An account's items of after `since`, the newest first.
    [[nodiscard]] virtual Result<Vector<StoredActivity>> activity(
        std::string_view user, std::int64_t since, const Allocator& allocator)
        = 0;
    // Erases every account's items of `until` or before.
    [[nodiscard]] virtual Result<void> purge(std::int64_t until) = 0;
    // Erases an account's items (its own DELETE, or its account deleted).
    [[nodiscard]] virtual Result<void> forget(std::string_view user) = 0;
};

// Activity held in memory, behind a mutex (DurableActivityStore keeps it across a restart).
class MemoryActivityStore : public ActivityStore
{
  public:
    explicit MemoryActivityStore(const Allocator& allocator = {});

    [[nodiscard]] Result<bool> add(const StoredActivity& item, std::int64_t since) override;
    [[nodiscard]] Result<Vector<StoredActivity>> activity(
        std::string_view user, std::int64_t since, const Allocator& allocator) override;
    [[nodiscard]] Result<void> purge(std::int64_t until) override;
    [[nodiscard]] Result<void> forget(std::string_view user) override;

  private:
    friend class DurableActivityStore;

    // Called with the lock held after a change: a durable store saves the items here; a failure fails the
    // call whose change it was, and the change is undone in memory.
    [[nodiscard]] virtual Result<void> changed() { return {}; }
    // Keeps `next` in place of what is kept, unless it cannot be saved.
    [[nodiscard]] Result<void> replace(Vector<StoredActivity> next);

    Allocator allocator_;
    std::mutex mutex_;
    Vector<StoredActivity> kept_; // the oldest first
    std::uint64_t seq_ = 0;
};

} // namespace lantern
