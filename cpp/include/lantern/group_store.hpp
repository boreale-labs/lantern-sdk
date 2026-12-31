// What a server keeps of its accounts' groups (SPEC.md § 28): the interface the server core asks, and a
// complete store held in memory; DurableGroupStore (durable_stores.hpp) keeps it across a restart.
//
// A store holds, for each account, homebrew, device and name, the last sealed document taken, as sent, and
// reads none: it has no key. The server does the protocol's work: who may take part, the turns, the limits
// and what is erased.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/error.hpp>
#include <lantern/memory.hpp>

namespace lantern
{

// A sealed document as it was sent (`sealed`, its base64), and `change`, the store's count when it was kept:
// what an answer's `since` is compared with.
struct StoredGroupDocument
{
    using allocator_type = Allocator;

    String user;
    String homebrew;
    String device; // its `device_id`
    String name;
    std::uint64_t seq = 0;
    String sealed;
    std::uint64_t change = 0;

    StoredGroupDocument()
        : StoredGroupDocument(allocator_type {})
    {
    }
    explicit StoredGroupDocument(const allocator_type& allocator)
        : user(allocator)
        , homebrew(allocator)
        , device(allocator)
        , name(allocator)
        , sealed(allocator)
    {
    }
    StoredGroupDocument(const StoredGroupDocument& other, const allocator_type& allocator)
        : user(other.user, allocator)
        , homebrew(other.homebrew, allocator)
        , device(other.device, allocator)
        , name(other.name, allocator)
        , seq(other.seq)
        , sealed(other.sealed, allocator)
        , change(other.change)
    {
    }
    StoredGroupDocument(StoredGroupDocument&& other, const allocator_type& allocator)
        : user(std::move(other.user), allocator)
        , homebrew(std::move(other.homebrew), allocator)
        , device(std::move(other.device), allocator)
        , name(std::move(other.name), allocator)
        , seq(other.seq)
        , sealed(std::move(other.sealed), allocator)
        , change(other.change)
    {
    }
    StoredGroupDocument(const StoredGroupDocument&)            = default;
    StoredGroupDocument(StoredGroupDocument&&)                 = default;
    StoredGroupDocument& operator=(const StoredGroupDocument&) = default;
    StoredGroupDocument& operator=(StoredGroupDocument&&)      = default;
    ~StoredGroupDocument()                                     = default;
};

// Several threads call it; the server makes its checks and the change they lead to one step. A method that
// fails (Category::storage) makes the request a 500.
class GroupStore
{
  public:
    GroupStore()                             = default;
    GroupStore(const GroupStore&)            = default;
    GroupStore(GroupStore&&)                 = default;
    GroupStore& operator=(const GroupStore&) = default;
    GroupStore& operator=(GroupStore&&)      = default;
    virtual ~GroupStore()                    = default;

    // What an account's devices keep, every homebrew.
    [[nodiscard]] virtual Result<Vector<StoredGroupDocument>> documents(
        std::string_view user, const Allocator& allocator)
        = 0;
    // Keeps each, all or none, in place of the one of its account, homebrew, device and name, with the next
    // `change`, set here.
    [[nodiscard]] virtual Result<void> keep(std::span<const StoredGroupDocument> documents) = 0;
    // The `change` of the last document kept, never one given before; 0 at first.
    [[nodiscard]] virtual Result<std::uint64_t> change() = 0;
    // Notes when a device last passed, Unix seconds to the minute.
    [[nodiscard]] virtual Result<void> saw(std::string_view device, std::int64_t at)        = 0;
    [[nodiscard]] virtual Result<std::optional<std::int64_t>> seen(std::string_view device) = 0;
    // The accounts whose devices keep something, each once.
    [[nodiscard]] virtual Result<Vector<String>> users(const Allocator& allocator) = 0;
    // Erases documents: of `user`, of one homebrew or of all (empty), of one device or of all (empty). With
    // `user` empty, `device` is not: all that device keeps, whosever it is.
    [[nodiscard]] virtual Result<void> erase(
        std::string_view user, std::string_view homebrew, std::string_view device)
        = 0;
    // Erases everything: the server's owner turned the family off (L-28-12).
    [[nodiscard]] virtual Result<void> clear() = 0;
};

// Groups held in memory, behind a mutex: gone with the process, which L-28-40 has its devices send again.
class MemoryGroupStore : public GroupStore
{
  public:
    explicit MemoryGroupStore(const Allocator& allocator = {});

    [[nodiscard]] Result<Vector<StoredGroupDocument>> documents(
        std::string_view user, const Allocator& allocator) override;
    [[nodiscard]] Result<void> keep(std::span<const StoredGroupDocument> documents) override;
    [[nodiscard]] Result<std::uint64_t> change() override;
    [[nodiscard]] Result<void> saw(std::string_view device, std::int64_t at) override;
    [[nodiscard]] Result<std::optional<std::int64_t>> seen(std::string_view device) override;
    [[nodiscard]] Result<Vector<String>> users(const Allocator& allocator) override;
    [[nodiscard]] Result<void> erase(
        std::string_view user, std::string_view homebrew, std::string_view device) override;
    [[nodiscard]] Result<void> clear() override;

  protected:
    struct Seen
    {
        String device;
        std::int64_t at = 0;
    };

    // After every change, with the mutex held: what a durable store writes.
    [[nodiscard]] virtual Result<void> changed() { return {}; }

    Allocator allocator_;
    std::mutex mutex_;
    // From the clock: a `since` from before a restart stays behind what is kept after it.
    std::uint64_t change_ = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch())
                                                           .count());
    Vector<StoredGroupDocument> kept_;
    Vector<Seen> seen_;

  private:
    // The `seen` of devices that keep nothing go.
    void forget_unkept();
};

} // namespace lantern
