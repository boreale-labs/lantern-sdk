// The line for a server's files (SPEC.md § 25): a server that cannot send them
// to everyone at a good speed serves some while the others wait, and tells
// each its place. It is no failure: a download that waits begins by itself.
//
// An app that lets its users wait gives its clients a ServerLine and a
// PaceWatch (ClientConfig::line, ClientConfig::pace):
//
//     bool queued(const QueuePlace& place) override // of the PaceWatch
//     {
//         screen.waiting(place.position, place.wait); // "4th in line, about 6 minutes"
//         return !screen.cancelled;                   // false gives the place back
//     }
//
// Without them the server is not told that this client can wait, and sends the
// bytes, slowly while others wait.
//
// Test vectors: vectors/queue.json.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string_view>

#include <lantern/memory.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// The seconds before a client asks again, when an answer does not say.
inline constexpr std::uint32_t queue_retry = 60;

// The states of a place (§ 25.2): none, and a file asked now would be sent; none, and it would wait; it
// waits; its turn has come.
inline constexpr std::string_view place_free    = "free";
inline constexpr std::string_view place_full    = "full";
inline constexpr std::string_view place_waiting = "waiting";
inline constexpr std::string_view place_turn    = "turn";

// What a client keeps of a place (L-25.5-5): nothing for a state it does not know, and without the fields
// that are not of their form or do not go with the state. One that waits always has its `retry` and its
// `keep`.
[[nodiscard]] std::optional<QueuePlace> read_place(const QueuePlace& said, const Allocator& allocator = {});
// The place of a 503 `queued`, whatever it says of it: one that waits. `retry_after`: its Retry-After, 0
// without one that can be read.
[[nodiscard]] QueuePlace read_refused_place(
    const std::optional<QueuePlace>& said, std::uint32_t retry_after, const Allocator& allocator = {});

// Whether a client may ask for a file's bytes, `waited` after it read `place` (what read_place() gave);
// `told`: the event `turn` came since (L-25.5-2).
[[nodiscard]] bool may_take(
    const std::optional<QueuePlace>& place, std::chrono::seconds waited, bool told = false) noexcept;

// Where this device stands in the line of one server. Give one to all the clients of a server and of a token
// (ClientConfig::line), and they wait together: one asks for the others (L-25.5-3). It may be used from
// several threads.
class ServerLine
{
  public:
    using Time = std::chrono::steady_clock::time_point;

    // `allocator`'s resource must be safe to use from those threads.
    explicit ServerLine(Allocator allocator = {})
        : allocator_(allocator)
    {
    }
    ServerLine(const ServerLine&)            = delete;
    ServerLine& operator=(const ServerLine&) = delete;
    ServerLine(ServerLine&&)                 = delete;
    ServerLine& operator=(ServerLine&&)      = delete;
    virtual ~ServerLine()                    = default;

    // As the server last said; nothing when nothing makes this device wait.
    [[nodiscard]] std::optional<QueuePlace> place(const Allocator& allocator = {}) const;

    // The clock its waits are counted with.
    [[nodiscard]] virtual Time now() const noexcept { return std::chrono::steady_clock::now(); }

  private:
    friend class Client;

    // What the server just said.
    void said(std::optional<QueuePlace> place);
    // The event `turn`: a file may be asked for now.
    void turn_came();
    [[nodiscard]] bool told() const;
    // How many times said() was called.
    [[nodiscard]] std::uint64_t reads() const;
    // Before `who` asks for a file: nothing when it may, else the time before it looks again; 0 when it is
    // the one that asks now, for all that wait, until said(), served(), put_off() or release().
    [[nodiscard]] std::optional<std::chrono::milliseconds> left(const void* who);
    // The server sends `who` a file: nobody waits any more.
    void served(const void* who);
    // The server did not answer who asked for all: later, another time.
    void put_off(const void* who, std::chrono::seconds wait);
    // `who` has done asking, whatever came of it.
    void release(const void* who);
    // One more download waits, or one less; whether it was the last.
    void waits();
    [[nodiscard]] bool waits_no_more();

    Allocator allocator_;
    mutable std::mutex mutex_;
    std::optional<QueuePlace> place_;
    Time again_;
    const void* asker_   = nullptr;
    std::uint64_t reads_ = 0;
    std::size_t waiting_ = 0;
    bool told_           = false;
};

} // namespace lantern
