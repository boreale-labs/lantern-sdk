// A server's maintenance (SPEC.md § 4.4): it still answers, says until when in
// its own words, and closes some families for a while.
//
// It is no failure. The app keeps the library it shows, its token, the key it
// pinned and its queue (L-4.4-15), and says what the server says:
//
//     if (const auto said = client.maintenance())
//         banner(said->text, said->end, said->active); // plain text; `end` is no promise
//
// The client does the rest. A call of a family that waits fails at once with
// Code::maintenance, without asking the server, until Error::retry_after()
// seconds have passed (L-4.4-16); the next one then reads the handshake first,
// once for all the clients that share a ServerMaintenance (L-4.4-17). A
// download waits for the end and goes on where it stopped when the app's
// PaceWatch says so (PaceWatch::maintenance(), transfers.hpp).
//
// Test vectors: vectors/maintenance.json.
#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string_view>

#include <lantern/memory.hpp>
#include <lantern/sha256.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// `retry` when a maintenance under way gives none that can be read, and the longest one, in seconds.
inline constexpr std::uint32_t maintenance_retry         = 600;
inline constexpr std::uint32_t longest_maintenance_retry = 3600;

// What a client keeps of a document's `maintenance`, `now` being the server's clock in Unix seconds: nothing
// when it cannot be read, and without the fields that are not of their form, an `end` that is past included
// (L-4.4-14). One under way always has its `retry`.
[[nodiscard]] std::optional<Maintenance> read_maintenance(
    const Maintenance& said, std::int64_t now, const Allocator& allocator = {});

// Whether a client may call a route of `family`, `waited` after it read `said`, without its user asking
// (L-4.4-16). `said` is what read_maintenance() gave.
[[nodiscard]] bool may_ask(
    const Maintenance& said, std::string_view family, std::chrono::seconds waited) noexcept;

// The maintenance of one server, as its clients last read it. A client has its own; give one to all the
// clients of a server and of a token (ClientConfig::maintenance), and they wait together: one reads the
// handshake for the others. It may be used from several threads.
class ServerMaintenance
{
  public:
    using Time = std::chrono::steady_clock::time_point;

    // `allocator`'s resource must be safe to use from those threads.
    explicit ServerMaintenance(Allocator allocator = {})
        : allocator_(allocator)
    {
    }
    ServerMaintenance(const ServerMaintenance&)            = delete;
    ServerMaintenance& operator=(const ServerMaintenance&) = delete;
    ServerMaintenance(ServerMaintenance&&)                 = delete;
    ServerMaintenance& operator=(ServerMaintenance&&)      = delete;
    virtual ~ServerMaintenance()                           = default;

    // Planned or under way (`active`), as the server last said; nothing without one.
    [[nodiscard]] std::optional<Maintenance> said(const Allocator& allocator = {}) const;
    // In how long the handshake is to be read again because of one: 0 when it is time, nothing when nothing
    // asks for it. A call does it by itself; an app that only shows the maintenance calls handshake() then.
    [[nodiscard]] std::optional<std::chrono::milliseconds> handshake_due() const;
    // Whether the calls of `family` wait: nothing when they do not, else handshake_due().
    [[nodiscard]] std::optional<std::chrono::milliseconds> holds(std::string_view family) const;

    // The clock its waits are counted with.
    [[nodiscard]] virtual Time now() const noexcept { return std::chrono::steady_clock::now(); }

  private:
    friend class Client;

    // What the handshake or a refusal says; nothing when it says none.
    void read(std::optional<Maintenance> said);
    // The event `maintenance` came, or the caller changed: the handshake is read again after `wait`.
    void read_again(std::chrono::milliseconds wait);
    [[nodiscard]] bool said_any() const;
    // How many times read() was called.
    [[nodiscard]] std::uint64_t reads() const;
    // The files whose bytes the server sent last: it is asked for the rest of them, which it may still send
    // ("a download under way goes on for as long as the server answers it").
    void began(const Digest& file);
    void stopped(const Digest& file);
    [[nodiscard]] bool begun(const Digest& file) const;
    [[nodiscard]] std::optional<std::chrono::milliseconds> due_locked() const;

    Allocator allocator_;
    mutable std::mutex mutex_;
    std::mutex asking_; // held while the handshake is read for all that waits
    std::optional<Maintenance> said_;
    Time since_;
    std::optional<Time> again_;
    std::uint64_t reads_ = 0;
    std::array<std::optional<Digest>, 8> begun_ {};
    std::size_t next_begun_ = 0;
};

namespace detail
{

// The family of a route by its path below <base>/v1/, or "" for one that no maintenance closes or that this
// library does not know. `query` tells the long poll of changes, which is one of events (§ 18.3).
[[nodiscard]] std::string_view family_of_route(std::string_view path, std::string_view query) noexcept;

} // namespace detail

} // namespace lantern
