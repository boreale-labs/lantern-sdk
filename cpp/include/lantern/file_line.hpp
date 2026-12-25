// An application's line for its files (SPEC.md § 25): what ServerOptions::line is asked. What a client does
// with its place is line.hpp's.
//
// A server whose bytes are too few for all who want them serves some at a good speed, while the others wait
// and are told where they stand. Who waits, for how long and who goes first are the application's: the server
// decides nothing. It asks before it sends the bytes of an app or of a homebrew, says what it was told, and
// is told by Server::turn_came() that a turn has come.
//
//     class Line final : public lantern::FileLine
//     {
//         Result<std::optional<QueuePlace>> place(
//             const LineCaller& caller, const LineFile& file, const Allocator& allocator) override
//         {
//             if (turns.takes(caller.key)) // sent now
//                 return std::nullopt;
//             QueuePlace place(allocator);
//             place.state    = place_waiting;
//             place.position = waiting.join(caller.key, caller.account);
//             place.retry    = 30;
//             place.keep     = 900;
//             return place;
//         }
//         ...
//     };
//
// What the application sees to:
//
// - A device has one place, whatever it opens: LineCaller::key names it (L-25.3-1).
// - LineFile::can_wait is false for a client older than the line. It takes its place like another, but is
//   never told: the bytes are sent, and holding them back until its turn is the application's, as it reads
//   ServerFile (L-25.1-5, PaceTeller). So is knowing when an answer ended.
// - An answer that began goes on to its end (L-25.1-6). `keep` holds a place whose device is silent, and a
//   maintenance does not count in it (L-25.3-4, L-25.3-6): Server::in_maintenance() says when there is one.
// - Nothing of the others is told but `position` and `wait` (L-25.1-9, L-25.4-5); `passes` is the account's
// own.
#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

#include <lantern/error.hpp>
#include <lantern/line.hpp>
#include <lantern/memory.hpp>
#include <lantern/sha256.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// Who asks. The views are valid during the call.
struct LineCaller
{
    // Names its device, and holds no address nor token: it can be kept, and given to Server::turn_came().
    std::string_view key;
    // Whose places are served in turn (L-25.3-3), and its paired device; empty for a caller without a token.
    std::string_view account;
    std::string_view device_id;
    // The caller's network address, behind the proxies the server trusts too
    // (ServerOptions::trusted_proxies).
    std::string_view address;
};

// What it asks for.
struct LineFile
{
    Digest sha256 {};
    std::uint64_t size = 0;
    // The bytes of it to be sent.
    std::uint64_t length = 0;
    // Whether its client can wait.
    bool can_wait = false;
};

// An Error whose status() is 400 or more is the answer, with its code, its detail and its retry_after(). It
// is called from the threads that handle requests, several at once.
class FileLine
{
  public:
    FileLine()                           = default;
    FileLine(const FileLine&)            = delete;
    FileLine& operator=(const FileLine&) = delete;
    FileLine(FileLine&&)                 = delete;
    FileLine& operator=(FileLine&&)      = delete;
    virtual ~FileLine()                  = default;

    // Asked when a device wants the bytes of a file, which takes a place when it has to wait: nothing when
    // they are sent now. The file is sent too when it fails with no status.
    [[nodiscard]] virtual Result<std::optional<QueuePlace>> place(
        const LineCaller& caller, const LineFile& file, const Allocator& allocator)
        = 0;
    // Where a device stands. It takes no place, and keeps the one it has (L-25.2-2).
    [[nodiscard]] virtual Result<QueuePlace> look(const LineCaller& caller, const Allocator& allocator) = 0;
    // Gives its place or its turn back, if it has one.
    [[nodiscard]] virtual Result<void> leave(const LineCaller& caller) = 0;
    // Has its place go before the others, for one of its account's passes, and none when it does already
    // (L-25.4-1). Nothing when it has no place, when its turn has come, or when no pass is left.
    [[nodiscard]] virtual Result<std::optional<QueuePlace>> use_pass(
        const LineCaller& caller, const Allocator& allocator)
        = 0;
};

// Whether a request's `Lantern-Queue` says that its client can wait (L-25.1-3): an RFC 9651 Item that is a
// true boolean, whose parameters are passed over.
[[nodiscard]] bool can_wait(std::string_view header) noexcept;

} // namespace lantern
