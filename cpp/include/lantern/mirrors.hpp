// The mirrors a server names in a grant's answer (SPEC.md § 19.7): what
// ServerOptions::sources is asked. The server checks what it gives before a
// client sees it, and goes on serving every file itself (L-19.7-3): a source
// is a hint. What a client does with them is sources.hpp's.
//
//     class Mirrors final : public lantern::SourceNamer
//     {
//         Result<Vector<GrantSource>> sources(const SourceQuery& query, const Allocator& allocator) override
//         {
//             return lantern::spread(those_that_hold(query.sha256), query, allocator);
//         }
//     };
#pragma once

#include <cstdint>
#include <span>
#include <string_view>

#include <lantern/error.hpp>
#include <lantern/memory.hpp>
#include <lantern/sha256.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// Who asks for a grant, and for which file. The views are valid during the call.
struct SourceQuery
{
    Digest sha256 {};
    std::uint64_t size = 0;
    std::string_view platform; // the one the caller named; empty: none
    // The caller's network address, behind the proxies the server trusts too
    // (ServerOptions::trusted_proxies).
    std::string_view address;
    // The caller's account and device; empty for an anonymous one.
    std::string_view account;
    std::string_view device_id;
};

// The app's own list of its mirrors. Called for each grant, from the threads
// that call Server::handle(): it answers from what it already knows.
class SourceNamer
{
  public:
    SourceNamer()                              = default;
    SourceNamer(const SourceNamer&)            = default;
    SourceNamer(SourceNamer&&)                 = default;
    SourceNamer& operator=(const SourceNamer&) = default;
    SourceNamer& operator=(SourceNamer&&)      = default;
    virtual ~SourceNamer()                     = default;

    // The mirrors that hold the file, in the order to try them: only those
    // that were checked to hold these bytes, and that ask for a grant
    // (L-19.7-2). The server names 8 at most, and one at a private address to
    // a caller of a private network alone (L-19.7-4). An error costs no
    // grant: it goes without any.
    [[nodiscard]] virtual Result<Vector<GrantSource>> sources(
        const SourceQuery& query, const Allocator& allocator)
        = 0;
    // Told of one that is not named, because its address is not of § 19.2's
    // form or its `spki` comes without HTTPS: a mistake in the app's settings,
    // for its log.
    virtual void left_out(const GrantSource& /*source*/) { }
};

// Mirrors that would do as well for this caller, the least busy first
// (`load`) and those as busy in an order that differs from one caller, and one
// file, to the next (L-19.7-19): a thousand devices that ask at once do not
// all go to the same one, and a device that asks again goes back to its own.
[[nodiscard]] Vector<GrantSource> spread(
    std::span<const GrantSource> sources, const SourceQuery& query, const Allocator& allocator = {});

} // namespace lantern
