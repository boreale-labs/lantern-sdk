// What a server says of the files it sends slower than it could (SPEC.md
// § 6.7): what ServerOptions::pace is asked. What a client does with it is
// transfers.hpp's.
//
//     class Limits final : public lantern::PaceTeller
//     {
//         PaceTold pace(const PaceQuery& query) override
//         {
//             if (limits.slows(query.account)) // a limit that is not reached slows nobody (L-6.7-2)
//                 return { Pace { PaceWord::limited, PaceOn::account, limits.seconds_left(query.account) } };
//             return {};
//         }
//     };
//
// It says, and slows nothing: holding the bytes back is the app's, as it reads
// ServerFile. Slowing them and keeping some coming is better than refusing
// them (L-6.7-5).
#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

#include <lantern/sha256.hpp>
#include <lantern/transfers.hpp>

namespace lantern
{

// Who is about to get which file. The views are valid during the call.
struct PaceQuery
{
    Digest sha256 {};
    std::uint64_t size = 0;
    // The caller's network address, behind the proxies the server trusts too
    // (ServerOptions::trusted_proxies).
    std::string_view address;
    // The caller's account and device; empty for an anonymous one.
    std::string_view account;
    std::string_view device_id;
};

struct PaceTold
{
    // What is true of these bytes now, as far as the app knows; none in place of a guess (L-6.7-2). Whose
    // limit it is, the server tells a caller with a token alone (L-6.7-3). One that § 6.7 has no way to write
    // (`on` or `ends_in` without `limited`, a limit of 0 seconds or of more than a week) is not said.
    std::optional<Pace> pace = std::nullopt;
    // Not 0: no byte now, a 429 that has the client come back in as many seconds, which it does not count as
    // a failure (Annex B.2).
    std::uint32_t retry_after = 0;
};

// Called for each GET of a file of the library that is about to carry its bytes, a range as well, from the
// threads that call Server::handle(): it answers from what it already knows. Never for a HEAD.
class PaceTeller
{
  public:
    PaceTeller()                             = default;
    PaceTeller(const PaceTeller&)            = default;
    PaceTeller(PaceTeller&&)                 = default;
    PaceTeller& operator=(const PaceTeller&) = default;
    PaceTeller& operator=(PaceTeller&&)      = default;
    virtual ~PaceTeller()                    = default;

    [[nodiscard]] virtual PaceTold pace(const PaceQuery& query) = 0;
};

} // namespace lantern
