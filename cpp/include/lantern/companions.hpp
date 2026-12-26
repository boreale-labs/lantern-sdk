// A server's companions (SPEC.md § 26): the other servers of its owner that it names to its devices, with an
// invitation for each device that asks. What a client decides of them, without input or output: the calls
// are the Client's.
//
// A console that knows both goes on from one when the other is down. Its user says yes once, and types
// nothing:
//
//     const auto list = client.companions();       // once a day at most, while all goes well
//     for (const Companion& there : list.value()->items)
//         if (may_offer(there, { .known = my_uids, .refused = said_no_to }) && ask_its_user(there))
//         {
//             // The name, the host of there.urls.front() and the server that names it were shown (L-26.3-3)
//             const auto invited = client.companion_invitation(there.uid);   // used at once
//             ServerTrust trust;
//             if (there.spki)
//                 trust.pin(*there.spki);
//             // …a Client at one of there.urls with that trust, its handshake, then:
//             if (may_redeem(there, hello.uid, trust.seen(), !there.spki))
//                 there_client.start_pairing({ .invitation = invited.value()->code, … }, …);
//         }
//
// Where may_redeem() says no, stop and say so, without a way to go on anyway (L-26.3-6). Nothing agreed to
// on one server is agreed to on the other (L-26.3-7), and a companion that leaves the list stays on the
// device (L-26.3-8).
//
// Test vectors: vectors/companions.json.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/digest.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// The companions of a list, and the addresses of each (§ 26.1).
inline constexpr std::size_t companions_limit     = 16;
inline constexpr std::size_t companion_urls_limit = 4;

// Whether `url` is an address of a companion: "https", a host in lower case, a port if need be, and nothing
// after.
[[nodiscard]] bool is_companion_url(std::string_view url) noexcept;

// What a device knows when it reads a list.
struct KnownServers
{
    // `{}`: GCC warns of a member left out of a designated initialiser otherwise
    // NOLINTBEGIN(readability-redundant-member-init)
    std::span<const std::string_view> known {}; // the uids of its servers, the one that names them included
    std::span<const std::string_view> refused {}; // the uids its user said no to
    // NOLINTEND(readability-redundant-member-init)
    bool by_companion = false; // the server that names them is itself known only as a companion
};

// Whether a client may offer this one to its user (L-26.3-2, L-26.3-4).
[[nodiscard]] bool may_offer(const Companion& companion, const KnownServers& here) noexcept;

// Whether an invitation's code may be sent to the server that answered (L-26.3-5): `uid`, its handshake's;
// `presented`, the digest of its key; `vouched`, whether the CA store takes its certificate, which counts
// only for a companion without an `spki`.
[[nodiscard]] bool may_redeem(const Companion& companion, std::string_view uid,
    const std::optional<Digest>& presented, bool vouched) noexcept;

enum class MovedServer : std::uint8_t
{
    use, // the same server at another address
    ask, // ask its user first, showing the new host: no key was kept (L-26.3-10)
    stop, // another server, or another key: send it nothing (L-26.3-9)
};

// What a client does of another address for the server `uid` it has, where the handshake says `said`.
// `pinned` is the key it kept for that uid. Nothing of that server's, a token above all, is sent there
// before.
[[nodiscard]] MovedServer at_new_address(const std::optional<Digest>& pinned, std::string_view uid,
    std::string_view said, const std::optional<Digest>& presented, bool vouched) noexcept;

} // namespace lantern
