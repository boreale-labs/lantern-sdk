// Games left for a console (SPEC.md § 23): what a console does with one, and the steps of its state. No input
// or output: the calls are the Client's.
//
// A pickup waits on the server until the console comes for it. It is no order: it gives no right and skips no
// check, and the console, and whoever holds it, has the last word.
//
//     client.say_what_pickups_do("ask");              // once its user chose, on that console
//     const auto page = client.pickups({ .console = "current", .state = "open" });
//     for (const Pickup& left : page.value()->items)
//         switch (pickup_action(left, { .console = me, .accept = "ask", .held = is_installed(left.title_id)
//         }))
//         {
//             case PickupAction::ask: …               // show the game and `left.by`, then:
//                 client.say_pickup(left.id, "queued");   // or "declined"
//         }
//
// A game put in the queue is then held to all that one its user asked for there meets: its title and its
// packages read from the server's own routes, the settings, the parental control and every question
// (L-23.4-3). Nothing is deleted, moved, launched or replaced because of a pickup; without the room, say
// "failed" and "space" (L-23.4-4).
//
// Test vectors: vectors/pickups.json.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include <lantern/types.hpp>

namespace lantern
{

// What a console does with a pickup (§ 23.1): takes none, asks its user before each, or queues them.
inline constexpr std::array<std::string_view, 3> pickup_accepts { "none", "ask", "auto" };
// The states of one the console has not finished with, then the final ones (§ 23.3).
inline constexpr std::array<std::string_view, 3> pickup_open_states { "waiting", "seen", "queued" };
inline constexpr std::array<std::string_view, 4> pickup_final_states { "installed", "declined", "failed",
    "expired" };
// Those a console says; the server alone gives "waiting" and "expired".
inline constexpr std::array<std::string_view, 5> pickup_said_states { "seen", "queued", "installed",
    "declined", "failed" };
// Why one failed: no room, this console cannot run it, the server no longer gives it…
inline constexpr std::array<std::string_view, 6> pickup_failures { "space", "incompatible", "gone",
    "download", "install", "other" };
// The games, and the consoles, of one request (§ 23.2).
inline constexpr std::size_t pickup_titles_limit   = 8;
inline constexpr std::size_t pickup_consoles_limit = 32;

// Whether a console may say `state` with that `reason`: "failed" has one of pickup_failures, no other has
// any.
[[nodiscard]] bool can_say_pickup(std::string_view state, std::string_view reason = {}) noexcept;

enum class PickupStep : std::uint8_t
{
    change,
    same, // the state it already has: nothing changes
    conflict, // refused, 409 (L-23.3-1)
    bad, // refused, 400 (L-23.3-2)
};

// What a server does when the console of a pickup in the state `from` says `to`.
[[nodiscard]] PickupStep pickup_step(
    std::string_view from, std::string_view to, std::string_view reason = {}) noexcept;

enum class PickupAction : std::uint8_t
{
    skip, // nothing: not this console's, already begun, or not known
    decline, // say "declined"
    installed, // the game is there already: say "installed"
    ask, // show it and who left it, and queue it if its user accepts
    queue, // put it in the queue, and say "queued"
};

// This console, for a pickup it reads.
struct PickupConsoleState
{
    // `{}`: GCC warns of a member left out of a designated initialiser otherwise
    // NOLINTBEGIN(readability-redundant-member-init)
    std::string_view console {}; // its id: PickupConsole::id of say_what_pickups_do()
    std::string_view accept {}; // what its user chose on this console, never what the server says
    // NOLINTEND(readability-redundant-member-init)
    bool capped = false; // its token has a rating cap, which "auto" does not go with
    bool held   = false; // this game is installed
};

// What this console does with `pickup` (§ 23.4).
[[nodiscard]] PickupAction pickup_action(const Pickup& pickup, const PickupConsoleState& here) noexcept;

} // namespace lantern
