// Telemetry (SPEC.md § 5.10): what a console tells a server about itself,
// once its user agreed to it: its system, its games, its homebrew and the
// minutes played by week. The server reads all of it.
//
// This header holds the rules, without input or output; the calls are the
// Client's (plan_telemetry(), send_telemetry() and their neighbours), which
// send nothing outside of them:
//
//     auto plan = client.plan_telemetry(agreed);      // `agreed`: what the app kept
//     if (plan->ask)                                  // name the server, each section, each use, the
//     history,
//                                                     // and from how many accounts a game is ranked
//         agreed = *plan->answered(sections, uses, random);   // what they accepted; nothing: refused
//     …plan again, then, once a day at most…
//     Telemetry document(allocator);
//     document.app  = …;                              // and the sections the app can read
//     if (prepare_telemetry(*plan, document))         // leaves out what they did not agree to
//         client.send_telemetry(console, homebrew, document, agreed);
//
// What only the app can do is the app's: the screen (nothing ticked
// beforehand, refusing as easy as accepting, L-5.10-6 to L-5.10-8), keeping
// the agreement and the console's id, and forgetting both at sign-out.
//
// Never put in a document a day or an hour, a user's name or which user
// played, a serial number, an address, a region, a language or the space
// left (L-5.10-18).
#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string_view>

#include <lantern/device_key.hpp>
#include <lantern/document.hpp>
#include <lantern/error.hpp>
#include <lantern/memory.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// The sections and the uses this library knows, in the specification's
// order: a client neither sends nor agrees to another (L-5.10-4).
enum class TelemetrySection : std::uint8_t
{
    system,
    apps,
    homebrew,
    play,
    transfers, // how fast the console downloads from this server, and what slows it (transfers.hpp)
};

enum class TelemetryUse : std::uint8_t
{
    view, // shown to the server's administrators, console by console
    statistics, // counted with the other consoles'
    messages, // chooses whom an administrator's message goes to
    rankings, // counts the account's games in lists that every user of the server sees
    downloads, // for the uses above, looks at the account's downloads too
    history, // keeps what changed, not only the last state
};

inline constexpr std::array telemetry_sections { TelemetrySection::system, TelemetrySection::apps,
    TelemetrySection::homebrew, TelemetrySection::play, TelemetrySection::transfers };
inline constexpr std::array telemetry_uses { TelemetryUse::view, TelemetryUse::statistics,
    TelemetryUse::messages, TelemetryUse::rankings, TelemetryUse::downloads, TelemetryUse::history };

// The word a document has for it, and back; nothing for a word this library does not know.
[[nodiscard]] std::string_view telemetry_word(TelemetrySection section) noexcept;
[[nodiscard]] std::string_view telemetry_word(TelemetryUse use) noexcept;
[[nodiscard]] std::optional<TelemetrySection> find_telemetry_section(std::string_view word) noexcept;
[[nodiscard]] std::optional<TelemetryUse> find_telemetry_use(std::string_view word) noexcept;

// Some of them; walk telemetry_sections or telemetry_uses and ask contains().
template <class T> class TelemetrySet
{
  public:
    constexpr TelemetrySet() noexcept = default;
    constexpr TelemetrySet(std::initializer_list<T> items) noexcept
    {
        for (const T item : items)
            insert(item);
    }

    [[nodiscard]] constexpr bool empty() const noexcept { return bits_ == 0; }
    [[nodiscard]] constexpr bool contains(T item) const noexcept { return (bits_ & bit(item)) != 0; }
    // Whether every item of `other` is here, and whether one is.
    [[nodiscard]] constexpr bool includes(TelemetrySet other) const noexcept
    {
        return (other.bits_ & ~bits_) == 0;
    }
    [[nodiscard]] constexpr bool meets(TelemetrySet other) const noexcept
    {
        return (other.bits_ & bits_) != 0;
    }
    constexpr void insert(T item) noexcept { bits_ = static_cast<std::uint8_t>(bits_ | bit(item)); }
    constexpr void insert(TelemetrySet other) noexcept
    {
        bits_ = static_cast<std::uint8_t>(bits_ | other.bits_);
    }
    constexpr void erase(T item) noexcept { bits_ = static_cast<std::uint8_t>(bits_ & ~bit(item)); }
    [[nodiscard]] constexpr TelemetrySet common(TelemetrySet other) const noexcept
    {
        return TelemetrySet(static_cast<std::uint8_t>(bits_ & other.bits_));
    }
    [[nodiscard]] constexpr TelemetrySet without(TelemetrySet other) const noexcept
    {
        return TelemetrySet(static_cast<std::uint8_t>(bits_ & ~other.bits_));
    }
    friend constexpr bool operator==(TelemetrySet, TelemetrySet) noexcept = default;

  private:
    explicit constexpr TelemetrySet(std::uint8_t bits) noexcept
        : bits_(bits)
    {
    }
    static constexpr unsigned bit(T item) noexcept { return 1U << static_cast<unsigned>(item); }

    std::uint8_t bits_ = 0;
};

using TelemetrySections = TelemetrySet<TelemetrySection>;
using TelemetryUses     = TelemetrySet<TelemetryUse>;

// One of these at least: `downloads` and `history` only add to them.
inline constexpr TelemetryUses telemetry_main_uses { TelemetryUse::view, TelemetryUse::statistics,
    TelemetryUse::messages, TelemetryUse::rankings };

// The sections that these uses read: `apps` and `play` alone for `rankings` without view, statistics nor
// messages, and nothing else leaves then (L-5.10-45).
[[nodiscard]] constexpr TelemetrySections telemetry_sections_read(TelemetryUses uses) noexcept
{
    if (uses.common(telemetry_main_uses) == TelemetryUses { TelemetryUse::rankings })
        return { TelemetrySection::apps, TelemetrySection::play };
    return { TelemetrySection::system, TelemetrySection::apps, TelemetrySection::homebrew,
        TelemetrySection::play, TelemetrySection::transfers };
}

// The days a history is kept: 0 when there is none, nothing for no limit, which the screen says so
// (L-5.10-35).
using HistoryDays = std::optional<std::uint64_t>;
// Whether a history of `a` days is longer than one of `b`, no limit being the longest (L-5.10-10).
[[nodiscard]] bool longer_history(const HistoryDays& a, const HistoryDays& b) noexcept;

struct TelemetryChoice
{
    TelemetrySections sections;
    TelemetryUses uses;
    HistoryDays history_days = 0; // counts only with TelemetryUse::history
    // With TelemetryUse::rankings, and nothing without: how many accounts a game needs to be in a list. The
    // screen says that every user of the server sees these lists, and this number; at 1 or 2, that others may
    // guess who plays (L-5.10-58).
    std::optional<std::uint64_t> rankings_accounts = std::nullopt;

    friend bool operator==(const TelemetryChoice&, const TelemetryChoice&) = default;
};

// What a user agreed to, for one server, one account and one app: what the app keeps, and nobody else's
// (L-5.10-13). Made by TelemetryPlan::answered(), it only shrinks otherwise. Forget it when the user signs
// out: pairing again asks again.
struct TelemetryAgreement
{
    // The word drawn when they agreed (L-5.10-14); empty before they ever did.
    std::array<char, 64> consent {};
    std::uint8_t consent_size = 0;
    // What the screen named, and what they accepted of it.
    TelemetryChoice told;
    TelemetryChoice accepted;

    [[nodiscard]] std::string_view consent_view() const noexcept { return { consent.data(), consent_size }; }

    // Its user stopped this use or this section: it is not asked again. Tell the server too, before anything
    // else is sent: Client::stop_telemetry() (L-5.10-11, L-5.10-12).
    void stop(TelemetryUse use) noexcept;
    void stop(TelemetrySection section) noexcept;
    // Its user stopped it all, here or elsewhere: the server's 410 says so (L-5.10-32).
    void stop_all() noexcept;
    // What its user stopped at the server, as the entry says: their own choice too (L-5.10-32).
    void take(const TelemetryEntry& entry) noexcept;

    friend bool operator==(const TelemetryAgreement&, const TelemetryAgreement&) = default;
};

// To keep it on the device, as JSON with a `schema`, and to read it back. Nothing for what a newer version
// wrote: nothing is agreed then, and it is not to be written over. A section or a use this library does not
// know is left out: it cannot say what it is, so it sends none of it.
void write_telemetry_agreement(const TelemetryAgreement& agreed, String& out);
[[nodiscard]] Read<TelemetryAgreement> read_telemetry_agreement(
    std::string_view text, const DecodeOptions& options = {});

// What an app asks its user, and what it may send.
struct TelemetryPlan
{
    // What to ask, and nothing when there is nothing to; what may leave, and nothing when nothing may.
    std::optional<TelemetryChoice> ask;
    std::optional<TelemetryChoice> send;
    // The sections the server wants that its user was asked for and refused.
    TelemetrySections refused;
    TelemetryAgreement agreed;

    // The agreement once the user answered what `ask` named: with what they accepted of it, or neither when
    // they refused, which is not asked again (L-5.10-9). What they agreed to before stands. Category::usage
    // when there was nothing to ask, or for what `ask` does not name.
    [[nodiscard]] Result<TelemetryAgreement> answered(
        TelemetrySections sections, TelemetryUses uses, RandomSource& random) const;
};

// From the handshake's `telemetry` (null when absent), from limits.telemetry_history_days (nothing when
// absent: no limit), from the agreement the app kept (L-5.10-4, L-5.10-6, L-5.10-10) and from
// limits.rankings_accounts (nothing when absent: read as 1, never as a safer number, L-5.10-47).
//
// Rankings from fewer accounts than its user was told are asked again, alone, and left out of what is sent
// until they answer (L-5.10-50).
[[nodiscard]] TelemetryPlan plan_telemetry(const HandshakeTelemetry* offered, const HistoryDays& history_days,
    const TelemetryAgreement& agreed = {}, std::optional<std::uint64_t> rankings_accounts = std::nullopt);
// The same from a whole handshake: nothing is asked nor sent where the family is not offered.
[[nodiscard]] TelemetryPlan plan_telemetry(const Handshake& handshake, const TelemetryAgreement& agreed = {});

// Completes, in place, a document in which the app wrote `app` and the sections it could read: writes
// `consent`, `uses`, `history_days`, `rankings_accounts` and `refused`, and removes each section its user did
// not agree to or the server does not want. False when nothing may be sent: every section is then removed.
// Category::usage for what a server would refuse.
//
// A section the app could not read stays absent, which says that it is not known; one with nothing in it is
// there and empty (L-5.10-16).
[[nodiscard]] Result<bool> prepare_telemetry(const TelemetryPlan& plan, Telemetry& document);
// The first way a document breaks § 5.10's form, which a server answers 400 to (L-5.10-20); empty when it
// does not.
[[nodiscard]] std::string_view telemetry_problem(const Telemetry& document);

// A console's id (L-5.10-19): 22 characters, of 128 random bits. Draw one for each server and each account of
// it, never from the hardware nor from the account, and keep it; the apps of one author may share it on one
// console.
[[nodiscard]] Result<String> new_console_id(RandomSource& random, const Allocator& allocator = {});
[[nodiscard]] bool is_console_id(std::string_view text) noexcept;

// The weeks a document covers at most, and the minutes of a week.
inline constexpr std::size_t telemetry_weeks      = 12;
inline constexpr std::uint64_t telemetry_week_max = std::uint64_t { 7 } * 24 * 60;

// The ISO 8601 week of a day, "2026-W52": give the day in the console's own time zone.
[[nodiscard]] String iso_week(std::chrono::year_month_day day, const Allocator& allocator = {});
// The Monday of such a week; nothing when there is no such week.
[[nodiscard]] std::optional<std::chrono::sys_days> iso_week_start(std::string_view week) noexcept;

struct TelemetryPlayed
{
    std::optional<std::uint64_t> minutes; // nothing: not known, never to be shown nor counted as 0
    bool whole = false; // whether the week is covered whole
};
// What a document says of a game in a week (L-5.10-17).
[[nodiscard]] TelemetryPlayed minutes_played(
    const Telemetry& document, std::string_view title_id, std::string_view week) noexcept;

// The rankings a server may give among its sections (SPEC.md § 6.5), in the specification's order.
enum class Ranking : std::uint8_t
{
    most_played,
    rising,
    most_installed,
    most_downloaded,
};
inline constexpr std::array ranking_kinds { Ranking::most_played, Ranking::rising, Ranking::most_installed,
    Ranking::most_downloaded };

// The `kind` a section has for it.
[[nodiscard]] std::string_view ranking_word(Ranking ranking) noexcept;
// Which ranking a section is, for an app that shows it under its own words, its first app being the first of
// the list. Nothing for any other, a kind of a later version included: a shelf like another, with its title
// (L-6.5-2). Keep the order of its `apps` in both cases (L-6.5-1).
[[nodiscard]] std::optional<Ranking> ranking_of(const Section& section) noexcept;

} // namespace lantern
