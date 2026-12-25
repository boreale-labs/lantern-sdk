// The rule of the rankings (SPEC.md § 5.10, L-5.10-51, L-5.10-52), on plain values; the server's store and
// its library are server_telemetry.cpp's and server_rankings.cpp's.
#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string_view>
#include <tuple>
#include <utility>

#include <lantern/activity.hpp>
#include <lantern/memory.hpp>
#include <lantern/rankings.hpp>
#include <lantern/telemetry_store.hpp>
#include <lantern/types.hpp>

namespace lantern::detail
{

// The weeks of a period, and the minutes over it from which an account counts for a game.
inline constexpr std::size_t ranking_weeks           = 4;
inline constexpr std::uint64_t ranking_played        = 30;
inline constexpr std::string_view ranking_section_id = "ranking-";
// The apps of a ranking as a caller gets it: with fewer than the least, it is not given.
inline constexpr std::size_t ranking_apps_least = 3;
inline constexpr std::size_t ranking_apps_most  = 20;

// The period of what is counted at a moment: whole weeks, all over by then.
struct RankingPeriod
{
    std::chrono::sys_days before; // the first day of the period before it
    std::chrono::sys_days first;
    std::chrono::sys_days end; // the day after its last

    [[nodiscard]] static RankingPeriod at(std::int64_t now) noexcept;
    [[nodiscard]] String first_week(const Allocator& allocator) const;
    [[nodiscard]] String last_week(const Allocator& allocator) const;
};

// The library's games by their names: the only ones ranked.
using GameNames = std::pmr::map<RankedGame, String>;

// Counts what the consoles sent, one at a time: nothing of a document is held but the minutes of the games of
// `names`, which must outlive this.
class RankingCounter
{
  public:
    RankingCounter(
        const GameNames& names, std::uint32_t accounts, std::int64_t now, const Allocator& allocator);

    // Reads only what has the use `rankings` in effect, from a user who was told `accounts` or fewer
    // (L-5.10-49).
    void add(const StoredTelemetry& entry, const Telemetry& document);
    // Once every document is there: counts a download of the period by a device with the use `downloads`.
    void add(const StoredActivity& item);
    // `downloads` false: the activity does not go back to the first day of the period, and there is no
    // most-downloaded.
    [[nodiscard]] GameRankings count(bool downloads) const;

  private:
    using Counts = Vector<std::uint64_t>; // by game
    using Marks  = std::pmr::set<std::pair<std::size_t, std::size_t>>; // a game, an account

    [[nodiscard]] std::optional<std::size_t> game_of(
        std::string_view platform, std::string_view title_id) const;
    [[nodiscard]] Counts players(std::size_t period, bool whole) const;
    [[nodiscard]] Counts counted(const Marks& marks) const;
    void rank(GameRankings& out, Ranking kind, const Counts& counts, const Counts* less = nullptr) const;

    Allocator allocator_;
    std::uint32_t accounts_;
    std::int64_t now_;
    RankingPeriod period_;
    std::pmr::map<std::pair<std::string_view, std::string_view>, std::size_t> games_;
    Vector<GameNames::const_pointer> named_; // by game
    std::pmr::map<String, std::size_t> users_;
    std::pmr::map<std::tuple<std::size_t, String, String>, std::size_t> consoles_; // by account
    Vector<char> whole_; // by console, whether one of its documents covers both periods whole
    // By game, account, console and week, from the first of the period before.
    std::pmr::map<std::array<std::size_t, 4>, std::uint64_t> minutes_;
    Marks installed_;
    Marks downloaded_;
    std::pmr::set<std::pair<std::size_t, String>> devices_; // an account, a device with the use `downloads`
};

// The rankings as a store keeps them, in JSON, and back; nothing for what is not that, which is counted
// again.
void write_rankings(const GameRankings& rankings, String& out);
[[nodiscard]] std::optional<GameRankings> read_rankings(std::string_view text, const Allocator& allocator);

} // namespace lantern::detail
