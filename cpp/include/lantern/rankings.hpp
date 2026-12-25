// The rankings of a server's games (SPEC.md § 5.10, § 6.5), on the server's side: what its accounts play,
// have and download the most, counted once a week from those who agreed to it. What its owner decides is in
// TelemetrySettings (telemetry_store.hpp); the accounts get them among <base>/v1/sections, and the server's
// own pages from Server::rankings(). A client tells them from the other shelves with ranking_of()
// (telemetry.hpp).
//
// Accounts are counted, never their minutes nor their consoles (L-5.10-51), and the order alone is kept:
// neither who, nor how many, nor how much (L-5.10-53).
#pragma once

#include <compare>
#include <cstdint>
#include <string_view>
#include <utility>

#include <lantern/memory.hpp>
#include <lantern/telemetry.hpp>

namespace lantern
{

// Some of the rankings; walk ranking_kinds and ask contains().
using Rankings = TelemetrySet<Ranking>;

struct RankedGame
{
    using allocator_type = Allocator;

    String platform;
    String title_id;

    RankedGame()
        : RankedGame(allocator_type {})
    {
    }
    explicit RankedGame(const allocator_type& allocator)
        : platform(allocator)
        , title_id(allocator)
    {
    }
    RankedGame(std::string_view of, std::string_view id, const allocator_type& allocator = {})
        : platform(of, allocator)
        , title_id(id, allocator)
    {
    }
    RankedGame(const RankedGame& other, const allocator_type& allocator)
        : platform(other.platform, allocator)
        , title_id(other.title_id, allocator)
    {
    }
    RankedGame(RankedGame&& other, const allocator_type& allocator)
        : platform(std::move(other.platform), allocator)
        , title_id(std::move(other.title_id), allocator)
    {
    }
    RankedGame(const RankedGame&)            = default;
    RankedGame(RankedGame&&)                 = default;
    RankedGame& operator=(const RankedGame&) = default;
    RankedGame& operator=(RankedGame&&)      = default;
    ~RankedGame()                            = default;

    friend bool operator==(const RankedGame&, const RankedGame&)  = default;
    friend auto operator<=>(const RankedGame&, const RankedGame&) = default;
};

struct GameRanking
{
    using allocator_type = Allocator;

    Ranking kind = Ranking::most_played;
    Vector<RankedGame> games; // the first of the list first

    GameRanking()
        : GameRanking(allocator_type {})
    {
    }
    explicit GameRanking(const allocator_type& allocator)
        : games(allocator)
    {
    }
    GameRanking(const GameRanking& other, const allocator_type& allocator)
        : kind(other.kind)
        , games(other.games, allocator)
    {
    }
    GameRanking(GameRanking&& other, const allocator_type& allocator)
        : kind(other.kind)
        , games(std::move(other.games), allocator)
    {
    }
    GameRanking(const GameRanking&)            = default;
    GameRanking(GameRanking&&)                 = default;
    GameRanking& operator=(const GameRanking&) = default;
    GameRanking& operator=(GameRanking&&)      = default;
    ~GameRanking()                             = default;

    friend bool operator==(const GameRanking&, const GameRanking&) = default;
};

// The rankings of a week, whole: a caller gets of each what it may see.
struct GameRankings
{
    using allocator_type = Allocator;

    String calculated; // the day they were counted, "2026-12-21"
    String first_week; // of the period, "2026-W48"
    String last_week;
    std::uint32_t accounts = 0; // how many accounts each game had at least
    Vector<GameRanking> lists; // in the specification's order

    GameRankings()
        : GameRankings(allocator_type {})
    {
    }
    explicit GameRankings(const allocator_type& allocator)
        : calculated(allocator)
        , first_week(allocator)
        , last_week(allocator)
        , lists(allocator)
    {
    }
    GameRankings(const GameRankings& other, const allocator_type& allocator)
        : calculated(other.calculated, allocator)
        , first_week(other.first_week, allocator)
        , last_week(other.last_week, allocator)
        , accounts(other.accounts)
        , lists(other.lists, allocator)
    {
    }
    GameRankings(GameRankings&& other, const allocator_type& allocator)
        : calculated(std::move(other.calculated), allocator)
        , first_week(std::move(other.first_week), allocator)
        , last_week(std::move(other.last_week), allocator)
        , accounts(other.accounts)
        , lists(std::move(other.lists), allocator)
    {
    }
    GameRankings(const GameRankings&)            = default;
    GameRankings(GameRankings&&)                 = default;
    GameRankings& operator=(const GameRankings&) = default;
    GameRankings& operator=(GameRankings&&)      = default;
    ~GameRankings()                              = default;

    friend bool operator==(const GameRankings&, const GameRankings&) = default;
};

} // namespace lantern
