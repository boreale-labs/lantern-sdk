// The rankings of a server's games (rankings.hpp): how they are counted, how a store keeps them, and what a
// caller gets of them among the sections (SPEC.md § 6.5).
#include "server_rankings.hpp"

#include <algorithm>
#include <limits>

#include <lantern/caseless.hpp>
#include <lantern/json.hpp>
#include <lantern/telemetry.hpp>

#include "persist_internal.hpp"
#include "server_internal.hpp"

namespace lantern
{

namespace detail
{

namespace
{

using std::chrono::sys_days;
using std::chrono::weeks;

sys_days day_at(std::int64_t seconds) noexcept
{
    return std::chrono::floor<std::chrono::days>(std::chrono::sys_seconds(std::chrono::seconds(seconds)));
}

const json::Value* text_of(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    return found != nullptr && found->is_string() ? found : nullptr;
}

bool is_pair(const json::Value& value)
{
    return value.is_array() && value.items().size() == 2 && value.items()[0].is_string()
        && value.items()[1].is_string();
}

} // namespace

RankingPeriod RankingPeriod::at(std::int64_t now) noexcept
{
    const sys_days today  = day_at(now);
    const sys_days monday = today - (std::chrono::weekday(today) - std::chrono::Monday);
    const weeks period(static_cast<int>(ranking_weeks));
    return { monday - 2 * period, monday - period, monday };
}

String RankingPeriod::first_week(const Allocator& allocator) const
{
    return iso_week(first, allocator);
}

String RankingPeriod::last_week(const Allocator& allocator) const
{
    return iso_week(end - weeks(1), allocator);
}

RankingCounter::RankingCounter(
    const GameNames& names, std::uint32_t accounts, std::int64_t now, const Allocator& allocator)
    : allocator_(allocator)
    , accounts_(accounts)
    , now_(now)
    , period_(RankingPeriod::at(now))
    , games_(allocator)
    , named_(allocator)
    , users_(allocator)
    , consoles_(allocator)
    , whole_(allocator)
    , minutes_(allocator)
    , installed_(allocator)
    , downloaded_(allocator)
    , devices_(allocator)
{
    for (const auto& item : names)
    {
        games_.emplace(
            std::pair(std::string_view(item.first.platform), std::string_view(item.first.title_id)),
            named_.size());
        named_.push_back(&item);
    }
}

std::optional<std::size_t> RankingCounter::game_of(std::string_view platform, std::string_view title_id) const
{
    const auto found = games_.find({ platform, title_id });
    return found != games_.end() ? std::optional(found->second) : std::nullopt;
}

void RankingCounter::add(const StoredTelemetry& entry, const Telemetry& document)
{
    if (!entry.uses.contains(TelemetryUse::rankings) || !entry.rankings_accounts
        || *entry.rankings_accounts > accounts_)
        return;
    const std::size_t user = users_.try_emplace(String(entry.user, allocator_), users_.size()).first->second;
    if (entry.uses.contains(TelemetryUse::downloads))
        devices_.emplace(user, entry.device_id);
    if (document.apps)
    {
        for (const TelemetryApp& app : *document.apps)
        {
            if (const auto game = game_of(entry.platform, app.title_id); game && app.type == "base")
                installed_.emplace(*game, user);
        }
    }
    if (!document.play)
        return;
    const TelemetryPlay& play = *document.play;
    std::tuple<std::size_t, String, String> name(
        user, String(entry.platform, allocator_), String(entry.console, allocator_));
    const std::size_t console = consoles_.try_emplace(std::move(name), consoles_.size()).first->second;
    whole_.resize(consoles_.size());
    const auto within = [&](const std::optional<sys_days>& monday)
    { return monday && *monday >= period_.before && *monday < period_.end; };
    // Whoever's document does not say all of both periods would rise, or fall, for that alone. Of two apps of
    // one console, one that covers all of it is enough.
    const auto first = iso_week_start(play.first_week);
    const auto last  = iso_week_start(play.last_week);
    if (first && last && *first <= period_.before && *last >= period_.end - weeks(1)
        && std::ranges::none_of(
            play.partial, [&](const String& week) { return within(iso_week_start(week)); }))
        whole_[console] = 1;
    for (const TelemetryPlayTitle& title : play.titles)
    {
        const auto game = game_of(entry.platform, title.title_id);
        if (!game)
            continue;
        for (const auto& [week, minutes] : title.weeks)
        {
            const auto monday = iso_week_start(week);
            if (!monday || !within(monday))
                continue;
            const auto since = static_cast<std::size_t>((*monday - period_.before) / weeks(1));
            // Two apps of one console tell the same minutes: the greater
            std::uint64_t& kept = minutes_[{ *game, user, console, since }];
            kept                = std::max(kept, minutes);
        }
    }
}

void RankingCounter::add(const StoredActivity& item)
{
    const auto user = users_.find(item.user);
    if (item.kind != "download" || user == users_.end()
        || !devices_.contains({ user->second, item.device_id }))
        return;
    const sys_days day = day_at(item.time);
    const auto game    = game_of(item.platform, item.title_id);
    if (game && day >= period_.first && day < period_.end)
        downloaded_.emplace(*game, user->second);
}

RankingCounter::Counts RankingCounter::counted(const Marks& marks) const
{
    Counts out(named_.size(), 0, allocator_);
    for (const auto& mark : marks)
        ++out[mark.first];
    return out;
}

// By game, the accounts that played it long enough in a period, 0 for the one before and 1 for the last, all
// their consoles added up; with `whole`, on the consoles that cover both alone.
RankingCounter::Counts RankingCounter::players(std::size_t period, bool whole) const
{
    std::pmr::map<std::pair<std::size_t, std::size_t>, std::uint64_t> sums(allocator_);
    for (const auto& [key, minutes] : minutes_)
    {
        const auto [game, user, console, week] = key;
        if (week / ranking_weeks == period && (!whole || whole_[console] != 0))
            sums[{ game, user }] += minutes; // a few weeks of at most 10080 each
    }
    Counts out(named_.size(), 0, allocator_);
    for (const auto& [mark, minutes] : sums)
        out[mark.first] += minutes >= ranking_played ? 1U : 0U;
    return out;
}

// The games with enough accounts, by how many these are, `less` taken off; equal, in the order of their
// names.
void RankingCounter::rank(GameRankings& out, Ranking kind, const Counts& counts, const Counts* less) const
{
    struct Place
    {
        std::uint64_t worth;
        String name;
        std::size_t game;
    };
    Vector<Place> places(allocator_);
    for (std::size_t game = 0; game < counts.size(); ++game)
    {
        const std::uint64_t fewer = less != nullptr ? (*less)[game] : 0;
        if (counts[game] >= accounts_ && counts[game] > fewer)
            places.push_back({ counts[game] - fewer, caseless(named_[game]->second, allocator_), game });
    }
    std::ranges::sort(places,
        [](const Place& a, const Place& b) {
            return a.worth != b.worth ? a.worth > b.worth
                                      : std::tie(a.name, a.game) < std::tie(b.name, b.game);
        });
    GameRanking& list = out.lists.emplace_back();
    list.kind         = kind;
    for (const Place& place : places)
        list.games.emplace_back(named_[place.game]->first);
}

GameRankings RankingCounter::count(bool downloads) const
{
    GameRankings out(allocator_);
    out.calculated = utc_text(now_, allocator_).substr(0, 10);
    out.first_week = period_.first_week(allocator_);
    out.last_week  = period_.last_week(allocator_);
    out.accounts   = accounts_;
    rank(out, Ranking::most_played, players(1, false));
    const Counts before = players(0, true);
    rank(out, Ranking::rising, players(1, true), &before);
    rank(out, Ranking::most_installed, counted(installed_));
    if (downloads)
        rank(out, Ranking::most_downloaded, counted(downloaded_));
    return out;
}

void write_rankings(const GameRankings& rankings, String& out)
{
    json::Writer w(out);
    const auto pair = [&](std::string_view one, std::string_view other)
    {
        w.begin_array();
        w.string(one);
        w.string(other);
        w.end_array();
    };
    w.begin_object();
    w.key("calculated");
    w.string(rankings.calculated);
    w.key("period");
    pair(rankings.first_week, rankings.last_week);
    w.key("accounts");
    w.number(static_cast<std::uint64_t>(rankings.accounts));
    w.key("kinds");
    w.begin_object();
    for (const GameRanking& list : rankings.lists)
    {
        w.key(ranking_word(list.kind));
        w.begin_array();
        for (const RankedGame& game : list.games)
            pair(game.platform, game.title_id);
        w.end_array();
    }
    w.end_object();
    w.end_object();
}

std::optional<GameRankings> read_rankings(std::string_view text, const Allocator& allocator)
{
    const auto document = json::parse(text, file_limits(), allocator.resource());
    if (!document || !document->root().is_object())
        return std::nullopt;
    const json::Value& root       = document->root();
    const json::Value* calculated = text_of(root, "calculated");
    const json::Value* period     = root.find("period");
    const json::Value* accounts   = root.find("accounts");
    const json::Value* kinds      = root.find("kinds");
    const auto least = accounts != nullptr && accounts->is_number() ? accounts->to_u64() : std::nullopt;
    if (calculated == nullptr || period == nullptr || !is_pair(*period) || !least
        || *least > std::numeric_limits<std::uint32_t>::max() || kinds == nullptr || !kinds->is_object())
        return std::nullopt;
    GameRankings out(allocator);
    out.calculated.assign(calculated->text());
    out.first_week.assign(period->items()[0].text());
    out.last_week.assign(period->items()[1].text());
    out.accounts = static_cast<std::uint32_t>(*least);
    for (const Ranking kind : ranking_kinds)
    {
        const json::Value* games = kinds->find(ranking_word(kind));
        if (games == nullptr)
            continue;
        if (!games->is_array() || !std::ranges::all_of(games->items(), is_pair))
            return std::nullopt;
        GameRanking& list = out.lists.emplace_back();
        list.kind         = kind;
        for (const json::Value& game : games->items())
            list.games.emplace_back(game.items()[0].text(), game.items()[1].text());
    }
    return out;
}

bool ranks_games(const ServerState& state)
{
    if (state.telemetry == nullptr)
        return false;
    const std::scoped_lock lock(state.telemetry_mutex);
    return state.telemetry_settings.uses.contains(TelemetryUse::rankings);
}

namespace
{

// The app that stands for a game: its newest base.
using Bases = std::pmr::map<RankedGame, const App*>;

Bases bases_of(const Vector<App>& apps, const Allocator& allocator)
{
    Bases out(allocator);
    for (const App& app : apps)
    {
        if (app.type != "base")
            continue;
        const auto [at, first] = out.try_emplace(RankedGame(app.platform, app.title_id, allocator), &app);
        if (!first && app.version_code > at->second->version_code)
            at->second = &app;
    }
    return out;
}

// The week's rankings, of the games of `bases`.
Read<GameRankings> ranked(const ServerState& state, const Bases& bases)
{
    GameNames names(state.allocator);
    for (const auto& [game, app] : bases)
        names.emplace(game, app->name.empty() ? app->title_id : app->name);
    if (state.library->offers_titles())
    {
        const auto titles = state.library->titles({}, state.allocator);
        if (!titles)
            return std::unexpected(titles.error());
        for (const Title& title : *titles)
        {
            const auto found = names.find(RankedGame(title.platform, title.title_id, state.allocator));
            if (found != names.end())
                found->second = title.name;
        }
    }
    return week_rankings(state, names);
}

} // namespace

Result<Vector<Section>> ranking_sections(const ServerState& state, const ServerRequest& request,
    const CapFilter& cap, std::optional<std::string_view> platform)
{
    Vector<Section> out(state.allocator);
    const auto apps = state.library->apps({}, state.allocator);
    if (!apps)
        return std::unexpected(apps.error());
    const Bases bases = bases_of(*apps, state.allocator);
    const auto found  = ranked(state, bases);
    if (!found)
        return std::unexpected(found.error());
    if (!*found)
        return out;
    for (const GameRanking& list : (*found)->lists)
    {
        Section section(state.allocator);
        for (const RankedGame& game : list.games)
        {
            const auto base = bases.find(game);
            if (section.apps.size() == ranking_apps_most)
                break;
            if (base != bases.end() && (!platform || game.platform == *platform)
                && !cap.hides_title(game.platform, game.title_id))
                section.apps.push_back(base->second->id);
        }
        if (section.apps.size() < ranking_apps_least)
            continue;
        section.id.assign(ranking_section_id);
        section.id.append(ranking_word(list.kind));
        section.title.assign(ranking_title(state, request, list.kind));
        section.kind.assign(ranking_word(list.kind));
        if (list.kind != Ranking::most_installed) // what is installed is of one day
        {
            section.period.emplace(state.allocator);
            section.period->first_week = (*found)->first_week;
            section.period->last_week  = (*found)->last_week;
        }
        section.calculated = (*found)->calculated;
        out.push_back(std::move(section));
    }
    return out;
}

} // namespace detail

Read<GameRankings> Server::rankings(const Allocator& allocator) const
{
    if (!detail::ranks_games(*state_))
        return std::optional<GameRankings> {};
    const auto apps = state_->library->apps({}, state_->allocator);
    if (!apps)
        return std::unexpected(apps.error());
    auto found = detail::ranked(*state_, detail::bases_of(*apps, state_->allocator));
    if (!found || !*found)
        return found;
    return std::optional<GameRankings>(std::in_place, std::move(**found), allocator);
}

} // namespace lantern
