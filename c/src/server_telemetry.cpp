// What a server's own pages do with its telemetry (§ 5.10): its owner's settings, what is read for a use, and
// the lists of games of the week (§ 6.5).
#include "callbacks.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

using namespace lantern_c;

namespace
{

using lantern::Allocator;
using lantern::Vector;

lantern_ranked_game game_of(const lantern::RankedGame& game) noexcept
{
    return { game.platform.c_str(), game.title_id.c_str() };
}

// The one use of these bits; nothing for none of them, or several.
std::optional<lantern::TelemetryUse> one_use(std::uint32_t bits) noexcept
{
    for (const lantern::TelemetryUse use : lantern::telemetry_uses)
    {
        if (bits_of(lantern::TelemetryUses { use }) == bits)
            return use;
    }
    return std::nullopt;
}

constexpr const char* no_use = "use is not one of LANTERN_TELEMETRY_USE_*";

} // namespace

std::uint32_t lantern_c::bits_of(lantern::Rankings rankings) noexcept
{
    std::uint32_t bits = 0;
    for (const lantern::Ranking ranking : lantern::ranking_kinds)
        bits |= rankings.contains(ranking) ? std::uint32_t { 1 } << static_cast<unsigned>(ranking) : 0;
    return bits;
}

std::optional<lantern::Rankings> lantern_c::rankings_of(std::uint32_t bits) noexcept
{
    lantern::Rankings out;
    for (const lantern::Ranking ranking : lantern::ranking_kinds)
    {
        if ((bits & (std::uint32_t { 1 } << static_cast<unsigned>(ranking))) != 0)
            out.insert(ranking);
    }
    if (bits_of(out) != bits)
        return std::nullopt;
    return out;
}

bool lantern_c::take_asks(lantern::TelemetrySettings& settings, const lantern_telemetry_asks* asks) noexcept
{
    const lantern_telemetry_asks given = copy_struct(asks);
    const auto required_sections       = sections_of(given.required.sections);
    const auto required_uses           = uses_of(given.required.uses);
    const auto proposed_sections       = sections_of(given.proposed.sections);
    const auto proposed_uses           = uses_of(given.proposed.uses);
    if (!required_sections || !required_uses || !proposed_sections || !proposed_uses)
        return false;
    settings.required  = { *required_sections, *required_uses };
    settings.proposed  = { *proposed_sections, *proposed_uses };
    settings.held_from = given.has_held_from ? std::optional<std::int64_t>(given.held_from) : std::nullopt;
    return true;
}

lantern::Result<lantern::TelemetrySettings> lantern_c::telemetry_settings_of(
    const lantern_telemetry_settings& settings)
{
    const lantern_telemetry_settings given = copy_struct(&settings);
    const auto sections                    = sections_of(given.sections);
    const auto uses                        = uses_of(given.uses);
    const auto rankings                    = rankings_of(given.rankings);
    if (!sections || !uses || !rankings)
        return lantern::fail(
            lantern::Category::usage, "a section, a use or a ranking that is not one of LANTERN_*");
    if (given.unranked == nullptr && given.unranked_count != 0)
        return lantern::fail(lantern::Category::usage, "unranked is NULL");
    lantern::TelemetrySettings out;
    if (!sections->empty())
        out.sections = *sections;
    out.uses = *uses;
    if (given.size != 0)
        out.size = given.size;
    if (given.days != 0)
        out.days = given.days;
    if (given.history_without_limit)
        out.history_days.reset();
    else if (given.history_days != 0)
        out.history_days = given.history_days;
    if (given.entries != 0)
        out.entries = given.entries;
    if (given.rankings_accounts != 0)
        out.rankings_accounts = given.rankings_accounts;
    if (!rankings->empty())
        out.rankings = *rankings;
    for (const lantern_ranked_game& game : std::span(given.unranked, given.unranked_count))
        out.unranked.emplace_back(text(game.platform), text(game.title_id));
    return out;
}

// The settings as they are, and what the struct borrows.
struct lantern_kept_telemetry_settings
{
    lantern::TelemetrySettings settings;
    Vector<lantern_ranked_game> unranked;
    lantern_telemetry_settings given {};

    lantern_kept_telemetry_settings(lantern::TelemetrySettings&& kept, const Allocator& allocator)
        : settings(std::move(kept))
        , unranked(allocator)
    {
        for (const lantern::RankedGame& game : settings.unranked)
            unranked.push_back(game_of(game));
        given.struct_size           = sizeof(given);
        given.sections              = bits_of(settings.sections);
        given.uses                  = bits_of(settings.uses);
        given.size                  = settings.size;
        given.days                  = settings.days;
        given.history_without_limit = !settings.history_days;
        given.history_days          = settings.history_days.value_or(0);
        given.entries               = settings.entries;
        given.rankings_accounts     = settings.rankings_accounts;
        given.rankings              = bits_of(settings.rankings);
        given.unranked              = unranked.data();
        given.unranked_count        = unranked.size();
    }
};

// A history, its minutes one after another.
struct lantern_telemetry_history
{
    lantern::TelemetryHistory history;
    Vector<lantern_telemetry_minutes> played;

    lantern_telemetry_history(lantern::TelemetryHistory&& kept, const Allocator& allocator)
        : history(std::move(kept))
        , played(allocator)
    {
        for (const lantern::TelemetryWeek& week : history.play)
        {
            for (const auto& [title_id, minutes] : week.minutes)
                played.push_back({ title_id.c_str(), week.week.c_str(), minutes });
        }
    }
};

struct lantern_kept_rankings
{
    lantern::GameRankings rankings;

    [[nodiscard]] std::span<const lantern::RankedGame> games(lantern_ranking ranking) const noexcept
    {
        for (const lantern::GameRanking& list : rankings.lists)
        {
            if (bits_of(lantern::Rankings { list.kind }) == ranking)
                return list.games;
        }
        return {};
    }
};

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API const char* lantern_telemetry_settings_problem(const lantern_telemetry_settings* settings)
{
    if (settings == nullptr)
        return "no settings";
    const auto given = telemetry_settings_of(*settings);
    if (!given)
        return "a bit that is not one of LANTERN_*, or a NULL array";
    const std::string_view problem = lantern::telemetry_settings_problem(*given);
    return problem.empty() ? "" : problem.data(); // its texts are literals
}

LANTERN_API const char* lantern_telemetry_asks_problem(
    const lantern_telemetry_settings* settings, const lantern_telemetry_asks* asks)
{
    if (settings == nullptr)
        return "no settings";
    auto given = telemetry_settings_of(*settings);
    if (!given || !take_asks(*given, asks))
        return "a bit that is not one of LANTERN_*, or a NULL array";
    const std::string_view problem = lantern::telemetry_settings_problem(*given);
    return problem.empty() ? "" : problem.data(); // its texts are literals
}

LANTERN_API lantern_status lantern_server_telemetry_settings(const lantern_server* server,
    const lantern_allocator* allocator, lantern_kept_telemetry_settings** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (server == nullptr)
        return usage(error, "server is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    *out = box_new<lantern_kept_telemetry_settings>(
        resource.get(), server->server.telemetry_settings(), Allocator(resource.get()));
    return ok(error);
}

LANTERN_API const lantern_telemetry_settings* lantern_kept_telemetry_settings_get(
    const lantern_kept_telemetry_settings* settings)
{
    return settings == nullptr ? nullptr : &settings->given;
}

LANTERN_API void lantern_kept_telemetry_settings_free(lantern_kept_telemetry_settings* settings)
{
    unbox(settings);
}

LANTERN_API lantern_status lantern_server_set_telemetry_settings(
    const lantern_server* server, const lantern_telemetry_settings* settings, lantern_error* error)
{
    if (server == nullptr || settings == nullptr)
        return usage(error, "server and settings are required");
    auto chosen = telemetry_settings_of(*settings);
    if (!chosen)
        return fail(error, chosen.error());
    // What the server asks for is not these settings': it stays
    const lantern::TelemetrySettings now = server->server.telemetry_settings();
    chosen->required                     = now.required;
    chosen->proposed                     = now.proposed;
    chosen->held_from                    = now.held_from;
    if (auto set = server->server.set_telemetry_settings(*chosen); !set)
        return fail(error, set.error());
    return ok(error);
}

LANTERN_API lantern_status lantern_server_get_telemetry_asks(
    const lantern_server* server, lantern_telemetry_asks* asks, lantern_error* error)
{
    if (server == nullptr || asks == nullptr)
        return usage(error, "server and asks are required");
    const lantern::TelemetrySettings now = server->server.telemetry_settings();
    lantern_telemetry_asks out {};
    out.required      = { bits_of(now.required.sections), bits_of(now.required.uses) };
    out.proposed      = { bits_of(now.proposed.sections), bits_of(now.proposed.uses) };
    out.has_held_from = now.held_from.has_value();
    out.held_from     = now.held_from.value_or(0);
    give_struct(out, asks);
    return ok(error);
}

LANTERN_API lantern_status lantern_server_set_telemetry_asks(
    const lantern_server* server, const lantern_telemetry_asks* asks, lantern_error* error)
{
    if (server == nullptr)
        return usage(error, "server is NULL");
    lantern::TelemetrySettings chosen = server->server.telemetry_settings();
    if (!take_asks(chosen, asks))
        return usage(error, "asks: a section or a use that is not one of LANTERN_*");
    if (auto set = server->server.set_telemetry_settings(chosen); !set)
        return fail(error, set.error());
    return ok(error);
}

LANTERN_API lantern_status lantern_server_sweep_telemetry(const lantern_server* server, lantern_error* error)
{
    if (server == nullptr)
        return usage(error, "server is NULL");
    if (auto swept = server->server.sweep_telemetry(); !swept)
        return fail(error, swept.error());
    return ok(error);
}

LANTERN_API lantern_status lantern_server_telemetry(const lantern_server* server, uint32_t use,
    const char* user, const lantern_allocator* allocator, lantern_kept_telemetry** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (server == nullptr)
        return usage(error, "server is NULL");
    const auto asked = one_use(use);
    if (!asked)
        return usage(error, no_use);
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto read = server->server.telemetry(*asked, text(user), Allocator(resource.get()));
    if (!read)
        return fail(error, read.error());
    *out = box_new<lantern_kept_telemetry>(resource.get(), lantern_kept_telemetry { std::move(*read) });
    return ok(error);
}

LANTERN_API size_t lantern_kept_telemetry_count(const lantern_kept_telemetry* entries)
{
    return entries == nullptr ? 0 : entries->items.size();
}

LANTERN_API bool lantern_kept_telemetry_at(
    const lantern_kept_telemetry* entries, size_t index, lantern_telemetry_info* out)
{
    if (entries == nullptr || out == nullptr || index >= entries->items.size())
        return false;
    give_struct(telemetry_info_of(entries->items[index]), out);
    return true;
}

LANTERN_API void lantern_kept_telemetry_free(lantern_kept_telemetry* entries)
{
    unbox(entries);
}

LANTERN_API lantern_status lantern_server_telemetry_document(const lantern_server* server, uint32_t use,
    const lantern_telemetry_key* key, const lantern_allocator* allocator, lantern_telemetry** out,
    lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (server == nullptr || key == nullptr)
        return usage(error, "server and key are required");
    const auto asked = one_use(use);
    if (!asked)
        return usage(error, no_use);
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    return give_read<lantern::Telemetry>(resource.get(),
        server->server.telemetry_document(
            *asked, { text(key->user), text(key->console), text(key->homebrew) }, Allocator(resource.get())),
        out, error);
}

LANTERN_API lantern_status lantern_server_telemetry_history(const lantern_server* server, uint32_t use,
    const lantern_telemetry_key* key, const lantern_allocator* allocator, lantern_telemetry_history** out,
    lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (server == nullptr || key == nullptr)
        return usage(error, "server and key are required");
    const auto asked = one_use(use);
    if (!asked)
        return usage(error, no_use);
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    const Allocator memory(resource.get());
    auto read = server->server.telemetry_history(
        *asked, { text(key->user), text(key->console), text(key->homebrew) }, memory);
    if (!read)
        return fail(error, read.error());
    ok(error);
    if (!*read)
        return LANTERN_ABSENT;
    *out = box_new<lantern_telemetry_history>(resource.get(), std::move(**read), memory);
    return LANTERN_OK;
}

LANTERN_API size_t lantern_telemetry_history_change_count(const lantern_telemetry_history* history)
{
    return history == nullptr ? 0 : history->history.changes.size();
}

LANTERN_API bool lantern_telemetry_history_change_at(
    const lantern_telemetry_history* history, size_t index, lantern_telemetry_change* out)
{
    if (history == nullptr || out == nullptr || index >= history->history.changes.size())
        return false;
    const lantern::TelemetryChange& change = history->history.changes[index];
    lantern_telemetry_change given {};
    given.day    = change.day.c_str();
    given.part   = change.part.c_str();
    given.known  = change.known;
    given.before = change.before.c_str();
    given.after  = change.after.c_str();
    give_struct(given, out);
    return true;
}

LANTERN_API size_t lantern_telemetry_history_played_count(const lantern_telemetry_history* history)
{
    return history == nullptr ? 0 : history->played.size();
}

LANTERN_API bool lantern_telemetry_history_played_at(
    const lantern_telemetry_history* history, size_t index, lantern_telemetry_minutes* out)
{
    if (history == nullptr || out == nullptr || index >= history->played.size())
        return false;
    *out = history->played[index];
    return true;
}

LANTERN_API void lantern_telemetry_history_free(lantern_telemetry_history* history)
{
    unbox(history);
}

LANTERN_API lantern_status lantern_server_rankings(const lantern_server* server,
    const lantern_allocator* allocator, lantern_kept_rankings** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (server == nullptr)
        return usage(error, "server is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto read = server->server.rankings(Allocator(resource.get()));
    if (!read)
        return fail(error, read.error());
    ok(error);
    if (!*read)
        return LANTERN_ABSENT;
    *out = box_new<lantern_kept_rankings>(resource.get(), lantern_kept_rankings { std::move(**read) });
    return LANTERN_OK;
}

LANTERN_API lantern_str lantern_kept_rankings_get_calculated(const lantern_kept_rankings* rankings)
{
    return rankings == nullptr ? lantern_str {} : view(rankings->rankings.calculated);
}

LANTERN_API lantern_str lantern_kept_rankings_get_first_week(const lantern_kept_rankings* rankings)
{
    return rankings == nullptr ? lantern_str {} : view(rankings->rankings.first_week);
}

LANTERN_API lantern_str lantern_kept_rankings_get_last_week(const lantern_kept_rankings* rankings)
{
    return rankings == nullptr ? lantern_str {} : view(rankings->rankings.last_week);
}

LANTERN_API uint32_t lantern_kept_rankings_get_accounts(const lantern_kept_rankings* rankings)
{
    return rankings == nullptr ? 0 : rankings->rankings.accounts;
}

LANTERN_API size_t lantern_kept_rankings_count(const lantern_kept_rankings* rankings, lantern_ranking ranking)
{
    return rankings == nullptr ? 0 : rankings->games(ranking).size();
}

LANTERN_API bool lantern_kept_rankings_at(
    const lantern_kept_rankings* rankings, lantern_ranking ranking, size_t index, lantern_ranked_game* out)
{
    if (rankings == nullptr || out == nullptr || index >= rankings->games(ranking).size())
        return false;
    *out = game_of(rankings->games(ranking)[index]);
    return true;
}

LANTERN_API void lantern_kept_rankings_free(lantern_kept_rankings* rankings)
{
    unbox(rankings);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
