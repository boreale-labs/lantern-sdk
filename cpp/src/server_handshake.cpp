// The handshake (SPEC.md § 4.2).
#include <lantern/server.hpp>

#include <algorithm>
#include <array>

#include <lantern/encoding.hpp>
#include <lantern/profiles.hpp>

#include "server_internal.hpp"

namespace lantern
{

using detail::Answer;
using detail::ServerState;

namespace detail
{

bool Offered::has(std::string_view family) const noexcept
{
    const auto place = static_cast<std::size_t>(
        std::ranges::distance(served_families.begin(), std::ranges::find(served_families, family)));
    return place < served_families.size() && on[place];
}

// Per family, the schema it is written in, or 0: `library` and the
// families the library offers (titles, changes, sections, homebrew) for a
// caller who may read it, `cheats` for one with that scope, `saves` and
// `encrypted_saves` for one with the scope `saves` when there is a store,
// `requests` for one with that scope when there is a store, `admin` for
// one with that scope when the account store administers, `events` for
// one who may read any kind of event when the server offers them, and
// `pairing` and `signatures` for every caller (§ 4.2, L-4.2-5) when the
// server has accounts, `deltas` for one who reads the library when the server offers them, `account`
// for every token of an account that is not frozen, and `messages` for one with that scope when there
// is a store, `app_backups` for one with that scope once the server's owner turned them on (L-9.5-1),
// `telemetry` for one with the scope `account` once they said what it is for (L-5.10-1), `offline` for a
// device that reads the library with a token bound to its key, when there is a store (L-27-1)
std::expected<Offered, ProblemError> offered_to(const ServerState& state, const Caller& caller)
{
    const bool reads_library = !check_library(state, caller).has_value();
    const bool titles        = reads_library && state.library->offers_titles();
    const bool games         = reads_library && state.library->has_library();
    const bool files         = reads_library && detail::serves_files(state);
    const bool changes       = games && state.library->journal() != nullptr;
    // The rankings are for the accounts, even where the library is public (L-5.10-55)
    const bool sections = games
        && (state.library->offers_sections()
            || (caller.state == Caller::State::active && ranks_games(state)));
    const bool homebrew = reads_library && state.library->offers_homebrew();
    const bool cheats   = !check_scope(state, caller, "cheats").has_value() && state.library->offers_cheats();
    const bool saves    = state.saves != nullptr && !check_scope(state, caller, "saves").has_value();
    const bool requests = state.requests != nullptr && !check_scope(state, caller, "requests").has_value();
    const bool admin    = state.admin && !check_scope(state, caller, "admin").has_value();
    const bool events   = state.events && !check_events(state, caller).has_value();
    const bool peers    = state.peers && files;
    const bool deltas   = state.deltas && reads_library;
    const bool queue    = state.line.load() != nullptr && files;
    const bool offline  = files && may_have_permit(caller) && !offline_now(state).off;
    const bool sync     = state.sync != nullptr && !check_scope(state, caller, "sync.read").has_value();
    const bool account  = state.accounts != nullptr && caller.state == Caller::State::active;
    const bool messages = state.messages != nullptr && !check_scope(state, caller, "messages").has_value();
    // For a device whose token is bound to its key (L-28-2)
    const bool groups = offers_groups(state) && caller.key.has_value() && !caller.device_id.empty()
        && !check_scope(state, caller, "groups").has_value();
    Offered out;
    out.backups_mode = state.app_backups != nullptr ? state.app_backups_mode.load() : AppBackupsMode::off;
    const bool app_backups
        = out.backups_mode != AppBackupsMode::off && !check_scope(state, caller, "app_backups").has_value();
    bool telemetry = false;
    if (state.telemetry != nullptr && !check_scope(state, caller, "account").has_value())
    {
        const auto offered = offers_telemetry(state);
        if (!offered)
            return std::unexpected(internal_error(state));
        telemetry = *offered;
    }
    for (std::size_t i = 0; i < served_families.size(); ++i)
    {
        const std::string_view family = served_families[i];
        out.on[i]                     = (family == "library" && games) || (family == "titles" && titles)
            || (family == "changes" && changes) || (family == "sections" && sections)
            || (family == "homebrew" && homebrew) || (family == "cheats" && cheats)
            || (family == "saves" && saves) || (family == "encrypted_saves" && saves && state.encrypted_saves)
            || (family == "requests" && requests) || (family == "admin" && admin)
            || (family == "events" && events) || (family == "peers" && peers) || (family == "sync" && sync)
            || (family == "deltas" && deltas) || (family == "account" && account)
            || (family == "messages" && messages) || (family == "app_backups" && app_backups)
            || (family == "telemetry" && telemetry) || (family == "queue" && queue)
            || (family == "offline" && offline) || (family == "groups" && groups)
            || ((family == "pairing" || family == "signatures") && state.accounts != nullptr);
    }
    return out;
}

// The handshake (§ 4.2) for `caller`.
Answer handshake(const ServerState& state, const ServerRequest& request, const detail::Caller& caller)
{
    auto platforms = state.library->platforms(state.allocator);
    if (!platforms)
        return std::unexpected(detail::internal_error(state));
    // What is left of an access gone goes in time, the family off or on (L-28-12); a store that failed is
    // swept again later
    std::ignore        = detail::sweep_groups(state, {});
    const auto offered = offered_to(state, caller);
    if (!offered)
        return std::unexpected(offered.error());
    const bool admin       = offered->has("admin");
    const bool messages    = offered->has("messages");
    const bool app_backups = offered->has("app_backups");
    const bool saves       = offered->has("saves");
    // What it wants and does with it is said to the callers it is offered to alone, from one reading of it
    const bool telemetry = offered->has("telemetry");
    Vector<String> served(state.allocator);
    for (String& platform : *platforms)
    {
        if (is_served_platform(platform) && std::ranges::find(served, platform) == served.end())
            served.push_back(std::move(platform));
    }
    std::ranges::sort(served);

    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("uid");
    w.string(state.uid);
    w.key("name");
    w.string(state.name);
    if (!state.software_name.empty())
    {
        w.key("software");
        w.begin_object();
        w.key("name");
        w.string(state.software_name);
        w.key("version");
        w.string(state.software_version);
        w.end_object();
    }
    w.key("base");
    w.string(state.base);
    w.key("versions");
    w.begin_array();
    w.number(std::uint64_t { 1 });
    w.end_array();
    w.key("platforms");
    w.begin_array();
    for (const String& platform : served)
        w.string(platform);
    w.end_array();
    detail::write_presentation(w, state, request, caller, *offered);
    w.key("account");
    w.begin_object();
    if (!caller.name.empty())
    {
        w.key("name");
        w.string(caller.name);
    }
    w.key("state");
    switch (caller.state)
    {
        case detail::Caller::State::anonymous:
            w.string("anonymous");
            break;
        case detail::Caller::State::active:
            w.string("active");
            break;
        case detail::Caller::State::frozen:
            w.string("frozen");
            break;
    }
    w.key("scopes");
    w.begin_array();
    if (caller.state == detail::Caller::State::anonymous)
    {
        // What everyone holds on a server that asks for no token (§ 4.2)
        if (!state.require_auth)
        {
            w.string("library");
            if (state.library->offers_cheats())
                w.string("cheats");
        }
    }
    else
    {
        for (const String& scope : caller.scopes)
            w.string(scope);
    }
    w.end_array();
    if (caller.state != detail::Caller::State::anonymous)
    {
        w.key("bound");
        w.boolean(caller.key.has_value());
        if (caller.rating_cap)
        {
            w.key("rating_cap");
            detail::write_rating_cap(w, *caller.rating_cap);
        }
    }
    if (caller.state == detail::Caller::State::frozen) // to who it suspends alone (L-5.11-1)
    {
        w.key("suspension");
        w.begin_object();
        detail::write_suspension_members(
            w, caller.suspension ? &*caller.suspension : nullptr, state.allocator);
        w.end_object();
    }
    w.end_object();
    const TelemetrySettings settings = telemetry ? detail::telemetry_now(state) : TelemetrySettings {};
    w.key("features");
    w.begin_object();
    for (std::size_t i = 0; i < served_families.size(); ++i)
    {
        w.key(served_families[i]);
        w.number(offered->on[i] ? known_schema : std::uint64_t { 0 });
    }
    w.end_object();
    if (state.accounts != nullptr)
    {
        w.key("auth");
        w.begin_object();
        w.key("bearer_only");
        w.boolean(!state.bound_only);
        w.key("skew");
        w.number(static_cast<std::uint64_t>(state.skew));
        w.end_object();
    }
    if (state.peers)
    {
        // The same for every caller (L-19.3-3)
        String key(state.allocator);
        base64_encode(state.grant_public, key);
        w.key("peers");
        w.begin_object();
        w.key("key");
        w.string(key);
        w.key("grant_lifetime");
        w.number(static_cast<std::uint64_t>(state.grant_lifetime));
        w.end_object();
    }
    if (offered->has("offline"))
    {
        const OfflineSettings permits = offline_now(state);
        w.key("offline");
        w.begin_object();
        w.key("lifetime");
        w.number(static_cast<std::uint64_t>(permits.lifetime));
        w.key("peers");
        w.boolean(permits.peers);
        w.end_object();
    }
    if (telemetry)
    {
        w.key("telemetry");
        w.begin_object();
        w.key("sections");
        w.begin_array();
        for (const TelemetrySection section : telemetry_sections)
        {
            if (settings.sections.contains(section))
                w.string(telemetry_word(section));
        }
        w.end_array();
        w.key("uses");
        w.begin_array();
        for (const TelemetryUse use : telemetry_uses)
        {
            if (settings.uses.contains(use))
                w.string(telemetry_word(use));
        }
        w.end_array();
        w.end_object();
    }
    // What it proposes and requires, the same for every caller, before any token (L-4.2-19)
    if (const String asks = detail::asks_text(state); !asks.empty())
    {
        w.key("asks");
        w.raw(asks);
    }
    w.key("limits");
    w.begin_object();
    w.key("page_size");
    w.number(static_cast<std::uint64_t>(state.page_limit));
    if (state.sync != nullptr)
    {
        w.key("sync_items");
        w.number(static_cast<std::uint64_t>(state.sync->item_limit()));
    }
    if (state.saves != nullptr)
    {
        w.key("save_body");
        w.number(state.save_limits.body);
        w.key("save_size");
        w.number(state.save_limits.size);
        w.key("saves_kept_per_title");
        w.number(static_cast<std::uint64_t>(state.save_limits.kept));
        if (state.saves->keeps_lineage())
        {
            w.key("save_lineage");
            w.boolean(true);
        }
        w.key("saves_total_size");
        w.number(state.save_limits.total);
        if (saves && !state.saves_new.load()) // closed to new ones (§ 9.1)
        {
            w.key("saves_new");
            w.boolean(false);
        }
    }
    if (offered->has("groups") && !state.groups_new.load()) // closed to new ones (§ 28)
    {
        w.key("groups_new");
        w.boolean(false);
    }
    if (state.accounts != nullptr)
    {
        // The same for every caller (L-5.8-12)
        w.key("activity_days");
        w.number(static_cast<std::uint64_t>(state.activity_days));
    }
    if (messages || (state.messages != nullptr && admin))
    {
        const MessageLimits& limits = state.message_limits;
        w.key("message_size");
        w.number(static_cast<std::uint64_t>(limits.size));
        w.key("messages_per_minute");
        w.number(static_cast<std::uint64_t>(limits.per_minute));
        w.key("messages_per_day");
        w.number(static_cast<std::uint64_t>(limits.per_day));
        w.key("messages_kept");
        w.number(static_cast<std::uint64_t>(limits.kept));
        w.key("message_days");
        w.number(static_cast<std::uint64_t>(limits.days));
        // What a message may hold beyond its text: each part absent when it is off (L-5.9-24)
        const MessageParts parts = detail::parts_of(detail::parts_now(state), state.allocator);
        const auto words         = [&](std::string_view key, std::span<const std::string_view> values)
        {
            if (values.empty())
                return;
            w.key(key);
            w.begin_array();
            for (const std::string_view value : values)
                w.string(value);
            w.end_array();
        };
        if (parts.quiet)
            words("message_levels", message_levels);
        words("message_displays", parts.displays);
        words("message_actions", parts.actions);
        if (parts.rich > 0)
        {
            w.key("message_rich");
            w.number(static_cast<std::uint64_t>(parts.rich));
        }
        if (parts.image > 0)
        {
            w.key("message_image");
            w.number(static_cast<std::uint64_t>(parts.image));
        }
        if (parts.views)
        {
            w.key("message_views");
            w.boolean(true);
        }
    }
    if (app_backups)
    {
        w.key("app_backup_size");
        w.number(state.app_backup_limits.size);
        w.key("app_backups_kept");
        w.number(static_cast<std::uint64_t>(state.app_backup_limits.kept));
        if (const AppBackupParts asked = state.app_backup_parts.load(); asked != AppBackupParts::none)
        {
            w.key("app_backup_parts");
            std::string_view level = "required";
            if (asked == AppBackupParts::optional)
                level = "optional";
            else if (asked == AppBackupParts::proposed)
                level = "proposed";
            w.string(level);
        }
        if (offered->backups_mode == AppBackupsMode::closed)
        {
            w.key("app_backups_new");
            w.boolean(false);
        }
    }
    if (telemetry)
    {
        w.key("telemetry_size");
        w.number(settings.size);
        w.key("telemetry_days");
        w.number(static_cast<std::uint64_t>(settings.days));
        // Without it, a history has no limit (L-5.10-35)
        if (settings.uses.contains(TelemetryUse::history) && settings.history_days)
        {
            w.key("telemetry_history_days");
            w.number(*settings.history_days);
        }
        if (settings.uses.contains(TelemetryUse::rankings))
        {
            w.key("rankings_accounts");
            w.number(static_cast<std::uint64_t>(settings.rankings_accounts));
        }
    }
    if (state.events)
    {
        w.key("heartbeat");
        w.number(static_cast<std::uint64_t>(state.heartbeat));
        w.key("event_streams");
        w.number(static_cast<std::uint64_t>(state.event_streams));
        w.key("wait");
        w.number(static_cast<std::uint64_t>(state.wait_limit));
    }
    w.end_object();
    w.end_object();
    return detail::json_response(state, request, std::move(out));
}

} // namespace detail

} // namespace lantern
