// Games left for a console (SPEC.md § 23): the rules, then the client's calls.
#include <lantern/pickups.hpp>

#include <algorithm>

#include <lantern/client.hpp>
#include <lantern/messages.hpp>
#include <lantern/profiles.hpp>

#include "client_internal.hpp"

namespace lantern
{

using detail::add_query;
using detail::append_segment;
using detail::bytes_of;

namespace
{

bool each_once(const Vector<String>& items, std::size_t most) noexcept
{
    if (items.empty() || items.size() > most)
        return false;
    for (auto it = items.begin(); it != items.end(); ++it)
    {
        if (it->empty() || std::find(items.begin(), it, *it) != it)
            return false;
    }
    return true;
}

// What a server would refuse is refused before it is sent (L-23.2-1).
Result<void> check_games(const PickupCreate& games)
{
    if (!is_client_id(games.client_id))
        return fail(Category::usage,
            "client_id is 16 to 64 letters, digits, '_' and '-': see new_client_id() (SPEC.md 23.2)");
    if (!is_served_platform(games.platform))
        return fail(Category::usage, "not a platform whose games are left for a console (SPEC.md 23.2)");
    if (!each_once(games.title_ids, pickup_titles_limit))
        return fail(Category::usage, "title_ids holds 1 to 8 title ids, each once (SPEC.md 23.2)");
    if (!std::ranges::all_of(
            games.title_ids, [&](const String& id) { return is_title_id(games.platform, id); }))
        return fail(Category::usage, "a title id that is not one of this platform (SPEC.md Annex A)");
    if (games.all.value_or(false) ? !games.consoles.empty()
                                  : games.all || !each_once(games.consoles, pickup_consoles_limit))
        return fail(Category::usage,
            "give 1 to 32 consoles, each once, or `all` for every one that takes games (SPEC.md 23.2)");
    return {};
}

} // namespace

bool can_say_pickup(std::string_view state, std::string_view reason) noexcept
{
    if (state == "failed")
        return std::ranges::contains(pickup_failures, reason);
    return std::ranges::contains(pickup_said_states, state) && reason.empty();
}

PickupStep pickup_step(std::string_view from, std::string_view to, std::string_view reason) noexcept
{
    if (!can_say_pickup(to, reason))
        return PickupStep::bad;
    if (to == from)
        return PickupStep::same;
    if (!std::ranges::contains(pickup_open_states, from))
        return PickupStep::conflict;
    // An open one moves forward, never back: from "queued", "seen" is late
    if (to == "seen" || to == "queued")
        return from == "waiting" || (from == "seen" && to == "queued") ? PickupStep::change
                                                                       : PickupStep::conflict;
    return PickupStep::change;
}

PickupAction pickup_action(const Pickup& pickup, const PickupConsoleState& here) noexcept
{
    if (!is_served_platform(pickup.platform) || !is_title_id(pickup.platform, pickup.title_id)
        || pickup.console != here.console || (pickup.state != "waiting" && pickup.state != "seen"))
        return PickupAction::skip;
    if (here.accept != "ask" && here.accept != "auto")
        return PickupAction::decline;
    if (here.held)
        return PickupAction::installed;
    return here.accept == "auto" && !here.capped ? PickupAction::queue : PickupAction::ask;
}

Read<PickupConsoles> Client::pickup_consoles(std::string_view platform, const PageQuery& page)
{
    if (auto ok = ready(Family::pickups); !ok)
        return std::unexpected(ok.error());
    auto url   = api_url("/pickups/consoles");
    bool first = true;
    add_query(*url, first, "platform", platform);
    add_query(*url, first, "page_size", page.page_size);
    add_query(*url, first, "cursor", page.cursor);
    return read<PickupConsoles>(Method::get, *url, read_pickup_consoles);
}

Read<PickupConsole> Client::say_what_pickups_do(std::string_view accept, std::string_view platform)
{
    if (auto ok = ready(Family::pickups); !ok)
        return std::unexpected(ok.error());
    if (!std::ranges::contains(pickup_accepts, accept))
        return fail(Category::usage, "accept is none, ask or auto (SPEC.md 23.1)");
    if (platform.empty() && platform_.empty())
        return fail(Category::usage,
            "a console says what it does with a pickup for a platform, the client's or one given (SPEC.md "
            "23.1)");
    auto url   = api_url("/pickups/consoles/current");
    bool first = true;
    add_query(*url, first, "platform", platform);
    PickupConsoleUpdate document(allocator_);
    document.accept.assign(accept);
    String body(allocator_);
    write_pickup_console_update(document, body);
    return read<PickupConsole>(Method::put, *url, read_pickup_console, body);
}

Read<Pickups> Client::pickups(const PickupsQuery& query)
{
    if (auto ok = ready(Family::pickups); !ok)
        return std::unexpected(ok.error());
    if (!query.state.empty() && query.state != "open"
        && !std::ranges::contains(pickup_open_states, query.state)
        && !std::ranges::contains(pickup_final_states, query.state))
        return fail(Category::usage, "state is open, or one of a pickup's states (SPEC.md 23.3)");
    auto url   = api_url("/pickups");
    bool first = true;
    add_query(*url, first, "platform", query.platform);
    add_query(*url, first, "console", query.console);
    add_query(*url, first, "state", query.state);
    add_query(*url, first, "page_size", query.page_size);
    add_query(*url, first, "cursor", query.cursor);
    return read<Pickups>(Method::get, *url, read_pickups);
}

Read<PickupCreated> Client::leave_pickups(const PickupCreate& games)
{
    if (auto ok = ready(Family::pickups); !ok)
        return std::unexpected(ok.error());
    if (auto ok = check_games(games); !ok)
        return std::unexpected(ok.error());
    const auto url = api_url("/pickups");
    String body(allocator_);
    write_pickup_create(games, body);
    return read<PickupCreated>(Method::post, *url, read_pickup_created, body);
}

Read<Pickup> Client::say_pickup(std::string_view id, std::string_view state, std::string_view reason)
{
    if (auto ok = ready(Family::pickups); !ok)
        return std::unexpected(ok.error());
    if (!can_say_pickup(state, reason))
        return fail(Category::usage,
            "a console says seen, queued, installed or declined, or failed with a reason (SPEC.md 23.3)");
    auto url = api_url("/pickups/");
    if (auto added = append_segment(*url, id); !added)
        return std::unexpected(added.error());
    url->append("/state");
    PickupState document(allocator_);
    document.state.assign(state);
    document.reason.assign(reason);
    String body(allocator_);
    write_pickup_state(document, body);
    return read<Pickup>(Method::put, *url, read_pickup, body);
}

Result<void> Client::withdraw_pickup(std::string_view id)
{
    if (auto ok = ready(Family::pickups); !ok)
        return ok;
    auto url = api_url("/pickups/");
    if (auto added = append_segment(*url, id); !added)
        return added;
    Call call;
    call.method = Method::delete_;
    call.url    = *url;
    if (auto done = expect(call); !done)
        return std::unexpected(done.error());
    return {};
}

} // namespace lantern
