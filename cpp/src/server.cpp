// The server core (SPEC.md § 2.4, § 5.2): the routes' table, the dispatch of a
// request, creating a server. The routes themselves are in server_*.cpp.
#include <lantern/server.hpp>

#include <array>

#include <lantern/client.hpp>
#include <lantern/encrypted_save.hpp>

#include "server_internal.hpp"

namespace lantern
{

using detail::Answer;
using detail::ServerState;

namespace
{

struct Route
{
    enum class Kind : std::uint8_t
    {
        none,
        apps,
        missing,
        file,
        changes,
        titles,
        title_changes,
        title,
        media,
        sections,
        homebrew_list,
        homebrew_updates,
        homebrew,
        cheats,
        cheat,
        saves,
        save_post,
        upload_open,
        save,
        upload,
        pairing_start,
        pairing_poll,
        requests,
        request,
        admin,
        events,
        sync_all,
        sync_collection,
        grant,
        chunks,
        icon,
        account,
        account_part, // devices and activity
        account_current,
        messages,
        messages_read,
        message,
        message_answer,
        message_image,
        admin_message_image,
        admin_message_recipients,
        app_backups,
        app_backups_of, // a homebrew's: sending one, erasing them all
        app_backup,
        telemetry,
        telemetry_one, // a console's, for an app
        telemetry_choice, // a use or a section of it
        queue,
        queue_pass,
        offline,
        offline_files,
        offline_withdrawn,
        offline_card,
        group, // one homebrew's: an exchange, or what every device keeps erased
        group_current, // what the calling device keeps
    };
    Kind kind = Kind::none;
    std::string_view allowed; // the methods it takes
    std::string_view
        name; // the file's, the pairing's poll address, a title's, an upload's, an admin resource
    std::string_view second; // a save's id, an admin resource's name or id
    // A use or a section of telemetry. GCC warns of the routes that leave it out without the initializer.
    std::string_view third = {}; // NOLINT(readability-redundant-member-init)
};

// <base>/v1/<rest>: the route it names, if this server has one.
Route route_of(std::string_view rest) noexcept
{
    std::array<std::string_view, 4> segments;
    std::size_t count = 0;
    while (true)
    {
        const std::size_t slash = rest.find('/');
        if (count == segments.size())
            return {};
        segments[count++] = rest.substr(0, slash);
        if (slash == std::string_view::npos)
            break;
        rest.remove_prefix(slash + 1);
    }
    if (segments[0] == "telemetry" && count > 1)
    {
        if (count == 2 || segments[1].empty() || segments[2].empty() || (count == 4 && segments[3].empty()))
            return {};
        if (count == 3)
            return { Route::Kind::telemetry_one, "GET, HEAD, PUT, DELETE", segments[1], segments[2] };
        return { Route::Kind::telemetry_choice, "DELETE", segments[1], segments[2], segments[3] };
    }
    if (count == 4 && segments[0] == "groups" && !segments[1].empty() && segments[2] == "devices"
        && segments[3] == "current")
        return { Route::Kind::group_current, "DELETE", segments[1], {} };
    if (count == 4)
    {
        if (segments[0] != "admin" || segments[1] != "messages" || segments[2].empty() || segments[3].empty())
            return {};
        if (segments[2] == "images")
            return { Route::Kind::admin_message_image, "PUT", segments[3], {} };
        if (segments[3] == "recipients")
            return { Route::Kind::admin_message_recipients, "GET, HEAD", segments[2], {} };
        return {};
    }
    if (count == 1 && segments[0] == "apps")
        return { Route::Kind::apps, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "apps" && segments[1] == "missing")
        return { Route::Kind::missing, "POST", {}, {} };
    if (count == 2 && segments[0] == "files" && !segments[1].empty())
        return { Route::Kind::file, "GET, HEAD", segments[1], {} };
    if (count == 1 && segments[0] == "changes")
        return { Route::Kind::changes, "GET, HEAD", {}, {} };
    if (count == 1 && segments[0] == "titles")
        return { Route::Kind::titles, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "titles" && segments[1] == "changes")
        return { Route::Kind::title_changes, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "titles" && !segments[1].empty())
        return { Route::Kind::title, "GET, HEAD", segments[1], {} };
    if (count == 2 && segments[0] == "media" && !segments[1].empty())
        return { Route::Kind::media, "GET, HEAD", segments[1], {} };
    if (count == 1 && segments[0] == "sections")
        return { Route::Kind::sections, "GET, HEAD", {}, {} };
    if (count == 1 && segments[0] == "homebrew")
        return { Route::Kind::homebrew_list, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "homebrew" && segments[1] == "updates")
        return { Route::Kind::homebrew_updates, "POST", {}, {} };
    if (count == 2 && segments[0] == "homebrew" && !segments[1].empty())
        return { Route::Kind::homebrew, "GET, HEAD", segments[1], {} };
    if (count == 1 && segments[0] == "cheats")
        return { Route::Kind::cheats, "GET, HEAD, POST", {}, {} };
    if (count == 2 && segments[0] == "cheats" && !segments[1].empty())
        return { Route::Kind::cheat, "GET, HEAD, PUT, DELETE", segments[1], {} };
    if (count == 1 && segments[0] == "saves")
        return { Route::Kind::saves, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "saves" && !segments[1].empty())
        return { Route::Kind::save_post, "POST", segments[1], {} };
    if (count == 3 && segments[0] == "saves" && !segments[1].empty() && segments[2] == "uploads")
        return { Route::Kind::upload_open, "POST", segments[1], {} };
    if (count == 3 && segments[0] == "saves" && !segments[1].empty() && !segments[2].empty())
        return { Route::Kind::save, "GET, HEAD, DELETE", segments[1], segments[2] };
    if (count == 2 && segments[0] == "uploads" && !segments[1].empty())
        return { Route::Kind::upload, "HEAD, PATCH, DELETE", segments[1], {} };
    if (count == 1 && segments[0] == "app-backups")
        return { Route::Kind::app_backups, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "app-backups" && !segments[1].empty())
        return { Route::Kind::app_backups_of, "POST, DELETE", segments[1], {} };
    if (count == 3 && segments[0] == "app-backups" && !segments[1].empty() && !segments[2].empty())
        return { Route::Kind::app_backup, "GET, HEAD, DELETE", segments[1], segments[2] };
    if (count == 2 && segments[0] == "groups" && !segments[1].empty())
        return { Route::Kind::group, "POST, DELETE", segments[1], {} };
    if (count == 1 && segments[0] == "telemetry")
        return { Route::Kind::telemetry, "GET, HEAD, DELETE", {}, {} };
    if (count == 1 && segments[0] == "queue")
        return { Route::Kind::queue, "GET, HEAD, DELETE", {}, {} };
    if (count == 2 && segments[0] == "queue" && segments[1] == "pass")
        return { Route::Kind::queue_pass, "PUT", {}, {} };
    if (count == 1 && segments[0] == "offline")
        return { Route::Kind::offline, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "offline" && segments[1] == "withdrawn")
        return { Route::Kind::offline_withdrawn, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "offline" && segments[1] == "card")
        return { Route::Kind::offline_card, "PUT, DELETE", {}, {} };
    if (count == 3 && segments[0] == "offline" && segments[1] == "files" && !segments[2].empty())
        return { Route::Kind::offline_files, "GET, HEAD", segments[2], {} };
    if (count == 1 && segments[0] == "events")
        return { Route::Kind::events, "GET", {}, {} };
    if (count == 1 && segments[0] == "sync")
        return { Route::Kind::sync_all, "GET, HEAD, DELETE", {}, {} };
    if (count == 2 && segments[0] == "sync" && !segments[1].empty())
        return { Route::Kind::sync_collection, "GET, HEAD, PATCH, DELETE", segments[1], {} };
    if (count == 3 && segments[0] == "grants" && segments[1] == "sha256" && !segments[2].empty())
        return { Route::Kind::grant, "GET, HEAD", segments[2], {} };
    if (count == 3 && segments[0] == "chunks" && segments[1] == "sha256" && !segments[2].empty())
        return { Route::Kind::chunks, "GET, HEAD", segments[2], {} };
    if (count == 3 && segments[0] == "server" && segments[1] == "icon" && !segments[2].empty())
        return { Route::Kind::icon, "GET, HEAD", segments[2], {} };
    if (count == 1 && segments[0] == "account")
        return { Route::Kind::account, "GET, HEAD, PATCH", {}, {} };
    if (count == 2 && segments[0] == "account" && segments[1] == "devices")
        return { Route::Kind::account_part, "GET, HEAD", segments[1], {} };
    if (count == 2 && segments[0] == "account" && segments[1] == "activity")
        return { Route::Kind::account_part, "GET, HEAD, DELETE", segments[1], {} };
    if (count == 3 && segments[0] == "account" && segments[1] == "devices" && segments[2] == "current")
        return { Route::Kind::account_current, "PATCH, DELETE", segments[2], {} };
    if (count == 1 && segments[0] == "messages")
        return { Route::Kind::messages, "GET, HEAD, POST", {}, {} };
    if (count == 2 && segments[0] == "messages" && segments[1] == "read")
        return { Route::Kind::messages_read, "POST", {}, {} };
    if (count == 2 && segments[0] == "messages" && !segments[1].empty())
        return { Route::Kind::message, "DELETE", segments[1], {} };
    if (count == 3 && segments[0] == "messages" && segments[1] == "images" && !segments[2].empty())
        return { Route::Kind::message_image, "GET, HEAD", segments[2], {} };
    if (count == 3 && segments[0] == "messages" && !segments[1].empty() && segments[2] == "answer")
        return { Route::Kind::message_answer, "PUT", segments[1], {} };
    if (count == 1 && segments[0] == "pairing")
        return { Route::Kind::pairing_start, "POST", {}, {} };
    if (count == 2 && segments[0] == "pairing" && !segments[1].empty())
        return { Route::Kind::pairing_poll, "GET", segments[1], {} };
    if (count == 1 && segments[0] == "requests")
        return { Route::Kind::requests, "GET, HEAD, POST", {}, {} };
    if (count == 2 && segments[0] == "requests" && !segments[1].empty())
        return { Route::Kind::request, "DELETE", segments[1], {} };
    if (segments[0] == "admin" && (count == 2 || (count == 3 && !segments[2].empty())))
    {
        const std::string_view methods = detail::admin_methods(segments[1], count == 3);
        if (!methods.empty())
            return { Route::Kind::admin, methods, segments[1],
                count == 3 ? segments[2] : std::string_view {} };
    }
    return {};
}

bool is_saves_route(Route::Kind kind) noexcept
{
    return kind == Route::Kind::saves || kind == Route::Kind::save_post || kind == Route::Kind::upload_open
        || kind == Route::Kind::save || kind == Route::Kind::upload;
}

bool is_telemetry_route(Route::Kind kind) noexcept
{
    return kind == Route::Kind::telemetry || kind == Route::Kind::telemetry_one
        || kind == Route::Kind::telemetry_choice;
}

bool is_offline_route(Route::Kind kind) noexcept
{
    return kind == Route::Kind::offline || kind == Route::Kind::offline_files
        || kind == Route::Kind::offline_withdrawn || kind == Route::Kind::offline_card;
}

// The family a maintenance closes a route with (§ 4.4); empty for a file, which its own route looks at.
std::string_view family_of(Route::Kind kind, bool long_poll) noexcept
{
    switch (kind)
    {
        case Route::Kind::apps:
        case Route::Kind::missing:
            return "library";
        case Route::Kind::changes:
            return long_poll ? "events" : "changes";
        case Route::Kind::events:
            return "events";
        case Route::Kind::titles:
        case Route::Kind::title_changes:
        case Route::Kind::title:
        case Route::Kind::media:
            return "titles";
        case Route::Kind::sections:
            return "sections";
        case Route::Kind::homebrew_list:
        case Route::Kind::homebrew_updates:
        case Route::Kind::homebrew:
            return "homebrew";
        case Route::Kind::cheats:
        case Route::Kind::cheat:
            return "cheats";
        case Route::Kind::saves:
        case Route::Kind::save_post:
        case Route::Kind::upload_open:
        case Route::Kind::save:
        case Route::Kind::upload:
            return "saves";
        case Route::Kind::requests:
        case Route::Kind::request:
            return "requests";
        case Route::Kind::admin:
        case Route::Kind::admin_message_image:
        case Route::Kind::admin_message_recipients:
            return "admin";
        case Route::Kind::sync_all:
        case Route::Kind::sync_collection:
            return "sync";
        case Route::Kind::grant:
            return "peers";
        case Route::Kind::chunks:
            return "deltas";
        case Route::Kind::account:
        case Route::Kind::account_part:
        case Route::Kind::account_current:
            return "account";
        case Route::Kind::messages:
        case Route::Kind::messages_read:
        case Route::Kind::message:
        case Route::Kind::message_answer:
        case Route::Kind::message_image:
            return "messages";
        case Route::Kind::app_backups:
        case Route::Kind::app_backups_of:
        case Route::Kind::app_backup:
            return "app_backups";
        case Route::Kind::group:
        case Route::Kind::group_current:
            return "groups";
        case Route::Kind::telemetry:
        case Route::Kind::telemetry_one:
        case Route::Kind::telemetry_choice:
            return "telemetry";
        case Route::Kind::queue:
        case Route::Kind::queue_pass:
            return "queue";
        case Route::Kind::offline:
        case Route::Kind::offline_files:
        case Route::Kind::offline_withdrawn:
        case Route::Kind::offline_card:
            return "offline";
        case Route::Kind::pairing_start:
        case Route::Kind::pairing_poll:
            return "pairing";
        case Route::Kind::file:
        case Route::Kind::icon:
        case Route::Kind::none:
            break;
    }
    return {};
}

bool takes(std::string_view allowed, std::string_view method) noexcept
{
    while (!allowed.empty())
    {
        const std::size_t comma = allowed.find(',');
        if (detail::trim(allowed.substr(0, comma)) == method)
            return true;
        allowed = comma == std::string_view::npos ? std::string_view {} : allowed.substr(comma + 1);
    }
    return false;
}

Answer route(const ServerState& state, const ServerRequest& request)
{
    // § 2.4: a parameter given twice is a 400
    for (std::size_t i = 0; i < request.query.size(); ++i)
    {
        for (std::size_t j = 0; j < i; ++j)
        {
            if (request.query[i].name == request.query[j].name)
                return std::unexpected(detail::bad_request(state, "Each query parameter is given once."));
        }
    }
    const std::string_view path = request.path;
    const std::string_view base = state.base;
    if (detail::is_approval_path(state, path))
        return detail::approval_page(state, request);
    const bool shake = path == "/.well-known/lantern"
        || (path.starts_with(base)
            && (path.substr(base.size()) == "/v1" || path.substr(base.size()) == "/v1/"));
    if (shake)
    {
        const auto caller = detail::identify(state, request);
        if (!caller)
            return std::unexpected(caller.error());
        if (auto refused = detail::check_request_signature(state, request, *caller))
            return std::unexpected(std::move(*refused));
        if (request.method != "GET" && request.method != "HEAD")
            return std::unexpected(detail::method_not_allowed(state, "GET, HEAD"));
        detail::note_used(state, *caller);
        return detail::handshake(state, request, *caller);
    }
    String prefix(base, state.allocator);
    prefix.append("/v1/");
    if (!path.starts_with(prefix))
        return std::unexpected(detail::not_found(state, "No such route on this server."));
    const Route chosen = route_of(path.substr(prefix.size()));
    if (chosen.kind == Route::Kind::none)
        return std::unexpected(detail::not_found(state, "No such route on this server."));
    const bool pairing
        = chosen.kind == Route::Kind::pairing_start || chosen.kind == Route::Kind::pairing_poll;
    if (pairing && state.accounts == nullptr)
        return std::unexpected(detail::not_found(state, "This server does not offer it."));
    // The families a library offers, or not (§ 4.2)
    bool offered = true;
    switch (chosen.kind)
    {
        case Route::Kind::apps:
        case Route::Kind::missing:
            offered = state.library->has_library();
            break;
        case Route::Kind::file:
            offered = detail::serves_files(state);
            break;
        case Route::Kind::changes:
            // With `wait`, a long poll of the events, which a library with no journal gives too (§ 18.3)
            offered = (state.library->has_library() && state.library->journal() != nullptr)
                || (state.events && request.param("wait"));
            break;
        case Route::Kind::events:
            offered = state.events;
            break;
        case Route::Kind::titles:
        case Route::Kind::title_changes:
        case Route::Kind::title:
        case Route::Kind::media:
            offered = state.library->offers_titles();
            break;
        case Route::Kind::sections:
            offered = state.library->has_library()
                && (state.library->offers_sections() || detail::ranks_games(state));
            break;
        case Route::Kind::homebrew_list:
        case Route::Kind::homebrew_updates:
        case Route::Kind::homebrew:
            offered = state.library->offers_homebrew();
            break;
        case Route::Kind::cheats:
        case Route::Kind::cheat:
            offered = state.library->offers_cheats();
            break;
        case Route::Kind::saves:
        case Route::Kind::save_post:
        case Route::Kind::upload_open:
        case Route::Kind::save:
        case Route::Kind::upload:
            offered = state.saves != nullptr;
            break;
        case Route::Kind::requests:
        case Route::Kind::request:
            offered = state.requests != nullptr;
            break;
        case Route::Kind::admin:
            offered = state.admin && (chosen.name != "requests" || state.requests != nullptr)
                && (chosen.name != "messages" || state.messages != nullptr);
            break;
        case Route::Kind::sync_all:
        case Route::Kind::sync_collection:
            offered = state.sync != nullptr;
            break;
        case Route::Kind::grant:
            offered = state.peers && detail::serves_files(state);
            break;
        case Route::Kind::chunks:
            offered = state.deltas;
            break;
        case Route::Kind::queue:
        case Route::Kind::queue_pass:
            offered = state.line.load() != nullptr && detail::serves_files(state);
            break;
        case Route::Kind::offline:
        case Route::Kind::offline_files:
        case Route::Kind::offline_withdrawn:
        case Route::Kind::offline_card:
            offered = !detail::offline_now(state).off && detail::serves_files(state);
            break;
        case Route::Kind::icon:
            offered = state.about && state.about->icon;
            break;
        case Route::Kind::account:
        case Route::Kind::account_part:
        case Route::Kind::account_current:
            offered = state.accounts != nullptr;
            break;
        case Route::Kind::messages:
        case Route::Kind::messages_read:
        case Route::Kind::message:
        case Route::Kind::message_answer:
        case Route::Kind::message_image:
            offered = state.messages != nullptr;
            break;
        case Route::Kind::admin_message_image:
        case Route::Kind::admin_message_recipients:
            offered = state.admin && state.messages != nullptr;
            break;
        case Route::Kind::app_backups:
        case Route::Kind::app_backups_of:
        case Route::Kind::app_backup:
            offered = detail::offers_app_backups(state);
            break;
        case Route::Kind::group:
        case Route::Kind::group_current:
            offered = detail::offers_groups(state);
            break;
        case Route::Kind::telemetry:
        case Route::Kind::telemetry_one:
        case Route::Kind::telemetry_choice:
        {
            const auto kept = detail::offers_telemetry(state);
            if (!kept)
                return std::unexpected(detail::internal_error(state));
            offered = *kept;
            break;
        }
        default:
            break;
    }
    if (!offered)
        return std::unexpected(detail::not_found(state, "This server does not offer it."));
    // The icon is for whoever reaches the server, whatever token it sends (L-4.2-14)
    if (chosen.kind == Route::Kind::icon)
    {
        if (!takes(chosen.allowed, request.method))
            return std::unexpected(detail::method_not_allowed(state, chosen.allowed));
        return detail::icon_route(state, request, chosen.name);
    }
    // A server that takes no cheat set writes answers 405 to a write (§ 10)
    const bool cheat_route = chosen.kind == Route::Kind::cheats || chosen.kind == Route::Kind::cheat;
    const std::string_view allowed
        = cheat_route && !state.library->writes_cheats() ? std::string_view { "GET, HEAD" } : chosen.allowed;
    // Open until the answer, but for the deletion of an account, which waits for the others
    std::optional<detail::Underway::Work> work;
    if (chosen.kind != Route::Kind::admin || chosen.name != "users" || request.method != "DELETE")
        work.emplace(state.underway);
    const auto caller = detail::identify(state, request);
    if (!caller)
        return std::unexpected(caller.error());
    // A request held and asked again was checked the first time: its nonce is taken once (L-5.4-9)
    if (!request.resumed)
    {
        if (auto refused = detail::check_request_signature(state, request, *caller))
            return std::unexpected(std::move(*refused));
        detail::note_used(state, *caller);
    }
    if (!takes(allowed, request.method))
        return std::unexpected(detail::method_not_allowed(state, allowed));
    // The events are for whoever may read one kind of them (§ 18.2)
    const bool long_poll = chosen.kind == Route::Kind::changes && state.events && request.param("wait");
    if (!pairing)
    {
        // Whoever reaches the server may ask to pair; the library asks for its scope (§ 5.1), the
        // cheat sets for theirs (writing: another)
        const bool reading     = request.method == "GET" || request.method == "HEAD";
        const bool sets_views  = chosen.kind == Route::Kind::account && !reading; // § 5.9
        std::string_view scope = "library";
        if (cheat_route)
            scope = reading ? "cheats" : "cheats.write";
        if (is_saves_route(chosen.kind))
            scope = "saves";
        if (chosen.kind == Route::Kind::requests || chosen.kind == Route::Kind::request)
            scope = "requests";
        if (chosen.kind == Route::Kind::admin || chosen.kind == Route::Kind::admin_message_image
            || chosen.kind == Route::Kind::admin_message_recipients)
            scope = "admin";
        if (chosen.kind == Route::Kind::sync_all || chosen.kind == Route::Kind::sync_collection)
            scope = reading ? "sync.read" : "sync.write";
        if (chosen.kind == Route::Kind::account_part || is_telemetry_route(chosen.kind))
            scope = "account";
        if (chosen.kind == Route::Kind::messages || chosen.kind == Route::Kind::messages_read
            || chosen.kind == Route::Kind::message || chosen.kind == Route::Kind::message_answer
            || sets_views)
            scope = "messages";
        if (chosen.kind == Route::Kind::message_image) // L-5.9-37
            scope = caller->has("admin") && caller->state != detail::Caller::State::frozen ? "admin"
                                                                                           : "messages";
        if (chosen.kind == Route::Kind::app_backups || chosen.kind == Route::Kind::app_backups_of
            || chosen.kind == Route::Kind::app_backup)
            scope = "app_backups";
        if (chosen.kind == Route::Kind::group || chosen.kind == Route::Kind::group_current)
            scope = "groups";
        // One's account and its device: any token of it; a frozen account signs out too (L-5.8-7)
        const bool own = (chosen.kind == Route::Kind::account && !sets_views)
            || chosen.kind == Route::Kind::account_current;
        const bool signs_out = chosen.kind == Route::Kind::account_current && request.method == "DELETE";
        if (chosen.kind == Route::Kind::events || long_poll)
        {
            if (auto refused = detail::check_events(state, *caller))
                return std::unexpected(std::move(*refused));
        }
        else if (own)
        {
            const bool leaves = signs_out && caller->state == detail::Caller::State::frozen;
            if (auto refused = leaves ? std::nullopt : detail::check_account(state, *caller))
                return std::unexpected(std::move(*refused));
        }
        else if (auto refused = detail::check_scope(state, *caller, scope))
        {
            return std::unexpected(std::move(*refused));
        }
        // A device held to what the server requires reaches its account and telemetry alone, where its user
        // sees what the server has, agrees again, erases it or signs out (L-5.10-75)
        if (!is_telemetry_route(chosen.kind) && chosen.kind != Route::Kind::account
            && chosen.kind != Route::Kind::account_part && chosen.kind != Route::Kind::account_current
            && !request.resumed)
        {
            if (auto held = detail::check_held(state, *caller))
                return std::unexpected(std::move(*held));
        }
        // A group is for a device whose token is bound to its key (L-28-2)
        if ((chosen.kind == Route::Kind::group || chosen.kind == Route::Kind::group_current)
            && (!caller->key || caller->device_id.empty()))
            return std::unexpected(detail::make_problem(
                state, 403, Code::forbidden, "A group is for a device whose token is bound to its key."));
        // A permit is for a device and its key, even where the library is public (L-27-1, L-27.1-2)
        if (is_offline_route(chosen.kind))
        {
            if (auto refused = detail::check_bound(state, *caller))
                return std::unexpected(std::move(*refused));
        }
    }
    // What a maintenance closes, once the caller is known to have it (L-4.4-4). A request held and asked
    // again was let in, and hears the event that says why it is over.
    if (const auto family = family_of(chosen.kind, long_poll); !family.empty() && !request.resumed)
    {
        // Pairing is for whoever reaches the server
        const detail::Caller nobody(state.allocator);
        if (auto closed = detail::check_maintenance(state, request, pairing ? nobody : *caller, family))
            return std::unexpected(std::move(*closed));
    }
    // A body the adapter left unread (too large to buffer) is for the backups, the images and the telemetry
    // sent alone
    if (request.stream != nullptr && chosen.kind != Route::Kind::save_post
        && chosen.kind != Route::Kind::upload && chosen.kind != Route::Kind::app_backups_of
        && chosen.kind != Route::Kind::admin_message_image
        && (chosen.kind != Route::Kind::telemetry_one || request.method != "PUT"))
        return std::unexpected(
            detail::make_problem(state, 413, Code::too_large, "That body is larger than this route takes."));
    // A body that comes at the client's pace holds no deletion up: its route looks at the token again after
    // it
    if (request.stream != nullptr)
        work.reset();
    switch (chosen.kind)
    {
        case Route::Kind::apps:
            return detail::apps_route(state, request, *caller);
        case Route::Kind::missing:
            return detail::missing_route(state, request, *caller);
        case Route::Kind::file:
            return detail::file_route(state, request, *caller, chosen.name);
        case Route::Kind::changes:
            return detail::changes_route(state, request, *caller);
        case Route::Kind::titles:
            return detail::titles_route(state, request, *caller);
        case Route::Kind::title_changes:
            return detail::title_changes_route(state, request, *caller);
        case Route::Kind::title:
            return detail::title_route(state, request, *caller, chosen.name);
        case Route::Kind::media:
            return detail::media_route(state, request, *caller, chosen.name);
        case Route::Kind::sections:
            return detail::sections_route(state, request, *caller);
        case Route::Kind::queue:
            return detail::queue_route(state, request, *caller);
        case Route::Kind::queue_pass:
            return detail::queue_pass_route(state, request, *caller);
        case Route::Kind::offline:
            return detail::offline_route(state, request, *caller);
        case Route::Kind::offline_files:
            return detail::offline_files_route(state, request, *caller, chosen.name);
        case Route::Kind::offline_withdrawn:
            return detail::offline_withdrawn_route(state, request, *caller);
        case Route::Kind::offline_card:
            return detail::offline_card_route(state, request, *caller);
        case Route::Kind::homebrew_list:
            return detail::homebrew_list_route(state, request, *caller);
        case Route::Kind::homebrew_updates:
            return detail::homebrew_updates_route(state, request, *caller);
        case Route::Kind::homebrew:
            return detail::homebrew_route(state, request, *caller, chosen.name);
        case Route::Kind::cheats:
            return request.method == "POST" ? detail::cheat_post_route(state, request, *caller)
                                            : detail::cheats_route(state, request, *caller);
        case Route::Kind::cheat:
            if (request.method == "PUT" || request.method == "DELETE")
                return detail::cheat_write_route(state, request, *caller, chosen.name);
            return detail::cheat_text_route(state, request, *caller, chosen.name);
        case Route::Kind::saves:
            return detail::saves_route(state, request, *caller);
        case Route::Kind::save_post:
            return detail::save_post_route(state, request, *caller, chosen.name);
        case Route::Kind::upload_open:
            return detail::upload_open_route(state, request, *caller, chosen.name);
        case Route::Kind::save:
            return detail::save_route(state, request, *caller, chosen.name, chosen.second);
        case Route::Kind::upload:
            return detail::upload_route(state, request, *caller, chosen.name);
        case Route::Kind::requests:
            return detail::requests_route(state, request, *caller);
        case Route::Kind::request:
            return detail::request_route(state, request, *caller, chosen.name);
        case Route::Kind::admin:
            return detail::admin_route(state, request, *caller, chosen.name, chosen.second);
        case Route::Kind::events:
            return detail::events_route(state, request, *caller);
        case Route::Kind::sync_all:
            return detail::sync_route(state, request, *caller, {}, true);
        case Route::Kind::sync_collection:
            return detail::sync_route(state, request, *caller, chosen.name, false);
        case Route::Kind::grant:
            return detail::grant_route(state, request, *caller, chosen.name);
        case Route::Kind::chunks:
            return detail::chunks_route(state, request, *caller, chosen.name);
        case Route::Kind::account:
        case Route::Kind::account_part:
        case Route::Kind::account_current:
            return detail::account_route(state, request, *caller, chosen.name);
        case Route::Kind::messages:
            return detail::messages_route(state, request, *caller);
        case Route::Kind::messages_read:
            return detail::messages_read_route(state, request, *caller);
        case Route::Kind::message:
            return detail::message_route(state, request, *caller, chosen.name);
        case Route::Kind::message_answer:
            return detail::message_answer_route(state, request, *caller, chosen.name);
        case Route::Kind::message_image:
            return detail::message_image_route(state, request, *caller, chosen.name);
        case Route::Kind::admin_message_image:
            return detail::admin_message_image_route(state, request, chosen.name);
        case Route::Kind::admin_message_recipients:
            return detail::message_recipients_route(state, request, chosen.name);
        case Route::Kind::app_backups:
            return detail::app_backups_route(state, request, *caller);
        case Route::Kind::app_backups_of:
            return request.method == "DELETE"
                ? detail::app_backups_erase_route(state, request, *caller, chosen.name)
                : detail::app_backup_post_route(state, request, *caller, chosen.name);
        case Route::Kind::app_backup:
            return detail::app_backup_route(state, request, *caller, chosen.name, chosen.second);
        case Route::Kind::group:
            return request.method == "POST"
                ? detail::group_exchange_route(state, request, *caller, chosen.name)
                : detail::group_erase_route(state, request, *caller, chosen.name, true);
        case Route::Kind::group_current:
            return detail::group_erase_route(state, request, *caller, chosen.name, false);
        case Route::Kind::telemetry:
            return detail::telemetry_route(state, request, *caller);
        case Route::Kind::telemetry_one:
            return detail::telemetry_one_route(state, request, *caller, chosen.name, chosen.second);
        case Route::Kind::telemetry_choice:
            return detail::telemetry_choice_route(
                state, request, *caller, chosen.name, chosen.second, chosen.third);
        case Route::Kind::pairing_start:
            return detail::pairing_start(state, request);
        case Route::Kind::pairing_poll:
            return detail::pairing_poll(state, request, chosen.name);
        case Route::Kind::icon:
        case Route::Kind::none:
            break;
    }
    return std::unexpected(detail::not_found(state, "No such route on this server."));
}

} // namespace

Result<Server> Server::create(Library& library, const ServerOptions& options, RandomSource& random,
    Clock& clock, const Allocator& allocator)
{
    if (!is_valid_server_uid(options.uid))
        return fail(Category::usage, "uid is a UUID of version 4 or 7, in lower case (SPEC.md 4.2)");
    if (options.name.empty() || options.name.size() > 512)
        return fail(Category::usage, "name is 1 to 512 bytes");
    if (!options.base.starts_with('/'))
        return fail(Category::usage, "base is a path, such as /api/lantern");
    if (options.hsts_max_age < 15552000)
        return fail(
            Category::usage, "hsts_max_age is 15552000 seconds (six months) or more (SPEC.md 2, L-2-11)");
    if (options.page_limit < 1 || options.page_limit > 1000 || options.default_page_size < 1)
        return fail(Category::usage, "page_limit is 1 to 1000 (SPEC.md 13), default_page_size at least 1");
    if (options.cursor_lifetime < 1)
        return fail(Category::usage, "cursor_lifetime is at least a second");
    if (options.scheme != "https" && options.scheme != "http")
        return fail(Category::usage, "scheme is https or http");
    for (const std::string_view origin : options.cors_origins)
    {
        if (origin != "*" && !detail::is_cors_origin(origin))
            return fail(Category::usage, "cors_origins: an origin (https://app.example.org) or *");
    }
    if (options.accounts == nullptr)
    {
        if (options.require_auth || options.bound_only)
            return fail(Category::usage, "require_auth and bound_only need accounts");
    }
    else
    {
        if (options.skew < 60 || options.skew > 900)
            return fail(Category::usage, "skew is 60 to 900 seconds (SPEC.md 5.4)");
        if (options.pairing_interval < 1 || options.pairing_interval > 60)
            return fail(Category::usage, "pairing_interval is 1 to 60 seconds (SPEC.md 5.2)");
        if (options.pairing_expires < 1 || options.pairing_expires > 600)
            return fail(
                Category::usage, "pairing_expires is 1 to 600 seconds: a code lives 10 minutes at most");
        if (options.pairing_requests < 1 || options.pairing_window < 1 || options.invitation_attempts < 1
            || options.invitation_window < 1 || options.nonce_limit < 1)
            return fail(Category::usage, "the pairing limits and the nonce limit are at least 1");
        if (!options.verify.starts_with('/')
            && !(options.verify.starts_with("https://") || options.verify.starts_with("http://")))
            return fail(Category::usage, "verify is a path of this server or an absolute URL");
        if (options.verify.find_first_of(" \t\r\n\"<>") != std::string_view::npos)
            return fail(Category::usage, "verify holds a character a URL does not");
    }

    if (options.saves != nullptr)
    {
        const SaveLimits& limits = options.save_limits;
        if (options.accounts == nullptr)
            return fail(Category::usage, "saves need accounts: a backup belongs to one");
        if (limits.body < 1 || limits.body > limits.size || limits.size > detail::max_safe_integer
            || limits.kept < 1 || limits.chunk < 1 || limits.upload_hours < 1
            || limits.uploads_per_account < 1 || limits.uploads_total < 1 || limits.upload_bytes < 1)
            return fail(Category::usage,
                "save_limits: 1 <= body <= size; chunk, kept, upload_hours, uploads_per_account, "
                "uploads_total "
                "and upload_bytes at least 1");
    }

    if (options.app_backups != nullptr && options.accounts == nullptr)
        return fail(Category::usage, "app_backups need accounts: a backup belongs to one");
    if (options.app_backups_mode != AppBackupsMode::off && options.app_backups == nullptr)
        return fail(Category::usage, "app_backups_mode needs app_backups, a store");
    if (options.app_backup_parts != AppBackupParts::none && options.app_backups == nullptr)
        return fail(Category::usage, "app_backup_parts needs app_backups, a store");
    if (const AppBackupLimits& limits = options.app_backup_limits; limits.size < (std::uint64_t { 1 } << 20U)
        || limits.size > max_app_backup_size || limits.kept < 1 || limits.total < limits.size)
        return fail(Category::usage,
            "app_backup_limits: size 1 to 64 MiB, kept 1 or more, total size or more (SPEC.md 9.5)");

    if ((options.services.app_backups != ServiceLevel::optional && options.app_backups == nullptr)
        || (options.services.saves != ServiceLevel::optional && options.saves == nullptr)
        || (options.services.groups != ServiceLevel::optional && options.groups == nullptr))
        return fail(Category::usage, "services: a level of a service needs its store");
    if (options.services.groups == ServiceLevel::required)
        return fail(Category::usage, "services: groups is never required (SPEC.md 28)");
    if (options.groups != nullptr && options.accounts == nullptr)
        return fail(Category::usage, "groups need accounts: a group is an account's");

    if (options.telemetry != nullptr && options.accounts == nullptr)
        return fail(Category::usage, "telemetry needs accounts: an entry belongs to one");
    if (const auto problem = telemetry_settings_problem(options.telemetry_settings); !problem.empty())
        return fail(Category::usage, problem);
    if (!options.telemetry_settings.uses.empty() && options.telemetry == nullptr)
        return fail(Category::usage, "telemetry_settings needs telemetry, a store");
    if (options.telemetry_settings.uses.contains(TelemetryUse::rankings)
        && !options.telemetry->keeps_rankings())
        return fail(Category::usage, "the use rankings needs a telemetry store that keeps them");

    if (options.requests != nullptr && options.accounts == nullptr)
        return fail(Category::usage, "requests need accounts: a request belongs to one");

    if (options.accounts == nullptr && (options.activity != nullptr || options.messages != nullptr))
        return fail(Category::usage, "activity and messages need accounts: they belong to one");
    if (options.activity_days > activity_days_limit)
        return fail(Category::usage, "activity_days is 0 to 90 (SPEC.md 5.8)");
    if (const MessageLimits& limits = options.message_limits; limits.size < 512 || limits.size > 4096
        || limits.per_minute < 1 || limits.per_day < 1 || limits.kept < 1 || limits.days < 1
        || limits.days > 365)
        return fail(Category::usage,
            "message_limits: size 512 to 4096, per_minute, per_day and kept 1 or more, days 1 to 365 "
            "(SPEC.md 5.9)");

    const auto parts = detail::offered_parts(options.message_parts);
    if (!parts)
        return std::unexpected(parts.error());
    if (parts->any() && (options.messages == nullptr || !options.messages->keeps_parts()))
        return fail(Category::usage, "message_parts need messages, a store that keeps them");
    if (options.messages != nullptr && !parts->views)
    {
        if (auto stopped = options.messages->stop_views(); !stopped) // L-5.9-58
            return std::unexpected(stopped.error());
    }
    if (options.messages != nullptr && options.telemetry == nullptr)
    {
        // Nothing is shared any more (L-5.9-51)
        if (auto done = options.messages->untarget({}, {}, {}); !done)
            return std::unexpected(done.error());
    }

    if (options.sync != nullptr)
    {
        if (options.accounts == nullptr)
            return fail(Category::usage, "sync needs accounts: its data belongs to one");
        if (options.sync->item_limit() < 1 || options.sync->item_limit() > 100000)
            return fail(Category::usage, "limits.sync_items is 1 to 100000 (SPEC.md 13)");
    }
    if (options.grant_seed && (options.grant_lifetime < 1 || options.grant_lifetime > 900))
        return fail(Category::usage, "grant_lifetime is 1 to 900 seconds (SPEC.md 19.3)");

    if (options.sources != nullptr && !options.grant_seed)
        return fail(Category::usage, "sources need grant_seed: a mirror asks for a grant (SPEC.md 19.7)");
    if (options.offline != nullptr && (options.accounts == nullptr || !options.grant_seed))
        return fail(Category::usage,
            "offline needs accounts, whose devices the permits are for, and grant_seed, which signs them");
    if (options.offline == nullptr
        && (options.offline_app != nullptr || options.offline_settings != OfflineSettings {}))
        return fail(Category::usage, "offline_settings and offline_app need offline, a store");
    if (const auto problem = detail::offline_settings_problem(options.offline_settings); !problem.empty())
        return fail(Category::usage, problem);

    if (options.events
        && (options.heartbeat < 5 || options.heartbeat > 60 || options.event_streams < 1
            || options.wait_limit < 30 || options.wait_limit > 300 || options.events_kept < 1
            || options.events_kept > 1'000'000 || options.stream_lifetime < 60))
        return fail(Category::usage,
            "events: heartbeat 5 to 60 s, event_streams 1 or more, wait_limit 30 to 300 s (SPEC.md 18.4), "
            "events_kept 1 to 1000000, stream_lifetime 60 s or more");

    auto state = std::allocate_shared<ServerState>(
        std::pmr::polymorphic_allocator<ServerState>(allocator), allocator);
    state->library  = &library;
    state->clock    = &clock;
    state->random   = &random;
    state->accounts = options.accounts;
    state->uid.assign(options.uid);
    state->name.assign(options.name);
    state->base.assign(options.base);
    while (state->base.ends_with('/'))
        state->base.pop_back();
    state->scheme.assign(options.scheme);
    state->software_name.assign(options.software_name);
    state->software_version.assign(options.software_version);
    if (auto taken = detail::take_presentation(*state, options); !taken)
        return std::unexpected(taken.error());
    for (const std::string_view origin : options.cors_origins)
    {
        state->cors_origins.emplace_back(origin);
        state->cors_any = state->cors_any || origin == "*";
    }
    state->hsts                = options.hsts;
    state->compression         = options.compression;
    state->compression_min     = options.compression_min;
    state->hsts_max_age        = options.hsts_max_age;
    state->page_limit          = options.page_limit;
    state->default_page_size   = options.default_page_size;
    state->cursor_lifetime     = options.cursor_lifetime;
    state->require_auth        = options.require_auth;
    state->bound_only          = options.bound_only;
    state->skew                = options.skew;
    state->nonce_limit         = options.nonce_limit;
    state->nonce_network_limit = options.nonce_network_limit != 0
        ? options.nonce_network_limit
        : std::max<std::uint32_t>(options.nonce_limit / 4, 1);
    for (const std::string_view each : options.trusted_proxies)
    {
        const auto network = detail::parse_network(each);
        if (!network)
            return fail(Category::usage, "a trusted proxy is an address or a network, such as 10.0.0.0/8");
        state->trusted_proxies.push_back(*network);
    }
    state->verify.assign(options.verify);
    state->spki                = options.spki;
    state->token_lifetime      = options.token_lifetime;
    state->pairing_interval    = options.pairing_interval;
    state->pairing_expires     = options.pairing_expires;
    state->pairing_requests    = options.pairing_requests;
    state->pairing_window      = options.pairing_window;
    state->invitation_attempts = options.invitation_attempts;
    state->invitation_window   = options.invitation_window;
    state->saves               = options.saves;
    state->save_limits         = options.save_limits;
    state->save_limits.total   = std::min<std::uint64_t>(
        std::max(options.save_limits.total, options.save_limits.size), detail::max_safe_integer);
    state->encrypted_saves    = options.saves != nullptr && options.encrypted_saves;
    state->app_backups        = options.app_backups;
    state->app_backup_limits  = options.app_backup_limits;
    state->app_backups_mode   = options.app_backups_mode;
    state->app_backup_parts   = options.app_backup_parts;
    state->saves_new          = options.saves_new;
    state->app_backups_level  = options.services.app_backups;
    state->saves_level        = options.services.saves;
    state->groups             = options.groups;
    state->groups_on          = options.groups_on;
    state->groups_new         = options.groups_new;
    state->groups_level       = options.services.groups;
    state->telemetry          = options.telemetry;
    state->telemetry_settings = options.telemetry_settings;
    state->requests           = options.requests;
    state->sync               = options.sync;
    state->activity           = options.activity_days != 0 ? options.activity : nullptr;
    state->activity_days      = options.activity != nullptr ? options.activity_days : 0;
    state->messages           = options.messages;
    state->message_limits     = options.message_limits;
    state->message_parts      = *parts;
    if (options.grant_seed)
    {
        state->peers          = true;
        state->grant_seed     = *options.grant_seed;
        state->grant_public   = ed25519_public_key(*options.grant_seed);
        state->grant_lifetime = options.grant_lifetime;
        state->sources        = options.sources;
    }
    state->offline              = options.offline;
    state->offline_app          = options.offline_app;
    state->offline_settings     = options.offline_settings;
    state->maintenance_observer = options.maintenance_observer;

    state->pace   = options.pace;
    state->line   = options.line;
    state->deltas = options.deltas;
    state->admin  = options.accounts != nullptr && options.admin && options.accounts->administers();
    if (options.secret)
    {
        state->secret = *options.secret;
    }
    else if (auto filled = random.fill(state->secret); !filled)
    {
        return std::unexpected(filled.error());
    }
    state->auto_settle = options.settle_requests && options.requests != nullptr;
    if (options.events)
    {
        state->events          = true;
        state->heartbeat       = options.heartbeat;
        state->event_streams   = options.event_streams;
        state->wait_limit      = options.wait_limit;
        state->stream_lifetime = options.stream_lifetime;
        state->hub.keep        = options.events_kept;
        state->event_log       = options.event_log;
        // The epoch changes with the process unless the log keeps it: an id of another epoch is too old
        if (auto opened = detail::open_event_log(*state, random); !opened)
            return std::unexpected(opened.error());
    }
    // A server that starts without asking keeps nothing of what was told (§ 9.5, L-9.5-36)
    if (!options.groups_on && options.groups != nullptr)
    {
        if (auto erased = options.groups->clear(); !erased)
            return std::unexpected(erased.error());
    }
    if (state->app_backup_parts == AppBackupParts::none && state->app_backups != nullptr)
    {
        if (auto erased = state->app_backups->forget_parts(); !erased)
            return std::unexpected(erased.error());
    }
    if (state->events || state->auto_settle)
    {
        library.observe(state.get());
        state->observing = true;
    }
    // The library may have changed while the server was down
    detail::note_library_changed(*state);
    return Server(std::move(state));
}

std::string_view Server::base() const noexcept
{
    return state_->base;
}

bool Server::saves_new() const noexcept
{
    return state_->saves_new.load();
}

void Server::set_saves_new(bool taken) const noexcept
{
    state_->saves_new.store(taken);
}

bool Server::groups_on() const noexcept
{
    return state_->groups_on.load();
}

Result<void> Server::set_groups_on(bool on) const
{
    const std::scoped_lock lock(state_->groups_mutex);
    state_->groups_on.store(on);
    if (!on && state_->groups != nullptr)
        return state_->groups->clear();
    return {};
}

bool Server::groups_new() const noexcept
{
    return state_->groups_new.load();
}

void Server::set_groups_new(bool taken) const noexcept
{
    state_->groups_new.store(taken);
}

ServiceLevels Server::service_levels() const noexcept
{
    return { state_->app_backups_level.load(), state_->saves_level.load(), state_->groups_level.load() };
}

Result<void> Server::set_service_levels(const ServiceLevels& levels) const
{
    if ((levels.app_backups != ServiceLevel::optional && state_->app_backups == nullptr)
        || (levels.saves != ServiceLevel::optional && state_->saves == nullptr)
        || (levels.groups != ServiceLevel::optional && state_->groups == nullptr))
        return fail(Category::usage, "services: a level of a service needs its store");
    if (levels.groups == ServiceLevel::required)
        return fail(Category::usage, "services: groups is never required (SPEC.md 28)");
    state_->app_backups_level.store(levels.app_backups);
    state_->saves_level.store(levels.saves);
    state_->groups_level.store(levels.groups);
    return {};
}

AppBackupsMode Server::app_backups_mode() const noexcept
{
    return state_->app_backups_mode.load();
}

Result<void> Server::set_app_backups_mode(AppBackupsMode mode) const
{
    if (mode != AppBackupsMode::off && state_->app_backups == nullptr)
        return fail(Category::usage, "app_backups_mode needs app_backups, a store");
    state_->app_backups_mode.store(mode);
    return {};
}

AppBackupParts Server::app_backup_parts() const noexcept
{
    return state_->app_backup_parts.load();
}

Result<void> Server::set_app_backup_parts(AppBackupParts asked) const
{
    if (asked != AppBackupParts::none && state_->app_backups == nullptr)
        return fail(Category::usage, "app_backup_parts needs app_backups, a store");
    // With the store's lock: no backup is kept with its parts between the two
    const std::scoped_lock lock(state_->app_backups_mutex);
    state_->app_backup_parts.store(asked);
    if (asked == AppBackupParts::none && state_->app_backups != nullptr)
        return state_->app_backups->forget_parts();
    return {};
}

ServerResponse Server::handle(const ServerRequest& request) const
{
    const ServerState& state = *state_;
    // What it tells is told before any answer says it (L-4.4-13)
    detail::follow_maintenance(state);
    detail::settle_if_pending(state);
    Answer answer = request.method == "OPTIONS" && detail::is_cors_route(state, request.path)
        ? detail::preflight(state, request)
        : route(state, detail::seen_by(state, request));
    ServerResponse response
        = answer ? std::move(*answer) : detail::problem_response(state, request, answer.error());
    detail::add_cors_headers(state, request, response);
    detail::add_hsts_header(state, request, response);
    return response;
}

} // namespace lantern
