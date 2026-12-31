// One's own account, its devices and its activity (SPEC.md § 5.8).
#include <algorithm>

#include <lantern/consoles.hpp>
#include <lantern/encoding.hpp>

#include "server_internal.hpp"
#include "text_internal.hpp"

namespace lantern
{

namespace
{

using detail::Answer;
using detail::Caller;
using detail::ProblemError;
using detail::ServerState;

constexpr std::int64_t day_seconds   = 86400;
constexpr std::size_t owners_limit   = 1024;
constexpr std::size_t activity_bytes = 9;

ProblemError unknown_token(const ServerState& state)
{
    return detail::token_problem(state, "Unknown, revoked or expired token.", true);
}

// The caller's account and devices, as they are now.
struct Own
{
    StoredAccount account;
    Vector<PairedDevice> devices;
    std::size_t current = 0;
};

std::expected<Own, ProblemError> own_of(const ServerState& state, const Caller& caller)
{
    auto account = state.accounts->account(caller.name, state.allocator);
    if (!account)
        return std::unexpected(detail::internal_error(state));
    auto devices = state.accounts->devices(caller.name, state.clock->unix_seconds(), state.allocator);
    if (!devices)
        return std::unexpected(detail::internal_error(state));
    const auto found = std::ranges::find(*devices, caller.device_id, &PairedDevice::id);
    if (!*account || found == devices->end())
        return std::unexpected(unknown_token(state));
    const auto current = static_cast<std::size_t>(found - devices->begin());
    return Own { std::move(**account), std::move(*devices), current };
}

// A device of the caller's account, for its user: no key, no address (L-5.8-4).
void write_own_device(json::Writer& w, const Own& own, const PairedDevice& device, const Allocator& allocator)
{
    w.key("id");
    w.string(device.id);
    w.key("device");
    w.string(device.name);
    Vector<String> scopes(allocator);
    for (const String& scope : device.scopes)
    {
        if (std::ranges::contains(own.account.scopes, scope))
            scopes.push_back(scope);
    }
    detail::write_scopes(w, scopes);
    w.key("bound");
    w.boolean(device.key.has_value());
    w.key("created");
    w.string(detail::utc_text(device.created, allocator));
    if (device.id == own.devices[own.current].id)
    {
        w.key("current");
        w.boolean(true);
    }
    if (device.app)
        detail::write_client_app(w, *device.app);
    if (device.last_used)
    {
        w.key("last_used");
        w.string(detail::utc_text(*device.last_used, allocator));
    }
    if (device.expires)
    {
        w.key("expires");
        w.string(detail::utc_text(*device.expires, allocator));
    }
    if (device.rating_cap)
    {
        w.key("rating_cap");
        detail::write_rating_cap(w, *device.rating_cap);
    }
}

// The account and the calling device; only the counts of what the token may list (L-5.8-2).
Answer details_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    const auto own = own_of(state, caller);
    if (!own)
        return std::unexpected(own.error());
    const Allocator& allocator = state.allocator;
    String out(allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("name");
    w.string(own->account.name);
    w.key("state");
    w.string(own->account.suspended(state.clock->unix_seconds()) ? "frozen" : "active");
    w.key("created");
    w.string(detail::utc_text(own->account.created, allocator));
    const auto may = [&](std::string_view scope) { return !detail::check_scope(state, caller, scope); };
    if (may("account"))
        detail::write_scopes(w, own->account.scopes);
    w.key("device");
    w.begin_object();
    write_own_device(w, *own, own->devices[own->current], allocator);
    w.end_object();
    std::optional<bool> views;
    w.key("totals");
    w.begin_object();
    if (may("account"))
    {
        w.key("devices");
        w.number(static_cast<std::uint64_t>(own->devices.size()));
    }
    if (state.saves != nullptr && may("saves"))
    {
        const std::scoped_lock lock(state.saves_mutex);
        const auto saves = state.saves->saves(caller.name, allocator);
        if (!saves)
            return std::unexpected(detail::internal_error(state));
        w.key("saves");
        w.number(static_cast<std::uint64_t>(saves->size()));
    }
    if (state.requests != nullptr && may("requests"))
    {
        const std::scoped_lock lock(state.requests_mutex);
        const auto requests = state.requests->requests(caller.name, allocator);
        if (!requests)
            return std::unexpected(detail::internal_error(state));
        w.key("requests");
        w.number(static_cast<std::uint64_t>(requests->size()));
    }
    if (detail::offers_app_backups(state) && may("app_backups"))
    {
        const std::scoped_lock lock(state.app_backups_mutex);
        const auto backups = state.app_backups->backups(caller.name, allocator);
        if (!backups)
            return std::unexpected(detail::internal_error(state));
        w.key("app_backups");
        w.number(static_cast<std::uint64_t>(backups->size()));
    }
    if (may("account"))
    {
        const auto offered = detail::offers_telemetry(state);
        const auto kept    = offered && *offered ? detail::telemetry_count(state, caller.name) : 0;
        if (!offered || !kept)
            return std::unexpected(detail::internal_error(state));
        if (*offered)
        {
            w.key("telemetry");
            w.number(static_cast<std::uint64_t>(*kept));
        }
    }
    if (state.messages != nullptr && may("messages"))
    {
        const auto counts = detail::message_counts(state, caller.name);
        if (!counts)
            return std::unexpected(detail::internal_error(state));
        w.key("messages");
        w.number(counts->seen);
        w.key("unread");
        w.number(counts->unread);
        if (counts->quiet)
        {
            w.key("unread_quiet");
            w.number(*counts->quiet);
        }
        const auto shared = detail::shares_views(state, caller.name);
        if (!shared)
            return std::unexpected(detail::internal_error(state));
        views = *shared;
    }
    w.end_object();
    if (views)
    {
        w.key("views");
        w.boolean(*views);
    }
    w.end_object();
    return detail::json_response(state, request, std::move(out));
}

// Whether the account says which messages it saw, which it alone sets (L-5.9-53).
Answer views_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    const auto prepared = detail::request_document(state, request);
    if (!prepared)
        return std::unexpected(prepared.error());
    const auto change = read_document<AccountUpdate>(prepared->text, known_schema, prepared->options,
        [](BindContext& c, AccountUpdate& value) { return bind(c, value); });
    if (!change || !*change)
        return std::unexpected(detail::bad_request(state, "A change is {schema, views}."));
    if (auto refused = detail::share_views(state, caller.name, (*change)->views))
        return std::unexpected(std::move(*refused));
    return details_route(state, request, caller);
}

Answer devices_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    const auto own = own_of(state, caller);
    if (!own)
        return std::unexpected(own.error());
    Vector<detail::SortKey> keys(state.allocator);
    for (const PairedDevice& device : own->devices)
        keys.push_back(detail::key_of(-device.created, device.id, state.allocator)); // the last paired first
    const std::array<std::string_view, 2> parts { "account-devices", caller.name };
    return detail::page_of(state, request, keys, detail::scope_of(parts, state.allocator),
        [&](json::Writer& w, std::size_t i) { write_own_device(w, *own, own->devices[i], state.allocator); });
}

Answer update_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    const auto prepared = detail::request_document(state, request);
    if (!prepared)
        return std::unexpected(prepared.error());
    // Read by hand too: an empty name is one that was given
    const auto parsed = json::parse(prepared->text, prepared->options.limits, state.allocator.resource());
    const json::Value* given = parsed ? parsed->root().find("device") : nullptr;
    auto bound = read_document<AccountDeviceUpdate>(prepared->text, known_schema, prepared->options,
        [](BindContext& c, AccountDeviceUpdate& value) { return bind(c, value); });
    if (!bound || !*bound)
        return std::unexpected(detail::bad_request(state, "A change is {schema, device?, app?}."));
    const AccountDeviceUpdate& doc = **bound;
    std::optional<String> name;
    if (given != nullptr && given->is_string())
    {
        auto checked = detail::device_name_of(state, doc.device);
        if (!checked)
            return std::unexpected(std::move(checked.error()));
        name = std::move(*checked);
    }
    const auto app = detail::client_app_of(state, doc.app);
    if (!app)
        return std::unexpected(app.error());
    if (!name && !*app)
        return std::unexpected(
            detail::bad_request(state, "Give device (the device's new name), app, or both."));
    auto own = own_of(state, caller);
    if (!own)
        return std::unexpected(std::move(own.error()));
    auto changed = state.accounts->update_device(
        caller.device_id, name ? &*name : nullptr, *app ? &**app : nullptr, state.allocator);
    if (!changed)
        return std::unexpected(detail::internal_error(state));
    if (!*changed)
        return std::unexpected(unknown_token(state));
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    write_own_device(w, *own, **changed, state.allocator);
    w.end_object();
    return detail::json_response(state, request, std::move(out));
}

Answer activity_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    if (request.method == "DELETE")
    {
        if (state.activity != nullptr)
        {
            if (auto erased = state.activity->forget(caller.name); !erased)
                return std::unexpected(detail::internal_error(state));
        }
        return detail::no_content(state, request);
    }
    Vector<StoredActivity> found(state.allocator);
    if (state.activity != nullptr)
    {
        const std::int64_t since = state.clock->unix_seconds() - state.activity_days * day_seconds;
        auto kept                = state.activity->activity(caller.name, since, state.allocator);
        if (!kept)
            return std::unexpected(detail::internal_error(state));
        found = std::move(*kept);
    }
    // Within the token's rating cap (L-5.8-13)
    const auto filter = detail::CapFilter::of(state, caller);
    if (!filter)
        return std::unexpected(filter.error());
    if (filter->active())
    {
        Vector<Homebrew> homebrew(state.allocator);
        if (state.library->offers_homebrew())
        {
            auto entries = state.library->homebrew({}, state.allocator);
            if (!entries)
                return std::unexpected(detail::internal_error(state));
            homebrew = std::move(*entries);
        }
        const Vector<Rating> none(state.allocator);
        std::erase_if(found,
            [&](const StoredActivity& item)
            {
                if (!item.title_id.empty() && filter->hides_title(item.platform, item.title_id))
                    return true;
                if (item.homebrew.empty())
                    return false;
                const auto entry = std::ranges::find_if(homebrew,
                    [&](const Homebrew& h) { return h.platform == item.platform && h.id == item.homebrew; });
                return filter->hides(entry != homebrew.end() ? entry->ratings : none);
            });
    }
    Vector<detail::SortKey> keys(state.allocator);
    for (const StoredActivity& item : found)
        keys.push_back(detail::key_of(-static_cast<std::int64_t>(item.seq), item.id, state.allocator));
    const std::array<std::string_view, 2> parts { "account-activity", caller.name };
    return detail::page_of(state, request, keys, detail::scope_of(parts, state.allocator),
        [&](json::Writer& w, std::size_t i)
        {
            const StoredActivity& item = found[i];
            w.key("id");
            w.string(item.id);
            w.key("kind");
            w.string(item.kind);
            w.key("time");
            w.string(detail::utc_text(item.time, state.allocator));
            const std::array<std::pair<std::string_view, const String*>, 5> texts {
                std::pair { std::string_view("device"), &item.device },
                std::pair { std::string_view("platform"), &item.platform },
                std::pair { std::string_view("title_id"), &item.title_id },
                std::pair { std::string_view("homebrew"), &item.homebrew },
                std::pair { std::string_view("name"), &item.name },
            };
            for (const auto& [key, text] : texts)
            {
                if (text->empty())
                    continue;
                w.key(key);
                w.string(*text);
            }
        });
}

// What the file <base>/v1/files/<name> is of; false when the library names it nowhere.
bool find_owner(const ServerState& state, std::string_view name, detail::UsageRuntime::Owner& owner)
{
    String suffix("/v1/files/", state.allocator);
    suffix.append(name);
    if (const auto apps = state.library->apps(AppsFilter {}, state.allocator); apps)
    {
        for (const App& app : *apps)
        {
            if (!std::string_view(app.file).ends_with(suffix))
                continue;
            owner.platform = app.platform;
            owner.title_id = app.title_id;
            if (auto title = detail::title_name(state, app.platform, app.title_id); title)
                owner.name = std::move(*title);
            return true;
        }
    }
    if (!state.library->offers_homebrew())
        return false;
    const auto entries = state.library->homebrew({}, state.allocator);
    if (!entries)
        return false;
    for (const Homebrew& entry : *entries)
    {
        if (!std::ranges::any_of(packages_of(entry, state.allocator),
                [&](const Package* package) { return std::string_view(package->file).ends_with(suffix); }))
            continue;
        owner.platform = entry.platform;
        owner.homebrew = entry.id;
        owner.name     = entry.name;
        return true;
    }
    return false;
}

} // namespace

namespace detail
{

SortKey key_of(std::int64_t major, std::string_view id, const Allocator& allocator)
{
    SortKey key(allocator);
    key.major = major;
    key.id.assign(id);
    return key;
}

void write_scopes(json::Writer& w, const Vector<String>& scopes)
{
    w.key("scopes");
    w.begin_array();
    for (const String& scope : scopes)
        w.string(scope);
    w.end_array();
}

void write_client_app(json::Writer& w, const ClientApp& app)
{
    w.key("app");
    write(w, app);
}

std::expected<String, ProblemError> device_name_of(const ServerState& state, std::string_view given)
{
    const std::string_view name = stripped(given);
    if (!is_name_text(name))
        return std::unexpected(bad_request(
            state, "device is the device's name, 512 bytes at most, without control characters."));
    return String(name, state.allocator);
}

std::expected<std::optional<ClientApp>, ProblemError> client_app_of(
    const ServerState& state, const std::optional<ClientApp>& given)
{
    if (!given)
        return std::optional<ClientApp> {};
    ClientApp app(state.allocator);
    app.name    = stripped(given->name);
    app.version = stripped(given->version);
    if (!is_name_text(app.name) || !is_name_text(app.version))
        return std::unexpected(bad_request(state,
            "app is the client's {name, version}, each 512 bytes at most, without control characters."));
    return std::optional<ClientApp>(std::move(app));
}

std::optional<ProblemError> check_account(const ServerState& state, const Caller& caller)
{
    if (caller.state == Caller::State::anonymous)
        return token_problem(state, "This server asks for a token.", false);
    if (caller.state == Caller::State::frozen)
        return frozen_problem(state, caller);
    return std::nullopt;
}

Answer account_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view what)
{
    if (what.empty())
        return request.method == "PATCH" ? views_route(state, request, caller)
                                         : details_route(state, request, caller);
    if (what == "devices")
        return devices_route(state, request, caller);
    if (what == "activity")
        return activity_route(state, request, caller);
    if (request.method != "DELETE")
        return update_route(state, request, caller);
    // Signs this device out, and nothing else goes (L-5.8-6)
    if (auto revoked = revoke_device(state, caller.device_id, caller.name); !revoked)
        return std::unexpected(internal_error(state));
    return no_content(state, request);
}

void note_used(const ServerState& state, const Caller& caller)
{
    if (state.accounts == nullptr || caller.device_id.empty())
        return;
    const std::int64_t now    = state.clock->unix_seconds();
    const std::int64_t minute = now / 60;
    {
        const std::scoped_lock lock(state.usage.mutex);
        if (state.usage.minute != minute)
        {
            state.usage.used.clear();
            state.usage.minute = minute;
        }
        if (!state.usage.used.emplace(caller.device_id).second)
            return;
    }
    // A time that could not be kept fails no request
    if (!state.accounts->used(caller.device_id, minute * 60))
        return;
}

void note_activity(const ServerState& state, StoredActivity item)
{
    if (state.activity == nullptr)
        return;
    // An account deleted meanwhile keeps nothing (L-5.7-7)
    const Underway::Work work(state.underway);
    if (const auto account = state.accounts->account(item.user, state.allocator); !account || !*account)
        return;
    const std::int64_t now = state.clock->unix_seconds();
    bool purges            = false;
    {
        const std::scoped_lock lock(state.usage.mutex);
        if (!state.usage.activity_purged || now - *state.usage.activity_purged >= 60
            || now < *state.usage.activity_purged)
        {
            state.usage.activity_purged = now;
            purges                      = true;
        }
    }
    // What is noted is for the account to read: a store that fails fails no request
    if (purges && !state.activity->purge(now - state.activity_days * day_seconds))
        return;
    std::array<std::uint8_t, activity_bytes> raw {};
    if (!state.random->fill(raw))
        return;
    item.id.assign("a_");
    base64url_encode(raw, item.id);
    item.time = now;
    if (!state.activity->add(item, now - day_seconds))
        return;
}

namespace
{

StoredActivity item_of(const ServerState& state, const Caller& caller, std::string_view kind)
{
    StoredActivity item(state.allocator);
    item.user      = caller.name;
    item.kind      = kind;
    item.device    = caller.device;
    item.device_id = caller.device_id;
    return item;
}

} // namespace

void note_title(const ServerState& state, const Caller& caller, std::string_view kind,
    std::string_view platform, std::string_view title_id)
{
    if (state.activity == nullptr || caller.device_id.empty())
        return;
    StoredActivity item = item_of(state, caller, kind);
    item.platform       = platform;
    item.title_id       = title_id;
    if (auto name = title_name(state, platform, title_id); name)
        item.name = std::move(*name);
    note_activity(state, std::move(item));
}

void note_download(const ServerState& state, const Caller& caller, std::string_view file_name)
{
    if (state.activity == nullptr || caller.device_id.empty())
        return;
    StoredActivity item = item_of(state, caller, "download");
    const String key(file_name, state.allocator);
    const auto take = [&](const UsageRuntime::Owner& owner)
    {
        item.platform = owner.platform;
        item.title_id = owner.title_id;
        item.homebrew = owner.homebrew;
        item.name     = owner.name;
    };
    bool known = false;
    {
        const std::scoped_lock lock(state.usage.mutex);
        if (const auto found = state.usage.owners.find(key); found != state.usage.owners.end())
        {
            take(found->second);
            known = true;
        }
    }
    if (!known)
    {
        UsageRuntime::Owner owner { String(state.allocator), String(state.allocator), String(state.allocator),
            String(state.allocator) };
        if (!find_owner(state, file_name, owner))
            return;
        take(owner);
        const std::scoped_lock lock(state.usage.mutex);
        if (state.usage.owners.size() >= owners_limit)
            state.usage.owners.clear();
        state.usage.owners.emplace(key, std::move(owner));
    }
    note_activity(state, std::move(item));
}

Result<bool> revoke_device(const ServerState& state, std::string_view id, std::string_view user)
{
    const std::int64_t now = state.clock->unix_seconds();
    StoredActivity item(state.allocator);
    if (state.activity != nullptr)
    {
        const auto devices = user.empty() ? state.accounts->all_devices({}, now, state.allocator)
                                          : state.accounts->devices(user, now, state.allocator);
        if (devices)
        {
            if (const auto found = std::ranges::find(*devices, id, &PairedDevice::id);
                found != devices->end())
            {
                item.user      = found->user;
                item.kind      = "signed_out";
                item.device    = found->name;
                item.device_id = found->id;
            }
        }
    }
    auto revoked = state.accounts->revoke_device(id);
    if (!revoked || !*revoked)
        return revoked;
    if (!item.user.empty())
        note_activity(state, std::move(item));
    // What it sent last goes (L-5.10-33); left by a store that failed, it goes when next read
    std::ignore = telemetry_device_gone(state, id);
    // What it left in its groups too (L-28-12); left by a store that failed, it goes at the next sweep
    std::ignore = forget_groups(state, user, id);
    wake_streams(state);
    return true;
}

Result<void> forget_account_data(const ServerState& state, std::string_view user)
{
    if (state.activity != nullptr)
    {
        if (auto erased = state.activity->forget(user); !erased)
            return erased;
    }
    if (auto erased = forget_telemetry(state, user); !erased)
        return erased;
    if (auto erased = forget_groups(state, user, {}); !erased)
        return erased;
    if (auto erased = forget_offline(state, user); !erased)
        return erased;
    if (state.messages != nullptr)
    {
        const std::scoped_lock lock(state.messages_mutex);
        if (auto erased = state.messages->forget(user); !erased)
            return erased;
        return sweep_message_images(state);
    }
    return {};
}

} // namespace detail

Result<bool> Server::revoke_device(std::string_view id) const
{
    if (state_->accounts == nullptr)
        return fail(Category::usage, "the server has no accounts");
    return detail::revoke_device(*state_, id, {});
}

} // namespace lantern
