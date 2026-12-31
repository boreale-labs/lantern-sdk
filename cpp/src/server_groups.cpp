// The routes of one account's groups (SPEC.md § 28): the caller's account's and no other's, administrators
// included (L-28-8). What arrives is sealed on the devices: the server checks that it begins so, keeps it as
// sent and never opens it. Nothing here is in the account's activity, and no event tells of it.
#include <algorithm>
#include <array>
#include <charconv>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/encoding.hpp>
#include <lantern/group_store.hpp>
#include <lantern/groups.hpp>
#include <lantern/json.hpp>
#include <lantern/profiles.hpp>

#include "server_internal.hpp"

namespace lantern::detail
{

namespace
{

// One request: 16 documents in base64, and room.
constexpr std::size_t exchange_body = std::size_t { 512 } * 1024;
constexpr std::size_t sealed_text   = (group_sealed_limit + 2) / 3 * 4;

struct Sent
{
    std::string_view name;
    std::uint64_t seq = 0;
    std::string_view sealed;
};

ProblemError bad_documents(const ServerState& state)
{
    return bad_request(state, "documents is 0 to 16 of {name, seq, sealed}, each name once (SPEC.md § 28).");
}

ProblemError too_large(const ServerState& state, std::string_view why)
{
    return make_problem(state, 413, Code::too_large, why);
}

// One document sent. What is not sealed is refused, and never kept (L-28-9).
std::expected<Sent, ProblemError> sent_of(const ServerState& state, const json::Value& item)
{
    const json::Value* name   = item.is_object() ? item.find("name") : nullptr;
    const json::Value* seq    = item.is_object() ? item.find("seq") : nullptr;
    const json::Value* sealed = item.is_object() ? item.find("sealed") : nullptr;
    const auto turn           = seq != nullptr && seq->is_number() ? seq->to_u64() : std::nullopt;
    if (name == nullptr || !name->is_string() || !is_group_name(name->text()) || !turn || *turn < 1
        || *turn > group_seq_limit || sealed == nullptr || !sealed->is_string())
        return std::unexpected(bad_documents(state));
    const std::string_view text = sealed->text();
    if (text.size() > sealed_text)
        return std::unexpected(too_large(state, "A sealed document is 16384 bytes at most (SPEC.md § 28)."));
    const auto size = base64_decoded_size(text);
    if (!size)
        return std::unexpected(bad_documents(state));
    if (*size > group_sealed_limit)
        return std::unexpected(too_large(state, "A sealed document is 16384 bytes at most (SPEC.md § 28)."));
    Vector<std::uint8_t> raw(*size, std::uint8_t {}, state.allocator);
    if (!base64_decode(text, raw))
        return std::unexpected(bad_documents(state));
    if (raw.size() < group_sealed_least
        || !std::ranges::equal(std::span(raw).first(group_magic.size()), group_magic,
            [](std::uint8_t a, char b) { return a == static_cast<std::uint8_t>(b); }))
        return std::unexpected(bad_request(state, "A group's document begins with LTNGRP01 (SPEC.md § 28)."));
    return Sent { name->text(), *turn, text };
}

// The documents of `all` of one device (empty: every one) in one homebrew, by name.
Vector<const StoredGroupDocument*> of(const ServerState& state, const Vector<StoredGroupDocument>& all,
    std::string_view homebrew, std::string_view device)
{
    Vector<const StoredGroupDocument*> out(state.allocator);
    for (const StoredGroupDocument& one : all)
    {
        if (one.homebrew == homebrew && (device.empty() || one.device == device))
            out.push_back(&one);
    }
    std::ranges::sort(out, {}, [](const StoredGroupDocument* one) { return std::string_view(one->name); });
    return out;
}

Answer exchange(const ServerState& state, const ServerRequest& request, const Caller& caller,
    std::string_view homebrew, std::string_view since, std::span<const Sent> sent)
{
    const std::scoped_lock lock(state.groups_mutex);
    const auto failed = [&] { return std::unexpected(internal_error(state)); };
    const auto count  = state.groups->change();
    auto kept         = state.groups->documents(caller.name, state.allocator);
    if (!count || !kept)
        return failed();
    // A `since` this server no longer knows gives everything, and no error
    std::uint64_t seen_up_to = 0;
    if (since.starts_with("g_"))
    {
        const std::string_view digits = since.substr(2);
        std::uint64_t value           = 0;
        const char* end               = digits.data() + digits.size();
        const auto read               = std::from_chars(digits.data(), end, value);
        if (!digits.empty() && read.ec == std::errc {} && read.ptr == end && value <= *count)
            seen_up_to = value;
    }
    const std::string_view device = caller.device_id;
    const auto mine               = of(state, *kept, homebrew, device);
    const auto kept_turn          = [&](std::string_view name) -> std::optional<std::uint64_t>
    {
        for (const StoredGroupDocument* one : mine)
        {
            if (one->name == name)
                return one->seq;
        }
        return std::nullopt;
    };
    if (!sent.empty())
    {
        if (mine.empty() && !state.groups_new.load()) // L-28-5
            return std::unexpected(make_problem(
                state, 403, Code::forbidden, "This server takes no new device in a group (SPEC.md § 28)."));
        Vector<std::string_view> homebrews(state.allocator);
        for (const StoredGroupDocument& one : *kept)
        {
            if (one.device == device && one.homebrew != homebrew
                && !std::ranges::contains(homebrews, std::string_view(one.homebrew)))
                homebrews.emplace_back(one.homebrew);
        }
        if (homebrews.size() >= group_homebrews_limit)
            return std::unexpected(
                too_large(state, "A device takes part in 8 homebrews' groups at most (SPEC.md § 28)."));
        std::size_t names = mine.size();
        for (const Sent& one : sent)
        {
            if (!kept_turn(one.name))
                ++names;
        }
        if (names > group_names_limit)
            return std::unexpected(
                too_large(state, "A device keeps 16 names for one homebrew at most (SPEC.md § 28)."));
    }
    // One sent again, or older, is ignored, not refused (L-28-7)
    Vector<StoredGroupDocument> newer(state.allocator);
    for (const Sent& one : sent)
    {
        if (const auto turn = kept_turn(one.name); turn && one.seq <= *turn)
            continue;
        StoredGroupDocument& into = newer.emplace_back();
        into.user.assign(caller.name);
        into.homebrew.assign(homebrew);
        into.device.assign(device);
        into.name.assign(one.name);
        into.seq = one.seq;
        into.sealed.assign(one.sealed);
    }
    if (!newer.empty())
    {
        if (!state.groups->keep(newer))
            return failed();
        kept = state.groups->documents(caller.name, state.allocator);
        if (!kept)
            return failed();
    }
    const auto group = of(state, *kept, homebrew, {});
    const auto now   = state.clock->unix_seconds() / 60 * 60;
    if (std::ranges::any_of(group, [&](const StoredGroupDocument* one) { return one->device == device; }))
    {
        const auto at = state.groups->seen(device);
        if (!at || (*at != std::optional<std::int64_t>(now) && !state.groups->saw(device, now)))
            return failed();
    }
    Vector<std::string_view> others(state.allocator);
    for (const StoredGroupDocument* one : group)
    {
        if (one->device != device && !std::ranges::contains(others, std::string_view(one->device)))
            others.emplace_back(one->device);
    }
    std::ranges::sort(others);
    const auto last = state.groups->change();
    if (!last)
        return failed();

    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("since");
    String next("g_", state.allocator);
    next.append(number_text(*last, state.allocator));
    w.string(next);
    w.key("devices");
    w.begin_array();
    w.begin_object();
    w.key("device_id");
    w.string(device);
    w.key("current");
    w.boolean(true);
    w.key("documents");
    w.begin_array();
    for (const StoredGroupDocument* one : group)
    {
        if (one->device != device)
            continue;
        w.begin_object();
        w.key("name");
        w.string(one->name);
        w.key("seq");
        w.number(one->seq);
        w.end_object();
    }
    w.end_array();
    w.end_object();
    for (const std::string_view other : others)
    {
        w.begin_object();
        w.key("device_id");
        w.string(other);
        w.key("current");
        w.boolean(false);
        const auto at = state.groups->seen(other);
        if (!at)
            return failed();
        if (*at)
        {
            w.key("seen");
            w.string(utc_text(**at, state.allocator));
        }
        w.key("documents");
        w.begin_array();
        for (const StoredGroupDocument* one : group)
        {
            if (one->device != other || one->change <= seen_up_to)
                continue;
            w.begin_object();
            w.key("name");
            w.string(one->name);
            w.key("seq");
            w.number(one->seq);
            w.key("sealed");
            w.string(one->sealed);
            w.end_object();
        }
        w.end_array();
        w.end_object();
    }
    w.end_array();
    w.end_object();
    return json_response(state, request, std::move(out));
}

} // namespace

Result<void> sweep_groups(const ServerState& state, std::string_view user)
{
    if (state.groups == nullptr || state.accounts == nullptr)
        return {};
    const std::int64_t now = state.clock->unix_seconds();
    Vector<String> users(state.allocator);
    if (user.empty())
    {
        // Every account, once a minute at most
        std::int64_t last = state.groups_swept.load();
        if (now - last < 60 || !state.groups_swept.compare_exchange_strong(last, now))
            return {};
        auto all = state.groups->users(state.allocator);
        if (!all)
            return std::unexpected(all.error());
        users = std::move(*all);
    }
    else
    {
        users.emplace_back(user);
    }
    for (const String& name : users)
    {
        const std::scoped_lock lock(state.groups_mutex);
        const auto kept = state.groups->documents(name, state.allocator);
        if (!kept)
            return std::unexpected(kept.error());
        if (kept->empty())
            continue;
        // Read last: a device just paired is there
        const auto live = state.accounts->devices(name, now, state.allocator);
        if (!live)
            return std::unexpected(live.error());
        for (const StoredGroupDocument& one : *kept)
        {
            if (!std::ranges::contains(*live, one.device, &PairedDevice::id))
            {
                if (auto erased = state.groups->erase(name, {}, one.device); !erased)
                    return erased;
            }
        }
    }
    return {};
}

Result<void> forget_groups(const ServerState& state, std::string_view user, std::string_view device)
{
    if (state.groups == nullptr)
        return {};
    const std::scoped_lock lock(state.groups_mutex);
    return state.groups->erase(user, {}, device);
}

Answer group_exchange_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view homebrew)
{
    if (!is_homebrew_id(homebrew))
        return std::unexpected(bad_request(state, "Not a homebrew's id (SPEC.md § 8.1)."));
    const auto prepared = request_document(state, request, exchange_body, true);
    if (!prepared)
        return std::unexpected(prepared.error());
    const auto document = json::parse(prepared->text, prepared->options.limits, state.allocator.resource());
    if (!document)
        return std::unexpected(bad_request(state, "The body is not a document this server can read."));
    const json::Value& root  = document->root();
    const json::Value* since = root.find("since");
    if (since != nullptr && since->kind() != json::Kind::null && !since->is_string())
        return std::unexpected(bad_request(state, "since is a string (SPEC.md § 28)."));
    const json::Value* documents = root.find("documents");
    if (documents == nullptr || !documents->is_array() || documents->items().size() > group_names_limit)
        return std::unexpected(bad_documents(state));
    Vector<Sent> sent(state.allocator);
    for (const json::Value& item : documents->items())
    {
        const auto one = sent_of(state, item);
        if (!one)
            return std::unexpected(one.error());
        if (std::ranges::contains(sent, one->name, &Sent::name))
            return std::unexpected(bad_documents(state));
        sent.push_back(*one);
    }
    // A token revoked or expired elsewhere (L-28-12)
    if (!sweep_groups(state, caller.name))
        return std::unexpected(internal_error(state));
    return exchange(state, request, caller, homebrew,
        since != nullptr && since->is_string() ? since->text() : std::string_view {}, sent);
}

Answer group_erase_route(const ServerState& state, const ServerRequest& request, const Caller& caller,
    std::string_view homebrew, bool every_device)
{
    if (!is_homebrew_id(homebrew))
        return std::unexpected(bad_request(state, "Not a homebrew's id (SPEC.md § 8.1)."));
    const std::scoped_lock lock(state.groups_mutex);
    if (!state.groups->erase(
            caller.name, homebrew, every_device ? std::string_view {} : std::string_view(caller.device_id)))
        return std::unexpected(internal_error(state));
    return no_content(state, request);
}

} // namespace lantern::detail
