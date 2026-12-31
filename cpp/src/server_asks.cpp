// The server core's side of what a server asks for (SPEC.md § 5.10) and of where a pairing stands (§ 5.2):
// the handshake's `asks`, the 403 `agreement_required` of a pairing that lacks what is required and of a
// device that no longer meets it, and what the server remembers of a pairing beside its store.
#include <algorithm>
#include <cstdint>
#include <optional>
#include <string_view>

#include <lantern/accounts.hpp>
#include <lantern/json.hpp>
#include <lantern/server.hpp>
#include <lantern/telemetry_store.hpp>

#include "server_internal.hpp"

namespace lantern
{

namespace
{

using detail::ServerState;

// The marks kept at most: the pairings a store takes at once, and as many that ended.
constexpr std::size_t marks_most = 2000;

void write_choices(json::Writer& w, const TelemetryChoices& choices)
{
    w.begin_array();
    for (const TelemetrySection section : telemetry_sections)
    {
        if (choices.sections.contains(section))
            w.string(telemetry_word(section));
    }
    for (const TelemetryUse use : telemetry_uses)
    {
        if (choices.uses.contains(use))
            w.string(telemetry_word(use));
    }
    w.end_array();
}

// Forgets the marks whose time is over; `runtime.mutex` is held.
void sweep_marks(detail::AuthRuntime& runtime, std::int64_t now)
{
    std::erase_if(runtime.pairing_marks, [&](const auto& item) { return item.second.forget <= now; });
}

// The devices of an account, or of every one when the store lists them and `user` is empty.
Result<Vector<PairedDevice>> devices_of(
    const ServerState& state, std::string_view user, std::int64_t now, const Allocator& allocator)
{
    if (state.accounts->administers())
        return state.accounts->all_devices(user, now, allocator);
    if (user.empty())
        return fail(Category::unsupported, "this store lists no devices but an account's");
    return state.accounts->devices(user, now, allocator);
}

} // namespace

namespace detail
{

ServicesAsked services_asked(const ServerState& state)
{
    ServicesAsked out;
    const auto put = [&out](Service service, ServiceLevel level, bool taking)
    {
        if (!taking || level == ServiceLevel::optional)
            return;
        (level == ServiceLevel::required ? out.required : out.proposed).insert(service);
    };
    put(Service::app_backups, state.app_backups_level.load(),
        state.app_backups != nullptr && state.app_backups_mode.load() == AppBackupsMode::open);
    put(Service::saves, state.saves_level.load(), state.saves != nullptr && state.saves_new.load());
    put(Service::groups, state.groups_level.load(), detail::offers_groups(state) && state.groups_new.load());
    return out;
}

namespace
{

void write_services(json::Writer& w, Services services)
{
    w.begin_array();
    for (const Service service : all_services)
    {
        if (services.contains(service))
            w.string(service_word(service));
    }
    w.end_array();
}

void write_telemetry_asks(json::Writer& w, const ServerState& state, const TelemetrySettings& settings)
{
    w.key("telemetry");
    w.begin_object();
    // What an account of its own reads in `telemetry` and in `limits` (L-5.10-66)
    w.key("sections");
    write_choices(w, { settings.sections, {} });
    w.key("uses");
    write_choices(w, { {}, settings.uses });
    w.key("required");
    write_choices(w, settings.required);
    w.key("proposed");
    write_choices(w, settings.proposed);
    if (settings.uses.contains(TelemetryUse::history) && settings.history_days)
    {
        w.key("history_days");
        w.number(*settings.history_days);
    }
    if (settings.uses.contains(TelemetryUse::rankings))
    {
        w.key("rankings_accounts");
        w.number(static_cast<std::uint64_t>(settings.rankings_accounts));
    }
    if (settings.held_from)
    {
        w.key("held_from");
        w.string(utc_text(*settings.held_from, state.allocator));
    }
    w.end_object();
}

} // namespace

String asks_text(const ServerState& state)
{
    String out(state.allocator);
    if (state.accounts == nullptr)
        return out;
    // Made only where there is telemetry, and never assigned to (GCC 15 warns on the assignment)
    std::optional<TelemetrySettings> settings;
    if (state.telemetry != nullptr)
        settings.emplace(telemetry_now(state));
    const bool telemetry
        = settings && !settings->uses.empty() && (!settings->required.empty() || !settings->proposed.empty());
    const ServicesAsked services = services_asked(state);
    const bool named             = !services.required.empty() || !services.proposed.empty();
    if (!telemetry && !named)
        return out;
    json::Writer w(out);
    w.begin_object();
    if (telemetry)
        write_telemetry_asks(w, state, *settings);
    if (named)
    {
        w.key("services");
        w.begin_object();
        w.key("required");
        write_services(w, services.required);
        w.key("proposed");
        write_services(w, services.proposed);
        w.end_object();
    }
    w.end_object();
    return out;
}

ProblemError agreement_required(const ServerState& state, std::string_view detail)
{
    String why(detail, state.allocator);
    why.append(" An app that does not ask for it is older than this server: update it.");
    ProblemError error = make_problem(state, 403, Code::agreement_required, why, "Agreement required");
    error.asks         = asks_text(state);
    if (error.asks.empty())
        error.asks.assign("{}");
    return error;
}

Result<bool> device_held(const ServerState& state, std::string_view user, std::string_view device_id,
    std::int64_t paired, bool account)
{
    if (state.accounts == nullptr || state.telemetry == nullptr || user.empty() || device_id.empty())
        return false;
    const TelemetrySettings settings = telemetry_now(state);
    if (settings.required.empty() || !account)
        return false;
    Vector<StoredTelemetry> sent(state.allocator);
    {
        const std::scoped_lock lock(state.telemetry_mutex);
        auto entries = state.telemetry->entries(user, state.allocator);
        if (!entries)
            return std::unexpected(entries.error());
        for (StoredTelemetry& entry : *entries)
        {
            if (entry.device_id == device_id)
                sent.push_back(std::move(entry));
        }
    }
    return telemetry_held(
        settings.required, sent, paired, state.clock->unix_seconds(), settings.held_from, account);
}

std::optional<ProblemError> check_held(const ServerState& state, const Caller& caller)
{
    if (caller.state != Caller::State::active || caller.device_id.empty())
        return std::nullopt;
    const auto held = device_held(state, caller.name, caller.device_id, caller.paired, caller.has("account"));
    if (!held)
        return internal_error(state);
    if (!*held)
        return std::nullopt;
    return agreement_required(state, "This device no longer shares what this server requires.");
}

void pairing_began(const ServerState& state, std::string_view poll, std::int64_t expires)
{
    const std::int64_t now = state.clock->unix_seconds();
    const std::scoped_lock lock(state.runtime.mutex);
    sweep_marks(state.runtime, now);
    if (state.runtime.pairing_marks.size() >= marks_most)
        return;
    AuthRuntime::PairingMark mark;
    mark.expires = expires;
    // Remembered for a code's life once it is over
    mark.forget = expires + static_cast<std::int64_t>(state.pairing_expires);
    state.runtime.pairing_marks.insert_or_assign(String(poll, state.allocator), mark);
}

bool pairing_seen(const ServerState& state, std::string_view poll)
{
    const std::int64_t now = state.clock->unix_seconds();
    const std::scoped_lock lock(state.runtime.mutex);
    const auto found = state.runtime.pairing_marks.find(String(poll, state.allocator));
    if (found == state.runtime.pairing_marks.end() || found->second.refused || found->second.expires <= now)
        return false;
    found->second.seen = true;
    return true;
}

void pairing_decided(const ServerState& state, std::string_view poll, bool refused)
{
    const std::int64_t now = state.clock->unix_seconds();
    const std::scoped_lock lock(state.runtime.mutex);
    const auto found = state.runtime.pairing_marks.find(String(poll, state.allocator));
    if (found == state.runtime.pairing_marks.end())
        return;
    if (!refused)
    {
        // A token collected, or never collected, says nothing (L-5.2-20)
        state.runtime.pairing_marks.erase(found);
        return;
    }
    if (!found->second.refused)
    {
        found->second.refused = true;
        found->second.forget  = now + static_cast<std::int64_t>(state.pairing_expires);
    }
}

PairingSaid pairing_said(const ServerState& state, std::string_view poll)
{
    const std::int64_t now = state.clock->unix_seconds();
    const std::scoped_lock lock(state.runtime.mutex);
    sweep_marks(state.runtime, now);
    const auto found = state.runtime.pairing_marks.find(String(poll, state.allocator));
    if (found == state.runtime.pairing_marks.end())
        return {};
    PairingSaid said;
    said.seen = found->second.seen;
    if (found->second.refused)
        said.ended = "refused";
    else if (found->second.expires <= now)
        said.ended = "expired";
    return said;
}

} // namespace detail

Result<bool> Server::saw_pairing(std::string_view code) const
{
    const ServerState& state = *state_;
    if (state.accounts == nullptr)
        return fail(Category::usage, "the server has no accounts");
    const std::int64_t now = state.clock->unix_seconds();
    const auto entry       = state.accounts->pairing_by_code(code, now, state.allocator);
    if (!entry)
        return std::unexpected(entry.error());
    if (!*entry || (*entry)->state != PendingPairing::State::waiting)
        return false;
    return detail::pairing_seen(state, (*entry)->poll);
}

Result<std::optional<std::uint32_t>> Server::pairing_left(std::string_view code) const
{
    const ServerState& state = *state_;
    if (state.accounts == nullptr)
        return fail(Category::usage, "the server has no accounts");
    const std::int64_t now = state.clock->unix_seconds();
    const auto entry       = state.accounts->pairing_by_code(code, now, state.allocator);
    if (!entry)
        return std::unexpected(entry.error());
    if (!*entry)
        return std::optional<std::uint32_t> {};
    const std::int64_t left = std::clamp<std::int64_t>(
        (*entry)->expires - now, 0, static_cast<std::int64_t>(state.pairing_expires));
    return std::optional<std::uint32_t>(static_cast<std::uint32_t>(left));
}

Result<Vector<PairedDevice>> Server::held_devices(std::string_view user, const Allocator& allocator) const
{
    const ServerState& state = *state_;
    Vector<PairedDevice> found(allocator);
    if (state.accounts == nullptr || state.telemetry == nullptr
        || detail::telemetry_now(state).required.empty())
        return found;
    const detail::Underway::Work work(state.underway);
    auto devices = devices_of(state, user, state.clock->unix_seconds(), allocator);
    if (!devices)
        return std::unexpected(devices.error());
    for (PairedDevice& device : *devices)
    {
        const auto owner = state.accounts->account(device.user, allocator);
        if (!owner)
            return std::unexpected(owner.error());
        // A token never holds a scope its account does not (§ 5.1)
        const auto is_account = [](const String& scope) { return scope == "account"; };
        const bool account    = *owner && std::ranges::any_of(device.scopes, is_account)
            && std::ranges::any_of((*owner)->scopes, is_account);
        const auto held = detail::device_held(state, device.user, device.id, device.created, account);
        if (!held)
            return std::unexpected(held.error());
        if (*held)
            found.push_back(std::move(device));
    }
    return found;
}

} // namespace lantern
