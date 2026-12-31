// A maintenance, on the server's side (SPEC.md § 4.4): what the server's owner plans, what it closes, and
// when it ends by itself.
#include <algorithm>
#include <array>
#include <limits>

#include <lantern/maintenance.hpp>
#include <lantern/server.hpp>

#include "server_internal.hpp"
#include "text_internal.hpp"

namespace lantern
{

using detail::MaintenancePhase;
using detail::MaintenancePlan;
using detail::MaintenanceRuntime;
using detail::ServerState;

namespace
{

constexpr std::size_t text_limit = 512;
// How many readings of files are remembered, to let those begun before a maintenance end.
constexpr std::size_t readings_limit = 20'000;
// How long after the last range was sent a file read in ranges is still being read, in seconds, at
// `slowest` bytes per second.
constexpr std::int64_t between_ranges = 600;
constexpr std::uint64_t slowest       = 1'000'000;
// The longest a long poll waits before it looks again: the clock may be set meanwhile.
constexpr std::int64_t longest_look = 30;
// The longest a plan's own durations are, in seconds: ten years.
constexpr std::uint32_t longest_plan = std::uint32_t { 10 } * 365 * 86'400;
// 9999-12-31T23:59:59Z, the last moment a document can say.
constexpr std::int64_t last_moment = 253'402'300'799;

// The families a plan may leave open (§ 4.2), those this server does not have included.
constexpr std::array known_families { std::string_view { "library" }, std::string_view { "titles" },
    std::string_view { "changes" }, std::string_view { "sections" }, std::string_view { "homebrew" },
    std::string_view { "saves" }, std::string_view { "cheats" }, std::string_view { "requests" },
    std::string_view { "pairing" }, std::string_view { "signatures" }, std::string_view { "admin" },
    std::string_view { "events" }, std::string_view { "peers" }, std::string_view { "sync" },
    std::string_view { "encrypted_saves" }, std::string_view { "deltas" }, std::string_view { "account" },
    std::string_view { "messages" }, std::string_view { "app_backups" }, std::string_view { "telemetry" },
    std::string_view { "pickups" }, std::string_view { "queue" }, std::string_view { "companions" },
    std::string_view { "offline" }, std::string_view { "groups" } };

bool is_moment(std::optional<std::int64_t> seconds) noexcept
{
    return !seconds || (*seconds >= 0 && *seconds <= last_moment);
}

// Why `plan`, whose start is `start`, is not one of § 4.4; empty when it is.
std::string_view plan_problem(const PlannedMaintenance& plan, std::int64_t start) noexcept
{
    if (!is_moment(start) || !is_moment(plan.end))
        return "maintenance: start and end are Unix seconds, from 1970 to 9999";
    if (plan.end && *plan.end <= start)
        return "maintenance: end comes after start";
    if (plan.spread < 60 || plan.spread > longest_maintenance_retry)
        return "maintenance: spread is 60 to 3600 seconds (SPEC.md 4.4)";
    if (plan.longest < 1 || plan.longest > longest_plan)
        return "maintenance: longest is a second to ten years";
    if (!std::ranges::all_of(
            plan.open, [](const String& family) { return std::ranges::contains(known_families, family); }))
        return "maintenance: open holds families of the handshake's features";
    const auto is_words = [](std::string_view text)
    { return text.size() <= text_limit && detail::is_plain_text(text, true) && !detail::is_blank(text); };
    if ((!plan.text.empty() && !is_words(plan.text))
        || !std::ranges::all_of(plan.texts,
            [&](const MaintenanceText& text) { return !text.language.empty() && is_words(text.text); }))
        return "maintenance: text is 512 bytes at most in each language, not blank, without control "
               "characters";
    return {};
}

struct Current
{
    std::shared_ptr<const MaintenancePlan> plan;
    MaintenancePhase phase = MaintenancePhase::none;
};

// The caller holds the runtime's mutex.
Current current_locked(const MaintenanceRuntime& runtime, std::int64_t now)
{
    if (runtime.planned && now < runtime.planned->start)
        return { runtime.planned, MaintenancePhase::planned };
    if (runtime.planned && now < runtime.planned->ends)
        return { runtime.planned, MaintenancePhase::active };
    return {};
}

Current current(const ServerState& state)
{
    MaintenanceRuntime& runtime = state.maintenance;
    if (runtime.idle.load())
        return {};
    const std::int64_t now = state.clock->unix_seconds();
    const std::scoped_lock lock(runtime.mutex);
    return current_locked(runtime, now);
}

void change(const ServerState& state, std::shared_ptr<const MaintenancePlan> plan)
{
    MaintenanceRuntime& runtime = state.maintenance;
    {
        const std::scoped_lock lock(runtime.mutex);
        if (plan)
            runtime.spread = plan->spread;
        const bool same = plan && runtime.planned ? *plan == *runtime.planned : plan == runtime.planned;
        if (!same)
        {
            runtime.planned = std::move(plan);
            ++runtime.version;
            runtime.idle.store(false);
        }
    }
    detail::follow_maintenance(state);
}

// Whether `family` goes on for `caller`.
bool goes_on(const MaintenancePlan& plan, const detail::Caller& caller, std::string_view family)
{
    return (plan.admin && caller.has("admin")) || std::ranges::contains(plan.open, family);
}

// A number from `least` to `most`, the longest retry at most: it spreads the callers.
std::uint64_t draw(const ServerState& state, std::int64_t least, std::int64_t most)
{
    most = std::min<std::int64_t>(most, longest_maintenance_retry);
    std::array<std::uint8_t, 8> bytes {};
    if (most <= least || !state.random->fill(bytes))
        return static_cast<std::uint64_t>(least);
    std::uint64_t drawn = 0;
    for (const std::uint8_t byte : bytes)
        drawn = (drawn << 8U) | byte;
    return static_cast<std::uint64_t>(least) + drawn % static_cast<std::uint64_t>(most - least + 1);
}

// The `retry` of one answer, drawn anew (L-4.4-9).
std::uint64_t draw_retry(const ServerState& state, const MaintenancePlan& plan)
{
    const std::int64_t left   = std::max<std::int64_t>(plan.ends - state.clock->unix_seconds(), 0);
    const std::int64_t spread = plan.spread;
    // Far from the end, often enough to find a server that is back early; near it, after it
    return left > 900 ? draw(state, 300, 300 + std::max<std::int64_t>(spread, 600))
                      : draw(state, left + 1, left + spread);
}

// To who is offered nothing, or cannot be known: that one is under way (L-4.4-6), and nothing else.
detail::SaidMaintenance little_said(const ServerState& state, const MaintenancePlan& plan)
{
    detail::SaidMaintenance said(state.allocator);
    said.little          = true;
    said.document.active = true;
    said.document.retry  = draw_retry(state, plan);
    return said;
}

// The 503 of a maintenance (L-4.4-3).
detail::ProblemError problem_of(const ServerState& state, detail::SaidMaintenance&& said)
{
    detail::ProblemError error = detail::make_problem(state, 503, Code::maintenance,
        said.document.text.empty() ? std::string_view("This server is in maintenance; try again later.")
                                   : std::string_view(said.document.text),
        "Maintenance");
    error.headers.set(
        "Retry-After", detail::number_text(said.document.retry.value_or(maintenance_retry), state.allocator));
    error.language    = said.language;
    error.maintenance = std::move(said);
    return error;
}

// Who reads which file.
String reading_of(const ServerState& state, const ServerRequest& request, std::string_view file)
{
    String key = detail::slot_key(state, request);
    key.push_back(' ');
    key.append(file);
    return key;
}

// Notes that these bytes are sent: their file had been begun, if a maintenance starts.
void note_reading(const ServerState& state, String&& key, std::uint64_t length)
{
    const std::int64_t until
        = state.clock->unix_seconds() + between_ranges + static_cast<std::int64_t>(length / slowest);
    MaintenanceRuntime& runtime = state.maintenance;
    const std::scoped_lock lock(runtime.mutex);
    const auto [found, added] = runtime.readings.try_emplace(std::move(key));
    if (!added)
        runtime.turns.erase(found->second.turn);
    found->second.until = std::max(found->second.until, until);
    found->second.turn  = ++runtime.turn;
    runtime.turns.emplace(runtime.turn, &found->first);
    if (runtime.readings.size() > readings_limit)
    {
        const auto oldest = runtime.turns.begin();
        if (const auto over = runtime.readings.find(*oldest->second); over != runtime.readings.end())
            runtime.readings.erase(over);
        runtime.turns.erase(oldest);
    }
}

// Whether the caller was reading that file when the maintenance under way started, and may go on: within its
// `grace` (L-4.4-10).
bool had_begun(const ServerState& state, const MaintenancePlan& plan, const String& key)
{
    if (state.clock->unix_seconds() - plan.start >= std::int64_t { plan.grace })
        return false;
    MaintenanceRuntime& runtime = state.maintenance;
    const std::scoped_lock lock(runtime.mutex);
    const auto found = runtime.readings.find(key);
    return found != runtime.readings.end() && found->second.until > plan.start;
}

PlannedMaintenance plan_of(const MaintenancePlan& kept, const Allocator& allocator)
{
    PlannedMaintenance plan;
    plan.start = kept.start;
    plan.end   = kept.end;
    plan.texts = Vector<MaintenanceText>(allocator);
    for (const detail::ServerText& text : kept.texts)
        plan.texts.push_back({ String(text.language, allocator), String(text.text, allocator) });
    plan.open     = Vector<String>(kept.open, allocator);
    plan.grace    = kept.grace;
    plan.spread   = kept.spread;
    plan.longest  = kept.longest;
    plan.admin    = kept.admin;
    plan.accounts = kept.accounts;
    return plan;
}

} // namespace

namespace detail
{

void follow_maintenance(const ServerState& state)
{
    MaintenanceRuntime& runtime = state.maintenance;
    if (runtime.idle.load())
        return;
    // Who follows while the others are told waits until they were (L-4.4-13)
    const std::scoped_lock telling(runtime.telling);
    const std::int64_t now = state.clock->unix_seconds();
    std::uint32_t spread   = 0;
    MaintenancePhase phase = MaintenancePhase::none;
    bool news              = false;
    {
        const std::scoped_lock lock(runtime.mutex);
        phase = current_locked(runtime, now).phase;
        if (phase == MaintenancePhase::none)
            runtime.planned.reset();
        // Over and called off are the same
        const std::uint64_t version = phase == MaintenancePhase::none ? 0 : runtime.version;
        news                        = version != runtime.told_version || phase != runtime.told_phase;
        runtime.told_version        = version;
        runtime.told_phase          = phase;
        spread                      = runtime.spread;
    }
    if (news)
    {
        String data(R"({"active":)", state.allocator);
        data.append(phase == MaintenancePhase::active ? "true" : "false");
        data.append(R"(,"schema":1,"spread":)");
        data.append(number_text(spread, state.allocator));
        data.push_back('}');
        record_event(state, "maintenance", data, "everyone", {}, {}, {}, {});
        if (state.maintenance_observer != nullptr)
            state.maintenance_observer->maintenance(phase == MaintenancePhase::active, spread);
    }
    const std::scoped_lock lock(runtime.mutex);
    if (!runtime.planned && runtime.told_phase == MaintenancePhase::none)
        runtime.idle.store(true);
}

std::optional<std::uint32_t> next_maintenance_ms(const ServerState& state)
{
    MaintenanceRuntime& runtime = state.maintenance;
    if (runtime.idle.load())
        return std::nullopt;
    const std::int64_t now = state.clock->unix_seconds();
    const std::scoped_lock lock(runtime.mutex);
    const Current is = current_locked(runtime, now);
    if (is.phase != runtime.told_phase)
        return 10; // it came since the others were told
    if (!is.plan)
        return std::nullopt;
    const std::int64_t due = is.phase == MaintenancePhase::active ? is.plan->ends : is.plan->start;
    return static_cast<std::uint32_t>(std::clamp<std::int64_t>(due - now, 1, longest_look) * 1000);
}

bool maintenance_closes(const ServerState& state, const Caller& caller, std::string_view family)
{
    const Current is = current(state);
    return is.phase == MaintenancePhase::active && !goes_on(*is.plan, caller, family);
}

std::optional<ProblemError> accounts_unread(const ServerState& state)
{
    const Current is = current(state);
    if (is.phase != MaintenancePhase::active || is.plan->accounts)
        return std::nullopt;
    return problem_of(state, little_said(state, *is.plan));
}

std::optional<SaidMaintenance> maintenance_for(const ServerState& state, const Caller& caller,
    const Offered& offered, std::span<const std::string_view> wanted)
{
    const Current is = current(state);
    if (!is.plan)
        return std::nullopt;
    const MaintenancePlan& plan = *is.plan;
    const bool active           = is.phase == MaintenancePhase::active;
    bool any                    = false;
    for (std::size_t i = 0; i < served_families.size(); ++i)
        any = any || (offered.on[i] && served_families[i] != "pairing" && served_families[i] != "signatures");
    if (!any)
        return active ? std::optional(little_said(state, plan)) : std::nullopt;
    SaidMaintenance said(state.allocator);
    said.document.active = active;
    said.document.start  = utc_text(plan.start, state.allocator);
    if (plan.end && *plan.end > state.clock->unix_seconds())
        said.document.end = utc_text(*plan.end, state.allocator);
    if (active)
    {
        said.document.retry = draw_retry(state, plan);
        for (std::size_t i = 0; i < served_families.size(); ++i)
        {
            if (offered.on[i] && goes_on(plan, caller, served_families[i]))
                said.document.open.emplace_back(served_families[i]);
        }
    }
    if (!plan.texts.empty())
    {
        said.language      = language_of(plan.texts, wanted, state.language);
        said.document.text = in_language(plan.texts, said.language);
    }
    return said;
}

void write_maintenance(json::Writer& w, const SaidMaintenance& said)
{
    const Maintenance& document = said.document;
    w.key("maintenance");
    w.begin_object();
    w.key("active");
    w.boolean(document.active);
    if (!document.start.empty())
    {
        w.key("start");
        w.string(document.start);
    }
    if (!document.end.empty())
    {
        w.key("end");
        w.string(document.end);
    }
    if (document.retry)
    {
        w.key("retry");
        w.number(*document.retry);
    }
    if (document.active && !said.little)
    {
        w.key("open");
        w.begin_array();
        for (const String& family : document.open)
            w.string(family);
        w.end_array();
    }
    if (!document.text.empty())
    {
        w.key("text");
        w.string(document.text);
    }
    w.end_object();
}

std::optional<ProblemError> check_maintenance(const ServerState& state, const ServerRequest& request,
    const Caller& caller, std::string_view family, std::optional<SentFile> sent)
{
    const Current is = current(state);
    if (is.phase != MaintenancePhase::active)
    {
        if (sent && sent->length != 0)
            note_reading(state, reading_of(state, request, sent->file), sent->length);
        return std::nullopt;
    }
    if (goes_on(*is.plan, caller, family)
        || (sent && had_begun(state, *is.plan, reading_of(state, request, sent->file))))
        return std::nullopt;
    const auto offered = offered_to(state, caller);
    if (!offered)
        return offered.error();
    const auto wanted
        = wanted_languages(request.header("Accept-Language").value_or(std::string_view {}), state.allocator);
    auto said = maintenance_for(state, caller, *offered, wanted);
    if (!said || !said->document.active)
        return std::nullopt; // it has just ended
    return problem_of(state, std::move(*said));
}

} // namespace detail

Result<PlannedMaintenance> Server::plan_maintenance(
    const PlannedMaintenance& plan, const Allocator& allocator) const
{
    const ServerState& state = *state_;
    const std::int64_t start = plan.start.value_or(state.clock->unix_seconds());
    if (const auto problem = plan_problem(plan, start); !problem.empty())
        return fail(Category::usage, problem);
    auto kept = std::allocate_shared<MaintenancePlan>(
        std::pmr::polymorphic_allocator<MaintenancePlan>(state.allocator), state.allocator);
    kept->start    = start;
    kept->end      = plan.end;
    kept->ends     = plan.end.value_or(start + std::int64_t { plan.longest });
    const auto add = [&](std::string_view language, std::string_view text)
    {
        detail::ServerText& taken = kept->texts.emplace_back();
        taken.language            = language;
        taken.text                = text;
    };
    if (plan.texts.empty() && !plan.text.empty())
        add(state.language, plan.text);
    for (const MaintenanceText& text : plan.texts)
        add(text.language, text.text);
    for (const String& family : plan.open)
    {
        if (!std::ranges::contains(kept->open, family))
            kept->open.push_back(family);
    }
    kept->grace    = plan.grace;
    kept->spread   = plan.spread;
    kept->longest  = plan.longest;
    kept->admin    = plan.admin;
    kept->accounts = plan.accounts;
    auto given     = plan_of(*kept, allocator);
    change(state, std::move(kept));
    return given;
}

void Server::stop_maintenance() const
{
    change(*state_, nullptr);
}

std::optional<PlannedMaintenance> Server::planned_maintenance(const Allocator& allocator) const
{
    const Current is = current(*state_);
    return is.plan ? std::optional(plan_of(*is.plan, allocator)) : std::nullopt;
}

bool Server::in_maintenance() const
{
    return current(*state_).phase == MaintenancePhase::active;
}

void Server::follow_maintenance() const
{
    detail::follow_maintenance(*state_);
}

std::optional<ServerResponse> Server::check_open(
    const ServerRequest& request, std::string_view family, std::optional<SentFile> sent) const
{
    const ServerState& state = *state_;
    detail::follow_maintenance(state);
    const ServerRequest seen = detail::seen_by(state, request);
    const auto caller        = detail::identify(state, seen);
    const auto refused       = caller ? detail::check_maintenance(state, seen, *caller, family, sent)
                                      : std::optional(caller.error());
    if (!refused)
        return std::nullopt;
    ServerResponse response = detail::problem_response(state, request, *refused);
    detail::add_cors_headers(state, request, response);
    detail::add_hsts_header(state, request, response);
    return response;
}

} // namespace lantern
