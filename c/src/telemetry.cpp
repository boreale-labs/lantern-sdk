// What a console tells a server about itself (§ 5.10): what its user agreed to, what may leave, and the
// document an app fills (cpp/include/lantern/telemetry.hpp). The calls are the client's (client.cpp).
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/telemetry.hpp>

#include "callbacks.hpp"

using namespace lantern_c;

namespace
{

using lantern::Allocator;
using lantern::TelemetrySection;
using lantern::TelemetryUse;
using lantern::Vector;

// The bits of the header are the enums' places
template <class T> constexpr std::uint32_t bit_of(T item) noexcept
{
    return std::uint32_t { 1 } << static_cast<unsigned>(item);
}
static_assert(bit_of(TelemetrySection::play) == LANTERN_TELEMETRY_SECTION_PLAY);
static_assert(bit_of(TelemetrySection::transfers) == LANTERN_TELEMETRY_SECTION_TRANSFERS);
static_assert(bit_of(TelemetryUse::rankings) == LANTERN_TELEMETRY_USE_RANKINGS);
static_assert(bit_of(TelemetryUse::history) == LANTERN_TELEMETRY_USE_HISTORY);
static_assert(bit_of(lantern::Ranking::most_downloaded) == LANTERN_RANKING_MOST_DOWNLOADED);
static_assert(LANTERN_TELEMETRY_WEEKS == lantern::telemetry_weeks);

// The word of one bit; "" for another value. The words are literals.
template <class Items> const char* word_of(std::uint32_t bit, const Items& items) noexcept
{
    for (const auto item : items)
    {
        if (bit == bit_of(item))
            return lantern::telemetry_word(item).data();
    }
    return "";
}

void give_choice(const lantern::TelemetryChoice& choice, lantern_telemetry_choice* out) noexcept
{
    lantern_telemetry_choice given {};
    given.sections = bits_of(choice.sections);
    given.uses     = bits_of(choice.uses);
    if (choice.uses.contains(TelemetryUse::history))
    {
        given.history_without_limit = !choice.history_days;
        given.history_days          = choice.history_days.value_or(0);
    }
    given.rankings_accounts = choice.rankings_accounts.value_or(0);
    give_struct(given, out);
}

bool give_choice(
    const std::optional<lantern::TelemetryChoice>& choice, lantern_telemetry_choice* out) noexcept
{
    if (!choice || out == nullptr)
        return false;
    give_choice(*choice, out);
    return true;
}

lantern_status give_plan(const lantern::TelemetryPlan& plan, const lantern_allocator* allocator,
    lantern_telemetry_plan** out, lantern_error* error)
{
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    *out = box_new<lantern_telemetry_plan>(resource.get(), lantern_telemetry_plan { plan });
    return ok(error);
}

template <class T> bool missing(const T* items, std::size_t count) noexcept
{
    return items == nullptr && count != 0;
}

} // namespace

std::uint32_t lantern_c::bits_of(lantern::TelemetrySections sections) noexcept
{
    std::uint32_t bits = 0;
    for (const TelemetrySection section : lantern::telemetry_sections)
        bits |= sections.contains(section) ? bit_of(section) : 0;
    return bits;
}

std::uint32_t lantern_c::bits_of(lantern::TelemetryUses uses) noexcept
{
    std::uint32_t bits = 0;
    for (const TelemetryUse use : lantern::telemetry_uses)
        bits |= uses.contains(use) ? bit_of(use) : 0;
    return bits;
}

std::optional<lantern::TelemetrySections> lantern_c::sections_of(std::uint32_t bits) noexcept
{
    lantern::TelemetrySections out;
    for (const TelemetrySection section : lantern::telemetry_sections)
    {
        if ((bits & bit_of(section)) != 0)
            out.insert(section);
    }
    if (bits_of(out) != bits)
        return std::nullopt;
    return out;
}

std::optional<lantern::TelemetryUses> lantern_c::uses_of(std::uint32_t bits) noexcept
{
    lantern::TelemetryUses out;
    for (const TelemetryUse use : lantern::telemetry_uses)
    {
        if ((bits & bit_of(use)) != 0)
            out.insert(use);
    }
    if (bits_of(out) != bits)
        return std::nullopt;
    return out;
}

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API const char* lantern_telemetry_section_word(uint32_t section)
{
    return word_of(section, lantern::telemetry_sections);
}

LANTERN_API uint32_t lantern_find_telemetry_section(const char* word)
{
    const auto section = lantern::find_telemetry_section(text(word));
    return section ? bit_of(*section) : 0;
}

LANTERN_API const char* lantern_telemetry_use_word(uint32_t use)
{
    return word_of(use, lantern::telemetry_uses);
}

LANTERN_API uint32_t lantern_find_telemetry_use(const char* word)
{
    const auto use = lantern::find_telemetry_use(text(word));
    return use ? bit_of(*use) : 0;
}

LANTERN_API lantern_status lantern_telemetry_agreement_write(const lantern_telemetry_agreement* agreed,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (agreed == nullptr)
        return usage(error, "agreed is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    lantern::String written { Allocator(resource.get()) };
    lantern::write_telemetry_agreement(agreed->agreed, written);
    *out = give_string(resource.get(), std::move(written));
    return ok(error);
}

LANTERN_API lantern_status lantern_telemetry_agreement_read(const char* text, size_t size,
    const lantern_allocator* allocator, lantern_telemetry_agreement** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (missing(text, size))
        return usage(error, "text is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    const auto read = lantern::read_telemetry_agreement(
        std::string_view(text == nullptr ? "" : text, size), decode_options(nullptr, resource.get()));
    if (!read)
        return fail(error, read.error());
    ok(error);
    if (!*read)
        return LANTERN_ABSENT;
    *out = box_new<lantern_telemetry_agreement>(resource.get(), lantern_telemetry_agreement { **read });
    return LANTERN_OK;
}

LANTERN_API void lantern_telemetry_agreement_free(lantern_telemetry_agreement* agreed)
{
    unbox(agreed);
}

LANTERN_API bool lantern_telemetry_agreement_told(
    const lantern_telemetry_agreement* agreed, lantern_telemetry_choice* out)
{
    if (agreed == nullptr || out == nullptr)
        return false;
    give_choice(agreed->agreed.told, out);
    return true;
}

LANTERN_API bool lantern_telemetry_agreement_accepted(
    const lantern_telemetry_agreement* agreed, lantern_telemetry_choice* out)
{
    if (agreed == nullptr || out == nullptr)
        return false;
    give_choice(agreed->agreed.accepted, out);
    return true;
}

LANTERN_API void lantern_telemetry_agreement_stop(
    lantern_telemetry_agreement* agreed, uint32_t sections, uint32_t uses)
{
    if (agreed == nullptr)
        return;
    for (const TelemetrySection section : lantern::telemetry_sections)
    {
        if ((sections & bit_of(section)) != 0)
            agreed->agreed.stop(section);
    }
    for (const TelemetryUse use : lantern::telemetry_uses)
    {
        if ((uses & bit_of(use)) != 0)
            agreed->agreed.stop(use);
    }
}

LANTERN_API void lantern_telemetry_agreement_stop_all(lantern_telemetry_agreement* agreed)
{
    if (agreed != nullptr)
        agreed->agreed.stop_all();
}

LANTERN_API void lantern_telemetry_agreement_take(
    lantern_telemetry_agreement* agreed, const lantern_telemetry_entry* entry)
{
    if (agreed != nullptr && entry != nullptr)
        agreed->agreed.take(*as(entry));
}

LANTERN_API lantern_status lantern_plan_telemetry(const lantern_handshake* handshake,
    const lantern_telemetry_agreement* agreed, const lantern_allocator* allocator,
    lantern_telemetry_plan** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (handshake == nullptr)
        return usage(error, "handshake is NULL");
    return give_plan(lantern::plan_telemetry(
                         *as(handshake), agreed != nullptr ? agreed->agreed : lantern::TelemetryAgreement {}),
        allocator, out, error);
}

LANTERN_API void lantern_telemetry_plan_free(lantern_telemetry_plan* plan)
{
    unbox(plan);
}

LANTERN_API bool lantern_telemetry_plan_ask(const lantern_telemetry_plan* plan, lantern_telemetry_choice* out)
{
    return plan != nullptr && give_choice(plan->plan.ask, out);
}

LANTERN_API bool lantern_telemetry_plan_send(
    const lantern_telemetry_plan* plan, lantern_telemetry_choice* out)
{
    return plan != nullptr && give_choice(plan->plan.send, out);
}

LANTERN_API lantern_status lantern_telemetry_plan_answer(const lantern_telemetry_plan* plan,
    uint32_t sections, uint32_t uses, lantern_random* random, const lantern_allocator* allocator,
    lantern_telemetry_agreement** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (plan == nullptr || random == nullptr)
        return usage(error, "plan and random are required");
    const auto chosen = sections_of(sections);
    const auto agreed = uses_of(uses);
    if (!chosen || !agreed)
        return usage(error, "a section or a use that is not one of LANTERN_TELEMETRY_*");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    const auto made = plan->plan.answered(*chosen, *agreed, *random);
    if (!made)
        return fail(error, made.error());
    *out = box_new<lantern_telemetry_agreement>(resource.get(), lantern_telemetry_agreement { *made });
    return ok(error);
}

LANTERN_API lantern_status lantern_telemetry_draft_create(const lantern_client_app_input* app,
    const lantern_allocator* allocator, lantern_telemetry_draft** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (app == nullptr)
        return usage(error, "app is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    const Allocator memory(resource.get());
    lantern::Telemetry document(memory);
    if (auto given = client_app_of(app, memory))
        document.app = std::move(*given);
    *out = box_new<lantern_telemetry_draft>(
        resource.get(), lantern_telemetry_draft { lantern::Telemetry(std::move(document), memory) });
    return ok(error);
}

LANTERN_API void lantern_telemetry_draft_free(lantern_telemetry_draft* draft)
{
    unbox(draft);
}

LANTERN_API lantern_status lantern_telemetry_draft_set_system(
    lantern_telemetry_draft* draft, const lantern_telemetry_system_input* system, lantern_error* error)
{
    if (draft == nullptr || system == nullptr)
        return usage(error, "draft and system are required");
    const lantern_telemetry_system_input given = copy_struct(system);
    if (missing(given.modules, given.module_count))
        return usage(error, "modules is NULL");
    const Allocator memory = draft->document.uses.get_allocator();
    lantern::TelemetrySystem made(memory);
    made.model.assign(text(given.model));
    made.version.assign(text(given.version));
    if (given.custom_name != nullptr)
    {
        auto& custom = made.custom.emplace(memory);
        custom.name.assign(given.custom_name);
        custom.version.assign(text(given.custom_version));
    }
    if (given.has_modules)
    {
        auto& modules = made.modules.emplace(memory);
        modules.reserve(given.module_count);
        for (const lantern_telemetry_module_input& module : std::span(given.modules, given.module_count))
        {
            auto& kept = modules.emplace_back();
            kept.id.assign(text(module.id));
            kept.name.assign(text(module.name));
            kept.version.assign(text(module.version));
        }
    }
    draft->document.system.emplace(std::move(made), memory);
    return ok(error);
}

LANTERN_API lantern_status lantern_telemetry_draft_set_apps(lantern_telemetry_draft* draft,
    const lantern_telemetry_app_input* apps, size_t count, lantern_error* error)
{
    if (draft == nullptr || missing(apps, count))
        return usage(error, "draft and apps are required");
    auto& kept = draft->document.apps.emplace(draft->document.uses.get_allocator());
    kept.reserve(count);
    for (const lantern_telemetry_app_input& app : std::span(apps, count))
    {
        auto& made = kept.emplace_back();
        made.title_id.assign(text(app.title_id));
        made.app_id.assign(text(app.app_id));
        made.type.assign(text(app.type));
        made.version_code = app.version_code;
        made.version_name.assign(text(app.version_name));
    }
    return ok(error);
}

LANTERN_API lantern_status lantern_telemetry_draft_set_homebrew(lantern_telemetry_draft* draft,
    const lantern_telemetry_homebrew_input* homebrew, size_t count, lantern_error* error)
{
    if (draft == nullptr || missing(homebrew, count))
        return usage(error, "draft and homebrew are required");
    auto& kept = draft->document.homebrew.emplace(draft->document.uses.get_allocator());
    kept.reserve(count);
    for (const lantern_telemetry_homebrew_input& one : std::span(homebrew, count))
    {
        auto& made = kept.emplace_back();
        made.id.assign(text(one.id));
        made.name.assign(text(one.name));
        made.version.assign(text(one.version));
        if (one.has_build)
            made.build = one.build;
        made.source.assign(text(one.source));
    }
    return ok(error);
}

LANTERN_API lantern_status lantern_telemetry_draft_set_play(lantern_telemetry_draft* draft,
    const char* first_week, const char* last_week, const char* const* partial, size_t partial_count,
    const lantern_telemetry_minutes* played, size_t played_count, lantern_error* error)
{
    if (draft == nullptr || missing(partial, partial_count) || missing(played, played_count))
        return usage(error, "draft, partial and played are required");
    const Allocator memory = draft->document.uses.get_allocator();
    lantern::TelemetryPlay made(memory);
    made.first_week.assign(text(first_week));
    made.last_week.assign(text(last_week));
    for (const char* const week : std::span(partial, partial_count))
        made.partial.emplace_back(text(week));
    for (const lantern_telemetry_minutes& one : std::span(played, played_count))
    {
        const std::string_view title_id = text(one.title_id);
        // Most often the weeks of a game follow one another
        auto title = made.titles.end();
        if (!made.titles.empty() && made.titles.back().title_id == title_id)
            --title;
        else
            title = std::ranges::find(made.titles, title_id, &lantern::TelemetryPlayTitle::title_id);
        if (title == made.titles.end())
        {
            title = made.titles.emplace(made.titles.end());
            title->title_id.assign(title_id);
        }
        title->weeks.emplace_back(lantern::String(text(one.week), memory), one.minutes);
    }
    draft->document.play.emplace(std::move(made), memory);
    return ok(error);
}

LANTERN_API lantern_status lantern_telemetry_plan_prepare(
    const lantern_telemetry_plan* plan, lantern_telemetry_draft* draft, bool* may_send, lantern_error* error)
{
    if (may_send != nullptr)
        *may_send = false;
    if (plan == nullptr || draft == nullptr || may_send == nullptr)
        return usage(error, "plan, draft and may_send are required");
    const auto prepared = lantern::prepare_telemetry(plan->plan, draft->document);
    if (!prepared)
        return fail(error, prepared.error());
    *may_send = *prepared;
    return ok(error);
}

LANTERN_API const lantern_telemetry* lantern_telemetry_draft_document(const lantern_telemetry_draft* draft)
{
    return draft == nullptr ? nullptr : wrap(&draft->document);
}

LANTERN_API const char* lantern_telemetry_problem(const lantern_telemetry* document)
{
    if (document == nullptr)
        return "no document";
    const std::string_view problem = lantern::telemetry_problem(*as(document));
    return problem.empty() ? "" : problem.data(); // its texts are literals
}

LANTERN_API lantern_status lantern_write_telemetry(const lantern_telemetry* document,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (document == nullptr)
        return usage(error, "document is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    lantern::String written { Allocator(resource.get()) };
    lantern::write_telemetry(*as(document), written);
    *out = give_string(resource.get(), std::move(written));
    return ok(error);
}

LANTERN_API lantern_status lantern_new_console_id(
    lantern_random* random, char out[LANTERN_CONSOLE_ID_SIZE], lantern_error* error)
{
    if (random == nullptr || out == nullptr)
        return usage(error, "random and out are required");
    out[0]        = '\0';
    const auto id = lantern::new_console_id(*random);
    if (!id)
        return fail(error, id.error());
    copy_text(*id, out, LANTERN_CONSOLE_ID_SIZE);
    return ok(error);
}

LANTERN_API bool lantern_is_console_id(const char* value)
{
    return lantern::is_console_id(text(value));
}

LANTERN_API bool lantern_iso_week(int32_t year, uint32_t month, uint32_t day, char out[LANTERN_WEEK_SIZE])
{
    if (out == nullptr)
        return false;
    out[0] = '\0';
    if (year < 1 || year > 9999 || month > 12 || day > 31)
        return false;
    const std::chrono::year_month_day given { std::chrono::year(year), std::chrono::month(month),
        std::chrono::day(day) };
    if (!given.ok())
        return false;
    copy_text(lantern::iso_week(given), out, LANTERN_WEEK_SIZE);
    return true;
}

LANTERN_API bool lantern_iso_week_start(const char* week, int32_t* year, uint32_t* month, uint32_t* day)
{
    const auto start = lantern::iso_week_start(text(week));
    if (!start)
        return false;
    const std::chrono::year_month_day monday { *start };
    if (year != nullptr)
        *year = static_cast<int>(monday.year());
    if (month != nullptr)
        *month = static_cast<unsigned>(monday.month());
    if (day != nullptr)
        *day = static_cast<unsigned>(monday.day());
    return true;
}

LANTERN_API bool lantern_minutes_played(
    const lantern_telemetry* document, const char* title_id, const char* week, uint64_t* minutes, bool* whole)
{
    if (whole != nullptr)
        *whole = false;
    if (document == nullptr || minutes == nullptr)
        return false;
    const lantern::TelemetryPlayed played
        = lantern::minutes_played(*as(document), text(title_id), text(week));
    if (whole != nullptr)
        *whole = played.whole;
    if (!played.minutes)
        return false;
    *minutes = *played.minutes;
    return true;
}

LANTERN_API lantern_ranking lantern_section_ranking(const lantern_section* section)
{
    const auto ranking = section == nullptr ? std::nullopt : lantern::ranking_of(*as(section));
    if (!ranking)
        return LANTERN_RANKING_NONE;
    return bit_of(*ranking);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
