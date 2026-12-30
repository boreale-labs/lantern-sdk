// What a server's owner decides of telemetry, a history as JSON, and MemoryTelemetryStore
// (telemetry_store.hpp).
#include <lantern/telemetry_store.hpp>

#include <algorithm>

#include <lantern/json.hpp>

#include "persist_internal.hpp"

namespace lantern
{

namespace
{

constexpr std::uint64_t size_least = std::uint64_t { 64 } << 10U;
constexpr std::uint64_t size_most  = std::uint64_t { 4 } << 20U;
constexpr std::uint32_t days_least = 30;
constexpr std::uint32_t days_most  = 366;

Error not_a_history()
{
    return Error::make(Category::storage, "not a history of telemetry");
}

// A member of a change, in JSON; empty when it has none.
String part_text(const json::Value& change, std::string_view key, const Allocator& allocator)
{
    String out(allocator);
    if (const json::Value* value = change.find(key); value != nullptr)
    {
        json::Writer w(out);
        w.value(*value);
    }
    return out;
}

Result<void> read_changes(const json::Value& list, TelemetryHistory& out, const Allocator& allocator)
{
    if (!list.is_array())
        return std::unexpected(not_a_history());
    for (const json::Value& item : list.items())
    {
        const json::Value* day   = item.is_object() ? item.find("day") : nullptr;
        const json::Value* part  = item.is_object() ? item.find("part") : nullptr;
        const json::Value* known = item.is_object() ? item.find("known") : nullptr;
        if (day == nullptr || !day->is_string() || part == nullptr || !part->is_string())
            return std::unexpected(not_a_history());
        TelemetryChange& change = out.changes.emplace_back();
        change.day.assign(day->text());
        change.part.assign(part->text());
        change.known  = known == nullptr || known->boolean();
        change.before = part_text(item, "before", allocator);
        change.after  = part_text(item, "after", allocator);
    }
    return {};
}

Result<void> read_weeks(const json::Value& weeks, TelemetryHistory& out)
{
    if (!weeks.is_object())
        return std::unexpected(not_a_history());
    for (const json::Member& week : weeks.members())
    {
        if (!week.value.is_object())
            return std::unexpected(not_a_history());
        TelemetryWeek& into = out.play.emplace_back();
        into.week.assign(week.key);
        for (const json::Member& game : week.value.members())
        {
            const auto minutes = game.value.is_number() ? game.value.to_u64() : std::nullopt;
            if (!minutes)
                return std::unexpected(not_a_history());
            into.minutes.emplace_back(game.key, *minutes);
        }
    }
    std::ranges::sort(out.play, {}, &TelemetryWeek::week);
    return {};
}

} // namespace

std::string_view telemetry_settings_problem(const TelemetrySettings& settings) noexcept
{
    if (!settings.uses.empty() && !settings.uses.meets(telemetry_main_uses))
        return "telemetry uses hold view, statistics, messages or rankings: the others only add to them";
    if (settings.size < size_least || settings.size > size_most || settings.days < days_least
        || settings.days > days_most || settings.history_days == std::uint64_t { 0 } || settings.entries < 1)
        return "telemetry limits: size 64 KiB to 4 MiB, days 30 to 366, history_days 1 or more, or nothing, "
               "entries 1 or more (SPEC.md 5.10)";
    if (settings.rankings_accounts < 1)
        return "telemetry rankings_accounts: 1 or more (SPEC.md 5.10)";
    if (settings.uses.contains(TelemetryUse::rankings)
        && !settings.sections.meets({ TelemetrySection::apps, TelemetrySection::play }))
        return "telemetry sections: the use rankings reads apps and play, and needs one of them";
    // What it asks for (L-5.10-65, L-5.10-68)
    const TelemetryChoices offered { settings.sections, settings.uses };
    if (!settings.uses.empty() || !settings.required.empty() || !settings.proposed.empty())
    {
        if (settings.uses.empty() || !offered.includes(settings.required)
            || !offered.includes(settings.proposed))
            return "telemetry required and proposed are among the sections and uses that the server offers";
    }
    if (!settings.required.common(settings.proposed).empty())
        return "a telemetry choice is required or proposed, not both";
    if (!settings.required.empty() && !settings.required.uses.meets(telemetry_main_uses))
        return "telemetry required holds view, statistics, messages or rankings: a document needs one";
    return {};
}

TelemetryUses telemetry_lacking(const TelemetryChoices& required, std::span<const String> agreed) noexcept
{
    return required.uses.without(telemetry_agreed(required, agreed).uses);
}

TelemetryChoices telemetry_agreed(const TelemetryChoices& required, std::span<const String> agreed) noexcept
{
    TelemetryChoices said;
    for (const String& word : agreed)
    {
        if (const auto use = find_telemetry_use(word))
            said.uses.insert(*use);
        else if (const auto section = find_telemetry_section(word))
            said.sections.insert(*section);
    }
    return required.common(said);
}

bool telemetry_meets(const TelemetryChoices& required, std::span<const StoredTelemetry> entries) noexcept
{
    return !entries.empty()
        && std::ranges::all_of(entries,
            [&](const StoredTelemetry& entry)
            {
                TelemetrySections out = entry.refused;
                out.insert(entry.stopped_sections);
                return entry.uses.includes(required.uses) && !required.sections.meets(out);
            });
}

bool telemetry_held(const TelemetryChoices& required, std::span<const StoredTelemetry> entries,
    std::int64_t paired, std::int64_t now, std::optional<std::int64_t> held_from, bool account) noexcept
{
    if (required.empty() || !account || telemetry_meets(required, entries))
        return false;
    if (held_from && paired <= *held_from && now < *held_from)
        return false;
    return !entries.empty() || now - paired >= telemetry_grace;
}

void write_telemetry_history(const TelemetryHistory& history, String& out)
{
    json::Writer w(out);
    w.begin_object();
    w.key("changes");
    w.begin_array();
    for (const TelemetryChange& change : history.changes)
    {
        w.begin_object();
        w.key("day");
        w.string(change.day);
        w.key("part");
        w.string(change.part);
        if (!change.known)
        {
            w.key("known");
            w.boolean(false);
        }
        if (!change.before.empty())
        {
            w.key("before");
            w.raw(change.before);
        }
        if (!change.after.empty())
        {
            w.key("after");
            w.raw(change.after);
        }
        w.end_object();
    }
    w.end_array();
    w.key("play");
    w.begin_object();
    for (const TelemetryWeek& week : history.play)
    {
        w.key(week.week);
        w.begin_object();
        for (const auto& [title_id, minutes] : week.minutes)
        {
            w.key(title_id);
            w.number(minutes);
        }
        w.end_object();
    }
    w.end_object();
    w.end_object();
}

Result<TelemetryHistory> read_telemetry_history(std::string_view text, const Allocator& allocator)
{
    const auto document = json::parse(text, detail::file_limits(), allocator.resource());
    if (!document || !document->root().is_object())
        return std::unexpected(not_a_history());
    TelemetryHistory out(allocator);
    const json::Value* changes = document->root().find("changes");
    const json::Value* play    = document->root().find("play");
    if (changes != nullptr)
    {
        if (auto read = read_changes(*changes, out, allocator); !read)
            return std::unexpected(read.error());
    }
    if (play != nullptr)
    {
        if (auto read = read_weeks(*play, out); !read)
            return std::unexpected(read.error());
    }
    return out;
}

MemoryTelemetryStore::MemoryTelemetryStore(const Allocator& allocator)
    : allocator_(allocator)
    , kept_(allocator)
    , ended_(allocator)
    , rankings_(allocator)
{
}

const MemoryTelemetryStore::Kept* MemoryTelemetryStore::find(const TelemetryKey& key) const noexcept
{
    const auto found = std::ranges::find_if(kept_, [&](const Kept& item) { return item.entry.key() == key; });
    return found != kept_.end() ? &*found : nullptr;
}

Result<Vector<StoredTelemetry>> MemoryTelemetryStore::entries(
    std::string_view user, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    Vector<StoredTelemetry> out(allocator);
    for (const Kept& item : kept_)
    {
        if (user.empty() || item.entry.user == user)
            out.emplace_back(item.entry);
    }
    std::ranges::sort(out, {}, &StoredTelemetry::seq);
    return out;
}

Result<std::optional<String>> MemoryTelemetryStore::document(
    const TelemetryKey& key, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    const Kept* found = find(key);
    if (found == nullptr)
        return std::optional<String> {};
    return std::optional<String>(std::in_place, found->document, allocator);
}

Result<std::optional<TelemetryHistory>> MemoryTelemetryStore::history(
    const TelemetryKey& key, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    const Kept* found = find(key);
    if (found == nullptr || !found->history)
        return std::optional<TelemetryHistory> {};
    return std::optional<TelemetryHistory>(std::in_place, *found->history, allocator);
}

Result<std::uint64_t> MemoryTelemetryStore::save(
    const StoredTelemetry& entry, std::string_view document, const TelemetryHistory* history)
{
    const std::scoped_lock lock(mutex_);
    Kept next { StoredTelemetry(entry, allocator_), String(document, allocator_), std::nullopt };
    if (history != nullptr)
        next.history.emplace(*history, allocator_);
    if (next.entry.seq == 0)
        next.entry.seq = ++seq_;
    seq_                    = std::max(seq_, next.entry.seq);
    const std::uint64_t seq = next.entry.seq;
    const TelemetryKey key  = entry.key();
    std::erase_if(ended_, [&](const Ended& item) { return item.is(key); });
    std::erase_if(kept_, [&](const Kept& item) { return item.entry.key() == key; });
    kept_.push_back(std::move(next));
    return seq;
}

Result<void> MemoryTelemetryStore::drop(const TelemetryKey& key, std::string_view ended)
{
    const std::scoped_lock lock(mutex_);
    if (!ended.empty())
    {
        std::erase_if(ended_, [&](const Ended& item) { return item.is(key); });
        ended_.push_back({ String(key.user, allocator_), String(key.console, allocator_),
            String(key.homebrew, allocator_), String(ended, allocator_) });
    }
    std::erase_if(kept_, [&](const Kept& item) { return item.entry.key() == key; });
    return {};
}

Result<String> MemoryTelemetryStore::ended(const TelemetryKey& key, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    const auto found = std::ranges::find_if(ended_, [&](const Ended& item) { return item.is(key); });
    return found != ended_.end() ? String(found->consent, allocator) : String(allocator);
}

Result<void> MemoryTelemetryStore::forget(std::string_view user)
{
    const std::scoped_lock lock(mutex_);
    std::erase_if(kept_, [&](const Kept& item) { return item.entry.user == user; });
    std::erase_if(ended_, [&](const Ended& item) { return item.user == user; });
    return {};
}

Result<String> MemoryTelemetryStore::rankings(const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    return String(rankings_, allocator);
}

Result<void> MemoryTelemetryStore::keep_rankings(std::string_view rankings)
{
    const std::scoped_lock lock(mutex_);
    rankings_.assign(rankings);
    return {};
}

} // namespace lantern
