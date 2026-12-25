// Telemetry (SPEC.md § 5.10): the routes, for the caller's account's and nobody else's (L-5.10-25), what a
// server's own pages read by use, and the rules an entry is kept by: which uses are in effect, what was
// stopped, the history, and what goes by itself.
#include <algorithm>
#include <array>
#include <chrono>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include <lantern/digest.hpp>
#include <lantern/document.hpp>
#include <lantern/json.hpp>
#include <lantern/profiles.hpp>
#include <lantern/telemetry.hpp>
#include <lantern/telemetry_store.hpp>
#include <lantern/transfers.hpp>

#include "persist_internal.hpp"
#include "server_internal.hpp"
#include "server_rankings.hpp"

namespace lantern
{

namespace
{

using detail::ServerState;

constexpr std::int64_t day_seconds    = 86400;
constexpr std::int64_t minute_seconds = 60;
// About two thousand years: a longer history is as good as one without a limit, and a date holds it.
constexpr std::uint64_t history_most = 730'000;
// The parts whose changes a history holds; `play`, it holds by week.
constexpr std::array<std::string_view, 4> history_parts { "app", "system", "apps", "homebrew" };

constexpr TelemetrySections every_section { TelemetrySection::system, TelemetrySection::apps,
    TelemetrySection::homebrew, TelemetrySection::play, TelemetrySection::transfers };

// The sections that these uses do not read (L-5.10-44).
TelemetrySections unread(TelemetryUses uses) noexcept
{
    return every_section.without(telemetry_sections_read(uses));
}

// The fewer of two durations in days, nothing being no limit.
HistoryDays shorter(const HistoryDays& a, const HistoryDays& b) noexcept
{
    return longer_history(a, b) ? b : a;
}

// The uses that hold (L-5.10-22): none without one of view, statistics, messages and rankings, and not
// `rankings` for a user who was told more accounts than the server asks for now (L-5.10-49).
TelemetryUses in_effect(TelemetryUses uses, const std::optional<std::uint64_t>& told_accounts,
    const TelemetrySettings& settings) noexcept
{
    TelemetryUses kept = uses.common(settings.uses);
    if (!told_accounts || *told_accounts > settings.rankings_accounts)
        kept.erase(TelemetryUse::rankings);
    return kept.meets(telemetry_main_uses) ? kept : TelemetryUses {};
}

std::chrono::sys_days day_of(std::int64_t seconds) noexcept
{
    return std::chrono::floor<std::chrono::days>(std::chrono::sys_seconds(std::chrono::seconds(seconds)));
}

// "2026-12-23"
String day_text(std::chrono::sys_days day, const Allocator& allocator)
{
    using namespace std::chrono;
    return detail::utc_text(duration_cast<seconds>(day.time_since_epoch()).count(), allocator).substr(0, 10);
}

bool is_part_of(std::string_view part, TelemetrySections sections) noexcept
{
    const auto section = find_telemetry_section(part);
    return section && sections.contains(*section);
}

// A document as it is kept, {"app": ..., <sections>}, in JSON, and the sections it has.
struct Document
{
    String text;
    TelemetrySections sections;
};

Result<json::Document> parsed(std::string_view text, const Allocator& allocator)
{
    return json::parse(text, detail::file_limits(), allocator.resource());
}

// What a client sent, but only the sections of `kept`.
Document document_of(const Telemetry& sent, TelemetrySections kept, const Allocator& allocator)
{
    Document out { String(allocator), {} };
    json::Writer w(out.text);
    w.begin_object();
    w.key("app");
    write(w, sent.app);
    const auto begins = [&](TelemetrySection section)
    {
        if (!kept.contains(section))
            return false;
        out.sections.insert(section);
        w.key(telemetry_word(section));
        return true;
    };
    const auto list = [&](const auto& items)
    {
        w.begin_array();
        for (const auto& item : items)
            write(w, item);
        w.end_array();
    };
    if (sent.system && begins(TelemetrySection::system))
        write(w, *sent.system);
    if (sent.apps && begins(TelemetrySection::apps))
        list(*sent.apps);
    if (sent.homebrew && begins(TelemetrySection::homebrew))
        list(*sent.homebrew);
    if (sent.play && begins(TelemetrySection::play))
        write(w, *sent.play);
    if (sent.transfers && begins(TelemetrySection::transfers))
    {
        TelemetryTransfers known(*sent.transfers, allocator);
        keep_known(known);
        write(w, known);
    }
    w.end_object();
    return out;
}

// A document kept, without the sections of `gone`.
Result<Document> document_without(std::string_view text, TelemetrySections gone, const Allocator& allocator)
{
    const auto document = parsed(text, allocator);
    if (!document)
        return std::unexpected(document.error());
    Document out { String(allocator), {} };
    json::Writer w(out.text);
    w.begin_object();
    for (const json::Member& member : document->root().members())
    {
        const auto section = find_telemetry_section(member.key);
        if (section && gone.contains(*section))
            continue;
        if (section)
            out.sections.insert(*section);
        w.key(member.key);
        w.value(member.value);
    }
    w.end_object();
    return out;
}

// A part of a document by what tells its items apart, each in JSON.
using Items = std::pmr::map<String, String>;

Items items_of(std::string_view part, const json::Value* value, const Allocator& allocator)
{
    Items out(allocator);
    const auto keep = [&](String name, const json::Value& item)
    {
        String text(allocator);
        json::Writer w(text);
        w.value(item);
        out.insert_or_assign(std::move(name), std::move(text));
    };
    if (value == nullptr)
        return out;
    if (value->is_object())
        keep(String(part, allocator), *value);
    if (!value->is_array())
        return out;
    const auto member = [](const json::Value& item, std::string_view key)
    {
        const json::Value* found = item.find(key);
        return found != nullptr ? found->text() : std::string_view {};
    };
    for (const json::Value& item : value->items())
    {
        if (!item.is_object())
            continue;
        const std::string_view id = member(item, part == "apps" ? "app_id" : "id");
        String name(id, allocator);
        if (id.empty())
        {
            name.assign("name:");
            name.append(member(item, "name"));
        }
        keep(std::move(name), item);
    }
    return out;
}

// Adds to `changes` how a part went from what it was to what it is.
void add_changes(Vector<TelemetryChange>& changes, std::string_view part, std::string_view today,
    const Items& was, const Items& now)
{
    const auto add = [&](std::string_view before, std::string_view after)
    {
        TelemetryChange& change = changes.emplace_back();
        change.day.assign(today);
        change.part.assign(part);
        change.before.assign(before);
        change.after.assign(after);
    };
    auto old  = was.begin();
    auto next = now.begin();
    while (old != was.end() || next != now.end())
    {
        if (next == now.end() || (old != was.end() && old->first < next->first))
        {
            add(old->second, {});
            ++old;
        }
        else if (old == was.end() || next->first < old->first)
        {
            add({}, next->second);
            ++next;
        }
        else
        {
            if (old->second != next->second)
                add(old->second, next->second);
            ++old;
            ++next;
        }
    }
}

void drop_sections(TelemetryHistory& history, TelemetrySections gone)
{
    std::erase_if(
        history.changes, [&](const TelemetryChange& change) { return is_part_of(change.part, gone); });
    if (gone.contains(TelemetrySection::play))
        history.play.clear();
}

// Keeps the minutes by game of the weeks a document covers whole: those of a week that is not over would only
// grow.
void add_weeks(Vector<TelemetryWeek>& weeks, const TelemetryPlay& play, const Allocator& allocator)
{
    const auto first = iso_week_start(play.first_week);
    const auto last  = iso_week_start(play.last_week);
    if (!first || !last)
        return;
    for (auto day = *first; day <= *last; day += std::chrono::weeks(1))
    {
        TelemetryWeek whole(allocator);
        whole.week = iso_week(day, allocator);
        if (std::ranges::contains(play.partial, whole.week))
            continue;
        for (const TelemetryPlayTitle& title : play.titles)
        {
            for (const auto& [week, minutes] : title.weeks)
            {
                if (week == whole.week && minutes != 0)
                    whole.minutes.emplace_back(title.title_id, minutes);
            }
        }
        const auto at = std::ranges::lower_bound(weeks, whole.week, {}, &TelemetryWeek::week);
        if (at != weeks.end() && at->week == whole.week)
            *at = std::move(whole);
        else
            weeks.insert(at, std::move(whole));
    }
}

using Ids = Vector<String>;

// The rules, over the server's store, for as long as this lives: it holds the telemetry's mutex, which is
// always taken before the messages'.
class Records
{
  public:
    explicit Records(const ServerState& state)
        : state_(state)
        , lock_(state.telemetry_mutex)
        , store_(*state.telemetry)
        , settings_(state.telemetry_settings)
        , memory_(state.allocator)
        , now_(state.clock->unix_seconds())
    {
    }

    // Erases what is too old, what a device that is gone sent, and what the owner no longer offers.
    Result<void> sweep()
    {
        const auto entries = store_.entries({}, memory_);
        if (!entries)
            return std::unexpected(entries.error());
        // The devices of everyone, when the store lists them; of each account otherwise
        const bool every = state_.accounts->administers();
        std::pmr::map<String, Ids> known(memory_);
        for (const StoredTelemetry& entry : *entries)
        {
            const String of(every ? std::string_view {} : std::string_view(entry.user), memory_);
            auto found = known.find(of);
            if (found == known.end())
            {
                auto ids = devices_of(of);
                if (!ids)
                    return std::unexpected(ids.error());
                found = known.emplace(of, std::move(*ids)).first;
            }
            if (auto settled = settle(entry, found->second); !settled)
                return std::unexpected(settled.error());
        }
        if (!settings_.uses.contains(TelemetryUse::rankings))
        {
            const auto rankings = store_.rankings(memory_);
            if (!rankings)
                return std::unexpected(rankings.error());
            if (!rankings->empty()) // at once (L-5.10-56)
            {
                if (auto erased = store_.keep_rankings({}); !erased)
                    return erased;
            }
        }
        state_.telemetry_swept   = now_;
        state_.telemetry_changed = false;
        return {};
    }

    // Once a minute at most: an entry read is settled in any case.
    Result<void> sweep_when_due()
    {
        const auto& swept = state_.telemetry_swept;
        if (!state_.telemetry_changed && swept && now_ - *swept < minute_seconds
            && *swept - now_ < minute_seconds)
            return {};
        return sweep();
    }

    // Whether the family is above 0: turned off, it stays there while something is kept (L-5.10-5).
    Result<bool> offered()
    {
        if (!settings_.uses.empty())
            return true;
        if (auto swept = sweep_when_due(); !swept)
            return std::unexpected(swept.error());
        const auto entries = store_.entries({}, memory_);
        if (!entries)
            return std::unexpected(entries.error());
        return !entries->empty();
    }

    // The account's entries as they stand now, or everyone's when `user` is empty, the last received first.
    Result<Vector<StoredTelemetry>> entries(std::string_view user)
    {
        if (auto swept = user.empty() ? sweep() : sweep_when_due(); !swept)
            return std::unexpected(swept.error());
        auto found = store_.entries(user, memory_);
        if (!found || user.empty())
        {
            if (found)
                std::ranges::reverse(*found);
            return found;
        }
        const auto known = devices_of(user);
        if (!known)
            return std::unexpected(known.error());
        Vector<StoredTelemetry> out(memory_);
        for (const StoredTelemetry& entry : *found)
        {
            auto settled = settle(entry, *known);
            if (!settled)
                return std::unexpected(settled.error());
            if (*settled)
                out.push_back(std::move(**settled));
        }
        std::ranges::reverse(out);
        return out;
    }

    Result<std::optional<StoredTelemetry>> find(const TelemetryKey& key)
    {
        auto mine = entries(key.user);
        if (!mine)
            return std::unexpected(mine.error());
        const auto found = std::ranges::find_if(*mine, [&](const auto& entry) { return entry.key() == key; });
        return found != mine->end() ? std::optional(std::move(*found)) : std::nullopt;
    }

    // The document's text, with the agreement it was sent under, its uses those in effect.
    Result<String> document(const StoredTelemetry& entry)
    {
        const auto kept = held(entry.key());
        if (!kept)
            return std::unexpected(kept.error());
        const auto parts = parsed(*kept, memory_);
        if (!parts)
            return std::unexpected(parts.error());
        String out(memory_);
        json::Writer w(out);
        w.begin_object();
        w.key("schema");
        w.number(known_schema);
        w.key("consent");
        w.string(entry.consent);
        write_words(w, "uses", entry.uses);
        if (entry.rankings_accounts)
        {
            w.key("rankings_accounts");
            w.number(*entry.rankings_accounts);
        }
        write_words(w, "refused", entry.refused);
        if (!entry.since.empty())
        {
            w.key("history_days");
            write_days(w, entry.history_days);
        }
        for (const json::Member& member : parts->root().members())
        {
            w.key(member.key);
            w.value(member.value);
        }
        w.end_object();
        return out;
    }

    Result<std::optional<TelemetryHistory>> history(const TelemetryKey& key)
    {
        return store_.history(key, memory_);
    }

    // An entry as its account reads it.
    void write_entry(json::Writer& w, const StoredTelemetry& entry) const
    {
        const auto text = [&](std::string_view key, std::string_view value)
        {
            w.key(key);
            w.string(value);
        };
        text("platform", entry.platform);
        text("console", entry.console);
        text("homebrew", entry.homebrew);
        text("received", detail::utc_text(entry.received, memory_));
        w.key("size");
        w.number(entry.size);
        text("device", entry.device);
        text("device_id", entry.device_id);
        write_words(w, "uses", entry.uses);
        write_words(w, "sections", entry.sections);
        write_words(w, "refused", entry.refused);
        w.key("stopped");
        w.begin_array();
        put_words(w, entry.stopped_uses);
        put_words(w, entry.stopped_sections);
        w.end_array();
        if (entry.since.empty())
            return;
        w.key("history");
        w.begin_object();
        text("since", entry.since);
        w.key("days");
        write_days(w, shorter(entry.history_days, settings_.history_days));
        w.end_object();
    }

    struct Put
    {
        StoredTelemetry entry;
        bool first = false;
    };

    // Keeps a document in place of the one before; what was kept stays when it is not taken.
    std::expected<Put, detail::ProblemError> put(const Telemetry& sent, const detail::Caller& caller,
        const TelemetryKey& key, std::string_view platform)
    {
        const auto broken = [&] { return std::unexpected(detail::internal_error(state_)); };
        const auto known  = devices_of(key.user);
        if (!known)
            return broken();
        if (!std::ranges::contains(*known, caller.device_id)) // gone since its request came
            return std::unexpected(detail::token_problem(state_, "Unknown, revoked or expired token.", true));
        const auto mine = entries(key.user);
        if (!mine)
            return broken();
        const auto found = std::ranges::find_if(*mine, [&](const auto& entry) { return entry.key() == key; });
        const StoredTelemetry* old = found != mine->end() ? &*found : nullptr;
        const auto over            = store_.ended(key, memory_);
        if (!over)
            return broken();
        if (*over == sent.consent) // L-5.10-31
            return std::unexpected(detail::gone(
                state_, "Its user stopped this telemetry: nothing more is taken until they agree again."));

        StoredTelemetry entry(memory_);
        if (old != nullptr && old->consent == sent.consent) // L-5.10-30
        {
            entry.stopped_uses     = old->stopped_uses;
            entry.stopped_sections = old->stopped_sections;
        }
        TelemetryUses asked;
        for (const String& word : sent.uses)
        {
            if (const auto use = find_telemetry_use(word))
                asked.insert(*use);
        }
        entry.rankings_accounts = sent.rankings_accounts;
        entry.uses = in_effect(asked.without(entry.stopped_uses), sent.rankings_accounts, settings_);
        if (entry.uses.empty()) // L-5.10-23
            return std::unexpected(detail::make_problem(
                state_, 403, Code::forbidden, "This server makes none of these uses of telemetry."));
        if (old == nullptr && mine->size() >= settings_.entries)
        {
            String why("This account has ", memory_);
            why.append(detail::number_text(settings_.entries, memory_));
            why.append(" entries of telemetry here: stop one first.");
            return std::unexpected(detail::make_problem(state_, 413, Code::too_large, why));
        }
        entry.user.assign(key.user);
        entry.console.assign(key.console);
        entry.homebrew.assign(key.homebrew);
        entry.platform.assign(platform);
        entry.consent   = sent.consent;
        entry.received  = now_ - now_ % minute_seconds;
        entry.device    = caller.device.empty() ? caller.device_id : caller.device;
        entry.device_id = caller.device_id;
        for (const String& word : sent.refused)
        {
            const auto section = find_telemetry_section(word);
            if (section && settings_.sections.contains(*section))
                entry.refused.insert(*section);
        }
        const Document document = document_of(sent,
            settings_.sections.without(entry.stopped_sections).common(telemetry_sections_read(entry.uses)),
            memory_);
        std::optional<TelemetryHistory> kept;
        if (entry.uses.contains(TelemetryUse::history))
        {
            entry.history_days = sent.history_days ? sent.history_days->value : HistoryDays {};
            auto grown         = grow_history(old, entry, document, sent);
            if (!grown)
                return broken();
            kept.emplace(std::move(*grown));
        }
        auto saved = save(old, std::move(entry), document, kept ? &*kept : nullptr);
        if (!saved)
            return broken();
        return Put { std::move(*saved), old == nullptr };
    }

    // Stops an entry: erased, and only the agreement that ended is remembered, so that a console asleep does
    // not put it back (L-5.10-29).
    Result<void> stop(const StoredTelemetry& entry) { return erase(entry, entry.consent); }

    // Those of an account's entries that a message may still be chosen by, as they stand now: the use
    // `messages` is in effect, under the agreement `asked` was read with. The mutex goes with them: none
    // stops while it is held, so that a message is written whole before, or not for it (L-5.9-51).
    static Result<detail::ChosenConsoles> chosen(
        const ServerState& state, std::string_view user, std::span<const StoredTelemetry> asked)
    {
        Records records(state);
        auto mine = records.entries(user);
        if (!mine)
            return std::unexpected(mine.error());
        std::erase_if(*mine,
            [&](const StoredTelemetry& entry)
            {
                return !entry.uses.contains(TelemetryUse::messages)
                    || std::ranges::none_of(asked, [&](const StoredTelemetry& one)
                        { return one.key() == entry.key() && one.consent == entry.consent; });
            });
        return detail::ChosenConsoles { std::move(records.lock_), std::move(*mine) };
    }

    // Stops a use or a section, and erases what was kept for it alone (L-5.10-28).
    Result<void> stop_choice(const StoredTelemetry& entry, std::optional<TelemetryUse> use,
        std::optional<TelemetrySection> section)
    {
        StoredTelemetry next(entry, memory_);
        if (use)
        {
            next.uses.erase(*use);
            next.stopped_uses.insert(*use);
        }
        next.uses = in_effect(next.uses, next.rankings_accounts, settings_);
        if (use && entry.uses.contains(*use) && next.uses.empty())
            return stop(entry);
        TelemetrySections over = unread(next.uses);
        if (section)
        {
            over.insert(*section);
            next.stopped_sections.insert(*section);
        }
        if (auto rewritten = rewrite(entry, std::move(next), over); !rewritten)
            return std::unexpected(rewritten.error());
        return {};
    }

    // A device signed out or was revoked: what it sent last goes, as if all was stopped (L-5.10-33).
    Result<void> device_gone(std::string_view device_id)
    {
        const auto entries = store_.entries({}, memory_);
        if (!entries)
            return std::unexpected(entries.error());
        for (const StoredTelemetry& entry : *entries)
        {
            if (entry.device_id != device_id)
                continue;
            if (auto stopped = stop(entry); !stopped)
                return stopped;
        }
        return {};
    }

    // The week's rankings of the games of `names`, as the settings show them; nothing without that use. They
    // are counted the first time they are asked for in a week, and again before the next when the server asks
    // for more accounts (L-5.10-50).
    Read<GameRankings> rankings(const detail::GameNames& names)
    {
        if (!settings_.uses.contains(TelemetryUse::rankings))
        {
            if (auto swept = sweep_when_due(); !swept)
                return std::unexpected(swept.error());
            return std::optional<GameRankings> {};
        }
        const auto period = detail::RankingPeriod::at(now_);
        const auto held   = store_.rankings(memory_);
        if (!held)
            return std::unexpected(held.error());
        auto found = detail::read_rankings(*held, memory_);
        if (!found || found->first_week != period.first_week(memory_)
            || found->last_week != period.last_week(memory_) || found->accounts < settings_.rankings_accounts)
        {
            auto counted = count(names, period);
            if (!counted)
                return std::unexpected(counted.error());
            String text(memory_);
            detail::write_rankings(*counted, text);
            if (auto kept = store_.keep_rankings(text); !kept)
                return std::unexpected(kept.error());
            found.emplace(std::move(*counted));
        }
        std::erase_if(found->lists, [&](const GameRanking& list) { return !shown(list.kind); });
        for (GameRanking& list : found->lists)
            std::erase_if(list.games,
                [&](const RankedGame& game) { return std::ranges::contains(settings_.unranked, game); });
        return found;
    }

  private:
    // Whether a list is given: its owner chose it, and what it is counted from is still asked for.
    [[nodiscard]] bool shown(Ranking kind) const noexcept
    {
        if (!settings_.rankings.contains(kind))
            return false;
        switch (kind)
        {
            case Ranking::most_played:
            case Ranking::rising:
                return settings_.sections.contains(TelemetrySection::play);
            case Ranking::most_installed:
                return settings_.sections.contains(TelemetrySection::apps);
            case Ranking::most_downloaded:
                break;
        }
        return state_.activity != nullptr && settings_.uses.contains(TelemetryUse::downloads);
    }

    Result<GameRankings> count(const detail::GameNames& names, const detail::RankingPeriod& period)
    {
        if (auto swept = sweep(); !swept)
            return std::unexpected(swept.error());
        const auto entries = store_.entries({}, memory_);
        if (!entries)
            return std::unexpected(entries.error());
        detail::RankingCounter counter(names, settings_.rankings_accounts, now_, memory_);
        std::pmr::set<std::string_view> downloaders(memory_);
        DecodeOptions options;
        options.limits = detail::file_limits();
        options.memory = memory_.resource();
        for (const StoredTelemetry& entry : *entries)
        {
            if (!entry.uses.contains(TelemetryUse::rankings))
                continue;
            if (entry.uses.contains(TelemetryUse::downloads))
                downloaders.insert(entry.user);
            const auto text = document(entry);
            if (!text)
                return std::unexpected(text.error());
            const auto sent = read_telemetry(*text, options);
            if (!sent)
                return std::unexpected(sent.error());
            if (*sent)
                counter.add(entry, **sent);
        }
        // The activity may not go back to the first day of the period (L-5.10-52)
        const std::int64_t since
            = std::chrono::duration_cast<std::chrono::seconds>(period.first.time_since_epoch()).count();
        const bool downloads = state_.activity != nullptr
            && now_ - since <= static_cast<std::int64_t>(state_.activity_days) * day_seconds;
        for (const std::string_view user : downloaders)
        {
            if (!downloads)
                break;
            const auto items = state_.activity->activity(user, since - 1, memory_);
            if (!items)
                return std::unexpected(items.error());
            for (const StoredActivity& item : *items)
                counter.add(item);
        }
        return counter.count(downloads);
    }

    template <class T> static void put_words(json::Writer& w, TelemetrySet<T> set)
    {
        if constexpr (std::is_same_v<T, TelemetryUse>)
        {
            for (const TelemetryUse use : telemetry_uses)
            {
                if (set.contains(use))
                    w.string(telemetry_word(use));
            }
        }
        else
        {
            for (const TelemetrySection section : telemetry_sections)
            {
                if (set.contains(section))
                    w.string(telemetry_word(section));
            }
        }
    }

    template <class T> static void write_words(json::Writer& w, std::string_view key, TelemetrySet<T> set)
    {
        w.key(key);
        w.begin_array();
        put_words(w, set);
        w.end_array();
    }

    static void write_days(json::Writer& w, const HistoryDays& days)
    {
        if (days)
            w.number(*days);
        else
            w.null();
    }

    // The ids of the devices that still have a token: an account's, or everyone's when `user` is empty.
    Result<Ids> devices_of(std::string_view user)
    {
        const auto devices = user.empty() ? state_.accounts->all_devices({}, now_, memory_)
                                          : state_.accounts->devices(user, now_, memory_);
        if (!devices)
            return std::unexpected(devices.error());
        Ids out(memory_);
        for (const PairedDevice& device : *devices)
            out.push_back(device.id);
        return out;
    }

    Result<String> held(const TelemetryKey& key)
    {
        auto kept = store_.document(key, memory_);
        if (!kept)
            return std::unexpected(kept.error());
        return *kept ? std::move(**kept) : String("{}", memory_);
    }

    // The first day a history of `days` holds; empty without a limit.
    [[nodiscard]] String first_day(const HistoryDays& days) const
    {
        if (!days)
            return String(memory_);
        const auto back = static_cast<std::int64_t>(std::min(*days, history_most));
        return day_text(day_of(now_) - std::chrono::days(back), memory_);
    }

    // An entry once what is to go is gone; nothing when all of it is.
    Result<std::optional<StoredTelemetry>> settle(const StoredTelemetry& entry, const Ids& known)
    {
        const auto dropped = [](const Result<void>& done) -> Result<std::optional<StoredTelemetry>>
        {
            if (!done)
                return std::unexpected(done.error());
            return std::optional<StoredTelemetry> {};
        };
        if (!std::ranges::contains(known, entry.device_id)) // as if all was stopped (L-5.10-33)
        {
            const auto account = state_.accounts->account(entry.user, memory_);
            if (!account)
                return std::unexpected(account.error());
            return dropped(*account ? stop(entry) : store_.forget(entry.user));
        }
        const TelemetryUses uses = in_effect(entry.uses, entry.rankings_accounts, settings_);
        const HistoryDays days   = shorter(entry.history_days, settings_.history_days);
        const bool history       = uses.contains(TelemetryUse::history) && !entry.since.empty();
        const std::int64_t least = now_ - static_cast<std::int64_t>(settings_.days) * day_seconds;
        if (entry.received < least - least % minute_seconds && (!history || days)) // L-5.10-34
            return dropped(erase(entry, {}));
        // A server that makes other uses of telemetry, none of which is this entry's, keeps nothing of the
        // document; the entry stays, for what was stopped is left out as long as the agreement is the same
        // (L-5.10-30).
        const TelemetrySections wanted
            = !uses.empty() || settings_.uses.empty() ? settings_.sections : TelemetrySections {};
        TelemetrySections gone = every_section.without(wanted);
        gone.insert(unread(uses));
        const bool aged
            = !entry.since.empty() && (state_.telemetry_changed || (days && entry.since < first_day(days)));
        if (uses == entry.uses && !entry.sections.meets(gone) && !aged)
            return std::optional<StoredTelemetry>(std::in_place, entry, memory_);
        StoredTelemetry next(entry, memory_);
        next.uses      = uses;
        auto rewritten = rewrite(entry, std::move(next), gone);
        if (!rewritten)
            return std::unexpected(rewritten.error());
        return std::optional<StoredTelemetry>(std::in_place, std::move(*rewritten), memory_);
    }

    // Keeps `next` in place of `entry`, without the sections of `gone`, in its history too, and without a
    // history when that use is no longer in effect.
    Result<StoredTelemetry> rewrite(
        const StoredTelemetry& entry, StoredTelemetry next, TelemetrySections gone)
    {
        const auto text = held(entry.key());
        if (!text)
            return std::unexpected(text.error());
        const auto document = document_without(*text, gone, memory_);
        if (!document)
            return std::unexpected(document.error());
        std::optional<TelemetryHistory> kept;
        if (!entry.since.empty() && next.uses.contains(TelemetryUse::history))
        {
            auto had = store_.history(entry.key(), memory_);
            if (!had)
                return std::unexpected(had.error());
            kept.emplace(*had ? std::move(**had) : TelemetryHistory(memory_));
            drop_sections(*kept, gone);
            trim(*kept, next);
        }
        else
            next.since.clear();
        return save(&entry, std::move(next), *document, kept ? &*kept : nullptr);
    }

    // A history and its first day, without what is older than the days it is kept (L-5.10-36).
    void trim(TelemetryHistory& history, StoredTelemetry& entry) const
    {
        const String first = first_day(shorter(entry.history_days, settings_.history_days));
        if (first.empty())
            return;
        std::erase_if(history.changes, [&](const TelemetryChange& change) { return change.day < first; });
        std::erase_if(history.play,
            [&](const TelemetryWeek& week)
            {
                const auto start = iso_week_start(week.week);
                return !start || day_text(*start, memory_) < first;
            });
        entry.since = std::max(entry.since, first);
    }

    // The history with what changed since the last document, dated by the day this one came (L-5.10-38). It
    // starts from nothing after a document without it (L-5.10-37).
    Result<TelemetryHistory> grow_history(
        const StoredTelemetry* old, StoredTelemetry& entry, const Document& document, const Telemetry& sent)
    {
        const String today = day_text(day_of(now_), memory_);
        entry.since        = today;
        TelemetryHistory out(memory_);
        String was("{}", memory_);
        if (old != nullptr && !old->since.empty())
        {
            auto had = store_.history(old->key(), memory_);
            if (!had)
                return std::unexpected(had.error());
            if (*had)
            {
                out         = std::move(**had);
                entry.since = old->since;
                auto text   = held(old->key());
                if (!text)
                    return std::unexpected(text.error());
                was = std::move(*text);
            }
        }
        // Refused, or read no more, a section goes from the history too
        TelemetrySections gone = unread(entry.uses);
        gone.insert(entry.refused);
        drop_sections(out, gone);
        const auto before = parsed(was, memory_);
        const auto after  = parsed(document.text, memory_);
        if (!before || !after)
            return std::unexpected(!before ? before.error() : after.error());
        for (const std::string_view part : history_parts)
        {
            if (is_part_of(part, gone))
                continue;
            const json::Value* old_part = before->root().find(part);
            const json::Value* new_part = after->root().find(part);
            if (new_part != nullptr)
                add_changes(out.changes, part, today, items_of(part, old_part, memory_),
                    items_of(part, new_part, memory_));
            else if (old_part != nullptr) // not known is no change (L-5.10-16)
            {
                TelemetryChange& change = out.changes.emplace_back();
                change.day              = today;
                change.part.assign(part);
                change.known = false;
            }
        }
        if (document.sections.contains(TelemetrySection::play) && sent.play)
            add_weeks(out.play, *sent.play, memory_);
        trim(out, entry);
        return out;
    }

    // The use `messages` of an entry stops: the messages chosen by it name its console no more (L-5.9-51).
    // Done before anything of the entry goes, so that one that cannot be is asked for again.
    Result<void> unchoose(const StoredTelemetry& entry)
    {
        if (state_.messages == nullptr || !entry.uses.contains(TelemetryUse::messages))
            return {};
        const std::scoped_lock lock(state_.messages_mutex);
        return state_.messages->untarget(entry.user, entry.console, entry.homebrew);
    }

    Result<void> erase(const StoredTelemetry& entry, std::string_view ended)
    {
        if (auto done = unchoose(entry); !done)
            return done;
        return store_.drop(entry.key(), ended);
    }

    // Keeps `entry` in place of `was`, null when there is none.
    Result<StoredTelemetry> save(const StoredTelemetry* was, StoredTelemetry entry, const Document& document,
        const TelemetryHistory* history)
    {
        if (was != nullptr && !entry.uses.contains(TelemetryUse::messages))
        {
            if (auto done = unchoose(*was); !done)
                return std::unexpected(done.error());
        }
        if (!entry.uses.contains(TelemetryUse::rankings))
            entry.rankings_accounts.reset();
        entry.sections     = document.sections;
        entry.size         = document.text.size();
        entry.history_size = 0;
        if (history != nullptr)
        {
            String text(memory_);
            write_telemetry_history(*history, text);
            entry.history_size = text.size();
        }
        const auto seq = store_.save(entry, document.text, history);
        if (!seq)
            return std::unexpected(seq.error());
        entry.seq = *seq;
        return entry;
    }

    const ServerState& state_;
    std::unique_lock<std::mutex> lock_;
    TelemetryStore& store_;
    const TelemetrySettings& settings_;
    Allocator memory_;
    std::int64_t now_;
};

} // namespace

namespace detail
{

namespace
{

std::optional<ProblemError> bad_ids(
    const ServerState& state, std::string_view console, std::string_view homebrew)
{
    if (is_console_id(console) && is_homebrew_id(homebrew))
        return std::nullopt;
    return bad_request(state,
        "A console's id is 22 to 64 letters, digits, _ and -, and an app's is a homebrew's (SPEC.md § "
        "5.10).");
}

ProblemError nothing_kept(const ServerState& state)
{
    return not_found(state, "Nothing is kept of this console for this app.");
}

// A list of a document without the games that the caller's rating cap hides.
void write_shown(
    json::Writer& w, const json::Value& games, const CapFilter& filter, std::string_view platform)
{
    w.begin_array();
    for (const json::Value& game : games.items())
    {
        const json::Value* id = game.find("title_id");
        if (id != nullptr && !filter.hides_title(platform, id->text()))
            w.value(game);
    }
    w.end_array();
}

// A document as a caller with a rating cap reads it: as the account's activity (L-5.10-26), without the games
// it hides, in `apps` and in `play`.
Result<String> capped(
    const ServerState& state, std::string_view text, const CapFilter& filter, std::string_view platform)
{
    const auto document = parsed(text, state.allocator);
    if (!document)
        return std::unexpected(document.error());
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    for (const json::Member& member : document->root().members())
    {
        w.key(member.key);
        if (member.key == "apps")
            write_shown(w, member.value, filter, platform);
        else if (member.key == "play")
        {
            w.begin_object();
            for (const json::Member& part : member.value.members())
            {
                w.key(part.key);
                if (part.key == "titles")
                    write_shown(w, part.value, filter, platform);
                else
                    w.value(part.value);
            }
            w.end_object();
        }
        else
            w.value(member.value);
    }
    w.end_object();
    return out;
}

// The body, whole: read from the adapter when it did not buffer it, and then checked against its digest,
// which the signature could not be.
std::expected<Vector<std::byte>, ProblemError> streamed_body(
    const ServerState& state, const ServerRequest& request, std::uint64_t limit)
{
    if (request.body_size() > limit)
    {
        String why("At most ", state.allocator);
        why.append(number_text(limit, state.allocator));
        why.append(" bytes here.");
        return std::unexpected(make_problem(state, 413, Code::too_large, why));
    }
    Vector<std::byte> held(state.allocator);
    if (pump(state, request,
            [&](std::span<const std::byte> bytes)
            {
                held.insert(held.end(), bytes.begin(), bytes.end());
                return true;
            })
        != Pumped::done)
        return std::unexpected(bad_request(state, "The body ended before its Content-Length."));
    if (const auto header = request.header("Content-Digest"))
    {
        const auto announced = announced_digest(state, *header);
        if (!announced)
            return std::unexpected(announced.error());
        if (!same_digest(Sha256::of(std::span<const std::byte>(held)), *announced))
            return std::unexpected(digest_problem(state));
    }
    return held;
}

Answer telemetry_put(const ServerState& state, const ServerRequest& request, std::string_view console,
    std::string_view homebrew)
{
    const auto platform = platform_param(state, request);
    if (!platform)
        return std::unexpected(platform.error());
    if (!platform->has_value())
        return std::unexpected(
            bad_request(state, "Name a platform: Lantern-Platform or ?platform= (SPEC.md § 4.3)."));
    const std::uint64_t limit = telemetry_now(state).size;
    ServerRequest whole       = request;
    Vector<std::byte> held(state.allocator);
    if (request.stream != nullptr)
    {
        auto body = streamed_body(state, request, limit);
        if (!body)
            return std::unexpected(std::move(body.error()));
        held         = std::move(*body);
        whole.body   = held;
        whole.stream = nullptr;
    }
    const auto prepared = request_document(state, whole, static_cast<std::size_t>(limit));
    if (!prepared)
        return std::unexpected(prepared.error());
    // What is wrong names a field, and nothing of what it held
    const auto refused = [&](std::string_view why)
    {
        String text("Not a telemetry document: ", state.allocator);
        text.append(why);
        text.push_back('.');
        return std::unexpected(bad_request(state, text));
    };
    const auto sent = read_telemetry(prepared->text, prepared->options);
    if (!sent)
        return refused(sent.error().detail());
    if (!*sent)
        return refused("not of a schema this server reads");
    if (const std::string_view problem = telemetry_problem(**sent); !problem.empty())
        return refused(problem);

    Records records(state);
    // The body took its time: a token revoked meanwhile, or whose account was deleted, keeps nothing (§ 5.7)
    const auto still = identify(state, request);
    if (!still)
        return std::unexpected(still.error());
    if (auto no = check_scope(state, *still, "account"))
        return std::unexpected(std::move(*no));
    const auto put = records.put(**sent, *still, { still->name, console, homebrew }, **platform);
    if (!put)
        return std::unexpected(put.error());
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    records.write_entry(w, put->entry);
    w.end_object();
    return json_response(state, request, std::move(out), put->first ? 201 : 200);
}

} // namespace

TelemetrySettings telemetry_now(const ServerState& state)
{
    TelemetrySettings out { .uses = {}, .unranked = Vector<RankedGame>(state.allocator) };
    const std::scoped_lock lock(state.telemetry_mutex);
    out = state.telemetry_settings;
    return out;
}

Read<GameRankings> week_rankings(const ServerState& state, const GameNames& names)
{
    return Records(state).rankings(names);
}

Result<bool> offers_telemetry(const ServerState& state)
{
    if (state.telemetry == nullptr)
        return false;
    return Records(state).offered();
}

Result<std::size_t> telemetry_count(const ServerState& state, std::string_view user)
{
    const auto found = Records(state).entries(user);
    if (!found)
        return std::unexpected(found.error());
    return found->size();
}

Result<void> settle_telemetry(const ServerState& state, std::string_view user)
{
    if (state.telemetry == nullptr)
        return {};
    Records records(state);
    if (user.empty())
        return records.sweep_when_due();
    if (const auto settled = records.entries(user); !settled)
        return std::unexpected(settled.error());
    return {};
}

Result<ChosenConsoles> chosen_consoles(
    const ServerState& state, std::string_view user, std::span<const StoredTelemetry> asked)
{
    return Records::chosen(state, user, asked);
}

Result<void> telemetry_device_gone(const ServerState& state, std::string_view device_id)
{
    if (state.telemetry == nullptr)
        return {};
    return Records(state).device_gone(device_id);
}

Result<void> forget_telemetry(const ServerState& state, std::string_view user)
{
    if (state.telemetry == nullptr)
        return {};
    const std::scoped_lock lock(state.telemetry_mutex);
    return state.telemetry->forget(user);
}

Answer telemetry_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    Records records(state);
    const auto found = records.entries(caller.name);
    if (!found)
        return std::unexpected(internal_error(state));
    if (request.method == "DELETE")
    {
        for (const StoredTelemetry& entry : *found)
        {
            if (!records.stop(entry))
                return std::unexpected(internal_error(state));
        }
        return no_content(state, request);
    }
    Vector<SortKey> keys(state.allocator);
    for (const StoredTelemetry& entry : *found) // the last received first
    {
        String id(entry.console, state.allocator);
        id.push_back('/');
        id.append(entry.homebrew);
        keys.push_back(key_of(-static_cast<std::int64_t>(entry.seq), id, state.allocator));
    }
    const std::array<std::string_view, 2> parts { "telemetry", caller.name };
    return page_of(state, request, keys, scope_of(parts, state.allocator),
        [&](json::Writer& w, std::size_t i) { records.write_entry(w, (*found)[i]); });
}

// A platform named keeps nothing out of what is listed, given or erased: a person stops from any of their
// devices.
Answer telemetry_one_route(const ServerState& state, const ServerRequest& request, const Caller& caller,
    std::string_view console, std::string_view homebrew)
{
    if (auto bad = bad_ids(state, console, homebrew))
        return std::unexpected(std::move(*bad));
    if (request.method == "PUT")
        return telemetry_put(state, request, console, homebrew);
    const auto filter = CapFilter::of(state, caller);
    if (!filter)
        return std::unexpected(filter.error());
    Records records(state);
    const auto entry = records.find({ caller.name, console, homebrew });
    if (!entry)
        return std::unexpected(internal_error(state));
    if (request.method == "DELETE")
    {
        if (*entry && !records.stop(**entry))
            return std::unexpected(internal_error(state));
        return no_content(state, request);
    }
    if (!*entry)
        return std::unexpected(nothing_kept(state));
    auto document = records.document(**entry);
    if (document && filter->active())
        document = capped(state, *document, *filter, (*entry)->platform);
    if (!document)
        return std::unexpected(internal_error(state));
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    records.write_entry(w, **entry);
    w.key("telemetry");
    w.raw(*document);
    w.end_object();
    return json_response(state, request, std::move(out));
}

Answer telemetry_choice_route(const ServerState& state, const ServerRequest& request, const Caller& caller,
    std::string_view console, std::string_view homebrew, std::string_view choice)
{
    if (auto bad = bad_ids(state, console, homebrew))
        return std::unexpected(std::move(*bad));
    const auto use     = find_telemetry_use(choice);
    const auto section = find_telemetry_section(choice);
    if (!use && !section)
        return std::unexpected(not_found(state, "Neither a use nor a section of telemetry."));
    Records records(state);
    const auto entry = records.find({ caller.name, console, homebrew });
    if (!entry)
        return std::unexpected(internal_error(state));
    if (!*entry)
        return std::unexpected(nothing_kept(state));
    if (!records.stop_choice(**entry, use, section))
        return std::unexpected(internal_error(state));
    return no_content(state, request);
}

} // namespace detail

// What a server's own pages read, by a use alone (L-5.10-27), and what its owner decides.

namespace
{

Result<void> readable(const ServerState& state, TelemetryUse use)
{
    if (state.telemetry == nullptr)
        return fail(Category::usage, "the server keeps no telemetry: give it a store");
    if (!telemetry_main_uses.contains(use))
        return fail(Category::usage, "telemetry is read for view, statistics, messages or rankings");
    return {};
}

} // namespace

TelemetrySettings Server::telemetry_settings() const
{
    return detail::telemetry_now(*state_);
}

Result<void> Server::set_telemetry_settings(const TelemetrySettings& settings) const
{
    if (const std::string_view problem = telemetry_settings_problem(settings); !problem.empty())
        return fail(Category::usage, problem);
    if (state_->telemetry == nullptr)
        return fail(Category::usage, "telemetry_settings needs telemetry, a store");
    if (settings.uses.contains(TelemetryUse::rankings) && !state_->telemetry->keeps_rankings())
        return fail(Category::usage, "the use rankings needs a telemetry store that keeps them");
    {
        const std::scoped_lock lock(state_->telemetry_mutex);
        state_->telemetry_settings = settings;
        state_->telemetry_changed  = true;
    }
    return sweep_telemetry(); // what is no longer offered is erased at once (L-5.10-42)
}

Result<void> Server::sweep_telemetry() const
{
    if (state_->telemetry == nullptr)
        return {};
    return Records(*state_).sweep();
}

Result<Vector<StoredTelemetry>> Server::telemetry(
    TelemetryUse use, std::string_view user, const Allocator& allocator) const
{
    if (auto may = readable(*state_, use); !may)
        return std::unexpected(may.error());
    const auto found = Records(*state_).entries(user);
    if (!found)
        return std::unexpected(found.error());
    Vector<StoredTelemetry> out(allocator);
    for (const StoredTelemetry& entry : *found)
    {
        if (entry.uses.contains(use))
            out.emplace_back(entry);
    }
    return out;
}

Read<Telemetry> Server::telemetry_document(
    TelemetryUse use, const TelemetryKey& key, const Allocator& allocator) const
{
    if (auto may = readable(*state_, use); !may)
        return std::unexpected(may.error());
    Records records(*state_);
    const auto entry = records.find(key);
    if (!entry)
        return std::unexpected(entry.error());
    if (!*entry || !(*entry)->uses.contains(use))
        return std::optional<Telemetry> {};
    const auto text = records.document(**entry);
    if (!text)
        return std::unexpected(text.error());
    DecodeOptions options;
    options.limits = detail::file_limits();
    options.memory = allocator.resource();
    auto document  = read_telemetry(*text, options);
    if (use == TelemetryUse::rankings && document && *document) // which reads no other section (L-5.10-44)
    {
        (*document)->system.reset();
        (*document)->homebrew.reset();
    }
    return document;
}

Read<TelemetryHistory> Server::telemetry_history(
    TelemetryUse use, const TelemetryKey& key, const Allocator& allocator) const
{
    if (auto may = readable(*state_, use); !may)
        return std::unexpected(may.error());
    Records records(*state_);
    const auto entry = records.find(key);
    if (!entry)
        return std::unexpected(entry.error());
    if (!*entry || !(*entry)->uses.contains(use) || (*entry)->since.empty()
        || use == TelemetryUse::rankings) // which reads no history
        return std::optional<TelemetryHistory> {};
    auto kept = records.history(key);
    if (!kept || !*kept)
        return kept;
    return std::optional<TelemetryHistory>(std::in_place, std::move(**kept), allocator);
}

} // namespace lantern
