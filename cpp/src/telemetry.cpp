// Telemetry (SPEC.md § 5.10): the agreement, the plan, the document, and the client's calls.
#include <lantern/telemetry.hpp>

#include <algorithm>
#include <charconv>
#include <memory_resource>
#include <span>
#include <utility>

#include <lantern/client.hpp>
#include <lantern/encoding.hpp>
#include <lantern/json.hpp>
#include <lantern/profiles.hpp>
#include <lantern/transfers.hpp>

#include "client_internal.hpp"
#include "text_internal.hpp"
#include "transfers_internal.hpp"

namespace lantern
{

namespace
{

constexpr std::array<std::string_view, telemetry_sections.size()> section_words { "system", "apps",
    "homebrew", "play", "transfers" };
constexpr std::array<std::string_view, telemetry_uses.size()> use_words { "view", "statistics", "messages",
    "rankings", "downloads", "history" };
constexpr std::array<std::string_view, ranking_kinds.size()> ranking_words { "most-played", "rising",
    "most-installed", "most-downloaded" };

constexpr std::uint64_t integer_limit = (std::uint64_t { 1 } << 53U) - 1;
constexpr std::size_t random_bytes    = 16;
constexpr std::size_t random_text     = 22; // their base64url
constexpr std::size_t list_limit      = 32;
constexpr std::size_t modules_limit   = 64;
constexpr std::size_t version_limit   = 64;

template <class T, std::size_t N>
std::optional<T> find_word(
    const std::array<std::string_view, N>& words, const std::array<T, N>& items, std::string_view word)
{
    for (std::size_t i = 0; i < N; ++i)
    {
        if (words[i] == word)
            return items[i];
    }
    return std::nullopt;
}

bool lower(char c) noexcept
{
    return c >= 'a' && c <= 'z';
}
bool digit(char c) noexcept
{
    return c >= '0' && c <= '9';
}
bool letter(char c) noexcept
{
    return lower(c) || (c >= 'A' && c <= 'Z');
}

// 16 to 64 (or 22 to 64) letters, digits, "_" and "-".
bool is_random_text(std::string_view text, std::size_t least) noexcept
{
    return text.size() >= least && text.size() <= 64
        && std::ranges::all_of(text, [](char c) { return letter(c) || digit(c) || c == '_' || c == '-'; });
}

// The name of a use, of a section or of an app's type.
bool is_word(std::string_view text) noexcept
{
    return !text.empty() && text.size() <= 32 && lower(text.front())
        && std::ranges::all_of(text, [](char c) { return lower(c) || digit(c) || c == '_'; });
}

// A word of a profile: a model, a modified system.
bool is_token(std::string_view text) noexcept
{
    return !text.empty() && text.size() <= 32 && text.front() != '-'
        && std::ranges::all_of(text, [](char c) { return lower(c) || digit(c) || c == '-'; });
}

bool is_id(std::string_view text) noexcept
{
    return !text.empty() && text.size() <= 128
        && std::ranges::all_of(
            text, [](char c) { return letter(c) || digit(c) || c == '.' || c == '_' || c == '-'; });
}

// An optional version: absent, or a short text.
bool is_version(std::string_view text) noexcept
{
    return text.empty() || (text.size() <= version_limit && detail::is_name_text(text));
}

bool all_once(Vector<std::string_view>& names)
{
    std::ranges::sort(names);
    return std::ranges::adjacent_find(names) == names.end();
}

bool are_words(const Vector<String>& words)
{
    if (words.size() > list_limit || !std::ranges::all_of(words, is_word))
        return false;
    for (std::size_t i = 1; i < words.size(); ++i)
    {
        if (std::ranges::contains(words.begin(), words.begin() + static_cast<std::ptrdiff_t>(i), words[i]))
            return false;
    }
    return true;
}

// 16 random bytes, in base64url.
Result<std::array<char, random_text>> draw(RandomSource& random)
{
    std::array<std::uint8_t, random_bytes> raw {};
    if (auto filled = random.fill(raw); !filled)
        return std::unexpected(filled.error());
    std::array<std::byte, 128> room {};
    std::pmr::monotonic_buffer_resource pool(room.data(), room.size());
    String text(&pool);
    base64url_encode(raw, text);
    std::array<char, random_text> out {};
    if (text.size() != out.size())
        return fail(Category::usage, "a random word of another size than expected");
    std::ranges::copy(text, out.begin());
    return out;
}

TelemetrySections sections_of(const Telemetry& document) noexcept
{
    TelemetrySections out;
    if (document.system)
        out.insert(TelemetrySection::system);
    if (document.apps)
        out.insert(TelemetrySection::apps);
    if (document.homebrew)
        out.insert(TelemetrySection::homebrew);
    if (document.play)
        out.insert(TelemetrySection::play);
    if (document.transfers)
        out.insert(TelemetrySection::transfers);
    return out;
}

void keep_sections(Telemetry& document, TelemetrySections kept) noexcept
{
    if (!kept.contains(TelemetrySection::system))
        document.system.reset();
    if (!kept.contains(TelemetrySection::apps))
        document.apps.reset();
    if (!kept.contains(TelemetrySection::homebrew))
        document.homebrew.reset();
    if (!kept.contains(TelemetrySection::play))
        document.play.reset();
    if (!kept.contains(TelemetrySection::transfers))
        document.transfers.reset();
}

std::string_view system_problem(const TelemetrySystem& system)
{
    if (!system.model.empty() && !is_token(system.model))
        return "system.model is a word of the profile";
    if (!is_version(system.version))
        return "system.version is a text of 64 bytes at most";
    if (system.custom && (!is_token(system.custom->name) || !is_version(system.custom->version)))
        return "system.custom has a name, a word of the profile, and a version of 64 bytes at most";
    if (!system.modules)
        return {};
    if (system.modules->size() > modules_limit)
        return "system.modules has 64 modules at most";
    for (const TelemetryModule& module : *system.modules)
    {
        if (!detail::is_name_text(module.name) || (!module.id.empty() && !is_homebrew_id(module.id))
            || !is_version(module.version))
            return "a module has a name, and perhaps a homebrew's id and a version";
    }
    return {};
}

std::string_view apps_problem(const Vector<TelemetryApp>& apps)
{
    Vector<std::string_view> ids(apps.get_allocator());
    ids.reserve(apps.size());
    for (const TelemetryApp& app : apps)
    {
        if (!is_id(app.title_id) || !is_id(app.app_id) || !is_word(app.type)
            || app.version_code > integer_limit || !is_version(app.version_name))
            return "an app has a title_id, an app_id, a type and a version_code";
        ids.push_back(app.app_id);
    }
    return all_once(ids) ? std::string_view {} : "an app_id twice";
}

std::string_view homebrew_problem(const Vector<TelemetryHomebrew>& homebrew)
{
    for (const TelemetryHomebrew& entry : homebrew)
    {
        if (entry.id.empty() && entry.name.empty())
            return "a homebrew has its id or, without one, its name";
        if ((!entry.id.empty() && !is_homebrew_id(entry.id))
            || (!entry.name.empty() && !detail::is_name_text(entry.name)) || !is_version(entry.version)
            || entry.build.value_or(0) > integer_limit
            || (!entry.source.empty() && entry.source != "server" && entry.source != "manual"))
            return "a homebrew's field is not of its form";
    }
    return {};
}

std::string_view play_problem(const TelemetryPlay& play)
{
    const auto first = iso_week_start(play.first_week);
    const auto last  = iso_week_start(play.last_week);
    if (!first || !last || *last < *first || *last - *first >= std::chrono::weeks(telemetry_weeks))
        return "play covers 1 to 12 weeks, first_week to last_week";
    const auto covered = [&](std::string_view week)
    {
        const auto day = iso_week_start(week);
        return day && *first <= *day && *day <= *last;
    };
    Vector<std::string_view> names(play.titles.get_allocator());
    names.assign(play.partial.begin(), play.partial.end());
    if (!std::ranges::all_of(names, covered) || !all_once(names))
        return "play.partial names weeks that play covers, each once";
    for (const TelemetryPlayTitle& title : play.titles)
    {
        if (!is_id(title.title_id))
            return "a game of play has a title_id";
        names.clear();
        for (const auto& [week, minutes] : title.weeks)
        {
            if (!covered(week) || minutes > telemetry_week_max)
                return "minutes, 10080 at most, are by week that play covers";
            names.push_back(week);
        }
        if (!all_once(names))
            return "a week twice for a game";
    }
    names.clear();
    for (const TelemetryPlayTitle& title : play.titles)
        names.push_back(title.title_id);
    return all_once(names) ? std::string_view {} : "a game of play twice";
}

bool counted(std::uint64_t number) noexcept
{
    return number != 0 && number <= integer_limit;
}

std::string_view transfers_problem(const TelemetryTransfers& transfers)
{
    const auto first = iso_week_start(transfers.first_week);
    const auto last  = iso_week_start(transfers.last_week);
    if (!first || !last || *last < *first || *last - *first >= std::chrono::weeks(transfer_weeks))
        return "transfers covers 1 to 4 weeks, first_week to last_week";
    for (auto group = transfers.groups.begin(); group != transfers.groups.end(); ++group)
    {
        if (!counted(group->downloads) || !counted(group->rate)
            || (!group->link.empty() && !is_word(group->link))
            || (!group->storage.empty() && !is_word(group->storage)) || group->bars.value_or(0) > 3)
            return "a group of transfers has downloads and a rate, and perhaps a link, bars and a storage";
        if (!detail::known_group(*group))
            continue; // of a later version: left out, not refused (L-5.10-63)
        if (group->bars && group->link != "wifi")
            return "bars goes with the link wifi alone";
        std::uint64_t slowed = 0;
        for (const auto member : detail::slowed_members)
        {
            const std::optional<std::uint64_t>& number = group->slowed_by.*member;
            if (number && !counted(*number))
                return "slowed_by gives a number of downloads, 1 or more, by cause";
            if (number.value_or(0) > group->downloads - slowed)
                return "slowed_by counts more downloads than the group has";
            slowed += number.value_or(0);
        }
        for (const auto& [cause, number] : group->slowed_by.extra)
        {
            if (!is_word(cause) || !counted(detail::parse_u64(number).value_or(0)))
                return "slowed_by gives a number of downloads, 1 or more, by cause";
        }
        if (std::any_of(transfers.groups.begin(), group, [&](const TelemetryTransferGroup& other)
                { return other.link == group->link && other.storage == group->storage; }))
            return "transfers has a group of one link and storage twice";
    }
    return {};
}

// The agreement's file.

void write_choice(json::Writer& w, const TelemetryChoice& choice)
{
    w.key("sections");
    w.begin_array();
    for (const TelemetrySection section : telemetry_sections)
    {
        if (choice.sections.contains(section))
            w.string(telemetry_word(section));
    }
    w.end_array();
    w.key("uses");
    w.begin_array();
    for (const TelemetryUse use : telemetry_uses)
    {
        if (choice.uses.contains(use))
            w.string(telemetry_word(use));
    }
    w.end_array();
}

void write_days(json::Writer& w, const HistoryDays& days)
{
    w.key("history_days");
    if (days)
        w.number(*days);
    else
        w.null();
}

void write_accounts(json::Writer& w, const std::optional<std::uint64_t>& accounts)
{
    if (!accounts)
        return;
    w.key("rankings_accounts");
    w.number(*accounts);
}

template <class T, class Find> bool read_words(const json::Value* value, TelemetrySet<T>& out, Find find)
{
    if (value == nullptr || !value->is_array())
        return false;
    for (const json::Value& item : value->items())
    {
        if (!item.is_string() || !is_word(item.text()))
            return false;
        if (const auto known = find(item.text()))
            out.insert(*known);
    }
    return true;
}

bool read_days(const json::Value& value, HistoryDays& out)
{
    if (value.kind() == json::Kind::null)
    {
        out.reset();
        return true;
    }
    const auto days = value.to_u64();
    out             = days;
    return days && *days <= integer_limit;
}

bool read_accounts(const json::Value& value, std::optional<std::uint64_t>& out)
{
    out = value.to_u64();
    return out && *out != 0 && *out <= integer_limit;
}

bool read_choice(const json::Value& value, TelemetryChoice& out)
{
    const json::Value* days     = value.find("history_days");
    const json::Value* accounts = value.find("rankings_accounts");
    return value.is_object() && read_words(value.find("sections"), out.sections, find_telemetry_section)
        && read_words(value.find("uses"), out.uses, find_telemetry_use)
        && (days == nullptr || read_days(*days, out.history_days))
        && (accounts == nullptr || read_accounts(*accounts, out.rankings_accounts));
}

} // namespace

// Words.

std::string_view telemetry_word(TelemetrySection section) noexcept
{
    const auto index = static_cast<std::size_t>(section);
    return index < section_words.size() ? section_words[index] : std::string_view {};
}

std::string_view telemetry_word(TelemetryUse use) noexcept
{
    const auto index = static_cast<std::size_t>(use);
    return index < use_words.size() ? use_words[index] : std::string_view {};
}

std::optional<TelemetrySection> find_telemetry_section(std::string_view word) noexcept
{
    return find_word(section_words, telemetry_sections, word);
}

std::optional<TelemetryUse> find_telemetry_use(std::string_view word) noexcept
{
    return find_word(use_words, telemetry_uses, word);
}

std::string_view ranking_word(Ranking ranking) noexcept
{
    const auto index = static_cast<std::size_t>(ranking);
    return index < ranking_words.size() ? ranking_words[index] : std::string_view {};
}

std::optional<Ranking> ranking_of(const Section& section) noexcept
{
    return find_word(ranking_words, ranking_kinds, section.kind);
}

// Weeks.

String iso_week(std::chrono::year_month_day day, const Allocator& allocator)
{
    using namespace std::chrono;
    // A week belongs to the year its Thursday is in
    const sys_days date(day);
    const sys_days thursday = date - (weekday(date) - Monday) + days(3);
    const int year          = static_cast<int>(year_month_day(thursday).year());
    const auto week         = (thursday - sys_days(std::chrono::year(year) / January / 1)).count() / 7 + 1;
    String out("0000-W00", allocator);
    const auto put = [&](std::size_t end, std::size_t digits, int value)
    {
        for (; digits > 0; --digits, value /= 10)
            out[--end] = static_cast<char>('0' + value % 10);
    };
    put(4, 4, year);
    put(8, 2, static_cast<int>(week));
    return out;
}

std::optional<std::chrono::sys_days> iso_week_start(std::string_view week) noexcept
{
    using namespace std::chrono;
    if (week.size() != 8 || week.substr(4, 2) != "-W" || !std::ranges::all_of(week.substr(0, 4), digit)
        || !std::ranges::all_of(week.substr(6), digit))
        return std::nullopt;
    int year   = 0;
    int number = 0;
    std::from_chars(week.data(), week.data() + 4, year);
    std::from_chars(week.data() + 6, week.data() + 8, number);
    if (year == 0 || number == 0)
        return std::nullopt;
    // 4 January is always in the first week
    const sys_days fourth(std::chrono::year(year) / January / 4);
    const sys_days monday = fourth - (weekday(fourth) - Monday) + weeks(number - 1);
    if (year_month_day(monday + days(3)).year() != std::chrono::year(year))
        return std::nullopt;
    return monday;
}

TelemetryPlayed minutes_played(
    const Telemetry& document, std::string_view title_id, std::string_view week) noexcept
{
    if (!document.play)
        return {};
    const TelemetryPlay& play = *document.play;
    const auto day            = iso_week_start(week);
    const auto first          = iso_week_start(play.first_week);
    const auto last           = iso_week_start(play.last_week);
    if (!day || !first || !last || *day < *first || *day > *last)
        return {};
    TelemetryPlayed out;
    out.minutes = 0;
    out.whole   = !std::ranges::contains(play.partial, week);
    for (const TelemetryPlayTitle& title : play.titles)
    {
        if (title.title_id != title_id)
            continue;
        for (const auto& [name, minutes] : title.weeks)
        {
            if (name == week)
                out.minutes = minutes;
        }
        break;
    }
    return out;
}

// The agreement.

bool longer_history(const HistoryDays& a, const HistoryDays& b) noexcept
{
    return b && (!a || *a > *b);
}

void TelemetryAgreement::stop(TelemetryUse use) noexcept
{
    accepted.uses.erase(use);
    if (use == TelemetryUse::history)
        accepted.history_days = 0;
    if (use == TelemetryUse::rankings)
        accepted.rankings_accounts.reset();
}

void TelemetryAgreement::stop(TelemetrySection section) noexcept
{
    accepted.sections.erase(section);
}

void TelemetryAgreement::stop_all() noexcept
{
    accepted = {};
}

void TelemetryAgreement::take(const TelemetryEntry& entry) noexcept
{
    for (const String& word : entry.stopped)
    {
        if (const auto use = find_telemetry_use(word))
            stop(*use);
        else if (const auto section = find_telemetry_section(word))
            stop(*section);
    }
}

void write_telemetry_agreement(const TelemetryAgreement& agreed, String& out)
{
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("told");
    w.begin_object();
    write_choice(w, agreed.told);
    if (agreed.told.history_days != HistoryDays(0))
        write_days(w, agreed.told.history_days);
    write_accounts(w, agreed.told.rankings_accounts);
    w.end_object();
    write_choice(w, agreed.accepted);
    if (agreed.consent_size != 0)
    {
        w.key("consent");
        w.string(agreed.consent_view());
    }
    if (agreed.accepted.uses.contains(TelemetryUse::history))
        write_days(w, agreed.accepted.history_days);
    if (agreed.accepted.uses.contains(TelemetryUse::rankings))
        write_accounts(w, agreed.accepted.rankings_accounts);
    w.end_object();
}

Read<TelemetryAgreement> read_telemetry_agreement(std::string_view text, const DecodeOptions& options)
{
    const auto schema = peek_schema(text, options.limits);
    if (!schema)
        return std::unexpected(schema.error());
    if (*schema > known_schema)
        return std::optional<TelemetryAgreement> {};
    const auto document = json::parse(text, options.limits, options.memory);
    if (!document)
        return std::unexpected(document.error());
    const json::Value& root = document->root();
    const json::Value* told = root.find("told");
    TelemetryAgreement out;
    if (!read_choice(root, out.accepted) || told == nullptr || !read_choice(*told, out.told))
        return fail(Category::invalid_response, "not a telemetry agreement");
    if (told->find("history_days") == nullptr)
        out.told.history_days = out.accepted.history_days;
    if (!out.told.rankings_accounts)
        out.told.rankings_accounts = out.accepted.rankings_accounts;
    if (const json::Value* consent = root.find("consent"))
    {
        if (!consent->is_string() || !is_random_text(consent->text(), 16))
            return fail(Category::invalid_response, "not a telemetry agreement: its consent");
        std::ranges::copy(consent->text(), out.consent.begin());
        out.consent_size = static_cast<std::uint8_t>(consent->text().size());
    }
    return std::optional<TelemetryAgreement>(out);
}

// The plan.

Result<TelemetryAgreement> TelemetryPlan::answered(
    TelemetrySections sections, TelemetryUses uses, RandomSource& random) const
{
    if (!ask)
        return fail(Category::usage, "there was nothing to ask (SPEC.md 5.10)");
    if (!ask->sections.includes(sections) || !ask->uses.includes(uses))
        return fail(Category::usage, "only what the user was asked can be agreed to (SPEC.md 5.10)");
    TelemetryAgreement out = agreed;
    if (!sections.empty() || !uses.empty())
    {
        // Drawn each time they agree to something, and only then (L-5.10-14)
        const auto consent = draw(random);
        if (!consent)
            return std::unexpected(consent.error());
        out.consent = {};
        std::ranges::copy(*consent, out.consent.begin());
        out.consent_size = static_cast<std::uint8_t>(consent->size());
    }
    out.told.sections.insert(ask->sections);
    out.told.uses.insert(ask->uses);
    if (ask->uses.contains(TelemetryUse::history))
        out.told.history_days = ask->history_days;
    if (ask->uses.contains(TelemetryUse::rankings))
        out.told.rankings_accounts = ask->rankings_accounts;
    out.accepted.sections.insert(sections);
    out.accepted.uses.insert(uses);
    if (uses.contains(TelemetryUse::history))
        out.accepted.history_days = ask->history_days;
    if (uses.contains(TelemetryUse::rankings))
        out.accepted.rankings_accounts = ask->rankings_accounts;
    return out;
}

TelemetryPlan plan_telemetry(const HandshakeTelemetry* offered, const HistoryDays& history_days,
    const TelemetryAgreement& agreed, std::optional<std::uint64_t> rankings_accounts)
{
    TelemetryPlan plan;
    plan.agreed = agreed;
    TelemetryChoice wanted;
    if (offered != nullptr)
    {
        for (const String& word : offered->sections)
        {
            if (const auto section = find_telemetry_section(word))
                wanted.sections.insert(*section);
        }
        for (const String& word : offered->uses)
        {
            if (const auto use = find_telemetry_use(word))
                wanted.uses.insert(*use);
        }
    }
    plan.refused = wanted.sections.common(agreed.told.sections).without(agreed.accepted.sections);
    if (!wanted.uses.meets(telemetry_main_uses))
        return plan;

    TelemetryChoice ask;
    ask.sections = wanted.sections.without(agreed.told.sections);
    ask.uses     = wanted.uses.without(agreed.told.uses);
    // A longer history is asked again, but not again what they refused
    if (wanted.uses.contains(TelemetryUse::history) && agreed.accepted.uses.contains(TelemetryUse::history)
        && longer_history(history_days, agreed.accepted.history_days)
        && longer_history(history_days, agreed.told.history_days))
        ask.uses.insert(TelemetryUse::history);
    if (ask.uses.contains(TelemetryUse::history))
        ask.history_days = history_days;
    // So are rankings from fewer accounts than they agreed to, which wait for the answer (L-5.10-50)
    const std::uint64_t accounts = std::max<std::uint64_t>(rankings_accounts.value_or(1), 1);
    const auto& held             = agreed.accepted.rankings_accounts;
    const auto& told             = agreed.told.rankings_accounts;
    const bool fewer = agreed.accepted.uses.contains(TelemetryUse::rankings) && (!held || accounts < *held);
    if (fewer && wanted.uses.contains(TelemetryUse::rankings) && (!told || accounts < *told))
        ask.uses.insert(TelemetryUse::rankings);
    if (ask.uses.contains(TelemetryUse::rankings))
        ask.rankings_accounts = accounts;
    if (!ask.sections.empty() || !ask.uses.empty())
        plan.ask = ask;

    TelemetryChoice send;
    send.uses = wanted.uses.common(agreed.accepted.uses);
    if (fewer)
        send.uses.erase(TelemetryUse::rankings);
    send.sections
        = wanted.sections.common(agreed.accepted.sections).common(telemetry_sections_read(send.uses));
    if (send.uses.contains(TelemetryUse::history))
        send.history_days = agreed.accepted.history_days;
    if (send.uses.contains(TelemetryUse::rankings))
        send.rankings_accounts = held;
    if (agreed.consent_size != 0 && send.uses.meets(telemetry_main_uses))
        plan.send = send;
    return plan;
}

TelemetryPlan plan_telemetry(const Handshake& handshake, const TelemetryAgreement& agreed)
{
    const bool offered = handshake.features.telemetry.value_or(0) == known_schema && handshake.telemetry;
    return plan_telemetry(offered ? &*handshake.telemetry : nullptr,
        handshake.limits ? handshake.limits->telemetry_history_days : std::nullopt, agreed,
        handshake.limits ? handshake.limits->rankings_accounts : std::nullopt);
}

// The document.

std::string_view telemetry_problem(const Telemetry& document)
{
    if (!is_random_text(document.consent, 16))
        return "consent is 16 to 64 letters, digits, '_' and '-'";
    if (!are_words(document.uses) || !are_words(document.refused))
        return "uses and refused are lower-case words, each once";
    const auto uses
        = [&](TelemetryUse use) { return std::ranges::contains(document.uses, telemetry_word(use)); };
    if (std::ranges::none_of(
            telemetry_uses, [&](TelemetryUse use) { return telemetry_main_uses.contains(use) && uses(use); }))
        return "one of the uses view, statistics, messages and rankings at least";
    const std::uint64_t accounts = document.rankings_accounts.value_or(0);
    if (uses(TelemetryUse::rankings) && (accounts == 0 || accounts > integer_limit))
        return "rankings needs the number of accounts its user was told";
    if (uses(TelemetryUse::history)
        && (!document.history_days || document.history_days->value == std::uint64_t { 0 }
            || document.history_days->value.value_or(0) > integer_limit))
        return "history needs the days its user was told, or null without a limit";
    if (!detail::is_name_text(document.app.name) || !detail::is_name_text(document.app.version))
        return "app has a name and a version of 1 to 512 bytes";
    const TelemetrySections sections = sections_of(document);
    for (const TelemetrySection section : telemetry_sections)
    {
        if (sections.contains(section) && std::ranges::contains(document.refused, telemetry_word(section)))
            return "a section both sent and refused";
    }
    std::string_view problem;
    if (document.system)
        problem = system_problem(*document.system);
    if (problem.empty() && document.apps)
        problem = apps_problem(*document.apps);
    if (problem.empty() && document.homebrew)
        problem = homebrew_problem(*document.homebrew);
    if (problem.empty() && document.play)
        problem = play_problem(*document.play);
    if (problem.empty() && document.transfers)
        problem = transfers_problem(*document.transfers);
    return problem;
}

Result<bool> prepare_telemetry(const TelemetryPlan& plan, Telemetry& document)
{
    keep_sections(document, plan.send ? plan.send->sections : TelemetrySections {});
    document.consent.clear();
    document.uses.clear();
    document.refused.clear();
    document.history_days.reset();
    document.rankings_accounts.reset();
    if (!plan.send)
        return false;
    document.consent.assign(plan.agreed.consent_view());
    for (const TelemetryUse use : telemetry_uses)
    {
        if (plan.send->uses.contains(use))
            document.uses.emplace_back(telemetry_word(use));
    }
    for (const TelemetrySection section : telemetry_sections)
    {
        if (plan.refused.contains(section))
            document.refused.emplace_back(telemetry_word(section));
    }
    if (plan.send->uses.contains(TelemetryUse::history))
        document.history_days = U64OrNull { plan.send->history_days };
    document.rankings_accounts = plan.send->rankings_accounts;
    if (const auto problem = telemetry_problem(document); !problem.empty())
        return fail(Category::usage, problem);
    return true;
}

Result<String> new_console_id(RandomSource& random, const Allocator& allocator)
{
    const auto drawn = draw(random);
    if (!drawn)
        return std::unexpected(drawn.error());
    return String(drawn->data(), drawn->size(), allocator);
}

bool is_console_id(std::string_view text) noexcept
{
    return is_random_text(text, random_text);
}

// The client's calls.

namespace
{

// "/telemetry/{console}/{homebrew}", both of a form that needs no escape.
Result<void> append_entry(String& url, std::string_view console, std::string_view homebrew)
{
    if (!is_console_id(console))
        return fail(Category::usage,
            "a console's id is 22 to 64 letters, digits, '_' and '-': see new_console_id() (SPEC.md 5.10)");
    if (!is_homebrew_id(homebrew))
        return fail(Category::usage, "not a homebrew's id (SPEC.md 8.1)");
    url.push_back('/');
    url.append(console);
    url.push_back('/');
    url.append(homebrew);
    return {};
}

// Whether a document holds nothing beyond what may leave.
bool within(const Telemetry& document, std::string_view consent, const TelemetryChoice& send)
{
    const TelemetrySections sections = sections_of(document);
    if (document.consent != consent || !send.sections.includes(sections))
        return false;
    TelemetryUses uses;
    for (const String& word : document.uses)
    {
        const auto use = find_telemetry_use(word);
        if (!use || !send.uses.contains(*use))
            return false;
        uses.insert(*use);
    }
    if (uses.contains(TelemetryUse::history) && document.history_days
        && longer_history(document.history_days->value, send.history_days))
        return false;
    // The number its user was told, and nothing that the rankings alone do not read (L-5.10-45)
    if (uses.contains(TelemetryUse::rankings) && document.rankings_accounts != send.rankings_accounts)
        return false;
    return telemetry_sections_read(uses).includes(sections);
}

} // namespace

Result<TelemetryPlan> Client::plan_telemetry(const TelemetryAgreement& agreed) const
{
    if (!handshake_)
        return fail(Category::usage, "no handshake yet: call handshake() first");
    return lantern::plan_telemetry(*handshake_, agreed);
}

Read<TelemetryEntries> Client::telemetry(const PageQuery& page)
{
    if (auto ok = ready(Family::telemetry); !ok)
        return std::unexpected(ok.error());
    auto url   = api_url("/telemetry");
    bool first = true;
    detail::add_query(*url, first, "page_size", page.page_size);
    detail::add_query(*url, first, "cursor", page.cursor);
    return read<TelemetryEntries>(Method::get, *url, read_telemetry_entries);
}

Read<TelemetryEntry> Client::telemetry_entry(std::string_view console, std::string_view homebrew)
{
    if (auto ok = ready(Family::telemetry); !ok)
        return std::unexpected(ok.error());
    auto url = api_url("/telemetry");
    if (auto added = append_entry(*url, console, homebrew); !added)
        return std::unexpected(added.error());
    return read<TelemetryEntry>(Method::get, *url, read_telemetry_entry);
}

Read<TelemetryEntry> Client::send_telemetry(std::string_view console, std::string_view homebrew,
    const Telemetry& document, const TelemetryAgreement& agreed, std::string_view platform)
{
    if (auto ok = ready(Family::telemetry); !ok)
        return std::unexpected(ok.error());
    if (!handshake_)
        return fail(Category::usage, "no handshake yet: call handshake() first");
    if (platform.empty() && platform_.empty())
        return fail(Category::usage, "telemetry is sent for a platform (SPEC.md 4.3)");
    auto url = api_url("/telemetry");
    if (auto added = append_entry(*url, console, homebrew); !added)
        return std::unexpected(added.error());
    // Checked again here: what goes beyond the agreement, or what the server announces, does not leave
    const TelemetryPlan plan = lantern::plan_telemetry(*handshake_, agreed);
    if (!plan.send)
        return fail(Category::refused,
            "no telemetry leaves: its user did not agree, or the server takes none (SPEC.md 5.10)");
    if (!within(document, plan.agreed.consent_view(), *plan.send))
        return fail(Category::refused,
            "this telemetry is not what its user agreed to: see prepare_telemetry() (SPEC.md 5.10)");
    if (const auto problem = telemetry_problem(document); !problem.empty())
        return fail(Category::usage, problem);
    bool first = true;
    detail::add_query(*url, first, "platform", platform);
    String body(allocator_);
    write_telemetry(document, body);
    const auto most = handshake_->limits ? handshake_->limits->telemetry_size : std::nullopt;
    if (most && body.size() > *most)
        return fail(Category::limit, "telemetry above the server's limits.telemetry_size (SPEC.md 5.10)");
    auto entry = read<TelemetryEntry>(Method::put, *url, read_telemetry_entry, body);
    // § 5.10: a server that held this device answers as before from the document that meets what it requires;
    // one that still lacks it is said again at the next call
    if (entry)
        held_ = false;
    return entry;
}

Result<void> Client::erase_telemetry(
    std::string_view console, std::string_view homebrew, std::string_view choice)
{
    if (auto ok = ready(Family::telemetry); !ok)
        return ok;
    auto url = api_url("/telemetry");
    if (auto added = append_entry(*url, console, homebrew); !added)
        return added;
    if (!choice.empty())
    {
        url->push_back('/');
        url->append(choice);
    }
    Call call;
    call.method = Method::delete_;
    call.url    = *url;
    if (auto done = expect(call); !done)
        return std::unexpected(done.error());
    return {};
}

Result<void> Client::stop_telemetry(std::string_view console, std::string_view homebrew, TelemetryUse use)
{
    // A value that names nothing must not become "all of it"
    const std::string_view word = telemetry_word(use);
    if (word.empty())
        return fail(Category::usage, "not a use of telemetry (SPEC.md 5.10)");
    return erase_telemetry(console, homebrew, word);
}

Result<void> Client::stop_telemetry(
    std::string_view console, std::string_view homebrew, TelemetrySection section)
{
    const std::string_view word = telemetry_word(section);
    if (word.empty())
        return fail(Category::usage, "not a section of telemetry (SPEC.md 5.10)");
    return erase_telemetry(console, homebrew, word);
}

Result<void> Client::stop_telemetry(std::string_view console, std::string_view homebrew)
{
    return erase_telemetry(console, homebrew, {});
}

Result<void> Client::stop_all_telemetry()
{
    if (auto ok = ready(Family::telemetry); !ok)
        return ok;
    const auto url = api_url("/telemetry");
    Call call;
    call.method = Method::delete_;
    call.url    = *url;
    if (auto done = expect(call); !done)
        return std::unexpected(done.error());
    return {};
}

} // namespace lantern
