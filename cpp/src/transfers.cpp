// What slows a download (SPEC.md § 5.10, § 6.7, Annex B.2).
#include <lantern/transfers.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <thread>

#include <lantern/client.hpp>
#include <lantern/sources.hpp>
#include <lantern/telemetry.hpp>

#include "transfers_internal.hpp"

namespace lantern
{

namespace
{

constexpr std::size_t pace_limit     = 256;
constexpr std::uint32_t pace_longest = 604'800;
constexpr std::array<std::string_view, 3> pace_words { "limited", "busy", "cold" };
constexpr std::array<std::string_view, slow_causes.size()> cause_words { "network", "limited", "busy", "cold",
    "processing", "storage" };
// Indexed by TransferLink and TransferStorage, unknown being no word.
constexpr std::array<std::string_view, 3> link_words { "", "wifi", "wired" };
constexpr std::array<std::string_view, 3> storage_words { "", "internal", "card" };

constexpr std::chrono::seconds first_wait { 1 };
constexpr std::chrono::seconds longest_backoff { 300 };
constexpr std::chrono::milliseconds nap { 200 };
constexpr std::chrono::milliseconds told_every { 1000 };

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

// An Item of RFC 9651 whose value is a token, read from its start: each member takes what is of its form, or
// nothing.
class ItemReader
{
  public:
    explicit ItemReader(std::string_view text) noexcept
        : rest_(text)
    {
    }

    [[nodiscard]] bool finished() const noexcept { return rest_.empty(); }
    void spaces() noexcept
    {
        take([](char c) { return c == ' '; });
    }
    bool skip(char c) noexcept
    {
        if (!rest_.starts_with(c))
            return false;
        rest_.remove_prefix(1);
        return true;
    }

    std::string_view token() noexcept
    {
        if (rest_.empty() || (!letter(rest_.front()) && rest_.front() != '*'))
            return {};
        return take([](char c)
            { return letter(c) || digit(c) || std::string_view("!#$%&'*+.^_`|~:/-").contains(c); });
    }

    std::string_view key() noexcept
    {
        if (rest_.empty() || (!lower(rest_.front()) && rest_.front() != '*'))
            return {};
        return take(
            [](char c) { return lower(c) || digit(c) || c == '_' || c == '.' || c == '*' || c == '-'; });
    }

    // The value of a parameter, as it is written; empty for none of its form.
    std::string_view value() noexcept
    {
        const std::string_view from = rest_;
        return is_value() ? from.substr(0, from.size() - rest_.size()) : std::string_view {};
    }

  private:
    template <class Good> std::string_view take(Good good) noexcept
    {
        const auto end = std::ranges::find_if_not(rest_, good);
        const auto out = rest_.substr(0, static_cast<std::size_t>(end - rest_.begin()));
        rest_.remove_prefix(out.size());
        return out;
    }

    bool is_value() noexcept
    {
        if (rest_.empty())
            return false;
        switch (rest_.front())
        {
            case '"':
                return is_string();
            case '%':
                return is_display_string();
            case ':':
                skip(':');
                take([](char c) { return letter(c) || digit(c) || c == '+' || c == '/' || c == '='; });
                return skip(':');
            case '?':
                skip('?');
                return skip('0') || skip('1');
            case '@':
                skip('@');
                return is_number(false);
            default:
                return digit(rest_.front()) || rest_.front() == '-' ? is_number(true) : !token().empty();
        }
    }

    bool is_number(bool decimal) noexcept
    {
        skip('-');
        const std::size_t whole = take(digit).size();
        if (whole == 0 || whole > 15)
            return false;
        if (!decimal || !skip('.'))
            return true;
        const std::size_t part = take(digit).size();
        return whole <= 12 && part >= 1 && part <= 3;
    }

    bool is_string() noexcept
    {
        skip('"');
        for (;;)
        {
            take([](char c) { return c >= ' ' && c <= '~' && c != '"' && c != '\\'; });
            if (!skip('\\'))
                return skip('"');
            if (!skip('"') && !skip('\\'))
                return false;
        }
    }

    bool is_display_string() noexcept
    {
        skip('%');
        if (!skip('"'))
            return false;
        const auto hex = [this]
        {
            const bool good
                = !rest_.empty() && (digit(rest_.front()) || (rest_.front() >= 'a' && rest_.front() <= 'f'));
            if (good)
                rest_.remove_prefix(1);
            return good;
        };
        for (;;)
        {
            take([](char c) { return c >= ' ' && c <= '~' && c != '"' && c != '%'; });
            if (!skip('%'))
                return skip('"');
            for (int digits = 0; digits < 2; ++digits)
            {
                if (!hex())
                    return false;
            }
        }
    }

    std::string_view rest_;
};

std::optional<std::uint32_t> ends_in(std::string_view text) noexcept
{
    if (text.empty() || text.size() > 15 || !std::ranges::all_of(text, digit))
        return std::nullopt;
    std::uint64_t seconds = 0;
    for (const char c : text)
        seconds = seconds * 10 + static_cast<std::uint64_t>(c - '0');
    if (seconds == 0 || seconds > pace_longest)
        return std::nullopt;
    return static_cast<std::uint32_t>(seconds);
}

std::optional<PaceOn> pace_on(std::string_view text) noexcept
{
    if (text == "account")
        return PaceOn::account;
    if (text == "device")
        return PaceOn::device;
    return std::nullopt;
}

std::uint64_t two_digits(std::uint64_t number) noexcept
{
    std::uint64_t unit = 1;
    while (number / unit >= 100)
        unit *= 10;
    return (number + unit / 2) / unit * unit;
}

// The lower of the two in the middle, of an even number.
template <class T> T median(Vector<T>& values)
{
    const auto middle = values.begin() + static_cast<std::ptrdiff_t>((values.size() - 1) / 2);
    std::ranges::nth_element(values, middle);
    return *middle;
}

} // namespace

Result<String> write_pace(const Pace& pace, const Allocator& allocator)
{
    const auto word = static_cast<std::size_t>(pace.word);
    if (word >= pace_words.size() || (pace.word != PaceWord::limited && (pace.on || pace.ends_in))
        || (pace.ends_in && (*pace.ends_in == 0 || *pace.ends_in > pace_longest)))
        return fail(Category::usage, "not a pace of SPEC.md 6.7");
    String out(pace_words[word], allocator);
    if (pace.on)
        out.append(*pace.on == PaceOn::account ? ";on=account" : ";on=device");
    if (pace.ends_in)
    {
        std::array<char, 16> number {};
        const auto* end = std::to_chars(number.data(), number.data() + number.size(), *pace.ends_in).ptr;
        out.append(";for=");
        out.append(number.data(), static_cast<std::size_t>(end - number.data()));
    }
    return out;
}

std::optional<Pace> read_pace(std::string_view header) noexcept
{
    if (header.size() > pace_limit)
        return std::nullopt;
    ItemReader reader(header);
    reader.spaces();
    const auto word
        = static_cast<std::size_t>(std::ranges::find(pace_words, reader.token()) - pace_words.begin());
    Pace out;
    while (reader.skip(';'))
    {
        reader.spaces();
        const std::string_view key   = reader.key();
        const bool given             = reader.skip('=');
        const std::string_view value = given ? reader.value() : std::string_view {};
        if (key.empty() || (given && value.empty()))
            return std::nullopt;
        // Said twice, the last one counts (RFC 9651 § 4.2.3.2)
        if (key == "on")
            out.on = pace_on(value);
        else if (key == "for")
            out.ends_in = ends_in(value);
    }
    reader.spaces();
    if (word == pace_words.size() || !reader.finished())
        return std::nullopt;
    if (word != 0) // `limited` alone has parameters
        out = {};
    out.word = static_cast<PaceWord>(word);
    return out;
}

bool PaceWatch::pause(std::chrono::milliseconds time)
{
    std::this_thread::sleep_for(time);
    return true;
}

bool PaceWatch::maintenance(const Maintenance& /*said*/)
{
    return false;
}

bool PaceWatch::queued(const QueuePlace& /*place*/)
{
    return true; // the app gave a line: it waits
}

// The waits.

bool Client::wait_for(PaceHeard said, const std::atomic<bool>* stop)
{
    std::chrono::milliseconds untold { 0 };
    while (said.wait.count() > 0)
    {
        if (stop != nullptr && stop->load(std::memory_order_relaxed))
            return false;
        if (untold.count() <= 0)
        {
            watch_->heard(said);
            untold = told_every;
        }
        const auto time = std::min(nap, said.wait);
        if (!watch_->pause(time))
            return false;
        said.wait -= time;
        untold -= time;
    }
    return true;
}

// What an app measured.

std::string_view slow_cause_word(SlowCause cause) noexcept
{
    const auto index = static_cast<std::size_t>(cause);
    return index < cause_words.size() ? cause_words[index] : std::string_view {};
}

SlowCause slow_cause_of(const std::optional<Pace>& pace) noexcept
{
    if (!pace)
        return SlowCause::network;
    switch (pace->word)
    {
        case PaceWord::limited:
            return SlowCause::limited;
        case PaceWord::busy:
            return SlowCause::busy;
        case PaceWord::cold:
            return SlowCause::cold;
    }
    return SlowCause::network;
}

bool counts(const MeasuredDownload& download) noexcept
{
    return download.bytes >= counted_bytes && download.lasted >= counted_time;
}

std::optional<SlowCause> slowed_by(const MeasuredDownload& download) noexcept
{
    if (download.lasted.count() <= 0)
        return std::nullopt;
    for (const SlowCause cause : slow_causes)
    {
        if (download.spent[static_cast<std::size_t>(cause)] * 10 >= download.lasted * 7)
            return cause;
    }
    return std::nullopt;
}

std::chrono::sys_days iso_monday(std::chrono::year_month_day day) noexcept
{
    const std::chrono::sys_days date(day);
    return date - (std::chrono::weekday(date) - std::chrono::Monday);
}

TelemetryTransfers transfers_section(std::span<const MeasuredDownload> downloads,
    std::chrono::year_month_day today, const Allocator& allocator)
{
    const auto last  = iso_monday(today);
    const auto first = last - std::chrono::weeks(transfer_weeks - 1);
    TelemetryTransfers out(allocator);
    out.first_week = iso_week(first, allocator);
    out.last_week  = iso_week(last, allocator);

    const auto taken
        = [&](const MeasuredDownload& d) { return counts(d) && d.week >= first && d.week <= last; };
    const auto same = [](const MeasuredDownload& a, const MeasuredDownload& b)
    { return a.link == b.link && a.storage == b.storage; };
    Vector<std::uint64_t> rates(allocator);
    Vector<std::uint64_t> bars(allocator);
    for (auto one = downloads.begin(); one != downloads.end(); ++one)
    {
        if (!taken(*one)
            || std::any_of(downloads.begin(), one,
                [&](const MeasuredDownload& before) { return taken(before) && same(before, *one); }))
            continue;
        TelemetryTransferGroup& group = out.groups.emplace_back();
        group.link                    = link_words[static_cast<std::size_t>(one->link)];
        group.storage                 = storage_words[static_cast<std::size_t>(one->storage)];
        rates.clear();
        bars.clear();
        for (auto d = one; d != downloads.end(); ++d)
        {
            if (!taken(*d) || !same(*d, *one))
                continue;
            ++group.downloads;
            const auto ms = static_cast<std::uint64_t>(d->lasted.count());
            // Of whole milliseconds, without going past 64 bits
            rates.push_back(d->bytes / ms * 1000 + d->bytes % ms * 1000 / ms);
            if (d->link == TransferLink::wifi && d->bars)
                bars.push_back(*d->bars);
            if (const auto cause = slowed_by(*d))
            {
                std::optional<std::uint64_t>& number
                    = group.slowed_by.*detail::slowed_members[static_cast<std::size_t>(*cause)];
                number = number.value_or(0) + 1;
            }
        }
        group.rate = two_digits(median(rates));
        if (!bars.empty())
            group.bars = median(bars);
    }
    return out;
}

void keep_known(TelemetryTransfers& transfers)
{
    std::erase_if(
        transfers.groups, [](const TelemetryTransferGroup& group) { return !detail::known_group(group); });
    for (TelemetryTransferGroup& group : transfers.groups)
        group.slowed_by.extra.clear();
}

namespace detail
{

bool Later::asked(
    const Error& error, const std::optional<Pace>& said, Time now, std::chrono::seconds at_most) noexcept
{
    if (error.code() == Code::maintenance)
        return false; // neither the time it takes nor its end is a wait's (§ 4.4)
    const std::chrono::seconds told(error.retry_after());
    if (error.status() != 429 && (error.status() != 503 || told.count() == 0))
        return false;
    if (left(now).count() > 0)
        return true; // asked by another thread before it said so: the same wait
    // Annex B.2: longer each time, with a jitter of a quarter so that a thousand clients do not come back
    // together: the clock's own is enough, it is no secret
    const std::chrono::milliseconds backoff
        = std::min<std::chrono::milliseconds>(longest_backoff, first_wait * (1U << std::min(tries, 9U)));
    const auto jitter = backoff / 4 * (now.time_since_epoch().count() / 100 % 256) / 256;
    const auto wait   = std::max<std::chrono::milliseconds>(told, tries == 0 ? backoff : backoff + jitter);
    if (waited + wait > at_most)
        return false;
    waited += wait;
    until = now + wait;
    pace  = said;
    ++tries;
    return true;
}

std::chrono::milliseconds Later::left(Time now) const noexcept
{
    return !until || *until <= now ? std::chrono::milliseconds(0)
                                   : std::chrono::ceil<std::chrono::milliseconds>(*until - now);
}

bool known_group(const TelemetryTransferGroup& group) noexcept
{
    // An absent word is the empty one, which is of both lists
    return std::ranges::contains(link_words, std::string_view(group.link))
        && std::ranges::contains(storage_words, std::string_view(group.storage));
}

} // namespace detail

} // namespace lantern
