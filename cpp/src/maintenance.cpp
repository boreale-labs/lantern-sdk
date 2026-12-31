// A server's maintenance (SPEC.md § 4.4): what is read of it, and the client's part of it, which calls wait
// and for how long.
#include <lantern/maintenance.hpp>

#include <algorithm>
#include <charconv>
#include <limits>
#include <utility>

#include <lantern/client.hpp>
#include <lantern/url.hpp>

#include "client_internal.hpp"

namespace lantern
{

using std::chrono::milliseconds;

namespace
{

constexpr std::size_t text_limit = 512;
constexpr std::size_t open_limit = 32;

// How often a wait looks whether an event ended it, and tells the watch.
constexpr milliseconds nap { 200 };
constexpr milliseconds told_every { 1000 };

std::optional<int> digits(std::string_view text) noexcept
{
    int value = 0;
    for (const char c : text)
    {
        if (c < '0' || c > '9')
            return std::nullopt;
        value = value * 10 + (c - '0');
    }
    return value;
}

// § 2's times: YYYY-MM-DDTHH:MM:SS, a fraction of 9 digits at most, Z. In Unix seconds.
std::optional<std::int64_t> moment(std::string_view text) noexcept
{
    if (text.size() < 20 || text.size() > 30 || text.back() != 'Z' || text[4] != '-' || text[7] != '-'
        || text[10] != 'T' || text[13] != ':' || text[16] != ':')
        return std::nullopt;
    if (text.size() != 20
        && (text[19] != '.' || text.size() == 21 || !digits(text.substr(20, text.size() - 21))))
        return std::nullopt;
    const auto year   = digits(text.substr(0, 4));
    const auto month  = digits(text.substr(5, 2));
    const auto day    = digits(text.substr(8, 2));
    const auto hour   = digits(text.substr(11, 2));
    const auto minute = digits(text.substr(14, 2));
    const auto second = digits(text.substr(17, 2));
    if (!year || !month || !day || !hour || !minute || !second || *hour > 23 || *minute > 59 || *second > 59)
        return std::nullopt;
    const std::chrono::year_month_day date { std::chrono::year(*year),
        std::chrono::month(static_cast<unsigned>(*month)), std::chrono::day(static_cast<unsigned>(*day)) };
    if (!date.ok())
        return std::nullopt;
    const auto midnight = std::chrono::sys_seconds(std::chrono::sys_days(date)).time_since_epoch();
    return static_cast<std::int64_t>(midnight.count()) + std::int64_t { *hour } * 3600
        + std::int64_t { *minute } * 60 + *second;
}

struct RouteFamily
{
    std::string_view route;
    std::string_view family;
};

// The first segment of a route, and its family.
constexpr std::array<RouteFamily, 24> route_families { {
    { "apps", "library" },
    { "files", "library" },
    { "grants", "peers" },
    { "chunks", "deltas" },
    { "media", "titles" },
    { "uploads", "saves" },
    { "app-backups", "app_backups" },
    { "changes", "changes" },
    { "events", "events" },
    { "sync", "sync" },
    { "titles", "titles" },
    { "homebrew", "homebrew" },
    { "sections", "sections" },
    { "cheats", "cheats" },
    { "saves", "saves" },
    { "telemetry", "telemetry" },
    { "requests", "requests" },
    { "account", "account" },
    { "messages", "messages" },
    { "pairing", "pairing" },
    { "pickups", "pickups" },
    { "companions", "companions" },
    { "admin", "admin" },
    { "groups", "groups" },
} };

std::uint32_t retry_of(const Maintenance& said) noexcept
{
    return said.retry ? static_cast<std::uint32_t>(*said.retry) : maintenance_retry;
}

} // namespace

std::optional<Maintenance> read_maintenance(
    const Maintenance& said, std::int64_t now, const Allocator& allocator)
{
    const auto start = moment(said.start);
    const auto end   = moment(said.end);
    if (!start && !said.active)
        return std::nullopt;
    Maintenance out(allocator);
    out.active = said.active;
    if (start)
        out.start = said.start;
    if (end && *end > now && (!start || *end > *start))
        out.end = said.end;
    if (said.text.size() <= text_limit)
        out.text = said.text;
    if (said.active)
    {
        if (said.open.size() <= open_limit)
            out.open = said.open;
        out.retry = said.retry && *said.retry >= 1 && *said.retry <= longest_maintenance_retry
            ? *said.retry
            : maintenance_retry;
    }
    return out;
}

bool may_ask(const Maintenance& said, std::string_view family, std::chrono::seconds waited) noexcept
{
    return !said.active || waited.count() >= retry_of(said)
        || std::ranges::any_of(said.open, [family](const String& open) { return open == family; });
}

std::string_view detail::family_of_route(std::string_view path, std::string_view query) noexcept
{
    const std::string_view first = path.substr(0, path.find('/'));
    if (first == "changes" && (query.starts_with("wait=") || query.contains("&wait=")))
        return "events";
    for (const RouteFamily& known : route_families)
    {
        if (known.route == first)
            return known.family;
    }
    return {};
}

// What the clients of a server share.

std::optional<Maintenance> ServerMaintenance::said(const Allocator& allocator) const
{
    const std::scoped_lock lock(mutex_);
    if (!said_)
        return std::nullopt;
    return Maintenance(*said_, allocator);
}

std::optional<milliseconds> ServerMaintenance::due_locked() const
{
    std::optional<Time> at = again_;
    if (said_ && said_->active)
    {
        const Time retry = since_ + std::chrono::seconds(retry_of(*said_));
        at               = at ? std::min(*at, retry) : retry;
    }
    if (!at)
        return std::nullopt;
    return std::max(milliseconds(0), std::chrono::ceil<milliseconds>(*at - now()));
}

std::optional<milliseconds> ServerMaintenance::handshake_due() const
{
    const std::scoped_lock lock(mutex_);
    return due_locked();
}

std::optional<milliseconds> ServerMaintenance::holds(std::string_view family) const
{
    const std::scoped_lock lock(mutex_);
    if (family.empty())
        return std::nullopt;
    if (again_ && *again_ <= now())
        return milliseconds(0);
    if (!said_ || may_ask(*said_, family, std::chrono::seconds(-1)))
        return std::nullopt;
    return due_locked();
}

void ServerMaintenance::read(std::optional<Maintenance> said)
{
    const std::scoped_lock lock(mutex_);
    if (said)
        said_.emplace(*said, allocator_);
    else
        said_.reset();
    since_ = now();
    again_.reset();
    ++reads_;
}

void ServerMaintenance::read_again(milliseconds wait)
{
    const std::scoped_lock lock(mutex_);
    // Events one after the other do not put it off
    const Time at = now() + wait;
    again_        = again_ ? std::min(*again_, at) : at;
}

bool ServerMaintenance::said_any() const
{
    const std::scoped_lock lock(mutex_);
    return said_.has_value();
}

std::uint64_t ServerMaintenance::reads() const
{
    const std::scoped_lock lock(mutex_);
    return reads_;
}

bool ServerMaintenance::begun(const Digest& file) const
{
    const std::scoped_lock lock(mutex_);
    return std::ranges::any_of(begun_, [&file](const auto& one) { return one && same_digest(*one, file); });
}

void ServerMaintenance::began(const Digest& file)
{
    if (begun(file))
        return;
    const std::scoped_lock lock(mutex_);
    begun_[next_begun_] = file;
    next_begun_         = (next_begun_ + 1) % begun_.size();
}

void ServerMaintenance::stopped(const Digest& file)
{
    const std::scoped_lock lock(mutex_);
    for (auto& one : begun_)
        if (one && same_digest(*one, file))
            one.reset();
}

// The client's part.

std::optional<Maintenance> Client::maintenance() const
{
    return maintenance_->said(allocator_);
}

std::optional<milliseconds> Client::handshake_due() const
{
    return maintenance_->handshake_due();
}

std::string_view Client::family_at(std::string_view url, bool file) const
{
    const auto parts = split_url(url);
    if (!parts || !same_origin(*parts, origin()))
        return {};
    std::string_view path = parts->target.substr(0, parts->target.find('?'));
    const auto query      = parts->target.substr(std::min(path.size() + 1, parts->target.size()));
    // A file may be anywhere on the server
    const std::string_view other = file ? "library" : "";
    if (base_.empty() || !path.starts_with(base_))
        return other;
    path.remove_prefix(base_.size());
    if (!path.starts_with("/v1/"))
        return other;
    const auto family = detail::family_of_route(path.substr(4), query);
    return family.empty() ? other : family;
}

// What a maintenance closes is said to each caller: an administrator may go on with everything (§ 4.4).
void Client::another_caller(bool device) noexcept
{
    if (maintenance_->said_any())
        maintenance_->read_again(milliseconds(0));
    if (device && line_ != nullptr)
        line_->said(std::nullopt); // the place was another device's
}

Error Client::in_maintenance() const
{
    Error error = Error::from_status(503);
    error.set_code(Code::maintenance, "maintenance");
    error.set_title("Maintenance");
    const auto left = maintenance_->handshake_due().value_or(milliseconds(0));
    error.set_retry_after(static_cast<std::uint32_t>(
        std::clamp<std::int64_t>(std::chrono::ceil<std::chrono::seconds>(left).count(), 1,
            static_cast<std::int64_t>(longest_maintenance_retry))));
    if (const auto said = maintenance_->said(allocator_))
        error.set_detail(said->text);
    return error;
}

// L-4.4-16, L-4.4-17: before a call of `family`. `seen` is the reading that the caller waited after: the
// handshake is then read again, unless another client did.
Result<void> Client::enter(std::string_view family, std::optional<std::uint64_t> seen)
{
    if (!seen && !maintenance_->holds(family))
        return {};
    const std::scoped_lock asking(maintenance_->asking_);
    const auto held = maintenance_->holds(family);
    if (maintenance_->reads() == seen || (held && held->count() == 0))
    {
        if (auto read = handshake(); !read)
            return std::unexpected(read.error());
    }
    if (maintenance_->holds(family))
        return std::unexpected(in_maintenance());
    return {};
}

void Client::maintenance_seen(const std::optional<Maintenance>& said)
{
    const std::int64_t now = clock_->unix_seconds() + clock_offset_;
    maintenance_->read(said ? read_maintenance(*said, now, allocator_) : std::nullopt);
}

// What a 503 `maintenance` says: active, whatever its document looks like, for as long as Retry-After asks
// when it does not say.
std::uint32_t Client::maintenance_refused(const std::optional<Maintenance>& said, std::uint32_t retry_after)
{
    const std::int64_t now = clock_->unix_seconds() + clock_offset_;
    auto read              = said ? read_maintenance(*said, now, allocator_) : std::nullopt;
    if (!read || !read->active)
    {
        read.emplace(allocator_);
        read->active = true;
        read->retry
            = retry_after >= 1 && retry_after <= longest_maintenance_retry ? retry_after : maintenance_retry;
    }
    const std::uint32_t retry = retry_of(*read);
    maintenance_->read(std::move(read));
    return retry;
}

void Client::maintenance_event(std::string_view data)
{
    if (const auto read = read_maintenance_event(data, decode_); read && *read)
        maintenance_announced((*read)->spread);
}

// § 18.2: at a random moment of `spread`, so that a server's consoles do not come back together.
void Client::maintenance_announced(std::optional<std::uint64_t> spread)
{
    const std::uint64_t over = (spread && *spread <= longest_maintenance_retry ? *spread : 60) * 1000;
    std::uint64_t drawn      = 0;
    std::array<std::uint8_t, 8> bytes {};
    if (random_ != nullptr && random_->fill(bytes))
    {
        for (const std::uint8_t byte : bytes)
            drawn = drawn << 8U | byte;
    }
    else
    {
        // No secret: how long this device has been on, to the nanosecond, differs from the others'
        drawn = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count())
                * 0x9E3779B97F4A7C15U
            >> 16U;
    }
    maintenance_->read_again(milliseconds(drawn % (over + 1)));
}

// Whether what `error` stopped goes on: the server's maintenance is over, and the app waited for it; or
// `at_most` passed, after which another source may be asked. The error to give otherwise.
Result<void> Client::wait_over(Error error, std::string_view family, const Digest& file,
    const std::atomic<bool>* stop, std::optional<milliseconds> at_most)
{
    const auto given_up = [] { return fail(Category::usage, "the download was stopped"); };
    bool silent         = false; // the server did not answer: a whole wait again
    while (watch_ != nullptr && error.code() == Code::maintenance)
    {
        const std::uint64_t seen = maintenance_->reads();
        const auto said          = maintenance_->said(allocator_);
        if (said && said->active && !watch_->maintenance(*said))
            break;
        milliseconds left = std::chrono::seconds(std::max<std::uint32_t>(error.retry_after(), 1));
        milliseconds untold { 0 };
        while (left.count() > 0 && maintenance_->reads() == seen)
        {
            const auto held = maintenance_->holds(family);
            if (!held || (held->count() == 0 && !silent))
                break; // an event said so
            if (stop != nullptr && stop->load(std::memory_order_relaxed))
                return given_up();
            if (at_most && at_most->count() <= 0)
                return {};
            if (untold.count() <= 0)
            {
                watch_->heard({ .file = file, .from = BytesFrom::server, .pace = {}, .wait = left });
                untold = told_every;
            }
            const auto time = std::min({ nap, left, at_most.value_or(nap) });
            if (!watch_->pause(time))
                return given_up();
            left -= time;
            untold -= time;
            if (at_most)
                *at_most -= time;
        }
        const auto entered = enter(family, seen);
        if (entered)
            return {};
        const Error& now     = entered.error();
        const Category about = now.category();
        silent               = now.code() != Code::maintenance;
        if (!silent)
            error = now;
        else if (about != Category::transport && about != Category::invalid_response
            && (about != Category::protocol || (now.status() < 500 && now.status() != 429)))
            return entered; // another key than the pinned one, a token refused
    }
    return std::unexpected(error);
}

} // namespace lantern
