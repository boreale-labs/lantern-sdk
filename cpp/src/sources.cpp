// The sources of a grant (SPEC.md § 19.7): what a client decides about them.
#include <lantern/sources.hpp>

#include <algorithm>
#include <array>
#include <charconv>

#include <lantern/peers.hpp>
#include <lantern/url.hpp>

#include "sources_internal.hpp"

namespace lantern
{

namespace
{

constexpr std::size_t max_remembered = 64;

// A mirror is its scheme, host and port, whatever file is asked of it.
String origin_of(std::string_view url, Allocator allocator)
{
    String origin(allocator);
    const auto parts = split_url(url);
    if (!parts)
        return origin;
    std::array<char, 6> port {};
    auto* const end = std::to_chars(port.data(), port.data() + port.size(), parts->port).ptr;
    origin.reserve(parts->scheme.size() + parts->host.size() + 9);
    origin.append(parts->scheme);
    origin.append("://");
    origin.append(parts->host);
    origin.push_back(':');
    origin.append(port.data(), end);
    return origin;
}

} // namespace

bool source_usable(const GrantSource& source) noexcept
{
    const auto parts = split_url(source.url);
    return parts && check_untrusted_scheme(*parts) && (!source.spki || parts->scheme == "https");
}

bool source_trusted(const GrantSource& source, const std::optional<Digest>& presented, bool vouched) noexcept
{
    const auto parts = split_url(source.url);
    if (!parts)
        return false;
    if (parts->scheme == "http")
        return true;
    return source.spki ? presented && same_digest(*presented, *source.spki) : vouched;
}

AfterSource after_source(std::optional<std::uint16_t> status, bool intact) noexcept
{
    if (status == 200 || status == 206)
        return intact ? AfterSource::keep : AfterSource::drop;
    return status == 403 ? AfterSource::grant : AfterSource::next;
}

std::optional<std::size_t> choose_source(
    std::span<const std::string_view> loads, std::span<const std::optional<std::uint64_t>> rates) noexcept
{
    const std::size_t count = std::min(rates.size(), measured_sources);
    std::optional<std::size_t> first;
    std::optional<std::size_t> best;
    std::uint64_t first_rate = 0;
    std::uint64_t best_rate  = 0;
    for (std::size_t i = 0; i < count; ++i)
    {
        const std::optional<std::uint64_t>& rate = rates[i];
        if (!rate)
            continue;
        if (!first)
        {
            first      = i;
            first_rate = *rate;
        }
        else if (*rate / 2 >= first_rate && (i >= loads.size() || loads[i] != "high")
            && (!best || *rate > best_rate))
        {
            best      = i;
            best_rate = *rate;
        }
    }
    return best ? best : first;
}

const SourceMemory::Mirror* SourceMemory::find(std::string_view url) const
{
    const String origin = origin_of(url, mirrors_.get_allocator());
    const auto at       = std::ranges::find(mirrors_, origin, &Mirror::origin);
    return at == mirrors_.end() ? nullptr : &*at;
}

SourceMemory::Mirror& SourceMemory::entry(std::string_view url)
{
    String origin = origin_of(url, mirrors_.get_allocator());
    auto at       = std::ranges::find(mirrors_, origin, &Mirror::origin);
    if (at == mirrors_.end())
    {
        if (mirrors_.size() >= max_remembered)
            mirrors_.erase(std::ranges::min_element(mirrors_, {}, &Mirror::used));
        mirrors_.emplace_back().origin = std::move(origin);
        at                             = mirrors_.end() - 1;
    }
    at->used = now();
    return *at;
}

void SourceMemory::lied(std::string_view url)
{
    const std::scoped_lock lock(mutex_);
    entry(url).lied = now();
}

bool SourceMemory::banned(std::string_view url) const
{
    const std::scoped_lock lock(mutex_);
    const Mirror* mirror = find(url);
    return mirror != nullptr && mirror->lied && now() - *mirror->lied < liar_time;
}

void SourceMemory::measured(std::string_view url, std::uint64_t rate)
{
    const std::scoped_lock lock(mutex_);
    Mirror& mirror  = entry(url);
    mirror.measured = now();
    mirror.rate     = rate;
}

std::optional<std::uint64_t> SourceMemory::rate(std::string_view url) const
{
    const std::scoped_lock lock(mutex_);
    const Mirror* mirror = find(url);
    if (mirror == nullptr || !mirror->measured || now() - *mirror->measured >= liar_time)
        return std::nullopt;
    return mirror->rate;
}

FileSources::FileSources(SourceMemory& memory, const DownloadTarget& target, Allocator allocator)
    : allocator_(allocator)
    , memory_(&memory)
    , url_(target.url, allocator)
    , target_(target)
    , grant_(allocator)
    , places_(allocator)
    , trials_(allocator)
    , current_(allocator)
{
    target_.url = url_;
}

FileSources::~FileSources() = default;

void FileSources::add_mirrors(std::span<const Mirror> mirrors)
{
    const std::scoped_lock lock(mutex_);
    for (const Mirror& mirror : mirrors.first(std::min(mirrors.size(), sources_limit)))
    {
        const auto parts = split_url(mirror.url);
        if (!parts || !check_untrusted_scheme(*parts) || find(mirror.url) != nullptr)
            continue;
        places_.emplace_back().url = mirror.url;
    }
}

DownloadTarget FileSources::target() const noexcept
{
    return target_;
}

std::uint64_t FileSources::offset_of(std::size_t number) const noexcept
{
    if (!index_)
        return 0;
    std::uint64_t offset = 0;
    for (const IndexedChunk& chunk : std::span(index_->chunks).first(std::min(number, index_->chunks.size())))
        offset += chunk.length;
    return offset;
}

FileSources::Chunks FileSources::chunks_of(const ByteRange& range) const noexcept
{
    Chunks found;
    if (!index_ || range.first > range.last || range.last >= index_->size)
        return found;
    std::uint64_t offset = 0;
    for (std::size_t i = 0; i < index_->chunks.size() && offset <= range.last; ++i)
    {
        offset += index_->chunks[i].length;
        if (offset <= range.first)
            ++found.first;
        else
            ++found.count;
    }
    return found;
}

std::size_t FileSources::left() const
{
    const std::scoped_lock lock(mutex_);
    return static_cast<std::size_t>(
        std::ranges::count_if(places_, [this](const Place& place) { return open(place); }));
}

FileSources::Read FileSources::read() const
{
    const std::scoped_lock lock(mutex_);
    return read_;
}

bool FileSources::open(const Place& place) const
{
    return !place.left && place.later.left(memory_->now()).count() == 0
        && (!place.named || (!grant_.empty() && !memory_->banned(place.url)));
}

const FileSources::Place* FileSources::find(std::string_view url) const
{
    const auto at = std::ranges::find(places_, url, &Place::url);
    return at == places_.end() ? nullptr : &*at;
}

// The answer to a grant, or to one asked for again, whose sources now count
// (L-19.7-12); nothing when the server gave none: its sources are passed by.
void FileSources::granted(std::optional<Grant> grant, std::int64_t expires, std::int64_t now)
{
    const std::scoped_lock lock(mutex_);
    due_      = false;
    withheld_ = false;
    grant_.clear();
    Vector<Place> before(std::move(places_), allocator_);
    places_.clear();
    if (grant)
    {
        grant_    = grant->grant;
        expires_  = expires;
        renew_at_ = expires - std::min(grant_renewal, (expires - now) / 4);
        for (const GrantSource& source :
            std::span(grant->sources).first(std::min(grant->sources.size(), sources_limit)))
        {
            if (!source_usable(source) || find(source.url) != nullptr)
                continue;
            Place& place = places_.emplace_back();
            place.url    = source.url;
            place.load   = source.load;
            place.spki   = source.spki;
            place.named  = true;
            // One left for this file stays left
            const auto known = std::ranges::find(before, source.url, &Place::url);
            if (known != before.end() && known->named)
            {
                place.left    = known->left;
                place.refused = known->refused;
                place.later   = known->later;
            }
        }
    }
    for (Place& place : before)
        if (!place.named && find(place.url) == nullptr)
            places_.push_back(std::move(place));
}

// The server gives none while it is in maintenance: the one it gave is used for as long as it lasts, and
// another is asked for before each request, which the client holds back until it is over (§ 4.4).
void FileSources::withheld(std::int64_t now)
{
    const std::scoped_lock lock(mutex_);
    withheld_ = true;
    if (due_ || now >= expires_)
        grant_.clear();
    due_ = false;
}

bool FileSources::needs_grant(std::int64_t now) const
{
    const std::scoped_lock lock(mutex_);
    if (withheld_)
        return true;
    return !grant_.empty() && (due_ || now >= renew_at_)
        && std::ranges::any_of(places_, [this](const Place& place) { return place.named && open(place); });
}

// L-19.7-20: the first of the grant's sources, three at most, before one is
// kept; those whose rate is known from another file of the hour are not asked.
void FileSources::measure()
{
    const std::scoped_lock lock(mutex_);
    trials_.clear();
    for (const Place& place : places_)
    {
        if (!place.named || !open(place) || trials_.size() == measured_sources)
            continue;
        Trial& trial = trials_.emplace_back();
        trial.url    = place.url;
        trial.load   = place.load;
        trial.asked = trial.done = memory_->rate(place.url).has_value();
    }
    if (trials_.size() < 2)
        trials_.clear();
    else
        tried({});
}

// A source was measured, or failed: once each was, the one to keep (L-19.7-21).
void FileSources::tried(std::string_view url)
{
    for (Trial& trial : trials_)
        if (trial.url == url)
            trial.asked = trial.done = true;
    if (trials_.empty() || !std::ranges::all_of(trials_, &Trial::done))
        return;
    std::array<std::string_view, measured_sources> loads {};
    std::array<std::optional<std::uint64_t>, measured_sources> rates {};
    for (std::size_t i = 0; i < trials_.size(); ++i)
    {
        const Place* place = find(trials_[i].url);
        loads[i]           = trials_[i].load;
        if (place != nullptr && open(*place))
            rates[i] = memory_->rate(trials_[i].url);
    }
    if (const auto chosen = choose_source(loads, std::span(rates).first(trials_.size())))
        current_ = trials_[*chosen].url;
    trials_.clear();
}

FileSources::Ask FileSources::next()
{
    const std::scoped_lock lock(mutex_);
    Ask ask(allocator_);
    const Place* place = nullptr;
    for (std::size_t i = 0; i < trials_.size() && place == nullptr; ++i)
    {
        if (trials_[i].asked)
            continue;
        const Place* found = find(trials_[i].url);
        if (found != nullptr && open(*found))
        {
            trials_[i].asked = true;
            ask.trial        = true;
            place            = found;
        }
        else
        {
            tried(String(trials_[i].url, allocator_));
        }
    }
    if (place == nullptr)
    {
        place = find(current_);
        if (place == nullptr || !open(*place))
        {
            const auto at = std::ranges::find_if(places_, [this](const Place& found) { return open(found); });
            place         = at == places_.end() ? nullptr : &*at;
            if (place != nullptr)
                current_ = place->url;
        }
    }
    if (place == nullptr)
    {
        ask.server     = true;
        const auto now = memory_->now();
        ask.wait       = server_.left(now);
        ask.pace       = server_.pace;
        for (const Place& passed : places_)
        {
            const auto left = passed.left ? std::chrono::milliseconds(0) : passed.later.left(now);
            if (left.count() == 0)
                continue;
            ask.passed    = ask.meanwhile ? std::min(ask.passed, left) : left;
            ask.meanwhile = true;
            ask.wait      = std::min(ask.wait, left);
        }
        return ask;
    }
    const bool trial = ask.trial;
    ask              = ask_of(*place);
    ask.trial        = trial;
    return ask;
}

FileSources::Ask FileSources::ask_of(const Place& place) const
{
    Ask ask(allocator_);
    ask.url   = place.url;
    ask.spki  = place.spki;
    ask.named = place.named;
    if (place.named)
        ask.grant = grant_;
    ask.rate = memory_->rate(place.url).value_or(0);
    return ask;
}

Vector<FileSources::Ask> FileSources::asks() const
{
    const std::scoped_lock lock(mutex_);
    Vector<Ask> out(allocator_);
    for (const Place& place : places_)
        if (open(place))
            out.push_back(ask_of(place));
    return out;
}

void FileSources::counted(const Ask& ask, std::uint64_t bytes)
{
    const std::scoped_lock lock(mutex_);
    (ask.server ? read_.from_server : read_.from_sources) += bytes;
}

// A range came whole and right, `waited` spent waiting for its `bytes`.
void FileSources::served(const Ask& ask, std::uint64_t bytes, std::chrono::nanoseconds waited, bool last)
{
    {
        const std::scoped_lock lock(mutex_);
        const auto place = std::ranges::find(places_, ask.url, &Place::url);
        if (ask.server)
            server_ = {};
        else if (place != places_.end())
            place->later = {};
    }
    if (ask.server)
        return;
    if (bytes >= source_measure || last)
    {
        const auto micros = std::max<std::int64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(waited).count(), 1);
        memory_->measured(ask.url, bytes * 1'000'000 / static_cast<std::uint64_t>(micros));
    }
    if (ask.trial)
    {
        const std::scoped_lock lock(mutex_);
        tried(ask.url);
    }
}

bool FileSources::may_change() const
{
    const std::scoped_lock lock(mutex_);
    return !changed_ || memory_->now() - *changed_ >= change_time;
}

// L-19.7-9 to L-19.7-11: nothing more of this file from a source that failed,
// and of any other for an hour when it gave other bytes; a 403 first asks for
// another grant, once.
void FileSources::failed(const Ask& ask, const Error& error, bool slow, const std::optional<Pace>& pace)
{
    const bool liar = error.category() == Category::integrity;
    if (liar && ask.named)
        memory_->lied(ask.url);
    const std::scoped_lock lock(mutex_);
    const auto place = std::ranges::find(places_, ask.url, &Place::url);
    if (place != places_.end())
    {
        const bool grant = !liar && ask.named && after_source(error.status(), false) == AfterSource::grant;
        // Refused a grant that was replaced meanwhile: asked again with the new one
        if (grant && ask.grant != grant_)
            return;
        if (grant && !place->refused)
        {
            place->refused = true;
            due_           = true;
        }
        else if (!place->later.asked(error, pace, memory_->now(), source_patience))
        {
            place->left = true;
        }
    }
    if (slow)
        changed_ = memory_->now();
    if (ask.trial)
        tried(ask.url);
}

bool FileSources::server_later(
    const Error& error, const std::optional<Pace>& pace, std::chrono::seconds at_most)
{
    const std::scoped_lock lock(mutex_);
    return server_.asked(error, pace, memory_->now(), at_most);
}

} // namespace lantern
