// What a client decides of a file whose server may be away (SPEC.md § 27.6):
// the server first, then the mirrors of its permit, then the consoles nearby
// that the server vouches for, and the server again as soon as it answers.
#include <lantern/nearby.hpp>

#include <algorithm>
#include <chrono>
#include <utility>

#include <lantern/url.hpp>

#include "nearby_internal.hpp"

namespace lantern
{

namespace
{

constexpr std::string_view blob_route = "/v1/blobs/sha256/";
// A try of the server takes a tenth of the time at most
constexpr int server_share = 10;

// HTTPS alone, or loopback, for tests (L-27.4-9).
bool safe_mirror(std::string_view url) noexcept
{
    const auto parts = split_url(url);
    return parts && (parts->scheme == "https" || is_loopback_host(parts->host));
}

} // namespace

NearbyFile::NearbyFile(SourceMemory& memory, const DownloadTarget& target, const KeptPermit* kept,
    std::span<const PeerEndpoint> peers, std::int64_t now, Allocator allocator, bool link)
    : allocator_(allocator)
    , memory_(&memory)
    , url_(target.url, allocator)
    , target_(target)
    , holders_(allocator)
    , current_(allocator)
{
    target_.url = url_;
    if (kept == nullptr || !kept->good(now) || !kept->lists(target.sha256))
        return;
    kept_          = kept;
    const auto hex = to_hex(target.sha256);
    for (const OfflineMirror& mirror :
        std::span(kept->mirrors).first(std::min(kept->mirrors.size(), offline_mirrors_limit)))
    {
        if (!safe_mirror(mirror.url))
            continue;
        String url(mirror.url, allocator_);
        url.append(blob_route);
        url.append(hex.data(), hex.size());
        if (find(url) != nullptr)
            continue;
        Holder& holder = holders_.emplace_back();
        holder.url     = url;
        holder.base    = mirror.url;
        holder.spki    = mirror.spki;
    }
    if (!kept->peers)
        return;
    // Over HTTPS alone (L-27.5-7), and those that say who they are; those of a link between two devices
    // only once its user opened one (L-19.8-3)
    std::size_t near = 0;
    for (const PeerEndpoint& peer : peers)
    {
        if (near == nearby_candidates)
            break;
        if (!peer.tls || !is_peer_uid(peer.uid)
            || !(is_private_host(peer.host) || (link && is_link_host(peer.host))))
            continue;
        const auto url = peer_blob_url(peer, target.sha256, allocator_, link);
        if (!url || find(*url) != nullptr)
            continue;
        ++near;
        Holder& holder = holders_.emplace_back();
        holder.url     = *url;
        holder.base    = std::string_view(*url).substr(0, url->size() - blob_route.size() - hex.size());
        holder.peer    = peer.uid;
    }
}

NearbyFile::~NearbyFile() = default;

std::uint64_t NearbyFile::offset_of(std::size_t number) const noexcept
{
    if (!index_)
        return 0;
    std::uint64_t offset = 0;
    for (const IndexedChunk& chunk : std::span(index_->chunks).first(std::min(number, index_->chunks.size())))
        offset += chunk.length;
    return offset;
}

FileSources::Chunks NearbyFile::chunks_of(const ByteRange& range) const noexcept
{
    return index_ ? detail::chunks_in(*index_, range) : FileSources::Chunks {};
}

std::size_t NearbyFile::left() const
{
    const std::scoped_lock lock(mutex_);
    return open().size();
}

bool NearbyFile::away() const
{
    const std::scoped_lock lock(mutex_);
    return away_;
}

NearbyFile::Read NearbyFile::read() const
{
    const std::scoped_lock lock(mutex_);
    return read_;
}

// The lock held, as for each of the private ones that take a Holder.
NearbyFile::Holder* NearbyFile::find(std::string_view url)
{
    const auto at
        = std::ranges::find(holders_, url, [](const Holder& one) { return std::string_view(one.url); });
    return at == holders_.end() ? nullptr : &*at;
}

Vector<const NearbyFile::Holder*> NearbyFile::open() const
{
    // While two consoles that were vouched for give, no other is asked for its card (L-19.5-2)
    const bool full = std::cmp_greater_equal(std::ranges::count_if(holders_, [](const Holder& one)
                                                 { return one.met && !one.left && !one.peer.empty(); }),
        nearby_vouched);
    Vector<const Holder*> out(allocator_);
    for (const Holder& one : holders_)
        if (!one.left && (one.met || one.peer.empty() || !full) && !memory_->banned(one.url))
            out.push_back(&one);
    std::ranges::stable_sort(out, {}, [](const Holder* one) { return one->slow; });
    return out;
}

void NearbyFile::describe(Turn& turn, const Holder& holder) const
{
    turn.ask.url   = holder.url;
    turn.ask.spki  = holder.spki;
    turn.ask.named = true;
    turn.ask.rate  = memory_->rate(holder.url).value_or(0);
    turn.base      = holder.base;
    turn.peer      = holder.peer;
    turn.met       = holder.met;
    turn.presented = holder.presented;
    turn.offset    = holder.offset;
}

Vector<NearbyFile::Turn> NearbyFile::turns() const
{
    const std::scoped_lock lock(mutex_);
    Vector<Turn> out(allocator_);
    for (const Holder* one : open())
        describe(out.emplace_back(), *one);
    return out;
}

// The server first (L-27.6-1), and again a minute after it failed; meanwhile a
// holder, the same for as long as it serves.
NearbyFile::Turn NearbyFile::next()
{
    const std::scoped_lock lock(mutex_);
    Turn turn(allocator_);
    const auto now   = memory_->now();
    const auto found = open();
    if (found.empty() || !server_at_ || now >= *server_at_)
    {
        turn.ask.server = true;
        turn.ask.wait   = server_.left(now);
        turn.ask.pace   = server_.pace;
        turn.asked      = now;
        return turn;
    }
    const auto free   = [&](const Holder* one) { return one->later.left(now).count() == 0; };
    const Holder* one = nullptr;
    for (const Holder* each : found)
        if (free(each) && (one == nullptr || each->url == current_))
            one = each;
    if (one == nullptr)
        one = *std::ranges::min_element(found, {}, [&](const Holder* each) { return each->later.left(now); });
    current_ = one->url;
    describe(turn, *one);
    // Never past the time to try the server again
    turn.ask.wait
        = std::min(one->later.left(now), std::chrono::ceil<std::chrono::milliseconds>(*server_at_ - now));
    turn.ask.pace = one->later.pace;
    return turn;
}

bool NearbyFile::may_meet(Turn& turn) const
{
    const std::scoped_lock lock(mutex_);
    for (const Holder* one : open())
    {
        if (one->url != turn.ask.url)
            continue;
        describe(turn, *one);
        return true;
    }
    return false;
}

void NearbyFile::met(Turn& turn, const std::optional<Digest>& presented)
{
    turn.met       = true;
    turn.presented = presented;
    const std::scoped_lock lock(mutex_);
    if (Holder* one = find(turn.ask.url); one != nullptr)
    {
        one->met       = true;
        one->presented = presented;
    }
}

void NearbyFile::set_clock(Turn& turn, std::int64_t offset)
{
    turn.offset = offset;
    const std::scoped_lock lock(mutex_);
    if (Holder* one = find(turn.ask.url); one != nullptr)
        one->offset = offset;
}

void NearbyFile::forget_holders()
{
    const std::scoped_lock lock(mutex_);
    holders_.clear();
}

void NearbyFile::counted(const Turn& turn, std::uint64_t bytes)
{
    const std::scoped_lock lock(mutex_);
    if (turn.ask.server)
        read_.from_server += bytes;
    else if (turn.peer.empty())
        read_.from_mirrors += bytes;
    else
        read_.from_peers += bytes;
}

void NearbyFile::served(const Turn& turn, std::uint64_t bytes, std::chrono::nanoseconds waited, bool last)
{
    if (turn.ask.server)
    {
        server_answered();
        return;
    }
    {
        const std::scoped_lock lock(mutex_);
        if (Holder* one = find(turn.ask.url); one != nullptr)
            one->later = {};
    }
    if (bytes >= source_measure || last)
        memory_->measured(turn.ask.url, detail::rate_of(bytes, waited));
}

// A slow holder is left for another, or to try the server again, less and less
// often: what is cut is asked again. Else it is better than none, unless it
// hardly gives anything.
bool NearbyFile::leaves(std::uint64_t rate, std::uint64_t best) const
{
    if (rate < nearby_stalled)
        return true;
    const std::scoped_lock lock(mutex_);
    const auto now        = memory_->now();
    const bool may_change = !changed_ || now - *changed_ >= change_time;
    if (rate >= source_slowest && (rate >= best / 2 || !may_change))
        return false;
    const auto again = nearby_server_every * ((1U << std::min(cuts_, 10U)) - 1U);
    return open().size() > 1 || !server_at_ || now >= *server_at_ + again;
}

std::uint64_t NearbyFile::longest(const Turn& turn)
{
    const auto minute = static_cast<std::uint64_t>(nearby_server_every.count());
    return std::clamp(std::min(turn.ask.rate, source_range) * minute, source_measure, source_range);
}

// What comes after a holder failed: another one, the same later, or none.
void NearbyFile::failed(const Turn& turn, const Error& error, std::optional<std::uint64_t> slow,
    const std::optional<Pace>& pace, std::chrono::seconds patience)
{
    const bool liar = error.category() == Category::integrity;
    if (liar)
        memory_->lied(turn.ask.url);
    const std::scoped_lock lock(mutex_);
    Holder* one = find(turn.ask.url);
    if (one == nullptr)
        return;
    const auto now = memory_->now();
    if (!liar && slow && *slow >= nearby_stalled)
    {
        if (open().size() == 1)
            ++cuts_;
        changed_ = now;
        current_.clear();
        one->slow = 1 + std::ranges::max(holders_, {}, &Holder::slow).slow;
        return;
    }
    if (liar || !one->later.asked(error, pace, now, patience))
        one->left = true;
}

bool NearbyFile::server_failed(const Turn& turn, const Error& error)
{
    const auto status = error.status() == 0 ? std::nullopt : std::optional(error.status());
    // One that shows another key than its own is not away: its error is said
    if (status ? without_server(status, error.code_text()) != WithoutServer::permit
               : error.category() != Category::transport)
        return false;
    const std::scoped_lock lock(mutex_);
    const auto now = memory_->now();
    away_          = true;
    server_at_     = now
        + std::max<SourceMemory::Time::duration>(nearby_server_every, server_share * (now - turn.asked));
    return !open().empty();
}

void NearbyFile::server_answered()
{
    const std::scoped_lock lock(mutex_);
    server_ = {};
    server_at_.reset();
    away_ = false;
    cuts_ = 0;
}

bool NearbyFile::server_later(
    const Error& error, const std::optional<Pace>& pace, std::chrono::seconds at_most)
{
    const std::scoped_lock lock(mutex_);
    return server_.asked(error, pace, memory_->now(), at_most);
}

} // namespace lantern
