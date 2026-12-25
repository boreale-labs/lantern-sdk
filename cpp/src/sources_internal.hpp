// What reading from a file's sources shares between sources.cpp, which decides,
// and sourced_reads.cpp, which asks. Not installed.
#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>

#include <lantern/sources.hpp>
#include <lantern/transport.hpp>

namespace lantern
{

// Annex B.19: what a request asks of a mirror, unless less is left; what it
// asks to measure one; the least file it measures them for.
inline constexpr std::uint64_t source_range         = std::uint64_t { 64 } << 20U;
inline constexpr std::uint64_t source_measure       = std::uint64_t { 4 } << 20U;
inline constexpr std::uint64_t source_measured_from = 100'000'000;
// A source silent for this long is left, as one slower than `source_slowest`,
// or than half the rate it had, for as long.
inline constexpr std::chrono::seconds source_silence { 10 };
inline constexpr std::uint64_t source_slowest = std::uint64_t { 32 } << 10U;
// The most a source that asks to come back later is waited for, without a byte.
inline constexpr std::chrono::seconds source_patience { 600 };
// A grant is asked for again this many seconds before it expires.
inline constexpr std::int64_t grant_renewal = 60;

// Who is asked for the next bytes.
struct FileSources::Ask
{
    using allocator_type = Allocator;

    String url;
    String grant;
    std::optional<Digest> spki;
    bool server = false;
    bool named  = false; // by a grant, not a public mirror of the document
    bool trial  = false;
    // The rate it had, 0 when not known
    std::uint64_t rate = 0;
    // The server, while a source is passed by: not for all the rest of the file
    bool meanwhile = false;
    // The server, which asked to come back later: the time to wait, and what it said
    std::chrono::milliseconds wait { 0 };
    // In how long the first source passed by may be asked, when `meanwhile`
    std::chrono::milliseconds passed { 0 };
    std::optional<Pace> pace;

    explicit Ask(const allocator_type& allocator = {})
        : url(allocator)
        , grant(allocator)
    {
    }
    Ask(const Ask& other, const allocator_type& allocator)
        : url(other.url, allocator)
        , grant(other.grant, allocator)
        , spki(other.spki)
        , server(other.server)
        , named(other.named)
        , trial(other.trial)
        , rate(other.rate)
        , meanwhile(other.meanwhile)
        , wait(other.wait)
        , passed(other.passed)
        , pace(other.pace)
    {
    }
    Ask(Ask&& other, const allocator_type& allocator)
        : url(std::move(other.url), allocator)
        , grant(std::move(other.grant), allocator)
        , spki(other.spki)
        , server(other.server)
        , named(other.named)
        , trial(other.trial)
        , rate(other.rate)
        , meanwhile(other.meanwhile)
        , wait(other.wait)
        , passed(other.passed)
        , pace(other.pace)
    {
    }
    Ask(const Ask&)            = default;
    Ask(Ask&&) noexcept        = default;
    Ask& operator=(const Ask&) = default;
    Ask& operator=(Ask&&)      = default;
    ~Ask()                     = default;
};

// A source or a public mirror, and whether it may still be asked.
struct FileSources::Place
{
    using allocator_type = Allocator;

    String url;
    String load;
    std::optional<Digest> spki;
    bool named   = false;
    bool left    = false; // it failed: nothing more of this file from it
    bool refused = false; // it answered 403 once: a new grant was asked for
    detail::Later later; // passed by until then

    explicit Place(const allocator_type& allocator = {})
        : url(allocator)
        , load(allocator)
    {
    }
    Place(const Place& other, const allocator_type& allocator)
        : url(other.url, allocator)
        , load(other.load, allocator)
        , spki(other.spki)
        , named(other.named)
        , left(other.left)
        , refused(other.refused)
        , later(other.later)
    {
    }
    Place(Place&& other, const allocator_type& allocator)
        : url(std::move(other.url), allocator)
        , load(std::move(other.load), allocator)
        , spki(other.spki)
        , named(other.named)
        , left(other.left)
        , refused(other.refused)
        , later(other.later)
    {
    }
    Place(const Place&)            = default;
    Place(Place&&) noexcept        = default;
    Place& operator=(const Place&) = default;
    Place& operator=(Place&&)      = default;
    ~Place()                       = default;
};

// One of the first sources, while they are measured (L-19.7-20).
struct FileSources::Trial
{
    using allocator_type = Allocator;

    String url;
    String load;
    bool asked = false;
    bool done  = false;

    explicit Trial(const allocator_type& allocator = {})
        : url(allocator)
        , load(allocator)
    {
    }
    Trial(const Trial& other, const allocator_type& allocator)
        : url(other.url, allocator)
        , load(other.load, allocator)
        , asked(other.asked)
        , done(other.done)
    {
    }
    Trial(Trial&& other, const allocator_type& allocator)
        : url(std::move(other.url), allocator)
        , load(std::move(other.load), allocator)
        , asked(other.asked)
        , done(other.done)
    {
    }
    Trial(const Trial&)            = default;
    Trial(Trial&&) noexcept        = default;
    Trial& operator=(const Trial&) = default;
    Trial& operator=(Trial&&)      = default;
    ~Trial()                       = default;
};

namespace detail
{

// The chunks of `index` that hold `range` (FileSources::chunks_of()).
inline FileSources::Chunks chunks_in(const ChunkIndex& index, const ByteRange& range) noexcept
{
    FileSources::Chunks found;
    if (range.first > range.last || range.last >= index.size)
        return found;
    std::uint64_t offset = 0;
    for (std::size_t i = 0; i < index.chunks.size() && offset <= range.last; ++i)
    {
        offset += index.chunks[i].length;
        if (offset <= range.first)
            ++found.first;
        else
            ++found.count;
    }
    return found;
}

// Bytes per second.
inline std::uint64_t rate_of(std::uint64_t bytes, std::chrono::nanoseconds waited) noexcept
{
    const auto micros
        = std::max<std::int64_t>(std::chrono::duration_cast<std::chrono::microseconds>(waited).count(), 1);
    return bytes * 1'000'000 / static_cast<std::uint64_t>(micros);
}

} // namespace detail

// L-19.7-6: a source's `spki`, on the very connection the grant then takes.
class SpkiCheck final : public ConnectionCheck
{
  public:
    explicit SpkiCheck(const Digest& spki) noexcept
        : spki_(spki)
    {
    }
    [[nodiscard]] bool accept(std::span<const std::uint8_t> spki_der) override
    {
        return same_digest(Sha256::of(std::as_bytes(spki_der)), spki_);
    }

  private:
    Digest spki_;
};

} // namespace lantern
