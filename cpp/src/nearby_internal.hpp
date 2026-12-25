// What reading a file while its server is away shares between nearby.cpp, which
// decides, and nearby_reads.cpp, which asks. Not installed.
#pragma once

#include <chrono>
#include <cstdint>
#include <optional>

#include <lantern/nearby.hpp>
#include <lantern/transport.hpp>

#include "sources_internal.hpp"

namespace lantern
{

// Below these bytes per second a holder gives nothing worth waiting for, even
// alone.
inline constexpr std::uint64_t nearby_stalled = std::uint64_t { 1 } << 10U;

// Who is asked for the next bytes: the server (ask.server), or a holder.
struct NearbyFile::Turn
{
    using allocator_type = Allocator;

    // `url` the file's, `spki` what the server says of a mirror, `rate` what it
    // had, `wait` before it may be asked.
    FileSources::Ask ask;
    String base; // of a holder
    String peer; // the uid of a console, empty for a mirror
    bool met = false;
    std::optional<Digest> presented; // the certificate it showed then
    std::int64_t offset = 0; // of its clock, against the server's
    SourceMemory::Time asked {}; // when the server was

    explicit Turn(const allocator_type& allocator = {})
        : ask(allocator)
        , base(allocator)
        , peer(allocator)
    {
    }
    Turn(const Turn& other, const allocator_type& allocator)
        : ask(other.ask, allocator)
        , base(other.base, allocator)
        , peer(other.peer, allocator)
        , met(other.met)
        , presented(other.presented)
        , offset(other.offset)
        , asked(other.asked)
    {
    }
    Turn(Turn&& other, const allocator_type& allocator)
        : ask(std::move(other.ask), allocator)
        , base(std::move(other.base), allocator)
        , peer(std::move(other.peer), allocator)
        , met(other.met)
        , presented(other.presented)
        , offset(other.offset)
        , asked(other.asked)
    {
    }
    Turn(const Turn&)            = default;
    Turn(Turn&&) noexcept        = default;
    Turn& operator=(const Turn&) = default;
    Turn& operator=(Turn&&)      = default;
    ~Turn()                      = default;
};

// A holder that a permit may go to.
struct NearbyFile::Holder
{
    using allocator_type = Allocator;

    String url;
    String base;
    String peer;
    std::optional<Digest> spki;
    std::optional<Digest> presented;
    std::int64_t offset = 0;
    bool met            = false;
    bool left           = false; // nothing more of this file from it
    unsigned slow       = 0; // when it was left for its slowness: after the others
    detail::Later later;

    explicit Holder(const allocator_type& allocator = {})
        : url(allocator)
        , base(allocator)
        , peer(allocator)
    {
    }
    Holder(const Holder& other, const allocator_type& allocator)
        : url(other.url, allocator)
        , base(other.base, allocator)
        , peer(other.peer, allocator)
        , spki(other.spki)
        , presented(other.presented)
        , offset(other.offset)
        , met(other.met)
        , left(other.left)
        , slow(other.slow)
        , later(other.later)
    {
    }
    Holder(Holder&& other, const allocator_type& allocator)
        : url(std::move(other.url), allocator)
        , base(std::move(other.base), allocator)
        , peer(std::move(other.peer), allocator)
        , spki(other.spki)
        , presented(other.presented)
        , offset(other.offset)
        , met(other.met)
        , left(other.left)
        , slow(other.slow)
        , later(other.later)
    {
    }
    Holder(const Holder&)            = default;
    Holder(Holder&&) noexcept        = default;
    Holder& operator=(const Holder&) = default;
    Holder& operator=(Holder&&)      = default;
    ~Holder()                        = default;
};

} // namespace lantern
