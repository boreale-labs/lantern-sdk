// A file read while its server may be away (SPEC.md § 27.6): the server first;
// when it cannot be reached, is silent for 10 seconds or answers 5xx, the
// mirrors of a permit, then two consoles nearby at most that the server vouches
// for; and the server again, tried each minute, as soon as it answers.
//
// A holder is trusted for nothing: the file, its size, its SHA-256 and its
// chunks are those of the document the client kept of its server (L-27.6-4,
// L-27.6-7). It is sent the permit once its connection was checked, signed for
// the certificate that this connection shows, and nothing else.
//
//     SourceMemory memory; // one per server, kept as long as the app runs
//     NearbyFile file(memory, target, &kept, peers);
//     client.find_index(file, app.chunks ? &*app.chunks : nullptr);
//     client.download_without_server(file, state, sink); // the whole file, or
//     client.read_chunks(file, first, count, sink); // chunks of it, checked
//
// An error is the server's own: erase the permit when offline_erases() says so.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/chunks.hpp>
#include <lantern/download.hpp>
#include <lantern/offline.hpp>
#include <lantern/peers.hpp>
#include <lantern/sources.hpp>

namespace lantern
{

// The server is tried again after this long at the earliest, or after ten
// times what the last try took: a server that lets a client wait does not slow
// the file by more than a tenth.
inline constexpr std::chrono::seconds nearby_server_every { 60 };
// The consoles asked for their card, of which two at most give the file at a
// time (L-19.5-2): one that has not the file, or lied, leaves its place.
inline constexpr std::size_t nearby_candidates = 8;
inline constexpr std::size_t nearby_vouched    = 2;

// One file, its permit, and who may be asked for it. Several clients of the
// same server, each on its thread, may read from the same one.
class NearbyFile
{
  public:
    // `target.url` is copied; `target.min_system`, `memory` and `kept` must
    // outlive it. `kept` null, past its end or without this file leaves the
    // server alone. `peers` are the consoles found on the network
    // (peer_serves() says which take this server's grants): those that speak
    // HTTPS and say their uid may be asked, when the server lets consoles give.
    // `now` is the server's time (Client::server_time()). `link`: the user
    // opened or joined a link between two devices (§ 19.8), whose consoles
    // (169.254.0.0/16) may then be asked too; off unless the app says so
    // (L-19.8-3).
    NearbyFile(SourceMemory& memory, const DownloadTarget& target, const KeptPermit* kept,
        std::span<const PeerEndpoint> peers, std::int64_t now, Allocator allocator = {}, bool link = false);
    NearbyFile(const NearbyFile&)            = delete;
    NearbyFile& operator=(const NearbyFile&) = delete;
    NearbyFile(NearbyFile&&)                 = delete;
    NearbyFile& operator=(NearbyFile&&)      = delete;
    ~NearbyFile();

    [[nodiscard]] DownloadTarget target() const noexcept { return target_; }
    // The chunk index, checked against the server's document whoever gave it;
    // null when nobody gave a usable one.
    [[nodiscard]] const ChunkIndex* index() const noexcept { return index_ ? &*index_ : nullptr; }
    [[nodiscard]] std::uint64_t offset_of(std::size_t number) const noexcept;
    [[nodiscard]] FileSources::Chunks chunks_of(const ByteRange& range) const noexcept;

    // The holders that may still be asked.
    [[nodiscard]] std::size_t left() const;
    // Whether the server was away the last time it was asked.
    [[nodiscard]] bool away() const;
    struct Read
    {
        std::uint64_t from_mirrors = 0;
        std::uint64_t from_peers   = 0;
        std::uint64_t from_server  = 0;
    };
    // What came so far, once checked (or as it came, without an index).
    [[nodiscard]] Read read() const;

  private:
    friend class Client;
    struct Holder;
    struct Turn;

    [[nodiscard]] Turn next();
    void describe(Turn& turn, const Holder& holder) const;
    // The holders that may be asked, in their order, the slow ones last.
    [[nodiscard]] Vector<const Holder*> open() const;
    [[nodiscard]] Holder* find(std::string_view url);
    // Every holder that may be asked, as a turn of its own.
    [[nodiscard]] Vector<Turn> turns() const;
    // Fills `turn` with what is known of its holder now; false for a console
    // beyond the two that may give the file.
    [[nodiscard]] bool may_meet(Turn& turn) const;
    void met(Turn& turn, const std::optional<Digest>& presented);
    void set_clock(Turn& turn, std::int64_t offset);
    // The server alone from now on.
    void forget_holders();
    void served(const Turn& turn, std::uint64_t bytes, std::chrono::nanoseconds waited, bool last);
    void counted(const Turn& turn, std::uint64_t bytes);
    [[nodiscard]] bool leaves(std::uint64_t rate, std::uint64_t best) const;
    // What a holder gives in about a minute, so that the server is tried in time.
    [[nodiscard]] static std::uint64_t longest(const Turn& turn);
    void failed(const Turn& turn, const Error& error, std::optional<std::uint64_t> slow,
        const std::optional<Pace>& pace, std::chrono::seconds patience);
    // Whether the server is away and a holder may be asked instead.
    [[nodiscard]] bool server_failed(const Turn& turn, const Error& error);
    void server_answered();
    [[nodiscard]] bool server_later(
        const Error& error, const std::optional<Pace>& pace, std::chrono::seconds at_most);

    Allocator allocator_;
    SourceMemory* memory_;
    String url_;
    DownloadTarget target_;
    const KeptPermit* kept_ = nullptr;
    std::optional<ChunkIndex> index_; // set before any read, then only read

    mutable std::mutex mutex_;
    std::mutex meeting_; // held while a holder is met
    Vector<Holder> holders_;
    String current_;
    std::optional<SourceMemory::Time> changed_;
    std::optional<SourceMemory::Time> server_at_; // not before
    unsigned cuts_ = 0; // how often the only holder left was cut to try the server
    bool away_     = false;
    detail::Later server_;
    Read read_;
};

} // namespace lantern
