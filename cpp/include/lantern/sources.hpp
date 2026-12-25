// The sources of a grant (SPEC.md § 19.7): mirrors a server names in the
// answer to a grant, which serve the file to the holder of that grant.
//
// A source is trusted for nothing. The size, the SHA-256 and the chunk index
// are the server's; a source gets the grant and nothing else of it, over a
// connection its `spki` or the CA store vouches for; each chunk is checked
// before it is handed on (§ 22.5); and the server is always the last source,
// so that a mirror that lies, stalls or lost the file costs time, never an
// error. One that asks to come back later (429, or 503 with Retry-After) is
// passed by until then, ten minutes at most, and tried again.
//
// What a client decides is here, without a network: which sources it may try,
// what it does of an answer, which one it takes when it measures several
// (vectors/sources.json). SourceMemory is what it learnt of the mirrors, and
// FileSources the state of one file's; Client (client.hpp) reads with them:
//
//     SourceMemory memory; // one per server, kept as long as the app runs
//     FileSources file(memory, target);
//     client.find_sources(file, app.chunks ? &*app.chunks : nullptr);
//     client.download_with_sources(file, state, sink); // the whole file, or
//     client.read_chunks(file, first, count, sink); // chunks of it, checked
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
#include <lantern/memory.hpp>
#include <lantern/sha256.hpp>
#include <lantern/transfers.hpp>
#include <lantern/types.hpp>

namespace lantern
{

class Client;

// § 13: the sources of a grant at most; § 19.7: those a client measures.
inline constexpr std::size_t sources_limit    = 8;
inline constexpr std::size_t measured_sources = 3;
// L-19.7-10: a source that lied is not tried for another file before this.
inline constexpr std::chrono::seconds liar_time { 3600 };
// L-19.7-22: a client leaves a source for its slowness once in this long.
inline constexpr std::chrono::seconds change_time { 60 };

// Whether a client may try `source` (L-19.7-5): the address of a mirror's
// form (§ 19.2), and an `spki` with HTTPS only. A Grant this library read
// holds none but those (L-19.7-5's others are skipped as it is read).
[[nodiscard]] bool source_usable(const GrantSource& source) noexcept;

// Whether the grant may go to `source` over this connection (L-19.7-6):
// `presented` is the SHA-256 of the SPKI of the certificate it shows, nothing
// over plain HTTP; `vouched` whether the CA store accepts it for that name.
// An `spki` stands in for the CA store; nobody is asked (L-19.7-18).
[[nodiscard]] bool source_trusted(
    const GrantSource& source, const std::optional<Digest>& presented, bool vouched) noexcept;

enum class AfterSource : std::uint8_t
{
    keep, // the bytes match
    drop, // they do not: neither them nor this source (L-19.7-9)
    grant, // 403: ask the server for a new grant, once
    next, // the next source, the server last (L-19.7-11)
};

// What a client does of a source's answer: `status` is nothing when it did
// not answer or stopped, `intact` whether what it sent matched its SHA-256.
[[nodiscard]] AfterSource after_source(std::optional<std::uint16_t> status, bool intact) noexcept;

// The place of the source a client that measures reads from (L-19.7-21):
// `rates` are the bytes per second of the first ones (three at most),
// nothing for one that failed, and `loads` what the server says of each. The
// first that answers, unless others are at least twice as fast and not under
// a high load: then the fastest. Nothing when all failed.
[[nodiscard]] std::optional<std::size_t> choose_source(
    std::span<const std::string_view> loads, std::span<const std::optional<std::uint64_t>> rates) noexcept;

// What a client learnt of its server's mirrors, for an hour, told to nobody:
// which one lied and how fast each was from here. Keep one per server, for
// every file and client of it: it may be used from several threads.
class SourceMemory
{
  public:
    using Time = std::chrono::steady_clock::time_point;

    // `allocator`'s resource must be safe to use from those threads.
    explicit SourceMemory(Allocator allocator = {})
        : mirrors_(allocator)
    {
    }
    SourceMemory(const SourceMemory&)            = delete;
    SourceMemory& operator=(const SourceMemory&) = delete;
    SourceMemory(SourceMemory&&)                 = delete;
    SourceMemory& operator=(SourceMemory&&)      = delete;
    virtual ~SourceMemory()                      = default;

    void lied(std::string_view url);
    [[nodiscard]] bool banned(std::string_view url) const;
    void measured(std::string_view url, std::uint64_t rate);
    // Bytes per second, nothing when not known within the hour.
    [[nodiscard]] std::optional<std::uint64_t> rate(std::string_view url) const;

    // The clock its hour, and the sources' speed, are counted with.
    [[nodiscard]] virtual Time now() const noexcept { return std::chrono::steady_clock::now(); }

  private:
    // A mirror is its scheme, host and port.
    struct Mirror
    {
        using allocator_type = Allocator;

        String origin;
        std::optional<Time> lied;
        std::optional<Time> measured;
        std::uint64_t rate = 0;
        Time used;

        explicit Mirror(const allocator_type& allocator = {})
            : origin(allocator)
        {
        }
        Mirror(const Mirror& other, const allocator_type& allocator)
            : origin(other.origin, allocator)
            , lied(other.lied)
            , measured(other.measured)
            , rate(other.rate)
            , used(other.used)
        {
        }
        Mirror(Mirror&& other, const allocator_type& allocator)
            : origin(std::move(other.origin), allocator)
            , lied(other.lied)
            , measured(other.measured)
            , rate(other.rate)
            , used(other.used)
        {
        }
        Mirror(const Mirror&)            = default;
        Mirror(Mirror&&) noexcept        = default;
        Mirror& operator=(const Mirror&) = default;
        Mirror& operator=(Mirror&&)      = default;
        ~Mirror()                        = default;
    };

    [[nodiscard]] const Mirror* find(std::string_view url) const;
    [[nodiscard]] Mirror& entry(std::string_view url);

    mutable std::mutex mutex_;
    Vector<Mirror> mirrors_;
};

// One file and where it is read: its grant, its index, the sources left and
// the one in use. Client::find_sources() fills it; then several clients of
// the same server, each on its thread, may read from the same one, and share
// what each learns.
class FileSources
{
  public:
    // `target.url` is copied; `target.min_system` and `memory` must outlive
    // it. `allocator`'s resource must be safe to use from those threads.
    FileSources(SourceMemory& memory, const DownloadTarget& target, Allocator allocator = {});
    FileSources(const FileSources&)            = delete;
    FileSources& operator=(const FileSources&) = delete;
    FileSources(FileSources&&)                 = delete;
    FileSources& operator=(FileSources&&)      = delete;
    ~FileSources();

    // The document's public mirrors (§ 19.2), tried after the grant's
    // sources: 8 at most, those of a mirror's form. Before any read.
    void add_mirrors(std::span<const Mirror> mirrors);

    [[nodiscard]] DownloadTarget target() const noexcept;
    // The server's chunk index, checked; null when the file has none usable.
    [[nodiscard]] const ChunkIndex* index() const noexcept { return index_ ? &*index_ : nullptr; }
    // The file's index from elsewhere than its server's answer to find_sources():
    // read before with chunk_index_of(), or that of another server which lists the very
    // same file (§ 22.6), whose bytes it then checks. Before any read. False, and the
    // index it had is kept, for one that is not this file's.
    bool use_index(const ChunkIndex& index);
    // Where chunk `number` of the index begins.
    [[nodiscard]] std::uint64_t offset_of(std::size_t number) const noexcept;
    // The chunks that hold `range`: the first, and how many. {0, 0} without
    // an index or for a range past the file's end.
    struct Chunks
    {
        std::size_t first = 0;
        std::size_t count = 0;
    };
    [[nodiscard]] Chunks chunks_of(const ByteRange& range) const noexcept;

    // How many sources may still be tried before the server.
    [[nodiscard]] std::size_t left() const;
    // What came so far from the sources and from the server, once checked
    // (or as it came, for a file without an index).
    struct Read
    {
        std::uint64_t from_sources = 0;
        std::uint64_t from_server  = 0;
    };
    [[nodiscard]] Read read() const;

  private:
    friend class Client;
    friend class NearbyFile; // which asks the same way
    struct Ask;
    struct Place;
    struct Trial;

    void granted(std::optional<Grant> grant, std::int64_t expires, std::int64_t now);
    void withheld(std::int64_t now);
    [[nodiscard]] bool needs_grant(std::int64_t now) const;
    void measure();
    [[nodiscard]] Ask next();
    [[nodiscard]] Vector<Ask> asks() const; // every one that may be asked, in order
    [[nodiscard]] Ask ask_of(const Place& place) const;
    void served(const Ask& ask, std::uint64_t bytes, std::chrono::nanoseconds waited, bool last);
    void counted(const Ask& ask, std::uint64_t bytes);
    [[nodiscard]] bool may_change() const;
    // `pace` is what it said of itself with the error. One that asks to come
    // back later is passed by until then (Annex B.2), and is not a failure.
    void failed(
        const Ask& ask, const Error& error, bool slow, const std::optional<Pace>& pace = std::nullopt);
    // The server asked for it: false when `at_most` is too short to wait.
    [[nodiscard]] bool server_later(
        const Error& error, const std::optional<Pace>& pace, std::chrono::seconds at_most);
    // The places that may be tried now, in their order (the lock held).
    [[nodiscard]] bool open(const Place& place) const;
    [[nodiscard]] const Place* find(std::string_view url) const;
    void tried(std::string_view url);

    Allocator allocator_;
    SourceMemory* memory_;
    String url_;
    DownloadTarget target_;
    std::optional<ChunkIndex> index_; // set before any read, then only read

    mutable std::mutex mutex_;
    std::mutex renewing_; // held while a new grant is asked for
    String grant_;
    std::int64_t expires_  = 0;
    std::int64_t renew_at_ = 0;
    bool due_              = false;
    bool withheld_         = false;
    Vector<Place> places_;
    Vector<Trial> trials_;
    String current_;
    std::optional<SourceMemory::Time> changed_;
    detail::Later server_;
    Read read_;
};

} // namespace lantern
