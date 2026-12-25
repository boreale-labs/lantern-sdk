// What a file read from elsewhere than its server goes through, whoever gives it:
// the sources of a grant (sourced_reads.cpp), or the holders of a permit
// (nearby_reads.cpp). Not installed.
#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <numeric>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/client.hpp>

#include "client_internal.hpp"
#include "sources_internal.hpp"

namespace lantern
{

// The sink of a whole file: what it is given is hashed, and counted in the
// state an interrupted download resumes from.
class HashedSink final : public DownloadSink
{
  public:
    HashedSink(DownloadState& state, DownloadSink& sink)
        : state_(state)
        , sink_(sink)
        , hash_(state.hash)
    {
    }
    Result<void> write(std::span<const std::byte> bytes) override
    {
        if (auto written = sink_.write(bytes); !written)
            return written;
        hash_.update(bytes);
        state_.received += bytes.size();
        state_.hash = hash_.state();
        return {};
    }
    Result<void> restart() override
    {
        state_.reset();
        hash_ = Sha256();
        return sink_.restart();
    }
    [[nodiscard]] Digest finish() { return hash_.finish(); }

  private:
    DownloadState& state_;
    DownloadSink& sink_;
    Sha256 hash_;
};

// What becomes of the bytes read: whole chunks checked against the index, of
// which nothing is written before (L-22.5-2, L-22.5-4), or, for a file that
// has none, the bytes as they come.
class Client::SourceFeed
{
  public:
    // The chunks `chunks`, whose first begins at `offset`.
    SourceFeed(std::span<const IndexedChunk> chunks, std::uint64_t offset, DownloadSink& sink,
        const std::atomic<bool>* stop, Allocator allocator)
        : checked_(true)
        , chunks_(chunks)
        , offset_(offset)
        , end_(std::accumulate(chunks.begin(), chunks.end(), offset,
              [](std::uint64_t at, const IndexedChunk& chunk) { return at + chunk.length; }))
        , sink_(sink)
        , stop_(stop)
        , chunk_(allocator)
        , gave_(allocator)
    {
    }
    SourceFeed(std::uint64_t offset, std::uint64_t end, DownloadSink& sink, const std::atomic<bool>* stop,
        Allocator allocator)
        : checked_(false)
        , offset_(offset)
        , end_(end)
        , sink_(sink)
        , stop_(stop)
        , chunk_(allocator)
        , gave_(allocator)
    {
    }

    // The first byte not kept yet.
    [[nodiscard]] std::uint64_t offset() const noexcept { return offset_; }
    [[nodiscard]] bool finished() const noexcept { return offset_ == end_; }
    // What the app did, not a source: its sink failed, or it asked to stop.
    [[nodiscard]] const Error* own_error() const noexcept { return own_error_ ? &*own_error_ : nullptr; }

    // A request of about `limit` bytes from offset(), at the border of a chunk.
    [[nodiscard]] ByteRange range(std::uint64_t limit) const noexcept
    {
        std::uint64_t end = std::min(end_, offset_ + std::min(limit, end_ - offset_));
        if (checked_)
        {
            end = offset_;
            for (std::size_t i = next_; i < chunks_.size() && end - offset_ < limit; ++i)
                end += chunks_[i].length;
        }
        return { offset_, end - 1 };
    }

    // Another request begins: what was held of a chunk is dropped.
    void begin(const FileSources::Ask& ask)
    {
        chunk_.clear();
        ask_ = &ask;
    }

    Result<void> feed(std::span<const std::byte> bytes)
    {
        if (const Error* why = stopped())
            return std::unexpected(*why);
        if (!checked_)
            return keep(bytes);
        while (!bytes.empty())
        {
            const IndexedChunk& chunk = chunks_[next_];
            const auto part = bytes.first(std::min<std::size_t>(bytes.size(), chunk.length - chunk_.size()));
            if (chunk_.empty() && part.size() == chunk.length)
            {
                // Whole in the transport's buffer: no copy
                if (auto kept = check(part, chunk); !kept)
                    return kept;
            }
            else
            {
                if (chunk_.empty())
                    chunk_.reserve(chunk.length);
                chunk_.insert(chunk_.end(), part.begin(), part.end());
                if (chunk_.size() == chunk.length)
                {
                    if (auto kept = check(chunk_, chunk); !kept)
                        return kept;
                    chunk_.clear();
                }
            }
            bytes = bytes.subspan(part.size());
        }
        return {};
    }

    [[nodiscard]] const std::atomic<bool>* stop_flag() const noexcept { return stop_; }
    // Why nothing more should be read, or null.
    [[nodiscard]] const Error* stopped()
    {
        if (!own_error_ && stop_ != nullptr && stop_->load(std::memory_order_relaxed))
            own_error_ = Error::make(Category::usage, "the download was stopped");
        return own_error();
    }

    // Who gave bytes that were kept, each once.
    [[nodiscard]] const Vector<FileSources::Ask>& gave() const noexcept { return gave_; }

  private:
    Result<void> check(std::span<const std::byte> bytes, const IndexedChunk& chunk)
    {
        if (!same_digest(Sha256::of(bytes), chunk.sha256))
            return fail(Category::integrity, "a chunk that is not the server's (SPEC.md 22.5)");
        ++next_;
        return keep(bytes);
    }

    Result<void> keep(std::span<const std::byte> bytes)
    {
        if (auto written = sink_.write(bytes); !written)
        {
            own_error_ = written.error();
            return written;
        }
        offset_ += bytes.size();
        if (!std::ranges::any_of(gave_, [this](const FileSources::Ask& ask) { return ask.url == ask_->url; }))
            gave_.push_back(*ask_);
        return {};
    }

    bool checked_;
    std::span<const IndexedChunk> chunks_;
    std::size_t next_     = 0;
    std::uint64_t offset_ = 0;
    std::uint64_t end_    = 0;
    DownloadSink& sink_;
    const std::atomic<bool>* stop_;
    Vector<std::byte> chunk_;
    const FileSources::Ask* ask_ = nullptr;
    Vector<FileSources::Ask> gave_;
    std::optional<Error> own_error_;
};

// One answer: its status and headers against the range asked, no more bytes
// than it, and how fast they come (Annex B.19).
class Client::SourceHandler final : public ResponseHandler
{
  public:
    using Time = SourceMemory::Time;

    // Whether to leave one that gives `rate` bytes per second, `best` before.
    using Slow = std::function<bool(std::uint64_t rate, std::uint64_t best)>;

    // `size` is the whole file's.
    SourceHandler(SourceFeed& feed, const ByteRange& range, std::uint64_t size, Slow slow,
        const SourceMemory& memory, const FileSources::Ask& ask, std::size_t max_error, Allocator allocator)
        : feed_(feed)
        , range_(range)
        , size_(size)
        , leaves_(std::move(slow))
        , memory_(memory)
        , ask_(ask)
        , max_error_(max_error)
        , best_(ask.rate)
        , mark_(memory.now())
        , error_body_(allocator)
        , retry_after_(allocator)
        , date_(allocator)
    {
    }

    bool on_status(std::uint16_t status) override
    {
        status_   = status;
        answered_ = memory_.now();
        return feed_.stopped() == nullptr;
    }

    bool on_header(std::string_view name, std::string_view value) override
    {
        if (detail::equal_ignoring_case(name, "Content-Range"))
            content_range_ = detail::parse_content_range(value);
        else if (detail::equal_ignoring_case(name, "Content-Length"))
            content_length_ = detail::parse_u64(value);
        else if (detail::equal_ignoring_case(name, "Retry-After"))
            retry_after_.assign(value);
        else if (detail::equal_ignoring_case(name, "Date"))
            date_.assign(value);
        return true;
    }

    bool on_body(std::span<const std::byte> bytes) override
    {
        if (!success())
        {
            if (bytes.size() > max_error_ - std::min(max_error_, error_body_.size())
                || memory_.now() - answered_ > source_silence) // one that drips
                return false;
            error_body_.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
            return true;
        }
        if (!checked_ && !check_headers())
            return false;
        if (slow(bytes.size()))
            return stop(Error::make(Category::transport, "a source too slow to go on with"));
        if (bytes.size() > range_.length() - got_)
            return stop(Error::make(Category::integrity, "more bytes than the range asked"));
        got_ += bytes.size();
        if (auto fed = feed_.feed(bytes); !fed)
            return stop(fed.error());
        // What the app did with them is not the source's time
        mark_ = memory_.now();
        return true;
    }

    bool check_headers()
    {
        checked_      = true;
        const auto ok = detail::check_range_answer(status_, content_range_, content_length_, range_, size_);
        return ok ? true : stop(ok.error());
    }

    [[nodiscard]] bool success() const noexcept { return status_ == 200 || status_ == 206; }
    [[nodiscard]] std::uint16_t status() const noexcept { return status_; }
    [[nodiscard]] bool checked() const noexcept { return checked_; }
    [[nodiscard]] std::uint64_t got() const noexcept { return got_; }
    [[nodiscard]] bool whole() const noexcept { return got_ == range_.length(); }
    // The rate it was left for.
    [[nodiscard]] std::optional<std::uint64_t> slow_rate() const noexcept { return slow_; }
    [[nodiscard]] SourceMemory::Time::duration waited() const noexcept { return waited_; }
    [[nodiscard]] const std::optional<Error>& error() const noexcept { return error_; }
    [[nodiscard]] std::string_view error_body() const noexcept { return error_body_; }
    [[nodiscard]] std::string_view retry_after() const noexcept { return retry_after_; }
    [[nodiscard]] std::string_view date() const noexcept { return date_; }

  private:
    bool stop(const Error& error)
    {
        error_ = error;
        return false;
    }

    // Counts what came in the time spent waiting for it.
    bool slow(std::size_t length)
    {
        const auto spent = memory_.now() - mark_;
        waited_ += spent;
        window_bytes_ += length;
        window_ += spent;
        if (window_ < source_silence)
            return false;
        const auto ms            = std::chrono::duration_cast<std::chrono::milliseconds>(window_).count();
        const std::uint64_t rate = window_bytes_ * 1000 / static_cast<std::uint64_t>(ms);
        window_                  = {};
        window_bytes_            = 0;
        // The server is the last one: nothing is faster
        if (!ask_.server && leaves_(rate, best_))
            slow_ = rate;
        best_ = std::max(best_, rate);
        return slow_.has_value();
    }

    SourceFeed& feed_;
    ByteRange range_;
    std::uint64_t size_;
    Slow leaves_;
    const SourceMemory& memory_;
    const FileSources::Ask& ask_;
    std::size_t max_error_;
    std::uint64_t best_;
    Time mark_;
    Time answered_ {};
    Time::duration waited_ {};
    Time::duration window_ {};
    std::uint64_t window_bytes_ = 0;
    std::uint64_t got_          = 0;
    String error_body_;
    String retry_after_;
    String date_;
    std::uint16_t status_ = 0;
    bool checked_         = false;
    std::optional<std::uint64_t> slow_;
    std::optional<detail::ContentRange> content_range_;
    std::optional<std::uint64_t> content_length_;
    std::optional<Error> error_;
};

// Reads a file whole into `sink`, from `state.received` on, and checks it.
template <class File, class ReadFeed, class Blame>
Result<void> Client::read_whole(File& file, DownloadState& state, DownloadSink& sink,
    const std::atomic<bool>* stop, ReadFeed read, Blame blame)
{
    const DownloadTarget target = file.target();
    if (state.received > target.size)
        return fail(Category::usage, "a download state past the file's size");
    HashedSink out(state, sink);
    const auto refused = [&]() -> Result<void>
    {
        state.reset();
        return fail(Category::integrity, "the file's SHA-256 is not the listing's: install nothing");
    };
    if (const ChunkIndex* index = file.index())
    {
        // Goes on after the last whole chunk of an earlier call; bytes that end
        // elsewhere were not checked by this index
        std::size_t first    = 0;
        std::uint64_t offset = 0;
        while (first < index->chunks.size() && offset < state.received)
            offset += index->chunks[first++].length;
        if (offset != state.received)
        {
            if (auto dropped = out.restart(); !dropped)
                return dropped;
            first  = 0;
            offset = 0;
        }
        SourceFeed feed(std::span(index->chunks).subspan(first), offset, out, stop, allocator_);
        if (auto got = read(feed); !got)
            return got;
        return same_digest(out.finish(), target.sha256) ? Result<void> {} : refused();
    }
    // Without an index the whole file alone tells: when it is wrong, all is
    // thrown away and read again without the sources that gave it (L-19.7-9).
    // Bytes of an earlier call may be any source's: they are doubted too
    bool resumed = state.received != 0;
    for (;;)
    {
        SourceFeed feed(state.received, target.size, out, stop, allocator_);
        if (auto got = read(feed); !got)
            return got;
        if (same_digest(out.finish(), target.sha256))
            return {};
        const auto mirrors
            = std::ranges::count_if(feed.gave(), [](const FileSources::Ask& ask) { return !ask.server; });
        if (mirrors == 0 && !resumed)
            return refused();
        // Of several, no telling which one lied: none gives this file again
        const bool alone = feed.gave().size() == 1 && !resumed;
        for (const FileSources::Ask& ask : feed.gave())
        {
            if (!ask.server)
                blame(ask,
                    Error::make(alone ? Category::integrity : Category::invalid_response,
                        "a file that is not the server's"));
        }
        resumed = false;
        if (auto dropped = out.restart(); !dropped)
            return dropped;
    }
}

} // namespace lantern
