// A file read from the sources of its grant, then from its server (SPEC.md
// § 19.7, § 22.5): the client asks, checks each chunk before it hands it on,
// and passes to the next source when one lies, refuses, stalls or slows down.
#include <algorithm>
#include <array>
#include <limits>
#include <string>

#include "sourced_reads_internal.hpp"

namespace lantern
{

void Client::ask_grant(FileSources& file)
{
    const std::int64_t now = clock_->unix_seconds() + clock_offset_;
    std::optional<Grant> given;
    std::int64_t expires = 0;
    if (handshake_ && offers(Family::peers) != 0)
    {
        auto got = grant(file.target_.sha256);
        if (!got && got.error().code() == Code::maintenance)
        {
            file.withheld(now); // asked for again once it is over (§ 4.4)
            return;
        }
        std::optional<Grant> answer = got ? std::move(*got) : std::nullopt;
        if (!answer || !handshake_) // asked again meanwhile, it may be gone
        {
            file.granted({}, 0, now);
            return;
        }
        const auto key = grant_key_of(*handshake_);
        if (key && answer->size == file.target_.size && detail::header_value(answer->grant))
        {
            // grant() verified it: its claims say when it expires
            const GrantKey server { handshake_->uid, *key };
            if (const auto claims
                = verify_grant(answer->grant, file.target_.sha256, now, std::span(&server, 1)))
            {
                given   = std::move(answer);
                expires = claims->exp;
            }
        }
    }
    file.granted(std::move(given), expires, now);
}

void Client::find_sources(FileSources& file, const AppChunks* chunks)
{
    if (chunks != nullptr && !file.index_)
    {
        if (auto index = index_of(*chunks, file.target()))
            file.index_ = std::move(*index);
    }
    ask_grant(file);
    // Without an index, nothing would tell which of two sources lied
    if (file.index_ && file.target_.size >= source_measured_from)
        file.measure();
}

// What is wrong with an answer to a range, whoever gave it.
std::optional<Error> Client::failure_of(SourceHandler& handler, const Result<void>& sent, bool untrusted)
{
    if (handler.error())
        return handler.error();
    if (handler.status() != 0 && !handler.success())
        return problem(handler.status(), handler.error_body(), handler.retry_after(), untrusted);
    if (!sent)
        return sent.error();
    if (!handler.checked() && !handler.check_headers())
        return handler.error();
    if (!handler.whole())
        return Error::make(Category::transport, "fewer bytes than the range asked");
    return std::nullopt;
}

Result<void> Client::read_sources(FileSources& file, SourceFeed& feed, bool server)
{
    const Asker asker(line_);
    while (!feed.finished())
    {
        if (const Error* why = feed.stopped())
            return std::unexpected(*why);
        const auto due = [&] { return file.needs_grant(clock_->unix_seconds() + clock_offset_); };
        if (due())
        {
            const std::scoped_lock renewing(file.renewing_);
            if (due()) // no other thread asked meanwhile
                ask_grant(file);
        }
        const FileSources::Ask ask = file.next();
        if (ask.server && !server)
            return fail(Category::transport, "no source left to read the file from");
        if (ask.wait.count() > 0 && watch_ != nullptr)
        {
            if (!wait_for({ file.target_.sha256, BytesFrom::server, ask.pace, ask.wait }, feed.stop_flag())
                && feed.stopped() == nullptr)
                return fail(Category::usage, "the download was stopped");
            continue;
        }

        std::uint64_t limit = ask.trial ? source_measure : source_range;
        if (ask.server && !ask.meanwhile)
            limit = std::numeric_limits<std::uint64_t>::max();
        const ByteRange range  = feed.range(limit);
        const std::string text = "bytes=" + std::to_string(range.first) + '-' + std::to_string(range.last);
        std::array<Header, 2> extra {};
        std::size_t extras = 0;
        extra[extras++]    = { "Range", std::string_view(text) };
        if (!ask.grant.empty())
            extra[extras++] = { "Lantern-Grant", ask.grant };
        Call call;
        call.extra = std::span(extra.data(), extras);
        call.file  = &file.target_.sha256;
        std::optional<SpkiCheck> check;
        String url(ask.url, allocator_);
        if (ask.server)
        {
            const auto resolved = resolve_url(origin(), file.target_.url, allocator_);
            if (!resolved)
                return std::unexpected(resolved.error());
            url         = *resolved;
            call.accept = "*/*";
        }
        else
        {
            // L-19.7-7: the grant, a User-Agent and the range, nothing else
            call.accept    = {};
            call.untrusted = true;
            call.from      = BytesFrom::mirror;
            call.patience  = source_silence;
            call.by_ca     = ask.named;
            if (ask.spki)
                call.connection_check = &check.emplace(*ask.spki);
        }
        call.url = url;

        // A source that is passed by may come back before the server
        const auto until = ask.meanwhile ? std::optional(ask.passed) : std::nullopt;
        const auto over  = [&](const Error& error)
        { return wait_over(error, family_at(url, true), file.target_.sha256, feed.stop_flag(), until); };
        if (ask.server && queues())
        {
            const auto turn = wait_turn(asker, file.target_.sha256, feed.stop_flag(), until);
            if (!turn && turn.error().code() == Code::maintenance)
            {
                if (auto waited = over(turn.error()); !waited)
                    return waited;
                continue;
            }
            if (!turn)
                return std::unexpected(turn.error());
            if (!*turn)
                continue;
            call.asker = &asker;
        }

        feed.begin(ask);
        const std::uint64_t before = feed.offset();
        const auto slow            = [&file](std::uint64_t rate, std::uint64_t best)
        { return rate < source_slowest || (rate < best / 2 && file.may_change()); };
        SourceHandler handler(
            feed, range, file.target_.size, slow, *file.memory_, ask, max_error_body_, allocator_);
        const auto sent = exchange(call, handler);
        file.counted(ask, feed.offset() - before);
        if (const Error* why = feed.own_error())
            return std::unexpected(*why);

        const std::optional<Error> error = failure_of(handler, sent, !ask.server);
        if (!error)
        {
            file.served(ask, handler.got(), handler.waited(), range.last + 1 == file.target_.size);
            continue;
        }
        if (ask.server && error->code() == Code::maintenance)
        {
            if (auto waited = over(*error); !waited)
                return waited;
            continue;
        }
        if (call.asker != nullptr && error->code() == Code::queued)
            continue;
        if (ask.server)
        {
            if (watch_ == nullptr || !file.server_later(*error, last_pace_, longest_wait_))
                return std::unexpected(*error);
            continue;
        }
        file.failed(ask, *error, handler.slow_rate().has_value(), last_pace_);
    }
    return {};
}

Result<void> Client::read_chunks(FileSources& file, std::size_t first, std::size_t count, DownloadSink& sink,
    const std::atomic<bool>* stop)
{
    const ChunkIndex* index = file.index();
    if (index == nullptr)
        return fail(Category::usage, "a file without a chunk index: read it whole");
    if (first > index->chunks.size() || count > index->chunks.size() - first)
        return fail(Category::usage, "chunks past the end of the index");
    SourceFeed feed(
        std::span(index->chunks).subspan(first, count), file.offset_of(first), sink, stop, allocator_);
    return read_sources(file, feed, true);
}

Result<void> Client::download_with_sources(
    FileSources& file, DownloadState& state, DownloadSink& sink, const std::atomic<bool>* stop)
{
    const SystemScope scope(*this);
    if (const auto said = scope.check(file.target_); !said)
        return std::unexpected(said.error());
    return read_whole(file, state, sink, stop, true);
}

Result<void> Client::read_whole(
    FileSources& file, DownloadState& state, DownloadSink& sink, const std::atomic<bool>* stop, bool server)
{
    return read_whole(
        file, state, sink, stop,
        [this, &file, server](SourceFeed& feed) { return read_sources(file, feed, server); },
        [&file](const FileSources::Ask& ask, const Error& error) { file.failed(ask, error, false); });
}

} // namespace lantern
