// The HTTP/1.1 reader of adapters/http1, over a stream that answers with fixed bytes: a Transfer-Encoding
// list is read by its last coding (RFC 9112 6.1), and a coding the reader cannot undo is refused.
#include <doctest.h>

#include <algorithm>
#include <chrono>
#include <span>
#include <string>
#include <string_view>
#include <thread>

#include <lantern/lantern.hpp>

#include "http1.hpp"

using namespace lantern;

namespace
{

class CannedStream final : public http1::Stream
{
  public:
    explicit CannedStream(std::string answer)
        : answer_(std::move(answer))
    {
    }

    std::string sent;
    std::size_t largest_write = 0;

    Result<void> write(std::span<const char> bytes) override
    {
        sent.append(bytes.data(), bytes.size());
        largest_write = std::max(largest_write, bytes.size());
        return {};
    }

    Result<std::size_t> read(std::span<char> buffer) override
    {
        const std::size_t n = std::min(buffer.size(), answer_.size() - at_);
        std::copy_n(answer_.data() + at_, n, buffer.data());
        at_ += n;
        return n;
    }

  private:
    std::string answer_;
    std::size_t at_ = 0;
};

class Collect final : public ResponseHandler
{
  public:
    std::string body;
    bool on_status(std::uint16_t) override { return true; }
    bool on_header(std::string_view, std::string_view) override { return true; }
    bool on_body(std::span<const std::byte> bytes) override
    {
        body.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        return true;
    }
};

Result<void> run(std::string answer, Collect& out, http1::Persistence* keep = nullptr)
{
    CannedStream stream(std::move(answer));
    const auto url = split_url("http://127.0.0.1:1/x");
    REQUIRE(url);
    Request request;
    request.url = "http://127.0.0.1:1/x";
    return http1::exchange(stream, *url, request, out, keep);
}

constexpr std::string_view head = "HTTP/1.1 200 OK\r\n";

// Bytes i % 251, until `fails_at`.
class Counting final : public UploadSource
{
  public:
    std::uint64_t fails_at = UINT64_MAX;
    Result<void> read(std::uint64_t offset, std::span<std::byte> out) override
    {
        if (offset + out.size() > fails_at)
            return fail(Category::storage, "the card was taken out");
        for (std::size_t i = 0; i < out.size(); ++i)
            out[i] = static_cast<std::byte>((offset + i) % 251);
        return {};
    }
};

} // namespace

TEST_CASE("http1: a body read a piece at a time is sent whole, its length first; a source's error ends it")
{
    constexpr std::size_t size = 100000;
    const auto url             = split_url("http://127.0.0.1:1/x");
    REQUIRE(url);
    Counting source;
    Request request;
    request.method      = Method::post;
    request.url         = "http://127.0.0.1:1/x";
    request.source      = &source;
    request.source_size = size;
    CannedStream stream("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
    Collect out;
    http1::Persistence keep;
    REQUIRE(http1::exchange(stream, *url, request, out, &keep));
    CHECK(keep.reusable);
    CHECK(stream.sent.contains("\r\nContent-Length: 100000\r\n"));
    const std::size_t body = stream.sent.find("\r\n\r\n") + 4;
    REQUIRE(stream.sent.size() - body == size);
    bool same = true;
    for (std::size_t i = 0; i < size; ++i)
        same = same && static_cast<unsigned char>(stream.sent[body + i]) == i % 251;
    CHECK(same);
    CHECK(stream.largest_write <= 16384);

    source.fails_at = 50000;
    CannedStream cut("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
    const auto failed = http1::exchange(cut, *url, request, out, &keep);
    REQUIRE_FALSE(failed);
    CHECK(failed.error().category() == Category::storage);
    CHECK_FALSE(keep.reusable); // the connection has half a body
}

TEST_CASE("http1: chunked as the last coding of a list is chunked")
{
    Collect out;
    const std::string answer
        = std::string(head) + "Transfer-Encoding: gzip, chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    CHECK(run(answer, out));
    CHECK(out.body == "abc");
}

TEST_CASE("http1: a coding the reader cannot undo, or chunked not last, is refused")
{
    for (const char* coding : { "gzip", "chunked, gzip", "br, chunked, zstd" })
    {
        Collect out;
        const std::string answer
            = std::string(head) + "Transfer-Encoding: " + coding + "\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        const auto done = run(answer, out);
        CHECK_FALSE(done);
        CHECK(out.body.empty());
    }
}

TEST_CASE("http1: a connection may be kept after an answer whose end is certain, and only then")
{
    struct Case
    {
        const char* answer;
        bool reusable;
    };
    const Case cases[] = {
        { "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", true },
        { "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc", true },
        { "HTTP/1.1 204 No Content\r\n\r\n", true },
        { "HTTP/1.1 304 Not Modified\r\nContent-Length: 3\r\n\r\n", true },
        { "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", true },
        { "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nA: b\r\nC: d\r\n\r\n",
            true },
        // The trailer cut, or never ended
        { "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nA: b\r\n", false },
        // The server closes
        { "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 3\r\n\r\nabc", false },
        { "HTTP/1.1 200 OK\r\nConnection: x, Close\r\nContent-Length: 3\r\n\r\nabc", false },
        { "HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nabc", false },
        // The close is what ends the body
        { "HTTP/1.1 200 OK\r\n\r\nabc", false },
        // Bytes that answer nothing
        { "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcHTTP/1.1 200 OK\r\n", false },
        { "HTTP/1.1 204 No Content\r\n\r\nabc", false },
        // Two framings
        { "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
            false },
        // An interim answer: the real one is still to come
        { "HTTP/1.1 103 Early Hints\r\n\r\n", false },
    };
    for (const Case& one : cases)
    {
        CAPTURE(one.answer);
        Collect out;
        http1::Persistence keep;
        CHECK(run(one.answer, out, &keep));
        CHECK(keep.answered);
        CHECK(keep.reusable == one.reusable);
    }
    for (const char* broken : { "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab",
             "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", "HTTP/1.1 2", "" })
    {
        CAPTURE(broken);
        Collect out;
        http1::Persistence keep;
        CHECK_FALSE(run(broken, out, &keep));
        CHECK_FALSE(keep.reusable);
        CHECK(keep.answered == (*broken != '\0'));
    }
}

TEST_CASE("http1: a connection waits no longer than its limit, on the clock that saw the console sleep")
{
    using std::chrono::seconds;
    CHECK_FALSE(http1::idle_too_long(seconds(14), seconds(14), seconds(15)));
    CHECK(http1::idle_too_long(seconds(15), seconds(14), seconds(15)));
    // Asleep: the monotonic clock stopped, the wall clock went on
    CHECK(http1::idle_too_long(seconds(1), seconds(3600), seconds(15)));
    // The wall clock set back: how long it was is not known
    CHECK(http1::idle_too_long(seconds(1), seconds(-5), seconds(15)));
}

TEST_CASE("http1: an answer that drips ends at the time the request has in all")
{
    // A byte each 20 ms, of an answer that would take ten seconds
    class Drip final : public http1::Stream
    {
      public:
        std::size_t reads = 0;
        Result<void> write(std::span<const char>) override { return {}; }
        Result<std::size_t> read(std::span<char> buffer) override
        {
            constexpr std::string_view begins = "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n";
            if (reads++ == 0)
                return begins.copy(buffer.data(), buffer.size());
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            buffer[0] = 'x';
            return std::size_t { 1 };
        }
    };
    const auto url = split_url("http://127.0.0.1:1/x");
    REQUIRE(url);
    Request request;
    request.url    = "http://127.0.0.1:1/x";
    request.within = std::chrono::milliseconds(200);
    Drip stream;
    Collect out;
    const auto answered = http1::exchange(stream, *url, request, out, nullptr);
    REQUIRE_FALSE(answered);
    CHECK(answered.error().category() == Category::transport);
    CHECK(stream.reads > 1);
    CHECK(stream.reads < 100);
}

TEST_CASE("http1: headers or a chunk's line that drip are a silence")
{
    // A byte each 20 ms, never the end of what it begins
    class Drip final : public http1::Stream
    {
      public:
        explicit Drip(std::string_view begins)
            : begins_(begins)
        {
        }
        std::size_t reads = 0;
        Result<void> write(std::span<const char>) override { return {}; }
        Result<std::size_t> read(std::span<char> buffer) override
        {
            if (reads++ == 0)
                return begins_.copy(buffer.data(), buffer.size());
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            buffer[0] = 'x';
            return std::size_t { 1 };
        }

      private:
        std::string_view begins_;
    };
    for (const std::string_view begins :
        { "HTTP/1.1 200 OK\r\nX: ", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;x=" })
    {
        const auto url = split_url("http://127.0.0.1:1/x");
        REQUIRE(url);
        Request request;
        request.url      = "http://127.0.0.1:1/x";
        request.patience = std::chrono::milliseconds(200);
        Drip stream(begins);
        Collect out;
        const auto answered = http1::exchange(stream, *url, request, out, nullptr);
        REQUIRE_FALSE(answered);
        CHECK(answered.error().category() == Category::transport);
        CHECK(stream.reads < 100);
    }
}
