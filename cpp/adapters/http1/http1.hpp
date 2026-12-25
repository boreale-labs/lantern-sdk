// HTTP/1.1 over a byte stream, for the adapters that bring their own
// connection (adapters/posix's plain sockets, adapters/mbedtls's TLS): one
// request, then the answer's status, headers and body (Content-Length,
// chunked or delimited by the close) handed to the ResponseHandler as they
// come. The connection is for that request alone (Connection: close) unless
// the adapter asks to keep it (Persistence). Not installed on its own: each
// adapter compiles it in.
#pragma once

#include <chrono>
#include <cstddef>
#include <span>
#include <string_view>

#include <lantern/error.hpp>
#include <lantern/transport.hpp>
#include <lantern/url.hpp>

namespace lantern::http1
{

class Stream
{
  public:
    Stream()                         = default;
    Stream(const Stream&)            = default;
    Stream(Stream&&)                 = default;
    Stream& operator=(const Stream&) = default;
    Stream& operator=(Stream&&)      = default;
    virtual ~Stream()                = default;

    // Writes everything, or fails (Category::transport).
    [[nodiscard]] virtual Result<void> write(std::span<const char> bytes) = 0;
    // Reads what is there into `buffer`: 0 at the end of the stream.
    [[nodiscard]] virtual Result<std::size_t> read(std::span<char> buffer) = 0;
};

// What an exchange leaves of a connection the adapter would keep.
struct Persistence
{
    // The answer was read to its end, its length said by its framing, nothing after it, and the
    // server did not say it closes (RFC 9112 9.3): another request may follow on the connection.
    // False after any error, and when the handler stopped the transfer.
    bool reusable = false;
    // At least one byte of an answer came.
    bool answered = false;
};

// Sends `request` to `url` (split from request.url) and reads its answer.
// Without `keep`, the request says Connection: close.
[[nodiscard]] Result<void> exchange(Stream& connection, const UrlParts& url, const Request& request,
    ResponseHandler& receiver, Persistence* keep = nullptr);

// Whether a connection left unused may not be taken again: `limit` reached on either clock, or a wall
// clock set back. A console's monotonic clock may stop while it sleeps, its wall clock does not.
[[nodiscard]] constexpr bool idle_too_long(std::chrono::nanoseconds monotonic, std::chrono::nanoseconds wall,
    std::chrono::nanoseconds limit) noexcept
{
    return monotonic >= limit || wall >= limit || wall < std::chrono::nanoseconds::zero();
}

} // namespace lantern::http1
