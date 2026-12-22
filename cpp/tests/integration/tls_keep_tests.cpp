// The connections the mbedTLS adapter keeps between requests: when one is taken again, when it must not be,
// and what a server that closed it leaves the caller to see. The server is tls_keep_server.py: each answer
// says the connection it came on, and the request's number on it.
#include <doctest.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <lantern/lantern.hpp>

#include "mbedtls_transport.hpp"
#include "posix_system.hpp"

using namespace lantern;

namespace
{

class Body final : public ResponseHandler
{
  public:
    explicit Body(bool stops = false)
        : stops_(stops)
    {
    }
    std::string text;
    bool on_status(std::uint16_t) override { return true; }
    bool on_header(std::string_view, std::string_view) override { return true; }
    bool on_body(std::span<const std::byte> bytes) override
    {
        text.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        return !stops_;
    }

  private:
    bool stops_;
};

class KeepServer
{
  public:
    KeepServer()
    {
        // The script's path is fixed when the tests are built (CMakeLists.txt), never read at run time
        const std::string command = std::string("python3 ") + LANTERN_TEST_KEEP_SERVER;
        pipe_                     = ::popen(command.c_str(), "r");
        REQUIRE(pipe_ != nullptr);
        char line[128] {};
        REQUIRE(std::fgets(line, sizeof line, pipe_) != nullptr);
        origin = "https://127.0.0.1:" + std::to_string(std::atoi(line));
        REQUIRE(std::fgets(line, sizeof line, pipe_) != nullptr);
        const auto digest = digest_from_hex(std::string_view(line).substr(0, 64));
        REQUIRE(digest);
        spki = *digest;
        trust.pin(spki);
    }
    KeepServer(const KeepServer&)            = delete;
    KeepServer& operator=(const KeepServer&) = delete;
    KeepServer(KeepServer&&)                 = delete;
    KeepServer& operator=(KeepServer&&)      = delete;
    ~KeepServer()
    {
        trust.allow_unverified();
        auto last = transport();
        static_cast<void>(get(last, "/quit"));
        ::pclose(pipe_);
    }

    [[nodiscard]] mbedtls::MbedTlsTransport transport(
        std::size_t kept = 2, std::chrono::milliseconds idle = std::chrono::seconds(15))
    {
        mbedtls::Options options;
        options.random           = &random;
        options.trust            = &trust;
        options.timeout          = std::chrono::milliseconds(1000);
        options.kept_connections = kept;
        options.idle_timeout     = idle;
        auto made                = mbedtls::MbedTlsTransport::create(options);
        REQUIRE(made);
        return std::move(*made);
    }

    // The answer's body, "<connection> <request on it> <method>", or the error's category.
    std::string send(mbedtls::MbedTlsTransport& transport, Method method, std::string_view path,
        std::string_view authorization = {}, ConnectionCheck* check = nullptr, bool stops = false) const
    {
        const std::string url = origin + std::string(path);
        const Header header { "authorization", authorization };
        Request request;
        request.method = method;
        request.url    = url;
        request.check  = check;
        if (!authorization.empty())
            request.headers = std::span(&header, 1);
        Body body(stops);
        const auto sent = transport.send(request, body);
        if (!sent)
            return sent.error().category() == Category::refused ? "refused" : "transport";
        return body.text;
    }
    std::string get(mbedtls::MbedTlsTransport& transport, std::string_view path) const
    {
        return send(transport, Method::get, path);
    }

    std::string origin;
    Digest spki {};
    ServerTrust trust;
    posix::SystemRandom random;

  private:
    FILE* pipe_ = nullptr;
};

class CountedCheck final : public ConnectionCheck
{
  public:
    bool accepts   = true;
    unsigned calls = 0;
    bool accept(std::span<const std::uint8_t> spki_der) override
    {
        ++calls;
        return accepts && !spki_der.empty();
    }
};

} // namespace

TEST_CASE("tls keep: a connection serves the requests that follow, and only those of its server")
{
    KeepServer server;
    KeepServer other;
    other.trust.allow_unverified();
    server.trust.allow_unverified();
    auto transport = server.transport();
    CHECK(server.get(transport, "/") == "1 1 GET");
    CHECK(server.get(transport, "/chunked") == "1 2 GET"); // the trailer is read too
    CHECK(server.send(transport, Method::head, "/").empty());
    CHECK(server.get(transport, "/") == "1 4 GET");
    // The same address on another port is another server
    CHECK(other.get(transport, "/") == "1 1 GET");
    CHECK(other.get(transport, "/") == "1 2 GET");
    CHECK(server.get(transport, "/") == "1 5 GET");
}

TEST_CASE("tls keep: none kept: one connection for each request, which says so")
{
    KeepServer server;
    auto transport = server.transport(0);
    CHECK(server.get(transport, "/") == "1 1 GET");
    CHECK(server.get(transport, "/") == "2 1 GET");
}

TEST_CASE("tls keep: a connection is not kept after an answer that leaves its end in doubt")
{
    KeepServer server;
    auto transport   = server.transport();
    unsigned expects = 0;
    for (const char* path : { "/close", "/old", "/extra", "/both" })
    {
        CAPTURE(path);
        CHECK(server.get(transport, path) == std::to_string(++expects) + " 1 GET");
    }
    // Stopped by the handler: the rest of the answer is not read
    CHECK(
        server.send(transport, Method::get, "/", {}, nullptr, true) == std::to_string(++expects) + " 1 GET");
    CHECK(server.get(transport, "/") == std::to_string(++expects) + " 1 GET");
}

TEST_CASE("tls keep: closed by the server, a connection is replaced once, for a request that may be repeated")
{
    KeepServer server;
    auto transport = server.transport();
    // Closed while it waits: seen before the request is sent, or by it
    CHECK(server.get(transport, "/leave") == "1 1 GET");
    CHECK(server.get(transport, "/") == "2 1 GET");
    // Closed on the request itself, before any answer: sent again on a new one
    CHECK(server.get(transport, "/drop-kept") == "3 1 GET");
    // A new connection closed is the caller's to see: no second try
    transport.close_idle();
    CHECK(server.get(transport, "/drop") == "transport");
    CHECK(server.get(transport, "/") == "5 1 GET");
    // Once: the second connection is not tried a third time
    CHECK(server.get(transport, "/drop") == "transport");
    CHECK(server.get(transport, "/") == "7 1 GET");
    // An answer that had begun is not asked again
    CHECK(server.get(transport, "/half-kept") == "transport");
    CHECK(server.get(transport, "/") == "8 1 GET");
    // Nor is a server that stays silent
    CHECK(server.get(transport, "/mute-kept") == "transport");
    CHECK(server.get(transport, "/") == "9 1 GET");
}

TEST_CASE("tls keep: a request that must not be sent twice has a new connection")
{
    KeepServer server;
    auto transport = server.transport();
    CHECK(server.get(transport, "/") == "1 1 GET");
    CHECK(server.send(transport, Method::post, "/") == "2 1 POST");
    CHECK(server.send(transport, Method::put, "/") == "3 1 PUT");
    CHECK(server.send(transport, Method::patch, "/") == "4 1 PATCH");
    CHECK(server.send(transport, Method::delete_, "/") == "5 1 DELETE");
    // What it leaves serves the next GET
    CHECK(server.get(transport, "/") == "5 2 GET");
}

TEST_CASE("tls keep: a change of trust, or of who asks, has a new connection")
{
    KeepServer server;
    server.trust.allow_unverified();
    auto transport = server.transport();
    CHECK(server.get(transport, "/") == "1 1 GET");
    // Pinned to the very key it showed: still a new handshake
    server.trust.pin(server.spki);
    CHECK(server.get(transport, "/") == "2 1 GET");
    // Pinned to another: refused, kept connection or not
    Digest other = server.spki;
    other[0] ^= 0x80U;
    server.trust.pin(other);
    CHECK(server.get(transport, "/") == "refused");
    server.trust.require_ca();
    CHECK(server.get(transport, "/") == "refused");
    server.trust.pin(server.spki);
    const std::string anonymous = server.get(transport, "/");
    CHECK(anonymous.ends_with(" 1 GET"));
    // Another token, or none, is someone else
    const std::string first = server.send(transport, Method::get, "/", "Bearer et_made-up-1");
    CHECK(first.ends_with(" 1 GET"));
    CHECK(server.send(transport, Method::get, "/", "Bearer et_made-up-1").ends_with(" 2 GET"));
    CHECK(server.send(transport, Method::get, "/", "Bearer et_made-up-2").ends_with(" 1 GET"));
}

TEST_CASE("tls keep: a peer's connection is asked about at each request, and never serves the server")
{
    KeepServer server;
    auto transport = server.transport();
    CountedCheck check;
    CHECK(server.send(transport, Method::get, "/", {}, &check) == "1 1 GET");
    CHECK(server.send(transport, Method::get, "/", {}, &check) == "1 2 GET");
    CHECK(check.calls == 2);
    CHECK(server.get(transport, "/") == "2 1 GET");
    check.accepts = false;
    CHECK(server.send(transport, Method::get, "/", {}, &check) == "refused");
    CHECK(check.calls == 3); // asked once, not again for a second connection
    check.accepts = true;
    CHECK(server.send(transport, Method::get, "/", {}, &check) == "3 1 GET");
}

TEST_CASE("tls keep: the connections kept are bounded in number and in time")
{
    KeepServer server;
    {
        auto transport = server.transport(1);
        CHECK(server.send(transport, Method::get, "/", "Bearer et_made-up-1") == "1 1 GET");
        CHECK(server.send(transport, Method::get, "/", "Bearer et_made-up-2") == "2 1 GET");
        CHECK(server.send(transport, Method::get, "/", "Bearer et_made-up-2") == "2 2 GET");
        CHECK(server.send(transport, Method::get, "/", "Bearer et_made-up-1") == "3 1 GET");
        transport.close_idle();
        CHECK(server.send(transport, Method::get, "/", "Bearer et_made-up-1") == "4 1 GET");
    }
    auto transport = server.transport(2, std::chrono::milliseconds(50));
    CHECK(server.get(transport, "/") == "5 1 GET");
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    CHECK(server.get(transport, "/") == "6 1 GET");
}

TEST_CASE(
    "tls keep: several threads over one transport have a connection each, kept from one request to the next")
{
    KeepServer server;
    auto transport = server.transport(4);
    std::atomic<unsigned> good { 0 };
    {
        std::vector<std::thread> threads;
        for (unsigned i = 0; i < 4; ++i)
            threads.emplace_back(
                [&]
                {
                    for (unsigned n = 0; n < 25; ++n)
                        good += server.get(transport, "/").ends_with(" GET") ? 1U : 0U;
                });
        for (std::thread& thread : threads)
            thread.join();
    }
    CHECK(good == 100);
    // Four threads, four connections at most: the next one the server sees is not above the fifth
    transport.close_idle();
    CHECK(std::atoi(server.get(transport, "/").c_str()) <= 5);
}
