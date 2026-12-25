// A server that gives its answer a byte at a time, each well before the adapter's timeout: a request that
// says how long it may take in all (Request::within) ends then. The server is tls_keep_server.py (/drip).
#include <doctest.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include <lantern/lantern.hpp>

#include "posix_system.hpp"
#include "tls_support.hpp"

using namespace lantern;

namespace
{

class Counted final : public ResponseHandler
{
  public:
    std::size_t bytes = 0;
    bool on_status(std::uint16_t) override { return true; }
    bool on_header(std::string_view, std::string_view) override { return true; }
    bool on_body(std::span<const std::byte> piece) override
    {
        bytes += piece.size();
        return true;
    }
};

} // namespace

TEST_CASE("tls: an answer that drips ends at the time the request has in all")
{
    // The script's path is fixed when the tests are built (CMakeLists.txt), never read at run time
    const std::string command = std::string("python3 ") + LANTERN_TEST_KEEP_SERVER;
    FILE* server              = ::popen(command.c_str(), "r");
    REQUIRE(server != nullptr);
    char line[64] {};
    REQUIRE(std::fgets(line, sizeof line, server) != nullptr);
    const std::string origin = "https://127.0.0.1:" + std::to_string(std::atoi(line));

    posix::SystemRandom random;
    ServerTrust trust;
    trust.allow_unverified();
    const auto transport = test::make_tls_transport(&trust, {}, random);
    REQUIRE(transport);
    const auto send = [&](std::string_view path, std::chrono::milliseconds within, Counted& out,
                          std::chrono::milliseconds patience = {})
    {
        const std::string url = origin + std::string(path);
        Request request;
        request.url      = url;
        request.within   = within;
        request.patience = patience;
        return transport->send(request, out).has_value();
    };
    Counted out;
    const auto started = std::chrono::steady_clock::now();
    CHECK_FALSE(send("/drip", std::chrono::milliseconds(700), out));
    CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(3));
    CHECK(out.bytes > 0);
    CHECK(out.bytes < 50);
    // Headers, or a chunk's line, that drip: silent for as long as they are not whole
    for (const std::string_view path : { "/drip-head", "/drip-line" })
    {
        Counted none;
        const auto from = std::chrono::steady_clock::now();
        CHECK_FALSE(send(path, std::chrono::seconds(30), none, std::chrono::milliseconds(700)));
        CHECK(std::chrono::steady_clock::now() - from < std::chrono::seconds(4));
        CHECK(none.bytes == 0);
    }
    // Not a body that comes slowly: that is for who reads it to judge
    Counted slow;
    CHECK(send("/drip", std::chrono::seconds(30), slow, std::chrono::milliseconds(700)));
    CHECK(slow.bytes == 50);
    // An answer that comes in time is whole
    Counted whole;
    CHECK(send("/", std::chrono::seconds(5), whole));
    CHECK(whole.bytes == std::string_view("5 1 GET").size());
    static_cast<void>(send("/quit", std::chrono::seconds(5), whole));
    ::pclose(server);
}
