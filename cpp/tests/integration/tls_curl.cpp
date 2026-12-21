#include "tls_support.hpp"

#include <doctest.h>

#include <curl/curl.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>

#include "curl_transport.hpp"
#include "posix_system.hpp"

namespace lantern::test
{

std::unique_ptr<Transport> make_tls_transport(
    ServerTrust* trust, const std::string& ca_file, RandomSource& /*random*/)
{
    static const bool initialised = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
    if (!initialised)
        return nullptr;
    curl::Options options;
    options.trust   = trust;
    options.ca_file = ca_file;
    auto made       = curl::CurlTransport::create(options);
    if (!made)
        return nullptr;
    return std::make_unique<curl::CurlTransport>(std::move(*made));
}

TlsVersion adapter_minimum_tls()
{
    return curl::CurlTransport::minimum_tls();
}

bool tls_checks_ip_names()
{
    return true;
}

} // namespace lantern::test

// The hybrid post-quantum exchange (SPEC.md § 2, L-2-12, a SHOULD). The adapter sets no
// list of groups, so whether libcurl offers X25519MLKEM768 is its TLS backend's: OpenSSL
// 3.5 or later does. This runs where CI starts tools/pq-tls-server.sh (a server that takes
// only that group) and sets LANTERN_PQ_TLS_URL: a client that does not offer it fails the
// handshake, so a libcurl or OpenSSL that loses it turns the job red.
namespace
{

class AnyKey final : public lantern::ConnectionCheck
{
  public:
    bool accept(std::span<const std::uint8_t> /*spki_der*/) override { return true; }
};

class StatusOnly final : public lantern::ResponseHandler
{
  public:
    bool on_status(std::uint16_t value) override
    {
        status = value;
        return true;
    }
    bool on_header(std::string_view, std::string_view) override { return true; }
    bool on_body(std::span<const std::byte>) override { return true; }
    std::uint16_t status = 0;
};

} // namespace

TEST_CASE("tls: libcurl reaches a server that takes only the hybrid post-quantum exchange (L-2-12)")
{
    const char* url = std::getenv("LANTERN_PQ_TLS_URL");
    if (url == nullptr || *url == '\0')
    {
        MESSAGE("LANTERN_PQ_TLS_URL is not set: no server that takes only X25519MLKEM768");
        return;
    }
    lantern::posix::SystemRandom random;
    lantern::ServerTrust trust;
    auto transport = lantern::test::make_tls_transport(&trust, {}, random);
    REQUIRE(transport);
    AnyKey check;
    StatusOnly handler;
    lantern::Request request;
    request.url   = url;
    request.check = &check;
    REQUIRE(transport->send(request, handler));
    CHECK(handler.status == 200);
}
