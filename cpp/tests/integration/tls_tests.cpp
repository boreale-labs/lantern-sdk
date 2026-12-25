// A TLS adapter against the reference server over HTTPS, with a
// self-signed certificate made for the run (run_server.py --tls): the key
// pinned, a wrong pin refused, the CA store's verdict, and what a client
// sends before pairing (SPEC.md § 5.3). Fictional library, as everywhere.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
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

std::string env(const char* name)
{
    const char* value = std::getenv(name);
    REQUIRE_MESSAGE(value != nullptr, "run through run_server.py --tls: ", name, " is not set");
    return value;
}

Digest server_spki()
{
    const auto digest = digest_from_hex(env("LANTERN_TEST_TLS_SPKI"));
    REQUIRE(digest);
    return *digest;
}

ClientConfig config(RandomSource& random, ServerTrust* trust)
{
    ClientConfig c;
    static std::string origin;
    origin       = env("LANTERN_TEST_TLS");
    c.origin     = origin;
    c.user_agent = "LanternCppTests/0.4";
    c.platform   = "switch";
    c.random     = &random;
    c.trust      = trust;
    return c;
}

class Sink final : public DownloadSink
{
  public:
    std::string bytes;
    Result<void> write(std::span<const std::byte> chunk) override
    {
        bytes.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        return {};
    }
    Result<void> restart() override
    {
        bytes.clear();
        return {};
    }
};

} // namespace

TEST_CASE("tls: the server's key pinned: the library, a download; a wrong pin refused")
{
    posix::SystemRandom random;
    ServerTrust trust;
    trust.pin(server_spki());
    auto transport = test::make_tls_transport(&trust, {}, random);
    REQUIRE(transport);
    auto client = Client::create(*transport, config(random, &trust));
    REQUIRE(client);
    const auto shake = client->handshake();
    REQUIRE(shake);
    REQUIRE(*shake);
    REQUIRE(trust.seen());
    CHECK(same_digest(*trust.seen(), server_spki()));

    AppsQuery query;
    query.page_size = 2;
    const auto page = client->apps(query);
    REQUIRE(page);
    REQUIRE(*page);
    REQUIRE_FALSE((*page)->items.empty());
    const App& app = (*page)->items.front();
    Sink sink;
    DownloadState state;
    REQUIRE(client->download({ app.file, app.size, app.sha256 }, state, sink));
    CHECK(sink.bytes.size() == app.size);

    // Another key than the one pinned: refused, whatever its certificate (L-5.3-4)
    Digest other = server_spki();
    other[0] ^= 0x80U;
    trust.pin(other);
    const auto refused = client->apps(query);
    REQUIRE_FALSE(refused);
    CHECK(refused.error().category() == Category::refused);
    trust.pin(server_spki());
    CHECK(client->apps(query));
}

TEST_CASE("tls: a body read a piece at a time, sent whole; its source's error is the one returned")
{
    class Counting final : public UploadSource
    {
      public:
        std::uint64_t fails_at = UINT64_MAX;
        std::size_t largest    = 0;
        Result<void> read(std::uint64_t offset, std::span<std::byte> out) override
        {
            if (offset + out.size() > fails_at)
                return fail(Category::storage, "the card was taken out");
            largest = std::max(largest, out.size());
            for (std::size_t i = 0; i < out.size(); ++i)
                out[i] = static_cast<std::byte>((offset + i) % 251);
            return {};
        }
    } source;
    class Answer final : public ResponseHandler
    {
      public:
        std::string body;
        bool on_status(std::uint16_t) override { return true; }
        bool on_header(std::string_view, std::string_view) override { return true; }
        bool on_body(std::span<const std::byte> chunk) override
        {
            body.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
            return true;
        }
    };
    constexpr std::size_t size = 3000001;
    Sha256 hash;
    for (std::size_t i = 0; i < size; ++i)
    {
        const std::array<std::byte, 1> one { static_cast<std::byte>(i % 251) };
        hash.update(std::span<const std::byte>(one));
    }
    const auto expected = to_hex(hash.finish());

    posix::SystemRandom random;
    ServerTrust trust;
    trust.pin(server_spki());
    auto transport = test::make_tls_transport(&trust, {}, random);
    REQUIRE(transport);
    CHECK(transport->streams_bodies());
    const std::string url = env("LANTERN_TEST_TLS_ECHO") + "/";
    const std::array<Header, 1> headers { Header { "Content-Type", "application/octet-stream" } };
    Request request;
    request.method      = Method::post;
    request.url         = url;
    request.headers     = headers;
    request.source      = &source;
    request.source_size = size;
    Answer answer;
    REQUIRE(transport->send(request, answer));
    CHECK(answer.body == "3000001 " + std::string(expected.data(), expected.size()));
    CHECK(source.largest <= std::size_t { 64 } * 1024);

    source.fails_at = 1000000;
    Answer none;
    const auto failed = transport->send(request, none);
    REQUIRE_FALSE(failed);
    CHECK(failed.error().category() == Category::storage);
    CHECK(none.body.empty());
    // The transport still serves
    source.fails_at = UINT64_MAX;
    Answer again;
    REQUIRE(transport->send(request, again));
    CHECK(again.body == answer.body);
}

TEST_CASE("tls: the adapter offers nothing older than TLS 1.2 (L-2-9)")
{
    // The reference server itself starts at TLS 1.2, so it cannot refuse a
    // TLS 1.1 client here: the adapter's configured minimum is checked
    CHECK(test::adapter_minimum_tls() == TlsVersion::tls_1_2);
    CHECK(minimum_tls_version == TlsVersion::tls_1_2);
}

TEST_CASE("tls: the CA store decides when nothing is pinned")
{
    posix::SystemRandom random;
    ServerTrust trust;
    {
        // A self-signed certificate no CA vouches for
        auto transport = test::make_tls_transport(&trust, {}, random);
        REQUIRE(transport);
        auto client = Client::create(*transport, config(random, &trust));
        REQUIRE(client);
        const auto shake = client->handshake();
        REQUIRE_FALSE(shake);
        CHECK(shake.error().category() == Category::refused);
    }
    if (test::tls_checks_ip_names())
    {
        // The certificate itself as the CA: taken, its name (IP:127.0.0.1) checked
        auto transport = test::make_tls_transport(
            &trust, "tls-cert.pem" /* in the run's folder, see run_server.py */, random);
        REQUIRE(transport);
        auto client = Client::create(*transport, config(random, &trust));
        REQUIRE(client);
        const auto shake = client->handshake();
        CHECK_MESSAGE(shake, (shake ? std::string_view() : shake.error().detail()));
    }
}

TEST_CASE("tls: before pairing, any key is taken and shown; no token goes over it")
{
    posix::SystemRandom random;
    ServerTrust trust;
    trust.allow_unverified();
    auto transport = test::make_tls_transport(&trust, {}, random);
    REQUIRE(transport);
    auto client = Client::create(*transport, config(random, &trust));
    REQUIRE(client);
    REQUIRE(client->handshake());
    REQUIRE(trust.seen());
    CHECK(same_digest(*trust.seen(), server_spki()));
    const auto short_text = short_form(*trust.seen());
    CHECK(std::string_view(short_text.data(), short_text.size()).size() == 19);

    REQUIRE(client->set_bearer_token("et_never-sent"));
    const auto page = client->apps();
    REQUIRE_FALSE(page);
    CHECK(page.error().category() == Category::refused);

    // Pinned as seen: the same connection's key goes on
    trust.pin(*trust.seen());
    client->clear_bearer_token();
    CHECK(client->handshake());
}

namespace
{

// A peer's connection (SPEC.md § 19.6): the key it shows goes to the check
// before anything is sent.
class KeyCheck final : public ConnectionCheck
{
  public:
    explicit KeyCheck(bool accepts)
        : accepts_(accepts)
    {
    }
    bool accept(std::span<const std::uint8_t> spki_der) override
    {
        ++calls;
        shown = Sha256::of(std::as_bytes(spki_der));
        return accepts_;
    }
    unsigned calls = 0;
    Digest shown {};

  private:
    bool accepts_;
};

class StatusHandler final : public ResponseHandler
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

TEST_CASE(
    "tls: a peer's connection shows its key to the check before the request, whatever the CA store says")
{
    posix::SystemRandom random;
    // The server's own trust is another one's: a pin that is not this key
    ServerTrust trust;
    Digest other = server_spki();
    other[0] ^= 0x80U;
    trust.pin(other);
    auto transport = test::make_tls_transport(&trust, {}, random);
    REQUIRE(transport);
    const std::string target = env("LANTERN_TEST_TLS") + "/";
    {
        KeyCheck check(true);
        StatusHandler handler;
        Request request;
        request.url   = target;
        request.check = &check;
        REQUIRE(transport->send(request, handler));
        CHECK(check.calls == 1);
        CHECK(same_digest(check.shown, server_spki()));
        CHECK(handler.status != 0);
    }
    {
        // Refused: nothing is sent, and the answer never starts
        KeyCheck check(false);
        StatusHandler handler;
        Request request;
        request.url     = target;
        request.check   = &check;
        const auto sent = transport->send(request, handler);
        REQUIRE_FALSE(sent);
        CHECK(sent.error().category() == Category::refused);
        CHECK(check.calls == 1);
        CHECK(handler.status == 0);
    }
    {
        // Without a check, the pin of the server's key still decides
        StatusHandler handler;
        Request request;
        request.url     = target;
        const auto sent = transport->send(request, handler);
        REQUIRE_FALSE(sent);
        CHECK(sent.error().category() == Category::refused);
    }
}

TEST_CASE("tls: a mirror's connection asks the CA store, not the server's pin (SPEC.md 19.7, L-19.7-6)")
{
    posix::SystemRandom random;
    // The server's own key pinned: a mirror that shows it is not vouched for by that
    ServerTrust trust;
    trust.pin(server_spki());
    const std::string target = env("LANTERN_TEST_TLS") + "/";
    const auto ask           = [&](Transport& transport, bool by_ca)
    {
        StatusHandler handler;
        Request request;
        request.url      = target;
        request.by_ca    = by_ca;
        request.patience = std::chrono::seconds(10);
        const auto sent  = transport.send(request, handler);
        CHECK(sent.has_value() == (handler.status != 0));
        return sent.has_value();
    };
    const auto nobody = test::make_tls_transport(&trust, {}, random);
    REQUIRE(nobody);
    CHECK(ask(*nobody, false)); // the server
    CHECK_FALSE(ask(*nobody, true)); // a mirror at the same address, over a connection of its own
    CHECK(ask(*nobody, false));

    // Vouched for by a CA, and another key than the server's
    Digest other = server_spki();
    other[0] ^= 0x80U;
    trust.pin(other);
    const auto vouched = test::make_tls_transport(&trust, "tls-cert.pem", random);
    REQUIRE(vouched);
    CHECK_FALSE(ask(*vouched, false));
    if (test::tls_checks_ip_names())
        CHECK(ask(*vouched, true));
}

namespace
{

// What a mirror's connection shows once the CA store vouched for it.
class Witness final : public ConnectionCheck
{
  public:
    bool accepts   = true;
    unsigned calls = 0;
    Digest shown {};
    bool accept(std::span<const std::uint8_t> spki_der) override
    {
        ++calls;
        shown = Sha256::of(std::as_bytes(spki_der));
        return accepts;
    }
};

} // namespace

TEST_CASE("tls: a mirror's key is shown before the request leaves, after the CA store's word (L-27.6-3)")
{
    posix::SystemRandom random;
    ServerTrust trust;
    trust.pin(server_spki());
    const std::string target = env("LANTERN_TEST_TLS") + "/";
    Witness witness;
    const auto ask = [&](Transport& transport)
    {
        StatusHandler handler;
        Request request;
        request.url     = target;
        request.by_ca   = true;
        request.witness = &witness;
        const auto sent = transport.send(request, handler);
        CHECK(sent.has_value() == (handler.status != 0));
        return sent.has_value();
    };
    // Nobody vouches for this key: the witness cannot make up for it
    const auto nobody = test::make_tls_transport(&trust, {}, random);
    REQUIRE(nobody);
    CHECK_FALSE(ask(*nobody));

    if (!test::tls_checks_ip_names())
        return;
    const auto vouched = test::make_tls_transport(&trust, "tls-cert.pem", random);
    REQUIRE(vouched);
    // At each request, on a connection that was kept too
    for (unsigned i = 1; i <= 2; ++i)
    {
        witness.calls = 0;
        witness.shown = {};
        CHECK(ask(*vouched));
        CHECK(witness.calls == 1);
        CHECK(witness.shown == server_spki());
    }
    witness.accepts = false;
    CHECK_FALSE(ask(*vouched));
}
