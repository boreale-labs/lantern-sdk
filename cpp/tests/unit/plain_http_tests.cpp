// Plain HTTP on a local network (SPEC.md § 2.6): the specification's vectors,
// and what a client does and does not do over it.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "support.hpp"

using namespace lantern;
using lantern::test::Answer;
using lantern::test::FakeTransport;
using lantern::test::Recorded;
using lantern::test::spec_file;

namespace
{

constexpr std::string_view home = "http://192.168.1.20:8080";

constexpr std::string_view handshake_json = R"({"schema":1,"uid":"6f1c2a8e-0000-4000-8000-000000000001",
    "name":"Living room shelf","base":"/api/lantern","versions":[1],"platforms":["switch"],
    "account":{"state":"anonymous","scopes":[]},"auth":{"bearer_only":false,"skew":300},
    "features":{"library":2,"pairing":1,"signatures":1}})";

constexpr std::string_view code_json = R"({"schema":1,"code":"ABCD-EFGH",
    "verify":"http://192.168.1.20:8080/pair","verify_complete":"http://192.168.1.20:8080/pair?code=ABCD-EFGH",
    "poll":"/api/lantern/v1/pairing/p_1","interval":5,"expires":600})";

class CountingRandom final : public RandomSource
{
  public:
    Result<void> fill(std::span<std::uint8_t> out) override
    {
        for (auto& byte : out)
            byte = next_++;
        return {};
    }

  private:
    std::uint8_t next_ = 1;
};

class OneServer final : public CredentialStore
{
  public:
    std::optional<Credentials> record;
    Result<std::optional<Credentials>> load(std::string_view /*uid*/, Allocator /*allocator*/) override
    {
        return record;
    }
    Result<void> store(std::string_view /*uid*/, const Credentials& credentials) override
    {
        record = credentials;
        return {};
    }
    Result<void> erase(std::string_view /*uid*/) override
    {
        record.reset();
        return {};
    }
};

ClientConfig config(RandomSource* random = nullptr)
{
    ClientConfig c;
    c.origin     = home;
    c.user_agent = "LanternTests/0.3";
    c.plain_http = true;
    c.random     = random;
    return c;
}

Answer ok_json(std::string_view body, std::uint16_t status = 200)
{
    Answer a;
    a.status = status;
    a.body   = std::string(body);
    return a;
}

void serve(FakeTransport& transport, std::string_view handshake = handshake_json)
{
    transport.checks  = true;
    transport.respond = [handshake](const Recorded& r)
    {
        if (r.url.ends_with("/.well-known/lantern"))
            return ok_json(handshake);
        if (r.url.ends_with("/pairing"))
            return ok_json(code_json, 201);
        return ok_json(
            R"({"schema":1,"token":"t0ken","token_type":"Bearer","bound":true,"scopes":["library"]})");
    };
}

std::string_view text_of(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    REQUIRE(found != nullptr);
    return found->text();
}

} // namespace

TEST_CASE("plain HTTP: the specification's vectors (vectors/server-addresses.json)")
{
    const std::string text = spec_file("vectors/server-addresses.json");
    REQUIRE(!text.empty());
    json::Limits limits;
    limits.max_depth  = 16;
    const auto parsed = json::parse(text, limits);
    REQUIRE(parsed);

    const json::Value* cases = parsed->root().find("cases");
    REQUIRE(cases != nullptr);
    for (const json::Value& each : cases->items())
    {
        CAPTURE(text_of(each, "name"));
        const json::Value* local = each.find("local");
        REQUIRE(local != nullptr);
        const auto said = is_local_network_address(text_of(each, "address"));
        if (local->kind() == json::Kind::null)
            CHECK_FALSE(said.has_value());
        else
            CHECK(said == local->boolean());
    }

    static const std::map<std::string_view, AddressSource> sources { { "typed", AddressSource::typed },
        { "discovery", AddressSource::discovery }, { "invitation", AddressSource::invitation },
        { "companion", AddressSource::companion }, { "document", AddressSource::document },
        { "redirect", AddressSource::redirect } };
    static const std::map<std::string_view, PlainDecision> decisions_of { { "refuse", PlainDecision::refuse },
        { "ask", PlainDecision::ask }, { "connect", PlainDecision::connect } };
    const json::Value* decisions = parsed->root().find("decisions");
    REQUIRE(decisions != nullptr);
    for (const json::Value& each : decisions->items())
    {
        CAPTURE(text_of(each, "name"));
        const json::Value* chosen     = each.find("chosen");
        const json::Value* signatures = each.find("signatures");
        REQUIRE(chosen != nullptr);
        REQUIRE(signatures != nullptr);
        PlainChoice choice = PlainChoice::none;
        if (chosen->kind() != json::Kind::null)
            choice = chosen->text() == "once" ? PlainChoice::once
                : chosen->text() == "kept"    ? PlainChoice::kept
                                              : PlainChoice::other;
        CHECK(plain_http_decision(text_of(each, "address"), sources.at(text_of(each, "source")), choice,
                  signatures->boolean())
            == decisions_of.at(text_of(each, "do")));
    }
}

TEST_CASE("plain HTTP: addresses written badly are no address")
{
    for (const std::string_view bad : { "", "192.168.1", "192.168.01.20", "192.168.1.256", ":::", "1::2::3",
             "fd00:", "fd00::12345", "fd00::g", "1:2:3:4:5:6:7:8:9", "::192.168.1.20:1" })
    {
        CAPTURE(bad);
        CHECK_FALSE(is_local_network_address(bad).has_value());
    }
    CHECK(is_local_network_address("fd00:1:2:3:4:5:6:7") == true);
    CHECK(is_local_network_address("0:0:0:0:0:ffff:10.0.0.1") == true);
}

TEST_CASE("plain HTTP: the client is made for a chosen local address, with a transport that checks")
{
    FakeTransport transport;
    CHECK_FALSE(Client::create(transport, config())); // it does not check addresses
    transport.checks = true;
    const auto made  = Client::create(transport, config());
    REQUIRE(made);
    CHECK(made->plain_http());
    auto c       = config();
    c.plain_http = false;
    CHECK_FALSE(Client::create(transport, c)); // nothing chosen
    c        = config();
    c.origin = "http://203.0.113.9";
    CHECK_FALSE(Client::create(transport, c)); // public, whatever was chosen
    c.origin = "http://169.254.12.34";
    CHECK_FALSE(Client::create(transport, c));
    c.origin = "http://shelf.local:8080";
    CHECK(Client::create(transport, c)); // judged at each connection
    c.origin         = "https://shelf.example.org";
    const auto https = Client::create(transport, c);
    REQUIRE(https);
    CHECK_FALSE(https->plain_http());
}

TEST_CASE("plain HTTP: nothing is sent to an address that is not local")
{
    FakeTransport transport;
    serve(transport);
    transport.address = "203.0.113.9";
    auto c            = config();
    c.origin          = "http://shelf.example.org";
    auto client       = Client::create(transport, c);
    REQUIRE(client);
    const auto shake = client->handshake();
    REQUIRE_FALSE(shake);
    CHECK(shake.error().category() == Category::refused);
    CHECK(transport.requests.empty());
}

TEST_CASE("plain HTTP: no bearer-only token")
{
    FakeTransport transport;
    serve(transport);
    auto client = Client::create(transport, config());
    REQUIRE(client);
    REQUIRE(client->set_bearer_token("t0ken"));
    const auto shake = client->handshake();
    REQUIRE_FALSE(shake);
    CHECK(shake.error().category() == Category::refused);
    CHECK(transport.requests.empty());
}

TEST_CASE("plain HTTP: a pairing is bound to a key, whose fingerprint takes the server's place")
{
    CountingRandom random;
    OneServer store;
    FakeTransport transport;
    serve(transport);
    auto client = Client::create(transport, config(&random));
    REQUIRE(client);
    const auto first = client->handshake();
    INFO((first ? std::string_view("ok") : first.error().detail()));
    REQUIRE(first);
    const std::array<std::string_view, 1> scopes { "library" };
    PairingOptions options;
    options.device   = "Lea's console";
    options.scopes   = scopes;
    options.bind_key = false;
    CHECK_FALSE(client->start_pairing(options));
    options.bind_key = true;
    options.store    = &store;
    auto pairing     = client->start_pairing(options);
    REQUIRE(pairing);
    REQUIRE(pairing->key);
    const auto own = short_form(Sha256::of(std::as_bytes(std::span(pairing->key->public_key()))));
    CHECK(pairing->fingerprint_view() == std::string_view(own.data(), own.size()));

    const auto polled = client->poll_pairing(*pairing, &store);
    INFO((polled ? std::string_view("ok") : polled.error().detail()));
    REQUIRE(polled);
    CHECK(*polled == PollState::paired);
    REQUIRE(store.record);
    CHECK(store.record->key);
    CHECK_FALSE(store.record->spki);
    REQUIRE(client->handshake());
    CHECK(transport.requests.back().header("Authorization") != nullptr);
    CHECK(transport.requests.back().header("Signature") != nullptr);
}

TEST_CASE("plain HTTP: a server that binds no token to a key is not paired")
{
    CountingRandom random;
    FakeTransport transport;
    serve(transport, R"({"schema":1,"uid":"6f1c2a8e-0000-4000-8000-000000000001","name":"Shelf",
        "base":"/api/lantern","versions":[1],"platforms":["switch"],"account":{"state":"anonymous","scopes":[]},
        "features":{"library":2,"pairing":1,"signatures":0}})");
    auto client = Client::create(transport, config(&random));
    REQUIRE(client);
    REQUIRE(client->handshake());
    const std::array<std::string_view, 1> scopes { "library" };
    PairingOptions options;
    options.device     = "Lea's console";
    options.scopes     = scopes;
    const auto pairing = client->start_pairing(options);
    REQUIRE_FALSE(pairing);
    CHECK(pairing.error().category() == Category::refused);
}

TEST_CASE("plain HTTP: what was got over HTTPS is not used (L-2.6-11)")
{
    CountingRandom random;
    OneServer store;
    FakeTransport transport;
    serve(transport);
    auto client = Client::create(transport, config(&random));
    REQUIRE(client);
    REQUIRE(client->handshake());

    Credentials kept;
    kept.token  = "t0ken";
    kept.key    = Ed25519Seed {};
    kept.origin = "https://192.168.1.20:8080";
    store.record.emplace(kept);
    CHECK(client->sign_in(store) == false);
    CHECK_FALSE(client->has_token());
    store.record->origin = "";
    CHECK(client->sign_in(store) == false);
    store.record->origin = home;
    store.record->key.reset();
    CHECK(client->sign_in(store) == false);
    store.record->key = Ed25519Seed {};
    CHECK(client->sign_in(store) == true);
}
