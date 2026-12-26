// A server's companions (SPEC.md § 26): the vectors, and the client against a transport that answers from
// memory. Every name here is made up.
#include <doctest.h>

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "support.hpp"

using namespace lantern;
using lantern::test::Answer;
using lantern::test::FakeTransport;
using lantern::test::Recorded;
using lantern::test::spec_file;

namespace
{

constexpr std::string_view house = "0b8e4c12-7a3d-4f65-9e21-5c7d8a9b0e3f";
constexpr std::string_view other = "c3a1f0de-52b7-4d18-8f4e-6a9b1c2d3e4f";

json::Document vectors()
{
    const std::string text = spec_file("vectors/companions.json");
    REQUIRE_FALSE(text.empty());
    auto document = json::parse(text);
    REQUIRE(document);
    return std::move(*document);
}

const json::Value& cases(const json::Document& document, std::string_view name)
{
    const json::Value* found = document.root().find(name);
    REQUIRE(found != nullptr);
    REQUIRE_FALSE(found->items().empty());
    return *found;
}

std::string_view text_at(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    return found != nullptr && found->is_string() ? found->text() : std::string_view {};
}

bool flag_at(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    return found != nullptr && found->kind() == json::Kind::boolean && found->boolean();
}

std::vector<std::string_view> texts_at(const json::Value& value, std::string_view key)
{
    std::vector<std::string_view> out;
    const json::Value* found = value.find(key);
    REQUIRE(found != nullptr);
    for (const json::Value& item : found->items())
        out.push_back(item.text());
    return out;
}

std::optional<Digest> digest_at(const json::Value& value, std::string_view key)
{
    const auto text = text_at(value, key);
    return text.empty() ? std::nullopt : digest_from_hex(text);
}

std::string text_of(const json::Value& value)
{
    String text;
    REQUIRE(write_canonical_json(value, text));
    return std::string(text);
}

// The companions of a list's `items`, as the client reads them.
Companions read_items(const json::Value& items)
{
    const auto read = read_companions(R"({"schema": 1, "items": )" + text_of(items) + "}");
    REQUIRE_MESSAGE(read, (read ? std::string() : std::string(read.error().detail())));
    REQUIRE(*read);
    return **read;
}

void check_same(const Companion& read, const json::Value& expected)
{
    CHECK(read.uid == text_at(expected, "uid"));
    CHECK(read.name == text_at(expected, "name"));
    CHECK(std::vector<std::string_view>(read.urls.begin(), read.urls.end()) == texts_at(expected, "urls"));
    CHECK(read.spki == digest_at(expected, "spki"));
}

struct Setup
{
    FakeTransport transport;
    std::optional<Client> client;
    std::string answer;
    std::uint16_t status = 200;

    Setup(const Setup&)            = delete;
    Setup& operator=(const Setup&) = delete;

    explicit Setup(std::string_view companions = "1")
    {
        ClientConfig config;
        config.origin     = "https://shelf.example.org";
        config.user_agent = "LanternTests/0.12";
        auto made         = Client::create(transport, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        const std::string handshake
            = R"({"schema": 1, "uid": "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14", "name": "Living room shelf",)"
              R"( "base": "/api/lantern", "versions": [1], "platforms": ["switch"],)"
              R"( "account": {"state": "active", "scopes": ["library"], "bound": true}, "features": {"library": 1,)"
              R"( "titles": 0, "changes": 0, "sections": 0, "homebrew": 0, "saves": 0, "cheats": 0, "requests": 0,)"
              R"( "companions": )"
            + std::string(companions) + R"(}, "limits": {"page_size": 500}})";
        transport.respond = [this, handshake](const Recorded& request)
        {
            Answer out;
            const bool shaking = request.url.ends_with("/.well-known/lantern");
            out.status         = shaking ? 200 : status;
            out.body           = shaking ? handshake : answer;
            if (out.status >= 400)
                out.headers = { { "Content-Type", "application/problem+json" }, { "Retry-After", "60" } };
            return out;
        };
        const auto hello = client->handshake();
        REQUIRE_MESSAGE(hello, (hello ? std::string() : std::string(hello.error().detail())));
        transport.requests.clear();
    }
};

std::string invitation(std::string_view uid, std::string_view code = "R7WK-3NXD-V9QH-5TMB")
{
    return R"({"schema": 1, "uid": ")" + std::string(uid) + R"(", "code": ")" + std::string(code)
        + R"(", "scopes": ["library"], "rating_cap": {"age": 12}, "expires": "2026-12-26T10:30:00Z"})";
}

} // namespace

// L-26.3-1
TEST_CASE("companions: what a client reads of a list, as in the vectors")
{
    const auto document = vectors();
    for (const json::Value& item : cases(document, "lists").items())
    {
        CAPTURE(text_at(item, "name"));
        const json::Value* given = item.find("document");
        REQUIRE(given != nullptr);
        const json::Value* expected = item.find("reads");
        REQUIRE(expected != nullptr);
        if (!given->is_object()) // the caller is told so, and has no list all the same
        {
            CHECK(!read_companions(text_of(*given)));
            CHECK(expected->items().empty());
            continue;
        }
        const auto read = read_companions(text_of(*given));
        REQUIRE_MESSAGE(read, (read ? std::string() : std::string(read.error().detail())));
        REQUIRE(*read);
        const auto& items = (*read)->items;
        REQUIRE(items.size() == expected->items().size());
        for (std::size_t i = 0; i < items.size(); ++i)
            check_same(items[i], expected->items()[i]);
    }
}

// L-26.3-2, L-26.3-4
TEST_CASE("companions: those a client offers, as in the vectors")
{
    const auto document = vectors();
    const auto list     = read_items(cases(document, "items"));
    for (const json::Value& item : cases(document, "offers").items())
    {
        CAPTURE(text_at(item, "name"));
        const auto known   = texts_at(item, "known");
        const auto refused = texts_at(item, "refused");
        std::vector<std::string_view> offers;
        for (const Companion& there : list.items)
        {
            if (may_offer(there,
                    { .known = known, .refused = refused, .by_companion = flag_at(item, "by_companion") }))
                offers.emplace_back(there.uid);
        }
        CHECK(offers == texts_at(item, "offers"));
    }
}

// L-26.3-5
TEST_CASE("companions: where an invitation's code may go, as in the vectors")
{
    const auto document = vectors();
    for (const json::Value& item : cases(document, "redeem").items())
    {
        CAPTURE(text_at(item, "name"));
        const json::Value* there = item.find("companion");
        REQUIRE(there != nullptr);
        Companion companion;
        companion.uid  = text_at(*there, "uid");
        companion.spki = digest_at(*there, "spki");
        CHECK(may_redeem(
                  companion, text_at(item, "uid"), digest_at(item, "presented"), flag_at(item, "vouched"))
            == flag_at(item, "may"));
    }
}

// L-26.3-9, L-26.3-10
TEST_CASE("companions: a server at another address, as in the vectors")
{
    const auto document = vectors();
    for (const json::Value& item : cases(document, "moved").items())
    {
        CAPTURE(text_at(item, "name"));
        const auto does    = at_new_address(digest_at(item, "pinned"), text_at(item, "uid"),
               text_at(item, "said"), digest_at(item, "presented"), flag_at(item, "vouched"));
        const auto expects = text_at(item, "does");
        CHECK(does
            == (expects == "use"       ? MovedServer::use
                    : expects == "ask" ? MovedServer::ask
                                       : MovedServer::stop));
    }
}

TEST_CASE("companions: an address is an origin, and nothing more")
{
    CHECK(is_companion_url("https://[2001:db8::1]:8443"));
    CHECK(is_companion_url("https://shelf.example.org"));
    for (const std::string_view wrong : { "https://shelf.example.org:65536", "https://shelf.example.org:0",
             "https://shelf.example.org:", "https://shelf.example.org/", "https://[2001:db8::1", "https://",
             "https://mira@shelf.example.org", "https://Shelf.example.org", "http://shelf.example.org" })
    {
        CAPTURE(wrong);
        CHECK_FALSE(is_companion_url(wrong));
    }
}

TEST_CASE("companions client: the list and an invitation")
{
    Setup setup;
    CHECK(setup.client->offers(Family::companions) == 1);
    setup.answer = R"({"schema": 1, "items": [{"uid": ")" + std::string(house)
        + R"(", "name": "Holiday house", "urls": ["https://holidays.example.org"]}]})";
    const auto list = setup.client->companions();
    REQUIRE(list);
    REQUIRE(*list);
    REQUIRE((*list)->items.size() == 1);
    CHECK((*list)->items.front().name == "Holiday house");

    setup.status    = 201;
    setup.answer    = invitation(house);
    const auto made = setup.client->companion_invitation(house);
    REQUIRE(made);
    REQUIRE(*made);
    CHECK((*made)->code == "R7WK-3NXD-V9QH-5TMB");
    CHECK((*made)->rating_cap->age == 12);
    REQUIRE(setup.transport.requests.size() == 2);
    CHECK(setup.transport.requests.back().method == "POST");
    CHECK(setup.transport.requests.back().url
        == "https://shelf.example.org/api/lantern/v1/companions/" + std::string(house) + "/invitation");
    CHECK(setup.transport.requests.back().body.empty());
}

TEST_CASE("companions client: an invitation that is not the one asked for")
{
    Setup setup;
    setup.status = 201;
    for (const auto& answer :
        { invitation(other), invitation(house, "R7WK"), invitation(house, "../../account") })
    {
        setup.answer    = answer;
        const auto made = setup.client->companion_invitation(house);
        REQUIRE_FALSE(made);
        CHECK(made.error().category() == Category::invalid_response);
    }
    setup.transport.requests.clear();
    CHECK(setup.client->companion_invitation("../apps").error().category() == Category::usage);
    CHECK(setup.transport.requests.empty());

    setup.status = 503;
    setup.answer
        = R"({"schema": 1, "type": "about:blank", "title": "Away", "status": 503, "code": "unavailable"})";
    const auto away = setup.client->companion_invitation(house);
    REQUIRE_FALSE(away);
    CHECK(away.error().retry_after() == 60);
}

// L-26-3: a server that names none is not asked
TEST_CASE("companions client: a server without the family")
{
    Setup setup("0");
    CHECK(setup.client->companions().error().category() == Category::unsupported);
    CHECK(setup.client->companion_invitation(house).error().category() == Category::unsupported);
    CHECK(setup.transport.requests.empty());
}
