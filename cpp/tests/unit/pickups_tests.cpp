// Games left for a console (SPEC.md § 23): the vectors, what is refused before it is sent, and the client
// against a transport that answers from memory. Every name here is made up.
#include <doctest.h>

#include <optional>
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

constexpr std::string_view game     = "0100ABCD00010000";
constexpr std::string_view base_url = "https://shelf.example.org/api/lantern/v1";
constexpr std::string_view pickup_json
    = R"({"schema": 1, "id": "pk_81", "platform": "switch", "title_id": "0100ABCD00010000",)"
      R"( "name": "Frostline Tales", "console": "d_4kP9", "state": "queued", "by": "Lea's phone",)"
      R"( "created": "2026-12-24T09:12:00Z", "updated": "2026-12-24T09:14:00Z", "expires": "2027-01-23T09:12:00Z"})";
constexpr std::string_view console_json
    = R"({"schema": 1, "id": "d_4kP9", "device": "Living room", "platform": "switch", "accept": "ask",)"
      R"( "current": true, "last_used": "2026-12-24T09:12Z"})";

constexpr std::string_view no_pickups
    = R"({"library": 1, "titles": 0, "changes": 0, "sections": 0, "homebrew": 0, "saves": 0, "cheats": 0,)"
      R"( "requests": 0})";
constexpr std::string_view all_features
    = R"({"library": 1, "titles": 0, "changes": 0, "sections": 0, "homebrew": 0, "saves": 0, "cheats": 0,)"
      R"( "requests": 0, "pickups": 1})";

json::Document vectors()
{
    const std::string text = spec_file("vectors/pickups.json");
    REQUIRE_FALSE(text.empty());
    auto document = json::parse(text);
    REQUIRE(document);
    return std::move(*document);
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

std::string_view name_of(PickupStep step)
{
    switch (step)
    {
        case PickupStep::change:
            return "change";
        case PickupStep::same:
            return "same";
        case PickupStep::conflict:
            return "conflict";
        case PickupStep::bad:
            return "bad";
    }
    return "";
}

std::string_view name_of(PickupAction action)
{
    switch (action)
    {
        case PickupAction::skip:
            return "skip";
        case PickupAction::decline:
            return "decline";
        case PickupAction::installed:
            return "installed";
        case PickupAction::ask:
            return "ask";
        case PickupAction::queue:
            return "queue";
    }
    return "";
}

struct Setup
{
    FakeTransport transport;
    std::optional<Client> client;
    std::string answer;
    std::uint16_t status = 200;

    Setup(const Setup&)            = delete;
    Setup& operator=(const Setup&) = delete;

    explicit Setup(std::string_view features = all_features, std::string_view platform = "switch")
    {
        ClientConfig config;
        config.origin     = "https://shelf.example.org";
        config.user_agent = "LanternTests/0.12";
        config.platform   = platform;
        auto made         = Client::create(transport, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        const std::string handshake
            = R"({"schema": 1, "uid": "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14", "name": "Living room shelf",)"
              R"( "base": "/api/lantern", "versions": [1], "platforms": ["switch"],)"
              R"( "account": {"state": "active", "scopes": ["library", "pickups"], "bound": false}, "features": )"
            + std::string(features)
            + R"(, "auth": {"bearer_only": true, "skew": 300}, "limits": {"page_size": 500, "pickup_days": 30,)"
              R"( "pickups_per_console": 50, "pickups_per_account": 200}, "pages": ["title"]})";
        transport.respond = [this, handshake](const Recorded& request)
        {
            Answer out;
            const bool shaking = request.url.ends_with("/.well-known/lantern");
            out.status         = shaking ? 200 : status;
            out.body           = shaking ? handshake : answer;
            if (out.status >= 400)
                out.headers = { { "Content-Type", "application/problem+json" } };
            return out;
        };
        const auto hello = client->handshake();
        REQUIRE_MESSAGE(hello, (hello ? std::string() : std::string(hello.error().detail())));
        REQUIRE(client->set_bearer_token("lt_lea-0123456789"));
        transport.requests.clear();
    }

    // The one request made since the last call, as "METHOD /path".
    std::string sent()
    {
        REQUIRE(transport.requests.size() == 1);
        const Recorded& request = transport.requests.front();
        REQUIRE(request.url.starts_with(base_url));
        std::string out = request.method + " " + request.url.substr(base_url.size());
        body            = request.body;
        transport.requests.clear();
        return out;
    }
    std::string body;
};

PickupCreate games_for(std::string_view console)
{
    PickupCreate out;
    out.client_id = "c_0123456789abcdef";
    out.platform  = "switch";
    out.title_ids.emplace_back(game);
    out.consoles.emplace_back(console);
    return out;
}

} // namespace

// L-23.3-1, L-23.3-2
TEST_CASE("pickups: the steps of a state, as in the vectors")
{
    const auto document      = vectors();
    const json::Value* steps = document.root().find("steps");
    REQUIRE(steps != nullptr);
    CHECK_FALSE(steps->items().empty());
    for (const json::Value& step : steps->items())
    {
        const auto from = text_at(step, "from");
        const auto to   = text_at(step, "to");
        CAPTURE(from);
        CAPTURE(to);
        CHECK(name_of(pickup_step(from, to, text_at(step, "reason"))) == text_at(step, "server"));
    }
    CHECK(can_say_pickup("failed", "space"));
    CHECK_FALSE(can_say_pickup("failed"));
    CHECK_FALSE(can_say_pickup("failed", "rain"));
    CHECK_FALSE(can_say_pickup("seen", "space"));
    CHECK_FALSE(can_say_pickup("waiting"));
}

// L-23.1-1, L-23.3-7, L-23.4-1, L-23.4-2
TEST_CASE("pickups: what a console does with one, as in the vectors")
{
    const auto document      = vectors();
    const json::Value* cases = document.root().find("cases");
    REQUIRE(cases != nullptr);
    CHECK_FALSE(cases->items().empty());
    for (const json::Value& item : cases->items())
    {
        CAPTURE(text_at(item, "name"));
        const json::Value* doc = item.find("pickup");
        REQUIRE(doc != nullptr);
        Pickup pickup;
        pickup.platform         = text_at(*doc, "platform");
        pickup.title_id         = text_at(*doc, "title_id");
        pickup.console          = text_at(*doc, "console");
        pickup.state            = text_at(*doc, "state");
        const json::Value* held = item.find("held");
        PickupConsoleState here;
        here.console = text_at(item, "console");
        here.accept  = text_at(item, "accept");
        here.capped  = flag_at(item, "capped");
        for (const json::Value& title : held->items())
            here.held = here.held || title.text() == pickup.title_id;
        CHECK(name_of(pickup_action(pickup, here)) == text_at(item, "does"));
    }
}

TEST_CASE("pickups client: the consoles, and what this one does")
{
    Setup setup;
    CHECK(setup.client->offers(Family::pickups) == 1);
    CHECK(setup.client->server()->limits->pickup_days == 30);
    setup.answer        = R"({"schema": 1, "items": [)" + std::string(console_json) + R"(], "next": null})";
    const auto consoles = setup.client->pickup_consoles("switch", { .page_size = 20, .cursor = "c 1" });
    REQUIRE(consoles);
    REQUIRE(*consoles);
    REQUIRE((*consoles)->items.size() == 1);
    CHECK((*consoles)->items.front().device == "Living room");
    CHECK((*consoles)->items.front().current == true);
    CHECK(setup.sent() == "GET /pickups/consoles?platform=switch&page_size=20&cursor=c%201");

    setup.answer    = console_json;
    const auto said = setup.client->say_what_pickups_do("ask");
    REQUIRE(said);
    CHECK((*said)->id == "d_4kP9");
    CHECK(setup.sent() == "PUT /pickups/consoles/current");
    CHECK(setup.body == R"({"schema":1,"accept":"ask"})");
    CHECK(setup.client->say_what_pickups_do("always").error().category() == Category::usage);

    // A console says it for a platform
    Setup bare(all_features, "");
    CHECK(bare.client->say_what_pickups_do("none").error().category() == Category::usage);
    CHECK(bare.transport.requests.empty());
    bare.answer = console_json;
    CHECK(bare.client->say_what_pickups_do("none", "switch"));
    CHECK(bare.sent() == "PUT /pickups/consoles/current?platform=switch");
}

TEST_CASE("pickups client: read, said and withdrawn")
{
    Setup setup;
    setup.answer
        = R"({"schema": 1, "items": [)" + std::string(pickup_json) + R"(], "total": 1, "next": null})";
    const auto page = setup.client->pickups({ .console = "current", .state = "open" });
    REQUIRE(page);
    REQUIRE(*page);
    REQUIRE((*page)->items.size() == 1);
    CHECK((*page)->items.front().by == "Lea's phone");
    CHECK(setup.sent() == "GET /pickups?console=current&state=open");
    CHECK(setup.client->pickups({ .state = "lost" }).error().category() == Category::usage);

    setup.answer = pickup_json;
    CHECK(setup.client->say_pickup("pk_81", "queued"));
    CHECK(setup.sent() == "PUT /pickups/pk_81/state");
    CHECK(setup.body == R"({"schema":1,"state":"queued"})");
    CHECK(setup.client->say_pickup("pk_81", "failed", "space"));
    CHECK(setup.sent() == "PUT /pickups/pk_81/state");
    CHECK(setup.body == R"({"schema":1,"state":"failed","reason":"space"})");
    CHECK(setup.client->say_pickup("pk_81", "failed").error().category() == Category::usage);
    CHECK(setup.client->say_pickup("pk_81", "expired").error().category() == Category::usage);
    CHECK(setup.client->say_pickup("", "seen").error().category() == Category::usage);
    CHECK(setup.client->withdraw_pickup("").error().category() == Category::usage);
    CHECK(setup.transport.requests.empty());

    setup.status = 204;
    setup.answer.clear();
    CHECK(setup.client->withdraw_pickup("pk/81"));
    CHECK(setup.sent() == "DELETE /pickups/pk%2F81");
}

// L-23.2-1
TEST_CASE("pickups client: games left, and what is refused before it is sent")
{
    Setup setup;
    setup.status = 201;
    setup.answer = R"({"schema": 1, "items": [)" + std::string(pickup_json)
        + R"(], "refused": [{"title_id": "0100ABCD00010000", "console": "d_9", "reason": "full"}]})";
    const auto left = setup.client->leave_pickups(games_for("d_4kP9"));
    REQUIRE(left);
    REQUIRE(*left);
    CHECK((*left)->items.size() == 1);
    REQUIRE((*left)->refused.size() == 1);
    CHECK((*left)->refused.front().reason == "full");
    CHECK(setup.sent() == "POST /pickups");
    CHECK(setup.body
        == R"({"schema":1,"client_id":"c_0123456789abcdef","platform":"switch","title_ids":["0100ABCD00010000"],)"
           R"("consoles":["d_4kP9"]})");
    PickupCreate every = games_for("d_4kP9");
    every.consoles.clear();
    every.all = true;
    CHECK(setup.client->leave_pickups(every));
    CHECK(setup.sent() == "POST /pickups");
    CHECK(setup.body.ends_with(R"("title_ids":["0100ABCD00010000"],"all":true})"));

    const auto refuses = [&](auto change)
    {
        PickupCreate games = games_for("d_4kP9");
        change(games);
        const auto answered = setup.client->leave_pickups(games);
        return !answered && answered.error().category() == Category::usage;
    };
    CHECK(refuses([](PickupCreate& games) { games.client_id = "short"; }));
    CHECK(refuses([](PickupCreate& games) { games.platform = "web"; }));
    CHECK(refuses([](PickupCreate& games) { games.title_ids.clear(); }));
    CHECK(refuses([](PickupCreate& games) { games.title_ids.emplace_back(game); }));
    CHECK(refuses([](PickupCreate& games) { games.title_ids.emplace_back("0100abcd00020000"); }));
    CHECK(refuses(
        [](PickupCreate& games)
        {
            for (char digit = '2'; digit <= '9'; ++digit)
                games.title_ids.emplace_back(std::string("0100ABCD000") + digit + "0000");
        }));
    CHECK(refuses([](PickupCreate& games) { games.consoles.clear(); }));
    CHECK(refuses([](PickupCreate& games) { games.consoles.emplace_back("d_4kP9"); }));
    CHECK(refuses([](PickupCreate& games) { games.all = true; }));
    CHECK(refuses([](PickupCreate& games) { games.all = false; }));
    CHECK(setup.transport.requests.empty());
}

TEST_CASE("pickups client: nothing is asked of a server that does not offer them")
{
    Setup setup(no_pickups);
    CHECK(setup.client->pickups().error().category() == Category::unsupported);
    CHECK(setup.client->pickup_consoles().error().category() == Category::unsupported);
    CHECK(setup.client->say_what_pickups_do("ask").error().category() == Category::unsupported);
    CHECK(setup.client->leave_pickups(games_for("d_1")).error().category() == Category::unsupported);
    CHECK(setup.client->say_pickup("pk_81", "seen").error().category() == Category::unsupported);
    CHECK(setup.client->withdraw_pickup("pk_81").error().category() == Category::unsupported);
    CHECK(setup.transport.requests.empty());
}

// § 4.4: a maintenance closes them as any other family
TEST_CASE("pickups client: nothing is asked while a maintenance closes them")
{
    Setup setup;
    setup.status       = 503;
    setup.answer       = R"({"schema": 1, "title": "Maintenance", "status": 503, "code": "maintenance",)"
                         R"( "maintenance": {"active": true, "retry": 600, "open": ["library"]}})";
    const auto refused = setup.client->pickups();
    REQUIRE_FALSE(refused);
    CHECK(refused.error().code() == Code::maintenance);
    setup.transport.requests.clear();
    CHECK(setup.client->say_pickup("pk_81", "seen").error().code() == Code::maintenance);
    CHECK(setup.transport.requests.empty());
}

// L-23.3-7
TEST_CASE("pickups: those that name no game this library can read are left out")
{
    const auto page_of = [](std::string_view items)
    { return read_pickups(R"({"schema": 1, "items": [)" + std::string(items) + R"(], "next": null})"); };
    const std::string right(pickup_json);
    const auto page
        = page_of(R"("text", 7, null, [], {}, {"platform": "switch"}, )"
                  R"({"platform": "switch", "title_id": "../../v1/account"}, )"
                  R"({"platform": "switch", "title_id": 5}, {"platform": "web", "title_id": "x"}, )"
            + right);
    REQUIRE(page);
    REQUIRE(*page);
    REQUIRE((*page)->items.size() == 1);
    CHECK((*page)->items.front().id == "pk_81");
    CHECK((*page)->next.empty());
    CHECK(page_of("")->value().items.empty());
    // The rest is read as everywhere
    CHECK_FALSE(page_of(R"({"platform": "switch", "title_id": "0100ABCD00010000"})"));
    CHECK_FALSE(read_pickups(R"({"schema": 1, "items": {}, "next": null})"));
    CHECK_FALSE(read_pickups(R"({"schema": 1, "items": [}, "next": null})"));
    CHECK_FALSE(read_pickups(R"({"schema": 2})")->has_value());
    std::string many;
    for (int i = 0; i < 1001; ++i)
        many += i == 0 ? "1" : ",1";
    const auto too_many = page_of(many);
    REQUIRE_FALSE(too_many);
    CHECK(too_many.error().category() == Category::limit);
}

TEST_CASE("pickups: the event")
{
    CHECK(event_kind("pickup") == EventKind::pickup);
    CHECK(event_kind_name(EventKind::pickup) == "pickup");
    const auto left = read_pickup_event(
        R"({"schema": 1, "id": "pk_81", "console": "d_4kP9", "platform": "switch", "title_id": "0100ABCD00010000",)"
        R"( "state": "waiting"})");
    REQUIRE(left);
    REQUIRE(*left);
    CHECK((*left)->console == "d_4kP9");
    CHECK((*left)->state == "waiting");
    CHECK_FALSE((*left)->deleted);
    const auto gone = read_pickup_event(
        R"({"schema": 1, "id": "pk_81", "console": "d_4kP9", "platform": "switch", "title_id": "0100ABCD00010000",)"
        R"( "deleted": true})");
    REQUIRE(gone);
    CHECK((*gone)->deleted);
    CHECK_FALSE(read_pickup_event(R"({"schema": 1, "id": "pk_81", "console": "d_4kP9"})"));
    CHECK_FALSE(read_pickup_event(R"({"schema": 2})")->has_value());
}
