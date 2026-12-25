// Games left for a console (SPEC.md § 23) against the reference server: this console says what it does with
// one, is left a game, says what becomes of it, and withdraws it. Every name here is made up.
#include <doctest.h>

#include <cstdlib>
#include <optional>
#include <string>
#include <utility>

#include <lantern/lantern.hpp>

#include "posix_http.hpp"
#include "posix_system.hpp"

using namespace lantern;

namespace
{

std::string env(const char* name)
{
    const char* value = std::getenv(name);
    REQUIRE_MESSAGE(value != nullptr, "run through run_server.py: ", name, " is not set");
    return value;
}

} // namespace

// L-23.1-1, L-23.2-1, L-23.3-1, L-23.4-1
TEST_CASE("pickups: accepted, left once, said, and withdrawn")
{
    posix::LoopbackTransport transport;
    posix::SystemRandom random;
    const std::string origin = env("LANTERN_TEST_PRIVATE");
    ClientConfig config;
    config.origin     = origin;
    config.user_agent = "LanternCppTests/0.12";
    config.platform   = "switch";
    config.random     = &random;
    auto client       = Client::create(transport, config);
    REQUIRE(client);
    REQUIRE(client->handshake());
    CHECK(client->offers(Family::pickups) == 0); // nothing without a token
    KeySeed seed {};
    REQUIRE(base64_decode(env("LANTERN_TEST_KEY"), seed));
    REQUIRE(client->set_credentials(env("LANTERN_TEST_TOKEN"), DeviceKey::from_seed(seed)));
    REQUIRE(client->handshake());
    REQUIRE(client->offers(Family::pickups) == 1);

    const auto me = client->say_what_pickups_do("ask");
    REQUIRE(me);
    REQUIRE(*me);
    CHECK((*me)->accept == "ask");
    CHECK((*me)->current == true);
    const auto consoles = client->pickup_consoles();
    REQUIRE(consoles);
    REQUIRE(*consoles);
    CHECK((*consoles)->items.size() == 1);

    const auto apps = client->apps();
    REQUIRE(apps);
    REQUIRE(*apps);
    REQUIRE_FALSE((*apps)->items.empty());
    const String game = (*apps)->items.front().title_id;
    PickupCreate games;
    games.client_id = *client->new_client_id();
    games.platform  = "switch";
    games.title_ids.push_back(game);
    games.all       = true;
    const auto left = client->leave_pickups(games);
    REQUIRE(left);
    REQUIRE(*left);
    REQUIRE((*left)->items.size() == 1);
    const auto again = client->leave_pickups(games); // as after a cut
    REQUIRE(again);
    REQUIRE(*again);
    REQUIRE((*again)->items.size() == 1);
    CHECK((*again)->items.front().id == (*left)->items.front().id);
    games.client_id = *client->new_client_id();
    const auto more = client->leave_pickups(games);
    REQUIRE(more);
    REQUIRE((*more)->refused.size() == 1);
    CHECK((*more)->refused.front().reason == "waiting");

    const auto page = client->pickups({ .console = "current", .state = "open" });
    REQUIRE(page);
    REQUIRE(*page);
    REQUIRE((*page)->items.size() == 1);
    const Pickup& found = (*page)->items.front();
    CHECK(found.title_id == game);
    CHECK(pickup_action(found, { .console = (*me)->id, .accept = "ask" }) == PickupAction::ask);
    REQUIRE(client->say_pickup(found.id, "queued"));
    const auto done = client->say_pickup(found.id, "failed", "space");
    REQUIRE(done);
    CHECK((*done)->state == "failed");
    CHECK((*done)->reason == "space");
    const auto late = client->say_pickup(found.id, "installed");
    REQUIRE_FALSE(late);
    CHECK(late.error().code() == Code::conflict);

    REQUIRE(client->withdraw_pickup(found.id));
    const auto gone = client->say_pickup(found.id, "seen");
    REQUIRE_FALSE(gone);
    CHECK(gone.error().status() == 404);
    REQUIRE(client->say_what_pickups_do("none"));
}
