// What an administrator's message holds beyond its text (SPEC.md § 5.9) against the reference server:
// written, read, answered and seen by this client. Every name here is made up.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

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

// The first image of the specification's vectors: a PNG of 128x72 pixels.
std::vector<std::byte> picture()
{
    std::ifstream file(std::string(LANTERN_SPEC_DIR) + "/vectors/messages.json", std::ios::binary);
    const std::string text { std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>() };
    const auto parsed = json::parse(text);
    REQUIRE(parsed);
    const std::string_view data = parsed->root().find("images")->items()[0].find("data")->text();
    std::vector<std::uint8_t> raw(base64_decoded_size(data).value());
    REQUIRE(base64_decode(data, raw));
    const auto view = std::as_bytes(std::span(raw));
    return { view.begin(), view.end() };
}

} // namespace

// L-5.9-27, L-5.9-36 to L-5.9-38, L-5.9-46, L-5.9-55, L-5.9-56, L-5.9-59
TEST_CASE("messages: a whole message, written, read, answered and seen")
{
    // The CI's device, with every scope: an account, and an administrator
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
    KeySeed seed {};
    REQUIRE(base64_decode(env("LANTERN_TEST_KEY"), seed));
    REQUIRE(client->set_credentials(env("LANTERN_TEST_TOKEN"), DeviceKey::from_seed(seed)));
    REQUIRE(client->handshake());
    const auto me = client->account();
    REQUIRE(me);
    REQUIRE(*me);

    const auto data  = picture();
    const auto image = client->keep_message_image(data);
    REQUIRE(image);
    AdminMessageCreate message;
    message.client_id = *client->new_client_id();
    message.user      = (*me)->name;
    message.level     = "quiet";
    Vector<MessageBlock> rich;
    rich.push_back(heading_block({ { "Frostline Tales 1.3.0" } }));
    rich.push_back(paragraph_block({ { "It repairs " }, { "the saves", true }, { "." } }));
    rich.push_back(list_block({ { { "One" } }, { { "Two, " }, { "bold", true } } }));
    REQUIRE(set_rich(message, std::move(rich)));
    message.image.emplace().sha256 = *image;
    message.actions.push_back(answer_action({ { "yes", "It works" }, { "no", "Still broken" } }));
    message.actions.push_back(open_screen_action("updates"));
    message.actions.push_back(link_action("https://games.example.org/frostline", "Notes"));
    const auto sent = client->send_admin_message(message);
    REQUIRE(sent);
    REQUIRE(*sent);
    const String id = (*sent)->id;

    const auto mine = [&]
    {
        const auto page = client->messages();
        REQUIRE(page);
        REQUIRE(*page);
        CHECK((*page)->unread_quiet.value_or(0) >= 1);
        const auto found = std::ranges::find((*page)->items, id, &Message::id);
        REQUIRE(found != (*page)->items.end());
        return *found;
    };
    const Message got = mine();
    CHECK(got.body == message.body);
    CHECK(plain_rich(got.rich) == message.body);
    const ShownMessage shown = shown_message(got, { message_action_kinds, message_screens });
    CHECK(shown.level == "quiet");
    CHECK_FALSE(shown.badge);
    CHECK(shown.rich);
    CHECK(shown.actions.size() == 3);
    REQUIRE(got.image);
    const auto bytes = client->message_image(*got.image);
    REQUIRE(bytes);
    CHECK(std::ranges::equal(*bytes, data));

    REQUIRE(client->answer_message(id, "yes"));
    REQUIRE(client->answer_message(id, "no"));
    CHECK(mine().actions.at(0).chosen == "no");
    const std::array<std::string_view, 1> seen { id };
    REQUIRE(client->share_views(false));
    CHECK_FALSE(client->say_seen(seen).value());
    CHECK((*client->share_views(true))->views == true);
    CHECK(client->say_seen(seen).value());
    const auto whom = client->admin_message_recipients(id);
    REQUIRE(whom);
    REQUIRE((*whom)->items.size() == 1);
    const MessageRecipient& one = (*whom)->items[0];
    CHECK(one.user == (*me)->name);
    CHECK(one.views == true);
    CHECK_FALSE(one.seen.empty());
    REQUIRE(one.answer);
    CHECK(one.answer->choice == "no");
    CHECK((*client->share_views(false))->views == false);
    REQUIRE(client->remove_message(id));
}
