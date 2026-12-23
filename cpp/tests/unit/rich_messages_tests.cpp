// What a message holds beyond its text (SPEC.md § 5.9), on a client's side: the specification's vectors, and
// what an app shows of it.
#include <doctest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "support.hpp"

using namespace lantern;
using lantern::test::spec_file;

namespace
{

// `use` on each case `key` of the vectors of messages.
template <typename Use> void each_case(std::string_view key, Use use)
{
    const std::string text = spec_file("vectors/messages.json");
    const auto parsed      = json::parse(text);
    REQUIRE(parsed);
    const auto cases = parsed->root().find(key)->items();
    REQUIRE_FALSE(cases.empty());
    for (const json::Value& item : cases)
    {
        const std::string name(item.find("name")->text());
        CAPTURE(name);
        use(item);
    }
}

std::string_view text_of(const json::Value& object, std::string_view key)
{
    const json::Value* value = object.find(key);
    return value != nullptr && value->is_string() ? value->text() : std::string_view {};
}

// The message of a server's answer that has the members of `value`.
Message message_with(const json::Value& value)
{
    String out;
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(std::uint64_t { 1 });
    for (const json::Member& member : value.members())
    {
        w.key(member.key);
        w.value(member.value);
    }
    w.end_object();
    const auto read = read_message(out);
    REQUIRE(read);
    REQUIRE(*read);
    return **read;
}

Message message_with(std::string_view members)
{
    std::string text = R"({"id":"m_1","from":"server","created":"2026-12-22T18:00:00Z","body":"Hello")";
    text += members;
    text += "}";
    const auto parsed = json::parse(text);
    REQUIRE(parsed);
    return message_with(parsed->root());
}

std::vector<std::string_view> texts_of(const json::Value& list)
{
    std::vector<std::string_view> out;
    for (const json::Value& item : list.items())
        out.push_back(item.text());
    return out;
}

std::string_view name_of(IconProblem problem)
{
    switch (problem)
    {
        case IconProblem::none:
            return {};
        case IconProblem::size:
            return "size";
        case IconProblem::sha256:
            return "sha256";
        case IconProblem::type:
            return "type";
        case IconProblem::animated:
            return "animated";
        case IconProblem::dimensions:
            return "dimensions";
    }
    return "?";
}

} // namespace

// L-5.9-34, L-5.9-35
TEST_CASE("rich messages: the plain text of the blocks, as the vectors have it")
{
    each_case("rich",
        [](const json::Value& item)
        {
            String document;
            json::Writer w(document);
            w.begin_object();
            w.key("id");
            w.string("m_1");
            w.key("from");
            w.string("server");
            w.key("created");
            w.string("2026-12-22T18:00:00Z");
            w.key("body");
            w.string("Hello");
            w.key("rich");
            w.value(*item.find("rich"));
            w.end_object();
            const auto parsed = json::parse(document);
            REQUIRE(parsed);
            const Message message = message_with(parsed->root());
            const auto plain      = plain_rich(message.rich);
            const bool written    = item.find("status")->to_u64() == 201;
            if (written)
            {
                REQUIRE(plain);
                CHECK(*plain == text_of(item, "plain"));
            }
            if (!item.find("readable")->boolean())
                CHECK_FALSE(plain);
            AdminMessageCreate create;
            create.body = "Hello";
            CHECK(set_rich(create, message.rich) == plain.has_value());
            CHECK(create.body == (plain ? std::string_view(*plain) : "Hello"));
        });
}

// L-5.9-44, L-5.9-45
TEST_CASE("rich messages: a link's host, or no link")
{
    each_case("links",
        [](const json::Value& item)
        {
            const auto host = link_host(item.find("url")->text());
            CHECK(host.has_value() == item.find("host")->is_string());
            if (host)
                CHECK(*host == text_of(item, "host"));
        });
    const std::string long_one = "https://example.org/" + std::string(message_link_limit, 'a');
    CHECK_FALSE(link_host(long_one));
    CHECK(link_host(std::string_view(long_one).substr(0, message_link_limit)));
}

// L-5.9-28 to L-5.9-32, L-5.9-42, L-5.9-50
TEST_CASE("rich messages: what an app shows, as the vectors have it")
{
    each_case("shown",
        [](const json::Value& item)
        {
            const Message message     = message_with(*item.find("message"));
            const json::Value& client = *item.find("client");
            const auto actions        = texts_of(*client.find("actions"));
            const auto screens        = texts_of(*client.find("screens"));
            MessageAbilities abilities;
            abilities.actions       = actions;
            abilities.screens       = screens;
            abilities.most          = client.find("most")->text();
            abilities.opening       = client.find("opening")->boolean();
            abilities.playing       = client.find("playing")->boolean();
            const ShownMessage got  = shown_message(message, abilities);
            const json::Value& want = *item.find("shown");
            CHECK(got.level == text_of(want, "level"));
            CHECK(got.badge == want.find("badge")->boolean());
            CHECK(got.display == text_of(want, "display"));
            CHECK(got.rich == (text_of(want, "text") == "rich"));
            CHECK(got.stop == want.find("stop")->boolean());
            const auto places = want.find("actions")->items();
            CHECK(std::ranges::equal(got.actions, places, {}, {},
                [](const json::Value& place) { return place.to_u64().value(); }));
        });
}

// L-5.9-36, L-5.9-38
TEST_CASE("rich messages: an image is checked before anything decodes it")
{
    each_case("images",
        [](const json::Value& item)
        {
            String text;
            json::Writer w(text);
            w.begin_object();
            w.key("id");
            w.string("m_1");
            w.key("from");
            w.string("server");
            w.key("created");
            w.string("2026-12-22T18:00:00Z");
            w.key("body");
            w.string("Hello");
            w.key("image");
            w.begin_object();
            w.key("url");
            w.string("/image");
            for (const json::Member& member : item.find("image")->members())
            {
                w.key(member.key);
                w.value(member.value);
            }
            w.end_object();
            w.end_object();
            const auto parsed = json::parse(text);
            REQUIRE(parsed);
            const Message message = message_with(parsed->root());
            if (!message.image)
            {
                // Larger than the specification allows: not read at all
                CHECK(text_of(item, "problem") == "dimensions");
                return;
            }
            const std::string_view data = item.find("data")->text();
            std::vector<std::uint8_t> raw(base64_decoded_size(data).value());
            REQUIRE(base64_decode(data, raw));
            CHECK(name_of(message_image_problem(*message.image, std::as_bytes(std::span(raw))))
                == text_of(item, "problem"));
        });
}

// L-5.9-28: what a part to come changes is that part alone
TEST_CASE("rich messages: a part that is not understood never costs the message")
{
    for (const std::string_view odd :
        { R"(,"rich":"Hello")", R"(,"rich":[{"kind":3}])", R"(,"rich":[{"kind":"heading","runs":"Hello"}])",
            R"(,"rich":[{"kind":"list","items":[3]}])", R"(,"rich":[{"kind":"table","rows":[[1]]}])",
            R"(,"actions":"open")", R"(,"actions":[{"kind":"teleport","to":[1]}])",
            R"(,"actions":[{"kind":"answer","choices":"yes"}])", R"(,"actions":[{"kind":"link","url":7}])",
            R"(,"image":"/image")", R"(,"image":{"url":"/image"})",
            R"(,"level":"urgent","display":"hologram")", R"(,"display":["poster"])" })
    {
        CAPTURE(odd);
        const Message message = message_with(odd);
        CHECK(message.body == "Hello");
        const ShownMessage shown
            = shown_message(message, { message_action_kinds, message_screens, "poster", true, false });
        CHECK(shown.level == "info");
        CHECK_FALSE(shown.rich);
        CHECK(shown.actions.empty());
        CHECK(shown.badge);
    }
}

TEST_CASE("rich messages: what an administrator's app writes")
{
    AdminMessageCreate message;
    message.client_id = "client-id-0123456789";
    message.everyone  = true;
    Vector<MessageBlock> rich;
    rich.push_back(heading_block({ { "Hello" } }));
    rich.push_back(paragraph_block({ { "One, " }, { "two", true } }));
    rich.push_back(list_block({ { { "x" } }, { { "y " }, { "z", true } } }));
    REQUIRE(set_rich(message, std::move(rich)));
    CHECK(message.body == "Hello\n\nOne, two\n\n- x\n- y z");
    message.actions.push_back(open_title_action("switch", "0100AA0000010000"));
    message.actions.push_back(answer_action({ { "yes", "It works" }, { "no", "Still broken" } }));
    message.actions.push_back(link_action("https://games.example.org/", "More"));
    String out;
    write_admin_message_create(message, out);
    const std::string_view written = out;
    CHECK(written.contains(
        R"("rich":[{"kind":"heading","runs":[{"text":"Hello"}]},{"kind":"paragraph","runs":[{"text":"One, "},{"text":"two","bold":true}]},{"kind":"list","items":[{"runs":[{"text":"x"}]},{"runs":[{"text":"y "},{"text":"z","bold":true}]}]}])"));
    CHECK(written.contains(
        R"("actions":[{"kind":"open_title","platform":"switch","title_id":"0100AA0000010000"},{"kind":"answer","choices":[{"id":"yes","label":"It works"},{"id":"no","label":"Still broken"}]},{"kind":"link","url":"https://games.example.org/","label":"More"}])"));

    const MessageAction app = get_title_action("switch", "0100AA0000010000", "0100AA0000011000");
    CHECK(app.kind == "get_title");
    CHECK(app.app_id == "0100AA0000011000");
    CHECK(open_homebrew_action("switch", "org.example.tide").homebrew == "org.example.tide");
    CHECK(open_screen_action("updates").screen == "updates");
}
