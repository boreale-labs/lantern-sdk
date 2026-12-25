// What a message holds beyond its text (SPEC.md § 5.9), on a server's side: the stores, then a Server called
// in memory by requests and by a Client, with no socket. Every name here is made up.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "account_shelf.hpp"
#include "support.hpp"

using namespace lantern;
using namespace lantern::test::shelf;
using lantern::test::FakeTransport;
using lantern::test::spec_file;

namespace
{

constexpr std::string_view soon   = "2030-01-01T00:00:00Z";
constexpr std::string_view minute = "2026-10-26T07:34:00Z"; // `start`
constexpr std::string_view plain  = "Hello\n\n- One two\n- x";
constexpr std::string_view blocks
    = R"([{"kind":"heading","runs":[{"text":"Hello"}]},{"kind":"list","items":[)"
      R"({"runs":[{"text":"One "},{"text":"two","bold":true}]},)"
      R"({"runs":[{"text":"x"}]}]}])";
constexpr std::string_view open_game
    = R"({"kind":"open_title","platform":"switch","title_id":"0100AA0000010000"})";
constexpr std::string_view yes_no
    = R"({"kind":"answer","choices":[{"id":"yes","label":"It works"},{"id":"no","label":"Still broken"}]})";

// A JSON value as compact text, its members in their order.
std::string dump(const json::Value& value)
{
    String written;
    json::Writer w(written);
    w.value(value);
    return std::string(written);
}

std::string dump(const json::Value* value)
{
    return value != nullptr ? dump(*value) : std::string();
}

std::string quote(std::string_view text)
{
    String written;
    json::Writer w(written);
    w.string(text);
    return std::string(written);
}

std::string joined(std::initializer_list<std::string_view> parts)
{
    std::string out;
    for (const std::string_view part : parts)
        out += part;
    return out;
}

std::string hex_of(const Digest& digest)
{
    const auto hex = to_hex(digest);
    return { hex.data(), hex.size() };
}

std::vector<std::byte> decoded(std::string_view data)
{
    std::vector<std::uint8_t> raw(base64_decoded_size(data).value());
    REQUIRE(base64_decode(data, raw));
    const auto view = std::as_bytes(std::span(raw));
    return { view.begin(), view.end() };
}

// `use` on each case `key` of the vectors of messages.
template <typename Use> void each_case(std::string_view key, Use use)
{
    const std::string text = spec_file("vectors/messages.json");
    const auto parsed      = json::parse(text);
    REQUIRE(parsed);
    for (const json::Value& item : parsed->root().find(key)->items())
    {
        const std::string name(item.find("name")->text());
        CAPTURE(name);
        use(item);
    }
}

// The bytes of an image of the vectors.
std::vector<std::byte> picture(std::string_view name)
{
    std::vector<std::byte> out;
    each_case("images",
        [&](const json::Value& item)
        {
            if (item.find("name")->text() == name)
                out = decoded(item.find("data")->text());
        });
    REQUIRE_FALSE(out.empty());
    return out;
}

std::string text_of(std::span<const std::byte> data)
{
    std::string out(data.size(), '\0');
    std::ranges::transform(data, out.begin(), [](std::byte b) { return static_cast<char>(b); });
    return out;
}

// A server that takes everything in a message.
struct RichShelf : Shelf
{
    RichShelf()
    {
        options.message_parts             = MessageParts::all();
        options.message_limits.per_minute = 1000;
        options.message_limits.per_day    = 10000;
        remake();
    }

    // As the administrator: `members` beside a client_id of its own.
    [[nodiscard]] Reply say(const std::string& members, std::string_view body = "Hello")
    {
        return go("ada", "POST", "/admin/messages",
            joined({ R"({"schema":1,"client_id":")", next_id(), R"(","body":)", quote(body), ",", members,
                "}" }));
    }

    [[nodiscard]] std::string said(const std::string& members, std::string_view body = "Hello")
    {
        const Reply reply = say(members, body);
        REQUIRE(reply.status() == 201);
        return reply.text("id");
    }

    [[nodiscard]] Reply put_image(
        std::string_view who, const std::string& sha256, std::string_view data) const
    {
        return go(who, "PUT", "/admin/messages/images/" + sha256, std::string(data));
    }

    [[nodiscard]] Reply choose(std::string_view who, const std::string& id, std::string_view choice) const
    {
        return go(
            who, "PUT", "/messages/" + id + "/answer", joined({ R"({"schema":1,"choice":)", choice, "}" }));
    }

    [[nodiscard]] std::string recipients(const std::string& id) const
    {
        const Reply reply = get("ada", "/admin/messages/" + id + "/recipients");
        REQUIRE(reply.status() == 200);
        return dump(reply.find("items"));
    }

    [[nodiscard]] Reply share(std::string_view views) const
    {
        return go("lea", "PATCH", "/account", joined({ R"({"schema":1,"views":)", views, "}" }));
    }

    void offer(const MessageParts& parts) const { REQUIRE(server->set_message_parts(parts)); }
};

MessageImage picture_of(std::uint8_t name, std::uint64_t size)
{
    MessageImage image;
    image.sha256.fill(name);
    image.type   = "image/png";
    image.width  = 128;
    image.height = 72;
    image.size   = size;
    return image;
}

StoredMessage full_message()
{
    StoredMessage full = message_of("m_1", "", start, true);
    full.display       = "poster";
    full.rich.push_back(paragraph_block({ { "H\xC3\xA9", true } }));
    full.actions.push_back(open_screen_action("updates"));
    full.image = picture_of(0xAB, 3).sha256;
    return full;
}

using Choices = Vector<std::pair<String, String>>;

// L-5.9-36, L-5.9-46, L-5.9-57 to L-5.9-59
void parts_contract(MessageStore& store)
{
    const Allocator none {};
    REQUIRE(store.keeps_parts());
    const MessageImage image = picture_of(0xAB, 3);
    const std::array<String, 2> to { String("lea"), String("noa") };
    const StoredMessage full = full_message();
    const auto refused       = store.add(full, to, none);
    REQUIRE_FALSE(refused);
    CHECK(refused.error().category() == Category::usage);
    CHECK(ids_of(store.every("", none)).empty());
    REQUIRE(store.keep_image(image, bytes_of("png"), start));
    REQUIRE(store.add(full, to, none));
    const auto view = store.view("lea", none);
    REQUIRE(view);
    CHECK(view->at(0).same_content(full));
    StoredMessage other = full;
    CHECK(full.same_content(other));
    other.actions.clear();
    CHECK_FALSE(full.same_content(other));
    const auto kept = store.image(image.sha256, none);
    REQUIRE(kept);
    REQUIRE(*kept);
    CHECK((*kept)->width == 128);
    const auto data = [&](const MessageImage& of)
    {
        const auto found = store.image_data(of.sha256, none);
        REQUIRE(found);
        return *found ? text_of(**found) : std::string("none");
    };
    const MessageImage unused = picture_of(0xCD, 3);
    CHECK(data(image) == "png");
    CHECK(data(unused) == "none");

    REQUIRE(store.add(message_of("m_2", "lea", start, true), {}, none));
    CHECK(store.answer("lea", "m_1", "yes", start).value());
    CHECK_FALSE(store.answer("lea", "m_1", "yes", start + 60).value());
    CHECK(store.answer("lea", "m_1", "no", start + 120).value());
    CHECK_FALSE(store.answer("lea", "m_gone", "no", start).value());
    CHECK(store.answers("lea", none).value() == Choices { { String("m_1"), String("no") } });
    CHECK(store.answers("noa", none)->empty());

    const std::array<String, 2> seen { String("m_1"), String("m_gone") };
    REQUIRE(store.saw("lea", seen, start)); // not agreed: nothing
    CHECK_FALSE(store.shares_views("lea").value());
    REQUIRE(store.share_views("lea", true));
    REQUIRE(store.share_views("lea", true));
    CHECK(store.shares_views("lea").value());
    REQUIRE(store.saw("lea", seen, start + 60));
    REQUIRE(store.saw("lea", seen, start + 120)); // the first one is kept
    REQUIRE(store.hide("lea", "m_1"));
    REQUIRE(store.hide("lea", "m_1"));
    const auto whom = [&](std::string_view id)
    {
        auto found = store.recipients(id, none);
        REQUIRE(found);
        std::ranges::sort(*found, {}, &StoredRecipient::user);
        std::string out;
        for (const StoredRecipient& one : *found)
        {
            out += std::string(one.user) + (one.views ? ":views" : "")
                + (one.seen ? ":seen+" + std::to_string(*one.seen - start) : std::string());
            if (!one.choice.empty())
                out += ":" + std::string(one.choice) + "+" + std::to_string(one.answered - start);
            out += " ";
        }
        return out;
    };
    CHECK(whom("m_1") == "lea:views:seen+60:no+120 noa ");
    CHECK(whom("m_gone").empty());
    CHECK(whom("m_2") == "lea:views ");
    REQUIRE(store.share_views("lea", false));
    REQUIRE(store.share_views("lea", true));
    CHECK(whom("m_1") == "lea:views:no+120 noa ");
    REQUIRE(store.saw("lea", seen, start));
    REQUIRE(store.stop_views());
    CHECK(whom("m_1") == "lea:no+120 noa ");
    REQUIRE(store.share_views("lea", true));
    REQUIRE(store.forget("lea"));
    CHECK(whom("m_1") == "noa ");
    CHECK_FALSE(store.shares_views("lea").value());
    CHECK(store.answers("lea", none)->empty());

    // An image goes with its last message; one never named, once it is old
    REQUIRE(store.keep_image(unused, bytes_of("new"), start - 10));
    REQUIRE(store.sweep_images(start - 10));
    CHECK(data(unused) == "new");
    CHECK(data(image) == "png");
    REQUIRE(store.keep_image(unused, bytes_of("new"), start));
    REQUIRE(store.sweep_images(start));
    CHECK(data(unused) == "new"); // it came again
    REQUIRE(store.sweep_images(start + 1));
    CHECK(data(unused) == "none");
    CHECK(data(image) == "png");
    REQUIRE(store.purge(start + 1, start));
    REQUIRE(store.sweep_images(0));
    CHECK(data(image) == "none");
}

} // namespace

TEST_CASE("message parts: a store keeps the parts, the answers, the views and the images")
{
    MemoryMessageStore memory;
    parts_contract(memory);
    MemoryBlobStore blobs;
    auto durable = DurableMessageStore::open(blobs);
    REQUIRE(durable);
    parts_contract(**durable);
}

TEST_CASE("message parts: a durable store gives them back after a restart, and keeps what it does not know")
{
    MemoryBlobStore blobs;
    const MessageImage image = picture_of(0xAB, 3);
    const std::array<String, 1> to { String("lea") };
    const std::array<String, 1> seen { String("m_1") };
    {
        auto store = DurableMessageStore::open(blobs);
        REQUIRE(store);
        REQUIRE((*store)->keep_image(image, bytes_of("png"), start));
        REQUIRE((*store)->add(full_message(), to, {}));
        REQUIRE((*store)->share_views("lea", true));
        REQUIRE((*store)->saw("lea", seen, start + 60));
        REQUIRE((*store)->answer("lea", "m_1", "yes", start + 120));
    }
    std::string document(blobs.read("messages", 65536, {})->value());
    const auto put = [&](std::string_view before, std::string_view more)
    {
        const std::size_t at = document.find(before);
        REQUIRE(at != std::string::npos);
        document.insert(at + before.size(), more);
    };
    // What a later version of this schema may add
    put("{", R"("later":[1],)");
    put(R"({"kind":"open_screen",)", R"("shade":"blue",)");
    REQUIRE(blobs.write("messages", document));
    for (int i = 0; i < 2; ++i)
    {
        auto store = DurableMessageStore::open(blobs);
        REQUIRE(store);
        const auto view = (*store)->view("lea", {});
        REQUIRE(view);
        CHECK(view->at(0).same_content(full_message()));
        const auto data = (*store)->image_data(image.sha256, {});
        REQUIRE(data);
        REQUIRE(*data);
        CHECK(text_of(**data) == "png");
        const auto whom = (*store)->recipients("m_1", {});
        REQUIRE(whom);
        CHECK(whom->at(0).views);
        CHECK(whom->at(0).seen == start + 60);
        CHECK(whom->at(0).choice == "yes");
        CHECK(whom->at(0).answered == start + 120);
        REQUIRE((*store)->mark_read("lea", static_cast<std::uint64_t>(i) + 1)); // writes it all again
        const std::string again(blobs.read("messages", 65536, {})->value());
        CHECK(again.contains(R"("later":[1])"));
        CHECK(again.contains(R"("shade":"blue")"));
    }

    // A save that fails fails the call and changes nothing
    auto store = DurableMessageStore::open(blobs);
    REQUIRE(store);
    blobs.set_failing(true);
    CHECK_FALSE((*store)->answer("lea", "m_1", "no", start + 180));
    CHECK_FALSE((*store)->keep_image(picture_of(0xCD, 3), bytes_of("new"), start));
    blobs.set_failing(false);
    CHECK((*store)->answers("lea", {})->at(0).second == "yes");
    CHECK_FALSE((*store)->image(picture_of(0xCD, 3).sha256, {})->has_value());

    // A name too long for its images: texts alone, and no server takes parts with it
    auto plain_store = DurableMessageStore::open(blobs, "messages-of-a-shelf-with-a-long-name");
    REQUIRE(plain_store);
    CHECK_FALSE((*plain_store)->keeps_parts());
    Shelf shelf;
    shelf.options.messages      = plain_store->get();
    shelf.options.message_parts = MessageParts::all();
    CHECK_FALSE(Server::create(shelf.library, shelf.options, shelf.random, shelf.clock));
    shelf.options.message_parts = {};
    CHECK(Server::create(shelf.library, shelf.options, shelf.random, shelf.clock));
}

// L-5.9-34, L-5.9-36, L-5.9-45
TEST_CASE("message parts: the vectors, on the server's side")
{
    RichShelf shelf;
    each_case("rich",
        [&](const json::Value& item)
        {
            const std::string rich = dump(item.find("rich"));
            const bool good        = item.find("status")->to_u64() == 201;
            const json::Value* is  = item.find("plain");
            const std::string body(is != nullptr && is->is_string() ? is->text() : "Hello");
            const Reply reply = shelf.say(R"("user":"lea","rich":)" + rich, body);
            CHECK(reply.status() == (good ? 201 : 400));
            if (good)
            {
                CHECK(dump(reply.find("rich")) == rich);
                refused(shelf.say(R"("user":"lea","rich":)" + rich, body + " "), 400, "bad_request");
            }
        });
    each_case("links",
        [&](const json::Value& item)
        {
            const std::string link = R"([{"kind":"link","url":)" + dump(item.find("url")) + "}]";
            const Reply reply      = shelf.say(R"("user":"lea","actions":)" + link);
            const bool good        = item.find("host")->is_string();
            CHECK(reply.status() == (good ? 201 : 400));
            if (good)
                CHECK(dump(reply.find("actions")) == link);
        });
    each_case("images",
        [&](const json::Value& item)
        {
            const auto kept = shelf.server->keep_message_image(decoded(item.find("data")->text()));
            const std::string_view problem = item.find("problem")->text();
            if (problem.empty())
            {
                REQUIRE(kept);
                CHECK(hex_of(*kept) == item.find("image")->find("sha256")->text());
            }
            else if (problem == "animated" || problem == "size")
            {
                REQUIRE_FALSE(kept);
                CHECK(kept.error().category() == Category::usage);
            }
        });
}

// L-5.9-36: read from its structure, whatever it is cut or changed
TEST_CASE("message parts: an image is whole")
{
    RichShelf shelf;
    const auto keeps
        = [&](std::string_view data) { return shelf.server->keep_message_image(bytes_of(data)); };
    const std::string whole_png = text_of(picture("A PNG"));
    CHECK(keeps(whole_png));
    for (std::size_t cut = 0; cut < whole_png.size(); ++cut)
        CHECK_FALSE(keeps(std::string_view(whole_png).substr(0, cut)));
    std::string changed = whole_png;
    changed[60]         = static_cast<char>(changed[60] ^ 1);
    CHECK_FALSE(keeps(changed)); // its CRC

    using namespace std::string_view_literals;
    constexpr auto frame   = "\xff\xc0\0\x0b\x08\0\x48\0\x80\x01\x01\x11\0"sv;
    constexpr auto scan    = "\xff\xda\0\x08\x01\x01\0\0\x3f\0"sv;
    constexpr auto first   = "\xff\xd8"sv;
    constexpr auto last    = "\xff\xd9"sv;
    const std::string jpeg = joined({ first, "\xff\xff\xe0\0\x04"sv, "ab", frame, scan, "pixels", last });
    CHECK(keeps(jpeg));
    for (std::size_t cut = 0; cut < jpeg.size(); ++cut)
        CHECK_FALSE(keeps(std::string_view(jpeg).substr(0, cut)));
    CHECK_FALSE(keeps(joined({ first, frame, frame, scan, last })));
    CHECK_FALSE(keeps(joined({ first, "\xff\xe0\0\0"sv, frame, scan, last })));
}

// L-5.9-24: as announced, taken and given
TEST_CASE("message parts: a whole message")
{
    RichShelf shelf;
    Connected client(shelf, "lea");
    const auto handshake = client->handshake();
    REQUIRE(handshake);
    REQUIRE((*handshake)->limits);
    const HandshakeLimits& limits = *(*handshake)->limits;
    CHECK(std::ranges::equal(limits.message_levels, message_levels));
    CHECK(std::ranges::equal(limits.message_displays, message_displays));
    CHECK(std::ranges::equal(limits.message_actions, message_action_kinds));
    CHECK(limits.message_rich == 32);
    CHECK(limits.message_image == 512 * 1024);
    CHECK(limits.message_views == true);

    const std::string data   = text_of(picture("A PNG"));
    const std::string sha256 = hex_of(Sha256::of(std::string_view(data)));
    CHECK(shelf.put_image("ada", sha256, data).status() == 204);
    REQUIRE(shelf
                .say(joined({ R"("user":"lea","level":"important","expires":")", soon,
                         R"(","display":"poster","rich":)", blocks, R"(,"image":{"sha256":")", sha256,
                         R"("},"actions":[)", open_game, ",", yes_no, "]" }),
                    plain)
                .status()
        == 201);
    const Reply page        = shelf.get("lea", "/messages");
    const json::Value& mine = page.items()[0];
    CHECK(mine.find("body")->text() == plain);
    CHECK(mine.find("level")->text() == "important");
    CHECK(mine.find("display")->text() == "poster");
    CHECK(dump(mine.find("rich")) == blocks);
    const json::Value* image = mine.find("image");
    REQUIRE(image != nullptr);
    CHECK(image->find("url")->text() == joined({ base, "/messages/images/", sha256 }));
    CHECK(image->find("sha256")->text() == sha256);
    CHECK(image->find("type")->text() == "image/png");
    CHECK(image->find("width")->to_u64() == 128);
    CHECK(image->find("height")->to_u64() == 72);
    CHECK(image->find("size")->to_u64() == data.size());
    const auto actions = mine.find("actions")->items();
    CHECK(actions[0].find("name")->text() == "Gentle Hills");
    CHECK(dump(actions[1]) == yes_no);

    // Nothing beyond a text is an account's to write: ignored
    const Reply own = shelf.write("lea",
        joined({ R"("body":"Hello","level":"quiet","display":"poster","rich":)", blocks, R"(,"actions":[)",
            open_game, "]" }));
    CHECK(own.status() == 201);
    for (const std::string_view key : { "level", "display", "rich", "image", "actions" })
        CHECK(own.find(key) == nullptr);
}

// L-5.9-26, L-5.9-33, L-5.9-45, L-5.9-46, L-5.9-49: 400, and nothing is written
TEST_CASE("message parts: a part refused")
{
    RichShelf shelf;
    const std::string zeros(64, '0');
    const std::string open(open_game);
    const std::string asks(yes_no);
    for (const std::string& bad :
        { std::string(R"("display":"popup")"), std::string(R"("display":["list"])"),
            std::string(R"("display":"banner")"), std::string(R"("display":"poster")"),
            std::string(R"("level":"quiet","display":"brief")"),
            joined({ R"("level":"quiet","display":"banner","expires":")", soon, "\"" }),
            std::string(R"("level":["quiet"])"), std::string(R"("rich":"Hello")"),
            std::string(R"("rich":[])"),
            std::string(R"("rich":[{"kind":"heading","runs":[{"text":"Hello","bold":1}]}])"),
            std::string(R"("rich":[{"kind":"heading","runs":[{"text":"He\tllo"}]}])"),
            std::string(R"("rich":[{"kind":"paragraph","runs":[{"text":"Another"}]}])"),
            R"("image":{"sha256":")" + zeros + "\"}", std::string(R"("image":{"sha256":"zz"})"),
            R"("image":")" + zeros + "\"", std::string(R"("actions":[])"),
            R"("actions":[)" + open + "," + open + "," + open + "," + open + "]",
            R"("actions":[)" + asks + "," + asks + "]",
            std::string(R"("actions":[{"kind":"run","command":"reboot"}])"),
            std::string(R"("actions":[{"kind":"open_title","platform":"switch","title_id":"zz"}])"),
            std::string(
                R"("actions":[{"kind":"get_title","platform":"switch","title_id":"0100AA0000010000","app_id":"zz"}])"),
            std::string(R"("actions":[{"kind":"open_homebrew","platform":"switch","homebrew":"../x"}])"),
            std::string(R"("actions":[{"kind":"open_screen","screen":"store"}])"),
            R"("actions":[{"kind":"link","url":"https://example.org/","label":")" + repeated("\xC3\xA9", 41)
                + "\"}]",
            std::string(R"("actions":[{"kind":"link","url":"https://example.org/","label":"a\nb"}])"),
            std::string(R"("actions":[{"kind":"link","url":"https://example.org/","label":3}])"),
            std::string(R"("actions":[{"kind":"answer","choices":[{"id":"yes","label":"x"}]}])"),
            std::string(
                R"("actions":[{"kind":"answer","choices":[{"id":"yes","label":"x"},{"id":"yes","label":"y"}]}])"),
            std::string(
                R"("actions":[{"kind":"answer","choices":[{"id":"yes","label":"x"},{"id":"No","label":"y"}]}])"),
            std::string(R"("targeted":true)"), std::string(R"("targets":[])"),
            std::string(R"("targeted":null)") })
    {
        CAPTURE(bad);
        refused(shelf.say(R"("user":"lea",)" + bad), 400, "bad_request");
    }
    CHECK(shelf.get("lea", "/messages").number("total") == 0);
}

// L-5.9-24, L-5.9-25: refused, and left out of what was written before
TEST_CASE("message parts: a part turned off")
{
    RichShelf shelf;
    const auto data  = picture("A PNG");
    const auto image = shelf.server->keep_message_image(data);
    REQUIRE(image);
    AdminMessageCreate text;
    Vector<MessageBlock> rich;
    rich.push_back(heading_block({ { "Hello" } }));
    rich.push_back(list_block({ { { "One " }, { "two", true } }, { { "x" } } }));
    REQUIRE(set_rich(text, std::move(rich)));
    REQUIRE(text.body == plain);
    const std::array<MessageAction, 2> actions {
        answer_action({ { "yes", "It works" }, { "no", "Still broken" } }), open_title_action("switch", game)
    };
    ServerMessage whole;
    whole.user       = "lea";
    whole.by         = "ada";
    whole.body       = text.body;
    whole.display    = "brief";
    whole.rich       = text.rich;
    whole.image      = *image;
    whole.actions    = actions;
    const auto asked = shelf.server->write_message(whole);
    REQUIRE(asked);
    ServerMessage quiet;
    quiet.user  = "lea";
    quiet.by    = "ada";
    quiet.body  = "Later";
    quiet.level = "quiet";
    REQUIRE(shelf.server->write_message(quiet));

    MessageParts less = MessageParts::all();
    less.rich         = 1;
    less.actions      = { "open_title" };
    less.image        = 0;
    less.displays     = { "list" };
    less.views        = false;
    shelf.offer(less);
    const MessageParts now = shelf.server->message_parts();
    CHECK(now.rich == 1);
    CHECK(now.actions == less.actions);
    CHECK(now.displays == less.displays);
    CHECK_FALSE(now.views);
    {
        const Reply page = shelf.get("lea", "/messages");
        CHECK(page.items()[0].find("level")->text() == "quiet");
        const json::Value& old = page.items()[1];
        REQUIRE(old.find("actions") != nullptr);
        CHECK(old.find("actions")->items().size() == 1);
        CHECK(old.find("actions")->items()[0].find("kind")->text() == "open_title");
        for (const std::string_view key : { "display", "rich", "image" })
            CHECK(old.find(key) == nullptr);
        refused(shelf.choose("lea", std::string(asked->id), R"("yes")"), 400, "bad_request");
    }
    shelf.offer({});
    {
        const Reply page = shelf.get("lea", "/messages");
        CHECK(page.items()[0].find("level")->text() == "info");
        CHECK(page.items()[1].find("actions") == nullptr);
        CHECK(page.find("unread_quiet") == nullptr);
    }
    Connected client(shelf, "lea");
    const auto handshake = client->handshake();
    REQUIRE(handshake);
    const HandshakeLimits& limits = *(*handshake)->limits;
    CHECK(limits.message_levels.empty());
    CHECK(limits.message_displays.empty());
    CHECK(limits.message_actions.empty());
    CHECK_FALSE(limits.message_rich);
    CHECK_FALSE(limits.message_image);
    CHECK_FALSE(limits.message_views);
    const std::string sha256 = hex_of(*image);
    CHECK(shelf.get("lea", "/messages/images/" + sha256).status() == 404);
    CHECK(shelf.put_image("ada", sha256, text_of(data)).status() == 404);
    for (const std::string& part : { std::string(R"("level":"quiet")"), std::string(R"("display":"list")"),
             joined({ R"("rich":)", blocks }), R"("image":{"sha256":")" + sha256 + "\"}",
             joined({ R"("actions":[)", open_game, "]" }) })
    {
        CAPTURE(part);
        refused(shelf.say(R"("user":"lea",)" + part, plain), 400, "bad_request");
    }
    const Reply account = shelf.get("lea", "/account");
    CHECK(account.find("views") == nullptr);
    CHECK(account.find("totals")->find("unread_quiet") == nullptr);
    CHECK_FALSE(shelf.server->keep_message_image(data));

    std::vector<MessageParts> bad(4, MessageParts::all());
    bad[0].rich     = 65;
    bad[1].image    = 1;
    bad[2].displays = { "popup" };
    bad[3].actions  = { "link", "link" };
    for (const MessageParts& parts : bad)
        CHECK_FALSE(shelf.server->set_message_parts(parts));
    // A server that says nothing of them takes none
    Shelf old;
    refused(old.answer(R"("user":"lea","display":"list")"), 400, "bad_request");
    refused(old.answer(R"("user":"lea","level":"quiet")"), 400, "bad_request");
}

// L-5.9-9, L-5.9-10
TEST_CASE("message parts: a message with parts sent again")
{
    RichShelf shelf;
    const auto send = [&](std::string_view more)
    {
        return shelf.go("ada", "POST", "/admin/messages",
            joined({ R"({"schema":1,"client_id":"client-id-0123456789","user":"lea","body":"Hello")", more,
                "}" }));
    };
    const Reply made = send(joined({ R"(,"actions":[)", yes_no, "]" }));
    CHECK(made.status() == 201);
    std::string unknown(yes_no);
    unknown.insert(1, R"("unknown":1,)");
    const Reply again = send(R"(,"actions":[)" + unknown + "]");
    CHECK(again.status() == 200);
    CHECK(again.text("id") == made.text("id"));
    refused(send(joined({ R"(,"actions":[)", open_game, "]" })), 409, "conflict");
    refused(send(""), 409, "conflict");
}

TEST_CASE("message parts: a quiet message")
{
    RichShelf shelf;
    static_cast<void>(shelf.said(R"("user":"lea")"));
    const std::string since = shelf.since("lea");
    const std::string id    = shelf.said(R"("user":"lea","level":"quiet")");
    const Reply page        = shelf.get("lea", "/messages");
    CHECK(page.number("unread") == 2);
    CHECK(page.number("unread_quiet") == 1);
    const Reply account = shelf.get("lea", "/account");
    CHECK(account.find("totals")->find("unread")->to_u64() == 2);
    CHECK(account.find("totals")->find("unread_quiet")->to_u64() == 1);
    const auto events = shelf.events("lea", since);
    REQUIRE(events.size() == 1);
    const auto event = json::parse(events[0]);
    REQUIRE(event);
    CHECK(event->root().find("id")->text() == id);
    CHECK(event->root().find("level")->text() == "quiet");
    CHECK(event->root().find("unread")->to_u64() == 2);
    CHECK(event->root().find("unread_quiet")->to_u64() == 1);
}

// L-5.9-20: of a title in the library or not alike; the text and the other buttons stay
TEST_CASE("message parts: a rating cap hides the buttons of a game")
{
    RichShelf shelf;
    const Reply asked = shelf.go(
        "", "POST", "/pairing", R"({"schema":1,"device":"Den","scopes":["library","messages","account"]})");
    const Reply waiting = shelf.get("ada", "/admin/pairings");
    REQUIRE(
        shelf
            .go("ada", "POST", "/admin/pairings/" + waiting.each("id")[0],
                R"({"schema":1,"decision":"approve","user":"lea","rating_cap":{"age":3,"unrated":"hide"}})")
            .status()
        == 204);
    const Reply paired = shelf.get("", asked.text("poll"));
    REQUIRE(paired.status() == 200);
    const std::vector<std::pair<std::string, std::string>> child { { "Authorization",
        "Bearer " + paired.text("token") } };
    const std::string screen = R"({"kind":"open_screen","screen":"updates"})";
    static_cast<void>(shelf.said(joined({ R"("user":"lea","actions":[)", open_game,
        R"(,{"kind":"get_title","platform":"switch","title_id":")", absent, R"("},)", screen, "]" })));
    static_cast<void>(shelf.said(joined({ R"("user":"lea","actions":[)", open_game, "]" }), "Alone"));
    const Reply page = shelf.go("", "GET", "/messages", {}, child);
    CHECK(dump(page.items()[1].find("actions")) == "[" + screen + "]");
    CHECK(page.items()[0].find("actions") == nullptr);
    CHECK(page.items()[0].find("body")->text() == "Alone");
    CHECK(shelf.get("lea", "/messages").items()[1].find("actions")->items().size() == 3);
}

// L-5.9-36, L-5.9-37, L-5.9-39
TEST_CASE("message parts: an image is for who sees a message with it")
{
    RichShelf shelf;
    const std::string data   = text_of(picture("A PNG"));
    const std::string sha256 = hex_of(Sha256::of(std::string_view(data)));
    const std::string path   = "/messages/images/" + sha256;
    refused(shelf.put_image("lea", sha256, data), 403, "forbidden");
    refused(shelf.put_image("ada", std::string(64, '0'), data), 400, "bad_request");
    CHECK(shelf.put_image("ada", "zz", data).status() == 404);
    for (const std::string_view name : { "An animated PNG", "Cut short" })
    {
        const std::string bad = text_of(picture(name));
        refused(shelf.put_image("ada", hex_of(Sha256::of(std::string_view(bad))), bad), 400, "bad_request");
    }
    const std::string large = data + std::string(std::size_t { 512 } * 1024, '\0');
    refused(shelf.put_image("ada", hex_of(Sha256::of(std::string_view(large))), large), 413, "too_large");
    CHECK(shelf.put_image("ada", sha256, data).status() == 204);
    CHECK(shelf.get("ada", path).status() == 200);
    CHECK(shelf.get("lea", path).status() == 404);
    const std::string id = shelf.said(R"("user":"lea","image":{"sha256":")" + sha256 + "\"}");
    CHECK(shelf.share("true").status() == 200);
    const Reply got = shelf.get("lea", path);
    CHECK(got.status() == 200);
    REQUIRE(got.response.file);
    std::vector<std::byte> bytes(static_cast<std::size_t>(got.response.file->length));
    REQUIRE(got.response.file->reader->read(got.response.file->offset, bytes));
    CHECK(text_of(bytes) == data);
    CHECK(got.header("Content-Type") == "image/png");
    CHECK(got.header("Cache-Control") == "private, max-age=31536000, immutable");
    CHECK(shelf.go("lea", "GET", path, {}, { { "If-None-Match", std::string(got.header("ETag")) } }).status()
        == 304);
    CHECK(shelf.go("lea", "HEAD", path).header("Content-Length") == std::to_string(data.size()));
    CHECK(shelf.get("", path).status() == 401);
    CHECK(shelf.get("noa", path).status() == 404); // not of its view
    shelf.pair("phone", "noa", little);
    refused(shelf.get("phone", path), 403, "forbidden");
    // Reading an image is no view
    CHECK(shelf.recipients(id) == R"([{"user":"lea","views":true}])");
    CHECK(shelf.go("lea", "DELETE", "/messages/" + id).status() == 204);
    CHECK(shelf.get("lea", path).status() == 404);
    CHECK(shelf.get("ada", path).status() == 200);
    CHECK(shelf.go("ada", "DELETE", "/admin/users/lea?confirm=lea").status() == 204);
    CHECK(shelf.get("ada", path).status() == 404); // erased with its last message
}

// L-5.9-46, L-5.9-47
TEST_CASE("message parts: an answer")
{
    RichShelf shelf;
    shelf.pair("phone", "lea", all);
    const std::string id    = shelf.said(joined({ R"("everyone":true,"actions":[)", yes_no, "]" }));
    const std::string other = shelf.said(R"("user":"lea")");
    shelf.clock.now += 42;
    CHECK(shelf.choose("lea", id, R"("yes")").status() == 204);
    const std::string since = shelf.since("lea");
    CHECK(shelf.choose("phone", id, R"("no")").status() == 204);
    CHECK(shelf.events("lea", since).size() == 1);
    CHECK(shelf.choose("phone", id, R"("no")").status() == 204);
    CHECK(shelf.events("lea", since).size() == 1); // the same again says nothing
    for (const std::string_view who : { "lea", "phone" })
    {
        const Reply page = shelf.get(who, "/messages");
        CHECK(page.items()[1].find("actions")->items()[0].find("chosen")->text() == "no");
    }
    CHECK(shelf.get("noa", "/messages").items()[0].find("actions")->items()[0].find("chosen") == nullptr);
    for (const std::string_view bad : { R"("maybe")", "3", "null" })
        refused(shelf.choose("lea", id, bad), 400, "bad_request");
    refused(shelf.choose("lea", other, R"("yes")"), 400, "bad_request");
    refused(shelf.choose("noa", other, R"("yes")"), 404, "not_found");
    CHECK(
        shelf.get("ada", "/admin/messages").items()[1].find("actions")->items()[0].find("chosen") == nullptr);
    CHECK(shelf.recipients(id)
        == joined(
            { R"([{"user":"ada","views":false},{"user":"lea","views":false,"answer":{"choice":"no","time":")",
                minute, R"("}},{"user":"noa","views":false}])" }));
}

// L-5.9-53, L-5.9-57 to L-5.9-59
TEST_CASE("message parts: what was seen is for who agrees")
{
    RichShelf shelf;
    const std::string id   = shelf.said(R"("everyone":true)");
    const std::string mine = shelf.write("lea", R"("body":"Hello")").text("id");
    const auto see         = [&](const std::string& ids, const std::string& up_to = {})
    {
        return shelf
            .go("lea", "POST", "/messages/read",
                R"({"schema":1,"seen":[)" + ids + "]" + (up_to.empty() ? "" : R"(,"up_to":")" + up_to + "\"")
                    + "}")
            .status();
    };
    const auto lea = [&]
    {
        const Reply reply = shelf.get("ada", "/admin/messages/" + id + "/recipients");
        return dump(reply.items()[1]);
    };
    const std::string one = "\"" + id + "\"";
    CHECK_FALSE(shelf.get("lea", "/account").find("views")->boolean());
    CHECK(see(one) == 204);
    CHECK(lea() == R"({"user":"lea","views":false})");
    const Reply agreed = shelf.share("true");
    CHECK(agreed.status() == 200);
    CHECK(agreed.find("views")->boolean());
    CHECK(agreed.text("name") == "lea");
    CHECK(lea() == R"({"user":"lea","views":true})"); // nothing of before
    shelf.clock.now += 42;
    CHECK(see(one + ",\"" + mine + "\",\"m_gone\"") == 204);
    CHECK(lea() == joined({ R"({"user":"lea","views":true,"seen":")", minute, "\"}" }));
    CHECK(shelf.get("lea", "/messages").number("unread") == 1); // seen is not read
    CHECK(see("") == 400);
    CHECK(see(repeated("\"m\",", 100) + "\"m\"") == 400);
    CHECK(see(one, "m_gone") == 404);
    CHECK(see(one, id) == 204);
    CHECK(shelf.get("lea", "/messages").number("unread") == 0);
    refused(shelf.go("lea", "PATCH", "/account", R"({"schema":1})"), 400, "bad_request");
    refused(shelf.go("lea", "POST", "/messages/read", R"({"schema":1})"), 400, "bad_request");
    refused(shelf.share(R"("yes")"), 400, "bad_request");
    refused(shelf.share("null"), 400, "bad_request");
    CHECK(shelf.share("false").status() == 200);
    CHECK(shelf.share("true").status() == 200);
    CHECK(lea() == R"({"user":"lea","views":true})");
    CHECK(see(one) == 204);
    MessageParts off = MessageParts::all();
    off.views        = false;
    shelf.offer(off);
    CHECK(lea() == R"({"user":"lea"})");
    refused(shelf.share("true"), 403, "forbidden");
    CHECK(shelf.share("false").status() == 200);
    shelf.offer(MessageParts::all());
    CHECK(lea() == R"({"user":"lea","views":false})");

    // A server started without them erases them too
    CHECK(shelf.share("true").status() == 200);
    shelf.options.message_parts = {};
    shelf.remake();
    shelf.options.message_parts = MessageParts::all();
    shelf.remake();
    CHECK(lea() == R"({"user":"lea","views":false})");

    // It needs the scope messages
    shelf.pair("phone", "lea", little);
    refused(shelf.go("phone", "PATCH", "/account", R"({"schema":1,"views":true})"), 403, "forbidden");
    CHECK(shelf.go("", "PATCH", "/account", R"({"schema":1,"views":true})").status() == 401);
}

// L-5.9-59: who removed it as any other, nobody who is gone, and no message of an account
TEST_CASE("message parts: whom a message went to")
{
    RichShelf shelf;
    const std::string id = shelf.said(R"("everyone":true)");
    CHECK(shelf.go("lea", "DELETE", "/messages/" + id).status() == 204);
    CHECK(shelf.go("ada", "DELETE", "/admin/users/noa?confirm=noa").status() == 204);
    const std::string path = "/admin/messages/" + id + "/recipients";
    const Reply first      = shelf.get("ada", path + "?page_size=1");
    CHECK(first.each("user") == Texts { "ada" });
    CHECK(first.number("total") == 2);
    CHECK(shelf.get("ada", path + "?cursor=" + first.text("next")).each("user") == Texts { "lea" });
    const auto found = shelf.server->message_recipients(id);
    REQUIRE(found);
    CHECK(found->size() == 2);
    const std::string own = shelf.write("lea", R"("body":"Hello")").text("id");
    refused(shelf.get("ada", "/admin/messages/" + own + "/recipients"), 404, "not_found");
    refused(shelf.get("lea", path), 403, "forbidden");
}

// L-5.9-36
TEST_CASE("message parts: an image no message names goes after a day")
{
    RichShelf shelf;
    const auto image = shelf.server->keep_message_image(picture("A PNG"));
    REQUIRE(image);
    const std::string path = "/messages/images/" + hex_of(*image);
    shelf.clock.now += day - 1;
    static_cast<void>(shelf.said(R"("user":"lea")"));
    CHECK(shelf.get("ada", path).status() == 200);
    shelf.clock.now += 2;
    refused(shelf.say(R"("user":"lea","image":{"sha256":")" + hex_of(*image) + "\"}"), 400, "bad_request");
    CHECK(shelf.get("ada", path).status() == 404);
}

// L-5.9-27, L-5.9-38, L-5.9-46, L-5.9-56
TEST_CASE("message parts: the client, against the server")
{
    RichShelf shelf;
    Connected client(shelf, "lea");
    Connected ada(shelf, "ada");
    const auto data  = picture("A PNG");
    const auto image = ada->keep_message_image(data);
    REQUIRE(image);
    CHECK(*image == Sha256::of(data));
    AdminMessageCreate message;
    message.client_id = "client-id-0123456789";
    message.everyone  = true;
    Vector<MessageBlock> rich;
    rich.push_back(heading_block({ { "Hello" } }));
    rich.push_back(list_block({ { { "One " }, { "two", true } }, { { "x" } } }));
    REQUIRE(set_rich(message, std::move(rich)));
    message.display = "banner";
    message.expires = soon;
    message.image.emplace();
    message.image->sha256 = *image;
    message.actions.push_back(answer_action({ { "yes", "It works" }, { "no", "Still broken" } }));
    message.actions.push_back(get_title_action("switch", game));
    message.actions.push_back(link_action("https://games.example.org/", "More"));
    REQUIRE(ada->send_admin_message(message));
    PageQuery one;
    one.page_size   = 1;
    const auto page = client->messages(one);
    REQUIRE(page);
    REQUIRE(*page);
    CHECK((*page)->unread_quiet == 0);
    const Message& mine = (*page)->items.at(0);
    CHECK(mine.body == plain);
    CHECK(plain_rich(mine.rich).value() == plain);
    CHECK(mine.display == "banner");
    REQUIRE(mine.image);
    const auto shown = client->message_image(*mine.image);
    REQUIRE(shown);
    CHECK(std::ranges::equal(*shown, data));
    MessageImage other = *mine.image;
    other.width        = 64;
    CHECK_FALSE(client->message_image(other));
    REQUIRE(client->answer_message(mine.id, "yes"));
    CHECK((*client->messages(one))->items.at(0).actions.at(0).chosen == "yes");
    CHECK_FALSE(client->answer_message(mine.id, "maybe"));
    CHECK_FALSE(client->answer_message("", "yes"));

    const std::array<std::string_view, 2> twice { mine.id, mine.id };
    CHECK_FALSE(client->say_seen(twice).value());
    CHECK((*client->share_views(true))->views == true);
    CHECK(client->say_seen(twice).value());
    std::vector<std::string> many;
    for (std::size_t i = 0; i < message_seen_limit + 1; ++i)
        many.push_back("m_" + std::to_string(i));
    const std::vector<std::string_view> views(many.begin(), many.end());
    CHECK(client->say_seen(views).value());
    const auto whom = ada->admin_message_recipients(mine.id);
    REQUIRE(whom);
    REQUIRE((*whom)->items.size() == 3);
    const MessageRecipient& lea = (*whom)->items[1];
    CHECK(lea.user == "lea");
    CHECK(lea.views == true);
    CHECK_FALSE(lea.seen.empty());
    REQUIRE(lea.answer);
    CHECK(lea.answer->choice == "yes");
    CHECK((*whom)->items[0].views == false);
    CHECK((*ada->admin_message_recipients(mine.id, one))->items.size() == 1);
    CHECK((*client->share_views(false))->views == false);

    // What it refuses before it sends
    message.client_id = "client-id-9876543210";
    const auto refuse = [&](auto change)
    {
        AdminMessageCreate bad = message;
        change(bad);
        const auto sent = ada->send_admin_message(bad);
        REQUIRE_FALSE(sent);
        CHECK(sent.error().category() == Category::usage);
    };
    refuse([](AdminMessageCreate& m) { m.body = "Another"; });
    refuse([](AdminMessageCreate& m) { m.expires.clear(); });
    refuse([](AdminMessageCreate& m) { m.level = "urgent"; });
    CHECK_FALSE(ada->keep_message_image(bytes_of("no image")));
    shelf.offer({});
    Connected bare(shelf, "ada");
    for (const auto change : { +[](AdminMessageCreate& m) { m.display = "list"; },
             +[](AdminMessageCreate& m) { m.level = "quiet"; },
             +[](AdminMessageCreate& m) { m.actions.push_back(open_screen_action("updates")); },
             +[](AdminMessageCreate& m) { m.image.emplace(); },
             +[](AdminMessageCreate& m) { m.rich.push_back(paragraph_block({ { "Hello" } })); } })
    {
        AdminMessageCreate bad;
        bad.client_id = "client-id-9876543210";
        bad.body      = "Hello";
        bad.everyone  = true;
        change(bad);
        const auto sent = bare->send_admin_message(bad);
        REQUIRE_FALSE(sent);
        CHECK(sent.error().category() == Category::usage);
    }
    CHECK_FALSE(bare->keep_message_image(data));
    CHECK(shelf.get("ada", "/admin/messages").number("total") == 1);
}
