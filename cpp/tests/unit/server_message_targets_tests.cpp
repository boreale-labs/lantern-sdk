// Messages whose readers were chosen by telemetry (SPEC.md § 5.9, § 5.10), on a server's side: the server's
// own pages choose, the message says so, and whoever stops is chosen no more. The core is called in memory,
// with no socket. Every name, game and console is made up.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <lantern/lantern.hpp>

#include "account_shelf.hpp"

using namespace lantern;
using namespace lantern::test;
using shelf::refused;
using shelf::Reply;

namespace
{

constexpr std::string_view console = "Yb7sKq2LmX4tRv9cJd1NwA";
constexpr std::string_view other   = "Pq5eHn8ZuG3yBf6kTa0CxQ";
constexpr std::string_view app     = "org.example.shelf";
constexpr std::string_view notes   = "org.example.notes";
constexpr std::string_view first   = "Zk3vQ0s1T9bXhR7mWc2LpA";
constexpr std::string_view second  = "b8NwYf6JrD1uEo5SaHi7Mg";
constexpr std::string_view page_id = "a-client-id-of-the-page";
constexpr std::string_view chosen  = R"("view","messages")";

using Entries = Vector<StoredTelemetry>;
using Named   = std::vector<std::string>;

// The message store of a server, which can be told to fail.
class FailingStore final : public MemoryMessageStore
{
  public:
    bool fails = false;

    [[nodiscard]] Result<void> untarget(
        std::string_view user, std::string_view of, std::string_view homebrew) override
    {
        if (fails)
            return fail(Category::storage, "the disk is full");
        return MemoryMessageStore::untarget(user, of, homebrew);
    }
};

// A store written before messages were chosen by telemetry.
class OlderStore final : public MemoryMessageStore
{
  public:
    [[nodiscard]] bool keeps_targets() const noexcept override { return false; }
};

// `lea` with two consoles, `noa`, and an administrator, `ada`, all with messages.
struct Desk : shelf::Shelf
{
    MemoryTelemetryStore telemetry;
    FailingStore mail;

    Desk()
    {
        options.telemetry               = &telemetry;
        options.telemetry_settings.uses = { TelemetryUse::view, TelemetryUse::messages };
        options.messages                = &mail;
        pair("lea2", "lea", shelf::all);
        pair("lea3", "lea", shelf::all);
        remake();
    }

    [[nodiscard]] std::uint16_t send(std::string_view who = "lea", std::string_view of = console,
        std::string_view by = app, std::string_view uses = chosen, std::string_view consent = first) const
    {
        const std::string body = R"({"schema":1,"consent":")" + std::string(consent) + R"(","uses":[)"
            + std::string(uses)
            + R"(],"app":{"name":"ExampleShelf","version":"2.7.0"},"system":{"model":"switch-oled","version":"23.0.1"}})";
        return go(who, "PUT", path(of, by), body, { { "Lantern-Platform", "switch" } }).status();
    }
    [[nodiscard]] static std::string path(std::string_view of, std::string_view by)
    {
        return "/telemetry/" + std::string(of) + "/" + std::string(by);
    }
    [[nodiscard]] std::uint16_t erase(const std::string& what = {}, std::string_view who = "lea") const
    {
        return go(who, "DELETE", "/telemetry" + what).status();
    }
    [[nodiscard]] Entries choose() const
    {
        auto found = server->telemetry(TelemetryUse::messages);
        REQUIRE(found);
        return std::move(*found);
    }
    // The ids of the messages written to `consoles`.
    [[nodiscard]] Named write(const Entries& consoles, ServerMessage message = {}) const
    {
        message.body = "Hello";
        return shelf::ids_of(server->write_to_consoles(message, consoles));
    }
    [[nodiscard]] Named write() const { return write(choose()); }
    [[nodiscard]] std::size_t count(std::string_view who) const
    {
        return get(who, "/messages").items().size();
    }
    // The consoles the account's last message names, with their devices; that it was chosen is checked.
    [[nodiscard]] Named targets(std::string_view who = "lea", const std::string& route = "/messages") const
    {
        const Reply reply = get(who, route);
        REQUIRE(reply.status() == 200);
        REQUIRE_FALSE(reply.items().empty());
        const json::Value& last = reply.items().front();
        CHECK(last.find("body")->text() == "Hello");
        REQUIRE(last.find("targeted") != nullptr);
        CHECK(last.find("targeted")->boolean());
        Named out;
        if (const json::Value* list = last.find("targets"); list != nullptr)
        {
            CHECK_FALSE(list->items().empty());
            for (const json::Value& target : list->items())
                out.push_back(std::string(target.find("console")->text()) + " "
                    + std::string(target.find("device")->text()));
        }
        std::ranges::sort(out);
        return out;
    }
};

const std::string leas  = std::string(console) + " lea's console";
const std::string leas2 = std::string(other) + " lea2's console";

void failed_with(const Result<Vector<StoredMessage>>& written, Category category, std::string_view why)
{
    REQUIRE_FALSE(written);
    CHECK(written.error().category() == category);
    CHECK(written.error().detail().contains(why));
}

StoredTarget target_of(std::string_view of, std::string_view by, std::string_view device)
{
    StoredTarget target;
    target.console  = of;
    target.homebrew = by;
    target.device   = device;
    return target;
}

StoredMessage targeted(std::string_view id, std::string_view user, std::vector<StoredTarget> targets)
{
    StoredMessage message = shelf::message_of(id, user, shelf::start, true);
    message.targeted      = true;
    message.targets.assign(targets.begin(), targets.end());
    return message;
}

Vector<StoredTarget> kept_of(MessageStore& store, std::string_view id)
{
    const auto all = store.every({}, {});
    REQUIRE(all);
    const auto found = std::ranges::find(*all, id, &StoredMessage::id);
    REQUIRE(found != all->end());
    CHECK(found->targeted);
    return found->targets;
}

} // namespace

TEST_CASE("message targets: a message says that it was chosen, and for which consoles (L-5.9-48)")
{
    Desk desk;
    REQUIRE(desk.send() == 201);
    REQUIRE(desk.send("lea2", other) == 201);
    REQUIRE(desk.send("lea2", other, notes) == 201); // the same console by another of its apps
    REQUIRE(desk.send("noa", console, app, R"("view")") == 201); // shared, and not to be chosen by
    CHECK(desk.choose().size() == 3);
    const std::string before = desk.since("lea");
    // Whatever it is given, that use is the agreement
    const auto every = desk.server->telemetry(TelemetryUse::view);
    REQUIRE(every);
    REQUIRE(every->size() == 4);
    CHECK(desk.write(*every).size() == 1);
    CHECK(desk.events("lea", before).size() == 1);
    CHECK(desk.count("noa") == 0);
    CHECK(desk.targets() == Named { leas2, leas });
    CHECK(desk.targets("lea2") == desk.targets());
    CHECK(desk.targets("ada", "/admin/messages") == desk.targets());
    ServerMessage everyone;
    everyone.body     = "Everyone";
    everyone.everyone = true;
    REQUIRE(desk.server->write_message(everyone));
    const Reply last = desk.get("lea", "/messages");
    CHECK(last.items().front().find("body")->text() == "Everyone");
    CHECK(last.items().front().find("targeted") == nullptr);
    CHECK(last.items().front().find("targets") == nullptr);
}

TEST_CASE("message targets: this library's client leads to stopping it (L-5.9-50)")
{
    const Desk desk;
    REQUIRE(desk.send() == 201);
    REQUIRE(desk.write().size() == 1);
    shelf::Connected lea(desk, "lea");
    const auto page = lea->messages();
    REQUIRE(page);
    REQUIRE(*page);
    REQUIRE((*page)->items.size() == 1);
    CHECK(shown_message((*page)->items.front(), {}).stop);
}

TEST_CASE("message targets: a document names 64 consoles at most (L-5.9-48)")
{
    Desk desk;
    std::vector<StoredTarget> many;
    for (int i = 0; i < 70; ++i)
        many.push_back(target_of("console-" + std::to_string(i), app, "Switch"));
    StoredMessage message = targeted("m_many", "lea", many);
    message.body          = "Hello";
    message.created       = desk.clock.now;
    REQUIRE(desk.mail.add(message, {}, {}));
    CHECK(desk.targets().size() == 64);
}

TEST_CASE("message targets: each account has its own, and a send again gives the same (L-5.9-9)")
{
    Desk desk;
    desk.options.message_parts = MessageParts::all();
    desk.remake();
    REQUIRE(desk.send() == 201);
    REQUIRE(desk.send("noa", other) == 201);
    const Entries both = desk.choose();
    ServerMessage message;
    message.client_id = page_id;
    message.level     = "quiet";
    message.author    = "Ada";
    message.by        = "ada";
    // Cut short after the first account
    Entries hers;
    std::ranges::copy_if(
        both, std::back_inserter(hers), [](const auto& entry) { return entry.user == "lea"; });
    const Named begun = desk.write(hers, message);
    REQUIRE(begun.size() == 1);
    const Named made = desk.write(both, message);
    REQUIRE(made.size() == 2);
    CHECK(made.front() == begun.front());
    CHECK(desk.write(both, message) == made);
    CHECK(desk.count("lea") == 1);
    CHECK(desk.count("noa") == 1);
    CHECK(desk.targets() == Named { leas });
    CHECK(desk.targets("noa") == Named { std::string(other) + " noa's console" });
    const Reply page = desk.get("lea", "/messages");
    CHECK(page.items().front().find("level")->text() == "quiet");
    CHECK(page.items().front().find("author")->text() == "Ada");

    message.body  = "Hello";
    message.level = "info"; // the same client_id for another message
    failed_with(desk.server->write_to_consoles(message, both), Category::usage, "client_id");
    message.client_id = "short";
    failed_with(desk.server->write_to_consoles(message, both), Category::usage, "client_id");
    message.client_id = {};
    message.level     = "loud";
    failed_with(desk.server->write_to_consoles(message, both), Category::usage, "level");
    message.level = "info";
    message.user  = "lea";
    failed_with(desk.server->write_to_consoles(message, both), Category::usage, "no user");
    message.user     = {};
    message.everyone = true;
    failed_with(desk.server->write_to_consoles(message, both), Category::usage, "no user");
    message.everyone = false;
    message.reply_to = begun.front();
    failed_with(desk.server->write_to_consoles(message, both), Category::usage, "no user");
    CHECK(desk.count("lea") == 1);
    CHECK(desk.write(Entries {}).empty());
}

TEST_CASE("message targets: an administrator's request says neither (L-5.9-49)")
{
    Desk desk;
    REQUIRE(desk.send() == 201);
    refused(desk.answer(R"("user":"lea","targeted":true)"), 400, "bad_request");
    refused(desk.answer(R"("user":"lea","targets":[])"), 400, "bad_request");
    CHECK(desk.count("lea") == 0);
}

TEST_CASE("message targets: a console that stops is chosen no more, by whatever way (L-5.9-51)")
{
    const std::string of = "/" + std::string(console) + "/" + std::string(app);
    const std::vector<std::pair<std::string, std::function<void(Desk&)>>> ways {
        { "the use", [&](Desk& desk) { REQUIRE(desk.erase(of + "/messages") == 204); } },
        { "the entry", [&](Desk& desk) { REQUIRE(desk.erase(of) == 204); } },
        { "all", [](Desk& desk) { REQUIRE(desk.erase() == 204); } },
        { "a new document without it",
            [](Desk& desk) { REQUIRE(desk.send("lea", console, app, R"("view")", second) == 200); } },
        { "signing out", [](Desk& desk)
            { REQUIRE(desk.go("lea", "DELETE", "/account/devices/current").status() == 204); } },
        { "the device revoked",
            [](Desk& desk)
            {
                const auto revoked = desk.server->revoke_device(desk.device_id("lea"));
                REQUIRE(revoked);
                REQUIRE(*revoked);
            } },
        { "the device revoked in the store itself",
            [](Desk& desk)
            {
                REQUIRE(desk.accounts.revoke_device(desk.device_id("lea")));
                desk.clock.now += 120;
            } },
        { "the owner",
            [](Desk& desk)
            {
                TelemetrySettings settings;
                settings.uses = { TelemetryUse::view };
                REQUIRE(desk.server->set_telemetry_settings(settings));
            } },
        { "the owner, at the next start",
            [](Desk& desk)
            {
                desk.options.telemetry_settings.uses = {};
                desk.remake();
            } },
        { "its age", [](Desk& desk) { desk.clock.now += 40 * shelf::day; } },
    };
    for (const auto& [how, stop] : ways)
    {
        CAPTURE(how);
        Desk desk;
        desk.options.telemetry_settings.days = 30;
        desk.remake();
        REQUIRE(desk.send() == 201);
        const Entries prepared = desk.choose();
        REQUIRE(desk.write(prepared).size() == 1);
        REQUIRE(desk.targets("lea3") == Named { leas });
        stop(desk);
        CHECK(desk.targets("lea3").empty());
        CHECK(desk.targets("ada", "/admin/messages").empty());
        CHECK(desk.write(prepared).empty()); // nor by a message prepared before
        CHECK(desk.count("lea3") == 1); // the message stays
    }
}

TEST_CASE("message targets: only what stopped is taken out (L-5.9-51)")
{
    Desk desk;
    REQUIRE(desk.send() == 201);
    REQUIRE(desk.send("lea", console, notes) == 201);
    REQUIRE(desk.send("lea2", other) == 201);
    REQUIRE(desk.send("noa") == 201); // the same id, for another account
    REQUIRE(desk.write().size() == 2);
    const std::string of = "/" + std::string(console) + "/";
    REQUIRE(desk.erase(of + std::string(app) + "/view") == 204); // not the use
    REQUIRE(desk.erase(of + std::string(app) + "/messages") == 204); // the other app still lets it be chosen
    CHECK(desk.targets() == Named { leas2, leas });
    REQUIRE(desk.erase(of + std::string(notes)) == 204);
    CHECK(desk.targets() == Named { leas2 });
    CHECK(desk.targets("noa") == Named { std::string(console) + " noa's console" });
}

TEST_CASE("message targets: an agreement made anew is another choice (L-5.9-51)")
{
    Desk desk;
    REQUIRE(desk.send() == 201);
    const Entries prepared = desk.choose();
    REQUIRE(desk.write(prepared).size() == 1);
    REQUIRE(desk.erase() == 204);
    REQUIRE(desk.send("lea", console, app, chosen, second) == 201);
    CHECK(desk.targets().empty());
    CHECK(desk.write(prepared).empty());
    CHECK(desk.write().size() == 1);
    CHECK(desk.targets() == Named { leas });
}

TEST_CASE("message targets: an account deleted gets nothing")
{
    Desk desk;
    REQUIRE(desk.send() == 201);
    const Entries prepared = desk.choose();
    REQUIRE(desk.write(prepared).size() == 1);
    REQUIRE(desk.go("ada", "DELETE", "/admin/users/lea?confirm=lea").status() == 204);
    CHECK(desk.write(prepared).empty());
    const auto left = desk.server->messages();
    REQUIRE(left);
    CHECK(left->empty());
}

TEST_CASE("message targets: a server started again without its telemetry shares nothing (L-5.9-51)")
{
    Desk desk;
    REQUIRE(desk.send() == 201);
    const Entries prepared = desk.choose();
    REQUIRE(desk.write(prepared).size() == 1);
    desk.options.telemetry          = nullptr;
    desk.options.telemetry_settings = {};
    desk.remake();
    CHECK(desk.targets().empty());
    ServerMessage message;
    message.body = "Hello";
    failed_with(desk.server->write_to_consoles(message, prepared), Category::usage, "telemetry");
}

TEST_CASE("message targets: a stop that the messages cannot take is asked for again (L-5.9-51)")
{
    Desk desk;
    REQUIRE(desk.send() == 201);
    REQUIRE(desk.write().size() == 1);
    desk.mail.fails = true;
    CHECK(desk.erase() == 500);
    CHECK(desk.choose().size() == 1); // nothing went
    desk.mail.fails = false;
    CHECK(desk.erase() == 204);
    CHECK(desk.targets().empty());
}

TEST_CASE("message targets: a store that keeps none")
{
    Desk desk;
    OlderStore older;
    desk.options.messages = &older;
    desk.remake();
    REQUIRE(desk.send() == 201);
    ServerMessage message;
    message.body = "Hello";
    failed_with(desk.server->write_to_consoles(message, desk.choose()), Category::usage, "keeps_targets");
    CHECK(desk.count("lea") == 0);
    REQUIRE(desk.erase() == 204);
}

TEST_CASE("message targets: what the server asks of a store (L-5.9-48, L-5.9-51)")
{
    const auto played = [](MessageStore& store)
    {
        CHECK(store.keeps_targets());
        const StoredTarget one   = target_of("console-1", app, "Switch");
        const StoredTarget same  = target_of("console-1", notes, "Switch");
        const StoredTarget third = target_of("console-2", app, "Deck");
        REQUIRE(store.add(targeted("m_1", "lea", { one, same, third }), {}, {}));
        REQUIRE(store.add(targeted("m_2", "ada", { one }), {}, {}));
        REQUIRE(store.add(shelf::message_of("m_3", "lea", shelf::start, true), {}, {}));
        REQUIRE(store.untarget("lea", "console-1", app));
        CHECK(std::ranges::equal(kept_of(store, "m_1"), std::array { same, third }));
        CHECK(std::ranges::equal(kept_of(store, "m_2"), std::array { one }));
        const auto seen = store.view("lea", {});
        REQUIRE(seen);
        REQUIRE(seen->size() == 2);
        CHECK(seen->front().targets.size() == 2);
        CHECK_FALSE(seen->back().targeted);
    };
    MemoryMessageStore memory;
    played(memory);
    REQUIRE(memory.untarget({}, {}, {}));
    CHECK(kept_of(memory, "m_1").empty());
    CHECK(kept_of(memory, "m_2").empty());

    MemoryBlobStore blobs;
    {
        auto durable = DurableMessageStore::open(blobs);
        REQUIRE(durable);
        played(**durable);
    }
    // A restart brings them back, with what a later version wrote beside them
    const auto text = blobs.read("messages", std::size_t { 1 } << 20U, {});
    REQUIRE(text);
    REQUIRE(*text);
    std::string later(**text);
    const std::string_view deck = R"("device":"Deck")";
    const std::size_t at        = later.find(deck);
    REQUIRE(at != std::string::npos);
    later.insert(at + deck.size(), R"(,"later":[1])");
    REQUIRE(blobs.write("messages", later));
    auto again = DurableMessageStore::open(blobs);
    REQUIRE(again);
    CHECK(kept_of(**again, "m_1").size() == 2);
    REQUIRE((*again)->untarget("lea", "console-1", notes));
    CHECK(std::string(**blobs.read("messages", std::size_t { 1 } << 20U, {})).contains(R"("later":[1])"));
    REQUIRE((*again)->untarget({}, {}, {}));
    auto last = DurableMessageStore::open(blobs);
    REQUIRE(last);
    CHECK(kept_of(**last, "m_1").empty());
    CHECK(kept_of(**last, "m_2").empty());
}

TEST_CASE("message targets: written while consoles stop (L-5.9-51)")
{
    // No lock is waited for by two at once, and whoever stopped is in no message
    class SharedRandom final : public RandomSource
    {
      public:
        Result<void> fill(std::span<std::uint8_t> out) override
        {
            const std::scoped_lock lock(mutex_);
            return random_.fill(out);
        }

      private:
        std::mutex mutex_;
        shelf::CountingRandom random_;
    };
    Desk desk;
    SharedRandom random;
    auto made = Server::create(desk.library, desk.options, random, desk.clock);
    REQUIRE(made);
    desk.server.emplace(std::move(*made));
    constexpr int rounds = 60;
    std::atomic<int> failures { 0 };
    const auto expect = [&](bool done)
    {
        if (!done)
            ++failures;
    };
    std::vector<std::thread> threads;
    threads.emplace_back(
        [&]
        {
            for (int i = 0; i < rounds; ++i)
            {
                // Another agreement each time: the one before ended
                std::string consent(first);
                consent.replace(0, 3, std::to_string(100 + i));
                expect(desk.send("lea", console, app, chosen, consent) == 201);
                expect(desk.erase() == 204);
            }
        });
    for (int writer = 0; writer < 2; ++writer)
    {
        threads.emplace_back(
            [&]
            {
                ServerMessage message;
                message.body = "Hello";
                for (int i = 0; i < rounds; ++i)
                {
                    const auto consoles = desk.server->telemetry(TelemetryUse::messages);
                    expect(consoles && desk.server->write_to_consoles(message, *consoles));
                    expect(desk.server->messages("lea").has_value());
                }
            });
    }
    for (std::thread& thread : threads)
        thread.join();
    CHECK(failures == 0);
    const auto all = desk.mail.every({}, {});
    REQUIRE(all);
    CHECK(std::ranges::all_of(*all, [](const StoredMessage& message) { return message.targets.empty(); }));
}
