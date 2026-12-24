// Telemetry, on the server's side (SPEC.md § 5.10; include/lantern/server.hpp, telemetry_store.hpp): off
// until the server's owner names a use, an account's own alone, what is not taken, what is stopped, what goes
// by itself, the history, what the server's own pages read, and what a restart brings back. The core is
// called in memory, over both stores; the conformance suite plays the same against the demo server. Every
// name, game and console is made up.
#include <doctest.h>

#include <algorithm>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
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

constexpr std::int64_t monday       = 1'797'845'435; // 2026-12-21T09:30:35Z
constexpr std::int64_t day          = shelf::day;
constexpr std::string_view console  = "Yb7sKq2LmX4tRv9cJd1NwA";
constexpr std::string_view other    = "Pq5eHn8ZuG3yBf6kTa0CxQ";
constexpr std::string_view app      = "org.example.shelf";
constexpr std::string_view notes    = "org.example.notes";
constexpr std::string_view first    = "Zk3vQ0s1T9bXhR7mWc2LpA";
constexpr std::string_view second   = "b8NwYf6JrD1uEo5SaHi7Mg";
constexpr TelemetryUses made        = { TelemetryUse::view, TelemetryUse::statistics, TelemetryUse::messages,
           TelemetryUse::downloads, TelemetryUse::history };
constexpr std::string_view old_oled = R"({"model":"switch-oled","version":"23.0.1"})";

std::string item_path(std::string_view of = console, std::string_view by = app)
{
    return "/telemetry/" + std::string(of) + "/" + std::string(by);
}

// A document as an app sends it; an empty section is left out.
struct Sent
{
    std::string consent = std::string(first);
    std::string uses    = R"("view","messages")";
    std::string refused; // with its key
    std::string more; // history_days and what is not defined
    std::string system = std::string(old_oled);
    std::string apps
        = R"([{"title_id":"0100AA0000010000","app_id":"0100AA0000010000","type":"base","version_code":0}])";
    std::string homebrew = {};
    std::string play
        = R"({"first_week":"2026-W51","last_week":"2026-W52","partial":["2026-W52"],"titles":[{"title_id":"0100AA0000010000","weeks":{"2026-W51":340,"2026-W52":20}}]})";
    std::string transfers = {};
    int schema            = 1;

    [[nodiscard]] std::string text() const
    {
        std::string out = R"({"schema":)" + std::to_string(schema) + R"(,"consent":")" + consent
            + R"(","uses":[)" + uses + "]" + more + refused
            + R"(,"app":{"name":"ExampleShelf","version":"2.7.0"})";
        const auto add = [&](const char* name, const std::string& value)
        {
            if (!value.empty())
                out += std::string(",\"") + name + "\":" + value;
        };
        add("system", system);
        add("apps", apps);
        add("homebrew", homebrew);
        add("play", play);
        add("transfers", transfers);
        return out + "}";
    }
};

Sent with_history(std::string_view days = "365")
{
    Sent out;
    out.uses = R"("view","history")";
    out.more = R"(,"history_days":)" + std::string(days);
    return out;
}

std::vector<std::string> words(const json::Value* list)
{
    REQUIRE(list != nullptr);
    std::vector<std::string> out;
    for (const json::Value& item : list->items())
        out.emplace_back(item.text());
    return out;
}

using Words = std::vector<std::string>;

struct Desk : shelf::Shelf
{
    mutable MemoryBlobStore blobs;
    MemoryTelemetryStore memory;
    std::unique_ptr<DurableTelemetryStore> durable;
    TelemetryStore* store = &memory;

    explicit Desk(bool on_disk = false, TelemetrySettings settings = { .uses = made })
    {
        clock.now = monday;
        if (on_disk)
            reopen();
        options.telemetry          = store;
        options.telemetry_settings = settings;
        pair("lea2", "lea", shelf::all);
        pair("deck", "lea", shelf::little);
        remake();
    }

    // The store as a restart finds it.
    void reopen()
    {
        auto opened = DurableTelemetryStore::open(blobs);
        REQUIRE(opened);
        durable           = std::move(*opened);
        store             = durable.get();
        options.telemetry = store;
    }

    [[nodiscard]] Reply send(const Sent& document = {}, std::string_view of = console,
        std::string_view by = app, std::string_view who = "lea") const
    {
        return go(who, "PUT", item_path(of, by), document.text(), { { "Lantern-Platform", "switch" } });
    }
    [[nodiscard]] Reply entry(std::string_view of = console) const { return get("lea", item_path(of)); }
    [[nodiscard]] std::uint16_t erase(
        std::string_view choice = {}, std::string_view of = console, std::string_view who = "lea") const
    {
        return go(who, "DELETE", item_path(of) + std::string(choice)).status();
    }
    [[nodiscard]] Words consoles(std::string_view who = "lea", std::string_view query = {}) const
    {
        const Reply reply = get(who, "/telemetry" + std::string(query));
        REQUIRE(reply.status() == 200);
        return reply.each("console");
    }
    void settle(const TelemetrySettings& settings) { REQUIRE(server->set_telemetry_settings(settings)); }

    [[nodiscard]] Vector<StoredTelemetry> kept() const
    {
        auto found = store->entries({}, {});
        REQUIRE(found);
        return std::move(*found);
    }
    [[nodiscard]] TelemetryHistory history(std::string_view of = console) const
    {
        auto found = store->history({ "lea", of, app }, {});
        REQUIRE(found);
        REQUIRE(*found);
        return std::move(**found);
    }
    [[nodiscard]] bool has_history(std::string_view of = console) const
    {
        const auto found = store->history({ "lea", of, app }, {});
        REQUIRE(found);
        return found->has_value();
    }
    [[nodiscard]] std::string ended(std::string_view of = console) const
    {
        const auto found = store->ended({ "lea", of, app }, {});
        REQUIRE(found);
        return std::string(*found);
    }
    // All that the store holds, as text.
    [[nodiscard]] std::string everything() const
    {
        std::string out;
        for (const StoredTelemetry& item : kept())
        {
            out += std::string(item.console) + std::string(item.homebrew) + std::string(item.consent)
                + std::to_string(item.received) + std::to_string(item.seq) + std::to_string(item.size);
            const auto document = store->document(item.key(), {});
            REQUIRE(document);
            REQUIRE(*document);
            out += std::string(**document);
            const auto held = store->history(item.key(), {});
            REQUIRE(held);
            if (*held)
            {
                String text;
                write_telemetry_history(**held, text);
                out += std::string(text);
            }
        }
        for (const String& name : blobs.names({}))
        {
            const auto blob = blobs.read(name, std::size_t { 1 } << 30U, {});
            REQUIRE(blob);
            out += std::string(**blob);
        }
        return out;
    }
};

std::uint64_t feature(const Reply& hello)
{
    return hello.find("features")->find("telemetry")->to_u64().value();
}

const json::Value* limit(const Reply& hello, std::string_view name)
{
    return hello.find("limits")->find(name);
}

std::string raw(const json::Value* value)
{
    REQUIRE(value != nullptr);
    String out;
    json::Writer w(out);
    w.value(*value);
    return std::string(out);
}

std::string history_of(const Reply& reply)
{
    return raw(reply.find("history"));
}

} // namespace

TEST_CASE("telemetry server: off until its owner names a use (L-5.10-1, L-5.10-3)")
{
    const Desk desk(false, {});
    const Reply hello = desk.get("lea", "/");
    CHECK(feature(hello) == 0);
    CHECK(hello.find("telemetry") == nullptr);
    CHECK(limit(hello, "telemetry_size") == nullptr);
    CHECK(limit(hello, "telemetry_days") == nullptr);
    refused(desk.get("lea", "/telemetry"), 404, "not_found");
    refused(desk.send(), 404, "not_found");
    CHECK(desk.erase() == 404);
}

TEST_CASE(
    "telemetry server: announced to who may send it, in the specification's order (L-5.10-1, L-5.10-35)")
{
    TelemetrySettings settings;
    settings.uses         = { TelemetryUse::history, TelemetryUse::view };
    settings.sections     = { TelemetrySection::play, TelemetrySection::system };
    settings.days         = 90;
    settings.history_days = std::nullopt;
    Desk desk(false, settings);
    Reply hello = desk.get("lea", "/");
    CHECK(feature(hello) == 1);
    CHECK(raw(hello.find("telemetry")) == R"({"sections":["system","play"],"uses":["view","history"]})");
    CHECK(limit(hello, "telemetry_size")->to_u64() == (std::uint64_t { 1 } << 20U));
    CHECK(limit(hello, "telemetry_days")->to_u64() == 90U);
    CHECK(limit(hello, "telemetry_history_days") == nullptr);
    settings.history_days = 7;
    desk.settle(settings);
    CHECK(limit(desk.get("lea", "/"), "telemetry_history_days")->to_u64() == 7U);
    settings.uses = { TelemetryUse::view };
    desk.settle(settings);
    CHECK(desk.server->telemetry_settings() == settings);
    CHECK(limit(desk.get("lea", "/"), "telemetry_history_days") == nullptr);
    for (const std::string_view who : { "deck", "" })
    {
        hello = desk.get(who, "/");
        CHECK(feature(hello) == 0);
        CHECK(hello.find("telemetry") == nullptr);
        CHECK(limit(hello, "telemetry_size") == nullptr);
    }
}

TEST_CASE("telemetry server: settings that say what they may not (L-5.10-2)")
{
    const std::vector<std::function<void(TelemetrySettings&)>> bad {
        [](TelemetrySettings& s) { s.uses = { TelemetryUse::history }; },
        [](TelemetrySettings& s)
        {
            s.uses     = { TelemetryUse::view, TelemetryUse::rankings };
            s.sections = { TelemetrySection::system, TelemetrySection::homebrew };
        },
        [](TelemetrySettings& s) { s.rankings_accounts = 0; },
        [](TelemetrySettings& s) { s.size              = std::uint64_t { 1 } << 15U; },
        [](TelemetrySettings& s) { s.size              = (std::uint64_t { 4 } << 20U) + 1; },
        [](TelemetrySettings& s) { s.days              = 29; },
        [](TelemetrySettings& s) { s.days              = 367; },
        [](TelemetrySettings& s) { s.history_days      = 0; },
        [](TelemetrySettings& s) { s.entries           = 0; },
    };
    Desk desk;
    for (const auto& change : bad)
    {
        TelemetrySettings settings { .uses = made };
        change(settings);
        CHECK_FALSE(telemetry_settings_problem(settings).empty());
        CHECK(desk.server->set_telemetry_settings(settings).error().category() == Category::usage);
        ServerOptions options      = desk.options;
        options.telemetry_settings = settings;
        CHECK_FALSE(Server::create(desk.library, options, desk.random, desk.clock));
    }
    CHECK(desk.server->telemetry_settings() == TelemetrySettings { .uses = made });
    // A store, and accounts
    ServerOptions options = desk.options;
    options.telemetry     = nullptr;
    CHECK_FALSE(Server::create(desk.library, options, desk.random, desk.clock));
    options.telemetry_settings = {};
    const auto without         = Server::create(desk.library, options, desk.random, desk.clock);
    REQUIRE(without);
    CHECK_FALSE(without->set_telemetry_settings({ .uses = made }));
    CHECK_FALSE(without->telemetry(TelemetryUse::view));
    CHECK(without->sweep_telemetry());
    ServerOptions nobody;
    nobody.uid       = shelf::uid;
    nobody.name      = "Test shelf";
    nobody.telemetry = desk.store;
    CHECK_FALSE(Server::create(desk.library, nobody, desk.random, desk.clock));
}

TEST_CASE("telemetry server: the documents of the specification's vectors (L-5.10-20, L-5.10-21)")
{
    const std::string text = spec_file("vectors/telemetry.json");
    const auto file        = json::parse(text);
    REQUIRE(file);
    for (const json::Value& item : file->root().find("documents")->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        TelemetrySettings every { .uses = made };
        every.uses.insert(TelemetryUse::rankings);
        every.rankings_accounts = std::numeric_limits<std::uint32_t>::max();
        Desk desk(false, every);
        const std::string sent = raw(item.find("document"));
        const Reply reply      = desk.go("lea", "PUT", item_path() + "?platform=switch", sent);
        const auto* kept       = item.find("kept");
        if (kept == nullptr)
        {
            refused(reply, 400, "bad_request");
            CHECK(desk.kept().empty());
            continue;
        }
        auto document = read_telemetry(raw(kept));
        REQUIRE(document);
        REQUIRE(*document);
        // The vectors say what a document is; for the rankings alone, a server keeps less (L-5.10-44)
        const bool ranked = (*document)->uses.size() == 1 && (*document)->uses[0] == "rankings";
        if (ranked)
            (*document)->system.reset();
        REQUIRE(reply.status() == 201);
        const Reply back      = desk.entry();
        const json::Value* is = back.find("telemetry");
        REQUIRE(is != nullptr);
        for (const std::string_view part :
            { "consent", "app", "system", "apps", "homebrew", "play", "transfers" })
        {
            const json::Value* want = ranked && part == "system" ? nullptr : kept->find(part);
            const json::Value* got  = is->find(part);
            REQUIRE((want == nullptr) == (got == nullptr));
            if (want == nullptr)
                continue;
            // The order of the members says nothing, nor an empty `partial`: compared once read
            CHECK(got->kind() == want->kind());
        }
        const auto again = read_telemetry(raw(is));
        REQUIRE(again);
        String a;
        String b;
        for (auto [value, out] : { std::pair { &std::as_const(**document), &a }, std::pair { &**again, &b } })
        {
            Telemetry shown = *value;
            shown.uses.clear();
            shown.refused.clear();
            shown.history_days.reset();
            write_telemetry(shown, *out);
        }
        CHECK(a == b);
    }
}

TEST_CASE("telemetry server: the account's own, and nobody else's (L-5.10-25)")
{
    for (const bool on_disk : { false, true })
    {
        const Desk desk(on_disk);
        REQUIRE(desk.send().status() == 201);
        refused(desk.get("deck", "/telemetry"), 403, "forbidden");
        refused(desk.get("", "/telemetry"), 401, "unauthorized");
        CHECK(desk.get("lea", "/account").find("totals")->find("telemetry")->to_u64() == 1U);
        CHECK(desk.consoles("noa").empty());
        refused(desk.get("noa", item_path()), 404, "not_found");
        CHECK(desk.erase("/view", console, "noa") == 404);
        CHECK(desk.erase("", console, "noa") == 204);
        CHECK(desk.go("noa", "DELETE", "/telemetry").status() == 204);
        CHECK(desk.consoles("lea2") == Words { std::string(console) });
        CHECK(desk.go("lea", "POST", "/telemetry", "{}").status() == 405);
        refused(desk.get("lea", "/telemetry/" + std::string(console)), 404, "not_found");
        refused(desk.get("lea", item_path() + "/view/more"), 404, "not_found");
    }
}

TEST_CASE("telemetry server: kept without what is not defined, in place of the last (L-5.10-16, L-5.10-21)")
{
    for (const bool on_disk : { false, true })
    {
        const Desk desk(on_disk, { .uses = { TelemetryUse::view } });
        Sent document;
        document.more   = R"(,"serial":"fictional")";
        document.system = R"({"model":"switch-oled","serial":"fictional"})";
        Reply got       = desk.send(document);
        REQUIRE(got.status() == 201);
        CHECK(words(got.find("uses")) == Words { "view" }); // L-5.10-22
        CHECK(words(got.find("sections")) == Words { "system", "apps", "play" });
        CHECK(got.text("received") == "2026-12-21T09:30:00Z");
        CHECK(got.text("device") == "lea's console");
        CHECK(got.text("platform") == "switch");
        CHECK_FALSE(desk.everything().contains("fictional"));
        const Reply entry = desk.entry();
        CHECK(entry.header("Cache-Control").contains("private"));
        const json::Value* kept = entry.find("telemetry");
        REQUIRE(kept != nullptr);
        CHECK(kept->find("schema")->to_u64() == 1U);
        CHECK(words(kept->find("uses")) == Words { "view" });
        // The client's own reader takes both documents
        const auto read = read_telemetry_entry(entry.response.body);
        REQUIRE(read);
        REQUIRE((*read)->telemetry);
        CHECK(minutes_played(*(*read)->telemetry, shelf::game, "2026-W51").minutes == 340U);
        const std::string shown = R"({"app":)" + raw(kept->find("app")) + R"(,"system":)"
            + raw(kept->find("system")) + R"(,"apps":)" + raw(kept->find("apps")) + R"(,"play":)"
            + raw(kept->find("play")) + "}";
        CHECK(got.number("size") == shown.size());
        document      = {};
        document.play = {};
        document.apps = "[]";
        got           = desk.send(document);
        CHECK(got.status() == 200);
        CHECK(words(got.find("sections")) == Words { "system", "apps" });
        CHECK(desk.entry().find("telemetry")->find("apps")->items().empty());
        CHECK(desk.consoles().size() == 1);
    }
}

TEST_CASE("telemetry server: one for each console and app, the last received first")
{
    for (const bool on_disk : { false, true })
    {
        const Desk desk(on_disk, { .uses = made, .entries = 3 });
        REQUIRE(desk.send().status() == 201);
        REQUIRE(desk.send({}, other).status() == 201);
        REQUIRE(desk.send({}, console, notes).status() == 201);
        REQUIRE(desk.send().status() == 200);
        const Reply all = desk.get("lea", "/telemetry");
        CHECK(
            all.each("console") == Words { std::string(console), std::string(console), std::string(other) });
        CHECK(all.each("homebrew") == Words { std::string(app), std::string(notes), std::string(app) });
        const Reply page = desk.get("lea", "/telemetry?page_size=2");
        CHECK(page.number("total") == 3);
        CHECK(page.items().size() == 2);
        CHECK(
            desk.consoles("lea", "?page_size=2&cursor=" + page.text("next")) == Words { std::string(other) });
        refused(desk.send({}, other, notes), 413, "too_large");
        CHECK(desk.send().status() == 200);
        CHECK(desk.go("lea", "DELETE", "/telemetry").status() == 204);
        CHECK(desk.consoles().empty());
        CHECK(desk.ended(other) == first);
    }
}

TEST_CASE("telemetry server: what is not taken changes nothing (L-5.10-20, L-5.10-23)")
{
    for (const bool on_disk : { false, true })
    {
        const Desk desk(on_disk,
            { .uses = { TelemetryUse::view, TelemetryUse::history }, .size = std::uint64_t { 1 } << 16U });
        Sent good;
        good.uses = R"("view")";
        REQUIRE(desk.send(good).status() == 201);
        const std::string before = desk.everything();
        refused(desk.go("lea", "PUT", item_path(), good.text()), 400, "bad_request"); // no platform
        refused(desk.send(good, "short"), 400, "bad_request");
        refused(desk.send(good, console, "frostline"), 400, "bad_request");
        Sent bad    = good;
        bad.consent = "short";
        refused(desk.send(bad), 400, "bad_request");
        bad      = good;
        bad.uses = R"("view","history")"; // without its days
        refused(desk.send(bad), 400, "bad_request");
        bad.uses = R"("messages")";
        refused(desk.send(bad), 403, "forbidden");
        bad.uses = R"("rankings")";
        bad.more = R"(,"rankings_accounts":5)";
        refused(desk.send(bad), 403, "forbidden");
        bad          = good;
        bad.homebrew = "[" + shelf::repeated(R"({"name":")" + std::string(200, 'x') + R"("},)", 400)
            + R"({"name":"x"}])";
        refused(desk.send(bad), 413, "too_large");
        bad        = good;
        bad.schema = 2;
        refused(desk.send(bad), 422, "unsupported_schema");
        CHECK(desk.everything() == before);
        bad               = good;
        bad.system        = R"({"version":"Mira\u0007"})";
        const Reply reply = desk.send(bad);
        refused(reply, 400, "bad_request");
        CHECK_FALSE(reply.response.body.contains("Mira")); // a refusal does not say back what it was sent
    }
}

TEST_CASE("telemetry server: a rating cap hides its games (L-5.10-26)")
{
    Desk desk;
    PairedDevice device;
    device.id   = "d_00000000000000aa";
    device.user = "lea";
    device.name = "small console";
    for (const std::string_view scope : { "library", "account" })
        device.scopes.emplace_back(scope);
    device.created         = desk.clock.now;
    device.rating_cap      = RatingCap();
    device.rating_cap->age = 12;
    REQUIRE(desk.accounts.add_device(device, Sha256::of(std::string_view(shelf::Shelf::token_of("small")))));
    constexpr std::string_view mature = "0100BB0000020000";
    Title title;
    title.platform = "switch";
    title.title_id = mature;
    title.name     = "Mature Hills";
    Rating rating;
    rating.system = "PEGI";
    rating.rating = "18";
    title.ratings.push_back(rating);
    REQUIRE(desk.library.add_title(title));
    Sent document;
    document.apps
        = R"([{"title_id":"0100AA0000010000","app_id":"0100AA0000010000","type":"base","version_code":0},)"
          R"({"title_id":"0100BB0000020000","app_id":"0100BB0000020000","type":"base","version_code":0}])";
    document.play
        = R"({"first_week":"2026-W51","last_week":"2026-W51","titles":[)"
          R"({"title_id":"0100AA0000010000","weeks":{}},{"title_id":"0100BB0000020000","weeks":{}}]})";
    REQUIRE(desk.send(document).status() == 201);
    for (const auto& [who, shown] : { std::pair { "lea", 2U }, std::pair { "small", 1U } })
    {
        const Reply entry       = desk.get(who, item_path());
        const json::Value* kept = entry.find("telemetry");
        REQUIRE(kept != nullptr);
        CHECK(kept->find("apps")->items().size() == shown);
        CHECK(kept->find("play")->find("titles")->items().size() == shown);
        CHECK(kept->find("apps")->items()[0].find("title_id")->text() == shelf::game);
        CHECK(kept->find("play")->find("first_week")->text() == "2026-W51");
    }
}

TEST_CASE("telemetry server: a choice stopped, as long as the agreement is the same (L-5.10-28, L-5.10-30)")
{
    for (const bool on_disk : { false, true })
    {
        const Desk desk(on_disk);
        REQUIRE(desk.send().status() == 201);
        for (const std::string_view choice : { "/messages", "/play", "/play" })
            CHECK(desk.erase(choice) == 204);
        CHECK_FALSE(desk.everything().contains(":340"));
        for (int i = 0; i < 2; ++i)
        {
            const Reply entry = desk.entry();
            CHECK(words(entry.find("uses")) == Words { "view" });
            CHECK(words(entry.find("sections")) == Words { "system", "apps" });
            CHECK(words(entry.find("stopped")) == Words { "messages", "play" });
            CHECK(desk.send().status() == 200);
        }
        Sent again;
        again.consent     = second;
        const Reply entry = desk.send(again);
        CHECK(entry.find("stopped")->items().empty());
        CHECK(words(entry.find("uses")) == Words { "view", "messages" });
        CHECK(desk.erase("/unknown_choice") == 404);
        CHECK(desk.erase("/view", other) == 404);
    }
}

TEST_CASE("telemetry server: the last use stopped is all of it (L-5.10-29, L-5.10-31)")
{
    for (const bool on_disk : { false, true })
    {
        const Desk desk(on_disk);
        Sent document;
        document.uses = R"("view","downloads")";
        REQUIRE(desk.send(document).status() == 201);
        CHECK(desk.erase("/view") == 204);
        CHECK(desk.consoles().empty());
        CHECK_FALSE(desk.everything().contains("switch-oled")); // gone from the blobs too
        refused(desk.send(), 410, "gone");
        document.consent = second;
        CHECK(desk.send(document).status() == 201);
        CHECK(desk.ended().empty());
        CHECK(desk.erase() == 204);
        CHECK(desk.erase() == 204);
        refused(desk.send(document), 410, "gone");
    }
}

TEST_CASE("telemetry server: a device gone takes what it sent (L-5.10-33)")
{
    for (const bool on_disk : { false, true })
    {
        const Desk desk(on_disk);
        auto& accounts = const_cast<Desk&>(desk).accounts;
        REQUIRE(desk.send().status() == 201);
        REQUIRE(desk.send({}, other, app, "lea2").status() == 201);
        const std::string leaving = const_cast<Desk&>(desk).device_id("lea2");
        CHECK(desk.go("lea", "DELETE", "/account/devices/current").status() == 204);
        REQUIRE(desk.kept().size() == 1); // at once, before anything is read
        CHECK(desk.kept()[0].console == other);
        refused(desk.send({}, console, app, "lea2"), 410, "gone");
        REQUIRE(accounts.revoke_device(leaving)); // not through the server
        REQUIRE(desk.server->sweep_telemetry());
        CHECK(desk.kept().empty());
        CHECK(desk.ended(other) == first);
    }
}

TEST_CASE("telemetry server: an account deleted leaves nothing (L-5.10-33)")
{
    for (const bool on_disk : { false, true })
    {
        Desk desk(on_disk);
        REQUIRE(desk.send().status() == 201);
        REQUIRE(desk.send({}, other).status() == 201);
        CHECK(desk.erase("", other) == 204);
        CHECK(desk.go("ada", "DELETE", "/admin/users/lea?confirm=lea").status() == 204);
        CHECK(desk.kept().empty());
        CHECK(desk.ended(other).empty());
        REQUIRE(desk.accounts.add_account("lea", shelf::all, false, monday));
        desk.pair("lea", "lea", shelf::all);
        REQUIRE(desk.send().status() == 201);
        REQUIRE(desk.accounts.delete_account("lea")); // not through the server
        REQUIRE(desk.server->sweep_telemetry());
        CHECK(desk.kept().empty());
        CHECK(desk.ended().empty());
        CHECK(desk.blobs.names({}).size() <= 1); // the list alone
        CHECK_FALSE(desk.everything().contains("lea"));
    }
}

TEST_CASE("telemetry server: turned off, it is still read and erased by its user (L-5.10-5)")
{
    for (const bool on_disk : { false, true })
    {
        Desk desk(on_disk);
        REQUIRE(desk.send().status() == 201);
        desk.settle({});
        const Reply hello = desk.get("lea", "/");
        CHECK(feature(hello) == 1);
        CHECK(hello.find("telemetry")->find("uses")->items().empty());
        const Reply entry = desk.entry();
        CHECK(entry.find("uses")->items().empty());
        CHECK(raw(entry.find("telemetry")->find("system")) == old_oled);
        const auto shown = desk.server->telemetry(TelemetryUse::view);
        REQUIRE(shown);
        CHECK(shown->empty());
        refused(desk.send(), 403, "forbidden");
        CHECK(desk.erase("/play") == 204);
        CHECK(words(desk.entry().find("sections")) == Words { "system", "apps" });
        CHECK(desk.go("lea", "DELETE", "/telemetry").status() == 204);
        CHECK(feature(desk.get("lea", "/")) == 0);
        CHECK(desk.get("lea", "/telemetry").status() == 404);
    }
}

TEST_CASE("telemetry server: what its owner no longer offers is erased, not what was stopped (L-5.10-42)")
{
    constexpr TelemetrySections little { TelemetrySection::system, TelemetrySection::apps };
    constexpr TelemetryUses shown { TelemetryUse::view, TelemetryUse::history };
    for (const bool on_disk : { false, true })
    {
        Desk desk(on_disk);
        Sent document = with_history("null");
        document.uses = R"("view","messages","history")";
        REQUIRE(desk.send(document).status() == 201);
        CHECK(desk.erase("/messages") == 204);
        desk.settle({ .sections = little, .uses = shown });
        REQUIRE(desk.kept().size() == 1);
        CHECK(desk.kept()[0].sections == little);
        CHECK_FALSE(desk.everything().contains(":340"));
        desk.settle({ .uses = { TelemetryUse::view } });
        CHECK_FALSE(desk.has_history());
        desk.settle({ .uses = { TelemetryUse::messages } });
        CHECK(desk.entry().find("uses")->items().empty());
        CHECK(desk.entry().find("sections")->items().empty());
        CHECK_FALSE(desk.everything().contains("switch-oled"));
        refused(desk.send(), 403, "forbidden"); // messages is stopped, for the same agreement
        // A server that starts with other settings than the last time
        desk.settle({ .uses = shown });
        REQUIRE(desk.send(with_history()).status() == 200);
        desk.options.telemetry_settings = { .sections = { TelemetrySection::system }, .uses = shown };
        if (on_disk)
            desk.reopen();
        desk.remake();
        REQUIRE(desk.server->sweep_telemetry());
        const TelemetryHistory held = desk.history();
        CHECK(held.changes.size() == 2);
        for (const TelemetryChange& change : held.changes)
            CHECK((change.part == "app" || change.part == "system"));
        CHECK(held.play.empty());
    }
}

TEST_CASE(
    "telemetry server: the history, by the day the server learned of it (L-5.10-36, L-5.10-37, L-5.10-38)")
{
    for (const bool on_disk : { false, true })
    {
        Desk desk(on_disk, { .uses = made, .history_days = std::nullopt });
        const Reply begun = desk.send(with_history());
        REQUIRE(begun.status() == 201);
        CHECK(history_of(begun) == R"({"since":"2026-12-21","days":365})");
        CHECK(desk.entry().find("telemetry")->find("history_days")->to_u64() == 365U);
        Sent newer               = with_history();
        newer.system             = R"({"model":"switch-oled","version":"23.1.0"})";
        newer.apps               = "[]";
        desk.clock.now           = monday + day;
        const TelemetryKey whose = { "lea", console, app };
        CHECK(desk.send(newer).status() == 200);
        const auto read = desk.server->telemetry_history(TelemetryUse::view, whose);
        REQUIRE(read);
        REQUIRE(*read);
        const TelemetryHistory& held = **read;
        REQUIRE(held.changes.size() == 5); // app, system and the game, then what changed
        CHECK(held.changes[3].day == "2026-12-22");
        CHECK(held.changes[3].part == "system");
        CHECK(held.changes[3].before == old_oled);
        CHECK(std::string_view(held.changes[3].after) == newer.system);
        CHECK(held.changes[4].part == "apps");
        CHECK(held.changes[4].before.contains(shelf::game));
        CHECK(held.changes[4].after.empty());
        REQUIRE(held.play.size() == 1); // the week that is not over is left out
        CHECK(held.play[0].week == "2026-W51");
        REQUIRE(held.play[0].minutes.size() == 1);
        CHECK(held.play[0].minutes[0].second == 340);
        CHECK_FALSE(*desk.server->telemetry_history(TelemetryUse::statistics, whose));
        String text;
        write_telemetry_history(held, text);
        CHECK(desk.kept()[0].history_size == text.size());
        CHECK(*read_telemetry_history(text) == held);

        Sent unread   = with_history(); // not known is no change, and said once (L-5.10-16)
        unread.system = {};
        unread.apps   = "[]";
        CHECK(desk.send(unread).status() == 200);
        CHECK(desk.send(unread).status() == 200);
        CHECK(desk.history().changes.back().part == "system");
        CHECK_FALSE(desk.history().changes.back().known);
        CHECK(std::ranges::count(desk.history().changes, false, &TelemetryChange::known) == 1);
        CHECK(desk.erase("/play") == 204);
        CHECK(desk.history().play.empty());
        Sent without    = with_history();
        without.apps    = {};
        without.refused = R"(,"refused":["apps"])";
        CHECK(desk.send(without).status() == 200);
        // Refused, a section goes from the history too
        CHECK(std::ranges::count(desk.history().changes, "apps", &TelemetryChange::part) == 0);
        desk.clock.now = monday + 2 * day;
        Sent plain;
        plain.uses = R"("view")";
        CHECK(desk.send(plain).find("history") == nullptr);
        CHECK_FALSE(desk.has_history());
        CHECK_FALSE(desk.everything().contains("\"before\""));
        CHECK(history_of(desk.send(with_history())) == R"({"since":"2026-12-23","days":365})");
    }
}

TEST_CASE(
    "telemetry server: what slows downloads is kept without the words it does not know, and in no history "
    "(L-5.10-63, L-5.10-64)")
{
    TelemetrySettings settings;
    settings.uses = { TelemetryUse::view, TelemetryUse::history };
    Desk desk(false, settings);
    Sent document      = with_history();
    const auto section = [](int rate)
    {
        return R"({"first_week":"2026-W49","last_week":"2026-W52","groups":[{"link":"wifi","storage":"card","bars":2,"downloads":7,"rate":)"
            + std::to_string(rate)
            + R"(,"slowed_by":{"storage":4,"weather":2}},{"link":"satellite","downloads":1,"rate":9,"slowed_by":{}}]})";
    };
    document.transfers = section(5'800'000);
    REQUIRE(desk.send(document).status() == 201);
    CHECK(raw(desk.entry().find("telemetry")->find("transfers"))
        == R"({"first_week":"2026-W49","last_week":"2026-W52","groups":[{"link":"wifi","bars":2,"storage":"card","downloads":7,"rate":5800000,"slowed_by":{"storage":4}}]})");
    desk.clock.now += 86'400;
    document.transfers = section(2'000'000);
    REQUIRE(desk.send(document).status() < 300);
    REQUIRE(desk.has_history());
    String kept;
    write_telemetry_history(desk.history(), kept);
    CHECK(kept.find("transfers") == String::npos);
    document.transfers = R"({"first_week":"2026-W47","last_week":"2026-W52","groups":[]})"; // six weeks
    CHECK(desk.send(document).status() == 400);
}

TEST_CASE("telemetry server: a homebrew is told by its id or its name, in the history too")
{
    Desk desk;
    Sent document     = with_history();
    document.homebrew = R"([{"name":"Lamp","version":"1"},{"id":"org.example.frostline","version":"1"}])";
    REQUIRE(desk.send(document).status() == 201);
    desk.clock.now    = monday + day;
    document.homebrew = R"([{"id":"org.example.frostline","version":"2"},{"name":"Lamp","version":"1"}])";
    REQUIRE(desk.send(document).status() == 200);
    const TelemetryHistory held = desk.history();
    CHECK(std::ranges::count(held.changes, "2026-12-22", &TelemetryChange::day) == 1);
    CHECK(held.changes.back().before == R"({"id":"org.example.frostline","version":"1"})");
    CHECK(held.changes.back().after == R"({"id":"org.example.frostline","version":"2"})");
}

TEST_CASE("telemetry server: a history of more days than a calendar holds (L-5.10-15, L-5.10-36)")
{
    for (const std::uint64_t days :
        { std::uint64_t { 800'000 }, std::uint64_t { 1'000'000'000 }, (std::uint64_t { 1 } << 53U) - 1 })
    {
        CAPTURE(days);
        Desk desk(false, { .uses = made, .history_days = std::nullopt });
        const std::string told = R"({"since":"2026-12-21","days":)" + std::to_string(days) + "}";
        Sent document          = with_history(std::to_string(days));
        CHECK(history_of(desk.send(document)) == told);
        desk.clock.now = monday + 100 * day;
        document.apps  = "[]";
        CHECK(history_of(desk.send(document)) == told);
        CHECK(desk.entry().find("telemetry")->find("history_days")->to_u64() == days);
        CHECK(desk.history().changes.front().day == "2026-12-21");
        CHECK(desk.history().changes.back().day == "2027-03-31");
        desk.settle({ .uses = made, .history_days = days }); // the server's own too
        CHECK(history_of(desk.entry()) == told);
    }
}

TEST_CASE("telemetry server: what is too old goes, but a history without a limit (L-5.10-34, L-5.10-36)")
{
    for (const bool on_disk : { false, true })
    {
        TelemetrySettings settings { .uses = made, .days = 30, .history_days = std::nullopt };
        Desk desk(on_disk, settings);
        REQUIRE(desk.send().status() == 201);
        REQUIRE(desk.send(with_history("null"), other).status() == 201);
        CHECK(history_of(desk.entry(other)) == R"({"since":"2026-12-21","days":null})");
        desk.clock.now = monday + 29 * day;
        CHECK(desk.consoles().size() == 2);
        desk.clock.now = monday + 31 * day;
        CHECK(desk.consoles() == Words { std::string(other) });
        CHECK(desk.ended().empty()); // nobody stopped it
        settings.history_days = 10; // the server's own goes down
        desk.settle(settings);
        CHECK(desk.kept().empty());
    }
}

TEST_CASE("telemetry server: a history is cut to the shorter of both (L-5.10-36)")
{
    for (const bool on_disk : { false, true })
    {
        Desk desk(on_disk, { .uses = made, .history_days = 100 });
        REQUIRE(desk.send(with_history()).status() == 201);
        desk.clock.now = monday + 20 * day;
        Sent document  = with_history();
        document.apps  = "[]";
        document.play  = {};
        CHECK(desk.send(document).status() == 200);
        CHECK(history_of(desk.entry()) == R"({"since":"2026-12-21","days":100})");
        desk.settle({ .uses = made, .history_days = 15 });
        const TelemetryHistory held = desk.history();
        REQUIRE_FALSE(held.changes.empty());
        for (const TelemetryChange& change : held.changes)
            CHECK(change.day == "2027-01-10");
        CHECK(held.play.empty());
        CHECK(history_of(desk.entry()) == R"({"since":"2026-12-26","days":15})");
        document.more = R"(,"history_days":5)";
        CHECK(history_of(desk.send(document)) == R"({"since":"2027-01-05","days":5})");
        desk.clock.now += 2 * day; // read alone, it is cut as the days go
        CHECK(history_of(desk.entry()) == R"({"since":"2027-01-07","days":5})");
    }
}

TEST_CASE("telemetry server: its own pages read by use (L-5.10-22, L-5.10-27)")
{
    const Desk desk;
    Sent document;
    document.uses = R"("view","downloads")";
    REQUIRE(desk.send(document).status() == 201);
    document.uses = R"("statistics")";
    REQUIRE(desk.send(document, other, app, "noa").status() == 201);
    const Server& server = *desk.server;
    const auto shown     = server.telemetry(TelemetryUse::view);
    REQUIRE(shown);
    REQUIRE(shown->size() == 1);
    CHECK((*shown)[0].user == "lea");
    CHECK((*shown)[0].uses.contains(TelemetryUse::downloads));
    CHECK(server.telemetry(TelemetryUse::statistics)->size() == 1);
    CHECK(server.telemetry(TelemetryUse::statistics, "lea")->empty());
    CHECK(server.telemetry(TelemetryUse::rankings)->empty());
    CHECK(server.telemetry(TelemetryUse::downloads).error().category() == Category::usage);
    const TelemetryKey whose { "lea", console, app };
    const auto seen = server.telemetry_document(TelemetryUse::view, whose);
    REQUIRE(seen);
    REQUIRE(*seen);
    REQUIRE((*seen)->system);
    CHECK((*seen)->system->model == "switch-oled");
    CHECK_FALSE(*server.telemetry_document(TelemetryUse::statistics, whose));
    CHECK_FALSE(*server.telemetry_document(TelemetryUse::view, { "lea", other, app }));
    CHECK_FALSE(*server.telemetry_history(TelemetryUse::view, whose));
}

TEST_CASE("telemetry server: this library's client agrees, sends, reads and stops (L-5.10-32)")
{
    const Desk desk;
    shelf::Connected client(desk, "lea");
    auto plan = client->plan_telemetry({});
    REQUIRE(plan);
    REQUIRE(plan->ask);
    shelf::CountingRandom random;
    auto agreed = plan->answered(plan->ask->sections, plan->ask->uses, random);
    REQUIRE(agreed);
    plan = client->plan_telemetry(*agreed);
    REQUIRE(plan->send);
    const auto document_of = [&]
    {
        Telemetry document;
        document.app.name    = "ExampleShelf";
        document.app.version = "2.7.0";
        document.system.emplace();
        document.system->model = "switch-oled";
        REQUIRE(*prepare_telemetry(*plan, document));
        return document;
    };
    const auto sent = client->send_telemetry(console, app, document_of(), *agreed);
    REQUIRE(sent);
    CHECK((*sent)->history->days.value == 365U);
    CHECK((*client->telemetry())->items.size() == 1);
    REQUIRE(client->stop_telemetry(console, app, TelemetrySection::system));
    const auto entry = client->telemetry_entry(console, app);
    REQUIRE(entry);
    agreed->take(**entry); // stopped here or elsewhere, it is not sent again
    CHECK_FALSE(agreed->accepted.sections.contains(TelemetrySection::system));
    REQUIRE(client->stop_all_telemetry());
    const auto again = client->send_telemetry(console, app, document_of(), *agreed);
    CHECK_FALSE(again);
}

namespace
{

// A body the adapter did not buffer; `midway` runs once its first piece is read.
class StreamedBody final : public BodyReader
{
  public:
    std::function<void()> midway;

    explicit StreamedBody(std::string_view data)
        : data_(data)
    {
    }
    Result<std::size_t> read(std::span<std::byte> buffer) override
    {
        const std::size_t take = std::min({ buffer.size(), data_.size() - at_, std::size_t { 5000 } });
        std::memcpy(buffer.data(), data_.data() + at_, take);
        at_ += take;
        if (auto now = std::exchange(midway, {}))
            now();
        return take;
    }

  private:
    std::string data_;
    std::size_t at_ = 0;
};

ServerResponse stream(const Desk& desk, const std::string& body, StreamedBody& reader,
    std::string_view digest = {}, std::string_view method = "PUT")
{
    const std::string path  = std::string(shelf::base) + item_path();
    const std::string token = "Bearer " + shelf::Shelf::token_of("lea");
    std::vector<Header> headers { { "Host", "shelf.example.org" }, { "Authorization", token },
        { "Content-Type", "application/json" }, { "Lantern-Platform", "switch" } };
    if (!digest.empty())
        headers.push_back({ "Content-Digest", digest });
    ServerRequest request;
    request.method        = method;
    request.path          = path;
    request.headers       = headers;
    request.stream        = &reader;
    request.stream_length = body.size();
    request.scheme        = "http";
    request.target        = path;
    return desk.server->handle(request);
}

} // namespace

TEST_CASE("telemetry server: a document the adapter did not buffer")
{
    Desk desk;
    Sent document;
    document.homebrew
        = "[" + shelf::repeated(R"({"name":")" + std::string(200, 'x') + R"("},)", 400) + R"({"name":"y"}])";
    const std::string body = document.text();
    {
        StreamedBody reader(body);
        CHECK(stream(desk, body, reader).status == 201);
        CHECK(desk.entry().find("telemetry")->find("homebrew")->items().size() == 401);
    }
    {
        StreamedBody reader(body);
        CHECK(stream(desk, body, reader, "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:").status
            == 422);
    }
    {
        StreamedBody reader(body);
        CHECK(stream(desk, body, reader, {}, "DELETE").status == 413);
    }
    {
        StreamedBody reader(body); // the body ends before its length
        CHECK(stream(desk, body + "more", reader).status == 400);
    }
    {
        const std::string large(std::size_t { 2 } << 20U, ' ');
        StreamedBody reader(large);
        CHECK(stream(desk, large, reader).status == 413);
    }
    // Its token revoked while the body came
    CHECK(desk.erase() == 204);
    document.consent         = second;
    const std::string later  = document.text();
    const std::string leaves = desk.device_id("lea");
    StreamedBody reader(later);
    reader.midway = [&] { REQUIRE(desk.server->revoke_device(leaves)); };
    CHECK(stream(desk, later, reader).status == 401);
    CHECK(desk.kept().empty());
}

// The store.

namespace
{

StoredTelemetry stored(std::string_view user = "lea", std::string_view by = app)
{
    StoredTelemetry out;
    out.user             = user;
    out.console          = console;
    out.homebrew         = by;
    out.platform         = "switch";
    out.consent          = first;
    out.received         = 1'797'845'400;
    out.device           = "Living room Switch";
    out.device_id        = "d_1";
    out.uses             = { TelemetryUse::view, TelemetryUse::history };
    out.sections         = { TelemetrySection::system };
    out.refused          = { TelemetrySection::play };
    out.stopped_uses     = { TelemetryUse::messages };
    out.stopped_sections = { TelemetrySection::apps };
    out.size             = 100;
    out.since            = "2026-12-21";
    return out;
}

constexpr std::string_view a_document = R"({"app":{"name":"ExampleShelf","version":"2.7.0"},"system":{}})";

TelemetryHistory a_history()
{
    TelemetryHistory out;
    out.changes.emplace_back();
    out.changes.back().day   = "2026-12-21";
    out.changes.back().part  = "system";
    out.changes.back().after = "{}";
    out.changes.emplace_back();
    out.changes.back().day   = "2026-12-22";
    out.changes.back().part  = "system";
    out.changes.back().known = false;
    out.play.emplace_back();
    out.play.back().week = "2026-W51";
    out.play.back().minutes.emplace_back(shelf::game, 340);
    return out;
}

std::vector<std::uint64_t> order(TelemetryStore& store, std::string_view user = {})
{
    std::vector<std::uint64_t> out;
    const auto entries = store.entries(user, {});
    REQUIRE(entries);
    for (const StoredTelemetry& entry : *entries)
        out.push_back(entry.seq);
    return out;
}

void check_contract(TelemetryStore& store)
{
    // An entry is kept whole
    const TelemetryHistory history = a_history();
    StoredTelemetry entry          = stored();
    String text;
    write_telemetry_history(history, text);
    entry.history_size = text.size();
    auto seq           = store.save(entry, a_document, &history);
    REQUIRE(seq);
    CHECK(*seq > 0);
    entry.seq = *seq;
    CHECK((*store.entries({}, {}))[0] == entry);
    CHECK((*store.entries("lea", {}))[0] == entry);
    CHECK(store.entries("ada", {})->empty());
    CHECK(**store.document(entry.key(), {}) == a_document);
    CHECK(**store.history(entry.key(), {}) == history);
    const TelemetryKey nobody { "ada", console, app };
    CHECK_FALSE(*store.document(nobody, {}));
    CHECK_FALSE(*store.history(nobody, {}));
    entry.history_days = 30;
    entry.since.clear();
    entry.history_days.reset();
    entry.history_size = 0;
    CHECK(*store.save(entry, R"({"app":{}})", nullptr) == entry.seq);
    CHECK((*store.entries({}, {}))[0] == entry);
    CHECK(**store.document(entry.key(), {}) == R"({"app":{}})");
    CHECK_FALSE(*store.history(entry.key(), {}));
    // One received again comes last; an order given once is not given again
    const auto next = store.save(stored("lea", notes), a_document, nullptr);
    CHECK(*next > entry.seq);
    CHECK(*store.save(entry, a_document, nullptr) == entry.seq); // a choice stopped: received no later
    CHECK(order(store) == std::vector { entry.seq, *next });
    entry.seq = 0;
    seq       = store.save(entry, a_document, nullptr);
    CHECK(order(store) == std::vector { *next, *seq });
    REQUIRE(store.drop(entry.key(), {}));
    CHECK(store.ended(entry.key(), {})->empty());
    CHECK(*store.save(entry, a_document, nullptr) > *seq);
    // An agreement that ended is remembered, until another takes its place
    REQUIRE(store.drop(entry.key(), entry.consent));
    CHECK(order(store) == std::vector { *next });
    CHECK_FALSE(*store.document(entry.key(), {}));
    CHECK(*store.ended(entry.key(), {}) == first);
    CHECK(store.ended(nobody, {})->empty());
    entry.consent = second;
    REQUIRE(store.save(entry, a_document, nullptr));
    CHECK(store.ended(entry.key(), {})->empty());
    // An account deleted leaves nothing, and takes nobody else's
    const auto hers = store.save(stored("ada"), a_document, nullptr);
    REQUIRE(store.drop(entry.key(), entry.consent));
    REQUIRE(store.forget("lea"));
    CHECK(order(store) == std::vector { *hers });
    CHECK(store.ended(entry.key(), {})->empty());
}

} // namespace

TEST_CASE("telemetry stores: what the server asks of one")
{
    MemoryTelemetryStore memory;
    check_contract(memory);
    MemoryBlobStore blobs;
    const auto durable = DurableTelemetryStore::open(blobs);
    REQUIRE(durable);
    check_contract(**durable);
}

TEST_CASE("telemetry stores: a restart brings back the entries, the order and what was stopped")
{
    MemoryBlobStore blobs;
    const TelemetryHistory history = a_history();
    const StoredTelemetry gone     = stored("lea", notes);
    StoredTelemetry entry          = stored();
    entry.history_days             = 365;
    std::uint64_t last             = 0;
    {
        const auto store = std::move(*DurableTelemetryStore::open(blobs));
        CHECK(store->state() == DurableState::nothing);
        entry.seq = *store->save(entry, a_document, &history);
        last      = *store->save(gone, a_document, nullptr);
        REQUIRE(store->drop(gone.key(), gone.consent));
    }
    const auto store = std::move(*DurableTelemetryStore::open(blobs));
    CHECK(store->state() == DurableState::loaded);
    String text;
    write_telemetry_history(history, text);
    entry.history_size = text.size();
    REQUIRE(order(*store) == std::vector { entry.seq });
    CHECK((*store->entries({}, {}))[0] == entry);
    CHECK(**store->document(entry.key(), {}) == a_document);
    CHECK(**store->history(entry.key(), {}) == history);
    CHECK(*store->ended(gone.key(), {}) == first);
    CHECK(*store->save(gone, a_document, nullptr) > last);
    CHECK_FALSE(DurableTelemetryStore::open(blobs, std::string(32, 't')));
    CHECK_FALSE(DurableTelemetryStore::open(blobs, "no/name"));
}

TEST_CASE("telemetry stores: a write that fails keeps what was, and a crash leaves nothing that was stopped")
{
    MemoryBlobStore blobs;
    StoredTelemetry entry = stored();
    const auto store      = std::move(*DurableTelemetryStore::open(blobs));
    blobs.set_failing(true);
    CHECK_FALSE(store->save(entry, a_document, nullptr));
    CHECK(order(*store).empty());
    blobs.set_failing(false);
    REQUIRE(store->save(entry, a_document, nullptr));
    blobs.set_failing(true);
    CHECK_FALSE(store->save(entry, R"({"app":{}})", nullptr));
    CHECK(**store->document(entry.key(), {}) == a_document);
    CHECK_FALSE(store->drop(entry.key(), entry.consent));
    CHECK(order(*store).size() == 1);
    CHECK(store->ended(entry.key(), {})->empty());
    CHECK_FALSE(store->forget("lea"));
    CHECK(order(*store).size() == 1);
    blobs.set_failing(false);

    // Stopped, and cut before the entry's blob went: the next start erases it
    String blob;
    for (const String& name : blobs.names({}))
    {
        if (name != "telemetry")
            blob = name;
    }
    const String bytes = std::move(**blobs.read(blob, 1 << 20, {}));
    REQUIRE(store->drop(entry.key(), entry.consent));
    REQUIRE(blobs.write(blob, bytes));
    const auto again = std::move(*DurableTelemetryStore::open(blobs));
    CHECK(order(*again).empty());
    CHECK(*again->ended(entry.key(), {}) == first);
    CHECK(blobs.names({}).size() == 1);
    // Named by the list, and cut before its blob was written: no entry
    entry.consent = second;
    REQUIRE(again->save(entry, a_document, nullptr));
    REQUIRE(blobs.remove(blob));
    CHECK(order(**DurableTelemetryStore::open(blobs)).empty());
}

TEST_CASE("telemetry stores: a later version's blobs are never written over, and its keys are kept")
{
    MemoryBlobStore blobs;
    StoredTelemetry entry          = stored();
    const TelemetryHistory history = a_history();
    REQUIRE((*DurableTelemetryStore::open(blobs))->save(entry, a_document, &history));
    String blob;
    for (const String& name : blobs.names({}))
    {
        if (name != "telemetry")
            blob = name;
    }
    const auto edit = [&](std::string_view name, std::string_view from, std::string_view to)
    {
        String text          = std::move(**blobs.read(name, 1 << 20, {}));
        const std::size_t at = text.find(from);
        REQUIRE(at != String::npos);
        text.replace(at, from.size(), to);
        REQUIRE(blobs.write(name, text));
    };
    edit(blob, R"("uses":["view")", R"("mood":"calm","uses":["later","view")");
    edit(blob, R"({"changes":)", R"({"pace":2,"changes":)");
    edit("telemetry", R"("user":)", R"("rank":3,"user":)");
    {
        const auto store = std::move(*DurableTelemetryStore::open(blobs));
        REQUIRE(order(*store).size() == 1);
        entry.seq = 0;
        REQUIRE(store->save(entry, a_document, &history));
        CHECK(**store->history(entry.key(), {}) == history);
        REQUIRE(store->save(stored("ada"), a_document, nullptr)); // writes the list again
    }
    CHECK((*blobs.read(blob, 1 << 20, {}))->contains(R"("mood":"calm")"));
    CHECK((*blobs.read(blob, 1 << 20, {}))->contains(R"("pace":2)"));
    CHECK((*blobs.read("telemetry", 1 << 20, {}))->contains(R"("rank":3)"));

    edit(blob, R"({"schema":1)", R"({"schema":2)");
    const String later = **blobs.read(blob, 1 << 20, {});
    {
        const auto store = std::move(*DurableTelemetryStore::open(blobs));
        CHECK(order(*store, "lea").empty());
        CHECK(store->save(entry, a_document, nullptr).error().category() == Category::storage);
        CHECK(**blobs.read(blob, 1 << 20, {}) == later);
        REQUIRE(store->forget("lea")); // its account deleted, it goes
        CHECK_FALSE(*blobs.read(blob, 1 << 20, {}));
    }
    edit("telemetry", R"({"schema":1)", R"({"schema":2)");
    const auto store = std::move(*DurableTelemetryStore::open(blobs));
    CHECK(store->state() == DurableState::newer);
    CHECK_FALSE(store->save(entry, a_document, nullptr));
    CHECK_FALSE(store->drop(entry.key(), {}));
    CHECK_FALSE(store->forget("lea"));
    REQUIRE(blobs.write("telemetry", R"({"schema":1,"entries":3})"));
    CHECK_FALSE(DurableTelemetryStore::open(blobs));
}

TEST_CASE("telemetry stores: a history that is not one")
{
    for (const std::string_view bad :
        { "", "[]", R"({"changes":3})", R"({"changes":[{"day":1,"part":"app"}]})", R"({"play":[]})",
            R"({"play":{"2026-W51":3}})", R"({"play":{"2026-W51":{"a":"b"}}})" })
        CHECK_FALSE(read_telemetry_history(bad));
    CHECK(*read_telemetry_history("{}") == TelemetryHistory {});
}

TEST_CASE("telemetry server: a store that fails is a 500, never an empty answer")
{
    Desk desk(true);
    REQUIRE(desk.send().status() == 201);
    desk.blobs.set_failing(true);
    refused(desk.send(), 500, "internal");
    CHECK(desk.erase() == 500);
    CHECK(desk.erase("/view") == 500);
    desk.blobs.set_failing(false);
    CHECK(desk.consoles().size() == 1);
    CHECK(desk.erase() == 204);
}
