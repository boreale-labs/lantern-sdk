// The rankings of a server's games (SPEC.md § 5.10, § 6.5; include/lantern/rankings.hpp): the specification's
// vectors, then how a server counts, keeps and gives them, over both stores and with no socket, and this
// library's client that reads them. Every name, game and console is made up.
#include <doctest.h>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <lantern/lantern.hpp>

#include "../../src/server_rankings.hpp"
#include "account_shelf.hpp"

using namespace lantern;
using namespace lantern::test;
using shelf::refused;
using shelf::Reply;

namespace
{

using Words = std::vector<std::string>;

constexpr std::int64_t monday      = 1'797'845'435; // 2026-12-21T09:30:35Z, of 2026-W52
constexpr std::int64_t day         = shelf::day;
constexpr std::string_view console = "Yb7sKq2LmX4tRv9cJd1NwA";
constexpr std::string_view other   = "Pq5eHn8ZuG3yBf6kTa0CxQ";
constexpr std::string_view app     = "org.example.shelf";
constexpr std::string_view first   = "Zk3vQ0s1T9bXhR7mWc2LpA";
constexpr std::string_view second  = "b8NwYf6JrD1uEo5SaHi7Mg";
constexpr std::string_view oled    = R"("system":{"model":"switch-oled"})";

// The games of the library, in the order of their names, which is not that of their ids.
const Words& games()
{
    static const Words out { "0100AA0000040000", "0100AA0000030000", "0100AA0000020000", "0100AA0000050000" };
    return out;
}

Words some(std::size_t from, std::size_t to)
{
    return { games().begin() + static_cast<std::ptrdiff_t>(from),
        games().begin() + static_cast<std::ptrdiff_t>(to) };
}

std::string raw(const json::Value& value)
{
    String out;
    json::Writer w(out);
    w.value(value);
    return std::string(out);
}

// The settings of a server that makes these uses, and ranks from this many accounts.
TelemetrySettings settings(TelemetryUses uses, std::uint32_t accounts = 1)
{
    TelemetrySettings out { .uses = uses };
    out.rankings_accounts = accounts;
    return out;
}
constexpr TelemetryUses both { TelemetryUse::view, TelemetryUse::rankings };

// A document of a console that played and has these games.
struct Sent
{
    Words titles;
    int told            = 1;
    std::string consent = std::string(first);
    std::string uses    = R"("rankings")";
    std::string more    = {}; // other members

    [[nodiscard]] std::string text() const
    {
        std::string apps;
        std::string play;
        for (const std::string& id : titles)
        {
            apps += (apps.empty() ? R"({"title_id":")" : R"(,{"title_id":")") + id + R"(","app_id":")" + id
                + R"(","type":"base","version_code":0})";
            play += (play.empty() ? R"({"title_id":")" : R"(,{"title_id":")") + id
                + R"(","weeks":{"2026-W51":60}})";
        }
        return R"({"schema":1,"consent":")" + consent + R"(","uses":[)" + uses + R"(],"rankings_accounts":)"
            + std::to_string(told) + (more.empty() ? "" : "," + more)
            + R"(,"app":{"name":"ExampleShelf","version":"2.7.0"},"apps":[)" + apps
            + R"(],"play":{"first_week":"2026-W43","last_week":"2026-W52","partial":["2026-W43","2026-W52"],"titles":[)"
            + play + "]}}";
    }
};

struct Desk : shelf::Shelf
{
    MemoryBlobStore blobs;
    MemoryTelemetryStore memory;
    std::unique_ptr<DurableTelemetryStore> durable;
    TelemetryStore* store = &memory;

    explicit Desk(bool on_disk = false, const TelemetrySettings& chosen = settings(both))
    {
        clock.now = monday;
        // Newer than its first base, the app that stands for the game
        for (const auto& [id, name, version] : {
                 std::tuple { games()[0], "amber Dunes", 0U },
                 std::tuple { games()[1], "Brass Orchard", 0U },
                 std::tuple { games()[2], "Copper Harbor", 0U },
                 std::tuple { games()[2], "Copper Harbor", 65536U },
                 std::tuple { games()[3], "Distant Bells", 0U },
             })
        {
            AppDraft draft;
            draft.platform            = "switch";
            draft.title_id            = id;
            draft.app_id              = id;
            draft.type                = "base";
            draft.version_code        = version;
            draft.name                = name;
            draft.format              = "nsp";
            const std::string content = id + std::to_string(version);
            REQUIRE(library.add_app(draft, shelf::bytes_of(content)));
        }
        if (on_disk)
            reopen();
        options.telemetry          = store;
        options.telemetry_settings = chosen;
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

    // The id of the app that stands for a game.
    [[nodiscard]] std::string id_of(const std::string& title_id)
    {
        const auto apps = library.apps({}, {});
        REQUIRE(apps);
        const App* found = nullptr;
        for (const App& item : *apps)
        {
            if (std::string_view(item.title_id) == title_id
                && (found == nullptr || item.version_code > found->version_code))
                found = &item;
        }
        REQUIRE(found != nullptr);
        return std::string(found->id);
    }
    [[nodiscard]] Words ids_of(const Words& titles)
    {
        Words out;
        for (const std::string& title : titles)
            out.push_back(id_of(title));
        return out;
    }

    [[nodiscard]] static std::string path(std::string_view of = console)
    {
        return "/telemetry/" + std::string(of) + "/" + std::string(app);
    }
    [[nodiscard]] Reply send(
        const Sent& document, std::string_view who = "lea", std::string_view of = console) const
    {
        return go(who, "PUT", path(of), document.text(), { { "Lantern-Platform", "switch" } });
    }
    void noa_sends(const Sent& document) const { REQUIRE(send(document, "noa", other).status() == 201); }
    void stop(const std::string& choice) const
    {
        REQUIRE(go("lea", "DELETE", path() + "/" + choice).status() == 204);
    }
    void settle(const TelemetrySettings& chosen) const { REQUIRE(server->set_telemetry_settings(chosen)); }

    // The sections that a caller gets, each in JSON.
    [[nodiscard]] Words sections(std::string_view who, const std::string& query = {}) const
    {
        const Reply reply = get(who, "/sections" + query);
        REQUIRE(reply.status() == 200);
        Words out;
        for (const json::Value& item : reply.find("sections")->items())
            out.push_back(raw(item));
        return out;
    }
    // The rankings `lea` gets, by a member of each.
    [[nodiscard]] Words kinds(std::string_view member = "kind") const
    {
        const Reply reply = get("lea", "/sections");
        REQUIRE(reply.status() == 200);
        Words out;
        for (const json::Value& item : reply.find("sections")->items())
        {
            if (item.find("kind") != nullptr)
                out.emplace_back(item.find(member)->text());
        }
        return out;
    }
    // The apps of the ranking that comes at `place`.
    [[nodiscard]] Words apps(std::size_t place = 0) const
    {
        const Reply reply = get("lea", "/sections");
        REQUIRE(reply.status() == 200);
        const auto lists = reply.find("sections")->items();
        REQUIRE(place < lists.size());
        Words out;
        for (const json::Value& id : lists[place].find("apps")->items())
            out.emplace_back(id.text());
        return out;
    }
    [[nodiscard]] std::string kept() const
    {
        const auto found = store->rankings({});
        REQUIRE(found);
        return std::string(*found);
    }
    // Whether the store still holds a text, in a document or a history.
    [[nodiscard]] bool holds(std::string_view text) const
    {
        const auto entries = store->entries({}, {});
        REQUIRE(entries);
        for (const StoredTelemetry& entry : *entries)
        {
            const auto document = store->document(entry.key(), {});
            const auto history  = store->history(entry.key(), {});
            REQUIRE(document);
            REQUIRE(history);
            String all = document->value_or(String());
            if (*history)
                write_telemetry_history(**history, all);
            if (all.contains(text))
                return true;
        }
        return false;
    }
    [[nodiscard]] GameRankings rankings() const
    {
        const auto found = server->rankings();
        REQUIRE(found);
        REQUIRE(*found);
        return **found;
    }
};

const GameRanking* list_of(const GameRankings& rankings, Ranking kind)
{
    const auto found = std::ranges::find(rankings.lists, kind, &GameRanking::kind);
    return found != rankings.lists.end() ? &*found : nullptr;
}

template <class Test> void over_each_store(const Test& test)
{
    for (const bool on_disk : { false, true })
    {
        CAPTURE(on_disk);
        Desk desk(on_disk);
        test(desk);
    }
}

std::int64_t seconds_of(std::string_view date)
{
    const auto number
        = [&](std::size_t at, std::size_t count) { return std::stoi(std::string(date.substr(at, count))); };
    const std::chrono::sys_days found(std::chrono::year(number(0, 4))
        / std::chrono::month(static_cast<unsigned>(number(5, 2)))
        / std::chrono::day(static_cast<unsigned>(number(8, 2))));
    return std::chrono::duration_cast<std::chrono::seconds>(found.time_since_epoch()).count();
}

} // namespace

TEST_CASE("rankings: the specification's vectors (L-5.10-41, L-5.10-44, L-5.10-49, L-5.10-51, L-5.10-52)")
{
    const std::string text = spec_file("vectors/telemetry.json");
    const auto file        = json::parse(text);
    REQUIRE(file);
    const json::Value& ranked = *file->root().find("rankings");
    const auto word = [](const json::Value& of, std::string_view key) { return of.find(key)->text(); };
    detail::GameNames names;
    for (const json::Value& game : ranked.find("library")->items())
        names.emplace(RankedGame(word(game, "platform"), word(game, "title_id")), word(game, "name"));
    const std::int64_t now = seconds_of(word(ranked, "calculated"));
    REQUIRE_FALSE(ranked.find("cases")->items().empty());
    for (const json::Value& item : ranked.find("cases")->items())
    {
        CAPTURE(std::string(word(item, "name")));
        const auto accounts = static_cast<std::uint32_t>(item.find("accounts")->to_u64().value());
        detail::RankingCounter counter(names, accounts, now, {});
        for (const json::Value& sent : item.find("entries")->items())
        {
            StoredTelemetry entry;
            entry.user      = word(sent, "account");
            entry.platform  = word(sent, "platform");
            entry.console   = word(sent, "console");
            entry.device_id = word(sent, "device_id");
            for (const json::Value& use : sent.find("uses")->items())
                entry.uses.insert(find_telemetry_use(use.text()).value());
            if (const json::Value* told = sent.find("rankings_accounts"); told != nullptr)
                entry.rankings_accounts = told->to_u64();
            std::string document = R"({"schema":1,"consent":")" + std::string(first)
                + R"(","uses":["view"],"app":{"name":"ExampleShelf","version":"2.7.0"})";
            for (const char* part : { "play", "apps" })
            {
                if (const json::Value* value = sent.find(part); value != nullptr)
                    document += std::string(",\"") + part + "\":" + raw(*value);
            }
            const auto read = read_telemetry(document + "}");
            REQUIRE(read);
            REQUIRE(*read);
            counter.add(entry, **read);
        }
        const bool activity = item.find("downloads")->is_array();
        if (activity)
        {
            for (const json::Value& got : item.find("downloads")->items())
            {
                StoredActivity one = shelf::item_of("a", word(got, "account"), seconds_of(word(got, "day")),
                    word(got, "title_id"), "download", word(got, "device_id"));
                one.platform       = word(got, "platform");
                counter.add(one);
            }
        }
        const GameRankings found = counter.count(activity);
        CHECK(found.calculated == word(ranked, "calculated"));
        CHECK(found.first_week == word(*ranked.find("period"), "first_week"));
        CHECK(found.last_week == word(*ranked.find("period"), "last_week"));
        CHECK(found.accounts == accounts);
        const auto want = item.find("rankings")->members();
        REQUIRE(found.lists.size() == want.size());
        for (const auto& [kind, ids] : want)
        {
            CAPTURE(std::string(kind));
            Words wanted;
            for (const json::Value& id : ids.items())
                wanted.emplace_back(id.text());
            Words got;
            for (const GameRanking& list : found.lists)
            {
                if (ranking_word(list.kind) != kind)
                    continue;
                for (const RankedGame& game : list.games)
                    got.emplace_back(game.title_id);
            }
            CHECK(got == wanted);
        }
        String kept;
        detail::write_rankings(found, kept);
        CHECK(detail::read_rankings(kept, {}) == found);
    }
}

TEST_CASE("rankings: a period is of four weeks that are over; what a store kept, or not")
{
    for (const std::int64_t days : { 0, 6 })
    {
        const auto period = detail::RankingPeriod::at(monday + days * day);
        CHECK(period.first_week({}) == "2026-W48");
        CHECK(period.last_week({}) == "2026-W51");
    }
    CHECK(detail::RankingPeriod::at(monday + 14 * day).last_week({}) == "2026-W53");
    for (const std::string_view bad :
        { "", "[]", "{}", R"({"period":[]})",
            R"({"calculated":"2026-12-21","period":["2026-W48"],"accounts":1,"kinds":{}})",
            R"({"calculated":"2026-12-21","period":["2026-W48","2026-W51"],"accounts":-1,"kinds":{}})",
            R"({"calculated":"2026-12-21","period":["2026-W48","2026-W51"],"accounts":1,"kinds":[]})",
            R"({"calculated":"2026-12-21","period":["2026-W48","2026-W51"],"accounts":1,"kinds":{"rising":[["switch"]]}})" })
    {
        CAPTURE(std::string(bad));
        CHECK_FALSE(detail::read_rankings(bad, {}));
    }
}

TEST_CASE("rankings: the number of accounts is announced, and its owner's choice (L-5.10-46)")
{
    const Desk desk;
    const auto said = [&](std::string_view who)
    {
        const Reply hello        = desk.get(who, "/");
        const json::Value* found = hello.find("limits")->find("rankings_accounts");
        return found != nullptr ? found->to_u64() : std::nullopt;
    };
    for (const std::uint32_t n : { 1U, 3U, 5U, 10U, 7U, 250U })
    {
        desk.settle(settings({ TelemetryUse::rankings }, n));
        CHECK(said("lea") == n);
        const Reply hello = desk.get("lea", "/");
        CHECK(raw(*hello.find("telemetry")->find("uses")) == R"(["rankings"])");
    }
    CHECK_FALSE(said(""));
    CHECK_FALSE(said("deck"));
    desk.settle(settings({ TelemetryUse::view }, 3));
    CHECK_FALSE(said("lea"));
    CHECK(TelemetrySettings {}.rankings_accounts == 5);
}

TEST_CASE("rankings: given to the accounts, in order (L-5.10-52, L-5.10-53, L-5.10-55, L-6.5-3)")
{
    over_each_store(
        [](Desk& desk)
        {
            const std::string own = desk.id_of(std::string(shelf::game));
            const std::vector<std::string_view> shelf_of { own };
            REQUIRE(desk.library.add_section("new", "New", shelf_of));
            REQUIRE(desk.send({ .titles = some(0, 3) }).status() == 201);
            desk.noa_sends({ .titles = some(2, 3) });
            const Words want = desk.ids_of({ games()[2], games()[0], games()[1] });
            std::string apps;
            for (const std::string& id : want)
                apps += (apps.empty() ? "\"" : ",\"") + id + "\"";
            const auto one = [&](const std::string& kind, const std::string& title)
            {
                return R"({"id":"ranking-)" + kind + R"(","title":")" + title + R"(","apps":[)" + apps
                    + R"(],"kind":")" + kind + "\""
                    + (kind != "most-installed"
                            ? R"(,"period":{"first_week":"2026-W48","last_week":"2026-W51"})"
                            : "")
                    + R"(,"calculated":"2026-12-21"})";
            };
            const Words found = desk.sections("lea");
            REQUIRE(found.size() == 4);
            CHECK(found[1] == one("most-played", "Most played"));
            CHECK(found[2] == one("rising", "Rising"));
            CHECK(found[3] == one("most-installed", "Most installed"));
            // Whoever may read the library, telemetry or not
            CHECK(desk.sections("deck") == found);
            CHECK(desk.sections("") == Words { found[0] });
            CHECK(desk.sections("lea", "?platform=android").empty());
            CHECK(desk.sections("lea", "?platform=switch") == found);
            // Neither who, nor how many
            CHECK_FALSE(desk.kept().contains("lea"));
            // What this library's client reads of them
            shelf::Connected client(desk, "lea");
            const auto read = client->sections();
            REQUIRE(read);
            REQUIRE(*read);
            REQUIRE((*read)->sections.size() == 4);
            CHECK_FALSE(ranking_of((*read)->sections[0]));
            CHECK(ranking_of((*read)->sections[2]) == Ranking::rising);
        });
}

TEST_CASE("rankings: twenty apps at most (L-6.5-3)")
{
    Desk desk;
    Words many;
    for (int i = 10; i < 35; ++i)
    {
        AppDraft draft;
        const std::string id   = "0100BB0000" + std::to_string(i) + "0000";
        const std::string name = "Quiet Island " + std::to_string(i);
        draft.platform         = "switch";
        draft.title_id         = id;
        draft.app_id           = id;
        draft.type             = "base";
        draft.version_code     = 0;
        draft.name             = name;
        draft.format           = "nsp";
        REQUIRE(desk.library.add_app(draft, shelf::bytes_of(id)));
        many.push_back(id);
    }
    REQUIRE(desk.send({ .titles = many }).status() == 201);
    many.resize(20);
    CHECK(desk.apps() == desk.ids_of(many));
    CHECK(list_of(desk.rankings(), Ranking::most_played)->games.size() == 25);
}

TEST_CASE("rankings: none without a token, even on a public server (L-5.10-55)")
{
    const Desk desk(false, settings({ TelemetryUse::rankings }));
    const auto level = [&](std::string_view who)
    { return desk.get(who, "/").find("features")->find("sections")->to_u64().value(); };
    CHECK(level("") == 0);
    refused(desk.get("", "/sections"), 401, "unauthorized");
    CHECK(level("lea") == 1);
    CHECK(desk.sections("lea").empty());
    desk.settle(settings({ TelemetryUse::view }));
    CHECK(level("lea") == 0);
    refused(desk.get("lea", "/sections"), 404, "not_found");
    refused(desk.get("", "/sections"), 404, "not_found");
}

TEST_CASE("rankings: what a rating cap hides is not one of the three (L-6.5-3)")
{
    Desk desk;
    Title title;
    title.platform = "switch";
    title.title_id = games()[1];
    title.name     = "Brass Orchard";
    Rating rating;
    rating.system = "PEGI";
    rating.rating = "16";
    title.ratings.push_back(rating);
    REQUIRE(desk.library.add_title(title));
    REQUIRE(desk.send({ .titles = some(0, 3) }).status() == 201);
    CHECK(desk.kinds().size() == 3);
    PairedDevice device;
    device.id   = "d_00000000000000aa";
    device.user = "lea";
    device.name = "small console";
    device.scopes.emplace_back("library");
    device.created         = desk.clock.now;
    device.rating_cap      = RatingCap();
    device.rating_cap->age = 12;
    REQUIRE(desk.accounts.add_device(device, Sha256::of(std::string_view(shelf::Shelf::token_of("small")))));
    CHECK(desk.sections("small").empty());
    CHECK(desk.sections("lea").size() == 3);
}

TEST_CASE("rankings: the names are those of the titles, when the library has them")
{
    Desk desk;
    Title title;
    title.platform = "switch";
    title.title_id = games()[0];
    title.name     = "Zenith Row";
    REQUIRE(desk.library.add_title(title));
    REQUIRE(desk.send({ .titles = some(0, 3) }).status() == 201);
    CHECK(desk.apps() == desk.ids_of({ games()[1], games()[2], games()[0] }));
}

TEST_CASE("rankings: counted once a week, a restart included (L-5.10-51, L-5.10-54)")
{
    over_each_store(
        [](Desk& desk)
        {
            REQUIRE(desk.send({ .titles = some(0, 3) }).status() == 201);
            const Words before = desk.apps();
            desk.noa_sends({ .titles = some(2, 3) });
            desk.clock.now = monday + 6 * day;
            CHECK(desk.apps() == before);
            if (desk.durable)
                desk.reopen();
            desk.remake();
            CHECK(desk.rankings().calculated == "2026-12-21");
            CHECK(desk.apps() == before);
            desk.clock.now           = monday + 7 * day;
            const GameRankings after = desk.rankings();
            CHECK(after.calculated == "2026-12-28");
            CHECK(after.first_week == "2026-W49");
            CHECK(after.last_week == "2026-W52");
            CHECK(desk.apps() == desk.ids_of({ games()[2], games()[0], games()[1] }));
        });
}

TEST_CASE(
    "rankings: more accounts count again, and fewer wait for the next week (L-5.10-49, L-5.10-52, L-5.10-54)")
{
    over_each_store(
        [](Desk& desk)
        {
            desk.settle(settings(both, 2));
            Sent sent { .titles = some(0, 3), .told = 2 };
            sent.uses = R"("view","rankings")";
            REQUIRE(desk.send(sent).status() == 201);
            desk.noa_sends(sent);
            CHECK(desk.kinds().size() == 3);
            desk.settle(settings(both, 3));
            CHECK(desk.kinds().empty()); // at once
            // Who was told more is counted no more until they agree again
            desk.settle(settings(both, 1));
            CHECK(desk.kinds().empty()); // not before the next week
            const Reply entry = desk.get("lea", Desk::path());
            CHECK(raw(*entry.find("uses")) == R"(["view"])");
            CHECK(entry.find("telemetry")->find("rankings_accounts") == nullptr);
            // For the rankings alone, nothing is left of it
            refused(desk.send({ .titles = some(0, 3), .told = 2, .consent = std::string(second) }), 403,
                "forbidden");
            REQUIRE(desk.send({ .titles = some(0, 3), .consent = std::string(second) }).status() == 200);
            desk.clock.now = monday + 7 * day;
            // A week told in part says nothing of a rise
            CHECK(desk.kinds() == Words { "most-played", "most-installed" });
        });
}

TEST_CASE("rankings: for them alone, nothing else is kept (L-5.10-22, L-5.10-44)")
{
    over_each_store(
        [](Desk& desk)
        {
            const TelemetryUses all { TelemetryUse::view, TelemetryUse::rankings, TelemetryUse::history };
            desk.settle(settings(all));
            const auto of = [](std::string_view consent, const char* uses)
            {
                Sent out { .titles = some(0, 1), .consent = std::string(consent), .uses = uses };
                out.more = R"("history_days":30,)" + std::string(oled);
                return out;
            };
            Sent alone  = of(first, R"("rankings")");
            alone.more  = std::string(oled) + R"(,"homebrew":[])";
            Reply entry = desk.send(alone);
            REQUIRE(entry.status() == 201);
            CHECK(raw(*entry.find("uses")) == R"(["rankings"])");
            CHECK(raw(*entry.find("sections")) == R"(["apps","play"])");
            entry = desk.get("lea", Desk::path());
            CHECK(entry.find("telemetry")->find("rankings_accounts")->to_u64() == 1U);

            const char* every = R"("view","rankings","history")";
            REQUIRE(desk.send(of(first, every)).status() == 200);
            const TelemetryKey key { "lea", console, app };
            const Server& server = *desk.server;
            const auto read      = server.telemetry_document(TelemetryUse::rankings, key);
            REQUIRE(read);
            REQUIRE(*read);
            CHECK_FALSE((*read)->system);
            CHECK((*read)->play);
            CHECK((*read)->rankings_accounts == 1U);
            CHECK((*server.telemetry_document(TelemetryUse::view, key))->system);
            CHECK_FALSE(*server.telemetry_history(TelemetryUse::rankings, key));
            CHECK(*server.telemetry_history(TelemetryUse::view, key));
            CHECK(server.telemetry(TelemetryUse::rankings)->size() == 1);
            // Each way for the other use to end takes what it alone read
            desk.stop("view");
            CHECK_FALSE(desk.holds("switch-oled"));
            CHECK(raw(*desk.get("lea", Desk::path()).find("sections")) == R"(["apps","play"])");
            REQUIRE(desk.send(of(second, every)).status() == 200);
            CHECK(desk.holds("switch-oled"));
            REQUIRE(desk.send(of(second, R"("rankings","history")")).status() == 200);
            CHECK_FALSE(desk.holds("switch-oled"));
            REQUIRE(desk.send(of(second, every)).status() == 200);
            desk.settle(settings({ TelemetryUse::rankings, TelemetryUse::history }));
            CHECK_FALSE(desk.holds("switch-oled"));
        });
}

TEST_CASE("rankings: stopping (L-5.10-28, L-5.10-56)")
{
    over_each_store(
        [](Desk& desk)
        {
            REQUIRE(desk.send({ .titles = some(0, 3) }).status() == 201);
            CHECK(desk.kinds().size() == 3);
            desk.stop("rankings");
            CHECK(desk.store->entries({}, {})->empty());
            CHECK(desk.kinds().size() == 3); // the lists already made name nobody
            REQUIRE(desk.store->forget("lea"));
            CHECK_FALSE(desk.kept().empty());
            desk.clock.now = monday + 7 * day;
            CHECK(desk.kinds().empty());
            REQUIRE(desk.send({ .titles = some(0, 3), .consent = std::string(second) }).status() == 201);
            desk.clock.now = monday + 14 * day;
            CHECK(desk.kinds() == Words { "most-played", "most-installed" });
            // The lists go at once with the use
            desk.settle(settings({ TelemetryUse::view }));
            CHECK(desk.kept().empty());
            CHECK_FALSE(*desk.server->rankings());
            if (desk.durable)
            {
                desk.reopen();
                CHECK(desk.kept().empty());
                desk.remake();
            }
            desk.settle(settings(both));
            CHECK(desk.kinds().empty());
        });
}

TEST_CASE("rankings: what its owner leaves out")
{
    Desk desk;
    const auto change = [&](auto&& tune)
    {
        TelemetrySettings chosen = settings(both);
        tune(chosen);
        desk.settle(chosen);
        CHECK(desk.server->telemetry_settings() == chosen);
    };
    REQUIRE(desk.send({ .titles = games() }).status() == 201);
    CHECK(desk.apps(1) == desk.ids_of(games()));
    change([](TelemetrySettings& s) { s.unranked.emplace_back("switch", games()[0]); });
    CHECK(desk.apps() == desk.ids_of(some(1, 4)));
    change(
        [](TelemetrySettings& s)
        {
            s.unranked.emplace_back("switch", games()[0]);
            s.unranked.emplace_back("switch", games()[1]);
        });
    CHECK(desk.kinds().empty());
    change([](TelemetrySettings& s) { s.rankings = { Ranking::most_installed, Ranking::most_played }; });
    CHECK(desk.kinds() == Words { "most-played", "most-installed" });
    change([](TelemetrySettings& s) { s.sections = { TelemetrySection::play }; });
    CHECK(desk.kinds() == Words { "most-played", "rising" });
}

namespace
{

// An activity that notes whose it was asked for.
class SpiedActivity final : public MemoryActivityStore
{
  public:
    Words asked;

    [[nodiscard]] Result<Vector<StoredActivity>> activity(
        std::string_view user, std::int64_t since, const Allocator& allocator) override
    {
        asked.emplace_back(user);
        return MemoryActivityStore::activity(user, since, allocator);
    }
};

// A store written before the rankings.
class OlderStore final : public TelemetryStore
{
  public:
    MemoryTelemetryStore kept;

    [[nodiscard]] Result<Vector<StoredTelemetry>> entries(
        std::string_view user, const Allocator& allocator) override
    {
        return kept.entries(user, allocator);
    }
    [[nodiscard]] Result<std::optional<String>> document(
        const TelemetryKey& key, const Allocator& allocator) override
    {
        return kept.document(key, allocator);
    }
    [[nodiscard]] Result<std::optional<TelemetryHistory>> history(
        const TelemetryKey& key, const Allocator& allocator) override
    {
        return kept.history(key, allocator);
    }
    [[nodiscard]] Result<std::uint64_t> save(
        const StoredTelemetry& entry, std::string_view document, const TelemetryHistory* history) override
    {
        return kept.save(entry, document, history);
    }
    [[nodiscard]] Result<void> drop(const TelemetryKey& key, std::string_view ended) override
    {
        return kept.drop(key, ended);
    }
    [[nodiscard]] Result<String> ended(const TelemetryKey& key, const Allocator& allocator) override
    {
        return kept.ended(key, allocator);
    }
    [[nodiscard]] Result<void> forget(std::string_view user) override { return kept.forget(user); }
};

// A library that gives sections of its own making.
class Shelves final : public Library
{
  public:
    MemoryLibrary* games = nullptr;
    Vector<Section> made;

    [[nodiscard]] Result<Vector<String>> platforms(const Allocator& allocator) override
    {
        return games->platforms(allocator);
    }
    [[nodiscard]] Result<Vector<App>> apps(const AppsFilter& filter, const Allocator& allocator) override
    {
        return games->apps(filter, allocator);
    }
    [[nodiscard]] Result<std::optional<LibraryFile>> file(
        std::string_view name, const Allocator& allocator) override
    {
        return games->file(name, allocator);
    }
    [[nodiscard]] bool offers_sections() override { return true; }
    [[nodiscard]] Result<Vector<Section>> sections(
        std::string_view /*languages*/, const Allocator& allocator) override
    {
        return Vector<Section>(made, allocator);
    }
};

} // namespace

TEST_CASE("rankings: the most downloaded, of who agreed to it alone (L-5.10-41)")
{
    Desk desk(false, settings({ TelemetryUse::rankings, TelemetryUse::downloads }));
    SpiedActivity spied;
    desk.options.activity      = &spied;
    desk.options.activity_days = 30;
    const std::array words { LocalizedText { "en", "Most downloaded here" },
        LocalizedText { "fr", "Les plus téléchargés" } };
    const std::array titles { RankingTitle { Ranking::most_downloaded, {}, words } };
    desk.options.ranking_titles = titles;
    desk.remake();
    int n = 0;
    for (const char* who : { "lea", "noa" })
    {
        for (const std::string& title : some(0, 3))
            REQUIRE(spied.add(shelf::item_of("a" + std::to_string(++n), who, monday - 3 * day, title,
                                  "download", desk.device_id(who)),
                monday - 3 * day));
    }
    Sent sent;
    desk.noa_sends(sent); // without downloads
    sent.uses = R"("rankings","downloads")";
    REQUIRE(desk.send(sent).status() == 201);
    spied.asked.clear();
    const GameRankings found = desk.rankings();
    const GameRanking* list  = list_of(found, Ranking::most_downloaded);
    REQUIRE(list != nullptr);
    REQUIRE(list->games.size() == 3);
    CHECK(list->games[0] == RankedGame("switch", games()[0]));
    // The activity of the others is not even read
    CHECK(spied.asked == Words { "lea" });
    CHECK(desk.kinds("title") == Words { "Most downloaded here" });
    CHECK(desk.go("lea", "GET", "/sections", {}, { { "Accept-Language", "fr-CA, en;q=0.5" } })
              .response.body.contains("Les plus téléchargés"));

    const auto has = [&](std::uint32_t days)
    {
        desk.options.activity_days = days;
        desk.remake();
        return list_of(desk.rankings(), Ranking::most_downloaded) != nullptr;
    };
    CHECK_FALSE(has(0)); // turned off since they were counted, it is given no more
    REQUIRE(desk.store->keep_rankings({}));
    CHECK_FALSE(has(28)); // since the Monday, at 9:30
    REQUIRE(desk.store->keep_rankings({}));
    CHECK(has(29));
}

TEST_CASE("rankings: a library's own shelf is none (L-5.10-57, L-6.5-2)")
{
    Desk desk;
    Shelves shelves;
    shelves.games = &desk.library;
    Section mine;
    mine.id    = "mine";
    mine.title = "Mine";
    mine.kind  = "a-kind-to-come";
    for (const std::string& id : desk.ids_of(some(0, 3)))
        mine.apps.emplace_back(id);
    shelves.made.push_back(mine);
    mine.kind = "most-played";
    shelves.made.push_back(mine);
    auto made = Server::create(shelves, desk.options, desk.random, desk.clock);
    REQUIRE(made);
    desk.server.emplace(std::move(*made));
    for (const std::string_view who : { "lea", "" })
    {
        const Words found = desk.sections(who);
        REQUIRE(found.size() == 1);
        CHECK(found[0].contains(R"("kind":"a-kind-to-come")"));
    }
    desk.server.reset();
}

TEST_CASE("rankings: options that say what they may not")
{
    Desk desk;
    const auto takes = [&](const ServerOptions& options)
    { return Server::create(desk.library, options, desk.random, desk.clock).has_value(); };
    CHECK(takes(desk.options));
    // A store that does not keep them, for the settings and while the server runs
    OlderStore older;
    ServerOptions options = desk.options;
    options.telemetry     = &older;
    CHECK_FALSE(takes(options));
    options.telemetry_settings = settings({ TelemetryUse::view });
    const auto server          = Server::create(desk.library, options, desk.random, desk.clock);
    REQUIRE(server);
    CHECK_FALSE(server->set_telemetry_settings(settings(both)));
    CHECK_FALSE(*server->rankings());
    // The titles
    const std::string long_one(513, 'x');
    for (const std::string_view bad : { std::string_view(), std::string_view("Two\nlines"),
             std::string_view("   "), std::string_view(long_one) })
    {
        const std::array titles { RankingTitle { Ranking::rising, bad, {} } };
        options                = desk.options;
        options.ranking_titles = titles;
        CHECK_FALSE(takes(options));
    }
}

TEST_CASE("rankings: a store keeps them with its unknown keys, and a later version's are not written over")
{
    Desk desk(true);
    REQUIRE(desk.send({ .titles = some(0, 3) }).status() == 201);
    CHECK(desk.kinds().size() == 3);
    const auto list = desk.blobs.read("telemetry", std::size_t { 1 } << 20U, {});
    REQUIRE(list);
    REQUIRE(*list);
    const std::string held { std::string_view(**list) };
    CHECK(held.contains(R"("rankings":{"calculated":"2026-12-21")"));
    // What is not rankings is counted again
    std::string changed = held;
    changed.replace(changed.find(R"("calculated")"), 12, R"("counted_on")");
    REQUIRE(desk.blobs.write("telemetry", changed));
    desk.reopen();
    desk.remake();
    CHECK(desk.kinds().size() == 3);
    CHECK(desk.kept().contains(R"("calculated")"));
    // A later version
    changed = held;
    changed.replace(changed.find(R"("schema":1)"), 10, R"("schema":9)");
    REQUIRE(desk.blobs.write("telemetry", changed));
    desk.reopen();
    CHECK(desk.kept().empty());
    CHECK_FALSE(desk.store->keep_rankings("{}"));
    CHECK(std::string_view(**desk.blobs.read("telemetry", std::size_t { 1 } << 20U, {})) == changed);
}
