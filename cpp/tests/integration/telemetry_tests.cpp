// Telemetry (SPEC.md § 5.10) against the reference server, from the question to its user to what is erased.
// The server offers every use, keeps a history 365 days and ranks the games of 5 accounts; its copy, of one.
// Every name here is made up.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>

#include <lantern/lantern.hpp>

#include "posix_http.hpp"
#include "posix_system.hpp"

using namespace lantern;

namespace
{

using Part = TelemetrySection;
using Use  = TelemetryUse;

constexpr std::string_view shelf = "org.example.shelf";
constexpr std::string_view game  = "0100ABCD00010000";

std::string env(const char* name)
{
    const char* value = std::getenv(name);
    REQUIRE_MESSAGE(value != nullptr, "run through run_server.py: ", name, " is not set");
    return value;
}

// The CI's device, with every scope.
struct Console
{
    posix::LoopbackTransport transport;
    posix::SystemRandom random;
    std::string origin;
    std::optional<Client> client;

    Console(const Console&)            = delete;
    Console& operator=(const Console&) = delete;

    explicit Console(bool signed_in = true, const char* server = "LANTERN_TEST_PRIVATE")
        : origin(env(server))
    {
        ClientConfig config;
        config.origin     = origin;
        config.user_agent = "LanternCppTests/0.11";
        config.platform   = "switch";
        config.random     = &random;
        auto made         = Client::create(transport, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        if (signed_in)
        {
            KeySeed seed {};
            REQUIRE(base64_decode(env("LANTERN_TEST_KEY"), seed));
            REQUIRE(client->set_credentials(env("LANTERN_TEST_TOKEN"), DeviceKey::from_seed(seed)));
        }
        REQUIRE(client->handshake());
    }

    Client* operator->() { return &*client; }
};

Telemetry document_for(const TelemetryPlan& plan)
{
    Telemetry out;
    out.app.name    = "Paper Shelf";
    out.app.version = "2.7.0";
    auto& system    = out.system.emplace();
    system.model    = "switch-oled";
    system.version  = "23.0.1";
    auto& custom    = system.custom.emplace();
    custom.name     = "atmosphere";
    custom.version  = "1.12.0";
    auto& module    = system.modules.emplace().emplace_back();
    module.id       = "org.example.agent";
    module.name     = "Example agent";
    auto& app       = out.apps.emplace().emplace_back();
    app.title_id    = game;
    app.app_id      = game;
    app.type        = "base";
    out.homebrew.emplace();
    auto& play      = out.play.emplace();
    play.first_week = "2026-W51";
    play.last_week  = "2026-W52";
    play.partial.emplace_back("2026-W52");
    auto& title    = play.titles.emplace_back();
    title.title_id = game;
    title.weeks.emplace_back("2026-W51", 340);
    REQUIRE(prepare_telemetry(plan, out) == true);
    return out;
}

} // namespace

TEST_CASE("telemetry: nothing is offered to a caller without a token")
{
    Console nobody(false);
    CHECK(nobody->offers(Family::telemetry) == 0);
    const auto plan = nobody->plan_telemetry();
    REQUIRE(plan);
    CHECK_FALSE(plan->ask);
}

// L-5.10-16, L-5.10-25, L-5.10-28, L-5.10-29, L-5.10-30, L-5.10-31, L-5.10-32
TEST_CASE("telemetry: asked, sent, read back, stopped one by one, then for good")
{
    Console console;
    REQUIRE(console->offers(Family::telemetry) == 1);
    const auto id = new_console_id(console.random);
    REQUIRE(id);
    const auto first = console->plan_telemetry();
    REQUIRE(first);
    REQUIRE(first->ask);
    CHECK_FALSE(first->send);
    CHECK(first->ask->history_days == HistoryDays(365));
    CHECK(first->ask->rankings_accounts == std::uint64_t { 5 });
    auto agreed = first->answered({ Part::system, Part::apps, Part::homebrew, Part::play },
        { Use::view, Use::statistics, Use::history }, console.random);
    REQUIRE(agreed);
    const auto plan = console->plan_telemetry(*agreed);
    REQUIRE(plan);
    CHECK_FALSE(plan->ask); // refused uses are not asked again
    const Telemetry document = document_for(*plan);

    const auto sent = console->send_telemetry(*id, shelf, document, *agreed);
    REQUIRE(sent);
    REQUIRE(*sent);
    CHECK((*sent)->stopped.empty());
    CHECK((*sent)->sections.size() == 4);
    REQUIRE((*sent)->history);
    CHECK((*sent)->history->days == U64OrNull { 365 });

    const auto back = console->telemetry_entry(*id, shelf);
    REQUIRE(back);
    REQUIRE(*back);
    REQUIRE((*back)->telemetry);
    const Telemetry& kept = *(*back)->telemetry;
    CHECK(kept.system->custom->name == "atmosphere");
    CHECK(kept.system->modules->front().id == "org.example.agent");
    REQUIRE(kept.homebrew);
    CHECK(kept.homebrew->empty()); // nothing in it, which is known
    CHECK(minutes_played(kept, game, "2026-W51").minutes == std::uint64_t { 340 });
    CHECK(minutes_played(kept, game, "2026-W52").minutes == std::uint64_t { 0 });
    CHECK_FALSE(minutes_played(kept, game, "2026-W50").minutes);

    const auto listed = console->telemetry();
    REQUIRE(listed);
    REQUIRE(*listed);
    REQUIRE((*listed)->items.size() == 1);
    CHECK((*listed)->items.front().console == *id);
    CHECK((*console->account())->totals.telemetry == std::uint64_t { 1 });

    // Stopped at the server, as from its page: this console learns it from the next answer
    REQUIRE(console->stop_telemetry(*id, shelf, Part::play));
    REQUIRE(console->stop_telemetry(*id, shelf, Use::history));
    const auto again = console->send_telemetry(*id, shelf, document, *agreed);
    REQUIRE(again);
    REQUIRE(*again);
    CHECK((*again)->stopped.size() == 2);
    CHECK_FALSE((*again)->history);
    agreed->take(**again);
    CHECK(agreed->accepted.sections == TelemetrySections { Part::system, Part::apps, Part::homebrew });
    CHECK(agreed->accepted.uses == TelemetryUses { Use::view, Use::statistics });
    const auto less = console->plan_telemetry(*agreed);
    REQUIRE(less);
    CHECK_FALSE(less->ask);
    CHECK_FALSE(document_for(*less).play);

    // All of it: the same agreement cannot put it back, a new one can
    REQUIRE(console->stop_telemetry(*id, shelf));
    const auto gone = console->send_telemetry(*id, shelf, document_for(*less), *agreed);
    REQUIRE_FALSE(gone);
    CHECK(gone.error().effective_code() == Code::gone);
    CHECK(console->telemetry_entry(*id, shelf).error().status() == 404);
    CHECK(console->stop_telemetry(*id, shelf, Use::view).error().status() == 404);
    const auto anew = console->plan_telemetry()->answered({ Part::system }, { Use::view }, console.random);
    REQUIRE(anew);
    REQUIRE(console->send_telemetry(*id, shelf, document_for(*console->plan_telemetry(*anew)), *anew));

    REQUIRE(console->stop_all_telemetry());
    CHECK((*console->telemetry())->items.empty());
}

// L-5.10-45, L-5.10-47, L-5.10-55, L-6.5-1, L-6.5-2
TEST_CASE("telemetry: from the agreement to the rankings")
{
    using namespace std::chrono;
    Console console(true, "LANTERN_TEST_RANKED");
    const auto first = console->plan_telemetry();
    REQUIRE(first);
    REQUIRE(first->ask);
    CHECK(first->ask->uses == TelemetryUses { Use::view, Use::rankings });
    CHECK(first->ask->rankings_accounts == std::uint64_t { 1 });
    const auto agreed = first->answered(first->ask->sections, { Use::rankings }, console.random);
    REQUIRE(agreed);

    // Three games of the library, played as much
    AppsQuery query;
    query.type       = "base";
    const auto games = console->apps(query);
    REQUIRE(games);
    REQUIRE(*games);
    const sys_days today = floor<days>(system_clock::now());
    const String week    = iso_week(year_month_day(today - weeks(1)));

    Telemetry document;
    document.app.name               = "Paper Shelf";
    document.app.version            = "2.7.0";
    document.system.emplace().model = "switch-oled"; // agreed to, and nothing that the rankings read
    auto& play                      = document.play.emplace();
    play.first_week                 = iso_week(year_month_day(today - weeks(4)));
    play.last_week                  = week;
    std::set<std::string> played;
    for (const App& found_app : (*games)->items)
    {
        // A game may have several bases: its variants, its versions
        if (played.size() == 3 || !played.emplace(found_app.title_id).second)
            continue;
        auto& title    = play.titles.emplace_back();
        title.title_id = found_app.title_id;
        title.weeks.emplace_back(week, 60);
    }
    REQUIRE(played.size() == 3);
    const auto plan = console->plan_telemetry(*agreed);
    REQUIRE(plan);
    REQUIRE(prepare_telemetry(*plan, document) == true);
    CHECK_FALSE(document.system);
    const auto id = new_console_id(console.random);
    REQUIRE(id);
    const auto sent = console->send_telemetry(*id, shelf, document, *agreed);
    REQUIRE(sent);
    REQUIRE(*sent);
    REQUIRE((*sent)->sections.size() == 1);
    CHECK((*sent)->sections.front() == "play");

    const auto found = console->sections();
    REQUIRE(found);
    REQUIRE(*found);
    const auto list = std::ranges::find((*found)->sections, std::optional(Ranking::most_played), ranking_of);
    REQUIRE(list != (*found)->sections.end());
    REQUIRE(list->period);
    CHECK(list->period->last_week == week);
    CHECK_FALSE(list->calculated.empty());
    std::set<std::string> ranked;
    for (const String& id_of_app : list->apps)
    {
        const auto at = std::ranges::find((*games)->items, id_of_app, &App::id);
        REQUIRE(at != (*games)->items.end());
        ranked.emplace(at->title_id);
    }
    CHECK(list->apps.size() == 3);
    CHECK(ranked == played);

    Console nobody(false, "LANTERN_TEST_RANKED");
    CHECK_FALSE(nobody->sections());
}
