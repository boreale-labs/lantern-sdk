// What a server asks for (SPEC.md § 5.10) and where a pairing stands (§ 5.2), on the server's side
// (include/lantern/server.hpp, telemetry_store.hpp): the settings its owner may give, the vectors' rules,
// the handshake's `asks`, the pairing that lacks what is required, the state and the seconds left of one
// that waits, how it ended, and the device held to what is required. The core is called in memory; the
// conformance suite plays the same against the demo server. Every name, game and console is made up.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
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

using Part = TelemetrySection;
using Use  = TelemetryUse;

constexpr std::int64_t monday      = 1'797'845'435; // 2026-12-21T09:30:35Z
constexpr std::int64_t day         = shelf::day;
constexpr std::string_view console = "Yb7sKq2LmX4tRv9cJd1NwA";
constexpr std::string_view app     = "org.example.shelf";
constexpr TelemetryUses made       = { Use::view, Use::statistics, Use::history };
constexpr TelemetryChoices needed { { Part::system }, { Use::view, Use::history } };
constexpr TelemetryChoices offered_more { { Part::play }, { Use::statistics } };

TelemetrySettings asking(TelemetryChoices required = needed, TelemetryChoices proposed = offered_more)
{
    TelemetrySettings settings { .uses = made };
    settings.required = required;
    settings.proposed = proposed;
    return settings;
}

// A document as an app sends it, with the uses its user agreed to.
std::string document(std::string_view uses = R"("view","history")", std::string_view more = {})
{
    std::string out = R"({"schema":1,"consent":"Zk3vQ0s1T9bXhR7mWc2LpA","uses":[)" + std::string(uses) + "]";
    if (uses.contains("history"))
        out += R"(,"history_days":365)";
    out += std::string(more);
    out += R"(,"app":{"name":"ExampleShelf","version":"2.7.0"})";
    if (!more.contains("refused")) // a section refused is not sent
        out += R"(,"system":{"model":"switch-oled","version":"23.0.1"})";
    return out + "}";
}

struct Desk : shelf::Shelf
{
    MemoryTelemetryStore store;

    explicit Desk(TelemetrySettings settings = asking())
    {
        clock.now                  = monday;
        options.telemetry          = &store;
        options.telemetry_settings = settings;
        pair("new", "lea", shelf::all); // paired now
        pair("deck", "lea", shelf::little); // without the scope account
        remake();
    }

    [[nodiscard]] Reply send(std::string_view who, const std::string& body = document(),
        std::string_view of = console, std::string_view by = app) const
    {
        return go(who, "PUT", "/telemetry/" + std::string(of) + "/" + std::string(by), body,
            { { "Lantern-Platform", "switch" } });
    }
    // A pairing request without a key, as an app sends it.
    [[nodiscard]] Reply ask(std::string_view agreed = R"(,"agreed":["system","view","history"])") const
    {
        return go({}, "POST", "/pairing",
            R"({"schema":1,"device":"Lea's Switch","scopes":["library","account"])" + std::string(agreed)
                + "}");
    }
    [[nodiscard]] Reply poll(const Reply& code) const { return go({}, "GET", code.text("poll")); }
    [[nodiscard]] std::vector<std::string> held(std::string_view user = {}) const
    {
        const auto found = server->held_devices(user);
        REQUIRE(found);
        std::vector<std::string> out;
        for (const PairedDevice& device : *found)
            out.emplace_back(device.name);
        return out;
    }
};

std::vector<std::string> words(const json::Value* list)
{
    REQUIRE(list != nullptr);
    std::vector<std::string> out;
    for (const json::Value& item : list->items())
        out.emplace_back(item.text());
    return out;
}

using Words = std::vector<std::string>;

json::Document vectors()
{
    const std::string text = spec_file("vectors/asks.json");
    REQUIRE_FALSE(text.empty());
    auto document = json::parse(text);
    REQUIRE(document);
    return std::move(*document);
}

TelemetryChoices choices_of(const json::Value& list)
{
    TelemetryChoices out;
    for (const json::Value& word : list.items())
    {
        if (const auto section = find_telemetry_section(word.text()))
            out.sections.insert(*section);
        else
            out.uses.insert(*find_telemetry_use(word.text()));
    }
    return out;
}

std::int64_t time_of(const json::Value& value)
{
    const auto milliseconds = parse_sync_time(value.text());
    REQUIRE(milliseconds);
    return *milliseconds / 1000;
}

void check_agreement_required(const Reply& reply)
{
    refused(reply, 403, "agreement_required");
    CHECK(reply.text("detail").contains("update it"));
    const json::Value* asks = reply.find("asks");
    REQUIRE(asks != nullptr);
    CHECK(words(asks->find("telemetry")->find("required")) == Words { "system", "view", "history" });
}

} // namespace

TEST_CASE("asks server: nothing is proposed nor required until its owner says so (L-5.10-67)")
{
    Desk desk(TelemetrySettings { .uses = made });
    CHECK(desk.get({}, "/").find("asks") == nullptr);
    CHECK(desk.get("new", "/").find("asks") == nullptr);
    // A request with no `agreed`, as every app of before sends it, is taken
    CHECK(desk.ask({}).status() == 200);
    CHECK(desk.held().empty());
    desk.clock.now += 30 * day;
    CHECK(desk.get("new", "/apps").status() == 200);
}

TEST_CASE("asks server: settings that require what they may not (L-5.10-68)")
{
    CHECK(telemetry_settings_problem(asking()).empty());
    CHECK(telemetry_settings_problem(asking({}, offered_more)).empty());
    // A choice the server does not offer
    CHECK(telemetry_settings_problem(asking({ { Part::system }, { Use::view, Use::messages } }, {}))
              .contains("offers"));
    CHECK(telemetry_settings_problem(asking({}, { {}, { Use::rankings } })).contains("offers"));
    TelemetrySettings few = asking({}, { { Part::play }, {} });
    few.sections          = { Part::system };
    CHECK(telemetry_settings_problem(few).contains("offers"));
    // One in both
    CHECK(telemetry_settings_problem(asking(needed, { { Part::system }, {} })).contains("not both"));
    CHECK(telemetry_settings_problem(asking(needed, { {}, { Use::history } })).contains("not both"));
    // Required without a use that a document needs
    CHECK(telemetry_settings_problem(asking({ { Part::system }, {} }, {})).contains("needs one"));
    CHECK(telemetry_settings_problem(asking({ {}, { Use::history } }, {})).contains("needs one"));
    // With telemetry off
    TelemetrySettings off = asking();
    off.uses              = {};
    CHECK(telemetry_settings_problem(off).contains("offers"));

    // The server takes none of them, at its start and later
    Desk desk;
    CHECK_FALSE(desk.server->set_telemetry_settings(asking(needed, { {}, { Use::history } })));
    CHECK(desk.server->telemetry_settings().required == needed);
    desk.options.telemetry_settings = off;
    CHECK_FALSE(Server::create(desk.library, desk.options, desk.random, desk.clock));
}

TEST_CASE("asks server: the vectors' requests and devices (L-5.10-73 to L-5.10-83)")
{
    const json::Document all = vectors();
    for (const json::Value& item : all.root().find("requests")->items())
    {
        CAPTURE(item.find("name")->text());
        const TelemetryChoices required = choices_of(*item.find("required"));
        Vector<String> agreed;
        if (item.find("agreed")->kind() != json::Kind::null)
        {
            for (const json::Value& word : item.find("agreed")->items())
                agreed.emplace_back(word.text());
        }
        const TelemetryUses lacks = telemetry_lacking(required, agreed);
        CHECK(lacks == choices_of(*item.find("lacks")).uses);
        CHECK(lacks.empty() == (item.find("status")->to_u64().value() == 200));
        CHECK(required.includes(telemetry_agreed(required, agreed)));
    }
    for (const json::Value& item : all.root().find("devices")->items())
    {
        CAPTURE(item.find("name")->text());
        const TelemetryChoices required = choices_of(*item.find("required"));
        Vector<StoredTelemetry> entries;
        for (const json::Value& entry : item.find("entries")->items())
        {
            StoredTelemetry kept;
            kept.uses             = choices_of(*entry.find("uses")).uses;
            kept.refused          = choices_of(*entry.find("refused")).sections;
            kept.stopped_sections = choices_of(*entry.find("stopped")).sections;
            entries.push_back(std::move(kept));
        }
        const json::Value* from = item.find("held_from");
        const std::optional<std::int64_t> held_from
            = from->kind() == json::Kind::null ? std::nullopt : std::optional(time_of(*from));
        CHECK(telemetry_meets(required, entries) == item.find("meets")->boolean());
        CHECK(telemetry_held(required, entries, time_of(*item.find("paired")), time_of(*item.find("now")),
                  held_from, item.find("account")->boolean())
            == item.find("held")->boolean());
    }
}

TEST_CASE("asks server: the handshake says it to every caller alike (L-4.2-19, L-5.10-65, L-5.10-66)")
{
    Desk desk;
    const Reply anonymous   = desk.get({}, "/");
    const json::Value* asks = anonymous.find("asks");
    REQUIRE(asks != nullptr);
    const json::Value* telemetry = asks->find("telemetry");
    REQUIRE(telemetry != nullptr);
    CHECK(words(telemetry->find("sections")) == Words { "system", "apps", "homebrew", "play", "transfers" });
    CHECK(words(telemetry->find("uses")) == Words { "view", "statistics", "history" });
    CHECK(words(telemetry->find("required")) == Words { "system", "view", "history" });
    CHECK(words(telemetry->find("proposed")) == Words { "play", "statistics" });
    CHECK(telemetry->find("history_days")->to_u64().value() == 365);
    CHECK(telemetry->find("rankings_accounts") == nullptr);
    CHECK(telemetry->find("held_from") == nullptr);
    // Before any token, although `telemetry` itself is for an account's token alone
    CHECK(anonymous.find("telemetry") == nullptr);

    const auto text = [](const Reply& reply)
    {
        String out;
        json::Writer(out).value(*reply.find("asks"));
        return std::string(out);
    };
    for (const std::string_view who : { "new", "deck", "ada" })
        CHECK(text(desk.get(who, "/")) == text(anonymous));
    // What an account of its own reads in `telemetry` and in `limits`
    const Reply own = desk.get("new", "/");
    CHECK(words(own.find("telemetry")->find("uses")) == words(telemetry->find("uses")));
    CHECK(own.find("limits")->find("telemetry_history_days")->to_u64().value() == 365);

    // A history without a limit has no days; a time from which the devices of before are held
    TelemetrySettings later = asking(needed, {});
    later.history_days      = std::nullopt;
    later.held_from         = monday + 22 * day - 35 - 9 * 3600 - 30 * 60; // 2027-01-12T00:00:00Z
    REQUIRE(desk.server->set_telemetry_settings(later));
    const Reply then = desk.get({}, "/");
    telemetry        = then.find("asks")->find("telemetry");
    CHECK(telemetry->find("history_days") == nullptr);
    CHECK(telemetry->find("held_from")->text() == "2027-01-12T00:00:00Z");
    CHECK(words(telemetry->find("proposed")).empty());
    // It reads as this library's client reads it
    const auto hello = read_handshake(then.response.body);
    REQUIRE(hello);
    REQUIRE(*hello);
    REQUIRE((*hello)->asks);
    CHECK(read_asks(&*(*hello)->asks).required == needed);

    // Proposed alone is said too; nothing of it once nothing is asked
    REQUIRE(desk.server->set_telemetry_settings(asking({}, offered_more)));
    CHECK(words(desk.get({}, "/").find("asks")->find("telemetry")->find("required")).empty());
    REQUIRE(desk.server->set_telemetry_settings(TelemetrySettings { .uses = made }));
    CHECK(desk.get({}, "/").find("asks") == nullptr);
}

TEST_CASE("asks server: no code without the uses it requires, and never for a section (L-5.10-73, L-5.10-74)")
{
    Desk desk;
    // An app of before sends no `agreed`
    check_agreement_required(desk.ask({}));
    check_agreement_required(desk.ask(R"(,"agreed":[])"));
    check_agreement_required(desk.ask(R"(,"agreed":["system","view"])"));
    check_agreement_required(desk.ask(R"(,"agreed":["history","play","statistics"])"));
    // Nothing waits for an approval
    const auto waiting = desk.accounts.waiting_pairings(desk.clock.now, {});
    REQUIRE(waiting);
    CHECK(waiting->empty());
    // `agreed` is a list of words
    refused(desk.ask(R"(,"agreed":"view")"), 400, "bad_request");
    refused(desk.ask(R"(,"agreed":[1])"), 400, "bad_request");

    // The section may be one its app does not read; a word of a later version is skipped
    const Reply without = desk.ask(R"(,"agreed":["view","history","later_choice"])");
    REQUIRE(without.status() == 200);
    auto shown = desk.server->waiting_pairing(without.text("code"));
    REQUIRE(shown);
    REQUIRE(*shown);
    CHECK((*shown)->agreed == TelemetryChoices { {}, { Use::view, Use::history } });
    // More than is required: what is shown to who approves is what is required alone
    const Reply more = desk.ask(R"(,"agreed":["system","view","history","play","statistics"])");
    REQUIRE(more.status() == 200);
    shown = desk.server->waiting_pairing(more.text("code"));
    REQUIRE(shown);
    REQUIRE(*shown);
    CHECK((*shown)->agreed == needed);
    // An administrator's app reads it too
    const Reply listed = desk.get("ada", "/admin/pairings");
    REQUIRE(listed.status() == 200);
    REQUIRE(listed.items().size() == 2);
    std::vector<Words> agreed { words(listed.items()[0].find("agreed")),
        words(listed.items()[1].find("agreed")) };
    std::ranges::sort(agreed);
    CHECK(agreed == std::vector<Words> { { "system", "view", "history" }, { "view", "history" } });

    // Proposed alone refuses nobody, and nothing is shown as agreed
    REQUIRE(desk.server->set_telemetry_settings(asking({}, offered_more)));
    const Reply free = desk.ask({});
    REQUIRE(free.status() == 200);
    shown = desk.server->waiting_pairing(free.text("code"));
    REQUIRE(shown);
    REQUIRE(*shown);
    CHECK((*shown)->agreed.empty());
}

TEST_CASE("asks server: an invitation is not spent by a request that lacks what is required (L-5.10-73)")
{
    Desk desk;
    StoredInvitation invitation;
    invitation.id      = "i_one";
    invitation.code    = "MZ7Q-4KHP-XW2N-8TRD";
    invitation.user    = "lea";
    invitation.scopes  = { "library", "account" };
    invitation.expires = desk.clock.now + day;
    invitation.devices = 1;
    invitation.created = desk.clock.now;
    REQUIRE(desk.accounts.add_invitation(invitation));
    check_agreement_required(desk.ask(R"(,"invitation":"MZ7Q-4KHP-XW2N-8TRD")"));
    const Reply taken
        = desk.ask(R"(,"invitation":"MZ7Q-4KHP-XW2N-8TRD","agreed":["system","view","history"])");
    REQUIRE(taken.status() == 200);
    CHECK(desk.poll(taken).status() == 200);
}

TEST_CASE("asks server: a pairing that waits says where it stands and the seconds left (L-5.2-19)")
{
    Desk desk;
    const Reply code = desk.ask();
    REQUIRE(code.status() == 200);
    const std::string shown = code.text("code");

    Reply waiting = desk.poll(code);
    CHECK(waiting.status() == 202);
    CHECK(waiting.header("Cache-Control") == "no-store");
    CHECK(waiting.number("schema") == 1);
    CHECK(waiting.text("state") == "waiting");
    CHECK(waiting.number("expires") == 600);
    CHECK(waiting.document->root().members().size() == 3); // nothing of who, nor from where
    CHECK(*desk.server->pairing_left(shown) == 600U);

    desk.clock.now += 188;
    REQUIRE(*desk.server->saw_pairing(shown));
    waiting = desk.poll(code);
    CHECK(waiting.status() == 202);
    CHECK(waiting.text("state") == "seen");
    CHECK(waiting.number("expires") == 412);
    CHECK(*desk.server->pairing_left(shown) == 412U);
    // It reads as this library's client reads it
    CHECK(pairing_standing(202, waiting.response.body, 500U) == PairingStanding { PairingStage::seen, 412U });

    desk.clock.now += 10;
    REQUIRE(*desk.server->approve_pairing(shown, "lea"));
    CHECK_FALSE(*desk.server->saw_pairing(shown)); // decided: nobody sees it any more
    const Reply paired = desk.poll(code);
    CHECK(paired.status() == 200);
    CHECK_FALSE(paired.text("token").empty());
    // Collected: the address says no more, and never how it ended (L-5.2-20)
    desk.clock.now += 10;
    const Reply after = desk.poll(code);
    refused(after, 410, "gone");
    CHECK(after.find("pairing") == nullptr);

    // No pairing under a code nobody was given
    CHECK_FALSE(*desk.server->saw_pairing("ZZZZ-ZZZZ"));
    CHECK(*desk.server->pairing_left("ZZZZ-ZZZZ") == std::nullopt);
}

TEST_CASE("asks server: a 410 says which end it was, for as long as a code lives (L-5.2-20)")
{
    Desk desk;
    // Refused by its user on the server's page
    const Reply no = desk.ask();
    REQUIRE(*desk.server->saw_pairing(no.text("code")));
    REQUIRE(*desk.server->refuse_pairing(no.text("code")));
    Reply end = desk.poll(no);
    refused(end, 410, "gone");
    CHECK(end.text("pairing") == "refused");
    desk.clock.now += 599;
    CHECK(desk.poll(no).text("pairing") == "refused"); // still remembered
    desk.clock.now += 2;
    end = desk.poll(no);
    refused(end, 410, "gone");
    CHECK(end.find("pairing") == nullptr); // forgotten

    // Refused by an administrator, and never polled before the code's end
    const Reply admin  = desk.ask();
    const Reply listed = desk.get("ada", "/admin/pairings");
    REQUIRE(listed.items().size() == 1);
    const std::string id(listed.items()[0].find("id")->text());
    REQUIRE(desk.go("ada", "POST", "/admin/pairings/" + id, R"({"schema":1,"decision":"refuse"})").status()
        == 204);
    desk.clock.now += 300;
    CHECK(desk.poll(admin).text("pairing") == "refused");

    // Expired
    const Reply late = desk.ask();
    CHECK(desk.poll(late).status() == 202);
    desk.clock.now += 600;
    end = desk.poll(late);
    refused(end, 410, "gone");
    CHECK(end.text("pairing") == "expired");
    CHECK(pairing_standing(410, end.response.body, std::nullopt).state == PairingStage::expired);
    desk.clock.now += 601;
    CHECK(desk.poll(late).find("pairing") == nullptr);

    // Approved and never collected says nothing
    const Reply kept = desk.ask();
    REQUIRE(*desk.server->approve_pairing(kept.text("code"), "lea"));
    desk.clock.now += 601;
    end = desk.poll(kept);
    refused(end, 410, "gone");
    CHECK(end.find("pairing") == nullptr);
    // An address that never was
    CHECK(desk.go({}, "GET", "/pairing/p_does-not-exist").find("pairing") == nullptr);
}

TEST_CASE("asks server: a device is held once it no longer meets what is required (L-5.10-75 to L-5.10-77)")
{
    Desk desk;
    // Without an entry, a day is given
    CHECK(desk.get("new", "/apps").status() == 200);
    CHECK(desk.held("lea") == Words { "lea's console" }); // paired long ago, and never sent one
    CHECK(desk.held() == Words { "lea's console", "noa's console" });
    desk.clock.now += day - 1;
    CHECK(desk.get("new", "/apps").status() == 200);
    desk.clock.now += 1;
    check_agreement_required(desk.get("new", "/apps"));
    CHECK(desk.held("lea") == Words { "lea's console", "new's console" });

    // Held everywhere but on the handshake, its account and telemetry
    for (const std::string_view path : { "/changes", "/requests", "/messages" })
    {
        CAPTURE(path);
        check_agreement_required(desk.get("new", std::string(path)));
    }
    check_agreement_required(desk.go("new", "POST", "/requests",
        R"({"schema":1,"platform":"switch","title_id":"0100CC0000030000","name":"Quiet Rivers"})"));
    CHECK(desk.get("new", "/").status() == 200);
    CHECK(desk.get("new", "/account").status() == 200);
    CHECK(desk.get("new", "/account/devices").status() == 200);
    CHECK(desk.get("new", "/account/activity").status() == 200);
    CHECK(desk.get("new", "/telemetry").status() == 200);
    // Nobody else is: another account's device with an entry to come, a token without the scope account
    // (L-5.10-83), a caller without a token
    CHECK(desk.get("deck", "/apps").status() == 200);
    CHECK(desk.get({}, "/apps").status() == 200);

    // An entry that lacks a required use frees nobody; one that meets it does, at once (L-5.10-76)
    CHECK(desk.send("new", document(R"("view")")).status() == 201);
    check_agreement_required(desk.get("new", "/apps"));
    CHECK(desk.send("new").status() == 200);
    CHECK(desk.get("new", "/apps").status() == 200);
    CHECK(desk.held("lea") == Words { "lea's console" });

    // A second app of the console that lacks one holds the device again
    CHECK(desk.send("new", document(R"("view")"), console, "org.example.notes").status() == 201);
    check_agreement_required(desk.get("new", "/apps"));
    CHECK(desk.send("new", document(), console, "org.example.notes").status() == 200);
    CHECK(desk.get("new", "/apps").status() == 200);

    // A required section refused, then a required use stopped at the server
    CHECK(desk.send("new", document(R"("view","history")", R"(,"refused":["system"])")).status() == 200);
    check_agreement_required(desk.get("new", "/apps"));
    CHECK(desk.send("new").status() == 200);
    CHECK(desk.get("new", "/apps").status() == 200);
    const std::string entry = "/telemetry/" + std::string(console) + "/" + std::string(app);
    CHECK(desk.go("new", "DELETE", entry + "/history").status() == 204);
    check_agreement_required(desk.get("new", "/apps"));
    // Holding erased nothing and revoked nothing: its user still reads it, erases it and signs out
    CHECK(desk.get("new", entry).status() == 200);
    CHECK(desk.go("new", "DELETE", entry).status() == 204);
    CHECK(desk.go("new", "DELETE", "/account/devices/current").status() == 204);
    refused(desk.get("new", "/apps"), 401, "unauthorized");
}

TEST_CASE(
    "asks server: a choice required later holds the devices of before from its time (L-5.10-78, L-5.10-82)")
{
    Desk desk(TelemetrySettings { .uses = made });
    CHECK(desk.send("new", document(R"("view")")).status() == 201);
    TelemetrySettings later = asking(needed, {});
    later.held_from         = desk.clock.now + 7 * day;
    REQUIRE(desk.server->set_telemetry_settings(later));
    // Paired by then: not before it
    CHECK(desk.get("new", "/apps").status() == 200);
    CHECK(desk.held().empty());
    desk.clock.now += 7 * day - 1;
    CHECK(desk.get("new", "/apps").status() == 200);
    desk.clock.now += 1;
    check_agreement_required(desk.get("new", "/apps"));
    // A device paired since is held as any, a day after its pairing or by what it sends
    desk.pair("late", "noa", shelf::all);
    CHECK(desk.get("late", "/apps").status() == 200);
    CHECK(desk.send("late", document(R"("view")")).status() == 201);
    check_agreement_required(desk.get("late", "/apps"));
    // A choice that is required no more holds no one from that moment
    REQUIRE(desk.server->set_telemetry_settings(asking({}, offered_more)));
    CHECK(desk.get("new", "/apps").status() == 200);
    CHECK(desk.get("late", "/apps").status() == 200);
    CHECK(desk.held().empty());
}

TEST_CASE("asks server: this library's client asks first, pairs, and shows where it stands")
{
    Desk desk;
    shelf::LoopTransport transport(*desk.server);
    shelf::CountingRandom random;
    ClientConfig config;
    config.origin     = "http://127.0.0.1";
    config.user_agent = "LanternTests/0.7";
    config.platform   = "switch";
    config.random     = &random;
    auto made_client  = Client::create(transport, config);
    REQUIRE(made_client);
    Client& client = *made_client;
    REQUIRE(client.handshake());

    const TelemetrySections reads { Part::system, Part::play };
    auto plan = client.plan_pairing(reads);
    REQUIRE(plan);
    REQUIRE(plan->screen);
    CHECK_FALSE(plan->pair);
    CHECK(plan->screen->required == needed);
    CHECK(plan->screen->proposed == offered_more);
    plan = client.plan_pairing(reads, needed);
    REQUIRE(plan);
    REQUIRE(plan->pair);

    constexpr std::array<std::string_view, 2> scopes { "library", "account" };
    PairingOptions options;
    options.device   = "Lea's Switch";
    options.scopes   = scopes;
    options.bind_key = false;
    // Without the agreement nothing is sent
    CHECK_FALSE(client.start_pairing(options));
    options.agreed = plan->agreed;
    auto pairing   = client.start_pairing(options);
    REQUIRE(pairing);
    const auto t0 = std::chrono::steady_clock::now();

    REQUIRE(client.poll_pairing(*pairing) == PollState::waiting);
    CHECK(pairing->standing.state == PairingStage::waiting);
    desk.clock.now += 100;
    REQUIRE(*desk.server->saw_pairing(pairing->code.code));
    REQUIRE(client.poll_pairing(*pairing) == PollState::waiting);
    CHECK(pairing->standing == PairingStanding { PairingStage::seen, 500U });
    CHECK(pairing->left(t0 + std::chrono::seconds(60)).value_or(0) <= 500U);

    SUBCASE("approved")
    {
        REQUIRE(*desk.server->approve_pairing(pairing->code.code, "noa"));
        desk.clock.now += 5;
        REQUIRE(client.poll_pairing(*pairing) == PollState::paired);
        CHECK(pairing->standing.state == PairingStage::paired);
        // Once paired the first document leaves at once, and nothing holds the device
        CHECK(client.apps());
        CHECK_FALSE(client.held());
        desk.clock.now += day;
        const auto held = client.apps();
        REQUIRE_FALSE(held);
        CHECK(held.error().code() == Code::agreement_required);
        CHECK(client.held());
        CHECK(read_asks(client.asks()).required == needed);
    }
    SUBCASE("refused")
    {
        REQUIRE(*desk.server->refuse_pairing(pairing->code.code));
        desk.clock.now += 5;
        CHECK_FALSE(client.poll_pairing(*pairing));
        CHECK(pairing->standing.state == PairingStage::refused);
    }
    SUBCASE("expired")
    {
        desk.clock.now += 500;
        CHECK_FALSE(client.poll_pairing(*pairing));
        CHECK(pairing->standing.state == PairingStage::expired);
    }
}

namespace
{

constexpr std::string_view title = "0100CC0000010000";

// A pairing request for `scopes`, with `more` as the members after them.
Reply ask_services(const Desk& desk, std::string_view scopes, std::string_view more = {})
{
    return desk.go({}, "POST", "/pairing",
        R"({"schema":1,"device":"Lea's Switch","scopes":)" + std::string(scopes) + std::string(more) + "}");
}

std::string text_of(const json::Value& list)
{
    std::string out = "[";
    for (const json::Value& word : list.items())
        out += (out.size() > 1 ? ",\"" : "\"") + std::string(word.text()) + "\"";
    return out + "]";
}

} // namespace

// L-5.12-9
TEST_CASE("asks server: the vectors' requests for services")
{
    const json::Document all = vectors();
    for (const json::Value& item : all.root().find("service_requests")->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        Desk desk(TelemetrySettings { .uses = made });
        MemoryAppBackupStore backups;
        desk.options.app_backups      = &backups;
        desk.options.app_backups_mode = AppBackupsMode::open;
        for (const json::Value& name : item.find("required")->items())
        {
            (name.text() == "saves" ? desk.options.services.saves : desk.options.services.app_backups)
                = ServiceLevel::required;
        }
        desk.remake();
        const json::Value& agreed = *item.find("agreed_services");
        const std::string more
            = agreed.kind() == json::Kind::null ? std::string() : R"(,"agreed_services":)" + text_of(agreed);
        const Reply reply = ask_services(desk, text_of(*item.find("scopes")), more);
        CHECK(reply.status() == item.find("status")->to_u64().value());
        if (reply.status() == 403)
        {
            CHECK(reply.text("code") == "agreement_required");
            REQUIRE(reply.find("asks") != nullptr);
            CHECK(reply.find("asks")->find("services") != nullptr);
        }
    }
}

// L-5.12-1, L-4.2-19
TEST_CASE("asks server: a level is said while the service is offered and takes new ones")
{
    Desk desk;
    MemoryAppBackupStore backups;
    desk.options.app_backups = &backups;
    desk.options.services    = { ServiceLevel::required, ServiceLevel::proposed };
    desk.remake();
    const auto named = [&desk](std::string_view list)
    {
        const Reply reply           = desk.get({}, "/");
        const json::Value* asks     = reply.find("asks");
        const json::Value* services = asks != nullptr ? asks->find("services") : nullptr;
        return services != nullptr ? text_of(*services->find(list)) : std::string("none");
    };
    // The apps' backups are off: nothing is required of them
    CHECK(named("required") == "[]");
    CHECK(named("proposed") == R"(["saves"])");
    REQUIRE(desk.server->set_app_backups_mode(AppBackupsMode::open));
    CHECK(named("required") == R"(["app_backups"])");
    REQUIRE(desk.server->set_app_backups_mode(AppBackupsMode::closed));
    desk.server->set_saves_new(false);
    CHECK(named("required") == "none");
    // Telemetry's asks stay beside them
    const Reply reply = desk.get({}, "/");
    REQUIRE(reply.find("asks") != nullptr);
    CHECK(reply.find("asks")->find("telemetry") != nullptr);

    REQUIRE(desk.server->set_service_levels({}));
    CHECK(desk.server->service_levels() == ServiceLevels {});
    desk.server->set_saves_new(true);
    CHECK(named("proposed") == "none");
    // A level needs the service's store
    desk.options.app_backups = nullptr;
    desk.options.services    = { .app_backups = ServiceLevel::proposed };
    CHECK_FALSE(Server::create(desk.library, desk.options, desk.random, desk.clock));
    desk.options.services = {};
    desk.remake();
    CHECK_FALSE(desk.server->set_service_levels({ .app_backups = ServiceLevel::required }));
}

// L-5.12-9, L-5.12-10
TEST_CASE("asks server: a required service is agreed to at pairing, and holds nobody after")
{
    Desk desk(TelemetrySettings { .uses = made });
    desk.options.services = { .saves = ServiceLevel::required };
    desk.remake();
    // A device paired before is not held
    CHECK(desk.go("lea", "GET", "/apps").status() == 200);

    StoredInvitation invitation;
    invitation.id      = "i_one";
    invitation.code    = "MZ7Q-4KHP-XW2N-8TRD";
    invitation.user    = "lea";
    invitation.scopes  = { "library", "saves" };
    invitation.expires = desk.clock.now + day;
    invitation.devices = 1;
    invitation.created = desk.clock.now;
    REQUIRE(desk.accounts.add_invitation(invitation));
    constexpr std::string_view asked = R"(["library","saves"])";
    refused(ask_services(desk, asked, R"(,"invitation":"MZ7Q-4KHP-XW2N-8TRD")"), 403, "agreement_required");
    CHECK(ask_services(desk, asked, R"(,"invitation":"MZ7Q-4KHP-XW2N-8TRD","agreed_services":["saves"])")
              .status()
        == 200);

    const Reply waiting = ask_services(desk, asked, R"(,"agreed_services":["saves","wishes"])");
    REQUIRE(waiting.status() == 200);
    const Reply list = desk.go("ada", "GET", "/admin/pairings");
    REQUIRE(list.status() == 200);
    REQUIRE(list.items().size() == 1);
    const json::Value* shown = list.items().front().find("agreed_services");
    REQUIRE(shown != nullptr);
    CHECK(text_of(*shown) == R"(["saves"])");
}

// L-9.1-4
TEST_CASE("asks server: saves closed to new ones are still listed")
{
    Desk desk(TelemetrySettings { .uses = made });
    desk.options.saves_new = false;
    desk.remake();
    CHECK_FALSE(desk.server->saves_new());
    const Reply said = desk.get("lea", "/");
    REQUIRE(said.find("limits") != nullptr);
    REQUIRE(said.find("limits")->find("saves_new") != nullptr);
    CHECK_FALSE(said.find("limits")->find("saves_new")->boolean());

    const std::string path = "/saves/" + std::string(title);
    const Reply posted     = desk.go("lea", "POST", path, "PK", { { "Lantern-Platform", "switch" } });
    CHECK(posted.status() == 403);
    CHECK(posted.text("code") == "forbidden");
    const Reply opened = desk.go(
        "lea", "POST", path + "/uploads", R"({"schema":1,"size":2})", { { "Lantern-Platform", "switch" } });
    CHECK(opened.status() == 403);
    CHECK(opened.text("code") == "forbidden");
    CHECK(desk.go("lea", "GET", "/saves").status() == 200);
}
