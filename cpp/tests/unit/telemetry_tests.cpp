// Telemetry (SPEC.md § 5.10): the vectors, what an app asks and sends, the agreement it keeps, and the client
// against a transport that answers from memory. Every name here is made up.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "support.hpp"

using namespace lantern;
using lantern::test::Answer;
using lantern::test::FakeTransport;
using lantern::test::Recorded;
using lantern::test::spec_file;

namespace
{

constexpr std::string_view console_id = "Q7rT2mXv9KpLw4ZsB1nYcE";
constexpr std::string_view shelf      = "org.example.shelf";
constexpr std::string_view game       = "0100ABCD00010000";
constexpr std::string_view drawn      = "Zk3vQ0s1T9bXhR7mWc2LpA";

using Part = TelemetrySection;
using Use  = TelemetryUse;

class CountingRandom final : public RandomSource
{
  public:
    bool broken = false;
    Result<void> fill(std::span<std::uint8_t> out) override
    {
        if (broken)
            return fail(Category::storage, "no random bytes");
        const Digest block = Sha256::of("telemetry-test-random:" + std::to_string(counter_++));
        for (std::size_t i = 0; i < out.size(); ++i)
            out[i] = block[i % block.size()];
        return {};
    }

  private:
    std::uint64_t counter_ = 0;
};

// What is taken from it at once, at most.
class PeakMemory final : public std::pmr::memory_resource
{
  public:
    std::size_t used = 0;
    std::size_t peak = 0;

  private:
    void* do_allocate(std::size_t bytes, std::size_t alignment) override
    {
        used += bytes;
        peak = std::max(peak, used);
        return std::pmr::new_delete_resource()->allocate(bytes, alignment);
    }
    void do_deallocate(void* at, std::size_t bytes, std::size_t alignment) override
    {
        used -= bytes;
        std::pmr::new_delete_resource()->deallocate(at, bytes, alignment);
    }
    [[nodiscard]] bool do_is_equal(const memory_resource& other) const noexcept override
    {
        return this == &other;
    }
};

json::Document parsed(std::string_view text)
{
    auto document = json::parse(text);
    REQUIRE(document);
    return std::move(*document);
}

json::Document vectors()
{
    const std::string text = spec_file("vectors/telemetry.json");
    REQUIRE_FALSE(text.empty());
    return parsed(text);
}

std::string text_of(const json::Value& value)
{
    String out;
    json::Writer(out).value(value);
    return std::string(out);
}

std::string canonical(std::string_view text)
{
    auto out = canonical_json(text);
    REQUIRE(out);
    return std::string(*out);
}

std::string written(const Telemetry& document)
{
    String out;
    write_telemetry(document, out);
    return std::string(out);
}

HandshakeTelemetry offer_of(
    std::initializer_list<std::string_view> sections, std::initializer_list<std::string_view> uses)
{
    HandshakeTelemetry out;
    out.sections.assign(sections.begin(), sections.end());
    out.uses.assign(uses.begin(), uses.end());
    return out;
}

HistoryDays days_of(const json::Value* value)
{
    return value == nullptr ? HistoryDays(0) : value->to_u64();
}

std::optional<TelemetryChoice> choice_of(const json::Value& value)
{
    if (value.kind() == json::Kind::null)
        return std::nullopt;
    TelemetryChoice out;
    for (const json::Value& word : value.find("sections")->items())
        out.sections.insert(*find_telemetry_section(word.text()));
    for (const json::Value& word : value.find("uses")->items())
        out.uses.insert(*find_telemetry_use(word.text()));
    out.history_days = days_of(value.find("history_days"));
    if (const json::Value* accounts = value.find("rankings_accounts"))
        out.rankings_accounts = accounts->to_u64();
    return out;
}

Telemetry sample()
{
    Telemetry out;
    out.app.name    = "Paper Shelf";
    out.app.version = "2.7.0";
    auto& system    = out.system.emplace();
    system.model    = "switch-oled";
    system.version  = "23.0.1";
    auto& app       = out.apps.emplace().emplace_back();
    app.title_id    = game;
    app.app_id      = game;
    app.type        = "base";
    auto& homebrew  = out.homebrew.emplace().emplace_back();
    homebrew.name   = "Pocket Radio";
    homebrew.source = "manual";
    auto& play      = out.play.emplace();
    play.first_week = "2026-W51";
    play.last_week  = "2026-W52";
    auto& title     = play.titles.emplace_back();
    title.title_id  = game;
    title.weeks.emplace_back("2026-W51", 340);
    play.partial.emplace_back("2026-W52");
    return out;
}

const HandshakeTelemetry& offer()
{
    static const HandshakeTelemetry value
        = offer_of({ "system", "apps", "play" }, { "view", "statistics", "history" });
    return value;
}

} // namespace

// L-5.10-17
TEST_CASE("telemetry: the minutes of a week, and those that are not known")
{
    const json::Document file = vectors();
    for (const json::Value& item : file.root().find("minutes")->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        const json::Value& sent = *file.root().find("sent")->find(item.find("document")->text());
        const auto document     = read_telemetry(text_of(sent));
        REQUIRE(document);
        REQUIRE(*document);
        const auto found
            = minutes_played(**document, item.find("title_id")->text(), item.find("week")->text());
        CHECK(found.minutes == item.find("minutes")->to_u64());
        CHECK(found.whole == item.find("whole")->boolean());
    }
}

// L-5.10-4, L-5.10-6, L-5.10-10, L-5.10-45, L-5.10-47, L-5.10-50
TEST_CASE("telemetry: what to ask and what may leave, by the vectors")
{
    const json::Document file = vectors();
    for (const json::Value& item : file.root().find("plans")->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        HandshakeTelemetry offered;
        for (const json::Value& word : item.find("telemetry")->find("sections")->items())
            offered.sections.emplace_back(word.text());
        for (const json::Value& word : item.find("telemetry")->find("uses")->items())
            offered.uses.emplace_back(word.text());
        TelemetryAgreement agreed;
        if (const json::Value& kept = *item.find("agreed"); kept.is_object())
        {
            // As the app would have kept it
            std::string text = text_of(kept);
            text.insert(1, R"("schema":1,"consent":")" + std::string(drawn) + R"(",)");
            const auto read = read_telemetry_agreement(text);
            REQUIRE(read);
            REQUIRE(*read);
            agreed = **read;
        }
        const auto plan = plan_telemetry(
            &offered, days_of(item.find("history_days")), agreed, item.find("rankings_accounts")->to_u64());
        CHECK(plan.ask == choice_of(*item.find("ask")));
        CHECK(plan.send == choice_of(*item.find("send")));
    }
}

// L-5.10-15, L-5.10-20, L-5.10-21, L-5.10-48
TEST_CASE("telemetry: the documents a server takes, and those it refuses")
{
    const json::Document file = vectors();
    for (const json::Value& item : file.root().find("documents")->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        auto document    = read_telemetry(text_of(*item.find("document")));
        const bool good  = document && *document && telemetry_problem(**document).empty();
        const auto* kept = item.find("kept");
        CHECK(good == (kept != nullptr));
        if (!good || kept == nullptr)
            continue;
        // What a server leaves out, and there is none here for telemetry
        if (!std::ranges::contains((*document)->uses, std::string_view("rankings")))
            (*document)->rankings_accounts.reset();
        // An empty `refused` or `partial` is left out, which says the same
        std::string expected = text_of(*kept);
        for (const std::string_view none : { R"(,"refused":[])", R"(,"partial":[])" })
            if (const auto at = expected.find(none); at != std::string::npos)
                expected.erase(at, none.size());
        CHECK(canonical(written(**document)) == canonical(expected));
    }
}

TEST_CASE("telemetry: what no server takes is said before it is sent (L-5.10-20)")
{
    Telemetry good = sample();
    good.consent   = drawn;
    good.uses.emplace_back("view");
    CHECK(telemetry_problem(good).empty());
    const auto refused = [&](auto change)
    {
        Telemetry changed = good;
        change(changed);
        return !telemetry_problem(changed).empty();
    };
    CHECK(refused([](Telemetry& d) { d.consent = "short"; }));
    CHECK(refused([](Telemetry& d) { d.uses.emplace_back("view"); }));
    CHECK(refused([](Telemetry& d) { d.uses.emplace_back("Not a word"); }));
    CHECK(refused([](Telemetry& d) { d.refused.emplace_back("apps"); }));
    CHECK(refused([](Telemetry& d) { d.app.version = " "; }));
    CHECK(refused([](Telemetry& d) { d.system->version = std::string(65, '1'); }));
    CHECK(refused([](Telemetry& d) { d.system->model = "OLED"; }));
    CHECK(refused([](Telemetry& d) { d.system->custom.emplace(); }));
    CHECK(refused([](Telemetry& d) { d.system->modules.emplace().emplace_back(); }));
    CHECK(refused([](Telemetry& d) { d.system->modules.emplace().resize(65); }));
    CHECK(refused([](Telemetry& d) { d.apps->push_back(d.apps->front()); }));
    CHECK(refused([](Telemetry& d) { d.apps->front().title_id = "a b"; }));
    CHECK(refused([](Telemetry& d) { d.apps->front().version_code = std::uint64_t { 1 } << 53U; }));
    CHECK(refused([](Telemetry& d) { d.homebrew->emplace_back(); }));
    CHECK(refused([](Telemetry& d) { d.homebrew->front().source = "elsewhere"; }));
    CHECK(refused([](Telemetry& d) { d.play->last_week = "2026-W50"; }));
    CHECK(refused([](Telemetry& d) { d.play->partial.emplace_back("2026-W52"); }));
    CHECK(refused([](Telemetry& d) { d.play->titles.front().weeks.emplace_back("2026-W51", 1); }));
    CHECK(refused([](Telemetry& d) { d.play->titles.front().weeks.front().second = 10081; }));
    CHECK(refused([](Telemetry& d) { d.play->titles.push_back(d.play->titles.front()); }));
}

// L-5.10-9, L-5.10-10, L-5.10-14: what was refused is not asked again; a new consent only for a yes.
TEST_CASE("telemetry: an agreement from the first question to the last")
{
    CountingRandom random;
    const auto first = plan_telemetry(&offer(), 30);
    REQUIRE(first.ask);
    CHECK_FALSE(first.send);
    const auto none = first.answered({}, {}, random);
    REQUIRE(none);
    CHECK(none->consent_view().empty());
    CHECK_FALSE(plan_telemetry(&offer(), 30, *none).ask);
    CHECK_FALSE(plan_telemetry(&offer(), 30, *none).send);

    const auto some = first.answered({ Part::system }, { Use::view, Use::history }, random);
    REQUIRE(some);
    CHECK(some->consent_view().size() == 22);
    const auto then = plan_telemetry(&offer(), 30, *some);
    CHECK_FALSE(then.ask);
    CHECK(then.refused == TelemetrySections { Part::apps, Part::play });
    CHECK(then.send == TelemetryChoice { { Part::system }, { Use::view, Use::history }, 30 });

    // The history is now kept without a limit: asked again, and until they answer, as it was
    const auto more = plan_telemetry(&offer(), std::nullopt, *some);
    CHECK(more.ask == TelemetryChoice { {}, { Use::history }, std::nullopt });
    CHECK(more.send == then.send);
    const auto refused = more.answered({}, {}, random);
    REQUIRE(refused);
    CHECK(refused->consent_view() == some->consent_view());
    CHECK(refused->accepted.history_days == HistoryDays(30));
    CHECK_FALSE(plan_telemetry(&offer(), std::nullopt, *refused).ask);
    const auto accepted = more.answered({}, { Use::history }, random);
    REQUIRE(accepted);
    CHECK(accepted->consent_view() != some->consent_view());
    CHECK(plan_telemetry(&offer(), std::nullopt, *accepted).send
        == TelemetryChoice { { Part::system }, { Use::view, Use::history }, std::nullopt });

    CHECK(then.answered({}, { Use::view }, random).error().category() == Category::usage);
    CHECK(first.answered({}, { Use::messages }, random).error().category() == Category::usage);
    random.broken = true;
    CHECK(first.answered({}, { Use::view }, random).error().category() == Category::storage);
}

TEST_CASE("telemetry: an agreement is kept as JSON")
{
    CountingRandom random;
    const auto unlimited = plan_telemetry(&offer(), std::nullopt);
    auto shrunk
        = *plan_telemetry(&offer(), 30).answered({ Part::apps }, { Use::statistics, Use::history }, random);
    shrunk.stop(Use::history);
    for (const TelemetryAgreement& agreed : { TelemetryAgreement {}, *unlimited.answered({}, {}, random),
             *unlimited.answered({ Part::system }, { Use::view }, random),
             *unlimited.answered({ Part::system }, { Use::view, Use::history }, random), shrunk })
    {
        String text;
        write_telemetry_agreement(agreed, text);
        CAPTURE(std::string(text));
        const auto read = read_telemetry_agreement(text);
        REQUIRE(read);
        REQUIRE(*read);
        CHECK(**read == agreed);
    }

    // A newer one is absent, and unknown members, sections and uses are passed over
    const auto newer = read_telemetry_agreement(
        R"({"schema":2,"told":{"sections":[],"uses":[]},"sections":[],"uses":[]})");
    REQUIRE(newer);
    CHECK_FALSE(*newer);
    const auto later = read_telemetry_agreement(
        R"({"schema":1,"mood":"calm","told":{"sections":["system","saves"],"uses":["view"]},"sections":["system","saves"],"uses":["view"]})");
    REQUIRE(later);
    REQUIRE(*later);
    CHECK((*later)->accepted.sections == TelemetrySections { Part::system });
    for (const std::string_view bad : { R"({})", R"([])", R"({"schema":1})",
             R"({"schema":1,"told":{"sections":[],"uses":[]},"sections":[]})",
             R"({"schema":1,"told":{"sections":[],"uses":[]},"sections":[],"uses":[1]})",
             R"({"schema":1,"told":{"sections":[],"uses":[]},"sections":[],"uses":[],"consent":"short"})",
             R"({"schema":1,"told":{"sections":[],"uses":[]},"sections":[],"uses":[],"history_days":-1})" })
    {
        CAPTURE(std::string(bad));
        CHECK_FALSE(read_telemetry_agreement(bad));
    }
}

// L-5.10-10, L-5.10-47, L-5.10-50: asked again once; what they refused is not, and the number they agreed to
// holds again when the server comes back to it.
TEST_CASE("telemetry: rankings from fewer accounts are another agreement")
{
    CountingRandom random;
    const HandshakeTelemetry offered = offer_of({ "system", "apps", "play" }, { "view", "rankings" });
    const auto kept                  = [](const TelemetryAgreement& agreed)
    {
        String text;
        write_telemetry_agreement(agreed, text);
        CAPTURE(std::string(text));
        const auto read = read_telemetry_agreement(text);
        REQUIRE(read);
        REQUIRE(*read);
        CHECK(**read == agreed);
    };
    const auto first = plan_telemetry(&offered, 0, {}, 5);
    REQUIRE(first.ask);
    CHECK(first.ask->rankings_accounts == std::uint64_t { 5 });
    const auto agreed = first.answered({ Part::system, Part::apps }, { Use::view, Use::rankings }, random);
    REQUIRE(agreed);
    kept(*agreed);

    const auto lower = plan_telemetry(&offered, 0, *agreed, 3);
    CHECK(lower.ask == TelemetryChoice { {}, { Use::rankings }, 0, 3 });
    CHECK(lower.send == TelemetryChoice { { Part::system, Part::apps }, { Use::view }, 0, std::nullopt });
    const auto refused = lower.answered({}, {}, random);
    REQUIRE(refused);
    kept(*refused);
    CHECK(refused->consent_view() == agreed->consent_view());
    CHECK(refused->accepted.rankings_accounts == std::uint64_t { 5 });
    CHECK_FALSE(plan_telemetry(&offered, 0, *refused, 3).ask);
    CHECK_FALSE(plan_telemetry(&offered, 0, *refused, 4).ask);
    CHECK(plan_telemetry(&offered, 0, *refused, 5).send
        == TelemetryChoice { { Part::system, Part::apps }, { Use::view, Use::rankings }, 0, 5 });
    // Absent, it is 1
    CHECK(plan_telemetry(&offered, 0, *refused).ask == TelemetryChoice { {}, { Use::rankings }, 0, 1 });

    const auto accepted = lower.answered({}, { Use::rankings }, random);
    REQUIRE(accepted);
    CHECK(accepted->consent_view() != agreed->consent_view());
    const auto then = plan_telemetry(&offered, 0, *accepted, 3);
    CHECK_FALSE(then.ask);
    REQUIRE(then.send);
    CHECK(then.send->rankings_accounts == std::uint64_t { 3 });
    TelemetryAgreement stopped = *accepted;
    stopped.stop(Use::rankings);
    CHECK_FALSE(stopped.accepted.rankings_accounts);
    CHECK_FALSE(plan_telemetry(&offered, 0, stopped, 1).ask);
    kept(stopped);

    // An agreement without its number: nothing says what they were told
    TelemetryAgreement unknown = *agreed;
    unknown.told.rankings_accounts.reset();
    unknown.accepted.rankings_accounts.reset();
    CHECK(plan_telemetry(&offered, 0, unknown, 50).ask == TelemetryChoice { {}, { Use::rankings }, 0, 50 });
    CHECK_FALSE(plan_telemetry(&offered, 0, unknown, 50).send->uses.contains(Use::rankings));
    for (const std::string_view bad : { "0", "-1", "null", "\"5\"" })
        CHECK_FALSE(read_telemetry_agreement(
            R"({"schema":1,"told":{"sections":[],"uses":[]},"sections":[],"uses":[],"rankings_accounts":)"
            + std::string(bad) + "}"));
}

// L-6.5-1, L-6.5-2: on the specification's example, whose order is kept.
TEST_CASE("telemetry: a ranking told from a shelf")
{
    const std::string text = spec_file("examples/v1/sections.json");
    const auto found       = read_sections(text);
    REQUIRE(found);
    REQUIRE(*found);
    const json::Document file = parsed(text);
    const auto given          = file.root().find("sections")->items();
    REQUIRE((*found)->sections.size() == given.size());
    std::vector<std::optional<Ranking>> kinds;
    for (std::size_t i = 0; i < given.size(); ++i)
    {
        const Section& section = (*found)->sections[i];
        kinds.push_back(ranking_of(section));
        const auto apps = given[i].find("apps")->items();
        CHECK(
            std::ranges::equal(section.apps, apps, {}, {}, [](const json::Value& id) { return id.text(); }));
    }
    CHECK(kinds
        == std::vector<std::optional<Ranking>> {
            std::nullopt, Ranking::most_played, Ranking::most_installed, std::nullopt });
    for (const Ranking ranking : ranking_kinds)
    {
        Section section;
        section.kind = ranking_word(ranking);
        CHECK(ranking_of(section) == ranking);
    }
}

// L-5.10-11, L-5.10-32
TEST_CASE("telemetry: what was stopped elsewhere is the user's own choice")
{
    CountingRandom random;
    const auto agreed = plan_telemetry(&offer(), 30)
                            .answered({ Part::system, Part::play }, { Use::view, Use::history }, random);
    REQUIRE(agreed);
    TelemetryEntry entry;
    entry.stopped.assign({ String("play"), String("history"), String("later") });
    TelemetryAgreement after = *agreed;
    after.take(entry);
    CHECK(after.accepted == TelemetryChoice { { Part::system }, { Use::view }, 0 });
    CHECK(after.consent_view() == agreed->consent_view());
    CHECK_FALSE(plan_telemetry(&offer(), 30, after).ask);
    after.stop_all();
    CHECK_FALSE(plan_telemetry(&offer(), 30, after).ask);
    CHECK_FALSE(plan_telemetry(&offer(), 30, after).send);
}

// L-5.10-4, L-5.10-16
TEST_CASE("telemetry: a document holds what was agreed to alone")
{
    CountingRandom random;
    const auto agreed = plan_telemetry(&offer(), std::nullopt)
                            .answered({ Part::system, Part::apps }, { Use::view, Use::history }, random);
    REQUIRE(agreed);
    const auto plan = plan_telemetry(&offer(), std::nullopt, *agreed);
    Telemetry made  = sample();
    made.apps->clear(); // nothing installed is not the same as not known
    REQUIRE(prepare_telemetry(plan, made) == true);
    CHECK(canonical(written(made))
        == canonical(R"({"schema":1,"consent":")" + std::string(agreed->consent_view())
            + R"(","uses":["view","history"],"history_days":null,"refused":["play"],)"
              R"("app":{"name":"Paper Shelf","version":"2.7.0"},)"
              R"("system":{"model":"switch-oled","version":"23.0.1"},"apps":[]})"));

    Telemetry unread = sample();
    unread.apps.reset();
    REQUIRE(prepare_telemetry(plan, unread) == true);
    CHECK_FALSE(unread.apps);
    CHECK(written(unread).find("apps") == std::string::npos);

    Telemetry unasked = sample();
    CHECK(prepare_telemetry(plan_telemetry(&offer(), std::nullopt), unasked) == false);
    CHECK_FALSE((unasked.system || unasked.apps || unasked.homebrew || unasked.play));
    Telemetry wrong       = sample();
    wrong.system->version = std::string(65, '1');
    CHECK(prepare_telemetry(plan, wrong).error().category() == Category::usage);
}

// L-5.10-19
TEST_CASE("telemetry: weeks and ids")
{
    using namespace std::chrono;
    CHECK(iso_week(year(2026) / December / 21) == "2026-W52");
    CHECK(iso_week(year(2027) / January / 3) == "2026-W53");
    CHECK(iso_week(year(2024) / December / 30) == "2025-W01");
    CHECK(iso_week_start("2026-W52") == sys_days(year(2026) / December / 21));
    // Every day of thirty years is in the week that starts on its Monday
    for (sys_days day = sys_days(year(2010) / January / 1); day < sys_days(year(2040) / January / 1);
         day += days(1))
    {
        const auto monday = iso_week_start(iso_week(day));
        REQUIRE(monday);
        REQUIRE((*monday <= day && day - *monday < days(7) && weekday(*monday) == Monday));
    }
    for (const std::string_view bad :
        { "2026-W54", "2026-W00", "2027-W53", "2026-W52\n", "2026-12-21", "0000-W01", "2026-W5", "" })
        CHECK_FALSE(iso_week_start(bad));

    CountingRandom random;
    std::set<std::string> ids;
    for (int i = 0; i < 50; ++i)
    {
        const auto id = new_console_id(random);
        REQUIRE(id);
        CHECK(is_console_id(*id));
        ids.emplace(*id);
    }
    CHECK(ids.size() == 50);
    CHECK_FALSE(is_console_id("too-short"));
    CHECK_FALSE(is_console_id("Q7rT2mXv9KpLw4ZsB1nYc/"));
    for (const Part section : telemetry_sections)
        CHECK(find_telemetry_section(telemetry_word(section)) == section);
    for (const Use use : telemetry_uses)
        CHECK(find_telemetry_use(telemetry_word(use)) == use);
}

namespace
{

std::string hello(std::string_view feature, std::string_view more)
{
    return R"({"schema":1,"uid":"6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14","name":"Living room shelf",
        "base":"/api/lantern","versions":[1],"platforms":["switch"],
        "account":{"state":"active","scopes":["library","account"],"bound":false},
        "features":{"library":1,"titles":0,"changes":0,"sections":0,"homebrew":0,"saves":0,"cheats":0,"requests":0,
                    "account":1,"telemetry":)"
        + std::string(feature) + R"(},"auth":{"bearer_only":true,"skew":300})" + std::string(more) + "}";
}

const std::string announced
    = hello("1", R"(,"telemetry":{"sections":["system","apps","homebrew","play"],"uses":["view","history"]},
        "limits":{"page_size":500,"telemetry_size":65536,"telemetry_days":180,"telemetry_history_days":30})");

constexpr std::string_view entry_json = R"({"schema":1,"platform":"switch","console":"Q7rT2mXv9KpLw4ZsB1nYcE",
    "homebrew":"org.example.shelf","received":"2026-12-22T19:30:00Z","size":1184,"device":"Living room",
    "device_id":"d_1","uses":["view","history"],"sections":["system"],"refused":[],"stopped":["apps"],
    "history":{"since":"2026-12-01","days":null}})";

struct Setup
{
    FakeTransport transport;
    CountingRandom random;
    std::optional<Client> client;
    std::string answer   = std::string(entry_json);
    std::uint16_t status = 200;

    Setup(const Setup&)            = delete;
    Setup& operator=(const Setup&) = delete;

    explicit Setup(const std::string& handshake, std::string_view platform = "switch")
    {
        ClientConfig config;
        config.origin     = "https://shelf.example.org";
        config.user_agent = "LanternTests/0.11";
        config.platform   = platform;
        auto made         = Client::create(transport, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        transport.respond = [this, handshake](const Recorded& request)
        {
            Answer out;
            out.status = request.url.ends_with("/.well-known/lantern") ? 200 : status;
            out.body   = request.url.ends_with("/.well-known/lantern") ? handshake : answer;
            if (out.status >= 400)
                out.headers = { { "Content-Type", "application/problem+json" } };
            return out;
        };
        REQUIRE(client->handshake());
        REQUIRE(client->set_bearer_token("lt_lea-0123456789"));
        transport.requests.clear();
    }

    TelemetryAgreement agree(TelemetrySections sections, TelemetryUses uses)
    {
        const auto plan = client->plan_telemetry();
        REQUIRE(plan);
        REQUIRE(plan->ask);
        const auto agreed = plan->answered(sections, uses, random);
        REQUIRE(agreed);
        return *agreed;
    }
    Telemetry prepared(const TelemetryAgreement& agreed)
    {
        Telemetry out = sample();
        REQUIRE(prepare_telemetry(*client->plan_telemetry(agreed), out) == true);
        return out;
    }
};

} // namespace

TEST_CASE("telemetry client: a document sent, read and stopped")
{
    Setup s(announced);
    const auto agreed   = s.agree({ Part::system, Part::apps }, { Use::view, Use::history });
    const auto document = s.prepared(agreed);
    const auto entry    = s.client->send_telemetry(console_id, shelf, document, agreed);
    REQUIRE(entry);
    REQUIRE(*entry);
    REQUIRE((*entry)->history);
    CHECK((*entry)->history->days == U64OrNull {}); // null: without a limit
    REQUIRE(s.transport.requests.size() == 1);
    const std::string at  = "https://shelf.example.org/api/lantern/v1/telemetry";
    const std::string one = at + "/Q7rT2mXv9KpLw4ZsB1nYcE/org.example.shelf";
    CHECK(s.transport.requests[0].method == "PUT");
    CHECK(s.transport.requests[0].url == one);
    CHECK(s.transport.requests[0].body == written(document));
    CHECK(*s.transport.requests[0].header("Lantern-Platform") == "switch");

    REQUIRE(s.client->telemetry_entry(console_id, shelf));
    CHECK(s.transport.requests.back().url == one);
    s.answer = R"({"schema":1,"items":[],"total":0,"next":null})";
    PageQuery page;
    page.page_size = 5;
    page.cursor    = "c2";
    REQUIRE(s.client->telemetry(page));
    CHECK(s.transport.requests.back().url == at + "?page_size=5&cursor=c2");

    // L-5.10-11: one use, one section, all of it, and every console
    s.status = 204;
    s.answer.clear();
    REQUIRE(s.client->stop_telemetry(console_id, shelf, Use::history));
    CHECK(s.transport.requests.back().url == one + "/history");
    REQUIRE(s.client->stop_telemetry(console_id, shelf, Part::play));
    CHECK(s.transport.requests.back().url == one + "/play");
    REQUIRE(s.client->stop_telemetry(console_id, shelf));
    CHECK(s.transport.requests.back().url == one);
    REQUIRE(s.client->stop_all_telemetry());
    CHECK(s.transport.requests.back().url == at);
    CHECK(s.transport.requests.back().method == "DELETE");
    // A value that names nothing never becomes "all of it"
    const std::size_t before = s.transport.requests.size();
    CHECK_FALSE(s.client->stop_telemetry(console_id, shelf, static_cast<Use>(9)));
    CHECK_FALSE(s.client->stop_telemetry("", shelf));
    CHECK_FALSE(s.client->stop_telemetry(console_id, "../account"));
    CHECK(s.transport.requests.size() == before);
}

// L-5.10-31, L-5.10-32
TEST_CASE("telemetry client: a 410 says that its user stopped it all")
{
    Setup s(announced);
    const auto agreed = s.agree({ Part::system }, { Use::view });
    s.status          = 410;
    s.answer          = R"({"schema":1,"title":"Gone","status":410,"code":"gone"})";
    const auto sent   = s.client->send_telemetry(console_id, shelf, s.prepared(agreed), agreed);
    REQUIRE_FALSE(sent);
    CHECK(sent.error().effective_code() == Code::gone);
}

// L-5.10-4, L-5.10-6, L-5.10-10: where the server does not announce it, or beyond what was agreed to.
TEST_CASE("telemetry client: nothing leaves when it should not")
{
    Setup s(announced);
    const auto agreed = s.agree({ Part::system }, { Use::view, Use::history });
    const auto good   = s.prepared(agreed);
    const auto why    = [&](const Telemetry& document, const TelemetryAgreement& by, std::string_view console,
                         std::string_view homebrew)
    {
        const auto sent = s.client->send_telemetry(console, homebrew, document, by);
        REQUIRE_FALSE(sent);
        return sent.error().category();
    };
    const auto changed = [&](auto change)
    {
        Telemetry document = good;
        change(document);
        return why(document, agreed, console_id, shelf);
    };
    CHECK(why(good, {}, console_id, shelf) == Category::refused);
    CHECK(why(good, *s.client->plan_telemetry()->answered({}, {}, s.random), console_id, shelf)
        == Category::refused);
    CHECK(changed([](Telemetry& d) { d.play = sample().play; }) == Category::refused);
    CHECK(changed([](Telemetry& d) { d.uses.emplace_back("statistics"); }) == Category::refused);
    CHECK(changed([](Telemetry& d) { d.uses.emplace_back("later"); }) == Category::refused);
    CHECK(changed([](Telemetry& d) { d.history_days = U64OrNull {}; }) == Category::refused);
    CHECK(changed([](Telemetry& d) { d.history_days = U64OrNull { 31 }; }) == Category::refused);
    CHECK(changed([](Telemetry& d) { d.consent = "another-consent-word"; }) == Category::refused);
    CHECK(changed([](Telemetry& d) { d.app.name.clear(); }) == Category::usage);
    CHECK(changed([](Telemetry& d) { d.history_days.reset(); }) == Category::usage);
    CHECK(why(good, agreed, "short", shelf) == Category::usage);
    CHECK(why(good, agreed, console_id, "Shelf") == Category::usage);
    // The user stopped one use since: the document made before does not leave
    TelemetryAgreement less = agreed;
    less.stop(Use::history);
    CHECK(why(good, less, console_id, shelf) == Category::refused);

    Setup nowhere(announced, "");
    CHECK(nowhere.client->send_telemetry(console_id, shelf, good, agreed).error().category()
        == Category::usage);
    CHECK(nowhere.transport.requests.empty());

    // Not offered, turned off with some still kept (L-5.10-5), and a family of a newer schema
    for (const std::string& other : { hello("0", ""), hello("1", R"(,"telemetry":{"sections":[],"uses":[]})"),
             hello("2", R"(,"telemetry":{"sections":["system"],"uses":["view"]})") })
    {
        Setup off(other);
        const auto plan = off.client->plan_telemetry(agreed);
        REQUIRE(plan);
        CHECK_FALSE(plan->ask);
        CHECK_FALSE(plan->send);
        CHECK_FALSE(off.client->send_telemetry(console_id, shelf, good, agreed));
        CHECK(off.transport.requests.empty());
    }
    CHECK(s.transport.requests.empty());
}

// L-5.10-45, L-5.10-48
TEST_CASE("telemetry client: for the rankings alone, only what they read leaves")
{
    Setup s(hello("1", R"(,"telemetry":{"sections":["system","apps","play"],"uses":["view","rankings"]},
        "limits":{"page_size":500,"rankings_accounts":5})"));
    const auto agreed = s.agree({ Part::system, Part::apps }, { Use::rankings });
    const auto made   = s.prepared(agreed);
    CHECK_FALSE(made.system);
    CHECK(made.apps);
    CHECK(made.rankings_accounts == std::uint64_t { 5 });
    CHECK(written(made).find(R"("rankings_accounts":5)") != std::string::npos);
    const auto refused = [&](Telemetry document, const TelemetryAgreement& by)
    {
        const auto sent = s.client->send_telemetry(console_id, shelf, document, by);
        return !sent && sent.error().category() == Category::refused;
    };
    Telemetry beyond = made;
    beyond.system    = sample().system;
    CHECK(refused(beyond, agreed));
    Telemetry other         = made;
    other.rankings_accounts = 1;
    CHECK(refused(other, agreed));
    // Agreed to for another use, which this document does not name
    const auto both = s.agree({ Part::system, Part::apps }, { Use::view, Use::rankings });
    beyond.consent  = both.consent_view();
    CHECK(refused(beyond, both));
    CHECK(s.transport.requests.empty());
    CHECK(s.client->send_telemetry(console_id, shelf, made, agreed));
}

// limits.telemetry_size (L-5.10-1)
TEST_CASE("telemetry client: a document above the server's limit does not leave")
{
    Setup s(announced);
    const auto agreed = s.agree({ Part::apps }, { Use::view });
    Telemetry big     = s.prepared(agreed);
    for (int i = 0; i < 1000; ++i)
    {
        TelemetryApp app = big.apps->front();
        app.app_id       = "app-" + std::to_string(i);
        big.apps->push_back(app);
    }
    const auto sent = s.client->send_telemetry(console_id, shelf, big, agreed);
    REQUIRE_FALSE(sent);
    CHECK(sent.error().category() == Category::limit);
    CHECK(s.transport.requests.empty());
}

// A server that offers no use any more keeps the entry, for what was stopped; and a history has no longest
// length.
TEST_CASE("telemetry: an entry without a use is read as another")
{
    const auto entry
        = read_telemetry_entry(R"({"schema":1,"platform":"switch","console":"Q7rT2mXv9KpLw4ZsB1nYcE",
        "homebrew":"org.example.shelf","received":"2026-12-22T19:30:00Z","size":184,"device":"Living room",
        "device_id":"d_1","uses":[],"sections":[],"refused":[],"stopped":["view"],
        "telemetry":{"schema":1,"consent":"Zk3vQ0s1T9bXhR7mWc2LpA","uses":[],"history_days":9007199254740991,
            "app":{"name":"Example Shelf","version":"2.7.0"}}})");
    REQUIRE(entry);
    REQUIRE(*entry);
    CHECK((*entry)->uses.empty());
    REQUIRE((*entry)->telemetry);
    const Telemetry& document = *(*entry)->telemetry;
    CHECK(document.uses.empty());
    REQUIRE(document.history_days);
    CHECK(document.history_days->value == 9'007'199'254'740'991U);
    CHECK_FALSE(telemetry_problem(document).empty()); // a document that is sent has a use
}

TEST_CASE("telemetry: the entries a server gives, one with no use left too (L-5.10-43)")
{
    const json::Document file = vectors();
    const json::Value* items  = file.root().find("entries");
    REQUIRE(items != nullptr);
    REQUIRE_FALSE(items->items().empty());
    for (const json::Value& item : items->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        const json::Value& given = *item.find("entry");
        const auto entry         = read_telemetry_entry(text_of(given));
        REQUIRE(entry);
        REQUIRE(*entry);
        REQUIRE((*entry)->telemetry);
        const Telemetry& document = *(*entry)->telemetry;
        CHECK((*entry)->uses.size() == given.find("uses")->items().size());
        CHECK((*entry)->sections.size() == given.find("sections")->items().size());
        CHECK(document.uses == (*entry)->uses);
        CHECK(document.app.name == "ExampleShelf");
        // A document that is sent needs a use
        CHECK(telemetry_problem(document).empty() == !document.uses.empty());
    }
}

// A console has little memory, and gives its own: a library of 300 games, their updates and 12 weeks of play.
TEST_CASE("telemetry: what a large document takes of memory")
{
    PeakMemory memory;
    {
        const Allocator allocator(&memory);
        CountingRandom random;
        const auto agreed
            = plan_telemetry(&offer(), 30).answered({ Part::apps, Part::play }, { Use::view }, random);
        REQUIRE(agreed);
        Telemetry document(allocator);
        document.app.name    = "Paper Shelf";
        document.app.version = "2.7.0";
        auto& apps           = document.apps.emplace(allocator);
        auto& play           = document.play.emplace(allocator);
        apps.reserve(600);
        play.titles.reserve(300);
        play.first_week = "2026-W41";
        play.last_week  = "2026-W52";
        for (int i = 0; i < 300; ++i)
        {
            const std::string number = std::to_string(1000 + i);
            for (const std::string_view type : { "base", "update" })
            {
                TelemetryApp& app = apps.emplace_back();
                app.title_id      = "0100ABCD" + number + "0000";
                app.app_id        = "0100ABCD" + number + (type == "base" ? "0000" : "0800");
                app.type          = type;
                app.version_code  = 65536;
                app.version_name  = "1.3.0";
            }
            TelemetryPlayTitle& title = play.titles.emplace_back();
            title.title_id            = "0100ABCD" + number + "0000";
            title.weeks.reserve(12);
            for (int week = 41; week <= 52; ++week)
                title.weeks.emplace_back("2026-W" + std::to_string(week), 95);
        }
        const std::size_t held = memory.used;
        REQUIRE(prepare_telemetry(plan_telemetry(&offer(), 30, *agreed), document) == true);
        const std::size_t checked = memory.peak;
        String body(allocator);
        write_telemetry(document, body);
        MESSAGE("held ", held, ", checking ", checked - held, ", body ", body.size(), ", peak ", memory.peak);
        CHECK(checked - held < std::size_t { 32 } * 1024); // sections are checked in place, never copied
        CHECK(memory.peak < std::size_t { 768 } * 1024);
    }
    CHECK(memory.used == 0);
}
