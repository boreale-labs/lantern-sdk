// What slows a download (SPEC.md § 5.10, § 6.7): vectors/transfers.json, the
// section `transfers` a server is sent, and the waits a 429 or a 503 asks for
// of a client that downloads from its server alone (with mirrors:
// sources_tests.cpp).
#include <doctest.h>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "support.hpp"

using namespace lantern;
using namespace std::chrono_literals;
using lantern::test::Answer;
using lantern::test::FakeTransport;
using lantern::test::Recorded;
using lantern::test::spec_file;

namespace
{

constexpr std::chrono::year_month_day today { std::chrono::year(2026) / 12 / 24 };

const json::Document& vectors()
{
    static const std::string text = spec_file("vectors/transfers.json");
    static const auto parsed      = json::parse(text);
    REQUIRE(parsed);
    return *parsed;
}

std::string_view text_of(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    return found == nullptr || !found->is_string() ? std::string_view {} : found->text();
}

std::uint64_t number_of(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    REQUIRE(found != nullptr);
    const auto number = found->to_u64();
    REQUIRE(number);
    return *number;
}

MeasuredDownload measured(const json::Value& v)
{
    MeasuredDownload out;
    out.bytes  = number_of(v, "bytes");
    out.lasted = std::chrono::seconds(number_of(v, "seconds"));
    out.week   = iso_monday(today);
    for (const auto& member : v.find("spent")->members())
    {
        for (const SlowCause cause : slow_causes)
        {
            if (slow_cause_word(cause) == member.key)
                out.spent_on(cause) = std::chrono::seconds(*member.value.to_u64());
        }
    }
    const std::string_view link    = text_of(v, "link");
    const std::string_view storage = text_of(v, "storage");
    if (!link.empty())
        out.link = link == "wifi" ? TransferLink::wifi : TransferLink::wired;
    if (!storage.empty())
        out.storage = storage == "card" ? TransferStorage::card : TransferStorage::internal;
    if (const json::Value* bars = v.find("bars"))
        out.bars = static_cast<std::uint8_t>(*bars->to_u64());
    return out;
}

// The groups of a section, whatever the order of their members.
void check_groups(const Vector<TelemetryTransferGroup>& got, const json::Value& wanted)
{
    REQUIRE(got.size() == wanted.items().size());
    for (std::size_t i = 0; i < got.size(); ++i)
    {
        const json::Value& want = wanted.items()[i];
        CHECK(got[i].link == text_of(want, "link"));
        CHECK(got[i].storage == text_of(want, "storage"));
        const json::Value* bars = want.find("bars");
        CHECK(got[i].bars == (bars == nullptr ? std::nullopt : bars->to_u64()));
        CHECK(got[i].downloads == number_of(want, "downloads"));
        CHECK(got[i].rate == number_of(want, "rate"));
        const json::Value& slowed = *want.find("slowed_by");
        const auto cause          = [&](std::string_view word)
        {
            const json::Value* found = slowed.find(word);
            return found == nullptr ? std::nullopt : found->to_u64();
        };
        CHECK(got[i].slowed_by.network == cause("network"));
        CHECK(got[i].slowed_by.limited == cause("limited"));
        CHECK(got[i].slowed_by.busy == cause("busy"));
        CHECK(got[i].slowed_by.cold == cause("cold"));
        CHECK(got[i].slowed_by.processing == cause("processing"));
        CHECK(got[i].slowed_by.storage == cause("storage"));
        CHECK(got[i].slowed_by.extra.empty());
    }
}

} // namespace

TEST_CASE("transfers: what a client reads of Lantern-Pace (L-6.7-7)")
{
    for (const json::Value& v : vectors().root().find("pace")->items())
    {
        CAPTURE(text_of(v, "name"));
        const json::Value& value = *v.find("value");
        if (!value.is_string())
            continue; // no header
        const auto got          = read_pace(value.text());
        const json::Value& want = *v.find("reads");
        REQUIRE(got.has_value() == want.is_object());
        if (!got)
            continue;
        constexpr std::array<std::string_view, 3> words { "limited", "busy", "cold" };
        CHECK(words[static_cast<std::size_t>(got->word)] == text_of(want, "word"));
        const std::string_view on = !got->on ? "" : *got->on == PaceOn::account ? "account" : "device";
        CHECK(on == text_of(want, "on"));
        const json::Value* ends = want.find("for");
        CHECK(got->ends_in.has_value() == (ends != nullptr));
        if (ends != nullptr && got->ends_in)
            CHECK(*got->ends_in == *ends->to_u64());
        const auto written = write_pace(*got);
        REQUIRE(written);
        CHECK(read_pace(*written) == got);
    }
    for (const std::string_view wrong : { "", " ", "limited;", "limited;on", "limited ;for=60", "limited;for",
             "limited;x=\"a", "limited;x=:a", "limited;x=%\"%zz\"", "limited;x=?2", "limited;x=1.",
             "limited;x=-", "limited,busy" })
    {
        CAPTURE(wrong);
        const auto got = read_pace(wrong);
        CHECK((!got || *got == Pace {})); // absent, or without the parameter
    }
}

TEST_CASE("transfers: a pace that § 6.7 has no way to write is refused")
{
    CHECK(*write_pace({}) == "limited");
    CHECK(*write_pace({ PaceWord::cold }) == "cold");
    CHECK(*write_pace({ PaceWord::limited, PaceOn::account, 12600U }) == "limited;on=account;for=12600");
    CHECK(*write_pace({ PaceWord::limited, PaceOn::device, 604'800U }) == "limited;on=device;for=604800");
    for (const Pace& wrong : { Pace { PaceWord::busy, PaceOn::account },
             Pace { PaceWord::cold, std::nullopt, 60U }, Pace { PaceWord::limited, std::nullopt, 0U },
             Pace { PaceWord::limited, std::nullopt, 604'801U } })
    {
        const auto made = write_pace(wrong);
        REQUIRE_FALSE(made);
        CHECK(made.error().category() == Category::usage);
    }
}

TEST_CASE("transfers: the cause of a download, and the groups of several (L-5.10-60 to L-5.10-62)")
{
    for (const json::Value& v : vectors().root().find("causes")->items())
    {
        CAPTURE(text_of(v, "name"));
        const auto cause = slowed_by(measured(*v.find("download")));
        CHECK((cause ? slow_cause_word(*cause) : std::string_view {}) == text_of(v, "cause"));
    }
    for (const json::Value& v : vectors().root().find("sections")->items())
    {
        CAPTURE(text_of(v, "name"));
        std::vector<MeasuredDownload> downloads;
        for (const json::Value& download : v.find("downloads")->items())
            downloads.push_back(measured(download));
        const auto made = transfers_section(downloads, today);
        CHECK(made.first_week == "2026-W49");
        CHECK(made.last_week == "2026-W52");
        check_groups(made.groups, *v.find("groups"));
    }
    CHECK_FALSE(slowed_by({}));
    CHECK(slow_cause_of(std::nullopt) == SlowCause::network);
    CHECK(slow_cause_of(Pace { .word = PaceWord::cold }) == SlowCause::cold);
}

TEST_CASE("transfers: a section covers this week and the three before")
{
    MeasuredDownload one;
    one.bytes  = 1'000'000'000;
    one.lasted = 100s;
    std::vector<MeasuredDownload> kept;
    for (const int weeks : { 0, 3, 4 })
    {
        one.week = iso_monday(today) - std::chrono::weeks(weeks);
        kept.push_back(one);
    }
    const auto made = transfers_section(kept, today);
    REQUIRE(made.groups.size() == 1);
    CHECK(made.groups[0].downloads == 2);
}

TEST_CASE("transfers: what a server takes of a section (L-5.10-63)")
{
    for (const json::Value& v : vectors().root().find("received")->items())
    {
        CAPTURE(text_of(v, "name"));
        std::string text = spec_file("vectors/transfers.json");
        // The section as it is written in the vectors
        const std::string_view all = text;
        const std::string name     = "\"name\": \"" + std::string(text_of(v, "name")) + '"';
        const std::size_t begins   = all.find('{', all.find("\"transfers\":", all.find(name)));
        std::size_t ends           = begins;
        int depth                  = 0;
        do
        {
            depth += all[ends] == '{' ? 1 : all[ends] == '}' ? -1 : 0;
            ++ends;
        } while (depth != 0);
        const std::string document = R"({"schema":1,"consent":"AAAAAAAAAAAAAAAA","uses":["view"],)"
                                     R"("app":{"name":"Shelf","version":"1.0"},"transfers":)"
            + std::string(all.substr(begins, ends - begins)) + '}';
        const auto read         = read_telemetry(document);
        const bool taken        = read && *read && telemetry_problem(**read).empty();
        const json::Value* kept = v.find("kept");
        CHECK(taken == (kept != nullptr));
        if (!taken || kept == nullptr)
            continue;
        TelemetryTransfers section = *(**read).transfers;
        keep_known(section);
        CHECK(section.first_week == text_of(*kept, "first_week"));
        check_groups(section.groups, *kept->find("groups"));
    }
}

namespace
{

struct Watch final : PaceWatch
{
    std::vector<PaceHeard> said;
    std::chrono::milliseconds waited { 0 };
    bool goes_on = true;
    void heard(const PaceHeard& one) override { said.push_back(one); }
    bool pause(std::chrono::milliseconds time) override
    {
        waited += time;
        return goes_on;
    }
};

struct Shelf
{
    std::string file = std::string(1000, 'x');
    DownloadTarget target { "/f", 1000, Sha256::of(std::string_view(file)) };
    FakeTransport transport;
    Watch watch;
    std::vector<Answer> answers;

    Shelf()
    {
        transport.respond = [this](const Recorded&)
        {
            REQUIRE_FALSE(answers.empty());
            Answer next = answers.front();
            answers.erase(answers.begin());
            return next;
        };
    }

    void later(std::uint16_t status, const std::string& seconds)
    {
        Answer a;
        a.status  = status;
        a.headers = { { "Lantern-Pace", "busy" } };
        if (!seconds.empty())
            a.headers.emplace_back("Retry-After", seconds);
        answers.push_back(a);
    }

    void whole(const std::string& pace = {})
    {
        Answer a;
        a.headers.clear();
        if (!pace.empty())
            a.headers.emplace_back("Lantern-Pace", pace);
        a.body = file;
        answers.push_back(a);
    }

    Result<void> download(bool watched = true)
    {
        ClientConfig config;
        config.origin     = "https://shelf.example.org";
        config.user_agent = "LanternTests/0.7";
        config.pace       = watched ? &watch : nullptr;
        auto client       = Client::create(transport, config);
        REQUIRE(client);
        MemorySink sink(2000);
        DownloadState state;
        return client->download(target, state, sink);
    }
};

} // namespace

TEST_CASE("client: a server that says later is waited for, and that is no failure (Annex B.2)")
{
    Shelf s;
    SUBCASE("a 429, then a 503: the time each says, or longer")
    {
        s.later(429, "7");
        s.later(503, "7");
        s.whole("limited;on=account;for=60");
        REQUIRE(s.download());
        CHECK(s.watch.waited >= 14s);
        CHECK(s.watch.waited < 20s);
        const PaceHeard& first = s.watch.said.front();
        CHECK(first.pace == Pace { .word = PaceWord::busy });
        CHECK(first.wait > s.watch.said[1].wait); // told again as it goes
        CHECK(s.watch.said.back().pace
            == Pace { .word = PaceWord::limited, .on = PaceOn::account, .ends_in = 60 });
        CHECK(s.watch.said.back().wait == 0ms);
        CHECK(s.watch.said.back().file == s.target.sha256);
    }
    SUBCASE("without a time, a 429 is waited for longer and longer")
    {
        s.later(429, "");
        s.later(429, "");
        s.whole();
        REQUIRE(s.download());
        CHECK(s.watch.waited >= 3s);
        CHECK_FALSE(s.watch.said.back().pace);
    }
    SUBCASE("a 503 without a time is a failure")
    {
        s.later(503, "");
        CHECK(s.download().error().status() == 503);
        CHECK(s.watch.waited == 0ms);
    }
    SUBCASE("more than ten minutes is the app's to say")
    {
        for (const std::string seconds : { "7200", "99999999999999999999" })
        {
            s.later(429, seconds);
            const auto refused = s.download();
            REQUIRE_FALSE(refused);
            CHECK(refused.error().status() == 429);
            CHECK(refused.error().retry_after() >= 7200);
        }
        CHECK(s.watch.waited == 0ms);
    }
    SUBCASE("its user cancels")
    {
        s.watch.goes_on = false;
        s.later(429, "60");
        CHECK(s.download().error().category() == Category::usage);
        CHECK(s.watch.waited <= 200ms);
    }
    SUBCASE("nobody could cancel without a watch: the error, at once")
    {
        s.later(429, "1");
        CHECK(s.download(false).error().retry_after() == 1);
    }
}
