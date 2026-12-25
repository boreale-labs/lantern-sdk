// A server's maintenance (SPEC.md § 4.4): vectors/maintenance.json, and what
// the client does of one (with mirrors: sources_tests.cpp; a differential
// download: v07_tests.cpp).
#include <doctest.h>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "support.hpp"

using namespace lantern;
using namespace std::chrono_literals;
using lantern::test::Answer;
using lantern::test::FakeTransport;
using lantern::test::Patient;
using lantern::test::Recorded;
using lantern::test::spec_file;
using lantern::test::TestMaintenance;

namespace
{

// 2026-12-28T21:30:00Z, the vectors' `now`.
constexpr std::int64_t now = 1798493400;

const json::Document& vectors()
{
    static const std::string text = spec_file("vectors/maintenance.json");
    static const auto parsed      = json::parse(text);
    REQUIRE(parsed);
    return *parsed;
}

std::string_view text_of(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    return found == nullptr || !found->is_string() ? std::string_view {} : found->text();
}

// The text of the member `key` of the object that says `name`: the vectors as they are written.
std::string raw(std::string_view name, std::string_view key)
{
    static const std::string text = spec_file("vectors/maintenance.json");
    const std::string_view all    = text;
    std::size_t at                = all.find("\"name\": \"" + std::string(name) + '"');
    REQUIRE(at != std::string_view::npos);
    const std::string member = '"' + std::string(key) + "\":";
    at                       = all.find(member, at) + member.size();
    int depth                = 0;
    bool quoted              = false;
    std::size_t end          = at;
    for (;; ++end)
    {
        const char c = all[end];
        if (quoted)
        {
            if (c == '\\')
                ++end;
            else if (c == '"')
                quoted = false;
            continue;
        }
        if (c == '"')
            quoted = true;
        else if (c == '{' || c == '[')
            ++depth;
        else if (depth == 0 && (c == ',' || c == '}'))
            break;
        else if (c == '}' || c == ']')
            --depth;
    }
    return std::string(all.substr(at, end - at));
}

std::string handshake_of(const std::string& maintenance)
{
    return R"({"schema":1,"uid":"3f6c1a52-8d0e-4b7a-9c21-5e4d7a1b2c3d","name":"Harbour shelf","base":"/api/lantern",
        "versions":[1],"platforms":["switch"],"account":{"state":"active","scopes":["library"],"bound":false},
        "features":{"library":1,"titles":1,"changes":1,"events":1,"saves":1,"account":1,"pairing":1},
        "auth":{"bearer_only":true,"skew":300})"
        + (maintenance.empty() ? "" : R"(,"maintenance":)" + maintenance) + "}";
}

struct FixedClock final : Clock
{
    [[nodiscard]] std::int64_t unix_seconds() override { return now; }
};

struct Dice final : RandomSource
{
    std::uint8_t value = 0;
    Result<void> fill(std::span<std::uint8_t> out) override
    {
        std::ranges::fill(out, value);
        return {};
    }
};

struct Shelf
{
    std::string file = std::string(1000, 'x');
    DownloadTarget target { "/api/lantern/v1/files/f_1", 1000, Sha256::of(std::string_view(file)) };
    FakeTransport transport;
    FixedClock clock;
    Dice dice;
    TestMaintenance maintenance;
    Patient watch { maintenance };
    std::string said; // what the handshake says of the maintenance; empty: none
    bool refuses    = false; // closed families answer 503
    bool grace      = false; // but for the file
    bool down       = false; // nobody answers
    std::size_t cut = std::string::npos; // the file's answer
    std::string events; // the stream
    std::optional<Client> client;

    Shelf(const Shelf&)            = delete;
    Shelf& operator=(const Shelf&) = delete;

    explicit Shelf(bool watched = true)
    {
        transport.respond = [this](const Recorded& r) { return answer(r); };
        client.emplace(make(watched));
        REQUIRE(client->handshake());
        transport.requests.clear();
    }

    Client make(bool watched)
    {
        ClientConfig config;
        config.origin      = "https://shelf.example.org";
        config.user_agent  = "LanternTests/1.0";
        config.platform    = "switch";
        config.clock       = &clock;
        config.random      = &dice;
        config.pace        = watched ? &watch : nullptr;
        config.maintenance = &maintenance;
        auto made          = Client::create(transport, config);
        REQUIRE(made);
        return std::move(*made);
    }

    void begin(const std::string& more = R"(,"open":["events"])")
    {
        said    = R"({"active":true,"retry":600,"text":"The shelf moves to a larger disk.")" + more + '}';
        refuses = true;
    }
    void end()
    {
        said.clear();
        refuses = false;
    }

    Answer answer(const Recorded& r)
    {
        Answer a;
        if (r.url.ends_with("/.well-known/lantern"))
        {
            a.status = down ? 502 : 200;
            a.body   = down ? "" : handshake_of(said);
            return a;
        }
        const bool the_file = r.url.contains("/files/");
        if (refuses && !(grace && the_file) && !r.url.contains("/events"))
        {
            a.status = 503;
            a.headers.emplace_back("Retry-After", "600");
            a.body = R"({"schema":1,"status":503,"code":"maintenance","title":"Maintenance","maintenance":)"
                + (said.empty() ? "{}" : said) + '}';
            return a;
        }
        if (r.url.contains("/events"))
        {
            a.headers = { { "Content-Type", "text/event-stream" } };
            a.body    = events;
            return a;
        }
        if (the_file)
        {
            const std::string* range = r.header("Range");
            const std::size_t from
                = range == nullptr ? 0 : static_cast<std::size_t>(std::stoull(range->substr(6)));
            a.headers.clear();
            if (range != nullptr)
            {
                a.status = 206;
                a.headers.emplace_back("Content-Range", "bytes " + std::to_string(from) + "-999/1000");
            }
            a.body      = file.substr(from);
            a.cut_after = cut;
            return a;
        }
        a.body = r.url.contains("/changes")
            ? R"({"schema":1,"added":[],"removed":[],"since":"c2","events":[{"id":"c2","event":"maintenance","data":)"
              R"({"schema":1,"active":true,"spread":100}}]})"
            : R"({"schema":1,"items":[],"next":null,"saves":[]})";
        return a;
    }

    [[nodiscard]] std::size_t asked(std::string_view what) const
    {
        return static_cast<std::size_t>(std::ranges::count_if(
            transport.requests, [&](const Recorded& r) { return r.url.contains(what); }));
    }
};

struct Kinds final : EventHandler
{
    std::vector<EventKind> seen;
    bool on_event(const StreamEvent& event) override
    {
        seen.push_back(event.kind);
        return true;
    }
};

} // namespace

TEST_CASE("maintenance: what a client reads of one (L-4.4-14)")
{
    std::size_t read = 0;
    for (const json::Value& v : vectors().root().find("cases")->items())
    {
        const std::string name(text_of(v, "name"));
        CAPTURE(name);
        const std::string written = raw(name, "maintenance");
        const auto handshake      = read_handshake(handshake_of(written.find("null") < 3 ? "" : written));
        REQUIRE(handshake);
        REQUIRE(*handshake);
        std::optional<Maintenance> got;
        if ((**handshake).maintenance)
            got = read_maintenance(*(**handshake).maintenance, now);
        const json::Value& want = *v.find("reads");
        REQUIRE(got.has_value() == want.is_object());
        if (!got)
            continue;
        ++read;
        CHECK(got->active == want.find("active")->boolean());
        CHECK(got->start == text_of(want, "start"));
        CHECK(got->end == text_of(want, "end"));
        CHECK(got->text == text_of(want, "text"));
        const json::Value* retry = want.find("retry");
        CHECK(got->retry == (retry == nullptr ? std::nullopt : retry->to_u64()));
        const json::Value* open = want.find("open");
        REQUIRE(got->open.size() == (open == nullptr ? 0 : open->items().size()));
        for (std::size_t i = 0; i < got->open.size(); ++i)
            CHECK(got->open[i] == open->items()[i].text());
    }
    CHECK(read > 5);
}

TEST_CASE("maintenance: what a client may ask (L-4.4-16)")
{
    for (const json::Value& v : vectors().root().find("ask")->items())
    {
        CAPTURE(text_of(v, "name"));
        const json::Value* said = v.find("maintenance");
        const json::Value* ask  = v.find("may");
        REQUIRE(ask != nullptr);
        Maintenance m;
        if (said != nullptr && said->is_object())
        {
            m.active = said->find("active")->boolean();
            if (const json::Value* open = said->find("open"))
                for (const json::Value& family : open->items())
                    m.open.emplace_back(family.text());
            if (const json::Value* retry = said->find("retry"))
                m.retry = retry->to_u64();
        }
        const auto waited = std::chrono::seconds(*v.find("waited")->to_u64());
        CHECK(may_ask(m, text_of(v, "family"), waited) == ask->boolean());
    }
}

TEST_CASE("maintenance: the family of a route")
{
    using detail::family_of_route;
    CHECK(family_of_route("apps/missing", "") == "library");
    CHECK(family_of_route("files/f_1", "") == "library");
    CHECK(family_of_route("grants/sha256/ab", "") == "peers");
    CHECK(family_of_route("chunks/sha256/ab", "") == "deltas");
    CHECK(family_of_route("app-backups", "") == "app_backups");
    CHECK(family_of_route("pickups/k_1", "") == "pickups");
    CHECK(family_of_route("changes", "since=c1") == "changes");
    CHECK(family_of_route("changes", "since=c1&wait=60") == "events");
    CHECK(family_of_route("icon", "").empty());
}

TEST_CASE("client: one refusal, then nothing is asked until it is time (L-4.4-16, L-4.4-17)")
{
    Shelf s;
    s.begin();
    const auto refused = s.client->apps();
    REQUIRE_FALSE(refused);
    CHECK(refused.error().code() == Code::maintenance);
    CHECK(refused.error().status() == 503);
    CHECK(refused.error().retry_after() == 600);
    REQUIRE(s.client->maintenance());
    CHECK(s.client->maintenance()->text == "The shelf moves to a larger disk.");
    CHECK(s.client->handshake_due() == 600s);

    s.maintenance.at += 100s;
    Client another = s.make(false); // on another thread, say: it waits with the first
    REQUIRE(another.handshake()); // it had none
    s.maintenance.at += 100s;
    for (int i = 0; i < 5; ++i)
    {
        const auto held = s.client->saves();
        REQUIRE_FALSE(held);
        CHECK(held.error().code() == Code::maintenance);
        CHECK(held.error().retry_after() == 500);
        CHECK(held.error().detail() == "The shelf moves to a larger disk.");
    }
    CHECK(s.asked("/v1/") == 1);

    // Still there: one handshake says so to both
    s.maintenance.at += 500s;
    s.transport.requests.clear();
    CHECK_FALSE(s.client->apps());
    CHECK_FALSE(another.apps());
    CHECK(s.asked("/.well-known/lantern") == 1);
    CHECK(s.asked("/v1/") == 0);

    s.end();
    s.maintenance.at += 600s;
    s.transport.requests.clear();
    CHECK(s.client->apps());
    CHECK(another.apps());
    CHECK(s.asked("/.well-known/lantern") == 1);
    CHECK_FALSE(s.client->maintenance());
    CHECK_FALSE(s.client->handshake_due());
}

TEST_CASE("client: a maintenance read in the handshake, and what is open")
{
    Shelf s;
    s.begin(R"(,"open":["saves"])");
    REQUIRE(s.client->handshake()); // no error, even during one
    s.transport.requests.clear();
    CHECK_FALSE(s.client->apps());
    CHECK(s.transport.requests.empty());
    s.refuses = false;
    CHECK(s.client->saves());

    SUBCASE("a user who tries again")
    {
        s.end();
        REQUIRE(s.client->handshake());
        CHECK(s.client->apps());
    }
    SUBCASE("another token is told what is its own")
    {
        s.end(); // for an administrator
        REQUIRE(s.client->set_bearer_token("lt_noor-0123456789"));
        CHECK(s.client->maintenance()); // to show meanwhile
        CHECK(s.client->apps());
        CHECK_FALSE(s.client->maintenance());
    }
    SUBCASE("signing out looks again first")
    {
        REQUIRE(s.client->set_bearer_token("lt_noor-0123456789"));
        REQUIRE(s.client->handshake());
        s.end();
        const auto gone = s.client->sign_out();
        REQUIRE(gone);
        CHECK(*gone);
    }
    SUBCASE("a planned one stops nothing")
    {
        s.said = R"({"active":false,"start":"2026-12-29T21:00:00Z","text":"Tomorrow."})";
        REQUIRE(s.client->handshake());
        CHECK(s.client->apps());
        CHECK(s.client->maintenance()->text == "Tomorrow.");
        CHECK_FALSE(s.client->handshake_due());
    }
}

TEST_CASE("client: the code alone says it, for as long as Retry-After asks")
{
    Shelf s;
    s.refuses = true;
    CHECK_FALSE(s.client->apps());
    REQUIRE(s.client->maintenance());
    CHECK(s.client->maintenance()->active);
    CHECK(s.client->maintenance()->retry == 600);
}

TEST_CASE("client: the event has the handshake read again, at a random moment (18.2)")
{
    Shelf s;
    Kinds kinds;
    EventStreamState state;
    s.dice.value = 0xFF;
    SUBCASE("on the stream")
    {
        s.events = "event: maintenance\ndata: {\"schema\":1,\"active\":true,\"spread\":100}\n\n";
        REQUIRE(s.client->events(state, kinds));
        CHECK(kinds.seen == std::vector { EventKind::maintenance });
    }
    SUBCASE("in a long poll")
    {
        REQUIRE(s.client->wait_changes("c1", 60));
    }
    const auto due = s.client->handshake_due();
    REQUIRE(due);
    CHECK(*due > 0s);
    CHECK(*due <= 100s);
    s.transport.requests.clear();
    CHECK(s.client->apps()); // not yet
    CHECK(s.asked("/.well-known/lantern") == 0);
    s.begin();
    s.maintenance.at += *due;
    CHECK_FALSE(s.client->apps());
    CHECK(s.asked("/.well-known/lantern") == 1);
    CHECK(s.asked("/v1/apps") == 1);
}

TEST_CASE("client: a stream closed by a maintenance has not failed")
{
    Shelf s;
    s.begin("");
    REQUIRE(s.client->handshake());
    Kinds kinds;
    EventStreamState state;
    const auto closed = s.client->events(state, kinds);
    REQUIRE_FALSE(closed);
    CHECK(closed.error().code() == Code::maintenance);
    CHECK(state.failures == 0);
    CHECK(s.asked("/events") == 0);
}

TEST_CASE("client: a file goes on where a maintenance stopped it, hours later (L-4.4-18)")
{
    Shelf s;
    MemorySink sink(2000);
    DownloadState state;
    s.cut = 700;
    REQUIRE_FALSE(s.client->download(s.target, state, sink)); // the server went off
    CHECK(state.received == 700);
    s.cut = std::string::npos;
    s.begin();
    SUBCASE("waited for, a server that does not answer meanwhile too")
    {
        s.watch.each = [&]
        {
            s.down = s.watch.waited > 1h && s.watch.waited < 2h;
            if (s.watch.waited >= 5h)
                s.end();
        };
        REQUIRE(s.client->download(s.target, state, sink));
        CHECK(sink.text() == s.file);
        CHECK(s.watch.waited >= 5h);
        CHECK(s.watch.waited < 6h);
        CHECK(s.watch.said.front() == "The shelf moves to a larger disk.");
        CHECK(s.asked("/files/") == 3); // what was cut, the refusal, the rest
        CHECK(*s.transport.requests.back().header("Range") == "bytes=700-");
    }
    SUBCASE("an event ends the wait sooner")
    {
        s.dice.value = 0;
        s.watch.each = [&]
        {
            if (s.watch.waited < 10s || s.said.empty())
                return;
            s.end();
            static_cast<void>(s.client->wait_changes("c1", 0));
        };
        Client other = s.make(true);
        REQUIRE(other.handshake());
        REQUIRE(other.download(s.target, state, sink));
        CHECK(s.watch.waited < 15s);
    }
    SUBCASE("or not")
    {
        s.watch.waits = false;
        for (int i = 0; i < 3; ++i)
        {
            const auto stopped = s.client->download(s.target, state, sink);
            REQUIRE_FALSE(stopped);
            CHECK(stopped.error().code() == Code::maintenance);
        }
        CHECK(s.watch.waited == 0s);
        CHECK(s.asked("/files/") == 2);
        CHECK(state.received == 700);
        s.end();
        REQUIRE(s.client->handshake());
        REQUIRE(s.client->download(s.target, state, sink));
        CHECK(sink.text() == s.file);
    }
}

TEST_CASE("client: a file begun is asked for as long as the server answers it")
{
    Shelf s;
    std::array<std::byte, 100> out {};
    REQUIRE(s.client->read_range(s.target, { 900, 999 }, out));
    s.begin();
    s.grace = true;
    REQUIRE(s.client->handshake()); // the client knows of it
    CHECK(s.client->read_range(s.target, { 900, 999 }, out));
    s.grace = false;
    for (int i = 0; i < 3; ++i)
    {
        const auto over = s.client->read_range(s.target, { 900, 999 }, out);
        REQUIRE_FALSE(over);
        CHECK(over.error().code() == Code::maintenance);
    }
    CHECK(s.asked("/files/") == 3);
}

TEST_CASE("client: a pairing waits, and its polls take their pace again")
{
    Shelf s;
    Pairing pairing;
    pairing.code.poll = "/api/lantern/v1/pairing/p_1";
    s.begin();
    auto polled = s.client->poll_pairing(pairing);
    REQUIRE(polled);
    CHECK(*polled == PollState::waiting);
    CHECK(pairing.wait == 600);
    s.maintenance.at += 600s;
    s.end();
    s.transport.respond = [&](const Recorded& r)
    {
        Answer a = s.answer(r);
        if (r.url.contains("/pairing/"))
            a.status = 202;
        return a;
    };
    polled = s.client->poll_pairing(pairing);
    REQUIRE(polled);
    CHECK(*polled == PollState::waiting);
    CHECK(pairing.wait == 5);
}
