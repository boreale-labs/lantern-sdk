// The line for a server's files (SPEC.md § 25): vectors/queue.json, and what
// the client does of its place.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "support.hpp"

using namespace lantern;
using namespace std::chrono_literals;
using lantern::test::Answer;
using lantern::test::FakeTransport;
using lantern::test::Queued;
using lantern::test::raw_member;
using lantern::test::Recorded;
using lantern::test::spec_file;
using lantern::test::TestLine;

namespace
{

const json::Document& vectors()
{
    static const std::string text = spec_file("vectors/queue.json");
    static const auto parsed      = json::parse(text);
    REQUIRE(parsed);
    return *parsed;
}

std::string_view text_of(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    return found == nullptr || !found->is_string() ? std::string_view {} : found->text();
}

std::optional<std::uint64_t> number_of(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    return found == nullptr || !found->is_number() ? std::nullopt : found->to_u64();
}

std::string queued_problem(const std::string& place)
{
    return R"({"schema":1,"type":"https://lantern.boreale.dev/errors/queued","title":"Waiting for its turn",)"
           R"("status":503,"code":"queued")"
        + (place.empty() ? "" : R"(,"queue":)" + place) + "}";
}

struct Shelf
{
    std::string file = std::string(1000, 'x');
    DownloadTarget target { "/api/lantern/v1/files/f_1", 1000, Sha256::of(std::string_view(file)) };
    FakeTransport transport;
    TestLine line;
    Queued watch { line };
    std::string place; // where the device stands; empty: it is served
    std::string queue_body; // what /queue answers instead
    std::uint16_t queue_status = 0;
    bool offers                = true;
    bool down                  = false;
    std::size_t cut            = std::string::npos; // the file's answer
    std::optional<Client> client;

    Shelf(const Shelf&)            = delete;
    Shelf& operator=(const Shelf&) = delete;

    explicit Shelf(bool lined = true)
    {
        transport.respond = [this](const Recorded& r) { return answer(r); };
        client.emplace(make(lined));
        REQUIRE(client->handshake());
        transport.requests.clear();
    }

    Client make(bool lined)
    {
        ClientConfig config;
        config.origin     = "https://shelf.example.org";
        config.user_agent = "LanternTests/1.0";
        config.platform   = "switch";
        config.pace       = &watch;
        config.line       = lined ? &line : nullptr;
        auto made         = Client::create(transport, config);
        REQUIRE(made);
        return std::move(*made);
    }

    void full(int position = 4)
    {
        place = R"({"state":"waiting","position":)" + std::to_string(position)
            + R"(,"wait":360,"retry":30,"keep":900,"passes":2})";
    }

    Answer answer(const Recorded& r)
    {
        Answer a;
        if (r.url.ends_with("/.well-known/lantern"))
        {
            a.body = R"({"schema":1,"uid":"3f6c1a52-8d0e-4b7a-9c21-5e4d7a1b2c3d","name":"Harbour shelf",)"
                     R"("base":"/api/lantern","versions":[1],"platforms":["switch"],)"
                     R"("account":{"state":"active","scopes":["library"],"bound":false},)"
                     R"("features":{"library":1,"changes":1,"events":1,"queue":)"
                + std::string(offers ? "1" : "0") + R"(},"auth":{"bearer_only":true,"skew":300}})";
            return a;
        }
        if (down)
        {
            a.status = 502;
            return a;
        }
        if (r.url.ends_with("/queue") || r.url.ends_with("/queue/pass"))
        {
            if (r.method == "DELETE")
            {
                a.status = 204;
                return a;
            }
            a.status = queue_status != 0 ? queue_status : std::uint16_t { 200 };
            a.body   = !queue_body.empty() ? queue_body
                  : place.empty()          ? R"({"schema":1,"state":"turn"})"
                                           : R"({"schema":1,)" + place.substr(1);
            return a;
        }
        if (r.url.contains("/files/"))
        {
            if (!place.empty() && r.header("Lantern-Queue") != nullptr)
            {
                a.status = 503;
                a.headers.emplace_back("Retry-After", "30");
                a.body = queued_problem(place);
                return a;
            }
            const std::string* range = r.header("Range");
            const auto from = static_cast<std::size_t>(range == nullptr ? 0 : std::stoull(range->substr(6)));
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
            ? R"({"schema":1,"added":[],"removed":[],"since":"c2","events":[{"id":"c2","event":"turn","data":)"
              R"({"schema":1,"hold":60}}]})"
            : R"({"schema":1,"items":[],"next":null})";
        return a;
    }

    [[nodiscard]] std::size_t asked(std::string_view what) const
    {
        return static_cast<std::size_t>(std::ranges::count_if(
            transport.requests, [&](const Recorded& r) { return r.url.contains(what); }));
    }
};

} // namespace

TEST_CASE("line: what a client reads of its place (L-25.5-5)")
{
    std::size_t read = 0;
    for (const json::Value& v : vectors().root().find("cases")->items())
    {
        const std::string name(text_of(v, "name"));
        CAPTURE(name);
        const std::string written = raw_member("vectors/queue.json", name, "queue");
        const auto problem        = read_problem(queued_problem(written.find("null") < 3 ? "" : written));
        REQUIRE(problem);
        REQUIRE(*problem);
        const auto& said = (**problem).queue;
        std::optional<QueuePlace> got;
        if (v.find("retry_after") != nullptr)
            got = read_refused_place(
                said, static_cast<std::uint32_t>(number_of(v, "retry_after").value_or(0)));
        else if (said)
            got = read_place(*said);
        const json::Value& want = *v.find("reads");
        REQUIRE(got.has_value() == want.is_object());
        if (!got)
            continue;
        ++read;
        CHECK(got->state == text_of(want, "state"));
        CHECK(got->position == number_of(want, "position"));
        CHECK(got->wait == number_of(want, "wait"));
        CHECK(got->retry == number_of(want, "retry"));
        CHECK(got->keep == number_of(want, "keep"));
        CHECK(got->passes == number_of(want, "passes"));
        const json::Value* priority = want.find("priority");
        CHECK(got->priority == (priority == nullptr ? std::nullopt : std::optional(priority->boolean())));
    }
    CHECK(read > 20);
}

TEST_CASE("line: when a client may ask (L-25.5-2)")
{
    for (const json::Value& v : vectors().root().find("ask")->items())
    {
        const std::string name(text_of(v, "name"));
        CAPTURE(name);
        std::optional<QueuePlace> place;
        if (const json::Value* said = v.find("queue"); said->is_object())
        {
            place.emplace();
            place->state = text_of(*said, "state");
            place->retry = number_of(*said, "retry");
        }
        CHECK(may_take(place, std::chrono::seconds(*number_of(v, "waited")), v.find("told")->boolean())
            == v.find("may")->boolean());
    }
}

TEST_CASE("client: a file waits for its turn, however long, and goes on by itself (L-25.5-1, L-25.5-4)")
{
    Shelf s;
    MemorySink sink(2000);
    DownloadState state;
    s.cut = 700;
    REQUIRE_FALSE(s.client->download(s.target, state, sink));
    CHECK(state.received == 700);
    s.cut = std::string::npos;
    s.full();
    s.transport.requests.clear();
    SUBCASE("asked after `retry`, never sooner")
    {
        s.watch.each = [&]
        {
            if (s.watch.waited >= 2h)
                s.place.clear();
            else if (s.watch.waited >= 1h)
                s.full(1);
        };
        REQUIRE(s.client->download(s.target, state, sink));
        CHECK(sink.text() == s.file);
        CHECK(s.watch.waited >= 2h); // longest_wait is ten minutes
        CHECK(s.watch.waited <= 2h + 30s);
        CHECK(s.watch.positions.front() == 4);
        CHECK(s.watch.positions.back() == 1);
        CHECK(s.asked("/files/") == 2); // the refusal, then the rest
        CHECK(s.asked("/queue") == 240);
        CHECK(*s.transport.requests.back().header("Range") == "bytes=700-");
        CHECK(*s.transport.requests.back().header("Lantern-Queue") == "?1");
        CHECK_FALSE(s.line.place());
    }
    SUBCASE("a server that does not answer meanwhile")
    {
        s.watch.each = [&]
        {
            s.down = s.watch.waited > 10min && s.watch.waited < 40min;
            if (s.watch.waited >= 45min)
                s.place.clear();
        };
        REQUIRE(s.client->download(s.target, state, sink));
        CHECK(sink.text() == s.file);
        CHECK(s.watch.waited <= 47min);
        CHECK(s.asked("/queue") < 90); // a minute apart while it is off
    }
    SUBCASE("the event `turn` ends the wait at once")
    {
        s.watch.each = [&]
        {
            if (s.watch.waited != 10s)
                return;
            s.place.clear();
            static_cast<void>(s.client->wait_changes("c1", 0));
        };
        Client other = s.make(true);
        REQUIRE(other.handshake());
        REQUIRE(other.download(s.target, state, sink));
        CHECK(s.watch.waited == 10s);
        CHECK(s.asked("/queue") == 0);
    }
    SUBCASE("a server that does not say")
    {
        s.watch.each = [&]
        {
            if (s.watch.waited >= 65s)
                s.place.clear();
        };
        SUBCASE("since it has no route for it")
        {
            s.queue_status = 404;
        }
        SUBCASE("in a way that can be read")
        {
            s.queue_body = R"({"schema":1,"state":"paused"})";
        }
        SUBCASE("since it offers no line")
        {
            s.offers = false;
            REQUIRE(s.client->handshake());
            s.transport.requests.clear();
        }
        REQUIRE(s.client->download(s.target, state, sink));
        CHECK(sink.text() == s.file);
        CHECK(s.asked("/files/") == 4); // every 30 seconds
    }
}

TEST_CASE("client: a file given up gives its place back (L-25.5-6)")
{
    Shelf s;
    s.full();
    MemorySink sink(2000);
    DownloadState state;
    SUBCASE("by what the app says of the place")
    {
        s.watch.waits      = false;
        const auto stopped = s.client->download(s.target, state, sink);
        REQUIRE_FALSE(stopped);
        CHECK(stopped.error().code() == Code::queued);
        CHECK(stopped.error().status() == 503);
        CHECK(stopped.error().retry_after() == 30);
        CHECK(s.watch.waited == 0s);
    }
    SUBCASE("during a pause")
    {
        s.watch.goes_on    = false;
        const auto stopped = s.client->download(s.target, state, sink);
        REQUIRE_FALSE(stopped);
        CHECK(stopped.error().category() == Category::usage);
    }
    CHECK(s.asked("/files/") == 1);
    CHECK(s.transport.requests.back().method == "DELETE");
    CHECK(s.transport.requests.back().url.ends_with("/v1/queue"));
    CHECK_FALSE(s.line.place());
}

TEST_CASE("client: a file stopped by another thread keeps its place")
{
    Shelf s;
    s.full();
    MemorySink sink(2000);
    DownloadState state;
    std::atomic<bool> stop { false };
    s.watch.each = [&] { stop = s.watch.waited >= 5s; };
    SUBCASE("told so between two pauses") { }
    SUBCASE("or by the end of one")
    {
        s.watch.goes_on = false;
        s.watch.each    = [&] { stop = true; };
    }
    const auto stopped = s.client->download(s.target, state, sink, &stop);
    REQUIRE_FALSE(stopped);
    CHECK(stopped.error().category() == Category::usage);
    CHECK(s.transport.requests.back().method == "GET");
    CHECK(s.line.place());
}

TEST_CASE("client: without a line the server is not told, and the bytes come slowly (L-25.1-5)")
{
    Shelf s(false);
    s.full();
    MemorySink sink(2000);
    DownloadState state;
    REQUIRE(s.client->download(s.target, state, sink));
    CHECK(sink.text() == s.file);
    CHECK(s.transport.requests.front().header("Lantern-Queue") == nullptr);
    CHECK(s.watch.waited == 0s);
}

TEST_CASE("client: only the bytes of a file wait (L-25.1-1)")
{
    Shelf s;
    s.full();
    REQUIRE(s.client->apps());
    CHECK(s.transport.requests.back().header("Lantern-Queue") == nullptr);
    CheatSet set;
    set.id     = "c_1";
    set.size   = 1000;
    set.sha256 = s.target.sha256;
    static_cast<void>(s.client->cheat_text(set));
    CHECK(s.transport.requests.back().header("Lantern-Queue") == nullptr);
    s.target.url = "/api/lantern/v1/saves/s_1/content";
    std::array<std::byte, 100> out {};
    static_cast<void>(s.client->read_range(s.target, { 900, 999 }, out));
    CHECK(s.transport.requests.back().header("Lantern-Queue") == nullptr);
}

TEST_CASE("client: a range waits for its turn as a file does (25.5)")
{
    Shelf s;
    std::array<std::byte, 100> out {};
    SUBCASE("and comes by itself")
    {
        s.full();
        s.watch.each = [&]
        {
            if (s.watch.waited >= 1h)
                s.place.clear();
        };
        REQUIRE(s.client->read_range(s.target, { 900, 999 }, out));
        CHECK(static_cast<char>(out.front()) == 'x');
        CHECK(s.watch.waited >= 1h);
        CHECK(s.watch.waited <= 1h + 30s);
        CHECK(s.watch.positions.front() == 4);
        CHECK(s.asked("/files/") == 2);
        CHECK(s.transport.requests.back().header("Lantern-Queue") != nullptr);
        CHECK_FALSE(s.line.place());
    }
    SUBCASE("or is given up, and the place given back")
    {
        s.full();
        s.watch.waits  = false;
        const auto got = s.client->read_range(s.target, { 900, 999 }, out);
        REQUIRE_FALSE(got);
        CHECK(got.error().code() == Code::queued);
        CHECK(s.transport.requests.back().method == "DELETE");
        CHECK_FALSE(s.line.place());
    }
    SUBCASE("or is stopped, and the place kept")
    {
        s.full();
        std::atomic<bool> stop { false };
        s.watch.each   = [&] { stop = s.watch.waited >= 5s; };
        const auto got = s.client->read_range(s.target, { 900, 999 }, out, &stop);
        REQUIRE_FALSE(got);
        CHECK(got.error().category() == Category::usage);
        CHECK(s.asked("/files/") == 1);
        CHECK(s.transport.requests.back().method == "GET");
        CHECK(s.line.place());
    }
    SUBCASE("without a line, it is asked for as before")
    {
        Client plain = s.make(false);
        REQUIRE(plain.handshake());
        s.full();
        CHECK(plain.read_range(s.target, { 900, 999 }, out));
        CHECK(s.transport.requests.back().header("Lantern-Queue") == nullptr);
        CHECK(s.watch.waited == 0s);
    }
}

TEST_CASE("client: where a device stands, and its passes (25.2, 25.4)")
{
    Shelf s;
    s.queue_body    = R"({"schema":1,"state":"full","position":12,"wait":1500,"passes":2})";
    const auto full = s.client->queue_place();
    REQUIRE(full);
    REQUIRE(*full);
    CHECK((*full)->state == place_full);
    CHECK((*full)->position == 12);
    CHECK(s.line.place());

    s.queue_body
        = R"({"schema":1,"state":"waiting","position":1,"retry":10,"keep":900,"priority":true,"passes":1})";
    const auto used = s.client->use_queue_pass();
    REQUIRE(used);
    REQUIRE(*used);
    CHECK((*used)->priority == true);
    CHECK((*used)->passes == 1);
    CHECK(s.transport.requests.back().method == "PUT");
    CHECK(s.transport.requests.back().url.ends_with("/v1/queue/pass"));

    s.queue_body       = R"({"schema":1,"status":409,"code":"conflict"})";
    s.queue_status     = 409;
    const auto refused = s.client->use_queue_pass();
    REQUIRE_FALSE(refused);
    CHECK(refused.error().code() == Code::conflict);
    CHECK(s.line.place()); // still where it was
    REQUIRE(s.client->leave_queue());
    CHECK_FALSE(s.line.place());

    s.offers = false;
    REQUIRE(s.client->handshake());
    const auto none = s.client->queue_place();
    REQUIRE_FALSE(none);
    CHECK(none.error().category() == Category::unsupported);
}

TEST_CASE("client: one asks for all that wait (L-25.5-3)")
{
    Shelf s;
    Client second = s.make(true);
    REQUIRE(second.handshake());
    s.full();
    MemorySink sink(2000);
    MemorySink other(2000);
    DownloadState state;
    DownloadState another;
    s.transport.requests.clear();
    // The second begins while the first waits, on the same thread: it ends first
    bool begun   = false;
    s.watch.each = [&]
    {
        if (!begun && s.watch.waited >= 45s)
        {
            begun = true;
            CHECK(second.download(s.target, another, other));
        }
        if (s.watch.waited >= 5min)
            s.place.clear();
    };
    REQUIRE(s.client->download(s.target, state, sink));
    CHECK(sink.text() == s.file);
    CHECK(other.text() == s.file);
    CHECK(s.asked("/queue") <= 11);
    CHECK(s.asked("/files/") == 3); // the refusal, then each
}

TEST_CASE("client: another client of the device leaves the place, another device does not have it (25.5)")
{
    Shelf s;
    s.full();
    REQUIRE(s.client->set_bearer_token("lt_lea-0123456789"));
    REQUIRE(s.client->queue_place());
    REQUIRE(s.line.place());
    // One more on the same line, with the same access: nothing changed for the server
    Client second = s.make(true);
    REQUIRE(second.handshake());
    REQUIRE(second.set_bearer_token("lt_lea-0123456789"));
    CHECK(s.line.place());
    REQUIRE(second.set_bearer_token("lt_lea-0123456789"));
    CHECK(s.line.place());
    REQUIRE(second.set_bearer_token("lt_max-0123456789"));
    CHECK_FALSE(s.line.place());
    REQUIRE(s.client->queue_place());
    REQUIRE(s.line.place());
    second.clear_bearer_token();
    CHECK_FALSE(s.line.place());
}
