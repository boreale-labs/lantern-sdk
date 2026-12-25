// The line for a server's files, on the server's side (include/lantern/file_line.hpp; SPEC.md § 25): what the
// application's line is asked, and what is said of it. The core is called in memory with a clock that stands
// still.
#include <doctest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <lantern/lantern.hpp>

#include "../../examples/demo_line.hpp"

using namespace lantern;

namespace
{

constexpr std::string_view base    = "/api/lantern/v1";
constexpr std::string_view hello   = "/.well-known/lantern";
constexpr std::string_view mira    = "et_owner-0123456789abcdef0123456789abcde";
constexpr std::string_view noor    = "et_reader-0123456789abcdef0123456789ab";
constexpr std::string_view game    = "0100AB1200010000";
constexpr std::string_view busy    = "busy";
constexpr std::string_view no_line = "none";

class CountingRandom final : public RandomSource
{
  public:
    Result<void> fill(std::span<std::uint8_t> out) override
    {
        for (std::uint8_t& byte : out)
            byte = static_cast<std::uint8_t>(++counter_ * 37U);
        return {};
    }

  private:
    std::uint32_t counter_ = 0;
};

class FixedClock final : public Clock
{
  public:
    std::int64_t unix_seconds() override { return 1'798'100'000; }
};

class Told final : public PaceTeller
{
  public:
    PaceTold given;
    PaceTold pace(const PaceQuery& /*query*/) override { return given; }
};

struct Said
{
    ServerResponse response;
    std::string body;

    [[nodiscard]] int status() const { return response.status; }
    [[nodiscard]] std::string header(std::string_view name) const
    {
        return std::string(response.headers.get(name).value_or(no_line));
    }
    [[nodiscard]] bool has(std::string_view part) const { return body.contains(part); }
    // The member `queue` of a problem.
    [[nodiscard]] std::string queue() const
    {
        const std::size_t at = body.find("\"queue\":{");
        REQUIRE(at != std::string::npos);
        return body.substr(at + 8, body.find('}', at) - at - 7);
    }
};

// The first string under `key` in a JSON text written without spaces.
std::string text_of(std::string_view json, std::string_view key)
{
    const std::string needle = "\"" + std::string(key) + "\":\"";
    const std::size_t at     = json.find(needle);
    REQUIRE(at != std::string_view::npos);
    const std::size_t from = at + needle.size();
    return std::string(json.substr(from, json.find('"', from) - from));
}

using Headers = std::vector<Header>;
constexpr Header can_wait_header { "Lantern-Queue", "?1" };

// A server whose line has one turn, which somebody else holds, and two passes.
struct Rig
{
    MemoryLibrary library { "/api/lantern" };
    CountingRandom random;
    FixedClock clock;
    MemoryAccountStore store;
    Told pace;
    demo::Line line { 1, 2, clock };
    std::optional<Server> server;
    std::string file;

    explicit Rig(bool require_auth = true)
    {
        constexpr std::array<std::string_view, 1> scopes { "library" };
        for (const auto& [token, name] : { std::pair { mira, "mira" }, std::pair { noor, "noor" } })
        {
            REQUIRE(store.add_account(name, scopes, false, 0));
            REQUIRE(store.add_token(token, name, "Console", scopes, std::nullopt, 0));
        }
        AppDraft draft;
        draft.platform = "switch";
        draft.title_id = game;
        draft.app_id   = game;
        draft.type     = "base";
        draft.name     = "Tidewater Trail";
        draft.format   = "nsp";
        REQUIRE(library.add_app(draft, std::vector<std::byte>(3000, std::byte { 7 })));
        ServerOptions options;
        options.uid          = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
        options.name         = "Test shelf";
        options.accounts     = &store;
        options.require_auth = require_auth;
        options.events       = true;
        options.pace         = &pace;
        options.line         = &line;
        auto made            = Server::create(library, options, random, clock);
        REQUIRE(made);
        server.emplace(std::move(*made));
        line.joins(*server);
        line.hold();
        file = text_of(ask("GET", "/apps").body, "file");
    }

    [[nodiscard]] Said ask(std::string_view method, std::string_view route, std::string_view token = noor,
        Headers headers = {}, std::string_view remote = "192.0.2.7") const
    {
        const std::string target = route.starts_with("/.") || route.starts_with("/api/")
            ? std::string(route)
            : std::string(base) + std::string(route);
        const auto parsed        = parse_target(target);
        REQUIRE(parsed);
        std::vector<QueryParam> query;
        for (const auto& [name, value] : parsed->query)
            query.push_back({ name, value });
        const std::string bearer = "Bearer " + std::string(token);
        if (!token.empty())
            headers.push_back({ "Authorization", bearer });
        ServerRequest request;
        request.method  = method;
        request.path    = parsed->path;
        request.query   = query;
        request.headers = headers;
        request.scheme  = "https";
        request.target  = target;
        request.remote  = remote;
        Said said;
        said.response = server->handle(request);
        said.body     = std::string(said.response.body);
        return said;
    }

    // The file, for a client that can wait.
    [[nodiscard]] Said waits(std::string_view token) const
    {
        return ask("GET", file, token, { can_wait_header });
    }
};

// A line that places as the test says.
class Fake final : public FileLine
{
  public:
    std::function<Result<std::optional<QueuePlace>>()> says;
    std::vector<std::array<std::string, 4>> seen;

    Result<std::optional<QueuePlace>> place(
        const LineCaller& /*caller*/, const LineFile& /*file*/, const Allocator& /*allocator*/) override
    {
        return says();
    }
    Result<QueuePlace> look(const LineCaller& caller, const Allocator& /*allocator*/) override
    {
        seen.push_back({ std::string(caller.key), std::string(caller.account), std::string(caller.device_id),
            std::string(caller.address) });
        return state(place_free);
    }
    Result<void> leave(const LineCaller& /*caller*/) override
    {
        return fail(Category::storage, "the line is lost");
    }
    Result<std::optional<QueuePlace>> use_pass(
        const LineCaller& /*caller*/, const Allocator& /*allocator*/) override
    {
        return state("elsewhere");
    }

    static QueuePlace state(std::string_view word)
    {
        QueuePlace place;
        place.state = word;
        return place;
    }
};

} // namespace

TEST_CASE("Server line: who waits is told its place (L-25.1-2, L-25.3-1)")
{
    Rig rig;
    CHECK(rig.ask("GET", hello).has("\"queue\":1"));
    const Said said = rig.waits(noor);
    CHECK(said.status() == 503);
    CHECK(said.has(R"("code":"queued")"));
    CHECK(said.has(R"("type":"https://lantern.boreale.dev/errors/queued")"));
    CHECK(said.queue() == R"({"state":"waiting","position":1,"retry":10,"keep":900,"passes":2})");
    CHECK(said.header("Retry-After") == "10");
    CHECK(said.header("Lantern-Pace") == busy);
    CHECK(said.header("Cache-Control") == "no-store");
    CHECK(rig.waits(mira).has("\"position\":2"));
    CHECK(rig.waits(noor).has("\"position\":1"));
    rig.line.free();
    CHECK(rig.waits(noor).status() == 200);
    CHECK(rig.waits(mira).status() == 503);
}

TEST_CASE("Server line: only the bytes of a file wait (L-25.1-1, L-25.1-4)")
{
    Rig rig;
    CHECK(rig.ask("GET", "/apps", noor, { can_wait_header }).status() == 200);
    CHECK(rig.ask("HEAD", rig.file, noor, { can_wait_header }).status() == 200);
    CHECK(rig.ask("GET", "/files/f_none", noor, { can_wait_header }).status() == 404);
    CHECK(rig.ask("GET", rig.file, {}, { can_wait_header }).status() == 401);
    CHECK(rig.ask("GET", rig.file, noor, { can_wait_header, { "If-None-Match", "*" } }).status() == 304);
    CHECK(rig.ask("GET", rig.file, noor, { can_wait_header, { "Range", "bytes=900000-" } }).status() == 416);
    REQUIRE(rig.server->plan_maintenance({}));
    CHECK(rig.waits(noor).has(R"("code":"maintenance")"));
    CHECK(rig.line.asked().empty());
    CHECK(rig.line.places() == 0);
}

TEST_CASE("Server line: a client that cannot wait gets its bytes (L-25.1-3, L-25.1-5)")
{
    Rig rig;
    const Header range { "Range", "bytes=0-99" };
    for (const Headers& headers : { Headers { range }, Headers { range, { "Lantern-Queue", "?0" } } })
    {
        const Said said = rig.ask("GET", rig.file, noor, headers);
        CHECK(said.status() == 206);
        CHECK(said.header("Lantern-Pace") == busy);
    }
    const auto asked = rig.line.asked().back();
    CHECK(asked.sha256
        == Sha256::of(std::span<const std::byte>(std::vector<std::byte>(3000, std::byte { 7 }))));
    CHECK(asked.size == 3000);
    CHECK(asked.length == 100);
    CHECK_FALSE(asked.can_wait);
    CHECK(rig.line.places() == 1); // it took its place
    // What the application says goes first
    rig.pace.given.pace = Pace { PaceWord::limited, PaceOn::account, 60U };
    CHECK(rig.ask("GET", rig.file).header("Lantern-Pace").starts_with("limited"));
    rig.pace.given.pace.reset();
    rig.line.free();
    CHECK(rig.ask("GET", rig.file).header("Lantern-Pace") == no_line);
}

TEST_CASE("Server line: what says that a client can wait (L-25.1-3)")
{
    for (const std::string_view yes : { "?1", " ?1 ", "?1;a=2", "?1 ;a", "?1;" })
        CHECK_MESSAGE(can_wait(yes), yes);
    for (const std::string_view no : { "", "?0", "1", "?1a", "?1, ?1", "true",
             "?1;\n"
             "a",
             "?" })
        CHECK_MESSAGE(!can_wait(no), no);
}

TEST_CASE("Server line: who the line knows a caller by")
{
    Rig rig(false);
    Fake fake;
    rig.server->set_line(&fake);
    for (const std::string_view token : { noor, mira, std::string_view {}, std::string_view {} })
        CHECK(rig.ask("GET", "/queue", token).status() == 200);
    CHECK(rig.ask("GET", "/queue", {}, {}, "198.51.100.9").status() == 200);
    REQUIRE(fake.seen.size() == 5);
    CHECK(fake.seen[0][1] == "noor");
    CHECK(fake.seen[1][1] == "mira");
    CHECK(fake.seen[0][0] == "d:" + fake.seen[0][2]);
    CHECK(fake.seen[0][0] != fake.seen[1][0]);
    CHECK(fake.seen[2][1].empty());
    CHECK(fake.seen[2][2].empty());
    CHECK(fake.seen[2][0].starts_with("h:"));
    CHECK(fake.seen[2][0].size() == 34);
    CHECK(fake.seen[2][0] == fake.seen[3][0]);
    CHECK(fake.seen[2][0] != fake.seen[4][0]);
    CHECK(fake.seen[2][3] == "192.0.2.7");
}

TEST_CASE("Server line: where a device stands (L-25.2-1, L-25.2-2, L-25.2-3, L-25.2-4)")
{
    Rig rig;
    const Said said = rig.ask("GET", "/queue");
    CHECK(said.header("Cache-Control") == "no-store");
    CHECK(said.header("ETag") == no_line);
    CHECK(said.body == R"({"schema":1,"state":"full","position":1,"passes":2})");
    CHECK(rig.line.places() == 0); // it takes none
    CHECK(rig.waits(noor).status() == 503);
    CHECK(rig.ask("GET", "/queue").has(R"("state":"waiting","position":1,"retry":10,"keep":900)"));
    const Said head = rig.ask("HEAD", "/queue");
    CHECK(head.status() == 200);
    CHECK(head.body.empty());
    rig.line.free();
    CHECK(rig.ask("GET", "/queue").has(R"("state":"turn")"));
    for (int i = 0; i < 2; ++i) // with or without a place
    {
        const Said left = rig.ask("DELETE", "/queue");
        CHECK(left.status() == 204);
        CHECK(left.header("Cache-Control") == "no-store");
    }
    CHECK(rig.ask("GET", "/queue").has(R"("state":"free")"));
    CHECK(rig.ask("POST", "/queue").status() == 405);
    CHECK(rig.ask("GET", "/queue", {}).status() == 401);
}

TEST_CASE("Server line: a pass asked for twice costs one (L-25.4-1, L-25.4-2, L-25.4-5)")
{
    Rig rig;
    const Said none = rig.ask("PUT", "/queue/pass");
    CHECK(none.status() == 409);
    CHECK(none.has(R"("code":"conflict")"));
    CHECK(rig.waits(mira).status() == 503);
    CHECK(rig.waits(noor).status() == 503);
    for (int i = 0; i < 2; ++i)
    {
        const Said said = rig.ask("PUT", "/queue/pass");
        CHECK(said.status() == 200);
        CHECK(said.has(R"("position":1)"));
        CHECK(said.has(R"("priority":true,"passes":1)"));
    }
    const Said other = rig.ask("GET", "/queue", mira);
    CHECK(other.has(R"("position":2)"));
    CHECK_FALSE(other.has("priority")); // it is not told why
    CHECK(rig.ask("GET", "/queue/pass").status() == 405);
}

TEST_CASE("Server line: a server without one")
{
    Rig rig;
    CHECK(rig.server->line() == &rig.line);
    rig.server->set_line(nullptr);
    CHECK(rig.ask("GET", hello).has("\"queue\":0"));
    CHECK(rig.ask("GET", "/queue").status() == 404);
    CHECK(rig.ask("DELETE", "/queue").status() == 404);
    CHECK(rig.ask("PUT", "/queue/pass").status() == 404);
    CHECK(rig.waits(noor).status() == 200);
}

TEST_CASE("Server line: a line that fails costs nobody its file")
{
    Rig rig;
    Fake fake;
    rig.server->set_line(&fake);
    fake.says = [] { return fail(Category::storage, "the line is lost"); };
    CHECK(rig.waits(noor).status() == 200);
    fake.says = [] { return Fake::state("elsewhere"); };
    CHECK(rig.waits(noor).status() == 200);
    fake.says = [] { return Fake::state(place_turn); };
    CHECK(rig.waits(noor).status() == 200);
    fake.says = []
    {
        Error later = Error::from_status(429);
        later.set_detail("Later.");
        later.set_retry_after(30);
        return std::unexpected(later);
    };
    const Said later = rig.waits(noor);
    CHECK(later.status() == 429);
    CHECK(later.has(R"("code":"slow_down","detail":"Later.")"));
    CHECK(later.header("Retry-After") == "30");
    CHECK(rig.ask("DELETE", "/queue").status() == 500);
    CHECK(rig.ask("PUT", "/queue/pass").status() == 500);
}

// What a line says wrong is left out, or put within its bounds
TEST_CASE("Server line: what is said is within its bounds (L-25.1-2)")
{
    Rig rig;
    Fake fake;
    rig.server->set_line(&fake);
    QueuePlace told = Fake::state(place_waiting);
    fake.says       = [&] { return told; };
    CHECK(rig.waits(noor).queue() == R"({"state":"waiting","retry":60,"keep":120})");
    told.retry    = 5;
    told.keep     = 20;
    told.position = 0;
    told.wait     = 604'801;
    CHECK(rig.waits(noor).queue() == R"({"state":"waiting","retry":5,"keep":60})");
    told       = Fake::state(place_waiting);
    told.retry = 300;
    told.keep  = 100;
    CHECK(rig.waits(noor).queue() == R"({"state":"waiting","retry":300,"keep":600})");
}

TEST_CASE("Server line: a turn is told to its device alone (L-25.2-5)")
{
    Rig rig;
    CHECK(rig.waits(noor).status() == 503);
    // The place among the events that a new stream begins with
    String ready;
    const Said stream = rig.ask("GET", "/events");
    REQUIRE(stream.response.stream);
    CHECK(stream.response.stream->step(0, ready));
    const std::size_t id = ready.find("id: ") + 4;
    const std::string since(std::string_view(ready).substr(id, ready.find('\n', id) - id));
    rig.line.free();
    const std::string asked = "/changes?wait=0&since=" + since;
    const Said mine         = rig.ask("GET", asked);
    CHECK(mine.has(R"("event":"turn","data":{"schema":1,"hold":60})"));
    CHECK_FALSE(mine.has("d:"));
    CHECK_FALSE(rig.ask("GET", asked, mira).has("turn"));
    for (const std::uint32_t hold : { 9U, 601U })
        CHECK_FALSE(rig.server->turn_came("d:any", hold));
    // and on a stream
    const auto heard = [&](std::string_view token)
    {
        const Said said = rig.ask("GET", "/events?since=" + since, token);
        REQUIRE(said.response.stream);
        String out;
        CHECK(said.response.stream->step(0, out));
        return std::string(out);
    };
    CHECK(heard(noor).contains("event: turn\ndata: {\"schema\":1,\"hold\":60}\n\n"));
    CHECK_FALSE(heard(noor).contains("\"d:"));
    CHECK_FALSE(heard(mira).contains("event: turn"));
}
