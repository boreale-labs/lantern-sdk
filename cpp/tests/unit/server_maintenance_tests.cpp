// The server core's maintenance (include/lantern/server.hpp; SPEC.md § 4.4): what it says, closes and lets
// end. The core is called in memory with a clock of the test's own, which the test moves: nothing here
// sleeps.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <lantern/lantern.hpp>

using namespace lantern;

namespace
{

constexpr std::string_view uid     = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
constexpr std::int64_t noon        = 1'798'100'000;
constexpr std::string_view base    = "/api/lantern/v1";
constexpr std::string_view hello   = "/.well-known/lantern";
constexpr std::string_view owner   = "et_owner-0123456789abcdef0123456789abcde";
constexpr std::string_view reader  = "et_reader-0123456789abcdef0123456789ab";
constexpr std::string_view unknown = "et_unknown-0123456789abcdef0123456789a";
constexpr std::string_view game    = "0100AA0000010000";

class CountingRandom final : public RandomSource
{
  public:
    Result<void> fill(std::span<std::uint8_t> out) override
    {
        for (std::size_t at = 0; at < out.size(); at += 32)
        {
            const std::string seed = "maintenance-test-random:" + std::to_string(counter_++);
            const Digest block     = Sha256::of(std::string_view(seed));
            for (std::size_t i = 0; i < 32 && at + i < out.size(); ++i)
                out[at + i] = block[i];
        }
        return {};
    }

  private:
    std::uint64_t counter_ = 0;
};

class FakeClock final : public Clock
{
  public:
    std::int64_t now = noon;
    std::int64_t unix_seconds() override { return now; }
};

class Ears final : public MaintenanceObserver
{
  public:
    void maintenance(bool active, std::uint32_t spread) override { heard.emplace_back(active, spread); }
    std::vector<std::pair<bool, std::uint32_t>> heard;
};

// The answer to a request, read.
struct Said
{
    ServerResponse response;
    std::string body;

    [[nodiscard]] int status() const { return response.status; }
    [[nodiscard]] std::string header(std::string_view name) const
    {
        return std::string(response.headers.get(name).value_or(std::string_view {}));
    }
    // The text of the member `maintenance`, whose members are flat but for `open`; empty without one.
    [[nodiscard]] std::string maintenance() const
    {
        const std::size_t at = body.find("\"maintenance\":{");
        if (at == std::string::npos)
            return {};
        const std::size_t from = body.find('{', at);
        return body.substr(from, body.find('}', from) - from + 1);
    }
    [[nodiscard]] std::uint64_t retry() const
    {
        const std::string said = maintenance();
        const std::size_t at   = said.find("\"retry\":");
        REQUIRE(at != std::string::npos);
        return std::stoull(said.substr(at + 8));
    }
    // It says that one is under way and when to come back, and nothing else (L-4.4-6).
    [[nodiscard]] bool little() const
    {
        const std::string said = maintenance();
        return said.starts_with(R"({"active":true,"retry":)") && std::ranges::count(said, ':') == 2;
    }
};

bool has(std::string_view text, std::string_view part)
{
    return text.contains(part);
}

// The first string under `key` in a JSON text written without spaces; empty when there is none.
std::string text_of(std::string_view json, std::string_view key)
{
    const std::string needle = "\"" + std::string(key) + "\":\"";
    const std::size_t at     = json.find(needle);
    if (at == std::string_view::npos)
        return {};
    const std::size_t from = at + needle.size();
    return std::string(json.substr(from, json.find('"', from) - from));
}

using Headers = std::vector<std::pair<std::string, std::string>>;

struct Rig
{
    MemoryLibrary library { "/api/lantern" };
    CountingRandom random;
    FakeClock clock;
    MemoryAccountStore store;
    MemoryRequestStore requests;
    MemorySaveStore saves;
    Ears ears;
    std::vector<std::byte> icon;
    ServerOptions options;
    std::optional<Server> server;

    Rig()
    {
        constexpr std::array<std::string_view, 5> all { "library", "saves", "requests", "admin", "account" };
        constexpr std::array<std::string_view, 3> some { "library", "saves", "requests" };
        REQUIRE(store.add_account("mira", all, false, noon));
        REQUIRE(store.add_account("noor", some, false, noon));
        REQUIRE(store.add_token(owner, "mira", "Console", all, std::nullopt, noon));
        REQUIRE(store.add_token(reader, "noor", "Console", some, std::nullopt, noon));
        REQUIRE(library.keep_journal());
        AppDraft draft;
        draft.platform     = "switch";
        draft.title_id     = game;
        draft.app_id       = game;
        draft.type         = "base";
        draft.version_code = 1;
        draft.name         = "Tidewater Trail";
        draft.format       = "nsp";
        REQUIRE(library.add_app(draft, std::vector<std::byte>(2000, std::byte { 7 })));
        options.uid                  = uid;
        options.name                 = "Test shelf";
        options.accounts             = &store;
        options.requests             = &requests;
        options.saves                = &saves;
        options.events               = true;
        options.require_auth         = true;
        options.maintenance_observer = &ears;
        remake();
    }

    void remake()
    {
        server.reset();
        auto made = Server::create(library, options, random, clock);
        REQUIRE(made);
        server.emplace(std::move(*made));
    }

    // `then` is given the request as the adapter would build it.
    template <typename Then>
    auto with(std::string_view method, std::string_view route, std::string_view token, Headers extra,
        Then then) const
    {
        const std::string target = route.starts_with("/.") || route.starts_with("/api/")
            ? std::string(route)
            : std::string(base) + std::string(route);
        if (!token.empty())
            extra.emplace_back("Authorization", "Bearer " + std::string(token));
        const auto parsed = parse_target(target);
        REQUIRE(parsed);
        std::vector<QueryParam> query;
        for (const auto& [name, value] : parsed->query)
            query.push_back({ name, value });
        std::vector<Header> headers;
        for (const auto& [name, value] : extra)
            headers.push_back({ name, value });
        ServerRequest request;
        request.method  = method;
        request.path    = parsed->path;
        request.query   = query;
        request.headers = headers;
        request.scheme  = "https";
        request.target  = target;
        request.remote  = "192.0.2.10";
        return then(request);
    }

    [[nodiscard]] Said ask(std::string_view route, std::string_view token = reader,
        const Headers& headers = {}, std::string_view method = "GET", std::uint64_t waited_ms = 0) const
    {
        Said said;
        said.response = with(method, route, token, headers,
            [&](ServerRequest& request)
            {
                request.resumed   = waited_ms != 0;
                request.waited_ms = waited_ms;
                return server->handle(request);
            });
        said.body     = std::string(said.response.body);
        return said;
    }

    [[nodiscard]] int range(
        std::string_view file, std::string_view range, std::string_view token = reader) const
    {
        return ask(file, token, { { "Range", std::string(range) } }).status();
    }

    [[nodiscard]] std::string file() const { return text_of(ask("/apps", owner).body, "file"); }
    [[nodiscard]] std::string since() const { return text_of(ask("/changes").body, "since"); }

    void plan(const PlannedMaintenance& planned = {}) const { REQUIRE(server->plan_maintenance(planned)); }
    void pass(std::int64_t seconds) { clock.now += seconds; }
};

PlannedMaintenance between(std::optional<std::int64_t> start, std::optional<std::int64_t> end = std::nullopt)
{
    PlannedMaintenance plan;
    plan.start = start;
    plan.end   = end;
    return plan;
}

Vector<MaintenanceText> words(std::initializer_list<std::pair<std::string_view, std::string_view>> given)
{
    Vector<MaintenanceText> out;
    for (const auto& [language, text] : given)
        out.push_back({ String(language), String(text) });
    return out;
}

std::string step(EventStream& stream, std::uint64_t now_ms, bool goes_on = true)
{
    String out;
    CHECK(stream.step(now_ms, out) == goes_on);
    return std::string(out);
}

constexpr std::string_view began
    = "event: maintenance\ndata: {\"active\":true,\"schema\":1,\"spread\":60}\n\n";
constexpr std::string_view none
    = "event: maintenance\ndata: {\"active\":false,\"schema\":1,\"spread\":60}\n\n";

} // namespace

TEST_CASE("Server maintenance: the handshake says it (L-4.4-2, L-4.4-11)")
{
    Rig rig;
    const std::string before = rig.ask(hello).body;
    CHECK_FALSE(has(before, "maintenance"));
    PlannedMaintenance plan = between(noon + 3600, noon + 7200);
    plan.texts              = words({ { "en", "A larger disk." }, { "fr", "Un disque plus grand." } });
    rig.plan(plan);
    const Said french = rig.ask(hello, reader, { { "Accept-Language", "fr" } });
    CHECK(french.maintenance()
        == R"({"active":false,"start":"2026-12-24T09:13:20Z","end":"2026-12-24T10:13:20Z","text":"Un disque plus grand."})");
    CHECK(text_of(french.body, "language") == "fr");
    CHECK(rig.ask("/apps").status() == 200);
    CHECK_FALSE(rig.server->in_maintenance());

    rig.pass(3600);
    const Said during = rig.ask(hello);
    CHECK(during.status() == 200);
    CHECK(has(during.maintenance(), R"("active":true)"));
    CHECK(has(during.maintenance(), R"("open":["events"])"));
    CHECK(has(during.maintenance(), R"("text":"A larger disk.")"));
    // The rest is what it was: the features and the limits do not move
    CHECK(during.body.substr(during.body.find("\"account\"")) == before.substr(before.find("\"account\"")));

    rig.pass(3600); // it ends by itself
    CHECK(rig.ask(hello).body == before);
    CHECK(rig.ask("/apps").status() == 200);
    CHECK_FALSE(rig.server->planned_maintenance());
}

TEST_CASE("Server maintenance: it closes families (L-4.4-3)")
{
    Rig rig;
    const std::string since = rig.since();
    PlannedMaintenance plan = between(std::nullopt, noon + 1200);
    plan.open               = Vector<String> { "requests", "requests" };
    plan.texts              = words({ { "en", "A larger disk." }, { "fr", "Un disque." } });
    rig.plan(plan);
    const Said said = rig.ask("/apps", reader, { { "Accept-Language", "fr-CA" } });
    CHECK(said.status() == 503);
    CHECK(text_of(said.body, "code") == "maintenance");
    CHECK(text_of(said.body, "title") == "Maintenance");
    CHECK(text_of(said.body, "detail") == "Un disque.");
    CHECK(text_of(said.body, "language") == "fr");
    CHECK(said.header("Content-Language") == "fr");
    CHECK(said.header("Retry-After") == std::to_string(said.retry()));
    CHECK(has(said.maintenance(), R"("open":["requests"])"));
    CHECK(rig.ask("/requests").status() == 200);
    CHECK(rig.ask("/saves").status() == 503);
    CHECK(rig.ask("/changes").status() == 503);
    CHECK(rig.ask("/changes?wait=0&since=" + since).status() == 503);
    CHECK(rig.ask("/account").status() == 503);
    CHECK(rig.ask("/account/devices/current", reader, {}, "DELETE").status() == 503);
    const Said pairing = rig.ask("/pairing", "", {}, "POST");
    CHECK(pairing.status() == 503);
    CHECK(pairing.little());
    CHECK(has(pairing.body, "This server is in maintenance; try again later."));
    rig.server->stop_maintenance();
    CHECK(rig.ask("/apps").status() == 200);
}

TEST_CASE("Server maintenance: it comes after the refusals (L-4.4-4)")
{
    const Rig rig;
    rig.plan();
    CHECK(rig.ask("/apps", "").status() == 401);
    CHECK(rig.ask("/apps", unknown).status() == 401);
    CHECK(rig.ask("/admin/users").status() == 403);
    CHECK(rig.ask("/holograms").status() == 404);
    CHECK(rig.ask("/files/f_none").status() == 404);
    CHECK(rig.ask("/apps", reader, {}, "DELETE").status() == 405);
}

TEST_CASE("Server maintenance: one of the accounts refuses nobody (L-4.4-5)")
{
    const Rig rig;
    PlannedMaintenance plan;
    plan.accounts = false;
    plan.text     = "The accounts are being restored.";
    rig.plan(plan);
    for (const std::string_view route :
        { hello, std::string_view("/apps"), std::string_view("/admin/users") })
    {
        for (const std::string_view token : { owner, reader, unknown })
        {
            const Said said = rig.ask(route, token);
            CHECK(said.status() == 503);
            CHECK(said.little());
        }
    }
    const Said nobody = rig.ask(hello, "");
    CHECK(nobody.status() == 200);
    CHECK(nobody.little());
    rig.server->stop_maintenance();
    CHECK(rig.ask("/apps", unknown).status() == 401);
}

TEST_CASE("Server maintenance: its words are for the server's people (L-4.4-6)")
{
    Rig rig;
    PlannedMaintenance plan = between(noon + 60);
    plan.text               = "Tonight.";
    rig.plan(plan);
    CHECK(rig.ask(hello, "").maintenance().empty());
    rig.pass(60);
    CHECK(rig.ask(hello, "").little());
    CHECK(has(rig.ask(hello).maintenance(), R"("text":"Tonight.")"));
    // Whoever may read the library without a token is one of them
    rig.options.require_auth = false;
    rig.remake();
    rig.plan(plan);
    CHECK(has(rig.ask(hello, "").maintenance(), R"("text":"Tonight.")"));
}

TEST_CASE("Server maintenance: its end is still to come (L-4.4-7)")
{
    Rig rig;
    CHECK_FALSE(rig.server->plan_maintenance(between(noon, noon)));
    PlannedMaintenance plan;
    plan.longest = 100;
    rig.plan(plan);
    CHECK_FALSE(has(rig.ask(hello).maintenance(), "\"end\""));
    CHECK(rig.server->in_maintenance());
    rig.pass(100);
    CHECK(rig.ask(hello).maintenance().empty());
    // Kept, and over before the server was back
    rig.plan(between(noon, noon + 99));
    CHECK_FALSE(rig.server->planned_maintenance());
}

TEST_CASE("Server maintenance: what an owner may not plan")
{
    const Rig rig;
    const auto refused = [&](std::string_view field, auto tune)
    {
        PlannedMaintenance plan;
        tune(plan);
        const auto planned = rig.server->plan_maintenance(plan);
        REQUIRE_FALSE(planned);
        CHECK(planned.error().category() == Category::usage);
        CHECK(has(planned.error().detail(), field));
    };
    using Plan = PlannedMaintenance;
    refused("spread", [](Plan& plan) { plan.spread = 59; });
    refused("spread", [](Plan& plan) { plan.spread = 3601; });
    refused("longest", [](Plan& plan) { plan.longest = 0; });
    refused("longest", [](Plan& plan) { plan.longest = 0xFFFFFFFFU; });
    refused("start", [](Plan& plan) { plan.start = -1; });
    refused("start", [](Plan& plan) { plan.end = 253'402'300'800; });
    refused("open", [](Plan& plan) { plan.open = Vector<String> { "holograms" }; });
    refused("text", [](Plan& plan) { plan.text = String(513, 'x'); });
    refused("text", [](Plan& plan) { plan.text = "a\x1b[2J"; });
    refused("text", [](Plan& plan) { plan.texts = words({ { "en", " " } }); });
    refused("text", [](Plan& plan) { plan.texts = words({ { "", "A disk." } }); });
    CHECK_FALSE(rig.server->planned_maintenance());
}

TEST_CASE("Server maintenance: its retry is drawn (L-4.4-8, L-4.4-9)")
{
    struct Row
    {
        std::int64_t left;
        std::uint32_t spread;
    };
    for (const Row row : { Row { 0, 60 }, Row { 7200, 60 }, Row { 7200, 3600 }, Row { 30, 60 },
             Row { 30, 900 }, Row { 899, 3600 } })
    {
        CAPTURE(row.left);
        CAPTURE(row.spread);
        const Rig rig;
        PlannedMaintenance plan;
        plan.spread = row.spread;
        if (row.left > 0)
            plan.end = noon + row.left;
        rig.plan(plan);
        std::uint64_t least = 1'000'000;
        std::uint64_t most  = 0;
        for (int i = 0; i < 400; ++i)
        {
            const std::uint64_t retry = rig.ask(hello, "").retry();
            least                     = std::min(least, retry);
            most                      = std::max(most, retry);
        }
        CHECK(least >= 1);
        CHECK(most <= 3600);
        const std::int64_t wide = row.left == 0 || row.left > 900
            ? std::min<std::int64_t>(std::max<std::int64_t>(row.spread, 600), 3300)
            : std::min<std::int64_t>(row.spread, 3600 - row.left);
        CHECK(static_cast<std::int64_t>(most - least) * 10 >= wide * 7);
        CHECK((row.left == 0 || row.left > 900 || least > static_cast<std::uint64_t>(row.left)));
    }
}

TEST_CASE("Server maintenance: a file begun goes on for a while (L-4.4-10)")
{
    Rig rig;
    const std::string file = rig.file();
    CHECK(rig.range(file, "bytes=0-99") == 206);
    PlannedMaintenance plan = between(noon + 300);
    plan.grace              = 600;
    rig.plan(plan);
    rig.pass(300);
    CHECK(rig.range(file, "bytes=100-199") == 206);
    CHECK(rig.ask(file, reader, {}, "HEAD").status() == 200);
    rig.pass(599);
    CHECK(rig.range(file, "bytes=200-299") == 206);
    CHECK(rig.range(file, "bytes=99999999-") == 416);
    rig.pass(1);
    CHECK(rig.range(file, "bytes=300-399") == 503);
}

TEST_CASE("Server maintenance: who had not begun a file waits (L-4.4-10)")
{
    Rig rig;
    const std::string file = rig.file();
    CHECK(rig.ask(file, reader, {}, "HEAD").status() == 200); // no byte of it
    PlannedMaintenance plan;
    plan.admin = false;
    rig.plan(plan);
    CHECK(rig.ask(file).status() == 503);
    rig.server->stop_maintenance();
    CHECK(rig.ask(file, owner).status() == 200);
    rig.pass(700); // and long since over
    rig.plan(plan);
    CHECK(rig.ask(file, owner).status() == 503);
    rig.server->stop_maintenance();
    CHECK(rig.ask(file, owner).status() == 200);
    plan.grace = 0;
    rig.plan(plan);
    CHECK(rig.ask(file, owner).status() == 503);
}

TEST_CASE("Server maintenance: the owner looks before the others (L-4.4-12)")
{
    const Rig rig;
    PlannedMaintenance plan;
    plan.open.clear();
    rig.plan(plan);
    CHECK(rig.ask("/apps", owner).status() == 200);
    CHECK(rig.ask("/admin/users", owner).status() == 200);
    CHECK(has(rig.ask(hello, owner).maintenance(),
        R"("open":["library","changes","saves","requests","pairing","signatures","admin","events","encrypted_saves","account"])"));
    CHECK(has(rig.ask(hello).maintenance(), R"("open":[])"));
    plan.admin = false;
    rig.plan(plan);
    CHECK(rig.ask("/apps", owner).status() == 503);
}

TEST_CASE("Server maintenance: a restart changes nothing (L-4.4-11)")
{
    Rig rig;
    PlannedMaintenance plan;
    plan.text       = "Un disque.";
    plan.open       = Vector<String> {};
    plan.grace      = 0;
    plan.longest    = 1000;
    plan.spread     = 900;
    const auto kept = rig.server->plan_maintenance(plan);
    REQUIRE(kept);
    CHECK(kept->start == noon);
    CHECK(kept->texts == words({ { "en", "Un disque." } }));
    rig.pass(400);
    rig.remake();
    CHECK_FALSE(rig.server->in_maintenance());
    rig.plan(*kept);
    CHECK(rig.server->in_maintenance());
    CHECK(rig.server->planned_maintenance() == *kept);
    rig.pass(600);
    CHECK_FALSE(rig.server->in_maintenance());
}

TEST_CASE("Server maintenance: it is told once, before any answer (L-4.4-13)")
{
    Rig rig;
    const auto told = [&](std::vector<std::pair<bool, std::uint32_t>> wanted)
    { CHECK(std::exchange(rig.ears.heard, {}) == wanted); };
    PlannedMaintenance plan = between(noon + 100, noon + 200);
    plan.spread             = 300;
    rig.plan(plan);
    plan.end = noon + 250;
    rig.plan(plan);
    rig.plan(plan); // the same
    CHECK(rig.ask("/apps").status() == 200);
    told({ { false, 300 }, { false, 300 } });
    rig.pass(100);
    CHECK(rig.ask(hello).status() == 200);
    CHECK(rig.ask(hello).status() == 200);
    told({ { true, 300 } });
    rig.pass(150);
    rig.server->follow_maintenance(); // a timer of the app's, with nobody there
    told({ { false, 300 } });
    CHECK(rig.ask("/apps").status() == 200);
    told({});
    rig.plan(between(noon + 1000));
    rig.server->stop_maintenance();
    rig.server->stop_maintenance();
    told({ { false, 60 }, { false, 60 } });
}

TEST_CASE("Server maintenance: a stream goes on when events are open, or accounts cannot be read")
{
    for (const bool accounts : { true, false })
    {
        CAPTURE(accounts);
        const Rig rig;
        const Said open = rig.ask("/events");
        REQUIRE(open.response.stream);
        EventStream& stream = *open.response.stream;
        CHECK(has(step(stream, 0), "event: ready"));
        PlannedMaintenance plan;
        plan.accounts = accounts;
        rig.plan(plan);
        CHECK(step(stream, 10).ends_with(began));
        CHECK(step(stream, 20).empty());
        CHECK(step(stream, 13'000) == ": heartbeat\n\n");
        rig.server->stop_maintenance();
        CHECK(step(stream, 13'010).ends_with(none));
    }
}

TEST_CASE("Server maintenance: a stream that is closed says why first, and one that comes back is refused")
{
    const Rig rig;
    const Said open = rig.ask("/events");
    REQUIRE(open.response.stream);
    CHECK(has(step(*open.response.stream, 0), "event: ready"));
    PlannedMaintenance plan;
    plan.open.clear();
    rig.plan(plan);
    CHECK(step(*open.response.stream, 10).ends_with(began));
    CHECK(step(*open.response.stream, 20, false).empty());
    CHECK(rig.ask("/events").status() == 503);
}

TEST_CASE("Server maintenance: a stream hears it begin and end at its time, with nobody asking (L-4.4-13)")
{
    Rig rig;
    const Said open = rig.ask("/events");
    REQUIRE(open.response.stream);
    EventStream& stream = *open.response.stream;
    CHECK(has(step(stream, 0), "event: ready"));
    rig.plan(between(noon + 1, noon + 2));
    CHECK(step(stream, 10).ends_with(none));
    rig.pass(1);
    CHECK(step(stream, 1000).ends_with(began));
    rig.pass(1);
    CHECK(step(stream, 2000).ends_with(none));
    CHECK(step(stream, 2010).empty());
}

TEST_CASE("Server maintenance: a long poll hears it, at its time")
{
    Rig rig;
    std::string poll        = "/changes?wait=20&since=" + rig.since();
    const std::uint64_t was = rig.server->event_mark();
    CHECK(rig.ask(poll).response.hold_ms == 20'000);
    PlannedMaintenance plan = between(noon + 5, noon + 5000);
    plan.open.clear();
    rig.plan(plan);
    CHECK(rig.server->event_mark() != was); // which wakes the held request
    const Said planned = rig.ask(poll, reader, {}, "GET", 50);
    CHECK(has(planned.body, R"("event":"maintenance","data":{"active":false,"schema":1,"spread":60})"));
    // And its start: the request is held until then, though it asked for longer
    poll = "/changes?wait=20&since=" + text_of(planned.body, "since");
    CHECK(rig.ask(poll).response.hold_ms == 5000);
    rig.pass(4);
    CHECK(rig.ask(poll, reader, {}, "GET", 4000).response.hold_ms == 1000);
    rig.pass(1);
    // The family is closed by now: who was waiting is still told, and who comes is refused
    const Said started = rig.ask(poll, reader, {}, "GET", 5000);
    CHECK(started.status() == 200);
    CHECK(has(started.body, R"("data":{"active":true,"schema":1,"spread":60})"));
    CHECK(rig.ask(poll).status() == 503);
}

TEST_CASE("Server maintenance: an app closes its own routes")
{
    const Rig rig;
    const auto check = [&](std::optional<SentFile> sent, std::string_view token = reader)
    {
        return rig.with("GET", "/api/ours", token, {},
            [&](const ServerRequest& request) { return rig.server->check_open(request, "library", sent); });
    };
    CHECK_FALSE(check(SentFile { "f_ours", 10 }));
    rig.plan();
    CHECK_FALSE(check(SentFile { "f_ours", 10 }));
    CHECK_FALSE(check(std::nullopt, owner));
    for (const auto& sent : { std::optional(SentFile { "f_other", 10 }), std::optional<SentFile>() })
    {
        const auto closed = check(sent);
        REQUIRE(closed);
        CHECK(closed->status == 503);
        CHECK(closed->headers.get("Strict-Transport-Security"));
        CHECK(has(closed->body, R"("maintenance":{"active":true)"));
    }
    const auto stranger = check(std::nullopt, unknown);
    REQUIRE(stranger);
    CHECK(stranger->status == 401);
}

TEST_CASE("Server maintenance: its event is kept, with its id")
{
    MemoryBlobStore blobs;
    DurableEventLog log(blobs);
    Rig rig;
    rig.options.secret    = std::array<std::uint8_t, 32> { 1 };
    rig.options.event_log = &log;
    rig.remake();
    const std::string since = rig.since();
    rig.plan();
    rig.server->stop_maintenance();
    rig.remake();
    const Said open = rig.ask("/events?since=" + since);
    REQUIRE(open.response.stream);
    const std::string said = step(*open.response.stream, 0);
    CHECK(has(said, began));
    CHECK(said.ends_with(none));
}
