// The mirrors a server names in a grant's answer (include/lantern/mirrors.hpp; SPEC.md § 19.7): what a client
// is told of what the app gives, and the order that spreads the callers. The core is called in memory, with
// no socket; the conformance suite reads a mirror that the demo server names.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <lantern/lantern.hpp>

using namespace lantern;

namespace
{

constexpr std::string_view token = "et_lea-0123456789abcdef0123456789abcdef";

class FixedRandom final : public RandomSource
{
  public:
    Result<void> fill(std::span<std::uint8_t> out) override
    {
        std::ranges::fill(out, std::uint8_t { 7 });
        return {};
    }
};

class FixedClock final : public Clock
{
  public:
    std::int64_t unix_seconds() override { return 1'793'000'000; }
};

GrantSource at(std::string_view url, std::string_view load = {})
{
    GrantSource source;
    source.url  = url;
    source.load = load;
    return source;
}

struct Asked
{
    Digest sha256 {};
    std::uint64_t size = 0;
    std::string platform;
    std::string address;
    std::string account;
    std::string device_id;
};

class Names final : public SourceNamer
{
  public:
    std::vector<GrantSource> given;
    bool fails = false;
    Asked asked;
    std::vector<std::string> refused;

    Result<Vector<GrantSource>> sources(const SourceQuery& query, const Allocator& allocator) override
    {
        asked = { query.sha256, query.size, std::string(query.platform), std::string(query.address),
            std::string(query.account), std::string(query.device_id) };
        if (fails)
            return fail(Category::storage, "the list of mirrors");
        return Vector<GrantSource>(given.begin(), given.end(), allocator);
    }
    void left_out(const GrantSource& source) override { refused.emplace_back(source.url); }
};

struct Fixture
{
    MemoryLibrary library { "/api/lantern" };
    FixedRandom random;
    FixedClock clock;
    MemoryAccountStore accounts;
    Names names;
    ServerOptions options;
    std::optional<Server> server;
    Digest sha256 {};

    Fixture()
    {
        const std::string content(5000, 'x');
        sha256 = Sha256::of(std::string_view(content));
        AppDraft draft;
        draft.platform = "switch";
        draft.title_id = "0100AB1200010000";
        draft.app_id   = "0100AB1200010000";
        draft.type     = "base";
        draft.name     = "Lumen Drift";
        draft.format   = "nsp";
        REQUIRE(library.add_app(draft, std::as_bytes(std::span(content))));
        constexpr std::array<std::string_view, 1> scopes { "library" };
        REQUIRE(accounts.add_account("lea", scopes, false, 0));
        REQUIRE(accounts.add_token(token, "lea", "Lea's console", scopes, std::nullopt, 0));
        options.uid        = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
        options.name       = "Test shelf";
        options.accounts   = &accounts;
        options.grant_seed = Sha256::of("a grant key for tests");
        options.sources    = &names;
        auto made          = Server::create(library, options, random, clock);
        REQUIRE(made);
        server.emplace(std::move(*made));
    }

    std::string forwarded; // what a proxy adds

    // The answer to a grant asked from `address`, as text.
    [[nodiscard]] std::string ask(std::string_view address, std::string_view with = {}) const
    {
        const auto hex           = to_hex(sha256);
        const std::string path   = "/api/lantern/v1/grants/sha256/" + std::string(hex.data(), hex.size());
        const std::string bearer = "Bearer " + std::string(with);
        std::vector<Header> headers { { "Host", "shelf.example.org" }, { "Lantern-Platform", "switch" } };
        if (!with.empty())
            headers.push_back({ "Authorization", bearer });
        if (!forwarded.empty())
            headers.push_back({ "X-Forwarded-For", forwarded });
        ServerRequest request;
        request.method   = "GET";
        request.path     = path;
        request.target   = path;
        request.headers  = headers;
        request.remote   = address;
        const auto reply = server->handle(request);
        REQUIRE(reply.status == 200);
        return std::string(reply.body);
    }

    // The addresses that a client of this library may use of them.
    [[nodiscard]] std::vector<std::string> urls(std::string_view address = "203.0.113.7") const
    {
        const std::string body = ask(address);
        const auto grant       = read_grant(body);
        REQUIRE(grant);
        REQUIRE(*grant);
        std::vector<std::string> out;
        for (const GrantSource& source : (*grant)->sources)
            out.emplace_back(source.url);
        CHECK(out.empty() == !body.contains(R"("sources")"));
        return out;
    }
};

} // namespace

TEST_CASE("mirrors: a grant names the sources a client can use, eight at most (L-19.7-1)")
{
    Fixture f;
    const Digest spki = Sha256::of("a mirror's key");
    f.names.given
        = { at("http://mirror.example.org/f"), at("http://192.168.1.4/f"), at("ftp://b.example.org/f"),
              at("https://c.example.org/f", "low"), at("https://user:secret@d.example.org/f") };
    f.names.given[1].spki = spki; // not over plain HTTP
    f.names.given[3].spki = spki;
    for (int i = 0; i < 9; ++i)
        f.names.given.push_back(at("https://m" + std::to_string(i) + ".example.org/f"));

    const auto urls = f.urls();
    REQUIRE(urls.size() == sources_limit);
    CHECK(urls[0] == "https://c.example.org/f");
    CHECK(urls[1] == "https://m0.example.org/f");
    CHECK(f.names.refused
        == std::vector<std::string> { "http://mirror.example.org/f", "http://192.168.1.4/f",
            "ftp://b.example.org/f", "https://user:secret@d.example.org/f" });
    const auto hex = to_hex(spki);
    CHECK(f.ask("203.0.113.7")
              .contains(R"("sources":[{"url":"https://c.example.org/f","spki":")"
                  + std::string(hex.data(), 64) + R"(","load":"low"},{"url":"https://m0.example.org/f"})"));
}

TEST_CASE("mirrors: the app is told which file, and who asks")
{
    Fixture f;
    CHECK(f.urls("::ffff:203.0.113.7").empty());
    CHECK(f.names.asked.sha256 == f.sha256);
    CHECK(f.names.asked.size == 5000);
    CHECK(f.names.asked.platform == "switch");
    CHECK(f.names.asked.address == "203.0.113.7");
    CHECK(f.names.asked.account.empty());
    CHECK(f.names.asked.device_id.empty());
    CHECK_FALSE(f.ask("203.0.113.7", token).empty());
    CHECK(f.names.asked.account == "lea");
    CHECK(f.names.asked.device_id.starts_with("d_"));
}

TEST_CASE("mirrors: a proxy's address says nothing of where the caller is (L-19.7-4)")
{
    Fixture f;
    f.names.given = { at("http://192.168.1.4:8080/f"), at("https://m.example.org/f") };
    f.forwarded   = "203.0.113.7";
    CHECK(f.urls("127.0.0.1") == std::vector<std::string> { "https://m.example.org/f" });
}

TEST_CASE("mirrors: one at a private address is named to a caller of a private network alone (L-19.7-4)")
{
    Fixture f;
    f.names.given
        = { at("http://192.168.1.4:8080/f"), at("https://[fd00::4]/f"), at("https://m.example.org/f") };
    for (const std::string_view far :
        { "203.0.113.7", "2001:db8::7", "::ffff:203.0.113.7", "not an address", "" })
    {
        CAPTURE(far);
        CHECK(f.urls(far) == std::vector<std::string> { "https://m.example.org/f" });
    }
    for (const std::string_view near : { "192.168.1.9", "::ffff:192.168.1.9", "::ffff:c0a8:109", "fd00::9",
             "fe80::9%eth0", "127.0.0.1", "::1" })
    {
        CAPTURE(near);
        CHECK(f.urls(near).size() == 3);
    }
    CHECK(f.names.refused.empty()); // nothing is wrong with it
}

TEST_CASE("mirrors: a namer that fails, or has none, costs no grant; sources need a grant key")
{
    Fixture f;
    CHECK(f.urls().empty());
    f.names.given = { at("https://m.example.org/f") };
    f.names.fails = true;
    CHECK(f.urls().empty());
    f.options.grant_seed.reset();
    CHECK_FALSE(Server::create(f.library, f.options, f.random, f.clock));
}

TEST_CASE("mirrors: callers are spread over those that are as busy, each back to its own (L-19.7-19)")
{
    const std::vector<GrantSource> mirrors { at("https://busy.example.org/f", "high"),
        at("https://a.example.org/f"), at("https://b.example.org/f", "someday"),
        at("https://c.example.org/f", "medium"), at("https://free.example.org/f", "low") };
    std::map<std::string, int> second;
    for (int i = 0; i < 300; ++i)
    {
        const std::string address = "192.0.2." + std::to_string(i % 256);
        SourceQuery query;
        query.address  = address;
        query.size     = static_cast<std::uint64_t>(i);
        const auto got = spread(mirrors, query);
        REQUIRE(got.size() == 5);
        CHECK(got[0].url == "https://free.example.org/f");
        CHECK(got[4].url == "https://busy.example.org/f");
        const auto again = spread(mirrors, query);
        CHECK(std::ranges::equal(got, again, {}, &GrantSource::url, &GrantSource::url));
        ++second[std::string(got[1].url)];
    }
    CHECK(second.size() == 3);
    for (const auto& [url, count] : second)
    {
        CAPTURE(url);
        CHECK(count > 50);
    }
    CHECK(spread({}, SourceQuery {}).empty());
}
