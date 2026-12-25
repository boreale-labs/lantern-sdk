// What the server says of the files it sends slower than it could (§ 6.7).
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <lantern/lantern.hpp>

using namespace lantern;

namespace
{

constexpr std::string_view token   = "et_lea-plain-0123456789abcdef0123456789abcdef";
constexpr std::string_view origin  = "https://app.example.org";
constexpr std::string_view content = "a small package";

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

// Says what the test gave it, and keeps what it was asked.
class Told final : public PaceTeller
{
  public:
    PaceTold given;
    int calls = 0;
    Digest sha256 {};
    std::uint64_t size = 0;
    std::string address;
    std::string account;
    std::string device_id;

    PaceTold pace(const PaceQuery& query) override
    {
        ++calls;
        sha256    = query.sha256;
        size      = query.size;
        address   = query.address;
        account   = query.account;
        device_id = query.device_id;
        return given;
    }
};

struct Fixture
{
    MemoryLibrary library { "/api/lantern" };
    MemoryAccountStore accounts;
    FixedRandom random;
    FixedClock clock;
    Told told;
    std::string file;
    std::optional<Server> server;

    Fixture()
    {
        AppDraft draft;
        draft.platform = "switch";
        draft.title_id = "0100AA0000010000";
        draft.app_id   = "0100AA0000010000";
        draft.type     = "base";
        draft.name     = "Zeta Run";
        draft.format   = "nsp";
        REQUIRE(library.add_app(draft, std::as_bytes(std::span(content))));
        constexpr std::array<std::string_view, 1> scopes { "library" };
        REQUIRE(accounts.add_account("lea", scopes, false, 0));
        REQUIRE(accounts.add_token(token, "lea", "Lea's console", scopes, std::nullopt, 0));
        constexpr std::array<std::string_view, 1> origins { origin };
        ServerOptions options;
        options.uid          = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
        options.name         = "Test shelf";
        options.accounts     = &accounts;
        options.cors_origins = origins;
        options.pace         = &told;
        auto made            = Server::create(library, options, random, clock);
        REQUIRE(made);
        server.emplace(std::move(*made));
        const std::string listing(ask("GET", "/api/lantern/v1/apps", {}).body);
        const auto page = read_apps_page(listing);
        REQUIRE(page);
        REQUIRE(*page);
        file = std::string((*page)->items.at(0).file);
        CHECK(told.calls == 0); // a document is no file
    }

    [[nodiscard]] ServerResponse ask(
        std::string_view method, std::string_view path, std::vector<Header> headers) const
    {
        headers.push_back({ "Host", "shelf.example.org" });
        headers.push_back({ "Lantern-Platform", "switch" });
        headers.push_back({ "Origin", origin });
        ServerRequest request;
        request.method  = method;
        request.path    = path;
        request.target  = path;
        request.headers = headers;
        request.remote  = "::ffff:203.0.113.7";
        return server->handle(request);
    }
};

std::string pace_of(const ServerResponse& response)
{
    const auto value    = response.headers.get("Lantern-Pace");
    const bool readable = response.headers.get("Access-Control-Expose-Headers")
                              .value_or(std::string_view {})
                              .contains("Lantern-Pace");
    CHECK(readable == value.has_value());
    return std::string(value.value_or("none"));
}

constexpr std::string_view bearer = "Bearer et_lea-plain-0123456789abcdef0123456789abcdef";

} // namespace

TEST_CASE("pace: it goes with the bytes of a file, and with nothing else (L-6.7-1)")
{
    Fixture f;
    f.told.given.pace = Pace { PaceWord::busy };
    const auto whole  = f.ask("GET", f.file, {});
    CHECK(whole.status == 200);
    CHECK(pace_of(whole) == "busy");
    CHECK(f.told.sha256 == Sha256::of(content));
    CHECK(f.told.size == content.size());
    CHECK(f.told.address == "203.0.113.7");
    CHECK(f.told.account.empty());
    CHECK(f.told.device_id.empty());
    const auto part = f.ask("GET", f.file, { { "Range", "bytes=2-4" } });
    CHECK(part.status == 206);
    CHECK(pace_of(part) == "busy");
    CHECK(f.told.calls == 2);

    CHECK(pace_of(f.ask("HEAD", f.file, {})) == "none");
    const auto kept = f.ask("GET", f.file, { { "If-None-Match", "*" } });
    CHECK(kept.status == 304);
    CHECK(pace_of(kept) == "none");
    const auto outside = f.ask("GET", f.file, { { "Range", "bytes=900-" } });
    CHECK(outside.status == 416);
    CHECK(pace_of(outside) == "none");
    CHECK(f.told.calls == 2);
}

TEST_CASE("pace: whose limit it is is told to a caller with a token alone (L-6.7-3)")
{
    Fixture f;
    f.told.given.pace = Pace { PaceWord::limited, PaceOn::account, 12600U };
    CHECK(pace_of(f.ask("GET", f.file, {})) == "limited;for=12600");
    CHECK(pace_of(f.ask("GET", f.file, { { "Authorization", bearer } })) == "limited;on=account;for=12600");
    CHECK(f.told.account == "lea");
    CHECK(f.told.device_id.starts_with("d_"));
}

TEST_CASE("pace: nothing to say, or what cannot be written, costs no file")
{
    Fixture f;
    CHECK(pace_of(f.ask("GET", f.file, {})) == "none");
    f.told.given.pace = Pace { PaceWord::cold, std::nullopt, 60U };
    const auto reply  = f.ask("GET", f.file, {});
    CHECK(reply.status == 200);
    CHECK(pace_of(reply) == "none");
}

TEST_CASE("pace: a server may have the client come back later (Annex B.2)")
{
    Fixture f;
    f.told.given     = { .pace = Pace { PaceWord::limited, PaceOn::account }, .retry_after = 30 };
    const auto reply = f.ask("GET", f.file, {});
    CHECK(reply.status == 429);
    CHECK_FALSE(reply.file);
    CHECK(reply.body.contains(R"("slow_down")"));
    CHECK(reply.headers.get("Retry-After") == "30");
    CHECK(pace_of(reply) == "limited");
    CHECK(f.ask("HEAD", f.file, {}).status == 200);
}
