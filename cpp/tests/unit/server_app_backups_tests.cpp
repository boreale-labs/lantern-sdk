// The apps' own backups, on the server's side (SPEC.md § 9.5; include/lantern/server.hpp, app_backups.hpp):
// off until the server's owner turns them on, closed to new ones, what is refused and not kept, the same
// bytes sent again, the oldest dropped, an account's room, whose they are, and what a restart brings back.
// The core is called in memory; the conformance suite plays the same against the demo server. Fictional names
// and keys.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <lantern/lantern.hpp>

#include "support.hpp"

using namespace lantern;

namespace
{

constexpr std::string_view uid     = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
constexpr std::int64_t start       = 1'793'000'000;
constexpr std::string_view base    = "/api/lantern/v1";
constexpr std::string_view lea     = "et_lea-0123456789abcdef0123456789abcdef";
constexpr std::string_view lea_two = "et_lea2-0123456789abcdef0123456789abcde";
constexpr std::string_view noa     = "et_noa-0123456789abcdef0123456789abcdef";
constexpr std::string_view sam = "et_sam-0123456789abcdef0123456789abcdef"; // saves and admin, not this scope
constexpr std::string_view frostline = "org.example.frostline";
constexpr std::string_view lamp      = "org.example.lamp";
constexpr std::string_view key_id    = "0a1b2c3d4e5f6071";
constexpr std::uint64_t mebibyte     = std::uint64_t { 1 } << 20U;

class CountingRandom final : public RandomSource
{
  public:
    Result<void> fill(std::span<std::uint8_t> out) override
    {
        for (std::size_t at = 0; at < out.size(); at += 32)
        {
            const Digest block = Sha256::of(std::string_view("apps:" + std::to_string(counter_++)));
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
    std::int64_t now = start;
    std::int64_t unix_seconds() override { return now; }
};

// A body the adapter did not buffer, cut after `cut` bytes; `midway` runs once its first piece is read.
class StreamedBody final : public BodyReader
{
  public:
    std::function<void()> midway;

    explicit StreamedBody(std::string_view data, std::size_t cut = std::string_view::npos)
        : data_(data.substr(0, cut))
        , whole_(data_.size() == data.size())
    {
    }

    Result<std::size_t> read(std::span<std::byte> buffer) override
    {
        if (at_ == data_.size())
            return whole_ ? Result<std::size_t>(0) : fail(Category::transport, "the connection was cut");
        const std::size_t take = std::min({ buffer.size(), data_.size() - at_, std::size_t { 5000 } });
        std::memcpy(buffer.data(), data_.data() + at_, take);
        at_ += take;
        if (auto now = std::exchange(midway, {}))
            now();
        return take;
    }
    [[nodiscard]] bool untouched() const { return at_ == 0; }

  private:
    std::string_view data_;
    bool whole_;
    std::size_t at_ = 0;
};

using Headers = std::vector<std::pair<std::string, std::string>>;

std::string text_of(const ServerResponse& response)
{
    if (!response.file)
        return std::string(response.body);
    std::string out(static_cast<std::size_t>(response.file->length), '\0');
    std::size_t done = 0;
    while (done < out.size())
    {
        const auto got = response.file->reader->read(response.file->offset + done,
            std::as_writable_bytes(std::span(out.data() + done, out.size() - done)));
        REQUIRE(got);
        REQUIRE(*got > 0);
        done += *got;
    }
    return out;
}

void refused(const ServerResponse& response, std::uint16_t status, std::string_view code)
{
    CHECK(response.status == status);
    const auto read = read_problem(response.body);
    REQUIRE(read);
    REQUIRE(*read);
    CHECK((*read)->code == code);
}

std::string digest_field(std::string_view bytes)
{
    String text;
    format_digest_field(Sha256::of(bytes), text);
    return std::string(text);
}

// Bytes that begin as an encrypted backup does; the server looks no further.
std::string sealed(int mark = 0, std::size_t size = 200)
{
    std::string out = "LTNAPP01\x0a\x1b\x2c\x3d\x4e\x5f\x60\x71";
    out += std::to_string(mark);
    out.resize(size, '\x5a');
    return out;
}

constexpr std::array<std::string_view, 2> with { "library", "app_backups" };
constexpr std::array<std::string_view, 3> without { "library", "saves", "admin" };

struct Shelf
{
    MemoryLibrary library { "/api/lantern" };
    CountingRandom random;
    FakeClock clock;
    MemoryAccountStore accounts;
    MemoryAppBackupStore memory;
    ServerOptions options;
    std::optional<Server> server;

    explicit Shelf(AppBackupLimits limits = {}, AppBackupStore* store = nullptr,
        AppBackupsMode mode = AppBackupsMode::open)
    {
        REQUIRE(accounts.add_account("lea", with));
        REQUIRE(accounts.add_account("noa", with));
        REQUIRE(accounts.add_account("sam", without));
        REQUIRE(accounts.add_token(lea, "lea", "Lea's console", with, std::nullopt, start));
        REQUIRE(accounts.add_token(lea_two, "lea", "Lea's other console", with, std::nullopt, start));
        REQUIRE(accounts.add_token(noa, "noa", "Noa's console", with, std::nullopt, start));
        REQUIRE(accounts.add_token(sam, "sam", "Sam's console", without, std::nullopt, start));
        options.uid               = uid;
        options.name              = "Test shelf";
        options.scheme            = "http";
        options.accounts          = &accounts;
        options.app_backups       = store != nullptr ? store : &memory;
        options.app_backups_mode  = mode;
        options.app_backup_limits = limits;
        remake();
    }

    void remake()
    {
        server.reset();
        auto made = Server::create(library, options, random, clock);
        REQUIRE(made);
        server.emplace(std::move(*made));
    }

    [[nodiscard]] ServerResponse go(std::string_view token, std::string_view method, std::string_view target,
        std::string_view body = {}, Headers extra = {}, BodyReader* stream = nullptr) const
    {
        const auto parsed = parse_target(target);
        REQUIRE(parsed);
        std::vector<QueryParam> query;
        for (const auto& [name, value] : parsed->query)
            query.push_back({ name, value });
        extra.emplace_back("Host", "shelf.example.org");
        if (!token.empty())
            extra.emplace_back("Authorization", "Bearer " + std::string(token));
        std::vector<Header> headers;
        for (const auto& [name, value] : extra)
            headers.push_back({ name, value });
        ServerRequest request;
        request.method  = method;
        request.path    = parsed->path;
        request.query   = query;
        request.headers = headers;
        request.scheme  = "http";
        request.target  = target;
        request.remote  = "192.0.2.10";
        if (stream != nullptr)
        {
            request.stream        = stream;
            request.stream_length = body.size();
        }
        else
            request.body = std::as_bytes(std::span(body.data(), body.size()));
        return server->handle(request);
    }

    [[nodiscard]] ServerResponse call(std::string_view token, std::string_view method, std::string_view route,
        std::string_view platform = {}) const
    {
        Headers extra;
        if (!platform.empty())
            extra.emplace_back("Lantern-Platform", platform);
        return go(token, method, std::string(base) + std::string(route), {}, std::move(extra));
    }

    // A backup as a client sends it; `change` a header of another value ("none": left out).
    [[nodiscard]] ServerResponse send(std::string_view token, std::string_view bytes,
        std::string_view homebrew = frostline, std::string_view platform = "switch",
        const std::pair<std::string, std::string>& change = {}, BodyReader* stream = nullptr) const
    {
        Headers extra { { "Content-Type", "application/octet-stream" },
            { "Content-Digest", digest_field(bytes) },
            { "Lantern-Save-Encryption", "lantern-app-e2e-1; key_id=" + std::string(key_id) },
            { "Lantern-Platform", std::string(platform) } };
        for (auto& item : extra)
        {
            if (item.first == change.first)
                item.second = change.second;
        }
        std::erase_if(extra, [](const auto& item) { return item.second == "none"; });
        return go(token, "POST", std::string(base) + "/app-backups/" + std::string(homebrew), bytes,
            std::move(extra), stream);
    }

    // The same with headers of their own added.
    [[nodiscard]] ServerResponse send_with(
        std::string_view token, std::string_view bytes, const Headers& more) const
    {
        Headers extra { { "Content-Type", "application/octet-stream" },
            { "Content-Digest", digest_field(bytes) },
            { "Lantern-Save-Encryption", "lantern-app-e2e-1; key_id=" + std::string(key_id) },
            { "Lantern-Platform", "switch" } };
        extra.insert(extra.end(), more.begin(), more.end());
        return go(token, "POST", std::string(base) + "/app-backups/" + std::string(frostline), bytes,
            std::move(extra));
    }

    [[nodiscard]] std::string kept(std::string_view token, std::string_view bytes,
        std::string_view homebrew = frostline, std::string_view platform = "switch") const
    {
        const auto response = send(token, bytes, homebrew, platform);
        REQUIRE(response.status == 201);
        const auto read = read_app_backup(response.body);
        REQUIRE(read);
        REQUIRE(*read);
        return std::string((*read)->backup_id);
    }

    [[nodiscard]] AppBackups page(std::string_view token, std::string_view query = {}) const
    {
        const auto response = call(token, "GET", "/app-backups" + std::string(query));
        REQUIRE(response.status == 200);
        auto read = read_app_backups(response.body);
        REQUIRE(read);
        REQUIRE(*read);
        return std::move(**read);
    }

    [[nodiscard]] std::vector<std::string> ids(std::string_view token, std::string_view query = {}) const
    {
        std::vector<std::string> out;
        for (const AppBackup& item : page(token, query).items)
            out.emplace_back(item.backup_id);
        return out;
    }

    [[nodiscard]] Handshake hello(std::string_view token) const
    {
        const auto response = go(token, "GET", "/.well-known/lantern");
        REQUIRE(response.status == 200);
        auto read = read_handshake(response.body);
        REQUIRE(read);
        REQUIRE(*read);
        return std::move(**read);
    }
};

std::string route_of(std::string_view homebrew, std::string_view id = {})
{
    std::string out = "/app-backups/" + std::string(homebrew);
    if (!id.empty())
        out += "/" + std::string(id);
    return out;
}

using Ids = std::vector<std::string>;

} // namespace

TEST_CASE("app backups: off until the server's owner turns them on (L-9.5-1)")
{
    CHECK(ServerOptions {}.app_backups_mode == AppBackupsMode::off);
    Shelf shelf({}, nullptr, AppBackupsMode::off);
    CHECK(shelf.server->app_backups_mode() == AppBackupsMode::off);
    CHECK(shelf.hello(lea).features.app_backups.value_or(0) == 0);
    CHECK_FALSE(shelf.hello(lea).limits->app_backup_size);
    refused(shelf.send(lea, sealed()), 404, "not_found");
    refused(shelf.call(lea, "GET", "/app-backups"), 404, "not_found");
    CHECK_FALSE(shelf.call(lea, "GET", "/account").body.contains("app_backups\":"));

    REQUIRE(shelf.server->set_app_backups_mode(AppBackupsMode::open));
    CHECK(shelf.hello(lea).features.app_backups == 1U);
    const std::string kept = shelf.kept(lea, sealed());
    CHECK(shelf.call(lea, "GET", "/account").body.contains(R"("app_backups":1)"));

    // What was kept is no longer given, and is not erased
    REQUIRE(shelf.server->set_app_backups_mode(AppBackupsMode::off));
    for (const std::string& route : { std::string("/app-backups"), route_of(frostline, kept) })
        refused(shelf.call(lea, "GET", route), 404, "not_found");
    refused(shelf.call(lea, "DELETE", route_of(frostline)), 404, "not_found");
    REQUIRE(shelf.server->set_app_backups_mode(AppBackupsMode::open));
    CHECK(shelf.ids(lea) == Ids { kept });
}

TEST_CASE("app backups: the scope saves does not give them (L-9.5-1)")
{
    const Shelf shelf;
    for (const std::string_view who : { sam, std::string_view {} })
    {
        const Handshake said = shelf.hello(who);
        CHECK(said.features.app_backups.value_or(0) == 0);
        CHECK_FALSE(said.limits->app_backup_size);
        CHECK_FALSE(said.limits->app_backups_kept);
        CHECK_FALSE(said.limits->app_backups_new);
    }
    refused(shelf.call(sam, "GET", "/app-backups"), 403, "forbidden");
    refused(shelf.send(sam, sealed()), 403, "forbidden");
    refused(shelf.call({}, "GET", "/app-backups"), 401, "unauthorized");
}

TEST_CASE("app backups: the limits it gives, and a larger one is a 413 (L-9.5-7)")
{
    AppBackupLimits limits;
    limits.size = mebibyte;
    limits.kept = 3;
    const Shelf shelf(limits);
    const Handshake said = shelf.hello(lea);
    CHECK(said.limits->app_backup_size == mebibyte);
    CHECK(said.limits->app_backups_kept == 3U);
    CHECK_FALSE(said.limits->app_backups_new);
    CHECK(shelf.send(lea, sealed(0, mebibyte)).status == 201);
    refused(shelf.send(lea, sealed(0, mebibyte + 1)), 413, "too_large");
    // A body the adapter left unread is refused before a byte of it is
    const std::string large = sealed(1, mebibyte + 1);
    StreamedBody body(large);
    refused(shelf.send(lea, large, frostline, "switch", {}, &body), 413, "too_large");
    CHECK(body.untouched());
}

TEST_CASE(
    "app backups: an entry says no more than the specification, and the bytes are kept as sent (L-9.5-8)")
{
    const Shelf shelf;
    std::string data = sealed(1);
    data[150]        = '\0';
    const auto made  = shelf.send(lea, data);
    REQUIRE(made.status == 201);
    const auto entry = **read_app_backup(made.body);
    const auto hex   = to_hex(Sha256::of(std::string_view(data)));
    CHECK(std::string(made.body)
        == R"({"schema":1,"platform":"switch","homebrew":"org.example.frostline","backup_id":")"
            + std::string(entry.backup_id) + R"(","created":"2026-10-26T07:33:20Z","size":200,"sha256":")"
            + std::string(hex.data(), hex.size()) + R"(","device":"Lea's console","device_id":")"
            + std::string(entry.device_id)
            + R"(","encryption":{"scheme":"lantern-app-e2e-1","key_id":"0a1b2c3d4e5f6071"}})");
    CHECK(entry.backup_id.starts_with("b_"));
    const auto got = shelf.call(lea, "GET", route_of(frostline, entry.backup_id));
    CHECK(got.status == 200);
    CHECK(got.headers.get("Content-Type") == "application/octet-stream");
    CHECK(text_of(got) == data);
    CHECK(shelf.call(lea, "HEAD", route_of(frostline, entry.backup_id)).status == 200);
    const auto part = shelf.go(lea, "GET", std::string(base) + route_of(frostline, entry.backup_id), {},
        { { "Range", "bytes=0-7" } });
    CHECK(part.status == 206);
    CHECK(text_of(part) == "LTNAPP01");
}

TEST_CASE("app backups: a body the adapter did not buffer is read, whole or not kept")
{
    const Shelf shelf;
    const std::string data = sealed(1, 40000);
    StreamedBody whole(data);
    const auto made = shelf.send(lea, data, frostline, "switch", {}, &whole);
    REQUIRE(made.status == 201);
    const std::string id((*read_app_backup(made.body))->backup_id);
    CHECK(text_of(shelf.call(lea, "GET", route_of(frostline, id))) == data);
    const std::string other = sealed(2, 40000);
    StreamedBody cut(other, 20000);
    refused(shelf.send(lea, other, frostline, "switch", {}, &cut), 400, "bad_request");
    CHECK(shelf.ids(lea) == Ids { id });
}

TEST_CASE("app backups: what is not encrypted is refused, not kept, nor said back (L-9.5-5, L-9.5-6)")
{
    const Shelf shelf;
    std::string clear;
    for (int i = 0; i < 4; ++i)
        clear += R"({"history": "Mira played Frostline for nine hours"})";
    const std::string good        = sealed();
    const std::string_view scheme = "Lantern-Save-Encryption";
    const auto said               = [&](std::string_view name, std::string value)
    { return shelf.send(lea, good, frostline, "switch", { std::string(name), std::move(value) }); };
    std::vector<ServerResponse> answers;
    answers.push_back(shelf.send(lea, clear));
    answers.push_back(said(scheme, "none"));
    answers.push_back(said(scheme, "lantern-save-e2e-1; key_id=0a1b2c3d4e5f6071"));
    answers.push_back(said(scheme, "lantern-app-e2e-1"));
    answers.push_back(said(scheme, "lantern-app-e2e-1; key_id=nine hours"));
    answers.push_back(said(scheme, "lantern-app-e2e-1; key_id=0A1B2C3D4E5F6071"));
    answers.push_back(said(scheme, "lantern-app-e2e-1; key_id=ffffffffffffffff"));
    answers.push_back(shelf.send(lea, "LTNE2E01" + good.substr(8)));
    answers.push_back(shelf.send(lea, good.substr(0, 103)));
    answers.push_back(shelf.send(lea, {}));
    answers.push_back(said("Content-Digest", "none"));
    answers.push_back(said("Content-Digest", "md5=:AAAA:"));
    answers.push_back(shelf.send(lea, good, "frostline"));
    answers.push_back(shelf.send(lea, good, frostline, "none"));
    for (std::size_t i = 0; i < answers.size(); ++i)
    {
        CAPTURE(i);
        refused(answers[i], 400, "bad_request");
        CHECK_FALSE(answers[i].body.contains("nine hours"));
    }
    refused(said("Content-Digest", digest_field("other bytes")), 422, "digest_mismatch");
    CHECK(shelf.ids(lea).empty());
    CHECK(shelf.send(lea, good.substr(0, 104)).status == 201);
}

TEST_CASE("app backups: the same bytes again are the same backup, while it is kept (L-9.5-9)")
{
    const Shelf shelf;
    const auto first = shelf.send(lea, sealed());
    const auto again = shelf.send(lea, sealed());
    CHECK(first.status == 201);
    CHECK(again.status == 200);
    CHECK(first.body == again.body);
    // Another homebrew's, another platform's, another device's and another account's are others
    CHECK(shelf.send(lea, sealed(), lamp).status == 201);
    CHECK(shelf.send(lea, sealed(), frostline, "android").status == 201);
    CHECK(shelf.send(lea_two, sealed()).status == 201);
    CHECK(shelf.send(noa, sealed()).status == 201);
    CHECK(shelf.ids(lea).size() == 4);
    const std::string route = route_of(frostline, (*read_app_backup(first.body))->backup_id);
    CHECK(shelf.call(lea, "DELETE", route).status == 204);
    CHECK(shelf.send(lea, sealed()).status == 201);
}

TEST_CASE("app backups: the oldest of one homebrew, platform and device goes, and no other (L-9.5-10)")
{
    AppBackupLimits limits;
    limits.kept = 2;
    const Shelf shelf(limits);
    const Ids others { shelf.kept(lea, sealed(9), lamp), shelf.kept(lea_two, sealed(9)),
        shelf.kept(lea, sealed(9), frostline, "android") };
    Ids mine;
    for (int n = 0; n < 4; ++n)
        mine.push_back(shelf.kept(lea, sealed(n)));
    CHECK(shelf.ids(lea) == Ids { mine[3], mine[2], others[2], others[1], others[0] });
    refused(shelf.call(lea, "GET", route_of(frostline, mine[0])), 404, "not_found");
}

TEST_CASE("app backups: an account that is full loses nothing (L-9.5-10)")
{
    AppBackupLimits limits;
    limits.size  = mebibyte;
    limits.kept  = 2;
    limits.total = mebibyte + 500;
    const Shelf shelf(limits);
    const std::string small = shelf.kept(lea, sealed(1), lamp);
    const std::string big   = shelf.kept(lea, sealed(2, mebibyte));
    refused(shelf.send(lea, sealed(3, 1000)), 413, "too_large");
    CHECK(shelf.ids(lea) == Ids { big, small });
    CHECK(shelf.send(noa, sealed(3, 1000)).status == 201); // another account's room is its own
    CHECK(shelf.send(lea, sealed(4, 200)).status == 201);
    // The one that goes to make room for this one is not counted
    CHECK(shelf.send(lea, sealed(5, 1000)).status == 201);
    CHECK(shelf.ids(lea).size() == 3);
}

TEST_CASE("app backups: closed to new ones, those kept are listed, given and erased (L-9.5-22)")
{
    const Shelf shelf;
    const Ids kept { shelf.kept(lea, sealed(0)), shelf.kept(lea, sealed(1)) };
    REQUIRE(shelf.server->set_app_backups_mode(AppBackupsMode::closed));
    const Handshake said = shelf.hello(lea);
    CHECK(said.features.app_backups == 1U);
    CHECK(said.limits->app_backups_new == false);
    for (const std::string& data : { sealed(7), sealed(0), std::string("clear") })
        refused(shelf.send(lea, data), 403, "forbidden");
    CHECK(shelf.ids(lea) == Ids { kept[1], kept[0] });
    CHECK(shelf.call(lea, "GET", route_of(frostline, kept[0])).status == 200);
    CHECK(shelf.call(lea, "DELETE", route_of(frostline, kept[0])).status == 204);
    CHECK(shelf.call(lea, "DELETE", route_of(frostline)).status == 204);
    CHECK(shelf.ids(lea).empty());
}

TEST_CASE(
    "app backups: no one else's is listed, given or erased, an administrator's neither (L-9.5-4, L-9.5-11)")
{
    const Shelf shelf;
    const std::string mine  = shelf.kept(lea, sealed());
    const std::string route = route_of(frostline, mine);
    CHECK(shelf.ids(noa).empty());
    refused(shelf.call(noa, "GET", route), 404, "not_found");
    refused(shelf.call(noa, "DELETE", route), 404, "not_found");
    CHECK(shelf.call(noa, "DELETE", route_of(frostline)).status == 204);
    refused(shelf.call(sam, "GET", route), 403, "forbidden");
    CHECK(shelf.ids(lea_two) == Ids { mine }); // the account's own other console sees it
    refused(shelf.call(lea, "GET", route_of(lamp, mine)), 404, "not_found");
    refused(shelf.call(lea, "GET", route, "android"), 404, "not_found");
    CHECK(shelf.call(lea_two, "DELETE", route).status == 204);
    refused(shelf.call(lea, "GET", route), 404, "not_found");
    refused(shelf.call(lea, "DELETE", route), 404, "not_found");
    CHECK(shelf.call(lea, "PUT", route).status == 405);
    CHECK(shelf.call(lea, "GET", route_of(frostline)).status == 405);
}

TEST_CASE("app backups: the listing, its filters and its pages, and erasing a homebrew's")
{
    const Shelf shelf;
    Ids sent;
    for (int n = 0; n < 5; ++n)
        sent.push_back(shelf.kept(lea, sealed(n), n % 2 != 0 ? lamp : frostline));
    const std::string android = shelf.kept(lea, sealed(9), frostline, "android");
    CHECK(shelf.ids(lea) == Ids { android, sent[4], sent[3], sent[2], sent[1], sent[0] });
    CHECK(shelf.ids(lea, "?homebrew=org.example.lamp") == Ids { sent[3], sent[1] });
    CHECK(shelf.ids(lea, "?platform=android") == Ids { android });
    refused(shelf.call(lea, "GET", "/app-backups?homebrew=lamp"), 400, "bad_request");
    const AppBackups page = shelf.page(lea, "?page_size=4");
    CHECK(page.total == 6U);
    CHECK(page.items.size() == 4);
    const std::string next = "page_size=4&cursor=" + std::string(page.next);
    CHECK(shelf.ids(lea, "?" + next) == Ids { sent[1], sent[0] });
    refused(shelf.call(lea, "GET", "/app-backups?homebrew=org.example.lamp&" + next), 400, "bad_request");
    CHECK(shelf.call(lea, "DELETE", route_of(frostline), "switch").status == 204);
    CHECK(shelf.ids(lea) == Ids { android, sent[3], sent[1] });
    CHECK(shelf.call(lea, "DELETE", route_of(frostline)).status == 204);
    CHECK(shelf.call(lea, "DELETE", route_of(frostline)).status == 204); // none left: no error
    CHECK(shelf.ids(lea) == Ids { sent[3], sent[1] });
}

TEST_CASE("app backups: an account deleted takes them along, whatever the mode (L-5.7-6)")
{
    for (const AppBackupsMode mode : { AppBackupsMode::open, AppBackupsMode::closed, AppBackupsMode::off })
    {
        Shelf shelf;
        CHECK(shelf.send(lea, sealed()).status == 201);
        CHECK(shelf.send(noa, sealed()).status == 201);
        REQUIRE(shelf.server->set_app_backups_mode(mode));
        CHECK(shelf.call(sam, "DELETE", "/admin/users/lea?confirm=lea").status == 204);
        CHECK(shelf.memory.backups("lea", {})->empty());
        CHECK(shelf.memory.backups("noa", {})->size() == 1);
    }
}

TEST_CASE("app backups: an account deleted while its backup arrives keeps nothing of it (§ 5.7)")
{
    Shelf shelf;
    const std::string data = sealed(1, 20000);
    StreamedBody body(data);
    body.midway = [&] { CHECK(shelf.call(sam, "DELETE", "/admin/users/lea?confirm=lea").status == 204); };
    refused(shelf.send(lea, data, frostline, "switch", {}, &body), 401, "unauthorized");
    CHECK(shelf.memory.backups("lea", {})->empty());
}

TEST_CASE("app backups: the options are checked when the server is made")
{
    Shelf shelf;
    const auto fails = [&](const ServerOptions& options)
    {
        const auto made = Server::create(shelf.library, options, shelf.random, shelf.clock);
        return !made && made.error().category() == Category::usage;
    };
    ServerOptions options = shelf.options;
    options.accounts      = nullptr;
    CHECK(fails(options));
    options             = shelf.options;
    options.app_backups = nullptr;
    CHECK(fails(options));
    options.app_backups_mode = AppBackupsMode::off;
    const auto none          = Server::create(shelf.library, options, shelf.random, shelf.clock);
    REQUIRE(none);
    CHECK_FALSE(none->set_app_backups_mode(AppBackupsMode::open));
    CHECK(none->set_app_backups_mode(AppBackupsMode::off));
    constexpr std::array<AppBackupLimits, 5> bad { { { 1000, 10, mebibyte },
        { 65 * mebibyte, 10, 65 * mebibyte }, { mebibyte, 0, mebibyte }, { 2 * mebibyte, 10, mebibyte },
        { 0, 10, 0 } } };
    for (const AppBackupLimits& limits : bad)
    {
        options                   = shelf.options;
        options.app_backup_limits = limits;
        CHECK(fails(options));
    }
}

TEST_CASE("app backups: what one holds is kept when asked, ignored otherwise (L-9.5-32 to L-9.5-37)")
{
    const Headers told { { "Lantern-App-Backup-Parts", "activity, settings" },
        { "Lantern-App-Version", "1.5.0" } };
    for (const auto& [asked, said] : { std::pair { AppBackupParts::none, std::string_view {} },
             std::pair { AppBackupParts::optional, std::string_view { "optional" } },
             std::pair { AppBackupParts::proposed, std::string_view { "proposed" } },
             std::pair { AppBackupParts::required, std::string_view { "required" } } })
    {
        CAPTURE(said);
        Shelf shelf;
        REQUIRE(shelf.server->set_app_backup_parts(asked));
        CHECK(shelf.server->app_backup_parts() == asked);
        const Handshake hello = shelf.hello(lea);
        REQUIRE(hello.limits);
        CHECK(hello.limits->app_backup_parts == said);
        const bool asks = asked != AppBackupParts::none;

        const auto silent = shelf.send(lea, sealed(1));
        CHECK(silent.status == (asked == AppBackupParts::required ? 403 : 201));
        const auto kept = shelf.send_with(lea, sealed(2), told);
        REQUIRE(kept.status == 201);
        const auto entry = read_app_backup(kept.body);
        REQUIRE(entry);
        REQUIRE(*entry);
        CHECK((*entry)->parts.size() == (asks ? 2 : 0));
        CHECK((*entry)->app_version == (asks ? "1.5.0" : ""));
        // The same bytes again: the entry as it is
        const auto again = shelf.send_with(
            lea, sealed(2), { { "Lantern-App-Backup-Parts", "other" }, { "Lantern-App-Version", "2" } });
        CHECK(again.status == 200);
        CHECK(again.body == kept.body);
        CHECK(shelf.page(lea).items[0].parts.size() == (asks ? 2 : 0));

        std::string many = "p0";
        for (int i = 1; i < 33; ++i)
            many += ",p" + std::to_string(i);
        const std::string long_version(65, 'a');
        int n = 3;
        for (const Headers& bad : { Headers { { "Lantern-App-Version", "1.5.0" } },
                 Headers { { "Lantern-App-Backup-Parts", "activity" } },
                 Headers { { "Lantern-App-Backup-Parts", "Activity" }, { "Lantern-App-Version", "1" } },
                 Headers { { "Lantern-App-Backup-Parts", "a, a" }, { "Lantern-App-Version", "1" } },
                 Headers { { "Lantern-App-Backup-Parts", "a," }, { "Lantern-App-Version", "1" } },
                 Headers { { "Lantern-App-Backup-Parts", many }, { "Lantern-App-Version", "1" } },
                 Headers { { "Lantern-App-Backup-Parts", "a" }, { "Lantern-App-Version", long_version } } })
        {
            const auto response = shelf.send_with(lea, sealed(n++), bad);
            if (asks)
                refused(response, 400, "bad_request");
            else
                CHECK(response.status == 201);
        }
    }
}

TEST_CASE("app backups: a server that asks no more erases what it was told, in every store (L-9.5-36)")
{
    const Headers told { { "Lantern-App-Backup-Parts", "activity" }, { "Lantern-App-Version", "1.5.0" } };
    MemoryBlobStore blobs;
    MemoryAppBackupStore memory;
    auto durable = DurableAppBackupStore::open(blobs);
    REQUIRE(durable);
    for (AppBackupStore* store :
        { static_cast<AppBackupStore*>(&memory), static_cast<AppBackupStore*>(durable->get()) })
    {
        Shelf shelf({}, store);
        REQUIRE(shelf.server->set_app_backup_parts(AppBackupParts::optional));
        REQUIRE(shelf.send_with(lea, sealed(1), told).status == 201);
        CHECK(shelf.page(lea).items[0].app_version == "1.5.0");
        REQUIRE(shelf.server->set_app_backup_parts(AppBackupParts::none));
        REQUIRE(store->forget_parts()); // twice is once
        const auto kept = shelf.page(lea);
        REQUIRE(kept.items.size() == 1);
        CHECK(kept.items[0].parts.empty());
        CHECK(kept.items[0].app_version.empty());
        CHECK(text_of(shelf.call(lea, "GET", route_of(frostline, kept.items[0].backup_id))) == sealed(1));

        // A server made without asking erases too
        REQUIRE(shelf.server->set_app_backup_parts(AppBackupParts::required));
        REQUIRE(shelf.send_with(lea, sealed(2), told).status == 201);
        shelf.remake();
        CHECK(shelf.page(lea).items[0].parts.empty());
        shelf.options.app_backup_parts = AppBackupParts::required;
        shelf.remake();
        REQUIRE(shelf.send_with(lea, sealed(3), told).status == 201);
        shelf.remake(); // still asking: kept
        CHECK(shelf.page(lea).items[0].parts.size() == 1);
    }
    // Across a restart, with the keys a later version added
    std::string text(**blobs.read("app_backups", 10000, {}));
    const std::size_t at = text.find(R"("platform")");
    REQUIRE(at != std::string::npos);
    text.insert(at, R"("colour":"amber",)");
    REQUIRE(blobs.write("app_backups", text));
    auto again = DurableAppBackupStore::open(blobs);
    REQUIRE(again);
    const auto told_of = [&]
    {
        const auto kept = (*again)->backups("lea", {});
        REQUIRE(kept);
        return std::ranges::count_if(*kept, [](const StoredAppBackup& b) { return !b.entry.parts.empty(); });
    };
    CHECK(told_of() == 1);
    REQUIRE((*again)->forget_parts());
    const String after = **blobs.read("app_backups", 10000, {});
    CHECK(after.contains(R"("colour":"amber")"));
    CHECK_FALSE(after.contains("app_version"));
    CHECK_FALSE(after.contains("activity"));

    // A list of a later version is never written over
    constexpr std::string_view newer = R"({"schema":2,"backups":[{"parts":["activity"]}]})";
    REQUIRE(blobs.write("app_backups", newer));
    auto later = DurableAppBackupStore::open(blobs);
    REQUIRE(later);
    REQUIRE((*later)->forget_parts());
    const Shelf shelf({}, later->get()); // and a server starts with it
    CHECK(**blobs.read("app_backups", 1000, {}) == newer);

    ServerOptions options    = shelf.options;
    options.app_backups      = nullptr;
    options.app_backups_mode = AppBackupsMode::off;
    options.app_backup_parts = AppBackupParts::optional;
    MemoryLibrary library("/api/lantern");
    CountingRandom random;
    FakeClock clock;
    CHECK_FALSE(Server::create(library, options, random, clock));
    options.app_backup_parts = AppBackupParts::none;
    auto storeless           = Server::create(library, options, random, clock);
    REQUIRE(storeless);
    CHECK_FALSE(storeless->set_app_backup_parts(AppBackupParts::optional));
}

TEST_CASE("app backups: a durable store brings them back, and keeps what a later version added")
{
    MemoryBlobStore blobs;
    std::string first;
    {
        auto store = DurableAppBackupStore::open(blobs);
        REQUIRE(store);
        CHECK((*store)->state() == DurableState::nothing);
        const Shelf shelf({}, store->get());
        first = shelf.kept(lea, sealed(1));
    }
    const std::string blob = "app_backups." + first;
    CHECK(std::string(**blobs.read(blob, 1000, {})) == sealed(1));
    // Keys this version does not know, at each level
    std::string text(**blobs.read("app_backups", 10000, {}));
    const auto insert = [&](std::string_view before, std::string_view added)
    {
        const std::size_t at = text.find(before);
        REQUIRE(at != std::string::npos);
        text.insert(at, added);
    };
    insert(R"("seq":1,"backups")", R"("later":{"a":1},)");
    insert(R"("platform")", R"("colour":"amber",)");
    insert(R"("scheme")", R"("round":2,)");
    REQUIRE(blobs.write("app_backups", text));

    auto store = DurableAppBackupStore::open(blobs);
    REQUIRE(store);
    CHECK((*store)->state() == DurableState::loaded);
    const Shelf shelf({}, store->get());
    CHECK(shelf.ids(lea) == Ids { first });
    CHECK(text_of(shelf.call(lea, "GET", route_of(frostline, first))) == sealed(1));
    CHECK_FALSE(shelf.call(lea, "GET", "/app-backups").body.contains("amber"));
    const std::string second = shelf.kept(lea, sealed(2));
    const String after       = **blobs.read("app_backups", 10000, {});
    for (const std::string_view kept : { R"("later":{"a":1})", R"("colour":"amber")", R"("round":2)" })
        CHECK(after.contains(kept));

    CHECK(shelf.call(lea, "DELETE", route_of(frostline, first)).status == 204);
    CHECK_FALSE(**blobs.read("app_backups", 10000, {}) == after);
    CHECK_FALSE((*blobs.read(blob, 1000, {})).has_value());
    REQUIRE((*store)->forget("lea"));
    CHECK(blobs.names({}).size() == 1); // the list alone
    auto again = DurableAppBackupStore::open(blobs);
    REQUIRE(again);
    AppBackup entry;
    entry.backup_id = "b_third";
    REQUIRE((*again)->keep("lea", entry, {}));
    CHECK((*(*again)->backups("lea", {}))[0].seq == 3); // an order is never given again
}

TEST_CASE("app backups: a list of a later version is read as none, and never written over")
{
    MemoryBlobStore blobs;
    constexpr std::string_view newer = R"({"schema":2,"backups":{"in":"another form"}})";
    REQUIRE(blobs.write("app_backups", newer));
    auto store = DurableAppBackupStore::open(blobs);
    REQUIRE(store);
    CHECK((*store)->state() == DurableState::newer);
    const Shelf shelf({}, store->get());
    CHECK(shelf.ids(lea).empty());
    refused(shelf.send(lea, sealed()), 500, "internal");
    CHECK_FALSE((*store)->forget("lea"));
    CHECK(**blobs.read("app_backups", 1000, {}) == newer);
    CHECK(blobs.names({}).size() == 1);
}

TEST_CASE("app backups: a list that is none is said")
{
    for (const std::string_view text : { "{", "[]", R"({"schema":"1"})", R"({"schema":1,"backups":{}})",
             R"({"schema":1,"backups":["not an entry"]})" })
    {
        MemoryBlobStore blobs;
        REQUIRE(blobs.write("app_backups", text));
        const auto store = DurableAppBackupStore::open(blobs);
        REQUIRE_FALSE(store);
        CHECK(store.error().category() == Category::storage);
    }
    MemoryBlobStore blobs;
    CHECK_FALSE(DurableAppBackupStore::open(blobs, "../apps"));
    CHECK_FALSE(DurableAppBackupStore::open(blobs, "a-name-of-more-than-24-bytes"));
}

TEST_CASE("app backups: bytes that are gone or cut, and a folder that fails")
{
    MemoryBlobStore blobs;
    auto store = DurableAppBackupStore::open(blobs);
    REQUIRE(store);
    const Shelf shelf({}, store->get());
    const std::string gone = shelf.kept(lea, sealed(1));
    const std::string cut  = shelf.kept(lea, sealed(2));
    REQUIRE(blobs.remove("app_backups." + gone));
    REQUIRE(blobs.write("app_backups." + cut, "LTNAPP01"));
    refused(shelf.call(lea, "GET", route_of(frostline, gone)), 404, "not_found");
    refused(shelf.call(lea, "GET", route_of(frostline, cut)), 500, "internal");
    CHECK(shelf.call(lea, "DELETE", route_of(frostline, gone)).status == 204);

    blobs.set_failing(true);
    refused(shelf.send(lea, sealed(3)), 500, "internal");
    refused(shelf.call(lea, "DELETE", route_of(frostline, cut)), 500, "internal");
    CHECK(shelf.ids(lea) == Ids { cut }); // what could not be erased is still said to be there
    blobs.set_failing(false);
    CHECK(shelf.call(lea, "DELETE", route_of(frostline, cut)).status == 204);
    CHECK(blobs.names({}).size() == 1);
}

namespace
{

// The client's requests, handed to the server in memory; what they held is kept.
class LoopTransport final : public Transport
{
  public:
    std::string sent;

    explicit LoopTransport(const Shelf& shelf)
        : shelf_(&shelf)
    {
    }

    Result<void> send(const Request& request, ResponseHandler& handler) override
    {
        const std::string url(request.url);
        Headers headers;
        sent += url;
        for (const Header& item : request.headers)
        {
            sent += std::string(item.value) + "\n";
            headers.emplace_back(item.name, item.value);
        }
        const std::string body(reinterpret_cast<const char*>(request.body.data()), request.body.size());
        sent += body;
        const auto response = shelf_->go(
            {}, method_name(request.method), url.substr(url.find('/', 8)), body, std::move(headers));
        if (!handler.on_status(response.status))
            return {};
        for (const auto& [name, value] : response.headers.entries())
        {
            if (!handler.on_header(name, value))
                return {};
        }
        const std::string text = text_of(response);
        static_cast<void>(handler.on_body(std::as_bytes(std::span(text))));
        return {};
    }

  private:
    const Shelf* shelf_;
};

class Restored final : public DownloadSink
{
  public:
    std::string text;
    Result<void> write(std::span<const std::byte> chunk) override
    {
        text.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        return {};
    }
    Result<void> restart() override
    {
        text.clear();
        return {};
    }
};

} // namespace

TEST_CASE(
    "app backups: the client against the server, which gets neither the key, the phrase nor the content")
{
    MemoryBlobStore blobs;
    auto store = DurableAppBackupStore::open(blobs);
    REQUIRE(store);
    const Shelf shelf({}, store->get());
    LoopTransport transport(shelf);
    CountingRandom random;
    ClientConfig config;
    config.origin     = "http://127.0.0.1";
    config.user_agent = "LanternTests/0.7";
    config.platform   = "switch";
    config.random     = &random;
    auto client       = Client::create(transport, config);
    REQUIRE(client);
    REQUIRE(client->set_bearer_token(lea));
    REQUIRE(client->handshake());
    CHECK(client->app_backups_open());

    SaveKeyBytes raw {};
    for (std::size_t i = 0; i < raw.size(); ++i)
        raw[i] = static_cast<std::uint8_t>(0xA0 + i);
    const SaveKey key         = SaveKey::from_bytes(raw);
    const std::string content = R"({"history": "Lea played Frostline for nine hours"})";
    const auto header         = make_save_header(key, random, frostline);
    REQUIRE(header);
    Vector<std::byte> bytes;
    REQUIRE(encrypt_save(key, *header, std::as_bytes(std::span(content)), bytes, frostline));
    const auto kept = client->send_app_backup(frostline, bytes);
    REQUIRE(kept);
    REQUIRE(*kept);
    CHECK((*client->send_app_backup(frostline, bytes))->backup_id == (*kept)->backup_id);

    std::string seen = transport.sent;
    for (const String& name : blobs.names({}))
        seen += std::string(name) + std::string(**blobs.read(name, 100000, {}));
    const std::string_view secret(reinterpret_cast<const char*>(raw.data()), raw.size());
    CHECK_FALSE(seen.contains("nine hours"));
    CHECK_FALSE(seen.contains(secret));

    const auto page = client->app_backups();
    REQUIRE(page);
    REQUIRE((*page)->items.size() == 1);
    Restored restored;
    REQUIRE(client->open_app_backup(frostline, (*page)->items.front(), key, restored));
    CHECK(restored.text == content);
    REQUIRE(client->delete_app_backups(frostline));
    CHECK((*client->app_backups())->total == 0U);
}
