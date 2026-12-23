// What the tests of one's own account (SPEC.md § 5.8) and of its messages (§ 5.9) share: a Server with two
// accounts and an administrator, called in memory by requests and by a Client, with no socket. Every name
// here is made up.
#pragma once

#include <doctest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "support.hpp"

namespace lantern::test::shelf
{

inline constexpr std::string_view uid    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
inline constexpr std::string_view base   = "/api/lantern/v1";
inline constexpr std::int64_t start      = 1'793'000'040; // on a minute
inline constexpr std::int64_t day        = 86400;
inline constexpr std::string_view game   = "0100AA0000010000";
inline constexpr std::string_view absent = "0100CC0000030000"; // not in the library

inline constexpr std::array<std::string_view, 5> all { "library", "saves", "requests", "account",
    "messages" };
inline constexpr std::array<std::string_view, 2> admin { "library", "admin" };
inline constexpr std::array<std::string_view, 1> little { "library" };
inline constexpr std::array<std::string_view, 1> mail { "messages" };

class CountingRandom final : public RandomSource
{
  public:
    Result<void> fill(std::span<std::uint8_t> out) override
    {
        const std::string seed = "account-test-random:" + std::to_string(counter_++);
        const Digest block     = Sha256::of(std::string_view(seed));
        for (std::size_t i = 0; i < out.size(); ++i)
            out[i] = block[i % block.size()];
        return {};
    }

  private:
    std::atomic<std::uint64_t> counter_ = 0;
};

class FakeClock final : public Clock
{
  public:
    std::int64_t now = start;
    std::int64_t unix_seconds() override { return now; }
};

inline std::span<const std::byte> bytes_of(std::string_view text)
{
    return std::as_bytes(std::span(text.data(), text.size()));
}

inline std::string repeated(std::string_view text, std::size_t count)
{
    std::string out;
    for (std::size_t i = 0; i < count; ++i)
        out += text;
    return out;
}

// The bytes of an icon of vectors/server-icon.json.
inline std::vector<std::byte> icon_of(std::string_view name)
{
    const std::string text = spec_file("vectors/server-icon.json");
    const auto parsed      = json::parse(text);
    REQUIRE(parsed);
    for (const json::Value& item : parsed->root().find("cases")->items())
    {
        if (item.find("name")->text() != name)
            continue;
        const std::string_view data = item.find("data")->text();
        std::vector<std::uint8_t> raw(base64_decoded_size(data).value());
        REQUIRE(base64_decode(data, raw));
        const auto view = std::as_bytes(std::span(raw));
        return { view.begin(), view.end() };
    }
    FAIL("no such icon");
    return {};
}

inline std::vector<std::byte> png()
{
    return icon_of("A PNG of 64 pixels a side, the smallest");
}

struct Reply
{
    ServerResponse response;
    std::optional<json::Document> document;

    [[nodiscard]] std::uint16_t status() const { return response.status; }
    [[nodiscard]] const json::Value* find(std::string_view key) const
    {
        return document ? document->root().find(key) : nullptr;
    }
    [[nodiscard]] std::string text(std::string_view key) const
    {
        const json::Value* value = find(key);
        return value != nullptr ? std::string(value->text()) : std::string();
    }
    [[nodiscard]] std::uint64_t number(std::string_view key) const
    {
        const json::Value* value = find(key);
        REQUIRE(value != nullptr);
        return value->to_u64().value();
    }
    [[nodiscard]] std::span<const json::Value> items() const { return find("items")->items(); }
    [[nodiscard]] std::vector<std::string> each(std::string_view key) const
    {
        std::vector<std::string> out;
        for (const json::Value& item : items())
        {
            const json::Value* value = item.find(key);
            out.push_back(value != nullptr ? std::string(value->text()) : std::string());
        }
        return out;
    }
    [[nodiscard]] std::string_view header(std::string_view name) const
    {
        return response.headers.get(name).value_or(std::string_view {});
    }
};

using Texts = std::vector<std::string>;

// A server with two accounts, `lea` and `noa`, each with a device, and an administrator, `ada`.
struct Shelf
{
    MemoryLibrary library { "/api/lantern" };
    CountingRandom random;
    FakeClock clock;
    MemoryAccountStore accounts;
    MemoryRequestStore requests;
    MemorySaveStore saves;
    MemoryActivityStore activity;
    MemoryMessageStore messages;
    ServerOptions options;
    std::optional<Server> server;
    std::vector<std::byte> icon = png();
    std::uint64_t ids           = 0;

    Shelf()
    {
        for (const std::string_view name : { "lea", "noa" })
        {
            REQUIRE(accounts.add_account(name, all, false, start));
            pair(name, name, all);
        }
        REQUIRE(accounts.add_account("ada", admin, false, start));
        pair("ada", "ada", admin);
        REQUIRE(library.keep_journal());
        AppDraft draft;
        draft.platform     = "switch";
        draft.title_id     = game;
        draft.app_id       = game;
        draft.type         = "base";
        draft.version_code = 1;
        draft.name         = "Gentle Hills";
        draft.format       = "nsp";
        REQUIRE(library.add_app(draft, bytes_of("a gentle game")));
        options.uid      = uid;
        options.name     = "Test shelf";
        options.scheme   = "http";
        options.accounts = &accounts;
        options.requests = &requests;
        options.saves    = &saves;
        options.activity = &activity;
        options.messages = &messages;
        options.events   = true;
        options.secret   = Sha256::of(std::string_view("a secret of the tests"));
        ServerAbout about;
        about.provider    = "Camille";
        about.text        = "The family's shelf.";
        about.icon        = icon;
        about.website     = "https://shelf.example.org/#us";
        about.account_url = "https://shelf.example.org/me";
        options.about     = about;
        remake();
    }

    void remake()
    {
        server.reset();
        auto made = Server::create(library, options, random, clock);
        REQUIRE(made);
        server.emplace(std::move(*made));
    }

    static std::string token_of(std::string_view who)
    {
        return "et_" + std::string(who) + "-0123456789abcdef0123456789abcdef";
    }

    void pair(std::string_view who, std::string_view user, std::span<const std::string_view> scopes)
    {
        REQUIRE(accounts.add_token(
            token_of(who), user, std::string(who) + "'s console", scopes, std::nullopt, clock.now));
    }

    [[nodiscard]] std::string device_id(std::string_view who)
    {
        const auto device = accounts.device_of(Sha256::of(std::string_view(token_of(who))), clock.now, {});
        REQUIRE(device);
        REQUIRE(*device);
        return std::string((*device)->id);
    }

    [[nodiscard]] Reply go(std::string_view who, std::string_view method, const std::string& path,
        const std::string& body = {}, std::vector<std::pair<std::string, std::string>> more = {}) const
    {
        const std::string target = path.starts_with("/api/") ? path : std::string(base) + path;
        more.emplace_back("Host", "shelf.example.org");
        if (!who.empty())
            more.emplace_back("Authorization", "Bearer " + token_of(who));
        if (!body.empty())
            more.emplace_back("Content-Type", "application/json");
        const auto parsed = parse_target(target);
        REQUIRE(parsed);
        std::vector<QueryParam> query;
        for (const auto& [name, value] : parsed->query)
            query.push_back({ name, value });
        std::vector<Header> headers;
        for (const auto& [name, value] : more)
            headers.push_back({ name, value });
        ServerRequest request;
        request.method  = method;
        request.path    = parsed->path;
        request.query   = query;
        request.headers = headers;
        request.body    = bytes_of(body);
        request.scheme  = "http";
        request.target  = target;
        request.remote  = "192.0.2.10";
        Reply reply { server->handle(request), std::nullopt };
        const std::string_view type = reply.header("Content-Type");
        if (type.contains("json") && !reply.response.body.empty())
        {
            auto document = json::parse(reply.response.body);
            REQUIRE(document);
            reply.document.emplace(std::move(*document));
        }
        return reply;
    }

    [[nodiscard]] Reply get(std::string_view who, const std::string& path) const
    {
        return go(who, "GET", path);
    }

    [[nodiscard]] std::string next_id()
    {
        std::string id = "client-id-" + std::to_string(1'000'000'000 + ids++);
        return id;
    }

    // POST /messages with `members` beside a client_id of its own.
    [[nodiscard]] Reply write(std::string_view who, const std::string& members)
    {
        return go(
            who, "POST", "/messages", R"({"schema":1,"client_id":")" + next_id() + R"(",)" + members + "}");
    }

    [[nodiscard]] Reply answer(const std::string& members)
    {
        return go("ada", "POST", "/admin/messages",
            R"({"schema":1,"client_id":")" + next_id() + R"(","body":"Hello back")"
                + (members.empty() ? "" : "," + members) + "}");
    }

    // Where the changes of this caller stand now.
    [[nodiscard]] std::string since(std::string_view who) const
    {
        const Reply reply = get(who, "/changes");
        REQUIRE(reply.status() == 200);
        const std::string at = reply.text("since");
        REQUIRE_FALSE(at.empty());
        return at;
    }

    // The documents of the events `message` this caller gets after `since`.
    [[nodiscard]] std::vector<std::string> events(std::string_view who, const std::string& since) const
    {
        const Reply reply = get(who, "/changes?since=" + since + "&wait=0");
        REQUIRE(reply.status() == 200);
        std::vector<std::string> out;
        const std::string_view body  = reply.response.body;
        constexpr std::string_view a = R"("event":"message","data":)";
        for (std::size_t at = body.find(a); at != std::string_view::npos; at = body.find(a, at + 1))
        {
            const std::size_t from = at + a.size();
            out.emplace_back(body.substr(from, body.find('}', from) - from + 1));
        }
        return out;
    }
};

inline void refused(const Reply& reply, std::uint16_t status, std::string_view code)
{
    CHECK(reply.status() == status);
    CHECK(reply.text("code") == code);
}

// A Client whose requests go straight to a Shelf's server.
class LoopTransport final : public Transport
{
  public:
    explicit LoopTransport(const Server& server)
        : server_(&server)
    {
    }

    Result<void> send(const Request& request, ResponseHandler& handler) override
    {
        const std::string url(request.url);
        const std::string target = url.substr(url.find('/', 8));
        const auto parsed        = parse_target(target);
        REQUIRE(parsed);
        std::vector<QueryParam> query;
        for (const auto& [name, value] : parsed->query)
            query.push_back({ name, value });
        std::vector<Header> headers(request.headers.begin(), request.headers.end());
        headers.push_back({ "Host", "127.0.0.1" });
        ServerRequest asked;
        asked.method  = method_name(request.method);
        asked.path    = parsed->path;
        asked.query   = query;
        asked.headers = headers;
        asked.body    = request.body;
        asked.scheme  = "http";
        asked.target  = target;
        asked.remote  = "192.0.2.10";
        last_authorized
            = std::ranges::any_of(headers, [](const Header& h) { return h.name == "Authorization"; });
        const ServerResponse response = server_->handle(asked);
        if (!handler.on_status(response.status))
            return {};
        for (const auto& [name, value] : response.headers.entries())
        {
            if (!handler.on_header(name, value))
                return {};
        }
        if (response.file)
        {
            std::vector<std::byte> data(static_cast<std::size_t>(response.file->length));
            const auto got = response.file->reader->read(response.file->offset, data);
            REQUIRE(got);
            if (!handler.on_body(data))
                return {};
        }
        else
        {
            if (!handler.on_body(bytes_of(response.body)))
                return {};
        }
        return {};
    }

    bool last_authorized = false;

  private:
    const Server* server_;
};

struct Connected
{
    LoopTransport transport;
    CountingRandom random;
    std::optional<Client> client;

    Connected(const Shelf& shelf, std::string_view who)
        : transport(*shelf.server)
    {
        ClientConfig config;
        config.origin     = "http://127.0.0.1";
        config.user_agent = "LanternTests/0.7";
        config.platform   = "switch";
        config.random     = &random;
        auto made         = Client::create(transport, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        REQUIRE(client->set_bearer_token(Shelf::token_of(who)));
        const auto hello = client->handshake();
        REQUIRE(hello);
        REQUIRE(*hello);
    }

    Client* operator->() { return &*client; }
};

inline StoredActivity item_of(std::string_view id, std::string_view user, std::int64_t time,
    std::string_view title = {}, std::string_view kind = "download", std::string_view device = "d_1")
{
    StoredActivity item;
    item.id        = id;
    item.user      = user;
    item.kind      = kind;
    item.time      = time;
    item.device    = "console";
    item.device_id = device;
    if (!title.empty())
    {
        item.platform = "switch";
        item.title_id = title;
    }
    return item;
}

inline StoredMessage message_of(
    std::string_view id, std::string_view user, std::int64_t created, bool from_server = false)
{
    StoredMessage message;
    message.id          = id;
    message.from_server = from_server;
    message.by          = from_server ? std::string_view("ada") : user;
    message.user        = user;
    message.client_id   = "client-of-" + std::string(id) + "-0000000";
    message.created     = created;
    message.body        = "Hello";
    return message;
}

template <typename Stored> Texts ids_of(const Result<Vector<Stored>>& found)
{
    REQUIRE(found);
    Texts out;
    for (const Stored& item : *found)
        out.emplace_back(item.id);
    return out;
}

} // namespace lantern::test::shelf
