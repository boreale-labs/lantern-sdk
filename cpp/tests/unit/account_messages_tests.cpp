// One's own account and its activity (SPEC.md § 5.8), messages with the administrators (§ 5.9), and what a
// server says of itself (§ 4.2, `about`): the stores, then a Server called in memory by requests and by a
// Client, with no socket. Every name here is made up.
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

#include "support.hpp"

using namespace lantern;
using lantern::test::Answer;
using lantern::test::FakeTransport;
using lantern::test::spec_file;

namespace
{

constexpr std::string_view uid    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
constexpr std::string_view base   = "/api/lantern/v1";
constexpr std::int64_t start      = 1'793'000'040; // on a minute
constexpr std::int64_t day        = 86400;
constexpr std::string_view game   = "0100AA0000010000";
constexpr std::string_view absent = "0100CC0000030000"; // not in the library

constexpr std::array<std::string_view, 5> all { "library", "saves", "requests", "account", "messages" };
constexpr std::array<std::string_view, 2> admin { "library", "admin" };
constexpr std::array<std::string_view, 1> little { "library" };
constexpr std::array<std::string_view, 1> mail { "messages" };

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
    std::uint64_t counter_ = 0;
};

class FakeClock final : public Clock
{
  public:
    std::int64_t now = start;
    std::int64_t unix_seconds() override { return now; }
};

std::span<const std::byte> bytes_of(std::string_view text)
{
    return std::as_bytes(std::span(text.data(), text.size()));
}

std::string repeated(std::string_view text, std::size_t count)
{
    std::string out;
    for (std::size_t i = 0; i < count; ++i)
        out += text;
    return out;
}

// The bytes of an icon of vectors/server-icon.json.
std::vector<std::byte> icon_of(std::string_view name)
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

std::vector<std::byte> png()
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

void refused(const Reply& reply, std::uint16_t status, std::string_view code)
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

StoredActivity item_of(std::string_view id, std::string_view user, std::int64_t time,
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

StoredMessage message_of(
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

void activity_contract(ActivityStore& store)
{
    // Per account, the newest first, a download once a day
    CHECK(store.add(item_of("a_1", "lea", start, game), start - day).value());
    CHECK_FALSE(store.add(item_of("a_2", "lea", start + 10, game), start + 10 - day).value());
    CHECK(store.add(item_of("a_3", "lea", start + 10, game, "download", "d_2"), start + 10 - day).value());
    CHECK(store.add(item_of("a_4", "lea", start + 10, game, "save"), start + 10 - day).value());
    CHECK(store.add(item_of("a_5", "lea", start + 10, game, "save"), start + 10 - day).value());
    CHECK(store.add(item_of("a_6", "noa", start + 20, {}, "signed_in"), start + 20 - day).value());
    CHECK(store.add(item_of("a_7", "lea", start + 2 * day, game), start + day).value());
    CHECK(ids_of(store.activity("lea", 0, {})) == Texts { "a_7", "a_5", "a_4", "a_3", "a_1" });
    CHECK(ids_of(store.activity("lea", start + 10, {})) == Texts { "a_7" });
    CHECK(ids_of(store.activity("noa", 0, {})) == Texts { "a_6" });
    CHECK(ids_of(store.activity("nobody", 0, {})).empty());
    // Erased in time
    REQUIRE(store.purge(start));
    CHECK(ids_of(store.activity("lea", 0, {})) == Texts { "a_7", "a_5", "a_4", "a_3" });
    REQUIRE(store.forget("lea"));
    REQUIRE(store.forget("lea"));
    CHECK(ids_of(store.activity("lea", 0, {})).empty());
    CHECK(ids_of(store.activity("noa", 0, {})) == Texts { "a_6" });
}

void messages_contract(MessageStore& store)
{
    const Allocator none {};
    StoredMessage whole = message_of("m_1", "lea", start);
    whole.language      = "fr";
    whole.reply_to      = "m_0";
    whole.device        = "console";
    whole.subject.emplace();
    whole.subject->kind     = "title";
    whole.subject->platform = "switch";
    whole.subject->ident    = game;
    const auto kept         = store.add(whole, {}, none);
    REQUIRE(kept);
    CHECK(kept->seq > 0);
    CHECK(kept->same_content(whole));
    CHECK(kept->device == "console");
    // Kept whole, and once
    StoredMessage again = message_of("m_2", "lea", start + 5);
    again.client_id     = whole.client_id;
    CHECK(store.add(again, {}, none)->id == "m_1");
    CHECK(store.find(false, "lea", whole.client_id, none)->value().id == "m_1");
    CHECK_FALSE(store.find(false, "noa", whole.client_id, none)->has_value());
    CHECK_FALSE(store.find(true, "lea", whole.client_id, none)->has_value());

    // An announcement reaches the accounts given
    StoredMessage said = message_of("m_3", "", start + 10, true);
    said.level         = "important";
    said.author        = "Ada";
    said.expires       = start + 3 * day;
    const std::array<String, 2> to { String("lea"), String("noa") };
    REQUIRE(store.add(said, to, none));
    REQUIRE(store.add(message_of("m_4", "lea", start + 20, true), {}, none));
    CHECK(ids_of(store.view("lea", none)) == Texts { "m_1", "m_3", "m_4" });
    CHECK(ids_of(store.view("noa", none)) == Texts { "m_3" });
    CHECK(ids_of(store.view("late", none)).empty());
    CHECK(ids_of(store.every("", none)) == Texts { "m_1", "m_3", "m_4" });
    CHECK(ids_of(store.every("lea", none)) == Texts { "m_1", "m_4" });
    const auto announced = store.view("noa", none);
    CHECK((*announced)[0].author == "Ada");
    CHECK((*announced)[0].level == "important");
    CHECK((*announced)[0].expires == start + 3 * day);

    // Removing and reading are the account's own
    REQUIRE(store.hide("lea", "m_3"));
    REQUIRE(store.hide("lea", "m_1"));
    CHECK(ids_of(store.view("lea", none)) == Texts { "m_4" });
    CHECK(ids_of(store.view("noa", none)) == Texts { "m_3" });
    CHECK(ids_of(store.every("lea", none)) == Texts { "m_1", "m_4" });
    CHECK(store.read_up_to("lea").value() == 0);
    CHECK(store.mark_read("lea", 3).value());
    CHECK_FALSE(store.mark_read("lea", 2).value());
    CHECK_FALSE(store.mark_read("lea", 3).value());
    CHECK(store.read_up_to("lea").value() == 3);
    CHECK(store.read_up_to("noa").value() == 0);

    // Erased in number, then in time
    REQUIRE(store.add(message_of("m_5", "lea", start + 30), {}, none));
    REQUIRE(store.trim("lea", 2));
    CHECK(ids_of(store.every("", none)) == Texts { "m_3", "m_4", "m_5" });
    REQUIRE(store.trim("", 1));
    REQUIRE(store.purge(start + 20, start + day));
    CHECK(ids_of(store.every("", none)) == Texts { "m_5" });
    StoredMessage brief = message_of("m_6", "noa", start + 40, true);
    brief.expires       = start + 50;
    REQUIRE(store.add(brief, {}, none));
    REQUIRE(store.purge(0, start + 50));
    CHECK(ids_of(store.every("noa", none)).empty());

    // A deleted account leaves none, nor what it read
    REQUIRE(store.add(message_of("m_7", "", start + 60, true), to, none));
    REQUIRE(store.forget("lea"));
    CHECK(ids_of(store.view("lea", none)).empty());
    CHECK(ids_of(store.view("noa", none)) == Texts { "m_7" });
    CHECK(store.read_up_to("lea").value() == 0);
}

} // namespace

// Per account, a download once a day (L-5.8-11), and only for a time (L-5.8-12).
TEST_CASE("account: an activity store keeps, once a day, for a time")
{
    MemoryActivityStore memory;
    activity_contract(memory);
    MemoryBlobStore blobs;
    auto durable = DurableActivityStore::open(blobs);
    REQUIRE(durable);
    activity_contract(**durable);

    MemoryActivityStore full;
    for (std::size_t i = 0; i < activity_limit + 5; ++i)
        REQUIRE(full.add(item_of("a_" + std::to_string(i), "lea", start, {}, "signed_in"), 0));
    const auto kept = full.activity("lea", 0, {});
    REQUIRE(kept);
    CHECK(kept->size() == activity_limit);
    CHECK(kept->back().id == "a_5");
}

TEST_CASE("messages: a store keeps each message once, and each account its own view")
{
    MemoryMessageStore memory;
    messages_contract(memory);
    MemoryBlobStore blobs;
    auto durable = DurableMessageStore::open(blobs);
    REQUIRE(durable);
    messages_contract(**durable);
}

TEST_CASE("account: activity, messages, the devices' apps and times come back after a restart")
{
    MemoryBlobStore blobs;
    ClientApp app;
    app.name    = "Paper Shelf";
    app.version = "2.1.0";
    std::string id;
    {
        auto accounts = DurableAccountStore::open(blobs);
        auto activity = DurableActivityStore::open(blobs);
        auto messages = DurableMessageStore::open(blobs);
        REQUIRE(accounts);
        REQUIRE(activity);
        REQUIRE(messages);
        REQUIRE((*accounts)->add_account("lea", all, false, start));
        const auto device
            = (*accounts)->add_token(Shelf::token_of("lea"), "lea", "console", all, std::nullopt, start);
        REQUIRE(device);
        id = device->id;
        REQUIRE((*accounts)->update_device(id, nullptr, &app, {}));
        REQUIRE((*accounts)->used(id, start + 60));
        REQUIRE((*activity)->add(item_of("a_1", "lea", start, game), 0));
        StoredMessage said = message_of("m_1", "", start, true);
        said.expires       = start + day;
        const std::array<String, 1> to { String("lea") };
        REQUIRE((*messages)->add(said, to, {}));
        REQUIRE((*messages)->add(message_of("m_2", "lea", start), {}, {}));
        REQUIRE((*messages)->hide("lea", "m_2"));
        REQUIRE((*messages)->mark_read("lea", 1));
    }
    auto accounts = DurableAccountStore::open(blobs);
    auto activity = DurableActivityStore::open(blobs);
    auto messages = DurableMessageStore::open(blobs);
    REQUIRE(accounts);
    REQUIRE(activity);
    REQUIRE(messages);
    const auto devices = (*accounts)->devices("lea", start, {});
    REQUIRE(devices);
    REQUIRE(devices->size() == 1);
    REQUIRE((*devices)[0].app);
    CHECK((*devices)[0].app->version == "2.1.0");
    CHECK((*devices)[0].last_used == start + 60);
    CHECK(ids_of((*activity)->activity("lea", 0, {})) == Texts { "a_1" });
    CHECK(ids_of((*messages)->view("lea", {})) == Texts { "m_1" });
    CHECK((*messages)->view("lea", {})->front().expires == start + day);
    CHECK(ids_of((*messages)->every("", {})) == Texts { "m_1", "m_2" });
    CHECK((*messages)->read_up_to("lea").value() == 1);
    // The next one comes after those kept
    CHECK((*messages)->add(message_of("m_3", "lea", start), {}, {})->seq == 3);

    // A newer document is not written over
    const std::string newer = R"({"schema":9,"messages":[],"later":true})";
    REQUIRE(blobs.write("messages", newer));
    auto later = DurableMessageStore::open(blobs);
    if (later)
    {
        CHECK((*later)->state() == DurableState::newer);
        CHECK_FALSE((*later)->add(message_of("m_4", "lea", start), {}, {}));
    }
    CHECK(std::string(blobs.read("messages", 4096, {})->value()) == newer);
}

TEST_CASE("account: a store changes only what is given, and a time not kept fails nothing after it")
{
    MemoryAccountStore store;
    REQUIRE(store.add_account("lea", all, false, start));
    const auto device = store.add_token(Shelf::token_of("lea"), "lea", "console", all);
    REQUIRE(device);
    ClientApp app;
    app.name    = "Paper Shelf";
    app.version = "1";
    const String name("Den");
    CHECK(store.update_device(device->id, nullptr, &app, {})->value().name == "console");
    const auto renamed = store.update_device(device->id, &name, nullptr, {});
    CHECK(renamed->value().name == "Den");
    CHECK(renamed->value().app->name == "Paper Shelf");
    CHECK_FALSE(store.update_device("d_none", &name, nullptr, {})->has_value());
    CHECK(store.used("d_none", start));

    MemoryBlobStore blobs;
    auto durable = DurableAccountStore::open(blobs);
    REQUIRE(durable);
    REQUIRE((*durable)->add_account("lea", all, false, start));
    const auto kept = (*durable)->add_token(Shelf::token_of("lea"), "lea", "console", all);
    REQUIRE(kept);
    blobs.set_failing(true);
    CHECK_FALSE((*durable)->used(kept->id, start));
    // Nothing to write again for it: an unknown device is still not found
    CHECK_FALSE((*durable)->revoke_device("d_none").value());
}

// The same for every caller (L-4.2-11), a square icon (L-4.2-13), served with no token at an address that
// holds its SHA-256 (L-4.2-14).
TEST_CASE("about: what the handshake says of the server, the same for every caller")
{
    Shelf shelf;
    const std::array<LocalizedText, 2> motds { LocalizedText { "en", "Welcome" },
        LocalizedText { "fr", "Bienvenue" } };
    const std::array<LocalizedText, 2> texts { LocalizedText { "fr", "L'etagere" },
        LocalizedText { "en", "The shelf" } };
    shelf.options.motds        = motds;
    shelf.options.about->texts = texts;
    shelf.remake();
    const auto read = [&](std::string_view who, std::string accept)
    { return shelf.go(who, "GET", "", {}, { { "Accept-Language", std::move(accept) } }); };
    const Reply french       = read("", "de, fr-CA;q=0.8, en;q=0.5");
    const json::Value* about = french.find("about");
    REQUIRE(about != nullptr);
    CHECK(french.text("motd") == "Bienvenue");
    CHECK(french.text("language") == "fr");
    CHECK(about->find("text")->text() == "L'etagere");
    CHECK(about->find("provider")->text() == "Camille");
    CHECK(about->find("website")->find("url")->text() == "https://shelf.example.org/#us");
    CHECK(about->find("website")->find("external")->boolean());
    CHECK(about->find("account_url")->text() == "https://shelf.example.org/me");
    const json::Value* icon = about->find("icon");
    REQUIRE(icon != nullptr);
    CHECK(icon->find("type")->text() == "image/png");
    CHECK(icon->find("width")->to_u64() == 64U);
    CHECK(read("lea", "en;q=0.1, fr;q=0").text("motd") == "Welcome");
    CHECK(read("lea", "de").text("language") == "en");
    CHECK(read("lea", "FR").text("language") == "fr");
    CHECK(read("lea", "fr;q=bad").text("language") == "en");

    // Its address answers whoever asks, with any token, and never changes
    const std::string url(icon->find("url")->text());
    for (const std::string_view who : { "", "lea", "nobody" })
    {
        const Reply served = shelf.get(who, url);
        CHECK(served.status() == 200);
        CHECK(served.header("Content-Type") == "image/png");
        CHECK(served.header("Cache-Control") == "public, max-age=31536000, immutable");
        CHECK(served.header("Vary").empty());
        const Reply again
            = shelf.go(who, "GET", url, {}, { { "If-None-Match", std::string(served.header("ETag")) } });
        CHECK(again.status() == 304);
        CHECK(again.header("Cache-Control").starts_with("public"));
    }
    refused(shelf.get("", url.substr(0, url.size() - 3) + "jpg"), 404, "not_found");
    const Reply posted = shelf.go("", "POST", url, "{}");
    CHECK(posted.status() == 405);
    CHECK(posted.header("Allow") == "GET, HEAD");

    // One text is in the server's language, and nothing says one without a text
    shelf.options.motds        = {};
    shelf.options.about->texts = {};
    shelf.options.language     = "pt-BR";
    shelf.remake();
    CHECK(read("", "fr").text("language") == "pt-BR");
    shelf.options.about.reset();
    shelf.remake();
    CHECK(read("", "fr").find("about") == nullptr);
    CHECK(read("", "fr").find("language") == nullptr);
    CHECK(shelf.get("", url).status() == 404);
}

TEST_CASE("about: what no client would read is refused when the server is made")
{
    Shelf shelf;
    const auto fails = [&](auto change)
    {
        ServerOptions options = shelf.options;
        options.about.emplace();
        change(*options.about);
        const auto made = Server::create(shelf.library, options, shelf.random, shelf.clock);
        CHECK_FALSE(made);
    };
    const std::string long_text(4097, 'x');
    const auto small = icon_of("Smaller than 64 pixels");
    fails([](ServerAbout& a) { a.provider = "a\nb"; });
    fails([](ServerAbout& a) { a.provider = " "; });
    fails([&](ServerAbout& a) { a.text = long_text; });
    fails([](ServerAbout& a) { a.website = "http://shelf.example.org/"; });
    fails([](ServerAbout& a) { a.website = "https://"; });
    fails([](ServerAbout& a) { a.website = "https://ada@shelf.example.org/"; });
    fails([](ServerAbout& a) { a.account_url = "javascript:alert(1)"; });
    fails([](ServerAbout& a) { a.icon = bytes_of("<svg/>"); });
    fails([&](ServerAbout& a) { a.icon = small; });

    const auto bad = [&](auto change)
    {
        ServerOptions options = shelf.options;
        change(options);
        CHECK_FALSE(Server::create(shelf.library, options, shelf.random, shelf.clock));
    };
    bad([](ServerOptions& o) { o.activity_days = 91; });
    bad([](ServerOptions& o) { o.message_limits.size = 500; });
    bad([](ServerOptions& o) { o.message_limits.size = 5000; });
    bad([](ServerOptions& o) { o.message_limits.per_minute = 0; });
    bad([](ServerOptions& o) { o.message_limits.kept = 0; });
    bad([](ServerOptions& o) { o.message_limits.days = 366; });
    bad(
        [](ServerOptions& o)
        {
            o.accounts = nullptr;
            o.requests = nullptr;
            o.saves    = nullptr;
            o.activity = nullptr;
        });
}

// Offered to a token alone (L-5.8-1), and no count nor list of a scope it lacks (L-5.8-2).
TEST_CASE("account: the account, and what each scope reads of it")
{
    Shelf shelf;
    shelf.pair("phone", "lea", little);
    const Reply whole = shelf.get("lea", "/account");
    CHECK(whole.status() == 200);
    REQUIRE(read_account_details(whole.response.body));
    CHECK(whole.text("name") == "lea");
    CHECK(whole.text("state") == "active");
    CHECK(whole.find("scopes")->items().size() == all.size());
    CHECK(whole.find("device")->find("current")->boolean());
    CHECK(whole.find("device")->find("device")->text() == "lea's console");
    for (const std::string_view key : { "saves", "requests", "messages", "unread" })
        CHECK(whole.find("totals")->find(key)->to_u64() == 0U);
    CHECK(whole.find("totals")->find("devices")->to_u64() == 2U);
    const Reply less = shelf.get("phone", "/account");
    CHECK(less.find("scopes") == nullptr);
    CHECK(less.find("totals")->members().empty());
    const Reply hello = shelf.get("phone", "");
    CHECK(hello.find("features")->find("account")->to_u64() == 1U);
    CHECK(hello.find("features")->find("messages")->to_u64() == 0U);
    CHECK(hello.find("limits")->find("activity_days")->to_u64() == 30U);
    CHECK(hello.find("limits")->find("message_size") == nullptr);
    CHECK(shelf.get("lea", "").find("limits")->find("message_size")->to_u64() == 2048U);
    CHECK(shelf.get("ada", "").find("limits")->find("message_days")->to_u64() == 90U);
    CHECK(shelf.get("ada", "").find("features")->find("messages")->to_u64() == 0U);
    refused(shelf.get("phone", "/account/devices"), 403, "forbidden");
    refused(shelf.get("phone", "/account/activity"), 403, "forbidden");
    refused(shelf.get("", "/account"), 401, "unauthorized");
    const Reply posted = shelf.go("lea", "POST", "/account", "{}");
    CHECK(posted.status() == 405);
    CHECK(shelf.go("lea", "GET", "/account/devices/current").header("Allow") == "PATCH, DELETE");

    shelf.options.accounts = nullptr;
    shelf.options.requests = nullptr;
    shelf.options.saves    = nullptr;
    shelf.options.activity = nullptr;
    shelf.options.messages = nullptr;
    shelf.remake();
    CHECK(shelf.get("", "/account").status() == 404);
    CHECK(shelf.get("", "").find("limits")->find("activity_days") == nullptr);
}

// Its own alone (L-5.8-3), to the minute and with no key nor address (L-5.8-4), a name refused (L-5.8-5).
TEST_CASE("account: its devices, the last paired first, with their app and when each came")
{
    Shelf shelf;
    shelf.clock.now += 90;
    shelf.pair("phone", "lea", little);
    const Reply page = shelf.get("lea", "/account/devices");
    REQUIRE(read_account_devices(page.response.body));
    CHECK(page.each("device") == Texts { "phone's console", "lea's console" });
    CHECK(page.number("total") == 2);
    CHECK(page.items()[0].find("current") == nullptr);
    CHECK(page.items()[0].find("last_used") == nullptr);
    CHECK(page.items()[1].find("current")->boolean());
    CHECK(page.items()[1].find("last_used")->text().ends_with(":00Z"));
    for (const std::string_view key : { "key", "user", "remote" })
        CHECK(page.items()[0].find(key) == nullptr);

    const Reply changed = shelf.go("lea", "PATCH", "/account/devices/current",
        R"({"schema":1,"device":" Living room ","app":{"name":"Paper Shelf","version":"3"}})");
    CHECK(changed.status() == 200);
    REQUIRE(read_account_device(changed.response.body));
    CHECK(changed.text("device") == "Living room");
    CHECK(changed.find("app")->find("version")->text() == "3");
    CHECK(changed.text("id") == shelf.device_id("lea"));
    const Reply seen = shelf.get("ada", "/admin/devices?user=lea");
    CHECK(seen.items()[0].find("app")->find("name")->text() == "Paper Shelf");
    CHECK(seen.items()[0].find("last_used") != nullptr);

    for (const std::string bad : { R"()", R"(,"device":"")", R"(,"device":"  ")", R"(,"device":"a\nb")",
             R"(,"device":"a\u0085b")", R"(,"device":3)", R"(,"app":{"name":"","version":"1"})",
             R"(,"device":"","app":{"name":"Paper Shelf","version":"1"})" })
    {
        CAPTURE(bad);
        refused(shelf.go("lea", "PATCH", "/account/devices/current", R"({"schema":1)" + bad + "}"), 400,
            "bad_request");
    }
    const std::string too_long = R"({"schema":1,"device":")" + repeated("\xC3\xA9", 257) + "\"}";
    refused(shelf.go("lea", "PATCH", "/account/devices/current", too_long), 400, "bad_request");
}

// At once (L-5.8-6), a frozen account's device too (L-5.8-7).
TEST_CASE("account: signing out, a frozen account too, and nothing else goes")
{
    for (const bool frozen : { false, true })
    {
        Shelf shelf;
        shelf.pair("phone", "lea", all);
        if (frozen)
        {
            REQUIRE(shelf.accounts.set_frozen("lea", true).value());
            refused(shelf.get("lea", "/account"), 403, "account_frozen");
        }
        CHECK(shelf.go("lea", "DELETE", "/account/devices/current").status() == 204);
        refused(shelf.go("lea", "DELETE", "/account/devices/current"), 401, "unauthorized");
        refused(shelf.go("", "DELETE", "/account/devices/current"), 401, "unauthorized");
        const auto left = shelf.accounts.devices("lea", start, {});
        REQUIRE(left);
        REQUIRE(left->size() == 1);
        CHECK((*left)[0].name == "phone's console");
    }
}

// Once a day for a file (L-5.8-11), given and kept for its days alone (L-5.8-12), erased at once (L-5.8-14).
TEST_CASE("account: the activity of every device, once a day for a file, erased at once")
{
    Shelf shelf;
    shelf.pair("phone", "lea", all);
    const Reply apps = shelf.get("lea", "/apps?platform=switch");
    REQUIRE(apps.status() == 200);
    const std::string file(apps.items()[0].find("file")->text());
    CHECK(shelf.go("lea", "HEAD", file).status() == 200);
    CHECK(shelf.get("lea", "/account/activity").items().empty());
    for (const std::string range : { "bytes=0-3", "bytes=4-7" })
        CHECK(shelf.go("lea", "GET", file, {}, { { "Range", range } }).status() == 206);
    CHECK(shelf
              .go("lea", "POST", "/requests",
                  R"({"schema":1,"platform":"switch","title_id":")" + std::string(absent) + "\"}")
              .status()
        == 201);
    CHECK(shelf.server->revoke_device(shelf.device_id("phone")).value());
    CHECK_FALSE(shelf.server->revoke_device("d_none").value());
    const Reply page = shelf.get("lea", "/account/activity");
    REQUIRE(read_account_activity(page.response.body));
    CHECK(page.each("kind") == Texts { "signed_out", "request", "download" });
    CHECK(page.each("device") == Texts { "phone's console", "lea's console", "lea's console" });
    CHECK(page.items()[2].find("title_id")->text() == game);
    CHECK(page.items()[2].find("name")->text() == "Gentle Hills");
    CHECK(page.items()[0].find("title_id") == nullptr);
    CHECK(shelf.get("lea", "/account/activity?page_size=2").find("next")->is_string());
    CHECK(shelf.get("noa", "/account/activity").items().empty());
    CHECK(shelf.go("lea", "DELETE", "/account/activity").status() == 204);
    CHECK(shelf.get("lea", "/account/activity").number("total") == 0);

    // Not shown past its days, whether it was erased yet or not
    CHECK(shelf.go("lea", "GET", file).status() == 200);
    shelf.clock.now += 30 * day - 1;
    CHECK(shelf.get("lea", "/account/activity").number("total") == 1);
    shelf.clock.now += 1;
    CHECK(shelf.get("lea", "/account/activity").number("total") == 0);

    // Without a store: the family, 0 days, an empty list
    shelf.options.activity = nullptr;
    shelf.remake();
    CHECK(shelf.get("lea", "").find("limits")->find("activity_days")->to_u64() == 0U);
    CHECK(shelf.get("lea", "/account/activity").items().empty());
    CHECK(shelf.go("lea", "DELETE", "/account/activity").status() == 204);
}

TEST_CASE("account: a pairing says its app, and signs in")
{
    Shelf shelf;
    const Reply asked = shelf.go("", "POST", "/pairing",
        R"({"schema":1,"device":"Den","scopes":["library","account","later"],)"
        R"("app":{"name":" Paper Shelf ","version":"2.1.0"}})");
    REQUIRE(asked.status() == 200);
    const Reply waiting = shelf.get("ada", "/admin/pairings");
    REQUIRE(waiting.items().size() == 1);
    CHECK(waiting.items()[0].find("app")->find("name")->text() == "Paper Shelf");
    CHECK(shelf
              .go("ada", "POST", "/admin/pairings/" + waiting.each("id")[0],
                  R"({"schema":1,"decision":"approve","user":"lea"})")
              .status()
        == 204);
    const Reply page = shelf.get("lea", "/account/devices");
    const auto names = page.each("device");
    const auto den   = std::ranges::find(names, "Den");
    REQUIRE(den != names.end());
    const json::Value& device = page.items()[static_cast<std::size_t>(den - names.begin())];
    CHECK(device.find("app")->find("version")->text() == "2.1.0");
    CHECK(shelf.get("lea", "/account/activity").each("kind") == Texts { "signed_in" });
    for (const std::string bad :
        { R"({"name":"Paper Shelf"})", R"({"name":" ","version":"1"})", R"("Paper")" })
        refused(shelf.go("", "POST", "/pairing",
                    R"({"schema":1,"device":"Den","scopes":["library"],"app":)" + bad + "}"),
            400, "bad_request");
}

// Those of the account's scope and the administrators (L-5.9-1), the device's name (L-5.9-4), no one else
// (L-5.9-5), the text as sent (L-5.9-7), members of the server's ignored (L-5.9-11), the mark that only goes
// up (L-5.9-14), removed from one view alone (L-5.9-15).
TEST_CASE("messages: a conversation, as each side sees it")
{
    Shelf shelf;
    const Reply sent = shelf.write("lea",
        R"("body":"Is it coming?\n<b>Thanks</b>","language":"en","level":"important","author":"Ada",)"
        R"("device":"forged","announcement":true,"reply_to":null)");
    CHECK(sent.status() == 201);
    REQUIRE(read_message(sent.response.body));
    CHECK(sent.text("body") == "Is it coming?\n<b>Thanks</b>");
    CHECK(sent.text("from") == "account");
    CHECK(sent.text("device") == "lea's console");
    for (const std::string_view key : { "level", "author", "announcement", "read", "user" })
        CHECK(sent.find(key) == nullptr);
    const Reply back = shelf.answer(R"("user":"lea","author":" Ada ","reply_to":")" + sent.text("id") + "\"");
    CHECK(back.status() == 201);
    CHECK(back.text("user") == "lea");
    CHECK(back.text("level") == "info");
    CHECK(back.text("author") == "Ada");
    CHECK(back.find("read") == nullptr);
    const Reply page = shelf.get("lea", "/messages");
    REQUIRE(read_messages(page.response.body));
    CHECK(page.each("id") == Texts { back.text("id"), sent.text("id") });
    CHECK(page.number("unread") == 1);
    CHECK_FALSE(page.items()[0].find("read")->boolean());
    CHECK(page.items()[0].find("user") == nullptr);
    const auto up_to = [&](std::string_view who, const std::string& id)
    { return shelf.go(who, "POST", "/messages/read", R"({"schema":1,"up_to":")" + id + "\"}"); };
    CHECK(up_to("lea", back.text("id")).status() == 204);
    CHECK(up_to("lea", sent.text("id")).status() == 204); // never back
    CHECK(shelf.get("lea", "/messages").number("unread") == 0);
    refused(up_to("noa", back.text("id")), 404, "not_found");
    refused(shelf.go("lea", "POST", "/messages/read", R"({"schema":1})"), 400, "bad_request");
    const Reply both = shelf.get("ada", "/admin/messages");
    REQUIRE(read_admin_messages(both.response.body));
    CHECK(both.each("user") == Texts { "lea", "lea" });
    CHECK(both.find("unread") == nullptr);
    CHECK(shelf.get("ada", "/admin/messages?user=nobody").items().empty());
    CHECK(shelf.get("noa", "/messages").items().empty());
    refused(shelf.go("noa", "DELETE", "/messages/" + sent.text("id")), 404, "not_found");
    refused(shelf.get("noa", "/admin/messages"), 403, "forbidden");
    refused(shelf.get("ada", "/messages"), 403, "forbidden");
    CHECK(shelf.go("lea", "DELETE", "/messages/" + sent.text("id")).status() == 204);
    CHECK(shelf.get("lea", "/messages").number("total") == 1);
    CHECK(shelf.get("ada", "/admin/messages?user=lea").number("total") == 2);

    shelf.options.messages = nullptr;
    shelf.remake();
    CHECK(shelf.get("lea", "/messages").status() == 404);
    CHECK(shelf.get("ada", "/admin/messages").status() == 404);
}

// A text beyond the limit or with controls (L-5.9-6), an answer to an unknown one (L-5.9-12), and without one
// recipient (L-5.9-16).
TEST_CASE("messages: what a server refuses of a message")
{
    Shelf shelf;
    shelf.options.message_limits.per_minute = 100;
    shelf.remake();
    const std::string fine = R"("body":"Hello")";
    for (const std::string bad : { R"("body":" \n ")", R"("body":"a\tb")", R"("body":"a\u0085b")",
             R"("body":3)", R"("language":"en")", R"("body":"Hello","language":"not a tag")",
             R"("body":"Hello","language":"fr-")", R"("body":"Hello","reply_to":"m_unknown")",
             R"("body":"Hello","reply_to":"")", R"("body":"Hello","subject":"a game")",
             R"("body":"Hello","subject":{"kind":"title","platform":"switch"})",
             R"("body":"Hello","subject":{"kind":"title","platform":"switch","title_id":"zz"})",
             R"("body":"Hello","subject":{"kind":"Odd one"})" })
    {
        CAPTURE(bad);
        refused(shelf.write("lea", bad), 400, "bad_request");
    }
    for (const std::string id : { R"("short")", "null", "3", R"("has a space in it.")" })
        refused(shelf.go("lea", "POST", "/messages", R"({"schema":1,"client_id":)" + id + "," + fine + "}"),
            400, "bad_request");
    // Its size is in bytes of UTF-8, and a 413 however long it is
    CHECK(shelf.write("lea", R"("body":")" + repeated("\xC3\xA9", 1024) + "\"").status() == 201);
    refused(shelf.write("lea", R"("body":")" + repeated("\xC3\xA9", 1025) + "\""), 413, "too_large");
    refused(shelf.write("lea", R"("body":")" + std::string(200'000, 'a') + "\""), 413, "too_large");

    for (const std::string bad :
        { R"()", R"("user":"lea","everyone":true)", R"("everyone":false)", R"("user":"nobody")",
            R"("user":"lea","level":"urgent")", R"("user":"lea","expires":"2020-01-01T00:00:00Z")",
            R"("user":"lea","expires":"tomorrow")", R"("user":"lea","author":"a\nb")",
            R"("user":"lea","author":" ")", R"("everyone":true,"reply_to":"m_x")" })
    {
        CAPTURE(bad);
        refused(shelf.answer(bad), 400, "bad_request");
    }
}

// Kept once and not counted again (L-5.9-9), another content refused (L-5.9-10), and the limits (L-5.9-13).
TEST_CASE("messages: the same client_id again is one message, and counts for nothing")
{
    Shelf shelf;
    shelf.options.message_limits.per_minute = 2;
    shelf.remake();
    const std::string again = R"({"schema":1,"client_id":"the-same-client-id-again","body":"Hello"})";
    const Reply first       = shelf.go("lea", "POST", "/messages", again);
    CHECK(first.status() == 201);
    for (int i = 0; i < 3; ++i)
    {
        const Reply kept = shelf.go("lea", "POST", "/messages", again);
        CHECK(kept.status() == 200);
        CHECK(kept.response.body == first.response.body);
    }
    refused(shelf.go("lea", "POST", "/messages",
                R"({"schema":1,"client_id":"the-same-client-id-again","body":"Else"})"),
        409, "conflict");
    CHECK(shelf.go("noa", "POST", "/messages", again).status() == 201); // another account's own
    CHECK(shelf.write("lea", R"("body":"Two")").status() == 201);
    const Reply late = shelf.write("lea", R"("body":"Three")");
    refused(late, 429, "slow_down");
    CHECK(late.header("Retry-After") == "60");
    CHECK(shelf.go("lea", "POST", "/messages", again).status() == 200);
    shelf.clock.now += 60;
    CHECK(shelf.write("lea", R"("body":"Three")").status() == 201);
}

// Seen by the accounts there were (L-5.9-17), removed from one view alone (L-5.9-15).
TEST_CASE("messages: an announcement, to the accounts there are, removed by each for itself")
{
    Shelf shelf;
    const Reply said
        = shelf.answer(R"("everyone":true,"level":"important","expires":"2099-01-01T00:00:00Z")");
    CHECK(said.status() == 201);
    CHECK(said.find("announcement")->boolean());
    CHECK(said.find("user") == nullptr);
    CHECK(said.text("expires") == "2099-01-01T00:00:00Z");
    REQUIRE(shelf.accounts.add_account("late", all, false, start));
    shelf.pair("late", "late", all);
    CHECK(shelf.get("late", "/messages").items().empty());
    CHECK(shelf.get("noa", "/messages").each("id") == Texts { said.text("id") });
    CHECK(shelf.go("lea", "DELETE", "/messages/" + said.text("id")).status() == 204);
    refused(shelf.go("lea", "DELETE", "/messages/" + said.text("id")), 404, "not_found");
    CHECK(shelf.get("noa", "/messages").number("total") == 1);
    CHECK(shelf.get("ada", "/admin/messages?user=noa").number("total") == 0);
    CHECK(shelf.get("ada", "/admin/messages").number("total") == 1);
}

// The name for who reads the library, and none said hidden or missing to a capped token (L-5.9-20).
TEST_CASE("messages: a subject has its name for who reads the library, and nothing under a rating cap")
{
    Shelf shelf;
    shelf.pair("mail", "lea", mail);
    const auto about = [](std::string_view title)
    {
        return R"("body":"Hello","subject":{"kind":"title","platform":"switch","title_id":")"
            + std::string(title) + R"(","name":"Forged"})";
    };
    const Reply known = shelf.write("lea", about(game));
    CHECK(known.find("subject")->find("name")->text() == "Gentle Hills");
    CHECK(known.find("subject")->find("title_id")->text() == game);
    const Reply unknown = shelf.write("lea", about(absent));
    CHECK(unknown.status() == 201);
    CHECK(unknown.find("subject")->find("name") == nullptr);
    const Reply later = shelf.write("lea", R"("body":"Hello","subject":{"kind":"album","id":"x"})");
    CHECK(later.status() == 201);
    CHECK(later.find("subject") == nullptr);
    const Reply homebrew = shelf.write("lea",
        R"("body":"Hello","subject":{"kind":"homebrew","platform":"switch","homebrew":"org.example.tide"})");
    CHECK(homebrew.find("subject")->find("homebrew")->text() == "org.example.tide");
    CHECK(shelf.get("mail", "/messages").items()[3].find("subject")->find("name") == nullptr);

    // A child's console
    const Reply asked = shelf.go(
        "", "POST", "/pairing", R"({"schema":1,"device":"Den","scopes":["library","messages","account"]})");
    const Reply waiting = shelf.get("ada", "/admin/pairings");
    CHECK(shelf
              .go("ada", "POST", "/admin/pairings/" + waiting.each("id")[0],
                  R"({"schema":1,"decision":"approve","user":"lea","rating_cap":{"age":3,"unrated":"hide"}})")
              .status()
        == 204);
    const std::string poll = asked.text("poll");
    const Reply paired     = shelf.get("", poll);
    REQUIRE(paired.status() == 200);
    const std::string token = paired.text("token");
    const Reply child = shelf.go("", "GET", "/messages", {}, { { "Authorization", "Bearer " + token } });
    REQUIRE(child.status() == 200);
    REQUIRE(child.items().size() == 4);
    for (const json::Value& item : child.items())
        CHECK(item.find("subject") == nullptr);
    // Nor what the account did with a title above it (L-5.8-13)
    const Reply apps = shelf.get("lea", "/apps?platform=switch");
    CHECK(shelf.get("lea", std::string(apps.items()[0].find("file")->text())).status() == 200);
    CHECK(shelf.get("lea", "/account/activity").each("kind") == Texts { "download", "signed_in" });
    const Reply seen
        = shelf.go("", "GET", "/account/activity", {}, { { "Authorization", "Bearer " + token } });
    REQUIRE(seen.status() == 200);
    CHECK(seen.each("kind") == Texts { "signed_in" });
}

// Beyond `messages_kept` and `message_days` (L-5.9-18, L-5.9-19).
TEST_CASE("messages: erased in number and in time, and with the account")
{
    Shelf shelf;
    shelf.options.message_limits.kept = 2;
    shelf.options.message_limits.days = 1;
    shelf.remake();
    for (const std::string text : { "one", "two", "three" })
        CHECK(shelf.write("lea", R"("body":")" + text + "\"").status() == 201);
    CHECK(shelf.get("lea", "/messages").each("body") == Texts { "three", "two" });
    shelf.clock.now += day;
    CHECK(shelf.get("lea", "/messages").items().empty());
    CHECK(shelf.write("noa", R"("body":"four")").status() == 201);
    CHECK(ids_of(shelf.messages.every("", {})).size() == 1);
    CHECK(shelf.write("lea", R"("body":"five")").status() == 201);
    const auto kept = shelf.server->messages("lea");
    REQUIRE(kept);
    CHECK(kept->size() == 1);
    CHECK(shelf.go("ada", "DELETE", "/admin/users/lea?confirm=lea").status() == 204);
    CHECK(ids_of(shelf.messages.every("lea", {})).empty());
    CHECK(ids_of(shelf.activity.activity("lea", 0, {})).empty());
}

// Its id, who wrote it and a count, never the text (L-18.2-3).
TEST_CASE("messages: the event tells each caller only what it may know")
{
    Shelf shelf;
    const std::string since = shelf.since("lea");
    const Reply wrote       = shelf.write("lea", R"("body":"A secret")");
    const std::string id    = wrote.text("id");
    CHECK(shelf.events("lea", since)
        == Texts { R"({"schema":1,"id":")" + id + R"(","from":"account","unread":0})" });
    CHECK(shelf.events("ada", since)
        == Texts { R"({"schema":1,"id":")" + id + R"(","from":"account","user":"lea"})" });
    CHECK(shelf.events("noa", since).empty());
    const Reply said = shelf.answer(R"("everyone":true)");
    CHECK(shelf.events("noa", since)
        == Texts { R"({"schema":1,"id":")" + said.text("id") + R"(","from":"server","unread":1})" });
    CHECK(shelf.events("ada", since).back()
        == R"({"schema":1,"id":")" + said.text("id") + R"(","from":"server"})");
    CHECK(shelf.go("lea", "POST", "/messages/read", R"({"schema":1,"up_to":")" + said.text("id") + "\"}")
              .status()
        == 204);
    CHECK(shelf.events("lea", since).back() == R"({"schema":1,"unread":0})");
    CHECK(shelf.events("ada", since).size() == 2);
    CHECK(shelf.events("noa", since).size() == 1);

    const auto read = read_message_event(shelf.events("lea", since).front());
    REQUIRE(read);
    REQUIRE(*read);
    CHECK(std::string((*read)->id) == id);
    CHECK((*read)->unread == 0U);
    CHECK_FALSE(read_message_event(R"({"schema":1})"));
    CHECK_FALSE(read_message_event(R"({"schema":2})")->has_value());
}

TEST_CASE("messages: the event comes back from the log with each account's count")
{
    MemoryBlobStore blobs;
    Shelf shelf;
    std::string since;
    {
        DurableEventLog log(blobs);
        shelf.options.event_log = &log;
        shelf.remake();
        since = shelf.since("lea");
        CHECK(shelf.answer(R"("user":"lea")").status() == 201);
        CHECK(shelf.answer(R"("everyone":true)").status() == 201);
        shelf.server.reset();
    }
    DurableEventLog log(blobs);
    shelf.options.event_log = &log;
    shelf.remake();
    const auto lea = shelf.events("lea", since);
    REQUIRE(lea.size() == 2);
    CHECK(lea[0].ends_with(R"("unread":1})"));
    CHECK(lea[1].ends_with(R"("unread":2})"));
    CHECK(shelf.events("noa", since).size() == 1);
    CHECK(shelf.events("ada", since).size() == 2);
    shelf.server.reset(); // before its log
}

TEST_CASE("messages: the app's own pages write")
{
    Shelf shelf;
    StoredSubject subject;
    subject.kind     = "title";
    subject.platform = "switch";
    subject.ident    = game;
    ServerMessage message;
    message.body    = "Here it is";
    message.user    = "lea";
    message.by      = "ada";
    message.author  = "Ada";
    message.subject = subject;
    const auto made = shelf.server->write_message(message);
    REQUIRE(made);
    CHECK(made->from_server);
    CHECK(made->client_id.size() == 24);
    const auto kept = shelf.server->messages("lea");
    REQUIRE(kept);
    REQUIRE(kept->size() == 1);
    CHECK((*kept)[0].id == made->id);
    CHECK(shelf.get("lea", "/messages").number("unread") == 1);
    CHECK_FALSE(shelf.get("ada", "/admin/messages").response.body.contains("\"by\""));
    message.user       = {};
    const auto nowhere = shelf.server->write_message(message);
    REQUIRE_FALSE(nowhere);
    CHECK(nowhere.error().category() == Category::usage);
    message.user           = "lea";
    message.subject->ident = "zz";
    CHECK_FALSE(shelf.server->write_message(message));
}

// A kind it does not know is told apart (L-5.8-10), the same client_id sent again (L-5.9-8), the icon with no
// token (L-4.2-17).
TEST_CASE("account: the client, against the server")
{
    Shelf shelf;
    shelf.options.message_limits.per_minute = 100;
    shelf.remake();
    Connected client(shelf, "lea");
    Connected ada(shelf, "ada");
    const auto me = client->account();
    REQUIRE(me);
    REQUIRE(*me);
    CHECK((*me)->name == "lea");
    AccountDeviceUpdate change;
    change.device = "Den";
    change.app.emplace();
    change.app->name    = "Paper Shelf";
    change.app->version = "2";
    const auto changed  = client->update_current_device(change);
    REQUIRE(changed);
    CHECK((*changed)->device == "Den");
    PageQuery one;
    one.page_size      = 1;
    const auto devices = client->account_devices(one);
    REQUIRE(devices);
    CHECK((*devices)->items.front().app->version == "2");
    RequestCreate wish;
    wish.platform = "switch";
    wish.title_id = absent;
    REQUIRE(client->request_title(wish));
    const auto activity = client->account_activity();
    REQUIRE(activity);
    REQUIRE((*activity)->items.size() == 1);
    CHECK(is_activity_kind((*activity)->items[0].kind));
    CHECK_FALSE(is_activity_kind("played"));
    REQUIRE(client->erase_activity());
    CHECK((*client->account_activity())->items.empty());

    MessageCreate draft;
    draft.client_id = client->new_client_id().value();
    draft.body      = "Hello";
    draft.language  = "en";
    draft.subject.emplace();
    draft.subject->kind     = "title";
    draft.subject->platform = "switch";
    draft.subject->title_id = game;
    const auto sent         = client->send_message(draft);
    REQUIRE(sent);
    CHECK((*client->send_message(draft))->id == (*sent)->id);
    draft.body       = "Else";
    const auto other = client->send_message(draft);
    REQUIRE_FALSE(other);
    CHECK(other.error().code() == Code::conflict);
    AdminMessageCreate answer;
    answer.client_id    = ada->new_client_id().value();
    answer.body         = "Hi";
    answer.user         = "lea";
    answer.reply_to     = (*sent)->id;
    answer.author       = "Ada";
    const auto answered = ada->send_admin_message(answer);
    REQUIRE(answered);
    auto page = client->messages();
    REQUIRE(page);
    CHECK((*page)->unread == 1U);
    CHECK((*page)->items.front().id == (*answered)->id);
    REQUIRE(client->mark_messages_read((*answered)->id));
    CHECK((*client->messages())->unread == 0U);
    REQUIRE(client->remove_message((*sent)->id));
    CHECK((*client->messages())->items.size() == 1);
    CHECK((*ada->admin_messages("lea"))->items.size() == 2);
    CHECK((*ada->admin_messages())->items.size() == 2);

    const auto icon = client->server_icon();
    REQUIRE(icon);
    CHECK_FALSE(client.transport.last_authorized);
    CHECK(std::ranges::equal(*icon, shelf.icon));

    // The size is the server's, once its handshake is read
    draft.client_id = client->new_client_id().value();
    draft.body      = repeated("\xC3\xA9", 1025);
    const auto big  = client->send_message(draft);
    REQUIRE_FALSE(big);
    CHECK(big.error().category() == Category::usage);

    CHECK(client->sign_out().value());
    CHECK_FALSE(client->has_token());
    CHECK_FALSE(client->account());
}

TEST_CASE("account: what a client refuses before it sends")
{
    Shelf shelf;
    Connected client(shelf, "lea");
    Connected ada(shelf, "ada");
    const String fine = client->new_client_id().value();
    const auto text   = [&](std::string_view body, std::string_view id)
    {
        MessageCreate message;
        message.body      = body;
        message.client_id = id;
        const auto sent   = client->send_message(message);
        REQUIRE_FALSE(sent);
        CHECK(sent.error().category() == Category::usage);
    };
    text(" ", fine);
    text("a\tb", fine);
    text("a", "short");
    const auto said = [&](std::string_view user, bool everyone, std::string_view reply_to)
    {
        AdminMessageCreate message;
        message.body      = "a";
        message.client_id = fine;
        message.user      = user;
        message.reply_to  = reply_to;
        if (everyone)
            message.everyone = true;
        CHECK_FALSE(ada->send_admin_message(message));
    };
    said("", false, "");
    said("lea", true, "");
    said("", true, "m_1");
    CHECK_FALSE(client->update_current_device({}));
    AccountDeviceUpdate change;
    change.device = "a\nb";
    CHECK_FALSE(client->update_current_device(change));
    CHECK_FALSE(client->remove_message(""));
    CHECK_FALSE(client->mark_messages_read(""));
    CHECK(shelf.messages.every("", {})->empty());
    CHECK_FALSE(client->admin_messages());
}

// The token goes whatever the answer (L-5.8-8), and only a 204 or a dead token says that the access is
// gone (L-5.8-9).
TEST_CASE("account: signing out forgets the token whatever the answer")
{
    struct Case
    {
        std::uint16_t status;
        std::string_view code;
        bool gone;
    };
    for (const Case& c : { Case { 204, "", true }, Case { 401, "unauthorized", true },
             Case { 401, "signature_expired", false }, Case { 404, "not_found", false },
             Case { 0, "", false } })
    {
        CAPTURE(c.status);
        FakeTransport transport;
        transport.respond = [&](const lantern::test::Recorded& request)
        {
            Answer out;
            if (request.url.ends_with("/.well-known/lantern"))
            {
                // `account` is not offered: the server is asked all the same
                out.body = R"({"schema":1,"uid":"6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14","name":"Shelf",)"
                           R"("base":"/api/lantern","versions":[1],"platforms":["switch"],)"
                           R"("account":{"state":"active","scopes":["library"]},"features":{"library":1}})";
                return out;
            }
            CHECK(request.method == "DELETE");
            CHECK(request.url.ends_with("/v1/account/devices/current"));
            CHECK(*request.header("Authorization") == "Bearer et_secret-0123456789");
            if (c.status == 0)
            {
                out.cut_after = 0;
                return out;
            }
            out.status = c.status;
            if (c.status != 204)
            {
                out.headers = { { "Content-Type", "application/problem+json" } };
                out.body = R"({"schema":1,"title":"t","status":)" + std::to_string(c.status) + R"(,"code":")"
                    + std::string(c.code) + "\"}";
            }
            return out;
        };
        ClientConfig config;
        config.origin     = "https://shelf.example.org";
        config.user_agent = "LanternTests/0.7";
        auto client       = Client::create(transport, config);
        REQUIRE(client);
        REQUIRE(client->set_bearer_token("et_secret-0123456789"));
        REQUIRE(client->handshake());
        CHECK(client->sign_out().value() == c.gone);
        CHECK_FALSE(client->has_token());
    }
}
