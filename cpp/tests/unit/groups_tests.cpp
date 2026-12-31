// One account's devices together (SPEC.md § 28): the vectors, and the client against the server core called
// in memory, with memory and durable stores. Every name and key here is made up.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <lantern/lantern.hpp>

#include "support.hpp"

using namespace lantern;
using lantern::test::spec_file;

namespace
{

constexpr std::string_view uid  = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
constexpr std::string_view game = "org.example.frostline";
constexpr std::int64_t start    = 1'799'000'000;
constexpr std::array<std::string_view, 3> scopes { "library", "saves", "groups" };
constexpr std::array<std::string_view, 2> without { "library", "saves" };

json::Document vectors()
{
    const std::string text = spec_file("vectors/groups.json");
    REQUIRE_FALSE(text.empty());
    auto document = json::parse(text);
    REQUIRE(document);
    return std::move(*document);
}

std::string_view text_at(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    return found != nullptr && found->is_string() ? found->text() : std::string_view {};
}

std::optional<std::uint64_t> number_at(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    return found != nullptr && found->is_number() ? found->to_u64() : std::nullopt;
}

bool flag_at(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    return found != nullptr && found->kind() == json::Kind::boolean && found->boolean();
}

std::span<const std::byte> bytes_of(std::string_view text)
{
    return std::as_bytes(std::span(text.data(), text.size()));
}

std::string text_of(std::span<const std::byte> bytes)
{
    return { reinterpret_cast<const char*>(bytes.data()), bytes.size() };
}

SaveKeyBytes key_of(std::string_view hex)
{
    SaveKeyBytes out {};
    const auto nibble = [](char c) { return static_cast<std::uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10); };
    REQUIRE(hex.size() == 64);
    for (std::size_t i = 0; i < 32; ++i)
        out[i] = static_cast<std::uint8_t>(nibble(hex[2 * i]) << 4U | nibble(hex[2 * i + 1]));
    return out;
}

GroupKey group_of(const json::Value& one)
{
    const auto key = GroupKey::from_save_key(
        SaveKey::from_bytes(key_of(text_at(one, "save_key"))), text_at(one, "homebrew"));
    REQUIRE(key);
    return *key;
}

class CountingRandom final : public RandomSource
{
  public:
    // Each its own stream: two clients of one device never sign with the same nonce
    CountingRandom()
    {
        static std::uint64_t made = 0;
        counter_                  = ++made << 32U;
    }

    Result<void> fill(std::span<std::uint8_t> out) override
    {
        for (std::size_t at = 0; at < out.size(); at += 32)
        {
            const Digest block = Sha256::of(std::string_view("groups:" + std::to_string(counter_++)));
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

// Three paired consoles of one account, one of another, and one without the scope, each with its device key.
struct Home
{
    static constexpr std::array<std::string_view, 5> tokens { "et_lea-0123456789abcdef0123456789abcdef",
        "et_two-0123456789abcdef0123456789abcdef", "et_noa-0123456789abcdef0123456789abcdef",
        "et_sam-0123456789abcdef0123456789abcdef", "et_old-0123456789abcdef0123456789abcdef" };
    static constexpr std::array<std::string_view, 5> users { "lea", "lea", "noa", "sam", "lea" };

    MemoryLibrary library { "/api/lantern" };
    CountingRandom random;
    FakeClock clock;
    MemoryAccountStore accounts;
    MemorySaveStore saves;
    MemoryGroupStore memory;
    ServerOptions options;
    std::optional<Server> server;

    explicit Home(GroupStore* store = nullptr, bool encrypted = true, bool groups_on = true)
    {
        REQUIRE(accounts.add_account("lea", scopes));
        REQUIRE(accounts.add_account("noa", scopes));
        REQUIRE(accounts.add_account("sam", without));
        for (std::size_t i = 0; i < tokens.size(); ++i)
        {
            const std::optional<PublicKey> key
                = i == 4 ? std::nullopt : std::optional<PublicKey>(key_for(i).public_key());
            const auto held = i == 3 ? std::span<const std::string_view>(without)
                                     : std::span<const std::string_view>(scopes);
            REQUIRE(accounts.add_token(tokens[i], users[i], "A console", held, key, start));
        }
        options.uid             = uid;
        options.name            = "Test shelf";
        options.scheme          = "http";
        options.accounts        = &accounts;
        options.saves           = &saves;
        options.encrypted_saves = encrypted;
        options.groups          = store != nullptr ? store : &memory;
        options.groups_on       = groups_on;
        remake();
    }

    static DeviceKey key_for(std::size_t who)
    {
        KeySeed seed {};
        seed.fill(static_cast<std::uint8_t>(who + 1));
        return DeviceKey::from_seed(seed);
    }

    void remake()
    {
        server.reset();
        auto made = Server::create(library, options, random, clock);
        REQUIRE(made);
        server.emplace(std::move(*made));
    }
};

// Sends what a Client asks straight to the server.
class Loop final : public Transport
{
  public:
    explicit Loop(Home& home)
        : home_(&home)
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
        asked.method                  = method_name(request.method);
        asked.path                    = parsed->path;
        asked.query                   = query;
        asked.headers                 = headers;
        asked.body                    = request.body;
        asked.scheme                  = "http";
        asked.target                  = target;
        asked.remote                  = "192.0.2.10";
        last_body                     = text_of(request.body);
        const ServerResponse response = home_->server->handle(asked);
        if (!handler.on_status(response.status))
            return {};
        for (const auto& [name, value] : response.headers.entries())
        {
            if (!handler.on_header(name, value))
                return {};
        }
        static_cast<void>(handler.on_body(bytes_of(response.body)));
        return {};
    }

    std::string last_body;

  private:
    Home* home_;
};

struct Console
{
    Loop transport;
    CountingRandom random;
    std::optional<Client> client;

    Console(Home& home, std::size_t who)
        : transport(home)
    {
        ClientConfig config;
        config.origin     = "http://127.0.0.1";
        config.user_agent = "LanternTests/0.12";
        config.platform   = "switch";
        config.random     = &random;
        config.clock      = &home.clock;
        auto made         = Client::create(transport, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        REQUIRE(client->set_credentials(Home::tokens[who], Home::key_for(who)));
        const auto hello = client->handshake();
        REQUIRE(hello);
        REQUIRE(*hello);
    }

    Client* operator->() { return &*client; }

    GroupExchange exchange(std::span<const SealedGroupDocument> documents = {}, std::string_view since = {})
    {
        auto answer = client->group_exchange(game, documents, since);
        REQUIRE(answer);
        REQUIRE(*answer);
        return **answer;
    }
};

GroupKey test_key(std::string_view homebrew = game)
{
    SaveKeyBytes bytes {};
    bytes.fill(7);
    const auto key = GroupKey::from_save_key(SaveKey::from_bytes(bytes), homebrew);
    REQUIRE(key);
    return *key;
}

SealedGroupDocument sealed(
    std::string_view name, std::uint64_t seq, std::string_view device = "d_1", std::size_t size = 40)
{
    CountingRandom random;
    const std::string plain(size, 'x');
    const auto out = test_key().seal(device, name, seq, bytes_of(plain), random);
    REQUIRE(out);
    return *out;
}

} // namespace

TEST_CASE("groups: the vectors' keys (L-28-14, L-28-15)")
{
    const json::Document doc = vectors();
    for (const json::Value& one : doc.root().find("keys")->items())
    {
        const GroupKey key = group_of(one);
        CHECK(key.bytes() == key_of(text_at(one, "group_key")));
        CHECK(key.key_id() == text_at(one, "key_id"));
        // A process that only exchanges is given these two alone
        const auto alone = GroupKey::create(key.homebrew(), key.bytes(), key.key_id());
        REQUIRE(alone);
        CHECK(alone->bytes() == key.bytes());
    }
    CHECK_FALSE(GroupKey::create("Not An Id", {}, "0123456789abcdef"));
    CHECK_FALSE(GroupKey::create(game, {}, "0123456789ABCDEF"));
}

TEST_CASE("groups: the vectors' sealed documents (L-28-9, L-28-16, L-28-18, L-28-19)")
{
    const json::Document doc = vectors();
    for (const json::Value& one : doc.root().find("sealed")->items())
    {
        const GroupKey key = group_of(one);
        WrapNonce nonce {};
        const std::string_view hex = text_at(one, "nonce");
        REQUIRE(hex.size() == 48);
        for (std::size_t i = 0; i < 24; ++i)
            nonce[i] = static_cast<std::uint8_t>(std::stoul(std::string(hex.substr(2 * i, 2)), nullptr, 16));
        const std::string_view plain = text_at(one, "plaintext");
        const auto made              = key.seal(text_at(one, "device_id"), text_at(one, "document"),
                         *number_at(one, "seq"), bytes_of(plain), nonce);
        REQUIRE(made);
        String written;
        base64_encode(
            std::span(reinterpret_cast<const std::uint8_t*>(made->sealed.data()), made->sealed.size()),
            written);
        CHECK(std::string_view(written) == text_at(one, "sealed"));
        const auto opened = key.open_text(
            text_at(one, "device_id"), text_at(one, "document"), *number_at(one, "seq"), written);
        REQUIRE(opened);
        CHECK(text_of(*opened) == plain);
        const auto id = group_key_id(made->sealed);
        REQUIRE(id);
        CHECK(std::string_view(id->data(), id->size()) == key.key_id());
    }
    for (const json::Value& one : doc.root().find("refused")->items())
    {
        const auto opened = group_of(one).open_text(text_at(one, "device_id"), text_at(one, "document"),
            *number_at(one, "seq"), text_at(one, "sealed"));
        CHECK_MESSAGE(!opened, text_at(one, "name"));
    }
}

TEST_CASE("groups: the vectors' rules (L-28-21, L-28-22, L-28-24, L-28-26 to L-28-28, L-28-31, L-28-33, "
          "L-28-34, L-28-40)")
{
    const json::Document doc = vectors();
    const json::Value& root  = doc.root();
    for (const json::Value& one : root.find("takes")->items())
        CHECK(group_takes(number_at(one, "highest"), *number_at(one, "seq")) == flag_at(one, "takes"));
    for (const json::Value& one : root.find("seqs")->items())
        CHECK(next_group_seq(number_at(one, "last"), static_cast<std::int64_t>(*number_at(one, "now")))
            == *number_at(one, "seq"));
    for (const json::Value& one : root.find("aways")->items())
        CHECK(group_member_away(static_cast<std::uint32_t>(*number_at(one, "every")), number_at(one, "quiet"))
            == flag_at(one, "away"));
    for (const json::Value& one : root.find("resends")->items())
    {
        const auto turns = [&](std::string_view key)
        {
            std::vector<GroupTurn> out;
            for (const json::Member& member : one.find(key)->members())
                out.emplace_back(member.key, *member.value.to_u64());
            return out;
        };
        const auto again = group_to_resend(turns("sent"), turns("listed"));
        std::vector<std::string_view> expected;
        for (const json::Value& name : one.find("again")->items())
            expected.push_back(name.text());
        CHECK(std::ranges::equal(again, expected));
    }
    for (const json::Value& one : root.find("answers")->items())
    {
        const auto status = number_at(one, "status");
        const auto answer = read_group_answer(
            status ? std::optional<std::uint16_t>(static_cast<std::uint16_t>(*status)) : std::nullopt,
            text_at(one, "code"), flag_at(one, "took_part"), number_at(one, "offered"));
        const std::string_view said = answer == GroupAnswer::ok ? "ok"
            : answer == GroupAnswer::withdrawn                  ? "withdrawn"
                                                                : "unreachable";
        CHECK_MESSAGE(said == text_at(one, "is"), text_at(one, "name"));
    }
    for (const json::Value& one : root.find("members")->items())
    {
        std::vector<std::string_view> confirmed;
        for (const json::Value& member : one.find("confirmed")->items())
            confirmed.push_back(member.text());
        std::vector<GroupBinding> devices;
        for (const json::Member& member : one.find("devices")->members())
            devices.emplace_back(member.key, member.value.text());
        const auto does = judge_group_member(
            confirmed, devices, text_at(one, "own"), text_at(one, "member"), text_at(one, "device_id"));
        const std::string_view said = does == GroupMember::take ? "take"
            : does == GroupMember::ask                          ? "ask"
            : does == GroupMember::changed                      ? "changed"
                                                                : "ignore";
        CHECK_MESSAGE(said == text_at(one, "does"), text_at(one, "name"));
    }
    for (const json::Value& one : root.find("minutes")->items())
    {
        std::vector<std::optional<std::uint64_t>> told;
        for (const json::Value& value : one.find("told")->items())
            told.push_back(value.is_number() ? value.to_u64() : std::nullopt);
        CHECK(group_day_count(number_at(one, "taken"), told) == number_at(one, "keeps"));
    }
}

TEST_CASE("groups: a plaintext is written and read (L-28-20, L-28-23)")
{
    const auto presence = group_presence("5a0c3e11", 60);
    REQUIRE(presence);
    CHECK(std::string_view(*presence) == R"({"schema":1,"member":"5a0c3e11","every":60})");
    const auto read = read_group_plaintext("presence", bytes_of(*presence));
    REQUIRE(read);
    CHECK(read->every == 60U);
    const auto state = group_document("5a0c3e11", R"({"schema":1,"minutes":40})");
    REQUIRE(state);
    const auto back = read_group_plaintext("state", bytes_of(*state));
    REQUIRE(back);
    REQUIRE(back->doc);
    CHECK(std::string_view(*back->doc) == R"({"schema":1,"minutes":40})");
    const auto withdrawn = group_document("5a0c3e11", std::nullopt);
    REQUIRE(withdrawn);
    const auto gone = read_group_plaintext("state", bytes_of(*withdrawn));
    REQUIRE(gone);
    CHECK_FALSE(gone->doc);
    CHECK_FALSE(group_presence("Not A Member", 60));
    CHECK_FALSE(group_presence("5a0c3e11", 29));
    CHECK_FALSE(group_document("5a0c3e11", "[1]"));
    for (const std::string_view bad :
        { R"({"schema":2,"member":"a","doc":null})", R"({"schema":1,"member":"A","doc":null})",
            R"({"schema":1,"member":"a"})", R"({"schema":1,"member":"a","doc":3})", "[]", "not json" })
        CHECK_FALSE(read_group_plaintext("state", bytes_of(bad)));
    CHECK_FALSE(read_group_plaintext("presence", bytes_of(R"({"schema":1,"member":"a","every":901})")));
}

TEST_CASE("groups: offered to a bound token with the scope, where encrypted saves are (L-28-1, L-28-2)")
{
    Home home;
    Console lea(home, 0);
    CHECK(lea->offers(Family::groups) == 1);
    CHECK(lea->groups_open());
    Console sam(home, 3); // no scope
    CHECK(sam->offers(Family::groups) == 0);
    CHECK_FALSE(sam->group_exchange(game));
    Home clear(nullptr, false);
    Console there(clear, 0);
    CHECK(there->offers(Family::groups) == 0);
    Home off(nullptr, true, false);
    Console later(off, 0);
    CHECK(later->offers(Family::groups) == 0);
    REQUIRE(off.server->set_groups_on(true));
    Console again(off, 0);
    CHECK(again->offers(Family::groups) == 1);
}

TEST_CASE("groups: the client and the server core (L-28-6, L-28-7, L-28-8, L-28-9, L-28-10)")
{
    Home home;
    Console lea(home, 0);
    Console two(home, 1);
    Console noa(home, 2);

    const std::array first { sealed("presence", 100), sealed("state", 100) };
    const GroupExchange one = lea.exchange(first);
    REQUIRE(one.devices.size() == 1);
    CHECK(one.devices[0].current);
    CHECK(one.devices[0].documents.size() == 2);
    CHECK(one.devices[0].documents[0].sealed.empty());

    const GroupExchange other = two.exchange();
    REQUIRE(other.devices.size() == 2);
    CHECK(other.devices[0].documents.empty());
    CHECK_FALSE(other.devices[1].current);
    CHECK_FALSE(other.devices[1].seen.empty());
    REQUIRE(other.devices[1].documents.size() == 2);
    CHECK_FALSE(other.devices[1].documents[0].sealed.empty());

    // Sent again, or older: ignored. Since: only what was stored after
    const std::array again { sealed("presence", 100), sealed("state", 99) };
    static_cast<void>(lea.exchange(again));
    const GroupExchange nothing = two.exchange({}, other.since);
    REQUIRE(nothing.devices.size() == 2);
    CHECK(nothing.devices[1].documents.empty());
    CHECK(two.exchange({}, "g_999999").devices[1].documents.size() == 2);
    CHECK(two.exchange({}, "nonsense").devices[1].documents.size() == 2);
    const std::array newer { sealed("presence", 101) };
    static_cast<void>(lea.exchange(newer));
    const GroupExchange moved = two.exchange({}, other.since);
    REQUIRE(moved.devices[1].documents.size() == 1);
    CHECK(moved.devices[1].documents[0].seq == 101);

    // Another account sees nothing
    CHECK(noa.exchange().devices.size() == 1);

    // Nothing unsealed leaves the client
    SealedGroupDocument plain;
    plain.name = "state";
    plain.seq  = 200;
    plain.sealed.resize(64, std::byte { 'x' });
    CHECK_FALSE(lea->group_exchange(game, std::span(&plain, 1)));
    const std::array twice { sealed("state", 200), sealed("state", 201) };
    CHECK_FALSE(lea->group_exchange(game, twice));
}

TEST_CASE("groups: closed to new ones, sixteen names and eight homebrews (L-28-5, L-28-10)")
{
    Home home;
    Console lea(home, 0);
    Console two(home, 1);
    const std::array first { sealed("presence", 1) };
    static_cast<void>(lea.exchange(first));
    home.server->set_groups_new(false);
    Console late(home, 1);
    CHECK_FALSE(late->groups_open());
    const auto refused = late->group_exchange(game, first);
    REQUIRE_FALSE(refused);
    CHECK(refused.error().code() == Code::forbidden);
    CHECK(read_group_answer(refused.error(), false) == GroupAnswer::ok);
    CHECK(late->group_exchange(game)); // and goes on reading
    CHECK(lea->group_exchange(game, first)); // one that takes part goes on
    home.server->set_groups_new(true);

    std::vector<SealedGroupDocument> many;
    for (std::size_t i = 0; i < group_names_limit; ++i)
        many.push_back(sealed("n" + std::to_string(i), 1));
    const auto full = two->group_exchange(game, many);
    REQUIRE(full);
    const std::array extra { sealed("one_more", 1) };
    const auto over = two->group_exchange(game, extra);
    REQUIRE_FALSE(over);
    CHECK(over.error().code() == Code::too_large);

    for (std::size_t i = 1; i < group_homebrews_limit; ++i)
        REQUIRE(two->group_exchange("org.example.frostline-" + std::to_string(i), first));
    const auto ninth = two->group_exchange("org.example.lamp", first);
    REQUIRE_FALSE(ninth);
    CHECK(ninth.error().code() == Code::too_large);
}

TEST_CASE("groups: erased by the device, the account, a sign out and the owner's switch (L-28-12, L-28-38)")
{
    Home home;
    Console lea(home, 0);
    Console two(home, 1);
    const std::array document { sealed("presence", 1) };
    const auto others = [&]
    {
        const GroupExchange answer = lea.exchange();
        return answer.devices.size() - 1;
    };
    static_cast<void>(two.exchange(document));
    CHECK(others() == 1);
    REQUIRE(two->group_leave(game));
    CHECK(others() == 0);
    REQUIRE(two->group_leave(game)); // even when there was nothing

    static_cast<void>(lea.exchange(document));
    static_cast<void>(two.exchange(document));
    REQUIRE(two->group_erase(game));
    CHECK(lea.exchange().devices[0].documents.empty());
    CHECK(others() == 0);

    static_cast<void>(two.exchange(document));
    const std::string gone(two.exchange().devices[0].device_id);
    REQUIRE(home.server->revoke_device(gone));
    CHECK(others() == 0);

    static_cast<void>(lea.exchange(document));
    REQUIRE(home.server->set_groups_on(false));
    CHECK(home.memory.users({})->empty());
    REQUIRE(home.server->set_groups_on(true));

    Console again(home, 0);
    static_cast<void>(again.exchange(document));
    REQUIRE(home.server->delete_account("lea"));
    CHECK(home.memory.users({})->empty());
}

TEST_CASE("groups: a device that the store no longer knows is swept (L-28-12)")
{
    Home home;
    Console lea(home, 0);
    Console two(home, 1);
    const std::array document { sealed("presence", 1) };
    static_cast<void>(two.exchange(document));
    const std::string gone(two.exchange().devices[0].device_id);
    REQUIRE(home.accounts.revoke_device(gone)); // behind the server's back
    CHECK(lea.exchange().devices.size() == 1);
    CHECK(home.memory.users({})->empty());
}

TEST_CASE("groups: the service is proposed at most (L-5.12-1)")
{
    Home home;
    ServiceLevels levels;
    levels.groups = ServiceLevel::required;
    CHECK_FALSE(home.server->set_service_levels(levels));
    levels.groups = ServiceLevel::proposed;
    REQUIRE(home.server->set_service_levels(levels));
    Console lea(home, 0);
    REQUIRE(lea->asks() != nullptr);
    REQUIRE(lea->asks()->services);
    CHECK(std::ranges::contains(lea->asks()->services->proposed, String("groups")));
    CHECK(lea->asks()->services->required.empty());
    CHECK(find_service("groups") == Service::groups);
    CHECK_FALSE(requirable_services.contains(Service::groups));
}

TEST_CASE("groups: a durable store keeps them across a restart, and leaves a newer one alone (L-28-6)")
{
    MemoryBlobStore blobs;
    std::uint64_t change = 0;
    {
        auto store = DurableGroupStore::open(blobs);
        REQUIRE(store);
        Home home(store->get());
        Console lea(home, 0);
        const std::array document { sealed("presence", 5) };
        static_cast<void>(lea.exchange(document));
        change = *(*store)->change();
    }
    auto store = DurableGroupStore::open(blobs);
    REQUIRE(store);
    CHECK((*store)->state() == DurableState::loaded);
    CHECK(*(*store)->change() == change);
    const auto kept = (*store)->documents("lea", {});
    REQUIRE(kept);
    REQUIRE(kept->size() == 1);
    CHECK(kept->front().seq == 5);

    // Unknown members stay through a rewrite
    REQUIRE(blobs.write("groups",
        R"({"schema":1,"change":1,"note":"kept","documents":[{"user":"lea","homebrew":"org.example.frostline",)"
        R"("device":"d_1","name":"state","seq":1,"sealed":"AAAA","change":1,"extra":true}],"seen":{}})"));
    auto extra = DurableGroupStore::open(blobs);
    REQUIRE(extra);
    REQUIRE((*extra)->saw("d_1", start));
    const auto written = blobs.read("groups", 1U << 20U, {});
    REQUIRE(written);
    CHECK((*written)->contains(R"("note":"kept")"));
    CHECK((*written)->contains(R"("extra":true)"));

    REQUIRE(blobs.write("groups", R"({"schema":2,"documents":[]})"));
    auto newer = DurableGroupStore::open(blobs);
    REQUIRE(newer);
    CHECK((*newer)->state() == DurableState::newer);
    CHECK_FALSE((*newer)->saw("d_1", start));
    const auto untouched = blobs.read("groups", 1U << 20U, {});
    CHECK(std::string_view(**untouched) == R"({"schema":2,"documents":[]})");
}
