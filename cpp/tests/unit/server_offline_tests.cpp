// What a server signs for when it is away, and takes back (include/lantern/offline_store.hpp; SPEC.md § 27).
// The core is called in memory, with a clock that the tests move; each permit is checked as a client checks
// it. Its holders are in offline_tests.cpp.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <lantern/lantern.hpp>

#include "../../examples/demo_accounts.hpp"
#include "../../examples/demo_library.hpp"
#include "support.hpp"

using namespace lantern;

namespace
{

constexpr std::string_view route         = "/api/lantern/v1/offline";
constexpr std::string_view hello         = "/.well-known/lantern";
constexpr std::string_view a_peer        = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23";
constexpr std::string_view a_certificate = "77ab01c477ab01c477ab01c477ab01c477ab01c477ab01c477ab01c477ab01c4";
constexpr std::int64_t a_day             = 86400;

using Files = std::vector<Digest>;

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

class SetClock final : public Clock
{
  public:
    std::int64_t now = 1'793'345'400;
    std::int64_t unix_seconds() override { return now; }
};

// What the server asks of its app.
class App final : public OfflineApp
{
  public:
    std::vector<OfflineMirror> named;
    std::vector<Digest> unplugged;
    std::optional<Error> reading; // the library is being read
    bool fails = false;
    std::map<std::string, std::string> asked;
    std::vector<std::string> refused;

    Result<Vector<OfflineMirror>> mirrors(const OfflineQuery& query, const Allocator& allocator) override
    {
        asked = { { "platform", std::string(query.platform) }, { "address", std::string(query.address) },
            { "account", std::string(query.account) }, { "device", std::string(query.device_id) } };
        if (fails)
            return fail(Category::storage, "the list of mirrors");
        return Vector<OfflineMirror>(named.begin(), named.end(), allocator);
    }
    void left_out(const OfflineMirror& mirror) override { refused.emplace_back(mirror.url); }
    Result<Vector<Digest>> away(const Allocator& allocator) override
    {
        if (reading)
            return std::unexpected(*reading);
        return Vector<Digest>(unplugged.begin(), unplugged.end(), allocator);
    }
};

struct Said
{
    ServerResponse response;
    std::string body;

    [[nodiscard]] int status() const { return response.status; }
    [[nodiscard]] std::string header(std::string_view name) const
    {
        return std::string(response.headers.get(name).value_or("none"));
    }
    [[nodiscard]] bool has(std::string_view part) const { return body.contains(part); }
    // A member of its document, as text.
    [[nodiscard]] std::string at(std::string_view key) const
    {
        const auto document = json::parse(body);
        REQUIRE(document);
        const json::Value* value = document->root().find(key);
        return value != nullptr && value->is_string() ? std::string(value->text()) : std::string {};
    }
};

struct Paired
{
    std::string token;
    std::string id;
    std::optional<DeviceKey> key;

    [[nodiscard]] std::string keyid() const
    {
        const auto name = key_thumbprint(key->public_key());
        return { name.data(), name.size() };
    }
};

struct Permit
{
    std::string text;
    PermitClaims claims;
    Files files;
};

GrantKey grant_key()
{
    return { .uid = demo::uid, .key = ed25519_public_key(demo::grant_seed()) };
}

Digest digest(std::string_view hex)
{
    return digest_from_hex(hex).value_or(Digest {});
}

std::string hex(const Digest& digest)
{
    const auto text = to_hex(digest);
    return { text.data(), text.size() };
}

// A server that signs permits: lea with a console and a child's one, noor with one, all bound to a key.
struct Rig
{
    MemoryLibrary library { "/api/lantern" };
    CountingRandom random;
    SetClock clock;
    MemoryAccountStore accounts;
    MemoryOfflineStore memory;
    App app;
    ServerOptions options;
    std::optional<Server> server;
    std::map<std::string, Paired> devices;
    std::string remote = "192.0.2.7";
    int nonces         = 0;

    explicit Rig(OfflineStore* store = nullptr)
    {
        REQUIRE(demo::fill(library));
        constexpr std::array<std::string_view, 2> scopes { "library", "cheats" };
        for (const std::string_view name : { "lea", "noor" })
            REQUIRE(accounts.add_account(name, scopes, false, 0));
        options.uid              = demo::uid;
        options.name             = "Test shelf";
        options.base             = "/api/lantern";
        options.accounts         = &accounts;
        options.grant_seed       = demo::grant_seed();
        options.offline          = store != nullptr ? store : &memory;
        options.offline_settings = { .peers = true };
        options.offline_app      = &app;
        start();
        pair("lea", "salon");
        pair("lea", "kid", 3);
        pair("noor", "attic");
    }

    void start()
    {
        auto made = Server::create(library, options, random, clock);
        REQUIRE(made);
        server.emplace(std::move(*made));
    }

    void pair(std::string_view user, const std::string& name, std::optional<std::uint64_t> age = std::nullopt,
        bool bound = true, std::string_view scope = "library")
    {
        Paired made { .token = "et_" + name + "-0123456789abcdef0123456789abcdef", .id = {}, .key = {} };
        if (bound)
            made.key = DeviceKey::from_seed(Sha256::of(std::string_view(made.token)));
        PairedDevice device;
        device.id   = "d_" + String(hex(Sha256::of(std::string_view(name))).substr(0, 16));
        device.user = user;
        device.name = name;
        device.scopes.emplace_back(scope);
        if (made.key)
            device.key = made.key->public_key();
        if (age)
        {
            device.rating_cap.emplace();
            device.rating_cap->age = age;
        }
        REQUIRE(accounts.add_device(device, Sha256::of(std::string_view(made.token))));
        made.id       = device.id;
        devices[name] = std::move(made);
    }

    Said ask(const std::string& device, const std::string& method, const std::string& target,
        const std::string& body = {})
    {
        std::vector<std::pair<std::string, std::string>> given { { "Host", "shelf.example.org" } };
        if (const auto who = devices.find(device); who != devices.end())
        {
            const std::string authorization = "Bearer " + who->second.token;
            given.emplace_back("Authorization", authorization);
            if (who->second.key)
            {
                String digest_field;
                if (!body.empty())
                {
                    format_digest_field(Sha256::of(std::string_view(body)), digest_field);
                    given.emplace_back("Content-Digest", std::string(digest_field));
                    given.emplace_back("Content-Type", "application/json");
                }
                const auto uri = target_uri("https://shelf.example.org" + target);
                REQUIRE(uri);
                SignedComponents components;
                components.method         = method;
                components.target_uri     = *uri;
                components.authorization  = authorization;
                components.content_digest = digest_field;
                SignatureHeaders signature;
                const std::string nonce = "offline-tests-nonce-" + std::to_string(1000 + ++nonces);
                REQUIRE(sign_components(*who->second.key, components, clock.now, nonce, signature));
                given.emplace_back("Signature-Input", std::string(signature.signature_input));
                given.emplace_back("Signature", std::string(signature.signature));
            }
        }
        const auto parsed = parse_target(target);
        REQUIRE(parsed);
        std::vector<QueryParam> query;
        for (const auto& [name, value] : parsed->query)
            query.push_back({ name, value });
        std::vector<Header> headers;
        for (const auto& [name, value] : given)
            headers.push_back({ name, value });
        ServerRequest request;
        request.method  = method;
        request.path    = parsed->path;
        request.query   = query;
        request.headers = headers;
        request.body    = std::as_bytes(std::span(body.data(), body.size()));
        request.scheme  = "https";
        request.target  = target;
        request.remote  = remote;
        Said out { .response = server->handle(request), .body = {} };
        out.body = std::string(out.response.body);
        return out;
    }

    Said get(const std::string& device, std::string_view path)
    {
        return ask(device, "GET", std::string(route) + std::string(path));
    }

    // A new permit and its list, checked as a client does.
    Permit permit(const std::string& device, const std::string& query = {})
    {
        const Said said = get(device, query);
        REQUIRE(said.status() == 200);
        CHECK(said.header("Cache-Control") == "no-store"); // L-27.1-6
        const auto document = json::parse(said.body);
        REQUIRE(document);
        const json::Value& files = *document->root().find("files");
        Permit out;
        out.text          = said.at("permit");
        const Said listed = ask(device, "GET", std::string(files.find("url")->text()) + query);
        REQUIRE(listed.status() == 200);
        CHECK(listed.header("Cache-Control") == "private, max-age=31536000, immutable");
        const auto list = json::parse(listed.body);
        REQUIRE(list);
        for (const json::Value& item : list->root().find("files")->items())
            out.files.push_back(digest(item.text()));
        const auto claims = check_permit(out.text, out.files, grant_key(),
            devices.at(device).key->public_key(), server->offline_settings().lifetime, clock.now);
        REQUIRE(claims);
        CHECK(files.find("count")->to_u64() == claims->count);
        out.claims = *claims;
        return out;
    }

    Withdrawn withdrawn()
    {
        const Said said = get("attic", "/withdrawn");
        REQUIRE(said.status() == 200);
        auto read = read_withdrawn(said.body, grant_key());
        REQUIRE(read);
        return std::move(*read);
    }

    // The handshake's `offline`, as text; empty without one.
    std::string offered(const std::string& device)
    {
        const Said said        = ask(device, "GET", std::string(hello));
        const auto document    = json::parse(said.body);
        const json::Value* own = document->root().find("offline");
        CHECK(document->root().find("features")->find("offline")->to_u64() == (own != nullptr ? 1U : 0U));
        String text;
        if (own != nullptr)
        {
            json::Writer w(text);
            w.value(*own);
        }
        return std::string(text);
    }
};

std::string card_body(std::string_view peer = a_peer, std::string_view spki = a_certificate)
{
    return R"({"schema":1,"peer":")" + std::string(peer) + R"(","spki":")" + std::string(spki) + "\"}";
}

bool ends(const Withdrawn& withdrawn, const Permit& permit, const Digest& file = {})
{
    return withdrawn.ends(permit.claims, file);
}

} // namespace

TEST_CASE("offline server: it signs as the vectors do (L-27.1-1, L-27.3-3)")
{
    const std::string text = test::spec_file("vectors/offline.json");
    const auto document    = json::parse(text);
    REQUIRE(document);
    const json::Value& root = document->root();
    const auto of           = [&](std::string_view key) { return root.find(key)->text(); };
    const Digest seed       = digest(root.find("key")->find("seed")->text());
    const GrantKey server { .uid = of("uid"), .key = ed25519_public_key(seed) };

    const auto permit = verify_permit(of("permit"), server);
    REQUIRE(permit);
    CHECK(sign_permit(seed, server.uid, *permit).value() == of("permit"));
    int cards = 0;
    for (const json::Value& one : root.find("cards")->items())
    {
        if (const auto card = verify_card(one.find("card")->text(), server))
        {
            CHECK(sign_card(seed, server.uid, *card).value() == one.find("card")->text());
            ++cards;
        }
    }
    CHECK(cards > 0);
    int lists = 0;
    for (const json::Value& one : root.find("requests")->items())
    {
        const json::Value* given = one.find("withdrawn");
        if (given == nullptr || !given->is_object())
            continue;
        String written;
        json::Writer w(written);
        w.value(*given);
        const auto read = read_withdrawn(written, server);
        if (!read)
            continue;
        const auto again = sign_withdrawn(seed, server.uid, *read);
        REQUIRE(again);
        const auto mine = json::parse(*again);
        REQUIRE(mine);
        if (given->members().size() == mine->root().members().size())
            CHECK(mine->root().find("signature")->text() == given->find("signature")->text());
        ++lists;
    }
    CHECK(lists > 0);

    PermitClaims unnamed = *permit;
    unnamed.account_size = 3;
    CHECK(!sign_permit(seed, server.uid, unnamed));
    CHECK(!sign_permit(seed, "a server", *permit));
    CHECK(!sign_card(seed, server.uid, CardClaims {}));
    Withdrawn twice;
    twice.files.assign(2, { Digest {}, 5 });
    CHECK(!sign_withdrawn(seed, server.uid, twice));
}

TEST_CASE("offline server: who has a permit (L-27-1, L-27.1-2)")
{
    Rig rig;
    rig.pair("lea", "phone", std::nullopt, false);
    rig.pair("lea", "codes", std::nullopt, true, "cheats");
    CHECK(rig.offered("salon") == R"({"lifetime":604800,"peers":true})");
    for (const std::string who : { "phone", "codes" })
    {
        CHECK(rig.offered(who).empty());
        for (const std::string_view path : { "", "/withdrawn" })
        {
            CHECK(rig.get(who, path).status() == 403);
            CHECK(rig.get(who, path).at("code") == "forbidden");
        }
        CHECK(rig.ask(who, "DELETE", std::string(route) + "/card").status() == 403);
    }
    // The library is public, its permits are not
    CHECK(rig.ask("", "GET", "/api/lantern/v1/apps").status() == 200);
    CHECK(rig.offered("").empty());
    CHECK(rig.get("", "").status() == 401);

    REQUIRE(rig.server->set_offline_settings({ .off = true }));
    CHECK(rig.offered("salon").empty());
    for (const std::string_view path : { "", "/withdrawn", "/card" })
        CHECK(rig.get("salon", path).status() == 404);
    REQUIRE(rig.server->set_offline_settings({}));
    CHECK(rig.offered("salon") == R"({"lifetime":604800,"peers":false})");
    for (const std::uint32_t lifetime : { 60U, 31U * 86400U })
        CHECK(!rig.server->set_offline_settings({ .lifetime = lifetime }));
    CHECK(rig.ask("salon", "POST", std::string(route)).status() == 405);
    CHECK(rig.get("salon", "/nothing").status() == 404);
}

TEST_CASE("offline server: what it needs to sign permits")
{
    Rig rig;
    const auto taken = [&](const std::function<void(ServerOptions&)>& change)
    {
        ServerOptions options = rig.options;
        change(options);
        return Server::create(rig.library, options, rig.random, rig.clock).has_value();
    };
    CHECK(taken([](ServerOptions&) {}));
    CHECK(!taken([](ServerOptions& o) { o.accounts = nullptr; }));
    CHECK(!taken([](ServerOptions& o) { o.grant_seed.reset(); }));
    CHECK(!taken([](ServerOptions& o) { o.offline_settings.lifetime = 60; }));
    CHECK(!taken([](ServerOptions& o) { o.offline = nullptr; }));
    CHECK(taken(
        [](ServerOptions& o)
        {
            o.offline          = nullptr;
            o.offline_app      = nullptr;
            o.offline_settings = {};
        }));
    rig.options.offline          = nullptr;
    rig.options.offline_app      = nullptr;
    rig.options.offline_settings = {};
    rig.start();
    CHECK(rig.offered("salon").empty());
    CHECK(rig.get("salon", "").status() == 404);
    CHECK(rig.server->offline_settings().off);
    CHECK(!rig.server->set_offline_settings({}));
}

TEST_CASE(
    "offline server: a permit lists only what its device may read (L-27.1-1, L-27.1-4, L-27.1-7, L-27.2-1)")
{
    Rig rig;
    const Permit whole  = rig.permit("salon");
    const Permit capped = rig.permit("kid");
    CHECK(!capped.files.empty());
    CHECK(capped.files.size() < whole.files.size());
    CHECK(std::ranges::includes(whole.files, capped.files));
    for (const Digest& file : whole.files)
    {
        const bool listed = std::ranges::binary_search(capped.files, file);
        CHECK(rig.ask("kid", "GET", "/api/lantern/v1/grants/sha256/" + hex(file)).status()
            == (listed ? 200 : 404));
    }
    CHECK(rig.permit("salon", "?platform=switch").files.size() < whole.files.size());
    const std::string root = hex(whole.claims.root);
    CHECK(rig.get("salon", "/files/" + root).status() == 200);
    CHECK(rig.get("kid", "/files/" + root).status() == 404);
    std::string upper = root;
    std::ranges::transform(
        upper, upper.begin(), [](char c) { return c >= 'a' && c <= 'f' ? static_cast<char>(c - 32) : c; });
    for (const std::string& wrong : { std::string(64, '0'), std::string("x"), upper })
        CHECK(rig.get("salon", "/files/" + wrong).status() == 404);
    const Permit other = rig.permit("attic");
    CHECK(whole.claims.account() == capped.claims.account());
    CHECK(whole.claims.account() != other.claims.account());
    CHECK(!whole.claims.account().contains("lea"));
    CHECK(whole.claims.exp - whole.claims.iat == 7 * a_day); // L-27.1-3
}

TEST_CASE("offline server: a device revoked is withdrawn, for as long as a permit may last (L-27.3-1, "
          "L-27.3-2, L-27.3-4)")
{
    Rig rig;
    const Permit first     = rig.permit("salon");
    const Permit kid       = rig.permit("kid");
    const Withdrawn before = rig.withdrawn();
    CHECK(before.keys.empty());
    CHECK(before.files.empty());
    REQUIRE(rig.server->revoke_device(rig.devices.at("salon").id));
    const Withdrawn now = rig.withdrawn();
    REQUIRE(now.keys.size() == 1);
    CHECK(std::string_view(now.keys[0].first) == rig.devices.at("salon").keyid());
    CHECK(now.keys[0].second == rig.clock.now);
    CHECK(now.files.empty());
    CHECK(now.iat > before.iat);
    CHECK(ends(now, first));
    CHECK(!ends(now, kid));
    CHECK(rig.withdrawn().iat == now.iat); // nothing changed since
    rig.clock.now += 29 * a_day;
    CHECK(rig.withdrawn().keys.size() == 1);
    rig.clock.now += 2 * a_day;
    const Withdrawn later = rig.withdrawn();
    CHECK(later.keys.empty());
    CHECK(later.iat > now.iat);
}

TEST_CASE("offline server: a right taken from an account is withdrawn (L-27.3-1, L-27.3-3)")
{
    Rig rig;
    const Permit first = rig.permit("salon");
    const Permit attic = rig.permit("attic");
    SUBCASE("frozen")
    {
        REQUIRE(rig.accounts.set_frozen("lea", true));
        CHECK(rig.get("salon", "").at("code") == "account_frozen");
    }
    SUBCASE("deleted")
    {
        REQUIRE(rig.server->delete_account("lea"));
    }
    SUBCASE("without the scope library")
    {
        constexpr std::array<std::string_view, 1> scopes { "cheats" };
        REQUIRE(rig.accounts.set_scopes("lea", scopes));
    }
    const Withdrawn found = rig.withdrawn();
    CHECK(ends(found, first));
    CHECK(!ends(found, attic));
    // Another account of the same name has another value; one that is back has permits again
    constexpr std::array<std::string_view, 1> scopes { "library" };
    const bool deleted = !rig.accounts.account("lea", {})->has_value();
    if (deleted)
        REQUIRE(rig.accounts.add_account("lea", scopes, false, 0));
    REQUIRE(rig.accounts.set_scopes("lea", scopes));
    REQUIRE(rig.accounts.set_frozen("lea", false));
    if (deleted)
        rig.pair("lea", "salon");
    const Permit again = rig.permit("salon");
    CHECK((again.claims.account() != first.claims.account()) == deleted);
    CHECK(!ends(rig.withdrawn(), again));
    CHECK(ends(rig.withdrawn(), first));
}

TEST_CASE("offline server: a lower cap ends a permit, and the next one lists less (L-27.3-1, L-27.3-3)")
{
    Rig rig;
    const Permit first = rig.permit("salon");
    REQUIRE(rig.accounts.revoke_device(rig.devices.at("salon").id));
    rig.pair("lea", "salon", 3); // the same device and key, capped since
    const Withdrawn found = rig.withdrawn();
    CHECK(ends(found, first));
    CHECK(found.files.empty()); // the others still read them: this device's right went
    const Permit again = rig.permit("salon");
    CHECK(!ends(rig.withdrawn(), again));
    CHECK(again.claims.count < first.claims.count);
}

TEST_CASE("offline server: a file that leaves is withdrawn, and may come back (L-27.3-1, L-27.3-2, L-27.3-3)")
{
    Rig rig;
    AppDraft draft;
    draft.platform   = "switch";
    draft.title_id   = "0100EF5600010000";
    draft.app_id     = "0100EF5600010000";
    draft.type       = "base";
    draft.name       = "Tidewater Trail";
    draft.format     = "nsp";
    const auto bytes = demo::blob("Tidewater Trail", 3000);
    const auto id    = rig.library.add_app(draft, bytes);
    REQUIRE(id);
    const Digest gone  = Sha256::of(std::span<const std::byte>(bytes));
    const Permit first = rig.permit("salon");
    const Digest kept  = first.files[first.files[0] == gone ? 1 : 0];
    REQUIRE(std::ranges::binary_search(first.files, gone));

    REQUIRE(rig.library.remove_app(id->id));
    rig.app.unplugged = { gone };
    CHECK(rig.withdrawn().files.empty()); // its disk was unplugged: nothing is withdrawn for that
    rig.app.unplugged.clear();
    rig.app.reading   = Error::make(Category::storage, "x");
    const Said failed = rig.get("salon", "");
    CHECK(failed.status() == 500);
    rig.app.reading.reset();
    CHECK(rig.get("salon", "/files/" + hex(first.claims.root)).status() == 404);

    const Withdrawn found = rig.withdrawn();
    CHECK(found.keys.empty());
    REQUIRE(found.files.size() == 1);
    CHECK(found.files[0].first == gone);
    CHECK(ends(found, first, gone));
    CHECK(!ends(found, first, kept));

    REQUIRE(rig.library.add_app(draft, bytes));
    const Permit later = rig.permit("salon");
    CHECK(later.claims.root == first.claims.root);
    CHECK(later.claims.iat > found.files[0].second);
    CHECK(!ends(rig.withdrawn(), later, gone));
    CHECK(ends(rig.withdrawn(), first, gone));
}

TEST_CASE("offline server: what was signed outlives a restart (L-27.3-2)")
{
    MemoryBlobStore blobs;
    auto store = DurableOfflineStore::open(blobs);
    REQUIRE(store);
    CHECK((*store)->state() == DurableState::nothing);
    Rig rig(store->get());
    const auto restart = [&]
    {
        rig.server.reset();
        store = DurableOfflineStore::open(blobs);
        REQUIRE(store);
        CHECK((*store)->state() == DurableState::loaded);
        rig.options.offline = store->get();
        rig.start();
    };
    const Permit first = rig.permit("salon");
    const Permit attic = rig.permit("attic", "?platform=switch");
    CHECK(rig.ask("attic", "PUT", std::string(route) + "/card", card_body()).status() == 200);
    CHECK(blobs.names({}).size() == 3); // the records, and a list for each root
    REQUIRE(rig.accounts.revoke_device(rig.devices.at("salon").id));
    restart();
    const Withdrawn found = rig.withdrawn();
    CHECK(ends(found, first));
    CHECK(!ends(found, attic));
    CHECK(blobs.names({}).size() == 2);
    restart();
    CHECK(rig.withdrawn().iat == found.iat);
    CHECK(ends(rig.withdrawn(), first));
    CHECK(rig.ask("kid", "PUT", std::string(route) + "/card", card_body()).status() == 409);
    CHECK(rig.permit("attic").claims.account() == attic.claims.account());

    // A list that is lost cannot say what its permit opens: it is ended whole
    for (const String& name : blobs.names({}))
    {
        if (name != "offline")
            REQUIRE(blobs.write(name, "not a list"));
    }
    restart();
    REQUIRE(rig.library.remove_app(rig.library.apps({}, {})->front().id));
    CHECK(ends(rig.withdrawn(), attic));
}

TEST_CASE(
    "offline store: a later version's is never written over, an unknown key is kept, a failure keeps nothing")
{
    MemoryBlobStore blobs;
    CHECK(!DurableOfflineStore::open(blobs, "a name that is no blob's"));
    CHECK(!DurableOfflineStore::open(blobs, std::string(32, 'a')));
    const std::string later = R"({"schema":2,"permits":"elsewhere"})";
    REQUIRE(blobs.write("offline", later));
    {
        const auto store = DurableOfflineStore::open(blobs);
        REQUIRE(store);
        CHECK((*store)->state() == DurableState::newer);
        Rig rig(store->get());
        CHECK(rig.get("salon", "").status() == 500); // nothing is signed that could not be taken back
        CHECK(std::string_view(*blobs.read("offline", 1000, {}).value()) == later);
    }
    REQUIRE(blobs.write("offline",
        R"({"schema":1,"iat":5,"keys":[],"files":[],"permits":[],"cards":[],"accounts":[{"user":"lea","account":"a_kept-value","since":7}],"region":"north"})"));
    {
        const auto store = DurableOfflineStore::open(blobs);
        REQUIRE(store);
        Rig rig(store->get());
        CHECK(rig.permit("salon").claims.account() == "a_kept-value");
        const String text = *blobs.read("offline", 100000, {}).value();
        CHECK(text.contains(R"("region":"north")"));
        CHECK(text.contains(R"("since":7)"));

        blobs.set_failing(true);
        CHECK(rig.get("attic", "").status() == 500);
        blobs.set_failing(false);
        CHECK((*store)->records({})->permits.size() == 1);
        REQUIRE(rig.server->delete_account("lea"));
        CHECK(!blobs.read("offline", 100000, {}).value()->contains("a_kept-value"));
    }
    for (const std::string_view broken : { "[]", R"({"schema":1})",
             R"({"schema":1,"iat":5,"keys":[["x",1]],"files":[],"permits":[],"cards":[],"accounts":[]})",
             R"({"schema":1,"iat":5,"keys":[],"files":[],"permits":[{}],"cards":[],"accounts":[]})" })
    {
        REQUIRE(blobs.write("offline", broken));
        CHECK(!DurableOfflineStore::open(blobs));
    }
}

TEST_CASE(
    "offline server: a shorter lifetime forgets no permit, and a device has one for each platform (L-27.3-1)")
{
    Rig rig;
    REQUIRE(rig.server->set_offline_settings({ .lifetime = 30 * 86400 }));
    const Permit longest = rig.permit("salon");
    REQUIRE(rig.server->set_offline_settings({ .lifetime = 3600 }));
    CHECK(rig.permit("salon").claims.exp < longest.claims.exp);
    const auto kept = rig.memory.records({});
    REQUIRE(kept);
    REQUIRE(kept->permits.size() == 1);
    CHECK(kept->permits[0].exp == longest.claims.exp);
    const Permit one     = rig.permit("salon", "?platform=switch");
    const Permit another = rig.permit("salon", "?platform=android");
    CHECK(one.claims.root != another.claims.root);
    for (const Permit& each : { one, another })
        CHECK(rig.get("salon", "/files/" + hex(each.claims.root)).status() == 200);
    rig.clock.now += 31 * a_day;
    CHECK(rig.withdrawn().keys.empty());
    CHECK(rig.memory.records({})->permits.empty());
    CHECK(!rig.memory.list(longest.claims.root, {})->has_value());
}

TEST_CASE("offline server: a device whose files come and go is followed eight times at most (L-27.3-1)")
{
    Rig rig;
    AppDraft draft;
    draft.platform = "switch";
    draft.type     = "base";
    draft.format   = "nsp";
    std::vector<Permit> given;
    for (int i = 0; i < 10; ++i)
    {
        const std::string id = "0100EF57000" + std::to_string(i) + "0000";
        draft.title_id       = id;
        draft.app_id         = id;
        draft.name           = "Tidewater Trail";
        const auto bytes     = demo::blob(id, 2000);
        const auto app       = rig.library.add_app(draft, bytes);
        REQUIRE(app);
        given.push_back(rig.permit("salon"));
        REQUIRE(rig.library.remove_app(app->id));
        rig.app.unplugged.push_back(Sha256::of(std::span<const std::byte>(bytes)));
        ++rig.clock.now;
    }
    CHECK(rig.memory.records({})->permits.size() <= 9);
    const Withdrawn found = rig.withdrawn();
    CHECK(ends(found, given.front()));
    CHECK(!ends(found, given.back()));
}

TEST_CASE("offline server: a console asks for its card (L-27.5-1 to L-27.5-4)")
{
    Rig rig;
    const std::string path = std::string(route) + "/card";
    for (int i = 0; i < 2; ++i)
    {
        const Said said = rig.ask("salon", "PUT", path, card_body());
        REQUIRE(said.status() == 200);
        CHECK(said.header("Cache-Control") == "no-store");
        const Digest spki = digest(a_certificate);
        CHECK(vouched_for(said.at("card"), grant_key(), a_peer, spki, rig.clock.now));
        CHECK(!vouched_for(said.at("card"), grant_key(), a_peer, spki, rig.clock.now + 8 * a_day));
    }
    const Said stolen = rig.ask("attic", "PUT", path, card_body());
    CHECK(stolen.status() == 409);
    CHECK(!stolen.has("lea"));
    CHECK(!stolen.has("salon"));
    std::string upper(a_certificate);
    std::ranges::replace(upper, 'a', 'A');
    for (const std::string& wrong : { card_body("me"), card_body(a_peer, "77ab"), card_body(a_peer, upper),
             std::string(R"({"schema":1})"), std::string("not a document") })
        CHECK(rig.ask("salon", "PUT", path, wrong).status() == 400);
    for (const std::string who : { "attic", "salon", "salon" }) // the first drops nothing of another's
    {
        const Said said = rig.ask(who, "DELETE", path);
        CHECK(said.status() == 204);
        CHECK(rig.memory.records({})->cards.size() == (who == "attic" ? 1U : 0U));
    }
    // One device shares by four others at most, and an ended card is nobody's
    std::string peer(a_peer);
    for (int i = 0; i < 5; ++i)
    {
        peer.back() = static_cast<char>('0' + i);
        CHECK(rig.ask("attic", "PUT", path, card_body(peer)).status() == (i < 4 ? 200 : 409));
    }
    rig.clock.now += 8 * a_day;
    CHECK(rig.ask("salon", "PUT", path, card_body()).status() == 200);
    REQUIRE(rig.server->set_offline_settings({}));
    CHECK(rig.ask("salon", "PUT", path, card_body()).at("code") == "forbidden");
    CHECK(rig.ask("salon", "DELETE", path).status() == 204);
}

TEST_CASE("offline server: the mirrors it names (L-27.1-5, L-19.7-4)")
{
    Rig rig;
    const auto named = [&](std::string_view url, bool spki = false)
    {
        OfflineMirror& one = rig.app.named.emplace_back();
        one.url            = url;
        if (spki)
            one.spki = digest(a_certificate);
    };
    named("http://192.0.2.4/lantern");
    named("https://north.example.org/lantern/", true);
    named("https://192.168.1.9/lantern");
    const std::string north
        = R"({"url":"https://north.example.org/lantern","spki":")" + std::string(a_certificate) + "\"}";
    CHECK(rig.get("salon", "?platform=switch").has("\"mirrors\":[" + north + "]"));
    CHECK(rig.app.asked
        == std::map<std::string, std::string> { { "platform", "switch" }, { "address", "192.0.2.7" },
            { "account", "lea" }, { "device", rig.devices.at("salon").id } });
    CHECK(rig.app.refused == std::vector<std::string> { "http://192.0.2.4/lantern" });
    rig.remote = "192.168.1.20";
    CHECK(rig.get("salon", "").has("\"mirrors\":[" + north + R"(,{"url":"https://192.168.1.9/lantern"}])"));
    for (int i = 0; i < 10; ++i)
        named("https://m" + std::to_string(i) + ".example.org");
    CHECK(rig.get("salon", "").has("m5.example.org"));
    CHECK(!rig.get("salon", "").has("m6.example.org"));
    rig.app.fails   = true;
    const Said said = rig.get("salon", "");
    CHECK(said.status() == 200);
    CHECK(!said.has("mirrors"));
}
