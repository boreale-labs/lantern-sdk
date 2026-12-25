// A file read while its server is away (SPEC.md § 27.6): the client against a
// server whose line is cut, mirrors and consoles that serve, lie, stop, stall
// or lead elsewhere, each of them checking what it is sent as a holder does.
#include <doctest.h>

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <lantern/nearby.hpp>

#include "support.hpp"

using namespace lantern;
using lantern::test::Answer;
using lantern::test::FakeTransport;
using lantern::test::Recorded;
using namespace std::chrono_literals;

namespace
{

constexpr std::string_view home     = "https://library.example.org";
constexpr std::string_view home_uid = "5f3d9e80-1c2b-4a67-9d10-2f4b8c6e7a55";
constexpr std::string_view attic    = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23";
constexpr std::string_view cellar   = "7c1e5a90-6d2f-4b83-a914-3f8e2d7b6c01";
constexpr std::int64_t start        = 1'798'000'000;
constexpr std::int64_t day          = 86400;
constexpr std::size_t chunk_size    = 65536;

std::string hex_of(const Digest& digest)
{
    const auto hex = to_hex(digest);
    return { hex.data(), hex.size() };
}

std::string base64url(std::span<const std::uint8_t> bytes)
{
    std::string out((bytes.size() * 4 + 2) / 3, ' ');
    static_cast<void>(base64url_encode(bytes, out));
    return out;
}

std::string base64(std::span<const std::uint8_t> bytes)
{
    String out;
    base64_encode(bytes, out);
    return std::string(out);
}

// What the server signs in advance: `<payload>.<signature>`.
std::string statement(const DeviceKey& key, const std::string& payload)
{
    const auto bytes = std::span(reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size());
    return base64url(bytes) + '.' + base64url(key.sign(bytes));
}

DeviceKey key_of(std::uint8_t fill)
{
    Ed25519Seed seed {};
    seed.fill(fill);
    return DeviceKey::from_seed(seed);
}

class TestClock final : public Clock
{
  public:
    std::int64_t at = start;
    std::int64_t unix_seconds() override { return at; }
};

class TestRandom final : public RandomSource
{
  public:
    Result<void> fill(std::span<std::uint8_t> bytes) override
    {
        for (std::uint8_t& byte : bytes)
            byte = static_cast<std::uint8_t>(++last_ * 0x9E3779B97F4A7C15U >> 56U);
        return {};
    }

  private:
    std::uint64_t last_ = 0;
};

class TestMemory final : public SourceMemory
{
  public:
    Time at { 1000h };
    [[nodiscard]] Time now() const noexcept override { return at; }
};

class Collect final : public DownloadSink
{
  public:
    std::string bytes;
    int restarts = 0;

    Result<void> write(std::span<const std::byte> data) override
    {
        bytes.append(reinterpret_cast<const char*>(data.data()), data.size());
        return {};
    }
    Result<void> restart() override
    {
        ++restarts;
        bytes.clear();
        return {};
    }
};

// Who a holder is to the world, and to itself.
struct Place
{
    std::string base; // "https://host/lantern"
    std::vector<std::uint8_t> key;
    std::string card;
    std::int64_t drift = 0; // of its clock
    std::function<std::optional<Answer>(const Recorded&)> instead; // of what it should say
    std::vector<Recorded> asked;
    std::size_t given = 0; // its files and indexes

    [[nodiscard]] Digest spki() const { return Sha256::of(std::as_bytes(std::span(key))); }
    [[nodiscard]] std::string origin() const { return base.substr(0, base.find('/', 8)); }
};

class Open final : public OfflineHome
{
  public:
    std::string body;
    WithdrawnAnswer ask_withdrawn() override
    {
        WithdrawnAnswer out;
        out.status = 200;
        out.body   = body;
        return out;
    }
    void keep(std::string_view /*kept*/) override { }
};

struct Away
{
    DeviceKey server_key = key_of(9);
    DeviceKey device     = key_of(4);
    std::string file;
    std::string plain = "a small game, without an index";
    std::string index;
    AppChunks chunks;
    std::vector<Digest> list;
    FakeTransport transport;
    TestClock clock;
    TestRandom random;
    TestMemory memory;
    std::optional<Client> client;
    std::map<std::string, std::shared_ptr<Place>> places; // by origin
    std::map<std::string, TestClock> clocks;
    std::map<std::string, std::unique_ptr<OfflineHolder>> holders;
    Open withdrawn;
    std::vector<OfflineMirror> mirrors;
    std::vector<PeerEndpoint> peers;
    bool up            = true;
    bool offers        = true;
    std::uint16_t says = 0; // the server's status, 0 to be unreachable when not up
    std::string code   = "internal";
    int asked_server   = 0;
    std::string spread; // the mirrors of the permit's answer
    std::function<std::string(std::string)> change = [](std::string s) { return s; }; // the permit's payload

    Away(const Away&)            = delete;
    Away& operator=(const Away&) = delete;

    Away()
    {
        for (std::uint32_t i = 0; file.size() < 5 * chunk_size + 1234; ++i)
        {
            const Digest one = Sha256::of("an attic " + std::to_string(i));
            file.append(reinterpret_cast<const char*>(one.data()), one.size());
        }
        file.resize(5 * chunk_size + 1234);
        std::string entries;
        for (std::size_t at = 0; at < file.size(); at += chunk_size)
        {
            const std::string part = file.substr(at, chunk_size);
            entries += (at == 0 ? "[" : ",[") + std::to_string(part.size()) + ",\"" + hex_of(Sha256::of(part))
                + "\"]";
        }
        index = R"({"chunker":{"alg":"lantern-fixed-1","size":)" + std::to_string(chunk_size)
            + R"(},"chunks":[)" + entries + R"(],"schema":1,"sha256":")" + hex_of(Sha256::of(file))
            + R"(","size":)" + std::to_string(file.size()) + '}';
        index_url     = "/api/lantern/v1/chunks/sha256/" + hex_of(Sha256::of(file));
        chunks.url    = index_url;
        chunks.size   = index.size();
        chunks.sha256 = Sha256::of(index);
        list          = { Sha256::of(file), Sha256::of(plain), Sha256::of("another game") };
        std::ranges::sort(list);
        withdrawn.body    = signed_list();
        transport.line    = [this](const Request& r) { return reach(r); };
        transport.respond = [this](const Recorded& r) { return answer(r); };
        connect();
    }

    void connect(bool with_key = true, bool hello = true)
    {
        ClientConfig config;
        config.origin          = home;
        config.user_agent      = "LanternTests/1.0";
        config.platform        = "switch";
        config.accept_language = "fr";
        config.clock           = &clock;
        config.random          = &random;
        auto made              = Client::create(transport, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        if (with_key)
            REQUIRE(client->set_credentials("lt_lea-0123456789", device));
        else
            REQUIRE(client->set_bearer_token("lt_lea-0123456789"));
        if (hello)
            REQUIRE(client->handshake());
        transport.requests.clear();
        asked_server = 0;
    }

    [[nodiscard]] std::string signed_list() const
    {
        const std::string text = R"({"files":[],"iat":)" + std::to_string(start - 100)
            + R"(,"keys":[],"purpose":"lantern-withdrawn-1","schema":1,"uid":")" + std::string(home_uid)
            + "\"}";
        const auto bytes = std::span(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
        String signature;
        base64_encode(server_key.sign(bytes), signature);
        const std::string mark = "\"schema\":1,";
        std::string out        = text;
        return out.insert(out.find(mark) + mark.size(), "\"signature\":\"" + std::string(signature) + "\",");
    }

    [[nodiscard]] std::string permit() const
    {
        const std::string payload = R"({"account":"a_leas-account","count":)" + std::to_string(list.size())
            + R"(,"exp":)" + std::to_string(clock.at + 7 * day) + R"(,"iat":)" + std::to_string(clock.at)
            + R"(,"key":")" + base64(device.public_key()) + R"(","purpose":"lantern-permit-1","root":")"
            + hex_of(files_root(list)) + R"(","uid":")" + std::string(home_uid) + "\"}";
        return statement(server_key, change(payload));
    }

    [[nodiscard]] std::string card(
        const Place& place, std::string_view peer, std::int64_t ends = day, std::uint8_t by = 9) const
    {
        return statement(key_of(by),
            R"({"exp":)" + std::to_string(clock.at + ends) + R"(,"iat":)" + std::to_string(clock.at - 10)
                + R"(,"peer":")" + std::string(peer) + R"(","purpose":"lantern-card-1","spki":")"
                + hex_of(place.spki()) + R"(","uid":")" + std::string(home_uid) + "\"}");
    }

    // A holder at `base`, whose certificate is its own.
    Place& holder(const std::string& base, bool everyone = true)
    {
        auto place       = std::make_shared<Place>();
        place->base      = base;
        const Digest key = Sha256::of(base);
        place->key.assign(key.begin(), key.end());
        const std::string origin = place->origin();
        transport.keys[origin]   = place->key;
        OfflineHolderOptions options;
        options.server   = { .uid = home_uid, .key = server_key.public_key() };
        options.everyone = everyone;
        if (base.starts_with("https://"))
            options.spki = place->spki();
        holders[origin] = std::make_unique<OfflineHolder>(options, withdrawn, clocks[origin]);
        return *(places[origin] = std::move(place));
    }
    // One that the permit names, by its certificate or for the CA store.
    Place& mirror(const std::string& host, bool by_ca = false)
    {
        Place& place         = holder(host.starts_with("http") ? host : "https://" + host + "/lantern");
        OfflineMirror& named = mirrors.emplace_back();
        named.url            = place.base;
        if (!by_ca && place.base.starts_with("https://"))
            named.spki = place.spki();
        return place;
    }
    Place& console(int number, std::string_view uid)
    {
        const std::string host = "192.168.1." + std::to_string(number);
        Place& place           = holder("https://" + host + ":47116/lantern");
        PeerEndpoint& found    = peers.emplace_back();
        found.host             = std::string_view(place.base).substr(8, host.size());
        found.port             = 47116;
        found.tls              = true;
        found.uid              = uid;
        found.base             = "/lantern";
        return place;
    }

    Result<void> reach(const Request& r)
    {
        if (!r.url.starts_with(home))
            return {};
        ++asked_server;
        if (!up && says == 0)
            return fail(Category::transport, "the server is unplugged");
        return {};
    }

    static Answer json(std::string body, std::uint16_t status = 200)
    {
        Answer out;
        out.status = status;
        out.body   = std::move(body);
        return out;
    }
    static Answer problem(std::uint16_t status, const std::string& code)
    {
        Answer out  = json(R"({"schema":1,"type":"about:blank","title":"no","status":)"
                 + std::to_string(status) + R"(,"code":")" + code + "\"}",
             status);
        out.headers = { { "Content-Type", "application/problem+json" } };
        return out;
    }
    [[nodiscard]] static Answer part(const std::string& body, const Recorded& r)
    {
        Answer out;
        out.headers             = { { "Content-Type", "application/octet-stream" } };
        out.body                = body;
        const std::string* what = r.header("Range");
        if (what == nullptr)
            return out;
        const std::size_t dash = what->find('-');
        const auto first       = static_cast<std::size_t>(std::stoull(what->substr(6, dash - 6)));
        const auto last        = static_cast<std::size_t>(std::stoull(what->substr(dash + 1)));
        out.status             = 206;
        out.headers.emplace_back("Content-Range",
            "bytes " + std::to_string(first) + '-' + std::to_string(last) + '/'
                + std::to_string(body.size()));
        out.body = body.substr(first, last - first + 1);
        return out;
    }

    Answer answer(const Recorded& r)
    {
        if (!r.url.starts_with(home))
            return held(r);
        if (!up)
            return problem(says, code);
        const std::string path = r.url.substr(home.size());
        String key;
        base64_encode(server_key.public_key(), key);
        if (path == "/.well-known/lantern")
            return json(R"({"schema":1,"uid":")" + std::string(home_uid)
                + R"(","name":"Attic shelf","base":"/api/lantern","versions":[1],"platforms":["switch"],
                   "account":{"state":"active","scopes":["library"],"bound":true},
                   "features":{"library":1,"peers":1,"deltas":1)"
                + (offers ? R"(,"offline":1)" : "") + R"(},"auth":{"bearer_only":true,"skew":300},
                   "peers":{"key":")"
                + std::string(key) + R"(","grant_lifetime":600},"offline":{"lifetime":604800,"peers":true},
                   "limits":{"page_size":500}})");
        if (path.starts_with("/api/lantern/v1/offline?"))
            return json(R"({"schema":1,"permit":")" + permit()
                + R"(","expires":"2027-01-01T00:00:00Z","files":{"url":"/api/lantern/v1/offline/files/)"
                + hex_of(files_root(list)) + "\"},\"mirrors\":[" + spread + "]}");
        if (path.starts_with("/api/lantern/v1/offline/files/" + hex_of(files_root(list))))
        {
            std::string files;
            for (const Digest& one : list)
                files += (files.empty() ? "\"" : ",\"") + hex_of(one) + '"';
            return json(R"({"schema":1,"files":[)" + files + "]}");
        }
        if (path == "/api/lantern/v1/offline/withdrawn")
        {
            Answer out = json(signed_list());
            out.headers.emplace_back("Date", "Thu, 24 Dec 2026 10:00:00 GMT");
            return out;
        }
        if (path == "/api/lantern/v1/offline/card")
            return shared(r);
        if (path == index_url)
            return json(index);
        if (path == "/api/lantern/v1/files/f_attic")
            return part(file, r);
        return problem(404, "not_found");
    }
    std::function<Answer(const Recorded&)> shared = [](const Recorded&) { return problem(403, "forbidden"); };

    // As a console or a mirror answers: the card to whoever asks, a file to a
    // permit alone, and what is asked checked on the way.
    Answer held(const Recorded& r)
    {
        const std::string origin = r.url.substr(0, r.url.find('/', 8));
        REQUIRE(places.contains(origin));
        Place& place = *places.at(origin);
        place.asked.push_back(r);
        // L-27.6-3: what the request needs, nothing of the user or the server
        for (const auto& [name, value] : r.headers)
            CHECK((name == "Lantern-Permit" || name == "Lantern-Proof" || name == "Lantern-Holder"
                || name == "Signature-Input" || name == "Signature" || name == "User-Agent"
                || name == "Range"));
        CHECK(r.within.count() > 0); // a holder that drips holds nothing
        if (place.instead)
        {
            if (auto other = place.instead(r))
                return *other;
        }
        const std::string path = r.url.substr(place.base.size());
        if (path == "/v1/offline/cards/" + std::string(home_uid))
        {
            CHECK(r.header("Lantern-Permit") == nullptr);
            return place.card.empty() ? problem(404, "not_found")
                                      : json(R"({"schema":1,"card":")" + place.card + "\"}");
        }
        clocks[origin].at = clock.at + place.drift;
        const auto text   = [&](std::string_view name)
        {
            const std::string* value = r.header(name);
            return value == nullptr ? std::string_view {} : std::string_view(*value);
        };
        HolderRequest asked;
        asked.method          = r.method;
        asked.url             = r.url;
        asked.sha256          = digest_from_hex(path.substr(path.size() - 64)).value();
        asked.permit          = text("Lantern-Permit");
        asked.proof           = text("Lantern-Proof");
        asked.holder          = text("Lantern-Holder");
        asked.signature_input = text("Signature-Input");
        asked.signature       = text("Signature");
        if (holders.at(origin)->check(asked) != OfflineRefusal::none)
        {
            Answer no = problem(403, "forbidden");
            char date[64];
            const auto now = static_cast<std::time_t>(clocks[origin].at);
            std::strftime(date, sizeof date, "%a, %d %b %Y %H:%M:%S GMT", std::gmtime(&now));
            no.headers.emplace_back("Date", date);
            return no;
        }
        ++place.given;
        const std::string hex = hex_of(Sha256::of(file));
        if (path == "/v1/blobs/sha256/" + hex)
            return part(file, r);
        if (path == "/v1/blobs/sha256/" + hex_of(Sha256::of(plain)))
            return part(plain, r);
        if (path == "/v1/chunks/sha256/" + hex)
            return json(index);
        return problem(404, "not_found");
    }

    [[nodiscard]] KeptPermit kept()
    {
        const bool was = std::exchange(up, true);
        auto made      = client->permit(nullptr, "switch");
        up             = was;
        if (!made)
            FAIL(std::string(made.error().detail()));
        REQUIRE(*made);
        (*made)->mirrors.assign(mirrors.begin(), mirrors.end());
        transport.requests.clear();
        asked_server = 0;
        return std::move(**made);
    }
    [[nodiscard]] DownloadTarget target(bool small = false) const
    {
        DownloadTarget t;
        t.url    = small ? "/api/lantern/v1/files/f_small" : "/api/lantern/v1/files/f_attic";
        t.size   = small ? plain.size() : file.size();
        t.sha256 = Sha256::of(small ? plain : file);
        return t;
    }
    // The whole file, as an app reads it.
    Result<void> get(const KeptPermit* permit, bool small = false, bool with_index = true)
    {
        NearbyFile found(memory, target(small), permit, peers, client->server_time());
        client->find_index(found, with_index && !small ? &chunks : nullptr);
        DownloadState state;
        sink      = Collect {};
        auto done = client->download_without_server(found, state, sink);
        read      = found.read();
        if (done)
            CHECK(sink.bytes == (small ? plain : file));
        return done;
    }
    Collect sink;
    NearbyFile::Read read;
    std::string index_url;
};

bool sent_permit(const Place& place)
{
    for (const Recorded& r : place.asked)
        if (r.header("Lantern-Permit") != nullptr)
            return true;
    return false;
}

} // namespace

TEST_CASE("client: a permit, asked once a day, its list when it changed (L-27.2-2)")
{
    Away f;
    f.spread = R"({"url":"https://north.example.org/lantern","spki":")" + std::string(64, 'a') + "\"}";
    const auto first = f.client->permit(nullptr, "switch");
    REQUIRE(first);
    REQUIRE(*first);
    CHECK((*first)->files.size() == 3);
    CHECK((*first)->mirrors.size() == 1);
    CHECK((*first)->peers);
    CHECK((*first)->asked == start);
    f.transport.requests.clear();
    const auto same = f.client->permit(&**first, "switch");
    REQUIRE(same);
    CHECK((*same)->permit == (*first)->permit);
    CHECK(f.transport.requests.empty());

    f.clock.at += day;
    const auto next = f.client->permit(&**first, "switch");
    REQUIRE(next);
    CHECK((*next)->permit != (*first)->permit);
    CHECK((*next)->files == (*first)->files);
    for (const Recorded& r : f.transport.requests)
        CHECK(r.url.find("/offline/files/") == std::string::npos); // the same root

    f.list.push_back(Sha256::of("a new game"));
    std::ranges::sort(f.list);
    f.clock.at += day;
    const auto more = f.client->permit(&**next, "switch");
    REQUIRE(more);
    CHECK((*more)->files.size() == 4);
}

TEST_CASE("client: no permit from a server that gives none, nor without a key")
{
    Away f;
    f.offers = false;
    f.connect();
    const auto none = f.client->permit(nullptr, "switch");
    REQUIRE(none);
    CHECK_FALSE(*none);
    f.offers = true;
    f.connect(false);
    CHECK_FALSE(f.client->permit(nullptr, "switch"));
}

TEST_CASE("client: a permit that is not what the handshake announced is not kept (L-27.2-2)")
{
    Away f;
    const auto refused = [&](std::string from, std::string to)
    {
        f.change = [=](std::string payload)
        {
            const std::size_t at = payload.find(from);
            REQUIRE(at != std::string::npos);
            return payload.replace(at, from.size(), to);
        };
        const auto made = f.client->permit(nullptr, "switch");
        return !made.has_value() && made.error().category() == Category::integrity;
    };
    CHECK(refused(base64(f.device.public_key()), base64(key_of(5).public_key())));
    CHECK(refused("\"count\":3", "\"count\":4"));
    CHECK(
        refused("\"exp\":" + std::to_string(start + 7 * day), "\"exp\":" + std::to_string(start + 70 * day)));
    CHECK(refused("\"exp\":" + std::to_string(start + 7 * day), "\"exp\":" + std::to_string(start - 1)));
    CHECK(refused(hex_of(files_root(f.list)), std::string(64, 'b')));
}

TEST_CASE("client: whether to erase a permit is the server's answer to say (L-27.6-2)")
{
    Away f;
    const KeptPermit kept = f.kept();
    f.clock.at += day;
    f.up              = false;
    const auto erases = [&](std::uint16_t status, const std::string& code)
    {
        f.says          = status;
        f.code          = code;
        const auto made = f.client->permit(&kept, "switch");
        REQUIRE_FALSE(made);
        return offline_erases(made.error());
    };
    CHECK(erases(401, "unauthorized"));
    CHECK(erases(403, "account_frozen"));
    CHECK_FALSE(erases(503, "unavailable"));
    CHECK_FALSE(erases(0, ""));
}

TEST_CASE("client: the server is asked first, and its refusal is its answer (L-27.6-1)")
{
    Away f;
    Place& north          = f.mirror("north.example.org");
    const KeptPermit kept = f.kept();
    CHECK(f.get(&kept));
    CHECK(f.read.from_server == f.file.size());
    f.up = false;
    for (const auto& [status, code] : { std::pair<std::uint16_t, std::string> { 404, "not_found" },
             { 401, "unauthorized" }, { 403, "account_frozen" }, { 403, "forbidden" } })
    {
        f.says          = status;
        f.code          = code;
        const auto done = f.get(&kept);
        REQUIRE_FALSE(done);
        CHECK(done.error().status() == status);
    }
    CHECK(north.asked.empty());
}

TEST_CASE("client: a mirror gives the file while the server is away (L-27.6-1, L-27.6-3, L-27.6-4)")
{
    Away f;
    Place* north = nullptr;
    SUBCASE("by its certificate")
    {
        north = &f.mirror("north.example.org");
    }
    SUBCASE("vouched for by a CA (L-27.6-8)")
    {
        north = &f.mirror("north.example.org", true);
    }
    SUBCASE("on this device, in clear (L-27.4-9)")
    {
        north = &f.mirror("http://127.0.0.1:47116/lantern");
    }
    const KeptPermit kept = f.kept();
    f.up                  = false;
    for (const std::uint16_t status : std::initializer_list<std::uint16_t> { 0, 500, 503 })
    {
        f.says = status;
        CHECK(f.get(&kept));
        CHECK(f.read.from_mirrors == f.file.size());
        CHECK(f.get(&kept, true));
        CHECK(f.get(&kept, false, false));
        CHECK(f.sink.restarts == 0);
    }
    CHECK(north->given > 0);
}

TEST_CASE("client: an app started while its server is away needs no handshake")
{
    Away f;
    f.mirror("north.example.org");
    const KeptPermit kept = f.kept();
    f.up                  = false;
    f.connect(true, false);
    CHECK(f.get(&kept));
    CHECK(f.read.from_mirrors == f.file.size());
}

TEST_CASE("client: without a holder, the server's own error comes back")
{
    Away f;
    Place& north         = f.mirror("north.example.org");
    KeptPermit kept      = f.kept();
    f.up                 = false;
    const auto unplugged = [&](const KeptPermit* permit)
    {
        const auto done = f.get(permit);
        return !done && done.error().category() == Category::transport
            && done.error().detail().find("unplugged") != std::string_view::npos;
    };
    CHECK(unplugged(nullptr));
    kept.claims.exp = start; // ended
    CHECK(unplugged(&kept));
    kept.claims.exp = start + day;
    kept.files.erase(std::ranges::find(kept.files, Sha256::of(f.file)));
    CHECK(unplugged(&kept));
    CHECK(north.asked.empty());
    // Nor to another device than the one it was given to
    const KeptPermit whole = f.kept();
    f.up                   = false;
    REQUIRE(f.client->set_credentials("lt_lea-0123456789", key_of(5)));
    CHECK(unplugged(&whole));
    CHECK(north.asked.empty());
    // It has nothing
    REQUIRE(f.client->set_credentials("lt_lea-0123456789", f.device));
    north.instead = [](const Recorded&) { return Away::problem(404, "not_found"); };
    CHECK(unplugged(&whole));
}

TEST_CASE("client: a mirror in clear elsewhere than on this device is never asked (L-27.4-9)")
{
    Away f;
    Place& north          = f.mirror("http://192.168.1.9:80/lantern");
    const KeptPermit kept = f.kept();
    f.up                  = false;
    CHECK_FALSE(f.get(&kept));
    CHECK(north.asked.empty());
}

TEST_CASE("client: the server goes on once it is back, tried a minute later and no sooner")
{
    for (const auto step : { std::chrono::seconds(61), std::chrono::seconds(1) })
    {
        Away f;
        f.mirror("north.example.org");
        const KeptPermit kept = f.kept();
        f.up                  = false;
        NearbyFile found(f.memory, f.target(), &kept, {}, start);
        f.client->find_index(found, &f.chunks);
        REQUIRE(found.index() != nullptr);
        CHECK(found.away());
        CHECK(f.asked_server == 1);
        Collect sink;
        REQUIRE(f.client->read_chunks(found, 0, 2, sink));
        f.up = true;
        f.memory.at += step;
        REQUIRE(f.client->read_chunks(found, 2, found.index()->chunks.size() - 2, sink));
        CHECK(sink.bytes == f.file);
        CHECK(found.away() == (step < 60s));
        CHECK((found.read().from_server > 0) == (step > 60s));
    }
}

TEST_CASE("client: a holder's clock is taken once, and kept (L-27.6-5)")
{
    Away f;
    Place& north          = f.mirror("north.example.org");
    north.drift           = 5000;
    const KeptPermit kept = f.kept();
    f.up                  = false;
    CHECK(f.get(&kept, true));
    CHECK(north.asked.size() == 2);
    north.asked.clear();
    CHECK(f.get(&kept));
    CHECK(north.asked.size() == 3); // the index twice, then the file
    // One that refuses whatever the time is asked twice, never a third time
    int times     = 0;
    north.instead = [&](const Recorded&)
    {
        Answer no = Away::problem(403, "forbidden");
        no.headers.emplace_back(
            "Date", ++times % 2 == 1 ? "Fri, 01 Jan 2027 00:00:00 GMT" : "Sat, 02 Jan 2027 00:00:00 GMT");
        return no;
    };
    CHECK_FALSE(f.get(&kept, true));
    CHECK(times == 2);
}

TEST_CASE("client: a console that its server vouches for (L-27.5-7)")
{
    Away f;
    Place& north          = f.console(20, attic);
    north.card            = f.card(north, attic);
    const KeptPermit kept = f.kept();
    f.up                  = false;
    const auto done       = f.get(&kept);
    REQUIRE(done);
    CHECK(f.read.from_peers == f.file.size());
    CHECK(north.asked[0].url.ends_with("/v1/offline/cards/" + std::string(home_uid)));
}

TEST_CASE("client: a console that nobody vouches for is sent no permit (L-27.5-7, L-27.5-8)")
{
    Away f;
    Place& north = f.console(20, attic);
    SUBCASE("no card") { }
    SUBCASE("another console's")
    {
        north.card = f.card(north, cellar);
    }
    SUBCASE("past its end")
    {
        north.card = f.card(north, attic, -1);
    }
    SUBCASE("signed by another key")
    {
        north.card = f.card(north, attic, day, 7);
    }
    SUBCASE("for another certificate")
    {
        north.card = f.card(f.holder("https://192.168.1.99:47116/lantern"), attic);
    }
    SUBCASE("not JSON")
    {
        north.instead = [](const Recorded&) { return Away::json("<html>"); };
    }
    KeptPermit kept = f.kept();
    f.up            = false;
    CHECK_FALSE(f.get(&kept));
    CHECK(north.asked.size() == 1);
    CHECK_FALSE(sent_permit(north));
}

TEST_CASE("client: a console that shows another key once met is sent nothing (L-27.6-3)")
{
    Away f;
    Place& north          = f.console(20, attic);
    north.card            = f.card(north, attic);
    const KeptPermit kept = f.kept();
    f.up                  = false;
    f.transport.line      = [&](const Request& r)
    {
        if (!north.asked.empty()) // after the card
            f.transport.keys[north.origin()] = { 6, 6, 6 };
        return f.reach(r);
    };
    CHECK_FALSE(f.get(&kept));
    CHECK_FALSE(sent_permit(north));
}

TEST_CASE("client: which consoles are asked for a card at all (L-19.5-2, L-27.5-7)")
{
    Away f;
    Place& north    = f.console(20, attic);
    north.card      = f.card(north, attic);
    KeptPermit kept = f.kept();
    f.up            = false;
    SUBCASE("in clear")
    {
        f.peers[0].tls = false;
    }
    SUBCASE("without a uid")
    {
        f.peers[0].uid = "";
    }
    SUBCASE("away from home")
    {
        f.peers[0].host = "203.0.113.7";
    }
    SUBCASE("when the server does not let consoles give")
    {
        kept.peers = false;
    }
    CHECK_FALSE(f.get(&kept));
    CHECK(north.asked.empty());
}

TEST_CASE("client: consoles without a card hide none that has one, and two at most give (L-19.5-2)")
{
    Away f;
    for (int i = 0; i < 6; ++i)
        f.console(30 + i, attic);
    std::vector<Place*> good;
    for (int i = 0; i < 4; ++i)
    {
        Place& one = f.console(40 + i, cellar);
        one.card   = f.card(one, cellar);
        good.push_back(&one);
    }
    const KeptPermit kept = f.kept();
    f.up                  = false;
    CHECK(f.get(&kept));
    CHECK(good[0]->given > 0);
    CHECK(good[2]->asked.empty()); // past the 8 that are asked for their card
    CHECK(good[3]->asked.empty());
}

TEST_CASE("client: a mirror whose certificate is not the one named is sent nothing (L-27.6-3)")
{
    Away f;
    Place& wrong = f.mirror("wrong.example.org");
    f.mirrors[0].spki->front() ^= 1U;
    Place& north          = f.mirror("north.example.org");
    const KeptPermit kept = f.kept();
    f.up                  = false;
    CHECK(f.get(&kept));
    CHECK(wrong.asked.empty());
    CHECK(north.given > 0);
}

TEST_CASE("client: a CA's mirror that shows another key than the one signed for is sent nothing (L-27.6-3)")
{
    Away f;
    Place& north          = f.mirror("north.example.org", true);
    const KeptPermit kept = f.kept();
    f.up                  = false;
    f.transport.line      = [&, shown = 0](const Request& r) mutable
    {
        if (r.url.starts_with(north.origin()) && ++shown > 1)
            f.transport.keys[north.origin()] = { 6, 6, 6 };
        return f.reach(r);
    };
    CHECK_FALSE(f.get(&kept));
    CHECK(north.asked.empty());
    CHECK(f.transport.witnessed == 2);
}

TEST_CASE("client: a holder that lies, stops or leads elsewhere is left for the next (L-27.6-4, L-27.6-7)")
{
    using Lie          = std::function<Answer(const std::string& body, const Recorded&)>;
    const auto refuses = [](std::uint16_t status, const char* code)
    { return [=](const std::string&, const Recorded&) { return Away::problem(status, code); }; };
    const std::map<std::string, Lie> lies {
        { "other bytes",
            [](const std::string& body, const Recorded& r)
            {
                Answer a = Away::part(body, r);
                a.body.back() ^= 1;
                return a;
            } },
        { "another size",
            [](const std::string& body, const Recorded& r) { return Away::part(body + "x", r); } },
        { "a redirect",
            [](const std::string&, const Recorded& r)
            {
                Answer a;
                a.status = 302;
                a.headers
                    = { { "Location", "https://north.example.org" + r.url.substr(r.url.find('/', 8)) } };
                return a;
            } },
        { "401, which is not the server's", refuses(401, "unauthorized") },
        { "account_frozen, which is not either", refuses(403, "account_frozen") },
        { "half of it",
            [](const std::string& body, const Recorded& r)
            {
                Answer a    = Away::part(body, r);
                a.cut_after = a.body.size() / 2;
                return a;
            } },
        { "wait for ever",
            [](const std::string&, const Recorded&)
            {
                Answer a = Away::problem(429, "rate_limited");
                a.headers.emplace_back("Retry-After", "1");
                return a;
            } },
    };
    for (const auto& [how, lie] : lies)
    {
        for (const bool small : { true, false })
        {
            CAPTURE(how);
            CAPTURE(small);
            Away f;
            Place& bad            = f.mirror("bad.example.org");
            Place& north          = f.mirror("north.example.org");
            bad.instead           = [&](const Recorded& r) { return lie(small ? f.plain : f.file, r); };
            const KeptPermit kept = f.kept();
            f.up                  = false;
            CHECK(f.get(&kept, small));
            CHECK(bad.asked.size() >= 1);
            CHECK(bad.asked.size() <= 3);
            CHECK(north.given > 0);
        }
    }
}

TEST_CASE("client: what a withdrawn file or another list says is a holder's alone")
{
    // A file that the holder does not find in its permit's list: 403, the server's error comes back
    Away f;
    Place& north    = f.mirror("north.example.org");
    KeptPermit kept = f.kept();
    kept.files.push_back(Sha256::of("\x7f"));
    std::ranges::sort(kept.files);
    f.up            = false;
    const auto done = f.get(&kept);
    REQUIRE_FALSE(done);
    CHECK_FALSE(offline_erases(done.error()));
    CHECK(north.given == 0);
}

TEST_CASE("client: a console's card, asked, checked and taken back (L-27.5-1)")
{
    Away f;
    Place& mine = f.console(20, attic);
    std::string body;
    std::string method;
    f.shared = [&](const Recorded& r)
    {
        body   = r.body;
        method = r.method;
        return Away::json(R"({"schema":1,"card":")" + f.card(mine, attic) + "\"}");
    };
    const auto card = f.client->share_card(attic, mine.spki());
    REQUIRE(card);
    CHECK(method == "PUT");
    CHECK(body
        == R"({"schema":1,"peer":")" + std::string(attic) + R"(","spki":")" + hex_of(mine.spki()) + "\"}");
    // Another's, by mistake or not, is not given to anyone
    CHECK_FALSE(f.client->share_card(cellar, mine.spki()));
    CHECK_FALSE(f.client->share_card("Attic", mine.spki()));
    f.shared = [&](const Recorded& r)
    {
        method = r.method;
        Answer a;
        a.status = 204;
        return a;
    };
    CHECK(f.client->drop_card());
    CHECK(method == "DELETE");
}

TEST_CASE("client: what was withdrawn, asked without ever failing (L-27.4-5)")
{
    Away f;
    WithdrawnAnswer answer = f.client->ask_withdrawn();
    CHECK(answer.status == 200);
    CHECK(answer.date.has_value());
    CHECK(read_withdrawn(answer.body, { .uid = home_uid, .key = f.server_key.public_key() }));
    CHECK(f.transport.requests.back().within <= offline_ask_timeout);
    f.up = false;
    CHECK_FALSE(f.client->ask_withdrawn().status);
    f.says = 401;
    f.code = "unauthorized";
    CHECK(f.client->ask_withdrawn().status == 401);
    f.says = 0;
    f.connect(true, false); // started while it is away
    CHECK_FALSE(f.client->ask_withdrawn().status);
    f.up = true;
    CHECK(f.client->ask_withdrawn().status == 200);
}

TEST_CASE("client: a holder whose Date makes no sense is left for the next (L-27.6-5)")
{
    for (const char* date : { "Mon, 01 Jan 0001 00:00:00 GMT", "Wed, 31 Dec 1969 23:59:59 GMT",
             "Fri, 31 Dec 9999 23:59:59 GMT", "yesterday" })
    {
        Away f;
        Place& north  = f.mirror("north.example.org");
        Place& south  = f.mirror("south.example.org");
        north.instead = [&](const Recorded&)
        {
            Answer no = Away::problem(403, "forbidden");
            no.headers.emplace_back("Date", date);
            return no;
        };
        const KeptPermit kept = f.kept();
        f.up                  = false;
        CHECK(f.get(&kept)); // its index too
        CHECK(f.get(&kept, false, false));
        CHECK(south.given > 0);
    }
}

TEST_CASE("client: a refusal that drips holds nobody (L-27.6-1)")
{
    Away f;
    Place& north  = f.mirror("north.example.org");
    Place& south  = f.mirror("south.example.org");
    int pieces    = 0;
    north.instead = [&](const Recorded&)
    {
        f.transport.piece = [&]
        {
            ++pieces;
            f.memory.at += 2s;
        };
        Answer no = Away::json(std::string(7000, ' '), 404);
        return no;
    };
    south.instead = [&](const Recorded&) -> std::optional<Answer>
    {
        f.transport.piece = nullptr;
        return std::nullopt;
    };
    const KeptPermit kept = f.kept();
    f.up                  = false;
    CHECK(f.get(&kept, false, false));
    CHECK(pieces < 10);
    CHECK(south.given > 0);
}

TEST_CASE("client: two consoles without the file hide none that has it (L-19.5-2)")
{
    Away f;
    const std::array<std::string_view, 3> uids { attic, cellar, "33333333-2222-4333-8444-555555555555" };
    std::array<Place*, 3> consoles {};
    for (std::size_t i = 0; i < uids.size(); ++i)
    {
        consoles[i]       = &f.console(20 + static_cast<int>(i), uids[i]);
        consoles[i]->card = f.card(*consoles[i], uids[i]);
    }
    for (Place* each : { consoles[0], consoles[1] })
        each->instead = [](const Recorded& r) -> std::optional<Answer>
        {
            if (r.url.find("/cards/") != std::string::npos)
                return std::nullopt;
            return Away::problem(404, "not_found");
        };
    const KeptPermit kept = f.kept();
    f.up                  = false;
    CHECK(f.get(&kept, false, false));
    CHECK(f.read.from_peers == f.file.size());
    CHECK(consoles[2]->given > 0);
}

TEST_CASE("client: a question of a holder's asked twice has one time in all (L-27.4-5)")
{
    Away f;
    f.up                = false;
    f.says              = 401;
    f.code              = "signature_expired";
    const auto answer   = f.transport.respond;
    f.transport.respond = [&](const Recorded& r)
    {
        std::this_thread::sleep_for(30ms);
        Answer out = answer(r);
        out.headers.emplace_back("Date", "Thu, 24 Dec 2026 10:00:00 GMT");
        return out;
    };
    CHECK(f.client->ask_withdrawn().status == 401);
    REQUIRE(f.transport.requests.size() == 2);
    CHECK(f.transport.requests[1].within + 25ms <= f.transport.requests[0].within);
}
