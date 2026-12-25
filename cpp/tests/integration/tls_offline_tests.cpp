// A server that is away (SPEC.md § 27), against the specification's own: its private server signs the permit,
// and its reference peer gives the files on it over HTTPS, once as a mirror and once as a console that its
// server vouches for. The server is "unplugged" on this side: nothing sent to it arrives.
#include <doctest.h>

#include <algorithm>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <lantern/lantern.hpp>
#include <lantern/nearby.hpp>

#include "posix_http.hpp"
#include "posix_system.hpp"
#include "tls_support.hpp"

using namespace lantern;

namespace
{

std::string env(const char* name)
{
    const char* value = std::getenv(name);
    REQUIRE_MESSAGE(value != nullptr, "run through run_server.py --tls: ", name, " is not set");
    return value;
}

Digest certificate_spki()
{
    const auto digest = digest_from_hex(env("LANTERN_TEST_TLS_SPKI"));
    REQUIRE(digest);
    return *digest;
}

// The server over plain HTTP on loopback, its peers through the TLS adapter.
class Cable final : public Transport
{
  public:
    explicit Cable(Transport& tls)
        : tls_(tls)
    {
    }
    bool plugged     = true;
    unsigned holders = 0; // requests to a peer
    Result<void> send(const Request& request, ResponseHandler& handler) override
    {
        if (request.url.starts_with("https://"))
        {
            ++holders;
            return tls_.send(request, handler);
        }
        if (!plugged)
            return fail(Category::transport, "unplugged by the test");
        return plain_.send(request, handler);
    }

  private:
    Transport& tls_;
    posix::LoopbackTransport plain_;
};

class Sink final : public DownloadSink
{
  public:
    Sha256 hash;
    std::uint64_t size = 0;
    Result<void> write(std::span<const std::byte> chunk) override
    {
        hash.update(chunk);
        size += chunk.size();
        return {};
    }
    Result<void> restart() override
    {
        hash = {};
        size = 0;
        return {};
    }
};

struct Console
{
    posix::SystemRandom random;
    ServerTrust trust;
    std::unique_ptr<Transport> tls;
    std::optional<Cable> cable;
    std::string origin = env("LANTERN_TEST_PRIVATE");
    std::optional<Client> client;
    std::optional<App> app;
    std::optional<KeptPermit> kept;

    Console()
    {
        tls = test::make_tls_transport(&trust, {}, random);
        REQUIRE(tls);
        cable.emplace(*tls);
        ClientConfig config;
        config.origin     = origin;
        config.user_agent = "LanternCppTests/1.0";
        config.platform   = "switch";
        config.random     = &random;
        auto made         = Client::create(*cable, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        KeySeed seed {};
        REQUIRE(base64_decode(env("LANTERN_TEST_KEY"), seed));
        REQUIRE(client->set_credentials(env("LANTERN_TEST_TOKEN"), DeviceKey::from_seed(seed)));
        REQUIRE(client->handshake());
        REQUIRE(client->offers(Family::offline) == 1);
        const auto apps = client->apps();
        REQUIRE(apps);
        REQUIRE(*apps);
        const auto found
            = std::ranges::find_if((*apps)->items, [](const App& a) { return a.chunks.has_value(); });
        REQUIRE(found != (*apps)->items.end());
        app       = *found;
        auto said = client->permit(nullptr);
        REQUIRE(said);
        REQUIRE(*said);
        kept.emplace(std::move(**said));
        // As an app keeps it, and reads it back
        String json;
        kept->write(json);
        auto back = KeptPermit::read(json);
        REQUIRE(back);
        kept.emplace(std::move(*back));
        REQUIRE(kept->lists(app->sha256));
        CHECK(kept->good(client->server_time()));
        cable->plugged = false;
    }

    // Whether the file came whole, and who gave it.
    [[nodiscard]] std::optional<NearbyFile::Read> read(
        std::span<const PeerEndpoint> peers, bool with_index = true)
    {
        SourceMemory memory;
        NearbyFile file(memory, { app->file, app->size, app->sha256 }, &*kept, peers, client->server_time());
        if (with_index)
        {
            // Kept while the server answered: the reference peer gives no index
            cable->plugged = true;
            client->find_index(file, &*app->chunks);
            cable->plugged = false;
            CHECK(file.index() != nullptr);
        }
        DownloadState state;
        Sink sink;
        const auto done = client->download_without_server(file, state, sink);
        CHECK(file.away());
        if (!done)
        {
            CHECK(done.error().category() == Category::transport);
            return std::nullopt;
        }
        CHECK(sink.size == app->size);
        CHECK(sink.hash.finish() == app->sha256);
        return file.read();
    }
    void name_mirror(const Digest& spki)
    {
        kept->mirrors.clear();
        OfflineMirror& mirror = kept->mirrors.emplace_back();
        mirror.url            = env("LANTERN_TEST_MIRROR");
        mirror.spki           = spki;
    }
};

} // namespace

// L-27.4-1, L-27.6-1, L-27.6-3
TEST_CASE(
    "tls offline: a mirror gives the file while the server is away, over the key the permit's answer names")
{
    Console console;
    console.name_mirror(certificate_spki());
    for (const bool with_index : { true, false })
    {
        const auto read = console.read({}, with_index);
        REQUIRE(read);
        CHECK(read->from_mirrors == console.app->size);
        CHECK(read->from_server == 0);
    }

    Digest other = certificate_spki();
    other[31] ^= 1U;
    console.name_mirror(other);
    CHECK_FALSE(console.read({}, false));
}

// L-27.5-3
TEST_CASE("tls offline: a console gives the file on its server's card, and only to its own account's devices")
{
    if (std::getenv("LANTERN_TEST_CONSOLE_HOST") == nullptr)
    {
        MESSAGE("no address on a private network on this host: the test is skipped");
        return;
    }
    Console console;
    console.kept->mirrors.clear();
    const std::string host = env("LANTERN_TEST_CONSOLE_HOST");
    const std::string port = env("LANTERN_TEST_CONSOLE_PORT");
    const std::string uid  = env("LANTERN_TEST_CONSOLE_UID");
    PeerEndpoint found;
    found.host      = host;
    found.port      = static_cast<std::uint16_t>(std::stoi(port));
    found.tls       = true;
    found.uid       = uid;
    found.base      = "/lantern";
    const auto read = console.read(std::span(&found, 1));
    REQUIRE(read);
    CHECK(read->from_peers == console.app->size);

    // Another's name: its card is for the uid that it was given, no permit goes there
    found.uid              = "11111111-2222-4333-8444-555555555555";
    console.cable->holders = 0;
    CHECK_FALSE(console.read(std::span(&found, 1), false));
    CHECK(console.cable->holders <= 1);
}
