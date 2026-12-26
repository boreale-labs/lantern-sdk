// SPEC.md § 19.8: a link between two devices. Its addresses, 169.254.0.0/16,
// are among a device's networks over HTTPS alone, and only while the app says
// that its user opened one. The specification's vectors
// (vectors/peer-links.json), then as many refusals as acceptances, on the
// client and on the peer.
#include <doctest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <lantern/announce.hpp>
#include <lantern/nearby.hpp>

#include "../peer_pins.hpp"
#include "support.hpp"

using namespace lantern;
using lantern::test::FakeTransport;
using lantern::test::MemoryPeerPins;
using lantern::test::Recorded;
using lantern::test::ScriptedPrompter;
using lantern::test::some_peer_uid;

namespace
{

constexpr std::string_view link_address = "169.254.12.34";
constexpr std::string_view home_address = "192.168.1.20";
constexpr std::string_view far_address  = "192.0.2.10";
constexpr std::string_view second_uid   = "6f1c2a8e-0000-4000-8000-0000000000b2";
constexpr std::string_view third_uid    = "6f1c2a8e-0000-4000-8000-0000000000c3";
constexpr std::string_view server_uid   = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14";
constexpr std::string_view ask          = R"({"schema":1,"lantern":"discover","peers":true})";

const json::Value& vector_cases()
{
    const std::string text = test::spec_file("vectors/peer-links.json");
    REQUIRE(!text.empty());
    static std::deque<std::string> keep;
    static std::deque<json::Document> documents;
    keep.push_back(text);
    json::Limits limits;
    limits.max_depth = 32;
    auto parsed      = json::parse(keep.back(), limits);
    REQUIRE(parsed);
    documents.push_back(std::move(*parsed));
    const json::Value* cases = documents.back().root().find("cases");
    REQUIRE(cases != nullptr);
    return *cases;
}

// "refuse" or "states", as the vectors write them.
std::string_view over_link_name(PeerOverLink what)
{
    return what == PeerOverLink::refuse ? "refuse" : "states";
}

PeerEndpoint peer_at(std::string_view address, bool tls = true, std::string_view uid = some_peer_uid,
    std::optional<Digest> spki = std::nullopt)
{
    PeerEndpoint peer { address, 47116, "/l", tls, uid };
    peer.spki = tls ? spki : std::nullopt;
    return peer;
}

// A client, a grant for a file of a few bytes, and a peer that would serve it.
struct Links
{
    FakeTransport transport;
    std::optional<Client> client;
    MemoryPeerPins pins;
    std::string file = "Moss and Ember, a homebrew package";
    Grant grant;

    Links(const Links&)            = delete;
    Links& operator=(const Links&) = delete;

    explicit Links(bool peer_links = false)
    {
        ClientConfig config;
        config.origin     = "https://shelf.example.org";
        config.user_agent = "Links/1.0";
        CHECK_FALSE(config.peer_links); // off unless the app says so (L-19.8-3)
        config.peer_links = peer_links;
        auto made         = Client::create(transport, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        grant.sha256      = Sha256::of(file);
        grant.size        = file.size();
        grant.grant       = "eyJhIjoxfQ.c2ln";
        transport.respond = [this](const Recorded& r)
        {
            test::Answer a;
            a.headers = { { "Content-Type", "application/octet-stream" } };
            if (r.method != "HEAD")
                a.body = file;
            return a;
        };
    }

    [[nodiscard]] Digest shown() const { return Sha256::of(std::as_bytes(std::span(transport.shows))); }
    // The hosts that were sent the grant, in order.
    [[nodiscard]] std::vector<std::string> granted() const
    {
        std::vector<std::string> out;
        for (const Recorded& r : transport.requests)
        {
            if (r.header("Lantern-Grant") != nullptr)
                out.push_back(r.url.substr(0, r.url.find("/l/")));
        }
        return out;
    }
    Result<void> download(const PeerEndpoint& peer, PeerTrust& trust)
    {
        DownloadState state;
        struct Keep final : DownloadSink
        {
            Result<void> write(std::span<const std::byte>) override { return {}; }
            Result<void> restart() override { return {}; }
        } sink;
        return client->download_from_peer(peer, grant, { "", file.size(), grant.sha256 }, state, sink, trust);
    }
};

class Held final : public HeldFiles
{
  public:
    Digest sha256 = Sha256::of(std::string_view("Moss and Ember, a homebrew package"));

    std::optional<std::uint64_t> size_of(const Digest& asked) override
    {
        return same_digest(asked, sha256) ? std::optional<std::uint64_t>(34) : std::nullopt;
    }
};

class Fixed final : public Clock
{
  public:
    std::int64_t now = 1793345400;
    std::int64_t unix_seconds() override { return now; }
};

// A console that shares one file, and a caller with a grant for it.
struct Sharing
{
    Ed25519Seed seed {};
    GrantKey server;
    Held held;
    Fixed clock;
    PeerLimits limits;
    std::optional<PeerGate> gate;
    std::string target;
    String grant;

    Sharing(const Sharing&)            = delete;
    Sharing& operator=(const Sharing&) = delete;

    Sharing()
    {
        seed.fill(7);
        server.uid        = server_uid;
        server.key        = ed25519_public_key(seed);
        limits.per_second = 100;
        gate.emplace(std::span(&server, 1), held, clock, limits);
        const auto hex = to_hex(held.sha256);
        target         = "/lantern/v1/blobs/sha256/" + std::string(hex.data(), hex.size());
        auto made      = make_grant(seed, server_uid, held.sha256, 34, clock.now + 600);
        REQUIRE(made);
        grant = std::move(*made);
    }

    // Why the gate turns `remote` away before it reads its grant: "link"
    // (HTTPS alone there), "networks" (not one of its own); empty when it
    // goes on to judge the grant, which is good: 200.
    std::string_view refusal(std::string_view remote, bool tls)
    {
        PeerRequest request { "HEAD", target, grant, "", "", remote };
        request.tls       = tls;
        const auto answer = gate->handle(request);
        if (answer.status == 200)
            return {};
        REQUIRE(answer.status == 403);
        const auto problem = read_problem(answer.body);
        REQUIRE(problem);
        REQUIRE(*problem);
        CHECK((*problem)->code == "forbidden");
        return answer.body.contains("link between two devices") ? "link" : "networks";
    }
};

Result<DiscoveryResponder> responder(bool tls)
{
    static const std::array<std::string_view, 1> servers { server_uid };
    PeerAnnouncement peer;
    peer.uid     = some_peer_uid;
    peer.name    = "Noor's console";
    peer.port    = 47116;
    peer.tls     = tls;
    peer.servers = servers;
    if (tls)
        peer.spki = Sha256::of(std::string_view("a certificate's key"));
    return DiscoveryResponder::for_peer(peer);
}

bool replies(DiscoveryResponder& to, std::string_view from)
{
    return to.reply(std::as_bytes(std::span(ask.data(), ask.size())), from).has_value();
}

} // namespace

// The addresses (vectors/peer-links.json).

TEST_CASE("peer links: the address of every vector (L-19.8-1, L-19.8-2, L-19.4-6)")
{
    // Where an address stands, and what a client does of a peer there
    const json::Value& cases = vector_cases();
    CHECK(cases.items().size() >= 16);
    for (const json::Value& entry : cases.items())
    {
        const std::string name(entry.find("name")->text());
        CAPTURE(name);
        const std::string address(entry.find("address")->text());
        const json::Value* kind = entry.find("kind");
        REQUIRE(kind != nullptr);
        const bool plain_http = entry.find("plain_http")->boolean();
        const auto stands     = peer_address(address);
        if (kind->is_string())
        {
            REQUIRE(stands);
            CHECK(peer_address_name(*stands) == kind->text());
        }
        else
            CHECK_FALSE(stands);
        const bool link = kind->is_string() && kind->text() == "link";
        CHECK((is_private_host(address) || is_loopback_host(address)) == plain_http);
        CHECK_FALSE((link && is_private_host(address)));
        CHECK(is_link_host(address) == link);
        CHECK(over_link_name(peer_over_link(address, false)) == entry.find("over_plain_http")->text());
        CHECK(over_link_name(peer_over_link(address, true)) == entry.find("over_https")->text());
        const std::string bare = address.substr(0, address.find('%'));
        const std::string host = bare.contains(':') ? "[" + bare + "]" : bare;
        const std::string url  = "http://" + host + ":47116/l/v1/blobs/sha256/" + std::string(64, 'a');
        const auto parts       = split_url(url);
        CHECK((parts && check_untrusted_scheme(*parts)) == plain_http);
        // One of a device's networks to a client: a private one, or the link over HTTPS once its user
        // opened it
        CHECK(near_peer(address, true) == plain_http);
        CHECK(near_peer(address, true, true) == (plain_http || link));
        CHECK(near_peer(address, false, true) == plain_http);
    }
}

TEST_CASE("peer links: the vectors name every kind")
{
    std::set<std::string> kinds;
    for (const json::Value& entry : vector_cases().items())
    {
        const json::Value* kind = entry.find("kind");
        REQUIRE(kind != nullptr);
        kinds.insert(kind->is_string() ? std::string(kind->text()) : "null");
    }
    CHECK(kinds == std::set<std::string> { "elsewhere", "link", "loopback", "null", "private" });
    // As a socket bound to "::" shows a caller of the link
    CHECK(is_link_host("::ffff:169.254.12.34"));
    CHECK(is_link_host("::FFFF:169.254.12.34"));
    CHECK_FALSE(is_link_host("::ffff:169.253.255.255"));
    CHECK_FALSE(is_private_host("::ffff:169.254.12.34"));
}

// The client: closed unless the app says that its user opened a link (L-19.8-3).

TEST_CASE("peer links: no client asks a link's peer by itself (L-19.8-3)")
{
    // The range is closed by default: an HTTPS peer of a link is not asked, nor connected to
    Links closed;
    CHECK_FALSE(closed.client->peer_links());
    const Digest sha = closed.grant.sha256;
    const auto url   = peer_blob_url(peer_at(link_address), sha);
    REQUIRE_FALSE(url);
    CHECK(url.error().category() == Category::refused);
    CHECK(peer_blob_url(peer_at(home_address, true, second_uid), sha));
    ScriptedPrompter user(PeerChoice::pin);
    PeerTrust trust(closed.pins, &user);
    const Digest key   = closed.shown();
    const auto refused = closed.download(peer_at(link_address, true, some_peer_uid, key), trust);
    REQUIRE_FALSE(refused);
    CHECK(refused.error().category() == Category::refused);
    const auto holds
        = closed.client->peer_holds(peer_at(link_address, true, some_peer_uid, key), closed.grant, trust);
    REQUIRE_FALSE(holds);
    CHECK(holds.error().category() == Category::refused);
    CHECK(closed.transport.connections_checked == 0);
    CHECK(closed.transport.requests.empty());
    CHECK(user.asked.empty());
    CHECK(closed.pins.pins.empty());
    // The same client, once its user opened a link: the link's peer, and the home's as before
    closed.client->set_peer_links(true);
    CHECK(closed.client->peer_links());
    const auto open = peer_blob_url(peer_at(link_address), sha, {}, true);
    REQUIRE(open);
    CHECK(open->starts_with("https://169.254.12.34:47116/l/v1/blobs/sha256/"));
    REQUIRE(closed.download(peer_at(link_address, true, some_peer_uid, key), trust));
    REQUIRE(closed.download(peer_at(home_address, true, second_uid, key), trust));
    CHECK(closed.granted()
        == std::vector<std::string> { "https://169.254.12.34:47116", "https://192.168.1.20:47116" });
    // …and closed again when the transfer ends
    closed.client->set_peer_links(false);
    CHECK_FALSE(closed.download(peer_at(link_address, true, some_peer_uid, key), trust));
    CHECK(closed.granted().size() == 2);
}

TEST_CASE("peer links: a plain peer of a link is never asked, even once open (L-19.8-2)")
{
    // Open or not, plain HTTP is not spoken there; elsewhere stays out too
    const Digest sha = Sha256::of(std::string_view("Moss and Ember, a homebrew package"));
    for (const bool link : { false, true })
    {
        CAPTURE(link);
        for (const PeerEndpoint& peer :
            { peer_at(link_address, false), peer_at(far_address, true, second_uid),
                peer_at("169.255.0.1", true, third_uid), peer_at("169.253.255.255", true, third_uid) })
        {
            CAPTURE(peer.host);
            const auto url = peer_blob_url(peer, sha, {}, link);
            REQUIRE_FALSE(url);
            CHECK(url.error().category() == Category::refused);
        }
        Links links(link);
        ScriptedPrompter user(PeerChoice::pin);
        PeerTrust trust(links.pins, &user);
        const auto plain = links.download(peer_at(link_address, false), trust);
        REQUIRE_FALSE(plain);
        CHECK(plain.error().category() == Category::refused);
        CHECK_FALSE(links.client->peer_holds(peer_at(link_address, false), links.grant, trust));
        CHECK_FALSE(links.download(peer_at(far_address, true, second_uid, links.shown()), trust));
        CHECK(links.transport.connections_checked == 0);
        CHECK(links.transport.requests.empty());
        CHECK(user.asked.empty());
        CHECK(links.pins.pins.empty());
    }
}

TEST_CASE("peer links: plain HTTP on a link is refused without a question (L-19.8-2)")
{
    // Refused whatever its user would answer, and nothing is kept
    MemoryPeerPins pins;
    for (const PeerChoice answer : { PeerChoice::pin, PeerChoice::trust_once })
    {
        ScriptedPrompter user(answer);
        PeerTrust trust(pins, &user);
        const auto refused = trust.admit(peer_at(link_address, false), std::nullopt);
        REQUIRE_FALSE(refused);
        CHECK(refused.error().category() == Category::refused);
        CHECK(user.asked.empty());
        CHECK_FALSE(trust.last_state());
    }
    PeerTrust nobody(pins);
    CHECK_FALSE(nobody.admit(peer_at(link_address, false), std::nullopt));
    // A peer with no uid, which has no pin either way: the same
    CHECK_FALSE(nobody.admit(peer_at(link_address, false, {}), std::nullopt));
    CHECK(pins.pins.empty());
    CHECK(pins.stores == 0);
    // The same peer on a home's network still asks, as § 19.6 says
    ScriptedPrompter user(PeerChoice::refuse);
    PeerTrust trust(pins, &user);
    CHECK_FALSE(trust.admit(peer_at(home_address, false), std::nullopt));
    CHECK(user.asked == std::vector<PeerState> { PeerState::unprotected });
}

TEST_CASE("peer links: a plain pin is not used on a link (L-19.8-2)")
{
    // A `plain` pin made on a home's network lets nothing through on a link, and stays what it was
    MemoryPeerPins pins;
    pins.pins[std::string(some_peer_uid)] = PeerPin {};
    ScriptedPrompter user(PeerChoice::pin);
    PeerTrust trust(pins, &user);
    REQUIRE(trust.admit(peer_at(home_address, false), std::nullopt)); // known, at home
    CHECK(trust.last_state() == PeerState::known);
    CHECK_FALSE(trust.admit(peer_at(link_address, false), std::nullopt));
    CHECK(user.asked.empty());
    REQUIRE(pins.pins.size() == 1);
    CHECK(pins.pins.at(std::string(some_peer_uid)).mode == PeerPinMode::plain);
    CHECK(pins.stores == 0);
    // Nor a "trust once" given at home, for a peer with no pin
    user.choice = PeerChoice::trust_once;
    REQUIRE(trust.admit(peer_at(home_address, false, second_uid), std::nullopt));
    CHECK(user.asked == std::vector<PeerState> { PeerState::unprotected });
    CHECK_FALSE(trust.admit(peer_at(link_address, false, second_uid), std::nullopt));
    CHECK(user.asked.size() == 1);
    CHECK(pins.stores == 0);
}

TEST_CASE("peer links: over HTTPS the states of § 19.6 apply as they are (L-19.8-2)")
{
    // First sight pins, a known peer goes on, a changed one asks and is refused by default
    MemoryPeerPins pins;
    const Digest key   = Sha256::of(std::string_view("a certificate's key"));
    const Digest other = Sha256::of(std::string_view("another certificate's key"));
    ScriptedPrompter user(PeerChoice::refuse);
    PeerTrust trust(pins, &user);
    REQUIRE(trust.admit(peer_at(link_address, true, some_peer_uid, key), key));
    CHECK(trust.last_state() == PeerState::first_sight);
    REQUIRE(trust.admit(peer_at(link_address, true, some_peer_uid, key), key));
    CHECK(trust.last_state() == PeerState::known);
    CHECK(user.asked.empty());
    const auto changed = trust.admit(peer_at(link_address, true, some_peer_uid, other), other);
    REQUIRE_FALSE(changed);
    CHECK(changed.error().category() == Category::refused);
    CHECK(user.asked == std::vector<PeerState> { PeerState::changed });
    PeerTrust nobody(pins); // nobody to ask
    CHECK_FALSE(nobody.admit(peer_at(link_address, true, some_peer_uid, other), other));
    REQUIRE(pins.pins.size() == 1);
    const PeerPin& kept = pins.pins.at(std::string(some_peer_uid));
    CHECK(kept.mode == PeerPinMode::tls);
    REQUIRE(kept.spki);
    CHECK(same_digest(*kept.spki, key));
}

TEST_CASE("peer links: no grant goes in the clear over a link (L-19.8-2)")
{
    // The grant goes to a link's peer over HTTPS, never over plain HTTP, never elsewhere
    Links links(true);
    ScriptedPrompter user(PeerChoice::trust_once);
    PeerTrust trust(links.pins, &user);
    const Digest key = links.shown();
    CHECK(links.download(peer_at(link_address, true, some_peer_uid, key), trust));
    CHECK_FALSE(links.download(peer_at(link_address, false, second_uid), trust));
    CHECK_FALSE(links.download(peer_at(far_address, true, third_uid, key), trust));
    CHECK(links.download(peer_at(home_address, false, second_uid), trust)); // its user's choice, at home
    CHECK(links.granted()
        == std::vector<std::string> { "https://169.254.12.34:47116", "http://192.168.1.20:47116" });
    CHECK(user.asked == std::vector<PeerState> { PeerState::unprotected });
    // As one of the peers of a file read by its chunks' ranges too: no URL, so nothing is sent
    CHECK_FALSE(peer_blob_url(peer_at(link_address, false, second_uid), links.grant.sha256, {}, true));
}

TEST_CASE("peer links: a permit goes to a link's console only once open (L-19.8-3, L-27.5-7)")
{
    // Without its server too: closed by default, HTTPS alone
    const Digest sha = Sha256::of(std::string_view("Moss and Ember, a homebrew package"));
    KeptPermit kept;
    kept.uid        = server_uid;
    kept.claims.exp = 2'000'000'000;
    kept.files.push_back(sha);
    kept.peers = true;
    SourceMemory memory;
    const DownloadTarget target { "/files/moss-and-ember", 34, sha };
    const std::array<PeerEndpoint, 3> found { peer_at(link_address), peer_at(link_address, false, second_uid),
        peer_at(home_address, true, third_uid) };
    const NearbyFile closed(memory, target, &kept, found, 1'900'000'000);
    CHECK(closed.left() == 1); // the home's
    const NearbyFile open(memory, target, &kept, found, 1'900'000'000, {}, true);
    CHECK(open.left() == 2); // and the link's, over HTTPS
    const std::array<PeerEndpoint, 2> out { peer_at(link_address, false),
        peer_at(far_address, true, second_uid) };
    const NearbyFile none(memory, target, &kept, out, 1'900'000'000, {}, true);
    CHECK(none.left() == 0);
}

// The peer.

TEST_CASE("peer links: a peer without a certificate answers nobody on a link (L-19.8-1)")
{
    // Plain HTTP: 403 and no reply to its devices, open or not
    Sharing plain;
    CHECK_FALSE(plain.gate->links());
    CHECK(plain.refusal(link_address, false) == "link");
    CHECK(plain.refusal(home_address, false).empty());
    auto announced = responder(false);
    REQUIRE(announced);
    CHECK_FALSE(announced->links());
    CHECK_FALSE(replies(*announced, link_address));
    CHECK(replies(*announced, home_address));
    // Its user opened a link: still HTTPS alone
    plain.gate->set_links(true);
    announced->set_links(true);
    CHECK(plain.refusal(link_address, false) == "link");
    CHECK(plain.refusal("::ffff:169.254.12.34", false) == "link");
    CHECK(plain.refusal(home_address, false).empty());
    CHECK_FALSE(replies(*announced, link_address));
    CHECK_FALSE(replies(*announced, "::ffff:169.254.12.34"));
    CHECK(replies(*announced, home_address));
}

TEST_CASE("peer links: a peer answers a link only once its user opened one (L-19.8-1, L-19.8-3)")
{
    // HTTPS: closed by default, open with set_links(); elsewhere stays out either way
    Sharing sharing;
    auto announced = responder(true);
    REQUIRE(announced);
    CHECK(sharing.refusal(link_address, true) == "networks");
    CHECK_FALSE(replies(*announced, link_address));
    CHECK(sharing.refusal(home_address, true).empty());
    CHECK(replies(*announced, home_address));
    sharing.gate->set_links(true);
    announced->set_links(true);
    CHECK(sharing.gate->links());
    CHECK(sharing.refusal(link_address, true).empty()); // then judged as any caller: by its grant
    CHECK(replies(*announced, link_address));
    CHECK(sharing.refusal("169.253.255.255", true) == "networks");
    CHECK(sharing.refusal("169.255.0.1", true) == "networks");
    CHECK(sharing.refusal(far_address, true) == "networks");
    CHECK_FALSE(replies(*announced, far_address));
    // A grant it does not take is refused on a link as anywhere
    PeerRequest request { "HEAD", sharing.target, "eyJhIjoxfQ.c2ln", "", "", link_address };
    request.tls = true;
    CHECK(sharing.gate->handle(request).status == 403);
    // …and closed again when its user closes the link
    sharing.gate->set_links(false);
    announced->set_links(false);
    CHECK(sharing.refusal(link_address, true) == "networks");
    CHECK_FALSE(replies(*announced, link_address));
}
