// SPEC.md § 19.6: the state a peer's connection is in (vectors/peer-pinning.json),
// what the client does about each state, and that nothing but the TLS handshake
// goes to a peer before it is decided.
#include <doctest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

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

const json::Value& vector_cases()
{
    const std::string text = test::spec_file("vectors/peer-pinning.json");
    REQUIRE(!text.empty());
    static std::deque<std::string> keep;
    static std::deque<json::Document> documents;
    keep.push_back(text);
    json::Limits limits;
    limits.max_depth = 32;
    auto parsed      = json::parse(keep.back(), limits);
    REQUIRE(parsed);
    documents.push_back(std::move(*parsed));
    return documents.back().root();
}

std::optional<Digest> digest_at(const json::Value& object, std::string_view key)
{
    const json::Value* found = object.find(key);
    REQUIRE(found != nullptr);
    if (!found->is_string())
        return std::nullopt;
    const auto digest = digest_from_hex(found->text());
    REQUIRE(digest);
    return digest;
}

std::optional<PeerPin> pin_of(const json::Value& object)
{
    const json::Value* found = object.find("pin");
    REQUIRE(found != nullptr);
    if (!found->is_object())
        return std::nullopt;
    PeerPin pin;
    const json::Value* mode = found->find("mode");
    REQUIRE(mode != nullptr);
    pin.mode = mode->text() == "tls" ? PeerPinMode::tls : PeerPinMode::plain;
    if (pin.mode == PeerPinMode::tls)
        pin.spki = digest_at(*found, "spki");
    return pin;
}

PeerState state_named(std::string_view name)
{
    for (const PeerState state : { PeerState::known, PeerState::first_sight, PeerState::unpinnable,
             PeerState::changed, PeerState::downgraded, PeerState::unprotected })
    {
        if (peer_state_name(state) == name)
            return state;
    }
    FAIL("a state the vectors name and the library does not: " << name);
    return PeerState::known;
}

// A grant for a file of a few bytes, and what a peer would serve.
struct Peers
{
    FakeTransport transport;
    std::optional<Client> client;
    MemoryPeerPins pins;
    std::string file = "Moss and Ember, a homebrew package";
    Grant grant;

    Peers(const Peers&)            = delete;
    Peers& operator=(const Peers&) = delete;

    Peers()
    {
        ClientConfig config;
        config.origin     = "https://shelf.example.org";
        config.user_agent = "LanternTests/0.5";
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
    [[nodiscard]] std::size_t grants_sent() const
    {
        std::size_t n = 0;
        for (const Recorded& r : transport.requests)
            n += r.header("Lantern-Grant") != nullptr ? 1U : 0U;
        return n;
    }
    [[nodiscard]] PeerEndpoint endpoint(bool tls, std::optional<Digest> announced = std::nullopt) const
    {
        PeerEndpoint peer { "192.168.1.30", 47116, "/lantern", tls, some_peer_uid };
        peer.spki = announced;
        return peer;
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

} // namespace

TEST_CASE("peer pins: the states of vectors/peer-pinning.json")
{
    const json::Value& root  = vector_cases();
    const json::Value* cases = root.find("cases");
    REQUIRE(cases != nullptr);
    CHECK(cases->items().size() >= 13);
    for (const json::Value& entry : cases->items())
    {
        const std::string name(entry.find("name")->text());
        PeerObservation seen;
        seen.tls                 = entry.find("tls")->boolean();
        seen.announced           = digest_at(entry, "announced_spki");
        seen.presented           = digest_at(entry, "presented_spki");
        const PeerAssessment got = assess_peer(pin_of(entry), seen);
        CHECK_MESSAGE(got.state == state_named(entry.find("state")->text()), name);
        CHECK_MESSAGE(got.asks() == entry.find("asks")->boolean(), name);
        // The choices of a state that asks, refuse by default; none in the others
        const json::Value* choices = entry.find("choices");
        REQUIRE(choices != nullptr);
        CHECK_MESSAGE(choices->items().empty() != got.asks(), name);
        if (got.asks())
            CHECK_MESSAGE(entry.find("default")->text() == "refuse", name);
        CHECK(PeerAssessment::default_choice() == PeerChoice::refuse);
    }
}

TEST_CASE("peer pins: the words of every state say what is wrong (L-19.6-3)")
{
    for (const PeerState state : { PeerState::known, PeerState::first_sight, PeerState::unpinnable,
             PeerState::changed, PeerState::downgraded, PeerState::unprotected })
        CHECK_FALSE(peer_state_words(state).empty());
    CHECK(peer_state_words(PeerState::unprotected).contains("clear"));
    CHECK(peer_state_words(PeerState::downgraded).contains("clear"));
    CHECK(peer_state_name(PeerState::first_sight) == "first sight");
}

TEST_CASE("peer trust: first sight pins the certificate and goes on without asking")
{
    Peers peers;
    ScriptedPrompter user(PeerChoice::refuse);
    PeerTrust trust(peers.pins, &user);
    const Digest key = peers.shown();
    REQUIRE(peers.download(peers.endpoint(true, key), trust));
    CHECK(user.asked.empty());
    REQUIRE(peers.pins.pins.contains(std::string(some_peer_uid)));
    const PeerPin& kept = peers.pins.pins.at(std::string(some_peer_uid));
    CHECK(kept.mode == PeerPinMode::tls);
    REQUIRE(kept.spki);
    CHECK(same_digest(*kept.spki, key));
    CHECK(peers.grants_sent() == 1);
    // The next time it is known
    REQUIRE(peers.download(peers.endpoint(true), trust));
    CHECK(trust.last_state() == PeerState::known);
    CHECK(user.asked.empty());
}

TEST_CASE("peer trust: nobody to ask is a refusal, and no grant goes out (L-19.6-1, L-19.6-5)")
{
    Peers peers;
    PeerTrust trust(peers.pins);
    // An older peer: HTTPS and no fingerprint
    const auto refused = peers.download(peers.endpoint(true), trust);
    REQUIRE_FALSE(refused);
    CHECK(refused.error().category() == Category::refused);
    CHECK(peers.transport.connections_checked == 1);
    CHECK(peers.transport.requests.empty());
    CHECK(peers.pins.pins.empty());
    // A peer that does not encrypt: judged before anything is sent
    const auto plain = peers.download(peers.endpoint(false), trust);
    REQUIRE_FALSE(plain);
    CHECK(plain.error().category() == Category::refused);
    CHECK(peers.transport.requests.empty());
    CHECK(trust.last_state() == PeerState::unprotected);
}

TEST_CASE("peer trust: the user trusts once, pins, or refuses")
{
    Peers peers;
    ScriptedPrompter user(PeerChoice::trust_once);
    PeerTrust trust(peers.pins, &user);
    // Trust once: this transfer, nothing kept
    REQUIRE(peers.download(peers.endpoint(true), trust));
    CHECK(user.asked == std::vector<PeerState> { PeerState::unpinnable });
    CHECK(peers.pins.pins.empty());
    CHECK(peers.grants_sent() == 1);
    // …and the next transfer asks again
    REQUIRE(peers.download(peers.endpoint(true), trust));
    CHECK(user.asked.size() == 2);
    // Pin: kept, in place of any former pin
    user.choice = PeerChoice::pin;
    REQUIRE(peers.download(peers.endpoint(true), trust));
    REQUIRE(peers.pins.pins.contains(std::string(some_peer_uid)));
    CHECK(peers.pins.pins.at(std::string(some_peer_uid)).mode == PeerPinMode::tls);
    // Changed: another key, announced too (a renewed one)
    peers.transport.shows         = { 9, 9, 9 };
    const std::size_t sent_before = peers.grants_sent();
    user.choice                   = PeerChoice::refuse;
    const auto changed            = peers.download(peers.endpoint(true, peers.shown()), trust);
    REQUIRE_FALSE(changed);
    CHECK(changed.error().category() == Category::refused);
    CHECK(user.asked.back() == PeerState::changed);
    CHECK(peers.grants_sent() == sent_before);
    user.choice = PeerChoice::pin;
    REQUIRE(peers.download(peers.endpoint(true, peers.shown()), trust));
    CHECK(same_digest(*peers.pins.pins.at(std::string(some_peer_uid)).spki, peers.shown()));
}

TEST_CASE("peer trust: a peer that stops encrypting is downgraded, and a plain pin is known")
{
    Peers peers;
    ScriptedPrompter user(PeerChoice::refuse);
    PeerTrust trust(peers.pins, &user);
    PeerPin pinned;
    pinned.mode                                 = PeerPinMode::tls;
    pinned.spki                                 = peers.shown();
    peers.pins.pins[std::string(some_peer_uid)] = pinned;
    const auto downgraded                       = peers.download(peers.endpoint(false), trust);
    REQUIRE_FALSE(downgraded);
    CHECK(user.asked == std::vector<PeerState> { PeerState::downgraded });
    CHECK(peers.transport.requests.empty());
    // The user pins what it shows now: plain, in place of the key
    user.choice = PeerChoice::pin;
    REQUIRE(peers.download(peers.endpoint(false), trust));
    CHECK(peers.pins.pins.at(std::string(some_peer_uid)).mode == PeerPinMode::plain);
    user.asked.clear();
    REQUIRE(peers.download(peers.endpoint(false), trust));
    CHECK(user.asked.empty());
    // A plain pin and a peer that now speaks HTTPS and announces its key: first sight
    REQUIRE(peers.download(peers.endpoint(true, peers.shown()), trust));
    CHECK(peers.pins.pins.at(std::string(some_peer_uid)).mode == PeerPinMode::tls);
    CHECK(user.asked.empty());
}

TEST_CASE("peer trust: a pin belongs to a uid, not to an address (L-19.6-6)")
{
    Peers peers;
    PeerTrust trust(peers.pins);
    PeerPin pinned;
    pinned.mode                                 = PeerPinMode::tls;
    pinned.spki                                 = peers.shown();
    peers.pins.pins[std::string(some_peer_uid)] = pinned;
    // The same address, another peer: no pin of its own
    PeerEndpoint other = peers.endpoint(true, peers.shown());
    other.uid          = "6f1c2a8e-0000-4000-8000-0000000000b2";
    REQUIRE(peers.download(other, trust));
    CHECK(peers.pins.pins.contains("6f1c2a8e-0000-4000-8000-0000000000b2"));
    // A peer with no uid (L-19.5-6) has no pin: it asks (nobody here), and is refused
    PeerEndpoint nameless = peers.endpoint(true, peers.shown());
    nameless.uid          = {};
    const auto none       = peers.download(nameless, trust);
    REQUIRE_FALSE(none);
    CHECK(none.error().category() == Category::refused);
    // Forgetting is the store's (L-19.6-7): the peer is in first sight again
    REQUIRE(peers.pins.forget(some_peer_uid));
    REQUIRE(peers.download(peers.endpoint(true, peers.shown()), trust));
    CHECK(trust.last_state() == PeerState::first_sight);
}

TEST_CASE("peer trust: the plain-HTTP and HTTPS paths of peer_holds decide before the grant")
{
    Peers peers;
    ScriptedPrompter user(PeerChoice::refuse);
    PeerTrust trust(peers.pins, &user);
    const auto holds = peers.client->peer_holds(peers.endpoint(true), peers.grant, trust);
    REQUIRE_FALSE(holds);
    CHECK(holds.error().category() == Category::refused);
    CHECK(peers.grants_sent() == 0);
    user.choice    = PeerChoice::trust_once;
    const auto yes = peers.client->peer_holds(peers.endpoint(true), peers.grant, trust);
    REQUIRE(yes);
    CHECK(*yes);
    // Trust once stands for the download that follows, until it is ended
    REQUIRE(peers.download(peers.endpoint(true), trust));
    CHECK(user.asked.size() == 2); // the refusal, then the one trust once
}

TEST_CASE("peer reply: a peer announces its spki, and only an HTTPS peer does (L-19.5-3)")
{
    const Digest key = Sha256::of(std::string_view("a certificate's key"));
    const std::array<std::string_view, 1> servers { "6f1c2a8e-0000-4000-8000-000000000001" };
    PeerAnnouncement peer;
    peer.uid        = some_peer_uid;
    peer.name       = "Lea's Switch";
    peer.port       = 47116;
    peer.tls        = true;
    peer.spki       = key;
    peer.servers    = servers;
    const auto text = peer_reply_text(peer);
    REQUIRE(text);
    const auto hex = to_hex(key);
    CHECK(text->contains(R"("spki":")" + std::string(hex.data(), hex.size()) + '"'));
    const auto read = read_peer_datagram(std::as_bytes(std::span(text->data(), text->size())));
    REQUIRE(read);
    REQUIRE(*read);
    REQUIRE((*read)->spki);
    CHECK(same_digest(*(*read)->spki, key));
    CHECK((*read)->tls);
    // HTTPS with no fingerprint, and plain HTTP with one, are not announced
    PeerAnnouncement no_key = peer;
    no_key.spki             = std::nullopt;
    CHECK_FALSE(peer_reply_text(no_key));
    PeerAnnouncement plain = peer;
    plain.tls              = false;
    CHECK_FALSE(peer_reply_text(plain));
    plain.spki            = std::nullopt;
    const auto plain_text = peer_reply_text(plain);
    REQUIRE(plain_text);
    CHECK_FALSE(plain_text->contains("spki"));
    // A reply read from a plain HTTP peer that gives one is refused; an HTTPS one without it is an older peer
    std::string lying(text->data(), text->size());
    lying.replace(lying.find("\"tls\":true"), 10, "\"tls\":false");
    CHECK_FALSE(read_peer_datagram(std::as_bytes(std::span(lying.data(), lying.size()))));
    const auto old = peer_reply_text(plain);
    std::string older(old->data(), old->size());
    older.replace(older.find("\"tls\":false"), 11, "\"tls\":true");
    const auto old_read = read_peer_datagram(std::as_bytes(std::span(older.data(), older.size())));
    REQUIRE(old_read);
    REQUIRE(*old_read);
    CHECK_FALSE((*old_read)->spki);
}

TEST_CASE("peer identity: the vectors' uid comes from the record or a reply, never from the name (L-19.5-5)")
{
    const json::Value* cases = vector_cases().find("identity");
    REQUIRE(cases != nullptr);
    CHECK(cases->items().size() >= 7);
    for (const json::Value& entry : cases->items())
    {
        const std::string name(entry.find("name")->text());
        const json::Value* txt   = entry.find("txt_uid");
        const json::Value* reply = entry.find("reply_uid");
        const json::Value* want  = entry.find("uid");
        REQUIRE((txt != nullptr && reply != nullptr && want != nullptr));
        const std::optional<std::string_view> from_txt
            = txt->is_string() ? std::optional<std::string_view>(txt->text()) : std::nullopt;
        const std::string_view got
            = peer_identity(from_txt, reply->is_string() ? reply->text() : std::string_view {});
        CHECK_MESSAGE(got == (want->is_string() ? want->text() : std::string_view {}), name);
    }
    CHECK_FALSE(is_peer_uid("6F1C2A8E-0000-4000-8000-0000000000A1"));
    CHECK(is_peer_uid(some_peer_uid));
}

TEST_CASE("peer pins: a peer with no uid is in a state that asks, and has no pin to keep (L-19.6-10)")
{
    const json::Value* cases = vector_cases().find("no_uid");
    REQUIRE(cases != nullptr);
    CHECK(cases->items().size() >= 4);
    for (const json::Value& entry : cases->items())
    {
        const std::string name(entry.find("name")->text());
        PeerObservation seen;
        seen.no_uid              = true;
        seen.tls                 = entry.find("tls")->boolean();
        seen.announced           = digest_at(entry, "announced_spki");
        seen.presented           = digest_at(entry, "presented_spki");
        const PeerAssessment got = assess_peer(pin_of(entry), seen);
        CHECK_MESSAGE(got.state == state_named(entry.find("state")->text()), name);
        CHECK_MESSAGE(got.asks(), name);
        const json::Value* choices = entry.find("choices");
        REQUIRE(choices != nullptr);
        const std::span<const PeerChoice> offered = peer_choices(false);
        REQUIRE(choices->items().size() == offered.size());
        CHECK(offered.front() == PeerChoice::trust_once);
        CHECK(offered.back() == PeerChoice::refuse);
        CHECK(peer_choices(true).size() == 3);
        CHECK_FALSE(peer_state_words(got.state, false).empty());
    }
}

TEST_CASE("peer trust: a peer with no uid is asked about, never pinned, and 'pin' is a refusal")
{
    Peers peers;
    ScriptedPrompter user(PeerChoice::trust_once);
    PeerTrust trust(peers.pins, &user);
    PeerEndpoint no_uid = peers.endpoint(true, peers.shown());
    no_uid.uid          = {};
    // Not First sight, though its certificate is the one it announces: nothing to pin it to
    REQUIRE(peers.download(no_uid, trust));
    CHECK(user.asked == std::vector<PeerState> { PeerState::unpinnable });
    CHECK(peers.pins.pins.empty());
    CHECK(peers.pins.stores == 0);
    // Trust once holds for that transfer only
    REQUIRE(peers.download(no_uid, trust));
    CHECK(user.asked.size() == 2);
    user.choice       = PeerChoice::pin;
    const auto pinned = peers.download(no_uid, trust);
    REQUIRE_FALSE(pinned);
    CHECK(pinned.error().category() == Category::refused);
    CHECK(peers.pins.pins.empty());
    // A name or a record that is no UUID is no uid either
    no_uid.uid  = "Lea's Switch";
    user.choice = PeerChoice::refuse;
    CHECK_FALSE(peers.download(no_uid, trust));
    CHECK(peers.pins.pins.empty());
    // Plain HTTP: Unprotected
    PeerEndpoint plain = peers.endpoint(false);
    plain.uid          = {};
    CHECK_FALSE(peers.download(plain, trust));
    CHECK(user.asked.back() == PeerState::unprotected);
    // No one to ask: refused
    PeerTrust nobody(peers.pins);
    CHECK_FALSE(peers.download(no_uid, nobody));
}

TEST_CASE("peer replies: a uid that is not a lower-case UUID leaves a peer with no uid (L-19.5-5)")
{
    const auto read = [](std::string_view uid)
    {
        const std::string text = std::string(R"({"schema":1,"lantern":"peer","uid":")") + std::string(uid)
            + R"(","name":"Hall console","port":47116,"base":"/lantern","tls":false,"slots":2,"servers":[")"
            + std::string(some_peer_uid) + R"("]})";
        const auto datagram = std::as_bytes(std::span(text.data(), text.size()));
        auto got            = read_peer_datagram(datagram);
        REQUIRE(got);
        REQUIRE(*got);
        return std::string((*got)->uid);
    };
    CHECK(read(some_peer_uid) == some_peer_uid);
    CHECK(read("lea-switch").empty());
    CHECK(read("6F1C2A8E-0000-4000-8000-0000000000A1").empty());
}
