// When the server is away (SPEC.md § 27) against spec/vectors/offline.json:
// permits, cards, proofs, what a client keeps and what a holder serves; then
// what someone hostile would try.
#include <doctest.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <lantern/offline.hpp>

#include "support.hpp"

using namespace lantern;
using lantern::test::spec_file;
using namespace std::chrono_literals;

namespace
{

std::string_view text_of(const json::Value& object, std::string_view key)
{
    const json::Value* value = object.find(key);
    return value != nullptr && value->is_string() ? value->text() : std::string_view {};
}

std::int64_t number_of(const json::Value& object, std::string_view key)
{
    const json::Value* value = object.find(key);
    REQUIRE(value != nullptr);
    return value->to_i64().value_or(-1);
}

bool flag_of(const json::Value& object, std::string_view key)
{
    const json::Value* value = object.find(key);
    REQUIRE(value != nullptr);
    return value->boolean();
}

std::string raw(const json::Value* value)
{
    if (value == nullptr || !value->is_object())
        return {};
    String out;
    REQUIRE(write_canonical_json(*value, out));
    return std::string(out);
}

std::vector<Digest> digests(const json::Value& list)
{
    std::vector<Digest> out;
    for (const json::Value& item : list.items())
        out.push_back(digest_from_hex(item.text()).value_or(Digest {}));
    return out;
}

struct Vectors
{
    std::string text = spec_file("vectors/offline.json");
    json::Document document;
    std::string uid;
    PublicKey key {};
    std::int64_t now = 0;

    Vectors()
        : document(json::parse(text).value())
        , uid(text_of(root(), "uid"))
        , now(number_of(root(), "time"))
    {
        REQUIRE(base64_decode(text_of(*root().find("key"), "public_key"), key));
    }
    [[nodiscard]] const json::Value& root() const { return document.root(); }
    [[nodiscard]] std::span<const json::Value> list(std::string_view name) const
    {
        return root().find(name)->items();
    }
    [[nodiscard]] GrantKey server() const { return { .uid = uid, .key = key }; }
    [[nodiscard]] DeviceKey seed(std::string_view whose) const
    {
        return DeviceKey::from_seed(*digest_from_hex(text_of(*root().find(whose), "seed")));
    }
};

const Vectors& vectors()
{
    static const Vectors loaded;
    return loaded;
}

class SetClock final : public Clock
{
  public:
    std::int64_t now = vectors().now;
    std::int64_t unix_seconds() override { return now; }
};

// A holder's server, and what it keeps.
class Home final : public OfflineHome
{
  public:
    std::optional<std::uint16_t> status = 200;
    std::string body;
    std::optional<std::int64_t> date;
    int asked = 0;
    std::string kept;
    std::function<void()> meanwhile;

    WithdrawnAnswer ask_withdrawn() override
    {
        ++asked;
        if (meanwhile)
            meanwhile();
        WithdrawnAnswer out;
        out.status = status;
        out.body   = body;
        out.date   = date;
        return out;
    }
    void keep(std::string_view what) override { kept = what; }
};

class TimedHolder final : public OfflineHolder
{
  public:
    TimedHolder(
        const OfflineHolderOptions& options, OfflineHome& home, Clock& clock, const std::int64_t& after)
        : OfflineHolder(options, home, clock)
        , after_(&after)
    {
    }

  protected:
    std::chrono::steady_clock::time_point elapsed() const noexcept override
    {
        return std::chrono::steady_clock::time_point(std::chrono::seconds(1000 + *after_));
    }

  private:
    const std::int64_t* after_;
};

HolderRequest request_of(const json::Value& asked, const json::Value& headers, std::string_view method)
{
    HolderRequest out;
    out.method          = method;
    out.url             = text_of(asked, "uri");
    out.sha256          = *digest_from_hex(text_of(asked, "sha256"));
    out.permit          = text_of(headers, "Lantern-Permit");
    out.proof           = text_of(headers, "Lantern-Proof");
    out.holder          = text_of(headers, "Lantern-Holder");
    out.signature_input = text_of(headers, "Signature-Input");
    out.signature       = text_of(headers, "Signature");
    return out;
}

const std::string& a_list()
{
    static const std::string list = raw(vectors().list("requests")[0].find("withdrawn"));
    return list;
}

Digest holder_spki()
{
    return *digest_from_hex(text_of(vectors().list("requests")[0], "holder_spki"));
}

// `<payload>.<signature>` of any payload, by the vectors' server.
std::string sign_statement(std::string_view payload)
{
    std::string text(payload);
    const auto bytes     = std::span(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
    const auto signature = vectors().seed("key").sign(bytes);
    std::string out((bytes.size() * 4 + 2) / 3, ' ');
    static_cast<void>(base64url_encode(bytes, out));
    std::string tail(86, ' ');
    static_cast<void>(base64url_encode(signature, tail));
    return out + "." + tail;
}

// A request that the vectors' device signs itself, now.
struct Signed
{
    std::string url = std::string(text_of(vectors().list("requests")[0], "uri"));
    std::string permit { text_of(vectors().root(), "permit") };
    std::string proof { text_of(*vectors().list("requests")[0].find("headers"), "Lantern-Proof") };
    std::string holder { text_of(vectors().list("requests")[0], "holder_spki") };
    std::string method   = "GET";
    std::int64_t created = vectors().now;
    std::string whose    = "device";
    SignatureHeaders headers;

    HolderRequest make(std::string_view nonce)
    {
        SignedComponents components;
        const auto uri        = target_uri(url);
        components.method     = method;
        components.target_uri = *uri;
        components.permit     = permit;
        components.proof      = proof;
        components.holder     = holder;
        REQUIRE(sign_components(vectors().seed(whose), components, created, nonce, headers));
        HolderRequest out;
        out.method          = method;
        out.url             = url;
        out.sha256          = *digest_from_hex(url.substr(url.size() - 64));
        out.permit          = permit;
        out.proof           = proof;
        out.holder          = holder;
        out.signature_input = headers.signature_input;
        out.signature       = headers.signature;
        return out;
    }
};

std::string nonce_of(int number)
{
    std::string text = std::to_string(number);
    return std::string(22 - text.size(), 'n') + text;
}

struct Shelf
{
    SetClock clock;
    Home home;
    std::int64_t after = 0;
    OfflineHolderOptions options;
    std::optional<TimedHolder> holder;

    Shelf()
    {
        home.body        = a_list();
        options.server   = vectors().server();
        options.spki     = holder_spki();
        options.everyone = true;
    }
    TimedHolder& make() { return holder.emplace(options, home, clock, after); }
    void wait(std::int64_t seconds)
    {
        after += seconds;
        clock.now += seconds;
    }
};

} // namespace

TEST_CASE("offline vectors: the tree over a list, and each file's proof (L-27.4-4)")
{
    CHECK(vectors().list("trees").size() == 6);
    for (const json::Value& tree : vectors().list("trees"))
    {
        const auto files = digests(*tree.find("files"));
        const auto root  = *digest_from_hex(text_of(tree, "root"));
        CAPTURE(files.size());
        CHECK(files_root(files) == root);
        const auto proofs = tree.find("proofs")->items();
        for (std::size_t i = 0; i < files.size(); ++i)
        {
            const auto proof = file_proof(files, files[i]);
            REQUIRE(proof);
            CHECK(*proof == proofs[i].text());
            CHECK(proof_leads(*proof, files[i], files.size(), root));
            CHECK_FALSE(proof_leads(*proof, Digest {}, files.size(), root));
            CHECK_FALSE(proof_leads(*proof, files[i], files.size() * 4, root));
        }
        CHECK(file_proof(files, Digest {}).error().category() == Category::usage);
    }
}

TEST_CASE("offline vectors: what a client keeps (L-27.2-2)")
{
    for (const json::Value& each : vectors().list("permits"))
    {
        CAPTURE(std::string(text_of(each, "name")));
        PublicKey device {};
        REQUIRE(base64_decode(text_of(each, "device_key"), device));
        const auto lifetime = static_cast<std::uint64_t>(number_of(vectors().root(), "lifetime"));
        const auto files    = digests(*each.find("files"));
        const auto found    = check_permit(
            text_of(each, "permit"), files, vectors().server(), device, lifetime, vectors().now);
        CHECK(found.has_value() == (each.find("problem")->kind() == json::Kind::null));
        if (!found)
        {
            CHECK(found.error().category() == Category::integrity);
            CHECK(found.error().detail() == text_of(each, "problem"));
        }
    }
}

TEST_CASE("offline vectors: what a holder serves (L-27.4-1 to L-27.4-6, L-27.4-11, L-27.5-6)")
{
    for (const json::Value& each : vectors().list("requests"))
    {
        CAPTURE(std::string(text_of(each, "name")));
        Shelf shelf;
        shelf.home.body        = raw(each.find("withdrawn"));
        shelf.home.date        = number_of(each, "server_time");
        shelf.options.account  = text_of(each, "account");
        shelf.options.everyone = each.find("account")->kind() == json::Kind::null;
        shelf.options.spki     = digest_from_hex(text_of(each, "holder_spki"));
        std::vector<std::string_view> hosts;
        if (const json::Value* names = each.find("holder_names"); names != nullptr && names->is_array())
            for (const json::Value& name : names->items())
                hosts.push_back(name.text());
        shelf.options.hosts = hosts;
        const auto request  = request_of(each, *each.find("headers"), text_of(each, "method"));
        const auto first    = shelf.make().check(request);
        CAPTURE(static_cast<int>(first));
        CHECK((first == OfflineRefusal::none) == flag_of(each, "serves"));
        CHECK(shelf.holder->check(request) != OfflineRefusal::none); // the same nonce twice
    }
}

TEST_CASE("offline vectors: a holder asks its server, a restart changes nothing (L-27.4-5 to L-27.4-7)")
{
    for (const bool restart : { false, true })
    {
        for (const json::Value& each : vectors().list("visits"))
        {
            CAPTURE(std::string(text_of(each, "name")));
            CAPTURE(restart);
            Shelf shelf;
            shelf.options.spki = digest_from_hex(text_of(each, "holder_spki"));
            shelf.make();
            std::string kept;
            for (const json::Value& step : each.find("steps")->items())
            {
                shelf.after       = number_of(step, "after");
                shelf.clock.now   = vectors().now + shelf.after;
                const auto status = step.find("status")->to_u64();
                shelf.home.status
                    = status ? std::optional(static_cast<std::uint16_t>(*status)) : std::nullopt;
                shelf.home.body = raw(step.find("withdrawn"));
                shelf.home.date = shelf.clock.now;
                if (restart && shelf.after != 0 && shelf.after % 60 == 0)
                {
                    kept               = shelf.home.kept;
                    shelf.options.kept = kept;
                    shelf.make();
                }
                CAPTURE(shelf.after);
                const auto found = shelf.holder->check(request_of(each, *step.find("headers"), "GET"));
                CAPTURE(static_cast<int>(found));
                CHECK((found == OfflineRefusal::none) == flag_of(step, "serves"));
            }
        }
    }
}

TEST_CASE("offline vectors: a card (L-27.5-7, L-27.5-8)")
{
    for (const json::Value& each : vectors().list("cards"))
    {
        CAPTURE(std::string(text_of(each, "name")));
        CHECK(vouched_for(text_of(each, "card"), vectors().server(), text_of(each, "peer"),
                  digest_from_hex(text_of(each, "presented_spki")), vectors().now)
            == flag_of(each, "vouched_for"));
    }
}

TEST_CASE("offline vectors: what a client does of an answer (L-27.6-1, L-27.6-2, L-27.6-5)")
{
    const auto status_of = [](const json::Value& each) -> std::optional<std::uint16_t>
    {
        const auto status = each.find("status")->to_u64();
        return status ? std::optional(static_cast<std::uint16_t>(*status)) : std::nullopt;
    };
    for (const json::Value& each : vectors().list("server"))
    {
        CAPTURE(raw(&each));
        const auto does = without_server(status_of(each), text_of(each, "code"));
        const auto want = text_of(each, "does");
        CHECK(want
            == (does == WithoutServer::server       ? "server"
                    : does == WithoutServer::permit ? "permit"
                                                    : "erase"));
    }
    for (const json::Value& each : vectors().list("holders"))
    {
        CAPTURE(raw(&each));
        const auto does = after_holder(status_of(each), number_of(each, "signed_at"),
            each.find("date")->to_i64(), flag_of(each, "again"));
        const auto want = text_of(each, "does");
        CHECK(want == (does == AfterHolder::keep ? "keep" : does == AfterHolder::sign ? "sign" : "next"));
    }
}

TEST_CASE("offline: a permit signed in another form than its own is no permit (L-27.1-1)")
{
    const std::string payload(text_of(vectors().root(), "payload"));
    REQUIRE(verify_permit(sign_statement(payload), vectors().server()));
    const auto changed = [&](std::string_view from, std::string_view to)
    {
        std::string text     = payload;
        const std::size_t at = text.find(from);
        REQUIRE(at != std::string::npos);
        return sign_statement(text.replace(at, from.size(), to));
    };
    const auto refused
        = [](const std::string& permit) { return !verify_permit(permit, vectors().server()).has_value(); };
    CHECK(refused(changed("\"count\":5", "\"count\": 5")));
    CHECK(refused(changed("\"count\":5", "\"count\":05")));
    CHECK(refused(changed("\"count\":5", "\"count\":-5")));
    CHECK(refused(changed("\"count\":5", "\"count\":5.0")));
    CHECK(refused(changed("\"count\":5", "\"count\":9007199254740992")));
    CHECK(refused(changed("\"count\":5", "\"count\":5,\"count\":5")));
    CHECK(refused(changed("a_7Qm2Zt9wK4", "short")));
    CHECK(refused(changed("a_7Qm2Zt9wK4", "a_7Qm2Zt9wK\\u0034")));
    CHECK(refused(changed("\"root\":\"0115c391", "\"root\":\"0115C391")));
    CHECK(refused(changed("lantern-permit-1", "lantern-grant-1")));
    CHECK(refused(sign_statement(payload + " ")));
    CHECK(refused(sign_statement("")));
    CHECK(refused(std::string(text_of(vectors().root(), "permit")) + "="));
    CHECK(refused(std::string(offline_statement_limit + 1, 'A') + "." + std::string(86, 'A')));
    // Each byte of a good one changed
    std::string permit(text_of(vectors().root(), "permit"));
    for (std::size_t i = 0; i < permit.size(); i += 7)
    {
        std::string other = permit;
        other[i]          = other[i] == 'A' ? 'B' : 'A';
        CHECK((refused(other) || other == permit));
    }
    // A card is no permit, a permit no card
    CHECK(refused(std::string(text_of(vectors().list("cards")[0], "card"))));
    CHECK_FALSE(verify_card(permit, vectors().server()));
}

TEST_CASE("offline: a proof in another form than its own leads nowhere (L-27.4-4)")
{
    const auto& tree = vectors().list("trees").back();
    const auto files = digests(*tree.find("files"));
    const auto root  = files_root(files);
    const std::string proof(*file_proof(files, files[2]));
    const auto leads
        = [&](const std::string& text) { return proof_leads(text, files[2], files.size(), root); };
    REQUIRE(leads(proof));
    const std::string path = proof.substr(1);
    CHECK_FALSE(leads("02" + path));
    CHECK_FALSE(leads("+2" + path));
    CHECK_FALSE(leads(" 2" + path));
    CHECK_FALSE(leads("18446744073709551615" + path));
    CHECK_FALSE(leads("2" + path + " "));
    CHECK_FALSE(leads("2" + path + ";x=1"));
    CHECK_FALSE(leads("2;path=::"));
    CHECK_FALSE(leads("2;path=:"));
    CHECK_FALSE(leads("2;path="));
    CHECK_FALSE(leads("2"));
    CHECK_FALSE(leads(""));
    CHECK_FALSE(leads("2;path=:" + std::string(5000, 'A') + ":"));
    CHECK_FALSE(proof_leads(proof, files[2], 0, root));
    // A node of the tree given as a file: a leaf is hashed apart from a node
    CHECK_FALSE(proof_leads("0;path=::", root, 1, root));
}

TEST_CASE("offline: a stolen permit, sent on, replayed or altered, opens nothing (L-27.4-2 to L-27.4-11)")
{
    Shelf shelf;
    TimedHolder& holder = shelf.make();
    Signed good;
    REQUIRE(holder.check(good.make(nonce_of(1))) == OfflineRefusal::none);
    CHECK(holder.check(good.make(nonce_of(1))) == OfflineRefusal::signature); // replayed
    CHECK(holder.check(good.make(nonce_of(2))) == OfflineRefusal::none);

    Signed thief;
    thief.whose = "key"; // any other key than the device's
    CHECK(holder.check(thief.make(nonce_of(3))) == OfflineRefusal::signature);

    // Received by one holder, sent on to this one: signed for the other
    Signed sent_on;
    sent_on.holder = std::string(64, 'a');
    CHECK(holder.check(sent_on.make(nonce_of(4))) == OfflineRefusal::holder);
    HolderRequest forged = sent_on.make(nonce_of(5));
    forged.holder        = good.holder;
    CHECK(holder.check(forged) == OfflineRefusal::signature);
    Signed over_plain;
    over_plain.holder = "none";
    CHECK(holder.check(over_plain.make(nonce_of(6))) == OfflineRefusal::holder);

    // One header changed after it was signed
    HolderRequest changed = good.make(nonce_of(7));
    changed.method        = "HEAD";
    CHECK(holder.check(changed) == OfflineRefusal::signature);
    changed        = good.make(nonce_of(8));
    const auto old = std::string(changed.signature_input);
    std::string later(old);
    later.replace(later.find(";created=") + 9, 10, std::to_string(vectors().now + 1));
    changed.signature_input = later;
    CHECK(holder.check(changed) == OfflineRefusal::signature);
    // Nothing at all
    HolderRequest nothing;
    nothing.method = "GET";
    nothing.url    = good.url;
    CHECK(holder.check(nothing) == OfflineRefusal::permit);

    // In clear, off loopback, whatever is signed
    Signed clear;
    clear.url.replace(0, 5, "http");
    CHECK(holder.check(clear.make(nonce_of(9))) == OfflineRefusal::plain);

    // The time of an answer that gave no list counts too
    {
        Shelf late;
        TimedHolder& other = late.make();
        CHECK(other.follow());
        late.home.status = 503;
        late.home.date   = vectors().now * 2; // far past the permit's end
        late.wait(60);
        Signed fresh;
        fresh.created = late.clock.now;
        CHECK(other.check(fresh.make(nonce_of(1))) == OfflineRefusal::permit);
    }

    // Its clock put back does not bring a permit back (L-27.4-2)
    shelf.wait(vectors().now); // far past its end
    shelf.home.date = shelf.clock.now;
    CHECK(holder.check(good.make(nonce_of(10))) == OfflineRefusal::permit);
    shelf.clock.now = vectors().now;
    CHECK(holder.check(good.make(nonce_of(11))) == OfflineRefusal::permit);
    CHECK(holder.now() > vectors().now);
}

TEST_CASE("offline: a request that is refused takes no nonce, and one device cannot take them all (L-27.4-3)")
{
    Shelf shelf;
    TimedHolder& holder = shelf.make();
    Signed good;
    Signed bad;
    bad.whose = "key";
    CHECK(holder.check(bad.make(nonce_of(0))) == OfflineRefusal::signature);
    int served          = 0;
    OfflineRefusal last = OfflineRefusal::none;
    for (int i = 0; i < 9000 && last == OfflineRefusal::none; ++i)
    {
        last = holder.check(good.make(nonce_of(i)));
        served += last == OfflineRefusal::none ? 1 : 0;
    }
    CHECK(last == OfflineRefusal::busy);
    CHECK(served == 2048);
    shelf.wait(601); // ten minutes later, they are forgotten
    Signed fresh;
    fresh.created = shelf.clock.now;
    CHECK(holder.check(fresh.make(nonce_of(1))) == OfflineRefusal::none);
}

TEST_CASE("offline: whom a holder serves, and when it stops (L-27.4-1, L-27.5-6, L-27.5-9)")
{
    Shelf shelf;
    shelf.options.everyone = false; // and no account: nobody
    Signed good;
    CHECK(shelf.make().check(good.make(nonce_of(1))) == OfflineRefusal::account);
    shelf.options.account = "a_7Qm2Zt9wK4";
    TimedHolder& holder   = shelf.make();
    CHECK(holder.check(good.make(nonce_of(1))) == OfflineRefusal::none);

    holder.set_card("a card");
    CHECK(holder.card() == "a card");
    holder.set_enabled(false);
    CHECK(holder.check(good.make(nonce_of(2))) == OfflineRefusal::server);
    CHECK(holder.card().empty());
    CHECK_FALSE(holder.follow());
    holder.set_enabled(true);
    CHECK(holder.check(good.make(nonce_of(2))) == OfflineRefusal::none);

    // Never given a list: its server is away since it started
    Shelf alone;
    alone.home.status = std::nullopt;
    CHECK(alone.make().check(good.make(nonce_of(1))) == OfflineRefusal::server);
    // Given one that another key signed: it no longer knows its server
    std::string other    = a_list();
    const std::size_t at = other.find("\"signature\":\"") + 13;
    other[at]            = other[at] == 'A' ? 'B' : 'A';
    shelf.wait(60);
    shelf.home.body = other;
    good.created    = shelf.clock.now;
    CHECK(holder.check(good.make(nonce_of(3))) == OfflineRefusal::server);
}

TEST_CASE("offline: a holder asks once a minute, and never blocks two (L-27.4-5)")
{
    Shelf shelf;
    TimedHolder& holder = shelf.make();
    CHECK(holder.follow());
    CHECK(holder.follow());
    CHECK(shelf.home.asked == 1);
    shelf.wait(59);
    CHECK(holder.follow());
    CHECK(shelf.home.asked == 1);
    shelf.wait(1);
    CHECK(holder.follow());
    CHECK(shelf.home.asked == 2);
    // A console that slept: its monotonic clock stood still
    shelf.clock.now += 3600;
    CHECK(holder.follow());
    CHECK(shelf.home.asked == 3);
    // Its wall clock put back
    shelf.clock.now -= 7200;
    CHECK(holder.follow());
    CHECK(shelf.home.asked == 4);
    // A slow answer: the next minute is not asked for a second time at once
    shelf.home.meanwhile = [&] { shelf.wait(10); };
    shelf.home.status    = std::nullopt;
    shelf.wait(60);
    Signed good;
    good.created = shelf.clock.now;
    CHECK(holder.check(good.make(nonce_of(1))) != OfflineRefusal::server); // the last list holds
    CHECK(shelf.home.asked == 5);
    good.created = shelf.clock.now;
    CHECK(holder.check(good.make(nonce_of(2))) != OfflineRefusal::server);
    CHECK(shelf.home.asked == 5);
}

TEST_CASE("offline: what a holder kept counts for the same server alone (L-27.4-7, L-27.5-10)")
{
    Shelf shelf;
    CHECK(shelf.make().follow());
    REQUIRE_FALSE(shelf.home.kept.empty());
    const std::string kept = shelf.home.kept;
    shelf.home.status      = std::nullopt; // away since
    shelf.options.kept     = kept;
    CHECK(shelf.make().follow());

    const auto starts = [&](std::string text)
    {
        shelf.options.kept = text;
        shelf.home.kept.clear();
        return shelf.make().follow();
    };
    const auto with = [&](std::string_view from, std::string_view to)
    {
        std::string text     = kept;
        const std::size_t at = text.find(from);
        REQUIRE(at != std::string::npos);
        return text.replace(at, from.size(), to);
    };
    CHECK(starts(kept));
    CHECK_FALSE(starts("not json"));
    CHECK_FALSE(starts("[]"));
    CHECK_FALSE(starts(with(vectors().uid, "7f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14")));
    CHECK_FALSE(starts(with("\"iat\":1", "\"iat\":2")));
    CHECK_FALSE(starts(with("\"refused\":false", "\"refused\":true")));
    CHECK_FALSE(shelf.home.kept.empty());
    // A newer version's: read as none, and never written over
    CHECK_FALSE(starts(with("\"schema\":1", "\"schema\":2")));
    CHECK(shelf.home.kept.empty());
    CHECK(shelf.holder->kept().empty());
    // The card its server gave it stays with the list
    shelf.options.kept = kept;
    shelf.make().set_card("a card");
    const std::string restarted(std::string_view(shelf.holder->kept()));
    shelf.options.kept = restarted;
    CHECK(shelf.make().card() == "a card");
}

TEST_CASE("offline: what a client keeps comes back whole, or not at all (L-27.6-3)")
{
    const json::Value& first = vectors().list("permits")[0];
    KeptPermit kept;
    kept.uid    = vectors().uid;
    kept.key    = vectors().key;
    kept.permit = text_of(first, "permit");
    kept.claims = *verify_permit(kept.permit, vectors().server());
    for (const Digest& file : digests(*first.find("files")))
        kept.files.push_back(file);
    kept.peers                      = true;
    kept.asked                      = vectors().now;
    OfflineMirror& mirror           = kept.mirrors.emplace_back();
    mirror.url                      = "https://north.example.org/lantern";
    mirror.spki                     = holder_spki();
    kept.mirrors.emplace_back().url = "https://south.example.org";
    String text;
    kept.write(text);
    const auto back = KeptPermit::read(text);
    REQUIRE(back);
    String again;
    back->write(again);
    CHECK(again == text);
    CHECK(back->mirrors.size() == 2);
    CHECK(back->lists(kept.files[0]));
    CHECK_FALSE(back->lists(Digest {}));
    CHECK(back->good(vectors().now));
    CHECK_FALSE(back->good(back->claims.exp));

    const auto with = [&](std::string_view from, std::string_view to)
    {
        std::string changed(text);
        const std::size_t at = changed.find(from);
        REQUIRE(at != std::string::npos);
        return changed.replace(at, from.size(), to);
    };
    CHECK_FALSE(KeptPermit::read(with("\"schema\":1", "\"schema\":2")));
    CHECK_FALSE(KeptPermit::read(with("\"3f56a9ba", "\"3f56a9bb")));
    CHECK_FALSE(KeptPermit::read(with(vectors().uid, "7f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14")));
    CHECK_FALSE(KeptPermit::read("{}"));
    // A mirror in clear, or whose fingerprint cannot be read, is no mirror (§ 27.1)
    CHECK(KeptPermit::read(with("https://south", "http://south"))->mirrors.size() == 1);
    CHECK(KeptPermit::read(with("\"spki\":\"4a5f", "\"spki\":\"xx5f"))->mirrors.size() == 1);
    CHECK(KeptPermit::read(with("south.example.org", "a@south.example.org"))->mirrors.size() == 1);
    // As Python writes it
    CHECK(std::string_view(text).starts_with("{\"schema\":1,\"uid\":\""));
}

TEST_CASE("offline: a list of what was withdrawn is read whole, or not at all (L-27.4-6)")
{
    REQUIRE(read_withdrawn(a_list(), vectors().server()));
    const auto resigned = [](std::string_view members)
    {
        const std::string head = "{" + std::string(members) + "}";
        const auto bytes       = std::span(reinterpret_cast<const std::uint8_t*>(head.data()), head.size());
        String signature;
        base64_encode(vectors().seed("key").sign(bytes), signature);
        return "{\"signature\":\"" + std::string(signature) + "\"," + std::string(members) + "}";
    };
    const std::string tail
        = "\"purpose\":\"lantern-withdrawn-1\",\"schema\":1,\"uid\":\"" + vectors().uid + "\"";
    const auto reads = [&](const std::string& files, const std::string& keys = "[]")
    {
        return read_withdrawn(
            resigned("\"files\":" + files + ",\"iat\":5,\"keys\":" + keys + "," + tail), vectors().server())
            .has_value();
    };
    const std::string a(64, 'a');
    const std::string b(64, 'b');
    CHECK(reads("[]"));
    CHECK(reads("[[\"" + a + "\",3],[\"" + b + "\",4]]"));
    CHECK_FALSE(reads("[[\"" + b + "\",3],[\"" + a + "\",4]]"));
    CHECK_FALSE(reads("[[\"" + a + "\",3],[\"" + a + "\",4]]"));
    CHECK_FALSE(reads("[[\"" + a + "\"]]"));
    CHECK_FALSE(reads("[[\"" + a.substr(1) + "\",3]]"));
    CHECK_FALSE(reads("{}"));
    CHECK_FALSE(reads("[]", "[[\"short\",3]]"));
    CHECK_FALSE(reads("[[\"" + a + "\",\"3\"]]"));
    // A member twice, whichever of them was signed
    CHECK_FALSE(
        read_withdrawn(resigned("\"files\":[],\"iat\":5,\"iat\":5,\"keys\":[]," + tail), vectors().server()));
    // One that it does not know is signed as the others
    CHECK(read_withdrawn(
        resigned("\"files\":[],\"iat\":5,\"keys\":[]," + tail + ",\"z\":[1]"), vectors().server()));
    CHECK_FALSE(read_withdrawn("[]", vectors().server()));
}

namespace
{

// What a console that shares holds: the vectors' file, and its chunk index.
struct Shared final : HeldFiles
{
    Digest file { *digest_from_hex(text_of(vectors().list("requests")[0], "uri")
                                       .substr(text_of(vectors().list("requests")[0], "uri").size() - 64)) };
    bool has = true;

    std::optional<std::uint64_t> size_of(const Digest& sha256) override
    {
        return has && sha256 == file ? std::optional<std::uint64_t>(1000) : std::nullopt;
    }
    std::optional<std::uint64_t> index_size_of(const Digest& sha256) override
    {
        return has && sha256 == file ? std::optional<std::uint64_t>(300) : std::nullopt;
    }
};

std::string_view header_of(PeerAnswer& answer, std::string_view name)
{
    for (const Header& one : answer.headers())
        if (one.name == name)
            return one.value;
    return {};
}

// A gate that takes permits, and what an app gives it of a request.
struct Gate
{
    Shelf shelf;
    Shared held;
    TimedHolder& holder = shelf.make();
    PeerGate gate { {}, held, shelf.clock, { .slots = 1, .per_second = 1000 } };
    Signed signer;
    int nonces = 0;
    std::string url;
    std::string host;
    std::string target;

    Gate() { gate.set_offline(&holder); }

    PeerRequest ask(std::string_view from = "192.168.1.40")
    {
        const HolderRequest made = signer.make(nonce_of(++nonces));
        url                      = signer.url;
        const std::size_t slash  = url.find('/', 8);
        host                     = url.substr(url.find("//") + 2, slash - url.find("//") - 2);
        target                   = url.substr(slash);
        PeerRequest out;
        out.method          = signer.method;
        out.target          = target;
        out.remote_address  = from;
        out.host            = host;
        out.permit          = made.permit;
        out.proof           = made.proof;
        out.holder          = made.holder;
        out.signature_input = made.signature_input;
        out.signature       = made.signature;
        out.tls             = url.starts_with("https://");
        return out;
    }
};

} // namespace

TEST_CASE("peer: a permit opens a file, its ranges and its chunk index (L-27.4-1, L-27.4-10)")
{
    Gate g;
    PeerAnswer answer = g.gate.handle(g.ask());
    REQUIRE(answer.status == 200);
    CHECK(answer.serve);
    CHECK(answer.length == 1000);
    CHECK_FALSE(answer.index);
    CHECK(header_of(answer, "Content-Length") == "1000");
    CHECK(parse_http_date(header_of(answer, "Date")) == vectors().now); // L-27.4-3
    CHECK(g.gate.handle(g.ask()).status == 429); // its slot is taken
    g.gate.release();
    PeerRequest part = g.ask();
    part.range       = "bytes=10-19";
    answer           = g.gate.handle(part);
    CHECK(answer.status == 206);
    CHECK(answer.offset == 10);
    CHECK(answer.length == 10);
    CHECK(header_of(answer, "Content-Range") == "bytes 10-19/1000");
    CHECK(parse_http_date(header_of(answer, "Date")) == vectors().now);
    g.gate.release();

    g.signer.url.replace(g.signer.url.find("/blobs/"), 7, "/chunks/");
    answer = g.gate.handle(g.ask());
    CHECK(answer.status == 200);
    CHECK(answer.index);
    CHECK(answer.length == 300);
    CHECK(header_of(answer, "Content-Type") == "application/json");
    g.gate.release();
    g.held.has = false;
    CHECK(g.gate.handle(g.ask()).status == 404);
}

TEST_CASE("peer: every refusal of a permit is the same, and says nothing of what it holds (L-27.4-8)")
{
    Gate g;
    PeerAnswer first = g.gate.handle(g.ask());
    REQUIRE(first.status == 200);
    g.gate.release();
    const auto refused = [&](PeerRequest request)
    {
        std::vector<std::string> said;
        for (const bool has : { true, false })
        {
            g.held.has        = has;
            PeerAnswer answer = g.gate.handle(request);
            CHECK_FALSE(answer.serve);
            CHECK_FALSE(answer.slot);
            std::string all = std::to_string(answer.status) + std::string(answer.body);
            for (const Header& one : answer.headers())
                all += std::string(one.name) + std::string(one.value);
            said.push_back(all);
        }
        g.held.has = true;
        CHECK(said[0] == said[1]);
        CHECK(said[0].starts_with("403"));
        return said[0];
    };
    PeerRequest replayed = g.ask();
    REQUIRE(g.gate.handle(replayed).status == 200);
    g.gate.release();
    const std::string same = refused(replayed);
    g.signer.whose         = "key";
    CHECK(refused(g.ask()) == same); // stolen
    g.signer.whose   = "device";
    g.signer.created = vectors().now - 301;
    CHECK(refused(g.ask()) == same); // old
    g.signer.created   = vectors().now;
    PeerRequest nobody = g.ask();
    nobody.proof       = "";
    CHECK(refused(nobody) == same);
    PeerRequest elsewhere = g.ask();
    elsewhere.host        = "south.example.org";
    CHECK(refused(elsewhere) == same); // relayed with another Host
    PeerRequest longer   = g.ask();
    const std::string to = g.target + "?x=1";
    longer.target        = to;
    CHECK(refused(longer) == same);
    // In clear, from elsewhere than this device, whatever its Host says
    PeerRequest clear = g.ask();
    clear.tls         = false;
    CHECK(refused(clear) == same);
    clear.host = "127.0.0.1";
    CHECK(refused(clear) == same);
    // A file that the permit does not list
    g.signer.url.replace(g.signer.url.size() - 64, 64, std::string(64, 'e'));
    CHECK(refused(g.ask()) == same);
}

TEST_CASE("peer: its user stops sharing, or never allowed permits (L-27.5-5, L-27.5-9)")
{
    Gate g;
    g.holder.set_card("a.card");
    PeerRequest card;
    card.method          = "GET";
    const std::string at = "/lantern/v1/offline/cards/" + vectors().uid;
    card.target          = at;
    card.remote_address  = "192.168.1.40";
    PeerAnswer given     = g.gate.handle(card);
    CHECK(given.status == 200);
    CHECK(given.document == R"({"schema":1,"card":"a.card"})");
    CHECK(header_of(given, "Content-Length") == std::to_string(given.document.size()));
    const std::string other = "/lantern/v1/offline/cards/0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23";
    card.target             = other;
    CHECK(g.gate.handle(card).status == 404);
    card.target = at;
    g.holder.set_enabled(false);
    CHECK(g.gate.handle(card).status == 404);
    CHECK(g.gate.handle(g.ask()).status == 403);
    // A gate without a holder is what it was
    g.holder.set_enabled(true);
    g.gate.set_offline(nullptr);
    CHECK(g.gate.handle(card).status == 404);
    CHECK(g.gate.handle(g.ask()).status == 403);
    CHECK_FALSE(g.gate.handle(g.ask()).date);
}

TEST_CASE("peer: a mirror behind a proxy of its own device (L-27.4-9, L-27.4-11)")
{
    Gate g;
    const std::string url   = g.signer.url;
    const std::string named = url.substr(8, url.find('/', 8) - 8);
    const std::array<std::string_view, 1> hosts { named };
    g.shelf.options.hosts = hosts;
    g.shelf.options.spki.reset();
    g.gate.set_offline(&g.shelf.make());
    const auto status = [&](std::string_view from)
    {
        PeerRequest request = g.ask(from);
        request.tls         = false;
        const auto answer   = g.gate.handle(request);
        if (answer.slot)
            g.gate.release();
        return answer.status;
    };
    CHECK(status("127.0.0.1") == 200);
    CHECK(status("192.168.1.40") == 403);

    // Written with capitals in its settings
    const std::string loud = "North.Example.ORG";
    const std::array<std::string_view, 1> capitals { loud };
    g.shelf.options.hosts = capitals;
    g.signer.url          = "https://north.example.org" + url.substr(url.find('/', 8));
    g.gate.set_offline(&g.shelf.make());
    PeerRequest request = g.ask("127.0.0.1");
    request.host        = "north.example.org";
    request.tls         = false;
    CHECK(g.gate.handle(request).status == 200);
    g.gate.release();
}

TEST_CASE("peer: a request signed for no certificate is for this device alone (L-27.4-11)")
{
    // A mirror without its certificate's fingerprint, sent what another host was sent
    Gate g;
    const std::array<std::string_view, 1> hosts { "north.example.org" };
    g.shelf.options.hosts = hosts;
    g.shelf.options.spki.reset();
    TimedHolder& holder = g.shelf.make();
    Signed relayed;
    relayed.holder = "none";
    relayed.url    = "https://evil.example.org" + relayed.url.substr(relayed.url.find('/', 8));
    CHECK(holder.check(relayed.make(nonce_of(1))) == OfflineRefusal::holder);
    relayed.url = "https://north.example.org" + relayed.url.substr(relayed.url.find('/', 8));
    CHECK(holder.check(relayed.make(nonce_of(2))) == OfflineRefusal::none);
    relayed.url = "http://127.0.0.1:47116" + relayed.url.substr(relayed.url.find('/', 8));
    CHECK(holder.check(relayed.make(nonce_of(3))) == OfflineRefusal::none);
}

TEST_CASE("peer: a chunk index takes a slot as a file does (L-19.4-4)")
{
    Gate g;
    g.signer.url.replace(g.signer.url.find("/blobs/"), 7, "/chunks/");
    CHECK(g.gate.handle(g.ask()).slot);
    CHECK(g.gate.handle(g.ask()).status == 429);
    g.gate.release();
    CHECK(g.gate.handle(g.ask()).status == 200);
}
