// What a server asks for (SPEC.md § 5.10) and where a pairing stands (§ 5.2): the vectors, and the client
// against a transport that answers from memory. Every name here is made up.
#include <doctest.h>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "support.hpp"

using namespace lantern;
using namespace std::chrono_literals;
using lantern::test::Answer;
using lantern::test::FakeTransport;
using lantern::test::Recorded;
using lantern::test::spec_file;

namespace
{

using Part = TelemetrySection;
using Use  = TelemetryUse;

json::Document parsed(std::string_view text)
{
    auto document = json::parse(text);
    REQUIRE(document);
    return std::move(*document);
}

json::Document vectors()
{
    const std::string text = spec_file("vectors/asks.json");
    REQUIRE_FALSE(text.empty());
    return parsed(text);
}

std::string text_of(const json::Value& value)
{
    String out;
    json::Writer(out).value(value);
    return std::string(out);
}

// A list of words of the vectors: every one is known here.
TelemetryChoices choices_of(const json::Value& words)
{
    TelemetryChoices out;
    for (const json::Value& word : words.items())
    {
        if (const auto section = find_telemetry_section(word.text()))
            out.sections.insert(*section);
        else
            out.uses.insert(*find_telemetry_use(word.text()));
    }
    return out;
}

std::optional<TelemetryChoices> answer_of(const json::Value& value)
{
    return value.kind() == json::Kind::null ? std::nullopt : std::optional(choices_of(value));
}

// `asks` as a handshake gives it: read by the handshake's own reader, so that what it keeps of a member it
// does not know is what the plan reads.
std::optional<ServerAsks> asks_of(const json::Value& value)
{
    if (value.kind() == json::Kind::null)
        return std::nullopt;
    const std::string text
        = R"({"schema":1,"uid":"6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14","name":"Living room shelf",
              "base":"/api/lantern","versions":[1],"platforms":["switch"],"account":{"state":"anonymous","scopes":[]},
              "features":{"library":1,"titles":0,"changes":0,"sections":0,"homebrew":0,"saves":0,"cheats":0,
                          "requests":0},"asks":)"
        + text_of(value) + "}";
    const auto read = read_handshake(text);
    REQUIRE(read);
    REQUIRE(*read);
    return (*read)->asks;
}

PairingStage stage_of(std::string_view word)
{
    for (const auto& [name, stage] :
        { std::pair { "waiting", PairingStage::waiting }, std::pair { "seen", PairingStage::seen },
            std::pair { "paired", PairingStage::paired }, std::pair { "refused", PairingStage::refused },
            std::pair { "expired", PairingStage::expired }, std::pair { "ended", PairingStage::ended } })
    {
        if (word == name)
            return stage;
    }
    FAIL("a state the vectors did not have");
    return PairingStage::ended;
}

std::string hello(std::string_view more)
{
    return R"({"schema":1,"uid":"6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14","name":"Living room shelf",
        "base":"/api/lantern","versions":[1],"platforms":["switch"],"account":{"state":"anonymous","scopes":[]},
        "features":{"library":1,"titles":0,"changes":0,"sections":0,"homebrew":0,"saves":0,"cheats":0,"requests":0,
                    "pairing":1,"account":1,"telemetry":1},"auth":{"bearer_only":true,"skew":300})"
        + std::string(more) + "}";
}

const std::string requiring = hello(R"(,"asks":{"telemetry":{"sections":["system","apps","play"],
    "uses":["view","statistics","history"],"required":["system","view"],"proposed":["play","statistics"],
    "history_days":365,"held_from":"2027-01-12T00:00:00Z"}})");
const std::string proposing = hello(R"(,"asks":{"telemetry":{"sections":["system","apps","play"],
    "uses":["view","statistics","history"],"required":[],"proposed":["play"]}})");
const std::string later = hello(R"(,"asks":{"telemetry":{"sections":["system"],"uses":["view"],"required":[],
    "proposed":[]},"sync":{"required":["wishes"],"proposed":[]}})");

constexpr std::string_view code_json
    = R"({"schema":1,"code":"KQ4M-7TXD","verify":"https://shelf.example.org/pair",
    "verify_complete":"https://shelf.example.org/pair?code=KQ4M-7TXD","poll":"/api/lantern/v1/pairing/p_4Fh2",
    "interval":5,"expires":600})";
constexpr std::string_view required_json = R"({"schema":1,"status":403,"code":"agreement_required",
    "detail":"This server only accepts consoles that share what it requires. Update the app.",
    "asks":{"telemetry":{"sections":["system","apps","play"],"uses":["view","statistics","history"],
    "required":["system","view","history"],"proposed":[]}}})";

struct Setup
{
    FakeTransport transport;
    std::optional<Client> client;
    // What the server answers to a pairing request, and to a poll
    std::uint16_t status = 200;
    std::string answer   = std::string(code_json);
    std::uint16_t poll   = 202;
    std::string standing;

    Setup(const Setup&)            = delete;
    Setup& operator=(const Setup&) = delete;

    explicit Setup(const std::string& handshake)
    {
        ClientConfig config;
        config.origin     = "https://shelf.example.org";
        config.user_agent = "LanternTests/0.11";
        config.platform   = "switch";
        auto made         = Client::create(transport, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        transport.respond = [this, handshake](const Recorded& request)
        {
            Answer out;
            if (request.url.ends_with("/.well-known/lantern"))
                out.body = handshake;
            else if (request.url.contains("/pairing/"))
            {
                out.status = poll;
                out.body   = standing;
            }
            else
            {
                out.status = status;
                out.body   = answer;
            }
            if (out.status >= 400)
                out.headers = { { "Content-Type", "application/problem+json" } };
            return out;
        };
        const auto read = client->handshake();
        REQUIRE_MESSAGE(read, std::string(read ? "" : read.error().detail()));
        transport.requests.clear();
    }

    [[nodiscard]] Result<Pairing> pair(const std::optional<TelemetryChoices>& agreed = std::nullopt)
    {
        static constexpr std::array<std::string_view, 1> scopes { "library" };
        PairingOptions options;
        options.device   = "Lea's Switch";
        options.scopes   = scopes;
        options.bind_key = false;
        options.agreed   = agreed;
        return client->start_pairing(options);
    }
    [[nodiscard]] std::size_t asked(std::string_view path) const
    {
        std::size_t count = 0;
        for (const Recorded& request : transport.requests)
            count += request.url.ends_with(path) ? 1U : 0U;
        return count;
    }
};

} // namespace

// L-4.2-19, L-5.10-69, L-5.10-70, L-5.10-71, L-5.10-72
TEST_CASE("asks: what a client does before it asks for a code, by the vectors")
{
    const json::Document file = vectors();
    for (const json::Value& item : file.root().find("pairings")->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        const std::optional<ServerAsks> asks = asks_of(*item.find("asks"));
        const TelemetrySections reads        = choices_of(*item.find("reads")).sections;
        const PairingPlan plan
            = plan_pairing(asks ? &*asks : nullptr, reads, answer_of(*item.find("answer")));

        CHECK(plan.pair == item.find("pair")->boolean());
        CHECK(plan.agreed == answer_of(*item.find("agreed")));
        const json::Value& why = *item.find("why");
        CHECK(plan.why
            == (why.kind() == json::Kind::null ? PairingRefusal::none
                    : why.text() == "older"    ? PairingRefusal::older
                                               : PairingRefusal::refused));
        const json::Value& screen = *item.find("screen");
        REQUIRE(plan.screen.has_value() == (screen.kind() != json::Kind::null));
        if (!plan.screen)
            continue;
        CHECK(plan.screen->required == choices_of(*screen.find("required")));
        CHECK(plan.screen->unread == choices_of(*screen.find("unread")).sections);
        CHECK(plan.screen->proposed == choices_of(*screen.find("proposed")));
        CHECK(plan.screen->optional == choices_of(*screen.find("optional")));
        // Absent: no history among the lines; null: one without a limit
        const json::Value* days = screen.find("history_days");
        CHECK(plan.screen->history_days == (days == nullptr ? HistoryDays(0) : days->to_u64()));
        const json::Value* accounts = screen.find("rankings_accounts");
        CHECK(plan.screen->rankings_accounts == (accounts == nullptr ? std::nullopt : accounts->to_u64()));
    }
}

// L-5.2-19, L-5.2-20, L-5.2-21
TEST_CASE("asks: where a pairing stands, by the vectors")
{
    const json::Document file = vectors();
    for (const json::Value& item : file.root().find("polls")->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        const json::Value& body        = *item.find("body");
        const auto status              = static_cast<std::uint16_t>(*item.find("status")->to_u64());
        const auto counted             = static_cast<std::uint32_t>(*item.find("counted")->to_u64());
        const PairingStanding standing = pairing_standing(
            status, body.kind() == json::Kind::null ? std::string() : text_of(body), counted);
        CHECK(standing.state == stage_of(item.find("state")->text()));
        const json::Value& left = *item.find("left");
        CHECK(standing.left
            == (left.kind() == json::Kind::null ? std::nullopt
                                                : std::optional(static_cast<std::uint32_t>(*left.to_u64()))));
    }
}

// L-5.2-19
TEST_CASE("asks: a body that is no state is no body")
{
    for (const std::string_view body : { "[]", "{", "\"seen\"", R"({"state":7,"expires":"soon"})",
             R"({"state":"seen","expires":-4})", R"({"state":"seen","expires":true})" })
    {
        CAPTURE(std::string(body));
        const PairingStanding standing = pairing_standing(202, body, 77);
        CHECK(standing.left == 77);
        CHECK(standing.state
            == (body.contains("\"state\":\"seen\"") ? PairingStage::seen : PairingStage::waiting));
    }
    // Nobody counted, and the server says nothing: waiting, without a time to show
    CHECK(pairing_standing(202, "", std::nullopt) == PairingStanding { PairingStage::waiting, std::nullopt });
    CHECK(pairing_standing(410, "not json", 12).state == PairingStage::ended);
    CHECK(pairing_standing(410, R"({"pairing":"collected"})", 12).state == PairingStage::ended);
}

// L-5.10-71
TEST_CASE("asks: what is read of them")
{
    CHECK(read_asks(nullptr).required.empty());
    CHECK_FALSE(read_asks(nullptr).older);

    ServerAsks asks;
    CHECK(read_asks(&asks).required.empty());
    auto& telemetry = asks.telemetry.emplace();
    for (const std::string_view word : { "system", "apps", "controllers" })
        telemetry.sections.emplace_back(word);
    for (const std::string_view word : { "view", "research" })
        telemetry.uses.emplace_back(word);
    // What the server does not offer is neither required nor proposed; what it requires is not proposed too
    for (const std::string_view word : { "system", "view", "play" })
        telemetry.required.emplace_back(word);
    for (const std::string_view word : { "apps", "view", "research", "history" })
        telemetry.proposed.emplace_back(word);
    AsksRead read = read_asks(&asks);
    CHECK_FALSE(read.older);
    CHECK(read.required == TelemetryChoices { { Part::system }, { Use::view } });
    CHECK(read.proposed == TelemetryChoices { { Part::apps }, {} });

    telemetry.required.emplace_back("controllers");
    CHECK(read_asks(&asks).older);
    telemetry.required.pop_back();

    // A member of a later version: only what it requires counts, whatever its form
    for (const auto& [raw, older] : { std::pair { R"({"required":["wishes"]})", true },
             std::pair { R"({"required":[],"proposed":["wishes"]})", false },
             std::pair { R"({"proposed":["wishes"]})", false }, std::pair { R"(["required"])", false },
             std::pair { R"({"required":{"wishes":true}})", true },
             std::pair { R"({"required":null})", false }, std::pair { R"({"required":true})", true } })
    {
        CAPTURE(std::string(raw));
        asks.extra.clear();
        asks.extra.emplace_back("sync", raw);
        CHECK(read_asks(&asks).older == older);
    }
}

// L-5.2-21
TEST_CASE("asks: the time left is counted by a clock that does not jump")
{
    const PairingCountdown::Time start {};
    PairingCountdown countdown;
    CHECK(countdown.left(start) == std::nullopt);
    countdown.take(600, start);
    CHECK(countdown.left(start) == 600);
    CHECK(countdown.left(start + 1500ms) == 599);
    CHECK(countdown.left(start + 599s) == 1);
    CHECK(countdown.left(start + 600s) == 0);
    CHECK(countdown.left(start + 2h) == 0);
    // The server's word again, at a later poll
    countdown.take(412, start + 200s);
    CHECK(countdown.left(start + 210s) == 402);
    // Never more than a code lives
    countdown.take(86400, start);
    CHECK(countdown.left(start) == max_pairing_seconds);
    countdown.stop();
    CHECK(countdown.left(start) == std::nullopt);
}

// L-5.10-69, L-5.10-70, L-5.10-72
TEST_CASE("asks client: no code is asked for before its user agreed to what is required")
{
    Setup s(requiring);
    REQUIRE(s.client->asks() != nullptr);
    CHECK(s.client->asks()->telemetry->held_from == "2027-01-12T00:00:00Z");

    auto plan = s.client->plan_pairing({ Part::system, Part::play });
    REQUIRE(plan);
    REQUIRE(plan->screen);
    CHECK_FALSE(plan->pair);
    CHECK(plan->screen->required == TelemetryChoices { { Part::system }, { Use::view } });
    CHECK(plan->screen->proposed == TelemetryChoices { { Part::play }, { Use::statistics } });
    CHECK(plan->screen->optional == TelemetryChoices { {}, { Use::history } });
    CHECK(plan->screen->history_days == 365);

    // Not answered, then refused: nothing leaves, not even the refusal
    auto none = s.pair();
    REQUIRE_FALSE(none);
    CHECK(none.error().category() == Category::usage);
    CHECK(none.error().reason() == Reason::agreement_needed);
    plan = s.client->plan_pairing({ Part::system, Part::play }, TelemetryChoices {});
    REQUIRE(plan);
    CHECK_FALSE(plan->pair);
    CHECK(plan->why == PairingRefusal::refused);
    CHECK_FALSE(plan->agreed);
    // Less than what is required, or more than it, is no agreement to send
    CHECK_FALSE(s.pair(TelemetryChoices { { Part::system }, {} }));
    CHECK_FALSE(s.pair(TelemetryChoices { { Part::system, Part::play }, { Use::view } }));
    CHECK(s.transport.requests.empty());

    // Accepted, with a proposed line left as it was: what is required goes in `agreed`, nothing else
    plan = s.client->plan_pairing(
        { Part::system, Part::play }, TelemetryChoices { { Part::system, Part::play }, { Use::view } });
    REQUIRE(plan);
    REQUIRE(plan->pair);
    const auto pairing = s.pair(plan->agreed);
    REQUIRE(pairing);
    REQUIRE(s.transport.requests.size() == 1);
    const json::Document sent = parsed(s.transport.requests.front().body);
    REQUIRE(sent.root().find("agreed") != nullptr);
    CHECK(text_of(*sent.root().find("agreed")) == R"(["system","view"])");
    CHECK(pairing->standing == PairingStanding { PairingStage::waiting, 600 });
}

// L-5.10-72
TEST_CASE("asks client: `agreed` goes to a server that requires something alone")
{
    for (const std::string& handshake : { proposing, hello("") })
    {
        Setup s(handshake);
        const auto plan = s.client->plan_pairing({ Part::system, Part::play });
        REQUIRE(plan);
        CHECK(plan->pair);
        CHECK_FALSE(plan->screen);
        CHECK_FALSE(plan->agreed);
        // Even when the app gives one
        REQUIRE(s.pair(TelemetryChoices { { Part::system }, { Use::view } }));
        REQUIRE(s.transport.requests.size() == 1);
        CHECK(parsed(s.transport.requests.front().body).root().find("agreed") == nullptr);
    }
}

// L-5.10-71
TEST_CASE("asks client: an app older than what the server asks does not pair")
{
    Setup s(later);
    const auto plan = s.client->plan_pairing({ Part::system });
    REQUIRE(plan);
    CHECK_FALSE(plan->pair);
    CHECK(plan->why == PairingRefusal::older);
    const auto refused = s.pair(TelemetryChoices { {}, { Use::view } });
    REQUIRE_FALSE(refused);
    CHECK(refused.error().category() == Category::unsupported);
    CHECK(refused.error().reason() == Reason::asks_older);
    CHECK(s.transport.requests.empty());
}

// L-4.2-19
TEST_CASE("asks client: asks that are not of their form are none, and the handshake is read")
{
    Setup s(hello(R"(,"asks":{"telemetry":{"sections":["system"],"uses":["view"],"required":"view"}})"));
    CHECK(s.client->asks() == nullptr);
    const auto plan = s.client->plan_pairing({ Part::system });
    REQUIRE(plan);
    CHECK(plan->pair);
    CHECK_FALSE(plan->agreed);
}

// L-5.10-73
TEST_CASE("asks client: a server refuses a pairing without what it requires, and says what it asks")
{
    // A server that began to require more since the handshake
    Setup s(requiring);
    s.status           = 403;
    s.answer           = std::string(required_json);
    const auto refused = s.pair(TelemetryChoices { { Part::system }, { Use::view } });
    REQUIRE_FALSE(refused);
    CHECK(refused.error().code() == Code::agreement_required);
    CHECK(refused.error().status() == 403);
    CHECK(refused.error().detail().contains("Update the app"));
    // No token yet: nobody is held
    CHECK_FALSE(s.client->held());
    const AsksRead now = read_asks(s.client->asks());
    CHECK(now.required == TelemetryChoices { { Part::system }, { Use::view, Use::history } });
    // The next handshake says it again by itself
    REQUIRE(s.client->handshake());
    CHECK(read_asks(s.client->asks()).required == TelemetryChoices { { Part::system }, { Use::view } });
}

// L-5.10-75, L-5.10-76, L-5.10-80
TEST_CASE("asks client: a device held to what the server requires knows it")
{
    Setup s(requiring);
    REQUIRE(s.client->set_bearer_token("lt_lea-0123456789"));
    CHECK_FALSE(s.client->held());
    s.status        = 403;
    s.answer        = std::string(required_json);
    const auto apps = s.client->apps({});
    REQUIRE_FALSE(apps);
    CHECK(apps.error().code() == Code::agreement_required);
    CHECK(s.client->held());
    CHECK(read_asks(s.client->asks()).required.uses.contains(Use::history));

    // Asking for a code again, as another app of the console would, says nothing of this token; what the
    // server requires now is what its refusal said
    s.status = 200;
    s.answer = std::string(code_json);
    CHECK_FALSE(s.pair(TelemetryChoices { { Part::system }, { Use::view } }));
    REQUIRE(s.pair(TelemetryChoices { { Part::system }, { Use::view, Use::history } }));
    CHECK(s.client->held());

    // Other credentials are another device
    REQUIRE(s.client->set_bearer_token("lt_noa-0123456789"));
    CHECK_FALSE(s.client->held());

    // A code this library knows only with its status: a 403 alone holds nobody
    s.status = 403;
    s.answer = R"({"schema":1,"status":403,"code":"forbidden"})";
    CHECK_FALSE(s.client->apps({}));
    CHECK_FALSE(s.client->held());
    // and `agreement_required` under another status is not § 5.10's
    s.status         = 409;
    s.answer         = R"({"schema":1,"status":409,"code":"agreement_required"})";
    const auto other = s.client->apps({});
    REQUIRE_FALSE(other);
    CHECK(other.error().code() == Code::unknown);
    CHECK_FALSE(s.client->held());
}

// L-5.2-19, L-5.2-20, L-5.2-21
TEST_CASE("asks client: a poll says where the pairing stands and the time left")
{
    Setup s(hello(""));
    auto pairing = s.pair();
    REQUIRE(pairing);
    CHECK(pairing->standing.state == PairingStage::waiting);
    const auto start = std::chrono::steady_clock::now();
    CHECK(pairing->left(start).value_or(0) >= 599);

    // An older server: no body, the client counts alone
    auto polled = s.client->poll_pairing(*pairing);
    REQUIRE(polled);
    CHECK(*polled == PollState::waiting);
    CHECK(pairing->standing.state == PairingStage::waiting);
    CHECK(pairing->standing.left.value_or(0) >= 599);

    s.standing = R"({"schema":1,"state":"waiting","expires":412})";
    REQUIRE(s.client->poll_pairing(*pairing));
    CHECK(pairing->standing == PairingStanding { PairingStage::waiting, 412 });
    CHECK(pairing->left(std::chrono::steady_clock::now() + 12s).value_or(0) <= 400);

    s.standing = R"({"schema":1,"state":"seen","expires":300})";
    REQUIRE(s.client->poll_pairing(*pairing));
    CHECK(pairing->standing == PairingStanding { PairingStage::seen, 300 });
    CHECK_FALSE(pairing->standing.over());

    // A time that cannot be: the client keeps its own
    s.standing = R"({"schema":1,"state":"seen","expires":86400})";
    REQUIRE(s.client->poll_pairing(*pairing));
    CHECK(pairing->standing.state == PairingStage::seen);
    CHECK(pairing->standing.left.value_or(0) <= 300);
    CHECK(pairing->standing.left.value_or(0) >= 299);

    SUBCASE("refused on the server's side")
    {
        s.poll     = 410;
        s.standing = R"({"schema":1,"status":410,"code":"gone","pairing":"refused"})";
        polled     = s.client->poll_pairing(*pairing);
        REQUIRE_FALSE(polled);
        CHECK(polled.error().code() == Code::gone);
        CHECK(pairing->standing == PairingStanding { PairingStage::refused, std::nullopt });
        CHECK(pairing->standing.over());
        CHECK(pairing->left() == std::nullopt);
    }
    SUBCASE("expired, as the server says")
    {
        s.poll     = 410;
        s.standing = R"({"schema":1,"status":410,"code":"gone","pairing":"expired"})";
        REQUIRE_FALSE(s.client->poll_pairing(*pairing));
        CHECK(pairing->standing.state == PairingStage::expired);
    }
    SUBCASE("gone, and the server does not say how")
    {
        s.poll     = 410;
        s.standing = R"({"schema":1,"status":410,"code":"gone"})";
        REQUIRE_FALSE(s.client->poll_pairing(*pairing));
        CHECK(pairing->standing.state == PairingStage::ended);
    }
    SUBCASE("no time left by the server's count")
    {
        s.standing = R"({"schema":1,"state":"waiting","expires":0})";
        polled     = s.client->poll_pairing(*pairing);
        REQUIRE(polled);
        CHECK(*polled == PollState::waiting);
        CHECK(pairing->standing == PairingStanding { PairingStage::expired, std::nullopt });
        CHECK(pairing->standing.over());
    }
    SUBCASE("paired")
    {
        s.poll     = 200;
        s.standing = R"({"schema":1,"token":"lt_lea-0123456789","scopes":["library"],"bound":false})";
        polled     = s.client->poll_pairing(*pairing);
        REQUIRE(polled);
        CHECK(*polled == PollState::paired);
        CHECK(pairing->standing == PairingStanding { PairingStage::paired, std::nullopt });
        CHECK(pairing->left() == std::nullopt);
    }
    SUBCASE("a slower pace says nothing of where it stands")
    {
        s.poll     = 429;
        s.standing = R"({"schema":1,"status":429,"code":"slow_down"})";
        polled     = s.client->poll_pairing(*pairing);
        REQUIRE(polled);
        CHECK(pairing->standing.state == PairingStage::seen);
        CHECK(pairing->left().has_value());
    }
}

namespace
{

Services services_of(const json::Value& words)
{
    Services out;
    for (const json::Value& word : words.items())
    {
        // A later version's service is offered by no app of this one
        if (const auto service = find_service(word.text()))
            out.insert(*service);
    }
    return out;
}

const std::string serving
    = hello(R"(,"asks":{"services":{"required":["app_backups"],"proposed":["saves"]}})");

} // namespace

// L-5.12-6 to L-5.12-8, L-5.12-13
TEST_CASE("asks: what a client does of the services before it asks for a code, by the vectors")
{
    const json::Document file = vectors();
    for (const json::Value& item : file.root().find("services")->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        const std::optional<ServerAsks> asks = asks_of(*item.find("asks"));
        const json::Value& answered          = *item.find("answer");
        const std::optional<Services> answer
            = answered.kind() == json::Kind::null ? std::nullopt : std::optional(services_of(answered));
        const ServicesPlan plan
            = plan_services(asks ? &*asks : nullptr, services_of(*item.find("offers")), answer);

        CHECK(plan.pair == item.find("pair")->boolean());
        const json::Value& agreed = *item.find("agreed_services");
        CHECK(plan.agreed_services
            == (agreed.kind() == json::Kind::null ? std::nullopt : std::optional(services_of(agreed))));
        const json::Value& why = *item.find("why");
        CHECK(plan.why
            == (why.kind() == json::Kind::null ? PairingRefusal::none
                    : why.text() == "older"    ? PairingRefusal::older
                                               : PairingRefusal::refused));
        const json::Value& screen = *item.find("screen");
        REQUIRE(plan.screen.has_value() == (screen.kind() != json::Kind::null));
        if (!plan.screen)
            continue;
        CHECK(plan.screen->required == services_of(*screen.find("required")));
        CHECK(plan.screen->proposed == services_of(*screen.find("proposed")));
        CHECK(plan.screen->optional == services_of(*screen.find("optional")));
    }
}

// L-5.10-71: `services` is a member this version reads, and telemetry's plan goes on
TEST_CASE("asks: services are not a member of a later version")
{
    Setup s(serving);
    const AsksRead read = read_asks(s.client->asks());
    CHECK_FALSE(read.older);
    CHECK(read.required.empty());
    const auto plan = s.client->plan_pairing({ Part::system });
    REQUIRE(plan);
    CHECK(plan->pair);
}

// L-5.12-6 to L-5.12-8, L-5.12-13
TEST_CASE("asks client: a required service is agreed to before a code, and only it is sent")
{
    Setup s(serving);
    static constexpr std::array<std::string_view, 3> scopes { "library", "app_backups", "saves" };
    PairingOptions options;
    options.device   = "Lea's Switch";
    options.scopes   = scopes;
    options.bind_key = false;

    const Services offers { Service::app_backups, Service::saves };
    auto plan = s.client->plan_services(offers);
    REQUIRE(plan);
    REQUIRE(plan->screen);
    CHECK_FALSE(plan->pair);

    auto none = s.client->start_pairing(options);
    REQUIRE_FALSE(none);
    CHECK(none.error().reason() == Reason::agreement_needed);
    options.agreed_services = Services { Service::saves };
    CHECK_FALSE(s.client->start_pairing(options));
    CHECK(s.transport.requests.empty());

    plan = s.client->plan_services(offers, offers);
    REQUIRE(plan);
    REQUIRE(plan->pair);
    options.agreed_services = offers; // more than required: only that is sent
    REQUIRE(s.client->start_pairing(options));
    REQUIRE(s.transport.requests.size() == 1);
    const json::Document sent = parsed(s.transport.requests.front().body);
    REQUIRE(sent.root().find("agreed_services") != nullptr);
    CHECK(text_of(*sent.root().find("agreed_services")) == R"(["app_backups"])");

    // Its scope is not asked: nothing to agree to, nothing sent
    static constexpr std::array<std::string_view, 1> library { "library" };
    options.scopes = library;
    REQUIRE(s.client->start_pairing(options));
    CHECK(parsed(s.transport.requests.back().body).root().find("agreed_services") == nullptr);
}

// L-5.12-8
TEST_CASE("asks client: `agreed_services` goes to no server that requires none")
{
    Setup s(hello(R"(,"asks":{"services":{"required":[],"proposed":["saves"]}})"));
    static constexpr std::array<std::string_view, 2> scopes { "library", "saves" };
    PairingOptions options;
    options.device          = "Lea's Switch";
    options.scopes          = scopes;
    options.bind_key        = false;
    options.agreed_services = Services { Service::saves };
    REQUIRE(s.client->start_pairing(options));
    CHECK(parsed(s.transport.requests.back().body).root().find("agreed_services") == nullptr);
}

// L-5.12-7
TEST_CASE("asks client: a required service of a later version is not paired with")
{
    Setup s(hello(R"(,"asks":{"services":{"required":["wishes"],"proposed":[]}})"));
    const auto refused = s.pair();
    REQUIRE_FALSE(refused);
    CHECK(refused.error().category() == Category::unsupported);
    CHECK(refused.error().reason() == Reason::asks_older);
    CHECK(s.transport.requests.empty());
}

// L-9.1-5
TEST_CASE("asks client: no save is sent to a server closed to new ones")
{
    std::string closed = serving;
    closed.replace(closed.find(R"("saves":0)"), 9, R"("saves":1)");
    closed.pop_back();
    closed += R"(,"limits":{"page_size":100,"saves_new":false}})";
    Setup s(closed);
    REQUIRE(s.client->set_bearer_token("made-up-token"));
    CHECK(s.client->offers(Family::saves) == 1);
    CHECK_FALSE(s.client->saves_open());

    static constexpr std::string_view title = "0100000000010000";
    const std::array<std::byte, 4> archive {};
    const auto sent = s.client->upload_save(title, archive, {});
    REQUIRE_FALSE(sent);
    CHECK(sent.error().category() == Category::unsupported);
    UploadRequest request;
    request.size      = 4;
    const auto opened = s.client->open_upload(title, request);
    REQUIRE_FALSE(opened);
    CHECK(opened.error().category() == Category::unsupported);
    CHECK(s.transport.requests.empty());
}
