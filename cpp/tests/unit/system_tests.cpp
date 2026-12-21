// SPEC.md § 6.1 `min_system` and Annex A.1 (vectors/min-system.json): what is said before a download
// the device's system is too old for, and when it is refused.
#include <doctest.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "support.hpp"

using namespace lantern;

namespace
{

const json::Value& vectors()
{
    static std::string text;
    static std::optional<json::Document> document;
    text = test::spec_file("vectors/min-system.json");
    REQUIRE(!text.empty());
    auto parsed = json::parse(text);
    REQUIRE(parsed);
    document.emplace(std::move(*parsed));
    return document->root();
}

SystemDecision decision_named(std::string_view name)
{
    if (name == "ok")
        return SystemDecision::ok;
    if (name == "warn")
        return SystemDecision::warn;
    REQUIRE(name == "refusable");
    return SystemDecision::refusable;
}

struct DownloadSetup
{
    test::FakeTransport transport;
    std::optional<Client> client;
    std::string file  = "Moss and Ember";
    std::size_t asked = 0;
    bool answer       = true;

    struct Decide final : SystemDecider
    {
        DownloadSetup* owner = nullptr;
        bool proceed(const SystemCheck& /*check*/, const AppMinSystem& /*want*/) override
        {
            ++owner->asked;
            return owner->answer;
        }
    } decider;

    DownloadSetup(const DownloadSetup&)            = delete;
    DownloadSetup& operator=(const DownloadSetup&) = delete;

    explicit DownloadSetup(bool with_decider)
    {
        decider.owner = this;
        ClientConfig config;
        config.origin     = "https://shelf.example.org";
        config.user_agent = "LanternTests/0.5";
        config.system     = "17.0.2";
        if (with_decider)
            config.system_decide = &decider;
        auto made = Client::create(transport, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        transport.respond = [this](const test::Recorded&)
        {
            test::Answer a;
            a.headers = { { "Content-Type", "application/octet-stream" } };
            a.body    = file;
            return a;
        };
    }

    Result<void> download(const AppMinSystem& want)
    {
        struct Keep final : DownloadSink
        {
            Result<void> write(std::span<const std::byte>) override { return {}; }
            Result<void> restart() override { return {}; }
        } sink;
        DownloadState state;
        DownloadTarget target { "/f", file.size(), Sha256::of(file) };
        target.min_system = &want;
        return client->download(target, state, sink);
    }
};

AppMinSystem system_of(std::string_view version, bool exact)
{
    AppMinSystem out;
    out.version = String(version);
    out.exact   = exact;
    return out;
}

} // namespace

TEST_CASE("min_system: a Switch's RequiredSystemVersion reads as a dotted version (Annex A.1)")
{
    const json::Value* packing = vectors().find("packing");
    REQUIRE(packing != nullptr);
    CHECK(packing->items().size() >= 8);
    for (const json::Value& entry : packing->items())
    {
        const auto value = entry.find("value")->to_i64();
        REQUIRE(value);
        const json::Value* version = entry.find("version");
        const String got           = system_version_from_packed(*value);
        CHECK_MESSAGE(
            std::string_view(got) == (version->is_string() ? version->text() : std::string_view {}), *value);
    }
}

TEST_CASE("min_system: the decisions of vectors/min-system.json")
{
    const json::Value* cases = vectors().find("cases");
    REQUIRE(cases != nullptr);
    CHECK(cases->items().size() >= 10);
    for (const json::Value& entry : cases->items())
    {
        const std::string name(entry.find("name")->text());
        const json::Value* app = entry.find("app");
        // Read as a client reads the app: a malformed min_system is no reason to refuse it
        const json::Value* wanted = app->find("min_system");
        std::optional<AppMinSystem> want;
        if (wanted != nullptr && wanted->is_object())
        {
            const json::Value* version = wanted->find("version");
            const json::Value* exact   = wanted->find("exact");
            if (version != nullptr && version->is_string() && exact != nullptr
                && exact->kind() == json::Kind::boolean)
                want = system_of(version->text(), exact->boolean());
        }
        const json::Value* device = entry.find("device");
        const SystemCheck got
            = check_min_system(want, device->is_string() ? device->text() : std::string_view {});
        CHECK_MESSAGE(got.decision == decision_named(entry.find("decision")->text()), name);
        CHECK_MESSAGE(std::string_view(got.says) == entry.find("says")->text(), name);
    }
}

TEST_CASE("min_system: an app's malformed min_system is ignored, the app is still read (§ 6.1)")
{
    const auto read_with = [](std::string_view min_system)
    {
        const std::string page = std::string(R"({"schema":1,"items":[{"id":"a_sys","platform":"switch",)")
            + R"("title_id":"0100ABCD00010000","app_id":"0100ABCD00010000","type":"base","version_code":0,)"
            + R"("version_name":"1.0.0","name":"Moss and Ember","size":100,"format":"nsp","sha256":")"
            + "3a7bd3e2b4c1f0a9e8d7c6b5a4938271605f4e3d2c1b0a9f8e7d6c5b4a392817"
            + R"(","added":"2026-10-28T19:02:11Z","file":"/f","min_system":)" + std::string(min_system)
            + R"(}],"next":null})";
        auto read = read_apps_page(page);
        if (!read)
            MESSAGE(min_system << ": " << read.error().detail());
        REQUIRE(read);
        REQUIRE(*read);
        REQUIRE((*read)->items.size() == 1);
        return (*read)->items[0].min_system;
    };
    const auto good = read_with(R"({"version":"18.1.0","exact":true})");
    REQUIRE(good);
    CHECK(good->version == "18.1.0");
    CHECK(good->exact);
    CHECK_FALSE(read_with(R"({"version":"18.1.0","exact":"yes"})"));
    CHECK_FALSE(read_with(R"({"version":18,"exact":true})"));
    CHECK_FALSE(read_with(R"({"version":"18.1.0"})"));
    CHECK_FALSE(read_with(R"("18.1.0")"));
}

TEST_CASE("min_system: a floor is said and goes on, an exact version is refused without a decider (L-6.1-9)")
{
    DownloadSetup plain(false);
    REQUIRE(plain.download(system_of("18.1.0", false)));
    const auto exact = plain.download(system_of("18.1.0", true));
    REQUIRE_FALSE(exact);
    CHECK(exact.error().category() == Category::refused);
    // Nothing was read for the refused one
    CHECK(plain.transport.requests.size() == 1);
    // A device that meets it, or an app with none, is no one's business
    REQUIRE(plain.download(system_of("17.0.2", true)));
}

TEST_CASE("min_system: the app's decider is asked once per call, and decides (L-6.1-8)")
{
    DownloadSetup setup(true);
    REQUIRE(setup.download(system_of("18.1.0", false)));
    CHECK(setup.asked == 1);
    setup.answer       = false;
    const auto stopped = setup.download(system_of("18.1.0", false));
    REQUIRE_FALSE(stopped);
    CHECK(setup.asked == 2);
    // The user may go on with an exact version too: the decision is theirs
    setup.answer = true;
    REQUIRE(setup.download(system_of("18.1.0", true)));
    // A device that meets it asks nothing
    REQUIRE(setup.download(system_of("17.0.0", true)));
    CHECK(setup.asked == 3);
}
