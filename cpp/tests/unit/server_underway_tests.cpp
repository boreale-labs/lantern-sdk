// A request under way while its account is deleted leaves nothing to the account made next under its name
// (L-5.7-7): each is held between the reading of its account and the store, which is when the account goes.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <functional>
#include <future>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <lantern/lantern.hpp>

#include "account_shelf.hpp"
#include "support.hpp"

using namespace lantern;
using namespace lantern::test::shelf;

namespace
{

constexpr std::array<std::string_view, 8> every { "library", "saves", "requests", "account", "messages",
    "sync.read", "sync.write", "app_backups" };
constexpr std::string_view homebrew = "org.example.frostline";

// Holds the first that reads the account armed, once it has it, until let go.
class HeldAccounts final : public MemoryAccountStore
{
  public:
    Result<std::optional<StoredAccount>> account(std::string_view name, const Allocator& allocator) override
    {
        auto found = MemoryAccountStore::account(name, allocator);
        std::unique_lock lock(mutex_);
        if (armed_ != name)
            return found;
        armed_.clear();
        reached_ = true;
        changed_.notify_all();
        changed_.wait_for(lock, std::chrono::seconds(20), [&] { return let_go_; });
        return found;
    }

    void arm(std::string_view name)
    {
        const std::scoped_lock lock(mutex_);
        armed_   = name;
        reached_ = false;
        let_go_  = false;
    }
    [[nodiscard]] bool reached()
    {
        std::unique_lock lock(mutex_);
        return changed_.wait_for(lock, std::chrono::seconds(20), [&] { return reached_; });
    }
    void let_go()
    {
        const std::scoped_lock lock(mutex_);
        let_go_ = true;
        changed_.notify_all();
    }

  private:
    std::mutex mutex_;
    std::condition_variable changed_;
    std::string armed_;
    bool reached_ = false;
    bool let_go_  = false;
};

// Accounts kept elsewhere, where they are deleted too.
class ElsewhereAccounts final : public MemoryAccountStore
{
  public:
    [[nodiscard]] bool administers() const noexcept override { return false; }
    Result<Vector<StoredInvitation>> invitations(std::int64_t now, const Allocator& allocator) override
    {
        return AccountStore::invitations(now, allocator);
    }
};

struct Underway : Shelf
{
    HeldAccounts held;
    MemorySyncStore sync { random };
    MemoryAppBackupStore app_backups;

    Underway()
    {
        REQUIRE(held.add_account("ada", admin, false, start));
        REQUIRE(held.add_account("bea", admin, false, start));
        admit("ada", admin);
        admit("bea", admin);
        for (const std::string_view name : { "lea", "noa" })
            join(name);
        options.accounts         = &held;
        options.sync             = &sync;
        options.app_backups      = &app_backups;
        options.app_backups_mode = AppBackupsMode::open;
        remake();
    }

    void admit(std::string_view who, std::span<const std::string_view> scopes)
    {
        REQUIRE(held.add_token(token_of(who), who, std::string(who) + "'s console", scopes));
    }
    void join(std::string_view name)
    {
        REQUIRE(held.add_account(name, every, false, start));
        admit(name, every);
    }

    [[nodiscard]] Reply erase(std::string_view name, std::string_view by = "ada") const
    {
        const std::string whose(name);
        return go(by, "DELETE", "/admin/users/" + whose + "?confirm=" + whose);
    }

    // Runs `write`, held while `lea` is deleted; `lea` is there anew when it returns.
    void delete_while(const std::function<void()>& write)
    {
        held.arm("lea");
        auto writer = std::async(std::launch::async, write);
        REQUIRE(held.reached());
        auto eraser = std::async(std::launch::async, [&] { return erase("lea").status(); });
        // It waits for the writer; one that did not would be over by now
        CHECK(eraser.wait_for(std::chrono::milliseconds(200)) == std::future_status::timeout);
        held.let_go();
        writer.get();
        CHECK(eraser.get() == 204);
        join("lea");
    }

    [[nodiscard]] std::size_t count(const std::string& path, std::string_view key = "items") const
    {
        const Reply reply = get("lea", path);
        REQUIRE(reply.status() == 200);
        REQUIRE(reply.find(key) != nullptr);
        return reply.find(key)->items().size();
    }

    [[nodiscard]] Reply raw(const std::string& path, const std::string& body, std::string type,
        std::vector<std::pair<std::string, std::string>> more = {}) const
    {
        String digest;
        format_digest_field(Sha256::of(std::string_view(body)), digest);
        more.emplace_back("Content-Type", std::move(type));
        more.emplace_back("Content-Digest", std::string(digest));
        more.emplace_back("Lantern-Platform", "switch");
        return go("lea", "POST", path, body, std::move(more));
    }
};

std::string archive()
{
    return std::string("PK\x03\x04", 4) + std::string(20'000, 'g');
}

struct Write
{
    std::string_view what;
    std::string path; // where what it wrote is listed
    std::string key;
    std::function<Reply(Underway&)> send;
};

std::vector<Write> writes()
{
    return {
        { "a save", "/saves", "saves",
            [](Underway& f) { return f.raw("/saves/" + std::string(game), archive(), "application/zip"); } },
        { "an app's backup", "/app-backups", "items",
            [](Underway& f)
            {
                return f.raw("/app-backups/" + std::string(homebrew), "LTNAPP01" + std::string(184, '\0'),
                    "application/octet-stream",
                    { { "Lantern-Save-Encryption", "lantern-app-e2e-1; key_id=0000000000000000" } });
            } },
        { "a request", "/requests", "requests",
            [](Underway& f)
            {
                return f.go("lea", "POST", "/requests",
                    R"({"schema":1,"platform":"switch","title_id":")" + std::string(absent) + R"("})");
            } },
        { "a message", "/messages", "items",
            [](Underway& f) { return f.write("lea", R"("body":"Hello")"); } },
        { "a wish", "/sync/wishes", "items",
            [](Underway& f)
            {
                const auto generation = f.sync.overview("lea", start, {});
                REQUIRE(generation);
                const std::string title = R"("platform":"switch","title_id":")" + std::string(absent) + '"';
                return f.go("lea", "PATCH", "/sync/wishes",
                    R"({"schema":1,"generation":")" + std::string(generation->generation)
                        + R"(","items":[{"key":"switch/)" + std::string(absent) + R"(","value":{)" + title
                        + R"(},"updated":"2026-10-26T07:33:00Z"}]})");
            } },
    };
}

// A body that comes at its sender's pace: `midway` runs once its first piece is read.
class SlowBody final : public BodyReader
{
  public:
    SlowBody(std::string_view data, std::function<void()> midway)
        : data_(data)
        , midway_(std::move(midway))
    {
    }
    Result<std::size_t> read(std::span<std::byte> buffer) override
    {
        const std::size_t take = std::min({ buffer.size(), data_.size() - at_, std::size_t { 4000 } });
        std::memcpy(buffer.data(), data_.data() + at_, take);
        at_ += take;
        if (auto now = std::exchange(midway_, {}))
            now();
        return take;
    }

  private:
    std::string_view data_;
    std::function<void()> midway_;
    std::size_t at_ = 0;
};

} // namespace

TEST_CASE("deleting: a write under way leaves nothing to the next account of its name [L-5.7-7]")
{
    for (const Write& write : writes())
    {
        CAPTURE(write.what);
        {
            Underway seen; // where the test looks is where it is kept
            CHECK(write.send(seen).status() / 100 == 2);
            CHECK(seen.count(write.path, write.key) == 1);
        }
        Underway f;
        const std::string before = f.since("noa");
        std::uint16_t status     = 0;
        f.delete_while([&] { status = write.send(f).status(); });
        // It had begun: it ends as it would have. An app's backup looks at its token again before it is kept
        CHECK(status == (write.path == "/app-backups" ? 401 : write.path == "/sync/wishes" ? 200 : 201));
        CHECK(f.count(write.path, write.key) == 0);
        CHECK(f.count("/account/activity") == 0);
        const Reply told = f.get("lea", "/changes?wait=0&since=" + before);
        REQUIRE(told.status() == 200);
        for (const std::string_view kind : { "save", "request", "message", "sync" })
            CHECK_FALSE(
                std::string_view(told.response.body).contains(R"("event":")" + std::string(kind) + '"'));
    }
}

TEST_CASE("deleting: nor does a message of the server's own pages, nor a pairing approved [L-5.7-7]")
{
    Underway f;
    ServerMessage message;
    message.body = "Hello";
    message.user = "lea";
    f.delete_while([&] { CHECK(f.server->write_message(message)); });
    CHECK(f.count("/messages") == 0);

    const Reply asked
        = f.go("", "POST", "/pairing", R"({"schema":1,"device":"Another console","scopes":["library"]})");
    REQUIRE(asked.status() == 200);
    const std::string code = asked.text("code");
    f.delete_while([&] { CHECK(f.server->approve_pairing(code, "lea", {})); });
    const auto devices = f.held.devices("lea", f.clock.now, {});
    REQUIRE(devices);
    CHECK(devices->size() == 1); // its own, given anew
    const std::string poll = asked.text("poll");
    refused(
        f.go("", "GET", poll.substr(poll.find("/pairing/")), {}), 410, "gone"); // no token of the next one
    CHECK(f.count("/account/activity") == 0);
}

TEST_CASE("deleting: it waits for no request that starts after it, nor for another deletion [L-5.7-7]")
{
    Underway f;
    f.held.arm("lea");
    auto writer = std::async(std::launch::async, [&] { return writes()[0].send(f).status(); });
    REQUIRE(f.held.reached());
    auto eraser = std::async(std::launch::async, [&] { return f.erase("lea").status(); });
    CHECK(eraser.wait_for(std::chrono::milliseconds(200)) == std::future_status::timeout);
    CHECK(f.get("noa", "/saves").status() == 200);
    CHECK(f.get("lea", "/saves").status() == 401); // gone at once, though its data is still to be erased
    f.held.let_go();
    CHECK(writer.get() == 201);
    CHECK(eraser.get() == 204);

    // Two administrators at once, one held as its token is read
    f.join("lea");
    f.held.arm("ada");
    auto first = std::async(std::launch::async, [&] { return f.erase("lea", "ada").status(); });
    REQUIRE(f.held.reached());
    CHECK(f.erase("noa", "bea").status() == 204);
    f.held.let_go();
    CHECK(first.get() == 204);
}

TEST_CASE("deleting: a body that comes slowly holds nothing up, and is not kept [L-5.7-7]")
{
    Underway f;
    const std::string data = archive();
    std::uint16_t erased   = 0;
    SlowBody body(data,
        [&]
        {
            erased = f.erase("lea").status(); // would wait for ever, were the request waited for
            f.join("lea");
            REQUIRE(f.held.revoke_device(f.held.devices("lea", f.clock.now, {})->front().id));
        });
    String digest;
    format_digest_field(Sha256::of(std::string_view(data)), digest);
    const std::string token  = "Bearer " + Shelf::token_of("lea");
    const std::string target = std::string(base) + "/saves/" + std::string(game);
    const std::array headers { Header { "Authorization", token },
        Header { "Content-Type", "application/zip" }, Header { "Content-Digest", digest },
        Header { "Lantern-Platform", "switch" } };
    ServerRequest request;
    request.method        = "POST";
    request.path          = target;
    request.target        = target;
    request.headers       = headers;
    request.stream        = &body;
    request.stream_length = data.size();
    request.scheme        = "http";
    CHECK(f.server->handle(request).status == 401);
    CHECK(erased == 204);
    f.admit("lea", every);
    CHECK(f.count("/saves", "saves") == 0);
    const auto uploads = f.saves.uploads({});
    REQUIRE(uploads);
    CHECK(uploads->empty());
}

TEST_CASE("deleting: nothing is noted of an account that is gone [L-5.7-7]")
{
    Underway f;
    // A request of its own is settled by the library after it went: nobody is told
    REQUIRE(writes()[2].send(f).status() == 201);
    const auto kept = f.requests.requests("lea", {});
    REQUIRE(kept);
    REQUIRE(kept->size() == 1);
    REQUIRE(f.erase("lea").status() == 204);
    REQUIRE(f.requests.add(kept->front())); // as if its deletion had not come to it yet
    const std::string before = f.since("noa");
    AppDraft draft;
    draft.platform     = "switch";
    draft.title_id     = absent;
    draft.app_id       = absent;
    draft.type         = "base";
    draft.version_code = 1;
    draft.name         = "Quiet Harbour";
    draft.format       = "nsp";
    REQUIRE(f.library.add_app(draft, bytes_of("a quiet game")));
    const auto settled = f.server->settle_requests();
    REQUIRE(settled);
    CHECK(*settled == 1);
    f.join("lea");
    const Reply told = f.get("lea", "/changes?wait=0&since=" + before);
    REQUIRE(told.status() == 200);
    CHECK_FALSE(std::string_view(told.response.body).contains(R"("event":"request")"));
}

TEST_CASE("deleting: the server's own pages erase all that the account had [L-5.7-7]")
{
    Underway f;
    const std::string before = f.since("noa");
    for (const Write& write : writes())
        REQUIRE(write.send(f).status() / 100 == 2);

    SUBCASE("through the server")
    {
        const auto deleted = f.server->delete_account("lea");
        REQUIRE(deleted);
        CHECK(*deleted);
    }
    SUBCASE("after its store, which knows nothing of the rest")
    {
        REQUIRE(f.held.delete_account("lea"));
        const auto deleted = f.server->delete_account("lea");
        REQUIRE(deleted);
        CHECK_FALSE(*deleted);
    }
    CHECK(f.get("lea", "/messages").status() == 401);
    f.join("lea");
    for (const Write& write : writes())
    {
        CAPTURE(write.what);
        CHECK(f.count(write.path, write.key) == 0);
    }
    CHECK(f.count("/account/activity") == 0);
    const Reply told = f.get("lea", "/changes?wait=0&since=" + before);
    REQUIRE(told.status() == 200);
    CHECK_FALSE(std::string_view(told.response.body).contains(R"("event":"message")"));
}

TEST_CASE("deleting: an account kept elsewhere is deleted there first [L-5.7-7]")
{
    ElsewhereAccounts elsewhere;
    Shelf f;
    REQUIRE(elsewhere.add_account("lea", every, false, start));
    REQUIRE(elsewhere.add_token(Shelf::token_of("lea"), "lea", "lea's console", every));
    f.options.accounts = &elsewhere;
    f.remake();
    REQUIRE(f.write("lea", R"("body":"Hello")").status() == 201);
    const auto early = f.server->delete_account("lea");
    REQUIRE_FALSE(early);
    CHECK(early.error().category() == Category::usage);
    REQUIRE(elsewhere.delete_account("lea"));
    const auto deleted = f.server->delete_account("lea");
    REQUIRE(deleted);
    CHECK_FALSE(*deleted);
    const auto left = f.messages.every("lea", {});
    REQUIRE(left);
    CHECK(left->empty());
}
