// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Why an access is suspended and the messages it keeps (SPEC.md § 5.11): a Server called in memory by
// requests and by a Client. Every name here is made up.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <lantern/durable_stores.hpp>

#include "account_shelf.hpp"
#include "support.hpp"

using namespace lantern;
using namespace lantern::test::shelf;

namespace
{

constexpr std::string_view future = "2999-01-01T00:00:00Z";
constexpr std::int64_t past       = 946'684'800; // 2000-01-01

Reply freeze(Shelf& shelf, const std::string& suspension, std::string_view name = "lea")
{
    return shelf.go("ada", "PATCH", "/admin/users/" + std::string(name),
        R"({"schema":1,"state":"frozen","suspension":)" + suspension + "}");
}

Read<Handshake> handshake_of(const Shelf& shelf, std::string_view who = "lea")
{
    const Reply reply = shelf.go(who, "GET", "/api/lantern/v1");
    REQUIRE(reply.status() == 200);
    return read_handshake(reply.response.body);
}

Suspension why(std::string_view reason, std::optional<std::int64_t> until = std::nullopt)
{
    Suspension out;
    out.reason = reason;
    out.until  = until;
    return out;
}

} // namespace

// L-5.11-1, L-5.11-7, L-5.11-8, L-5.11-9
TEST_CASE("suspension: the handshake says why and the messages stay open")
{
    Shelf shelf;
    const Reply changed = freeze(
        shelf, R"({"reason":"Back on Monday.","language":"en","until":")" + std::string(future) + R"("})");
    REQUIRE(changed.status() == 200);
    const json::Value* said = changed.find("suspension");
    REQUIRE(said != nullptr);
    CHECK(said->find("of")->text() == "account");
    CHECK(said->find("reason")->text() == "Back on Monday.");
    CHECK(said->find("language")->text() == "en");
    CHECK(said->find("until")->text() == future);
    CHECK(said->find("messages")->boolean());

    Connected lea(shelf, "lea");
    const auto read = lea->handshake();
    REQUIRE(read);
    REQUIRE(*read);
    const Handshake& document = **read;
    CHECK(document.account.state == "frozen");
    REQUIRE(document.account.suspension);
    CHECK(document.account.suspension->of == "account");
    CHECK(document.account.suspension->reason == "Back on Monday.");
    CHECK(document.account.suspension->language == "en");
    CHECK(document.account.suspension->until == future);
    CHECK(document.features.messages == 1);
    CHECK(document.features.library == 0);
    CHECK(document.features.account == 0);
    CHECK(document.features.events == 0);
    REQUIRE(document.limits);
    CHECK(document.limits->message_size);

    // The client lets the messages through, and only them
    CHECK(lea->messages());
    MessageCreate draft;
    draft.client_id = lea->new_client_id().value();
    draft.body      = "Why?";
    CHECK(lea->send_message(draft));
    const auto refused_apps = shelf.get("lea", "/apps");
    refused(refused_apps, 403, "account_frozen");
    CHECK(refused_apps.text("detail") == "Back on Monday.");
    CHECK(refused_apps.text("language") == "en");
    CHECK(refused_apps.header("Content-Language") == "en");
    refused(shelf.get("lea", "/account"), 403, "account_frozen");
    refused(shelf.get("lea", "/changes"), 403, "account_frozen");
}

TEST_CASE("suspension: a reason without a language is given without one")
{
    Shelf shelf;
    REQUIRE(freeze(shelf, R"({"reason":"Plus tard."})").status() == 200);
    const Reply reply = shelf.get("lea", "/apps");
    CHECK(reply.text("detail") == "Plus tard.");
    CHECK(reply.find("language") == nullptr);
    CHECK(reply.header("Content-Language").empty());
}

TEST_CASE("suspension: no reason keeps the server's own words")
{
    Shelf shelf;
    REQUIRE(shelf.go("ada", "PATCH", "/admin/users/lea", R"({"schema":1,"state":"frozen"})").status() == 200);
    const auto read = handshake_of(shelf);
    REQUIRE(read);
    REQUIRE((*read)->account.suspension);
    CHECK((*read)->account.suspension->of == "account");
    CHECK((*read)->account.suspension->reason.empty());
    CHECK(shelf.get("lea", "/apps").text("detail") == "This account may do nothing for now.");
    CHECK(shelf.get("lea", "/apps").text("language") == "en");
}

// L-5.11-8
TEST_CASE("suspension: the operator may close the messages")
{
    Shelf shelf;
    REQUIRE(freeze(shelf, R"({"messages":false})").status() == 200);
    const auto read = handshake_of(shelf);
    REQUIRE(read);
    CHECK((*read)->features.messages == 0);
    REQUIRE((*read)->limits);
    CHECK_FALSE((*read)->limits->message_size);
    refused(shelf.get("lea", "/messages"), 403, "account_frozen");
    const auto kept = shelf.accounts.account("lea", {});
    REQUIRE(kept.value());
    REQUIRE((*kept.value()).suspension);
    CHECK_FALSE((*kept.value()).suspension->messages);
}

// L-5.11-9
TEST_CASE("suspension: a frozen administrator reads their own messages alone")
{
    Shelf shelf;
    const std::array<std::string_view, 3> both { "library", "admin", "messages" };
    REQUIRE(shelf.accounts.set_scopes("ada", both).value());
    shelf.pair("phone", "ada", both);
    REQUIRE(shelf.accounts.set_frozen("ada", true).value());
    const auto read = handshake_of(shelf, "phone");
    REQUIRE(read);
    CHECK((*read)->features.admin == 0);
    CHECK((*read)->features.events == 0);
    refused(shelf.get("phone", "/admin/messages"), 403, "account_frozen");
    refused(shelf.get("phone", "/changes"), 403, "account_frozen");
    CHECK(shelf.get("phone", "/messages").status() == 200);
}

// L-5.11-10
TEST_CASE("suspension: the buttons left to a suspended account")
{
    Shelf shelf;
    shelf.options.message_parts = MessageParts::all();
    shelf.remake();
    const std::string title = R"("platform":"switch","title_id":")" + std::string(game) + R"(")";
    REQUIRE(shelf
                .answer(R"("user":"lea","subject":{"kind":"title",)" + title
                    + R"(},"actions":[{"kind":"answer","choices":[{"id":"yes","label":"Yes"},)"
                    + R"({"id":"no","label":"No"}]},{"kind":"get_title",)" + title + "}]")
                .status()
        == 201);
    const Reply before = shelf.get("lea", "/messages");
    CHECK(before.response.body.find(R"("kind":"get_title")") != std::string::npos);
    CHECK(before.response.body.find(R"("name":"Gentle Hills")") != std::string::npos);
    REQUIRE(freeze(shelf, R"({"reason":"Later."})").status() == 200);
    const Reply after = shelf.get("lea", "/messages");
    REQUIRE(after.status() == 200);
    CHECK(after.response.body.find(R"("kind":"answer")") != std::string::npos);
    CHECK(after.response.body.find(R"("kind":"get_title")") == std::string::npos);
    CHECK(after.response.body.find("Gentle Hills") == std::string::npos);
}

// L-5.11-13
TEST_CASE("suspension: lifting erases the reason")
{
    Shelf shelf;
    REQUIRE(freeze(shelf, R"({"reason":"Back on Monday."})").status() == 200);
    // A change without state leaves it
    REQUIRE(shelf.go("ada", "PATCH", "/admin/users/lea", R"({"schema":1,"scopes":["library","messages"]})")
                .status()
        == 200);
    CHECK((*shelf.accounts.account("lea", {}).value()).suspension);
    // Frozen again with none: replaced
    REQUIRE(shelf.go("ada", "PATCH", "/admin/users/lea", R"({"schema":1,"state":"frozen"})").status() == 200);
    CHECK_FALSE((*shelf.accounts.account("lea", {}).value()).suspension);
    REQUIRE(freeze(shelf, R"({"reason":"Back on Monday."})").status() == 200);
    const Reply lifted = shelf.go("ada", "PATCH", "/admin/users/lea", R"({"schema":1,"state":"active"})");
    CHECK(lifted.find("suspension") == nullptr);
    CHECK_FALSE((*shelf.accounts.account("lea", {}).value()).suspension);
    const auto read = handshake_of(shelf);
    REQUIRE(read);
    CHECK_FALSE((*read)->account.suspension);
}

// L-5.11-4
TEST_CASE("suspension: it ends at its until")
{
    Shelf shelf;
    REQUIRE(shelf.accounts.suspend_account("lea", why("Done.", past), nullptr).value());
    const auto read = handshake_of(shelf);
    REQUIRE(read);
    CHECK((*read)->account.state == "active");
    CHECK_FALSE((*read)->account.suspension);
    CHECK(shelf.get("lea", "/apps").status() == 200);
    CHECK(shelf.get("lea", "/account").text("state") == "active");
    CHECK(shelf.get("lea", "/changes").status() == 200);
    const Reply users = shelf.get("ada", "/admin/users");
    CHECK(users.response.body.find("frozen") == std::string::npos);
    CHECK(users.response.body.find("suspension") == std::string::npos);

    // And while the server runs
    REQUIRE(shelf.accounts.suspend_account("lea", why("Soon.", shelf.clock.now + 60), nullptr).value());
    refused(shelf.get("lea", "/apps"), 403, "account_frozen");
    shelf.clock.now += 60;
    CHECK(shelf.get("lea", "/apps").status() == 200);
}

// L-5.11-3
TEST_CASE("suspension: what an administrator may not write")
{
    Shelf shelf;
    for (const std::string& bad : std::vector<std::string> { R"({"reason":")" + repeated("x", 513) + R"("})",
             R"({"reason":")" + repeated("é", 257) + R"("})", R"({"reason":"a\tb"})",
             "{\"reason\":\"a\xC2\x85 b\"}", R"({"reason":" "})", R"({"reason":""})", R"({"reason":3})",
             R"({"until":"2000-01-01T00:00:00Z"})", R"({"until":"2999-01-01T00:00:00.5Z"})",
             R"({"until":"2999-13-01T00:00:00Z"})", R"({"language":"not a tag!"})", R"({"language":""})",
             R"({"messages":"no"})", "null", "3" })
    {
        CAPTURE(bad);
        CHECK(freeze(shelf, bad).status() == 400);
    }
    CHECK_FALSE((*shelf.accounts.account("lea", {}).value()).frozen);
    REQUIRE(freeze(shelf, R"({"reason":")" + repeated("é", 256) + R"("})").status() == 200);
    REQUIRE(freeze(shelf, R"({"reason":"One\nTwo"})").status() == 200);
}

TEST_CASE("suspension: it comes with frozen alone")
{
    Shelf shelf;
    for (const std::string_view body : { R"({"schema":1,"state":"active","suspension":{}})",
             R"({"schema":1,"scopes":["library"],"suspension":{}})" })
        CHECK(shelf.go("ada", "PATCH", "/admin/users/lea", std::string(body)).status() == 400);
}

// A store written before suspensions: frozen is all it keeps.
TEST_CASE("suspension: a store that keeps none still serves")
{
    class Former final : public MemoryAccountStore
    {
      public:
        Result<bool> suspend_account(
            std::string_view name, const Suspension& given, const Vector<String>* scopes) override
        {
            return AccountStore::suspend_account(name, given, scopes);
        }
    };
    Former store;
    const auto refused_one = store.suspend_account("lea", Suspension {}, nullptr);
    REQUIRE_FALSE(refused_one);
    CHECK(refused_one.error().category() == Category::unsupported);
}

TEST_CASE("suspension: the client reads an of it does not know")
{
    const auto read = read_handshake(
        R"({"schema":1,"uid":"3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f","name":"Shelf","base":"/api",)"
        R"("versions":[1],"platforms":[],"account":{"state":"frozen","scopes":["messages"],)"
        R"("suspension":{"of":"household","later":true}},"features":{"messages":1},"limits":{"page_size":50}})");
    REQUIRE(read);
    REQUIRE(*read);
    REQUIRE((*read)->account.suspension);
    CHECK((*read)->account.suspension->of == "household");
    CHECK((*read)->account.suspension->reason.empty());
}

TEST_CASE("suspension: the durable store keeps it")
{
    MemoryBlobStore blobs;
    Suspension kept;
    kept.reason   = "Plus tard.";
    kept.language = "fr";
    kept.until    = 32'472'144'000;
    kept.messages = false;
    {
        auto store = DurableAccountStore::open(blobs);
        REQUIRE(store);
        REQUIRE((*store)->add_account("lea", all));
        REQUIRE((*store)->suspend_account("lea", kept, nullptr).value());
    }
    auto store = DurableAccountStore::open(blobs);
    REQUIRE(store);
    const auto found = (*store)->account("lea", {});
    REQUIRE(found.value());
    CHECK((*found.value()).frozen);
    REQUIRE((*found.value()).suspension);
    CHECK((*found.value()).suspension->reason == "Plus tard.");
    CHECK((*found.value()).suspension->language == "fr");
    CHECK((*found.value()).suspension->until == kept.until);
    CHECK_FALSE((*found.value()).suspension->messages);
    REQUIRE((*store)->set_frozen("lea", false).value());
    auto again = DurableAccountStore::open(blobs);
    REQUIRE(again);
    CHECK_FALSE((*(*again)->account("lea", {}).value()).suspension);
}
