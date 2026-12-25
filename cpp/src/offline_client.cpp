// What a client asks its server for the time when it is away (SPEC.md § 27):
// a permit and its list, what was withdrawn, and the card of a console that
// shares.
#include <algorithm>
#include <chrono>
#include <optional>

#include <lantern/client.hpp>
#include <lantern/json.hpp>

#include "client_internal.hpp"
#include "offline_internal.hpp"

namespace lantern
{

namespace
{

using namespace std::chrono_literals;

// The last segment of the address that § 27.2 gives a permit's list, its root.
std::optional<Digest> root_of(const json::Value& answer) noexcept
{
    const json::Value* files = answer.find("files");
    const json::Value* url   = files != nullptr && files->is_object() ? files->find("url") : nullptr;
    if (url == nullptr || !url->is_string())
        return std::nullopt;
    std::string_view path = url->text();
    path                  = path.substr(0, path.find('?'));
    return digest_from_hex(path.substr(path.rfind('/') + 1));
}

} // namespace

Result<GrantKey> Client::grant_key() const
{
    if (!handshake_)
        return fail(Category::usage, "no handshake yet: call handshake() first");
    const auto key = grant_key_of(*handshake_);
    if (!key)
        return std::unexpected(key.error());
    return GrantKey { .uid = handshake_->uid, .key = *key };
}

Result<std::optional<KeptPermit>> Client::permit(const KeptPermit* kept, std::string_view platform)
{
    // Once a day at most (§ 27.6), and when the server or its key changed
    const auto due = [&]
    {
        const auto server = grant_key();
        if (kept == nullptr || !server || kept->uid != server->uid || kept->key != server->key)
            return true;
        const std::int64_t age = server_time() - kept->asked;
        return !kept->good(server_time()) || age < 0 || age >= offline_permit_every;
    };
    if (!handshake_ || due())
    {
        const auto hello = handshake();
        if (!hello)
            return std::unexpected(hello.error());
        if (!*hello)
            return std::optional<KeptPermit> {};
    }
    const auto server = grant_key();
    if (!server || offers(Family::offline) == 0 || !handshake_ || !handshake_->offline)
        return std::optional<KeptPermit> {};
    const HandshakeOffline said = *handshake_->offline;
    if (!due())
        return std::optional<KeptPermit>(*kept);
    for (bool last = false;; last = true) // the library may change between the two answers (L-27.2-2)
    {
        auto made = permit_once(*server, said, kept, platform);
        if (made)
            return std::optional<KeptPermit>(std::move(*made));
        if (last || (made.error().status() != 404 && made.error().category() != Category::integrity))
            return std::unexpected(made.error());
    }
}

Result<KeptPermit> Client::permit_once(
    const GrantKey& server, const HandshakeOffline& said, const KeptPermit* kept, std::string_view platform)
{
    if (!signer_)
        return fail(
            Category::usage, "a permit is for a device whose token is bound to its key (SPEC.md 27.1)");
    const auto ask = [&](std::string_view path) -> Result<json::Document>
    {
        auto url   = api_url(path);
        bool first = true;
        detail::add_query(*url, first, "platform", platform);
        Call call;
        call.url          = *url;
        const auto answer = fetch(call);
        if (!answer)
            return std::unexpected(answer.error());
        if (answer->status != 200)
            return std::unexpected(problem(*answer));
        auto document = json::parse(answer->body, decode_.limits, decode_.memory);
        if (document)
        {
            const json::Value* schema
                = document->root().is_object() ? document->root().find("schema") : nullptr;
            if (schema == nullptr || schema->to_u64() != known_schema)
                return fail(Category::invalid_response, "a permit of a form that this library does not know");
        }
        return document;
    };
    const auto answer = ask("/offline");
    if (!answer)
        return std::unexpected(answer.error());
    KeptPermit out(allocator_);
    out.uid                 = server.uid;
    out.key                 = server.key;
    const json::Value* text = answer->root().find("permit");
    const auto root         = root_of(answer->root());
    if (text == nullptr || !text->is_string() || !root)
        return fail(Category::invalid_response, "a permit without the list it stands for (SPEC.md 27.1)");
    out.permit = text->text();
    // The list already kept, when the new permit stands for the same one
    if (const auto claims = verify_permit(out.permit, server);
        claims && kept != nullptr && same_digest(kept->claims.root, claims->root))
        out.files = kept->files;
    else
    {
        String path("/offline/files/", allocator_);
        const auto hex = to_hex(*root);
        path.append(hex.data(), hex.size());
        const auto list = ask(path);
        if (!list)
            return std::unexpected(list.error());
        if (!detail::read_permit_files(list->root().find("files"), out.files))
            return fail(Category::integrity, "the list is not of SHA-256, each once, in order");
    }
    out.asked = server_time();
    const auto claims
        = check_permit(out.permit, out.files, server, signer_->key().public_key(), said.lifetime, out.asked);
    if (!claims)
        return std::unexpected(claims.error());
    out.claims = *claims;
    detail::read_permit_mirrors(answer->root().find("mirrors"), out.mirrors);
    out.peers = said.peers.value_or(false);
    return out;
}

WithdrawnAnswer Client::ask_withdrawn()
{
    WithdrawnAnswer out(allocator_);
    const auto until = std::chrono::steady_clock::now() + offline_ask_timeout;
    const auto left  = [&]
    { return std::chrono::ceil<std::chrono::milliseconds>(until - std::chrono::steady_clock::now()); };
    if (base_.empty())
    {
        const auto hello = handshake(offline_ask_timeout);
        if (!hello)
        {
            if (hello.error().status() != 0)
                out.status = hello.error().status();
            return out;
        }
        if (base_.empty() || left().count() <= 0)
            return out;
    }
    const auto url = api_url("/offline/withdrawn");
    Call call;
    call.url          = *url;
    call.patience     = offline_ask_timeout;
    call.within       = std::max(left(), 1ms);
    const auto answer = fetch(call);
    if (!answer)
    {
        if (answer.error().category() != Category::transport && answer.error().status() != 0)
            out.status = answer.error().status(); // held back by a maintenance (§ 4.4)
        return out;
    }
    out.status = answer->status;
    out.date   = parse_http_date(answer->date);
    if (answer->status == 200)
        out.body = answer->body;
    return out;
}

Result<String> Client::share_card(std::string_view peer, const Digest& spki)
{
    if (!is_peer_uid(peer))
        return fail(Category::usage, "a peer's uid is a UUID in lower case (SPEC.md 19.5)");
    if (auto ok = ready(Family::offline); !ok)
        return std::unexpected(ok.error());
    const auto server = grant_key();
    if (!server)
        return std::unexpected(server.error());
    const auto url = api_url("/offline/card");
    const auto hex = to_hex(spki);
    String body(allocator_);
    json::Writer w(body);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("peer");
    w.string(peer);
    w.key("spki");
    w.string({ hex.data(), hex.size() });
    w.end_object();
    Call call;
    call.method       = Method::put;
    call.url          = *url;
    call.body         = detail::bytes_of(body);
    call.patience     = offline_ask_timeout;
    const auto answer = fetch(call);
    if (!answer)
        return std::unexpected(answer.error());
    if (answer->status != 200)
        return std::unexpected(problem(*answer));
    const auto document = json::parse(answer->body, decode_.limits, decode_.memory);
    const json::Value* card
        = document && document->root().is_object() ? document->root().find("card") : nullptr;
    if (card == nullptr || !card->is_string()
        || !vouched_for(card->text(), *server, peer, spki, server_time()))
        return fail(Category::integrity, "the server's card is not one for this console (SPEC.md 27.5)");
    return String(card->text(), allocator_);
}

Result<void> Client::drop_card()
{
    if (auto ok = ready(Family::offline); !ok)
        return ok;
    const auto url = api_url("/offline/card");
    Call call;
    call.method       = Method::delete_;
    call.url          = *url;
    const auto answer = expect(call);
    return answer ? Result<void> {} : std::unexpected(answer.error());
}

} // namespace lantern
