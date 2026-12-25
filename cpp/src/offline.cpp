// SPEC.md § 27: permits and cards as they are signed, the tree over a permit's
// list, what a client keeps, and what a holder checks.
#include <lantern/offline.hpp>

#include <algorithm>
#include <charconv>
#include <climits>
#include <cstring>
#include <iterator>
#include <utility>

#include <lantern/canonical.hpp>
#include <lantern/encoding.hpp>
#include <lantern/json.hpp>
#include <lantern/url.hpp>

#include "offline_internal.hpp"
#include "statement_internal.hpp"

namespace lantern
{

using detail::base64url_decode;
using detail::take;

namespace
{

constexpr std::string_view permit_purpose    = "lantern-permit-1";
constexpr std::string_view card_purpose      = "lantern-card-1";
constexpr std::string_view withdrawn_purpose = "lantern-withdrawn-1";
// Times and counts are whole numbers that any JSON reader holds exactly
constexpr std::uint64_t number_limit = std::uint64_t { 1 } << 53U;
// The hashes of a proof: 17 for 100,000 files, and as many as its header holds
constexpr std::size_t path_limit = 24;
// The nonces a holder remembers (ten minutes of them), of one device a quarter
constexpr std::size_t nonces_limit = 8192;
constexpr std::chrono::seconds nonce_time { 2 * offline_skew };

std::unexpected<Error> refused(std::string_view why) noexcept
{
    return fail(Category::refused, why);
}

std::string_view hex_view(const std::array<char, 64>& hex) noexcept
{
    return { hex.data(), hex.size() };
}

// A SHA-256 as the documents write it: 64 lower-case hex digits.
std::optional<Digest> sha256_of(std::string_view text) noexcept
{
    if (text.size() != 64 || std::ranges::any_of(text, [](char c) { return c >= 'A' && c <= 'F'; }))
        return std::nullopt;
    std::optional<Digest> out;
    if (const auto digest = digest_from_hex(text))
        out = *digest;
    return out;
}

// The tree (RFC 9162 § 2.1).

Digest leaf(const Digest& file) noexcept
{
    std::array<std::uint8_t, 33> bytes {};
    std::ranges::copy(file, bytes.begin() + 1);
    return Sha256::of(std::as_bytes(std::span(bytes)));
}

Digest node(const Digest& left, const Digest& right) noexcept
{
    std::array<std::uint8_t, 65> bytes {};
    bytes[0] = 1;
    std::ranges::copy(left, bytes.begin() + 1);
    std::ranges::copy(right, bytes.begin() + 33);
    return Sha256::of(std::as_bytes(std::span(bytes)));
}

// Statements: `<payload>.<signature>`, base64url, verified by `key` over the
// very bytes that `text` then holds.
struct Statement
{
    std::array<char, offline_statement_limit> text {};
    std::size_t size = 0;

    [[nodiscard]] std::string_view payload() const noexcept { return { text.data(), size }; }
};

bool open_statement(std::string_view statement, const PublicKey& key, Statement& out) noexcept
{
    const std::size_t dot = statement.find('.');
    if (statement.size() > offline_statement_limit || dot == std::string_view::npos || dot == 0
        || statement.size() - dot - 1 != 86)
        return false;
    std::array<std::uint8_t, offline_statement_limit> bytes {};
    const auto size = base64url_decode(statement.substr(0, dot), bytes);
    SignatureBytes signature {};
    if (!size || base64url_decode(statement.substr(dot + 1), signature) != signature.size()
        || !ed25519_verify(signature, key, std::span(bytes).first(*size)))
        return false;
    std::ranges::copy(std::span(bytes).first(*size), out.text.begin());
    out.size = *size;
    return true;
}

// A whole number at the front of `rest`, up to a comma.
bool take_number(std::string_view& rest, std::uint64_t& out) noexcept
{
    const std::size_t end = rest.find(',');
    const auto value      = detail::canonical_number(rest.substr(0, end));
    if (end == std::string_view::npos || !value || *value >= number_limit)
        return false;
    out = *value;
    rest.remove_prefix(end);
    return true;
}

bool take_time(std::string_view& rest, std::int64_t& out) noexcept
{
    std::uint64_t value = 0;
    if (!take_number(rest, value))
        return false;
    out = static_cast<std::int64_t>(value);
    return true;
}

bool take_sha256(std::string_view& rest, Digest& out) noexcept
{
    const auto digest = sha256_of(rest.substr(0, 64));
    if (!digest)
        return false;
    out = *digest;
    rest.remove_prefix(64);
    return true;
}

// The last member of every statement: the server's uid, and the end.
bool ends_with_uid(std::string_view rest, std::string_view uid) noexcept
{
    return take(rest, R"(","uid":")") && !uid.empty() && take(rest, uid) && rest == R"("})";
}

// Documents.

bool is_schema(const json::Value& root, std::uint64_t& schema) noexcept
{
    const json::Value* found = root.is_object() ? root.find("schema") : nullptr;
    const auto number        = found != nullptr && found->is_number() ? found->to_u64() : std::nullopt;
    schema                   = number.value_or(0);
    return number.has_value();
}

std::string_view text_at(const json::Value& root, std::string_view key) noexcept
{
    const json::Value* found = root.find(key);
    return found != nullptr && found->is_string() ? found->text() : std::string_view {};
}

std::optional<std::int64_t> number_of(const json::Value& value) noexcept
{
    const auto number = value.is_number() ? value.to_u64() : std::nullopt;
    if (!number || *number >= number_limit)
        return std::nullopt;
    return static_cast<std::int64_t>(*number);
}

std::optional<std::int64_t> number_at(const json::Value& root, std::string_view key) noexcept
{
    const json::Value* found = root.find(key);
    return found != nullptr ? number_of(*found) : std::nullopt;
}

bool true_at(const json::Value& root, std::string_view key) noexcept
{
    const json::Value* found = root.find(key);
    return found != nullptr && found->kind() == json::Kind::boolean && found->boolean();
}

// The canonical JSON of an object without its `signature` (§ 27.3).
Result<String> signed_bytes(const json::Value& root, const Allocator& allocator)
{
    Vector<const json::Member*> members(allocator);
    for (const json::Member& member : root.members())
        if (member.key != "signature")
            members.push_back(&member);
    std::ranges::sort(members, {}, [](const json::Member* member) { return member->key; });
    if (std::ranges::adjacent_find(members, {}, [](const json::Member* member) { return member->key; })
        != members.end())
        return refused("a document with a member twice");
    String out(allocator);
    out.push_back('{');
    for (const json::Member* member : members)
    {
        if (out.size() > 1)
            out.push_back(',');
        json::Writer(out).string(member->key);
        out.push_back(':');
        if (auto written = write_canonical_json(member->value, out, allocator); !written)
            return std::unexpected(written.error());
    }
    out.push_back('}');
    return out;
}

// [[name, time], …], each name once and in ascending order.
template <class Name, class Read>
bool read_entries(const json::Value* list, Vector<std::pair<Name, std::int64_t>>& out, Read read)
{
    if (list == nullptr || !list->is_array() || list->items().size() > offline_withdrawn_limit)
        return false;
    out.reserve(list->items().size());
    for (const json::Value& entry : list->items())
    {
        if (!entry.is_array() || entry.items().size() != 2 || !entry.items()[0].is_string())
            return false;
        const std::optional<Name> name = read(entry.items()[0].text());
        const auto time                = number_of(entry.items()[1]);
        if (!name || !time || (!out.empty() && !(out.back().first < *name)))
            return false;
        out.emplace_back(*name, *time);
    }
    return true;
}

template <class Name>
std::int64_t time_of(const Vector<std::pair<Name, std::int64_t>>& list, const Name& name) noexcept
{
    const auto at = std::ranges::lower_bound(list, name, {}, &std::pair<Name, std::int64_t>::first);
    return at != list.end() && at->first == name ? at->second : -1;
}

Result<Withdrawn> withdrawn_of(const json::Value& root, const GrantKey& server, const Allocator& allocator);

} // namespace

Result<PermitClaims> verify_permit(std::string_view permit, const GrantKey& server) noexcept
{
    Statement statement;
    if (!open_statement(permit, server.key, statement))
        return refused("not a permit that this server signed (SPEC.md 27.1)");
    PermitClaims claims;
    std::string_view rest = statement.payload();
    const auto form       = [] { return refused("a permit's payload not of SPEC.md 27.1's form"); };
    if (!take(rest, R"({"account":")"))
        return form();
    const std::string_view account = rest.substr(0, rest.find('"'));
    if (!is_base64url(account, 8, claims.account_text.size()))
        return form();
    std::ranges::copy(account, claims.account_text.begin());
    claims.account_size = account.size();
    rest.remove_prefix(account.size());
    if (!take(rest, R"(","count":)") || !take_number(rest, claims.count) || !take(rest, R"(,"exp":)")
        || !take_time(rest, claims.exp) || !take(rest, R"(,"iat":)") || !take_time(rest, claims.iat)
        || !take(rest, R"(,"key":")") || !base64_decode(rest.substr(0, 44), claims.key))
        return form();
    rest.remove_prefix(44);
    if (!take(rest, R"(","purpose":")") || !take(rest, permit_purpose) || !take(rest, R"(","root":")")
        || !take_sha256(rest, claims.root) || !ends_with_uid(rest, server.uid))
        return form();
    return claims;
}

Result<CardClaims> verify_card(std::string_view card, const GrantKey& server) noexcept
{
    Statement statement;
    if (!open_statement(card, server.key, statement))
        return refused("not a card that this server signed (SPEC.md 27.5)");
    CardClaims claims;
    std::string_view rest = statement.payload();
    const auto form       = [] { return refused("a card's payload not of SPEC.md 27.5's form"); };
    if (!take(rest, R"({"exp":)") || !take_time(rest, claims.exp) || !take(rest, R"(,"iat":)")
        || !take_time(rest, claims.iat) || !take(rest, R"(,"peer":")") || !is_peer_uid(rest.substr(0, 36)))
        return form();
    std::copy_n(rest.begin(), claims.peer.size(), claims.peer.begin());
    rest.remove_prefix(claims.peer.size());
    if (!take(rest, R"(","purpose":")") || !take(rest, card_purpose) || !take(rest, R"(","spki":")")
        || !take_sha256(rest, claims.spki) || !ends_with_uid(rest, server.uid))
        return form();
    return claims;
}

Digest files_root(std::span<const Digest> files) noexcept
{
    if (files.empty())
        return Sha256::of(std::span<const std::byte> {});
    // The whole subtrees read so far, one for each bit of their count
    std::array<Digest, sizeof(std::size_t) * CHAR_BIT> whole {};
    std::size_t held = 0;
    for (std::size_t i = 0; i < files.size(); ++i)
    {
        Digest up = leaf(files[i]);
        for (std::size_t count = i; (count & 1U) != 0; count >>= 1U)
            up = node(whole[--held], up);
        whole[held++] = up;
    }
    Digest root = whole[--held];
    while (held > 0)
        root = node(whole[--held], root);
    return root;
}

Result<String> file_proof(std::span<const Digest> files, const Digest& sha256, const Allocator& allocator)
{
    const auto at = std::ranges::lower_bound(files, sha256);
    if (at == files.end() || *at != sha256)
        return fail(Category::usage, "the permit does not list this file (SPEC.md 27.2)");
    const auto place = static_cast<std::size_t>(at - files.begin());
    // From the root down: the other side of each fork, which the path gives from the leaf up
    std::array<Digest, sizeof(std::size_t) * CHAR_BIT> path {};
    std::size_t depth = 0;
    for (std::size_t in = place; files.size() > 1;)
    {
        std::size_t half = 1;
        while (half < files.size() - half)
            half *= 2;
        const bool left = in < half;
        path[depth++]   = files_root(left ? files.subspan(half) : files.first(half));
        files           = left ? files.first(half) : files.subspan(half);
        in -= left ? 0 : half;
    }
    String out(allocator);
    std::array<char, 24> number {};
    out.append(number.data(), std::to_chars(number.data(), number.data() + number.size(), place).ptr);
    out.append(";path=:");
    std::array<std::uint8_t, path.size() * 32> bytes {};
    for (std::size_t i = 0; i < depth; ++i)
        std::ranges::copy(path[depth - 1 - i], bytes.begin() + static_cast<std::ptrdiff_t>(i * 32));
    base64_encode(std::span(bytes).first(depth * 32), out);
    out.push_back(':');
    return out;
}

bool proof_leads(
    std::string_view proof, const Digest& sha256, std::uint64_t count, const Digest& root) noexcept
{
    const std::size_t semicolon = proof.find(';');
    if (proof.size() > offline_statement_limit || semicolon == std::string_view::npos || semicolon > 6)
        return false;
    const auto place = detail::canonical_number(proof.substr(0, semicolon));
    proof.remove_prefix(semicolon);
    if (!place || *place >= count || !take(proof, ";path=:") || !proof.ends_with(':'))
        return false;
    proof.remove_suffix(1);
    std::array<std::uint8_t, path_limit * 32> bytes {};
    const auto size = proof.empty() ? std::optional<std::size_t>(0) : base64_decoded_size(proof);
    if (!size || *size > bytes.size() || *size % 32 != 0
        || (*size != 0 && !base64_decode(proof, std::span(bytes).first(*size))))
        return false;
    // RFC 9162 § 2.1.3.2
    std::uint64_t f = *place;
    std::uint64_t s = count - 1;
    Digest r        = leaf(sha256);
    for (std::size_t at = 0; at < *size; at += 32)
    {
        if (s == 0)
            return false;
        Digest p {};
        std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(at), p.size(), p.begin());
        if ((f & 1U) != 0 || f == s)
        {
            r = node(p, r);
            while (f != 0 && (f & 1U) == 0)
            {
                f >>= 1U;
                s >>= 1U;
            }
        }
        else
            r = node(r, p);
        f >>= 1U;
        s >>= 1U;
    }
    return s == 0 && same_digest(r, root);
}

bool Withdrawn::ends(const PermitClaims& permit, const Digest& sha256) const noexcept
{
    return time_of(keys, key_thumbprint(permit.key)) >= permit.iat || time_of(files, sha256) >= permit.iat;
}

Result<Withdrawn> read_withdrawn(std::string_view text, const GrantKey& server, const DecodeOptions& options)
{
    const auto document = json::parse(text, options.limits, options.memory);
    if (!document)
        return std::unexpected(document.error());
    return withdrawn_of(document->root(), server, Allocator(options.memory));
}

namespace
{

void append_number(String& out, std::uint64_t value)
{
    std::array<char, 24> number {};
    out.append(number.data(), std::to_chars(number.data(), number.data() + number.size(), value).ptr);
}

bool is_time(std::int64_t value) noexcept
{
    return value >= 0 && std::cmp_less(value, number_limit);
}

// [[name, time], …], as canonical JSON writes it; false for a list § 27.3 does not have.
template <class Name, class View>
bool write_entries(String& out, const Vector<std::pair<Name, std::int64_t>>& list, View view)
{
    if (list.size() > offline_withdrawn_limit)
        return false;
    out.push_back('[');
    const Name* before = nullptr;
    for (const auto& [name, time] : list)
    {
        if (!is_time(time) || (before != nullptr && !(*before < name)))
            return false;
        out.append(before != nullptr ? R"(,[")" : R"([")");
        const auto text = view(name);
        out.append(text.data(), text.size());
        out.append("\",");
        append_number(out, static_cast<std::uint64_t>(time));
        out.push_back(']');
        before = &name;
    }
    out.push_back(']');
    return true;
}

} // namespace

Result<String> sign_permit(
    const Ed25519Seed& seed, std::string_view uid, const PermitClaims& claims, const Allocator& allocator)
{
    if (!detail::is_uuid(uid) || !is_base64url(claims.account(), 8, claims.account_text.size())
        || claims.count > offline_files_limit || !is_time(claims.exp) || !is_time(claims.iat))
        return fail(Category::usage, "a permit cannot state this (SPEC.md 27.1)");
    // These keys in this order and no space (§ 27.1)
    String payload(allocator);
    payload.append(R"({"account":")");
    payload.append(claims.account());
    payload.append(R"(","count":)");
    append_number(payload, claims.count);
    payload.append(R"(,"exp":)");
    append_number(payload, static_cast<std::uint64_t>(claims.exp));
    payload.append(R"(,"iat":)");
    append_number(payload, static_cast<std::uint64_t>(claims.iat));
    payload.append(R"(,"key":")");
    base64_encode(claims.key, payload);
    payload.append(R"(","purpose":")");
    payload.append(permit_purpose);
    payload.append(R"(","root":")");
    payload.append(hex_view(to_hex(claims.root)));
    payload.append(R"(","uid":")");
    payload.append(uid);
    payload.append(R"("})");
    return detail::sign_statement(seed, payload, allocator);
}

Result<String> sign_card(
    const Ed25519Seed& seed, std::string_view uid, const CardClaims& claims, const Allocator& allocator)
{
    if (!detail::is_uuid(uid) || !is_peer_uid(claims.peer_view()) || !is_time(claims.exp)
        || !is_time(claims.iat))
        return fail(Category::usage, "a card cannot state this (SPEC.md 27.5)");
    String payload(allocator);
    payload.append(R"({"exp":)");
    append_number(payload, static_cast<std::uint64_t>(claims.exp));
    payload.append(R"(,"iat":)");
    append_number(payload, static_cast<std::uint64_t>(claims.iat));
    payload.append(R"(,"peer":")");
    payload.append(claims.peer_view());
    payload.append(R"(","purpose":")");
    payload.append(card_purpose);
    payload.append(R"(","spki":")");
    payload.append(hex_view(to_hex(claims.spki)));
    payload.append(R"(","uid":")");
    payload.append(uid);
    payload.append(R"("})");
    return detail::sign_statement(seed, payload, allocator);
}

Result<String> sign_withdrawn(
    const Ed25519Seed& seed, std::string_view uid, const Withdrawn& what, const Allocator& allocator)
{
    // Its canonical JSON (§ 2.3), then the signature in it
    String out(allocator);
    out.append(R"({"files":)");
    const bool files = write_entries(out, what.files, [](const Digest& file) { return to_hex(file); });
    out.append(R"(,"iat":)");
    append_number(out, static_cast<std::uint64_t>(what.iat));
    out.append(R"(,"keys":)");
    const bool keys = write_entries(
        out, what.keys, [](const Withdrawn::Keyid& keyid) { return std::string_view(keyid); });
    if (!files || !keys || !is_time(what.iat) || !detail::is_uuid(uid))
        return fail(Category::usage, "a list of what was withdrawn cannot state this (SPEC.md 27.3)");
    out.append(R"(,"purpose":")");
    out.append(withdrawn_purpose);
    out.append(R"(","schema":)");
    append_number(out, known_schema);
    out.append(R"(,"uid":")");
    out.append(uid);
    out.append(R"("})");
    const SignatureBytes signature
        = ed25519_sign(seed, std::span(reinterpret_cast<const std::uint8_t*>(out.data()), out.size()));
    out.pop_back();
    out.append(R"(,"signature":")");
    base64_encode(signature, out);
    out.append(R"("})");
    return out;
}

namespace
{

Result<Withdrawn> withdrawn_of(const json::Value& root, const GrantKey& server, const Allocator& allocator)
{
    std::uint64_t schema = 0;
    const auto iat       = root.is_object() ? number_at(root, "iat") : std::nullopt;
    if (!is_schema(root, schema) || schema != known_schema || !iat
        || text_at(root, "purpose") != withdrawn_purpose || text_at(root, "uid") != server.uid
        || server.uid.empty())
        return refused("not what this server withdrew (SPEC.md 27.3)");
    SignatureBytes signature {};
    const auto bytes = signed_bytes(root, allocator);
    if (!bytes)
        return std::unexpected(bytes.error());
    if (!base64_decode(text_at(root, "signature"), signature)
        || !ed25519_verify(signature, server.key,
            std::span(reinterpret_cast<const std::uint8_t*>(bytes->data()), bytes->size())))
        return refused("what was withdrawn, signed by another key (SPEC.md 27.4)");
    Withdrawn out(allocator);
    out.iat          = *iat;
    const bool keys  = read_entries(root.find("keys"), out.keys,
         [](std::string_view name) -> std::optional<Withdrawn::Keyid>
         {
            Withdrawn::Keyid keyid {};
            if (!is_base64url(name, keyid.size(), keyid.size()))
                return std::nullopt;
            std::ranges::copy(name, keyid.begin());
            return keyid;
        });
    const bool files = read_entries(root.find("files"), out.files, sha256_of);
    if (!keys || !files)
        return refused("what was withdrawn, not of SPEC.md 27.3's form");
    return out;
}

// A client's side.

bool in_order(std::span<const Digest> files) noexcept
{
    return std::ranges::adjacent_find(files, [](const Digest& a, const Digest& b) { return !(a < b); })
        == files.end();
}

} // namespace

Result<PermitClaims> check_permit(std::string_view permit, std::span<const Digest> files,
    const GrantKey& server, const PublicKey& device, std::uint64_t lifetime, std::int64_t now) noexcept
{
    const auto claims = verify_permit(permit, server);
    if (!claims)
        return fail(Category::integrity, "the permit is not one that this server signed");
    if (claims->key != device)
        return fail(Category::integrity, "the permit is bound to another key");
    if (now >= claims->exp || claims->exp < claims->iat
        || std::cmp_greater(claims->exp - claims->iat, lifetime))
        return fail(Category::integrity, "the permit is past its end, or longer than offline.lifetime");
    if (files.size() > offline_files_limit || !in_order(files))
        return fail(Category::integrity, "the list is not of SHA-256, each once, in order");
    if (files.size() != claims->count || !same_digest(files_root(files), claims->root))
        return fail(Category::integrity, "the list is not the permit's");
    return *claims;
}

bool KeptPermit::lists(const Digest& sha256) const noexcept
{
    return std::ranges::binary_search(files, sha256);
}

void KeptPermit::write(String& out) const
{
    const Allocator allocator = out.get_allocator();
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("uid");
    w.string(uid);
    w.key("key");
    String text(allocator);
    base64_encode(key, text);
    w.string(text);
    w.key("permit");
    w.string(permit);
    w.key("files");
    w.begin_array();
    for (const Digest& file : files)
        w.string(hex_view(to_hex(file)));
    w.end_array();
    w.key("mirrors");
    w.begin_array();
    for (const OfflineMirror& mirror : mirrors)
    {
        w.begin_object();
        w.key("url");
        w.string(mirror.url);
        if (mirror.spki)
        {
            w.key("spki");
            w.string(hex_view(to_hex(*mirror.spki)));
        }
        w.end_object();
    }
    w.end_array();
    w.key("peers");
    w.boolean(peers);
    w.key("asked");
    w.number(asked);
    w.end_object();
}

namespace detail
{

bool read_permit_files(const json::Value* list, Vector<Digest>& out)
{
    if (list == nullptr || !list->is_array() || list->items().size() > offline_files_limit)
        return false;
    out.clear();
    out.reserve(list->items().size());
    for (const json::Value& item : list->items())
    {
        const auto file = item.is_string() ? sha256_of(item.text()) : std::nullopt;
        if (!file)
            return false;
        out.push_back(*file);
    }
    return true;
}

std::string_view permit_mirror_url(std::string_view url) noexcept
{
    const auto parts = split_url(url);
    if (!parts || parts->scheme != "https" || url.find_first_of("?#@ ") != std::string_view::npos)
        return {};
    while (url.ends_with('/'))
        url.remove_suffix(1);
    return url;
}

void read_permit_mirrors(const json::Value* list, Vector<OfflineMirror>& out)
{
    out.clear();
    if (list == nullptr || !list->is_array())
        return;
    const auto items = list->items();
    for (const json::Value& item : items.first(std::min(items.size(), offline_mirrors_limit)))
    {
        if (!item.is_object())
            continue;
        const std::string_view url = permit_mirror_url(text_at(item, "url"));
        if (url.empty())
            continue;
        // One with a wrong fingerprint is skipped, never read as one without
        const json::Value* spki = item.find("spki");
        const auto digest = spki != nullptr && spki->is_string() ? sha256_of(spki->text()) : std::nullopt;
        if (spki != nullptr && !digest)
            continue;
        OfflineMirror& mirror = out.emplace_back();
        mirror.url            = url;
        mirror.spki           = digest;
    }
}

} // namespace detail

Result<KeptPermit> KeptPermit::read(std::string_view text, const DecodeOptions& options)
{
    const auto document = json::parse(text, options.limits, options.memory);
    if (!document)
        return std::unexpected(document.error());
    const json::Value& root = document->root();
    std::uint64_t schema    = 0;
    KeptPermit out { Allocator(options.memory) };
    if (!is_schema(root, schema) || schema != known_schema || !base64_decode(text_at(root, "key"), out.key))
        return refused("not a permit that this library kept");
    out.uid           = text_at(root, "uid");
    out.permit        = text_at(root, "permit");
    const auto claims = verify_permit(out.permit, out.server());
    if (!claims)
        return std::unexpected(claims.error());
    if (!detail::read_permit_files(root.find("files"), out.files) || !in_order(out.files)
        || out.files.size() != claims->count || !same_digest(files_root(out.files), claims->root))
        return refused("a permit kept with another list than its own");
    out.claims = *claims;
    detail::read_permit_mirrors(root.find("mirrors"), out.mirrors);
    out.peers = true_at(root, "peers");
    out.asked = number_at(root, "asked").value_or(0);
    return out;
}

bool vouched_for(std::string_view card, const GrantKey& server, std::string_view peer,
    const std::optional<Digest>& presented, std::int64_t now) noexcept
{
    if (!presented || peer.empty())
        return false;
    const auto claims = verify_card(card, server);
    return claims && claims->exp >= now && claims->peer_view() == peer
        && same_digest(claims->spki, *presented);
}

WithoutServer without_server(std::optional<std::uint16_t> status, std::string_view code) noexcept
{
    if (status == 401 || (status == 403 && code == "account_frozen"))
        return WithoutServer::erase;
    return !status || (*status >= 500 && code != "queued") ? WithoutServer::permit : WithoutServer::server;
}

bool offline_erases(const Error& error) noexcept
{
    return error.status() != 0 && without_server(error.status(), error.code_text()) == WithoutServer::erase;
}

AfterHolder after_holder(std::optional<std::uint16_t> status, std::int64_t signed_at,
    std::optional<std::int64_t> date, bool again) noexcept
{
    if (status == 200 || status == 206)
        return AfterHolder::keep;
    if (status != 403 || again || !date || *date <= 0) // a signature's time is after 1970
        return AfterHolder::next;
    const std::int64_t late = *date > signed_at ? *date - signed_at : signed_at - *date;
    return late > offline_skew ? AfterHolder::sign : AfterHolder::next;
}

// A holder's side.

namespace
{

char lower(char c) noexcept
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
}

} // namespace

OfflineHolder::OfflineHolder(const OfflineHolderOptions& options, OfflineHome& home, Clock& clock)
    : allocator_(options.decode.memory)
    , decode_(options.decode)
    , uid_(options.server.uid, allocator_)
    , key_(options.server.key)
    , spki_(options.spki)
    , everyone_(options.everyone)
    , account_(options.account, allocator_)
    , hosts_(allocator_)
    , home_(&home)
    , clock_(&clock)
    , card_(allocator_)
    , document_(allocator_)
    , seen_(allocator_)
{
    for (const std::string_view host : options.hosts)
        std::ranges::transform(host, std::back_inserter(hosts_.emplace_back()), lower);
    if (options.kept.empty())
        return;
    const auto document = json::parse(options.kept, decode_.limits, decode_.memory);
    if (!document)
        return;
    const json::Value& root = document->root();
    std::uint64_t schema    = 0;
    if (!is_schema(root, schema) || schema != known_schema)
    {
        keeps_ = schema <= known_schema;
        return;
    }
    PublicKey key {};
    if (text_at(root, "uid") != uid_ || !base64_decode(text_at(root, "key"), key) || key != key_)
        return; // another server's, or another key: nothing of it counts
    given_                  = number_at(root, "time").value_or(0);
    refused_                = true_at(root, "refused");
    card_                   = text_at(root, "card");
    const json::Value* list = root.find("withdrawn");
    if (list == nullptr)
        return;
    if (auto read = withdrawn_of(*list, { .uid = uid_, .key = key_ }, allocator_);
        read && write_canonical_json(*list, document_, allocator_))
    {
        given_ = std::max(given_, read->iat);
        withdrawn_.emplace(std::move(*read));
    }
}

// The list is kept as it came: its signature is checked again when it is read.
String OfflineHolder::kept() const
{
    const std::scoped_lock lock(mutex_);
    String out(allocator_);
    if (!keeps_)
        return out;
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("uid");
    w.string(uid_);
    w.key("key");
    String key(allocator_);
    base64_encode(key_, key);
    w.string(key);
    w.key("time");
    w.number(given_);
    w.key("refused");
    w.boolean(refused_);
    if (!card_.empty())
    {
        w.key("card");
        w.string(card_);
    }
    if (withdrawn_)
    {
        w.key("withdrawn");
        w.raw(document_);
    }
    w.end_object();
    return out;
}

OfflineHolder::Moment OfflineHolder::moment() const
{
    return { .steady = elapsed(), .wall = clock_->unix_seconds() };
}

bool OfflineHolder::due(const std::optional<Moment>& since) const
{
    if (!since)
        return true;
    const Moment now       = moment();
    const std::int64_t gap = now.wall - since->wall;
    return now.steady - since->steady >= offline_ask_every || gap < 0 || gap >= offline_ask_every.count();
}

void OfflineHolder::learn(const WithdrawnAnswer& answer)
{
    const std::scoped_lock lock(mutex_);
    given_ = std::max(given_, answer.date.value_or(0)); // of any answer (L-27.4-2)
    if (answer.status == 200)
    {
        auto read = read_withdrawn(answer.body, { .uid = uid_, .key = key_ }, decode_);
        refused_  = !read; // it no longer signs with the key that this holder knows
        if (!read)
            return;
        given_ = std::max(given_, read->iat);
        if (!withdrawn_ || read->iat >= withdrawn_->iat) // never an older one (L-27.4-6)
        {
            withdrawn_.emplace(std::move(*read));
            document_ = answer.body;
        }
    }
    else if (answer.status && *answer.status < 500 && *answer.status != 408 && *answer.status != 429)
        refused_ = true;
}

// Called with `asking_` held.
void OfflineHolder::ask()
{
    const Moment began = moment();
    {
        const std::scoped_lock lock(mutex_);
        began_ = began;
    }
    learn(home_->ask_withdrawn());
    const Moment ended = moment();
    bool keeps         = false;
    {
        const std::scoped_lock lock(mutex_);
        ended_ = ended;
        keeps  = keeps_;
    }
    if (keeps)
        home_->keep(kept());
}

bool OfflineHolder::serves() const
{
    const std::scoped_lock lock(mutex_);
    return enabled_ && withdrawn_ && !refused_;
}

bool OfflineHolder::follow()
{
    if (const std::unique_lock asking(asking_, std::try_to_lock); asking && due(began_))
        ask();
    return serves();
}

std::int64_t OfflineHolder::now() const
{
    const std::int64_t clock = clock_->unix_seconds();
    const std::scoped_lock lock(mutex_);
    return std::max(clock, given_);
}

bool OfflineHolder::fronted(std::string_view host) const noexcept
{
    return std::ranges::any_of(
        hosts_, [&](const String& one) { return std::ranges::equal(one, host, {}, {}, lower); });
}

void OfflineHolder::set_card(std::string_view card)
{
    const std::scoped_lock lock(mutex_);
    card_ = card;
}

String OfflineHolder::card(const Allocator& allocator) const
{
    const std::scoped_lock lock(mutex_);
    return String(enabled_ ? std::string_view(card_) : std::string_view {}, allocator);
}

void OfflineHolder::set_enabled(bool enabled)
{
    const std::scoped_lock lock(mutex_);
    enabled_ = enabled;
}

OfflineRefusal OfflineHolder::take_nonce(std::string_view keyid, std::string_view nonce)
{
    Sha256 hash;
    hash.update(keyid);
    const Digest of_key  = Sha256(hash).finish();
    std::uint64_t device = 0;
    std::memcpy(&device, of_key.data(), sizeof device);
    hash.update(".");
    hash.update(nonce);
    const Digest seen = hash.finish();
    const Time at     = elapsed();
    const std::scoped_lock lock(mutex_);
    const auto kept = std::ranges::find_if(seen_, [&](const Seen& one) { return at - one.at < nonce_time; });
    seen_.erase(seen_.begin(), kept);
    if (std::ranges::find(seen_, seen, &Seen::nonce) != seen_.end())
        return OfflineRefusal::signature;
    if (seen_.size() >= nonces_limit
        || std::cmp_greater_equal(std::ranges::count(seen_, device, &Seen::device), nonces_limit / 4))
        return OfflineRefusal::busy;
    seen_.push_back({ .nonce = seen, .device = device, .at = at });
    return OfflineRefusal::none;
}

OfflineRefusal OfflineHolder::check(const HolderRequest& request)
{
    std::optional<Moment> ended;
    {
        const std::scoped_lock lock(mutex_);
        if (!enabled_)
            return OfflineRefusal::server;
        ended = ended_;
    }
    if (due(ended))
    {
        // The answer of a question under way, or one of its own (L-27.4-5)
        const std::scoped_lock asking(asking_);
        if (due(began_))
            ask();
    }
    if (!serves())
        return OfflineRefusal::server;
    const auto url = split_url(request.url);
    if (!url || (url->scheme != "https" && !is_loopback_host(url->host)))
        return OfflineRefusal::plain;
    const std::int64_t time = now();
    const auto permit       = verify_permit(request.permit, { .uid = uid_, .key = key_ });
    if (!permit || permit->exp < time)
        return OfflineRefusal::permit;
    if (!everyone_ && (account_.empty() || permit->account() != account_))
        return OfflineRefusal::account;
    // Made for another holder, which sent it on (L-27.4-11)
    const auto uri = target_uri(request.url, allocator_);
    if (!uri)
        return OfflineRefusal::plain;
    const auto named = split_url(*uri);
    // `none` says nothing of a certificate: enough in clear alone, on this device
    const bool mine
        = spki_ ? sha256_of(request.holder) == spki_ : request.holder == "none" && url->scheme != "https";
    if (!mine
        && (!named
            || std::ranges::find(
                   hosts_, named->authority, [](const String& host) { return std::string_view(host); })
                == hosts_.end()))
        return OfflineRefusal::holder;
    if (!proof_leads(request.proof, request.sha256, permit->count, permit->root))
        return OfflineRefusal::proof;
    {
        const std::scoped_lock lock(mutex_);
        if (!withdrawn_ || refused_ || withdrawn_->ends(*permit, request.sha256))
            return OfflineRefusal::withdrawn;
    }
    SignatureCheck check;
    check.method          = request.method;
    check.target_uri      = *uri;
    check.permit          = request.permit;
    check.proof           = request.proof;
    check.holder          = request.holder;
    check.signature_input = request.signature_input;
    check.signature       = request.signature;
    check.key             = permit->key;
    check.now             = time;
    check.skew            = static_cast<std::uint32_t>(offline_skew);
    const auto verdict    = check_signature(check);
    if (verdict.code != Code::none)
        return OfflineRefusal::signature;
    // Last: a nonce is kept for a request that may be served alone
    return take_nonce(verdict.keyid, verdict.nonce);
}

} // namespace lantern
