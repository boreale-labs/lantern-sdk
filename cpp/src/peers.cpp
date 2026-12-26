// SPEC.md § 19: what a client checks of a mirror or a peer, grants, peers'
// discovery replies, and a peer's side.
#include <lantern/peers.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <system_error>

#include <lantern/byte_range.hpp>
#include <lantern/digest.hpp>
#include <lantern/discovery.hpp>
#include <lantern/encoding.hpp>
#include <lantern/json.hpp>
#include <lantern/offline.hpp>

#include "statement_internal.hpp"

namespace lantern
{

using detail::base64url_decode;
using detail::canonical_number;
using detail::hex_digits;
using detail::is_uuid;
using detail::take;

namespace
{

constexpr std::string_view purpose = "lantern-grant-1";

// Four decimal parts of 0 to 255, without leading zeros: an IPv4 address.
std::optional<std::array<unsigned, 4>> ipv4(std::string_view host) noexcept
{
    std::array<unsigned, 4> parts {};
    std::size_t start = 0;
    for (std::size_t i = 0; i < 4; ++i)
    {
        const std::size_t end = i == 3 ? host.size() : host.find('.', start);
        if (end == std::string_view::npos)
            return std::nullopt;
        const std::string_view part = host.substr(start, end - start);
        unsigned value              = 0;
        const auto result           = std::from_chars(part.data(), part.data() + part.size(), value);
        if (part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0')
            || result.ec != std::errc {} || result.ptr != part.data() + part.size() || value > 255)
            return std::nullopt;
        parts[i] = value;
        start    = end + 1;
    }
    return parts;
}

// The first 16 bits of an IPv6 address, written as one (a zone allowed).
std::optional<unsigned> ipv6_first(std::string_view host) noexcept
{
    const std::string_view address = host.substr(0, host.find('%'));
    if (!address.contains(':') || address.size() > 45
        || !std::ranges::all_of(
            address, [](char c) { return c == ':' || c == '.' || hex_digits({ &c, 1 }); }))
        return std::nullopt;
    const std::string_view first = address.substr(0, address.find(':'));
    if (first.empty() || first.size() > 4)
        return std::nullopt;
    unsigned value    = 0;
    const auto result = std::from_chars(first.data(), first.data() + first.size(), value, 16);
    if (result.ec != std::errc {} || result.ptr != first.data() + first.size())
        return std::nullopt;
    return value;
}

// Whether `host` has the form of an IPv6 address (a zone allowed): what is
// told from a name, not a full check of its groups.
bool ipv6_form(std::string_view host) noexcept
{
    const std::string_view address = host.substr(0, host.find('%'));
    return address.contains(':') && address.size() <= 45
        && std::ranges::all_of(address, [](char c) { return c == ':' || c == '.' || hex_digits({ &c, 1 }); });
}

// 169.254.0.0/16 (RFC 3927).
bool link_ipv4(std::string_view host) noexcept
{
    const auto v4 = ipv4(host);
    return v4 && (*v4)[0] == 169 && (*v4)[1] == 254;
}

Error refused(std::string_view why)
{
    return Error::make(Category::refused, why);
}

} // namespace

bool is_private_host(std::string_view host) noexcept
{
    if (const auto v4 = ipv4(host))
    {
        const auto& p = *v4;
        return p[0] == 10 || (p[0] == 172 && p[1] >= 16 && p[1] <= 31) || (p[0] == 192 && p[1] == 168);
    }
    if (const auto first = ipv6_first(host))
        return (*first & 0xFE00U) == 0xFC00U || (*first & 0xFFC0U) == 0xFE80U;
    return false;
}

bool is_link_host(std::string_view host) noexcept
{
    if (link_ipv4(host))
        return true;
    // A socket bound to "::" shows an IPv4 caller as ::ffff:a.b.c.d
    constexpr std::string_view mapped = "::ffff:";
    return host.size() > mapped.size()
        && std::ranges::equal(host.substr(0, mapped.size()), mapped,
            [](char a, char b) { return (a >= 'A' && a <= 'F' ? static_cast<char>(a + 32) : a) == b; })
        && link_ipv4(host.substr(mapped.size()));
}

std::optional<PeerAddress> peer_address(std::string_view host) noexcept
{
    if (is_loopback_host(host))
        return PeerAddress::loopback;
    if (is_private_host(host))
        return PeerAddress::private_network;
    if (is_link_host(host))
        return PeerAddress::link;
    if (ipv4(host) || ipv6_form(host))
        return PeerAddress::elsewhere;
    return std::nullopt;
}

std::string_view peer_address_name(PeerAddress address) noexcept
{
    switch (address)
    {
        case PeerAddress::loopback:
            return "loopback";
        case PeerAddress::private_network:
            return "private";
        case PeerAddress::link:
            return "link";
        case PeerAddress::elsewhere:
            break;
    }
    return "elsewhere";
}

PeerOverLink peer_over_link(std::string_view address, bool tls) noexcept
{
    // L-19.8-2: plain HTTP is not spoken on a link between two devices
    return is_link_host(address) && !tls ? PeerOverLink::refuse : PeerOverLink::states;
}

bool near_peer(std::string_view address, bool tls, bool link) noexcept
{
    return is_private_host(address) || is_loopback_host(address) || (link && tls && is_link_host(address));
}

Result<void> check_untrusted_scheme(const UrlParts& url) noexcept
{
    if (url.scheme == "https")
        return {};
    if (url.scheme == "http" && (is_private_host(url.host) || is_loopback_host(url.host)))
        return {};
    return fail(
        Category::refused, "plain HTTP to a mirror or a peer only on a private network (SPEC.md 19.2)");
}

Result<PublicKey> grant_key_of(const Handshake& handshake) noexcept
{
    PublicKey key {};
    if (!handshake.peers || !base64_decode(handshake.peers->key, key))
        return fail(Category::unsupported, "the server gives no grant key (peers.key, SPEC.md 19.3)");
    return key;
}

Result<String> make_grant(const Ed25519Seed& seed, std::string_view uid, const Digest& sha256,
    std::uint64_t size, std::int64_t exp, const Allocator& allocator)
{
    if (!is_uuid(uid))
        return fail(Category::usage, "a grant names its server by its uid (SPEC.md 19.3)");
    // These keys in this order and no space (§ 19.3)
    String payload(allocator);
    payload.append(R"({"exp":)");
    std::array<char, 24> number {};
    auto* end = std::to_chars(number.data(), number.data() + number.size(), exp).ptr;
    payload.append(number.data(), end);
    payload.append(R"(,"purpose":")");
    payload.append(purpose);
    payload.append(R"(","sha256":")");
    const auto hex = to_hex(sha256);
    payload.append(hex.data(), hex.size());
    payload.append(R"(","size":)");
    end = std::to_chars(number.data(), number.data() + number.size(), size).ptr;
    payload.append(number.data(), end);
    payload.append(R"(,"uid":")");
    payload.append(uid);
    payload.append(R"("})");
    return detail::sign_statement(seed, payload, allocator);
}

Result<GrantClaims> verify_grant(std::string_view grant, const Digest& sha256, std::int64_t now,
    std::span<const GrantKey> servers) noexcept
{
    const std::size_t dot = grant.find('.');
    if (grant.size() > max_grant || dot == std::string_view::npos || dot == 0
        || !is_base64url(grant.substr(0, dot), 1, max_grant) || !is_base64url(grant.substr(dot + 1), 86, 86))
        return std::unexpected(refused("not a grant (SPEC.md 19.3)"));
    // The payload and the signature, decoded
    std::array<std::uint8_t, max_grant> payload_bytes {};
    std::array<char, max_grant> text {};
    const auto size = base64url_decode(grant.substr(0, dot), payload_bytes);
    if (!size)
        return std::unexpected(refused("not a grant (SPEC.md 19.3)"));
    SignatureBytes signature {};
    if (base64url_decode(grant.substr(dot + 1), signature) != signature.size())
        return std::unexpected(refused("a grant's signature is not 64 bytes"));
    std::copy_n(reinterpret_cast<const char*>(payload_bytes.data()), *size, text.begin());
    const std::string_view payload(text.data(), *size);

    // The canonical form, and nothing else: these keys, in this order, no space
    GrantClaims claims;
    std::string_view rest = payload;
    if (!take(rest, R"({"exp":)"))
        return std::unexpected(refused("a grant's payload not of SPEC.md 19.3's form"));
    const bool negative = take(rest, "-");
    std::size_t digits  = rest.find(',');
    const auto exp      = canonical_number(rest.substr(0, digits));
    if (digits == std::string_view::npos || !exp || *exp > static_cast<std::uint64_t>(INT64_MAX)
        || (negative && *exp == 0))
        return std::unexpected(refused("a grant's exp is not a whole number"));
    claims.exp = negative ? -static_cast<std::int64_t>(*exp) : static_cast<std::int64_t>(*exp);
    rest.remove_prefix(digits);
    if (!take(rest, R"(,"purpose":")") || !take(rest, purpose) || !take(rest, R"(","sha256":")"))
        return std::unexpected(refused("a grant of another purpose (SPEC.md 19.3)"));
    const auto file = digest_from_hex(rest.substr(0, 64));
    if (!file)
        return std::unexpected(refused("a grant's sha256 is not 64 hex digits"));
    claims.sha256 = *file;
    rest.remove_prefix(64);
    if (!take(rest, R"(","size":)"))
        return std::unexpected(refused("a grant's payload not of SPEC.md 19.3's form"));
    digits           = rest.find(',');
    const auto bytes = canonical_number(rest.substr(0, digits));
    if (digits == std::string_view::npos || !bytes)
        return std::unexpected(refused("a grant's size is not a whole number"));
    claims.size = *bytes;
    rest.remove_prefix(digits);
    if (!take(rest, R"(,"uid":")") || rest.size() != 36 + 2 || !rest.ends_with(R"("})")
        || !is_uuid(rest.substr(0, 36)))
        return std::unexpected(refused("a grant's uid is not a server's"));
    std::copy_n(rest.begin(), 36, claims.uid.begin());

    // The server it names, among those the peer paired with
    const auto server
        = std::ranges::find_if(servers, [&](const GrantKey& key) { return key.uid == claims.uid_view(); });
    if (server == servers.end())
        return std::unexpected(refused("a grant of a server this peer did not pair with (SPEC.md 19.4)"));
    if (!ed25519_verify(signature, server->key, std::span(payload_bytes.data(), *size)))
        return std::unexpected(refused("a grant whose signature does not verify (SPEC.md 19.3)"));
    if (claims.exp < now)
        return std::unexpected(refused("an expired grant (SPEC.md 19.4)"));
    if (!same_digest(claims.sha256, sha256))
        return std::unexpected(refused("a grant for another file (SPEC.md 19.4)"));
    return claims;
}

Read<PeerReply> read_peer_datagram(std::span<const std::byte> datagram, const DecodeOptions& options)
{
    if (datagram.size() > max_discovery_datagram)
        return fail(Category::limit, "a discovery datagram above 1200 bytes (SPEC.md 4.1)");
    const std::string_view text(reinterpret_cast<const char*>(datagram.data()), datagram.size());
    DecodeOptions bounded       = options;
    bounded.limits.max_document = std::min(bounded.limits.max_document, max_discovery_datagram);
    auto read                   = read_peer_reply(text, bounded);
    if (!read || !*read)
        return read;
    const PeerReply& reply = **read;
    if (reply.lantern != "peer")
        return fail(Category::invalid_response, "a datagram that is not a peer's reply (SPEC.md 19.5)");
    if (reply.port == 0 || reply.port > 65535 || reply.slots == 0 || reply.slots > 8)
        return fail(Category::invalid_response, "a peer's reply not of SPEC.md 19.5's form");
    if (reply.base.empty() || reply.base.front() != '/' || reply.base.starts_with("//")
        || reply.base.back() == '/' || reply.base.find_first_of("?#") != String::npos
        || reply.base.size() > 256)
        return fail(Category::invalid_response, "a peer's base that is not a path");
    // L-19.5-3: only a peer that speaks HTTPS gives a fingerprint. One that
    // speaks HTTPS and gives none is an older peer, which § 19.6 asks about
    if (reply.spki && !reply.tls)
        return fail(Category::invalid_response, "a peer over plain HTTP that gives a spki (SPEC.md 19.5)");
    if (reply.servers.empty() || reply.servers.size() > 16
        || !std::ranges::all_of(reply.servers, [](const String& uid) { return is_uuid(uid); }))
        return fail(Category::invalid_response, "a peer's servers are 1 to 16 uids (SPEC.md 19.5)");
    // L-19.5-5: a uid that is not a UUID in lower case is no uid: the peer is one the client cannot
    // identify (it is no pin's), not a reply to drop
    if (!is_peer_uid(reply.uid))
        (**read).uid.clear();
    return read;
}

bool is_peer_uid(std::string_view uid) noexcept
{
    const auto lower_hex = [](std::string_view part)
    {
        return std::ranges::all_of(
            part, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
    };
    return uid.size() == 36 && uid[8] == '-' && uid[13] == '-' && uid[18] == '-' && uid[23] == '-'
        && lower_hex(uid.substr(0, 8)) && lower_hex(uid.substr(9, 4)) && lower_hex(uid.substr(14, 4))
        && lower_hex(uid.substr(19, 4)) && lower_hex(uid.substr(24));
}

std::string_view peer_identity(std::optional<std::string_view> txt, std::string_view reply) noexcept
{
    if (!txt)
        return is_peer_uid(reply) ? reply : std::string_view {};
    if (!is_peer_uid(*txt))
        return {};
    return reply.empty() || reply == *txt ? *txt : std::string_view {};
}

Result<String> peer_reply_text(const PeerAnnouncement& peer, const Allocator& allocator)
{
    if (!is_peer_uid(peer.uid) || peer.name.empty() || peer.port == 0 || peer.slots == 0 || peer.slots > 8
        || peer.base.empty() || peer.base.front() != '/' || peer.base.starts_with("//")
        || peer.base.back() == '/' || peer.base.find_first_of("?# ") != std::string_view::npos
        || peer.servers.empty() || peer.servers.size() > 16
        || !std::ranges::all_of(peer.servers, [](std::string_view uid) { return is_uuid(uid); }))
        return fail(Category::usage, "a peer's announcement not of SPEC.md 19.5's form");
    // L-19.5-3: a peer that speaks HTTPS gives `spki`, one that speaks plain HTTP gives none
    if (peer.tls != peer.spki.has_value())
        return fail(
            Category::usage, "a peer gives its spki when it speaks HTTPS, and only then (SPEC.md 19.5)");
    String out(allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("lantern");
    w.string("peer");
    w.key("uid");
    w.string(peer.uid);
    w.key("name");
    w.string(peer.name);
    w.key("port");
    w.number(static_cast<std::uint64_t>(peer.port));
    w.key("base");
    w.string(peer.base);
    w.key("tls");
    w.boolean(peer.tls);
    if (peer.spki)
    {
        const auto hex = to_hex(*peer.spki);
        w.key("spki");
        w.string(std::string_view(hex.data(), hex.size()));
    }
    w.key("slots");
    w.number(static_cast<std::uint64_t>(peer.slots));
    w.key("servers");
    w.begin_array();
    for (const std::string_view uid : peer.servers)
        w.string(uid);
    w.end_array();
    w.end_object();
    if (out.size() > max_discovery_datagram)
        return fail(Category::limit, "a peer's reply above 1200 bytes (SPEC.md 4.1)");
    return out;
}

Result<Vector<String>> peer_txt(const PeerAnnouncement& peer, const Allocator& allocator)
{
    // L-19.5-3: `spki` with `tls=1`, and only then
    if (peer.tls != peer.spki.has_value())
        return fail(
            Category::usage, "a peer gives its spki when it speaks HTTPS, and only then (SPEC.md 19.5)");
    // L-19.5-4: the peer's own uid, the one of its reply
    if (!is_peer_uid(peer.uid))
        return fail(Category::usage, "a peer gives its own uid, a UUID in lower case (SPEC.md 19.5)");
    Vector<String> out(allocator);
    const auto add
        = [&](std::string_view key, std::string_view value) { out.emplace_back(key).append(value); };
    add("uid=", peer.uid);
    add("servers=", {});
    for (const std::string_view server : peer.servers)
    {
        if (!out.back().ends_with('='))
            out.back().push_back(',');
        out.back().append(server);
    }
    add("path=", peer.base);
    add("v=", "1");
    add("tls=", peer.tls ? "1" : "0");
    if (peer.spki)
    {
        const auto hex = to_hex(*peer.spki);
        add("spki=", { hex.data(), hex.size() });
    }
    if (std::ranges::any_of(out, [](const String& pair) { return pair.size() > 255; }))
        return fail(Category::usage, "a TXT pair of 1 to 255 bytes");
    return out;
}

bool peer_serves(const PeerReply& reply, std::string_view uid) noexcept
{
    return std::ranges::any_of(reply.servers, [&](const String& server) { return server == uid; });
}

Result<String> peer_blob_url(const PeerEndpoint& peer, const Digest& sha256, Allocator allocator, bool link)
{
    if (peer.base.empty() || peer.base.front() != '/'
        || peer.base.find_first_of("?# ") != std::string_view::npos || peer.port == 0)
        return fail(Category::usage, "a peer is an address, a port and a base path");
    auto origin = discovered_origin(peer.host, peer.port, allocator);
    if (!origin)
        return std::unexpected(origin.error());
    if (!peer.tls)
        origin->replace(0, 5, "http"); // "https" -> "http"
    String url(*origin, allocator);
    url.append(peer.base);
    url.append("/v1/blobs/sha256/");
    const auto hex = to_hex(sha256);
    url.append(hex.data(), hex.size());
    const auto parts = split_url(url);
    if (!parts)
        return std::unexpected(parts.error());
    // L-19.8-2: a grant never goes in the clear over a link between two devices
    if (peer_over_link(parts->host, peer.tls) == PeerOverLink::refuse)
        return fail(
            Category::refused, "plain HTTP is not spoken on a link between two devices (SPEC.md 19.8)");
    // A peer is on the LAN (SPEC.md 19.5): a grant goes to no name and no public address, `tls=1` or not;
    // to a link's peer only while the app says that its user opened or joined one (L-19.8-3)
    if (!near_peer(parts->host, peer.tls, link))
        return fail(Category::refused, "a peer is at an address of a private network (SPEC.md 19.5)");
    // L-19.4-6: a grant goes over plain HTTP to a private network only
    if (auto scheme = check_untrusted_scheme(*parts); !scheme)
        return std::unexpected(scheme.error());
    return url;
}

// The peer's side.

namespace
{

constexpr std::string_view problem_403
    = R"({"schema":1,"type":"https://lantern.boreale.dev/errors/forbidden","title":"Forbidden","status":403,"code":"forbidden","detail":"A grant of a server this peer paired with, for this file, not expired (SPEC.md 19.4).","language":"en"})";
// L-19.8-1: to a request that came over plain HTTP from a link between two devices
constexpr std::string_view problem_link
    = R"({"schema":1,"type":"https://lantern.boreale.dev/errors/forbidden","title":"Forbidden","status":403,"code":"forbidden","detail":"A peer speaks HTTPS on a link between two devices.","language":"en"})";
constexpr std::string_view problem_404
    = R"({"schema":1,"type":"https://lantern.boreale.dev/errors/not-found","title":"Not found","status":404,"code":"not_found","detail":"This peer does not hold that file.","language":"en"})";
constexpr std::string_view problem_405
    = R"({"schema":1,"type":"https://lantern.boreale.dev/errors/bad-request","title":"Method not allowed","status":405,"code":"bad_request","detail":"A peer answers GET and HEAD.","language":"en"})";
constexpr std::string_view problem_416
    = R"({"schema":1,"type":"https://lantern.boreale.dev/errors/bad-request","title":"Range not satisfiable","status":416,"code":"bad_request","language":"en"})";
constexpr std::string_view problem_429
    = R"({"schema":1,"type":"https://lantern.boreale.dev/errors/slow-down","title":"Slow down","status":429,"code":"slow_down","detail":"Too many requests or downloads at once.","language":"en"})";

// The same whatever is wrong with a permit (L-27.4-8)
constexpr std::string_view problem_permit
    = R"({"schema":1,"type":"https://lantern.boreale.dev/errors/forbidden","title":"Forbidden","status":403,"code":"forbidden","detail":"A permit of this holder's server that lists this file, with its proof, signed by its device for this holder (SPEC.md 27.4).","language":"en"})";
constexpr std::string_view problem_index
    = R"({"schema":1,"type":"https://lantern.boreale.dev/errors/not-found","title":"Not found","status":404,"code":"not_found","detail":"This peer has no chunk index of that file.","language":"en"})";
constexpr std::string_view problem_card
    = R"({"schema":1,"type":"https://lantern.boreale.dev/errors/not-found","title":"Not found","status":404,"code":"not_found","detail":"This peer has no card of that server.","language":"en"})";

PeerAnswer problem(std::uint16_t status, std::string_view body, std::uint32_t retry_after = 0)
{
    PeerAnswer answer;
    answer.status      = status;
    answer.body        = body;
    answer.retry_after = retry_after;
    return answer;
}

// "Fri, 25 Dec 2026 08:00:00 GMT" (RFC 9110 § 5.6.7), put where `text` puts it.
template <typename Text> std::string_view http_date(const Text& text, std::int64_t time)
{
    using namespace std::chrono;
    const sys_seconds at { seconds(time) };
    const auto day = floor<days>(at);
    const year_month_day date(day);
    const hh_mm_ss clock(at - day);
    constexpr std::string_view names  = "SunMonTueWedThuFriSat";
    constexpr std::string_view months = "JanFebMarAprMayJunJulAugSepOctNovDec";
    std::array<char, 29> out {};
    std::ranges::copy(std::string_view("Xxx, 00 Xxx 0000 00:00:00 GMT"), out.begin());
    const auto put = [&out](std::size_t to, std::string_view what)
    { std::ranges::copy(what, out.begin() + static_cast<std::ptrdiff_t>(to)); };
    const auto digits = [&out](std::size_t to, std::size_t width, std::int64_t value)
    {
        for (std::size_t i = width; i-- > 0; value /= 10)
            out[to + i] = static_cast<char>('0' + (value % 10));
    };
    put(0, names.substr(std::size_t { weekday(day).c_encoding() } * 3, 3));
    digits(5, 2, unsigned { date.day() });
    put(8, months.substr((std::size_t { unsigned { date.month() } } - 1) * 3, 3));
    digits(12, 4, int { date.year() });
    digits(17, 2, clock.hours().count());
    digits(20, 2, clock.minutes().count());
    digits(23, 2, clock.seconds().count());
    return text(std::string_view(out.data(), out.size()));
}

std::size_t write_number(std::span<char> out, std::uint64_t value) noexcept
{
    const auto result = std::to_chars(out.data(), out.data() + out.size(), value);
    return static_cast<std::size_t>(result.ptr - out.data());
}

} // namespace

std::span<const Header> PeerAnswer::headers() noexcept
{
    std::size_t count = 0;
    std::size_t used  = 0;
    const auto text   = [&](std::string_view part) -> std::string_view
    {
        const std::size_t take = std::min(part.size(), text_.size() - used);
        std::copy_n(part.data(), take, text_.begin() + static_cast<std::ptrdiff_t>(used));
        const std::string_view out(text_.data() + used, take);
        used += take;
        return out;
    };
    const auto number = [&](std::uint64_t value) -> std::string_view
    {
        const std::size_t written = write_number(std::span(text_).subspan(used), value);
        const std::string_view out(text_.data() + used, written);
        used += written;
        return out;
    };
    const bool file = status == 200 || status == 206 || (status == 416 && size != 0);
    if (date)
        headers_[count++] = { "Date", http_date(text, *date) };
    if (!document.empty() || (index && status == 200))
    {
        headers_[count++] = { "Content-Type", "application/json" };
        headers_[count++] = { "Content-Length", number(document.empty() ? length : document.size()) };
        headers_[count++] = { "Cache-Control", "no-store" };
        return { headers_.data(), count };
    }
    if (!body.empty())
    {
        headers_[count++] = { "Content-Type", "application/problem+json" };
        headers_[count++] = { "Content-Length", number(body.size()) };
        headers_[count++] = { "Cache-Control", "no-store" };
        if (retry_after != 0)
            headers_[count++] = { "Retry-After", number(retry_after) };
        if (status == 416)
        {
            const std::size_t start = used;
            static_cast<void>(text("bytes */"));
            static_cast<void>(number(size));
            headers_[count++] = { "Content-Range", std::string_view(text_.data() + start, used - start) };
        }
        return { headers_.data(), count };
    }
    if (!file)
        return { headers_.data(), count };
    headers_[count++] = { "Content-Type", "application/octet-stream" };
    headers_[count++] = { "Content-Length", number(length) };
    headers_[count++] = { "Accept-Ranges", "bytes" };
    headers_[count++] = { "Cache-Control", "no-store" };
    const auto hex    = to_hex(sha256);
    {
        const std::size_t start = used;
        static_cast<void>(text("\""));
        static_cast<void>(text(std::string_view(hex.data(), 32)));
        static_cast<void>(text("\""));
        headers_[count++] = { "ETag", std::string_view(text_.data() + start, used - start) };
    }
    {
        const std::size_t start = used;
        static_cast<void>(text("sha-256=:"));
        std::array<char, 44> b64 {};
        std::size_t produced = 0;
        // Standard base64 of the 32 bytes, with its one padding character
        static constexpr std::string_view alphabet
            = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (std::size_t i = 0; i < 32; i += 3)
        {
            const std::uint32_t group = (static_cast<std::uint32_t>(sha256[i]) << 16U)
                | (i + 1 < 32 ? static_cast<std::uint32_t>(sha256[i + 1]) << 8U : 0U)
                | (i + 2 < 32 ? static_cast<std::uint32_t>(sha256[i + 2]) : 0U);
            b64[produced++] = alphabet[(group >> 18U) & 63U];
            b64[produced++] = alphabet[(group >> 12U) & 63U];
            b64[produced++] = i + 1 < 32 ? alphabet[(group >> 6U) & 63U] : '=';
            b64[produced++] = i + 2 < 32 ? alphabet[group & 63U] : '=';
        }
        static_cast<void>(text(std::string_view(b64.data(), produced)));
        static_cast<void>(text(":"));
        headers_[count++] = { "Repr-Digest", std::string_view(text_.data() + start, used - start) };
    }
    if (status == 206)
    {
        const std::size_t start = used;
        static_cast<void>(text("bytes "));
        static_cast<void>(number(offset));
        static_cast<void>(text("-"));
        static_cast<void>(number(offset + length - 1));
        static_cast<void>(text("/"));
        static_cast<void>(number(size));
        headers_[count++] = { "Content-Range", std::string_view(text_.data() + start, used - start) };
    }
    return { headers_.data(), count };
}

PeerGate::PeerGate(
    std::span<const GrantKey> servers, HeldFiles& files, Clock& clock, const PeerLimits& limits)
    : servers_(servers)
    , files_(&files)
    , clock_(&clock)
    , limits_(limits)
{
    limits_.slots      = std::clamp<std::uint32_t>(limits_.slots, 1, 8);
    limits_.per_second = std::max<std::uint32_t>(limits_.per_second, 1);
}

bool PeerGate::too_fast(std::string_view address, std::int64_t now) noexcept
{
    if (address.size() > Visitor {}.address.size())
        address = address.substr(0, Visitor {}.address.size());
    Visitor* slot   = nullptr;
    Visitor* oldest = visitors_.data();
    for (Visitor& visitor : visitors_)
    {
        if (std::string_view(visitor.address.data(), visitor.size) == address)
        {
            slot = &visitor;
            break;
        }
        if (visitor.second < oldest->second)
            oldest = &visitor;
    }
    if (slot == nullptr)
    {
        slot = oldest;
        std::ranges::copy(address, slot->address.begin());
        slot->size   = address.size();
        slot->second = now;
        slot->count  = 0;
    }
    if (slot->second != now)
    {
        slot->second = now;
        slot->count  = 0;
    }
    return ++slot->count > limits_.per_second;
}

PeerAnswer PeerGate::handle(const PeerRequest& request)
{
    // L-19.4-3: only while its user allows it, and only to its own networks; a link between two devices
    // is one of them over HTTPS, once its user opened it (L-19.8-1, L-19.8-3)
    if (!enabled_)
        return problem(403, problem_403);
    if (!near_peer(request.remote_address, request.tls, links_))
        return problem(403,
            peer_over_link(request.remote_address, request.tls) == PeerOverLink::refuse ? problem_link
                                                                                        : problem_403);
    const std::int64_t now = clock_->unix_seconds();
    if (too_fast(request.remote_address, now))
        return problem(429, problem_429, 1);
    if (request.method != "GET" && request.method != "HEAD")
        return problem(405, problem_405);
    // <base>/v1/blobs/sha256/<hex>, and with a holder the chunk indexes and its card
    std::string_view path = request.target.substr(0, request.target.find('?'));
    if (!take(path, limits_.base))
        return problem(404, problem_404);
    if (offline_ != nullptr && take(path, "/v1/offline/cards/"))
        return give_card(path);
    const bool index = offline_ != nullptr && take(path, "/v1/chunks/sha256/");
    if (!index && !take(path, "/v1/blobs/sha256/"))
        return problem(404, problem_404);
    const auto sha256 = path.size() == 64 ? digest_from_hex(path) : std::nullopt;
    if (!sha256)
        return problem(404, problem_404);
    if (offline_ != nullptr && !request.permit.empty() && request.grant.empty())
        return on_permit(request, *sha256, index);
    const auto claims = verify_grant(request.grant, *sha256, now, servers_);
    if (!claims)
        return problem(403, problem_403);
    const auto size = files_->size_of(*sha256);
    if (index)
        return give_index(request, *sha256);
    if (!size || *size != claims->size)
        return problem(404, problem_404);
    return give(request, *sha256, *size);
}

PeerAnswer PeerGate::give_card(std::string_view uid) const
{
    const String card = offline_->card();
    if (card.empty() || uid != offline_->server_uid())
        return problem(404, problem_card);
    PeerAnswer answer;
    answer.status = 200;
    json::Writer w(answer.document);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("card");
    w.string(card);
    w.end_object();
    return answer;
}

PeerAnswer PeerGate::on_permit(const PeerRequest& request, const Digest& sha256, bool index)
{
    const auto answer = [&]
    {
        // The address it came from, not the Host it names, says whether it
        // stayed on this device (L-27.4-9)
        if (!request.tls && !is_loopback_host(request.remote_address))
            return problem(403, problem_permit);
        // A proxy on this device, which holds the certificate of that name (L-27.4-11)
        String url(request.tls || offline_->fronted(request.host) ? "https://" : "http://");
        url.append(request.host);
        url.append(request.target);
        const OfflineRefusal why = offline_->check({
            .method          = request.method,
            .url             = url,
            .sha256          = sha256,
            .permit          = request.permit,
            .proof           = request.proof,
            .holder          = request.holder,
            .signature_input = request.signature_input,
            .signature       = request.signature,
        });
        if (why == OfflineRefusal::busy)
            return problem(429, problem_429, 60);
        if (why != OfflineRefusal::none)
            return problem(403, problem_permit);
        // It passed: only now is it told what this holder has
        if (!index)
        {
            const auto size = files_->size_of(sha256);
            return size ? give(request, sha256, *size) : problem(404, problem_404);
        }
        return give_index(request, sha256);
    };
    PeerAnswer out = answer();
    out.date       = offline_->now();
    return out;
}

PeerAnswer PeerGate::give_index(const PeerRequest& request, const Digest& sha256)
{
    const auto size = files_->index_size_of(sha256);
    if (!size)
        return problem(404, problem_index);
    PeerAnswer out;
    out.status = 200;
    out.sha256 = sha256;
    out.index  = true;
    out.length = *size;
    out.size   = *size;
    if (request.method == "HEAD")
        return out;
    // As a file: a client that reads slowly holds what the app read (L-19.4-4)
    if (active_ >= limits_.slots)
        return problem(429, problem_429, 5);
    ++active_;
    out.slot  = true;
    out.serve = *size != 0;
    return out;
}

PeerAnswer PeerGate::give(const PeerRequest& request, const Digest& sha256, std::uint64_t size)
{
    PeerAnswer answer;
    answer.sha256  = sha256;
    answer.size    = size;
    answer.status  = 200;
    answer.length  = size;
    const auto hex = to_hex(sha256);
    std::array<char, 34> etag {};
    etag.front() = '"';
    std::copy_n(hex.begin(), 32, etag.begin() + 1);
    etag.back() = '"';
    if (!request.range.empty()
        && (request.if_range.empty() || request.if_range == std::string_view(etag.data(), etag.size())))
    {
        const RangeParse range = parse_range_header(request.range, size);
        if (range.verdict == RangeVerdict::unsatisfiable)
        {
            PeerAnswer out = problem(416, problem_416);
            out.size       = size;
            return out;
        }
        if (range.verdict == RangeVerdict::satisfiable)
        {
            answer.status = 206;
            answer.offset = range.first;
            answer.length = range.last - range.first + 1;
        }
    }
    if (request.method == "HEAD")
        return answer;
    // L-19.4-4: `slots` downloads at once
    if (active_ >= limits_.slots)
        return problem(429, problem_429, 5);
    ++active_;
    answer.slot  = true;
    answer.serve = answer.length != 0;
    return answer;
}

void PeerGate::release() noexcept
{
    if (active_ > 0)
        --active_;
}

} // namespace lantern
