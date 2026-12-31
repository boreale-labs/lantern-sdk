// URLs, as far as the client needs them: an origin's parts, whether plain
// HTTP is allowed (SPEC.md § 2: on loopback addresses, and to a server on a
// local network that its user chose it for, § 2.6), and whether a
// URL a document gives shares the server's origin (§ 2: tokens go nowhere
// else; § 7.1: never to an `external` address).
#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

#include <lantern/error.hpp>
#include <lantern/memory.hpp>

namespace lantern
{

struct UrlParts
{
    std::string_view scheme; // "https" or "http", lower case
    std::string_view host; // without the brackets of an IPv6 literal
    std::uint16_t port = 0; // the default port of the scheme when none is written
    std::string_view authority; // host[:port] as written
    std::string_view target; // path and query, "/" at least
};

// Splits an absolute http(s) URL. No user information, no fragment.
[[nodiscard]] Result<UrlParts> split_url(std::string_view url) noexcept;

// 127.0.0.0/8 or ::1, written as an address (a name is not one).
[[nodiscard]] bool is_loopback_host(std::string_view host) noexcept;

// § 2: HTTPS, or plain HTTP to a loopback address. A server of a local network
// that its user chose is ClientConfig::plain_http's, not this one's.
[[nodiscard]] Result<void> check_scheme(const UrlParts& url) noexcept;

// § 2.6: whether `address` is a local network address (RFC 1918, 100.64/10,
// fc00::/7, fe80::/10 or loopback; an IPv4-mapped one by the address it holds,
// a zone allowed); empty when it is no address, a name included.
[[nodiscard]] std::optional<bool> is_local_network_address(std::string_view address) noexcept;

// Who gave the address of a server: plain HTTP takes what the person typed alone (L-2.6-8).
enum class AddressSource : std::uint8_t
{
    typed,
    discovery,
    invitation,
    companion,
    document,
    redirect,
};

// What the person chose, after the warning, of plain HTTP to this server.
enum class PlainChoice : std::uint8_t
{
    none,
    once, // for this connection
    kept, // kept for this host and port
    other, // kept, but for another host or port: not this one's (L-2.6-4)
};

enum class PlainDecision : std::uint8_t
{
    refuse, // nothing is sent, and there is nothing to ask
    ask, // warn the person, and let them refuse (L-2.6-2, L-2.6-3)
    connect, // ClientConfig::plain_http
};

// § 2.6: what to do of a server in plain HTTP. `address`: what the name
// resolved to; `signatures`: the handshake's `features.signatures` (L-2.6-14),
// true before it is read.
[[nodiscard]] PlainDecision plain_http_decision(
    std::string_view address, AddressSource source, PlainChoice choice, bool signatures = true) noexcept;

[[nodiscard]] bool same_origin(const UrlParts& a, const UrlParts& b) noexcept;

// A URL a document gives, made absolute against the server's origin: a
// path ("/api/lantern/v1/files/f_…") gets the origin; an absolute URL is
// taken as it is. Anything else is refused.
[[nodiscard]] Result<String> resolve_url(
    const UrlParts& origin, std::string_view reference, Allocator allocator = {});

} // namespace lantern
