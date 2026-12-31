#include <lantern/url.hpp>

#include <lantern/transport.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <span>
#include <system_error>

namespace lantern
{

std::string_view method_name(Method method) noexcept
{
    switch (method)
    {
        case Method::get:
            return "GET";
        case Method::head:
            return "HEAD";
        case Method::post:
            return "POST";
        case Method::put:
            return "PUT";
        case Method::patch:
            return "PATCH";
        case Method::delete_:
            return "DELETE";
    }
    return "GET";
}

Result<UrlParts> split_url(std::string_view url) noexcept
{
    UrlParts out;
    const std::size_t colon = url.find("://");
    if (colon == std::string_view::npos)
        return fail(Category::usage, "not an absolute URL");
    out.scheme = url.substr(0, colon);
    if (out.scheme != "https" && out.scheme != "http")
        return fail(Category::usage, "a URL of a scheme other than https or http");
    const std::string_view rest = url.substr(colon + 3);
    const std::size_t slash     = std::min(rest.find_first_of("/?#"), rest.size());
    out.authority               = rest.substr(0, slash);
    out.target                  = rest.substr(slash);
    if (out.target.contains('#'))
        return fail(Category::usage, "a URL with a fragment");
    // The target goes into the request line as it is: a control character or a space (CR, LF, NUL, DEL...)
    // would end the line or the header and let a URL a server gave inject a request
    if (std::ranges::any_of(out.target,
            [](char c)
            {
                const auto byte = static_cast<unsigned char>(c);
                return byte <= 0x20 || byte == 0x7f;
            }))
        return fail(Category::usage, "a URL with a space or a control character");
    if (out.target.empty())
        out.target = "/";
    else if (out.target.front() != '/')
        return fail(Category::usage, "a URL whose path does not start with /");
    if (out.authority.empty() || out.authority.contains('@'))
        return fail(Category::usage, "a URL without a host, or with user information");
    std::string_view port_text;
    if (out.authority.front() == '[')
    {
        const std::size_t close = out.authority.find(']');
        if (close == std::string_view::npos)
            return fail(Category::usage, "a malformed IPv6 address");
        out.host                     = out.authority.substr(1, close - 1);
        const std::string_view after = out.authority.substr(close + 1);
        if (!after.empty())
        {
            if (after.front() != ':')
                return fail(Category::usage, "a malformed authority");
            port_text = after.substr(1);
        }
    }
    else
    {
        const std::size_t port_colon = out.authority.rfind(':');
        out.host                     = out.authority.substr(0, port_colon);
        if (port_colon != std::string_view::npos)
            port_text = out.authority.substr(port_colon + 1);
    }
    if (out.host.empty())
        return fail(Category::usage, "a URL without a host");
    // An IPv6 zone (RFC 6874): `fe80::1%25eth0`, the `%25` kept as it is written
    std::string_view checked = out.host;
    if (out.authority.front() == '[')
    {
        if (const std::size_t zone = checked.find('%'); zone != std::string_view::npos)
        {
            const std::string_view id = checked.substr(zone);
            const bool zone_ok        = id.starts_with("%25") && id.size() > 3 && id.size() <= 18
                && std::ranges::all_of(id.substr(3),
                    [](char c)
                    {
                        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                            || c == '.' || c == '_' || c == '-' || c == '~';
                    });
            if (!zone_ok)
                return fail(Category::usage, "a malformed IPv6 zone");
            checked = checked.substr(0, zone);
        }
    }
    for (const char c : checked)
    {
        const bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
            || c == '.' || c == '-' || c == ':' || c == '_';
        if (!allowed)
            return fail(Category::usage, "a host with a character it cannot have");
    }
    out.port = out.scheme == "https" ? 443 : 80;
    if (!port_text.empty())
    {
        unsigned value    = 0;
        const char* end   = port_text.data() + port_text.size();
        const auto result = std::from_chars(port_text.data(), end, value);
        if (result.ec != std::errc {} || result.ptr != end || value == 0 || value > 65535)
            return fail(Category::usage, "a URL whose port is not a port");
        out.port = static_cast<std::uint16_t>(value);
    }
    return out;
}

bool is_loopback_host(std::string_view host) noexcept
{
    if (host == "::1" || host == "0:0:0:0:0:0:0:1")
        return true;
    // 127.a.b.c, each a decimal from 0 to 255
    if (!host.starts_with("127."))
        return false;
    std::size_t parts = 0;
    std::size_t start = 0;
    for (;;)
    {
        const std::size_t end       = std::min(host.find('.', start), host.size());
        const std::string_view part = host.substr(start, end - start);
        unsigned value              = 0;
        const auto result           = std::from_chars(part.data(), part.data() + part.size(), value);
        if (part.empty() || part.size() > 3 || result.ec != std::errc {}
            || result.ptr != part.data() + part.size() || value > 255)
            return false;
        ++parts;
        if (end == host.size())
            break;
        start = end + 1;
    }
    return parts == 4;
}

Result<void> check_scheme(const UrlParts& url) noexcept
{
    if (url.scheme == "https")
        return {};
    if (url.scheme == "http" && is_loopback_host(url.host))
        return {};
    return fail(Category::usage, "plain HTTP is allowed only on a loopback address (SPEC.md 2)");
}

namespace
{

// Four decimal parts of 0 to 255, without leading zeros.
std::optional<std::array<std::uint8_t, 4>> local_ipv4(std::string_view text) noexcept
{
    std::array<std::uint8_t, 4> parts {};
    std::size_t start = 0;
    for (std::size_t i = 0; i < 4; ++i)
    {
        const std::size_t end = i == 3 ? text.size() : text.find('.', start);
        if (end == std::string_view::npos)
            return std::nullopt;
        const std::string_view part = text.substr(start, end - start);
        unsigned value              = 0;
        const auto result           = std::from_chars(part.data(), part.data() + part.size(), value);
        if (part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0')
            || result.ec != std::errc {} || result.ptr != part.data() + part.size() || value > 255)
            return std::nullopt;
        parts[i] = static_cast<std::uint8_t>(value);
        start    = end + 1;
    }
    return parts;
}

// An IPv6 address as RFC 4291 writes it: groups of 1 to 4 hex digits, one `::`,
// and an IPv4 tail.
std::optional<std::array<std::uint8_t, 16>> local_ipv6(std::string_view text) noexcept
{
    std::array<std::uint16_t, 8> groups {};
    std::size_t count = 0;
    std::optional<std::size_t> gap;
    if (text.starts_with("::"))
    {
        gap = 0;
        text.remove_prefix(2);
    }
    while (!text.empty())
    {
        const std::size_t colon     = text.find(':');
        const std::string_view part = text.substr(0, colon);
        if (part.contains('.'))
        {
            const auto v4 = local_ipv4(part);
            if (colon != std::string_view::npos || !v4 || count > 6)
                return std::nullopt;
            groups[count++] = static_cast<std::uint16_t>(((*v4)[0] << 8U) | (*v4)[1]);
            groups[count++] = static_cast<std::uint16_t>(((*v4)[2] << 8U) | (*v4)[3]);
            break;
        }
        unsigned value    = 0;
        const auto result = std::from_chars(part.data(), part.data() + part.size(), value, 16);
        if (part.empty() || part.size() > 4 || result.ec != std::errc {}
            || result.ptr != part.data() + part.size() || count > 7)
            return std::nullopt;
        groups[count++] = static_cast<std::uint16_t>(value);
        if (colon == std::string_view::npos)
            break;
        text.remove_prefix(colon + 1);
        if (text.starts_with(':'))
        {
            if (gap)
                return std::nullopt;
            gap = count;
            text.remove_prefix(1);
        }
        else if (text.empty())
            return std::nullopt;
    }
    if (gap ? count > 7 : count != 8)
        return std::nullopt;
    std::array<std::uint8_t, 16> out {};
    // The groups before `::` stay first, those after it go last
    const std::size_t head = gap.value_or(count);
    for (std::size_t at = 0; at < 8; ++at)
    {
        std::uint16_t group = 0;
        if (at < head)
            group = groups[at];
        else if (at + count >= 8 + head)
            group = groups[at + count - 8];
        out[2 * at]     = static_cast<std::uint8_t>(group >> 8U);
        out[2 * at + 1] = static_cast<std::uint8_t>(group & 0xFFU);
    }
    return out;
}

bool local(const std::array<std::uint8_t, 4>& a) noexcept
{
    return a[0] == 10 || a[0] == 127 || (a[0] == 172 && a[1] >= 16 && a[1] <= 31)
        || (a[0] == 192 && a[1] == 168) || (a[0] == 100 && a[1] >= 64 && a[1] <= 127);
}

bool equal_ignoring_case(std::string_view a, std::string_view b) noexcept
{
    return a.size() == b.size()
        && std::equal(a.begin(), a.end(), b.begin(),
            [](char x, char y)
            {
                const auto lower
                    = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; };
                return lower(x) == lower(y);
            });
}

} // namespace

std::optional<bool> is_local_network_address(std::string_view address) noexcept
{
    if (const auto v4 = local_ipv4(address))
        return local(*v4);
    // A zone says which interface, not which address
    const auto v6 = local_ipv6(address.substr(0, address.find('%')));
    if (!v6)
        return std::nullopt;
    const auto& a    = *v6;
    const auto zeros = [&a](std::size_t from, std::size_t to) {
        return std::ranges::all_of(
            std::span(a).subspan(from, to - from), [](std::uint8_t b) { return b == 0; });
    };
    if (zeros(0, 10) && a[10] == 0xFF && a[11] == 0xFF)
        return local({ a[12], a[13], a[14], a[15] });
    return (a[0] & 0xFEU) == 0xFCU || (a[0] == 0xFE && (a[1] & 0xC0U) == 0x80U)
        || (zeros(0, 15) && a[15] == 1);
}

PlainDecision plain_http_decision(
    std::string_view address, AddressSource source, PlainChoice choice, bool signatures) noexcept
{
    if (!is_local_network_address(address).value_or(false) || source != AddressSource::typed || !signatures)
        return PlainDecision::refuse;
    return choice == PlainChoice::once || choice == PlainChoice::kept ? PlainDecision::connect
                                                                      : PlainDecision::ask;
}

bool same_origin(const UrlParts& a, const UrlParts& b) noexcept
{
    return a.scheme == b.scheme && equal_ignoring_case(a.host, b.host) && a.port == b.port;
}

Result<String> resolve_url(const UrlParts& origin, std::string_view reference, Allocator allocator)
{
    if (reference.starts_with("https://") || reference.starts_with("http://"))
    {
        const auto parts = split_url(reference);
        if (!parts)
            return fail(Category::invalid_response, "a URL the server gave is malformed");
        return String(reference, allocator);
    }
    if (reference.empty() || reference.front() != '/' || reference.starts_with("//"))
        return fail(Category::invalid_response, "a URL the server gave is neither absolute nor a path");
    String out(allocator);
    out.append(origin.scheme);
    out.append("://");
    out.append(origin.authority);
    out.append(reference);
    // A path with a space or a control character (CR, LF) would end the request line it goes into: the same
    // checks as an absolute URL's
    if (!split_url(std::string_view(out.data(), out.size())))
        return fail(Category::invalid_response, "a URL the server gave is malformed");
    return out;
}

} // namespace lantern
