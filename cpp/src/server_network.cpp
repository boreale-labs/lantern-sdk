// Who asks, by network address: the clients behind the reverse proxies the app trusts, and the key the limits
// count an address by.
#include <algorithm>
#include <array>
#include <charconv>
#include <optional>
#include <string>

#include <lantern/peers.hpp>
#include <lantern/url.hpp>

#include "server_internal.hpp"

namespace lantern::detail
{

namespace
{

// An IPv6 address as text (a zone and brackets are dropped; the last two groups may be dotted), as 16 bytes.
std::optional<std::array<std::uint8_t, 16>> ipv6_bytes(std::string_view text)
{
    if (text.size() > 2 && text.front() == '[' && text.back() == ']')
        text = text.substr(1, text.size() - 2);
    if (const auto zone = text.find('%'); zone != std::string_view::npos)
        text = text.substr(0, zone);
    if (!text.contains(':'))
        return std::nullopt;
    std::array<std::uint16_t, 8> before {};
    std::array<std::uint16_t, 8> after {};
    std::size_t n_before = 0;
    std::size_t n_after  = 0;
    bool gap             = false;
    std::size_t at       = 0;
    const auto push      = [&](std::uint16_t group)
    {
        auto& list = gap ? after : before;
        auto& size = gap ? n_after : n_before;
        if (n_before + n_after >= 8)
            return false;
        list[size++] = group;
        return true;
    };
    if (text.starts_with("::"))
    {
        gap = true;
        at  = 2;
    }
    else if (text.front() == ':')
        return std::nullopt;
    while (at < text.size())
    {
        std::size_t end = text.find(':', at);
        if (end == std::string_view::npos)
            end = text.size();
        const std::string_view part = text.substr(at, end - at);
        if (part.empty())
            return std::nullopt;
        if (part.contains('.'))
        {
            // A dotted IPv4 address ends the text
            if (end != text.size())
                return std::nullopt;
            std::array<unsigned, 4> octets {};
            std::size_t index = 0;
            std::size_t from  = 0;
            for (;;)
            {
                const std::size_t dot = part.find('.', from);
                const auto piece      = part.substr(from, dot == std::string_view::npos ? dot : dot - from);
                unsigned value        = 0;
                const auto parsed     = std::from_chars(piece.data(), piece.data() + piece.size(), value);
                if (piece.empty() || piece.size() > 3 || parsed.ec != std::errc {}
                    || parsed.ptr != piece.data() + piece.size() || value > 255 || index == 4)
                    return std::nullopt;
                octets[index++] = value;
                if (dot == std::string_view::npos)
                    break;
                from = dot + 1;
            }
            if (index != 4 || !push(static_cast<std::uint16_t>(octets[0] << 8U | octets[1]))
                || !push(static_cast<std::uint16_t>(octets[2] << 8U | octets[3])))
                return std::nullopt;
            break;
        }
        unsigned value    = 0;
        const auto parsed = std::from_chars(part.data(), part.data() + part.size(), value, 16);
        if (part.size() > 4 || parsed.ec != std::errc {} || parsed.ptr != part.data() + part.size()
            || !push(static_cast<std::uint16_t>(value)))
            return std::nullopt;
        at = end;
        if (at == text.size())
            break;
        ++at; // the colon
        if (at < text.size() && text[at] == ':')
        {
            if (gap)
                return std::nullopt;
            gap = true;
            ++at;
        }
        else if (at == text.size())
            return std::nullopt;
    }
    if (gap ? n_before + n_after > 7 : n_before != 8)
        return std::nullopt;
    std::array<std::uint16_t, 8> groups {};
    for (std::size_t i = 0; i < n_before; ++i)
        groups[i] = before[i];
    for (std::size_t i = 0; i < n_after; ++i)
        groups[8 - n_after + i] = after[i];
    std::array<std::uint8_t, 16> bytes {};
    for (std::size_t i = 0; i < 8; ++i)
    {
        bytes[2 * i]     = static_cast<std::uint8_t>(groups[i] >> 8U);
        bytes[2 * i + 1] = static_cast<std::uint8_t>(groups[i] & 0xFFU);
    }
    return bytes;
}

// A dotted IPv4 address.
std::optional<std::array<std::uint8_t, 4>> ipv4_bytes(std::string_view text)
{
    std::array<std::uint8_t, 4> bytes {};
    for (std::size_t i = 0; i < bytes.size(); ++i)
    {
        const std::size_t dot = i + 1 < bytes.size() ? text.find('.') : text.size();
        if (dot == std::string_view::npos || dot == 0 || dot > 3)
            return std::nullopt;
        const auto parsed = std::from_chars(text.data(), text.data() + dot, bytes[i]);
        if (parsed.ec != std::errc {} || parsed.ptr != text.data() + dot)
            return std::nullopt;
        text.remove_prefix(std::min(dot + 1, text.size()));
    }
    return bytes;
}

bool is_mapped(const std::array<std::uint8_t, 16>& bytes)
{
    return std::all_of(bytes.begin(), bytes.begin() + 10, [](std::uint8_t v) { return v == 0; })
        && bytes[10] == 0xFF && bytes[11] == 0xFF;
}

// An address as the networks compare it: an IPv4-mapped IPv6 one is its IPv4 address.
std::optional<Network> address_of(std::string_view text)
{
    Network out;
    if (const auto v4 = ipv4_bytes(text))
    {
        std::ranges::copy(*v4, out.base.begin());
        out.bits = out.size = 32;
        return out;
    }
    const auto v6 = ipv6_bytes(text);
    if (!v6)
        return std::nullopt;
    if (is_mapped(*v6))
    {
        std::copy(v6->begin() + 12, v6->end(), out.base.begin());
        out.bits = out.size = 32;
        return out;
    }
    out.base = *v6;
    out.bits = out.size = 128;
    return out;
}

// The address in the text of a connection or of a header, without its port, brackets and zone.
std::string_view bare(std::string_view text)
{
    text = trim(text);
    if (const auto end = text.find(']'); text.starts_with('[') && end != std::string_view::npos)
        text = text.substr(1, end - 1);
    else if (std::ranges::count(text, ':') == 1)
        text = text.substr(0, text.find(':'));
    return text.substr(0, text.find('%'));
}

bool trusts(const ServerState& state, const Network& address)
{
    return std::ranges::any_of(state.trusted_proxies,
        [&](const Network& network)
        {
            if (network.size != address.size)
                return false;
            for (std::uint32_t at = 0; at < network.bits; at += 8)
            {
                const std::uint32_t left = network.bits - at;
                const std::uint32_t mask = left >= 8 ? 0xFFU : (0xFFU << (8U - left)) & 0xFFU;
                if (((network.base[at / 8] ^ address.base[at / 8]) & mask) != 0)
                    return false;
            }
            return true;
        });
}

} // namespace

std::optional<Network> parse_network(std::string_view text)
{
    const auto slash              = text.find('/');
    const std::string_view prefix = text.substr(0, slash);
    if (prefix.find_first_of("%[]") != std::string_view::npos)
        return std::nullopt;
    auto network = address_of(prefix);
    if (!network || slash == std::string_view::npos)
        return network;
    const std::string_view after = text.substr(slash + 1);
    std::uint32_t bits           = 0;
    const auto parsed            = std::from_chars(after.data(), after.data() + after.size(), bits);
    if (after.empty() || after.size() > 3 || parsed.ec != std::errc {}
        || parsed.ptr != after.data() + after.size())
        return std::nullopt;
    if (network->size == 32 && prefix.contains(':'))
    {
        // Mapped: below /96 it holds more than the IPv4 addresses, and is a network of IPv6 ones
        if (bits < 96)
        {
            network->base = ipv6_bytes(prefix).value_or(network->base);
            network->size = 128;
        }
        else
            bits -= 96;
    }
    if (bits > network->size)
        return std::nullopt;
    network->bits = bits;
    return network;
}

ServerRequest seen_by(const ServerState& state, const ServerRequest& request)
{
    ServerRequest seen            = request;
    const std::string_view remote = bare(request.remote);
    const auto peer               = address_of(remote);
    if (!peer)
    {
        // A Unix socket, or an adapter that does not say: nobody's address in particular
        seen.remote_shared = true;
        return seen;
    }
    seen.remote = remote;
    if (state.trusted_proxies.empty())
    {
        // A local address that forwards for another is a proxy the app did not name: its header is not
        // believed, but the address is known to be shared. A client from outside has no local address.
        const String plain = plain_address(remote, state.allocator);
        if ((is_private_host(plain) || is_loopback_host(plain))
            && (request.header("X-Forwarded-For") || request.header("Forwarded")))
            seen.remote_shared = true;
        return seen;
    }
    if (!trusts(state, *peer))
        return seen;
    // From the right, the side the proxies write: the first address that is not one of theirs
    for (std::size_t i = request.headers.size(); i-- > 0;)
    {
        if (!equal_fold(request.headers[i].name, "X-Forwarded-For"))
            continue;
        std::string_view left = request.headers[i].value;
        for (bool more = true; more;)
        {
            const auto comma           = left.rfind(',');
            more                       = comma != std::string_view::npos;
            const std::string_view hop = bare(more ? left.substr(comma + 1) : left);
            left                       = more ? left.substr(0, comma) : std::string_view {};
            const auto client          = address_of(hop);
            if (!client)
            {
                // Not an address: nothing past it can be believed
                seen.remote_shared = true;
                return seen;
            }
            if (!trusts(state, *client))
            {
                seen.remote        = hop;
                seen.remote_shared = false;
                return seen;
            }
        }
    }
    seen.remote_shared = true;
    return seen;
}

String plain_address(std::string_view remote, const Allocator& allocator)
{
    const auto bytes = ipv6_bytes(remote);
    if (!bytes || !is_mapped(*bytes))
        return String(remote, allocator);
    String address(allocator);
    for (std::size_t i = 12; i < 16; ++i)
    {
        if (i != 12)
            address.push_back('.');
        address.append(std::to_string((*bytes)[i]));
    }
    return address;
}

String limiter_key(std::string_view remote, const Allocator& allocator)
{
    String plain     = plain_address(remote, allocator);
    const auto bytes = ipv6_bytes(plain);
    if (!bytes)
        return plain;
    const auto& b = *bytes;
    String key(allocator);
    // The /64: the first four groups, in full, so that two writings of one network are one key
    constexpr std::string_view digits = "0123456789abcdef";
    for (std::size_t i = 0; i < 8; ++i)
    {
        if (i != 0 && i % 2 == 0)
            key.push_back(':');
        key.push_back(digits[b[i] >> 4U]);
        key.push_back(digits[b[i] & 0x0FU]);
    }
    key.append("::/64");
    return key;
}

} // namespace lantern::detail
