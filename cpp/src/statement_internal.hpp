// What grants (peers.cpp) and permits (offline.cpp) share: statements signed by
// a server, `<payload>.<signature>`, whose payload has one form, byte for byte.
// Not installed.
#pragma once

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>

#include <lantern/ed25519.hpp>
#include <lantern/encoding.hpp>
#include <lantern/memory.hpp>

namespace lantern::detail
{

inline bool hex_digits(std::string_view text) noexcept
{
    return std::ranges::all_of(text,
        [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); });
}

inline bool is_uuid(std::string_view text) noexcept
{
    return text.size() == 36 && text[8] == '-' && text[13] == '-' && text[18] == '-' && text[23] == '-'
        && hex_digits(text.substr(0, 8)) && hex_digits(text.substr(9, 4)) && hex_digits(text.substr(14, 4))
        && hex_digits(text.substr(19, 4)) && hex_digits(text.substr(24));
}

// "123", without sign or leading zero.
inline std::optional<std::uint64_t> canonical_number(std::string_view text) noexcept
{
    if (text.empty() || text.size() > 20 || (text.size() > 1 && text.front() == '0'))
        return std::nullopt;
    std::uint64_t value = 0;
    const auto result   = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc {} || result.ptr != text.data() + text.size())
        return std::nullopt;
    return value;
}

// base64url without padding into `out`: the bytes written, nothing for a
// text that is not canonical (bits left over that are not zero) or too long.
inline std::optional<std::size_t> base64url_decode(
    std::string_view text, std::span<std::uint8_t> out) noexcept
{
    std::size_t size  = 0;
    std::uint32_t acc = 0;
    unsigned bits     = 0;
    for (const char c : text)
    {
        std::uint32_t value = 0;
        if (c >= 'A' && c <= 'Z')
            value = static_cast<std::uint32_t>(c - 'A');
        else if (c >= 'a' && c <= 'z')
            value = static_cast<std::uint32_t>(c - 'a' + 26);
        else if (c >= '0' && c <= '9')
            value = static_cast<std::uint32_t>(c - '0' + 52);
        else if (c == '-' || c == '_')
            value = c == '-' ? 62U : 63U;
        else
            return std::nullopt;
        acc = (acc << 6U) | value;
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            if (size == out.size())
                return std::nullopt;
            out[size++] = static_cast<std::uint8_t>(acc >> bits);
            acc &= (1U << bits) - 1U;
        }
    }
    if (acc != 0 || bits >= 6)
        return std::nullopt;
    return size;
}

inline bool take(std::string_view& text, std::string_view prefix) noexcept
{
    if (!text.starts_with(prefix))
        return false;
    text.remove_prefix(prefix.size());
    return true;
}

// The statement whose payload is `payload`, signed.
inline String sign_statement(const Ed25519Seed& seed, std::string_view payload, const Allocator& allocator)
{
    const std::span bytes(reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size());
    String out(allocator);
    base64url_encode(bytes, out);
    out.push_back('.');
    base64url_encode(ed25519_sign(seed, bytes), out);
    return out;
}

} // namespace lantern::detail
