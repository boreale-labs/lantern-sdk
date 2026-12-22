// The texts people write and read (SPEC.md § 13): names, messages, what a
// server says of itself. Not installed.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace lantern::detail
{

// The code point at `at`, which moves past it; nothing usable (0xFFFFFFFF) for bytes that are not UTF-8.
inline constexpr std::uint32_t bad_code_point = 0xFFFFFFFFU;
[[nodiscard]] constexpr std::uint32_t next_code_point(std::string_view text, std::size_t& at) noexcept
{
    const auto lead = static_cast<unsigned char>(text[at]);
    ++at;
    if (lead < 0x80)
        return lead;
    const std::size_t more = lead >= 0xF0 ? 3 : lead >= 0xE0 ? 2 : 1;
    if (lead < 0xC2 || lead > 0xF4 || text.size() - at < more)
        return bad_code_point;
    std::uint32_t code = lead & (0x3FU >> more);
    for (std::size_t i = 0; i < more; ++i, ++at)
    {
        const auto byte = static_cast<unsigned char>(text[at]);
        if ((byte & 0xC0U) != 0x80U)
            return bad_code_point;
        code = (code << 6U) | (byte & 0x3FU);
    }
    const bool overlong = (more == 2 && code < 0x800U) || (more == 3 && code < 0x10000U);
    return overlong || code > 0x10FFFFU || (code >= 0xD800U && code <= 0xDFFFU) ? bad_code_point : code;
}

// UTF-8 without control characters (U+0000 to U+001F, U+007F to U+009F), but the line feed when it may.
[[nodiscard]] constexpr bool is_plain_text(std::string_view text, bool line_feed) noexcept
{
    for (std::size_t at = 0; at < text.size();)
    {
        const std::uint32_t code = next_code_point(text, at);
        if (code == bad_code_point || (code < 0x20U && !(line_feed && code == '\n'))
            || (code >= 0x7FU && code < 0xA0U))
            return false;
    }
    return true;
}

[[nodiscard]] constexpr bool is_space(std::uint32_t code) noexcept
{
    return (code >= 0x09U && code <= 0x0DU) || (code >= 0x1CU && code <= 0x20U) || code == 0x85U
        || code == 0xA0U || code == 0x1680U || (code >= 0x2000U && code <= 0x200AU) || code == 0x2028U
        || code == 0x2029U || code == 0x202FU || code == 0x205FU || code == 0x3000U;
}

// Without the spaces around it.
[[nodiscard]] constexpr std::string_view stripped(std::string_view text) noexcept
{
    std::size_t first = std::string_view::npos;
    std::size_t last  = 0;
    for (std::size_t at = 0; at < text.size();)
    {
        const std::size_t start = at;
        if (is_space(next_code_point(text, at)))
            continue;
        if (first == std::string_view::npos)
            first = start;
        last = at;
    }
    return first == std::string_view::npos ? std::string_view {} : text.substr(first, last - first);
}

[[nodiscard]] constexpr bool is_blank(std::string_view text) noexcept
{
    return stripped(text).empty();
}

// A name a person reads (a device's, an app's, an author's): 1 to 512 bytes, not blank, no control character.
[[nodiscard]] constexpr bool is_name_text(std::string_view text) noexcept
{
    return text.size() <= 512 && is_plain_text(text, false) && !is_blank(text);
}

} // namespace lantern::detail
