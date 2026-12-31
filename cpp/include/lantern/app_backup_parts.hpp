// What a backup of an app holds, told to a server that asks, once its user agreed (SPEC.md § 9.5): the ids of
// kinds of data and the app's version, in two headers beside the encrypted bytes. The client's side and the
// server's share the forms.
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace lantern
{

// How a server asks, `limits.app_backup_parts`: a client reads a value it does not know as `none`.
enum class AppBackupParts : std::uint8_t
{
    none, // it takes none of it: offer nothing, nothing is sent
    optional, // offer it, nothing ticked
    proposed, // it may be shown ticked, saying that the server proposes it
    required, // without it, no new backup on this server
};

// What an app's backup holds, as its user agreed to say for this server (L-9.5-26, L-9.5-30): `parts`, 1 to
// 32 ids of kinds of data, each once, `[a-z][a-z0-9_]{0,31}`, never the name of a game, a person or a
// profile, nor a count or a size; `app_version`, 1 to 64 printable ASCII characters with no space at an end.
// Both or neither (L-9.5-31). Views: they must outlive the call.
struct AppBackupTold
{
    std::span<const std::string_view> parts;
    std::string_view app_version;

    [[nodiscard]] bool empty() const noexcept { return parts.empty() && app_version.empty(); }
};

namespace detail
{

inline constexpr std::size_t max_app_parts = 32;

[[nodiscard]] constexpr bool is_app_part_id(std::string_view id) noexcept
{
    const auto lower = [](char c) { return c >= 'a' && c <= 'z'; };
    return !id.empty() && id.size() <= 32 && lower(id.front())
        && std::ranges::all_of(id, [&](char c) { return lower(c) || (c >= '0' && c <= '9') || c == '_'; });
}

[[nodiscard]] constexpr bool is_app_version(std::string_view version) noexcept
{
    return !version.empty() && version.size() <= 64 && version.front() != ' ' && version.back() != ' '
        && std::ranges::all_of(version, [](char c) { return c >= ' ' && c <= '~'; });
}

// 1 to 32 ids, each once.
[[nodiscard]] constexpr bool are_app_parts(std::span<const std::string_view> ids) noexcept
{
    if (ids.empty() || ids.size() > max_app_parts)
        return false;
    for (std::size_t i = 0; i < ids.size(); ++i)
    {
        if (!is_app_part_id(ids[i]) || std::ranges::find(ids.first(i), ids[i]) != ids.first(i).end())
            return false;
    }
    return true;
}

} // namespace detail

} // namespace lantern
