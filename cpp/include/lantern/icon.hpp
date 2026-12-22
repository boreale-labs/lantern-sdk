// A server's icon (SPEC.md § 4.2, `about.icon`), checked from its bytes
// without decoding it, by the server that gives it (L-4.2-13) and by the
// client that shows it (L-4.2-15).
//
// Client::server_icon() reads and checks it. An icon proves nothing about the
// server: a client never shows it as a verification (L-4.2-16).
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/types.hpp>

namespace lantern
{

// The largest icon, in bytes, and its smallest and largest side, in pixels.
inline constexpr std::size_t icon_limit      = std::size_t { 256 } * 1024;
inline constexpr std::uint32_t icon_min_side = 64;
inline constexpr std::uint32_t icon_max_side = 512;

// What an image's first bytes say of it.
struct ImageShape
{
    std::string_view type; // image/png or image/jpeg
    std::uint32_t width  = 0;
    std::uint32_t height = 0;
    bool animated        = false;
};

// The type and size of an image, read from its headers; nothing when it is
// neither a PNG nor a JPEG.
[[nodiscard]] std::optional<ImageShape> image_shape(std::span<const std::byte> data) noexcept;

// The first thing wrong with an icon, in the order a client looks.
enum class IconProblem : std::uint8_t
{
    none, // a client may decode and show it
    size, // not `size` bytes, or above icon_limit
    sha256,
    type, // not a PNG or a JPEG, or not the one said
    animated,
    dimensions, // not a square of `width` pixels, 64 to 512
};

// The first thing wrong with the bytes an icon's address gave, before
// anything decodes them. With a problem, a client shows something of its own,
// and no error.
[[nodiscard]] IconProblem icon_problem(const ServerIcon& icon, std::span<const std::byte> data) noexcept;

// What a server's handshake says of an icon of these bytes (`url` left
// empty); nothing when a client would refuse them (L-4.2-13).
[[nodiscard]] std::optional<ServerIcon> describe_icon(
    std::span<const std::byte> data, const Allocator& allocator = {});

} // namespace lantern
