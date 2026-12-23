// What the checks of an icon (icon.hpp) and of a message's image
// (rich_messages.hpp) share. Not installed.
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include <lantern/icon.hpp>
#include <lantern/rich_messages.hpp>

namespace lantern::detail
{

// What a document says of an image.
struct SaidImage
{
    std::uint64_t size = 0;
    Digest sha256 {};
    std::string_view type;
};

// The first thing wrong with an image's bytes, but for its dimensions, which `shape` gives.
[[nodiscard]] IconProblem image_problem(
    const SaidImage& said, std::span<const std::byte> data, std::size_t limit, ImageShape& shape) noexcept;

[[nodiscard]] constexpr bool is_message_image_size(std::uint32_t width, std::uint32_t height) noexcept
{
    return width >= message_image_min_side && width <= message_image_max_width
        && height >= message_image_min_side && height <= message_image_max_height;
}

} // namespace lantern::detail
