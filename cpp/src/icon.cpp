#include <lantern/icon.hpp>

#include <algorithm>

#include <lantern/sha256.hpp>

#include "image_internal.hpp"

namespace lantern
{

namespace
{

using Bytes = std::span<const std::byte>;

bool holds(Bytes data, std::uint64_t at, std::string_view text) noexcept
{
    return at <= data.size() && data.size() - at >= text.size()
        && std::equal(text.begin(), text.end(), data.begin() + static_cast<std::ptrdiff_t>(at),
            [](char a, std::byte b) { return static_cast<std::byte>(a) == b; });
}

// The big-endian number of `size` bytes at `at`, which the caller has checked.
std::uint32_t number(Bytes data, std::size_t at, std::size_t size) noexcept
{
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < size; ++i)
        value = value << 8U | std::to_integer<std::uint32_t>(data[at + i]);
    return value;
}

std::optional<ImageShape> png(Bytes data) noexcept
{
    if (data.size() < 24 || !holds(data, 8, std::string_view("\0\0\0\rIHDR", 8)))
        return std::nullopt;
    ImageShape shape { "image/png", number(data, 16, 4), number(data, 20, 4) };
    // An APNG's acTL comes before its pixels
    std::uint64_t at = 8;
    while (at + 8 <= data.size() && !holds(data, at + 4, "IDAT") && !holds(data, at + 4, "IEND"))
    {
        shape.animated = shape.animated || holds(data, at + 4, "acTL");
        at += std::uint64_t { 12 } + number(data, static_cast<std::size_t>(at), 4);
    }
    return shape;
}

std::optional<ImageShape> jpeg(Bytes data) noexcept
{
    std::size_t at = 2;
    while (at + 9 <= data.size() && data[at] == std::byte { 0xFF })
    {
        const auto marker = std::to_integer<unsigned>(data[at + 1]);
        if (marker == 0xFF) // a fill byte
        {
            ++at;
            continue;
        }
        if (marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC)
            return ImageShape { "image/jpeg", number(data, at + 7, 2), number(data, at + 5, 2) };
        at += std::size_t { 2 } + number(data, at + 2, 2);
    }
    return std::nullopt;
}

} // namespace

std::optional<ImageShape> image_shape(std::span<const std::byte> data) noexcept
{
    if (holds(data, 0, "\x89PNG\r\n\x1a\n"))
        return png(data);
    if (holds(data, 0, "\xff\xd8\xff"))
        return jpeg(data);
    return std::nullopt;
}

IconProblem detail::image_problem(
    const SaidImage& said, std::span<const std::byte> data, std::size_t limit, ImageShape& shape) noexcept
{
    if (data.size() != said.size || data.size() > limit)
        return IconProblem::size;
    if (Sha256::of(data) != said.sha256)
        return IconProblem::sha256;
    const auto found = image_shape(data);
    if (!found || found->type != said.type)
        return IconProblem::type;
    shape = *found;
    return found->animated ? IconProblem::animated : IconProblem::none;
}

IconProblem icon_problem(const ServerIcon& icon, std::span<const std::byte> data) noexcept
{
    ImageShape shape;
    if (const IconProblem problem
        = detail::image_problem({ icon.size, icon.sha256, icon.type }, data, icon_limit, shape);
        problem != IconProblem::none)
        return problem;
    if (shape.width != shape.height || shape.width != icon.width || shape.width < icon_min_side
        || shape.width > icon_max_side)
        return IconProblem::dimensions;
    return IconProblem::none;
}

std::optional<ServerIcon> describe_icon(std::span<const std::byte> data, const Allocator& allocator)
{
    const auto shape = image_shape(data);
    if (!shape)
        return std::nullopt;
    ServerIcon icon(allocator);
    icon.sha256 = Sha256::of(data);
    icon.type.assign(shape->type);
    icon.width = shape->width;
    icon.size  = data.size();
    if (icon_problem(icon, data) != IconProblem::none)
        return std::nullopt;
    return icon;
}

} // namespace lantern
