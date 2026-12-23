// What an administrator's message may hold beyond a text (SPEC.md § 5.9), on
// the server's side: what its owner offers of it, and its readers. A part is
// refused, never dropped in silence (L-5.9-26). Not installed.
#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/error.hpp>
#include <lantern/json.hpp>
#include <lantern/messages.hpp>
#include <lantern/rich_messages.hpp>

namespace lantern::detail
{

// A MessageParts the server has checked: a bit for each word of message_displays and message_action_kinds.
struct OfferedParts
{
    bool quiet            = false;
    bool views            = false;
    std::uint8_t displays = 0;
    std::uint8_t actions  = 0;
    std::uint32_t rich    = 0;
    std::uint32_t image   = 0;

    [[nodiscard]] bool has_level(std::string_view level) const noexcept;
    [[nodiscard]] bool has_display(std::string_view display) const noexcept;
    [[nodiscard]] bool has_action(std::string_view kind) const noexcept;
    [[nodiscard]] bool any() const noexcept
    {
        return quiet || views || displays != 0 || actions != 0 || rich > 0 || image > 0;
    }
};

// Category::usage for a part that is not one of the specification's.
[[nodiscard]] Result<OfferedParts> offered_parts(const MessageParts& parts);
[[nodiscard]] MessageParts parts_of(const OfferedParts& offered, const Allocator& allocator);

// The parts of a message, as its writer gives them.
struct GivenParts
{
    std::optional<std::string_view> display;
    std::optional<Vector<MessageBlock>> rich;
    std::optional<Digest> image;
    std::optional<Vector<MessageAction>> actions;
};

// Why a message is refused.
using Refusal = std::optional<String>;

// The parts in a message's document, whose texts `out.display` views.
[[nodiscard]] Refusal read_parts(const json::Value& root, GivenParts& out, const Allocator& allocator);

// Checks the parts of a message of that body and level against what the server offers, and leaves in them
// what the specification defines alone.
[[nodiscard]] Refusal check_parts(GivenParts& parts, const OfferedParts& offered, std::string_view body,
    std::string_view level, bool expires, const Allocator& allocator);

// What a message's document says of an image of these bytes (`url` left empty); why not for one that is not a
// PNG or a JPEG, whole, not animated, of 64x64 to 1280x720 pixels (L-5.9-36). Its structure is read, and no
// pixel decoded.
[[nodiscard]] std::expected<MessageImage, std::string_view> describe_message_image(
    std::span<const std::byte> data, const Allocator& allocator);

// 64 lower-case hex digits.
[[nodiscard]] std::optional<Digest> digest_of(std::string_view hex) noexcept;
[[nodiscard]] bool is_title_of(std::string_view platform, std::string_view title_id);

} // namespace lantern::detail
