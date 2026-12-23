// What a message of the server may hold beyond its text (SPEC.md § 5.9), for
// the client that shows it and the administrator's app that writes it: how
// much to show, its text in blocks, its image, its buttons. Nothing here
// draws or opens anything. Test vectors: spec/vectors/messages.json.
//
// `body` is always the whole text: a part that is not known, not wanted or
// not well formed is left out, never the text (L-5.9-28). Show `body`,
// `author` and every text of `rich` as plain text (L-5.9-21).
//
//   constexpr std::array<std::string_view, 3> buttons { "open_title", "answer", "open_screen" };
//   constexpr std::array<std::string_view, 1> screens { "downloads" };
//   const ShownMessage seen = shown_message(message, { .actions = buttons, .screens = screens });
//   // seen.display is "list", "brief" or "banner"; seen.actions the buttons to draw
//
// The rest is of the client: Client::message_image(), answer_message(),
// say_seen() and share_views() (client.hpp).
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/icon.hpp>
#include <lantern/memory.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// The levels of a server's message: `quiet` counts in no badge.
inline constexpr std::array<std::string_view, 3> message_levels { "quiet", "info", "important" };
// The ways to be shown, from the least to the most.
inline constexpr std::array<std::string_view, 4> message_displays { "list", "brief", "banner", "poster" };
// The kinds of buttons.
inline constexpr std::array<std::string_view, 6> message_action_kinds { "open_title", "open_homebrew",
    "get_title", "open_screen", "answer", "link" };
// The screens the button `open_screen` opens.
inline constexpr std::array<std::string_view, 5> message_screens { "updates", "downloads", "requests",
    "account", "telemetry" };

// The largest image, in bytes, and its smallest and largest sides, in pixels.
inline constexpr std::size_t message_image_limit        = std::size_t { 512 } * 1024;
inline constexpr std::uint32_t message_image_min_side   = 64;
inline constexpr std::uint32_t message_image_max_width  = 1280;
inline constexpr std::uint32_t message_image_max_height = 720;
// The most ids one request says were seen.
inline constexpr std::size_t message_seen_limit = 100;
// The longest address of a link, in bytes.
inline constexpr std::size_t message_link_limit = 512;

// The host of a link, in lower case and with its port when it has one, to show beside its label before
// anything opens (L-5.9-44). Nothing for an address that is not HTTPS, in ASCII, without a user or a
// password: show no button for it (L-5.9-45).
[[nodiscard]] std::optional<String> link_host(std::string_view url, const Allocator& allocator = {});

// The plain text of a message's blocks (L-5.9-34): what an administrator's app writes as `body`. Nothing
// when a block is of a kind that is not known, or not well formed: show `body` in place of them all
// (L-5.9-35).
[[nodiscard]] std::optional<String> plain_rich(
    std::span<const MessageBlock> rich, const Allocator& allocator = {});

// The first thing wrong with the bytes of a message's image, before anything decodes them (L-5.9-38). With
// a problem, a client shows the message without it, and no error. Client::message_image() reads and checks
// it.
[[nodiscard]] IconProblem message_image_problem(
    const MessageImage& image, std::span<const std::byte> data) noexcept;

// What an app can do with a message, now.
struct MessageAbilities
{
    // The kinds of buttons it has, without `get_title` when it downloads nothing.
    std::span<const std::string_view> actions;
    // The screens it has, for this device and this user.
    std::span<const std::string_view> screens;
    // The most its user lets this server show: `banner` until they allow a poster for it (L-5.9-30).
    std::string_view most = "banner";
    // Whether the app is opening, the only moment for a poster.
    bool opening = false;
    // Whether a game runs, and nothing is shown over it (L-5.9-32).
    bool playing = false;
};

// What to show of a message. Its texts are static.
struct ShownMessage
{
    std::string_view level; // one of message_levels: `info` for one that is not known
    bool badge = false; // whether it counts among the unread ones
    std::string_view display; // how to show it, at most: one of message_displays
    bool rich = false; // whether to show its blocks (`rich`), and not its `body`
    Vector<std::size_t> actions; // the places in `message.actions` of the buttons to show
    bool stop = false; // whether to say that telemetry chose it, and lead to stopping that (L-5.9-50)
};

// What an app shows of a message of the server: never more than the message asks, nor than its user allows
// (L-5.9-29).
[[nodiscard]] ShownMessage shown_message(
    const Message& message, const MessageAbilities& abilities, const Allocator& allocator = {});

// What an administrator's app, or a server's own page, writes. Each is a plain structure: an app that reads
// its texts from elsewhere fills it itself.

struct TextRun
{
    std::string_view text;
    bool bold = false;
};

// A heading, of one line.
[[nodiscard]] MessageBlock heading_block(
    std::initializer_list<TextRun> runs, const Allocator& allocator = {});
// A paragraph, whose runs may hold line feeds.
[[nodiscard]] MessageBlock paragraph_block(
    std::initializer_list<TextRun> runs, const Allocator& allocator = {});
// A list, of items of one line.
[[nodiscard]] MessageBlock list_block(
    std::initializer_list<std::initializer_list<TextRun>> items, const Allocator& allocator = {});

// Opens a title's page, or a homebrew's.
[[nodiscard]] MessageAction open_title_action(
    std::string_view platform, std::string_view title_id, const Allocator& allocator = {});
[[nodiscard]] MessageAction open_homebrew_action(
    std::string_view platform, std::string_view homebrew, const Allocator& allocator = {});
// Offers to download a title, or one of its apps (`app_id`).
[[nodiscard]] MessageAction get_title_action(std::string_view platform, std::string_view title_id,
    std::string_view app_id = {}, const Allocator& allocator = {});
// Opens one of message_screens.
[[nodiscard]] MessageAction open_screen_action(std::string_view screen, const Allocator& allocator = {});
// Asks for one of 2 to 4 choices, each an id and a label.
[[nodiscard]] MessageAction answer_action(
    std::initializer_list<std::pair<std::string_view, std::string_view>> choices,
    const Allocator& allocator = {});
// Opens an HTTPS address elsewhere, whose host the app shows (link_host()).
[[nodiscard]] MessageAction link_action(
    std::string_view url, std::string_view label = {}, const Allocator& allocator = {});

// Gives a message its text in blocks: `body` becomes their plain text (L-5.9-34). False, and nothing
// changed, when plain_rich() knows none.
[[nodiscard]] bool set_rich(AdminMessageCreate& message, Vector<MessageBlock> rich);

} // namespace lantern
