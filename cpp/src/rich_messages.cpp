// What a message holds beyond its text (rich_messages.hpp), on the reader's side.
#include <lantern/rich_messages.hpp>

#include <algorithm>

#include "image_internal.hpp"

namespace lantern
{

namespace
{

constexpr std::string_view https = "https://";

constexpr bool is_digit(char c) noexcept
{
    return c >= '0' && c <= '9';
}

constexpr bool is_alnum(char c) noexcept
{
    return is_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

// `[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*`
bool is_host_name(std::string_view host) noexcept
{
    char before = '.';
    for (const char c : host)
    {
        if (c == '.' ? before == '.' : !is_alnum(c) && c != '-')
            return false;
        before = c;
    }
    return before != '.';
}

// `\[[0-9A-Fa-f:.]+\]`
bool is_host_address(std::string_view host) noexcept
{
    return host.size() > 2 && host.starts_with('[') && host.ends_with(']')
        && std::ranges::all_of(host.substr(1, host.size() - 2),
            [](char c) {
                return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':'
                    || c == '.';
            });
}

// The host and the port of a link of the form L-5.9-45 has; empty for another.
std::string_view authority_of(std::string_view url) noexcept
{
    if (url.size() > message_link_limit || !url.starts_with(https))
        return {};
    url.remove_prefix(https.size());
    const std::string_view authority = url.substr(0, url.find_first_of("/?#"));
    if (!std::ranges::all_of(
            url.substr(authority.size()), [](char c) { return c >= '!' && c <= '~' && c != '\\'; }))
        return {};
    std::string_view host   = authority;
    const std::size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos && !authority.ends_with(']'))
    {
        const std::string_view port = authority.substr(colon + 1);
        if (port.empty() || port.size() > 5 || !std::ranges::all_of(port, is_digit))
            return {};
        host = authority.substr(0, colon);
    }
    return is_host_name(host) || is_host_address(host) ? authority : std::string_view {};
}

enum class BlockForm : std::uint8_t
{
    unknown,
    runs,
    items,
};

// How a block's text is read: a field that was not of its form was left out as the message was read, and the
// block is then of no form known.
BlockForm form_of(const MessageBlock& block) noexcept
{
    if (block.kind == "heading" || block.kind == "paragraph")
        return block.runs.empty() ? BlockForm::unknown : BlockForm::runs;
    if (block.kind == "list" && !block.items.empty())
        return BlockForm::items;
    return BlockForm::unknown;
}

bool is_readable(std::span<const MessageBlock> rich) noexcept
{
    return !rich.empty()
        && std::ranges::none_of(
            rich, [](const MessageBlock& block) { return form_of(block) == BlockForm::unknown; });
}

void append_runs(String& out, const Vector<MessageRun>& runs)
{
    for (const MessageRun& run : runs)
        out.append(run.text);
}

// A display's place in message_displays; nothing for one that is not known.
std::optional<std::size_t> rank_of(std::string_view display) noexcept
{
    for (std::size_t rank = 0; rank < message_displays.size(); ++rank)
    {
        if (message_displays[rank] == display)
            return rank;
    }
    return std::nullopt;
}

// Whether to show a button (L-5.9-42, L-5.9-45).
bool is_usable(const MessageAction& action, const MessageAbilities& abilities) noexcept
{
    const std::string_view kind = action.kind;
    if (!std::ranges::contains(message_action_kinds, kind) || !std::ranges::contains(abilities.actions, kind))
        return false;
    if (kind == "open_screen")
        return std::ranges::contains(message_screens, std::string_view(action.screen))
            && std::ranges::contains(abilities.screens, std::string_view(action.screen));
    if (kind == "link")
        return !authority_of(action.url).empty();
    if (kind == "answer")
        return !action.choices.empty();
    return !action.platform.empty() && !(kind == "open_homebrew" ? action.homebrew : action.title_id).empty();
}

Vector<MessageRun> runs_of(std::initializer_list<TextRun> runs, const Allocator& allocator)
{
    Vector<MessageRun> out(allocator);
    out.reserve(runs.size());
    for (const TextRun& run : runs)
    {
        MessageRun& made = out.emplace_back();
        made.text        = run.text;
        if (run.bold)
            made.bold = true;
    }
    return out;
}

MessageAction action_of(std::string_view kind, const Allocator& allocator)
{
    MessageAction action(allocator);
    action.kind = kind;
    return action;
}

} // namespace

std::optional<String> link_host(std::string_view url, const Allocator& allocator)
{
    const std::string_view authority = authority_of(url);
    if (authority.empty())
        return std::nullopt;
    String host(authority, allocator);
    for (char& c : host)
    {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    }
    return host;
}

std::optional<String> plain_rich(std::span<const MessageBlock> rich, const Allocator& allocator)
{
    if (!is_readable(rich))
        return std::nullopt;
    String out(allocator);
    for (std::size_t i = 0; i < rich.size(); ++i)
    {
        const MessageBlock& block = rich[i];
        if (i > 0)
            out.append("\n\n");
        if (form_of(block) == BlockForm::runs)
        {
            append_runs(out, block.runs);
            continue;
        }
        for (std::size_t j = 0; j < block.items.size(); ++j)
        {
            out.append(j > 0 ? "\n- " : "- ");
            append_runs(out, block.items[j].runs);
        }
    }
    return out;
}

IconProblem message_image_problem(const MessageImage& image, std::span<const std::byte> data) noexcept
{
    const detail::SaidImage said { image.size, image.sha256, image.type };
    ImageShape shape;
    if (const IconProblem problem = detail::image_problem(said, data, message_image_limit, shape);
        problem != IconProblem::none)
        return problem;
    if (shape.width != image.width || shape.height != image.height
        || !detail::is_message_image_size(shape.width, shape.height))
        return IconProblem::dimensions;
    return IconProblem::none;
}

ShownMessage shown_message(
    const Message& message, const MessageAbilities& abilities, const Allocator& allocator)
{
    constexpr std::size_t list   = 0;
    constexpr std::size_t brief  = 1;
    constexpr std::size_t banner = 2;
    const bool unread            = !message.read.value_or(false);
    ShownMessage out { .level = "info", // for one to come too
        .badge                = false,
        .display              = {},
        .rich                 = is_readable(message.rich),
        .actions              = Vector<std::size_t>(allocator),
        .stop                 = message.targeted.value_or(false) };
    for (const std::string_view level : message_levels)
    {
        if (message.level == level)
            out.level = level;
    }
    const bool quiet = out.level == "quiet";
    out.badge        = unread && !quiet;

    std::size_t display = list;
    if (out.badge && !abilities.playing)
        display
            = std::min(rank_of(message.display).value_or(brief), rank_of(abilities.most).value_or(banner));
    if (!abilities.opening)
        display = std::min(display, banner);
    if (message.expires.empty())
        display = std::min(display, brief);
    out.display = message_displays[display];

    for (std::size_t i = 0; i < message.actions.size(); ++i)
    {
        if (is_usable(message.actions[i], abilities))
            out.actions.push_back(i);
    }
    return out;
}

MessageBlock heading_block(std::initializer_list<TextRun> runs, const Allocator& allocator)
{
    MessageBlock block(allocator);
    block.kind = "heading";
    block.runs = runs_of(runs, allocator);
    return block;
}

MessageBlock paragraph_block(std::initializer_list<TextRun> runs, const Allocator& allocator)
{
    MessageBlock block(allocator);
    block.kind = "paragraph";
    block.runs = runs_of(runs, allocator);
    return block;
}

MessageBlock list_block(
    std::initializer_list<std::initializer_list<TextRun>> items, const Allocator& allocator)
{
    MessageBlock block(allocator);
    block.kind = "list";
    block.items.reserve(items.size());
    for (const auto& runs : items)
        block.items.emplace_back().runs = runs_of(runs, allocator);
    return block;
}

MessageAction open_title_action(
    std::string_view platform, std::string_view title_id, const Allocator& allocator)
{
    MessageAction action = action_of("open_title", allocator);
    action.platform      = platform;
    action.title_id      = title_id;
    return action;
}

MessageAction open_homebrew_action(
    std::string_view platform, std::string_view homebrew, const Allocator& allocator)
{
    MessageAction action = action_of("open_homebrew", allocator);
    action.platform      = platform;
    action.homebrew      = homebrew;
    return action;
}

MessageAction get_title_action(
    std::string_view platform, std::string_view title_id, std::string_view app_id, const Allocator& allocator)
{
    MessageAction action = action_of("get_title", allocator);
    action.platform      = platform;
    action.title_id      = title_id;
    action.app_id        = app_id;
    return action;
}

MessageAction open_screen_action(std::string_view screen, const Allocator& allocator)
{
    MessageAction action = action_of("open_screen", allocator);
    action.screen        = screen;
    return action;
}

MessageAction answer_action(
    std::initializer_list<std::pair<std::string_view, std::string_view>> choices, const Allocator& allocator)
{
    MessageAction action = action_of("answer", allocator);
    action.choices.reserve(choices.size());
    for (const auto& [id, label] : choices)
    {
        MessageChoice& choice = action.choices.emplace_back();
        choice.id             = id;
        choice.label          = label;
    }
    return action;
}

MessageAction link_action(std::string_view url, std::string_view label, const Allocator& allocator)
{
    MessageAction action = action_of("link", allocator);
    action.url           = url;
    action.label         = label;
    return action;
}

bool set_rich(AdminMessageCreate& message, Vector<MessageBlock> rich)
{
    auto body = plain_rich(rich, message.body.get_allocator());
    if (!body)
        return false;
    message.body = std::move(*body);
    message.rich = std::move(rich);
    return true;
}

} // namespace lantern
