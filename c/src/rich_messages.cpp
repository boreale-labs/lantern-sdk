// What a message of the server holds beyond its text (§ 5.9): what an app shows of it, and what an
// administrator's app or a server's own page writes (cpp/include/lantern/rich_messages.hpp).
#include "callbacks.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/rich_messages.hpp>

using namespace lantern_c;

static_assert(LANTERN_MESSAGE_IMAGE_MAX == lantern::message_image_limit);

std::optional<lantern::Vector<std::string_view>> lantern_c::names_of(
    std::uint32_t bits, std::span<const std::string_view> names, const lantern::Allocator& allocator)
{
    if ((bits >> names.size()) != 0)
        return std::nullopt;
    lantern::Vector<std::string_view> out(allocator);
    for (std::size_t i = 0; i < names.size(); ++i)
    {
        if ((bits >> i & 1U) != 0)
            out.push_back(names[i]);
    }
    return out;
}

std::uint32_t lantern_c::bits_of(
    std::span<const std::string_view> chosen, std::span<const std::string_view> names) noexcept
{
    std::uint32_t bits = 0;
    for (std::size_t i = 0; i < names.size(); ++i)
    {
        if (std::ranges::contains(chosen, names[i]))
            bits |= std::uint32_t { 1 } << i;
    }
    return bits;
}

namespace
{

using lantern::Allocator;
using lantern::MessageAction;
using lantern::MessageBlock;
using lantern::MessageRun;
using lantern::Vector;

// The names of the bits this library knows; an app may say more of it.
Vector<std::string_view> known_names(
    std::uint32_t bits, std::span<const std::string_view> names, const Allocator& allocator)
{
    return names_of(bits & ((std::uint32_t { 1 } << names.size()) - 1), names, allocator)
        .value_or(Vector<std::string_view>(allocator));
}

// The name of one bit; nothing for none, several, or one that is not known.
std::optional<std::string_view> name_of(std::uint32_t bit, std::span<const std::string_view> names) noexcept
{
    for (std::size_t i = 0; i < names.size(); ++i)
    {
        if (bit == std::uint32_t { 1 } << i)
            return names[i];
    }
    return std::nullopt;
}

bool copy_runs(const lantern_text_run* runs, std::size_t count, Vector<MessageRun>& out)
{
    if (runs == nullptr || count == 0)
        return false;
    out.reserve(count);
    for (const lantern_text_run& run : std::span(runs, count))
    {
        if (run.text == nullptr)
            return false;
        MessageRun& made = out.emplace_back();
        made.text.assign(run.text);
        if (run.bold)
            made.bold = true;
    }
    return true;
}

lantern_status add_block(lantern_message_content* content, MessageBlock&& block, lantern_error* error)
{
    content->rich.push_back(std::move(block));
    auto text = lantern::plain_rich(content->rich, content->text.get_allocator());
    if (!text)
    {
        content->rich.pop_back();
        return usage(error, "a block without a text");
    }
    content->text = std::move(*text);
    return ok(error);
}

lantern_status add_runs(lantern_message_content* content, std::string_view kind, const lantern_text_run* runs,
    std::size_t count, lantern_error* error)
{
    if (content == nullptr)
        return usage(error, "content is NULL");
    MessageBlock block(content->rich.get_allocator());
    block.kind.assign(kind);
    if (!copy_runs(runs, count, block.runs))
        return usage(error, "a block needs its runs, and each its text");
    return add_block(content, std::move(block), error);
}

lantern_status add_action(lantern_message_content* content, MessageAction&& action, lantern_error* error)
{
    if (content->actions.size() >= LANTERN_MESSAGE_ACTIONS_MAX)
        return usage(error, "a message has 3 buttons at most");
    content->actions.push_back(std::move(action));
    return ok(error);
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API bool lantern_show_message(
    const lantern_message* message, const lantern_message_abilities* abilities, lantern_shown_message* out)
{
    if (message == nullptr || abilities == nullptr || out == nullptr)
        return false;
    const lantern_message_abilities given = copy_struct(abilities);
    const Allocator allocator             = as(message)->id.get_allocator();
    const auto actions = known_names(given.actions, lantern::message_action_kinds, allocator);
    const auto screens = known_names(given.screens, lantern::message_screens, allocator);
    lantern::MessageAbilities able;
    able.actions = actions;
    able.screens = screens;
    if (const auto most = name_of(given.most, lantern::message_displays))
        able.most = *most;
    able.opening = given.opening;
    able.playing = given.playing;

    const lantern::ShownMessage shown = lantern::shown_message(*as(message), able, allocator);
    lantern_shown_message made {};
    made.level   = shown.level.data(); // one of message_levels: a literal
    made.badge   = shown.badge;
    made.display = bits_of(std::span(&shown.display, 1), lantern::message_displays);
    made.rich    = shown.rich;
    made.stop    = shown.stop;
    for (const std::size_t place : shown.actions)
    {
        if (made.action_count < LANTERN_MESSAGE_ACTIONS_MAX)
            made.actions[made.action_count++] = place;
    }
    give_struct(made, out);
    return true;
}

LANTERN_API lantern_status lantern_message_blocks_text(const lantern_message* message,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error)
{
    if (message == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto plain = lantern::plain_rich(as(message)->rich, Allocator(resource.get()));
    ok(error);
    if (!plain)
        return LANTERN_ABSENT;
    *out = give_string(resource.get(), std::move(*plain));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_link_host(
    const char* url, const lantern_allocator* allocator, lantern_string** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto host = lantern::link_host(text(url), Allocator(resource.get()));
    ok(error);
    if (!host)
        return LANTERN_ABSENT;
    *out = give_string(resource.get(), std::move(*host));
    return LANTERN_OK;
}

LANTERN_API lantern_icon_problem lantern_check_message_image(
    const lantern_message_image* image, const uint8_t* bytes, size_t size)
{
    if (image == nullptr || (bytes == nullptr && size != 0))
        return LANTERN_ICON_SIZE;
    return icon_problem_of(lantern::message_image_problem(
        *as(image), std::as_bytes(std::span(bytes, bytes == nullptr ? 0 : size))));
}

LANTERN_API lantern_status lantern_message_content_create(
    const lantern_allocator* allocator, lantern_message_content** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    *out = box_new<lantern_message_content>(resource.get(), Allocator(resource.get()));
    return ok(error);
}

LANTERN_API void lantern_message_content_free(lantern_message_content* content)
{
    unbox(content);
}

LANTERN_API lantern_status lantern_message_content_add_heading(
    lantern_message_content* content, const lantern_text_run* runs, size_t run_count, lantern_error* error)
{
    return add_runs(content, "heading", runs, run_count, error);
}

LANTERN_API lantern_status lantern_message_content_add_paragraph(
    lantern_message_content* content, const lantern_text_run* runs, size_t run_count, lantern_error* error)
{
    return add_runs(content, "paragraph", runs, run_count, error);
}

LANTERN_API lantern_status lantern_message_content_add_list(
    lantern_message_content* content, const lantern_text_item* items, size_t item_count, lantern_error* error)
{
    if (content == nullptr)
        return usage(error, "content is NULL");
    if (items == nullptr || item_count == 0)
        return usage(error, "a list needs its items");
    MessageBlock block(content->rich.get_allocator());
    block.kind.assign("list");
    block.items.reserve(item_count);
    for (const lantern_text_item& item : std::span(items, item_count))
    {
        if (!copy_runs(item.runs, item.run_count, block.items.emplace_back().runs))
            return usage(error, "an item needs its runs, and each its text");
    }
    return add_block(content, std::move(block), error);
}

LANTERN_API lantern_str lantern_message_content_text(const lantern_message_content* content)
{
    return content == nullptr ? empty_str() : view(content->text);
}

LANTERN_API lantern_status lantern_message_content_set_display(
    lantern_message_content* content, uint32_t display, lantern_error* error)
{
    if (content == nullptr)
        return usage(error, "content is NULL");
    const auto name
        = display == 0 ? std::optional<std::string_view> { "" } : name_of(display, lantern::message_displays);
    if (!name)
        return usage(error, "display is not one of the ways to be shown");
    content->display.assign(*name);
    return ok(error);
}

LANTERN_API lantern_status lantern_message_content_set_image(
    lantern_message_content* content, const uint8_t* sha256, lantern_error* error)
{
    if (content == nullptr)
        return usage(error, "content is NULL");
    content->image.reset();
    if (sha256 != nullptr)
        content->image = digest_of(sha256);
    return ok(error);
}

LANTERN_API lantern_status lantern_message_content_add_open_title(
    lantern_message_content* content, const char* platform, const char* title_id, lantern_error* error)
{
    if (content == nullptr || text(platform).empty() || text(title_id).empty())
        return usage(error, "content, platform and title_id are required");
    return add_action(
        content, lantern::open_title_action(platform, title_id, content->actions.get_allocator()), error);
}

LANTERN_API lantern_status lantern_message_content_add_open_homebrew(
    lantern_message_content* content, const char* platform, const char* homebrew, lantern_error* error)
{
    if (content == nullptr || text(platform).empty() || text(homebrew).empty())
        return usage(error, "content, platform and homebrew are required");
    return add_action(
        content, lantern::open_homebrew_action(platform, homebrew, content->actions.get_allocator()), error);
}

LANTERN_API lantern_status lantern_message_content_add_get_title(lantern_message_content* content,
    const char* platform, const char* title_id, const char* app_id, lantern_error* error)
{
    if (content == nullptr || text(platform).empty() || text(title_id).empty())
        return usage(error, "content, platform and title_id are required");
    return add_action(content,
        lantern::get_title_action(platform, title_id, text(app_id), content->actions.get_allocator()), error);
}

LANTERN_API lantern_status lantern_message_content_add_open_screen(
    lantern_message_content* content, uint32_t screen, lantern_error* error)
{
    if (content == nullptr)
        return usage(error, "content is NULL");
    const auto name = name_of(screen, lantern::message_screens);
    if (!name)
        return usage(error, "screen is not one of LANTERN_MESSAGE_SCREEN_*");
    return add_action(content, lantern::open_screen_action(*name, content->actions.get_allocator()), error);
}

LANTERN_API lantern_status lantern_message_content_add_answer(lantern_message_content* content,
    const lantern_text_choice* choices, size_t choice_count, lantern_error* error)
{
    if (content == nullptr)
        return usage(error, "content is NULL");
    if (choices == nullptr || choice_count < 2 || choice_count > 4)
        return usage(error, "an answer has 2 to 4 choices");
    MessageAction action = lantern::answer_action({}, content->actions.get_allocator());
    action.choices.reserve(choice_count);
    for (const lantern_text_choice& choice : std::span(choices, choice_count))
    {
        if (text(choice.id).empty() || text(choice.label).empty())
            return usage(error, "a choice needs its id and its label");
        lantern::MessageChoice& made = action.choices.emplace_back();
        made.id.assign(choice.id);
        made.label.assign(choice.label);
    }
    return add_action(content, std::move(action), error);
}

LANTERN_API lantern_status lantern_message_content_add_link(
    lantern_message_content* content, const char* url, const char* label, lantern_error* error)
{
    if (content == nullptr)
        return usage(error, "content is NULL");
    if (!lantern::link_host(text(url), content->actions.get_allocator()))
        return usage(error, "a link is an HTTPS address, in ASCII, without a user or a password");
    return add_action(
        content, lantern::link_action(url, text(label), content->actions.get_allocator()), error);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
