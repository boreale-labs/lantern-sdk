// What an administrator's message may hold beyond a text (message_parts_internal.hpp).
#include "message_parts_internal.hpp"

#include <algorithm>
#include <array>
#include <span>

#include <lantern/deflate.hpp>
#include <lantern/document.hpp>
#include <lantern/profiles.hpp>
#include <lantern/sha256.hpp>

#include "image_internal.hpp"
#include "persist_internal.hpp"
#include "text_internal.hpp"

namespace lantern::detail
{

namespace
{

constexpr std::size_t buttons_limit    = 3;
constexpr std::size_t runs_limit       = 64;
constexpr std::size_t items_limit      = 32;
constexpr std::size_t label_limit      = 80;
constexpr std::size_t choice_limit     = 32;
constexpr std::size_t blocks_limit     = 64;
constexpr std::uint32_t least_of_image = 65536;

// The bit of a word in its vocabulary; 0 for one it does not have.
std::uint8_t bit_of(std::span<const std::string_view> words, std::string_view word) noexcept
{
    const auto found = std::ranges::find(words, word);
    return found == words.end()
        ? std::uint8_t { 0 }
        : static_cast<std::uint8_t>(1U << static_cast<unsigned>(found - words.begin()));
}

// The bits of `given`; nothing when one is not among `words`, or is there twice.
std::optional<std::uint8_t> bits_of(
    std::span<const std::string_view> words, const Vector<std::string_view>& given) noexcept
{
    std::uint8_t bits = 0;
    for (const std::string_view word : given)
    {
        const std::uint8_t bit = bit_of(words, word);
        if (bit == 0 || (bits & bit) != 0)
            return std::nullopt;
        bits = static_cast<std::uint8_t>(bits | bit);
    }
    return bits;
}

Vector<std::string_view> words_of(
    std::span<const std::string_view> words, std::uint8_t bits, const Allocator& allocator)
{
    Vector<std::string_view> out(allocator);
    for (const std::string_view word : words)
    {
        if ((bits & bit_of(words, word)) != 0)
            out.push_back(word);
    }
    return out;
}

String joined(std::string_view before, const Vector<std::string_view>& words, const Allocator& allocator)
{
    String out(before, allocator);
    for (std::size_t i = 0; i < words.size(); ++i)
    {
        if (i > 0)
            out.append(", ");
        out.append(words[i]);
    }
    out.push_back('.');
    return out;
}

// A list of a document, each of its items an object; false for anything else.
template <class T>
bool read_list(const json::Value& value, std::size_t most, Vector<T>& out, const Allocator& allocator)
{
    if (!value.is_array() || value.items().empty() || value.items().size() > most)
        return false;
    String raw(allocator);
    json::Writer w(raw);
    w.value(value);
    const DecodeOptions options { json::Limits {}, allocator.resource() };
    Vector<char> scratch(options.limits.max_string, allocator);
    BindContext c(raw, options, scratch);
    return c.array(out, most, "message", [&](T& item) { return bind(c, item); });
}

// The runs of a heading, of a paragraph (`lines`: they may hold line feeds) or of an item, without the rest.
Refusal check_runs(Vector<MessageRun>& runs, bool lines, const Allocator& allocator)
{
    if (runs.empty() || runs.size() > runs_limit)
        return String("runs is a list of 1 to 64 {text, bold?}.", allocator);
    bool blank = true;
    for (MessageRun& run : runs)
    {
        if (run.text.empty() || !is_plain_text(run.text, lines))
            return String("A run has a text, not empty, without control characters; a line feed is for a "
                          "paragraph.",
                allocator);
        blank = blank && is_blank(run.text);
        if (!run.bold.value_or(false))
            run.bold.reset();
    }
    if (blank)
        return String("The runs are blank together.", allocator);
    return std::nullopt;
}

Refusal check_rich(
    Vector<MessageBlock>& rich, std::uint32_t most, std::string_view body, const Allocator& allocator)
{
    if (rich.empty() || rich.size() > most)
        return String("rich is a list of blocks, no more than limits.message_rich.", allocator);
    for (MessageBlock& block : rich)
    {
        if (block.kind == "heading" || block.kind == "paragraph")
        {
            block.items.clear();
            if (auto wrong = check_runs(block.runs, block.kind == "paragraph", allocator))
                return wrong;
        }
        else if (block.kind == "list")
        {
            block.runs.clear();
            if (block.items.empty() || block.items.size() > items_limit)
                return String("items is a list of 1 to 32 {runs}.", allocator);
            for (MessageBlockItem& item : block.items)
            {
                if (auto wrong = check_runs(item.runs, false, allocator))
                    return wrong;
            }
        }
        else
        {
            return String("A block is a heading, a paragraph or a list.", allocator);
        }
    }
    const auto plain = plain_rich(rich, allocator);
    if (!plain || *plain != body) // L-5.9-34
        return String("The plain text of rich is not body.", allocator);
    return std::nullopt;
}

bool is_label(std::string_view label) noexcept
{
    return label.size() <= label_limit && is_plain_text(label, false) && !is_blank(label);
}

bool is_choice_id(std::string_view id) noexcept
{
    return !id.empty() && id.size() <= choice_limit
        && std::ranges::all_of(id,
            [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'; });
}

// An app's id, whatever the type of the app.
bool is_app_of(std::string_view platform, std::string_view title_id, std::string_view app_id)
{
    if (!is_core_id(app_id))
        return false;
    const Profile* profile = find_profile(platform);
    return profile == nullptr || profile->app_id == nullptr || profile->app_types.empty()
        || std::ranges::any_of(profile->app_types,
            [&](std::string_view type) { return profile->app_id(type, title_id, app_id); });
}

Refusal check_action(MessageAction& action, const Allocator& allocator)
{
    MessageAction kept(allocator);
    kept.kind = action.kind;
    if (action.kind == "open_title" || action.kind == "get_title")
    {
        if (!is_platform_name(action.platform) || !is_title_of(action.platform, action.title_id))
            return String("open_title and get_title need a platform and a title_id.", allocator);
        if (action.kind == "get_title" && !action.app_id.empty())
        {
            if (!is_app_of(action.platform, action.title_id, action.app_id))
                return String("app_id is an app's id.", allocator);
            kept.app_id = action.app_id;
        }
        kept.platform = action.platform;
        kept.title_id = action.title_id;
    }
    else if (action.kind == "open_homebrew")
    {
        if (!is_platform_name(action.platform) || !is_homebrew_id(action.homebrew))
            return String("open_homebrew needs a platform and a homebrew's id.", allocator);
        kept.platform = action.platform;
        kept.homebrew = action.homebrew;
    }
    else if (action.kind == "open_screen")
    {
        if (!std::ranges::contains(message_screens, std::string_view(action.screen)))
            return String("screen is one of updates, downloads, requests, account, telemetry.", allocator);
        kept.screen = action.screen;
    }
    else if (action.kind == "answer")
    {
        if (action.choices.size() < 2 || action.choices.size() > 4)
            return String("choices is a list of 2 to 4 {id, label}.", allocator);
        for (const MessageChoice& choice : action.choices)
        {
            if (!is_choice_id(choice.id)
                || std::ranges::count(action.choices, choice.id, &MessageChoice::id) != 1)
                return String(
                    "Each choice has an id of its own: 1 to 32 lower-case letters, digits, _ and -.",
                    allocator);
            if (!is_label(choice.label))
                return String("A label is one line of 80 bytes at most, not blank.", allocator);
        }
        kept.choices = std::move(action.choices);
    }
    else // a link: `kinds` has no other
    {
        if (!link_host(action.url, allocator))
            return String("url is an HTTPS address, in ASCII, of 512 bytes at most, without a user or a "
                          "password.",
                allocator);
        if (!action.label.empty() && !is_label(action.label))
            return String("A label is one line of 80 bytes at most, not blank.", allocator);
        kept.url   = action.url;
        kept.label = action.label;
    }
    action = std::move(kept);
    return std::nullopt;
}

// 1 to 3 buttons of those offered, an answer once at most (L-5.9-46).
Refusal check_actions(Vector<MessageAction>& actions, const OfferedParts& offered, const Allocator& allocator)
{
    if (actions.empty() || actions.size() > buttons_limit)
        return String("actions is a list of 1 to 3 buttons.", allocator);
    if (!std::ranges::all_of(actions, [&](const MessageAction& a) { return offered.has_action(a.kind); }))
        return joined("This server takes these buttons: ",
            words_of(message_action_kinds, offered.actions, allocator), allocator);
    if (std::ranges::count(actions, "answer", &MessageAction::kind) > 1)
        return String("A message asks for one answer at most.", allocator);
    for (MessageAction& action : actions)
    {
        if (auto wrong = check_action(action, allocator))
            return wrong;
    }
    return std::nullopt;
}

using Bytes = std::span<const std::byte>;

struct Size
{
    std::uint32_t width  = 0;
    std::uint32_t height = 0;
};

using ReadSize = std::expected<Size, std::string_view>;

std::uint32_t number(Bytes data, std::size_t at, std::size_t size) noexcept
{
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < size; ++i)
        value = value << 8U | std::to_integer<std::uint32_t>(data[at + i]);
    return value;
}

// The size of a whole, still PNG: its chunks, their CRC, IEND last.
ReadSize png_size(Bytes data) noexcept
{
    constexpr std::size_t signature = 8;
    constexpr std::size_t around    = 12; // a chunk's length, name and CRC
    const auto name                 = [](std::string_view text)
    { return number(std::as_bytes(std::span(text.data(), text.size())), 0, 4); };
    std::optional<Size> size;
    bool pixels = false;
    for (Bytes rest = data.subspan(signature); rest.size() >= around;)
    {
        const std::size_t length = number(rest, 0, 4);
        if (length > rest.size() - around)
            break;
        const std::uint32_t kind = number(rest, 4, 4);
        if (gzip_crc32(rest.subspan(4, length + 4)) != number(rest, 8 + length, 4))
            return std::unexpected("a PNG chunk whose CRC is wrong");
        if (size.has_value() == (kind == name("IHDR")))
            return std::unexpected("a PNG has one IHDR, its first chunk");
        if (!size)
        {
            if (length != 13)
                return std::unexpected("an IHDR is 13 bytes");
            size = Size { number(rest, 8, 4), number(rest, 12, 4) };
        }
        if (kind == name("acTL"))
            return std::unexpected("an animated PNG");
        pixels = pixels || kind == name("IDAT");
        if (kind == name("IEND"))
        {
            if (!pixels)
                return std::unexpected("a PNG without pixels");
            return *size;
        }
        rest = rest.subspan(length + around);
    }
    return std::unexpected("a PNG cut short");
}

// The size of a JPEG, from its frame header; its scan and its end marker must be there.
ReadSize jpeg_size(Bytes data) noexcept
{
    constexpr std::byte mark { 0xFF };
    std::optional<Size> size;
    for (Bytes rest = data.subspan(2); rest.size() >= 4 && rest[0] == mark;)
    {
        if (rest[1] == mark) // a fill byte
        {
            rest = rest.subspan(1);
            continue;
        }
        const auto marker        = std::to_integer<unsigned>(rest[1]);
        const std::size_t length = number(rest, 2, 2); // its own two bytes included
        if (length < 2 || length > rest.size() - 2)
            break;
        // DHT, JPG and DAC are no frame headers
        if (marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC)
        {
            if (length < 8 || size)
                return std::unexpected("a JPEG has one frame header");
            size = Size { number(rest, 7, 2), number(rest, 5, 2) };
        }
        rest = rest.subspan(2 + length);
        if (marker == 0xDA) // the scan: what follows is pixels, up to the end marker
        {
            constexpr std::array<std::byte, 2> end { mark, std::byte { 0xD9 } };
            if (!size || std::ranges::search(rest, end).empty())
                break;
            return *size;
        }
    }
    return std::unexpected("a JPEG cut short");
}

} // namespace

bool OfferedParts::has_level(std::string_view level) const noexcept
{
    return (quiet || level != "quiet") && std::ranges::contains(message_levels, level);
}

bool OfferedParts::has_display(std::string_view display) const noexcept
{
    return (displays & bit_of(message_displays, display)) != 0;
}

bool OfferedParts::has_action(std::string_view kind) const noexcept
{
    return (actions & bit_of(message_action_kinds, kind)) != 0;
}

Result<OfferedParts> offered_parts(const MessageParts& parts)
{
    const auto displays = bits_of(message_displays, parts.displays);
    if (!displays)
        return fail(Category::usage,
            "message_parts.displays: among list, brief, banner and poster, each once (SPEC.md 5.9)");
    const auto actions = bits_of(message_action_kinds, parts.actions);
    if (!actions)
        return fail(Category::usage,
            "message_parts.actions: among open_title, open_homebrew, get_title, open_screen, answer and "
            "link, each once (SPEC.md 5.9)");
    if (parts.rich > blocks_limit)
        return fail(Category::usage, "message_parts.rich: 1 to 64 blocks, or 0 (SPEC.md 5.9)");
    if (parts.image != 0 && (parts.image < least_of_image || parts.image > message_image_limit))
        return fail(Category::usage, "message_parts.image: 65536 to 524288 bytes, or 0 (SPEC.md 5.9)");
    return OfferedParts { parts.quiet, parts.views, *displays, *actions, parts.rich, parts.image };
}

MessageParts parts_of(const OfferedParts& offered, const Allocator& allocator)
{
    return MessageParts { .quiet = offered.quiet,
        .displays                = words_of(message_displays, offered.displays, allocator),
        .rich                    = offered.rich,
        .image                   = offered.image,
        .actions                 = words_of(message_action_kinds, offered.actions, allocator),
        .views                   = offered.views };
}

Refusal read_parts(const json::Value& root, GivenParts& out, const Allocator& allocator)
{
    const auto member = [&](const json::Value& object, std::string_view key) -> const json::Value*
    {
        const json::Value* value = object.find(key);
        return value != nullptr && value->kind() != json::Kind::null ? value : nullptr;
    };
    if (const json::Value* display = member(root, "display"); display != nullptr)
    {
        if (!display->is_string())
            return String("display is a text.", allocator);
        out.display = display->text();
    }
    if (const json::Value* rich = member(root, "rich"); rich != nullptr)
    {
        if (!read_list(*rich, blocks_limit, out.rich.emplace(allocator), allocator))
            return String("rich is a list of blocks: headings, paragraphs and lists.", allocator);
    }
    if (const json::Value* image = member(root, "image"); image != nullptr)
    {
        const json::Value* sha256 = image->is_object() ? image->find("sha256") : nullptr;
        out.image = sha256 != nullptr && sha256->is_string() ? digest_of(sha256->text()) : std::nullopt;
        if (!out.image)
            return String("image is {sha256}, that of an image sent before.", allocator);
    }
    if (const json::Value* actions = member(root, "actions"); actions != nullptr)
    {
        Vector<MessageAction>& read = out.actions.emplace(allocator);
        if (!read_list(*actions, buttons_limit, read, allocator))
            return String("actions is a list of 1 to 3 buttons.", allocator);
        // What a button may be without is left out when it is not of its form: here it is refused
        for (std::size_t i = 0; i < read.size(); ++i)
        {
            const json::Value& given = actions->items()[i];
            if (read[i].kind == "link" && read[i].label.empty() && member(given, "label") != nullptr)
                return String("A label is one line of 80 bytes at most, not blank.", allocator);
            if (read[i].kind == "get_title" && read[i].app_id.empty() && member(given, "app_id") != nullptr)
                return String("app_id is an app's id.", allocator);
        }
    }
    return std::nullopt;
}

Refusal check_parts(GivenParts& parts, const OfferedParts& offered, std::string_view body,
    std::string_view level, bool expires, const Allocator& allocator)
{
    const std::array<std::tuple<std::string_view, bool, bool>, 4> given {
        std::tuple { std::string_view("display"), parts.display.has_value(), offered.displays != 0 },
        std::tuple { std::string_view("rich"), parts.rich.has_value(), offered.rich > 0 },
        std::tuple { std::string_view("image"), parts.image.has_value(), offered.image > 0 },
        std::tuple { std::string_view("actions"), parts.actions.has_value(), offered.actions != 0 },
    };
    for (const auto& [part, has, on] : given)
    {
        if (!has || on)
            continue;
        String why("This server takes no ", allocator);
        why.append(part);
        why.append(" in a message.");
        return why;
    }
    if (parts.display)
    {
        const std::string_view display = *parts.display;
        if (!offered.has_display(display))
            return joined(
                "display is one of ", words_of(message_displays, offered.displays, allocator), allocator);
        if ((display == "banner" || display == "poster") && !expires) // L-5.9-33
            return String("A banner or a poster needs expires.", allocator);
        if (level == "quiet" && display != "list")
            return String("A quiet message stays in the list.", allocator);
    }
    if (parts.rich)
    {
        if (auto wrong = check_rich(*parts.rich, offered.rich, body, allocator))
            return wrong;
    }
    if (parts.actions)
        return check_actions(*parts.actions, offered, allocator);
    return std::nullopt;
}

std::expected<MessageImage, std::string_view> describe_message_image(
    std::span<const std::byte> data, const Allocator& allocator)
{
    const auto begins = [&](std::string_view text)
    {
        return data.size() >= text.size()
            && std::ranges::equal(data.first(text.size()), std::as_bytes(std::span(text)));
    };
    const bool png = begins("\x89PNG\r\n\x1a\n");
    if (!png && !begins("\xff\xd8\xff"))
        return std::unexpected("neither a PNG nor a JPEG");
    const auto size = png ? png_size(data) : jpeg_size(data);
    if (!size)
        return std::unexpected(size.error());
    if (!is_message_image_size(size->width, size->height))
        return std::unexpected("not of 64x64 to 1280x720 pixels");
    MessageImage image(allocator);
    image.sha256 = Sha256::of(data);
    image.type   = png ? "image/png" : "image/jpeg";
    image.width  = size->width;
    image.height = size->height;
    image.size   = data.size();
    return image;
}

std::optional<Digest> digest_of(std::string_view hex) noexcept
{
    Digest out {};
    if (std::ranges::any_of(hex, [](char c) { return c >= 'A' && c <= 'F'; }) || !hex_decode(hex, out))
        return std::nullopt;
    return out;
}

bool is_title_of(std::string_view platform, std::string_view title_id)
{
    const Profile* profile = find_profile(platform);
    return is_core_id(title_id)
        && (profile == nullptr || profile->title_id == nullptr || profile->title_id(title_id));
}

} // namespace lantern::detail
