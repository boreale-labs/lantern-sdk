// What a server says of itself (§ 4.2), the app a device runs, and the check of a server's icon.
#include "callbacks.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include <lantern/icon.hpp>

using namespace lantern_c;

std::optional<lantern::ClientApp> lantern_c::client_app_of(
    const lantern_client_app_input* app, const lantern::Allocator& allocator)
{
    if (app == nullptr)
        return std::nullopt;
    const lantern_client_app_input given = copy_struct(app);
    lantern::ClientApp out(allocator);
    out.name.assign(text(given.name));
    out.version.assign(text(given.version));
    return out;
}

bool lantern_c::localized(
    const lantern_localized_text* texts, std::size_t count, lantern::Vector<lantern::LocalizedText>& out)
{
    if (texts == nullptr)
        return count == 0;
    out.reserve(count);
    for (const lantern_localized_text& one : std::span(texts, count))
    {
        if (one.language == nullptr || one.text == nullptr)
            return false;
        out.push_back({ one.language, one.text });
    }
    return true;
}

std::optional<lantern::ServerAbout> lantern_c::about_of(
    const lantern_server_about& about, lantern::Vector<lantern::LocalizedText>& texts)
{
    const lantern_server_about given = copy_struct(&about);
    if (!localized(given.texts, given.text_count, texts) || (given.icon == nullptr && given.icon_size != 0))
        return std::nullopt;
    lantern::ServerAbout out;
    out.provider = text(given.provider);
    out.text     = text(given.text);
    out.texts    = texts;
    if (given.icon != nullptr)
        out.icon = std::as_bytes(std::span(given.icon, given.icon_size));
    out.website     = text(given.website);
    out.account_url = text(given.account_url);
    return out;
}

lantern_icon_problem lantern_c::icon_problem_of(lantern::IconProblem problem) noexcept
{
    switch (problem)
    {
        case lantern::IconProblem::none:
            return LANTERN_ICON_OK;
        case lantern::IconProblem::size:
            return LANTERN_ICON_SIZE;
        case lantern::IconProblem::sha256:
            return LANTERN_ICON_SHA256;
        case lantern::IconProblem::type:
            return LANTERN_ICON_TYPE;
        case lantern::IconProblem::animated:
            return LANTERN_ICON_ANIMATED;
        case lantern::IconProblem::dimensions:
            return LANTERN_ICON_DIMENSIONS;
    }
    return LANTERN_ICON_TYPE;
}

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_icon_problem lantern_check_icon(
    const lantern_server_icon* icon, const uint8_t* bytes, size_t size)
{
    if (icon == nullptr || (bytes == nullptr && size != 0))
        return LANTERN_ICON_SIZE;
    return icon_problem_of(
        lantern::icon_problem(*as(icon), std::as_bytes(std::span(bytes, bytes == nullptr ? 0 : size))));
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
