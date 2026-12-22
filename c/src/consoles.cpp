// The console a package is made for (§ 6.1, § 8.2, Annex A.1), over cpp/include/lantern/consoles.hpp.
#include <lantern/consoles.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include "internal.hpp"

using namespace lantern_c;

static_assert(LANTERN_PROGRAM_HEAD == lantern::program_head);

namespace
{

lantern_console_check check_of(lantern::ConsoleCheck check) noexcept
{
    switch (check)
    {
        case lantern::ConsoleCheck::listed:
            return LANTERN_CONSOLE_LISTED;
        case lantern::ConsoleCheck::other:
            return LANTERN_CONSOLE_OTHER;
        case lantern::ConsoleCheck::unsaid:
            break;
    }
    return LANTERN_CONSOLE_UNSAID;
}

std::optional<std::string_view> stated_of(const char* stated) noexcept
{
    const std::string_view given = text(stated);
    return given.empty() ? std::nullopt : std::optional<std::string_view>(given);
}

std::span<const std::byte> bytes_of(const std::uint8_t* bytes, std::size_t size) noexcept
{
    return std::as_bytes(std::span(bytes, bytes == nullptr ? 0 : size));
}

// The names are views of literals: NUL-terminated
lantern_str name_of(std::optional<std::string_view> console) noexcept
{
    return console ? lantern_str { console->data(), console->size() } : empty_str();
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
extern "C" {

LANTERN_API lantern_console_check lantern_app_console_check(
    const lantern_app* app, const char* mine, const char* stated)
{
    if (app == nullptr)
        return LANTERN_CONSOLE_UNSAID;
    return check_of(lantern::console_check(*as(app), text(mine), stated_of(stated)));
}

LANTERN_API lantern_console_check lantern_package_console_check(
    const lantern_package* package, const char* mine, const char* stated)
{
    if (package == nullptr)
        return LANTERN_CONSOLE_UNSAID;
    return check_of(lantern::console_check(*as(package), text(mine), stated_of(stated)));
}

LANTERN_API const lantern_package* lantern_pick_for_console(const lantern_homebrew* entry, const char* mine)
{
    return entry == nullptr ? nullptr : wrap(&lantern::pick_for_console(*as(entry), text(mine)));
}

LANTERN_API lantern_str lantern_program_console(const uint8_t* head, size_t size)
{
    return name_of(lantern::program_console(bytes_of(head, size)));
}

LANTERN_API lantern_str lantern_archive_console(
    const uint8_t* zip, size_t size, const lantern_allocator* allocator)
{
    const ScopedResource resource(allocator);
    if (!resource)
        return empty_str();
    return name_of(lantern::archive_console(bytes_of(zip, size), lantern::Allocator(resource.get())));
}

LANTERN_API lantern_status lantern_package_consoles(const char* platform, const char* format,
    const uint8_t* bytes, size_t size, const lantern_allocator* allocator, lantern_strings** out,
    lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (bytes == nullptr && size != 0)
        return usage(error, "bytes is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto names = lantern::package_consoles(
        text(platform), text(format), bytes_of(bytes, size), lantern::Allocator(resource.get()));
    *out = reinterpret_cast<lantern_strings*>(
        box_new<lantern::Vector<lantern::String>>(resource.get(), std::move(names)));
    return ok(error);
}

LANTERN_API bool lantern_is_console_name(const char* name)
{
    return lantern::is_console_name(text(name));
}

} // extern "C"
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
