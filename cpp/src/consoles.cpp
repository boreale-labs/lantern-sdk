#include <lantern/consoles.hpp>

#include <algorithm>
#include <array>
#include <cstdint>

#include <lantern/profiles.hpp>

#include "inflate_internal.hpp"

namespace lantern
{

namespace
{

// The formats of a program that may state its console (Annex A.1).
constexpr std::array<std::string_view, 2> programs { "nro", "ovl" };

using Bytes = std::span<const std::byte>;

// The little-endian number of `size` bytes at `at`; nothing past the end.
std::optional<std::size_t> number(Bytes data, std::size_t at, std::size_t size) noexcept
{
    if (at > data.size() || data.size() - at < size)
        return std::nullopt;
    std::size_t value = 0;
    for (std::size_t i = size; i > 0; --i)
        value = value << 8U | std::to_integer<std::size_t>(data[at + i - 1]);
    return value;
}

bool holds(Bytes data, std::size_t at, std::string_view text) noexcept
{
    return at <= data.size() && data.size() - at >= text.size()
        && std::equal(text.begin(), text.end(), data.begin() + static_cast<std::ptrdiff_t>(at),
            [](char a, std::byte b) { return static_cast<std::byte>(a) == b; });
}

// Whether an archive's member is a program: `.nro` or `.ovl`, whatever its case.
bool is_program(Bytes name) noexcept
{
    return std::ranges::any_of(programs,
        [&](std::string_view extension)
        {
            if (name.size() <= extension.size())
                return false;
            const Bytes end = name.last(extension.size() + 1);
            return end[0] == std::byte { '.' }
            && std::equal(extension.begin(), extension.end(), end.begin() + 1,
                [](char a, std::byte b)
                {
                    const char c = static_cast<char>(b);
                    return a == (c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
                });
        });
}

// The console the program of an archive's central directory header at `at` states.
std::optional<std::string_view> member_console(Bytes zip, std::size_t at, const Allocator& allocator)
{
    const auto method     = number(zip, at + 10, 2);
    const auto compressed = number(zip, at + 20, 4);
    const auto local      = number(zip, at + 42, 4);
    if (!method || !compressed || !local || !holds(zip, *local, "PK\x03\x04"))
        return std::nullopt;
    const auto name  = number(zip, *local + 26, 2);
    const auto extra = number(zip, *local + 28, 2);
    if (!name || !extra)
        return std::nullopt;
    const std::size_t begin = *local + 30 + *name + *extra;
    if (begin > zip.size() || zip.size() - begin < *compressed)
        return std::nullopt;
    const Bytes data = zip.subspan(begin, *compressed);
    if (*method == 0)
        return program_console(data);
    if (*method != 8)
        return std::nullopt;
    String head(allocator);
    if (!detail::inflate_head(data, program_head, head))
        return std::nullopt;
    return program_console(std::as_bytes(std::span(head.data(), head.size())));
}

std::span<const String> readable(const Vector<String>& named) noexcept
{
    if (named.size() > max_consoles
        || !std::ranges::all_of(named, [](const String& name) { return is_console_name(name); }))
        return {};
    return named;
}

ConsoleCheck check(
    std::span<const String> named, std::string_view mine, std::optional<std::string_view> stated) noexcept
{
    if (mine.empty() || (named.empty() && !stated))
        return ConsoleCheck::unsaid;
    const bool here = stated
        ? *stated == mine
        : std::ranges::find(named, mine, [](const String& name) { return std::string_view(name); })
            != named.end();
    return here ? ConsoleCheck::listed : ConsoleCheck::other;
}

} // namespace

bool is_console_name(std::string_view name) noexcept
{
    return !name.empty() && name.size() <= 32 && name.front() != '-'
        && std::ranges::all_of(
            name, [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; });
}

std::optional<std::string_view> program_console(std::span<const std::byte> head) noexcept
{
    head = head.first(std::min(head.size(), program_head));
    if (head.size() < 0x80 || !holds(head, 0x10, "NRO0"))
        return std::nullopt;
    const std::size_t mod = number(head, 4, 4).value_or(head.size());
    if (!holds(head, mod, "MOD0"))
        return std::nullopt;
    // libnx's records, then libounce's, which says for which console the program was built
    constexpr std::size_t record_size = 12;
    for (std::size_t i = 0; i < 8; ++i)
    {
        const std::size_t at = mod + 0x1C + i * record_size;
        if (holds(head, at, "OUN0") && head.size() - at >= record_size)
        {
            const auto console = number(head, at + 4, 4);
            if (console == 1U)
                return "switch1";
            if (console == 2U)
                return "switch2";
            return std::nullopt;
        }
        if (!holds(head, at, "LNY"))
            return std::nullopt;
    }
    return std::nullopt;
}

std::optional<std::string_view> archive_console(std::span<const std::byte> zip, const Allocator& allocator)
{
    // The end of the central directory: the last 22 bytes, before a comment of 65535 at most
    constexpr std::size_t end_size = 22;
    if (zip.size() < end_size)
        return std::nullopt;
    std::size_t end         = zip.size() - end_size;
    const std::size_t first = end > 0xFFFF ? end - 0xFFFF : 0;
    while (!holds(zip, end, "PK\x05\x06"))
    {
        if (end == first)
            return std::nullopt;
        --end;
    }
    const std::size_t count = number(zip, end + 10, 2).value_or(0);
    std::size_t at          = number(zip, end + 16, 4).value_or(zip.size());
    std::optional<std::string_view> found;
    for (std::size_t i = 0; i < count; ++i)
    {
        const auto name    = number(zip, at + 28, 2);
        const auto extra   = number(zip, at + 30, 2);
        const auto comment = number(zip, at + 32, 2);
        if (!holds(zip, at, "PK\x01\x02") || !name || !extra || !comment || zip.size() - at < 46 + *name)
            return std::nullopt;
        if (is_program(zip.subspan(at + 46, *name)))
        {
            const auto stated = member_console(zip, at, allocator);
            if (!stated || (found && *found != *stated))
                return std::nullopt;
            found = stated;
        }
        at += 46 + *name + *extra + *comment;
    }
    return found;
}

Vector<String> package_consoles(std::string_view platform, std::string_view format,
    std::span<const std::byte> data, const Allocator& allocator)
{
    Vector<String> consoles(allocator);
    const Profile* profile = find_profile(platform);
    if (profile == nullptr || profile->consoles.empty())
        return consoles;
    std::optional<std::string_view> stated;
    if (std::ranges::contains(programs, format))
        stated = program_console(data);
    else if (format == "zip")
        stated = archive_console(data, allocator);
    if (stated && std::ranges::contains(profile->consoles, *stated))
        consoles.emplace_back(*stated);
    return consoles;
}

std::span<const String> consoles_of(const App& app) noexcept
{
    return readable(app.consoles);
}

std::span<const String> consoles_of(const Package& package) noexcept
{
    return readable(package.consoles);
}

ConsoleCheck console_check(
    const App& app, std::string_view mine, std::optional<std::string_view> stated) noexcept
{
    return check(consoles_of(app), mine, stated);
}

ConsoleCheck console_check(
    const Package& package, std::string_view mine, std::optional<std::string_view> stated) noexcept
{
    return check(consoles_of(package), mine, stated);
}

const Package& pick_for_console(const Homebrew& entry, std::string_view mine) noexcept
{
    if (console_check(entry.package, mine) == ConsoleCheck::listed)
        return entry.package;
    for (const Package& package : entry.console_packages)
    {
        if (console_check(package, mine) == ConsoleCheck::listed)
            return package;
    }
    return entry.package;
}

Vector<const Package*> packages_of(const Homebrew& entry, const Allocator& allocator)
{
    Vector<const Package*> all(allocator);
    all.reserve(1 + entry.packages.size() + entry.console_packages.size());
    all.push_back(&entry.package);
    for (const Package& package : entry.packages)
        all.push_back(&package);
    for (const Package& package : entry.console_packages)
        all.push_back(&package);
    return all;
}

std::string_view console_problem(const Homebrew& entry) noexcept
{
    const auto states = [](const Package& package) { return !package.consoles.empty(); };
    const bool named  = states(entry.package) || std::ranges::any_of(entry.packages, states);
    if (!named && entry.console_packages.empty())
        return {};
    const Profile* profile = find_profile(entry.platform);
    if (profile != nullptr && profile->consoles.empty())
        return "consoles on a platform whose profile names none (§ 6.1)";
    if (entry.console_packages.size() > max_console_packages)
        return "an entry has 8 console_packages at most";
    if (!std::ranges::all_of(entry.console_packages, states))
        return "each of console_packages has its consoles (§ 8.2)";

    // Each console once in a package, and in one package alone once there are packages for others
    const auto count = [](const Package& package, const String& name)
    { return std::ranges::count(package.consoles, name); };
    const auto problem = [&](const Package& package) -> std::string_view
    {
        if (package.consoles.size() > max_consoles)
            return "a package names 8 consoles at most";
        for (const String& name : package.consoles)
        {
            if (!is_console_name(name) || count(package, name) != 1)
                return "consoles lists each console once, by its name (§ 6.1)";
            if (entry.console_packages.empty())
                continue;
            std::ptrdiff_t all = count(entry.package, name);
            for (const Package& other : entry.packages)
                all += count(other, name);
            for (const Package& other : entry.console_packages)
                all += count(other, name);
            if (all != 1)
                return "a console is named by one package of an entry (§ 8.2)";
        }
        return {};
    };
    if (const auto found = problem(entry.package); !found.empty())
        return found;
    for (const Package& package : entry.packages)
    {
        if (const auto found = problem(package); !found.empty())
            return found;
    }
    for (const Package& package : entry.console_packages)
    {
        if (const auto found = problem(package); !found.empty())
            return found;
    }
    return {};
}

} // namespace lantern
