#include <lantern/variants.hpp>

#include <lantern/consoles.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <tuple>

namespace lantern
{

namespace
{

const App* address(const App& app) noexcept
{
    return &app;
}

const App* address(const App* app) noexcept
{
    return app;
}

template <class Apps> bool included_in(const App& app, Apps installed) noexcept
{
    if (app.type != "update")
        return false;
    return std::ranges::any_of(installed,
        [&](const auto& have)
        {
            return std::ranges::any_of(address(have)->includes, [&](const AppInclude& item)
                { return item.app_id == app.app_id && item.version_code >= app.version_code; });
        });
}

bool has(std::span<const std::string_view> words, const String& word) noexcept
{
    return std::ranges::find(words, std::string_view(word)) != words.end();
}

template <class Apps>
InstallDecision decide(const App& app, std::span<const std::string_view> formats,
    std::span<const std::string_view> satisfies, Apps installed, const Allocator& allocator)
{
    InstallDecision decision(allocator);
    if (!has(formats, app.format))
    {
        String why("format '", allocator);
        why.append(app.format);
        why.push_back('\'');
        decision.reasons.push_back(std::move(why));
    }
    for (const String& token : app.requires_)
    {
        if (has(satisfies, token))
            continue;
        String why("requires '", allocator);
        why.append(token);
        why.push_back('\'');
        decision.reasons.push_back(std::move(why));
    }
    if (included_in(app, installed))
        decision.reasons.emplace_back("already included by an installed app");
    if (!decision.reasons.empty())
        decision.verdict = Install::unavailable;
    return decision;
}

int console_rank(const App& app, std::string_view console) noexcept
{
    switch (console_check(app, console))
    {
        case ConsoleCheck::listed:
            return 0;
        case ConsoleCheck::unsaid:
            return 1;
        case ConsoleCheck::other:
            break;
    }
    return 2;
}

template <class Apps> const App* preferred(Apps variants, std::string_view console) noexcept
{
    const App* best = nullptr;
    const auto key  = [&](const App& a)
    {
        return std::tuple<int, std::size_t, std::uint64_t, std::string_view>(
            console_rank(a, console), a.requires_.size(), a.size, a.id);
    };
    for (const auto& item : variants)
    {
        const App& app = *address(item);
        if (best == nullptr || key(app) < key(*best))
            best = &app;
    }
    return best;
}

constexpr std::size_t name_max        = 255;
constexpr std::size_t part_suffix     = 5; // ".part"
constexpr std::size_t numbered_suffix = 4; // ".001"

std::string name_suffix(std::string_view app_id, std::int64_t version_code, std::string_view format)
{
    std::string suffix(" [");
    suffix.append(app_id);
    suffix.append("][v");
    suffix.append(std::to_string(version_code));
    suffix.append("].");
    suffix.append(format);
    return suffix;
}

// The title without what a file system forbids, cut to `budget` bytes (L-A.1-2); the bytes of a
// multi-byte character are all above 0x7f
std::string file_name(std::string_view title, std::size_t budget)
{
    std::string name;
    for (const char c : title)
    {
        const auto byte = static_cast<unsigned char>(c);
        if (byte < 0x20 || byte == 0x7f || std::string_view("/\\:\"*?<>|").contains(c))
            continue;
        name.push_back(c);
    }
    const auto trim = [](std::string& text)
    {
        while (!text.empty() && (text.back() == ' ' || text.back() == '.'))
            text.pop_back();
        const auto first = text.find_first_not_of(" .");
        text.erase(0, first == std::string::npos ? text.size() : first);
    };
    trim(name);
    while (name.size() > budget)
    {
        // A whole character at a time: its continuation bytes, then its lead (or the ASCII byte)
        while (!name.empty() && (static_cast<unsigned char>(name.back()) & 0xC0U) == 0x80U)
            name.pop_back();
        if (!name.empty())
            name.pop_back();
    }
    trim(name);
    if (name.empty())
        name = "game";
    return name;
}

// `base`, or with `split` its parts: `base.001`, `.002`..., or `base/00`, `01`... (folder form)
Vector<NupFile> placed(
    const std::string& base, std::uint64_t size, bool split, PartsForm form, const Allocator& allocator)
{
    Vector<NupFile> files(allocator);
    if (!split)
    {
        NupFile whole(allocator);
        whole.path.assign(base);
        whole.size = size;
        files.push_back(std::move(whole));
        return files;
    }
    const bool folder  = form == PartsForm::folder;
    std::uint64_t left = size;
    for (unsigned n = folder ? 0U : 1U; left > 0; ++n)
    {
        const std::uint64_t take = std::min(left, nup_part);
        NupFile part(allocator);
        part.path.assign(base);
        part.path.push_back(folder ? '/' : '.');
        const std::size_t width  = folder ? 2U : 3U;
        const std::string number = std::to_string(n);
        part.path.append(number.size() < width ? std::string(width - number.size(), '0') : std::string());
        part.path.append(number);
        part.size = take;
        files.push_back(std::move(part));
        left -= take;
    }
    return files;
}

} // namespace

bool included(const App& app, std::span<const App> installed) noexcept
{
    return included_in(app, installed);
}

bool included(const App& app, std::span<const App* const> installed) noexcept
{
    return included_in(app, installed);
}

InstallDecision install_decision(const App& app, std::span<const std::string_view> formats,
    std::span<const std::string_view> satisfies, std::span<const App> installed, const Allocator& allocator)
{
    return decide(app, formats, satisfies, installed, allocator);
}

InstallDecision install_decision(const App& app, std::span<const std::string_view> formats,
    std::span<const std::string_view> satisfies, std::span<const App* const> installed,
    const Allocator& allocator)
{
    return decide(app, formats, satisfies, installed, allocator);
}

const App* prefer_variant(std::span<const App> variants, std::string_view console) noexcept
{
    return preferred(variants, console);
}

const App* prefer_variant(std::span<const App* const> variants, std::string_view console) noexcept
{
    return preferred(variants, console);
}

Vector<NupFile> nup_files(std::string_view title, std::string_view app_id, std::int64_t version_code,
    std::uint64_t size, bool fat32, const Allocator& allocator)
{
    return nup_files(title, app_id, version_code, size, fat32, PartsForm::numbered, allocator);
}

Vector<NupFile> nup_files(std::string_view title, std::string_view app_id, std::int64_t version_code,
    std::uint64_t size, bool fat32, PartsForm form, const Allocator& allocator)
{
    const std::string suffix = name_suffix(app_id, version_code, "nup");
    const bool split         = fat32 && size > nup_part;
    std::size_t extra        = 0;
    if (split)
        extra = form == PartsForm::folder ? part_suffix : numbered_suffix;
    return placed("/Games/" + file_name(title, name_max - suffix.size() - extra) + suffix, size, split, form,
        allocator);
}

bool launcher_placeable(const App& app, bool can_install) noexcept
{
    const std::string_view format = app.format;
    if (can_install || (format != "nsp" && format != "nsz" && format != "xci" && format != "xcz"))
        return false;
    if (!app.requires_.empty() || !std::string_view(app.app_id).starts_with("01"))
        return false;
    return app.consoles.empty()
        || std::ranges::any_of(app.consoles, [](const auto& c) { return std::string_view(c) == "switch1"; });
}

Vector<NupFile> launcher_files(const LauncherPackage& package, const Allocator& allocator)
{
    const std::string suffix = name_suffix(package.app_id, package.version_code, package.format);
    const bool split         = package.fat32 && package.size > nup_part;
    const std::size_t extra
        = part_suffix + (split && package.form == PartsForm::numbered ? numbered_suffix : 0U);
    std::string_view folder = package.folder;
    while (folder.ends_with('/'))
        folder.remove_suffix(1);
    std::string base(folder);
    base.push_back('/');
    base.append(file_name(package.title, name_max - suffix.size() - extra));
    base.append(suffix);
    return placed(base, package.size, split, package.form, allocator);
}

} // namespace lantern
