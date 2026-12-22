// SPEC.md § 6.1 `min_system` and Annex A.1.
#include <lantern/system.hpp>

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>

#include <lantern/requires.hpp>

namespace lantern
{

namespace
{

// 1 to 4 numbers of digits, joined by dots.
bool system_dotted(std::string_view text) noexcept
{
    std::size_t parts = 0;
    while (true)
    {
        const std::size_t dot       = text.find('.');
        const std::string_view part = text.substr(0, dot);
        if (part.empty() || !std::ranges::all_of(part, [](char c) { return c >= '0' && c <= '9'; }))
            return false;
        if (++parts > 4)
            return false;
        if (dot == std::string_view::npos)
            return true;
        text.remove_prefix(dot + 1);
    }
}

} // namespace

SystemCheck check_min_system(
    const std::optional<AppMinSystem>& want, std::string_view device, const Allocator& allocator)
{
    SystemCheck out(allocator);
    if (!want || !system_dotted(want->version) || !system_dotted(device))
        return out;
    const auto order = compare_dotted(device, want->version);
    if (!order || *order >= 0)
        return out;
    out.decision = want->exact ? SystemDecision::refusable : SystemDecision::warn;
    out.says.append("system ");
    out.says.append(want->version);
    out.says.append(" or later; this device has ");
    out.says.append(device);
    return out;
}

String system_version_from_packed(std::int64_t value, const Allocator& allocator)
{
    String out(allocator);
    if (value < 0x10000 || value > 0xffffffffLL)
        return out;
    out.append(std::to_string(value >> 26));
    out.push_back('.');
    out.append(std::to_string((value >> 20) & 63));
    out.push_back('.');
    out.append(std::to_string((value >> 16) & 15));
    return out;
}

} // namespace lantern
