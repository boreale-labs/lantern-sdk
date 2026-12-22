// The device's system version (§ 6.1 `min_system`, Annex A.1).
#include <optional>

#include <lantern/system.hpp>

#include "callbacks.hpp"

using namespace lantern_c;

lantern::DownloadTarget lantern_c::target_of(const lantern_download_target& target) noexcept
{
    lantern::DownloadTarget out;
    out.url        = text(target.url);
    out.size       = target.size;
    out.sha256     = digest_of(target.sha256);
    out.min_system = target.min_system == nullptr ? nullptr : as(target.min_system);
    return out;
}

lantern_system_decision lantern_c::system_decision_of(lantern::SystemDecision decision) noexcept
{
    switch (decision)
    {
        case lantern::SystemDecision::warn:
            return LANTERN_SYSTEM_WARN;
        case lantern::SystemDecision::refusable:
            return LANTERN_SYSTEM_REFUSABLE;
        case lantern::SystemDecision::ok:
            break;
    }
    return LANTERN_SYSTEM_OK;
}

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
extern "C" {

LANTERN_API lantern_status lantern_check_min_system(const lantern_app_min_system* want, const char* device,
    const lantern_allocator* allocator, lantern_system_decision* out, lantern_string** says,
    lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = LANTERN_SYSTEM_OK;
    if (says != nullptr)
        *says = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    const lantern::Allocator memory(resource.get());
    std::optional<lantern::AppMinSystem> asked;
    if (want != nullptr)
        asked.emplace(*as(want), memory);
    lantern::SystemCheck check = lantern::check_min_system(asked, text(device), memory);
    *out                       = system_decision_of(check.decision);
    if (says != nullptr)
        *says = give_string(resource.get(), std::move(check.says));
    return ok(error);
}

LANTERN_API lantern_status lantern_system_version_from_packed(
    int64_t value, const lantern_allocator* allocator, lantern_string** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    *out = give_string(
        resource.get(), lantern::system_version_from_packed(value, lantern::Allocator(resource.get())));
    return ok(error);
}

LANTERN_API lantern_status lantern_system_decider_create(const lantern_system_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_system_decider** out, lantern_error* error)
{
    return make_callbacks(
        callbacks, allocator, [](const lantern_system_callbacks& c) { return c.proceed != nullptr; }, out,
        error);
}

LANTERN_API void lantern_system_decider_free(lantern_system_decider* decider)
{
    unbox(decider);
}

} // extern "C"
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
