// MemoryActivityStore (activity.hpp): the accounts' activity held in memory.
#include <lantern/activity.hpp>

#include <algorithm>
#include <optional>
#include <ranges>

namespace lantern
{

bool StoredActivity::same_download(const StoredActivity& other) const noexcept
{
    return kind == "download" && other.kind == kind && user == other.user && device_id == other.device_id
        && platform == other.platform && title_id == other.title_id && homebrew == other.homebrew;
}

MemoryActivityStore::MemoryActivityStore(const Allocator& allocator)
    : allocator_(allocator)
    , kept_(allocator)
{
}

Result<void> MemoryActivityStore::replace(Vector<StoredActivity> next)
{
    if (next.size() == kept_.size())
        return {}; // items only ever leave this way: as many, the same
    kept_.swap(next);
    if (auto saved = changed(); !saved)
    {
        kept_.swap(next); // what is not saved is not kept
        return saved;
    }
    return {};
}

Result<bool> MemoryActivityStore::add(const StoredActivity& item, std::int64_t since)
{
    const std::scoped_lock lock(mutex_);
    if (std::ranges::any_of(
            kept_, [&](const StoredActivity& old) { return old.time > since && old.same_download(item); }))
        return false;
    kept_.emplace_back(item);
    kept_.back().seq = ++seq_;
    // The account's oldest leaves, when it has as many as it may
    std::optional<StoredActivity> gone;
    std::ptrdiff_t at = 0;
    if (std::cmp_greater(std::ranges::count(kept_, item.user, &StoredActivity::user), activity_limit))
    {
        const auto oldest = std::ranges::find(kept_, item.user, &StoredActivity::user);
        at                = oldest - kept_.begin();
        gone.emplace(std::move(*oldest));
        kept_.erase(oldest);
    }
    if (auto saved = changed(); !saved)
    {
        kept_.pop_back();
        if (gone)
            kept_.insert(kept_.begin() + at, std::move(*gone));
        return std::unexpected(saved.error());
    }
    return true;
}

Result<Vector<StoredActivity>> MemoryActivityStore::activity(
    std::string_view user, std::int64_t since, const Allocator& allocator)
{
    Vector<StoredActivity> out(allocator);
    const std::scoped_lock lock(mutex_);
    for (const StoredActivity& item : kept_ | std::views::reverse)
    {
        if (item.user == user && item.time > since)
            out.emplace_back(item);
    }
    return out;
}

Result<void> MemoryActivityStore::purge(std::int64_t until)
{
    const std::scoped_lock lock(mutex_);
    Vector<StoredActivity> next(allocator_);
    for (const StoredActivity& item : kept_)
    {
        if (item.time > until)
            next.emplace_back(item);
    }
    return replace(std::move(next));
}

Result<void> MemoryActivityStore::forget(std::string_view user)
{
    const std::scoped_lock lock(mutex_);
    Vector<StoredActivity> next(allocator_);
    for (const StoredActivity& item : kept_)
    {
        if (item.user != user)
            next.emplace_back(item);
    }
    return replace(std::move(next));
}

} // namespace lantern
