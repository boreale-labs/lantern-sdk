// The groups a server keeps in memory (group_store.hpp).
#include <lantern/group_store.hpp>

#include <algorithm>

namespace lantern
{

MemoryGroupStore::MemoryGroupStore(const Allocator& allocator)
    : allocator_(allocator)
    , kept_(allocator)
    , seen_(allocator)
{
}

Result<Vector<StoredGroupDocument>> MemoryGroupStore::documents(
    std::string_view user, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    Vector<StoredGroupDocument> out(allocator);
    for (const StoredGroupDocument& kept : kept_)
    {
        if (kept.user == user)
            out.push_back(kept);
    }
    return out;
}

Result<void> MemoryGroupStore::keep(std::span<const StoredGroupDocument> documents)
{
    const std::scoped_lock lock(mutex_);
    for (const StoredGroupDocument& document : documents)
    {
        const auto found          = std::ranges::find_if(kept_,
                     [&](const StoredGroupDocument& one)
                     {
                return one.user == document.user && one.homebrew == document.homebrew
                    && one.device == document.device && one.name == document.name;
            });
        StoredGroupDocument& into = found != kept_.end() ? *found : kept_.emplace_back();
        into                      = document;
        into.change               = ++change_;
    }
    return changed();
}

Result<std::uint64_t> MemoryGroupStore::change()
{
    const std::scoped_lock lock(mutex_);
    return change_;
}

Result<void> MemoryGroupStore::saw(std::string_view device, std::int64_t at)
{
    const std::scoped_lock lock(mutex_);
    const auto found = std::ranges::find(seen_, device, &Seen::device);
    if (found != seen_.end())
        found->at = at;
    else
        seen_.push_back({ String(device, allocator_), at });
    return changed();
}

Result<std::optional<std::int64_t>> MemoryGroupStore::seen(std::string_view device)
{
    const std::scoped_lock lock(mutex_);
    const auto found = std::ranges::find(seen_, device, &Seen::device);
    if (found == seen_.end())
        return std::optional<std::int64_t> {};
    return std::optional<std::int64_t>(found->at);
}

Result<Vector<String>> MemoryGroupStore::users(const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    Vector<String> out(allocator);
    for (const StoredGroupDocument& kept : kept_)
    {
        if (!std::ranges::contains(out, kept.user))
            out.emplace_back(kept.user);
    }
    return out;
}

void MemoryGroupStore::forget_unkept()
{
    std::erase_if(seen_, [&](const Seen& seen)
        { return !std::ranges::contains(kept_, seen.device, &StoredGroupDocument::device); });
}

Result<void> MemoryGroupStore::erase(
    std::string_view user, std::string_view homebrew, std::string_view device)
{
    if (user.empty() && device.empty())
        return fail(Category::usage, "what to erase names an account or a device");
    const std::scoped_lock lock(mutex_);
    const auto gone = std::erase_if(kept_,
        [&](const StoredGroupDocument& kept)
        {
            return (user.empty() || kept.user == user) && (homebrew.empty() || kept.homebrew == homebrew)
                && (device.empty() || kept.device == device);
        });
    if (gone == 0)
        return {};
    forget_unkept();
    return changed();
}

Result<void> MemoryGroupStore::clear()
{
    const std::scoped_lock lock(mutex_);
    if (kept_.empty() && seen_.empty())
        return {};
    kept_.clear();
    seen_.clear();
    return changed();
}

} // namespace lantern
