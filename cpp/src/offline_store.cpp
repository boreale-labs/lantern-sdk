// What a server signed for when it is away (offline_store.hpp), held in memory.
#include <lantern/offline_store.hpp>

#include <algorithm>

namespace lantern
{

MemoryOfflineStore::MemoryOfflineStore(const Allocator& allocator)
    : allocator_(allocator)
    , records_(allocator)
    , lists_(allocator)
{
}

Result<OfflineRecords> MemoryOfflineStore::records(const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    return OfflineRecords(records_, allocator);
}

Result<std::optional<Vector<Digest>>> MemoryOfflineStore::list(const Digest& root, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    const auto found = lists_.find(root);
    if (found == lists_.end())
        return std::optional<Vector<Digest>> {};
    return std::optional<Vector<Digest>>(std::in_place, found->second, allocator);
}

Result<void> MemoryOfflineStore::keep(const OfflineRecords& records, std::span<const PermitList> added)
{
    const std::scoped_lock lock(mutex_);
    for (const PermitList& one : added)
        lists_.try_emplace(one.root, one.files.begin(), one.files.end());
    records_ = OfflineRecords(records, allocator_);
    std::erase_if(lists_, [&](const auto& one)
        { return !std::ranges::contains(records_.permits, one.first, &FollowedPermit::root); });
    return {};
}

} // namespace lantern
