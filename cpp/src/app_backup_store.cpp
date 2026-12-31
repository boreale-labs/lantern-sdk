// MemoryAppBackupStore (app_backups.hpp): the apps' own backups held in memory.
#include <lantern/app_backups.hpp>

#include <algorithm>

namespace lantern
{

MemoryAppBackupStore::MemoryAppBackupStore(const Allocator& allocator)
    : allocator_(allocator)
    , kept_(allocator)
{
}

Result<Vector<StoredAppBackup>> MemoryAppBackupStore::backups(
    std::string_view user, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    Vector<StoredAppBackup> out(allocator);
    for (const Kept& item : kept_)
    {
        if (item.user == user)
            out.emplace_back(item.backup);
    }
    return out;
}

Result<std::optional<LibraryFile>> MemoryAppBackupStore::archive(
    std::string_view user, std::string_view backup_id, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    for (const Kept& item : kept_)
    {
        if (item.user != user || item.backup.entry.backup_id != backup_id)
            continue;
        LibraryFile file(allocator);
        file.size   = item.backup.entry.size;
        file.sha256 = item.backup.entry.sha256;
        file.reader = item.reader;
        return std::optional<LibraryFile>(std::move(file));
    }
    return std::optional<LibraryFile> {};
}

Result<void> MemoryAppBackupStore::keep(
    std::string_view user, const AppBackup& entry, std::span<const std::byte> bytes)
{
    auto reader = std::allocate_shared<MemoryFileReader>(
        std::pmr::polymorphic_allocator<MemoryFileReader>(allocator_), bytes, allocator_);
    StoredAppBackup backup(allocator_);
    backup.entry = AppBackup(entry, allocator_);
    const std::scoped_lock lock(mutex_);
    backup.seq = ++seq_;
    kept_.push_back(Kept { String(user, allocator_), std::move(backup), std::move(reader) });
    return {};
}

Result<void> MemoryAppBackupStore::drop(std::string_view user, std::span<const std::string_view> backup_ids)
{
    const std::scoped_lock lock(mutex_);
    std::erase_if(kept_,
        [&](const Kept& item)
        {
            return item.user == user
                && std::ranges::find(backup_ids, std::string_view(item.backup.entry.backup_id))
                != backup_ids.end();
        });
    return {};
}

Result<void> MemoryAppBackupStore::forget(std::string_view user)
{
    const std::scoped_lock lock(mutex_);
    std::erase_if(kept_, [&](const Kept& item) { return item.user == user; });
    return {};
}

Result<void> MemoryAppBackupStore::forget_parts()
{
    const std::scoped_lock lock(mutex_);
    for (Kept& item : kept_)
    {
        item.backup.entry.parts.clear();
        item.backup.entry.app_version.clear();
    }
    return {};
}

} // namespace lantern
