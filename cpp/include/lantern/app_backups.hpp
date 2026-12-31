// What a server keeps of an app's own backups (SPEC.md § 9.5): what a homebrew holds of its user, encrypted
// on the device under a key the server never has. The interface the server core asks, and a complete store
// held in memory; DurableAppBackupStore (durable_stores.hpp) keeps them across a restart.
//
// The server does the protocol's work: the scheme and the key id a backup must begin with, the
// Content-Digest, the limits (AppBackupLimits), the same bytes sent again, the oldest dropped, and erasing an
// account's when it is deleted. A store keeps bytes and documents, and has nothing to open them with.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/error.hpp>
#include <lantern/memory.hpp>
#include <lantern/server.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// A backup as kept: its document, and `seq`, its order, which the store gives and never gives again.
struct StoredAppBackup
{
    using allocator_type = Allocator;

    std::uint64_t seq = 0;
    AppBackup entry;

    StoredAppBackup()
        : StoredAppBackup(allocator_type {})
    {
    }
    explicit StoredAppBackup(const allocator_type& allocator)
        : entry(allocator)
    {
    }
    StoredAppBackup(const StoredAppBackup& other, const allocator_type& allocator)
        : seq(other.seq)
        , entry(other.entry, allocator)
    {
    }
    StoredAppBackup(StoredAppBackup&& other, const allocator_type& allocator)
        : seq(other.seq)
        , entry(std::move(other.entry), allocator)
    {
    }
    StoredAppBackup(const StoredAppBackup&)            = default;
    StoredAppBackup(StoredAppBackup&&)                 = default;
    StoredAppBackup& operator=(const StoredAppBackup&) = default;
    StoredAppBackup& operator=(StoredAppBackup&&)      = default;
    ~StoredAppBackup()                                 = default;
};

// Where a server keeps an app's own backups. Several threads call it; the server makes its checks and the
// change they lead to one step. A method that fails (Category::storage) makes the request a 500.
class AppBackupStore
{
  public:
    AppBackupStore()                                 = default;
    AppBackupStore(const AppBackupStore&)            = default;
    AppBackupStore(AppBackupStore&&)                 = default;
    AppBackupStore& operator=(const AppBackupStore&) = default;
    AppBackupStore& operator=(AppBackupStore&&)      = default;
    virtual ~AppBackupStore()                        = default;

    // The account's backups, of every homebrew, the oldest kept first.
    [[nodiscard]] virtual Result<Vector<StoredAppBackup>> backups(
        std::string_view user, const Allocator& allocator)
        = 0;
    // A backup's bytes, as sent: `size` and `sha256` those of its entry, `application/octet-stream`. Nothing
    // when the account has none of that id.
    [[nodiscard]] virtual Result<std::optional<LibraryFile>> archive(
        std::string_view user, std::string_view backup_id, const Allocator& allocator)
        = 0;
    // Keeps a new backup, whole or not at all.
    [[nodiscard]] virtual Result<void> keep(
        std::string_view user, const AppBackup& entry, std::span<const std::byte> bytes)
        = 0;
    // Erases backups of the account, their bytes with them; an id it has not is nothing.
    [[nodiscard]] virtual Result<void> drop(
        std::string_view user, std::span<const std::string_view> backup_ids)
        = 0;
    // Erases every backup of an account (§ 5.7).
    [[nodiscard]] virtual Result<void> forget(std::string_view user) = 0;
    // Erases the parts and versions kept of every backup, of every account; the backups stay (§ 9.5). What a
    // later version wrote and this one cannot read is never written over.
    [[nodiscard]] virtual Result<void> forget_parts() = 0;
};

// An app's own backups, held in memory, behind a mutex.
class MemoryAppBackupStore final : public AppBackupStore
{
  public:
    explicit MemoryAppBackupStore(const Allocator& allocator = {});

    [[nodiscard]] Result<Vector<StoredAppBackup>> backups(
        std::string_view user, const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<LibraryFile>> archive(
        std::string_view user, std::string_view backup_id, const Allocator& allocator) override;
    [[nodiscard]] Result<void> keep(
        std::string_view user, const AppBackup& entry, std::span<const std::byte> bytes) override;
    [[nodiscard]] Result<void> drop(
        std::string_view user, std::span<const std::string_view> backup_ids) override;
    [[nodiscard]] Result<void> forget(std::string_view user) override;
    [[nodiscard]] Result<void> forget_parts() override;

  private:
    struct Kept
    {
        String user;
        StoredAppBackup backup;
        std::shared_ptr<MemoryFileReader> reader;
    };

    Allocator allocator_;
    std::mutex mutex_;
    std::uint64_t seq_ = 0;
    Vector<Kept> kept_;
};

} // namespace lantern
