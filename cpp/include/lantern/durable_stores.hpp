// The stores a server keeps across a restart (§ 5, § 9.5, § 11, § 20): the accounts, devices and invitations,
// the requests for games, the activity, the telemetry, the messages and the sync data, in the blobs of a
// BlobStore (persist.hpp). Each is the memory store of the same name with a snapshot written after every
// change, so that what they answer is exactly what the memory store answers; a restart reads the snapshot
// back.
//
// What is kept, and what is not:
// - accounts: the accounts, the devices (with the SHA-256 of their token, never the token) and the
//   invitations (their code is a secret until redeemed: the blob is the app's to protect, a folder of mode
//   0600 for the POSIX one). Not the pairings, which live ten minutes at most and carry the token they
//   are about to hand over: a pairing a restart cuts is started again by the device.
// - requests: every request.
// - activity: what the accounts' devices did, until the server erases it (§ 5.8).
// - apps' own backups (§ 9.5): the list in the blob `<name>`, each backup's bytes, as sent, in
//   `<name>.<backup id>`, read when asked.
// - telemetry (§ 5.10): the list of the entries and of the agreements that ended in the blob `<name>`, each
//   entry with its document and its history in `<name>.<64 hex digits>`, a digest of whose it is, read when
//   asked. What a user stops is removed, not only left out. The week's rankings are in the list, which name
//   games and nobody.
// - messages: the conversations and the announcements, what each account removed from its view and read.
// - permits (§ 27): what a server signed for when it is away, and what it took back, in the blob `<name>`,
//   and the list of each permit that is still good in `<name>.<its root>`, read when it is compared.
// - sync: per account, the generation, the collections with their revision, floor and items, deletions
//   included; the blob `<name>.<account>`.
// Not the nonces of signed requests: after a restart a request signed before it may be replayed within
// the signature's window (`auth.skew`); a server that cares keeps its clock and restarts rarely.
//
// A change is saved before the call that made it returns. A save that fails (Category::storage) fails the
// call, 500 for the request, and the change stays in memory; the next save writes everything again. A
// blob written by a later version of the format counts as absent and is never written over: `state()`
// says so, and every change then fails with Category::storage.
//
// The stores are not thread-safe beyond what the memory stores are: one mutex, held while the snapshot is
// written. They suit a household's server (hundreds of devices, thousands of items), not a database's load.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string_view>

#include <lantern/accounts.hpp>
#include <lantern/activity.hpp>
#include <lantern/app_backups.hpp>
#include <lantern/group_store.hpp>
#include <lantern/messages.hpp>
#include <lantern/offline_store.hpp>
#include <lantern/persist.hpp>
#include <lantern/requests.hpp>
#include <lantern/sync_store.hpp>
#include <lantern/telemetry_store.hpp>

namespace lantern
{

namespace detail
{
class ExtrasMap;
}

class DurableAccountStore final : public MemoryAccountStore
{
  public:
    // Reads the blob `name` (none: a store with no account). Category::storage when the blob is not one of
    // ours, or cannot be read.
    [[nodiscard]] static Result<std::unique_ptr<DurableAccountStore>> open(BlobStore& blobs,
        std::string_view name = "accounts", const Allocator& allocator = {}, std::size_t max_pairings = 1000);

    ~DurableAccountStore() override;
    DurableAccountStore(const DurableAccountStore&)            = delete;
    DurableAccountStore& operator=(const DurableAccountStore&) = delete;
    DurableAccountStore(DurableAccountStore&&)                 = delete;
    DurableAccountStore& operator=(DurableAccountStore&&)      = delete;

    [[nodiscard]] DurableState state() const noexcept { return state_; }

  private:
    DurableAccountStore(
        BlobStore& blobs, std::string_view name, const Allocator& allocator, std::size_t max_pairings);
    [[nodiscard]] Result<void> load();
    [[nodiscard]] Result<void> changed() override;

    BlobStore* blobs_;
    String name_;
    DurableState state_ = DurableState::nothing;
    std::unique_ptr<detail::ExtrasMap> extras_;
};

class DurableRequestStore final : public MemoryRequestStore
{
  public:
    [[nodiscard]] static Result<std::unique_ptr<DurableRequestStore>> open(
        BlobStore& blobs, std::string_view name = "requests", const Allocator& allocator = {});

    ~DurableRequestStore() override;
    DurableRequestStore(const DurableRequestStore&)            = delete;
    DurableRequestStore& operator=(const DurableRequestStore&) = delete;
    DurableRequestStore(DurableRequestStore&&)                 = delete;
    DurableRequestStore& operator=(DurableRequestStore&&)      = delete;

    [[nodiscard]] DurableState state() const noexcept { return state_; }

  private:
    DurableRequestStore(BlobStore& blobs, std::string_view name, const Allocator& allocator);
    [[nodiscard]] Result<void> load();
    [[nodiscard]] Result<void> changed() override;

    BlobStore* blobs_;
    String name_;
    DurableState state_ = DurableState::nothing;
    std::unique_ptr<detail::ExtrasMap> extras_;
};

class DurableActivityStore final : public MemoryActivityStore
{
  public:
    [[nodiscard]] static Result<std::unique_ptr<DurableActivityStore>> open(
        BlobStore& blobs, std::string_view name = "activity", const Allocator& allocator = {});

    ~DurableActivityStore() override;
    DurableActivityStore(const DurableActivityStore&)            = delete;
    DurableActivityStore& operator=(const DurableActivityStore&) = delete;
    DurableActivityStore(DurableActivityStore&&)                 = delete;
    DurableActivityStore& operator=(DurableActivityStore&&)      = delete;

    [[nodiscard]] DurableState state() const noexcept { return blob_state_; }

  private:
    DurableActivityStore(BlobStore& blobs, std::string_view name, const Allocator& allocator);
    [[nodiscard]] Result<void> load();
    [[nodiscard]] Result<void> changed() override;

    BlobStore* blobs_;
    String name_;
    DurableState blob_state_ = DurableState::nothing;
    std::unique_ptr<detail::ExtrasMap> extras_;
};

class DurableMessageStore final : public MemoryMessageStore
{
  public:
    // `name` is the messages' blob, and the prefix of their images', `<name>.<sha256>`: with more than 31
    // bytes the store keeps texts alone (keeps_parts()).
    [[nodiscard]] static Result<std::unique_ptr<DurableMessageStore>> open(
        BlobStore& blobs, std::string_view name = "messages", const Allocator& allocator = {});

    ~DurableMessageStore() override;
    DurableMessageStore(const DurableMessageStore&)            = delete;
    DurableMessageStore& operator=(const DurableMessageStore&) = delete;
    DurableMessageStore(DurableMessageStore&&)                 = delete;
    DurableMessageStore& operator=(DurableMessageStore&&)      = delete;

    [[nodiscard]] bool keeps_parts() const noexcept override;
    [[nodiscard]] DurableState state() const noexcept { return blob_state_; }

  private:
    DurableMessageStore(BlobStore& blobs, std::string_view name, const Allocator& allocator);
    [[nodiscard]] Result<void> load();
    [[nodiscard]] Result<void> load_message(const json::Value& item);
    [[nodiscard]] Result<void> load_images(const json::Value& root);
    [[nodiscard]] Result<void> changed() override;
    void write_kept(json::Writer& w, const Kept& kept) const;
    [[nodiscard]] Result<void> keep_bytes(const Digest& sha256, std::span<const std::byte> data) override;
    [[nodiscard]] Result<std::optional<Vector<std::byte>>> bytes_of(
        const Digest& sha256, const Allocator& allocator) override;
    void drop_bytes(const Digest& sha256) noexcept override;
    [[nodiscard]] String blob_of(const Digest& sha256) const;

    BlobStore* blobs_;
    String name_;
    DurableState blob_state_ = DurableState::nothing;
    std::unique_ptr<detail::ExtrasMap> extras_;
};

class DurableAppBackupStore final : public AppBackupStore
{
  public:
    // `name` is the list's blob, and the prefix of the backups', `<name>.<backup id>`: 24 bytes at most.
    [[nodiscard]] static Result<std::unique_ptr<DurableAppBackupStore>> open(
        BlobStore& blobs, std::string_view name = "app_backups", const Allocator& allocator = {});

    ~DurableAppBackupStore() override;
    DurableAppBackupStore(const DurableAppBackupStore&)            = delete;
    DurableAppBackupStore& operator=(const DurableAppBackupStore&) = delete;
    DurableAppBackupStore(DurableAppBackupStore&&)                 = delete;
    DurableAppBackupStore& operator=(DurableAppBackupStore&&)      = delete;

    [[nodiscard]] Result<Vector<StoredAppBackup>> backups(
        std::string_view user, const Allocator& allocator) override;
    // Nothing for a backup whose bytes are gone: it can still be erased.
    [[nodiscard]] Result<std::optional<LibraryFile>> archive(
        std::string_view user, std::string_view backup_id, const Allocator& allocator) override;
    [[nodiscard]] Result<void> keep(
        std::string_view user, const AppBackup& entry, std::span<const std::byte> bytes) override;
    [[nodiscard]] Result<void> drop(
        std::string_view user, std::span<const std::string_view> backup_ids) override;
    [[nodiscard]] Result<void> forget(std::string_view user) override;
    // A list of a newer schema is left as it is.
    [[nodiscard]] Result<void> forget_parts() override;

    [[nodiscard]] DurableState state() const noexcept { return state_; }

  private:
    struct Kept
    {
        String user;
        StoredAppBackup backup;
    };

    DurableAppBackupStore(BlobStore& blobs, std::string_view name, const Allocator& allocator);
    [[nodiscard]] Result<void> load();
    [[nodiscard]] Result<void> save();
    // Erases the account's backups of these ids, or all of them.
    [[nodiscard]] Result<void> erase(
        std::string_view user, std::optional<std::span<const std::string_view>> backup_ids);
    [[nodiscard]] String blob_of(std::string_view backup_id) const;

    Allocator allocator_;
    BlobStore* blobs_;
    String name_;
    std::mutex mutex_;
    DurableState state_ = DurableState::nothing;
    std::uint64_t seq_  = 0;
    Vector<Kept> kept_;
    bool parts_unsaved_ = false; // erased here, not yet in the list
    std::unique_ptr<detail::ExtrasMap> extras_;
};

// One account's devices together (§ 28), in the blob `<name>`: the sealed documents as they were sent, the
// count behind `since` and when each device last passed. A blob that a later version wrote is left as it is:
// the store is then empty, and every change fails.
class DurableGroupStore final : public MemoryGroupStore
{
  public:
    [[nodiscard]] static Result<std::unique_ptr<DurableGroupStore>> open(
        BlobStore& blobs, std::string_view name = "groups", const Allocator& allocator = {});

    ~DurableGroupStore() override;
    DurableGroupStore(const DurableGroupStore&)            = delete;
    DurableGroupStore& operator=(const DurableGroupStore&) = delete;
    DurableGroupStore(DurableGroupStore&&)                 = delete;
    DurableGroupStore& operator=(DurableGroupStore&&)      = delete;

    [[nodiscard]] DurableState state() const noexcept { return state_; }

  private:
    DurableGroupStore(BlobStore& blobs, std::string_view name, const Allocator& allocator);
    [[nodiscard]] Result<void> load();
    [[nodiscard]] Result<void> changed() override;

    BlobStore* blobs_;
    String name_;
    DurableState state_ = DurableState::nothing;
    std::unique_ptr<detail::ExtrasMap> extras_;
};

// An entry a later version wrote is not listed, and is never written over: sending it again fails with
// Category::storage. It goes with its account.
class DurableTelemetryStore final : public TelemetryStore
{
  public:
    // `name` is the list's blob, and the prefix of the entries': 31 bytes at most. Category::storage also
    // when what a user had stopped is still there, after a crash, and cannot be erased.
    [[nodiscard]] static Result<std::unique_ptr<DurableTelemetryStore>> open(
        BlobStore& blobs, std::string_view name = "telemetry", const Allocator& allocator = {});

    ~DurableTelemetryStore() override;
    DurableTelemetryStore(const DurableTelemetryStore&)            = delete;
    DurableTelemetryStore& operator=(const DurableTelemetryStore&) = delete;
    DurableTelemetryStore(DurableTelemetryStore&&)                 = delete;
    DurableTelemetryStore& operator=(DurableTelemetryStore&&)      = delete;

    [[nodiscard]] Result<Vector<StoredTelemetry>> entries(
        std::string_view user, const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<String>> document(
        const TelemetryKey& key, const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<TelemetryHistory>> history(
        const TelemetryKey& key, const Allocator& allocator) override;
    [[nodiscard]] Result<std::uint64_t> save(
        const StoredTelemetry& entry, std::string_view document, const TelemetryHistory* history) override;
    [[nodiscard]] Result<void> drop(const TelemetryKey& key, std::string_view ended) override;
    [[nodiscard]] Result<String> ended(const TelemetryKey& key, const Allocator& allocator) override;
    [[nodiscard]] Result<void> forget(std::string_view user) override;
    [[nodiscard]] bool keeps_rankings() const noexcept override { return true; }
    [[nodiscard]] Result<String> rankings(const Allocator& allocator) override;
    [[nodiscard]] Result<void> keep_rankings(std::string_view rankings) override;

    [[nodiscard]] DurableState state() const noexcept { return state_; }

  private:
    // Whose: what the list names, with its entry, the agreement that ended, or both while one takes the
    // place of the other.
    struct Kept
    {
        String user;
        String console;
        String homebrew;
        String blob;
        String ended;
        std::optional<StoredTelemetry> entry;
        bool newer = false; // a later version wrote its entry

        [[nodiscard]] bool is(const TelemetryKey& key) const noexcept
        {
            return user == key.user && console == key.console && homebrew == key.homebrew;
        }
    };

    DurableTelemetryStore(BlobStore& blobs, std::string_view name, const Allocator& allocator);
    [[nodiscard]] Result<void> load();
    [[nodiscard]] Result<void> load_entry(Kept& kept);
    [[nodiscard]] Result<void> save_list();
    [[nodiscard]] String blob_of(const TelemetryKey& key) const;
    [[nodiscard]] Vector<Kept>::iterator find(const TelemetryKey& key) noexcept;
    // A member of an entry's blob, in JSON; nothing when it has none.
    [[nodiscard]] Result<std::optional<String>> member(
        const TelemetryKey& key, std::string_view name, const Allocator& allocator);

    Allocator allocator_;
    BlobStore* blobs_;
    String name_;
    std::mutex mutex_;
    DurableState state_ = DurableState::nothing;
    std::uint64_t seq_  = 0;
    Vector<Kept> kept_;
    String rankings_; // in JSON
    std::unique_ptr<detail::ExtrasMap> extras_;
};

// What a server signed for when it is away. A list that is gone or damaged, or that a later version
// wrote, is one it does not have: what its permits opened is withdrawn.
class DurableOfflineStore final : public OfflineStore
{
  public:
    // `name` is the blob, and the prefix of the lists': 31 bytes at most.
    [[nodiscard]] static Result<std::unique_ptr<DurableOfflineStore>> open(
        BlobStore& blobs, std::string_view name = "offline", const Allocator& allocator = {});

    ~DurableOfflineStore() override;
    DurableOfflineStore(const DurableOfflineStore&)            = delete;
    DurableOfflineStore& operator=(const DurableOfflineStore&) = delete;
    DurableOfflineStore(DurableOfflineStore&&)                 = delete;
    DurableOfflineStore& operator=(DurableOfflineStore&&)      = delete;

    [[nodiscard]] Result<OfflineRecords> records(const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<Vector<Digest>>> list(
        const Digest& root, const Allocator& allocator) override;
    [[nodiscard]] Result<void> keep(
        const OfflineRecords& records, std::span<const PermitList> added) override;

    [[nodiscard]] DurableState state() const noexcept { return state_; }

  private:
    DurableOfflineStore(BlobStore& blobs, std::string_view name, const Allocator& allocator);
    [[nodiscard]] Result<void> load();
    [[nodiscard]] Result<void> save(const OfflineRecords& records) const;
    [[nodiscard]] Result<void> write_list(const PermitList& list) const;
    [[nodiscard]] String blob_of(const Digest& root) const;

    Allocator allocator_;
    BlobStore* blobs_;
    String name_;
    std::mutex mutex_;
    DurableState state_ = DurableState::nothing;
    OfflineRecords records_;
    std::unique_ptr<detail::ExtrasMap> extras_;
};

class DurableSyncStore final : public MemorySyncStore
{
  public:
    // `name` is the prefix of the blobs, `<name>.<account>`. An account's data is read the first time it is
    // asked for. The generations are drawn from `random`, which must outlive the store.
    [[nodiscard]] static Result<std::unique_ptr<DurableSyncStore>> open(BlobStore& blobs,
        RandomSource& random, std::string_view name = "sync", std::uint32_t item_limit = 10000,
        std::int64_t retention = sync_tombstone_days * 86400, const Allocator& allocator = {});

    ~DurableSyncStore() override;
    DurableSyncStore(const DurableSyncStore&)            = delete;
    DurableSyncStore& operator=(const DurableSyncStore&) = delete;
    DurableSyncStore(DurableSyncStore&&)                 = delete;
    DurableSyncStore& operator=(DurableSyncStore&&)      = delete;

    // Whether the account's data was written by a later version (state() of the blob last read). Changes
    // to such an account fail with Category::storage; the others go on.
    [[nodiscard]] bool newer(std::string_view user) const;

  private:
    DurableSyncStore(BlobStore& blobs, RandomSource& random, std::string_view name, std::uint32_t item_limit,
        std::int64_t retention, const Allocator& allocator);
    [[nodiscard]] Result<bool> recall(std::string_view user, Account& into) override;
    [[nodiscard]] Result<void> changed(std::string_view user, const Account* mine) override;
    [[nodiscard]] String blob_of(std::string_view user) const;

    BlobStore* blobs_;
    String name_;
    mutable std::mutex state_mutex_;
    std::pmr::set<String, std::less<>> newer_;
    std::unique_ptr<detail::ExtrasMap> extras_;
};

} // namespace lantern
