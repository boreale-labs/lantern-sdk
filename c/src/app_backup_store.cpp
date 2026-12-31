// Where a server keeps the apps' own backups (§ 9.5): the C++ AppBackupStore
// (cpp/include/lantern/app_backups.hpp) over the app's callbacks, or the library's own, in memory or over the
// app's blobs.
#include "callbacks.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

using namespace lantern_c;

// What `backups` puts its answer into: each is copied at once.
struct lantern_app_backup_sink
{
    lantern::Vector<lantern::StoredAppBackup>* out = nullptr;
};

namespace
{

using lantern::Allocator;
using lantern::String;
using lantern::Vector;

lantern_error fresh_error() noexcept
{
    lantern_error error {};
    error.struct_size = sizeof(lantern_error);
    return error;
}

// A backup as the callback is given it, over a C++ one (borrowed for the call).
lantern_stored_app_backup entry_of(
    const lantern::AppBackup& backup, std::span<const char* const> parts) noexcept
{
    lantern_stored_app_backup entry {};
    entry.struct_size = sizeof(entry);
    entry.platform    = backup.platform.c_str();
    entry.homebrew    = backup.homebrew.c_str();
    entry.backup_id   = backup.backup_id.c_str();
    entry.created     = backup.created.c_str();
    entry.size        = backup.size;
    copy_digest(backup.sha256, entry.sha256);
    entry.device            = backup.device.c_str();
    entry.device_id         = backup.device_id.c_str();
    entry.encryption_scheme = backup.encryption.scheme.c_str();
    entry.encryption_key_id = backup.encryption.key_id.c_str();
    entry.parts             = parts.data();
    entry.part_count        = parts.size();
    entry.app_version       = backup.app_version.c_str();
    return entry;
}

// The app's callbacks, as the C++ library's store.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
class CallbackAppBackupStore final : public lantern::AppBackupStore,
                                     public CallbackHolder<lantern_app_backup_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] lantern::Result<Vector<lantern::StoredAppBackup>> backups(
        std::string_view user, const Allocator& allocator) override
    {
        Vector<lantern::StoredAppBackup> found(allocator);
        lantern_app_backup_sink sink { &found };
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().backups(callbacks().user, view(given), &sink, &error);
        if (auto failed = problem(status, error, "an account's backups"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::LibraryFile>> archive(
        std::string_view user, std::string_view backup_id, const Allocator& /*allocator*/) override
    {
        std::optional<lantern::LibraryFile> out;
        lantern_file_sink sink { &out, resource() };
        const String given_user = terminated(user);
        const String given_id   = terminated(backup_id);
        lantern_error error     = fresh_error();
        const lantern_status status
            = callbacks().archive(callbacks().user, view(given_user), view(given_id), &sink, &error);
        if (auto failed = problem(status, error, "a backup's bytes"))
            return std::unexpected(*failed);
        return out;
    }

    [[nodiscard]] lantern::Result<void> keep(
        std::string_view user, const lantern::AppBackup& entry, std::span<const std::byte> bytes) override
    {
        const String given = terminated(user);
        Vector<const char*> parts { Allocator(resource()) };
        parts.reserve(entry.parts.size());
        for (const String& part : entry.parts)
            parts.push_back(part.c_str());
        const lantern_stored_app_backup kept = entry_of(entry, parts);
        lantern_error error                  = fresh_error();
        const lantern_status status          = callbacks().keep(callbacks().user, view(given), &kept,
                     reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size(), &error);
        if (auto failed = problem(status, error, "keeping a backup"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<void> drop(
        std::string_view user, std::span<const std::string_view> backup_ids) override
    {
        const Allocator allocator(resource());
        const String given = terminated(user);
        Vector<String> texts(allocator);
        Vector<lantern_str> ids(allocator);
        texts.reserve(backup_ids.size());
        ids.reserve(backup_ids.size());
        for (const std::string_view id : backup_ids)
            ids.push_back(view(texts.emplace_back(id)));
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().drop(callbacks().user, view(given), ids.data(), ids.size(), &error);
        if (auto failed = problem(status, error, "erasing backups"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<void> forget(std::string_view user) override
    {
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().forget(callbacks().user, view(given), &error);
        if (auto failed = problem(status, error, "erasing an account's backups"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<void> forget_parts() override
    {
        if (callbacks().forget_parts == nullptr) // it keeps none: a server over it never asks
            return {};
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().forget_parts(callbacks().user, &error);
        if (auto failed = problem(status, error, "erasing what backups hold"))
            return std::unexpected(*failed);
        return {};
    }

  private:
    [[nodiscard]] String terminated(std::string_view value) const
    {
        return String(value, Allocator(resource()));
    }

    // What a callback that failed made of it (the request becomes a 500), or nothing.
    static std::optional<lantern::Error> problem(
        lantern_status status, const lantern_error& error, const char* what)
    {
        if (status == LANTERN_OK)
            return std::nullopt;
        std::string detail = "the app's store of the apps' backups failed: ";
        detail += what;
        return from_callback(status, &error, lantern::Category::storage, detail);
    }
};

bool complete(const lantern_app_backup_callbacks& c) noexcept
{
    return c.backups != nullptr && c.archive != nullptr && c.keep != nullptr && c.drop != nullptr
        && c.forget != nullptr;
}

// A store from `impl`, in `object`, a box of its own
template <class Object>
lantern_app_backup_store* give_store(Resource* resource, lantern::AppBackupStore* impl, Object* object,
    lantern_durable_state state, bool forgets_parts = true)
{
    return box_new<lantern_app_backup_store>(resource,
        lantern_app_backup_store { impl, object,
            [](void* held) noexcept { unbox(static_cast<Object*>(held)); }, state, forgets_parts });
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_app_backup_sink_add(
    lantern_app_backup_sink* sink, const lantern_stored_app_backup* backup)
{
    if (sink == nullptr || backup == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_stored_app_backup given = copy_struct(backup);
    if (text(given.platform).empty() || text(given.homebrew).empty() || text(given.backup_id).empty()
        || text(given.created).empty() || text(given.encryption_scheme).empty()
        || text(given.encryption_key_id).empty() || given.seq == 0)
        return LANTERN_ERROR_USAGE;
    if ((given.parts == nullptr && given.part_count != 0)
        || given.part_count > lantern::detail::max_app_parts)
        return LANTERN_ERROR_USAGE;
    lantern::StoredAppBackup out { sink->out->get_allocator() };
    for (std::size_t i = 0; i < given.part_count; ++i)
        out.entry.parts.emplace_back(text(given.parts[i]));
    out.entry.app_version.assign(text(given.app_version));
    out.seq = given.seq;
    out.entry.platform.assign(text(given.platform));
    out.entry.homebrew.assign(text(given.homebrew));
    out.entry.backup_id.assign(text(given.backup_id));
    out.entry.created.assign(text(given.created));
    out.entry.size   = given.size;
    out.entry.sha256 = digest_of(given.sha256);
    out.entry.device.assign(text(given.device));
    out.entry.device_id.assign(text(given.device_id));
    out.entry.encryption.scheme.assign(text(given.encryption_scheme));
    out.entry.encryption.key_id.assign(text(given.encryption_key_id));
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_app_backup_store_create(const lantern_app_backup_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_app_backup_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (callbacks == nullptr)
        return usage(error, "callbacks is NULL");
    const lantern_app_backup_callbacks copy = copy_struct(callbacks);
    if (!complete(copy))
        return usage(error, "a callback the store needs is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<CallbackAppBackupStore>(resource.get(), resource.get(), copy);
    *out = give_store(resource.get(), impl, impl, LANTERN_DURABLE_NOTHING, copy.forget_parts != nullptr);
    return ok(error);
}

LANTERN_API lantern_status lantern_app_backup_store_create_memory(
    const lantern_allocator* allocator, lantern_app_backup_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<lantern::MemoryAppBackupStore>(resource.get(), Allocator(resource.get()));
    *out       = give_store(resource.get(), impl, impl, LANTERN_DURABLE_NOTHING);
    return ok(error);
}

LANTERN_API lantern_status lantern_app_backup_store_create_durable(lantern_blob_store* blobs,
    const char* name, const lantern_allocator* allocator, lantern_app_backup_store** out,
    lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (blobs == nullptr)
        return usage(error, "blobs is NULL");
    if (!blobs->removes())
        return usage(error, "blobs has no remove, which erasing a backup needs");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto opened = lantern::DurableAppBackupStore::open(
        *blobs, name == nullptr ? "app_backups" : std::string_view(name), Allocator(resource.get()));
    if (!opened)
        return fail(error, opened.error());
    const lantern_durable_state state = durable_state_of((*opened)->state());
    auto* held = box_new<std::unique_ptr<lantern::DurableAppBackupStore>>(resource.get(), std::move(*opened));
    *out       = give_store(resource.get(), held->get(), held, state);
    return ok(error);
}

LANTERN_API lantern_durable_state lantern_app_backup_store_state(const lantern_app_backup_store* store)
{
    return store == nullptr ? LANTERN_DURABLE_NOTHING : store->state;
}

LANTERN_API void lantern_app_backup_store_free(lantern_app_backup_store* store)
{
    if (store == nullptr)
        return;
    store->destroy(store->object);
    unbox(store);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
