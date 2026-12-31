// Where a server keeps its accounts' groups (§ 28): the C++ GroupStore
// (cpp/include/lantern/group_store.hpp) over the app's callbacks, or the
// library's own, in memory or over the app's blobs.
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

// What `documents` and `users` put their answers into: each is copied at once.
struct lantern_group_sink
{
    lantern::Vector<lantern::StoredGroupDocument>* documents = nullptr;
    lantern::Vector<lantern::String>* users                  = nullptr;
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

// A document as the callback is given it, over a C++ one (borrowed for the call).
lantern_stored_group_document entry_of(const lantern::StoredGroupDocument& document) noexcept
{
    lantern_stored_group_document entry {};
    entry.struct_size = sizeof(entry);
    entry.user        = document.user.c_str();
    entry.homebrew    = document.homebrew.c_str();
    entry.device      = document.device.c_str();
    entry.name        = document.name.c_str();
    entry.seq         = document.seq;
    entry.sealed      = document.sealed.c_str();
    entry.change      = document.change;
    return entry;
}

// The app's callbacks, as the C++ library's store.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
class CallbackGroupStore final : public lantern::GroupStore, public CallbackHolder<lantern_group_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] lantern::Result<Vector<lantern::StoredGroupDocument>> documents(
        std::string_view user, const Allocator& allocator) override
    {
        Vector<lantern::StoredGroupDocument> found(allocator);
        lantern_group_sink sink { &found, nullptr };
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().documents(callbacks().user, view(given), &sink, &error);
        if (auto failed = problem(status, error, "an account's documents"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<void> keep(std::span<const lantern::StoredGroupDocument> documents) override
    {
        Vector<lantern_stored_group_document> kept { Allocator(resource()) };
        kept.reserve(documents.size());
        for (const lantern::StoredGroupDocument& document : documents)
            kept.push_back(entry_of(document));
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().keep(callbacks().user, kept.data(), kept.size(), &error);
        if (auto failed = problem(status, error, "keeping documents"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<std::uint64_t> change() override
    {
        std::uint64_t at            = 0;
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().change(callbacks().user, &at, &error);
        if (auto failed = problem(status, error, "its count"))
            return std::unexpected(*failed);
        return at;
    }

    [[nodiscard]] lantern::Result<void> saw(std::string_view device, std::int64_t at) override
    {
        const String given          = terminated(device);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().saw(callbacks().user, view(given), at, &error);
        if (auto failed = problem(status, error, "noting a device"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<std::optional<std::int64_t>> seen(std::string_view device) override
    {
        const String given          = terminated(device);
        bool known                  = false;
        std::int64_t at             = 0;
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().seen(callbacks().user, view(given), &known, &at, &error);
        if (auto failed = problem(status, error, "when a device passed"))
            return std::unexpected(*failed);
        if (!known)
            return std::optional<std::int64_t> {};
        return std::optional<std::int64_t> { at };
    }

    [[nodiscard]] lantern::Result<Vector<String>> users(const Allocator& allocator) override
    {
        Vector<String> found(allocator);
        lantern_group_sink sink { nullptr, &found };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().users(callbacks().user, &sink, &error);
        if (auto failed = problem(status, error, "the accounts"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<void> erase(
        std::string_view user, std::string_view homebrew, std::string_view device) override
    {
        const String given_user     = terminated(user);
        const String given_homebrew = terminated(homebrew);
        const String given_device   = terminated(device);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().erase(
            callbacks().user, view(given_user), view(given_homebrew), view(given_device), &error);
        if (auto failed = problem(status, error, "erasing documents"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<void> clear() override
    {
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().clear(callbacks().user, &error);
        if (auto failed = problem(status, error, "erasing everything"))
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
        std::string detail = "the app's store of the groups failed: ";
        detail += what;
        return from_callback(status, &error, lantern::Category::storage, detail);
    }
};

bool complete(const lantern_group_callbacks& c) noexcept
{
    return c.documents != nullptr && c.keep != nullptr && c.change != nullptr && c.saw != nullptr
        && c.seen != nullptr && c.users != nullptr && c.erase != nullptr && c.clear != nullptr;
}

// A store from `impl`, in `object`, a box of its own
template <class Object>
lantern_group_store* give_store(
    Resource* resource, lantern::GroupStore* impl, Object* object, lantern_durable_state state)
{
    return box_new<lantern_group_store>(resource,
        lantern_group_store {
            impl, object, [](void* held) noexcept { unbox(static_cast<Object*>(held)); }, state });
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_group_sink_add(
    lantern_group_sink* sink, const lantern_stored_group_document* document)
{
    if (sink == nullptr || sink->documents == nullptr || document == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_stored_group_document given = copy_struct(document);
    if (text(given.user).empty() || text(given.homebrew).empty() || text(given.device).empty()
        || text(given.name).empty() || text(given.sealed).empty() || given.seq == 0)
        return LANTERN_ERROR_USAGE;
    lantern::StoredGroupDocument out { sink->documents->get_allocator() };
    out.user.assign(text(given.user));
    out.homebrew.assign(text(given.homebrew));
    out.device.assign(text(given.device));
    out.name.assign(text(given.name));
    out.seq = given.seq;
    out.sealed.assign(text(given.sealed));
    out.change = given.change;
    sink->documents->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_group_sink_add_user(lantern_group_sink* sink, const char* user)
{
    if (sink == nullptr || sink->users == nullptr || text(user).empty())
        return LANTERN_ERROR_USAGE;
    sink->users->emplace_back(text(user));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_group_store_create(const lantern_group_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_group_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (callbacks == nullptr)
        return usage(error, "callbacks is NULL");
    const lantern_group_callbacks copy = copy_struct(callbacks);
    if (!complete(copy))
        return usage(error, "a callback the store needs is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<CallbackGroupStore>(resource.get(), resource.get(), copy);
    *out       = give_store(resource.get(), impl, impl, LANTERN_DURABLE_NOTHING);
    return ok(error);
}

LANTERN_API lantern_status lantern_group_store_create_memory(
    const lantern_allocator* allocator, lantern_group_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<lantern::MemoryGroupStore>(resource.get(), Allocator(resource.get()));
    *out       = give_store(resource.get(), impl, impl, LANTERN_DURABLE_NOTHING);
    return ok(error);
}

LANTERN_API lantern_status lantern_group_store_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_group_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (blobs == nullptr)
        return usage(error, "blobs is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto opened = lantern::DurableGroupStore::open(
        *blobs, name == nullptr ? "groups" : std::string_view(name), Allocator(resource.get()));
    if (!opened)
        return fail(error, opened.error());
    const lantern_durable_state state = durable_state_of((*opened)->state());
    auto* held = box_new<std::unique_ptr<lantern::DurableGroupStore>>(resource.get(), std::move(*opened));
    *out       = give_store(resource.get(), held->get(), held, state);
    return ok(error);
}

LANTERN_API lantern_durable_state lantern_group_store_state(const lantern_group_store* store)
{
    return store == nullptr ? LANTERN_DURABLE_NOTHING : store->state;
}

LANTERN_API void lantern_group_store_free(lantern_group_store* store)
{
    if (store == nullptr)
        return;
    store->destroy(store->object);
    unbox(store);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
