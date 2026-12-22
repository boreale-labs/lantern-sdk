// What the accounts' devices did (§ 5.8): the C++ ActivityStore (cpp/include/lantern/activity.hpp) over the
// app's callbacks, or the library's own, in memory or over the app's blobs.
#include "callbacks.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

using namespace lantern_c;

// What the store's callback puts into: each item is copied at once.
struct lantern_activity_sink
{
    lantern::Vector<lantern::StoredActivity>* out = nullptr;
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

// What the callbacks of the store are given, as a C struct over the C++ one (borrowed for the call).
lantern_activity_info info_of(const lantern::StoredActivity& item) noexcept
{
    lantern_activity_info info {};
    info.struct_size = sizeof(info);
    info.id          = item.id.c_str();
    info.user        = item.user.c_str();
    info.kind        = item.kind.c_str();
    info.time        = item.time;
    info.device      = item.device.c_str();
    info.device_id   = item.device_id.c_str();
    info.platform    = item.platform.c_str();
    info.title_id    = item.title_id.c_str();
    info.homebrew    = item.homebrew.c_str();
    info.name        = item.name.c_str();
    info.seq         = item.seq;
    return info;
}

// The app's callbacks, as the C++ library's store.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
class CallbackActivityStore final : public lantern::ActivityStore,
                                    public CallbackHolder<lantern_activity_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] lantern::Result<bool> add(const lantern::StoredActivity& item, std::int64_t since) override
    {
        const lantern_activity_info given = info_of(item);
        bool kept                         = false;
        lantern_error error               = fresh_error();
        const lantern_status status       = callbacks().add(callbacks().user, &given, since, &kept, &error);
        if (auto failed = problem(status, error, "keeping an item"))
            return std::unexpected(*failed);
        return kept;
    }

    [[nodiscard]] lantern::Result<Vector<lantern::StoredActivity>> activity(
        std::string_view user, std::int64_t since, const Allocator& allocator) override
    {
        Vector<lantern::StoredActivity> found(allocator);
        lantern_activity_sink sink { &found };
        const String given(user, Allocator(resource()));
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().activity(callbacks().user, view(given), since, &sink, &error);
        if (auto failed = problem(status, error, "the items of an account"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<void> purge(std::int64_t until) override
    {
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().purge(callbacks().user, until, &error);
        if (auto failed = problem(status, error, "erasing what is old"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<void> forget(std::string_view user) override
    {
        const String given(user, Allocator(resource()));
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().forget(callbacks().user, view(given), &error);
        if (auto failed = problem(status, error, "erasing an account's items"))
            return std::unexpected(*failed);
        return {};
    }

  private:
    // What a callback that failed made of it, or nothing.
    static std::optional<lantern::Error> problem(
        lantern_status status, const lantern_error& error, const char* what)
    {
        if (status == LANTERN_OK)
            return std::nullopt;
        std::string detail = "the app's activity store failed: ";
        detail += what;
        return from_callback(status, &error, lantern::Category::storage, detail);
    }
};

// A store from `impl`, in `object`, a box of its own
template <class Object>
lantern_activity_store* give_store(
    Resource* resource, lantern::ActivityStore* impl, Object* object, lantern_durable_state state)
{
    return box_new<lantern_activity_store>(resource,
        lantern_activity_store {
            impl, object, [](void* held) noexcept { unbox(static_cast<Object*>(held)); }, state });
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_activity_sink_add(
    lantern_activity_sink* sink, const lantern_activity_info* item)
{
    if (sink == nullptr || item == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_activity_info given = copy_struct(item);
    if (text(given.id).empty() || text(given.user).empty() || text(given.kind).empty())
        return LANTERN_ERROR_USAGE;
    lantern::StoredActivity out { sink->out->get_allocator() };
    out.id.assign(text(given.id));
    out.user.assign(text(given.user));
    out.kind.assign(text(given.kind));
    out.time = given.time;
    out.device.assign(text(given.device));
    out.device_id.assign(text(given.device_id));
    out.platform.assign(text(given.platform));
    out.title_id.assign(text(given.title_id));
    out.homebrew.assign(text(given.homebrew));
    out.name.assign(text(given.name));
    out.seq = given.seq;
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_activity_store_create(const lantern_activity_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_activity_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out                        = nullptr;
    CallbackActivityStore* impl = nullptr;
    const lantern_status status = make_callbacks(
        callbacks, allocator,
        [](const lantern_activity_callbacks& c) {
            return c.add != nullptr && c.activity != nullptr && c.purge != nullptr && c.forget != nullptr;
        },
        &impl, error);
    if (status != LANTERN_OK || impl == nullptr)
        return status;
    *out = give_store(impl->resource(), impl, impl, LANTERN_DURABLE_NOTHING);
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_activity_store_create_memory(
    const lantern_allocator* allocator, lantern_activity_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<lantern::MemoryActivityStore>(resource.get(), Allocator(resource.get()));
    *out       = give_store(resource.get(), impl, impl, LANTERN_DURABLE_NOTHING);
    return ok(error);
}

LANTERN_API lantern_status lantern_activity_store_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_activity_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (blobs == nullptr)
        return usage(error, "blobs is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto opened = lantern::DurableActivityStore::open(
        *blobs, name == nullptr ? "activity" : std::string_view(name), Allocator(resource.get()));
    if (!opened)
        return fail(error, opened.error());
    const lantern_durable_state state = durable_state_of((*opened)->state());
    auto* held = box_new<std::unique_ptr<lantern::DurableActivityStore>>(resource.get(), std::move(*opened));
    *out       = give_store(resource.get(), held->get(), held, state);
    return ok(error);
}

LANTERN_API lantern_durable_state lantern_activity_store_state(const lantern_activity_store* store)
{
    return store == nullptr ? LANTERN_DURABLE_NOTHING : store->state;
}

LANTERN_API void lantern_activity_store_free(lantern_activity_store* store)
{
    if (store == nullptr)
        return;
    store->destroy(store->object);
    unbox(store);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
