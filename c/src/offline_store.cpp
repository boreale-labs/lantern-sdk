// What a server signs for when it is away (§ 27): the stores that remember it, the library's own, and what
// the server asks of its app, as the C++ library's OfflineApp.
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "callbacks.hpp"
#include "internal.hpp"

using namespace lantern_c;
using lantern::Allocator;
using lantern::Digest;
using lantern::OfflineMirror;
using lantern::String;
using lantern::Vector;

struct lantern_offline_mirror_sink
{
    Vector<OfflineMirror>* out;
};

struct lantern_offline_file_sink
{
    Vector<Digest>* out;
};

namespace
{

lantern_error fresh_error() noexcept
{
    lantern_error error {};
    error.struct_size = sizeof(lantern_error);
    return error;
}

lantern_str view(const String& value) noexcept
{
    return { value.c_str(), value.size() };
}

// The app's callbacks, as the C++ library's app; each may be null.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
class CallbackOfflineApp final : public lantern::OfflineApp,
                                 public CallbackHolder<lantern_offline_app_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] lantern::Result<Vector<OfflineMirror>> mirrors(
        const lantern::OfflineQuery& query, const Allocator& allocator) override
    {
        Vector<OfflineMirror> found(allocator);
        if (callbacks().mirrors == nullptr)
            return found;
        const Allocator memory(resource());
        const String platform(query.platform, memory);
        const String address(query.address, memory);
        const String account(query.account, memory);
        const String device(query.device_id, memory);
        lantern_offline_query given {};
        given.struct_size = sizeof(given);
        given.platform    = view(platform);
        given.address     = view(address);
        given.account     = view(account);
        given.device_id   = view(device);
        lantern_offline_mirror_sink sink { &found };
        lantern_error error = fresh_error();
        if (const lantern_status status = callbacks().mirrors(callbacks().user, &given, &sink, &error);
            status != LANTERN_OK)
            return std::unexpected(problem(status, error, "the app's mirrors failed"));
        return found;
    }

    void left_out(const OfflineMirror& mirror) override
    {
        if (callbacks().left_out != nullptr)
            callbacks().left_out(callbacks().user, view(mirror.url));
    }

    [[nodiscard]] lantern::Result<Vector<Digest>> away(const Allocator& allocator) override
    {
        Vector<Digest> found(allocator);
        if (callbacks().away == nullptr)
            return found;
        lantern_offline_file_sink sink { &found };
        lantern_error error = fresh_error();
        if (const lantern_status status = callbacks().away(callbacks().user, &sink, &error);
            status != LANTERN_OK)
            return std::unexpected(problem(status, error, "the app could not say which files are away"));
        return found;
    }

  private:
    // What a callback that failed made of it: with an HTTP status, it is the answer.
    static lantern::Error problem(lantern_status status, const lantern_error& error, std::string_view what)
    {
        lantern::Error out = from_callback(status, &error, lantern::Category::storage, what);
        out.set_status(error.http_status);
        out.set_retry_after(error.retry_after);
        return out;
    }
};

// A store from `impl`, in `object`, a box of its own
template <class Object>
lantern_offline_store* give_store(
    Resource* resource, lantern::OfflineStore* impl, Object* object, lantern_durable_state state)
{
    return box_new<lantern_offline_store>(resource,
        lantern_offline_store {
            impl, object, [](void* held) noexcept { unbox(static_cast<Object*>(held)); }, state });
}

} // namespace

struct lantern_offline_app
{
    CallbackOfflineApp* impl;
};

lantern::OfflineApp* lantern_c::offline_app_of(lantern_offline_app* app) noexcept
{
    return app == nullptr ? nullptr : app->impl;
}

lantern::OfflineSettings lantern_c::offline_settings_of(const lantern_offline_settings& settings) noexcept
{
    const lantern_offline_settings given = copy_struct(&settings);
    lantern::OfflineSettings out;
    out.off   = given.off;
    out.peers = given.peers;
    if (given.lifetime != 0)
        out.lifetime = given.lifetime;
    return out;
}

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_offline_store_create_memory(
    const lantern_allocator* allocator, lantern_offline_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<lantern::MemoryOfflineStore>(resource.get(), Allocator(resource.get()));
    *out       = give_store(resource.get(), impl, impl, LANTERN_DURABLE_NOTHING);
    return ok(error);
}

LANTERN_API lantern_status lantern_offline_store_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_offline_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (blobs == nullptr)
        return usage(error, "blobs is NULL");
    if (!blobs->removes())
        return usage(error, "blobs has no remove, which forgetting a list needs");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto opened = lantern::DurableOfflineStore::open(
        *blobs, name == nullptr ? "offline" : std::string_view(name), Allocator(resource.get()));
    if (!opened)
        return fail(error, opened.error());
    const lantern_durable_state state = durable_state_of((*opened)->state());
    auto* held = box_new<std::unique_ptr<lantern::DurableOfflineStore>>(resource.get(), std::move(*opened));
    *out       = give_store(resource.get(), held->get(), held, state);
    return ok(error);
}

LANTERN_API lantern_durable_state lantern_offline_store_state(const lantern_offline_store* store)
{
    return store == nullptr ? LANTERN_DURABLE_NOTHING : store->state;
}

LANTERN_API void lantern_offline_store_free(lantern_offline_store* store)
{
    if (store == nullptr)
        return;
    store->destroy(store->object);
    unbox(store);
}

LANTERN_API lantern_status lantern_offline_mirror_sink_add(
    lantern_offline_mirror_sink* sink, const char* url, const uint8_t* spki)
{
    if (sink == nullptr || url == nullptr)
        return LANTERN_ERROR_USAGE;
    OfflineMirror& made = sink->out->emplace_back();
    made.url.assign(url);
    if (spki != nullptr)
        std::memcpy(made.spki.emplace().data(), spki, std::tuple_size_v<Digest>);
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_offline_file_sink_add(
    lantern_offline_file_sink* sink, const uint8_t* sha256)
{
    if (sink == nullptr || sha256 == nullptr)
        return LANTERN_ERROR_USAGE;
    std::memcpy(sink->out->emplace_back().data(), sha256, std::tuple_size_v<Digest>);
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_offline_app_create(const lantern_offline_app_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_offline_app** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out                        = nullptr;
    CallbackOfflineApp* impl    = nullptr;
    const lantern_status status = make_callbacks(
        callbacks, allocator, [](const lantern_offline_app_callbacks&) { return true; }, &impl, error);
    if (status != LANTERN_OK || impl == nullptr)
        return status;
    *out = box_new<lantern_offline_app>(impl->resource(), lantern_offline_app { impl });
    return LANTERN_OK;
}

LANTERN_API void lantern_offline_app_free(lantern_offline_app* app)
{
    if (app == nullptr)
        return;
    unbox(app->impl);
    unbox(app);
}

LANTERN_API void lantern_server_offline_settings(const lantern_server* server, lantern_offline_settings* out)
{
    lantern_offline_settings now {};
    now.struct_size = sizeof(now);
    now.off         = true;
    if (server != nullptr)
    {
        const lantern::OfflineSettings settings = server->server.offline_settings();
        now.off                                 = settings.off;
        now.lifetime                            = settings.lifetime;
        now.peers                               = settings.peers;
    }
    give_struct(now, out);
}

LANTERN_API lantern_status lantern_server_set_offline_settings(
    const lantern_server* server, const lantern_offline_settings* settings, lantern_error* error)
{
    if (server == nullptr || settings == nullptr)
        return usage(error, "server and settings are required");
    if (auto set = server->server.set_offline_settings(offline_settings_of(*settings)); !set)
        return fail(error, set.error());
    return ok(error);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
