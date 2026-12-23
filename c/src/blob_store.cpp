// Where the library's own stores keep their snapshots: the C++ BlobStore (cpp/include/lantern/persist.hpp)
// over the app's callbacks; and what a server keeps there beside its stores, the journal of its events and
// its secret.
#include "callbacks.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string_view>

#include <lantern/hkdf.hpp>

using namespace lantern_c;

namespace
{

lantern_error fresh_error() noexcept
{
    lantern_error error {};
    error.struct_size = sizeof(lantern_error);
    return error;
}

} // namespace

lantern::Result<std::optional<lantern::String>> lantern_blob_store::read(
    std::string_view name, std::size_t max_bytes, const lantern::Allocator& allocator)
{
    std::optional<lantern::String> found;
    lantern_blob_sink sink { &found, allocator, max_bytes, false };
    const lantern::String given(name, lantern::Allocator(resource()));
    lantern_error error         = fresh_error();
    const lantern_status status = callbacks().read(callbacks().user, view(given), max_bytes, &sink, &error);
    if (sink.over)
        return lantern::fail(lantern::Category::limit, "the app's blob is larger than the store reads");
    if (status != LANTERN_OK)
        return std::unexpected(from_callback(
            status, &error, lantern::Category::storage, "the app's blob store failed: reading a blob"));
    return found;
}

lantern::Result<void> lantern_blob_store::write(std::string_view name, std::string_view bytes)
{
    const lantern::String given(name, lantern::Allocator(resource()));
    lantern_error error         = fresh_error();
    const lantern_status status = callbacks().write(callbacks().user, view(given),
        reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size(), &error);
    if (status != LANTERN_OK)
        return std::unexpected(from_callback(
            status, &error, lantern::Category::storage, "the app's blob store failed: writing a blob"));
    return {};
}

lantern::Result<void> lantern_blob_store::append(std::string_view name, std::string_view bytes)
{
    if (!appends())
        return lantern::fail(lantern::Category::unsupported, "the app's blob store appends nothing");
    const lantern::String given(name, lantern::Allocator(resource()));
    lantern_error error         = fresh_error();
    const lantern_status status = callbacks().append(callbacks().user, view(given),
        reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size(), &error);
    if (status != LANTERN_OK)
        return std::unexpected(from_callback(
            status, &error, lantern::Category::storage, "the app's blob store failed: adding to a blob"));
    return {};
}

lantern::Result<void> lantern_blob_store::remove(std::string_view name)
{
    if (!removes())
        return lantern::fail(lantern::Category::unsupported, "the app's blob store removes nothing");
    const lantern::String given(name, lantern::Allocator(resource()));
    lantern_error error         = fresh_error();
    const lantern_status status = callbacks().remove(callbacks().user, view(given), &error);
    if (status != LANTERN_OK)
        return std::unexpected(from_callback(
            status, &error, lantern::Category::storage, "the app's blob store failed: removing a blob"));
    return {};
}

lantern_durable_state lantern_c::durable_state_of(lantern::DurableState state) noexcept
{
    switch (state)
    {
        case lantern::DurableState::loaded:
            return LANTERN_DURABLE_LOADED;
        case lantern::DurableState::newer:
            return LANTERN_DURABLE_NEWER;
        case lantern::DurableState::nothing:
            break;
    }
    return LANTERN_DURABLE_NOTHING;
}

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_blob_sink_set(lantern_blob_sink* sink, const uint8_t* bytes, size_t size)
{
    if (sink == nullptr || (bytes == nullptr && size != 0) || sink->out->has_value())
        return LANTERN_ERROR_USAGE;
    if (size > sink->max_bytes)
    {
        sink->over = true;
        return LANTERN_ERROR_LIMIT;
    }
    sink->out->emplace(std::string_view(reinterpret_cast<const char*>(bytes), size), sink->allocator);
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_blob_store_create(const lantern_blob_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_blob_store** out, lantern_error* error)
{
    return make_callbacks(
        callbacks, allocator,
        [](const lantern_blob_callbacks& c) { return c.read != nullptr && c.write != nullptr; }, out, error);
}

LANTERN_API void lantern_blob_store_free(lantern_blob_store* store)
{
    unbox(store);
}

LANTERN_API lantern_status lantern_event_log_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_event_log** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (blobs == nullptr)
        return usage(error, "blobs is NULL");
    if (!blobs->appends())
        return usage(error, "blobs has no append, which the event log needs");
    const std::string_view blob = name == nullptr ? "events" : std::string_view(name);
    if (!lantern::is_blob_name(blob))
        return usage(error, "not a blob's name");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    *out = box_new<lantern_event_log>(resource.get(), *blobs, blob, lantern::Allocator(resource.get()));
    return ok(error);
}

LANTERN_API lantern_durable_state lantern_event_log_state(const lantern_event_log* log)
{
    return log == nullptr ? LANTERN_DURABLE_NOTHING : durable_state_of(log->log.state());
}

LANTERN_API void lantern_event_log_free(lantern_event_log* log)
{
    unbox(log);
}

LANTERN_API lantern_status lantern_durable_secret(lantern_blob_store* blobs, const char* name,
    lantern_random* random, uint8_t secret[32], bool* kept, lantern_error* error)
{
    if (kept != nullptr)
        *kept = false;
    if (blobs == nullptr || random == nullptr || secret == nullptr)
        return usage(error, "blobs, random and secret are required");
    auto found = lantern::durable_secret(*blobs, name == nullptr ? "secret" : std::string_view(name), *random,
        lantern::Allocator(blobs->resource()));
    if (!found)
        return fail(error, found.error());
    std::memcpy(secret, found->secret.data(), found->secret.size());
    lantern::secure_wipe(found->secret);
    if (kept != nullptr)
        *kept = found->kept;
    return ok(error);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
