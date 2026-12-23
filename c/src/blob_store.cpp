// Where the library's own stores keep their snapshots: the C++ BlobStore (cpp/include/lantern/persist.hpp)
// over the app's callbacks.
#include "callbacks.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

using namespace lantern_c;

// What read() puts its answer into, copied at once.
struct lantern_blob_sink
{
    std::optional<lantern::String>* out = nullptr;
    lantern::Allocator allocator;
    std::size_t max_bytes = 0;
    bool over             = false;
};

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

// The stores this API opens write whole blobs alone
lantern::Result<void> lantern_blob_store::append(std::string_view /*name*/, std::string_view /*bytes*/)
{
    return lantern::fail(lantern::Category::unsupported, "the app's blob store appends nothing");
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
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
