// The mirrors a grant names (§ 19.7) and the chunks read from them (§ 22.5):
// what is learnt of the mirrors, one file's sources, and the client over them.
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include <lantern/chunks.hpp>
#include <lantern/sources.hpp>

#include "callbacks.hpp"

using namespace lantern_c;

namespace
{

lantern_status done(const lantern::Result<void>& result, lantern_error* error)
{
    if (!result)
        return fail(error, result.error());
    return ok(error);
}

const std::atomic<bool>* flag_of(const lantern_stop* stop) noexcept
{
    return stop == nullptr ? nullptr : &stop->stopped;
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
extern "C" {

LANTERN_API lantern_status lantern_source_memory_create(
    const lantern_allocator* allocator, lantern_source_memory** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    *out = box_new<lantern_source_memory>(resource.get(), lantern::Allocator(resource.get()));
    return ok(error);
}

LANTERN_API void lantern_source_memory_free(lantern_source_memory* memory)
{
    unbox(memory);
}

LANTERN_API lantern_status lantern_app_chunks_create(const char* url, uint64_t size, const uint8_t sha256[32],
    const lantern_allocator* allocator, lantern_app_chunks** out, lantern_error* error)
{
    if (out == nullptr || url == nullptr || sha256 == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* chunks   = box_new<lantern::AppChunks>(resource.get(), lantern::Allocator(resource.get()));
    chunks->url    = text(url);
    chunks->size   = size;
    chunks->sha256 = digest_of(sha256);
    *out           = wrap_mutable(chunks);
    return ok(error);
}

LANTERN_API void lantern_app_chunks_free(lantern_app_chunks* chunks)
{
    unbox(as_mutable(chunks));
}

LANTERN_API lantern_status lantern_file_sources_create(lantern_source_memory* memory,
    const lantern_download_target* target, const lantern_allocator* allocator, lantern_file_sources** out,
    lantern_error* error)
{
    if (memory == nullptr || target == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    *out = box_new<lantern_file_sources>(
        resource.get(), memory->memory, target_of(copy_struct(target)), lantern::Allocator(resource.get()));
    return ok(error);
}

LANTERN_API void lantern_file_sources_free(lantern_file_sources* file)
{
    unbox(file);
}

LANTERN_API lantern_status lantern_file_sources_add_mirrors(
    lantern_file_sources* file, const char* const* urls, size_t count, lantern_error* error)
{
    if (file == nullptr || (urls == nullptr && count != 0))
        return usage(error, "a NULL argument");
    for (std::size_t i = 0; i < count; ++i)
    {
        if (urls[i] == nullptr)
            return usage(error, "a NULL mirror");
    }
    for (std::size_t i = 0; i < count && i < lantern::sources_limit; ++i)
    {
        lantern::Mirror mirror;
        mirror.url = text(urls[i]);
        file->file.add_mirrors({ &mirror, 1 });
    }
    return ok(error);
}

LANTERN_API const lantern_chunk_index* lantern_file_sources_index(const lantern_file_sources* file)
{
    return file == nullptr ? nullptr : reinterpret_cast<const lantern_chunk_index*>(file->file.index());
}

LANTERN_API uint64_t lantern_file_sources_offset_of(const lantern_file_sources* file, size_t number)
{
    return file == nullptr ? 0 : file->file.offset_of(number);
}

LANTERN_API bool lantern_file_sources_chunks_of(
    const lantern_file_sources* file, uint64_t first_byte, uint64_t last_byte, size_t* first, size_t* count)
{
    lantern::FileSources::Chunks found;
    if (file != nullptr && first_byte <= last_byte)
        found = file->file.chunks_of({ first_byte, last_byte });
    if (first != nullptr)
        *first = found.first;
    if (count != nullptr)
        *count = found.count;
    return found.count != 0;
}

LANTERN_API size_t lantern_file_sources_left(const lantern_file_sources* file)
{
    return file == nullptr ? 0 : file->file.left();
}

LANTERN_API void lantern_file_sources_read(
    const lantern_file_sources* file, uint64_t* from_sources, uint64_t* from_server)
{
    lantern::FileSources::Read read;
    if (file != nullptr)
        read = file->file.read();
    if (from_sources != nullptr)
        *from_sources = read.from_sources;
    if (from_server != nullptr)
        *from_server = read.from_server;
}

LANTERN_API lantern_status lantern_stop_create(
    const lantern_allocator* allocator, lantern_stop** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    *out = box_new<lantern_stop>(resource.get());
    return ok(error);
}

LANTERN_API void lantern_stop_free(lantern_stop* stop)
{
    unbox(stop);
}

LANTERN_API void lantern_stop_set(lantern_stop* stop, bool stopped)
{
    if (stop != nullptr)
        stop->stopped.store(stopped);
}

LANTERN_API bool lantern_stop_is_set(const lantern_stop* stop)
{
    return stop != nullptr && stop->stopped.load();
}

LANTERN_API lantern_status lantern_client_find_sources(lantern_client* client, lantern_file_sources* file,
    const lantern_app_chunks* chunks, lantern_error* error)
{
    if (client == nullptr || file == nullptr)
        return usage(error, "a NULL argument");
    client->client.find_sources(file->file, chunks == nullptr ? nullptr : as(chunks));
    return ok(error);
}

LANTERN_API lantern_status lantern_client_download_with_sources(lantern_client* client,
    lantern_file_sources* file, lantern_download_state* state, lantern_download_sink* sink,
    const lantern_stop* stop, lantern_error* error)
{
    if (client == nullptr || file == nullptr || state == nullptr || sink == nullptr)
        return usage(error, "a NULL argument");
    return done(
        client->client.download_with_sources(file->file, state->state, *sink->impl, flag_of(stop)), error);
}

LANTERN_API lantern_status lantern_client_read_chunks(lantern_client* client, lantern_file_sources* file,
    size_t first, size_t count, lantern_download_sink* sink, const lantern_stop* stop, lantern_error* error)
{
    if (client == nullptr || file == nullptr || sink == nullptr)
        return usage(error, "a NULL argument");
    return done(client->client.read_chunks(file->file, first, count, *sink->impl, flag_of(stop)), error);
}

} // extern "C"
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
