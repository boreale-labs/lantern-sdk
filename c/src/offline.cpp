// When the server is away (§ 27): the permit a client keeps, a file read from
// whoever may give it, and what a console that shares checks.
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/http_signature.hpp>
#include <lantern/nearby.hpp>
#include <lantern/offline.hpp>

#include "callbacks.hpp"

using namespace lantern_c;

struct lantern_kept_permit
{
    lantern::KeptPermit kept;
    lantern::String account; // NUL-terminated

    explicit lantern_kept_permit(lantern::KeptPermit&& given)
        : kept(std::move(given))
        , account(kept.claims.account(), kept.permit.get_allocator())
    {
    }
};

struct lantern_withdrawn_answer
{
    lantern::WithdrawnAnswer answer;
};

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

// The app's side of a holder behind the C++ interface.
class Home final : public lantern::OfflineHome, public CallbackHolder<lantern_offline_home_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] lantern::WithdrawnAnswer ask_withdrawn() override
    {
        lantern_withdrawn_answer out { lantern::WithdrawnAnswer(lantern::Allocator(resource())) };
        callbacks().ask_withdrawn(callbacks().user, &out);
        return std::move(out.answer);
    }
    void keep(std::string_view kept) override
    {
        const lantern::String copy(kept, lantern::Allocator(resource()));
        callbacks().keep(callbacks().user, view(copy));
    }
};

} // namespace

struct lantern_offline_holder
{
    Home home;
    lantern::SystemClock system;
    lantern::OfflineHolder holder;

    lantern_offline_holder(Resource* resource, const lantern::OfflineHolderOptions& options,
        const lantern_offline_home_callbacks& callbacks, lantern::Clock* clock)
        : home(resource, callbacks)
        , holder(options, home, clock == nullptr ? system : *clock)
    {
    }
};

lantern::OfflineHolder* lantern_c::offline_holder_of(lantern_offline_holder* holder) noexcept
{
    return holder == nullptr ? nullptr : &holder->holder;
}

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
extern "C" {

LANTERN_API lantern_status lantern_kept_permit_read(const char* json, size_t size,
    const lantern_allocator* allocator, lantern_kept_permit** out, lantern_error* error)
{
    if (out == nullptr || (json == nullptr && size != 0))
        return usage(error, "a NULL argument");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    lantern::DecodeOptions options;
    options.memory = resource.get();
    auto kept      = lantern::KeptPermit::read({ json == nullptr ? "" : json, size }, options);
    if (!kept)
        return fail(error, kept.error());
    *out = box_new<lantern_kept_permit>(resource.get(), std::move(*kept));
    return ok(error);
}

LANTERN_API void lantern_kept_permit_free(lantern_kept_permit* kept)
{
    unbox(kept);
}

LANTERN_API lantern_status lantern_kept_permit_write(const lantern_kept_permit* kept,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error)
{
    if (kept == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    lantern::String text { lantern::Allocator(resource.get()) };
    kept->kept.write(text);
    *out = give_string(resource.get(), std::move(text));
    return ok(error);
}

LANTERN_API bool lantern_kept_permit_lists(
    const lantern_kept_permit* kept, const uint8_t sha256[32], int64_t now)
{
    return kept != nullptr && sha256 != nullptr && kept->kept.good(now)
        && kept->kept.lists(digest_of(sha256));
}

LANTERN_API int64_t lantern_kept_permit_ends(const lantern_kept_permit* kept)
{
    return kept == nullptr ? 0 : kept->kept.claims.exp;
}

LANTERN_API lantern_str lantern_kept_permit_account(const lantern_kept_permit* kept)
{
    return kept == nullptr ? empty_str() : view(kept->account);
}

LANTERN_API bool lantern_kept_permit_peers(const lantern_kept_permit* kept)
{
    return kept != nullptr && kept->kept.peers;
}

LANTERN_API bool lantern_kept_permit_server(const lantern_kept_permit* kept, lantern_grant_key* out)
{
    if (kept == nullptr || out == nullptr)
        return false;
    out->uid = kept->kept.uid.c_str();
    std::memcpy(out->key, kept->kept.key.data(), sizeof(out->key));
    return true;
}

LANTERN_API lantern_status lantern_client_permit(lantern_client* client, const lantern_kept_permit* kept,
    const char* platform, const lantern_allocator* allocator, lantern_kept_permit** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto found = client->client.permit(kept == nullptr ? nullptr : &kept->kept, text(platform));
    if (!found)
        return fail(error, found.error());
    if (*found)
    {
        // Copied to the memory asked for: the client's may be freed before it
        lantern::String json { lantern::Allocator(resource.get()) };
        (**found).write(json);
        return lantern_kept_permit_read(json.data(), json.size(), allocator, out, error);
    }
    return ok(error);
}

LANTERN_API bool lantern_offline_erases(const lantern_error* error)
{
    return error != nullptr && error->http_status != 0
        && lantern::without_server(error->http_status, error->code_text) == lantern::WithoutServer::erase;
}

LANTERN_API int64_t lantern_client_server_time(const lantern_client* client)
{
    return client == nullptr ? 0 : client->client.server_time();
}

LANTERN_API lantern_status lantern_nearby_file_create(lantern_source_memory* memory,
    const lantern_download_target* target, const lantern_kept_permit* kept,
    const lantern_peer_endpoint* const* peers, const lantern_peer_identity* const* identities,
    size_t peer_count, int64_t now, const lantern_allocator* allocator, lantern_nearby_file** out,
    lantern_error* error)
{
    return lantern_nearby_file_create_with_links(
        memory, target, kept, peers, identities, peer_count, now, false, allocator, out, error);
}

LANTERN_API lantern_status lantern_nearby_file_create_with_links(lantern_source_memory* memory,
    const lantern_download_target* target, const lantern_kept_permit* kept,
    const lantern_peer_endpoint* const* peers, const lantern_peer_identity* const* identities,
    size_t peer_count, int64_t now, bool links, const lantern_allocator* allocator, lantern_nearby_file** out,
    lantern_error* error)
{
    if (memory == nullptr || target == nullptr || out == nullptr || (peers == nullptr && peer_count != 0))
        return usage(error, "a NULL argument");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    const lantern::Allocator memory_of(resource.get());
    lantern::Vector<lantern::PeerEndpoint> found(memory_of);
    found.reserve(peer_count);
    for (std::size_t i = 0; i < peer_count; ++i)
    {
        if (peers[i] == nullptr)
            return usage(error, "a NULL peer");
        found.push_back(endpoint_of(copy_struct(peers[i]), identities == nullptr ? nullptr : identities[i]));
    }
    *out = box_new<lantern_nearby_file>(resource.get(), memory->memory, target_of(copy_struct(target)),
        kept == nullptr ? nullptr : &kept->kept, found, now, memory_of, links);
    return ok(error);
}

LANTERN_API void lantern_nearby_file_free(lantern_nearby_file* file)
{
    unbox(file);
}

LANTERN_API const lantern_chunk_index* lantern_nearby_file_index(const lantern_nearby_file* file)
{
    return file == nullptr ? nullptr : reinterpret_cast<const lantern_chunk_index*>(file->file.index());
}

LANTERN_API uint64_t lantern_nearby_file_offset_of(const lantern_nearby_file* file, size_t number)
{
    return file == nullptr ? 0 : file->file.offset_of(number);
}

LANTERN_API bool lantern_nearby_file_chunks_of(
    const lantern_nearby_file* file, uint64_t first_byte, uint64_t last_byte, size_t* first, size_t* count)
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

LANTERN_API size_t lantern_nearby_file_left(const lantern_nearby_file* file)
{
    return file == nullptr ? 0 : file->file.left();
}

LANTERN_API bool lantern_nearby_file_away(const lantern_nearby_file* file)
{
    return file != nullptr && file->file.away();
}

LANTERN_API void lantern_nearby_file_read(
    const lantern_nearby_file* file, uint64_t* from_mirrors, uint64_t* from_peers, uint64_t* from_server)
{
    lantern::NearbyFile::Read read;
    if (file != nullptr)
        read = file->file.read();
    if (from_mirrors != nullptr)
        *from_mirrors = read.from_mirrors;
    if (from_peers != nullptr)
        *from_peers = read.from_peers;
    if (from_server != nullptr)
        *from_server = read.from_server;
}

LANTERN_API lantern_status lantern_client_find_index(
    lantern_client* client, lantern_nearby_file* file, const lantern_app_chunks* chunks, lantern_error* error)
{
    if (client == nullptr || file == nullptr)
        return usage(error, "a NULL argument");
    client->client.find_index(file->file, chunks == nullptr ? nullptr : as(chunks));
    return ok(error);
}

LANTERN_API lantern_status lantern_client_download_without_server(lantern_client* client,
    lantern_nearby_file* file, lantern_download_state* state, lantern_download_sink* sink,
    const lantern_stop* stop, lantern_error* error)
{
    if (client == nullptr || file == nullptr || state == nullptr || sink == nullptr)
        return usage(error, "a NULL argument");
    return done(
        client->client.download_without_server(file->file, state->state, *sink->impl, flag_of(stop)), error);
}

LANTERN_API lantern_status lantern_client_read_nearby_chunks(lantern_client* client,
    lantern_nearby_file* file, size_t first, size_t count, lantern_download_sink* sink,
    const lantern_stop* stop, lantern_error* error)
{
    if (client == nullptr || file == nullptr || sink == nullptr)
        return usage(error, "a NULL argument");
    return done(client->client.read_chunks(file->file, first, count, *sink->impl, flag_of(stop)), error);
}

LANTERN_API lantern_status lantern_client_share_card(lantern_client* client, const char* peer,
    const uint8_t spki[32], const lantern_allocator* allocator, lantern_string** out, lantern_error* error)
{
    if (client == nullptr || peer == nullptr || spki == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    const auto card = client->client.share_card(text(peer), digest_of(spki));
    if (!card)
        return fail(error, card.error());
    *out = give_string(resource.get(), std::string_view(*card));
    return ok(error);
}

LANTERN_API lantern_status lantern_client_drop_card(lantern_client* client, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.drop_card(), error);
}

LANTERN_API void lantern_client_ask_withdrawn(lantern_client* client, lantern_withdrawn_answer* answer)
{
    if (client == nullptr || answer == nullptr)
        return;
    const auto found      = client->client.ask_withdrawn();
    answer->answer.status = found.status;
    answer->answer.body   = found.body;
    answer->answer.date   = found.date;
}

LANTERN_API void lantern_withdrawn_answer_set(lantern_withdrawn_answer* answer, uint16_t http_status,
    const char* body, size_t body_size, const char* date)
{
    if (answer == nullptr || http_status == 0)
        return;
    answer->answer.status = http_status;
    answer->answer.body   = body == nullptr ? std::string_view {} : std::string_view(body, body_size);
    answer->answer.date   = lantern::parse_http_date(text(date));
}

LANTERN_API lantern_status lantern_offline_holder_create(const lantern_offline_holder_options* options,
    const lantern_offline_home_callbacks* home, lantern_clock* clock, const lantern_allocator* allocator,
    lantern_offline_holder** out, lantern_error* error)
{
    if (options == nullptr || home == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                                   = nullptr;
    const lantern_offline_holder_options o = copy_struct(options);
    const lantern_offline_home_callbacks c = copy_struct(home);
    if (c.ask_withdrawn == nullptr || c.keep == nullptr)
        return usage(error, "a callback the object needs is NULL");
    if (o.server == nullptr || o.server->uid == nullptr || (o.hosts == nullptr && o.host_count != 0))
        return usage(error, "a holder is of one server (SPEC.md 27.4)");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    lantern::Vector<std::string_view> hosts { lantern::Allocator(resource.get()) };
    for (std::size_t i = 0; i < o.host_count; ++i)
        hosts.push_back(text(o.hosts[i]));
    lantern::OfflineHolderOptions in;
    in.server.uid = text(o.server->uid);
    in.server.key = digest_of(o.server->key);
    if (o.has_spki)
        in.spki = digest_of(o.spki);
    in.account       = text(o.account);
    in.everyone      = o.everyone;
    in.kept          = text(o.kept);
    in.hosts         = hosts;
    in.decode.memory = resource.get();
    *out             = box_new<lantern_offline_holder>(resource.get(), resource.get(), in, c, clock);
    return ok(error);
}

LANTERN_API void lantern_offline_holder_free(lantern_offline_holder* holder)
{
    unbox(holder);
}

LANTERN_API bool lantern_offline_holder_follow(lantern_offline_holder* holder)
{
    return holder != nullptr && holder->holder.follow();
}

LANTERN_API void lantern_offline_holder_set_card(lantern_offline_holder* holder, const char* card)
{
    if (holder != nullptr)
        holder->holder.set_card(text(card));
}

LANTERN_API lantern_status lantern_offline_holder_kept(const lantern_offline_holder* holder,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error)
{
    if (holder == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    *out = give_string(resource.get(), std::string_view(holder->holder.kept()));
    return ok(error);
}

LANTERN_API void lantern_offline_holder_set_enabled(lantern_offline_holder* holder, bool enabled)
{
    if (holder != nullptr)
        holder->holder.set_enabled(enabled);
}

} // extern "C"
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
