// The client: the handshake, pairing, the library, homebrew, cheats, saves,
// requests and the administration API.
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/client.hpp>

#include <lantern/groups.hpp>

#include "callbacks.hpp"

using namespace lantern_c;

namespace
{

lantern::Pairing* as_pairing(lantern_pairing* pairing) noexcept
{
    return &pairing->pairing;
}

const lantern::Pairing* as_pairing(const lantern_pairing* pairing) noexcept
{
    return &pairing->pairing;
}

Resource* resource_of(const lantern_client* client) noexcept
{
    return client->resource.get();
}

// A read the client made, given to the app.
template <class T, class Out>
lantern_status give(lantern_client* client, lantern::Read<T>&& read, Out** out, lantern_error* error)
{
    const lantern_status status = give_read<T>(resource_of(client), std::move(read), out, error);
    if (status >= 0)
        ok(error);
    return status;
}

lantern_status done(const lantern::Result<void>& result, lantern_error* error)
{
    if (!result)
        return fail(error, result.error());
    return ok(error);
}

// Strings of the app's, as the C++ library takes them.
lantern::Vector<std::string_view> views(
    const char* const* items, std::size_t count, lantern::Allocator allocator)
{
    lantern::Vector<std::string_view> out(allocator);
    if (items == nullptr)
        return out;
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i)
        out.push_back(text(items[i]));
    return out;
}

void strings(lantern::Vector<lantern::String>& out, const char* const* items, std::size_t count)
{
    if (items == nullptr)
        return;
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i)
        out.emplace_back(text(items[i]));
}

std::optional<std::uint32_t> page_size(std::uint32_t size) noexcept
{
    return size == 0 ? std::nullopt : std::optional<std::uint32_t>(size);
}

std::optional<lantern::RatingCap> rating_cap(
    const lantern_rating_cap_input* input, lantern::Allocator allocator)
{
    if (input == nullptr)
        return std::nullopt;
    const lantern_rating_cap_input c = copy_struct(input);
    lantern::RatingCap cap(allocator);
    if (c.has_age)
        cap.age = c.age;
    cap.system  = text(c.system);
    cap.rating  = text(c.rating);
    cap.unrated = text(c.unrated);
    return cap;
}

lantern::UploadRequest upload_request(const lantern_upload_request& r, lantern::Allocator allocator)
{
    lantern::UploadRequest out(allocator);
    out.size   = r.size;
    out.sha256 = digest_of(r.sha256);
    out.kind   = text(r.kind);
    out.slot   = text(r.slot);
    if (r.has_game_version_code)
        out.game_version_code = r.game_version_code;
    out.profile = text(r.profile);
    out.note    = text(r.note);
    if (r.encryption_scheme != nullptr || r.encryption_key_id != nullptr)
    {
        out.encryption.emplace(allocator);
        out.encryption->scheme = text(r.encryption_scheme);
        out.encryption->key_id = text(r.encryption_key_id);
    }
    if (r.has_parents)
    {
        out.parents.emplace(allocator);
        // One past the 8 they may be is enough to have them refused
        for (std::size_t i = 0; i < std::min<std::size_t>(r.parent_count, 9); ++i)
            out.parents->emplace_back(r.parents == nullptr ? std::string_view {} : text(r.parents[i]));
    }
    out.sealed = text(r.sealed);
    return out;
}

lantern::CheatWrite cheat_write(const lantern_cheat_write& w, lantern::Allocator allocator)
{
    lantern::CheatWrite out(allocator);
    out.platform = text(w.platform);
    out.title_id = text(w.title_id);
    out.build_id = text(w.build_id);
    out.source   = text(w.source);
    out.note     = text(w.note);
    out.text     = text(w.text);
    return out;
}

lantern::PageQuery page_query(const lantern_page_query* page) noexcept
{
    const lantern_page_query p = copy_struct(page);
    lantern::PageQuery out;
    out.page_size = page_size(p.page_size);
    out.cursor    = text(p.cursor);
    return out;
}

std::optional<lantern::MessageSubject> subject_of(
    const lantern_message_subject_input* input, lantern::Allocator allocator)
{
    if (input == nullptr)
        return std::nullopt;
    const lantern_message_subject_input s = copy_struct(input);
    lantern::MessageSubject out(allocator);
    out.kind     = text(s.kind);
    out.platform = text(s.platform);
    out.title_id = text(s.title_id);
    out.homebrew = text(s.homebrew);
    return out;
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
extern "C" {

LANTERN_API lantern_status lantern_client_create(
    const lantern_client_config* config, lantern_client** out, lantern_error* error)
{
    if (out == nullptr || config == nullptr)
        return usage(error, "a NULL argument");
    *out                          = nullptr;
    const lantern_client_config c = copy_struct(config);
    if (c.transport == nullptr)
        return usage(error, "the configuration has no transport");
    const ScopedResource resource(c.allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    lantern::ClientConfig settings;
    settings.origin          = text(c.origin);
    settings.user_agent      = text(c.user_agent);
    settings.platform        = text(c.platform);
    settings.accept_language = text(c.accept_language);
    settings.decode          = decode_options(c.limits, resource.get());
    if (c.max_error_body != 0)
        settings.max_error_body = c.max_error_body;
    settings.random        = c.random;
    settings.signer        = c.signer;
    settings.clock         = c.clock;
    settings.trust         = c.trust == nullptr ? nullptr : &c.trust->trust;
    settings.deprecations  = c.deprecations;
    settings.system        = text(c.system);
    settings.system_decide = c.system_decide;
    settings.pace          = c.pace == nullptr ? nullptr : &c.pace->watch;
    if (c.longest_wait_s != 0)
        settings.longest_wait = std::chrono::seconds(c.longest_wait_s);
    settings.maintenance = c.maintenance == nullptr ? nullptr : &c.maintenance->shared;
    settings.line        = c.line == nullptr ? nullptr : &c.line->shared;
    settings.plain_http  = c.plain_http;
    auto made            = lantern::Client::create(*c.transport->impl, settings);
    if (!made)
        return fail(error, made.error());
    *out = box_new<lantern_client>(resource.get(), resource.get(), std::move(*made));
    return ok(error);
}

LANTERN_API void lantern_client_free(lantern_client* client)
{
    unbox(client);
}

LANTERN_API lantern_status lantern_client_handshake(
    lantern_client* client, lantern_handshake** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.handshake(), out, error);
}

LANTERN_API const lantern_handshake* lantern_client_server(const lantern_client* client)
{
    return client == nullptr ? nullptr : wrap(client->client.server());
}

LANTERN_API lantern_status lantern_client_maintenance(
    const lantern_client* client, lantern_maintenance** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out      = nullptr;
    auto said = client->client.maintenance();
    ok(error);
    if (!said)
        return LANTERN_ABSENT;
    *out = wrap_mutable(box_new<lantern::Maintenance>(client->resource.get(), std::move(*said)));
    return LANTERN_OK;
}

LANTERN_API bool lantern_client_handshake_due(const lantern_client* client, uint64_t* milliseconds)
{
    if (client == nullptr)
        return false;
    const auto due = client->client.handshake_due();
    if (due && milliseconds != nullptr)
        *milliseconds = static_cast<std::uint64_t>(due->count());
    return due.has_value();
}

LANTERN_API lantern_status lantern_client_queue_place(
    lantern_client* client, lantern_queue_place** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.queue_place(), out, error);
}

LANTERN_API lantern_status lantern_client_use_queue_pass(
    lantern_client* client, lantern_queue_place** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.use_queue_pass(), out, error);
}

LANTERN_API lantern_status lantern_client_leave_queue(lantern_client* client, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "a NULL argument");
    return done(client->client.leave_queue(), error);
}

LANTERN_API lantern_status lantern_client_group_exchange(lantern_client* client, const char* homebrew,
    const lantern_sealed_group_document* documents, size_t count, const char* since,
    lantern_group_exchange** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr || (documents == nullptr && count != 0))
        return usage(error, "a NULL argument");
    *out = nullptr;
    if (count > lantern::group_names_limit)
        return usage(error, "an exchange sends 16 documents at most");
    const lantern::Allocator memory(resource_of(client));
    lantern::Vector<lantern::SealedGroupDocument> sent(memory);
    sent.reserve(count);
    for (const lantern_sealed_group_document& document : std::span(documents, count))
    {
        if (document.sealed == nullptr || document.size > lantern::group_sealed_limit)
            return usage(error, "not a sealed document of a group");
        lantern::SealedGroupDocument& one = sent.emplace_back();
        one.name.assign(text(document.name));
        one.seq          = document.seq;
        const auto bytes = std::as_bytes(std::span(document.sealed, document.size));
        one.sealed.assign(bytes.begin(), bytes.end());
    }
    return give(client, client->client.group_exchange(text(homebrew), sent, text(since)), out, error);
}

LANTERN_API lantern_status lantern_client_group_leave(
    lantern_client* client, const char* homebrew, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "a NULL argument");
    return done(client->client.group_leave(text(homebrew)), error);
}

LANTERN_API lantern_status lantern_client_group_erase(
    lantern_client* client, const char* homebrew, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "a NULL argument");
    return done(client->client.group_erase(text(homebrew)), error);
}

LANTERN_API bool lantern_client_groups_open(const lantern_client* client)
{
    return client != nullptr && client->client.groups_open();
}

LANTERN_API uint64_t lantern_client_offers(const lantern_client* client, lantern_family family)
{
    if (client == nullptr || family < LANTERN_FAMILY_LIBRARY || family > LANTERN_FAMILY_GROUPS)
        return 0;
    return client->client.offers(static_cast<lantern::Family>(family));
}

LANTERN_API lantern_status lantern_client_server_icon(
    lantern_client* client, lantern_string** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out            = nullptr;
    const auto icon = client->client.server_icon();
    ok(error);
    if (!icon)
        return LANTERN_ABSENT;
    *out = give_string(
        resource_of(client), std::string_view(reinterpret_cast<const char*>(icon->data()), icon->size()));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_client_set_bearer_token(
    lantern_client* client, const char* token, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.set_bearer_token(text(token)), error);
}

LANTERN_API lantern_status lantern_client_set_credentials(
    lantern_client* client, const char* token, const lantern_device_key* key, lantern_error* error)
{
    if (client == nullptr || key == nullptr)
        return usage(error, "a NULL argument");
    return done(
        client->client.set_credentials(text(token), *reinterpret_cast<const lantern::DeviceKey*>(key)),
        error);
}

LANTERN_API void lantern_client_clear_token(lantern_client* client)
{
    if (client != nullptr)
        client->client.clear_bearer_token();
}

LANTERN_API bool lantern_client_has_token(const lantern_client* client)
{
    return client != nullptr && client->client.has_token();
}

LANTERN_API const lantern_device_key* lantern_client_device_key(const lantern_client* client)
{
    if (client == nullptr)
        return nullptr;
    return reinterpret_cast<const lantern_device_key*>(client->client.device_key());
}

LANTERN_API int64_t lantern_client_clock_offset(const lantern_client* client)
{
    return client == nullptr ? 0 : client->client.clock_offset();
}

LANTERN_API lantern_status lantern_client_sign_in(
    lantern_client* client, lantern_credential_store* store, bool* signed_in, lantern_error* error)
{
    if (client == nullptr || store == nullptr || signed_in == nullptr)
        return usage(error, "a NULL argument");
    *signed_in      = false;
    const auto done = client->client.sign_in(*store);
    if (!done)
        return fail(error, done.error());
    *signed_in = *done;
    return ok(error);
}

LANTERN_API lantern_status lantern_client_forget(
    lantern_client* client, lantern_credential_store* store, lantern_error* error)
{
    if (client == nullptr || store == nullptr)
        return usage(error, "a NULL argument");
    return done(client->client.forget(*store), error);
}

LANTERN_API lantern_status lantern_client_start_pairing(lantern_client* client,
    const lantern_pairing_options* options, lantern_pairing** out, lantern_error* error)
{
    if (client == nullptr || options == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                            = nullptr;
    const lantern_pairing_options o = copy_struct(options);
    const lantern::Allocator allocator(resource_of(client));
    const auto scopes = views(o.scopes, o.scope_count, allocator);
    lantern::PairingOptions settings;
    settings.device                             = text(o.device);
    settings.scopes                             = scopes;
    settings.invitation                         = text(o.invitation);
    settings.bind_key                           = !o.bearer_only;
    const std::optional<lantern::ClientApp> app = client_app_of(o.app, allocator);
    settings.app                                = app ? &*app : nullptr;
    settings.store                              = o.store;
    if (o.agreed != nullptr)
    {
        const auto sections = sections_of(o.agreed->sections);
        const auto uses     = uses_of(o.agreed->uses);
        if (!sections || !uses)
            return usage(error, "agreed: a section or a use that is not one of LANTERN_TELEMETRY_*");
        settings.agreed = lantern::TelemetryChoices { *sections, *uses };
    }
    if (o.agreed_services != 0)
    {
        const auto services = services_of(o.agreed_services);
        if (!services)
            return usage(error, "agreed_services: a bit that is not one of LANTERN_SERVICE_*");
        settings.agreed_services = *services;
    }
    auto pairing = client->client.start_pairing(settings);
    if (!pairing)
        return fail(error, pairing.error());
    *out = box_new<lantern_pairing>(resource_of(client), std::move(*pairing));
    return ok(error);
}

LANTERN_API void lantern_pairing_free(lantern_pairing* pairing)
{
    unbox(pairing);
}

LANTERN_API const lantern_pairing_code* lantern_pairing_get_code(const lantern_pairing* pairing)
{
    return pairing == nullptr ? nullptr : wrap(&as_pairing(pairing)->code);
}

LANTERN_API uint32_t lantern_pairing_get_wait(const lantern_pairing* pairing)
{
    return pairing == nullptr ? 0 : as_pairing(pairing)->wait;
}

LANTERN_API lantern_str lantern_pairing_get_fingerprint(const lantern_pairing* pairing)
{
    if (pairing == nullptr || !as_pairing(pairing)->spki)
        return empty_str();
    return { pairing->fingerprint.data(), std::strlen(pairing->fingerprint.data()) };
}

LANTERN_API bool lantern_pairing_get_spki(const lantern_pairing* pairing, uint8_t out[32])
{
    if (pairing == nullptr || out == nullptr)
        return false;
    const std::optional<lantern::Digest>& spki = as_pairing(pairing)->spki;
    if (!spki)
        return false;
    copy_digest(*spki, out);
    return true;
}

LANTERN_API const lantern_device_key* lantern_pairing_get_key(const lantern_pairing* pairing)
{
    if (pairing == nullptr)
        return nullptr;
    const std::optional<lantern::DeviceKey>& key = as_pairing(pairing)->key;
    return key ? reinterpret_cast<const lantern_device_key*>(&*key) : nullptr;
}

LANTERN_API lantern_status lantern_client_poll_pairing(lantern_client* client, lantern_pairing* pairing,
    lantern_credential_store* store, lantern_poll_state* state, lantern_error* error)
{
    if (client == nullptr || pairing == nullptr || state == nullptr)
        return usage(error, "a NULL argument");
    const auto polled = client->client.poll_pairing(*as_pairing(pairing), store);
    if (!polled)
        return fail(error, polled.error());
    *state = *polled == lantern::PollState::paired ? LANTERN_POLL_PAIRED : LANTERN_POLL_WAITING;
    return ok(error);
}

LANTERN_API lantern_status lantern_client_apps(
    lantern_client* client, const lantern_apps_query* query, lantern_apps_page** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                       = nullptr;
    const lantern_apps_query q = copy_struct(query);
    lantern::AppsQuery settings;
    settings.platform  = text(q.platform);
    settings.type      = text(q.type);
    settings.title_id  = text(q.title_id);
    settings.q         = text(q.q);
    settings.format    = text(q.format);
    settings.sort      = text(q.sort);
    settings.page_size = page_size(q.page_size);
    settings.cursor    = text(q.cursor);
    return give(client, client->client.apps(settings), out, error);
}

LANTERN_API lantern_status lantern_client_missing(lantern_client* client,
    const lantern_missing_request* request, const char* cursor, const char* platform, lantern_apps_page** out,
    lantern_error* error)
{
    if (client == nullptr || request == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                            = nullptr;
    const lantern_missing_request r = copy_struct(request);
    if ((r.installed == nullptr && r.installed_count != 0) || (r.want == nullptr && r.want_count != 0)
        || (r.formats == nullptr && r.formats_count != 0)
        || (r.satisfies == nullptr && r.satisfies_count != 0))
        return usage(error, "a NULL array with items");
    lantern::MissingRequest settings(lantern::Allocator(resource_of(client)));
    fill_missing_request(settings, r);
    return give(client, client->client.missing(settings, text(cursor), text(platform)), out, error);
}

LANTERN_API lantern_status lantern_client_changes(
    lantern_client* client, const char* since, lantern_changes** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.changes(text(since)), out, error);
}

LANTERN_API lantern_status lantern_client_sections(
    lantern_client* client, lantern_sections** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.sections(), out, error);
}

LANTERN_API lantern_status lantern_client_title(
    lantern_client* client, const char* title_id, lantern_title** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.title(text(title_id)), out, error);
}

LANTERN_API lantern_status lantern_client_titles(
    lantern_client* client, const char* const* ids, size_t count, lantern_titles** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr || (ids == nullptr && count != 0))
        return usage(error, "a NULL argument");
    *out              = nullptr;
    const auto listed = views(ids, count, lantern::Allocator(resource_of(client)));
    return give(client, client->client.titles(listed), out, error);
}

LANTERN_API lantern_status lantern_client_title_changes(
    lantern_client* client, const char* since, lantern_title_changes** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.title_changes(text(since)), out, error);
}

LANTERN_API lantern_status lantern_client_download(lantern_client* client,
    const lantern_download_target* target, lantern_download_state* state, lantern_download_sink* sink,
    lantern_error* error)
{
    if (client == nullptr || target == nullptr || state == nullptr || sink == nullptr)
        return usage(error, "a NULL argument");
    return done(client->client.download(target_of(copy_struct(target)), state->state, *sink->impl), error);
}

LANTERN_API lantern_status lantern_client_homebrew(lantern_client* client,
    const lantern_homebrew_query* query, lantern_homebrew_page** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                           = nullptr;
    const lantern_homebrew_query q = copy_struct(query);
    lantern::HomebrewQuery settings;
    settings.platform  = text(q.platform);
    settings.q         = text(q.q);
    settings.kind      = text(q.kind);
    settings.genre     = text(q.genre);
    settings.page_size = page_size(q.page_size);
    settings.cursor    = text(q.cursor);
    return give(client, client->client.homebrew(settings), out, error);
}

LANTERN_API lantern_status lantern_client_homebrew_entry(
    lantern_client* client, const char* id, lantern_homebrew** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.homebrew_entry(text(id)), out, error);
}

LANTERN_API lantern_status lantern_client_homebrew_updates(lantern_client* client,
    const lantern_homebrew_updates_request* request, const char* cursor, const char* platform,
    lantern_homebrew_page** out, lantern_error* error)
{
    if (client == nullptr || request == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                                     = nullptr;
    const lantern_homebrew_updates_request r = copy_struct(request);
    if (r.installed == nullptr && r.installed_count != 0)
        return usage(error, "a NULL array with items");
    lantern::HomebrewUpdatesRequest settings(lantern::Allocator(resource_of(client)));
    settings.installed.reserve(r.installed_count);
    for (std::size_t i = 0; i < r.installed_count; ++i)
    {
        settings.installed.emplace_back();
        settings.installed.back().id    = text(r.installed[i].id);
        settings.installed.back().build = r.installed[i].build;
    }
    return give(client, client->client.homebrew_updates(settings, text(cursor), text(platform)), out, error);
}

LANTERN_API lantern_status lantern_client_cheats(
    lantern_client* client, const lantern_cheats_query* query, lantern_cheat_sets** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                         = nullptr;
    const lantern_cheats_query q = copy_struct(query);
    lantern::CheatsQuery settings;
    settings.platform = text(q.platform);
    settings.title_id = text(q.title_id);
    settings.build_id = text(q.build_id);
    return give(client, client->client.cheats(settings), out, error);
}

LANTERN_API lantern_status lantern_client_cheat_text(
    lantern_client* client, const lantern_cheat_set* set, lantern_string** out, lantern_error* error)
{
    if (client == nullptr || set == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out      = nullptr;
    auto read = client->client.cheat_text(*as(set));
    if (!read)
        return fail(error, read.error());
    *out = give_string(resource_of(client), std::move(*read));
    return ok(error);
}

LANTERN_API lantern_status lantern_client_create_cheat_set(
    lantern_client* client, const lantern_cheat_write* set, lantern_cheat_set** out, lantern_error* error)
{
    if (client == nullptr || set == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                            = nullptr;
    const lantern::CheatWrite write = cheat_write(copy_struct(set), lantern::Allocator(resource_of(client)));
    return give(client, client->client.create_cheat_set(write), out, error);
}

LANTERN_API lantern_status lantern_client_replace_cheat_set(
    lantern_client* client, const char* id, const lantern_cheat_write* set, lantern_error* error)
{
    if (client == nullptr || set == nullptr)
        return usage(error, "a NULL argument");
    const lantern::CheatWrite write = cheat_write(copy_struct(set), lantern::Allocator(resource_of(client)));
    return done(client->client.replace_cheat_set(text(id), write), error);
}

LANTERN_API lantern_status lantern_client_delete_cheat_set(
    lantern_client* client, const char* id, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.delete_cheat_set(text(id)), error);
}

LANTERN_API lantern_status lantern_client_saves(lantern_client* client, const char* title_id,
    const char* platform, lantern_saves** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.saves(text(title_id), text(platform)), out, error);
}

LANTERN_API lantern_status lantern_client_download_save(lantern_client* client, const lantern_save* save,
    lantern_download_state* state, lantern_download_sink* sink, lantern_error* error)
{
    if (client == nullptr || save == nullptr || state == nullptr || sink == nullptr)
        return usage(error, "a NULL argument");
    return done(client->client.download_save(*as(save), state->state, *sink->impl), error);
}

LANTERN_API lantern_status lantern_client_delete_save(
    lantern_client* client, const lantern_save* save, lantern_error* error)
{
    if (client == nullptr || save == nullptr)
        return usage(error, "a NULL argument");
    return done(client->client.delete_save(*as(save)), error);
}

LANTERN_API lantern_status lantern_client_upload_save(lantern_client* client, const char* title_id,
    const uint8_t* archive, size_t size, const lantern_save_info* info, lantern_save** out,
    lantern_error* error)
{
    if (client == nullptr || out == nullptr || (archive == nullptr && size != 0))
        return usage(error, "a NULL argument");
    *out                      = nullptr;
    const lantern_save_info i = copy_struct(info);
    lantern::SaveInfo settings;
    settings.platform = text(i.platform);
    settings.kind     = text(i.kind);
    settings.slot     = text(i.slot);
    if (i.has_game_version_code)
        settings.game_version_code = i.game_version_code;
    settings.profile           = text(i.profile);
    settings.note              = text(i.note);
    settings.encryption_key_id = text(i.encryption_key_id);
    std::array<std::string_view, 9> parents {};
    if (i.has_parents)
    {
        const std::size_t count = std::min(i.parent_count, parents.size());
        for (std::size_t at = 0; i.parents != nullptr && at < count; ++at)
            parents[at] = text(i.parents[at]);
        settings.parents = std::span<const std::string_view>(parents).first(count);
    }
    settings.sealed = text(i.sealed);
    return give(client,
        client->client.upload_save(
            text(title_id), std::as_bytes(std::span(archive, archive == nullptr ? 0 : size)), settings),
        out, error);
}

LANTERN_API lantern_status lantern_client_open_upload(lantern_client* client, const char* title_id,
    const lantern_upload_request* request, const char* platform, lantern_upload_session** out,
    lantern_error* error)
{
    if (client == nullptr || request == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    const lantern::UploadRequest settings
        = upload_request(copy_struct(request), lantern::Allocator(resource_of(client)));
    return give(client, client->client.open_upload(text(title_id), settings, text(platform)), out, error);
}

LANTERN_API lantern_status lantern_client_upload_offset(
    lantern_client* client, const char* upload, uint64_t* offset, lantern_error* error)
{
    if (client == nullptr || offset == nullptr)
        return usage(error, "a NULL argument");
    const auto read = client->client.upload_offset(text(upload));
    if (!read)
        return fail(error, read.error());
    *offset = *read;
    return ok(error);
}

LANTERN_API lantern_status lantern_client_upload_chunk(lantern_client* client, const char* upload,
    uint64_t offset, const uint8_t* chunk, size_t size, uint64_t* new_offset, lantern_save** save,
    lantern_error* error)
{
    if (client == nullptr || new_offset == nullptr || save == nullptr || (chunk == nullptr && size != 0))
        return usage(error, "a NULL argument");
    *save     = nullptr;
    auto sent = client->client.upload_chunk(
        text(upload), offset, std::as_bytes(std::span(chunk, chunk == nullptr ? 0 : size)));
    if (!sent)
        return fail(error, sent.error());
    *new_offset = sent->offset;
    if (sent->save)
        *save = wrap_mutable(box_new<lantern::Save>(resource_of(client), std::move(*sent->save)));
    return ok(error);
}

LANTERN_API lantern_status lantern_client_abandon_upload(
    lantern_client* client, const char* upload, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.abandon_upload(text(upload)), error);
}

LANTERN_API lantern_status lantern_client_upload_resumable(lantern_client* client, const char* title_id,
    const lantern_upload_request* request, lantern_upload_source* source, lantern_upload_progress* progress,
    size_t max_chunk, const char* platform, lantern_save** out, lantern_error* error)
{
    if (client == nullptr || request == nullptr || source == nullptr || progress == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    const lantern::UploadRequest settings
        = upload_request(copy_struct(request), lantern::Allocator(resource_of(client)));
    return give(client,
        client->client.upload_resumable(text(title_id), settings, *source->impl, progress->progress,
            max_chunk == 0 ? std::size_t { 1024 } * 1024 : max_chunk, text(platform)),
        out, error);
}

LANTERN_API lantern_status lantern_client_app_backups(lantern_client* client,
    const lantern_app_backups_query* query, lantern_app_backups** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                              = nullptr;
    const lantern_app_backups_query q = copy_struct(query);
    lantern::AppBackupsQuery asked;
    asked.homebrew = text(q.homebrew);
    asked.platform = text(q.platform);
    asked.cursor   = text(q.cursor);
    if (q.page_size != 0)
        asked.page_size = q.page_size;
    return give(client, client->client.app_backups(asked), out, error);
}

LANTERN_API bool lantern_client_app_backups_open(const lantern_client* client)
{
    return client != nullptr && client->client.app_backups_open();
}

LANTERN_API bool lantern_client_saves_open(const lantern_client* client)
{
    return client != nullptr && client->client.saves_open();
}

LANTERN_API lantern_status lantern_client_send_app_backup(lantern_client* client, const char* homebrew,
    lantern_upload_source* sealed, uint64_t size, const char* platform, lantern_app_backup** out,
    lantern_error* error)
{
    if (client == nullptr || sealed == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.send_app_backup(text(homebrew), *sealed->impl, size, text(platform)),
        out, error);
}

LANTERN_API lantern_app_backup_parts lantern_client_app_backup_parts(const lantern_client* client)
{
    return client == nullptr ? LANTERN_APP_BACKUP_PARTS_NONE
                             : static_cast<lantern_app_backup_parts>(client->client.app_backup_parts());
}

LANTERN_API lantern_status lantern_client_send_app_backup_told(lantern_client* client, const char* homebrew,
    lantern_upload_source* sealed, uint64_t size, const char* platform, const lantern_app_backup_told* told,
    lantern_app_backup** out, lantern_error* error)
{
    if (client == nullptr || sealed == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                            = nullptr;
    const lantern_app_backup_told t = copy_struct(told);
    std::array<std::string_view, lantern::detail::max_app_parts> parts {};
    if (t.part_count > parts.size() || (t.parts == nullptr && t.part_count != 0))
        return usage(error, "parts are 1 to 32 ids");
    for (std::size_t i = 0; i < t.part_count; ++i)
        parts[i] = text(t.parts[i]);
    lantern::AppBackupTold said;
    said.parts       = std::span(parts).first(t.part_count);
    said.app_version = text(t.app_version);
    return give(client,
        client->client.send_app_backup(text(homebrew), *sealed->impl, size, text(platform), said), out,
        error);
}

LANTERN_API lantern_status lantern_client_app_backup_reader(lantern_client* client, const char* homebrew,
    const lantern_app_backup* backup, const lantern_save_key* key, lantern_app_backup_reader** out,
    lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (client == nullptr || homebrew == nullptr || backup == nullptr || key == nullptr)
        return usage(error, "a NULL argument");
    auto made = client->client.app_backup_reader(
        text(homebrew), *as(backup), *reinterpret_cast<const lantern::SaveKey*>(key));
    if (!made)
        return fail(error, made.error());
    *out = box_new<lantern_app_backup_reader>(
        resource_of(client), lantern_app_backup_reader { std::move(*made) });
    return ok(error);
}

LANTERN_API uint64_t lantern_app_backup_reader_size(const lantern_app_backup_reader* reader)
{
    return reader == nullptr ? 0 : reader->reader.size();
}

LANTERN_API lantern_status lantern_app_backup_reader_read(lantern_app_backup_reader* reader, uint64_t offset,
    uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    if (reader == nullptr || read == nullptr || (out == nullptr && size != 0))
        return usage(error, "a NULL argument");
    *read = 0;
    const auto got
        = reader->reader.read(offset, std::as_writable_bytes(std::span(out, out == nullptr ? 0 : size)));
    if (!got)
        return fail(error, got.error());
    *read = *got;
    return ok(error);
}

LANTERN_API void lantern_app_backup_reader_free(lantern_app_backup_reader* reader)
{
    unbox(reader);
}

LANTERN_API lantern_status lantern_client_open_app_backup(lantern_client* client, const char* homebrew,
    const lantern_app_backup* backup, const lantern_save_key* key, lantern_download_sink* out,
    lantern_error* error)
{
    if (client == nullptr || homebrew == nullptr || backup == nullptr || key == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    return done(client->client.open_app_backup(
                    text(homebrew), *as(backup), *reinterpret_cast<const lantern::SaveKey*>(key), *out->impl),
        error);
}

LANTERN_API lantern_status lantern_client_delete_app_backup(
    lantern_client* client, const lantern_app_backup* backup, lantern_error* error)
{
    if (client == nullptr || backup == nullptr)
        return usage(error, "a NULL argument");
    return done(client->client.delete_app_backup(*as(backup)), error);
}

LANTERN_API lantern_status lantern_client_delete_app_backups(
    lantern_client* client, const char* homebrew, const char* platform, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.delete_app_backups(text(homebrew), text(platform)), error);
}

LANTERN_API lantern_status lantern_client_requests(
    lantern_client* client, const char* platform, lantern_title_requests** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.requests(text(platform)), out, error);
}

LANTERN_API lantern_status lantern_client_request_title(lantern_client* client,
    const lantern_request_create* request, lantern_title_request** out, lantern_error* error)
{
    if (client == nullptr || request == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                           = nullptr;
    const lantern_request_create r = copy_struct(request);
    lantern::RequestCreate settings(lantern::Allocator(resource_of(client)));
    settings.platform = text(r.platform);
    settings.title_id = text(r.title_id);
    return give(client, client->client.request_title(settings), out, error);
}

LANTERN_API lantern_status lantern_client_withdraw_request(
    lantern_client* client, const char* id, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.withdraw_request(text(id)), error);
}

LANTERN_API lantern_status lantern_client_admin_users(
    lantern_client* client, const lantern_page_query* page, lantern_admin_users** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.admin_users(page_query(page)), out, error);
}

LANTERN_API lantern_status lantern_client_admin_create_user(lantern_client* client,
    const lantern_admin_user_create* user, lantern_admin_user** out, lantern_error* error)
{
    if (client == nullptr || user == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                              = nullptr;
    const lantern_admin_user_create u = copy_struct(user);
    lantern::AdminUserCreate settings(lantern::Allocator(resource_of(client)));
    settings.name = text(u.name);
    strings(settings.scopes, u.scopes, u.scope_count);
    settings.state = text(u.state);
    return give(client, client->client.admin_create_user(settings), out, error);
}

LANTERN_API lantern_status lantern_client_admin_update_user(lantern_client* client, const char* name,
    const lantern_admin_user_update* change, lantern_admin_user** out, lantern_error* error)
{
    if (client == nullptr || change == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                              = nullptr;
    const lantern_admin_user_update u = copy_struct(change);
    lantern::AdminUserUpdate settings(lantern::Allocator(resource_of(client)));
    settings.state = text(u.state);
    if (u.scopes != nullptr)
    {
        settings.scopes.emplace(lantern::Allocator(resource_of(client)));
        strings(*settings.scopes, u.scopes, u.scope_count);
    }
    return give(client, client->client.admin_update_user(text(name), settings), out, error);
}

LANTERN_API lantern_status lantern_client_admin_devices(lantern_client* client, const char* user,
    const lantern_page_query* page, lantern_admin_devices** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.admin_devices(text(user), page_query(page)), out, error);
}

LANTERN_API lantern_status lantern_client_admin_revoke_device(
    lantern_client* client, const char* id, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.admin_revoke_device(text(id)), error);
}

LANTERN_API lantern_status lantern_client_admin_pairings(lantern_client* client,
    const lantern_page_query* page, lantern_admin_pairings** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.admin_pairings(page_query(page)), out, error);
}

LANTERN_API lantern_status lantern_client_admin_decide_pairing(lantern_client* client, const char* id,
    const lantern_admin_pairing_decision* decision, lantern_error* error)
{
    if (client == nullptr || decision == nullptr)
        return usage(error, "a NULL argument");
    const lantern_admin_pairing_decision d = copy_struct(decision);
    const lantern::Allocator allocator(resource_of(client));
    lantern::AdminPairingDecision settings(allocator);
    settings.decision = text(d.decision);
    settings.user     = text(d.user);
    strings(settings.scopes, d.scopes, d.scope_count);
    settings.rating_cap = rating_cap(d.rating_cap, allocator);
    return done(client->client.admin_decide_pairing(text(id), settings), error);
}

LANTERN_API lantern_status lantern_client_admin_requests(lantern_client* client, const char* status,
    const char* user, const char* platform, const lantern_page_query* page, lantern_admin_requests** out,
    lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client,
        client->client.admin_requests(text(status), text(user), text(platform), page_query(page)), out,
        error);
}

LANTERN_API lantern_status lantern_client_admin_decide_request(lantern_client* client, const char* id,
    const lantern_admin_request_decision* decision, lantern_title_request** out, lantern_error* error)
{
    if (client == nullptr || decision == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                                   = nullptr;
    const lantern_admin_request_decision d = copy_struct(decision);
    const lantern::Allocator allocator(resource_of(client));
    lantern::AdminRequestDecision settings(allocator);
    settings.decision = text(d.decision);
    settings.reason   = text(d.reason);
    return give(client, client->client.admin_decide_request(text(id), settings), out, error);
}

LANTERN_API lantern_status lantern_client_admin_invitations(
    lantern_client* client, const lantern_page_query* page, lantern_invitations** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.admin_invitations(page_query(page)), out, error);
}

LANTERN_API lantern_status lantern_client_admin_create_invitation(lantern_client* client,
    const lantern_invitation_create* invitation, lantern_invitation** out, lantern_error* error)
{
    if (client == nullptr || invitation == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                              = nullptr;
    const lantern_invitation_create i = copy_struct(invitation);
    const lantern::Allocator allocator(resource_of(client));
    lantern::InvitationCreate settings(allocator);
    settings.user = text(i.user);
    strings(settings.scopes, i.scopes, i.scope_count);
    settings.expires    = text(i.expires);
    settings.devices    = i.devices;
    settings.rating_cap = rating_cap(i.rating_cap, allocator);
    settings.note       = text(i.note);
    return give(client, client->client.admin_create_invitation(settings), out, error);
}

LANTERN_API lantern_status lantern_client_admin_revoke_invitation(
    lantern_client* client, const char* id, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.admin_revoke_invitation(text(id)), error);
}

LANTERN_API lantern_status lantern_client_admin_delete_user(
    lantern_client* client, const char* name, const char* confirm, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.admin_delete_user(text(name), text(confirm)), error);
}

LANTERN_API lantern_status lantern_client_account(
    lantern_client* client, lantern_account_details** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.account(), out, error);
}

LANTERN_API lantern_status lantern_client_account_devices(lantern_client* client,
    const lantern_page_query* page, lantern_account_devices** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.account_devices(page_query(page)), out, error);
}

LANTERN_API lantern_status lantern_client_update_current_device(lantern_client* client,
    const lantern_account_device_update* change, lantern_account_device** out, lantern_error* error)
{
    if (client == nullptr || change == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                                  = nullptr;
    const lantern_account_device_update c = copy_struct(change);
    const lantern::Allocator allocator(resource_of(client));
    lantern::AccountDeviceUpdate settings(allocator);
    settings.device = text(c.device);
    settings.app    = client_app_of(c.app, allocator);
    return give(client, client->client.update_current_device(settings), out, error);
}

LANTERN_API lantern_status lantern_client_sign_out(
    lantern_client* client, lantern_credential_store* store, bool* revoked, lantern_error* error)
{
    if (client == nullptr || revoked == nullptr)
        return usage(error, "a NULL argument");
    *revoked              = false;
    const auto signed_out = client->client.sign_out(store);
    if (!signed_out)
        return fail(error, signed_out.error());
    *revoked = *signed_out;
    return ok(error);
}

LANTERN_API lantern_status lantern_client_account_activity(lantern_client* client,
    const lantern_page_query* page, lantern_account_activity** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.account_activity(page_query(page)), out, error);
}

LANTERN_API lantern_status lantern_client_erase_activity(lantern_client* client, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.erase_activity(), error);
}

LANTERN_API bool lantern_is_activity_kind(const char* kind)
{
    return lantern::is_activity_kind(text(kind));
}

LANTERN_API lantern_status lantern_client_messages(
    lantern_client* client, const lantern_page_query* page, lantern_messages** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.messages(page_query(page)), out, error);
}

LANTERN_API lantern_status lantern_client_new_client_id(
    lantern_client* client, char out[LANTERN_CLIENT_ID_SIZE], lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    out[0]        = '\0';
    const auto id = client->client.new_client_id();
    if (!id)
        return fail(error, id.error());
    copy_text(*id, out, LANTERN_CLIENT_ID_SIZE);
    return ok(error);
}

LANTERN_API bool lantern_is_client_id(const char* value)
{
    return lantern::is_client_id(text(value));
}

LANTERN_API bool lantern_is_message_text(const char* value)
{
    return lantern::is_message_text(text(value));
}

LANTERN_API lantern_status lantern_client_send_message(lantern_client* client,
    const lantern_message_create* message, lantern_message** out, lantern_error* error)
{
    if (client == nullptr || message == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                           = nullptr;
    const lantern_message_create m = copy_struct(message);
    const lantern::Allocator allocator(resource_of(client));
    lantern::MessageCreate settings(allocator);
    settings.client_id = text(m.client_id);
    settings.body      = text(m.body);
    settings.language  = text(m.language);
    settings.reply_to  = text(m.reply_to);
    settings.subject   = subject_of(m.subject, allocator);
    return give(client, client->client.send_message(settings), out, error);
}

LANTERN_API lantern_status lantern_client_mark_messages_read(
    lantern_client* client, const char* up_to, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.mark_messages_read(text(up_to)), error);
}

LANTERN_API lantern_status lantern_client_remove_message(
    lantern_client* client, const char* id, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.remove_message(text(id)), error);
}

LANTERN_API lantern_status lantern_client_admin_messages(lantern_client* client, const char* user,
    const lantern_page_query* page, lantern_admin_messages** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.admin_messages(text(user), page_query(page)), out, error);
}

LANTERN_API lantern_status lantern_client_send_admin_message(lantern_client* client,
    const lantern_admin_message_create* message, lantern_message** out, lantern_error* error)
{
    if (client == nullptr || message == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out                                 = nullptr;
    const lantern_admin_message_create m = copy_struct(message);
    const lantern::Allocator allocator(resource_of(client));
    lantern::AdminMessageCreate settings(allocator);
    settings.client_id = text(m.client_id);
    settings.body      = text(m.body);
    settings.language  = text(m.language);
    settings.reply_to  = text(m.reply_to);
    settings.subject   = subject_of(m.subject, allocator);
    settings.user      = text(m.user);
    if (m.everyone)
        settings.everyone = true;
    settings.level   = text(m.level);
    settings.expires = text(m.expires);
    settings.author  = text(m.author);
    if (m.content != nullptr)
    {
        settings.display = m.content->display;
        settings.rich    = m.content->rich;
        settings.actions = m.content->actions;
        if (m.content->image)
            settings.image.emplace(allocator).sha256 = *m.content->image;
        if (m.body == nullptr)
            settings.body = m.content->text;
    }
    return give(client, client->client.send_admin_message(settings), out, error);
}

LANTERN_API lantern_status lantern_client_plan_telemetry(lantern_client* client,
    const lantern_telemetry_agreement* agreed, lantern_telemetry_plan** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    const auto plan
        = client->client.plan_telemetry(agreed != nullptr ? agreed->agreed : lantern::TelemetryAgreement {});
    if (!plan)
        return fail(error, plan.error());
    *out = box_new<lantern_telemetry_plan>(resource_of(client), lantern_telemetry_plan { *plan });
    return ok(error);
}

LANTERN_API lantern_status lantern_client_send_telemetry(lantern_client* client, const char* console,
    const char* homebrew, const lantern_telemetry* document, const lantern_telemetry_agreement* agreed,
    const char* platform, lantern_telemetry_entry** out, lantern_error* error)
{
    if (client == nullptr || document == nullptr || agreed == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client,
        client->client.send_telemetry(
            text(console), text(homebrew), *as(document), agreed->agreed, text(platform)),
        out, error);
}

LANTERN_API lantern_status lantern_client_telemetry(lantern_client* client, const lantern_page_query* page,
    lantern_telemetry_entries** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.telemetry(page_query(page)), out, error);
}

LANTERN_API lantern_status lantern_client_telemetry_entry(lantern_client* client, const char* console,
    const char* homebrew, lantern_telemetry_entry** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.telemetry_entry(text(console), text(homebrew)), out, error);
}

LANTERN_API lantern_status lantern_client_stop_telemetry(
    lantern_client* client, const char* console, const char* homebrew, const char* word, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    if (word == nullptr)
        return done(client->client.stop_telemetry(text(console), text(homebrew)), error);
    if (const auto use = lantern::find_telemetry_use(word))
        return done(client->client.stop_telemetry(text(console), text(homebrew), *use), error);
    if (const auto section = lantern::find_telemetry_section(word))
        return done(client->client.stop_telemetry(text(console), text(homebrew), *section), error);
    // A word that names nothing never becomes "all of it"
    return usage(error, "word names neither a use nor a section");
}

LANTERN_API lantern_status lantern_client_stop_all_telemetry(lantern_client* client, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.stop_all_telemetry(), error);
}

LANTERN_API lantern_status lantern_client_message_image(
    lantern_client* client, const lantern_message_image* image, lantern_string** out, lantern_error* error)
{
    if (client == nullptr || image == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out             = nullptr;
    const auto bytes = client->client.message_image(*as(image));
    ok(error);
    if (!bytes)
        return LANTERN_ABSENT;
    *out = give_string(
        resource_of(client), std::string_view(reinterpret_cast<const char*>(bytes->data()), bytes->size()));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_client_answer_message(
    lantern_client* client, const char* id, const char* choice, lantern_error* error)
{
    if (client == nullptr)
        return usage(error, "client is NULL");
    return done(client->client.answer_message(text(id), text(choice)), error);
}

LANTERN_API lantern_status lantern_client_share_views(
    lantern_client* client, bool share, lantern_account_details** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.share_views(share), out, error);
}

LANTERN_API lantern_status lantern_client_say_seen(
    lantern_client* client, const char* const* ids, size_t count, bool* shared, lantern_error* error)
{
    if (shared != nullptr)
        *shared = false;
    if (client == nullptr || (ids == nullptr && count != 0))
        return usage(error, "a NULL argument");
    const auto said = client->client.say_seen(views(ids, count, lantern::Allocator(resource_of(client))));
    if (!said)
        return fail(error, said.error());
    if (shared != nullptr)
        *shared = *said;
    return ok(error);
}

LANTERN_API lantern_status lantern_client_keep_message_image(
    lantern_client* client, const uint8_t* bytes, size_t size, uint8_t sha256[32], lantern_error* error)
{
    if (client == nullptr || bytes == nullptr || sha256 == nullptr)
        return usage(error, "a NULL argument");
    const auto kept = client->client.keep_message_image(std::as_bytes(std::span(bytes, size)));
    if (!kept)
        return fail(error, kept.error());
    copy_digest(*kept, sha256);
    return ok(error);
}

LANTERN_API lantern_status lantern_client_admin_message_recipients(lantern_client* client, const char* id,
    const lantern_page_query* page, lantern_admin_message_recipients** out, lantern_error* error)
{
    if (client == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    *out = nullptr;
    return give(client, client->client.admin_message_recipients(text(id), page_query(page)), out, error);
}

} // extern "C"
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
