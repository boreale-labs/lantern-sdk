// The routes of the apps' own backups (SPEC.md § 9.5): the caller's account's, and nobody else's (L-9.5-4).
// What arrives is encrypted on the device: the server checks that it says so and begins so, and never opens
// it.
#include <algorithm>
#include <array>
#include <optional>
#include <span>

#include <lantern/app_backups.hpp>
#include <lantern/digest.hpp>
#include <lantern/document.hpp>
#include <lantern/encrypted_save.hpp>
#include <lantern/json.hpp>
#include <lantern/profiles.hpp>

#include "server_internal.hpp"

namespace lantern::detail
{

namespace
{

// The least a backup may be: a header, and the tag of an empty chunk.
constexpr std::uint64_t least        = save_header_size + save_tag_size;
constexpr std::string_view app_magic = "LTNAPP01";
constexpr std::size_t id_bytes       = 9;

void write_backup(json::Writer& w, const AppBackup& backup)
{
    w.key("platform");
    w.string(backup.platform);
    w.key("homebrew");
    w.string(backup.homebrew);
    w.key("backup_id");
    w.string(backup.backup_id);
    w.key("created");
    w.string(backup.created);
    w.key("size");
    w.number(backup.size);
    w.key("sha256");
    const auto hex = to_hex(backup.sha256);
    w.string(std::string_view(hex.data(), hex.size()));
    w.key("device");
    w.string(backup.device);
    w.key("device_id");
    w.string(backup.device_id);
    w.key("encryption");
    w.begin_object();
    w.key("scheme");
    w.string(backup.encryption.scheme);
    w.key("key_id");
    w.string(backup.encryption.key_id);
    w.end_object();
    if (!backup.parts.empty())
    {
        w.key("parts");
        w.begin_array();
        for (const String& part : backup.parts)
            w.string(part);
        w.end_array();
    }
    if (!backup.app_version.empty())
    {
        w.key("app_version");
        w.string(backup.app_version);
    }
}

// `Lantern-App-Backup-Parts` and `Lantern-App-Version`: the ids and the version, or nothing when neither is
// there.
struct Told
{
    std::array<std::string_view, max_app_parts> parts {};
    std::size_t count = 0;
    std::string_view version;
};

// Both or neither, of their form; a 400 otherwise (L-9.5-37).
std::expected<Told, ProblemError> told_of(const ServerState& state, const ServerRequest& request)
{
    const auto list    = request.header("Lantern-App-Backup-Parts");
    const auto version = request.header("Lantern-App-Version");
    Told told;
    if (!list && !version)
        return told;
    bool fits = list && version && is_app_version(*version);
    for (std::string_view rest = list.value_or(std::string_view {}); fits;)
    {
        const std::size_t comma = rest.find(',');
        std::string_view id     = rest.substr(0, comma);
        while (!id.empty() && (id.front() == ' ' || id.front() == '\t'))
            id.remove_prefix(1);
        while (!id.empty() && (id.back() == ' ' || id.back() == '\t'))
            id.remove_suffix(1);
        if (told.count == told.parts.size())
            fits = false;
        else
            told.parts[told.count++] = id;
        if (comma == std::string_view::npos)
            break;
        rest.remove_prefix(comma + 1);
    }
    if (!fits || !are_app_parts(std::span(told.parts).first(told.count)))
        return std::unexpected(bad_request(state,
            "Lantern-App-Backup-Parts is 1 to 32 ids, each once, and goes with Lantern-App-Version, "
            "1 to 64 printable characters (SPEC.md § 9.5)."));
    told.version = *version;
    return told;
}

Answer backup_answer(
    const ServerState& state, const ServerRequest& request, const AppBackup& backup, std::uint16_t status)
{
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    write_backup(w, backup);
    w.end_object();
    return json_response(state, request, std::move(out), status);
}

ProblemError bad_homebrew(const ServerState& state)
{
    return bad_request(state, "Not a homebrew's id (SPEC.md § 8.1).");
}

ProblemError no_backup(const ServerState& state)
{
    return not_found(state, "No such backup.");
}

ProblemError too_large(
    const ServerState& state, std::string_view before, std::uint64_t bytes, std::string_view after)
{
    String why(before, state.allocator);
    why.append(number_text(bytes, state.allocator));
    why.append(after);
    return make_problem(state, 413, Code::too_large, why);
}

// The account's of that homebrew and platform (each empty: any), the oldest first. Under the lock of the
// apps' backups.
Result<Vector<StoredAppBackup>> backups_of(const ServerState& state, const Caller& caller,
    std::string_view homebrew, std::optional<std::string_view> platform)
{
    auto all = state.app_backups->backups(caller.name, state.allocator);
    if (all)
        std::erase_if(*all,
            [&](const StoredAppBackup& backup)
            {
                return (!homebrew.empty() && backup.entry.homebrew != homebrew)
                    || (platform && backup.entry.platform != *platform);
            });
    return all;
}

} // namespace

Answer app_backups_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    const auto platform = platform_param(state, request);
    if (!platform)
        return std::unexpected(platform.error());
    const std::string_view homebrew = request.param("homebrew").value_or(std::string_view {});
    if (!homebrew.empty() && !is_homebrew_id(homebrew))
        return std::unexpected(bad_homebrew(state));
    const auto found = [&]
    {
        const std::scoped_lock lock(state.app_backups_mutex);
        return backups_of(state, caller, homebrew, *platform);
    }();
    if (!found)
        return std::unexpected(internal_error(state));
    Vector<SortKey> keys(state.allocator);
    for (const StoredAppBackup& backup : *found) // the newest first
        keys.push_back(
            key_of(-static_cast<std::int64_t>(backup.seq), backup.entry.backup_id, state.allocator));
    const std::array<std::string_view, 4> parts { "app-backups", caller.name, homebrew,
        platform->value_or(std::string_view {}) };
    return page_of(state, request, keys, scope_of(parts, state.allocator),
        [&](json::Writer& w, std::size_t i) { write_backup(w, (*found)[i].entry); });
}

// Keeps a backup as sent (L-9.5-8), once it says that it is encrypted and begins so: what an app sends in
// clear by mistake is not kept, nor said back (L-9.5-5).
Answer app_backup_post_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view homebrew)
{
    if (!is_homebrew_id(homebrew))
        return std::unexpected(bad_homebrew(state));
    if (state.app_backups_mode.load() != AppBackupsMode::open) // L-9.5-22
        return std::unexpected(make_problem(state, 403, Code::forbidden,
            "This server takes no new backup of an app; those it has can be read and erased."));
    const auto platform = platform_param(state, request);
    if (!platform)
        return std::unexpected(platform.error());
    if (!platform->has_value())
        return std::unexpected(
            bad_request(state, "Name a platform: Lantern-Platform or ?platform= (SPEC.md § 4.3)."));
    const auto header = request.header("Content-Digest");
    if (!header)
        return std::unexpected(
            bad_request(state, "Content-Digest: sha-256=:<base64>: is required (SPEC.md § 9.5)."));
    const auto announced = announced_digest(state, *header);
    if (!announced)
        return std::unexpected(announced.error());
    const SaveEncryption encryption = encryption_field(
        request.header("Lantern-Save-Encryption").value_or(std::string_view {}), state.allocator);
    if (encryption.scheme != app_backup_scheme || !is_key_id(encryption.key_id))
        return std::unexpected(bad_request(state,
            "An app's backup is encrypted on the device: Lantern-Save-Encryption is lantern-app-e2e-1; "
            "key_id=<16 hex digits> (SPEC.md § 9.5)."));
    Told told;
    if (state.app_backup_parts.load() != AppBackupParts::none) // otherwise ignored (L-9.5-35)
    {
        auto said = told_of(state, request);
        if (!said)
            return std::unexpected(std::move(said.error()));
        told = *said;
        if (told.count == 0 && state.app_backup_parts.load() == AppBackupParts::required) // L-9.5-33
            return std::unexpected(make_problem(state, 403, Code::forbidden,
                "This server keeps a backup of an app only when it is told what kinds of data it holds: "
                "allow it in the app, or update the app."));
    }
    const AppBackupLimits& limits = state.app_backup_limits;
    if (request.body_size() > limits.size)
        return std::unexpected(too_large(state, "An app's backup is ", limits.size, " bytes at most here."));

    // At most `limits.size` bytes, held whole when the adapter did not: the store keeps a backup all at once
    Vector<std::byte> held(state.allocator);
    if (request.stream != nullptr
        && pump(state, request,
               [&](std::span<const std::byte> bytes)
               {
                   held.insert(held.end(), bytes.begin(), bytes.end());
                   return true;
               })
            != Pumped::done)
        return std::unexpected(bad_request(state, "The body ended before its Content-Length."));
    const std::span<const std::byte> bytes = request.stream != nullptr ? held : request.body;
    if (!same_digest(Sha256::of(bytes), *announced))
        return std::unexpected(digest_problem(state));
    if (bytes.size() < least || !begins_with_key(bytes, app_magic, encryption.key_id))
        return std::unexpected(bad_request(
            state, "An app's backup begins with LTNAPP01 and its key id; this one was not kept."));

    const std::scoped_lock lock(state.app_backups_mutex);
    // The body took its time: a token revoked meanwhile, or whose account was deleted, keeps nothing (§ 5.7)
    const auto still = identify(state, request);
    if (!still)
        return std::unexpected(still.error());
    if (auto refused = check_scope(state, *still, "app_backups"))
        return std::unexpected(std::move(*refused));
    const auto every = state.app_backups->backups(caller.name, state.allocator);
    if (!every)
        return std::unexpected(internal_error(state));
    Vector<const AppBackup*> same(state.allocator);
    std::uint64_t total = 0;
    for (const StoredAppBackup& backup : *every)
    {
        const AppBackup& entry = backup.entry;
        total += entry.size;
        if (entry.homebrew != homebrew || entry.platform != **platform || entry.device_id != caller.device_id)
            continue;
        if (same_digest(entry.sha256, *announced)) // the client did not get the answer (L-9.5-9)
            return backup_answer(state, request, entry, 200);
        same.push_back(&entry);
    }
    // The oldest of this homebrew, platform and device make room, and no other (L-9.5-10)
    Vector<std::string_view> going(state.allocator);
    for (std::size_t i = 0; i + limits.kept < same.size() + 1; ++i)
    {
        going.push_back(same[i]->backup_id);
        total -= same[i]->size;
    }
    if (total + bytes.size() > limits.total)
        return std::unexpected(
            too_large(state, "An account keeps ", limits.total, " bytes of apps' backups here: erase some."));

    auto id = new_id(state, "b_", id_bytes);
    if (!id)
        return std::unexpected(std::move(id.error()));
    AppBackup entry(state.allocator);
    entry.platform.assign(**platform);
    entry.homebrew.assign(homebrew);
    entry.backup_id         = std::move(*id);
    entry.created           = utc_text(state.clock->unix_seconds(), state.allocator);
    entry.size              = bytes.size();
    entry.sha256            = *announced;
    entry.device            = caller.device.empty() ? caller.device_id : caller.device;
    entry.device_id         = caller.device_id;
    entry.encryption.scheme = encryption.scheme;
    entry.encryption.key_id = encryption.key_id;
    // Under the lock: a server that stopped asking meanwhile keeps none of it
    if (state.app_backup_parts.load() != AppBackupParts::none && told.count != 0)
    {
        for (const std::string_view part : std::span(told.parts).first(told.count))
            entry.parts.emplace_back(part);
        entry.app_version.assign(told.version);
    }
    if (!state.app_backups->keep(caller.name, entry, bytes)
        || (!going.empty() && !state.app_backups->drop(caller.name, going)))
        return std::unexpected(internal_error(state));
    return backup_answer(state, request, entry, 201);
}

// Every one of a homebrew's, from every device: 204 even when there was none.
Answer app_backups_erase_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view homebrew)
{
    if (!is_homebrew_id(homebrew))
        return std::unexpected(bad_homebrew(state));
    const auto platform = platform_param(state, request);
    if (!platform)
        return std::unexpected(platform.error());
    const std::scoped_lock lock(state.app_backups_mutex);
    const auto found = backups_of(state, caller, homebrew, *platform);
    if (!found)
        return std::unexpected(internal_error(state));
    Vector<std::string_view> ids(state.allocator);
    for (const StoredAppBackup& backup : *found)
        ids.push_back(backup.entry.backup_id);
    if (!ids.empty() && !state.app_backups->drop(caller.name, ids))
        return std::unexpected(internal_error(state));
    return no_content(state, request);
}

Answer app_backup_route(const ServerState& state, const ServerRequest& request, const Caller& caller,
    std::string_view homebrew, std::string_view backup_id)
{
    if (!is_homebrew_id(homebrew))
        return std::unexpected(bad_homebrew(state));
    const auto platform = platform_param(state, request);
    if (!platform)
        return std::unexpected(platform.error());
    const std::scoped_lock lock(state.app_backups_mutex);
    const auto found = backups_of(state, caller, homebrew, *platform);
    if (!found)
        return std::unexpected(internal_error(state));
    if (std::ranges::none_of(
            *found, [&](const StoredAppBackup& backup) { return backup.entry.backup_id == backup_id; }))
        return std::unexpected(no_backup(state));
    if (request.method == "DELETE")
    {
        if (!state.app_backups->drop(caller.name, std::span(&backup_id, 1)))
            return std::unexpected(internal_error(state));
        return no_content(state, request);
    }
    const auto file = state.app_backups->archive(caller.name, backup_id, state.allocator);
    if (!file)
        return std::unexpected(internal_error(state));
    if (!*file)
        return std::unexpected(no_backup(state));
    return serve_library_file(state, request, **file);
}

} // namespace lantern::detail
