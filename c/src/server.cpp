// The server: the C++ server core (cpp/src/server.cpp) behind the app's
// library callbacks, and its answers as objects the app's HTTP server reads.
#include "callbacks.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <memory_resource>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/accounts.hpp>
#include <lantern/consoles.hpp>
#include <lantern/hkdf.hpp>
#include <lantern/homebrew.hpp>
#include <lantern/profiles.hpp>
#include <lantern/server.hpp>
#include <lantern/sha256.hpp>

using namespace lantern_c;

namespace
{

constexpr std::string_view default_base = "/api/lantern";
constexpr std::size_t max_requires      = 8;
constexpr std::size_t max_includes      = 16;
constexpr std::size_t max_mirrors       = 8;

lantern::String terminated(std::string_view value, Resource* resource)
{
    return lantern::String(value, lantern::Allocator(resource));
}

lantern_str str(const lantern::String& value) noexcept
{
    return view(value);
}

lantern_error fresh_error() noexcept
{
    lantern_error error {};
    error.struct_size = sizeof(lantern_error);
    return error;
}

constexpr const char* no_images        = "images need a message store over blobs with their remove";
constexpr const char* forgetting_store = "app_backup_parts needs app_backups, a store that can forget them";

std::optional<lantern::AppBackupParts> app_backup_parts_of(lantern_app_backup_parts asked) noexcept
{
    if (asked < LANTERN_APP_BACKUP_PARTS_NONE || asked > LANTERN_APP_BACKUP_PARTS_REQUIRED)
        return std::nullopt;
    return static_cast<lantern::AppBackupParts>(asked);
}

// The parts an app chose; what § 5.9 does not know is refused.
lantern::Result<lantern::MessageParts> message_parts_of(
    const lantern_message_parts& parts, const lantern::Allocator& allocator)
{
    const lantern_message_parts given = copy_struct(&parts);
    auto displays                     = names_of(given.displays, lantern::message_displays, allocator);
    auto actions                      = names_of(given.actions, lantern::message_action_kinds, allocator);
    if (!displays || !actions)
        return lantern::fail(
            lantern::Category::usage, "message_parts: a bit of displays or actions that is not known");
    lantern::MessageParts out;
    out.quiet    = given.quiet;
    out.displays = std::move(*displays);
    out.rich     = given.rich;
    out.image    = given.image;
    out.actions  = std::move(*actions);
    out.views    = given.views;
    return out;
}

void give_message_parts(const lantern::MessageParts& parts, lantern_message_parts* out) noexcept
{
    lantern_message_parts given {};
    given.quiet    = parts.quiet;
    given.displays = bits_of(parts.displays, lantern::message_displays);
    given.rich     = parts.rich;
    given.image    = parts.image;
    given.actions  = bits_of(parts.actions, lantern::message_action_kinds);
    given.views    = parts.views;
    give_struct(given, out);
}

std::optional<lantern::ServiceLevel> service_level_of(lantern_service_level level) noexcept
{
    switch (level)
    {
        case LANTERN_SERVICE_LEVEL_OPTIONAL:
            return lantern::ServiceLevel::optional;
        case LANTERN_SERVICE_LEVEL_PROPOSED:
            return lantern::ServiceLevel::proposed;
        case LANTERN_SERVICE_LEVEL_REQUIRED:
            return lantern::ServiceLevel::required;
        default:
            return std::nullopt;
    }
}

std::optional<lantern::AppBackupsMode> app_backups_mode_of(lantern_app_backups_mode mode) noexcept
{
    switch (mode)
    {
        case LANTERN_APP_BACKUPS_OFF:
            return lantern::AppBackupsMode::off;
        case LANTERN_APP_BACKUPS_OPEN:
            return lantern::AppBackupsMode::open;
        case LANTERN_APP_BACKUPS_CLOSED:
            return lantern::AppBackupsMode::closed;
        default:
            return std::nullopt;
    }
}

// What an administrator writes from the app's own pages, its texts borrowed.
lantern::ServerMessage server_message_of(
    const lantern_server_message& message, const lantern::Allocator& allocator)
{
    const lantern_server_message given = copy_struct(&message);
    lantern::ServerMessage made;
    made.body      = text(given.body);
    made.user      = text(given.user);
    made.everyone  = given.everyone;
    made.by        = text(given.by);
    made.client_id = text(given.client_id);
    made.language  = text(given.language);
    made.reply_to  = text(given.reply_to);
    if (!text(given.subject_kind).empty())
    {
        lantern::StoredSubject subject(allocator);
        subject.kind.assign(text(given.subject_kind));
        subject.platform.assign(text(given.subject_platform));
        subject.ident.assign(text(given.subject_ident));
        made.subject = std::move(subject);
    }
    if (!text(given.level).empty())
        made.level = text(given.level);
    if (given.has_expires)
        made.expires = given.expires;
    made.author = text(given.author);
    if (given.content != nullptr)
    {
        made.display = given.content->display;
        made.rich    = given.content->rich;
        made.image   = given.content->image;
        made.actions = given.content->actions;
        if (given.body == nullptr)
            made.body = given.content->text;
    }
    return made;
}

// A name in the path of <base>/v1/files/<name>, as a client writes it
// without any escape.
bool is_file_name(std::string_view name) noexcept
{
    return !name.empty() && name.size() <= 200 && std::ranges::all_of(name, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.'
            || c == '_' || c == '-' || c == '~';
    });
}

// The other addresses of a file's bytes (§ 19.2), 8 at most
bool copy_mirrors(const char* const* from, std::size_t count, lantern::Vector<lantern::Mirror>& out)
{
    if (count > max_mirrors || (count > 0 && from == nullptr))
        return false;
    for (std::size_t i = 0; i < count; ++i)
    {
        if (text(from[i]).empty())
            return false;
        out.emplace_back();
        out.back().url.assign(text(from[i]));
    }
    return true;
}

// The `chunks` of a file (§ 22.1): its index is at <base>/v1/chunks/sha256/<the file's SHA-256>
void copy_chunks(bool has, std::uint64_t size, const std::uint8_t* index_sha256, const lantern::Digest& file,
    std::string_view base, const lantern::Allocator& allocator, std::optional<lantern::AppChunks>& out)
{
    if (!has)
        return;
    lantern::AppChunks chunks(allocator);
    const auto hex = lantern::to_hex(file);
    chunks.url.assign(base);
    chunks.url.append("/v1/chunks/sha256/");
    chunks.url.append(hex.data(), hex.size());
    chunks.size   = size;
    chunks.sha256 = digest_of(index_sha256);
    out           = std::move(chunks);
}

// An image of the app's, or nothing when its url is missing.
bool copy_image(const lantern_image_entry* from, const lantern::Allocator& allocator, lantern::Image& out)
{
    const lantern_image_entry given = copy_struct(from);
    if (text(given.url).empty())
        return false;
    out.url.assign(text(given.url));
    if (given.has_width)
        out.width = given.width;
    if (given.has_height)
        out.height = given.height;
    if (given.has_sha256)
        out.sha256 = digest_of(given.sha256);
    if (given.has_external)
        out.external = given.external;
    (void)allocator;
    return true;
}

// A list of texts, each copied; false when the array is missing
bool copy_texts(const char* const* from, std::size_t count, lantern::Vector<lantern::String>& out)
{
    if (count > 0 && from == nullptr)
        return false;
    for (std::size_t i = 0; i < count; ++i)
        out.emplace_back(text(from[i]));
    return true;
}

// The consoles a package is made for (§ 6.1, Annex A.1); lantern::console_problem() and app_consoles_ok()
// judge them
bool copy_consoles(const lantern_consoles* from, lantern::Vector<lantern::String>& out)
{
    return from == nullptr || copy_texts(from->names, from->count, out);
}

// Each console of the platform's profile, once (L-6.1-11)
bool app_consoles_ok(const lantern::App& app)
{
    const lantern::Profile* profile = lantern::find_profile(app.platform);
    if (app.consoles.size() > lantern::max_consoles)
        return false;
    for (std::size_t i = 0; i < app.consoles.size(); ++i)
        if (profile == nullptr || !std::ranges::contains(profile->consoles, std::string_view(app.consoles[i]))
            || std::ranges::contains(std::span(app.consoles).first(i), app.consoles[i]))
            return false;
    return true;
}

bool copy_signature(
    const lantern_signature_entry* from, const lantern::Allocator& allocator, lantern::Signature& out)
{
    const lantern_signature_entry& given = *from;
    if (text(given.public_key).empty() || text(given.value).empty())
        return false;
    (void)allocator;
    out.alg.assign(text(given.alg).empty() ? std::string_view("ed25519") : text(given.alg));
    out.public_key.assign(text(given.public_key));
    out.value.assign(text(given.value));
    return true;
}

// A package of a homebrew, or nothing when § 8.2 refuses what it is given
bool copy_package(const lantern_package_entry* from, const lantern_package_extra* extra,
    std::string_view base, const lantern::Allocator& allocator, lantern::Package& out)
{
    const lantern_package_entry given = copy_struct(from);
    if (!is_file_name(text(given.file_name)) || text(given.format).empty()
        || (given.manifest_count > 0 && given.manifest == nullptr))
        return false;
    out.format.assign(text(given.format));
    out.file.assign(base);
    out.file.append("/v1/files/");
    out.file.append(text(given.file_name));
    out.size   = given.size;
    out.sha256 = digest_of(given.sha256);
    out.path.assign(text(given.path));
    for (std::size_t i = 0; i < given.manifest_count; ++i)
    {
        const lantern_manifest_item& item = given.manifest[i];
        if (text(item.path).empty())
            return false;
        out.manifest.emplace_back();
        out.manifest.back().path.assign(text(item.path));
        out.manifest.back().size   = item.size;
        out.manifest.back().sha256 = digest_of(item.sha256);
    }
    if (!copy_texts(given.arch, given.arch_count, out.arch))
        return false;
    if (given.has_manifest_sha256)
        out.manifest_sha256 = digest_of(given.manifest_sha256);
    else if (!out.manifest.empty())
        out.manifest_sha256 = lantern::manifest_digest(out.manifest);
    else if (!out.path.empty())
    {
        // A single file: its manifest is itself (§ 8.2)
        lantern::ManifestEntry single(allocator);
        single.path         = out.path;
        single.size         = out.size;
        single.sha256       = out.sha256;
        out.manifest_sha256 = lantern::manifest_digest(std::span(&single, 1));
    }
    if (given.signature != nullptr)
    {
        lantern::Signature signature(allocator);
        if (!copy_signature(given.signature, allocator, signature))
            return false;
        out.signature = std::move(signature);
    }
    if (given.has_signer_sha256)
        out.signer_sha256 = digest_of(given.signer_sha256);
    if (given.has_installed_size)
        out.installed_size = given.installed_size;
    if (extra != nullptr)
    {
        if (!copy_mirrors(extra->mirrors, extra->mirror_count, out.mirrors))
            return false;
        copy_chunks(extra->has_chunks, extra->chunks_size, extra->chunks_sha256, out.sha256, base, allocator,
            out.chunks);
    }
    return true;
}

bool copy_port(const lantern_port_entry* from, const lantern::Allocator& allocator, lantern::Port& out)
{
    const lantern_port_entry& given = *from;
    if ((given.store_count > 0 && given.stores == nullptr)
        || (given.requires_data_count > 0 && given.requires_data == nullptr))
        return false;
    out.original.name.assign(text(given.original_name));
    if (given.has_original_year)
        out.original.year = given.original_year;
    out.original.developer.assign(text(given.original_developer));
    for (std::size_t i = 0; i < given.store_count; ++i)
    {
        out.original.stores.emplace_back();
        out.original.stores.back().store.assign(text(given.stores[i].store));
        out.original.stores.back().id.assign(text(given.stores[i].id));
        out.original.stores.back().url.assign(text(given.stores[i].url));
    }
    if (!text(given.original_title_id).empty())
    {
        lantern::PortOriginalTitle title(allocator);
        title.platform.assign(text(given.original_title_platform));
        title.title_id.assign(text(given.original_title_id));
        out.original.title = std::move(title);
    }
    out.engine.name.assign(text(given.engine_name));
    out.engine.version.assign(text(given.engine_version));
    out.engine.source.assign(text(given.engine_source));
    out.engine.license.assign(text(given.engine_license));
    out.data_root.assign(text(given.data_root));
    out.assets.assign(text(given.assets));
    for (std::size_t i = 0; i < given.requires_data_count; ++i)
    {
        const lantern_required_data_entry& data = given.requires_data[i];
        if (data.accept_count > 0 && data.accept == nullptr)
            return false;
        lantern::RequiredData need(allocator);
        need.path.assign(text(data.path));
        if (data.has_size)
            need.size = data.size;
        for (std::size_t j = 0; j < data.accept_count; ++j)
        {
            lantern::AcceptedVersion accepted(allocator);
            if (data.accept[j].has_sha256)
                accepted.sha256 = digest_of(data.accept[j].sha256);
            accepted.sha1.assign(text(data.accept[j].sha1));
            accepted.md5.assign(text(data.accept[j].md5));
            accepted.label.assign(text(data.accept[j].label));
            need.accept.push_back(std::move(accepted));
        }
        need.hint.assign(text(data.hint));
        if (data.has_optional)
            need.optional = data.optional;
        out.requires_data.push_back(std::move(need));
    }
    return true;
}

} // namespace

// What a library's callbacks put into: each copies at once.
struct lantern_platform_sink
{
    lantern::Vector<lantern::String>* out = nullptr;
};

struct lantern_app_sink
{
    lantern::Vector<lantern::App>* out = nullptr;
    std::string_view base;
};

struct lantern_title_sink
{
    lantern::Vector<lantern::Title>* out = nullptr;
};

struct lantern_section_sink
{
    lantern::Vector<lantern::Section>* out = nullptr;
};

struct lantern_homebrew_sink
{
    lantern::Vector<lantern::Homebrew>* out = nullptr;
    std::string_view base;
};

struct lantern_cheat_sink
{
    lantern::Vector<lantern::CheatSet>* out = nullptr;
};

struct lantern_journal_position_sink
{
    lantern::JournalPosition* out = nullptr;
};

struct lantern_app_changes_sink
{
    lantern::AppChanges* out = nullptr;
    std::string_view base;
};

struct lantern_title_changes_sink
{
    lantern::TitleDelta* out = nullptr;
};

namespace
{

// A file's bytes, read through the app's callback.
class CallbackFileReader final : public lantern::FileReader,
                                 public CallbackHolder<lantern_file_reader_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] lantern::Result<std::size_t> read(
        std::uint64_t offset, std::span<std::byte> buffer) override
    {
        if (buffer.empty())
            return std::size_t { 0 };
        std::size_t got             = 0;
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().read(callbacks().user, offset,
            reinterpret_cast<std::uint8_t*>(buffer.data()), buffer.size(), &got, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's file reader failed"));
        if (got > buffer.size())
            return std::unexpected(lantern::Error::make(
                lantern::Category::storage, "the library's file reader gave more bytes than asked"));
        return got;
    }
};

} // namespace

// Whom the library tells its changes to: the server's observer, set while the server lives.
struct lantern_library_observer
{
    lantern::LibraryObserver* target = nullptr;
    Resource* memory                 = nullptr; // the library's, which the observer's changes are copied in
};

// What a server serves: the app's callbacks.
// The library's interface is not a pure one (the families it offers default to none), and the holder is the
// callbacks' own: as the other objects of callbacks.hpp, it is both
// NOLINTNEXTLINE(misc-multiple-inheritance)
struct lantern_library final : lantern::Library, lantern::Journal, CallbackHolder<lantern_library_callbacks>
{
    lantern_library(Resource* memory, const lantern_library_callbacks& given)
        : CallbackHolder(memory, given)
        , base(lantern::Allocator(memory))
    {
    }

    // The server's routes' prefix, set when a server is made of the library
    lantern::String base;
    bool attached = false;
    lantern_library_observer observer;

    // The server asks to be told of the changes (§ 18.2), or, with null, no more: the app's callback gets
    // the observer to call back, or null.
    void observe(lantern::LibraryObserver* target) override
    {
        observer.target = target;
        observer.memory = resource();
        if (callbacks().observe != nullptr)
            callbacks().observe(callbacks().user, target == nullptr ? nullptr : &observer);
    }

    [[nodiscard]] lantern::Result<lantern::Vector<lantern::String>> platforms(
        const lantern::Allocator& allocator) override
    {
        lantern::Vector<lantern::String> out(allocator);
        lantern_platform_sink sink { &out };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().platforms(callbacks().user, &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's platforms failed"));
        return out;
    }

    [[nodiscard]] lantern::Result<lantern::Vector<lantern::App>> apps(
        const lantern::AppsFilter& filter, const lantern::Allocator& allocator) override
    {
        const lantern::String platform = terminated(filter.platform, resource());
        const lantern::String type     = terminated(filter.type, resource());
        const lantern::String format   = terminated(filter.format, resource());
        const lantern::String title_id = terminated(filter.title_id, resource());
        const lantern::String q        = terminated(filter.q, resource());
        lantern_apps_filter given {};
        given.struct_size = sizeof(given);
        given.platform    = str(platform);
        given.type        = str(type);
        given.format      = str(format);
        given.title_id    = str(title_id);
        given.q           = str(q);
        lantern::Vector<lantern::App> out(allocator);
        lantern_app_sink sink { &out, base };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().apps(callbacks().user, &given, &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's apps failed"));
        return out;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::LibraryFile>> file(
        std::string_view name, const lantern::Allocator& /*allocator*/) override
    {
        const lantern::String given = terminated(name, resource());
        std::optional<lantern::LibraryFile> out;
        lantern_file_sink sink { &out, resource() };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().file(callbacks().user, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's file failed"));
        return out;
    }

    [[nodiscard]] bool offers_titles() override { return callbacks().titles != nullptr; }

    [[nodiscard]] lantern::Result<lantern::Vector<lantern::Title>> titles(
        std::string_view languages, const lantern::Allocator& allocator) override
    {
        lantern::Vector<lantern::Title> out(allocator);
        if (callbacks().titles == nullptr)
            return out;
        const lantern::String given = terminated(languages, resource());
        lantern_title_sink sink { &out };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().titles(callbacks().user, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's titles failed"));
        return out;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::LibraryFile>> media(
        std::string_view name, const lantern::Allocator& /*allocator*/) override
    {
        std::optional<lantern::LibraryFile> out;
        if (callbacks().media == nullptr)
            return out;
        const lantern::String given = terminated(name, resource());
        lantern_file_sink sink { &out, resource() };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().media(callbacks().user, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's media failed"));
        return out;
    }

    [[nodiscard]] bool offers_sections() override { return callbacks().sections != nullptr; }

    [[nodiscard]] lantern::Result<lantern::Vector<lantern::Section>> sections(
        std::string_view languages, const lantern::Allocator& allocator) override
    {
        lantern::Vector<lantern::Section> out(allocator);
        if (callbacks().sections == nullptr)
            return out;
        const lantern::String given = terminated(languages, resource());
        lantern_section_sink sink { &out };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().sections(callbacks().user, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's sections failed"));
        return out;
    }

    [[nodiscard]] bool offers_homebrew() override { return callbacks().homebrew != nullptr; }
    [[nodiscard]] bool has_library() override { return !callbacks().no_library; }

    [[nodiscard]] lantern::Result<lantern::Vector<lantern::Homebrew>> homebrew(
        std::string_view languages, const lantern::Allocator& allocator) override
    {
        lantern::Vector<lantern::Homebrew> out(allocator);
        if (callbacks().homebrew == nullptr)
            return out;
        const lantern::String given = terminated(languages, resource());
        lantern_homebrew_sink sink { &out, base };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().homebrew(callbacks().user, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's homebrew failed"));
        return out;
    }

    [[nodiscard]] bool offers_cheats() override
    {
        return callbacks().cheats != nullptr && callbacks().cheat_file != nullptr;
    }

    [[nodiscard]] lantern::Result<lantern::Vector<lantern::CheatSet>> cheats(
        const lantern::Allocator& allocator) override
    {
        lantern::Vector<lantern::CheatSet> out(allocator);
        if (!offers_cheats())
            return out;
        lantern_cheat_sink sink { &out };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().cheats(callbacks().user, &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's cheat sets failed"));
        return out;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::LibraryFile>> cheat_file(
        std::string_view id, const lantern::Allocator& /*allocator*/) override
    {
        std::optional<lantern::LibraryFile> out;
        if (!offers_cheats())
            return out;
        const lantern::String given = terminated(id, resource());
        lantern_file_sink sink { &out, resource() };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().cheat_file(callbacks().user, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's cheat set text failed"));
        return out;
    }

    [[nodiscard]] bool writes_cheats() override
    {
        return offers_cheats() && callbacks().write_cheat != nullptr && callbacks().delete_cheat != nullptr;
    }

    [[nodiscard]] lantern::Result<lantern::CheatSet> write_cheat(const lantern::CheatWrite& set,
        std::string_view replacing, const lantern::Allocator& allocator) override
    {
        if (!writes_cheats())
            return lantern::fail(lantern::Category::unsupported, "this library takes no cheat set");
        // Every lantern_str the app gets is NUL-terminated: copied for the call
        const lantern::String platform = terminated(set.platform, resource());
        const lantern::String title_id = terminated(set.title_id, resource());
        const lantern::String build_id = terminated(set.build_id, resource());
        const lantern::String source   = terminated(set.source, resource());
        const lantern::String note     = terminated(set.note, resource());
        const lantern::String body     = terminated(set.text, resource());
        const lantern::String given    = terminated(replacing, resource());
        lantern_cheat_write write {};
        write.struct_size = sizeof(write);
        write.platform    = platform.c_str();
        write.title_id    = title_id.c_str();
        write.build_id    = build_id.c_str();
        write.source      = source.c_str();
        write.note        = note.c_str();
        write.text        = body.c_str();
        lantern::Vector<lantern::CheatSet> made(allocator);
        lantern_cheat_sink sink { &made };
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().write_cheat(callbacks().user, &write, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's cheat set write failed"));
        if (made.size() != 1)
            return lantern::fail(
                lantern::Category::storage, "the library's cheat set write did not give the set it kept");
        return std::move(made.front());
    }

    [[nodiscard]] lantern::Result<bool> delete_cheat(std::string_view id) override
    {
        if (!writes_cheats())
            return lantern::fail(lantern::Category::unsupported, "this library takes no cheat set");
        const lantern::String given = terminated(id, resource());
        bool found                  = false;
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().delete_cheat(callbacks().user, str(given), &found, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's cheat set delete failed"));
        return found;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::LibraryFile>> chunk_index(
        const lantern::Digest& file_sha256, const lantern::Allocator& /*allocator*/) override
    {
        std::optional<lantern::LibraryFile> out;
        if (callbacks().chunk_index == nullptr)
            return out;
        lantern_file_sink sink { &out, resource() };
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().chunk_index(callbacks().user, file_sha256.data(), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's chunk index failed"));
        return out;
    }

    // The journal is the library itself, answering through the app's callbacks
    [[nodiscard]] lantern::Journal* journal() override
    {
        return callbacks().journal_position != nullptr && callbacks().app_changes != nullptr
                && callbacks().title_changes != nullptr
            ? this
            : nullptr;
    }

    [[nodiscard]] lantern::Result<lantern::JournalPosition> position(
        const lantern::Allocator& allocator) override
    {
        lantern::JournalPosition out(allocator);
        lantern_journal_position_sink sink { &out };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().journal_position(callbacks().user, &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's journal position failed"));
        return out;
    }

    [[nodiscard]] lantern::Result<lantern::AppChanges> app_changes(
        std::uint64_t after, std::string_view platform, const lantern::Allocator& allocator) override
    {
        lantern::AppChanges out(allocator);
        const lantern::String given = terminated(platform, resource());
        lantern_app_changes_sink sink { &out, base };
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().app_changes(callbacks().user, after, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's app changes failed"));
        return out;
    }

    [[nodiscard]] lantern::Result<lantern::TitleDelta> title_changes(std::uint64_t after,
        std::string_view platform, std::string_view languages, const lantern::Allocator& allocator) override
    {
        lantern::TitleDelta out(allocator);
        const lantern::String given_platform  = terminated(platform, resource());
        const lantern::String given_languages = terminated(languages, resource());
        lantern_title_changes_sink sink { &out };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().title_changes(
            callbacks().user, after, str(given_platform), str(given_languages), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's title changes failed"));
        return out;
    }
};

lantern::Library& lantern_c::library_of(lantern_library* library) noexcept
{
    return *library;
}

// An answer: the C++ server core's, read by the HTTP server.
struct lantern_server_response
{
    ResourceRef resource;
    lantern::ServerResponse response;
    // Who is told of a maintenance: a stream may be stepped once the server is freed
    std::shared_ptr<const void> told;
    // What a stream's last step said
    lantern::String chunk;

    lantern_server_response(
        Resource* memory, std::shared_ptr<const void> observer, lantern::ServerResponse&& made)
        : resource(memory)
        , response(std::move(made))
        , told(std::move(observer))
        , chunk(lantern::Allocator(memory))
    {
    }
};

// Messages read from the server's store, for the app's own pages.
struct lantern_kept_messages
{
    lantern::Vector<lantern::StoredMessage> items;
    lantern::Vector<MessageJson> json; // of each

    explicit lantern_kept_messages(lantern::Vector<lantern::StoredMessage>&& kept)
        : items(std::move(kept))
        , json(items.get_allocator())
    {
        json.reserve(items.size());
        for (const lantern::StoredMessage& message : items)
            json.emplace_back(message);
    }
};

// Whom a message was written to.
struct lantern_kept_recipients
{
    lantern::Vector<lantern::StoredRecipient> items;
};

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_platform_sink_add(lantern_platform_sink* sink, const char* platform)
{
    if (sink == nullptr || platform == nullptr || platform[0] == '\0')
        return LANTERN_ERROR_USAGE;
    sink->out->emplace_back(std::string_view(platform));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_app_sink_add(lantern_app_sink* sink, const lantern_app_entry* app)
{
    if (sink == nullptr || app == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_app_entry given = copy_struct(app);
    const std::string_view id     = text(given.id);
    if (id.empty() || text(given.platform).empty() || !is_file_name(text(given.file_name))
        || given.requires_count > max_requires || given.include_count > max_includes
        || (given.requires_count > 0 && given.requires_ == nullptr)
        || (given.include_count > 0 && given.includes == nullptr))
        return LANTERN_ERROR_USAGE;
    const lantern::Allocator allocator = sink->out->get_allocator();
    lantern::App out(allocator);
    out.id.assign(id);
    out.platform.assign(text(given.platform));
    out.title_id.assign(text(given.title_id));
    out.app_id.assign(text(given.app_id));
    out.type.assign(text(given.type));
    out.version_code = given.version_code;
    out.version_name.assign(text(given.version_name));
    out.name.assign(text(given.name));
    out.size = given.size;
    out.format.assign(text(given.format));
    for (std::size_t i = 0; i < given.requires_count; ++i)
        out.requires_.emplace_back(text(given.requires_[i]));
    for (std::size_t i = 0; i < given.include_count; ++i)
    {
        out.includes.emplace_back();
        out.includes.back().app_id       = text(given.includes[i].app_id);
        out.includes.back().version_code = given.includes[i].version_code;
    }
    out.sha256 = digest_of(given.sha256);
    out.added.assign(text(given.added));
    out.file.assign(sink->base);
    out.file.append("/v1/files/");
    out.file.append(text(given.file_name));
    if (given.has_installed_size)
        out.installed_size = given.installed_size;
    if (!copy_mirrors(given.mirrors, given.mirror_count, out.mirrors))
        return LANTERN_ERROR_USAGE;
    copy_chunks(given.has_chunks, given.chunks_size, given.chunks_sha256, out.sha256, sink->base, allocator,
        out.chunks);
    if (!copy_texts(given.consoles, given.console_count, out.consoles) || !app_consoles_ok(out))
        return LANTERN_ERROR_USAGE;
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_title_sink_add(lantern_title_sink* sink, const lantern_title_entry* title)
{
    if (sink == nullptr || title == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_title_entry given = copy_struct(title);
    if (text(given.platform).empty() || text(given.title_id).empty() || text(given.name).empty()
        || (given.genre_count > 0 && given.genres == nullptr)
        || (given.tag_count > 0 && given.tags == nullptr)
        || (given.rating_count > 0 && given.ratings == nullptr)
        || (given.language_count > 0 && given.languages == nullptr)
        || (given.screenshot_count > 0 && given.screenshots == nullptr)
        || (given.score_count > 0 && given.scores == nullptr)
        || (given.similar_count > 0 && given.similar == nullptr)
        || (given.also_on_count > 0 && given.also_on == nullptr)
        || (given.credit_count > 0 && given.credits == nullptr))
        return LANTERN_ERROR_USAGE;
    const lantern::Allocator allocator = sink->out->get_allocator();
    lantern::Title out(allocator);
    out.platform.assign(text(given.platform));
    out.title_id.assign(text(given.title_id));
    out.language.assign(text(given.language));
    out.name.assign(text(given.name));
    out.publisher.assign(text(given.publisher));
    out.developer.assign(text(given.developer));
    out.release.assign(text(given.release));
    out.updated.assign(text(given.updated));
    for (std::size_t i = 0; i < given.genre_count; ++i)
        out.genres.emplace_back(text(given.genres[i]));
    for (std::size_t i = 0; i < given.tag_count; ++i)
        out.tags.emplace_back(text(given.tags[i]));
    if (given.has_players)
    {
        lantern::TitlePlayers players;
        if (given.has_players_min)
            players.min = given.players_min;
        if (given.has_players_max)
            players.max = given.players_max;
        if (given.has_players_online)
            players.online = given.players_online;
        if (given.has_players_online_max)
            players.online_max = given.players_online_max;
        out.players = players;
    }
    for (std::size_t i = 0; i < given.rating_count; ++i)
    {
        out.ratings.emplace_back();
        out.ratings.back().system.assign(text(given.ratings[i].system));
        out.ratings.back().rating.assign(text(given.ratings[i].rating));
    }
    for (std::size_t i = 0; i < given.language_count; ++i)
        out.languages.emplace_back(text(given.languages[i]));
    out.summary.assign(text(given.summary));
    out.description.assign(text(given.description));
    if (given.icon != nullptr)
    {
        lantern::Image icon(allocator);
        if (!copy_image(given.icon, allocator, icon))
            return LANTERN_ERROR_USAGE;
        out.icon = std::move(icon);
    }
    if (given.banner != nullptr)
    {
        lantern::Image banner(allocator);
        if (!copy_image(given.banner, allocator, banner))
            return LANTERN_ERROR_USAGE;
        out.banner = std::move(banner);
    }
    for (std::size_t i = 0; i < given.screenshot_count; ++i)
    {
        lantern::Image shot(allocator);
        if (!copy_image(&given.screenshots[i], allocator, shot))
            return LANTERN_ERROR_USAGE;
        out.screenshots.push_back(std::move(shot));
    }
    if (given.video_url != nullptr && given.video_url[0] != '\0')
    {
        lantern::TitleVideo video(allocator);
        video.url.assign(given.video_url);
        video.external = given.video_external;
        out.video      = std::move(video);
    }
    out.atlas.assign(text(given.atlas));
    for (std::size_t i = 0; i < given.score_count; ++i)
    {
        const lantern_title_score_entry& score = given.scores[i];
        if (text(score.source).empty() || text(score.by).empty())
            return LANTERN_ERROR_USAGE;
        out.scores.emplace_back();
        out.scores.back().source.assign(text(score.source));
        out.scores.back().by.assign(text(score.by));
        out.scores.back().score = score.score;
        if (score.has_count)
            out.scores.back().count = score.count;
    }
    if (given.has_popularity)
    {
        lantern::TitlePopularity popularity;
        popularity.score = given.popularity_score;
        if (given.has_popularity_trend)
            popularity.trend = given.popularity_trend;
        out.popularity = popularity;
    }
    for (std::size_t i = 0; i < given.similar_count; ++i)
        out.similar.emplace_back(text(given.similar[i]));
    for (std::size_t i = 0; i < given.also_on_count; ++i)
    {
        const lantern_title_store_entry& store = given.also_on[i];
        if (text(store.store).empty() || text(store.name).empty())
            return LANTERN_ERROR_USAGE;
        out.also_on.emplace_back();
        out.also_on.back().store.assign(text(store.store));
        out.also_on.back().name.assign(text(store.name));
        out.also_on.back().url.assign(text(store.url));
    }
    for (std::size_t i = 0; i < given.credit_count; ++i)
    {
        const lantern_title_credit_entry& credit = given.credits[i];
        if (text(credit.about).empty() || text(credit.source).empty())
            return LANTERN_ERROR_USAGE;
        out.credits.emplace_back();
        out.credits.back().about.assign(text(credit.about));
        out.credits.back().source.assign(text(credit.source));
        out.credits.back().url.assign(text(credit.url));
        out.credits.back().license.assign(text(credit.license));
    }
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_cheat_sink_add(lantern_cheat_sink* sink, const lantern_cheat_entry* set)
{
    if (sink == nullptr || set == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_cheat_entry given = copy_struct(set);
    if (text(given.id).empty() || text(given.platform).empty() || text(given.title_id).empty()
        || text(given.source).empty() || text(given.updated).empty())
        return LANTERN_ERROR_USAGE;
    lantern::CheatSet out(sink->out->get_allocator());
    out.id.assign(text(given.id));
    out.platform.assign(text(given.platform));
    out.title_id.assign(text(given.title_id));
    out.build_id.assign(text(given.build_id));
    out.source.assign(text(given.source));
    out.note.assign(text(given.note));
    out.updated.assign(text(given.updated));
    out.size   = given.size;
    out.sha256 = digest_of(given.sha256);
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_homebrew_sink_add(
    lantern_homebrew_sink* sink, const lantern_homebrew_entry* entry)
{
    if (sink == nullptr || entry == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_homebrew_entry given = copy_struct(entry);
    if (text(given.id).empty() || text(given.platform).empty() || text(given.name).empty()
        || text(given.version).empty() || text(given.updated).empty() || given.package == nullptr
        || (given.package_count > 0 && given.packages == nullptr)
        || (given.console_package_count > 0
            && (given.console_packages == nullptr || given.console_packages_consoles == nullptr))
        || (given.screenshot_count > 0 && given.screenshots == nullptr)
        || (given.rating_count > 0 && given.ratings == nullptr)
        || (given.requires_min_count > 0 && given.requires_min == nullptr)
        || (given.requires_homebrew_count > 0 && given.requires_homebrew == nullptr))
        return LANTERN_ERROR_USAGE;
    const lantern::Allocator allocator = sink->out->get_allocator();
    lantern::Homebrew out(allocator);
    out.id.assign(text(given.id));
    out.system_id.assign(text(given.system_id));
    out.platform.assign(text(given.platform));
    out.kind.assign(text(given.kind).empty() ? std::string_view("app") : text(given.kind));
    out.name.assign(text(given.name));
    out.author.assign(text(given.author));
    if (!copy_texts(given.genres, given.genre_count, out.genres)
        || !copy_texts(given.tags, given.tag_count, out.tags))
        return LANTERN_ERROR_USAGE;
    out.version.assign(text(given.version));
    out.build = given.build;
    out.license.assign(text(given.license));
    out.assets_license.assign(text(given.assets_license));
    out.source.assign(text(given.source));
    out.language.assign(text(given.language));
    out.summary.assign(text(given.summary));
    out.description.assign(text(given.description));
    if (given.icon != nullptr)
    {
        lantern::Image icon(allocator);
        if (!copy_image(given.icon, allocator, icon))
            return LANTERN_ERROR_USAGE;
        out.icon = std::move(icon);
    }
    for (std::size_t i = 0; i < given.screenshot_count; ++i)
    {
        lantern::Image shot(allocator);
        if (!copy_image(&given.screenshots[i], allocator, shot))
            return LANTERN_ERROR_USAGE;
        out.screenshots.push_back(std::move(shot));
    }
    if (!text(given.requires_text).empty() || given.requires_min_count > 0 || given.requires_gpu_count > 0
        || given.requires_homebrew_count > 0)
    {
        lantern::Requires needs(allocator);
        needs.text.assign(text(given.requires_text));
        if (given.requires_min_count > 0)
        {
            lantern::RequiresMin minimum(allocator);
            for (std::size_t i = 0; i < given.requires_min_count; ++i)
            {
                if (text(given.requires_min[i].key).empty())
                    return LANTERN_ERROR_USAGE;
                minimum.members.emplace_back(lantern::String(text(given.requires_min[i].key), allocator),
                    lantern::String(text(given.requires_min[i].value), allocator));
            }
            needs.min = std::move(minimum);
        }
        if (!copy_texts(given.requires_gpu, given.requires_gpu_count, needs.gpu))
            return LANTERN_ERROR_USAGE;
        for (std::size_t i = 0; i < given.requires_homebrew_count; ++i)
        {
            if (text(given.requires_homebrew[i].id).empty())
                return LANTERN_ERROR_USAGE;
            needs.homebrew.emplace_back();
            needs.homebrew.back().id.assign(text(given.requires_homebrew[i].id));
            needs.homebrew.back().min_build = given.requires_homebrew[i].min_build;
        }
        out.requires_ = std::move(needs);
    }
    out.updated.assign(text(given.updated));
    if (!copy_package(given.package, given.package_extra, sink->base, allocator, out.package)
        || !copy_consoles(given.package_consoles, out.package.consoles))
        return LANTERN_ERROR_USAGE;
    for (std::size_t i = 0; i < given.package_count; ++i)
    {
        lantern::Package other(allocator);
        if (!copy_package(&given.packages[i],
                given.packages_extra != nullptr ? &given.packages_extra[i] : nullptr, sink->base, allocator,
                other)
            || !copy_consoles(
                given.packages_consoles != nullptr ? &given.packages_consoles[i] : nullptr, other.consoles))
            return LANTERN_ERROR_USAGE;
        out.packages.push_back(std::move(other));
    }
    for (std::size_t i = 0; i < given.console_package_count; ++i)
    {
        lantern::Package other(allocator);
        if (!copy_package(&given.console_packages[i],
                given.console_packages_extra != nullptr ? &given.console_packages_extra[i] : nullptr,
                sink->base, allocator, other)
            || !copy_consoles(&given.console_packages_consoles[i], other.consoles))
            return LANTERN_ERROR_USAGE;
        out.console_packages.push_back(std::move(other));
    }
    if (!lantern::console_problem(out).empty())
        return LANTERN_ERROR_USAGE;
    if (given.signature != nullptr)
    {
        lantern::Signature signature(allocator);
        if (!copy_signature(given.signature, allocator, signature))
            return LANTERN_ERROR_USAGE;
        out.signature = std::move(signature);
    }
    if (given.port != nullptr)
    {
        lantern::Port port(allocator);
        if (!copy_port(given.port, allocator, port))
            return LANTERN_ERROR_USAGE;
        out.port = std::move(port);
    }
    out.atlas.assign(text(given.atlas));
    for (std::size_t i = 0; i < given.rating_count; ++i)
    {
        out.ratings.emplace_back();
        out.ratings.back().system.assign(text(given.ratings[i].system));
        out.ratings.back().rating.assign(text(given.ratings[i].rating));
    }
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_section_sink_add(
    lantern_section_sink* sink, const lantern_section_entry* section)
{
    if (sink == nullptr || section == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_section_entry given = copy_struct(section);
    if (text(given.id).empty() || (given.app_count > 0 && given.apps == nullptr))
        return LANTERN_ERROR_USAGE;
    lantern::Section out(sink->out->get_allocator());
    out.id.assign(text(given.id));
    out.title.assign(text(given.title));
    for (std::size_t i = 0; i < given.app_count; ++i)
        out.apps.emplace_back(text(given.apps[i]));
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_journal_position_set(
    lantern_journal_position_sink* sink, const char* epoch, std::uint64_t position, std::uint64_t oldest)
{
    if (sink == nullptr || epoch == nullptr || epoch[0] == '\0')
        return LANTERN_ERROR_USAGE;
    sink->out->epoch.assign(epoch);
    sink->out->position = position;
    sink->out->oldest   = oldest;
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_app_changes_sink_added(
    lantern_app_changes_sink* sink, const lantern_app_entry* app)
{
    if (sink == nullptr)
        return LANTERN_ERROR_USAGE;
    lantern_app_sink added { &sink->out->added, sink->base };
    return lantern_app_sink_add(&added, app);
}

LANTERN_API lantern_status lantern_app_changes_sink_removed(lantern_app_changes_sink* sink, const char* id)
{
    if (sink == nullptr || id == nullptr || id[0] == '\0')
        return LANTERN_ERROR_USAGE;
    sink->out->removed.emplace_back(std::string_view(id));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_title_changes_sink_added(
    lantern_title_changes_sink* sink, const lantern_title_entry* title)
{
    if (sink == nullptr)
        return LANTERN_ERROR_USAGE;
    lantern_title_sink added { &sink->out->titles };
    return lantern_title_sink_add(&added, title);
}

LANTERN_API lantern_status lantern_title_changes_sink_removed(
    lantern_title_changes_sink* sink, const char* platform, const char* title_id)
{
    if (sink == nullptr || text(platform).empty() || text(title_id).empty())
        return LANTERN_ERROR_USAGE;
    lantern::RemovedTitle removed(sink->out->removed.get_allocator());
    removed.platform.assign(text(platform));
    removed.title_id.assign(text(title_id));
    sink->out->removed.push_back(std::move(removed));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_title_changes_sink_more(
    lantern_title_changes_sink* sink, std::uint64_t through)
{
    if (sink == nullptr)
        return LANTERN_ERROR_USAGE;
    sink->out->more    = true;
    sink->out->through = through;
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_file_sink_set(
    lantern_file_sink* sink, const lantern_file_info* info, const lantern_file_reader_callbacks* reader)
{
    if (sink == nullptr || info == nullptr || reader == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_file_info given                = copy_struct(info);
    const lantern_file_reader_callbacks callback = copy_struct(reader);
    if (callback.read == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern::Allocator allocator(sink->resource);
    lantern::LibraryFile file(allocator);
    file.size   = given.size;
    file.sha256 = digest_of(given.sha256);
    if (given.content_type != nullptr && given.content_type[0] != '\0')
        file.content_type.assign(given.content_type);
    // From here the reader is the server's: its `release` is called once it is dropped
    file.reader = std::allocate_shared<CallbackFileReader>(
        std::pmr::polymorphic_allocator<CallbackFileReader>(sink->resource), sink->resource, callback);
    sink->out->emplace(std::move(file));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_library_create(const lantern_library_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_library** out, lantern_error* error)
{
    return make_callbacks(
        callbacks, allocator,
        [](const lantern_library_callbacks& c) {
            return c.platforms != nullptr && c.apps != nullptr && c.file != nullptr;
        },
        out, error);
}

LANTERN_API void lantern_library_free(lantern_library* library)
{
    unbox(library);
}

LANTERN_API lantern_status lantern_server_create(const lantern_server_options* options,
    lantern_library* library, lantern_random* random, lantern_clock* clock,
    const lantern_allocator* allocator, lantern_server** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (options == nullptr || library == nullptr || random == nullptr || clock == nullptr)
        return usage(error, "options, library, random and clock are required");
    const lantern_server_options given = copy_struct(options);
    if (given.cors_origin_count > 0 && given.cors_origins == nullptr)
        return usage(error, "cors_origins is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");

    std::string_view base = given.base != nullptr && given.base[0] != '\0' ? text(given.base) : default_base;
    while (base.size() > 1 && base.ends_with('/'))
        base.remove_suffix(1);
    // A library hands out paths under one base: it serves one server
    if (library->attached && library->base != base)
        return usage(error, "the library already serves a server of another base");

    lantern::Vector<std::string_view> origins { lantern::Allocator(resource.get()) };
    origins.reserve(given.cors_origin_count);
    for (std::size_t i = 0; i < given.cors_origin_count; ++i)
        origins.push_back(text(given.cors_origins[i]));

    lantern::ServerOptions made;
    made.uid          = text(given.uid);
    made.name         = text(given.name);
    made.base         = base;
    made.cors_origins = origins;
    if (given.scheme != nullptr && given.scheme[0] != '\0')
        made.scheme = text(given.scheme);
    made.hsts = given.hsts;
    if (given.hsts_max_age != 0)
        made.hsts_max_age = given.hsts_max_age;
    made.compression = !given.no_compression;
    if (given.compression_min != 0)
        made.compression_min = given.compression_min;
    if (given.page_limit != 0)
        made.page_limit = given.page_limit;
    if (given.default_page_size != 0)
        made.default_page_size = given.default_page_size;
    if (given.cursor_lifetime != 0)
        made.cursor_lifetime = given.cursor_lifetime;
    made.software_name    = text(given.software_name);
    made.software_version = text(given.software_version);
    made.motd             = text(given.motd);

    // What the server says of itself (§ 4.2): copied by the core
    lantern::Vector<lantern::LocalizedText> motds { lantern::Allocator(resource.get()) };
    lantern::Vector<lantern::LocalizedText> texts { lantern::Allocator(resource.get()) };
    if (!localized(given.motds, given.motd_count, motds))
        return usage(error, "motds, or a text of it, is NULL");
    made.motds = motds;
    if (given.language != nullptr && given.language[0] != '\0')
        made.language = text(given.language);
    if (given.about != nullptr)
    {
        made.about = about_of(*given.about, texts);
        if (!made.about)
            return usage(error, "about has a NULL text or a NULL icon");
    }

    // Tokens, pairing and signatures: the app's store, borrowed
    if (given.accounts == nullptr && (given.require_auth || given.bound_only))
        return usage(error, "require_auth and bound_only need accounts");
    if (given.accounts != nullptr)
    {
        made.accounts     = given.accounts->impl;
        made.require_auth = given.require_auth;
        made.bound_only   = given.bound_only;
        made.admin        = !given.no_admin;
        if (given.skew != 0)
            made.skew = given.skew;
        if (given.nonce_limit != 0)
            made.nonce_limit = given.nonce_limit;
        if (given.verify != nullptr && given.verify[0] != '\0')
            made.verify = text(given.verify);
        if (given.spki != nullptr)
            made.spki = digest_of(given.spki);
        made.token_lifetime = given.token_lifetime;
        if (given.pairing_interval != 0)
            made.pairing_interval = given.pairing_interval;
        if (given.pairing_expires != 0)
            made.pairing_expires = given.pairing_expires;
        if (given.pairing_requests != 0)
            made.pairing_requests = given.pairing_requests;
        if (given.pairing_window != 0)
            made.pairing_window = given.pairing_window;
        if (given.invitation_attempts != 0)
            made.invitation_attempts = given.invitation_attempts;
        if (given.invitation_window != 0)
            made.invitation_window = given.invitation_window;
    }

    // Requests for games (§ 11): the app's store, borrowed
    if (given.requests != nullptr && given.accounts == nullptr)
        return usage(error, "requests need accounts");
    if (given.requests != nullptr)
    {
        made.requests        = given.requests->impl;
        made.settle_requests = !given.no_settle_requests;
    }

    // Save backups (§ 9): the app's store, borrowed
    if (given.saves != nullptr && given.accounts == nullptr)
        return usage(error, "saves need accounts");
    if (given.saves != nullptr)
        made.saves = given.saves->impl;
    if (given.save_body != 0)
        made.save_limits.body = given.save_body;
    if (given.save_size != 0)
        made.save_limits.size = given.save_size;
    if (given.save_chunk != 0)
        made.save_limits.chunk = given.save_chunk;
    if (given.saves_kept != 0)
        made.save_limits.kept = given.saves_kept;
    if (given.upload_hours != 0)
        made.save_limits.upload_hours = given.upload_hours;
    if (given.saves_total_size != 0)
        made.save_limits.total = given.saves_total_size;
    made.encrypted_saves = !given.no_encrypted_saves;

    // Sync (§ 20): the app's store, borrowed
    if (given.sync != nullptr && given.accounts == nullptr)
        return usage(error, "sync needs accounts");
    if (given.sync != nullptr)
        made.sync = given.sync->impl;

    // What the devices did (§ 5.8) and the messages (§ 5.9): the app's stores, borrowed
    if ((given.activity != nullptr || given.messages != nullptr) && given.accounts == nullptr)
        return usage(error, "activity and messages need accounts");
    if (given.activity != nullptr)
        made.activity = given.activity->impl;
    if (given.activity_days != 0)
        made.activity_days = given.activity_days;
    if (given.messages != nullptr)
        made.messages = given.messages->impl;
    if (given.message_size != 0)
        made.message_limits.size = given.message_size;
    if (given.messages_per_minute != 0)
        made.message_limits.per_minute = given.messages_per_minute;
    if (given.messages_per_day != 0)
        made.message_limits.per_day = given.messages_per_day;
    if (given.messages_kept != 0)
        made.message_limits.kept = given.messages_kept;
    if (given.message_days != 0)
        made.message_limits.days = given.message_days;
    if (given.message_parts != nullptr)
    {
        auto parts = message_parts_of(*given.message_parts, lantern::Allocator(resource.get()));
        if (!parts)
            return fail(error, parts.error());
        if (parts->image != 0 && given.messages != nullptr && !given.messages->images)
            return usage(error, no_images);
        made.message_parts = std::move(*parts);
    }

    // The apps' own backups (§ 9.5): the app's store, borrowed
    if (given.app_backups != nullptr && given.accounts == nullptr)
        return usage(error, "app_backups need accounts");
    if (given.app_backups != nullptr)
        made.app_backups = given.app_backups->impl;
    const auto mode = app_backups_mode_of(given.app_backups_mode);
    if (!mode)
        return usage(error, "app_backups_mode is not one of LANTERN_APP_BACKUPS_*");
    made.app_backups_mode  = *mode;
    const auto parts_asked = app_backup_parts_of(given.app_backup_parts);
    if (!parts_asked)
        return usage(error, "app_backup_parts is not one of LANTERN_APP_BACKUP_PARTS_*");
    if (*parts_asked != lantern::AppBackupParts::none
        && (given.app_backups == nullptr || !given.app_backups->forgets_parts))
        return usage(error, forgetting_store);
    made.app_backup_parts    = *parts_asked;
    made.saves_new           = !given.saves_closed;
    const auto backups_level = service_level_of(given.app_backups_level);
    const auto saves_level   = service_level_of(given.saves_level);
    if (!backups_level || !saves_level)
        return usage(error, "app_backups_level or saves_level is not one of LANTERN_SERVICE_LEVEL_*");
    const auto groups_level = service_level_of(given.groups_level);
    if (!groups_level)
        return usage(error, "groups_level is not one of LANTERN_SERVICE_LEVEL_*");
    made.services = { *backups_level, *saves_level, *groups_level };

    // One account's devices together (§ 28): the app's store, borrowed
    if (given.groups != nullptr && given.accounts == nullptr)
        return usage(error, "groups need accounts");
    if (given.groups != nullptr)
        made.groups = given.groups->impl;
    made.groups_on  = !given.groups_off;
    made.groups_new = !given.groups_closed;
    if (given.app_backups_kept != 0)
        made.app_backup_limits.kept = given.app_backups_kept;
    if (given.app_backup_size != 0)
        made.app_backup_limits.size = given.app_backup_size;
    if (given.app_backups_total != 0)
        made.app_backup_limits.total = given.app_backups_total;

    // Telemetry (§ 5.10): the app's store, borrowed; its settings and the lists' titles, copied by the core
    if (given.telemetry != nullptr && given.accounts == nullptr)
        return usage(error, "telemetry needs accounts");
    if (given.telemetry != nullptr)
        made.telemetry = given.telemetry->impl;
    if (given.telemetry_settings != nullptr)
    {
        auto settings = telemetry_settings_of(*given.telemetry_settings);
        if (!settings)
            return fail(error, settings.error());
        made.telemetry_settings = std::move(*settings);
    }
    if (!take_asks(made.telemetry_settings, given.telemetry_asks))
        return usage(error, "telemetry_asks: a section or a use that is not one of LANTERN_*");
    if (given.ranking_titles == nullptr && given.ranking_title_count != 0)
        return usage(error, "ranking_titles is NULL");
    lantern::Vector<lantern::RankingTitle> titles { lantern::Allocator(resource.get()) };
    lantern::Vector<lantern::Vector<lantern::LocalizedText>> title_texts { lantern::Allocator(
        resource.get()) };
    title_texts.reserve(given.ranking_title_count);
    for (const lantern_ranking_title& title : std::span(given.ranking_titles, given.ranking_title_count))
    {
        std::optional<lantern::Ranking> ranking;
        for (const lantern::Ranking kind : lantern::ranking_kinds)
        {
            if (bits_of(lantern::Rankings { kind }) == title.ranking)
                ranking = kind;
        }
        auto& texts_of = title_texts.emplace_back();
        if (!ranking || !localized(title.texts, title.text_count, texts_of))
            return usage(error, "a ranking title without one list, or with a NULL text");
        titles.push_back({ *ranking, text(title.title), texts_of });
    }
    made.ranking_titles = titles;

    // Differential updates (§ 22) and peers (§ 19.3)
    made.deltas = given.deltas;
    if (given.grant_seed != nullptr)
    {
        std::array<std::uint8_t, 32> seed {};
        std::memcpy(seed.data(), given.grant_seed, seed.size());
        made.grant_seed = seed;
        lantern::secure_wipe(seed);
    }
    if (given.grant_lifetime != 0)
        made.grant_lifetime = given.grant_lifetime;

    // Events (§ 18): the app's HTTP server steps the streams and holds the long polls
    made.events = given.events;
    if (given.heartbeat != 0)
        made.heartbeat = given.heartbeat;
    if (given.event_streams != 0)
        made.event_streams = given.event_streams;
    if (given.wait_limit != 0)
        made.wait_limit = given.wait_limit;
    if (given.events_kept != 0)
        made.events_kept = given.events_kept;
    if (given.stream_lifetime != 0)
        made.stream_lifetime = given.stream_lifetime;

    // What outlives a restart beside the stores: what the cursors are sealed with, and the events' journal
    if (given.event_log != nullptr && !given.events)
        return usage(error, "event_log needs events");
    if (given.event_log != nullptr)
        made.event_log = &given.event_log->log;
    if (given.secret != nullptr)
    {
        std::array<std::uint8_t, 32> secret {};
        std::memcpy(secret.data(), given.secret, secret.size());
        made.secret = secret;
        lantern::secure_wipe(secret);
    }

    const lantern::Allocator memory(resource.get());
    // A maintenance (§ 4.4) tells the app
    auto told = std::allocate_shared<lantern_server::Told>(
        std::pmr::polymorphic_allocator<lantern_server::Told>(resource.get()));
    told->told                = given.maintenance_told;
    told->user                = given.maintenance_user;
    made.maintenance_observer = told.get();
    made.line                 = line_of(given.line);
    // Permits (§ 27): the app's store, borrowed; the core says what they need
    if (given.offline != nullptr)
        made.offline = given.offline->impl;
    if (given.offline_settings != nullptr)
        made.offline_settings = offline_settings_of(*given.offline_settings);
    made.offline_app = offline_app_of(given.offline_app);
    library->base.assign(base);
    auto server = lantern::Server::create(*library, made, *random, *clock, memory);
    if (made.secret)
        lantern::secure_wipe(*made.secret);
    if (!server)
        return fail(error, server.error());
    library->attached = true;
    *out = box_new<lantern_server>(resource.get(), resource.get(), std::move(told), std::move(*server),
        given.messages != nullptr && given.messages->images,
        given.app_backups != nullptr && given.app_backups->forgets_parts);
    return ok(error);
}

LANTERN_API void lantern_server_free(lantern_server* server)
{
    unbox(server);
}

LANTERN_API lantern_str lantern_server_base(const lantern_server* server)
{
    if (server == nullptr)
        return empty_str();
    const std::string_view base = server->server.base();
    return { base.data(), base.size() };
}

LANTERN_API lantern_status lantern_server_settle_requests(
    const lantern_server* server, size_t* settled, lantern_error* error)
{
    if (settled != nullptr)
        *settled = 0;
    if (server == nullptr)
        return usage(error, "server is NULL");
    auto done = server->server.settle_requests();
    if (!done)
        return fail(error, done.error());
    if (settled != nullptr)
        *settled = *done;
    return ok(error);
}

namespace
{

// The changes the app tells, as the server core reads them (the ratings of each kept in `ratings`, which
// must not move: it is reserved), handed to `deliver`.
template <class Deliver>
void deliver_changes(
    Resource* memory, const lantern_library_change* changes, std::size_t count, Deliver deliver)
{
    if (changes == nullptr || count == 0)
        return;
    const lantern::Allocator allocator(memory);
    const auto view_of = [](lantern_str value) {
        return value.data == nullptr ? std::string_view() : std::string_view(value.data, value.size);
    };
    lantern::Vector<lantern::Vector<lantern::Rating>> ratings(allocator);
    ratings.reserve(count);
    lantern::Vector<lantern::LibraryChange> out(allocator);
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i)
    {
        const lantern_library_change given = copy_struct(&changes[i]);
        lantern::LibraryChange change;
        change.family   = view_of(given.family);
        change.platform = view_of(given.platform);
        change.title_id = view_of(given.title_id);
        if (given.rating_count > 0 && given.ratings != nullptr)
        {
            ratings.emplace_back();
            for (std::size_t r = 0; r < given.rating_count; ++r)
            {
                ratings.back().emplace_back();
                ratings.back().back().system.assign(text(given.ratings[r].system));
                ratings.back().back().rating.assign(text(given.ratings[r].rating));
            }
            change.ratings = &ratings.back();
        }
        out.push_back(change);
    }
    deliver(std::span<const lantern::LibraryChange>(out.data(), out.size()));
}

} // namespace

LANTERN_API void lantern_library_observer_changed(
    lantern_library_observer* observer, const lantern_library_change* changes, size_t count)
{
    if (observer == nullptr || observer->target == nullptr)
        return;
    deliver_changes(observer->memory, changes, count,
        [&](std::span<const lantern::LibraryChange> list) { observer->target->library_changed(list); });
}

LANTERN_API void lantern_server_library_changed(
    const lantern_server* server, const lantern_library_change* changes, size_t count)
{
    if (server == nullptr)
        return;
    deliver_changes(server->resource.get(), changes, count,
        [&](std::span<const lantern::LibraryChange> list) { server->server.library_changed(list); });
}

LANTERN_API void lantern_server_shutdown(const lantern_server* server)
{
    if (server != nullptr)
        server->server.shutdown();
}

LANTERN_API uint64_t lantern_server_event_mark(const lantern_server* server)
{
    return server == nullptr ? 0 : server->server.event_mark();
}

namespace
{

// Gives `answer` the request as the core reads it. `answer` returns whether there is a response, which it
// writes in what it is given; without one, `*out` stays NULL.
template <typename Answer>
lantern_status answer_with(const lantern_server* server, const lantern_server_request* request,
    lantern_server_response** out, lantern_error* error, const Answer& answer)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (server == nullptr || request == nullptr)
        return usage(error, "server and request are required");
    const lantern_server_request given = copy_struct(request);
    const auto view_of                 = [](lantern_str value) {
        return value.data == nullptr ? std::string_view() : std::string_view(value.data, value.size);
    };
    if (given.header_count > 0 && given.headers == nullptr)
        return usage(error, "headers is NULL");
    if (given.body_size > 0 && given.body == nullptr)
        return usage(error, "body is NULL");

    Resource* memory                   = server->resource.get();
    const lantern::Allocator allocator = lantern::Allocator(memory);
    const std::string_view method      = view_of(given.method);
    const std::string_view target      = view_of(given.target);
    if (method.empty())
        return usage(error, "method is empty");

    lantern::Vector<lantern::Header> headers(allocator);
    headers.reserve(given.header_count);
    for (std::size_t i = 0; i < given.header_count; ++i)
        headers.push_back({ view_of(given.headers[i].name), view_of(given.headers[i].value) });

    lantern::ServerResponse response(allocator);
    auto parsed = lantern::parse_target(target, allocator);
    if (!parsed)
    {
        response = lantern::problem_response(400, lantern::Code::bad_request,
            "The request target is not a path this server can read.", allocator);
    }
    else
    {
        lantern::Vector<lantern::QueryParam> query(allocator);
        query.reserve(parsed->query.size());
        for (const auto& [name, value] : parsed->query)
            query.push_back({ name, value });
        lantern::ServerRequest handed;
        handed.method  = method;
        handed.path    = parsed->path;
        handed.query   = query;
        handed.headers = headers;
        handed.body
            = std::span<const std::byte>(reinterpret_cast<const std::byte*>(given.body), given.body_size);
        handed.scheme    = view_of(given.scheme);
        handed.target    = target;
        handed.remote    = view_of(given.remote);
        handed.resumed   = given.resumed;
        handed.waited_ms = given.waited_ms;
        if (!answer(handed, response))
            return ok(error);
    }
    *out = box_new<lantern_server_response>(memory, memory, server->told, std::move(response));
    return ok(error);
}

} // namespace

LANTERN_API lantern_status lantern_server_handle(const lantern_server* server,
    const lantern_server_request* request, lantern_server_response** out, lantern_error* error)
{
    return answer_with(server, request, out, error,
        [&](const lantern::ServerRequest& handed, lantern::ServerResponse& response) {
            response = server->server.handle(handed);
            return true;
        });
}

LANTERN_API lantern_status lantern_server_plan_maintenance(const lantern_server* server,
    const lantern_planned_maintenance* plan, int64_t* start, lantern_error* error)
{
    if (server == nullptr || plan == nullptr)
        return usage(error, "server and plan are required");
    const lantern_planned_maintenance given = copy_struct(plan);
    const lantern::Allocator memory(server->resource.get());
    lantern::Vector<lantern::LocalizedText> texts(memory);
    if (!localized(given.texts, given.text_count, texts))
        return usage(error, "texts, or a text of it, is NULL");
    if (given.open == nullptr && given.open_count != 0)
        return usage(error, "open is NULL");
    lantern::PlannedMaintenance made;
    if (given.start != 0)
        made.start = given.start;
    if (given.end != 0)
        made.end = given.end;
    made.text  = lantern::String(text(given.text), memory);
    made.texts = lantern::Vector<lantern::MaintenanceText>(memory);
    for (const lantern::LocalizedText& words : texts)
        made.texts.push_back(
            { lantern::String(words.language, memory), lantern::String(words.text, memory) });
    if (given.open != nullptr)
    {
        made.open = lantern::Vector<lantern::String>(memory);
        for (const char* family : std::span(given.open, given.open_count))
            made.open.emplace_back(text(family));
    }
    if (given.no_grace)
        made.grace = 0;
    else if (given.grace != 0)
        made.grace = given.grace;
    if (given.spread != 0)
        made.spread = given.spread;
    if (given.longest != 0)
        made.longest = given.longest;
    made.admin      = !given.closed_to_admin;
    made.accounts   = !given.accounts_unread;
    const auto kept = server->server.plan_maintenance(made, memory);
    if (!kept)
        return fail(error, kept.error());
    if (start != nullptr)
        *start = kept->start.value_or(0);
    return ok(error);
}

LANTERN_API void lantern_server_stop_maintenance(const lantern_server* server)
{
    if (server != nullptr)
        server->server.stop_maintenance();
}

LANTERN_API bool lantern_server_planned_maintenance(
    const lantern_server* server, bool* active, int64_t* start, int64_t* end)
{
    const auto plan = server == nullptr
        ? std::nullopt
        : server->server.planned_maintenance(lantern::Allocator(server->resource.get()));
    if (active != nullptr)
        *active = plan && server->server.in_maintenance();
    if (start != nullptr)
        *start = plan ? plan->start.value_or(0) : 0;
    if (end != nullptr)
        *end = plan ? plan->end.value_or(0) : 0;
    return plan.has_value();
}

LANTERN_API void lantern_server_follow_maintenance(const lantern_server* server)
{
    if (server != nullptr)
        server->server.follow_maintenance();
}

LANTERN_API lantern_status lantern_server_check_open(const lantern_server* server,
    const lantern_server_request* request, lantern_str family, lantern_str file, uint64_t length,
    lantern_server_response** out, lantern_error* error)
{
    const auto view_of = [](lantern_str value) {
        return std::string_view(value.data, value.data == nullptr ? 0 : value.size);
    };
    std::optional<lantern::SentFile> sent;
    if (!view_of(file).empty())
        sent = lantern::SentFile { view_of(file), length };
    return answer_with(server, request, out, error,
        [&](const lantern::ServerRequest& handed, lantern::ServerResponse& response) {
            auto closed = server->server.check_open(handed, view_of(family), sent);
            if (closed)
                response = std::move(*closed);
            return closed.has_value();
        });
}

LANTERN_API void lantern_server_response_free(lantern_server_response* response)
{
    unbox(response);
}

LANTERN_API uint16_t lantern_server_response_status(const lantern_server_response* response)
{
    return response == nullptr ? uint16_t { 0 } : response->response.status;
}

LANTERN_API size_t lantern_server_response_header_count(const lantern_server_response* response)
{
    return response == nullptr ? 0 : response->response.headers.entries().size();
}

LANTERN_API lantern_header lantern_server_response_header(
    const lantern_server_response* response, size_t index)
{
    if (response == nullptr || index >= response->response.headers.entries().size())
        return { empty_str(), empty_str() };
    const auto& entry = response->response.headers.entries()[index];
    return { view(entry.first), view(entry.second) };
}

LANTERN_API lantern_str lantern_server_response_body(const lantern_server_response* response)
{
    return response == nullptr ? empty_str() : view(response->response.body);
}

LANTERN_API bool lantern_server_response_file(const lantern_server_response* response, uint64_t* length)
{
    if (response == nullptr || !response->response.file)
        return false;
    if (length != nullptr)
        *length = response->response.file->length;
    return true;
}

LANTERN_API lantern_status lantern_server_response_read_file(lantern_server_response* response,
    uint64_t position, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    if (read == nullptr)
        return usage(error, "read is NULL");
    *read = 0;
    if (response == nullptr || (out == nullptr && size > 0))
        return usage(error, "response and out are required");
    if (!response->response.file)
        return usage(error, "the answer has no file");
    const lantern::ServerFile& file = *response->response.file;
    if (position >= file.length || size == 0)
        return ok(error);
    const std::size_t wanted
        = static_cast<std::size_t>(std::min<std::uint64_t>(size, file.length - position));
    auto got = file.reader->read(
        file.offset + position, std::span<std::byte>(reinterpret_cast<std::byte*>(out), wanted));
    if (!got)
        return fail(error, got.error());
    *read = *got;
    return ok(error);
}

LANTERN_API bool lantern_server_response_hold(
    const lantern_server_response* response, uint32_t* ms, uint64_t* mark)
{
    if (response == nullptr || response->response.hold_ms == 0)
        return false;
    if (ms != nullptr)
        *ms = response->response.hold_ms;
    if (mark != nullptr)
        *mark = response->response.hold_mark;
    return true;
}

LANTERN_API bool lantern_server_response_is_stream(const lantern_server_response* response)
{
    return response != nullptr && response->response.stream != nullptr;
}

LANTERN_API bool lantern_server_response_step(
    lantern_server_response* response, uint64_t now_ms, lantern_str* out, lantern_error* error)
{
    if (out != nullptr)
        *out = empty_str();
    if (response == nullptr || response->response.stream == nullptr)
    {
        usage(error, "the response is no stream");
        return false;
    }
    response->chunk.clear();
    const bool more = response->response.stream->step(now_ms, response->chunk);
    if (out != nullptr)
        *out = str(response->chunk);
    ok(error);
    return more;
}

LANTERN_API const char* lantern_server_status_text(uint16_t status)
{
    // The core's phrases are static text, NUL-terminated
    return lantern::status_text(status).data();
}
LANTERN_API lantern_status lantern_server_waiting_pairing(
    const lantern_server* server, lantern_str code, lantern_waiting_pairing** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (server == nullptr || (code.size > 0 && code.data == nullptr))
        return usage(error, "server and code are required");
    Resource* memory = server->resource.get();
    auto found       = server->server.waiting_pairing(
        std::string_view(code.data == nullptr ? "" : code.data, code.size), lantern::Allocator(memory));
    if (!found)
        return fail(error, found.error());
    if (!*found)
    {
        ok(error);
        return LANTERN_ABSENT;
    }
    *out = box_new<lantern_waiting_pairing>(memory, std::move(**found));
    return ok(error);
}

LANTERN_API void lantern_waiting_pairing_free(lantern_waiting_pairing* pairing)
{
    unbox(pairing);
}

LANTERN_API lantern_str lantern_waiting_pairing_get_code(const lantern_waiting_pairing* pairing)
{
    return pairing == nullptr ? empty_str() : view(pairing->pairing.code);
}

LANTERN_API lantern_str lantern_waiting_pairing_get_device(const lantern_waiting_pairing* pairing)
{
    return pairing == nullptr ? empty_str() : view(pairing->pairing.device);
}

LANTERN_API size_t lantern_waiting_pairing_get_scope_count(const lantern_waiting_pairing* pairing)
{
    return pairing == nullptr ? 0 : pairing->pairing.scopes.size();
}

LANTERN_API lantern_str lantern_waiting_pairing_get_scope_at(
    const lantern_waiting_pairing* pairing, size_t index)
{
    if (pairing == nullptr || index >= pairing->pairing.scopes.size())
        return empty_str();
    return view(pairing->pairing.scopes[index]);
}

LANTERN_API bool lantern_waiting_pairing_get_bound(const lantern_waiting_pairing* pairing)
{
    return pairing != nullptr && pairing->pairing.key.has_value();
}

LANTERN_API lantern_status lantern_server_approve_pairing(const lantern_server* server, lantern_str code,
    lantern_str account, const char* const* scopes, size_t scope_count, const lantern_allocator* allocator,
    lantern_strings** granted, lantern_error* error)
{
    if (granted != nullptr)
        *granted = nullptr;
    if (server == nullptr || (code.size > 0 && code.data == nullptr)
        || (account.size > 0 && account.data == nullptr) || (scope_count > 0 && scopes == nullptr))
        return usage(error, "server, code and account are required");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    lantern::Vector<std::string_view> wanted { lantern::Allocator(resource.get()) };
    wanted.reserve(scope_count);
    for (std::size_t i = 0; i < scope_count; ++i)
    {
        if (scopes[i] == nullptr)
            return usage(error, "a scope is NULL");
        wanted.emplace_back(scopes[i]);
    }
    const auto as_view = [](lantern_str value) {
        return value.data == nullptr ? std::string_view() : std::string_view(value.data, value.size);
    };
    auto done = server->server.approve_pairing(
        as_view(code), as_view(account), wanted, lantern::Allocator(resource.get()));
    if (!done)
        return fail(error, done.error());
    if (!*done)
    {
        ok(error);
        return LANTERN_ABSENT;
    }
    if (granted != nullptr)
        *granted = reinterpret_cast<lantern_strings*>(
            box_new<lantern::Vector<lantern::String>>(resource.get(), std::move(**done)));
    return ok(error);
}

LANTERN_API lantern_status lantern_server_refuse_pairing(
    const lantern_server* server, lantern_str code, lantern_error* error)
{
    if (server == nullptr || (code.size > 0 && code.data == nullptr))
        return usage(error, "server and code are required");
    auto done
        = server->server.refuse_pairing(std::string_view(code.data == nullptr ? "" : code.data, code.size));
    if (!done)
        return fail(error, done.error());
    ok(error);
    return *done ? LANTERN_OK : LANTERN_ABSENT;
}

LANTERN_API lantern_telemetry_choices lantern_waiting_pairing_get_agreed(
    const lantern_waiting_pairing* pairing)
{
    if (pairing == nullptr)
        return {};
    return { bits_of(pairing->pairing.agreed.sections), bits_of(pairing->pairing.agreed.uses) };
}

LANTERN_API uint32_t lantern_waiting_pairing_get_agreed_services(const lantern_waiting_pairing* pairing)
{
    return pairing == nullptr ? 0 : bits_of(pairing->pairing.agreed_services);
}

LANTERN_API lantern_status lantern_server_saw_pairing(
    const lantern_server* server, lantern_str code, lantern_error* error)
{
    if (server == nullptr || (code.size > 0 && code.data == nullptr))
        return usage(error, "server and code are required");
    auto done
        = server->server.saw_pairing(std::string_view(code.data == nullptr ? "" : code.data, code.size));
    if (!done)
        return fail(error, done.error());
    ok(error);
    return *done ? LANTERN_OK : LANTERN_ABSENT;
}

LANTERN_API lantern_status lantern_server_pairing_left(
    const lantern_server* server, lantern_str code, uint32_t* seconds, lantern_error* error)
{
    if (server == nullptr || seconds == nullptr || (code.size > 0 && code.data == nullptr))
        return usage(error, "server, code and seconds are required");
    auto left
        = server->server.pairing_left(std::string_view(code.data == nullptr ? "" : code.data, code.size));
    if (!left)
        return fail(error, left.error());
    ok(error);
    if (!*left)
        return LANTERN_ABSENT;
    *seconds = **left;
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_server_held_devices(const lantern_server* server, lantern_str user,
    const lantern_allocator* allocator, lantern_strings** ids, lantern_error* error)
{
    if (ids == nullptr)
        return usage(error, "ids is NULL");
    *ids = nullptr;
    if (server == nullptr || (user.size > 0 && user.data == nullptr))
        return usage(error, "server is required");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    const lantern::Allocator memory(resource.get());
    auto held = server->server.held_devices(
        std::string_view(user.data == nullptr ? "" : user.data, user.size), memory);
    if (!held)
        return fail(error, held.error());
    lantern::Vector<lantern::String> found { memory };
    for (const lantern::PairedDevice& device : *held)
        found.emplace_back(device.id);
    *ids = reinterpret_cast<lantern_strings*>(
        box_new<lantern::Vector<lantern::String>>(resource.get(), std::move(found)));
    return ok(error);
}

LANTERN_API lantern_status lantern_server_revoke_device(
    const lantern_server* server, const char* id, lantern_error* error)
{
    if (server == nullptr || id == nullptr)
        return usage(error, "server and id are required");
    auto found = server->server.revoke_device(id);
    if (!found)
        return fail(error, found.error());
    ok(error);
    return *found ? LANTERN_OK : LANTERN_ABSENT;
}

LANTERN_API lantern_status lantern_server_delete_account(
    const lantern_server* server, const char* name, lantern_error* error)
{
    if (server == nullptr || name == nullptr)
        return usage(error, "server and name are required");
    auto found = server->server.delete_account(name);
    if (!found)
        return fail(error, found.error());
    ok(error);
    return *found ? LANTERN_OK : LANTERN_ABSENT;
}

LANTERN_API bool lantern_server_saves_new(const lantern_server* server)
{
    return server != nullptr && server->server.saves_new();
}

LANTERN_API lantern_status lantern_server_set_saves_new(
    const lantern_server* server, bool taken, lantern_error* error)
{
    if (server == nullptr)
        return usage(error, "server is required");
    server->server.set_saves_new(taken);
    return ok(error);
}

LANTERN_API lantern_status lantern_server_set_service_levels(const lantern_server* server,
    lantern_service_level app_backups, lantern_service_level saves, lantern_error* error)
{
    if (server == nullptr)
        return usage(error, "server is required");
    const auto backups_level = service_level_of(app_backups);
    const auto saves_level   = service_level_of(saves);
    if (!backups_level || !saves_level)
        return usage(error, "a level is not one of LANTERN_SERVICE_LEVEL_*");
    lantern::ServiceLevels levels = server->server.service_levels();
    levels.app_backups            = *backups_level;
    levels.saves                  = *saves_level;
    if (auto set = server->server.set_service_levels(levels); !set)
        return fail(error, set.error());
    return ok(error);
}

LANTERN_API bool lantern_server_groups_on(const lantern_server* server)
{
    return server != nullptr && server->server.groups_on();
}

LANTERN_API lantern_status lantern_server_set_groups_on(
    const lantern_server* server, bool on, lantern_error* error)
{
    if (server == nullptr)
        return usage(error, "server is NULL");
    if (auto set = server->server.set_groups_on(on); !set)
        return fail(error, set.error());
    return ok(error);
}

LANTERN_API bool lantern_server_groups_new(const lantern_server* server)
{
    return server != nullptr && server->server.groups_new();
}

LANTERN_API lantern_status lantern_server_set_groups_new(
    const lantern_server* server, bool taken, lantern_error* error)
{
    if (server == nullptr)
        return usage(error, "server is NULL");
    server->server.set_groups_new(taken);
    return ok(error);
}

LANTERN_API lantern_status lantern_server_set_groups_level(
    const lantern_server* server, lantern_service_level level, lantern_error* error)
{
    if (server == nullptr)
        return usage(error, "server is NULL");
    const auto chosen = service_level_of(level);
    if (!chosen)
        return usage(error, "level is not one of LANTERN_SERVICE_LEVEL_*");
    lantern::ServiceLevels levels = server->server.service_levels();
    levels.groups                 = *chosen;
    if (auto set = server->server.set_service_levels(levels); !set)
        return fail(error, set.error());
    return ok(error);
}

LANTERN_API lantern_app_backups_mode lantern_server_app_backups_mode(const lantern_server* server)
{
    if (server == nullptr)
        return LANTERN_APP_BACKUPS_OFF;
    switch (server->server.app_backups_mode())
    {
        case lantern::AppBackupsMode::open:
            return LANTERN_APP_BACKUPS_OPEN;
        case lantern::AppBackupsMode::closed:
            return LANTERN_APP_BACKUPS_CLOSED;
        case lantern::AppBackupsMode::off:
            break;
    }
    return LANTERN_APP_BACKUPS_OFF;
}

LANTERN_API lantern_status lantern_server_set_app_backups_mode(
    const lantern_server* server, lantern_app_backups_mode mode, lantern_error* error)
{
    if (server == nullptr)
        return usage(error, "server is NULL");
    const auto chosen = app_backups_mode_of(mode);
    if (!chosen)
        return usage(error, "mode is not one of LANTERN_APP_BACKUPS_*");
    if (auto set = server->server.set_app_backups_mode(*chosen); !set)
        return fail(error, set.error());
    return ok(error);
}

LANTERN_API lantern_app_backup_parts lantern_server_app_backup_parts(const lantern_server* server)
{
    return server == nullptr ? LANTERN_APP_BACKUP_PARTS_NONE
                             : static_cast<lantern_app_backup_parts>(server->server.app_backup_parts());
}

LANTERN_API lantern_status lantern_server_set_app_backup_parts(
    const lantern_server* server, lantern_app_backup_parts asked, lantern_error* error)
{
    if (server == nullptr)
        return usage(error, "server is NULL");
    const auto chosen = app_backup_parts_of(asked);
    if (!chosen)
        return usage(error, "asked is not one of LANTERN_APP_BACKUP_PARTS_*");
    if (*chosen != lantern::AppBackupParts::none && !server->forgets_parts)
        return usage(error, forgetting_store);
    if (auto set = server->server.set_app_backup_parts(*chosen); !set)
        return fail(error, set.error());
    return ok(error);
}

LANTERN_API size_t lantern_kept_messages_count(const lantern_kept_messages* messages)
{
    return messages == nullptr ? 0 : messages->items.size();
}

LANTERN_API bool lantern_kept_messages_at(
    const lantern_kept_messages* messages, size_t index, lantern_message_info* out)
{
    if (messages == nullptr || out == nullptr || index >= messages->items.size())
        return false;
    give_struct(message_info_of(messages->items[index], messages->json[index]), out);
    return true;
}

LANTERN_API void lantern_kept_messages_free(lantern_kept_messages* messages)
{
    unbox(messages);
}

LANTERN_API lantern_status lantern_server_write_message(const lantern_server* server,
    const lantern_server_message* message, const lantern_allocator* allocator, lantern_kept_messages** out,
    lantern_error* error)
{
    if (out != nullptr)
        *out = nullptr;
    if (server == nullptr || message == nullptr)
        return usage(error, "server and message are required");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    const lantern::Allocator memory(resource.get());
    auto kept = server->server.write_message(server_message_of(*message, memory), memory);
    if (!kept)
        return fail(error, kept.error());
    if (out != nullptr)
    {
        lantern::Vector<lantern::StoredMessage> items(memory);
        items.push_back(std::move(*kept));
        *out = box_new<lantern_kept_messages>(resource.get(), std::move(items));
    }
    return ok(error);
}

LANTERN_API lantern_status lantern_server_write_to_consoles(const lantern_server* server,
    const lantern_server_message* message, const lantern_kept_telemetry* entries, const size_t* chosen,
    size_t chosen_count, const lantern_allocator* allocator, lantern_kept_messages** out,
    lantern_error* error)
{
    if (out != nullptr)
        *out = nullptr;
    if (server == nullptr || message == nullptr || entries == nullptr)
        return usage(error, "server, message and entries are required");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    const lantern::Allocator memory(resource.get());
    lantern::Vector<lantern::StoredTelemetry> some(memory);
    if (chosen != nullptr)
    {
        some.reserve(chosen_count);
        for (const std::size_t index : std::span(chosen, chosen_count))
        {
            if (index >= entries->items.size())
                return usage(error, "chosen has an index beyond the entries");
            some.push_back(entries->items[index]);
        }
    }
    else if (chosen_count != 0)
        return usage(error, "chosen is NULL"); // a mistake never writes to everyone
    auto kept = server->server.write_to_consoles(
        server_message_of(*message, memory), chosen != nullptr ? some : entries->items, memory);
    if (!kept)
        return fail(error, kept.error());
    if (out != nullptr)
        *out = box_new<lantern_kept_messages>(resource.get(), std::move(*kept));
    return ok(error);
}

LANTERN_API lantern_status lantern_server_messages(const lantern_server* server, const char* user,
    const lantern_allocator* allocator, lantern_kept_messages** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (server == nullptr)
        return usage(error, "server is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto read = server->server.messages(text(user), lantern::Allocator(resource.get()));
    if (!read)
        return fail(error, read.error());
    *out = box_new<lantern_kept_messages>(resource.get(), std::move(*read));
    return ok(error);
}

LANTERN_API void lantern_message_parts_all(lantern_message_parts* out)
{
    give_message_parts(lantern::MessageParts::all(), out);
}

LANTERN_API void lantern_server_message_parts(const lantern_server* server, lantern_message_parts* out)
{
    if (server == nullptr)
    {
        give_struct(lantern_message_parts {}, out);
        return;
    }
    give_message_parts(server->server.message_parts(lantern::Allocator(server->resource.get())), out);
}

LANTERN_API lantern_status lantern_server_set_message_parts(
    const lantern_server* server, const lantern_message_parts* parts, lantern_error* error)
{
    if (server == nullptr || parts == nullptr)
        return usage(error, "server and parts are required");
    const auto chosen = message_parts_of(*parts, lantern::Allocator(server->resource.get()));
    if (!chosen)
        return fail(error, chosen.error());
    if (chosen->image != 0 && !server->images)
        return usage(error, no_images);
    if (auto set = server->server.set_message_parts(*chosen); !set)
        return fail(error, set.error());
    return ok(error);
}

LANTERN_API lantern_status lantern_server_keep_message_image(
    const lantern_server* server, const uint8_t* bytes, size_t size, uint8_t sha256[32], lantern_error* error)
{
    if (server == nullptr || bytes == nullptr || sha256 == nullptr)
        return usage(error, "server, bytes and sha256 are required");
    const auto kept = server->server.keep_message_image(std::as_bytes(std::span(bytes, size)));
    if (!kept)
        return fail(error, kept.error());
    copy_digest(*kept, sha256);
    return ok(error);
}

LANTERN_API lantern_status lantern_server_message_recipients(const lantern_server* server, const char* id,
    const lantern_allocator* allocator, lantern_kept_recipients** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (server == nullptr || id == nullptr)
        return usage(error, "server and id are required");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto read = server->server.message_recipients(id, lantern::Allocator(resource.get()));
    if (!read)
        return fail(error, read.error());
    *out = box_new<lantern_kept_recipients>(resource.get(), lantern_kept_recipients { std::move(*read) });
    return ok(error);
}

LANTERN_API size_t lantern_kept_recipients_count(const lantern_kept_recipients* recipients)
{
    return recipients == nullptr ? 0 : recipients->items.size();
}

LANTERN_API bool lantern_kept_recipients_at(
    const lantern_kept_recipients* recipients, size_t index, lantern_recipient_info* out)
{
    if (recipients == nullptr || out == nullptr || index >= recipients->items.size())
        return false;
    give_struct(recipient_info_of(recipients->items[index]), out);
    return true;
}

LANTERN_API void lantern_kept_recipients_free(lantern_kept_recipients* recipients)
{
    unbox(recipients);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
