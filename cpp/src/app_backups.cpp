// An app's own encrypted backups, the client's side (SPEC.md § 9.5): they are
// sealed and opened by encrypted_save.cpp.
#include <algorithm>
#include <array>

#include <lantern/client.hpp>
#include <lantern/encrypted_save.hpp>
#include <lantern/profiles.hpp>

#include "client_internal.hpp"

namespace lantern
{

using detail::add_query;
using detail::append_segment;

namespace
{

constexpr std::uint64_t smallest = save_header_size + save_tag_size; // nothing, encrypted: one empty chunk
constexpr std::size_t key_id_end = 16; // the first bytes and the key id
constexpr std::size_t piece      = save_chunk_size;

// A backup already in memory.
class SpanSource final : public UploadSource
{
  public:
    explicit SpanSource(std::span<const std::byte> bytes) noexcept
        : bytes_(bytes)
    {
    }
    Result<void> read(std::uint64_t offset, std::span<std::byte> out) override
    {
        std::ranges::copy(bytes_.subspan(static_cast<std::size_t>(offset), out.size()), out.begin());
        return {};
    }

  private:
    std::span<const std::byte> bytes_;
};

Result<void> append_homebrew(String& url, std::string_view homebrew)
{
    if (!is_homebrew_id(homebrew))
        return fail(Category::usage, "an app's backup is of a homebrew, by its id (SPEC.md 9.5)");
    return append_segment(url, homebrew);
}

// The id is the server's: one of dots alone would name another address, all of the homebrew's backups for
// ".".
Result<void> append_backup_id(String& url, std::string_view id)
{
    if (!is_core_id(id) || id.find_first_not_of('.') == std::string_view::npos)
        return fail(Category::usage, "not a backup's id (SPEC.md 9.5)");
    url.push_back('/');
    return append_segment(url, id);
}

// What the listing says is enough to refuse a backup this key cannot open for this homebrew (L-9.5-15).
Result<void> check_entry(std::string_view homebrew, const AppBackup& backup, const SaveKey& key)
{
    if (backup.homebrew != homebrew)
        return fail(Category::refused, "a backup of another homebrew (SPEC.md 9.5)");
    if (backup.encryption.scheme != app_backup_scheme)
        return fail(Category::refused, "a backup of a scheme this library does not open (SPEC.md 9.5)");
    const KeyIdText id = key.id_text();
    if (backup.encryption.key_id != std::string_view(id.data(), id.size()))
        return fail(Category::refused, "a backup encrypted with another save key (SPEC.md 9.5)");
    if (backup.size < smallest || backup.size > max_app_backup_size)
        return fail(Category::refused, "an app's backup is 104 bytes to 64 MiB (SPEC.md 9.5)");
    return {};
}

} // namespace

Read<AppBackups> Client::app_backups(const AppBackupsQuery& query)
{
    if (auto ok = ready(Family::app_backups); !ok)
        return std::unexpected(ok.error());
    if (!query.homebrew.empty() && !is_homebrew_id(query.homebrew))
        return fail(Category::usage, "an app's backup is of a homebrew, by its id (SPEC.md 9.5)");
    auto url   = api_url("/app-backups");
    bool first = true;
    add_query(*url, first, "homebrew", query.homebrew);
    add_query(*url, first, "platform", query.platform);
    add_query(*url, first, "page_size", query.page_size);
    add_query(*url, first, "cursor", query.cursor);
    return read<AppBackups>(Method::get, *url, read_app_backups);
}

bool Client::app_backups_open() const noexcept
{
    if (!handshake_ || offers(Family::app_backups) == 0)
        return false;
    return !handshake_->limits || handshake_->limits->app_backups_new.value_or(true);
}

Read<AppBackup> Client::send_app_backup(
    std::string_view homebrew, std::span<const std::byte> sealed, std::string_view platform)
{
    SpanSource source(sealed);
    return post_app_backup(homebrew, source, sealed.size(), sealed, platform);
}

Read<AppBackup> Client::send_app_backup(
    std::string_view homebrew, UploadSource& sealed, std::uint64_t size, std::string_view platform)
{
    return post_app_backup(homebrew, sealed, size, {}, platform);
}

Read<AppBackup> Client::post_app_backup(std::string_view homebrew, UploadSource& sealed, std::uint64_t size,
    std::span<const std::byte> whole, std::string_view platform)
{
    if (auto ok = ready(Family::app_backups); !ok) // L-9.5-2
        return std::unexpected(ok.error());
    if (!handshake_ || !app_backups_open()) // L-9.5-23
        return fail(Category::unsupported,
            "the server takes no new backup of an app: those it has can be read and erased (SPEC.md 9.5)");
    if (platform.empty() && platform_.empty())
        return fail(Category::usage, "an app's backup is sent for a platform (SPEC.md 4.3)");
    auto url = api_url("/app-backups/");
    if (auto added = append_homebrew(*url, homebrew); !added)
        return std::unexpected(added.error());
    bool first = true;
    add_query(*url, first, "platform", platform);

    // What is not encrypted never leaves (L-9.5-5)
    if (size < smallest)
        return fail(Category::unsupported, "not an app's whole encrypted backup (SPEC.md 9.5)");
    std::array<std::byte, key_id_end> head {};
    if (auto got = sealed.read(0, head); !got)
        return std::unexpected(got.error());
    const auto id = app_backup_key_id(head);
    if (!id)
        return std::unexpected(id.error());
    const auto announced = handshake_->limits ? handshake_->limits->app_backup_size : std::nullopt;
    if (size > std::min(announced.value_or(max_app_backup_size), max_app_backup_size))
        return fail(Category::limit, "an app's backup above limits.app_backup_size (SPEC.md 9.5)");

    // § 9.5: the scheme and the key id, in clear, and nothing else of it (L-9.5-3)
    String encryption(app_backup_scheme, allocator_);
    encryption.append("; key_id=");
    encryption.append(id->data(), id->size());
    const std::array<Header, 1> extra { Header { "Lantern-Save-Encryption", encryption } };
    Call call;
    call.method       = Method::post;
    call.url          = *url;
    call.content_type = "application/octet-stream";
    call.extra        = extra;

    Vector<std::byte> buffer(allocator_);
    if (whole.empty() && transport_->streams_bodies())
    {
        // Read once for its digest, which goes first, and once more as it is sent
        buffer.resize(static_cast<std::size_t>(std::min<std::uint64_t>(size, piece)));
        Sha256 hash;
        for (std::uint64_t at = 0; at < size;)
        {
            const auto part = std::span(buffer).first(
                static_cast<std::size_t>(std::min<std::uint64_t>(size - at, buffer.size())));
            if (auto got = sealed.read(at, part); !got)
                return std::unexpected(got.error());
            hash.update(std::span<const std::byte>(part));
            at += part.size();
        }
        buffer             = Vector<std::byte>(allocator_);
        call.source        = &sealed;
        call.source_size   = size;
        call.source_sha256 = hash.finish();
    }
    else if (whole.empty())
    {
        buffer.resize(static_cast<std::size_t>(size));
        if (auto got = sealed.read(0, buffer); !got)
            return std::unexpected(got.error());
        call.body = buffer;
    }
    else
        call.body = whole;
    return read<AppBackup>(call, read_app_backup);
}

Result<void> Client::open_app_backup(
    std::string_view homebrew, const AppBackup& backup, const SaveKey& key, DownloadSink& out)
{
    if (auto ok = ready(Family::app_backups); !ok)
        return ok;
    if (auto ok = check_entry(homebrew, backup, key); !ok)
        return ok;
    auto url = api_url("/app-backups/");
    if (auto added = append_homebrew(*url, homebrew); !added)
        return added;
    if (auto added = append_backup_id(*url, backup.backup_id); !added)
        return added;
    bool first = true;
    add_query(*url, first, "platform", backup.platform);
    DecryptingSink opening(key, out, allocator_, homebrew);
    DownloadState state;
    auto done = download(DownloadTarget { *url, backup.size, backup.sha256 }, state, opening);
    if (done)
        done = opening.finish();
    if (!done)
    {
        // L-9.4-1: nothing of a backup that did not open whole. The first error is the one to tell.
        if (auto again = out.restart(); !again)
            return done;
    }
    return done;
}

Result<void> Client::delete_app_backup(const AppBackup& backup)
{
    return erase_app_backups(backup.homebrew, backup.backup_id, backup.platform);
}

Result<void> Client::delete_app_backups(std::string_view homebrew, std::string_view platform)
{
    return erase_app_backups(homebrew, std::nullopt, platform);
}

Result<void> Client::erase_app_backups(
    std::string_view homebrew, std::optional<std::string_view> backup_id, std::string_view platform)
{
    if (auto ok = ready(Family::app_backups); !ok)
        return ok;
    auto url = api_url("/app-backups/");
    if (auto added = append_homebrew(*url, homebrew); !added)
        return added;
    if (backup_id)
    {
        // An entry without its id is an error, never all of the homebrew's
        if (auto added = append_backup_id(*url, *backup_id); !added)
            return added;
    }
    bool first = true;
    add_query(*url, first, "platform", platform);
    Call call;
    call.method = Method::delete_;
    call.url    = *url;
    if (auto done = expect(call); !done)
        return std::unexpected(done.error());
    return {};
}

} // namespace lantern
