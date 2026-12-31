// An app's own encrypted backups, the client's side (SPEC.md § 9.5): they are
// sealed and opened by encrypted_save.cpp.
#include <algorithm>
#include <array>
#include <charconv>

#include <lantern/client.hpp>
#include <lantern/digest.hpp>
#include <lantern/encrypted_save.hpp>
#include <lantern/hkdf.hpp>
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

// Hands the body of one range to a sink, no more than the range asked, once the answer says it is that range
// of that file.
class BackupRangeHandler final : public ResponseHandler
{
  public:
    BackupRangeHandler(const ByteRange& range, std::uint64_t file_size, const Digest& sha256,
        DownloadSink& sink, std::size_t max_error, const Allocator& allocator)
        : range_(range)
        , file_size_(file_size)
        , sha256_(sha256)
        , sink_(&sink)
        , max_error_(max_error)
        , error_body_(allocator)
        , retry_after_(allocator)
    {
    }

    bool on_status(std::uint16_t status) override
    {
        status_ = status;
        return true;
    }

    bool on_header(std::string_view name, std::string_view value) override
    {
        if (detail::equal_ignoring_case(name, "Content-Range"))
            content_range_ = detail::parse_content_range(value);
        else if (detail::equal_ignoring_case(name, "Content-Length"))
            content_length_ = detail::parse_u64(value);
        else if (detail::equal_ignoring_case(name, "Repr-Digest"))
            repr_digest_ = parse_digest_field(value);
        else if (detail::equal_ignoring_case(name, "Retry-After"))
            retry_after_.assign(value);
        return true;
    }

    bool on_body(std::span<const std::byte> chunk) override
    {
        if (!success())
        {
            if (chunk.size() > max_error_ - std::min(max_error_, error_body_.size()))
                return false;
            error_body_.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
            return true;
        }
        if (!checked_ && !check_headers())
            return false;
        if (chunk.size() > range_.length() - filled_)
            return stop(Error::make(Category::invalid_response, "more bytes than the range asked"));
        if (auto written = sink_->write(chunk); !written)
            return stop(written.error());
        filled_ += chunk.size();
        return true;
    }

    bool check_headers()
    {
        checked_ = true;
        if (repr_digest_.state == DigestField::malformed)
            return stop(Error::make(Category::invalid_response, "a Repr-Digest that is not RFC 9530's form"));
        if (repr_digest_.state == DigestField::sha256 && !same_digest(repr_digest_.sha256, sha256_))
            return stop(
                Error::make(Category::integrity, "the server's Repr-Digest is not the listing's sha256"));
        const auto ok
            = detail::check_range_answer(status_, content_range_, content_length_, range_, file_size_);
        return ok ? true : stop(ok.error());
    }

    [[nodiscard]] bool success() const noexcept { return status_ == 200 || status_ == 206; }
    [[nodiscard]] std::uint16_t status() const noexcept { return status_; }
    [[nodiscard]] bool checked() const noexcept { return checked_; }
    [[nodiscard]] std::uint64_t filled() const noexcept { return filled_; }
    [[nodiscard]] const std::optional<Error>& error() const noexcept { return error_; }
    [[nodiscard]] std::string_view error_body() const noexcept { return error_body_; }
    [[nodiscard]] std::string_view retry_after() const noexcept { return retry_after_; }

  private:
    bool stop(const Error& error)
    {
        error_ = error;
        return false;
    }

    ByteRange range_;
    std::uint64_t file_size_;
    Digest sha256_;
    DownloadSink* sink_;
    std::size_t max_error_;
    String error_body_;
    String retry_after_;
    std::uint16_t status_ = 0;
    bool checked_         = false;
    std::uint64_t filled_ = 0;
    ParsedDigest repr_digest_;
    std::optional<detail::ContentRange> content_range_;
    std::optional<std::uint64_t> content_length_;
    std::optional<Error> error_;
};

// Bytes gathered in a buffer: the header, the last chunk.
class GatherSink final : public DownloadSink
{
  public:
    explicit GatherSink(const Allocator& allocator)
        : bytes(allocator)
    {
    }
    Result<void> write(std::span<const std::byte> more) override
    {
        bytes.insert(bytes.end(), more.begin(), more.end());
        return {};
    }
    Result<void> restart() override
    {
        bytes.clear();
        return {};
    }

    Vector<std::byte> bytes;
};

// The sealed chunks of one range, each opened and kept as soon as it is whole: one sealed chunk in memory
// beside what is opened.
class ChunkSink final : public DownloadSink
{
  public:
    ChunkSink(AppBackupChunks& chunks, Vector<Vector<std::byte>>& opened, std::uint64_t first,
        const Allocator& allocator)
        : chunks_(&chunks)
        , opened_(&opened)
        , index_(first)
        , sealed_(allocator)
    {
        sealed_.reserve(save_chunk_size + save_tag_size);
    }

    Result<void> write(std::span<const std::byte> bytes) override
    {
        while (!bytes.empty())
        {
            const auto range = app_backup_chunk_range(chunks_->size(), index_);
            if (!range)
                return std::unexpected(range.error());
            const auto whole       = static_cast<std::size_t>(range->length());
            const std::size_t take = std::min(whole - sealed_.size(), bytes.size());
            sealed_.insert(sealed_.end(), bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(take));
            bytes = bytes.subspan(take);
            if (sealed_.size() != whole)
                break;
            Vector<std::byte>& plain = (*opened_)[static_cast<std::size_t>(index_)];
            plain.resize(whole - save_tag_size);
            if (auto done = chunks_->open_chunk(index_, sealed_, plain); !done)
            {
                plain.clear();
                return std::unexpected(done.error());
            }
            sealed_.clear();
            ++index_;
        }
        return {};
    }
    Result<void> restart() override
    {
        sealed_.clear();
        return {};
    }

  private:
    AppBackupChunks* chunks_;
    Vector<Vector<std::byte>>* opened_;
    std::uint64_t index_;
    Vector<std::byte> sealed_;
};

} // namespace

AppBackupParts Client::app_backup_parts() const noexcept
{
    if (!handshake_ || !handshake_->limits)
        return AppBackupParts::none;
    const std::string_view asked = handshake_->limits->app_backup_parts;
    if (asked == "optional")
        return AppBackupParts::optional;
    if (asked == "proposed")
        return AppBackupParts::proposed;
    if (asked == "required")
        return AppBackupParts::required;
    return AppBackupParts::none;
}

Result<void> Client::fetch_backup_range(std::string_view url, std::uint64_t size, const Digest& sha256,
    const ByteRange& range, DownloadSink& sink)
{
    std::array<char, 48> buffer {};
    constexpr std::string_view unit = "bytes=";
    std::ranges::copy(unit, buffer.begin());
    char* const end = buffer.data() + buffer.size();
    char* at        = std::to_chars(buffer.data() + unit.size(), end, range.first).ptr;
    *at++           = '-';
    at              = std::to_chars(at, end, range.last).ptr;
    const std::string_view text(buffer.data(), static_cast<std::size_t>(at - buffer.data()));
    const std::array<Header, 1> extra { Header { "Range", text } };
    Call call;
    call.method = Method::get;
    call.url    = url;
    call.accept = "*/*";
    call.extra  = extra;
    call.file   = &sha256;
    BackupRangeHandler handler(range, size, sha256, sink, max_error_body_, allocator_);
    const auto sent = exchange(call, handler);
    if (handler.error())
        return std::unexpected(*handler.error());
    if (handler.status() != 0 && !handler.success())
        return std::unexpected(problem(handler.status(), handler.error_body(), handler.retry_after()));
    if (!sent)
        return std::unexpected(sent.error());
    if (!handler.checked() && !handler.check_headers())
        return std::unexpected(
            handler.error().value_or(Error::make(Category::invalid_response, "a range refused")));
    if (handler.filled() != range.length())
        return fail(Category::invalid_response, "fewer bytes than the range asked");
    return {};
}

Result<AppBackupReader> Client::app_backup_reader(
    std::string_view homebrew, const AppBackup& backup, const SaveKey& key)
{
    if (auto ok = ready(Family::app_backups); !ok)
        return std::unexpected(ok.error());
    if (auto ok = check_entry(homebrew, backup, key); !ok)
        return std::unexpected(ok.error());
    auto url = api_url("/app-backups/");
    if (auto added = append_homebrew(*url, homebrew); !added)
        return std::unexpected(added.error());
    if (auto added = append_backup_id(*url, backup.backup_id); !added)
        return std::unexpected(added.error());
    bool first = true;
    add_query(*url, first, "platform", backup.platform);

    const auto count = app_backup_chunk_count(backup.size);
    if (!count)
        return std::unexpected(count.error());
    const auto last = app_backup_chunk_range(backup.size, *count - 1);
    if (!last)
        return std::unexpected(last.error());
    // A backup of one chunk: header and chunk are the whole file, asked at once
    GatherSink head(allocator_);
    GatherSink tail(allocator_);
    const bool one = *count == 1;
    const ByteRange opening { 0, one ? last->last : save_header_size - 1 };
    if (auto got = fetch_backup_range(*url, backup.size, backup.sha256, opening, head); !got)
        return std::unexpected(got.error());
    if (!one)
    {
        if (auto got = fetch_backup_range(*url, backup.size, backup.sha256, *last, tail); !got)
            return std::unexpected(got.error());
    }
    const std::span<const std::byte> sealed
        = one ? std::span<const std::byte>(head.bytes).subspan(save_header_size) : tail.bytes;
    auto chunks = AppBackupChunks::open(key, head.bytes, backup.size, sealed, homebrew, allocator_);
    if (!chunks)
        return std::unexpected(chunks.error());
    return AppBackupReader(*this, std::move(*url), backup.sha256, std::move(*chunks));
}

AppBackupReader::AppBackupReader(Client& client, String url, const Digest& sha256, AppBackupChunks chunks)
    : client_(&client)
    , url_(std::move(url))
    , sha256_(sha256)
    , chunks_(std::move(chunks))
    , opened_(static_cast<std::size_t>(chunks_.chunk_count()), client.allocator())
{
}

AppBackupReader::~AppBackupReader()
{
    for (Vector<std::byte>& plain : opened_)
        secure_wipe(std::span(plain));
}

bool AppBackupReader::opened(std::uint64_t index) const noexcept
{
    return index + 1 == chunks_.chunk_count() || !opened_[static_cast<std::size_t>(index)].empty();
}

Result<std::size_t> AppBackupReader::read(std::uint64_t offset, std::span<std::byte> out)
{
    if (chunks_.refused())
        return fail(Category::integrity, "a chunk of this backup did not open: restore nothing of it");
    if (offset >= size() || out.empty())
        return 0;
    const auto length = static_cast<std::size_t>(std::min<std::uint64_t>(out.size(), size() - offset));
    const std::uint64_t first = offset / save_chunk_size;
    const std::uint64_t last  = (offset + length - 1) / save_chunk_size;
    for (std::uint64_t index = first; index <= last; ++index)
    {
        if (opened(index))
            continue;
        std::uint64_t stop = index;
        while (stop < last && !opened(stop + 1))
            ++stop;
        const auto from = app_backup_chunk_range(chunks_.size(), index);
        const auto to   = app_backup_chunk_range(chunks_.size(), stop);
        if (!from || !to)
            return std::unexpected(!from ? from.error() : to.error());
        ChunkSink sink(chunks_, opened_, index, client_->allocator());
        if (auto got = client_->fetch_backup_range(
                url_, chunks_.size(), sha256_, ByteRange { from->first, to->last }, sink);
            !got)
            return std::unexpected(got.error());
        index = stop;
    }
    std::size_t done = 0;
    while (done < length)
    {
        const std::uint64_t at                 = offset + done;
        const std::uint64_t index              = at / save_chunk_size;
        const std::span<const std::byte> plain = index + 1 == chunks_.chunk_count()
            ? chunks_.last()
            : std::span<const std::byte>(opened_[static_cast<std::size_t>(index)]);
        const auto within                      = static_cast<std::size_t>(at % save_chunk_size);
        const std::size_t take                 = std::min(plain.size() - within, length - done);
        std::ranges::copy(plain.subspan(within, take), out.begin() + static_cast<std::ptrdiff_t>(done));
        done += take;
    }
    return length;
}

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

Read<AppBackup> Client::send_app_backup(std::string_view homebrew, std::span<const std::byte> sealed,
    std::string_view platform, const AppBackupTold& told)
{
    SpanSource source(sealed);
    return post_app_backup(homebrew, source, sealed.size(), sealed, platform, told);
}

Read<AppBackup> Client::send_app_backup(std::string_view homebrew, UploadSource& sealed, std::uint64_t size,
    std::string_view platform, const AppBackupTold& told)
{
    return post_app_backup(homebrew, sealed, size, {}, platform, told);
}

Read<AppBackup> Client::post_app_backup(std::string_view homebrew, UploadSource& sealed, std::uint64_t size,
    std::span<const std::byte> whole, std::string_view platform, const AppBackupTold& told)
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
    // Both or neither, of their form (L-9.5-30, L-9.5-31), and only where the server asks (L-9.5-26)
    if (!told.empty() && (!detail::are_app_parts(told.parts) || !detail::is_app_version(told.app_version)))
        return fail(Category::usage,
            "parts are 1 to 32 ids, each once, with app_version, 1 to 64 printable characters (SPEC.md 9.5)");
    const AppBackupParts asked = app_backup_parts();
    const bool says            = !told.empty() && asked != AppBackupParts::none;
    if (!says && asked == AppBackupParts::required) // L-9.5-28
        return fail(Category::unsupported,
            "the server keeps no backup of an app unless told what kinds of data it holds (SPEC.md 9.5)");
    const auto announced = handshake_->limits ? handshake_->limits->app_backup_size : std::nullopt;
    if (size > std::min(announced.value_or(max_app_backup_size), max_app_backup_size))
        return fail(Category::limit, "an app's backup above limits.app_backup_size (SPEC.md 9.5)");

    // § 9.5: the scheme and the key id, in clear, and nothing else of it (L-9.5-3)
    String encryption(app_backup_scheme, allocator_);
    encryption.append("; key_id=");
    encryption.append(id->data(), id->size());
    String parts(allocator_);
    for (const std::string_view part : told.parts)
    {
        if (!parts.empty())
            parts.append(", ");
        parts.append(part);
    }
    const std::array<Header, 3> headers { Header { "Lantern-Save-Encryption", encryption },
        Header { "Lantern-App-Backup-Parts", parts }, Header { "Lantern-App-Version", told.app_version } };
    const auto extra = std::span(headers).first(says ? headers.size() : 1);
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
    auto sent = read<AppBackup>(call, read_app_backup);
    // The server may ask more now: read what it asks again, the error still the answer
    if (!sent && sent.error().status() == 403 && sent.error().code() == Code::forbidden)
        std::ignore = handshake();
    return sent;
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
