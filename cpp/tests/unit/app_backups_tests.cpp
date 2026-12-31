// An app's own encrypted backups (SPEC.md § 9.5): whose they are, and what the client sends, refuses and
// opens. The vectors are in v05_vectors_tests.cpp. Fictional names and keys.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "support.hpp"

using namespace lantern;
using lantern::test::Answer;
using lantern::test::FakeTransport;
using lantern::test::Recorded;

namespace
{

constexpr std::string_view frostline = "org.example.frostline";
constexpr std::string_view notes     = "org.example.frostline-notes";

std::string handshake_of(std::string_view features, std::string_view limits)
{
    return R"({"schema":1,"uid":"6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14","name":"Living room shelf",
        "base":"/api/lantern","versions":[1],"platforms":["switch"],
        "account":{"state":"active","scopes":["library","app_backups"],"bound":false},
        "features":{"library":1,)"
        + std::string(features) + R"("saves":1},"limits":{"page_size":500)" + std::string(limits) + "}}";
}

Answer answer_of(std::string body, std::uint16_t status = 200)
{
    Answer a;
    a.status = status;
    a.body   = std::move(body);
    return a;
}

SaveKey lea_key()
{
    SaveKeyBytes bytes {};
    for (std::size_t i = 0; i < bytes.size(); ++i)
        bytes[i] = static_cast<std::uint8_t>(0xA0 + i);
    return SaveKey::from_bytes(bytes);
}

class TextSource final : public UploadSource
{
  public:
    std::string text;
    std::size_t largest = 0;
    explicit TextSource(std::string content)
        : text(std::move(content))
    {
    }
    Result<void> read(std::uint64_t offset, std::span<std::byte> out) override
    {
        REQUIRE(offset + out.size() <= text.size());
        largest = std::max(largest, out.size());
        std::memcpy(out.data(), text.data() + offset, out.size());
        return {};
    }
};

class Collect final : public DownloadSink
{
  public:
    std::string text;
    unsigned restarts = 0;
    Result<void> write(std::span<const std::byte> chunk) override
    {
        text.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        return {};
    }
    Result<void> restart() override
    {
        text.clear();
        ++restarts;
        return {};
    }
};

std::string content_of(std::size_t size)
{
    std::string out = "Lea played Frostline Tales; ";
    for (std::size_t i = out.size(); i < size; ++i)
        out.push_back(static_cast<char>('a' + i % 23));
    return out;
}

std::string seal(const SaveKey& key, std::string_view content, BackupOwner homebrew = frostline)
{
    const FileKey file_key { 1, 2, 3 };
    const WrapNonce nonce { 4, 5, 6 };
    SaveHeader header {};
    if (homebrew)
    {
        const auto made = make_save_header(key, file_key, nonce, *homebrew);
        REQUIRE(made);
        header = *made;
    }
    else
        header = make_save_header(key, file_key, nonce);
    Vector<std::byte> out;
    REQUIRE(
        encrypt_save(key, header, std::as_bytes(std::span(content.data(), content.size())), out, homebrew));
    return { reinterpret_cast<const char*>(out.data()), out.size() };
}

std::span<const std::byte> bytes_of(std::string_view text)
{
    return std::as_bytes(std::span(text.data(), text.size()));
}

std::string entry_of(std::string_view sealed, const SaveKey& key, std::string_view homebrew = frostline,
    std::string_view id = "b_07", std::string_view scheme = "lantern-app-e2e-1")
{
    const auto sha    = to_hex(Sha256::of(bytes_of(sealed)));
    const auto key_id = key.id_text();
    return R"("platform":"switch","homebrew":")" + std::string(homebrew) + R"(","backup_id":")"
        + std::string(id) + R"(","created":"2026-12-22T19:30:00Z","size":)" + std::to_string(sealed.size())
        + R"(,"sha256":")" + std::string(sha.data(), sha.size())
        + R"(","device":"Living room Switch","device_id":"d_4kP9","encryption":{"scheme":")"
        + std::string(scheme) + R"(","key_id":")" + std::string(key_id.data(), key_id.size()) + R"("})";
}

struct Setup
{
    FakeTransport transport;
    std::optional<Client> client;

    Setup(const Setup&)            = delete;
    Setup& operator=(const Setup&) = delete;

    explicit Setup(std::string_view features = R"("app_backups":1,)",
        std::string_view limits              = R"(,"app_backup_size":8388608,"app_backups_kept":10)",
        std::string_view platform            = "switch")
    {
        ClientConfig config;
        config.origin     = "https://shelf.example.org";
        config.user_agent = "LanternTests/0.6";
        config.platform   = platform;
        auto made         = Client::create(transport, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        const std::string hello = handshake_of(features, limits);
        transport.respond       = [hello](const Recorded&) { return answer_of(hello); };
        REQUIRE(client->handshake());
        REQUIRE(client->set_bearer_token("lt_lea-0123456789"));
        transport.requests.clear();
    }

    AppBackup entry(const std::string& members)
    {
        auto read = read_app_backup(R"({"schema":1,)" + members + "}");
        REQUIRE(read);
        REQUIRE(*read);
        return **read;
    }
};

} // namespace

TEST_CASE("app backups: a homebrew's id is needed, and an empty one is never taken for a save's")
{
    const auto key           = lea_key();
    const std::string sealed = seal(key, "a");
    for (const std::string_view bad : { std::string_view {}, std::string_view { "frostline" },
             std::string_view { "org.example.Frostline" }, std::string_view { "org.example.frost line" } })
    {
        CAPTURE(bad);
        SaveKeyBytes wrap {};
        const auto derived = key.app_wrapping_key(bad, wrap);
        REQUIRE_FALSE(derived);
        CHECK(derived.error().category() == Category::usage);
        CHECK(wrap == SaveKeyBytes {});
        CHECK_FALSE(make_save_header(key, FileKey {}, WrapNonce {}, bad));
        Collect out;
        DecryptingSink sink(key, out, {}, bad);
        CHECK_FALSE(sink.write(bytes_of(sealed)));
        REQUIRE(sink.restart());
        const auto again = sink.write(bytes_of(sealed)); // still, after a restart
        REQUIRE_FALSE(again);
        CHECK(again.error().category() == Category::usage);
    }
    const std::string longest = "org." + std::string(124, 'a');
    SaveKeyBytes wrap {};
    CHECK(key.app_wrapping_key(longest, wrap));
    CHECK_FALSE(key.app_wrapping_key(longest + "a", wrap));
}

TEST_CASE("app backups: a reader's keys are wiped when it goes")
{
    const auto key = lea_key();
    SaveKeyBytes wrap {};
    REQUIRE(key.app_wrapping_key(frostline, wrap));
    const std::string sealed = seal(key, content_of(100));
    Collect out;
    alignas(DecryptingSink) std::array<std::byte, sizeof(DecryptingSink)> place {};
    const auto holds = [&](std::span<const std::uint8_t> secret)
    { return !std::ranges::search(place, std::as_bytes(secret)).empty(); };
    auto* sink = ::new (static_cast<void*>(place.data())) DecryptingSink(key, out, {}, frostline);
    REQUIRE(sink->write(bytes_of(sealed)));
    CHECK(holds(wrap));
    CHECK_FALSE(holds(key.bytes())); // the save key itself is not kept
    std::destroy_at(sink);
    CHECK_FALSE(holds(wrap));
    CHECK_FALSE(holds(FileKey { 1, 2, 3 }));
}

TEST_CASE("app backups: one sent, with its scheme and key id and nothing else of it (L-9.5-3, L-9.5-6)")
{
    const auto key            = lea_key();
    const std::string content = content_of(150000);
    const std::string sealed  = seal(key, content);
    for (const bool streams : { false, true })
    {
        CAPTURE(streams);
        Setup setup;
        setup.transport.streams = streams;
        setup.transport.respond = [&](const Recorded&)
        { return answer_of(R"({"schema":1,)" + entry_of(sealed, key) + "}", 201); };
        const auto kept = setup.client->send_app_backup(frostline, bytes_of(sealed));
        REQUIRE(kept);
        REQUIRE(*kept);
        CHECK((*kept)->backup_id == "b_07");
        CHECK((*kept)->encryption.scheme == app_backup_scheme);

        // The same from the content, sealed as it is read
        TextSource plain(content);
        const auto header = make_save_header(key, FileKey { 1, 2, 3 }, WrapNonce { 4, 5, 6 }, frostline);
        REQUIRE(header);
        auto source = EncryptingSource::create(key, *header, plain, content.size(), {}, frostline);
        REQUIRE(source);
        REQUIRE(setup.client->send_app_backup(frostline, *source, source->size(), "android"));
        CHECK(plain.largest <= save_chunk_size);

        REQUIRE(setup.transport.requests.size() == 2);
        const Recorded& first  = setup.transport.requests[0];
        const Recorded& second = setup.transport.requests[1];
        CHECK(first.method == "POST");
        CHECK(first.url == "https://shelf.example.org/api/lantern/v1/app-backups/org.example.frostline");
        CHECK(second.url == first.url + "?platform=android");
        String digest;
        format_digest_field(Sha256::of(bytes_of(sealed)), digest);
        const auto id = key.id_text();
        for (const Recorded& sent : setup.transport.requests)
        {
            CHECK(sent.body == sealed);
            REQUIRE(sent.header("Content-Digest") != nullptr);
            CHECK(*sent.header("Content-Digest") == std::string_view(digest));
            CHECK(*sent.header("Content-Type") == "application/octet-stream");
            CHECK(*sent.header("Lantern-Save-Encryption")
                == "lantern-app-e2e-1; key_id=" + std::string(id.data(), id.size()));
            // Neither the key, in any of its forms, nor the content leaves (L-9.4-2)
            std::string all = sent.url + sent.body;
            for (const auto& [name, value] : sent.headers)
                all += name + ": " + value + "\n";
            const auto phrase = key.phrase();
            const auto qr     = key.qr_text();
            const std::string_view raw(reinterpret_cast<const char*>(key.bytes().data()), 32);
            CHECK_FALSE(all.contains(raw));
            CHECK_FALSE(all.contains(std::string_view(phrase.data(), phrase.size())));
            CHECK_FALSE(all.contains(std::string_view(qr.data(), qr.size()).substr(19)));
            CHECK_FALSE(all.contains("Frostline Tales"));
        }
    }
}

TEST_CASE("app backups: nothing leaves when it should not (L-9.5-2, L-9.5-5, L-9.5-7, L-9.5-23)")
{
    const auto key           = lea_key();
    const std::string sealed = seal(key, content_of(500));
    const auto refused       = [&](Setup& setup, std::string_view data, std::string_view homebrew = frostline)
    {
        const auto sent = setup.client->send_app_backup(homebrew, bytes_of(data));
        REQUIRE_FALSE(sent);
        TextSource source { std::string(data) };
        const auto read = setup.client->send_app_backup(homebrew, source, data.size());
        REQUIRE_FALSE(read);
        CHECK(read.error().category() == sent.error().category());
        CHECK(setup.transport.requests.empty());
        return sent.error().category();
    };
    Setup absent("");
    CHECK_FALSE(absent.client->app_backups_open());
    CHECK(refused(absent, sealed) == Category::unsupported);
    Setup off(R"("app_backups":0,)");
    CHECK_FALSE(off.client->app_backups_open());
    CHECK(refused(off, sealed) == Category::unsupported);
    CHECK_FALSE(off.client->app_backups());
    CHECK_FALSE(off.client->delete_app_backups(frostline));
    CHECK(off.transport.requests.empty());
    Setup closed(
        R"("app_backups":1,)", R"(,"app_backup_size":8388608,"app_backups_kept":10,"app_backups_new":false)");
    CHECK(closed.client->offers(Family::app_backups) == 1);
    CHECK_FALSE(closed.client->app_backups_open());
    CHECK(refused(closed, sealed) == Category::unsupported);

    Setup open;
    CHECK(open.client->app_backups_open());
    CHECK(refused(open, content_of(500)) == Category::unsupported); // in clear
    CHECK(refused(open, seal(key, content_of(500), std::nullopt)) == Category::unsupported); // a save's
    CHECK(refused(open, sealed.substr(0, 103)) == Category::unsupported);
    CHECK(refused(open, "") == Category::unsupported);
    CHECK(refused(open, sealed, "frostline") == Category::usage);
    CHECK(refused(open, sealed, "") == Category::usage);
    Setup small(R"("app_backups":1,)", R"(,"app_backup_size":1048576,"app_backups_kept":1)");
    CHECK(refused(small, seal(key, content_of(1048576))) == Category::limit); // 104 bytes more
    Setup nowhere(R"("app_backups":1,)", "", "");
    CHECK(refused(nowhere, sealed) == Category::usage); // no platform

    // A source above what any server takes, never read past its head
    TextSource source(sealed);
    const auto huge = open.client->send_app_backup(frostline, source, max_app_backup_size + 1);
    REQUIRE_FALSE(huge);
    CHECK(huge.error().category() == Category::limit);
    CHECK(source.largest == 16);
}

TEST_CASE("app backups: a source that fails or changes ends the sending with its own error (L-9.4-11)")
{
    const auto key            = lea_key();
    const std::string content = content_of(3000);
    Setup setup;
    setup.transport.streams = true;
    class Changing final : public UploadSource
    {
      public:
        std::string text;
        unsigned reads = 0;
        Result<void> read(std::uint64_t offset, std::span<std::byte> out) override
        {
            if (++reads > 1)
                text[0] = 'X';
            std::memcpy(out.data(), text.data() + offset, out.size());
            return {};
        }
    } plain;
    plain.text = content + content_of(save_chunk_size); // two chunks: the first is read again to be sent
    const auto header = make_save_header(key, FileKey {}, WrapNonce {}, frostline);
    REQUIRE(header);
    auto source = EncryptingSource::create(key, *header, plain, plain.text.size(), {}, frostline);
    REQUIRE(source);
    const auto sent = setup.client->send_app_backup(frostline, *source, source->size());
    REQUIRE_FALSE(sent);
    CHECK(sent.error().category() == Category::integrity);
    CHECK(setup.transport.requests.empty());
}

TEST_CASE("app backups: listed, with the homebrew, platform and page asked")
{
    const auto key           = lea_key();
    const std::string sealed = seal(key, "a");
    Setup setup;
    setup.transport.respond = [&](const Recorded&) {
        return answer_of(
            R"({"schema":1,"items":[{)" + entry_of(sealed, key) + R"(}],"total":3,"next":"c2"})");
    };
    AppBackupsQuery query;
    query.homebrew  = frostline;
    query.platform  = "switch";
    query.page_size = 1;
    query.cursor    = "c1";
    const auto page = setup.client->app_backups(query);
    REQUIRE(page);
    REQUIRE(*page);
    REQUIRE((*page)->items.size() == 1);
    CHECK((*page)->items[0].device == "Living room Switch");
    CHECK((*page)->next == "c2");
    CHECK(setup.transport.requests.back().url
        == "https://shelf.example.org/api/lantern/v1/"
           "app-backups?homebrew=org.example.frostline&platform=switch"
           "&page_size=1&cursor=c1");
    query.homebrew = "frostline";
    CHECK_FALSE(setup.client->app_backups(query));
    CHECK(setup.transport.requests.size() == 1);
}

TEST_CASE("app backups: one opened, whole or not at all (L-9.4-1, L-9.5-15)")
{
    const auto key            = lea_key();
    const std::string content = content_of(save_chunk_size + 200);
    const std::string sealed  = seal(key, content);
    Setup setup;
    std::string served      = sealed;
    setup.transport.respond = [&](const Recorded&)
    {
        Answer a  = answer_of(served);
        a.headers = { { "Content-Type", "application/octet-stream" },
            { "Content-Length", std::to_string(served.size()) } };
        return a;
    };
    const AppBackup entry = setup.entry(entry_of(sealed, key));
    Collect out;
    REQUIRE(setup.client->open_app_backup(frostline, entry, key, out));
    CHECK(out.text == content);
    CHECK(setup.transport.requests.back().url
        == "https://shelf.example.org/api/lantern/v1/app-backups/org.example.frostline/b_07?platform=switch");
    setup.transport.requests.clear();

    // Refused by its entry alone: nothing is downloaded
    const auto refused = [&](const AppBackup& backup, std::string_view homebrew, const SaveKey& with)
    {
        Collect none;
        const auto opened = setup.client->open_app_backup(homebrew, backup, with, none);
        REQUIRE_FALSE(opened);
        CHECK(setup.transport.requests.empty());
        CHECK(none.text.empty());
        return opened.error().category();
    };
    CHECK(refused(entry, notes, key) == Category::refused);
    CHECK(refused(entry, frostline, SaveKey::from_bytes({ 9 })) == Category::refused);
    CHECK(refused(setup.entry(entry_of(sealed, key, frostline, "b_07", "lantern-app-e2e-2")), frostline, key)
        == Category::refused);
    AppBackup large = entry;
    large.size      = max_app_backup_size + 1;
    CHECK(refused(large, frostline, key) == Category::refused);

    // A server that gives another homebrew's under this one's name, its digest right
    const auto not_opened = [&](std::string bytes)
    {
        served = std::move(bytes);
        Collect none;
        CHECK_FALSE(setup.client->open_app_backup(frostline, setup.entry(entry_of(served, key)), key, none));
        CHECK(none.text.empty());
        CHECK(none.restarts >= 1);
    };
    not_opened(seal(key, content, notes));
    not_opened(seal(key, content, std::nullopt));
    not_opened(sealed.substr(0, save_header_size + save_chunk_size + save_tag_size)); // the last chunk gone
    // And bytes that are not those of the entry
    served        = sealed;
    served.back() = static_cast<char>(served.back() ^ 1);
    Collect none;
    CHECK_FALSE(setup.client->open_app_backup(frostline, entry, key, none));
    CHECK(none.text.empty());
}

TEST_CASE("app backups: one erased, or all of a homebrew's, and never all by mistake")
{
    const auto key           = lea_key();
    const std::string sealed = seal(key, "a");
    Setup setup;
    setup.transport.respond = [](const Recorded&) { return answer_of("", 204); };
    REQUIRE(setup.client->delete_app_backup(setup.entry(entry_of(sealed, key))));
    REQUIRE(setup.client->delete_app_backups(frostline));
    REQUIRE(setup.client->delete_app_backups(frostline, "android"));
    const std::string base = "https://shelf.example.org/api/lantern/v1/app-backups/org.example.frostline";
    REQUIRE(setup.transport.requests.size() == 3);
    CHECK(setup.transport.requests[0].method == "DELETE");
    CHECK(setup.transport.requests[0].url == base + "/b_07?platform=switch");
    CHECK(setup.transport.requests[1].url == base);
    CHECK(setup.transport.requests[2].url == base + "?platform=android");
    AppBackup entry = setup.entry(entry_of(sealed, key));
    for (const std::string_view bad : { "", ".", "..", "a/b" })
    {
        entry.backup_id.assign(bad);
        CHECK_FALSE(setup.client->delete_app_backup(entry));
        Collect out;
        CHECK_FALSE(setup.client->open_app_backup(frostline, entry, key, out));
    }
    CHECK_FALSE(setup.client->delete_app_backups(""));
    CHECK(setup.transport.requests.size() == 3);
}

TEST_CASE("app backups: a part is read by ranges, only the chunks it needs (L-9.5-24)")
{
    const auto key            = lea_key();
    const std::string content = content_of(3 * save_chunk_size + 100);
    const std::string sealed  = seal(key, content);
    Setup setup;
    std::string served = sealed;
    std::vector<std::string> ranges;
    std::string digest_of   = sealed;
    bool honours            = true;
    setup.transport.respond = [&](const Recorded& request)
    {
        const std::string* range = request.header("Range");
        REQUIRE(range != nullptr);
        ranges.push_back(*range);
        const std::size_t dash  = range->find('-');
        const std::size_t first = std::stoul(range->substr(6, dash - 6));
        const std::size_t last  = std::stoul(range->substr(dash + 1));
        Answer a                = answer_of(honours ? served.substr(first, last - first + 1) : served,
            static_cast<std::uint16_t>(honours ? 206 : 200));
        String digest;
        format_digest_field(Sha256::of(bytes_of(digest_of)), digest);
        a.headers = { { "Repr-Digest", std::string(digest) } };
        if (honours)
            a.headers.push_back({ "Content-Range",
                "bytes " + std::to_string(first) + '-' + std::to_string(last) + '/'
                    + std::to_string(served.size()) });
        return a;
    };
    const AppBackup entry = setup.entry(entry_of(sealed, key));
    auto reader           = setup.client->app_backup_reader(frostline, entry, key);
    REQUIRE(reader);
    CHECK(reader->size() == content.size());
    CHECK(ranges == std::vector<std::string> { "bytes=0-87", "bytes=196744-196859" });

    const auto read = [&](std::uint64_t offset, std::size_t length)
    {
        std::string out(length, '?');
        const auto got = reader->read(offset, std::as_writable_bytes(std::span(out.data(), out.size())));
        REQUIRE(got);
        out.resize(*got);
        return out;
    };
    const auto part = [&](std::size_t offset, std::size_t length)
    { return offset >= content.size() ? std::string {} : content.substr(offset, length); };
    for (const auto& [offset, length] : { std::pair<std::size_t, std::size_t> { 0, 10 },
             { save_chunk_size - 5, 10 }, { content.size() - 7, 50 }, { content.size(), 4 }, { 0, 0 } })
    {
        CAPTURE(offset);
        CHECK(read(offset, length) == part(offset, length));
    }
    CHECK(ranges.size() == 4); // chunk 0, then chunk 1: what was opened is not asked again
    CHECK(read(0, content.size()) == content);
    CHECK(ranges.size() == 5);

    // Contiguous chunks in one request
    ranges.clear();
    auto again = setup.client->app_backup_reader(frostline, entry, key);
    REQUIRE(again);
    std::string out(content.size(), '?');
    REQUIRE(again->read(0, std::as_writable_bytes(std::span(out.data(), out.size()))));
    CHECK(out == content);
    REQUIRE(ranges.size() == 3);
    CHECK(ranges.back() == "bytes=88-196743");

    // Nothing is asked for a backup the entry already refuses
    ranges.clear();
    CHECK_FALSE(setup.client->app_backup_reader(frostline, entry, SaveKey::from_bytes({ 9 })));
    CHECK_FALSE(setup.client->app_backup_reader(notes, entry, key));
    CHECK(ranges.empty());

    // Another file's digest, or the whole file for a part of it
    digest_of  = "another";
    auto other = setup.client->app_backup_reader(frostline, entry, key);
    REQUIRE_FALSE(other);
    CHECK(other.error().category() == Category::integrity);
    digest_of  = sealed;
    honours    = false;
    auto whole = setup.client->app_backup_reader(frostline, entry, key);
    REQUIRE_FALSE(whole);
    CHECK(whole.error().category() == Category::invalid_response);
    honours = true;

    // A chunk that does not open: `out` left as it was, and nothing more, even of what had opened
    auto changed = setup.client->app_backup_reader(frostline, entry, key);
    REQUIRE(changed);
    std::string first(10, '?');
    REQUIRE(changed->read(0, std::as_writable_bytes(std::span(first.data(), first.size()))));
    served[save_header_size + save_chunk_size + save_tag_size + 3] ^= 1; // chunk 1
    std::string untouched(10, '?');
    for (const std::uint64_t offset : { std::uint64_t { save_chunk_size }, std::uint64_t { 0 } })
    {
        const auto failed
            = changed->read(offset, std::as_writable_bytes(std::span(untouched.data(), untouched.size())));
        REQUIRE_FALSE(failed);
        CHECK(failed.error().category() == Category::integrity);
        CHECK(untouched == std::string(10, '?'));
    }
}

TEST_CASE("app backups: a backup of one chunk is read in one request (L-9.5-24)")
{
    const auto key           = lea_key();
    const std::string sealed = seal(key, "history");
    Setup setup;
    setup.transport.respond = [&](const Recorded&) { return answer_of(sealed); }; // 200: the range is all
    auto reader = setup.client->app_backup_reader(frostline, setup.entry(entry_of(sealed, key)), key);
    REQUIRE(reader);
    CHECK(setup.transport.requests.size() == 1);
    std::string out(3, '?');
    const auto got = reader->read(2, std::as_writable_bytes(std::span(out.data(), out.size())));
    REQUIRE(got);
    CHECK(out == "sto");
}

TEST_CASE("app backups: parts leave only when asked for and agreed (L-9.5-26, L-9.5-28, L-9.5-31)")
{
    const auto key           = lea_key();
    const std::string sealed = seal(key, "a");
    const std::array<std::string_view, 2> parts { "activity", "settings" };
    const AppBackupTold told { parts, "1.5.0" };
    const std::array<std::pair<std::string_view, AppBackupParts>, 5> levels { {
        { "", AppBackupParts::none },
        { "a_new_value", AppBackupParts::none },
        { "optional", AppBackupParts::optional },
        { "proposed", AppBackupParts::proposed },
        { "required", AppBackupParts::required },
    } };
    for (const auto& [value, level] : levels)
    {
        CAPTURE(value);
        std::string limits = R"(,"app_backup_size":8388608,"app_backups_kept":10)";
        if (!value.empty())
            limits += R"(,"app_backup_parts":")" + std::string(value) + '"';
        Setup setup(R"("app_backups":1,)", limits);
        CHECK(setup.client->app_backup_parts() == level);
        setup.transport.respond = [&](const Recorded&)
        { return answer_of(R"({"schema":1,)" + entry_of(sealed, key) + "}", 201); };
        REQUIRE(setup.client->send_app_backup(frostline, bytes_of(sealed), {}, told));
        const Recorded& sent = setup.transport.requests.back();
        const bool leaves    = level != AppBackupParts::none;
        CHECK((sent.header("Lantern-App-Backup-Parts") != nullptr) == leaves);
        CHECK((sent.header("Lantern-App-Version") != nullptr) == leaves);
        if (leaves)
        {
            CHECK(*sent.header("Lantern-App-Backup-Parts") == "activity, settings");
            CHECK(*sent.header("Lantern-App-Version") == "1.5.0");
        }
    }

    Setup required(R"("app_backups":1,)",
        R"(,"app_backup_size":8388608,"app_backups_kept":10,"app_backup_parts":"required")");
    const auto silent = required.client->send_app_backup(frostline, bytes_of(sealed));
    REQUIRE_FALSE(silent);
    CHECK(silent.error().category() == Category::unsupported);
    const std::array<std::string_view, 1> one { "activity" };
    const std::array<std::string_view, 1> name { "Name" };
    const std::array<std::string_view, 2> twice { "a", "a" };
    std::array<std::string_view, 33> many {};
    std::vector<std::string> ids;
    for (std::size_t i = 0; i < many.size(); ++i)
        ids.push_back("p" + std::to_string(i));
    std::ranges::copy(ids, many.begin());
    const std::string long_version(65, 'a');
    for (const AppBackupTold& bad :
        { AppBackupTold { one, {} }, AppBackupTold { {}, "1" }, AppBackupTold { name, "1" },
            AppBackupTold { twice, "1" }, AppBackupTold { many, "1" }, AppBackupTold { one, " 1" },
            AppBackupTold { one, "1 " }, AppBackupTold { one, "1\n2" }, AppBackupTold { one, long_version } })
    {
        const auto sent = required.client->send_app_backup(frostline, bytes_of(sealed), {}, bad);
        REQUIRE_FALSE(sent);
        CHECK(sent.error().category() == Category::usage);
    }
    CHECK(required.transport.requests.empty());
}

TEST_CASE("app backups: after a 403 the handshake is read again, the error still said")
{
    const auto key           = lea_key();
    const std::string sealed = seal(key, "a");
    Setup setup;
    CHECK(setup.client->app_backup_parts() == AppBackupParts::none);
    setup.transport.respond = [](const Recorded& request)
    {
        if (request.method == "POST")
            return answer_of(
                R"({"schema":1,"type":"about:blank","title":"Forbidden","status":403,"code":"forbidden"})",
                403);
        return answer_of(handshake_of(R"("app_backups":1,)",
            R"(,"app_backup_size":8388608,"app_backups_kept":10,"app_backup_parts":"required")"));
    };
    const auto sent = setup.client->send_app_backup(frostline, bytes_of(sealed));
    REQUIRE_FALSE(sent);
    CHECK(sent.error().code() == Code::forbidden);
    CHECK(setup.client->app_backup_parts() == AppBackupParts::required);
}
