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
