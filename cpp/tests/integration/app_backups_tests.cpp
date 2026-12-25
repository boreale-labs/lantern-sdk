// An app's own encrypted backups (SPEC.md § 9.5) against the reference server, and swapped with the Python
// library through files (run_server.py). Fictional names and keys: Frostline Tales.
#include <doctest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <lantern/lantern.hpp>

#include "posix_http.hpp"
#include "posix_system.hpp"

using namespace lantern;

namespace
{

constexpr std::string_view frostline = "org.example.frostline";

std::string env(const char* name)
{
    const char* value = std::getenv(name);
    REQUIRE_MESSAGE(value != nullptr, "run through run_server.py: ", name, " is not set");
    return value;
}

class TextSource final : public UploadSource
{
  public:
    explicit TextSource(std::string_view text)
        : text_(text)
    {
    }
    Result<void> read(std::uint64_t offset, std::span<std::byte> out) override
    {
        std::memcpy(out.data(), text_.data() + offset, out.size());
        return {};
    }

  private:
    std::string_view text_;
};

class Collect final : public DownloadSink
{
  public:
    std::string text;
    Result<void> write(std::span<const std::byte> chunk) override
    {
        text.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        return {};
    }
    Result<void> restart() override
    {
        text.clear();
        return {};
    }
};

// run_server.py's swap_content()
std::string swap_content(std::size_t seed, std::size_t size)
{
    std::string out;
    for (std::size_t i = 0; i < size; ++i)
        out.push_back(static_cast<char>((i * 31 + seed) % 253));
    return out;
}

std::string read_file(const std::string& path)
{
    std::string out;
    std::FILE* file = std::fopen(path.c_str(), "rb");
    REQUIRE(file != nullptr);
    char buffer[4096];
    std::size_t got = 0;
    while ((got = std::fread(buffer, 1, sizeof buffer, file)) > 0)
        out.append(buffer, got);
    std::fclose(file);
    return out;
}

} // namespace

TEST_CASE("app backups: sent, listed, opened by its key alone, and erased")
{
    posix::LoopbackTransport transport;
    posix::SystemRandom random;
    const std::string origin = env("LANTERN_TEST_PRIVATE");
    ClientConfig config;
    config.origin     = origin;
    config.user_agent = "LanternCppTests/0.6";
    config.platform   = "switch";
    config.random     = &random;
    auto client       = Client::create(transport, config);
    REQUIRE(client);
    KeySeed seed {};
    REQUIRE(base64_decode(env("LANTERN_TEST_KEY"), seed));
    REQUIRE(client->set_credentials(env("LANTERN_TEST_TOKEN"), DeviceKey::from_seed(seed)));
    REQUIRE(client->handshake());
    REQUIRE(client->app_backups_open());

    const auto key = SaveKey::generate(random);
    REQUIRE(key);
    const auto header = make_save_header(*key, random, frostline);
    REQUIRE(header);
    const std::string content = swap_content(3, 2 * save_chunk_size + 1234);
    TextSource plain(content);
    auto source = EncryptingSource::create(*key, *header, plain, content.size(), {}, frostline);
    REQUIRE(source);
    const auto sent = client->send_app_backup(frostline, *source, source->size());
    REQUIRE(sent);
    REQUIRE(*sent);
    const AppBackup kept = **sent;
    CHECK(kept.size == encrypted_save_size(content.size()));

    // The answer lost: the header kept and the same content make the same bytes, and the server has them
    // (L-9.5-9)
    TextSource same(content);
    auto again = EncryptingSource::create(*key, *header, same, content.size(), {}, frostline);
    REQUIRE(again);
    const auto resent = client->send_app_backup(frostline, *again, again->size());
    REQUIRE(resent);
    REQUIRE(*resent);
    CHECK((*resent)->backup_id == kept.backup_id);

    AppBackupsQuery query;
    query.homebrew    = frostline;
    const auto listed = client->app_backups(query);
    REQUIRE(listed);
    REQUIRE(*listed);
    REQUIRE((*listed)->items.size() == 1);
    const AppBackup& entry = (*listed)->items.front();
    CHECK(entry.backup_id == kept.backup_id);

    // Opened with the phrase, as on a console that was reset
    const auto phrase = key->phrase();
    const auto typed  = SaveKey::from_phrase(std::string_view(phrase.data(), phrase.size()));
    REQUIRE(typed);
    Collect opened;
    REQUIRE(client->open_app_backup(frostline, entry, *typed, opened));
    CHECK(opened.text == content);
    const auto other = SaveKey::generate(random);
    REQUIRE(other);
    Collect none;
    CHECK_FALSE(client->open_app_backup(frostline, entry, *other, none));
    CHECK(none.text.empty());

    REQUIRE(client->delete_app_backup(entry));
    const auto gone = client->open_app_backup(frostline, entry, *key, none);
    REQUIRE_FALSE(gone);
    CHECK(gone.error().status() == 404);
    CHECK(client->delete_app_backups(frostline)); // none left: no error
}

TEST_CASE("app backups: the Python library's open here, and this one's are left for it to open")
{
    const char* folder = std::getenv("LANTERN_TEST_SWAP");
    if (folder == nullptr)
    {
        MESSAGE("no Python library to swap backups with");
        return;
    }
    SaveKeyBytes bytes {};
    for (std::size_t i = 0; i < bytes.size(); ++i)
        bytes[i] = static_cast<std::uint8_t>(i);
    const auto key = SaveKey::from_bytes(bytes);
    posix::SystemRandom random;
    struct Case
    {
        const char* name;
        std::size_t size;
    };
    for (const Case& c : { Case { "small", 120 }, Case { "large", 200000 } })
    {
        CAPTURE(c.name);
        const std::string theirs = read_file(std::string(folder) + "/python-" + c.name + ".bin");
        Collect opened;
        REQUIRE(
            decrypt_save(key, std::as_bytes(std::span(theirs.data(), theirs.size())), opened, {}, frostline));
        CHECK(opened.text == swap_content(7, c.size));

        const std::string content = swap_content(11, c.size);
        const auto header         = make_save_header(key, random, frostline);
        REQUIRE(header);
        Vector<std::byte> ours;
        REQUIRE(encrypt_save(
            key, *header, std::as_bytes(std::span(content.data(), content.size())), ours, frostline));
        const std::string path = std::string(folder) + "/cpp-" + c.name + ".bin";
        std::FILE* file        = std::fopen(path.c_str(), "wb");
        REQUIRE(file != nullptr);
        CHECK(std::fwrite(ours.data(), 1, ours.size(), file) == ours.size());
        CHECK(std::fclose(file) == 0);
    }
}
