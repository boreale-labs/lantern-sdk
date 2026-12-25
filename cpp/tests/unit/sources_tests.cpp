// The sources of a grant (SPEC.md § 19.7) and the chunks checked as they come
// (§ 22.4, § 22.5): vectors/sources.json and the `fixed` part of
// vectors/chunks.json, then the client against mirrors that serve, lie,
// refuse, stop, slow down and lead elsewhere, answered from memory.
#include <doctest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "support.hpp"

using namespace lantern;
using lantern::test::Answer;
using lantern::test::FakeTransport;
using lantern::test::Recorded;
using lantern::test::spec_file;

namespace
{

json::Document vectors(std::string_view name)
{
    static std::deque<std::string> keep; // the DOM's views live as long as the text, which never moves
    keep.push_back(spec_file(std::string("vectors/") + std::string(name)));
    auto parsed = json::parse(keep.back());
    REQUIRE(parsed);
    return std::move(*parsed);
}

// A value written back, as a grant's answer carries it.
std::string dump(const json::Value& value)
{
    const auto quoted = [](std::string_view text)
    {
        std::string out = "\"";
        for (const char c : text)
        {
            if (static_cast<unsigned char>(c) < 0x20U || c == '"' || c == '\\')
            {
                constexpr std::string_view hex = "0123456789abcdef";
                out += "\\u00";
                out += hex[static_cast<unsigned char>(c) >> 4U];
                out += hex[static_cast<unsigned char>(c) & 15U];
            }
            else
                out += c;
        }
        return out + '"';
    };
    std::string out;
    switch (value.kind())
    {
        case json::Kind::null:
            return "null";
        case json::Kind::boolean:
            return value.boolean() ? "true" : "false";
        case json::Kind::number:
            return std::string(value.text());
        case json::Kind::string:
            return quoted(value.text());
        case json::Kind::array:
            for (const json::Value& item : value.items())
                out += (out.empty() ? "" : ",") + dump(item);
            return '[' + out + ']';
        case json::Kind::object:
            for (const auto& member : value.members())
                out += (out.empty() ? "" : ",") + quoted(member.key) + ':' + dump(member.value);
            return '{' + out + '}';
    }
    return out;
}

std::string_view text_of(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    REQUIRE(found != nullptr);
    return found->text();
}

std::uint64_t number_of(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    REQUIRE(found != nullptr);
    const auto number = found->to_u64();
    REQUIRE(number);
    return *number;
}

std::string hex_of(const Digest& digest)
{
    const auto hex = to_hex(digest);
    return { hex.data(), hex.size() };
}

Digest digest_of(std::string_view hex)
{
    const auto digest = digest_from_hex(hex);
    REQUIRE(digest);
    return *digest;
}

// The vectors' files: SHA-256(seed || i, i on 8 bytes big-endian), cut to size.
std::string stream(std::string_view seed, std::size_t size)
{
    std::string out;
    for (std::uint64_t i = 0; out.size() < size; ++i)
    {
        std::string input(seed);
        for (int shift = 56; shift >= 0; shift -= 8)
            input.push_back(static_cast<char>((i >> static_cast<unsigned>(shift)) & 0xFFU));
        const Digest digest = Sha256::of(input);
        out.append(reinterpret_cast<const char*>(digest.data()), digest.size());
    }
    out.resize(size);
    return out;
}

std::string file_of(const json::Value& file)
{
    if (file.find("zeros") != nullptr)
        return std::string(static_cast<std::size_t>(number_of(file, "zeros")), '\0');
    return stream(text_of(file, "seed"), static_cast<std::size_t>(number_of(file, "size")));
}

Result<Vector<GrantSource>> read_sources(const std::string& sources)
{
    const auto grant = read_grant(R"({"schema":1,"sha256":")" + std::string(64, '3')
        + R"(","size":1000,"grant":"YQ.YQ","expires":"2027-01-01T00:00:00Z")" + sources + '}');
    if (!grant)
        return std::unexpected(grant.error());
    REQUIRE(*grant);
    return (**grant).sources;
}

} // namespace

TEST_CASE("sources: those a client may try, of a grant always kept (L-19.7-5)")
{
    const auto doc = vectors("sources.json");
    for (const json::Value& v : doc.root().find("lists")->items())
    {
        CAPTURE(text_of(v, "name"));
        const json::Value* sources = v.find("sources");
        const auto got = read_sources(sources == nullptr ? std::string() : R"(,"sources":)" + dump(*sources));
        REQUIRE(got);
        const auto usable = v.find("usable")->items();
        REQUIRE(got->size() == usable.size());
        for (std::size_t i = 0; i < usable.size(); ++i)
        {
            const json::Value& wanted = sources->items()[static_cast<std::size_t>(*usable[i].to_u64())];
            CHECK((*got)[i].url == text_of(wanted, "url"));
            const json::Value* spki = wanted.find("spki");
            CHECK((*got)[i].spki.has_value() == (spki != nullptr));
            if (spki != nullptr && (*got)[i].spki)
                CHECK(hex_of(*(*got)[i].spki) == spki->text());
        }
    }
    // A load of a later version: the source without it
    const auto odd = read_sources(
        R"(,"sources":[{"url":"https://a.example.org/x","load":"idle"},{"url":"https://b.example.org/x","load":"high"}])");
    REQUIRE(odd);
    REQUIRE(odd->size() == 2);
    CHECK((*odd)[0].load.empty());
    CHECK((*odd)[1].load == "high");
}

TEST_CASE("sources: the connection a grant goes over, and what an answer leads to")
{
    const auto doc = vectors("sources.json");
    for (const json::Value& v : doc.root().find("connections")->items())
    {
        CAPTURE(text_of(v, "name"));
        const auto read = read_sources(R"(,"sources":[)" + dump(*v.find("source")) + ']');
        REQUIRE(read);
        REQUIRE(read->size() == 1);
        const json::Value* shown = v.find("certificate_spki");
        const json::Value* store = v.find("ca_store_accepts");
        CHECK(source_trusted((*read)[0],
                  shown->is_string() ? std::optional(digest_of(shown->text())) : std::nullopt,
                  store != nullptr && store->kind() == json::Kind::boolean && store->boolean())
            == v.find("sends_grant")->boolean());
    }
    const std::map<std::string_view, AfterSource> names { { "keep", AfterSource::keep },
        { "drop", AfterSource::drop }, { "grant", AfterSource::grant }, { "next", AfterSource::next } };
    for (const json::Value& v : doc.root().find("answers")->items())
    {
        CAPTURE(text_of(v, "name"));
        const auto status          = v.find("status")->to_u64();
        const json::Value& matches = *v.find("matches");
        CHECK(after_source(status ? std::optional(static_cast<std::uint16_t>(*status)) : std::nullopt,
                  matches.kind() == json::Kind::boolean && matches.boolean())
            == names.at(text_of(v, "then")));
    }
}

TEST_CASE("sources: the one a client that measures reads from (L-19.7-21)")
{
    const auto doc = vectors("sources.json");
    for (const json::Value& v : doc.root().find("choices")->items())
    {
        CAPTURE(text_of(v, "name"));
        std::vector<std::string_view> loads;
        for (const json::Value& source : v.find("sources")->items())
            loads.push_back(source.find("load") != nullptr ? source.find("load")->text() : "");
        std::vector<std::optional<std::uint64_t>> rates;
        for (const json::Value& rate : v.find("rates")->items())
            rates.push_back(rate.to_u64() ? std::optional(*rate.to_u64()) : std::nullopt);
        const auto takes = v.find("takes")->to_u64();
        CHECK(choose_source(loads, rates)
            == (takes ? std::optional(static_cast<std::size_t>(*takes)) : std::nullopt));
    }
}

TEST_CASE("sources: what is learnt of a mirror holds an hour, whatever the file")
{
    struct Memory final : SourceMemory
    {
        Time at {};
        [[nodiscard]] Time now() const noexcept override { return at; }
    } memory;
    memory.lied("https://north.example.org/a");
    memory.measured("https://north.example.org/a", 1000);
    CHECK(memory.banned("https://north.example.org:443/b"));
    CHECK(memory.rate("https://north.example.org/c") == 1000);
    CHECK_FALSE(memory.banned("https://north.example.org:8443/a"));
    CHECK_FALSE(memory.banned("https://south.example.org/a"));
    memory.at += std::chrono::hours(1);
    CHECK_FALSE(memory.banned("https://north.example.org/a"));
    CHECK_FALSE(memory.rate("https://north.example.org/a"));
}

TEST_CASE("chunks: lantern-fixed-1's vectors (SPEC.md 22.4)")
{
    const auto doc           = vectors("chunks.json");
    const json::Value& fixed = *doc.root().find("fixed");
    for (const json::Value& v : fixed.find("cases")->items())
    {
        CAPTURE(text_of(v, "name"));
        const std::string data = file_of(*v.find("file"));
        const Digest sha       = Sha256::of(data);
        CHECK(hex_of(sha) == text_of(v, "file_sha256"));
        const auto index = read_chunk_index(text_of(v, "index"), nullptr, sha, data.size());
        REQUIRE(index);
        REQUIRE(*index);
        CHECK((*index)->chunker == Chunker::fixed);
        CHECK((*index)->chunker_size == number_of(*v.find("chunker"), "size"));
        // The file itself as a seed: cut the same way, every chunk is found
        const std::array<Seed, 1> seeds { std::as_bytes(std::span(data)) };
        const auto plan = plan_delta(**index, seeds);
        REQUIRE(plan);
        CHECK(plan->to_read == 0);
        CHECK(plan->seeded == data.size());
    }
    for (const json::Value& v : fixed.find("refused")->items())
    {
        CAPTURE(text_of(v, "name"));
        const auto index = read_chunk_index(
            text_of(v, "index"), nullptr, digest_of(text_of(v, "file_sha256")), number_of(v, "file_size"));
        CHECK_FALSE((index.has_value() && index->has_value()));
    }
}

namespace
{

constexpr std::string_view origin = "https://shelf.example.org";
constexpr std::string_view uid    = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14";
constexpr std::int64_t start_time = 1'798'000'000;

class Collect final : public DownloadSink
{
  public:
    std::string bytes;
    unsigned restarts = 0;
    std::optional<std::size_t> full; // fails once it holds this much
    std::function<void()> on_write;
    Result<void> write(std::span<const std::byte> chunk) override
    {
        if (full && bytes.size() >= *full)
            return fail(Category::storage, "no room left");
        bytes.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        if (on_write)
            on_write();
        return {};
    }
    Result<void> restart() override
    {
        bytes.clear();
        ++restarts;
        return {};
    }
};

struct TestClock final : Clock
{
    std::int64_t at = start_time;
    std::int64_t unix_seconds() override { return at; }
};

// Goes on by `step` each time it is read: how slow the source asked last is.
struct TestMemory final : SourceMemory
{
    mutable Time at {};
    std::chrono::microseconds step { 1 };
    [[nodiscard]] Time now() const noexcept override { return at += step; }
};

std::string chunk_list(const std::string& file, std::size_t size)
{
    std::string chunks;
    for (std::size_t at = 0; at < file.size(); at += size)
    {
        const auto part = std::string_view(file).substr(at, size);
        chunks += (chunks.empty() ? "[" : ",[") + std::to_string(part.size()) + ",\""
            + hex_of(Sha256::of(part)) + "\"]";
    }
    return chunks;
}

std::string fixed_index(const Digest& sha, std::uint64_t length, std::size_t size, const std::string& chunks)
{
    return R"({"chunker":{"alg":"lantern-fixed-1","size":)" + std::to_string(size) + R"(},"chunks":[)"
        + chunks + R"(],"schema":1,"sha256":")" + hex_of(sha) + R"(","size":)" + std::to_string(length) + '}';
}

// A server that names mirrors in its grants, and those mirrors.
struct Fleet
{
    using Mirror = std::function<Answer(const Recorded&)>;

    std::string file   = stream("a fleet", (5 * 65536) + 1234);
    std::uint64_t size = file.size();
    Digest sha         = Sha256::of(file);
    std::string index  = fixed_index(sha, file.size(), 65536, chunk_list(file, 65536));
    AppChunks chunks;
    Ed25519Seed seed {};
    FakeTransport transport;
    TestClock clock;
    TestMemory memory;
    std::optional<Client> client;
    std::string sources; // the JSON of the grant's list
    std::map<std::string, Mirror> mirrors; // by host
    std::int64_t lifetime = 600;
    unsigned grants       = 0;
    Mirror server;

    Fleet(const Fleet&)            = delete;
    Fleet& operator=(const Fleet&) = delete;

    Fleet()
    {
        seed.fill(7);
        refer();
        server = [this](const Recorded& r) { return ranged(r); };
        connect();
    }

    // Again, with a watch.
    void connect(
        PaceWatch* watch = nullptr, ServerMaintenance* maintenance = nullptr, ServerLine* line = nullptr)
    {
        ClientConfig config;
        config.origin          = origin;
        config.user_agent      = "LanternTests/0.7";
        config.platform        = "switch";
        config.accept_language = "fr";
        config.clock           = &clock;
        config.pace            = watch;
        config.maintenance     = maintenance;
        config.line            = line;
        auto made              = Client::create(transport, config);
        REQUIRE(made);
        client.emplace(std::move(*made));
        transport.respond = [this](const Recorded& r) { return answer(r); };
        REQUIRE(client->handshake());
        REQUIRE(client->set_bearer_token("lt_lea-0123456789"));
        transport.requests.clear();
    }

    // 25 chunks of 4 MiB, all zeros.
    void grow()
    {
        constexpr std::size_t chunk = std::size_t { 4 } << 20U;
        const std::string zeros(chunk, '\0');
        const std::string entry = '[' + std::to_string(chunk) + ",\"" + hex_of(Sha256::of(zeros)) + "\"]";
        std::string entries     = entry;
        for (int i = 1; i < 25; ++i)
            entries += ',' + entry;
        file  = {};
        size  = std::uint64_t { 25 } * chunk;
        index = fixed_index(sha, size, chunk, entries);
        refer();
    }

    void refer()
    {
        chunks.url    = "/api/lantern/v1/chunks/sha256/" + hex_of(sha);
        chunks.size   = index.size();
        chunks.sha256 = Sha256::of(index);
    }

    // Names `host` after those already named, and what it answers.
    void name(const std::string& host, Mirror mirror, const std::string& more = {})
    {
        sources += (sources.empty() ? "" : ",") + (R"({"url":"https://)" + host) + "/blobs/sha256/"
            + hex_of(sha) + '"' + more + '}';
        mirrors[host] = std::move(mirror);
    }

    [[nodiscard]] DownloadTarget target() const
    {
        DownloadTarget t;
        t.url    = "/api/lantern/v1/files/f_frost";
        t.size   = size;
        t.sha256 = sha;
        return t;
    }

    [[nodiscard]] Answer ranged(const Recorded& r, std::optional<std::size_t> flip = {}) const
    {
        Answer a;
        a.headers.clear();
        const std::string* range = r.header("Range");
        REQUIRE(range != nullptr);
        const std::size_t dash = range->find('-');
        const auto first       = static_cast<std::size_t>(std::stoull(range->substr(6, dash - 6)));
        const auto last        = static_cast<std::size_t>(std::stoull(range->substr(dash + 1)));
        a.status               = 206;
        a.headers.emplace_back("Content-Range",
            "bytes " + std::to_string(first) + "-" + std::to_string(last) + "/" + std::to_string(size));
        a.body = file.substr(std::min(first, file.size()), last - first + 1);
        a.body.resize(last - first + 1); // a file of which only the first bytes are here
        if (flip && *flip >= first && *flip <= last)
            a.body[*flip - first] = static_cast<char>(a.body[*flip - first] ^ 1);
        return a;
    }

    Answer answer(const Recorded& r)
    {
        const auto json = [](std::string body)
        {
            Answer a;
            a.body = std::move(body);
            return a;
        };
        if (r.url.starts_with(std::string(origin) + '/'))
        {
            const std::string path = r.url.substr(origin.size());
            if (path == "/.well-known/lantern")
            {
                const PublicKey key = ed25519_public_key(seed);
                String text;
                base64_encode(key, text);
                return json(R"({"schema":1,"uid":")" + std::string(uid)
                    + R"(","name":"Fleet shelf","base":"/api/lantern","versions":[1],"platforms":["switch"],
                       "account":{"state":"active","scopes":["library"],"bound":false},
                       "features":{"library":1,"peers":1,"deltas":1},"auth":{"bearer_only":true,"skew":300},
                       "peers":{"key":")"
                    + std::string(text) + R"(","grant_lifetime":600},"limits":{"page_size":500}})");
            }
            if (path == std::string_view(chunks.url)
                || path == "/api/lantern/v1/chunks/sha256/" + hex_of(sha))
                return json(index);
            if (path == "/api/lantern/v1/grants/sha256/" + hex_of(sha))
            {
                ++grants;
                const auto grant = make_grant(seed, uid, sha, size, clock.at + lifetime + grants);
                REQUIRE(grant);
                return json(R"({"schema":1,"sha256":")" + hex_of(sha) + R"(","size":)" + std::to_string(size)
                    + R"(,"grant":")" + std::string(*grant)
                    + R"(","expires":"2027-01-01T00:00:00Z","sources":[)" + sources + "]}");
            }
            REQUIRE(path == target().url);
            CHECK(r.header("Lantern-Grant") == nullptr);
            CHECK(r.header("Authorization") != nullptr);
            CHECK_FALSE(r.by_ca);
            return server(r);
        }
        REQUIRE(r.url.starts_with("https://"));
        const std::string host = r.url.substr(8, r.url.find('/', 8) - 8);
        REQUIRE(mirrors.contains(host));
        // L-19.7-7: the grant, and what the request needs
        CHECK(r.by_ca);
        for (const auto& [header, value] : r.headers)
            CHECK((header == "Lantern-Grant" || header == "User-Agent" || header == "Range"));
        CHECK(r.header("Lantern-Grant") != nullptr);
        return mirrors.at(host)(r);
    }

    // Who was asked for bytes of the file, in turn, and from which byte.
    [[nodiscard]] std::vector<std::string> asked() const
    {
        std::vector<std::string> out;
        for (const Recorded& r : transport.requests)
        {
            if (r.header("Range") == nullptr)
                continue;
            const std::string host = r.url.substr(8, r.url.find('/', 8) - 8);
            const std::string from = r.header("Range")->substr(6, r.header("Range")->find('-') - 6);
            out.push_back(host + ' ' + from);
        }
        return out;
    }

    Mirror good()
    {
        return [this](const Recorded& r) { return ranged(r); };
    }
    Mirror lies(std::size_t at)
    {
        return [this, at](const Recorded& r) { return ranged(r, at); };
    }
    static Mirror says(std::uint16_t status)
    {
        return [status](const Recorded&)
        {
            Answer a;
            a.status = status;
            a.body   = "{}";
            return a;
        };
    }

    // The whole file, from its sources then the server.
    Collect download(bool with_index = true)
    {
        FileSources found(memory, target());
        client->find_sources(found, with_index ? &chunks : nullptr);
        CHECK((found.index() != nullptr) == with_index);
        DownloadState state;
        Collect sink;
        const auto done = client->download_with_sources(found, state, sink);
        REQUIRE(done);
        CHECK(sink.bytes == file);
        CHECK(found.read().from_server + found.read().from_sources >= file.size());
        return sink;
    }
};

using Asked = std::vector<std::string>;

} // namespace

TEST_CASE("client: a file from the mirror its grant names, with the grant alone")
{
    Fleet f;
    SUBCASE("with an index")
    {
        CHECK(f.download().restarts == 0);
    }
    SUBCASE("without one")
    {
        CHECK(f.download(false).restarts == 0);
        CHECK(f.asked() == Asked { "shelf.example.org 0" }); // no mirror named: the server
    }
    f.transport.requests.clear();
    f.name("north.example.org", f.good());
    f.name("south.example.org", f.good());
    f.download();
    CHECK(f.asked() == Asked { "north.example.org 0" });
    f.transport.requests.clear();
    f.download(false);
    CHECK(f.asked() == Asked { "north.example.org 0" });
}

TEST_CASE("client: a mirror that lies costs one chunk, then an hour (L-19.7-9, L-19.7-10)")
{
    Fleet f;
    f.name("north.example.org", f.lies(65536 + 100));
    f.name("south.example.org", f.good());
    const Collect sink = f.download();
    CHECK(sink.restarts == 0); // nothing wrong was ever written
    CHECK(f.asked() == Asked { "north.example.org 0", "south.example.org 65536" });
    // Another file of the hour, then one after it
    f.transport.requests.clear();
    f.download();
    CHECK(f.asked() == Asked { "south.example.org 0" });
    f.memory.at += std::chrono::hours(1);
    f.transport.requests.clear();
    f.download();
    CHECK(f.asked().front() == "north.example.org 0");
}

TEST_CASE("client: without an index the whole file tells, and is read again")
{
    Fleet f;
    f.name("north.example.org", f.lies(70000));
    const Collect sink = f.download(false);
    CHECK(sink.restarts == 1);
    CHECK(f.asked() == Asked { "north.example.org 0", "shelf.example.org 0" });
    CHECK(f.memory.banned("https://north.example.org/x"));
}

TEST_CASE("client: mirrors that refuse, stop or lead elsewhere end on the server (L-19.7-8, L-19.7-11)")
{
    Fleet f;
    for (const int status : { 302, 307, 404, 429, 500, 503 })
        f.name(
            "m" + std::to_string(status) + ".example.org", Fleet::says(static_cast<std::uint16_t>(status)));
    f.name("cut.example.org",
        [&f](const Recorded& r)
        {
            Answer a    = f.ranged(r);
            a.cut_after = (2 * 65536) + 50;
            return a;
        });
    f.name("whole.example.org",
        [&f](const Recorded&)
        {
            Answer a;
            a.headers.clear();
            a.body = f.file;
            return a;
        });
    CHECK(f.download().restarts == 0);
    const Asked asked = f.asked();
    REQUIRE(asked.size() == 9);
    CHECK(asked[6] == "cut.example.org 0");
    CHECK(asked[7] == "whole.example.org 131072"); // the whole file for a part of it: not read
    CHECK(asked[8] == "shelf.example.org 131072");
    CHECK_FALSE(f.memory.banned("https://cut.example.org/x")); // no lie
}

TEST_CASE("client: a 403 asks for a new grant, once (L-19.7-11), and a grant is renewed before it ends")
{
    Fleet f;
    SUBCASE("the new one is taken")
    {
        std::string first;
        f.name("north.example.org",
            [&f, &first](const Recorded& r)
            {
                if (first.empty())
                    first = *r.header("Lantern-Grant");
                return *r.header("Lantern-Grant") == first ? Fleet::says(403)(r) : f.ranged(r);
            });
        f.download();
        CHECK(f.grants == 2);
        CHECK(f.asked() == Asked { "north.example.org 0", "north.example.org 0" });
    }
    SUBCASE("refused again: the next source")
    {
        f.name("north.example.org", Fleet::says(403));
        f.download();
        CHECK(f.grants == 2);
        CHECK(f.asked() == Asked { "north.example.org 0", "north.example.org 0", "shelf.example.org 0" });
    }
    SUBCASE("a minute before it ends (L-19.7-12)")
    {
        f.name("north.example.org", f.good());
        FileSources file(f.memory, f.target());
        f.client->find_sources(file, &f.chunks);
        Collect sink;
        REQUIRE(f.client->read_chunks(file, 0, 1, sink));
        CHECK(f.grants == 1);
        f.clock.at += 560;
        REQUIRE(f.client->read_chunks(file, 1, 5, sink));
        CHECK(f.grants == 2);
        CHECK(sink.bytes == f.file);
    }
}

TEST_CASE("client: the spki stands in for the CA store, on the connection itself (L-19.7-6)")
{
    Fleet f;
    const std::string good
        = hex_of(Sha256::of(std::as_bytes(std::span(f.transport.shows)))); // what every connection shows
    f.name("north.example.org", f.good(), R"(,"spki":")" + std::string(64, '4') + '"');
    f.name("south.example.org", f.good(), R"(,"spki":")" + good + '"');
    f.download();
    CHECK(f.asked() == Asked { "south.example.org 0" }); // north got nothing
    CHECK(f.transport.connections_checked == 2);
}

TEST_CASE("client: a mirror too slow is left for the next (Annex B.19)")
{
    Fleet f;
    f.name("north.example.org",
        [&f](const Recorded& r)
        {
            f.memory.step = std::chrono::milliseconds(2);
            return f.ranged(r);
        });
    f.name("south.example.org",
        [&f](const Recorded& r)
        {
            f.memory.step = std::chrono::microseconds(1);
            return f.ranged(r);
        });
    f.download();
    const Asked asked = f.asked();
    REQUIRE(asked.size() == 2);
    CHECK(asked[0] == "north.example.org 0");
    CHECK(asked[1].starts_with("south.example.org "));
    CHECK_FALSE(f.memory.banned("https://north.example.org/x"));
}

TEST_CASE("client: the first sources of a large file are measured with bytes it needs (L-19.7-20, L-19.7-21)")
{
    Fleet f;
    f.grow();
    constexpr std::size_t chunk = std::size_t { 4 } << 20U;
    const auto at               = [&f](int step)
    {
        return [&f, step](const Recorded& r)
        {
            f.memory.step = std::chrono::microseconds(step);
            return f.ranged(r);
        };
    };
    f.name("a.example.org", at(8));
    f.name("b.example.org", at(1), R"(,"load":"high")");
    f.name("c.example.org", at(3), R"(,"load":"low")");
    f.name("d.example.org", at(1));
    FileSources file(f.memory, f.target());
    f.client->find_sources(file, &f.chunks);
    CHECK(file.chunks_of({ chunk - 1, chunk }).count == 2);
    CHECK(file.chunks_of({ chunk, chunk }).first == 1);
    Collect sink;
    REQUIRE(f.client->read_chunks(file, 0, 4, sink));
    CHECK(sink.bytes.size() == 4 * chunk);
    // The three first in turn, then the fastest that is not under a high load
    CHECK(f.asked()
        == Asked {
            "a.example.org 0", "b.example.org 4194304", "c.example.org 8388608", "c.example.org 12582912" });
    // Known for an hour: the next file is not measured again
    FileSources next(f.memory, f.target());
    f.client->find_sources(next, &f.chunks);
    f.transport.requests.clear();
    Collect other;
    REQUIRE(f.client->read_chunks(next, 0, 1, other));
    CHECK(f.asked() == Asked { "c.example.org 0" });
}

TEST_CASE("client: what the app does is not a mirror's fault")
{
    Fleet f;
    f.name("north.example.org", f.good());
    FileSources file(f.memory, f.target());
    f.client->find_sources(file, &f.chunks);
    SUBCASE("its sink is full: its own error, and the download goes on later")
    {
        DownloadState state;
        Collect sink;
        sink.full         = 65536;
        const auto failed = f.client->download_with_sources(file, state, sink);
        REQUIRE_FALSE(failed);
        CHECK(failed.error().category() == Category::storage);
        CHECK(state.received == 65536);
        sink.full.reset();
        REQUIRE(f.client->download_with_sources(file, state, sink));
        CHECK(sink.bytes == f.file);
        CHECK(sink.restarts == 0);
        CHECK(f.asked() == Asked { "north.example.org 0", "north.example.org 65536" });
    }
    SUBCASE("it stops")
    {
        std::atomic<bool> stop { false };
        Collect sink;
        sink.on_write      = [&stop] { stop = true; };
        const auto stopped = f.client->read_chunks(file, 1, 4, sink, &stop);
        REQUIRE_FALSE(stopped);
        CHECK(sink.bytes == f.file.substr(65536, 65536));
        CHECK(f.asked() == Asked { "north.example.org 65536" });
    }
    CHECK(file.left() == 1);
}

TEST_CASE("client: a file read by the index another server gave (22.6)")
{
    Fleet f;
    const auto index = f.client->chunk_index_of(f.sha, f.size);
    REQUIRE((index && *index));
    f.name("north.example.org", f.lies(65536));
    FileSources file(f.memory, f.target());
    CHECK(file.use_index(**index));
    f.client->find_sources(file, nullptr);
    REQUIRE(file.index() != nullptr);
    Collect sink;
    REQUIRE(f.client->read_chunks(file, 0, 2, sink));
    CHECK(sink.bytes == f.file.substr(0, 131072)); // the wrong chunk was asked of the server again
    SUBCASE("not that of another file")
    {
        ChunkIndex other = **index;
        other.sha256     = Sha256::of("another file");
        CHECK_FALSE(file.use_index(other));
        other = **index;
        ++other.size;
        CHECK_FALSE(file.use_index(other));
        CHECK(same_digest(file.index()->sha256, f.sha));
    }
}

TEST_CASE("client: the server's own error is the only one seen, its own bytes are checked too")
{
    Fleet f;
    f.name("north.example.org", Fleet::says(404));
    FileSources file(f.memory, f.target());
    f.client->find_sources(file, &f.chunks);
    DownloadState state;
    Collect sink;
    SUBCASE("it is busy")
    {
        f.server          = Fleet::says(503);
        const auto failed = f.client->download_with_sources(file, state, sink);
        REQUIRE_FALSE(failed);
        CHECK(failed.error().status() == 503);
    }
    SUBCASE("other bytes than its index")
    {
        f.server          = f.lies(65536);
        const auto failed = f.client->download_with_sources(file, state, sink);
        REQUIRE_FALSE(failed);
        CHECK(failed.error().category() == Category::integrity);
        CHECK(sink.bytes == f.file.substr(0, 65536));
    }
    CHECK_FALSE(f.client->read_chunks(file, 6, 1, sink));
}

namespace
{

// Waits by the sources' own clock.
struct MemoryWatch final : PaceWatch
{
    explicit MemoryWatch(TestMemory& memory)
        : memory_(memory)
    {
    }
    std::vector<PaceHeard> said;
    std::chrono::milliseconds waited { 0 };
    bool goes_on = true;
    void heard(const PaceHeard& one) override { said.push_back(one); }
    bool pause(std::chrono::milliseconds time) override
    {
        waited += time;
        memory_.at += time;
        return goes_on;
    }

  private:
    TestMemory& memory_;
};

Answer later(const std::string& seconds, std::uint16_t status = 429)
{
    Answer a;
    a.status  = status;
    a.headers = { { "Retry-After", seconds }, { "Lantern-Pace", "limited;on=device;for=9" } };
    return a;
}

} // namespace

TEST_CASE("client: a mirror that says later is passed by, then asked again (Annex B.2)")
{
    Fleet fleet;
    fleet.grow();
    bool busy = true;
    fleet.name("north.example.org",
        [&](const Recorded& r) { return std::exchange(busy, false) ? later("5", 503) : fleet.ranged(r); });
    FileSources file(fleet.memory, fleet.target());
    fleet.client->find_sources(file, &fleet.chunks);
    CHECK(file.left() == 1);
    Collect sink;
    REQUIRE(fleet.client->read_chunks(file, 0, 1, sink));
    CHECK(file.left() == 0); // for now
    // The server is asked for a range meanwhile, not for all the rest
    Collect little;
    little.full = 1;
    CHECK_FALSE(fleet.client->read_chunks(file, 1, 20, little));
    CHECK(*fleet.transport.requests.back().header("Range") == "bytes=4194304-71303167");
    fleet.memory.at += std::chrono::seconds(6);
    CHECK(file.left() == 1);
    REQUIRE(fleet.client->read_chunks(file, 1, 1, sink));
    CHECK(fleet.asked()
        == Asked { "north.example.org 0", "shelf.example.org 0", "shelf.example.org 4194304",
            "north.example.org 4194304" });
    CHECK(sink.bytes.size() == std::size_t { 8 } << 20U);
}

TEST_CASE("client: a mirror that says later for too long is left")
{
    Fleet fleet;
    fleet.name("north.example.org", [&](const Recorded&) { return later("7200"); });
    FileSources file(fleet.memory, fleet.target());
    fleet.client->find_sources(file, &fleet.chunks);
    DownloadState state;
    Collect sink;
    REQUIRE(fleet.client->download_with_sources(file, state, sink));
    fleet.memory.at += std::chrono::hours(3);
    CHECK(file.left() == 0);
}

TEST_CASE("client: the server and its mirrors all say later: a wait, told, then the file")
{
    Fleet fleet;
    MemoryWatch watch(fleet.memory);
    fleet.connect(&watch);
    unsigned refused = 0;
    fleet.name("north.example.org", [&](const Recorded&) { return later("40"); });
    fleet.server = [&](const Recorded& r) { return refused++ < 2 ? later("7") : fleet.ranged(r); };
    FileSources file(fleet.memory, fleet.target());
    fleet.client->find_sources(file, &fleet.chunks);
    DownloadState state;
    Collect sink;
    SUBCASE("it is given in the end")
    {
        REQUIRE(fleet.client->download_with_sources(file, state, sink));
        CHECK(sink.bytes == fleet.file);
        CHECK(watch.waited >= std::chrono::seconds(14));
        CHECK(watch.waited < std::chrono::seconds(20));
        REQUIRE_FALSE(watch.said.empty());
        CHECK(watch.said.front().from == BytesFrom::server);
        CHECK(watch.said.front().pace
            == Pace { .word = PaceWord::limited, .on = PaceOn::device, .ends_in = 9 });
        CHECK(watch.said.front().wait > std::chrono::seconds(6));
        CHECK_FALSE(watch.said.back().pace); // the bytes, of which it says nothing
    }
    SUBCASE("its user stops")
    {
        watch.goes_on   = false;
        const auto done = fleet.client->download_with_sources(file, state, sink);
        REQUIRE_FALSE(done);
        CHECK(done.error().category() == Category::usage);
    }
    SUBCASE("for ever: its error, once ten minutes went by")
    {
        fleet.server    = [&](const Recorded&) { return later("60"); };
        const auto done = fleet.client->download_with_sources(file, state, sink);
        REQUIRE_FALSE(done);
        CHECK(done.error().status() == 429);
        CHECK(watch.waited <= std::chrono::seconds(600));
        CHECK(watch.waited > std::chrono::seconds(300));
    }
}

TEST_CASE("client: a mirror's pace is told without whose limit it is (L-6.7-6)")
{
    Fleet fleet;
    MemoryWatch watch(fleet.memory);
    fleet.connect(&watch);
    fleet.name("north.example.org",
        [&](const Recorded& r)
        {
            Answer a = fleet.ranged(r);
            a.headers.emplace_back("Lantern-Pace", "limited;on=account;for=60");
            return a;
        });
    FileSources file(fleet.memory, fleet.target());
    fleet.client->find_sources(file, &fleet.chunks);
    DownloadState state;
    Collect sink;
    REQUIRE(fleet.client->download_with_sources(file, state, sink));
    REQUIRE_FALSE(watch.said.empty());
    CHECK(watch.said.front().file == fleet.sha);
    CHECK(watch.said.front().from == BytesFrom::mirror);
    CHECK(watch.said.front().pace == Pace { .word = PaceWord::limited, .on = {}, .ends_in = 60 });
}

TEST_CASE("client: a differential update reads its chunks from the grant's sources first")
{
    Fleet f;
    f.name("north.example.org", f.lies(300));
    f.name("south.example.org", f.good());
    FileSources file(f.memory, f.target());
    f.client->find_sources(file, nullptr);
    DeltaOptions options;
    options.sources = &file;
    // The older version holds all but the first chunk
    const std::string old = std::string(65536, 'x') + f.file.substr(65536);
    const std::array<Seed, 1> seeds { std::as_bytes(std::span(old)) };
    Collect sink;
    const auto report = f.client->download_with_seeds(f.target(), f.chunks, seeds, sink, options);
    REQUIRE(report);
    CHECK_FALSE(report->whole_file);
    CHECK(sink.bytes == f.file);
    CHECK(f.asked() == Asked { "north.example.org 0", "south.example.org 0" });
    CHECK(f.memory.banned("https://north.example.org/x"));
    // Nothing in common: the whole file, from the sources too
    f.transport.requests.clear();
    Collect whole;
    const auto again = f.client->download_with_seeds(f.target(), f.chunks, {}, whole, options);
    REQUIRE(again);
    CHECK(again->whole_file);
    CHECK(whole.bytes == f.file);
    CHECK(f.asked() == Asked { "south.example.org 0" });
}

TEST_CASE("client: several clients read one file's chunks from the same sources")
{
    Fleet f;
    f.name("north.example.org", f.lies(3 * 65536));
    f.name("south.example.org", f.good());
    SourceMemory memory; // the real clock
    FileSources file(memory, f.target());
    f.client->find_sources(file, &f.chunks);
    const std::string token = "lt_lea-0123456789";
    std::array<Collect, 2> sinks;
    std::array<bool, 2> done {};
    std::vector<std::thread> threads;
    // Each has its own transport and client, as an installer's connections do
    std::array<FakeTransport, 2> transports;
    std::vector<Client> clients;
    for (FakeTransport& transport : transports)
    {
        transport.respond = [&f](const Recorded& r)
        {
            if (r.header("Range") == nullptr)
                return f.answer(r);
            return r.url.starts_with("https://north.") ? f.ranged(r, 3 * 65536) : f.ranged(r);
        };
        ClientConfig config;
        config.origin     = origin;
        config.user_agent = "LanternTests/0.7";
        config.clock      = &f.clock;
        auto made         = Client::create(transport, config);
        REQUIRE(made);
        clients.push_back(std::move(*made));
        REQUIRE(clients.back().handshake());
        REQUIRE(clients.back().set_bearer_token(token));
    }
    threads.reserve(2);
    for (std::size_t i = 0; i < 2; ++i)
        threads.emplace_back(
            [&, i] { done.at(i) = clients[i].read_chunks(file, i * 3, 3, sinks.at(i)).has_value(); });
    for (std::thread& thread : threads)
        thread.join();
    CHECK(done[0]);
    CHECK(done[1]);
    CHECK(sinks[0].bytes + sinks[1].bytes == f.file);
    CHECK(file.left() == 1);
}

TEST_CASE("client: a maintenance of the server leaves its mirrors, and is waited for without one (4.4)")
{
    Fleet f;
    lantern::test::TestMaintenance maintenance;
    lantern::test::Patient watch(maintenance);
    f.connect(&watch, &maintenance);
    bool active        = false;
    const auto refused = [](std::uint16_t status)
    {
        Answer a;
        a.status = status;
        a.body
            = R"({"schema":1,"status":503,"code":"maintenance","maintenance":{"active":true,"retry":600}})";
        a.headers.emplace_back("Retry-After", "600");
        return a;
    };
    f.transport.respond = [&](const Recorded& r)
    {
        if (active && r.url.starts_with(std::string(origin) + "/api/"))
            return refused(503);
        Answer a = f.answer(r);
        if (active && r.url.ends_with("/.well-known/lantern"))
            a.body.insert(1, R"("maintenance":{"active":true,"retry":600},)");
        return a;
    };
    const auto read = [&](FileSources& found)
    {
        DownloadState state;
        Collect sink;
        const auto done = f.client->download_with_sources(found, state, sink);
        REQUIRE(done);
        CHECK(sink.bytes == f.file);
    };

    SUBCASE("a grant already given is used, and the server asked nothing")
    {
        f.name("north.example.org", f.good());
        FileSources found(f.memory, f.target());
        f.client->find_sources(found, &f.chunks);
        active = true;
        read(found);
        CHECK(f.asked() == Asked { "north.example.org 0" });
        CHECK(watch.said.empty());
    }
    SUBCASE("a grant refused during it is asked for again once it is over")
    {
        f.name("north.example.org", f.good());
        active = true;
        FileSources found(f.memory, f.target());
        watch.each = [&] { active = active && watch.waited < std::chrono::hours(3); };
        f.client->find_sources(found, &f.chunks); // its index waited for
        CHECK(watch.waited >= std::chrono::hours(3));
        read(found);
        CHECK(f.asked() == Asked { "north.example.org 0" });
        CHECK(f.grants == 1);
    }
    SUBCASE("without a source left, the file goes on where it stopped")
    {
        f.name("north.example.org",
            [&](const Recorded& r)
            {
                active      = true;
                Answer a    = f.ranged(r);
                a.cut_after = 70000;
                return a;
            });
        FileSources found(f.memory, f.target());
        f.client->find_sources(found, &f.chunks);
        watch.each = [&] { active = active && watch.waited < std::chrono::hours(3); };
        read(found);
        CHECK(f.asked()
            == Asked { "north.example.org 0", "shelf.example.org 65536", "shelf.example.org 65536" });
        CHECK(watch.waited >= std::chrono::hours(3));
        CHECK(watch.said.size() >= 18);
    }
    SUBCASE("a mirror's 503 is its own")
    {
        f.name("north.example.org", [&](const Recorded&) { return refused(503); });
        FileSources found(f.memory, f.target());
        f.client->find_sources(found, &f.chunks);
        read(found);
        CHECK_FALSE(f.client->maintenance());
        CHECK(watch.said.empty());
    }
}

TEST_CASE("client: mirrors are asked without a line, and the server left waits its turn (25.5)")
{
    Fleet f;
    lantern::test::TestLine line;
    lantern::test::Queued watch(line);
    f.connect(&watch, nullptr, &line);
    bool full           = true;
    f.transport.respond = [&](const Recorded& r)
    {
        Answer a;
        if (r.url.ends_with("/v1/queue"))
        {
            a.body = full ? R"({"schema":1,"state":"waiting","retry":30,"keep":900})"
                          : R"({"schema":1,"state":"turn"})";
            return a;
        }
        if (r.url.contains("/files/") && full)
        {
            CHECK(r.header("Lantern-Queue") != nullptr);
            a.status = 503;
            a.headers.emplace_back("Retry-After", "30");
            a.body = R"({"schema":1,"status":503,"code":"queued","queue":{"state":"waiting","retry":30}})";
            return a;
        }
        if (!r.url.starts_with(origin))
            CHECK(r.header("Lantern-Queue") == nullptr);
        return f.answer(r);
    };
    watch.each      = [&] { full = watch.waited < std::chrono::hours(1); };
    const auto read = [&](std::size_t cut)
    {
        f.name("north.example.org",
            [&f, cut](const Recorded& r)
            {
                Answer a = f.ranged(r);
                if (cut != 0)
                    a.cut_after = cut;
                return a;
            });
        FileSources found(f.memory, f.target());
        f.client->find_sources(found, &f.chunks);
        DownloadState state;
        Collect sink;
        const auto done = f.client->download_with_sources(found, state, sink);
        REQUIRE(done);
        CHECK(sink.bytes == f.file);
    };
    SUBCASE("a mirror that has it all")
    {
        read(0);
        CHECK(watch.waited.count() == 0);
    }
    SUBCASE("a mirror that stops")
    {
        read(70000);
        CHECK(watch.waited >= std::chrono::hours(1));
        CHECK(watch.waited <= std::chrono::hours(1) + std::chrono::seconds(30));
        CHECK_FALSE(line.place());
    }
}
