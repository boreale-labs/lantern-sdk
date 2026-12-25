// What the client's sources share: the shape of a call and of an answer,
// and the small checks of headers and queries. Not installed.
#pragma once

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/client.hpp>
#include <lantern/encoding.hpp>
#include <lantern/memory.hpp>
#include <lantern/system.hpp>
#include <lantern/transport.hpp>

namespace lantern
{

// A download's say about the device's system (SPEC.md § 6.1, L-6.1-8): the
// outermost download call of a Client says it once, before it reads anything;
// the calls it makes (a mirror, a peer, the server) say nothing more. An exact
// version the device is below is refused when nobody decides (L-6.1-9).
struct Client::SystemScope
{
    explicit SystemScope(Client& client) noexcept
        : client_(&client)
        , outer_(client.system_depth_++ == 0)
    {
    }
    SystemScope(const SystemScope&)            = delete;
    SystemScope& operator=(const SystemScope&) = delete;
    SystemScope(SystemScope&&)                 = delete;
    SystemScope& operator=(SystemScope&&)      = delete;
    ~SystemScope() { --client_->system_depth_; }

    [[nodiscard]] Result<void> check(const DownloadTarget& target) const
    {
        if (!outer_ || target.min_system == nullptr)
            return {};
        const SystemCheck said = check_min_system(*target.min_system, client_->system_, client_->allocator_);
        if (said.decision == SystemDecision::ok)
            return {};
        const bool go = client_->system_decide_ != nullptr
            ? client_->system_decide_->proceed(said, *target.min_system)
            : said.decision != SystemDecision::refusable;
        if (go)
            return {};
        return fail(
            Category::refused, "the device's system is older than the app's min_system (SPEC.md 6.1)");
    }

  private:
    Client* client_;
    bool outer_;
};

// Who waits for its turn in the server's line, and asks for all that wait (§ 25, wait_turn()), known by its
// address: whatever ends it, another may ask then.
struct Client::Asker
{
    explicit Asker(ServerLine* of) noexcept
        : line(of)
    {
    }
    Asker(const Asker&)            = delete;
    Asker& operator=(const Asker&) = delete;
    Asker(Asker&&)                 = delete;
    Asker& operator=(Asker&&)      = delete;
    ~Asker()
    {
        if (line != nullptr)
            line->release(this);
    }
    ServerLine* line;
};

// One request, as the client's routes describe it.
struct Client::Call
{
    Method method = Method::get;
    std::string_view url;
    std::span<const std::byte> body;
    // A body read a piece at a time instead (Request::source), with its SHA-256,
    // for a transport that streams bodies.
    UploadSource* source      = nullptr;
    std::uint64_t source_size = 0;
    Digest source_sha256 {};
    std::string_view content_type = "application/json";
    std::span<const Header> extra;
    // Sent without the token (pairing).
    bool anonymous = false;
    // A poll of a pairing made with a key: signed by `poll_signer`, without
    // Authorization (§ 5.4).
    DeviceSigner* poll_signer = nullptr;
    // The handshake: its Date sets the clock's offset (Annex B.9).
    bool take_date = false;
    // What the answer may be (an event stream's text/event-stream).
    std::string_view accept = "application/json";
    // A mirror or a peer (§ 19.1): no token, no signature, none of the
    // client's own headers but its User-Agent; plain HTTP to a private
    // network allowed (§ 19.2).
    bool untrusted = false;
    // A peer's HTTPS connection (§ 19.6): its key goes to the check before
    // anything but the TLS handshake is sent.
    ConnectionCheck* connection_check = nullptr;
    // A grant's source without `spki`: the CA store decides (L-19.7-6).
    bool by_ca = false;
    // Give up after this long without a byte (0: the transport's own time).
    std::chrono::milliseconds patience { 0 };
    // Request::witness and Request::within, of a holder of a permit (§ 27.6).
    ConnectionCheck* witness = nullptr;
    std::chrono::milliseconds within { 0 };
    // A JSON document: Accept-Encoding gzip (§ 2.1).
    bool compressible = false;
    // The SHA-256 of the file asked for, and who is asked: the watch hears what they say of its bytes.
    const Digest* file = nullptr;
    BytesFrom from     = BytesFrom::server;
    // Who waited for the turn of this file (§ 25, wait_turn()); null for all that does not wait.
    const Asker* asker = nullptr;
    // The most a 2xx answer's body may hold (0: the document limit).
    std::size_t max_body = 0;
};

// A whole answer, for the documents and the errors.
struct Client::Response
{
    std::uint16_t status = 0;
    String body;
    String content_type;
    String retry_after;
    String upload_offset;
    String upload_length;
    String chunk_size;
    String content_encoding;
    String date;
    bool untrusted = false; // a mirror's or a peer's

    explicit Response(Allocator allocator)
        : body(allocator)
        , content_type(allocator)
        , retry_after(allocator)
        , upload_offset(allocator)
        , upload_length(allocator)
        , chunk_size(allocator)
        , content_encoding(allocator)
        , date(allocator)
    {
    }
};

namespace detail
{

inline constexpr std::size_t max_headers      = 64;
inline constexpr std::size_t max_header_bytes = std::size_t { 8 } * 1024;

inline char lower(char c) noexcept
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

inline bool equal_ignoring_case(std::string_view a, std::string_view b) noexcept
{
    return a.size() == b.size()
        && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) { return lower(x) == lower(y); });
}

// A header value the app gives: printable ASCII and spaces, nothing that
// could end the line.
inline bool header_value(std::string_view value) noexcept
{
    return std::ranges::all_of(value,
        [](char c)
        {
            const auto byte = static_cast<unsigned char>(c);
            return byte >= 0x20U && byte < 0x7FU;
        });
}

// Text for people sent in a document or a header: UTF-8 without control
// characters (§ 13's strings).
inline bool plain_text(std::string_view text, std::size_t max_bytes) noexcept
{
    return text.size() <= max_bytes
        && std::ranges::none_of(text,
            [](char c)
            {
                const auto byte = static_cast<unsigned char>(c);
                return byte < 0x20U || byte == 0x7FU;
            });
}

// RFC 6750's b64token: what a bearer token may hold.
inline bool bearer_token(std::string_view token) noexcept
{
    if (token.empty() || token.size() > 4096)
        return false;
    const std::size_t end = token.find_last_not_of('=') + 1;
    return std::all_of(token.begin(), token.begin() + static_cast<std::ptrdiff_t>(end),
        [](char c)
        {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
                || c == '.' || c == '_' || c == '~' || c == '+' || c == '/';
        });
}

inline bool json_media_type(std::string_view content_type) noexcept
{
    std::string_view type = content_type.substr(0, content_type.find(';'));
    while (!type.empty() && type.back() == ' ')
        type.remove_suffix(1);
    return equal_ignoring_case(type, "application/json")
        || (type.size() > 5 && equal_ignoring_case(type.substr(type.size() - 5), "+json"));
}

inline void add_query(String& url, bool& first, std::string_view name, std::string_view value)
{
    if (value.empty())
        return;
    url.push_back(first ? '?' : '&');
    first = false;
    url.append(name);
    url.push_back('=');
    percent_encode(value, url);
}

inline void add_query(String& url, bool& first, std::string_view name, std::optional<std::uint32_t> value)
{
    if (!value)
        return;
    std::array<char, 12> buffer {};
    const auto result = std::to_chars(buffer.data(), buffer.data() + buffer.size(), *value);
    add_query(url, first, name,
        std::string_view(buffer.data(), static_cast<std::size_t>(result.ptr - buffer.data())));
}

inline std::optional<std::uint64_t> parse_u64(std::string_view text) noexcept
{
    std::uint64_t value = 0;
    const char* end     = text.data() + text.size();
    const auto result   = std::from_chars(text.data(), end, value);
    if (text.empty() || result.ec != std::errc {} || result.ptr != end)
        return std::nullopt;
    return value;
}

// A Content-Range: "bytes 100-199/200".
struct ContentRange
{
    std::uint64_t first = 0;
    std::uint64_t last  = 0;
    std::uint64_t total = 0;
};

inline std::optional<ContentRange> parse_content_range(std::string_view value) noexcept
{
    if (!value.starts_with("bytes "))
        return std::nullopt;
    value.remove_prefix(6);
    const std::size_t dash  = value.find('-');
    const std::size_t slash = value.find('/');
    if (dash == std::string_view::npos || slash == std::string_view::npos || dash > slash)
        return std::nullopt;
    const auto first = parse_u64(value.substr(0, dash));
    const auto last  = parse_u64(value.substr(dash + 1, slash - dash - 1));
    const auto total = parse_u64(value.substr(slash + 1));
    if (!first || !last || !total || *first > *last || *last >= *total)
        return std::nullopt;
    return ContentRange { *first, *last, *total };
}

// What a source says of its answer, against the `range` asked of a file of
// `size` bytes (L-22.3-3): 206 of that very range, or 200 when it is the
// whole file.
inline Result<void> check_range_answer(std::uint16_t status, const std::optional<ContentRange>& shown,
    std::optional<std::uint64_t> length, const ByteRange& range, std::uint64_t size)
{
    if (status == 206)
    {
        if (!shown || shown->first != range.first || shown->last != range.last || shown->total != size)
            return fail(Category::invalid_response, "a Content-Range that is not the range asked");
    }
    else if (range.first != 0 || range.last + 1 != size)
    {
        // The whole file, sent for a part of it: not read
        return fail(Category::invalid_response, "a source that does not honour Range");
    }
    if (length && *length != range.length())
        return fail(Category::invalid_response, "a Content-Length that is not the range's");
    return {};
}

inline std::span<const std::byte> bytes_of(std::string_view text) noexcept
{
    return std::as_bytes(std::span(text.data(), text.size()));
}

// A path segment of an id the app gives: what it holds is percent-encoded,
// but an empty one is no id.
inline Result<void> append_segment(String& url, std::string_view id)
{
    if (id.empty() || id.size() > 512)
        return fail(Category::usage, "an empty or overlong id");
    percent_encode(id, url);
    return {};
}

} // namespace detail

// The documents' reads, for every source of the client.
template <class T, class Reader> Read<T> Client::read(const Call& call, Reader reader)
{
    const auto response = fetch(call);
    if (!response)
        return std::unexpected(response.error());
    if (response->status < 200 || response->status >= 300)
        return std::unexpected(problem(*response));
    if (!detail::json_media_type(response->content_type))
        return fail(Category::invalid_response, "a document that is not application/json");
    return reader(response->body, decode_);
}

template <class T, class Reader>
Read<T> Client::read(Method method, std::string_view url, Reader reader, std::string_view body)
{
    Call call;
    call.method = method;
    call.url    = url;
    call.body   = detail::bytes_of(body);
    return read<T>(call, reader);
}

} // namespace lantern
