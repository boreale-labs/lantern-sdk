#include <lantern/client.hpp>
#include <lantern/hkdf.hpp>

#include "client_internal.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <system_error>
#include <utility>

#include <lantern/digest.hpp>
#include <lantern/encoding.hpp>
#include <lantern/inflate.hpp>
#include <lantern/json.hpp>
#include <lantern/profiles.hpp>

namespace lantern
{

bool is_valid_server_uid(std::string_view uid) noexcept
{
    if (uid.size() != 36)
        return false;
    for (std::size_t i = 0; i < uid.size(); ++i)
    {
        const char c = uid[i];
        if (i == 8 || i == 13 || i == 18 || i == 23)
        {
            if (c != '-')
                return false;
        }
        else
        {
            const bool lower_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!lower_hex)
                return false;
        }
    }
    const char version = uid[14];
    const char variant = uid[19];
    return (version == '4' || version == '7')
        && (variant == '8' || variant == '9' || variant == 'a' || variant == 'b');
}

using detail::add_query;
using detail::bearer_token;
using detail::bytes_of;
using detail::equal_ignoring_case;
using detail::header_value;
using detail::max_header_bytes;
using detail::max_headers;

namespace
{

constexpr std::size_t max_titles = 100;

std::uint64_t feature(const Handshake& handshake, Family family) noexcept
{
    const HandshakeFeatures& f = handshake.features;
    std::optional<std::uint64_t> value;
    switch (family)
    {
        case Family::library:
            value = f.library;
            break;
        case Family::titles:
            value = f.titles;
            break;
        case Family::changes:
            value = f.changes;
            break;
        case Family::sections:
            value = f.sections;
            break;
        case Family::homebrew:
            value = f.homebrew;
            break;
        case Family::saves:
            value = f.saves;
            break;
        case Family::cheats:
            value = f.cheats;
            break;
        case Family::requests:
            value = f.requests;
            break;
        case Family::pairing:
            value = f.pairing;
            break;
        case Family::signatures:
            value = f.signatures;
            break;
        case Family::admin:
            value = f.admin;
            break;
        case Family::events:
            value = f.events;
            break;
        case Family::peers:
            value = f.peers;
            break;
        case Family::sync:
            value = f.sync;
            break;
        case Family::encrypted_saves:
            value = f.encrypted_saves;
            break;
        case Family::deltas:
            value = f.deltas;
            break;
        case Family::account:
            value = f.account;
            break;
        case Family::messages:
            value = f.messages;
            break;
        case Family::app_backups:
            value = f.app_backups;
            break;
        case Family::telemetry:
            value = f.telemetry;
            break;
        case Family::offline:
            value = f.offline;
            break;
        case Family::pickups:
            value = f.pickups;
            break;
        case Family::queue:
            value = f.queue;
            break;
        case Family::companions:
            value = f.companions;
            break;
        case Family::groups:
            value = f.groups;
            break;
    }
    return value.value_or(0);
}

std::string_view family_name(Family family) noexcept
{
    switch (family)
    {
        case Family::library:
            return "library";
        case Family::titles:
            return "titles";
        case Family::changes:
            return "changes";
        case Family::sections:
            return "sections";
        case Family::homebrew:
            return "homebrew";
        case Family::saves:
            return "saves";
        case Family::cheats:
            return "cheats";
        case Family::requests:
            return "requests";
        case Family::pairing:
            return "pairing";
        case Family::signatures:
            return "signatures";
        case Family::admin:
            return "admin";
        case Family::events:
            return "events";
        case Family::peers:
            return "peers";
        case Family::sync:
            return "sync";
        case Family::encrypted_saves:
            return "encrypted_saves";
        case Family::deltas:
            return "deltas";
        case Family::account:
            return "account";
        case Family::messages:
            return "messages";
        case Family::app_backups:
            return "app_backups";
        case Family::telemetry:
            return "telemetry";
        case Family::pickups:
            return "pickups";
        case Family::queue:
            return "queue";
        case Family::companions:
            return "companions";
        case Family::offline:
            return "offline";
        case Family::groups:
            return "groups";
    }
    return "";
}

// The headers the client adds for a request signer.
class SignedHeaders final : public HeaderSink
{
  public:
    explicit SignedHeaders(Allocator allocator)
        : headers_(allocator)
    {
    }

    Result<void> add(std::string_view name, std::string_view value) override
    {
        if (name.empty() || !header_value(name) || !header_value(value) || name.contains(':'))
            return fail(Category::usage, "a signer's header that is not a header");
        if (headers_.size() >= 8)
            return fail(Category::usage, "a signer adds a few headers, not more");
        headers_.emplace_back();
        headers_.back().first.assign(name);
        headers_.back().second.assign(value);
        return {};
    }

    [[nodiscard]] const Vector<std::pair<String, String>>& headers() const noexcept { return headers_; }

  private:
    Vector<std::pair<String, String>> headers_;
};

Clock& system_clock() noexcept
{
    static SystemClock clock;
    return clock;
}

} // namespace

// Collects an answer, its body bounded by the limits.
class Client::Collector final : public ResponseHandler
{
  public:
    Collector(Response& response, std::size_t max_document, std::size_t max_error) noexcept
        : response_(response)
        , max_document_(max_document)
        , max_error_(max_error)
    {
    }

    bool on_status(std::uint16_t status) override
    {
        response_.status = status;
        cap_             = (status >= 200 && status < 300) ? max_document_ : max_error_;
        return true;
    }

    bool on_header(std::string_view name, std::string_view value) override
    {
        if (++headers_ > max_headers || value.size() > max_header_bytes)
            return stop(Error::make(Category::limit, "an answer with too many or too long headers"));
        if (equal_ignoring_case(name, "Content-Type"))
            response_.content_type.assign(value);
        else if (equal_ignoring_case(name, "Retry-After"))
            response_.retry_after.assign(value);
        else if (equal_ignoring_case(name, "Upload-Offset"))
            response_.upload_offset.assign(value);
        else if (equal_ignoring_case(name, "Upload-Length"))
            response_.upload_length.assign(value);
        else if (equal_ignoring_case(name, "Lantern-Chunk-Size"))
            response_.chunk_size.assign(value);
        else if (equal_ignoring_case(name, "Content-Encoding"))
            response_.content_encoding.assign(value);
        else if (equal_ignoring_case(name, "Date"))
            response_.date.assign(value);
        return true;
    }

    bool on_body(std::span<const std::byte> chunk) override
    {
        if (chunk.size() > cap_ - std::min(cap_, response_.body.size()))
        {
            // An error's body is only read for its detail: cut, not refused
            if (response_.status >= 200 && response_.status < 300)
                return stop(Error::make(Category::limit, "a document larger than the limit (SPEC.md 13)"));
            truncated_ = true;
            return false;
        }
        response_.body.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        return true;
    }

    [[nodiscard]] const std::optional<Error>& error() const noexcept { return error_; }
    [[nodiscard]] bool truncated() const noexcept { return truncated_; }

  private:
    bool stop(const Error& error)
    {
        error_ = error;
        return false;
    }

    Response& response_;
    std::size_t max_document_;
    std::size_t max_error_;
    std::size_t cap_     = 0;
    std::size_t headers_ = 0;
    bool truncated_      = false;
    std::optional<Error> error_;
};

// Sits between the transport and a call's handler: notes the server's Date,
// Deprecation and Accept-Signature, and holds back a 401 to a signed
// request, so that the client can sign again with the server's clock when
// the signature was refused as expired (§ 5.4, L-5.4-8), once.
class Client::Retry final : public ResponseHandler
{
  public:
    Retry(Client& client, ResponseHandler& inner, bool hold_401, const Call& call)
        : client_(client)
        , inner_(inner)
        , hold_401_(hold_401)
        , call_(call)
        , max_body_(client.max_error_body_)
        , date_(client.allocator_)
        , deprecation_(client.allocator_)
        , sunset_(client.allocator_)
        , headers_(client.allocator_)
        , body_(client.allocator_)
    {
    }

    bool on_status(std::uint16_t status) override
    {
        status_  = status;
        holding_ = hold_401_ && status == 401;
        return holding_ || inner_.on_status(status);
    }

    bool on_header(std::string_view name, std::string_view value) override
    {
        if (equal_ignoring_case(name, "Lantern-Pace"))
        {
            pace_ = read_pace(value);
            if (pace_ && call_.untrusted)
                pace_->on.reset(); // it knows no account (L-6.7-6)
        }
        if (value.size() <= max_header_bytes)
        {
            if (equal_ignoring_case(name, "Date"))
                date_.assign(value);
            else if (equal_ignoring_case(name, "Deprecation"))
                deprecation_.assign(value);
            else if (equal_ignoring_case(name, "Sunset"))
                sunset_.assign(value);
            else if (!call_.untrusted && status_ == 401 && equal_ignoring_case(name, "Accept-Signature"))
                client_.accept_signature_.assign(value);
        }
        if (!holding_)
            return inner_.on_header(name, value);
        if (headers_.size() >= max_headers || value.size() > max_header_bytes)
            return false;
        headers_.emplace_back();
        headers_.back().first.assign(name);
        headers_.back().second.assign(value);
        return true;
    }

    bool on_body(std::span<const std::byte> chunk) override
    {
        if (!holding_)
        {
            tell();
            return inner_.on_body(chunk);
        }
        if (chunk.size() > max_body_ - std::min(max_body_, body_.size()))
            return false;
        body_.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        return true;
    }

    [[nodiscard]] std::uint16_t status() const noexcept { return status_; }
    [[nodiscard]] bool holding() const noexcept { return holding_; }
    [[nodiscard]] std::string_view date() const noexcept { return date_; }
    [[nodiscard]] const std::optional<Pace>& pace() const noexcept { return pace_; }
    [[nodiscard]] std::string_view deprecation() const noexcept { return deprecation_; }
    [[nodiscard]] std::string_view sunset() const noexcept { return sunset_; }

    // The code of a 401 held for a signature refused as expired (with the
    // server's Date) or replayed: both mend by signing again, once.
    [[nodiscard]] Code refused_signature() const
    {
        if (!holding_)
            return Code::none;
        DecodeOptions options       = client_.decode_;
        options.limits.max_document = std::min(options.limits.max_document, max_body_);
        // The server may have compressed it (§ 2.1)
        String plain(client_.allocator_);
        std::string_view text = body_;
        for (const auto& [name, value] : headers_)
        {
            if (!equal_ignoring_case(name, "Content-Encoding") || equal_ignoring_case(value, "identity"))
                continue;
            if (!gunzip(detail::bytes_of(body_), max_body_, plain))
                return Code::none;
            text = plain;
        }
        const auto read = read_problem(text, options);
        if (!read || !*read)
            return Code::none;
        if ((**read).code == "signature_expired" && !date_.empty())
            return Code::signature_expired;
        if ((**read).code == "signature_replayed")
            return Code::signature_replayed;
        return Code::none;
    }

    // Gives the held 401 to the call's handler, as it came.
    void replay()
    {
        if (!inner_.on_status(status_))
            return;
        for (const auto& [name, value] : headers_)
        {
            if (!inner_.on_header(name, value))
                return;
        }
        if (!body_.empty())
            static_cast<void>(inner_.on_body(std::as_bytes(std::span(body_.data(), body_.size()))));
    }

  private:
    // The watch hears each answer once, as its bytes begin.
    void tell()
    {
        if (told_ || call_.file == nullptr || client_.watch_ == nullptr || (status_ != 200 && status_ != 206))
            return;
        told_ = true;
        client_.watch_->heard({ .file = *call_.file, .from = call_.from, .pace = pace_, .wait = {} });
    }

    Client& client_;
    ResponseHandler& inner_;
    bool hold_401_;
    // `untrusted`, a mirror or a peer: what it says about the signature the server wants is not the server's
    const Call& call_;
    std::optional<Pace> pace_;
    bool told_ = false;
    std::size_t max_body_;
    std::uint16_t status_ = 0;
    bool holding_         = false;
    String date_;
    String deprecation_;
    String sunset_;
    Vector<std::pair<String, String>> headers_;
    String body_;
};

Client::Client(Transport& transport, const ClientConfig& config)
    : transport_(&transport)
    , allocator_(config.decode.memory)
    , decode_(config.decode)
    , max_error_body_(config.max_error_body)
    , app_signer_(config.signer)
    , random_(config.random)
    , clock_(config.clock != nullptr ? config.clock : &system_clock())
    , trust_(config.trust)
    , deprecations_(config.deprecations)
    , accept_signature_(allocator_)
    , origin_text_(config.origin, allocator_)
    , user_agent_(config.user_agent, allocator_)
    , platform_(config.platform, allocator_)
    , system_(config.system, allocator_)
    , system_decide_(config.system_decide)
    , watch_(config.pace)
    , longest_wait_(config.longest_wait)
    , own_maintenance_(config.maintenance != nullptr
              ? nullptr
              : std::allocate_shared<ServerMaintenance>(allocator_, allocator_))
    , maintenance_(config.maintenance != nullptr ? config.maintenance : own_maintenance_.get())
    , line_(config.line)
    , peer_links_(config.peer_links)
    , plain_(config.plain_http && config.origin.starts_with("http://"))
    , accept_language_(config.accept_language, allocator_)
    , token_(allocator_)
    , base_(allocator_)
    , accept_schema_(allocator_)
    , sync_generation_(allocator_)
    , sync_device_(allocator_)
{
}

Result<Client> Client::create(Transport& transport, const ClientConfig& config)
{
    const auto origin = split_url(config.origin);
    if (!origin)
        return std::unexpected(origin.error());
    if (config.plain_http && origin->scheme == "http")
    {
        // § 2.6: an address says here whether it is local; a name, at each connection
        const std::string_view host = origin->host.substr(0, origin->host.find("%25"));
        if (!is_local_network_address(host).value_or(true))
            return fail(Category::refused, "plain HTTP goes to a local network address only (SPEC.md 2.6)");
        if (!transport.checks_addresses())
            return fail(Category::unsupported,
                "this transport cannot check the address of a plain HTTP connection (SPEC.md 2.6)");
    }
    else if (auto scheme = check_scheme(*origin); !scheme)
        return std::unexpected(scheme.error());
    if (origin->target != "/" || config.origin.ends_with('/'))
        return fail(Category::usage, "the origin is a scheme, a host and a port, without a path");
    const std::size_t slash = config.user_agent.find('/');
    if (slash == std::string_view::npos || slash == 0 || slash + 1 == config.user_agent.size()
        || !header_value(config.user_agent))
        return fail(Category::usage, "the User-Agent is Name/version (SPEC.md 2)");
    if (!config.platform.empty() && !is_platform_name(config.platform))
        return fail(Category::usage, "not a platform name (SPEC.md 4.3)");
    if (!header_value(config.accept_language))
        return fail(Category::usage, "an Accept-Language that is not a header value");
    if (config.decode.memory == nullptr)
        return fail(Category::usage, "no memory resource");
    return Client(transport, config);
}

UrlParts Client::origin() const noexcept
{
    // Checked by create(): it splits
    return split_url(origin_text_).value_or(UrlParts {});
}

Result<void> Client::set_bearer_token(std::string_view token)
{
    if (!bearer_token(token))
        return fail(Category::usage, "not a bearer token (RFC 6750)");
    // A client's first token is the one of the clients it shares its line with
    const bool another = !token_.empty() && token_ != token;
    wipe_token();
    token_.assign(token);
    signer_.reset();
    held_ = false;
    another_caller(another);
    return {};
}

Result<void> Client::use_key(const DeviceKey& key)
{
    if (random_ == nullptr)
        return fail(Category::usage, "signing needs a RandomSource (ClientConfig::random) for its nonces");
    signer_.emplace(key, *random_, *clock_);
    signer_->set_clock_offset(clock_offset_);
    return {};
}

Result<void> Client::set_credentials(std::string_view token, const DeviceKey& key)
{
    if (auto set = set_bearer_token(token); !set)
        return set;
    if (auto used = use_key(key); !used)
    {
        wipe_token();
        return used;
    }
    return {};
}

Client::~Client()
{
    wipe_token();
}

void Client::wipe_token() noexcept
{
    secure_wipe(std::as_writable_bytes(std::span(token_.data(), token_.size())));
    token_.clear();
}

void Client::clear_bearer_token() noexcept
{
    wipe_token();
    held_ = false;
    signer_.reset();
    another_caller(true);
}

Result<bool> Client::sign_in(CredentialStore& store)
{
    if (!handshake_)
        return fail(Category::usage, "no handshake yet: the credentials are kept by the server's uid");
    auto kept = store.load(handshake_->uid, allocator_);
    if (!kept)
        return std::unexpected(kept.error());
    if (!*kept)
        return false;
    const Credentials& credentials = **kept;
    if (plain_)
    {
        // L-2.6-11: only what was got over plain HTTP, at this origin, with a key
        const auto there = split_url(credentials.origin);
        if (!credentials.key || credentials.spki || !there || !same_origin(*there, origin()))
            return false;
    }
    if (credentials.key)
    {
        if (auto set = set_credentials(credentials.token, DeviceKey::from_seed(*credentials.key)); !set)
            return std::unexpected(set.error());
    }
    else if (auto set = set_bearer_token(credentials.token); !set)
        return std::unexpected(set.error());
    if (credentials.spki && trust_ != nullptr)
        trust_->pin(*credentials.spki);
    return true;
}

bool KeptKey::serves(std::string_view server_origin, const std::optional<Digest>& server_spki) const noexcept
{
    if (spki && server_spki && same_digest(*spki, *server_spki))
        return true;
    const auto mine   = split_url(origin);
    const auto theirs = split_url(server_origin);
    return mine && theirs && same_origin(*mine, *theirs);
}

// The key `store` has for this server, when it was made for it (L-5.4-17, L-5.4-18). After the handshake.
Result<std::optional<DeviceKey>> Client::kept_device_key(CredentialStore& store) const
{
    if (!handshake_)
        return fail(Category::usage, "no handshake yet: the keys are kept by the server's uid");
    // Over plain HTTP no key of the server's was seen: the origin alone says whose a key is
    const std::optional<Digest> spki = trust_ != nullptr && !plain_ ? trust_->seen() : std::nullopt;
    auto record                      = store.load(handshake_->uid, allocator_);
    if (!record)
        return std::unexpected(record.error());
    const std::optional<Credentials>& found = *record;
    if (found && found->key)
    {
        KeptKey kept(allocator_);
        kept.origin = found->origin;
        kept.spki   = found->spki;
        if (kept.serves(origin_text_, spki))
            return std::optional<DeviceKey>(DeviceKey::from_seed(*found->key));
    }
    auto kept = store.kept_key(handshake_->uid, allocator_);
    if (!kept)
        return std::unexpected(kept.error());
    if (*kept && (*kept)->serves(origin_text_, spki))
        return std::optional<DeviceKey>(DeviceKey::from_seed((*kept)->seed));
    return std::optional<DeviceKey> {};
}

// Before what holds the key goes. What cannot be read or kept is lost: the token goes whatever happens
void Client::keep_former_key(CredentialStore& store, std::string_view uid) const
{
    const auto record = store.load(uid, allocator_);
    if (!record)
        return;
    const std::optional<Credentials>& found = *record;
    if (!found || !found->key)
        return;
    KeptKey kept(allocator_);
    // What was kept without its origin was used at this one
    kept.origin            = found->origin.empty() ? origin_text_ : found->origin;
    kept.seed              = *found->key;
    kept.spki              = found->spki;
    const auto kept_anyway = store.keep_key(uid, kept); // nothing to do with a failure: see above
    static_cast<void>(kept_anyway);
}

Result<void> Client::forget(CredentialStore& store)
{
    clear_bearer_token();
    if (!handshake_)
        return fail(Category::usage, "no handshake yet: the credentials are kept by the server's uid");
    keep_former_key(store, handshake_->uid);
    return store.erase(handshake_->uid);
}

std::uint64_t Client::offers(Family family) const noexcept
{
    return handshake_ ? feature(*handshake_, family) : 0;
}

void Client::update_accept_schema()
{
    // § 3.2: for a family the server writes in a newer schema, ask for the
    // one this library reads; a server that cannot gives the newer one,
    // which the reader then treats as absent
    accept_schema_.clear();
    if (!handshake_)
        return;
    for (const Family family : { Family::library, Family::titles, Family::changes, Family::sections,
             Family::homebrew, Family::saves, Family::cheats, Family::requests, Family::admin, Family::events,
             Family::peers, Family::sync, Family::encrypted_saves, Family::deltas, Family::account,
             Family::messages, Family::app_backups, Family::telemetry, Family::pickups, Family::queue,
             Family::offline, Family::companions, Family::groups })
    {
        if (feature(*handshake_, family) > known_schema)
        {
            if (!accept_schema_.empty())
                accept_schema_.append(", ");
            accept_schema_.append(family_name(family));
            accept_schema_.append("=1");
        }
    }
}

Result<void> Client::ready(Family family) const
{
    if (!handshake_)
        return fail(Category::usage, "no handshake yet: call handshake() first");
    if (feature(*handshake_, family) == 0)
    {
        std::array<char, 96> buffer {};
        const std::string_view name = family_name(family);
        const std::string_view text = " is not offered to this caller (SPEC.md 4.2)";
        std::copy_n(name.data(), name.size(), buffer.data());
        std::copy_n(text.data(), text.size(), buffer.data() + name.size());
        return fail(Category::unsupported, std::string_view(buffer.data(), name.size() + text.size()));
    }
    return {};
}

Result<String> Client::api_url(std::string_view path) const
{
    String url(origin_text_, allocator_);
    url.append(base_);
    url.append("/v1");
    url.append(path);
    return url;
}

void Client::take_server_date(std::string_view date)
{
    const auto server = parse_http_date(date);
    if (!server)
        return;
    clock_offset_ = *server - clock_->unix_seconds();
    if (signer_)
        signer_->set_clock_offset(clock_offset_);
}

Result<void> Client::send_once(const Call& call, ResponseHandler& handler)
{
    const auto target = split_url(call.url);
    if (!target)
        return std::unexpected(target.error());
    if (call.untrusted)
    {
        // § 19.1: a mirror or a peer gets nothing of the server's
        if (auto scheme = check_untrusted_scheme(*target); !scheme)
            return std::unexpected(scheme.error());
        Vector<Header> headers(allocator_);
        headers.reserve(4 + call.extra.size());
        headers.push_back({ "User-Agent", user_agent_ });
        if (!call.accept.empty())
            headers.push_back({ "Accept", call.accept });
        for (const Header& header : call.extra)
            headers.push_back(header);
        Request request;
        request.method   = call.method;
        request.url      = call.url;
        request.headers  = headers;
        request.check    = call.connection_check;
        request.by_ca    = call.by_ca;
        request.patience = call.patience;
        request.witness  = call.witness;
        request.within   = call.within;
        return transport_->send(request, handler);
    }
    const bool to_origin = same_origin(*target, origin());
    const bool plain     = plain_ && to_origin;
    if (!plain)
        if (auto scheme = check_scheme(*target); !scheme)
            return std::unexpected(scheme.error());
    Vector<Header> headers(allocator_);
    headers.reserve(20 + call.extra.size());
    headers.push_back({ "User-Agent", user_agent_ });
    headers.push_back({ "Accept", call.accept });
    if (call.compressible)
        headers.push_back({ "Accept-Encoding", "gzip" });
    if (!platform_.empty())
        headers.push_back({ "Lantern-Platform", platform_ });
    if (!accept_language_.empty())
        headers.push_back({ "Accept-Language", accept_language_ });
    if (!accept_schema_.empty())
        headers.push_back({ "Accept-Schema", accept_schema_ });
    // § 2: the token and the signatures go to the server's origin alone;
    // § 5.3: never over a connection whose key nobody verified
    const bool with_token = !token_.empty() && !call.anonymous && to_origin;
    // § 2.6: a token that no key signs for is anyone's who reads it (L-2.6-13)
    if (plain && with_token && !signer_)
        return fail(Category::refused, "no bearer-only token over plain HTTP (SPEC.md 2.6)");
    if (!plain && (with_token || call.poll_signer != nullptr) && trust_ != nullptr
        && trust_->mode() == ServerTrust::Mode::unverified)
        return fail(Category::refused,
            "the server's key is not verified: pin it before sending a secret (SPEC.md 5.3)");
    String authorization(allocator_);
    // The `Bearer …` copy is a secret too: wiped whatever way this call ends
    struct Wipe
    {
        String& text;
        Wipe(String& target)
            : text(target)
        {
        }
        Wipe(const Wipe&)            = delete;
        Wipe& operator=(const Wipe&) = delete;
        Wipe(Wipe&&)                 = delete;
        Wipe& operator=(Wipe&&)      = delete;
        ~Wipe()
        {
            secure_wipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(text.data()), text.size()));
        }
    };
    const Wipe wipe_authorization { authorization };
    if (with_token)
    {
        authorization.append("Bearer ");
        authorization.append(token_);
        headers.push_back({ "Authorization", authorization });
    }
    String digest_field(allocator_);
    std::optional<Digest> body_digest;
    if (!call.body.empty())
    {
        headers.push_back({ "Content-Type", call.content_type });
        // RFC 9530: every body carries its digest, which a signature covers
        body_digest = Sha256::of(call.body);
        format_digest_field(*body_digest, digest_field);
        headers.push_back({ "Content-Digest", digest_field });
    }
    else if (call.source != nullptr)
    {
        headers.push_back({ "Content-Type", call.content_type });
        body_digest = call.source_sha256;
        format_digest_field(*body_digest, digest_field);
        headers.push_back({ "Content-Digest", digest_field });
    }
    if (call.asker != nullptr)
        headers.push_back({ "Lantern-Queue", "?1" }); // it can wait (§ 25.1)
    for (const Header& header : call.extra)
        headers.push_back(header);

    SignedHeaders signed_headers(allocator_);
    std::array<RequestSigner*, 2> signers {};
    if (to_origin)
    {
        if (call.poll_signer != nullptr)
            signers[0] = call.poll_signer;
        else if (with_token && signer_)
            signers[0] = &*signer_;
        signers[1] = app_signer_;
    }
    for (RequestSigner* signer : signers)
    {
        if (signer == nullptr)
            continue;
        SigningInput input;
        input.method             = method_name(call.method);
        input.target             = call.url;
        input.authority          = target->authority;
        input.path               = target->target;
        input.headers            = headers;
        input.content_digest     = body_digest;
        input.keyed_poll         = call.poll_signer != nullptr && signer == call.poll_signer;
        const std::size_t before = signed_headers.headers().size();
        if (auto signed_ok = signer->sign(input, signed_headers); !signed_ok)
            return signed_ok;
        for (std::size_t i = before; i < signed_headers.headers().size(); ++i)
            headers.push_back({ signed_headers.headers()[i].first, signed_headers.headers()[i].second });
    }

    Request request;
    request.method      = call.method;
    request.url         = call.url;
    request.headers     = headers;
    request.body        = call.body;
    request.source      = call.source;
    request.source_size = call.source_size;
    request.patience    = call.patience;
    request.within      = call.within;
    struct LocalOnly final : AddressCheck
    {
        bool refused = false;
        bool accept(std::string_view address) override
        {
            const bool local = is_local_network_address(address).value_or(false);
            refused          = refused || !local;
            return local;
        }
    } local_only;
    if (plain)
        request.plain = &local_only;
    auto sent = transport_->send(request, handler);
    if (local_only.refused && !sent)
        return fail(Category::refused,
            "the server's address is not on a local network: nothing was sent (SPEC.md 2.6)");
    return sent;
}

Result<void> Client::exchange(const Call& call, ResponseHandler& handler)
{
    const bool file = call.file != nullptr && !call.untrusted;
    if (!call.untrusted && !(file && maintenance_->begun(*call.file)))
    {
        if (auto entered = enter(family_at(call.url, file)); !entered)
        {
            if (call.asker != nullptr)
                line_->release(call.asker);
            return entered;
        }
    }
    const bool signed_request
        = !call.untrusted && (call.poll_signer != nullptr || (signer_ && !token_.empty() && !call.anonymous));
    const auto began = std::chrono::steady_clock::now();
    Retry first(*this, handler, signed_request, call);
    auto sent  = send_once(call, first);
    last_pace_ = first.pace();
    if (file && (first.status() == 200 || first.status() == 206))
        maintenance_->began(*call.file);
    else if (file && first.status() == 503)
        maintenance_->stopped(*call.file);
    if (call.asker != nullptr)
        turn_answered(call.asker, first.status());
    const std::string_view date = first.date();
    if (call.take_date && !date.empty())
        take_server_date(date);
    if (!first.deprecation().empty() && deprecations_ != nullptr && !call.untrusted)
        deprecations_->deprecated(call.url, first.deprecation(), first.sunset());
    if (!first.holding())
        return sent;
    const Code refused = first.refused_signature();
    if (refused == Code::none)
    {
        first.replay();
        return {};
    }
    // § 5.4: the server's clock (L-5.4-8), or a new nonce, then the request
    // again, once, newly signed
    if (refused == Code::signature_expired)
    {
        take_server_date(date);
        if (call.poll_signer != nullptr)
            call.poll_signer->set_clock_offset(clock_offset_);
    }
    Call again = call;
    if (call.within.count() > 0) // of both
        again.within = std::max(std::chrono::milliseconds(1),
            call.within
                - std::chrono::ceil<std::chrono::milliseconds>(std::chrono::steady_clock::now() - began));
    Retry second(*this, handler, false, again);
    sent       = send_once(again, second);
    last_pace_ = second.pace();
    return sent;
}

Result<Client::Response> Client::fetch(const Call& call)
{
    Response response(allocator_);
    response.untrusted         = call.untrusted;
    const std::size_t max_body = call.max_body != 0 ? std::min(call.max_body, decode_.limits.max_document)
                                                    : decode_.limits.max_document;
    Collector collector(response, max_body, max_error_body_);
    Call asking         = call;
    asking.compressible = !call.untrusted;
    const auto sent     = exchange(asking, collector);
    if (collector.error())
        return std::unexpected(*collector.error());
    if (!sent && !collector.truncated())
        return std::unexpected(sent.error());
    if (response.status == 0)
        return fail(Category::transport, "no answer");
    // § 2.1: a document the server compressed is read as it was, within the limits once decompressed
    if (!response.content_encoding.empty() && !equal_ignoring_case(response.content_encoding, "identity"))
    {
        if (!equal_ignoring_case(response.content_encoding, "gzip")
            && !equal_ignoring_case(response.content_encoding, "x-gzip"))
            return fail(Category::invalid_response, "an answer in a coding that was not asked for");
        const bool ok = response.status >= 200 && response.status < 300;
        String plain(allocator_);
        if (auto inflated = gunzip(detail::bytes_of(response.body), ok ? max_body : max_error_body_, plain);
            !inflated)
        {
            // An error's body is only read for its detail: what it said is dropped, not refused
            if (ok)
                return std::unexpected(inflated.error());
            plain.clear();
        }
        response.body = std::move(plain);
        response.content_encoding.clear();
    }
    return response;
}

Result<Client::Response> Client::fetch(Method method, std::string_view url, std::string_view body)
{
    Call call;
    call.method = method;
    call.url    = url;
    call.body   = bytes_of(body);
    return fetch(call);
}

Error Client::problem(
    std::uint16_t status, std::string_view body, std::string_view retry_after, bool untrusted)
{
    std::optional<Maintenance> maintenance;
    std::optional<QueuePlace> place;
    std::optional<ProblemAsks> asks;
    Error error = Error::from_status(status);
    // § 12: a problem document says the code; one the library cannot read
    // (another schema, another form) leaves the status alone to act on
    if (!body.empty())
    {
        DecodeOptions options       = decode_;
        options.limits.max_document = std::min(options.limits.max_document, max_error_body_);
        const auto read             = read_problem(body, options);
        if (read && *read)
        {
            const Problem& p = **read;
            error.set_code(code_from_name(p.code), p.code);
            error.set_detail(p.detail);
            error.set_title(p.title);
            if (p.maintenance)
                maintenance.emplace(*p.maintenance, allocator_);
            if (p.queue)
                place.emplace(*p.queue, allocator_);
            if (p.asks)
                asks.emplace(*p.asks, allocator_);
        }
    }
    std::uint32_t seconds = 0;
    const auto result = std::from_chars(retry_after.data(), retry_after.data() + retry_after.size(), seconds);
    if (!retry_after.empty() && result.ec == std::errc {}
        && result.ptr == retry_after.data() + retry_after.size())
        error.set_retry_after(seconds);
    else if (result.ec == std::errc::result_out_of_range)
        error.set_retry_after(std::numeric_limits<std::uint32_t>::max());
    if (error.code() == Code::maintenance)
    {
        // § 4.4; a mirror's says nothing of the server's
        if (untrusted || status != 503)
            error.set_code(Code::unknown, "maintenance");
        else
            error.set_retry_after(maintenance_refused(maintenance, error.retry_after()));
    }
    if (error.code() == Code::queued)
    {
        // § 25; neither has a line (L-25-1)
        if (untrusted || status != 503)
            error.set_code(Code::unknown, "queued");
        else
            error.set_retry_after(queued_refused(place, error.retry_after()));
    }
    if (error.code() == Code::agreement_required)
    {
        // § 5.10; a mirror's says nothing of the server's
        if (untrusted || status != 403)
            error.set_code(Code::unknown, "agreement_required");
        else
        {
            if (asks)
            {
                // The same members as the handshake's, in a type of its own
                ServerAsks& said = asks_said_.emplace(allocator_);
                said.telemetry   = std::move(asks->telemetry);
                said.services    = std::move(asks->services);
                said.extra       = std::move(asks->extra);
            }
            held_ = !token_.empty();
        }
    }
    refine_signature_error(error);
    return error;
}

const ServerAsks* Client::asks() const noexcept
{
    if (asks_said_)
        return &*asks_said_;
    return handshake_ && handshake_->asks ? &*handshake_->asks : nullptr;
}

Error Client::problem(const Response& response)
{
    return problem(response.status, response.body, response.retry_after, response.untrusted);
}

void Client::refine_signature_error(Error& error) const
{
    // § 5.4: a signature refused for a reason signing again cannot mend
    // says what to do instead (Accept-Signature, L-5.4-10)
    const Code code = error.code();
    if (error.status() != 401
        || (code != Code::signature_required && code != Code::signature_invalid
            && code != Code::signature_expired))
        return;
    if (!signer_)
    {
        error.set_detail(
            "this token is bound to a device key this client does not hold: pair again (SPEC.md 5.4)");
        return;
    }
    const auto wanted = parse_accept_signature(accept_signature_);
    if (!wanted)
        return;
    const auto keyid = signer_->key().keyid();
    if (!wanted->keyid.empty() && wanted->keyid != std::string_view(keyid.data(), keyid.size()))
        error.set_detail("the server binds this token to another device key: pair again (SPEC.md 5.4)");
    else if (!wanted->alg.empty() && wanted->alg != "ed25519")
        error.set_detail("the server asks for a signature algorithm other than ed25519 (SPEC.md 5.4)");
}

Result<Client::Response> Client::expect(const Call& call)
{
    // Any 2xx: what was asked was done, as far as the client can tell
    auto response = fetch(call);
    if (!response)
        return response;
    if (response->status < 200 || response->status >= 300)
        return std::unexpected(problem(*response));
    return response;
}

Read<Handshake> Client::handshake()
{
    return handshake(std::chrono::milliseconds(0));
}

Read<Handshake> Client::handshake(std::chrono::milliseconds within)
{
    String url(origin_text_, allocator_);
    url.append("/.well-known/lantern");
    Call call;
    call.url       = url;
    call.take_date = true;
    call.patience  = within;
    call.within    = within;
    auto read_one  = read<Handshake>(call,
         [](std::string_view text, const DecodeOptions& options) { return read_handshake(text, options); });
    if (!read_one || !*read_one)
        return read_one;
    const Handshake& document = **read_one;
    if (document.static_)
        return fail(Category::unsupported,
            "a static library (SPEC.md 21): read it with lantern::StaticLibrary, not as a server");
    if (document.base.empty() || document.base.front() != '/' || document.base.back() == '/'
        || document.base.find_first_of("?#") != String::npos)
        return fail(Category::invalid_response, "the handshake's base is not a path (SPEC.md 2)");
    if (std::ranges::find(document.versions, std::uint64_t { 1 }) == document.versions.end())
        return fail(Category::unsupported, "the server does not serve version 1 of the protocol");
    handshake_.emplace(document, allocator_);
    asks_said_.reset();
    base_.assign(document.base);
    update_accept_schema();
    maintenance_seen(document.maintenance);
    return read_one;
}

Read<AppsPage> Client::apps(const AppsQuery& query)
{
    if (auto ok = ready(Family::library); !ok)
        return std::unexpected(ok.error());
    auto url   = api_url("/apps");
    bool first = true;
    add_query(*url, first, "platform", query.platform);
    add_query(*url, first, "type", query.type);
    add_query(*url, first, "title_id", query.title_id);
    add_query(*url, first, "q", query.q);
    add_query(*url, first, "format", query.format);
    add_query(*url, first, "sort", query.sort);
    add_query(*url, first, "page_size", query.page_size);
    add_query(*url, first, "cursor", query.cursor);
    return read<AppsPage>(Method::get, *url, read_apps_page);
}

Read<AppsPage> Client::missing(
    const MissingRequest& request, std::string_view cursor, std::string_view platform)
{
    if (auto ok = ready(Family::library); !ok)
        return std::unexpected(ok.error());
    if (platform.empty() && platform_.empty())
        return fail(Category::usage, "what is missing needs a platform (SPEC.md 6.3)");
    auto url   = api_url("/apps/missing");
    bool first = true;
    add_query(*url, first, "platform", platform);
    add_query(*url, first, "cursor", cursor);
    String body(allocator_);
    write_missing_request(request, body);
    return read<AppsPage>(Method::post, *url, read_apps_page, body);
}

Read<Changes> Client::changes(std::string_view since)
{
    if (auto ok = ready(Family::changes); !ok)
        return std::unexpected(ok.error());
    auto url   = api_url("/changes");
    bool first = true;
    add_query(*url, first, "since", since);
    return read<Changes>(Method::get, *url, read_changes);
}

Read<Sections> Client::sections()
{
    if (auto ok = ready(Family::sections); !ok)
        return std::unexpected(ok.error());
    auto url = api_url("/sections");
    return read<Sections>(Method::get, *url, read_sections);
}

Read<Title> Client::title(std::string_view title_id)
{
    if (auto ok = ready(Family::titles); !ok)
        return std::unexpected(ok.error());
    if (!is_core_id(title_id) || title_id == "changes")
        return fail(Category::usage, "not a title id (SPEC.md 6.1)");
    auto url = api_url("/titles/");
    percent_encode(title_id, *url);
    return read<Title>(Method::get, *url, read_title);
}

Read<Titles> Client::titles(std::span<const std::string_view> ids)
{
    if (auto ok = ready(Family::titles); !ok)
        return std::unexpected(ok.error());
    if (ids.empty() || ids.size() > max_titles)
        return fail(Category::usage, "1 to 100 title ids at once (SPEC.md 7.2)");
    auto url = api_url("/titles?ids=");
    for (std::size_t i = 0; i < ids.size(); ++i)
    {
        if (!is_core_id(ids[i]))
            return fail(Category::usage, "not a title id (SPEC.md 6.1)");
        if (i != 0)
            url->push_back(',');
        percent_encode(ids[i], *url);
    }
    return read<Titles>(Method::get, *url, read_titles);
}

Read<TitleChanges> Client::title_changes(std::string_view since)
{
    if (auto ok = ready(Family::titles); !ok)
        return std::unexpected(ok.error());
    auto url   = api_url("/titles/changes");
    bool first = true;
    add_query(*url, first, "since", since);
    return read<TitleChanges>(Method::get, *url, read_title_changes);
}

Read<HomebrewPage> Client::homebrew(const HomebrewQuery& query)
{
    if (auto ok = ready(Family::homebrew); !ok)
        return std::unexpected(ok.error());
    auto url   = api_url("/homebrew");
    bool first = true;
    add_query(*url, first, "platform", query.platform);
    add_query(*url, first, "q", query.q);
    add_query(*url, first, "kind", query.kind);
    add_query(*url, first, "genre", query.genre);
    add_query(*url, first, "page_size", query.page_size);
    add_query(*url, first, "cursor", query.cursor);
    return read<HomebrewPage>(Method::get, *url, read_homebrew_page);
}

Read<Homebrew> Client::homebrew_entry(std::string_view id)
{
    if (auto ok = ready(Family::homebrew); !ok)
        return std::unexpected(ok.error());
    if (!is_homebrew_id(id))
        return fail(Category::usage, "not a homebrew id (SPEC.md 8.1)");
    auto url = api_url("/homebrew/");
    percent_encode(id, *url);
    return read<Homebrew>(Method::get, *url, read_homebrew);
}

Read<HomebrewPage> Client::homebrew_updates(
    const HomebrewUpdatesRequest& request, std::string_view cursor, std::string_view platform)
{
    if (auto ok = ready(Family::homebrew); !ok)
        return std::unexpected(ok.error());
    if (platform.empty() && platform_.empty())
        return fail(Category::usage, "homebrew updates need a platform (SPEC.md 8.5)");
    auto url   = api_url("/homebrew/updates");
    bool first = true;
    add_query(*url, first, "platform", platform);
    add_query(*url, first, "cursor", cursor);
    String body(allocator_);
    write_homebrew_updates_request(request, body);
    return read<HomebrewPage>(Method::post, *url, read_homebrew_page, body);
}

Read<CheatSets> Client::cheats(const CheatsQuery& query)
{
    if (auto ok = ready(Family::cheats); !ok)
        return std::unexpected(ok.error());
    auto url   = api_url("/cheats");
    bool first = true;
    add_query(*url, first, "platform", query.platform);
    add_query(*url, first, "title_id", query.title_id);
    add_query(*url, first, "build_id", query.build_id);
    return read<CheatSets>(Method::get, *url, read_cheat_sets);
}

} // namespace lantern
