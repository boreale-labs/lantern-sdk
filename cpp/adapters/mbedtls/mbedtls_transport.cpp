#include "mbedtls_transport.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <lantern/sha256.hpp>
#include <lantern/url.hpp>

#include "http1.hpp"
#include "tcp.hpp"

#include <mbedtls/ssl.h>
#include <mbedtls/version.h>
#include <mbedtls/x509_crt.h>
#if MBEDTLS_VERSION_MAJOR >= 3
#include <psa/crypto.h>
#endif

#include <poll.h>
#include <sys/socket.h>
#include <cerrno>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

namespace lantern::mbedtls
{

namespace
{

// mbedTLS's randomness: the app's source.
int random_bytes(void* source, unsigned char* out, std::size_t size)
{
    auto* random = static_cast<RandomSource*>(source);
    return random->fill(std::span(out, size)) ? 0 : -1;
}

// What the verification callback learns of one handshake.
struct Verification
{
    ServerTrust* trust       = nullptr;
    std::mutex* guard        = nullptr; // held to ask `trust`, which every connection writes to
    ConnectionCheck* check   = nullptr; // a peer's connection (SPEC.md § 19.6)
    ConnectionCheck* witness = nullptr; // a mirror's, once the CA store vouched for it (§ 27.4)
    std::uint32_t chain      = 0; // flags of the certificates above the leaf
    bool leaf_seen           = false;
    bool accepted            = false;
    bool ca_verified         = false;
    std::vector<std::uint8_t> spki; // the leaf's, to ask again before the connection is reused
};

// Called for each certificate of the chain, the root first and the leaf
// (depth 0) last: the leaf's SPKI goes to the ServerTrust (SPEC.md § 5.3).
int verify(void* data, mbedtls_x509_crt* certificate, int depth, std::uint32_t* flags)
{
    auto& verification = *static_cast<Verification*>(data);
    if (verification.check != nullptr)
    {
        // A peer's certificate: no chain, name or date counts, its key alone
        if (depth != 0)
        {
            *flags = 0;
            return 0;
        }
        verification.leaf_seen = true;
        const auto key
            = certificate_spki(std::span<const std::uint8_t>(certificate->raw.p, certificate->raw.len));
        if (key)
            verification.spki.assign(key->begin(), key->end());
        verification.accepted = key && verification.check->accept(*key);
        *flags = verification.accepted ? 0U : static_cast<std::uint32_t>(MBEDTLS_X509_BADCERT_NOT_TRUSTED);
        return 0;
    }
    if (depth != 0)
    {
        verification.chain |= *flags;
        if (verification.trust != nullptr && verification.trust->mode() != ServerTrust::Mode::ca)
            *flags = 0; // the pin decides, not the chain
        return 0;
    }
    verification.leaf_seen   = true;
    verification.ca_verified = (verification.chain | *flags) == 0;
    const auto spki
        = certificate_spki(std::span<const std::uint8_t>(certificate->raw.p, certificate->raw.len));
    if (spki)
        verification.spki.assign(spki->begin(), spki->end());
    if (verification.trust == nullptr)
    {
        verification.accepted = verification.ca_verified
            && (verification.witness == nullptr || (spki && verification.witness->accept(*spki)));
        if (!verification.accepted)
            *flags |= static_cast<std::uint32_t>(MBEDTLS_X509_BADCERT_NOT_TRUSTED);
        return 0;
    }
    {
        const std::scoped_lock lock(*verification.guard);
        verification.accepted = spki && verification.trust->accept(*spki, verification.ca_verified);
    }
    if (verification.trust->mode() == ServerTrust::Mode::ca)
        return 0; // mbedTLS's own flags stand
    *flags = verification.accepted ? 0U : static_cast<std::uint32_t>(MBEDTLS_X509_BADCERT_NOT_TRUSTED);
    return 0;
}

using Steady = std::chrono::steady_clock;
using Wall   = std::chrono::system_clock;

// The socket under mbedTLS, with a timeout on each read.
struct Bio
{
    http1::TcpSocket* socket = nullptr;
    bool timed_out           = false; // the peer went silent, rather than closed
    std::uint32_t patience   = 0; // the request's own timeout, in milliseconds, 0 for none
    std::optional<Steady::time_point> until; // the end of the time the request has in all
};

int bio_send(void* context, const unsigned char* data, std::size_t size)
{
    auto& bio = *static_cast<Bio*>(context);
    if (bio.until && Steady::now() >= *bio.until)
    {
        bio.timed_out = true;
        return -1;
    }
    const auto sent = ::send(bio.socket->fd(), data, size, MSG_NOSIGNAL);
    if (sent < 0)
    {
        // SO_SNDTIMEO ends a send with EAGAIN: that is the timeout, not "try again" (waiting on it
        // would never end against a peer that stopped reading); only a signal is retried
        if (errno == EINTR)
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        bio.timed_out = errno == EAGAIN;
        return -1;
    }
    return static_cast<int>(sent);
}

// mbedTLS's read, within the configuration's read timeout.
int bio_receive(void* context, unsigned char* data, std::size_t size, std::uint32_t timeout_ms)
{
    auto& bio = *static_cast<Bio*>(context);
    if (bio.patience != 0 && (timeout_ms == 0 || bio.patience < timeout_ms))
        timeout_ms = bio.patience;
    if (bio.until)
    {
        const auto left = std::chrono::ceil<std::chrono::milliseconds>(*bio.until - Steady::now()).count();
        if (left <= 0)
        {
            bio.timed_out = true;
            return MBEDTLS_ERR_SSL_TIMEOUT;
        }
        if (timeout_ms == 0 || std::cmp_less(left, timeout_ms))
            timeout_ms = static_cast<std::uint32_t>(std::min<std::int64_t>(left, 3'600'000));
    }
    pollfd wanted {};
    wanted.fd       = bio.socket->fd();
    wanted.events   = POLLIN;
    const int ready = ::poll(&wanted, 1, timeout_ms == 0 ? -1 : static_cast<int>(timeout_ms));
    if (ready == 0)
    {
        bio.timed_out = true;
        return MBEDTLS_ERR_SSL_TIMEOUT;
    }
    if (ready < 0)
        return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ : -1;
    const auto got = ::recv(bio.socket->fd(), data, size, 0);
    if (got < 0)
        return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ : -1;
    return static_cast<int>(got);
}

// The TLS session as an http1::Stream.
class TlsStream final : public http1::Stream
{
  public:
    explicit TlsStream(mbedtls_ssl_context& ssl) noexcept
        : ssl_(ssl)
    {
    }

    Result<void> write(std::span<const char> bytes) override
    {
        while (!bytes.empty())
        {
            const int sent = mbedtls_ssl_write(
                &ssl_, reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size());
            if (sent == MBEDTLS_ERR_SSL_WANT_READ || sent == MBEDTLS_ERR_SSL_WANT_WRITE)
                continue;
            if (sent <= 0)
                return fail(Category::transport, "the TLS connection broke while sending");
            bytes = bytes.subspan(static_cast<std::size_t>(sent));
        }
        return {};
    }

    Result<std::size_t> read(std::span<char> buffer) override
    {
        for (;;)
        {
            const int got
                = mbedtls_ssl_read(&ssl_, reinterpret_cast<unsigned char*>(buffer.data()), buffer.size());
            if (got == MBEDTLS_ERR_SSL_WANT_READ || got == MBEDTLS_ERR_SSL_WANT_WRITE)
                continue;
#ifdef MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET
            if (got == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
                continue;
#endif
            if (got == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || got == 0)
                return std::size_t { 0 };
            if (got < 0)
                return fail(Category::transport, "the TLS connection broke, or timed out");
            return static_cast<std::size_t>(got);
        }
    }

  private:
    mbedtls_ssl_context& ssl_;
};

// The socket alone, with the same timeouts: plain HTTP on a local network (SPEC.md § 2.6).
class PlainStream final : public http1::Stream
{
  public:
    PlainStream(Bio& bio, std::uint32_t timeout_ms) noexcept
        : bio_(bio)
        , timeout_ms_(timeout_ms)
    {
    }

    Result<void> write(std::span<const char> bytes) override
    {
        while (!bytes.empty())
        {
            const int sent
                = bio_send(&bio_, reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size());
            if (sent == MBEDTLS_ERR_SSL_WANT_WRITE)
                continue;
            if (sent <= 0)
                return fail(Category::transport, "the connection broke while sending");
            bytes = bytes.subspan(static_cast<std::size_t>(sent));
        }
        return {};
    }

    Result<std::size_t> read(std::span<char> buffer) override
    {
        for (;;)
        {
            const int got = bio_receive(
                &bio_, reinterpret_cast<unsigned char*>(buffer.data()), buffer.size(), timeout_ms_);
            if (got == MBEDTLS_ERR_SSL_WANT_READ)
                continue;
            if (got < 0)
                return fail(Category::transport, "the connection broke, or timed out");
            return static_cast<std::size_t>(got);
        }
    }

  private:
    Bio& bio_;
    std::uint32_t timeout_ms_;
};

class Session
{
  public:
    Session() { mbedtls_ssl_init(&ssl); }
    Session(const Session&)            = delete;
    Session& operator=(const Session&) = delete;
    Session(Session&&)                 = delete;
    Session& operator=(Session&&)      = delete;
    ~Session() { mbedtls_ssl_free(&ssl); }
    mbedtls_ssl_context ssl {};
};

// Who a connection serves: one is taken again only for an equal one.
struct Use
{
    std::string host;
    std::uint16_t port = 0;
    bool peer          = false; // its key was a ConnectionCheck's to accept, not the ServerTrust's
    bool by_ca         = false; // the CA store's alone (a mirror's)
    std::uint32_t trust_generation = 0;
    std::optional<Digest> authorization; // the SHA-256 of the request's, never the token itself

    // Whether the ServerTrust decides of its key
    [[nodiscard]] bool trusted() const noexcept { return !peer && !by_ca; }
    bool operator==(const Use&) const = default;
};

// A connection whose key was accepted. mbedTLS keeps pointers into it: it
// stays where it was made.
struct Connection
{
    Connection()                             = default;
    Connection(const Connection&)            = delete;
    Connection& operator=(const Connection&) = delete;
    Connection(Connection&&)                 = delete;
    Connection& operator=(Connection&&)      = delete;
    ~Connection()
    {
        if (open)
            static_cast<void>(mbedtls_ssl_close_notify(&session.ssl));
    }

    Use use;
    Verification verification;
    http1::TcpSocket socket;
    Bio bio;
    Session session; // after the socket: freed before it closes
    bool open = false;
    Steady::time_point idle_since;
    Wall::time_point idle_since_wall;
};

std::unexpected<Error> refused_key(bool peer)
{
    return fail(Category::refused,
        peer ? "the peer's key was not accepted (SPEC.md 19.6)"
             : "the server's key is not the one pinned, or no CA vouches for it (SPEC.md 5.3)");
}

Use use_of(const UrlParts& url, const Request& request, const ServerTrust* trust)
{
    Use use;
    use.host.assign(url.host);
    use.port  = url.port;
    use.peer  = request.check != nullptr;
    use.by_ca = !use.peer && request.by_ca;
    if (use.trusted() && trust != nullptr)
        use.trust_generation = trust->generation();
    for (const Header& header : request.headers)
    {
        constexpr std::string_view wanted = "authorization";
        if (std::ranges::equal(header.name, wanted, [](char a, char b)
                { return (a >= 'A' && a <= 'Z' ? static_cast<char>(a - 'A' + 'a') : a) == b; }))
            use.authorization
                = Sha256::of(std::as_bytes(std::span(header.value.data(), header.value.size())));
    }
    return use;
}

} // namespace

struct MbedTlsTransport::State
{
    Options options;
    std::string ca_pem; // mbedTLS parses a PEM with its final NUL
    mbedtls_ssl_config config {};
    mbedtls_x509_crt ca {};
    std::mutex mutex;
    std::vector<std::unique_ptr<Connection>> kept; // guarded by mutex; the last used at the end

    State() noexcept
    {
        mbedtls_ssl_config_init(&config);
        mbedtls_x509_crt_init(&ca);
    }
    State(const State&)            = delete;
    State& operator=(const State&) = delete;
    State(State&&)                 = delete;
    State& operator=(State&&)      = delete;
    ~State()
    {
        kept.clear(); // they read the configuration
        mbedtls_x509_crt_free(&ca);
        mbedtls_ssl_config_free(&config);
    }

    // A connection made for `use`, its key accepted.
    Result<std::unique_ptr<Connection>> connect(
        Use use, const Request& request, std::optional<Steady::time_point> until);
    // A connection kept for `use`, still open; null when there is none.
    std::unique_ptr<Connection> take(const Use& use);
    // The key a kept connection showed goes through the same decision as a new one's.
    bool accepts(const Connection& connection, const Request& request);
    void keep(std::unique_ptr<Connection> connection);
};

Result<MbedTlsTransport> MbedTlsTransport::create(const Options& options)
{
    if (options.random == nullptr)
        return fail(Category::usage, "the mbedTLS adapter needs a RandomSource");
#if MBEDTLS_VERSION_MAJOR >= 3
    if (psa_crypto_init() != PSA_SUCCESS)
        return fail(Category::transport, "mbedTLS's PSA crypto did not start");
#endif
    MbedTlsTransport transport;
    transport.state_ = std::make_unique<State>();
    State& state     = *transport.state_;
    state.options    = options;
    state.ca_pem.assign(options.ca_pem);
    if (!state.ca_pem.empty()
        && mbedtls_x509_crt_parse(&state.ca, reinterpret_cast<const unsigned char*>(state.ca_pem.c_str()),
               state.ca_pem.size() + 1)
            != 0)
        return fail(Category::usage, "the CA bundle is not PEM certificates");
    if (mbedtls_ssl_config_defaults(
            &state.config, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)
        != 0)
        return fail(Category::transport, "mbedTLS's defaults could not be set");
        // REQUIRED: a certificate the callback leaves flagged ends the handshake.
        // The CA chain is set even when empty: without one, mbedTLS refuses
        // before asking the callback
        // Nothing older than TLS 1.2 (SPEC.md § 2, L-2-9)
#if MBEDTLS_VERSION_MAJOR >= 3
    mbedtls_ssl_conf_min_tls_version(&state.config, MBEDTLS_SSL_VERSION_TLS1_2);
#else
    mbedtls_ssl_conf_min_version(&state.config, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
#endif
    mbedtls_ssl_conf_authmode(&state.config, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&state.config, &state.ca, nullptr);
    mbedtls_ssl_conf_rng(&state.config, random_bytes, options.random);
    mbedtls_ssl_conf_read_timeout(&state.config, static_cast<std::uint32_t>(options.timeout.count()));
    return transport;
}

TlsVersion MbedTlsTransport::minimum_tls() noexcept
{
    return minimum_tls_version;
}

MbedTlsTransport::MbedTlsTransport(MbedTlsTransport&& other) noexcept            = default;
MbedTlsTransport& MbedTlsTransport::operator=(MbedTlsTransport&& other) noexcept = default;
MbedTlsTransport::~MbedTlsTransport()                                            = default;

Result<std::unique_ptr<Connection>> MbedTlsTransport::State::connect(
    Use use, const Request& request, std::optional<Steady::time_point> until)
{
    ConnectionCheck* const check = request.check;
    const auto patience          = request.patience;
    auto timeout = patience.count() > 0 ? std::min(patience, options.timeout) : options.timeout;
    if (until)
        timeout = std::clamp(std::chrono::ceil<std::chrono::milliseconds>(*until - Steady::now()),
            std::chrono::milliseconds(1), timeout);
    auto socket = http1::TcpSocket::connect(use.host, use.port, timeout, false);
    if (!socket)
        return std::unexpected(socket.error());
    auto made                = std::make_unique<Connection>();
    made->use                = std::move(use);
    made->socket             = std::move(*socket);
    made->bio.socket         = &made->socket;
    made->bio.patience       = static_cast<std::uint32_t>(patience.count());
    made->bio.until          = until;
    Verification& seen       = made->verification;
    seen.trust               = made->use.trusted() ? options.trust : nullptr;
    seen.guard               = &mutex;
    seen.check               = check;
    seen.witness             = made->use.by_ca ? request.witness : nullptr;
    mbedtls_ssl_context& ssl = made->session.ssl;
    if (mbedtls_ssl_setup(&ssl, &config) != 0)
        return fail(Category::transport, "mbedTLS could not set up a session");
    // The name a certificate is checked against (an address too, with 3.x)
    if (mbedtls_ssl_set_hostname(&ssl, made->use.host.c_str()) != 0)
        return fail(Category::transport, "mbedTLS refused the server's name");
    mbedtls_ssl_set_verify(&ssl, verify, &seen);
    mbedtls_ssl_set_bio(&ssl, &made->bio, bio_send, nullptr, bio_receive);
    int done = 0;
    while ((done = mbedtls_ssl_handshake(&ssl)) != 0)
    {
        if (done == MBEDTLS_ERR_SSL_WANT_READ || done == MBEDTLS_ERR_SSL_WANT_WRITE)
            continue;
        if (seen.leaf_seen && !seen.accepted)
            return seen.ca_verified || check != nullptr || seen.trust != nullptr
                ? refused_key(check != nullptr || seen.witness != nullptr)
                : fail(Category::refused,
                      "no CA the client trusts vouches for the server's certificate (SPEC.md 2)");
        if (done == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED && check == nullptr)
            return fail(Category::refused,
                "no CA the client trusts vouches for the server's certificate (SPEC.md 2)");
        return fail(Category::transport, "the TLS handshake failed");
    }
    if (!seen.leaf_seen || !seen.accepted)
        return refused_key(check != nullptr);
    seen.check   = nullptr; // the request's own: gone before the connection is
    seen.witness = nullptr;
    made->open   = true;
    return made;
}

std::unique_ptr<Connection> MbedTlsTransport::State::take(const Use& use)
{
    std::vector<std::unique_ptr<Connection>> dropped; // closed once the lock is released
    const std::scoped_lock lock(mutex);
    const auto steady = Steady::now();
    const auto wall   = Wall::now();
    const auto dead   = [&](const std::unique_ptr<Connection>& at)
    {
        return http1::idle_too_long(steady - at->idle_since, wall - at->idle_since_wall, options.idle_timeout)
            || (at->use.trusted() && options.trust != nullptr
                && at->use.trust_generation != options.trust->generation())
            || !at->socket.quiet();
    };
    for (auto at = kept.begin(); at != kept.end();)
    {
        if (!dead(*at))
        {
            ++at;
            continue;
        }
        dropped.push_back(std::move(*at));
        at = kept.erase(at);
    }
    for (auto at = kept.end(); at != kept.begin();)
    {
        --at;
        if ((*at)->use == use)
        {
            auto taken = std::move(*at);
            kept.erase(at);
            return taken;
        }
    }
    return nullptr;
}

bool MbedTlsTransport::State::accepts(const Connection& connection, const Request& request)
{
    const Verification& seen = connection.verification;
    if (request.check != nullptr)
        return request.check->accept(seen.spki);
    if (connection.use.by_ca && request.witness != nullptr)
        return seen.ca_verified && request.witness->accept(seen.spki);
    if (options.trust == nullptr || connection.use.by_ca)
        return seen.ca_verified;
    const std::scoped_lock lock(mutex);
    return options.trust->accept(seen.spki, seen.ca_verified);
}

void MbedTlsTransport::State::keep(std::unique_ptr<Connection> connection)
{
    // The trust may have changed while the answer came; bytes mbedTLS holds belong to no request
    if (options.kept_connections == 0
        || (connection->use.trusted() && options.trust != nullptr
            && connection->use.trust_generation != options.trust->generation())
        || mbedtls_ssl_check_pending(&connection->session.ssl) != 0)
        return;
    connection->idle_since      = Steady::now();
    connection->idle_since_wall = Wall::now();
    std::unique_ptr<Connection> oldest; // closed once the lock is released
    const std::scoped_lock lock(mutex);
    if (kept.size() >= options.kept_connections)
    {
        oldest = std::move(kept.front());
        kept.erase(kept.begin());
    }
    kept.push_back(std::move(connection));
}

void MbedTlsTransport::close_idle() noexcept
{
    std::vector<std::unique_ptr<Connection>> dropped;
    const std::scoped_lock lock(state_->mutex);
    dropped.swap(state_->kept);
}

Result<void> MbedTlsTransport::send(const Request& request, ResponseHandler& handler)
{
    const auto url = split_url(request.url);
    if (!url)
        return std::unexpected(url.error());
    if (url->scheme == "http" && request.plain != nullptr)
    {
        // Plain HTTP on a local network (SPEC.md § 2.6): a connection of its own each time
        const auto read_timeout
            = static_cast<std::uint32_t>(std::max<std::int64_t>(1, state_->options.timeout.count()));
        Bio bio;
        bio.patience = static_cast<std::uint32_t>(request.patience.count());
        if (request.within.count() > 0)
            bio.until = Steady::now() + request.within;
        auto timeout = request.patience.count() > 0 ? std::min(request.patience, state_->options.timeout)
                                                    : state_->options.timeout;
        if (request.within.count() > 0)
            timeout = std::min(timeout, request.within);
        auto socket = http1::TcpSocket::connect(url->host, url->port, timeout, false, request.plain);
        if (!socket)
            return std::unexpected(socket.error());
        bio.socket = &*socket;
        PlainStream stream(bio, read_timeout);
        return http1::exchange(stream, *url, request, handler);
    }
    if (url->scheme != "https")
        return fail(Category::usage, "the mbedTLS adapter speaks HTTPS, and plain HTTP where asked only");
    State& state = *state_;
    Use use      = use_of(*url, request, state.options.trust);
    std::optional<Steady::time_point> until;
    if (request.within.count() > 0)
        until = Steady::now() + request.within;

    // The only requests sent twice, so the only ones a connection the server may be closing takes
    const bool repeatable = request.method == Method::get || request.method == Method::head;
    if (repeatable && state.options.kept_connections != 0)
    {
        if (auto kept = state.take(use))
        {
            if (!state.accepts(*kept, request))
                return refused_key(request.check != nullptr || request.witness != nullptr);
            http1::Persistence after;
            kept->bio.timed_out = false;
            kept->bio.patience  = static_cast<std::uint32_t>(request.patience.count());
            kept->bio.until     = until;
            TlsStream stream(kept->session.ssl);
            auto exchanged = http1::exchange(stream, *url, request, handler, &after);
            // Closed by the server between two requests: once more, on a new connection. A server
            // that went silent is not asked twice
            const bool again = !exchanged && exchanged.error().category() == Category::transport
                && !after.answered && !kept->bio.timed_out;
            if (after.reusable)
                state.keep(std::move(kept));
            if (!again)
                return exchanged;
        }
    }

    auto made = state.connect(std::move(use), request, until);
    if (!made)
        return std::unexpected(made.error());
    http1::Persistence after;
    TlsStream stream((*made)->session.ssl);
    auto exchanged = http1::exchange(
        stream, *url, request, handler, state.options.kept_connections == 0 ? nullptr : &after);
    if (after.reusable)
        state.keep(std::move(*made));
    return exchanged;
}

} // namespace lantern::mbedtls
