// The transport: the library speaks HTTP through it, and has no networking
// of its own. The app gives one: adapters/curl (libcurl and the platform's
// TLS) and adapters/mbedtls (mbedTLS, for the consoles) are two, optional
// targets; adapters/posix, plain HTTP on loopback only, serves the tests.
//
// A transport sends one request and hands the answer to a ResponseHandler
// as it comes: its status, each header, then the body in chunks. It does
// TLS, and checks a server's key through a ServerTrust (tls.hpp) when the
// app gives one (SPEC.md § 5.3); it
// follows no redirect, and adds no header of its own but Host and those of
// the body's framing (Content-Length).
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/error.hpp>
#include <lantern/sha256.hpp>

namespace lantern
{

enum class Method : std::uint8_t
{
    get,
    head,
    post,
    put,
    patch,
    delete_, // NOLINT(readability-identifier-naming): `delete` is a keyword
};

[[nodiscard]] std::string_view method_name(Method method) noexcept;

struct Header
{
    std::string_view name;
    std::string_view value;
};

// What a transport asks about the connection it made, over HTTPS, before it
// sends anything but the TLS handshake (SPEC.md § 19.6, L-19.6-1).
class ConnectionCheck
{
  public:
    ConnectionCheck()                                  = default;
    ConnectionCheck(const ConnectionCheck&)            = default;
    ConnectionCheck(ConnectionCheck&&)                 = default;
    ConnectionCheck& operator=(const ConnectionCheck&) = default;
    ConnectionCheck& operator=(ConnectionCheck&&)      = default;
    virtual ~ConnectionCheck()                         = default;

    // The DER SubjectPublicKeyInfo of the certificate the connection
    // presents: true to go on, false to close it before the request is sent.
    [[nodiscard]] virtual bool accept(std::span<const std::uint8_t> spki_der) = 0;
};

// What a transport asks about a plain HTTP connection to a server of a local
// network (§ 2.6, L-2.6-7), before it sends a byte.
class AddressCheck
{
  public:
    AddressCheck()                               = default;
    AddressCheck(const AddressCheck&)            = default;
    AddressCheck(AddressCheck&&)                 = default;
    AddressCheck& operator=(const AddressCheck&) = default;
    AddressCheck& operator=(AddressCheck&&)      = default;
    virtual ~AddressCheck()                      = default;

    // The numeric address that the connection is, or is about to be, made to
    // ("192.168.1.20", "fe80::1%wlan0"): true to go on, false to close it.
    [[nodiscard]] virtual bool accept(std::string_view address) = 0;
};

// Where an upload reads its bytes from (a resumable one, § 9.3; a request's body,
// Request::source). It is read more than once (the digest, the sending, each resumption): of an encrypted
// backup the bytes must stay the same, byte for byte, through all of them (§ 9.4, L-9.4-10), as a chunk's
// nonce is its index alone. Give a snapshot, or a file nothing writes; EncryptingSource refuses a chunk that
// changed.
class UploadSource
{
  public:
    UploadSource()                               = default;
    UploadSource(const UploadSource&)            = default;
    UploadSource(UploadSource&&)                 = default;
    UploadSource& operator=(const UploadSource&) = default;
    UploadSource& operator=(UploadSource&&)      = default;
    virtual ~UploadSource()                      = default;

    // Fills `out` with the bytes from `offset` on; `out` is never past their
    // end.
    [[nodiscard]] virtual Result<void> read(std::uint64_t offset, std::span<std::byte> out) = 0;
};

struct Request
{
    Method method = Method::get;
    // Absolute: scheme, host, port, path and query.
    std::string_view url;
    std::span<const Header> headers;
    std::span<const std::byte> body;
    // A body of `source_size` bytes read a piece at a time, instead of `body`
    // (which is then empty), so that a large one is never whole in memory. Set
    // only for a transport whose streams_bodies() says true. An error of the
    // source's ends the exchange, whose connection is closed, and is what
    // send() returns.
    UploadSource* source      = nullptr;
    std::uint64_t source_size = 0;
    // A peer's connection (§ 19.6): when set, the transport does not ask its
    // ServerTrust or the CA store about the certificate, whose dates, names
    // and chain it ignores (no one vouches for them), and gives the check
    // its key on every connection, a kept one included; it still offers
    // nothing older than TLS 1.2. Ignored for plain HTTP.
    ConnectionCheck* check = nullptr;
    // A mirror's connection (§ 19.7, L-19.7-6): the CA store and the name decide,
    // not the ServerTrust, whose pin is the server's own. Ignored with `check`.
    bool by_ca = false;
    // Give up once no byte came for this long, when it is shorter than the
    // transport's own timeout; 0 leaves that one alone. The answer's headers
    // must all come within this time of its first byte: one that drips them is
    // silent too.
    std::chrono::milliseconds patience { 0 };
    // Asked about a connection that the CA store vouched for (`by_ca`), before
    // the request is sent, on every connection as `check` is: a mirror that a
    // permit goes to must show the key that the request was signed for
    // (§ 27.4, L-27.6-3). Ignored without `by_ca`, and for plain HTTP. A
    // transport that never asks it costs those mirrors, which the client then
    // leaves, not the check.
    ConnectionCheck* witness = nullptr;
    // Give up when the whole exchange, its connection included, takes longer;
    // 0 for no limit. A server that sends a byte now and then never trips
    // `patience`.
    std::chrono::milliseconds within { 0 };
    // Plain HTTP to a server that its user chose it for (§ 2.6): the transport
    // gives this the address of the connection, on every one, a kept one
    // included, before anything is sent, and connects to that very address. It
    // goes through no proxy. Only given to a transport whose
    // checks_addresses() says true; null otherwise.
    AddressCheck* plain = nullptr;
};

class ResponseHandler
{
  public:
    ResponseHandler()                                  = default;
    ResponseHandler(const ResponseHandler&)            = default;
    ResponseHandler(ResponseHandler&&)                 = default;
    ResponseHandler& operator=(const ResponseHandler&) = default;
    ResponseHandler& operator=(ResponseHandler&&)      = default;
    virtual ~ResponseHandler()                         = default;

    // Each returns false to stop the transfer: the transport then stops
    // reading and returns (its error, if it gives one, is not looked at).
    [[nodiscard]] virtual bool on_status(std::uint16_t status) = 0;
    // Once per header line, names as the server wrote them (compare them
    // ignoring case); a header repeated comes as many times.
    [[nodiscard]] virtual bool on_header(std::string_view name, std::string_view value) = 0;
    // The body, decoded from its transfer coding (chunked), in order.
    [[nodiscard]] virtual bool on_body(std::span<const std::byte> chunk) = 0;
};

class Transport
{
  public:
    Transport()                            = default;
    Transport(const Transport&)            = default;
    Transport(Transport&&)                 = default;
    Transport& operator=(const Transport&) = default;
    Transport& operator=(Transport&&)      = default;
    virtual ~Transport()                   = default;

    // Sends the request and delivers the answer; an error of
    // Category::transport when it could not, or when the answer was cut
    // (what the handler got so far stays valid: a download resumes from it).
    [[nodiscard]] virtual Result<void> send(const Request& request, ResponseHandler& handler) = 0;
    // Whether send() reads Request::source. False unless a transport says so:
    // the client then gives it the whole body, in memory.
    [[nodiscard]] virtual bool streams_bodies() const noexcept { return false; }
    // Whether send() asks Request::plain. False unless a transport says so: no
    // client of plain HTTP on a local network is made with it then.
    [[nodiscard]] virtual bool checks_addresses() const noexcept { return false; }
};

// Where a request signer adds its headers.
class HeaderSink
{
  public:
    HeaderSink()                             = default;
    HeaderSink(const HeaderSink&)            = default;
    HeaderSink(HeaderSink&&)                 = default;
    HeaderSink& operator=(const HeaderSink&) = default;
    HeaderSink& operator=(HeaderSink&&)      = default;
    virtual ~HeaderSink()                    = default;

    [[nodiscard]] virtual Result<void> add(std::string_view name, std::string_view value) = 0;
};

// What a request signer sees of a request, before it is sent.
struct SigningInput
{
    std::string_view method; // "GET"
    std::string_view target; // the whole URL
    std::string_view authority; // host[:port], as in the URL
    std::string_view path; // path and query
    std::span<const Header> headers;
    // The SHA-256 of the body, when there is one.
    std::optional<Digest> content_digest;
    // A poll of a pairing made with a key (SPEC.md § 5.4): signed although
    // it carries no Authorization.
    bool keyed_poll = false;
};

// The hook of device-bound tokens (SPEC.md § 5.4, RFC 9421 HTTP message
// signatures): it sees each request's method, target, headers and body
// digest, and adds its own headers (Signature-Input, Signature,
// Content-Digest). DeviceSigner (http_signature.hpp) is the client's; the
// client calls it last, after every other header is set, and only for a
// request to the server's origin (§ 2).
class RequestSigner
{
  public:
    RequestSigner()                                = default;
    RequestSigner(const RequestSigner&)            = default;
    RequestSigner(RequestSigner&&)                 = default;
    RequestSigner& operator=(const RequestSigner&) = default;
    RequestSigner& operator=(RequestSigner&&)      = default;
    virtual ~RequestSigner()                       = default;

    [[nodiscard]] virtual Result<void> sign(const SigningInput& request, HeaderSink& headers) = 0;
};

} // namespace lantern
