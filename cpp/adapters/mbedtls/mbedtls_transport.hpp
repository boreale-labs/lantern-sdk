// A Transport over mbedTLS (2.28 or 3.x) and POSIX sockets: for the
// consoles whose SDK ships mbedTLS (devkitPro's switch-mbedtls among them)
// and anywhere else libcurl is not wanted. Optional: built when CMake finds
// mbedTLS (LANTERN_MBEDTLS), linked as Lantern::mbedtls; the library itself
// needs none of it.
//
// HTTP/1.1. A connection is kept after an answer read to its end, so that
// the next request needs no TLS handshake (Options::kept_connections and
// idle_timeout bound them). It is taken again only for:
// - the same host and port, and the same Authorization;
// - the same decision on the key: the ServerTrust has not changed since
//   (generation()), and is asked again about the key the connection showed;
//   a ConnectionCheck (a peer's connection) is asked too, and a peer's
//   connection never serves the server, nor the reverse;
// - a GET or a HEAD, the requests that may be sent twice: when the server
//   had closed the connection, the request goes once more, on a new one.
//   Any other method always has a new connection.
// A console going to sleep loses its connections: call close_idle() then.
// Without it, one kept longer than idle_timeout, on the wall clock too, is
// not taken.
//
// send() may be called from several threads if the RandomSource may: each
// request has a connection to itself.
//
// The server's
// key (SPEC.md § 5.3) goes through a ServerTrust (tls.hpp): mbedTLS's
// verification callback hands the adapter each certificate of the chain;
// the leaf's SPKI goes to ServerTrust::accept(), which decides with a pin,
// or before pairing; without a ServerTrust, or in its CA mode, the chain
// and the name must verify against `ca_pem`. A key refused ends the
// request with Category::refused.
//
// mbedTLS draws its randomness from the app's RandomSource, so that no
// entropy module of the platform is needed. On a Switch, the app calls
// socketInitializeDefault() first, as for any socket.
#pragma once

#include <chrono>
#include <cstddef>
#include <memory>
#include <string_view>

#include <lantern/device_key.hpp>
#include <lantern/error.hpp>
#include <lantern/tls.hpp>
#include <lantern/transport.hpp>

namespace lantern::mbedtls
{

struct Options
{
    // Required: the TLS handshake's randomness.
    RandomSource* random = nullptr;
    // The server's key, as the app keeps it; null: the CA store alone.
    ServerTrust* trust = nullptr;
    // The CAs the client trusts, in PEM (a bundle the app ships); empty:
    // none, and only a pinned key, or one before pairing, is taken.
    std::string_view ca_pem;
    // Annex B.1: the connection, the TLS handshake, and each read after.
    std::chrono::milliseconds timeout { 10000 };
    // The connections kept open between requests, at most, all servers
    // together (each holds a socket and mbedTLS's two record buffers, about
    // 40 KB); 0: none, each request says Connection: close.
    std::size_t kept_connections = 2;
    // How long one may wait for its next request. No timer closes it: that
    // is looked at when a request is sent.
    std::chrono::milliseconds idle_timeout { 15000 };
};

class MbedTlsTransport final : public Transport
{
  public:
    [[nodiscard]] static Result<MbedTlsTransport> create(const Options& options);

    MbedTlsTransport(const MbedTlsTransport&)            = delete;
    MbedTlsTransport& operator=(const MbedTlsTransport&) = delete;
    MbedTlsTransport(MbedTlsTransport&& other) noexcept;
    MbedTlsTransport& operator=(MbedTlsTransport&& other) noexcept;
    ~MbedTlsTransport() override;

    [[nodiscard]] Result<void> send(const Request& request, ResponseHandler& handler) override;
    [[nodiscard]] bool streams_bodies() const noexcept override { return true; }
    [[nodiscard]] bool checks_addresses() const noexcept override { return true; }

    // Closes the connections kept: before the console sleeps, when the
    // network changes, or when the app is done with the server for a while.
    // A request under way is not touched.
    void close_idle() noexcept;

    // The lowest TLS version the handshake accepts (the configuration's
    // minimum: TLS 1.2, SPEC.md § 2, L-2-9); the maximum is mbedTLS's.
    [[nodiscard]] static TlsVersion minimum_tls() noexcept;

  private:
    struct State;
    MbedTlsTransport() = default;
    std::unique_ptr<State> state_;
};

} // namespace lantern::mbedtls
