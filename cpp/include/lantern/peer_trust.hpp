// Trusting a peer's connection (SPEC.md § 19.6). A peer's certificate is its
// own, so no authority vouches for it: the client pins it, per peer `uid`,
// as it pins its server's (tls.hpp), and asks its user when it cannot.
//
// The library decides; the app keeps and asks:
//
// - PeerPinStore is the app's, kept per console profile: for each peer `uid`
//   its user let it use, `tls` with the fingerprint of the certificate, or
//   `plain` (L-19.6-6: a pin belongs to a peer, never to an address).
// - PeerPrompter is the app's screen: it shows what is wrong in words (the
//   library gives them) and returns trust once, pin or refuse (L-19.6-4). An
//   app with no one to ask, a transfer in the background, gives none, and a
//   state that asks is refused (L-19.6-5): the library never chooses for the
//   user, not after a time, not for a peer used before.
// - PeerTrust is the library's: Client::peer_holds and
//   Client::download_from_peer take one, and decide before they send the
//   peer a grant or anything but the TLS handshake, over the very
//   connection they then use (L-19.6-1).
//
// assess_peer() is the table of § 19.6, a pure function the vectors
// (vectors/peer-pinning.json) test.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/error.hpp>
#include <lantern/peers.hpp>
#include <lantern/sha256.hpp>
#include <lantern/transport.hpp>

namespace lantern
{

enum class PeerPinMode : std::uint8_t
{
    plain, // the peer answers plain HTTP
    tls, // the peer's certificate has the fingerprint `spki`
};

// What the client keeps for a peer.
struct PeerPin
{
    PeerPinMode mode = PeerPinMode::plain;
    std::optional<Digest> spki; // `tls` only: the SHA-256 of the certificate's DER SubjectPublicKeyInfo
};

// The app's, per console profile (§ 19.6).
class PeerPinStore
{
  public:
    PeerPinStore()                               = default;
    PeerPinStore(const PeerPinStore&)            = default;
    PeerPinStore(PeerPinStore&&)                 = default;
    PeerPinStore& operator=(const PeerPinStore&) = default;
    PeerPinStore& operator=(PeerPinStore&&)      = default;
    virtual ~PeerPinStore()                      = default;

    // The pin of a peer's uid, or nothing for one the user never let it use.
    [[nodiscard]] virtual Result<std::optional<PeerPin>> load(std::string_view uid) = 0;
    // Replaces what is kept for `uid`.
    [[nodiscard]] virtual Result<void> store(std::string_view uid, const PeerPin& pin) = 0;
    // Forgets the peer: it is in First sight or Unprotected again (L-19.6-7).
    [[nodiscard]] virtual Result<void> forget(std::string_view uid) = 0;
};

enum class PeerState : std::uint8_t
{
    known, // the pin matches: goes on
    first_sight, // no pin, an HTTPS peer whose certificate is the one it announces: pinned, goes on
    unpinnable, // no pin; HTTPS without `spki`, or a certificate that is not the announced one: asks
    changed, // a `tls` pin, and another certificate or announced `spki`: asks
    downgraded, // a `tls` pin, and the peer now answers plain HTTP: asks
    unprotected, // no pin and plain HTTP: asks
};

enum class PeerChoice : std::uint8_t
{
    trust_once, // this transfer only, nothing kept
    pin, // keep what the peer shows now, in place of any former pin
    refuse, // the file comes from its server or another source (§ 19.1); the default
};

// The choices a state that asks offers, the default last (L-19.6-4): all three,
// or for a peer with no uid, which has no pin to keep, trust once and refuse
// (L-19.6-10).
[[nodiscard]] std::span<const PeerChoice> peer_choices(bool has_uid) noexcept;

// What the client saw of a peer: its reply (§ 19.5) and, over HTTPS, the
// certificate of the connection it will use.
struct PeerObservation
{
    bool tls = false; // the peer speaks HTTPS
    std::optional<Digest> announced; // the reply's (or TXT record's) `spki`
    std::optional<Digest> presented; // the certificate's, computed by the client
    // The peer has no uid (§ 19.5, L-19.5-6): nothing to pin it to, so it is in Unpinnable (HTTPS)
    // or Unprotected (plain HTTP) whatever the pin table says (L-19.6-10).
    bool no_uid = false;
};

struct PeerAssessment
{
    PeerState state = PeerState::unprotected;

    // Whether the user must choose before a grant is sent.
    [[nodiscard]] bool asks() const noexcept
    {
        return state != PeerState::known && state != PeerState::first_sight;
    }
    // The choice that stands when nobody chooses (L-19.6-4).
    [[nodiscard]] static constexpr PeerChoice default_choice() noexcept { return PeerChoice::refuse; }
};

// § 19.6's table.
[[nodiscard]] PeerAssessment assess_peer(
    const std::optional<PeerPin>& pin, const PeerObservation& seen) noexcept;

// "first sight", "unpinnable"… as the specification writes them.
[[nodiscard]] std::string_view peer_state_name(PeerState state) noexcept;
// What is wrong, in a sentence for the user (L-19.6-3); known and first sight say it is fine.
// `has_uid` false: the peer does not say which console it is (L-19.6-10).
[[nodiscard]] std::string_view peer_state_words(PeerState state, bool has_uid = true) noexcept;

// What the app shows when a state asks. The views live while choose() runs.
struct PeerPrompt
{
    std::string_view uid; // empty for a peer with no uid
    PeerState state = PeerState::unpinnable;
    std::string_view words; // peer_state_words(state, has_uid)
    // The choices to show, the default last: peer_choices(has_uid). A `pin`
    // answered to a peer with no uid is a refusal.
    std::span<const PeerChoice> choices;
    bool tls = false;
    std::optional<Digest> pinned; // the `tls` pin, when there is one
    std::optional<Digest>
        presented; // what the connection shows (compare short_form() with the peer's screen)
    std::optional<Digest> announced;
};

// The app's screen; refuse is the default it shows.
class PeerPrompter
{
  public:
    PeerPrompter()                               = default;
    PeerPrompter(const PeerPrompter&)            = default;
    PeerPrompter(PeerPrompter&&)                 = default;
    PeerPrompter& operator=(const PeerPrompter&) = default;
    PeerPrompter& operator=(PeerPrompter&&)      = default;
    virtual ~PeerPrompter()                      = default;

    [[nodiscard]] virtual PeerChoice choose(const PeerPrompt& prompt) = 0;
};

class PeerTrust
{
  public:
    // `prompter` null: nobody to ask, a state that asks is refused (L-19.6-5).
    explicit PeerTrust(PeerPinStore& store, PeerPrompter* prompter = nullptr) noexcept
        : store_(&store)
        , prompter_(prompter)
    {
    }

    // The decision for a connection to `peer`: `presented` is the SHA-256 of
    // the SPKI of the certificate it shows (nothing for plain HTTP). Pins on
    // First sight, asks in the states that ask. Category::refused when the
    // user refused (or nobody could be asked), and before any of it for a peer
    // that answers plain HTTP on a link between two devices (§ 19.8): no
    // question, and a `plain` pin neither used nor kept (L-19.8-2), which
    // leaves last_state() empty. Category::usage for a peer
    // with no uid of its own (§ 19.5's reply gives one; a DNS-SD record does
    // not), Category::storage when the pin could not be kept.
    [[nodiscard]] Result<void> admit(const PeerEndpoint& peer, const std::optional<Digest>& presented);

    // "Trust once" holds for the transfer: Client::download_from_peer ends
    // it, an app that only asked peer_holds() ends it itself.
    void end_transfer() noexcept { once_.reset(); }

    // The state of the last peer admit() looked at, for the app's list.
    [[nodiscard]] const std::optional<PeerState>& last_state() const noexcept { return last_; }

    [[nodiscard]] PeerPinStore& store() noexcept { return *store_; }

  private:
    struct Once
    {
        std::array<char, 36> uid {}; // all zero for a peer with no uid, known by host and port
        std::array<char, 64> host {};
        std::size_t host_size = 0;
        std::uint16_t port    = 0;
        std::optional<Digest> spki;
    };

    PeerPinStore* store_;
    PeerPrompter* prompter_;
    std::optional<Once> once_;
    std::optional<PeerState> last_;
};

// What Client hands a transport for a peer's HTTPS connection: the key the
// connection shows goes to PeerTrust::admit() before the request is sent.
class PeerConnectionCheck final : public ConnectionCheck
{
  public:
    PeerConnectionCheck(PeerTrust& trust, const PeerEndpoint& peer) noexcept
        : trust_(&trust)
        , peer_(&peer)
    {
    }

    [[nodiscard]] bool accept(std::span<const std::uint8_t> spki_der) override;

    // Why the connection was refused, once accept() returned false.
    [[nodiscard]] const std::optional<Error>& refusal() const noexcept { return refusal_; }

  private:
    PeerTrust* trust_;
    const PeerEndpoint* peer_;
    std::optional<Error> refusal_;
};

} // namespace lantern
