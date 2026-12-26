// Mirrors and peers (SPEC.md § 19): a file is its SHA-256, so whoever
// serves its bytes serves the file, and a client checks them the same way
// wherever they come from.
//
// - Mirrors (§ 19.2) and peers are untrusted: Client::download_from_mirror
//   and Client::download_from_peer (client.hpp) send them no token, no
//   signature, nothing of the server's but a grant to a peer (L-19.1-2), and
//   check what they serve by the size and SHA-256 of the server's document
//   (L-19.1-1), stopping at the size; plain HTTP only to an address of a
//   private network (L-19.2-1, L-19.4-6).
// - Grants (§ 19.3): `<payload>.<signature>`, base64url; the payload the
//   canonical JSON of exp, purpose, sha256, size and uid; the signature
//   Ed25519 by the server's grant key (`peers.key` of its handshake), checked
//   strictly (ed25519.hpp). verify_grant() is a peer's check (L-19.4-1).
// - Finding peers (§ 19.5): a datagram with `"peers": true`, and the
//   peers' replies (discovery.hpp).
// - PeerGate: what a console that shares its files answers, without
//   networking of its own (the app's HTTP server asks it, then streams the
//   file it names): grant checked, files held whole only, its own networks
//   only, slots and a rate per address (L-19.4-1 to L-19.4-5).
// - A link between two devices (§ 19.8): its addresses, 169.254.0.0/16, are
//   among a device's networks over HTTPS alone (L-19.8-1, L-19.8-2), and only
//   while the app says that its user opened or joined one (L-19.8-3):
//   ClientConfig::peer_links, PeerGate::set_links(), both off by default.
//   peer_address() and peer_over_link() are what vectors/peer-links.json test.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/document.hpp>
#include <lantern/ed25519.hpp>
#include <lantern/error.hpp>
#include <lantern/http_signature.hpp>
#include <lantern/sha256.hpp>
#include <lantern/transport.hpp>
#include <lantern/types.hpp>
#include <lantern/url.hpp>

namespace lantern
{

// 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7 or fe80::/10,
// written as an address (§ 19.2); never an address of a link between two
// devices (§ 19.8), where plain HTTP is never spoken.
[[nodiscard]] bool is_private_host(std::string_view host) noexcept;

// Where a peer's address stands (§ 19.2, § 19.8).
enum class PeerAddress : std::uint8_t
{
    loopback, // 127.0.0.0/8 or ::1, which § 2 opens to plain HTTP for testing
    private_network, // a private network of § 19.2 (is_private_host)
    link, // a link between two devices, 169.254.0.0/16: HTTPS alone
    elsewhere, // any other address
};
// Nothing for what is no address: a name, which a resolver could point
// anywhere. Test vectors: vectors/peer-links.json.
[[nodiscard]] std::optional<PeerAddress> peer_address(std::string_view host) noexcept;
// "loopback", "private", "link", "elsewhere", as the vectors write them.
[[nodiscard]] std::string_view peer_address_name(PeerAddress address) noexcept;
// An address of a link between two devices (§ 19.8, 169.254.0.0/16), also as
// a socket bound to "::" shows it (::ffff:169.254.a.b).
[[nodiscard]] bool is_link_host(std::string_view host) noexcept;

// What a client does of a peer before § 19.6's states (§ 19.8).
enum class PeerOverLink : std::uint8_t
{
    states, // § 19.6 and § 27.5 as they are
    refuse, // no question to its user, and no pin used or kept
};
// `refuse` for a peer that answers plain HTTP on a link between two devices
// (L-19.8-2), `states` otherwise.
[[nodiscard]] PeerOverLink peer_over_link(std::string_view address, bool tls) noexcept;
// Whether a peer at `address` is one of this device's networks to a client: a
// private network or loopback, or, when its user opened or joined a link
// between two devices (`link`, off unless the app says so: L-19.8-3), an
// address of that link over HTTPS (L-19.8-1, L-19.8-2).
[[nodiscard]] bool near_peer(std::string_view address, bool tls, bool link = false) noexcept;
// § 19.2 and § 2: HTTPS, or plain HTTP to a private or loopback address.
[[nodiscard]] Result<void> check_untrusted_scheme(const UrlParts& url) noexcept;

inline constexpr std::size_t max_grant = 1024;

// A server whose grants a peer takes: its uid and its grant key.
struct GrantKey
{
    std::string_view uid;
    PublicKey key {};
};

// What a grant says, once it verified.
struct GrantClaims
{
    std::int64_t exp = 0;
    Digest sha256 {};
    std::uint64_t size = 0;
    std::array<char, 36> uid {};

    [[nodiscard]] std::string_view uid_view() const noexcept { return { uid.data(), uid.size() }; }
};

// The handshake's `peers.key` (base64 of 32 bytes).
[[nodiscard]] Result<PublicKey> grant_key_of(const Handshake& handshake) noexcept;

// L-19.4-1: the grant verifies by the key of the server it names, one of
// `servers` (those the peer paired with), its `exp` is not past at `now`
// (Unix seconds, by the peer's clock), and its file is `sha256`. Anything
// else is Category::refused, which a peer answers 403.
[[nodiscard]] Result<GrantClaims> verify_grant(std::string_view grant, const Digest& sha256, std::int64_t now,
    std::span<const GrantKey> servers) noexcept;

// A server's side of § 19.3: the grant for the file `sha256` of `size`
// bytes, valid until `exp` (Unix seconds), signed by the server's grant key
// (`seed`); `uid` is the server's, lower case. Category::usage for a uid that
// is not a UUID.
[[nodiscard]] Result<String> make_grant(const Ed25519Seed& seed, std::string_view uid, const Digest& sha256,
    std::uint64_t size, std::int64_t exp, const Allocator& allocator = {});

// A peer, where its discovery reply says it serves.
struct PeerEndpoint
{
    std::string_view host; // the reply's source address
    std::uint16_t port = 0;
    std::string_view base; // "/lantern"
    bool tls = false;
    // The peer's own uid (§ 19.5, L-19.5-5): the `uid=` of its DNS-SD record
    // or its reply's, from peer_identity(); never its instance name, `name`
    // or its address. Empty when the peer cannot be identified (an older
    // peer, a uid that is not a UUID, two that disagree): it has no pin
    // (L-19.6-6, L-19.6-10), and only "trust once" or "refuse".
    std::string_view uid {}; // NOLINT(readability-redundant-member-init)
    // The fingerprint its reply or TXT record announces (§ 19.5), HTTPS only.
    std::optional<Digest> spki {}; // NOLINT(readability-redundant-member-init)
};

// Whether `uid` is the form of a peer's uid (§ 4.2, § 19.5): a UUID in lower case.
[[nodiscard]] bool is_peer_uid(std::string_view uid) noexcept;
// The uid of a peer found by DNS-SD (§ 19.5, L-19.5-5, L-19.5-6): the TXT key
// `uid` (`txt`, nothing when the record has none) or, when it has none, the
// uid of a reply from the peer's address (`reply`, empty when none was asked
// or given). Empty when the peer cannot be identified: a record whose uid is
// not a UUID, a record and a reply that disagree, or no uid at all. The
// instance name is a label and no argument here (vectors/peer-pinning.json,
// "identity").
[[nodiscard]] std::string_view peer_identity(
    std::optional<std::string_view> txt, std::string_view reply = {}) noexcept;

// A datagram read as a peer's reply (§ 19.5): absent for a newer schema; an
// error for one that is not a peer's reply of § 19.5's form. A reply whose
// `uid` is not a UUID in lower case is a peer with no uid: `uid` is empty.
[[nodiscard]] Read<PeerReply> read_peer_datagram(
    std::span<const std::byte> datagram, const DecodeOptions& options = {});
// What a peer announces of itself (§ 19.5), in its discovery reply and, as
// `_lantern-peer._tcp`, in DNS-SD (DnssdResponder::for_peer).
struct PeerAnnouncement
{
    std::string_view uid; // its own, a UUID
    std::string_view name; // "Lea's Switch"
    std::uint16_t port    = 0;
    std::string_view base = "/lantern";
    bool tls              = false;
    // The SHA-256 of the DER SubjectPublicKeyInfo of the certificate it
    // serves (spki_sha256(), tls.hpp): given by a peer that speaks HTTPS and
    // only by one (L-19.5-3).
    std::optional<Digest> spki;
    std::uint32_t slots = 2; // 1 to 8
    std::span<const std::string_view> servers; // 1 to 16 uids whose grants it takes
};
// The datagram a peer answers a discovery request with, `"peers": true`
// (§ 19.5), within § 4.1's limits: Category::usage for an announcement of
// another form, such as HTTPS without a fingerprint or plain HTTP with one.
[[nodiscard]] Result<String> peer_reply_text(const PeerAnnouncement& peer, const Allocator& allocator = {});
// The TXT pairs of its DNS-SD record, "key=value": what DnssdResponder::for_peer
// writes, for an app that announces with the system's own service (NsdManager,
// Bonjour). An error for `tls` without `spki` or the reverse, for a `uid` that
// is not a UUID, and for a pair above DNS-SD's 255 bytes: 6 servers at most.
[[nodiscard]] Result<Vector<String>> peer_txt(const PeerAnnouncement& peer, const Allocator& allocator = {});
// Whether a peer takes the grants of the server of `uid`.
[[nodiscard]] bool peer_serves(const PeerReply& reply, std::string_view uid) noexcept;
// <scheme>://<host>:<port><base>/v1/blobs/sha256/<hex>; plain HTTP only to
// a private or loopback address (L-19.4-6). `link`: the user opened or joined
// a link between two devices (§ 19.8), whose peers have a URL too, over HTTPS
// alone (L-19.8-2); without it, Category::refused for such an address.
[[nodiscard]] Result<String> peer_blob_url(
    const PeerEndpoint& peer, const Digest& sha256, Allocator allocator = {}, bool link = false);

// The peer's side.

class OfflineHolder; // offline.hpp

// The files a peer holds whole, whose size and SHA-256 it checked against
// its server's document: apps and homebrew packages only, never a save, a
// key or a document (L-19.4-2).
class HeldFiles
{
  public:
    HeldFiles()                            = default;
    HeldFiles(const HeldFiles&)            = default;
    HeldFiles(HeldFiles&&)                 = default;
    HeldFiles& operator=(const HeldFiles&) = default;
    HeldFiles& operator=(HeldFiles&&)      = default;
    virtual ~HeldFiles()                   = default;

    // The size of the file of that SHA-256, or nothing when it holds none.
    [[nodiscard]] virtual std::optional<std::uint64_t> size_of(const Digest& sha256) = 0;
    // The size of the chunk index it kept of that file (§ 22.4), as its server
    // gave it; nothing when it has none. Asked with a holder alone (§ 27.4).
    [[nodiscard]] virtual std::optional<std::uint64_t> index_size_of(const Digest& /*sha256*/)
    {
        return std::nullopt;
    }
};

struct PeerRequest
{
    std::string_view method; // GET or HEAD
    std::string_view target; // the path and query, as received
    std::string_view grant; // Lantern-Grant
    std::string_view range; // Range, or empty
    std::string_view if_range; // If-Range, or empty
    std::string_view remote_address; // the client's address, as text
    // For a permit alone (§ 27.4): what the request is signed over. Without
    // them the gate takes grants only.
    // Host, as received
    std::string_view host {}; // NOLINT(readability-redundant-member-init)
    // Lantern-Permit
    std::string_view permit {}; // NOLINT(readability-redundant-member-init)
    // Lantern-Proof
    std::string_view proof {}; // NOLINT(readability-redundant-member-init)
    // Lantern-Holder
    std::string_view holder {}; // NOLINT(readability-redundant-member-init)
    // Signature-Input
    std::string_view signature_input {}; // NOLINT(readability-redundant-member-init)
    // Signature
    std::string_view signature {}; // NOLINT(readability-redundant-member-init)
    // Whether it came over HTTPS: for a permit, and for a caller on a link
    // between two devices (§ 19.8), which is answered over HTTPS alone.
    bool tls = false;
};

// What to answer: the status, then a problem document (`body`), a card
// (`document`), or the bytes [offset, offset + length) of the file, or of its
// chunk index (`index`) (`serve`, never for HEAD).
struct PeerAnswer
{
    std::uint16_t status = 0;
    std::string_view body; // a problem document (static text), or empty
    String document; // the card of this console (§ 27.5), as JSON, or empty
    bool serve = false;
    bool index = false; // the chunk index of `sha256`, not the file
    Digest sha256 {};
    std::uint64_t offset      = 0;
    std::uint64_t length      = 0;
    std::uint64_t size        = 0; // the whole file's
    std::uint32_t retry_after = 0; // seconds, for a 429
    // A slot taken: give it back with PeerGate::release() once sent.
    bool slot = false;
    // To a request on a permit: the holder's time, which headers() gives as
    // Date, by which a client whose clock drifted signs again (L-27.4-3).
    std::optional<std::int64_t> date;

    // The headers to send: Content-Type, Content-Length, and for a file
    // Accept-Ranges, ETag, Repr-Digest and Content-Range (§ 6.6); Date when
    // `date` is set, in place of the app's own. Views of
    // this answer's own buffers: valid while it lives where it is.
    [[nodiscard]] std::span<const Header> headers() noexcept;

  private:
    std::array<Header, 8> headers_ {};
    std::array<char, 256> text_ {};
};

struct PeerLimits
{
    std::uint32_t slots      = 2; // downloads at once, 1 to 8 (§ 19.5)
    std::uint32_t per_second = 10; // requests per address
    std::string_view base    = "/lantern";
};

// Not thread-safe: an app that serves on several threads holds a lock
// around handle() and release().
class PeerGate
{
  public:
    // `servers`, `files` and `clock` must outlive it.
    PeerGate(
        std::span<const GrantKey> servers, HeldFiles& files, Clock& clock, const PeerLimits& limits = {});

    // While its user allows sharing: off, every request is 403 (L-19.4-3).
    void set_enabled(bool enabled) noexcept { enabled_ = enabled; }
    [[nodiscard]] bool enabled() const noexcept { return enabled_; }
    // While its user opened or joined a link between two devices (§ 19.8): its
    // addresses (169.254.0.0/16) are then among this console's networks, for
    // the requests that came over HTTPS (PeerRequest::tls) alone (L-19.8-1).
    // Off, as when made (L-19.8-3): every request from one is 403, and one
    // over plain HTTP is 403 either way.
    void set_links(bool links) noexcept { links_ = links; }
    [[nodiscard]] bool links() const noexcept { return links_; }
    // Takes permits too, which `holder` checks (§ 27.4), and gives its card to
    // whoever connects (§ 27.5); null, as when made: grants alone. It must
    // outlive this gate. Ask the user before (L-27.5-5), and call its follow()
    // every few seconds from another thread: else handle() may wait 10 seconds
    // for the server.
    void set_offline(OfflineHolder* holder) noexcept { offline_ = holder; }

    [[nodiscard]] PeerAnswer handle(const PeerRequest& request);
    // A download ended (served, or cut).
    void release() noexcept;
    [[nodiscard]] std::uint32_t active() const noexcept { return active_; }

  private:
    struct Visitor
    {
        std::array<char, 48> address {};
        std::size_t size    = 0;
        std::int64_t second = 0;
        std::uint32_t count = 0;
    };

    [[nodiscard]] bool too_fast(std::string_view address, std::int64_t now) noexcept;
    [[nodiscard]] PeerAnswer give(const PeerRequest& request, const Digest& sha256, std::uint64_t size);
    [[nodiscard]] PeerAnswer give_index(const PeerRequest& request, const Digest& sha256);
    [[nodiscard]] PeerAnswer give_card(std::string_view uid) const;
    [[nodiscard]] PeerAnswer on_permit(const PeerRequest& request, const Digest& sha256, bool index);

    std::span<const GrantKey> servers_;
    HeldFiles* files_;
    Clock* clock_;
    PeerLimits limits_;
    OfflineHolder* offline_ = nullptr;
    bool enabled_           = true;
    bool links_             = false;
    std::uint32_t active_   = 0;
    std::array<Visitor, 32> visitors_ {};
};

} // namespace lantern
