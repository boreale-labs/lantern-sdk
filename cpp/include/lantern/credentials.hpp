// What a paired device keeps for a server (SPEC.md § 5): its token, the
// device key the token is bound to (§ 5.4), and the server key it pinned
// (§ 5.3), all for the server's `uid`.
//
// The library decides; the app stores, as with homebrew pins
// (pinning.hpp): CredentialStore is the app's, kept where its system
// protects secrets when it has such a place (a keychain, a keystore, the
// console's own save area otherwise). The token and the key's seed are
// secrets: the app never logs them, and sends them nowhere (L-5.4-4).
#pragma once

#include <optional>
#include <string_view>

#include <lantern/device_key.hpp>
#include <lantern/error.hpp>
#include <lantern/memory.hpp>
#include <lantern/sha256.hpp>

namespace lantern
{

struct Credentials
{
    using allocator_type = Allocator;

    String token; // the bearer token (§ 5.1)
    std::optional<KeySeed> key; // the device key, when the token is bound (§ 5.4)
    std::optional<Digest> spki; // the server key pinned at pairing (§ 5.3), when no CA vouches for it
    // The origin it was paired at ("https://shelf.example.org"), set by Client::poll_pairing: keep it with
    // the rest, it says which server the key may be sent to again (L-5.4-18). Empty for what was kept without
    // it.
    String origin;

    Credentials()
        : Credentials(allocator_type {})
    {
    }
    explicit Credentials(const allocator_type& allocator)
        : token(allocator)
        , origin(allocator)
    {
    }
};

// The device key made for a server, kept after its token is forgotten (§ 5.4 "Pairing again", L-5.8-8), so
// that pairing again does not lift a suspension (§ 5.11): the seed, a secret like the token, with what tells
// the server it was made for.
struct KeptKey
{
    using allocator_type = Allocator;

    String origin; // the origin it was paired at
    KeySeed seed {}; // DeviceKey::seed()
    std::optional<Digest> spki; // the server key pinned there

    KeptKey()
        : KeptKey(allocator_type {})
    {
    }
    explicit KeptKey(const allocator_type& allocator)
        : origin(allocator)
    {
    }

    // Whether this is the server the key was made for, reached at the same origin or with the key pinned
    // there (L-5.4-18). The `uid` is what it was found by.
    [[nodiscard]] bool serves(
        std::string_view server_origin, const std::optional<Digest>& server_spki) const noexcept;
};

class CredentialStore
{
  public:
    CredentialStore()                                  = default;
    CredentialStore(const CredentialStore&)            = default;
    CredentialStore(CredentialStore&&)                 = default;
    CredentialStore& operator=(const CredentialStore&) = default;
    CredentialStore& operator=(CredentialStore&&)      = default;
    virtual ~CredentialStore()                         = default;

    // What is kept for the server of `uid`, or nothing before it paired.
    [[nodiscard]] virtual Result<std::optional<Credentials>> load(std::string_view uid, Allocator allocator)
        = 0;
    // Replaces what is kept for `uid` (after a pairing, or a new pin).
    [[nodiscard]] virtual Result<void> store(std::string_view uid, const Credentials& credentials) = 0;
    // Forgets what load() gives for `uid`, its token above all (the token was revoked, the user signs out).
    // It leaves what keep_key() kept: only erasing the app's data erases that.
    [[nodiscard]] virtual Result<void> erase(std::string_view uid) = 0;

    // The two below let the device key outlive the token (L-5.4-17): a store that leaves them out loses the
    // key with erase(), and a new one is made at the next pairing.

    // What keep_key() kept for `uid`, or nothing.
    [[nodiscard]] virtual Result<std::optional<KeptKey>> kept_key(
        std::string_view /*uid*/, Allocator /*allocator*/)
    {
        return std::optional<KeptKey> {};
    }
    // Keeps `key` for `uid`, in place of any former one, apart from what erase() removes. Client::forget(),
    // Client::sign_out() and a pairing without a key call it before what holds the key goes.
    [[nodiscard]] virtual Result<void> keep_key(std::string_view /*uid*/, const KeptKey& /*key*/)
    {
        return {};
    }
};

} // namespace lantern
