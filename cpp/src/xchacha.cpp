// XChaCha20-Poly1305 (SPEC.md § 9.4), apart from the backups: what seals a group's documents (§ 28) takes
// this and nothing of them.
#include <lantern/encrypted_save.hpp>

#include <array>
#include <cstdint>
#include <span>

#include <lantern/hkdf.hpp>

extern "C"
{
#include "monocypher.h"
}

namespace lantern
{

std::array<std::uint8_t, 32> hchacha20(
    const std::array<std::uint8_t, 32>& key, const std::array<std::uint8_t, 16>& nonce) noexcept
{
    std::array<std::uint8_t, 32> out {};
    crypto_chacha20_h(out.data(), key.data(), nonce.data());
    return out;
}

Result<void> xchacha20poly1305_seal(const std::array<std::uint8_t, 32>& key, const WrapNonce& nonce,
    std::span<const std::uint8_t> aad, std::span<const std::uint8_t> plain,
    std::span<std::uint8_t> sealed) noexcept
{
    if (sealed.size() != plain.size() + save_tag_size)
        return fail(Category::usage, "a sealed text is the plain text and 16 bytes");
    crypto_aead_lock(sealed.data(), sealed.data() + plain.size(), key.data(), nonce.data(), aad.data(),
        aad.size(), plain.data(), plain.size());
    return {};
}

Result<void> xchacha20poly1305_open(const std::array<std::uint8_t, 32>& key, const WrapNonce& nonce,
    std::span<const std::uint8_t> aad, std::span<const std::uint8_t> sealed,
    std::span<std::uint8_t> plain) noexcept
{
    if (sealed.size() < save_tag_size || plain.size() != sealed.size() - save_tag_size)
        return fail(Category::usage, "a plain text is the sealed text but its 16 bytes");
    if (crypto_aead_unlock(plain.data(), sealed.data() + plain.size(), key.data(), nonce.data(), aad.data(),
            aad.size(), sealed.data(), plain.size())
        != 0)
    {
        secure_wipe(plain);
        return fail(Category::integrity, "a sealed text that does not open");
    }
    return {};
}

} // namespace lantern
