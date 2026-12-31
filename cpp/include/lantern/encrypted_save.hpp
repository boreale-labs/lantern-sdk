// End-to-end encrypted save backups, scheme `lantern-save-e2e-1` (SPEC.md
// § 9.4): the server keeps bytes it cannot read, by a key only the user's
// devices hold.
//
// - SaveKey: the user's 32 random bytes, made once, carried to their other
//   devices as a recovery phrase (56 symbols of the pairing alphabet, a
//   24-bit check) or a QR code; its key id (HKDF-SHA-256, info
//   "lantern-save-e2e-1 key id") and wrapping key (info "… wrap"). It
//   never goes to a server (L-9.4-2): the app keeps it where its system
//   protects keys, as a device key, and shows the phrase only when asked.
// - A backup: an 88-byte header (`LTNE2E01`, the key id, the wrap's nonce,
//   the file key sealed by the wrapping key), then the archive in chunks of
//   65,536 bytes, each sealed by the file key with XChaCha20-Poly1305 (the
//   IETF construction: HChaCha20, then RFC 8439's ChaCha20-Poly1305, which
//   Monocypher's crypto_aead_lock is), its nonce 16 zero bytes, the chunk's
//   index on 7 bytes big-endian and 01 for the last chunk, 00 otherwise, the
//   header as additional data.
// - EncryptingSource gives the encrypted bytes of an archive the app reads
//   through an UploadSource, at any offset, one chunk in memory: the source
//   of a resumable upload (§ 9.3). From the header kept, the same bytes
//   come again, so an upload resumes without keeping the encrypted file.
// - DecryptingSink opens a backup as it downloads, one chunk in memory, and
//   hands each chunk on only once it opened; finish() says whether the
//   whole backup did (L-9.4-1). Until then, restore nothing.
//
// An app's own backup (§ 9.5), scheme `lantern-app-e2e-1`: what a homebrew
// holds of its user and no game's save does. The same construction under the
// same save key, key id and phrase, but for its first bytes (`LTNAPP01`) and a
// wrapping key of each homebrew's own (info "lantern-app-e2e-1 wrap " and its
// id): give the homebrew's id to the functions below. One made for a homebrew
// opens neither for another nor as a save's. Client::send_app_backup() and
// Client::open_app_backup() carry it.
//
//     auto header = make_save_header(key, random, "org.example.frostline");
//     auto sealed = EncryptingSource::create(key, *header, content, size, {}, "org.example.frostline");
//     client.send_app_backup("org.example.frostline", *sealed, sealed->size());
//
// Every secret (save key, wrapping key, file key, the buffers that held
// them) is wiped when its holder goes.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/client.hpp>
#include <lantern/device_key.hpp>
#include <lantern/download.hpp>
#include <lantern/error.hpp>
#include <lantern/memory.hpp>
#include <lantern/sha256.hpp>
#include <lantern/types.hpp>

namespace lantern
{

inline constexpr std::string_view save_scheme       = "lantern-save-e2e-1";
inline constexpr std::string_view app_backup_scheme = "lantern-app-e2e-1";
inline constexpr std::size_t save_chunk_size        = 65536;
inline constexpr std::size_t save_header_size       = 88;
inline constexpr std::size_t save_tag_size          = 16;
// The largest backup of an app that a server may take (§ 9.5), encrypted.
inline constexpr std::uint64_t max_app_backup_size = std::uint64_t { 64 } << 20U;

using SaveKeyBytes   = std::array<std::uint8_t, 32>;
using SaveHeader     = std::array<std::uint8_t, save_header_size>;
using FileKey        = std::array<std::uint8_t, 32>;
using WrapNonce      = std::array<std::uint8_t, 24>;
using KeyId          = std::array<std::uint8_t, 8>;
using KeyIdText      = std::array<char, 16>;
using RecoveryPhrase = std::array<char, 69>; // 14 groups of 4 symbols, 13 dashes
using KeyQrText      = std::array<char, 75>; // "LANTERN-SAVE-KEY-1:" and 56 symbols

// Whose backup it is: nothing for a game's save (§ 9.4), or the id of the
// homebrew whose own it is (§ 9.5). An empty or malformed id is an error
// (Category::usage), never taken for a save.
using BackupOwner = std::optional<std::string_view>;

class SaveKey
{
  public:
    // A new key, from the system's secure random source.
    [[nodiscard]] static Result<SaveKey> generate(RandomSource& random);
    // The key the app kept.
    [[nodiscard]] static SaveKey from_bytes(const SaveKeyBytes& bytes) noexcept;
    // A recovery phrase as the user typed it: case, spaces and dashes are
    // ignored. Refused (Category::refused) when its check does not match
    // (L-9.4-7), or when it is not 56 symbols of the pairing alphabet.
    [[nodiscard]] static Result<SaveKey> from_phrase(std::string_view phrase) noexcept;
    // A QR code's text, "LANTERN-SAVE-KEY-1:" and the 56 symbols.
    [[nodiscard]] static Result<SaveKey> from_qr(std::string_view text) noexcept;

    SaveKey(const SaveKey& other) noexcept;
    SaveKey& operator=(const SaveKey& other) noexcept;
    SaveKey(SaveKey&& other) noexcept;
    SaveKey& operator=(SaveKey&& other) noexcept;
    ~SaveKey();

    // The 32 bytes the app keeps (never sent anywhere).
    [[nodiscard]] const SaveKeyBytes& bytes() const noexcept { return key_; }
    [[nodiscard]] const KeyId& id() const noexcept { return id_; }
    // The key id as the protocol writes it, 16 lower-case hex digits.
    [[nodiscard]] KeyIdText id_text() const noexcept;
    // What wraps the file keys of the backups of saves.
    [[nodiscard]] const SaveKeyBytes& wrapping_key() const noexcept { return wrap_; }
    // What wraps those of the own backups of the homebrew of that id (§ 9.5),
    // into `out`, a secret the caller wipes (secure_wipe, hkdf.hpp).
    [[nodiscard]] Result<void> app_wrapping_key(std::string_view homebrew, SaveKeyBytes& out) const noexcept;
    // "96PA-S67D-…", to show only when the user asks (L-9.4-8).
    [[nodiscard]] RecoveryPhrase phrase() const noexcept;
    // The QR code's text, in its alphanumeric mode.
    [[nodiscard]] KeyQrText qr_text() const noexcept;

  private:
    SaveKey() = default;
    void derive() noexcept;
    void wipe() noexcept;

    SaveKeyBytes key_ {};
    SaveKeyBytes wrap_ {};
    KeyId id_ {};
};

// How many chunks an archive of `archive_size` bytes makes (1 at least),
// and the size of its encrypted backup: 88 + n + 16 × chunks.
[[nodiscard]] std::uint64_t save_chunk_count(std::uint64_t archive_size) noexcept;
[[nodiscard]] std::uint64_t encrypted_save_size(std::uint64_t archive_size) noexcept;

// A new backup's header: a new file key and wrap nonce from `random`, for
// each backup (L-9.4-3). The app keeps the header (it holds nothing in
// clear but the key id) to resume an upload.
[[nodiscard]] Result<SaveHeader> make_save_header(
    const SaveKey& key, RandomSource& random, BackupOwner homebrew = {});
// The same with the file key and nonce given: the test vectors' way.
[[nodiscard]] SaveHeader make_save_header(
    const SaveKey& key, const FileKey& file_key, const WrapNonce& nonce) noexcept;
[[nodiscard]] Result<SaveHeader> make_save_header(
    const SaveKey& key, const FileKey& file_key, const WrapNonce& nonce, std::string_view homebrew) noexcept;

// The key id a backup needs, from its first 16 bytes at least; an error
// for bytes that do not begin as an encrypted backup does.
[[nodiscard]] Result<KeyIdText> save_key_id(std::span<const std::byte> backup) noexcept;
// The same of an app's own backup (`LTNAPP01`, § 9.5).
[[nodiscard]] Result<KeyIdText> app_backup_key_id(std::span<const std::byte> backup) noexcept;

// A backup's file key, from its header: seals and opens its chunks.
class SaveCipher
{
  public:
    // Checks the header: `LTNE2E01` (`LTNAPP01` with a homebrew), the key's id
    // (another key's backup is Category::refused), and the file key, which must
    // open.
    [[nodiscard]] static Result<SaveCipher> open(
        const SaveKey& key, const SaveHeader& header, BackupOwner homebrew = {}) noexcept;

    SaveCipher(const SaveCipher& other) noexcept;
    SaveCipher& operator=(const SaveCipher& other) noexcept;
    SaveCipher(SaveCipher&& other) noexcept;
    SaveCipher& operator=(SaveCipher&& other) noexcept;
    ~SaveCipher();

    [[nodiscard]] const SaveHeader& header() const noexcept { return header_; }
    // Chunk `index`: `plain` (65,536 bytes, the last one fewer) into
    // `sealed`, plain.size() + 16 bytes.
    [[nodiscard]] Result<void> seal(std::uint64_t index, bool last, std::span<const std::byte> plain,
        std::span<std::byte> sealed) const noexcept;
    // The reverse; Category::integrity when it does not open.
    [[nodiscard]] Result<void> unseal(std::uint64_t index, bool last, std::span<const std::byte> sealed,
        std::span<std::byte> plain) const noexcept;

  private:
    friend class DecryptingSink;
    SaveCipher() = default;
    [[nodiscard]] static Result<SaveCipher> open(
        const KeyId& id, const SaveKeyBytes& wrap, bool app, const SaveHeader& header) noexcept;
    FileKey file_key_ {};
    SaveHeader header_ {};
};

// An archive's encrypted bytes, for an upload (Client::upload_resumable). The archive read through its
// UploadSource must stay the same, byte for byte, from the first read (the digest's pass) to the end of the
// upload (L-9.4-10): a snapshot, or a file nothing writes. The source keeps each chunk's tag from the first
// pass and refuses a chunk that seals to another (L-9.4-11).
class EncryptingSource final : public UploadSource
{
  public:
    // `archive`: the archive in clear, `archive_size` bytes. `homebrew`: the one `header` was made for.
    [[nodiscard]] static Result<EncryptingSource> create(const SaveKey& key, const SaveHeader& header,
        UploadSource& archive, std::uint64_t archive_size, Allocator allocator = {},
        BackupOwner homebrew = {});

    EncryptingSource(const EncryptingSource&)            = delete;
    EncryptingSource& operator=(const EncryptingSource&) = delete;
    EncryptingSource(EncryptingSource&& other) noexcept;
    EncryptingSource& operator=(EncryptingSource&&) = delete;
    ~EncryptingSource() override;

    // The encrypted backup's size.
    [[nodiscard]] std::uint64_t size() const noexcept { return encrypted_save_size(archive_size_); }
    // Its SHA-256: the whole archive read and encrypted once.
    [[nodiscard]] Result<Digest> digest();
    // A save's upload document for it: size, sha256, and `encryption` (the
    // scheme and the key id, in clear, § 9.4). An app's own backup has none.
    [[nodiscard]] Result<void> describe(UploadRequest& request);

    [[nodiscard]] Result<void> read(std::uint64_t offset, std::span<std::byte> out) override;

  private:
    EncryptingSource(
        SaveCipher cipher, UploadSource& archive, std::uint64_t archive_size, Allocator allocator);
    [[nodiscard]] Result<void> load(std::uint64_t index);

    SaveCipher cipher_;
    UploadSource* archive_;
    std::uint64_t archive_size_;
    Vector<std::byte> plain_;
    Vector<std::byte> sealed_;
    std::optional<std::uint64_t> loaded_;
    // Each chunk's tag from the first time it was sealed (16 bytes a chunk): a chunk's nonce is its index
    // alone, so the archive must not change between two passes (§ 9.4, L-9.4-10 and L-9.4-11). A chunk sealed
    // again from other bytes fails with Category::integrity; stop the upload and start another backup.
    Vector<std::byte> tags_;
    Vector<std::uint8_t> tagged_;
};

// Opens a backup as its bytes come.
class DecryptingSink final : public DownloadSink
{
  public:
    // `out` gets the archive, a chunk at a time, each once it opened.
    // `homebrew`: the one whose own backup it must be; a malformed id is
    // the first write's error.
    DecryptingSink(
        const SaveKey& key, DownloadSink& out, Allocator allocator = {}, BackupOwner homebrew = {});
    DecryptingSink(const DecryptingSink&)            = delete;
    DecryptingSink& operator=(const DecryptingSink&) = delete;
    DecryptingSink(DecryptingSink&&)                 = delete;
    DecryptingSink& operator=(DecryptingSink&&)      = delete;
    ~DecryptingSink() override;

    [[nodiscard]] Result<void> write(std::span<const std::byte> bytes) override;
    [[nodiscard]] Result<void> restart() override;
    // The end of the backup: its last chunk opens, marked last, and nothing
    // follows it. Only then is what `out` holds the archive.
    [[nodiscard]] Result<void> finish();
    // The archive's bytes handed on so far.
    [[nodiscard]] std::uint64_t archive_bytes() const noexcept { return archive_bytes_; }

  private:
    [[nodiscard]] Result<void> open_chunk(bool last);
    [[nodiscard]] Result<void> failed(const Error& error);

    // What opens a header, and no more of the save key
    KeyId id_;
    SaveKeyBytes wrap_ {};
    bool app_;
    std::optional<Error> unusable_; // a malformed homebrew id
    DownloadSink* out_;
    std::optional<SaveCipher> cipher_;
    SaveHeader header_ {};
    std::size_t header_size_ = 0;
    Vector<std::byte> sealed_;
    Vector<std::byte> plain_;
    std::uint64_t index_         = 0;
    std::uint64_t archive_bytes_ = 0;
    std::optional<Error> error_;
    bool finished_ = false;
};

// An app's backup opened in part (§ 9.5). Each chunk opens alone: of a backup of `size` bytes (its entry's),
// how many there are, and where chunk `index` (from 0) lies, as a Range asks for it. Category::refused for a
// size no backup has, usage for a chunk it has not.
[[nodiscard]] Result<std::uint64_t> app_backup_chunk_count(std::uint64_t size) noexcept;
[[nodiscard]] Result<ByteRange> app_backup_chunk_range(std::uint64_t size, std::uint64_t index) noexcept;

// What opens those chunks: made of the backup's header, its entry's `size` and its last chunk, which must
// open as the one marked last, so that a backup cut short, or longer than it was, is refused like a whole one
// (L-9.5-24). Once a chunk did not open, nothing more is given: restore nothing of the backup. A part is
// restored only once it is known to be whole, by a digest read from inside the backup (L-9.5-25): that is the
// app's format.
class AppBackupChunks
{
  public:
    // `header`: the backup's first 88 bytes (more is ignored); `last`: its last chunk, sealed.
    [[nodiscard]] static Result<AppBackupChunks> open(const SaveKey& key, std::span<const std::byte> header,
        std::uint64_t size, std::span<const std::byte> last, std::string_view homebrew,
        Allocator allocator = {});

    AppBackupChunks(const AppBackupChunks&)            = delete;
    AppBackupChunks& operator=(const AppBackupChunks&) = delete;
    AppBackupChunks(AppBackupChunks&&)                 = default;
    AppBackupChunks& operator=(AppBackupChunks&&)      = delete;
    ~AppBackupChunks();

    [[nodiscard]] std::uint64_t size() const noexcept { return size_; }
    [[nodiscard]] std::uint64_t chunk_count() const noexcept { return count_; }
    // The bytes the backup holds, decrypted.
    [[nodiscard]] std::uint64_t content_size() const noexcept
    {
        return size_ - save_header_size - count_ * save_tag_size;
    }
    // The last chunk, opened.
    [[nodiscard]] std::span<const std::byte> last() const noexcept { return last_; }
    [[nodiscard]] bool refused() const noexcept { return refused_; }
    // Chunk `index` into `plain`, which holds what it opens to (save_chunk_size bytes hold any); how many
    // bytes that is. Category::integrity when it is not of its size or does not open, and from then on.
    [[nodiscard]] Result<std::size_t> open_chunk(
        std::uint64_t index, std::span<const std::byte> sealed, std::span<std::byte> plain) noexcept;

  private:
    AppBackupChunks(SaveCipher cipher, std::uint64_t size, std::uint64_t count, const Allocator& allocator);

    SaveCipher cipher_;
    std::uint64_t size_;
    std::uint64_t count_;
    Vector<std::byte> last_;
    bool refused_ = false;
};

// What Client::app_backup_reader() gives: random access to what a backup holds, fetched and opened chunk by
// chunk. Only the chunks a read needs are fetched, contiguous ones in one Range request, each opened as it
// comes; those opened are kept, from the client's allocator, until the reader goes. Restore a part only once
// its digest, read from inside the backup, matches what was read (L-9.5-25).
class AppBackupReader
{
  public:
    AppBackupReader(const AppBackupReader&)            = delete;
    AppBackupReader& operator=(const AppBackupReader&) = delete;
    AppBackupReader(AppBackupReader&&)                 = default;
    AppBackupReader& operator=(AppBackupReader&&)      = delete;
    ~AppBackupReader();

    // The bytes the backup holds.
    [[nodiscard]] std::uint64_t size() const noexcept { return chunks_.content_size(); }
    // What the backup holds from `offset` on, into `out`; how many bytes, fewer than out.size() at the end
    // alone. On an error `out` is left as it was; once a chunk did not open (Category::integrity) every read
    // fails, and nothing of the backup is to be restored.
    [[nodiscard]] Result<std::size_t> read(std::uint64_t offset, std::span<std::byte> out);

  private:
    friend class Client;
    AppBackupReader(Client& client, String url, const Digest& sha256, AppBackupChunks chunks);
    [[nodiscard]] bool opened(std::uint64_t index) const noexcept;

    Client* client_;
    String url_;
    Digest sha256_;
    AppBackupChunks chunks_;
    Vector<Vector<std::byte>> opened_; // by index; empty until opened (the last one is chunks_.last())
};

// The primitives, for the test vectors (vectors/encrypted-saves.json):
// HChaCha20, and XChaCha20-Poly1305 as draft-irtf-cfrg-xchacha-03 builds it
// (`sealed` is the ciphertext, then the 16-byte tag).
[[nodiscard]] std::array<std::uint8_t, 32> hchacha20(
    const std::array<std::uint8_t, 32>& key, const std::array<std::uint8_t, 16>& nonce) noexcept;
[[nodiscard]] Result<void> xchacha20poly1305_seal(const std::array<std::uint8_t, 32>& key,
    const WrapNonce& nonce, std::span<const std::uint8_t> aad, std::span<const std::uint8_t> plain,
    std::span<std::uint8_t> sealed) noexcept;
[[nodiscard]] Result<void> xchacha20poly1305_open(const std::array<std::uint8_t, 32>& key,
    const WrapNonce& nonce, std::span<const std::uint8_t> aad, std::span<const std::uint8_t> sealed,
    std::span<std::uint8_t> plain) noexcept;

// A whole backup in memory, both ways: for small ones and the tests.
[[nodiscard]] Result<void> encrypt_save(const SaveKey& key, const SaveHeader& header,
    std::span<const std::byte> archive, Vector<std::byte>& out, BackupOwner homebrew = {});
[[nodiscard]] Result<void> decrypt_save(const SaveKey& key, std::span<const std::byte> backup,
    DownloadSink& out, Allocator allocator = {}, BackupOwner homebrew = {});

} // namespace lantern
