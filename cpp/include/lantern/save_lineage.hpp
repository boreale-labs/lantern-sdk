// Saves between consoles (SPEC.md § 9.6): what a client says of a backup,
// sealed so that the server cannot read it, and what it concludes of the
// backups it lists. The server keeps a backup's `parents` and `sealed`
// (SaveInfo, client.hpp, and UploadRequest) and compares nothing.
//
// - seal_save_block(): the block of scheme `lantern-save-seal-1`, in Base64,
//   under the save key of encrypted_save.hpp, a new file key and nonce each
//   time (L-9.4-3). Its `sha256` and `parents` are those the backup is sent
//   with.
// - read_save_block(): what a listed entry's block says, or nothing.
// - save_content_sha256(): what a save holds, whatever its zip.
// - conclude_saves(): whether there is a newer save, or a choice to show.
//
//     auto block = SaveBlock {};
//     block.sha256 = encrypted_digest;          // of the bytes sent
//     block.parents.emplace({ String(base_id) });
//     block.person = String(person.data(), person.size());
//     block.content_sha256 = save_content_sha256(files);
//     auto sealed = seal_save_block(key, "switch", title_id, block, random);
//
// A client writes a backup into a console only when its user asks
// (L-9.6-8). The backup sent after a choice names every head shown in
// `parents`, 8 at most, the newest first (L-9.6-10).
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/device_key.hpp>
#include <lantern/encrypted_save.hpp>
#include <lantern/error.hpp>
#include <lantern/memory.hpp>
#include <lantern/sha256.hpp>
#include <lantern/types.hpp>

namespace lantern
{

inline constexpr std::string_view save_seal_scheme = "lantern-save-seal-1";
// The block's JSON, in bytes, at most.
inline constexpr std::size_t max_save_block = 1024;

// A person's identifier: 32 lower-case hex digits.
using PersonId = std::array<char, 32>;

// A copy's identifier and each of `copy_parents`: 32 lower-case hex digits.
// A block names max_copy_parents of them at most.
inline constexpr std::size_t max_copy_parents = 8;

// What a sealed block says. `person` (for a save of kind `account`), `name`
// and `copy` are empty when absent.
//
// `copy` names the copy the backup is, drawn at random when the copy is made
// and kept for it wherever it goes (L-9.6-11); `copy_parents` the copies it
// was made from, the newest first. After a copy is written into a console, the
// next one made of that save names it (L-9.6-14). Sealing keeps the 8 newest
// and drops the oldest, then the field, rather than pass max_save_block bytes
// (L-9.6-12).
struct SaveBlock
{
    using allocator_type = Allocator;

    Digest sha256 {}; // of the backup's bytes as sent
    std::optional<Vector<String>> parents; // the entry's
    String person;
    String name;
    std::optional<Digest> content_sha256;
    String copy;
    std::optional<Vector<String>> copy_parents;

    SaveBlock()
        : SaveBlock(allocator_type {})
    {
    }
    explicit SaveBlock(const allocator_type& allocator)
        : person(allocator)
        , name(allocator)
        , copy(allocator)
    {
    }
};

// The block sealed for a backup of that platform and title, in Base64: what
// goes in `sealed`. Category::limit for a block above max_save_block bytes,
// Category::usage for more than 8 parents, a `copy` or `copy_parents` not of
// 32 lower-case hex digits, or a platform or title id out of form.
[[nodiscard]] Result<String> seal_save_block(const SaveKey& key, std::string_view platform,
    std::string_view title_id, const SaveBlock& block, RandomSource& random, const Allocator& allocator = {});
// The same with the file key and nonce given: the test vectors' way.
[[nodiscard]] Result<String> seal_save_block(const SaveKey& key, std::string_view platform,
    std::string_view title_id, const SaveBlock& block, const FileKey& file_key, const WrapNonce& nonce,
    const Allocator& allocator = {});

// What the block of a listed entry says; nothing when the entry has none, or
// a reader ignores it (L-9.6-7): it does not open with this key for the
// entry's platform and title, its schema is not 1, its `sha256` or `parents`
// are not the entry's, or it is malformed. Never an error: a listing goes on.
[[nodiscard]] std::optional<SaveBlock> read_save_block(
    const SaveKey& key, const Save& entry, const Allocator& allocator = {});

// A new person's identifier, from the system's secure random source, never
// from an account or a device (L-9.6-6).
[[nodiscard]] Result<PersonId> new_person_id(RandomSource& random);

// A file of a save: its path from the save's root, names joined by '/', its
// size and SHA-256. The path is a view: it outlives the call.
struct SaveFile
{
    std::string_view path;
    std::uint64_t size = 0;
    Digest sha256 {};
};

// The `content_sha256` of a save of those files, given in any order
// (SPEC.md § 9.6). Folders are not listed.
[[nodiscard]] Digest save_content_sha256(std::span<const SaveFile> files, const Allocator& allocator = {});

enum class SaveState : std::uint8_t
{
    same, // nothing newer than the base
    newer, // one head, made from the base: it may be offered
    ask, // show each choice and let the user pick (L-9.6-9)
};

// `save_ids`: the base (same), the newer backup (newer), or the heads, newest
// first (ask).
struct SaveConclusion
{
    SaveState state = SaveState::ask;
    Vector<String> save_ids;
};

// What a client concludes of the backups of one person, `kind` and `slot` of
// a title, newest first as a server lists them, given the `save_id` of the
// console's save's base, if it has one. A backup without `parents` is a head
// too, unless another names it.
[[nodiscard]] SaveConclusion conclude_saves(
    std::span<const Save> entries, std::optional<std::string_view> base, const Allocator& allocator = {});

} // namespace lantern
