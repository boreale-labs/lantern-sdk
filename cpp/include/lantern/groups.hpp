// One account's devices together (SPEC.md § 28): what a device seals for the others, and what it concludes
// from what it reads.
//
// A server is a letterbox that reads nothing. Each device seals its documents with the group key, made from
// the save key of § 9.4, sends what changed with Client::group_exchange(), and takes the others'. What to do
// with them is the app's: these are the rules that every app shares. Vectors: vectors/groups.json.
//
//     const auto key = GroupKey::from_save_key(save_key, "org.example.frostline");
//     const std::uint64_t seq = next_group_seq(last, now);
//     const auto text = group_presence(member, 60);
//     const auto sent = key->seal(device_id, "presence", seq, bytes_of(*text), random);
//     const auto answer = client.group_exchange(key->homebrew(), std::span(&*sent, 1), since);
//     // for each device but the first, each of its documents:
//     const auto plain = key->open_text(device.device_id, entry.name, entry.seq, entry.sealed);
//     // an error: drop it (L-28-18)
//
// A process that only exchanges, such as a background one, is given the group key and the key id alone
// (GroupKey::create), never the save key nor its phrase (L-28-15). Never send the group key anywhere
// (L-28-14). Nothing here uses the save key's code but from_save_key().
//
// The library keeps nothing: the highest `seq` taken of each member and name (L-28-22), the device under
// which a member was first taken (L-28-28) and the largest count of a period (L-28-31) are the app's to keep
// across restarts.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/device_key.hpp>
#include <lantern/encrypted_save.hpp>
#include <lantern/error.hpp>
#include <lantern/memory.hpp>

namespace lantern
{

inline constexpr std::string_view group_scheme = "lantern-group-e2e-1";
// The first bytes of a sealed document.
inline constexpr std::string_view group_magic = "LTNGRP01";
// The largest sealed document, and the smallest: the first bytes, the key id, the nonce and the tag.
inline constexpr std::size_t group_sealed_limit = 16384;
inline constexpr std::size_t group_sealed_least = 56;
// The most names a device keeps for one homebrew, and the most homebrews (L-28-10).
inline constexpr std::size_t group_names_limit     = 16;
inline constexpr std::size_t group_homebrews_limit = 8;
// Seconds between two exchanges while what is shared is in use, otherwise, and at the least (L-28-35,
// L-28-36).
inline constexpr std::uint32_t group_in_use_seconds  = 60;
inline constexpr std::uint32_t group_at_rest_seconds = 300;
inline constexpr std::uint32_t group_least_seconds   = 30;
// The largest `seq`.
inline constexpr std::uint64_t group_seq_limit = (std::uint64_t { 1 } << 53U) - 1;

// Whether `name` names a document of a group: [a-z][a-z0-9_]{0,31}.
[[nodiscard]] bool is_group_name(std::string_view name) noexcept;

// A document as it is sent: its name, its turn and its sealed bytes.
struct SealedGroupDocument
{
    using allocator_type = Allocator;

    String name;
    std::uint64_t seq = 0;
    Vector<std::byte> sealed;

    SealedGroupDocument()
        : SealedGroupDocument(allocator_type {})
    {
    }
    explicit SealedGroupDocument(const allocator_type& allocator)
        : name(allocator)
        , sealed(allocator)
    {
    }
    SealedGroupDocument(const SealedGroupDocument& other, const allocator_type& allocator)
        : name(other.name, allocator)
        , seq(other.seq)
        , sealed(other.sealed, allocator)
    {
    }
    SealedGroupDocument(SealedGroupDocument&& other, const allocator_type& allocator)
        : name(std::move(other.name), allocator)
        , seq(other.seq)
        , sealed(std::move(other.sealed), allocator)
    {
    }
    SealedGroupDocument(const SealedGroupDocument&)            = default;
    SealedGroupDocument(SealedGroupDocument&&)                 = default;
    SealedGroupDocument& operator=(const SealedGroupDocument&) = default;
    SealedGroupDocument& operator=(SealedGroupDocument&&)      = default;
    ~SealedGroupDocument()                                     = default;
};

// The key of one homebrew's group, and its key id (§ 9.4's). The key is wiped when its holder goes.
class GroupKey
{
  public:
    // What a process that only exchanges is given. Category::usage for a homebrew id of another form, or a
    // key id that is not 16 lower-case hex digits.
    [[nodiscard]] static Result<GroupKey> create(
        std::string_view homebrew, const SaveKeyBytes& key, std::string_view key_id) noexcept;
    // HKDF-SHA-256 of the save key, info `lantern-group-e2e-1 wrap <homebrew>`.
    [[nodiscard]] static Result<GroupKey> from_save_key(
        const SaveKey& save_key, std::string_view homebrew) noexcept;

    GroupKey(const GroupKey&) noexcept            = default;
    GroupKey& operator=(const GroupKey&) noexcept = default;
    GroupKey(GroupKey&& other) noexcept;
    GroupKey& operator=(GroupKey&& other) noexcept;
    ~GroupKey();

    [[nodiscard]] std::string_view homebrew() const noexcept { return { homebrew_.data(), homebrew_size_ }; }
    // The 32 bytes a process that only exchanges keeps (never sent anywhere).
    [[nodiscard]] const SaveKeyBytes& bytes() const noexcept { return key_; }
    [[nodiscard]] std::string_view key_id() const noexcept { return { key_id_.data(), key_id_.size() }; }

    // Seals `plaintext` as this device's document `name` of turn `seq`, with a new nonce from `random` each
    // time (L-28-16).
    [[nodiscard]] Result<SealedGroupDocument> seal(std::string_view device_id, std::string_view name,
        std::uint64_t seq, std::span<const std::byte> plaintext, RandomSource& random,
        const Allocator& allocator = {}) const;
    // The same with the nonce given: the test vectors' way.
    [[nodiscard]] Result<SealedGroupDocument> seal(std::string_view device_id, std::string_view name,
        std::uint64_t seq, std::span<const std::byte> plaintext, const WrapNonce& nonce,
        const Allocator& allocator = {}) const;
    // Its plaintext. Category::integrity for another key, another device, name, homebrew or turn, or a
    // changed byte: take nothing of it (L-28-18). group_key_id() says which key it needs (L-28-19).
    [[nodiscard]] Result<Vector<std::byte>> open(std::string_view device_id, std::string_view name,
        std::uint64_t seq, std::span<const std::byte> sealed, const Allocator& allocator = {}) const;
    // open() of the base64 that an answer gives.
    [[nodiscard]] Result<Vector<std::byte>> open_text(std::string_view device_id, std::string_view name,
        std::uint64_t seq, std::string_view sealed, const Allocator& allocator = {}) const;

  private:
    GroupKey() = default;

    static constexpr std::size_t homebrew_limit = 128;
    std::array<char, homebrew_limit> homebrew_ {};
    std::size_t homebrew_size_ = 0;
    SaveKeyBytes key_ {};
    KeyIdText key_id_ {};
};

// The key id of a sealed document, in clear; nothing for anything else.
[[nodiscard]] std::optional<KeyIdText> group_key_id(std::span<const std::byte> sealed) noexcept;

// What a document says once open.
struct GroupPlaintext
{
    String member; // the app's name for the device
    std::optional<std::uint32_t> every; // of the document `presence` alone: seconds to its next exchange
    std::optional<String> doc; // of any other: the app's document, in JSON; nothing once withdrawn
};

// The plaintext of the document `presence`, sent anew at each exchange (L-28-23). Category::usage unless
// `member` is 1 to 32 of [0-9a-z_-] and `every` 30 to 900.
[[nodiscard]] Result<String> group_presence(
    std::string_view member, std::uint32_t every, const Allocator& allocator = {});
// The plaintext of any other document; `doc` is a JSON object that carries its own `schema`, or nothing once
// the app withdraws it. Put no password, PIN, token or key in it (L-28-17).
[[nodiscard]] Result<String> group_document(
    std::string_view member, std::optional<std::string_view> doc, const Allocator& allocator = {});
// What an open document says; nothing, as absent and without an error, for a newer schema or another form
// (L-28-20). Read the `schema` of `doc` the same way: it is the app's.
[[nodiscard]] std::optional<GroupPlaintext> read_group_plaintext(
    std::string_view name, std::span<const std::byte> plaintext, const Allocator& allocator = {});

// The `seq` to send for a name: above every one sent before, and no less than the clock's Unix time
// (L-28-21). `last`: the highest sent, or the one the server says it keeps when higher.
[[nodiscard]] std::uint64_t next_group_seq(std::optional<std::uint64_t> last, std::int64_t now) noexcept;
// Whether a document of turn `seq` is taken, `highest` being the highest taken for its member and name
// (L-28-22).
[[nodiscard]] bool group_takes(std::optional<std::uint64_t> highest, std::uint64_t seq) noexcept;
// Whether a member is away (L-28-24). `quiet`: the seconds, by this device's own clock, since its `presence`
// last took a higher `seq` than an earlier exchange gave since this process started; nothing when it never
// did: what a first exchange gives says nothing.
[[nodiscard]] bool group_member_away(std::uint32_t every, std::optional<std::uint64_t> quiet) noexcept;

// A name and a turn: what was sent, or what an answer lists of this device.
using GroupTurn = std::pair<std::string_view, std::uint64_t>;

// The names to send again, with a higher `seq`: those an answer does not list at the `seq` last sent
// (L-28-40).
[[nodiscard]] Vector<std::string_view> group_to_resend(
    std::span<const GroupTurn> sent, std::span<const GroupTurn> listed, const Allocator& allocator = {});

// What an exchange's answer is to a client (L-28-33, L-28-34). Once withdrawn, stop applying what came by
// this channel alone, and say so.
enum class GroupAnswer : std::uint8_t
{
    ok,
    unreachable,
    withdrawn,
};

// `status`: nothing when the server was not reached; `code`: the problem's, empty for none; `took_part`:
// whether this device kept something there before; `offered`: `features.groups` of a handshake taken with
// that token, nothing when none was.
[[nodiscard]] GroupAnswer read_group_answer(std::optional<std::uint16_t> status, std::string_view code,
    bool took_part, std::optional<std::uint64_t> offered = std::nullopt) noexcept;
// The same from an error of Client::group_exchange().
[[nodiscard]] GroupAnswer read_group_answer(
    const Error& error, bool took_part, std::optional<std::uint64_t> offered = std::nullopt) noexcept;

// What to do with a member's document (L-28-26 to L-28-28).
enum class GroupMember : std::uint8_t
{
    take,
    ask, // ask its user to confirm the member, and apply nothing
    changed, // its device changed: take nothing until it is confirmed again
    ignore, // this device's own member
};

// A confirmed member, and the `device_id` it was first taken under.
using GroupBinding = std::pair<std::string_view, std::string_view>;

[[nodiscard]] GroupMember judge_group_member(std::span<const std::string_view> confirmed,
    std::span<const GroupBinding> devices, std::string_view own, std::string_view member,
    std::string_view device_id) noexcept;

// A count that only grows within a period, such as the minutes played in a day: the largest taken, over every
// channel, never their sum (L-28-30, L-28-31).
[[nodiscard]] std::optional<std::uint64_t> group_day_count(
    std::optional<std::uint64_t> taken, std::span<const std::optional<std::uint64_t>> told) noexcept;

} // namespace lantern
