// One account's devices together (SPEC.md § 28): the group key, the sealed documents and the rules every app
// shares. The client's calls are in groups_client.cpp.
#include <lantern/groups.hpp>

#include <algorithm>
#include <charconv>

#include <lantern/encoding.hpp>
#include <lantern/hkdf.hpp>
#include <lantern/json.hpp>
#include <lantern/profiles.hpp>

namespace lantern
{

namespace
{

constexpr std::string_view info_group = "lantern-group-e2e-1 wrap "; // then the homebrew's id
constexpr std::size_t head_size       = 40; // the magic, the key id and the nonce
constexpr std::string_view hex        = "0123456789abcdef";

std::span<const std::uint8_t> octets(std::string_view text) noexcept
{
    return { reinterpret_cast<const std::uint8_t*>(text.data()), text.size() };
}

std::span<const std::uint8_t> octets(std::span<const std::byte> bytes) noexcept
{
    return { reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size() };
}

std::span<std::uint8_t> octets(std::span<std::byte> bytes) noexcept
{
    return { reinterpret_cast<std::uint8_t*>(bytes.data()), bytes.size() };
}

bool is_key_id(std::string_view text) noexcept
{
    return text.size() == 16
        && std::ranges::all_of(text, [](char c) { return hex.find(c) != std::string_view::npos; });
}

bool is_member(std::string_view text) noexcept
{
    return !text.empty() && text.size() <= 32
        && std::ranges::all_of(text,
            [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == '_' || c == '-'; });
}

KeyIdText key_id_text(std::span<const std::byte> bytes) noexcept
{
    KeyIdText out {};
    for (std::size_t i = 0; i < 8; ++i)
    {
        const auto byte = static_cast<std::uint8_t>(bytes[i]);
        out[2 * i]      = hex[byte >> 4U];
        out[2 * i + 1]  = hex[byte & 15U];
    }
    return out;
}

// The additional data: the head, then the homebrew, the device, the name and the turn, a line feed between
// them.
Vector<std::uint8_t> additional_data(std::span<const std::byte> head, std::string_view homebrew,
    std::string_view device_id, std::string_view name, std::uint64_t seq, const Allocator& allocator)
{
    Vector<std::uint8_t> out(allocator);
    const auto add
        = [&](std::span<const std::uint8_t> bytes) { out.insert(out.end(), bytes.begin(), bytes.end()); };
    add(octets(head));
    add(octets(homebrew));
    out.push_back('\n');
    add(octets(device_id));
    out.push_back('\n');
    add(octets(name));
    out.push_back('\n');
    std::array<char, 24> digits {};
    const auto end = std::to_chars(digits.data(), digits.data() + digits.size(), seq);
    add(octets(std::string_view(digits.data(), static_cast<std::size_t>(end.ptr - digits.data()))));
    return out;
}

} // namespace

bool is_group_name(std::string_view name) noexcept
{
    return !name.empty() && name.size() <= 32 && name.front() >= 'a' && name.front() <= 'z'
        && std::ranges::all_of(
            name, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == '_'; });
}

// The key.

Result<GroupKey> GroupKey::create(
    std::string_view homebrew, const SaveKeyBytes& key, std::string_view key_id) noexcept
{
    if (homebrew.size() > homebrew_limit || !is_homebrew_id(homebrew))
        return fail(Category::usage, "a group is named by its homebrew's id (SPEC.md 28)");
    if (!is_key_id(key_id))
        return fail(Category::usage, "a group key is 32 bytes and its key id 16 lower-case hex digits");
    GroupKey out;
    std::ranges::copy(homebrew, out.homebrew_.begin());
    out.homebrew_size_ = homebrew.size();
    out.key_           = key;
    std::ranges::copy(key_id, out.key_id_.begin());
    return out;
}

Result<GroupKey> GroupKey::from_save_key(const SaveKey& save_key, std::string_view homebrew) noexcept
{
    if (homebrew.size() > homebrew_limit || !is_homebrew_id(homebrew))
        return fail(Category::usage, "a group is named by its homebrew's id (SPEC.md 28)");
    std::array<std::uint8_t, info_group.size() + homebrew_limit> info {};
    std::ranges::copy(info_group, info.begin());
    std::ranges::copy(homebrew, info.begin() + info_group.size());
    SaveKeyBytes key {};
    static_cast<void>(
        hkdf_sha256({}, save_key.bytes(), std::span(info).first(info_group.size() + homebrew.size()), key));
    const KeyIdText id = key_id_text(std::as_bytes(std::span(save_key.id())));
    auto out           = create(homebrew, key, std::string_view(id.data(), id.size()));
    secure_wipe(key);
    return out;
}

GroupKey::GroupKey(GroupKey&& other) noexcept
    : homebrew_(other.homebrew_)
    , homebrew_size_(other.homebrew_size_)
    , key_(other.key_)
    , key_id_(other.key_id_)
{
    secure_wipe(other.key_);
}

GroupKey& GroupKey::operator=(GroupKey&& other) noexcept
{
    if (this != &other)
    {
        homebrew_      = other.homebrew_;
        homebrew_size_ = other.homebrew_size_;
        key_           = other.key_;
        key_id_        = other.key_id_;
        secure_wipe(other.key_);
    }
    return *this;
}

GroupKey::~GroupKey()
{
    secure_wipe(key_);
}

Result<SealedGroupDocument> GroupKey::seal(std::string_view device_id, std::string_view name,
    std::uint64_t seq, std::span<const std::byte> plaintext, RandomSource& random,
    const Allocator& allocator) const
{
    WrapNonce nonce {};
    if (auto filled = random.fill(nonce); !filled)
        return std::unexpected(filled.error());
    return seal(device_id, name, seq, plaintext, nonce, allocator);
}

Result<SealedGroupDocument> GroupKey::seal(std::string_view device_id, std::string_view name,
    std::uint64_t seq, std::span<const std::byte> plaintext, const WrapNonce& nonce,
    const Allocator& allocator) const
{
    if (!is_group_name(name))
        return fail(Category::usage, "not a document's name (SPEC.md 28)");
    if (seq < 1 || seq > group_seq_limit)
        return fail(Category::usage, "seq is 1 to 2^53-1 (SPEC.md 28)");
    if (plaintext.size() > group_sealed_limit - group_sealed_least)
        return fail(Category::limit, "a sealed document is 16384 bytes at most (SPEC.md 28)");
    SealedGroupDocument out(allocator);
    out.name.assign(name);
    out.seq = seq;
    out.sealed.resize(group_sealed_least + plaintext.size());
    const std::span<std::byte> all(out.sealed);
    std::ranges::copy(std::as_bytes(std::span(group_magic)), all.begin());
    for (std::size_t i = 0; i < 8; ++i)
    {
        const auto high = hex.find(key_id_[2 * i]);
        const auto low  = hex.find(key_id_[2 * i + 1]);
        all[8 + i]      = static_cast<std::byte>((high << 4U) | low);
    }
    std::ranges::copy(std::as_bytes(std::span(nonce)), all.begin() + 16);
    const auto aad = additional_data(all.first(head_size), homebrew(), device_id, name, seq, allocator);
    if (auto sealed
        = xchacha20poly1305_seal(key_, nonce, aad, octets(plaintext), octets(all.subspan(head_size)));
        !sealed)
        return std::unexpected(sealed.error());
    return out;
}

Result<Vector<std::byte>> GroupKey::open(std::string_view device_id, std::string_view name, std::uint64_t seq,
    std::span<const std::byte> sealed, const Allocator& allocator) const
{
    const auto id = group_key_id(sealed);
    if (!id || sealed.size() > group_sealed_limit)
        return fail(Category::integrity, "not a group's document (SPEC.md 28)");
    if (std::string_view(id->data(), id->size()) != key_id())
        return fail(Category::integrity, "a group's document sealed with another key (SPEC.md 28)");
    WrapNonce nonce {};
    std::ranges::copy(octets(sealed.subspan(16, 24)), nonce.begin());
    const auto aad = additional_data(sealed.first(head_size), homebrew(), device_id, name, seq, allocator);
    Vector<std::byte> out(sealed.size() - group_sealed_least, std::byte {}, allocator);
    if (!xchacha20poly1305_open(key_, nonce, aad, octets(sealed.subspan(head_size)), octets(std::span(out))))
        return fail(Category::integrity, "a group's document that does not open (SPEC.md 28)");
    return out;
}

Result<Vector<std::byte>> GroupKey::open_text(std::string_view device_id, std::string_view name,
    std::uint64_t seq, std::string_view sealed, const Allocator& allocator) const
{
    const auto size = base64_decoded_size(sealed);
    if (!size || *size > group_sealed_limit)
        return fail(Category::integrity, "not a group's document (SPEC.md 28)");
    Vector<std::byte> raw(*size, std::byte {}, allocator);
    if (!base64_decode(sealed, octets(std::span(raw))))
        return fail(Category::integrity, "not a group's document (SPEC.md 28)");
    return open(device_id, name, seq, raw, allocator);
}

std::optional<KeyIdText> group_key_id(std::span<const std::byte> sealed) noexcept
{
    if (sealed.size() < group_sealed_least
        || !std::ranges::equal(sealed.first(group_magic.size()), std::as_bytes(std::span(group_magic))))
        return std::nullopt;
    return key_id_text(sealed.subspan(8, 8));
}

// The plaintext.

Result<String> group_presence(std::string_view member, std::uint32_t every, const Allocator& allocator)
{
    if (!is_member(member) || every < 30 || every > 900)
        return fail(Category::usage, "member is 1 to 32 of [0-9a-z_-] and every is 30 to 900 (SPEC.md 28)");
    String out(allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(std::uint64_t { 1 });
    w.key("member");
    w.string(member);
    w.key("every");
    w.number(static_cast<std::uint64_t>(every));
    w.end_object();
    return out;
}

Result<String> group_document(
    std::string_view member, std::optional<std::string_view> doc, const Allocator& allocator)
{
    if (!is_member(member))
        return fail(Category::usage, "member is 1 to 32 of [0-9a-z_-] (SPEC.md 28)");
    String out(allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(std::uint64_t { 1 });
    w.key("member");
    w.string(member);
    w.key("doc");
    if (doc)
    {
        json::Limits limits;
        limits.max_string   = group_sealed_limit;
        limits.max_document = group_sealed_limit;
        const auto parsed   = json::parse(*doc, limits, allocator.resource());
        if (!parsed || !parsed->root().is_object())
            return fail(Category::usage, "a group's document is a JSON object (SPEC.md 28)");
        w.value(parsed->root());
    }
    else
    {
        w.null();
    }
    w.end_object();
    return out;
}

std::optional<GroupPlaintext> read_group_plaintext(
    std::string_view name, std::span<const std::byte> plaintext, const Allocator& allocator)
{
    json::Limits limits;
    limits.max_string   = group_sealed_limit;
    limits.max_document = group_sealed_limit;
    const std::string_view text(reinterpret_cast<const char*>(plaintext.data()), plaintext.size());
    const auto parsed = json::parse(text, limits, allocator.resource());
    if (!parsed || !parsed->root().is_object())
        return std::nullopt;
    const json::Value& root   = parsed->root();
    const json::Value* schema = root.find("schema");
    if (schema == nullptr || !schema->is_number() || schema->to_u64() != 1U)
        return std::nullopt;
    const json::Value* member = root.find("member");
    if (member == nullptr || !member->is_string() || !is_member(member->text()))
        return std::nullopt;
    GroupPlaintext out { String(member->text(), allocator), std::nullopt, std::nullopt };
    if (name == "presence")
    {
        const json::Value* every = root.find("every");
        const auto seconds       = every != nullptr && every->is_number() ? every->to_u64() : std::nullopt;
        if (!seconds || *seconds < 30 || *seconds > 900)
            return std::nullopt;
        out.every = static_cast<std::uint32_t>(*seconds);
        return out;
    }
    const json::Value* doc = root.find("doc");
    if (doc == nullptr || (!doc->is_object() && doc->kind() != json::Kind::null))
        return std::nullopt;
    if (doc->is_object())
    {
        String written(allocator);
        json::Writer w(written);
        w.value(*doc);
        out.doc.emplace(std::move(written));
    }
    return out;
}

// The rules.

std::uint64_t next_group_seq(std::optional<std::uint64_t> last, std::int64_t now) noexcept
{
    const std::uint64_t clock = now > 0 ? static_cast<std::uint64_t>(now) : 0;
    return std::max(clock, last.value_or(0) + 1);
}

bool group_takes(std::optional<std::uint64_t> highest, std::uint64_t seq) noexcept
{
    return !highest || seq > *highest;
}

bool group_member_away(std::uint32_t every, std::optional<std::uint64_t> quiet) noexcept
{
    return !quiet || *quiet >= std::max<std::uint64_t>(std::uint64_t { 3 } * every, 180);
}

Vector<std::string_view> group_to_resend(
    std::span<const GroupTurn> sent, std::span<const GroupTurn> listed, const Allocator& allocator)
{
    Vector<std::string_view> out(allocator);
    for (const GroupTurn& turn : sent)
    {
        if (!std::ranges::contains(listed, turn))
            out.push_back(turn.first);
    }
    return out;
}

GroupAnswer read_group_answer(std::optional<std::uint16_t> status, std::string_view code, bool took_part,
    std::optional<std::uint64_t> offered) noexcept
{
    if (offered == 0U || (status == 401 && code == "unauthorized")
        || (status == 403 && code == "account_frozen"))
        return GroupAnswer::withdrawn;
    if (status == 403 && code == "forbidden") // limits.groups_new, for a device that never took part
        return took_part ? GroupAnswer::withdrawn : GroupAnswer::ok;
    return status && *status >= 200 && *status < 300 ? GroupAnswer::ok : GroupAnswer::unreachable;
}

GroupAnswer read_group_answer(
    const Error& error, bool took_part, std::optional<std::uint64_t> offered) noexcept
{
    std::optional<std::uint16_t> status;
    if (error.status() != 0)
        status = error.status();
    return read_group_answer(status, code_name(error.code()), took_part, offered);
}

GroupMember judge_group_member(std::span<const std::string_view> confirmed,
    std::span<const GroupBinding> devices, std::string_view own, std::string_view member,
    std::string_view device_id) noexcept
{
    if (member == own)
        return GroupMember::ignore;
    if (!std::ranges::contains(confirmed, member))
        return GroupMember::ask;
    const auto bound = std::ranges::find(devices, member, &GroupBinding::first);
    return bound != devices.end() && bound->second != device_id ? GroupMember::changed : GroupMember::take;
}

std::optional<std::uint64_t> group_day_count(
    std::optional<std::uint64_t> taken, std::span<const std::optional<std::uint64_t>> told) noexcept
{
    for (const auto& one : told)
        taken = std::max(taken, one); // nothing is below every count
    return taken;
}

} // namespace lantern
