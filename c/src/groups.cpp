// One account's devices together (§ 28): the C++ GroupKey and the rules every
// app shares (cpp/include/lantern/groups.hpp). The client's calls are in
// client.cpp, the server's store in group_store.cpp.
#include "callbacks.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/groups.hpp>
#include <lantern/hkdf.hpp>

using namespace lantern_c;

struct lantern_group_key
{
    lantern::GroupKey key;
    std::array<char, 129> homebrew {}; // NUL-terminated: an id is 128 bytes at most
};

struct lantern_group_plaintext
{
    lantern::GroupPlaintext said;
};

namespace
{

std::span<const std::byte> bytes_of(const std::uint8_t* data, std::size_t size) noexcept
{
    return std::as_bytes(std::span(data, size));
}

std::optional<std::uint64_t> maybe(const std::uint64_t* value) noexcept
{
    if (value == nullptr)
        return std::nullopt;
    return *value;
}

lantern_status give_group_key(lantern::Result<lantern::GroupKey>&& key, const lantern_allocator* allocator,
    lantern_group_key** out, lantern_error* error)
{
    if (!key)
        return fail(error, key.error());
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* held = box_new<lantern_group_key>(resource.get(), lantern_group_key { std::move(*key) });
    held->key.homebrew().copy(held->homebrew.data(), held->homebrew.size() - 1);
    *out = held;
    return ok(error);
}

lantern_status give_bytes(
    Resource* resource, std::span<const std::byte> bytes, lantern_string** out, lantern_error* error)
{
    *out = give_string(resource, std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    return ok(error);
}

// The sealing calls' checks, then `seal` with the resource of the answer.
template <class Seal>
lantern_status sealed_by(const lantern_group_key* key, const std::uint8_t* plaintext, std::size_t size,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error, Seal&& seal)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (key == nullptr || (plaintext == nullptr && size != 0))
        return usage(error, "a NULL argument");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    const auto sealed = std::forward<Seal>(seal)(lantern::Allocator(resource.get()));
    if (!sealed)
        return fail(error, sealed.error());
    return give_bytes(resource.get(), sealed->sealed, out, error);
}

lantern_status give_opened(lantern::Result<lantern::Vector<std::byte>> plain, Resource* resource,
    lantern_string** out, lantern_error* error)
{
    if (!plain)
        return fail(error, plain.error());
    const lantern_status status = give_bytes(resource, *plain, out, error);
    lantern::secure_wipe(std::span(reinterpret_cast<std::uint8_t*>(plain->data()), plain->size()));
    return status;
}

lantern_status give_text(lantern::Result<lantern::String>&& text_made, Resource* resource,
    lantern_string** out, lantern_error* error)
{
    if (!text_made)
        return fail(error, text_made.error());
    *out = give_string(resource, std::move(*text_made));
    return ok(error);
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_group_key_create(const char* homebrew, const std::uint8_t key[32],
    const char* key_id, const lantern_allocator* allocator, lantern_group_key** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (key == nullptr)
        return usage(error, "key is NULL");
    lantern::SaveKeyBytes bytes {};
    std::memcpy(bytes.data(), key, bytes.size());
    const lantern_status status = give_group_key(
        lantern::GroupKey::create(text(homebrew), bytes, text(key_id)), allocator, out, error);
    lantern::secure_wipe(bytes);
    return status;
}

LANTERN_API lantern_status lantern_group_key_from_save_key(const lantern_save_key* save_key,
    const char* homebrew, const lantern_allocator* allocator, lantern_group_key** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (save_key == nullptr)
        return usage(error, "save_key is NULL");
    return give_group_key(lantern::GroupKey::from_save_key(
                              *reinterpret_cast<const lantern::SaveKey*>(save_key), text(homebrew)),
        allocator, out, error);
}

LANTERN_API void lantern_group_key_free(lantern_group_key* key)
{
    unbox(key);
}

LANTERN_API void lantern_group_key_bytes(const lantern_group_key* key, std::uint8_t out[32])
{
    if (key != nullptr && out != nullptr)
        std::memcpy(out, key->key.bytes().data(), key->key.bytes().size());
}

LANTERN_API void lantern_group_key_id_text(const lantern_group_key* key, char out[17])
{
    if (out != nullptr)
        copy_text(key == nullptr ? std::string_view {} : key->key.key_id(), out, 17);
}

LANTERN_API lantern_str lantern_group_key_homebrew(const lantern_group_key* key)
{
    if (key == nullptr)
        return empty_str();
    return { key->homebrew.data(), key->key.homebrew().size() };
}

LANTERN_API lantern_status lantern_group_sealed_key_id(
    const std::uint8_t* sealed, std::size_t size, char out[17], lantern_error* error)
{
    if (sealed == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    const auto id = lantern::group_key_id(bytes_of(sealed, size));
    if (!id)
        return fail(error, lantern::Category::integrity, "not a group's document (SPEC.md 28)");
    copy_text(std::string_view(id->data(), id->size()), out, 17);
    return ok(error);
}

LANTERN_API bool lantern_is_group_name(const char* name)
{
    return lantern::is_group_name(text(name));
}

LANTERN_API lantern_status lantern_group_seal(const lantern_group_key* key, lantern_random* random,
    const char* device_id, const char* name, std::uint64_t seq, const std::uint8_t* plaintext,
    std::size_t size, const lantern_allocator* allocator, lantern_string** out, lantern_error* error)
{
    if (random == nullptr)
        return usage(error, "random is NULL");
    return sealed_by(key, plaintext, size, allocator, out, error, [&](const lantern::Allocator& memory) {
        return key->key.seal(text(device_id), text(name), seq, bytes_of(plaintext, size), *random, memory);
    });
}

LANTERN_API lantern_status lantern_group_seal_with(const lantern_group_key* key,
    const std::uint8_t wrap_nonce[24], const char* device_id, const char* name, std::uint64_t seq,
    const std::uint8_t* plaintext, std::size_t size, const lantern_allocator* allocator, lantern_string** out,
    lantern_error* error)
{
    if (wrap_nonce == nullptr)
        return usage(error, "wrap_nonce is NULL");
    lantern::WrapNonce nonce {};
    std::memcpy(nonce.data(), wrap_nonce, nonce.size());
    return sealed_by(key, plaintext, size, allocator, out, error, [&](const lantern::Allocator& memory) {
        return key->key.seal(text(device_id), text(name), seq, bytes_of(plaintext, size), nonce, memory);
    });
}

LANTERN_API lantern_status lantern_group_open(const lantern_group_key* key, const char* device_id,
    const char* name, std::uint64_t seq, const std::uint8_t* sealed, std::size_t size,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (key == nullptr || sealed == nullptr)
        return usage(error, "a NULL argument");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    return give_opened(key->key.open(text(device_id), text(name), seq, bytes_of(sealed, size),
                           lantern::Allocator(resource.get())),
        resource.get(), out, error);
}

LANTERN_API lantern_status lantern_group_open_text(const lantern_group_key* key, const char* device_id,
    const char* name, std::uint64_t seq, const char* sealed, const lantern_allocator* allocator,
    lantern_string** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (key == nullptr || sealed == nullptr)
        return usage(error, "a NULL argument");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    return give_opened(key->key.open_text(text(device_id), text(name), seq, text(sealed),
                           lantern::Allocator(resource.get())),
        resource.get(), out, error);
}

LANTERN_API lantern_status lantern_group_presence(const char* member, std::uint32_t every,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    return give_text(lantern::group_presence(text(member), every, lantern::Allocator(resource.get())),
        resource.get(), out, error);
}

LANTERN_API lantern_status lantern_group_document(const char* member, const char* doc,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    std::optional<std::string_view> said;
    if (doc != nullptr)
        said = text(doc);
    return give_text(lantern::group_document(text(member), said, lantern::Allocator(resource.get())),
        resource.get(), out, error);
}

LANTERN_API lantern_status lantern_read_group_plaintext(const char* name, const std::uint8_t* plaintext,
    std::size_t size, const lantern_allocator* allocator, lantern_group_plaintext** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (plaintext == nullptr && size != 0)
        return usage(error, "plaintext is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto said = lantern::read_group_plaintext(
        text(name), bytes_of(plaintext, size), lantern::Allocator(resource.get()));
    ok(error);
    if (!said)
        return LANTERN_ABSENT;
    *out = box_new<lantern_group_plaintext>(resource.get(), lantern_group_plaintext { std::move(*said) });
    return LANTERN_OK;
}

LANTERN_API lantern_str lantern_group_plaintext_member(const lantern_group_plaintext* plaintext)
{
    return plaintext == nullptr ? empty_str() : view(plaintext->said.member);
}

LANTERN_API bool lantern_group_plaintext_every(const lantern_group_plaintext* plaintext, std::uint32_t* out)
{
    if (plaintext == nullptr || out == nullptr || !plaintext->said.every)
        return false;
    *out = *plaintext->said.every;
    return true;
}

LANTERN_API lantern_str lantern_group_plaintext_doc(const lantern_group_plaintext* plaintext)
{
    return plaintext == nullptr || !plaintext->said.doc ? empty_str() : view(*plaintext->said.doc);
}

LANTERN_API void lantern_group_plaintext_free(lantern_group_plaintext* plaintext)
{
    unbox(plaintext);
}

LANTERN_API std::uint64_t lantern_next_group_seq(std::uint64_t last, std::int64_t now)
{
    return lantern::next_group_seq(last, now);
}

LANTERN_API bool lantern_group_takes(std::uint64_t highest, std::uint64_t seq)
{
    return lantern::group_takes(highest, seq);
}

LANTERN_API bool lantern_group_member_away(std::uint32_t every, const std::uint64_t* quiet)
{
    return lantern::group_member_away(every, maybe(quiet));
}

LANTERN_API lantern_status lantern_group_to_resend(const lantern_group_turn* sent, std::size_t sent_count,
    const lantern_group_turn* listed, std::size_t listed_count, lantern_str* names, std::size_t capacity,
    std::size_t* count, lantern_error* error)
{
    if (count == nullptr || (sent == nullptr && sent_count != 0) || (listed == nullptr && listed_count != 0))
        return usage(error, "a NULL argument");
    *count = 0;
    const lantern::Allocator memory(Resource::standard());
    lantern::Vector<lantern::GroupTurn> ours(memory);
    lantern::Vector<lantern::GroupTurn> theirs(memory);
    for (const lantern_group_turn& turn : std::span(sent, sent_count))
        ours.emplace_back(text(turn.name), turn.seq);
    for (const lantern_group_turn& turn : std::span(listed, listed_count))
        theirs.emplace_back(text(turn.name), turn.seq);
    const auto again = lantern::group_to_resend(ours, theirs, memory);
    *count           = again.size();
    if (again.size() > capacity || (names == nullptr && !again.empty()))
        return usage(error, "capacity is too small");
    // NULL only with nothing to give (above)
    if (names != nullptr)
    {
        std::size_t i = 0;
        for (const std::string_view name : again)
            names[i++] = { name.data(), name.size() }; // borrowed from `sent`
    }
    return ok(error);
}

LANTERN_API lantern_group_answer lantern_read_group_answer(
    std::uint16_t status, const char* code, bool took_part, const std::uint64_t* offered)
{
    std::optional<std::uint16_t> answered;
    if (status != 0)
        answered = status;
    return static_cast<lantern_group_answer>(
        lantern::read_group_answer(answered, text(code), took_part, maybe(offered)));
}

LANTERN_API lantern_group_answer lantern_group_answer_of(
    const lantern_error* failure, bool took_part, const std::uint64_t* offered)
{
    if (failure == nullptr)
        return lantern_read_group_answer(0, nullptr, took_part, offered);
    return lantern_read_group_answer(failure->http_status, failure->code_text, took_part, offered);
}

LANTERN_API lantern_group_member lantern_judge_group_member(const char* const* confirmed,
    std::size_t confirmed_count, const lantern_group_binding* devices, std::size_t device_count,
    const char* own, const char* member, const char* device_id)
{
    const lantern::Allocator memory(Resource::standard());
    lantern::Vector<std::string_view> known(memory);
    lantern::Vector<lantern::GroupBinding> bound(memory);
    if (confirmed != nullptr)
    {
        for (const char* one : std::span(confirmed, confirmed_count))
            known.push_back(text(one));
    }
    if (devices != nullptr)
    {
        for (const lantern_group_binding& one : std::span(devices, device_count))
            bound.emplace_back(text(one.member), text(one.device_id));
    }
    return static_cast<lantern_group_member>(
        lantern::judge_group_member(known, bound, text(own), text(member), text(device_id)));
}

LANTERN_API bool lantern_group_day_count(
    const std::uint64_t* taken, const std::uint64_t* const* told, std::size_t told_count, std::uint64_t* out)
{
    std::optional<std::uint64_t> most = maybe(taken);
    if (told != nullptr)
    {
        for (const std::uint64_t* one : std::span(told, told_count))
        {
            const std::array<std::optional<std::uint64_t>, 1> said { maybe(one) };
            most = lantern::group_day_count(most, said);
        }
    }
    if (!most || out == nullptr)
        return false;
    *out = *most;
    return true;
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
