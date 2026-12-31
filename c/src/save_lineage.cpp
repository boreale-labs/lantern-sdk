// Saves between consoles (§ 9.6): the C++ functions of save_lineage.hpp.
#include "internal.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <utility>

#include <lantern/save_lineage.hpp>

#include "callbacks.hpp"
#include "generated/documents.hpp"

using namespace lantern_c;

// A block read, with the C view of it: the strings are the block's own.
struct lantern_save_block
{
    lantern_save_block(Resource* r, lantern::SaveBlock&& read)
        : resource(r)
        , block(std::move(read))
        , parents(lantern::Allocator(r))
        , copy_parents(lantern::Allocator(r))
    {
        info.struct_size = sizeof(info);
        copy_digest(block.sha256, info.sha256);
        if (block.parents)
        {
            for (const lantern::String& id : *block.parents)
                parents.push_back(id.c_str());
            info.has_parents  = true;
            info.parents      = parents.data();
            info.parent_count = parents.size();
        }
        info.person = block.person.c_str();
        info.name   = block.name.c_str();
        if (block.content_sha256)
        {
            info.has_content_sha256 = true;
            copy_digest(*block.content_sha256, info.content_sha256);
        }
        info.copy = block.copy.c_str();
        if (block.copy_parents)
        {
            for (const lantern::String& id : *block.copy_parents)
                copy_parents.push_back(id.c_str());
            info.has_copy_parents  = true;
            info.copy_parents      = copy_parents.data();
            info.copy_parent_count = copy_parents.size();
        }
    }

    Resource* resource;
    lantern::SaveBlock block;
    lantern::Vector<const char*> parents;
    lantern::Vector<const char*> copy_parents;
    lantern_save_block_info info {};
};

namespace
{

const lantern::SaveKey& key_of(const lantern_save_key* key) noexcept
{
    return *reinterpret_cast<const lantern::SaveKey*>(key);
}

lantern_status seal(const lantern_save_key* key, lantern_random* random, const std::uint8_t* file_key,
    const std::uint8_t* wrap_nonce, const char* platform, const char* title_id,
    const lantern_save_block_info* given, char* out, lantern_error* error)
{
    if (key == nullptr || given == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    out[0]                              = '\0';
    const lantern_save_block_info block = copy_struct(given);
    if (block.has_parents && block.parent_count != 0 && block.parents == nullptr)
        return usage(error, "parents is NULL");
    if (block.has_copy_parents && block.copy_parent_count != 0 && block.copy_parents == nullptr)
        return usage(error, "copy_parents is NULL");
    const lantern::Allocator allocator(Resource::standard());
    lantern::SaveBlock made { allocator };
    made.sha256 = digest_of(block.sha256);
    if (block.has_parents)
    {
        made.parents.emplace(allocator);
        for (std::size_t i = 0; i < std::min<std::size_t>(block.parent_count, 9); ++i)
            made.parents->emplace_back(text(block.parents[i]));
    }
    made.person.assign(text(block.person));
    made.name.assign(text(block.name));
    if (block.has_content_sha256)
        made.content_sha256 = digest_of(block.content_sha256);
    made.copy.assign(text(block.copy));
    if (block.has_copy_parents)
    {
        // All are read: each must be of the form, the oldest too
        made.copy_parents.emplace(allocator);
        for (std::size_t i = 0; i < block.copy_parent_count; ++i)
            made.copy_parents->emplace_back(text(block.copy_parents[i]));
    }

    auto sealed = [&] {
        if (random != nullptr)
            return lantern::seal_save_block(
                key_of(key), text(platform), text(title_id), made, *random, allocator);
        lantern::FileKey given_key {};
        lantern::WrapNonce nonce {};
        std::copy_n(file_key, given_key.size(), given_key.begin());
        std::copy_n(wrap_nonce, nonce.size(), nonce.begin());
        return lantern::seal_save_block(
            key_of(key), text(platform), text(title_id), made, given_key, nonce, allocator);
    }();
    if (!sealed)
        return fail(error, sealed.error());
    *std::ranges::copy(*sealed, out).out = '\0';
    return ok(error);
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_seal_save_block(const lantern_save_key* key, lantern_random* random,
    const char* platform, const char* title_id, const lantern_save_block_info* block,
    char out[LANTERN_SAVE_SEALED_MAX + 1], lantern_error* error)
{
    if (random == nullptr)
        return usage(error, "random is NULL");
    return seal(key, random, nullptr, nullptr, platform, title_id, block, out, error);
}

LANTERN_API lantern_status lantern_seal_save_block_with(const lantern_save_key* key,
    const uint8_t file_key[32], const uint8_t wrap_nonce[24], const char* platform, const char* title_id,
    const lantern_save_block_info* block, char out[LANTERN_SAVE_SEALED_MAX + 1], lantern_error* error)
{
    if (file_key == nullptr || wrap_nonce == nullptr)
        return usage(error, "a NULL argument");
    return seal(key, nullptr, file_key, wrap_nonce, platform, title_id, block, out, error);
}

LANTERN_API lantern_status lantern_read_save_block(const lantern_save_key* key, const lantern_save* save,
    const lantern_allocator* allocator, lantern_save_block** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (key == nullptr || save == nullptr)
        return usage(error, "a NULL argument");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto read = lantern::read_save_block(key_of(key), *as(save), lantern::Allocator(resource.get()));
    if (!read)
    {
        static_cast<void>(ok(error));
        return LANTERN_ABSENT;
    }
    *out = box_new<lantern_save_block>(resource.get(), resource.get(), std::move(*read));
    return ok(error);
}

LANTERN_API const lantern_save_block_info* lantern_save_block_get(const lantern_save_block* block)
{
    return block == nullptr ? nullptr : &block->info;
}

LANTERN_API void lantern_save_block_free(lantern_save_block* block)
{
    if (block != nullptr)
        unbox(block);
}

LANTERN_API lantern_status lantern_new_person_id(lantern_random* random, char out[33], lantern_error* error)
{
    if (random == nullptr || out == nullptr)
        return usage(error, "a NULL argument");
    out[0]        = '\0';
    const auto id = lantern::new_person_id(*random);
    if (!id)
        return fail(error, id.error());
    *std::ranges::copy(*id, out).out = '\0';
    return ok(error);
}

LANTERN_API lantern_status lantern_save_content_sha256(
    const lantern_save_file* files, size_t count, uint8_t out[32], lantern_error* error)
{
    if (out == nullptr || (files == nullptr && count != 0))
        return usage(error, "a NULL argument");
    const lantern::Allocator allocator(Resource::standard());
    lantern::Vector<lantern::SaveFile> given(allocator);
    given.reserve(count);
    for (std::size_t i = 0; i < count; ++i)
    {
        if (files[i].path == nullptr)
            return usage(error, "a file without its path");
        given.push_back({ files[i].path, files[i].size, digest_of(files[i].sha256) });
    }
    copy_digest(lantern::save_content_sha256(given, allocator), out);
    return ok(error);
}

LANTERN_API lantern_status lantern_conclude_saves(const lantern_save* const* saves, size_t count,
    const char* base, lantern_save_state* state, lantern_str* ids, size_t capacity, size_t* id_count,
    lantern_error* error)
{
    if (state == nullptr || id_count == nullptr || (saves == nullptr && count != 0)
        || (ids == nullptr && capacity != 0))
        return usage(error, "a NULL argument");
    *state    = LANTERN_SAVE_ASK;
    *id_count = 0;
    const lantern::Allocator allocator(Resource::standard());
    lantern::Vector<lantern::Save> entries(allocator);
    entries.reserve(count);
    for (std::size_t i = 0; i < count; ++i)
    {
        if (saves[i] == nullptr)
            return usage(error, "a NULL backup");
        entries.emplace_back(*as(saves[i]));
    }
    const std::string_view given = text(base);
    const auto concluded         = lantern::conclude_saves(
        entries, given.empty() ? std::nullopt : std::optional<std::string_view>(given), allocator);
    *id_count = concluded.save_ids.size();
    if (concluded.save_ids.size() > capacity)
        return usage(error, "ids is too small");
    *state = static_cast<lantern_save_state>(concluded.state);
    // The ids handed out are the app's backups' own, not the copies'
    for (std::size_t i = 0; i < concluded.save_ids.size(); ++i)
    {
        for (std::size_t at = 0; at < count; ++at)
        {
            if (entries[at].save_id == concluded.save_ids[i])
            {
                ids[i] = view(as(saves[at])->save_id);
                break;
            }
        }
    }
    return ok(error);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
