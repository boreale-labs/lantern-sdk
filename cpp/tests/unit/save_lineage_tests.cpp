// Saves between consoles (SPEC.md § 9.6): spec/vectors/save-lineage.json, byte for byte.
#include <doctest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <lantern/save_lineage.hpp>

#include "support.hpp"

using namespace lantern;
using lantern::test::spec_file;

namespace
{

std::uint8_t nibble(char c)
{
    return static_cast<std::uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10);
}

std::vector<std::uint8_t> unhex(std::string_view text)
{
    std::vector<std::uint8_t> out;
    for (std::size_t i = 0; i + 1 < text.size(); i += 2)
        out.push_back(static_cast<std::uint8_t>(nibble(text[i]) * 16 + nibble(text[i + 1])));
    return out;
}

template <std::size_t N> std::array<std::uint8_t, N> fixed(std::string_view text)
{
    const auto bytes = unhex(text);
    REQUIRE(bytes.size() == N);
    std::array<std::uint8_t, N> out {};
    std::ranges::copy(bytes, out.begin());
    return out;
}

const json::Value& member(const json::Value& value, std::string_view key)
{
    const json::Value* found = value.find(key);
    REQUIRE(found != nullptr);
    return *found;
}

std::string text_of(const json::Value& value, std::string_view key)
{
    return std::string(member(value, key).text());
}

// An entry of the vectors: what of it is given.
Save entry_of(const json::Value& given)
{
    Save out;
    const auto text = [&](std::string_view key, String& into)
    {
        if (const json::Value* found = given.find(key))
            into.assign(found->text());
    };
    text("save_id", out.save_id);
    text("platform", out.platform);
    text("title_id", out.title_id);
    if (const json::Value* sha256 = given.find("sha256"))
        out.sha256 = *digest_from_hex(sha256->text());
    if (const json::Value* parents = given.find("parents"))
    {
        out.parents.emplace();
        for (const json::Value& id : parents->items())
            out.parents->emplace_back(id.text());
    }
    return out;
}

class Ones final : public RandomSource
{
  public:
    Result<void> fill(std::span<std::uint8_t> out) override
    {
        std::ranges::fill(out, std::uint8_t { 1 });
        return {};
    }
};

} // namespace

TEST_CASE("vectors: save-lineage")
{
    const std::string text = spec_file("vectors/save-lineage.json");
    REQUIRE(!text.empty());
    json::Limits limits;
    limits.max_depth  = 32;
    const auto parsed = json::parse(text, limits);
    REQUIRE(parsed);
    const json::Value& root = parsed->root();
    const SaveKey key       = SaveKey::from_bytes(fixed<32>(member(root, "save_key").text()));

    for (const json::Value& contents : member(root, "contents").items())
    {
        std::vector<std::string> paths;
        std::vector<std::vector<std::uint8_t>> bytes;
        for (const json::Member& file : member(contents, "files").members())
        {
            paths.emplace_back(file.key);
            bytes.push_back(unhex(file.value.text()));
        }
        std::vector<SaveFile> files;
        for (std::size_t i = 0; i < paths.size(); ++i)
            files.push_back({ paths[i], bytes[i].size(), Sha256::of(std::as_bytes(std::span(bytes[i]))) });
        CHECK(save_content_sha256(files) == *digest_from_hex(member(contents, "content_sha256").text()));
    }

    const json::Value& sealed = member(root, "sealed");
    Save entry                = entry_of(member(sealed, "entry"));
    entry.sealed.assign(member(sealed, "sealed").text());
    const auto block = read_save_block(key, entry);
    REQUIRE(block);
    CHECK(block->person == "5f0c9a1e7b3d4c2a8e6f1b9d0a4c7e35");
    CHECK(block->name == "Lea");
    REQUIRE(block->content_sha256);
    REQUIRE(block->parents);
    CHECK(block->parents->size() == 1);
    // Sealed again from what was read: the same bytes
    const auto again = seal_save_block(key, entry.platform, entry.title_id, *block,
        fixed<32>(member(sealed, "file_key").text()), fixed<24>(member(sealed, "wrap_nonce").text()));
    REQUIRE(again);
    CHECK(*again == entry.sealed);

    for (const json::Value& refused : member(root, "refused").items())
    {
        CAPTURE(text_of(refused, "name"));
        Save other = entry_of(member(refused, "entry"));
        other.sealed.assign(member(refused, "sealed").text());
        CHECK_FALSE(read_save_block(key, other));
    }
    // Another key, another platform, an entry without its line or its block
    const SaveKey stranger = SaveKey::from_bytes({});
    CHECK_FALSE(read_save_block(stranger, entry));
    Save changed     = entry;
    changed.platform = "3ds";
    CHECK_FALSE(read_save_block(key, changed));
    changed = entry;
    changed.parents.reset();
    CHECK_FALSE(read_save_block(key, changed));
    changed        = entry;
    changed.sealed = "????";
    CHECK_FALSE(read_save_block(key, changed));
    changed.sealed.clear();
    CHECK_FALSE(read_save_block(key, changed));

    for (const json::Value& item : member(root, "cases").items())
    {
        CAPTURE(text_of(item, "name"));
        std::vector<Save> backups;
        for (const json::Value& backup : member(item, "backups").items())
            backups.push_back(entry_of(backup));
        std::optional<std::string_view> base;
        if (const json::Value& given = member(item, "base"); given.is_string())
            base = given.text();
        const SaveConclusion out = conclude_saves(backups, base);
        const std::string wanted = text_of(item, "concludes");
        CHECK(out.state
            == (wanted == "same"        ? SaveState::same
                    : wanted == "newer" ? SaveState::newer
                                        : SaveState::ask));
        std::vector<std::string> ids;
        for (const String& id : out.save_ids)
            ids.emplace_back(id);
        std::vector<std::string> expected;
        const json::Value& of = member(item, "of");
        if (of.is_string())
            expected.emplace_back(of.text());
        else
        {
            for (const json::Value& id : of.items())
                expected.emplace_back(id.text());
        }
        CHECK(ids == expected);
    }
}

// The copy a backup is (L-9.6-11 to L-9.6-13).
TEST_CASE("vectors: save-lineage copies")
{
    const std::string text = spec_file("vectors/save-lineage.json");
    const auto parsed      = json::parse(text);
    REQUIRE(parsed);
    const json::Value& root   = parsed->root();
    const SaveKey key         = SaveKey::from_bytes(fixed<32>(member(root, "save_key").text()));
    const json::Value& sealed = member(root, "sealed");
    Save entry                = entry_of(member(sealed, "entry"));
    REQUIRE(!member(root, "copies").items().empty());
    for (const json::Value& copy : member(root, "copies").items())
    {
        CAPTURE(text_of(copy, "name"));
        entry.sealed.assign(member(copy, "sealed").text());
        const auto block = read_save_block(key, entry);
        REQUIRE(block);
        CHECK(block->name == "Lea");
        const json::Value& id = member(copy, "copy");
        CHECK(std::string_view(block->copy) == (id.is_string() ? id.text() : std::string_view()));
        const json::Value& line = member(copy, "copy_parents");
        REQUIRE(block->copy_parents.has_value() == line.is_array());
        if (!line.is_array())
            continue;
        CHECK(block->copy_parents->size() == line.items().size());
        if (!block->copy.empty() && !block->copy_parents->empty())
        {
            const auto again = seal_save_block(key, entry.platform, entry.title_id, *block,
                fixed<32>(member(sealed, "file_key").text()), fixed<24>(member(sealed, "wrap_nonce").text()));
            REQUIRE(again);
            CHECK(*again == entry.sealed);
        }
    }

    SaveBlock block = *read_save_block(key, entry);
    block.copy_parents.emplace();
    for (char n = '0'; n <= '9'; ++n)
        block.copy_parents->emplace_back(std::string(32, n));
    const auto kept = [&](std::size_t name) -> std::optional<std::size_t>
    {
        block.name.assign(name, 'x');
        const auto again = seal_save_block(key, entry.platform, entry.title_id, block,
            fixed<32>(member(sealed, "file_key").text()), fixed<24>(member(sealed, "wrap_nonce").text()));
        REQUIRE(again);
        Save other = entry;
        other.sealed.assign(*again);
        const auto read = read_save_block(key, other);
        REQUIRE(read);
        CHECK(read->copy == block.copy);
        if (!read->copy_parents)
            return std::nullopt;
        for (std::size_t i = 0; i < read->copy_parents->size(); ++i)
            CHECK((*read->copy_parents)[i] == (*block.copy_parents)[i]);
        return read->copy_parents->size();
    };
    CHECK(kept(1) == 8U);
    const auto some = kept(600); // with a person and a content digest too
    REQUIRE(some);
    CHECK((*some > 0 && *some < 8));
    CHECK(!kept(700));
    block.name                 = "Lea";
    block.copy_parents->back() = "no";
    CHECK(!seal_save_block(key, entry.platform, entry.title_id, block,
        fixed<32>(member(sealed, "file_key").text()), fixed<24>(member(sealed, "wrap_nonce").text())));
    block.copy_parents.reset();
    block.copy.assign(32, 'A');
    CHECK(!seal_save_block(key, entry.platform, entry.title_id, block,
        fixed<32>(member(sealed, "file_key").text()), fixed<24>(member(sealed, "wrap_nonce").text())));
}

TEST_CASE("save lineage: a block has its bound, a person's identifier its form")
{
    const SaveKey key = SaveKey::from_bytes({});
    Ones random;
    SaveBlock block;
    block.name.assign(1000, 'x');
    const auto too_big = seal_save_block(key, "switch", "0100ABCD00010000", block, random);
    REQUIRE_FALSE(too_big);
    CHECK(too_big.error().category() == Category::limit);
    const auto id = new_person_id(random);
    REQUIRE(id);
    CHECK(std::ranges::all_of(*id, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }));
}
