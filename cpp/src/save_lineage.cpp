// Saves between consoles (save_lineage.hpp, SPEC.md § 9.6). The sealed block
// is § 9.4's construction, one chunk, under its own magic and a wrapping key
// of the platform's title.
#include <lantern/save_lineage.hpp>

#include <algorithm>
#include <charconv>

#include <lantern/encoding.hpp>
#include <lantern/hkdf.hpp>
#include <lantern/json.hpp>

namespace lantern
{

namespace
{

constexpr std::string_view seal_magic = "LTNSEAL1";
constexpr std::string_view seal_info  = "lantern-save-seal-1 wrap ";
constexpr std::size_t max_platform    = 32;
constexpr std::size_t max_title_id    = 128;
constexpr std::size_t max_sealed_data = save_header_size + max_save_block + save_tag_size;
constexpr std::size_t max_sealed_text = (max_sealed_data + 2) / 3 * 4; // 1,536

// The only chunk's nonce: index 0, marked last.
constexpr WrapNonce last_nonce = []
{
    WrapNonce nonce {};
    nonce.back() = 1;
    return nonce;
}();

bool seal_wrapping_key(
    const SaveKey& key, std::string_view platform, std::string_view title_id, SaveKeyBytes& out) noexcept
{
    if (platform.empty() || platform.size() > max_platform || title_id.empty()
        || title_id.size() > max_title_id)
        return false;
    std::array<std::uint8_t, seal_info.size() + max_platform + 1 + max_title_id> info {};
    std::size_t size = 0;
    const auto add   = [&](std::string_view text)
    {
        std::ranges::copy(text, info.data() + size);
        size += text.size();
    };
    add(seal_info);
    add(platform);
    add(" ");
    add(title_id);
    return hkdf_sha256({}, key.bytes(), std::span(info).first(size), out);
}

bool is_copy_id(std::string_view text) noexcept
{
    return text.size() == 32
        && std::ranges::all_of(text, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

// The block's JSON, with the `kept` newest of `copy_parents`, or none of the
// field.
void write_block(String& out, const SaveBlock& block, std::optional<std::size_t> kept)
{
    const auto digest = [](json::Writer& w, const Digest& value)
    {
        const auto hex = to_hex(value);
        w.string(std::string_view(hex.data(), hex.size()));
    };
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(std::uint64_t { 1 });
    w.key("sha256");
    digest(w, block.sha256);
    if (block.parents)
    {
        w.key("parents");
        w.begin_array();
        for (const String& id : *block.parents)
            w.string(id);
        w.end_array();
    }
    if (!block.person.empty())
    {
        w.key("person");
        w.string(block.person);
    }
    if (!block.name.empty())
    {
        w.key("name");
        w.string(block.name);
    }
    if (block.content_sha256)
    {
        w.key("content_sha256");
        digest(w, *block.content_sha256);
    }
    if (!block.copy.empty())
    {
        w.key("copy");
        w.string(block.copy);
    }
    if (kept && block.copy_parents)
    {
        w.key("copy_parents");
        w.begin_array();
        for (std::size_t i = 0; i < *kept; ++i)
            w.string((*block.copy_parents)[i]);
        w.end_array();
    }
    w.end_object();
}

// The block's JSON as the entry's reader takes it (L-9.6-7).
std::optional<SaveBlock> parse_block(std::string_view text, const Save& entry, const Allocator& allocator)
{
    const auto document = json::parse(text, {}, allocator.resource());
    if (!document || !document->root().is_object())
        return std::nullopt;
    const json::Value& root   = document->root();
    const json::Value* schema = root.find("schema");
    if (schema == nullptr || !schema->is_number() || schema->to_u64() != std::uint64_t { 1 })
        return std::nullopt;

    SaveBlock block { allocator };
    const json::Value* sha256 = root.find("sha256");
    if (sha256 == nullptr || !sha256->is_string())
        return std::nullopt;
    const auto digest = digest_from_hex(sha256->text());
    if (!digest || *digest != entry.sha256)
        return std::nullopt;
    block.sha256 = *digest;

    const json::Value* parents = root.find("parents");
    if (entry.parents)
    {
        if (parents == nullptr || !parents->is_array()
            || !std::ranges::equal(parents->items(), *entry.parents,
                [](const json::Value& a, const String& b) { return a.is_string() && a.text() == b; }))
            return std::nullopt;
        block.parents.emplace(*entry.parents, allocator);
    }
    else if (parents != nullptr)
        return std::nullopt;

    const auto text_of = [&](std::string_view name, String& into)
    {
        const json::Value* value = root.find(name);
        if (value == nullptr)
            return true;
        if (!value->is_string())
            return false;
        into.assign(value->text());
        return true;
    };
    if (!text_of("person", block.person) || !text_of("name", block.name))
        return std::nullopt;
    if (const json::Value* content = root.find("content_sha256"))
    {
        if (!content->is_string())
            return std::nullopt;
        block.content_sha256 = digest_from_hex(content->text());
        if (!block.content_sha256)
            return std::nullopt;
    }
    // A field of another form is absent, the rest of the block read (L-9.6-13)
    const auto copy_id = [](const json::Value& v) { return v.is_string() && is_copy_id(v.text()); };
    if (const json::Value* copy = root.find("copy"); copy != nullptr && copy_id(*copy))
        block.copy.assign(copy->text());
    if (const json::Value* line = root.find("copy_parents"); line != nullptr && line->is_array()
        && line->items().size() <= max_copy_parents && std::ranges::all_of(line->items(), copy_id))
    {
        block.copy_parents.emplace(allocator);
        for (const json::Value& id : line->items())
            block.copy_parents->emplace_back(id.text());
    }
    return block;
}

} // namespace

Result<String> seal_save_block(const SaveKey& key, std::string_view platform, std::string_view title_id,
    const SaveBlock& block, const FileKey& file_key, const WrapNonce& nonce, const Allocator& allocator)
{
    if (block.parents && block.parents->size() > 8)
        return fail(Category::usage, "parents are 8 save_ids at most (SPEC.md 9.6)");
    if (!block.copy.empty() && !is_copy_id(block.copy))
        return fail(Category::usage, "a copy is 32 lower-case hex digits (SPEC.md 9.6)");
    std::optional<std::size_t> kept;
    if (block.copy_parents)
    {
        if (!std::ranges::all_of(*block.copy_parents, [](const String& id) { return is_copy_id(id); }))
            return fail(Category::usage, "copy_parents are 32 lower-case hex digits each (SPEC.md 9.6)");
        kept = std::min(block.copy_parents->size(), max_copy_parents);
    }
    String plain(allocator);
    write_block(plain, block, kept);
    // The oldest go first, then the field (L-9.6-12)
    while (plain.size() > max_save_block && kept)
    {
        if (*kept > 1)
            --*kept;
        else
            kept.reset();
        plain.clear();
        write_block(plain, block, kept);
    }
    if (plain.size() > max_save_block)
        return fail(Category::limit, "a sealed block holds 1,024 bytes at most (SPEC.md 9.6)");

    SaveKeyBytes wrap {};
    if (!seal_wrapping_key(key, platform, title_id, wrap))
        return fail(Category::usage, "a sealed block is of a platform's title (SPEC.md 9.6)");
    std::array<std::uint8_t, max_sealed_data> data {};
    const std::size_t size = save_header_size + plain.size() + save_tag_size;
    std::ranges::copy(seal_magic, data.begin());
    std::ranges::copy(key.id(), data.data() + seal_magic.size());
    std::ranges::copy(nonce, data.data() + seal_magic.size() + key.id().size());
    const std::span all(data);
    auto sealed = xchacha20poly1305_seal(wrap, nonce, all.first(16), file_key, all.subspan(40, 48));
    secure_wipe(wrap);
    if (sealed)
        sealed = xchacha20poly1305_seal(file_key, last_nonce, all.first(save_header_size),
            std::span(reinterpret_cast<const std::uint8_t*>(plain.data()), plain.size()),
            all.subspan(save_header_size, plain.size() + save_tag_size));
    if (!sealed)
        return std::unexpected(sealed.error());
    String out(allocator);
    base64_encode(all.first(size), out);
    return out;
}

Result<String> seal_save_block(const SaveKey& key, std::string_view platform, std::string_view title_id,
    const SaveBlock& block, RandomSource& random, const Allocator& allocator)
{
    FileKey file_key {};
    WrapNonce nonce {};
    auto filled = random.fill(file_key);
    if (filled)
        filled = random.fill(nonce);
    if (!filled)
        return std::unexpected(filled.error());
    auto out = seal_save_block(key, platform, title_id, block, file_key, nonce, allocator);
    secure_wipe(file_key);
    return out;
}

std::optional<SaveBlock> read_save_block(const SaveKey& key, const Save& entry, const Allocator& allocator)
{
    const std::string_view sealed = entry.sealed;
    if (sealed.size() > max_sealed_text)
        return std::nullopt;
    const auto size = base64_decoded_size(sealed);
    std::array<std::uint8_t, max_sealed_data> data {};
    if (!size || *size < save_header_size + save_tag_size || *size > data.size())
        return std::nullopt;
    const std::span all = std::span(data).first(*size);
    if (!base64_decode(sealed, all)
        || !std::ranges::equal(all.first(8), seal_magic,
            [](std::uint8_t a, char b) { return a == static_cast<std::uint8_t>(b); })
        || !std::ranges::equal(all.subspan(8, 8), key.id()))
        return std::nullopt;

    SaveKeyBytes wrap {};
    if (!seal_wrapping_key(key, entry.platform, entry.title_id, wrap))
        return std::nullopt;
    WrapNonce nonce {};
    std::ranges::copy(all.subspan(16, nonce.size()), nonce.begin());
    FileKey file_key {};
    const auto unwrapped = xchacha20poly1305_open(wrap, nonce, all.first(16), all.subspan(40, 48), file_key);
    secure_wipe(wrap);
    if (!unwrapped)
        return std::nullopt;
    std::array<std::uint8_t, max_save_block> plain {};
    const std::size_t length = all.size() - save_header_size - save_tag_size;
    const auto opened        = xchacha20poly1305_open(file_key, last_nonce, all.first(save_header_size),
               all.subspan(save_header_size), std::span(plain).first(length));
    secure_wipe(file_key);
    if (!opened)
        return std::nullopt;
    return parse_block(
        std::string_view(reinterpret_cast<const char*>(plain.data()), length), entry, allocator);
}

Result<PersonId> new_person_id(RandomSource& random)
{
    std::array<std::uint8_t, 16> bytes {};
    if (auto filled = random.fill(bytes); !filled)
        return std::unexpected(filled.error());
    constexpr std::string_view digits = "0123456789abcdef";
    PersonId out {};
    for (std::size_t i = 0; i < bytes.size(); ++i)
    {
        out[2 * i]     = digits[bytes[i] >> 4U];
        out[2 * i + 1] = digits[bytes[i] & 0x0fU];
    }
    return out;
}

Digest save_content_sha256(std::span<const SaveFile> files, const Allocator& allocator)
{
    Vector<const SaveFile*> sorted(allocator);
    sorted.reserve(files.size());
    for (const SaveFile& file : files)
        sorted.push_back(&file);
    // string_view compares bytes as unsigned: the order of their UTF-8
    std::ranges::sort(sorted, {}, [](const SaveFile* file) { return file->path; });

    Sha256 hash;
    const std::array<std::byte, 1> zero {};
    for (const SaveFile* file : sorted)
    {
        std::array<char, 24> digits {};
        auto* const end = std::to_chars(digits.data(), digits.data() + digits.size(), file->size).ptr;
        hash.update(std::as_bytes(std::span(file->path)));
        hash.update(zero);
        hash.update(std::as_bytes(std::span(digits.data(), end)));
        hash.update(zero);
        hash.update(std::as_bytes(std::span(file->sha256)));
    }
    return hash.finish();
}

SaveConclusion conclude_saves(
    std::span<const Save> entries, std::optional<std::string_view> base, const Allocator& allocator)
{
    SaveConclusion out { SaveState::ask, Vector<String>(allocator) };
    Vector<std::string_view> named(allocator);
    for (const Save& entry : entries)
    {
        if (entry.parents)
            named.insert(named.end(), entry.parents->begin(), entry.parents->end());
    }
    std::ranges::sort(named);
    for (const Save& entry : entries)
    {
        if (!std::ranges::binary_search(named, std::string_view(entry.save_id)))
            out.save_ids.emplace_back(entry.save_id);
    }
    if (out.save_ids.size() != 1 || !base)
        return out;
    const std::string_view head = out.save_ids.front();
    if (head == *base)
    {
        out.state = SaveState::same;
        return out;
    }
    // Back through the parents from the head, each id once: a line may loop
    Vector<std::string_view> seen(allocator);
    seen.push_back(head);
    for (std::size_t next = 0; next < seen.size(); ++next)
    {
        const auto entry = std::ranges::find(
            entries, seen[next], [](const Save& e) { return std::string_view(e.save_id); });
        if (entry == entries.end())
            continue;
        const std::optional<Vector<String>>& parents = entry->parents;
        if (!parents)
            continue;
        for (const String& parent : *parents)
        {
            if (parent == *base)
            {
                out.state = SaveState::newer;
                return out;
            }
            if (std::ranges::find(seen, std::string_view(parent)) == seen.end())
                seen.emplace_back(parent);
        }
    }
    return out;
}

} // namespace lantern
