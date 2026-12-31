// One account's devices together (SPEC.md § 28): the client's calls. What is sealed and read is in
// groups.cpp.
#include <lantern/groups.hpp>

#include <algorithm>

#include <lantern/client.hpp>
#include <lantern/encoding.hpp>
#include <lantern/profiles.hpp>

#include "client_internal.hpp"

namespace lantern
{

using detail::append_segment;

Read<GroupExchange> Client::group_exchange(
    std::string_view homebrew, std::span<const SealedGroupDocument> documents, std::string_view since)
{
    if (auto ok = ready(Family::groups); !ok)
        return std::unexpected(ok.error());
    if (!is_homebrew_id(homebrew))
        return fail(Category::usage, "a group is named by its homebrew's id (SPEC.md 28)");
    if (documents.size() > group_names_limit)
        return fail(Category::usage, "an exchange sends 16 documents at most (SPEC.md 28)");
    GroupExchangeRequest request(allocator_);
    request.since.assign(since);
    for (const SealedGroupDocument& document : documents)
    {
        // Nothing in clear leaves (L-28-9)
        if (!is_group_name(document.name) || document.seq < 1 || document.seq > group_seq_limit
            || document.sealed.size() > group_sealed_limit || !group_key_id(document.sealed))
            return fail(Category::usage, "not a sealed document of a group (GroupKey::seal, SPEC.md 28)");
        if (std::ranges::any_of(request.documents,
                [&](const GroupExchangeRequestDocument& one) { return one.name == document.name; }))
            return fail(Category::usage, "an exchange sends each name once (SPEC.md 28)");
        GroupExchangeRequestDocument& sent = request.documents.emplace_back();
        sent.name                          = document.name;
        sent.seq                           = document.seq;
        base64_encode(
            std::span(reinterpret_cast<const std::uint8_t*>(document.sealed.data()), document.sealed.size()),
            sent.sealed);
    }
    auto url = api_url("/groups/");
    if (auto added = append_segment(*url, homebrew); !added)
        return std::unexpected(added.error());
    String body(allocator_);
    write_group_exchange_request(request, body);
    return read<GroupExchange>(
        Method::post, *url,
        [](std::string_view text, const DecodeOptions& options)
        {
            // A sealed document is one string, longer than the usual most
            DecodeOptions longer = options;
            longer.limits.max_string
                = std::max(longer.limits.max_string, std::size_t { 2 } * group_sealed_limit);
            return read_group_exchange(text, longer);
        },
        body);
}

Result<void> Client::erase_group(std::string_view homebrew, std::string_view rest)
{
    if (auto ok = ready(Family::groups); !ok)
        return ok;
    if (!is_homebrew_id(homebrew))
        return fail(Category::usage, "a group is named by its homebrew's id (SPEC.md 28)");
    auto url = api_url("/groups/");
    if (auto added = append_segment(*url, homebrew); !added)
        return added;
    url->append(rest);
    Call call;
    call.method = Method::delete_;
    call.url    = *url;
    if (auto done = expect(call); !done)
        return std::unexpected(done.error());
    return {};
}

Result<void> Client::group_leave(std::string_view homebrew)
{
    return erase_group(homebrew, "/devices/current");
}

Result<void> Client::group_erase(std::string_view homebrew)
{
    return erase_group(homebrew, {});
}

bool Client::groups_open() const noexcept
{
    if (!handshake_ || offers(Family::groups) == 0)
        return false;
    return !handshake_->limits || handshake_->limits->groups_new.value_or(true);
}

} // namespace lantern
