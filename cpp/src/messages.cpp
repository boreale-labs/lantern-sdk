// MemoryMessageStore (messages.hpp): messages held in memory.
#include <lantern/messages.hpp>

#include <algorithm>

#include "text_internal.hpp"

namespace lantern
{

bool is_client_id(std::string_view text) noexcept
{
    return text.size() >= 16 && text.size() <= 64
        && std::ranges::all_of(text,
            [](char c)
            {
                return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
                    || c == '-';
            });
}

bool is_message_text(std::string_view text) noexcept
{
    return detail::is_plain_text(text, true) && !detail::is_blank(text);
}

bool StoredMessage::same_content(const StoredMessage& other) const noexcept
{
    return user == other.user && body == other.body && language == other.language
        && reply_to == other.reply_to && subject == other.subject && level == other.level
        && expires == other.expires && author == other.author;
}

MemoryMessageStore::MemoryMessageStore(const Allocator& allocator)
    : allocator_(allocator)
    , state_ { Vector<Kept>(allocator), Vector<ReadMark>(allocator), 0 }
{
}

MemoryMessageStore::State MemoryMessageStore::copy() const
{
    return State { Vector<Kept>(state_.messages, allocator_), Vector<ReadMark>(state_.read, allocator_),
        state_.seq };
}

Result<void> MemoryMessageStore::save(State&& before)
{
    auto saved = changed();
    if (!saved)
        state_ = std::move(before); // what is not saved is not kept
    return saved;
}

Result<StoredMessage> MemoryMessageStore::add(
    const StoredMessage& message, std::span<const String> to, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    for (const Kept& kept : state_.messages)
    {
        if (kept.message.from_server == message.from_server && kept.message.by == message.by
            && kept.message.client_id == message.client_id)
            return StoredMessage(kept.message, allocator);
    }
    State before     = copy();
    Kept& kept       = state_.messages.emplace_back();
    kept.message     = message;
    kept.message.seq = ++state_.seq;
    if (message.user.empty())
        kept.to.assign(to.begin(), to.end());
    StoredMessage out(kept.message, allocator);
    if (auto saved = save(std::move(before)); !saved)
        return std::unexpected(saved.error());
    return out;
}

Result<std::optional<StoredMessage>> MemoryMessageStore::find(
    bool from_server, std::string_view by, std::string_view client_id, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    for (const Kept& kept : state_.messages)
    {
        if (kept.message.from_server == from_server && kept.message.by == by
            && kept.message.client_id == client_id)
            return std::optional<StoredMessage>(std::in_place, kept.message, allocator);
    }
    return std::optional<StoredMessage> {};
}

Result<Vector<StoredMessage>> MemoryMessageStore::view(std::string_view user, const Allocator& allocator)
{
    Vector<StoredMessage> out(allocator);
    const std::scoped_lock lock(mutex_);
    for (const Kept& kept : state_.messages)
    {
        if (kept.message.user.empty() ? std::ranges::contains(kept.to, user)
                                      : kept.message.user == user && !kept.hidden)
            out.emplace_back(kept.message);
    }
    return out;
}

Result<Vector<StoredMessage>> MemoryMessageStore::every(std::string_view user, const Allocator& allocator)
{
    Vector<StoredMessage> out(allocator);
    const std::scoped_lock lock(mutex_);
    for (const Kept& kept : state_.messages)
    {
        if (user.empty() || kept.message.user == user)
            out.emplace_back(kept.message);
    }
    return out;
}

Result<std::uint64_t> MemoryMessageStore::read_up_to(std::string_view user)
{
    const std::scoped_lock lock(mutex_);
    const auto found = std::ranges::find(state_.read, user, &ReadMark::user);
    return found == state_.read.end() ? 0 : found->seq;
}

Result<bool> MemoryMessageStore::mark_read(std::string_view user, std::uint64_t seq)
{
    const std::scoped_lock lock(mutex_);
    const auto found = std::ranges::find(state_.read, user, &ReadMark::user);
    if (found != state_.read.end() ? seq <= found->seq : seq == 0)
        return false;
    State before = copy();
    if (found != state_.read.end())
        found->seq = seq;
    else
        state_.read.push_back(ReadMark { String(user, allocator_), seq });
    if (auto saved = save(std::move(before)); !saved)
        return std::unexpected(saved.error());
    return true;
}

Result<void> MemoryMessageStore::hide(std::string_view user, std::string_view id)
{
    const std::scoped_lock lock(mutex_);
    for (Kept& kept : state_.messages)
    {
        if (kept.message.id != id || (!kept.message.user.empty() && kept.message.user != user))
            continue;
        State before = copy();
        if (kept.message.user.empty())
            std::erase(kept.to, user);
        else
            kept.hidden = true;
        return save(std::move(before));
    }
    return {};
}

Result<void> MemoryMessageStore::trim(std::string_view user, std::size_t kept)
{
    const std::scoped_lock lock(mutex_);
    const auto same = [&](const Kept& item) { return item.message.user == user; };
    const auto all  = static_cast<std::size_t>(std::ranges::count_if(state_.messages, same));
    if (all <= kept)
        return {};
    State before     = copy();
    std::size_t gone = all - kept;
    std::erase_if(state_.messages,
        [&](const Kept& item)
        {
            if (gone == 0 || !same(item))
                return false;
            --gone;
            return true;
        });
    return save(std::move(before));
}

Result<void> MemoryMessageStore::purge(std::int64_t until, std::int64_t now)
{
    const auto old = [&](const Kept& item)
    { return item.message.created <= until || (item.message.expires && *item.message.expires <= now); };
    const std::scoped_lock lock(mutex_);
    if (std::ranges::none_of(state_.messages, old))
        return {};
    State before = copy();
    std::erase_if(state_.messages, old);
    return save(std::move(before));
}

Result<void> MemoryMessageStore::forget(std::string_view user)
{
    const std::scoped_lock lock(mutex_);
    State before = copy();
    std::erase_if(state_.messages, [&](const Kept& item) { return item.message.user == user; });
    std::erase_if(state_.read, [&](const ReadMark& mark) { return mark.user == user; });
    for (Kept& kept : state_.messages)
        std::erase(kept.to, user);
    return save(std::move(before));
}

} // namespace lantern
