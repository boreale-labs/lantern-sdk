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

namespace
{

bool same_runs(const Vector<MessageRun>& a, const Vector<MessageRun>& b) noexcept
{
    return std::ranges::equal(a, b, [](const MessageRun& x, const MessageRun& y)
        { return x.text == y.text && x.bold.value_or(false) == y.bold.value_or(false); });
}

bool same_block(const MessageBlock& a, const MessageBlock& b) noexcept
{
    return a.kind == b.kind && same_runs(a.runs, b.runs)
        && std::ranges::equal(a.items, b.items,
            [](const MessageBlockItem& x, const MessageBlockItem& y) { return same_runs(x.runs, y.runs); });
}

bool same_action(const MessageAction& a, const MessageAction& b) noexcept
{
    return a.kind == b.kind && a.platform == b.platform && a.title_id == b.title_id
        && a.homebrew == b.homebrew && a.app_id == b.app_id && a.screen == b.screen && a.url == b.url
        && a.label == b.label
        && std::ranges::equal(a.choices, b.choices, [](const MessageChoice& x, const MessageChoice& y)
            { return x.id == y.id && x.label == y.label; });
}

std::unexpected<Error> no_parts() noexcept
{
    return fail(Category::unsupported, "this store keeps no part of a message beyond its text");
}

} // namespace

MessageParts MessageParts::all(const Allocator& allocator)
{
    return MessageParts { .quiet = true,
        .displays = Vector<std::string_view>(message_displays.begin(), message_displays.end(), allocator),
        .rich     = 32,
        .image    = static_cast<std::uint32_t>(message_image_limit),
        .actions
        = Vector<std::string_view>(message_action_kinds.begin(), message_action_kinds.end(), allocator),
        .views = true };
}

bool StoredMessage::same_content(const StoredMessage& other) const noexcept
{
    return user == other.user && body == other.body && language == other.language
        && reply_to == other.reply_to && subject == other.subject && level == other.level
        && expires == other.expires && author == other.author && display == other.display
        && image == other.image && std::ranges::equal(rich, other.rich, same_block)
        && std::ranges::equal(actions, other.actions, same_action);
}

// A store that keeps no part (MessageStore::keeps_parts()).

Result<bool> MessageStore::answer(
    std::string_view /*user*/, std::string_view /*id*/, std::string_view /*choice*/, std::int64_t /*time*/)
{
    return no_parts();
}

Result<Vector<std::pair<String, String>>> MessageStore::answers(
    std::string_view /*user*/, const Allocator& allocator)
{
    return Vector<std::pair<String, String>>(allocator);
}

Result<void> MessageStore::share_views(std::string_view /*user*/, bool share)
{
    if (share)
        return no_parts();
    return {};
}

Result<bool> MessageStore::shares_views(std::string_view /*user*/)
{
    return false;
}

Result<void> MessageStore::stop_views()
{
    return {};
}

Result<void> MessageStore::saw(
    std::string_view /*user*/, std::span<const String> /*ids*/, std::int64_t /*time*/)
{
    return {};
}

Result<Vector<StoredRecipient>> MessageStore::recipients(
    std::string_view /*id*/, const Allocator& /*allocator*/)
{
    return no_parts();
}

Result<void> MessageStore::keep_image(
    const MessageImage& /*image*/, std::span<const std::byte> /*data*/, std::int64_t /*time*/)
{
    return no_parts();
}

Result<std::optional<MessageImage>> MessageStore::image(
    const Digest& /*sha256*/, const Allocator& /*allocator*/)
{
    return std::optional<MessageImage> {};
}

Result<std::optional<Vector<std::byte>>> MessageStore::image_data(
    const Digest& /*sha256*/, const Allocator& /*allocator*/)
{
    return std::optional<Vector<std::byte>> {};
}

Result<void> MessageStore::sweep_images(std::int64_t /*before*/)
{
    return {};
}

Result<void> MessageStore::untarget(
    std::string_view /*user*/, std::string_view /*console*/, std::string_view /*homebrew*/)
{
    return {};
}

StoredRecipient& MemoryMessageStore::Kept::of(std::string_view user)
{
    if (const auto found = std::ranges::find(known, user, &StoredRecipient::user); found != known.end())
        return *found;
    StoredRecipient& made = known.emplace_back();
    made.user             = user;
    return made;
}

void MemoryMessageStore::Kept::unsee(std::string_view user)
{
    for (StoredRecipient& account : known)
    {
        if (user.empty() || account.user == user)
            account.seen.reset();
    }
    std::erase_if(
        known, [](const StoredRecipient& account) { return !account.seen && account.choice.empty(); });
}

MemoryMessageStore::MemoryMessageStore(const Allocator& allocator)
    : allocator_(allocator)
    , state_ { Vector<Kept>(allocator), Vector<ReadMark>(allocator), 0, Vector<String>(allocator),
        Vector<KeptImage>(allocator) }
    , bytes_(allocator)
{
}

MemoryMessageStore::State MemoryMessageStore::copy() const
{
    return State { Vector<Kept>(state_.messages, allocator_), Vector<ReadMark>(state_.read, allocator_),
        state_.seq, Vector<String>(state_.views, allocator_), Vector<KeptImage>(state_.images, allocator_) };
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
    State before = copy();
    if (message.image)
    {
        const auto found = std::ranges::find(
            state_.images, *message.image, [](const KeptImage& kept) { return kept.image.sha256; });
        if (found == state_.images.end())
            return fail(Category::usage, "no such image");
        found->used = true;
    }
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
        {
            if (std::erase(kept.to, user) > 0)
                kept.removed.emplace_back(user);
        }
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
    std::erase(state_.views, user);
    for (Kept& kept : state_.messages)
    {
        std::erase(kept.to, user);
        std::erase(kept.removed, user);
        std::erase_if(kept.known, [&](const StoredRecipient& account) { return account.user == user; });
    }
    return save(std::move(before));
}

Result<bool> MemoryMessageStore::answer(
    std::string_view user, std::string_view id, std::string_view choice, std::int64_t time)
{
    const std::scoped_lock lock(mutex_);
    const auto kept = std::ranges::find(
        state_.messages, id, [](const Kept& item) -> const String& { return item.message.id; });
    if (kept == state_.messages.end())
        return false;
    const auto known = std::ranges::find(kept->known, user, &StoredRecipient::user);
    if (known != kept->known.end() && known->choice == choice)
        return false;
    State before             = copy();
    StoredRecipient& account = kept->of(user);
    account.choice           = choice;
    account.answered         = time;
    if (auto saved = save(std::move(before)); !saved)
        return std::unexpected(saved.error());
    return true;
}

Result<Vector<std::pair<String, String>>> MemoryMessageStore::answers(
    std::string_view user, const Allocator& allocator)
{
    Vector<std::pair<String, String>> out(allocator);
    const std::scoped_lock lock(mutex_);
    for (const Kept& kept : state_.messages)
    {
        const auto known = std::ranges::find(kept.known, user, &StoredRecipient::user);
        if (known != kept.known.end() && !known->choice.empty())
            out.emplace_back(kept.message.id, known->choice);
    }
    return out;
}

Result<void> MemoryMessageStore::share_views(std::string_view user, bool share)
{
    const std::scoped_lock lock(mutex_);
    if (std::ranges::contains(state_.views, user) == share)
        return {};
    State before = copy();
    if (share)
    {
        state_.views.emplace_back(user);
        return save(std::move(before));
    }
    std::erase(state_.views, user);
    for (Kept& kept : state_.messages)
        kept.unsee(user);
    return save(std::move(before));
}

Result<bool> MemoryMessageStore::shares_views(std::string_view user)
{
    const std::scoped_lock lock(mutex_);
    return std::ranges::contains(state_.views, user);
}

Result<void> MemoryMessageStore::stop_views()
{
    const std::scoped_lock lock(mutex_);
    if (state_.views.empty()) // no view is kept without an agreement
        return {};
    State before = copy();
    state_.views.clear();
    for (Kept& kept : state_.messages)
        kept.unsee({});
    return save(std::move(before));
}

Result<void> MemoryMessageStore::saw(std::string_view user, std::span<const String> ids, std::int64_t time)
{
    const std::scoped_lock lock(mutex_);
    if (!std::ranges::contains(state_.views, user))
        return {};
    std::optional<State> before;
    for (Kept& kept : state_.messages)
    {
        if (!std::ranges::contains(ids, kept.message.id))
            continue;
        const auto known = std::ranges::find(kept.known, user, &StoredRecipient::user);
        if (known != kept.known.end() && known->seen)
            continue;
        if (!before)
            before = copy();
        kept.of(user).seen = time;
    }
    return before ? save(std::move(*before)) : Result<void> {};
}

Result<Vector<StoredRecipient>> MemoryMessageStore::recipients(
    std::string_view id, const Allocator& allocator)
{
    Vector<StoredRecipient> out(allocator);
    const std::scoped_lock lock(mutex_);
    const auto kept = std::ranges::find(
        state_.messages, id, [](const Kept& item) -> const String& { return item.message.id; });
    if (kept == state_.messages.end())
        return out;
    const auto add = [&](const String& user)
    {
        const auto known = std::ranges::find(kept->known, user, &StoredRecipient::user);
        if (known != kept->known.end())
            out.push_back(*known);
        else
            out.emplace_back().user = user;
        out.back().views = std::ranges::contains(state_.views, user);
    };
    if (!kept->message.user.empty())
        add(kept->message.user);
    std::ranges::for_each(kept->to, add);
    std::ranges::for_each(kept->removed, add);
    std::ranges::sort(out, {}, &StoredRecipient::user);
    return out;
}

Result<void> MemoryMessageStore::keep_image(
    const MessageImage& image, std::span<const std::byte> data, std::int64_t time)
{
    const std::scoped_lock lock(mutex_);
    State before     = copy();
    const auto found = std::ranges::find(
        state_.images, image.sha256, [](const KeptImage& kept) { return kept.image.sha256; });
    if (found != state_.images.end())
    {
        found->came = time;
        return save(std::move(before));
    }
    if (auto written = keep_bytes(image.sha256, data); !written)
        return written;
    KeptImage& kept = state_.images.emplace_back();
    kept.image      = image;
    kept.came       = time;
    auto saved      = save(std::move(before));
    if (!saved)
        drop_bytes(image.sha256);
    return saved;
}

Result<std::optional<MessageImage>> MemoryMessageStore::image(
    const Digest& sha256, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    for (const KeptImage& kept : state_.images)
    {
        if (kept.image.sha256 == sha256)
            return std::optional<MessageImage>(std::in_place, kept.image, allocator);
    }
    return std::optional<MessageImage> {};
}

Result<std::optional<Vector<std::byte>>> MemoryMessageStore::image_data(
    const Digest& sha256, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    if (std::ranges::none_of(
            state_.images, [&](const KeptImage& kept) { return kept.image.sha256 == sha256; }))
        return std::optional<Vector<std::byte>> {};
    return bytes_of(sha256, allocator);
}

Result<void> MemoryMessageStore::sweep_images(std::int64_t before)
{
    const std::scoped_lock lock(mutex_);
    const auto old = [&](const KeptImage& kept)
    {
        return (kept.used || kept.came < before)
            && std::ranges::none_of(
                state_.messages, [&](const Kept& item) { return item.message.image == kept.image.sha256; });
    };
    Vector<Digest> gone(allocator_);
    for (const KeptImage& kept : state_.images)
    {
        if (old(kept))
            gone.push_back(kept.image.sha256);
    }
    if (gone.empty())
        return {};
    State kept = copy();
    std::erase_if(state_.images, old);
    if (auto saved = save(std::move(kept)); !saved)
        return saved;
    for (const Digest& sha256 : gone)
        drop_bytes(sha256);
    return {};
}

Result<void> MemoryMessageStore::untarget(
    std::string_view user, std::string_view console, std::string_view homebrew)
{
    const auto gone = [&](const StoredTarget& target)
    { return user.empty() || (target.console == console && target.homebrew == homebrew); };
    const auto named = [&](const Kept& kept) {
        return (user.empty() || kept.message.user == user) && std::ranges::any_of(kept.message.targets, gone);
    };
    const std::scoped_lock lock(mutex_);
    if (std::ranges::none_of(state_.messages, named))
        return {};
    State before = copy();
    for (Kept& kept : state_.messages)
    {
        if (named(kept))
            std::erase_if(kept.message.targets, gone);
    }
    return save(std::move(before));
}

Result<void> MemoryMessageStore::keep_bytes(const Digest& sha256, std::span<const std::byte> data)
{
    bytes_.emplace_back(sha256, Vector<std::byte>(data.begin(), data.end(), allocator_));
    return {};
}

Result<std::optional<Vector<std::byte>>> MemoryMessageStore::bytes_of(
    const Digest& sha256, const Allocator& allocator)
{
    for (const auto& [name, data] : bytes_)
    {
        if (name == sha256)
            return std::optional<Vector<std::byte>>(std::in_place, data, allocator);
    }
    return std::optional<Vector<std::byte>> {};
}

void MemoryMessageStore::drop_bytes(const Digest& sha256) noexcept
{
    std::erase_if(bytes_, [&](const auto& item) { return item.first == sha256; });
}

} // namespace lantern
