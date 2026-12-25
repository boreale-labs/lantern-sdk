// The messages between the accounts and the administrators (§ 5.9): the C++ MessageStore
// (cpp/include/lantern/messages.hpp) over the app's callbacks, or the library's own, in memory or over the
// app's blobs.
#include "callbacks.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <lantern/document.hpp>
#include <lantern/json.hpp>

using namespace lantern_c;

// What the store's callbacks put into: each message is copied at once. A call that expects one answer takes
// one add.
struct lantern_message_sink
{
    lantern::Vector<lantern::StoredMessage>* out = nullptr;
    bool single                                  = false;
};

struct lantern_answer_sink
{
    lantern::Vector<std::pair<lantern::String, lantern::String>>* out = nullptr;
};

struct lantern_recipient_sink
{
    lantern::Vector<lantern::StoredRecipient>* out = nullptr;
};

struct lantern_message_image_sink
{
    std::optional<lantern::MessageImage>* out = nullptr;
    lantern::Allocator allocator;
};

namespace
{

// The most blocks and buttons a message holds (§ 5.9)
constexpr std::size_t blocks_limit  = 64;
constexpr std::size_t actions_limit = LANTERN_MESSAGE_ACTIONS_MAX;

template <class T> void write_array(lantern::String& out, const lantern::Vector<T>& items)
{
    if (items.empty())
        return;
    lantern::json::Writer w(out);
    w.begin_array();
    for (const T& item : items)
        write(w, item);
    w.end_array();
}

// What write_array() wrote, as the app kept it; false for another text.
template <class T> bool read_array(std::string_view raw, std::size_t most, lantern::Vector<T>& out)
{
    if (raw.empty())
        return true;
    const lantern::Allocator allocator = out.get_allocator();
    const lantern::DecodeOptions options { {}, allocator.resource() };
    // No text of a part is longer than what the part is written in
    lantern::Vector<char> scratch(raw.size() + 1, allocator);
    lantern::BindContext c(raw, options, scratch);
    return c.array(out, most, "a message's part", [&c](T& item) { return bind(c, item); })
        && c.reader().next() == lantern::json::Event::end;
}

} // namespace

lantern_c::MessageJson::MessageJson(
    const lantern::StoredMessage& message, const lantern::Allocator& allocator)
    : rich(allocator)
    , actions(allocator)
    , targets(allocator)
{
    write_array(rich, message.rich);
    write_array(actions, message.actions);
    targets.reserve(message.targets.size());
    for (const lantern::StoredTarget& target : message.targets)
        targets.push_back({ target.console.c_str(), target.homebrew.c_str(), target.device.c_str() });
}

lantern_message_info lantern_c::message_info_of(
    const lantern::StoredMessage& message, const MessageJson& json) noexcept
{
    lantern_message_info info {};
    info.struct_size      = sizeof(info);
    info.id               = message.id.c_str();
    info.from_server      = message.from_server;
    info.by               = message.by.c_str();
    info.user             = message.user.c_str();
    info.client_id        = message.client_id.c_str();
    info.created          = message.created;
    info.body             = message.body.c_str();
    info.language         = message.language.c_str();
    info.reply_to         = message.reply_to.c_str();
    info.subject_kind     = message.subject ? message.subject->kind.c_str() : "";
    info.subject_platform = message.subject ? message.subject->platform.c_str() : "";
    info.subject_ident    = message.subject ? message.subject->ident.c_str() : "";
    info.level            = message.level.c_str();
    info.has_expires      = message.expires.has_value();
    info.expires          = message.expires.value_or(0);
    info.author           = message.author.c_str();
    info.device           = message.device.c_str();
    info.seq              = message.seq;
    info.display          = message.display.c_str();
    info.rich             = json.rich.c_str();
    info.actions          = json.actions.c_str();
    info.has_image        = message.image.has_value();
    if (message.image)
        copy_digest(*message.image, info.image);
    info.targeted     = message.targeted;
    info.targets      = json.targets.data();
    info.target_count = json.targets.size();
    return info;
}

lantern_recipient_info lantern_c::recipient_info_of(const lantern::StoredRecipient& account) noexcept
{
    lantern_recipient_info info {};
    info.struct_size = sizeof(info);
    info.user        = account.user.c_str();
    info.views       = account.views;
    info.has_seen    = account.seen.has_value();
    info.seen        = account.seen.value_or(0);
    info.choice      = account.choice.c_str();
    info.answered    = account.answered;
    return info;
}

namespace
{

using lantern::Allocator;
using lantern::StoredMessage;
using lantern::String;
using lantern::Vector;

lantern_error fresh_error() noexcept
{
    lantern_error error {};
    error.struct_size = sizeof(lantern_error);
    return error;
}

// The app's callbacks, as the C++ library's store.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
class CallbackMessageStore final : public lantern::MessageStore,
                                   public CallbackHolder<lantern_message_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] lantern::Result<StoredMessage> add(
        const StoredMessage& message, std::span<const String> to, const Allocator& allocator) override
    {
        const MessageJson json(message, Allocator(resource()));
        const lantern_message_info given = message_info_of(message, json);
        Vector<const char*> names { Allocator(resource()) };
        names.reserve(to.size());
        for (const String& name : to)
            names.push_back(name.c_str());
        Vector<StoredMessage> kept(allocator);
        lantern_message_sink sink { &kept, true };
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().add(callbacks().user, &given, names.data(), names.size(), &sink, &error);
        if (auto failed = problem(status, error, "keeping a message"))
            return std::unexpected(*failed);
        if (kept.empty())
            return lantern::fail(
                lantern::Category::storage, "the app's message store kept a message without giving it back");
        return std::move(kept.front());
    }

    [[nodiscard]] lantern::Result<std::optional<StoredMessage>> find(bool from_server, std::string_view by,
        std::string_view client_id, const Allocator& allocator) override
    {
        Vector<StoredMessage> found(allocator);
        lantern_message_sink sink { &found, true };
        const String writer         = terminated(by);
        const String id             = terminated(client_id);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().find(
            callbacks().user, from_server, lantern_c::view(writer), lantern_c::view(id), &sink, &error);
        if (auto failed = problem(status, error, "a message by its client_id"))
            return std::unexpected(*failed);
        if (found.empty())
            return std::optional<StoredMessage> {};
        return std::optional<StoredMessage>(std::move(found.front()));
    }

    [[nodiscard]] lantern::Result<Vector<StoredMessage>> view(
        std::string_view user, const Allocator& allocator) override
    {
        return listed(callbacks().view, user, allocator, "what an account sees");
    }

    [[nodiscard]] lantern::Result<Vector<StoredMessage>> every(
        std::string_view user, const Allocator& allocator) override
    {
        return listed(callbacks().every, user, allocator, "what the administrators see");
    }

    [[nodiscard]] lantern::Result<std::uint64_t> read_up_to(std::string_view user) override
    {
        const String given  = terminated(user);
        std::uint64_t seq   = 0;
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().read_up_to(callbacks().user, lantern_c::view(given), &seq, &error);
        if (auto failed = problem(status, error, "what an account has read"))
            return std::unexpected(*failed);
        return seq;
    }

    [[nodiscard]] lantern::Result<bool> mark_read(std::string_view user, std::uint64_t seq) override
    {
        const String given  = terminated(user);
        bool moved          = false;
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().mark_read(callbacks().user, lantern_c::view(given), seq, &moved, &error);
        if (auto failed = problem(status, error, "marking as read"))
            return std::unexpected(*failed);
        return moved;
    }

    [[nodiscard]] lantern::Result<void> hide(std::string_view user, std::string_view id) override
    {
        const String given   = terminated(user);
        const String message = terminated(id);
        lantern_error error  = fresh_error();
        return done(
            callbacks().hide(callbacks().user, lantern_c::view(given), lantern_c::view(message), &error),
            error, "removing a message from a view");
    }

    [[nodiscard]] lantern::Result<void> trim(std::string_view user, std::size_t kept) override
    {
        const String given  = terminated(user);
        lantern_error error = fresh_error();
        return done(callbacks().trim(callbacks().user, lantern_c::view(given), kept, &error), error,
            "erasing the oldest messages");
    }

    [[nodiscard]] lantern::Result<void> purge(std::int64_t until, std::int64_t now) override
    {
        lantern_error error = fresh_error();
        return done(callbacks().purge(callbacks().user, until, now, &error), error, "erasing what is old");
    }

    [[nodiscard]] lantern::Result<void> forget(std::string_view user) override
    {
        const String given  = terminated(user);
        lantern_error error = fresh_error();
        return done(callbacks().forget(callbacks().user, lantern_c::view(given), &error), error,
            "erasing an account's messages");
    }

    [[nodiscard]] bool keeps_parts() const noexcept override
    {
        const lantern_message_callbacks& c = callbacks();
        return c.answer != nullptr && c.answers != nullptr && c.share_views != nullptr
            && c.shares_views != nullptr && c.stop_views != nullptr && c.saw != nullptr
            && c.recipients != nullptr && c.keep_image != nullptr && c.image != nullptr
            && c.image_data != nullptr && c.sweep_images != nullptr;
    }

    [[nodiscard]] lantern::Result<bool> answer(
        std::string_view user, std::string_view id, std::string_view choice, std::int64_t time) override
    {
        if (!keeps_parts())
            return MessageStore::answer(user, id, choice, time);
        const String given          = terminated(user);
        const String message        = terminated(id);
        const String chosen         = terminated(choice);
        bool changed                = false;
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().answer(callbacks().user, lantern_c::view(given),
            lantern_c::view(message), lantern_c::view(chosen), time, &changed, &error);
        if (auto failed = problem(status, error, "keeping an answer"))
            return std::unexpected(*failed);
        return changed;
    }

    [[nodiscard]] lantern::Result<Vector<std::pair<String, String>>> answers(
        std::string_view user, const Allocator& allocator) override
    {
        if (!keeps_parts())
            return MessageStore::answers(user, allocator);
        Vector<std::pair<String, String>> found(allocator);
        lantern_answer_sink sink { &found };
        const String given  = terminated(user);
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().answers(callbacks().user, lantern_c::view(given), &sink, &error);
        if (auto failed = problem(status, error, "an account's answers"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<void> share_views(std::string_view user, bool share) override
    {
        if (!keeps_parts())
            return MessageStore::share_views(user, share);
        const String given  = terminated(user);
        lantern_error error = fresh_error();
        return done(callbacks().share_views(callbacks().user, lantern_c::view(given), share, &error), error,
            "whether an account shares what it saw");
    }

    [[nodiscard]] lantern::Result<bool> shares_views(std::string_view user) override
    {
        if (!keeps_parts())
            return MessageStore::shares_views(user);
        const String given  = terminated(user);
        bool shares         = false;
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().shares_views(callbacks().user, lantern_c::view(given), &shares, &error);
        if (auto failed = problem(status, error, "whether an account shares what it saw"))
            return std::unexpected(*failed);
        return shares;
    }

    [[nodiscard]] lantern::Result<void> stop_views() override
    {
        if (!keeps_parts())
            return MessageStore::stop_views();
        lantern_error error = fresh_error();
        return done(callbacks().stop_views(callbacks().user, &error), error, "erasing every view");
    }

    [[nodiscard]] lantern::Result<void> saw(
        std::string_view user, std::span<const String> ids, std::int64_t time) override
    {
        if (!keeps_parts())
            return MessageStore::saw(user, ids, time);
        const String given = terminated(user);
        Vector<const char*> seen { Allocator(resource()) };
        seen.reserve(ids.size());
        for (const String& id : ids)
            seen.push_back(id.c_str());
        lantern_error error = fresh_error();
        return done(
            callbacks().saw(callbacks().user, lantern_c::view(given), seen.data(), seen.size(), time, &error),
            error, "keeping what an account saw");
    }

    [[nodiscard]] lantern::Result<Vector<lantern::StoredRecipient>> recipients(
        std::string_view id, const Allocator& allocator) override
    {
        if (!keeps_parts())
            return MessageStore::recipients(id, allocator);
        Vector<lantern::StoredRecipient> found(allocator);
        lantern_recipient_sink sink { &found };
        const String message = terminated(id);
        lantern_error error  = fresh_error();
        const lantern_status status
            = callbacks().recipients(callbacks().user, lantern_c::view(message), &sink, &error);
        if (auto failed = problem(status, error, "the accounts of a message"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<void> keep_image(
        const lantern::MessageImage& image, std::span<const std::byte> data, std::int64_t time) override
    {
        if (!keeps_parts())
            return MessageStore::keep_image(image, data, time);
        lantern_message_image_info given {};
        given.struct_size = sizeof(given);
        copy_digest(image.sha256, given.sha256);
        given.type          = image.type.c_str();
        given.width         = image.width;
        given.height        = image.height;
        given.size          = image.size;
        lantern_error error = fresh_error();
        return done(callbacks().keep_image(callbacks().user, &given,
                        reinterpret_cast<const std::uint8_t*>(data.data()), data.size(), time, &error),
            error, "keeping an image");
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::MessageImage>> image(
        const lantern::Digest& sha256, const Allocator& allocator) override
    {
        if (!keeps_parts())
            return MessageStore::image(sha256, allocator);
        std::optional<lantern::MessageImage> found;
        lantern_message_image_sink sink { &found, allocator };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().image(callbacks().user, sha256.data(), &sink, &error);
        if (auto failed = problem(status, error, "reading an image"))
            return std::unexpected(*failed);
        if (found && found->sha256 != sha256)
            return lantern::fail(
                lantern::Category::storage, "the app's message store gave another image than asked");
        return found;
    }

    [[nodiscard]] lantern::Result<std::optional<Vector<std::byte>>> image_data(
        const lantern::Digest& sha256, const Allocator& allocator) override
    {
        if (!keeps_parts())
            return MessageStore::image_data(sha256, allocator);
        std::optional<String> found;
        lantern_blob_sink sink { &found, allocator, lantern::message_image_limit, false };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().image_data(callbacks().user, sha256.data(), &sink, &error);
        if (sink.over)
            return lantern::fail(lantern::Category::storage, "the app's image is larger than any message's");
        if (auto failed = problem(status, error, "reading an image's bytes"))
            return std::unexpected(*failed);
        if (!found)
            return std::optional<Vector<std::byte>> {};
        const auto bytes = std::as_bytes(std::span(*found));
        return std::optional<Vector<std::byte>>(std::in_place, bytes.begin(), bytes.end(), allocator);
    }

    [[nodiscard]] lantern::Result<void> sweep_images(std::int64_t before) override
    {
        if (!keeps_parts())
            return MessageStore::sweep_images(before);
        lantern_error error = fresh_error();
        return done(
            callbacks().sweep_images(callbacks().user, before, &error), error, "erasing the old images");
    }

    [[nodiscard]] bool keeps_targets() const noexcept override { return callbacks().untarget != nullptr; }

    [[nodiscard]] lantern::Result<void> untarget(
        std::string_view user, std::string_view console, std::string_view homebrew) override
    {
        if (!keeps_targets())
            return MessageStore::untarget(user, console, homebrew);
        const String given    = terminated(user);
        const String of       = terminated(console);
        const String shown_by = terminated(homebrew);
        lantern_error error   = fresh_error();
        return done(callbacks().untarget(callbacks().user, lantern_c::view(given), lantern_c::view(of),
                        lantern_c::view(shown_by), &error),
            error, "taking a console out of the messages");
    }

  private:
    [[nodiscard]] String terminated(std::string_view value) const
    {
        return String(value, Allocator(resource()));
    }

    template <class Call>
    lantern::Result<Vector<StoredMessage>> listed(
        Call call, std::string_view user, const Allocator& allocator, const char* what)
    {
        Vector<StoredMessage> found(allocator);
        lantern_message_sink sink { &found, false };
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = call(callbacks().user, lantern_c::view(given), &sink, &error);
        if (auto failed = problem(status, error, what))
            return std::unexpected(*failed);
        return found;
    }

    static lantern::Result<void> done(lantern_status status, const lantern_error& error, const char* what)
    {
        if (auto failed = problem(status, error, what))
            return std::unexpected(*failed);
        return {};
    }

    // What a callback that failed made of it (the request becomes a 500), or nothing.
    static std::optional<lantern::Error> problem(
        lantern_status status, const lantern_error& error, const char* what)
    {
        if (status == LANTERN_OK)
            return std::nullopt;
        std::string detail = "the app's message store failed: ";
        detail += what;
        return from_callback(status, &error, lantern::Category::storage, detail);
    }
};

bool complete(const lantern_message_callbacks& c) noexcept
{
    return c.add != nullptr && c.find != nullptr && c.view != nullptr && c.every != nullptr
        && c.read_up_to != nullptr && c.mark_read != nullptr && c.hide != nullptr && c.trim != nullptr
        && c.purge != nullptr && c.forget != nullptr;
}

// A store from `impl`, in `object`, a box of its own
template <class Object>
lantern_message_store* give_store(
    Resource* resource, lantern::MessageStore* impl, Object* object, lantern_durable_state state, bool images)
{
    return box_new<lantern_message_store>(resource,
        lantern_message_store {
            impl, object, [](void* held) noexcept { unbox(static_cast<Object*>(held)); }, state, images });
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_message_sink_add(
    lantern_message_sink* sink, const lantern_message_info* message)
{
    if (sink == nullptr || message == nullptr || (sink->single && !sink->out->empty()))
        return LANTERN_ERROR_USAGE;
    const lantern_message_info given = copy_struct(message);
    if (text(given.id).empty() || text(given.body).empty() || given.seq == 0)
        return LANTERN_ERROR_USAGE;
    const Allocator allocator = sink->out->get_allocator();
    StoredMessage out(allocator);
    out.id.assign(text(given.id));
    out.from_server = given.from_server;
    out.by.assign(text(given.by));
    out.user.assign(text(given.user));
    out.client_id.assign(text(given.client_id));
    out.created = given.created;
    out.body.assign(text(given.body));
    out.language.assign(text(given.language));
    out.reply_to.assign(text(given.reply_to));
    if (!text(given.subject_kind).empty())
    {
        lantern::StoredSubject subject(allocator);
        subject.kind.assign(text(given.subject_kind));
        subject.platform.assign(text(given.subject_platform));
        subject.ident.assign(text(given.subject_ident));
        out.subject = std::move(subject);
    }
    out.level.assign(text(given.level));
    if (given.has_expires)
        out.expires = given.expires;
    out.author.assign(text(given.author));
    out.device.assign(text(given.device));
    out.seq = given.seq;
    out.display.assign(text(given.display));
    if (!read_array(text(given.rich), blocks_limit, out.rich)
        || !read_array(text(given.actions), actions_limit, out.actions))
        return LANTERN_ERROR_USAGE;
    if (given.has_image)
        out.image = digest_of(given.image);
    if (given.targets == nullptr && given.target_count != 0)
        return LANTERN_ERROR_USAGE;
    out.targeted = given.targeted;
    out.targets.reserve(given.target_count);
    for (const lantern_kept_target& target : std::span(given.targets, given.target_count))
    {
        if (text(target.console).empty() || text(target.homebrew).empty())
            return LANTERN_ERROR_USAGE;
        lantern::StoredTarget& kept = out.targets.emplace_back();
        kept.console.assign(text(target.console));
        kept.homebrew.assign(text(target.homebrew));
        kept.device.assign(text(target.device));
    }
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_answer_sink_add(
    lantern_answer_sink* sink, const char* message_id, const char* choice)
{
    if (sink == nullptr || text(message_id).empty() || text(choice).empty())
        return LANTERN_ERROR_USAGE;
    const Allocator allocator = sink->out->get_allocator();
    sink->out->emplace_back(String(message_id, allocator), String(choice, allocator));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_recipient_sink_add(
    lantern_recipient_sink* sink, const lantern_recipient_info* recipient)
{
    if (sink == nullptr || recipient == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_recipient_info given = copy_struct(recipient);
    if (text(given.user).empty())
        return LANTERN_ERROR_USAGE;
    lantern::StoredRecipient out(sink->out->get_allocator());
    out.user.assign(text(given.user));
    out.views = given.views;
    if (given.has_seen)
        out.seen = given.seen;
    out.choice.assign(text(given.choice));
    out.answered = given.answered;
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_message_image_sink_set(
    lantern_message_image_sink* sink, const lantern_message_image_info* image)
{
    if (sink == nullptr || image == nullptr || sink->out->has_value())
        return LANTERN_ERROR_USAGE;
    const lantern_message_image_info given = copy_struct(image);
    if (text(given.type).empty() || given.width == 0 || given.height == 0 || given.size == 0)
        return LANTERN_ERROR_USAGE;
    lantern::MessageImage out(sink->allocator);
    out.sha256 = digest_of(given.sha256);
    out.type.assign(text(given.type));
    out.width  = given.width;
    out.height = given.height;
    out.size   = given.size;
    sink->out->emplace(std::move(out), sink->allocator);
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_message_store_create(const lantern_message_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_message_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out                        = nullptr;
    CallbackMessageStore* impl  = nullptr;
    const lantern_status status = make_callbacks(callbacks, allocator, complete, &impl, error);
    if (status != LANTERN_OK || impl == nullptr)
        return status;
    *out = give_store(impl->resource(), impl, impl, LANTERN_DURABLE_NOTHING, true);
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_message_store_create_memory(
    const lantern_allocator* allocator, lantern_message_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<lantern::MemoryMessageStore>(resource.get(), Allocator(resource.get()));
    *out       = give_store(resource.get(), impl, impl, LANTERN_DURABLE_NOTHING, true);
    return ok(error);
}

LANTERN_API lantern_status lantern_message_store_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_message_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (blobs == nullptr)
        return usage(error, "blobs is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto opened = lantern::DurableMessageStore::open(
        *blobs, name == nullptr ? "messages" : std::string_view(name), Allocator(resource.get()));
    if (!opened)
        return fail(error, opened.error());
    const lantern_durable_state state = durable_state_of((*opened)->state());
    auto* held = box_new<std::unique_ptr<lantern::DurableMessageStore>>(resource.get(), std::move(*opened));
    *out       = give_store(resource.get(), held->get(), held, state, blobs->removes());
    return ok(error);
}

LANTERN_API lantern_durable_state lantern_message_store_state(const lantern_message_store* store)
{
    return store == nullptr ? LANTERN_DURABLE_NOTHING : store->state;
}

LANTERN_API void lantern_message_store_free(lantern_message_store* store)
{
    if (store == nullptr)
        return;
    store->destroy(store->object);
    unbox(store);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
