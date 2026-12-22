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

using namespace lantern_c;

// What the store's callbacks put into: each message is copied at once. A call that expects one answer takes
// one add.
struct lantern_message_sink
{
    lantern::Vector<lantern::StoredMessage>* out = nullptr;
    bool single                                  = false;
};

lantern_message_info lantern_c::message_info_of(const lantern::StoredMessage& message) noexcept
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
        const lantern_message_info given = message_info_of(message);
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
    Resource* resource, lantern::MessageStore* impl, Object* object, lantern_durable_state state)
{
    return box_new<lantern_message_store>(resource,
        lantern_message_store {
            impl, object, [](void* held) noexcept { unbox(static_cast<Object*>(held)); }, state });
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
    sink->out->push_back(std::move(out));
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
    *out = give_store(impl->resource(), impl, impl, LANTERN_DURABLE_NOTHING);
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
    *out       = give_store(resource.get(), impl, impl, LANTERN_DURABLE_NOTHING);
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
    *out       = give_store(resource.get(), held->get(), held, state);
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
