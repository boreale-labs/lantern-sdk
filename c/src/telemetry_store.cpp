// Where a server keeps the telemetry (§ 5.10): the C++ TelemetryStore
// (cpp/include/lantern/telemetry_store.hpp) over the app's callbacks, or the library's own, in memory or over
// the app's blobs.
#include "callbacks.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

using namespace lantern_c;

// What `entries` puts its answer into: each is copied at once.
struct lantern_telemetry_sink
{
    lantern::Vector<lantern::StoredTelemetry>* out = nullptr;
};

lantern_telemetry_info lantern_c::telemetry_info_of(const lantern::StoredTelemetry& entry) noexcept
{
    lantern_telemetry_info info {};
    info.struct_size           = sizeof(info);
    info.user                  = entry.user.c_str();
    info.console               = entry.console.c_str();
    info.homebrew              = entry.homebrew.c_str();
    info.platform              = entry.platform.c_str();
    info.consent               = entry.consent.c_str();
    info.received              = entry.received;
    info.device                = entry.device.c_str();
    info.device_id             = entry.device_id.c_str();
    info.uses                  = bits_of(entry.uses);
    info.sections              = bits_of(entry.sections);
    info.refused               = bits_of(entry.refused);
    info.stopped_uses          = bits_of(entry.stopped_uses);
    info.stopped_sections      = bits_of(entry.stopped_sections);
    info.rankings_accounts     = entry.rankings_accounts.value_or(0);
    info.size                  = entry.size;
    info.since                 = entry.since.c_str();
    info.history_without_limit = !entry.since.empty() && !entry.history_days;
    info.history_days          = entry.history_days.value_or(0);
    info.history_size          = entry.history_size;
    info.seq                   = entry.seq;
    return info;
}

namespace
{

using lantern::Allocator;
using lantern::String;
using lantern::TelemetryKey;
using lantern::Vector;

lantern_error fresh_error() noexcept
{
    lantern_error error {};
    error.struct_size = sizeof(lantern_error);
    return error;
}

// The app's callbacks, as the C++ library's store.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
class CallbackTelemetryStore final : public lantern::TelemetryStore,
                                     public CallbackHolder<lantern_telemetry_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] lantern::Result<Vector<lantern::StoredTelemetry>> entries(
        std::string_view user, const Allocator& allocator) override
    {
        Vector<lantern::StoredTelemetry> found(allocator);
        lantern_telemetry_sink sink { &found };
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().entries(callbacks().user, view(given), &sink, &error);
        if (auto failed = problem(status, error, "the entries"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<std::optional<String>> document(
        const TelemetryKey& key, const Allocator& allocator) override
    {
        return text_of(callbacks().document, key, allocator, "an entry's document");
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::TelemetryHistory>> history(
        const TelemetryKey& key, const Allocator& allocator) override
    {
        const auto found = text_of(callbacks().history, key, allocator, "an entry's history");
        if (!found)
            return std::unexpected(found.error());
        if (!*found || (*found)->empty())
            return std::optional<lantern::TelemetryHistory> {};
        auto read = lantern::read_telemetry_history(**found, allocator);
        if (!read)
            return std::unexpected(read.error());
        return std::optional<lantern::TelemetryHistory>(std::in_place, std::move(*read), allocator);
    }

    [[nodiscard]] lantern::Result<std::uint64_t> save(const lantern::StoredTelemetry& entry,
        std::string_view document, const lantern::TelemetryHistory* history) override
    {
        String changes = terminated({});
        if (history != nullptr)
            lantern::write_telemetry_history(*history, changes);
        const String given                = terminated(document);
        const lantern_telemetry_info info = telemetry_info_of(entry);
        std::uint64_t seq                 = 0;
        lantern_error error               = fresh_error();
        const lantern_status status
            = callbacks().save(callbacks().user, &info, view(given), view(changes), &seq, &error);
        if (auto failed = problem(status, error, "keeping an entry"))
            return std::unexpected(*failed);
        if (seq == 0)
            return lantern::fail(
                lantern::Category::storage, "the app's telemetry store kept an entry without its seq");
        return seq;
    }

    [[nodiscard]] lantern::Result<void> drop(const TelemetryKey& key, std::string_view ended) override
    {
        const Key named(key, Allocator(resource()));
        const String consent = terminated(ended);
        lantern_error error  = fresh_error();
        return done(
            callbacks().drop(callbacks().user, &named.key, view(consent), &error), error, "erasing an entry");
    }

    [[nodiscard]] lantern::Result<String> ended(const TelemetryKey& key, const Allocator& allocator) override
    {
        auto found = text_of(callbacks().ended, key, allocator, "an agreement that ended");
        if (!found)
            return std::unexpected(found.error());
        return *found ? std::move(**found) : String(allocator);
    }

    [[nodiscard]] lantern::Result<void> forget(std::string_view user) override
    {
        const String given  = terminated(user);
        lantern_error error = fresh_error();
        return done(callbacks().forget(callbacks().user, view(given), &error), error,
            "erasing an account's telemetry");
    }

    [[nodiscard]] bool keeps_rankings() const noexcept override
    {
        return callbacks().rankings != nullptr && callbacks().keep_rankings != nullptr;
    }

    [[nodiscard]] lantern::Result<String> rankings(const Allocator& allocator) override
    {
        if (!keeps_rankings())
            return TelemetryStore::rankings(allocator);
        std::optional<String> found;
        lantern_blob_sink sink { &found, allocator, std::numeric_limits<std::size_t>::max(), false };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().rankings(callbacks().user, &sink, &error);
        if (auto failed = problem(status, error, "the rankings"))
            return std::unexpected(*failed);
        return found ? std::move(*found) : String(allocator);
    }

    [[nodiscard]] lantern::Result<void> keep_rankings(std::string_view rankings) override
    {
        if (!keeps_rankings())
            return TelemetryStore::keep_rankings(rankings);
        const String given  = terminated(rankings);
        lantern_error error = fresh_error();
        return done(
            callbacks().keep_rankings(callbacks().user, view(given), &error), error, "keeping the rankings");
    }

  private:
    // A key as the callbacks are given it, over texts of its own.
    struct Key
    {
        String user;
        String console;
        String homebrew;
        lantern_telemetry_key key;

        Key(const TelemetryKey& given, const Allocator& allocator)
            : user(given.user, allocator)
            , console(given.console, allocator)
            , homebrew(given.homebrew, allocator)
            , key { user.c_str(), console.c_str(), homebrew.c_str() }
        {
        }
        Key(const Key&)            = delete;
        Key& operator=(const Key&) = delete;
        Key(Key&&)                 = delete;
        Key& operator=(Key&&)      = delete;
        ~Key()                     = default;
    };

    [[nodiscard]] String terminated(std::string_view value) const
    {
        return String(value, Allocator(resource()));
    }

    template <class Call>
    lantern::Result<std::optional<String>> text_of(
        Call call, const TelemetryKey& key, const Allocator& allocator, const char* what)
    {
        const Key named(key, Allocator(resource()));
        std::optional<String> found;
        lantern_blob_sink sink { &found, allocator, std::numeric_limits<std::size_t>::max(), false };
        lantern_error error         = fresh_error();
        const lantern_status status = call(callbacks().user, &named.key, &sink, &error);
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
        std::string detail = "the app's telemetry store failed: ";
        detail += what;
        return from_callback(status, &error, lantern::Category::storage, detail);
    }
};

bool complete(const lantern_telemetry_callbacks& c) noexcept
{
    return c.entries != nullptr && c.document != nullptr && c.history != nullptr && c.save != nullptr
        && c.drop != nullptr && c.ended != nullptr && c.forget != nullptr;
}

// A store from `impl`, in `object`, a box of its own
template <class Object>
lantern_telemetry_store* give_store(
    Resource* resource, lantern::TelemetryStore* impl, Object* object, lantern_durable_state state)
{
    return box_new<lantern_telemetry_store>(resource,
        lantern_telemetry_store {
            impl, object, [](void* held) noexcept { unbox(static_cast<Object*>(held)); }, state });
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_telemetry_sink_add(
    lantern_telemetry_sink* sink, const lantern_telemetry_info* entry)
{
    if (sink == nullptr || entry == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_telemetry_info given = copy_struct(entry);
    const auto uses                    = uses_of(given.uses);
    const auto sections                = sections_of(given.sections);
    const auto refused                 = sections_of(given.refused);
    const auto stopped_uses            = uses_of(given.stopped_uses);
    const auto stopped_sections        = sections_of(given.stopped_sections);
    if (text(given.user).empty() || text(given.console).empty() || text(given.homebrew).empty()
        || given.seq == 0 || !uses || !sections || !refused || !stopped_uses || !stopped_sections)
        return LANTERN_ERROR_USAGE;
    lantern::StoredTelemetry out(sink->out->get_allocator());
    out.user.assign(text(given.user));
    out.console.assign(text(given.console));
    out.homebrew.assign(text(given.homebrew));
    out.platform.assign(text(given.platform));
    out.consent.assign(text(given.consent));
    out.received = given.received;
    out.device.assign(text(given.device));
    out.device_id.assign(text(given.device_id));
    out.uses             = *uses;
    out.sections         = *sections;
    out.refused          = *refused;
    out.stopped_uses     = *stopped_uses;
    out.stopped_sections = *stopped_sections;
    if (given.rankings_accounts != 0)
        out.rankings_accounts = given.rankings_accounts;
    out.size = given.size;
    out.since.assign(text(given.since));
    if (!given.history_without_limit)
        out.history_days = given.history_days;
    out.history_size = given.history_size;
    out.seq          = given.seq;
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_telemetry_store_create(const lantern_telemetry_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_telemetry_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out                         = nullptr;
    CallbackTelemetryStore* impl = nullptr;
    const lantern_status status  = make_callbacks(callbacks, allocator, complete, &impl, error);
    if (status != LANTERN_OK || impl == nullptr)
        return status;
    *out = give_store(impl->resource(), impl, impl, LANTERN_DURABLE_NOTHING);
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_telemetry_store_create_memory(
    const lantern_allocator* allocator, lantern_telemetry_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<lantern::MemoryTelemetryStore>(resource.get(), Allocator(resource.get()));
    *out       = give_store(resource.get(), impl, impl, LANTERN_DURABLE_NOTHING);
    return ok(error);
}

LANTERN_API lantern_status lantern_telemetry_store_create_durable(lantern_blob_store* blobs, const char* name,
    const lantern_allocator* allocator, lantern_telemetry_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (blobs == nullptr)
        return usage(error, "blobs is NULL");
    if (!blobs->removes())
        return usage(error, "blobs has no remove, which erasing an entry needs");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto opened = lantern::DurableTelemetryStore::open(
        *blobs, name == nullptr ? "telemetry" : std::string_view(name), Allocator(resource.get()));
    if (!opened)
        return fail(error, opened.error());
    const lantern_durable_state state = durable_state_of((*opened)->state());
    auto* held = box_new<std::unique_ptr<lantern::DurableTelemetryStore>>(resource.get(), std::move(*opened));
    *out       = give_store(resource.get(), held->get(), held, state);
    return ok(error);
}

LANTERN_API lantern_durable_state lantern_telemetry_store_state(const lantern_telemetry_store* store)
{
    return store == nullptr ? LANTERN_DURABLE_NOTHING : store->state;
}

LANTERN_API void lantern_telemetry_store_free(lantern_telemetry_store* store)
{
    if (store == nullptr)
        return;
    store->destroy(store->object);
    unbox(store);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
