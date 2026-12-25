// The line for a server's files (§ 25), of the app's own: its callbacks as the C++ library's FileLine.
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include "callbacks.hpp"
#include "internal.hpp"

using namespace lantern_c;

namespace
{

lantern_error fresh_error() noexcept
{
    lantern_error error {};
    error.struct_size = sizeof(lantern_error);
    return error;
}

// The library's views are of whole strings, so that each ends with a NUL as every lantern_str does.
lantern_str whole(std::string_view text) noexcept
{
    return { text.data(), text.size() };
}

lantern_line_caller caller_of(const lantern::LineCaller& caller) noexcept
{
    lantern_line_caller given {};
    given.struct_size = sizeof(given);
    given.key         = whole(caller.key);
    given.account     = whole(caller.account);
    given.device_id   = whole(caller.device_id);
    given.address     = whole(caller.address);
    return given;
}

lantern_line_place empty_place() noexcept
{
    lantern_line_place place {};
    place.struct_size = sizeof(place);
    return place;
}

// The place the app wrote; the C++ library leaves out what is not of its form.
lantern::QueuePlace place_of(const lantern_line_place& given, const lantern::Allocator& allocator)
{
    lantern::QueuePlace out(allocator);
    switch (given.state)
    {
        case LANTERN_PLACE_FREE:
            out.state = lantern::place_free;
            break;
        case LANTERN_PLACE_FULL:
            out.state = lantern::place_full;
            break;
        case LANTERN_PLACE_WAITING:
            out.state = lantern::place_waiting;
            break;
        case LANTERN_PLACE_TURN:
            out.state = lantern::place_turn;
            break;
    }
    if (given.position != 0)
        out.position = given.position;
    if (given.has_wait)
        out.wait = given.wait;
    if (given.retry != 0)
        out.retry = given.retry;
    if (given.keep != 0)
        out.keep = given.keep;
    out.priority = given.priority;
    if (given.has_passes)
        out.passes = given.passes;
    return out;
}

// The app's callbacks, as the C++ library's line.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
class CallbackFileLine final : public lantern::FileLine, public CallbackHolder<lantern_file_line_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] lantern::Result<std::optional<lantern::QueuePlace>> place(const lantern::LineCaller& caller,
        const lantern::LineFile& file, const lantern::Allocator& allocator) override
    {
        const lantern_line_caller who = caller_of(caller);
        lantern_line_file wanted {};
        wanted.struct_size          = sizeof(wanted);
        wanted.sha256               = file.sha256.data();
        wanted.size                 = file.size;
        wanted.length               = file.length;
        wanted.can_wait             = file.can_wait;
        lantern_line_place out      = empty_place();
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().place(callbacks().user, &who, &wanted, &out, &error);
        if (status != LANTERN_OK)
            return std::unexpected(problem(status, error));
        return place_of(out, allocator);
    }

    [[nodiscard]] lantern::Result<lantern::QueuePlace> look(
        const lantern::LineCaller& caller, const lantern::Allocator& allocator) override
    {
        const lantern_line_caller who = caller_of(caller);
        lantern_line_place out        = empty_place();
        lantern_error error           = fresh_error();
        const lantern_status status   = callbacks().look(callbacks().user, &who, &out, &error);
        if (status != LANTERN_OK)
            return std::unexpected(problem(status, error));
        return place_of(out, allocator);
    }

    [[nodiscard]] lantern::Result<void> leave(const lantern::LineCaller& caller) override
    {
        const lantern_line_caller who = caller_of(caller);
        lantern_error error           = fresh_error();
        const lantern_status status   = callbacks().leave(callbacks().user, &who, &error);
        if (status != LANTERN_OK)
            return std::unexpected(problem(status, error));
        return {};
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::QueuePlace>> use_pass(
        const lantern::LineCaller& caller, const lantern::Allocator& allocator) override
    {
        if (callbacks().use_pass == nullptr)
            return std::nullopt;
        const lantern_line_caller who = caller_of(caller);
        lantern_line_place out        = empty_place();
        lantern_error error           = fresh_error();
        const lantern_status status   = callbacks().use_pass(callbacks().user, &who, &out, &error);
        if (status == LANTERN_ABSENT)
            return std::nullopt;
        if (status != LANTERN_OK)
            return std::unexpected(problem(status, error));
        return place_of(out, allocator);
    }

  private:
    // What a callback that failed made of it: with an HTTP status, it is the answer.
    static lantern::Error problem(lantern_status status, const lantern_error& error)
    {
        lantern::Error out
            = from_callback(status, &error, lantern::Category::storage, "the app's line failed");
        out.set_status(error.http_status);
        out.set_retry_after(error.retry_after);
        return out;
    }
};

} // namespace

struct lantern_file_line
{
    CallbackFileLine* impl;
};

lantern::FileLine* lantern_c::line_of(lantern_file_line* line) noexcept
{
    return line == nullptr ? nullptr : line->impl;
}

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_file_line_create(const lantern_file_line_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_file_line** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out                        = nullptr;
    CallbackFileLine* impl      = nullptr;
    const lantern_status status = make_callbacks(
        callbacks, allocator,
        [](const lantern_file_line_callbacks& c) {
            return c.place != nullptr && c.look != nullptr && c.leave != nullptr;
        },
        &impl, error);
    if (status != LANTERN_OK || impl == nullptr)
        return status;
    *out = box_new<lantern_file_line>(impl->resource(), lantern_file_line { impl });
    return LANTERN_OK;
}

LANTERN_API void lantern_file_line_free(lantern_file_line* line)
{
    if (line == nullptr)
        return;
    unbox(line->impl);
    unbox(line);
}

LANTERN_API void lantern_server_set_line(const lantern_server* server, lantern_file_line* line)
{
    if (server != nullptr)
        server->server.set_line(line_of(line));
}

LANTERN_API lantern_status lantern_server_turn_came(
    const lantern_server* server, lantern_str key, uint32_t hold, lantern_error* error)
{
    if (server == nullptr || (key.data == nullptr && key.size != 0))
        return usage(error, "server and key are required");
    if (auto told = server->server.turn_came(std::string_view(key.data, key.size), hold); !told)
        return fail(error, told.error());
    return ok(error);
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
