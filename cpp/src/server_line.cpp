// The line for a server's files, on the server's side (SPEC.md § 25): what the application's line is asked,
// and what is said of it.
#include <algorithm>

#include <lantern/file_line.hpp>
#include <lantern/server.hpp>

#include "server_internal.hpp"

namespace lantern
{

using detail::Answer;
using detail::Caller;
using detail::ProblemError;
using detail::ServerState;

namespace
{

// The least and the most a turn waits for its device, in seconds (§ 18.2).
constexpr std::uint32_t least_hold = 10;
constexpr std::uint32_t most_hold  = 600;

// Who the line knows a caller by, and what its views show.
struct Known
{
    String key;
    String address;
    LineCaller caller;

    Known(const ServerState& state, const ServerRequest& request, const Caller& who)
        : key(detail::line_key(state, request, who))
        , address(detail::plain_address(request.remote, state.allocator))
        , caller { key, who.name, who.device_id, address }
    {
    }
    Known(const Known&)            = delete;
    Known& operator=(const Known&) = delete;
    Known(Known&&)                 = delete;
    Known& operator=(Known&&)      = delete;
    ~Known()                       = default;
};

// What is said of a place (§ 25.1, § 25.2): only what goes with its state and is of its form. One that waits
// always has its retry, and its keep, twice as long at least. Nothing for a state § 25.2 does not have.
std::optional<QueuePlace> said_of(const QueuePlace& place, const Allocator& allocator)
{
    auto said = read_place(place, allocator);
    if (!said)
        return std::nullopt;
    if (said->state == place_waiting)
        said->keep
            = std::max<std::uint64_t>({ said->keep.value_or(0), said->retry.value_or(queue_retry) * 2, 60 });
    if (!said->priority.value_or(false))
        said->priority.reset();
    return said;
}

// The answer the line gives by failing, or nothing when its failure is its own.
std::optional<ProblemError> refusal(const ServerState& state, const Error& error)
{
    if (error.status() < 400 || error.status() > 599)
        return std::nullopt;
    ProblemError problem = detail::make_problem(
        state, error.status(), error.effective_code(), error.detail(), "The line refused it");
    if (error.retry_after() != 0)
        problem.headers.set("Retry-After", detail::number_text(error.retry_after(), state.allocator));
    return problem;
}

ProblemError failure(const ServerState& state, const Error& error)
{
    auto refused = refusal(state, error);
    return refused ? std::move(*refused) : detail::internal_error(state);
}

// The answer to a client that waits (L-25.1-2).
ProblemError queued(const ServerState& state, QueuePlace&& place)
{
    ProblemError problem = detail::make_problem(state, 503, Code::queued,
        "Others are served first. It begins by itself when its turn comes.", "Waiting for its turn");
    problem.headers.set(
        "Retry-After", detail::number_text(place.retry.value_or(queue_retry), state.allocator));
    problem.headers.set("Lantern-Pace", "busy");
    problem.headers.set("Cache-Control", "no-store");
    problem.queue = std::move(place);
    return problem;
}

// Where the caller's device stands, which is of the moment (L-25.2-4).
Answer say_place(const ServerState& state, const ServerRequest& request, const QueuePlace& place)
{
    const auto said = said_of(place, state.allocator);
    if (!said)
        return std::unexpected(detail::internal_error(state));
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    detail::write_place(w, *said);
    w.end_object();
    ServerResponse response = detail::json_response(state, request, std::move(out), 200, false);
    response.headers.set("Cache-Control", "no-store");
    return response;
}

} // namespace

bool can_wait(std::string_view header) noexcept
{
    header = detail::trim(header);
    if (!header.starts_with("?1"))
        return false;
    header.remove_prefix(2);
    while (header.starts_with(' '))
        header.remove_prefix(1);
    return header.empty()
        || (header.starts_with(';')
            && std::ranges::all_of(header, [](char c) { return c >= ' ' && c <= '~'; }));
}

namespace detail
{

String line_key(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    String key(state.allocator);
    if (!caller.device_id.empty())
    {
        key.assign("d:");
        key.append(caller.device_id);
        return key;
    }
    String who(state.uid, state.allocator);
    who.push_back(' ');
    who.append(slot_key(state, request));
    const auto hex = to_hex(Sha256::of(who));
    key.assign("h:");
    key.append(hex.data(), 32);
    return key;
}

void write_place(json::Writer& w, const QueuePlace& said)
{
    w.key("state");
    w.string(said.state);
    const auto number = [&](std::string_view name, const std::optional<std::uint64_t>& value)
    {
        if (!value)
            return;
        w.key(name);
        w.number(*value);
    };
    number("position", said.position);
    number("wait", said.wait);
    number("retry", said.retry);
    number("keep", said.keep);
    if (said.priority)
    {
        w.key("priority");
        w.boolean(*said.priority);
    }
    number("passes", said.passes);
}

std::optional<ProblemError> check_line(const ServerState& state, const ServerRequest& request,
    const Caller& caller, const LibraryFile& file, ServerResponse& response)
{
    FileLine* const line = state.line.load();
    if (line == nullptr || request.method != "GET" || response.status >= 300 || !response.file
        || response.file->length == 0)
        return std::nullopt;
    LineFile wanted;
    wanted.sha256   = file.sha256;
    wanted.size     = file.size;
    wanted.length   = response.file->length;
    wanted.can_wait = can_wait(request.header("Lantern-Queue").value_or(std::string_view {}));
    const Known known(state, request, caller);
    const auto place = line->place(known.caller, wanted, state.allocator);
    // A line that fails costs nobody its file
    if (!place)
        return refusal(state, place.error());
    if (!*place)
        return std::nullopt;
    auto said = said_of(**place, state.allocator);
    if (!said || said->state != place_waiting)
        return std::nullopt;
    if (wanted.can_wait)
        return queued(state, std::move(*said));
    // The bytes are sent to who cannot wait (L-25.1-5); what the app says of its own limits goes first
    if (!response.headers.get("Lantern-Pace"))
        response.headers.set("Lantern-Pace", "busy");
    return std::nullopt;
}

Answer queue_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    FileLine* const line = state.line.load();
    if (line == nullptr)
        return std::unexpected(not_found(state, "This server does not offer it."));
    const Known known(state, request, caller);
    if (request.method == "DELETE")
    {
        if (const auto left = line->leave(known.caller); !left)
            return std::unexpected(failure(state, left.error()));
        ServerResponse response = no_content(state, request);
        response.headers.set("Cache-Control", "no-store");
        return response;
    }
    const auto place = line->look(known.caller, state.allocator);
    if (!place)
        return std::unexpected(failure(state, place.error()));
    return say_place(state, request, *place);
}

Answer queue_pass_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    FileLine* const line = state.line.load();
    if (line == nullptr)
        return std::unexpected(not_found(state, "This server does not offer it."));
    const Known known(state, request, caller);
    const auto place = line->use_pass(known.caller, state.allocator);
    if (!place)
        return std::unexpected(failure(state, place.error()));
    if (!*place)
        return std::unexpected(make_problem(
            state, 409, Code::conflict, "This device has no place to put forward, or no pass is left."));
    return say_place(state, request, **place);
}

} // namespace detail

FileLine* Server::line() const noexcept
{
    return state_->line.load();
}

void Server::set_line(FileLine* line) const noexcept
{
    state_->line.store(line);
}

Result<void> Server::turn_came(std::string_view key, std::uint32_t hold) const
{
    if (hold < least_hold || hold > most_hold)
        return fail(Category::usage, "turn: a turn waits 10 to 600 seconds for its device (SPEC.md 18.2)");
    detail::record_turn(*state_, key, hold);
    return {};
}

} // namespace lantern
