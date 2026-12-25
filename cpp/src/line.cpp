// The line for a server's files (SPEC.md § 25): what is read of a place in it, and the client's part of it,
// when a file is asked for and by whom.
#include <lantern/line.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <utility>

#include <lantern/client.hpp>

#include "client_internal.hpp"

namespace lantern
{

using std::chrono::milliseconds;

namespace
{

// How often a wait looks whether an event ended it, and tells the watch.
constexpr milliseconds nap { 200 };
constexpr milliseconds told_every { 1000 };
// How long a download that waits sleeps before it looks again, while another one asks for all.
constexpr milliseconds look { 1000 };

std::optional<std::uint64_t> within(
    std::optional<std::uint64_t> value, std::uint64_t least, std::uint64_t most) noexcept
{
    return value && *value >= least && *value <= most ? value : std::nullopt;
}

std::uint64_t retry_of(const QueuePlace& place) noexcept
{
    return place.retry.value_or(queue_retry);
}

// read_place(), of a state that is known.
QueuePlace read_known(const QueuePlace& said, const Allocator& allocator)
{
    const bool waits = said.state == place_waiting;
    const bool full  = said.state == place_full;
    QueuePlace out(allocator);
    out.state  = said.state;
    out.passes = within(said.passes, 0, 1000);
    if (waits || full)
    {
        out.position = within(said.position, 1, 1'000'000);
        out.wait     = within(said.wait, 0, 604'800);
    }
    if (waits)
    {
        const auto retry = within(said.retry, 1, 300).value_or(queue_retry);
        out.retry        = retry;
        out.keep         = within(said.keep, 60, 86'400).value_or(2 * retry);
        out.priority     = said.priority.value_or(false);
    }
    return out;
}

} // namespace

std::optional<QueuePlace> read_place(const QueuePlace& said, const Allocator& allocator)
{
    if (said.state != place_waiting && said.state != place_full && said.state != place_free
        && said.state != place_turn)
        return std::nullopt;
    return read_known(said, allocator);
}

QueuePlace read_refused_place(
    const std::optional<QueuePlace>& said, std::uint32_t retry_after, const Allocator& allocator)
{
    QueuePlace refused(allocator);
    if (said && said->state == place_waiting)
        refused = *said;
    refused.state = place_waiting;
    if (!within(refused.retry, 1, 300) && retry_after != 0)
    {
        refused.retry.reset();
        auto read = read_known(refused, allocator);
        if (!within(refused.keep, 60, 86'400))
            read.keep = 2 * std::uint64_t { retry_after };
        read.retry = retry_after;
        return read;
    }
    return read_known(refused, allocator);
}

bool may_take(const std::optional<QueuePlace>& place, std::chrono::seconds waited, bool told) noexcept
{
    return !place || place->state != place_waiting || told
        || (waited.count() >= 0 && static_cast<std::uint64_t>(waited.count()) >= retry_of(*place));
}

// What the clients of a server share.

std::optional<QueuePlace> ServerLine::place(const Allocator& allocator) const
{
    const std::scoped_lock lock(mutex_);
    if (!place_)
        return std::nullopt;
    return QueuePlace(*place_, allocator);
}

void ServerLine::said(std::optional<QueuePlace> place)
{
    const std::scoped_lock lock(mutex_);
    if (place)
        place_.emplace(*place, allocator_);
    else
        place_.reset();
    told_ = false;
    ++reads_;
    if (place_ && place_->state == place_waiting)
        again_ = now() + std::chrono::seconds(retry_of(*place_));
    if (!place_ || place_->state != place_full) // one asks first when all would wait again
        asker_ = nullptr;
}

void ServerLine::turn_came()
{
    const std::scoped_lock lock(mutex_);
    told_ = true;
}

bool ServerLine::told() const
{
    const std::scoped_lock lock(mutex_);
    return told_;
}

std::uint64_t ServerLine::reads() const
{
    const std::scoped_lock lock(mutex_);
    return reads_;
}

std::optional<milliseconds> ServerLine::left(const void* who)
{
    const std::scoped_lock lock(mutex_);
    if (asker_ != nullptr && asker_ != who)
        return look;
    if (!place_ || place_->state != place_waiting)
    {
        if (place_ && place_->state == place_full)
            asker_ = who;
        return std::nullopt;
    }
    const auto left = std::chrono::ceil<milliseconds>(again_ - now());
    if (!told_ && left.count() > 0)
        return left;
    asker_ = who;
    return milliseconds(0);
}

void ServerLine::served(const void* who)
{
    const std::scoped_lock lock(mutex_);
    if (asker_ != who && (!place_ || place_->state == place_waiting))
        return;
    place_.reset();
    told_  = false;
    asker_ = nullptr;
    ++reads_;
}

void ServerLine::put_off(const void* who, std::chrono::seconds wait)
{
    const std::scoped_lock lock(mutex_);
    if (asker_ != who)
        return;
    again_ = now() + wait;
    told_  = false;
    asker_ = nullptr;
}

void ServerLine::release(const void* who)
{
    const std::scoped_lock lock(mutex_);
    if (asker_ == who)
        asker_ = nullptr;
}

void ServerLine::waits()
{
    const std::scoped_lock lock(mutex_);
    ++waiting_;
}

bool ServerLine::waits_no_more()
{
    const std::scoped_lock lock(mutex_);
    return --waiting_ == 0;
}

// The client's part.

Read<QueuePlace> Client::ask_queue(Method method, std::string_view path)
{
    if (auto ok = ready(Family::queue); !ok)
        return std::unexpected(ok.error());
    const auto url = api_url(path);
    auto said      = read<QueuePlace>(method, *url,
             [](std::string_view text, const DecodeOptions& options) { return read_queue_place(text, options); });
    if (!said)
        return said;
    std::optional<QueuePlace> place;
    if (const std::optional<QueuePlace>& document = *said; document)
        place = read_place(*document, allocator_);
    if (line_ != nullptr)
        line_->said(place);
    return place;
}

Read<QueuePlace> Client::queue_place()
{
    return ask_queue(Method::get, "/queue");
}

Read<QueuePlace> Client::use_queue_pass()
{
    return ask_queue(Method::put, "/queue/pass");
}

Result<void> Client::leave_queue()
{
    if (auto ok = ready(Family::queue); !ok)
        return ok;
    const auto url = api_url("/queue");
    Call call;
    call.method = Method::delete_;
    call.url    = *url;
    if (auto left = expect(call); !left)
        return std::unexpected(left.error());
    if (line_ != nullptr)
        line_->said(std::nullopt);
    return {};
}

bool Client::queues() const noexcept
{
    return line_ != nullptr && watch_ != nullptr;
}

// What a 503 `queued` says, and in how many seconds the file is asked for again.
std::uint32_t Client::queued_refused(const std::optional<QueuePlace>& said, std::uint32_t retry_after)
{
    auto place       = read_refused_place(said, retry_after, allocator_);
    const auto retry = static_cast<std::uint32_t>(
        std::min<std::uint64_t>(retry_of(place), std::numeric_limits<std::uint32_t>::max()));
    if (line_ != nullptr)
        line_->said(std::move(place));
    return retry;
}

// § 25.5: before the bytes of a file are asked for, waits until this device may, however long; true then.
// False once `at_most` passed, after which another source may be asked. One download asks for all: `who`,
// until its file's answer. An error when the app gives up (Code::queued), or for what stops the server.
Result<bool> Client::wait_turn(const Asker& asker, const Digest& file, const std::atomic<bool>* stop,
    std::optional<milliseconds> at_most)
{
    if (!queues())
        return true;
    const void* who = &asker;
    struct Waits
    {
        explicit Waits(ServerLine& of)
            : line(&of)
        {
            line->waits();
        }
        Waits(const Waits&)            = delete;
        Waits& operator=(const Waits&) = delete;
        Waits(Waits&&)                 = delete;
        Waits& operator=(Waits&&)      = delete;
        ~Waits() { static_cast<void>(end()); }
        bool end() { return line != nullptr && std::exchange(line, nullptr)->waits_no_more(); }
        ServerLine* line;
    } waits(*line_);
    // The app gave up: the place goes back when nothing else waits (L-25.5-6)
    const auto given_up = [&](Error why) -> Result<bool>
    {
        // Best effort: a place not given back ends by itself after `keep` seconds
        if (waits.end() && line_->place(allocator_) && !leave_queue())
            line_->said(std::nullopt);
        return std::unexpected(why);
    };
    const auto stopped = Error::make(Category::usage, "the download was stopped");
    std::optional<std::uint64_t> seen;
    milliseconds untold { 0 };
    while (const auto left = line_->left(who))
    {
        const auto place = line_->place(allocator_);
        if (const auto reads = line_->reads(); place && place->state == place_waiting && seen != reads)
        {
            seen = reads;
            if (!watch_->queued(*place))
            {
                line_->release(who);
                Error error = Error::from_status(503);
                error.set_code(Code::queued, "queued");
                error.set_title("Waiting for its turn");
                error.set_retry_after(static_cast<std::uint32_t>(
                    std::max<std::int64_t>(std::chrono::ceil<std::chrono::seconds>(*left).count(), 1)));
                return given_up(error);
            }
        }
        if (left->count() > 0)
        {
            if (stop != nullptr && stop->load(std::memory_order_relaxed))
                return std::unexpected(stopped); // another thread's doing: the file may go on
            if (at_most && at_most->count() <= 0)
                return false;
            if (untold.count() <= 0)
            {
                watch_->heard({ .file = file, .from = BytesFrom::server, .pace = {}, .wait = *left });
                untold = told_every;
            }
            const auto time = std::min({ nap, *left, at_most.value_or(nap) });
            if (!watch_->pause(time))
            {
                if (stop != nullptr && stop->load(std::memory_order_relaxed))
                    return std::unexpected(stopped); // set during the pause
                return given_up(stopped);
            }
            untold -= time;
            if (at_most)
                *at_most -= time;
            continue;
        }
        if (line_->told())
            return true;
        if (const auto said = queue_place(); !said)
        {
            const Error& error   = said.error();
            const Category about = error.category();
            if (about == Category::transport
                || (about == Category::protocol && error.code() != Code::maintenance
                    && (error.status() >= 500 || error.status() == 429)))
            {
                // Nobody answers: later. An answer that asks for years is no better
                line_->put_off(who,
                    std::chrono::seconds(std::clamp<std::uint32_t>(error.retry_after(), queue_retry, 3600)));
                continue;
            }
            if (error.code() != Code::maintenance && about != Category::refused && about != Category::memory)
                return true; // it does not say: the file's own answer will
            line_->release(who);
            return std::unexpected(error); // or another key than the pinned one
        }
    }
    return true;
}

// The answer to a file asked for by `who`.
void Client::turn_answered(const void* who, std::uint16_t status)
{
    if (status == 200 || status == 206)
        line_->served(who);
    else if (status == 503)
        line_->put_off(who, std::chrono::seconds(1)); // problem() reads for how long
    else
        line_->release(who);
}

} // namespace lantern
