// What slows a download (§ 5.10, § 6.7): what a server says of its own pace,
// and what an app measured (cpp/include/lantern/transfers.hpp).
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/telemetry.hpp>
#include <lantern/transfers.hpp>

#include "callbacks.hpp"

using namespace lantern_c;

namespace
{

using lantern::Allocator;
using lantern::MeasuredDownload;
using lantern::PaceOn;
using lantern::PaceWord;
using lantern::SlowCause;
using lantern::TransferLink;
using lantern::TransferStorage;

// The words of the header are the enums' places, after its NONE and UNSAID
static_assert(static_cast<int>(PaceWord::limited) + 1 == LANTERN_PACE_LIMITED);
static_assert(static_cast<int>(PaceWord::cold) + 1 == LANTERN_PACE_COLD);
static_assert(static_cast<int>(PaceOn::account) + 1 == LANTERN_PACE_ON_ACCOUNT);
static_assert(static_cast<int>(PaceOn::device) + 1 == LANTERN_PACE_ON_DEVICE);
static_assert(static_cast<int>(lantern::BytesFrom::server) == LANTERN_BYTES_FROM_SERVER);
static_assert(static_cast<int>(lantern::BytesFrom::peer) == LANTERN_BYTES_FROM_PEER);
static_assert(static_cast<int>(SlowCause::network) == LANTERN_SLOW_NETWORK);
static_assert(static_cast<int>(SlowCause::storage) == LANTERN_SLOW_STORAGE);
static_assert(lantern::slow_causes.size() == LANTERN_SLOW_CAUSES);
static_assert(static_cast<int>(TransferLink::unknown) == LANTERN_TRANSFER_LINK_UNKNOWN);
static_assert(static_cast<int>(TransferLink::wired) == LANTERN_TRANSFER_LINK_WIRED);
static_assert(static_cast<int>(TransferStorage::unknown) == LANTERN_TRANSFER_STORAGE_UNKNOWN);
static_assert(static_cast<int>(TransferStorage::card) == LANTERN_TRANSFER_STORAGE_CARD);
static_assert(lantern::transfer_weeks == LANTERN_TRANSFER_WEEKS);

lantern_pace pace_of(const std::optional<lantern::Pace>& pace) noexcept
{
    lantern_pace out {};
    if (!pace)
        return out;
    out.word    = static_cast<lantern_pace_word>(pace->word) + 1;
    out.on      = pace->on ? static_cast<lantern_pace_on>(*pace->on) + 1 : LANTERN_PACE_ON_UNSAID;
    out.ends_in = pace->ends_in.value_or(0);
    return out;
}

// More than any download lasts, and nothing overflows with it
std::chrono::milliseconds time_of(std::uint64_t milliseconds) noexcept
{
    constexpr std::uint64_t most = std::uint64_t { 1 } << 48U;
    return std::chrono::milliseconds(static_cast<std::int64_t>(std::min(milliseconds, most)));
}

// What was measured, without its week and what it went over
MeasuredDownload measured(const lantern_measured_download& download) noexcept
{
    MeasuredDownload out;
    out.bytes  = download.bytes;
    out.lasted = time_of(download.lasted_ms);
    std::ranges::transform(download.spent_ms, out.spent.begin(), time_of);
    return out;
}

} // namespace

void PaceCalls::heard(const lantern::PaceHeard& said)
{
    lantern_pace_heard out {};
    out.struct_size = sizeof(out);
    std::ranges::copy(said.file, std::begin(out.file));
    out.from    = static_cast<lantern_bytes_from>(said.from);
    out.pace    = pace_of(said.pace);
    out.wait_ms = static_cast<std::uint64_t>(std::max<std::int64_t>(said.wait.count(), 0));
    callbacks_->heard(callbacks_->user, &out);
}

bool PaceCalls::pause(std::chrono::milliseconds time)
{
    if (callbacks_->pause == nullptr)
        return lantern::PaceWatch::pause(time);
    return callbacks_->pause(callbacks_->user, static_cast<std::uint32_t>(time.count()));
}

bool PaceCalls::maintenance(const lantern::Maintenance& said)
{
    return callbacks_->maintenance != nullptr && callbacks_->maintenance(callbacks_->user, wrap(&said));
}

bool PaceCalls::queued(const lantern::QueuePlace& place)
{
    return callbacks_->queued == nullptr || callbacks_->queued(callbacks_->user, wrap(&place));
}

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
extern "C" {

LANTERN_API bool lantern_read_pace(const char* header, size_t size, lantern_pace* out)
{
    const auto read = header == nullptr ? std::nullopt : lantern::read_pace(std::string_view(header, size));
    if (out != nullptr)
        *out = pace_of(read);
    return read.has_value();
}

LANTERN_API lantern_status lantern_pace_watch_create(const lantern_pace_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_pace_watch** out, lantern_error* error)
{
    return make_callbacks(
        callbacks, allocator, [](const lantern_pace_callbacks& c) { return c.heard != nullptr; }, out, error);
}

LANTERN_API void lantern_pace_watch_free(lantern_pace_watch* watch)
{
    unbox(watch);
}

LANTERN_API lantern_status lantern_server_maintenance_create(
    const lantern_allocator* allocator, lantern_server_maintenance** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    *out = box_new<lantern_server_maintenance>(resource.get(), Allocator(resource.get()));
    return ok(error);
}

LANTERN_API void lantern_server_maintenance_free(lantern_server_maintenance* maintenance)
{
    unbox(maintenance);
}

LANTERN_API lantern_status lantern_server_line_create(
    const lantern_allocator* allocator, lantern_server_line** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    *out = box_new<lantern_server_line>(resource.get(), Allocator(resource.get()));
    return ok(error);
}

LANTERN_API void lantern_server_line_free(lantern_server_line* line)
{
    unbox(line);
}

LANTERN_API const char* lantern_slow_cause_word(lantern_slow_cause cause)
{
    if (cause < 0 || cause >= LANTERN_SLOW_CAUSES)
        return "";
    return lantern::slow_cause_word(static_cast<SlowCause>(cause)).data(); // its words are literals
}

LANTERN_API lantern_slow_cause lantern_slow_cause_of(const lantern_pace* pace)
{
    if (pace == nullptr || pace->word < LANTERN_PACE_LIMITED || pace->word > LANTERN_PACE_COLD)
        return LANTERN_SLOW_NETWORK;
    const lantern::Pace said { .word = static_cast<PaceWord>(pace->word - 1) };
    return static_cast<lantern_slow_cause>(lantern::slow_cause_of(said));
}

LANTERN_API bool lantern_download_counts(const lantern_measured_download* download)
{
    return download != nullptr && lantern::counts(measured(*download));
}

LANTERN_API bool lantern_download_slowed_by(
    const lantern_measured_download* download, lantern_slow_cause* out)
{
    if (download == nullptr || out == nullptr)
        return false;
    const auto cause = lantern::slowed_by(measured(*download));
    if (cause)
        *out = static_cast<lantern_slow_cause>(*cause);
    return cause.has_value();
}

LANTERN_API lantern_status lantern_telemetry_draft_set_transfers(lantern_telemetry_draft* draft,
    const char* this_week, const lantern_measured_download* downloads, size_t count, lantern_error* error)
{
    if (draft == nullptr || (downloads == nullptr && count != 0))
        return usage(error, "draft and downloads are required");
    const auto today = lantern::iso_week_start(text(this_week));
    if (!today)
        return usage(error, "this_week is not a week of lantern_iso_week()");
    const Allocator memory = draft->document.uses.get_allocator();
    lantern::Vector<MeasuredDownload> kept(memory);
    kept.reserve(count);
    for (const lantern_measured_download& one : std::span(downloads, count))
    {
        const auto week = lantern::iso_week_start(text(one.week));
        if (!week)
            return usage(error, "a download's week is not one of lantern_iso_week()");
        if (one.link < LANTERN_TRANSFER_LINK_UNKNOWN || one.link > LANTERN_TRANSFER_LINK_WIRED
            || one.storage < LANTERN_TRANSFER_STORAGE_UNKNOWN || one.storage > LANTERN_TRANSFER_STORAGE_CARD
            || (one.has_bars && one.bars > 3))
            return usage(error, "a download's link, storage or bars are not ones the library knows");
        MeasuredDownload& made = kept.emplace_back(measured(one));
        made.week              = *week;
        made.link              = static_cast<TransferLink>(one.link);
        made.storage           = static_cast<TransferStorage>(one.storage);
        if (one.has_bars)
            made.bars = one.bars;
    }
    draft->document.transfers.emplace(lantern::transfers_section(kept, *today, memory), memory);
    return ok(error);
}

} // extern "C"
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
