// What slows a download (SPEC.md § 5.10, § 6.7): the server, the network, the
// console's own work, or its storage.
//
// A server says of itself, with the bytes of a file, that it holds them back,
// is busy, or reads them from a slower place (Lantern-Pace); and with a 429 or
// a 503, that a client come back later (Annex B.2). A PaceWatch in the
// client's configuration hears both.
//
// An app that measures its downloads finds the cause of each here, and makes
// of several the section `transfers` of telemetry, which leaves only for a
// user who agreed to it (telemetry.hpp):
//
//     MeasuredDownload done;
//     done.bytes  = …;                         // from this server and its mirrors, never from a peer
//     done.lasted = …;                         // without the pauses, the sleep and the waits asked for
//     done.spent_on(slow_cause_of(pace)) += …; // while it waited for bytes; and processing, storage
//     done.week = iso_monday(today);
//     if (counts(done))
//         keep(done);                          // four weeks of them, on the device
//     document.transfers = transfers_section(kept, today, allocator);
//
// Test vectors: vectors/transfers.json.
#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/error.hpp>
#include <lantern/memory.hpp>
#include <lantern/sha256.hpp>
#include <lantern/types.hpp>

namespace lantern
{

enum class PaceWord : std::uint8_t
{
    limited, // the server holds the bytes back
    busy, // others download too
    cold, // the file comes from a slower place
};

// Whose limit it is; the server's own, or not said, without it.
enum class PaceOn : std::uint8_t
{
    account,
    device,
};

// What a server says of the bytes it sends. `on` and `ends_in` go with `limited` alone.
struct Pace
{
    PaceWord word                        = PaceWord::limited;
    std::optional<PaceOn> on             = std::nullopt;
    std::optional<std::uint32_t> ends_in = std::nullopt; // in how many seconds the limit ends, a week at most

    friend bool operator==(const Pace&, const Pace&) = default;
};

// A Lantern-Pace header; nothing for one that cannot be read, one past 256 bytes and a word this library does
// not know. A parameter it does not know, or not of its form, is left out (L-6.7-7).
[[nodiscard]] std::optional<Pace> read_pace(std::string_view header) noexcept;
// The header's value for `pace`. Category::usage for one that § 6.7 has no way to write: `on` or `ends_in`
// without `limited`, a limit that ends in 0 seconds or in more than a week.
[[nodiscard]] Result<String> write_pace(const Pace& pace, const Allocator& allocator = {});

enum class BytesFrom : std::uint8_t
{
    server,
    mirror,
    peer, // such a download is not told in telemetry (L-5.10-59)
};

// What was heard of the file whose SHA-256 is `file`: what the one that sends it says of itself as its bytes
// begin, nothing when it says nothing; or, with `wait`, that it asked to come back later, and the time left.
struct PaceHeard
{
    Digest file {};
    BytesFrom from = BytesFrom::server;
    std::optional<Pace> pace;
    std::chrono::milliseconds wait { 0 };
};

// Hears what slows the files a client reads (ClientConfig::pace), on the thread that reads them: one watch
// may serve several clients if it is safe to use from their threads.
//
// It is a hint for people: show it only once the app saw for itself that it waits for the network (§ 6.7).
class PaceWatch
{
  public:
    PaceWatch()                            = default;
    PaceWatch(const PaceWatch&)            = default;
    PaceWatch(PaceWatch&&)                 = default;
    PaceWatch& operator=(const PaceWatch&) = default;
    PaceWatch& operator=(PaceWatch&&)      = default;
    virtual ~PaceWatch()                   = default;

    // As the bytes of each request begin, and once a second while a wait goes on.
    virtual void heard(const PaceHeard& said) = 0;
    // Lets `time` pass, a fifth of a second at most, in a wait the server asked for. False gives the download
    // up, as when its user cancels it. It sleeps unless the app has something better.
    [[nodiscard]] virtual bool pause(std::chrono::milliseconds time);
    // The server is in maintenance (§ 4.4) and stopped a file: asked then, and each time it still is once
    // `said.retry` passed. True waits for its end, however long (`longest_wait` does not count), and goes on
    // from where the file stopped; false gives the error back, Code::maintenance: what came is kept, and the
    // next call goes on from it. The waits are heard and paused as the others.
    [[nodiscard]] virtual bool maintenance(const Maintenance& said);
    // A file waits for its turn (§ 25), with ClientConfig::line: asked each time the server says where this
    // device stands. True waits, however long, and the file then begins, or goes on from where it stopped, by
    // itself. False gives the place back and the error Code::queued: what came is kept.
    [[nodiscard]] virtual bool queued(const QueuePlace& place);
};

// What slowed a download, in the specification's order.
enum class SlowCause : std::uint8_t
{
    network, // it waited for bytes, and the server said nothing of itself
    limited,
    busy,
    cold,
    processing, // it decrypted, decompressed or checked
    storage, // it wrote
};
inline constexpr std::array slow_causes { SlowCause::network, SlowCause::limited, SlowCause::busy,
    SlowCause::cold, SlowCause::processing, SlowCause::storage };

// The word a document has for it.
[[nodiscard]] std::string_view slow_cause_word(SlowCause cause) noexcept;
// What the time spent waiting for bytes counts as, after what their server said last.
[[nodiscard]] SlowCause slow_cause_of(const std::optional<Pace>& pace) noexcept;

enum class TransferLink : std::uint8_t
{
    unknown, // or it changed during the download
    wifi,
    wired,
};

enum class TransferStorage : std::uint8_t
{
    unknown, // or it changed during the download
    internal,
    card,
};

// A download that ended, as its app measured it.
struct MeasuredDownload
{
    // What this server and the mirrors it names gave (L-5.10-59).
    std::uint64_t bytes = 0;
    // From its first request to its last byte written, without the pauses, the console's sleep and the waits
    // the server asked for.
    std::chrono::milliseconds lasted { 0 };
    // The part of it that went to each of slow_causes.
    std::array<std::chrono::milliseconds, slow_causes.size()> spent {};
    // The Monday of the week it ended, in the console's own time zone (iso_monday()): the day is not kept.
    std::chrono::sys_days week;
    TransferLink link = TransferLink::unknown;
    std::optional<std::uint8_t> bars; // the Wi-Fi's, 0 to 3
    TransferStorage storage = TransferStorage::unknown;

    [[nodiscard]] std::chrono::milliseconds& spent_on(SlowCause cause) noexcept
    {
        return spent[static_cast<std::size_t>(cause)];
    }

    friend bool operator==(const MeasuredDownload&, const MeasuredDownload&) = default;
};

// The weeks a section covers at most, and what a download gave and lasted, at least, to count in it.
inline constexpr int transfer_weeks = 4;
inline constexpr std::uint64_t counted_bytes { 200'000'000 };
inline constexpr std::chrono::seconds counted_time { 60 };

// Whether a download is long enough to say something (L-5.10-60).
[[nodiscard]] bool counts(const MeasuredDownload& download) noexcept;
// The cause that took 70 % of the time or more; nothing when none did (L-5.10-62).
[[nodiscard]] std::optional<SlowCause> slowed_by(const MeasuredDownload& download) noexcept;

// The Monday of a day's week.
[[nodiscard]] std::chrono::sys_days iso_monday(std::chrono::year_month_day day) noexcept;

// The section `transfers` of the week of `today`, in the console's own time zone, and of the three before.
// Downloads that do not count, or of earlier weeks, are left out: an app may forget those.
[[nodiscard]] TelemetryTransfers transfers_section(std::span<const MeasuredDownload> downloads,
    std::chrono::year_month_day today, const Allocator& allocator = {});

namespace detail
{

// The waits one server or mirror asked for since it last gave a byte (Annex B.2).
struct Later
{
    using Time = std::chrono::steady_clock::time_point;

    std::optional<Time> until;
    std::optional<Pace> pace; // what it said of itself with the last one
    std::chrono::milliseconds waited { 0 };
    unsigned tries = 0;

    // Whether `error` asks to come back later, and to wait `at_most` in all: `until` is then when.
    [[nodiscard]] bool asked(
        const Error& error, const std::optional<Pace>& said, Time now, std::chrono::seconds at_most) noexcept;
    [[nodiscard]] std::chrono::milliseconds left(Time now) const noexcept;
};

} // namespace detail

// Leaves out the causes that this library does not know, and the groups of a link or a storage that it does
// not (L-5.10-63): for what a server receives, and what a client reads back.
void keep_known(TelemetryTransfers& transfers);

} // namespace lantern
