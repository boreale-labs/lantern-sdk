// What a server keeps of its accounts' telemetry (SPEC.md § 5.10), on the server's side: what its owner
// decides (TelemetrySettings), the interface the server core asks, and a complete store held in memory;
// DurableTelemetryStore (durable_stores.hpp) keeps it across a restart. The rules of a document are
// telemetry.hpp's.
//
// The server does the protocol's work: which uses are in effect, what was stopped, the history, and what goes
// by itself (too old, sent by a device that is gone, no longer offered). A store keeps entries, documents and
// histories, and the agreements that ended. The server calls it one call at a time.
#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/asks.hpp>
#include <lantern/error.hpp>
#include <lantern/memory.hpp>
#include <lantern/rankings.hpp>
#include <lantern/telemetry.hpp>

namespace lantern
{

// What the server's owner decides (L-5.10-3).
struct TelemetrySettings
{
    // The sections the server wants, and what it does with them: name each use it makes and none that it does
    // not (L-5.10-2). Without a use, telemetry is off. `downloads` and `history` only add to the others.
    // TelemetryUse::rankings makes the lists below, that every account sees (§ 6.5): it needs `apps` or
    // `play` among the sections, and a store that keeps them.
    TelemetrySections sections { TelemetrySection::system, TelemetrySection::apps, TelemetrySection::homebrew,
        TelemetrySection::play, TelemetrySection::transfers };
    TelemetryUses uses;
    // `limits.telemetry_size`, 64 KiB to 4 MiB: an adapter must take a body of that size, buffered or
    // streamed.
    std::uint64_t size = std::uint64_t { 1 } << 20U;
    // `limits.telemetry_days`: how long an entry lives after it was last received, 30 to 366 days.
    std::uint32_t days = 180;
    // `limits.telemetry_history_days`: 1 or more, or nothing to keep a history without a limit.
    HistoryDays history_days = 365;
    // The entries an account may have, 1 or more: a 413 beyond, and none is dropped to make room.
    std::uint32_t entries = 64;
    // With TelemetryUse::rankings, `limits.rankings_accounts`: how many accounts a game needs to be in a
    // list, 1 or more. At 1 or 2, others may guess who plays, and the apps say so to whoever they ask
    // (L-5.10-48). Lowered, those who were told more are not counted until they are asked again (L-5.10-49),
    // and the lists stay as they are until the next week.
    std::uint32_t rankings_accounts = 5;
    // The lists given, and the games left out of them, a change being seen at once.
    Rankings rankings { Ranking::most_played, Ranking::rising, Ranking::most_installed,
        Ranking::most_downloaded };
    // Its initializer, so that settings which name some members alone bring no warning.
    // NOLINTNEXTLINE(readability-redundant-member-init)
    Vector<RankedGame> unranked = {};
    // What the server asks for (L-5.10-65 to L-5.10-83): `required`, the sections and uses without which no
    // device uses the server, and `proposed`, those an app may show as already chosen, saying that the server
    // proposes them. Both are empty until the owner sets them (L-5.10-67): every choice is then optional, as
    // before. Each names sections and uses that the server offers, none is in both, and `required` holds one
    // of view, statistics, messages and rankings at least (L-5.10-68). An app that does not know the
    // handshake's `asks` cannot pair with a server that requires something: its owner chose so. In European
    // law a box ticked in advance is no consent, nor is one that access depends on: these are the owner's to
    // decide, and to answer for.
    // NOLINTNEXTLINE(readability-redundant-member-init)
    TelemetryChoices required = {};
    // NOLINTNEXTLINE(readability-redundant-member-init)
    TelemetryChoices proposed = {};
    // Unix seconds: the devices paired by then are held to what is required only from then. Give it where a
    // choice becomes required on a server that already has devices (L-5.10-78).
    // NOLINTNEXTLINE(readability-redundant-member-init)
    std::optional<std::int64_t> held_from = std::nullopt;

    friend bool operator==(const TelemetrySettings&, const TelemetrySettings&) = default;
};

// Why a server takes no such settings; empty when it does.
[[nodiscard]] std::string_view telemetry_settings_problem(const TelemetrySettings& settings) noexcept;

// Whose entry: one for each account, console and app.
struct TelemetryKey
{
    std::string_view user;
    std::string_view console;
    std::string_view homebrew;

    friend bool operator==(const TelemetryKey&, const TelemetryKey&) = default;
};

// An entry, as kept, without its document.
struct StoredTelemetry
{
    using allocator_type = Allocator;

    String user; // the account
    String console;
    String homebrew; // the app's id
    String platform;
    String consent; // names the agreement it was sent under
    std::int64_t received = 0; // Unix seconds, on a minute
    String device; // the name of the device that sent it, as it was then
    String device_id;
    TelemetryUses uses; // those in effect
    // With the use `rankings` in effect: how many accounts its user was told.
    std::optional<std::uint64_t> rankings_accounts;
    TelemetrySections sections; // those kept
    TelemetrySections refused;
    // What its user stopped at the server under this agreement.
    TelemetryUses stopped_uses;
    TelemetrySections stopped_sections;
    std::uint64_t size = 0; // the document's, in bytes
    String since; // the first day of its history, "2026-12-23"; empty when it has none
    HistoryDays history_days; // with a history: the days its user agreed to, nothing without a limit
    std::uint64_t history_size = 0; // in bytes
    std::uint64_t seq          = 0; // the order it was received in, which the store gives

    StoredTelemetry()
        : StoredTelemetry(allocator_type {})
    {
    }
    explicit StoredTelemetry(const allocator_type& allocator)
        : user(allocator)
        , console(allocator)
        , homebrew(allocator)
        , platform(allocator)
        , consent(allocator)
        , device(allocator)
        , device_id(allocator)
        , since(allocator)
    {
    }
    StoredTelemetry(const StoredTelemetry& other, const allocator_type& allocator)
        : user(other.user, allocator)
        , console(other.console, allocator)
        , homebrew(other.homebrew, allocator)
        , platform(other.platform, allocator)
        , consent(other.consent, allocator)
        , received(other.received)
        , device(other.device, allocator)
        , device_id(other.device_id, allocator)
        , uses(other.uses)
        , rankings_accounts(other.rankings_accounts)
        , sections(other.sections)
        , refused(other.refused)
        , stopped_uses(other.stopped_uses)
        , stopped_sections(other.stopped_sections)
        , size(other.size)
        , since(other.since, allocator)
        , history_days(other.history_days)
        , history_size(other.history_size)
        , seq(other.seq)
    {
    }
    StoredTelemetry(StoredTelemetry&& other, const allocator_type& allocator)
        : user(std::move(other.user), allocator)
        , console(std::move(other.console), allocator)
        , homebrew(std::move(other.homebrew), allocator)
        , platform(std::move(other.platform), allocator)
        , consent(std::move(other.consent), allocator)
        , received(other.received)
        , device(std::move(other.device), allocator)
        , device_id(std::move(other.device_id), allocator)
        , uses(other.uses)
        , rankings_accounts(other.rankings_accounts)
        , sections(other.sections)
        , refused(other.refused)
        , stopped_uses(other.stopped_uses)
        , stopped_sections(other.stopped_sections)
        , size(other.size)
        , since(std::move(other.since), allocator)
        , history_days(other.history_days)
        , history_size(other.history_size)
        , seq(other.seq)
    {
    }
    StoredTelemetry(const StoredTelemetry&)            = default;
    StoredTelemetry(StoredTelemetry&&)                 = default;
    StoredTelemetry& operator=(const StoredTelemetry&) = default;
    StoredTelemetry& operator=(StoredTelemetry&&)      = default;
    ~StoredTelemetry()                                 = default;

    [[nodiscard]] TelemetryKey key() const noexcept { return { user, console, homebrew }; }

    friend bool operator==(const StoredTelemetry&, const StoredTelemetry&) = default;
};

// What a server requires (TelemetrySettings::required), by the rules alone (vectors/asks.json).
//
// The uses it requires that a pairing request's `agreed` lacks: with any, no code (L-5.10-73). A section never
// is one: an app may not read it (L-5.10-74). A word this library does not know is skipped.
[[nodiscard]] TelemetryUses telemetry_lacking(
    const TelemetryChoices& required, std::span<const String> agreed) noexcept;
// The required choices among those `agreed` names: what a server shows to whoever approves the pairing.
[[nodiscard]] TelemetryChoices telemetry_agreed(
    const TelemetryChoices& required, std::span<const String> agreed) noexcept;
// Whether a device meets what its server requires, by the entries that it sent last, as kept: one at least,
// each with every required use in effect and no required section refused or stopped (L-5.10-75).
[[nodiscard]] bool telemetry_meets(
    const TelemetryChoices& required, std::span<const StoredTelemetry> entries) noexcept;
// What a device has to send its first entry, once paired, before it may be held (L-5.10-77), in seconds.
inline constexpr std::int64_t telemetry_grace = 86400;
// Whether a server may hold a device (L-5.10-77, L-5.10-82, L-5.10-83): never one that meets what is
// required, one whose token has not the scope `account`, which can send no entry, one paired by `held_from`
// before that time, nor one without an entry within a day of its pairing. `paired`, `now` and `held_from`
// are Unix seconds.
[[nodiscard]] bool telemetry_held(const TelemetryChoices& required, std::span<const StoredTelemetry> entries,
    std::int64_t paired, std::int64_t now, std::optional<std::int64_t> held_from = std::nullopt,
    bool account = true) noexcept;

// What changed on a console, by the day the server learned of it (L-5.10-38).
struct TelemetryChange
{
    using allocator_type = Allocator;

    String day; // "2026-12-23"
    String part; // `app`, `system`, `apps` or `homebrew`
    bool known = true; // false from when the part is not known any more: no `before` nor `after` then
    // The app, the system, the game or the homebrew before and after, as the document has it, in JSON; empty
    // when there was none, or is none any more.
    String before;
    String after;

    TelemetryChange()
        : TelemetryChange(allocator_type {})
    {
    }
    explicit TelemetryChange(const allocator_type& allocator)
        : day(allocator)
        , part(allocator)
        , before(allocator)
        , after(allocator)
    {
    }
    TelemetryChange(const TelemetryChange& other, const allocator_type& allocator)
        : day(other.day, allocator)
        , part(other.part, allocator)
        , known(other.known)
        , before(other.before, allocator)
        , after(other.after, allocator)
    {
    }
    TelemetryChange(TelemetryChange&& other, const allocator_type& allocator)
        : day(std::move(other.day), allocator)
        , part(std::move(other.part), allocator)
        , known(other.known)
        , before(std::move(other.before), allocator)
        , after(std::move(other.after), allocator)
    {
    }
    TelemetryChange(const TelemetryChange&)            = default;
    TelemetryChange(TelemetryChange&&)                 = default;
    TelemetryChange& operator=(const TelemetryChange&) = default;
    TelemetryChange& operator=(TelemetryChange&&)      = default;
    ~TelemetryChange()                                 = default;

    friend bool operator==(const TelemetryChange&, const TelemetryChange&) = default;
};

// The minutes played in a week that was over, by game: those without a minute are left out.
struct TelemetryWeek
{
    using allocator_type = Allocator;

    String week; // "2026-W51"
    Vector<std::pair<String, std::uint64_t>> minutes; // by `title_id`

    TelemetryWeek()
        : TelemetryWeek(allocator_type {})
    {
    }
    explicit TelemetryWeek(const allocator_type& allocator)
        : week(allocator)
        , minutes(allocator)
    {
    }
    TelemetryWeek(const TelemetryWeek& other, const allocator_type& allocator)
        : week(other.week, allocator)
        , minutes(other.minutes, allocator)
    {
    }
    TelemetryWeek(TelemetryWeek&& other, const allocator_type& allocator)
        : week(std::move(other.week), allocator)
        , minutes(std::move(other.minutes), allocator)
    {
    }
    TelemetryWeek(const TelemetryWeek&)            = default;
    TelemetryWeek(TelemetryWeek&&)                 = default;
    TelemetryWeek& operator=(const TelemetryWeek&) = default;
    TelemetryWeek& operator=(TelemetryWeek&&)      = default;
    ~TelemetryWeek()                               = default;

    friend bool operator==(const TelemetryWeek&, const TelemetryWeek&) = default;
};

struct TelemetryHistory
{
    using allocator_type = Allocator;

    Vector<TelemetryChange> changes; // the oldest first
    Vector<TelemetryWeek> play; // in the weeks' order

    TelemetryHistory()
        : TelemetryHistory(allocator_type {})
    {
    }
    explicit TelemetryHistory(const allocator_type& allocator)
        : changes(allocator)
        , play(allocator)
    {
    }
    TelemetryHistory(const TelemetryHistory& other, const allocator_type& allocator)
        : changes(other.changes, allocator)
        , play(other.play, allocator)
    {
    }
    TelemetryHistory(TelemetryHistory&& other, const allocator_type& allocator)
        : changes(std::move(other.changes), allocator)
        , play(std::move(other.play), allocator)
    {
    }
    TelemetryHistory(const TelemetryHistory&)            = default;
    TelemetryHistory(TelemetryHistory&&)                 = default;
    TelemetryHistory& operator=(const TelemetryHistory&) = default;
    TelemetryHistory& operator=(TelemetryHistory&&)      = default;
    ~TelemetryHistory()                                  = default;

    friend bool operator==(const TelemetryHistory&, const TelemetryHistory&) = default;
};

// A history as JSON, {"changes": [...], "play": {week: {title_id: minutes}}}, for a store that keeps texts,
// and back. Category::storage for what is not one.
void write_telemetry_history(const TelemetryHistory& history, String& out);
[[nodiscard]] Result<TelemetryHistory> read_telemetry_history(
    std::string_view text, const Allocator& allocator = {});

// Where a server keeps the telemetry. The server makes its checks and the change they lead to one step. A
// method that fails (Category::storage) makes the request a 500. What it is told to erase must be gone for
// good.
class TelemetryStore
{
  public:
    TelemetryStore()                                 = default;
    TelemetryStore(const TelemetryStore&)            = default;
    TelemetryStore(TelemetryStore&&)                 = default;
    TelemetryStore& operator=(const TelemetryStore&) = default;
    TelemetryStore& operator=(TelemetryStore&&)      = default;
    virtual ~TelemetryStore()                        = default;

    // The account's entries, or everyone's when `user` is empty, the first received first.
    [[nodiscard]] virtual Result<Vector<StoredTelemetry>> entries(
        std::string_view user, const Allocator& allocator)
        = 0;
    // An entry's document, in JSON, as saved; nothing without such an entry.
    [[nodiscard]] virtual Result<std::optional<String>> document(
        const TelemetryKey& key, const Allocator& allocator)
        = 0;
    // An entry's history; nothing when it has none.
    [[nodiscard]] virtual Result<std::optional<TelemetryHistory>> history(
        const TelemetryKey& key, const Allocator& allocator)
        = 0;
    // Keeps an entry whole or not at all, in place of the one of the same key, `history` null when it has
    // none, and forgets that an agreement had ended for it. A `seq` of 0 asks for the next one, which the
    // store never gives twice; another is kept. Gives the entry's `seq`.
    [[nodiscard]] virtual Result<std::uint64_t> save(
        const StoredTelemetry& entry, std::string_view document, const TelemetryHistory* history)
        = 0;
    // Erases an entry, its document and its history. With `ended`, its `consent`, that alone is remembered
    // (L-5.10-29).
    [[nodiscard]] virtual Result<void> drop(const TelemetryKey& key, std::string_view ended) = 0;
    // The `consent` of the agreement that ended for this key; empty when none did.
    [[nodiscard]] virtual Result<String> ended(const TelemetryKey& key, const Allocator& allocator) = 0;
    // Erases all of an account, what it stopped included (§ 5.7). The rankings stay: they name nobody.
    [[nodiscard]] virtual Result<void> forget(std::string_view user) = 0;

    // The rankings of the week (§ 6.5), which the server counts once and reads back, after a restart too: a
    // store that does not keep them, as one written before they were, makes no server that ranks its games.
    [[nodiscard]] virtual bool keeps_rankings() const noexcept { return false; }
    // What keep_rankings() kept last, in JSON; empty when there is nothing.
    [[nodiscard]] virtual Result<String> rankings(const Allocator& allocator) { return String(allocator); }
    // Keeps this in place of the last; empty erases it.
    [[nodiscard]] virtual Result<void> keep_rankings(std::string_view /*rankings*/) { return {}; }
};

// The telemetry, held in memory, behind a mutex.
class MemoryTelemetryStore final : public TelemetryStore
{
  public:
    explicit MemoryTelemetryStore(const Allocator& allocator = {});

    [[nodiscard]] Result<Vector<StoredTelemetry>> entries(
        std::string_view user, const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<String>> document(
        const TelemetryKey& key, const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<TelemetryHistory>> history(
        const TelemetryKey& key, const Allocator& allocator) override;
    [[nodiscard]] Result<std::uint64_t> save(
        const StoredTelemetry& entry, std::string_view document, const TelemetryHistory* history) override;
    [[nodiscard]] Result<void> drop(const TelemetryKey& key, std::string_view ended) override;
    [[nodiscard]] Result<String> ended(const TelemetryKey& key, const Allocator& allocator) override;
    [[nodiscard]] Result<void> forget(std::string_view user) override;
    [[nodiscard]] bool keeps_rankings() const noexcept override { return true; }
    [[nodiscard]] Result<String> rankings(const Allocator& allocator) override;
    [[nodiscard]] Result<void> keep_rankings(std::string_view rankings) override;

  private:
    struct Kept
    {
        StoredTelemetry entry;
        String document;
        std::optional<TelemetryHistory> history;
    };
    struct Ended
    {
        String user;
        String console;
        String homebrew;
        String consent;

        [[nodiscard]] bool is(const TelemetryKey& key) const noexcept
        {
            return user == key.user && console == key.console && homebrew == key.homebrew;
        }
    };

    [[nodiscard]] const Kept* find(const TelemetryKey& key) const noexcept;

    Allocator allocator_;
    std::mutex mutex_;
    std::uint64_t seq_ = 0;
    Vector<Kept> kept_;
    Vector<Ended> ended_;
    String rankings_;
};

} // namespace lantern
