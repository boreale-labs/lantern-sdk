// What a server asks for (SPEC.md § 5.10, § 5.12), and where a pairing stands
// (§ 5.2): the rules, without input or output.
//
// A server's owner may propose a choice of telemetry, a section or a use,
// or require it: no device then uses the server without it. The handshake
// says so to every caller, before any token, in `asks`:
//
//     auto plan = client.plan_pairing(reads);          // `reads`: the sections this app can read
//     if (plan->why == PairingRefusal::older)          // "this app is older than what this server asks"
//         return;
//     if (plan->screen)                                // something is required: ask before any code
//     {
//         …show plan->screen: the required lines locked and marked, the proposed ones made and
//          marked, the optional ones not made; say that refusing sends nothing…
//         plan = client.plan_pairing(reads, answer);   // what they accepted; nothing at all: refused
//         if (!plan->pair)                             // PairingRefusal::refused: ask for no code
//             return;
//     }
//     PairingOptions options;
//     options.agreed = plan->agreed;                   // nothing where the server requires nothing
//     auto pairing = client.start_pairing(options);
//     …poll, and show pairing->standing and pairing->left() each second…
//
// What only the app can do is the app's: the screen, whose required and
// proposed lines say that the server asks for them (L-5.10-7), the act that
// closes it, and the words. A line shown as made is no agreement: nothing is
// agreed to before that act, and nothing leaves before it (L-5.10-6).
//
// Once paired, the app asks its plan for telemetry as before
// (telemetry.hpp): TelemetryPlan::answered() takes what its user accepted on
// that screen, and the first document leaves at once.
//
// A server may also require a **service** (§ 5.12), `app_backups` or `saves`.
// plan_services() says what to ask first of those the app offers, and what
// goes with the pairing; a client asks for its code when both plans say so:
//
//     const lantern::Services offers { lantern::Service::saves };
//     auto services = client.plan_services(offers);
//     if (services->screen)
//         services = client.plan_services(offers, ask(*services->screen));  // what they accepted
//     if (!services->pair)                             // refused, or older: ask for no code
//         return;
//     options.agreed_services = services->agreed_services;
//
// A requirement is for pairing alone: nothing holds a paired device. Nothing
// is sent for `saves` or `app_backups` before an act of the user for this
// server, proposed or required (L-5.12-3), each service on its own.
#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string_view>

#include <lantern/telemetry.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// `asks` as a handshake gives it, and a problem with the code `agreement_required` (Client::asks()); its
// `extra` keeps the members of a later version, which read_asks() looks at.
using ServerAsks    = HandshakeAsks;
using TelemetryAsks = HandshakeAsksTelemetry;

// Some sections and some uses of telemetry.
struct TelemetryChoices
{
    TelemetrySections sections;
    TelemetryUses uses;

    [[nodiscard]] constexpr bool empty() const noexcept { return sections.empty() && uses.empty(); }
    // Whether every choice of `other` is here.
    [[nodiscard]] constexpr bool includes(const TelemetryChoices& other) const noexcept
    {
        return sections.includes(other.sections) && uses.includes(other.uses);
    }
    [[nodiscard]] constexpr TelemetryChoices common(const TelemetryChoices& other) const noexcept
    {
        return { sections.common(other.sections), uses.common(other.uses) };
    }
    [[nodiscard]] constexpr TelemetryChoices without(const TelemetryChoices& other) const noexcept
    {
        return { sections.without(other.sections), uses.without(other.uses) };
    }
    friend constexpr bool operator==(const TelemetryChoices&, const TelemetryChoices&) noexcept = default;
};

// What a client reads of the handshake's `asks`: the choices of telemetry that the server requires and those
// it proposes, among the ones this library knows and the server offers, and `older`: whether it requires one
// that this library does not know, in telemetry or in a member that came later. It cannot agree to that one
// for its user: it does not pair (L-5.10-71). What it does not know and is not required, it skips.
struct AsksRead
{
    TelemetryChoices required;
    TelemetryChoices proposed; // none of them is required
    bool older = false;
};

// From the handshake's `asks`, or a problem's; null when the server gives none: nothing then.
[[nodiscard]] AsksRead read_asks(const ServerAsks* asks);

// The screen an app shows before it asks for a code, where the server requires something: the lines of The
// agreement (telemetry.hpp), each in one of three states.
struct PairingScreen
{
    // Locked, and marked "Required by this server": to refuse one is not to use this server.
    TelemetryChoices required;
    // The required sections that this app does not read: not asked, and no refusal. Their line says so.
    TelemetrySections unread;
    // May start at "Yes", under the words "Proposed by this server".
    TelemetryChoices proposed;
    // Start at "No", as all did before.
    TelemetryChoices optional;
    // With TelemetryUse::history among the lines: the days a history is kept, nothing for no limit, which the
    // screen says so. 0 without that use.
    HistoryDays history_days = 0;
    // With TelemetryUse::rankings among the lines, and nothing without: from how many accounts a game is in a
    // list (absent in `asks`: 1, L-5.10-47).
    std::optional<std::uint64_t> rankings_accounts = std::nullopt;

    friend bool operator==(const PairingScreen&, const PairingScreen&) = default;
};

// Why a client asks for no code, and never will with this answer.
enum class PairingRefusal : std::uint8_t
{
    none,
    older, // the server requires a choice that this library does not know: "update the app"
    refused, // its user refused a required choice: nothing is sent, not even the refusal (L-5.10-70)
};

// What a client does before it asks for a code (L-5.10-69 to L-5.10-72).
struct PairingPlan
{
    // What to ask first; nothing where the server requires nothing: the client asks once paired, as before.
    std::optional<PairingScreen> screen;
    // Whether it asks for a code now.
    bool pair = false;
    // What goes in the pairing request's `agreed` (PairingOptions::agreed): the required choices its user
    // agreed to, without the sections the app does not read. Nothing where nothing is required.
    std::optional<TelemetryChoices> agreed;
    PairingRefusal why = PairingRefusal::none;

    friend bool operator==(const PairingPlan&, const PairingPlan&) = default;
};

// From the handshake's `asks` (null: absent), the sections this app reads, and its user's answer on the
// screen: the choices they accepted, empty when they refused, nothing while they have not answered.
[[nodiscard]] PairingPlan plan_pairing(const ServerAsks* asks, TelemetrySections reads,
    const std::optional<TelemetryChoices>& answer = std::nullopt);

// The services of § 5.12 that this library knows.
enum class Service : std::uint8_t
{
    app_backups,
    saves,
    telemetry, // says what it asks in `asks.telemetry`: never named in `asks.services`
    messages, // admits no level
    groups, // proposed at most, never required (§ 28)
};

inline constexpr std::array all_services { Service::app_backups, Service::saves, Service::telemetry,
    Service::messages, Service::groups };

// The word a document has for it, the family's and the scope's name, and back; nothing for a word this
// library does not know.
[[nodiscard]] std::string_view service_word(Service service) noexcept;
[[nodiscard]] std::optional<Service> find_service(std::string_view word) noexcept;

// Some of them; walk all_services and ask contains().
using Services = TelemetrySet<Service>;

// Those that may be required or proposed by `asks.services`.
inline constexpr Services requirable_services { Service::app_backups, Service::saves };

// What a client asks before the code, where a service that its app offers is required (L-5.12-6).
struct ServicesScreen
{
    // Marked as required by this server: to refuse one is not to use this server.
    Services required;
    // May be shown as made, saying that the server proposes them.
    Services proposed;
    // The others, not made.
    Services optional;

    friend bool operator==(const ServicesScreen&, const ServicesScreen&) = default;
};

// What a client does of `asks.services` before it asks for a code (L-5.12-6 to L-5.12-8, L-5.12-13).
struct ServicesPlan
{
    // What to ask first; nothing where nothing the app offers is required.
    std::optional<ServicesScreen> screen;
    // Whether it asks for a code now.
    bool pair = false;
    // What goes in the pairing request's `agreed_services` (PairingOptions::agreed_services): the required
    // services. Nothing where nothing is sent.
    std::optional<Services> agreed_services;
    // `older`: the server requires a service this library does not know, or one that admits no requirement
    // (L-5.12-7); `refused`: its user refused a required one.
    PairingRefusal why = PairingRefusal::none;

    friend bool operator==(const ServicesPlan&, const ServicesPlan&) = default;
};

// From the handshake's `asks` (null: absent), the services the app offers (those it has and asks the scope
// of), and its user's answer on the screen: the services they accepted, empty when they refused, nothing
// while they have not answered. A proposed service this library does not know is skipped.
[[nodiscard]] ServicesPlan plan_services(
    const ServerAsks* asks, Services offers, const std::optional<Services>& answer = std::nullopt);

// Where a pairing stands while a device shows its code (L-5.2-19 to L-5.2-21).
enum class PairingStage : std::uint8_t
{
    waiting, // "Waiting for you to enter this code on the server's page"
    seen, // someone gave the code on the server's side: "Approve this console on the server's page"
    paired,
    refused, // on the server's side
    expired, // by the server's word, or by the client's own count
    ended, // gone, and the server does not say how: an older server, or a code it forgot
};

struct PairingStanding
{
    PairingStage state = PairingStage::waiting;
    // The seconds left to the code when this was read; nothing once it is over, or when nobody counted.
    std::optional<std::uint32_t> left;

    // Whether the device stops polling, and offers a new code where there is no token.
    [[nodiscard]] constexpr bool over() const noexcept
    {
        return state != PairingStage::waiting && state != PairingStage::seen;
    }
    friend constexpr bool operator==(const PairingStanding&, const PairingStanding&) noexcept = default;
};

// From a poll's status, its body (empty: none) and `counted`, the seconds left by the client's own count
// since the last `expires` it read. A 202 without a body, or with a `state` this library does not know, is
// `waiting`: a later version adds states. An `expires` outside 0 to 600 is not taken: the client keeps its
// own count.
[[nodiscard]] PairingStanding pairing_standing(
    std::uint16_t status, std::string_view body, std::optional<std::uint32_t> counted);

// The longest a code lives (§ 5.2), in seconds.
inline constexpr std::uint32_t max_pairing_seconds = 600;

// The time left to a code, counted by a clock that does not jump: never from a date, a console's clock may
// be wrong (L-5.2-21).
class PairingCountdown
{
  public:
    using Time = std::chrono::steady_clock::time_point;

    // Takes the `expires` of the code, then of each 202 that has one.
    void take(std::uint32_t seconds, Time now = std::chrono::steady_clock::now()) noexcept;
    void stop() noexcept { from_.reset(); }
    // The seconds left, 0 once past; nothing when no `expires` was taken, or after stop().
    [[nodiscard]] std::optional<std::uint32_t> left(
        Time now = std::chrono::steady_clock::now()) const noexcept;

  private:
    std::optional<Time> from_;
    std::uint32_t seconds_ = 0;
};

} // namespace lantern
