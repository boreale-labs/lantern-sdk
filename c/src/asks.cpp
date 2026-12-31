// What a server asks for (§ 5.10) and where a pairing stands (§ 5.2), on the client's side: the plan before a
// code, the state and the time left of a code while the device shows it.
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

#include <lantern/asks.hpp>
#include <lantern/client.hpp>

#include "callbacks.hpp"
#include "generated/documents.hpp"

using namespace lantern_c;

namespace
{

lantern_telemetry_choices choices_of(const lantern::TelemetryChoices& choices) noexcept
{
    return { bits_of(choices.sections), bits_of(choices.uses) };
}

lantern_pairing_stage stage_of(lantern::PairingStage stage) noexcept
{
    switch (stage)
    {
        case lantern::PairingStage::waiting:
            return LANTERN_PAIRING_STAGE_WAITING;
        case lantern::PairingStage::seen:
            return LANTERN_PAIRING_STAGE_SEEN;
        case lantern::PairingStage::paired:
            return LANTERN_PAIRING_STAGE_PAIRED;
        case lantern::PairingStage::refused:
            return LANTERN_PAIRING_STAGE_REFUSED;
        case lantern::PairingStage::expired:
            return LANTERN_PAIRING_STAGE_EXPIRED;
        case lantern::PairingStage::ended:
            break;
    }
    return LANTERN_PAIRING_STAGE_ENDED;
}

lantern_pairing_refusal refusal_of(lantern::PairingRefusal why) noexcept
{
    switch (why)
    {
        case lantern::PairingRefusal::older:
            return LANTERN_PAIRING_REFUSAL_OLDER;
        case lantern::PairingRefusal::refused:
            return LANTERN_PAIRING_REFUSAL_REFUSED;
        case lantern::PairingRefusal::none:
            break;
    }
    return LANTERN_PAIRING_REFUSAL_NONE;
}

} // namespace

std::uint32_t lantern_c::bits_of(lantern::Services services) noexcept
{
    std::uint32_t bits = 0;
    for (std::size_t i = 0; i < lantern::all_services.size(); ++i)
    {
        if (services.contains(lantern::all_services[i]))
            bits |= 1U << i;
    }
    return bits;
}

std::optional<lantern::Services> lantern_c::services_of(std::uint32_t bits) noexcept
{
    lantern::Services out;
    for (std::size_t i = 0; i < lantern::all_services.size(); ++i)
    {
        if ((bits & (1U << i)) != 0)
            out.insert(lantern::all_services[i]);
    }
    if (bits_of(out) != bits)
        return std::nullopt;
    return out;
}

LANTERN_API lantern_status lantern_client_plan_services(const lantern_client* client, uint32_t offers,
    const uint32_t* answer, lantern_services_plan* plan, lantern_error* error)
{
    if (client == nullptr || plan == nullptr)
        return usage(error, "client and plan are required");
    const auto offered = services_of(offers);
    if (!offered)
        return usage(error, "offers: a bit that is not one of LANTERN_SERVICE_*");
    std::optional<lantern::Services> answered;
    if (answer != nullptr)
    {
        answered = services_of(*answer);
        if (!answered)
            return usage(error, "answer: a bit that is not one of LANTERN_SERVICE_*");
    }
    const auto made = client->client.plan_services(*offered, answered);
    if (!made)
        return fail(error, made.error());
    lantern_services_plan out {};
    out.has_screen = made->screen.has_value();
    if (made->screen)
    {
        out.required = bits_of(made->screen->required);
        out.proposed = bits_of(made->screen->proposed);
        out.optional = bits_of(made->screen->optional);
    }
    out.pair            = made->pair;
    out.agreed_services = made->agreed_services ? bits_of(*made->agreed_services) : 0;
    out.why             = refusal_of(made->why);
    give_struct(out, plan);
    return ok(error);
}

LANTERN_API lantern_pairing_stage lantern_pairing_get_stage(const lantern_pairing* pairing)
{
    return pairing == nullptr ? LANTERN_PAIRING_STAGE_ENDED : stage_of(pairing->pairing.standing.state);
}

LANTERN_API bool lantern_pairing_get_left(const lantern_pairing* pairing, uint32_t* seconds)
{
    if (pairing == nullptr)
        return false;
    const std::optional<std::uint32_t> left = pairing->pairing.left();
    if (!left)
        return false;
    if (seconds != nullptr)
        *seconds = *left;
    return true;
}

LANTERN_API lantern_pairing_stage lantern_read_pairing_state(uint16_t status, const char* body, size_t size,
    bool has_counted, uint32_t counted, bool* has_left, uint32_t* left)
{
    const lantern::PairingStanding standing = lantern::pairing_standing(status,
        body == nullptr ? std::string_view() : std::string_view(body, size),
        has_counted ? std::optional<std::uint32_t>(counted) : std::nullopt);
    if (has_left != nullptr)
        *has_left = standing.left.has_value();
    if (left != nullptr && standing.left)
        *left = *standing.left;
    return stage_of(standing.state);
}

LANTERN_API lantern_status lantern_client_plan_pairing(const lantern_client* client, uint32_t reads,
    const lantern_telemetry_choices* answer, lantern_pairing_plan* plan, lantern_error* error)
{
    if (client == nullptr || plan == nullptr)
        return usage(error, "client and plan are required");
    const auto sections = sections_of(reads);
    if (!sections)
        return usage(error, "reads: a section that is not one of LANTERN_TELEMETRY_*");
    std::optional<lantern::TelemetryChoices> answered;
    if (answer != nullptr)
    {
        const auto agreed_sections = sections_of(answer->sections);
        const auto agreed_uses     = uses_of(answer->uses);
        if (!agreed_sections || !agreed_uses)
            return usage(error, "answer: a section or a use that is not one of LANTERN_TELEMETRY_*");
        answered = lantern::TelemetryChoices { *agreed_sections, *agreed_uses };
    }
    const auto made = client->client.plan_pairing(*sections, answered);
    if (!made)
        return fail(error, made.error());
    lantern_pairing_plan out {};
    out.has_screen = made->screen.has_value();
    if (made->screen)
    {
        const lantern::PairingScreen& screen = *made->screen;
        out.required                         = choices_of(screen.required);
        out.unread                           = bits_of(screen.unread);
        out.proposed                         = choices_of(screen.proposed);
        out.optional                         = choices_of(screen.optional);
        out.history_without_limit            = !screen.history_days.has_value();
        out.history_days                     = screen.history_days.value_or(0);
        out.has_rankings_accounts            = screen.rankings_accounts.has_value();
        out.rankings_accounts                = screen.rankings_accounts.value_or(0);
    }
    out.pair       = made->pair;
    out.has_agreed = made->agreed.has_value();
    if (made->agreed)
        out.agreed = choices_of(*made->agreed);
    out.why = refusal_of(made->why);
    give_struct(out, plan);
    return ok(error);
}

LANTERN_API const lantern_handshake_asks* lantern_client_get_asks(const lantern_client* client)
{
    return client == nullptr ? nullptr : wrap(client->client.asks());
}

LANTERN_API bool lantern_client_get_held(const lantern_client* client)
{
    return client != nullptr && client->client.held();
}
