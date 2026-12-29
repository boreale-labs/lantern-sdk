// What a server asks for (SPEC.md § 5.10) and where a pairing stands (§ 5.2): the rules of asks.hpp.
#include <lantern/asks.hpp>

#include <algorithm>
#include <span>

#include <lantern/json.hpp>

namespace lantern
{

namespace
{

// The body of a 202 or of a problem at a poll address: a few members, never more.
constexpr std::size_t max_poll_body = std::size_t { 16 } * 1024;

// The choices this library knows among `words`; false when one of them is another's.
bool known(std::span<const String> words, TelemetryChoices& out)
{
    bool all = true;
    for (const String& word : words)
    {
        if (const auto section = find_telemetry_section(word))
            out.sections.insert(*section);
        else if (const auto use = find_telemetry_use(word))
            out.uses.insert(*use);
        else
            all = false;
    }
    return all;
}

// Whether a member of `asks` that this library does not know requires something: its `required` is there
// and not empty.
bool requires_something(std::string_view raw)
{
    json::Limits limits;
    limits.max_document = max_poll_body;
    const auto parsed   = json::parse(raw, limits);
    if (!parsed || !parsed->root().is_object())
        return false;
    const json::Value* required = parsed->root().find("required");
    if (required == nullptr)
        return false;
    switch (required->kind())
    {
        case json::Kind::array:
            return !required->items().empty();
        case json::Kind::object:
            return !required->members().empty();
        case json::Kind::string:
            return !required->text().empty();
        case json::Kind::number:
            return required->text() != "0";
        case json::Kind::boolean:
            return required->boolean();
        default:
            return false;
    }
}

} // namespace

AsksRead read_asks(const ServerAsks* asks)
{
    AsksRead out;
    if (asks == nullptr)
        return out;
    for (const auto& [name, raw] : asks->extra)
        out.older = out.older || requires_something(raw);
    if (!asks->telemetry)
        return out;
    const TelemetryAsks& said = *asks->telemetry;
    TelemetryChoices offered;
    (void)known(said.sections, offered);
    (void)known(said.uses, offered);
    TelemetryChoices required;
    TelemetryChoices proposed;
    out.older = !known(said.required, required) || out.older;
    (void)known(said.proposed, proposed);
    out.required = required.common(offered);
    out.proposed = proposed.common(offered).without(out.required);
    return out;
}

PairingPlan plan_pairing(
    const ServerAsks* asks, TelemetrySections reads, const std::optional<TelemetryChoices>& answer)
{
    PairingPlan plan;
    const AsksRead said = read_asks(asks);
    if (said.older)
    {
        plan.why = PairingRefusal::older;
        return plan;
    }
    if (said.required.empty() || asks == nullptr || !asks->telemetry)
    {
        plan.pair = true;
        return plan;
    }
    // What this app would send of what the server wants: the sections it reads, and every use
    const TelemetryAsks& telemetry = *asks->telemetry;
    TelemetryChoices mine;
    (void)known(telemetry.sections, mine);
    mine.sections = mine.sections.common(reads);
    (void)known(telemetry.uses, mine);

    PairingScreen screen;
    screen.required = said.required.common(mine);
    screen.unread   = said.required.sections.without(mine.sections);
    screen.proposed = said.proposed.common(mine);
    screen.optional = mine.without(said.required).without(said.proposed);
    if (mine.uses.contains(TelemetryUse::history))
        screen.history_days = telemetry.history_days; // absent: without a limit, which the screen says
    if (mine.uses.contains(TelemetryUse::rankings))
        screen.rankings_accounts = std::max<std::uint64_t>(telemetry.rankings_accounts.value_or(1), 1);
    plan.screen = screen;
    if (!answer)
        return plan;
    if (!answer->includes(screen.required))
    {
        plan.why = PairingRefusal::refused;
        return plan;
    }
    plan.pair   = true;
    plan.agreed = screen.required;
    return plan;
}

PairingStanding pairing_standing(
    std::uint16_t status, std::string_view body, std::optional<std::uint32_t> counted)
{
    if (status == 200)
        return { PairingStage::paired, std::nullopt };
    std::string_view state;
    std::string_view how;
    std::optional<std::uint64_t> expires;
    json::Limits limits;
    limits.max_document = max_poll_body;
    // Kept until the end: `state` and `how` look into it
    const auto parsed = body.empty() ? json::parse("null", limits) : json::parse(body, limits);
    if (parsed && parsed->root().is_object())
    {
        const json::Value& doc = parsed->root();
        if (const json::Value* value = doc.find("state"); value != nullptr && value->is_string())
            state = value->text();
        if (const json::Value* value = doc.find("pairing"); value != nullptr && value->is_string())
            how = value->text();
        if (const json::Value* value = doc.find("expires"); value != nullptr && value->is_number())
            expires = value->to_u64();
    }
    if (status == 410)
    {
        if (how == "refused")
            return { PairingStage::refused, std::nullopt };
        return { how == "expired" ? PairingStage::expired : PairingStage::ended, std::nullopt };
    }
    std::optional<std::uint32_t> left = counted;
    if (expires && *expires <= max_pairing_seconds)
        left = static_cast<std::uint32_t>(*expires);
    if (left && *left == 0)
        return { PairingStage::expired, std::nullopt };
    return { state == "seen" ? PairingStage::seen : PairingStage::waiting, left };
}

void PairingCountdown::take(std::uint32_t seconds, Time now) noexcept
{
    seconds_ = std::min(seconds, max_pairing_seconds);
    from_    = now;
}

std::optional<std::uint32_t> PairingCountdown::left(Time now) const noexcept
{
    if (!from_)
        return std::nullopt;
    const auto passed = std::chrono::duration_cast<std::chrono::seconds>(now - *from_).count();
    if (passed <= 0)
        return seconds_;
    return passed >= static_cast<std::int64_t>(seconds_) ? 0U : seconds_ - static_cast<std::uint32_t>(passed);
}

} // namespace lantern
