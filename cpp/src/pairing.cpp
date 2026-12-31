// Pairing (SPEC.md § 5.2), with a device key (§ 5.4), an invitation (§ 5.5)
// and the server's key pinned (§ 5.3).
#include <lantern/client.hpp>

#include "client_internal.hpp"
#include "text_internal.hpp"

#include <algorithm>

#include <lantern/encoding.hpp>
#include <lantern/json.hpp>

namespace lantern
{

using detail::bearer_token;
using detail::bytes_of;
using detail::plain_text;

namespace
{

constexpr std::size_t max_device_name = 512;
constexpr std::uint64_t max_interval  = 60;

} // namespace

Result<Pairing> Client::start_pairing(const PairingOptions& options)
{
    if (auto ok = ready(Family::pairing); !ok)
        return std::unexpected(ok.error());
    if (options.device.empty() || !plain_text(options.device, max_device_name))
        return fail(Category::usage, "a device's name is 1 to 512 bytes without control characters");
    if (options.scopes.empty())
        return fail(Category::usage, "a pairing asks for one scope at least");
    if (!options.invitation.empty() && !is_invitation_code(options.invitation))
        return fail(Category::usage, "not an invitation's code (SPEC.md 5.5)");

    if (options.app != nullptr
        && (!detail::is_name_text(options.app->name) || !detail::is_name_text(options.app->version)))
        return fail(
            Category::usage, "an app's name and version are 1 to 512 bytes without control characters");

    // § 2.6: a token bound to a key, or no pairing (L-2.6-12, L-2.6-14)
    if (plain_)
    {
        if (!options.bind_key)
            return fail(Category::usage, "over plain HTTP a pairing is bound to a device key (SPEC.md 2.6)");
        if (offers(Family::signatures) == 0)
            return fail(Category::refused,
                "this server binds no token to a key: it is not paired over plain HTTP (SPEC.md 2.6)");
    }

    // § 5.10: where the server requires something, its user answered first, or no code is asked for
    const AsksRead asked = read_asks(asks());
    if (asked.older)
    {
        Error error = Error::make(Category::unsupported,
            "the server requires a choice this version does not know: update the app (SPEC.md 5.10)");
        error.set_reason(Reason::asks_older);
        return std::unexpected(error);
    }
    if (!asked.required.empty())
    {
        if (!options.agreed)
        {
            Error error = Error::make(Category::usage,
                "the server requires choices of telemetry: ask its user first, see asks.hpp (SPEC.md 5.10)");
            error.set_reason(Reason::agreement_needed);
            return std::unexpected(error);
        }
        if (!asked.required.includes(*options.agreed) || !options.agreed->uses.includes(asked.required.uses))
            return fail(Category::usage,
                "`agreed` is the required choices its user agreed to, every required use among them: "
                "PairingPlan::agreed (SPEC.md 5.10)");
    }

    // § 5.12: likewise for the services it requires, among those whose scope is asked for
    Services offered;
    for (const std::string_view scope : options.scopes)
    {
        if (const auto service = find_service(scope))
            offered.insert(*service);
    }
    const ServicesPlan services
        = lantern::plan_services(asks(), offered, options.agreed_services.value_or(Services {}));
    if (services.why == PairingRefusal::older)
    {
        Error error = Error::make(Category::unsupported,
            "the server requires a service this version does not know: update the app (SPEC.md 5.12)");
        error.set_reason(Reason::asks_older);
        return std::unexpected(error);
    }
    if (!services.pair)
    {
        Error error = Error::make(Category::usage,
            "the server requires services: ask its user first and give them all in `agreed_services`, "
            "see asks.hpp (SPEC.md 5.12)");
        if (!options.agreed_services)
            error.set_reason(Reason::agreement_needed);
        return std::unexpected(error);
    }

    Pairing pairing(allocator_);
    PairingRequest request(allocator_);
    request.device.assign(options.device);
    for (const std::string_view scope : options.scopes)
        request.scopes.emplace_back(scope);
    request.invitation.assign(options.invitation);
    if (options.app != nullptr)
        request.app.emplace(*options.app, allocator_);
    if (!asked.required.empty())
    {
        // L-5.10-72: to a server that requires something alone, in the specification's order
        for (const TelemetrySection section : telemetry_sections)
        {
            if (options.agreed->sections.contains(section))
                request.agreed.emplace_back(telemetry_word(section));
        }
        for (const TelemetryUse use : telemetry_uses)
        {
            if (options.agreed->uses.contains(use))
                request.agreed.emplace_back(telemetry_word(use));
        }
    }
    if (services.agreed_services)
    {
        // L-5.12-8: to a server that requires a service the app asks for alone
        for (const Service service : all_services)
        {
            if (services.agreed_services->contains(service))
                request.agreed_services.emplace_back(service_word(service));
        }
    }
    if (options.bind_key)
    {
        if (random_ == nullptr)
            return fail(Category::usage, "a device key needs a RandomSource (ClientConfig::random)");
        std::optional<DeviceKey> key;
        if (options.store != nullptr)
        {
            auto kept = kept_device_key(*options.store);
            if (!kept)
                return std::unexpected(kept.error());
            key = std::move(*kept);
        }
        if (!key)
        {
            auto made = DeviceKey::generate(*random_);
            if (!made)
                return std::unexpected(made.error());
            key.emplace(std::move(*made));
        }
        PublicKeyInfo info(allocator_);
        info.alg.assign("ed25519");
        base64_encode(key->public_key(), info.public_key);
        request.key.emplace(std::move(info));
        pairing.key.emplace(std::move(*key));
    }
    String body(allocator_);
    write_pairing_request(request, body);

    auto url = api_url("/pairing");
    Call call;
    call.method    = Method::post;
    call.url       = *url;
    call.body      = bytes_of(body);
    call.anonymous = true;
    // A refusal here says nothing of the token this client may hold already
    const bool held = held_;
    auto code       = read<PairingCode>(call, read_pairing_code);
    held_           = held;
    if (!code)
        return std::unexpected(code.error());
    if (!*code)
        return fail(Category::unsupported, "a pairing code of a newer schema (SPEC.md 3.2)");
    PairingCode& document = **code;

    // What the console shows and polls must be of the form § 5.2 gives,
    // and the poll on the server's origin: it is signed (§ 2)
    if (!is_pairing_code(document.code))
        return fail(Category::invalid_response, "a pairing code not of SPEC.md 5.2's form");
    const auto poll = resolve_url(origin(), document.poll, allocator_);
    if (!poll)
        return std::unexpected(poll.error());
    const auto poll_parts = split_url(*poll);
    if (!poll_parts || !same_origin(*poll_parts, origin()))
        return fail(Category::invalid_response, "a poll address off the server's origin (SPEC.md 2)");
    for (const std::string_view link :
        { std::string_view(document.verify), std::string_view(document.verify_complete) })
    {
        const auto parts = split_url(link);
        if (parts && (check_scheme(*parts) || (plain_ && same_origin(*parts, origin()))))
            continue;
        // The words stay as they are: apps compared them before there was a reason
        Error error = Error::make(Category::invalid_response, "a verify address that is not an https URL");
        if (parts && parts->scheme == "http")
            error.set_reason(Reason::insecure_verify);
        return std::unexpected(error);
    }
    if (!document.verify_complete.contains(document.code))
        return fail(Category::invalid_response, "a verify_complete without the code (SPEC.md 5.2)");

    // § 5.3: the key seen while asking is shown with the code, and the polls
    // go over that key alone
    if (plain_)
    {
        // L-2.6-15: the device's own key takes the place of the server's
        pairing.fingerprint = short_form(Sha256::of(std::as_bytes(std::span(pairing.key->public_key()))));
        pairing.own_key     = true;
    }
    else if (trust_ != nullptr && trust_->seen())
    {
        pairing.spki        = *trust_->seen();
        pairing.fingerprint = short_form(*pairing.spki);
        if (trust_->mode() == ServerTrust::Mode::unverified)
            trust_->pin(*pairing.spki);
    }
    pairing.wait = static_cast<std::uint32_t>(std::clamp<std::uint64_t>(document.interval, 1, max_interval));
    // L-5.2-21: the time left is counted from here, by a clock that does not jump
    pairing.countdown.take(
        static_cast<std::uint32_t>(std::min<std::uint64_t>(document.expires, max_pairing_seconds)));
    pairing.standing = { PairingStage::waiting, pairing.countdown.left() };
    pairing.code     = std::move(document);
    return pairing;
}

Result<PairingPlan> Client::plan_pairing(
    TelemetrySections reads, const std::optional<TelemetryChoices>& answer) const
{
    if (!handshake_)
        return fail(Category::usage, "no handshake yet: call handshake() first");
    return lantern::plan_pairing(asks(), reads, answer);
}

Result<ServicesPlan> Client::plan_services(Services offers, const std::optional<Services>& answer) const
{
    if (!handshake_)
        return fail(Category::usage, "no handshake yet: call handshake() first");
    return lantern::plan_services(asks(), offers, answer);
}

Result<PollState> Client::poll_pairing(Pairing& pairing, CredentialStore* store)
{
    if (!handshake_)
        return fail(Category::usage, "no handshake yet: call handshake() first");
    const String uid(handshake_->uid, allocator_);
    const auto url = resolve_url(origin(), pairing.code.poll, allocator_);
    if (!url)
        return std::unexpected(url.error());
    const auto parts = split_url(*url);
    if (!parts || !same_origin(*parts, origin()))
        return fail(Category::invalid_response, "a poll address off the server's origin (SPEC.md 2)");

    Call call;
    call.url       = *url;
    call.anonymous = true;
    std::optional<DeviceSigner> poll_signer;
    if (pairing.key)
    {
        if (random_ == nullptr)
            return fail(Category::usage, "a keyed poll needs a RandomSource (ClientConfig::random)");
        poll_signer.emplace(*pairing.key, *random_, *clock_);
        poll_signer->set_clock_offset(clock_offset_);
        call.poll_signer = &*poll_signer;
    }
    // § 4.4: a server in maintenance gives nobody a token, and refuses nobody
    const auto later = [&pairing](const Error& error) -> Result<PollState>
    {
        if (error.code() != Code::maintenance)
            return std::unexpected(error);
        if (!pairing.usual_wait)
            pairing.usual_wait = pairing.wait;
        pairing.wait = std::max(*pairing.usual_wait, error.retry_after());
        return PollState::waiting;
    };
    const auto response = fetch(call);
    if (!response)
        return later(response.error());
    if (pairing.usual_wait && response->status != 503)
    {
        pairing.wait = *pairing.usual_wait;
        pairing.usual_wait.reset();
    }
    if (response->status == 202 || response->status == 410)
    {
        // § 5.2: where it stands and the seconds left, when the server says them; a 410, which end it was
        const auto now   = std::chrono::steady_clock::now();
        pairing.standing = pairing_standing(response->status, response->body, pairing.countdown.left(now));
        if (response->status == 202 && pairing.standing.left)
            pairing.countdown.take(*pairing.standing.left, now);
        else if (pairing.standing.over())
            pairing.countdown.stop();
        if (response->status == 202)
            return PollState::waiting;
    }
    if (response->status == 429)
    {
        // RFC 8628's slow_down: poll less often, and at least as late as asked
        const Error error = problem(*response);
        pairing.wait      = std::max<std::uint32_t>(pairing.wait + 5, error.retry_after());
        pairing.wait      = std::min<std::uint32_t>(pairing.wait, 600);
        return PollState::waiting;
    }
    if (response->status != 200)
        return later(problem(*response));
    if (!detail::json_media_type(response->content_type))
        return fail(Category::invalid_response, "a token that is not application/json");
    const auto read = read_pairing_token(response->body, decode_);
    if (!read)
        return std::unexpected(read.error());
    if (!*read)
        return fail(Category::unsupported, "a token of a newer schema (SPEC.md 3.2)");
    const PairingToken& token = **read;
    if (!bearer_token(token.token))
        return fail(Category::invalid_response, "a token that is not a bearer token (RFC 6750)");

    // A server that did not bind the token (bound: false) issued a
    // bearer-only one: the key is dropped
    const bool bound = pairing.key && token.bound.value_or(true);
    if (!bound && plain_)
        return fail(Category::refused, "a bearer-only token over plain HTTP is not taken (SPEC.md 2.6)");
    if (bound)
    {
        if (auto set = set_credentials(token.token, *pairing.key); !set)
            return std::unexpected(set.error());
    }
    else if (auto set = set_bearer_token(token.token); !set)
        return std::unexpected(set.error());

    if (store != nullptr)
    {
        Credentials credentials(allocator_);
        credentials.token.assign(token.token);
        credentials.origin = origin_text_;
        if (bound)
            credentials.key = pairing.key->seed();
        if (!plain_ && trust_ != nullptr && trust_->mode() == ServerTrust::Mode::pinned)
            credentials.spki = trust_->pinned();
        // A record without a key takes the place of one with: its key is kept apart (L-5.4-17)
        if (!credentials.key)
            keep_former_key(*store, uid);
        if (auto kept = store->store(uid, credentials); !kept)
            return std::unexpected(kept.error());
    }
    pairing.standing = { PairingStage::paired, std::nullopt };
    pairing.countdown.stop();
    return PollState::paired;
}

} // namespace lantern
