// SPEC.md § 19.6: the state a peer's connection is in, and what the client does
// about it.
#include <lantern/peer_trust.hpp>

#include <algorithm>
#include <array>
#include <span>
#include <string_view>

#include <lantern/tls.hpp>

namespace lantern
{

PeerAssessment assess_peer(const std::optional<PeerPin>& pin, const PeerObservation& seen) noexcept
{
    PeerAssessment out;
    if (seen.no_uid) // nothing to pin it to (L-19.5-6, L-19.6-10)
    {
        out.state = seen.tls ? PeerState::unpinnable : PeerState::unprotected;
        return out;
    }
    const bool pinned_tls = pin && pin->mode == PeerPinMode::tls && pin->spki;
    if (!seen.tls)
    {
        if (!pin)
            out.state = PeerState::unprotected;
        else
            out.state = pinned_tls ? PeerState::downgraded : PeerState::known;
        return out;
    }
    if (pinned_tls)
    {
        // The certificate, and the announcement when there is one, are the pin's
        const bool same = seen.presented && same_digest(*seen.presented, *pin->spki)
            && (!seen.announced || same_digest(*seen.announced, *pin->spki));
        out.state = same ? PeerState::known : PeerState::changed;
        return out;
    }
    // No pin, or a plain one, and a peer that now speaks HTTPS
    const bool announced_its_own
        = seen.announced && seen.presented && same_digest(*seen.announced, *seen.presented);
    out.state = announced_its_own ? PeerState::first_sight : PeerState::unpinnable;
    return out;
}

std::string_view peer_state_name(PeerState state) noexcept
{
    switch (state)
    {
        case PeerState::known:
            return "known";
        case PeerState::first_sight:
            return "first sight";
        case PeerState::unpinnable:
            return "unpinnable";
        case PeerState::changed:
            return "changed";
        case PeerState::downgraded:
            return "downgraded";
        case PeerState::unprotected:
            return "unprotected";
    }
    return "unprotected";
}

std::span<const PeerChoice> peer_choices(bool has_uid) noexcept
{
    static constexpr std::array<PeerChoice, 3> all { PeerChoice::trust_once, PeerChoice::pin,
        PeerChoice::refuse };
    static constexpr std::array<PeerChoice, 2> without_pin { PeerChoice::trust_once, PeerChoice::refuse };
    return has_uid ? std::span<const PeerChoice>(all) : std::span<const PeerChoice>(without_pin);
}

std::string_view peer_state_words(PeerState state, bool has_uid) noexcept
{
    if (!has_uid)
    {
        if (state == PeerState::unprotected)
            return "This console does not say which console it is, and does not encrypt its connection: "
                   "nothing can be kept about it, and the file and your download permission would cross "
                   "the network in the clear.";
        if (state == PeerState::unpinnable)
            return "This console does not say which console it is: nothing proves who it is, and nothing "
                   "can be kept about it.";
    }
    switch (state)
    {
        case PeerState::known:
            return "This console is the one you used before.";
        case PeerState::first_sight:
            return "This console shows its fingerprint for the first time; it is kept from now on.";
        case PeerState::unpinnable:
            return "This console shows no fingerprint of its own, or its certificate is not the one it "
                   "announces: nothing proves who it is.";
        case PeerState::changed:
            return "This console's certificate is not the one you used before. It may have renewed its "
                   "key, or another device may be answering in its place.";
        case PeerState::downgraded:
            return "This console used to encrypt its connection and no longer does: the file and your "
                   "download permission would cross the network in the clear.";
        case PeerState::unprotected:
            return "This console does not encrypt its connection: the file and your download permission "
                   "would cross the network in the clear, to anyone who listens.";
    }
    return "";
}

Result<void> PeerTrust::admit(const PeerEndpoint& peer, const std::optional<Digest>& presented)
{
    if (peer.tls && !presented)
        return fail(Category::usage, "a peer over HTTPS is judged by the key its connection shows");
    // L-19.8-2: a peer that answers plain HTTP on a link between two devices is refused before all
    // this: nobody is asked, no "trust once" stands, and a `plain` pin is neither used nor kept for it
    if (peer_over_link(peer.host, peer.tls) == PeerOverLink::refuse)
    {
        last_.reset();
        return fail(Category::refused,
            "the peer was refused: plain HTTP is not spoken on a link between two devices (SPEC.md 19.8)");
    }
    // L-19.5-6: no pin is looked up or kept for a peer with no uid; a uid that is no UUID is none
    const bool has_uid = is_peer_uid(peer.uid);
    std::optional<PeerPin> pin;
    if (has_uid)
    {
        auto loaded = store_->load(peer.uid);
        if (!loaded)
            return std::unexpected(loaded.error());
        pin = *loaded;
    }
    PeerObservation seen;
    seen.no_uid                     = !has_uid;
    seen.tls                        = peer.tls;
    seen.announced                  = peer.tls ? peer.spki : std::nullopt;
    seen.presented                  = peer.tls ? presented : std::nullopt;
    const PeerAssessment assessment = assess_peer(pin, seen);
    last_                           = assessment.state;
    if (assessment.state == PeerState::known)
        return {};
    if (assessment.state == PeerState::first_sight)
    {
        PeerPin keep;
        keep.mode = PeerPinMode::tls;
        keep.spki = presented;
        return store_->store(peer.uid, keep);
    }
    if (once_ && once_->spki.has_value() == seen.presented.has_value()
        && (!seen.presented || same_digest(*once_->spki, *seen.presented))
        && (has_uid ? std::ranges::equal(once_->uid, peer.uid)
                    : (std::ranges::all_of(once_->uid, [](char c) { return c == '\0'; })
                          && once_->host_size == peer.host.size()
                          && std::string_view(once_->host.data(), once_->host_size) == peer.host
                          && once_->port == peer.port)))
        return {};
    // L-19.6-5: nobody to ask, or no answer, is a refusal
    PeerChoice choice = PeerAssessment::default_choice();
    if (prompter_ != nullptr)
    {
        PeerPrompt prompt;
        prompt.uid       = has_uid ? peer.uid : std::string_view {};
        prompt.state     = assessment.state;
        prompt.words     = peer_state_words(assessment.state, has_uid);
        prompt.choices   = peer_choices(has_uid);
        prompt.tls       = peer.tls;
        prompt.presented = seen.presented;
        prompt.announced = seen.announced;
        if (pin && pin->mode == PeerPinMode::tls)
            prompt.pinned = pin->spki;
        choice = prompter_->choose(prompt);
    }
    switch (choice)
    {
        case PeerChoice::trust_once:
        {
            Once once;
            if (has_uid)
                std::ranges::copy(peer.uid, once.uid.begin());
            else if (peer.host.size() <= once.host.size())
            {
                std::ranges::copy(peer.host, once.host.begin());
                once.host_size = peer.host.size();
                once.port      = peer.port;
            }
            else
                return {}; // a host too long to remember: this connection only
            once.spki = seen.presented;
            once_     = once;
            return {};
        }
        case PeerChoice::pin:
        {
            if (!has_uid) // a peer with no uid has no pin to keep: a refusal (L-19.6-10)
                break;
            PeerPin keep;
            keep.mode = peer.tls ? PeerPinMode::tls : PeerPinMode::plain;
            if (peer.tls)
                keep.spki = presented;
            return store_->store(peer.uid, keep);
        }
        case PeerChoice::refuse:
            break;
    }
    return fail(
        Category::refused, "the peer was refused: its connection is not one the user trusted (SPEC.md 19.6)");
}

bool PeerConnectionCheck::accept(std::span<const std::uint8_t> spki_der)
{
    const Digest key    = Sha256::of(std::as_bytes(spki_der));
    const auto admitted = trust_->admit(*peer_, key);
    if (admitted)
        return true;
    refusal_ = admitted.error();
    return false;
}

} // namespace lantern
