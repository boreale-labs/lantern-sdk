// SPEC.md § 19.6: the state a peer's connection is in, and what the client does
// about it.
#include <lantern/peer_trust.hpp>

#include <algorithm>

#include <lantern/tls.hpp>

namespace lantern
{

PeerAssessment assess_peer(const std::optional<PeerPin>& pin, const PeerObservation& seen) noexcept
{
    PeerAssessment out;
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

std::string_view peer_state_words(PeerState state) noexcept
{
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
    if (!is_peer_uid(peer.uid))
        return fail(Category::usage,
            "a peer is known by the uid its discovery reply gives, which a DNS-SD record does not (SPEC.md "
            "19.6)");
    if (peer.tls && !presented)
        return fail(Category::usage, "a peer over HTTPS is judged by the key its connection shows");
    const auto pin = store_->load(peer.uid);
    if (!pin)
        return std::unexpected(pin.error());
    PeerObservation seen;
    seen.tls                        = peer.tls;
    seen.announced                  = peer.tls ? peer.spki : std::nullopt;
    seen.presented                  = peer.tls ? presented : std::nullopt;
    const PeerAssessment assessment = assess_peer(*pin, seen);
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
    if (once_ && std::ranges::equal(once_->uid, peer.uid)
        && once_->spki.has_value() == seen.presented.has_value()
        && (!seen.presented || same_digest(*once_->spki, *seen.presented)))
        return {};
    // L-19.6-5: nobody to ask, or no answer, is a refusal
    PeerChoice choice = PeerAssessment::default_choice();
    if (prompter_ != nullptr)
    {
        PeerPrompt prompt;
        prompt.uid       = peer.uid;
        prompt.state     = assessment.state;
        prompt.words     = peer_state_words(assessment.state);
        prompt.tls       = peer.tls;
        prompt.presented = seen.presented;
        prompt.announced = seen.announced;
        if (*pin && (*pin)->mode == PeerPinMode::tls)
            prompt.pinned = (*pin)->spki;
        choice = prompter_->choose(prompt);
    }
    switch (choice)
    {
        case PeerChoice::trust_once:
        {
            Once once;
            std::ranges::copy(peer.uid, once.uid.begin());
            once.spki = seen.presented;
            once_     = once;
            return {};
        }
        case PeerChoice::pin:
        {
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
