// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;

namespace Lantern;

/// <summary>What a client finds when it looks at a peer's connection (SPEC.md § 19.6).</summary>
public enum PeerState
{
    /// <summary>A pin exists and matches: the client goes on.</summary>
    Known,

    /// <summary>No pin; the peer announces the fingerprint of the certificate it serves: the client pins it and goes on.</summary>
    FirstSight,

    /// <summary>No pin; the peer speaks HTTPS and announces no fingerprint, or a certificate that is not the one it serves: the client asks.</summary>
    Unpinnable,

    /// <summary>A <c>tls</c> pin exists and the certificate, or the announced fingerprint, is another: the client asks.</summary>
    Changed,

    /// <summary>A <c>tls</c> pin exists and the peer now answers plain HTTP: the client asks.</summary>
    Downgraded,

    /// <summary>No pin; the peer speaks plain HTTP: the client asks.</summary>
    Unprotected,
}

/// <summary>What a user chooses in a state that asks (SPEC.md § 19.6, L-19.6-4).</summary>
public enum PeerChoice
{
    /// <summary>Refuse: the file comes from its server or another source. The default, and what a client does with no one to ask.</summary>
    Refuse = 0,

    /// <summary>Trust the peer for this transfer only; nothing is kept.</summary>
    TrustOnce,

    /// <summary>Keep what the peer shows now (<c>tls</c> with its fingerprint, or <c>plain</c>) in place of any former pin.</summary>
    Pin,
}

/// <summary>What a client keeps of a peer it let be used (SPEC.md § 19.6): <c>tls</c> with the fingerprint, or <c>plain</c>.</summary>
public sealed record PeerPin
{
    private PeerPin(bool tls, string? spki)
    {
        Tls = tls;
        Spki = spki;
    }

    /// <summary>Whether it is a <c>tls</c> pin (the peer serves a certificate of this fingerprint) or a <c>plain</c> one.</summary>
    public bool Tls { get; }

    /// <summary>The fingerprint of a <c>tls</c> pin, in lower-case hex; <c>null</c> for a <c>plain</c> one.</summary>
    public string? Spki { get; }

    /// <summary>A <c>tls</c> pin.</summary>
    /// <exception cref="DocumentException"><paramref name="spki"/> is not 64 hex digits.</exception>
    public static PeerPin ForTls(string spki)
    {
        ArgumentNullException.ThrowIfNull(spki);
        return Lantern.Spki.IsSha256Hex(spki)
            ? new PeerPin(true, spki.ToLowerInvariant())
            : throw new DocumentException("spki", "the SHA-256 of the certificate's key, 64 hex digits");
    }

    /// <summary>A <c>plain</c> pin: the peer answers plain HTTP.</summary>
    public static PeerPin ForPlain() => new(false, null);
}

/// <summary>Where a client keeps the peer pins of one console profile, by the peer's <c>uid</c> (L-19.6-6).</summary>
public interface IPeerPinStore
{
    /// <summary>The pin of the peer with this <c>uid</c>, or <c>null</c>.</summary>
    Task<PeerPin?> GetAsync(string uid, CancellationToken cancellationToken = default);

    /// <summary>Keeps a pin, in place of any former one.</summary>
    Task SaveAsync(string uid, PeerPin pin, CancellationToken cancellationToken = default);

    /// <summary>Forgets a peer: it is back in <see cref="PeerState.FirstSight"/> or <see cref="PeerState.Unprotected"/> (L-19.6-7).</summary>
    Task ForgetAsync(string uid, CancellationToken cancellationToken = default);

    /// <summary>Every pin, by <c>uid</c>, so that a user sees the peers it pinned (L-19.6-7).</summary>
    Task<IReadOnlyDictionary<string, PeerPin>> ListAsync(CancellationToken cancellationToken = default);
}

/// <summary>Keeps peer pins in memory.</summary>
public sealed class MemoryPeerPinStore : IPeerPinStore
{
    private readonly ConcurrentDictionary<string, PeerPin> _pins = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public Task<PeerPin?> GetAsync(string uid, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(uid);
        return Task.FromResult(_pins.TryGetValue(uid, out var pin) ? pin : null);
    }

    /// <inheritdoc />
    public Task SaveAsync(string uid, PeerPin pin, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(uid);
        ArgumentNullException.ThrowIfNull(pin);
        _pins[uid] = pin;
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task ForgetAsync(string uid, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(uid);
        _pins.TryRemove(uid, out _);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<IReadOnlyDictionary<string, PeerPin>> ListAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyDictionary<string, PeerPin>>(new Dictionary<string, PeerPin>(_pins, StringComparer.Ordinal));
}

/// <summary>What a user is asked in a state that asks (SPEC.md § 19.6, L-19.6-3).</summary>
/// <param name="Peer">The peer.</param>
/// <param name="State">The state; never <see cref="PeerState.Known"/> or <see cref="PeerState.FirstSight"/>.</param>
/// <param name="Pinned">What the client holds for the peer, or <c>null</c>.</param>
/// <param name="Presented">The fingerprint of the certificate of the connection, or <c>null</c> over plain HTTP.</param>
/// <param name="Message">What is wrong, in words a user reads.</param>
/// <param name="ShortFingerprint">The short form (§ 5.3) of <paramref name="Presented"/>, for comparing it with what the peer shows where its user turns sharing on.</param>
/// <param name="Choices">The choices to offer, the default last: three, or two (trust once, refuse) for a peer with no <c>uid</c> (L-19.6-10).</param>
public sealed record PeerQuestion(Peer Peer, PeerState State, PeerPin? Pinned, string? Presented, string Message, string? ShortFingerprint, IReadOnlyList<PeerChoice>? Choices = null)
{
    /// <summary>The choices to offer, the default last.</summary>
    public IReadOnlyList<PeerChoice> Offered => Choices ?? PeerPinning.Choices;
}

/// <summary>Asks a user which of the three choices they take (L-19.6-4). It must never answer for them (L-19.6-5).</summary>
public delegate Task<PeerChoice> PeerPrompt(PeerQuestion question, CancellationToken cancellationToken);

/// <summary>
/// What was decided about a peer's connection: the state, the choice (<see cref="PeerChoice.Refuse"/> when it was not
/// asked and <see cref="State"/> does not ask, then <see cref="Allowed"/> is what the state says), and whether the
/// grant may go. A peer that answers plain HTTP on a link between two devices is refused with nobody asked (L-19.8-2):
/// <see cref="PeerState.Unprotected"/>, no <see cref="Choice"/>, not <see cref="Allowed"/>.
/// </summary>
/// <param name="Peer">The peer.</param>
/// <param name="State">The state.</param>
/// <param name="Choice">What the user chose, or <c>null</c> when nobody was asked.</param>
/// <param name="Allowed">Whether the client may use the peer.</param>
/// <param name="Presented">The fingerprint of the certificate seen, or <c>null</c>.</param>
public sealed record PeerDecision(Peer Peer, PeerState State, PeerChoice? Choice, bool Allowed, string? Presented);

/// <summary>
/// The states of a peer's connection (SPEC.md § 19.6) and what a client does in each. Test vectors:
/// <c>vectors/peer-pinning.json</c>.
/// </summary>
public static class PeerPinning
{
    /// <summary>The choices a client offers in a state that asks, the default last: trust once, pin, refuse (L-19.6-4).</summary>
    public static IReadOnlyList<PeerChoice> Choices { get; } = [PeerChoice.TrustOnce, PeerChoice.Pin, PeerChoice.Refuse];

    /// <summary>The choices for a peer with no <c>uid</c>, which has no pin to keep: trust once, refuse (L-19.6-10).</summary>
    public static IReadOnlyList<PeerChoice> ChoicesUnidentified { get; } = [PeerChoice.TrustOnce, PeerChoice.Refuse];

    /// <summary>The choice taken when none is made: <see cref="PeerChoice.Refuse"/>.</summary>
    public const PeerChoice Default = PeerChoice.Refuse;

    private static bool Same(string? a, string? b) => a is not null && b is not null && string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The state of a peer's connection.
    /// </summary>
    /// <param name="pin">What the client holds for the peer, or <c>null</c>.</param>
    /// <param name="tls">Whether the peer answers HTTPS.</param>
    /// <param name="announced">The fingerprint its reply announces, or <c>null</c>.</param>
    /// <param name="presented">The fingerprint of the certificate of the connection, or <c>null</c> over plain HTTP.</param>
    /// <param name="identified">Whether the peer has a <c>uid</c> (§ 19.5). Without one it has no pin, whatever <paramref name="pin"/> says: <see cref="PeerState.Unpinnable"/> over HTTPS, <see cref="PeerState.Unprotected"/> over plain HTTP (L-19.6-10).</param>
    public static PeerState Classify(PeerPin? pin, bool tls, string? announced, string? presented, bool identified = true)
    {
        if (!identified)
        {
            return tls ? PeerState.Unpinnable : PeerState.Unprotected;
        }

        if (!tls)
        {
            return pin is null ? PeerState.Unprotected : pin.Tls ? PeerState.Downgraded : PeerState.Known;
        }

        if (pin is { Tls: true })
        {
            return Same(presented, pin.Spki) && (announced is null || Same(announced, pin.Spki)) ? PeerState.Known : PeerState.Changed;
        }

        return Same(announced, presented) ? PeerState.FirstSight : PeerState.Unpinnable;
    }

    /// <summary>Whether a client asks its user in this state (L-19.6-1).</summary>
    public static bool Asks(PeerState state) => state is PeerState.Unpinnable or PeerState.Changed or PeerState.Downgraded or PeerState.Unprotected;

    /// <summary>What is wrong, in words a user reads (L-19.6-3); empty for a state that does not ask.</summary>
    public static string Explain(PeerState state, string peerName) => state switch
    {
        PeerState.Unpinnable => Text.Format($"{peerName} shows no fingerprint for its certificate, or one that is not the certificate it serves: it cannot be checked."),
        PeerState.Changed => Text.Format($"The certificate of {peerName} is not the one you kept for it: it was renewed, or something else answers in its place."),
        PeerState.Downgraded => Text.Format($"{peerName} used to encrypt its connection and no longer does: what you send it and what it sends cross the network in the clear."),
        PeerState.Unprotected => Text.Format($"{peerName} does not encrypt its connection: your grant and the file cross the network in the clear, to anyone who listens."),
        _ => string.Empty,
    };

    /// <summary>
    /// Decides what to do with a peer whose connection shows <paramref name="presented"/> (SPEC.md § 19.6), keeping
    /// or forgetting pins as the rules say. A state that asks goes to <paramref name="prompt"/>; with none (a transfer
    /// in the background), or when it fails to answer a defined choice, the peer is refused (L-19.6-5). A peer that answers
    /// plain HTTP on a link between two devices (§ 19.8) is refused before all this: nobody is asked, and a <c>plain</c>
    /// pin is neither used nor kept for it (L-19.8-2).
    /// </summary>
    /// <param name="peer">The peer, as discovery gave it.</param>
    /// <param name="presented">The fingerprint of the certificate of the connection the client will use, or <c>null</c> over plain HTTP.</param>
    /// <param name="store">Where the profile's pins are kept.</param>
    /// <param name="prompt">Asks the user, or <c>null</c> when there is no one to ask.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public static async Task<PeerDecision> DecideAsync(Peer peer, string? presented, IPeerPinStore store, PeerPrompt? prompt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(store);
        if (PeerRules.OverLink(peer.Address, peer.Tls) == PeerOverLink.Refuse)
        {
            return new PeerDecision(peer, PeerState.Unprotected, null, false, null);
        }

        // A pin belongs to a peer, by its uid, never to an address or to another uid (L-19.6-6); none is read or kept
        // for a peer with no uid (L-19.5-6).
        var identified = peer.Identified;
        var kept = identified ? await store.GetAsync(peer.Uid!, cancellationToken).ConfigureAwait(false) : null;
        var state = Classify(kept, peer.Tls, peer.Spki, presented, identified);
        switch (state)
        {
            case PeerState.Known:
                return new PeerDecision(peer, state, null, true, presented);
            case PeerState.FirstSight:
                if (identified)
                {
                    await store.SaveAsync(peer.Uid!, PeerPin.ForTls(presented!), cancellationToken).ConfigureAwait(false);
                }

                return new PeerDecision(peer, state, null, true, presented);
        }

        var choice = Default;
        if (prompt is not null)
        {
            var question = new PeerQuestion(peer, state, kept, presented, Explain(state, peer.Name.Length > 0 ? peer.Name : "This peer"),
                presented is null ? null : Spki.ShortFingerprint(presented), identified ? Choices : ChoicesUnidentified);
            try
            {
                choice = await prompt(question, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception error) when (error is not OperationCanceledException)
#pragma warning disable CA1031 // a prompt that fails has not been answered: the peer is refused
            {
                choice = Default;
            }
#pragma warning restore CA1031

            // Anything undefined is a refusal, and so is "pin" for a peer with no uid: it offers no such choice (L-19.6-10).
            if (!Enum.IsDefined(choice) || (choice == PeerChoice.Pin && !identified))
            {
                choice = Default;
            }
        }

        if (choice == PeerChoice.Pin)
        {
            await store.SaveAsync(peer.Uid!, presented is null ? PeerPin.ForPlain() : PeerPin.ForTls(presented), cancellationToken).ConfigureAwait(false);
        }

        return new PeerDecision(peer, state, choice, choice != PeerChoice.Refuse, presented);
    }
}
