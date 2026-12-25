// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;

namespace Lantern;

/// <summary>
/// The transport that reaches peers (SPEC.md § 19.6; pass it as <see cref="Sources.PeerTransport"/>). Before it sends a
/// peer anything but the TLS handshake, it reads the certificate the peer presents, puts the peer in a state
/// (<see cref="PeerPinning"/>), asks the user when the state asks, and sends nothing, a grant included, to a peer that
/// is refused (L-19.6-1, L-19.6-5). The request then goes over a connection that accepts that one certificate and no
/// other, so a certificate that changed between the look and the request fails the handshake.
/// </summary>
/// <remarks>
/// Make one for each transfer: <see cref="PeerChoice.TrustOnce"/> holds for the life of the transport and is not kept
/// beyond it; <see cref="PeerChoice.Pin"/> is kept in the store. Only the peers it was made with are reached. A
/// certificate's dates, names and chain are not looked at: no one vouches for them (L-19.6-2); the protocol is TLS 1.2
/// or newer.
/// </remarks>
public sealed class PinningPeerTransport : ITransport, IPeerKeys, IDisposable
{
    private readonly ConcurrentDictionary<string, Lazy<HttpTransport>> _vouched = new(StringComparer.Ordinal);
    private readonly IReadOnlyList<Peer> _peers;
    private readonly IPeerPinStore _store;
    private readonly PeerPrompt? _prompt;
    private readonly ConcurrentDictionary<string, Lazy<Task<(PeerDecision Decision, HttpTransport? Inner)>>> _decided = new(StringComparer.Ordinal);
    private readonly ConcurrentQueue<PeerDecision> _decisions = new();
    private int _disposed;

    /// <summary>A transport for these peers.</summary>
    /// <param name="peers">The peers it may reach, as discovery gave them.</param>
    /// <param name="store">Where the profile's peer pins are kept.</param>
    /// <param name="prompt">Asks the user in a state that asks; <c>null</c> for a transfer in the background, which refuses (L-19.6-5).</param>
    public PinningPeerTransport(IEnumerable<Peer> peers, IPeerPinStore store, PeerPrompt? prompt = null)
    {
        ArgumentNullException.ThrowIfNull(peers);
        ArgumentNullException.ThrowIfNull(store);
        _peers = [.. peers];
        _store = store;
        _prompt = prompt;
    }

    /// <summary>What was decided about each peer so far, in order: to show a user the short form of what was pinned (L-19.6-7).</summary>
    public IReadOnlyList<PeerDecision> Decisions => [.. _decisions];

    private static string KeyOf(string host, int port) => host.ToLowerInvariant() + ":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture);

    private static Peer? PeerAt(IReadOnlyList<Peer> peers, Uri uri)
    {
        foreach (var peer in peers)
        {
            if (Uri.TryCreate(peer.Url, UriKind.Absolute, out var known) && known.Scheme == uri.Scheme && known.Port == uri.Port
                && string.Equals(known.Host, uri.Host, StringComparison.OrdinalIgnoreCase) && string.Equals(known.IdnHost, uri.IdnHost, StringComparison.OrdinalIgnoreCase))
            {
                return peer;
            }
        }

        return null;
    }

    /// <summary>
    /// The fingerprint of the certificate that <paramref name="host"/>:<paramref name="port"/> presents: a TLS handshake
    /// (1.2 or newer) that takes any certificate, and nothing after it.
    /// </summary>
    /// <exception cref="TransportException">No handshake.</exception>
    public static async Task<string> PresentedAsync(string host, int port, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(host);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(host, port, deadline.Token).ConfigureAwait(false);
            string? seen = null;
            await using var tls = new SslStream(tcp.GetStream(), false, (_, certificate, _, _) =>
            {
                if (certificate is not null)
                {
                    seen = Spki.Sha256(certificate.GetRawCertData());
                }

                return seen is not null;
            });
            await tls.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = host,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck,
                },
                deadline.Token).ConfigureAwait(false);
            return seen ?? throw new TransportException(host + ": no certificate");
        }
        catch (Exception error) when (error is IOException or SocketException or AuthenticationException or InvalidOperationException or LanternException
            || (error is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            throw error as TransportException ?? new TransportException(Text.Clip(host, 100) + ": " + Text.Clip(error.Message, 300), error);
        }
    }

    private async Task<(PeerDecision, HttpTransport?)> DecideAsync(Peer peer, Uri uri, TimeSpan timeout, CancellationToken cancellationToken)
    {
        string? presented = null;
        if (peer.Tls)
        {
            presented = await PresentedAsync(uri.DnsSafeHost, uri.Port, timeout, cancellationToken).ConfigureAwait(false);
        }

        var decision = await PeerPinning.DecideAsync(peer, presented, _store, _prompt, cancellationToken).ConfigureAwait(false);
        _decisions.Enqueue(decision);
        // The request goes over a connection that takes the one certificate seen: the handshake fails for another.
        return (decision, decision.Allowed ? (peer.Tls ? new HttpTransport(verify: false, pin: presented) : new HttpTransport()) : null);
    }

    /// <inheritdoc />
    /// <exception cref="TransportException">The address is not one of the peers this transport was made with, the peer is refused, or the connection failed.</exception>
    public async Task<TransportResponse> SendAsync(TransportRequest request, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri) || PeerAt(_peers, uri) is not { } peer)
        {
            throw new TransportException(Text.Clip(request.Url, 100) + ": not the address of a peer");
        }

        var lazy = _decided.GetOrAdd(KeyOf(uri.Host, uri.Port), _ => new Lazy<Task<(PeerDecision, HttpTransport?)>>(() => DecideAsync(peer, uri, timeout, cancellationToken)));
        (PeerDecision Decision, HttpTransport? Inner) found;
        try
        {
            found = await lazy.Value.ConfigureAwait(false);
        }
        catch
        {
            _decided.TryRemove(KeyOf(uri.Host, uri.Port), out _);
            throw;
        }

        return found.Inner is null
            ? throw new TransportException(Text.Format($"{Text.Clip(peer.Name, 100)} is refused ({found.Decision.State}): nothing was sent to it"))
            : await found.Inner.SendAsync(request, timeout, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<string> KeyAsync(Peer peer, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return !_peers.Contains(peer) || !Uri.TryCreate(peer.Url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps
            ? throw new TransportException(Text.Clip(peer.Url, 100) + ": not the address of a peer over HTTPS")
            : await PresentedAsync(uri.DnsSafeHost, uri.Port, timeout, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public Task<TransportResponse> SendAsync(TransportRequest request, string spki, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(spki);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || PeerAt(_peers, uri) is null)
        {
            throw new TransportException(Text.Clip(request.Url, 100) + ": not the address of a peer over HTTPS");
        }

        return _vouched.GetOrAdd(spki, key => new Lazy<HttpTransport>(() => new HttpTransport(verify: false, pin: key, handler: new HttpClientHandler { UseProxy = false })))
            .Value.SendAsync(request, timeout, cancellationToken);
    }

    /// <inheritdoc />
    /// <remarks>A peer's key is never pinned this way: <see cref="PeerPinning"/> decides, and the user chooses.</remarks>
    public void PinSeen(string spki)
    {
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        foreach (var vouched in _vouched.Values.Where(v => v.IsValueCreated))
        {
            vouched.Value.Dispose();
        }

        foreach (var lazy in _decided.Values)
        {
            if (lazy.IsValueCreated && lazy.Value.IsCompletedSuccessfully)
            {
                lazy.Value.Result.Inner?.Dispose();
            }
        }
    }
}
