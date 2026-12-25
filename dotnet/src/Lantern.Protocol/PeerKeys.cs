// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>
/// What a <see cref="Sources.PeerTransport"/> also is when it reaches consoles on a permit, while the server is away (SPEC.md
/// § 27.5): <see cref="PinningPeerTransport"/>, or what a program brings. The server's card says which key a console has, so
/// that nothing is asked of the user, and whatever is pinned does not count.
/// </summary>
public interface IPeerKeys
{
    /// <summary>The fingerprint of the certificate that <paramref name="peer"/> presents: a TLS handshake, and nothing after it.</summary>
    /// <exception cref="TransportException">No handshake.</exception>
    Task<string> KeyAsync(Peer peer, TimeSpan timeout, CancellationToken cancellationToken = default);

    /// <summary>
    /// Sends a request over a connection whose certificate has the fingerprint <paramref name="spki"/>, checked before a byte of
    /// the request goes over it, and gives the answer once its headers are read. Without a proxy: none is given the permit.
    /// </summary>
    /// <exception cref="PinMismatchException">The console's key is not <paramref name="spki"/>.</exception>
    /// <exception cref="TransportException">The connection failed, or there was no answer in time.</exception>
    Task<TransportResponse> SendAsync(TransportRequest request, string spki, TimeSpan timeout, CancellationToken cancellationToken = default);
}
