// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;

namespace Lantern;

/// <summary>
/// What carries a request to the mirrors a server names in a grant (SPEC.md § 19.7): <see cref="HttpSourceTransport"/>, or
/// what a program brings. It follows no redirect, decodes no content coding, and adds nothing that says who asks.
/// </summary>
public interface ISourceTransport
{
    /// <summary>
    /// Sends a request and gives the answer once its headers are read. The certificate of the very connection is checked
    /// before a byte of the request goes over it (L-19.7-6): its key must be the one of <paramref name="spki"/>, whatever its
    /// names, its dates and who signed it, or, without one, the CA store must accept it as a site's.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="spki">The SHA-256 of the key the server gave for the mirror (hex), <c>null</c> for none.</param>
    /// <param name="timeout">The wait for the headers, then between two reads of the body.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="PinMismatchException">The mirror's key is not <paramref name="spki"/>.</exception>
    /// <exception cref="TransportException">The connection failed, or there was no answer in time.</exception>
    Task<TransportResponse> SendAsync(TransportRequest request, string? spki, TimeSpan timeout, CancellationToken cancellationToken = default);
}

/// <summary>
/// Reaches the mirrors of a grant over <c>HttpClient</c>. A mirror at an address of a private network is reached without a
/// proxy: none is given the grant. Keep one for as long as the application runs.
/// </summary>
/// <param name="ca">Certificates (DER or PEM bytes) to trust besides the system's roots.</param>
public sealed class HttpSourceTransport(IEnumerable<ReadOnlyMemory<byte>>? ca = null) : ISourceTransport, IDisposable
{
    private readonly ReadOnlyMemory<byte>[] _ca = [.. ca ?? []];
    private readonly ConcurrentDictionary<(string? Spki, bool Near), Lazy<HttpTransport>> _transports = new();
    private int _disposed;

    /// <inheritdoc />
    public Task<TransportResponse> SendAsync(TransportRequest request, string? spki, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var near = PeerRules.PlainHttpToPeer(Origins.OriginOf(request.Url).Host);
        var transport = _transports.GetOrAdd(
            (spki, near),
            key => new Lazy<HttpTransport>(() => new HttpTransport(pin: key.Spki, ca: _ca, handler: new HttpClientHandler { UseProxy = !key.Near })));
        return transport.Value.SendAsync(request, timeout, cancellationToken);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        foreach (var transport in _transports.Values)
        {
            if (transport.IsValueCreated)
            {
                transport.Value.Dispose();
            }
        }
    }
}
