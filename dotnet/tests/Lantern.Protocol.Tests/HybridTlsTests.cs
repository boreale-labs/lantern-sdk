// SPDX-License-Identifier: MIT

using Xunit;

namespace Lantern.Tests;

/// <summary>
/// The hybrid post-quantum TLS exchange (SPEC.md § 2, L-2-12, a SHOULD). .NET's <c>SslStream</c> wraps the platform's TLS
/// (OpenSSL on Linux, SChannel on Windows) and the library sets no list of groups, so whether the exchange is offered
/// is the platform's. This test runs where CI starts <c>tools/pq-tls-server.sh</c> (a server that takes only
/// X25519MLKEM768) and sets <c>LANTERN_PQ_TLS_URL</c>: a client that does not offer the group fails the handshake, so
/// a runner whose OpenSSL or .NET loses it turns the job red.
/// </summary>
public sealed class HybridTlsTests
{
    [Fact]
    public async Task ATransportReachesAServerThatTakesOnlyTheHybridPostQuantumExchange()
    {
        var url = Environment.GetEnvironmentVariable("LANTERN_PQ_TLS_URL");
        Assert.SkipWhen(string.IsNullOrEmpty(url), "LANTERN_PQ_TLS_URL is not set: no server that takes only X25519MLKEM768");

        using var transport = new HttpTransport(verify: false);
        using var response = await transport.SendAsync(new TransportRequest("GET", url!, new Headers()), TimeSpan.FromSeconds(10));
        Assert.Equal(200, response.Status);
    }
}
