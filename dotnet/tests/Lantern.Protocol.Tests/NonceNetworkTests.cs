// SPDX-License-Identifier: MIT

using System.Net;
using System.Text;
using System.Text.Json;
using Lantern.Demo;
using Lantern.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// What one network holds of the signatures a server remembers (SPEC.md § 5.4): a fleet behind a proxy is not held to one
/// network's share, and no client chooses its own address.
/// </summary>
public sealed class NonceNetworkTests
{
    private const string Host = "shelf.example.org";
    private const string Path = DemoLibrary.Base + "/v1/apps";
    private static readonly SigningKey[] Keys = [.. Enumerable.Range(1, 12).Select(i => SigningKey.FromSeed([.. Enumerable.Repeat((byte)i, 32)]))];
    private static int _drawn;

    private static string Token(int i) => FormattableString.Invariant($"et_{i:D40}");

    /// <summary>A server that knows a key for each device and remembers 40 signatures: 10 for a network, 4 for a device.</summary>
    private static async Task<ServerOptions> Fleet(int? share = null)
    {
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("lea", ["library"]));
        var tokens = new MemoryTokens();
        for (var i = 0; i < Keys.Length; i++)
        {
            await tokens.InsertAsync(TokenStore.Hash(Token(i)), new TokenRecord
            {
                Id = FormattableString.Invariant($"t{i}"),
                Account = "lea",
                Device = FormattableString.Invariant($"Console {i}"),
                Scopes = ["library"],
                Created = 0,
                Key = Keys[i].PublicKey.ToArray(),
            });
        }

        return Served.Options() with { Auth = new ServerAuth(accounts, tokens) { NonceLimit = 40, NonceNetworkLimit = share } };
    }

    private static Dictionary<string, string> Signed(int device)
    {
        var bytes = new byte[16];
        BitConverter.TryWriteBytes(bytes, Interlocked.Increment(ref _drawn));
        var authorization = "Bearer " + Token(device);
        var signed = Keys[device].SignRequest("GET", "https://" + Host + Path, authorization, [], DateTimeOffset.UtcNow.ToUnixTimeSeconds(), Signatures.ToBase64Url(bytes));
        return new Dictionary<string, string>
        {
            ["Host"] = Host,
            ["Authorization"] = authorization,
            ["Signature-Input"] = signed.SignatureInput,
            ["Signature"] = signed.Signature,
        };
    }

    [Fact]
    public void ANetworkHoldsAShareOfTheNoncesAndGivesItBack()
    {
        var cache = new NonceCache(keep: 10, limit: 20, perNetwork: 3); // a key holds 2 at most
        void Full(string key, string nonce, double now, string? network) => Assert.Throws<NonceCacheFullException>(() => cache.Take(key, nonce, now, network));
        Assert.True(cache.Take("k", "a", 0, "n"));
        Assert.True(cache.Take("k", "b", 1, "n"));
        Full("k", "c", 2, "m");
        Assert.True(cache.Take("l", "a", 2, "n"));
        Full("m", "a", 3, "n");

        // A replay is one, full or not, and another network has its own share
        Assert.False(cache.Take("k", "a", 3, "n"));
        Assert.True(cache.Take("m", "a", 3, "m"));

        // One that is not known has no share
        Assert.True(cache.Take("m", "b", 4));
        Assert.True(cache.Take("o", "a", 4));

        // k's first went at 10: one more for it, and for its network
        Assert.True(cache.Take("k", "c", 10, "n"));
        Full("k", "d", 10, "m");
        Full("p", "a", 10, "n");
        Assert.Equal(6, cache.Count);
    }

    // name, share, proxies, the connection's address, X-Forwarded-For, refused of 12; # is the device's number
    [Theory]
    [InlineData("one address", null, "", "198.51.100.1", null, 2)]
    [InlineData("one IPv6 /64", null, "", "2001:db8:0:1::#", null, 2)]
    [InlineData("as many /64", null, "", "2001:db8:0:#::1", null, 0)]
    [InlineData("a larger share", 40, "", "198.51.100.1", null, 0)]
    [InlineData("a named proxy", null, "172.17.0.0/16", "172.17.0.1", "198.51.100.#", 0)]
    [InlineData("a named proxy that does not say", null, "172.17.0.0/16", "172.17.0.1", null, 0)]
    [InlineData("a proxy that is not named", null, "", "172.17.0.1", "198.51.100.#", 0)]
    [InlineData("one client of a named proxy, which writes the header too", null, "172.17.0.1", "172.17.0.1", "203.0.113.#, 198.51.100.1", 2)]
    [InlineData("a client from outside that writes the header", null, "", "198.51.100.1", "198.51.100.#", 2)]
    public async Task AFleetIsHeldToTheShareOfItsNetwork(string name, int? share, string named, string remote, string? forwarded, int refused)
    {
        var server = new LanternServer(DemoLibrary.Create(), await Fleet(share));
        var proxies = new TrustedProxies(named.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        var count = 0;
        for (var i = 0; i < Keys.Length; i++)
        {
            string At(string address) => address.Replace("#", (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal);
            var http = new DefaultHttpContext();
            http.Connection.RemoteIpAddress = IPAddress.Parse(At(remote));
            (http.Request.Method, http.Request.Path, http.Request.Scheme) = ("GET", Path, "https");
            http.Features.Get<IHttpRequestFeature>()!.RawTarget = Path;
            foreach (var (header, value) in Signed(i))
            {
                http.Request.Headers[header] = value;
            }

            if (forwarded is not null)
            {
                http.Request.Headers["X-Forwarded-For"] = At(forwarded);
            }

            await LanternEndpoints.HandleAsync(server, http, proxies);
            Assert.True(http.Response.StatusCode is 200 or 429, name + ": " + http.Response.StatusCode);
            count += http.Response.StatusCode == 429 ? 1 : 0;
        }

        Assert.True(refused == count, name + ": " + count);
    }

    [Theory]
    [InlineData("127.0.0.0/8", "198.51.100.1", 2)]
    [InlineData("127.0.0.0/8", "198.51.100.#", 0)]
    [InlineData(null, "198.51.100.1", 0)]
    public async Task MapLanternCountsTheClientsOfAProxyItIsToldOf(string? named, string forwarded, int refused)
    {
        await using var served = await Served.StartAsync(await Fleet(), trustedProxies: named is null ? null : [named], secure: true);
        using var http = new HttpClient();
        var count = 0;
        for (var i = 0; i < Keys.Length; i++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, served.Url + Path[1..]);
            foreach (var (header, value) in Signed(i))
            {
                Assert.True(request.Headers.TryAddWithoutValidation(header, value));
            }

            request.Headers.Add("X-Forwarded-For", forwarded.Replace("#", (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal));
            using var reply = await http.SendAsync(request);
            Assert.True(reply.StatusCode is HttpStatusCode.OK or HttpStatusCode.TooManyRequests, await reply.Content.ReadAsStringAsync());
            count += reply.StatusCode == HttpStatusCode.TooManyRequests ? 1 : 0;
        }

        Assert.Equal(refused, count);
    }

    [Fact]
    public async Task ADeviceHoldsATenthWhateverItsAddresses()
    {
        var server = new LanternServer(DemoLibrary.Create(), await Fleet());
        var codes = new List<int>();
        for (var i = 1; i <= 5; i++)
        {
            var headers = new Headers();
            foreach (var (header, value) in Signed(0))
            {
                headers.Set(header, value);
            }

            codes.Add((await server.HandleAsync(new ServerRequest("GET", Path) { Headers = headers, Secure = true, Remote = FormattableString.Invariant($"198.51.100.{i}") })).Status);
        }

        Assert.Equal([200, 200, 200, 200, 429], codes);
    }

    [Fact]
    public async Task AShareIsOneNonceAtLeast()
    {
        var options = await Fleet(0);
        Assert.Contains("nonce_network_limit", Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), options)).Message, StringComparison.Ordinal);
    }

    // L-19.7-4
    [Theory]
    [InlineData(false, 2)]
    [InlineData(true, 1)]
    public async Task NoPrivateMirrorIsNamedToWhoeverAProxyHides(bool shared, int count)
    {
        var library = DemoLibrary.Create();
        var server = new LanternServer(library, Served.Options() with
        {
            Peers = new PeersOptions
            {
                Sources = (_, _) => Task.FromResult<IReadOnlyList<GrantSource>>(
                    [new GrantSource { Url = "https://m.example.org/f" }, new GrantSource { Url = "http://192.168.1.9:8091/f" }]),
            },
        });
        var sha = (await library.AppsAsync())[0].Sha256;
        var reply = await server.HandleAsync(new ServerRequest("GET", DemoLibrary.Base + "/v1/grants/sha256/" + sha) { Remote = "192.168.1.2", RemoteShared = shared });
        var grant = Grant.FromJson(JsonDocument.Parse(Encoding.UTF8.GetString(await reply.BytesAsync())).RootElement);
        Assert.Equal(count, grant.Sources!.Count);
        Assert.Equal("https://m.example.org/f", grant.Sources[0].Url);
    }

    private const string Named = "10.0.0.0/8 2001:db8:ff::/48 192.0.2.7";

    // name, proxies, the connection's address, the X-Forwarded-For headers (| between two), the caller, shared
    [Theory]
    [InlineData("named", Named, "10.1.2.3", "198.51.100.4", "198.51.100.4", false)]
    [InlineData("named, IPv4-mapped", Named, "::ffff:10.1.2.3", "198.51.100.4", "198.51.100.4", false)]
    [InlineData("named, IPv6", Named, "2001:db8:ff::1", "2001:db8:0:1::5", "2001:db8:0:1::5", false)]
    [InlineData("what the client wrote itself is on the left", Named, "10.1.2.3", "203.0.113.9, 198.51.100.4, 192.0.2.7", "198.51.100.4", false)]
    [InlineData("several headers", Named, "10.1.2.3", "203.0.113.9|198.51.100.4", "198.51.100.4", false)]
    [InlineData("a port", Named, "10.1.2.3", "198.51.100.4:4431", "198.51.100.4", false)]
    [InlineData("a port, IPv6", Named, "10.1.2.3", "[2001:db8:0:1::5]:443", "2001:db8:0:1::5", false)]
    [InlineData("a client at home is one client", Named, "10.1.2.3", "192.168.1.20", "192.168.1.20", false)]
    [InlineData("not from a named proxy", Named, "198.51.100.9", "203.0.113.1", "198.51.100.9", false)]
    [InlineData("nor a local one", Named, "192.168.1.5", "203.0.113.1", "192.168.1.5", false)]
    [InlineData("no header", Named, "10.1.2.3", null, "10.1.2.3", true)]
    [InlineData("an empty one", Named, "10.1.2.3", "", "10.1.2.3", true)]
    [InlineData("no address", Named, "10.1.2.3", "unknown", "10.1.2.3", true)]
    [InlineData("a network is none", Named, "10.1.2.3", "2001:db8::/64", "10.1.2.3", true)]
    [InlineData("nothing past one", Named, "10.1.2.3", "198.51.100.4, unknown", "10.1.2.3", true)]
    [InlineData("proxies alone", Named, "10.1.2.3", "10.0.0.9", "10.1.2.3", true)]
    [InlineData("host bits", "10.9.9.9/8", "10.1.2.3", "198.51.100.4", "198.51.100.4", false)]
    [InlineData("bits within a byte", "172.16.0.0/12", "172.31.0.1", "172.32.0.1", "172.32.0.1", false)]
    [InlineData("a mapped network", "::ffff:10.0.0.0/104", "10.1.2.3", "198.51.100.4", "198.51.100.4", false)]
    [InlineData("none named, a local proxy", "", "172.17.0.1", "198.51.100.4", "172.17.0.1", true)]
    [InlineData("none named, a local client", "", "192.168.1.5", null, "192.168.1.5", false)]
    [InlineData("none named, from outside", "", "198.51.100.9", "203.0.113.1", "198.51.100.9", false)]
    [InlineData("a zone", "", "fe80::1%4", null, "fe80::1", false)]
    [InlineData("a Unix socket", "", "/run/lantern.sock", null, "/run/lantern.sock", true)]
    [InlineData("no address at all", Named, null, null, null, true)]
    public void TheCallerBehindProxies(string name, string networks, string? remote, string? forwarded, string? address, bool shared)
    {
        var headers = new Headers();
        foreach (var value in forwarded?.Split('|') ?? [])
        {
            headers.Add("x-forwarded-for", value);
        }

        var caller = new TrustedProxies(networks.Split(' ', StringSplitOptions.RemoveEmptyEntries)).Caller(remote, headers);
        Assert.True((address, shared) == caller, name + ": " + caller);
    }

    [Fact]
    public void ForwardedSaysThereIsAProxyToo()
    {
        var headers = new Headers();
        headers.Set("Forwarded", "for=198.51.100.4");
        Assert.Equal(("::1", true), new TrustedProxies().Caller("::1", headers));
    }

    [Theory]
    [InlineData("")]
    [InlineData("proxy")]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.0/")]
    [InlineData("10.0.0.0/8/8")]
    [InlineData("10.0.0/8")]
    [InlineData("::/129")]
    [InlineData("::1/x")]
    [InlineData("fe80::1%eth0")]
    public void WhatIsNoNetworkIsRefused(string network) => Assert.Throws<DocumentException>(() => new TrustedProxies([network]));
}
