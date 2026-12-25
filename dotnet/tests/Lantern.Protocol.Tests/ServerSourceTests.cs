// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>The mirrors a server names in its grants (SPEC.md § 19.7).</summary>
public sealed class ServerSourceTests
{
    private readonly List<Exception> _told = [];

    private static GrantSource At(string url, string? spki = null, string? load = null) => new() { Url = url, Spki = spki, Load = load };

    /// <summary>The sources a grant names to the caller at <paramref name="address"/>.</summary>
    private async Task<IReadOnlyList<string>> NamedTo(string? address, SourceNamer namer)
    {
        var library = DemoLibrary.Create();
        var server = new LanternServer(library, Served.Options() with { Peers = new PeersOptions { Sources = namer }, OnError = (_, e) => _told.Add(e) });
        var sha = (await library.AppsAsync()).First(a => a.Size > 0).Sha256;
        var reply = await server.HandleAsync(new ServerRequest("GET", DemoLibrary.Base + "/v1/grants/sha256/" + sha) { Remote = address });
        var body = await reply.BytesAsync();
        Assert.Equal(200, reply.Status);
        var document = JsonDocument.Parse(body).RootElement;
        Assert.True(Schemas.IsValid("grant", document), Encoding.UTF8.GetString(body));
        Assert.False(document.TryGetProperty("sources", out var sources) && sources.GetArrayLength() == 0, "an empty `sources` is sent");
        return [.. (Grant.FromJson(document).Sources ?? []).Select(s => s.Url)];
    }

    // L-19.7-1
    [Fact]
    public async Task OnlyUsableSourcesAreNamedEightAtMost()
    {
        string upper = string.Concat(Enumerable.Repeat("4A", 32)), right = string.Concat(Enumerable.Repeat("4a", 32));
        SourceQuery? asked = null;
        GrantSource[] named =
        [
            At("http://mirror.example.org/f"), At("https://a.example.org/f", upper), At("ftp://b.example.org/f"), At("https://c.example.org/f", right),
            At("https://user:secret@d.example.org/f"),
            .. Enumerable.Range(0, 9).Select(i => At(FormattableString.Invariant($"https://m{i}.example.org/f"))),
        ];
        var got = await NamedTo("203.0.113.7", (q, _) =>
        {
            asked = q;
            return Task.FromResult<IReadOnlyList<GrantSource>>(named);
        });
        Assert.Equal(["https://c.example.org/f", .. Enumerable.Range(0, 7).Select(i => FormattableString.Invariant($"https://m{i}.example.org/f"))], got);
        Assert.Equal(4, _told.Count);
        Assert.Equal(("203.0.113.7", null, null, null), (asked!.Address, asked.Account, asked.DeviceId, asked.Platform));
        Assert.True(Vocabulary.IsLowerSha256(asked.Sha256));
        Assert.True(asked.Size > 0);
    }

    // L-19.7-4
    [Theory]
    [InlineData("203.0.113.7", 1)]
    [InlineData("2001:db8::7", 1)]
    [InlineData("::ffff:203.0.113.7", 1)]
    [InlineData("not an address", 1)]
    [InlineData(null, 1)]
    [InlineData("192.168.1.9", 3)]
    [InlineData("::ffff:192.168.1.9", 3)]
    [InlineData("fd00::9", 3)]
    [InlineData("127.0.0.1", 3)]
    public async Task APrivateMirrorIsNamedToAPrivateCallerAlone(string? address, int count)
    {
        var got = await NamedTo(address, (_, _) => Task.FromResult<IReadOnlyList<GrantSource>>(
            [At("http://192.168.1.4:8080/f"), At("https://[fd00::4]/f"), At("https://m.example.org/f")]));
        Assert.Equal(count, got.Count);
        Assert.Contains("https://m.example.org/f", got);
    }

    // L-19.7-3: a mirror is a hint
    [Fact]
    public async Task AFunctionThatFailsCostsNoGrant()
    {
        Assert.Empty(await NamedTo("203.0.113.7", (_, _) => throw new InvalidOperationException("the list of mirrors")));
        Assert.Empty(await NamedTo("203.0.113.7", async (_, ct) =>
        {
            await Task.Yield();
            throw new OperationCanceledException("a list that took too long");
        }));
        Assert.Equal(2, _told.Count);
        Assert.Empty(await NamedTo("203.0.113.7", (_, _) => Task.FromResult<IReadOnlyList<GrantSource>>([])));
        Assert.Equal(2, _told.Count);
    }

    // L-19.7-19
    [Fact]
    public void CallersAreSpreadOverTheMirrors()
    {
        GrantSource[] mirrors =
        [
            At("https://busy.example.org/f", load: "high"), At("https://a.example.org/f"), At("https://b.example.org/f", load: "someday"),
            At("https://c.example.org/f"), At("https://free.example.org/f", load: "low"),
        ];
        var second = new Dictionary<string, int>();
        for (var i = 0; i < 300; i++)
        {
            var query = new SourceQuery(new string('0', 64), 1, null, FormattableString.Invariant($"192.0.2.{i % 256}"), null, null);
            var got = LanternServer.Spread(mirrors, query).Select(s => s.Url).ToList();
            Assert.Equal(("https://free.example.org/f", "https://busy.example.org/f"), (got[0], got[4]));
            Assert.Equal(got, LanternServer.Spread(mirrors, query).Select(s => s.Url));
            second[got[1]] = second.GetValueOrDefault(got[1]) + 1;
        }

        Assert.Equal(3, second.Count);
        Assert.All(second.Values, n => Assert.True(n >= 50));
    }

    // L-22.4-1
    [Fact]
    public async Task ALibraryCutsItsFilesByTheFixedChunker()
    {
        var library = DemoLibrary.Create();
        var app = (await library.AppsAsync()).First(a => a.Size > 0);
        var listed = await library.AddFixedChunkIndexAsync(app.Id);
        var raw = (await library.ChunksAsync(app.Sha256))!;
        var index = ChunkRules.ReadChunkIndex(raw, listed.Chunks!, listed.Sha256, listed.Size);
        Assert.Equal((ChunkRules.FixedAlgorithm, ChunkRules.FixedChunkSize, 1), (index.Alg, index.ChunkerSize, index.Chunks.Count));
        await Assert.ThrowsAsync<ArgumentException>(() => library.AddFixedChunkIndexAsync("a_none"));
    }
}
