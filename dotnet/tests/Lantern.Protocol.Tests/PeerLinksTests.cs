// SPDX-License-Identifier: MIT

using System.Text.Json;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// A link between two devices (SPEC.md § 19.8): its addresses, <c>169.254.0.0/16</c>, are among a device's networks over
/// HTTPS alone, and only while the app says that its user opened one. The specification's vectors, then as many refusals
/// as acceptances.
/// </summary>
public sealed class PeerLinksTests
{
    private const string Server = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14";
    private const string A = "abababababababababababababababababababababababababababababababab";
    private const string Other = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    private const string Link = "169.254.12.34";
    private const string Home = "192.168.1.20";
    private const string Far = "192.0.2.10";

    // A peer as discovery would give it; its URL is written here, for discovery makes none over plain HTTP on a link.
    private static Peer PeerAt(string address, bool tls = true, int n = 1, string? spki = A) =>
        new(address, 47116, "/l", tls, Text.Format($"0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4{n}"), "Noor's console", 1, [Server],
            Text.Format($"{(tls ? "https" : "http")}://{address}:47116/l"), tls ? spki : null);

    // The words of the vectors.
    private static string? KindName(PeerAddressKind? kind) => kind switch
    {
        PeerAddressKind.Loopback => "loopback",
        PeerAddressKind.Private => "private",
        PeerAddressKind.Link => "link",
        PeerAddressKind.Elsewhere => "elsewhere",
        _ => null,
    };

    private static string OverName(PeerOverLink over) => over == PeerOverLink.Refuse ? "refuse" : "states";

    private static JsonElement LinkVectors()
    {
        // The vectors come with the specification's submodule at a version that has them.
        var file = Path.Combine(Spec.Dir(), "vectors", "peer-links.json");
        Assert.SkipUnless(File.Exists(file), "the specification's submodule is older than § 19.8 (git submodule update --remote spec)");
        return Spec.Vectors("peer-links");
    }

    // A user who is never asked: `asked` counts the questions.
    private static PeerPrompt Counting(List<PeerState> asked, PeerChoice answer = PeerChoice.Refuse) => (question, _) =>
    {
        asked.Add(question.State);
        return Task.FromResult(answer);
    };

    // The addresses (vectors/peer-links.json).

    // L-19.8-1, L-19.8-2, L-19.4-6: where an address stands, and what a client does of a peer there.
    [Fact]
    public void TheAddressOfEveryVector()
    {
        foreach (var c in LinkVectors().GetProperty("cases").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString();
            var address = c.GetProperty("address").GetString()!;
            var kind = c.GetProperty("kind").GetString();
            var plain = c.GetProperty("plain_http").GetBoolean();
            Assert.True(KindName(PeerRules.AddressKind(address)) == kind, name);
            Assert.True(PeerRules.PlainHttpToPeer(address) == plain, name);
            Assert.True(PeerRules.IsLinkAddress(address) == (kind == "link"), name);
            Assert.True(!PeerRules.IsPrivateAddress(address) || kind == "private", name);
            Assert.True(OverName(PeerRules.OverLink(address, false)) == c.GetProperty("over_plain_http").GetString(), name);
            Assert.True(OverName(PeerRules.OverLink(address, true)) == c.GetProperty("over_https").GetString(), name);
            var host = address.Contains(':', StringComparison.Ordinal) ? "[" + address.Split('%')[0] + "]" : address;
            Assert.True(PeerRules.MirrorAllowed($"http://{host}:47116/l/v1/blobs/sha256/{A}") == plain, name);
            // one of a device's networks to a client: a private one, or the link over HTTPS once its user opened it
            Assert.True(PeerRules.NearPeer(address, true) == plain, name);
            Assert.True(PeerRules.NearPeer(address, true, link: true) == kind is "loopback" or "private" or "link", name);
            Assert.True(PeerRules.NearPeer(address, false, link: true) == plain, name);
        }
    }

    [Fact]
    public void TheVectorsNameEveryKind()
    {
        var kinds = LinkVectors().GetProperty("cases").EnumerateArray().Select(c => c.GetProperty("kind").GetString()).ToHashSet();
        string?[] all = [.. Enum.GetValues<PeerAddressKind>().Select(k => KindName(k)), null];
        Assert.True(kinds.SetEquals(all));
        // an IPv4 client seen by a socket bound to "::" stands where its IPv4 address does
        Assert.Equal(PeerAddressKind.Link, PeerRules.AddressKind("::ffff:169.254.12.34"));
        Assert.Equal(PeerAddressKind.Private, PeerRules.AddressKind("::ffff:192.168.1.20"));
        Assert.Equal(PeerAddressKind.Loopback, PeerRules.AddressKind("::ffff:127.0.0.1"));
    }

    // The client: closed unless the app says that its user opened a link (L-19.8-3).

    // L-19.8-3: the range is closed by default: an HTTPS peer of a link is not asked, nor connected to.
    [Fact]
    public void NoClientAsksALinksPeerByItself()
    {
        Assert.False(new Sources().PeerLinks);
        Peer[] found = [PeerAt(Link), PeerAt(Home, n: 2)];
        Assert.Equal([Home], LanternClient.PeersToAsk(Server, found).Select(p => p.Address));
        Assert.Equal([Link, Home], LanternClient.PeersToAsk(Server, found, link: true).Select(p => p.Address));
    }

    // L-19.8-2: open or not, plain HTTP is not spoken there; elsewhere stays out too.
    [Fact]
    public void APlainPeerOfALinkIsNeverAskedEvenOnceOpen()
    {
        Peer[] found = [PeerAt(Link, tls: false), PeerAt(Far, n: 3), PeerAt("169.255.0.1", n: 4)];
        Assert.Empty(LanternClient.PeersToAsk(Server, found));
        Assert.Empty(LanternClient.PeersToAsk(Server, found, link: true));
    }

    // L-19.8-2: refused whatever its user would answer, and nothing is kept.
    [Fact]
    public async Task PlainHttpOnALinkIsRefusedWithoutAQuestion()
    {
        var pins = new MemoryPeerPinStore();
        var plain = PeerAt(Link, tls: false);
        var asked = new List<PeerState>();
        foreach (var prompt in new[] { Counting(asked, PeerChoice.Pin), Counting(asked, PeerChoice.TrustOnce), null })
        {
            var decision = await PeerPinning.DecideAsync(plain, null, pins, prompt, TestContext.Current.CancellationToken);
            Assert.Equal((false, null), (decision.Allowed, decision.Choice));
        }

        // the transport of a transfer sends it nothing, and asks nobody either
        using (var transport = new PinningPeerTransport([plain], pins, Counting(asked, PeerChoice.Pin)))
        {
            var request = new TransportRequest("GET", plain.Url + "/v1/blobs/sha256/" + A, new Headers());
            var refused = await Assert.ThrowsAsync<TransportException>(() => transport.SendAsync(request, TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken));
            Assert.Contains("refused", refused.Message, StringComparison.Ordinal);
            Assert.False(Assert.Single(transport.Decisions).Allowed);
        }

        Assert.Empty(asked);
        Assert.Empty(await pins.ListAsync(TestContext.Current.CancellationToken));

        // the same peer on a home's network still asks, as § 19.6 says
        var atHome = await PeerPinning.DecideAsync(PeerAt(Home, tls: false), null, pins, Counting(asked), TestContext.Current.CancellationToken);
        Assert.False(atHome.Allowed);
        Assert.Equal([PeerState.Unprotected], asked);
    }

    // L-19.8-2: a `plain` pin made on a home's network lets nothing through on a link, and stays what it was.
    [Fact]
    public async Task APlainPinIsNotUsedOnALink()
    {
        var pins = new MemoryPeerPinStore();
        var uid = PeerAt(Home).Uid!;
        await pins.SaveAsync(uid, PeerPin.ForPlain(), TestContext.Current.CancellationToken);
        var asked = new List<PeerState>();
        var atHome = await PeerPinning.DecideAsync(PeerAt(Home, tls: false), null, pins, Counting(asked), TestContext.Current.CancellationToken);
        Assert.Equal((true, PeerState.Known), (atHome.Allowed, atHome.State)); // known, at home
        var onLink = await PeerPinning.DecideAsync(PeerAt(Link, tls: false), null, pins, Counting(asked, PeerChoice.Pin), TestContext.Current.CancellationToken);
        Assert.False(onLink.Allowed);
        Assert.NotEqual(PeerState.Known, onLink.State);
        Assert.Empty(asked);
        var kept = Assert.Single(await pins.ListAsync(TestContext.Current.CancellationToken));
        Assert.Equal((uid, PeerPin.ForPlain()), (kept.Key, kept.Value));
    }

    // L-19.8-2: first sight pins, a known peer goes on, a changed one asks and is refused by default.
    [Fact]
    public async Task OverHttpsTheStatesOf196ApplyAsTheyAre()
    {
        var pins = new MemoryPeerPinStore();
        var asked = new List<PeerState>();
        var first = await PeerPinning.DecideAsync(PeerAt(Link), A, pins, Counting(asked), TestContext.Current.CancellationToken);
        Assert.Equal((true, PeerState.FirstSight, A), (first.Allowed, first.State, first.Presented));
        var again = await PeerPinning.DecideAsync(PeerAt(Link), A, pins, Counting(asked), TestContext.Current.CancellationToken);
        Assert.Equal((true, PeerState.Known), (again.Allowed, again.State));
        Assert.Empty(asked);
        var changed = await PeerPinning.DecideAsync(PeerAt(Link, spki: Other), Other, pins, Counting(asked), TestContext.Current.CancellationToken);
        Assert.False(changed.Allowed);
        Assert.Equal([PeerState.Changed], asked);
        Assert.False((await PeerPinning.DecideAsync(PeerAt(Link, spki: Other), Other, pins, null, TestContext.Current.CancellationToken)).Allowed); // nobody to ask
        var kept = Assert.Single(await pins.ListAsync(TestContext.Current.CancellationToken));
        Assert.Equal(PeerPin.ForTls(A), kept.Value);
    }

    // L-19.8-2: the grant goes to a link's peer over HTTPS, never over plain HTTP, never elsewhere.
    [Fact]
    public void NoGrantGoesInTheClearOverALink()
    {
        Assert.Equal($"https://{Link}:47116/l/v1/blobs/sha256/{A}", PeerRules.BlobUrl(PeerAt(Link).Url, A));
        Assert.Equal($"http://{Home}:47116/l/v1/blobs/sha256/{A}", PeerRules.BlobUrl(PeerAt(Home, tls: false).Url, A));
        var clear = Assert.Throws<InsecureTransportException>(() => PeerRules.BlobUrl(PeerAt(Link, tls: false).Url, A));
        Assert.Contains("link between two devices", clear.Message, StringComparison.Ordinal);
        Assert.Throws<InsecureTransportException>(() => PeerRules.BlobUrl(PeerAt(Far).Url, A));
        Assert.Throws<InsecureTransportException>(() => PeerRules.BlobUrl(PeerAt("169.253.255.255").Url, A));
        Assert.Throws<InsecureTransportException>(() => PeerRules.BlobUrl(PeerAt("169.255.0.1").Url, A));

        // discovery gives no peer that announces plain HTTP there, and one over HTTPS as any other
        Assert.Throws<InsecureTransportException>(() => PeerRules.PeerUrl(Link, 47116, "/l", false));
        Assert.Equal(PeerAt(Link).Url, PeerRules.PeerUrl(Link, 47116, "/l", true));
        var txt = new Dictionary<string, string> { ["v"] = "1", ["path"] = "/l", ["servers"] = Server, ["uid"] = PeerAt(Link).Uid!, ["tls"] = "0" };
        Assert.Null(PeerDiscovery.FromTxt(Link, 47116, txt, "Noor's console"));
        Assert.NotNull(PeerDiscovery.FromTxt(Home, 47116, txt, "Noor's console"));
        txt["tls"] = "1";
        txt["spki"] = A;
        Assert.Equal(PeerAt(Link).Url, PeerDiscovery.FromTxt(Link, 47116, txt, "Noor's console")?.Url);
    }
}
