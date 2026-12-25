// SPDX-License-Identifier: MIT

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Lantern.Tests;

/// <summary>A peer's connection (SPEC.md § 19.5, § 19.6): its announcement, its states, and what a client sends it.</summary>
public sealed class PeerPinningTests
{
    private const string Uid = "0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";
    private const string Server = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14";
    private const string A = "79315e024cf7f6e0f2553884fd098ac59df2e2a72f139d8e03b6ee62a2d13fd0";
    private const string B = "6e0867eabff3e70661c74d0ef1d5946514a977724f33429bf4b6c704766fd71a";

    private static Peer Plain(string address = "192.168.1.20", string? uid = Uid) =>
        new(address, 47116, "/lantern", false, uid, "Lea's Switch", 2, [Server], PeerRules.PeerUrl(address, 47116, "/lantern", false));

    // A peer that speaks HTTPS: its address and port are the listening ones.
    private static Peer Secure(string url, string? announced, string uid = Uid)
    {
        var u = new Uri(url);
        return new Peer(u.Host, u.Port, "/lantern", true, uid, "Lea's Switch", 2, [Server], PeerRules.PeerUrl(u.Host, u.Port, "/lantern", true), announced);
    }

    private static PeerPin? PinOf(JsonElement vector) =>
        vector.ValueKind == JsonValueKind.Null ? null
        : vector.GetProperty("mode").GetString() == "tls" ? PeerPin.ForTls(vector.GetProperty("spki").GetString()!)
        : PeerPin.ForPlain();

    private static string? Text_(JsonElement e, string name) => e.GetProperty(name).ValueKind == JsonValueKind.Null ? null : e.GetProperty(name).GetString();

    private static string StateName(PeerState state) => state switch
    {
        PeerState.FirstSight => "first sight",
        _ => state.ToString().ToLowerInvariant(),
    };

    private static JsonElement PinningVectors()
    {
        // The vectors come with the specification's submodule at a version that has them.
        var file = Path.Combine(Spec.Dir(), "vectors", "peer-pinning.json");
        Assert.SkipUnless(File.Exists(file), "the specification's submodule is older than § 19.6 (git submodule update --remote spec)");
        return Spec.Vectors("peer-pinning");
    }

    [Fact]
    public void EachCaseOfTheVectorsIsClassifiedAsTheSpecificationSays()
    {
        var vectors = PinningVectors();
        Assert.Equal(A, vectors.GetProperty("a").GetString());
        foreach (var c in vectors.GetProperty("cases").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString();
            var state = PeerPinning.Classify(PinOf(c.GetProperty("pin")), c.GetProperty("tls").GetBoolean(), Text_(c, "announced_spki"), Text_(c, "presented_spki"));
            Assert.True(StateName(state) == c.GetProperty("state").GetString(), name);
            Assert.True(PeerPinning.Asks(state) == c.GetProperty("asks").GetBoolean(), name);
            var choices = c.GetProperty("choices").EnumerateArray().Select(e => e.GetString()).ToArray();
            Assert.True(!PeerPinning.Asks(state) || choices.Length == PeerPinning.Choices.Count, name);
            Assert.True(!PeerPinning.Asks(state) || c.GetProperty("default").GetString() == "refuse", name);
            Assert.Equal(PeerChoice.Refuse, PeerPinning.Default);
        }
    }

    [Fact]
    public async Task EachCaseOfTheVectorsIsDecidedWithoutAskingWhenTheStateDoesNotAsk()
    {
        foreach (var c in PinningVectors().GetProperty("cases").EnumerateArray())
        {
            var store = new MemoryPeerPinStore();
            if (PinOf(c.GetProperty("pin")) is { } pin)
            {
                await store.SaveAsync(Uid, pin);
            }

            var tls = c.GetProperty("tls").GetBoolean();
            var peer = tls
                ? new Peer("192.168.1.20", 47116, "/lantern", true, Uid, "P", 1, [], "https://192.168.1.20:47116/lantern", Text_(c, "announced_spki"))
                : Plain();
            var asked = 0;
            var decision = await PeerPinning.DecideAsync(peer, Text_(c, "presented_spki"), store, (_, _) =>
            {
                asked++;
                return Task.FromResult(PeerChoice.TrustOnce);
            });
            var name = c.GetProperty("name").GetString();
            Assert.True((asked == 1) == c.GetProperty("asks").GetBoolean(), name);
            Assert.True(decision.Allowed, name);
            Assert.True(StateName(decision.State) == c.GetProperty("state").GetString(), name);
            // the pin kept after the decision: First sight pins what the peer shows, a trust once keeps nothing
            var after = await store.GetAsync(Uid);
            if (decision.State == PeerState.FirstSight)
            {
                Assert.Equal(Text_(c, "presented_spki"), after?.Spki);
            }
        }
    }

    // L-19.6-4, L-19.6-5, L-19.6-6
    [Fact]
    public async Task AStateThatAsksRefusesByDefaultAndTheUserChoosesTheRest()
    {
        var store = new MemoryPeerPinStore();
        var peer = Plain();

        // no one to ask: refused, nothing kept
        var background = await PeerPinning.DecideAsync(peer, null, store, null);
        Assert.False(background.Allowed);
        Assert.Equal(PeerState.Unprotected, background.State);
        Assert.Null(await store.GetAsync(Uid));

        // a prompt that fails, or answers nothing defined, is not an answer
        Assert.False((await PeerPinning.DecideAsync(peer, null, store, (_, _) => throw new InvalidOperationException("boom"))).Allowed);
        Assert.False((await PeerPinning.DecideAsync(peer, null, store, (_, _) => Task.FromResult((PeerChoice)99))).Allowed);
        Assert.Null(await store.GetAsync(Uid));

        // trust once keeps nothing
        PeerQuestion? seen = null;
        var once = await PeerPinning.DecideAsync(peer, null, store, (q, _) =>
        {
            seen = q;
            return Task.FromResult(PeerChoice.TrustOnce);
        });
        Assert.True(once.Allowed);
        Assert.Null(await store.GetAsync(Uid));
        Assert.Contains("does not encrypt", seen!.Message, StringComparison.Ordinal);

        // pin keeps plain, in place of any former pin; the peer is then known
        Assert.True((await PeerPinning.DecideAsync(peer, null, store, (_, _) => Task.FromResult(PeerChoice.Pin))).Allowed);
        Assert.False((await store.GetAsync(Uid))!.Tls);
        Assert.Equal(PeerState.Known, (await PeerPinning.DecideAsync(peer, null, store, null)).State);

        // a pin of one uid is not another's, and forgetting puts the peer back
        Assert.Equal(PeerState.Unprotected, (await PeerPinning.DecideAsync(Plain(uid: "another"), null, store, null)).State);
        Assert.Equal(PeerState.Unprotected, (await PeerPinning.DecideAsync(Plain(uid: null), null, store, null)).State);
        await store.ForgetAsync(Uid);
        Assert.Equal(PeerState.Unprotected, (await PeerPinning.DecideAsync(peer, null, store, null)).State);
    }

    // L-19.6-3
    [Fact]
    public async Task ACertificateThatChangedIsAskedAboutAndPinnedInPlaceOfTheFormerOne()
    {
        var store = new MemoryPeerPinStore();
        await store.SaveAsync(Uid, PeerPin.ForTls(A));
        var peer = new Peer("192.168.1.20", 47116, "/lantern", true, Uid, "Lea's Switch", 2, [Server], "https://192.168.1.20:47116/lantern", B);
        PeerQuestion? seen = null;
        var decision = await PeerPinning.DecideAsync(peer, B, store, (q, _) =>
        {
            seen = q;
            return Task.FromResult(PeerChoice.Pin);
        });
        Assert.Equal(PeerState.Changed, decision.State);
        Assert.True(decision.Allowed);
        Assert.Equal(B, (await store.GetAsync(Uid))!.Spki);
        Assert.Equal("6E08 67EA BFF3 E706", seen!.ShortFingerprint);
        Assert.Contains("not the one you kept", seen.Message, StringComparison.Ordinal);
        Assert.Contains(Uid, (await store.ListAsync()).Keys);
    }

    [Fact]
    public void APinIsOfAKeyOrPlain()
    {
        Assert.Throws<DocumentException>(() => PeerPin.ForTls("abc"));
        Assert.Equal(A, PeerPin.ForTls(A.ToUpperInvariant()).Spki);
        Assert.Null(PeerPin.ForPlain().Spki);
    }

    [Fact]
    public void APeerThatSpeaksHttpsAnnouncesItsFingerprintInItsReplyAndItsRecord()
    {
        var advert = new PeerAdvert(Uid, "Lea's Switch", 47116, "/lantern", true, 2, [Server], A);
        var reply = PeerDiscovery.MakeReply(advert);
        Assert.Equal(
            $$"""{"schema":1,"lantern":"peer","uid":"{{Uid}}","name":"Lea's Switch","port":47116,"base":"/lantern","tls":true,"slots":2,"servers":["{{Server}}"],"spki":"{{A}}"}""",
            Encoding.UTF8.GetString(reply));
        var read = PeerDiscovery.ReadReply(reply, "192.168.1.20")!;
        Assert.Equal(A, read.Spki);
        Assert.True(read.Tls);
        Assert.Equal("https://192.168.1.20:47116/lantern", read.Url);
        Assert.Equal([Server], read.Servers);

        var txt = PeerDiscovery.MakeTxt(advert).ToDictionary(p => p.Key, p => p.Value);
        Assert.Equal(new Dictionary<string, string> { ["uid"] = Uid, ["servers"] = Server, ["path"] = "/lantern", ["v"] = "1", ["tls"] = "1", ["spki"] = A }, txt);
        Assert.Equal(A, PeerDiscovery.FromTxt("192.168.1.20", 47116, txt, "Lea")!.Spki);

        // a peer that speaks plain HTTP gives none
        var plain = advert with { Tls = false, Spki = null };
        Assert.DoesNotContain("spki", Encoding.UTF8.GetString(PeerDiscovery.MakeReply(plain)), StringComparison.Ordinal);
        Assert.DoesNotContain(PeerDiscovery.MakeTxt(plain), p => p.Key == "spki");
        Assert.Null(PeerDiscovery.ReadReply(PeerDiscovery.MakeReply(plain), "192.168.1.20")!.Spki);

        // HTTPS with none is not announced; nor is plain HTTP with one; nor a malformed one
        Assert.Throws<DocumentException>(() => PeerDiscovery.MakeReply(advert with { Spki = null }));
        Assert.Throws<DocumentException>(() => PeerDiscovery.MakeTxt(advert with { Spki = null }));
        Assert.Throws<DocumentException>(() => PeerDiscovery.MakeReply(plain with { Spki = A }));
        Assert.Throws<DocumentException>(() => PeerDiscovery.MakeReply(advert with { Spki = "xyz" }));
        Assert.Throws<DocumentException>(() => PeerDiscovery.MakeReply(advert with { Slots = 9 }));
    }

    [Fact]
    public void AnOlderPeerThatSpeaksHttpsIsReadWithNoFingerprintAndAMalformedOneIsNot()
    {
        var older = Encoding.UTF8.GetBytes($$"""{"schema":1,"lantern":"peer","uid":"{{Uid}}","name":"P","port":47116,"base":"/lantern","tls":true,"slots":1,"servers":[]}""");
        var peer = PeerDiscovery.ReadReply(older, "192.168.1.20")!;
        Assert.Null(peer.Spki);
        Assert.Equal(PeerState.Unpinnable, PeerPinning.Classify(null, peer.Tls, peer.Spki, A));

        string Variant(string spki, string tls = "true") =>
            $$"""{"schema":1,"lantern":"peer","uid":"{{Uid}}","name":"P","port":47116,"base":"/lantern","tls":{{tls}},"slots":1,"servers":[],"spki":{{spki}}}""";
        foreach (var bad in new[] { Variant("\"" + A.ToUpperInvariant() + "\""), Variant("\"abc\""), Variant("12"), Variant("null"), Variant("\"" + A + "\"", "false") })
        {
            Assert.Null(PeerDiscovery.ReadReply(Encoding.UTF8.GetBytes(bad), "192.168.1.20"));
        }

        // a server's reply, a newer schema, a grant to a public address over plain HTTP
        Assert.Null(PeerDiscovery.ReadReply(Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(older).Replace("\"peer\"", "\"server\"", StringComparison.Ordinal)), "192.168.1.20"));
        Assert.Null(PeerDiscovery.ReadReply(Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(older).Replace("\"tls\":true", "\"tls\":false", StringComparison.Ordinal)), "8.8.8.8"));
        Assert.Null(PeerDiscovery.FromTxt("192.168.1.20", 47116, new Dictionary<string, string> { ["path"] = "/l", ["v"] = "1", ["tls"] = "1", ["spki"] = "nope" }, "P"));
        Assert.Null(PeerDiscovery.FromTxt("192.168.1.20", 47116, new Dictionary<string, string> { ["path"] = "/l", ["v"] = "1", ["tls"] = "0", ["spki"] = A }, "P"));
        Assert.Null(PeerDiscovery.FromTxt("192.168.1.20", 47116, new Dictionary<string, string> { ["path"] = "/l", ["v"] = "1" }, "P"));
        Assert.Equal(
            """{"schema":1,"lantern":"discover","peers":true}""",
            Encoding.UTF8.GetString(PeerDiscovery.Request));
    }

    private static X509Certificate2 SelfSigned()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Lantern test peer", key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
    }

    private static async Task<(WebApplication App, string Url)> Serve(X509Certificate2? certificate, Func<HttpContext, Task> handler)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0, listen =>
        {
            if (certificate is not null)
            {
                listen.UseHttps(certificate);
            }
        }));
        var app = builder.Build();
        app.Run(new RequestDelegate(handler));
        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        return (app, address.Replace("[::]", "127.0.0.1", StringComparison.Ordinal));
    }

    private static TransportRequest Get(Peer peer) =>
        new("GET", PeerRules.BlobUrl(peer.Url, new string('a', 64)), new Headers().Set(PeerRules.GrantHeader, "grant"));

    private sealed class Seen
    {
        public int Requests;
        public string? Grant;

        public Task Handle(HttpContext context)
        {
            Interlocked.Increment(ref Requests);
            Grant = context.Request.Headers[PeerRules.GrantHeader];
            return context.Response.WriteAsync("file");
        }
    }

    private static Task<PeerChoice> Never(PeerQuestion q, CancellationToken t) => throw new InvalidOperationException("nobody is to be asked: " + q.State);

    [Fact]
    public async Task APeerThatShowsItsCertificateIsPinnedAtFirstSightAndKnownAfter()
    {
        using var certificate = SelfSigned();
        var fingerprint = Spki.Sha256(certificate.RawData);
        var seen = new Seen();
        var (app, url) = await Serve(certificate, seen.Handle);
        await using var _ = app;
        var store = new MemoryPeerPinStore();
        var peer = Secure(url, fingerprint);

        using (var transport = new PinningPeerTransport([peer], store, Never))
        using (var answer = await transport.SendAsync(Get(peer), TimeSpan.FromSeconds(10)))
        {
            Assert.Equal(200, answer.Status);
            Assert.Equal(fingerprint, answer.Spki);
            Assert.Equal(PeerState.FirstSight, transport.Decisions.Single().State);
        }

        Assert.Equal(fingerprint, (await store.GetAsync(Uid))!.Spki);
        Assert.Equal("grant", seen.Grant);
        using var again = new PinningPeerTransport([peer with { Spki = null }], store, Never);
        using var second = await again.SendAsync(Get(peer), TimeSpan.FromSeconds(10));
        Assert.Equal(PeerState.Known, again.Decisions.Single().State);
    }

    // L-27.5-7, L-27.6-8: while the server is away, its card decides, and not what is pinned nor the user
    [Fact]
    public async Task AConsoleIsReachedByTheCertificateItsServerVouchesFor()
    {
        using var certificate = SelfSigned();
        var fingerprint = Spki.Sha256(certificate.RawData);
        var seen = new Seen();
        var (app, url) = await Serve(certificate, seen.Handle);
        await using var _ = app;
        var peer = Secure(url, null);
        var store = new MemoryPeerPinStore();
        var timeout = TimeSpan.FromSeconds(10);
        using var transport = new PinningPeerTransport([peer], store, Never);
        Assert.Equal(fingerprint, await transport.KeyAsync(peer, timeout));
        Assert.Equal(0, seen.Requests);
        await Assert.ThrowsAsync<PinMismatchException>(() => transport.SendAsync(Get(peer), new string('0', 64), timeout));
        Assert.Equal(0, seen.Requests);
        using var answer = await transport.SendAsync(Get(peer), fingerprint, timeout);
        Assert.Equal((200, fingerprint, 1), (answer.Status, answer.Spki, seen.Requests));
        Assert.Empty(transport.Decisions);
        Assert.Null(await store.GetAsync(Uid));

        var elsewhere = peer with { Port = peer.Port == 1 ? 2 : 1, Url = "https://127.0.0.1:1/lantern" };
        await Assert.ThrowsAsync<TransportException>(() => transport.KeyAsync(elsewhere, timeout));
        await Assert.ThrowsAsync<TransportException>(() => transport.SendAsync(Get(elsewhere), fingerprint, timeout));
        await Assert.ThrowsAsync<TransportException>(() => transport.KeyAsync(peer with { Url = url.Replace("https", "http", StringComparison.Ordinal) }, timeout));
    }

    // L-19.6-1
    [Fact]
    public async Task NothingGoesToAPeerThatIsRefusedAndTheGrantNeverLeaves()
    {
        using var certificate = SelfSigned();
        var fingerprint = Spki.Sha256(certificate.RawData);
        var seen = new Seen();
        var (app, url) = await Serve(certificate, seen.Handle);
        await using var _ = app;

        // an older peer: no fingerprint announced, no one to ask (a transfer in the background)
        var older = Secure(url, null);
        var store = new MemoryPeerPinStore();
        using (var background = new PinningPeerTransport([older], store))
        {
            await Assert.ThrowsAsync<TransportException>(() => background.SendAsync(Get(older), TimeSpan.FromSeconds(10)));
            Assert.Equal(PeerState.Unpinnable, background.Decisions.Single().State);
        }

        // the user refuses, or the prompt gives way
        using (var refuses = new PinningPeerTransport([older], store, (_, _) => Task.FromResult(PeerChoice.Refuse)))
        {
            await Assert.ThrowsAsync<TransportException>(() => refuses.SendAsync(Get(older), TimeSpan.FromSeconds(10)));
        }

        // a certificate that is not the announced one
        var liar = Secure(url, A);
        using (var impostor = new PinningPeerTransport([liar], store))
        {
            await Assert.ThrowsAsync<TransportException>(() => impostor.SendAsync(Get(liar), TimeSpan.FromSeconds(10)));
        }

        // a pinned peer that shows another certificate
        await store.SaveAsync(Uid, PeerPin.ForTls(B));
        using (var changed = new PinningPeerTransport([Secure(url, fingerprint)], store))
        {
            await Assert.ThrowsAsync<TransportException>(() => changed.SendAsync(Get(older), TimeSpan.FromSeconds(10)));
            Assert.Equal(PeerState.Changed, changed.Decisions.Single().State);
        }

        Assert.Equal(0, seen.Requests);
        Assert.Null(seen.Grant);
        Assert.Equal(B, (await store.GetAsync(Uid))!.Spki);
    }

    [Fact]
    public async Task TheUserTrustsOncePinsOrIsNotAsked()
    {
        using var certificate = SelfSigned();
        var fingerprint = Spki.Sha256(certificate.RawData);
        var seen = new Seen();
        var (app, url) = await Serve(certificate, seen.Handle);
        await using var _ = app;
        var older = Secure(url, null);
        var store = new MemoryPeerPinStore();

        PeerQuestion? question = null;
        using (var once = new PinningPeerTransport([older], store, (q, _) =>
        {
            question = q;
            return Task.FromResult(PeerChoice.TrustOnce);
        }))
        {
            using var answer = await once.SendAsync(Get(older), TimeSpan.FromSeconds(10));
            Assert.Equal(200, answer.Status);
        }

        Assert.Equal(fingerprint, question!.Presented);
        Assert.Contains("no fingerprint", question.Message, StringComparison.Ordinal);
        Assert.Null(await store.GetAsync(Uid));

        using (var pins = new PinningPeerTransport([older], store, (_, _) => Task.FromResult(PeerChoice.Pin)))
        {
            using var answer = await pins.SendAsync(Get(older), TimeSpan.FromSeconds(10));
            Assert.Equal(200, answer.Status);
        }

        Assert.Equal(fingerprint, (await store.GetAsync(Uid))!.Spki);
        Assert.Equal(2, seen.Requests);
    }

    [Fact]
    public async Task APeerThatIsNotOneOfTheOnesGivenIsNotReached()
    {
        var seen = new Seen();
        var (app, url) = await Serve(null, seen.Handle);
        await using var _ = app;
        var u = new Uri(url);
        var peer = new Peer(u.Host, u.Port, "/lantern", false, Uid, "P", 1, [Server], PeerRules.PeerUrl(u.Host, u.Port, "/lantern", false));
        var store = new MemoryPeerPinStore();

        using var transport = new PinningPeerTransport([peer], store);
        await Assert.ThrowsAsync<TransportException>(() => transport.SendAsync(new TransportRequest("GET", "http://192.168.7.7:1/x", new Headers()), TimeSpan.FromSeconds(10)));

        // plain HTTP asks, and none was asked
        await Assert.ThrowsAsync<TransportException>(() => transport.SendAsync(Get(peer), TimeSpan.FromSeconds(10)));
        Assert.Equal(PeerState.Unprotected, transport.Decisions.Single().State);
        Assert.Equal(0, seen.Requests);

        await store.SaveAsync(Uid, PeerPin.ForPlain());
        using var known = new PinningPeerTransport([peer], store, Never);
        using var answer = await known.SendAsync(Get(peer), TimeSpan.FromSeconds(10));
        Assert.Equal(200, answer.Status);
        Assert.Equal(1, seen.Requests);
    }

    // ---- uid (SPEC.md § 19.5, L-19.5-4 to 6; § 19.6, L-19.6-10) ----

    private static string? Opt(JsonElement e, string name) => e.GetProperty(name).ValueKind == JsonValueKind.Null ? null : e.GetProperty(name).GetString();

    // L-19.5-5
    [Fact]
    public void ThePeersUidIsTheRecordsOrTheRepliesAndNeverTheInstanceName()
    {
        var vectors = PinningVectors();
        Assert.True(vectors.TryGetProperty("identity", out var identity), "the specification's submodule is older than L-19.5-4");
        foreach (var c in identity.EnumerateArray())
        {
            var name = c.GetProperty("name").GetString();
            Assert.True(PeerDiscovery.Identify(Opt(c, "txt_uid"), Opt(c, "reply_uid")) == Opt(c, "uid"), name);

            // the same through a record: the instance name (a label, here the uid itself in one case) gives nothing
            var txt = new Dictionary<string, string> { ["path"] = "/lantern", ["v"] = "1", ["tls"] = "0" };
            if (Opt(c, "txt_uid") is { } given)
            {
                txt["uid"] = given;
            }

            var peer = PeerDiscovery.FromTxt("192.168.1.20", 47116, txt, Opt(c, "instance")!, Opt(c, "reply_uid"))!;
            Assert.True(peer.Uid == Opt(c, "uid"), name);
            Assert.Equal(Opt(c, "uid") is not null, peer.Identified);
        }
    }

    [Fact]
    public async Task APeerWithNoUidHasNoPinAndIsOfferedTwoChoices()
    {
        var vectors = PinningVectors();
        Assert.True(vectors.TryGetProperty("no_uid", out var noUid), "the specification's submodule is older than L-19.6-10");
        foreach (var c in noUid.EnumerateArray())
        {
            var name = c.GetProperty("name").GetString();
            var tls = c.GetProperty("tls").GetBoolean();
            var state = PeerPinning.Classify(PinOf(c.GetProperty("pin")), tls, Text_(c, "announced_spki"), Text_(c, "presented_spki"), identified: false);
            Assert.True(StateName(state) == c.GetProperty("state").GetString(), name);
            Assert.True(PeerPinning.Asks(state), name);

            var peer = tls
                ? new Peer("192.168.1.20", 47116, "/lantern", true, null, "P", 1, [], "https://192.168.1.20:47116/lantern", Text_(c, "announced_spki"))
                : Plain(uid: null);
            var store = new MemoryPeerPinStore();
            PeerQuestion? seen = null;
            var decision = await PeerPinning.DecideAsync(peer, Text_(c, "presented_spki"), store, (q, _) =>
            {
                seen = q;
                return Task.FromResult(PeerChoice.TrustOnce);
            });
            Assert.True(decision.Allowed, name);
            var choices = c.GetProperty("choices").EnumerateArray().Select(e => e.GetString()).ToArray();
            Assert.Equal(["trust-once", "refuse"], choices);
            Assert.Equal([PeerChoice.TrustOnce, PeerChoice.Refuse], seen!.Offered);
            Assert.Empty(await store.ListAsync()); // nothing is kept for it
        }
    }

    // L-19.5-6
    [Fact]
    public async Task APeerWithNoUidIsNeverPinnedAndNoPinIsLookedUpForIt()
    {
        var store = new LookupCounter();
        var peer = Plain(uid: null);

        // "pin" is no choice it offers: refused, and nothing is saved
        var pin = await PeerPinning.DecideAsync(peer, null, store, (_, _) => Task.FromResult(PeerChoice.Pin));
        Assert.False(pin.Allowed);
        Assert.Equal(PeerChoice.Refuse, pin.Choice);

        // a peer whose uid is empty (an old caller's form) is the same
        Assert.False((await PeerPinning.DecideAsync(Plain(uid: string.Empty), null, store, (_, _) => Task.FromResult(PeerChoice.Pin))).Allowed);

        // a first sight that would be one for a peer with a uid asks here instead of pinning
        var secure = new Peer("192.168.1.20", 47116, "/lantern", true, null, "P", 1, [], "https://192.168.1.20:47116/lantern", A);
        var nobody = await PeerPinning.DecideAsync(secure, A, store, null);
        Assert.Equal(PeerState.Unpinnable, nobody.State);
        Assert.False(nobody.Allowed);
        Assert.Equal(0, store.Calls);
    }

    private sealed class LookupCounter : IPeerPinStore
    {
        public int Calls { get; private set; }

        public Task<PeerPin?> GetAsync(string uid, CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.FromResult<PeerPin?>(null);
        }

        public Task SaveAsync(string uid, PeerPin pin, CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.CompletedTask;
        }

        public Task ForgetAsync(string uid, CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task<IReadOnlyDictionary<string, PeerPin>> ListAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyDictionary<string, PeerPin>>(new Dictionary<string, PeerPin>());
    }

    [Fact]
    public void ARecordGivesItsUidAndAReplyOnlyKeepsOneThatIsALowerCaseUuid()
    {
        var advert = new PeerAdvert(Uid, "Lea's Switch", 47116, "/lantern", false, 2, [Server]);
        var txt = PeerDiscovery.MakeTxt(advert);
        Assert.Equal(new KeyValuePair<string, string>("uid", Uid), txt[0]);
        Assert.Equal(Uid, PeerDiscovery.FromTxt("192.168.1.20", 47116, txt.ToDictionary(p => p.Key, p => p.Value), "Lea")!.Uid);

        // a peer announces a uid of the form (L-19.5-4)
        Assert.Throws<DocumentException>(() => PeerDiscovery.MakeTxt(advert with { Uid = "lea-switch" }));
        Assert.Throws<DocumentException>(() => PeerDiscovery.MakeReply(advert with { Uid = Uid.ToUpperInvariant() }));

        string Reply(string uid) =>
            $$"""{"schema":1,"lantern":"peer","uid":"{{uid}}","name":"P","port":47116,"base":"/lantern","tls":false,"slots":1,"servers":[]}""";
        Assert.Equal(Uid, PeerDiscovery.ReadReply(Encoding.UTF8.GetBytes(Reply(Uid)), "192.168.1.20")!.Uid);
        foreach (var bad in new[] { "p", Uid.ToUpperInvariant(), "lea-switch" })
        {
            var peer = PeerDiscovery.ReadReply(Encoding.UTF8.GetBytes(Reply(bad)), "192.168.1.20")!; // still a peer, one that cannot be identified
            Assert.Null(peer.Uid);
            Assert.False(peer.Identified);
        }
    }
}
