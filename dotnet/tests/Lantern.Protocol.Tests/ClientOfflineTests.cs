// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>Files that go on while the server is away (SPEC.md § 27.6), over a network in memory whose lines a test cuts.</summary>
public sealed class ClientOfflineTests
{
    private const long Now = 1_798_100_000;
    private const int Day = 86_400;
    private const string Host = "https://shelf.example.org";
    private const string Unplugged = "the cable is unplugged";

    private static readonly byte[] Seed = [.. Enumerable.Repeat((byte)9, 32)];
    private static readonly SigningKey Grants = SigningKey.FromSeed(Seed);
    private static readonly string Zero = new('0', 64);

    private static byte[] Body(JsonNode document) => Encoding.UTF8.GetBytes(document.ToJsonString());

    private static TransportResponse Bytes(int status, byte[]? body = null, params (string Name, string Value)[] headers)
    {
        var set = new Headers();
        foreach (var (name, value) in headers)
        {
            set.Set(name, value);
        }

        return TransportResponse.Bytes(status, set, body ?? []);
    }

    /// <summary>What a server or a console of the library is asked by a client's request.</summary>
    private static ServerRequest Asked(TransportRequest request)
    {
        var url = new Uri(request.Url);
        return new ServerRequest(request.Method, url.AbsolutePath)
        {
            Query = url.Query.TrimStart('?'),
            Headers = request.Headers.Copy().Set("Host", url.Authority),
            Body = request.Body,
            Secure = true,
            Remote = "192.0.2.7",
        };
    }

    private static async Task<TransportResponse> AnsweredAsync(ServerReply reply) => TransportResponse.Bytes(reply.Status, reply.Headers, await reply.BytesAsync());

    /// <summary>The line to the server, which a test cuts: <c>online</c>, <c>unplugged</c> or <c>&lt;status&gt; &lt;code&gt;</c>.</summary>
    private sealed class Line(Func<LanternServer> server, Func<long> clock) : ITransport
    {
        public string Says { get; set; } = "online";

        public List<string> Paths { get; } = [];

        /// <summary>Put in place of the mirrors of a permit's answer.</summary>
        public JsonNode? Mirrors { get; init; }

        public async Task<TransportResponse> SendAsync(TransportRequest request, TimeSpan timeout, CancellationToken cancellationToken = default)
        {
            Paths.Add(request.Url);
            if (Says == "online")
            {
                var reply = await server().HandleAsync(Asked(request), cancellationToken);
                if (Mirrors is null || !request.Url.EndsWith("/v1/offline", StringComparison.Ordinal))
                {
                    return await AnsweredAsync(reply);
                }

                var document = JsonNode.Parse(await reply.BytesAsync(cancellationToken))!;
                document["mirrors"] = Mirrors.DeepClone();
                return Bytes(200, Body(document), ("Content-Type", "application/json"));
            }

            if (Says == "unplugged")
            {
                throw new TransportException(Unplugged);
            }

            var status = int.Parse(Says[..3], System.Globalization.CultureInfo.InvariantCulture);
            return Bytes(
                status,
                Body(new JsonObject { ["schema"] = 1, ["type"] = "about:blank", ["title"] = "x", ["status"] = status, ["code"] = Says[4..] }),
                ("Content-Type", "application/problem+json"),
                ("Date", ServerTime.FormatHttpDate(clock())));
        }

        public void PinSeen(string spki)
        {
        }
    }

    /// <summary>One address of the network, over TLS with a certificate of its own.</summary>
    private sealed class Place(string origin, Func<TransportRequest, int, Task<TransportResponse>> handler)
    {
        public string Key { get; } = Digests.Sha256Hex(Encoding.UTF8.GetBytes(origin));

        public string Url { get; } = origin + DemoLibrary.Base;

        /// <summary>Whether a CA vouches for its certificate.</summary>
        public bool Known { get; set; }

        public List<TransportRequest> Seen { get; } = [];

        public async Task<TransportResponse> AskAsync(TransportRequest request)
        {
            Seen.Add(request);
            var said = await handler(request, Seen.Count);
            return new TransportResponse(said.Status, said.Headers, said.Body, Key);
        }
    }

    private sealed class Network : ISourceTransport, ITransport, IPeerKeys
    {
        private readonly Dictionary<string, Place> _places = [];

        public Place Add(Func<TransportRequest, int, Task<TransportResponse>> handler)
        {
            var origin = FormattableString.Invariant($"https://192.168.1.{_places.Count + 1}:47116");
            return _places[origin] = new Place(origin, handler);
        }

        private Place At(string url) => _places[new Uri(url).GetLeftPart(UriPartial.Authority)];

        Task<TransportResponse> ISourceTransport.SendAsync(TransportRequest request, string? spki, TimeSpan timeout, CancellationToken cancellationToken)
        {
            var place = At(request.Url);
            return (spki is null ? place.Known : spki == place.Key) ? place.AskAsync(request) : throw new TransportException("an unknown certificate");
        }

        public Task<string> KeyAsync(Peer peer, TimeSpan timeout, CancellationToken cancellationToken = default) => Task.FromResult(At(peer.Url).Key);

        Task<TransportResponse> IPeerKeys.SendAsync(TransportRequest request, string spki, TimeSpan timeout, CancellationToken cancellationToken)
        {
            Assert.Equal(At(request.Url).Key, spki);
            return At(request.Url).AskAsync(request);
        }

        Task<TransportResponse> ITransport.SendAsync(TransportRequest request, TimeSpan timeout, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("a console was asked whatever its certificate");

        public void PinSeen(string spki)
        {
        }
    }

    /// <summary>A holder of the network, and what it was asked.</summary>
    private sealed record Near(Place Place, ConsolePeer Console)
    {
        public int Count => Place.Seen.Count;

        public OfflineMirror Mirror => new() { Url = Place.Url, Spki = Place.Key };

        /// <summary>The console, as discovery finds it.</summary>
        public Peer Found
        {
            get
            {
                var url = new Uri(Place.Url);
                return PeerDiscovery.ReadReply(
                    Body(new JsonObject
                    {
                        ["schema"] = 1,
                        ["lantern"] = "peer",
                        ["uid"] = ConsolePeer.Uid,
                        ["name"] = "Attic",
                        ["slots"] = 2,
                        ["tls"] = true,
                        ["port"] = url.Port,
                        ["base"] = DemoLibrary.Base,
                        ["servers"] = new JsonArray(DemoLibrary.Uid),
                    }),
                    url.Host)!;
            }
        }
    }

    /// <summary>A server whose line a test cuts, and what a client keeps of it.</summary>
    private sealed class Shelf
    {
        private readonly MemoryTokens _tokens = new();
        private readonly MemoryLibrary _library = DemoLibrary.Create();
        private int _drawn;

        private Shelf()
        {
            var accounts = new MemoryAccounts();
            foreach (var name in new[] { "lea", "noor" })
            {
                accounts.Insert(new AccountInfo(name, ["library"]));
            }

            Server = new LanternServer(_library, Served.Options() with
            {
                Auth = new ServerAuth(accounts, _tokens),
                Peers = new PeersOptions { Seed = Seed },
                Offline = new OfflineOptions { Store = new MemoryOffline(), Settings = new OfflineSettings { Peers = true } },
                Clock = () => Clock,
            });
            Cut = NewLine();
        }

        public LanternServer Server { get; }

        /// <summary>The line of the clients that a test makes.</summary>
        public Line Cut { get; }

        public long Clock { get; set; } = Now;

        /// <summary>The time that sources are measured by.</summary>
        public SourceTests.Hand Ticks { get; } = new();

        public Network Network { get; } = new();

        public App App { get; private set; } = null!;

        /// <summary>The same, without a chunk index.</summary>
        public App Plain { get; private set; } = null!;

        public KeptPermit Kept { get; private set; } = null!;

        public static async Task<Shelf> StartAsync(int size = 600_000)
        {
            var shelf = new Shelf();
            var app = shelf._library.AddAppBytes(
                new App
                {
                    Id = "a_offline-large",
                    Platform = "switch",
                    TitleId = "0100BB9900050000",
                    AppId = "0100BB9900050000",
                    Type = "base",
                    Format = "nsp",
                    Name = "Quiet Harbor",
                    VersionCode = 0,
                    Size = 0,
                    Sha256 = string.Empty,
                    File = string.Empty,
                    Added = "2026-09-01T10:00:00Z",
                },
                DemoLibrary.Blob("offline", size));
            shelf.App = await shelf._library.AddChunkIndexAsync(app.Id, 65_536);
            Assert.NotNull(shelf.App.Chunks);
            var plain = JsonNode.Parse(shelf.App.ToJson().ToJsonString())!.AsObject();
            plain.Remove("chunks");
            shelf.Plain = App.FromJson(JsonDocument.Parse(plain.ToJsonString()).RootElement);
            await shelf.PairAsync("lea", "salon");
            await shelf.PairAsync("noor", "attic");
            shelf.Kept = await shelf.NewPermitAsync("salon");
            return shelf;
        }

        public Line NewLine(JsonNode? mirrors = null) => new(() => Server, () => Clock) { Mirrors = mirrors };

        private static string Token(string device) => "et_" + device + "-0123456789";

        public static SigningKey KeyOf(string device) => SigningKey.FromSeed(Encoding.UTF8.GetBytes(device.PadRight(32, '.')));

        public ValueTask PairAsync(string account, string device, bool bound = true) => _tokens.InsertAsync(TokenStore.Hash(Token(device)), new TokenRecord
        {
            Id = "d_" + device,
            Account = account,
            Device = device,
            Scopes = ["library"],
            Created = Now,
            Key = bound ? KeyOf(device).PublicKey.ToArray() : null,
        });

        public async Task RevokeAsync(string device) => Assert.True(await _tokens.RevokeAsync(TokenStore.Hash(Token(device))));

        public int Paths(string part) => Cut.Paths.Count(p => p.Contains(part, StringComparison.Ordinal));

        /// <summary>A client of this device, on the line that a test cuts or on another.</summary>
        public LanternClient Client(string device, Line? line = null, bool bound = true)
        {
            var client = new LanternClient(Host, line ?? Cut, new ClientOptions
            {
                Clock = () => Clock,
                Patience = TimeSpan.FromMilliseconds(1),
                Entropy = buffer =>
                {
                    buffer.Clear();
                    BitConverter.TryWriteBytes(buffer, Interlocked.Increment(ref _drawn));
                },
            });
            client.SetToken(Token(device), bound ? KeyOf(device) : null);
            return client;
        }

        public async Task<KeptPermit> NewPermitAsync(string device) => (await Client(device, NewLine()).PermitAsync(null))!;

        /// <summary>A permit with these mirrors.</summary>
        public static KeptPermit With(KeptPermit kept, IReadOnlyList<OfflineMirror> mirrors, bool peers = true) =>
            KeptPermit.Of(kept.Permit, kept.Says.Uid, kept.ServerKey, kept.Files, mirrors, peers, kept.Asked)!;

        /// <summary>A holder of the library's files, whose server's line is never cut.</summary>
        public async Task<Near> HolderAsync(Func<HolderOptions, HolderOptions>? change = null, bool empty = false)
        {
            var console = await ConsolePeer.OfAsync(_library, Grants, 10_000);
            if (empty)
            {
                console.Files.Clear();
                console.Indexes.Clear();
            }

            var asker = Client("attic", NewLine());
            var place = Network.Add(async (request, _) => await AnsweredAsync(await console.HandleAsync(Asked(request))));
            var options = new HolderOptions { Uid = DemoLibrary.Uid, Key = Grants.PublicKey, Ask = asker.AskWithdrawnAsync, Now = () => Clock, Spki = place.Key };
            console.Holder = new Holder(change?.Invoke(options) ?? options);
            return new Near(place, console);
        }

        /// <summary>A holder that <paramref name="handler"/> stands for.</summary>
        public Near Other(Near like, Func<TransportRequest, int, Task<TransportResponse>> handler) => like with { Place = Network.Add(handler) };

        public async Task<Source> GetAsync(LanternClient client, App app, KeptPermit? kept, params Peer[] peers)
        {
            var sink = new MemorySink();
            var source = await client.DownloadWithoutServerAsync(app, kept, sink, From(peers));
            Assert.Equal(app.Sha256, Digests.Sha256Hex(sink.Bytes));
            return source;
        }

        public Sources From(params Peer[] peers) => new() { Peers = peers, PeerTransport = Network, SourceTransport = Network, Memory = new MirrorMemory(Ticks) };

        public Task<Source> SalonAsync(App app, params OfflineMirror[] mirrors) => GetAsync(Client("salon"), app, With(Kept, mirrors));

        public Task<Source> FromConsolesAsync(App app, params Peer[] peers) => GetAsync(Client("salon"), app, With(Kept, []), peers);
    }

    /// <summary>Nobody gave the file: the error is the server's own.</summary>
    private static async Task AwayAsync(string what, Task<Source> got)
    {
        var error = await Record.ExceptionAsync(() => got);
        Assert.True(error is TransportException { Message: var said } && said.Contains(Unplugged, StringComparison.Ordinal), what + ": " + error);
    }

    /// <summary>What a holder of the files answers itself, whoever asks.</summary>
    private static ServerReply Gives(ConsolePeer console, TransportRequest request, Func<byte[], byte[]>? change = null)
    {
        var sha = request.Url[(request.Url.LastIndexOf('/') + 1)..];
        var index = request.Url.Contains("/chunks/", StringComparison.Ordinal);
        var data = (index ? console.Indexes : console.Files)[sha];
        return ConsolePeer.Serve(request.Headers["Range"], sha, change?.Invoke(data) ?? data, index);
    }

    // L-27.2-2, L-27.6-2
    [Fact]
    public async Task APermitIsKeptADay()
    {
        var shelf = await Shelf.StartAsync();
        var text = shelf.Kept.ToJson().ToJsonString();
        KeptPermit Back(long asked)
        {
            var document = JsonNode.Parse(text)!;
            document["asked"] = asked;
            return KeptPermit.FromJson(JsonDocument.Parse(document.ToJsonString()).RootElement)!;
        }

        var back = Back(Now);
        Assert.True(back.Lists(shelf.App.Sha256));
        var client = shelf.Client("salon");
        Assert.Same(back, await client.PermitAsync(back));
        Assert.Equal(0, shelf.Paths("/v1/offline"));
        var again = (await client.PermitAsync(Back(Now - Day - 1)))!;
        Assert.Equal((back.Says.Root, Now), (again.Says.Root, again.Asked));
        Assert.Equal(0, shelf.Paths("/offline/files/")); // the same list is not read again
        foreach (var (said, gone) in new[] { ("401 unauthorized", true), ("403 account_frozen", true), ("503 maintenance", false), ("403 forbidden", false) })
        {
            shelf.Cut.Says = said;
            var refused = await Assert.ThrowsAnyAsync<LanternException>(() => shelf.Client("salon").PermitAsync(null));
            Assert.True(gone == OfflineRules.Erases(refused), said);
        }

        shelf.Cut.Says = "online";
        shelf.Server.OfflineSettings = new OfflineSettings { Off = true };
        Assert.Null(await shelf.Client("salon").PermitAsync(null));
        Assert.Null(await shelf.Client("salon").PermitAsync(back));
    }

    /// <summary>A mirror that this library cannot read is passed by, not its permit.</summary>
    [Fact]
    public async Task APermitReadsItsMirrorsOneByOne()
    {
        var shelf = await Shelf.StartAsync();
        var mirrors = JsonNode.Parse("""
            [{"url": "https://a.example.org/lantern", "spki": 5}, "x", {"url": "http://b.example.org/lantern"}, {"url": "https://c.example.org/lantern/"}]
            """);
        var kept = await shelf.Client("salon", shelf.NewLine(mirrors)).PermitAsync(null);
        Assert.Equal(["https://c.example.org/lantern"], kept!.Mirrors.Select(m => m.Url));
    }

    // L-27.1-2
    [Fact]
    public async Task APermitNeedsADeviceKey()
    {
        var shelf = await Shelf.StartAsync();
        await shelf.PairAsync("lea", "phone", bound: false);
        var phone = shelf.Client("phone", bound: false);
        Assert.Null(await phone.PermitAsync(null));
        await Assert.ThrowsAsync<DocumentException>(() => shelf.GetAsync(phone, shelf.App, shelf.Kept));
    }

    // L-27.6-1, L-27.6-2, L-25.5-1
    [Fact]
    public async Task TheServerIsAskedFirst()
    {
        var shelf = await Shelf.StartAsync();
        var near = await shelf.HolderAsync();
        Assert.Equal(Source.Server, await shelf.SalonAsync(shelf.App, near.Mirror));
        foreach (var said in new[] { "404 not_found", "401 unauthorized", "403 account_frozen", "503 queued" })
        {
            shelf.Cut.Says = said;
            foreach (var app in new[] { shelf.App, shelf.Plain })
            {
                var error = await Assert.ThrowsAsync<ProblemException>(() => shelf.SalonAsync(app, near.Mirror));
                Assert.Equal(said, FormattableString.Invariant($"{error.Status} {error.Code}"));
            }
        }

        Assert.Equal(0, near.Count);
    }

    // L-27.6-1, L-27.6-3, L-27.6-4, L-27.6-8
    [Fact]
    public async Task AMirrorGivesWhileTheServerIsAway()
    {
        var shelf = await Shelf.StartAsync();
        var near = await shelf.HolderAsync();
        foreach (var said in new[] { "unplugged", "500 internal", "503 unavailable", "503 maintenance" })
        {
            shelf.Cut.Says = said;
            foreach (var app in new[] { shelf.App, shelf.Plain })
            {
                Assert.Equal(Source.Named, await shelf.SalonAsync(app, near.Mirror));
            }
        }

        async Task<byte[]> ReadAsync(App app)
        {
            var read = new MemoryStream();
            await foreach (var chunk in shelf.Client("salon").ReadWithoutServerAsync(app, Shelf.With(shelf.Kept, [near.Mirror]), shelf.From()))
            {
                read.Write(chunk.Span);
            }

            return read.ToArray();
        }

        Assert.Equal(shelf.App.Sha256, Digests.Sha256Hex(await ReadAsync(shelf.App)));
        await Assert.ThrowsAsync<DocumentException>(() => ReadAsync(shelf.Plain)); // without an index nothing can be checked as it comes

        // What a holder is sent names nothing of the user, the device or the server
        string[] allowed = ["user-agent", "accept-encoding", "range", "signature", "signature-input", "lantern-permit", "lantern-proof", "lantern-holder"];
        Assert.All(near.Place.Seen.SelectMany(r => r.Headers.Entries), h => Assert.Contains(h.Name, allowed, StringComparer.OrdinalIgnoreCase));
    }

    // L-27.6-1
    [Fact]
    public async Task WithNobodyToGiveItTheErrorIsTheServers()
    {
        var shelf = await Shelf.StartAsync();
        var (empty, near) = (await shelf.HolderAsync(empty: true), await shelf.HolderAsync());
        shelf.Cut.Says = "unplugged";
        await AwayAsync("no permit", shelf.GetAsync(shelf.Client("salon"), shelf.App, null));
        await AwayAsync("no mirror", shelf.SalonAsync(shelf.App));
        await AwayAsync("a mirror without the file", shelf.SalonAsync(shelf.App, empty.Mirror));
        shelf.Clock += 8 * Day;
        await AwayAsync("a permit that ended", shelf.SalonAsync(shelf.App, near.Mirror));
        Assert.Equal(0, near.Count);
    }

    /// <summary>The server goes on once it is back, a minute later and no sooner (§ 27.6).</summary>
    [Theory]
    [InlineData(61_000, true)]
    [InlineData(1, false)]
    public async Task TheServerIsTriedAgainEachMinute(int step, bool back)
    {
        var shelf = await Shelf.StartAsync(9 << 20);
        var near = await shelf.HolderAsync();
        var relay = shelf.Other(near, (request, _) =>
        {
            if (request.Url.Contains("/blobs/", StringComparison.Ordinal))
            {
                shelf.Cut.Says = "online";
                shelf.Ticks.Now += TimeSpan.FromMilliseconds(step);
            }

            return AnsweredAsync(Gives(near.Console, request));
        });
        shelf.Cut.Says = "unplugged";
        Assert.Equal(back ? Source.Server : Source.Named, await shelf.SalonAsync(shelf.App, relay.Mirror));
        Assert.Equal(back, shelf.Paths("/files/") > 0);
    }

    // L-27.6-5
    [Fact]
    public async Task AClockThatDriftedSignsOnceMore()
    {
        var shelf = await Shelf.StartAsync();
        var near = await shelf.HolderAsync(o => o with { Now = () => shelf.Clock + 5000 });
        shelf.Cut.Says = "unplugged";
        await shelf.SalonAsync(shelf.Plain, near.Mirror);
        Assert.Equal(2, near.Count);
        await shelf.SalonAsync(shelf.App, near.Mirror);
        Assert.Equal(5, near.Count); // the index twice, then the file
    }

    // L-27.4-5, L-27.4-6: a revoked device is refused within a minute, and gets nothing nearby
    [Fact]
    public async Task ARevokedDeviceGetsNothing()
    {
        var shelf = await Shelf.StartAsync();
        await shelf.PairAsync("lea", "lent");
        var elapsed = TimeSpan.Zero;
        var near = await shelf.HolderAsync(o => o with { Elapsed = () => elapsed });
        var lent = Shelf.With(await shelf.NewPermitAsync("lent"), [near.Mirror]);
        shelf.Cut.Says = "unplugged";
        Task<Source> Get() => shelf.GetAsync(shelf.Client("lent"), shelf.App, lent);
        Assert.Equal(Source.Named, await Get());
        await shelf.RevokeAsync("lent");
        elapsed = TimeSpan.FromSeconds(61);
        await AwayAsync("revoked", Get());
        Assert.Equal(Source.Named, await shelf.SalonAsync(shelf.App, near.Mirror));
    }

    // L-19.8-3, L-27.5-7: without its server too, a link between two devices is closed by default, and HTTPS alone.
    [Fact]
    public async Task APermitGoesToALinksConsoleOnlyOnceOpen()
    {
        var shelf = await Shelf.StartAsync();
        var kept = Shelf.With(shelf.Kept, []);
        static Peer At(string address, bool tls, int n) =>
            new(address, 47116, "/l", tls, $"0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4{n}", "Noor's console", 1, [DemoLibrary.Uid], $"{(tls ? "https" : "http")}://{address}:47116/l");
        Peer[] found = [At("169.254.12.34", true, 1), At("169.254.12.34", false, 2), At("192.168.1.20", true, 3), At("192.0.2.10", true, 4)];
        string[] Asked(bool? link) =>
            [.. (link is { } open ? new Nearby(kept, found, shelf.App.Sha256, TimeProvider.System, open) : new Nearby(kept, found, shelf.App.Sha256, TimeProvider.System))
                .Holders(_ => false).Select(h => h.Peer!.Address)];
        Assert.Equal(["192.168.1.20"], Asked(null));
        Assert.Equal(["192.168.1.20"], Asked(false));
        Assert.Equal(["169.254.12.34", "192.168.1.20"], Asked(true));
        Assert.False(shelf.From(found).PeerLinks);
    }

    // L-27.5-7, L-27.5-9, L-27.6-8
    [Fact]
    public async Task AConsoleThatTheServerVouchesForGives()
    {
        var shelf = await Shelf.StartAsync();
        var near = await shelf.HolderAsync();
        var spki = near.Place.Key;
        var attic = shelf.Client("attic", shelf.NewLine());
        near.Console.Card = await attic.ShareCardAsync(ConsolePeer.Uid, spki);
        shelf.Cut.Says = "unplugged";
        Assert.Equal(Source.Peer, await shelf.FromConsolesAsync(shelf.App, near.Found));
        Assert.Equal(Source.Peer, await shelf.FromConsolesAsync(shelf.App, near.Found with { Spki = Zero })); // what discovery announces is not what decides
        await AwayAsync("consoles that may not give", shelf.GetAsync(shelf.Client("salon"), shelf.App, Shelf.With(shelf.Kept, [], peers: false), near.Found));
        var before = near.Count;
        await AwayAsync("over plain HTTP", shelf.FromConsolesAsync(shelf.App, near.Found with { Tls = false }));
        Assert.Equal(before, near.Count);

        // Another device's console has this uid
        var taken = await Assert.ThrowsAsync<ProblemException>(() => shelf.Client("salon", shelf.NewLine()).ShareCardAsync(ConsolePeer.Uid, spki));
        Assert.Equal(ProblemKind.Conflict, taken.Kind);
        await attic.DropCardAsync();
        await Assert.ThrowsAsync<DocumentException>(() => attic.ShareCardAsync("x", spki));
        await Assert.ThrowsAsync<DocumentException>(() => attic.ShareCardAsync(ConsolePeer.Uid, "x"));
        shelf.Server.OfflineSettings = new OfflineSettings();
        Assert.Equal(ProblemKind.Forbidden, (await Assert.ThrowsAsync<ProblemException>(() => attic.ShareCardAsync(ConsolePeer.Uid, spki))).Kind);
    }

    private static CardPayload CardOf(Near near) => new(Now + Day, Now, ConsolePeer.Uid, near.Place.Key, DemoLibrary.Uid);

    // L-27.5-7, L-27.5-8
    [Theory]
    [InlineData("none")]
    [InlineData("peer")]
    [InlineData("certificate")]
    [InlineData("ended")]
    [InlineData("server")]
    [InlineData("forged")]
    public async Task AConsoleThatNobodyVouchesForIsSentNoPermit(string what)
    {
        var shelf = await Shelf.StartAsync();
        shelf.Cut.Says = "unplugged";
        var near = await shelf.HolderAsync();
        var says = CardOf(near);
        near.Console.Card = what switch
        {
            "none" => null,
            "peer" => OfflineRules.SignCard(Grants, says with { Peer = DemoLibrary.Uid }),
            "certificate" => OfflineRules.SignCard(Grants, says with { Spki = string.Concat(Enumerable.Repeat("77", 32)) }),
            "ended" => OfflineRules.SignCard(Grants, says with { Exp = Now - 1 }),
            "server" => OfflineRules.SignCard(Grants, says with { Uid = ConsolePeer.Uid }),
            _ => OfflineRules.SignCard(SigningKey.FromSeed(new byte[32]), says),
        };
        await AwayAsync(what, shelf.FromConsolesAsync(shelf.App, near.Found));
        Assert.NotEmpty(near.Place.Seen);
        Assert.All(near.Place.Seen, request =>
        {
            Assert.Contains("/offline/cards/", request.Url, StringComparison.Ordinal);
            Assert.False(request.Headers.Contains(OfflineRules.PermitHeader) || request.Headers.Contains("Signature"));
        });
    }

    // L-19.5-2: two consoles without the file hide none that has it
    [Fact]
    public async Task ConsolesWithoutTheFileHideNoneThatHasIt()
    {
        var shelf = await Shelf.StartAsync();
        var peers = new List<Peer>();
        foreach (var empty in new[] { true, true, false })
        {
            var near = await shelf.HolderAsync(empty: empty);
            near.Console.Card = OfflineRules.SignCard(Grants, CardOf(near));
            peers.Add(near.Found);
        }

        shelf.Cut.Says = "unplugged";
        foreach (var app in new[] { shelf.App, shelf.Plain })
        {
            Assert.Equal(Source.Peer, await shelf.FromConsolesAsync(app, [.. peers]));
        }
    }

    // L-27.6-3, L-27.6-8
    [Fact]
    public async Task TheCertificateDecides()
    {
        var shelf = await Shelf.StartAsync();
        var (impostor, north) = (await shelf.HolderAsync(), await shelf.HolderAsync());
        shelf.Cut.Says = "unplugged";
        await shelf.SalonAsync(shelf.App, new() { Url = impostor.Place.Url, Spki = Zero }, new() { Url = impostor.Place.Url + "/x" }, north.Mirror);
        Assert.Equal(0, impostor.Count);

        // One that a CA vouches for, without a key of the server's
        north.Place.Known = true;
        var before = north.Count;
        await shelf.SalonAsync(shelf.App, new OfflineMirror { Url = north.Place.Url });
        Assert.True(north.Count > before);
        Assert.All(north.Place.Seen.Skip(before), r => Assert.Equal(r.Method == "HEAD" ? null : north.Place.Key, r.Headers[OfflineRules.HolderHeader]));
    }

    /// <summary>A body that gives what it has, then fails as a cut connection does.</summary>
    private sealed class Severed(byte[] data) : MemoryStream(data)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            await base.ReadAsync(buffer, cancellationToken) is > 0 and var n ? n : throw new IOException("cut");
    }

    // L-27.6-3, L-27.6-4, L-27.6-5, L-27.6-7
    [Theory]
    [InlineData("bytes")]
    [InlineData("size")]
    [InlineData("redirect")]
    [InlineData("unauthorized")]
    [InlineData("stops")]
    [InlineData("clock")]
    public async Task AHolderThatLiesIsLeft(string how)
    {
        var shelf = await Shelf.StartAsync();
        var north = await shelf.HolderAsync();
        shelf.Cut.Says = "unplugged";
        async Task<TransportResponse> LieAsync(TransportRequest request, int n)
        {
            switch (how)
            {
                case "bytes":
                    return await AnsweredAsync(Gives(north.Console, request, d => [.. d.Select(b => (byte)(b ^ 1))]));
                case "size":
                    return await AnsweredAsync(Gives(north.Console, request, d => [.. d, 0]));
                case "redirect":
                    return Bytes(302, null, ("Location", north.Place.Url + request.Url[request.Url.IndexOf("/v1/", StringComparison.Ordinal)..]));
                case "unauthorized":
                    return Bytes(401);
                case "clock":
                    return Bytes(403, null, ("Date", ServerTime.FormatHttpDate(Now + (9999 * n))));
                default:
                    var reply = Gives(north.Console, request);
                    var body = await reply.BytesAsync();
                    return new TransportResponse(reply.Status, reply.Headers, new Severed(body[..(body.Length / 2)]));
            }
        }

        foreach (var app in new[] { shelf.App, shelf.Plain })
        {
            var bad = shelf.Other(north, LieAsync);
            Assert.Equal(Source.Named, await shelf.SalonAsync(app, bad.Mirror, north.Mirror));
            Assert.True(bad.Count > 0 && (how != "clock" || bad.Count == 2)); // signed once more, never a third time for one question
            var before = north.Count;
            await AwayAsync(how, shelf.SalonAsync(app, bad.Mirror));
            Assert.Equal(before, north.Count); // no redirect was followed
        }
    }

    /// <summary>A body of which so many bytes come a second.</summary>
    private sealed class Drip(byte[] data, int rate, SourceTests.Hand ticks) : MemoryStream(data)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ticks.Now += TimeSpan.FromSeconds(1);
            return base.ReadAsync(buffer[..Math.Min(buffer.Length, rate)], cancellationToken);
        }
    }

    /// <summary>A holder whose answers to the paths with <paramref name="what"/> drip.</summary>
    private static Near Dripping(Shelf shelf, Near like, string what, int rate = 64) => shelf.Other(like, async (request, _) =>
    {
        if (request.Url.Contains("/cards/", StringComparison.Ordinal))
        {
            return new TransportResponse(200, new Headers().Set("Content-Type", "application/json"), new Drip([.. Enumerable.Repeat((byte)' ', 60_000)], rate, shelf.Ticks));
        }

        var reply = Gives(like.Console, request);
        return request.Url.Contains(what, StringComparison.Ordinal)
            ? new TransportResponse(reply.Status, reply.Headers, new Drip(await reply.BytesAsync(), rate, shelf.Ticks))
            : await AnsweredAsync(reply);
    });

    /// <summary>Annex B.2, B.19: a holder that drips, and one that asks to wait for ever.</summary>
    [Fact]
    public async Task AHolderThatDripsIsLeft()
    {
        var shelf = await Shelf.StartAsync();
        var north = await shelf.HolderAsync();
        shelf.Cut.Says = "unplugged";
        foreach (var what in new[] { "/chunks/", "/blobs/" })
        {
            var bad = Dripping(shelf, north, what);
            var before = north.Count;
            await shelf.SalonAsync(shelf.App, bad.Mirror, north.Mirror);
            Assert.True(bad.Count > 0 && north.Count > before, what);
        }

        await AwayAsync("the only one hardly gives anything", shelf.SalonAsync(shelf.App, Dripping(shelf, north, "/blobs/").Mirror));
        var began = shelf.Ticks.Now;
        await AwayAsync("a console drips its card", shelf.FromConsolesAsync(shelf.App, Dripping(shelf, north, "/cards/").Found));
        Assert.True(shelf.Ticks.Now - began < TimeSpan.FromSeconds(15));

        var busy = shelf.Other(north, (_, _) => Task.FromResult(Bytes(429, null, ("Retry-After", "1000000000"))));
        await AwayAsync("one that asks to wait for ever", shelf.SalonAsync(shelf.Plain, busy.Mirror));
        Assert.Equal(1, busy.Count);
        Assert.Equal(Source.Named, await shelf.SalonAsync(shelf.Plain, busy.Mirror, north.Mirror));
    }

    /// <summary>A slow holder gives the file when it is the only one (§ 27.6).</summary>
    [Fact]
    public async Task ASlowHolderThatIsAloneGivesTheFile()
    {
        var shelf = await Shelf.StartAsync();
        var north = await shelf.HolderAsync();
        shelf.Cut.Says = "unplugged";
        var slow = Dripping(shelf, north, "/blobs/", 5000);
        Assert.Equal(Source.Named, await shelf.SalonAsync(shelf.App, slow.Mirror));
        Assert.InRange(shelf.Ticks.Now - DateTimeOffset.FromUnixTimeSeconds(1_800_000_000), TimeSpan.FromSeconds(100), TimeSpan.FromSeconds(400));
    }

    // L-27.4-6: what a holder asks never fails
    [Fact]
    public async Task WhatWasWithdrawnIsAskedWithoutAnError()
    {
        var shelf = await Shelf.StartAsync();
        var client = shelf.Client("attic");
        var said = await client.AskWithdrawnAsync();
        Assert.Equal(200, said.Status);
        Assert.NotNull(OfflineRules.ReadWithdrawn(said.Document, DemoLibrary.Uid, Grants.PublicKey.Span));
        shelf.Cut.Says = "unplugged";
        Assert.Equal(new WithdrawnAnswer(), await client.AskWithdrawnAsync());
        Assert.Equal(new WithdrawnAnswer(), await shelf.Client("attic").AskWithdrawnAsync());
        shelf.Cut.Says = "403 forbidden";
        Assert.Equal(new WithdrawnAnswer(403, null, Now), await shelf.Client("attic").AskWithdrawnAsync());
    }
}
