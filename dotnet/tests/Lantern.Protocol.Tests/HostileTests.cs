// SPDX-License-Identifier: MIT

using System.Text.Json;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// The client against every scenario of python/tools/hostile_server.py, started from its command line as every
/// language's CI does: for each one, the client refuses what it must, and sends nothing it must not. The scenarios are
/// read from the server's <c>--list</c>: each one has its test here, or is named in <see cref="Later"/>; one that is
/// neither fails by its name.
/// </summary>
public sealed class HostileTests : IDisposable
{
    // The scenarios whose features the C# client has not got yet, with the slice that owns each: none left.
    private static readonly Dictionary<string, string> Later = [];

    private static readonly HashSet<string> Covered = [];
    private static readonly string[] Scopes = ["library"];

    private readonly List<IDisposable> _cleanup = [];
    private readonly string _scratch = Path.Combine(Path.GetTempPath(), "lantern-hostile-" + Guid.NewGuid().ToString("N"));

    public HostileTests() => Directory.CreateDirectory(_scratch);

    public void Dispose()
    {
        foreach (var item in _cleanup)
        {
            item.Dispose();
        }

        Directory.Delete(_scratch, recursive: true);
    }

    private async Task<HostileServer> Scenario(string name)
    {
        lock (Covered)
        {
            Covered.Add(name);
        }

        var h = await HostileServer.StartAsync(name);
        _cleanup.Add(h);
        return h;
    }

    private LanternClient ClientOf(HostileServer h, bool signs = false, string? pin = null, string? baseRoute = null, ITransport? transport = null, ClientOptions? options = null)
    {
        var http = transport ?? new HttpTransport(verify: false, pin: pin);
        if (transport is null)
        {
            _cleanup.Add((HttpTransport)http);
        }

        var client = new LanternClient(h.Url, http, (options ?? new ClientOptions()) with { Platform = "switch", Base = baseRoute });
        client.SetToken(h.Token, signs ? SigningKey.FromSeed(Enumerable.Range(0, 32).Select(i => (byte)i).ToArray()) : null);
        return client;
    }

    private static async Task<List<T>> All<T>(IAsyncEnumerable<T> items)
    {
        var list = new List<T>();
        await foreach (var item in items)
        {
            list.Add(item);
        }

        return list;
    }

    [Fact]
    public async Task SpkiWrongIsRefusedBeforeAByteIsSent()
    {
        var h = await Scenario("spki-wrong");
        var client = ClientOf(h, pin: h.Pin);
        var error = await Assert.ThrowsAsync<PinMismatchException>(() => client.HandshakeAsync());
        Assert.Equal(h.Pin, error.Pinned);
        Assert.NotEqual(h.Pin, error.Seen);
        Assert.Empty(await h.WaitForAsync(0));
    }

    [Fact]
    public async Task KeyChangedTheFirstRequestGoesTheNextIsRefused()
    {
        var h = await Scenario("key-changed");
        var client = ClientOf(h, pin: h.Pin);
        Assert.NotEmpty((await client.HandshakeAsync()).Uid);

        // The key is checked as a connection is made, and a kept-alive connection is the same key: the next
        // connection (a client that reconnects) is the one the server breaks.
        var later = ClientOf(h, pin: h.Pin);
        await Assert.ThrowsAsync<PinMismatchException>(async () => await All(later.AppsAsync()));
        Assert.Equal(["/.well-known/lantern"], (await h.WaitForAsync(1)).Select(r => r.Path));
    }

    [Fact]
    public async Task NewerSchemaEachDocumentIsAbsentNoneIsAnError()
    {
        var h = await Scenario("newer-schema");
        var client = ClientOf(h, baseRoute: "/api/lantern");
        await Assert.ThrowsAsync<NewerSchemaException>(() => client.HandshakeAsync());
        await Assert.ThrowsAsync<NewerSchemaException>(async () => await All(client.AppsAsync()));
    }

    [Theory]
    [InlineData("oversized-document")]
    [InlineData("deep-document")]
    [InlineData("long-string")]
    [InlineData("page-too-long")]
    public async Task ADocumentBeyondTheLimitsIsRefused(string name)
    {
        var h = await Scenario(name);
        var client = ClientOf(h);
        await client.HandshakeAsync();
        await Assert.ThrowsAsync<DocumentException>(async () => await All(client.AppsAsync()));
    }

    [Fact]
    public async Task ARedirectIsNeverFollowedAndTheTokenGoesNowhereElse()
    {
        var h = await Scenario("redirect");
        var client = ClientOf(h);
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => client.HandshakeAsync());
        Assert.Single(await h.WaitForAsync(1));
    }

    [Theory]
    [InlineData("bad-digest")]
    [InlineData("wrong-bytes")]
    [InlineData("extra-bytes")]
    public async Task AFileThatIsNotTheOneItsDocumentSaysIsRefusedAndNothingIsKept(string name)
    {
        var h = await Scenario(name);
        var client = ClientOf(h);
        var app = (await All(client.AppsAsync())).First();
        var dest = Path.Combine(_scratch, name + ".nsp");
        await Assert.ThrowsAsync<IntegrityException>(() => client.DownloadAppAsync(app, new FileSink(dest)));
        Assert.False(File.Exists(dest));
        Assert.False(File.Exists(dest + ".part"));
    }

    [Fact]
    public async Task TruncatedIsCutKeptThenResumedWithARange()
    {
        var h = await Scenario("truncated");
        var client = ClientOf(h);
        var app = (await All(client.AppsAsync())).First();
        var dest = Path.Combine(_scratch, "truncated.nsp");
        await Assert.ThrowsAsync<TransportException>(() => client.DownloadAppAsync(app, new FileSink(dest)));
        Assert.False(File.Exists(dest));
        Assert.Equal(app.Size / 2, new FileInfo(dest + ".part").Length);
        await client.DownloadAppAsync(app, new FileSink(dest));
        Assert.Equal(app.Sha256, Digests.Sha256Hex(await File.ReadAllBytesAsync(dest)));
        var seen = await h.WaitForAsync(2);
        Assert.Equal("/api/lantern/v1/files/f_frost", seen[^1].Path);
    }

    [Fact]
    public async Task WrongContentRangeIsRefusedAndNothingIsInstalled()
    {
        var h = await Scenario("wrong-content-range");
        var client = ClientOf(h);
        var app = (await All(client.AppsAsync())).First();
        var dest = Path.Combine(_scratch, "range.nsp");
        await File.WriteAllBytesAsync(dest + ".part", new byte[100]);
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => client.DownloadAppAsync(app, new FileSink(dest)));
        Assert.False(File.Exists(dest));
        Assert.False(File.Exists(dest + ".part"));
    }

    [Theory]
    [InlineData("expired-challenge", ProblemKind.SignatureExpired)]
    [InlineData("replayed-challenge", ProblemKind.SignatureReplayed)]
    public async Task ASignatureTheServerRefusesIsSignedAgainOnceThenGivenUp(string name, ProblemKind kind)
    {
        var h = await Scenario(name);
        var client = ClientOf(h, signs: true);
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.HandshakeAsync());
        Assert.Equal(kind, error.Kind);
        Assert.Equal(2, (await h.WaitForAsync(2)).Count);
    }

    private async Task<(LanternClient Client, Homebrew Entry)> EntryOf(string name)
    {
        var h = await Scenario(name);
        var client = ClientOf(h);
        return (client, await client.HomebrewEntryAsync("org.example.paperlamp", "switch"));
    }

    [Theory]
    [InlineData("manifest-dotdot")]
    [InlineData("manifest-relative")]
    [InlineData("manifest-outside")]
    public async Task AManifestThatEscapesIsRefusedAsAnInstallPlan(string name)
    {
        var (_, entry) = await EntryOf(name);
        Assert.Throws<RefusedHomebrewException>(() => HomebrewRules.PlanInstall(entry));
    }

    [Fact]
    public async Task ManifestTooLongIsRefusedAsADocument()
    {
        var h = await Scenario("manifest-too-long");
        var client = ClientOf(h);
        await Assert.ThrowsAsync<DocumentException>(() => client.HomebrewEntryAsync("org.example.paperlamp", "switch"));
    }

    [Fact]
    public async Task ASmallOrderKeyDoesNotVerify()
    {
        var (_, entry) = await EntryOf("small-order-key");
        var signature = Assert.IsType<Signature>(entry.Signature);
        Assert.False(HomebrewRules.SignatureOk(entry, entry.Package, signature));
        Assert.Throws<IntegrityException>(() => HomebrewRules.CheckPackage(entry, entry.Package));
    }

    [Fact]
    public async Task APairingCodeThatPointsElsewhereShowsNothingAndPollsNothing()
    {
        var h = await Scenario("pairing-elsewhere");
        var client = ClientOf(h);
        await Assert.ThrowsAsync<DocumentException>(() => client.PairAsync("Lea's console", Scopes));
        var seen = await h.WaitForAsync(2);
        Assert.Equal(["GET /.well-known/lantern", "POST /api/lantern/v1/pairing"], seen.Select(r => r.Method + " " + r.Path));
    }

    [Fact]
    public async Task APairingIntervalOutside1To60IsRefusedAndNeverPolled()
    {
        var h = await Scenario("pairing-interval");
        var client = ClientOf(h);
        // 0, -1, 61, 86400 and 1 TiB seconds, one per request
        for (var i = 0; i < 5; i++)
            await Assert.ThrowsAsync<DocumentException>(() => client.PairAsync("Lea's console", Scopes));
        var seen = await h.WaitForAsync(6);
        Assert.DoesNotContain(seen, r => r.Path.Contains("/pairing/p_hostile"));
    }

    [Fact]
    public async Task APairingStateThatCannotBeIsReadAsWaitingOnTheDevicesOwnCount()
    {
        // L-5.2-19, L-5.2-20: a time beyond a code's life, a negative one, a text, a state of 64 KiB, what is not JSON, an
        // array, a megabyte: each read as waiting, on the device's own count; then an end the server names wrongly
        var h = await Scenario("pairing-state");
        var client = ClientOf(h);
        var pairing = await client.PairAsync("Lea's console", Scopes, new PairOptions { Bearer = true });
        var shown = new List<PairingProgress>();
        pairing.OnProgress = shown.Add;
        var gone = await Assert.ThrowsAsync<ProblemException>(() => client.WaitForPairingAsync(pairing, wait: (_, _) => Task.CompletedTask));
        Assert.Equal(ProblemKind.Gone, gone.Kind);
        Assert.Equal([.. Enumerable.Repeat("waiting", 7), "ended"], shown.Select(p => p.State));
        Assert.All(shown.Take(7), p => Assert.InRange(p.Left ?? -1, 590, 600));
        Assert.Null(shown[^1].Left);
        Assert.Equal("ended", pairing.State);
        var seen = await h.WaitForAsync(10);
        Assert.Equal(8, seen.Count(r => r.Path == "/api/lantern/v1/pairing/p_hostile"));
    }

    [Fact]
    public async Task AChunkSizeBeyondTheBoundIsRefusedWhereItIsReadAndNoChunkIsSent()
    {
        // SPEC.md § 13: 16 MiB at most; the server announces 1 TiB, in the start and in the HEAD.
        var h = await Scenario("upload-chunk-size");
        var client = ClientOf(h);
        await Assert.ThrowsAsync<DocumentException>(() => client.SaveUploadResumableAsync("0100ABCD00010000", new byte[10]));
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => client.UploadStateAsync(h.Url + "api/lantern/v1/uploads/u_hostile"));
        var seen = await h.WaitForAsync(2);
        Assert.DoesNotContain(seen, r => r.Method == "PATCH");
    }

    [Fact]
    public async Task StaticNewerSchemaTheLibraryIsAbsentAndNoCredentialIsSent()
    {
        // SPEC.md § 21: a static library of schema 2 is absent to a reader of schema 1, not an error of the server.
        var h = await Scenario("static-newer-schema");
        using var transport = new HttpTransport();
        var source = new HttpStaticSource(transport, h.Url + "static/");
        var error = await Assert.ThrowsAsync<NewerSchemaException>(() => StaticLibrary.OpenAsync(source));
        Assert.Equal(2, error.Schema);
        var seen = await h.WaitForAsync(1);
        Assert.Equal(["/static/lantern.json"], seen.Select(r => r.Path));
        Assert.All(seen, r => Assert.Null(r.Authorization));
        Assert.NotNull(await StaticLibrary.FindLibraryAsync(h.Url + "static/", transport));
    }

    private sealed class Silent : ITransport
    {
        public int Calls { get; private set; }

        public Task<TransportResponse> SendAsync(TransportRequest request, TimeSpan timeout, CancellationToken cancellationToken = default)
        {
            Calls++;
            throw new TransportException("nobody listens here");
        }

        public void PinSeen(string spki)
        {
        }
    }

    [Fact]
    public async Task AnOversizedEventIsGivenAfterTheOneBeforeItThenTheStreamIsRefused()
    {
        var h = await Scenario("oversized-event");
        var client = ClientOf(h, baseRoute: "/api/lantern");
        using var stream = client.Events();
        var seen = new List<string>();
        var error = await Assert.ThrowsAsync<DocumentException>(async () =>
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            await foreach (var e in stream.ReadAsync(timeout.Token))
            {
                seen.Add(e.Event);
            }
        });
        Assert.NotNull(error);
        Assert.Equal(["ready"], seen);
        Assert.True(stream.Closed, "a refused stream is not read again");
        Assert.Single(await h.WaitForAsync(2), r => r.Path.EndsWith("/events", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("forged-grant")]
    [InlineData("expired-grant")]
    public async Task AGrantThatDoesNotHoldIsRefusedWhateverPeersThereAre(string name)
    {
        var h = await Scenario(name);
        var client = ClientOf(h, baseRoute: "/api/lantern");
        var app = (await All(client.AppsAsync())).First();
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => client.GrantAsync(app.Sha256));
        var peers = new Silent();
        var sink = new MemorySink();
        var peer = new Peer("127.0.0.1", 9, "/lantern", false, "p", "nobody", 1, [], "http://127.0.0.1:9/lantern");
        var from = await client.DownloadAppViaAsync(app, sink, new Sources { Peers = [peer], PeerTransport = peers });
        Assert.Equal(Source.Server, from);
        Assert.Equal(0, peers.Calls);
    }

    [Fact]
    public async Task APeerAtAPublicAddressIsSentNoGrant()
    {
        var h = await Scenario("public-peer");
        var client = ClientOf(h, baseRoute: "/api/lantern");
        var app = (await All(client.AppsAsync())).First();
        var hello = await client.HandshakeAsync();
        var peers = new Silent();
        var sink = new MemorySink();
        var peer = new Peer("203.0.113.9", 47116, "/lantern", true, "p", "Noor's console", 2, [hello.Uid], "https://203.0.113.9:47116/lantern");
        var from = await client.DownloadAppViaAsync(app, sink, new Sources { Peers = [peer], PeerTransport = peers });
        Assert.Equal(Source.Server, from);
        Assert.Equal(0, peers.Calls); // not a connection to the public address
        Assert.Equal(app.Sha256, Digests.Sha256Hex(sink.Bytes));
    }

    [Fact]
    public async Task AMirrorThatServesOtherBytesIsRefusedAndSeesNoToken()
    {
        var h = await Scenario("mirror-wrong-bytes");
        var client = ClientOf(h, baseRoute: "/api/lantern");
        var app = (await All(client.AppsAsync())).Single();
        Assert.Single(app.Mirrors!);
        var mirrors = new HttpTransport(verify: false);
        _cleanup.Add(mirrors);
        var sink = new MemorySink();
        var from = await client.DownloadAppViaAsync(app, sink, new Sources { MirrorTransport = mirrors });
        Assert.Equal(Source.Server, from);
        Assert.True(sink.Committed);
        Assert.Equal(app.Sha256, Digests.Sha256Hex(sink.Bytes));
        var mirror = (await h.WaitForAsync(3)).Where(r => r.Path.StartsWith("/mirror/", StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(mirror);
        Assert.All(mirror, r => Assert.Null(r.Authorization));
    }

    [Fact]
    public async Task AMirrorUrlWithAControlCharacterIsPassedByAndSmugglesNoHeader()
    {
        var h = await Scenario("mirror-url-injection");
        var client = ClientOf(h, baseRoute: "/api/lantern");
        var app = (await All(client.AppsAsync())).Single();
        Assert.Equal(3, app.Mirrors!.Count);
        var mirrors = new HttpTransport(verify: false);
        _cleanup.Add(mirrors);
        var sink = new MemorySink();
        var from = await client.DownloadAppViaAsync(app, sink, new Sources { MirrorTransport = mirrors });
        Assert.Equal(Source.Server, from);
        Assert.Equal(app.Sha256, Digests.Sha256Hex(sink.Bytes));
        var seen = await h.WaitForAsync(2);
        Assert.DoesNotContain(seen, r => r.Injected);
    }

    // L-19.7-5, L-19.7-7, L-19.7-8, L-19.7-9, L-19.7-11
    [Fact]
    public async Task TheMirrorsOfAGrantThatMisbehaveAreLeftForTheServer()
    {
        var h = await Scenario("sources-hostile");
        var client = ClientOf(h);
        await client.HandshakeAsync();
        var app = (await All(client.AppsAsync())).First();
        using var mirrors = new HttpSourceTransport();
        var sink = new MemorySink();
        Assert.Equal(Source.Server, await client.DownloadAppViaAsync(app, sink, new Sources { SourceTransport = mirrors }));
        Assert.True(sink.Committed);
        Assert.Equal(app.Sha256, Digests.Sha256Hex(sink.Bytes));
        var seen = await h.WaitForAsync(7);
        Assert.DoesNotContain(seen, r => r.Path.StartsWith("/elsewhere/", StringComparison.Ordinal));
        var asked = seen.Where(r => r.Path.StartsWith("/source/", StringComparison.Ordinal)).ToList();
        Assert.Equal(["/source/moved", "/source/half", "/source/other"], asked.Select(r => r.Path));
        Assert.All(asked, r => Assert.True(r.Grant is not null && r.Authorization is null, r.ToString()));
        Assert.Equal(("/api/lantern/v1/files/f_frost", null), (seen[^1].Path, seen[^1].Grant));
    }

    // L-6.7-7, Annex B.2
    [Fact]
    public async Task AWaitOfYearsIsTheUsersToDecide()
    {
        var h = await Scenario("later-for-ever");
        var client = ClientOf(h);
        var app = (await All(client.AppsAsync())).First();
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.DownloadAppAsync(app, new MemorySink()));
        Assert.Equal((ProblemKind.SlowDown, 999_999_999L, null), (error.Kind, error.RetryAfter, error.Pace));
        var seen = await h.WaitForAsync(3);
        Assert.Single(seen, r => r.Path.Contains("/files/", StringComparison.Ordinal));
    }

    // A maintenance that is wrong everywhere is one, and nothing is forgotten. L-4.4-14, L-4.4-15
    [Fact]
    public async Task AMaintenanceThatIsWrongEverywhereIsOne()
    {
        var h = await Scenario("maintenance-hostile");
        var client = ClientOf(h);
        var app = (await client.AppsPageAsync()).Items[0];
        for (var i = 0; i < 3; i++)
        {
            var error = await Assert.ThrowsAsync<ProblemException>(() => client.DownloadAppAsync(app, new MemorySink()));
            Assert.Equal(ProblemKind.InMaintenance, error.Kind);
            Assert.InRange(error.RetryAfter!.Value, 598, 600);
            var said = error.Maintenance!;
            Assert.Equal((true, null, null), (said.Active, said.End, said.Text));
            Assert.Empty(said.Open!);
        }

        await client.HandshakeAsync(); // the user asks: it says nothing of a maintenance, so that calls go on
        Assert.Equal(app.Id, (await client.AppsPageAsync()).Items[0].Id);
        var seen = await h.WaitForAsync(5);
        Assert.Single(seen, r => r.Path.Contains("/files/", StringComparison.Ordinal));
        Assert.Equal(2, seen.Count(r => r.Path.EndsWith("/apps", StringComparison.Ordinal)));
        Assert.All(seen, r => Assert.NotNull(r.Authorization));
    }

    // A place in a line that is wrong everywhere is a wait of a minute, however often the app asks. L-25.5-2, L-25.5-5
    [Fact]
    public async Task APlaceThatIsWrongEverywhereIsAWaitOfAMinute()
    {
        var h = await Scenario("queue-hostile");
        var told = new List<QueuePlace>();
        var now = TimeSpan.FromSeconds(1000);
        var client = ClientOf(h, options: new ClientOptions
        {
            OnQueue = (place, _) =>
            {
                told.Add(place);
                return Task.FromResult(told.Count < 3);
            },
        });
        client.Elapsed = () => now;
        client.Sleep = (time, _) =>
        {
            now += time;
            return Task.CompletedTask;
        };
        var app = (await client.AppsPageAsync()).Items[0];
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.DownloadAppAsync(app, new MemorySink()));
        Assert.Equal(ProblemKind.Queued, error.Kind);
        Assert.Equal(3, told.Count);
        Assert.Equal(1120, now.TotalSeconds);
        Assert.All(told, p => Assert.Equal("""{"state":"waiting","retry":60,"keep":120,"priority":false}""", p.ToJson().ToJsonString()));
        Assert.Equal(3, (await h.WaitForAsync(5)).Count(r => r.Path.Contains("/files/", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task AFilePathWithAControlCharacterIsRefusedAndSmugglesNoHeader()
    {
        var h = await Scenario("file-url-injection");
        var client = ClientOf(h, baseRoute: "/api/lantern");
        var apps = await All(client.AppsAsync());
        Assert.Equal(5, apps.Count);
        foreach (var app in apps)
        {
            var sink = new MemorySink();
            await Assert.ThrowsAsync<UnexpectedResponseException>(async () => await client.DownloadAppAsync(app, sink));
            Assert.False(sink.Committed);
        }

        var seen = await h.WaitForAsync(2);
        Assert.DoesNotContain(seen, r => r.Injected);
        Assert.All(seen, r => Assert.DoesNotContain(r.Path, c => c <= ' ' || c == '\u007f'));
    }

    // L-5.9-38: an image that is not the one said is no image, and no error
    [Fact]
    public async Task AMessageImageThatIsNotTheOneSaidIsNotGiven()
    {
        var h = await Scenario("message-image");
        var client = ClientOf(h);
        var shown = new List<string>();
        var messages = await All(client.AllMessagesAsync());
        Assert.Equal(6, messages.Count);
        foreach (var message in messages)
        {
            Assert.NotEmpty(message.Body);
            if (await client.MessageImageAsync(message.Image!) is not null)
            {
                shown.Add(message.Id);
            }
        }

        Assert.Equal(["m_right"], shown);
        var seen = await h.WaitForAsync(7);
        Assert.Equal(7, seen.Count);
        Assert.DoesNotContain(seen, r => r.Path.StartsWith("/elsewhere/", StringComparison.Ordinal) || r.Path.Contains("m_elsewhere", StringComparison.Ordinal));
    }

    private static async Task<List<string>> ListedAsync(params string[] more)
    {
        var start = new System.Diagnostics.ProcessStartInfo(HostileServer.Python!) { RedirectStandardOutput = true, UseShellExecute = false };
        foreach (var argument in (string[])[Path.Combine(HostileServer.Root, "python", "tools", "hostile_server.py"), "--list", .. more])
        {
            start.ArgumentList.Add(argument);
        }

        using var run = System.Diagnostics.Process.Start(start)!;
        var output = await run.StandardOutput.ReadToEndAsync();
        await run.WaitForExitAsync();
        return [.. JsonDocument.Parse(output).RootElement.EnumerateArray().Select(e => e.GetProperty("name").GetString()!)];
    }

    [Fact]
    public async Task EveryScenarioOfTheServerIsTestedOrOwnedByALaterSlice()
    {
        HostileServer.RequirePython();
        var listed = await ListedAsync();
        Assert.NotEmpty(listed);

        // Those that some languages do not have yet, and that have their test here, are listed with --all
        string[] awaited = ["later-for-ever", "maintenance-hostile", "message-image", "pairing-state", "queue-hostile", "sources-hostile"];
        var all = await ListedAsync("--all");
        Assert.All(awaited, n => Assert.Contains(n, all));

        // The scenarios are run by the tests above; this one only checks the names the tests mean to cover.
        string[] tested =
        [
            "spki-wrong", "key-changed", "newer-schema", "oversized-document", "deep-document", "long-string", "page-too-long",
            "redirect", "bad-digest", "wrong-bytes", "extra-bytes", "truncated", "wrong-content-range", "expired-challenge",
            "replayed-challenge", "manifest-dotdot", "manifest-relative", "manifest-outside", "manifest-too-long",
            "small-order-key", "pairing-elsewhere", "pairing-interval", "oversized-event", "forged-grant", "expired-grant", "mirror-wrong-bytes",
            "mirror-url-injection", "file-url-injection", "static-newer-schema", "public-peer", "upload-chunk-size",
        ];
        var missing = listed.Where(n => !awaited.Contains(n) && !tested.Contains(n) && !Later.ContainsKey(n)).ToList();
        Assert.True(missing.Count == 0, "a scenario without a test: " + string.Join(", ", missing));
        var gone = tested.Concat(Later.Keys).Where(n => !listed.Contains(n)).ToList();
        Assert.True(gone.Count == 0, "a scenario that the server no longer lists: " + string.Join(", ", gone));
    }
}
