// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Lantern.Tests;

/// <summary>A client of a server in maintenance (SPEC.md § 4.4): what it asks nothing of, when it looks again, and its files.</summary>
public sealed class MaintenanceTests
{
    private const string Reader = "et_reader-0123456789";
    private const string Owner = "et_owner-0123456789";
    private const string Hello = LanternServer.WellKnown;
    private const int Piece = 65536;
    private const int Left = 100_000; // the bytes an earlier call left of a file

    private static readonly byte[] File = DemoLibrary.Blob("a file of a server in maintenance", (10 * Piece) + 123);

    private static readonly MaintenancePrompt Wait = (_, _) => Task.FromResult(true);

    /// <summary>A server, a client of it, what the client asked, and their time: nothing sleeps.</summary>
    private sealed class Bench : IAsyncDisposable, IProgress<PaceHeard>
    {
        private readonly List<HttpTransport> _transports = [];
        private readonly List<string> _asked = [];
        private readonly Lock _gate = new();
        private DateTimeOffset _at = DateTimeOffset.UtcNow;
        private TimeSpan _slept;
        private Served _served = null!;

        public ServerMaintenance Maintenance { get; private set; } = null!;

        public LanternClient Client { get; private set; } = null!;

        /// <summary>The ranges asked of the files.</summary>
        public List<string> Ranges { get; } = [];

        public List<TimeSpan> Heard { get; } = [];

        /// <summary>Told of each request before the server.</summary>
        public Action<HttpContext>? Before { get; set; }

        public DateTimeOffset Now
        {
            get
            {
                lock (_gate)
                {
                    return _at;
                }
            }
        }

        public TimeSpan Slept
        {
            get
            {
                lock (_gate)
                {
                    return _slept;
                }
            }
        }

        public string[] Asked
        {
            get
            {
                lock (_gate)
                {
                    return [.. _asked];
                }
            }
        }

        public static async Task<Bench> StartAsync(ClientOptions? options = null, bool chunks = false)
        {
            var bench = new Bench();
            var library = new MemoryLibrary(DemoLibrary.Base);
            var app = library.AddAppBytes(
                new App
                {
                    Id = string.Empty,
                    Platform = "switch",
                    TitleId = "0100AB1200010000",
                    AppId = "0100AB1200010000",
                    Type = "base",
                    VersionCode = 0,
                    Name = "Lumen Drift",
                    Size = 0,
                    Format = "nsp",
                    Sha256 = string.Empty,
                    File = string.Empty,
                },
                File);
            if (chunks)
            {
                await library.AddFixedChunkIndexAsync(app.Id, Piece);
            }

            var (accounts, tokens) = (new MemoryAccounts(), new MemoryTokens());
            foreach (var (name, token, scopes) in new[] { ("mira", Owner, Vocabulary.Scopes), ("noor", Reader, ["library", "saves", "requests"]) })
            {
                accounts.Insert(new AccountInfo(name, scopes));
                await tokens.InsertAsync(TokenStore.Hash(token), new TokenRecord
                {
                    Id = "d_" + name,
                    Account = name,
                    Device = "Console",
                    Scopes = scopes,
                    Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                });
            }

            bench.Maintenance = new ServerMaintenance(() => bench.Now);
            bench._served = await Served.StartAsync(
                Served.Options() with
                {
                    Auth = new ServerAuth(accounts, tokens) { BearerOnly = true, Admin = accounts },
                    Saves = new SaveOptions(new MemorySaves()),
                    Requests = new MemoryRequests(),
                    Events = new EventOptions(),
                    Peers = new PeersOptions(),
                    Maintenance = bench.Maintenance,
                    Clock = () => bench.Now.ToUnixTimeSeconds(),
                },
                library,
                async (http, next) =>
                {
                    var path = http.Request.Path.Value!;
                    path = path.StartsWith(DemoLibrary.Base + "/v1", StringComparison.Ordinal) ? path[(DemoLibrary.Base.Length + 3)..] : path;
                    lock (bench._gate)
                    {
                        bench._asked.Add(path);
                        if (path.StartsWith("/files/", StringComparison.Ordinal))
                        {
                            bench.Ranges.Add(http.Request.Headers.Range.ToString());
                        }
                    }

                    bench.Before?.Invoke(http);
                    if (!http.RequestAborted.IsCancellationRequested && http.Response.StatusCode < 500)
                    {
                        await next(http);
                    }
                });
            bench.Client = bench.ClientOf(Reader, options);
            return bench;
        }

        public LanternClient ClientOf(string? token, ClientOptions? options = null)
        {
            var transport = new HttpTransport();
            _transports.Add(transport);
            var client = new LanternClient(_served.Url, transport, (options ?? new ClientOptions()) with
            {
                Platform = "switch",
                OnPace = this,
                Clock = () => Now.ToUnixTimeMilliseconds() / 1000.0,
            })
            {
                Elapsed = () => Now - DateTimeOffset.UnixEpoch,
                Sleep = SleepAsync,
            };
            if (token is not null)
            {
                client.SetToken(token);
            }

            return client;
        }

        public Task SleepAsync(TimeSpan time, CancellationToken cancellationToken)
        {
            lock (_gate)
            {
                _slept += time;
                _at += time;
            }

            cancellationToken.ThrowIfCancellationRequested();
            return Task.CompletedTask;
        }

        public void Pass(TimeSpan time)
        {
            lock (_gate)
            {
                _at += time;
            }
        }

        /// <summary>How many requests began with one of these.</summary>
        public int Count(params string[] prefixes) => Asked.Count(a => prefixes.Any(p => a.StartsWith(p, StringComparison.Ordinal)));

        public async Task<App> AppAsync() => (await Client.AppsPageAsync()).Items[0];

        /// <summary>Plans a maintenance as the first bytes of a file are asked for.</summary>
        public void ClosesAtTheFirstBytes(TimeSpan length)
        {
            var once = 0;
            Before = http =>
            {
                if (http.Request.Path.Value!.Contains("/files/", StringComparison.Ordinal) && Interlocked.Exchange(ref once, 1) == 0)
                {
                    Maintenance.Plan(new() { End = Now + length, Grace = TimeSpan.Zero });
                }
            };
        }

        void IProgress<PaceHeard>.Report(PaceHeard value) => Heard.Add(value.Wait);

        public async ValueTask DisposeAsync()
        {
            Maintenance.Stop();
            _served.Server.Shutdown();
            foreach (var transport in _transports)
            {
                transport.Dispose();
            }

            await _served.DisposeAsync();
        }
    }

    /// <summary>The refusal of a maintenance, which <paramref name="call"/> throws.</summary>
    private static async Task<ProblemException> RefusedAsync(Func<Task> call)
    {
        var refusal = await Assert.ThrowsAsync<ProblemException>(call);
        Assert.Equal(ProblemKind.InMaintenance, refusal.Kind);
        Assert.NotNull(refusal.Maintenance);
        Assert.NotNull(refusal.RetryAfter);
        return refusal;
    }

    private static double Seconds(string time) => DateTimeOffset.Parse(time, CultureInfo.InvariantCulture).ToUnixTimeSeconds();

    /// <summary>The handshake's <c>maintenance</c> of a document, as the client keeps it.</summary>
    private static Maintenance? ReadAs(JsonElement? said, double now)
    {
        var hello = JsonNode.Parse(Spec.ExampleText("handshake"))!.AsObject();
        hello["maintenance"] = said is { } value ? JsonNode.Parse(value.GetRawText()) : null;
        return MaintenanceRules.Read(Handshake.FromJson(JsonDocument.Parse(hello.ToJsonString()).RootElement).Maintenance, now);
    }

    // L-4.4-14, L-4.4-16
    [Fact]
    public void TheVectorsAreRead()
    {
        var vectors = Spec.Vectors("maintenance");
        var now = Seconds(vectors.GetProperty("now").GetString()!);
        Assert.NotEmpty(vectors.GetProperty("cases").EnumerateArray());
        foreach (var c in vectors.GetProperty("cases").EnumerateArray())
        {
            var wanted = c.GetProperty("reads");
            var got = ReadAs(c.GetProperty("maintenance"), now)?.ToJson();
            Assert.True(
                wanted.ValueKind == JsonValueKind.Null ? got is null : JsonNode.DeepEquals(JsonNode.Parse(wanted.GetRawText()), got),
                c.GetProperty("name").GetString() + ": " + got?.ToJsonString());
        }

        Assert.NotEmpty(vectors.GetProperty("ask").EnumerateArray());
        foreach (var c in vectors.GetProperty("ask").EnumerateArray())
        {
            JsonElement? said = c.TryGetProperty("maintenance", out var m) ? m : null;
            var may = MaintenanceRules.MayAsk(ReadAs(said, now), c.GetProperty("family").GetString()!, TimeSpan.FromSeconds(c.GetProperty("waited").GetDouble()));
            Assert.True(c.GetProperty("may").GetBoolean() == may, c.GetProperty("name").GetString());
        }
    }

    [Theory]
    [InlineData("apps", "library")]
    [InlineData("/apps/missing", "library")]
    [InlineData("files/f_1", "library")]
    [InlineData("chunks/sha256/00", "deltas")]
    [InlineData("grants/sha256/00", "peers")]
    [InlineData("media/m_1", "titles")]
    [InlineData("uploads/u_1", "saves")]
    [InlineData("app-backups/org.example.app", "app_backups")]
    [InlineData("account/devices/current", "account")]
    [InlineData("server/icon/a.png", null)]
    [InlineData("holograms", null)]
    [InlineData("", null)]
    [InlineData("changes", "changes")]
    public void ARouteHasItsFamily(string route, string? family)
    {
        Assert.Equal(family, MaintenanceRules.FamilyOf(route));
        Assert.Equal("events", MaintenanceRules.FamilyOf("changes", waits: true));
    }

    // L-18.2-4
    [Fact]
    public void TheWaitOfAnEventIsDrawn()
    {
        static double Drawn(string spread, double random) => MaintenanceRules.EventWait(JsonDocument.Parse(spread).RootElement, random).TotalSeconds;
        Assert.Equal((0, 150, 0), (Drawn("300", 0), Drawn("300", 0.5), Drawn("0", 0.9)));
        Assert.All(new[] { "-1", "3601", "1.5", "\"300\"", "null", "true" }, spread => Assert.Equal(30, Drawn(spread, 0.5)));
        Assert.Equal(30, MaintenanceRules.EventWait(null, 0.5).TotalSeconds);
    }

    // L-4.4-15, L-4.4-16, L-4.4-17
    [Fact]
    public async Task ItWaitsThenAsksTheHandshakeOnce()
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;
        var first = await bench.AppAsync();
        bench.Maintenance.Plan(new() { Text = "A larger disk." });
        var refusal = await RefusedAsync(() => client.AppsPageAsync());
        Assert.Equal("A larger disk.", refusal.Detail);
        var after = TimeSpan.FromSeconds(refusal.RetryAfter!.Value);
        Assert.Equal(after, client.HandshakeDue);
        var asked = bench.Asked.Length;
        foreach (var call in new Func<Task>[] { () => client.AppsPageAsync(), () => client.SavesAsync(), () => client.RequestsAsync(), () => client.ChangesAsync() })
        {
            var again = await RefusedAsync(call);
            Assert.Equal("A larger disk.", again.Maintenance!.Text);
            Assert.True(again.RetryAfter <= refusal.RetryAfter);
        }

        Assert.Equal(asked, bench.Asked.Length);
        bench.Pass(after);
        await RefusedAsync(() => client.AppsPageAsync());
        Assert.Equal([Hello], bench.Asked[asked..]);
        bench.Maintenance.Stop();
        bench.Pass(TimeSpan.FromHours(1));
        Assert.Equal(first.Id, (await bench.AppAsync()).Id); // its token was not forgotten
        Assert.Equal([Hello, "/apps"], bench.Asked[(asked + 1)..]);
        Assert.Null(client.HandshakeDue);
        Assert.Null(client.Maintenance);
    }

    [Fact]
    public async Task AUserWhoTriesAgainIsNotKeptWaiting()
    {
        await using var bench = await Bench.StartAsync();
        bench.Maintenance.Plan(new());
        await bench.Client.HandshakeAsync();
        Assert.True(bench.Client.Maintenance!.Active);
        bench.Maintenance.Stop();
        await bench.Client.HandshakeAsync();
        await bench.AppAsync();
    }

    [Fact]
    public async Task WhatIsOpenGoesOn()
    {
        await using var bench = await Bench.StartAsync();
        bench.Maintenance.Plan(new() { Open = ["requests"] });
        await bench.Client.HandshakeAsync();
        await bench.Client.RequestsAsync();
        await RefusedAsync(() => bench.Client.AppsPageAsync());
    }

    [Fact]
    public async Task APlannedOneStopsNothing()
    {
        await using var bench = await Bench.StartAsync();
        bench.Maintenance.Plan(new() { Start = bench.Now.AddSeconds(100), Text = "Tonight." });
        await bench.Client.HandshakeAsync();
        Assert.Equal((false, "Tonight."), (bench.Client.Maintenance!.Active, bench.Client.Maintenance.Text));
        await bench.AppAsync();
        Assert.Null(bench.Client.HandshakeDue);
    }

    [Fact]
    public async Task AnotherTokenIsToldWhatIsItsOwn()
    {
        await using var bench = await Bench.StartAsync();
        bench.Maintenance.Plan(new());
        await bench.Client.HandshakeAsync();
        bench.Client.SetToken(Owner);
        await bench.AppAsync();
    }

    [Fact]
    public async Task OneOfTheAccountsKeepsTheToken()
    {
        await using var bench = await Bench.StartAsync();
        bench.Maintenance.Plan(new() { Accounts = false });
        await RefusedAsync(() => bench.Client.HandshakeAsync());
        bench.Maintenance.Stop();
        bench.Pass(TimeSpan.FromHours(1));
        await bench.AppAsync();
    }

    [Fact]
    public async Task CallsThatWaitShareOneHandshake()
    {
        await using var bench = await Bench.StartAsync();
        bench.Maintenance.Plan(new());
        await bench.Client.HandshakeAsync();
        bench.Maintenance.Stop();
        bench.Pass(TimeSpan.FromHours(1));
        var asked = bench.Count(Hello);
        await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => bench.AppAsync()));
        Assert.Equal(asked + 1, bench.Count(Hello));
    }

    // L-18.2-4
    [Fact]
    public async Task ItsEventHasTheHandshakeReadAgain()
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;
        var since = (await client.ChangesAsync()).Since;
        bench.Maintenance.Plan(new() { Spread = TimeSpan.FromMinutes(10) });
        bench.Maintenance.Stop();
        await client.HandshakeAsync();
        var (events, _) = await client.PollEventsAsync(since, 0);
        Assert.Equal(["maintenance", "maintenance"], events.Select(e => e.Event));
        var due = client.HandshakeDue;
        Assert.NotNull(due);
        Assert.InRange(due.Value, TimeSpan.Zero, TimeSpan.FromMinutes(10));
        bench.Pass(due.Value);
        var asked = bench.Count(Hello);
        await bench.AppAsync();
        await bench.AppAsync();
        Assert.Equal(asked + 1, bench.Count(Hello));
    }

    [Fact]
    public async Task AStreamWaitsForItsEnd()
    {
        await using var bench = await Bench.StartAsync();
        await bench.Client.HandshakeAsync();
        bench.Maintenance.Plan(new() { Open = [] });
        var waits = new List<TimeSpan>();
        using (var stream = bench.Client.Events(new EventsOptions
        {
            Sleep = async (time, ct) =>
            {
                waits.Add(time);
                Assert.True(waits.Count > 3 || time.TotalSeconds >= bench.Client.Maintenance!.Retry);
                await bench.SleepAsync(time, ct);
                if (waits.Count == 3)
                {
                    bench.Maintenance.Stop();
                    bench.Before = http => http.Response.StatusCode = 502; // it comes back in two times
                }
                else if (waits.Count == 4)
                {
                    bench.Before = null;
                }
            },
        }))
        {
            await foreach (var item in stream.ReadAsync(TestContext.Current.CancellationToken))
            {
                Assert.Equal("ready", item.Event);
                break;
            }
        }

        Assert.Equal((4, 2), (waits.Count, bench.Count("/events"))); // the handshake says it, meanwhile

        bench.Maintenance.Plan(new() { Open = [] });
        await bench.Client.HandshakeAsync();
        using var once = bench.Client.Events(new EventsOptions { Reconnect = false }); // an application may wait by itself
        await RefusedAsync(async () =>
        {
            await foreach (var _ in once.ReadAsync(TestContext.Current.CancellationToken))
            {
            }
        });
    }

    [Fact]
    public async Task APairingGoesOnAfterIt()
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.ClientOf(null);
        var pairing = await client.PairAsync("Oren's console", ["library"]);
        bench.Maintenance.Plan(new() { Open = [], End = bench.Now.AddSeconds(90) });
        var waits = new List<double>();
        await Assert.ThrowsAsync<TimeoutException>(() => client.WaitForPairingAsync(pairing, wait: (time, _) =>
        {
            waits.Add(time.TotalSeconds);
            bench.Pass(time);
            return waits.Count == 3 ? throw new TimeoutException("the test stops it") : Task.CompletedTask;
        }));
        Assert.True(waits[0] > 90 && waits[1] < 60, string.Join(' ', waits));
    }

    [Fact]
    public async Task SigningOutLooksAgainFirst()
    {
        await using var bench = await Bench.StartAsync();
        bench.Maintenance.Plan(new());
        await bench.Client.HandshakeAsync();
        bench.Maintenance.Stop();
        Assert.True(await bench.Client.SignOutAsync());
        var other = bench.ClientOf(Owner);
        bench.Maintenance.Plan(new() { Admin = false });
        await other.HandshakeAsync();
        Assert.False(await other.SignOutAsync());
    }

    /// <summary>The ways of a client to read a file that has no index: alone, then with the sources of a grant.</summary>
    private static Task GetAsync(Bench bench, App app, MemorySink sink, bool via, CancellationToken cancellationToken = default) =>
        via ? bench.Client.DownloadAppViaAsync(app, sink, new Sources(), cancellationToken) : bench.Client.DownloadAppAsync(app, sink, cancellationToken);

    /// <summary>Where a file goes, of which an earlier call left some.</summary>
    private static MemorySink Stopped()
    {
        var sink = new MemorySink();
        sink.Preload(File.AsSpan(0, Left));
        return sink;
    }

    private static void Got(MemorySink sink)
    {
        Assert.True(sink.Committed);
        Assert.Equal(File, sink.Bytes);
    }

    // L-4.4-18: it goes on where it stopped, hours later, whatever the patience says.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFileGoesOnWhereItStopped(bool via)
    {
        var said = new List<string?>();
        await using var bench = await Bench.StartAsync(new ClientOptions
        {
            Patience = TimeSpan.FromSeconds(10),
            OnMaintenance = (maintenance, _) =>
            {
                said.Add(maintenance.Text);
                return Task.FromResult(true);
            },
        });
        var (app, sink) = (await bench.AppAsync(), Stopped());
        bench.Maintenance.Plan(new() { End = bench.Now.AddHours(5), Text = "A larger disk." });
        bench.Before = http =>
        {
            if (bench.Slept > TimeSpan.FromHours(1) && bench.Slept < TimeSpan.FromHours(3))
            {
                http.Abort(); // nobody answers
            }
        };
        await GetAsync(bench, app, sink, via);
        Got(sink);
        Assert.True(bench.Slept >= TimeSpan.FromHours(5));
        Assert.NotEmpty(said);
        Assert.All(said, text => Assert.Equal("A larger disk.", text));
        var heard = bench.Heard.Where(w => w > TimeSpan.Zero).ToList();
        Assert.True(heard.Count >= 5 * 3600 && heard.Max() >= TimeSpan.FromMinutes(1), $"{heard.Count}"); // it hears the time left
        Assert.NotEmpty(bench.Ranges);
        Assert.All(bench.Ranges, r => Assert.StartsWith("bytes=100000-", r, StringComparison.Ordinal));
        Assert.Equal(1, bench.Count("/apps"));
        Assert.InRange(bench.Asked.Length, 1, 79);
    }

    // L-4.4-18
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WithoutWaitingWhatThereIsIsKept(bool via)
    {
        await using var bench = await Bench.StartAsync();
        var (app, sink) = (await bench.AppAsync(), Stopped());
        bench.Maintenance.Plan(new());
        for (var i = 0; i < 3; i++)
        {
            await RefusedAsync(() => GetAsync(bench, app, sink, via));
        }

        Assert.Equal((Left, 1), (sink.Bytes.Length, bench.Count("/files/", "/grants/")));
        bench.Maintenance.Stop();
        bench.Pass(TimeSpan.FromHours(1));
        await GetAsync(bench, app, sink, via);
        Got(sink);
        Assert.StartsWith("bytes=100000-", bench.Ranges[^1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnApplicationThatSaysNoIsTold()
    {
        await using var bench = await Bench.StartAsync(new ClientOptions { OnMaintenance = (_, _) => Task.FromResult(false) });
        var app = await bench.AppAsync();
        bench.Maintenance.Plan(new());
        await RefusedAsync(() => GetAsync(bench, app, new MemorySink(), via: true));
        Assert.Equal(TimeSpan.Zero, bench.Slept);
    }

    [Fact]
    public async Task AWaitIsCancelled()
    {
        using var stop = new CancellationTokenSource();
        await using var bench = await Bench.StartAsync(new ClientOptions
        {
            OnMaintenance = async (_, _) =>
            {
                await stop.CancelAsync();
                return true;
            },
        });
        var app = await bench.AppAsync();
        bench.Maintenance.Plan(new());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => GetAsync(bench, app, Stopped(), via: true, stop.Token));
    }

    // § 22.5: a file read by chunks waits too, and gives no byte twice.
    [Fact]
    public async Task AFileReadByChunksWaits()
    {
        await using var bench = await Bench.StartAsync(new ClientOptions { OnMaintenance = Wait }, chunks: true);
        var app = await bench.AppAsync();
        bench.ClosesAtTheFirstBytes(TimeSpan.FromHours(2));
        var got = new List<byte>();
        await foreach (var chunk in bench.Client.ReadCheckedAsync(app.File, [], app.Chunks, new Expected(app.Sha256, app.Size)))
        {
            got.AddRange(chunk.Span);
        }

        Assert.Equal(File, got);
        Assert.True(bench.Slept >= TimeSpan.FromHours(2));
    }

    /// <summary>A version of the file that lacks its chunks 4 to 7.</summary>
    private static byte[] Older()
    {
        byte[] older = [.. File];
        for (var at = 4; at < 8; at++)
        {
            older[at * Piece] ^= 1;
        }

        return older;
    }

    [Fact]
    public async Task ADifferentialUpdateWaits()
    {
        await using var bench = await Bench.StartAsync(new ClientOptions { OnMaintenance = Wait }, chunks: true);
        var (app, sink) = (await bench.AppAsync(), new MemorySink());
        bench.ClosesAtTheFirstBytes(TimeSpan.FromHours(2));
        var report = await bench.Client.DownloadAppWithSeedsAsync(app, sink, [Older()]);
        Got(sink);
        Assert.Equal(4L * Piece, report!.Read);
        Assert.True(bench.Slept >= TimeSpan.FromHours(2));
    }

    /// <summary>One that does not wait keeps what is there, and does not read the whole file; the next call goes on from it.</summary>
    [Fact]
    public async Task ADifferentialUpdateThatDoesNotWaitIsKept()
    {
        await using var bench = await Bench.StartAsync(chunks: true);
        var (app, sink) = (await bench.AppAsync(), new MemorySink());
        bench.ClosesAtTheFirstBytes(TimeSpan.FromHours(2));
        await RefusedAsync(() => bench.Client.DownloadAppWithSeedsAsync(app, sink, [Older()]));
        var kept = sink.Bytes;
        Assert.NotEmpty(kept);
        Assert.Equal(File[..kept.Length], kept);
        Assert.Equal(1, bench.Count("/files/"));
        bench.Maintenance.Stop();
        await bench.Client.HandshakeAsync();
        var report = await bench.Client.DownloadAppWithSeedsAsync(app, sink, [Older()]);
        Got(sink);
        Assert.Equal(4L * Piece, report!.Read);
    }

    /// <summary>A mirror's 503 is not the server's.</summary>
    [Fact]
    public async Task OneOfAMirrorIsNotTheServers()
    {
        await using var bench = await Bench.StartAsync();
        var app = await bench.AppAsync();
        var asked = 0;
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0));
        await using var mirror = builder.Build();
        mirror.Run(async http =>
        {
            Interlocked.Increment(ref asked);
            http.Response.StatusCode = 503;
            http.Response.Headers.RetryAfter = "600";
            http.Response.ContentType = "application/problem+json";
            await http.Response.WriteAsync(Say.Problem(503, "maintenance"));
        });
        await mirror.StartAsync(TestContext.Current.CancellationToken);
        using var transport = new HttpTransport();
        var sink = new MemorySink();
        await bench.Client.DownloadViaAsync(
            app.File, [new Mirror { Url = mirror.Urls.First() + "/game.nsp" }], new Expected(app.Sha256, app.Size), sink, new Sources { MirrorTransport = transport });
        Got(sink);
        Assert.True(asked > 0);
        Assert.Null(bench.Client.Maintenance);
    }
}
