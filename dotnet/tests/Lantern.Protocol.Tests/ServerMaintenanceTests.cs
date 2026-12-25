// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>A server's maintenance (SPEC.md § 4.4): what it says, closes and lets end.</summary>
public sealed class ServerMaintenanceTests
{
    private const string Reader = "et_reader-0123456789";
    private const string Owner = "et_owner-0123456789";
    private const string Unknown = "et_unknown-0123456789";
    private const string Hello = LanternServer.WellKnown;

    private static readonly string[] TwoWords = ["active", "retry"];

    /// <summary>What a server answered.</summary>
    private sealed record Answer(int Status, Headers Headers, JsonObject? Json)
    {
        public JsonObject? Maintenance => Json?["maintenance"]?.AsObject();
    }

    /// <summary>A server with files, an owner and a reader, whose maintenance reads a clock the test moves.</summary>
    private sealed class Rig : IDisposable
    {
        private long _now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        private Rig(MemoryAccounts accounts, MemoryTokens tokens) => Server = new LanternServer(DemoLibrary.Create(), Served.Options() with
        {
            Motd = null,
            About = DemoAbout.About,
            Auth = new ServerAuth(accounts, tokens) { BearerOnly = true, Admin = accounts },
            Saves = new SaveOptions(new MemorySaves()),
            Requests = new MemoryRequests(),
            Events = new EventOptions(),
            Peers = new PeersOptions(),
            Maintenance = new ServerMaintenance(() => Now),
        });

        public LanternServer Server { get; }

        public ServerMaintenance Maintenance => Server.Maintenance;

        public DateTimeOffset Now => DateTimeOffset.FromUnixTimeSeconds(Interlocked.Read(ref _now));

        public static async Task<Rig> StartAsync()
        {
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

            return new Rig(accounts, tokens);
        }

        public void Pass(int seconds) => Interlocked.Add(ref _now, seconds);

        public static ServerRequest Request(string method, string path, string? token, params (string Name, string Value)[] more)
        {
            var full = path.StartsWith("/.", StringComparison.Ordinal) || path.StartsWith("/api/", StringComparison.Ordinal) ? path : DemoLibrary.Base + "/v1" + path;
            var cut = full.Split('?');
            var headers = new Headers().Set("Host", "127.0.0.1");
            if (token is not null)
            {
                headers.Set("Authorization", "Bearer " + token);
            }

            foreach (var (name, value) in more)
            {
                headers.Set(name, value);
            }

            return new ServerRequest(method, cut[0]) { Query = cut.Length > 1 ? cut[1] : string.Empty, Headers = headers, Remote = "127.0.0.1" };
        }

        public Task<ServerReply> HandleAsync(string method, string path, string? token, params (string Name, string Value)[] more) =>
            Server.HandleAsync(Request(method, path, token, more));

        public async Task<Answer> AskAsync(string path, string? token, params (string Name, string Value)[] more) =>
            await ReadAsync(await HandleAsync("GET", path, token, more));

        public static async Task<Answer> ReadAsync(ServerReply reply)
        {
            var body = await reply.BytesAsync();
            var json = reply.Headers["Content-Type"]?.Contains("json", StringComparison.Ordinal) == true;
            return new Answer(reply.Status, reply.Headers, json ? JsonNode.Parse(body)!.AsObject() : null);
        }

        public async Task ExpectAsync(int status, string path, string? token, params (string Name, string Value)[] more) =>
            Assert.Equal((path, status), (path, (await AskAsync(path, token, more)).Status));

        public async Task<string> FileAsync()
        {
            var items = (await AskAsync("/apps", Owner)).Json!["items"]!.AsArray();
            return items.First(i => i!["size"]!.GetValue<long>() > 1000)!["file"]!.GetValue<string>();
        }

        public async Task<string> SinceAsync() => Uri.EscapeDataString((await AskAsync("/changes", Reader)).Json!["since"]!.GetValue<string>());

        /// <summary>The lines of a stream that say something, as they come, after <c>ready</c>.</summary>
        public async Task<ChannelReader<string>> StreamAsync()
        {
            var reply = await HandleAsync("GET", "/events", Reader);
            Assert.Equal(200, reply.Status);
            var live = Assert.IsType<LiveBody>(reply.Body);
            var lines = Channel.CreateUnbounded<string>();
            _ = Task.Run(async () =>
            {
                await foreach (var chunk in live.ReadAsync(TestContext.Current.CancellationToken))
                {
                    foreach (var line in Encoding.UTF8.GetString(chunk.Span).Split('\n').Where(l => l.StartsWith("event:", StringComparison.Ordinal) || l.StartsWith("data:", StringComparison.Ordinal)))
                    {
                        lines.Writer.TryWrite(line);
                    }
                }

                await live.DisposeAsync();
                lines.Writer.Complete();
            });
            await NextAsync(lines.Reader, "event: ready", "data: {\"schema\":1}");
            return lines.Reader;
        }

        public void Dispose()
        {
            Maintenance.Stop();
            Server.Shutdown();
        }
    }

    private static async Task NextAsync(ChannelReader<string> lines, params string[] wanted)
    {
        foreach (var line in wanted)
        {
            Assert.Equal(line, await lines.ReadAsync(TestContext.Current.CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(10)));
        }
    }

    private static ServerText Both(string english, string french) => new(new Dictionary<string, string> { ["en"] = english, ["fr"] = french });

    private static string[] Keys(JsonObject? document) => [.. document!.Select(p => p.Key).Order(StringComparer.Ordinal)];

    // L-4.4-2, L-4.4-11
    [Fact]
    public async Task TheHandshakeSaysIt()
    {
        using var rig = await Rig.StartAsync();
        var before = (await rig.AskAsync(Hello, Reader)).Json!;
        Assert.False(before.ContainsKey("maintenance"));
        rig.Maintenance.Plan(new() { Start = rig.Now.AddHours(1), End = rig.Now.AddHours(2), Text = Both("A larger disk.", "Un disque plus grand.") });
        var planned = await rig.AskAsync(Hello, Reader, ("Accept-Language", "fr"));
        Assert.Equal(["active", "end", "start", "text"], Keys(planned.Maintenance));
        Assert.False(planned.Maintenance!["active"]!.GetValue<bool>());
        Assert.Equal("Un disque plus grand.", planned.Maintenance["text"]!.GetValue<string>());
        Assert.Equal("fr", planned.Headers["Content-Language"]);
        await rig.ExpectAsync(200, "/apps", Reader);

        rig.Pass(3600);
        var during = (await rig.AskAsync(Hello, Reader)).Json!;
        var said = during["maintenance"]!;
        Assert.True(said["active"]!.GetValue<bool>());
        Assert.Equal("A larger disk.", said["text"]!.GetValue<string>());
        Assert.Equal("[\"events\"]", said["open"]!.ToJsonString());
        during.Remove("maintenance");
        Assert.True(JsonNode.DeepEquals(before, during), during.ToJsonString());

        rig.Pass(3600); // it ends by itself
        Assert.True(JsonNode.DeepEquals(before, (await rig.AskAsync(Hello, Reader)).Json));
        await rig.ExpectAsync(200, "/apps", Reader);
        Assert.Null(rig.Maintenance.Planned);
    }

    // L-4.4-3
    [Fact]
    public async Task WhatItClosesIsRefusedInTheCallersLanguage()
    {
        using var rig = await Rig.StartAsync();
        var since = await rig.SinceAsync();
        rig.Maintenance.Plan(new() { End = rig.Now.AddMinutes(20), Open = ["requests"], Text = Both("A larger disk.", "Un disque.") });
        var refused = await rig.AskAsync("/apps", Reader, ("Accept-Language", "fr-CA"));
        Assert.Equal(503, refused.Status);
        var problem = Problem.FromJson(JsonDocument.Parse(refused.Json!.ToJsonString()).RootElement);
        Assert.Equal(("maintenance", "Un disque.", "fr"), (problem.Code, problem.Detail, problem.Language));
        Assert.Equal("fr", refused.Headers["Content-Language"]);
        Assert.Equal(problem.Maintenance!.Retry!.Value.ToString(CultureInfo.InvariantCulture), refused.Headers["Retry-After"]);
        Assert.Equal(["requests"], problem.Maintenance.Open!);

        await rig.ExpectAsync(200, "/requests", Reader);
        await rig.ExpectAsync(503, "/saves", Reader);
        await rig.ExpectAsync(503, "/changes?wait=0&since=" + since, Reader);
        var pairing = await rig.HandleAsync("POST", "/pairing", null);
        Assert.Equal(503, pairing.Status);
        var about = (await rig.AskAsync(Hello, Reader)).Json!["about"]!;
        await rig.ExpectAsync(200, about["icon"]!["url"]!.GetValue<string>(), null);
        rig.Maintenance.Stop();
        await rig.ExpectAsync(200, "/apps", Reader);
    }

    // L-4.4-4
    [Fact]
    public async Task ItComesAfterTheRefusals()
    {
        using var rig = await Rig.StartAsync();
        rig.Maintenance.Plan(new());
        await rig.ExpectAsync(401, "/apps", null);
        await rig.ExpectAsync(401, "/apps", Unknown);
        await rig.ExpectAsync(403, "/admin/users", Reader);
        await rig.ExpectAsync(404, "/holograms", Reader);
        await rig.ExpectAsync(404, "/files/f_none", Reader);
    }

    // L-4.4-5
    [Fact]
    public async Task AccountsThatCannotBeReadRefuseNobody()
    {
        using var rig = await Rig.StartAsync();
        rig.Maintenance.Plan(new() { Accounts = false, Text = "The accounts are being restored." });
        foreach (var path in new[] { Hello, "/apps", "/admin/users" })
        {
            foreach (var token in new[] { Owner, Reader, Unknown })
            {
                var answer = await rig.AskAsync(path, token);
                Assert.Equal(503, answer.Status);
                Assert.Equal(TwoWords, Keys(answer.Maintenance));
            }
        }

        var anonymous = await rig.AskAsync(Hello, null);
        Assert.Equal(200, anonymous.Status);
        Assert.Equal(TwoWords, Keys(anonymous.Maintenance));
        rig.Maintenance.Stop();
        await rig.ExpectAsync(401, "/apps", Unknown);
    }

    // L-4.4-6
    [Fact]
    public async Task ItsWordsAreForTheServersPeople()
    {
        using var rig = await Rig.StartAsync();
        rig.Maintenance.Plan(new() { Start = rig.Now.AddMinutes(1), Text = "Tonight." });
        Assert.Null((await rig.AskAsync(Hello, null)).Maintenance);
        rig.Pass(60);
        Assert.Equal(TwoWords, Keys((await rig.AskAsync(Hello, null)).Maintenance));
        Assert.Equal("Tonight.", (await rig.AskAsync(Hello, Reader)).Maintenance!["text"]!.GetValue<string>());
    }

    // L-4.4-7
    [Fact]
    public async Task ItsEndIsStillToCome()
    {
        using var rig = await Rig.StartAsync();
        Assert.Throws<ArgumentException>(() => rig.Maintenance.Plan(new() { Start = rig.Now, End = rig.Now }));
        rig.Maintenance.Plan(new() { Longest = TimeSpan.FromSeconds(100) });
        Assert.False((await rig.AskAsync(Hello, Reader)).Maintenance!.ContainsKey("end"));
        rig.Pass(100);
        Assert.Null((await rig.AskAsync(Hello, Reader)).Maintenance);

        // Kept, and over before the server was back
        rig.Maintenance.Plan(new() { Start = rig.Now.AddSeconds(-100), End = rig.Now.AddSeconds(-1) });
        Assert.Null(rig.Maintenance.Planned);
    }

    [Fact]
    public void WhatAnOwnerMayNotPlan()
    {
        var maintenance = new ServerMaintenance();
        PlannedMaintenance[] wrong =
        [
            new() { Spread = TimeSpan.FromSeconds(59) }, new() { Spread = TimeSpan.FromSeconds(3601) }, new() { Spread = TimeSpan.FromSeconds(61.5) },
            new() { Longest = TimeSpan.Zero }, new() { Longest = TimeSpan.MaxValue }, new() { Grace = TimeSpan.FromSeconds(-1) },
            new() { Open = ["holograms"] }, new() { Text = new string('x', 513) }, new() { Text = Both(" ", "Un disque.") }, new() { Text = "a\u001b[2J" },
        ];
        Assert.All(wrong, plan => Assert.Throws<ArgumentException>(() => maintenance.Plan(plan)));
        Assert.Null(maintenance.Planned);
    }

    // L-4.4-8, L-4.4-9
    [Theory]
    [InlineData(0, 60)]
    [InlineData(7200, 60)]
    [InlineData(7200, 3600)]
    [InlineData(30, 60)]
    [InlineData(30, 900)]
    [InlineData(899, 3600)]
    public async Task ItsRetryIsDrawn(int left, int spread)
    {
        using var rig = await Rig.StartAsync();
        rig.Maintenance.Plan(new() { Spread = TimeSpan.FromSeconds(spread), End = left > 0 ? rig.Now.AddSeconds(left) : null });
        var drawn = new List<int>();
        for (var i = 0; i < 400; i++)
        {
            drawn.Add((await rig.AskAsync(Hello, null)).Maintenance!["retry"]!.GetValue<int>());
        }

        Assert.InRange(drawn.Min(), left is > 0 and <= 900 ? left + 1 : 1, 3600);
        Assert.InRange(drawn.Max(), 1, 3600);
        Assert.True(drawn.Max() - drawn.Min() > 0.7 * Math.Min(spread, 3600 - left), $"{drawn.Min()} to {drawn.Max()}");
    }

    // L-4.4-10
    [Fact]
    public async Task AFileBegunGoesOnForAWhile()
    {
        using var rig = await Rig.StartAsync();
        var file = await rig.FileAsync();
        await rig.ExpectAsync(206, file, Reader, ("Range", "bytes=0-99"));
        rig.Maintenance.Plan(new() { Start = rig.Now.AddMinutes(5), Grace = TimeSpan.FromMinutes(10) });
        rig.Pass(300);
        await rig.ExpectAsync(206, file, Reader, ("Range", "bytes=100-199"));
        Assert.Equal(200, (await rig.HandleAsync("HEAD", file, Reader)).Status);
        rig.Pass(599);
        await rig.ExpectAsync(206, file, Reader, ("Range", "bytes=200-299"));
        await rig.ExpectAsync(416, file, Reader, ("Range", "bytes=99999999-"));
        rig.Pass(1);
        await rig.ExpectAsync(503, file, Reader, ("Range", "bytes=300-399"));
    }

    // L-4.4-10
    [Fact]
    public async Task WhoHadNotBegunAFileWaits()
    {
        using var rig = await Rig.StartAsync();
        var file = await rig.FileAsync();
        await rig.HandleAsync("HEAD", file, Reader); // no byte of it
        var plan = new PlannedMaintenance { Admin = false };
        rig.Maintenance.Plan(plan);
        await rig.ExpectAsync(503, file, Reader);
        rig.Maintenance.Stop();
        await rig.ExpectAsync(200, file, Owner);
        rig.Pass(700); // and long since over
        rig.Maintenance.Plan(plan);
        await rig.ExpectAsync(503, file, Owner);
        rig.Maintenance.Stop();
        await rig.ExpectAsync(200, file, Owner);
        rig.Maintenance.Plan(plan with { Grace = TimeSpan.Zero });
        await rig.ExpectAsync(503, file, Owner);
    }

    // L-4.4-12
    [Fact]
    public async Task TheOwnerLooksBeforeTheOthers()
    {
        using var rig = await Rig.StartAsync();
        rig.Maintenance.Plan(new() { Open = [] });
        await rig.ExpectAsync(200, "/apps", Owner);
        await rig.ExpectAsync(200, "/admin/users", Owner);
        var hello = await rig.AskAsync(Hello, Owner);
        var offered = hello.Json!["features"]!.AsObject().Where(f => f.Value!.GetValue<int>() > 0).Select(f => f.Key).Order(StringComparer.Ordinal);
        Assert.Equal(offered, hello.Maintenance!["open"]!.AsArray().Select(f => f!.GetValue<string>()).Order(StringComparer.Ordinal));
        rig.Maintenance.Plan(new() { Open = [], Admin = false });
        await rig.ExpectAsync(503, "/apps", Owner);
    }

    // L-4.4-11
    [Fact]
    public void ARestartChangesNothing()
    {
        var now = DateTimeOffset.UtcNow;
        var first = new ServerMaintenance(() => now);
        first.Plan(new()
        {
            Text = Both("A disk.", "Un disque."),
            Open = [],
            Grace = TimeSpan.Zero,
            Longest = TimeSpan.FromSeconds(1000),
            Spread = TimeSpan.FromMinutes(15),
            Admin = false,
            Accounts = false,
        });
        var kept = first.Planned!.ToJson().ToJsonString();
        now += TimeSpan.FromSeconds(400);
        var again = new ServerMaintenance(() => now);
        again.Plan(PlannedMaintenance.FromJson(JsonDocument.Parse(kept).RootElement));
        Assert.Equal(kept, again.Planned!.ToJson().ToJsonString());
        Assert.True(first.Active && again.Active);
        now += TimeSpan.FromSeconds(600);
        Assert.False(first.Active || again.Active);

        Assert.Equal(new PlannedMaintenance().ToJson().ToJsonString(), PlannedMaintenance.FromJson(JsonDocument.Parse("{\"later\":1}").RootElement).ToJson().ToJsonString());
        foreach (var wrong in new[] { "[]", "{\"start\":\"soon\"}", "{\"start\":1}", "{\"open\":\"events\"}", "{\"grace\":1e300}", "{\"admin\":1}", "{\"text\":{}}" })
        {
            Assert.Throws<DocumentException>(() => PlannedMaintenance.FromJson(JsonDocument.Parse(wrong).RootElement));
        }
    }

    // L-4.4-13
    [Fact]
    public async Task ItIsToldOnceBeforeAnyAnswer()
    {
        using var rig = await Rig.StartAsync();
        var heard = new List<(bool, double)>();
        rig.Maintenance.Listen((active, spread) =>
        {
            lock (heard)
            {
                heard.Add((active, spread.TotalMinutes));
            }
        });
        void Expect(params (bool, double)[] wanted)
        {
            lock (heard)
            {
                Assert.Equal(wanted, heard);
                heard.Clear();
            }
        }

        var plan = new PlannedMaintenance { Start = rig.Now.AddSeconds(100), End = rig.Now.AddSeconds(200), Spread = TimeSpan.FromMinutes(5) };
        rig.Maintenance.Plan(plan);
        plan = plan with { End = rig.Now.AddSeconds(250) };
        rig.Maintenance.Plan(plan);
        rig.Maintenance.Plan(plan); // the same
        await rig.AskAsync("/apps", Reader);
        Expect((false, 5), (false, 5));
        rig.Pass(100);
        await rig.AskAsync(Hello, Reader);
        Expect((true, 5));
        rig.Pass(150);
        await rig.AskAsync("/apps", Reader);
        Expect((false, 5));
        rig.Maintenance.Plan(new() { Start = rig.Now.AddSeconds(100) });
        rig.Maintenance.Stop();
        rig.Maintenance.Stop();
        Expect((false, 1), (false, 1));
    }

    [Fact]
    public async Task ItBeginsAndEndsWithNobodyAsking()
    {
        var maintenance = new ServerMaintenance();
        maintenance.Listen((_, _) => throw new InvalidOperationException("one that fails keeps nothing from the others"));
        var told = Channel.CreateUnbounded<(bool Active, DateTimeOffset At)>();
        maintenance.Listen((active, _) => told.Writer.TryWrite((active, DateTimeOffset.UtcNow)));
        var start = DateTimeOffset.UtcNow.AddMilliseconds(300);
        var end = start.AddSeconds(2); // long enough that a slow machine does not sleep through it
        maintenance.Plan(new() { Start = start, End = end });
        foreach (var (active, at) in new[] { (false, DateTimeOffset.MinValue), (true, start), (false, end) })
        {
            var got = await told.Reader.ReadAsync(TestContext.Current.CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(active, got.Active);
            Assert.True(got.At >= at);
        }
    }

    [Fact]
    public async Task WhatComesWhileTheOthersAreToldIsToldToo()
    {
        var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var (start, end) = (now.AddMinutes(1), now.AddHours(1));
        var maintenance = new ServerMaintenance(() => now);
        var told = Channel.CreateUnbounded<bool>();
        maintenance.Listen((active, _) =>
        {
            now = active ? end : start; // it begins, then ends, before the next look
            told.Writer.TryWrite(active);
        });
        maintenance.Plan(new() { Start = start, End = end });
        foreach (var active in new[] { false, true, false })
        {
            Assert.Equal(active, await told.Reader.ReadAsync(TestContext.Current.CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(10)));
        }
    }

    /// <summary>It goes on when the events are open, and outlives accounts that cannot be read.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AStreamGoesOn(bool accounts)
    {
        using var rig = await Rig.StartAsync();
        var lines = await rig.StreamAsync();
        rig.Maintenance.Plan(new() { Accounts = accounts });
        await NextAsync(lines, "event: maintenance", "data: {\"schema\":1,\"active\":true,\"spread\":60}");
        rig.Maintenance.Stop();
        await NextAsync(lines, "event: maintenance", "data: {\"schema\":1,\"active\":false,\"spread\":60}");
    }

    [Fact]
    public async Task AStreamThatIsClosedSaysWhyFirst()
    {
        using var rig = await Rig.StartAsync();
        var lines = await rig.StreamAsync();
        rig.Maintenance.Plan(new() { Open = [] });
        await NextAsync(lines, "event: maintenance", "data: {\"schema\":1,\"active\":true,\"spread\":60}");
        Assert.False(await lines.WaitToReadAsync(TestContext.Current.CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(10)));
        await rig.ExpectAsync(503, "/events", Reader);
    }

    [Fact]
    public async Task ALongPollHearsIt()
    {
        using var rig = await Rig.StartAsync();
        var poll = rig.AskAsync("/changes?wait=30&since=" + await rig.SinceAsync(), Reader);
        await Task.Delay(50, TestContext.Current.CancellationToken);
        rig.Maintenance.Plan(new());
        var events = (await poll.WaitAsync(TimeSpan.FromSeconds(10))).Json!["events"]!.AsArray();
        Assert.Equal("maintenance", Assert.Single(events)!["event"]!.GetValue<string>());
    }

    [Fact]
    public async Task AnApplicationClosesItsOwnRoutes()
    {
        using var rig = await Rig.StartAsync();
        var ours = Rig.Request("GET", "/ours", Reader);
        Assert.Null(await rig.Server.CheckOpenAsync(ours, "library", "f_ours", 10));
        rig.Maintenance.Plan(new());
        Assert.Null(await rig.Server.CheckOpenAsync(ours, "library", "f_ours", 10));
        Assert.Null(await rig.Server.CheckOpenAsync(ours, "events"));
        foreach (var file in new[] { "f_other", null })
        {
            var refused = await Rig.ReadAsync((await rig.Server.CheckOpenAsync(ours, "library", file, 10))!);
            Assert.Equal(503, refused.Status);
            Assert.NotNull(refused.Maintenance);
        }

        Assert.Equal(401, (await rig.Server.CheckOpenAsync(Rig.Request("GET", "/ours", Unknown), "library"))!.Status);
    }

    /// <summary>The same in ASP.NET Core, in front of an endpoint of the application's.</summary>
    [Fact]
    public async Task AnEndpointOfTheApplicationIsClosed()
    {
        LanternServer? server = null;
        await using var served = await Served.StartAsync(before: async (context, next) =>
        {
            if (context.Request.Path != "/ours")
            {
                await next(context);
            }
            else if (await LanternEndpoints.CheckOpenAsync(server!, context, "library"))
            {
                context.Response.StatusCode = 204;
            }
        });
        server = served.Server;
        using var http = new HttpClient();
        using var open = await http.GetAsync(new Uri(served.Url + "ours"), TestContext.Current.CancellationToken);
        Assert.Equal(204, (int)open.StatusCode);
        server.Maintenance.Plan(new());
        using var closed = await http.GetAsync(new Uri(served.Url + "ours"), TestContext.Current.CancellationToken);
        Assert.Equal(503, (int)closed.StatusCode);
        Assert.Contains("\"maintenance\"", await closed.Content.ReadAsStringAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
        server.Maintenance.Stop();
    }

    /// <summary>The event is one of the hub's, with its id: a client that comes back after it reads it.</summary>
    [Fact]
    public void ItsEventIsKept()
    {
        var store = new MemoryEvents();
        var server = new LanternServer(DemoLibrary.Create(), Served.Options() with { Events = new EventOptions { Store = store } });
        server.Maintenance.Plan(new());
        server.Maintenance.Stop();
        var kept = store.After(0);
        Assert.Equal([("maintenance", true), ("maintenance", false)], kept.Select(e => (e.Event, e.Data["active"]!.GetValue<bool>())));
        Assert.All(kept, e => Assert.NotEmpty(e.Id));
    }
}
