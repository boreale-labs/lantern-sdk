// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>A server whose files wait (SPEC.md § 25): what it asks of the application's line, and what it says of it.</summary>
public sealed class ServerQueueTests
{
    private const string Reader = "et_reader-0123456789";
    private const string Owner = "et_owner-0123456789";

    private static readonly (string, string) Yes = (QueueRules.Header, "?1");

    private sealed record Answer(int Status, Headers Headers, JsonObject? Json)
    {
        public JsonNode? this[string name] => Json?["queue"] is JsonObject queue ? queue[name] : Json?[name];

        public string? Code => (string?)Json?["code"];
    }

    /// <summary>A server whose line has one turn, which somebody else holds, and two passes.</summary>
    private sealed class Rig : IDisposable
    {
        private Rig(ServerAuth auth)
        {
            Server = new LanternServer(DemoLibrary.Create(), Served.Options() with
            {
                Auth = auth,
                Events = new EventOptions(),
                Queue = Line,
                Pace = (_, _) => Task.FromResult(Pace),
                OnError = (_, error) => Failures.Add(error),
            });
            Line.Tell = Server.TurnCame;
            Line.Take();
        }

        public LanternServer Server { get; }

        public DemoLine Line { get; } = new(1, 2);

        public Pace? Pace { get; set; }

        public List<Exception> Failures { get; } = [];

        public App App { get; private set; } = null!;

        public static async Task<Rig> StartAsync(bool open = false)
        {
            var (accounts, tokens) = (new MemoryAccounts(), new MemoryTokens());
            foreach (var (name, token) in new[] { ("mira", Owner), ("noor", Reader) })
            {
                accounts.Insert(new AccountInfo(name, ["library"]));
                await tokens.InsertAsync(TokenStore.Hash(token), new TokenRecord
                {
                    Id = "d_" + name,
                    Account = name,
                    Device = "Console",
                    Scopes = ["library"],
                    Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                });
            }

            var rig = new Rig(new ServerAuth(accounts, tokens) { BearerOnly = true, Public = open });
            var apps = (await rig.GetAsync("/apps", Reader)).Json!["items"]!.AsArray();
            var app = apps.First(a => (long)a!["size"]! > 1000)!;
            rig.App = App.FromJson(System.Text.Json.JsonDocument.Parse(app.ToJsonString()).RootElement);
            return rig;
        }

        public ServerRequest Request(string method, string path, string? token, params (string Name, string Value)[] more)
        {
            var full = path == "file" ? App.File : path.StartsWith("/.", StringComparison.Ordinal) ? path : DemoLibrary.Base + "/v1" + path;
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

            return new ServerRequest(method, cut[0]) { Query = cut.Length > 1 ? cut[1] : string.Empty, Headers = headers, Remote = "192.0.2.7" };
        }

        public async Task<Answer> AskAsync(string method, string path, string? token, params (string Name, string Value)[] more)
        {
            var reply = await Server.HandleAsync(Request(method, path, token, more));
            var body = await reply.BytesAsync();
            var json = body.Length > 0 && reply.Headers["Content-Type"]?.Contains("json", StringComparison.Ordinal) == true;
            return new Answer(reply.Status, reply.Headers, json ? JsonNode.Parse(body)!.AsObject() : null);
        }

        public Task<Answer> GetAsync(string path, string? token) => AskAsync("GET", path, token);

        /// <summary>The file, for a client that can wait.</summary>
        public Task<Answer> WaitsAsync(string? token) => AskAsync("GET", "file", token, Yes);

        public async Task<long> OffersAsync() => (long)(await GetAsync(LanternServer.WellKnown, Reader)).Json!["features"]!["queue"]!;

        public void Dispose() => Server.Shutdown();
    }

    // L-25.1-2, L-25.3-1
    [Fact]
    public async Task WhoWaitsIsToldItsPlace()
    {
        using var rig = await Rig.StartAsync();
        Assert.Equal(1, await rig.OffersAsync());
        var said = await rig.WaitsAsync(Reader);
        Assert.Equal((503, "queued"), (said.Status, said.Code));
        Assert.Equal("""{"state":"waiting","position":1,"retry":10,"keep":900,"passes":2}""", said.Json!["queue"]!.ToJsonString());
        Assert.Equal(("10", "busy", "no-store"), (said.Headers["Retry-After"], said.Headers["Lantern-Pace"], said.Headers["Cache-Control"]));
        Assert.Equal(2, (long)(await rig.WaitsAsync(Owner))["position"]!);
        Assert.Equal(1, (long)(await rig.WaitsAsync(Reader))["position"]!);
        rig.Line.Free();
        Assert.Equal(200, (await rig.WaitsAsync(Reader)).Status);
        Assert.Equal(503, (await rig.WaitsAsync(Owner)).Status);
    }

    // L-25.1-1, L-25.1-4
    [Fact]
    public async Task OnlyTheBytesOfAFileWait()
    {
        using var rig = await Rig.StartAsync();
        Assert.Equal(200, (await rig.AskAsync("GET", "/apps", Reader, Yes)).Status);
        Assert.Equal(200, (await rig.AskAsync("HEAD", "file", Reader, Yes)).Status);
        Assert.Equal(404, (await rig.AskAsync("GET", "/files/f_none", Reader, Yes)).Status);
        Assert.Equal(401, (await rig.AskAsync("GET", "file", null, Yes)).Status);
        Assert.Equal(416, (await rig.AskAsync("GET", "file", Reader, Yes, ("Range", "bytes=900000000-"))).Status);
        rig.Server.Maintenance.Plan(new());
        Assert.Equal("maintenance", (await rig.WaitsAsync(Reader)).Code);
        rig.Server.Maintenance.Stop();
        Assert.Empty(rig.Line.Asked);
        Assert.Equal(0, rig.Line.Places);
    }

    // L-25.1-3, L-25.1-5
    [Fact]
    public async Task AClientThatCannotWaitGetsItsBytes()
    {
        using var rig = await Rig.StartAsync();
        var range = ("Range", "bytes=0-99");
        foreach (var headers in new (string, string)[][] { [range], [range, (QueueRules.Header, "?0")] })
        {
            var said = await rig.AskAsync("GET", "file", Reader, headers);
            Assert.Equal((206, "busy"), (said.Status, said.Headers["Lantern-Pace"]));
        }

        Assert.Equal(new LineFile(rig.App.Sha256, rig.App.Size, 100, false), rig.Line.Asked[^1].File);
        Assert.Equal(1, rig.Line.Places); // it took its place
        rig.Pace = new Pace("limited", "account", 60);
        Assert.StartsWith("limited", (await rig.GetAsync("file", Reader)).Headers["Lantern-Pace"], StringComparison.Ordinal);
        rig.Pace = null;
        rig.Line.Free();
        Assert.Null((await rig.GetAsync("file", Reader)).Headers["Lantern-Pace"]);
    }

    /// <summary>A line that places as the test says.</summary>
    private sealed class Fake : IFileLine
    {
        public Func<QueuePlace?> Says { get; set; } = () => null;

        public List<LineCaller> Seen { get; } = [];

        public Task<QueuePlace?> PlaceAsync(LineCaller caller, LineFile file, CancellationToken cancellationToken) => Task.FromResult(Says());

        public Task<QueuePlace> LookAsync(LineCaller caller, CancellationToken cancellationToken)
        {
            Seen.Add(caller);
            return Task.FromResult(new QueuePlace { State = "free" });
        }

        public Task LeaveAsync(LineCaller caller, CancellationToken cancellationToken) => throw new IOException("the line is lost");

        public Task<QueuePlace?> UsePassAsync(LineCaller caller, CancellationToken cancellationToken) =>
            Task.FromResult<QueuePlace?>(new QueuePlace { State = "elsewhere" });
    }

    [Fact]
    public async Task WhoTheLineKnowsACallerBy()
    {
        using var rig = await Rig.StartAsync(open: true);
        var fake = new Fake();
        rig.Server.Queue = fake;
        foreach (var token in new[] { Reader, Owner, null, null })
        {
            Assert.Equal(200, (await rig.GetAsync("/queue", token)).Status);
        }

        Assert.Equal(["noor", "mira", null, null], fake.Seen.Select(c => c.Account));
        Assert.Equal(["d:d_noor", "d:d_mira"], fake.Seen.Take(2).Select(c => c.Key));
        Assert.Equal(fake.Seen[2], fake.Seen[3]);
        Assert.Equal("192.0.2.7", fake.Seen[2].Address);
        Assert.DoesNotContain("192.0.2", fake.Seen[2].Key, StringComparison.Ordinal);
    }

    // L-25.2-1, L-25.2-2, L-25.2-3, L-25.2-4
    [Fact]
    public async Task WhereADeviceStands()
    {
        using var rig = await Rig.StartAsync();
        var said = await rig.GetAsync("/queue", Reader);
        Assert.Equal("no-store", said.Headers["Cache-Control"]);
        Assert.Equal("""{"schema":1,"state":"full","position":1,"passes":2}""", said.Json!.ToJsonString());
        Assert.Equal(0, rig.Line.Places); // it takes none
        await rig.WaitsAsync(Reader);
        said = await rig.GetAsync("/queue", Reader);
        Assert.Equal(("waiting", 10, 900), ((string)said["state"]!, (long)said["retry"]!, (long)said["keep"]!));
        Assert.Equal(200, (await rig.AskAsync("HEAD", "/queue", Reader)).Status);
        rig.Line.Free();
        Assert.Equal("turn", (string)(await rig.GetAsync("/queue", Reader))["state"]!);
        for (var i = 0; i < 2; i++)
        {
            Assert.Equal(204, (await rig.AskAsync("DELETE", "/queue", Reader)).Status); // with or without a place
        }

        Assert.Equal("free", (string)(await rig.GetAsync("/queue", Reader))["state"]!);
        Assert.Equal(405, (await rig.AskAsync("POST", "/queue", Reader)).Status);
    }

    // L-25.4-1, L-25.4-2, L-25.4-5
    [Fact]
    public async Task APassAskedForTwiceCostsOne()
    {
        using var rig = await Rig.StartAsync();
        var none = await rig.AskAsync("PUT", "/queue/pass", Reader);
        Assert.Equal((409, "conflict"), (none.Status, none.Code));
        await rig.WaitsAsync(Owner);
        await rig.WaitsAsync(Reader);
        for (var i = 0; i < 2; i++)
        {
            var said = await rig.AskAsync("PUT", "/queue/pass", Reader);
            Assert.Equal((1, true, 1), ((long)said["position"]!, (bool)said["priority"]!, (long)said["passes"]!));
        }

        var other = await rig.GetAsync("/queue", Owner);
        Assert.Equal(2, (long)other["position"]!);
        Assert.Null(other["priority"]); // it is not told why
        Assert.Equal(405, (await rig.GetAsync("/queue/pass", Reader)).Status);
    }

    [Fact]
    public async Task AServerWithoutALine()
    {
        using var rig = await Rig.StartAsync();
        rig.Server.Queue = null;
        Assert.Equal(0, await rig.OffersAsync());
        Assert.Equal(404, (await rig.GetAsync("/queue", Reader)).Status);
        Assert.Equal(404, (await rig.AskAsync("DELETE", "/queue", Reader)).Status);
        Assert.Equal(404, (await rig.AskAsync("PUT", "/queue/pass", Reader)).Status);
        Assert.Equal(200, (await rig.WaitsAsync(Reader)).Status);
    }

    [Fact]
    public async Task ALineThatFailsCostsNobodyItsFile()
    {
        using var rig = await Rig.StartAsync();
        var fake = new Fake { Says = () => throw new IOException("the line is lost") };
        rig.Server.Queue = fake;
        Assert.Equal(200, (await rig.WaitsAsync(Reader)).Status);
        Assert.Single(rig.Failures);
        fake.Says = () => new QueuePlace { State = "elsewhere" };
        Assert.Equal(200, (await rig.WaitsAsync(Reader)).Status);
        fake.Says = () => new QueuePlace { State = "turn" };
        Assert.Equal(200, (await rig.WaitsAsync(Reader)).Status);
        fake.Says = () => throw ServerProblemException.SlowDown(5, "Later.");
        Assert.Equal(429, (await rig.WaitsAsync(Reader)).Status);
        Assert.Equal(500, (await rig.AskAsync("DELETE", "/queue", Reader)).Status);
        Assert.Equal(500, (await rig.AskAsync("PUT", "/queue/pass", Reader)).Status);
    }

    // What a line says wrong is left out, or put within its bounds. L-25.1-2
    [Theory]
    [InlineData(null, null, null, null, """{"state":"waiting","retry":60,"keep":120}""")]
    [InlineData(5L, 20L, 0L, -1L, """{"state":"waiting","retry":5,"keep":60}""")]
    [InlineData(300L, 100L, 4L, 360L, """{"state":"waiting","position":4,"wait":360,"retry":300,"keep":600}""")]
    public async Task WhatIsSaidIsWithinItsBounds(long? retry, long? keep, long? position, long? wait, string said)
    {
        using var rig = await Rig.StartAsync();
        rig.Server.Queue = new Fake { Says = () => new QueuePlace { State = "waiting", Retry = retry, Keep = keep, Position = position, Wait = wait } };
        Assert.Equal(said, (await rig.WaitsAsync(Reader)).Json!["queue"]!.ToJsonString());
    }

    // L-25.2-5
    [Fact]
    public async Task ATurnIsToldToItsDeviceAlone()
    {
        using var rig = await Rig.StartAsync();
        await rig.WaitsAsync(Reader);
        var since = Uri.EscapeDataString((string)(await rig.GetAsync("/changes", Reader)).Json!["since"]!);
        rig.Line.Free();
        async Task<string> HeardAsync(string token) =>
            (await rig.GetAsync("/changes?wait=0&since=" + since, token)).Json!["events"]!.AsArray()
                .Select(e => (string)e!["event"]! + e["data"]!.ToJsonString()).Aggregate(string.Empty, (all, one) => all + one);
        Assert.Equal("""turn{"schema":1,"hold":60}""", await HeardAsync(Reader));
        Assert.Empty(await HeardAsync(Owner));
        Assert.Throws<ArgumentOutOfRangeException>(() => rig.Server.TurnCame("d:any", 9));
        Assert.Throws<ArgumentOutOfRangeException>(() => rig.Server.TurnCame("d:any", 601));

        // and on a stream
        var reply = await rig.Server.HandleAsync(rig.Request("GET", "/events?since=" + since, Reader));
        await using var live = Assert.IsType<LiveBody>(reply.Body);
        var text = new StringBuilder();
        await foreach (var chunk in live.ReadAsync(TestContext.Current.CancellationToken))
        {
            text.Append(Encoding.UTF8.GetString(chunk.Span));
            if (text.ToString().Contains("event: turn\ndata: {\"schema\":1,\"hold\":60}\n", StringComparison.Ordinal))
            {
                return;
            }
        }

        Assert.Fail(text.ToString());
    }
}
