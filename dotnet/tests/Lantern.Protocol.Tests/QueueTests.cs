// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>A client whose file waits (SPEC.md § 25.5): it waits however long, one asks for all, and the file begins by itself.</summary>
public sealed class QueueTests
{
    private const int Left = 100_000; // the bytes an earlier call left of a file

    private static readonly QueuePrompt Wait = (_, _) => Task.FromResult(true);
    private static readonly QueuePrompt Never = (_, _) => Task.FromResult(false);

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    /// <summary>A bench whose server has one turn, which somebody else holds.</summary>
    private static async Task<Bench> BusyAsync(ClientOptions options, bool chunks = false)
    {
        var bench = await Bench.StartAsync(options, chunks, line: true);
        bench.Line!.Take();
        return bench;
    }

    private static async Task<MemorySink> BegunAsync()
    {
        var sink = new MemorySink();
        await sink.AppendAsync(Bench.File.AsMemory(0, Left), Token);
        return sink;
    }

    private static async Task GetAsync(Bench bench, bool via, IDownloadSink sink, CancellationToken token = default)
    {
        var app = await bench.AppAsync();
        await (via ? bench.Client.DownloadAppViaAsync(app, sink, new Sources(), token) : bench.Client.DownloadAppAsync(app, sink, token));
    }

    private static async Task<ProblemException> RefusedAsync(ProblemKind kind, Func<Task> call)
    {
        var refusal = await Assert.ThrowsAsync<ProblemException>(call);
        Assert.Equal(kind, refusal.Kind);
        return refusal;
    }

    // L-25.5-2, L-25.5-5
    [Fact]
    public void TheVectorsAreRead()
    {
        var vectors = Spec.Vectors("queue");
        foreach (var item in vectors.GetProperty("cases").EnumerateArray())
        {
            var problem = new JsonObject { ["schema"] = 1, ["title"] = "Waiting", ["status"] = 503, ["code"] = "queued" };
            if (item.GetProperty("queue") is { ValueKind: not JsonValueKind.Null } queue)
            {
                problem["queue"] = JsonNode.Parse(queue.GetRawText());
            }

            QueuePlace? read;
            if (item.TryGetProperty("retry_after", out var after))
            {
                var error = ProblemException.From(503, JsonSerializer.SerializeToUtf8Bytes(problem), after.ValueKind == JsonValueKind.Null ? null : after.ToString());
                Assert.Equal((ProblemKind.Queued, error.Queue!.Retry), (error.Kind, error.RetryAfter));
                read = error.Queue;
            }
            else
            {
                read = QueueRules.Read(Problem.FromJson(JsonSerializer.SerializeToElement(problem)).Queue);
            }

            Assert.True(
                JsonNode.DeepEquals(JsonNode.Parse(item.GetProperty("reads").GetRawText()), read?.ToJson()),
                item.GetProperty("name").GetString() + ": " + read?.ToJson().ToJsonString());
        }

        foreach (var item in vectors.GetProperty("ask").EnumerateArray())
        {
            var queue = item.GetProperty("queue");
            var place = queue.ValueKind == JsonValueKind.Null ? null : QueueRules.Read(QueuePlace.FromJson(queue));
            var may = QueueRules.MayTake(place, TimeSpan.FromSeconds(item.GetProperty("waited").GetDouble()), item.TryGetProperty("told", out var told) && told.GetBoolean());
            Assert.Equal((item.GetProperty("name").GetString(), item.GetProperty("may").GetBoolean()), (item.GetProperty("name").GetString(), may));
        }
    }

    [Theory]
    [InlineData("?1", true)]
    [InlineData(" ?1 ", true)]
    [InlineData("?1;late", true)]
    [InlineData("?0", false)]
    [InlineData("1", false)]
    [InlineData("?11", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void WhoSaysThatItCanWait(string? header, bool can) => Assert.Equal(can, QueueRules.CanWait(header));

    // L-25.5-1, L-25.5-2, L-25.5-4
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ItWaitsAndGoesOnByItself(bool via)
    {
        var told = new List<QueuePlace>();
        await using var bench = await BusyAsync(new ClientOptions
        {
            Patience = TimeSpan.FromSeconds(10),
            OnQueue = (place, _) =>
            {
                told.Add(place);
                return Task.FromResult(true);
            },
        });
        var looked = new List<DateTimeOffset>();
        bench.Before = http =>
        {
            if (http.Request.Path.Value!.EndsWith("/queue", StringComparison.Ordinal))
            {
                looked.Add(bench.Now);
            }
        };
        var sink = await BegunAsync();
        await GetAsync(bench, via, sink, Token);
        Assert.Equal(Bench.File, sink.Bytes.ToArray());
        Assert.True(bench.Slept >= TimeSpan.FromMinutes(20), $"slept {bench.Slept}");
        Assert.True(bench.Heard.Count(h => h > TimeSpan.Zero) >= 1200);
        Assert.True(told.Count > 1);
        Assert.All(told, p => Assert.Equal(("waiting", 1, false), (p.State, p.Position, p.Priority)));
        Assert.Equal(["bytes=100000-", "bytes=100000-"], bench.Ranges.Select(r => r[..13]));
        Assert.Equal(["?1", "?1"], bench.CanWait);
        Assert.All(looked.Zip(looked.Skip(1)), two => Assert.True(two.Second - two.First >= TimeSpan.FromSeconds(10)));
        Assert.Null(bench.Client.Place);
    }

    // L-25.5-6
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OneThatIsGivenUpGivesItsPlaceBack(bool via)
    {
        await using var bench = await BusyAsync(new ClientOptions { OnQueue = Never });
        var sink = await BegunAsync();
        var refusal = await RefusedAsync(ProblemKind.Queued, () => GetAsync(bench, via, sink, Token));
        Assert.Equal((1, 10), (refusal.Queue!.Position, refusal.RetryAfter));
        Assert.Equal("/queue", bench.Asked[^1]);
        Assert.Equal(0, bench.Line!.Places);
        Assert.Equal(1, bench.Count("/files/"));
        Assert.Equal(Left, await sink.HeldSizeAsync(Token));
    }

    [Fact]
    public async Task AWaitThatIsCancelled()
    {
        await using var bench = await BusyAsync(new ClientOptions { OnQueue = Wait });
        using var cancel = new CancellationTokenSource();
        bench.OnSleep = cancel.CancelAsync;
        var sink = await BegunAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => GetAsync(bench, false, sink, cancel.Token));
        Assert.Equal(Left, await sink.HeldSizeAsync(Token));
        await bench.Client.LeaveQueueAsync(Token);
        Assert.Equal(0, bench.Line!.Places);
        Assert.Null(bench.Client.Place);
    }

    [Fact]
    public async Task WithoutOnQueueTheServerSendsTheBytes()
    {
        await using var bench = await BusyAsync(new ClientOptions());
        var sink = new MemorySink();
        await GetAsync(bench, false, sink, Token);
        Assert.Equal(Bench.File, sink.Bytes.ToArray());
        Assert.Equal(TimeSpan.Zero, bench.Slept);
        Assert.Equal([string.Empty], bench.CanWait);
        Assert.False(bench.Line!.Asked[0].File.CanWait);
    }

    [Fact]
    public async Task AFileReadByChunksWaits()
    {
        await using var bench = await BusyAsync(new ClientOptions { OnQueue = Wait }, chunks: true);
        using var read = new MemoryStream();
        await foreach (var chunk in bench.Client.ReadAppCheckedAsync(await bench.AppAsync(), new Sources(), cancellationToken: Token))
        {
            await read.WriteAsync(chunk, Token);
        }

        Assert.Equal(Bench.File, read.ToArray());
        Assert.True(bench.Slept >= TimeSpan.FromMinutes(20));
    }

    // An older version of the file, that lacks its chunks 4 to 7
    private static byte[] Older()
    {
        var older = Bench.File.ToArray();
        for (var i = 4; i < 8; i++)
        {
            older[i * Bench.Piece] ^= 1;
        }

        return older;
    }

    [Fact]
    public async Task AnUpdateWaits()
    {
        await using var bench = await BusyAsync(new ClientOptions { OnQueue = Wait }, chunks: true);
        var sink = new MemorySink();
        var report = await bench.Client.DownloadAppWithSeedsAsync(await bench.AppAsync(), sink, [Older()], Token);
        Assert.NotNull(report);
        Assert.Equal(Bench.File, sink.Bytes.ToArray());
        Assert.True(bench.Slept >= TimeSpan.FromMinutes(20));
    }

    [Fact]
    public async Task AnUpdateThatIsGivenUpIsNotReadWhole()
    {
        await using var bench = await BusyAsync(new ClientOptions { OnQueue = Never }, chunks: true);
        var sink = new MemorySink();
        var app = await bench.AppAsync();
        await RefusedAsync(ProblemKind.Queued, () => bench.Client.DownloadAppWithSeedsAsync(app, sink, [Older()], Token));
        Assert.Equal(1, bench.Count("/files/"));
        Assert.True(await sink.HeldSizeAsync(Token) > 0);
    }

    // The event ends the wait: the file is asked for at once, and nothing before it. L-25.5-2
    [Fact]
    public async Task TheEventEndsTheWait()
    {
        await using var bench = await BusyAsync(new ClientOptions { OnQueue = Wait });
        var since = (await bench.Client.ChangesAsync(cancellationToken: Token)).Since;
        var slept = 0;
        bench.OnSleep = async () =>
        {
            if (++slept == 3)
            {
                bench.Line!.Free();
                await bench.Client.PollEventsAsync(since, 0, cancellationToken: Token);
            }
        };
        await GetAsync(bench, false, new MemorySink(), Token);
        Assert.Equal((3, 2, 0), (slept, bench.Count("/files/"), bench.Count("/queue")));
    }

    // L-25.5-3
    [Fact]
    public async Task OneAsksForAll()
    {
        await using var bench = await BusyAsync(new ClientOptions { OnQueue = Wait });
        var inside = 0;
        bench.Before = http =>
        {
            Interlocked.Increment(ref inside);
            http.Response.OnCompleted(() =>
            {
                Interlocked.Decrement(ref inside);
                return Task.CompletedTask;
            });
        };
        bench.OnSleep = async () =>
        {
            while (Volatile.Read(ref inside) > 0) // those that sleep would have hours pass during one request, and a turn end in it
            {
                await Task.Delay(1, Token);
            }
        };
        var (app, began) = (await bench.AppAsync(), bench.Now);
        await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => Task.Run(
            async () =>
            {
                var sink = new MemorySink();
                await bench.Client.DownloadAppAsync(app, sink, Token);
                Assert.Equal(Bench.File, sink.Bytes.ToArray());
            },
            Token)));
        Assert.InRange(bench.Count("/queue"), 1, ((int)(bench.Now - began).TotalSeconds / 10) + 1);
        Assert.InRange(bench.Count("/files/"), 7, 12); // each may have been on its way when the first was told; none twice since
    }

    // L-25.5-8
    [Fact]
    public async Task APassIsUsedWhenTheApplicationAsks()
    {
        await using var bench = await BusyAsync(new ClientOptions { OnQueue = Wait });
        var app = await bench.AppAsync();
        async Task TakesAPlaceAsync(LanternClient client)
        {
            using var cancel = new CancellationTokenSource();
            bench.OnSleep = cancel.CancelAsync;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.DownloadAppAsync(app, new MemorySink(), cancel.Token));
        }

        await TakesAPlaceAsync(bench.ClientOf(Bench.Owner, new ClientOptions { OnQueue = Wait }));
        var client = bench.Client;
        await RefusedAsync(ProblemKind.Conflict, () => client.UseQueuePassAsync(Token));
        Assert.Equal(QueueRules.Full, (await client.QueuePlaceAsync(Token))!.State);
        await TakesAPlaceAsync(client);
        var place = await client.UseQueuePassAsync(Token);
        Assert.Equal((1, true, 1), (place!.Position, place.Priority, place.Passes));
        Assert.Same(place, client.Place);
        await client.LeaveQueueAsync(Token);
        Assert.Equal(2, (await client.QueuePlaceAsync(Token))!.Position);
    }

    // A server that is off, or in maintenance, meanwhile is waited for too
    [Fact]
    public async Task AServerThatIsOffMeanwhile()
    {
        await using var bench = await BusyAsync(new ClientOptions { OnQueue = Wait, OnMaintenance = (_, _) => Task.FromResult(true) });
        var planned = false;
        bench.Before = http =>
        {
            var slept = bench.Slept.TotalSeconds;
            if (slept is > 100 and < 400)
            {
                http.Abort();
            }
            else if (slept > 500 && !planned)
            {
                planned = true;
                bench.Maintenance.Plan(new() { End = bench.Now + TimeSpan.FromMinutes(10) });
            }
        };
        var sink = new MemorySink();
        await GetAsync(bench, false, sink, Token);
        Assert.Equal(Bench.File, sink.Bytes.ToArray());
        Assert.True(planned && bench.Slept >= TimeSpan.FromSeconds(1100), $"slept {bench.Slept}");
    }
}
