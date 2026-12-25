// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// What slows a download (SPEC.md § 5.10, § 6.7): the vectors, the header <c>Lantern-Pace</c> of a server, what a client reads
/// of it, and the waits a 429 or a 503 asks for (Annex B.2).
/// </summary>
public sealed class TransferTests
{
    private static readonly byte[] Data = [.. Enumerable.Range(0, 4096).Select(i => (byte)i)];
    private static readonly Expected Whole = new(Digests.Sha256Hex(Data), Data.Length);
    private static readonly DateOnly Today = new(2026, 12, 24);

    private static JsonElement[] Cases(string name) => [.. Spec.Vectors("transfers").GetProperty(name).EnumerateArray()];

    private static string? Word(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static MeasuredDownload Of(JsonElement d) => new()
    {
        Bytes = d.GetProperty("bytes").GetInt64(),
        Lasted = TimeSpan.FromSeconds(d.GetProperty("seconds").GetDouble()),
        Spent = d.GetProperty("spent").EnumerateObject().ToDictionary(s => s.Name, s => TimeSpan.FromSeconds(s.Value.GetDouble())),
        Week = "2026-W52",
        Link = Word(d, "link"),
        Bars = d.TryGetProperty("bars", out var bars) ? bars.GetInt32() : null,
        Storage = Word(d, "storage"),
    };

    // The header.

    // L-6.7-7
    [Fact]
    public void TheHeaderIsReadAsTheVectorsSay()
    {
        Assert.NotEmpty(Cases("pace"));
        foreach (var c in Cases("pace"))
        {
            var reads = c.GetProperty("reads");
            var wanted = reads.ValueKind == JsonValueKind.Null
                ? null
                : new Pace(Word(reads, "word")!, Word(reads, "on"), reads.TryGetProperty("for", out var ends) ? ends.GetInt64() : null);
            Assert.True(wanted == Transfers.ReadPace(c.GetProperty("value").GetString()), c.GetProperty("name").GetString());
        }
    }

    [Fact]
    public void OnlyAPaceOfTheTextIsWrittenAndReadAsItWas()
    {
        foreach (var pace in new Pace[] { new("busy"), new("cold"), new("limited"), new("limited", "account", 60), new("limited", null, Transfers.PaceLongest) })
        {
            Assert.Equal(pace, Transfers.ReadPace(pace.Header()));
        }

        foreach (var pace in new Pace[] { new("slow"), new("busy", "account"), new("cold", null, 5), new("limited", "town"), new("limited", null, 0), new("limited", null, Transfers.PaceLongest + 1) })
        {
            Assert.Throws<DocumentException>(pace.Header);
        }
    }

    // The section.

    // L-5.10-62
    [Fact]
    public void TheCauseOfASlowDownloadIsTheVectors()
    {
        Assert.NotEmpty(Cases("causes"));
        foreach (var c in Cases("causes"))
        {
            Assert.True(Word(c, "cause") == Of(c.GetProperty("download")).SlowedBy, c.GetProperty("name").GetString());
        }
    }

    // L-5.10-60, L-5.10-61
    [Fact]
    public void TheDownloadsAreGroupedAsTheVectorsSay()
    {
        Assert.NotEmpty(Cases("sections"));
        foreach (var c in Cases("sections"))
        {
            var made = Transfers.Section(c.GetProperty("downloads").EnumerateArray().Select(Of), Today).ToJson()["groups"];
            Assert.True(JsonNode.DeepEquals(JsonNode.Parse(c.GetProperty("groups").GetRawText()), made), c.GetProperty("name").GetString() + ": " + made);
        }
    }

    [Fact]
    public void ASectionCoversThisWeekAndTheThreeBefore()
    {
        var made = Transfers.Section(
            new[] { "2026-W48", "2026-W49", "2026-W52", "2026-W53" }.Select(week => new MeasuredDownload
            {
                Bytes = 1_000_000_000,
                Lasted = TimeSpan.FromSeconds(100),
                Week = week,
            }),
            Today);
        Assert.Equal(("2026-W49", "2026-W52", 2), (made.FirstWeek, made.LastWeek, made.Groups[0].Downloads));
        Assert.Empty(made.Groups[0].SlowedBy);
    }

    // L-5.10-63
    [Fact]
    public void AServerKeepsOfASectionWhatTheVectorsSay()
    {
        Assert.NotEmpty(Cases("received"));
        foreach (var c in Cases("received"))
        {
            var name = c.GetProperty("name").GetString();
            var doc = new JsonObject
            {
                ["consent"] = new string('A', 16),
                ["uses"] = new JsonArray("view"),
                ["app"] = new JsonObject { ["name"] = "Shelf", ["version"] = "1.0" },
                ["transfers"] = JsonNode.Parse(c.GetProperty("transfers").GetRawText()),
            };
            var given = JsonDocument.Parse(doc.ToJsonString()).RootElement;
            if (c.TryGetProperty("kept", out var kept))
            {
                var read = TelemetryRules.Read(given)["transfers"];
                Assert.True(JsonNode.DeepEquals(JsonNode.Parse(kept.GetRawText()), read), name + ": " + read);
                TelemetryTransfers.FromJson(JsonSerializer.SerializeToElement(read));
            }
            else
            {
                Assert.True(Record.Exception(() => TelemetryRules.Read(given)) is DocumentException, name);
            }
        }
    }

    // A server.

    private static async Task<(ServerReply Reply, List<Exception> Told)> AskAsync(Pacer pacer, string method = "GET", string? token = null, string? range = null)
    {
        var told = new List<Exception>();
        var library = DemoLibrary.Create();
        var tokens = new MemoryTokens();
        await tokens.InsertAsync(
            TokenStore.Hash("et_lea"), new TokenRecord { Id = "d_1", Account = "lea", Device = "console", Scopes = ["library"], Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("lea", ["library"]));
        var server = new LanternServer(library, Served.Options() with
        {
            Auth = new ServerAuth(accounts, tokens) { BearerOnly = true, Public = true },
            CorsOrigins = ["https://page.example.org"],
            Pace = pacer,
            OnError = (_, e) => told.Add(e),
        });
        var headers = new Headers().Set("Origin", "https://page.example.org");
        if (token is not null)
        {
            headers.Set("Authorization", "Bearer " + token);
        }

        if (range is not null)
        {
            headers.Set("Range", range);
        }

        var file = (await library.AppsAsync()).First(a => a.Size > 10).File;
        return (await server.HandleAsync(new ServerRequest(method, file) { Headers = headers, Remote = "::ffff:192.0.2.7" }), told);
    }

    private static Pacer Always(Pace? pace) => (_, _) => Task.FromResult(pace);

    // L-6.7-1, L-6.7-3
    [Fact]
    public async Task AServerSaysThatItSlowsAFileAndWhoseLimitItIsToWhoHasAToken()
    {
        var seen = new List<PaceQuery>();
        Pacer pacer = (query, _) =>
        {
            seen.Add(query);
            return Task.FromResult<Pace?>(new Pace("limited", "account", 3600));
        };
        var (whole, _) = await AskAsync(pacer, token: "et_lea");
        var (part, _) = await AskAsync(pacer, token: "et_lea", range: "bytes=0-9");
        var (stranger, _) = await AskAsync(pacer);
        Assert.Equal((200, 206, 200), (whole.Status, part.Status, stranger.Status));
        Assert.Equal("limited;on=account;for=3600", whole.Headers["Lantern-Pace"]);
        Assert.Equal("limited;on=account;for=3600", part.Headers["Lantern-Pace"]);
        Assert.Equal("limited;for=3600", stranger.Headers["Lantern-Pace"]);
        Assert.Contains("Lantern-Pace", whole.Headers["Access-Control-Expose-Headers"]!, StringComparison.Ordinal);
        Assert.Equal(("lea", "d_1", "192.0.2.7"), (seen[0].Account, seen[0].DeviceId, seen[0].Address));
        Assert.Equal((null, null), (seen[2].Account, seen[2].DeviceId));
        Assert.True(Vocabulary.IsLowerSha256(seen[0].Sha256) && seen[0].Size > 10);
    }

    // L-6.7-2
    [Fact]
    public async Task NothingIsSaidOfAHeadNorWhenNothingSlows()
    {
        Assert.Null((await AskAsync(Always(new Pace("busy")), "HEAD")).Reply.Headers["Lantern-Pace"]);
        Assert.Null((await AskAsync(Always(null))).Reply.Headers["Lantern-Pace"]);
    }

    [Fact]
    public async Task APaceThatFailsCostsNoFile()
    {
        foreach (var pacer in new[] { Always(new Pace("slow")), (_, _) => throw new InvalidOperationException("no meter") })
        {
            var (reply, told) = await AskAsync(pacer);
            Assert.Equal(200, reply.Status);
            Assert.Null(reply.Headers["Lantern-Pace"]);
            Assert.Single(told);
        }
    }

    [Fact]
    public async Task AnApplicationHasAClientComeBackLater()
    {
        var (reply, told) = await AskAsync((_, _) => throw ServerProblemException.SlowDown(30, "Too many downloads.").WithHeader("Lantern-Pace", new Pace("busy").Header()));
        Assert.Equal((429, "30", "busy"), (reply.Status, reply.Headers["Retry-After"], reply.Headers["Lantern-Pace"]));
        Assert.Empty(told);
    }

    // A client.

    private sealed class Ears(List<PaceHeard> heard, Action<PaceHeard>? then = null) : IProgress<PaceHeard>
    {
        public void Report(PaceHeard value)
        {
            heard.Add(value);
            then?.Invoke(value);
        }
    }

    private static Func<TransportResponse> Comes(params (string, string)[] more) =>
        () => TransportResponse.Bytes(200, more.Aggregate(new Headers(), (h, m) => h.Set(m.Item1, m.Item2)).Set("Repr-Digest", Digests.FormatDigest(Whole.Sha256)), Data);

    private static Func<TransportResponse> Later(int status, long? seconds, params (string, string)[] more) =>
        () => Say.Json(status, Say.Problem(status, "slow_down"), more: seconds is { } s ? [.. more, ("Retry-After", Text.Format($"{s}"))] : more);

    /// <summary>A download from a server that gives <paramref name="answers"/> one after the other: the seconds it waited.</summary>
    private static async Task<double> FetchAsync(IEnumerable<Func<TransportResponse>> answers, IProgress<PaceHeard>? ears = null, TimeSpan? patience = null, CancellationToken token = default)
    {
        var left = new Queue<Func<TransportResponse>>(answers);
        var options = new ClientOptions { OnPace = ears };
        var waited = 0.0;
        var client = new LanternClient(Say.Host, new FakeTransport(_ => left.Dequeue()()), patience is { } p ? options with { Patience = p } : options)
        {
            Sleep = (time, ct) =>
            {
                ct.ThrowIfCancellationRequested();
                waited += time.TotalSeconds;
                return Task.CompletedTask;
            },
        };
        var sink = new MemorySink();
        try
        {
            await client.DownloadAsync("/f", sink, Whole, cancellationToken: token);
        }
        catch (ProblemException error)
        {
            error.Data["waited"] = waited;
            throw;
        }

        Assert.True(sink.Committed);
        Assert.Equal(Data, sink.Bytes);
        return waited;
    }

    [Theory]
    [InlineData(429)]
    [InlineData(503)]
    public async Task AServerThatSaysLaterIsWaitedFor(int status) =>
        Assert.True(await FetchAsync([.. Enumerable.Repeat(Later(status, 7), 5), Comes()]) >= 34.9);

    [Fact]
    public async Task A429WithoutATimeBacksOffAndA503IsAFailure()
    {
        Assert.True(await FetchAsync([Later(429, null), Later(429, null), Comes()]) >= 2.9);
        var error = await Assert.ThrowsAsync<ProblemException>(() => FetchAsync([Later(503, null)]));
        Assert.Equal(0.0, error.Data["waited"]);
    }

    [Fact]
    public async Task AWaitTooLongIsTheApplicationsToDecide()
    {
        var error = await Assert.ThrowsAsync<ProblemException>(() => FetchAsync([Later(429, 7200)]));
        Assert.Equal((7200L, 0.0), (error.RetryAfter, error.Data["waited"]));
        error = await Assert.ThrowsAsync<ProblemException>(() => FetchAsync(Enumerable.Repeat(Later(429, 50), 3), patience: TimeSpan.FromSeconds(120)));
        Assert.InRange((double)error.Data["waited"]!, 99, 120);
        await Assert.ThrowsAsync<ProblemException>(() => FetchAsync([Later(429, 1)], patience: TimeSpan.Zero));
    }

    // L-6.7-8
    [Fact]
    public async Task AnApplicationHearsWhatSlowsAFile()
    {
        var heard = new List<PaceHeard>();
        await FetchAsync([Later(429, 2, ("Lantern-Pace", "limited;on=account;for=60")), Comes()], new Ears(heard));
        Assert.Equal(new Pace("limited", "account", 60), heard[0].Pace);
        Assert.Equal(heard[0].Pace, heard[1].Pace);
        Assert.True(heard[0].Wait > heard[1].Wait && heard[1].Wait > TimeSpan.Zero); // told again as it goes, so that a screen counts down
        Assert.Equal(new PaceHeard(Whole.Sha256, Source.Server, null, TimeSpan.Zero), heard[^1]);
        heard.Clear();
        await FetchAsync([Comes(("Lantern-Pace", "cold"))], new Ears(heard));
        Assert.Equal(new Pace("cold"), Assert.Single(heard).Pace);
    }

    [Fact]
    public async Task CancellingTheCallEndsAWait()
    {
        using var stop = new CancellationTokenSource();
        var heard = new List<PaceHeard>();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => FetchAsync([Later(429, 60), Comes()], new Ears(heard, _ => stop.Cancel()), token: stop.Token));
        Assert.Single(heard);
    }
}
