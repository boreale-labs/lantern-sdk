// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// What a client decides about the mirrors of a grant (SPEC.md § 19.7), and the indexes that check their bytes as they
/// come (§ 22.4, § 22.5), against the specification's vectors.
/// </summary>
public sealed class SourceTests
{
    private static JsonElement[] Cases(string name) => [.. Spec.Vectors("sources").GetProperty(name).EnumerateArray()];

    private static string? Word(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    // L-19.7-5
    [Fact]
    public void ASourceThatCannotBeUsedIsSkippedAndTheOthersKept()
    {
        Assert.NotEmpty(Cases("lists"));
        foreach (var c in Cases("lists"))
        {
            var o = JsonNode.Parse("""{"schema":1,"sha256":"","size":1,"grant":"g","expires":""}""")!.AsObject();
            JsonElement[] given = [];
            if (c.TryGetProperty("sources", out var sources))
            {
                o["sources"] = JsonNode.Parse(sources.GetRawText());
                given = sources.ValueKind == JsonValueKind.Array ? [.. sources.EnumerateArray()] : [];
            }

            var grant = Grant.FromJson(JsonDocument.Parse(o.ToJsonString()).RootElement);
            var wanted = c.GetProperty("usable").EnumerateArray().Select(i => given[i.GetInt32()].GetProperty("url").GetString()!);
            Assert.True(wanted.SequenceEqual((grant.Sources ?? []).Select(s => s.Url)), c.GetProperty("name").GetString());
        }
    }

    [Fact]
    public void ALoadThatIsNotKnownIsDroppedAndAFieldThatIsNotKnownKept()
    {
        var grant = Grant.FromJson(JsonDocument.Parse(
            """
            {"schema":1,"sha256":"","size":1,"grant":"g","expires":"","sources":[
              {"url":"https://a.example.org/f","load":"someday","x-place":"north"},{"url":"https://b.example.org/f","load":3},
              {"url":"https://c.example.org/f","load":"high"},{"url":"https://d.example.org/f","spki":null}]}
            """).RootElement);
        Assert.Equal([null, null, "high"], grant.Sources!.Select(s => s.Load));
        Assert.Equal("north", grant.Sources![0].Extra["x-place"]!.GetValue<string>());
        Assert.Equal(3, grant.ToJson()["sources"]!.AsArray().Count);
    }

    // L-19.7-6, L-19.7-18
    [Fact]
    public void TheGrantGoesOverTheConnectionsTheVectorsSay()
    {
        foreach (var c in Cases("connections"))
        {
            var vouched = c.TryGetProperty("ca_store_accepts", out var store) && store.ValueKind == JsonValueKind.True;
            Assert.True(
                SourceRules.Trusted(GrantSource.FromJson(c.GetProperty("source")), Word(c, "certificate_spki"), vouched) == c.GetProperty("sends_grant").GetBoolean(),
                c.GetProperty("name").GetString());
        }
    }

    // L-19.7-9, L-19.7-11, L-19.7-12
    [Fact]
    public void AnAnswerIsFollowedByWhatTheVectorsSay()
    {
        foreach (var c in Cases("answers"))
        {
            var status = c.GetProperty("status") is { ValueKind: JsonValueKind.Number } n ? n.GetInt32() : 0;
            var then = SourceRules.After(status, c.GetProperty("matches").ValueKind == JsonValueKind.True) switch
            {
                SourceStep.Keep => "keep",
                SourceStep.Drop => "drop",
                SourceStep.NewGrant => "grant",
                _ => "next",
            };
            Assert.True(then == c.GetProperty("then").GetString(), c.GetProperty("name").GetString());
        }
    }

    // L-19.7-20, L-19.7-21
    [Fact]
    public void TheSourceMeasuredTheFastestIsTakenAsTheVectorsSay()
    {
        foreach (var c in Cases("choices"))
        {
            var loads = c.GetProperty("sources").EnumerateArray().Select(s => Word(s, "load")).ToList();
            var rates = c.GetProperty("rates").EnumerateArray().Select(r => r.ValueKind == JsonValueKind.Number ? r.GetDouble() : (double?)null).ToList();
            var takes = c.GetProperty("takes") is { ValueKind: JsonValueKind.Number } n ? n.GetInt32() : (int?)null;
            Assert.True(SourceRules.Choose(loads, rates) == takes, c.GetProperty("name").GetString());
        }
    }

    /// <summary>A stream that gives a few bytes at a time, as a connection does.</summary>
    private sealed class Trickle(byte[] data) : MemoryStream(data)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            base.ReadAsync(buffer[..Math.Min(buffer.Length, 1000)], cancellationToken);
    }

    // L-22.4-1
    [Fact]
    public async Task FixedIndexesAreMadeInOneReadAndReadAsTheVectorsSay()
    {
        var vectors = Spec.Vectors("chunks").GetProperty("fixed");
        foreach (var c in vectors.GetProperty("cases").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString();
            var data = ChunkTests.FileOf(c, []);
            var size = c.GetProperty("chunker").GetProperty("size").GetInt32();
            var (list, raw) = await ChunkRules.BuildFixedIndexAsync(new Trickle(data), size);
            Assert.True(c.GetProperty("index").GetString() == Encoding.UTF8.GetString(raw), name);
            Assert.Equal(c.GetProperty("index_sha256").GetString(), Digests.Sha256Hex(raw));
            Assert.Equal((c.GetProperty("file_sha256").GetString(), data.Length), (list.Sha256, list.Size));
            var read = ChunkRules.ReadChunkIndex(raw, ChunkRules.ChunksRefFor("x", raw), list.Sha256, list.Size);
            Assert.Equal((ChunkRules.FixedAlgorithm, size), (read.Alg, read.ChunkerSize));
            Assert.Equal(list.Chunks, read.Chunks);
        }

        foreach (var c in vectors.GetProperty("refused").EnumerateArray())
        {
            var error = Record.Exception(() => ChunkRules.ReadChunkIndex(
                Encoding.UTF8.GetBytes(c.GetProperty("index").GetString()!),
                ChunksRef.FromJson(c.GetProperty("chunks")),
                c.GetProperty("file_sha256").GetString()!,
                c.GetProperty("file_size").GetInt64()));
            Assert.True(c.GetProperty("usable").GetBoolean() ? error is null : error is DocumentException, c.GetProperty("name").GetString());
        }

        Assert.Equal(ChunkRules.FixedChunkSize, (await ChunkRules.BuildFixedIndexAsync(new MemoryStream([1]))).List.ChunkerSize);
        await Assert.ThrowsAsync<DocumentException>(() => ChunkRules.BuildFixedIndexAsync(new MemoryStream([1]), 100));
    }

    // L-22.5-1, L-22.5-2, L-22.5-3
    [Fact]
    public async Task ChunksAreHandedOverOnceCheckedAsTheVectorsSay()
    {
        var streamed = Spec.Vectors("chunks").GetProperty("fixed").GetProperty("streamed");
        foreach (var c in streamed.GetProperty("reads").EnumerateArray())
        {
            var data = ChunkTests.FileOf(streamed, []);
            var index = new ChunkList(
                streamed.GetProperty("file_sha256").GetString()!,
                data.Length,
                streamed.GetProperty("chunker").GetProperty("size").GetInt32(),
                [.. c.GetProperty("chunks").EnumerateArray().Select(e => new ChunkEntry(e[0].GetInt32(), e[1].GetString()!))])
            { Alg = ChunkRules.FixedAlgorithm };
            if (c.TryGetProperty("changed_byte", out var changed) && changed.ValueKind == JsonValueKind.Number)
            {
                data[changed.GetInt32()] ^= 1;
            }

            var handed = 0;
            var error = await Record.ExceptionAsync(async () =>
            {
                await foreach (var chunk in ChunkRules.CheckedChunksAsync(index, new Trickle(data)))
                {
                    Assert.Equal(index.Chunks[handed++].Size, chunk.Length);
                }
            });
            Assert.True(handed == c.GetProperty("handed_over").GetInt32(), c.GetProperty("name").GetString());
            Assert.True(c.GetProperty("final").GetBoolean() ? error is null : error is IntegrityException, c.GetProperty("name").GetString());
        }
    }

    [Fact]
    public async Task CheckedChunksRefuseMoreOrFewerBytesThanTheFiles()
    {
        var data = ChunkTests.Stream("checked", 100_000);
        var (index, _) = await ChunkRules.BuildFixedIndexAsync(new MemoryStream(data), 65536);
        async Task Run(byte[] given)
        {
            await foreach (var chunk in ChunkRules.CheckedChunksAsync(index, new MemoryStream(given)))
            {
                Assert.False(chunk.IsEmpty);
            }
        }

        await Run(data);
        await Assert.ThrowsAsync<IntegrityException>(() => Run([.. data, 0]));
        await Assert.ThrowsAsync<IntegrityException>(() => Run(data[..^1]));
    }

    [Fact]
    public async Task AnUpdateCutByAFixedIndexTakesWhatDidNotMove()
    {
        var older = ChunkTests.Stream("fixed update", 400_000);
        var newer = (byte[])older.Clone();
        newer[70_000] ^= 1;
        var (index, _) = await ChunkRules.BuildFixedIndexAsync(new MemoryStream(newer), 65536);
        Assert.Equal(65536, Assert.Single(ChunkRules.DeltaPlan(index, [older]), p => !p.Piece.FromSeed).Offset);
    }

    /// <summary>A clock a test moves.</summary>
    internal sealed class Hand : TimeProvider
    {
        private readonly List<Alarm> _alarms = [];
        private DateTimeOffset _now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

        public DateTimeOffset Now
        {
            get => _now;
            set
            {
                _now = value;
                foreach (var alarm in _alarms.Where(a => a.At <= value).ToList())
                {
                    _alarms.Remove(alarm);
                    alarm.Rings();
                }
            }
        }

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override DateTimeOffset GetUtcNow() => Now;

        public override long GetTimestamp() => Now.UtcTicks;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var alarm = new Alarm(this, () => callback(state));
            alarm.Change(dueTime, period);
            return alarm;
        }

        /// <summary>A timer that rings once, when the test's clock passes it.</summary>
        private sealed class Alarm(Hand hand, Action rings) : ITimer
        {
            public DateTimeOffset At { get; private set; }

            public Action Rings => rings;

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                hand._alarms.Remove(this);
                if (dueTime >= TimeSpan.Zero)
                {
                    At = hand.Now + dueTime;
                    hand._alarms.Add(this);
                }

                return true;
            }

            public void Dispose() => hand._alarms.Remove(this);

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }

    // L-19.7-22: half the rate it had for 10 seconds; not again before a minute.
    [Fact]
    public async Task ASlowSourceIsChangedOnceAMinute()
    {
        static string Address(int i) => FormattableString.Invariant($"https://m{i}.example.org/f");
        var time = new Hand();
        var memory = new MirrorMemory(time);
        using var transport = new HttpSourceTransport();
        var client = new LanternClient(Say.Host, new FakeTransport(_ => throw new InvalidOperationException()));
        var route = new LanternClient.Route(client, Say.Host + "/f", new Expected(new string('0', 64), 2_000_000), new Sources { SourceTransport = transport, Memory = memory }, [])
        {
            Grant = new Grant
            {
                Schema = 1,
                Sha256 = string.Empty,
                Size = 1,
                GrantValue = "g",
                Expires = string.Empty,
                Sources = [.. Enumerable.Range(0, 3).Select(i => new GrantSource { Url = Address(i) })],
            },
        };
        foreach (var i in Enumerable.Range(0, 3))
        {
            memory.Measured(Address(i), 200_000);
        }

        bool Slowly()
        {
            var watch = new LanternClient.SpeedWatch(route, route.Current());
            for (var i = 0; i < 3 && watch.Slow is null; i++)
            {
                time.Now += TimeSpan.FromSeconds(6); // 50 KB/s: above the floor, under half of what it gave
                watch.Count(300_000, TimeSpan.FromSeconds(6));
            }

            return watch.Slow is not null;
        }

        Assert.True(Slowly());
        await route.FailedAsync(route.Current(), new SlowSourceException(50_000), TestContext.Current.CancellationToken);
        Assert.Equal(Address(1), route.Current().Url);
        Assert.False(Slowly(), "changed twice within a minute");
        time.Now += TimeSpan.FromMinutes(1);
        Assert.True(Slowly());
    }

    [Fact]
    public void WhatIsKnownOfTheMirrorsIsBoundedAndForgottenAfterAnHour()
    {
        static string Address(int i) => FormattableString.Invariant($"https://m{i}.example.org/x");
        var time = new Hand();
        var memory = new MirrorMemory(time);
        for (var i = 0; i < MirrorMemory.Limit + 10; i++)
        {
            time.Now += TimeSpan.FromSeconds(1);
            memory.Lied(Address(i));
            memory.Measured(Address(i), 1);
        }

        Assert.Equal((MirrorMemory.Limit, MirrorMemory.Limit), memory.Counts);
        Assert.False(memory.Banned(Address(9)));
        Assert.Null(memory.Rate(Address(9)));
        Assert.True(memory.Banned(Address(200)));
        Assert.Equal(1, memory.Rate(Address(200)));
        time.Now += TimeSpan.FromHours(1);
        Assert.False(memory.Banned(Address(200)));
        Assert.Null(memory.Rate(Address(200)));
    }
}
