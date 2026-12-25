// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Lantern.Demo;
using Lantern.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Lantern.Tests;

/// <summary>The client against the mirrors a server names in its grants (SPEC.md § 19.7), which misbehave.</summary>
public sealed class RouteTests
{
    private const int Piece = 65536; // the chunks of the tests' file

    private static readonly byte[] File = DemoLibrary.Blob("a file that mirrors hold", (10 * Piece) + 123);

    private static string Bytes(int start, int end) => FormattableString.Invariant($"bytes={start}-{end}");

    /// <summary>
    /// A mirror that answers as its behaviour says: "good", "lies", "lies late", a status, "cut", "stalls", "drips",
    /// "redirect", "whole", "forbidden once", "gone later", "later once" (in five seconds).
    /// </summary>
    private sealed class BadMirror : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private readonly byte[] _data;
        private readonly CancellationTokenSource _stop = new();
        private readonly List<IHeaderDictionary> _requests = [];

        private BadMirror(WebApplication app, string how, byte[] data)
        {
            (_app, How, _data) = (app, how, data);
            app.Run(AnswerAsync);
        }

        public string How { get; set; }

        /// <summary>What it says of its pace.</summary>
        public string? Pace { get; set; }

        public string Url { get; private set; } = string.Empty;

        public List<IHeaderDictionary> Requests
        {
            get
            {
                lock (_requests)
                {
                    return [.. _requests];
                }
            }
        }

        public List<string> Ranges => [.. Requests.Select(h => h["Range"].ToString())];

        public static async Task<BadMirror> StartAsync(string how, byte[] data, X509Certificate2? certificate)
        {
            var builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.UseKestrelHttpsConfiguration();
            builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0, listen =>
            {
                if (certificate is not null)
                {
                    listen.UseHttps(certificate);
                }
            }));
            var mirror = new BadMirror(builder.Build(), how, data);
            await mirror._app.StartAsync();
            mirror.Url = mirror._app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First() + "/blobs";
            return mirror;
        }

        private async Task AnswerAsync(HttpContext http)
        {
            var how = How;
            lock (_requests)
            {
                _requests.Add(new HeaderDictionary(http.Request.Headers.ToDictionary(h => h.Key, h => h.Value)));
                how = how switch
                {
                    "forbidden once" when _requests.Count == 1 => "403",
                    "gone later" when _requests.Count > 1 => "404",
                    "later once" when _requests.Count == 1 => "429",
                    _ => how,
                };
            }

            var answer = http.Response;
            if (int.TryParse(how, out var status))
            {
                answer.StatusCode = status;
                if (How == "later once")
                {
                    answer.Headers.RetryAfter = "5";
                }

                return;
            }

            if (how == "redirect")
            {
                answer.Redirect("/elsewhere");
                return;
            }

            var range = http.Request.Headers.Range.ToString()["bytes=".Length..].Split('-');
            var (start, end) = (int.Parse(range[0], CultureInfo.InvariantCulture), int.Parse(range[1], CultureInfo.InvariantCulture));
            var body = _data[start..(end + 1)];
            answer.StatusCode = 206;
            if (Pace is not null)
            {
                answer.Headers["Lantern-Pace"] = Pace;
            }

            if (how == "lies")
            {
                body[0] ^= 1;
            }
            else if (how == "lies late" && start <= 3 * Piece && 3 * Piece <= end)
            {
                body[(3 * Piece) - start] ^= 1;
            }
            else if (how == "whole")
            {
                (body, answer.StatusCode) = (_data, 200);
            }

            if (answer.StatusCode == 206)
            {
                answer.Headers.ContentRange = FormattableString.Invariant($"bytes {start}-{end}/{_data.Length}");
            }

            answer.ContentLength = body.Length;
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token, http.RequestAborted);
            try
            {
                switch (how)
                {
                    case "cut":
                        await answer.Body.WriteAsync(body.AsMemory(0, (2 * Piece) + 7), stop.Token);
                        await answer.Body.FlushAsync(stop.Token);
                        await Task.Delay(100, stop.Token); // what was sent arrives before the connection is cut
                        http.Abort();
                        break;
                    case "stalls":
                        await answer.Body.WriteAsync(body.AsMemory(0, (2 * Piece) + 7), stop.Token);
                        await answer.Body.FlushAsync(stop.Token);
                        await Task.Delay(Timeout.Infinite, stop.Token);
                        break;
                    case "drips":
                        for (var i = 0; i < body.Length; i++)
                        {
                            await answer.Body.WriteAsync(body.AsMemory(i, 1), stop.Token);
                            await answer.Body.FlushAsync(stop.Token);
                            await Task.Delay(20, stop.Token);
                        }

                        break;
                    default:
                        await answer.Body.WriteAsync(body, stop.Token);
                        break;
                }
            }
            catch (OperationCanceledException)
            {
                http.Abort();
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            await _app.DisposeAsync();
            _stop.Dispose();
        }
    }

    /// <summary>A server of one file, the mirrors its grants name, and what a client sees of it.</summary>
    private sealed class Rig : IAsyncDisposable, IProgress<PaceHeard>
    {
        private readonly List<IDisposable> _transports = [];
        private readonly List<BadMirror> _mirrors = [];
        private Served _served = null!;

        public App App { get; private set; } = null!;

        public List<GrantSource> Named { get; } = [];

        public int Grants { get; private set; }

        /// <summary>The requests for the file that the server had.</summary>
        public int Whole { get; private set; }

        /// <summary>Whether the server has lost the file.</summary>
        public bool Gone { get; set; }

        /// <summary>The index it serves in place of the file's.</summary>
        public byte[]? Index { get; set; }

        /// <summary>What the server says of its pace.</summary>
        public Pacer Pace { get; set; } = (_, _) => Task.FromResult<Pace?>(null);

        /// <summary>The server's maintenance.</summary>
        public ServerMaintenance Maintenance => _served.Server.Maintenance;

        /// <summary>What its clients hear of it.</summary>
        public List<PaceHeard> Heard { get; } = [];

        /// <summary>Told of what they hear.</summary>
        public Action<PaceHeard>? OnPace { get; set; }

        /// <summary>The time they waited.</summary>
        public TimeSpan Waited { get; private set; }

        void IProgress<PaceHeard>.Report(PaceHeard value)
        {
            Heard.Add(value);
            OnPace?.Invoke(value);
        }

        /// <summary>The seconds the client's clock is ahead.</summary>
        public double Ahead { get; set; }

        public static async Task<Rig> StartAsync()
        {
            var rig = new Rig();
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
                    Added = "2026-10-10T12:00:00Z",
                    File = string.Empty,
                },
                File);
            rig.App = await library.AddFixedChunkIndexAsync(app.Id, Piece);
            var options = Served.Options() with
            {
                Pace = (query, ct) => rig.Pace(query, ct),
                Peers = new PeersOptions
                {
                    Sources = (_, _) =>
                    {
                        rig.Grants++;
                        return Task.FromResult<IReadOnlyList<GrantSource>>([.. rig.Named]);
                    },
                },
            };
            rig._served = await Served.StartAsync(options, library, async (http, next) =>
            {
                var path = http.Request.Path.Value!;
                if (path.Contains("/files/", StringComparison.Ordinal))
                {
                    rig.Whole++;
                    if (rig.Gone)
                    {
                        http.Response.StatusCode = 404;
                        http.Response.ContentType = "application/problem+json";
                        await http.Response.WriteAsync(Say.Problem(404, "not_found"));
                        return;
                    }
                }
                else if (path.Contains("/chunks/", StringComparison.Ordinal) && rig.Index is { } index)
                {
                    http.Response.ContentType = "application/json";
                    await http.Response.Body.WriteAsync(index);
                    return;
                }

                await next(http);
            });
            return rig;
        }

        /// <summary>Names one more mirror, which behaves as <paramref name="how"/> says.</summary>
        public async Task<BadMirror> MirrorAsync(string how, byte[]? data = null, X509Certificate2? certificate = null, string? spki = null)
        {
            var mirror = await BadMirror.StartAsync(how, data ?? File, certificate);
            _mirrors.Add(mirror);
            Named.Add(new GrantSource { Url = mirror.Url, Spki = spki });
            return mirror;
        }

        public LanternClient Client(SourcePace? pace = null)
        {
            var transport = new HttpTransport();
            _transports.Add(transport);
            return new LanternClient(_served.Url, transport, new ClientOptions
            {
                Platform = "switch",
                Clock = () => (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0) + Ahead,
                OnPace = this,
            })
            {
                Sleep = (time, _) =>
                {
                    Waited += time;
                    return Task.CompletedTask;
                },
                Pace = pace ?? Short,
            };
        }

        public Sources Sources(MirrorMemory? memory = null)
        {
            var transport = new HttpSourceTransport();
            _transports.Add(transport);
            return new Sources { SourceTransport = transport, Memory = memory };
        }

        /// <summary>Reads the file with a new client, and checks that it is the server's.</summary>
        public async Task<Source> DownloadAsync(MirrorMemory? memory = null, SourcePace? pace = null)
        {
            var sink = new MemorySink();
            var from = await Client(pace).DownloadAppViaAsync(App, sink, Sources(memory));
            Assert.True(sink.Committed);
            Assert.Equal(File, sink.Bytes);
            return from;
        }

        /// <summary>Has the client's entry of the file name this index, or none.</summary>
        public void WithIndex(ChunksRef? chunks)
        {
            var entry = App.ToJson();
            entry.Remove("chunks");
            if (chunks is not null)
            {
                entry["chunks"] = chunks.ToJson();
            }

            App = App.FromJson(JsonDocument.Parse(entry.ToJsonString()).RootElement);
        }

        public async ValueTask DisposeAsync()
        {
            foreach (var transport in _transports)
            {
                transport.Dispose();
            }

            foreach (var mirror in _mirrors)
            {
                await mirror.DisposeAsync();
            }

            Maintenance.Stop();
            await _served.DisposeAsync();
        }
    }

    /// <summary>What an interrupted call left without an index is taken, and read again when it was not the file's.</summary>
    [Theory]
    [InlineData("the file's", Piece + 99, false)]
    [InlineData("another file's", 3 * Piece, true)]
    [InlineData("too long", 0, true)]
    public async Task WhatIsLeftWithoutAnIndexIsTaken(string what, int starts, bool again)
    {
        await using var rig = await Rig.StartAsync();
        rig.WithIndex(null);
        var good = await rig.MirrorAsync("good");
        byte[] left = what switch
        {
            "the file's" => File[..(Piece + 99)],
            "too long" => [.. File, .. File],
            _ => File[..(3 * Piece)],
        };
        if (what == "another file's")
        {
            left[0] ^= 1;
        }

        var sink = new MemorySink();
        sink.Preload(left);
        await rig.Client().DownloadAppViaAsync(rig.App, sink, rig.Sources());
        Assert.True(sink.Committed);
        Assert.Equal(File, sink.Bytes);
        Assert.StartsWith(FormattableString.Invariant($"bytes={starts}-"), good.Ranges[0], StringComparison.Ordinal);
        Assert.Equal(again, good.Ranges.Exists(r => r.StartsWith("bytes=0-", StringComparison.Ordinal)));
        Assert.Equal(0, rig.Whole);
    }

    // L-4.4-18: a maintenance of the server leaves its mirrors, and what they gave.
    [Fact]
    public async Task TheyGoOnInAMaintenance()
    {
        await using var rig = await Rig.StartAsync();
        var good = await rig.MirrorAsync("good");
        rig.Maintenance.Plan(new() { Open = ["peers"] });
        Assert.Equal(Source.Named, await rig.DownloadAsync()); // without the index, which is closed
        Assert.Equal(0, rig.Whole);
        Assert.True(good.Requests.Count >= 2);

        rig.Named.Clear();
        await rig.MirrorAsync("gone later");
        var (client, sink) = (rig.Client(), new MemorySink());
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.DownloadAppViaAsync(rig.App, sink, rig.Sources()));
        Assert.Equal(ProblemKind.InMaintenance, error.Kind);
        Assert.NotEmpty(sink.Bytes);
        Assert.Equal(File[..sink.Bytes.Length], sink.Bytes);
        rig.Maintenance.Stop();
        await client.HandshakeAsync();
        await client.DownloadAppViaAsync(rig.App, sink, rig.Sources());
        Assert.Equal(File, sink.Bytes);
    }

    private static SourcePace Short { get; } = new() { Range = 4 * Piece, Measure = Piece };

    /// <summary>A sink that tells of what it is given.</summary>
    private sealed class Told(Action<long> after) : IDownloadSink
    {
        public MemorySink Inner { get; } = new();

        public ValueTask<long> HeldSizeAsync(CancellationToken cancellationToken = default) => Inner.HeldSizeAsync(cancellationToken);

        public ValueTask<Stream> OpenHeldAsync(CancellationToken cancellationToken = default) => Inner.OpenHeldAsync(cancellationToken);

        public async ValueTask AppendAsync(ReadOnlyMemory<byte> chunk, CancellationToken cancellationToken = default)
        {
            await Inner.AppendAsync(chunk, cancellationToken);
            after(await Inner.HeldSizeAsync(cancellationToken));
        }

        public ValueTask ResetAsync(CancellationToken cancellationToken = default) => Inner.ResetAsync(cancellationToken);

        public ValueTask CommitAsync(CancellationToken cancellationToken = default) => Inner.CommitAsync(cancellationToken);
    }

    // L-19.7-7, L-19.1-2
    [Fact]
    public async Task TheFirstServesTheFileSentTheGrantAlone()
    {
        await using var rig = await Rig.StartAsync();
        var first = await rig.MirrorAsync("good");
        var second = await rig.MirrorAsync("good");
        Assert.Equal(Source.Named, await rig.DownloadAsync());
        Assert.Equal([Bytes(0, 262143), Bytes(262144, 524287), Bytes(524288, File.Length - 1)], first.Ranges);
        Assert.Equal((1, 0, 0), (rig.Grants, rig.Whole, second.Requests.Count));
        Assert.All(first.Requests, h => Assert.Equal(["Accept-Encoding", "Host", "Lantern-Grant", "Range", "User-Agent"], h.Keys.Order(StringComparer.Ordinal)));
    }

    // L-19.7-8, L-19.7-9, L-19.7-11
    [Theory]
    [InlineData("lies", 0)]
    [InlineData("lies late", 3)]
    [InlineData("404", 0)]
    [InlineData("429", 0)]
    [InlineData("503", 0)]
    [InlineData("500", 0)]
    [InlineData("cut", 2)]
    [InlineData("redirect", 0)]
    [InlineData("whole", 0)]
    [InlineData("gone later", 4)]
    public async Task OneThatFailsIsLeftForTheNext(string how, int kept)
    {
        await using var rig = await Rig.StartAsync();
        var bad = await rig.MirrorAsync(how);
        var good = await rig.MirrorAsync("good");
        Assert.Equal(Source.Named, await rig.DownloadAsync());
        Assert.Equal(how == "gone later" ? 2 : 1, bad.Requests.Count);
        Assert.StartsWith(FormattableString.Invariant($"bytes={kept * Piece}-"), good.Ranges[0], StringComparison.Ordinal);
        Assert.Equal(0, rig.Whole);
    }

    // Annex B.2: passed by for the time it says, the server serving meanwhile, then asked again
    [Fact]
    public async Task OneThatSaysLaterIsAskedAgainThen()
    {
        await using var rig = await Rig.StartAsync();
        var mirror = await rig.MirrorAsync("later once");
        var time = new SourceTests.Hand();
        rig.OnPace = _ => time.Now += TimeSpan.FromSeconds(3); // as long as each request takes
        await rig.DownloadAsync(new MirrorMemory(time));
        Assert.Equal([Source.Server, Source.Server, Source.Named], rig.Heard.Select(h => h.Source));
        Assert.Equal(2, mirror.Requests.Count);
        Assert.Equal(TimeSpan.Zero, rig.Waited); // the server served: nobody waited
    }

    // Annex B.2: from the last chunk checked, and its pace is told meanwhile
    [Theory]
    [InlineData(null, false)]
    [InlineData("404", false)]
    [InlineData("404", true)]
    public async Task TheServerIsWaitedForWhenItSaysLater(string? how, bool seeds)
    {
        await using var rig = await Rig.StartAsync();
        if (how is not null)
        {
            await rig.MirrorAsync(how);
        }

        var asked = 0;
        var time = new SourceTests.Hand();
        rig.OnPace = h => time.Now += h.Wait < TimeSpan.FromSeconds(1) ? h.Wait : TimeSpan.FromSeconds(1);
        rig.Pace = (_, _) => ++asked < 4
            ? throw ServerProblemException.SlowDown(2, "Later.").WithHeader("Lantern-Pace", "busy")
            : Task.FromResult<Pace?>(new Pace("cold"));
        if (seeds)
        {
            var sink = new MemorySink();
            var report = await rig.Client().DownloadAppWithSeedsAsync(rig.App, sink, [File[..(5 * Piece)]], rig.Sources(new MirrorMemory(time)), null);
            Assert.Equal(5 * Piece, report!.Reused);
            Assert.Equal(File, sink.Bytes);
        }
        else
        {
            await rig.DownloadAsync(new MirrorMemory(time));
        }

        Assert.Equal(4, asked);
        Assert.True(rig.Waited >= TimeSpan.FromSeconds(5.9), rig.Waited.ToString());
        Assert.All(rig.Heard.Where(h => h.Wait > TimeSpan.Zero), h => Assert.Equal((Source.Server, new Pace("busy")), (h.Source, h.Pace)));
        Assert.Equal(new PaceHeard(rig.App.Sha256, Source.Server, new Pace("cold"), TimeSpan.Zero), rig.Heard[^1]);
    }

    // Annex B.2: a time that nobody waits for is the application's to know, asked of the server once
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AServerThatSaysMuchLaterIsAskedOnce(bool seeds)
    {
        await using var rig = await Rig.StartAsync();
        await rig.MirrorAsync("404");
        var asked = 0;
        rig.Pace = (_, _) =>
        {
            asked++;
            throw ServerProblemException.SlowDown(7200, "Tomorrow.");
        };
        var sink = new MemorySink();
        var error = await Assert.ThrowsAsync<ProblemException>(() => seeds
            ? rig.Client().DownloadAppWithSeedsAsync(rig.App, sink, [File[..(5 * Piece)]], rig.Sources(), null)
            : rig.Client().DownloadAppViaAsync(rig.App, sink, rig.Sources()));
        Assert.Equal((7200L, 1, TimeSpan.Zero), (error.RetryAfter, asked, rig.Waited));
        Assert.Empty(sink.Bytes);
    }

    // L-6.7-6
    [Fact]
    public async Task AMirrorKnowsNoAccount()
    {
        await using var rig = await Rig.StartAsync();
        (await rig.MirrorAsync("good")).Pace = "limited;on=account;for=60";
        await rig.DownloadAsync();
        Assert.All(rig.Heard, h => Assert.Equal((Source.Named, new Pace("limited", null, 60)), (h.Source, h.Pace)));
        Assert.Equal(3, rig.Heard.Count);
    }

    // L-19.7-3, L-19.7-11
    [Theory]
    [InlineData("lies")]
    [InlineData("404")]
    [InlineData("cut")]
    [InlineData("403")]
    public async Task TheServerIsTheLast(string how)
    {
        await using var rig = await Rig.StartAsync();
        BadMirror[] bad = [await rig.MirrorAsync(how), await rig.MirrorAsync(how)];
        Assert.Equal(Source.Server, await rig.DownloadAsync());
        Assert.All(bad, m => Assert.InRange(m.Requests.Count, 1, 2));
    }

    // L-19.7-10
    [Fact]
    public async Task ALiarIsLeftForAnHour()
    {
        await using var rig = await Rig.StartAsync();
        var liar = await rig.MirrorAsync("lies");
        var gone = await rig.MirrorAsync("404");
        var good = await rig.MirrorAsync("good");
        var time = new SourceTests.Hand();
        var memory = new MirrorMemory(time);
        await rig.DownloadAsync(memory);
        await rig.DownloadAsync(memory);
        Assert.Equal((1, 2, 6), (liar.Requests.Count, gone.Requests.Count, good.Requests.Count));
        time.Now += TimeSpan.FromSeconds(3601);
        await rig.DownloadAsync(memory);
        Assert.Equal(2, liar.Requests.Count);
    }

    // L-19.7-12
    [Fact]
    public async Task A403AsksForAnotherGrantOnce()
    {
        await using var rig = await Rig.StartAsync();
        var mirror = await rig.MirrorAsync("forbidden once");
        Assert.Equal(Source.Named, await rig.DownloadAsync());
        Assert.Equal((2, 4), (rig.Grants, mirror.Requests.Count));
        Assert.Equal(Bytes(0, 262143), mirror.Ranges[1]);
    }

    // L-19.7-12: the sources of the new answer are those followed.
    [Fact]
    public async Task AGrantAboutToExpireIsRenewed()
    {
        await using var rig = await Rig.StartAsync();
        var first = await rig.MirrorAsync("good");
        var second = await rig.MirrorAsync("good");
        rig.Named.RemoveAt(1);
        var sink = new Told(held =>
        {
            if (held == 4 * Piece)
            {
                rig.Named[0] = new GrantSource { Url = second.Url };
                rig.Ahead = 580; // of the 600 the grant lives
            }
        });
        Assert.Equal(Source.Named, await rig.Client().DownloadAppViaAsync(rig.App, sink, rig.Sources()));
        Assert.Equal(File, sink.Inner.Bytes);
        Assert.Equal((2, 1, 2), (rig.Grants, first.Requests.Count, second.Requests.Count));
    }

    // L-19.7-11
    [Theory]
    [InlineData("stalls", 2)]
    [InlineData("drips", 0)]
    public async Task OneThatStallsOrDripsIsLeft(string how, int kept)
    {
        await using var rig = await Rig.StartAsync();
        await rig.MirrorAsync(how);
        var good = await rig.MirrorAsync("good");
        var before = System.Diagnostics.Stopwatch.StartNew();
        await rig.DownloadAsync(pace: Short with { Silence = TimeSpan.FromSeconds(1) });
        Assert.True(before.Elapsed < TimeSpan.FromSeconds(9), before.Elapsed.ToString()); // before the usual ten
        Assert.StartsWith(FormattableString.Invariant($"bytes={kept * Piece}-"), good.Ranges[0], StringComparison.Ordinal);
    }

    // L-19.7-20
    [Fact]
    public async Task TheFirstThreeAreMeasuredWithBytesNeededAnyway()
    {
        await using var rig = await Rig.StartAsync();
        List<BadMirror> mirrors = [];
        for (var i = 0; i < 4; i++)
        {
            mirrors.Add(await rig.MirrorAsync("good"));
        }

        var memory = new MirrorMemory();
        var pace = Short with { MeasureFrom = Piece };
        await rig.DownloadAsync(memory, pace);
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(Bytes(i * Piece, ((i + 1) * Piece) - 1), mirrors[i].Ranges[0]);
        }

        Assert.Empty(mirrors[3].Requests);
        var ranges = mirrors.SelectMany(m => m.Ranges).ToList();
        Assert.Equal(File.Length, ranges.Sum(r => r[6..].Split('-') is [var a, var b] ? int.Parse(b, CultureInfo.InvariantCulture) - int.Parse(a, CultureInfo.InvariantCulture) + 1 : 0));
        await rig.DownloadAsync(memory, pace);
        Assert.Equal(ranges.Count + 3, mirrors.Sum(m => m.Requests.Count)); // no measure again
    }

    // L-19.7-9
    [Fact]
    public async Task AFileWithoutAnIndexIsCheckedAtItsEnd()
    {
        await using var rig = await Rig.StartAsync();
        rig.WithIndex(null);
        var liar = await rig.MirrorAsync("lies late");
        var good = await rig.MirrorAsync("good");
        Assert.Equal(Source.Named, await rig.DownloadAsync());
        Assert.Equal(3, liar.Requests.Count);
        Assert.StartsWith("bytes=0-", good.Ranges[0], StringComparison.Ordinal);

        // The two gave some of it: the server, then, and none is called a liar
        rig.Named.Reverse();
        good.How = "cut";
        var memory = new MirrorMemory();
        Assert.Equal(Source.Server, await rig.DownloadAsync(memory));
        Assert.Equal(0, memory.Counts.Liars);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WhatWasCheckedIsNotReadAgain(bool onDisk)
    {
        await using var rig = await Rig.StartAsync();
        var good = await rig.MirrorAsync("good");
        var folder = Directory.CreateTempSubdirectory("lantern-route");
        try
        {
            var path = Path.Combine(folder.FullName, "got.nsp");
            var held = File[..((5 * Piece) + 99)];
            var memory = new MemorySink();
            memory.Preload(held);
            await System.IO.File.WriteAllBytesAsync(path + ".part", held);
            await rig.Client().DownloadAppViaAsync(rig.App, onDisk ? new FileSink(path) : memory, rig.Sources());
            Assert.Equal(File, onDisk ? await System.IO.File.ReadAllBytesAsync(path) : memory.Bytes);
            Assert.StartsWith(Bytes(5 * Piece, 0)[..^1], good.Ranges[0], StringComparison.Ordinal);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    // A sink that cannot drop the end of what it holds starts again.
    [Fact]
    public async Task ASinkThatDoesNotTruncateIsReadFromTheStart()
    {
        await using var rig = await Rig.StartAsync();
        var good = await rig.MirrorAsync("good");
        var sink = new Told(_ => { });
        sink.Inner.Preload(File.AsSpan(0, (5 * Piece) + 99));
        await rig.Client().DownloadAppViaAsync(rig.App, sink, rig.Sources());
        Assert.Equal(File, sink.Inner.Bytes);
        Assert.StartsWith("bytes=0-", good.Ranges[0], StringComparison.Ordinal);
    }

    // Every source and the server failed: the server's answer, and the checked part kept for the next call.
    [Fact]
    public async Task TheServerSaysTheLastWord()
    {
        await using var rig = await Rig.StartAsync();
        var cut = await rig.MirrorAsync("cut");
        rig.Gone = true;
        var sink = new MemorySink();
        var error = await Assert.ThrowsAsync<ProblemException>(() => rig.Client().DownloadAppViaAsync(rig.App, sink, rig.Sources()));
        Assert.Equal(404, error.Status);
        Assert.Equal(File[..(2 * Piece)], sink.Bytes);
        Assert.False(sink.Committed);
        Assert.Single(cut.Requests);
    }

    [Fact]
    public async Task WhatTheSinkThrowsEndsTheDownloadAndBlamesNoMirror()
    {
        await using var rig = await Rig.StartAsync();
        var mirror = await rig.MirrorAsync("good");
        var second = await rig.MirrorAsync("good");
        var sink = new Told(_ => throw new InvalidOperationException("the disk"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => rig.Client().DownloadAppViaAsync(rig.App, sink, rig.Sources()));
        Assert.Single(mirror.Requests);
        Assert.Empty(second.Requests);
    }

    [Fact]
    public async Task ACancelledDownloadAsksNothingMore()
    {
        await using var rig = await Rig.StartAsync();
        await rig.MirrorAsync("good");
        var second = await rig.MirrorAsync("good");
        using var stop = new CancellationTokenSource();
        var sink = new Told(_ => stop.Cancel());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => rig.Client().DownloadAppViaAsync(rig.App, sink, rig.Sources(), stop.Token));
        Assert.Equal((0, 0), (second.Requests.Count, rig.Whole));
    }

    [Fact]
    public async Task WithoutATransportForThemNoGrantIsAsked()
    {
        await using var rig = await Rig.StartAsync();
        var mirror = await rig.MirrorAsync("good");
        var sink = new MemorySink();
        var client = rig.Client();
        await client.HandshakeAsync();
        Assert.Equal(Source.Server, await client.DownloadAppViaAsync(rig.App, sink, new Sources()));
        Assert.Equal((0, 0), (rig.Grants, mirror.Requests.Count));
    }

    // L-19.7-6, L-19.7-18
    [Fact]
    public async Task TheSpkiStandsInForTheCaStore()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=A mirror of the tests", key, HashAlgorithmName.SHA256);
        using var signed = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(-1)); // expired, and of no name
        using var certificate = X509CertificateLoader.LoadPkcs12(signed.Export(X509ContentType.Pfx), null);
        await using var rig = await Rig.StartAsync();
        var unvouched = await rig.MirrorAsync("good", certificate: certificate);
        var impostor = await rig.MirrorAsync("good", certificate: certificate, spki: string.Concat(Enumerable.Repeat("4a", 32)));
        var right = await rig.MirrorAsync("good", certificate: certificate, spki: Spki.Sha256(certificate.RawData));
        Assert.Equal(Source.Named, await rig.DownloadAsync());
        Assert.Equal((0, 0, 3), (unvouched.Requests.Count, impostor.Requests.Count, right.Requests.Count));
    }

    // L-22.5-1, L-22.5-2, L-22.5-4
    [Fact]
    public async Task AnInstallerGetsCheckedChunksWhoeverSentThem()
    {
        await using var rig = await Rig.StartAsync();
        await rig.MirrorAsync("lies late");
        await rig.MirrorAsync("cut");
        var client = rig.Client();
        List<byte[]> chunks = [];
        await foreach (var chunk in client.ReadAppCheckedAsync(rig.App, rig.Sources()))
        {
            chunks.Add(chunk.ToArray());
        }

        Assert.Equal(11, chunks.Count);
        Assert.All(chunks.Take(10), c => Assert.Equal(Piece, c.Length));
        Assert.Equal(File, chunks.SelectMany(c => c));
        await foreach (var chunk in client.ReadAppCheckedAsync(rig.App)) // from the server alone
        {
            Assert.Equal(Piece, chunk.Length);
            break; // a caller may stop
        }

        rig.WithIndex(null);
        var none = client.ReadAppCheckedAsync(rig.App, rig.Sources()).GetAsyncEnumerator();
        await Assert.ThrowsAsync<DocumentException>(async () => await none.MoveNextAsync());
    }

    // L-22.5-3
    [Fact]
    public async Task AWrongIndexIsFoundAtTheEnd()
    {
        await using var rig = await Rig.StartAsync();
        var other = (byte[])File.Clone();
        other[^1] ^= 1;
        var (_, raw) = await ChunkRules.BuildFixedIndexAsync(new MemoryStream(other), Piece);
        rig.Index = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(raw).Replace(Digests.Sha256Hex(other), rig.App.Sha256, StringComparison.Ordinal));
        rig.WithIndex(ChunkRules.ChunksRefFor(rig.App.Chunks!.Url, rig.Index));
        await rig.MirrorAsync("good", other);
        long size = 0;
        await Assert.ThrowsAsync<IntegrityException>(async () =>
        {
            await foreach (var chunk in rig.Client().ReadAppCheckedAsync(rig.App, rig.Sources()))
            {
                size += chunk.Length;
            }
        });
        Assert.Equal(other.Length, size);
        Assert.Equal(Source.Server, await rig.DownloadAsync()); // the whole file, read from the server
    }

    // L-22.3-3: an update reads what it lacks from the mirrors too, and goes on from the last chunk checked.
    [Fact]
    public async Task AnUpdateReadsWhatItLacksFromTheSources()
    {
        await using var rig = await Rig.StartAsync();
        var cut = await rig.MirrorAsync("cut");
        var good = await rig.MirrorAsync("good");
        var older = (byte[])File.Clone();
        foreach (var at in new[] { 4, 5, 6, 7 })
        {
            older[at * Piece] ^= 1;
        }

        var sink = new MemorySink();
        var report = await rig.Client().DownloadAppWithSeedsAsync(rig.App, sink, [older], rig.Sources(), null);
        Assert.Equal(4 * Piece, report!.Read);
        Assert.Equal(File, sink.Bytes);
        Assert.Single(cut.Requests);
        Assert.Equal([Bytes(6 * Piece, (8 * Piece) - 1)], good.Ranges);
        Assert.Equal(0, rig.Whole);

        // Nothing to reuse: the whole file, from the same places
        Assert.Null(await rig.Client().DownloadAppWithSeedsAsync(rig.App, sink = new MemorySink(), [[1, 2, 3]], rig.Sources(), null));
        Assert.Equal(File, sink.Bytes);
        Assert.Equal(0, rig.Whole);
    }

    [Fact]
    public async Task APackageComesFromTheSourcesToo()
    {
        await using var rig = await Rig.StartAsync();
        var mirror = await rig.MirrorAsync("good");
        const string Path = "/switch/org.example.paperlamp/org.example.paperlamp.nro";
        var package = new Package
        {
            Format = "nro",
            File = rig.App.File,
            Size = rig.App.Size,
            Sha256 = rig.App.Sha256,
            Chunks = rig.App.Chunks,
            ManifestSha256 = HomebrewRules.ManifestDigest([new ManifestEntry { Path = Path, Size = rig.App.Size, Sha256 = rig.App.Sha256 }]),
            Path = Path,
        };
        var entry = new Homebrew
        {
            Id = "org.example.paperlamp",
            Platform = "switch",
            Kind = "app",
            Name = "Paper Lamp",
            Author = "Noor",
            Version = "1.0.0",
            Build = 1,
            Package = package,
        };
        var sink = new MemorySink();
        Assert.Equal(Source.Named, await rig.Client().DownloadPackageViaAsync(entry, package, sink, rig.Sources()));
        Assert.Equal(File, sink.Bytes);
        Assert.Equal(3, mirror.Requests.Count);
    }
}
