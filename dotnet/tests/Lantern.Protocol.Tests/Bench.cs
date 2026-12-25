// SPDX-License-Identifier: MIT

using Lantern.Demo;
using Lantern.Server;
using Microsoft.AspNetCore.Http;

namespace Lantern.Tests;

/// <summary>A server, a client of it, what the client asked, and their time: nothing sleeps.</summary>
internal sealed class Bench : IAsyncDisposable, IProgress<PaceHeard>
{
    public const string Reader = "et_reader-0123456789";
    public const string Owner = "et_owner-0123456789";
    public const int Piece = 65536;

    /// <summary>The bytes of the file it serves.</summary>
    public static readonly byte[] File = DemoLibrary.Blob("a file of a server in maintenance", (10 * Piece) + 123);

    private readonly List<HttpTransport> _transports = [];
    private readonly List<string> _asked = [];
    private readonly Lock _gate = new();
    private DateTimeOffset _at = DateTimeOffset.UtcNow;
    private TimeSpan _slept;
    private Served _served = null!;

    public ServerMaintenance Maintenance { get; private set; } = null!;

    /// <summary>A line for its files, which has one turn and two passes; <c>null</c> without one.</summary>
    public DemoLine? Line { get; private set; }

    public LanternServer Server => _served.Server;

    public LanternClient Client { get; private set; } = null!;

    /// <summary>The ranges asked of the files.</summary>
    public List<string> Ranges { get; } = [];

    /// <summary>What the requests for files said of the line.</summary>
    public List<string> CanWait { get; } = [];

    public List<TimeSpan> Heard { get; } = [];

    /// <summary>Done at each sleep of the client.</summary>
    public Func<Task>? OnSleep { get; set; }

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

    public static async Task<Bench> StartAsync(ClientOptions? options = null, bool chunks = false, bool line = false)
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
        bench.Line = line ? new DemoLine(1, 2, () => bench.Now) : null;
        bench._served = await Served.StartAsync(
            Served.Options() with
            {
                Auth = new ServerAuth(accounts, tokens) { BearerOnly = true, Admin = accounts },
                Saves = new SaveOptions(new MemorySaves()),
                Requests = new MemoryRequests(),
                Events = new EventOptions(),
                Peers = new PeersOptions(),
                Maintenance = bench.Maintenance,
                Queue = bench.Line,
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
                        bench.CanWait.Add(http.Request.Headers[QueueRules.Header].ToString());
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

    public async Task SleepAsync(TimeSpan time, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            _slept += time;
            _at += time;
        }

        if (OnSleep is { } done)
        {
            await done();
        }

        cancellationToken.ThrowIfCancellationRequested();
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

    void IProgress<PaceHeard>.Report(PaceHeard value)
    {
        lock (_gate)
        {
            Heard.Add(value.Wait);
        }
    }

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
