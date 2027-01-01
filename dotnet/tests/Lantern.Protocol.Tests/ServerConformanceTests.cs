// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Lantern.Demo;
using Lantern.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// The specification's conformance suite (spec/conformance/run.py) against the demo server over loopback, as a library
/// served to everyone. It needs a Python with <c>jsonschema</c> and <c>referencing</c> (spec/tools/requirements.txt):
/// <c>LANTERN_PYTHON</c> names it, and the test does nothing without it.
/// </summary>
public sealed partial class ServerConformanceTests
{
    /// <summary>The conformance levels the demo server reaches (SPEC.md § 17): tools/site_data.py reads them from here for the site.</summary>
    public const string Levels = "Lantern Core +titles +homebrew +saves +cheats +requests +account +messages +admin +events +peers +sync +encrypted_saves +app_backups +telemetry +deltas +offline +groups";

    /// <summary>The levels reached without a token.</summary>
    public const string AnonymousLevels = "Lantern Core +titles +homebrew +cheats +peers +deltas";

    private static readonly string[] Required =
    [
        "handshake.well-known", "handshake.v1", "handshake.platforms", "handshake.about", "auth.unknown-token", "apps.list", "files.range", "files.pace", "cors.preflight",
        "changes.token", "changes.bad-token", "titles.known", "titles.unknown", "titles.bulk", "titles.bulk-limit", "titles.images", "titles.changes",
        "titles.bad-token", "homebrew.entries", "homebrew.pages", "homebrew.filters", "homebrew.packages", "homebrew.manifests", "homebrew.updates",
        "homebrew.updates-platform", "homebrew.unknown", "cheats.sets", "cheats.text", "cheats.unknown", "schema.refused.homebrew",
        "compression.json", "compression.etag", "peers.handshake", "peers.grant", "deltas.index", "deltas.cut", "deltas.route", "deltas.update",
        "cache.immutable", "events.stream", "events.bad-token", "events.limit",
        "queue.look", "queue.file", "queue.leave", "queue.older", "queue.cleanup",
    ];

    /// <summary>The checks that pass only with a token that may write cheat sets, save, ask and administer.</summary>
    private static readonly string[] RequiredWithWrite =
    [
        "cheats.write-cycle", "saves.limits", "saves.list", "saves.no-platform", "saves.upload", "saves.read", "saves.upload-digest",
        "saves.upload-too-large", "saves.single", "saves.lineage", "saves.heads", "saves.cleanup", "e2e.upload", "requests.list", "requests.create", "requests.delete",
        "admin.refused", "admin.users", "admin.pairings", "admin.rating-cap", "admin.refuse", "admin.devices", "admin.invitations",
        "admin.requests", "admin.users-write", "admin.users-delete", "invitations.rate-limit", "schema.refused.saves", "schema.refused.requests",
        "events.resume", "events.heartbeat", "events.revoked", "events.long-poll", "events.rating-cap", "sync.overview", "sync.write",
        "sync.future", "sync.if-match", "sync.generation", "sync.installed", "sync.malformed", "sync.limits",
        "account.view", "account.own", "account.devices", "account.activity", "account.download", "account.device", "account.sign-out",
        "messages.limits", "messages.list", "messages.write", "messages.admin", "messages.event", "messages.refused", "messages.rate-limit",
        "messages.parts", "messages.quiet", "messages.image", "messages.answer", "messages.views",
        "app-backups.limits", "app-backups.list", "app-backups.refused", "app-backups.cycle", "app-backups.parts", "app-backups.erase",
        "offline.handshake", "offline.permit", "offline.files", "offline.withdrawn", "offline.card", "offline.holder",
        "offline.restart", "offline.restart-withdrawn", "offline.restart-card", "features.offline",
        "peer.refused", "peer.serves", "peer.rate", "peer.discovery",
        "pairing.state",
        "groups.bound", "groups.cycle", "groups.refused", "groups.erase",
    ];

    /// <summary>The checks of the telemetry of a server that makes every use of it.</summary>
    private static readonly string[] RequiredOfTelemetry =
    [
        "telemetry.limits", "telemetry.list", "telemetry.refused", "telemetry.cycle", "telemetry.uses", "telemetry.stop", "telemetry.end",
        "telemetry.history", "telemetry.erase",
    ];

    private static readonly string[] Discovery = ["discovery.reply", "discovery.rate", "discovery.dns-sd"];

    /// <summary>The checks of a server that names mirrors in its grants.</summary>
    private static readonly string[] OfSources = ["peers.sources", "peers.sources-fetch"];

    /// <summary>Told without <c>on</c> to a caller who has no account.</summary>
    private static readonly Pacer Limited = (_, _) => Task.FromResult<Pace?>(new Pace("limited", "account", 3600));

    private static string? Python => Environment.GetEnvironmentVariable("LANTERN_PYTHON");

    private static string Suite()
    {
        var folder = AppContext.BaseDirectory;
        while (folder is not null && !File.Exists(Path.Combine(folder, "spec", "conformance", "run.py")))
        {
            folder = Path.GetDirectoryName(folder);
        }

        return Path.Combine(folder ?? throw new InvalidOperationException("no spec/conformance/run.py above the tests"), "spec", "conformance", "run.py");
    }

    private static async Task<string> RunAsync(IEnumerable<string> arguments)
    {
        var info = new ProcessStartInfo(Python!)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = System.Text.Encoding.UTF8,   // the suite writes "§", and Windows reads the console's code page
            StandardErrorEncoding = System.Text.Encoding.UTF8,
        };
        info.Environment["PYTHONUTF8"] = "1";
        info.ArgumentList.Add(Suite());
        foreach (var argument in arguments)
        {
            info.ArgumentList.Add(argument);
        }

        using var process = Process.Start(info)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        var text = (await output).Replace("\r\n", "\n", StringComparison.Ordinal);   // Python writes CRLF on Windows
        Assert.True(process.ExitCode == 0, text + await errors);
        return text;
    }

    private static int FreeUdpPort()
    {
        using var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)probe.Client.LocalEndPoint!).Port;
    }

    /// <summary>
    /// A mirror that the server names in its grants (§ 19.7): it serves the library's files at <c>/blobs/sha256/{hex}</c> to
    /// whoever holds a grant of the server, and refuses the others.
    /// </summary>
    private static async Task<WebApplication> BlobsAsync(MemoryLibrary library, byte[] seed)
    {
        var keys = new Dictionary<string, string> { [DemoLibrary.Uid] = SigningKey.FromSeed(seed).PublicKeyBase64 };
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0));
        var app = builder.Build();
        app.MapGet("/blobs/sha256/{sha}", async (string sha, HttpContext http) =>
        {
            var held = (await library.AppsAsync()).FirstOrDefault(a => a.Sha256 == sha);
            if (PeerRules.VerifyGrant(http.Request.Headers["Lantern-Grant"].ToString(), keys, DateTimeOffset.UtcNow.ToUnixTimeSeconds())?.Sha256 != sha || held is null)
            {
                http.Response.StatusCode = 403;
                http.Response.ContentType = "application/problem+json";
                await http.Response.WriteAsync("""{"schema":1,"status":403,"code":"forbidden","title":"This file needs a grant"}""");
                return;
            }

            http.Response.Headers["Repr-Digest"] = Digests.FormatDigest(sha);
            await using var stream = (await library.FileAsync(held.File[(held.File.LastIndexOf('/') + 1)..]))!.Open(0, held.Size);
            http.Response.ContentLength = held.Size;
            await stream.CopyToAsync(http.Response.Body);
        });
        await app.StartAsync();
        return app;
    }

    /// <summary>A console that shares the library's files over plain HTTP on loopback, and asks as <paramref name="asker"/> what was withdrawn.</summary>
    private static async Task<WebApplication> ConsoleAsync(LanternLibrary library, SigningKey grants, LanternClient asker)
    {
        string? kept = null; // the file a console keeps: nothing else goes through a restart
        async Task<ConsolePeer> StartAsync(Func<CancellationToken, Task<WithdrawnAnswer>> ask)
        {
            var console = await ConsolePeer.OfAsync(library, grants, rate: 10);
            console.Holder = new Holder(new HolderOptions
            {
                Uid = DemoLibrary.Uid,
                Key = grants.PublicKey,
                Ask = ask,
                Kept = kept is null ? null : HolderState.FromJson(JsonDocument.Parse(kept).RootElement),
                Save = state =>
                {
                    kept = state.ToJson().ToJsonString();
                    return Task.CompletedTask;
                },
            });
            console.Card = console.Holder.Card;
            return console;
        }

        static Task<WithdrawnAnswer> AwayAsync(CancellationToken stop) => Task.FromResult(new WithdrawnAnswer());

        await asker.HandshakeAsync(); // now that it is paired
        var peer = await StartAsync(asker.AskWithdrawnAsync);
        peer.Card = peer.Holder!.Card = await asker.ShareCardAsync(ConsolePeer.Uid, string.Concat(Enumerable.Repeat("ab", 32)));
        Assert.True(await peer.Holder.FollowAsync());
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0));
        var app = builder.Build();
        app.Run(async http =>
        {
            if (http.Request.Path.Value!.StartsWith("/restart/", StringComparison.Ordinal))
            {
                var again = await StartAsync(http.Request.Path == "/restart/up" ? asker.AskWithdrawnAsync : AwayAsync);
                await again.Holder!.FollowAsync();
                peer = again;
                http.Response.StatusCode = StatusCodes.Status204NoContent;
                return;
            }

            var headers = new Headers();
            foreach (var (name, value) in http.Request.Headers)
            {
                headers.Set(name, value.ToString());
            }

            var reply = await peer.HandleAsync(new ServerRequest(http.Request.Method, http.Request.Path.Value!)
            {
                Query = http.Request.QueryString.Value!.TrimStart('?'),
                Headers = headers,
                Remote = http.Connection.RemoteIpAddress!.ToString(),
            });
            http.Response.StatusCode = reply.Status;
            foreach (var (name, value) in reply.Headers.Entries)
            {
                http.Response.Headers[name] = value;
            }

            await http.Response.Body.WriteAsync(await reply.BytesAsync());
        });
        await app.StartAsync();
        return app;
    }

    private static PeersOptions Naming(WebApplication blobs, byte[] seed) => new()
    {
        Seed = seed,
        Sources = (query, _) => Task.FromResult(LanternServer.Spread([new GrantSource { Url = blobs.Urls.First() + "/blobs/sha256/" + query.Sha256 }], query)),
    };

    /// <summary>With the chunk indexes by <c>lantern-cdc-1</c> (§ 22.2), then by <c>lantern-fixed-1</c> (§ 22.4).</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheSuitePassesOverTheDemoLibraryServedToEveryone(bool fixedChunks)
    {
        if (Python is null)
        {
            return; // LANTERN_PYTHON is not set
        }

        var library = DemoLibrary.Create();
        if (fixedChunks)
        {
            foreach (var app in await library.AppsAsync())
            {
                await library.AddFixedChunkIndexAsync(app.Id);
            }
        }

        var seed = SHA256.HashData("a grant key of the tests"u8);
        await using var blobs = await BlobsAsync(library, seed);
        await using var served = await Served.StartAsync(
            Served.Options() with { About = DemoAbout.About, Events = new EventOptions(), Peers = Naming(blobs, seed), Pace = Limited, Queue = new DemoLine(1000) }, library);

        // LAN discovery: the UDP responder and the DNS-SD advertiser, answering on loopback ports the test chooses
        // (no group is joined)
        await using var responder = DiscoveryResponder.Start(
            served.Server.Uid, served.Server.Name, served.Server.Base, served.Port, port: 0, host: IPAddress.Loopback);
        var mdns = FreeUdpPort();
        await using var advertiser = await DnssdAdvertiser.StartAsync(
            served.Server.Name,
            served.Port,
            new Dictionary<string, string> { ["uid"] = served.Server.Uid, ["path"] = served.Server.Base, ["v"] = "1" },
            addresses: ["127.0.0.1"],
            multicast: false,
            mdnsPort: mdns,
            host: IPAddress.Loopback,
            ipVersion: IpVersion.V4);
        var output = await RunAsync(
        [
            served.Url, "--origin", DemoLibrary.Origin, "--discover", "127.0.0.1", "--discover-port", responder.Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "--fetch-mirrors", "--dns-sd", "127.0.0.1:" + mdns.ToString(System.Globalization.CultureInfo.InvariantCulture),
        ]);
        Assert.Matches(Passed(), output);
        Assert.Contains("Levels reached (SPEC.md § 17, draft 0.12): " + AnonymousLevels + "\n", output, StringComparison.Ordinal);
        foreach (var id in Required.Concat(Discovery).Concat(OfSources).Append("cheats.write"))
        {
            var lines = output.Split('\n').Where(l => Regex.IsMatch(l, @"^\w+\s+§ \S+\s+" + Regex.Escape(id) + @"\s")).ToList();

            // A check the suite runs more than once passes each time; one it does not run for this server is not here
            if (Discovery.Contains(id) || OfSources.Contains(id))
            {
                Assert.NotEmpty(lines);
            }

            Assert.All(lines, l => Assert.StartsWith("PASS", l, StringComparison.Ordinal));
        }
    }

    /// <summary>With everything the server keeps in memory, then in files.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheSuitePassesOverAPrivateLibraryWithAPairedDevicesTokenAndKey(bool inFile)
    {
        if (Python is null)
        {
            return; // LANTERN_PYTHON is not set
        }

        using var stores = new Stores(inFile);
        var seed = SHA256.HashData("a grant key of the tests"u8);
        await stores.Admin.CreateUserAsync(new AccountInfo("mila", ["library", "cheats.write", "saves", "requests", "admin", "sync.read", "sync.write", "account", "messages", "app_backups", "groups"]));
        await using var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(stores.Accounts, stores.Tokens) { PairInterval = 1, Admin = stores.Admin },
            Queue = new DemoLine(1000),
            Saves = new SaveOptions(stores.Saves),
            AppBackups = new AppBackupOptions(stores.AppBackups) { Mode = AppBackupsMode.Open, Parts = AppBackupPartsAsked.Required }, // L-9.5-32, L-9.5-33
            Requests = stores.Requests,
            Activity = stores.Activity,
            Messages = stores.Messages,
            MessageParts = new MessageParts(),
            Groups = new GroupOptions(stores.Groups),
            Telemetry = stores.Telemetry,
            TelemetrySettings = new TelemetrySettings { Uses = TelemetryRules.Uses },
            Sync = stores.Sync,
            About = DemoAbout.About,
            Events = new EventOptions { Store = stores.Events },
            Peers = new PeersOptions { Seed = seed },
            Offline = new OfflineOptions { Store = stores.Offline, Settings = new OfflineSettings { Peers = true } },
            Pace = Limited,
        }, DemoLibrary.Create(journal: stores.Journal));
        var key = SigningKey.FromSeed([.. Enumerable.Range(0, 32).Select(i => (byte)(7 * i + 1))]);
        using var transport = new HttpTransport();
        var device = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
        var pairing = await device.PairAsync("Conformance console", ["library", "cheats.write", "saves", "requests", "admin", "sync.read", "sync.write", "account", "messages", "app_backups", "groups"], new PairOptions { Key = key });
        await served.Server.ApprovePairingAsync(served.Server.PendingPairings().Single().Id, "mila");
        await Task.Delay(1100);
        var token = (await device.PollPairingAsync(pairing))!;
        await using var console = await ConsoleAsync(served.Library, SigningKey.FromSeed(seed), device);
        var consoles = new Uri(console.Urls.First());
        using var socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        await using var responder = DiscoveryResponder.Start(
            served.Server.Uid, served.Server.Name, served.Server.Base, served.Port, port: 0, host: IPAddress.Loopback);
        using var stop = new CancellationTokenSource();
        var announcing = ConsolePeer.AnnounceAsync(socket, consoles.Port, stop.Token);
        var folder = Directory.CreateTempSubdirectory("lantern-key");
        try
        {
            var keyFile = Path.Combine(folder.FullName, "device.key");
            await File.WriteAllTextAsync(keyFile, key.SeedBase64);
            var output = await RunAsync(
            [
                served.Url, "--origin", DemoLibrary.Origin, "--admin-writes", "--token", token.Token, "--key", keyFile,
                "--peer", consoles.GetLeftPart(UriPartial.Authority) + DemoLibrary.Base, "--peer-offline",
                "--peer-restart", consoles.GetLeftPart(UriPartial.Authority) + "/restart",
                "--discover", "127.0.0.1", "--discover-port", responder.Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "--peer-discover-port", ((IPEndPoint)socket.Client.LocalEndPoint!).Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ]);
            Assert.Matches(Passed(), output);
            Assert.DoesNotContain("FAIL", output, StringComparison.Ordinal);
            Assert.Contains("Levels reached (SPEC.md § 17, draft 0.12): " + Levels + "\n", output, StringComparison.Ordinal);
            foreach (var id in Required.Concat(RequiredWithWrite).Concat(RequiredOfTelemetry))
            {
                var lines = output.Split('\n').Where(l => Regex.IsMatch(l, @"^\w+\s+§ \S+\s+" + Regex.Escape(id) + @"\s")).ToList();
                Assert.True(lines.Count > 0 || Required.Contains(id), id + " did not run:\n" + output);
                Assert.All(lines, l => Assert.StartsWith("PASS", l, StringComparison.Ordinal));
            }
        }
        finally
        {
            await stop.CancelAsync();
            await announcing;
            folder.Delete(recursive: true);
        }
    }

    /// <summary>
    /// The telemetry with other uses than every one, for an account that has an entry of the use <c>view</c>, offered before.
    /// L-5.10-5, L-5.10-23, L-5.10-36, L-5.10-43
    /// </summary>
    [Theory]
    [InlineData("view history")]
    [InlineData("statistics")]
    [InlineData("")]
    public async Task TheSuitePassesWithOtherSettingsOfTelemetry(string uses)
    {
        if (Python is null)
        {
            return; // LANTERN_PYTHON is not set
        }

        const string Token = "fictional-token-of-mila-0123456789abcdef";
        string[] scopes = ["library", "account"], made = uses.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("mila", scopes));
        var tokens = new MemoryTokens();
        await tokens.InsertAsync(
            TokenStore.Hash(Token), new TokenRecord { Id = "d_1", Account = "mila", Device = "console", Scopes = scopes, Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
        var settings = new TelemetrySettings { Uses = ["view"], HistoryDays = null, Size = 1 << 16 };
        await using var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(accounts, tokens) { BearerOnly = true },
            Telemetry = new MemoryTelemetry(),
            TelemetrySettings = settings,
        });
        using var transport = new HttpTransport();
        var client = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
        client.SetToken(Token);
        var agreed = (await client.PlanTelemetryAsync()).Answered(["system"], ["view"]);
        var document = (await client.PlanTelemetryAsync(agreed)).Document(
            new ClientApp { Name = "ExampleShelf", Version = "2.7.0" }, new TelemetryContent { System = new TelemetrySystem { Model = "switch-oled" } });
        await client.SendTelemetryAsync("k7Xc2Rj9TqLw4VbZs81NfA", "org.example.exampleshelf", document!, agreed);
        await served.Server.Telemetry!.SetSettingsAsync(settings with { Uses = made });

        var output = await RunAsync([served.Url, "--token", Token]);
        Assert.Matches(Passed(), output);
        bool Ran(string id) => Regex.IsMatch(output, @"(?m)^PASS\s+§ \S+\s+" + Regex.Escape(id) + @"\s");
        Assert.True(Ran("telemetry.list"), output);
        Assert.Equal(made.Length > 0, Ran("telemetry.cycle"));
        Assert.Equal(!made.Contains("view"), output.Contains("1 entries, 1 without a use in effect", StringComparison.Ordinal));
    }

    /// <summary>
    /// A server that requires a section and a use of telemetry, and proposes another (SPEC.md § 5.10): the suite says
    /// <c>agreed</c> in its own pairings. L-4.2-19, L-5.2-19, L-5.10-65, L-5.10-66, L-5.10-68, L-5.10-73, L-5.10-74
    /// </summary>
    [Fact]
    public async Task TheSuitePassesAServerThatRequires()
    {
        if (Python is null)
        {
            return; // LANTERN_PYTHON is not set
        }

        const string Token = "fictional-token-of-mila-0123456789abcdef";
        string[] scopes = ["library", "account"];
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("mila", scopes));
        var tokens = new MemoryTokens();
        await tokens.InsertAsync(
            TokenStore.Hash(Token), new TokenRecord { Id = "d_1", Account = "mila", Device = "console", Scopes = scopes, Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
        await using var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(accounts, tokens) { BearerOnly = true },
            Telemetry = new MemoryTelemetry(),
            TelemetrySettings = new TelemetrySettings { Uses = TelemetryRules.Uses, Required = ["system", "view"], Proposed = ["play"] },
        });
        var output = await RunAsync([served.Url, "--token", Token]);
        Assert.Matches(Passed(), output);
        Assert.DoesNotContain("FAIL", output, StringComparison.Ordinal);
        foreach (var id in new[] { "handshake.asks", "pairing.agreement", "pairing.state", "pairing.code" })
        {
            Assert.True(Regex.IsMatch(output, @"(?m)^PASS\s+§ \S+\s+" + Regex.Escape(id) + @"\s"), id + ":\n" + output);
        }
    }

    /// <summary>
    /// A server that requires a service and proposes another (SPEC.md § 5.12): the suite says <c>agreed_services</c> in its
    /// own pairings. L-4.2-19, L-5.12-1, L-5.12-9
    /// </summary>
    [Fact]
    public async Task TheSuitePassesAServerThatRequiresServices()
    {
        if (Python is null)
        {
            return; // LANTERN_PYTHON is not set
        }

        const string Token = "fictional-token-of-mila-0123456789abcdef";
        string[] scopes = ["library", "account", "saves", "app_backups"];
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("mila", scopes));
        var tokens = new MemoryTokens();
        await tokens.InsertAsync(
            TokenStore.Hash(Token), new TokenRecord { Id = "d_1", Account = "mila", Device = "console", Scopes = scopes, Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
        await using var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(accounts, tokens) { BearerOnly = true },
            Saves = new SaveOptions(new MemorySaves()),
            AppBackups = new AppBackupOptions(new MemoryAppBackups()) { Mode = AppBackupsMode.Open },
            Services = new Dictionary<string, ServiceLevel> { ["app_backups"] = ServiceLevel.Required, ["saves"] = ServiceLevel.Proposed },
        });
        var output = await RunAsync([served.Url, "--token", Token]);
        Assert.Matches(Passed(), output);
        Assert.DoesNotContain("FAIL", output, StringComparison.Ordinal);
        foreach (var id in new[] { "handshake.asks", "pairing.agreement", "pairing.state", "pairing.code" })
        {
            Assert.True(Regex.IsMatch(output, @"(?m)^PASS\s+§ \S+\s+" + Regex.Escape(id) + @"\s"), id + ":\n" + output);
        }
    }

    /// <summary>
    /// A server that has rankings to give, of one account or of two. L-5.10-44, L-5.10-46, L-5.10-48, L-5.10-49, L-5.10-55,
    /// L-6.5-3
    /// </summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task TheSuitePassesWithRankings(int needed)
    {
        if (Python is null)
        {
            return; // LANTERN_PYTHON is not set
        }

        string[] scopes = ["library", "account"], names = ["mila", "noa"];
        var accounts = new MemoryAccounts();
        var tokens = new MemoryTokens();
        await using var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(accounts, tokens) { BearerOnly = true },
            Telemetry = new MemoryTelemetry(),
            TelemetrySettings = new TelemetrySettings { Uses = ["view", "rankings"], RankingsAccounts = needed },
        });
        var weeks = Rankings.PeriodOf(DateOnly.FromDateTime(DateTime.UtcNow));
        var play = new TelemetryPlay
        {
            FirstWeek = weeks[0],
            LastWeek = weeks[^1],
            Titles = [.. (await served.Library.AppsAsync()).Where(a => a is { Platform: "switch", Type: "base" }).Select(a => a.TitleId).Distinct()
                .Select(id => new TelemetryPlayTitles { TitleId = id, Weeks = new Dictionary<string, long> { [weeks[^1]] = 60 } })],
        };
        using var transport = new HttpTransport();
        foreach (var name in names.Take(needed))
        {
            accounts.Insert(new AccountInfo(name, scopes));
            await tokens.InsertAsync(
                TokenStore.Hash("fictional-token-of-" + name),
                new TokenRecord { Id = "d_" + name, Account = name, Device = "console", Scopes = scopes, Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
            var client = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
            client.SetToken("fictional-token-of-" + name);
            var agreed = (await client.PlanTelemetryAsync()).Answered(["play"], ["rankings"]);
            var document = (await client.PlanTelemetryAsync(agreed)).Document(new ClientApp { Name = "ExampleShelf", Version = "2.7.0" }, new TelemetryContent { Play = play });
            await client.SendTelemetryAsync("k7Xc2Rj9TqLw4VbZs81NfA", "org.example.exampleshelf", document!, agreed);
        }

        var output = await RunAsync([served.Url, "--token", "fictional-token-of-mila"]);
        Assert.Matches(Passed(), output);
        foreach (var id in new[] { "sections.rankings", "telemetry.rankings", "telemetry.limits", "telemetry.refused" })
        {
            Assert.True(Regex.IsMatch(output, @"(?m)^PASS\s+§ \S+\s+" + Regex.Escape(id) + @"\s"), id + " did not pass:\n" + output);
        }
    }

    // L-9.5-1, L-9.5-22
    [Theory]
    [InlineData(AppBackupsMode.Closed)]
    [InlineData(AppBackupsMode.Off)]
    public async Task TheSuitePassesWithTheAppsOwnBackupsClosedOrOff(AppBackupsMode mode)
    {
        if (Python is null)
        {
            return; // LANTERN_PYTHON is not set
        }

        const string Token = "fictional-token-of-mila-0123456789abcdef";
        string[] scopes = ["library", "app_backups"];
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("mila", scopes));
        var tokens = new MemoryTokens();
        await tokens.InsertAsync(
            TokenStore.Hash(Token), new TokenRecord { Id = "d_1", Account = "mila", Device = "console", Scopes = scopes, Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
        await using var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(accounts, tokens) { BearerOnly = true },
            AppBackups = new AppBackupOptions(new MemoryAppBackups()) { Mode = mode },
        });

        var output = await RunAsync([served.Url, "--token", Token]);
        Assert.Matches(Passed(), output);
        var closed = mode == AppBackupsMode.Closed;
        Assert.Equal(closed, Regex.IsMatch(output, @"(?m)^PASS\s+§ \S+\s+app-backups\.closed\s"));
        Assert.Equal(!closed, output.Contains("not +app_backups: not offered to this caller", StringComparison.Ordinal));
    }

    /// <summary>A server in maintenance, closed to its owner too (SPEC.md § 4.4). L-4.4-1 to L-4.4-12</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheSuitePassesInMaintenance(bool withAccounts)
    {
        if (Python is null)
        {
            return; // LANTERN_PYTHON is not set
        }

        const string Token = "fictional-token-of-mila-0123456789abcdef";
        string[] scopes = ["library", "saves", "requests", "admin"];
        var (accounts, tokens) = (new MemoryAccounts(), new MemoryTokens());
        accounts.Insert(new AccountInfo("mila", scopes));
        await tokens.InsertAsync(
            TokenStore.Hash(Token), new TokenRecord { Id = "d_1", Account = "mila", Device = "console", Scopes = scopes, Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
        var options = Served.Options() with { Events = new EventOptions(), Peers = new PeersOptions() };
        await using var served = await Served.StartAsync(!withAccounts ? options : options with
        {
            Auth = new ServerAuth(accounts, tokens) { BearerOnly = true, Admin = accounts },
            Saves = new SaveOptions(new MemorySaves()),
            Requests = new MemoryRequests(),
        });
        served.Server.Maintenance.Plan(new() { End = DateTimeOffset.UtcNow.AddHours(1), Text = "The shelf moves to a larger disk.", Admin = false });

        string[] token = withAccounts ? ["--token", Token] : [];
        var output = await RunAsync([served.Url, "--origin", DemoLibrary.Origin, .. token]);
        Assert.Matches(Passed(), output);
        Assert.Matches(@"(?m)^PASS\s+§ \S+\s+maintenance\.said\s", output);
        Assert.Matches(@"(?m)^PASS\s+§ \S+\s+maintenance\.closed\s", output);
        served.Server.Maintenance.Stop();
    }

    [GeneratedRegex(@"\d+ passed, 0 failed")]
    private static partial Regex Passed();
}
