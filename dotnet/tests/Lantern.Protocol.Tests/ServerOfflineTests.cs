// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>What a server signs for when it is away, and takes back (SPEC.md § 27), and the holders that serve its files on it.</summary>
public sealed class ServerOfflineTests
{
    private const long Now = 1_798_100_000;
    private const int Day = 86_400;
    private const string PeerUid = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23";
    private const string Offer = "/offline";

    private static readonly string Certificate = string.Concat(Enumerable.Repeat("77ab01c4", 8));
    private static readonly string Zero = new('0', 64);
    private static readonly byte[] Seed = [.. Enumerable.Repeat((byte)7, 32)];
    private static readonly SigningKey Grants = SigningKey.FromSeed(Seed);

    private static JsonElement Json(string text) => JsonDocument.Parse(text).RootElement;

    // The stores

    private static Withdrawn Gone(long iat, (string, long)[] keys, (string, long)[] files) =>
        new(iat, keys.ToDictionary(k => k.Item1, k => k.Item2), files.ToDictionary(k => k.Item1, k => k.Item2));

    private static void Same(Withdrawn expected, Withdrawn got) => Assert.Equivalent(expected, got, strict: true);

    /// <summary>The files to close before their folder goes: Windows deletes none that is open.</summary>
    private sealed class Files(TempFolder folder) : IDisposable
    {
        private readonly List<SqliteOffline> _open = [];

        public SqliteOffline Open(string name)
        {
            _open.Add(new SqliteOffline(folder.File(name)));
            return _open[^1];
        }

        public void Dispose()
        {
            _open.ForEach(store => store.Dispose());
            _open.Clear();
        }
    }

    /// <summary>What every store does, in memory and in a file.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AStoreOfPermits(bool inFile)
    {
        using var folder = new TempFolder();
        using var files = new Files(folder);
        var opened = 0;
        IOfflineStore Open() => inFile ? files.Open(FormattableString.Invariant($"{opened++}.sqlite3")) : new MemoryOffline();
        string one = string.Concat(Enumerable.Repeat("11", 32)), two = string.Concat(Enumerable.Repeat("22", 32));
        string[] listed = [one, two];
        var permit = new StoredPermit(0, "d_1", null, "k1", 1000, 2000, string.Concat(Enumerable.Repeat("aa", 32)));
        var other = permit with { Device = "d_2", Platform = "switch", Key = "k2" };

        // A permit is followed until it is dropped (L-27.3-2)
        var store = Open();
        await store.ChangeAsync(state =>
        {
            Assert.Empty(state.Permits());
            Assert.Empty(state.Files(permit.Root));
            state.Add(permit, listed);
            state.Add(other, listed);
        });
        await store.ChangeAsync(state =>
        {
            var kept = state.Permits();
            Assert.True(kept.Count == 2 && kept[0].Id >= 1 && kept[1].Id > kept[0].Id);
            var (first, second) = (permit with { Id = kept[0].Id }, other with { Id = kept[1].Id });
            Assert.Equal([first, second], kept);
            state.DropPermit(first);
            Assert.Equal([second], state.Permits());
            Assert.Equal(listed, state.Files(permit.Root));
            state.DropPermit(second);
            Assert.Empty(state.Permits());
            Assert.Empty(state.Files(permit.Root));
            state.Add(permit, []);
            Assert.True(state.Permits()[0].Id > second.Id); // an id is never given twice
        });

        // What is withdrawn is put later, never earlier (L-27.3-2, L-27.3-4)
        await Open().ChangeAsync(state =>
        {
            Same(Gone(0, [], []), state.Withdrawn());
            state.Withdraw(Gone(10, [("k1", 10)], [(one, 5)]));
            state.Withdraw(Gone(12, [("k1", 9), ("k2", 12)], []));
            Assert.Equal(10, state.Withdrawn().Keys["k1"]);
            state.ForgetWithdrawn(13, 5);
            Assert.Equal(12, state.WithdrawnAt());
            state.ForgetWithdrawn(13, 11);
            Assert.Equal(13, state.WithdrawnAt());
            Same(Gone(13, [("k2", 12)], []), state.Withdrawn());
        });

        // A change that fails leaves nothing
        store = Open();
        await Assert.ThrowsAsync<TimeoutException>(async () => await store.ChangeAsync(state =>
        {
            state.Add(permit, listed);
            state.Withdraw(Gone(10, [("k1", 10)], []));
            state.KeepCard(new StoredCard("p1", "d_1", 100));
            throw new TimeoutException("no");
        }));
        await store.ChangeAsync(state =>
        {
            Assert.Empty(state.Permits());
            Assert.Empty(state.Cards());
            Assert.Empty(state.Files(permit.Root));
            Assert.Equal(0, state.WithdrawnAt());
        });

        // Cards, and an account's value (L-27.5-2, L-27.1-4)
        await Open().ChangeAsync(state =>
        {
            foreach (var (peer, exp) in new[] { ("p1", 100), ("p2", 100), ("p1", 200) })
            {
                state.KeepCard(new StoredCard(peer, "d_1", exp));
            }

            Assert.Equal([new StoredCard("p1", "d_1", 200), new StoredCard("p2", "d_1", 100)], state.Cards().OrderBy(c => c.Peer));
            state.DropCard("p1");
            Assert.Equal([new StoredCard("p2", "d_1", 100)], state.Cards());
            Assert.Equal("a_1", state.Account("lea", "a_1"));
            Assert.Equal("a_1", state.Account("lea", "a_2"));
            Assert.Equal("a_3", state.Account("ada", "a_3"));
            state.ForgetAccount("lea");
            Assert.Equal("a_4", state.Account("lea", "a_4"));
        });
    }

    // L-27.3-2
    [Fact]
    public async Task WhatWasSignedOutlivesARestart()
    {
        using var folder = new TempFolder();
        using var files = new Files(folder);
        ServerOptions File(ServerOptions o)
        {
            files.Dispose(); // the server that stopped
            return o with { Offline = new OfflineOptions { Store = files.Open("offline.sqlite3") } };
        }

        var rig = await Rig.StartAsync(File);
        var (first, _) = await rig.PermitAsync("salon");
        await rig.RevokeAsync("salon");
        rig.Restart(File);
        var found = await rig.WithdrawnAsync();
        Assert.True(found.Ends(first, Zero));
        rig.Restart(File);
        Same(found, await rig.WithdrawnAsync());
    }

    // The server

    /// <summary>A library that lost a file.</summary>
    private sealed class Lacking(MemoryLibrary inner) : LanternLibrary
    {
        public string? Lost { get; set; }

        public override bool Offers(string family) => inner.Offers(family);

        public override async Task<IReadOnlyList<App>> AppsAsync(CancellationToken cancellationToken = default) =>
            [.. (await inner.AppsAsync(cancellationToken)).Where(a => a.Sha256 != Lost)];

        public override Task<LibraryFile> FileAsync(string id, CancellationToken cancellationToken = default) => inner.FileAsync(id, cancellationToken);

        public override Task<IReadOnlyList<Title>> TitlesAsync(IReadOnlyList<string> languages, CancellationToken cancellationToken = default) =>
            inner.TitlesAsync(languages, cancellationToken);

        public override Task<IReadOnlyList<Homebrew>> HomebrewAsync(IReadOnlyList<string> languages, CancellationToken cancellationToken = default) =>
            inner.HomebrewAsync(languages, cancellationToken);
    }

    /// <summary>Tokens that run something, once, after their list was read.</summary>
    private sealed class Paired : ITokens
    {
        private readonly MemoryTokens _inner = new();

        public Func<Task>? During { get; set; }

        public ValueTask InsertAsync(string hash, TokenRecord record, CancellationToken cancellationToken = default) => _inner.InsertAsync(hash, record, cancellationToken);

        public ValueTask<TokenRecord?> FindAsync(string hash, CancellationToken cancellationToken = default) => _inner.FindAsync(hash, cancellationToken);

        public async ValueTask<IReadOnlyList<(string Hash, TokenRecord Record)>> ListAsync(CancellationToken cancellationToken = default)
        {
            var found = await _inner.ListAsync(cancellationToken);
            if (During is { } during)
            {
                During = null;
                await during();
            }

            return found;
        }

        public ValueTask<bool> RevokeAsync(string hash, CancellationToken cancellationToken = default) => _inner.RevokeAsync(hash, cancellationToken);

        public ValueTask<TokenRecord?> UpdateAsync(string id, string? device = null, ClientApp? app = null, CancellationToken cancellationToken = default) =>
            _inner.UpdateAsync(id, device, app, cancellationToken);

        public ValueTask UsedAsync(string id, long usedAt, CancellationToken cancellationToken = default) => _inner.UsedAsync(id, usedAt, cancellationToken);
    }

    private sealed record Said(int Status, Headers Headers, JsonNode? Doc)
    {
        public string? Code => (string?)Doc?["code"];
    }

    /// <summary>A server that signs permits: lea with a console and a child's one, noor with one, all bound to a key.</summary>
    private sealed class Rig
    {
        private readonly Dictionary<string, SigningKey?> _keys = [];
        private int _drawn;

        private Rig(Func<ServerOptions, ServerOptions>? change)
        {
            Library = new Lacking(DemoLibrary.Create());
            Restart(change);
        }

        public LanternServer Server { get; private set; } = null!;

        public Lacking Library { get; }

        public MemoryAccounts Accounts { get; } = new();

        public Paired Tokens { get; } = new();

        public long Time { get; set; } = Now;

        public string Remote { get; set; } = "192.0.2.7";

        public static OfflineOptions Memory() => new() { Store = new MemoryOffline(), Settings = new OfflineSettings { Peers = true } };

        public static async Task<Rig> StartAsync(Func<ServerOptions, ServerOptions>? change = null)
        {
            var rig = new Rig(change);
            foreach (var name in new[] { "lea", "noor" })
            {
                rig.Accounts.Insert(new AccountInfo(name, ["library", "cheats"]));
            }

            await rig.PairAsync("lea", "salon");
            await rig.PairAsync("lea", "kid", cap: new RatingCap { Age = 3 });
            await rig.PairAsync("noor", "attic");
            return rig;
        }

        public void Restart(Func<ServerOptions, ServerOptions>? change)
        {
            var options = Served.Options() with
            {
                Auth = new ServerAuth(Accounts, Tokens) { Admin = Accounts },
                Peers = new PeersOptions { Seed = Seed },
                Offline = Memory(),
                Clock = () => Time,
            };
            Server = new LanternServer(Library, change?.Invoke(options) ?? options);
        }

        private byte[] Drawn(int size)
        {
            var bytes = new byte[size];
            BitConverter.TryWriteBytes(bytes, Interlocked.Increment(ref _drawn));
            return bytes;
        }

        private static string Token(string device) => "et_" + device + "-0123456789";

        public async Task PairAsync(string account, string device, string scope = "library", bool bound = true, RatingCap? cap = null)
        {
            _keys[device] = bound ? SigningKey.FromSeed(Drawn(32)) : null;
            await Tokens.InsertAsync(TokenStore.Hash(Token(device)), new TokenRecord
            {
                Id = "d_" + device,
                Account = account,
                Device = device,
                Scopes = [scope],
                Created = Time,
                Key = _keys[device]?.PublicKey.ToArray(),
                RatingCap = cap,
            });
        }

        public SigningKey KeyOf(string device) => _keys[device]!;

        public async Task RevokeAsync(string device) => Assert.True(await Tokens.RevokeAsync(TokenStore.Hash(Token(device))));

        public async Task<Said> CallAsync(string device, string method, string path, JsonNode? body = null)
        {
            var full = path.StartsWith("/.", StringComparison.Ordinal) || path.StartsWith(DemoLibrary.Base, StringComparison.Ordinal) ? path : DemoLibrary.Base + "/v1" + path;
            var raw = body is null ? [] : Encoding.UTF8.GetBytes(body.ToJsonString());
            var headers = new Headers().Set("Host", "shelf.example.org");
            if (body is not null)
            {
                headers.Set("Content-Type", "application/json");
            }

            if (_keys.TryGetValue(device, out var key))
            {
                var bearer = "Bearer " + Token(device);
                headers.Set("Authorization", bearer);
                foreach (var (name, value) in key?.SignRequest(method, "https://shelf.example.org" + full, bearer, raw, Time, Signatures.NewNonce(Drawn(16))).ToDictionary() ?? new Dictionary<string, string>())
                {
                    headers.Set(name, value);
                }
            }

            var cut = full.Split('?');
            var reply = await Server.HandleAsync(new ServerRequest(method, cut[0])
            {
                Query = cut.Length > 1 ? cut[1] : string.Empty,
                Headers = headers,
                Body = raw,
                Secure = true,
                Remote = Remote,
            });
            var bytes = await reply.BytesAsync();
            var json = bytes.Length > 0 && reply.Headers["Content-Type"]?.Contains("json", StringComparison.Ordinal) == true;
            return new Said(reply.Status, reply.Headers, json ? JsonNode.Parse(bytes) : null);
        }

        public Task<Said> GetAsync(string device, string path) => CallAsync(device, "GET", path);

        public async Task<int> StatusAsync(string device, string path) => (await GetAsync(device, path)).Status;

        /// <summary>What a new permit states, and its list, checked as a client does.</summary>
        public async Task<(PermitPayload Says, string[] Files)> PermitAsync(string device, string query = "")
        {
            var said = await GetAsync(device, Offer + query);
            Assert.True(said.Status == 200, said.Doc?.ToJsonString());
            Assert.Equal("no-store", said.Headers["Cache-Control"]); // L-27.1-6
            var listed = await GetAsync(device, (string)said.Doc!["files"]!["url"]! + query);
            Assert.True(listed.Status == 200, listed.Doc?.ToJsonString());
            Assert.Equal("private, max-age=31536000, immutable", listed.Headers["Cache-Control"]);
            string[] files = [.. listed.Doc!["files"]!.AsArray().Select(f => (string)f!)];
            var text = (string)said.Doc["permit"]!;
            Assert.Null(OfflineRules.PermitProblem(text, files, new PermitTerms(DemoLibrary.Uid, Grants.PublicKey, KeyOf(device).PublicKey, Server.OfflineSettings.Lifetime, Time)));
            return (OfflineRules.ReadPermit(text, DemoLibrary.Uid, Grants.PublicKey.Span)!, files);
        }

        public async Task<Withdrawn> WithdrawnAsync()
        {
            var said = await GetAsync("attic", "/offline/withdrawn");
            var found = OfflineRules.ReadWithdrawn(Json(said.Doc!.ToJsonString()), DemoLibrary.Uid, Grants.PublicKey.Span);
            Assert.True(found is not null, "not signed: " + said.Doc.ToJsonString());
            return found;
        }
    }

    // L-27-1, L-27.1-2
    [Fact]
    public async Task WhoHasAPermit()
    {
        var rig = await Rig.StartAsync();
        await rig.PairAsync("lea", "phone", bound: false);
        await rig.PairAsync("lea", "codes", "cheats");
        var hello = (await rig.GetAsync("salon", LanternServer.WellKnown)).Doc!;
        Assert.Equal(1, (int)hello["features"]!["offline"]!);
        Assert.Equal((7 * Day, true), ((int)hello["offline"]!["lifetime"]!, (bool)hello["offline"]!["peers"]!));
        foreach (var who in new[] { "phone", "codes" })
        {
            hello = (await rig.GetAsync(who, LanternServer.WellKnown)).Doc!;
            Assert.Equal(0, (int)hello["features"]!["offline"]!);
            Assert.Null(hello["offline"]);
            foreach (var path in new[] { Offer, "/offline/withdrawn" })
            {
                Assert.Equal("forbidden", (await rig.GetAsync(who, path)).Code);
            }
        }

        Assert.Equal("unauthorized", (await rig.GetAsync(string.Empty, Offer)).Code);
        rig.Server.OfflineSettings = new OfflineSettings { Off = true };
        Assert.Equal(0, (int)(await rig.GetAsync("salon", LanternServer.WellKnown)).Doc!["features"]!["offline"]!);
        Assert.Equal(404, await rig.StatusAsync("salon", Offer));
        Assert.Throws<DocumentException>(() => rig.Server.OfflineSettings = new OfflineSettings { Lifetime = 60 });

        var auth = new ServerAuth(rig.Accounts, rig.Tokens);
        var whole = Served.Options() with { Auth = auth, Peers = new PeersOptions { Seed = Seed }, Offline = Rig.Memory() };
        _ = new LanternServer(rig.Library, whole);
        foreach (var wrong in new[]
        {
            whole with { Auth = null },
            whole with { Peers = null },
            whole with { Offline = Rig.Memory() with { Settings = new OfflineSettings { Lifetime = 31 * Day } } },
        })
        {
            Assert.Throws<DocumentException>(() => new LanternServer(rig.Library, wrong));
        }

        var plain = new LanternServer(rig.Library, Served.Options());
        Assert.True(plain.OfflineSettings.Off);
        Assert.Throws<DocumentException>(() => plain.OfflineSettings = new OfflineSettings());
    }

    // L-27.1-1, L-27.1-4, L-27.1-7, L-27.2-1
    [Fact]
    public async Task OnlyWhatTheDeviceMayRead()
    {
        var rig = await Rig.StartAsync();
        var (whole, all) = await rig.PermitAsync("salon");
        var (capped, some) = await rig.PermitAsync("kid");
        Assert.True(some.Length < all.Length && some.All(all.Contains));
        foreach (var sha in all)
        {
            Assert.Equal(some.Contains(sha) ? 200 : 404, await rig.StatusAsync("kid", "/grants/sha256/" + sha));
        }

        Assert.True((await rig.PermitAsync("salon", "?platform=switch")).Files.Length < all.Length);
        Assert.Equal(404, await rig.StatusAsync("kid", "/offline/files/" + whole.Root));
        foreach (var root in new[] { Zero, "x" })
        {
            Assert.Equal(404, await rig.StatusAsync("salon", "/offline/files/" + root));
        }

        var (other, _) = await rig.PermitAsync("attic");
        Assert.Equal(whole.Account, capped.Account);
        Assert.NotEqual(whole.Account, other.Account);
        Assert.True(OfflineRules.IsAccount(whole.Account) && !whole.Account.Contains("lea", StringComparison.Ordinal));
        Assert.Equal(7 * Day, whole.Exp - whole.Iat);
    }

    // L-27.3-1, L-27.3-2, L-27.3-4
    [Fact]
    public async Task ADeviceRevoked()
    {
        var rig = await Rig.StartAsync();
        var (first, _) = await rig.PermitAsync("salon");
        var (kid, _) = await rig.PermitAsync("kid");
        var before = await rig.WithdrawnAsync();
        Assert.True(before.Keys.Count == 0 && before.Files.Count == 0);
        await rig.RevokeAsync("salon");
        var now = await rig.WithdrawnAsync();
        Same(Gone(now.Iat, [(rig.KeyOf("salon").KeyId, rig.Time)], []), now);
        Assert.True(now.Iat > before.Iat && now.Ends(first, Zero) && !now.Ends(kid, Zero));
        Same(now, await rig.WithdrawnAsync());
        rig.Time += 29 * Day;
        Assert.Single((await rig.WithdrawnAsync()).Keys);
        rig.Time += 2 * Day;
        Assert.Empty((await rig.WithdrawnAsync()).Keys);
    }

    // L-27.3-1, L-27.3-3
    [Theory]
    [InlineData("frozen")]
    [InlineData("deleted")]
    [InlineData("scope")]
    [InlineData("cap")]
    public async Task ARightTakenFromAnAccount(string how)
    {
        var rig = await Rig.StartAsync();
        var (first, _) = await rig.PermitAsync("salon");
        var (attic, _) = await rig.PermitAsync("attic");
        switch (how)
        {
            case "frozen":
                Assert.True(rig.Accounts.SetFrozen("lea", true));
                break;
            case "deleted":
                await rig.Server.DeleteAccountAsync("lea");
                break;
            case "scope":
                rig.Accounts.Insert(new AccountInfo("lea", ["cheats"]));
                break;
            default:
                rig.Accounts.Insert(new AccountInfo("lea", ["library", "cheats"]) { RatingCap = new RatingCap { Age = 3 } });
                break;
        }

        var found = await rig.WithdrawnAsync();
        Assert.True(found.Ends(first, Zero) && !found.Ends(attic, Zero));
        if (how == "cap")
        {
            var (again, _) = await rig.PermitAsync("salon");
            Assert.True(!found.Ends(again, Zero) && again.Count < first.Count);
        }

        if (how == "deleted")
        {
            // Another account of the same name has another value
            rig.Accounts.Insert(new AccountInfo("lea", ["library"]));
            await rig.PairAsync("lea", "new");
            Assert.NotEqual(first.Account, (await rig.PermitAsync("new")).Says.Account);
        }
    }

    // L-27.3-1, L-27.3-2, L-27.3-3
    [Fact]
    public async Task AFileThatLeavesAndComesBack()
    {
        Func<IReadOnlyCollection<string>> away = () => [];
        var rig = await Rig.StartAsync(o => o with { Offline = Rig.Memory() with { Away = _ => Task.FromResult(away()) } });
        var (first, files) = await rig.PermitAsync("salon");
        var gone = (await rig.Library.AppsAsync())[0].Sha256;
        rig.Library.Lost = gone;
        away = () => [gone];
        Assert.Empty((await rig.WithdrawnAsync()).Files); // nothing is withdrawn for that
        away = () => throw ServerProblemException.Unavailable("The library is being read.", 30);
        var unknown = await rig.GetAsync("salon", Offer);
        Assert.Equal((503, "30"), (unknown.Status, unknown.Headers["Retry-After"]));
        away = () => [];
        var found = await rig.WithdrawnAsync();
        Same(Gone(found.Iat, [], [(gone, rig.Time)]), found);
        Assert.True(found.Ends(first, gone) && !found.Ends(first, files.First(f => f != gone)));
        rig.Library.Lost = null;
        var (later, _) = await rig.PermitAsync("salon");
        Assert.Equal(first.Root, later.Root);
        Assert.False((await rig.WithdrawnAsync()).Ends(later, gone));
    }

    // L-27.3-1: a shorter lifetime forgets no permit, and a device keeps one for each platform
    [Fact]
    public async Task ThePermitsFollowed()
    {
        var store = new MemoryOffline();
        var rig = await Rig.StartAsync(o => o with { Offline = new OfflineOptions { Store = store, Settings = new OfflineSettings { Lifetime = 30 * Day } } });
        var (big, _) = await rig.PermitAsync("salon");
        rig.Server.OfflineSettings = new OfflineSettings { Lifetime = 3600 };
        Assert.True((await rig.PermitAsync("salon")).Says.Exp < big.Exp);
        await store.ChangeAsync(state => Assert.Equal(big.Exp, Assert.Single(state.Permits()).Exp));
        string[] roots = [(await rig.PermitAsync("salon", "?platform=switch")).Says.Root, (await rig.PermitAsync("salon", "?platform=android")).Says.Root];
        Assert.NotEqual(roots[0], roots[1]);
        foreach (var root in roots)
        {
            Assert.Equal(200, await rig.StatusAsync("salon", "/offline/files/" + root));
        }
    }

    /// <summary>A device paired while another asks keeps its permit: the list just read does not have it.</summary>
    [Fact]
    public async Task ADevicePairedMeanwhile()
    {
        var rig = await Rig.StartAsync();
        await rig.PermitAsync("salon");
        PermitPayload? paired = null;
        rig.Tokens.During = async () =>
        {
            await rig.PairAsync("noor", "new");
            paired = (await rig.PermitAsync("new")).Says;
        };
        for (var i = 0; i < 2; i++)
        {
            var withdrawn = await rig.WithdrawnAsync();
            Assert.False(withdrawn.Ends(paired!, Zero));
        }
    }

    // L-27.5-1, L-27.5-2, L-27.5-3, L-27.5-4
    [Fact]
    public async Task AConsoleAsksForItsCard()
    {
        var rig = await Rig.StartAsync();
        Task<Said> Put(string who, string? peer = PeerUid, string? spki = null) =>
            rig.CallAsync(who, "PUT", "/offline/card", new JsonObject { ["schema"] = 1, ["peer"] = peer, ["spki"] = spki ?? Certificate });
        for (var i = 0; i < 2; i++)
        {
            var said = await Put("salon");
            Assert.Equal("no-store", said.Headers["Cache-Control"]);
            bool Vouched(long at) => OfflineRules.VouchedFor((string)said.Doc!["card"]!, DemoLibrary.Uid, Grants.PublicKey.Span, PeerUid, Certificate, at);
            Assert.True(Vouched(rig.Time) && !Vouched(rig.Time + (8 * Day)));
        }

        var stolen = await Put("attic");
        Assert.Equal(409, stolen.Status);
        Assert.DoesNotMatch("lea|salon", stolen.Doc!.ToJsonString());
        foreach (var (peer, spki) in new (string?, string)[] { ("me", Certificate), (PeerUid, "77AB"), (PeerUid, Certificate.ToUpperInvariant()), (null, Certificate) })
        {
            Assert.Equal(400, (await Put("salon", peer, spki)).Status);
        }

        foreach (var who in new[] { "attic", "salon", "salon" })
        {
            Assert.Equal(204, (await rig.CallAsync(who, "DELETE", "/offline/card")).Status);
            if (who == "attic")
            {
                Assert.Equal(409, (await Put("attic")).Status); // it dropped nothing of another's
            }
        }

        Assert.Equal(200, (await Put("attic")).Status);
        rig.Server.OfflineSettings = new OfflineSettings();
        Assert.Equal(403, (await Put("attic")).Status);
    }

    // L-27.1-5, L-19.7-4
    [Fact]
    public async Task TheMirrorsNamed()
    {
        var asked = new List<OfflineQuery>();
        var fails = false;
        var rig = await Rig.StartAsync(o => o with
        {
            Offline = Rig.Memory() with
            {
                Mirrors = (query, _) =>
                {
                    asked.Add(query);
                    return fails ? throw new IOException("no list today") : Task.FromResult<IReadOnlyList<OfflineMirror>>(
                    [
                        new() { Url = "http://192.0.2.4/lantern" },
                        new() { Url = "https://north.example.org/lantern", Spki = Certificate },
                        new() { Url = "https://south.example.org/lantern", Spki = "nope" },
                        new() { Url = "https://192.168.1.9/lantern" },
                    ]);
                },
            },
        });
        async Task<string?[]?> Named(string path) =>
            (await rig.GetAsync("salon", path)).Doc!["mirrors"]?.AsArray().Select(m => (string?)m!["url"] + " " + (string?)m["spki"]).ToArray();
        var north = "https://north.example.org/lantern " + Certificate;
        Assert.Equal([north], (await Named("/offline?platform=switch"))!);
        Assert.Equal(new OfflineQuery("switch", "192.0.2.7", "lea", "d_salon"), Assert.Single(asked));
        rig.Remote = "192.168.1.20";
        Assert.Equal([north, "https://192.168.1.9/lantern "], (await Named(Offer))!);
        fails = true;
        Assert.Null(await Named(Offer));
        Assert.Equal(200, await rig.StatusAsync("salon", Offer));
    }

    // Its holders

    private readonly JsonElement _v = Spec.Vectors("offline");

    private long VectorTime => _v.GetProperty("time").GetInt64();

    private static string? Word(JsonElement from, string name) =>
        from.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static long? Number(JsonElement from, string name) =>
        from.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number ? value.GetInt64() : null;

    /// <summary>Options at the vectors' time, for the certificate that the case gives.</summary>
    private HolderOptions OptionsOf(JsonElement c, Func<WithdrawnAnswer> ask) => new()
    {
        Uid = _v.GetProperty("uid").GetString()!,
        Key = _v.GetProperty("key").GetProperty("public_key").GetBytesFromBase64(),
        Ask = _ => Task.FromResult(ask()),
        Spki = Word(c, "holder_spki"),
        Now = () => VectorTime,
    };

    /// <summary>The request that a case states, from this device.</summary>
    private static ServerRequest Asked(JsonElement c, JsonElement headers, bool? secure = null, string remote = "127.0.0.1")
    {
        var uri = new Uri(c.GetProperty("uri").GetString()!);
        var sent = new Headers().Set("Host", uri.Authority);
        if (headers.ValueKind == JsonValueKind.Object)
        {
            foreach (var header in headers.EnumerateObject())
            {
                sent.Set(header.Name, header.Value.GetString()!);
            }
        }

        return new ServerRequest(Word(c, "method") ?? "GET", uri.AbsolutePath)
        {
            Query = uri.Query.TrimStart('?'),
            Headers = sent,
            Secure = secure ?? uri.Scheme == Uri.UriSchemeHttps,
            Remote = remote,
        };
    }

    // L-27.4-1, L-27.4-2, L-27.4-3, L-27.4-4, L-27.4-9, L-27.4-11, L-27.5-6
    [Fact]
    public async Task WhatAHolderServes()
    {
        foreach (var c in _v.GetProperty("requests").EnumerateArray())
        {
            var holder = new Holder(OptionsOf(c, () => new WithdrawnAnswer(200, c.GetProperty("withdrawn"), Number(c, "server_time"))) with
            {
                Account = Word(c, "account"),
                Hosts = c.TryGetProperty("holder_names", out var names) && names.ValueKind == JsonValueKind.Array ? [.. names.EnumerateArray().Select(n => n.GetString()!)] : [],
            });
            var sha = Word(c, "sha256")!;
            var why = await holder.WhyNotAsync(Asked(c, c.GetProperty("headers")), sha);
            Assert.True(why is null == c.GetProperty("serves").GetBoolean(), Word(c, "name") + ": " + why);
            Assert.True(await holder.WhyNotAsync(Asked(c, c.GetProperty("headers")), sha) is not null, Word(c, "name") + ": the same nonce twice");
        }
    }

    // L-27.4-5, L-27.4-6, L-27.4-7
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HowAHolderAsksItsServer(bool restarts)
    {
        foreach (var c in _v.GetProperty("visits").EnumerateArray())
        {
            var (after, said, kept) = (0L, new WithdrawnAnswer(), (string?)null);
            Holder Start() => new(OptionsOf(c, () => said) with
            {
                Kept = kept is null ? null : HolderState.FromJson(Json(kept)),
                Save = state =>
                {
                    kept = state.ToJson().ToJsonString();
                    return Task.CompletedTask;
                },
                Now = () => VectorTime + after,
                Elapsed = () => TimeSpan.FromSeconds(after),
            });
            var holder = Start();
            foreach (var step in c.GetProperty("steps").EnumerateArray())
            {
                after = step.GetProperty("after").GetInt64();
                said = new WithdrawnAnswer((int?)Number(step, "status"), step.TryGetProperty("withdrawn", out var list) ? list : null, VectorTime + after);
                if (restarts && after > 0 && after % 60 == 0)
                {
                    holder = Start();
                }

                var why = await holder.WhyNotAsync(Asked(c, step.GetProperty("headers")), Word(c, "sha256")!);
                Assert.True(why is null == step.GetProperty("serves").GetBoolean(), FormattableString.Invariant($"{Word(c, "name")}, {after} s: {why}"));
            }
        }
    }

    // L-27.5-10
    [Fact]
    public async Task AHolderKeepsItsCard()
    {
        var (said, kept) = (new WithdrawnAnswer(200, _v.GetProperty("requests")[0].GetProperty("withdrawn")), (string?)null);
        Holder Start() => new(OptionsOf(Json("{}"), () => said) with
        {
            Kept = kept is null ? null : HolderState.FromJson(Json(kept)),
            Save = state =>
            {
                kept = state.ToJson().ToJsonString();
                return Task.CompletedTask;
            },
        });
        var holder = Start();
        Assert.True(await holder.FollowAsync());
        Assert.Null(holder.Card);
        Assert.DoesNotContain("card", kept, StringComparison.Ordinal);
        holder = Start();
        holder.Card = "a.card";
        Assert.Equal("a.card", holder.State.Card);
        Assert.True(await holder.FollowAsync());
        said = new WithdrawnAnswer();
        for (var i = 0; i < 2; i++) // started again twice, its server away
        {
            holder = Start();
            Assert.Equal("a.card", holder.Card);
            Assert.True(await holder.FollowAsync());
        }

        holder = Start();
        holder.Card = null;
        await holder.FollowAsync();
        Assert.Null(Start().Card);
    }

    // L-27.4-3, L-27.4-8, L-27.4-9; L-19.8-1: plain HTTP from a link between two devices gets the same 403.
    [Fact]
    public async Task EveryRefusalIsTheSame()
    {
        var served = _v.GetProperty("requests")[0];
        var late = VectorTime + 1000;
        var holder = new Holder(OptionsOf(served, () => new WithdrawnAnswer(200, served.GetProperty("withdrawn"), late)) with { Hosts = ["north.example.org"] });
        var bodies = new HashSet<string>();
        foreach (var (from, headers, want) in new[]
        {
            ("192.0.2.7", served.GetProperty("headers"), HolderRefusal.Plain),
            ("169.254.12.34", served.GetProperty("headers"), HolderRefusal.Plain),
            ("127.0.0.1", Json("{}"), HolderRefusal.Permit),
            ("127.0.0.1", served.GetProperty("headers"), HolderRefusal.Signature), // signed long ago, by the server's time
        })
        {
            var request = Asked(served, headers, secure: false, remote: from);
            Assert.Equal(want, await holder.WhyNotAsync(request, Word(served, "sha256")!));
            var refused = (await holder.RefuseAsync(request, Word(served, "sha256")!))!;
            Assert.Equal((403, null), (refused.Status, refused.Headers["WWW-Authenticate"]));
            if (from == "127.0.0.1")
            {
                Assert.Equal((late, holder.Date), (holder.Now, refused.Headers["Date"]));
            }

            bodies.Add(Encoding.UTF8.GetString(await refused.BytesAsync()));
        }

        Assert.Single(bodies);
    }

    // L-27.4-11
    [Fact]
    public async Task AHolderBehindAProxyOfItsDevice()
    {
        var served = _v.GetProperty("requests")[0];
        var holder = new Holder(OptionsOf(served, () => new WithdrawnAnswer(200, served.GetProperty("withdrawn"))) with { Spki = null, Hosts = ["North.example.org"] });
        Assert.Null(await holder.RefuseAsync(Asked(served, served.GetProperty("headers"), secure: false), Word(served, "sha256")!));
    }

    // L-27.4-5
    [Fact]
    public async Task AHolderThatWatchesAsksByItself()
    {
        var list = _v.GetProperty("requests")[0].GetProperty("withdrawn");
        var asked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var holder = new Holder(OptionsOf(Json("{}"), () =>
        {
            asked.TrySetResult();
            return new WithdrawnAnswer(200, list);
        }));
        using var stop = new CancellationTokenSource();
        var watching = holder.WatchAsync(stop.Token);
        await asked.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(await holder.FollowAsync());
        await stop.CancelAsync();
        await watching.WaitAsync(TimeSpan.FromSeconds(10));

        // An asking that breaks serves nobody, and holds nobody; a state that is not kept is told
        var told = new List<Exception>();
        var broken = new Holder(OptionsOf(Json("{}"), () => throw new InvalidOperationException("no")) with { Save = _ => throw new IOException("full"), OnError = told.Add });
        Assert.False(await broken.FollowAsync());
        Assert.IsType<IOException>(Assert.Single(told));
    }

    [Fact]
    public void AHolderIsToldWhomItServes()
    {
        var good = OptionsOf(Json("{}"), () => new WithdrawnAnswer());
        _ = new Holder(good);
        foreach (var wrong in new[] { good with { Uid = "me" }, good with { Key = new byte[] { 1 } }, good with { Account = "a" }, good with { Spki = "77AB" } })
        {
            Assert.Throws<DocumentException>(() => new Holder(wrong));
        }
    }

    /// <summary>A console that slept asked its server long ago (L-27.4-5), and a clock put back counts for nothing.</summary>
    [Fact]
    public void ItCountsTheTimeAsleep()
    {
        var (steady, wall) = (TimeSpan.Zero, DateTimeOffset.UnixEpoch);
        var elapsed = Holder.AwakeAndAsleep(() => steady, () => wall);
        void Pass(int awake, int clock) => (steady, wall) = (steady + TimeSpan.FromSeconds(awake), wall + TimeSpan.FromSeconds(clock));
        Pass(5, 5);
        Assert.Equal(5, elapsed().TotalSeconds);
        Pass(1, 3600);
        Assert.Equal(3605, elapsed().TotalSeconds);
        Pass(10, -7200);
        Assert.Equal(3615, elapsed().TotalSeconds);
    }
}
