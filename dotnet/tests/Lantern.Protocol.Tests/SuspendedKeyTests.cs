// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// A suspended console is recognised when it pairs again (SPEC.md § 5.4, § 5.11): the client keeps the device key it made
/// for a server, and the server pairs no key of a suspended device.
/// </summary>
public sealed class SuspendedKeyTests
{
    private const string Api = DemoLibrary.Base + "/v1";
    private const long At = 1_796_385_600; // 2026-12-04T12:00:00Z

    private static readonly SigningKey Key = SigningKey.FromSeed(Enumerable.Repeat((byte)5, 32).ToArray());

    private static ServerRecord Record(string uid, string url = "https://shelf.example.org/", string key = "", string spki = "") =>
        new() { Uid = uid, Url = url, Token = "t", Key = key, Spki = spki };

    /// <summary>A store of an app's own, written before <see cref="IServerStore.GetKeptKeyAsync"/>.</summary>
    private sealed class OwnStore : IServerStore
    {
        private readonly MemoryServerStore _inner = new();

        public Task<ServerRecord?> GetAsync(string uid, CancellationToken cancellationToken = default) => _inner.GetAsync(uid, cancellationToken);

        public Task<IReadOnlyList<ServerRecord>> ListAsync(CancellationToken cancellationToken = default) => _inner.ListAsync(cancellationToken);

        public Task SaveAsync(ServerRecord record, CancellationToken cancellationToken = default) => _inner.SaveAsync(record, cancellationToken);

        public Task ForgetAsync(string uid, CancellationToken cancellationToken = default) => _inner.ForgetAsync(uid, cancellationToken);
    }

    // L-5.8-8
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AStoreKeepsTheKeyOfAForgottenServer(bool inFile)
    {
        using var folder = new TempFolder();
        using var file = inFile ? new FileServerStore(folder.File("servers.json")) : null;
        IServerStore store = file is null ? new MemoryServerStore() : file;
        Assert.Null(await store.GetKeptKeyAsync("a"));
        await store.SaveAsync(Record("a", key: Key.SeedBase64, spki: "ab"));
        var kept = new KeptKey("https://shelf.example.org/", Key.SeedBase64, "ab");
        Assert.Equal(kept, await store.GetKeptKeyAsync("a"));
        Assert.DoesNotContain(Key.SeedBase64, kept.ToString(), StringComparison.Ordinal);

        await store.ForgetAsync("a");
        Assert.Null(await store.GetAsync("a"));
        Assert.Equal(kept, await store.GetKeptKeyAsync("a"));
        Assert.Null(await store.GetKeptKeyAsync("b"));

        // a record without a key leaves the former one; one with a key replaces it
        await store.SaveAsync(Record("a"));
        Assert.Equal(kept, await store.GetKeptKeyAsync("a"));
        await store.SaveAsync(Record("a", key: "b3RoZXI="));
        await store.SaveAsync(Record("a"));
        Assert.Equal("b3RoZXI=", (await store.GetKeptKeyAsync("a"))!.Key);
    }

    [Fact]
    public async Task TheFileKeepsTheKeysAsThePythonStoreWritesThem()
    {
        using var folder = new TempFolder();
        var path = folder.File("servers.json");
        using (var store = new FileServerStore(path))
        {
            await store.SaveAsync(Record("a", key: Key.SeedBase64, spki: "ab"));
            await store.ForgetAsync("a");
        }

        var file = JsonNode.Parse(await File.ReadAllTextAsync(path))!.AsObject();
        Assert.Equal(1, (int)file["schema"]!);
        Assert.Empty(file["servers"]!.AsObject());
        Assert.Equal(("https://shelf.example.org/", Key.SeedBase64, "ab"), ((string)file["keys"]!["a"]!["url"]!, (string)file["keys"]!["a"]!["key"]!, (string)file["keys"]!["a"]!["spki"]!));
        using var again = new FileServerStore(path);
        Assert.Equal(Key.SeedBase64, (await again.GetKeptKeyAsync("a"))!.Key);
    }

    // L-5.4-17, L-5.4-18
    [Theory]
    [InlineData("https://shelf.example.org:443/", "", null, true)]
    [InlineData("https://192.0.2.7/", "AB", "ab", true)]
    [InlineData("https://192.0.2.7/", "ab", "cd", false)]
    [InlineData("https://192.0.2.7/", "", "ab", false)]
    [InlineData("http://shelf.example.org/", "", null, false)]
    public void AKeyServesTheSameOriginOrThePinnedKey(string url, string pinned, string? seen, bool serves) =>
        Assert.Equal(serves, new KeptKey("https://shelf.example.org/", Key.SeedBase64, pinned).Serves(url, seen));

    /// <summary>A server of the demo library over <paramref name="stores"/>, with an account and an administrator.</summary>
    private static async Task<ServerOptions> OptionsAsync(Stores stores)
    {
        await stores.Admin.CreateUserAsync(new AccountInfo("mila", ["library", "account"]) { Created = At });
        await stores.Admin.CreateUserAsync(new AccountInfo("boss", ["admin"]) { Created = At });
        await stores.Tokens.InsertAsync(TokenStore.Hash("boss-token"), new TokenRecord { Id = "d_boss", Account = "boss", Device = "desk", Scopes = ["admin"], Created = At });
        return Served.Options() with
        {
            Auth = new ServerAuth(stores.Accounts, stores.Tokens) { Admin = stores.Admin },
            Clock = () => At,
        };
    }

    private static async Task<(LanternServer Server, IDeviceHolds Holds)> ServerAsync(Stores stores) =>
        (new LanternServer(DemoLibrary.Create(), await OptionsAsync(stores)), (IDeviceHolds)stores.Accounts);

    private static async Task<(int Status, JsonObject? Json)> Send(LanternServer server, string method, string path, Headers? headers = null, JsonObject? json = null)
    {
        var all = headers ?? new Headers();
        all.Set("Host", "127.0.0.1:8080");
        if (json is not null)
        {
            all.Set("Content-Type", "application/json");
        }

        var reply = await server.HandleAsync(new ServerRequest(method, path)
        {
            Headers = all,
            Body = json is null ? [] : Encoding.UTF8.GetBytes(json.ToJsonString()),
            Remote = "127.0.0.1",
        });
        var bytes = await reply.BytesAsync();
        return (reply.Status, bytes.Length == 0 ? null : JsonNode.Parse(bytes)!.AsObject());
    }

    private static Task<(int Status, JsonObject? Json)> Pair(LanternServer server, string? invitation = null)
    {
        var doc = new JsonObject
        {
            ["schema"] = 1,
            ["device"] = "console",
            ["scopes"] = new JsonArray("library"),
            ["key"] = new JsonObject { ["alg"] = "ed25519", ["public_key"] = Key.PublicKeyBase64 },
        };
        if (invitation is not null)
        {
            doc["invitation"] = invitation;
        }

        return Send(server, "POST", Api + "/pairing", json: doc);
    }

    private static TokenRecord Device(bool suspended = true, long? expires = null) =>
        new() { Id = "d_console", Account = "mila", Device = "console", Scopes = ["library"], Created = At, Key = Key.PublicKey.ToArray(), Suspended = suspended, Expires = expires };

    private static async Task SignOutAsync(LanternServer server)
    {
        const string path = Api + "/account/devices/current";
        var signed = Key.SignRequest("DELETE", "http://127.0.0.1:8080" + path, "Bearer console-token", [], At, Signatures.NewNonce(Enumerable.Repeat((byte)1, 16).ToArray()));
        var headers = Headers.Of(signed.ToDictionary());
        headers.Set("Authorization", "Bearer console-token");
        Assert.Equal(204, (await Send(server, "DELETE", path, headers)).Status);
    }

    private static Headers Boss() => Headers.Of(new Dictionary<string, string> { ["Authorization"] = "Bearer boss-token" });

    // L-5.11-11
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASuspendedDeviceThatSignsOutIsHeldUntilReleased(bool inFile)
    {
        using var stores = new Stores(inFile);
        var (server, holds) = await ServerAsync(stores);
        await stores.Admin.CreateInvitationAsync(new AccountInvitation { Id = "i_one", Code = "2222333344445555", User = "mila", Scopes = ["library"], Expires = At + 100, Devices = 1, Created = At });
        await stores.Tokens.InsertAsync(TokenStore.Hash("console-token"), Device());
        await SignOutAsync(server);
        Assert.Null(await stores.Tokens.FindAsync(TokenStore.Hash("console-token")));
        var hold = Assert.Single(await holds.HoldsAsync());
        Assert.Equal(("d_console", "mila", "console"), (hold.Id, hold.Account, hold.Device));
        Assert.Equal(Key.PublicKey.ToArray(), hold.Key);

        // an invitation is refused before it is spent
        var refused = await Pair(server, "2222333344445555");
        Assert.Equal((403, "account_frozen", "Account frozen"), (refused.Status, (string)refused.Json!["code"]!, (string)refused.Json["title"]!));
        Assert.Equal(0, (await stores.Admin.InvitationsAsync()).Single().Used);

        // an approval too, by the application and by the API
        Assert.Equal(200, (await Pair(server)).Status);
        var waiting = server.PendingPairings().Single();
        await Assert.ThrowsAsync<SuspendedKeyException>(() => server.ApprovePairingAsync(waiting.Id, "mila"));
        var answer = await Send(server, "POST", Api + "/admin/pairings/" + waiting.Id, Boss(), new JsonObject { ["schema"] = 1, ["decision"] = "approve", ["user"] = "mila" });
        Assert.Equal((409, "conflict"), (answer.Status, (string)answer.Json!["code"]!));
        Assert.Single(await stores.Tokens.ListAsync()); // the administrator's alone

        Assert.True(await holds.ReleaseHoldAsync("d_console"));
        Assert.False(await holds.ReleaseHoldAsync("d_console"));
        Assert.NotEmpty(await server.ApprovePairingAsync(waiting.Id, "mila"));
    }

    // L-5.11-11: a suspended device still paired, expired or not; revoked by an administrator, it is released
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASuspendedDeviceStillPairedIsRefusedUntilRevoked(bool inFile)
    {
        using var stores = new Stores(inFile);
        var (server, holds) = await ServerAsync(stores);
        await stores.Tokens.InsertAsync(TokenStore.Hash("console-token"), Device(expires: At - 1));
        Assert.Equal(200, (await Pair(server)).Status);
        var waiting = server.PendingPairings().Single();
        await Assert.ThrowsAsync<SuspendedKeyException>(() => server.ApprovePairingAsync(waiting.Id, "mila"));
        Assert.True(await server.RevokeDeviceAsync("d_console"));
        Assert.Empty(await holds.HoldsAsync());
        Assert.NotEmpty(await server.ApprovePairingAsync(waiting.Id, "mila"));
    }

    // L-5.11-11
    [Fact]
    public async Task ADeviceThatIsNotSuspendedIsNotHeld()
    {
        using var stores = new Stores(inFile: false);
        var (server, holds) = await ServerAsync(stores);
        await stores.Tokens.InsertAsync(TokenStore.Hash("console-token"), Device(suspended: false));
        await SignOutAsync(server);
        Assert.Empty(await holds.HoldsAsync());
    }

    [Fact]
    public async Task HoldsOutliveARestartAndGoWithTheirAccount()
    {
        using var folder = new TempFolder();
        var path = folder.File("accounts.sqlite3");
        using (var store = new SqliteAccounts(path))
        {
            await store.CreateUserAsync(new AccountInfo("mila", ["library"]));
            await store.HoldAsync(Device());
        }

        using var again = new SqliteAccounts(path);
        Assert.Equal("d_console", Assert.Single(await again.HoldsAsync()).Id);
        Assert.True(await again.KeySuspendedAsync(Key.PublicKey));
        Assert.True(await again.DeleteUserAsync("mila"));
        Assert.Empty(await again.HoldsAsync());
        Assert.False(await again.KeySuspendedAsync(Key.PublicKey));
    }

    // L-5.4-17, L-5.4-18, L-5.8-8
    [Fact]
    public async Task ThePairingSendsTheKeptKeyAgainToTheSameServerAlone()
    {
        using var stores = new Stores(inFile: false);
        await using var served = await Served.StartAsync(await OptionsAsync(stores));
        var server = served.Server;
        using var transport = new HttpTransport();
        LanternClient Client() => new(served.Url, transport, new ClientOptions { Platform = "switch", Clock = () => At });

        async Task<string> Paired(IServerStore store)
        {
            var client = Client();
            var pairing = await client.PairAsync("console", ["library"], new PairOptions { Store = store });
            await server.ApprovePairingAsync(server.PendingPairings().Single().Id, "mila");
            return (await client.WaitForPairingAsync(pairing, store)).Key;
        }

        var store = new MemoryServerStore();
        var first = await Paired(store);
        await store.ForgetAsync(DemoLibrary.Uid);
        Assert.Equal(first, await Paired(store));

        // another uid, or another origin with no pinned key: a new one
        var elsewhere = new MemoryServerStore();
        await elsewhere.SaveAsync(Record("another-uid", served.Url, first));
        Assert.NotEqual(first, await Paired(elsewhere));
        var moved = new MemoryServerStore();
        await moved.SaveAsync(Record(DemoLibrary.Uid, "https://shelf.example.org/", first));
        Assert.NotEqual(first, await Paired(moved));

        // a store without GetKeptKeyAsync: the record's key, lost with the record
        var own = new OwnStore();
        var made = await Paired(own);
        Assert.Equal(made, await Paired(own));
        await ((IServerStore)own).ForgetAsync(DemoLibrary.Uid);
        Assert.NotEqual(made, await Paired(own));
    }
}
