// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>A server whose stores are all in files: started again, and an account deleted.</summary>
public sealed class ServerRestartTests
{
    private static readonly string[] Scopes = ["library", "saves", "requests", "sync.read", "sync.write", "account", "messages", "app_backups"];

    /// <summary>What a server keeps in <paramref name="folder"/>.</summary>
    private sealed class Kept(TempFolder folder) : IDisposable
    {
        public SqliteAccounts Accounts { get; } = new(folder.File("accounts"));

        public SqliteRequests Requests { get; } = new(folder.File("requests"));

        public SqliteSync Sync { get; } = new(folder.File("sync"));

        public SqliteActivity Activity { get; } = new(folder.File("activity"));

        public FileSaves Saves { get; } = new(folder.File("saves"));

        public FileAppBackups AppBackups { get; } = new(folder.File("app-backups"));

        public ServerOptions Options => Served.Options() with
        {
            Auth = new ServerAuth(Accounts, Accounts) { PairInterval = 1, Admin = Accounts },
            Saves = new SaveOptions(Saves),
            AppBackups = new AppBackupOptions(AppBackups) { Mode = AppBackupsMode.Open },
            Requests = Requests,
            Activity = Activity,
            Sync = Sync,
        };

        public void Dispose()
        {
            Accounts.Dispose();
            Requests.Dispose();
            Sync.Dispose();
            Activity.Dispose();
        }
    }

    private static LanternClient Client(Served served, HttpTransport transport) => new(served.Url, transport, new ClientOptions { Platform = "switch" });

    [Fact]
    public async Task AServerStartedAgainKnowsItsDevicesAndWhatTheySent()
    {
        const string Wanted = "0100EE1200010000", Shelf = "org.example.exampleshelf", Known = "0100AB1200010000";
        using var folder = new TempFolder();
        using var transport = new HttpTransport();
        var key = SigningKey.FromSeed([.. Enumerable.Range(1, 32).Select(i => (byte)i)]);
        var saveKey = SaveKey.FromBytes(Enumerable.Repeat((byte)7, 32).ToArray());
        var zip = new MemoryStream();
        using (var archive = new System.IO.Compression.ZipArchive(zip, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
        {
            using var file = archive.CreateEntry("save.dat").Open();
            file.Write("level 3"u8);
        }

        var state = SyncState.Off(DemoLibrary.Uid, "Mila");
        state.Agree("wishes");
        string token;
        TitleRequest asked;
        Save save;
        AppBackup backup;
        using (var kept = new Kept(folder))
        {
            await kept.Accounts.CreateUserAsync(new AccountInfo("mila", Scopes));
            await using var first = await Served.StartAsync(kept.Options);
            var client = Client(first, transport);
            var pairing = await client.PairAsync("Test console", Scopes, new PairOptions { Key = key });
            await first.Server.ApprovePairingAsync(first.Server.PendingPairings().Single().Id, "mila");
            await Task.Delay(1100);
            token = (await client.PollPairingAsync(pairing))!.Token;
            client.SetToken(token, key);
            await client.HandshakeAsync(); // what its scopes open
            asked = await client.RequestTitleAsync(Wanted);
            save = await client.SaveUploadResumableAsync(Known, zip.ToArray(), new SaveMeta { Slot = "one" });
            backup = await client.SendAppBackupAsync(Shelf, Sealed(saveKey, Shelf));
            var syncer = client.Syncer(state);
            await syncer.PullAsync("wishes");
            var wish = new JsonObject { ["platform"] = "switch", ["title_id"] = Wanted };
            await syncer.PushAsync("wishes", [SyncRules.Value(SyncRules.WishKey("switch", Wanted), wish, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())]);
        }

        using var again = new Kept(folder);
        await using var second = await Served.StartAsync(again.Options);
        var back = Client(second, transport);
        back.SetToken(token, key);
        Assert.Equal([asked.Id], (await back.RequestsAsync()).Requests.Select(r => r.Id));
        var sink = new MemorySink();
        await back.SaveDownloadAsync(Assert.Single((await back.SavesAsync(Known)).SavesValue), sink);
        Assert.Equal(zip.ToArray(), sink.Bytes);
        Assert.Equal(save.Sha256, Digests.Sha256Hex(sink.Bytes));
        Assert.Equal(backup.BackupId, Assert.Single(await again.AppBackups.BackupsAsync("mila")).Entry.BackupId);

        // With the state it kept: another generation would turn its sync off
        Assert.Equal(state.Generation, (await back.Syncer(state).InfoAsync()).Generation);
        var fresh = SyncState.Off(DemoLibrary.Uid, "Mila");
        fresh.Agree("wishes");
        Assert.Equal(["switch/" + Wanted], (await back.Syncer(fresh).PullAsync("wishes")).Items.Select(i => i.Key));
    }

    private static byte[] Sealed(SaveKey key, string homebrew) =>
        E2e.Encrypt(key, Encoding.UTF8.GetBytes("level 3"), E2e.NewHeader(key, System.Security.Cryptography.RandomNumberGenerator.Fill, homebrew), homebrew);

    /// <summary>
    /// The devices leave a file with their account, before the server looks for them: a pairing approved for it and not collected
    /// yet is refused all the same, not answered with a dead token. L-5.7-7
    /// </summary>
    [Fact]
    public async Task AnAccountDeletedTakesWhatIsInEveryFile()
    {
        using var folder = new TempFolder();
        using var transport = new HttpTransport();
        using var kept = new Kept(folder);
        await kept.Accounts.CreateUserAsync(new AccountInfo("lea", Scopes));
        await using var served = await Served.StartAsync(kept.Options);
        await kept.Requests.AddAsync(new StoredRequest("r_1", "lea", "switch", "0100EE1200010000", "open", 0));
        await kept.Saves.KeepAsync("lea", StoreContractTests.Archive("s_1"), "first"u8.ToArray());
        await kept.AppBackups.KeepAsync("lea", StoreContractTests.Backup("b_1"), "first"u8.ToArray());
        var generation = (await kept.Sync.OverviewAsync("lea", [])).Generation;
        var client = Client(served, transport);
        var pairing = await client.PairAsync("Test console", ["library"], new PairOptions { Key = SigningKey.FromSeed(new byte[32]) });
        await served.Server.ApprovePairingAsync(served.Server.PendingPairings().Single().Id, "lea");
        Assert.Single(await kept.Accounts.ListAsync());

        await served.Server.DeleteAccountAsync("lea");
        Assert.Null(await kept.Accounts.AccountAsync("lea"));
        Assert.Empty(await kept.Accounts.ListAsync());
        Assert.Empty(await kept.Requests.RequestsAsync(null));
        Assert.Empty(await kept.Saves.SavesAsync("lea"));
        Assert.Empty(await kept.AppBackups.BackupsAsync("lea"));
        Assert.Empty(await kept.Activity.ActivityAsync("lea", 0));
        Assert.NotEqual(generation, (await kept.Sync.OverviewAsync("lea", [])).Generation);
        await Task.Delay(1100);
        Assert.Equal(410, (await Assert.ThrowsAsync<ProblemException>(() => client.PollPairingAsync(pairing))).Status);
    }

    /// <summary>A device held back is answered as one of a frozen account, and the account's others are not.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ADeviceHeldBackIsAnsweredAsOneOfAFrozenAccount(bool inFile)
    {
        using var stores = new Stores(inFile);
        await stores.Admin.CreateUserAsync(new AccountInfo("lea", ["library", "account"]));
        foreach (var (id, suspended) in new[] { ("d_back", true), ("d_other", false) })
        {
            await stores.Tokens.InsertAsync(
                TokenStore.Hash("tok_" + id),
                new TokenRecord { Id = id, Account = "lea", Device = id, Scopes = ["library", "account"], Created = 0, Suspended = suspended });
        }

        var server = new LanternServer(DemoLibrary.Create(), Served.Options() with { Auth = new ServerAuth(stores.Accounts, stores.Tokens) { BearerOnly = true } });
        async Task<(int Status, JsonNode Json)> Apps(string id)
        {
            var headers = new Headers().Set("Host", "127.0.0.1").Set("Authorization", "Bearer tok_" + id);
            var reply = await server.HandleAsync(new ServerRequest("GET", DemoLibrary.Base + "/v1/apps") { Headers = headers, Remote = "127.0.0.1" });
            return (reply.Status, JsonNode.Parse(await reply.BytesAsync())!);
        }

        // Its last use, noted at the first request, changes nothing of that
        for (var asked = 0; asked < 2; asked++)
        {
            var refused = await Apps("d_back");
            Assert.Equal((403, "account_frozen"), (refused.Status, (string?)refused.Json["code"]));
        }

        Assert.Equal(200, (await Apps("d_other")).Status);
    }
}
