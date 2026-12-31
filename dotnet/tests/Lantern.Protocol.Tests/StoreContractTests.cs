// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// What the stores of accounts, tokens, invitations, requests, sync data, backups, events and changes do, whatever keeps what they hold: the
/// same tests in memory and in files. Those of activity, messages and telemetry are in <see cref="ServerAccountTests"/> and
/// <see cref="ServerTelemetryTests"/>.
/// </summary>
public sealed class StoreContractTests
{
    private const long At = 1_796_385_600; // 2026-12-04T12:00:00Z

    private static readonly TokenRecord Whole = new()
    {
        Id = "d_1",
        Account = "lea",
        Device = "Console du salon d'été",
        Scopes = ["library", "saves"],
        Created = At,
        Expires = At + 60,
        Key = Enumerable.Repeat((byte)7, 32).ToArray(),
        RatingCap = new RatingCap { Age = 7 },
        Invitation = "i_1",
        App = new ClientApp { Name = "Paper Shelf", Version = "2.1.0" },
        LastUsed = At + 30,
        Suspended = true,
    };

    private static readonly TokenRecord Plain = new() { Id = "d_2", Account = "lea", Device = "tablet", Scopes = ["library"], Created = At };

    private static void Same(object? expected, object? got) => Assert.Equivalent(expected, got, strict: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Events(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Events;
        StoredEvent Made(int seq) => new(seq, FormattableString.Invariant($"s_{seq}"), "save", new JsonObject { ["schema"] = 1 });
        Assert.NotEmpty(store.Epoch);
        Assert.Equal((0, 0), (store.Seq, store.Floor));
        Assert.Empty(store.After(0));
        for (var n = 1; n <= 5; n++)
        {
            Assert.Equal(n, store.Add(Made, 3).Seq);
        }

        Assert.Equal((5, 2), (store.Seq, store.Floor));
        Assert.Equal(["s_3", "s_4", "s_5"], store.After(0).Select(e => e.Id));
        Assert.Equal(["s_5"], store.After(4).Select(e => e.Id));

        // One that could not be made takes no place
        Assert.Throws<InvalidOperationException>(() => store.Add(_ => throw new InvalidOperationException(), 3));
        Assert.Equal((5, 2), (store.Seq, store.Floor));
        Assert.Throws<ArgumentOutOfRangeException>(() => store.Add(Made, 0));
    }

    /// <summary>What says nothing of a deleted account stays, in its place. L-5.7-7</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EventsForgetAnAccount(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Events;
        void Add(string name, string? user, string data) => store.Add(
            seq => new StoredEvent(seq, FormattableString.Invariant($"s_{seq}"), name, JsonNode.Parse(data)!.AsObject()) { Audience = new EventAudience { User = user } }, 5);
        Add("save", "lea", """{"schema":1}""");
        Add("message", null, """{"schema":1,"id":"m_1","unread":{"lea":4,"noa":2},"unread_quiet":{"lea":3}}""");
        Add("tick", null, """{"schema":1,"unread":{"lea":4}}""");
        Add("message", "lea", """{"schema":1,"id":"m_2","unread":{"lea":5}}""");
        Add("save", "noa", """{"schema":1}""");
        var epoch = store.Epoch;
        store.Forget("lea");
        Assert.Equal((epoch, 5, 0), (store.Epoch, store.Seq, store.Floor));
        Assert.Equal(["s_2", "s_3", "s_5"], store.After(0).Select(e => e.Id));
        Assert.Equal("""{"schema":1,"id":"m_1","unread":{"noa":2},"unread_quiet":{}}""", store.After(0)[0].Data.ToJsonString());
        Assert.Equal("""{"schema":1,"unread":{"lea":4}}""", store.After(0)[1].Data.ToJsonString());

        // The places that are empty now count as before in what is kept
        Add("save", "noa", """{"schema":1}""");
        Assert.Equal((6, 1), (store.Seq, store.Floor));
        Assert.Equal(["s_2", "s_3", "s_5", "s_6"], store.After(0).Select(e => e.Id));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Journal(bool inFile)
    {
        using var folder = new TempFolder();
        IChangeLog Open(int keep) => inFile ? new SqliteJournal(folder.File("journal"), keep) : new MemoryJournal(keep);
        Assert.Throws<ArgumentOutOfRangeException>(() => Open(0));
        var log = Open(3);
        using var opened = log as IDisposable;
        Assert.NotEmpty(log.Epoch);
        Assert.Equal((0, 0), (log.Position, log.Oldest));
        Assert.Empty(log.Since(0, null));
        for (var n = 1; n <= 5; n++)
        {
            log.Record(n == 5 ? "removed" : "added", FormattableString.Invariant($"a_{n}"), n % 2 == 0 ? "ps5" : "switch");
        }

        Assert.Equal((5, 2), (log.Position, log.Oldest));
        Assert.Equal([new("added", "a_3", "switch"), new("added", "a_4", "ps5"), new("removed", "a_5", "switch")], log.Since(0, null));
        Assert.Equal([new("removed", "a_5", "switch")], log.Since(3, "switch"));
        Assert.Empty(log.Since(5, null));
    }

    // L-5.11-11
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Holds(bool inFile)
    {
        using var stores = new Stores(inFile);
        var holds = (IDeviceHolds)stores.Accounts;
        await stores.Admin.CreateUserAsync(new AccountInfo("lea", ["library"]));
        var device = Whole with { Suspended = true };
        var key = device.Key!;
        Assert.False(await holds.KeySuspendedAsync(key));
        await holds.HoldAsync(Plain); // no key: nothing is held
        Assert.Empty(await holds.HoldsAsync());

        await holds.HoldAsync(device);
        await holds.HoldAsync(device with { Id = "d_0" });
        Assert.True(await holds.KeySuspendedAsync(key));
        Assert.False(await holds.KeySuspendedAsync(new byte[32]));
        var held = await holds.HoldsAsync();
        Assert.Equal(["d_0", "d_1"], held.Select(h => h.Id).Order(StringComparer.Ordinal));
        Assert.Equal(held.OrderBy(h => h.Created).ThenBy(h => h.Id, StringComparer.Ordinal).Select(h => h.Id), held.Select(h => h.Id));
        Assert.All(held, h => Assert.Equal((device.Account, device.Device), (h.Account, h.Device)));

        Assert.True(await holds.ReleaseHoldAsync("d_0"));
        Assert.True(await holds.ReleaseHoldAsync("d_1"));
        Assert.False(await holds.ReleaseHoldAsync("d_1"));
        Assert.False(await holds.KeySuspendedAsync(key));

        await holds.HoldAsync(device);
        Assert.True(await stores.Admin.DeleteUserAsync("lea")); // its holds go with it
        Assert.Empty(await holds.HoldsAsync());
        Assert.False(await holds.KeySuspendedAsync(key));
    }

    // L-5.7-7
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Accounts(bool inFile)
    {
        using var stores = new Stores(inFile);
        var (admin, accounts) = (stores.Admin, stores.Accounts);
        var lea = new AccountInfo("lea", ["library", "saves"]) { Created = At, RatingCap = new RatingCap { Age = 12, Unrated = "hide" } };
        await admin.CreateUserAsync(lea);
        await admin.CreateUserAsync(new AccountInfo("noa", ["library"]) { Frozen = true, Created = At });
        var taken = await Assert.ThrowsAsync<AdminException>(async () => await admin.CreateUserAsync(new AccountInfo("lea", ["admin"])));
        Assert.Equal(AdminFailure.Exists, taken.Failure);
        Same(lea, await accounts.AccountAsync("lea"));
        Assert.True((await accounts.AccountAsync("noa"))!.Frozen);
        Assert.Null(await accounts.AccountAsync("sam"));
        Assert.Equal(["lea", "noa"], (await admin.UsersAsync()).Select(u => u.Name));

        Same(lea with { Frozen = true }, await admin.UpdateUserAsync("lea", frozen: true));
        Same(lea with { Frozen = true, Scopes = ["library"] }, await admin.UpdateUserAsync("lea", scopes: ["library"]));
        Same(lea with { Frozen = true, Scopes = ["library"] }, await accounts.AccountAsync("lea"));
        Assert.False((await admin.UpdateUserAsync("noa", frozen: false))!.Frozen);
        Assert.Null(await admin.UpdateUserAsync("sam", frozen: true));

        Assert.True(await admin.DeleteUserAsync("lea"));
        Assert.False(await admin.DeleteUserAsync("lea"));
        Assert.Equal(["noa"], (await admin.UsersAsync()).Select(u => u.Name));
    }

    // L-5.8-4
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tokens(bool inFile)
    {
        using var stores = new Stores(inFile);
        var tokens = stores.Tokens;
        await stores.Admin.CreateUserAsync(new AccountInfo("lea", ["library", "saves"]));
        await tokens.InsertAsync("hash-1", Whole);
        await tokens.InsertAsync("hash-2", Plain);
        Same(Whole, await tokens.FindAsync("hash-1"));
        Same(Plain, await tokens.FindAsync("hash-2"));
        Assert.Null(await tokens.FindAsync("hash-3"));

        // An expired one too: the server says which still work
        Assert.Equal([("hash-1", "d_1"), ("hash-2", "d_2")], (await tokens.ListAsync()).Select(t => (t.Hash, t.Record.Id)));

        await tokens.UsedAsync("d_2", At + 60);
        await tokens.UsedAsync("d_3", At + 60);
        var used = Plain with { LastUsed = At + 60 };
        Same(used, await tokens.FindAsync("hash-2"));
        var app = new ClientApp { Name = "Paper Shelf", Version = "3.0.0" };
        Same(used with { Device = "Deck", App = app }, await tokens.UpdateAsync("d_2", "Deck", app));
        Same(used with { Device = "Deck", App = app }, await tokens.FindAsync("hash-2"));
        Same(Whole, await tokens.UpdateAsync("d_1"));
        Assert.Null(await tokens.UpdateAsync("d_3", "back"));

        // The same token given again replaces what was kept of it
        await tokens.InsertAsync("hash-2", Plain);
        Same(Plain, await tokens.FindAsync("hash-2"));

        Assert.True(await tokens.RevokeAsync("hash-1"));
        Assert.False(await tokens.RevokeAsync("hash-1"));
        Assert.Null(await tokens.UpdateAsync("d_1", "back"));
        await tokens.UsedAsync("d_1", At + 120);
        Assert.Null(await tokens.FindAsync("hash-1"));
        Assert.Equal(["hash-2"], (await tokens.ListAsync()).Select(t => t.Hash));
    }

    private static AccountInvitation Invite(string id, string code, int devices = 1) => new()
    {
        Id = id,
        Code = code,
        User = "lea",
        Scopes = ["library"],
        Expires = At + 60,
        Devices = devices,
        RatingCap = new RatingCap { Age = 10 },
        Note = "for Noor",
        Created = At,
    };

    // L-5.5-2
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Invitations(bool inFile)
    {
        using var stores = new Stores(inFile);
        var admin = stores.Admin;
        await admin.CreateUserAsync(new AccountInfo("lea", ["library"]));
        var first = Invite("i_1", "BCDF-GHJK", devices: 2);
        await admin.CreateInvitationAsync(first);
        await admin.CreateInvitationAsync(Invite("i_2", "LMNP-QRST"));
        Same(first, (await admin.InvitationsAsync())[0]);

        foreach (var code in new[] { "", "BCDFGHJ", "BCDFGHJKL", "BCDFGHJL" })
        {
            Assert.Null(await admin.RedeemAsync(code, At));
        }

        Assert.Null(await admin.RedeemAsync("BCDFGHJK", At + 60)); // expired
        Same(first with { Used = 1 }, await admin.RedeemAsync("BCDFGHJK", At));
        Assert.Equal(2, (await admin.RedeemAsync("BCDFGHJK", At))!.Used);
        Assert.Null(await admin.RedeemAsync("BCDFGHJK", At)); // used up
        Assert.Equal([2, 0], (await admin.InvitationsAsync()).Select(i => i.Used));

        Assert.True(await admin.RevokeInvitationAsync("i_2"));
        Assert.False(await admin.RevokeInvitationAsync("i_2"));
        Assert.Null(await admin.RedeemAsync("LMNPQRST", At));
    }

    /// <summary>Devices that redeem an invitation together never go over its number. L-5.5-2</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnInvitationRedeemedTogether(bool inFile)
    {
        using var stores = new Stores(inFile);
        await stores.Admin.CreateUserAsync(new AccountInfo("lea", ["library"]));
        await stores.Admin.CreateInvitationAsync(Invite("i_1", "BCDF-GHJK", devices: 5));
        var redeemed = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(async () => await stores.Admin.RedeemAsync("BCDFGHJK", At))));
        Assert.Equal([1, 2, 3, 4, 5], redeemed.OfType<AccountInvitation>().Select(i => i.Used).Order());
    }

    [Fact]
    public async Task WhatAFileOfAccountsAlsoDoes()
    {
        using var folder = new TempFolder();
        using var store = new SqliteAccounts(folder.File("accounts"));
        await store.CreateUserAsync(new AccountInfo("lea", ["library", "saves"]));
        await store.InsertAsync("hash-1", Whole);
        await store.InsertAsync("hash-2", Plain);
        Assert.NotNull((await store.AccountAsync("lea"))!.Created);

        Assert.True(store.SetRatingCap("lea", new RatingCap { Age = 3 }));
        Assert.Equal(3, (await store.AccountAsync("lea"))!.RatingCap!.Age);
        Assert.True(store.SetRatingCap("lea", null));
        Assert.Null((await store.AccountAsync("lea"))!.RatingCap);
        Assert.False(store.SetRatingCap("sam", null));

        Assert.True(store.SetSuspended("d_1", false));
        Assert.False((await store.FindAsync("hash-1"))!.Suspended);
        Assert.True(store.SetSuspended("d_2", true));
        Assert.True((await store.FindAsync("hash-2"))!.Suspended);
        Assert.False(store.SetSuspended("d_3", true));

        // Its devices' scopes are cut back with its own, for good
        await store.UpdateUserAsync("lea", scopes: ["library"]);
        await store.UpdateUserAsync("lea", scopes: ["library", "saves"]);
        Assert.Equal(["library"], (await store.FindAsync("hash-1"))!.Scopes);

        // Its devices and its invitations go with it
        await store.CreateInvitationAsync(Invite("i_1", "BCDF-GHJK"));
        Assert.True(await store.DeleteUserAsync("lea"));
        Assert.Empty(await store.ListAsync());
        Assert.Empty(await store.InvitationsAsync());
        await Assert.ThrowsAnyAsync<Exception>(async () => await store.InsertAsync("hash-1", Whole));
        Assert.Empty(await store.ListAsync()); // a token is never nobody's
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Requests(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Requests;
        var first = new StoredRequest("r_2", "lea", "switch", "0100000000000001", "open", At) { Name = "Frostline" };
        var second = new StoredRequest("r_1", "noa", "ps5", "CUSA00001", "open", At);
        await store.AddAsync(first);
        await store.AddAsync(second);
        Assert.Equal([first, second], await store.RequestsAsync(null)); // as they came
        Assert.Equal([second], await store.RequestsAsync("noa"));

        var declined = first.WithStatus("declined", "no", At + 60);
        Assert.Equal(declined, await store.SetStatusAsync("r_2", "declined", "no", At + 60));
        Assert.Equal([declined], await store.RequestsAsync("lea"));
        Assert.Equal(first.WithStatus("done", null, At + 120), await store.SetStatusAsync("r_2", "done", null, At + 120));
        Assert.Null(await store.SetStatusAsync("r_3", "done", null, At));

        Assert.Null(await store.RemoveAsync("noa", "r_2")); // another's
        Assert.Equal("r_2", (await store.RemoveAsync("lea", "r_2"))!.Id);
        Assert.Null(await store.RemoveAsync("lea", "r_2"));
        await store.ForgetAsync("noa");
        Assert.Empty(await store.RequestsAsync(null));
    }

    private const string Early = "2026-12-04T11:00:00.000Z";

    private const string Late = "2026-12-04T11:30:00.000Z";

    private static SyncItem Wish(string key, string time, JsonNode? value = null, bool gone = false) => new()
    {
        Key = key,
        Value = value,
        Deleted = gone ? true : null,
        Updated = time,
        Nulls = !gone && value is null ? new HashSet<string> { "value" } : Read.NoNulls,
    };

    private static async Task RefusedAsync(int status, Func<Task> call) =>
        Assert.Equal(status, (await Assert.ThrowsAsync<ServerProblemException>(call)).Status);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SyncData(bool inFile)
    {
        using var stores = new Stores(inFile, () => At * 1000);
        var store = stores.Sync;
        Task<SyncRead> MergeAsync(string generation, SyncItem[] items, string? ifMatch = null, int limit = 10) =>
            store.MergeAsync("lea", "wishes", generation, items, ifMatch, At * 1000, 300, limit).AsTask();
        Task<SyncRead> ReadAsync(long? since = null) => store.ReadAsync("lea", "wishes", since).AsTask();
        static string Said(SyncRead read) => string.Join(' ', read.Items.Select(i =>
            $"{i.Key}={(i.Deleted ? "gone" : i.Value?.ToJsonString() ?? "null")}@{i.Rev.ToString(CultureInfo.InvariantCulture)}")
            .Prepend(read.Rev.ToString(CultureInfo.InvariantCulture)));

        var (generation, collections) = await store.OverviewAsync("lea", ["wishes", "installed"]);
        Assert.StartsWith("g_", generation, StringComparison.Ordinal);
        Assert.Equal([("installed", (0L, 0L)), ("wishes", (0L, 0L))], collections.Select(c => (c.Key, c.Value)).Order());

        var first = await MergeAsync(generation, [Wish("a", Early, 1), Wish("b", Early, "e"), Wish("n", Early), Wish("a", Late, 2.5)]);
        Assert.Equal("4 a=1@1 b=\"e\"@2 n=null@3 a=2.5@4", Said(first));
        Assert.Equal(At * 1000, first.Items[0].Kept);

        // An older one is not kept: what is there is said back
        Assert.Equal("4 a=2.5@4", Said(await MergeAsync(generation, [Wish("a", Early, 9)])));
        await MergeAsync(generation, [Wish("b", Late, gone: true)]);

        var whole = await ReadAsync();
        Assert.Equal((generation, "5 n=null@3 a=2.5@4"), (whole.Generation, Said(whole)));
        Assert.Equal((Late, At * 1000), (whole.Items[^1].Updated, whole.Items[^1].Kept));
        Assert.Equal("5 a=2.5@4 b=gone@5", Said(await ReadAsync(3)));
        Assert.Equal((5, 2), (await store.OverviewAsync("lea", ["wishes"])).Collections["wishes"]);

        await RefusedAsync(400, () => ReadAsync(6));
        await RefusedAsync(409, () => MergeAsync("g_other", []));
        await RefusedAsync(412, () => MergeAsync(generation, [], "\"" + generation + "-4\""));
        Assert.Equal(5, (await MergeAsync(generation, [], "\"" + generation + "-5\"")).Rev);

        // The deletion counts, and nothing of a refused merge is kept
        await RefusedAsync(413, () => MergeAsync(generation, [Wish("a", Late, 3), Wish("c", Late, 3), Wish("d", Late, 3)], limit: 4));
        Assert.Equal(5, (await ReadAsync()).Rev);
        Assert.Equal(6, (await MergeAsync(generation, [Wish("c", Late)], limit: 4)).Rev);

        await store.EraseAsync("lea", "installed");
        var after = await ReadAsync();
        Assert.NotEqual(generation, after.Generation);
        Assert.Equal(6, after.Rev);
        await store.EraseAsync("lea");
        var erased = await ReadAsync();
        Assert.NotEqual(after.Generation, erased.Generation);
        Assert.Equal("0", Said(erased));
        await store.ForgetAsync("lea");
        Assert.NotEqual(erased.Generation, (await ReadAsync()).Generation);
    }

    // L-20.5-2
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeletionsTooOld(bool inFile)
    {
        var now = At * 1000;
        using var stores = new Stores(inFile, () => now);
        var store = stores.Sync;
        var generation = (await store.OverviewAsync("lea", [])).Generation;
        await store.MergeAsync("lea", "wishes", generation, [Wish("a", Early, gone: true), Wish("b", Early, 1)], null, now, 300, 10);
        now += 30 * 86_400_000L;
        Assert.Equal(2, (await store.ReadAsync("lea", "wishes", 0)).Items.Count);
        now++;
        await RefusedAsync(410, () => store.ReadAsync("lea", "wishes", 0).AsTask());
        Assert.Equal(["b"], (await store.ReadAsync("lea", "wishes", 1)).Items.Select(i => i.Key));
    }

    [Fact]
    public void AFileOfSyncDataKeepsItsDeletions30DaysAtLeast()
    {
        using var folder = new TempFolder();
        Assert.Throws<ArgumentException>(() => new SqliteSync(folder.File("sync"), retentionDays: 29));
        Assert.Empty(Directory.GetFiles(folder.Path));
    }

    internal static AppBackup Backup(string id, string homebrew = "org.example.exampleshelf", string bytes = "first") => new()
    {
        Platform = "switch",
        Homebrew = homebrew,
        BackupId = id,
        Created = "2026-12-04T12:00:00Z",
        Size = bytes.Length,
        Sha256 = Digests.Sha256Hex(Encoding.UTF8.GetBytes(bytes)),
        Device = "Console du salon d'été",
        DeviceId = "d_1",
        Encryption = new AppEncryption { Scheme = "lantern-app-e2e-1", KeyId = "0a1b2c3d4e5f6071" },
    };

    internal static async Task<string> TextAsync(LibraryFile? file, long start = 0, long? end = null)
    {
        await using var stream = file!.Open(start, end ?? file.Size);
        using var text = new StreamReader(stream);
        return await text.ReadToEndAsync();
    }

    // L-9.5-32, L-9.5-36
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AppBackupPartsForgottenLeaveTheBackups(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.AppBackups;
        var entry = Backup("b_1");
        var document = entry.ToJson();
        document["parts"] = new JsonArray("activity");
        document["app_version"] = "1.5.0";
        await store.KeepAsync("lea", AppBackup.FromJson(JsonSerializer.SerializeToElement(document)), "first"u8.ToArray());
        Assert.Equal(["activity"], Assert.Single(await store.BackupsAsync("lea")).Entry.Parts);
        await store.ForgetPartsAsync();
        await store.ForgetPartsAsync();
        var kept = Assert.Single(await store.BackupsAsync("lea")).Entry;
        Assert.Equal((null, null), (kept.Parts, kept.AppVersion));
        Assert.Equal("first", await TextAsync(await store.ArchiveAsync("lea", "b_1")));
    }

    // L-9.5-8
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AppBackups(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.AppBackups;
        async Task<IEnumerable<string>> Ids(string user) => (await store.BackupsAsync(user)).Select(b => b.Entry.BackupId);
        ValueTask Keep(string user, string id, string bytes) => store.KeepAsync(user, Backup(id, bytes: bytes), Encoding.UTF8.GetBytes(bytes));

        Assert.Empty(await Ids("lea"));
        Assert.Null(await store.ArchiveAsync("lea", "b_1"));
        await Keep("lea", "b_1", "first");
        await Keep("noa", "b_2", "other");
        await Keep("lea", "b_3", "third");
        Assert.Equal(["b_1", "b_3"], await Ids("lea"));
        var held = await store.BackupsAsync("lea");
        Assert.True(held[1].Seq > held[0].Seq);
        Same(Backup("b_1"), held[0].Entry);

        var file = (await store.ArchiveAsync("lea", "b_1"))!;
        Assert.Equal((5, Backup("b_1").Sha256, string.Empty), (file.Size, file.Sha256, file.ContentType));
        Assert.Equal("first", await TextAsync(file));
        Assert.Equal("ir", await TextAsync(file, 1, 3));
        Assert.Null(await store.ArchiveAsync("lea", "b_2")); // another's

        await store.DropAsync("lea", new HashSet<string> { "b_1", "b_2", "b_9" });
        Assert.Equal(["b_3"], await Ids("lea"));
        Assert.Equal(["b_2"], await Ids("noa"));
        Assert.Null(await store.ArchiveAsync("lea", "b_1"));
        await store.ForgetAsync("lea");
        Assert.Empty(await Ids("lea"));
        await Keep("lea", "b_4", "again");
        Assert.True(Assert.Single(await store.BackupsAsync("lea")).Seq > held[1].Seq); // an order is never given again
    }

    internal static Save Archive(string id, string bytes = "first", bool sealedUp = false) => new()
    {
        Platform = "switch",
        TitleId = "0100000000000001",
        SaveId = id,
        Created = "2026-12-04T12:00:00Z",
        Size = bytes.Length,
        Sha256 = Digests.Sha256Hex(Encoding.UTF8.GetBytes(bytes)),
        Slot = "auto",
        Note = "avant l'été",
        Encryption = sealedUp ? new Encryption { Scheme = "lantern-e2e-1", KeyId = "0a1b2c3d4e5f6071" } : null,
    };

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Saves(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Saves;
        async Task<IEnumerable<string>> Ids(string user) => (await store.SavesAsync(user)).Select(s => s.SaveId);
        ValueTask Keep(string user, string id, string bytes, bool sealedUp = false) =>
            store.KeepAsync(user, Archive(id, bytes, sealedUp), Encoding.UTF8.GetBytes(bytes));

        Assert.Empty(await Ids("lea"));
        Assert.Null(await store.ArchiveAsync("lea", "s_1"));
        await Keep("lea", "s_1", "first");
        await Keep("noa", "s_2", "other");
        await Keep("lea", "s_3", "third", sealedUp: true);
        Assert.Equal(["s_1", "s_3"], await Ids("lea"));
        Same(Archive("s_1"), (await store.SavesAsync("lea"))[0]);

        var file = (await store.ArchiveAsync("lea", "s_1"))!;
        Assert.Equal((5, Archive("s_1").Sha256, "application/zip"), (file.Size, file.Sha256, file.ContentType));
        Assert.Equal("first", await TextAsync(file));
        Assert.Equal("ir", await TextAsync(file, 1, 3));
        Assert.Equal("application/octet-stream", (await store.ArchiveAsync("lea", "s_3"))!.ContentType);
        Assert.Null(await store.ArchiveAsync("lea", "s_2")); // another's

        Assert.False(await store.DropSaveAsync("lea", "s_2"));
        Assert.True(await store.DropSaveAsync("lea", "s_1"));
        Assert.False(await store.DropSaveAsync("lea", "s_1"));
        Assert.Null(await store.ArchiveAsync("lea", "s_1"));
        await store.ForgetAsync("lea");
        Assert.Empty(await Ids("lea"));
        Assert.Equal(["s_2"], await Ids("noa"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Uploads(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Saves;
        const string Bytes = "the bytes of a backup";
        var bytes = Encoding.UTF8.GetBytes(Bytes);
        var session = new UploadSession("u_1", "lea", Archive(string.Empty, Bytes), At + 3600);
        await store.OpenUploadAsync(session);
        await store.OpenUploadAsync(session with { Id = "u_2", User = "noa" });
        await store.OpenUploadAsync(session with { Id = "u_3" });
        Assert.Null(await store.UploadAsync("u_4"));
        Same(session, await store.UploadAsync("u_1"));

        Assert.Equal(9, await store.AppendAsync("u_1", bytes.AsMemory(0, 9)));
        Assert.Equal(bytes.Length, await store.AppendAsync("u_1", bytes.AsMemory(9)));
        Same(session with { Offset = bytes.Length }, await store.UploadAsync("u_1"));
        Assert.Equal([("u_1", bytes.Length), ("u_2", 0), ("u_3", 0)], (await store.UploadsAsync()).Select(u => (u.Id, u.Offset)).Order());
        var (digest, head) = await store.UploadDigestAsync("u_1");
        Assert.Equal((session.Save.Sha256, "the bytes of a b"), (digest, Encoding.UTF8.GetString(head)));
        Assert.Empty((await store.UploadDigestAsync("u_2")).Head);

        await store.KeepUploadAsync("u_1", Archive("s_1", Bytes));
        Assert.Null(await store.UploadAsync("u_1"));
        Same(Archive("s_1", Bytes), Assert.Single(await store.SavesAsync("lea")));
        Assert.Equal(Bytes, await TextAsync(await store.ArchiveAsync("lea", "s_1")));
        foreach (var unknown in new[] { "u_1", "u_4" })
        {
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await store.AppendAsync(unknown, bytes));
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await store.UploadDigestAsync(unknown));
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await store.KeepUploadAsync(unknown, Archive("s_2", Bytes)));
            await store.AbandonAsync(unknown);
        }

        // Opened again, it starts again
        await store.AppendAsync("u_3", bytes);
        await store.OpenUploadAsync(session with { Id = "u_3" });
        Assert.Equal(0, (await store.UploadAsync("u_3"))!.Offset);
        await store.ForgetAsync("lea");
        Assert.Empty(await store.SavesAsync("lea"));
        Assert.Equal(["u_2"], (await store.UploadsAsync()).Select(u => u.Id));
        await store.AbandonAsync("u_2");
        Assert.Empty(await store.UploadsAsync());
    }
}
