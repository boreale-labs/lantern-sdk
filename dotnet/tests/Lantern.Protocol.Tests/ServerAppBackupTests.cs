// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>The apps' own backups (SPEC.md § 9.5) on the server's side: its owner's mode, the scope, the limits, what is refused and what is kept.</summary>
public sealed class ServerAppBackupTests
{
    private const string Frostline = "org.example.frostline", Lamp = "org.example.lamp", KeyId = "0a1b2c3d4e5f6071";

    private static readonly string[] Apps = ["library", "account", "app_backups"];

    /// <summary>What a server takes for an encrypted backup: it can check no more than its first bytes.</summary>
    private static byte[] Sealed(int mark = 0, int size = 200)
    {
        var data = new byte[size];
        data.AsSpan(16).Fill((byte)mark);
        "LTNAPP01"u8.CopyTo(data);
        Convert.FromHexString(KeyId).CopyTo(data, 8);
        return data;
    }

    private static string At(string? id = null, string homebrew = Frostline) => "/app-backups/" + homebrew + (id is null ? string.Empty : "/" + id);

    private static readonly (string, string)[] Android = [("Lantern-Platform", "android")];

    private sealed record Answer(int Status, Headers Headers, byte[] Body)
    {
        public string Text => Encoding.UTF8.GetString(Body);

        public JsonObject Json => JsonNode.Parse(Text)!.AsObject();

        public string? Code => (string?)Json["code"];
    }

    /// <summary>
    /// A server with two accounts that hold the scope, <c>lea</c> (two consoles) and <c>noa</c>, and <c>sam</c>, an
    /// administrator who has saves but not this scope.
    /// </summary>
    private sealed class House
    {
        private House(IAppBackupStore store, AppBackupsMode mode, AppBackupLimits limits, bool open, AppBackupPartsAsked parts) =>
            Server = new LanternServer(DemoLibrary.Create(), Served.Options() with
            {
                Auth = new ServerAuth(Accounts, Tokens) { BearerOnly = true, Admin = Accounts, Public = open },
                Saves = new SaveOptions(new MemorySaves()),
                AppBackups = new AppBackupOptions(store) { Mode = mode, Limits = limits, Parts = parts },
            });

        private MemoryAccounts Accounts { get; } = new();

        private MemoryTokens Tokens { get; } = new();

        public LanternServer Server { get; }

        public static async Task<House> CreateAsync(
            AppBackupsMode mode = AppBackupsMode.Open, AppBackupLimits? limits = null, IAppBackupStore? store = null, bool open = false,
            AppBackupPartsAsked parts = AppBackupPartsAsked.None)
        {
            var house = new House(store ?? new MemoryAppBackups(), mode, limits ?? new AppBackupLimits(), open, parts);
            foreach (var (user, device, scopes) in new[]
                     {
                         ("lea", "lea", Apps), ("lea", "lea-2", Apps), ("noa", "noa", Apps), ("sam", "sam", ["library", "saves", "account", "admin"]),
                     })
            {
                if (user == device)
                {
                    house.Accounts.Insert(new AccountInfo(user, scopes));
                }

                await house.Tokens.InsertAsync(
                    TokenStore.Hash("tok_" + device),
                    new TokenRecord { Id = "d_" + device, Account = user, Device = device, Scopes = scopes, Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
            }

            return house;
        }

        /// <summary>Asks as <paramref name="who"/>; a header given empty is not sent.</summary>
        public async Task<Answer> AskAsync(string? who, string method, string path, byte[]? body = null, params (string Name, string Value)[] more)
        {
            var headers = new Headers().Set("Host", "127.0.0.1");
            if (who is not null)
            {
                headers.Set("Authorization", "Bearer tok_" + who);
            }

            foreach (var (name, value) in more.GroupBy(h => h.Name).Select(g => g.Last()).Where(h => h.Value.Length > 0))
            {
                headers.Set(name, value);
            }

            var cut = path.IndexOf('?', StringComparison.Ordinal);
            var target = cut < 0 ? path : path[..cut];
            var reply = await Server.HandleAsync(new ServerRequest(method, target.StartsWith("/.", StringComparison.Ordinal) ? target : DemoLibrary.Base + "/v1" + target)
            {
                Query = cut < 0 ? string.Empty : path[(cut + 1)..],
                Headers = headers,
                Body = body ?? [],
                Remote = "127.0.0.1",
            });
            return new Answer(reply.Status, reply.Headers, await reply.BytesAsync());
        }

        public async Task<int> StatusAsync(string? who, string method, string path, params (string, string)[] more) =>
            (await AskAsync(who, method, path, null, more)).Status;

        /// <summary>Sends <paramref name="data"/> as a client does, but for the headers given.</summary>
        public Task<Answer> SendAsync(string who, byte[] data, string homebrew = Frostline, params (string, string)[] but) => AskAsync(
            who,
            "POST",
            At(homebrew: homebrew),
            data,
            [
                ("Content-Type", "application/octet-stream"),
                ("Content-Digest", Digests.FormatDigest(Digests.Sha256Hex(data))),
                ("Lantern-Save-Encryption", "lantern-app-e2e-1; key_id=" + KeyId),
                ("Lantern-Platform", "switch"),
                .. but,
            ]);

        /// <summary>Sends it, kept: its id.</summary>
        public async Task<string> KeptAsync(string who, byte[] data, string homebrew = Frostline, params (string, string)[] but)
        {
            var answer = await SendAsync(who, data, homebrew, but);
            Assert.True(answer.Status == 201, answer.Text);
            return (string)answer.Json["backup_id"]!;
        }

        public async Task<JsonObject> ListAsync(string who, string query = "")
        {
            var answer = await AskAsync(who, "GET", "/app-backups" + query);
            Assert.True(answer.Status == 200, answer.Text);
            Assert.Empty(Schemas.Validate("app-backups", LanternJson.Load(answer.Body)));
            return answer.Json;
        }

        public async Task<string[]> IdsAsync(string who, string query = "") => Ids(await ListAsync(who, query));

        public async Task<Handshake> HelloAsync(string? who) => Handshake.FromJson(LanternJson.Load((await AskAsync(who, "GET", "/.well-known/lantern")).Body));
    }

    private static string[] Ids(JsonObject page) => [.. page["items"]!.AsArray().Select(i => (string)i!["backup_id"]!)];

    // L-9.5-1
    [Fact]
    public async Task ItIsOffUntilItsOwnerTurnsItOn()
    {
        Assert.Equal(AppBackupsMode.Off, new AppBackupOptions(new MemoryAppBackups()).Mode);
        var house = await House.CreateAsync(AppBackupsMode.Off);
        var hello = await house.HelloAsync("lea");
        Assert.Equal(0, hello.Features.GetValueOrDefault("app_backups"));
        Assert.Null(hello.Limits!.AppBackupSize);
        Assert.Equal(404, (await house.SendAsync("lea", Sealed())).Status);
        Assert.Equal(404, await house.StatusAsync("lea", "GET", "/app-backups"));

        house.Server.AppBackupsMode = AppBackupsMode.Open;
        Assert.Equal(1, (await house.HelloAsync("lea")).Features["app_backups"]);
        var kept = await house.KeptAsync("lea", Sealed());

        // What was kept is no longer given, and is not erased
        house.Server.AppBackupsMode = AppBackupsMode.Off;
        foreach (var path in new[] { "/app-backups", At(kept) })
        {
            Assert.Equal(404, await house.StatusAsync("lea", "GET", path));
        }

        house.Server.AppBackupsMode = AppBackupsMode.Open;
        Assert.Equal([kept], await house.IdsAsync("lea"));
    }

    // L-9.5-1
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheScopeSavesDoesNotGiveItNorAPublicLibrary(bool open)
    {
        var house = await House.CreateAsync(open: open);
        foreach (var who in new[] { "sam", null })
        {
            var hello = await house.HelloAsync(who);
            Assert.Equal(0, hello.Features.GetValueOrDefault("app_backups"));
            Assert.Null(hello.Limits?.AppBackupSize);
            Assert.Null(hello.Limits?.AppBackupsKept);
            Assert.Null(hello.Limits?.AppBackupsNew);
        }

        Assert.Equal(403, await house.StatusAsync("sam", "GET", "/app-backups"));
        Assert.Equal(401, await house.StatusAsync(null, "GET", "/app-backups"));
        Assert.False((await house.AskAsync("sam", "GET", "/account")).Json["totals"]!.AsObject().ContainsKey("app_backups"));
        Assert.Equal(0, (int)(await house.AskAsync("lea", "GET", "/account")).Json["totals"]!["app_backups"]!);
    }

    // L-9.5-7
    [Fact]
    public async Task ItSaysItsLimitsAndKeepsToThem()
    {
        var house = await House.CreateAsync(limits: new AppBackupLimits { Size = 1 << 20, Kept = 3 });
        var limits = (await house.HelloAsync("lea")).Limits!;
        Assert.Equal((1L << 20, 3L), (limits.AppBackupSize, limits.AppBackupsKept));
        Assert.Null(limits.AppBackupsNew);
        await house.KeptAsync("lea", Sealed(size: 1 << 20));
        var over = await house.SendAsync("lea", Sealed(size: (1 << 20) + 1));
        Assert.Equal((413, "too_large"), (over.Status, over.Code));
    }

    /// <summary>The largest one is read whole, although it is above the limit of every other body.</summary>
    [Fact]
    public async Task ABodyMayBeAsLargeAsTheLargestBackup()
    {
        var house = await House.CreateAsync(limits: new AppBackupLimits { Size = 20 << 20 });
        Assert.Equal(20 << 20, house.Server.RequestBodyLimit);
    }

    // L-9.5-8
    [Fact]
    public async Task AnEntrySaysNoMoreThanTheSpecification()
    {
        var house = await House.CreateAsync();
        var data = Sealed(1);
        var answer = await house.SendAsync("lea", data);
        Assert.Equal(201, answer.Status);
        Assert.Empty(Schemas.Validate("app-backup", LanternJson.Load(answer.Body)));
        var entry = answer.Json;
        Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z", (string)entry["created"]!);
        entry.Remove("created");
        var id = (string)entry["backup_id"]!;
        var expected = new JsonObject
        {
            ["schema"] = 1,
            ["platform"] = "switch",
            ["homebrew"] = Frostline,
            ["backup_id"] = id,
            ["size"] = data.Length,
            ["sha256"] = Digests.Sha256Hex(data),
            ["device"] = "lea",
            ["device_id"] = "d_lea",
            ["encryption"] = new JsonObject { ["scheme"] = "lantern-app-e2e-1", ["key_id"] = KeyId },
        };
        Assert.True(JsonNode.DeepEquals(expected, entry), entry.ToJsonString());

        var got = await house.AskAsync("lea", "GET", At(id));
        Assert.Equal((200, "application/octet-stream"), (got.Status, got.Headers["Content-Type"]));
        Assert.Equal(data, got.Body);
        var head = await house.AskAsync("lea", "HEAD", At(id));
        Assert.Equal((200, 0, "200"), (head.Status, head.Body.Length, head.Headers["Content-Length"]));
    }

    // L-9.5-5, L-9.5-6: and the answer does not say back what was sent
    [Fact]
    public async Task WhatIsNotEncryptedIsRefusedAndNotKept()
    {
        var house = await House.CreateAsync();
        var good = Sealed();
        var answers = new List<Answer>
        {
            await house.SendAsync("lea", Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("{\"history\": \"Mira played for nine hours\"}", 4)))),
            await house.SendAsync("lea", [.. "LTNE2E01"u8, .. good[8..]]),
            await house.SendAsync("lea", Sealed(size: 103)),
            await house.SendAsync("lea", []),
            await house.SendAsync("lea", good, but: ("Content-Digest", string.Empty)),
            await house.SendAsync("lea", good, but: ("Content-Digest", "md5=:AAAA:")),
            await house.SendAsync("lea", good, "frostline"),
            await house.SendAsync("lea", good, but: ("Lantern-Platform", string.Empty)),
        };
        foreach (var value in new[]
                 {
                     string.Empty, "lantern-save-e2e-1; key_id=" + KeyId, "lantern-app-e2e-1", "lantern-app-e2e-1; key_id=nine hours",
                     "lantern-app-e2e-1; key_id=ffffffffffffffff",
                 })
        {
            answers.Add(await house.SendAsync("lea", good, but: ("Lantern-Save-Encryption", value)));
        }

        foreach (var answer in answers)
        {
            Assert.True(answer.Status == 400, answer.Text);
            Assert.DoesNotContain("nine hours", answer.Text, StringComparison.Ordinal);
        }

        var wrong = await house.SendAsync("lea", good, but: ("Content-Digest", Digests.FormatDigest(Digests.Sha256Hex([]))));
        Assert.Equal((422, "digest_mismatch"), (wrong.Status, wrong.Code));
        Assert.Empty(await house.IdsAsync("lea"));
        await house.KeptAsync("lea", Sealed(size: 104));
    }

    // L-9.5-9: for that homebrew, by that device, while they are kept
    [Fact]
    public async Task TheSameBytesAgainAreTheSameBackup()
    {
        var house = await House.CreateAsync();
        Answer first = await house.SendAsync("lea", Sealed()), again = await house.SendAsync("lea", Sealed());
        Assert.Equal((201, 200), (first.Status, again.Status));
        Assert.Equal(first.Text, again.Text);
        await house.KeptAsync("lea", Sealed(), Lamp);
        await house.KeptAsync("lea", Sealed(), but: Android);
        await house.KeptAsync("lea-2", Sealed());
        await house.KeptAsync("noa", Sealed());
        Assert.Equal(4, (await house.IdsAsync("lea")).Length);
        Assert.Equal(204, await house.StatusAsync("lea", "DELETE", At((string)first.Json["backup_id"]!)));
        await house.KeptAsync("lea", Sealed());
    }

    /// <summary>A store that answers later, as one on a disk does.</summary>
    private sealed class Slow : IAppBackupStore
    {
        private readonly MemoryAppBackups _inner = new();

        public async ValueTask<IReadOnlyList<StoredAppBackup>> BackupsAsync(string user, CancellationToken cancellationToken = default)
        {
            await Task.Delay(5, cancellationToken);
            return await _inner.BackupsAsync(user, cancellationToken);
        }

        public ValueTask<LibraryFile?> ArchiveAsync(string user, string backupId, CancellationToken cancellationToken = default) =>
            _inner.ArchiveAsync(user, backupId, cancellationToken);

        public async ValueTask KeepAsync(string user, AppBackup entry, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            await Task.Delay(5, cancellationToken);
            await _inner.KeepAsync(user, entry, data, cancellationToken);
        }

        public ValueTask DropAsync(string user, IReadOnlySet<string> backupIds, CancellationToken cancellationToken = default) =>
            _inner.DropAsync(user, backupIds, cancellationToken);

        public ValueTask ForgetPartsAsync(CancellationToken cancellationToken = default) => _inner.ForgetPartsAsync(cancellationToken);

        public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default) => _inner.ForgetAsync(user, cancellationToken);
    }

    [Fact]
    public async Task SentTwiceAtOnceItIsKeptOnceWhateverTheStore()
    {
        var house = await House.CreateAsync(store: new Slow());
        var both = await Task.WhenAll(house.SendAsync("lea", Sealed()), house.SendAsync("lea", Sealed()));
        Assert.Equal([200, 201], both.Select(a => a.Status).Order());
        Assert.Single(await house.IdsAsync("lea"));
    }

    // L-9.5-10
    [Fact]
    public async Task TheOldestOfOneHomebrewPlatformAndDeviceGoes()
    {
        var house = await House.CreateAsync(limits: new AppBackupLimits { Kept = 2 });
        string[] other =
        [
            await house.KeptAsync("lea", Sealed(9), Lamp), await house.KeptAsync("lea-2", Sealed(9)), await house.KeptAsync("lea", Sealed(9), but: Android),
        ];
        var mine = new List<string>();
        for (var n = 0; n < 4; n++)
        {
            mine.Add(await house.KeptAsync("lea", Sealed(n)));
        }

        Assert.Equal([mine[3], mine[2], other[2], other[1], other[0]], await house.IdsAsync("lea"));
        Assert.Equal(404, await house.StatusAsync("lea", "GET", At(mine[0])));
    }

    // L-9.5-10
    [Fact]
    public async Task AnAccountThatIsFullLosesNothing()
    {
        var house = await House.CreateAsync(limits: new AppBackupLimits { Size = 1 << 20, Kept = 2, Total = (1 << 20) + 500 });
        var small = await house.KeptAsync("lea", Sealed(1), Lamp);
        var big = await house.KeptAsync("lea", Sealed(2, 1 << 20));
        var full = await house.SendAsync("lea", Sealed(3, 1000));
        Assert.Equal((413, "too_large"), (full.Status, full.Code));
        Assert.Equal([big, small], await house.IdsAsync("lea"));
        await house.KeptAsync("noa", Sealed(3, 1000)); // its room is its own
        await house.KeptAsync("lea", Sealed(4));
    }

    // L-9.5-22: what is there is still listed, given and erased
    [Fact]
    public async Task ClosedItTakesNoNewOne()
    {
        var house = await House.CreateAsync();
        string first = await house.KeptAsync("lea", Sealed(0)), second = await house.KeptAsync("lea", Sealed(1));
        house.Server.AppBackupsMode = AppBackupsMode.Closed;
        var hello = await house.HelloAsync("lea");
        Assert.Equal(1, hello.Features["app_backups"]);
        Assert.False(hello.Limits!.AppBackupsNew);
        foreach (var data in new[] { Sealed(7), Sealed(0), "clear"u8.ToArray() })
        {
            var answer = await house.SendAsync("lea", data);
            Assert.Equal((403, "forbidden"), (answer.Status, answer.Code));
        }

        Assert.Equal([second, first], await house.IdsAsync("lea"));
        Assert.Equal(200, await house.StatusAsync("lea", "GET", At(first)));
        Assert.Equal(204, await house.StatusAsync("lea", "DELETE", At(first)));
        Assert.Equal(204, await house.StatusAsync("lea", "DELETE", At()));
        Assert.Empty(await house.IdsAsync("lea"));
    }

    // L-9.5-4, L-9.5-11: an administrator's neither
    [Fact]
    public async Task NoOneElsesIsListedGivenOrErased()
    {
        var house = await House.CreateAsync();
        var mine = await house.KeptAsync("lea", Sealed());
        Assert.Empty(await house.IdsAsync("noa"));
        Assert.Equal(404, await house.StatusAsync("noa", "GET", At(mine)));
        Assert.Equal(404, await house.StatusAsync("noa", "DELETE", At(mine)));
        Assert.Equal(204, await house.StatusAsync("noa", "DELETE", At()));
        Assert.Equal(403, await house.StatusAsync("sam", "GET", At(mine)));

        // The account's own other console sees it
        Assert.Equal([mine], await house.IdsAsync("lea-2"));
        Assert.Equal(404, await house.StatusAsync("lea", "GET", At(mine, Lamp)));
        Assert.Equal(404, await house.StatusAsync("lea", "GET", At(mine), Android));
        Assert.Equal(204, await house.StatusAsync("lea-2", "DELETE", At(mine)));
        Assert.Equal(404, await house.StatusAsync("lea", "GET", At(mine)));
        Assert.Equal(404, await house.StatusAsync("lea", "DELETE", At(mine)));
    }

    // L-9.5-4, L-9.5-11
    [Fact]
    public async Task ItListsByPageAndErasesAHomebrews()
    {
        var house = await House.CreateAsync();
        var ids = new List<string>();
        for (var n = 0; n < 5; n++)
        {
            ids.Add(await house.KeptAsync("lea", Sealed(n), n % 2 == 1 ? Lamp : Frostline));
        }

        var android = await house.KeptAsync("lea", Sealed(9), but: Android);
        string[] newest = [android, .. ids.AsEnumerable().Reverse()];
        var listed = await house.IdsAsync("lea");
        Assert.Equal(newest, listed);
        Assert.Equal([ids[3], ids[1]], await house.IdsAsync("lea", "?homebrew=" + Lamp));
        Assert.Equal([android], await house.IdsAsync("lea", "?platform=android"));
        Assert.Equal(400, await house.StatusAsync("lea", "GET", "/app-backups?homebrew=lamp"));
        var page = await house.ListAsync("lea", "?page_size=4");
        Assert.Equal((6, 4), ((int)page["total"]!, Ids(page).Length));
        var next = (string)page["next"]!;
        Assert.Equal([ids[1], ids[0]], await house.IdsAsync("lea", "?page_size=4&cursor=" + next));
        Assert.Equal(400, await house.StatusAsync("lea", "GET", "/app-backups?homebrew=" + Lamp + "&cursor=" + next));

        Assert.Equal(204, await house.StatusAsync("lea", "DELETE", At(), ("Lantern-Platform", "switch")));
        Assert.Equal([android, ids[3], ids[1]], await house.IdsAsync("lea"));
        Assert.Equal(204, await house.StatusAsync("lea", "DELETE", At()));
        Assert.Equal(204, await house.StatusAsync("lea", "DELETE", At())); // none left: no error
        Assert.Equal([ids[3], ids[1]], await house.IdsAsync("lea"));
    }

    [Fact]
    public async Task AnAddressWithAnEmptyPartIsNoRoute()
    {
        var house = await House.CreateAsync();
        foreach (var path in new[] { "/app-backups/", At() + "/", "/app-backups//b_1" })
        {
            Assert.Equal(404, await house.StatusAsync("lea", "GET", path));
        }
    }

    // L-5.7-7: also while the family is closed or off
    [Theory]
    [InlineData(AppBackupsMode.Off)]
    [InlineData(AppBackupsMode.Open)]
    [InlineData(AppBackupsMode.Closed)]
    public async Task AnAccountDeletedTakesThemAlong(AppBackupsMode mode)
    {
        var store = new MemoryAppBackups();
        var house = await House.CreateAsync(store: store);
        await house.KeptAsync("lea", Sealed());
        await house.KeptAsync("noa", Sealed());
        house.Server.AppBackupsMode = mode;
        await house.Server.DeleteAccountAsync("lea");
        Assert.Empty(await store.BackupsAsync("lea"));
        Assert.Single(await store.BackupsAsync("noa"));
    }

    /// <summary>A store that fails.</summary>
    private sealed class Broken : IAppBackupStore
    {
        private static InvalidOperationException Gone => new("the disk is gone");

        public ValueTask<IReadOnlyList<StoredAppBackup>> BackupsAsync(string user, CancellationToken cancellationToken = default) => throw Gone;

        public ValueTask<LibraryFile?> ArchiveAsync(string user, string backupId, CancellationToken cancellationToken = default) => throw Gone;

        public ValueTask KeepAsync(string user, AppBackup entry, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => throw Gone;

        public ValueTask DropAsync(string user, IReadOnlySet<string> backupIds, CancellationToken cancellationToken = default) => throw Gone;

        public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default) => throw Gone;

        // Asked when the server is made, so it answers
        public ValueTask ForgetPartsAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
    }

    [Fact]
    public async Task AStoreThatFailsGives500AndNoDetail()
    {
        var house = await House.CreateAsync(store: new Broken());
        var answer = await house.SendAsync("lea", Sealed());
        Assert.Equal(500, answer.Status);
        Assert.DoesNotContain("disk", answer.Text, StringComparison.Ordinal);
    }

    private static readonly (string, string)[] Told = [("Lantern-App-Backup-Parts", "activity, settings"), ("Lantern-App-Version", "1.5.0")];

    // L-9.5-32, L-9.5-33, L-9.5-35, L-9.5-37
    [Theory]
    [InlineData(AppBackupPartsAsked.None, null)]
    [InlineData(AppBackupPartsAsked.Optional, "optional")]
    [InlineData(AppBackupPartsAsked.Proposed, "proposed")]
    [InlineData(AppBackupPartsAsked.Required, "required")]
    public async Task WhatABackupHoldsIsKeptWhenAsked(AppBackupPartsAsked asked, string? word)
    {
        var house = await House.CreateAsync(parts: asked);
        var asks = asked != AppBackupPartsAsked.None;
        Assert.Equal(word, (await house.HelloAsync("lea")).Limits!.AppBackupParts);
        var without = await house.SendAsync("lea", Sealed(1));
        Assert.Equal(asked == AppBackupPartsAsked.Required ? 403 : 201, without.Status);
        if (asked == AppBackupPartsAsked.Required)
        {
            Assert.Equal("forbidden", without.Code);
            Assert.Empty(await house.IdsAsync("lea"));
        }

        var entry = (await house.SendAsync("lea", Sealed(2), but: Told)).Json;
        Assert.Equal(asks ? """["activity","settings"]""" : null, entry["parts"]?.ToJsonString());
        Assert.Equal(asks ? "1.5.0" : null, (string?)entry["app_version"]);
        var listed = (await house.ListAsync("lea"))["items"]![0]!;
        Assert.Equal(entry["parts"]?.ToJsonString(), listed["parts"]?.ToJsonString());

        // The same bytes again give the entry there is, unchanged (L-9.5-9)
        var again = await house.SendAsync(
            "lea", Sealed(2), but: [("Lantern-App-Backup-Parts", "activity"), ("Lantern-App-Version", "2.0")]);
        Assert.Equal(200, again.Status);
        Assert.Equal(entry["parts"]?.ToJsonString(), again.Json["parts"]?.ToJsonString());

        (string, string) parts = Told[0], version = Told[1];
        (string, string)[][] bad =
        [
            [version],
            [parts],
            [("Lantern-App-Backup-Parts", "Activity"), version],
            [("Lantern-App-Backup-Parts", "activity, activity"), version],
            [("Lantern-App-Backup-Parts", string.Join(",", Enumerable.Range(0, 33).Select(n => "p" + n))), version],
            [parts, ("Lantern-App-Version", new string('a', 65))],
            [parts, ("Lantern-App-Version", "1.0\u00e9")],
        ];
        for (var n = 0; n < bad.Length; n++)
        {
            Assert.Equal(asks ? 400 : 201, (await house.SendAsync("lea", Sealed(3 + n), but: bad[n])).Status);
        }
    }

    // L-9.5-36
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AServerThatAsksNoMoreErasesWhatItWasTold(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.AppBackups;
        var house = await House.CreateAsync(store: store, parts: AppBackupPartsAsked.Optional);
        var id = await house.KeptAsync("lea", Sealed(1), but: Told);
        await house.Server.SetAppBackupPartsAsync(AppBackupPartsAsked.None);
        Assert.Equal(AppBackupPartsAsked.None, house.Server.AppBackupParts);
        var kept = Assert.Single(await store.BackupsAsync("lea")).Entry;
        Assert.Equal((id, null, null), (kept.BackupId, kept.Parts, kept.AppVersion));

        // And at start
        await house.Server.SetAppBackupPartsAsync(AppBackupPartsAsked.Required);
        await house.KeptAsync("lea", Sealed(2), but: Told);
        await House.CreateAsync(store: store);
        Assert.All(await store.BackupsAsync("lea"), b => Assert.Equal((null, null), (b.Entry.Parts, b.Entry.AppVersion)));

        await Assert.ThrowsAsync<DocumentException>(() => house.Server.SetAppBackupPartsAsync((AppBackupPartsAsked)9));
    }

    // L-9.5-36: a newer writer's index is never written over, and what a rewritten one holds besides stays
    [Fact]
    public async Task ErasingPartsKeepsWhatAFolderHoldsBesides()
    {
        using var folder = new TempFolder();
        var index = Path.Combine(folder.Path, "index.json");
        const string Entry = """{"user":"lea","seq":1,"mine":7,"parts":["activity"],"app_version":"1.0"}""";
        await System.IO.File.WriteAllTextAsync(index, $$"""{"schema":9,"backups":[{{Entry}}]}""");
        var before = await System.IO.File.ReadAllBytesAsync(index);
        await new FileAppBackups(folder.Path).ForgetPartsAsync();
        Assert.Equal(before, await System.IO.File.ReadAllBytesAsync(index));

        await System.IO.File.WriteAllTextAsync(index, $$"""{"schema":1,"other":true,"backups":[{{Entry}}]}""");
        await new FileAppBackups(folder.Path).ForgetPartsAsync();
        Assert.Equal(
            """{"schema":1,"other":true,"backups":[{"user":"lea","seq":1,"mine":7}]}""", await System.IO.File.ReadAllTextAsync(index));
    }

    [Fact]
    public void OptionsThatAreNotAllowedAreRefused()
    {
        static LanternServer Make(AppBackupOptions? options, bool pairs = true) => new(
            DemoLibrary.Create(),
            Served.Options() with { Auth = pairs ? new ServerAuth(new MemoryAccounts(), new MemoryTokens()) : null, AppBackups = options });

        var store = new MemoryAppBackups();
        Assert.Contains("give auth", Assert.Throws<DocumentException>(() => Make(new AppBackupOptions(store), pairs: false)).Message, StringComparison.Ordinal);
        foreach (var limits in new AppBackupLimits[] { new() { Size = 1000 }, new() { Size = 65 << 20 }, new() { Kept = 0 }, new() { Total = 1 << 20 } })
        {
            Assert.StartsWith(
                "app_backups.limits", Assert.Throws<DocumentException>(() => Make(new AppBackupOptions(store) { Limits = limits })).Where, StringComparison.Ordinal);
        }

        var none = Make(null);
        Assert.Equal(AppBackupsMode.Off, none.AppBackupsMode);
        none.AppBackupsMode = AppBackupsMode.Off;
        Assert.Throws<DocumentException>(() => none.AppBackupsMode = AppBackupsMode.Open);
        Assert.Equal(AppBackupsMode.Off, none.AppBackupsMode);
    }
}
