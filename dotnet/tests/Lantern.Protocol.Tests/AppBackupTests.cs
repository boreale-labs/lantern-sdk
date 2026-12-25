// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// An app's own backups (SPEC.md § 9.5): the vectors of <c>lantern-app-e2e-1</c>, and the client, over a fake server, the C#
/// server, the specification's reference server, and against the Python library.
/// </summary>
public sealed class AppBackupTests
{
    private const string Frostline = "org.example.frostline", Lamp = "org.example.lamp";

    private static readonly JsonElement File = Spec.Vectors("app-backups");

    private static byte[] Hex(JsonElement v) => Convert.FromHexString(v.GetString()!);

    private static byte[] Content(JsonElement v) => v.ValueKind == JsonValueKind.String
        ? Hex(v)
        : [.. Enumerable.Range(0, v.GetProperty("size").GetInt32()).Select(i => (byte)(i % 251))];

    private static byte[] Seal(SaveKey key, byte[] content, string homebrew = Frostline) =>
        E2e.Encrypt(key, content, E2e.NewHeader(key, RandomNumberGenerator.Fill, homebrew), homebrew);

    /// <summary>What passes for an encrypted backup when no key is at hand.</summary>
    private static byte[] LooksSealed(int size = 200)
    {
        var data = new byte[size];
        E2e.AppMagic.CopyTo(data);
        data.AsSpan(8, 8).Fill(0x1a);
        return data;
    }

    private static void RefusedFor(string words, Action act) => Assert.Contains(words, Assert.Throws<RefusedBackupException>(act).Message, StringComparison.Ordinal);

    private static async Task RefusedForAsync(string words, Func<Task> act) =>
        Assert.Contains(words, (await Assert.ThrowsAsync<RefusedBackupException>(act)).Message, StringComparison.Ordinal);

    private static async Task WrongAsync(string words, Func<Task> act) =>
        Assert.Contains(words, (await Assert.ThrowsAsync<DocumentException>(act)).Message, StringComparison.Ordinal);

    [Fact]
    public void EachHomebrewHasItsWrappingKey()
    {
        Assert.Equal(Encoding.ASCII.GetBytes(File.GetProperty("magic").GetString()!), E2e.AppMagic.ToArray());
        Assert.Equal((E2e.ChunkSize, E2e.HeaderSize), (File.GetProperty("chunk").GetInt32(), File.GetProperty("header").GetInt32()));
        foreach (var v in File.GetProperty("wrapping").EnumerateArray())
        {
            var key = SaveKey.FromBytes(Hex(v.GetProperty("save_key")));
            Assert.Equal(v.GetProperty("key_id").GetString(), key.KeyId);
            var wrapping = key.AppWrappingKey(v.GetProperty("homebrew").GetString()!);
            Assert.Equal(v.GetProperty("wrapping_key").GetString(), Convert.ToHexStringLower(wrapping));
            Assert.NotEqual(key.WrappingKey, wrapping);
        }
    }

    [Fact]
    public void BackupsAreTheVectorsBytesAndOpenAgain()
    {
        foreach (var v in File.GetProperty("backups").EnumerateArray())
        {
            var key = SaveKey.FromBytes(Hex(v.GetProperty("save_key")));
            var homebrew = v.GetProperty("homebrew").GetString()!;
            var content = Content(v.GetProperty("content"));
            var header = E2e.MakeHeader(key, Hex(v.GetProperty("file_key")), Hex(v.GetProperty("wrap_nonce")), homebrew);
            Assert.Equal(v.GetProperty("header").GetString(), Convert.ToHexStringLower(header));
            var data = E2e.Encrypt(key, content, header, homebrew);
            Assert.Equal((v.GetProperty("size").GetInt32(), v.GetProperty("sha256").GetString()), (data.Length, Digests.Sha256Hex(data)));
            if (v.TryGetProperty("encrypted", out var whole) && whole.ValueKind == JsonValueKind.String)
            {
                Assert.Equal(whole.GetString(), Convert.ToHexStringLower(data));
            }

            var tags = data[E2e.HeaderSize..].Chunk(E2e.ChunkSize + E2e.TagSize).Select(c => Convert.ToHexStringLower(c[^E2e.TagSize..]));
            Assert.Equal(v.GetProperty("chunk_tags").EnumerateArray().Select(t => t.GetString()), tags);
            Assert.Equal(key.KeyId, E2e.KeyIdOf(data, app: true));
            Assert.Equal(content, E2e.Decrypt(key, data, homebrew));
        }
    }

    // L-9.4-1
    [Fact]
    public void WhatTheVectorsRefuseGivesNothing()
    {
        var refused = File.GetProperty("refused").EnumerateArray().ToList();
        Assert.NotEmpty(refused);
        foreach (var v in refused)
        {
            var key = SaveKey.FromBytes(Hex(v.GetProperty("save_key")));
            using var given = new MemoryStream();
            using var data = new MemoryStream(Hex(v.GetProperty("data")));
            Assert.Throws<RefusedBackupException>(() => E2e.DecryptStream(key, data, given, v.GetProperty("homebrew").GetString()!));
            Assert.Equal(0, given.Length);
        }
    }

    // L-9.4-3: and a new file key and nonce for each
    [Fact]
    public void AnAppsBackupIsNoSaveAndNoOtherApps()
    {
        var key = SaveKey.Generate();
        byte[] one = Seal(key, "play history"u8.ToArray()), two = Seal(key, "play history"u8.ToArray());
        Assert.Equal(one[..16], two[..16]);
        Assert.NotEqual(one[16..40], two[16..40]);
        Assert.NotEqual(one[40..88], two[40..88]);
        RefusedFor("LTNE2E01", () => E2e.Decrypt(key, one));
        RefusedFor("another homebrew", () => E2e.Decrypt(key, one, Lamp));
        RefusedFor("of the key " + key.KeyId, () => E2e.Decrypt(SaveKey.Generate(), one, Frostline));
        var save = E2e.Encrypt(key, [1, 2], E2e.NewHeader(key, RandomNumberGenerator.Fill));
        RefusedFor("LTNAPP01", () => E2e.Decrypt(key, save, Frostline));

        // A header made for one is not sealed under for another
        RefusedFor("another homebrew", () => E2e.Encrypt(key, [1], E2e.NewHeader(key, RandomNumberGenerator.Fill, Frostline), Lamp));
        foreach (var bad in new[] { "frostline", "org.example.Frost line", string.Empty })
        {
            Assert.Equal("homebrew", Assert.Throws<DocumentException>(() => key.AppWrappingKey(bad)).Where);
            Assert.Throws<DocumentException>(() => E2e.NewHeader(key, RandomNumberGenerator.Fill, bad));
        }

        Assert.Equal("lantern-app-e2e-1; key_id=" + key.KeyId, E2e.EncryptionHeader(key.KeyId, app: true));
    }

    /// <summary>A server that says what it offers, and to which nothing else may be sent.</summary>
    private static FakeTransport Offering(JsonObject? limits) => new(request =>
    {
        Assert.Equal("/.well-known/lantern", Shelf.Path(request));
        return Say.Json(200, Say.Handshake(o =>
        {
            o["features"] = new JsonObject { ["library"] = 1 };
            if (limits is not null)
            {
                o["features"]!["app_backups"] = 1;
            }

            o["limits"] = limits?.DeepClone() ?? new JsonObject();
        }));
    });

    // L-9.5-2, L-9.5-23
    [Fact]
    public async Task TheClientSendsNothingWhenItShouldNot()
    {
        var absent = Shelf.Client(Offering(null));
        Assert.False(await absent.AppBackupsOpenAsync());
        await WrongAsync("does not offer", () => absent.SendAppBackupAsync(Frostline, LooksSealed()));

        var closed = Shelf.Client(Offering(new JsonObject { ["app_backup_size"] = 1 << 20, ["app_backups_kept"] = 2, ["app_backups_new"] = false }));
        Assert.True(await closed.OffersAsync("app_backups"));
        Assert.False(await closed.AppBackupsOpenAsync());
        await WrongAsync("takes no new backup", () => closed.SendAppBackupAsync(Frostline, LooksSealed()));

        var transport = Offering(new JsonObject { ["app_backup_size"] = 1 << 20, ["app_backups_kept"] = 2 });
        var client = Shelf.Client(transport);
        Assert.True(await client.AppBackupsOpenAsync());
        var save = LooksSealed();
        E2e.Magic.CopyTo(save);
        foreach (var bytes in new[] { [], Encoding.UTF8.GetBytes(new string('m', 240)), save, LooksSealed(103) })
        {
            await Assert.ThrowsAsync<RefusedBackupException>(() => client.SendAppBackupAsync(Frostline, bytes));
        }

        await WrongAsync("1048576 bytes at most", () => client.SendAppBackupAsync(Frostline, LooksSealed((1 << 20) + 1)));
        foreach (var bad in new[] { "frostline", "../saves", string.Empty })
        {
            await WrongAsync("homebrew", () => client.SendAppBackupAsync(bad, LooksSealed()));
            await WrongAsync("homebrew", () => client.DeleteAppBackupsAsync(bad));
            await WrongAsync("homebrew", () => client.AppBackupsAsync(new AppBackupsOptions { Homebrew = bad }));
        }

        await WrongAsync("needs a platform", () => new LanternClient(Say.Host, transport, new ClientOptions()).SendAppBackupAsync(Frostline, LooksSealed()));
        Assert.All(transport.Requests, r => Assert.Equal("/.well-known/lantern", Shelf.Path(r)));
    }

    // L-9.5-15
    [Fact]
    public async Task ABackupThatWillNotOpenIsNotDownloaded()
    {
        var key = SaveKey.Generate();
        var transport = Offering([]);
        var client = Shelf.Client(transport);
        AppBackup Entry(string scheme = Documents.E2eAppScheme, long size = 200, string id = "b_1") => new()
        {
            Platform = "switch",
            Homebrew = Frostline,
            BackupId = id,
            Created = "2026-12-22T09:00:00Z",
            Size = size,
            Sha256 = new string('0', 64),
            Device = "Living room Switch",
            DeviceId = "d_1",
            Encryption = new AppEncryption { Scheme = scheme, KeyId = key.KeyId },
        };
        await RefusedForAsync("of the key " + key.KeyId, () => client.OpenAppBackupAsync(Frostline, Entry(), SaveKey.Generate()));
        await RefusedForAsync("another homebrew", () => client.OpenAppBackupAsync(Lamp, Entry(), key));
        await RefusedForAsync("not a backup encrypted with", () => client.OpenAppBackupAsync(Frostline, Entry("lantern-app-e2e-9"), key));
        foreach (var size in new[] { -1L, Limits.MaxAppBackup + 1L })
        {
            await RefusedForAsync("at most", () => client.OpenAppBackupAsync(Frostline, Entry(size: size), key));
        }

        foreach (var id in new[] { "..", ".", "a/b", string.Empty })
        {
            await WrongAsync("backup", () => client.OpenAppBackupAsync(Frostline, Entry(id: id), key));
            await WrongAsync("backup", () => client.DeleteAppBackupAsync(Entry(id: id)));
        }

        Assert.Empty(transport.Requests);
    }

    /// <summary>Keeps what a client sends over HTTP.</summary>
    private sealed class Recorder : ITransport, IDisposable
    {
        private readonly HttpTransport _inner = new();

        public List<TransportRequest> Sent { get; } = [];

        public Task<TransportResponse> SendAsync(TransportRequest request, TimeSpan timeout, CancellationToken cancellationToken = default)
        {
            Sent.Add(request);
            return _inner.SendAsync(request, timeout, cancellationToken);
        }

        public void PinSeen(string spki) => _inner.PinSeen(spki);

        public void Dispose() => _inner.Dispose();
    }

    /// <summary>The C# server over HTTP, and a device of <c>mila</c> that holds the scope.</summary>
    private sealed class Home : IAsyncDisposable
    {
        public const string Token = "tok_mila";

        private Home(Served served, MemoryAppBackups store)
        {
            (Served, Store) = (served, store);
            Client = new LanternClient(served.Url, Recorder, new ClientOptions { Platform = "switch" });
            Client.SetToken(Token);
        }

        public Served Served { get; }

        public MemoryAppBackups Store { get; }

        public Recorder Recorder { get; } = new();

        public LanternClient Client { get; }

        public static async Task<Home> StartAsync()
        {
            string[] scopes = ["library", "account", "app_backups"];
            var accounts = new MemoryAccounts();
            accounts.Insert(new AccountInfo("mila", scopes));
            var tokens = new MemoryTokens();
            await tokens.InsertAsync(
                TokenStore.Hash(Token),
                new TokenRecord { Id = "d_mila", Account = "mila", Device = "Living room Switch", Scopes = scopes, Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
            var store = new MemoryAppBackups();
            return new Home(
                await Served.StartAsync(Served.Options() with
                {
                    Auth = new ServerAuth(accounts, tokens) { BearerOnly = true },
                    AppBackups = new AppBackupOptions(store) { Mode = AppBackupsMode.Open },
                }),
                store);
        }

        /// <summary>What the store kept of a backup.</summary>
        public async Task<byte[]> StoredAsync(string id)
        {
            var file = (await Store.ArchiveAsync("mila", id))!;
            using var held = file.Open(0, file.Size);
            using var data = new MemoryStream();
            await held.CopyToAsync(data);
            return data.ToArray();
        }

        public async ValueTask DisposeAsync()
        {
            Recorder.Dispose();
            await Served.DisposeAsync();
        }
    }

    private static async Task<List<AppBackup>> AllAsync(LanternClient client, AppBackupsOptions? options = null)
    {
        var all = new List<AppBackup>();
        await foreach (var backup in client.AllAppBackupsAsync(options))
        {
            all.Add(backup);
        }

        return all;
    }

    // L-9.4-2, L-9.5-3
    [Fact]
    public async Task TheKeyThePhraseAndTheContentAreNeverSaid()
    {
        await using var home = await Home.StartAsync();
        var key = SaveKey.Generate();
        var content = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("Mira's fictional play history", 9)));
        var sealedBackup = Seal(key, content);
        var kept = await home.Client.SendAppBackupAsync(Frostline, sealedBackup);
        Assert.Equal(content, await home.Client.OpenAppBackupAsync(Frostline, kept, key));

        var post = Assert.Single(home.Recorder.Sent, r => r.Method == "POST");
        string[] about = ["content-type", "content-digest", "lantern-save-encryption", "lantern-platform"];
        Assert.Equal(
            about.Order(StringComparer.Ordinal),
            post.Headers.Entries.Select(h => h.Name.ToLowerInvariant())
                .Where(n => (n.StartsWith("lantern-", StringComparison.Ordinal) || n.StartsWith("content-", StringComparison.Ordinal)) && n != "content-length")
                .Order(StringComparer.Ordinal));
        Assert.Equal(sealedBackup, await home.StoredAsync(kept.BackupId));

        var seen = new StringBuilder(string.Concat((await home.Store.BackupsAsync("mila")).Select(b => b.Entry.ToJson().ToJsonString())));
        foreach (var r in home.Recorder.Sent)
        {
            seen.Append(r.Url).Append('\n').Append(Encoding.Latin1.GetString(r.Body.Span)).Append('\n');
            foreach (var (name, value) in r.Headers.Entries)
            {
                seen.Append(name).Append(": ").Append(value).Append('\n');
            }
        }

        var said = seen.ToString();
        Assert.Contains(key.KeyId, said, StringComparison.Ordinal);
        foreach (var secret in new[] { key.Raw, key.WrappingKey, key.AppWrappingKey(Frostline), E2e.OpenHeader(key, sealedBackup[..E2e.HeaderSize], Frostline), content })
        {
            var base64 = Convert.ToBase64String(secret).TrimEnd('=');
            foreach (var spelling in new[]
                     {
                         Encoding.Latin1.GetString(secret), Convert.ToHexStringLower(secret), Convert.ToHexString(secret), base64,
                         base64.Replace('+', '-').Replace('/', '_'),
                     })
            {
                Assert.DoesNotContain(spelling, said, StringComparison.Ordinal);
            }
        }

        Assert.DoesNotContain(key.Phrase, said, StringComparison.Ordinal);
        Assert.DoesNotContain(key.Phrase.Replace("-", string.Empty, StringComparison.Ordinal), said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnotherBackupGivenInItsPlaceIsRefused()
    {
        await using var home = await Home.StartAsync();
        var key = SaveKey.Generate();
        var mine = await home.Client.SendAppBackupAsync(Frostline, Seal(key, "mine"u8.ToArray()));
        var other = await home.Client.SendAppBackupAsync(Lamp, Seal(key, "lamp"u8.ToArray(), Lamp));
        AppBackup Changed(AppBackup backup, string name, string value)
        {
            var o = backup.ToJson();
            o[name] = value;
            return AppBackup.FromJson(JsonSerializer.SerializeToElement(o));
        }

        await Assert.ThrowsAsync<IntegrityException>(() => home.Client.OpenAppBackupAsync(Frostline, Changed(mine, "sha256", other.Sha256), key));

        // A server that lies in its entry as well: the bytes open for the homebrew they were made for alone
        await home.Store.KeepAsync("mila", Changed(Changed(other, "homebrew", Frostline), "backup_id", "b_lie"), await home.StoredAsync(other.BackupId));
        var lie = Assert.Single(await AllAsync(home.Client, new AppBackupsOptions { Homebrew = Frostline }), b => b.BackupId == "b_lie");
        await RefusedForAsync("another homebrew", () => home.Client.OpenAppBackupAsync(Frostline, lie, key));
    }

    // L-9.5-9
    [Fact]
    public async Task ItSendsListsOpensAndErasesOverTheServer()
    {
        await using var home = await Home.StartAsync();
        var client = home.Client;
        var key = SaveKey.Generate();
        var content = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("lists and settings", 5000)));
        Assert.True(await client.AppBackupsOpenAsync());
        var sealedBackup = Seal(key, content);
        var kept = await client.SendAppBackupAsync(Frostline, sealedBackup);
        Assert.Equal(kept.ToJson().ToJsonString(), (await client.SendAppBackupAsync(Frostline, sealedBackup)).ToJson().ToJsonString());
        for (byte n = 0; n < 3; n++)
        {
            await client.SendAppBackupAsync(Lamp, Seal(key, [n], Lamp));
        }

        var two = new AppBackupsOptions { List = new AdminList { PageSize = 2 } };
        var page = await client.AppBackupsAsync(two);
        Assert.Equal((4, 2), (page.Total, page.Items.Count));
        Assert.Equal([Lamp, Lamp, Lamp, Frostline], (await AllAsync(client, two)).Select(b => b.Homebrew));
        var found = Assert.Single((await client.AppBackupsAsync(new AppBackupsOptions { Homebrew = Frostline })).Items);
        Assert.Equal(content, await client.OpenAppBackupAsync(Frostline, found, key));
        Assert.Equal(4, (await client.AccountAsync()).Totals.AppBackups);

        home.Served.Server.AppBackupsMode = AppBackupsMode.Closed;
        await client.HandshakeAsync();
        Assert.False(await client.AppBackupsOpenAsync());
        Assert.Equal(content, await client.OpenAppBackupAsync(Frostline, kept, key));
        await client.DeleteAppBackupAsync(kept);
        await client.DeleteAppBackupsAsync(Lamp);
        await client.DeleteAppBackupsAsync(Lamp);
        Assert.Empty((await client.AppBackupsAsync()).Items);
    }

    // Against what C# did not write.

    private static Process StartPython(params string[] arguments)
    {
        HostileServer.RequirePython();
        var info = new ProcessStartInfo(HostileServer.Python!)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        info.Environment["PYTHONUTF8"] = "1";
        info.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        info.ArgumentList.Add(Path.Combine(HostileServer.Root, "dotnet", "tests", "Lantern.Protocol.Tests", "app_backups.py"));
        foreach (var argument in arguments)
        {
            info.ArgumentList.Add(argument);
        }

        return Process.Start(info)!;
    }

    /// <summary>What the Python library says of <paramref name="data"/>.</summary>
    private static async Task<string> PythonAsync(byte[] data, params string[] arguments)
    {
        using var process = StartPython(arguments);
        Task<string> output = process.StandardOutput.ReadToEndAsync(), errors = process.StandardError.ReadToEndAsync();
        await process.StandardInput.WriteAsync(Convert.ToHexStringLower(data));
        process.StandardInput.Close();
        await process.WaitForExitAsync();
        Assert.True(process.ExitCode == 0, await errors);
        return (await output).Trim();
    }

    /// <summary>A client of the specification's reference server, for the time of <paramref name="test"/>.</summary>
    private static async Task WithReferenceAsync(string mode, Func<LanternClient, Task> test)
    {
        using var process = StartPython("serve", mode);
        var errors = process.StandardError.ReadToEndAsync();
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var line = await process.StandardOutput.ReadLineAsync(timeout.Token);
            Assert.True(line is not null, line is null ? await errors : null);
            var said = JsonDocument.Parse(line!).RootElement;
            using var transport = new HttpTransport();
            var client = new LanternClient(said.GetProperty("url").GetString()!, transport, new ClientOptions { Platform = "switch" });
            client.SetToken(said.GetProperty("token").GetString(), SigningKey.FromSeed(said.GetProperty("seed").GetBytesFromBase64()));
            await test(client);
        }
        finally
        {
            process.StandardInput.Close(); // it stops, and removes its folder
            if (!process.WaitForExit(20_000))
            {
                process.Kill(entireProcessTree: true);
            }
        }
    }

    [Fact]
    public Task TheReferenceServerKeepsABackupAndGivesItBack() => WithReferenceAsync("open", async client =>
    {
        Assert.True(await client.AppBackupsOpenAsync());
        var key = SaveKey.Generate();
        byte[] content = [.. Enumerable.Range(0, 200_000).Select(i => (byte)(i * 7 % 251))];
        var sealedBackup = Seal(key, content);
        var kept = await client.SendAppBackupAsync(Frostline, sealedBackup);
        Assert.Equal((E2e.EncryptedSize(content.Length), key.KeyId), (kept.Size, kept.Encryption.KeyId));
        Assert.Equal(kept.BackupId, (await client.SendAppBackupAsync(Frostline, sealedBackup)).BackupId);
        await client.SendAppBackupAsync(Lamp, Seal(key, [1], Lamp));
        await client.SendAppBackupAsync(Lamp, Seal(key, [2], Lamp));
        var all = await AllAsync(client, new AppBackupsOptions { List = new AdminList { PageSize = 2 } });
        Assert.Equal([Lamp, Lamp, Frostline], all.Select(b => b.Homebrew));
        Assert.Equal(content, await client.OpenAppBackupAsync(Frostline, all[^1], key));
        Assert.Equal(3, (await client.AccountAsync()).Totals.AppBackups);
        await client.DeleteAppBackupAsync(kept);
        await client.DeleteAppBackupsAsync(Lamp);
        Assert.Equal(0, (await client.AppBackupsAsync()).Total);
    });

    // L-9.5-23
    [Fact]
    public Task TheReferenceServerClosedToNewOnesIsSentNone() => WithReferenceAsync("closed", async client =>
    {
        Assert.True(await client.OffersAsync("app_backups"));
        Assert.False(await client.AppBackupsOpenAsync());
        await WrongAsync("takes no new backup", () => client.SendAppBackupAsync(Frostline, LooksSealed()));
    });

    [Theory]
    [InlineData(0)]
    [InlineData(120)]
    [InlineData(70_000)]
    public async Task ThePythonLibraryOpensWhatThisSealsAndTheReverse(int size)
    {
        var key = SaveKey.Generate();
        var raw = Convert.ToHexStringLower(key.Raw);
        byte[] content = [.. Enumerable.Range(0, size).Select(i => (byte)(((i * 31) + 7) % 253))];
        Assert.Equal(content, Convert.FromHexString(await PythonAsync(Seal(key, content), "open", raw, Frostline)));
        var theirs = Convert.FromHexString(await PythonAsync(content, "seal", raw, Frostline));
        Assert.Equal(E2e.EncryptedSize(size), theirs.Length);
        Assert.Equal(content, E2e.Decrypt(key, theirs, Frostline));
        Assert.Throws<RefusedBackupException>(() => E2e.Decrypt(key, theirs, Lamp));
    }

    [Fact]
    public async Task ThePythonClientReadsWhatThisSentToTheServerAndTheReverse()
    {
        HostileServer.RequirePython();
        await using var home = await Home.StartAsync();
        var key = SaveKey.Generate();
        byte[] ours = "sent by C#"u8.ToArray(), theirs = "sent by Python"u8.ToArray();
        await home.Client.SendAppBackupAsync(Frostline, Seal(key, ours));
        var read = await PythonAsync(theirs, "client", home.Served.Url, Home.Token, Convert.ToHexStringLower(key.Raw), Frostline);
        Assert.Equal(new JsonArray(Convert.ToHexStringLower(ours)).ToJsonString(), read);
        var all = await AllAsync(home.Client);
        Assert.Equal(2, all.Count);
        Assert.Equal(theirs, await home.Client.OpenAppBackupAsync(Frostline, all[0], key));
    }
}
