// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// The folders of <see cref="FileSaves"/> and <see cref="FileAppBackups"/>. What a store does, in memory or in a folder, is in
/// <see cref="StoreContractTests"/>.
/// </summary>
public sealed class FolderStoreTests
{
    private const long At = 1_794_049_200; // 2026-11-07T11:00:00Z

    private const string Bytes = "a backup"; // as folder_stores.py writes it

    private static readonly byte[] Data = Encoding.UTF8.GetBytes(Bytes);

    private static Save Kept(string id) => new()
    {
        Platform = "switch",
        TitleId = "0100000000000001",
        SaveId = id,
        Created = "2026-11-07T11:00:00Z",
        Size = Data.Length,
        Sha256 = Digests.Sha256Hex(Data),
        Note = "avant l'été",
    };

    private static AppBackup Sealed(string id) => new()
    {
        Platform = "switch",
        Homebrew = "org.example.exampleshelf",
        BackupId = id,
        Created = "2026-11-07T11:00:00Z",
        Size = Data.Length,
        Sha256 = Digests.Sha256Hex(Data),
        Device = "Console du salon d'été",
        DeviceId = "d_1",
        Encryption = new AppEncryption { Scheme = "lantern-app-e2e-1", KeyId = "0a1b2c3d4e5f6071" },
    };

    private static UploadSession Upload(string id, string user = "lea") => new(id, user, Kept(string.Empty), At + 86_400);

    private static async Task FillAsync(string kind, string path)
    {
        if (kind == "saves")
        {
            var saves = new FileSaves(path);
            await saves.KeepAsync("lea", Kept("s_1"), Data);
            await saves.KeepAsync("ada", Kept("s_2"), Data);
            foreach (var id in new[] { "u_1", "u_2" })
            {
                await saves.OpenUploadAsync(Upload(id));
                await saves.AppendAsync(id, Data);
            }

            await saves.KeepUploadAsync("u_1", Kept("s_3"));
            await saves.DropSaveAsync("ada", "s_2");
            return;
        }

        var backups = new FileAppBackups(path);
        await backups.KeepAsync("lea", Sealed("b_1"), Data);
        await backups.KeepAsync("ada", Sealed("b_2"), Data);
        await backups.KeepAsync("lea", Sealed("b_3"), Data);
        await backups.DropAsync("ada", new HashSet<string> { "b_2" });
    }

    private static async Task CheckAsync(string kind, string path)
    {
        if (kind == "saves")
        {
            var saves = new FileSaves(path);
            Assert.Empty(await saves.SavesAsync("ada"));
            Assert.Equivalent(new[] { Kept("s_1"), Kept("s_3") }, await saves.SavesAsync("lea"), strict: true);
            Assert.Equal(Bytes, await StoreContractTests.TextAsync(await saves.ArchiveAsync("lea", "s_3")));
            Assert.Equivalent(Upload("u_2") with { Offset = Data.Length }, Assert.Single(await saves.UploadsAsync()), strict: true);
            Assert.Equal(["s_1", "s_3"], Names(path, "archives"));
            Assert.Equal(["u_2"], Names(path, "uploads"));
            return;
        }

        var backups = new FileAppBackups(path);
        Assert.Empty(await backups.BackupsAsync("ada"));
        Assert.Equivalent(new[] { new StoredAppBackup(1, Sealed("b_1")), new(3, Sealed("b_3")) }, await backups.BackupsAsync("lea"), strict: true);
        Assert.Equal(Bytes, await StoreContractTests.TextAsync(await backups.ArchiveAsync("lea", "b_3")));
        Assert.Equal(["b_1", "b_3"], Names(path, "data"));
    }

    private static IEnumerable<string> Names(params string[] folder) =>
        Directory.GetFileSystemEntries(Path.Combine(folder)).Select(f => Path.GetFileName(f)).Order(StringComparer.Ordinal);

    [Theory]
    [InlineData("saves")]
    [InlineData("app-backups")]
    public async Task WhatAFolderKeepsSurvivesARestart(string kind)
    {
        using var folder = new TempFolder();
        var path = Path.Combine(folder.Path, "made", "kept #1 100%41 é");
        await FillAsync(kind, path);
        await CheckAsync(kind, path);
    }

    /// <summary>The Python library's stores read what these write, and these what the Python ones write.</summary>
    [Theory]
    [InlineData("saves")]
    [InlineData("app-backups")]
    public async Task TheFoldersAreThoseOfThePythonStores(string kind)
    {
        if (Environment.GetEnvironmentVariable("LANTERN_PYTHON") is not { } python)
        {
            return; // LANTERN_PYTHON is not set
        }

        async Task<string> Python(string action, string path)
        {
            var info = new ProcessStartInfo(python) { RedirectStandardOutput = true, RedirectStandardError = true };
            info.Environment["PYTHONUTF8"] = "1";
            info.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
            foreach (var argument in new[] { Path.Combine(HostileServer.Root, "dotnet", "tests", "Lantern.Protocol.Tests", "folder_stores.py"), action, kind, path })
            {
                info.ArgumentList.Add(argument);
            }

            using var process = Process.Start(info)!;
            var output = process.StandardOutput.ReadToEndAsync();
            var errors = process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();
            Assert.True(process.ExitCode == 0, await output + await errors);
            return await output;
        }

        using var folder = new TempFolder();
        string theirs = folder.File("python"), ours = folder.File("dotnet");
        await Python("write", theirs);
        await FillAsync(kind, ours);
        var expected = await Python("read", theirs);
        Assert.Contains(Bytes, expected, StringComparison.Ordinal);
        Assert.Equal(expected, await Python("read", ours));
        await CheckAsync(kind, theirs);
    }

    private static async Task UnavailableAsync(Func<ValueTask> write)
    {
        var refused = await Assert.ThrowsAsync<ServerProblemException>(async () => await write());
        Assert.Equal(503, refused.Status);
    }

    [Fact]
    public async Task AnIndexOfANewerSchemaReadsAsEmptyAndIsLeftAsItIs()
    {
        const string Newer = """{"schema": 2, "saves": [{"user": "lea"}], "uploads": {"u_1": 3}, "backups": [{"user": "lea"}]}""";
        using var folder = new TempFolder();
        var index = folder.File("index.json");
        await File.WriteAllTextAsync(index, Newer);

        var saves = new FileSaves(folder.Path);
        Assert.Empty(await saves.SavesAsync("lea"));
        Assert.Null(await saves.ArchiveAsync("lea", "s_1"));
        Assert.Empty(await saves.UploadsAsync());
        Assert.Null(await saves.UploadAsync("u_1"));
        await UnavailableAsync(() => saves.KeepAsync("lea", Kept("s_1"), Data));
        await UnavailableAsync(async () => await saves.DropSaveAsync("lea", "s_1"));
        await UnavailableAsync(() => saves.OpenUploadAsync(Upload("u_1")));
        await UnavailableAsync(async () => await saves.AppendAsync("u_1", Data));
        await UnavailableAsync(() => saves.KeepUploadAsync("u_1", Kept("s_1")));
        await UnavailableAsync(() => saves.AbandonAsync("u_1"));
        await UnavailableAsync(() => saves.ForgetAsync("lea"));

        var backups = new FileAppBackups(folder.Path);
        Assert.Empty(await backups.BackupsAsync("lea"));
        Assert.Null(await backups.ArchiveAsync("lea", "b_1"));
        await UnavailableAsync(() => backups.KeepAsync("lea", Sealed("b_1"), Data));
        await UnavailableAsync(() => backups.DropAsync("lea", new HashSet<string> { "b_1" }));
        await UnavailableAsync(() => backups.ForgetAsync("lea"));

        Assert.Equal(Newer, await File.ReadAllTextAsync(index));
        Assert.Equal(["index.json"], Names(folder.Path));
    }

    private static JsonObject With(JsonObject entry, params (string Name, JsonNode? Value)[] more)
    {
        var changed = entry.DeepClone().AsObject();
        foreach (var (name, value) in more)
        {
            changed[name] = value;
        }

        return changed;
    }

    private static void SameJson(JsonNode expected, JsonNode? got) => Assert.True(JsonNode.DeepEquals(expected, got), got?.ToJsonString());

    [Fact]
    public async Task WhatAnIndexOfAppBackupsHoldsBeyondIsKept()
    {
        using var folder = new TempFolder();
        var index = folder.File("index.json");
        var entry = With(Sealed("b_1").ToJson(), ("user", "lea"), ("seq", 4), ("colour", "blue"));
        JsonNode[] strange =
        [
            3, With(entry, ("backup_id", "b_../../index.json")), With(entry, ("size", "big")), With(entry, ("seq", "first")), With(entry, ("user", 5)),
        ];
        var before = new JsonObject { ["schema"] = 1, ["count"] = 4, ["note"] = "mine", ["backups"] = new JsonArray([entry, .. strange.Select(s => s.DeepClone())]) };
        await File.WriteAllTextAsync(index, before.ToJsonString());

        var store = new FileAppBackups(folder.Path);
        Assert.Empty(Assert.Single(await store.BackupsAsync("lea")).Entry.Extra);
        Assert.Null(await store.ArchiveAsync("lea", "b_1")); // no bytes
        await store.KeepAsync("lea", Sealed("b_2"), Data);
        await store.DropAsync("lea", new HashSet<string> { "b_1" });
        await store.KeepAsync("lea", Sealed("b_3"), Data);
        await store.ForgetAsync("ada");

        JsonObject Written(string id, long seq) => With(Sealed(id).ToJson(), ("user", "lea"), ("seq", seq));
        var after = JsonNode.Parse(await File.ReadAllTextAsync(index))!;
        SameJson(new JsonObject { ["schema"] = 1, ["count"] = 6, ["note"] = "mine", ["backups"] = new JsonArray([.. strange, Written("b_2", 5), Written("b_3", 6)]) }, after);
    }

    [Fact]
    public async Task WhatAnIndexOfSavesHoldsBeyondIsKept()
    {
        using var folder = new TempFolder();
        var index = folder.File("index.json");
        var entry = With(Kept("s_1").ToJson(), ("user", "lea"), ("colour", "blue"));
        JsonNode[] strange = ["x", With(entry, ("save_id", "s_../index.json")), With(entry, ("size", "big"))];
        var session = new JsonObject { ["user"] = "lea", ["save"] = Kept(string.Empty).ToJson(), ["expires"] = "2026-11-08T11:00:00Z", ["colour"] = "red" };
        var uploads = new JsonObject
        {
            ["u_1"] = session,
            ["u_../index.json"] = With(session),
            ["u_2"] = 3,
            ["u_3"] = With(session, ("expires", "tomorrow")),
        };
        var before = new JsonObject { ["schema"] = 1, ["note"] = "mine", ["saves"] = new JsonArray([entry, .. strange.Select(s => s.DeepClone())]), ["uploads"] = uploads };
        await File.WriteAllTextAsync(index, before.ToJsonString());

        var store = new FileSaves(folder.Path);
        Assert.Empty(Assert.Single(await store.SavesAsync("lea")).Extra);
        Assert.Equal(("u_1", 0L), Assert.Single((await store.UploadsAsync()).Select(u => (u.Id, u.Offset)))); // its bytes are gone: it starts again
        Assert.Equal(Data.Length, await store.AppendAsync("u_1", Data));
        await store.KeepAsync("lea", Kept("s_2"), Data);
        Assert.True(await store.DropSaveAsync("lea", "s_1"));

        var expected = before.DeepClone().AsObject();
        expected["saves"] = new JsonArray([.. strange, With(Kept("s_2").ToJson(), ("user", "lea"))]);
        SameJson(expected, JsonNode.Parse(await File.ReadAllTextAsync(index)));

        // An account that is deleted leaves nothing of its own, whoever wrote it
        await store.ForgetAsync("lea");
        SameJson(
            new JsonObject { ["schema"] = 1, ["note"] = "mine", ["saves"] = new JsonArray("x"), ["uploads"] = new JsonObject { ["u_2"] = 3 } },
            JsonNode.Parse(await File.ReadAllTextAsync(index)));
        Assert.Empty(Names(folder.Path, "archives"));
        Assert.Empty(Names(folder.Path, "uploads"));
    }

    [Fact]
    public async Task AnIndexThatIsNotOneIsRefused()
    {
        using var folder = new TempFolder();
        foreach (var text in new[] { string.Empty, "[]", "{}", """{"schema": "1"}""", """{"schema": 1.5}""", """{"schema": 1, "schema": 1}""" })
        {
            await File.WriteAllTextAsync(folder.File("index.json"), text);
            Assert.Throws<DocumentException>(() => new FileSaves(folder.Path));
            Assert.Throws<DocumentException>(() => new FileAppBackups(folder.Path));
            Assert.Equal(text, await File.ReadAllTextAsync(folder.File("index.json")));
        }
    }

    /// <summary>The index cannot be written: nothing is listed that a restart would lose, and no bytes are left.</summary>
    [Fact]
    public async Task AWriteThatFailsKeepsNothing()
    {
        using var folder = new TempFolder();
        string first = folder.File("saves"), second = folder.File("app-backups");
        var saves = new FileSaves(first);
        await saves.KeepAsync("lea", Kept("s_1"), Data);
        await saves.OpenUploadAsync(Upload("u_1"));
        await saves.AppendAsync("u_1", Data);
        var backups = new FileAppBackups(second);
        foreach (var path in new[] { first, second })
        {
            Directory.CreateDirectory(path);
            File.Delete(Path.Combine(path, "index.json"));
            Directory.CreateDirectory(Path.Combine(path, "index.json", "in the way"));
        }

        await Assert.ThrowsAnyAsync<Exception>(async () => await saves.KeepAsync("lea", Kept("s_2"), Data));
        await Assert.ThrowsAnyAsync<Exception>(async () => await saves.KeepUploadAsync("u_1", Kept("s_3")));
        await Assert.ThrowsAnyAsync<Exception>(async () => await saves.OpenUploadAsync(Upload("u_2")));
        Assert.Equal(["s_1"], (await saves.SavesAsync("lea")).Select(s => s.SaveId));
        Assert.Equal(["s_1"], Names(first, "archives"));
        Assert.Equal(["u_1"], Names(first, "uploads"));
        Assert.Equal(Data.Length, (await saves.UploadAsync("u_1"))!.Offset); // the device may end it again
        Assert.Null(await saves.UploadAsync("u_2"));

        await Assert.ThrowsAnyAsync<Exception>(async () => await backups.KeepAsync("lea", Sealed("b_1"), Data));
        Assert.Empty(await backups.BackupsAsync("lea"));
        Assert.Empty(Names(second, "data"));
        Assert.Equal(["data", "index.json"], Names(second));

        // Once it can be, all goes on
        Directory.Delete(Path.Combine(first, "index.json"), recursive: true);
        await saves.KeepUploadAsync("u_1", Kept("s_3"));
        Assert.Equal(["s_1", "s_3"], (await new FileSaves(first).SavesAsync("lea")).Select(s => s.SaveId));
    }

    [Theory]
    [InlineData("")]
    [InlineData("1")]
    [InlineData("?_")]
    [InlineData("?_../1")]
    [InlineData("?_1\n")]
    [InlineData("../?_1")]
    public async Task AnIdThatIsNotOneNamesNoFile(string id)
    {
        using var folder = new TempFolder();
        string Of(string kind) => id.Replace("?", kind, StringComparison.Ordinal);
        var saves = new FileSaves(folder.File("saves"));
        await Assert.ThrowsAsync<ArgumentException>(async () => await saves.KeepAsync("lea", Kept(Of("s")), Data));
        await Assert.ThrowsAsync<ArgumentException>(async () => await saves.OpenUploadAsync(Upload(Of("u"))));
        await saves.OpenUploadAsync(Upload("u_1"));
        await Assert.ThrowsAsync<ArgumentException>(async () => await saves.KeepUploadAsync("u_1", Kept(Of("s"))));
        Assert.Null(await saves.ArchiveAsync("lea", Of("s")));
        await saves.AbandonAsync(Of("u"));
        var backups = new FileAppBackups(folder.File("app-backups"));
        await Assert.ThrowsAsync<ArgumentException>(async () => await backups.KeepAsync("lea", Sealed(Of("b")), Data));
        Assert.Equal(["saves"], Names(folder.Path));
        Assert.Equal(["index.json", "uploads"], Names(folder.Path, "saves"));
        Assert.Equal(["u_1"], Names(folder.Path, "saves", "uploads"));
    }

    [Fact]
    public async Task TheFilesAreTheirOwnersAndNeverALink()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // modes and links are not Windows's
        }

        using var folder = new TempFolder();
        var target = folder.File("target");
        await File.WriteAllTextAsync(target, "mine");
        string saves = folder.File("saves"), backups = folder.File("app-backups");
        foreach (var link in new[] { Path.Combine(saves, "archives", "s_1"), Path.Combine(saves, "uploads", "u_1"), Path.Combine(backups, "data", "b_1") })
        {
            Directory.CreateDirectory(Path.GetDirectoryName(link)!);
            File.CreateSymbolicLink(link, target);
        }

        var one = new FileSaves(saves);
        var other = new FileAppBackups(backups);
        await one.KeepAsync("lea", Kept("s_1"), Data);
        await one.OpenUploadAsync(Upload("u_1"));
        await one.AppendAsync("u_1", Data);
        await other.KeepAsync("lea", Sealed("b_1"), Data);
        Assert.Equal("mine", await File.ReadAllTextAsync(target));
        foreach (var file in new[] { saves, backups }.SelectMany(f => Directory.GetFiles(f, "*", SearchOption.AllDirectories)))
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
        }

        // Planted later, a link is not read through, nor written through
        foreach (var link in new[] { Path.Combine(saves, "archives", "s_1"), Path.Combine(saves, "uploads", "u_1"), Path.Combine(backups, "data", "b_1") })
        {
            File.Delete(link);
            File.CreateSymbolicLink(link, target);
        }

        Assert.Null(await one.ArchiveAsync("lea", "s_1"));
        Assert.Null(await other.ArchiveAsync("lea", "b_1"));
        await Assert.ThrowsAnyAsync<Exception>(async () => await one.AppendAsync("u_1", Data));
        await Assert.ThrowsAnyAsync<Exception>(async () => await one.UploadDigestAsync("u_1"));
        await Assert.ThrowsAnyAsync<Exception>(async () => await one.KeepUploadAsync("u_1", Kept("s_2")));
        Assert.Equal("mine", await File.ReadAllTextAsync(target));
    }

    /// <summary>What a device sent is kept even when it hung up before the answer, and calls that come together lose nothing.</summary>
    [Fact]
    public async Task CallsTogetherLoseNothing()
    {
        using var folder = new TempFolder();
        var ended = new CancellationToken(canceled: true);
        var saves = new FileSaves(folder.File("saves"));
        var backups = new FileAppBackups(folder.File("app-backups"));
        await Task.WhenAll(Enumerable.Range(0, 20).SelectMany(n => new[]
        {
            Task.Run(async () => await saves.KeepAsync("lea", Kept(FormattableString.Invariant($"s_{n}")), Data, ended)),
            Task.Run(async () => await backups.KeepAsync("lea", Sealed(FormattableString.Invariant($"b_{n}")), Data, ended)),
        }));
        Assert.Equal(20, (await new FileSaves(folder.File("saves")).SavesAsync("lea")).Count);
        Assert.Equal(Enumerable.Range(1, 20).Select(n => (long)n), (await new FileAppBackups(folder.File("app-backups")).BackupsAsync("lea")).Select(b => b.Seq));
    }
}
