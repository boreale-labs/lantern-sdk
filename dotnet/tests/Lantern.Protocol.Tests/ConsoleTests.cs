// SPDX-License-Identifier: MIT

using System.IO.Compression;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// The console a package is made for (SPEC.md § 6.1, § 8.2) and the server's icon (§ 4.2), against the vectors of the
/// specification, a server and a static library.
/// </summary>
public sealed class ConsoleTests
{
    private const string Id = "0500ABCDEF120000";

    private static readonly string Zeros = new('0', 64);

    public static TheoryData<string> Programs => Names("consoles", "programs");

    public static TheoryData<string> Cases => Names("consoles", "cases");

    public static TheoryData<string> Picks => Names("consoles", "picks");

    public static TheoryData<string> Icons => Names("server-icon", "cases");

    private static TheoryData<string> Names(string file, string list) =>
        [.. Spec.Vectors(file).GetProperty(list).EnumerateArray().Select(c => c.GetProperty("name").GetString()!)];

    private static JsonElement Case(string file, string list, string name) =>
        Spec.Vectors(file).GetProperty(list).EnumerateArray().Single(c => c.GetProperty("name").GetString() == name);

    private static JsonElement Element(JsonObject o) => JsonSerializer.SerializeToElement(o);

    private static JsonObject PackageDoc(JsonNode? more = null)
    {
        var o = new JsonObject { ["file"] = "/f", ["format"] = "zip", ["sha256"] = Zeros, ["size"] = 1, ["manifest_sha256"] = Zeros };
        foreach (var (key, value) in more?.AsObject() ?? [])
        {
            o[key] = value?.DeepClone();
        }

        return o;
    }

    private static Package MakePackage(params string[] consoles) =>
        Package.FromJson(Element(PackageDoc(consoles.Length == 0 ? null : new JsonObject { ["consoles"] = new JsonArray([.. consoles.Select(c => JsonValue.Create(c))]) })));

    private static App MakeApp(params string[] consoles) => new()
    {
        Id = string.Empty,
        Platform = "switch",
        TitleId = Id,
        AppId = Id,
        Type = "base",
        VersionCode = 0,
        Name = "Frostline Tales",
        File = string.Empty,
        Format = "nsp",
        Size = 0,
        Sha256 = string.Empty,
        Consoles = consoles.Length == 0 ? null : consoles,
    };

    private static string Word(ConsoleCheck check) => check.ToString().ToLowerInvariant();

    // L-6.1-10
    [Theory]
    [MemberData(nameof(Programs))]
    public void WhatAProgramStates(string name)
    {
        var given = Case("consoles", "programs", name);
        var head = given.GetProperty("head").GetBytesFromBase64();
        var console = given.GetProperty("console").GetString();
        Assert.Equal(console, Consoles.ProgramConsole(head));

        // The same from a program's file and from an archive that holds it
        Assert.Equal(console is null ? null : [console], Consoles.OfFile("switch", "nro", new MemoryStream(head)));
        Assert.Equal(console is null ? null : [console], Consoles.OfFile("switch", "zip", Archive(("switch/a.nro", head), ("notes.txt", [1]))));
        Assert.Null(Consoles.OfFile("vita", "nro", new MemoryStream(head)));
    }

    private static MemoryStream Archive(params (string Name, byte[] Data)[] members)
    {
        var memory = new MemoryStream();
        using (var zip = new ZipArchive(memory, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, data) in members)
            {
                using var stream = zip.CreateEntry(name).Open();
                stream.Write(data);
            }
        }

        memory.Position = 0;
        return memory;
    }

    // L-8.2-10
    [Fact]
    public void AnArchiveStatesWhatAllItsProgramsState()
    {
        var heads = Spec.Vectors("consoles").GetProperty("programs").EnumerateArray()
            .Where(c => c.GetProperty("console").GetString() is not null)
            .GroupBy(c => c.GetProperty("console").GetString()!)
            .ToDictionary(g => g.Key, g => g.First().GetProperty("head").GetBytesFromBase64());
        Assert.Equal("switch2", Consoles.ArchiveConsole(Archive(("a.nro", heads["switch2"]), ("b.ovl", heads["switch2"]))));
        Assert.Null(Consoles.ArchiveConsole(Archive(("a.nro", heads["switch1"]), ("b.nro", heads["switch2"]))));
        Assert.Null(Consoles.ArchiveConsole(Archive(("a.nro", heads["switch2"]), ("b.nro", new byte[64]))));
        Assert.Null(Consoles.ArchiveConsole(Archive(("notes.txt", [1]))));
    }

    // L-6.1-12, L-6.1-15
    [Theory]
    [MemberData(nameof(Cases))]
    public void WhatIsSaidBeforeAndAfterTheDownload(string name)
    {
        var given = Case("consoles", "cases", name);
        var package = Package.FromJson(Element(PackageDoc(JsonNode.Parse(given.GetProperty("package").GetRawText()))));
        var device = given.GetProperty("device").GetString();
        Assert.Equal(given.GetProperty("before").GetString(), Word(Consoles.Check(package, device)));
        Assert.Equal(given.GetProperty("after").GetString(), Word(Consoles.Check(package, device, given.GetProperty("file").GetString())));
    }

    // L-8.2-13
    [Theory]
    [MemberData(nameof(Picks))]
    public void ThePackagePicked(string name)
    {
        var given = Case("consoles", "picks", name);
        var entry = JsonNode.Parse(given.GetProperty("entry").GetRawText())!.AsObject();
        var whole = new JsonObject
        {
            ["platform"] = "switch",
            ["id"] = "org.example.a",
            ["name"] = "A",
            ["version"] = "1",
            ["build"] = 1,
            ["package"] = PackageDoc(entry["package"]),
        };
        if (entry["console_packages"] is JsonArray others)
        {
            whole["console_packages"] = new JsonArray([.. others.Select(p => (JsonNode)PackageDoc(p))]);
        }

        var device = given.GetProperty("device").GetString();
        var picked = Consoles.Pick(Homebrew.FromJson(Element(whole)), device);
        Assert.Equal(given.GetProperty("takes").GetString(), picked.Sha256);
        Assert.Equal(given.GetProperty("says").GetString(), Word(Consoles.Check(picked, device)));
    }

    // L-6.1-12: absent, not refused, and never the first console
    [Fact]
    public void AConsoleNotOfItsFormIsNotKnown()
    {
        Assert.Null(Consoles.Known(MakePackage().Consoles));
        Assert.Null(Consoles.Known(["Switch 2!"]));
        Assert.Equal(ConsoleCheck.Unsaid, Consoles.Check(MakePackage(), "switch1"));
        Assert.Equal(ConsoleCheck.Other, Consoles.Check(MakePackage("steam-box"), "switch1"));
        Assert.Equal(ConsoleCheck.Listed, Consoles.Check(MakeApp("switch1", "switch2"), "switch2"));
    }

    [Fact]
    public void TheVariantOfTheDevicesConsoleComesFirst()
    {
        var plain = MakeApp();
        var second = MakeApp("switch2");
        var first = MakeApp("switch1");
        Assert.Same(second, Variants.Prefer([first, plain, second], "switch2"));
        Assert.Same(plain, Variants.Prefer([first, plain], "switch2"));
        Assert.Same(first, Variants.Prefer([first], "switch2"));
    }

    // L-6.1-11
    [Fact]
    public async Task ALibraryRefusesAConsoleItsPlatformHasNot()
    {
        var library = new MemoryLibrary(DemoLibrary.Base);
        Assert.Throws<ArgumentException>(() => library.AddAppBytes(MakeApp("switch3"), "game"u8.ToArray()));
        library.AddAppBytes(MakeApp("switch2"), "game"u8.ToArray());
        Assert.Equal(["switch2"], (await library.AppsAsync()).Single().Consoles!);
    }

    // L-8.2-11, L-8.2-12
    [Fact]
    public void ThePackagesOfOneHomebrewShareNoConsole()
    {
        static Homebrew Entry(string platform, Package first, params Package[] others) => new()
        {
            Platform = platform,
            Id = "org.example.a",
            Name = "A",
            Version = "1",
            Build = 1,
            Package = first,
            ConsolePackages = others.Length == 0 ? null : others,
        };

        Assert.Empty(HomebrewRules.ConsoleProblems(Entry("switch", MakePackage())));
        Assert.Empty(HomebrewRules.ConsoleProblems(Entry("switch", MakePackage("switch1"), MakePackage("switch2"))));
        Assert.NotEmpty(HomebrewRules.ConsoleProblems(Entry("switch", MakePackage("switch1"), MakePackage("switch1"))));
        Assert.NotEmpty(HomebrewRules.ConsoleProblems(Entry("switch", MakePackage("switch1"), MakePackage())));
        Assert.NotEmpty(HomebrewRules.ConsoleProblems(Entry("vita", MakePackage("switch1"))));
        Assert.Equal(2, HomebrewRules.PackagesOf(Entry("switch", MakePackage("switch1"), MakePackage("switch2"))).Count);
    }

    // L-4.2-13, L-4.2-15
    [Theory]
    [MemberData(nameof(Icons))]
    public void AnIconIsCheckedBeforeItIsDecoded(string name)
    {
        var given = Case("server-icon", "cases", name);
        var doc = JsonNode.Parse(given.GetProperty("icon").GetRawText())!.AsObject();
        doc["url"] = "/i";
        var problem = ServerIcons.Check(ServerIcon.FromJson(Element(doc)), given.GetProperty("data").GetBytesFromBase64());
        Assert.Equal(given.GetProperty("problem").GetString() ?? "none", problem.ToString().ToLowerInvariant());
    }

    private static async Task<(ServerReply Reply, byte[] Bytes, JsonObject? Json)> AskAsync(LanternServer server, string method, string path, params (string, string)[] headers)
    {
        var h = new Headers().Set("Host", "127.0.0.1");
        foreach (var (name, value) in headers)
        {
            h.Set(name, value);
        }

        var reply = await server.HandleAsync(new ServerRequest(method, path) { Headers = h, Remote = "127.0.0.1" });
        var bytes = await reply.BytesAsync();
        return (reply, bytes, reply.Headers["Content-Type"]?.Contains("json", StringComparison.Ordinal) == true ? JsonNode.Parse(bytes)!.AsObject() : null);
    }

    // L-4.2-11: the same whatever the token, in the language asked for
    [Fact]
    public async Task WhatAServerSaysOfItself()
    {
        var server = new LanternServer(DemoLibrary.Create(), Served.Options() with { Motd = null, About = DemoAbout.About });
        var plain = (await AskAsync(server, "GET", DemoLibrary.Base + "/v1")).Json!;
        Assert.Equal("Mira", (string?)plain["about"]!["provider"]);
        Assert.True((bool)plain["about"]!["website"]!["external"]!);
        Assert.Equal("en", (string?)plain["language"]);
        Assert.StartsWith("A small shelf", (string?)plain["about"]!["text"], StringComparison.Ordinal);
        var french = await AskAsync(server, "GET", DemoLibrary.Base + "/v1", ("Accept-Language", "fr-CA, en;q=0.5"));
        Assert.Equal("fr", (string?)french.Json!["language"]);
        Assert.Equal("fr", french.Reply.Headers["Content-Language"]);
        Assert.StartsWith("Une petite", (string?)french.Json["about"]!["text"], StringComparison.Ordinal);
    }

    // L-4.2-14
    [Fact]
    public async Task TheIconIsServedToWhoeverAsks()
    {
        var accounts = new MemoryAccounts();
        var server = new LanternServer(
            DemoLibrary.Create(),
            Served.Options() with { About = DemoAbout.About, Auth = new ServerAuth(accounts, new MemoryTokens()) { BearerOnly = true } });
        var url = (string)(await AskAsync(server, "GET", DemoLibrary.Base + "/v1")).Json!["about"]!["icon"]!["url"]!;
        foreach (var headers in new (string, string)[][] { [], [("Authorization", "Bearer et_unknown")] })
        {
            var (reply, bytes, _) = await AskAsync(server, "GET", url, headers);
            Assert.Equal(200, reply.Status);
            Assert.Equal("image/png", reply.Headers["Content-Type"]);
            Assert.Equal("public, max-age=31536000, immutable", reply.Headers["Cache-Control"]);
            Assert.DoesNotContain("Authorization", reply.Headers["Vary"] ?? string.Empty, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(DemoAbout.Png(96), bytes);
            var again = await AskAsync(server, "GET", url, [.. headers, ("If-None-Match", reply.Headers["ETag"]!)]);
            Assert.Equal(304, again.Reply.Status);
            Assert.StartsWith("public", again.Reply.Headers["Cache-Control"], StringComparison.Ordinal);
        }

        Assert.Equal(404, (await AskAsync(server, "GET", url.Replace(".png", ".jpg", StringComparison.Ordinal))).Reply.Status);
        Assert.Equal(405, (await AskAsync(server, "POST", url)).Reply.Status);
    }

    [Fact]
    public void AnAboutNoClientWouldReadIsRefused()
    {
        ServerAbout[] bad =
        [
            new() { Provider = "a\nb" },
            new() { Provider = " " },
            new() { Text = new string('x', 5000) },
            new() { Website = "http://shelf.example.org/" },
            new() { AccountUrl = "javascript:alert(1)" },
            new() { Icon = "<svg/>"u8.ToArray() },
            new() { Icon = DemoAbout.Png(32) },
        ];
        foreach (var about in bad)
        {
            Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), Served.Options() with { About = about }));
        }

        Assert.ThrowsAny<Exception>(() => new ServerText(new Dictionary<string, string>()));
    }

    private static (LanternClient Client, FakeTransport Transport) IconClient(JsonObject? icon, byte[] data)
    {
        var transport = new FakeTransport(r => r.Url == Say.Host + "/.well-known/lantern"
            ? Say.Json(200, Say.Handshake(h => h["about"] = icon is null ? null : new JsonObject { ["icon"] = icon.DeepClone() }))
            : TransportResponse.Bytes(200, new Headers().Set("Content-Type", "image/png"), data));
        var client = Shelf.Client(transport);
        client.SetToken("et_secret");
        return (client, transport);
    }

    // L-4.2-13, L-4.2-15: checked, asked without the token, and never an error
    [Fact]
    public async Task AClientReadsTheIcon()
    {
        var data = DemoAbout.Png(96);
        JsonObject Icon(string url = "/i.png", int? size = null) =>
            new() { ["url"] = url, ["sha256"] = Digests.Sha256Hex(data), ["type"] = "image/png", ["width"] = 96, ["size"] = size ?? data.Length };

        var (client, transport) = IconClient(Icon(), data);
        Assert.Equal(data, await client.ServerIconAsync());
        Assert.Null(transport.Requests[^1].Headers["Authorization"]);
        Assert.Null(await IconClient(Icon(), [.. data, 1]).Client.ServerIconAsync());
        Assert.Null(await IconClient(null, []).Client.ServerIconAsync());
        foreach (var refused in new[] { Icon("https://elsewhere.example.org/i.png"), Icon(size: ServerIcons.MaxSize + 1) })
        {
            (client, transport) = IconClient(refused, data);
            Assert.Null(await client.ServerIconAsync());
            Assert.Single(transport.Requests); // not even asked for
        }
    }

    // § 21.2: about without the page of the accounts, the icon among the files, and the consoles of every package
    [Fact]
    public async Task AStaticLibraryHasItsIconAndItsConsoles()
    {
        var library = DemoLibrary.Create();
        library.AddAppBytes(MakeApp("switch2"), "game"u8.ToArray());
        var folder = Path.Combine(Path.GetTempPath(), "lantern-icon-" + Guid.NewGuid().ToString("N"));
        try
        {
            await StaticExport.ExportStaticAsync(library, folder, DemoLibrary.Uid, "Demo shelf", about: DemoAbout.About);
            var shelf = await StaticLibrary.OpenAsync(new FolderSource(folder));
            var about = shelf.Handshake.About!;
            Assert.Equal("Mira", about.Provider);
            Assert.Null(about.AccountUrl);
            Assert.Equal(0, shelf.Handshake.Features["account"]);
            Assert.Equal(0, shelf.Handshake.Features["messages"]);
            Assert.Equal(DemoAbout.Png(96), await shelf.ServerIconAsync());
            Assert.Equal(["switch2"], (await shelf.AppsAsync("switch")).Single(a => a.AppId == Id).Consoles!);
            await File.WriteAllBytesAsync(Path.Combine(folder, about.Icon!.Url), [0x89, 0x50]);
            Assert.Null(await (await StaticLibrary.OpenAsync(new FolderSource(folder))).ServerIconAsync());
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }
}
