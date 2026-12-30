// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>Telemetry (SPEC.md § 5.10): what a store does and the server's rules, in memory and in a file, and the client against the server.</summary>
public sealed class ServerTelemetryTests
{
    internal const string Shelf = "org.example.exampleshelf", Notes = "org.example.frostline-notes";
    internal const string Console = "k7Xc2Rj9TqLw4VbZs81NfA", Other = "Hq3mUe5YpB0dWt6KoGx9Cr";
    internal const string First = "Zk3vQ0s1T9bXhR7mWc2LpA", Second = "b8NwYf6JrD1uEo5SaHi7Mg";
    internal const string One = "/telemetry/" + Console + "/" + Shelf, OtherOne = "/telemetry/" + Other + "/" + Shelf, NotesOne = "/telemetry/" + Console + "/" + Notes;
    private const string Game = "0100ABCD00010000";
    private const long Day = 86400;

    private static readonly string[] Everyday = ["library", "account"];
    private static readonly TelemetrySettings All = new() { Uses = TelemetryRules.Uses };

    private static TelemetryKey KeyOf(string console, string user = "lea") => new(user, console, Shelf);

    internal static JsonArray List(params string[] words) => new([.. words.Select(w => (JsonNode?)w)]);

    /// <summary>The usual document, changed.</summary>
    internal static JsonObject Doc(Action<JsonObject>? change = null)
    {
        var doc = new JsonObject
        {
            ["schema"] = 1,
            ["consent"] = First,
            ["uses"] = List("view", "messages"),
            ["refused"] = List(),
            ["app"] = new JsonObject { ["name"] = "ExampleShelf", ["version"] = "2.7.0" },
            ["system"] = new JsonObject { ["model"] = "switch-oled", ["version"] = "23.0.1" },
            ["apps"] = new JsonArray(new JsonObject { ["title_id"] = Game, ["app_id"] = Game, ["type"] = "base", ["version_code"] = 0 }),
            ["play"] = new JsonObject
            {
                ["first_week"] = "2026-W51",
                ["last_week"] = "2026-W52",
                ["partial"] = List("2026-W52"),
                ["titles"] = new JsonArray(new JsonObject { ["title_id"] = Game, ["weeks"] = new JsonObject { ["2026-W51"] = 340, ["2026-W52"] = 20 } }),
            },
        };
        change?.Invoke(doc);
        return doc;
    }

    private static JsonObject Uses(params string[] uses) => Doc(o => o["uses"] = List(uses));

    /// <summary>A document whose user agreed to a history of a year, changed.</summary>
    private static JsonObject Historic(Action<JsonObject>? change = null) => Doc(o =>
    {
        (o["uses"], o["history_days"]) = (List("view", "history"), 365);
        change?.Invoke(o);
    });

    private static JsonObject Radios(int count, int length) => Doc(o => o["homebrew"] = new JsonArray(
        [.. Enumerable.Range(0, count).Select(_ => (JsonNode?)new JsonObject { ["name"] = new string('x', length) })]));

    internal sealed record Answer(int Status, string Text)
    {
        public JsonObject Json => JsonNode.Parse(Text)!.AsObject();

        public string? Code => Text.Length == 0 ? null : (string?)Json["code"];

        public JsonElement Element => LanternJson.Load(Encoding.UTF8.GetBytes(Text));
    }

    /// <summary>
    /// A server with telemetry, on Monday 21 December 2026 (of 2026-W52): <c>lea</c> has two devices, and one without the
    /// scope <c>account</c>, <c>deck</c>; <c>noa</c> has one, and <c>ada</c> is an administrator.
    /// </summary>
    internal sealed class Household
    {
        private Household(ITelemetryStore store, TelemetrySettings? settings, LanternLibrary library, bool isPublic, Func<ServerOptions, ServerOptions> change)
        {
            Store = store;
            Server = new LanternServer(library, change(Served.Options()) with
            {
                Auth = new ServerAuth(Accounts, Tokens) { BearerOnly = true, Admin = Accounts, Public = isPublic },
                Telemetry = store,
                TelemetrySettings = settings,
                Clock = () => Now,
            });
        }

        public long Now { get; set; } = new DateTimeOffset(2026, 12, 21, 9, 30, 12, TimeSpan.Zero).ToUnixTimeSeconds();

        public MemoryAccounts Accounts { get; } = new();

        public MemoryTokens Tokens { get; } = new();

        public ITelemetryStore Store { get; }

        public LanternServer Server { get; }

        public TelemetryRecords Records => Server.Telemetry!;

        public static async Task<Household> CreateAsync(
            ITelemetryStore store, TelemetrySettings? settings, LanternLibrary? library = null, bool isPublic = false, Func<ServerOptions, ServerOptions>? change = null)
        {
            var home = new Household(store, settings, library ?? DemoLibrary.Create(), isPublic, change ?? (o => o));
            foreach (var (name, scopes) in new[] { ("lea", Everyday), ("noa", Everyday), ("ada", ["library", "admin"]) })
            {
                home.Accounts.Insert(new AccountInfo(name, scopes));
                await home.PairAsync(name, name, scopes);
            }

            await home.PairAsync("lea", "lea2", Everyday);
            await home.PairAsync("lea", "deck", ["library"]);
            return home;
        }

        public async Task PairAsync(string user, string device, string[] scopes, RatingCap? cap = null) => await Tokens.InsertAsync(
            TokenStore.Hash("et_" + device),
            new TokenRecord { Id = "d_" + device, Account = user, Device = device, Scopes = scopes, Created = Now, RatingCap = cap });

        public async Task<Answer> AskAsync(string? device, string method, string path, JsonObject? body = null, string? platform = "switch")
        {
            var cut = path.IndexOf('?', StringComparison.Ordinal);
            var headers = new Headers().Set("Host", "127.0.0.1");
            if (device is not null)
            {
                headers.Set("Authorization", "Bearer et_" + device);
            }

            var query = cut < 0 ? string.Empty : path[(cut + 1)..];
            byte[] bytes = [];
            if (body is not null)
            {
                headers.Set("Content-Type", "application/json");
                bytes = Encoding.UTF8.GetBytes(body.ToJsonString());
                query = platform is null ? string.Empty : "platform=" + platform;
            }

            var target = cut < 0 ? path : path[..cut];
            var reply = await Server.HandleAsync(new ServerRequest(method, target.StartsWith("/.", StringComparison.Ordinal) ? target : DemoLibrary.Base + "/v1" + target)
            {
                Query = query,
                Headers = headers,
                Body = bytes,
                Remote = "127.0.0.1",
            });
            return new Answer(reply.Status, Encoding.UTF8.GetString(await reply.BytesAsync()));
        }

        public async Task RefusedAsync(int status, string code, string? device, string method, string path, JsonObject? body = null, string? platform = "switch")
        {
            var answer = await AskAsync(device, method, path, body, platform);
            Assert.True((answer.Status, answer.Code) == (status, code), $"{method} {path}: {answer.Status} {answer.Text}");
        }

        /// <summary>Sends a document and gives its entry.</summary>
        public async Task<TelemetryEntry> SentAsync(string device, string path, JsonObject doc, int status)
        {
            var answer = await AskAsync(device, "PUT", path, doc);
            Assert.True(answer.Status == status, $"PUT {path}: {answer.Status} {answer.Text}");
            Assert.Empty(Schemas.Validate("telemetry-entry", answer.Element));
            return TelemetryEntry.FromJson(answer.Element);
        }

        public async Task<TelemetryEntry> EntryAsync(string path, string device = "lea")
        {
            var answer = await AskAsync(device, "GET", path);
            Assert.True(answer.Status == 200, answer.Text);
            Assert.Empty(Schemas.Validate("telemetry-entry", answer.Element)); // one with no use left too (L-5.10-43)
            return TelemetryEntry.FromJson(answer.Element);
        }

        public async Task<TelemetryEntries> ListAsync(string device, string query = "")
        {
            var answer = await AskAsync(device, "GET", "/telemetry" + query);
            Assert.True(answer.Status == 200, answer.Text);
            Assert.Empty(Schemas.Validate("telemetry-entries", answer.Element));
            return TelemetryEntries.FromJson(answer.Element);
        }

        public async Task EraseAsync(string device, string path, int status = 204)
        {
            var answer = await AskAsync(device, "DELETE", path);
            Assert.True(answer.Status == status, $"DELETE {path}: {answer.Status} {answer.Text}");
        }

        public async Task<Handshake> HelloAsync(string? device)
        {
            var answer = await AskAsync(device, "GET", "/.well-known/lantern");
            Assert.Empty(Schemas.Validate("handshake", answer.Element));
            return Handshake.FromJson(answer.Element);
        }

        /// <summary>The store's own entries, whatever the rules say.</summary>
        public async Task<IReadOnlyList<StoredTelemetry>> KeptAsync() => await Store.EntriesAsync(null);

        /// <summary>All that the store holds of the entries, as text.</summary>
        public async Task<string> EverythingAsync()
        {
            var text = new StringBuilder();
            foreach (var entry in await KeptAsync())
            {
                text.AppendLine(JsonSerializer.Serialize(entry));
                text.AppendLine(await Store.DocumentAsync(entry.Key)).AppendLine(await Store.HistoryAsync(entry.Key));
            }

            return text.ToString();
        }

        public Task<TelemetryHistory?> HistoryAsync(string? use = null) => Records.HistoryAsync(KeyOf(Console), use);

        public async Task<string?> EndedAsync(string console) => await Store.EndedAsync(KeyOf(console));
    }

    /// <summary>Runs a test over telemetry in memory or in a file.</summary>
    private static async Task RunAsync(bool inFile, TelemetrySettings? settings, Func<Household, Task> test)
    {
        using var stores = new Stores(inFile);
        await test(await Household.CreateAsync(stores.Telemetry, settings));
    }

    // The store.

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WhatAStoreDoes(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Telemetry;
        var shelf = new TelemetryKey("lea", "Q7rT2mXv9KpLw4ZsB1nYcE", "org.example.shelf");
        var ofAda = shelf with { User = "ada" };
        var entry = new StoredTelemetry(shelf, "switch", First, 1_797_967_800, "Living room Switch", "d_1")
        {
            Uses = ["view", "history"],
            Sections = ["system"],
            Refused = ["play"],
            Stopped = ["messages"],
            Size = 64,
            HistorySize = 32,
            Since = "2026-12-01",
            HistoryDays = null,
        };
        const string Document = """{"app":{"name":"Étagère","version":"2.7.0"}}""", History = """{"changes":[],"play":{"2026-W51":{"0100ABCD00010000":340}}}""";
        async Task Holds(string? user, params StoredTelemetry[] expected) => Assert.Equivalent(expected, await store.EntriesAsync(user), strict: true);
        async Task Has(TelemetryKey key, string? document, string? history, string? ended) => Assert.Equal(
            (document, history, ended), (await store.DocumentAsync(key), await store.HistoryAsync(key), await store.EndedAsync(key)));

        var kept = await store.SaveAsync(entry, Document, History);
        Assert.True(kept.Seq > 0);
        Assert.Equivalent(entry with { Seq = kept.Seq }, kept, strict: true);
        await Holds(null, kept);
        await Holds("lea", kept);
        await Holds("ada");
        await Has(shelf, Document, History, null);
        await Has(ofAda, null, null, null);
        var limited = kept with { HistoryDays = 30, Since = null, Refused = [], Stopped = [] };
        await store.SaveAsync(limited, "{}", null);
        await Holds(null, limited);
        await Has(shelf, "{}", null, null);

        var second = await store.SaveAsync(entry with { Key = shelf with { Homebrew = "org.example.frostline" } }, "{}", null);
        var changed = kept with { Uses = ["view"] };
        await store.SaveAsync(changed, "{}", null); // a choice stopped: received no later
        await Holds(null, changed, second);
        var again = await store.SaveAsync(changed with { Seq = 0 }, "{}", null);
        await Holds(null, second, again);
        await store.DropAsync(shelf);
        await Has(shelf, null, null, null); // nobody stopped it
        var next = await store.SaveAsync(entry, Document, History);
        Assert.True(second.Seq < again.Seq && again.Seq < next.Seq); // an order is given once

        await store.DropAsync(shelf, First);
        await Has(shelf, null, null, First);
        await Has(ofAda, null, null, null);
        entry = entry with { Consent = Second };
        await store.SaveAsync(entry, "{}", null);
        await Has(shelf, "{}", null, null);

        var hers = await store.SaveAsync(entry with { Key = ofAda }, "{}", null);
        await store.DropAsync(shelf, Second);
        await store.ForgetAsync("lea");
        await Holds(null, hers);
        await Has(shelf, null, null, null);

        var ranked = await store.SaveAsync(entry with { Uses = ["rankings"], Since = null, RankingsAccounts = 3 }, "{}", null);
        await Holds("lea", ranked);
        Assert.Equal(3, (await store.EntriesAsync("lea")).Single().RankingsAccounts);
        Assert.Null(await store.RankingsAsync());
        foreach (var week in new[] { "2026-W51", "2026-W52" })
        {
            await store.KeepRankingsAsync(week);
            Assert.Equal(week, await store.RankingsAsync());
        }

        await store.ForgetAsync("lea");
        Assert.Equal("2026-W52", await store.RankingsAsync()); // they name nobody
        await store.KeepRankingsAsync(null);
        Assert.Null(await store.RankingsAsync());
    }

    // What the server says of it.

    /// <summary>Off until its owner names a use: at 0, nothing said of it, and 404 on every route. L-5.10-1, L-5.10-3</summary>
    [Fact]
    public async Task ItIsOffUntilAUseIsNamed()
    {
        var home = await Household.CreateAsync(new MemoryTelemetry(), null);
        var said = await home.HelloAsync("lea");
        Assert.Equal(0, said.Features["telemetry"]);
        Assert.Null(said.Telemetry);
        Assert.Equal((null, null, null), (said.Limits!.TelemetrySize, said.Limits.TelemetryDays, said.Limits.TelemetryHistoryDays));
        await home.RefusedAsync(404, "not_found", "lea", "GET", "/telemetry");
        await home.RefusedAsync(404, "not_found", "lea", "PUT", One, Doc());
        await home.RefusedAsync(404, "not_found", "lea", "DELETE", "/telemetry");
        Assert.Null(new LanternServer(DemoLibrary.Create(), Served.Options()).Telemetry);
    }

    /// <summary>L-5.10-1, L-5.10-35</summary>
    [Fact]
    public async Task ItIsAnnounced()
    {
        var settings = new TelemetrySettings { Uses = ["history", "view"], Sections = ["play", "system"], Days = 90, HistoryDays = null };
        var home = await Household.CreateAsync(new MemoryTelemetry(), settings);
        var said = await home.HelloAsync("lea");
        Assert.Equal(["system", "play"], said.Telemetry!.Sections);
        Assert.Equal(["view", "history"], said.Telemetry.Uses);
        Assert.Equal((1 << 20, 90, null), (said.Limits!.TelemetrySize, said.Limits.TelemetryDays, said.Limits.TelemetryHistoryDays));
        await home.Records.SetSettingsAsync(new TelemetrySettings { Uses = ["view", "history"], HistoryDays = 7 });
        Assert.Equal(7, (await home.HelloAsync("lea")).Limits!.TelemetryHistoryDays);
        await home.Records.SetSettingsAsync(new TelemetrySettings { Uses = ["view"] });
        Assert.Null((await home.HelloAsync("lea")).Limits!.TelemetryHistoryDays);
        foreach (var device in new[] { "deck", null })
        {
            said = await home.HelloAsync(device);
            Assert.Equal(0, said.Features["telemetry"]);
            Assert.Null(said.Telemetry);
        }
    }

    [Fact]
    public async Task SettingsThatSayWhatTheyMayNotAreRefused()
    {
        var home = await Household.CreateAsync(new MemoryTelemetry(), All);
        var before = home.Records.Settings;
        var auth = new ServerAuth(home.Accounts, home.Tokens) { BearerOnly = true };
        foreach (var bad in new TelemetrySettings[]
        {
            new() { Uses = ["history"] }, new() { Uses = ["view", "sale"] }, new() { Sections = ["serial"] }, new() { Size = 1 << 15 }, new() { Size = (4 << 20) + 1 },
            new() { Days = 29 }, new() { Days = 367 }, new() { HistoryDays = 0 }, new() { Entries = 0 },
            new() { RankingsAccounts = 0 }, new() { Rankings = ["most-hated"] }, new() { Uses = ["rankings"], Sections = ["system", "homebrew"] },
        })
        {
            await Assert.ThrowsAsync<DocumentException>(() => home.Records.SetSettingsAsync(bad));
            Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), Served.Options() with { Auth = auth, Telemetry = home.Store, TelemetrySettings = bad }));
        }

        Assert.Same(before, home.Records.Settings);
        Assert.Equal("auth", Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), Served.Options() with { Telemetry = home.Store })).Where);
        Assert.Equal("telemetry", Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), Served.Options() with { Auth = auth, TelemetrySettings = All })).Where);
    }

    // What an account sends and reads.

    /// <summary>L-5.10-25</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ItIsTheAccountsOwn(bool inFile) => RunAsync(inFile, All, async home =>
    {
        await home.SentAsync("lea", One, Doc(), 201);
        await home.RefusedAsync(403, "forbidden", "deck", "GET", "/telemetry");
        await home.RefusedAsync(401, "unauthorized", null, "GET", "/telemetry");
        Assert.Equal(1, AccountDetails.FromJson((await home.AskAsync("lea", "GET", "/account")).Element).Totals.Telemetry);
        Assert.Empty((await home.ListAsync("noa")).Items);
        await home.RefusedAsync(404, "not_found", "noa", "GET", One);
        await home.EraseAsync("noa", One + "/view", 404);
        await home.EraseAsync("noa", One);
        await home.EraseAsync("noa", "/telemetry");
        Assert.Single((await home.ListAsync("lea2")).Items);
    });

    /// <summary>Whole, in place of the last, dated to the minute, without what is not defined. L-5.10-16, L-5.10-21, L-5.10-22</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ItIsKeptWithoutWhatIsNotDefined(bool inFile) => RunAsync(inFile, new TelemetrySettings { Uses = ["view"] }, async home =>
    {
        var got = await home.SentAsync("lea", One, Doc(o => (o["serial"], o["system"]!["serial"]) = ("fictional", "fictional")), 201);
        Assert.Equal(["view"], got.Uses);
        Assert.Equal(["system", "apps", "play"], got.Sections);
        Assert.Equal(("2026-12-21T09:30:00Z", "lea", "d_lea", "switch"), (got.Received, got.Device, got.DeviceId, got.Platform));
        Assert.DoesNotContain("fictional", await home.EverythingAsync(), StringComparison.Ordinal);
        var read = await home.EntryAsync(One);
        var kept = read.Telemetry!;
        var listed = read.ToJson();
        listed.Remove("telemetry");
        Assert.True(JsonNode.DeepEquals(got.ToJson(), listed));
        Assert.Equal(["view"], kept.Uses);
        Assert.Equal(new Played(20, false), TelemetryRules.MinutesPlayed(kept, Game, "2026-W52"));
        var shown = kept.ToJson();
        foreach (var name in new[] { "schema", "consent", "uses", "refused" })
        {
            shown.Remove(name);
        }

        Assert.Equal(Canonical.Serialize(shown).Length, got.Size);
        var then = await home.SentAsync("lea", One, Doc(o =>
        {
            o.Remove("play");
            o["apps"] = new JsonArray();
        }), 200);
        Assert.Equal(["system", "apps"], then.Sections);
        Assert.Empty((await home.EntryAsync(One)).Telemetry!.Apps!); // none is not the same as not known
        Assert.Single((await home.ListAsync("lea")).Items);
    });

    /// <summary>One for each console and app, the last received first, no more than the server's own bound, and none dropped for it.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheEntriesOfAnAccount(bool inFile) => RunAsync(inFile, All with { Entries = 3 }, async home =>
    {
        foreach (var path in new[] { One, OtherOne, NotesOne })
        {
            await home.SentAsync("lea", path, Doc(), 201);
        }

        await home.SentAsync("lea", One, Doc(), 200);
        Assert.Equal([One, NotesOne, OtherOne], (await home.ListAsync("lea")).Items.Select(e => "/telemetry/" + e.Console + "/" + e.Homebrew));
        var page = await home.ListAsync("lea", "?page_size=2");
        Assert.Equal((3, 2), (page.Total, page.Items.Count));
        var rest = await home.ListAsync("lea", "?page_size=2&cursor=" + page.Next);
        Assert.Single(rest.Items);
        Assert.Null(rest.Next);
        await home.RefusedAsync(413, "too_large", "lea", "PUT", "/telemetry/" + Other + "/" + Notes, Doc());
        await home.SentAsync("lea", One, Doc(), 200);
        await home.EraseAsync("lea", "/telemetry");
        Assert.Empty((await home.ListAsync("lea")).Items);
    });

    /// <summary>L-5.10-15, L-5.10-20, L-5.10-23</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task WhatIsNotTakenChangesNothing(bool inFile) => RunAsync(inFile, new TelemetrySettings { Uses = ["view", "history"], Size = 1 << 16 }, async home =>
    {
        await home.SentAsync("lea", One, Uses("view"), 201);
        var before = await home.EverythingAsync();
        await home.RefusedAsync(400, "bad_request", "lea", "PUT", "/telemetry/short/" + Shelf, Doc());
        await home.RefusedAsync(400, "bad_request", "lea", "PUT", "/telemetry/" + Console + "/frostline", Doc());
        await home.RefusedAsync(400, "bad_request", "lea", "PUT", One, Doc(o => o["consent"] = "short"));
        await home.RefusedAsync(400, "bad_request", "lea", "PUT", One, Uses("view", "history"));
        await home.RefusedAsync(403, "forbidden", "lea", "PUT", One, Uses("messages"));
        await home.RefusedAsync(413, "too_large", "lea", "PUT", One, Radios(400, 200));
        await home.RefusedAsync(422, "unsupported_schema", "lea", "PUT", One, Doc(o => o["schema"] = 2));
        await home.RefusedAsync(400, "bad_request", "lea", "PUT", One, Doc(), platform: null);
        Assert.Equal(before, await home.EverythingAsync());
        var refused = await home.AskAsync("lea", "PUT", One, Doc(o => o["system"]!["version"] = "Mira\u0007"));
        Assert.Equal(400, refused.Status);
        Assert.DoesNotContain("Mira", refused.Text, StringComparison.Ordinal);
    });

    /// <summary>A document beyond a request's usual 1 MiB, signed and over HTTP, where the server takes as much.</summary>
    [Fact]
    public async Task ADocumentHasItsOwnSize()
    {
        var key = SigningKey.FromSeed(Enumerable.Repeat((byte)7, 32).ToArray());
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("lea", Everyday));
        var tokens = new MemoryTokens();
        await tokens.InsertAsync(TokenStore.Hash("et_key"), new TokenRecord
        {
            Id = "d_key",
            Account = "lea",
            Device = "console",
            Scopes = Everyday,
            Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            Key = key.PublicKey.ToArray(),
        });
        await using var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(accounts, tokens),
            Telemetry = new MemoryTelemetry(),
            TelemetrySettings = new TelemetrySettings { Uses = ["view"], Size = 2 << 20 },
        });
        using var transport = new HttpTransport();
        var client = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
        client.SetToken("et_key", key);
        var agreed = (await client.PlanTelemetryAsync()).Answered(["homebrew"], ["view"]);
        var radios = Enumerable.Range(0, 3000).Select(_ => new TelemetryHomebrew { Name = new string('x', 500) });
        var document = (await client.PlanTelemetryAsync(agreed)).Document(
            new ClientApp { Name = "ExampleShelf", Version = "2.7.0" }, new TelemetryContent { Homebrew = [.. radios] });
        Assert.True((await client.SendTelemetryAsync(Console, Shelf, document!, agreed)).Size > 1 << 20);

        var home = await Household.CreateAsync(new MemoryTelemetry(), new TelemetrySettings { Uses = ["view"], Size = 2 << 20 });
        await home.RefusedAsync(413, "too_large", "lea", "PUT", One, Radios(4500, 500));
    }

    /// <summary>L-5.10-26</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task WithinARatingCap(bool inFile) => RunAsync(inFile, All, async home =>
    {
        const string Lumen = "0100AB1200010000", Nowhere = "0500ABCDEF120000"; // PEGI 7, and in no library
        await home.SentAsync("lea", One, Doc(o =>
        {
            o["apps"] = new JsonArray([.. new[] { Lumen, Nowhere }.Select(id => (JsonNode?)new JsonObject { ["title_id"] = id, ["app_id"] = id, ["type"] = "base", ["version_code"] = 0 })]);
            o["play"] = new JsonObject
            {
                ["first_week"] = "2026-W52",
                ["last_week"] = "2026-W52",
                ["titles"] = new JsonArray([.. new[] { Lumen, Nowhere }.Select(id => (JsonNode?)new JsonObject { ["title_id"] = id, ["weeks"] = new JsonObject() })]),
            };
        }), 201);
        await home.PairAsync("lea", "kid", Everyday, new RatingCap { Age = 3 });
        foreach (var (device, expected) in new[] { ("lea", new[] { Lumen, Nowhere }), ("kid", [Nowhere]) })
        {
            var kept = (await home.EntryAsync(One, device)).Telemetry!;
            Assert.Equal(expected, kept.Apps!.Select(a => a.TitleId));
            Assert.Equal(expected, kept.Play!.Titles.Select(t => t.TitleId));
        }
    });

    // What is stopped, and what goes.

    /// <summary>At once, and for as long as the agreement is the same. L-5.10-28, L-5.10-30</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task AChoiceStopped(bool inFile) => RunAsync(inFile, All, async home =>
    {
        await home.SentAsync("lea", One, Doc(), 201);
        foreach (var choice in new[] { "/messages", "/play", "/play" })
        {
            await home.EraseAsync("lea", One + choice);
        }

        Assert.DoesNotContain("2026-W51", await home.EverythingAsync(), StringComparison.Ordinal);
        for (var i = 0; i < 2; i++)
        {
            var entry = await home.EntryAsync(One);
            Assert.Equal(["view"], entry.Uses);
            Assert.Equal(["system", "apps"], entry.Sections);
            Assert.Equal(["messages", "play"], entry.Stopped);
            await home.SentAsync("lea", One, Doc(), 200);
        }

        var anew = await home.SentAsync("lea", One, Doc(o => o["consent"] = Second), 200);
        Assert.Empty(anew.Stopped);
        Assert.Equal(["view", "messages"], anew.Uses);
        await home.EraseAsync("lea", One + "/unknown_choice", 404);
        await home.EraseAsync("lea", OtherOne + "/view", 404);
    });

    /// <summary>L-5.10-29, L-5.10-31</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheLastUseStoppedIsAllOfIt(bool inFile) => RunAsync(inFile, All, async home =>
    {
        await home.SentAsync("lea", One, Uses("view", "downloads"), 201);
        await home.EraseAsync("lea", One + "/view");
        Assert.Empty(await home.KeptAsync());
        await home.RefusedAsync(410, "gone", "lea", "PUT", One, Doc());
        await home.SentAsync("lea", One, Doc(o => o["consent"] = Second), 201);
        await home.EraseAsync("lea", One);
        await home.EraseAsync("lea", One);
        await home.RefusedAsync(410, "gone", "lea", "PUT", One, Doc(o => o["consent"] = Second));
    });

    /// <summary>Signed out, or revoked whichever way; another device's stays. L-5.10-33</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ItGoesWithItsDevice(bool inFile) => RunAsync(inFile, All, async home =>
    {
        await home.SentAsync("lea", One, Doc(), 201);
        await home.SentAsync("lea2", OtherOne, Doc(), 201);
        await home.EraseAsync("lea", "/account/devices/current");
        Assert.Equal(Other, Assert.Single(await home.KeptAsync()).Key.Console); // before anything is read
        await home.RefusedAsync(410, "gone", "lea2", "PUT", One, Doc());
        await home.Tokens.RevokeAsync(TokenStore.Hash("et_lea2")); // not through the server
        await home.Records.SweepAsync();
        Assert.Empty(await home.KeptAsync());
        Assert.Equal(First, await home.EndedAsync(Other));
    });

    /// <summary>Even what it stopped goes with an account. L-5.10-33</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ItGoesWithItsAccount(bool inFile) => RunAsync(inFile, All, async home =>
    {
        await home.SentAsync("lea", One, Doc(), 201);
        await home.SentAsync("lea", OtherOne, Doc(), 201);
        await home.EraseAsync("lea", OtherOne);
        await home.EraseAsync("ada", "/admin/users/lea?confirm=lea");
        Assert.Empty(await home.KeptAsync());
        Assert.Equal((null, null), (await home.EndedAsync(Other), await home.EndedAsync(Console)));

        home.Accounts.Insert(new AccountInfo("lea", Everyday));
        await home.PairAsync("lea", "again", Everyday);
        await home.SentAsync("again", One, Doc(), 201);
        home.Accounts.Remove("lea"); // not through the server
        await home.Tokens.RevokeAsync(TokenStore.Hash("et_again"));
        await home.Records.SweepAsync();
        Assert.Empty(await home.KeptAsync());
        Assert.Null(await home.EndedAsync(Console));
    });

    /// <summary>No use left: 403 for a document, and what is kept is read and erased by its user; then 0. L-5.10-5</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TurnedOffItIsStillErased(bool inFile) => RunAsync(inFile, All, async home =>
    {
        await home.SentAsync("lea", One, Doc(), 201);
        await home.Records.SetSettingsAsync(new TelemetrySettings());
        var said = await home.HelloAsync("lea");
        Assert.Equal(1, said.Features["telemetry"]);
        Assert.Empty(said.Telemetry!.Uses);
        Assert.Empty((await home.EntryAsync(One)).Uses);
        Assert.Empty(await home.Records.EntriesAsync(use: "view"));
        await home.RefusedAsync(403, "forbidden", "lea", "PUT", One, Doc());
        await home.EraseAsync("lea", One + "/play");
        Assert.Equal(["system", "apps"], (await home.EntryAsync(One)).Sections);
        await home.EraseAsync("lea", "/telemetry");
        Assert.Equal(0, (await home.HelloAsync("lea")).Features["telemetry"]);
        await home.RefusedAsync(404, "not_found", "lea", "GET", "/telemetry");
    });

    /// <summary>What was stopped is not forgotten with what is no longer offered. L-5.10-42, L-5.10-30</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task WhatIsNoLongerOfferedIsErased(bool inFile) => RunAsync(inFile, All, async home =>
    {
        await home.SentAsync("lea", One, Doc(o => (o["uses"], o["history_days"]) = (List("view", "messages", "history"), null)), 201);
        await home.EraseAsync("lea", One + "/messages");
        await home.Records.SetSettingsAsync(new TelemetrySettings { Sections = ["system", "apps"], Uses = ["view", "history"] });
        Assert.Equal(["system", "apps"], (await home.KeptAsync())[0].Sections);
        Assert.DoesNotContain("2026-W51", await home.EverythingAsync(), StringComparison.Ordinal); // in the document or in the history
        await home.Records.SetSettingsAsync(new TelemetrySettings { Uses = ["view"] });
        Assert.Null(await home.Store.HistoryAsync(KeyOf(Console)));
        await home.Records.SetSettingsAsync(new TelemetrySettings { Uses = ["messages"] });
        var entry = await home.EntryAsync(One);
        Assert.Empty(entry.Uses);
        Assert.Empty(entry.Sections);
        Assert.DoesNotContain("switch-oled", await home.EverythingAsync(), StringComparison.Ordinal);
        await home.RefusedAsync(403, "forbidden", "lea", "PUT", One, Doc()); // messages is stopped, for the same agreement

        // A server that starts with other settings than the last time
        await home.Records.SetSettingsAsync(new TelemetrySettings { Uses = ["view", "history"] });
        await home.SentAsync("lea", One, Historic(), 200);
        var again = new LanternServer(DemoLibrary.Create(), Served.Options() with
        {
            Auth = new ServerAuth(home.Accounts, home.Tokens) { BearerOnly = true },
            Telemetry = home.Store,
            TelemetrySettings = new TelemetrySettings { Sections = ["system"], Uses = ["view", "history"] },
            Clock = () => home.Now,
        });
        var held = await again.Telemetry!.HistoryAsync(KeyOf(Console));
        Assert.Empty(held!.Play);
        Assert.Equal(["app", "system"], held.Changes.Select(c => c.Part).Distinct());
    });

    // The history.

    private static string ChangesOf(TelemetryHistory? history, string day) =>
        new TelemetryHistory { Changes = [.. history!.Changes.Where(c => c.Day == day)] }.ToJson()["changes"]!.ToJsonString();

    /// <summary>What changed, by the day it came, and whole weeks of play. L-5.10-36, L-5.10-37, L-5.10-38, L-5.10-39</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task WhatChangedIsKept(bool inFile) => RunAsync(inFile, All with { HistoryDays = null }, async home =>
    {
        var entry = await home.SentAsync("lea", One, Historic(), 201);
        Assert.Equal(("2026-12-21", 365), (entry.History!.Since, entry.History.Days));
        Assert.Equal(365, (await home.EntryAsync(One)).Telemetry!.HistoryDays);
        home.Now += Day;
        await home.SentAsync("lea", One, Historic(o => (o["system"]!["version"], o["apps"]) = ("23.1.0", new JsonArray())), 200);
        var held = await home.HistoryAsync("view");
        Assert.Equal(
            """[{"day":"2026-12-22","part":"system","before":{"model":"switch-oled","version":"23.0.1"},"after":{"model":"switch-oled","version":"23.1.0"}},""" +
            """{"day":"2026-12-22","part":"apps","before":{"app_id":"0100ABCD00010000","title_id":"0100ABCD00010000","type":"base","version_code":0}}]""",
            ChangesOf(held, "2026-12-22"));
        Assert.Equal(new KeyValuePair<string, long>(Game, 340), Assert.Single(Assert.Single(held!.Play, w => w.Key == "2026-W51").Value));
        Assert.Single(held.Play);
        Assert.Null(await home.HistoryAsync("statistics")); // not in effect
        Assert.Equal(Encoding.UTF8.GetByteCount((await home.Store.HistoryAsync(KeyOf(Console)))!), (await home.KeptAsync())[0].HistorySize);

        static void Unread(JsonObject o)
        {
            o.Remove("system");
            o["apps"] = new JsonArray();
        }

        await home.SentAsync("lea", One, Historic(Unread), 200);
        await home.SentAsync("lea", One, Historic(Unread), 200);
        Assert.Single((await home.HistoryAsync())!.Changes, c => c is { Day: "2026-12-22", Part: "system", Known: false }); // not known any more, said once
        await home.EraseAsync("lea", One + "/play");
        Assert.Empty((await home.HistoryAsync())!.Play);
        await home.SentAsync("lea", One, Historic(o =>
        {
            o["refused"] = List("apps");
            o.Remove("apps");
        }), 200);
        Assert.DoesNotContain("\"part\":\"apps\"", await home.EverythingAsync(), StringComparison.Ordinal); // refused, it goes from the history too
        home.Now += Day;
        Assert.Null((await home.SentAsync("lea", One, Uses("view"), 200)).History);
        Assert.DoesNotContain("before", await home.EverythingAsync(), StringComparison.Ordinal);
        Assert.Equal("2026-12-23", (await home.SentAsync("lea", One, Historic(), 200)).History!.Since);
    });

    /// <summary>A console silent for too long goes, unless its history has no limit on both sides. L-5.10-34, L-5.10-36</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task WhatIsTooOldGoes(bool inFile) => RunAsync(inFile, All with { Days = 30, HistoryDays = null }, async home =>
    {
        await home.SentAsync("lea", One, Doc(), 201);
        Assert.Null((await home.SentAsync("lea", OtherOne, Historic(o => o["history_days"] = null), 201)).History!.Days);
        var said = (await home.EntryAsync(OtherOne)).Telemetry!.ToJson();
        Assert.True(said.ContainsKey("history_days") && said["history_days"] is null); // the document says that there is no limit
        home.Now += 29 * Day;
        Assert.Equal(2, (await home.ListAsync("lea")).Items.Count);
        home.Now += 2 * Day;
        Assert.Equal(Other, Assert.Single((await home.ListAsync("lea")).Items).Console);
        Assert.Null(await home.EndedAsync(Console)); // nobody stopped it
        await home.Records.SetSettingsAsync(All with { Days = 30, HistoryDays = 10 }); // the server's own goes down
        Assert.Empty(await home.KeptAsync());
    });

    /// <summary>L-5.10-64: from one document to the next, it would tell the days of its downloads.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task NoHistoryHoldsWhatSlowsAConsole(bool inFile) => RunAsync(inFile, All, async home =>
    {
        static JsonObject Slow(int downloads) => Historic(o => o["transfers"] = new JsonObject
        {
            ["first_week"] = "2026-W49",
            ["last_week"] = "2026-W52",
            ["groups"] = new JsonArray(new JsonObject
            {
                ["link"] = "wifi",
                ["bars"] = 1,
                ["downloads"] = downloads,
                ["rate"] = 9400000,
                ["slowed_by"] = new JsonObject { ["network"] = 2 },
            }),
        });

        await home.SentAsync("lea", One, Slow(3), 201);
        home.Now += Day;
        await home.SentAsync("lea", One, Slow(4), 200);
        var entry = await home.EntryAsync(One);
        Assert.Equal(["system", "apps", "play", "transfers"], entry.Sections);
        Assert.Equal(4, entry.Telemetry!.Transfers!.Groups[0].Downloads);
        var held = await home.HistoryAsync();
        Assert.DoesNotContain("9400000", held!.ToJson().ToJsonString(), StringComparison.Ordinal);
    });

    /// <summary>L-5.10-36</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task AHistoryIsCutToTheShorterOfBoth(bool inFile) => RunAsync(inFile, All with { HistoryDays = 100 }, async home =>
    {
        static void Is(TelemetryEntry entry, string since, long days) => Assert.Equal((since, days), (entry.History!.Since, entry.History.Days));
        static void Less(JsonObject o)
        {
            o.Remove("play");
            o["apps"] = new JsonArray();
        }

        await home.SentAsync("lea", One, Historic(), 201);
        home.Now += 20 * Day;
        await home.SentAsync("lea", One, Historic(Less), 200);
        Is(await home.EntryAsync(One), "2026-12-21", 100);
        await home.Records.SetSettingsAsync(All with { HistoryDays = 15 });
        var held = await home.HistoryAsync();
        Assert.Empty(held!.Play);
        Assert.Equal("2027-01-10", Assert.Single(held.Changes).Day);
        Is(await home.EntryAsync(One), "2026-12-26", 15);
        Is(await home.SentAsync("lea", One, Historic(o =>
        {
            Less(o);
            o["history_days"] = 5;
        }), 200), "2027-01-05", 5);
    });

    /// <summary>A number of days that goes back beyond the calendar is no first day, and nothing is cut. L-5.10-36</summary>
    [Theory]
    [InlineData(366_001)]
    [InlineData(9_007_199_254_740_991)]
    public Task AHistoryOfMoreDaysThanTheCalendarHas(long days) => RunAsync(false, All with { HistoryDays = null }, async home =>
    {
        await home.SentAsync("lea", One, Historic(o => o["history_days"] = days), 201);
        home.Now += Day;
        var entry = await home.SentAsync("lea", One, Historic(o => o["history_days"] = days), 200);
        Assert.Equal(("2026-12-21", days), (entry.History!.Since, entry.History.Days));
        Assert.Single((await home.HistoryAsync())!.Play);
    });

    /// <summary>Only what is in effect for that use. L-5.10-22, L-5.10-27</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ReadByUse(bool inFile) => RunAsync(inFile, All, async home =>
    {
        await home.SentAsync("lea", One, Uses("view", "downloads"), 201);
        await home.SentAsync("noa", OtherOne, Uses("statistics"), 201);
        foreach (var (use, expected) in new (string?, string[])[] { (null, ["noa", "lea"]), ("view", ["lea"]), ("downloads", ["lea"]), ("statistics", ["noa"]), ("history", []) })
        {
            Assert.Equal(expected, (await home.Records.EntriesAsync(use: use)).Select(e => e.Key.User));
        }

        Assert.Equal("switch-oled", (await home.Records.DocumentAsync(KeyOf(Console), "view"))!.System!.Model);
        Assert.Null(await home.Records.DocumentAsync(KeyOf(Console), "statistics"));
        Assert.Null(await home.Records.DocumentAsync(KeyOf(Other)));
        await Assert.ThrowsAsync<DocumentException>(() => home.Records.StopChoiceAsync(KeyOf(Console), "all"));
    });

    /// <summary>What a store that fails answers, and what still goes on: a device is revoked all the same.</summary>
    [Fact]
    public async Task AStoreThatFails()
    {
        using var folder = new TempFolder();
        var store = new SqliteTelemetry(folder.File("telemetry"));
        var home = await Household.CreateAsync(store, null);
        store.Dispose();
        foreach (var (method, path) in new[]
        {
            ("GET", "/telemetry"), ("GET", One), ("PUT", One), ("DELETE", "/telemetry"), ("DELETE", One), ("DELETE", One + "/view"), ("GET", "/account"),
        })
        {
            await home.RefusedAsync(500, "internal", "lea", method, path, method == "PUT" ? Doc() : null);
        }

        await Assert.ThrowsAnyAsync<Exception>(() => home.Records.SetSettingsAsync(All));
        await Assert.ThrowsAnyAsync<Exception>(() => home.Records.SweepAsync());
        await Assert.ThrowsAnyAsync<Exception>(() => home.Server.RevokeDeviceAsync("d_lea")); // what it sent is not erased, and that is said
        await home.RefusedAsync(401, "unauthorized", "lea", "GET", "/account");
    }

    // The client against the server.

    /// <summary>From the first question to the last erasure. L-5.10-12, L-5.10-24, L-5.10-32</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheClientFromTheFirstQuestionToTheLastErasure(bool inFile)
    {
        using var stores = new Stores(inFile);
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("lea", Everyday));
        var tokens = new MemoryTokens();
        await tokens.InsertAsync(
            TokenStore.Hash("et_lea"), new TokenRecord { Id = "d_1", Account = "lea", Device = "console", Scopes = Everyday, Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
        await using var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(accounts, tokens) { BearerOnly = true },
            Telemetry = stores.Telemetry,
            TelemetrySettings = All,
        });
        using var transport = new HttpTransport();
        var client = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
        client.SetToken("et_lea");

        var first = await client.PlanTelemetryAsync();
        var agreed = first.Answered(first.Ask!.Sections, first.Ask.Uses);
        var content = new TelemetryContent
        {
            System = new TelemetrySystem { Model = "switch-oled" },
            Apps = [],
            Play = new TelemetryPlay
            {
                FirstWeek = "2026-W51",
                LastWeek = "2026-W51",
                Titles = [new TelemetryPlayTitles { TitleId = Game, Weeks = new Dictionary<string, long> { ["2026-W51"] = 340 } }],
            },
            Transfers = Transfers.Section([], new DateOnly(2026, 12, 24)),
        };
        async Task<Telemetry> MadeAsync() => (await client.PlanTelemetryAsync(agreed)).Document(new ClientApp { Name = "ExampleShelf", Version = "2.7.0" }, content)!;

        var entry = await client.SendTelemetryAsync(Console, Shelf, await MadeAsync(), agreed);
        Assert.Equal(["system", "apps", "play", "transfers"], entry.Sections);
        Assert.NotNull(entry.History);
        await client.SendTelemetryAsync(Other, Shelf, await MadeAsync(), agreed, "ps5");
        var listed = new List<string>();
        await foreach (var one in client.AllTelemetryAsync())
        {
            listed.Add(one.Console + " " + one.Platform);
        }

        Assert.Equal([Other + " ps5", Console + " switch"], listed);
        var page = await client.TelemetryAsync(new AdminList { PageSize = 1 });
        Assert.Equal((1, 2), (page.Items.Count, page.Total));
        var kept = await client.TelemetryEntryAsync(Console, Shelf);
        Assert.Equal(new Played(340, true), TelemetryRules.MinutesPlayed(kept.Telemetry, Game, "2026-W51"));

        await client.StopTelemetryAsync(Console, Shelf, "play");
        agreed = agreed.Taking(await client.TelemetryEntryAsync(Console, Shelf));
        Assert.Equal(["system", "apps", "homebrew", "transfers"], agreed.Accepted.Sections);
        var made = await MadeAsync();
        Assert.Null(made.Play);
        Assert.Equal(["play"], made.Refused);
        await client.SendTelemetryAsync(Console, Shelf, made, agreed);
        await client.StopTelemetryAsync(Console, Shelf);
        async Task Fails(int status, Func<Task> call) => Assert.Equal(status, (await Assert.ThrowsAnyAsync<ProblemException>(call)).Status);
        await Fails(410, () => client.SendTelemetryAsync(Console, Shelf, made, agreed));
        await Fails(404, () => client.TelemetryEntryAsync(Console, Shelf));
        await Fails(404, () => client.StopTelemetryAsync(Console, Shelf, "view"));
        await client.StopAllTelemetryAsync();
        Assert.Empty((await client.TelemetryAsync()).Items);
    }
}
