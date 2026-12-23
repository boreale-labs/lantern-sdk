// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;
using static Lantern.Tests.ServerTelemetryTests;

namespace Lantern.Tests;

/// <summary>
/// The rankings of a server's games (SPEC.md § 5.10, § 6.5): the vectors, what an app asks and sends for them, how the server
/// counts, keeps and gives them, and the client that reads them.
/// </summary>
public sealed class RankingsTests
{
    private const long Day = 86400;

    private static readonly TelemetrySettings Ranking = new() { Uses = ["view", "rankings"], RankingsAccounts = 1 };
    private static readonly HandshakeTelemetry Offer = new() { Sections = ["system", "apps", "play"], Uses = ["view", "rankings"] };
    private static readonly ClientApp App = new() { Name = "ExampleShelf", Version = "2.7.0" };

    private static T[] Read<T>(JsonElement parent, string name, Func<JsonElement, T> read) =>
        parent.TryGetProperty(name, out var list) && list.ValueKind == JsonValueKind.Array ? [.. list.EnumerateArray().Select(read)] : [];

    private static string Word(JsonElement parent, string name) => parent.GetProperty(name).GetString()!;

    // The rule.

    // L-5.10-41, L-5.10-44, L-5.10-49, L-5.10-51, L-5.10-52
    [Fact]
    public void TheRankingsAreThoseOfTheVectors()
    {
        var vectors = Spec.Vectors("telemetry").GetProperty("rankings");
        var names = vectors.GetProperty("library").EnumerateArray().ToDictionary(g => new RankedGame(Word(g, "platform"), Word(g, "title_id")), g => Word(g, "name"));
        var day = DateOnly.ParseExact(Word(vectors, "calculated"), "yyyy-MM-dd");
        Assert.NotEmpty(vectors.GetProperty("cases").EnumerateArray());
        foreach (var c in vectors.GetProperty("cases").EnumerateArray())
        {
            var shared = Read(c, "entries", e => new RankedConsole(
                Word(e, "account"),
                Word(e, "platform"),
                Word(e, "console"),
                Word(e, "device_id"),
                Read(e, "uses", u => u.GetString()!),
                e.TryGetProperty("rankings_accounts", out var told) && told.ValueKind == JsonValueKind.Number ? told.GetInt64() : null)
            {
                Play = e.TryGetProperty("play", out var play) ? TelemetryPlay.FromJson(play) : null,
                Apps = Read(e, "apps", a => TelemetryApp.FromJson(a)),
            });
            var downloads = c.GetProperty("downloads").ValueKind == JsonValueKind.Null ? null : Read(c, "downloads", d => new RankedDownload(
                Word(d, "account"), Word(d, "device_id"), DateOnly.ParseExact(Word(d, "day"), "yyyy-MM-dd"), new RankedGame(Word(d, "platform"), Word(d, "title_id"))));
            var found = Rankings.Count(shared, c.GetProperty("accounts").GetInt64(), day, names, downloads);
            var expected = c.GetProperty("rankings").EnumerateObject().ToDictionary(k => k.Name, k => k.Value.EnumerateArray().Select(t => t.GetString()!).ToList());
            Assert.Equivalent(expected, found.Kinds.ToDictionary(k => k.Key, k => k.Value.Select(g => g.TitleId).ToList()), strict: true);
            foreach (var (kind, games) in expected)
            {
                Assert.Equal(games, found.Kinds[kind].Select(g => g.TitleId)); // in order
            }

            Assert.Equal((Word(vectors.GetProperty("period"), "first_week"), Word(vectors.GetProperty("period"), "last_week")), (found.FirstWeek, found.LastWeek));
            Assert.Equivalent(found, Rankings.Parse(found.ToJson().ToJsonString()), strict: true);
        }
    }

    [Fact]
    public void APeriodIsOfWeeksThatAreOver()
    {
        string[] weeks = ["2026-W48", "2026-W49", "2026-W50", "2026-W51"];
        Assert.Equal(weeks, Rankings.PeriodOf(new DateOnly(2026, 12, 27)));
        Assert.Equal(weeks, Rankings.PeriodOf(new DateOnly(2026, 12, 21)));
        Assert.Equal("2026-W46", Rankings.PeriodOf(new DateOnly(2027, 1, 4), 1)[0]);
        foreach (var bad in new[] { null, string.Empty, "[]", "{}", """{"period":[]}""", """{"calculated":"","period":["",""],"accounts":"1","kinds":{}}""", """{"calculated":"","period":["",""],"accounts":1,"kinds":{"rising":[["switch"]]}}""" })
        {
            Assert.Null(Rankings.Parse(bad));
        }
    }

    // What an app asks and sends.

    /// <summary>
    /// Asked again once; what they refused is not, and the number they agreed to holds again when the server comes back to it.
    /// L-5.10-10, L-5.10-47, L-5.10-50
    /// </summary>
    [Fact]
    public void ALowerNumberIsAnotherAgreement()
    {
        static TelemetryAgreement Again(TelemetryAgreement agreed)
        {
            var read = TelemetryAgreement.FromJson(JsonSerializer.SerializeToElement(agreed.ToJson()));
            Assert.Equivalent(agreed, read, strict: true);
            return read;
        }

        static void OnlyRankings(TelemetryChoice? ask, long accounts)
        {
            Assert.NotNull(ask);
            Assert.Empty(ask.Sections);
            Assert.Equal(["rankings"], ask.Uses);
            Assert.Equal(accounts, ask.RankingsAccounts);
        }

        var first = TelemetryRules.Plan(Offer, null, null, 5);
        Assert.Equal(5, first.Ask!.RankingsAccounts);
        var agreed = Again(first.Answered(["system", "apps"], ["view", "rankings"]));
        var lower = TelemetryRules.Plan(Offer, null, agreed, 3);
        OnlyRankings(lower.Ask, 3);
        Assert.Equal(["system", "apps"], lower.Send!.Sections);
        Assert.Equal(["view"], lower.Send.Uses);
        Assert.Null(lower.Send.RankingsAccounts);

        var refused = Again(lower.Answered([], []));
        Assert.Equal((agreed.Consent, 5), (refused.Consent, refused.Accepted.RankingsAccounts));
        Assert.Null(TelemetryRules.Plan(Offer, null, refused, 3).Ask);
        Assert.Null(TelemetryRules.Plan(Offer, null, refused, 4).Ask);
        var back = TelemetryRules.Plan(Offer, null, refused, 5).Send!;
        Assert.Equal(["view", "rankings"], back.Uses);
        Assert.Equal(5, back.RankingsAccounts);
        OnlyRankings(TelemetryRules.Plan(Offer, null, refused).Ask, 1); // absent, it is 1

        var accepted = Again(lower.Answered([], ["rankings"]));
        Assert.NotEqual(agreed.Consent, accepted.Consent);
        var then = TelemetryRules.Plan(Offer, null, accepted, 3);
        Assert.Null(then.Ask);
        Assert.Equal(3, then.Send!.RankingsAccounts);
        var stopped = Again(accepted.Without("rankings"));
        Assert.Null(stopped.Accepted.RankingsAccounts);
        Assert.Null(TelemetryRules.Plan(Offer, null, stopped, 1).Ask);
        var unknown = agreed with { Told = agreed.Told with { RankingsAccounts = null }, Accepted = agreed.Accepted with { RankingsAccounts = null } };
        OnlyRankings(TelemetryRules.Plan(Offer, null, unknown, 50).Ask, 50);
    }

    // L-5.10-45, L-5.10-48
    [Fact]
    public void OnlyWhatTheRankingsReadLeavesForThemAlone()
    {
        var first = TelemetryRules.Plan(Offer, null, null, 5);
        TelemetryPlan After(params string[] uses) => TelemetryRules.Plan(Offer, null, first.Answered(["system", "apps"], uses), 5);
        var alone = After("rankings");
        var made = alone.Document(App, new TelemetryContent { System = new TelemetrySystem { Model = "switch-oled" }, Apps = [] })!;
        Assert.Null(made.System);
        Assert.Empty(made.Apps!);
        Assert.Equal(["rankings"], made.Uses);
        Assert.Equal(5, made.RankingsAccounts);
        Assert.Empty(Schemas.Validate("telemetry", JsonSerializer.SerializeToElement(made.ToJson())));
        alone.Check(made);

        static Telemetry Changed(Telemetry document, Action<JsonObject> change)
        {
            var o = document.ToJson();
            change(o);
            return Telemetry.FromJson(JsonSerializer.SerializeToElement(o));
        }

        static void WithSystem(JsonObject o) => o["system"] = new JsonObject { ["model"] = "switch-oled" };
        var both = After("view", "rankings");
        foreach (var (plan, beyond) in new[]
        {
            (alone, Changed(made, WithSystem)),
            (alone, Changed(made, o => o["rankings_accounts"] = 1)),
            (both, Changed(made, o =>
            {
                WithSystem(o);
                o["consent"] = both.Agreed.Consent; // of both, but for the rankings alone
            })),
        })
        {
            Assert.Contains("not what its user agreed to", Assert.Throws<DocumentException>(() => plan.Check(beyond)).Message, StringComparison.Ordinal);
        }
    }

    // The server.

    /// <summary>The library's Switch games, each by its newest base, in the order of their names.</summary>
    private static async Task<List<App>> GamesAsync(LanternLibrary library)
    {
        var names = (await library.TitlesAsync([])).Where(t => t.Platform == "switch").ToDictionary(t => t.TitleId, t => t.Name);
        return
        [
            .. (await library.AppsAsync()).Where(a => a is { Platform: "switch", Type: "base" })
                .GroupBy(a => a.TitleId)
                .Select(g => g.MaxBy(a => a.VersionCode)!)
                .OrderBy(a => HomebrewRules.CaselessKey(names.GetValueOrDefault(a.TitleId) ?? a.Name ?? string.Empty), StringComparer.Ordinal),
        ];
    }

    /// <summary>A document for the rankings, of a console that played and has these games.</summary>
    private static JsonObject Ranked(IEnumerable<string> games, Action<JsonObject>? change = null)
    {
        var ids = games.ToList();
        var doc = new JsonObject
        {
            ["schema"] = 1,
            ["consent"] = First,
            ["uses"] = new JsonArray("rankings"),
            ["rankings_accounts"] = 1,
            ["refused"] = new JsonArray(),
            ["app"] = new JsonObject { ["name"] = "ExampleShelf", ["version"] = "2.7.0" },
            ["apps"] = new JsonArray([.. ids.Select(id => new JsonObject { ["title_id"] = id, ["app_id"] = id, ["type"] = "base", ["version_code"] = 0 })]),
            ["play"] = new JsonObject
            {
                ["first_week"] = "2026-W43",
                ["last_week"] = "2026-W52",
                ["partial"] = new JsonArray("2026-W43", "2026-W52"),
                ["titles"] = new JsonArray([.. ids.Select(id => new JsonObject { ["title_id"] = id, ["weeks"] = new JsonObject { ["2026-W51"] = 60 } })]),
            },
        };
        change?.Invoke(doc);
        return doc;
    }

    private static Action<JsonObject> Again(string consent = Second) => o => o["consent"] = consent;

    /// <summary>A household whose server ranks, over telemetry in memory or in a file, and its games.</summary>
    private static async Task RunAsync(bool inFile, TelemetrySettings settings, Func<Household, List<App>, List<string>, Task> test)
    {
        using var stores = new Stores(inFile);
        var library = DemoLibrary.Create();
        var games = await GamesAsync(library);
        Assert.True(games.Count >= 3);
        await test(await Household.CreateAsync(stores.Telemetry, settings, library, isPublic: true), games, [.. games.Select(g => g.TitleId)]);
    }

    private static async Task<IReadOnlyList<Section>> SectionsAsync(Household home, string? device, string query = "")
    {
        var answer = await home.AskAsync(device, "GET", "/sections" + query);
        Assert.True(answer.Status == 200, answer.Text);
        Assert.Empty(Schemas.Validate("sections", answer.Element));
        return Sections.FromJson(answer.Element).SectionsValue;
    }

    /// <summary>The rankings a caller gets, by kind.</summary>
    private static async Task<Dictionary<string, Section>> GivenAsync(Household home, string? device = "lea", string query = "") =>
        (await SectionsAsync(home, device, query)).Where(s => s.Kind is not null).ToDictionary(s => s.Kind!);

    /// <summary>From 1, any number; and nothing said of it without the use. L-5.10-46</summary>
    [Fact]
    public async Task TheNumberOfAccountsIsAnnouncedAndItsOwnersChoice()
    {
        var home = await Household.CreateAsync(new MemoryTelemetry(), new TelemetrySettings { Uses = ["rankings"] });
        Assert.Equal(5, (await home.HelloAsync("lea")).Limits!.RankingsAccounts);
        foreach (var number in new[] { 1, 3, 10, 7, 250 })
        {
            await home.Records.SetSettingsAsync(home.Records.Settings with { RankingsAccounts = number });
            Assert.Equal(number, (await home.HelloAsync("lea")).Limits!.RankingsAccounts);
        }

        await home.Records.SetSettingsAsync(new TelemetrySettings { Uses = ["view"], RankingsAccounts = 3 });
        Assert.Null((await home.HelloAsync("lea")).Limits!.RankingsAccounts);
        var titles = new Dictionary<string, ServerText> { ["most-hated"] = "Most hated" };
        Assert.Equal("ranking_titles", Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), Served.Options() with { RankingTitles = titles })).Where);
    }

    /// <summary>Beside the library's own shelves, which everyone still sees. L-5.10-52, L-5.10-53, L-5.10-55, L-6.5-3</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheyAreGivenToTheAccountsInOrder(bool inFile) => RunAsync(inFile, Ranking, async (home, games, ids) =>
    {
        await home.SentAsync("lea", One, Ranked(ids[..3]), 201);
        await home.SentAsync("noa", One, Ranked([ids[2]]), 201);
        var found = await GivenAsync(home);
        Assert.Equal(["most-played", "rising", "most-installed"], found.Keys);
        foreach (var (kind, title) in new[] { ("most-played", "Most played"), ("rising", "Rising"), ("most-installed", "Most installed") })
        {
            var expected = new JsonObject
            {
                ["id"] = "ranking-" + kind,
                ["title"] = title,
                ["kind"] = kind,
                ["calculated"] = "2026-12-21",
                ["apps"] = new JsonArray(games[2].Id, games[0].Id, games[1].Id),
            };
            if (kind != "most-installed")
            {
                expected["period"] = new JsonObject { ["first_week"] = "2026-W48", ["last_week"] = "2026-W51" };
            }

            Assert.True(JsonNode.DeepEquals(expected, found[kind].ToJson()), found[kind].ToJson().ToJsonString());
        }

        Assert.Equal(3, (await GivenAsync(home, "deck")).Count); // whoever may read the library, telemetry or not
        Assert.Empty(await GivenAsync(home, null));
        Assert.NotEmpty(await SectionsAsync(home, null));
        Assert.Empty(await GivenAsync(home, query: "?platform=ps5"));
    });

    /// <summary>Where the library has no shelf of its own, the family is at 0 without a token, even on a public server. L-5.10-55</summary>
    [Fact]
    public async Task WithoutATokenThereIsNoRanking()
    {
        var home = await Household.CreateAsync(
            new MemoryTelemetry(), new TelemetrySettings { Uses = ["rankings"] }, new MemoryLibrary(DemoLibrary.Base, families: ["titles"]), isPublic: true);
        Assert.Equal(0, (await home.HelloAsync(null)).Features["sections"]);
        Assert.Equal(1, (await home.HelloAsync(null)).Features["library"]);
        await home.RefusedAsync(401, "unauthorized", null, "GET", "/sections");
        Assert.Equal(1, (await home.HelloAsync("lea")).Features["sections"]);
        Assert.Empty(await SectionsAsync(home, "lea"));
        await home.Records.SetSettingsAsync(new TelemetrySettings { Uses = ["view"] });
        Assert.Equal(0, (await home.HelloAsync("lea")).Features["sections"]);
        await home.RefusedAsync(404, "not_found", "lea", "GET", "/sections");
    }

    [Fact]
    public Task WhatACallerMayNotSeeIsNotAmongTheThree() => RunAsync(false, Ranking, async (home, _, ids) =>
    {
        var rated = (await DemoLibrary.Create().TitlesAsync([])).First(t => t.Platform == "switch" && t.Ratings is { Count: > 0 }).TitleId;
        await home.SentAsync("lea", One, Ranked([rated, .. ids.Where(id => id != rated).Take(2)]), 201);
        Assert.Equal(3, (await GivenAsync(home))["most-played"].Apps.Count);
        await home.PairAsync("lea", "child", ["library"], new RatingCap { Age = 0 });
        Assert.Empty(await GivenAsync(home, "child"));
    });

    /// <summary>What one person changes shows the week after; a server that starts again counts no more. L-5.10-54, L-5.10-51</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheyAreCountedOnceAWeek(bool inFile) => RunAsync(inFile, Ranking, async (home, _, ids) =>
    {
        await home.SentAsync("lea", One, Ranked(ids[..3]), 201);
        var first = (await GivenAsync(home))["most-played"].Apps;
        await home.SentAsync("noa", One, Ranked([ids[2]]), 201);
        home.Now += 6 * Day;
        Assert.Equal(first, (await GivenAsync(home))["most-played"].Apps);
        var restarted = await Household.CreateAsync(home.Store, Ranking);
        restarted.Now = home.Now;
        Assert.Equal("2026-12-21", (await restarted.Server.RankingsAsync())!.Calculated);
        home.Now += Day;
        var after = (await GivenAsync(home))["most-played"];
        Assert.Equal(("2026-12-28", "2026-W49", "2026-W52"), (after.Calculated, after.Period!.FirstWeek, after.Period.LastWeek));
        Assert.Equal([first[2], first[0], first[1]], after.Apps);
    });

    /// <summary>Who was told more is not counted until they agree again. L-5.10-52, L-5.10-54, L-5.10-49</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task AHigherNumberCountsAgainAndALowerOneWaits(bool inFile) => RunAsync(inFile, Ranking with { RankingsAccounts = 2 }, async (home, _, ids) =>
    {
        ids = ids[..3];
        foreach (var who in new[] { "lea", "noa" })
        {
            await home.SentAsync(who, One, Ranked(ids, o => (o["uses"], o["rankings_accounts"]) = (new JsonArray("view", "rankings"), 2)), 201);
        }

        Assert.Equal(3, (await GivenAsync(home)).Count);
        await home.Records.SetSettingsAsync(Ranking with { RankingsAccounts = 3 });
        Assert.Empty(await GivenAsync(home)); // at once
        await home.Records.SetSettingsAsync(Ranking);
        Assert.Empty(await GivenAsync(home)); // not before the next week
        var entry = await home.EntryAsync(One);
        Assert.Equal(["view"], entry.Uses);
        Assert.Null(entry.Telemetry!.RankingsAccounts);

        // For the rankings alone, nothing is left of it
        await home.RefusedAsync(403, "forbidden", "lea", "PUT", One, Ranked(ids, o => (o["consent"], o["rankings_accounts"]) = (Second, 2)));
        await home.SentAsync("lea", One, Ranked(ids, Again()), 200);
        home.Now += 7 * Day;
        Assert.Equal(["most-played", "most-installed"], (await GivenAsync(home)).Keys); // a week told in part says nothing of a rise
    });

    /// <summary>L-5.10-44, L-5.10-22</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ForTheRankingsAloneNothingElseIsKept(bool inFile) => RunAsync(inFile, Ranking with { Uses = ["view", "rankings", "history"] }, async (home, _, ids) =>
    {
        const string Marker = "switch-oled";
        var key = new TelemetryKey("lea", ServerTelemetryTests.Console, ServerTelemetryTests.Shelf);
        JsonObject With(string consent, params string[] uses) => Ranked([ids[0]], o =>
        {
            (o["consent"], o["uses"]) = (consent, new JsonArray([.. uses.Select(u => (JsonNode?)u)]));
            (o["system"], o["homebrew"]) = (new JsonObject { ["model"] = Marker }, new JsonArray());
            if (uses.Contains("history"))
            {
                o["history_days"] = 30;
            }
        });

        var entry = await home.SentAsync("lea", One, With(First, "rankings"), 201);
        Assert.Equal(["rankings"], entry.Uses);
        Assert.Equal(["apps", "play"], entry.Sections);
        Assert.Equal(1, (await home.EntryAsync(One)).Telemetry!.RankingsAccounts);

        await home.SentAsync("lea", One, With(First, "view", "rankings", "history"), 200);
        var seen = (await home.Records.DocumentAsync(key, "rankings"))!;
        Assert.Equal((null, null), (seen.System, seen.Homebrew));
        Assert.NotNull(seen.Play);
        Assert.NotNull((await home.Records.DocumentAsync(key, "view"))!.System);
        Assert.Null(await home.HistoryAsync("rankings"));
        Assert.NotNull(await home.HistoryAsync("view"));

        // Each way for the other use to end takes what it alone read
        await home.EraseAsync("lea", One + "/view");
        Assert.DoesNotContain(Marker, await home.EverythingAsync(), StringComparison.Ordinal);
        Assert.Equal(["apps", "play"], (await home.EntryAsync(One)).Sections);
        await home.SentAsync("lea", One, With(Second, "view", "rankings", "history"), 200);
        Assert.Contains(Marker, await home.EverythingAsync(), StringComparison.Ordinal);
        await home.SentAsync("lea", One, With(Second, "rankings", "history"), 200);
        Assert.DoesNotContain(Marker, await home.EverythingAsync(), StringComparison.Ordinal);
        await home.SentAsync("lea", One, With(Second, "view", "rankings", "history"), 200);
        await home.Records.SetSettingsAsync(Ranking with { Uses = ["rankings", "history"] });
        Assert.DoesNotContain(Marker, await home.EverythingAsync(), StringComparison.Ordinal);
    });

    /// <summary>A person leaves the next count, and the lists go at once with the use. L-5.10-28, L-5.10-56</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task Stopping(bool inFile) => RunAsync(inFile, Ranking, async (home, _, ids) =>
    {
        ids = ids[..3];
        await home.SentAsync("lea", One, Ranked(ids), 201);
        Assert.Equal(3, (await GivenAsync(home)).Count);
        await home.EraseAsync("lea", One + "/rankings");
        Assert.Empty((await home.ListAsync("lea")).Items);
        Assert.Equal(3, (await GivenAsync(home)).Count); // the lists already made name nobody
        home.Now += 7 * Day;
        Assert.Empty(await GivenAsync(home));
        await home.SentAsync("lea", One, Ranked(ids, Again()), 201);
        home.Now += 7 * Day;
        Assert.Equal(2, (await GivenAsync(home)).Count);
        await home.Records.SetSettingsAsync(new TelemetrySettings { Uses = ["view"] });
        Assert.Null(await home.Store.RankingsAsync());
        Assert.Null(await home.Server.RankingsAsync());
        Assert.Empty(await GivenAsync(home));
        await home.Records.SetSettingsAsync(Ranking);
        Assert.Empty(await GivenAsync(home));
    });

    [Fact]
    public Task WhatItsOwnerLeavesOut() => RunAsync(false, Ranking, async (home, _, ids) =>
    {
        ids = [.. ids.Take(4)];
        await home.SentAsync("lea", One, Ranked(ids), 201);
        Assert.Equal(ids.Count, (await GivenAsync(home))["rising"].Apps.Count);
        await home.Records.SetSettingsAsync(Ranking with { Rankings = ["most-installed", "most-played"] });
        Assert.Equal(["most-played", "most-installed"], (await GivenAsync(home)).Keys);
        await home.Records.SetSettingsAsync(Ranking with { Sections = ["play"] });
        Assert.Equal(["most-played", "rising"], (await GivenAsync(home)).Keys);
        await home.Records.SetSettingsAsync(Ranking with { Unranked = [.. ids.SkipLast(2).Select(id => new RankedGame("switch", id))] });
        Assert.Empty(await GivenAsync(home));
    });

    /// <summary>The activity as a store, which says whose was read.</summary>
    private sealed class Watched(IActivityStore store) : IActivityStore
    {
        public List<string> Asked { get; } = [];

        public ValueTask<bool> AddAsync(StoredActivity item, long since, CancellationToken cancellationToken = default) => store.AddAsync(item, since, cancellationToken);

        public ValueTask<IReadOnlyList<StoredActivity>> ActivityAsync(string user, long since, CancellationToken cancellationToken = default)
        {
            Asked.Add(user);
            return store.ActivityAsync(user, since, cancellationToken);
        }

        public ValueTask PurgeAsync(long before, CancellationToken cancellationToken = default) => store.PurgeAsync(before, cancellationToken);

        public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default) => store.ForgetAsync(user, cancellationToken);
    }

    /// <summary>And none when the activity does not go back to the first day of the period. L-5.10-41</summary>
    [Theory]
    [InlineData(30, true)]
    [InlineData(27, false)]
    [InlineData(0, false)]
    public async Task TheMostDownloadedAreThoseOfWhoAgreedToIt(int days, bool given)
    {
        var library = DemoLibrary.Create();
        var games = (await GamesAsync(library))[..3];
        var activity = new Watched(new MemoryActivity());
        var store = new MemoryTelemetry();
        var settings = new TelemetrySettings { Uses = ["rankings", "downloads"], RankingsAccounts = 1 };
        var titles = new Dictionary<string, ServerText> { ["most-downloaded"] = new([new("en", "Most downloaded"), new("fr", "Les plus téléchargés")]) };
        Task<Household> Open(int kept) => Household.CreateAsync(store, settings, library, change: o => o with { Activity = activity, ActivityDays = kept, RankingTitles = titles });
        var home = await Open(days);
        foreach (var (user, uses) in new[] { ("lea", settings.Uses), ("noa", ["rankings"]) })
        {
            foreach (var (n, game) in games.Index())
            {
                await activity.AddAsync(
                    new StoredActivity($"a_{user}{n}", user, "download", home.Now - (3 * Day), user, "d_" + user) { Platform = "switch", TitleId = game.TitleId }, 0);
            }

            await home.SentAsync(user, One, Ranked([], o => o["uses"] = new JsonArray([.. uses.Select(u => (JsonNode?)u)])), 201);
        }

        activity.Asked.Clear();
        var found = (await home.Server.RankingsAsync())!;
        Assert.Equal(given, found.Kinds.ContainsKey("most-downloaded"));
        if (!given)
        {
            Assert.Empty(activity.Asked);
            return;
        }

        Assert.Equal(games.Select(g => new RankedGame("switch", g.TitleId)), found.Kinds["most-downloaded"]);
        Assert.Equal(["lea"], activity.Asked); // the activity of the others is not even read
        Assert.Equal("Most downloaded", (await GivenAsync(home))["most-downloaded"].Title);
        Assert.False((await (await Open(0)).Server.RankingsAsync())!.Kinds.ContainsKey("most-downloaded")); // turned off, it is given no more
    }

    /// <summary>A demo library with shelves that it says are of some kind.</summary>
    private sealed class Shelves(LanternLibrary library, IReadOnlyList<Section> sections) : LanternLibrary
    {
        public override Task<IReadOnlyList<App>> AppsAsync(CancellationToken cancellationToken = default) => library.AppsAsync(cancellationToken);

        public override Task<LibraryFile> FileAsync(string id, CancellationToken cancellationToken = default) => library.FileAsync(id, cancellationToken);

        public override bool Offers(string family) => family == "sections";

        public override Task<IReadOnlyList<Section>> SectionsAsync(IReadOnlyList<string> languages, CancellationToken cancellationToken = default) => Task.FromResult(sections);
    }

    /// <summary>A ranking comes from who agreed; another kind is given as it is. L-5.10-57, L-6.5-2</summary>
    [Fact]
    public async Task ALibrarysOwnShelfIsNoRanking()
    {
        var library = DemoLibrary.Create();
        string[] apps = [.. (await GamesAsync(library)).Take(3).Select(g => g.Id)];
        var shelf = new Section { Id = "mine", Title = "Mine", Apps = apps, Kind = "a-kind-to-come", Calculated = "2026-12-21" };
        var feigned = new Section { Id = "false", Title = "Most played", Apps = apps, Kind = "most-played", Calculated = "2026-12-21" };
        foreach (var settings in new[] { Ranking, Ranking with { Uses = [] } })
        {
            var home = await Household.CreateAsync(new MemoryTelemetry(), settings, new Shelves(library, [shelf, feigned]), isPublic: true);
            foreach (var who in new[] { "lea", null })
            {
                Assert.True(JsonNode.DeepEquals(shelf.ToJson(), Assert.Single(await SectionsAsync(home, who)).ToJson()));
            }
        }
    }

    // The client.

    /// <summary>On the specification's example, whose order is kept. L-6.5-1, L-6.5-2</summary>
    [Fact]
    public void AClientTellsARankingFromAShelf()
    {
        var example = LanternJson.Load(Encoding.UTF8.GetBytes(Spec.ExampleText("sections")));
        var found = Sections.FromJson(example);
        Assert.Equal(
            example.GetProperty("sections").EnumerateArray().Select(s =>
                (Word(s, "title"), s.TryGetProperty("kind", out var kind) && TelemetryRules.Rankings.Contains(kind.GetString()!) ? kind.GetString() : null)),
            found.SectionsValue.Select(s => (s.Title, TelemetryRules.RankingOf(s))));
        Assert.Contains("most-played", found.SectionsValue.Select(TelemetryRules.RankingOf));
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(example.GetRawText()), found.ToJson()));
        Assert.Null(TelemetryRules.RankingOf(new Section { Id = "x", Title = "Later", Apps = [], Kind = "a-kind-to-come" }));
    }

    [Fact]
    public async Task FromTheAgreementToTheList()
    {
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("lea", ["library", "account"]));
        var tokens = new MemoryTokens();
        await tokens.InsertAsync(TokenStore.Hash("et_lea"), new TokenRecord { Id = "d_1", Account = "lea", Device = "console", Scopes = ["library", "account"], Created = 0 });
        await using var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(accounts, tokens) { BearerOnly = true },
            Telemetry = new MemoryTelemetry(),
            TelemetrySettings = Ranking with { Uses = ["rankings"] },
            Clock = () => new DateTimeOffset(2026, 12, 21, 9, 30, 0, TimeSpan.Zero).ToUnixTimeSeconds(),
        });
        using var transport = new HttpTransport();
        var client = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
        client.SetToken("et_lea");
        var games = (await GamesAsync(served.Library))[..3];
        var first = await client.PlanTelemetryAsync();
        Assert.Equal(["rankings"], first.Ask!.Uses);
        Assert.Equal(1, first.Ask.RankingsAccounts);
        var agreed = first.Answered(first.Ask.Sections, first.Ask.Uses);
        var play = TelemetryPlay.FromJson(JsonSerializer.SerializeToElement(Ranked(games.Select(g => g.TitleId))["play"]));
        var made = (await client.PlanTelemetryAsync(agreed)).Document(App, new TelemetryContent { System = new TelemetrySystem { Model = "switch-oled" }, Play = play })!;
        Assert.Equal(["play"], (await client.SendTelemetryAsync(ServerTelemetryTests.Console, ServerTelemetryTests.Shelf, made, agreed)).Sections);
        var found = (await client.SectionsAsync()).SectionsValue.Single(s => TelemetryRules.RankingOf(s) == "most-played");
        Assert.Equal(games.Select(g => g.Id), found.Apps);
        Assert.Equal(("2026-W48", "2026-W51"), (found.Period!.FirstWeek, found.Period.LastWeek));
    }
}
