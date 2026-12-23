// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>Telemetry (SPEC.md § 5.10): the rules, and what the client does not let leave. The client against a server is in <see cref="ServerTelemetryTests"/>.</summary>
public sealed class TelemetryTests
{
    private const string Console = "k7Xc2Rj9TqLw4VbZs81NfA", App = "org.example.exampleshelf";
    private const string First = "Zk3vQ0s1T9bXhR7mWc2LpA", Second = "b8NwYf6JrD1uEo5SaHi7Mg";

    private static readonly HandshakeTelemetry Offer = new() { Sections = ["system", "apps", "play"], Uses = ["view", "statistics", "history"] };
    private static readonly ClientApp Shown = new() { Name = "ExampleShelf", Version = "2.7.0" };
    private static readonly TelemetrySystem Oled = new() { Model = "switch-oled", Version = "23.0.1" };

    private static JsonElement Json(string text) => LanternJson.Load(Encoding.UTF8.GetBytes(text));

    private static JsonNode? Node(JsonElement value) => JsonNode.Parse(value.GetRawText());

    private static void Same(JsonNode? expected, JsonNode? got) => Assert.True(JsonNode.DeepEquals(expected, got), $"{got?.ToJsonString()}\nnot\n{expected?.ToJsonString()}");

    /// <summary>A choice as the vectors write it.</summary>
    private static void Is(JsonNode? expected, TelemetryChoice? got, string what)
    {
        var made = got is null ? null : new JsonObject
        {
            ["sections"] = new JsonArray([.. got.Sections.Select(s => (JsonNode?)s)]),
            ["uses"] = new JsonArray([.. got.Uses.Select(u => (JsonNode?)u)]),
        };
        if (got?.Uses.Contains("history") == true)
        {
            made!["history_days"] = got.HistoryDays;
        }

        if (got?.Uses.Contains("rankings") == true)
        {
            made!["rankings_accounts"] = got.RankingsAccounts;
        }

        Assert.True(JsonNode.DeepEquals(expected, made), $"{what}: {made?.ToJsonString()}, not {expected?.ToJsonString()}");
    }

    private static void Is(TelemetryChoice? got, string[] sections, string[] uses, long? days = 0)
    {
        Assert.NotNull(got);
        Assert.Equal(sections, got.Sections);
        Assert.Equal(uses, got.Uses);
        Assert.Equal(days, got.HistoryDays);
    }

    // The vectors.

    // L-5.10-17
    [Fact]
    public void MinutesAreThoseOfTheVectors()
    {
        var vectors = Spec.Vectors("telemetry");
        Assert.NotEmpty(vectors.GetProperty("minutes").EnumerateArray());
        foreach (var c in vectors.GetProperty("minutes").EnumerateArray())
        {
            var document = Telemetry.FromJson(vectors.GetProperty("sent").GetProperty(c.GetProperty("document").GetString()!));
            var minutes = c.GetProperty("minutes");
            Played? expected = minutes.ValueKind == JsonValueKind.Null ? null : new Played(minutes.GetInt64(), c.GetProperty("whole").GetBoolean());
            Assert.Equal(expected, TelemetryRules.MinutesPlayed(document, c.GetProperty("title_id").GetString()!, c.GetProperty("week").GetString()!));
        }

        Assert.Null(TelemetryRules.MinutesPlayed(null, "0100ABCD00010000", "2026-W52"));
    }

    // L-5.10-4, L-5.10-6, L-5.10-10, L-5.10-45, L-5.10-47, L-5.10-50
    [Fact]
    public void PlansAreThoseOfTheVectors()
    {
        var cases = Spec.Vectors("telemetry").GetProperty("plans").EnumerateArray().ToList();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var name = c.GetProperty("name").GetString()!;
            TelemetryAgreement? agreed = null;
            if (c.TryGetProperty("agreed", out var kept) && kept.ValueKind == JsonValueKind.Object)
            {
                var o = Node(kept)!.AsObject();
                o["consent"] = First;
                agreed = TelemetryAgreement.FromJson(JsonSerializer.SerializeToElement(o));
            }

            var offer = c.TryGetProperty("telemetry", out var t) && t.ValueKind == JsonValueKind.Object ? HandshakeTelemetry.FromJson(t) : null;
            long? days = c.TryGetProperty("history_days", out var d) && d.ValueKind == JsonValueKind.Number ? d.GetInt64() : null;
            long? accounts = c.TryGetProperty("rankings_accounts", out var n) && n.ValueKind == JsonValueKind.Number ? n.GetInt64() : null;
            var plan = TelemetryRules.Plan(offer, days, agreed, accounts);
            Is(c.TryGetProperty("ask", out var ask) ? Node(ask) : null, plan.Ask, name + ", ask");
            Is(c.TryGetProperty("send", out var send) ? Node(send) : null, plan.Send, name + ", send");
        }
    }

    // L-5.10-15, L-5.10-20, L-5.10-21, L-5.10-48
    [Fact]
    public void DocumentsAreReadAsTheVectorsSay()
    {
        var cases = Spec.Vectors("telemetry").GetProperty("documents").EnumerateArray().ToList();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var document = Json(c.GetProperty("document").GetRawText());
            if (!c.TryGetProperty("kept", out var kept))
            {
                Assert.Equal((400, "bad_request"), (c.GetProperty("status").GetInt32(), c.GetProperty("code").GetString()));
                var refused = Record.Exception(() => TelemetryRules.Read(document));
                Assert.True(refused is DocumentException, c.GetProperty("name").GetString());
                continue;
            }

            var got = TelemetryRules.Read(document);
            got["schema"] = 1;
            Same(Node(kept), got);
        }
    }

    /// <summary>One none of whose uses is left is read like another; a document that is sent needs a use. L-5.10-43</summary>
    [Fact]
    public void EntriesAreReadAsTheVectorsSay()
    {
        var cases = Spec.Vectors("telemetry").GetProperty("entries").EnumerateArray().ToList();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var entry = c.GetProperty("entry");
            var read = TelemetryEntry.FromJson(entry);
            Assert.Equal(read.Uses, read.Telemetry!.Uses);
            Same(Node(entry), read.ToJson());
            Assert.Empty(Schemas.Validate("telemetry-entry", entry));
            var sent = Record.Exception(() => TelemetryRules.Read(entry.GetProperty("telemetry")));
            Assert.Equal(read.Uses.Count > 0, sent is null);
        }
    }

    // What the vectors do not reach of a document: each is refused, and the refusal does not say what the field held.
    [Theory]
    [InlineData("\"refused\":\"play\"")]
    [InlineData("\"refused\":[\"Mira\"]")]
    [InlineData("\"system\":[]")]
    [InlineData("\"system\":{\"model\":\"Mira!\"}")]
    [InlineData("\"system\":{\"version\":\"Mira\\u0007\"}")]
    [InlineData("\"system\":{\"version\":\" \"}")]
    [InlineData("\"system\":{\"custom\":{}}")]
    [InlineData("\"system\":{\"custom\":{\"name\":\"mira!\"}}")]
    [InlineData("\"system\":{\"modules\":[{\"id\":\"org.example.mira\"}]}")]
    [InlineData("\"system\":{\"modules\":[1]}")]
    [InlineData("\"apps\":{}")]
    [InlineData("\"apps\":null")]
    [InlineData("\"apps\":[{\"title_id\":\"1\",\"app_id\":\"1\",\"type\":\"base\",\"version_code\":1.0}]")]
    [InlineData("\"apps\":[{\"title_id\":\"1\",\"app_id\":\"1\",\"type\":\"base\",\"version_code\":-1}]")]
    [InlineData("\"homebrew\":[{\"version\":\"1\"}]")]
    [InlineData("\"homebrew\":[{\"name\":\"Mira\",\"source\":\"mira\"}]")]
    [InlineData("\"play\":{\"first_week\":\"2026-W52\",\"last_week\":\"2026-W51\",\"titles\":[]}")]
    [InlineData("\"play\":{\"first_week\":\"2026-W51\",\"last_week\":\"2026-W52\",\"titles\":[],\"partial\":[\"2026-W52\",\"2026-W52\"]}")]
    [InlineData("\"play\":{\"first_week\":\"2026-W51\",\"last_week\":\"2026-W52\",\"titles\":[],\"partial\":[\"2026-W53\"]}")]
    [InlineData("\"play\":{\"first_week\":\"2026-W51\",\"last_week\":\"2026-W52\",\"titles\":[{\"title_id\":\"1\",\"weeks\":{\"2026-W52\":1.5}}]}")]
    public void DocumentsRefused(string part)
    {
        const string Good = "{\"consent\":\"" + First + "\",\"uses\":[\"view\"],\"app\":{\"name\":\"ExampleShelf\",\"version\":\"2.7.0\"}";
        TelemetryRules.Read(Json(Good + "}"));
        var refused = Assert.Throws<DocumentException>(() => TelemetryRules.Read(Json(Good + "," + part + "}")));
        Assert.DoesNotContain("mira", refused.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void WhatIsNoDocumentIsRefused()
    {
        foreach (var whole in new[] { "null", "[]", "{}", "{\"consent\":\"short\"}" })
        {
            Assert.Throws<DocumentException>(() => TelemetryRules.Read(Json(whole)));
        }
    }

    // The last weeks of the calendar, whose neighbours are beyond it.
    [Fact]
    public void WeeksAtTheEndOfTheCalendar()
    {
        var read = TelemetryRules.Read(Json(
            "{\"consent\":\"" + First + "\",\"uses\":[\"view\"],\"app\":{\"name\":\"A\",\"version\":\"1\"},\"play\":{\"first_week\":\"9999-W52\",\"last_week\":\"9999-W52\",\"titles\":[]}}"));
        Assert.Equal("9999-W52", (string?)read["play"]!["last_week"]);
        Assert.Null(TelemetryRules.WeekStart("0000-W01"));
        Assert.Equal(new DateOnly(1, 1, 1), TelemetryRules.WeekStart("0001-W01"));
    }

    // The agreement.

    // What was refused is not asked again, and a new consent is drawn only for a yes: L-5.10-9, L-5.10-10, L-5.10-14
    [Fact]
    public void AnAgreementFromTheFirstQuestionToTheLast()
    {
        var first = TelemetryRules.Plan(Offer, 30);
        Assert.Null(first.Send);
        var none = first.Answered([], []);
        var after = TelemetryRules.Plan(Offer, 30, none);
        Assert.Null(none.Consent);
        Assert.Null(after.Ask);
        Assert.Null(after.Send);

        var some = first.Answered(["system"], ["view", "history"]);
        Assert.Matches(TelemetryRules.ConsentPattern(), some.Consent!);
        var then = TelemetryRules.Plan(Offer, 30, some);
        Assert.Null(then.Ask);
        Assert.Equal(["apps", "play"], then.Refused);
        Is(then.Send, ["system"], ["view", "history"], 30);

        var more = TelemetryRules.Plan(Offer, null, some); // the history is now kept without a limit
        Is(more.Ask, [], ["history"], null);
        Is(more.Send, ["system"], ["view", "history"], 30); // until they answer, as it was
        var refused = more.Answered([], []);
        Assert.Equal((some.Consent, 30), (refused.Consent, refused.Accepted.HistoryDays));
        Assert.Null(TelemetryRules.Plan(Offer, null, refused).Ask);
        var accepted = more.Answered([], ["history"]);
        Assert.NotNull(accepted.Consent);
        Assert.NotEqual(some.Consent, accepted.Consent);
        Is(TelemetryRules.Plan(Offer, null, accepted).Send, ["system"], ["view", "history"], null);
        Assert.Throws<DocumentException>(() => then.Answered([], ["view"])); // there was nothing to ask
        Assert.Throws<DocumentException>(() => first.Answered([], ["messages"]));
    }

    [Fact]
    public void AnAgreementIsKeptAsJson()
    {
        var first = TelemetryRules.Plan(Offer, null);
        var few = TelemetryRules.Plan(Offer, 30);
        foreach (var agreed in new[]
        {
            new TelemetryAgreement(), first.Answered([], []), first.Answered(["system"], ["view"]), first.Answered(["system"], ["view", "history"]),
            few.Answered(["apps"], ["statistics", "history"]).Without("history"),
        })
        {
            Assert.Equivalent(agreed, TelemetryAgreement.FromJson(Json(agreed.ToJson().ToJsonString())), strict: true);
        }

        const string Told = "\"told\":{\"sections\":[\"system\"],\"uses\":[\"view\"]},\"sections\":[]";
        Assert.Equal(2, Assert.Throws<NewerSchemaException>(() => TelemetryAgreement.FromJson(Json("{\"schema\":2," + Told + ",\"uses\":[]}"))).Schema);
        foreach (var bad in new[]
        {
            "{}", "[]", "{" + Told + "}", "{" + Told + ",\"uses\":[\"view\",\"view\"]}", "{" + Told + ",\"uses\":[],\"consent\":\"short\"}",
            "{" + Told + ",\"uses\":[],\"history_days\":-1}", "{\"told\":{\"sections\":[]},\"sections\":[],\"uses\":[]}",
        })
        {
            Assert.Throws<DocumentException>(() => TelemetryAgreement.FromJson(Json(bad)));
        }
    }

    // L-5.10-11, L-5.10-32
    [Fact]
    public void WhatIsStoppedIsTheUsersOwnChoice()
    {
        var agreed = TelemetryRules.Plan(Offer, 30).Answered(["system", "play"], ["view", "history"]);
        var after = agreed.Taking(new TelemetryEntry
        {
            Platform = "switch",
            Console = Console,
            Homebrew = App,
            Received = "2026-12-22T19:30:00Z",
            Size = 1,
            Device = "console",
            DeviceId = "d_1",
            Uses = ["view"],
            Sections = ["system"],
            Refused = [],
            Stopped = ["play", "history"],
        });
        Is(after.Accepted, ["system"], ["view"]);
        Assert.Equal(agreed.Consent, after.Consent);
        Is(agreed.Accepted, ["system", "play"], ["view", "history"], 30);
        Assert.Null(TelemetryRules.Plan(Offer, 30, after).Ask);
        var ended = TelemetryRules.Plan(Offer, 30, agreed.Ended());
        Assert.Null(ended.Ask);
        Assert.Null(ended.Send);
    }

    // L-5.10-4, L-5.10-16, L-5.10-18
    [Fact]
    public void ADocumentHoldsWhatWasAgreedToAlone()
    {
        var first = TelemetryRules.Plan(Offer, null);
        var agreed = first.Answered(["system", "apps"], ["view", "history"]);
        var plan = TelemetryRules.Plan(Offer, null, agreed);
        var content = new TelemetryContent
        {
            System = new TelemetrySystem { Model = "switch-oled", Version = "23.0.1", Extra = new Dictionary<string, JsonNode?> { ["serial"] = "fictional" } },
            Apps = [],
            Homebrew = [new TelemetryHomebrew { Name = "Radio" }],
            Play = new TelemetryPlay { FirstWeek = "2026-W52", LastWeek = "2026-W52", Titles = [] },
        };
        Same(
            new JsonObject
            {
                ["schema"] = 1,
                ["consent"] = agreed.Consent,
                ["uses"] = new JsonArray("view", "history"),
                ["history_days"] = null,
                ["refused"] = new JsonArray("play"),
                ["app"] = new JsonObject { ["name"] = "ExampleShelf", ["version"] = "2.7.0" },
                ["system"] = new JsonObject { ["model"] = "switch-oled", ["version"] = "23.0.1" },
                ["apps"] = new JsonArray(),
            },
            plan.Document(Shown, content)!.ToJson());
        Assert.Null(plan.Document(Shown, new TelemetryContent { System = Oled })!.Apps); // not known is not empty
        Assert.Null(first.Document(Shown, content));
        var refused = Assert.Throws<DocumentException>(() => plan.Document(Shown, new TelemetryContent { System = new TelemetrySystem { Version = new string('x', 65) } }));
        Assert.Contains("version", refused.Where, StringComparison.Ordinal);
    }

    // L-5.10-19
    [Fact]
    public void WeeksAndConsoleIds()
    {
        Assert.Equal("2026-W52", TelemetryRules.WeekOf(new DateOnly(2026, 12, 21)));
        Assert.Equal("2026-W53", TelemetryRules.WeekOf(new DateOnly(2027, 1, 3)));
        for (var day = new DateOnly(2019, 12, 30); day.Year < 2034; day = day.AddDays(7))
        {
            Assert.Equal(day, TelemetryRules.WeekStart(TelemetryRules.WeekOf(day)));
        }

        foreach (var bad in new[] { "2026-W54", "2027-W53", "2026-W00", "2026-W52\n", "2026-12-21", string.Empty })
        {
            Assert.Null(TelemetryRules.WeekStart(bad));
        }

        string a = TelemetryRules.NewConsoleId(), b = TelemetryRules.NewConsoleId();
        Assert.NotEqual(a, b);
        Assert.Matches(TelemetryRules.ConsoleIdPattern(), a);
        Assert.DoesNotMatch(TelemetryRules.ConsoleIdPattern(), a + "\n");
    }

    // The client.

    /// <summary>A client of a server that makes <paramref name="uses"/> of telemetry, <c>null</c> for one that has none; what it is asked beyond its handshake.</summary>
    private static (LanternClient Client, Func<List<TransportRequest>> Asked) Serve(string? platform, params string[]? uses)
    {
        var transport = new FakeTransport(request => request.Url.EndsWith("/.well-known/lantern", StringComparison.Ordinal)
            ? Say.Json(200, Say.Handshake(o =>
            {
                o["features"] = new JsonObject { ["library"] = 1, ["telemetry"] = uses is null ? 0 : 1 };
                o.Remove("telemetry");
                var limits = o["limits"]!.AsObject();
                foreach (var name in new[] { "telemetry_size", "telemetry_days", "telemetry_history_days" })
                {
                    limits.Remove(name);
                }

                if (uses is not null)
                {
                    (limits["telemetry_size"], limits["telemetry_days"], limits["telemetry_history_days"]) = (1 << 16, 180, 30);
                    o["telemetry"] = new JsonObject { ["sections"] = new JsonArray("system", "apps"), ["uses"] = new JsonArray([.. uses.Select(u => (JsonNode?)u)]) };
                }
            }))
            : Shelf.Doc("telemetry-entry", status: 201));
        return (new LanternClient(Say.Host, transport, new ClientOptions { Platform = platform }),
            () => [.. transport.Requests.Where(r => !r.Url.EndsWith("/.well-known/lantern", StringComparison.Ordinal))]);
    }

    private static async Task RefusedAsync(string why, LanternClient client, Telemetry document, TelemetryAgreement agreed, string? platform = null) => Assert.Contains(
        why, (await Assert.ThrowsAsync<DocumentException>(() => client.SendTelemetryAsync(Console, App, document, agreed, platform))).Message, StringComparison.Ordinal);

    // Where the server does not announce it, or beyond what was agreed to: L-5.10-4, L-5.10-6
    [Fact]
    public async Task WhatDoesNotLeave()
    {
        var (client, asked) = Serve("switch", "view", "messages", "history");
        var first = await client.PlanTelemetryAsync();
        Assert.Equal((30, 3), (first.Ask!.HistoryDays, first.Ask.Uses.Count));
        var agreed = first.Answered(["system"], ["view", "history"]);
        var made = (await client.PlanTelemetryAsync(agreed)).Document(Shown, new TelemetryContent { System = Oled })!;
        const string Nothing = "none leaves", More = "not what its user agreed to";
        await RefusedAsync(Nothing, client, made, new TelemetryAgreement());
        await RefusedAsync(Nothing, client, made, agreed.Ended());
        await RefusedAsync(Nothing, client, made, agreed.Without("view"));
        await RefusedAsync(More, client, made, agreed.Without("system"));
        await RefusedAsync(More, client, made, agreed.Without("history"));
        await RefusedAsync(More, client, made, agreed with { Consent = Second });
        await RefusedAsync(More, client, made, agreed with { Accepted = agreed.Accepted with { HistoryDays = 7 } });

        Telemetry Changed(Action<JsonObject> change)
        {
            var o = made.ToJson();
            change(o);
            return Telemetry.FromJson(JsonSerializer.SerializeToElement(o));
        }

        await RefusedAsync(More, client, Changed(o => o["uses"] = new JsonArray("view", "messages")), agreed);
        await RefusedAsync(More, client, Changed(o => (o["apps"], o["refused"]) = (new JsonArray(), new JsonArray())), agreed);

        var all = first.Answered(["system", "apps"], ["view"]);
        var many = Enumerable.Range(0, 900).Select(n => new TelemetryApp { TitleId = "0100ABCD00010000", AppId = n.ToString("D16", null), Type = "dlc", VersionCode = 0 });
        var big = (await client.PlanTelemetryAsync(all)).Document(Shown, new TelemetryContent { Apps = [.. many] })!;
        await RefusedAsync("65536 at most", client, big, all);
        await RefusedAsync("not a platform", client, made, agreed, "Switch!");
        await RefusedAsync("needs a platform", Serve(null, "view").Client, made, agreed);
        foreach (var uses in new[] { [], null as string[] })
        {
            var (off, sent) = Serve("switch", uses);
            var plan = await off.PlanTelemetryAsync(agreed);
            Assert.Null(plan.Ask);
            Assert.Null(plan.Send);
            await RefusedAsync(Nothing, off, made, agreed);
            Assert.Empty(sent());
        }

        Assert.Empty(asked());
    }

    [Fact]
    public async Task NamesTheClientRefuses()
    {
        var (client, asked) = Serve("switch", "view");
        foreach (var (console, app, choice) in new[]
        {
            (string.Empty, string.Empty, null), (Console, string.Empty, null), (string.Empty, App, null), ("short", App, null), (Console, "shelf", null), (Console, App, "all"), (Console, App, string.Empty as string),
        })
        {
            await Assert.ThrowsAsync<DocumentException>(() => client.StopTelemetryAsync(console, app, choice));
        }

        await Assert.ThrowsAsync<DocumentException>(() => client.TelemetryEntryAsync("short", App));
        Assert.Empty(asked());
    }

    // A field the specification does not define goes no further than the app: L-5.10-18
    [Fact]
    public async Task WhatLeavesIsTheDocumentAlone()
    {
        var (client, asked) = Serve("switch", "view");
        var agreed = (await client.PlanTelemetryAsync()).Answered(["system"], ["view"]);
        var made = (await client.PlanTelemetryAsync(agreed)).Document(Shown, new TelemetryContent { System = Oled })!.ToJson();
        made["user"] = "Mira";
        made["system"]!["serial"] = "fictional-serial";
        await client.SendTelemetryAsync(Console, App, Telemetry.FromJson(JsonSerializer.SerializeToElement(made)), agreed);
        var request = Assert.Single(asked());
        Assert.Equal(("PUT", "/api/lantern/v1/telemetry/" + Console + "/" + App), (request.Method, Shelf.Path(request)));
        var text = Encoding.UTF8.GetString(request.Body.Span);
        Assert.Contains("switch-oled", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Mira", text, StringComparison.Ordinal);
        Assert.DoesNotContain("fictional", text, StringComparison.Ordinal);
    }
}
