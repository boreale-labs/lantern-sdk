// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Server;
using Xunit;
using Household = Lantern.Tests.ServerTelemetryTests.Household;

namespace Lantern.Tests;

/// <summary>
/// What a server asks for (SPEC.md § 5.10) and where a pairing stands (§ 5.2): the vectors, the client before it asks for a
/// code and while it polls, and the server: <c>asks</c>, a pairing without what is required, a device held to it, and the
/// answers of a poll while a code waits.
/// </summary>
public sealed class AsksTests
{
    private const string One = ServerTelemetryTests.One;

    private static readonly string[] Library = ["library"];
    private static readonly string[] Reads = ["system", "play"];

    private static readonly TelemetrySettings Requiring = new()
    {
        Uses = ["view", "statistics", "history"],
        Required = ["system", "view"],
        Proposed = ["play", "statistics"],
    };

    private static JsonObject Asks(Action<JsonObject>? change = null)
    {
        var telemetry = new JsonObject
        {
            ["sections"] = List("system", "apps", "play"),
            ["uses"] = List("view", "statistics", "history"),
            ["required"] = List("system", "view"),
            ["proposed"] = List("play", "statistics"),
            ["history_days"] = 365,
        };
        change?.Invoke(telemetry);
        return new JsonObject { ["telemetry"] = telemetry };
    }

    private static JsonArray List(params string[] words) => ServerTelemetryTests.List(words);

    private static JsonNode? Node(JsonElement value) => JsonNode.Parse(value.GetRawText());

    private static List<string>? Words(JsonElement value) =>
        value.ValueKind == JsonValueKind.Null ? null : [.. value.EnumerateArray().Select(c => c.GetString()!)];

    private static DateTimeOffset? When(JsonElement value) =>
        value.ValueKind == JsonValueKind.Null ? null : DateTimeOffset.Parse(value.GetString()!, System.Globalization.CultureInfo.InvariantCulture);

    // The vectors.

    [Fact]
    public void WhatAClientDoesBeforeItAsksForACodeIsWhatTheVectorsSay()
    {
        // L-5.10-69 to L-5.10-72
        var cases = Spec.Vectors("asks").GetProperty("pairings").EnumerateArray().ToList();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var name = c.GetProperty("name").GetString();
            var plan = AsksRules.Plan(Node(c.GetProperty("asks")), Words(c.GetProperty("reads"))!, Words(c.GetProperty("answer")));
            Assert.True(JsonNode.DeepEquals(Node(c.GetProperty("screen")), plan.Screen?.ToJson()), $"{name}: {plan.Screen?.ToJson().ToJsonString()}");
            Assert.True(c.GetProperty("pair").GetBoolean() == plan.Pair, name);
            Assert.Equal(Words(c.GetProperty("agreed")), plan.Agreed);
            Assert.Equal(c.GetProperty("why").GetString(), plan.Why);
        }
    }

    [Fact]
    public void WhatAPairingRequestLacksIsWhatTheVectorsSay()
    {
        // L-5.10-73, L-5.10-74
        var cases = Spec.Vectors("asks").GetProperty("requests").EnumerateArray().ToList();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var lacks = RequiredTelemetry.Lacking(Words(c.GetProperty("required"))!, Words(c.GetProperty("agreed")));
            Assert.Equal(Words(c.GetProperty("lacks")), lacks);
            Assert.Equal(lacks.Count > 0 ? 403 : 200, c.GetProperty("status").GetInt32());
        }
    }

    [Fact]
    public void WhetherADeviceMeetsWhatIsRequiredAndIsHeldIsWhatTheVectorsSay()
    {
        // L-5.10-75, L-5.10-77, L-5.10-82, L-5.10-83
        var cases = Spec.Vectors("asks").GetProperty("devices").EnumerateArray().ToList();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var name = c.GetProperty("name").GetString();
            var required = Words(c.GetProperty("required"))!;
            List<StoredTelemetry> entries =
            [
                .. c.GetProperty("entries").EnumerateArray().Select(e => new StoredTelemetry(new TelemetryKey("lea", "console", "org.example.shelf"), "switch", "word", 0, "Lea's Switch", "d_lea")
                {
                    Uses = Words(e.GetProperty("uses"))!,
                    Refused = Words(e.GetProperty("refused"))!,
                    Stopped = Words(e.GetProperty("stopped"))!,
                }),
            ];
            Assert.True(c.GetProperty("meets").GetBoolean() == RequiredTelemetry.Meets(required, entries), name);
            var held = RequiredTelemetry.Held(
                required, entries, When(c.GetProperty("paired"))!.Value, When(c.GetProperty("now"))!.Value, When(c.GetProperty("held_from")), c.GetProperty("account").GetBoolean());
            Assert.True(c.GetProperty("held").GetBoolean() == held, name);
        }
    }

    [Fact]
    public void WhatAClientShowsWhileItPollsIsWhatTheVectorsSay()
    {
        // L-5.2-19, L-5.2-20, L-5.2-21
        var cases = Spec.Vectors("asks").GetProperty("polls").EnumerateArray().ToList();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var found = AsksRules.State(c.GetProperty("status").GetInt32(), Node(c.GetProperty("body")), c.GetProperty("counted").GetInt32());
            var left = c.GetProperty("left");
            Assert.Equal(new PairingProgress(c.GetProperty("state").GetString()!, left.ValueKind == JsonValueKind.Null ? null : left.GetInt32()), found);
            Assert.Equal(found.State is not ("waiting" or "seen"), found.Over);
        }
    }

    [Fact]
    public void AsksIsReadWithoutTrust()
    {
        // What is not known and not required is skipped; what is not a list requires nothing.
        foreach (var nothing in new JsonNode?[] { null, new JsonObject(), new JsonObject { ["telemetry"] = "all of it" }, new JsonArray() })
        {
            var read = AsksRules.Read(nothing);
            Assert.True(read is { Required.Count: 0, Proposed.Count: 0, Older: false });
        }

        var said = AsksRules.Read(new JsonObject
        {
            ["telemetry"] = new JsonObject { ["sections"] = new JsonArray("system", 7), ["uses"] = List("view"), ["required"] = "view", ["proposed"] = new JsonArray(3) },
        });
        Assert.True(said is { Required.Count: 0, Proposed.Count: 0, Older: false });
        var hello = Handshake.FromJson(JsonSerializer.SerializeToElement(JsonNode.Parse(Say.Handshake(o => o["asks"] = Asks()))));
        Assert.NotNull(AsksRules.PlanOf(hello, ["system"]).Screen);
        Assert.Equal(["system", "view"], AsksRules.Read(hello.Asks).Required);
    }

    // The client, before the code.

    private static FakeTransport Server(JsonObject? asks = null, TransportResponse? pairing = null, IEnumerable<Func<TransportResponse>>? polls = null)
    {
        var answers = (polls ?? []).GetEnumerator();
        return new FakeTransport(r =>
        {
            if (r.Url.EndsWith("/.well-known/lantern", StringComparison.Ordinal))
            {
                return Say.Json(200, Say.Handshake(o =>
                {
                    if (asks is not null)
                    {
                        o["asks"] = asks.DeepClone();
                    }
                }));
            }

            if (r.Url.EndsWith("/pairing", StringComparison.Ordinal))
            {
                return pairing ?? Say.Json(200, Say.PairingCode());
            }

            Assert.Contains("/pairing/", r.Url, StringComparison.Ordinal);
            Assert.True(answers.MoveNext(), "a poll that should not have left");
            return answers.Current();
        });
    }

    private static PairOptions Agreed(params string[]? agreed) => new() { Bearer = true, Agreed = agreed };

    [Fact]
    public async Task AgreedGoesToAServerThatRequiresAndToNoOther()
    {
        // L-5.10-72: only what is required and was accepted, and nothing where nothing is required.
        var t = Server(Asks());
        var client = Shelf.Client(t);
        var plan = AsksRules.PlanOf(await client.HandshakeAsync(), Reads, ["system", "view", "play"]);
        Assert.True(plan.Pair);
        Assert.Equal(["system", "view"], plan.Agreed);
        await client.PairAsync("Lea's Switch", Library, Agreed("view", "system", "play"));
        Assert.Equal("""["system","view"]""", Shelf.Body(t.Requests[^1])["agreed"]!.ToJsonString());
        await client.PairAsync("Lea's Switch", Library, Agreed("view")); // a section the app does not read may lack
        Assert.Equal("""["view"]""", Shelf.Body(t.Requests[^1])["agreed"]!.ToJsonString());
        foreach (var asks in new[] { null, Asks(o => o["required"] = List()) })
        {
            t = Server(asks);
            await Shelf.Client(t).PairAsync("Lea's Switch", Library, Agreed("system", "view"));
            Assert.False(Shelf.Body(t.Requests[^1]).AsObject().ContainsKey("agreed"));
        }
    }

    [Theory]
    [InlineData("not-asked", "refused")]
    [InlineData("refused", "refused")]
    [InlineData("a-use-refused", "refused")]
    [InlineData("a-later-choice", "older")]
    [InlineData("a-later-member", "older")]
    public async Task NoCodeIsAskedForAndNothingIsSent(string which, string why)
    {
        // L-5.10-70, L-5.10-71: refused, or required by a version this one does not know.
        var (asks, agreed) = which switch
        {
            "not-asked" => (Asks(), (string[]?)null),
            "refused" => (Asks(), []),
            "a-use-refused" => (Asks(), ["system", "statistics"]),
            "a-later-choice" => (Asks(o => o["required"] = List("view", "weather")), ["view", "weather"]),
            _ => (Asks(), ["system", "view"]),
        };
        if (which == "a-later-member")
        {
            asks["sync"] = new JsonObject { ["required"] = List("wishes") };
        }

        var t = Server(asks);
        var error = await Assert.ThrowsAsync<NotAgreedException>(() => Shelf.Client(t).PairAsync("Lea's Switch", Library, Agreed(agreed)));
        Assert.Equal(why, error.Why);
        Assert.Equal(["/.well-known/lantern"], t.Requests.Select(Shelf.Path)); // the handshake, and nothing after it
    }

    [Fact]
    public async Task TheServersRefusalSaysWhatItAsks()
    {
        // L-5.10-73, L-5.10-75: 403 agreement_required with asks, at the pairing and on any route after.
        var problem = new JsonObject
        {
            ["schema"] = 1,
            ["status"] = 403,
            ["code"] = "agreement_required",
            ["title"] = "Agreement required",
            ["detail"] = "This server only pairs a device whose user agreed to what it requires.",
            ["asks"] = Asks(),
        };
        Assert.Empty(Schemas.Validate("problem", JsonSerializer.SerializeToElement(problem)));

        // an asks that came after the handshake
        var client = Shelf.Client(Server(pairing: Say.Json(403, problem.ToJsonString())));
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.PairAsync("Lea's Switch", Library, Agreed(null)));
        Assert.Equal((ProblemKind.AgreementRequired, 403, "agreement_required"), (error.Kind, error.Status, error.Code));
        Assert.Equal(["system", "view"], AsksRules.Read(error.Asks).Required);
        Assert.NotNull(AsksRules.Plan(error.Asks, ["system"]).Screen);

        problem.Remove("asks");
        client = Shelf.Client(Server(pairing: Say.Json(403, problem.ToJsonString())));
        error = await Assert.ThrowsAsync<ProblemException>(() => client.PairAsync("Lea's Switch", Library, Agreed(null)));
        Assert.Equal(ProblemKind.AgreementRequired, error.Kind);
        Assert.Null(error.Asks);
    }

    // The client, while it polls.

    private static Func<TransportResponse> Waiting(string? body = null) => () =>
        TransportResponse.Bytes(202, new Headers().Set("Content-Type", "application/json"), Encoding.UTF8.GetBytes(body ?? string.Empty));

    private static string StateBody(string state, long expires) =>
        new JsonObject { ["schema"] = 1, ["state"] = state, ["expires"] = expires }.ToJsonString();

    private static Func<TimeSpan, CancellationToken, Task> Nap(double[] now) => (span, _) =>
    {
        now[0] += span.TotalSeconds;
        return Task.CompletedTask;
    };

    [Fact]
    public async Task TheStateAndTheTimeLeftWhileItWaits()
    {
        // L-5.2-19, L-5.2-21: the server's expires at each 202 that has one, the device's own count between.
        double[] now = [1000];
        Func<TransportResponse>[] polls =
        [
            Waiting(), // an older server: no body
            Waiting(StateBody("waiting", 412)),
            Waiting(StateBody("seen", 400)),
            Waiting(StateBody("checked", 9000)), // a later state, a time that cannot be
            Waiting("[1,2]"),
            Waiting("{not json"),
            () => Say.Json(200, Say.Token()),
        ];
        var client = Shelf.Client(Server(polls: polls));
        var pairing = await client.PairAsync("Lea's Switch", Library, Agreed(null));
        pairing.Restart(() => TimeSpan.FromSeconds(now[0]));
        Assert.Equal(new PairingProgress("waiting", 600), pairing.Progress);
        var shown = new List<PairingProgress>();
        pairing.OnProgress = shown.Add;
        await client.WaitForPairingAsync(pairing, wait: Nap(now));
        Assert.Equal(
            [
                new PairingProgress("waiting", 600),
                new PairingProgress("waiting", 412),
                new PairingProgress("seen", 400),
                new PairingProgress("waiting", 395),
                new PairingProgress("waiting", 390),
                new PairingProgress("waiting", 385),
            ],
            shown);
        Assert.Equal(new PairingProgress("paired"), pairing.Progress);
        Assert.True(pairing.Progress.Over);
    }

    [Theory]
    [InlineData("""{"pairing":"refused"}""", "refused")]
    [InlineData("""{"pairing":"expired"}""", "expired")]
    [InlineData("{}", "ended")]
    [InlineData(null, "ended")]
    public async Task TheEndSaysWhichItWas(string? problem, string state)
    {
        // L-5.2-20: refused or expired when the server says so, and the polls stop.
        TransportResponse Gone()
        {
            if (problem is null)
            {
                return TransportResponse.Bytes(410, new Headers().Set("Content-Type", "text/plain"), "gone"u8.ToArray());
            }

            var doc = JsonNode.Parse(Say.Problem(410, "gone", "Gone"))!.AsObject();
            foreach (var (name, value) in JsonNode.Parse(problem)!.AsObject())
            {
                doc[name] = value?.DeepClone();
            }

            return Say.Json(410, doc.ToJsonString());
        }

        var t = Server(polls: [Waiting(StateBody("seen", 30)), Gone]);
        var client = Shelf.Client(t);
        var pairing = await client.PairAsync("Lea's Switch", Library, Agreed(null));
        var shown = new List<PairingProgress>();
        pairing.OnProgress = shown.Add;
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.WaitForPairingAsync(pairing, wait: (_, _) => Task.CompletedTask));
        Assert.Equal(ProblemKind.Gone, error.Kind);
        Assert.Equal([new PairingProgress("seen", 30), new PairingProgress(state)], shown);
        Assert.Equal(state, pairing.State);
        Assert.Equal(4, t.Requests.Count);

        // one poll at a time too
        client = Shelf.Client(Server(polls: [Waiting(StateBody("seen", 30)), Gone]));
        pairing = await client.PairAsync("Lea's Switch", Library, Agreed(null));
        Assert.Null(await client.PollPairingAsync(pairing));
        Assert.Equal(new PairingProgress("seen", 30), pairing.Progress);
        await Assert.ThrowsAsync<ProblemException>(() => client.PollPairingAsync(pairing));
        Assert.Equal(new PairingProgress(state), pairing.Progress);
    }

    [Fact]
    public async Task TheCodeExpiresByTheDevicesOwnCount()
    {
        // L-5.2-21: counted from the last expires read, by a clock that does not jump; then no poll leaves.
        double[] now = [50];
        var t = Server(polls: [Waiting(StateBody("waiting", 8)), Waiting()]);
        var client = Shelf.Client(t);
        var pairing = await client.PairAsync("Lea's Switch", Library, Agreed(null));
        pairing.Restart(() => TimeSpan.FromSeconds(now[0]));
        var shown = new List<PairingProgress>();
        pairing.OnProgress = shown.Add;
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.WaitForPairingAsync(pairing, wait: Nap(now)));
        Assert.Equal(ProblemKind.Gone, error.Kind);
        Assert.Equal([new PairingProgress("waiting", 8), new PairingProgress("waiting", 3), new PairingProgress("expired")], shown);
        Assert.Equal(TimeSpan.Zero, pairing.Left);
        Assert.True(pairing.Expired);
        Assert.Equal(4, t.Requests.Count); // two polls: the third never left
    }

    // The server: what it asks for.

    private static Task<Household> HomeAsync(TelemetrySettings? settings = null) => Household.CreateAsync(new MemoryTelemetry(), settings ?? Requiring);

    private static Task<ServerTelemetryTests.Answer> PairAsync(Household home, Action<JsonObject>? change = null)
    {
        var body = new JsonObject { ["schema"] = 1, ["device"] = "Deck", ["scopes"] = List("library") };
        change?.Invoke(body);
        return home.AskAsync(null, "POST", "/pairing", body);
    }

    private static JsonObject Sent(string consent, params string[] uses) => ServerTelemetryTests.Doc(o => (o["consent"], o["uses"]) = (consent, List(uses)));

    private static string? AsksOf(JsonObject doc) => doc["asks"]?.ToJsonString();

    [Fact]
    public async Task NothingIsProposedNorRequiredUntilTheOwnerSaysSo()
    {
        // L-5.10-67: no asks by default, and a pairing as before.
        var home = await HomeAsync(new TelemetrySettings { Uses = TelemetryRules.Uses });
        Assert.Null((await home.HelloAsync("lea")).Asks);
        Assert.Null((await home.HelloAsync(null)).Asks);
        Assert.Null(home.Records.Asks());
        Assert.Empty(new TelemetrySettings().Required);
        Assert.Empty(new TelemetrySettings().Proposed);
        Assert.Equal(200, (await PairAsync(home)).Status);
        Assert.Empty(await home.Server.HeldDevicesAsync());
    }

    [Fact]
    public async Task AsksIsTheSameForEveryCaller()
    {
        // L-4.2-19, L-5.10-65, L-5.10-66: before any token, with what an account reads in telemetry and limits.
        var home = await HomeAsync(Requiring with { HeldFrom = new DateTimeOffset(2027, 1, 12, 1, 0, 0, TimeSpan.FromHours(1)), HistoryDays = 365 });
        var (account, nobody, without) = (await home.HelloAsync("lea"), await home.HelloAsync(null), await home.HelloAsync("deck"));
        var said = account.Asks!.ToJson();
        Assert.Equal(said.ToJsonString(), nobody.Asks!.ToJson().ToJsonString());
        Assert.Equal(said.ToJsonString(), without.Asks!.ToJson().ToJsonString());
        var expected = new JsonObject
        {
            ["telemetry"] = new JsonObject
            {
                ["sections"] = List([.. account.Telemetry!.Sections]),
                ["uses"] = List("view", "statistics", "history"),
                ["required"] = List("system", "view"),
                ["proposed"] = List("play", "statistics"),
                ["history_days"] = account.Limits!.TelemetryHistoryDays,
                ["held_from"] = "2027-01-12T00:00:00Z",
            },
        };
        Assert.True(JsonNode.DeepEquals(expected, said), said.ToJsonString());
        Assert.Null(nobody.Telemetry); // what a token alone reads stays its own (L-5.10-1)

        var ranked = await HomeAsync(new TelemetrySettings { Uses = TelemetryRules.Uses, Required = ["rankings", "play"], HistoryDays = null, RankingsAccounts = 3 });
        var asks = (await ranked.HelloAsync(null)).Asks!.Telemetry!;
        Assert.Equal(3, asks.RankingsAccounts);
        Assert.Null(asks.HistoryDays); // absent as it is in limits: no limit
        Assert.Equal(["play", "rankings"], asks.Required);
    }

    [Fact]
    public async Task ChoicesThatDoNotStandAreRefused()
    {
        string[] uses = ["view", "statistics"];
        TelemetrySettings[] bad =
        [
            new() { Uses = uses, Required = ["system"] }, // L-5.10-68: one of view, statistics, messages and rankings at least
            new() { Uses = uses, Required = ["view", "messages"] }, // a use the server does not make
            new() { Uses = uses, Required = ["view"], Proposed = ["view"] }, // in both
            new() { Uses = uses, Proposed = ["weather"] },
            new() { Required = ["view"] }, // telemetry off
        ];
        foreach (var settings in bad)
        {
            var error = await Assert.ThrowsAsync<DocumentException>(() => HomeAsync(settings));
            Assert.Contains("telemetry", error.Message, StringComparison.Ordinal);
        }

        var home = await HomeAsync();
        await Assert.ThrowsAsync<DocumentException>(() => home.Records.SetSettingsAsync(bad[0]));
        Assert.Equal(["system", "view"], home.Records.Settings.Required); // nothing changed
        var (required, proposed) = RequiredTelemetry.Chosen(["view", "play"], ["system"], TelemetryRules.Sections, ["view"]);
        Assert.Equal(["play", "view"], required);
        Assert.Equal(["system"], proposed);
    }

    [Fact]
    public async Task APairingWithoutWhatIsRequiredGetsNoCode()
    {
        // L-5.10-73, L-5.10-74: 403 agreement_required with asks and no code, an invitation's too, and not spent; never for a section.
        var home = await HomeAsync();
        await home.Accounts.CreateInvitationAsync(new AccountInvitation
        {
            Id = "i_1",
            Code = "ABCDEFGHJKLMNPQR",
            User = "lea",
            Scopes = ["library"],
            Expires = home.Now + 3600,
            Devices = 1,
            Created = home.Now,
        });
        var asks = AsksOf((await home.AskAsync(null, "GET", "/.well-known/lantern")).Json);
        Action<JsonObject>?[] asked =
        [
            null,
            o => o["agreed"] = List(),
            o => o["agreed"] = List("system"),
            o => (o["agreed"], o["invitation"]) = (List("system"), "ABCDEFGHJKLMNPQR"),
        ];
        foreach (var fields in asked)
        {
            var answer = await PairAsync(home, fields);
            Assert.True((answer.Status, answer.Code) == (403, "agreement_required"), answer.Text);
            Assert.Equal(asks, AsksOf(answer.Json));
            Assert.Contains("update", (string)answer.Json["detail"]!, StringComparison.Ordinal);
            Assert.Empty(Schemas.Validate("problem", answer.Element));
        }

        Assert.Empty(home.Server.PendingPairings());
        Assert.Equal(0, (await home.Accounts.InvitationsAsync()).Single().Used); // before an invitation is spent
        Assert.Equal(400, (await PairAsync(home, o => o["agreed"] = "view")).Status);
        Assert.Equal(400, (await PairAsync(home, o => o["agreed"] = new JsonArray(1))).Status);
        Assert.Equal(200, (await PairAsync(home, o => o["agreed"] = List("view"))).Status); // without the section, which the app may not read
        Assert.Equal(200, (await PairAsync(home, o => o["agreed"] = List("view", "system", "play", "weather"))).Status);

        // What is required of it, in the specification's order
        var waiting = home.Server.PendingPairings().Select(p => string.Join(",", p.Agreed)).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(["system,view", "view"], waiting);
        var listed = await home.AskAsync("ada", "GET", "/admin/pairings");
        Assert.Empty(Schemas.Validate("admin-pairings", listed.Element));
        Assert.Equal(
            ["""["system","view"]""", """["view"]"""],
            listed.Json["items"]!.AsArray().Select(p => p!["agreed"]!.ToJsonString()).Order(StringComparer.Ordinal));
        var redeemed = await PairAsync(home, o => (o["agreed"], o["invitation"]) = (List("view"), "ABCDEFGHJKLMNPQR"));
        Assert.Equal(200, redeemed.Status);
        Assert.Equal(1, (await home.Accounts.InvitationsAsync()).Single().Used);
    }

    [Fact]
    public async Task ADeviceIsHeldToWhatIsRequired()
    {
        // L-5.10-75, L-5.10-76: 403 everywhere but on the handshake, the account's routes and telemetry, and as before from
        // the moment it meets it again; nothing is erased nor revoked.
        var home = await HomeAsync();
        Assert.Equal(200, (await home.AskAsync("lea", "GET", "/apps")).Status); // paired today: a day is given
        Assert.Empty(await home.Server.HeldDevicesAsync());
        await home.SentAsync("lea", One, Sent(ServerTelemetryTests.First, "statistics"), 201); // an entry, without the use `view`
        var refused = await home.AskAsync("lea", "GET", "/apps");
        Assert.True((refused.Status, refused.Code) == (403, "agreement_required"), refused.Text);
        Assert.Equal(AsksOf((await home.AskAsync("lea", "GET", "/.well-known/lantern")).Json), AsksOf(refused.Json));
        Assert.Empty(Schemas.Validate("problem", refused.Element));
        Assert.Equal(["d_lea"], (await home.Server.HeldDevicesAsync()).Select(d => d.Id));
        Assert.Equal(["d_lea"], (await home.Server.HeldDevicesAsync("lea")).Select(d => d.Id));
        Assert.Empty(await home.Server.HeldDevicesAsync("noa"));
        Assert.Equal(403, (await home.AskAsync("lea", "GET", "/homebrew")).Status);
        Assert.Equal(200, (await home.AskAsync("lea2", "GET", "/apps")).Status); // this device alone
        Assert.Equal(200, (await home.AskAsync("noa", "GET", "/apps")).Status);
        foreach (var path in new[] { "/account", "/account/devices", "/telemetry" })
        {
            Assert.Equal(200, (await home.AskAsync("lea", "GET", path)).Status);
        }

        Assert.Equal("active", (await home.HelloAsync("lea")).Account!.State);
        Assert.Single((await home.ListAsync("lea")).Items);
        await home.SentAsync("lea", One, Sent(ServerTelemetryTests.Second, "view", "statistics"), 200); // agreed again
        Assert.Equal(200, (await home.AskAsync("lea", "GET", "/apps")).Status);
        Assert.Empty(await home.Server.HeldDevicesAsync());

        // a required section refused
        var without = Sent("Qm5xT2pLc0RhVzRyWXU4Zg", "view");
        without.Remove("system");
        without["refused"] = List("system");
        await home.SentAsync("lea", One, without, 200);
        Assert.Equal(403, (await home.AskAsync("lea", "GET", "/apps")).Status);
        await home.EraseAsync("lea", One);
        Assert.Equal(200, (await home.AskAsync("lea", "GET", "/apps")).Status); // nothing sent, within a day of pairing
        await home.SentAsync("lea", One, Sent(ServerTelemetryTests.First, "statistics"), 201);
        Assert.Equal(204, (await home.AskAsync("lea", "DELETE", "/account/devices/current")).Status); // signing out is never held
    }

    [Fact]
    public async Task WhoIsNeverHeld()
    {
        // L-5.10-77, L-5.10-82, L-5.10-83
        const long Days = 400 * 86400;
        var home = await HomeAsync();
        home.Now += Days; // long after every pairing, with no entry
        Assert.Equal(403, (await home.AskAsync("lea", "GET", "/apps")).Status);
        Assert.Equal(200, (await home.AskAsync("deck", "GET", "/apps")).Status); // a token without the scope `account` can send no entry
        var held = (await home.Server.HeldDevicesAsync()).Select(d => d.Device).ToList();
        Assert.Contains("lea", held);
        Assert.Contains("lea2", held);
        Assert.Contains("noa", held);
        Assert.DoesNotContain("deck", held);
        Assert.DoesNotContain("ada", held);

        // paired before, and that time has not come
        var later = await HomeAsync(Requiring with { HeldFrom = new DateTimeOffset(2099, 1, 1, 0, 0, 0, TimeSpan.Zero) });
        later.Now += Days;
        Assert.Equal(200, (await later.AskAsync("lea", "GET", "/apps")).Status);
        later.Now = new DateTimeOffset(2099, 1, 2, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds();
        Assert.Equal(403, (await later.AskAsync("lea", "GET", "/apps")).Status);

        // what is only proposed holds no one
        var proposing = await HomeAsync(Requiring with { Required = [] });
        proposing.Now += Days;
        Assert.Equal(200, (await proposing.AskAsync("lea", "GET", "/apps")).Status);
        Assert.Empty(await proposing.Server.HeldDevicesAsync());
    }

    // The server: where a pairing stands.

    private static string PollOf(ServerTelemetryTests.Answer started) =>
        ((string)started.Json["poll"]!).Replace(Lantern.Demo.DemoLibrary.Base + "/v1", string.Empty, StringComparison.Ordinal);

    [Fact]
    public async Task APollSaysWhereThePairingStands()
    {
        // L-5.2-19: waiting, then seen once someone gave the code, and the seconds left; nothing of who.
        var home = await HomeAsync(new TelemetrySettings { Uses = TelemetryRules.Uses });
        var started = await PairAsync(home);
        var path = PollOf(started);
        var first = await home.AskAsync(null, "GET", path);
        Assert.Equal(202, first.Status);
        Assert.Equal("""{"schema":1,"state":"waiting","expires":600}""", first.Text);
        Assert.Empty(Schemas.Validate("pairing-state", first.Element));
        home.Now += 30;
        var waiting = home.Server.PairingByCode((string)started.Json["code"]!)!;
        Assert.False(waiting.Seen);
        Assert.Equal(570, home.Server.PairingLeft(waiting.Id));
        Assert.True(home.Server.SawPairing(waiting.Id));
        Assert.True(home.Server.PendingPairings().Single().Seen);
        Assert.Equal("""{"schema":1,"state":"seen","expires":570}""", (await home.AskAsync(null, "GET", path)).Text);
        home.Now += 10;
        await home.Server.ApprovePairingAsync(waiting.Id, "lea");
        Assert.False(home.Server.SawPairing(waiting.Id));
        Assert.Null(home.Server.PairingLeft(waiting.Id));
        var token = await home.AskAsync(null, "GET", path);
        Assert.Equal(200, token.Status);
        Assert.NotNull(token.Json["token"]);
        home.Now += 10;
        var gone = await home.AskAsync(null, "GET", path);
        Assert.Equal(410, gone.Status);
        Assert.False(gone.Json.ContainsKey("pairing")); // collected: the server says nothing
    }

    [Fact]
    public async Task A410SaysHowThePairingEnded()
    {
        // L-5.2-20: refused or expired for as long as the server remembers, then nothing.
        var home = await HomeAsync(new TelemetrySettings { Uses = TelemetryRules.Uses });
        var polls = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var device in new[] { "refused", "expired", "unpolled" })
        {
            polls[device] = PollOf(await PairAsync(home, o => o["device"] = device));
        }

        string IdOf(string device) => home.Server.PendingPairings().Single(p => p.Device == device).Id;
        Assert.True(home.Server.RefusePairing(IdOf("refused")));
        Assert.True(home.Server.RefusePairing(IdOf("unpolled")));
        for (var i = 0; i < 2; i++)
        {
            // the poll that learns it, and those after
            var problem = await home.AskAsync(null, "GET", polls["refused"]);
            Assert.Equal((410, "refused"), (problem.Status, (string?)problem.Json["pairing"]));
            Assert.Empty(Schemas.Validate("problem", problem.Element));
            home.Now += 5;
        }

        home.Now += 600;
        Assert.Equal("expired", (string?)(await home.AskAsync(null, "GET", polls["expired"])).Json["pairing"]);
        Assert.Equal("refused", (string?)(await home.AskAsync(null, "GET", polls["unpolled"])).Json["pairing"]); // refused, though no poll came before the end
        Assert.False((await home.AskAsync(null, "GET", "/pairing/p_unknown")).Json.ContainsKey("pairing"));
        home.Now += 601;
        foreach (var path in polls.Values)
        {
            var problem = await home.AskAsync(null, "GET", path);
            Assert.Equal(410, problem.Status);
            Assert.False(problem.Json.ContainsKey("pairing"));
        }
    }

    // Both, over HTTP.

    [Fact]
    public async Task AClientPairsWithAServerThatRequires()
    {
        long now = 1_793_345_400;
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("mira", ["library", "account"]));
        await using var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(accounts, new MemoryTokens()),
            Telemetry = new MemoryTelemetry(),
            TelemetrySettings = Requiring,
            Clock = () => Interlocked.Read(ref now),
        });
        using var transport = new HttpTransport();
        var client = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
        var plan = AsksRules.PlanOf(await client.HandshakeAsync(), Reads);
        Assert.False(plan.Pair);
        Assert.Equal(["system", "view"], plan.Screen!.Required);
        Assert.Equal(["play", "statistics"], plan.Screen.Proposed);
        Assert.Equal(["history"], plan.Screen.Optional);
        Assert.Equal((true, 365), (plan.Screen.History, plan.Screen.HistoryDays));
        await Assert.ThrowsAsync<NotAgreedException>(() => client.PairAsync("Lea's Switch", ["library", "account"]));
        Assert.Empty(served.Server.PendingPairings());

        plan = AsksRules.PlanOf(await client.HandshakeAsync(), Reads, ["system", "view"]);
        var pairing = await client.PairAsync("Lea's Switch", ["library", "account"], new PairOptions { Agreed = plan.Agreed });
        var shown = new List<string>();
        pairing.OnProgress = p => shown.Add(p.State);
        await client.WaitForPairingAsync(pairing, wait: async (_, ct) =>
        {
            var waiting = served.Server.PairingByCode(pairing.Code)!;
            if (shown.Count == 1)
            {
                Assert.Equal(["system", "view"], waiting.Agreed);
                Assert.True(served.Server.SawPairing(waiting.Id));
            }
            else
            {
                await served.Server.ApprovePairingAsync(waiting.Id, "mira", cancellationToken: ct);
            }

            Interlocked.Add(ref now, 10); // the next poll is not too soon
        });
        Assert.Equal(["waiting", "seen"], shown);
        Assert.Equal("paired", pairing.Progress.State);
        Assert.Equal(["account", "library"], (await client.HandshakeAsync()).Account!.Scopes.Order(StringComparer.Ordinal));
    }
}
