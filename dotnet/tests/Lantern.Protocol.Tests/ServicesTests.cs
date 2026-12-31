// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// The services a server requires and proposes (SPEC.md § 5.12) and saves closed to new ones (§ 9.1): the vectors, the
/// client before it asks for a code and before it sends a save, and the server.
/// </summary>
public sealed class ServicesTests
{
    private const string Title = "0100000000010000";

    private static readonly string[] Everything = ["library", "account", "saves", "app_backups", "admin"];
    private static readonly string[] Saving = ["library", "saves"];
    private static readonly byte[] Zip = [(byte)'P', (byte)'K', 5, 6, .. new byte[18]];

    private static JsonArray List(params string[] words) => new([.. words.Select(w => (JsonNode)w)]);

    private static JsonObject Asked(string[] required, params string[] proposed) =>
        new() { ["services"] = new JsonObject { ["required"] = List(required), ["proposed"] = List(proposed) } };

    private static JsonObject Both() => Asked(["app_backups"], "saves");

    private static List<string>? Words(JsonElement value) =>
        value.ValueKind == JsonValueKind.Null ? null : [.. value.EnumerateArray().Select(c => c.GetString()!)];

    // The vectors.

    [Fact]
    public void WhatAClientDoesOfTheServicesIsWhatTheVectorsSay()
    {
        // L-5.12-6 to L-5.12-8, L-5.12-13
        var cases = Spec.Vectors("asks").GetProperty("services").EnumerateArray().ToList();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var name = c.GetProperty("name").GetString()!;
            var asks = c.GetProperty("asks");
            var (offers, answer) = (Words(c.GetProperty("offers"))!, Words(c.GetProperty("answer")));
            var expected = c.GetProperty("screen");
            foreach (var plan in new[]
            {
                AsksRules.PlanServices(JsonNode.Parse(asks.GetRawText()), offers, answer),
                AsksRules.PlanServices(Lantern.Asks.FromJson(asks), offers, answer),
            })
            {
                Assert.True(JsonNode.DeepEquals(JsonNode.Parse(expected.GetRawText()), plan.Screen?.ToJson()), name);
                Assert.True(plan.Pair == c.GetProperty("pair").GetBoolean(), name);
                Assert.True(plan.Why == c.GetProperty("why").GetString(), name);
                Assert.Equal(Words(c.GetProperty("agreed_services")), plan.AgreedServices);
            }
        }
    }

    [Fact]
    public void ServicesAreNotAMemberOfALaterVersion()
    {
        // L-5.10-71 is for what a client does not know: `services` it reads, and telemetry's plan goes on.
        Assert.True(AsksRules.Read(Both()) is { Required.Count: 0, Proposed.Count: 0, Older: false });
        Assert.True(AsksRules.Plan(Both(), ["system"]).Pair);
        Assert.True(AsksRules.PlanServices(new JsonObject { ["services"] = "all of them" }, ["saves"]).Pair);
        Assert.True(AsksRules.PlanServices(new JsonObject { ["services"] = new JsonObject { ["required"] = "saves" } }, ["saves"]).Pair);
        var hello = Handshake.FromJson(JsonSerializer.SerializeToElement(JsonNode.Parse(Say.Handshake(o => o["asks"] = Both()))));
        Assert.Equal(["app_backups"], AsksRules.PlanServicesOf(hello, ["app_backups"]).Screen!.Required);
    }

    // The client.

    private static FakeTransport Fake(JsonObject? asks = null, bool? savesNew = null) => new(r =>
    {
        if (r.Url.EndsWith("/.well-known/lantern", StringComparison.Ordinal))
        {
            return Say.Json(200, Say.Handshake(o =>
            {
                o["features"]!["saves"] = 1;
                if (asks is not null)
                {
                    o["asks"] = asks.DeepClone();
                }

                if (savesNew is { } taken)
                {
                    o["limits"]!["saves_new"] = taken;
                }
            }));
        }

        Assert.EndsWith("/pairing", r.Url, StringComparison.Ordinal); // nothing else should leave
        return Say.Json(200, Say.PairingCode());
    });

    private static PairOptions Agreed(params string[]? services) => new() { Bearer = true, AgreedServices = services };

    private static JsonObject Body(FakeTransport t) => Shelf.Body(t.Requests[^1]).AsObject();

    [Fact]
    public async Task AgreedServicesGoToAServerThatRequiresAndToNoOther()
    {
        // L-5.12-8: only the required services whose scope is asked for
        var t = Fake(Both());
        var client = Shelf.Client(t);
        await client.PairAsync("Lea's Switch", ["library", "app_backups", "saves"], Agreed("saves", "app_backups"));
        Assert.Equal("""["app_backups"]""", Body(t)["agreed_services"]!.ToJsonString());
        await client.PairAsync("Lea's Switch", Saving, Agreed("saves")); // the required one is not asked
        Assert.False(Body(t).ContainsKey("agreed_services"));
        foreach (var asks in new[] { null, Asked([], "saves") })
        {
            t = Fake(asks);
            await Shelf.Client(t).PairAsync("Lea's Switch", Saving, Agreed("saves"));
            Assert.False(Body(t).ContainsKey("agreed_services"));
        }
    }

    [Theory]
    [InlineData("not-asked", "refused")]
    [InlineData("refused", "refused")]
    [InlineData("a-later-service", "older")]
    public async Task NoCodeIsAskedForWithoutARequiredService(string which, string why)
    {
        // L-5.12-7, L-5.12-13
        var (asks, agreed) = which switch
        {
            "not-asked" => (Both(), (string[]?)null),
            "refused" => (Both(), ["saves"]),
            _ => (Asked(["wishes"]), ["wishes"]),
        };
        var t = Fake(asks);
        var error = await Assert.ThrowsAsync<NotAgreedException>(
            () => Shelf.Client(t).PairAsync("Lea's Switch", ["library", "app_backups"], Agreed(agreed)));
        Assert.Equal(why, error.Why);
        Assert.Equal(["/.well-known/lantern"], t.Requests.Select(Shelf.Path));
    }

    [Fact]
    public async Task NoSaveIsSentToAServerClosedToNewOnes()
    {
        // L-9.1-5
        var t = Fake(savesNew: false);
        var client = Shelf.Client(t);
        Assert.False(await client.SavesOpenAsync());
        Func<Task>[] sends =
        [
            () => client.SaveUploadAsync(Title, Zip),
            () => client.UploadStartAsync(Title, Zip),
            () => client.SaveUploadResumableAsync(Title, Zip),
        ];
        foreach (var send in sends)
        {
            var error = await Assert.ThrowsAsync<DocumentException>(send);
            Assert.Contains("no more saves", error.Message, StringComparison.Ordinal);
        }

        await Assert.ThrowsAsync<DocumentException>(() => Shelf.Client(Fake(savesNew: false)).SaveUploadAsync(Title, Zip)); // before any handshake
        Assert.Equal(["/.well-known/lantern"], t.Requests.Select(Shelf.Path));
        Assert.True(await Shelf.Client(Fake()).SavesOpenAsync());
    }

    // The server.

    private sealed class Home
    {
        private readonly MemoryTokens _tokens = new();

        public Home(Func<ServerOptions, ServerOptions>? change = null)
        {
            foreach (var name in new[] { "lea", "noa" })
            {
                Accounts.Insert(new AccountInfo(name, Everything));
            }

            var options = Served.Options() with
            {
                Auth = new ServerAuth(Accounts, _tokens) { BearerOnly = true, Admin = Accounts },
                Saves = new SaveOptions(new MemorySaves()),
                AppBackups = new AppBackupOptions(new MemoryAppBackups()) { Mode = AppBackupsMode.Open },
            };
            Server = new LanternServer(DemoLibrary.Create(), change?.Invoke(options) ?? options);
        }

        public MemoryAccounts Accounts { get; } = new();

        public LanternServer Server { get; }

        public static async Task<Home> WithTokenAsync(Func<ServerOptions, ServerOptions>? change = null)
        {
            var home = new Home(change);
            await home._tokens.InsertAsync(
                TokenStore.Hash("fictional-token"),
                new TokenRecord { Id = "d_1", Account = "lea", Device = "Deck", Scopes = Everything, Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
            return home;
        }

        public async Task<ServerTelemetryTests.Answer> AskAsync(
            string method, string path, byte[]? body = null, string type = "application/json", bool token = false)
        {
            var headers = new Headers().Set("Host", "127.0.0.1");
            if (token)
            {
                headers.Set("Authorization", "Bearer fictional-token");
            }

            if (body is not null)
            {
                headers.Set("Content-Type", type);
                headers.Set("Content-Digest", Digests.FormatDigest(Convert.ToHexStringLower(SHA256.HashData(body))));
            }

            var reply = await Server.HandleAsync(new ServerRequest(method, path.StartsWith("/.", StringComparison.Ordinal) ? path : DemoLibrary.Base + "/v1" + path)
            {
                Query = path.StartsWith("/saves/", StringComparison.Ordinal) ? "platform=switch" : string.Empty,
                Headers = headers,
                Body = body ?? [],
                Remote = "127.0.0.1",
            });
            return new ServerTelemetryTests.Answer(reply.Status, Encoding.UTF8.GetString(await reply.BytesAsync()));
        }

        public Task<ServerTelemetryTests.Answer> PairAsync(JsonObject body) => AskAsync("POST", "/pairing", Encoding.UTF8.GetBytes(body.ToJsonString()));

        public async Task<JsonObject> HelloAsync(bool token = false) => (await AskAsync("GET", "/.well-known/lantern", token: token)).Json;
    }

    private static JsonObject Request(string[] scopes) => new() { ["schema"] = 1, ["device"] = "Deck", ["scopes"] = List(scopes) };

    private static readonly Dictionary<string, ServiceLevel> Levels = new() { ["app_backups"] = ServiceLevel.Required, ["saves"] = ServiceLevel.Proposed };

    [Fact]
    public async Task AsksSaysTheServicesOfferedAndOpen()
    {
        // L-4.2-19, L-5.12-1: nothing until the owner sets it, and never a service that takes nothing new
        var home = new Home();
        Assert.False((await home.HelloAsync()).ContainsKey("asks"));
        Assert.Empty(home.Server.Services);
        home.Server.Services = Levels;
        var hello = await home.HelloAsync();
        Assert.True(JsonNode.DeepEquals(Both(), hello["asks"]), hello.ToJsonString());
        Assert.Empty(Schemas.Validate("handshake", JsonSerializer.SerializeToElement(hello)));
        home.Server.AppBackupsMode = AppBackupsMode.Closed;
        home.Server.SavesNew = false;
        Assert.False((await home.HelloAsync()).ContainsKey("asks"));
        home.Server.Services = new Dictionary<string, ServiceLevel> { ["saves"] = ServiceLevel.Optional };
        Assert.Empty(home.Server.Services);
    }

    [Theory]
    [InlineData("telemetry", ServiceLevel.Required)]
    [InlineData("messages", ServiceLevel.Proposed)]
    [InlineData("wishes", ServiceLevel.Optional)]
    [InlineData("saves", (ServiceLevel)7)]
    public void LevelsThatDoNotStandAreRefused(string name, ServiceLevel level)
    {
        var levels = new Dictionary<string, ServiceLevel> { [name] = level };
        Assert.Throws<DocumentException>(() => new Home(o => o with { Services = levels }));
        Assert.Throws<DocumentException>(() => new Home().Server.Services = levels);
    }

    [Fact]
    public void AServiceWithoutItsStoreIsNeitherProposedNorRequired()
    {
        var levels = new Dictionary<string, ServiceLevel> { ["saves"] = ServiceLevel.Required };
        Assert.Throws<DocumentException>(() => new Home(o => o with { Saves = null, Services = levels }));
    }

    [Fact]
    public async Task WhatAPairingRequestLacksOfTheServicesIsWhatTheVectorsSay()
    {
        // L-5.12-9
        var cases = Spec.Vectors("asks").GetProperty("service_requests").EnumerateArray().ToList();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var name = c.GetProperty("name").GetString()!;
            var required = Words(c.GetProperty("required"))!;
            var home = new Home(o => o with { Services = required.ToDictionary(s => s, _ => ServiceLevel.Required) });
            var request = Request([.. Words(c.GetProperty("scopes"))!]);
            var agreed = Words(c.GetProperty("agreed_services"));
            if (agreed is not null)
            {
                request["agreed_services"] = List([.. agreed]);
            }

            var answer = await home.PairAsync(request);
            Assert.True(answer.Status == c.GetProperty("status").GetInt32(), name + ": " + answer.Text);
            if (Words(c.GetProperty("lacks"))!.Count > 0)
            {
                Assert.Equal("agreement_required", answer.Code);
                Assert.Equal((await home.HelloAsync())["asks"]!.ToJsonString(), answer.Json["asks"]!.ToJsonString());
                Assert.Empty(Schemas.Validate("problem", answer.Element));
                Assert.Empty(home.Server.PendingPairings());
            }
            else
            {
                Assert.Equal(required.Where(s => agreed?.Contains(s) == true), home.Server.PendingPairings().Single().AgreedServices);
            }
        }
    }

    [Fact]
    public async Task AnInvitationIsNotSpentAndTheApproverReadsWhatWasAgreed()
    {
        // L-5.12-9: refused before the invitation is spent; /v1/admin/pairings says agreed_services
        var home = await Home.WithTokenAsync(o => o with { Services = new Dictionary<string, ServiceLevel> { ["saves"] = ServiceLevel.Required } });
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        await home.Accounts.CreateInvitationAsync(new AccountInvitation
        {
            Id = "i_1",
            Code = "ABCDEFGHJKLMNPQR",
            User = "lea",
            Scopes = Saving,
            Expires = now + 3600,
            Devices = 1,
            Created = now,
        });
        var invited = Request(Saving);
        invited["invitation"] = "ABCDEFGHJKLMNPQR";
        Assert.Equal(403, (await home.PairAsync(invited)).Status);
        Assert.Equal(0, (await home.Accounts.InvitationsAsync()).Single().Used);
        invited["agreed_services"] = List("saves");
        Assert.Equal(200, (await home.PairAsync(invited)).Status);
        Assert.Equal(1, (await home.Accounts.InvitationsAsync()).Single().Used);

        foreach (var bad in new JsonNode[] { "saves", new JsonArray(1) })
        {
            var wrong = Request(Saving);
            wrong["agreed_services"] = bad;
            Assert.Equal(400, (await home.PairAsync(wrong)).Status);
        }

        var plain = Request(Saving);
        plain["agreed_services"] = List("saves", "wishes");
        Assert.Equal(200, (await home.PairAsync(plain)).Status);
        var listed = await home.AskAsync("GET", "/admin/pairings", token: true);
        Assert.Empty(Schemas.Validate("admin-pairings", listed.Element));
        Assert.Equal("""["saves"]""", listed.Json["items"]!.AsArray().Single()!["agreed_services"]!.ToJsonString());
    }

    [Fact]
    public async Task APairedDeviceIsNeverHeldForAService()
    {
        // L-5.12-10
        var home = await Home.WithTokenAsync(o => o with { Services = Levels });
        Assert.Equal(200, (await home.AskAsync("GET", "/apps", token: true)).Status);
        Assert.Empty(await home.Server.HeldDevicesAsync());
    }

    [Fact]
    public async Task SavesClosedToNewOnesAreStillListed()
    {
        // L-9.1-4: the family stays, a save sent either way gets 403, those kept are listed
        var home = await Home.WithTokenAsync(o => o with { Saves = new SaveOptions(new MemorySaves()) { TakesNew = false } });
        Assert.False(home.Server.SavesNew);
        var hello = await home.HelloAsync(token: true);
        Assert.Equal(1, (int)hello["features"]!["saves"]!);
        Assert.False((bool)hello["limits"]!["saves_new"]!);
        var upload = Encoding.UTF8.GetBytes(new JsonObject { ["schema"] = 1, ["size"] = 1, ["sha256"] = new string('0', 64) }.ToJsonString());
        foreach (var answer in new[]
        {
            await home.AskAsync("POST", "/saves/" + Title, Zip, "application/zip", token: true),
            await home.AskAsync("POST", "/saves/" + Title + "/uploads", upload, token: true),
        })
        {
            Assert.True((answer.Status, answer.Code) == (403, "forbidden"), answer.Text);
        }

        Assert.Equal(200, (await home.AskAsync("GET", "/saves", token: true)).Status);
        home.Server.SavesNew = true;
        Assert.False((await home.HelloAsync(token: true))["limits"]!.AsObject().ContainsKey("saves_new"));
        Assert.Equal(201, (await home.AskAsync("POST", "/saves/" + Title, Zip, "application/zip", token: true)).Status);
    }
}
