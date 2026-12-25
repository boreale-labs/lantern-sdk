// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>One's own account and its activity (SPEC.md § 5.8), and messages with the administrators (§ 5.9): the server, called directly.</summary>
public sealed class ServerAccountTests
{
    private const string Game = "0100AB1200010000";
    private const string Unknown = "0500ABCDEF120000";
    private const string Current = "/account/devices/current";
    private const long Start = 1_798_000_000;

    private static readonly string[] All = ["library", "saves", "requests", "account", "messages"];

    private static int _ids;

    internal static string Cid() => "client-id-" + Interlocked.Increment(ref _ids).ToString("D10", CultureInfo.InvariantCulture);

    internal sealed record Answer(ServerReply Reply, JsonObject? Json)
    {
        public int Status => Reply.Status;

        public string? Code => (string?)Json?["code"];

        public JsonArray Items => Json!["items"]!.AsArray();

        public IEnumerable<string> Each(string name) => Items.Select(i => (string)i![name]!);
    }

    /// <summary>A server with two accounts, <c>lea</c> and <c>noa</c>, each with a device, and an administrator, <c>ada</c>.</summary>
    internal sealed class Desk
    {
        private int _devices;

        private Desk(ServerOptions options)
        {
            Server = new LanternServer(Library, options with
            {
                Auth = new ServerAuth(Accounts, Tokens) { BearerOnly = true, Admin = Accounts },
                Clock = () => Now,
            });
        }

        public long Now { get; set; } = Start;

        public MemoryAccounts Accounts { get; } = new();

        public MemoryTokens Tokens { get; } = new();

        public LanternServer Server { get; }

        public MemoryLibrary Library { get; } = DemoLibrary.Create();

        public Dictionary<string, string> Ids { get; } = [];

        public static ServerOptions Options() => Served.Options() with
        {
            Saves = new SaveOptions(new MemorySaves()),
            Requests = new MemoryRequests(),
            Activity = new MemoryActivity(),
            Messages = new MemoryMessages(),
            Events = new EventOptions(),
        };

        public static async Task<Desk> CreateAsync(ServerOptions? options = null)
        {
            var desk = new Desk(options ?? Options());
            foreach (var (name, scopes) in new[] { ("lea", All), ("noa", All), ("ada", ["library", "admin"]) })
            {
                desk.Accounts.Insert(new AccountInfo(name, scopes));
                await desk.PairAsync(name, name, scopes);
            }

            return desk;
        }

        public async Task PairAsync(string user, string device, string[]? scopes = null, ClientApp? app = null, RatingCap? cap = null)
        {
            Ids[device] = "d_" + (++_devices).ToString(CultureInfo.InvariantCulture);
            await Tokens.InsertAsync(
                TokenStore.Hash("et_" + device),
                new TokenRecord { Id = Ids[device], Account = user, Device = device, Scopes = scopes ?? All, Created = Now, App = app, RatingCap = cap });
        }

        public Task<Answer> AskAsync(string? device, string method, string path, JsonObject? body = null, params (string, string)[] more) =>
            SendAsync(device, method, path, body is null ? [] : Encoding.UTF8.GetBytes(body.ToJsonString()), body is null ? more : [("Content-Type", "application/json"), .. more]);

        public async Task<Answer> SendAsync(string? device, string method, string path, byte[] bytes, params (string, string)[] more)
        {
            var cut = path.IndexOf('?', StringComparison.Ordinal);
            var headers = new Headers().Set("Host", "127.0.0.1");
            if (device is not null)
            {
                headers.Set("Authorization", "Bearer et_" + device);
            }

            foreach (var (name, value) in more)
            {
                headers.Set(name, value);
            }

            var reply = await Server.HandleAsync(new ServerRequest(method, DemoLibrary.Base + "/v1" + (cut < 0 ? path : path[..cut]))
            {
                Query = cut < 0 ? string.Empty : path[(cut + 1)..],
                Headers = headers,
                Body = bytes,
                Remote = "127.0.0.1",
            });
            var text = reply.Headers["Content-Type"]?.Contains("json", StringComparison.Ordinal) == true ? await reply.BytesAsync() : [];
            return new Answer(reply, text.Length == 0 ? null : JsonNode.Parse(text)!.AsObject());
        }

        public Task<Answer> WriteAsync(string device = "lea", string? body = "Hello", JsonObject? more = null) =>
            AskAsync(device, "POST", "/messages", Note(body, more));

        public Task<Answer> ReplyAsync(string body, JsonObject more) => AskAsync("ada", "POST", "/admin/messages", Note(body, more));

        private static JsonObject Note(string? body, JsonObject? more)
        {
            var o = new JsonObject { ["schema"] = 1, ["client_id"] = Cid(), ["body"] = body };
            foreach (var (key, value) in more ?? [])
            {
                o[key] = value?.DeepClone();
            }

            return o;
        }
    }

    internal static string Time(long seconds) =>
        DateTimeOffset.FromUnixTimeSeconds(seconds).ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

    private static T Read<T>(Answer answer, Func<JsonElement, T> from) => from(JsonSerializer.SerializeToElement(answer.Json));

    // The account (SPEC.md § 5.8).

    // L-5.8-1, L-5.8-2
    [Fact]
    public async Task TheAccountAndWhatEachScopeReadsOfIt()
    {
        var desk = await Desk.CreateAsync();
        await desk.PairAsync("lea", "phone", ["library"]);
        var whole = Read(await desk.AskAsync("lea", "GET", "/account"), e => AccountDetails.FromJson(e));
        Assert.Equal(("lea", "active"), (whole.Name, whole.State));
        Assert.Equal(All, whole.Scopes!);
        Assert.True(whole.Device.Current);
        var totals = whole.Totals;
        Assert.Equal((2, 0, 0, 0, 0), (totals.Devices, totals.Saves, totals.Requests, totals.Messages, totals.Unread));

        var little = (await desk.AskAsync("phone", "GET", "/account")).Json!;
        Assert.False(little.ContainsKey("scopes"));
        Assert.Empty(little["totals"]!.AsObject());
        var features = (await desk.AskAsync("phone", "GET", string.Empty)).Json!["features"]!;
        Assert.Equal((1, 0), ((int)features["account"]!, (int)features["messages"]!));
        Assert.Equal("forbidden", (await desk.AskAsync("phone", "GET", "/account/devices")).Code);
        Assert.Equal("forbidden", (await desk.AskAsync("phone", "GET", "/account/activity")).Code);
        Assert.Equal("unauthorized", (await desk.AskAsync(null, "GET", "/account")).Code);
    }

    // L-5.8-3, L-5.8-4: with when each came, to the minute, and the stricter of two rating caps
    [Fact]
    public async Task TheDevicesAreTheAccountsOwn()
    {
        var desk = await Desk.CreateAsync();
        desk.Accounts.Insert(new AccountInfo("lea", All) { RatingCap = new RatingCap { Age = 7 } });
        await desk.PairAsync("lea", "phone", app: new ClientApp { Name = "Paper Shelf", Version = "2.1.0" }, cap: new RatingCap { Age = 12 });
        var answer = await desk.AskAsync("lea", "GET", "/account/devices");
        var page = Read(answer, e => AccountDevices.FromJson(e));
        Assert.Equal(2, page.Total);
        var phone = page.Items.Single(d => d.Device == "phone");
        var console = page.Items.Single(d => d.Device == "lea");
        Assert.True(console.Current);
        Assert.Null(phone.Current);
        Assert.Equal(("Paper Shelf", "2.1.0"), (phone.App!.Name, phone.App.Version));
        Assert.Equal(7, phone.RatingCap!.Age);
        Assert.Null(phone.LastUsed);
        Assert.Equal(Time(Start / 60 * 60), console.LastUsed);
        foreach (var name in new[] { "key", "remote", "address", "user", "account" })
        {
            Assert.All(answer.Items, d => Assert.False(d!.AsObject().ContainsKey(name)));
        }
    }

    // L-5.8-5
    [Fact]
    public async Task ANameThatIsNotOneIsRefused()
    {
        var desk = await Desk.CreateAsync();
        JsonNode?[] bad = [null, "", "  ", "a\nb", new string('é', 257), 3];
        foreach (var name in bad)
        {
            var answer = await desk.AskAsync("lea", "PATCH", Current, new JsonObject { ["schema"] = 1, ["device"] = name });
            Assert.Equal((400, "bad_request"), (answer.Status, answer.Code));
        }
    }

    [Fact]
    public async Task ADeviceIsRenamedAndSaysItsApp()
    {
        var desk = await Desk.CreateAsync();
        var body = new JsonObject { ["schema"] = 1, ["device"] = "Living room", ["app"] = new JsonObject { ["name"] = "Paper Shelf", ["version"] = "3" } };
        var changed = Read(await desk.AskAsync("lea", "PATCH", Current, body), e => AccountDevice.FromJson(e));
        Assert.Equal((desk.Ids["lea"], "Living room", "3", true), (changed.Id, changed.Device, changed.App!.Version, changed.Current));

        // What is not named stays
        body.Remove("app");
        body["device"] = "Den";
        changed = Read(await desk.AskAsync("lea", "PATCH", Current, body), e => AccountDevice.FromJson(e));
        Assert.Equal(("Den", "3"), (changed.Device, changed.App!.Version));
    }

    // L-5.8-6, L-5.8-7: the token at once, a frozen account's too; nothing else
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SigningOut(bool frozen)
    {
        var desk = await Desk.CreateAsync();
        await desk.PairAsync("lea", "phone");
        if (frozen)
        {
            desk.Accounts.SetFrozen("lea", true);
            Assert.Equal("account_frozen", (await desk.AskAsync("lea", "GET", "/account")).Code);
        }

        Assert.Equal(204, (await desk.AskAsync("lea", "DELETE", Current)).Status);
        Assert.Equal("unauthorized", (await desk.AskAsync("lea", "DELETE", Current)).Code);
        Assert.Equal(["phone"], (await desk.Tokens.ListAsync()).Where(t => t.Record.Account == "lea").Select(t => t.Record.Device));
        Assert.Equal("unauthorized", (await desk.AskAsync(null, "DELETE", Current)).Code);
    }

    // L-5.8-10, L-5.8-11, L-5.8-14: a file read in two ranges once, a HEAD never, the newest first
    [Fact]
    public async Task TheActivityOfEveryDevice()
    {
        var desk = await Desk.CreateAsync();
        await desk.PairAsync("lea", "phone");
        var app = (await desk.Library.AppsAsync()).First(a => a.Platform == "switch");
        var file = app.File[(DemoLibrary.Base + "/v1").Length..];
        Assert.Equal(200, (await desk.AskAsync("lea", "HEAD", file)).Status);
        Assert.Empty((await desk.AskAsync("lea", "GET", "/account/activity")).Items);
        foreach (var part in new[] { "bytes=0-3", "bytes=4-7" })
        {
            Assert.Equal(206, (await desk.AskAsync("lea", "GET", file, null, ("Range", part))).Status);
        }

        var wanted = new JsonObject { ["schema"] = 1, ["platform"] = "switch", ["title_id"] = Unknown };
        Assert.Equal(201, (await desk.AskAsync("lea", "POST", "/requests", wanted)).Status);
        Assert.True(await desk.Server.RevokeDeviceAsync(desk.Ids["phone"]));
        Assert.False(await desk.Server.RevokeDeviceAsync(desk.Ids["phone"]));
        var page = Read(await desk.AskAsync("lea", "GET", "/account/activity"), e => AccountActivity.FromJson(e));
        Assert.Equal(["signed_out", "request", "download"], page.Items.Select(i => i.Kind));
        Assert.Equal(("phone", app.TitleId), (page.Items[0].Device, page.Items[2].TitleId));
        Assert.Empty((await desk.AskAsync("noa", "GET", "/account/activity")).Items);
        Assert.Equal(204, (await desk.AskAsync("lea", "DELETE", "/account/activity")).Status);
        Assert.Equal(0, (int)(await desk.AskAsync("lea", "GET", "/account/activity")).Json!["total"]!);
    }

    // L-5.8-12, L-5.8-13
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheActivityGoesInTimeAndWithTheAccount(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Activity;
        var desk = await Desk.CreateAsync(Desk.Options() with { Activity = store, ActivityDays = 2 });
        Assert.Equal(2, (int)(await desk.AskAsync("lea", "GET", string.Empty)).Json!["limits"]!["activity_days"]!);
        foreach (var (days, title) in new[] { (3, Game), (1, Unknown) })
        {
            await store.AddAsync(
                new StoredActivity("a_" + days.ToString(CultureInfo.InvariantCulture), "lea", "download", Start - (days * 86400), "x", "d_x") { Platform = "switch", TitleId = title }, 0);
        }

        Assert.Equal(["a_1"], (await desk.AskAsync("lea", "GET", "/account/activity")).Each("id"));

        // What the cap hides stays hidden
        await desk.PairAsync("lea", "child", cap: new RatingCap { Age = 3, Unrated = "hide" });
        Assert.Empty((await desk.AskAsync("child", "GET", "/account/activity")).Items);
        await desk.Server.DeleteAccountAsync("lea");
        Assert.Empty(await store.ActivityAsync("lea", 0));
    }

    // L-5.8-12: the family is there, 0 days, an empty list; and the messages are not
    [Fact]
    public async Task NothingIsKeptWithoutAStore()
    {
        var desk = await Desk.CreateAsync(Served.Options());
        var hello = (await desk.AskAsync("lea", "GET", string.Empty)).Json!;
        Assert.Equal(0, (int)hello["limits"]!["activity_days"]!);
        Assert.Equal((1, 0), ((int)hello["features"]!["account"]!, (int)hello["features"]!["messages"]!));
        Assert.False(hello["limits"]!.AsObject().ContainsKey("message_size"));
        Assert.Equal(404, (await desk.AskAsync("lea", "GET", "/messages")).Status);
        Assert.Empty((await desk.AskAsync("lea", "GET", "/account/activity")).Items);
        Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), Served.Options() with { Messages = new MemoryMessages() }));
        Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), Served.Options() with { ActivityDays = 91 }));
    }

    // Messages (SPEC.md § 5.9).

    // L-5.9-1, L-5.9-4, L-5.9-5, L-5.9-7, L-5.9-14: what each side sees of a conversation
    [Fact]
    public async Task AConversation()
    {
        var desk = await Desk.CreateAsync();
        const string Text = "Is Frostline Tales coming?\n<b>Thanks</b> \u202e!";
        var sent = await desk.WriteAsync(body: Text, more: new JsonObject
        {
            ["language"] = "en",
            ["level"] = "important",
            ["author"] = "Ada",
            ["device"] = "forged",
            ["announcement"] = true,
        });
        Assert.Equal(201, sent.Status);
        var mine = sent.Json!;
        Assert.Equal((Text, "lea", "account"), ((string?)mine["body"], (string?)mine["device"], (string?)mine["from"]));
        Assert.DoesNotContain(mine, p => p.Key is "level" or "author" or "announcement" or "read" or "user");
        var id = (string)mine["id"]!;

        var back = (await desk.ReplyAsync("Next week.", new JsonObject { ["user"] = "lea", ["reply_to"] = id, ["author"] = "Ada" })).Json!;
        Assert.Equal(("lea", "info"), ((string?)back["user"], (string?)back["level"]));
        Assert.False(back.ContainsKey("read"));
        var answer = (string)back["id"]!;
        var page = Read(await desk.AskAsync("lea", "GET", "/messages"), e => Messages.FromJson(e));
        Assert.Equal([answer, id], page.Items.Select(m => m.Id));
        Assert.Equal(1, page.Unread);
        Assert.False(page.Items[0].IsRead);
        Assert.Null(page.Items[0].User);
        foreach (var upTo in new[] { answer, id }) // never back
        {
            Assert.Equal(204, (await desk.AskAsync("lea", "POST", "/messages/read", new JsonObject { ["schema"] = 1, ["up_to"] = upTo })).Status);
            Assert.Equal(0, (int)(await desk.AskAsync("lea", "GET", "/messages")).Json!["unread"]!);
        }

        Assert.Equal(["lea", "lea"], (await desk.AskAsync("ada", "GET", "/admin/messages")).Each("user"));
        Assert.Empty((await desk.AskAsync("ada", "GET", "/admin/messages?user=nobody")).Items);
        Assert.Empty((await desk.AskAsync("noa", "GET", "/messages")).Items);
        Assert.Equal("not_found", (await desk.AskAsync("noa", "DELETE", "/messages/" + id)).Code);
        Assert.Equal("forbidden", (await desk.AskAsync("noa", "GET", "/admin/messages")).Code);
        Assert.Equal("forbidden", (await desk.AskAsync("ada", "GET", "/messages")).Code);
    }

    public static TheoryData<string, int, string> Refused => new()
    {
        { """{"client_id": "short"}""", 400, "bad_request" },
        { """{"client_id": null}""", 400, "bad_request" },
        { """{"body": " \n "}""", 400, "bad_request" },
        { """{"body": "a\tb"}""", 400, "bad_request" },
        { """{"body": "a\u0085b"}""", 400, "bad_request" },
        { """{"body": 3}""", 400, "bad_request" },
        { $$"""{"body": "{{new string('é', 1025)}}"}""", 413, "too_large" },
        { $$"""{"body": "{{new string('a', 5000)}}"}""", 413, "too_large" },
        { """{"language": "not a tag"}""", 400, "bad_request" },
        { """{"reply_to": "m_unknown"}""", 400, "bad_request" },
        { """{"subject": {"kind": "title", "platform": "switch"}}""", 400, "bad_request" },
        { """{"subject": {"kind": "title", "platform": "switch", "title_id": "zz"}}""", 400, "bad_request" },
        { """{"subject": "a game"}""", 400, "bad_request" },
    };

    // L-5.9-6: its size in bytes of UTF-8, its form, what it names
    [Theory]
    [MemberData(nameof(Refused))]
    public async Task AMessageRefused(string change, int status, string code)
    {
        var desk = await Desk.CreateAsync();
        var answer = await desk.WriteAsync(more: JsonNode.Parse(change)!.AsObject());
        Assert.Equal((status, code), (answer.Status, answer.Code));
    }

    [Fact]
    public async Task TheLongestMessageGoes()
    {
        var desk = await Desk.CreateAsync();
        Assert.Equal(2048, (int)(await desk.AskAsync("lea", "GET", string.Empty)).Json!["limits"]!["message_size"]!);
        Assert.Equal(201, (await desk.WriteAsync(body: new string('é', 1024))).Status);
    }

    // L-5.9-9, L-5.9-10, L-5.9-13: one message, nothing counted; another content is a conflict
    [Fact]
    public async Task AMessageSentAgain()
    {
        var desk = await Desk.CreateAsync(Desk.Options() with { MessageLimits = new MessageLimits { PerMinute = 2 } });
        var again = new JsonObject { ["client_id"] = Cid() };
        var first = await desk.WriteAsync(more: again);
        for (var i = 0; i < 3; i++)
        {
            var same = await desk.WriteAsync(more: again);
            Assert.Equal(200, same.Status);
            Assert.True(JsonNode.DeepEquals(first.Json, same.Json));
        }

        Assert.Equal("conflict", (await desk.WriteAsync(body: "Else", more: again)).Code);
        Assert.Equal(201, (await desk.WriteAsync("noa", more: again)).Status); // another account's own
        Assert.Equal(201, (await desk.WriteAsync()).Status);
        var late = await desk.WriteAsync();
        Assert.Equal((429, "slow_down"), (late.Status, late.Code));
        Assert.True(int.Parse(late.Reply.Headers["Retry-After"]!, CultureInfo.InvariantCulture) > 0);
        Assert.Equal(200, (await desk.WriteAsync(more: again)).Status);
        desk.Now += 61;
        Assert.Equal(201, (await desk.WriteAsync()).Status);
    }

    // L-5.9-15, L-5.9-16, L-5.9-17, L-5.9-19: to those there are, removed by each for itself, gone when it expires
    [Fact]
    public async Task AnAnnouncement()
    {
        var desk = await Desk.CreateAsync();
        var said = (await desk.ReplyAsync("Maintenance tonight", new JsonObject { ["everyone"] = true, ["level"] = "important", ["expires"] = Time(Start + 3600) })).Json!;
        Assert.True((bool)said["announcement"]!);
        Assert.False(said.ContainsKey("user"));
        Assert.Equal(Time(Start + 3600), (string?)said["expires"]);
        var path = "/messages/" + (string)said["id"]!;
        desk.Accounts.Insert(new AccountInfo("late", All));
        await desk.PairAsync("late", "late");
        Assert.Empty((await desk.AskAsync("late", "GET", "/messages")).Items);
        Assert.Equal([(string)said["id"]!], (await desk.AskAsync("noa", "GET", "/messages")).Each("id"));
        Assert.Equal(204, (await desk.AskAsync("lea", "DELETE", path)).Status);
        Assert.Equal("not_found", (await desk.AskAsync("lea", "DELETE", path)).Code);
        Assert.Single((await desk.AskAsync("noa", "GET", "/messages")).Items);
        Assert.Empty((await desk.AskAsync("ada", "GET", "/admin/messages?user=noa")).Items);
        desk.Now += 3600;
        Assert.Empty((await desk.AskAsync("noa", "GET", "/messages")).Items);
    }

    [Theory]
    [InlineData("""{}""")]
    [InlineData("""{"user": "lea", "everyone": true}""")]
    [InlineData("""{"everyone": false}""")]
    [InlineData("""{"user": "nobody"}""")]
    [InlineData("""{"user": "lea", "level": "urgent"}""")]
    [InlineData("""{"user": "lea", "expires": "2020-01-01T00:00:00Z"}""")]
    [InlineData("""{"user": "lea", "expires": "tomorrow"}""")]
    [InlineData("""{"user": "lea", "author": "a\nb"}""")]
    [InlineData("""{"everyone": true, "reply_to": "m_x"}""")]
    public async Task AnAdministratorsMessageRefused(string bad)
    {
        var desk = await Desk.CreateAsync();
        Assert.Equal("bad_request", (await desk.ReplyAsync("Hello back", JsonNode.Parse(bad)!.AsObject())).Code);
    }

    // L-5.9-12, L-5.9-20: a name for who may read it; nothing of a game the cap hides, in the library or not
    [Fact]
    public async Task ASubjectAndARatingCap()
    {
        var desk = await Desk.CreateAsync();
        await desk.PairAsync("lea", "child", cap: new RatingCap { Age = 3, Unrated = "hide" });
        await desk.PairAsync("lea", "mail", ["messages"]);
        JsonObject Subject(string title) => new() { ["kind"] = "title", ["platform"] = "switch", ["title_id"] = title };
        var named = (await desk.WriteAsync(more: new JsonObject { ["subject"] = Subject(Game) })).Json!["subject"]!;
        Assert.Equal((Game, "Lumen Drift"), ((string?)named["title_id"], (string?)named["name"]));
        var other = (await desk.WriteAsync(more: new JsonObject { ["subject"] = Subject(Unknown) })).Json!["subject"];
        Assert.True(JsonNode.DeepEquals(Subject(Unknown), other));
        var later = await desk.WriteAsync(more: new JsonObject { ["subject"] = new JsonObject { ["kind"] = "album", ["id"] = "x" } });
        Assert.Equal(201, later.Status);
        Assert.False(later.Json!.ContainsKey("subject"));
        Assert.All((await desk.AskAsync("child", "GET", "/messages")).Items, m => Assert.False(m!.AsObject().ContainsKey("subject")));
        Assert.True(JsonNode.DeepEquals(Subject(Game), (await desk.AskAsync("mail", "GET", "/messages")).Items[2]!["subject"]));
    }

    // L-5.9-19
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MessagesAreErasedInTimeAndInNumber(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Messages;
        var desk = await Desk.CreateAsync(Desk.Options() with { Messages = store, MessageLimits = new MessageLimits { Kept = 2, Days = 1 } });
        foreach (var body in new[] { "one", "two", "three" })
        {
            await desk.WriteAsync(body: body);
        }

        Assert.Equal(["three", "two"], (await desk.AskAsync("lea", "GET", "/messages")).Each("body"));
        desk.Now += 86400;
        Assert.Empty((await desk.AskAsync("lea", "GET", "/messages")).Items);
        await desk.WriteAsync(body: "four");
        Assert.Equal(["four"], (await store.EveryAsync(null)).Select(m => m.Body));
        await desk.Server.DeleteAccountAsync("lea");
        Assert.Empty(await store.EveryAsync(null));
    }

    // L-5.9-18
    [Fact]
    public async Task TheLimitsGoToWhoWritesAndToTheAdministrators()
    {
        var desk = await Desk.CreateAsync();
        await desk.PairAsync("lea", "phone", ["library"]);
        string[] names = ["message_size", "messages_per_minute", "messages_per_day", "messages_kept", "message_days"];
        async Task<JsonObject> LimitsAsync(string device) => (await desk.AskAsync(device, "GET", string.Empty)).Json!["limits"]!.AsObject();
        var (writes, admin, neither) = (await LimitsAsync("lea"), await LimitsAsync("ada"), await LimitsAsync("phone"));
        Assert.All(names, n => Assert.True(writes.ContainsKey(n) && admin.ContainsKey(n) && !neither.ContainsKey(n)));
        MessageLimits[] bad = [new() { Size = 500 }, new() { Size = 5000 }, new() { PerMinute = 0 }, new() { Kept = 0 }, new() { Days = 366 }];
        foreach (var limits in bad)
        {
            await Assert.ThrowsAsync<DocumentException>(() => Desk.CreateAsync(Desk.Options() with { MessageLimits = limits }));
        }
    }

    // § 18.2: never the text; one's own count; whose conversation, for the administrators alone
    [Fact]
    public async Task TheEventTellsEachOnlyWhatItMayKnow()
    {
        var desk = await Desk.CreateAsync();
        async Task<string> SinceAsync() => Uri.EscapeDataString((string)(await desk.AskAsync("lea", "GET", "/changes")).Json!["since"]!);
        async Task CheckAsync(string since, string device, params string[] expected)
        {
            var events = (await desk.AskAsync(device, "GET", "/changes?wait=0&since=" + since)).Json!["events"]?.AsArray() ?? [];
            Assert.All(events, e => Assert.Equal("message", (string?)e!["event"]));
            Assert.Equal(expected.Length, events.Count);
            Assert.All(expected.Zip(events), p => Assert.True(JsonNode.DeepEquals(JsonNode.Parse(p.First), p.Second!["data"]), p.Second!["data"]!.ToJsonString()));
        }

        var since = await SinceAsync();
        var id = (string)(await desk.WriteAsync()).Json!["id"]!;
        await CheckAsync(since, "lea", $$"""{"schema":1,"id":"{{id}}","from":"account","unread":0}""");
        await CheckAsync(since, "ada", $$"""{"schema":1,"id":"{{id}}","from":"account","user":"lea"}""");
        await CheckAsync(since, "noa");

        since = await SinceAsync();
        id = (string)(await desk.ReplyAsync("Hello all", new JsonObject { ["everyone"] = true })).Json!["id"]!;
        await CheckAsync(since, "noa", $$"""{"schema":1,"id":"{{id}}","from":"server","level":"info","unread":1}""");
        await CheckAsync(since, "ada", $$"""{"schema":1,"id":"{{id}}","from":"server","level":"info"}""");

        since = await SinceAsync();
        await desk.AskAsync("lea", "POST", "/messages/read", new JsonObject { ["schema"] = 1, ["up_to"] = id });
        await CheckAsync(since, "lea", """{"schema":1,"unread":0}""");
        await CheckAsync(since, "ada");
        await CheckAsync(since, "noa");
    }

    // L-18.2-1: a backup of a title above the rating cap gives no event
    [Fact]
    public async Task ACapHidesTheBackupsOfTheTitlesAboveIt()
    {
        var desk = await Desk.CreateAsync();
        await desk.PairAsync("lea", "child", cap: new RatingCap { Age = 3 });
        var since = Uri.EscapeDataString((string)(await desk.AskAsync("lea", "GET", "/changes")).Json!["since"]!);
        byte[] archive = [.. "PK\u0003\u0004 a fictional archive"u8];
        foreach (var title in new[] { Game, Unknown })
        {
            var reply = await desk.Server.HandleAsync(new ServerRequest("POST", DemoLibrary.Base + "/v1/saves/" + title)
            {
                Query = "platform=switch",
                Headers = new Headers()
                    .Set("Host", "127.0.0.1")
                    .Set("Authorization", "Bearer et_lea")
                    .Set("Content-Type", "application/zip")
                    .Set("Content-Digest", "sha-256=:" + Convert.ToBase64String(SHA256.HashData(archive)) + ":"),
                Body = archive,
                Remote = "127.0.0.1",
            });
            Assert.Equal(201, reply.Status);
        }

        async Task<IEnumerable<string?>> SavedAsync(string device) =>
            (await desk.AskAsync(device, "GET", "/changes?wait=0&since=" + since)).Json!["events"]!.AsArray().Select(e => (string?)e!["data"]!["title_id"]);
        Assert.Equal([Game, Unknown], await SavedAsync("lea"));
        Assert.Equal([Unknown], await SavedAsync("child"));
    }

    // L-11-6, L-18.2-1: nor does a request of one, to an administrator either
    [Fact]
    public async Task ACapHidesTheRequestsOfTheTitlesAboveIt()
    {
        var desk = await Desk.CreateAsync();
        await desk.PairAsync("lea", "child", cap: new RatingCap { Age = 3 });
        await desk.PairAsync("ada", "boss", ["library", "admin"], cap: new RatingCap { Age = 3 });
        var since = Uri.EscapeDataString((string)(await desk.AskAsync("lea", "GET", "/changes")).Json!["since"]!);
        foreach (var title in new[] { Game, Unknown })
        {
            var made = await desk.AskAsync("lea", "POST", "/requests", new JsonObject { ["schema"] = 1, ["platform"] = "switch", ["title_id"] = title });
            Assert.Equal(201, made.Status);
            Assert.Equal(204, (await desk.AskAsync("lea", "DELETE", "/requests/" + (string)made.Json!["id"]!)).Status);
        }

        async Task<IEnumerable<string?>> AskedAsync(string device) =>
            (await desk.AskAsync(device, "GET", "/changes?wait=0&since=" + since)).Json!["events"]!.AsArray().Select(e => (string?)e!["data"]!["title_id"]);
        Assert.Equal([Game, Game, Unknown, Unknown], await AskedAsync("lea"));
        Assert.Equal([Game, Game, Unknown, Unknown], await AskedAsync("ada"));
        Assert.Equal([Unknown, Unknown], await AskedAsync("child"));
        Assert.Equal([Unknown, Unknown], await AskedAsync("boss"));
    }

    [Fact]
    public async Task AServersOwnPagesWrite()
    {
        var desk = await Desk.CreateAsync();
        var made = await desk.Server.WriteMessageAsync(
            new AdminMessageCreate
            {
                Schema = 1,
                ClientId = Cid(),
                Body = "Here it is",
                User = "lea",
                Author = "Ada",
                Subject = new MessageSubject { Kind = "title", Platform = "switch", TitleId = Game },
            },
            by: "ada");
        Assert.Equal([made], await desk.Server.EveryMessageAsync("lea"));
        Assert.Equal((1, 1), await desk.Server.MessageCountsAsync("lea"));
        await Assert.ThrowsAsync<ServerProblemException>(() => desk.Server.WriteMessageAsync(new AdminMessageCreate { Schema = 1, ClientId = Cid(), Body = "To whom?" }));
    }

    // What a store must do, as the toolkit's own does.

    private const long Nine = 1_798_016_400;

    private static StoredActivity Deed(int n, string user = "lea", long at = Nine, string kind = "save") =>
        new("a_" + n.ToString(CultureInfo.InvariantCulture), user, kind, at, "console", "d_1") { Platform = "switch" };

    // L-5.8-11
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ADownloadIsKeptOnceADay(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Activity;
        const long Since = Nine - 86400;
        StoredActivity Get(int n) => Deed(n, kind: "download") with { TitleId = Game };
        Assert.True(await store.AddAsync(Get(1), Since));
        Assert.False(await store.AddAsync(Get(2), Since));
        Assert.True(await store.AddAsync(Get(3) with { DeviceId = "d_2" }, Since));
        Assert.True(await store.AddAsync(Get(4) with { TitleId = Unknown }, Since));
        Assert.True(await store.AddAsync(Get(5) with { User = "ada" }, Since));
        Assert.True(await store.AddAsync(Get(6) with { Kind = "save" }, Since));
        Assert.True(await store.AddAsync(Get(7) with { Time = Nine + 90000 }, Nine + 3600));
    }

    // L-5.8-12
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ActivityIsErasedInTimeAndBounded(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Activity;
        await store.AddAsync(Deed(1, at: Nine - 172800), 0);
        await store.AddAsync(Deed(2), 0);
        Assert.Equal(["a_2"], (await store.ActivityAsync("lea", Nine - 172800)).Select(i => i.Id));
        Assert.Equal(["a_2", "a_1"], (await store.ActivityAsync("lea", 0)).Select(i => i.Id));
        await store.PurgeAsync(Nine - 172800);
        Assert.Equal(["a_2"], (await store.ActivityAsync("lea", 0)).Select(i => i.Id));

        await store.AddAsync(Deed(0, "ada"), 0);
        for (var n = 3; n <= MemoryActivity.Limit + 4; n++)
        {
            await store.AddAsync(Deed(n), 0);
        }

        var found = await store.ActivityAsync("lea", 0);
        Assert.Equal((MemoryActivity.Limit, "a_5"), (found.Count, found[^1].Id));
        await store.ForgetAsync("lea");
        Assert.Empty(await store.ActivityAsync("lea", 0));
        Assert.Single(await store.ActivityAsync("ada", 0));
    }

    private static StoredMessage Letter(int n, string? user = "lea", string from = "account") =>
        new("m_" + n.ToString(CultureInfo.InvariantCulture), from, from == "account" ? user! : "ada", user, "client-" + n.ToString("D10", CultureInfo.InvariantCulture), Nine, "Message");

    private static IEnumerable<string> IdsOf(IReadOnlyList<StoredMessage> found) => found.Select(m => m.Id);

    // L-5.9-7, L-5.9-9
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AMessageIsKeptWholeAndOnce(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Messages;
        var full = Letter(1, from: "server") with
        {
            Language = "fr",
            ReplyTo = "m_0",
            Subject = new StoredSubject("title", "switch", Game),
            Level = "important",
            Expires = Nine + 86400,
            Author = "Ada",
            Device = "console",
        };
        var kept = await store.AddAsync(full, []);
        Assert.True(kept.Seq > 0);
        Assert.Equal(full with { Seq = kept.Seq }, kept);
        Assert.Equal(kept, await store.AddAsync(full with { Id = "m_other", Body = "else" }, []));
        Assert.Equal(kept, await store.FindAsync("server", "ada", full.ClientId));
        Assert.Null(await store.FindAsync("account", "ada", full.ClientId));
        Assert.Null(await store.FindAsync("server", "lea", full.ClientId));
        Assert.True((await store.AddAsync(Letter(2), [])).Seq > kept.Seq);
        Assert.Equal(["m_1", "m_2"], IdsOf(await store.ViewAsync("lea")));
        Assert.Empty(await store.ViewAsync("ada"));
    }

    // L-5.9-14, L-5.9-15, L-5.9-17
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RemovingAndReadingAreTheAccountsOwn(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Messages;
        var everyone = await store.AddAsync(Letter(1, null, "server"), ["lea", "ada"]);
        var mine = await store.AddAsync(Letter(2), []);
        Assert.Empty(await store.ViewAsync("bob"));
        Assert.Equal(["m_2"], IdsOf(await store.EveryAsync("lea")));
        Assert.True(await store.MarkReadAsync("lea", mine.Seq));
        Assert.False(await store.MarkReadAsync("lea", everyone.Seq));
        Assert.Equal((mine.Seq, 0), (await store.ReadUpToAsync("lea"), await store.ReadUpToAsync("ada")));
        await store.HideAsync("lea", everyone.Id);
        await store.HideAsync("ada", mine.Id); // not its own: nothing
        Assert.Equal(["m_2"], IdsOf(await store.ViewAsync("lea")));
        Assert.Equal(["m_1"], IdsOf(await store.ViewAsync("ada")));
        Assert.Equal(["m_1", "m_2"], IdsOf(await store.EveryAsync(null)));
        await store.ForgetAsync("lea");
        Assert.Equal(0, await store.ReadUpToAsync("lea"));
        Assert.Equal(["m_1"], IdsOf(await store.EveryAsync(null)));
    }

    // L-5.9-19
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task KeptMessagesAreErasedInNumberAndInTime(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Messages;
        for (var n = 1; n < 5; n++)
        {
            await store.AddAsync(Letter(n), []);
            await store.AddAsync(Letter(10 + n, null, "server"), ["lea"]);
        }

        await store.TrimAsync("lea", 2);
        Assert.Equal(["m_11", "m_12", "m_3", "m_13", "m_4", "m_14"], IdsOf(await store.EveryAsync(null)));
        await store.TrimAsync(null, 1);
        Assert.Equal(["m_3", "m_4", "m_14"], IdsOf(await store.EveryAsync(null)));
        await store.AddAsync(Letter(5) with { Created = Nine + 86400, Expires = Nine + 100000 }, []);
        await store.PurgeAsync(Nine, Nine + 99999);
        Assert.Equal(["m_5"], IdsOf(await store.EveryAsync(null)));
        await store.PurgeAsync(Nine, Nine + 100000);
        Assert.Empty(await store.EveryAsync(null));
        Assert.Null(await store.FindAsync("account", "lea", Letter(5).ClientId));
    }

    // A server started again over the same files goes on where it was
    [Fact]
    public async Task ActivityAndMessagesSurviveARestart()
    {
        using var folder = new TempFolder();
        for (var start = 1; start <= 2; start++)
        {
            using var activity = new SqliteActivity(folder.File("activity.sqlite3"));
            using var messages = new SqliteMessages(folder.File("messages.sqlite3"));
            var desk = await Desk.CreateAsync(Desk.Options() with { Activity = activity, Messages = messages });
            if (start == 1)
            {
                await desk.WriteAsync(body: "Is it coming?");
                await desk.ReplyAsync("It is.", new JsonObject { ["user"] = "lea" });
                Assert.True(await desk.Server.RevokeDeviceAsync(desk.Ids["noa"]));
                continue;
            }

            var page = await desk.AskAsync("lea", "GET", "/messages");
            Assert.Equal(["It is.", "Is it coming?"], page.Each("body"));
            Assert.Equal(1, (int)page.Json!["unread"]!);
            Assert.Equal(["signed_out"], (await desk.AskAsync("noa", "GET", "/account/activity")).Each("kind"));
        }
    }

    // L-5.8-4
    [Fact]
    public async Task ATokenKeepsItsAppAndWhenItCame()
    {
        var desk = await Desk.CreateAsync();
        await desk.PairAsync("lea", "phone", app: new ClientApp { Name = "Paper Shelf", Version = "2.1.0" });
        var id = desk.Ids["phone"];
        var changed = await desk.Tokens.UpdateAsync(id, app: new ClientApp { Name = "Paper Shelf", Version = "2.2.0" });
        Assert.Equal(("phone", "2.2.0"), (changed!.Device, changed.App!.Version));
        Assert.Equal("2.2.0", (await desk.Tokens.UpdateAsync(id, device: "Salon"))!.App!.Version);
        await desk.Tokens.UsedAsync(id, Nine);
        await desk.Tokens.UsedAsync("d_gone", Nine); // revoked meanwhile: nothing to say
        Assert.Null(await desk.Tokens.UpdateAsync("d_gone", device: "x"));
        var record = (await desk.Tokens.FindAsync(TokenStore.Hash("et_phone")))!;
        Assert.Equal(("Salon", Nine), (record.Device, record.LastUsed));
    }
}
