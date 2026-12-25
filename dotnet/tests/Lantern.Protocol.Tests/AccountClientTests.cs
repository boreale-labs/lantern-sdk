// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>One's own account (SPEC.md § 5.8) and messages (§ 5.9), from the client: over HTTP to a server of this library, then against fake answers.</summary>
public sealed class AccountClientTests
{
    private const string Title = "0100AB1200010000";
    private const string Wanted = "0500ABCDEF120000";

    private static readonly string[] Scopes = ["library", "requests", "admin", "account", "messages"];

    private static async Task<List<T>> AllAsync<T>(IAsyncEnumerable<T> items)
    {
        List<T> found = [];
        await foreach (var item in items)
        {
            found.Add(item);
        }

        return found;
    }

    private static async Task<(Served Served, LanternClient Client)> StartAsync(HttpTransport transport)
    {
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("mira", Scopes));
        var tokens = new MemoryTokens();
        await tokens.InsertAsync(TokenStore.Hash("et_demo"), new TokenRecord { Id = "d_console", Account = "mira", Device = "Console", Scopes = Scopes, Created = 1_790_000_000 });
        var served = await Served.StartAsync(Served.Options() with
        {
            About = DemoAbout.About,
            Auth = new ServerAuth(accounts, tokens) { BearerOnly = true, Admin = accounts },
            Requests = new MemoryRequests(),
            Activity = new MemoryActivity(),
            Messages = new MemoryMessages(),
            MessageParts = new MessageParts(),
        });
        var client = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
        client.SetToken("et_demo");
        return (served, client);
    }

    // L-5.8-8
    [Fact]
    public async Task TheAccountFromTheClient()
    {
        using var transport = new HttpTransport();
        var (served, client) = await StartAsync(transport);
        await using var _ = served;
        var me = await client.AccountAsync();
        Assert.Equal("mira", me.Name);
        Assert.True(me.Device.Current);
        var renamed = await client.UpdateCurrentDeviceAsync("Den", new ClientApp { Name = "Paper Shelf", Version = "2" });
        Assert.Equal(("Den", "Paper Shelf", "2"), (renamed.Device, renamed.App!.Name, renamed.App.Version));
        Assert.Equal(["Den"], (await AllAsync(client.AllAccountDevicesAsync(new AdminList { PageSize = 1 }))).Where(d => d.Current == true).Select(d => d.Device));
        Assert.Equal(1, (await client.AccountDevicesAsync()).Total);

        await client.RequestTitleAsync(Wanted);
        Assert.Equal(["request"], (await AllAsync(client.AllAccountActivityAsync())).Select(i => i.Kind));
        Assert.Equal(1, (await client.AccountActivityAsync()).Total);
        await client.EraseActivityAsync();
        Assert.Empty((await client.AccountActivityAsync()).Items);

        Assert.Equal(DemoAbout.Png(96), await client.ServerIconAsync());
        Assert.True(await client.SignOutAsync());
        Assert.Equal(["signed_out"], (await served.Server.ActivityOfAsync("mira")).Select(i => i.Kind));
        var gone = await Assert.ThrowsAsync<ProblemException>(() => client.AccountAsync());
        Assert.Equal(401, gone.Status);
    }

    // L-5.9-8
    [Fact]
    public async Task MessagesFromTheClient()
    {
        using var transport = new HttpTransport();
        var (served, client) = await StartAsync(transport);
        await using var _ = served;
        var draft = client.NewClientId();
        Assert.NotEqual(draft, client.NewClientId());
        var options = new MessageOptions { Language = "en", Subject = new MessageSubject { Kind = "title", Platform = "switch", TitleId = Title } };
        var sent = await client.SendMessageAsync("Hello", draft, options);
        Assert.Equal("Lumen Drift", sent.Subject!.Name);
        Assert.Equal(sent.Id, (await client.SendMessageAsync("Hello", draft, options)).Id);
        var conflict = await Assert.ThrowsAsync<ProblemException>(() => client.SendMessageAsync("Else", draft, options));
        Assert.Equal(409, conflict.Status);

        var answer = await client.SendAdminMessageAsync(new AdminMessageCreate
        {
            Schema = 1,
            ClientId = client.NewClientId(),
            Body = "Hi",
            User = "mira",
            ReplyTo = sent.Id,
            Author = "Ada",
        });
        Assert.Equal([answer.Id, sent.Id], (await AllAsync(client.AllMessagesAsync(new AdminList { PageSize = 1 }))).Select(m => m.Id));
        Assert.Equal(1, (await client.MessagesAsync()).Unread);
        await client.MarkMessagesReadAsync(answer.Id);
        Assert.Equal(0, (await client.MessagesAsync()).Unread);
        await client.RemoveMessageAsync(sent.Id);
        Assert.Equal([answer.Id], (await client.MessagesAsync()).Items.Select(m => m.Id));
        Assert.Equal(2, (await AllAsync(client.AllAdminMessagesAsync(new AdminMessagesOptions { User = "mira" }))).Count);
        Assert.Equal(2, (await client.AdminMessagesAsync()).Total);
    }

    [Fact]
    public async Task ARichMessageFromTheClient()
    {
        using var transport = new HttpTransport();
        var (served, client) = await StartAsync(transport);
        await using var _ = served;
        var picture = MessagePartsTests.Picture;
        IReadOnlyList<MessageBlock> rich = [new TextBlock("list") { Items = [[new("One "), new("two", Bold: true)]] }.ToBlock()];
        var image = await client.KeepMessageImageAsync(picture);
        Assert.Equal(Digests.Sha256Hex(picture), image);
        var made = await client.SendAdminMessageAsync(new AdminMessageCreate
        {
            Schema = 1,
            ClientId = client.NewClientId(),
            Body = RichMessages.PlainRich(rich)!,
            Everyone = true,
            Display = "banner",
            Expires = "2099-01-01T00:00:00Z",
            Rich = rich,
            Image = new AdminMessageCreateImage { Sha256 = image },
            Actions = [new MessageButton("answer") { Choices = [new("yes", "It works"), new("no", "Still broken")] }.ToAction()],
        });
        var mine = Assert.Single((await client.MessagesAsync()).Items);
        Assert.Equal((made.Id, "- One two"), (mine.Id, mine.Body));
        var shown = new Abilities { Actions = ["answer"] }.Show(mine);
        Assert.Equal(("banner", true), (shown.Display, shown.Rich));
        Assert.Equal([0], shown.Actions);
        Assert.Equal(picture, await client.MessageImageAsync(mine.Image!));

        await client.AnswerMessageAsync(mine.Id, "yes");
        Assert.Equal("yes", MessageButton.Read((await client.MessagesAsync()).Items[0].Actions![0]).Chosen);
        Assert.False(await client.SaySeenAsync([mine.Id])); // L-5.9-56
        Assert.True((await client.ShareViewsAsync(true)).Views);
        Assert.True(await client.SaySeenAsync([mine.Id, mine.Id]));
        var whom = Assert.Single(await AllAsync(client.AllAdminMessageRecipientsAsync(mine.Id, new AdminList { PageSize = 1 })));
        Assert.Equal(("mira", true, "yes"), (whom.User, whom.Views, whom.Answer!.Choice));
        Assert.NotNull(whom.Seen);
        Assert.Equal(1, (await client.AdminMessageRecipientsAsync(mine.Id)).Total);
        Assert.False((await client.ShareViewsAsync(false)).Views);
    }

    // L-5.9-27: an older server would drop it in silence
    [Fact]
    public async Task TheClientSendsOnlyWhatTheServerAnnounces()
    {
        static (LanternClient, FakeTransport) Admin(JsonObject limits)
        {
            var transport = new FakeTransport(r => r.Method == "GET"
                ? Say.Json(200, Say.Handshake(h => h["limits"] = limits.DeepClone()))
                : throw new InvalidOperationException(r.Url));
            var client = Shelf.Client(transport);
            client.SetToken("et_secret");
            return (client, transport);
        }

        var action = new MessageButton("link") { Url = "https://games.example.org/" }.ToAction();
        var block = new TextBlock("paragraph") { Runs = [new("Hello")] }.ToBlock();
        var image = new AdminMessageCreateImage { Sha256 = new string('0', 64) };
        static AdminMessageCreate Note(string body = "Hello", string? level = null, string? display = null, string? expires = null,
            MessageBlock[]? rich = null, AdminMessageCreateImage? image = null, MessageAction[]? actions = null) => new()
            {
                Schema = 1,
                ClientId = "client-id-0000000001",
                Body = body,
                User = "lea",
                Level = level,
                Display = display,
                Expires = expires,
                Rich = rich,
                Image = image,
                Actions = actions,
            };

        async Task RefusedAsync(LanternClient client, params (string Field, AdminMessageCreate Message)[] all)
        {
            foreach (var (field, message) in all)
            {
                Assert.Equal(field, (await Assert.ThrowsAsync<DocumentException>(() => client.SendAdminMessageAsync(message))).Where);
            }
        }

        var (older, first) = Admin(new JsonObject { ["message_size"] = 2048 });
        await RefusedAsync(
            older,
            ("level", Note(level: "quiet")),
            ("display", Note(display: "brief")),
            ("rich", Note(rich: [block])),
            ("image", Note(image: image)),
            ("actions", Note(actions: [action])));
        await Assert.ThrowsAsync<DocumentException>(() => older.KeepMessageImageAsync(MessagePartsTests.Picture));

        var (some, second) = Admin(new JsonObject
        {
            ["message_rich"] = 1,
            ["message_image"] = 65536,
            ["message_displays"] = new JsonArray("list", "banner"),
            ["message_actions"] = new JsonArray("answer"),
        });
        await RefusedAsync(
            some,
            ("rich", Note(rich: [block, block])),
            ("body", Note("Hello!", rich: [block])),
            ("expires", Note(display: "banner")),
            ("display", Note(display: "poster", expires: "2099-01-01T00:00:00Z")),
            ("actions", Note(actions: [action])));
        foreach (var data in (byte[][])[[.. MessagePartsTests.Picture, .. new byte[65536]], [.. "GIF89a"u8]])
        {
            await Assert.ThrowsAsync<DocumentException>(() => some.KeepMessageImageAsync(data));
        }

        Assert.Single(first.Requests); // the handshake, and nothing else
        Assert.Single(second.Requests);
    }

    [Fact]
    public async Task MessagesAreSaidSeenAHundredAtOnce()
    {
        var transport = Shelf.Serve(r => Shelf.Path(r).EndsWith("/account", StringComparison.Ordinal)
            ? Shelf.Doc("account", o => o["views"] = true)
            : Shelf.None(204));
        var client = Shelf.Client(transport);
        client.SetToken("et_secret");
        Assert.True(await client.SaySeenAsync([]));
        Assert.Empty(transport.Requests);
        Assert.True(await client.SaySeenAsync(Enumerable.Range(0, 150).Select(n => "m_" + n)));
        var sent = transport.Requests.Where(r => r.Method == "POST").Select(r => Shelf.Body(r).AsObject()).ToList();
        Assert.Equal([100, 50], sent.Select(d => d["seen"]!.AsArray().Count));
        Assert.All(sent, d => Assert.False(d.ContainsKey("up_to")));
    }

    // L-5.8-8, L-5.8-9: true only when no access is left, and the token forgotten whatever the answer
    [Theory]
    [InlineData(204, "", true)]
    [InlineData(401, "unauthorized", true)]
    [InlineData(401, "signature_expired", false)]
    [InlineData(404, "not_found", false)]
    [InlineData(0, "", false)]
    public async Task SigningOutForgetsWhateverTheAnswer(int status, string code, bool gone)
    {
        var transport = Shelf.Serve(r =>
        {
            if (r.Method == "GET")
            {
                return Say.Json(401, Say.Problem(401, "unauthorized"));
            }

            Assert.Equal("DELETE", r.Method);
            Assert.EndsWith("/v1/account/devices/current", r.Url, StringComparison.Ordinal);
            Assert.Equal("Bearer et_secret", r.Headers["Authorization"]);
            return status switch
            {
                0 => throw new TransportException("cut"),
                204 => Shelf.None(204),
                _ => Say.Json(status, Say.Problem(status, code)),
            };
        });
        var client = Shelf.Client(transport);
        client.SetToken("et_secret");
        Assert.Equal(gone, await client.SignOutAsync());
        Assert.Contains(transport.Requests, r => r.Method == "DELETE");
        await Assert.ThrowsAnyAsync<LanternException>(() => client.AccountAsync());
        Assert.Null(transport.Requests[^1].Headers["Authorization"]);
    }

    [Fact]
    public async Task WhatAClientRefusesBeforeItSends()
    {
        var transport = new FakeTransport(r => r.Url == Say.Host + "/.well-known/lantern"
            ? Say.Json(200, Say.Handshake(h => h["limits"] = new JsonObject { ["message_size"] = 512 }))
            : throw new InvalidOperationException(r.Url));
        var client = Shelf.Client(transport);
        client.SetToken("et_secret");
        await client.HandshakeAsync();
        var fine = client.NewClientId();
        AdminMessageCreate Admin(string? user, bool? everyone, string? replyTo = null) =>
            new() { Schema = 1, ClientId = fine, Body = "a", User = user, Everyone = everyone, ReplyTo = replyTo };

        Func<Task>[] calls =
        [
            () => client.SendMessageAsync(" ", fine),
            () => client.SendMessageAsync("a\tb", fine),
            () => client.SendMessageAsync(new string('é', 257), fine),
            () => client.SendMessageAsync("a", "short"),
            () => client.SendAdminMessageAsync(Admin(null, null)),
            () => client.SendAdminMessageAsync(Admin("lea", true)),
            () => client.SendAdminMessageAsync(Admin(null, true, "m_1")),
            () => client.UpdateCurrentDeviceAsync(),
            () => client.UpdateCurrentDeviceAsync("a\nb"),
        ];
        foreach (var call in calls)
        {
            await Assert.ThrowsAsync<DocumentException>(call);
        }

        Assert.Single(transport.Requests);
    }

    // L-5.8-10
    [Fact]
    public async Task AnActivityOfALaterVersionIsSkipped()
    {
        static JsonObject Item(string kind) => new() { ["id"] = "a_" + kind, ["kind"] = kind, ["time"] = "2026-12-22T09:00:00Z", ["device"] = "Den" };
        var client = Shelf.Client(Shelf.Serve(_ =>
            Say.Json(200, new JsonObject { ["schema"] = 1, ["items"] = new JsonArray(Item("played"), Item("save")), ["next"] = null }.ToJsonString())));
        client.SetToken("et_secret");
        Assert.Equal(["save"], (await AllAsync(client.AllAccountActivityAsync())).Select(i => i.Kind));
    }
}
