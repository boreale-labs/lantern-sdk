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
