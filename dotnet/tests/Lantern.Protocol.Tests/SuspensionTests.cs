// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Server;
using Microsoft.Data.Sqlite;
using Xunit;
using Answer = Lantern.Tests.ServerAccountTests.Answer;
using Desk = Lantern.Tests.ServerAccountTests.Desk;

namespace Lantern.Tests;

/// <summary>Why an access is suspended and the messages it keeps (SPEC.md § 5.11).</summary>
public sealed class SuspensionTests
{
    private const string Past = "2000-01-01T00:00:00Z";
    private const string Future = "2999-01-01T00:00:00Z";
    private const long PastAt = 946_684_800;
    private const long FutureAt = 32_472_144_000;
    private const string Title = "0100AB1200010000";

    private static readonly string[] All = ["library", "account", "messages"];

    private static async Task<Desk> ShelfAsync() =>
        await Desk.CreateAsync(Desk.Options() with { MessageParts = new MessageParts() });

    private static JsonObject Frozen(JsonObject? suspension = null)
    {
        var o = new JsonObject { ["schema"] = 1, ["state"] = "frozen" };
        if (suspension is not null)
        {
            o["suspension"] = suspension;
        }

        return o;
    }

    private static Task<Answer> FreezeAsync(Desk desk, JsonObject? suspension = null) =>
        desk.AskAsync("ada", "PATCH", "/admin/users/lea", Frozen(suspension ?? []));

    private static async Task<JsonObject> HelloAsync(Desk desk, string who = "lea") => (await desk.AskAsync(who, "GET", string.Empty)).Json!;

    private static string Sorted(JsonNode node) =>
        string.Join(',', node.AsObject().OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => p.Key + "=" + p.Value!.ToJsonString()));

    private static void Equivalent(string expected, JsonNode? actual) => Assert.Equal(Sorted(JsonNode.Parse(expected)!), Sorted(actual!));

    private static string[] Offered(JsonObject hello) =>
        [.. hello["features"]!.AsObject().Where(f => (int)f.Value! != 0).Select(f => f.Key).Order(StringComparer.Ordinal)];

    // L-5.11-1, L-5.11-7, L-5.11-8, L-5.11-9
    [Fact]
    public async Task TheHandshakeSaysWhyAndTheMessagesStayOpen()
    {
        var desk = await ShelfAsync();
        var answer = await FreezeAsync(desk, new JsonObject { ["reason"] = "Back on Monday.", ["language"] = "en", ["until"] = Future });
        Assert.Equal(200, answer.Status);
        Equivalent($$"""{"of":"account","reason":"Back on Monday.","language":"en","until":"{{Future}}","messages":true}""", answer.Json!["suspension"]);

        var said = await HelloAsync(desk);
        Assert.Equal("frozen", (string)said["account"]!["state"]!);
        Equivalent($$"""{"of":"account","reason":"Back on Monday.","language":"en","until":"{{Future}}"}""", said["account"]!["suspension"]);
        Assert.Equal(["messages", "pairing", "signatures"], Offered(said));
        Assert.NotNull(said["limits"]!["message_size"]);
        Assert.Equal(200, (await desk.AskAsync("lea", "GET", "/messages")).Status);
        Assert.Equal(201, (await desk.WriteAsync(body: "Why?")).Status);

        var refused = await desk.AskAsync("lea", "GET", "/apps");
        Assert.Equal((403, "account_frozen"), (refused.Status, (string)refused.Json!["code"]!));
        Assert.Equal(("Back on Monday.", "en"), ((string)refused.Json["detail"]!, (string)refused.Json["language"]!));
        Assert.Equal(403, (await desk.AskAsync("lea", "GET", "/account")).Status);
    }

    [Fact]
    public async Task AReasonOfNoLanguageSaysNone()
    {
        var desk = await ShelfAsync();
        Assert.Equal(200, (await FreezeAsync(desk, new JsonObject { ["reason"] = "Later.\nSorry." })).Status);
        var refused = await desk.AskAsync("lea", "GET", "/apps");
        Assert.Equal("Later.\nSorry.", (string)refused.Json!["detail"]!);
        Assert.False(refused.Json.ContainsKey("language"));
        Assert.Null(refused.Reply.Headers["Content-Language"]);
    }

    [Fact]
    public async Task NoReasonKeepsTheServersOwnWords()
    {
        var desk = await ShelfAsync();
        Assert.Equal(200, (await desk.AskAsync("ada", "PATCH", "/admin/users/lea", Frozen())).Status);
        Equivalent("""{"of":"account"}""", (await HelloAsync(desk))["account"]!["suspension"]);
        var refused = await desk.AskAsync("lea", "GET", "/apps");
        Assert.Equal(("This account may do nothing for now.", "en"), ((string)refused.Json!["detail"]!, (string)refused.Json["language"]!));
    }

    // L-5.11-8
    [Fact]
    public async Task TheOperatorMayCloseTheMessages()
    {
        var desk = await ShelfAsync();
        Assert.Equal(200, (await FreezeAsync(desk, new JsonObject { ["messages"] = false })).Status);
        var said = await HelloAsync(desk);
        Assert.Equal(0, (int)said["features"]!["messages"]!);
        Assert.Null(said["limits"]!["message_size"]);
        Assert.Equal("account_frozen", (string)(await desk.AskAsync("lea", "GET", "/messages")).Json!["code"]!);
    }

    // L-5.11-9
    [Fact]
    public async Task AFrozenAdministratorReadsTheirOwnMessagesAlone()
    {
        var desk = await ShelfAsync();
        await desk.Accounts.UpdateUserAsync("ada", scopes: ["library", "admin", "messages"]);
        await desk.PairAsync("ada", "ada-phone", ["library", "admin", "messages"]);
        await desk.Accounts.UpdateUserAsync("ada", frozen: true);
        Assert.Equal(0, (int)(await HelloAsync(desk, "ada-phone"))["features"]!["admin"]!);
        Assert.Equal(403, (await desk.AskAsync("ada-phone", "GET", "/admin/messages")).Status);
        Assert.Equal(200, (await desk.AskAsync("ada-phone", "GET", "/messages")).Status);
        Assert.Equal(403, (await desk.AskAsync("ada-phone", "GET", "/events")).Status);
        Assert.Equal(204, (await desk.AskAsync("ada-phone", "DELETE", "/account/devices/current")).Status);
    }

    // L-5.11-9: a suspended administrator has no image but those of their own messages
    [Fact]
    public async Task AFrozenAdministratorSeesNoImageOfAnother()
    {
        var desk = await ShelfAsync();
        await desk.Accounts.UpdateUserAsync("ada", scopes: ["library", "admin", "messages"]);
        await desk.PairAsync("ada", "ada-phone", ["library", "admin", "messages"]);
        var image = await desk.Server.KeepMessageImageAsync(Lantern.Demo.DemoAbout.Png(96));
        Assert.Equal(201, (await desk.ReplyAsync("Look", new JsonObject { ["user"] = "lea", ["image"] = new JsonObject { ["sha256"] = image } })).Status);
        var path = "/messages/images/" + image;
        Assert.Equal(200, (await desk.AskAsync("ada-phone", "GET", path)).Status);
        await desk.Accounts.UpdateUserAsync("ada", frozen: true);
        await desk.Accounts.UpdateUserAsync("lea", frozen: true);
        Assert.Equal(404, (await desk.AskAsync("ada-phone", "GET", path)).Status);
        Assert.Equal(200, (await desk.AskAsync("lea", "GET", path)).Status);
    }

    // L-5.11-10
    [Fact]
    public async Task TheButtonsLeftToASuspendedAccount()
    {
        var desk = await ShelfAsync();
        var title = new JsonObject { ["kind"] = "title", ["platform"] = "switch", ["title_id"] = Title };
        var sent = await desk.ReplyAsync("Look", new JsonObject
        {
            ["user"] = "lea",
            ["subject"] = title,
            ["actions"] = new JsonArray(
                new JsonObject
                {
                    ["kind"] = "answer",
                    ["choices"] = new JsonArray(new JsonObject { ["id"] = "yes", ["label"] = "Yes" }, new JsonObject { ["id"] = "no", ["label"] = "No" }),
                },
                new JsonObject { ["kind"] = "get_title", ["platform"] = "switch", ["title_id"] = Title }),
        });
        Assert.Equal(201, sent.Status);
        var before = (await desk.AskAsync("lea", "GET", "/messages")).Json!["items"]![0]!;
        Assert.Equal(["answer", "get_title"], before["actions"]!.AsArray().Select(a => (string)a!["kind"]!));
        Assert.NotNull(before["subject"]!["name"]);
        await FreezeAsync(desk, new JsonObject { ["reason"] = "Later." });
        var after = (await desk.AskAsync("lea", "GET", "/messages")).Json!["items"]![0]!;
        Assert.Equal(["answer"], after["actions"]!.AsArray().Select(a => (string)a!["kind"]!));
        Assert.Null(after["subject"]!["name"]);
    }

    // L-5.11-13
    [Fact]
    public async Task LiftingErasesTheReason()
    {
        var desk = await ShelfAsync();
        await FreezeAsync(desk, new JsonObject { ["reason"] = "Back on Monday." });
        var kept = await desk.AskAsync("ada", "PATCH", "/admin/users/lea", new JsonObject { ["schema"] = 1, ["scopes"] = new JsonArray("library", "messages") });
        Assert.Equal("Back on Monday.", (string)kept.Json!["suspension"]!["reason"]!);
        var lifted = await desk.AskAsync("ada", "PATCH", "/admin/users/lea", new JsonObject { ["schema"] = 1, ["state"] = "active" });
        Assert.False(lifted.Json!.ContainsKey("suspension"));
        Assert.False((await HelloAsync(desk))["account"]!.AsObject().ContainsKey("suspension"));
        Assert.Null((await desk.Accounts.AccountAsync("lea"))!.Suspension);
    }

    // L-5.11-4
    [Fact]
    public async Task ASuspensionEndsAtItsUntil()
    {
        var desk = await ShelfAsync();
        await desk.Accounts.SuspendUserAsync("lea", new KeptSuspension { Reason = "Done.", Until = PastAt });
        var said = await HelloAsync(desk);
        Assert.Equal("active", (string)said["account"]!["state"]!);
        Assert.False(said["account"]!.AsObject().ContainsKey("suspension"));
        Assert.Equal(200, (await desk.AskAsync("lea", "GET", "/apps")).Status);
        var users = (await desk.AskAsync("ada", "GET", "/admin/users")).Json!["items"]!.AsArray();
        var lea = users.Single(u => (string)u!["name"]! == "lea")!;
        Assert.Equal("active", (string)lea["state"]!);
        Assert.False(lea.AsObject().ContainsKey("suspension"));
        await desk.PairAsync("lea", "other");
        Assert.Equal(200, (await desk.AskAsync("other", "GET", "/account")).Status);
    }

    private static ValueTask DeviceAsync(Desk desk, bool suspended, KeptSuspension? suspension) => desk.Tokens.InsertAsync(
        TokenStore.Hash("et_lea"),
        new TokenRecord { Id = desk.Ids["lea"], Account = "lea", Device = "lea", Scopes = All, Created = desk.Now, Suspended = suspended, Suspension = suspension });

    // L-5.11-1, L-5.11-4
    [Fact]
    public async Task ASuspendedDeviceSaysItIsTheDevice()
    {
        var desk = await ShelfAsync();
        await DeviceAsync(desk, true, new KeptSuspension { Reason = "This console only." });
        Equivalent("""{"of":"device","reason":"This console only."}""", (await HelloAsync(desk))["account"]!["suspension"]);
        Assert.Equal(200, (await desk.AskAsync("lea", "GET", "/messages")).Status);
        await desk.Accounts.SuspendUserAsync("lea", new KeptSuspension { Reason = "Everything." });
        Equivalent("""{"of":"account","reason":"Everything."}""", (await HelloAsync(desk))["account"]!["suspension"]);
        await desk.Accounts.UpdateUserAsync("lea", frozen: false);
        await DeviceAsync(desk, false, null);
        Assert.False((await HelloAsync(desk))["account"]!.AsObject().ContainsKey("suspension"));
        await DeviceAsync(desk, true, new KeptSuspension { Until = PastAt });
        Assert.Equal("active", (string)(await HelloAsync(desk))["account"]!["state"]!);
    }

    // L-5.11-11
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AHeldKeyIsReleasedAtTheSuspensionsEnd(bool inFile)
    {
        using var stores = new Stores(inFile);
        var holds = (IDeviceHolds)stores.Accounts;
        await stores.Admin.CreateUserAsync(new AccountInfo("noa", ["library"]));
        foreach (var (until, held) in new[] { (FutureAt, true), (PastAt, false) })
        {
            var key = Enumerable.Repeat((byte)(held ? 1 : 2), 32).ToArray();
            var device = new TokenRecord { Id = "d_" + until, Account = "noa", Device = "console", Scopes = ["library"], Created = 1, Key = key, Suspended = true, Suspension = new KeptSuspension { Until = until } };
            await holds.HoldAsync(device);
            Assert.Equal(held, await holds.KeySuspendedAsync(key));
            Assert.Equal(until, (await holds.HoldsAsync()).Single(h => h.Id == device.Id).Until);
        }
    }

    // L-5.11-3
    [Theory]
    [InlineData("""{"reason":"LONG"}""")]
    [InlineData("""{"reason":"ACCENTS"}""")]
    [InlineData("""{"reason":"a\tb"}""")]
    [InlineData("""{"reason":"a\u0085b"}""")]
    [InlineData("""{"reason":" "}""")]
    [InlineData("""{"reason":5}""")]
    [InlineData("""{"until":"2000-01-01T00:00:00Z"}""")]
    [InlineData("""{"until":"2999-01-01"}""")]
    [InlineData("""{"until":"2999-01-01T00:00:00+01:00"}""")]
    [InlineData("""{"until":"2999-13-01T00:00:00Z"}""")]
    [InlineData("""{"language":"not a tag!"}""")]
    [InlineData("""{"language":"en-abcdefgh-abcdefgh-abcdefgh-abcdefgh"}""")]
    [InlineData("""{"messages":"no"}""")]
    [InlineData("null")]
    [InlineData("[]")]
    public async Task WhatAnAdministratorMayNotWrite(string suspension)
    {
        var desk = await ShelfAsync();
        var text = suspension.Replace("LONG", new string('x', 513), StringComparison.Ordinal).Replace("ACCENTS", new string('é', 257), StringComparison.Ordinal);
        var body = """{"schema":1,"state":"frozen","suspension":""" + text + "}";
        var answer = await desk.SendAsync("ada", "PATCH", "/admin/users/lea", Encoding.UTF8.GetBytes(body), ("Content-Type", "application/json"));
        Assert.Equal(400, answer.Status);
        Assert.False((await desk.Accounts.AccountAsync("lea"))!.Frozen);
    }

    [Fact]
    public async Task ASuspensionComesWithFrozenAlone()
    {
        var desk = await ShelfAsync();
        foreach (var state in new[] { "active", null })
        {
            var body = new JsonObject { ["schema"] = 1, ["suspension"] = new JsonObject(), ["scopes"] = new JsonArray("library") };
            if (state is not null)
            {
                body["state"] = state;
            }

            Assert.Equal(400, (await desk.AskAsync("ada", "PATCH", "/admin/users/lea", body)).Status);
        }
    }

    /// <summary>A store of an app's own, written before <see cref="IAccountSuspensions"/>.</summary>
    private sealed class OwnAdmin(MemoryAccounts inner) : IAccountAdmin
    {
        public ValueTask<IReadOnlyList<AccountInfo>> UsersAsync(CancellationToken cancellationToken = default) => inner.UsersAsync(cancellationToken);

        public ValueTask CreateUserAsync(AccountInfo account, CancellationToken cancellationToken = default) => inner.CreateUserAsync(account, cancellationToken);

        public ValueTask<AccountInfo?> UpdateUserAsync(string name, bool? frozen = null, IReadOnlyList<string>? scopes = null, CancellationToken cancellationToken = default) =>
            inner.UpdateUserAsync(name, frozen, scopes, cancellationToken);

        public ValueTask<bool> DeleteUserAsync(string name, CancellationToken cancellationToken = default) => inner.DeleteUserAsync(name, cancellationToken);

        public ValueTask<IReadOnlyList<AccountInvitation>> InvitationsAsync(CancellationToken cancellationToken = default) => inner.InvitationsAsync(cancellationToken);

        public ValueTask CreateInvitationAsync(AccountInvitation invitation, CancellationToken cancellationToken = default) => inner.CreateInvitationAsync(invitation, cancellationToken);

        public ValueTask<bool> RevokeInvitationAsync(string id, CancellationToken cancellationToken = default) => inner.RevokeInvitationAsync(id, cancellationToken);

        public ValueTask<AccountInvitation?> RedeemAsync(string code, long now, CancellationToken cancellationToken = default) => inner.RedeemAsync(code, now, cancellationToken);
    }

    [Fact]
    public async Task AStoreOfAnAppsOwnStillServes()
    {
        var accounts = new MemoryAccounts();
        var tokens = new MemoryTokens();
        accounts.Insert(new AccountInfo("lea", All));
        accounts.Insert(new AccountInfo("ada", ["admin"]));
        await tokens.InsertAsync(TokenStore.Hash("et_ada"), new TokenRecord { Id = "d_1", Account = "ada", Device = "desk", Scopes = ["admin"], Created = 1 });
        var server = new LanternServer(Lantern.Demo.DemoLibrary.Create(), Served.Options() with { Auth = new ServerAuth(accounts, tokens) { Admin = new OwnAdmin(accounts) } });
        async Task<int> Patch(string body) => (await server.HandleAsync(new ServerRequest("PATCH", Lantern.Demo.DemoLibrary.Base + "/v1/admin/users/lea")
        {
            Headers = new Headers().Set("Host", "127.0.0.1").Set("Authorization", "Bearer et_ada").Set("Content-Type", "application/json"),
            Body = Encoding.UTF8.GetBytes(body),
            Remote = "127.0.0.1",
        })).Status;

        // nothing to keep: the account is frozen as before; something to keep: refused rather than dropped
        Assert.Equal(200, await Patch("""{"schema":1,"state":"frozen","suspension":{}}"""));
        Assert.True((await accounts.AccountAsync("lea"))!.Frozen);
        Assert.Equal(400, await Patch(Frozen(new JsonObject { ["until"] = Future }).ToJsonString()));
    }

    [Fact]
    public async Task TheFileKeepsTheSuspension()
    {
        using var folder = new TempFolder();
        var path = folder.File("accounts.sqlite3");
        var kept = new KeptSuspension { Reason = "Plus tard.", Language = "fr", Until = FutureAt, Messages = false };
        var key = Enumerable.Repeat((byte)7, 32).ToArray();
        var record = new TokenRecord { Id = "d_1", Account = "lea", Device = "console", Scopes = All, Created = 1, Key = key, Suspended = true, Suspension = kept };
        using (var store = new SqliteAccounts(path))
        {
            await store.CreateUserAsync(new AccountInfo("lea", All) { Frozen = true, Suspension = kept });
            await store.InsertAsync("hash-1", record);
            await store.HoldAsync(record);
        }

        using (var store = new SqliteAccounts(path))
        {
            Assert.Equal(kept, (await store.AccountAsync("lea"))!.Suspension);
            Assert.Equal(kept, (await store.FindAsync("hash-1"))!.Suspension);
            Assert.Equal(FutureAt, Assert.Single(await store.HoldsAsync()).Until);
            Assert.True(await store.KeySuspendedAsync(key));

            await store.UpdateUserAsync("lea", scopes: All);
            Assert.Equal(kept, (await store.AccountAsync("lea"))!.Suspension);
            await store.UpdateUserAsync("lea", frozen: true);
            Assert.Null((await store.AccountAsync("lea"))!.Suspension);
            var other = new KeptSuspension { Reason = "Again." };
            Assert.Equal(other, (await store.SuspendUserAsync("lea", other))!.Suspension);
            await store.UpdateUserAsync("lea", frozen: false);
            Assert.Null((await store.AccountAsync("lea"))!.Suspension);
            Assert.True(store.SetSuspended("d_1", true, other));
            Assert.Equal(other, (await store.FindAsync("hash-1"))!.Suspension);
            Assert.True(store.SetSuspended("d_1", false));
            Assert.Null((await store.FindAsync("hash-1"))!.Suspension);
            Assert.Null(await store.SuspendUserAsync("sam", other));
        }

        // the form the other languages read
        await CheckTextAsync(path, kept);
    }

    private static async Task CheckTextAsync(string path, KeptSuspension kept)
    {
        using (var store = new SqliteAccounts(path))
        {
            await store.SuspendUserAsync("lea", kept);
        }

        using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ConnectionString);
        db.Open();
        using var command = db.CreateCommand();
        command.CommandText = "SELECT suspension FROM users";
        Equivalent($$"""{"reason":"Plus tard.","language":"fr","until":"{{Future}}","messages":false}""", JsonNode.Parse((string)command.ExecuteScalar()!));
        command.CommandText = "SELECT until FROM holds";
        Assert.Equal(Future, command.ExecuteScalar());
    }

    [Fact]
    public async Task AFileWithoutTheColumnsGainsThem()
    {
        using var folder = new TempFolder();
        var path = folder.File("accounts.sqlite3");
        var key = Enumerable.Repeat((byte)7, 32).ToArray();
        using (var store = new SqliteAccounts(path))
        {
            await store.CreateUserAsync(new AccountInfo("lea", All) { Frozen = true });
            await store.InsertAsync("hash-1", new TokenRecord { Id = "d_1", Account = "lea", Device = "console", Scopes = All, Created = 1, Key = key, Suspended = true });
            await store.HoldAsync((await store.FindAsync("hash-1"))!);
        }

        using (var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ConnectionString))
        {
            db.Open();
            using var command = db.CreateCommand();
            command.CommandText = "ALTER TABLE users DROP COLUMN suspension; ALTER TABLE devices DROP COLUMN suspension; ALTER TABLE holds DROP COLUMN until";
            command.ExecuteNonQuery();
        }

        using var again = new SqliteAccounts(path);
        Assert.True((await again.AccountAsync("lea"))!.Frozen);
        Assert.Null((await again.AccountAsync("lea"))!.Suspension);
        Assert.Null((await again.FindAsync("hash-1"))!.Suspension);
        Assert.Null(Assert.Single(await again.HoldsAsync()).Until);
        Assert.True(await again.KeySuspendedAsync(key));
    }

    // L-5.11-5: the client reads why, and its messages go on
    [Fact]
    public async Task TheClientReadsTheSuspensionAndItsMessages()
    {
        var accounts = new MemoryAccounts();
        var tokens = new MemoryTokens();
        accounts.Insert(new AccountInfo("lea", All) { Frozen = true, Suspension = new KeptSuspension { Reason = "Later.", Language = "en", Until = FutureAt } });
        await tokens.InsertAsync(TokenStore.Hash("et_lea"), new TokenRecord { Id = "d_1", Account = "lea", Device = "console", Scopes = All, Created = 1 });
        await using var served = await Served.StartAsync(Served.Options() with { Auth = new ServerAuth(accounts, tokens), Messages = new MemoryMessages() });
        using var transport = new HttpTransport();
        var client = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
        client.SetToken("et_lea");

        var said = (await client.HandshakeAsync()).Account;
        Assert.Equal("frozen", said.State);
        Assert.Equal(("account", "Later.", "en", Future), (said.Suspension!.Of, said.Suspension.Reason, said.Suspension.Language, said.Suspension.Until));
        await client.SendMessageAsync("Why?", "client-id-suspended");
        Assert.Single((await client.MessagesAsync()).Items);
        var refused = await Assert.ThrowsAsync<ProblemException>(() => client.AccountAsync());
        Assert.Equal((ProblemKind.AccountFrozen, "Later."), (refused.Kind, refused.Problem!.Detail));

        using var unknown = JsonDocument.Parse("""{"state":"frozen","scopes":[],"suspension":{"of":"household","later":1}}""");
        Assert.Equal("household", Account.FromJson(unknown.RootElement).Suspension!.Of);
    }
}
