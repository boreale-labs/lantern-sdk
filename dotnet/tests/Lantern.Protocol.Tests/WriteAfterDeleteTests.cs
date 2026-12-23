// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// A request under way while its account is deleted leaves nothing to the account made next under its name (L-5.7-7): each
/// write is held between the reading of its token and the store, which is when the account goes.
/// </summary>
public sealed class WriteAfterDeleteTests
{
    private const string Game = "0100AB1200010000";
    private static readonly TimeSpan Long = TimeSpan.FromSeconds(10);
    private static readonly string[] Every =
        ["library", "saves", "requests", "account", "messages", "sync.read", "sync.write", "app_backups"];

    /// <summary>Accounts that hold the next reading of one of them, once it is read, until let go.</summary>
    private sealed class Held(MemoryAccounts accounts) : IAccounts
    {
        private string? _name;
        private TaskCompletionSource _reached = new();
        private TaskCompletionSource _going = new();

        public MemoryAccounts Accounts => accounts;

        /// <summary>Holds the next reading of <paramref name="name"/>: the task ends once it is read.</summary>
        public Task HoldAsync(string name)
        {
            _reached = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _going = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _name = name;
            return _reached.Task;
        }

        public void LetGo() => _going.SetResult();

        public async ValueTask<AccountInfo?> AccountAsync(string name, CancellationToken cancellationToken = default)
        {
            var found = await accounts.AccountAsync(name, cancellationToken);
            if (_name == name && Interlocked.Exchange(ref _name, null) is not null)
            {
                _reached.SetResult();
                await _going.Task;
            }

            return found;
        }
    }

    private sealed class Shelf
    {
        private readonly MemoryTokens _tokens = new();
        private readonly LanternServer _server;

        private Shelf()
        {
            _server = new LanternServer(DemoLibrary.Create(), Served.Options() with
            {
                Auth = new ServerAuth(Held, _tokens) { BearerOnly = true, Admin = Held.Accounts },
                Saves = new SaveOptions(new MemorySaves()),
                Requests = new MemoryRequests(),
                Sync = new MemorySyncStore(),
                Activity = new MemoryActivity(),
                Messages = new MemoryMessages(),
                AppBackups = new AppBackupOptions(new MemoryAppBackups()) { Mode = AppBackupsMode.Open },
                Events = new EventOptions(),
            });
        }

        public Held Held { get; } = new(new MemoryAccounts());

        public LanternServer Server => _server;

        public static async Task<Shelf> CreateAsync()
        {
            var shelf = new Shelf();
            await shelf.MakeAsync("lea", Every);
            await shelf.MakeAsync("noa", Every);
            await shelf.MakeAsync("ada", ["library", "admin"]);
            return shelf;
        }

        /// <summary>Makes an account, with a console whose token is always the same.</summary>
        private async Task MakeAsync(string name, string[] scopes)
        {
            Held.Accounts.Insert(new AccountInfo(name, scopes));
            await _tokens.InsertAsync(
                TokenStore.Hash("et_" + name),
                new TokenRecord { Id = "d_" + name, Account = name, Device = "console", Scopes = scopes, Created = 1_798_000_000 });
        }

        public async Task<(int Status, JsonObject? Json)> SendAsync(string who, string method, string path, byte[]? body = null, params (string, string)[] more)
        {
            var cut = path.IndexOf('?', StringComparison.Ordinal);
            var headers = new Headers().Set("Host", "127.0.0.1").Set("Authorization", "Bearer et_" + who);
            foreach (var (name, value) in more)
            {
                headers.Set(name, value);
            }

            var reply = await _server.HandleAsync(new ServerRequest(method, DemoLibrary.Base + "/v1" + (cut < 0 ? path : path[..cut]))
            {
                Query = cut < 0 ? string.Empty : path[(cut + 1)..],
                Headers = headers,
                Body = body ?? [],
                Remote = "127.0.0.1",
            });
            var bytes = await reply.BytesAsync();
            return (reply.Status, bytes.Length == 0 ? null : JsonNode.Parse(bytes)!.AsObject());
        }

        public async Task<int> JsonAsync(string method, string path, JsonObject body) =>
            (await SendAsync("lea", method, path, Encoding.UTF8.GetBytes(body.ToJsonString()), ("Content-Type", "application/json"))).Status;

        public async Task<int> BytesAsync(string path, string type, byte[] body, params (string, string)[] more) =>
            (await SendAsync(
                "lea",
                "POST",
                path,
                body,
                [("Content-Type", type), ("Content-Digest", Digests.FormatDigest(Digests.Sha256Hex(body))!), ("Lantern-Platform", "switch"), .. more])).Status;

        public async Task<int> TotalAsync(string path, string list) => (await SendAsync("lea", "GET", path)).Json![list]!.AsArray().Count;

        public async Task<int> EraseAsync(string name) => (await SendAsync("ada", "DELETE", $"/admin/users/{name}?confirm={name}")).Status;

        /// <summary>What <paramref name="write"/> gave, held while <c>lea</c> was deleted; <c>lea</c> is there anew when it returns.</summary>
        public async Task<T> DeleteDuringAsync<T>(Func<Task<T>> write)
        {
            var reached = Held.HoldAsync("lea");
            var written = Task.Run(write);
            await reached.WaitAsync(Long);
            var erased = EraseAsync("lea");
            await Task.WhenAny(erased, Task.Delay(200)); // it waits for the write; one that does not wait is over by now
            Held.LetGo();
            var answer = await written.WaitAsync(Long);
            Assert.Equal(204, await erased.WaitAsync(Long));
            await MakeAsync("lea", Every);
            return answer;
        }
    }

    private static Task<int> SaveAsync(Shelf shelf)
    {
        var zip = new byte[100];
        "PK\u0003\u0004"u8.CopyTo(zip);
        return shelf.BytesAsync("/saves/" + Game, "application/zip", zip);
    }

    /// <summary>A write ready to be sent, where it is read back, and the list it is in.</summary>
    private static async Task<(Func<Task<int>> Write, string Path, string List)> ReadyAsync(Shelf shelf, string what)
    {
        switch (what)
        {
            case "save":
                return (() => SaveAsync(shelf), "/saves", "saves");
            case "app backup":
                var data = new byte[200];
                "LTNAPP01"u8.CopyTo(data);
                return (
                    () => shelf.BytesAsync(
                        "/app-backups/org.example.frostline",
                        "application/octet-stream",
                        data,
                        ("Lantern-Save-Encryption", "lantern-app-e2e-1; key_id=0000000000000000")),
                    "/app-backups",
                    "items");
            case "request":
                var asked = new JsonObject { ["schema"] = 1, ["platform"] = "switch", ["title_id"] = "0500ABCDEF120000" };
                return (() => shelf.JsonAsync("POST", "/requests", asked), "/requests", "requests");
            case "message":
                var said = new JsonObject { ["schema"] = 1, ["client_id"] = ServerAccountTests.Cid(), ["body"] = "Hello" };
                return (() => shelf.JsonAsync("POST", "/messages", said), "/messages", "items");
            default:
                var item = new JsonObject
                {
                    ["key"] = "switch/" + Game,
                    ["value"] = new JsonObject { ["platform"] = "switch", ["title_id"] = Game },
                    ["updated"] = ServerAccountTests.Time(DateTimeOffset.UtcNow.ToUnixTimeSeconds()),
                };
                var generation = (await shelf.SendAsync("lea", "GET", "/sync")).Json!["generation"]!.DeepClone();
                var merged = new JsonObject { ["schema"] = 1, ["generation"] = generation, ["items"] = new JsonArray(item) };
                return (() => shelf.JsonAsync("PATCH", "/sync/wishes", merged), "/sync/wishes", "items");
        }
    }

    [Theory]
    [InlineData("save")]
    [InlineData("app backup")]
    [InlineData("request")]
    [InlineData("message")]
    [InlineData("sync")]
    public async Task NothingIsLeftToTheNextAccount(string what)
    {
        // L-5.7-7
        var shelf = await Shelf.CreateAsync();
        var (write, path, list) = await ReadyAsync(shelf, what);
        var seen = await write();
        Assert.InRange(seen, 200, 201);
        Assert.Equal(1, await shelf.TotalAsync(path, list)); // it is seen where the test looks

        shelf = await Shelf.CreateAsync();
        (write, _, _) = await ReadyAsync(shelf, what);
        Assert.Equal(seen, await shelf.DeleteDuringAsync(write)); // it had begun: it ends as it would have
        Assert.Equal(0, await shelf.TotalAsync(path, list));
        Assert.Equal(0, await shelf.TotalAsync("/account/activity", "items"));
    }

    [Fact]
    public async Task AMessageOfTheServersOwnPagesGoesWithTheAccount()
    {
        // L-5.7-7
        var shelf = await Shelf.CreateAsync();
        var message = new AdminMessageCreate { Schema = 1, User = "lea", Body = "Hello", ClientId = ServerAccountTests.Cid() };
        await shelf.DeleteDuringAsync(() => shelf.Server.WriteMessageAsync(message));
        Assert.Equal(0, await shelf.TotalAsync("/messages", "items"));
    }

    [Fact]
    public async Task ADeletionHoldsNoOneBack()
    {
        var shelf = await Shelf.CreateAsync();
        var reached = shelf.Held.HoldAsync("lea");
        var written = SaveAsync(shelf);
        await reached.WaitAsync(Long);
        var erased = shelf.EraseAsync("lea");
        Assert.Equal(200, (await shelf.SendAsync("noa", "GET", "/saves")).Status);
        Assert.Equal(401, (await shelf.SendAsync("lea", "GET", "/saves")).Status); // gone at once, though what it had is still being erased
        Assert.False(erased.IsCompleted);
        shelf.Held.LetGo();
        Assert.Equal(201, await written.WaitAsync(Long));
        Assert.Equal(204, await erased.WaitAsync(Long));
    }

    [Fact]
    public async Task TwoAccountsAreDeletedAtOnce()
    {
        var shelf = await Shelf.CreateAsync();
        var reached = shelf.Held.HoldAsync("ada");
        var first = shelf.EraseAsync("lea");
        await reached.WaitAsync(Long);
        Assert.Equal(204, await shelf.EraseAsync("noa").WaitAsync(Long)); // it does not wait for the other
        shelf.Held.LetGo();
        Assert.Equal(204, await first.WaitAsync(Long));
    }
}
