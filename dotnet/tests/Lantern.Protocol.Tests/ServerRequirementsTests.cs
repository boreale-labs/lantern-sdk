// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// Requirements of the specification that need more than one route to be seen, with no HTTP in the way: each test names
/// the ones it holds the server to. The Dart library has the same ones (server_requirements_test.dart,
/// server_admin_test.dart and server_saves_test.dart).
/// </summary>
public sealed class ServerRequirementsTests
{
    private const string Api = DemoLibrary.Base + "/v1";
    private const string Known = "0100AB1200010000"; // a title the demo library has
    private const string Wanted = "0100999900000000"; // one it does not

    private static readonly string[] Console = ["library", "saves", "requests", "sync.read", "sync.write"];

    private sealed record Answer(int Status, Headers Headers, byte[] Body)
    {
        public JsonObject Json => JsonNode.Parse(Body)!.AsObject();

        public string? Code => Json["code"]?.GetValue<string>();
    }

    /// <summary>A private server with every store and a clock the test moves.</summary>
    private sealed class Rig
    {
        private readonly MemoryAccounts _accounts = new();
        private readonly MemoryTokens _tokens = new();
        private readonly LanternServer _server;

        public Rig(bool encrypted = true)
        {
            _server = new LanternServer(DemoLibrary.Create(clock: () => Now), new ServerOptions
            {
                Uid = DemoLibrary.Uid,
                Name = "Demo shelf",
                Base = DemoLibrary.Base,
                Auth = new ServerAuth(_accounts, _tokens)
                {
                    BearerOnly = true,
                    Admin = _accounts,
                    PairInterval = 5,
                    PairRate = (100, 60),
                    PairAttempts = (100, 600),
                },
                Saves = new SaveOptions(new MemorySaves()) { Encrypted = encrypted, Limits = new SaveLimits { Chunk = 512 } },
                Requests = new MemoryRequests(),
                Sync = new MemorySyncStore(clock: () => Now * 1000),
                Clock = () => Now,
            });
        }

        public long Now { get; set; } = 1_800_000_000;

        /// <summary>A token of a device of <paramref name="account"/>, which it adds.</summary>
        public async Task<string> DeviceAsync(string account, string id, params string[] scopes)
        {
            _accounts.Insert(new AccountInfo(account, scopes));
            var token = "tok_" + id;
            await _tokens.InsertAsync(TokenStore.Hash(token), new TokenRecord { Id = "d_" + id, Account = account, Device = id, Scopes = scopes, Created = Now });
            return token;
        }

        public async Task<Answer> CallAsync(string method, string path, string? token = null, JsonObject? json = null, byte[]? body = null, params (string Name, string Value)[] extra)
        {
            var headers = new Headers().Set("Host", "127.0.0.1").Set("Lantern-Platform", "switch");
            if (token is not null)
            {
                headers.Set("Authorization", "Bearer " + token);
            }

            if (json is not null)
            {
                headers.Set("Content-Type", "application/json");
                body = Encoding.UTF8.GetBytes(json.ToJsonString());
            }

            foreach (var (name, value) in extra)
            {
                headers.Set(name, value);
            }

            var cut = path.IndexOf('?', StringComparison.Ordinal);
            var query = cut < 0 ? string.Empty : path[(cut + 1)..];
            var reply = await _server.HandleAsync(new ServerRequest(method, cut < 0 ? path : path[..cut])
            {
                Query = query,
                Headers = headers,
                Body = body ?? [],
                Remote = "127.0.0.1",
            });
            return new Answer(reply.Status, reply.Headers, await reply.BytesAsync());
        }

        public Task<Answer> PairAsync(string? invitation = null)
        {
            var doc = new JsonObject { ["schema"] = 1, ["device"] = "Guest", ["scopes"] = new JsonArray("library") };
            if (invitation is not null)
            {
                doc["invitation"] = invitation;
            }

            return CallAsync("POST", Api + "/pairing", json: doc);
        }

        public async Task<string> InviteAsync(string admin, string user, int devices)
        {
            var made = await CallAsync("POST", Api + "/admin/invitations", admin, new JsonObject
            {
                ["schema"] = 1,
                ["user"] = user,
                ["scopes"] = new JsonArray("library"),
                ["expires"] = DateTimeOffset.FromUnixTimeSeconds(Now + 3600).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
                ["devices"] = devices,
            });
            Assert.Equal(201, made.Status);
            return made.Json["code"]!.GetValue<string>();
        }
    }

    /// <summary>A zip archive to the eye of the server: a record, then bytes.</summary>
    private static byte[] Zip(int seed, int size) => [0x50, 0x4b, 0x03, 0x04, .. Enumerable.Range(0, size).Select(i => (byte)((i * 7) + seed))];

    private static JsonObject Ask(string title) => new() { ["schema"] = 1, ["title_id"] = title };

    private static JsonObject Decide(string decision, string? reason = null)
    {
        var doc = new JsonObject { ["schema"] = 1, ["decision"] = decision };
        if (reason is not null)
        {
            doc["reason"] = reason;
        }

        return doc;
    }

    private static (string Name, string Value) DigestOf(byte[] data) => ("Content-Digest", Digests.FormatDigest(Digests.Sha256Hex(data)));

    // L-5.2-15
    [Fact]
    public async Task APollRefusedDoesNotPushTheNextOneBack()
    {
        var rig = new Rig();
        var poll = (await rig.PairAsync()).Json["poll"]!.GetValue<string>();
        Assert.Equal(202, (await rig.CallAsync("GET", poll)).Status);
        var refused = await rig.CallAsync("GET", poll);
        Assert.Equal(429, refused.Status);
        var wait = int.Parse(refused.Headers["Retry-After"]!, CultureInfo.InvariantCulture);
        Assert.True(wait > 1);

        // a poll a second: each refusal counts down to the same moment
        for (var left = wait - 1; left > 0; left--)
        {
            rig.Now++;
            var again = await rig.CallAsync("GET", poll);
            Assert.Equal(429, again.Status);
            Assert.Equal(left.ToString(CultureInfo.InvariantCulture), again.Headers["Retry-After"]);
        }

        rig.Now++;
        Assert.Equal(202, (await rig.CallAsync("GET", poll)).Status);
    }

    // L-5.5-2
    [Fact]
    public async Task AnInvitationRedeemedByManyAtOnceStopsAtItsCount()
    {
        var rig = new Rig();
        var admin = await rig.DeviceAsync("mila", "phone", "library", "admin");
        var code = await rig.InviteAsync(admin, "mila", 3);
        var answers = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Task.Run(() => rig.PairAsync(code))));
        Assert.Equal(3, answers.Count(a => a.Status == 200));
        Assert.Equal(9, answers.Count(a => a.Status == 410));
    }

    // L-5.7-1, L-5.7-3
    [Fact]
    public async Task TheAdministrationIsForItsScopeAndADeviceRevokedOrAnAccountFrozenIsOutAtOnce()
    {
        var rig = new Rig();
        var admin = await rig.DeviceAsync("mila", "phone", "library", "admin");
        var lea = await rig.DeviceAsync("lea", "lea", Console);
        var noa = await rig.DeviceAsync("noa", "noa", Console);
        foreach (var path in new[] { "/admin/users", "/admin/devices", "/admin/pairings", "/admin/invitations", "/admin/requests" })
        {
            Assert.Equal(401, (await rig.CallAsync("GET", Api + path)).Status);
            var forbidden = await rig.CallAsync("GET", Api + path, lea);
            Assert.Equal(403, forbidden.Status);
            Assert.Equal("forbidden", forbidden.Code);
            Assert.Equal(200, (await rig.CallAsync("GET", Api + path, admin)).Status);
        }

        Assert.Equal(200, (await rig.CallAsync("GET", Api + "/saves", lea)).Status);
        Assert.Equal(204, (await rig.CallAsync("DELETE", Api + "/admin/devices/d_lea", admin)).Status);
        Assert.Equal(401, (await rig.CallAsync("GET", Api + "/saves", lea)).Status);

        Assert.Equal(200, (await rig.CallAsync("GET", Api + "/saves", noa)).Status);
        var freeze = new JsonObject { ["schema"] = 1, ["state"] = "frozen" };
        Assert.Equal(200, (await rig.CallAsync("PATCH", Api + "/admin/users/noa", admin, freeze)).Status);
        var frozen = await rig.CallAsync("GET", Api + "/saves", noa);
        Assert.Equal(403, frozen.Status);
        Assert.Equal("account_frozen", frozen.Code);
    }

    // L-5.7-7
    [Fact]
    public async Task AnAccountDeletedIsGoneWholeAtOnce()
    {
        var rig = new Rig();
        var admin = await rig.DeviceAsync("mila", "phone", "library", "admin");
        var lea = await rig.DeviceAsync("lea", "lea", Console);
        var code = await rig.InviteAsync(admin, "lea", 2);
        var data = Zip(1, 100);
        Assert.Equal(201, (await rig.CallAsync("POST", Api + "/saves/" + Known, lea, null, data, DigestOf(data))).Status);
        Assert.Equal(201, (await rig.CallAsync("POST", Api + "/requests", lea, Ask(Wanted))).Status);
        var generation = (await rig.CallAsync("GET", Api + "/sync", lea)).Json["generation"]!.GetValue<string>();
        var wish = new JsonObject
        {
            ["key"] = "switch/" + Wanted,
            ["value"] = new JsonObject { ["platform"] = "switch", ["title_id"] = Wanted },
            ["updated"] = "2026-10-30T09:00:00.000Z",
        };
        var write = new JsonObject { ["schema"] = 1, ["generation"] = generation, ["items"] = new JsonArray(wish) };
        Assert.Equal(200, (await rig.CallAsync("PATCH", Api + "/sync/wishes", lea, write)).Status);

        Assert.Equal(204, (await rig.CallAsync("DELETE", Api + "/admin/users/lea?confirm=lea", admin)).Status);
        Assert.Equal(401, (await rig.CallAsync("GET", Api + "/apps", lea)).Status);
        Assert.Equal(410, (await rig.PairAsync(code)).Status);
        var freeze = new JsonObject { ["schema"] = 1, ["state"] = "frozen" };
        Assert.Equal(404, (await rig.CallAsync("PATCH", Api + "/admin/users/lea", admin, freeze)).Status);

        // The next account of that name inherits nothing
        var next = await rig.DeviceAsync("lea", "lea2", Console);
        Assert.Empty((await rig.CallAsync("GET", Api + "/saves", next)).Json["saves"]!.AsArray());
        Assert.Empty((await rig.CallAsync("GET", Api + "/requests", next)).Json["requests"]!.AsArray());
        Assert.Empty((await rig.CallAsync("GET", Api + "/sync/wishes", next)).Json["items"]!.AsArray());
        Assert.NotEqual(generation, (await rig.CallAsync("GET", Api + "/sync", next)).Json["generation"]!.GetValue<string>());
    }

    // L-9.1-3, L-9.2-1
    [Fact]
    public async Task ABackupNeedsItsDigestAndIsGoneOnceDeleted()
    {
        var rig = new Rig();
        var token = await rig.DeviceAsync("mila", "console", Console);
        var data = Zip(1, 200);
        Assert.Equal(400, (await rig.CallAsync("POST", Api + "/saves/" + Known, token, null, data)).Status);
        var wrong = await rig.CallAsync("POST", Api + "/saves/" + Known, token, null, data, DigestOf(Zip(2, 200)));
        Assert.Equal(422, wrong.Status);
        Assert.Equal("digest_mismatch", wrong.Code);
        Assert.Empty((await rig.CallAsync("GET", Api + "/saves", token)).Json["saves"]!.AsArray());

        var made = await rig.CallAsync("POST", Api + "/saves/" + Known, token, null, data, DigestOf(data));
        Assert.Equal(201, made.Status);
        var url = Api + "/saves/" + Known + "/" + made.Json["save_id"]!.GetValue<string>();
        Assert.Equal(data, (await rig.CallAsync("GET", url, token)).Body);
        Assert.Equal(204, (await rig.CallAsync("DELETE", url, token)).Status);
        Assert.Equal(404, (await rig.CallAsync("GET", url, token)).Status);
    }

    // L-9.3-3, L-9.3-4
    [Fact]
    public async Task AnUploadSaysWhereToResumeAndIsDiscardedWhenItIsNotTheArchiveAnnounced()
    {
        var rig = new Rig();
        var token = await rig.DeviceAsync("mila", "console", Console);
        async Task<string> Open(byte[] announced)
        {
            var opened = await rig.CallAsync("POST", Api + "/saves/" + Known + "/uploads", token, new JsonObject
            {
                ["schema"] = 1,
                ["size"] = announced.Length,
                ["sha256"] = Digests.Sha256Hex(announced),
            });
            Assert.Equal(201, opened.Status);
            Assert.Equal(512, opened.Json["chunk_size"]!.GetValue<int>());
            return opened.Json["upload"]!.GetValue<string>();
        }

        Task<Answer> Chunk(string url, byte[] bytes, int offset) => rig.CallAsync(
            "PATCH",
            url,
            token,
            null,
            bytes,
            ("Upload-Offset", offset.ToString(CultureInfo.InvariantCulture)),
            ("Content-Type", "application/offset+octet-stream"),
            DigestOf(bytes));

        var data = Zip(9, 800);
        var url = await Open(data);
        Assert.Equal(204, (await Chunk(url, data[..512], 0)).Status);
        var head = await rig.CallAsync("HEAD", url, token);
        Assert.Equal(204, head.Status);
        Assert.Equal("512", head.Headers["Upload-Offset"]);
        Assert.Equal("804", head.Headers["Upload-Length"]);
        Assert.Equal("512", head.Headers["Lantern-Chunk-Size"]);
        var stale = await Chunk(url, data[..512], 0);
        Assert.Equal(409, stale.Status);
        Assert.Equal("512", stale.Headers["Upload-Offset"]);
        var done = await Chunk(url, data[512..], 512);
        Assert.Equal(201, done.Status);
        Assert.Equal(Digests.Sha256Hex(data), done.Json["sha256"]!.GetValue<string>());

        var other = await Open(Zip(7, 800));
        Assert.Equal(204, (await Chunk(other, data[..512], 0)).Status);
        var refused = await Chunk(other, data[512..], 512);
        Assert.Equal(422, refused.Status);
        Assert.Equal("digest_mismatch", refused.Code);
        Assert.Equal(404, (await rig.CallAsync("HEAD", other, token)).Status);
        Assert.Single((await rig.CallAsync("GET", Api + "/saves", token)).Json["saves"]!.AsArray());
    }

    // L-9.4-5
    [Fact]
    public async Task AServerThatKeepsNoEncryptedBackupRefusesOne()
    {
        byte[] data = [.. "LTNE2E01"u8, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, .. new byte[100]];
        (string, string)[] headers = [DigestOf(data), ("Lantern-Save-Encryption", "lantern-save-e2e-1; key_id=0123456789abcdef")];
        foreach (var (encrypted, status) in new[] { (true, 201), (false, 400) })
        {
            var rig = new Rig(encrypted);
            var token = await rig.DeviceAsync("mila", "console", Console);
            Assert.Equal(status, (await rig.CallAsync("POST", Api + "/saves/" + Known, token, null, data, headers)).Status);
        }
    }

    // L-11-1, L-11-2, L-11-3, L-11-4, L-11-5
    [Fact]
    public async Task ARequestBelongsToItsAccountAndARefusalIsFinal()
    {
        var rig = new Rig();
        var admin = await rig.DeviceAsync("mila", "phone", "library", "admin");
        var lea = await rig.DeviceAsync("lea", "lea", Console);
        var noa = await rig.DeviceAsync("noa", "noa", Console);
        var made = await rig.CallAsync("POST", Api + "/requests", lea, Ask(Wanted));
        Assert.Equal(201, made.Status);
        var id = made.Json["id"]!.GetValue<string>();
        var same = await rig.CallAsync("POST", Api + "/requests", lea, Ask(Wanted));
        Assert.Equal(200, same.Status);
        Assert.Equal(id, same.Json["id"]!.GetValue<string>());
        Assert.Equal(404, (await rig.CallAsync("DELETE", Api + "/requests/" + id, noa)).Status);

        const string Reason = "Only the games this household owns.";
        var decide = Api + "/admin/requests/" + id;
        Assert.Equal(400, (await rig.CallAsync("POST", decide, admin, Decide("maybe"))).Status);
        Assert.Equal(400, (await rig.CallAsync("POST", decide, admin, Decide("done", Reason))).Status);
        Assert.Equal(404, (await rig.CallAsync("POST", Api + "/admin/requests/r_none", admin, Decide("done"))).Status);
        var declined = await rig.CallAsync("POST", decide, admin, Decide("decline", Reason));
        Assert.Equal(200, declined.Status);
        Assert.Equal("declined", declined.Json["status"]!.GetValue<string>());
        var late = await rig.CallAsync("POST", decide, admin, Decide("done"));
        Assert.Equal(409, late.Status);
        Assert.Equal("conflict", late.Code);
        var told = Assert.Single((await rig.CallAsync("GET", Api + "/requests", lea)).Json["requests"]!.AsArray());
        Assert.Equal(Reason, told!["reason"]!.GetValue<string>());

        // Asked again, the title is a new request; the first stays declined
        var again = await rig.CallAsync("POST", Api + "/requests", lea, Ask(Wanted));
        Assert.Equal(201, again.Status);
        var both = (await rig.CallAsync("GET", Api + "/requests", lea)).Json["requests"]!.AsArray()
            .ToDictionary(r => r!["id"]!.GetValue<string>(), r => r!["status"]!.GetValue<string>());
        Assert.Equal(2, both.Count);
        Assert.Equal("declined", both[id]);
        Assert.Equal("open", both[again.Json["id"]!.GetValue<string>()]);
        Assert.Equal(204, (await rig.CallAsync("DELETE", Api + "/requests/" + id, lea)).Status);
        Assert.Equal(404, (await rig.CallAsync("DELETE", Api + "/requests/" + id, lea)).Status);
    }
}
