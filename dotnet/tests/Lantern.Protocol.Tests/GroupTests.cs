// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// One account's devices together (SPEC.md § 28): the group key and what a reader concludes (vectors/groups.json), the
/// server's letterbox, and two consoles through it.
/// </summary>
public sealed class GroupTests
{
    private const string Homebrew = "org.example.frostline";

    private static readonly SaveKey Saved = SaveKey.FromBytes([.. Enumerable.Range(0, 32).Select(i => (byte)i)]);
    private static readonly GroupKey Key = GroupKey.FromSaveKey(Saved, Homebrew);
    private static readonly string[] Scopes = ["library", "saves", "groups"];

    private static List<JsonElement> Cases(string section)
    {
        var found = Spec.Vectors("groups").GetProperty(section).EnumerateArray().ToList();
        Assert.NotEmpty(found);
        return found;
    }

    private static string Text(JsonElement c, string name) => c.GetProperty(name).GetString()!;

    private static long? Whole(JsonElement value) => value.ValueKind == JsonValueKind.Null ? null : value.GetInt64();

    private static GroupKey KeyOf(JsonElement c) => GroupKey.FromSaveKey(SaveKey.FromBytes(Convert.FromHexString(Text(c, "save_key"))), Text(c, "homebrew"));

    private static Dictionary<string, long> Turns(JsonElement value) => value.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetInt64());

    [Fact]
    public void TheGroupKeyIsTheVectors()
    {
        foreach (var c in Cases("keys"))
        {
            var key = KeyOf(c);
            Assert.Equal((Text(c, "group_key"), Text(c, "key_id")), (Convert.ToHexStringLower(key.Key), key.KeyId));
            Assert.DoesNotContain(Text(c, "group_key"), key.ToString(), StringComparison.Ordinal);
            var given = new GroupKey(key.Homebrew, key.Key, key.KeyId); // as a background process has it (L-28-15)
            Assert.Equal(key.Key, given.Key);
        }
    }

    [Fact]
    public void ASealedDocumentIsTheVectors()
    {
        // L-28-18, and the plaintext as this library writes it
        foreach (var c in Cases("sealed"))
        {
            var key = KeyOf(c);
            var (device, name, seq) = (Text(c, "device_id"), Text(c, "document"), c.GetProperty("seq").GetInt64());
            var plain = Encoding.UTF8.GetBytes(Text(c, "plaintext"));
            var sent = key.Seal(device, name, seq, plain, Convert.FromHexString(Text(c, "nonce")));
            Assert.Equal(Text(c, "sealed"), Convert.ToBase64String(sent.Sealed.Span));
            Assert.Equal(plain, key.OpenText(device, name, seq, Text(c, "sealed")));
            Assert.Equal(key.KeyId, GroupRules.KeyIdOf(sent.Sealed.Span));
            var said = JsonNode.Parse(plain)!.AsObject();
            var member = (string)said["member"]!;
            var mine = said["every"] is { } every ? GroupRules.Presence(member, (int)every) : GroupRules.Document(member, said["doc"] as JsonObject);
            Assert.Equal(plain, mine);
            var read = GroupRules.ReadPlaintext(name, plain)!;
            Assert.Equal((member, (long?)said["every"]), (read.Member, read.Every));
            Assert.True(JsonNode.DeepEquals(said["doc"], read.Doc));
        }
    }

    [Fact]
    public void WhatDoesNotOpenIsRefused()
    {
        foreach (var c in Cases("refused")) // L-28-18
        {
            Assert.Throws<RefusedBackupException>(
                () => KeyOf(c).OpenText(Text(c, "device_id"), Text(c, "document"), c.GetProperty("seq").GetInt64(), Text(c, "sealed")));
        }
    }

    [Fact]
    public void ANonceIsNewEachTime() // L-28-16
    {
        var one = Key.Seal("d_1", "state", 1, "{}"u8);
        var two = Key.Seal("d_1", "state", 1, "{}"u8);
        Assert.False(one.Sealed.Span[16..40].SequenceEqual(two.Sealed.Span[16..40]));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("""{"schema":2,"member":"a1","doc":null}""")] // L-28-20
    [InlineData("""{"schema":1,"member":"A B","doc":null}""")]
    [InlineData("""{"schema":1,"member":"a1"}""")]
    [InlineData("""{"schema":1,"member":"a1","doc":3}""")]
    public void ADocumentOfAnotherFormIsAbsent(string plain) => Assert.Null(GroupRules.ReadPlaintext("state", Encoding.UTF8.GetBytes(plain)));

    [Fact]
    public void WhatAReaderConcludesIsTheVectors()
    {
        // L-28-21, L-28-22, L-28-24, L-28-26 to L-28-28, L-28-31, L-28-33, L-28-34, L-28-40
        foreach (var c in Cases("takes"))
        {
            Assert.True(GroupRules.Takes(Whole(c.GetProperty("highest")), c.GetProperty("seq").GetInt64()) == c.GetProperty("takes").GetBoolean(), Text(c, "name"));
        }

        foreach (var c in Cases("seqs"))
        {
            Assert.True(GroupRules.NextSeq(Whole(c.GetProperty("last")), c.GetProperty("now").GetInt64()) == c.GetProperty("seq").GetInt64(), Text(c, "name"));
        }

        foreach (var c in Cases("aways"))
        {
            var quiet = c.GetProperty("quiet");
            Assert.True(GroupRules.IsAway(c.GetProperty("every").GetInt64(), quiet.ValueKind == JsonValueKind.Null ? null : quiet.GetDouble()) == c.GetProperty("away").GetBoolean(), Text(c, "name"));
        }

        foreach (var c in Cases("resends"))
        {
            Assert.Equal(c.GetProperty("again").EnumerateArray().Select(a => a.GetString()!), GroupRules.ToResend(Turns(c.GetProperty("sent")), Turns(c.GetProperty("listed"))));
        }

        foreach (var c in Cases("answers"))
        {
            var said = GroupRules.ReadAnswer(
                (int?)Whole(c.GetProperty("status")), c.GetProperty("code").GetString(), c.GetProperty("took_part").GetBoolean(), Whole(c.GetProperty("offered")));
            Assert.True(said.ToString().Equals(Text(c, "is"), StringComparison.OrdinalIgnoreCase), Text(c, "name"));
        }

        foreach (var c in Cases("members"))
        {
            var did = GroupRules.JudgeMember(
                [.. c.GetProperty("confirmed").EnumerateArray().Select(m => m.GetString()!)],
                c.GetProperty("devices").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!),
                Text(c, "own"), Text(c, "member"), Text(c, "device_id"));
            Assert.True(did.ToString().Equals(Text(c, "does"), StringComparison.OrdinalIgnoreCase), Text(c, "name"));
        }

        foreach (var c in Cases("minutes"))
        {
            Assert.True(
                GroupRules.DayCount(Whole(c.GetProperty("taken")), [.. c.GetProperty("told").EnumerateArray().Select(Whole)]) == Whole(c.GetProperty("keeps")),
                Text(c, "name"));
        }
    }

    /// <summary><c>lea</c> with two consoles bound to their keys, <c>noa</c> with one, over memory or a file.</summary>
    private sealed class Home : IAsyncDisposable
    {
        private readonly TempFolder _folder = new();
        private readonly HttpTransport _transport = new();
        private readonly Dictionary<string, (string Token, SigningKey Key)> _devices = new(StringComparer.Ordinal);

        public MemoryAccounts Accounts { get; } = new();

        public MemoryTokens Tokens { get; } = new();

        public IGroupStore Store { get; private set; } = null!;

        public Served Served { get; private set; } = null!;

        public LanternServer Server => Served.Server;

        public static async Task<Home> StartAsync(bool inFile = false)
        {
            var home = new Home();
            home.Store = inFile ? new SqliteGroups(home._folder.File("groups.sqlite3")) : new MemoryGroups();
            home.Accounts.Insert(new AccountInfo("lea", Scopes));
            home.Accounts.Insert(new AccountInfo("noa", Scopes));
            home.Served = await Served.StartAsync(Served.Options() with
            {
                Auth = new ServerAuth(home.Accounts, home.Tokens) { Admin = home.Accounts },
                Saves = new SaveOptions(new MemorySaves()),
                Groups = new GroupOptions(home.Store),
            });
            foreach (var (user, device) in new[] { ("lea", "salon"), ("lea", "kid"), ("noa", "noas") })
            {
                await home.PairAsync(user, device, bound: true);
            }

            return home;
        }

        public async Task<string> PairAsync(string user, string device, bool bound)
        {
            var token = "et_" + device + "-0123456789abcdef";
            var key = SigningKey.Generate();
            _devices[device] = (token, key);
            await Tokens.InsertAsync(TokenStore.Hash(token), new TokenRecord
            {
                Id = "d_" + device,
                Account = user,
                Device = device,
                Scopes = Scopes,
                Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                Key = bound ? key.PublicKey.ToArray() : null,
            });
            return token;
        }

        public async Task<LanternClient> ClientAsync(string device, bool bound = true)
        {
            var client = new LanternClient(Served.Url, _transport);
            client.SetToken(_devices[device].Token, bound ? _devices[device].Key : null);
            await client.HandshakeAsync();
            return client;
        }

        public async Task<IReadOnlyList<string>> KeptByAsync(string user) =>
            [.. (await Store.DocumentsAsync(user)).Select(d => d.Device).Distinct().Order(StringComparer.Ordinal)];

        public async ValueTask DisposeAsync()
        {
            await Served.DisposeAsync();
            (Store as IDisposable)?.Dispose();
            _transport.Dispose();
            _folder.Dispose();
        }
    }

    private static SealedDocument Sealed(GroupKey key, string device, long seq, string name = "presence") => key.Seal(
        device, name, seq, name == "presence" ? GroupRules.Presence("a1", 60) : GroupRules.Document("a1", new JsonObject { ["schema"] = 1, ["used_min"] = 42 }));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TwoConsolesTakeWhatTheOtherLeft(bool inFile)
    {
        // L-28-6, L-28-7, L-28-8: each takes what the other left, since what it last read
        await using var home = await Home.StartAsync(inFile);
        var salon = await home.ClientAsync("salon");
        var kid = await home.ClientAsync("kid");
        var noas = await home.ClientAsync("noas");
        Assert.True(await salon.OffersAsync("groups") && await salon.GroupsOpenAsync());
        var first = await salon.GroupExchangeAsync(Homebrew);
        var me = Assert.Single(first.Devices);
        Assert.True(me.Current);
        Assert.Empty(me.Documents);
        var id = me.DeviceId;
        var answer = await salon.GroupExchangeAsync(Homebrew, [Sealed(Key, id, 100), Sealed(Key, id, 101, "day")], first.Since);
        Assert.Empty(Schemas.Validate("group-exchange", JsonSerializer.SerializeToElement(answer.ToJson())));
        Assert.Equal([("day", 101L, false), ("presence", 100L, false)], answer.Devices[0].Documents.Select(d => (d.Name, d.Seq, d.Sealed is not null)));

        var taken = await kid.GroupExchangeAsync(Homebrew);
        var other = taken.Devices[1];
        Assert.True(other.DeviceId == id && other.Seen is not null && !other.Current);
        var opened = other.Documents.ToDictionary(d => d.Name, d => GroupRules.ReadPlaintext(d.Name, Key.OpenText(id, d.Name, d.Seq, d.Sealed!))!);
        Assert.Equal(("a1", 60L), (opened["presence"].Member, opened["presence"].Every));
        Assert.Equal(42, (int)opened["day"].Doc!["used_min"]!);

        // Nothing new since: listed, without documents. An older turn is ignored, not refused.
        await salon.GroupExchangeAsync(Homebrew, [Sealed(Key, id, 99)]);
        Assert.Empty((await kid.GroupExchangeAsync(Homebrew, since: taken.Since)).Devices[1].Documents);
        await salon.GroupExchangeAsync(Homebrew, [Sealed(Key, id, 102)]);
        Assert.Equal([102L], (await kid.GroupExchangeAsync(Homebrew, since: taken.Since)).Devices[1].Documents.Select(d => d.Seq));
        Assert.Equal(2, (await kid.GroupExchangeAsync(Homebrew, since: "g_999999")).Devices[1].Documents.Count); // unknown: all
        Assert.Single((await noas.GroupExchangeAsync(Homebrew)).Devices); // another account's
        await salon.GroupLeaveAsync(Homebrew);
        Assert.Single((await kid.GroupExchangeAsync(Homebrew)).Devices);
        await salon.GroupExchangeAsync(Homebrew, [Sealed(Key, id, 103)]);
        await kid.GroupEraseAsync(Homebrew);
        Assert.Empty(Assert.Single((await salon.GroupExchangeAsync(Homebrew)).Devices).Documents);
    }

    [Fact]
    public async Task ItIsOfferedToABoundDeviceWithTheScopeAndEncryptedSaves()
    {
        // L-28-1, L-28-2
        await using var home = await Home.StartAsync();
        await home.PairAsync("lea", "bearer", bound: false);
        var bearer = await home.ClientAsync("bearer", bound: false);
        Assert.False(await bearer.OffersAsync("groups"));
        await Assert.ThrowsAsync<DocumentException>(() => bearer.GroupExchangeAsync(Homebrew));
        await Assert.ThrowsAsync<DocumentException>(() => bearer.GroupLeaveAsync(Homebrew));
        var request = new ServerRequest("POST", Demo.DemoLibrary.Base + "/v1/groups/" + Homebrew)
        {
            Headers = new Headers().Set("Host", "127.0.0.1").Set("Authorization", "Bearer et_bearer-0123456789abcdef").Set("Content-Type", "application/json"),
            Body = """{"schema":1,"documents":[]}"""u8.ToArray(),
        };
        Assert.Equal(403, (await home.Server.HandleAsync(request)).Status);

        var library = Demo.DemoLibrary.Create();
        foreach (var options in new[]
        {
            Served.Options() with { Auth = new ServerAuth(home.Accounts, home.Tokens), Saves = new SaveOptions(new MemorySaves()) },
            Served.Options() with { Auth = new ServerAuth(home.Accounts, home.Tokens), Groups = new GroupOptions(new MemoryGroups()) },
        })
        {
            await using var served = await Served.StartAsync(options, library);
            using var transport = new HttpTransport();
            var client = new LanternClient(served.Url, transport);
            client.SetToken("et_bearer-0123456789abcdef");
            Assert.False(await client.OffersAsync("groups"));
        }

        Assert.Throws<DocumentException>(() => new LanternServer(library, Served.Options() with { Groups = new GroupOptions(new MemoryGroups()) }));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheOwnerAndTheAccessesEraseWhatWasLeft(bool inFile)
    {
        // L-28-5, L-28-12: closed to new ones, a device signed out, an account deleted, the family turned off
        await using var home = await Home.StartAsync(inFile);
        var salon = await home.ClientAsync("salon");
        var kid = await home.ClientAsync("kid");
        var noas = await home.ClientAsync("noas");
        foreach (var client in new[] { salon, kid })
        {
            var device = (await client.GroupExchangeAsync(Homebrew)).Devices[0].DeviceId;
            await client.GroupExchangeAsync(Homebrew, [Sealed(Key, device, 1)]);
        }

        home.Server.GroupsNew = false;
        await noas.HandshakeAsync();
        Assert.False(await noas.GroupsOpenAsync());
        Assert.False(noas.Hello!.Limits!.GroupsNew);
        var noa = (await noas.GroupExchangeAsync(Homebrew)).Devices[0].DeviceId; // it still reads
        var refused = await Assert.ThrowsAsync<ProblemException>(() => noas.GroupExchangeAsync(Homebrew, [Sealed(Key, noa, 1)]));
        Assert.Equal(403, refused.Status);
        await salon.GroupExchangeAsync(Homebrew, [Sealed(Key, "d_salon", 2)]); // one that takes part goes on

        Assert.True(await home.Server.RevokeDeviceAsync("d_salon"));
        Assert.Equal(["d_kid"], await home.KeptByAsync("lea"));
        await home.Server.SetGroupsOnAsync(false);
        Assert.Empty(await home.Store.UsersAsync());
        await kid.HandshakeAsync();
        Assert.False(await kid.OffersAsync("groups"));
        await home.Server.SetGroupsOnAsync(true);
        home.Server.GroupsNew = true;
        await kid.HandshakeAsync();
        await kid.GroupExchangeAsync(Homebrew, [Sealed(Key, "d_kid", 3)]);

        // A token taken away elsewhere goes at the next exchange of the account
        await home.PairAsync("lea", "tablet", bound: true);
        var tablet = await home.ClientAsync("tablet");
        await tablet.GroupExchangeAsync(Homebrew, [Sealed(Key, "d_tablet", 4)]);
        await home.Tokens.RevokeAsync(TokenStore.Hash("et_tablet-0123456789abcdef"));
        await kid.GroupExchangeAsync(Homebrew);
        Assert.Equal(["d_kid"], await home.KeptByAsync("lea"));
        await home.Server.DeleteAccountAsync("lea");
        Assert.Empty(await home.Store.UsersAsync());
    }

    [Fact]
    public async Task TheLimits()
    {
        // L-28-9, L-28-10: 16 names, 8 homebrews, 16,384 bytes, and nothing in clear
        await using var home = await Home.StartAsync();
        var salon = await home.ClientAsync("salon");
        const string Device = "d_salon";
        await salon.GroupExchangeAsync(Homebrew, [.. Enumerable.Range(0, 16).Select(i => Sealed(Key, Device, 1, "n" + i))]);
        var more = await Assert.ThrowsAsync<ProblemException>(() => salon.GroupExchangeAsync(Homebrew, [Sealed(Key, Device, 1, "one_more")]));
        Assert.Equal(413, more.Status);
        for (var i = 0; i < 7; i++)
        {
            var other = GroupKey.FromSaveKey(Saved, Homebrew + "-" + i);
            await salon.GroupExchangeAsync(other.Homebrew, [Sealed(other, Device, 1)]);
        }

        var ninth = GroupKey.FromSaveKey(Saved, "org.example.ninth");
        Assert.Equal(413, (await Assert.ThrowsAsync<ProblemException>(() => salon.GroupExchangeAsync(ninth.Homebrew, [Sealed(ninth, Device, 1)]))).Status);
        await Assert.ThrowsAsync<DocumentException>(() => salon.GroupExchangeAsync(Homebrew, [new SealedDocument("state", 1, new byte[60])]));
        Assert.Throws<DocumentException>(() => Key.Seal(Device, "state", 1, new byte[16384]));
        await Assert.ThrowsAsync<DocumentException>(() => salon.GroupExchangeAsync("../x"));

        // What the server refuses, whoever sends it, with nothing kept
        var good = Convert.ToBase64String(Sealed(Key, "d_noas", 1, "state").Sealed.Span);
        foreach (var (body, status) in new (string, int)[]
        {
            ($$"""{"schema":1,"documents":[{"name":"state","seq":1,"sealed":"{{good}}"},{"name":"day","seq":1,"sealed":"{{Convert.ToBase64String(new byte[60])}}"}]}""", 400),
            ($$"""{"schema":1,"documents":[{"name":"state","seq":0,"sealed":"{{good}}"}]}""", 400),
            ($$"""{"schema":1,"documents":[{"name":"State","seq":1,"sealed":"{{good}}"}]}""", 400),
            ($$"""{"schema":1,"documents":[{"name":"state","seq":1,"sealed":" {{good}}"}]}""", 400),
            ($$"""{"schema":1,"documents":[{"name":"state","seq":1,"sealed":"{{Convert.ToBase64String(new byte[16385])}}"}]}""", 413),
            ("""{"schema":1,"since":3,"documents":[]}""", 400),
            ("""{"schema":1}""", 400),
        })
        {
            var reply = await SendAsync(home, "noas", body);
            Assert.True(reply == status, body + " " + reply);
        }

        Assert.Empty(await home.Store.DocumentsAsync("noa"));
    }

    private static async Task<int> SendAsync(Home home, string device, string body)
    {
        var client = await home.ClientAsync(device);
        var call = new LanternClient.Call("test", "/groups/" + Homebrew) { Method = "POST", Body = Encoding.UTF8.GetBytes(body), JsonBody = true };
        try
        {
            await client.SendAsync(call, CancellationToken.None);
            return 200;
        }
        catch (ProblemException refused)
        {
            return refused.Status;
        }
    }

    [Fact]
    public async Task AServiceIsOffUntilProposedAndNeverRequired()
    {
        // L-5.12-1
        await using var home = await Home.StartAsync();
        var client = await home.ClientAsync("salon");
        Assert.Null(client.Hello!.Asks);
        home.Server.Services = new Dictionary<string, ServiceLevel> { ["groups"] = ServiceLevel.Proposed };
        var hello = await client.HandshakeAsync();
        Assert.Equal(["groups"], hello.Asks!.Services!.Proposed!);
        Assert.Empty(hello.Asks.Services.Required!);
        Assert.True(AsksRules.PlanServicesOf(hello, ["groups"]).Pair);
        Assert.Throws<DocumentException>(() => home.Server.Services = new Dictionary<string, ServiceLevel> { ["groups"] = ServiceLevel.Required });
        home.Server.GroupsNew = false;
        Assert.Null((await client.HandshakeAsync()).Asks);
    }
}
