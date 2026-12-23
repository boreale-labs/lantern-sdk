// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Server;
using Xunit;
using static Lantern.Tests.ServerAccountTests;

namespace Lantern.Tests;

/// <summary>
/// Messages whose readers were chosen by telemetry (SPEC.md § 5.9, § 5.10): the server's own pages choose, the message says
/// so, and whoever stops is chosen no more. Over the messages in memory, then in a file.
/// </summary>
public sealed class MessageTargetsTests
{
    private const string Shelf = "org.example.exampleshelf", Notes = "org.example.frostline-notes";
    private const string Console = "k7Xc2Rj9TqLw4VbZs81NfA", Other = "Hq3mUe5YpB0dWt6KoGx9Cr";
    private const string First = "Zk3vQ0s1T9bXhR7mWc2LpA", Second = "b8NwYf6JrD1uEo5SaHi7Mg";
    private const string One = "/telemetry/" + Console + "/" + Shelf, NotesOne = "/telemetry/" + Console + "/" + Notes;
    private const string OtherOne = "/telemetry/" + Other + "/" + Shelf, OtherNotes = "/telemetry/" + Other + "/" + Notes;
    private const string SendId = "a-client-id-of-the-page";
    private const long Day = 86400;

    private static readonly TelemetrySettings All = new() { Uses = TelemetryRules.Uses };

    public static TheoryData<bool> Kinds => [false, true];

    private static ServerOptions Options(IMessageStore messages) => Desk.Options() with
    {
        Messages = messages,
        MessageParts = new MessageParts(),
        Telemetry = new MemoryTelemetry(),
        TelemetrySettings = All,
    };

    /// <summary>A desk where lea has two devices more, <c>lea2</c> and <c>lea3</c>.</summary>
    private static async Task<Desk> DeskAsync(IMessageStore messages)
    {
        var desk = await Desk.CreateAsync(Options(messages));
        await desk.PairAsync("lea", "lea2");
        await desk.PairAsync("lea", "lea3");
        return desk;
    }

    private static async Task RunAsync(bool inFile, Func<Desk, IMessageStore, Task> test)
    {
        using var stores = new Stores(inFile);
        await test(await DeskAsync(stores.Messages), stores.Messages);
    }

    private static JsonObject Doc(string consent = First, params string[] uses) => new()
    {
        ["schema"] = 1,
        ["consent"] = consent,
        ["uses"] = new JsonArray([.. (uses.Length == 0 ? ["view", "messages"] : uses).Select(u => (JsonNode?)u)]),
        ["refused"] = new JsonArray(),
        ["app"] = new JsonObject { ["name"] = "ExampleShelf", ["version"] = "2.7.0" },
        ["system"] = new JsonObject { ["version"] = "23.0.1" },
    };

    private static Task<Answer> PutAsync(Desk desk, string device, string path, JsonObject? doc = null) =>
        desk.AskAsync(device, "PUT", path + "?platform=switch", doc ?? Doc());

    private static async Task ShareAsync(Desk desk, string device, string path, JsonObject? doc = null, int status = 201) =>
        Assert.Equal(status, (await PutAsync(desk, device, path, doc)).Status);

    private static async Task EraseAsync(Desk desk, string device, string path, int status = 204) =>
        Assert.Equal(status, (await desk.AskAsync(device, "DELETE", path)).Status);

    private static Task<IReadOnlyList<StoredTelemetry>> ChooseAsync(Desk desk) => desk.Server.Telemetry!.EntriesAsync(use: "messages");

    private static AdminMessageCreate Draft(string? id = null, string body = "Hello") => new() { Schema = 1, ClientId = id ?? Cid(), Body = body };

    /// <summary>Writes to these consoles, and gives the ids of the messages.</summary>
    private static async Task<string[]> TellAsync(Desk desk, IEnumerable<StoredTelemetry> consoles, AdminMessageCreate? draft = null) =>
        [.. (await desk.Server.WriteToConsolesAsync(draft ?? Draft(), consoles)).Select(m => m.Id)];

    private static async Task<JsonArray> ListAsync(Desk desk, string device)
    {
        var page = await desk.AskAsync(device, "GET", "/messages");
        Assert.Empty(Schemas.Validate("messages", JsonSerializer.SerializeToElement(page.Json)));
        return page.Items;
    }

    /// <summary>The consoles that the last message of the account names, sorted, each with its device.</summary>
    private static async Task<string[]> NamedAsync(Desk desk, string device)
    {
        var last = (await ListAsync(desk, device))[0]!;
        Assert.Equal((true, "Hello"), ((bool?)last["targeted"], (string?)last["body"]));
        return [.. (last["targets"]?.AsArray() ?? []).Select(t => (string)t!["console"]! + " " + (string)t["device"]!).Order(StringComparer.Ordinal)];
    }

    // L-5.9-48: once for an account, however many of its consoles are chosen, and by no other use
    [Theory]
    [MemberData(nameof(Kinds))]
    public Task AMessageSaysThatItWasChosenAndForWhichConsoles(bool inFile) => RunAsync(inFile, async (desk, _) =>
    {
        await ShareAsync(desk, "lea", One);
        await ShareAsync(desk, "lea2", OtherOne);
        await ShareAsync(desk, "lea2", OtherNotes); // the same console by another of its apps
        await ShareAsync(desk, "noa", One, Doc(First, "view")); // shared, and not to be chosen by
        var all = await desk.Server.Telemetry!.EntriesAsync();
        Assert.Equal((4, 3), (all.Count, (await ChooseAsync(desk)).Count));
        Assert.Single(await TellAsync(desk, all)); // whatever it is given, that use is the agreement
        Assert.Empty(await ListAsync(desk, "noa"));
        string[] both = [Other + " lea2", Console + " lea"];
        Assert.Equal(both, await NamedAsync(desk, "lea"));
        Assert.Equal(both, await NamedAsync(desk, "lea2"));
        var message = Message.FromJson(JsonSerializer.SerializeToElement((await ListAsync(desk, "lea"))[0]));
        Assert.True(new Abilities().Show(message).Stop); // the app leads to stopping it (L-5.9-50)

        var page = await desk.AskAsync("ada", "GET", "/admin/messages");
        Assert.Empty(Schemas.Validate("admin-messages", JsonSerializer.SerializeToElement(page.Json)));
        var seen = Assert.Single(page.Items)!;
        Assert.Equal((true, 2), ((bool?)seen["targeted"], seen["targets"]!.AsArray().Count));

        await desk.Server.WriteMessageAsync(new AdminMessageCreate { Schema = 1, ClientId = Cid(), Body = "Everyone", Everyone = true });
        var plain = (await ListAsync(desk, "lea"))[0]!.AsObject();
        Assert.False(plain.ContainsKey("targeted") || plain.ContainsKey("targets"));
    });

    [Theory]
    [MemberData(nameof(Kinds))]
    public Task EachAccountHasItsOwnMessage(bool inFile) => RunAsync(inFile, async (desk, _) =>
    {
        await ShareAsync(desk, "lea", One);
        await ShareAsync(desk, "noa", OtherOne);
        var chosen = await ChooseAsync(desk);
        var draft = new AdminMessageCreate { Schema = 1, ClientId = SendId, Body = "Hello", Level = "quiet", Author = "Ada" };
        var first = await TellAsync(desk, chosen.Where(e => e.Key.User == "lea"), draft); // a send cut short
        var made = await TellAsync(desk, chosen, draft);
        Assert.Equal((2, first[0]), (made.Length, made[0]));
        Assert.Equal(made, await TellAsync(desk, chosen, draft));
        Assert.Equal([Console + " lea"], await NamedAsync(desk, "lea"));
        Assert.Equal([Other + " noa"], await NamedAsync(desk, "noa"));
        var mine = (await ListAsync(desk, "lea"))[0]!;
        Assert.Equal(("quiet", "Ada"), ((string?)mine["level"], (string?)mine["author"]));

        foreach (var (status, bad) in new[]
        {
            (409, Draft(SendId, "Another")),
            (400, Draft("short")),
            (400, Draft(body: " ")),
            (400, new AdminMessageCreate { Schema = 1, ClientId = Cid(), Body = "Hello", Level = "loud" }),
        })
        {
            Assert.Equal(status, (await Assert.ThrowsAsync<ServerProblemException>(() => TellAsync(desk, chosen, bad))).Status);
        }

        foreach (var bad in new AdminMessageCreate[]
        {
            new() { Schema = 1, ClientId = Cid(), Body = "Hello", User = "lea" },
            new() { Schema = 1, ClientId = Cid(), Body = "Hello", Everyone = true },
            new() { Schema = 1, ClientId = Cid(), Body = "Hello", ReplyTo = made[0] },
        })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => TellAsync(desk, chosen, bad));
        }

        Assert.Empty(await TellAsync(desk, []));
        Assert.Single(await ListAsync(desk, "lea"));
        Assert.Single(await ListAsync(desk, "noa"));
    });

    private static readonly Dictionary<string, Func<Desk, Task>> Stops = new()
    {
        ["the use"] = desk => EraseAsync(desk, "lea", One + "/messages"),
        ["the entry"] = desk => EraseAsync(desk, "lea", One),
        ["all"] = desk => EraseAsync(desk, "lea", "/telemetry"),
        ["a new document without it"] = desk => ShareAsync(desk, "lea", One, Doc(Second, "view"), 200),
        ["signing out"] = desk => EraseAsync(desk, "lea", "/account/devices/current"),
        ["the token gone"] = async desk => Assert.True(await desk.Tokens.RevokeAsync(TokenStore.Hash("et_lea"))), // not through the server
        ["the owner"] = desk => desk.Server.Telemetry!.SetSettingsAsync(new TelemetrySettings { Uses = ["view"] }),
        ["telemetry off"] = desk => desk.Server.Telemetry!.SetSettingsAsync(new TelemetrySettings()),
        ["its age"] = async desk =>
        {
            await desk.Server.Telemetry!.SetSettingsAsync(All with { Days = 30 });
            desk.Now += 40 * Day;
        },
        ["its only use left"] = async desk =>
        {
            await EraseAsync(desk, "lea", One + "/view");
            await EraseAsync(desk, "lea", One + "/messages");
        },
    };

    public static TheoryData<bool, string> StopCases
    {
        get
        {
            var cases = new TheoryData<bool, string>();
            foreach (var how in Stops.Keys)
            {
                cases.Add(false, how);
                cases.Add(true, how);
            }

            return cases;
        }
    }

    // L-5.9-51: nor by a message prepared before; the message stays, without it
    [Theory]
    [MemberData(nameof(StopCases))]
    public Task AConsoleThatStopsIsChosenNoMore(bool inFile, string how) => RunAsync(inFile, async (desk, _) =>
    {
        await ShareAsync(desk, "lea", One);
        var prepared = await ChooseAsync(desk);
        await TellAsync(desk, prepared);
        Assert.Equal([Console + " lea"], await NamedAsync(desk, "lea3"));
        await Stops[how](desk);
        Assert.Empty(await NamedAsync(desk, "lea3"));
        Assert.Empty(await TellAsync(desk, prepared));
        Assert.Single(await ListAsync(desk, "lea3"));
    });

    // L-5.9-51
    [Theory]
    [MemberData(nameof(Kinds))]
    public Task OnlyWhatStoppedIsTakenOut(bool inFile) => RunAsync(inFile, async (desk, _) =>
    {
        await ShareAsync(desk, "lea", One);
        await ShareAsync(desk, "lea", NotesOne);
        await ShareAsync(desk, "lea2", OtherOne);
        await ShareAsync(desk, "noa", One); // the same id, for another account
        await TellAsync(desk, await ChooseAsync(desk));
        await EraseAsync(desk, "lea", One + "/view"); // not the use
        await EraseAsync(desk, "lea", One + "/messages"); // by one app: the other still lets it be chosen
        Assert.Equal([Other + " lea2", Console + " lea"], await NamedAsync(desk, "lea"));
        await EraseAsync(desk, "lea", NotesOne);
        Assert.Equal([Other + " lea2"], await NamedAsync(desk, "lea"));
        Assert.Equal([Console + " noa"], await NamedAsync(desk, "noa"));
    });

    // L-5.9-51
    [Theory]
    [MemberData(nameof(Kinds))]
    public Task AnAgreementMadeAnewIsAnotherChoice(bool inFile) => RunAsync(inFile, async (desk, _) =>
    {
        await ShareAsync(desk, "lea", One);
        var prepared = await ChooseAsync(desk);
        await TellAsync(desk, prepared);
        await EraseAsync(desk, "lea", "/telemetry");
        await ShareAsync(desk, "lea", One, Doc(Second));
        Assert.Empty(await NamedAsync(desk, "lea"));
        Assert.Empty(await TellAsync(desk, prepared));
        Assert.Single(await TellAsync(desk, await ChooseAsync(desk)));
        Assert.Equal([Console + " lea"], await NamedAsync(desk, "lea"));
    });

    [Theory]
    [MemberData(nameof(Kinds))]
    public Task AnAccountDeletedGetsNothing(bool inFile) => RunAsync(inFile, async (desk, messages) =>
    {
        await ShareAsync(desk, "lea", One);
        var prepared = await ChooseAsync(desk);
        await TellAsync(desk, prepared);
        await desk.Server.DeleteAccountAsync("lea");
        Assert.Empty(await TellAsync(desk, prepared));
        Assert.Empty(await messages.TargetsAsync(null));
    });

    // Its account is told, as of any other message (§ 18.2)
    [Fact]
    public async Task AMessageToConsolesIsAnEvent()
    {
        var desk = await DeskAsync(new MemoryMessages());
        await ShareAsync(desk, "lea", One);
        var since = Uri.EscapeDataString((string)(await desk.AskAsync("lea", "GET", "/changes")).Json!["since"]!);
        var made = Assert.Single(await TellAsync(desk, await ChooseAsync(desk)));
        var told = Assert.Single((await desk.AskAsync("lea", "GET", "/changes?wait=0&since=" + since)).Json!["events"]!.AsArray())!["data"]!;
        Assert.Equal((made, 1), ((string?)told["id"], (int)told["unread"]!));
    }

    // L-5.9-51: a server started again without its telemetry shares nothing any more
    [Theory]
    [MemberData(nameof(Kinds))]
    public Task NoTargetWithoutTelemetry(bool inFile) => RunAsync(inFile, async (desk, messages) =>
    {
        await ShareAsync(desk, "lea", One);
        var chosen = await ChooseAsync(desk);
        await TellAsync(desk, chosen);
        var again = await Desk.CreateAsync(Desk.Options() with { Messages = messages });
        Assert.Empty(await NamedAsync(again, "lea"));
        Assert.Empty(Assert.Single(await messages.TargetsAsync(null)).Value);
        await Assert.ThrowsAsync<InvalidOperationException>(() => TellAsync(again, chosen));
    });

    /// <summary>Messages kept by a store that takes no console out: a proxy, for its other methods are those of the one in memory.</summary>
    public class Stuck : System.Reflection.DispatchProxy
    {
        private readonly MemoryMessages _kept = new();

        protected override object? Invoke(System.Reflection.MethodInfo? targetMethod, object?[]? args) =>
            targetMethod!.Name == nameof(IMessageStore.UntargetAsync) ? throw new IOException("the disk is full") : targetMethod.Invoke(_kept, args);
    }

    // What cannot be taken out of the messages is not said to be stopped: the entry stays, to be stopped again
    [Fact]
    public async Task AStopThatTheMessagesDidNotTakeIsNotOne()
    {
        var desk = await DeskAsync(System.Reflection.DispatchProxy.Create<IMessageStore, Stuck>());
        await ShareAsync(desk, "lea", One);
        foreach (var path in new[] { One, One + "/messages", "/telemetry" })
        {
            await EraseAsync(desk, "lea", path, 500);
        }

        Assert.Single(await ChooseAsync(desk));
    }

    // L-5.9-51: neither waits for the other for ever, and whoever stopped is in no message
    [Theory]
    [MemberData(nameof(Kinds))]
    public Task WritingWhileConsolesStop(bool inFile) => RunAsync(inFile, async (desk, messages) =>
    {
        const int Rounds = 60;
        async Task StopAsync()
        {
            for (var i = 0; i < Rounds; i++)
            {
                await ShareAsync(desk, "lea", One, Doc(FormattableString.Invariant($"an-agreement-of-round-{i:D3}")));
                await EraseAsync(desk, "lea", One + "/view");
                await desk.Server.Telemetry!.StopAllAsync("lea");
            }
        }

        async Task WriteAsync()
        {
            for (var i = 0; i < Rounds; i++)
            {
                await TellAsync(desk, await ChooseAsync(desk));
                Assert.Equal(200, (await desk.AskAsync("lea2", "GET", "/messages")).Status);
                Assert.Equal(200, (await desk.AskAsync("ada", "GET", "/admin/messages")).Status);
            }
        }

        await Task.WhenAll(Task.Run(StopAsync), Task.Run(WriteAsync), Task.Run(WriteAsync)).WaitAsync(TimeSpan.FromMinutes(1));
        Assert.All(await messages.TargetsAsync(null), t => Assert.Empty(t.Value));
    });
}
