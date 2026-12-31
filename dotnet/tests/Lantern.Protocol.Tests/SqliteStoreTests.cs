// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Lantern.Server;
using Microsoft.Data.Sqlite;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// The files of the SQLite stores. What a store does, in memory or in a file, is in <see cref="StoreContractTests"/>,
/// <see cref="ServerAccountTests"/> and <see cref="ServerTelemetryTests"/>.
/// </summary>
public sealed class SqliteStoreTests
{
    private const long At = 1_794_049_200; // 2026-11-07T11:00:00Z

    // What the Python side writes (typescript/test/fixtures/sqlite_cross.py), and what is written here for it to read
    private static readonly StoredActivity[] Deeds =
    [
        new("a_1", "lea", "download", At, "console", "d_1") { Platform = "switch", TitleId = "0100000000000001", Name = "Frostline", Seq = 1 },
        new("a_2", "lea", "signed_out", At + 1800, "tablet", "d_2") { Seq = 2 },
    ];

    private static readonly StoredMessage Letter = new("m_1", "account", "lea", "lea", "client-0000000001", At, "Is it coming?\nThanks")
    {
        Language = "en",
        Device = "console",
        Subject = new StoredSubject("title", "switch", "0100000000000001"),
        Seq = 1,
    };

    private static readonly StoredMessage Notice = new("m_2", "server", "ada", null, "client-0000000002", At + 1800, "Tonight.")
    {
        Level = "important",
        Author = "Ada",
        Expires = 4_070_908_800, // 2099-01-01T00:00:00Z
        Seq = 2,
    };

    private static readonly StoredTelemetry Living = new(
        new("lea", "k7Xc2Rj9TqLw4VbZs81NfA", "org.example.exampleshelf"), "switch", "Zk3vQ0s1T9bXhR7mWc2LpA", 1_797_967_800, "Console du salon", "d_1")
    {
        Uses = ["view", "history"],
        Sections = ["system"],
        Refused = ["apps", "play"],
        Stopped = ["messages"],
        Size = 75,
        Since = "2026-12-01",
        HistoryDays = null, // no limit
        HistorySize = 120,
        Seq = 1,
    };

    // The same console by another app, with no history yet
    private static readonly StoredTelemetry Notes = Living with
    {
        Key = Living.Key with { Homebrew = "org.example.frostline-notes" },
        Since = null,
        HistoryDays = 30,
        HistorySize = 0,
        Seq = 2,
    };

    // A console whose user stopped it all
    private static readonly TelemetryKey Ended = Living.Key with { Console = "Hq3mUe5YpB0dWt6KoGx9Cr" };

    private const string LivingDocument = """{"app":{"name":"Étagère","version":"2.7.0"},"system":{"version":"23.0.1"}}""";

    private const string LivingHistory =
        """{"changes":[{"day":"2026-12-01","part":"system","after":{"version":"23.0.1"}}],"play":{"2026-W51":{"0100ABCD00010000":340}}}""";

    // What messages hold beyond a text, as sqlite_cross.py writes it too
    private const long Said = At + 1800; // 2026-11-07T11:30:00Z

    private static readonly byte[] Picture = [.. "a picture"u8];

    private static readonly StoredImage Image = new(Digests.Sha256Hex(Picture), "image/png", 128, 72, 9);

    private static readonly StoredMessage Rich = new("m_1", "server", "ada", null, "client-0000000001", Said, "Été")
    {
        Level = "quiet",
        Display = "list",
        Rich = [new TextBlock("paragraph") { Runs = [new("Été", Bold: true)] }.ToBlock()],
        Image = Image.Sha256,
        Actions = [new MessageButton("answer") { Choices = [new("yes", "Oui"), new("no", "Non")] }.ToAction()],
        Seq = 1,
    };

    public static TheoryData<string> Kinds => ["accounts", "activity", "events", "journal", "messages", "offline", "requests", "sync", "telemetry"];

    /// <summary>The schema of a kind of file.</summary>
    private static long SchemaOf(string kind) => kind == "accounts" ? 2 : 1;

    /// <summary>The same, and what came to a file later.</summary>
    public static TheoryData<string> Contents =>
    [
        "accounts", "activity", "events", "journal", "messages", "rich-messages", "message-targets", "offline", "requests", "sync", "telemetry",
    ];

    private static void Open(string kind, string path)
    {
        using IDisposable store = kind switch
        {
            "accounts" => new SqliteAccounts(path),
            "activity" => new SqliteActivity(path),
            "events" => new SqliteEvents(path),
            "journal" => new SqliteJournal(path),
            "messages" => new SqliteMessages(path),
            "offline" => new SqliteOffline(path),
            "requests" => new SqliteRequests(path),
            "sync" => new SqliteSync(path),
            _ => new SqliteTelemetry(path),
        };
    }

    private static Task FillAsync(string kind, string path) => kind switch
    {
        "accounts" => FillAccountsAsync(path),
        "activity" => FillActivityAsync(path),
        "events" => FillEventsAsync(path),
        "journal" => FillJournalAsync(path),
        "messages" => FillMessagesAsync(path),
        "rich-messages" => FillRichMessagesAsync(path),
        "message-targets" => FillMessageTargetsAsync(path),
        "offline" => FillOfflineAsync(path),
        "requests" => FillRequestsAsync(path),
        "sync" => FillSyncAsync(path),
        _ => FillTelemetryAsync(path),
    };

    private static Task CheckAsync(string kind, string path) => kind switch
    {
        "accounts" => CheckAccountsAsync(path),
        "activity" => CheckActivityAsync(path),
        "events" => CheckEventsAsync(path),
        "journal" => CheckJournalAsync(path),
        "messages" => CheckMessagesAsync(path),
        "rich-messages" => CheckRichMessagesAsync(path),
        "message-targets" => CheckMessageTargetsAsync(path),
        "offline" => CheckOfflineAsync(path),
        "requests" => CheckRequestsAsync(path),
        "sync" => CheckSyncAsync(path),
        _ => CheckTelemetryAsync(path),
    };

    private static async Task FillAccountsAsync(string path)
    {
        using var store = new SqliteAccounts(path);
        await store.CreateUserAsync(new AccountInfo("lea", ["library", "saves"]) { RatingCap = new RatingCap { Age = 7, Unrated = "hide" } });
        await store.CreateUserAsync(new AccountInfo("ada", ["library"]) { Frozen = true });
        await store.InsertAsync(new string('a', 64), new TokenRecord
        {
            Id = "d_1",
            Account = "lea",
            Device = "console",
            Scopes = ["library", "saves"],
            Created = At,
            Key = Enumerable.Repeat((byte)107, 32).ToArray(),
            RatingCap = new RatingCap { Age = 12 },
            App = new ClientApp { Name = "Paper Shelf", Version = "2.1.0" },
        });
        await store.InsertAsync(
            new string('b', 64), new TokenRecord { Id = "d_2", Account = "ada", Device = "tablet", Scopes = ["library"], Created = At, Suspended = true });
        await store.UpdateAsync("d_2", "tablet 2");
        await store.UsedAsync("d_2", At + 3540);
        await store.CreateInvitationAsync(new AccountInvitation
        {
            Id = "i_1",
            Code = "BCDF-GHJK-LMNP-QRST",
            User = "lea",
            Scopes = ["library"],
            Expires = 4_070_908_800, // 2099-01-01T00:00:00Z
            Devices = 2,
            RatingCap = new RatingCap { Age = 10 },
            Note = "for Noor",
            Created = At,
        });
    }

    private static async Task CheckAccountsAsync(string path)
    {
        using var store = new SqliteAccounts(path);
        Assert.Equal([("ada", true, null), ("lea", false, 7L)], (await store.UsersAsync()).Select(u => (u.Name, u.Frozen, u.RatingCap?.Age)));
        Assert.Equal(["library", "saves"], (await store.AccountAsync("lea"))!.Scopes);
        var devices = await store.ListAsync();
        Assert.Equal(2, devices.Count);
        var (console, tablet) = (devices[0].Record, devices[1].Record);
        Assert.Equal(("lea", "console", 12L, "2.1.0"), (console.Account, console.Device, console.RatingCap?.Age, console.App?.Version));
        Assert.Equal(Enumerable.Repeat((byte)107, 32), console.Key!);
        Assert.Equal((false, null, null), (console.Suspended, console.LastUsed, console.Expires));
        Assert.Equal(console.Id, (await store.FindAsync(devices[0].Hash))!.Id);
        Assert.Equal(("tablet 2", true, At + 3540, null), (tablet.Device, tablet.Suspended, tablet.LastUsed, tablet.Key));
        var invitation = Assert.Single(await store.InvitationsAsync());
        Assert.Equal(("lea", 2, "for Noor", 10L), (invitation.User, invitation.Devices, invitation.Note, invitation.RatingCap?.Age));
        Assert.Equal(invitation.Id, (await store.RedeemAsync(PairingText.Typed(invitation.Code), At))!.Id);
    }

    private static readonly StoredRequest[] Asked =
    [
        new("r1", "lea", "switch", "0100000000000001", "open", At) { Name = "Frostline" },
        new("r2", "ada", "ps5", "CUSA00001", "declined", At + 1800) { Reason = "not this year", Updated = At + 2700 },
    ];

    private static async Task FillRequestsAsync(string path)
    {
        using var store = new SqliteRequests(path);
        await store.AddAsync(Asked[0]);
        await store.AddAsync(Asked[1] with { Status = "open", Reason = null, Updated = null });
        await store.SetStatusAsync("r2", "declined", "not this year", At + 2700);
    }

    private static async Task CheckRequestsAsync(string path)
    {
        using var store = new SqliteRequests(path);
        Assert.Equal(Asked, await store.RequestsAsync(null));
    }

    private static string Times(string two) => string.Concat(Enumerable.Repeat(two, 32));

    private static readonly StoredPermit[] Signed =
    [
        new(1, "t1", "switch", Times("aa"), 100, 200, Times("bb")),
        new(2, "t2", null, Times("cc"), 110, 210, Times("dd")),
    ];

    private static readonly StoredCard Vouched = new("0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23", "t1", 300);

    private static async Task FillOfflineAsync(string path)
    {
        using var store = new SqliteOffline(path);
        await store.ChangeAsync(state =>
        {
            state.Add(Signed[0], [Times("11"), Times("22")]);
            state.Add(Signed[1], []);
            state.Withdraw(new Withdrawn(150, new Dictionary<string, long> { [Times("ee")] = 200 }, new Dictionary<string, long> { [Times("11")] = 210 }));
            state.KeepCard(Vouched);
        });
    }

    private static async Task CheckOfflineAsync(string path)
    {
        using var store = new SqliteOffline(path);
        await store.ChangeAsync(state =>
        {
            Assert.Equal(Signed, state.Permits());
            Assert.Equal([Times("11"), Times("22")], state.Files(Times("bb")));
            Assert.Empty(state.Files(Times("dd")));
            var gone = state.Withdrawn();
            Assert.Equal((150, 200, 210), (gone.Iat, gone.Keys[Times("ee")], gone.Files[Times("11")]));
            Assert.Equal([Vouched], state.Cards());
        });
    }

    private const string Wished = "2026-11-07T11:00:00.000Z";

    private static async Task FillSyncAsync(string path)
    {
        using var store = new SqliteSync(path);
        SyncItem[] items =
        [
            new() { Key = "a", Updated = Wished, Value = new JsonObject { ["x"] = new JsonArray(1, 2) } },
            new() { Key = "b", Updated = Wished, Value = 1 },
        ];
        await store.MergeAsync("mira", "wishes", (await store.OverviewAsync("mira", [])).Generation, items, null, (At + 3600) * 1000, 300, 10);
    }

    private static async Task CheckSyncAsync(string path)
    {
        using var store = new SqliteSync(path);
        var read = await store.ReadAsync("mira", "wishes", null);
        Assert.StartsWith("g_", read.Generation, StringComparison.Ordinal);
        Assert.Equal(
            [("a", 1, Wished, (At + 3600) * 1000, """{"x":[1,2]}"""), ("b", 2, Wished, (At + 3600) * 1000, "1")],
            read.Items.Select(i => (i.Key, i.Rev, i.Updated, i.Kept, i.Value!.ToJsonString())));
    }

    private const string Named = "0100000000000001";

    private static readonly StoredEvent[] Told =
    [
        new(1, "s_1", "sync", new JsonObject { ["schema"] = 1 }) { Audience = new EventAudience { Scope = "sync.read", User = "lea" } },
        new(2, "s_2", "save", new JsonObject { ["schema"] = 1, ["title_id"] = Named, ["device"] = "Console d'été" })
        {
            Audience = new EventAudience { Scope = "saves", User = "lea", Platform = "switch", TitleId = Named },
        },
        new(3, "s_3", "library", new JsonObject { ["schema"] = 1 })
        {
            Audience = new EventAudience { Scope = "library" },
            Changes =
            [
                new("apps", "switch", Named),
                new("homebrew", "switch", Ratings: [new Rating { System = "pegi", RatingValue = "12", Extra = new Dictionary<string, JsonNode?> { ["since"] = 2026 } }]),
            ],
        },
    ];

    private static Task FillEventsAsync(string path)
    {
        using var store = new SqliteEvents(path);
        foreach (var told in Told)
        {
            store.Add(seq => told with { Seq = seq }, keep: 2);
        }

        return Task.CompletedTask;
    }

    private static Task CheckEventsAsync(string path)
    {
        using var store = new SqliteEvents(path);
        Assert.Equal((3, 1), (store.Seq, store.Floor));
        var kept = store.After(0);
        Assert.Equal(["s_2", "s_3"], kept.Select(e => e.Id));
        foreach (var (expected, got) in Told.Skip(1).Zip(kept))
        {
            Assert.Equal((expected.Seq, expected.Event, expected.Audience), (got.Seq, got.Event, got.Audience));
            Assert.True(JsonNode.DeepEquals(expected.Data, got.Data), got.Data.ToJsonString());
            Assert.Equal(expected.Changes.Select(c => (c.Family, c.Platform, c.TitleId)), got.Changes.Select(c => (c.Family, c.Platform, c.TitleId)));
        }

        Assert.Null(kept[1].Changes[0].Ratings);
        var rating = Assert.Single(kept[1].Changes[1].Ratings!);
        Assert.Equal(("pegi", "12", 2026), (rating.System, rating.RatingValue, rating.Extra["since"]!.GetValue<int>()));

        // The places go on, and what was dropped stays so when more is kept
        Assert.Equal(4, store.Add(seq => Told[0] with { Seq = seq }, keep: 100).Seq);
        Assert.Equal((4, 1), (store.Seq, store.Floor));
        return Task.CompletedTask;
    }

    private static Task FillJournalAsync(string path)
    {
        using var journal = new SqliteJournal(path, keep: 10);
        journal.Record("added", "a1", "switch");
        journal.Record("title", "switch/0100", "switch");
        journal.Record("added", "a2", "ps5");
        return Task.CompletedTask;
    }

    private static Task CheckJournalAsync(string path)
    {
        using var journal = new SqliteJournal(path, keep: 2);
        Assert.Equal((3, 0), (journal.Position, journal.Oldest));
        Assert.Equal([new("added", "a1", "switch"), new("title", "switch/0100", "switch"), new("added", "a2", "ps5")], journal.Since(0, null));
        journal.Record("removed", "a2", "ps5");
        Assert.Equal((4, 2), (journal.Position, journal.Oldest));
        Assert.Equal([new("added", "a2", "ps5"), new("removed", "a2", "ps5")], journal.Since(2, "ps5"));
        return Task.CompletedTask;
    }

    [Fact]
    public async Task AGroupsFileIsTheOneOfThePythonLibrary()
    {
        if (Environment.GetEnvironmentVariable("LANTERN_PYTHON") is not { } python)
        {
            return; // LANTERN_PYTHON is not set
        }

        // Reads what was kept here, then keeps a document of its own
        const string Script = """
            import sys
            sys.path.insert(0, sys.argv[1])
            from lantern.server import SqliteGroups, StoredGroupDocument
            with SqliteGroups(sys.argv[2]) as store:
                assert [(d.name, d.seq, d.change) for d in store.documents("lea")] == [("day", 7, 1)] and store.seen("d_1")
                store.keep([StoredGroupDocument("lea", "org.example.frostline", "d_2", "day", 9, "TFRORw==")])
            """;
        using var folder = new TempFolder();
        var path = folder.File("groups");
        using var store = new SqliteGroups(path);
        await store.KeepAsync([new StoredGroupDocument("lea", "org.example.frostline", "d_1", "day", 7, "TFRORw==")]);
        await store.SawAsync("d_1", "2026-12-22T19:30:00Z");

        var info = new ProcessStartInfo(python);
        info.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        foreach (var argument in new[] { "-c", Script.ReplaceLineEndings("\n"), Path.Combine(Repository(), "python", "src"), path })
        {
            info.ArgumentList.Add(argument);
        }

        await RunAsync(info);
        Assert.Equal(2, await store.ChangeAsync());
        Assert.Contains(await store.DocumentsAsync("lea"), d => d is { Device: "d_2", Seq: 9, Change: 2 });
    }

    /// <summary>
    /// The epoch of a file is that of its whole life, and a server of either library takes up the ids that one of the other gave,
    /// over the same files and with the same secret.
    /// </summary>
    [Fact]
    public async Task AnEventsIdIsGoodForAServerOfEitherLibrary()
    {
        if (Environment.GetEnvironmentVariable("LANTERN_PYTHON") is not { } python)
        {
            return; // LANTERN_PYTHON is not set
        }

        // Reads the token given, then says one of its own for the event before
        const string Script = """
            import sys
            sys.path.insert(0, sys.argv[1])
            from lantern.server.paging import Sealer, SinceTokens
            from lantern.server.sqlite_events import SqliteEventHub
            from lantern.server.sqlite_journal import SqliteJournal
            tokens = SinceTokens(Sealer(bytes([3]) * 32))
            with SqliteEventHub(sys.argv[2]) as hub, SqliteJournal(sys.argv[3]) as log:
                assert tokens.events("s", sys.argv[4]) == (hub.epoch, 2) and hub.after(1)[0].id == sys.argv[4]
                assert tokens.position("s", sys.argv[4], log.epoch, log.floor, log.seq) == log.seq
                print(tokens.give("s", log.epoch, log.seq, (hub.epoch, 1)))
            """;
        using var folder = new TempFolder();
        string events = folder.File("events"), journal = folder.File("journal");
        using var store = new SqliteEvents(events);
        using var log = new SqliteJournal(journal);
        var rig = new ServerEventsTests.Rig(new EventOptions { Store = store }, library: Lantern.Demo.DemoLibrary.Create(journal: log), secret: Enumerable.Repeat((byte)3, 32).ToArray());
        var (token, _) = await rig.TokenAsync("lea", ["library", "saves"]);
        rig.Server.Emit("save", new JsonObject { ["n"] = 1 });
        rig.Server.Emit("save", new JsonObject { ["n"] = 2 });

        var info = new ProcessStartInfo(python);
        info.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        foreach (var argument in new[] { "-c", Script.ReplaceLineEndings("\n"), Path.Combine(Repository(), "python", "src"), events, journal, store.After(1).Single().Id })
        {
            info.ArgumentList.Add(argument);
        }

        var theirs = (await RunAsync(info)).Trim();
        var (reply, json) = await rig.AskAsync(token, "GET", Lantern.Demo.DemoLibrary.Base + "/v1/changes", "wait=0&since=" + Uri.EscapeDataString(theirs));
        Assert.Equal(200, reply.Status);
        Assert.Equal(2, Assert.Single(json!["events"]!.AsArray())!["data"]!["n"]!.GetValue<int>());
    }

    private static async Task FillActivityAsync(string path)
    {
        using var store = new SqliteActivity(path);
        foreach (var deed in Deeds)
        {
            Assert.True(await store.AddAsync(deed with { Seq = 0 }, 0));
        }
    }

    private static async Task CheckActivityAsync(string path)
    {
        using var store = new SqliteActivity(path);
        Assert.Equal(Deeds.AsEnumerable().Reverse(), await store.ActivityAsync("lea", 0));
        Assert.False(await store.AddAsync(Deeds[0], At - 3600)); // the same download, after a restart
    }

    private static async Task FillMessagesAsync(string path)
    {
        using var store = new SqliteMessages(path);
        foreach (var message in new[] { Letter, Notice })
        {
            Assert.Equal(message, await store.AddAsync(message with { Seq = 0 }, ["lea", "ada", "lea"]));
        }

        await store.MarkReadAsync("lea", 1);
        await store.HideAsync("lea", "m_1");
    }

    private static async Task CheckMessagesAsync(string path)
    {
        using var store = new SqliteMessages(path);
        Assert.Equal([Letter, Notice], await store.EveryAsync(null));
        Assert.Equal([Notice], await store.ViewAsync("lea"));
        Assert.Equal([Notice], await store.ViewAsync("ada"));
        Assert.Empty(await store.ViewAsync("noa"));
        Assert.Equal(1, await store.ReadUpToAsync("lea"));

        // An order given once is never given again, even with nothing left
        await store.PurgeAsync(Notice.Created, At);
        Assert.Empty(await store.EveryAsync(null));
        Assert.Equal(3, (await store.AddAsync(Letter, [])).Seq);
    }

    private static async Task FillRichMessagesAsync(string path)
    {
        using var store = new SqliteMessages(path);
        await store.KeepImageAsync(Image, Picture, Said);
        await store.AddAsync(Rich with { Seq = 0 }, ["lea", "ada"]);
        await store.ShareViewsAsync("lea", true);
        await store.SawAsync("lea", [Rich.Id], Said + 60);
        await store.AnswerAsync("lea", Rich.Id, "yes", Said + 120);
        await store.HideAsync("lea", Rich.Id);
    }

    private static async Task CheckRichMessagesAsync(string path)
    {
        using var store = new SqliteMessages(path);
        var kept = Assert.Single(await store.EveryAsync(null));
        Assert.True(Rich.SameContent(kept));
        Assert.Equal((Rich.Id, Rich.Created, Rich.Seq), (kept.Id, kept.Created, kept.Seq));
        Assert.Empty(await store.ViewAsync("lea"));
        Assert.Equal(Image, await store.ImageAsync(Image.Sha256));
        Assert.Equal(Picture, await store.ImageDataAsync(Image.Sha256));
        Assert.Equal(
            [new StoredRecipient("ada", false), new StoredRecipient("lea", true) { Seen = Said + 60, Choice = "yes", Answered = Said + 120 }],
            await store.RecipientsAsync(Rich.Id));
        Assert.Equal("yes", (await store.AnswersAsync("lea"))[Rich.Id]);
    }

    // The consoles that messages were chosen for: two, one and none, then the second stops
    private static readonly StoredTarget Salon = new(Living.Key.Console, Living.Key.Homebrew, "Console du salon d'été");

    private static readonly StoredTarget Deck = new(Ended.Console, Notes.Key.Homebrew, "Deck");

    private static async Task FillMessageTargetsAsync(string path)
    {
        using var store = new SqliteMessages(path);
        var n = 0;
        foreach (var targets in new StoredTarget[]?[] { [Salon, Deck], [Deck], null })
        {
            n++;
            var id = n.ToString(CultureInfo.InvariantCulture);
            await store.AddAsync(new StoredMessage("m_" + id, "server", "ada", "lea", "client-000000000" + id, Said, "Hello"), [], targets);
        }

        await store.UntargetAsync(new TelemetryKey("lea", Deck.Console, Deck.Homebrew));
    }

    private static async Task CheckMessageTargetsAsync(string path)
    {
        using var store = new SqliteMessages(path);
        var kept = await store.TargetsAsync("lea");
        Assert.Equal(["m_1", "m_2"], kept.Keys.Order(StringComparer.Ordinal));
        Assert.Equal([Salon], kept["m_1"]);
        Assert.Empty(kept["m_2"]);
        Assert.Equal(3, (await store.EveryAsync(null)).Count);
    }

    /// <summary>A version that does not know what messages hold beyond a text opens the file as before.</summary>
    [Fact]
    public async Task AFileOfBeforeGainsThePartsAndKeepsItsSchema()
    {
        using var folder = new TempFolder();
        var path = folder.File("messages");
        await FillMessagesAsync(path);
        Raw(path, string.Concat(
            ((string[])["parts", "removed", "answers", "seen", "views", "images", "targets"]).Select(t => "DROP TABLE message_" + t + ";")));
        for (var opened = 0; opened < 2; opened++)
        {
            using var store = new SqliteMessages(path);
            Assert.True(Letter.SameContent((await store.EveryAsync("lea"))[0]));
            await store.KeepImageAsync(Image, Picture, Said);
            await store.AddAsync(Rich with { Id = "m_9", ClientId = "client-0000000009" }, ["lea"], [Salon]);
        }

        Assert.Equal(["1"], Raw(path, "PRAGMA user_version"));
        Assert.Equal(["m_9"], Raw(path, "SELECT message FROM message_parts"));
        Raw(path, "PRAGMA foreign_keys = ON; DELETE FROM messages"); // as that version erases
        Assert.Empty(Raw(path, "SELECT message FROM message_parts"));
        Assert.Empty(Raw(path, "SELECT message FROM message_targets"));
    }

    private static async Task FillTelemetryAsync(string path)
    {
        using var store = new SqliteTelemetry(path);
        await store.SaveAsync(Living with { Seq = 0 }, LivingDocument, LivingHistory);
        await store.SaveAsync(Notes with { Seq = 0 }, """{"app":{}}""", null);
        await store.DropAsync(Ended, Living.Consent);
    }

    private static async Task CheckTelemetryAsync(string path)
    {
        using var store = new SqliteTelemetry(path);
        Assert.Equivalent(new[] { Living, Notes }, await store.EntriesAsync("lea"), strict: true);
        static void Same(string expected, string? got) => Assert.True(JsonNode.DeepEquals(JsonNode.Parse(expected), JsonNode.Parse(got!)), got);
        Same(LivingDocument, await store.DocumentAsync(Living.Key));
        Same(LivingHistory, await store.HistoryAsync(Living.Key));
        Assert.Null(await store.HistoryAsync(Notes.Key));
        Assert.Equal(Living.Consent, await store.EndedAsync(Ended));
    }

    /// <summary>What is erased leaves the file: its pages and its log. L-5.10-29</summary>
    [Fact]
    public async Task TelemetryThatIsErasedLeavesTheFile()
    {
        using var folder = new TempFolder();
        using var store = new SqliteTelemetry(folder.File("telemetry"));
        bool Held(string marker) => SqliteStoreTests.Held(folder, marker);
        var many = string.Concat(Enumerable.Repeat("marker-of-this-console ", 1000)); // over several pages of the file
        await store.SaveAsync(Living, "{\"system\":\"" + many + "\"}", LivingHistory);
        Assert.True(Held("marker-of-this-console"));
        await store.SaveAsync(Living, """{"app":"another-marker"}""", LivingHistory);
        Assert.False(Held("marker-of-this-console"));
        Assert.True(Held("another-marker"));
        await store.DropAsync(Living.Key, Living.Consent);
        Assert.False(Held("another-marker") || Held("0100ABCD00010000"));
        Assert.True(Held(Living.Consent));
        await store.ForgetAsync("lea");
        Assert.False(Held(Living.Consent));
    }

    /// <summary>The events of an account that is deleted leave the file: its pages and its log. L-5.7-7</summary>
    [Fact]
    public void TheEventsOfADeletedAccountLeaveTheFile()
    {
        using var folder = new TempFolder();
        using var store = new SqliteEvents(folder.File("events"));
        void Add(string name, string? user, JsonObject data) =>
            store.Add(seq => new StoredEvent(seq, "s", name, data) { Audience = new EventAudience { User = user } }, 3);
        for (var i = 0; i < 6; i++)
        {
            Add("save", "marker-of-lea", new JsonObject { ["device"] = string.Concat(Enumerable.Repeat("marker-of-lea ", 500)) }); // three are dropped
        }

        Add("message", null, new JsonObject { ["unread"] = new JsonObject { ["marker-of-lea"] = 1, ["marker-of-noa"] = 1 } });
        Assert.True(Held(folder, "marker-of-lea"));
        store.Forget("marker-of-lea");
        Assert.False(Held(folder, "marker-of-lea"));
        Assert.True(Held(folder, "marker-of-noa"));
    }

    private static bool Held(TempFolder folder, string marker) => Directory.GetFiles(folder.Path).Any(path =>
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var bytes = new MemoryStream();
        file.CopyTo(bytes);
        return bytes.ToArray().AsSpan().IndexOf(Encoding.UTF8.GetBytes(marker)) >= 0;
    });

    [Theory]
    [MemberData(nameof(Contents))]
    public async Task WhatAFileKeepsSurvivesARestart(string kind)
    {
        using var folder = new TempFolder();

        // A name that a URI or a connection string would read otherwise
        var path = folder.File((OperatingSystem.IsWindows() ? string.Empty : "?\"") + "kept; Mode=Memory #1 100%41 'é.sqlite3");
        await FillAsync(kind, path);
        await CheckAsync(kind, path);
        Assert.Equal([path], Directory.GetFiles(folder.Path)); // closed: nothing is left beside it
    }

    private static string Repository()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "dotnet", "Lantern.slnx")))
            {
                return dir.FullName;
            }
        }

        throw new DirectoryNotFoundException("the repository is not above the tests");
    }

    private static async Task<string> RunAsync(ProcessStartInfo info)
    {
        info.RedirectStandardOutput = true;
        info.RedirectStandardError = true;
        using var process = Process.Start(info)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        Assert.True(process.ExitCode == 0, await output + await errors);
        return await output;
    }

    /// <summary>The Python library's stores read what these write, and these what the Python ones write.</summary>
    [Theory]
    [MemberData(nameof(Contents))]
    public async Task TheFilesAreThoseOfThePythonStores(string kind)
    {
        if (Environment.GetEnvironmentVariable("LANTERN_PYTHON") is not { } python)
        {
            return; // LANTERN_PYTHON is not set
        }

        async Task<string> Python(string action, string path)
        {
            var info = new ProcessStartInfo(python);
            info.Environment["PYTHONUTF8"] = "1";
            info.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
            foreach (var argument in new[] { Path.Combine(Repository(), "typescript", "test", "fixtures", "sqlite_cross.py"), action, kind, path })
            {
                info.ArgumentList.Add(argument);
            }

            // What each side draws for itself
            return Regex.Replace(await RunAsync(info), """
                "(token_hash|generation)": "[^"]*"|"id": "d_[^"]*"|"account": "a_[^"]*"
                """, "\"drawn\"");
        }

        using var folder = new TempFolder();
        string theirs = folder.File("python.sqlite3"), ours = folder.File("dotnet.sqlite3");
        await Python("write", theirs);
        await FillAsync(kind, ours);
        var expected = await Python("read", theirs);
        Assert.Contains(
            kind switch
            {
                "accounts" => "for Noor",
                "events" => "Console d'",
                "journal" => "switch/0100",
                "requests" => "not this year",
                "rich-messages" => "choices",
                "sync" => Wished,
                "telemetry" => Notes.Key.Homebrew,
                "offline" => Vouched.Peer,
                _ => "_2",
            },
            expected,
            StringComparison.Ordinal);
        Assert.Equal(expected, await Python("read", ours));
        await CheckAsync(kind, theirs);
    }

    /// <summary>A file of before the rankings is read, and holds them from then on.</summary>
    [Fact]
    public async Task ATelemetryFileOfBeforeTheRankingsIsRead()
    {
        using var folder = new TempFolder();
        var path = folder.File("telemetry");
        await FillTelemetryAsync(path);
        Raw(path, "ALTER TABLE telemetry DROP COLUMN rankings_accounts");
        Raw(path, "DROP TABLE telemetry_rankings");
        for (var opening = 0; opening < 2; opening++)
        {
            await CheckTelemetryAsync(path);
            using var store = new SqliteTelemetry(path);
            Assert.Null(await store.RankingsAsync());
            await store.KeepRankingsAsync("{}");
            Assert.Equal("{}", await store.RankingsAsync());
            await store.KeepRankingsAsync(null);
        }
    }

    /// <summary>The rankings a server of either library counted, and the number of accounts of an entry, are read by the other.</summary>
    [Fact]
    public async Task TheRankingsAreThoseOfThePythonStore()
    {
        if (Environment.GetEnvironmentVariable("LANTERN_PYTHON") is not { } python)
        {
            return; // LANTERN_PYTHON is not set
        }

        // Reads what is there, then keeps it as Python writes it, for one account more
        const string Script = """
            import dataclasses, sys
            sys.path.insert(0, sys.argv[1])
            from lantern.server.rankings import Rankings
            from lantern.server.sqlite_telemetry import SqliteTelemetry
            with SqliteTelemetry(sys.argv[2]) as store:
                entry, found = store.entries()[0], Rankings.from_json(store.rankings())
                print(entry.rankings_accounts, found.calculated, *found.period, found.accounts, *found.kinds["rising"][0])
                store.save(dataclasses.replace(entry, rankings_accounts=4), store.document(entry.key), None)
                store.keep_rankings(dataclasses.replace(found, accounts=4).to_json())
            """;
        using var folder = new TempFolder();
        var path = folder.File("telemetry");
        var ranked = Living with { Uses = ["rankings"], Since = null, RankingsAccounts = 3 };
        var counted = new Rankings
        {
            Calculated = "2026-12-21",
            FirstWeek = "2026-W48",
            LastWeek = "2026-W51",
            Accounts = 3,
            Kinds = new Dictionary<string, IReadOnlyList<RankedGame>> { ["rising"] = [new("switch", "0100ABCD00010000")] },
        };
        using (var store = new SqliteTelemetry(path))
        {
            await store.SaveAsync(ranked, LivingDocument, null);
            await store.KeepRankingsAsync(counted.ToJson().ToJsonString());
        }

        var info = new ProcessStartInfo(python);
        info.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        foreach (var argument in new[] { "-c", Script.ReplaceLineEndings("\n"), Path.Combine(Repository(), "python", "src"), path })
        {
            info.ArgumentList.Add(argument);
        }

        Assert.Equal("3 2026-12-21 2026-W48 2026-W51 3 switch 0100ABCD00010000", (await RunAsync(info)).Trim());
        using var again = new SqliteTelemetry(path);
        Assert.Equal(4, (await again.EntriesAsync("lea")).Single().RankingsAccounts);
        Assert.Equivalent(counted with { Accounts = 4 }, Rankings.Parse(await again.RankingsAsync()), strict: true);
    }

    /// <summary>A file of accounts of schema 1 is taken up, and so is one of schema 2 from before a device had an app.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task AFileOfAccountsOfBeforeIsTakenUp(int schema)
    {
        using var folder = new TempFolder();
        var path = folder.File("accounts");
        await FillAccountsAsync(path);
        Raw(path, "ALTER TABLE devices DROP COLUMN app");
        if (schema == 1)
        {
            Raw(path, "ALTER TABLE devices DROP COLUMN suspended; ALTER TABLE users DROP COLUMN rating_cap; PRAGMA user_version = 1");
        }

        for (var opened = 0; opened < 2; opened++)
        {
            using var store = new SqliteAccounts(path);
            Assert.Equal(schema == 1 ? null : 7, (await store.AccountAsync("lea"))!.RatingCap?.Age);
            var console = (await store.FindAsync(new string('a', 64)))!;
            Assert.Equal((false, null, 12), (console.Suspended, console.App, console.RatingCap?.Age));
            Assert.True(store.SetSuspended("d_1", true));
            Assert.True((await store.FindAsync(new string('a', 64)))!.Suspended);
            Assert.True(store.SetSuspended("d_1", false));
        }

        Assert.Equal(["2"], Raw(path, "PRAGMA user_version"));
    }

    private static List<string> Raw(string path, string sql)
    {
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ConnectionString);
        db.Open();
        using var command = db.CreateCommand();
        command.CommandText = sql;
        using var rows = command.ExecuteReader();
        var found = new List<string>();
        while (rows.Read())
        {
            found.Add(rows.GetString(0));
        }

        return found;
    }

    /// <summary>The layout is the Python stores', as read from their source; the TypeScript, Rust and Go ones have the same test.</summary>
    [Theory]
    [MemberData(nameof(Kinds))]
    public void TheLayoutIsThatOfThePythonStores(string kind)
    {
        const string Layout = "SELECT name || ': ' || sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name";
        var source = File.ReadAllText(Path.Combine(Repository(), "python", "src", "lantern", "server", kind == "offline" ? "offline.py" : "sqlite_" + kind + ".py"))
            .Replace("\r\n", "\n", StringComparison.Ordinal);
        Assert.Contains(FormattableString.Invariant($"\nSCHEMA = {SchemaOf(kind)}\n"), source, StringComparison.Ordinal);
        string Tables(string name)
        {
            var start = "\n" + name + " = \"\"\"";
            var tables = source[(source.IndexOf(start, StringComparison.Ordinal) + start.Length)..];
            return tables[..tables.IndexOf("\"\"\"", StringComparison.Ordinal)];
        }

        using var folder = new TempFolder();
        string ours = folder.File("dotnet"), theirs = folder.File("python");
        Open(kind, ours);
        Raw(theirs, Tables("_TABLES"));
        if (kind == "accounts")
        {
            Raw(theirs, Tables("_HOLDS"));
            var later = source[source.IndexOf("\n_LATER = (", StringComparison.Ordinal)..];
            var added = Regex.Matches(later[..later.IndexOf('\n', 1)], "\\(\"(\\w+)\", \"(\\w+)\"\\)");
            Assert.Equal(4, added.Count);
            foreach (var (table, column) in added.Select(m => (m.Groups[1].Value, m.Groups[2].Value)))
            {
                if (Raw(theirs, $"SELECT name FROM pragma_table_info('{table}') WHERE name = '{column}'").Count == 0)
                {
                    Raw(theirs, $"ALTER TABLE {table} ADD COLUMN {column} TEXT");
                }
            }
        }

        if (kind == "messages")
        {
            Raw(theirs, Tables("_ADDED"));
            Raw(theirs, Tables("_TARGETS"));
        }

        if (kind == "telemetry")
        {
            var added = source[source.IndexOf("\n_RANKINGS = (", StringComparison.Ordinal)..];
            var statements = added[..added.IndexOf("\n)", StringComparison.Ordinal)].Split('\n').Where(l => l.StartsWith("    \"", StringComparison.Ordinal)).ToList();
            Assert.Equal(2, statements.Count);
            statements.ForEach(s => Raw(theirs, s.Trim(' ', ',', '"')));
        }

        var expected = Raw(theirs, Layout);
        Assert.NotEmpty(expected);
        Assert.Equal(expected, Raw(ours, Layout));
        Assert.Equal([SchemaOf(kind).ToString(CultureInfo.InvariantCulture)], Raw(ours, "PRAGMA user_version"));
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public void AFileOfANewerVersionIsLeftAlone(string kind)
    {
        using var folder = new TempFolder();
        var path = folder.File(kind);
        Raw(path, "CREATE TABLE later (x); PRAGMA user_version = 99");
        var before = File.ReadAllBytes(path);
        var refused = Assert.Throws<StoreSchemaException>(() => Open(kind, path));
        Assert.Equal((kind, 99, SchemaOf(kind)), (refused.What, refused.Found, refused.Known));
        Assert.Equal(before, File.ReadAllBytes(path));
        Assert.Equal([path], Directory.GetFiles(folder.Path));
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public void AFileIsItsOwnersAndNeverALink(string kind)
    {
        if (OperatingSystem.IsWindows())
        {
            return; // modes and links are not Windows's
        }

        using var folder = new TempFolder();
        string path = folder.File("store"), link = folder.File("link"), target = folder.File("target");
        Open(kind, path);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        File.CreateSymbolicLink(link, target);
        Assert.Contains("is a link", Assert.Throws<IOException>(() => Open(kind, link)).Message, StringComparison.Ordinal);
        Assert.False(File.Exists(target));
        File.WriteAllText(target, string.Empty);
        Assert.Throws<IOException>(() => Open(kind, link));
        Assert.Equal(0, new FileInfo(target).Length);
    }

    [Fact]
    public async Task AFileThatCannotBeReadIsAnError()
    {
        using var folder = new TempFolder();
        var other = folder.File("other");
        await File.WriteAllTextAsync(other, "not a database, whatever its name says");
        foreach (var kind in Kinds.Select(k => k.Data))
        {
            foreach (var path in new[] { Path.Combine(folder.Path, "nowhere", "store"), folder.Path, other })
            {
                Assert.ThrowsAny<Exception>(() => Open(kind, path));
            }
        }

        var messages = folder.File("messages");
        await FillMessagesAsync(messages);
        Raw(messages, "UPDATE messages SET created = 'yesterday'");
        using var store = new SqliteMessages(messages);
        await Assert.ThrowsAsync<InvalidDataException>(async () => await store.EveryAsync(null));
    }

    /// <summary>What a device did is kept even when it hung up before the answer.</summary>
    [Fact]
    public async Task ARequestThatEndedCutsNothingShort()
    {
        using var folder = new TempFolder();
        using var store = new SqliteActivity(folder.File("activity"));
        var ended = new CancellationToken(canceled: true);
        Assert.True(await store.AddAsync(Deeds[0], 0, ended));
        Assert.Single(await store.ActivityAsync("lea", 0, ended));
    }

    private static StoredActivity Save(string id) => new(id, "lea", "save", At, "console", "d_1");

    [Fact]
    public async Task SeveralOpeningsOfAFileShareIt()
    {
        const int Openings = 8, Each = 20;
        using var folder = new TempFolder();
        var path = folder.File("activity");
        await Task.WhenAll(Enumerable.Range(0, Openings).Select(n => Task.Factory.StartNew(
            () =>
            {
                using var store = new SqliteActivity(path);
                for (var i = 0; i < Each; i++)
                {
                    Assert.True(store.AddAsync(Save(FormattableString.Invariant($"a_{n}_{i}")), 0).AsTask().GetAwaiter().GetResult());
                }
            },
            CancellationToken.None,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default)));
        using var all = new SqliteActivity(path);
        Assert.Equal(Openings * Each, (await all.ActivityAsync("lea", 0)).Count);
    }

    /// <summary>No two events get the same place, whoever writes them.</summary>
    [Fact]
    public async Task SeveralOpeningsOfTheEventsShareTheirPlaces()
    {
        const int Openings = 6, Each = 20;
        using var folder = new TempFolder();
        var path = folder.File("events");
        await Task.WhenAll(Enumerable.Range(0, Openings).Select(_ => Task.Factory.StartNew(
            () =>
            {
                using var store = new SqliteEvents(path);
                for (var i = 0; i < Each; i++)
                {
                    store.Add(seq => Told[0] with { Seq = seq, Id = FormattableString.Invariant($"s_{seq}") }, 100);
                }
            },
            CancellationToken.None,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default)));
        using var all = new SqliteEvents(path);
        Assert.Equal((120, 20), (all.Seq, all.Floor));
        Assert.Equal(Enumerable.Range(21, 100).Select(n => FormattableString.Invariant($"s_{n}")), all.After(0).Select(e => e.Id));
    }

    /// <summary>For the processes that <see cref="SeveralProcessesMakeOneFile"/> starts, the folder they open files in.</summary>
    private const string TogetherIn = "LANTERN_TEST_STORES";

    private const int Rounds = 10;

    /// <summary>The same between processes, all making a new file at the same moment.</summary>
    [Fact]
    public async Task SeveralProcessesMakeOneFile()
    {
        if (Environment.GetEnvironmentVariable(TogetherIn) is { } shared)
        {
            await OpenTogetherAsync(shared);
            return;
        }

        const int Processes = 4;
        using var folder = new TempFolder();
        await Task.WhenAll(Enumerable.Range(0, Processes).Select(_ =>
        {
            var info = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet");
            foreach (var argument in new[] { "exec", typeof(SqliteStoreTests).Assembly.Location, "-method", "*." + nameof(SeveralProcessesMakeOneFile) })
            {
                info.ArgumentList.Add(argument);
            }

            info.Environment[TogetherIn] = folder.Path;
            return RunAsync(info);
        }));
        for (var round = 0; round < Rounds; round++)
        {
            using var store = new SqliteActivity(folder.File(round.ToString(CultureInfo.InvariantCulture)));
            Assert.Equal(Processes, (await store.ActivityAsync("lea", 0)).Count);
        }
    }

    /// <summary>Opens a new file every 50 ms of the clock, which every process reads alike, and keeps an item in it.</summary>
    private static async Task OpenTogetherAsync(string folder)
    {
        // Each says it is there; the last one to come says when all start
        var ready = Path.Combine(folder, "ready");
        Directory.CreateDirectory(ready);
        await File.WriteAllTextAsync(Path.Combine(ready, Environment.ProcessId.ToString(CultureInfo.InvariantCulture)), string.Empty);
        while (Directory.GetFiles(ready).Length < 4)
        {
            await Task.Delay(5);
        }

        var start = Directory.GetFiles(ready).Max(File.GetLastWriteTimeUtc).AddMilliseconds(300);
        for (var round = 0; round < Rounds; round++)
        {
            var wait = start.AddMilliseconds(50 * round) - DateTime.UtcNow;
            await Task.Delay(wait > TimeSpan.Zero ? wait : TimeSpan.Zero);
            using var store = new SqliteActivity(Path.Combine(folder, round.ToString(CultureInfo.InvariantCulture)));
            Assert.True(await store.AddAsync(Save("a_" + Environment.ProcessId.ToString(CultureInfo.InvariantCulture)), 0));
        }
    }

    /// <summary>
    /// An application that keeps devices and their tokens, requests, uploads under way and invitations in a store of its
    /// own makes each again from what it reads there: nothing of them is out of its reach.
    /// </summary>
    [Fact]
    public void AnApplicationMakesAgainWhatItKept()
    {
        var cap = new RatingCap { Age = 12, Unrated = "hide" };
        var save = new Save { SaveId = "s_1", Platform = "switch", TitleId = "0100000000000001", Size = 3, Sha256 = new string('a', 64), Created = "2026-11-07T11:00:00Z" };
        Again(cap);
        Again(new ClientApp { Name = "Paper Shelf", Version = "2.1.0" });
        Again(save);
        Again(new AccountInfo("lea", ["library"]) { Frozen = true, Created = At, RatingCap = cap });
        Again(new TokenRecord
        {
            Id = "d_1",
            Account = "lea",
            Device = "console",
            Scopes = ["library"],
            Created = At,
            Expires = At + 60,
            Key = new byte[32],
            RatingCap = cap,
            App = new ClientApp { Name = "Paper Shelf", Version = "2.1.0" },
            LastUsed = At + 30,
            Invitation = "i_1",
            Suspended = true,
        });
        Again(new StoredRequest("r_1", "lea", "switch", "0100000000000001", "declined", At) { Name = "Frostline", Updated = At + 60, Reason = "not this year" });
        Again(new UploadSession("u_1", "lea", save, At + 3600) { Offset = 2 });
        Again(new AccountInvitation
        {
            Id = "i_1",
            Code = "ABCD-EFGH",
            User = "lea",
            Scopes = ["library"],
            Expires = At + 60,
            Devices = 2,
            Used = 1,
            RatingCap = cap,
            Note = "for Noor",
            Created = At,
        });
        foreach (var deed in Deeds)
        {
            Again(deed);
        }

        Again(Told[2]);
        Again(Letter);
        Again(Notice);
        Again(Rich);
        Again(Image);
        Again(Salon);
        Again(new StoredRecipient("lea", true) { Seen = Said, Choice = "yes", Answered = Said + 60 });
        Again(Living);
        Again(new TelemetryHistory { Changes = [new("2026-12-01", "system") { Known = false }] });
    }

    /// <summary>
    /// Makes a value again as another assembly would, with the public constructor and the public setters alone (the tests
    /// see what is internal, so a plain expression here would prove nothing).
    /// </summary>
    private static void Again<T>(T kept)
        where T : class
    {
        Assert.True(typeof(T).IsPublic);
        var properties = typeof(T).GetProperties(BindingFlags.Public | BindingFlags.Instance);
        var constructor = Assert.Single(typeof(T).GetConstructors());
        var made = constructor.Invoke([.. constructor.GetParameters().Select(p => Assert.Single(properties, q => q.Name == p.Name).GetValue(kept))]);
        foreach (var property in properties.Where(p => p.SetMethod is { IsPublic: true }))
        {
            property.SetValue(made, property.GetValue(kept));
        }

        Assert.All(properties, p => Assert.Equal(p.GetValue(kept), p.GetValue(made)));
    }
}
