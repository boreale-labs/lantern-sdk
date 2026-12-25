// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Server;
using Xunit;
using static Lantern.Tests.ServerAccountTests;

namespace Lantern.Tests;

/// <summary>
/// What a message holds beyond its text (SPEC.md § 5.9): its level, its blocks, its image, its buttons, its answers and what
/// was seen of it. The specification's vectors, then the server called directly, and its stores.
/// </summary>
public sealed class MessagePartsTests
{
    private const string Game = "0100AB1200010000";
    private const string YesNo = """{"kind": "answer", "choices": [{"id": "yes", "label": "It works"}, {"id": "no", "label": "Still broken"}]}""";
    private const string Open = """{"kind": "open_title", "platform": "switch", "title_id": "0100AB1200010000"}""";
    private const string Blocks = """
        [{"kind": "heading", "runs": [{"text": "Hello"}]},
         {"kind": "list", "items": [{"runs": [{"text": "One "}, {"text": "two", "bold": true}]}, {"runs": [{"text": "x"}]}]}]
        """;

    private const string Plain = "Hello\n\n- One two\n- x";
    private const string Put = "/admin/messages/images/";
    private const long Day = 86400;

    private static readonly JsonElement Vectors = Spec.Vectors("messages");
    private static readonly string Png = Digests.Sha256Hex(Picture);

    internal static byte[] Picture => PictureOf("A PNG");

    private static byte[] PictureOf(string name) => Convert.FromBase64String(Case("images", name).GetProperty("data").GetString()!);

    private static JsonElement Case(string kind, string name) =>
        Vectors.GetProperty(kind).EnumerateArray().Single(v => v.GetProperty("name").GetString() == name);

    private static TheoryData<string> Names(string kind) =>
        [.. Vectors.GetProperty(kind).EnumerateArray().Select(v => v.GetProperty("name").GetString()!)];

    public static TheoryData<string> RichCases => Names("rich");

    public static TheoryData<string> LinkCases => Names("links");

    public static TheoryData<string> ShownCases => Names("shown");

    public static TheoryData<string> ImageCases => Names("images");

    private static JsonElement Element(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private static JsonObject Object(string json) => JsonNode.Parse(json)!.AsObject();

    private static IReadOnlyList<MessageBlock> BlocksOf(JsonElement rich) => [.. rich.EnumerateArray().Select(b => MessageBlock.FromJson(b))];

    private static IReadOnlyList<MessageAction> ActionsOf(params string[] actions) => [.. actions.Select(a => MessageAction.FromJson(Element(a)))];

    private static string[] Strings(JsonElement list) => [.. list.EnumerateArray().Select(s => s.GetString()!)];

    private static Task<Desk> DeskAsync(MessageParts? parts = null) =>
        Desk.CreateAsync(Desk.Options() with { MessageParts = parts ?? new MessageParts() });

    /// <summary>A message of the administrators to lea, with these members more.</summary>
    private static Task<Answer> SayAsync(Desk desk, string body, string more = "{}")
    {
        var o = Object(more);
        if (!o.ContainsKey("everyone"))
        {
            o["user"] = "lea";
        }

        return desk.ReplyAsync(body, o);
    }

    private static string Id(Answer answer) => (string)answer.Json!["id"]!;

    private static async Task<JsonArray> ListAsync(Desk desk, string device = "lea") => (await desk.AskAsync(device, "GET", "/messages")).Items;

    private static void Valid(string schema, Answer answer) =>
        Assert.Empty(Schemas.Validate(schema, JsonSerializer.SerializeToElement(answer.Json)));

    private static void Same(string expected, JsonNode? actual) =>
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(expected), actual), actual?.ToJsonString());

    // The specification's vectors.

    // L-5.9-34, L-5.9-35
    [Theory]
    [MemberData(nameof(RichCases))]
    public async Task ThePlainTextOfBlocks(string name)
    {
        var test = Case("rich", name);
        var rich = test.GetProperty("rich");
        var said = test.GetProperty("plain").GetString();
        var status = test.GetProperty("status").GetInt32();
        var text = RichMessages.PlainRich(BlocksOf(rich));
        Assert.Equal(test.GetProperty("readable").GetBoolean(), text is not null);

        var desk = await DeskAsync();
        var more = $$"""{"rich": {{rich.GetRawText()}}}""";
        var body = said ?? text ?? "Hello";
        Assert.Equal(status, (await SayAsync(desk, body, more)).Status);
        if (status == 201)
        {
            Assert.Equal(said, text);
            Same(rich.GetRawText(), (await ListAsync(desk))[0]!["rich"]);
            Assert.Equal("bad_request", (await SayAsync(desk, body + " ", more)).Code);
        }
    }

    // L-5.9-44, L-5.9-45
    [Theory]
    [MemberData(nameof(LinkCases))]
    public void TheHostOfALink(string name)
    {
        var test = Case("links", name);
        var url = test.GetProperty("url").GetString()!;
        var host = test.GetProperty("host").GetString();
        Assert.Equal(host, RichMessages.LinkHost(url));
        var link = JsonSerializer.SerializeToElement(new[] { new { kind = "link", url } });
        if (host is null)
        {
            Assert.Throws<FormatException>(() => PartReader.Actions(link, ["link"]));
        }
        else
        {
            Assert.Equal(url, MessageButton.Read(Assert.Single(PartReader.Actions(link, ["link"]))).Url);
        }
    }

    // L-5.9-28, L-5.9-29, L-5.9-30, L-5.9-31, L-5.9-32, L-5.9-42, L-5.9-50
    [Theory]
    [MemberData(nameof(ShownCases))]
    public void WhatIsShownOfAMessage(string name)
    {
        var test = Case("shown", name);
        var (client, expected) = (test.GetProperty("client"), test.GetProperty("shown"));
        var shown = new Abilities
        {
            Actions = Strings(client.GetProperty("actions")),
            Screens = Strings(client.GetProperty("screens")),
            Most = client.GetProperty("most").GetString()!,
            Opening = client.GetProperty("opening").GetBoolean(),
            Playing = client.GetProperty("playing").GetBoolean(),
        }.Show(Message.FromJson(test.GetProperty("message")));
        Assert.Equal(expected.GetProperty("level").GetString(), shown.Level);
        Assert.Equal(expected.GetProperty("badge").GetBoolean(), shown.Badge);
        Assert.Equal(expected.GetProperty("display").GetString(), shown.Display);
        Assert.Equal(expected.GetProperty("text").GetString(), shown.Rich ? "rich" : "body");
        Assert.Equal(expected.GetProperty("actions").EnumerateArray().Select(i => i.GetInt32()), shown.Actions);
        Assert.Equal(expected.GetProperty("stop").GetBoolean(), shown.Stop);
    }

    // L-5.9-36, L-5.9-38
    [Theory]
    [MemberData(nameof(ImageCases))]
    public void TheImageOfAMessage(string name)
    {
        var test = Case("images", name);
        var data = PictureOf(name);
        var said = JsonNode.Parse(test.GetProperty("image").GetRawText())!.AsObject();
        said["url"] = "/x";
        var image = MessageImage.FromJson(JsonSerializer.SerializeToElement(said));
        var problem = test.GetProperty("problem").GetString();
        Assert.Equal(problem ?? "none", RichMessages.CheckImage(image, data).ToString().ToLowerInvariant());
        if (problem is null)
        {
            Assert.Equal(new StoredImage(image.Sha256, image.Type, (int)image.Width, (int)image.Height, data.Length), PartReader.Image(data));
        }
        else if (problem == "animated")
        {
            Assert.Throws<FormatException>(() => PartReader.Image(data));
        }
    }

    // L-5.9-28, L-5.9-35
    [Fact]
    public void AClientNeverFailsOnAPartItCannotRead()
    {
        string[] odd =
        [
            """{"kind": "paragraph"}""",
            """{"kind": "paragraph", "runs": [3]}""",
            """{"kind": "paragraph", "runs": [{"text": 3}]}""",
            """{"kind": "list", "items": 3}""",
            """{"kind": "list", "items": ["x"]}""",
        ];
        Assert.All(odd, b => Assert.Null(RichMessages.PlainRich([MessageBlock.FromJson(Element(b))])));
        var message = Message.FromJson(Element("""
            {"id": "m_1", "from": "server", "created": "2026-12-22T18:00:00Z", "body": "Hello", "rich": [{"kind": "paragraph"}],
             "actions": [{"kind": "link"}, {"kind": "link", "url": 3}, {"kind": "open_screen", "screen": ["updates"]}]}
            """));
        var shown = new Abilities { Actions = [.. RichMessages.ActionKinds], Screens = [.. RichMessages.Screens], Most = "unknown" }.Show(message);
        Assert.Equal((false, "info", "brief"), (shown.Rich, shown.Level, shown.Display));
        Assert.Empty(shown.Actions);
    }

    // The server.

    // L-5.9-24: as announced, taken and given
    [Fact]
    public async Task AWholeMessage()
    {
        var desk = await DeskAsync();
        var hello = await desk.AskAsync("lea", "GET", string.Empty);
        Valid("handshake", hello);
        var limits = hello.Json!["limits"]!.AsObject();
        Same("""["quiet", "info", "important"]""", limits["message_levels"]);
        Same("""["list", "brief", "banner", "poster"]""", limits["message_displays"]);
        Assert.Equal((32, 512 << 10, 6, true), ((int)limits["message_rich"]!, (int)limits["message_image"]!, limits["message_actions"]!.AsArray().Count, (bool)limits["message_views"]!));

        Assert.Equal(204, (await desk.SendAsync("ada", "PUT", Put + Png, Picture)).Status);
        var parts = $$"""{"display": "poster", "rich": {{Blocks}}, "image": {"sha256": "{{Png}}"}, "actions": [{{Open}}, {{YesNo}}]""";
        var made = await SayAsync(desk, Plain, parts + $$""", "level": "important", "expires": "{{Time(desk.Now + (2 * Day))}}"}""");
        Assert.Equal(201, made.Status);
        Valid("message", made);
        var page = await desk.AskAsync("lea", "GET", "/messages");
        Valid("messages", page);
        var mine = page.Items[0]!.AsObject();
        Same(Blocks, mine["rich"]);
        Assert.Equal(("poster", "important"), ((string?)mine["display"], (string?)mine["level"]));
        Same(
            $$"""{"url": "/api/lantern/v1/messages/images/{{Png}}", "sha256": "{{Png}}", "type": "image/png", "width": 128, "height": 72, "size": {{Picture.Length}}}""",
            mine["image"]);
        var open = mine["actions"]![0]!.AsObject();
        Assert.NotEmpty((string)open["name"]!);
        open.Remove("name");
        Same(Open, open);
        Same(YesNo, mine["actions"]![1]);

        // Nothing beyond a text is an account's to write: ignored.
        var own = (await desk.WriteAsync("lea", "Hello", Object(parts + ""","level": "quiet"}"""))).Json!;
        Assert.All(new[] { "level", "display", "rich", "image", "actions" }, n => Assert.False(own.ContainsKey(n)));
    }

    // L-5.9-26, L-5.9-33, L-5.9-45, L-5.9-46, L-5.9-49: 400, and nothing is written
    [Theory]
    [InlineData("""{"display": "popup"}""")]
    [InlineData("""{"display": ["list"]}""")]
    [InlineData("""{"display": "banner"}""")]
    [InlineData("""{"display": "poster"}""")]
    [InlineData("""{"level": "quiet", "display": "brief"}""")]
    [InlineData("""{"level": "quiet", "display": "banner", "expires": "2099-01-01T00:00:00Z"}""")]
    [InlineData("""{"level": ["quiet"]}""")]
    [InlineData("""{"rich": "Hello"}""")]
    [InlineData("""{"rich": [{"kind": "heading", "runs": [{"text": "Hello", "bold": 1}]}]}""")]
    [InlineData("""{"rich": [{"kind": "heading", "runs": [{"text": "He\tllo"}]}]}""")]
    [InlineData("""{"rich": [{"kind": "paragraph", "runs": [{"text": "Another"}]}]}""")]
    [InlineData("""{"image": {"sha256": "0000000000000000000000000000000000000000000000000000000000000000"}}""")]
    [InlineData("""{"image": {"sha256": "zz"}}""")]
    [InlineData("""{"image": "0000000000000000000000000000000000000000000000000000000000000000"}""")]
    [InlineData("""{"actions": []}""")]
    [InlineData("""{"actions": [""" + Open + "," + Open + "," + Open + "," + Open + "]}")]
    [InlineData("""{"actions": [""" + YesNo + "," + YesNo + "]}")]
    [InlineData("""{"actions": [{"kind": "run", "command": "reboot"}]}""")]
    [InlineData("""{"actions": [{"kind": "open_title", "platform": "switch", "title_id": "zz"}]}""")]
    [InlineData("""{"actions": [{"kind": "get_title", "platform": "switch", "title_id": "0100AB1200010000", "app_id": "zz"}]}""")]
    [InlineData("""{"actions": [{"kind": "open_homebrew", "platform": "switch", "homebrew": "../x"}]}""")]
    [InlineData("""{"actions": [{"kind": "open_screen", "screen": "store"}]}""")]
    [InlineData("""{"actions": [{"kind": "link", "url": "https://example.org/", "label": "ééééééééééééééééééééééééééééééééééééééééé"}]}""")]
    [InlineData("""{"actions": [{"kind": "link", "url": "https://example.org/", "label": "a\nb"}]}""")]
    [InlineData("""{"actions": [{"kind": "answer", "choices": [{"id": "yes", "label": "x"}]}]}""")]
    [InlineData("""{"actions": [{"kind": "answer", "choices": [{"id": "yes", "label": "x"}, {"id": "yes", "label": "x"}]}]}""")]
    [InlineData("""{"actions": [{"kind": "answer", "choices": [{"id": "Yes", "label": "x"}, {"id": "no", "label": "y"}]}]}""")]
    [InlineData("""{"targeted": true}""")]
    [InlineData("""{"targets": []}""")]
    [InlineData("""{"targeted": null}""")]
    public async Task APartRefused(string bad)
    {
        var desk = await DeskAsync();
        Assert.Equal("bad_request", (await SayAsync(desk, "Hello", bad)).Code);
        Assert.Empty(await ListAsync(desk));
    }

    // L-5.9-24, L-5.9-25: refused, and left out of what was written before
    [Fact]
    public async Task APartTurnedOff()
    {
        var desk = await DeskAsync();
        var image = await desk.Server.KeepMessageImageAsync(Picture);
        await desk.Server.WriteMessageAsync(new AdminMessageCreate
        {
            Schema = 1,
            ClientId = Cid(),
            Body = Plain,
            User = "lea",
            Display = "brief",
            Rich = BlocksOf(Element(Blocks)),
            Image = new AdminMessageCreateImage { Sha256 = image },
            Actions = ActionsOf(YesNo, Open),
            Expires = Time(desk.Now + Day),
        });
        await desk.Server.WriteMessageAsync(new AdminMessageCreate { Schema = 1, ClientId = Cid(), Body = "Later", User = "lea", Level = "quiet" });
        var asked = (string)(await ListAsync(desk))[1]!["id"]!;

        await desk.Server.SetMessagePartsAsync(new MessageParts { Rich = 1, Actions = ["open_title"], Image = 0, Displays = ["list"], Views = false });
        var items = await ListAsync(desk);
        Assert.Equal("quiet", (string?)items[0]!["level"]);
        Assert.Equal(["open_title"], items[1]!["actions"]!.AsArray().Select(a => (string)a!["kind"]!));
        Assert.All(new[] { "display", "rich", "image" }, n => Assert.False(items[1]!.AsObject().ContainsKey(n)));
        Assert.Equal("bad_request", (await desk.AskAsync("lea", "PUT", $"/messages/{asked}/answer", Object("""{"schema": 1, "choice": "yes"}"""))).Code);

        await desk.Server.SetMessagePartsAsync(MessageParts.None);
        var page = await desk.AskAsync("lea", "GET", "/messages");
        Assert.Equal("info", (string?)page.Items[0]!["level"]);
        Assert.False(page.Items[1]!.AsObject().ContainsKey("actions"));
        Assert.False(page.Json!.ContainsKey("unread_quiet"));
        var limits = (await desk.AskAsync("lea", "GET", string.Empty)).Json!["limits"]!.AsObject();
        Assert.All(
            new[] { "message_levels", "message_displays", "message_rich", "message_image", "message_actions", "message_views" },
            n => Assert.False(limits.ContainsKey(n)));
        Assert.Equal(404, (await desk.AskAsync("lea", "GET", "/messages/images/" + image)).Status);
        Assert.Equal(404, (await desk.SendAsync("ada", "PUT", Put + image, Picture)).Status);
        string[] parts = ["""{"level": "quiet"}""", """{"display": "list"}""", $$"""{"rich": {{Blocks}}}""", $$"""{"image": {"sha256": "{{image}}"} }"""];
        foreach (var part in parts)
        {
            Assert.Equal("bad_request", (await SayAsync(desk, Plain, part)).Code);
        }

        var account = (await desk.AskAsync("lea", "GET", "/account")).Json!;
        Assert.False(account.ContainsKey("views"));
        Assert.False(account["totals"]!.AsObject().ContainsKey("unread_quiet"));
        Assert.Equal(404, (await Assert.ThrowsAsync<ServerProblemException>(() => desk.Server.KeepMessageImageAsync(Picture))).Status);

        MessageParts[] bad = [new() { Rich = 65 }, new() { Image = 1 }, new() { Displays = ["popup"] }, new() { Actions = ["link", "link"] }];
        foreach (var refused in bad)
        {
            await Assert.ThrowsAsync<DocumentException>(() => desk.Server.SetMessagePartsAsync(refused));
            await Assert.ThrowsAsync<DocumentException>(() => DeskAsync(refused));
        }
    }

    // L-5.9-9, L-5.9-10
    [Fact]
    public async Task AMessageWithPartsSentAgain()
    {
        var desk = await DeskAsync();
        var client = Cid();
        Task<Answer> Again(string more) => SayAsync(desk, "Hello", $$"""{"client_id": "{{client}}"{{more}}}""");
        var made = await Again($$""", "actions": [{{YesNo}}]""");
        var again = await Again($$""", "actions": [{{YesNo[..^1]}}, "unknown": 1}]""");
        Assert.Equal(Id(made), Id(again));
        Assert.Equal("conflict", (await Again($$""", "actions": [{{Open}}]""")).Code);
        Assert.Equal("conflict", (await Again(string.Empty)).Code);
    }

    // § 18.2 too: how many of those unread are quiet
    [Fact]
    public async Task AQuietMessage()
    {
        var desk = await DeskAsync();
        await SayAsync(desk, "Loud");
        var since = Uri.EscapeDataString((string)(await desk.AskAsync("lea", "GET", "/changes")).Json!["since"]!);
        var id = Id(await SayAsync(desk, "Quiet", """{"level": "quiet"}"""));
        var page = (await desk.AskAsync("lea", "GET", "/messages")).Json!;
        Assert.Equal((2, 1), ((int)page["unread"]!, (int)page["unread_quiet"]!));
        var totals = (await desk.AskAsync("lea", "GET", "/account")).Json!["totals"]!;
        Assert.Equal((2, 1), ((int)totals["unread"]!, (int)totals["unread_quiet"]!));
        var told = Assert.Single((await desk.AskAsync("lea", "GET", "/changes?wait=0&since=" + since)).Json!["events"]!.AsArray())!["data"];
        Same($$"""{"schema": 1, "id": "{{id}}", "from": "server", "level": "quiet", "unread": 2, "unread_quiet": 1}""", told);
    }

    // L-5.9-20: of one in the library or not alike; the text and the other buttons stay
    [Fact]
    public async Task ARatingCapHidesTheButtonsOfAGame()
    {
        var desk = await DeskAsync();
        await desk.PairAsync("lea", "child", cap: new RatingCap { Age = 3, Unrated = "hide" });
        const string Unknown = """{"kind": "get_title", "platform": "switch", "title_id": "0500ABCDEF120000"}""";
        await SayAsync(desk, "Hello", $$"""{"actions": [{{Open}}, {{Unknown}}, {"kind": "open_screen", "screen": "updates"}]}""");
        await SayAsync(desk, "Alone", $$"""{"actions": [{{Open}}]}""");
        var items = await ListAsync(desk, "child");
        Assert.Equal(["open_screen"], items[1]!["actions"]!.AsArray().Select(a => (string)a!["kind"]!));
        Assert.Equal("Alone", (string?)items[0]!["body"]);
        Assert.False(items[0]!.AsObject().ContainsKey("actions"));
        Assert.Equal(3, (await ListAsync(desk))[1]!["actions"]!.AsArray().Count);
    }

    // L-5.9-36, L-5.9-37, L-5.9-39
    [Fact]
    public async Task AnImageIsForWhoSeesAMessageWithIt()
    {
        var desk = await DeskAsync();
        var path = "/messages/images/" + Png;
        async Task<int> StatusAsync(string device) => (await desk.AskAsync(device, "GET", path)).Status;
        Assert.Equal("forbidden", (await desk.SendAsync("lea", "PUT", Put + Png, Picture)).Code);
        Assert.Equal("bad_request", (await desk.SendAsync("ada", "PUT", Put + new string('0', 64), Picture)).Code);
        foreach (var name in new[] { "An animated PNG", "Cut short" })
        {
            var data = PictureOf(name);
            Assert.Equal("bad_request", (await desk.SendAsync("ada", "PUT", Put + Digests.Sha256Hex(data), data)).Code);
        }

        byte[] large = [.. Picture, .. new byte[512 << 10]];
        var refused = await desk.SendAsync("ada", "PUT", Put + Digests.Sha256Hex(large), large);
        Assert.Equal((413, "too_large"), (refused.Status, refused.Code));
        Assert.Equal(204, (await desk.SendAsync("ada", "PUT", Put + Png, Picture)).Status);
        Assert.Equal((200, 404), (await StatusAsync("ada"), await StatusAsync("lea")));

        var said = Id(await SayAsync(desk, "Hello", $$"""{"image": {"sha256": "{{Png}}"} }"""));
        await desk.AskAsync("lea", "PATCH", "/account", Object("""{"schema": 1, "views": true}"""));
        var got = (await desk.AskAsync("lea", "GET", path)).Reply;
        Assert.Equal((200, "image/png"), (got.Status, got.Headers["Content-Type"]));
        Assert.Equal(Picture, await got.BytesAsync());
        Assert.Equal("private, max-age=31536000, immutable", got.Headers["Cache-Control"]);
        Assert.Equal(304, (await desk.AskAsync("lea", "GET", path, null, ("If-None-Match", got.Headers["ETag"]!))).Status);
        var head = (await desk.AskAsync("lea", "HEAD", path)).Reply;
        Assert.Equal(Picture.Length.ToString(CultureInfo.InvariantCulture), head.Headers["Content-Length"]);
        Assert.Equal(404, await StatusAsync("noa")); // not of its view
        await desk.PairAsync("noa", "phone", ["library"]);
        Assert.Equal("forbidden", (await desk.AskAsync("phone", "GET", path)).Code);
        var whom = await desk.AskAsync("ada", "GET", $"/admin/messages/{said}/recipients");
        Same("""[{"user": "lea", "views": true}]""", whom.Items); // reading an image is no view

        await desk.AskAsync("lea", "DELETE", "/messages/" + said);
        Assert.Equal((404, 200), (await StatusAsync("lea"), await StatusAsync("ada")));
        await desk.Server.DeleteAccountAsync("lea");
        Assert.Equal(404, await StatusAsync("ada")); // erased with its last message
    }

    // L-5.9-46
    [Fact]
    public async Task AnAnswer()
    {
        var desk = await DeskAsync();
        await desk.PairAsync("lea", "phone");
        var said = Id(await SayAsync(desk, "Does it work?", $$"""{"everyone": true, "actions": [{{YesNo}}]}"""));
        var plain = Id(await SayAsync(desk, "Hello"));
        Task<Answer> Choose(string device, JsonNode choice, string? id = null) =>
            desk.AskAsync(device, "PUT", $"/messages/{id ?? said}/answer", new JsonObject { ["schema"] = 1, ["choice"] = choice });

        Assert.Equal(204, (await Choose("lea", "yes")).Status);
        Assert.Equal(204, (await Choose("phone", "no")).Status);
        foreach (var device in new[] { "lea", "phone" })
        {
            Assert.Equal("no", (string?)(await ListAsync(desk, device))[1]!["actions"]![0]!["chosen"]);
        }

        Assert.Null((await ListAsync(desk, "noa"))[0]!["actions"]![0]!["chosen"]);
        Assert.Equal("bad_request", (await Choose("lea", "maybe")).Code);
        Assert.Equal("bad_request", (await Choose("lea", 3)).Code);
        Assert.Equal("bad_request", (await Choose("lea", "yes", plain)).Code);
        Assert.Equal("not_found", (await Choose("noa", "yes", plain)).Code);
        Assert.Null((await desk.AskAsync("ada", "GET", "/admin/messages")).Items[1]!["actions"]![0]!["chosen"]);
        var whom = await desk.AskAsync("ada", "GET", $"/admin/messages/{said}/recipients");
        Valid("admin-message-recipients", whom);
        var answers = whom.Items.ToDictionary(r => (string)r!["user"]!, r => r!["answer"]);
        Assert.Equal("no", (string?)answers["lea"]!["choice"]);
        Assert.EndsWith(":00Z", (string?)answers["lea"]!["time"], StringComparison.Ordinal);
        Assert.Null(answers["noa"]);
    }

    // L-5.9-53, L-5.9-57, L-5.9-58, L-5.9-59
    [Fact]
    public async Task WhatWasSeenIsForWhoAgrees()
    {
        var desk = await DeskAsync();
        var said = Id(await SayAsync(desk, "Hello", """{"everyone": true}"""));
        var mine = Id(await desk.WriteAsync());
        async Task<int> SeenAsync(string? upTo, params string[] ids)
        {
            var body = new JsonObject { ["schema"] = 1, ["seen"] = new JsonArray([.. ids.Select(i => (JsonNode)i)]) };
            if (upTo is not null)
            {
                body["up_to"] = upTo;
            }

            return (await desk.AskAsync("lea", "POST", "/messages/read", body)).Status;
        }

        async Task<JsonObject> LeaAsync() =>
            (await desk.AskAsync("ada", "GET", $"/admin/messages/{said}/recipients")).Items.Single(r => (string?)r!["user"] == "lea")!.AsObject();
        Task<Answer> Agree(string views) => desk.AskAsync("lea", "PATCH", "/account", Object($$"""{"schema": 1{{views}}}"""));

        Assert.False((bool)(await desk.AskAsync("lea", "GET", "/account")).Json!["views"]!);
        Assert.Equal(204, await SeenAsync(null, said));
        Same("""{"user": "lea", "views": false}""", await LeaAsync());
        var agreed = await Agree(""", "views": true""");
        Assert.Equal((200, true), (agreed.Status, (bool)agreed.Json!["views"]!));
        Valid("account", agreed);
        Same("""{"user": "lea", "views": true}""", await LeaAsync()); // nothing of before
        Assert.Equal(204, await SeenAsync(null, said, mine, "m_gone"));
        Assert.EndsWith(":00Z", (string?)(await LeaAsync())["seen"], StringComparison.Ordinal);
        Assert.Equal(1, (int)(await desk.AskAsync("lea", "GET", "/messages")).Json!["unread"]!); // seen is not read
        Assert.Equal(400, await SeenAsync(null));
        Assert.Equal(400, await SeenAsync(null, [.. Enumerable.Repeat("m", 101)]));
        Assert.Equal(404, await SeenAsync("m_gone", said));
        Assert.Equal(204, await SeenAsync(said, said));
        Assert.Equal(0, (int)(await desk.AskAsync("lea", "GET", "/messages")).Json!["unread"]!);
        foreach (var bad in new[] { string.Empty, """, "views": "yes" """, """, "views": null""" })
        {
            Assert.Equal("bad_request", (await Agree(bad)).Code);
        }

        await Agree(""", "views": false""");
        await Agree(""", "views": true""");
        Assert.False((await LeaAsync()).ContainsKey("seen"));
        await SeenAsync(null, said);
        await desk.Server.SetMessagePartsAsync(desk.Server.MessageParts with { Views = false });
        Same("""{"user": "lea"}""", await LeaAsync());
        Assert.Equal("forbidden", (await Agree(""", "views": true""")).Code);
        Assert.Equal(200, (await Agree(""", "views": false""")).Status);
        await desk.Server.SetMessagePartsAsync(new MessageParts());
        Same("""{"user": "lea", "views": false}""", await LeaAsync());
    }

    // L-5.9-58: a server started again without them erases what the one before kept
    [Fact]
    public async Task ViewsNoLongerTakenAreErasedAtTheStart()
    {
        var options = Desk.Options();
        var store = options.Messages!;
        await store.ShareViewsAsync("lea", true);
        var desk = await Desk.CreateAsync(options with { MessageParts = new MessageParts { Views = false } });
        await SayAsync(desk, "Hello");
        await ListAsync(desk);
        Assert.False(await store.SharesViewsAsync("lea"));
    }

    // L-5.9-59: who removed it as any other, nobody who is gone, and no message of an account
    [Fact]
    public async Task WhomAMessageWentTo()
    {
        var desk = await DeskAsync();
        var said = Id(await SayAsync(desk, "Hello", """{"everyone": true}"""));
        await desk.AskAsync("lea", "DELETE", "/messages/" + said);
        await desk.Server.DeleteAccountAsync("noa");
        var path = $"/admin/messages/{said}/recipients";
        var first = await desk.AskAsync("ada", "GET", path + "?page_size=1");
        var rest = await desk.AskAsync("ada", "GET", path + "?cursor=" + Uri.EscapeDataString((string)first.Json!["next"]!));
        string[] users = [.. first.Each("user"), .. rest.Each("user")];
        Assert.Equal(["ada", "lea"], users);
        Assert.Equal(2, (int)first.Json!["total"]!);
        Assert.Equal(users, (await desk.Server.MessageRecipientsAsync(said)).Select(r => r.User));
        var own = Id(await desk.WriteAsync());
        Assert.Equal("not_found", (await desk.AskAsync("ada", "GET", $"/admin/messages/{own}/recipients")).Code);
        Assert.Equal("forbidden", (await desk.AskAsync("lea", "GET", path)).Code);
    }

    // The stores.

    private static StoredMessage Letter(int n, string? user = "lea", long created = Day, string? image = null) =>
        new("m_" + n.ToString(CultureInfo.InvariantCulture), "server", "ada", user, "client-" + n.ToString("D10", CultureInfo.InvariantCulture), created, "Hello") { Image = image };

    private static async Task<IEnumerable<string>> IdsAsync(IMessageStore store) => (await store.EveryAsync(null)).Select(m => m.Id);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnAccountDeletedLeavesNothingOfIt(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Messages;
        await store.AddAsync(Letter(1), []);
        var last = await store.AddAsync(Letter(2, null), ["lea", "ada"]);
        await store.ShareViewsAsync("lea", true);
        await store.SawAsync("lea", [last.Id], 60);
        await store.AnswerAsync("lea", last.Id, "yes", 60);
        await store.HideAsync("lea", last.Id);
        await store.ForgetAsync("lea");
        Assert.Empty(await store.ViewAsync("lea"));
        Assert.False(await store.SharesViewsAsync("lea"));
        Assert.Empty(await store.AnswersAsync("lea"));
        Assert.Equal([new StoredRecipient("ada", false)], await store.RecipientsAsync(last.Id));
        Assert.Equal(["m_2"], await IdsAsync(store));
    }

    // L-5.9-48, L-5.9-51
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheConsolesAMessageWasChosenFor(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Messages;
        var console = new StoredTarget("console-1", "org.example.shelf", "Switch");
        var notes = console with { Homebrew = "org.example.notes" };
        var other = console with { Console = "console-2", Device = "Deck" };
        async Task Holds(string? user, params (string Id, StoredTarget[] Targets)[] expected)
        {
            var kept = await store.TargetsAsync(user);
            Assert.Equal(expected.Select(e => e.Id), kept.Keys.Order(StringComparer.Ordinal));
            Assert.All(expected, e => Assert.Equal(e.Targets, kept[e.Id]));
        }

        await store.AddAsync(Letter(1), [], [console, notes, other]);
        await store.AddAsync(Letter(2, "ada"), [], [console]);
        await store.AddAsync(Letter(3), []);
        await Holds("lea", ("m_1", [console, notes, other]));
        await store.UntargetAsync(new TelemetryKey("lea", console.Console, console.Homebrew));
        await Holds(null, ("m_1", [notes, other]), ("m_2", [console])); // one console by one app, of one account
        await store.UntargetAsync(null);
        await Holds(null, ("m_1", []), ("m_2", []));
        await store.ForgetAsync("ada");
        await Holds(null, ("m_1", []));
    }

    // L-5.9-46
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnAnswerIsTheAccountsLast(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Messages;
        var said = await store.AddAsync(Letter(1, null), ["lea", "ada"]);
        var asked = await store.AddAsync(Letter(2, created: 2 * Day), []);
        Assert.Empty(await store.AnswersAsync("lea"));
        Assert.True(await store.AnswerAsync("lea", said.Id, "yes", 60));
        Assert.False(await store.AnswerAsync("lea", said.Id, "yes", 120)); // and its time stays
        Assert.True(await store.AnswerAsync("ada", said.Id, "no", 60));
        Assert.True(await store.AnswerAsync("lea", asked.Id, "a", 60));
        Assert.Equal(
            [new StoredRecipient("ada", false) { Choice = "no", Answered = 60 }, new StoredRecipient("lea", false) { Choice = "yes", Answered = 60 }],
            await store.RecipientsAsync(said.Id));
        Assert.True(await store.AnswerAsync("lea", said.Id, "no", 120));
        var answers = await store.AnswersAsync("lea");
        Assert.Equal((2, "no", "a"), (answers.Count, answers[said.Id], answers[asked.Id]));
        Assert.Equal("no", Assert.Single(await store.AnswersAsync("ada")).Value);
        Assert.False(await store.AnswerAsync("lea", "m_none", "yes", 60));
        await store.PurgeAsync(Day, Day);
        Assert.Equal(asked.Id, Assert.Single(await store.AnswersAsync("lea")).Key);
        Assert.Empty(await store.RecipientsAsync(said.Id));
    }

    // L-5.9-53, L-5.9-57, L-5.9-58
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WhatWasSeenIsKeptForWhoAgreed(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Messages;
        var said = await store.AddAsync(Letter(1, null), ["lea", "ada"]);
        var nothing = new StoredRecipient("lea", true);
        async Task<StoredRecipient> LeaAsync() => (await store.RecipientsAsync(said.Id))[1];
        await store.SawAsync("lea", [said.Id], 60);
        Assert.False(await store.SharesViewsAsync("lea"));
        await store.ShareViewsAsync("lea", true);
        await store.ShareViewsAsync("lea", true);
        Assert.True(await store.SharesViewsAsync("lea"));
        Assert.False(await store.SharesViewsAsync("ada"));
        Assert.Equal([new StoredRecipient("ada", false), nothing], await store.RecipientsAsync(said.Id));
        await store.SawAsync("lea", [said.Id, "m_none"], 60);
        await store.SawAsync("lea", [said.Id], 120); // the first time alone
        Assert.Equal(nothing with { Seen = 60 }, await LeaAsync());
        await store.ShareViewsAsync("lea", false);
        await store.ShareViewsAsync("lea", true);
        Assert.Equal(nothing, await LeaAsync());
        await store.SawAsync("lea", [said.Id], 120);
        await store.ShareViewsAsync("ada", true);
        await store.StopViewsAsync();
        Assert.False(await store.SharesViewsAsync("lea") || await store.SharesViewsAsync("ada"));
        await store.ShareViewsAsync("lea", true);
        Assert.Equal(nothing, await LeaAsync());
    }

    // L-5.9-59: who removed it is listed as any other
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WhomAMessageWasWrittenTo(bool inFile)
    {
        using var stores = new Stores(inFile);
        var store = stores.Messages;
        var said = await store.AddAsync(Letter(1, null), ["lea", "ada"]);
        var mine = await store.AddAsync(Letter(2), []);
        await store.AnswerAsync("lea", said.Id, "yes", 60);
        await store.HideAsync("lea", said.Id);
        await store.HideAsync("lea", mine.Id);
        await store.HideAsync("bob", said.Id); // it never had it
        var whom = await store.RecipientsAsync(said.Id);
        Assert.Equal(["ada", "lea"], whom.Select(r => r.User));
        Assert.Equal("yes", whom[1].Choice);
        Assert.Equal(["lea"], (await store.RecipientsAsync(mine.Id)).Select(r => r.User));
        Assert.Empty(await store.RecipientsAsync("m_none"));
    }

    // L-5.9-36
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnImageGoesWithItsLastMessage(bool inFile)
    {
        const long First = Day, Later = 2 * Day, Last = 3 * Day;
        using var stores = new Stores(inFile);
        var store = stores.Messages;
        byte[][] data = [[.. "one"u8], [.. "two"u8], [.. "three"u8]];
        StoredImage[] images = [.. data.Select(d => new StoredImage(Digests.Sha256Hex(d), "image/png", 128, 72, d.Length))];
        async Task<(bool, bool)> KeptAsync() => (await store.ImageAsync(images[0].Sha256) is not null, await store.ImageAsync(images[1].Sha256) is not null);
        await store.KeepImageAsync(images[0], data[0], First);
        await store.KeepImageAsync(images[1], data[1], First);
        Assert.Equal(images[0], await store.ImageAsync(images[0].Sha256));
        Assert.Equal(data[0], await store.ImageDataAsync(images[0].Sha256));
        Assert.Null(await store.ImageAsync(images[2].Sha256));
        Assert.Null(await store.ImageDataAsync(images[2].Sha256));
        await Assert.ThrowsAsync<NoSuchImageException>(async () => await store.AddAsync(Letter(9, image: images[2].Sha256), []));
        Assert.Empty(await store.EveryAsync(null));

        var kept = await store.AddAsync(Letter(1, image: images[0].Sha256), []);
        Assert.Equal(images[0].Sha256, Assert.Single(await store.ViewAsync("lea")).Image);
        Assert.Equal(images[0].Sha256, kept.Image);
        await store.AddAsync(Letter(2, null, Later, images[0].Sha256), ["ada"]);
        await store.SweepImagesAsync(First);
        Assert.Equal((true, true), await KeptAsync()); // it came at the first day, not before
        await store.KeepImageAsync(images[1], data[1], Later); // it comes again: a day more
        await store.PurgeAsync(First, First);
        await store.SweepImagesAsync(Later);
        Assert.Equal((true, true), await KeptAsync()); // an announcement holds the first
        await store.PurgeAsync(Later, First);
        await store.SweepImagesAsync(First);
        Assert.Equal((false, true), await KeptAsync());
        await store.SweepImagesAsync(Last);
        Assert.Equal((false, false), await KeptAsync());
        Assert.Null(await store.ImageDataAsync(images[1].Sha256));
    }
}
