// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>A piece of text of a block.</summary>
/// <param name="Text">Its text: show it as plain text (L-5.9-21).</param>
/// <param name="Bold">Whether it stands out.</param>
public sealed record TextRun(string Text, bool Bold = false);

/// <summary>A block of a message's <see cref="Message.Rich"/>, as this version knows it.</summary>
/// <param name="Kind"><c>heading</c>, <c>paragraph</c> or <c>list</c>.</param>
public sealed record TextBlock(string Kind)
{
    /// <summary>The text of a heading or a paragraph.</summary>
    public IReadOnlyList<TextRun> Runs { get; init; } = [];

    /// <summary>The items of a list, each its text.</summary>
    public IReadOnlyList<IReadOnlyList<TextRun>> Items { get; init; } = [];

    /// <summary>The block as a message holds it (<see cref="AdminMessageCreate.Rich"/>).</summary>
    public MessageBlock ToBlock()
    {
        static JsonArray Written(IReadOnlyList<TextRun> runs) =>
            [.. runs.Select(r => r.Bold ? new JsonObject { ["text"] = r.Text, ["bold"] = true } : new JsonObject { ["text"] = r.Text })];
        return new MessageBlock
        {
            Kind = Kind,
            Extra = Kind == "list"
                ? new Dictionary<string, JsonNode?> { ["items"] = new JsonArray([.. Items.Select(i => new JsonObject { ["runs"] = Written(i) })]) }
                : new Dictionary<string, JsonNode?> { ["runs"] = Written(Runs) },
        };
    }
}

/// <summary>One of the choices of a button <c>answer</c>.</summary>
/// <param name="Id">Its id, which <see cref="LanternClient.AnswerMessageAsync"/> sends.</param>
/// <param name="Label">Its text.</param>
public sealed record AnswerChoice(string Id, string Label);

/// <summary>A button of a message (SPEC.md § 5.9), as this version knows it: its kind says which fields it has.</summary>
/// <param name="Kind">One of <see cref="RichMessages.ActionKinds"/>.</param>
public sealed record MessageButton(string Kind)
{
    /// <summary>The platform of what <c>open_title</c>, <c>get_title</c> and <c>open_homebrew</c> are about.</summary>
    public string? Platform { get; init; }

    /// <summary>The title of <c>open_title</c> and <c>get_title</c>.</summary>
    public string? TitleId { get; init; }

    /// <summary>The one update or add-on that <c>get_title</c> gets, if it names one.</summary>
    public string? AppId { get; init; }

    /// <summary>The homebrew of <c>open_homebrew</c>.</summary>
    public string? Homebrew { get; init; }

    /// <summary>The name of the title or the homebrew, which the server gives when it has it.</summary>
    public string? Name { get; init; }

    /// <summary>The screen of <c>open_screen</c>.</summary>
    public string? Screen { get; init; }

    /// <summary>The choices of <c>answer</c>.</summary>
    public IReadOnlyList<AnswerChoice> Choices { get; init; } = [];

    /// <summary>The id of the choice the account picked last, which the server gives.</summary>
    public string? Chosen { get; init; }

    /// <summary>The address of <c>link</c>: always show its host (<see cref="RichMessages.LinkHost"/>).</summary>
    public string? Url { get; init; }

    /// <summary>The text of <c>link</c>, if it has one.</summary>
    public string? Label { get; init; }

    /// <summary>The button as a message holds it (<see cref="AdminMessageCreate.Actions"/>).</summary>
    public MessageAction ToAction()
    {
        var extra = new Dictionary<string, JsonNode?>();
        foreach (var (key, value) in ((string, string?)[])
            [("platform", Platform), ("title_id", TitleId), ("app_id", AppId), ("homebrew", Homebrew), ("screen", Screen), ("url", Url), ("label", Label)])
        {
            if (value is not null)
            {
                extra[key] = value;
            }
        }

        if (Choices.Count > 0)
        {
            extra["choices"] = new JsonArray([.. Choices.Select(c => new JsonObject { ["id"] = c.Id, ["label"] = c.Label })]);
        }

        if (Chosen is not null)
        {
            extra["chosen"] = Chosen;
        }

        return new MessageAction { Kind = Kind, Name = Name, Extra = extra };
    }

    /// <summary>Reads a button of a message; a field that is not of its form is left out.</summary>
    public static MessageButton Read(MessageAction action)
    {
        ArgumentNullException.ThrowIfNull(action);
        string? Said(string key) => RichMessages.TextOf(action.Extra.GetValueOrDefault(key));
        return new MessageButton(action.Kind)
        {
            Platform = Said("platform"),
            TitleId = Said("title_id"),
            AppId = Said("app_id"),
            Homebrew = Said("homebrew"),
            Name = action.Name,
            Screen = Said("screen"),
            Choices =
            [
                .. (action.Extra.GetValueOrDefault("choices") as JsonArray ?? []).OfType<JsonObject>()
                    .Where(c => RichMessages.TextOf(c["id"]) is not null && RichMessages.TextOf(c["label"]) is not null)
                    .Select(c => new AnswerChoice(RichMessages.TextOf(c["id"])!, RichMessages.TextOf(c["label"])!)),
            ],
            Chosen = Said("chosen"),
            Url = Said("url"),
            Label = Said("label"),
        };
    }
}

/// <summary>
/// What a message of a server may hold beyond its text (SPEC.md § 5.9), for the client that shows it: how much to show
/// (<see cref="Abilities.Show"/>), its text in blocks, its image, its buttons. Nothing here draws or opens anything.
/// <para>
/// <see cref="Message.Body"/> is always the whole text: a part that is not known, not wanted or not well formed is left
/// out, never the text (L-5.9-28).
/// </para>
/// </summary>
public static partial class RichMessages
{
    /// <summary>The levels of a server's message: <c>quiet</c> counts in no badge.</summary>
    public static IReadOnlyList<string> Levels { get; } = ["quiet", "info", "important"];

    /// <summary>The ways to be shown, from the least to the most.</summary>
    public static IReadOnlyList<string> Displays { get; } = ["list", "brief", "banner", "poster"];

    /// <summary>The kinds of buttons.</summary>
    public static IReadOnlyList<string> ActionKinds { get; } = ["open_title", "open_homebrew", "get_title", "open_screen", "answer", "link"];

    /// <summary>The screens <c>open_screen</c> opens.</summary>
    public static IReadOnlyList<string> Screens { get; } = ["updates", "downloads", "requests", "account", "telemetry"];

    /// <summary>The largest image, in bytes.</summary>
    public const int ImageLimit = 512 * 1024;

    /// <summary>The smallest width of an image, and its smallest height, in pixels.</summary>
    public const int MinImageSide = 64;

    /// <summary>The largest width of an image, in pixels.</summary>
    public const int MaxImageWidth = 1280;

    /// <summary>The largest height of an image, in pixels.</summary>
    public const int MaxImageHeight = 720;

    /// <summary>The most messages one request says were seen.</summary>
    public const int SeenAtOnce = 100;

    /// <summary>The longest address of a link, in bytes.</summary>
    public const int LinkLimit = 512;

    // HTTPS, in ASCII, no user or password, a host that is a name or an address (L-5.9-45)
    [GeneratedRegex(@"^https://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?(?:[/?#][!-\[\]-~]*)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex LinkPattern();

    /// <summary>
    /// The host of a link, in lower case and with its port when it has one, to show beside its label before anything opens
    /// (L-5.9-44); <c>null</c> for an address of another form: show no button for it (L-5.9-45).
    /// </summary>
    public static string? LinkHost(string? url) =>
        url is { Length: <= LinkLimit } && LinkPattern().Match(url) is { Success: true } found
            ? found.Groups[1].Value.ToLowerInvariant() + found.Groups[2].Value
            : null;

    internal static string? TextOf(JsonNode? node) => node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    private static List<TextRun>? Runs(JsonNode? node)
    {
        if (node is not JsonArray list)
        {
            return null;
        }

        var runs = new List<TextRun>();
        foreach (var item in list)
        {
            if (item is not JsonObject run || TextOf(run["text"]) is not { } text)
            {
                return null;
            }

            runs.Add(new TextRun(text, run["bold"] is JsonValue value && value.TryGetValue<bool>(out var bold) && bold));
        }

        return runs;
    }

    /// <summary>
    /// The blocks of a message's <see cref="Message.Rich"/>; <c>null</c> when one is of a kind that is not known, or not
    /// well formed: show <see cref="Message.Body"/> in place of them all (L-5.9-35).
    /// </summary>
    public static IReadOnlyList<TextBlock>? ReadRich(IReadOnlyList<MessageBlock> rich)
    {
        ArgumentNullException.ThrowIfNull(rich);
        var blocks = new List<TextBlock>();
        foreach (var block in rich)
        {
            if (block.Kind is "heading" or "paragraph" && Runs(block.Extra.GetValueOrDefault("runs")) is { } text)
            {
                blocks.Add(new TextBlock(block.Kind) { Runs = text });
            }
            else if (block.Kind == "list" && block.Extra.GetValueOrDefault("items") is JsonArray items)
            {
                var read = items.Select(i => Runs((i as JsonObject)?["runs"])).ToList();
                if (read.Contains(null))
                {
                    return null;
                }

                blocks.Add(new TextBlock(block.Kind) { Items = [.. read.OfType<List<TextRun>>()] });
            }
            else
            {
                return null;
            }
        }

        return blocks;
    }

    /// <summary>
    /// The plain text of a message's blocks (L-5.9-34): what an administrator's app writes as its body. <c>null</c> as
    /// <see cref="ReadRich"/> says.
    /// </summary>
    public static string? PlainRich(IReadOnlyList<MessageBlock> rich)
    {
        static string Joined(IReadOnlyList<TextRun> runs) => string.Concat(runs.Select(r => r.Text));
        return ReadRich(rich) is { } blocks
            ? string.Join("\n\n", blocks.Select(b => b.Kind == "list" ? string.Join('\n', b.Items.Select(i => "- " + Joined(i))) : Joined(b.Runs)))
            : null;
    }

    /// <summary>Whether a message's image may be of these dimensions.</summary>
    internal static bool ImageSidesOk(long width, long height) =>
        width is >= MinImageSide and <= MaxImageWidth && height is >= MinImageSide and <= MaxImageHeight;

    /// <summary>
    /// The first thing wrong with the bytes of a message's image, before anything decodes them (L-5.9-38);
    /// <see cref="IconProblem.None"/> when a client may show it. With a problem it shows the message without it, and no
    /// error. <see cref="LanternClient.MessageImageAsync"/> reads and checks it.
    /// </summary>
    public static IconProblem CheckImage(MessageImage image, ReadOnlySpan<byte> data)
    {
        ArgumentNullException.ThrowIfNull(image);
        var problem = ServerIcons.PictureProblem(data, image.Size, ImageLimit, image.Sha256, image.Type, out var shape);
        return problem != IconProblem.None ? problem
            : shape!.Width == image.Width && shape.Height == image.Height && ImageSidesOk(shape.Width, shape.Height) ? IconProblem.None
            : IconProblem.Dimensions;
    }
}

/// <summary>What an app can do with a message, now.</summary>
public sealed record Abilities
{
    /// <summary>The kinds of buttons it has, without <c>get_title</c> when it downloads nothing.</summary>
    public IReadOnlyCollection<string> Actions { get; init; } = [];

    /// <summary>The screens it has, for this device and this user.</summary>
    public IReadOnlyCollection<string> Screens { get; init; } = [];

    /// <summary>The most its user lets this server show: <c>banner</c>, until they allow a poster for it (L-5.9-30).</summary>
    public string Most { get; init; } = "banner";

    /// <summary>Whether the app is opening, the only moment for a poster (L-5.9-31).</summary>
    public bool Opening { get; init; }

    /// <summary>Whether a game runs: nothing is shown over it (L-5.9-32).</summary>
    public bool Playing { get; init; }

    private static int Rank(string? display)
    {
        for (var i = 0; i < RichMessages.Displays.Count; i++)
        {
            if (RichMessages.Displays[i] == display)
            {
                return i;
            }
        }

        return -1;
    }

    /// <summary>What an app shows of a message of the server: never more than the message asks, nor than its user allows (L-5.9-29).</summary>
    public Shown Show(Message message)
    {
        ArgumentNullException.ThrowIfNull(message);
        const int brief = 1, banner = 2, poster = 3;
        var level = message.Level is { } said && RichMessages.Levels.Contains(said) ? said : "info";
        var badge = message.IsRead is not true && level != "quiet";
        var display = 0; // the list
        if (badge && !Playing)
        {
            var (asked, most) = (Rank(message.Display), Rank(Most));
            display = Math.Min(asked < 0 ? brief : asked, most < 0 ? banner : most);
        }

        if (display == poster && !Opening)
        {
            display = banner;
        }

        if (display > brief && message.Expires is null)
        {
            display = brief; // L-5.9-33
        }

        var actions = message.Actions ?? [];
        return new Shown(
            level,
            badge,
            RichMessages.Displays[display],
            message.Rich is { } rich && RichMessages.ReadRich(rich) is not null,
            [.. Enumerable.Range(0, actions.Count).Where(i => Usable(MessageButton.Read(actions[i])))],
            message.Targeted is true);
    }

    /// <summary>Whether to show a button (L-5.9-42, L-5.9-45).</summary>
    private bool Usable(MessageButton button) => RichMessages.ActionKinds.Contains(button.Kind) && Actions.Contains(button.Kind) && button.Kind switch
    {
        "open_screen" => button.Screen is { } screen && RichMessages.Screens.Contains(screen) && Screens.Contains(screen),
        "link" => RichMessages.LinkHost(button.Url) is not null,
        _ => true,
    };
}

/// <summary>What to show of a message.</summary>
/// <param name="Level">Its level, <c>info</c> for one that is not known.</param>
/// <param name="Badge">Whether it counts among the unread ones.</param>
/// <param name="Display">How to show it, at most.</param>
/// <param name="Rich">Whether to show its blocks; its body otherwise.</param>
/// <param name="Actions">The places in <see cref="Message.Actions"/> of the buttons to show.</param>
/// <param name="Stop">Whether to say that telemetry chose it, and lead to stopping that (L-5.9-50).</param>
public sealed record Shown(string Level, bool Badge, string Display, bool Rich, IReadOnlyList<int> Actions, bool Stop);
