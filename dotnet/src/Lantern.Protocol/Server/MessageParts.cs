// SPDX-License-Identifier: MIT

using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>
/// What a server takes in its administrators' messages beyond a text (SPEC.md § 5.9), each part of which its owner may
/// turn off (L-5.9-24): what <c>limits</c> announces. All of it by default; <see cref="None"/> is a text alone.
/// </summary>
public sealed record MessageParts
{
    /// <summary>The level <c>quiet</c>, which counts in no badge (<c>limits.message_levels</c>).</summary>
    public bool Quiet { get; init; } = true;

    /// <summary>The ways to be shown (<c>limits.message_displays</c>), among <see cref="RichMessages.Displays"/>.</summary>
    public IReadOnlyList<string> Displays { get; init; } = RichMessages.Displays;

    /// <summary>The most blocks of a text in blocks (<c>limits.message_rich</c>), 1 to 64, or 0 for none.</summary>
    public int Rich { get; init; } = 32;

    /// <summary>The most bytes of an image (<c>limits.message_image</c>), 65536 to 524288, or 0 for none.</summary>
    public int Image { get; init; } = RichMessages.ImageLimit;

    /// <summary>The kinds of buttons (<c>limits.message_actions</c>), among <see cref="RichMessages.ActionKinds"/>.</summary>
    public IReadOnlyList<string> Actions { get; init; } = RichMessages.ActionKinds;

    /// <summary>Whether the accounts that agree may say which messages they saw (<c>limits.message_views</c>).</summary>
    public bool Views { get; init; } = true;

    /// <summary>A text alone, with the levels <c>info</c> and <c>important</c>.</summary>
    public static MessageParts None { get; } = new() { Quiet = false, Displays = [], Rich = 0, Image = 0, Actions = [], Views = false };

    /// <summary>The levels a message may have.</summary>
    internal IReadOnlyList<string> Levels => Quiet ? RichMessages.Levels : [.. RichMessages.Levels.Where(l => l != "quiet")];

    /// <summary>What is wrong with them, as (name, rule), or <c>null</c>.</summary>
    internal (string Name, string Rule)? Problem
    {
        get
        {
            static bool Among(IReadOnlyList<string> values, IReadOnlyList<string> known) =>
                values.Distinct(StringComparer.Ordinal).Count() == values.Count && values.All(known.Contains);
            return !Among(Displays, RichMessages.Displays) ? ("message_parts.displays", "among " + string.Join(", ", RichMessages.Displays) + ", each once")
                : !Among(Actions, RichMessages.ActionKinds) ? ("message_parts.actions", "among " + string.Join(", ", RichMessages.ActionKinds) + ", each once")
                : Rich is < 0 or > 64 ? ("message_parts.rich", "1 to 64 blocks, or 0 (SPEC.md § 5.9)")
                : Image is not (0 or (>= 65536 and <= RichMessages.ImageLimit)) ? ("message_parts.image", "65536 to 524288 bytes, or 0 (SPEC.md § 5.9)")
                : null;
        }
    }
}

/// <summary>
/// The readers of what an administrator's message holds beyond a text (SPEC.md § 5.9). Each gives back what the text
/// defines, without the rest, or throws a <see cref="FormatException"/> that says why: a part is refused, never dropped
/// in silence (L-5.9-26).
/// </summary>
internal static partial class PartReader
{
    private const int Buttons = 3;
    private const int RunsMost = 64;
    private const int ItemsMost = 32;
    private const int LabelMost = 80;

    [GeneratedRegex(@"^[a-z0-9_-]{1,32}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ChoicePattern();

    /// <summary>The parts of a message, read.</summary>
    public sealed record Parts(string? Display, IReadOnlyList<MessageBlock>? Rich, string? Image, IReadOnlyList<MessageAction>? Actions);

    private static JsonElement? Member(JsonElement of, string name) =>
        of.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null ? value : null;

    private static string? Said(JsonElement of, string name) =>
        Member(of, name) is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;

    private static List<JsonElement> Objects(JsonElement? value, string what, int least, int most)
    {
        if (value is not { ValueKind: JsonValueKind.Array } list || list.GetArrayLength() < least || list.GetArrayLength() > most)
        {
            throw new FormatException(Text.Format($"{what} is a list of {least} to {most}."));
        }

        var found = list.EnumerateArray().ToList();
        return found.TrueForAll(v => v.ValueKind == JsonValueKind.Object) ? found : throw new FormatException(what + " is a list of objects.");
    }

    private static List<TextRun> Runs(JsonElement holder, bool lines = false)
    {
        var runs = new List<TextRun>();
        foreach (var run in Objects(Member(holder, "runs"), "runs", 1, RunsMost))
        {
            if (Said(run, "text") is not { Length: > 0 } text || text.Any(c => char.IsControl(c) && !(lines && c == '\n')))
            {
                throw new FormatException("A run has a text, not empty, without control characters; a line feed is for a paragraph.");
            }

            // Here a null is not an absence: bold is true or false
            var bold = run.TryGetProperty("bold", out var value) ? value.ValueKind : JsonValueKind.False;
            if (bold is not (JsonValueKind.True or JsonValueKind.False))
            {
                throw new FormatException("bold is true or false.");
            }

            runs.Add(new TextRun(text, bold == JsonValueKind.True));
        }

        return runs.TrueForAll(r => string.IsNullOrWhiteSpace(r.Text)) ? throw new FormatException("The runs are blank together.") : runs;
    }

    /// <summary>The blocks of <c>rich</c>, <paramref name="most"/> at most, whose plain text is <paramref name="body"/> (L-5.9-34).</summary>
    public static IReadOnlyList<MessageBlock> Rich(JsonElement value, int most, string body)
    {
        var blocks = new List<MessageBlock>();
        foreach (var block in Objects(value, "rich", 1, most))
        {
            blocks.Add((Said(block, "kind") switch
            {
                "heading" => new TextBlock("heading") { Runs = Runs(block) },
                "paragraph" => new TextBlock("paragraph") { Runs = Runs(block, lines: true) },
                "list" => new TextBlock("list") { Items = [.. Objects(Member(block, "items"), "items", 1, ItemsMost).Select(i => Runs(i))] },
                _ => throw new FormatException("A block is a heading, a paragraph or a list."),
            }).ToBlock());
        }

        return RichMessages.PlainRich(blocks) == body ? blocks : throw new FormatException("The plain text of rich is not body.");
    }

    private static string Label(JsonElement? value) =>
        value is { ValueKind: JsonValueKind.String } said && said.GetString()! is var label
            && !string.IsNullOrWhiteSpace(label) && !label.Any(char.IsControl) && Encoding.UTF8.GetByteCount(label) <= LabelMost
            ? label
            : throw new FormatException(Text.Format($"A label is one line of {LabelMost} bytes at most, not blank."));

    private static MessageButton Titled(JsonElement action, string kind)
    {
        if (Said(action, "platform") is not { } platform || !Vocabulary.IsPlatform(platform)
            || Said(action, "title_id") is not { } titleId || !Profiles.TitleIdOk(platform, titleId))
        {
            throw new FormatException(kind + " needs a platform and a title_id.");
        }

        var button = new MessageButton(kind) { Platform = platform, TitleId = titleId };
        if (kind != "get_title" || Member(action, "app_id") is null)
        {
            return button;
        }

        return Said(action, "app_id") is { } appId && Profiles.AppIdOk(platform, appId)
            ? button with { AppId = appId }
            : throw new FormatException("app_id is an app's id.");
    }

    private static MessageButton OfHomebrew(JsonElement action) =>
        Said(action, "platform") is { } platform && Vocabulary.IsPlatform(platform) && Said(action, "homebrew") is { } homebrew && Vocabulary.IsHomebrewId(homebrew)
            ? new MessageButton("open_homebrew") { Platform = platform, Homebrew = homebrew }
            : throw new FormatException("open_homebrew needs a platform and a homebrew's id.");

    private static MessageButton Asking(JsonElement action)
    {
        var choices = new List<AnswerChoice>();
        foreach (var choice in Objects(Member(action, "choices"), "choices", 2, 4))
        {
            if (Said(choice, "id") is not { } id || !ChoicePattern().IsMatch(id) || choices.Exists(c => c.Id == id))
            {
                throw new FormatException("Each choice has an id of its own: 1 to 32 lower-case letters, digits, _ and -.");
            }

            choices.Add(new AnswerChoice(id, Label(Member(choice, "label"))));
        }

        return new MessageButton("answer") { Choices = choices };
    }

    private static MessageButton Link(JsonElement action)
    {
        var url = Said(action, "url");
        return RichMessages.LinkHost(url) is null
            ? throw new FormatException(Text.Format(
                $"url is an HTTPS address, in ASCII, of {RichMessages.LinkLimit} bytes at most, without a user or a password."))
            : new MessageButton("link") { Url = url, Label = Member(action, "label") is { } label ? Label(label) : null };
    }

    /// <summary>1 to 3 buttons of <paramref name="kinds"/>, an answer once at most (L-5.9-46).</summary>
    public static IReadOnlyList<MessageAction> Actions(JsonElement value, IReadOnlyList<string> kinds)
    {
        var buttons = new List<MessageButton>();
        foreach (var action in Objects(value, "actions", 1, Buttons))
        {
            var kind = Said(action, "kind");
            if (kind is null || !kinds.Contains(kind))
            {
                throw new FormatException("This server takes these buttons: " + string.Join(", ", kinds) + ".");
            }

            buttons.Add(kind switch
            {
                "open_title" or "get_title" => Titled(action, kind),
                "open_homebrew" => OfHomebrew(action),
                "open_screen" => Said(action, "screen") is { } screen && RichMessages.Screens.Contains(screen)
                    ? new MessageButton(kind) { Screen = screen }
                    : throw new FormatException("screen is " + string.Join(", ", RichMessages.Screens) + "."),
                "answer" => Asking(action),
                _ => Link(action),
            });
        }

        return buttons.Count(b => b.Kind == "answer") > 1
            ? throw new FormatException("A message asks for one answer at most.")
            : [.. buttons.Select(b => b.ToAction())];
    }

    /// <summary>What an administrator's message holds beyond its text, of what this server <paramref name="offered"/>.</summary>
    public static Parts Read(JsonElement document, MessageParts offered, string body, string level, bool expires)
    {
        var (display, rich, image, actions) = (Member(document, "display"), Member(document, "rich"), Member(document, "image"), Member(document, "actions"));
        foreach (var (name, value, on) in ((string, JsonElement?, bool)[])
            [
                ("display", display, offered.Displays.Count > 0),
                ("rich", rich, offered.Rich > 0),
                ("image", image, offered.Image > 0),
                ("actions", actions, offered.Actions.Count > 0),
            ])
        {
            if (value is not null && !on)
            {
                throw new FormatException(Text.Format($"This server takes no {name} in a message."));
            }
        }

        var shown = Said(document, "display");
        if (display is not null && (shown is null || !offered.Displays.Contains(shown)))
        {
            throw new FormatException("display is one of " + string.Join(", ", offered.Displays) + ".");
        }

        if (shown is "banner" or "poster" && !expires)
        {
            throw new FormatException("A banner or a poster needs expires."); // L-5.9-33
        }

        if (level == "quiet" && shown is not (null or "list"))
        {
            throw new FormatException("A quiet message stays in the list.");
        }

        var sha256 = image is { ValueKind: JsonValueKind.Object } named ? Said(named, "sha256") : null;
        if (image is not null && (sha256 is null || !Vocabulary.IsLowerSha256(sha256)))
        {
            throw new FormatException("image is {sha256}, that of an image sent before.");
        }

        return new Parts(
            shown,
            rich is { } blocks ? Rich(blocks, offered.Rich, body) : null,
            sha256,
            actions is { } buttons ? Actions(buttons, offered.Actions) : null);
    }

    // An image, read from its structure without decoding a pixel.

    private static readonly uint[] CrcTable = MakeCrcTable();

    private static uint[] MakeCrcTable()
    {
        var table = new uint[256];
        for (uint n = 0; n < 256; n++)
        {
            var c = n;
            for (var k = 0; k < 8; k++)
            {
                c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
            }

            table[n] = c;
        }

        return table;
    }

    /// <summary>The CRC-32 of a PNG's chunk.</summary>
    private static uint Crc32(ReadOnlySpan<byte> data)
    {
        var crc = uint.MaxValue;
        foreach (var b in data)
        {
            crc = CrcTable[(byte)(crc ^ b)] ^ (crc >> 8);
        }

        return ~crc;
    }

    /// <summary>The size of a whole, still PNG: its chunks, their CRC, IEND last.</summary>
    private static (long Width, long Height) PngSize(ReadOnlySpan<byte> data)
    {
        (long, long)? size = null;
        var pixels = false;
        for (var rest = data[8..]; ;)
        {
            if (rest.Length < 12 || BinaryPrimitives.ReadUInt32BigEndian(rest) > rest.Length - 12)
            {
                throw new FormatException("a PNG cut short");
            }

            var length = (int)BinaryPrimitives.ReadUInt32BigEndian(rest);
            var kind = Encoding.Latin1.GetString(rest[4..8]);
            var body = rest.Slice(8, length);
            if (Crc32(rest.Slice(4, 4 + length)) != BinaryPrimitives.ReadUInt32BigEndian(rest[(8 + length)..]))
            {
                throw new FormatException("a PNG chunk whose CRC is wrong");
            }

            if (size is null != (kind == "IHDR"))
            {
                throw new FormatException("a PNG has one IHDR, its first chunk");
            }

            switch (kind)
            {
                case "IHDR" when length != 13:
                    throw new FormatException("an IHDR is 13 bytes");
                case "IHDR":
                    size = (BinaryPrimitives.ReadUInt32BigEndian(body), BinaryPrimitives.ReadUInt32BigEndian(body[4..]));
                    break;
                case "acTL":
                    throw new FormatException("an animated PNG");
                case "IDAT":
                    pixels = true;
                    break;
                case "IEND":
                    return pixels ? size!.Value : throw new FormatException("a PNG without pixels");
            }

            rest = rest[(12 + length)..];
        }
    }

    /// <summary>The size of a JPEG, from its frame header; its scan and its end marker must be there.</summary>
    private static (long Width, long Height) JpegSize(ReadOnlySpan<byte> data)
    {
        (long, long)? size = null;
        for (var at = 2; ;)
        {
            if (at >= data.Length || data[at] != 0xFF)
            {
                throw new FormatException("a JPEG cut short, or not one");
            }

            while (at + 1 < data.Length && data[at + 1] == 0xFF)
            {
                at++; // a fill byte
            }

            var length = at + 4 <= data.Length ? BinaryPrimitives.ReadUInt16BigEndian(data[(at + 2)..]) : 0;
            if (length < 2 || at + 2 + length > data.Length)
            {
                throw new FormatException("a JPEG cut short");
            }

            var marker = data[at + 1];
            if (marker is >= 0xC0 and <= 0xCF and not (0xC4 or 0xC8 or 0xCC))
            {
                if (length < 8 || size is not null)
                {
                    throw new FormatException("a JPEG has one frame header");
                }

                size = (BinaryPrimitives.ReadUInt16BigEndian(data[(at + 7)..]), BinaryPrimitives.ReadUInt16BigEndian(data[(at + 5)..]));
            }

            at += 2 + length;
            if (marker == 0xDA)
            {
                // The scan: what follows is pixels, up to the end marker
                return size is { } found && data[at..].IndexOf((ReadOnlySpan<byte>)[0xFF, 0xD9]) >= 0 ? found : throw new FormatException("a JPEG cut short");
            }
        }
    }

    /// <summary>An image a message may hold (L-5.9-36): a whole PNG or JPEG, not animated, 64x64 to 1280x720 pixels.</summary>
    public static StoredImage Image(ReadOnlySpan<byte> data)
    {
        string type;
        (long Width, long Height) size;
        if (data.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))
        {
            (type, size) = ("image/png", PngSize(data));
        }
        else if (data.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]))
        {
            (type, size) = ("image/jpeg", JpegSize(data));
        }
        else
        {
            throw new FormatException("neither a PNG nor a JPEG");
        }

        return RichMessages.ImageSidesOk(size.Width, size.Height)
            ? new StoredImage(Digests.Sha256Hex(data), type, size.Width, size.Height, data.Length)
            : throw new FormatException(Text.Format($"{size.Width}x{size.Height}: a message's image is 64x64 to 1280x720 pixels"));
    }
}
