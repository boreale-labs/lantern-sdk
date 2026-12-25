// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>What a document says of a game in a week: the minutes, and whether the week is covered whole.</summary>
/// <param name="Minutes">The minutes played, 0 for a week that is covered and not listed.</param>
/// <param name="Whole">Whether the document covers the whole week, and not a part of it.</param>
public readonly record struct Played(long Minutes, bool Whole);

/// <summary>
/// Telemetry (SPEC.md § 5.10) without input or output: what a console tells a server about itself, once its user agreed
/// to it. Test vectors: <c>vectors/telemetry.json</c>.
/// </summary>
/// <remarks>
/// For an app, before it sends anything: <see cref="PlanOf"/> says what to ask its user and what may leave, from what the
/// server announces and from the <see cref="TelemetryAgreement"/> the app keeps; <see cref="TelemetryPlan.Document"/> makes
/// what is sent, of what was agreed to and of nothing else. For whoever reads a document, <see cref="MinutesPlayed"/> tells
/// what is not known from 0, and <see cref="Read"/> checks one as a server must.
/// </remarks>
public static partial class TelemetryRules
{
    /// <summary>The weeks a document covers at most.</summary>
    public const int Weeks = 12;

    /// <summary>The minutes of a week.</summary>
    public const int WeekMinutes = 7 * 24 * 60;

    private const int WordsAtMost = 32;
    private const int ModulesAtMost = 64;
    private const string Form = "not of the form of SPEC.md § 5.10";

    /// <summary>The sections this library knows, in the specification's order: a client neither sends nor agrees to another (L-5.10-4).</summary>
    public static IReadOnlyList<string> Sections { get; } = ["system", "apps", "homebrew", "play", "transfers"];

    /// <summary>The uses this library knows, in the specification's order.</summary>
    public static IReadOnlyList<string> Uses { get; } = ["view", "statistics", "messages", "rankings", "downloads", "history"];

    /// <summary>The uses of which one at least is needed: <c>downloads</c> and <c>history</c> only add to them.</summary>
    public static IReadOnlyList<string> MainUses { get; } = ["view", "statistics", "messages", "rankings"];

    /// <summary>
    /// All that the use <c>rankings</c> reads of a document: accepted alone, nothing else leaves nor is kept (L-5.10-44,
    /// L-5.10-45).
    /// </summary>
    public static IReadOnlyList<string> RankedSections { get; } = ["apps", "play"];

    /// <summary>The <c>kind</c> of a section that is a ranking (SPEC.md § 6.5), in the specification's order.</summary>
    public static IReadOnlyList<string> Rankings { get; } = ["most-played", "rising", "most-installed", "most-downloaded"];

    /// <summary>A document's <c>consent</c>: 16 to 64 letters, digits, <c>_</c> and <c>-</c>.</summary>
    [GeneratedRegex(@"^[A-Za-z0-9_-]{16,64}\z", RegexOptions.CultureInvariant)]
    public static partial Regex ConsentPattern();

    /// <summary>A console's id: 22 to 64 letters, digits, <c>_</c> and <c>-</c>.</summary>
    [GeneratedRegex(@"^[A-Za-z0-9_-]{22,64}\z", RegexOptions.CultureInvariant)]
    public static partial Regex ConsoleIdPattern();

    [GeneratedRegex(@"^[a-z0-9][a-z0-9-]{0,31}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ProfileToken();

    [GeneratedRegex(@"^([0-9]{4})-W([0-9]{2})\z", RegexOptions.CultureInvariant)]
    private static partial Regex IsoWeekPattern();

    /// <summary>
    /// Draws a console's id (L-5.10-19), of 128 random bits. Draw one for each server and each account of it, never from the
    /// hardware nor from the account, and keep it; the apps of one author may share it on one console.
    /// </summary>
    /// <param name="entropy">Fills the random bytes: the system's by default.</param>
    public static string NewConsoleId(Action<Span<byte>>? entropy = null) => Draw(entropy);

    internal static string Draw(Action<Span<byte>>? entropy)
    {
        Span<byte> random = stackalloc byte[16];
        (entropy ?? RandomNumberGenerator.Fill)(random);
        return Signatures.ToBase64Url(random);
    }

    // Weeks.

    /// <summary>The ISO 8601 week of a day, <c>2026-W52</c>: give the day in the console's own time zone.</summary>
    public static string WeekOf(DateOnly day)
    {
        var at = day.ToDateTime(TimeOnly.MinValue);
        return string.Create(CultureInfo.InvariantCulture, $"{ISOWeek.GetYear(at):D4}-W{ISOWeek.GetWeekOfYear(at):D2}");
    }

    /// <summary>The Monday of a week such as <c>2026-W52</c>; <c>null</c> when there is no such week.</summary>
    public static DateOnly? WeekStart(string week)
    {
        ArgumentNullException.ThrowIfNull(week);
        var m = IsoWeekPattern().Match(week);
        if (!m.Success)
        {
            return null;
        }

        var year = int.Parse(m.Groups[1].ValueSpan, CultureInfo.InvariantCulture);
        var number = int.Parse(m.Groups[2].ValueSpan, CultureInfo.InvariantCulture);
        return year < 1 || number < 1 || number > ISOWeek.GetWeeksInYear(year)
            ? null
            : DateOnly.FromDateTime(ISOWeek.ToDateTime(year, number, DayOfWeek.Monday));
    }

    /// <summary>
    /// What a document says of a game in a week; <c>null</c> when it is not known, which is never to be shown nor counted as
    /// 0 (L-5.10-17): the document has no <c>play</c>, or does not cover the week.
    /// </summary>
    public static Played? MinutesPlayed(Telemetry? document, string titleId, string week) => PlayedIn(document?.Play, titleId, week);

    /// <summary><see cref="MinutesPlayed"/> of a section <c>play</c>.</summary>
    internal static Played? PlayedIn(TelemetryPlay? play, string titleId, string week)
    {
        if (play is null || !Covers(play.FirstWeek, play.LastWeek, week))
        {
            return null;
        }

        var minutes = play.Titles.FirstOrDefault(t => t.TitleId == titleId)?.Weeks.GetValueOrDefault(week) ?? 0;
        return new Played(minutes, !(play.Partial ?? []).Contains(week));
    }

    /// <summary>Whether <paramref name="week"/> is one of <paramref name="first"/> to <paramref name="last"/>, all of them weeks that exist.</summary>
    private static bool Covers(string first, string last, string week) =>
        WeekStart(first) is { } from && WeekStart(last) is { } to && WeekStart(week) is { } day && day >= from && day <= to;

    /// <summary>
    /// Which of <see cref="Rankings"/> a section is, for an app that shows it under its own words, its first app being the
    /// first of the list; <c>null</c> for any other, a kind of a later version included: a shelf like another, with its title
    /// (L-6.5-2). Keep the order of its <c>apps</c> in both cases (L-6.5-1).
    /// </summary>
    public static string? RankingOf(Section section)
    {
        ArgumentNullException.ThrowIfNull(section);
        return section.Kind is { } kind && Rankings.Contains(kind) ? kind : null;
    }

    /// <summary>The sections that these uses read: two of them for <c>rankings</c> without view, statistics nor messages.</summary>
    internal static IReadOnlyList<string> Needed(IEnumerable<string> uses) =>
        uses.Intersect(MainUses).ToList() is ["rankings"] ? RankedSections : Sections;

    // What to ask, and what may leave.

    /// <summary>
    /// What an app asks its user, and what it may send (L-5.10-4, L-5.10-6, L-5.10-10), from the handshake a client read:
    /// nothing where the family is at 0.
    /// </summary>
    /// <param name="hello">The server's handshake.</param>
    /// <param name="agreed">The agreement the app kept, <c>null</c> before the first.</param>
    public static TelemetryPlan PlanOf(Handshake hello, TelemetryAgreement? agreed = null)
    {
        ArgumentNullException.ThrowIfNull(hello);
        return hello.Features.GetValueOrDefault("telemetry") == Documents.Schema
            ? Plan(hello.Telemetry, hello.Limits?.TelemetryHistoryDays, agreed, hello.Limits?.RankingsAccounts)
            : Plan(null, null, agreed);
    }

    /// <summary>
    /// <see cref="PlanOf"/> from the handshake's <c>telemetry</c> (<c>null</c> without) and its
    /// <c>limits.telemetry_history_days</c>: <c>null</c>, absent, is no limit (L-5.10-35). Of its
    /// <c>limits.rankings_accounts</c> too: <c>null</c>, absent, is read as 1, never as a safer number (L-5.10-47).
    /// </summary>
    /// <remarks>
    /// Rankings of fewer accounts than the user was told are asked again, alone, and left out of what is sent until they answer
    /// (L-5.10-50).
    /// </remarks>
    public static TelemetryPlan Plan(HandshakeTelemetry? telemetry, long? historyDays, TelemetryAgreement? agreed = null, long? rankingsAccounts = null)
    {
        var accounts = rankingsAccounts ?? 1;
        agreed ??= new TelemetryAgreement();
        var wanted = Common(Sections, telemetry?.Sections ?? []);
        var offered = Common(Uses, telemetry?.Uses ?? []);
        var (told, accepted) = (agreed.Told, agreed.Accepted);
        var refused = wanted.Where(s => told.Sections.Contains(s) && !accepted.Sections.Contains(s)).ToList();
        if (!offered.Intersect(MainUses).Any())
        {
            return new TelemetryPlan(agreed) { Refused = refused };
        }

        // A history kept for longer is asked again, unless that much was already refused
        var longer = accepted.Has("history") && Longer(historyDays, accepted.HistoryDays) && Longer(historyDays, told.HistoryDays);
        // So are rankings of fewer accounts, which do not leave meanwhile
        var fewer = accepted.Has("rankings") && (accepted.RankingsAccounts is null || accounts < accepted.RankingsAccounts);
        var lower = fewer && (told.RankingsAccounts is null || accounts < told.RankingsAccounts);
        var sections = wanted.Where(s => !told.Sections.Contains(s)).ToList();
        var uses = offered.Where(u => !told.Has(u) || (u == "history" && longer) || (u == "rankings" && lower)).ToList();
        var sent = offered.Where(u => accepted.Has(u) && !(u == "rankings" && fewer)).ToList();
        var send = new TelemetryChoice
        {
            Sections = Common(Common(wanted, accepted.Sections), Needed(sent)),
            Uses = sent,
            HistoryDays = sent.Contains("history") ? accepted.HistoryDays : 0,
            RankingsAccounts = sent.Contains("rankings") ? accepted.RankingsAccounts : null,
        };
        return new TelemetryPlan(agreed)
        {
            Refused = refused,
            Ask = sections.Count == 0 && uses.Count == 0
                ? null
                : new TelemetryChoice
                {
                    Sections = sections,
                    Uses = uses,
                    HistoryDays = uses.Contains("history") ? historyDays : 0,
                    RankingsAccounts = uses.Contains("rankings") ? accounts : null,
                },
            Send = agreed.Consent is null || !sent.Intersect(MainUses).Any() ? null : send,
        };
    }

    /// <summary>Whether a history of <paramref name="a"/> days is longer than one of <paramref name="b"/>, <c>null</c> being no limit.</summary>
    internal static bool Longer(long? a, long? b) => b is not null && (a is null || a > b);

    /// <summary>What <paramref name="some"/> holds of <paramref name="every"/>, in its order.</summary>
    internal static List<string> Common(IEnumerable<string> every, IEnumerable<string> some)
    {
        var held = some.ToHashSet(StringComparer.Ordinal);
        return [.. every.Where(held.Contains)];
    }

    // A document, checked.

    /// <summary>
    /// What a telemetry document says, checked as a server must (L-5.10-20) and without what SPEC.md § 5.10 does not define
    /// (L-5.10-21), its <c>schema</c> with them.
    /// </summary>
    /// <param name="document">The document, as <see cref="LanternJson.Load"/> gives it.</param>
    /// <exception cref="DocumentException">It is no such document: the message names a field, and never what it holds.</exception>
    public static JsonObject Read(JsonElement document)
    {
        const string Where = "telemetry";
        var given = Members(document, Where, new("consent", ConsentPattern()), new("uses", IsList), new("app", IsObject), new("refused", IsList, false));
        var uses = Words(given["uses"], Where + ".uses");
        if (!uses.Intersect(MainUses).Any())
        {
            throw new DocumentException(Where + ".uses", "one of view, statistics, messages and rankings at least");
        }

        var refused = given.TryGetValue("refused", out var list) ? Words(list, Where + ".refused") : [];
        var kept = new JsonObject { ["consent"] = given["consent"].GetString(), ["uses"] = Listed(uses) };
        if (uses.Contains("rankings"))
        {
            // L-5.10-48
            if (!document.TryGetProperty("rankings_accounts", out var accounts) || !IsPositive(accounts))
            {
                throw new DocumentException(Where + ".rankings_accounts", "rankings needs the number of accounts its user was told");
            }

            kept["rankings_accounts"] = Count(accounts);
        }

        if (uses.Contains("history"))
        {
            if (!document.TryGetProperty("history_days", out var days) || (days.ValueKind != JsonValueKind.Null && Count(days) is null or 0))
            {
                throw new DocumentException(Where + ".history_days", "history needs the days its user was told, or null without a limit");
            }

            kept["history_days"] = days.ValueKind == JsonValueKind.Null ? null : Count(days);
        }

        kept["refused"] = Listed(refused);
        kept["app"] = Kept(Members(given["app"], Where + ".app", new("name", IsName), new("version", IsName)));
        foreach (var section in Sections)
        {
            if (!document.TryGetProperty(section, out var value))
            {
                continue;
            }

            var where = Where + "." + section;
            if (refused.Contains(section))
            {
                throw new DocumentException(where, "both sent and refused");
            }

            kept[section] = section switch
            {
                "system" => ReadSystem(value, where),
                "apps" => ReadApps(value, where),
                "homebrew" => ReadHomebrew(value, where),
                "play" => ReadPlay(value, where),
                _ => ReadTransfers(value, where),
            };
        }

        return kept;
    }

    private static JsonObject ReadSystem(JsonElement value, string where)
    {
        var given = Members(value, where, new("model", ProfileToken(), false), new("version", IsVersion, false), new("custom", IsObject, false), new("modules", IsList, false));
        var kept = Kept(given, "custom", "modules");
        if (given.TryGetValue("custom", out var custom))
        {
            kept["custom"] = Kept(Members(custom, where + ".custom", new("name", ProfileToken()), new("version", IsVersion, false)));
        }

        if (given.TryGetValue("modules", out var modules))
        {
            if (modules.GetArrayLength() > ModulesAtMost)
            {
                throw new DocumentException(where + ".modules", Text.Format($"above {ModulesAtMost} items"));
            }

            kept["modules"] = Each(modules, where + ".modules", (item, at) =>
                Kept(Members(item, at, new("name", IsName), new("id", IsHomebrew, false), new("version", IsVersion, false))));
        }

        return kept;
    }

    private static JsonArray ReadApps(JsonElement value, string where) =>
        Once("app_id", where, Each(value, where, (item, at) => Kept(Members(
            item,
            at,
            new("title_id", Vocabulary.CoreIdPattern()),
            new("app_id", Vocabulary.CoreIdPattern()),
            new("type", Vocabulary.WordPattern()),
            new("version_code", IsCount),
            new("version_name", IsVersion, false)))));

    private static JsonArray ReadHomebrew(JsonElement value, string where) => Each(value, where, (item, at) =>
    {
        var given = Members(
            item, at, new("id", IsHomebrew, false), new("name", IsName, false), new("version", IsVersion, false), new("build", IsCount, false), new("source", IsSource, false));
        return given.ContainsKey("id") || given.ContainsKey("name")
            ? Kept(given)
            : throw new DocumentException(at, "a homebrew has its id or, without one, its name");
    });

    private static JsonObject ReadPlay(JsonElement value, string where)
    {
        var given = Members(value, where, new("first_week", IsWeek), new("last_week", IsWeek), new("titles", IsList), new("partial", IsList, false));
        string first = given["first_week"].GetString()!, last = given["last_week"].GetString()!;
        if (WeekStart(last)!.Value.DayNumber - WeekStart(first)!.Value.DayNumber is < 0 or >= 7 * Weeks)
        {
            throw new DocumentException(where, Text.Format($"covers 1 to {Weeks} weeks, first_week to last_week"));
        }

        var kept = Kept(given, "titles", "partial");
        if (given.TryGetValue("partial", out var list))
        {
            var partial = new List<string>();
            foreach (var item in list.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String || !Covers(first, last, item.GetString()!) || partial.Contains(item.GetString()!))
                {
                    throw new DocumentException(where + ".partial", "weeks that play covers, each once");
                }

                partial.Add(item.GetString()!);
            }

            kept["partial"] = Listed(partial);
        }

        kept["titles"] = Once("title_id", where + ".titles", Each(given["titles"], where + ".titles", (item, at) =>
        {
            var title = Members(item, at, new("title_id", Vocabulary.CoreIdPattern()), new("weeks", IsObject));
            var weeks = new JsonObject();
            foreach (var week in title["weeks"].EnumerateObject())
            {
                weeks[week.Name] = Covers(first, last, week.Name) && Count(week.Value) is { } minutes and <= WeekMinutes
                    ? minutes
                    : throw new DocumentException(at + ".weeks", Text.Format($"minutes, {WeekMinutes} at most, by week that play covers"));
            }

            return new JsonObject { ["title_id"] = title["title_id"].GetString(), ["weeks"] = weeks };
        }));
        return kept;
    }

    // A cause this library does not know is left out, with a group of a link or a storage it does not know, and the rest is
    // taken (L-5.10-63).
    private static JsonObject ReadTransfers(JsonElement value, string where)
    {
        var given = Members(value, where, new("first_week", IsWeek), new("last_week", IsWeek), new("groups", IsList));
        if (WeekStart(given["last_week"].GetString()!)!.Value.DayNumber - WeekStart(given["first_week"].GetString()!)!.Value.DayNumber is < 0 or >= 7 * Transfers.Weeks)
        {
            throw new DocumentException(where, Text.Format($"covers 1 to {Transfers.Weeks} weeks, first_week to last_week"));
        }

        var groups = new JsonArray();
        var seen = new HashSet<(string?, string?)>();
        var count = 0;
        foreach (var item in given["groups"].EnumerateArray())
        {
            var at = Text.Format($"{where}.groups[{count++}]");
            var group = Members(
                item,
                at,
                new("link", Vocabulary.WordPattern(), false),
                new("bars", v => Count(v) <= 3, false),
                new("storage", Vocabulary.WordPattern(), false),
                new("downloads", IsPositive),
                new("rate", IsPositive),
                new("slowed_by", IsObject));
            string? link = Said(group, "link"), storage = Said(group, "storage");
            if ((link is not null && !Transfers.Links.Contains(link)) || (storage is not null && !Transfers.Storages.Contains(storage)))
            {
                continue;
            }

            if (group.ContainsKey("bars") && link != "wifi")
            {
                throw new DocumentException(at, "bars goes with the link wifi alone");
            }

            var slowed = new JsonObject();
            var most = (Int128)Count(group["downloads"])!.Value;
            foreach (var cause in group["slowed_by"].EnumerateObject())
            {
                if (!Vocabulary.WordPattern().IsMatch(cause.Name) || !IsPositive(cause.Value))
                {
                    throw new DocumentException(at + ".slowed_by", "a number of downloads, 1 or more, by cause");
                }

                if (Transfers.Causes.Contains(cause.Name))
                {
                    most -= Count(cause.Value)!.Value;
                    slowed[cause.Name] = Count(cause.Value);
                }
            }

            if (most < 0)
            {
                throw new DocumentException(at + ".slowed_by", "more downloads than the group has");
            }

            if (!seen.Add((link, storage)))
            {
                throw new DocumentException(where + ".groups", "one link and storage twice");
            }

            var kept = Kept(group, "slowed_by");
            kept["slowed_by"] = slowed;
            groups.Add((JsonNode)kept);
        }

        var read = Kept(given, "groups");
        read["groups"] = groups;
        return read;
    }

    private static string? Said(Dictionary<string, JsonElement> fields, string key) => fields.TryGetValue(key, out var value) ? value.GetString() : null;

    // The fields.

    /// <summary>A field the specification defines, and what its value must be.</summary>
    internal readonly record struct Member(string Key, Func<JsonElement, bool> Good, bool Required = true)
    {
        public Member(string key, Regex form, bool required = true)
            : this(key, v => v.ValueKind == JsonValueKind.String && form.IsMatch(v.GetString()!), required)
        {
        }
    }

    /// <summary>The fields of an object that the specification defines, checked; the others are dropped (L-5.10-21).</summary>
    internal static Dictionary<string, JsonElement> Members(JsonElement value, string where, params ReadOnlySpan<Member> defined)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            throw new DocumentException(where, "not an object");
        }

        var found = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var member in defined)
        {
            if (value.TryGetProperty(member.Key, out var got))
            {
                found[member.Key] = member.Good(got) ? got : throw new DocumentException(where + "." + member.Key, Form);
            }
            else if (member.Required)
            {
                throw new DocumentException(where, "no " + member.Key);
            }
        }

        return found;
    }

    /// <summary>Checked fields as JSON, but <paramref name="nested"/>: one text for each number, so -0 is 0.</summary>
    private static JsonObject Kept(Dictionary<string, JsonElement> fields, params string[] nested)
    {
        var kept = new JsonObject();
        foreach (var (key, value) in fields.Where(f => !nested.Contains(f.Key)))
        {
            kept[key] = Count(value) is { } number ? number : value.GetString();
        }

        return kept;
    }

    private static JsonArray Each(JsonElement value, string where, Func<JsonElement, string, JsonObject> read)
    {
        if (!IsList(value))
        {
            throw new DocumentException(where, "not a list");
        }

        var items = new JsonArray();
        foreach (var item in value.EnumerateArray())
        {
            items.Add((JsonNode)read(item, Text.Format($"{where}[{items.Count}]")));
        }

        return items;
    }

    /// <summary>The list, whose items each hold another <paramref name="key"/>.</summary>
    private static JsonArray Once(string key, string where, JsonArray items)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        return items.All(i => seen.Add((string)i![key]!)) ? items : throw new DocumentException(where, "one " + key + " twice");
    }

    /// <summary>A list of lower-case words, each once.</summary>
    internal static List<string> Words(JsonElement value, string where)
    {
        if (value.GetArrayLength() > WordsAtMost)
        {
            throw new DocumentException(where, Text.Format($"not a list of {WordsAtMost} at most"));
        }

        var words = new List<string>();
        foreach (var item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || !Vocabulary.WordPattern().IsMatch(item.GetString()!) || words.Contains(item.GetString()!))
            {
                throw new DocumentException(where, "not lower-case words, each once");
            }

            words.Add(item.GetString()!);
        }

        return words;
    }

    internal static JsonArray Listed(IEnumerable<string> words) => [.. words.Select(w => (JsonNode?)w)];

    /// <summary>A count: an integer written as one (1.0 and 1e2 are none), 0 or more; <c>null</c> for anything else.</summary>
    internal static long? Count(JsonElement value) =>
        value.ValueKind == JsonValueKind.Number
        && long.TryParse(value.GetRawText(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n)
        && n is >= 0 and <= Limits.MaxIJsonInteger
            ? n
            : null;

    internal static bool IsCount(JsonElement value) => Count(value) is not null;

    internal static bool IsPositive(JsonElement value) => Count(value) > 0;

    internal static bool IsList(JsonElement value) => value.ValueKind == JsonValueKind.Array;

    internal static bool IsObject(JsonElement value) => value.ValueKind == JsonValueKind.Object;

    private static bool IsText(JsonElement value, int limit) =>
        value.ValueKind == JsonValueKind.String && value.GetString() is { } text
        && Encoding.UTF8.GetByteCount(text) <= limit && !string.IsNullOrWhiteSpace(text) && !text.Any(char.IsControl);

    private static bool IsVersion(JsonElement value) => IsText(value, 64);

    private static bool IsName(JsonElement value) => IsText(value, 512);

    private static bool IsHomebrew(JsonElement value) => value.ValueKind == JsonValueKind.String && Vocabulary.IsHomebrewId(value.GetString()!);

    private static bool IsWeek(JsonElement value) => value.ValueKind == JsonValueKind.String && WeekStart(value.GetString()!) is not null;

    private static bool IsSource(JsonElement value) => value.ValueKind == JsonValueKind.String && value.GetString() is "server" or "manual";
}
