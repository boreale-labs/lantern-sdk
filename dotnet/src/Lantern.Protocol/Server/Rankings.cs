// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>A game of the server's library.</summary>
/// <param name="Platform">Its platform.</param>
/// <param name="TitleId">Its title's id.</param>
public readonly record struct RankedGame(string Platform, string TitleId);

/// <summary>What a console sent, for the rankings.</summary>
/// <param name="Account">Its account.</param>
/// <param name="Platform">Its platform.</param>
/// <param name="Console">Its id.</param>
/// <param name="DeviceId">The device that sent it.</param>
/// <param name="Uses">The uses in effect.</param>
/// <param name="Told">The number of accounts its user was told.</param>
internal sealed record RankedConsole(string Account, string Platform, string Console, string DeviceId, IReadOnlyList<string> Uses, long? Told)
{
    /// <summary>The section <c>play</c> of its document; <c>null</c> when it is not known.</summary>
    public TelemetryPlay? Play { get; init; }

    /// <summary>The section <c>apps</c>; empty when it is not known.</summary>
    public IReadOnlyList<TelemetryApp> Apps { get; init; } = [];
}

/// <summary>A game that a device of an account downloaded on a day (in UTC), from its activity (SPEC.md § 5.8).</summary>
internal sealed record RankedDownload(string Account, string DeviceId, DateOnly Day, RankedGame Game);

/// <summary>
/// The rankings of a server's games (SPEC.md § 5.10, § 6.5): what its accounts play, have and download the most, counted from
/// those who agreed to it, once a week (<see cref="LanternServer.RankingsAsync"/>).
/// </summary>
/// <remarks>
/// Accounts are counted, never their minutes nor their consoles (L-5.10-51), and what is kept is the order alone: neither who,
/// nor how many, nor how much (L-5.10-53).
/// </remarks>
public sealed record Rankings
{
    /// <summary>The apps of a ranking, as a caller gets it: with fewer, it is not given.</summary>
    internal const int FewestApps = 3;

    /// <summary>The apps of a ranking at most.</summary>
    internal const int MostApps = 20;

    /// <summary>The weeks of a period, all of them over.</summary>
    private const int PeriodWeeks = 4;

    /// <summary>The minutes over the period from which an account counts for a game.</summary>
    private const int PlayedMinutes = 30;

    /// <summary>What a server's rankings are called until it says otherwise (<see cref="ServerOptions.RankingTitles"/>).</summary>
    internal static readonly IReadOnlyDictionary<string, ServerText> Titles = new Dictionary<string, ServerText>
    {
        ["most-played"] = "Most played",
        ["rising"] = "Rising",
        ["most-installed"] = "Most installed",
        ["most-downloaded"] = "Most downloaded",
    };

    /// <summary>The day they were counted, in UTC (<c>2026-12-21</c>).</summary>
    public required string Calculated { get; init; }

    /// <summary>The first week counted, <c>2026-W48</c>.</summary>
    public required string FirstWeek { get; init; }

    /// <summary>The last week counted.</summary>
    public required string LastWeek { get; init; }

    /// <summary>How many accounts each game had at least.</summary>
    public required long Accounts { get; init; }

    /// <summary>The games in order, by kind (<see cref="TelemetryRules.Rankings"/>).</summary>
    public required IReadOnlyDictionary<string, IReadOnlyList<RankedGame>> Kinds { get; init; }

    /// <summary>The rankings as JSON, as every library of Lantern keeps them.</summary>
    internal JsonObject ToJson() => new()
    {
        ["calculated"] = Calculated,
        ["period"] = new JsonArray(FirstWeek, LastWeek),
        ["accounts"] = Accounts,
        ["kinds"] = new JsonObject(Kinds.Select(k =>
            KeyValuePair.Create(k.Key, (JsonNode?)new JsonArray([.. k.Value.Select(g => new JsonArray(g.Platform, g.TitleId))])))),
    };

    /// <summary>What a store kept of <see cref="ToJson"/>; <c>null</c> for anything else, which is counted again.</summary>
    internal static Rankings? Parse(string? kept)
    {
        if (kept is null)
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(kept);
            var data = document.RootElement;
            var period = data.GetProperty("period");
            return period.GetArrayLength() != 2
                ? null
                : new Rankings
                {
                    Calculated = data.GetProperty("calculated").GetString()!,
                    FirstWeek = period[0].GetString()!,
                    LastWeek = period[1].GetString()!,
                    Accounts = data.GetProperty("accounts").GetInt64(),
                    Kinds = data.GetProperty("kinds").EnumerateObject().ToDictionary(
                        k => k.Name,
                        k => (IReadOnlyList<RankedGame>)[.. k.Value.EnumerateArray().Select(g => new RankedGame(g[0].GetString()!, g[1].GetString()!))],
                        StringComparer.Ordinal),
                };
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or KeyNotFoundException or FormatException or IndexOutOfRangeException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>
    /// The weeks of the period of what is counted on <paramref name="day"/>, all over by then; with <paramref name="back"/>, of the
    /// one so many periods before.
    /// </summary>
    internal static List<string> PeriodOf(DateOnly day, int back = 0)
    {
        var monday = day.AddDays(-(((int)day.DayOfWeek + 6) % 7));
        return [.. Enumerable.Range(0, PeriodWeeks).Select(n => TelemetryRules.WeekOf(monday.AddDays(-7 * (((back + 1) * PeriodWeeks) - n))))];
    }

    /// <summary>The rankings counted on <paramref name="day"/>, of the games that <paramref name="accounts"/> accounts or more count for (L-5.10-52).</summary>
    /// <param name="shared">
    /// What the consoles sent: only what has the use <c>rankings</c> in effect is read, from a user who was told
    /// <paramref name="accounts"/> or fewer (L-5.10-49).
    /// </param>
    /// <param name="accounts">How many accounts a game needs.</param>
    /// <param name="day">The day of the count, in UTC.</param>
    /// <param name="names">The library's games, the only ones ranked: those that are equal come in the order of their names.</param>
    /// <param name="downloads">
    /// They count for the devices with the use <c>downloads</c> too; <c>null</c> says that the activity does not go back to the first
    /// day of the period, and there is then no <c>most-downloaded</c>.
    /// </param>
    internal static Rankings Count(
        IEnumerable<RankedConsole> shared, long accounts, DateOnly day, IReadOnlyDictionary<RankedGame, string> names, IEnumerable<RankedDownload>? downloads)
    {
        var agreed = shared.Where(s => s.Uses.Contains("rankings") && s.Told <= accounts).ToList();
        List<string> now = PeriodOf(day), before = PeriodOf(day, 1);

        // Those with enough accounts, by what each is worth, of which only what is above 0
        IReadOnlyList<RankedGame> Ordered(Dictionary<RankedGame, HashSet<string>> counted, Func<RankedGame, int> worth) =>
        [
            .. counted.Where(c => names.ContainsKey(c.Key) && c.Value.Count >= accounts && worth(c.Key) > 0)
                .Select(c => c.Key)
                .OrderByDescending(worth)
                .ThenBy(g => HomebrewRules.CaselessKey(names[g]), StringComparer.Ordinal)
                .ThenBy(g => g.Platform, StringComparer.Ordinal)
                .ThenBy(g => g.TitleId, StringComparer.Ordinal),
        ];

        // Whoever's document does not say all of both periods would rise, or fall, for that alone. Of two apps of one console,
        // one that covers all of it is enough.
        var whole = agreed.Where(s => s.Play is { } play && now.Concat(before).All(w => TelemetryRules.PlayedIn(play, string.Empty, w) is { Whole: true }))
            .Select(ConsoleOf)
            .ToHashSet();
        var minutes = Minutes(agreed);
        var played = Players(minutes, now);
        var sure = minutes.Where(m => whole.Contains(m.Key.Console)).ToDictionary();
        Dictionary<RankedGame, HashSet<string>> current = Players(sure, now), past = Players(sure, before);
        var installed = Gathered(agreed.SelectMany(s => s.Apps.Where(a => a.Type == "base").Select(a => (new RankedGame(s.Platform, a.TitleId), s.Account))));
        var kinds = new Dictionary<string, IReadOnlyList<RankedGame>>(StringComparer.Ordinal)
        {
            ["most-played"] = Ordered(played, g => played[g].Count),
            ["rising"] = Ordered(current, g => current[g].Count - (past.GetValueOrDefault(g)?.Count ?? 0)),
            ["most-installed"] = Ordered(installed, g => installed[g].Count),
        };
        if (downloads is not null)
        {
            var devices = agreed.Where(s => s.Uses.Contains("downloads")).Select(s => (s.Account, s.DeviceId)).ToHashSet();
            var got = Gathered(downloads.Where(d => devices.Contains((d.Account, d.DeviceId)) && now.Contains(TelemetryRules.WeekOf(d.Day))).Select(d => (d.Game, d.Account)));
            kinds["most-downloaded"] = Ordered(got, g => got[g].Count);
        }

        return new Rankings { Calculated = TelemetryRecords.DayOf(day), FirstWeek = now[0], LastWeek = now[^1], Accounts = accounts, Kinds = kinds };
    }

    private static (string Account, string Platform, string Console) ConsoleOf(RankedConsole s) => (s.Account, s.Platform, s.Console);

    /// <summary>The minutes that the consoles sent, by game and week: of two apps of one console, which tell the same ones, the greater.</summary>
    private static Dictionary<((string Account, string Platform, string Console) Console, string TitleId, string Week), long> Minutes(List<RankedConsole> shared)
    {
        var minutes = new Dictionary<((string, string, string), string, string), long>();
        foreach (var s in shared)
        {
            foreach (var title in s.Play?.Titles ?? [])
            {
                foreach (var (week, n) in title.Weeks)
                {
                    var key = (ConsoleOf(s), title.TitleId, week);
                    minutes[key] = Math.Max(minutes.GetValueOrDefault(key), n);
                }
            }
        }

        return minutes;
    }

    /// <summary>By game, the accounts that played it long enough in these weeks, all their consoles added up.</summary>
    private static Dictionary<RankedGame, HashSet<string>> Players(
        Dictionary<((string Account, string Platform, string Console) Console, string TitleId, string Week), long> minutes, List<string> weeks) =>
        Gathered(minutes.Where(m => weeks.Contains(m.Key.Week))
            .GroupBy(m => (Game: new RankedGame(m.Key.Console.Platform, m.Key.TitleId), m.Key.Console.Account), m => m.Value)
            .Where(sum => sum.Sum() >= PlayedMinutes)
            .Select(sum => (sum.Key.Game, sum.Key.Account)));

    /// <summary>The accounts of each game, each once (L-5.10-51).</summary>
    private static Dictionary<RankedGame, HashSet<string>> Gathered(IEnumerable<(RankedGame Game, string Account)> found) =>
        found.GroupBy(f => f.Game, f => f.Account).ToDictionary(g => g.Key, g => g.ToHashSet(StringComparer.Ordinal));
}
