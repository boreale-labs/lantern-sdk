// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>
/// What a server says of the bytes it sends (SPEC.md § 6.7): <c>limited</c>, it holds them back; <c>busy</c>, others download
/// too; <c>cold</c>, the file comes from a slower place.
/// </summary>
/// <param name="Word">One of <see cref="Transfers.Paces"/>.</param>
/// <param name="On">With <c>limited</c> alone, whose limit it is: <c>account</c> or <c>device</c>, <c>null</c> for the server's.</param>
/// <param name="EndsIn">With <c>limited</c> alone, in how many seconds it ends; <c>null</c> when it does not say.</param>
public sealed record Pace(string Word, string? On = null, long? EndsIn = null)
{
    /// <summary>The value of <c>Lantern-Pace</c>.</summary>
    /// <exception cref="DocumentException">The specification has no such pace.</exception>
    public string Header()
    {
        if (!Transfers.Paces.Contains(Word)
            || (On is not null && !Transfers.PaceOn.Contains(On))
            || EndsIn is < 1 or > Transfers.PaceLongest
            || (Word != "limited" && (On is not null || EndsIn is not null)))
        {
            throw new DocumentException(Transfers.PaceHeader, "not a pace of SPEC.md § 6.7");
        }

        return Word + (On is null ? string.Empty : ";on=" + On) + (EndsIn is { } ends ? Text.Format($";for={ends}") : string.Empty);
    }

    /// <summary>
    /// Without whose limit it is: for a caller who has no account (L-6.7-3), and from a mirror or a peer, which know none
    /// (L-6.7-6).
    /// </summary>
    public Pace ToldToAnyone() => this with { On = null };
}

/// <summary>
/// What a client hears of what slows a file (<see cref="ClientOptions.OnPace"/>). It is a hint for people: show it once the
/// application saw for itself that it waits for the network.
/// </summary>
/// <param name="Sha256">The file's SHA-256, from the server's document.</param>
/// <param name="Source">Who says it. A download that had bytes of a <see cref="Lantern.Source.Peer"/> is not told in telemetry (L-5.10-59).</param>
/// <param name="Pace">What it says of the bytes it begins to send; <c>null</c> when it says nothing.</param>
/// <param name="Wait">Above zero when it asked to come back later: the time left until then.</param>
public sealed record PaceHeard(string Sha256, Source Source, Pace? Pace, TimeSpan Wait);

/// <summary>A download that ended, as its application measured it.</summary>
public sealed record MeasuredDownload
{
    /// <summary>The bytes that the server and the mirrors it names gave, never a peer.</summary>
    public required long Bytes { get; init; }

    /// <summary>How long it lasted, without the pauses, the console's sleep and the waits a server asked for (<c>Retry-After</c>).</summary>
    public required TimeSpan Lasted { get; init; }

    /// <summary>
    /// The time spent on each of <see cref="Transfers.Causes"/>: waiting for bytes counts as the word the server said then,
    /// <c>network</c> when it said none.
    /// </summary>
    public IReadOnlyDictionary<string, TimeSpan> Spent { get; init; } = new Dictionary<string, TimeSpan>();

    /// <summary>The week it ended, in the console's own time zone (<see cref="TelemetryRules.WeekOf"/>).</summary>
    public required string Week { get; init; }

    /// <summary><c>wifi</c> or <c>wired</c>; <c>null</c> when it is not known or changed on the way.</summary>
    public string? Link { get; init; }

    /// <summary>The bars of the Wi-Fi, 0 to 3.</summary>
    public int? Bars { get; init; }

    /// <summary><c>internal</c> or <c>card</c>; <c>null</c> when it is not known or changed on the way.</summary>
    public string? Storage { get; init; }

    /// <summary>Whether it is long enough to say something (L-5.10-60).</summary>
    public bool Counts => Bytes >= Transfers.CountedBytes && Lasted >= Transfers.CountedTime;

    /// <summary>The one of <see cref="Transfers.Causes"/> that took 70 % of the time or more; <c>null</c> when none did (L-5.10-62).</summary>
    public string? SlowedBy => Lasted <= TimeSpan.Zero
        ? null
        : Transfers.Causes.FirstOrDefault(c => (Int128)10 * Spent.GetValueOrDefault(c).Ticks >= (Int128)7 * Lasted.Ticks);
}

/// <summary>
/// What slows a download (SPEC.md § 5.10, § 6.7): the header <c>Lantern-Pace</c>, and the section <c>transfers</c> of
/// telemetry, made of what an application measured.
/// </summary>
public static partial class Transfers
{
    /// <summary>The header a server says its pace in.</summary>
    public const string PaceHeader = "Lantern-Pace";

    /// <summary>The bytes above which the header is read as absent.</summary>
    public const int PaceLimit = 256;

    /// <summary>The seconds after which a limit ends, at most: a week.</summary>
    public const long PaceLongest = 604800;

    /// <summary>The weeks a section covers at most.</summary>
    public const int Weeks = 4;

    /// <summary>What a download gave at least to count in a section (L-5.10-60).</summary>
    public const long CountedBytes = 200_000_000;

    /// <summary>How long it lasted at least.</summary>
    public static TimeSpan CountedTime { get; } = TimeSpan.FromSeconds(60);

    /// <summary>The words of a pace.</summary>
    public static IReadOnlyList<string> Paces { get; } = ["limited", "busy", "cold"];

    /// <summary>Whom a limit is placed on.</summary>
    public static IReadOnlyList<string> PaceOn { get; } = ["account", "device"];

    /// <summary>The causes of a slow download, in the specification's order.</summary>
    public static IReadOnlyList<string> Causes { get; } = ["network", "limited", "busy", "cold", "processing", "storage"];

    /// <summary>The links a section knows.</summary>
    public static IReadOnlyList<string> Links { get; } = ["wifi", "wired"];

    /// <summary>The storages a section knows.</summary>
    public static IReadOnlyList<string> Storages { get; } = ["internal", "card"];

    /// <summary>
    /// What a <c>Lantern-Pace</c> says; <c>null</c> for no header, one that cannot be read, one too long, and a word this
    /// library does not know. A parameter it does not know, or not of its form, is left out (L-6.7-7).
    /// </summary>
    public static Pace? ReadPace(string? value)
    {
        if (value is null || Encoding.UTF8.GetByteCount(value) > PaceLimit || Item().Match(value) is not { Success: true } item)
        {
            return null;
        }

        var word = item.Groups["word"].Value;
        if (!Paces.Contains(word))
        {
            return null;
        }

        if (word != "limited")
        {
            return new Pace(word);
        }

        // The last of a name counts (RFC 9651 § 4.2.3.2)
        string? on = null, ends = null;
        foreach (Match given in Parameter().Matches(item.Groups["parameters"].Value))
        {
            switch (given.Groups["key"].Value)
            {
                case "on":
                    on = given.Groups["value"].Value;
                    break;
                case "for":
                    ends = given.Groups["value"].Value;
                    break;
                default:
                    break;
            }
        }

        return new Pace(
            word,
            on is not null && PaceOn.Contains(on) ? on : null,
            long.TryParse(ends, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) && seconds is >= 1 and <= PaceLongest ? seconds : null);
    }

    /// <summary>
    /// The section <c>transfers</c> of the week of <paramref name="today"/>, in the console's own time zone, and of the three
    /// before: give it to <see cref="TelemetryPlan.Document"/>, which leaves it out unless the user agreed to it. An
    /// application may forget the downloads of earlier weeks, and those that do not count
    /// (<see cref="MeasuredDownload.Counts"/>).
    /// </summary>
    public static TelemetryTransfers Section(IEnumerable<MeasuredDownload> downloads, DateOnly today)
    {
        ArgumentNullException.ThrowIfNull(downloads);
        var weeks = Enumerable.Range(1 - Weeks, Weeks).Select(n => TelemetryRules.WeekOf(today.AddDays(7 * n))).ToList();
        return new TelemetryTransfers
        {
            FirstWeek = weeks[0],
            LastWeek = weeks[^1],
            Groups =
            [
                .. downloads
                    .Where(d => d.Counts && weeks.Contains(d.Week))
                    .GroupBy(d => (d.Link, d.Storage))
                    .Select(g => GroupOf(g.Key.Link, g.Key.Storage, [.. g])),
            ],
        };
    }

    private static TelemetryTransferGroup GroupOf(string? link, string? storage, List<MeasuredDownload> of)
    {
        var bars = link == "wifi" ? of.Where(d => d.Bars is not null).Select(d => (long)d.Bars!).ToList() : [];
        return new TelemetryTransferGroup
        {
            Link = link,
            Bars = bars.Count == 0 ? null : Median(bars),
            Storage = storage,
            Downloads = of.Count,
            Rate = TwoDigits(Median(of.Select(d => (long)((Int128)d.Bytes * TimeSpan.TicksPerSecond / d.Lasted.Ticks)))),
            SlowedBy = Causes.Select(c => (Cause: c, Count: of.LongCount(d => d.SlowedBy == c))).Where(c => c.Count > 0).ToDictionary(c => c.Cause, c => c.Count),
        };
    }

    // The lower of the two in the middle.
    private static long Median(IEnumerable<long> values)
    {
        var ordered = values.Order().ToList();
        return ordered[(ordered.Count - 1) / 2];
    }

    // To two significant digits, a half up (L-5.10-61).
    private static long TwoDigits(long number)
    {
        var unit = 1L;
        while (number / unit >= 100)
        {
            unit *= 10;
        }

        return (number + (unit / 2)) / unit * unit;
    }

    // An Item of RFC 9651, a token and its parameters.
    private const string Word = @"[A-Za-z*][A-Za-z0-9!#$%&'*+.^_`|~:/-]*";

    private const string Bare =
        @"(?:-?[0-9]{1,12}\.[0-9]{1,3}|-?[0-9]{1,15}|" + Word + @"|""(?:[ !#-\[\]-~]|\\[""\\])*""|:[A-Za-z0-9+/=]*:|\?[01]|@-?[0-9]{1,15}"
        + @"|%""(?:[ !#$&-~]|%[0-9a-f]{2})*"")";

    private const string OneParameter = ";[ ]*(?<key>[a-z*][a-z0-9_.*-]*)(?:=(?<value>" + Bare + "))?";

    [GeneratedRegex(@"\A[ ]*(?<word>" + Word + ")(?<parameters>(?:" + OneParameter + @")*)[ ]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex Item();

    [GeneratedRegex(OneParameter, RegexOptions.CultureInvariant)]
    private static partial Regex Parameter();
}
