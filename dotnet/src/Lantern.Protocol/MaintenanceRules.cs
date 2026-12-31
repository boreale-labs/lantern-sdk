// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>
/// Asked when a maintenance of the server (SPEC.md § 4.4) stops a file, and each time it is still there once its
/// <c>retry</c> is over. <c>true</c> waits for it, however long, and goes on where the file stopped; <c>false</c> throws its
/// error, and the next call goes on from what is kept.
/// </summary>
public delegate Task<bool> MaintenancePrompt(Maintenance maintenance, CancellationToken cancellationToken);

/// <summary>
/// A server's maintenance, as a client reads it (SPEC.md § 4.4). It is no failure: the application shows the library it
/// keeps, says until when (<c>end</c>, no promise) in the server's own words (<c>text</c>, as plain text), and forgets
/// nothing: no token, no pinned key, no queue (L-4.4-15). <see cref="LanternClient"/> does the rest.
/// </summary>
public static partial class MaintenanceRules
{
    /// <summary>The <c>retry</c> of a maintenance under way that gives none a client reads, in seconds.</summary>
    public const int DefaultRetry = 600;

    /// <summary>The longest <c>retry</c>, in seconds.</summary>
    public const int RetryLimit = 3600;

    /// <summary>The most its <c>text</c> holds, in bytes.</summary>
    public const int TextLimit = 512;

    /// <summary>The most families its <c>open</c> names.</summary>
    public const int OpenLimit = 32;

    // The `spread` of an event that gives none a client reads, in seconds.
    private const int DefaultSpread = 60;

    private static readonly Dictionary<string, string> Families = new()
    {
        ["apps"] = "library",
        ["files"] = "library",
        ["grants"] = "peers",
        ["chunks"] = "deltas",
        ["media"] = "titles",
        ["uploads"] = "saves",
        ["app-backups"] = "app_backups",
        ["changes"] = "changes",
        ["events"] = "events",
        ["sync"] = "sync",
        ["titles"] = "titles",
        ["homebrew"] = "homebrew",
        ["sections"] = "sections",
        ["cheats"] = "cheats",
        ["saves"] = "saves",
        ["telemetry"] = "telemetry",
        ["requests"] = "requests",
        ["account"] = "account",
        ["messages"] = "messages",
        ["pickups"] = "pickups",
        ["queue"] = "queue",
        ["offline"] = "offline",
        ["groups"] = "groups",
        ["pairing"] = "pairing",
        ["admin"] = "admin",
    };

    [GeneratedRegex(@"^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,9})?Z\z", RegexOptions.CultureInvariant)]
    private static partial Regex Time();

    /// <summary>The time a text says, in Unix seconds; <c>null</c> when it is not one of the protocol's, or of no day.</summary>
    internal static double? Moment(string? text)
    {
        if (text is null || Time().Match(text) is not { Success: true } parts
            || !DateTimeOffset.TryParseExact(
                parts.Groups[1].Value,
                "yyyy-MM-dd'T'HH:mm:ss",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var at))
        {
            return null;
        }

        var fraction = parts.Groups[2].Value;
        return at.ToUnixTimeSeconds() + (fraction.Length == 0 ? 0 : double.Parse("0" + fraction, CultureInfo.InvariantCulture));
    }

    /// <summary>
    /// What a client reads of a document's <c>maintenance</c>, at <paramref name="now"/> by the server's clock (Unix seconds):
    /// <c>null</c> when it is absent or cannot be read, and without the fields that are not of their form, an <c>end</c> that is
    /// past included (L-4.4-14). One under way always has its <c>open</c> and its <c>retry</c>.
    /// </summary>
    public static Maintenance? Read(Maintenance? said, double now)
    {
        var start = Moment(said?.Start);
        if (said is null || (start is null && !said.Active))
        {
            return null;
        }

        var end = Moment(said.End);
        return new Maintenance
        {
            Active = said.Active,
            Start = start is null ? null : said.Start,
            End = end > now && (start is null || end > start) ? said.End : null,
            Text = !string.IsNullOrEmpty(said.Text) && Encoding.UTF8.GetByteCount(said.Text) <= TextLimit ? said.Text : null,
            Open = !said.Active ? null : said.Open is { Count: <= OpenLimit } open ? [.. open] : [],
            Retry = !said.Active ? null : said.Retry is >= 1 and <= RetryLimit ? said.Retry : DefaultRetry,
        };
    }

    /// <summary>How long after it was read the server is asked again: its <c>retry</c>, or ten minutes without one.</summary>
    public static TimeSpan RetryOf(Maintenance maintenance)
    {
        ArgumentNullException.ThrowIfNull(maintenance);
        return TimeSpan.FromSeconds(maintenance.Retry ?? DefaultRetry);
    }

    /// <summary>
    /// Whether a client may call a route of <paramref name="family"/>, <paramref name="waited"/> after it read
    /// <paramref name="maintenance"/> (as <see cref="Read"/> gave it, <c>null</c> included), without its user asking (L-4.4-16).
    /// </summary>
    public static bool MayAsk(Maintenance? maintenance, string family, TimeSpan waited) =>
        maintenance is not { Active: true } || maintenance.Open?.Contains(family) == true || waited >= RetryOf(maintenance);

    /// <summary>
    /// How long to wait, once the event <c>maintenance</c> came, before the handshake is read again: <paramref name="random"/>
    /// (0 to 1) of the seconds its <c>spread</c> gives (SPEC.md § 18.2), so that a server's consoles do not all come at once.
    /// </summary>
    public static TimeSpan EventWait(JsonElement? spread, double random)
    {
        var seconds = spread is { ValueKind: JsonValueKind.Number } said && said.TryGetDouble(out var n)
            && n is >= 0 and <= RetryLimit && Math.Floor(n) == n ? n : DefaultSpread;
        return TimeSpan.FromSeconds(seconds * Math.Clamp(random, 0, 1));
    }

    /// <summary>
    /// The family of a route, by its path below <c>&lt;base&gt;/v1/</c>; <c>null</c> for one that no maintenance closes (the
    /// handshake, the server's icon) or that this library does not know.
    /// </summary>
    /// <param name="route">The path.</param>
    /// <param name="waits">Whether <c>changes</c> is asked with <c>wait</c>: a long poll.</param>
    public static string? FamilyOf(string route, bool waits = false)
    {
        ArgumentNullException.ThrowIfNull(route);
        var first = route.TrimStart('/').Split('/')[0];
        return first == "changes" && waits ? "events" : Families.GetValueOrDefault(first);
    }
}
