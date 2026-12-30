// SPDX-License-Identifier: MIT

using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// What the server's owner decides of telemetry (SPEC.md § 5.10, L-5.10-3): the sections it wants, the uses it makes of
/// them, none by default, and how long it keeps them.
/// <para>
/// What the server asks for (L-5.10-65 to L-5.10-83): <see cref="Required"/>, the sections and uses without which no device
/// uses the server, and <see cref="Proposed"/>, those a client may show as already chosen, saying that the server proposes
/// them. Both are empty by default, and stay so until the owner sets them (L-5.10-67): every choice is then optional, as
/// before. An app that does not know <c>asks</c> cannot pair with a server that requires something: its owner chose so. In
/// European law a box ticked in advance is no consent, nor is one that access depends on: these are the owner's to decide,
/// and to answer for.
/// </para>
/// </summary>
public sealed record TelemetrySettings
{
    /// <summary>The largest <see cref="Size"/>.</summary>
    internal const int Most = 4 << 20;

    /// <summary>The sections the server wants: all of them by default.</summary>
    public IReadOnlyList<string> Sections { get; init; } = TelemetryRules.Sections;

    /// <summary>What it does with them: each use it makes, and none that it does not (L-5.10-2). Without one, telemetry is off.</summary>
    public IReadOnlyList<string> Uses { get; init; } = [];

    /// <summary><c>limits.telemetry_size</c>, in bytes: 64 KiB to 4 MiB (1 MiB by default).</summary>
    public int Size { get; init; } = 1 << 20;

    /// <summary><c>limits.telemetry_days</c>, how long the last document of a console is kept: 30 to 366 (180 by default).</summary>
    public int Days { get; init; } = 180;

    /// <summary><c>limits.telemetry_history_days</c>: 1 or more (365 by default), <c>null</c> to keep a history without a limit.</summary>
    public long? HistoryDays { get; init; } = 365;

    /// <summary>How many entries an account may have, one for each console and app (64 by default): 413 beyond, and none is dropped.</summary>
    public int Entries { get; init; } = 64;

    /// <summary>
    /// With the use <c>rankings</c>, <c>limits.rankings_accounts</c>: how many accounts a game needs to be in a list, from 1,
    /// which suits people who know each other (5, the default, is fair, and 10 where they do not). Who agreed to a higher number
    /// is not counted until they agree again (L-5.10-49).
    /// </summary>
    public long RankingsAccounts { get; init; } = 5;

    /// <summary>With the use <c>rankings</c>, the lists given, of <see cref="TelemetryRules.Rankings"/>: all of them by default.</summary>
    public IReadOnlyList<string> Rankings { get; init; } = TelemetryRules.Rankings;

    /// <summary>The games that no list shows.</summary>
    public IReadOnlyCollection<RankedGame> Unranked { get; init; } = [];

    /// <summary>
    /// The sections and uses without which no device uses the server: none by default. Each is one that the server offers,
    /// none is in <see cref="Proposed"/> too, and with any, one of view, statistics, messages and rankings at least
    /// (L-5.10-68).
    /// </summary>
    public IReadOnlyList<string> Required { get; init; } = [];

    /// <summary>The sections and uses, among those the server offers, that a client may show as made, saying that the server proposes them: none by default.</summary>
    public IReadOnlyList<string> Proposed { get; init; } = [];

    /// <summary>
    /// The devices paired by then are held to what is required only from then: give it where a choice becomes required on a
    /// server that already has devices (L-5.10-78). <c>null</c>, none.
    /// </summary>
    public DateTimeOffset? HeldFrom { get; init; }

    /// <summary>The settings, their words in the specification's order.</summary>
    /// <exception cref="DocumentException">One is not what SPEC.md § 5.10 allows.</exception>
    internal TelemetrySettings Checked()
    {
        static void Rule(bool good, string name, string rule)
        {
            if (!good)
            {
                throw new DocumentException("telemetry." + name, rule + " (SPEC.md § 5.10)");
            }
        }

        Rule(!Sections.Except(TelemetryRules.Sections).Any(), "sections", "of " + string.Join(", ", TelemetryRules.Sections));
        Rule(!Uses.Except(TelemetryRules.Uses).Any(), "uses", "of " + string.Join(", ", TelemetryRules.Uses));
        Rule(Uses.Count == 0 || Uses.Intersect(TelemetryRules.MainUses).Any(), "uses", "view, statistics, messages or rankings: the others only add to them");
        Rule(!Rankings.Except(TelemetryRules.Rankings).Any(), "rankings", "of " + string.Join(", ", TelemetryRules.Rankings));
        Rule(!Uses.Contains("rankings") || Sections.Intersect(TelemetryRules.RankedSections).Any(), "sections", "play or apps for the use rankings, which reads no other");
        Rule(Size is >= 1 << 16 and <= Most, "size", "64 KiB to 4 MiB");
        Rule(Days is >= 30 and <= 366, "days", "30 to 366 days");
        Rule(HistoryDays is null or >= 1, "history_days", "1 day or more, or null without a limit");
        Rule(Entries >= 1, "entries", "1 entry or more");
        Rule(RankingsAccounts is >= 1 and <= Limits.MaxIJsonInteger, "rankings_accounts", "1 account or more");
        var (required, proposed) = RequiredTelemetry.Chosen(Required, Proposed, Sections, Uses);
        return this with
        {
            Required = required,
            Proposed = proposed,
            Sections = TelemetryRules.Common(TelemetryRules.Sections, Sections),
            Uses = TelemetryRules.Common(TelemetryRules.Uses, Uses),
            Rankings = TelemetryRules.Common(TelemetryRules.Rankings, Rankings),
            Unranked = Unranked.ToHashSet(),
        };
    }
}

/// <summary>
/// What a server requires of telemetry (SPEC.md § 5.10, "What a server asks for"), with no input or output: what its owner
/// may set, what a pairing request lacks, whether a device meets it, and whether the server may hold it.
/// </summary>
public static class RequiredTelemetry
{
    /// <summary>What a device has to send its first entry, once paired, before it may be held (L-5.10-77).</summary>
    public static TimeSpan Grace { get; } = TimeSpan.FromDays(1);

    /// <summary><c>required</c> and <c>proposed</c> as <c>asks</c> gives them, in the specification's order.</summary>
    /// <exception cref="DocumentException">The owner's choices do not stand: one that the server does not offer, one in both, or a <c>required</c> without one of view, statistics, messages and rankings (L-5.10-68).</exception>
    public static (IReadOnlyList<string> Required, IReadOnlyList<string> Proposed) Chosen(
        IReadOnlyCollection<string> required,
        IReadOnlyCollection<string> proposed,
        IReadOnlyCollection<string> sections,
        IReadOnlyCollection<string> uses)
    {
        ArgumentNullException.ThrowIfNull(required);
        ArgumentNullException.ThrowIfNull(proposed);
        ArgumentNullException.ThrowIfNull(sections);
        ArgumentNullException.ThrowIfNull(uses);
        List<string> offered = [.. TelemetryRules.Sections.Where(sections.Contains), .. TelemetryRules.Uses.Where(uses.Contains)];
        if (required.Concat(proposed).Any(c => !offered.Contains(c)))
        {
            throw new DocumentException("telemetry.required", "required and proposed are among the sections and uses that the server offers (SPEC.md § 5.10)");
        }

        if (required.Intersect(proposed).Any())
        {
            throw new DocumentException("telemetry.required", "a choice is required or proposed, not both (SPEC.md § 5.10)");
        }

        if (required.Count > 0 && !required.Intersect(TelemetryRules.MainUses).Any())
        {
            throw new DocumentException("telemetry.required", "view, statistics, messages or rankings: a document needs one (SPEC.md § 5.10)");
        }

        return ([.. offered.Where(required.Contains)], [.. offered.Where(proposed.Contains)]);
    }

    /// <summary>The required uses that a pairing request's <c>agreed</c> lacks (L-5.10-73); a section never is (L-5.10-74).</summary>
    public static IReadOnlyList<string> Lacking(IReadOnlyCollection<string> required, IReadOnlyCollection<string>? agreed)
    {
        ArgumentNullException.ThrowIfNull(required);
        return [.. TelemetryRules.Uses.Where(u => required.Contains(u) && agreed?.Contains(u) != true)];
    }

    /// <summary>
    /// Whether a device meets what its server requires, by the entries that it sent last, as kept: one at least, each with
    /// every required use in effect and no required section refused or stopped (L-5.10-75).
    /// </summary>
    public static bool Meets(IReadOnlyCollection<string> required, IReadOnlyCollection<StoredTelemetry> entries)
    {
        ArgumentNullException.ThrowIfNull(required);
        ArgumentNullException.ThrowIfNull(entries);
        List<string> uses = [.. required.Where(TelemetryRules.Uses.Contains)];
        List<string> sections = [.. required.Where(TelemetryRules.Sections.Contains)];
        return entries.Count > 0 && entries.All(e =>
            uses.TrueForAll(e.Uses.Contains) && !sections.Exists(c => e.Refused.Contains(c) || e.Stopped.Contains(c)));
    }

    /// <summary>
    /// Whether a server may hold a device (L-5.10-77, L-5.10-82, L-5.10-83): never one that meets what is required, one whose
    /// token has not the scope <c>account</c>, which can send no entry, one paired by <paramref name="heldFrom"/> before that
    /// time, nor one without an entry within a day of its pairing.
    /// </summary>
    /// <param name="required">What the server requires.</param>
    /// <param name="entries">The entries the device sent last, as kept.</param>
    /// <param name="paired">When the device was paired.</param>
    /// <param name="now">The time.</param>
    /// <param name="heldFrom">The handshake's <c>held_from</c>; <c>null</c>, none.</param>
    /// <param name="account">Whether the device's token has the scope <c>account</c>.</param>
    public static bool Held(
        IReadOnlyCollection<string> required,
        IReadOnlyCollection<StoredTelemetry> entries,
        DateTimeOffset paired,
        DateTimeOffset now,
        DateTimeOffset? heldFrom = null,
        bool account = true)
    {
        ArgumentNullException.ThrowIfNull(required);
        ArgumentNullException.ThrowIfNull(entries);
        if (required.Count == 0 || !account || Meets(required, entries))
        {
            return false;
        }

        if (heldFrom is { } from && paired <= from && now < from)
        {
            return false;
        }

        return entries.Count > 0 || now - paired >= Grace;
    }
}

/// <summary>What an entry of telemetry is of.</summary>
/// <param name="User">The account.</param>
/// <param name="Console">The id of one of its consoles.</param>
/// <param name="Homebrew">The app that sent it.</param>
public sealed record TelemetryKey(string User, string Console, string Homebrew);

/// <summary>An entry of telemetry (SPEC.md § 5.10) as kept, without its document.</summary>
/// <param name="Key">What it is of.</param>
/// <param name="Platform">The platform it was sent for.</param>
/// <param name="Consent">The word of the agreement it was sent under.</param>
/// <param name="Received">When it came, Unix seconds, to the minute.</param>
/// <param name="Device">The name of the device that sent it.</param>
/// <param name="DeviceId">The device's id.</param>
public sealed record StoredTelemetry(TelemetryKey Key, string Platform, string Consent, long Received, string Device, string DeviceId)
{
    /// <summary>The uses in effect.</summary>
    public IReadOnlyList<string> Uses { get; init; } = [];

    /// <summary>The sections kept.</summary>
    public IReadOnlyList<string> Sections { get; init; } = [];

    /// <summary>The sections its user refused.</summary>
    public IReadOnlyList<string> Refused { get; init; } = [];

    /// <summary>The uses and the sections its user stopped since.</summary>
    public IReadOnlyList<string> Stopped { get; init; } = [];

    /// <summary>The size of its document, in bytes.</summary>
    public long Size { get; init; }

    /// <summary>The first day of its history (<c>2026-12-21</c>); <c>null</c> when it has none.</summary>
    public string? Since { get; init; }

    /// <summary>With a history, the days its user agreed to; <c>null</c> without a limit.</summary>
    public long? HistoryDays { get; init; }

    /// <summary>The size of its history, in bytes.</summary>
    public long HistorySize { get; init; }

    /// <summary>With the use <c>rankings</c>, the number of accounts its user was told; <c>null</c> without it.</summary>
    public long? RankingsAccounts { get; init; }

    /// <summary>The order it was received in, which the store gives.</summary>
    public long Seq { get; init; }
}

/// <summary>
/// A change of a part of a document (<c>app</c>, <c>system</c>, <c>apps</c> or <c>homebrew</c>): of one of its items, what it
/// was and what it became, either of them absent.
/// </summary>
/// <param name="Day">The day the server learned of it (<c>2026-12-21</c>, L-5.10-38).</param>
/// <param name="Part">The part.</param>
public sealed record TelemetryChange(string Day, string Part)
{
    /// <summary><c>false</c>, and neither <see cref="Before"/> nor <see cref="After"/>, from when the part is not known any more; <c>null</c> otherwise.</summary>
    public bool? Known { get; init; }

    /// <summary>What the item was; <c>null</c> when it was not there.</summary>
    public JsonElement? Before { get; init; }

    /// <summary>What it became; <c>null</c> when it is not there any more.</summary>
    public JsonElement? After { get; init; }
}

/// <summary>What changed on a console, by the day the server learned of it (L-5.10-38).</summary>
public sealed record TelemetryHistory
{
    private static readonly JsonSerializerOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>The changes, the oldest first.</summary>
    public IReadOnlyList<TelemetryChange> Changes { get; init; } = [];

    /// <summary>The minutes by game of each week that was over: a week that is not in it is not known, never 0.</summary>
    public IReadOnlyDictionary<string, IReadOnlyDictionary<string, long>> Play { get; init; } = new Dictionary<string, IReadOnlyDictionary<string, long>>();

    /// <summary>The history as JSON, as every library of Lantern keeps it.</summary>
    public JsonObject ToJson()
    {
        var changes = new JsonArray();
        foreach (var change in Changes)
        {
            var o = new JsonObject { ["day"] = change.Day, ["part"] = change.Part };
            if (change.Known is { } known)
            {
                o["known"] = known;
            }

            if (change.Before is { } before)
            {
                o["before"] = JsonNode.Parse(before.GetRawText());
            }

            if (change.After is { } after)
            {
                o["after"] = JsonNode.Parse(after.GetRawText());
            }

            changes.Add((JsonNode)o);
        }

        var play = new JsonObject();
        foreach (var (week, titles) in Play)
        {
            play[week] = new JsonObject(titles.Select(t => KeyValuePair.Create(t.Key, (JsonNode?)t.Value)));
        }

        return new JsonObject { ["changes"] = changes, ["play"] = play };
    }

    /// <summary>Reads what <see cref="ToJson"/> wrote.</summary>
    /// <exception cref="DocumentException">It is not a history.</exception>
    public static TelemetryHistory FromJson(JsonElement data, string where = "history")
    {
        try
        {
            return new TelemetryHistory
            {
                Changes =
                [
                    .. data.GetProperty("changes").EnumerateArray().Select(c => new TelemetryChange(c.GetProperty("day").GetString()!, c.GetProperty("part").GetString()!)
                    {
                        Known = c.TryGetProperty("known", out var known) ? known.GetBoolean() : null,
                        Before = c.TryGetProperty("before", out var before) ? before.Clone() : null,
                        After = c.TryGetProperty("after", out var after) ? after.Clone() : null,
                    }),
                ],
                Play = data.GetProperty("play").EnumerateObject().ToDictionary(
                    w => w.Name,
                    w => (IReadOnlyDictionary<string, long>)w.Value.EnumerateObject().ToDictionary(t => t.Name, t => t.Value.GetInt64(), StringComparer.Ordinal),
                    StringComparer.Ordinal),
            };
        }
        catch (Exception e) when (e is InvalidOperationException or KeyNotFoundException or FormatException)
        {
            throw new DocumentException(where, "not a history of telemetry", e);
        }
    }

    internal string Written() => ToJson().ToJsonString(Plain);

    /// <summary>The history without these sections.</summary>
    internal TelemetryHistory Without(IReadOnlyCollection<string> sections) => new()
    {
        Changes = [.. Changes.Where(c => !sections.Contains(c.Part))],
        Play = sections.Contains("play") ? new Dictionary<string, IReadOnlyDictionary<string, long>>() : Play,
    };

    /// <summary>The history without what is older than <paramref name="first"/> (L-5.10-36), empty being no first day.</summary>
    internal TelemetryHistory Trimmed(string first) => new()
    {
        Changes = [.. Changes.Where(c => string.CompareOrdinal(c.Day, first) >= 0)],
        Play = Play.Where(w => TelemetryRules.WeekStart(w.Key) is { } start && string.CompareOrdinal(TelemetryRecords.DayOf(start), first) >= 0)
            .ToDictionary(StringComparer.Ordinal),
    };
}

/// <summary>
/// Where a server keeps its accounts' telemetry (<see cref="ServerOptions.Telemetry"/>): an entry for each account, console
/// and app, its document, its history, the agreements that ended, and the week's rankings. It keeps them and applies none of
/// the protocol's rules, which <see cref="TelemetryRecords"/> does, one call at a time. A document, a history and the rankings
/// are JSON texts, given back as they came. <see cref="MemoryTelemetry"/> holds them in memory.
/// </summary>
public interface ITelemetryStore
{
    /// <summary>The account's entries, or everyone's for <c>null</c>, the first received first.</summary>
    ValueTask<IReadOnlyList<StoredTelemetry>> EntriesAsync(string? user, CancellationToken cancellationToken = default);

    /// <summary>An entry's document, as saved; <c>null</c> without such an entry.</summary>
    ValueTask<string?> DocumentAsync(TelemetryKey key, CancellationToken cancellationToken = default);

    /// <summary>An entry's history; <c>null</c> when it has none.</summary>
    ValueTask<string?> HistoryAsync(TelemetryKey key, CancellationToken cancellationToken = default);

    /// <summary>
    /// Keeps an entry whole, in place of the one of the same key, and forgets that an agreement had ended for it. Gives the
    /// entry with its <see cref="StoredTelemetry.Seq"/>: 0 asks for the next one, which the store never gives twice; another
    /// is kept.
    /// </summary>
    ValueTask<StoredTelemetry> SaveAsync(StoredTelemetry entry, string document, string? history, CancellationToken cancellationToken = default);

    /// <summary>Erases an entry, its document and its history. With <paramref name="ended"/>, its consent, that alone is remembered (L-5.10-29).</summary>
    ValueTask DropAsync(TelemetryKey key, string? ended = null, CancellationToken cancellationToken = default);

    /// <summary>The consent of the agreement that ended for this key; <c>null</c> when none did.</summary>
    ValueTask<string?> EndedAsync(TelemetryKey key, CancellationToken cancellationToken = default);

    /// <summary>Erases all of an account, what it stopped included (SPEC.md § 5.7), and not the rankings, which name nobody.</summary>
    ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default);

    /// <summary>
    /// The rankings last kept, <c>null</c> when there are none: they stay with the rest, so that a server that starts again does
    /// not count twice in a week (L-5.10-54).
    /// </summary>
    ValueTask<string?> RankingsAsync(CancellationToken cancellationToken = default);

    /// <summary>Keeps these rankings in place of the last; <c>null</c> erases them.</summary>
    ValueTask KeepRankingsAsync(string? rankings, CancellationToken cancellationToken = default);
}

/// <summary>An <see cref="ITelemetryStore"/> in memory, for tests, demos and small servers.</summary>
public sealed class MemoryTelemetry : ITelemetryStore
{
    private readonly Lock _lock = new();
    private readonly Dictionary<TelemetryKey, (StoredTelemetry Entry, string Document, string? History)> _kept = [];
    private readonly Dictionary<TelemetryKey, string> _ended = [];
    private long _seq;
    private string? _rankings;

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredTelemetry>> EntriesAsync(string? user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<StoredTelemetry>>(
                [.. _kept.Values.Select(k => k.Entry).Where(e => user is null || e.Key.User == user).OrderBy(e => e.Seq)]);
        }
    }

    /// <inheritdoc />
    public ValueTask<string?> DocumentAsync(TelemetryKey key, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<string?>(_kept.GetValueOrDefault(key).Document);
        }
    }

    /// <inheritdoc />
    public ValueTask<string?> HistoryAsync(TelemetryKey key, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_kept.GetValueOrDefault(key).History);
        }
    }

    /// <inheritdoc />
    public ValueTask<StoredTelemetry> SaveAsync(StoredTelemetry entry, string document, string? history, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        lock (_lock)
        {
            var kept = entry.Seq == 0 ? entry with { Seq = ++_seq } : entry;
            _kept[entry.Key] = (kept, document, history);
            _ended.Remove(entry.Key);
            return ValueTask.FromResult(kept);
        }
    }

    /// <inheritdoc />
    public ValueTask DropAsync(TelemetryKey key, string? ended = null, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _kept.Remove(key);
            if (ended is not null)
            {
                _ended[key] = ended;
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<string?> EndedAsync(TelemetryKey key, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_ended.GetValueOrDefault(key));
        }
    }

    /// <inheritdoc />
    public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            foreach (var key in _kept.Keys.Where(k => k.User == user).ToList())
            {
                _kept.Remove(key);
            }

            foreach (var key in _ended.Keys.Where(k => k.User == user).ToList())
            {
                _ended.Remove(key);
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<string?> RankingsAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_rankings);
        }
    }

    /// <inheritdoc />
    public ValueTask KeepRankingsAsync(string? rankings, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _rankings = rankings;
        }

        return ValueTask.CompletedTask;
    }
}
