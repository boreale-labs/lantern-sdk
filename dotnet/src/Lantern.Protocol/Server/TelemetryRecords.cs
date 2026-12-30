// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// The telemetry of a server's accounts (SPEC.md § 5.10), on its store, by its owner's settings
/// (<see cref="LanternServer.Telemetry"/>): what is in effect, what was stopped, the history, and what goes by itself. Calls
/// may come together.
/// </summary>
/// <remarks>
/// Whoever is not the account itself reads through a use: <see cref="EntriesAsync"/>, <see cref="DocumentAsync"/> and
/// <see cref="HistoryAsync"/> then give only what that use is in effect for (L-5.10-27), and only a server's own pages do it.
/// What is old goes when something is read or sent, and at <see cref="SweepAsync"/>, to call once a day.
/// </remarks>
public sealed class TelemetryRecords
{
    /// <summary>The parts of a document whose changes a history holds; it holds <c>play</c> by week.</summary>
    private static readonly string[] Parts = ["app", "system", "apps", "homebrew"];

    /// <summary>The days beyond which a history has no first day: further back than any day kept, and than the calendar allows.</summary>
    private const long Beyond = 366 * 1000;

    private const long Day = 86400;

    private readonly ITelemetryStore _store;
    private readonly ServerAuth _auth;
    private readonly Func<long> _now;

    /// <summary>
    /// Called in turn, when the use <c>messages</c> of an entry stops, by whatever way, before anything of it is erased: the
    /// messages chosen by it name its console no more (L-5.9-51).
    /// </summary>
    private readonly Func<StoredTelemetry, CancellationToken, Task> _unchosen;

    private readonly Serial _serial = new();
    private volatile TelemetrySettings _settings;
    private long _swept;
    private bool _changed = true; // the histories may still hold a section the server no longer wants, until the next sweep

    internal TelemetryRecords(ITelemetryStore store, TelemetrySettings settings, ServerAuth auth, Func<long> now, Func<StoredTelemetry, CancellationToken, Task> unchosen) =>
        (_store, _settings, _auth, _now, _unchosen) = (store, settings.Checked(), auth, now, unchosen);

    /// <summary>What the server's owner decided.</summary>
    public TelemetrySettings Settings => _settings;

    /// <summary>
    /// Changes the settings while the server runs: what is no longer offered is erased at once (L-5.10-42). Without a use, no
    /// document is taken, and what is kept is still listed, given and erased by its user (L-5.10-5).
    /// </summary>
    /// <exception cref="DocumentException">One is not what SPEC.md § 5.10 allows: nothing changes.</exception>
    public Task SetSettingsAsync(TelemetrySettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var good = settings.Checked();
        return _serial.RunAsync(async () =>
        {
            _settings = good;
            _changed = true;
            await SweepNowAsync(cancellationToken).ConfigureAwait(false);
            return 0;
        });
    }

    /// <summary>Whether the family is above 0: turned off, it stays there while something is kept (L-5.10-5).</summary>
    internal async Task<bool> OfferedAsync(CancellationToken ct) =>
        _settings.Uses.Count > 0 || await _serial.RunAsync(async () =>
        {
            await SweepWhenDueAsync(ct).ConfigureAwait(false);
            return (await _store.EntriesAsync(null, ct).ConfigureAwait(false)).Count > 0;
        }).ConfigureAwait(false);

    // What the server asks for.

    /// <summary>
    /// The handshake's <c>asks</c>, the same for every caller (L-4.2-19, L-5.10-65), with what an account reads in
    /// <c>telemetry</c> and in <c>limits</c> (L-5.10-66); <c>null</c> while its owner proposes and requires nothing.
    /// </summary>
    public Asks? Asks()
    {
        var s = _settings;
        if (s.Required.Count == 0 && s.Proposed.Count == 0)
        {
            return null;
        }

        return new Asks
        {
            Telemetry = new TelemetryAsks
            {
                Sections = s.Sections,
                Uses = s.Uses,
                Required = s.Required,
                Proposed = s.Proposed,
                HistoryDays = s.Uses.Contains("history") ? s.HistoryDays : null, // absent as they are in `limits`
                RankingsAccounts = s.Uses.Contains("rankings") ? s.RankingsAccounts : null,
                HeldFrom = s.HeldFrom is { } from ? ServerTime.FormatRfc3339(from.ToUnixTimeSeconds()) : null,
            },
        };
    }

    /// <summary>The uses the server requires that a pairing request's <c>agreed</c> lacks: with any, no code (L-5.10-73).</summary>
    public IReadOnlyList<string> Lacking(IReadOnlyCollection<string>? agreed) => RequiredTelemetry.Lacking(_settings.Required, agreed);

    /// <summary>
    /// Whether the device is held to what the server requires (L-5.10-75): <paramref name="paired"/>, when it was, Unix
    /// seconds; <paramref name="account"/>, whether its token has that scope. A held device is answered <c>403</c>
    /// <c>agreement_required</c> everywhere but on the handshake, the account's routes and telemetry, until it meets what is
    /// required again (L-5.10-76); holding erases nothing and revokes nothing.
    /// </summary>
    public async Task<bool> HoldsAsync(string user, string deviceId, long paired, bool account = true, CancellationToken cancellationToken = default)
    {
        var settings = _settings;
        if (settings.Required.Count == 0 || !account)
        {
            return false;
        }

        var entries = await EntriesAsync(user, null, cancellationToken).ConfigureAwait(false);
        return RequiredTelemetry.Held(
            settings.Required,
            [.. entries.Where(e => e.DeviceId == deviceId)],
            DateTimeOffset.FromUnixTimeSeconds(paired),
            DateTimeOffset.FromUnixTimeSeconds(_now()),
            settings.HeldFrom,
            account);
    }

    // What goes by itself.

    /// <summary>Erases what is too old, what a device that is gone sent, and what the owner no longer offers.</summary>
    public Task SweepAsync(CancellationToken cancellationToken = default) => _serial.RunAsync(async () =>
    {
        await SweepNowAsync(cancellationToken).ConfigureAwait(false);
        return 0;
    });

    private async Task SweepNowAsync(CancellationToken ct)
    {
        await SettledAsync(null, ct).ConfigureAwait(false);
        if (!_settings.Uses.Contains("rankings") && await _store.RankingsAsync(ct).ConfigureAwait(false) is not null)
        {
            await _store.KeepRankingsAsync(null, ct).ConfigureAwait(false); // at once (L-5.10-56)
        }

        _swept = _now();
        _changed = false;
    }

    /// <summary>Sweeps once a minute at most: an entry read is settled in any case.</summary>
    private async Task SweepWhenDueAsync(CancellationToken ct)
    {
        if (_changed || Math.Abs(_now() - _swept) >= 60)
        {
            await SweepNowAsync(ct).ConfigureAwait(false);
        }
    }

    /// <summary>The ids of the devices that still have a token.</summary>
    private async Task<HashSet<string>> DevicesAsync(CancellationToken ct) =>
        [.. (await _auth.Tokens.ListAsync(ct).ConfigureAwait(false)).Select(e => e.Record.Id)];

    /// <summary>The account's entries, or everyone's, once what is to go is gone, the first received first.</summary>
    private async Task<List<StoredTelemetry>> SettledAsync(string? user, CancellationToken ct)
    {
        var devices = await DevicesAsync(ct).ConfigureAwait(false);
        var left = new List<StoredTelemetry>();
        foreach (var entry in await _store.EntriesAsync(user, ct).ConfigureAwait(false))
        {
            if (await SettleAsync(entry, devices, ct).ConfigureAwait(false) is { } kept)
            {
                left.Add(kept);
            }
        }

        return left;
    }

    /// <summary>The account's entries as they stand now, the last received first.</summary>
    private async Task<List<StoredTelemetry>> OfAsync(string? user, CancellationToken ct)
    {
        await SweepWhenDueAsync(ct).ConfigureAwait(false);
        var entries = await SettledAsync(user, ct).ConfigureAwait(false);
        entries.Reverse();
        return entries;
    }

    private async Task<StoredTelemetry?> FindAsync(TelemetryKey key, CancellationToken ct) =>
        (await OfAsync(key.User, ct).ConfigureAwait(false)).Find(e => e.Key == key);

    /// <summary>An entry once what is to go is gone; <c>null</c> when all of it is.</summary>
    private async Task<StoredTelemetry?> SettleAsync(StoredTelemetry entry, HashSet<string> devices, CancellationToken ct)
    {
        var settings = _settings;
        if (!devices.Contains(entry.DeviceId))
        {
            // Signed out or revoked: as if all was stopped (L-5.10-33)
            if (await _auth.Accounts.AccountAsync(entry.Key.User, ct).ConfigureAwait(false) is null)
            {
                await _store.ForgetAsync(entry.Key.User, ct).ConfigureAwait(false);
            }
            else
            {
                await DropAsync(entry, entry.Consent, ct).ConfigureAwait(false);
            }

            return null;
        }

        var uses = InEffect(entry.Uses, settings, entry.RankingsAccounts);
        var days = Shorter(entry.HistoryDays, settings.HistoryDays);
        var endless = uses.Contains("history") && entry.Since is not null && days is null;
        if (entry.Received < Minute(_now() - (settings.Days * Day)) && !endless)
        {
            await DropAsync(entry, null, ct).ConfigureAwait(false); // L-5.10-34
            return null;
        }

        // A server that makes other uses of telemetry, none of which is this entry's, keeps nothing of the document; the
        // entry stays, for what was stopped is left out as long as the agreement is the same (L-5.10-30)
        var wanted = uses.Count == 0 && settings.Uses.Count > 0 ? [] : settings.Sections;
        var unwanted = TelemetryRules.Sections.Except(wanted).Union(Unread(uses)).ToList();
        var first = FirstDay(days);
        var aged = entry.Since is not null && (_changed || string.CompareOrdinal(entry.Since, first) < 0);
        if (uses.SequenceEqual(entry.Uses) && !unwanted.Intersect(entry.Sections).Any() && !aged)
        {
            return entry;
        }

        var document = await LoadedAsync(entry.Key, ct).ConfigureAwait(false);
        foreach (var section in unwanted)
        {
            document.Remove(section);
        }

        TelemetryHistory? history = null;
        if (entry.Since is not null && uses.Contains("history"))
        {
            history = (await KeptHistoryAsync(entry.Key, ct).ConfigureAwait(false) ?? new TelemetryHistory()).Without(unwanted).Trimmed(first);
        }

        return await SaveAsync(entry, entry with { Uses = uses, Since = history is null ? null : Later(entry.Since!, first) }, document, history, ct).ConfigureAwait(false);
    }

    private async Task<JsonObject> LoadedAsync(TelemetryKey key, CancellationToken ct) =>
        await _store.DocumentAsync(key, ct).ConfigureAwait(false) is { } text ? JsonNode.Parse(text)!.AsObject() : [];

    private async Task<TelemetryHistory?> KeptHistoryAsync(TelemetryKey key, CancellationToken ct) =>
        await _store.HistoryAsync(key, ct).ConfigureAwait(false) is { } text ? TelemetryHistory.FromJson(Parsed(text)) : null;

    /// <summary>Erases an entry; <paramref name="ended"/>: as <see cref="ITelemetryStore.DropAsync"/>.</summary>
    private async Task DropAsync(StoredTelemetry entry, string? ended, CancellationToken ct)
    {
        if (entry.Uses.Contains("messages"))
        {
            await _unchosen(entry, ct).ConfigureAwait(false);
        }

        await _store.DropAsync(entry.Key, ended, ct).ConfigureAwait(false);
    }

    /// <summary>Keeps an entry in place of <paramref name="was"/>, <c>null</c> for a first one.</summary>
    private async Task<StoredTelemetry> SaveAsync(StoredTelemetry? was, StoredTelemetry entry, JsonObject document, TelemetryHistory? history, CancellationToken ct)
    {
        if (was is not null && was.Uses.Contains("messages") && !entry.Uses.Contains("messages"))
        {
            await _unchosen(was, ct).ConfigureAwait(false);
        }

        var text = Canonical.Serialize(document);
        var held = history?.Written();
        return await _store.SaveAsync(
            entry with
            {
                Sections = [.. TelemetryRules.Sections.Where(document.ContainsKey)],
                Size = text.Length,
                RankingsAccounts = entry.Uses.Contains("rankings") ? entry.RankingsAccounts : null,
                HistorySize = held is null ? 0 : Encoding.UTF8.GetByteCount(held),
            },
            Encoding.UTF8.GetString(text),
            held,
            ct).ConfigureAwait(false);
    }

    /// <summary>Erases what is to go of an account's telemetry, or, once a minute at most, of everyone's (<c>null</c>): for what depends on it.</summary>
    internal Task SettleAsync(string? user, CancellationToken ct) => _serial.RunAsync(async () =>
    {
        await SweepWhenDueAsync(ct).ConfigureAwait(false);
        if (user is not null)
        {
            await SettledAsync(user, ct).ConfigureAwait(false);
        }

        return 0;
    });

    // Reading.

    /// <summary>The account's entries, or everyone's for <c>null</c>, the last received first; with <paramref name="use"/>, those it is in effect for.</summary>
    public Task<IReadOnlyList<StoredTelemetry>> EntriesAsync(string? user = null, string? use = null, CancellationToken cancellationToken = default) =>
        _serial.RunAsync<IReadOnlyList<StoredTelemetry>>(async () =>
            [.. (await OfAsync(user, cancellationToken).ConfigureAwait(false)).Where(e => use is null || e.Uses.Contains(use))]);

    /// <summary>
    /// The document kept, as it would be sent, its uses those in effect; <c>null</c> without such an entry, or, with
    /// <paramref name="use"/>, when it is not in effect; for <c>rankings</c>, what that use reads (L-5.10-44). Without a use, it is
    /// for the account itself alone.
    /// </summary>
    public async Task<Telemetry?> DocumentAsync(TelemetryKey key, string? use = null, CancellationToken cancellationToken = default) =>
        (await EntryAsync(key, use, cancellationToken).ConfigureAwait(false))?.Document;

    /// <summary>An entry and its document, as <see cref="DocumentAsync"/> gives it.</summary>
    internal Task<(StoredTelemetry Entry, Telemetry Document)?> EntryAsync(TelemetryKey key, string? use, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(key);
        return _serial.RunAsync<(StoredTelemetry, Telemetry)?>(async () =>
        {
            if (await FindAsync(key, ct).ConfigureAwait(false) is not { } entry || (use is not null && !entry.Uses.Contains(use)))
            {
                return null;
            }

            var document = await LoadedAsync(key, ct).ConfigureAwait(false);
            foreach (var section in use is null ? [] : Unread([use]))
            {
                document.Remove(section);
            }

            document["schema"] = Documents.Schema;
            document["consent"] = entry.Consent;
            document["uses"] = TelemetryRules.Listed(entry.Uses);
            document["refused"] = TelemetryRules.Listed(entry.Refused);
            if (entry.Since is not null)
            {
                document["history_days"] = entry.HistoryDays;
            }

            if (entry.RankingsAccounts is { } told)
            {
                document["rankings_accounts"] = told;
            }

            return (entry, Lantern.Telemetry.FromJson(JsonSerializer.SerializeToElement(document), "telemetry"));
        });
    }

    /// <summary>
    /// The history of a console for an app; <c>null</c> when there is none, or, with <paramref name="use"/> (<c>view</c>,
    /// <c>statistics</c> or <c>messages</c>), when that is not in effect; the rankings read none. Without a use, it is for the
    /// account itself alone (L-5.10-39).
    /// </summary>
    public Task<TelemetryHistory?> HistoryAsync(TelemetryKey key, string? use = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        return _serial.RunAsync(async () =>
            await FindAsync(key, cancellationToken).ConfigureAwait(false) is { Since: not null } entry && use != "rankings" && (use is null || entry.Uses.Contains(use))
                ? await KeptHistoryAsync(key, cancellationToken).ConfigureAwait(false)
                : null);
    }

    /// <summary>
    /// Gives to <paramref name="write"/> those of an account's entries that a message may still be chosen by, as they stand now:
    /// the use <c>messages</c> is in effect, under the agreement they were read with. None stops until it is done, so that a
    /// message is written whole before, or not for it (L-5.9-51).
    /// </summary>
    internal Task<T> ChoosingAsync<T>(string user, IReadOnlyCollection<StoredTelemetry> asked, Func<List<StoredTelemetry>, Task<T>> write, CancellationToken ct)
    {
        var agreed = asked.Select(e => (e.Key, e.Consent)).ToHashSet();
        return _serial.RunAsync(async () =>
            await write([.. (await OfAsync(user, ct).ConfigureAwait(false)).Where(e => e.Uses.Contains("messages") && agreed.Contains((e.Key, e.Consent)))]).ConfigureAwait(false));
    }

    /// <summary>An entry as its account reads it.</summary>
    internal JsonObject Listed(StoredTelemetry entry) => new TelemetryEntry
    {
        Platform = entry.Platform,
        Console = entry.Key.Console,
        Homebrew = entry.Key.Homebrew,
        Received = ServerTime.FormatRfc3339(entry.Received),
        Size = entry.Size,
        Device = entry.Device,
        DeviceId = entry.DeviceId,
        Uses = entry.Uses,
        Sections = entry.Sections,
        Refused = entry.Refused,
        Stopped = entry.Stopped,
        History = entry.Since is null ? null : new TelemetryEntryHistory { Since = entry.Since, Days = Shorter(entry.HistoryDays, _settings.HistoryDays) },
    }.ToJson();

    // The rankings.

    /// <summary>
    /// The rankings of the week, as the settings show them; <c>null</c> without the use <c>rankings</c>. They are counted the
    /// first time they are asked for in a week and kept until the next (L-5.10-54), but counted again once the owner raised the
    /// number of accounts; a lower one waits for the next week, and people agree to it first.
    /// </summary>
    /// <param name="names">The library's games, the only ones ranked.</param>
    /// <param name="downloads">
    /// What these accounts downloaded since that day, asked only of those who agreed to it (L-5.10-41); <c>null</c> when the
    /// activity does not go back that far.
    /// </param>
    /// <param name="ct">Stops the call.</param>
    internal Task<Rankings?> RankingsAsync(
        IReadOnlyDictionary<RankedGame, string> names, Func<DateOnly, IReadOnlyCollection<string>, Task<IReadOnlyList<RankedDownload>?>> downloads, CancellationToken ct) =>
        _serial.RunAsync(async () =>
        {
            var settings = _settings;
            if (!settings.Uses.Contains("rankings"))
            {
                return null;
            }

            var today = DateOnly.FromDateTime(DateTimeOffset.FromUnixTimeSeconds(_now()).UtcDateTime);
            var weeks = Rankings.PeriodOf(today);
            var kept = Rankings.Parse(await _store.RankingsAsync(ct).ConfigureAwait(false));
            if (kept is null || kept.FirstWeek != weeks[0] || kept.LastWeek != weeks[^1] || kept.Accounts < settings.RankingsAccounts)
            {
                await SweepNowAsync(ct).ConfigureAwait(false);
                kept = await CountAsync(today, names, downloads, ct).ConfigureAwait(false);
                await _store.KeepRankingsAsync(kept.ToJson().ToJsonString(), ct).ConfigureAwait(false);
            }

            bool Given(string kind) => settings.Rankings.Contains(kind) && kind switch
            {
                "most-played" or "rising" => settings.Sections.Contains("play"),
                "most-installed" => settings.Sections.Contains("apps"),
                _ => settings.Uses.Contains("downloads"),
            };
            return kept with
            {
                Kinds = kept.Kinds.Where(k => Given(k.Key))
                    .ToDictionary(k => k.Key, k => (IReadOnlyList<RankedGame>)[.. k.Value.Where(g => !settings.Unranked.Contains(g))], StringComparer.Ordinal),
            };
        });

    private async Task<Rankings> CountAsync(
        DateOnly today, IReadOnlyDictionary<RankedGame, string> names, Func<DateOnly, IReadOnlyCollection<string>, Task<IReadOnlyList<RankedDownload>?>> downloads, CancellationToken ct)
    {
        var shared = new List<RankedConsole>();
        foreach (var entry in (await _store.EntriesAsync(null, ct).ConfigureAwait(false)).Where(e => e.Uses.Contains("rankings")))
        {
            var document = Parsed(await _store.DocumentAsync(entry.Key, ct).ConfigureAwait(false) ?? "{}");
            shared.Add(new RankedConsole(entry.Key.User, entry.Platform, entry.Key.Console, entry.DeviceId, entry.Uses, entry.RankingsAccounts)
            {
                Play = document.TryGetProperty("play", out var play) ? TelemetryPlay.FromJson(play, "telemetry.play") : null,
                Apps = document.TryGetProperty("apps", out var apps) ? [.. apps.EnumerateArray().Select(a => TelemetryApp.FromJson(a, "telemetry.apps"))] : [],
            });
        }

        var users = shared.Where(s => s.Uses.Contains("downloads")).Select(s => s.Account).ToHashSet(StringComparer.Ordinal);
        var got = await downloads(TelemetryRules.WeekStart(Rankings.PeriodOf(today)[0])!.Value, users).ConfigureAwait(false);
        return Rankings.Count(shared, _settings.RankingsAccounts, today, names, got);
    }

    // Writing.

    /// <summary>
    /// Keeps a document that <see cref="TelemetryRules.Read"/> gave, in place of the one before: the entry's key, platform and
    /// device say whose it is. Gives the entry, and whether it is the first.
    /// </summary>
    /// <exception cref="ServerProblemException">It is not taken, and what was kept stays.</exception>
    internal Task<(StoredTelemetry Entry, bool First)> PutAsync(StoredTelemetry entry, JsonObject doc, CancellationToken ct) => _serial.RunAsync(async () =>
    {
        var settings = _settings;
        if (!(await DevicesAsync(ct).ConfigureAwait(false)).Contains(entry.DeviceId))
        {
            throw LanternServer.UnknownToken(); // gone since its request came
        }

        var mine = await OfAsync(entry.Key.User, ct).ConfigureAwait(false);
        var old = mine.Find(e => e.Key == entry.Key);
        var consent = (string)doc["consent"]!;
        if (await _store.EndedAsync(entry.Key, ct).ConfigureAwait(false) == consent)
        {
            throw ServerProblemException.Gone("Its user stopped this telemetry: nothing more is taken until they agree again."); // L-5.10-31
        }

        var stopped = old?.Consent == consent ? old.Stopped : [];
        var told = (long?)doc["rankings_accounts"];
        var uses = InEffect(Strings(doc["uses"]).Except(stopped), settings, told);
        if (uses.Count == 0)
        {
            throw new ServerProblemException(403, "forbidden", "This server makes none of these uses of telemetry."); // L-5.10-23
        }

        if (old is null && mine.Count >= settings.Entries)
        {
            throw new ServerProblemException(413, "too_large", Text.Format($"This account has {settings.Entries} entries of telemetry here: stop one first."));
        }

        var document = new JsonObject { ["app"] = doc["app"]!.DeepClone() };
        foreach (var section in settings.Sections.Except(stopped).Except(Unread(uses)))
        {
            if (doc[section] is { } value)
            {
                document[section] = value.DeepClone();
            }
        }

        var made = entry with
        {
            Consent = consent,
            Received = Minute(_now()),
            Uses = uses,
            Refused = [.. Strings(doc["refused"]).Where(settings.Sections.Contains)],
            Stopped = stopped,
            RankingsAccounts = told,
        };
        TelemetryHistory? history = null;
        if (uses.Contains("history"))
        {
            made = made with { HistoryDays = (long?)doc["history_days"] };
            (history, var since) = await NextHistoryAsync(old, made, document, ct).ConfigureAwait(false);
            made = made with { Since = since };
        }

        return (await SaveAsync(old, made, document, history, ct).ConfigureAwait(false), old is null);
    });

    /// <summary>
    /// The history with what changed since the last document, dated by the day this one came (L-5.10-38), and its first day. It
    /// starts from nothing after a document without it (L-5.10-37).
    /// </summary>
    private async Task<(TelemetryHistory History, string Since)> NextHistoryAsync(StoredTelemetry? old, StoredTelemetry entry, JsonObject document, CancellationToken ct)
    {
        var today = DayAt(_now());
        var since = today;
        var before = new JsonObject();
        var had = old?.Since is null ? null : await KeptHistoryAsync(old.Key, ct).ConfigureAwait(false);
        if (had is not null)
        {
            since = old!.Since!;
            before = await LoadedAsync(old.Key, ct).ConfigureAwait(false);
        }

        List<string> gone = [.. entry.Refused, .. Unread(entry.Uses)]; // refused or read no more, a section goes from the history too
        had = (had ?? new TelemetryHistory()).Without(gone);
        var changes = had.Changes.ToList();
        foreach (var part in Parts.Except(gone))
        {
            if (!document.ContainsKey(part))
            {
                // Not known is no change (L-5.10-16)
                if (before.ContainsKey(part))
                {
                    changes.Add(new TelemetryChange(today, part) { Known = false });
                }

                continue;
            }

            Dictionary<string, string> was = Items(part, before[part]), now = Items(part, document[part]);
            foreach (var item in was.Keys.Union(now.Keys).Order(StringComparer.Ordinal))
            {
                string? then = was.GetValueOrDefault(item), after = now.GetValueOrDefault(item);
                if (then != after)
                {
                    changes.Add(new TelemetryChange(today, part) { Before = then is null ? null : Parsed(then), After = after is null ? null : Parsed(after) });
                }
            }
        }

        var play = had.Play.ToDictionary(StringComparer.Ordinal);
        foreach (var (week, minutes) in WeeksOver(document["play"]))
        {
            play[week] = minutes;
        }

        var first = FirstDay(Shorter(entry.HistoryDays, _settings.HistoryDays));
        return (new TelemetryHistory { Changes = changes, Play = play }.Trimmed(first), Later(since, first));
    }

    // Stopping.

    /// <summary>
    /// Stops one entry: erased, and only the agreement that ended is remembered, so that a console asleep does not put it back
    /// (L-5.10-29).
    /// </summary>
    public Task StopAsync(TelemetryKey key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        return StopAsync(key.User, e => e.Key == key, cancellationToken);
    }

    /// <summary><see cref="StopAsync(TelemetryKey, CancellationToken)"/> for all of an account's entries.</summary>
    public Task StopAllAsync(string user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return StopAsync(user, _ => true, cancellationToken);
    }

    private Task<int> StopAsync(string user, Func<StoredTelemetry, bool> which, CancellationToken ct) => _serial.RunAsync(async () =>
    {
        foreach (var entry in (await OfAsync(user, ct).ConfigureAwait(false)).Where(which))
        {
            await DropAsync(entry, entry.Consent, ct).ConfigureAwait(false);
        }

        return 0;
    });

    /// <summary>Stops a use or a section of an entry, and erases what was kept for it alone (L-5.10-28); <c>false</c> without such an entry.</summary>
    /// <exception cref="DocumentException"><paramref name="choice"/> is neither a use nor a section.</exception>
    public Task<bool> StopChoiceAsync(TelemetryKey key, string choice, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (!TelemetryRules.Uses.Contains(choice) && !TelemetryRules.Sections.Contains(choice))
        {
            throw new DocumentException("choice", "neither a use nor a section of telemetry");
        }

        return _serial.RunAsync(async () =>
        {
            if (await FindAsync(key, cancellationToken).ConfigureAwait(false) is not { } entry)
            {
                return false;
            }

            var uses = InEffect(entry.Uses.Where(u => u != choice), _settings, entry.RankingsAccounts);
            if (entry.Uses.Contains(choice) && uses.Count == 0)
            {
                await DropAsync(entry, entry.Consent, cancellationToken).ConfigureAwait(false);
                return true;
            }

            var document = await LoadedAsync(key, cancellationToken).ConfigureAwait(false);
            List<string> over = [choice, .. Unread(uses)];
            foreach (var section in over)
            {
                document.Remove(section);
            }

            var history = uses.Contains("history") ? (await KeptHistoryAsync(key, cancellationToken).ConfigureAwait(false))?.Without(over) : null;
            await SaveAsync(
                entry,
                entry with { Uses = uses, Stopped = [.. entry.Stopped.Union([choice])], Since = history is null ? null : entry.Since },
                document,
                history,
                cancellationToken).ConfigureAwait(false);
            return true;
        });
    }

    /// <summary>A device that signed out or was revoked: what it sent last goes, as if all was stopped (L-5.10-33).</summary>
    internal Task DeviceGoneAsync(string user, string device) => _serial.RunAsync(async () =>
    {
        foreach (var entry in (await _store.EntriesAsync(user).ConfigureAwait(false)).Where(e => e.DeviceId == device))
        {
            await DropAsync(entry, entry.Consent, CancellationToken.None).ConfigureAwait(false);
        }

        return 0;
    });

    /// <summary>An account deleted (SPEC.md § 5.7): even what it stopped.</summary>
    internal Task ForgetAsync(string user, CancellationToken ct) => _serial.RunAsync(async () =>
    {
        await _store.ForgetAsync(user, ct).ConfigureAwait(false);
        return 0;
    });

    // The rules.

    /// <summary>
    /// The uses that hold (L-5.10-22): none without one of view, statistics, messages and rankings, and not <c>rankings</c> where
    /// its user was <paramref name="told"/> more accounts than the server asks for now (L-5.10-49).
    /// </summary>
    private static List<string> InEffect(IEnumerable<string> uses, TelemetrySettings settings, long? told)
    {
        var kept = TelemetryRules.Common(TelemetryRules.Uses, uses.Intersect(settings.Uses));
        if (told is null || told > settings.RankingsAccounts)
        {
            kept.Remove("rankings");
        }

        return kept.Intersect(TelemetryRules.MainUses).Any() ? kept : [];
    }

    /// <summary>The sections that these uses do not read (L-5.10-44).</summary>
    private static IEnumerable<string> Unread(IEnumerable<string> uses) => TelemetryRules.Sections.Except(TelemetryRules.Needed(uses));

    /// <summary>The fewer of two numbers of days, <c>null</c> being no limit.</summary>
    private static long? Shorter(long? a, long? b) => TelemetryRules.Longer(a, b) ? b : a;

    private static string Later(string a, string b) => string.CompareOrdinal(a, b) >= 0 ? a : b;

    private static long Minute(long time) => time - (((time % 60) + 60) % 60);

    internal static string DayOf(DateOnly day) => day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    private static string DayAt(long time) => DayOf(DateOnly.FromDateTime(DateTimeOffset.FromUnixTimeSeconds(time).UtcDateTime));

    /// <summary>The first day a history of <paramref name="days"/> holds; empty without a limit.</summary>
    private string FirstDay(long? days) => days is null or > Beyond ? string.Empty : DayAt(_now() - (days.Value * Day));

    private static JsonElement Parsed(string text)
    {
        using var document = JsonDocument.Parse(text);
        return document.RootElement.Clone();
    }

    private static IEnumerable<string> Strings(JsonNode? list) => (list as JsonArray ?? []).Select(i => (string)i!);

    /// <summary>The texts of a part of a document, by what tells its items apart: one text for the same value.</summary>
    private static Dictionary<string, string> Items(string part, JsonNode? value)
    {
        var items = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var item in value as JsonArray ?? (value is null ? [] : [value.DeepClone()]))
        {
            var name = part switch
            {
                "apps" => (string)item!["app_id"]!,
                "homebrew" => (string?)item!["id"] ?? "name:" + (string?)item["name"],
                _ => part,
            };
            items[name] = Encoding.UTF8.GetString(Canonical.Serialize(item));
        }

        return items;
    }

    /// <summary>The minutes by game of the weeks a document covers whole: those of a week that is not over would only grow.</summary>
    private static Dictionary<string, IReadOnlyDictionary<string, long>> WeeksOver(JsonNode? play)
    {
        var over = new Dictionary<string, IReadOnlyDictionary<string, long>>(StringComparer.Ordinal);
        if (play is null)
        {
            return over;
        }

        var first = TelemetryRules.WeekStart((string)play["first_week"]!)!.Value;
        var last = TelemetryRules.WeekStart((string)play["last_week"]!)!.Value;
        for (var days = 0; days <= last.DayNumber - first.DayNumber; days += 7)
        {
            var week = TelemetryRules.WeekOf(first.AddDays(days));
            if (Strings(play["partial"]).Contains(week))
            {
                continue;
            }

            over[week] = play["titles"]!.AsArray()
                .Select(t => (Id: (string)t!["title_id"]!, Minutes: (long?)t["weeks"]![week] ?? 0))
                .Where(t => t.Minutes > 0)
                .ToDictionary(t => t.Id, t => t.Minutes, StringComparer.Ordinal);
        }

        return over;
    }
}
