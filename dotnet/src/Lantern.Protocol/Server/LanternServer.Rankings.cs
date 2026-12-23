// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>
/// The rankings of the server's games (SPEC.md § 5.10, § 6.5): counted by <see cref="TelemetryRecords"/> from the accounts that
/// agreed to it, named by the library, and given as sections to the accounts alone.
/// </summary>
public sealed partial class LanternServer
{
    private readonly IReadOnlyDictionary<string, ServerText> _rankingTitles;

    /// <summary>Whether this server ranks its games: the use <c>rankings</c> of its telemetry.</summary>
    private bool Ranks => _telemetry?.Settings.Uses.Contains("rankings") == true;

    /// <summary>Whether the sections are for this caller: the rankings never are without an account (L-5.10-55), the library's own shelves may be.</summary>
    private bool SectionsFor(Caller caller) => caller.State != CallerState.Anonymous || _library.Offers("sections");

    /// <summary>
    /// The rankings of the week, whole, for the server's own pages: a caller gets of each what it may see. <c>null</c> without
    /// the use <c>rankings</c> of <see cref="ServerOptions.TelemetrySettings"/>.
    /// </summary>
    /// <remarks>
    /// The first call of a week counts them: make one each Monday (UTC), or the activity, kept for
    /// <see cref="ServerOptions.ActivityDays"/>, may no longer hold the four weeks that <c>most-downloaded</c> needs.
    /// </remarks>
    public async Task<Rankings?> RankingsAsync(CancellationToken cancellationToken = default) =>
        (await RankedAsync(cancellationToken).ConfigureAwait(false))?.Found;

    /// <summary>The rankings, and the app that stands for each game: its newest base.</summary>
    private async Task<(Rankings Found, Dictionary<RankedGame, App> Bases)?> RankedAsync(CancellationToken ct)
    {
        if (!Ranks || _telemetry is not { } telemetry)
        {
            return null;
        }

        var bases = new Dictionary<RankedGame, App>();
        foreach (var app in (await AllAppsAsync(ct).ConfigureAwait(false)).Where(a => a.Type == "base"))
        {
            var game = new RankedGame(app.Platform, app.TitleId);
            if (!bases.TryGetValue(game, out var newest) || app.VersionCode > newest.VersionCode)
            {
                bases[game] = app;
            }
        }

        var names = bases.ToDictionary(b => b.Key, b => string.IsNullOrEmpty(b.Value.Name) ? b.Key.TitleId : b.Value.Name);
        if (_library.Offers("titles"))
        {
            foreach (var title in await _library.TitlesAsync([], ct).ConfigureAwait(false))
            {
                var game = new RankedGame(title.Platform, title.TitleId);
                if (bases.ContainsKey(game))
                {
                    names[game] = title.Name;
                }
            }
        }

        if (await telemetry.RankingsAsync(names, (first, users) => DownloadsAsync(first, users, ct), ct).ConfigureAwait(false) is not { } found)
        {
            return null;
        }

        // The activity may be off since they were counted
        return (_activity is not null ? found : found with { Kinds = found.Kinds.Where(k => k.Key != "most-downloaded").ToDictionary() }, bases);
    }

    /// <summary>What these accounts downloaded since that day; <c>null</c> when the activity does not go back that far.</summary>
    private async Task<IReadOnlyList<RankedDownload>?> DownloadsAsync(DateOnly first, IReadOnlyCollection<string> users, CancellationToken ct)
    {
        var start = new DateTimeOffset(first, TimeOnly.MinValue, TimeSpan.Zero).ToUnixTimeSeconds();
        if (_activity is not { } store || Now() - start > _activityDays * 86400L)
        {
            return null;
        }

        var found = new List<RankedDownload>();
        foreach (var user in users)
        {
            foreach (var item in await store.ActivityAsync(user, start - 1, ct).ConfigureAwait(false))
            {
                if (item is { Kind: "download", Platform: { } platform, TitleId: { } title })
                {
                    found.Add(new RankedDownload(user, item.DeviceId, DateOnly.FromDateTime(DateTimeOffset.FromUnixTimeSeconds(item.Time).UtcDateTime), new RankedGame(platform, title)));
                }
            }
        }

        return found;
    }

    /// <summary>
    /// The rankings as this caller gets them (L-6.5-3), of the apps it may see (<paramref name="visible"/>): none without an account
    /// (L-5.10-55), nor of fewer than 3 games.
    /// </summary>
    private async Task<List<Section>> RankingSectionsAsync(Caller caller, List<App> visible, string? platform, List<string> languages, CancellationToken ct)
    {
        var sections = new List<Section>();
        if (caller.State == CallerState.Anonymous || await RankedAsync(ct).ConfigureAwait(false) is not var (found, bases))
        {
            return sections;
        }

        var seen = visible.Where(a => platform is null || a.Platform == platform).Select(a => a.Id).ToHashSet(StringComparer.Ordinal);
        foreach (var kind in TelemetryRules.Rankings)
        {
            var apps = (found.Kinds.GetValueOrDefault(kind) ?? [])
                .Select(g => bases.GetValueOrDefault(g)?.Id)
                .OfType<string>()
                .Where(seen.Contains)
                .Take(Rankings.MostApps)
                .ToList();
            if (apps.Count < Rankings.FewestApps)
            {
                continue;
            }

            var title = _rankingTitles.GetValueOrDefault(kind) ?? Rankings.Titles[kind];
            sections.Add(new Section
            {
                Id = "ranking-" + kind,
                Title = title.In(title.LanguageFor(languages, _language)),
                Apps = apps,
                Kind = kind,
                Period = kind == "most-installed" ? null : new SectionsSectionsPeriod { FirstWeek = found.FirstWeek, LastWeek = found.LastWeek },
                Calculated = found.Calculated,
            });
        }

        return sections;
    }
}
