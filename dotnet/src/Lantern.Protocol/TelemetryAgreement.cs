// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>Sections and uses of telemetry (SPEC.md § 5.10).</summary>
public sealed record TelemetryChoice
{
    /// <summary>The sections.</summary>
    public IReadOnlyList<string> Sections { get; init; } = [];

    /// <summary>The uses.</summary>
    public IReadOnlyList<string> Uses { get; init; } = [];

    /// <summary>With the use <c>history</c>, the days it is kept: <c>null</c> without a limit, which the screen says. 0 without that use.</summary>
    public long? HistoryDays { get; init; } = 0;

    /// <summary>
    /// With the use <c>rankings</c>, how many accounts a game needs to be in a list, which the screen says: at 1 or 2, that
    /// others may guess who plays (L-5.10-58). <c>null</c> without that use.
    /// </summary>
    public long? RankingsAccounts { get; init; }

    internal bool Has(string use) => Uses.Contains(use);

    internal JsonObject ToJson()
    {
        var o = new JsonObject { ["sections"] = TelemetryRules.Listed(Sections), ["uses"] = TelemetryRules.Listed(Uses) };
        if (HistoryDays != 0)
        {
            o["history_days"] = HistoryDays;
        }

        if (RankingsAccounts is { } accounts)
        {
            o["rankings_accounts"] = accounts;
        }

        return o;
    }
}

/// <summary>
/// What a user agreed to, for one server, one account and one app: what the app keeps (<see cref="ToJson"/>), and nobody
/// else's (L-5.10-13). A new one is that of a user who was never asked.
/// </summary>
/// <remarks>
/// <see cref="TelemetryPlan.Answered"/> makes it; <see cref="Without"/>, <see cref="Taking"/> and <see cref="Ended"/> give it
/// with less: it never grows otherwise. Forget it when the user signs out (§ 5.10): pairing again asks again.
/// </remarks>
public sealed record TelemetryAgreement
{
    /// <summary>The word drawn when they agreed; <c>null</c> before.</summary>
    public string? Consent { get; init; }

    /// <summary>What the screen named.</summary>
    public TelemetryChoice Told { get; init; } = new();

    /// <summary>What they accepted of it.</summary>
    public TelemetryChoice Accepted { get; init; } = new();

    /// <summary>
    /// The agreement once its user stopped these uses or sections: they are not asked again. Tell the server too, before
    /// anything else is sent: <see cref="LanternClient.StopTelemetryAsync"/> (L-5.10-11, L-5.10-12).
    /// </summary>
    public TelemetryAgreement Without(params IEnumerable<string> choices)
    {
        var stopped = choices.ToHashSet(StringComparer.Ordinal);
        var uses = Accepted.Uses.Where(u => !stopped.Contains(u)).ToList();
        return this with
        {
            Accepted = new TelemetryChoice
            {
                Sections = [.. Accepted.Sections.Where(s => !stopped.Contains(s))],
                Uses = uses,
                HistoryDays = uses.Contains("history") ? Accepted.HistoryDays : 0,
                RankingsAccounts = uses.Contains("rankings") ? Accepted.RankingsAccounts : null,
            },
        };
    }

    /// <summary>The agreement once its user stopped it all, here or elsewhere: the server's <c>410</c> says so (<see cref="ProblemKind.Gone"/>, L-5.10-32).</summary>
    public TelemetryAgreement Ended() => this with { Accepted = new TelemetryChoice() };

    /// <summary>The agreement with what its user stopped at the server, as the entry says: their own choice too (L-5.10-32).</summary>
    public TelemetryAgreement Taking(TelemetryEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return Without(entry.Stopped);
    }

    /// <summary>The agreement as JSON, to keep it on the device.</summary>
    public JsonObject ToJson()
    {
        var o = Accepted.ToJson();
        o["schema"] = Documents.Schema;
        o["told"] = Told.ToJson();
        if (Consent is not null)
        {
            o["consent"] = Consent;
        }

        return o;
    }

    /// <summary>Reads what <see cref="ToJson"/> wrote.</summary>
    /// <exception cref="NewerSchemaException">A newer version wrote it: nothing is agreed then, and it is not to be written over.</exception>
    /// <exception cref="DocumentException">It is not an agreement.</exception>
    public static TelemetryAgreement FromJson(JsonElement data, string where = "agreement")
    {
        if (data.ValueKind == JsonValueKind.Object && data.TryGetProperty("schema", out var schema) && TelemetryRules.Count(schema) is > Documents.Schema and { } newer)
        {
            throw new NewerSchemaException(where, newer);
        }

        var doc = TelemetryRules.Members(
            data, where, new("told", TelemetryRules.IsObject), new("schema", TelemetryRules.IsCount, false), new("consent", TelemetryRules.ConsentPattern(), false));
        var accepted = ChoiceOf(data, where, new TelemetryChoice());
        return new TelemetryAgreement
        {
            Consent = doc.TryGetValue("consent", out var consent) ? consent.GetString() : null,
            Told = ChoiceOf(doc["told"], where + ".told", accepted),
            Accepted = accepted,
        };
    }

    /// <summary>A choice; what it does not say of <c>history</c> and <c>rankings</c> is as in <paramref name="otherwise"/>.</summary>
    private static TelemetryChoice ChoiceOf(JsonElement data, string where, TelemetryChoice otherwise)
    {
        var doc = TelemetryRules.Members(
            data,
            where,
            new("sections", TelemetryRules.IsList),
            new("uses", TelemetryRules.IsList),
            new("history_days", v => v.ValueKind == JsonValueKind.Null || TelemetryRules.IsCount(v), false),
            new("rankings_accounts", TelemetryRules.IsPositive, false));
        return new TelemetryChoice
        {
            Sections = TelemetryRules.Words(doc["sections"], where + ".sections"),
            Uses = TelemetryRules.Words(doc["uses"], where + ".uses"),
            HistoryDays = doc.TryGetValue("history_days", out var days) ? TelemetryRules.Count(days) : otherwise.HistoryDays,
            RankingsAccounts = doc.TryGetValue("rankings_accounts", out var accounts) ? TelemetryRules.Count(accounts) : otherwise.RankingsAccounts,
        };
    }
}

/// <summary>
/// What an app read of its console. A section that it could not read stays <c>null</c>, which says that it is not known; one
/// with nothing in it is an empty list (L-5.10-16).
/// </summary>
public sealed record TelemetryContent
{
    /// <summary>The console's system.</summary>
    public TelemetrySystem? System { get; init; }

    /// <summary>The games, updates and add-ons installed.</summary>
    public IReadOnlyList<TelemetryApp>? Apps { get; init; }

    /// <summary>The homebrew installed.</summary>
    public IReadOnlyList<TelemetryHomebrew>? Homebrew { get; init; }

    /// <summary>The minutes by game and by week, all the users of the console together.</summary>
    public TelemetryPlay? Play { get; init; }

    /// <summary>How fast the console downloads from this server and what slows it: <see cref="Lantern.Transfers.Section"/> makes it.</summary>
    public TelemetryTransfers? Transfers { get; init; }
}

/// <summary>What to ask the user of telemetry, and what may leave: <see cref="TelemetryRules.PlanOf"/> makes it.</summary>
public sealed class TelemetryPlan
{
    internal TelemetryPlan(TelemetryAgreement agreed) => Agreed = agreed;

    /// <summary>The agreement it was made from.</summary>
    public TelemetryAgreement Agreed { get; }

    /// <summary>What to ask the user; <c>null</c> when there is nothing to.</summary>
    public TelemetryChoice? Ask { get; internal init; }

    /// <summary>What may leave; <c>null</c> when nothing may.</summary>
    public TelemetryChoice? Send { get; internal init; }

    /// <summary>The sections the server wants that the user was asked for and refused.</summary>
    public IReadOnlyList<string> Refused { get; internal init; } = [];

    /// <summary>
    /// The agreement once the user answered what <see cref="Ask"/> named: with <paramref name="sections"/> and
    /// <paramref name="uses"/>, what they accepted of it; with neither, they refused, and are not asked again (L-5.10-9).
    /// What they agreed to before stands.
    /// </summary>
    /// <remarks>
    /// The screen names the server, each section, each use, how long a history is kept, who reads it, and for the rankings that
    /// every user sees them and how many accounts a game needs (L-5.10-58); no choice is shown as already made; and refusing is
    /// on it too, in one act, with the same weight (L-5.10-6 to L-5.10-8).
    /// </remarks>
    /// <param name="sections">The sections they accepted.</param>
    /// <param name="uses">The uses they accepted.</param>
    /// <param name="entropy">Fills the random bytes of a new <c>consent</c>: the system's by default.</param>
    /// <exception cref="DocumentException">There was nothing to ask, or this is not what they were asked.</exception>
    public TelemetryAgreement Answered(IReadOnlyList<string> sections, IReadOnlyList<string> uses, Action<Span<byte>>? entropy = null)
    {
        ArgumentNullException.ThrowIfNull(sections);
        ArgumentNullException.ThrowIfNull(uses);
        if (Ask is not { } ask)
        {
            throw new DocumentException("agreement", "there was nothing to ask");
        }

        if (sections.Except(ask.Sections).Any() || uses.Except(ask.Uses).Any())
        {
            throw new DocumentException("agreement", "only what the user was asked can be agreed to");
        }

        TelemetryChoice Add(TelemetryChoice old, IReadOnlyList<string> newSections, IReadOnlyList<string> newUses) => new()
        {
            Sections = TelemetryRules.Common(TelemetryRules.Sections, old.Sections.Concat(newSections)),
            Uses = TelemetryRules.Common(TelemetryRules.Uses, old.Uses.Concat(newUses)),
            HistoryDays = newUses.Contains("history") ? ask.HistoryDays : old.HistoryDays,
            RankingsAccounts = newUses.Contains("rankings") ? ask.RankingsAccounts : old.RankingsAccounts,
        };

        return new TelemetryAgreement
        {
            // Drawn each time they agree to something, and only then (L-5.10-14)
            Consent = sections.Count > 0 || uses.Count > 0 ? TelemetryRules.Draw(entropy) : Agreed.Consent,
            Told = Add(Agreed.Told, ask.Sections, ask.Uses),
            Accepted = Add(Agreed.Accepted, sections, uses),
        };
    }

    /// <summary>
    /// The document to send, of what the plan lets leave and of nothing else: a section of <paramref name="content"/> that its
    /// user did not agree to, or that the server does not want, is left out, and so is a field that SPEC.md § 5.10 does not
    /// define. <c>null</c> when nothing may be sent.
    /// </summary>
    /// <remarks>
    /// Never put in it a day or an hour, a user's name or which user played, a serial number, an address, a region, a
    /// language or the space left (L-5.10-18).
    /// </remarks>
    /// <exception cref="DocumentException">A server would refuse it.</exception>
    public Telemetry? Document(ClientApp app, TelemetryContent content)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(content);
        if (Send is not { } send)
        {
            return null;
        }

        var history = send.Has("history");
        T? Agreed<T>(string section, T? value)
            where T : class => send.Sections.Contains(section) ? value : null;
        return Check(new Telemetry
        {
            Schema = Documents.Schema,
            Consent = this.Agreed.Consent!,
            Uses = send.Uses,
            HistoryDays = history ? send.HistoryDays : null,
            RankingsAccounts = send.RankingsAccounts,
            Nulls = history && send.HistoryDays is null ? new HashSet<string> { "history_days" } : new HashSet<string>(),
            Refused = Refused,
            App = app,
            System = Agreed("system", content.System),
            Apps = Agreed("apps", content.Apps),
            Homebrew = Agreed("homebrew", content.Homebrew),
            Play = Agreed("play", content.Play),
            Transfers = Agreed("transfers", content.Transfers),
        });
    }

    /// <summary>
    /// A document as it may leave: checked again against the agreement and what the server announces, and without what
    /// SPEC.md § 5.10 does not define. The client does it for each document it sends.
    /// </summary>
    /// <exception cref="DocumentException">Nothing may be sent, the document goes beyond what was agreed to, or a server would refuse it.</exception>
    public Telemetry Check(Telemetry document)
    {
        ArgumentNullException.ThrowIfNull(document);
        if (Send is not { } send)
        {
            throw new DocumentException("telemetry", "none leaves: the server does not offer it, or its user did not agree");
        }

        var doc = TelemetryRules.Read(LanternJson.Load(Encoding.UTF8.GetBytes(document.ToJson().ToJsonString()), new LoadOptions { Where = "telemetry" }));
        doc["schema"] = Documents.Schema;
        var made = Telemetry.FromJson(JsonSerializer.SerializeToElement(doc), "telemetry");
        return made.Consent != Agreed.Consent
            || made.Uses.Except(send.Uses).Any()
            || (made.Uses.Contains("history") && TelemetryRules.Longer(made.HistoryDays, send.HistoryDays))
            || (made.Uses.Contains("rankings") && made.RankingsAccounts != send.RankingsAccounts)
            || TelemetryRules.Sections.Any(s => doc.ContainsKey(s) && !(send.Sections.Contains(s) && TelemetryRules.Needed(made.Uses).Contains(s)))
                ? throw new DocumentException("telemetry", "not what its user agreed to: make it with TelemetryPlan.Document")
                : made;
    }
}
