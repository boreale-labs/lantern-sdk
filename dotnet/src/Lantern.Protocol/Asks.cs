// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>
/// What a client reads of <c>asks</c> (SPEC.md § 5.10): the choices of telemetry that the server requires and those it
/// proposes, among the ones this version knows, in the specification's order.
/// </summary>
/// <param name="Required">The sections and uses without which no device uses the server.</param>
/// <param name="Proposed">Those a client may show as made, saying that the server proposes them.</param>
/// <param name="Older">Whether the server requires a choice that this version does not know, in telemetry or in a member that came later (L-5.10-71).</param>
public sealed record AsksRead(IReadOnlyList<string> Required, IReadOnlyList<string> Proposed, bool Older);

/// <summary>
/// What a client asks before the code, where the server requires something (L-5.10-69). It marks and locks the lines of
/// <see cref="Required"/>, saying that to refuse one is not to use this server; the lines of <see cref="Proposed"/> may start
/// at "Yes", saying that the server proposes them; those of <see cref="Optional"/> start at "No", as before.
/// </summary>
public sealed record AsksScreen
{
    /// <summary>The required choices to ask for.</summary>
    public required IReadOnlyList<string> Required { get; init; }

    /// <summary>The required sections that this app does not read: they are not asked, and are no refusal.</summary>
    public required IReadOnlyList<string> Unread { get; init; }

    /// <summary>The choices the server proposes.</summary>
    public required IReadOnlyList<string> Proposed { get; init; }

    /// <summary>The others.</summary>
    public required IReadOnlyList<string> Optional { get; init; }

    /// <summary>Whether the choice <c>history</c> is on the screen: <see cref="HistoryDays"/> counts only then.</summary>
    public bool History { get; init; }

    /// <summary>With <see cref="History"/>, the days a history is kept; <c>null</c> without a limit, which the screen says.</summary>
    public long? HistoryDays { get; init; }

    /// <summary>With the choice <c>rankings</c>, how many accounts a game needs to be in a list (absent in <c>asks</c>, 1: L-5.10-47); <c>null</c> without it.</summary>
    public long? RankingsAccounts { get; init; }

    /// <summary>As the specification's vectors write it (<c>vectors/asks.json</c>).</summary>
    public JsonObject ToJson()
    {
        static JsonArray List(IReadOnlyList<string> some) => new([.. some.Select(c => (JsonNode)c)]);
        var o = new JsonObject
        {
            ["required"] = List(Required),
            ["unread"] = List(Unread),
            ["proposed"] = List(Proposed),
            ["optional"] = List(Optional),
        };
        if (History)
        {
            o["history_days"] = HistoryDays is { } days ? JsonValue.Create(days) : null;
        }

        if (RankingsAccounts is { } accounts)
        {
            o["rankings_accounts"] = accounts;
        }

        return o;
    }
}

/// <summary>What a client does before it asks for a code (L-5.10-69 to L-5.10-72).</summary>
/// <param name="Screen">What to ask first; <c>null</c> where the server requires nothing and the client asks once paired, as before.</param>
/// <param name="Pair">Whether it asks for a code now.</param>
/// <param name="Agreed">What it sends with the request (<see cref="PairOptions.Agreed"/>); <c>null</c> for nothing.</param>
/// <param name="Why">
/// Why it never will: <c>older</c> (the server requires a choice that this version does not know: say that the app is older
/// than what this server asks) or <c>refused</c> (its user refused a required choice: no code is asked for, and nothing is
/// sent, L-5.10-70); <c>null</c> otherwise.
/// </param>
public sealed record PairingPlan(AsksScreen? Screen, bool Pair, IReadOnlyList<string>? Agreed = null, string? Why = null);

/// <summary>What a client shows while a device pairs (L-5.2-21).</summary>
/// <param name="State">One of <see cref="AsksRules.PairingStates"/>, to say in words.</param>
/// <param name="Left">The seconds left to the code; <c>null</c> once it is over.</param>
public sealed record PairingProgress(string State, int? Left = null)
{
    /// <summary>Whether the client stops polling: it says which end it was, and offers a new code.</summary>
    public bool Over => State is not ("waiting" or "seen");
}

/// <summary>
/// What a server asks for (SPEC.md § 5.10), and where a pairing stands (§ 5.2), on the client's side, with no input or
/// output. A server's owner may propose a choice of telemetry, a section or a use, or require it: the handshake says so to
/// every caller in <c>asks</c>, before any token. A client then asks its user before it asks for a code
/// (<see cref="Plan(Asks?, IEnumerable{string}, IEnumerable{string}?)"/>), and shows where the pairing stands while the code
/// is on the screen (<see cref="Pairing.Progress"/>, by the rule of <see cref="State"/>).
/// </summary>
public static class AsksRules
{
    /// <summary>The longest life of a code, in seconds (SPEC.md § 5.2): an <c>expires</c> beyond it is not read.</summary>
    public const int CodeLife = 600;

    /// <summary>The states a client shows while a device pairs: the first two while it waits, the others once it is over.</summary>
    public static IReadOnlyList<string> PairingStates { get; } = ["waiting", "seen", "paired", "refused", "expired", "ended"];

    private static readonly string[] Known = [.. TelemetryRules.Sections, .. TelemetryRules.Uses];

    /// <summary>
    /// <c>asks</c> as a client reads it, from the handshake's (<see cref="Handshake.Asks"/>) or from a problem's
    /// (<see cref="ProblemException.Asks"/>); nothing is asked where it is <c>null</c>. What is not known and not required is
    /// skipped.
    /// </summary>
    public static AsksRead Read(Asks? asks) => Read(asks?.ToJson());

    /// <summary><see cref="Read(Asks?)"/> for a document read without its model: what is not a list requires nothing.</summary>
    public static AsksRead Read(JsonNode? asks)
    {
        List<string> required = [];
        List<string> proposed = [];
        var older = false;
        foreach (var (member, said) in asks as JsonObject ?? [])
        {
            var wanted = (said as JsonObject)?["required"];
            if (member != "telemetry" || said is not JsonObject telemetry)
            {
                older = older || Truthy(wanted);
                continue;
            }

            var needed = Strings(wanted);
            var offeredToo = Strings(telemetry["proposed"]);
            List<string> named = [.. Strings(telemetry["sections"]), .. Strings(telemetry["uses"])];
            List<string> offered = [.. Known.Where(named.Contains)];
            older = older || needed.Exists(c => !Known.Contains(c));
            required = [.. offered.Where(needed.Contains)];
            proposed = [.. offered.Where(c => offeredToo.Contains(c) && !needed.Contains(c))];
        }

        return new AsksRead(required, proposed, older);
    }

    /// <summary>
    /// The plan, from the handshake's <c>asks</c> (<c>null</c>: absent), the sections its app reads, and its user's answer on
    /// the screen: the choices they accepted, an empty list when they refused, <c>null</c> while they have not answered.
    /// Nothing is agreed to before the act that closes the screen (L-5.10-7), and <see cref="PairingPlan.Agreed"/> is sent
    /// only after it, to a server that requires something (L-5.10-72).
    /// </summary>
    public static PairingPlan Plan(Asks? asks, IEnumerable<string> reads, IEnumerable<string>? answer = null) =>
        Plan(asks?.ToJson(), reads, answer);

    /// <summary><see cref="Plan(Asks?, IEnumerable{string}, IEnumerable{string}?)"/> for a document read without its model.</summary>
    public static PairingPlan Plan(JsonNode? asks, IEnumerable<string> reads, IEnumerable<string>? answer = null)
    {
        ArgumentNullException.ThrowIfNull(reads);
        var said = Read(asks);
        if (said.Older)
        {
            return new PairingPlan(null, false, null, "older");
        }

        if (said.Required.Count == 0)
        {
            return new PairingPlan(null, true);
        }

        var telemetry = (asks as JsonObject)?["telemetry"] as JsonObject ?? [];
        var sections = Strings(telemetry["sections"]);
        var uses = Strings(telemetry["uses"]);
        var read = reads.ToHashSet(StringComparer.Ordinal);
        List<string> mine = [.. Known.Where(c => (sections.Contains(c) && read.Contains(c)) || uses.Contains(c))];
        List<string> needed = [.. said.Required.Where(mine.Contains)];
        var screen = new AsksScreen
        {
            Required = needed,
            Unread = [.. said.Required.Where(c => !mine.Contains(c))],
            Proposed = [.. said.Proposed.Where(mine.Contains)],
            Optional = [.. mine.Where(c => !said.Required.Contains(c) && !said.Proposed.Contains(c))],
            History = mine.Contains("history"),
            HistoryDays = mine.Contains("history") ? Whole(telemetry["history_days"]) : null, // null: without a limit, which the screen says
            RankingsAccounts = mine.Contains("rankings") ? Whole(telemetry["rankings_accounts"]) is >= 1 and var accounts ? accounts : 1 : null,
        };
        if (answer is null)
        {
            return new PairingPlan(screen, false);
        }

        var accepted = answer.ToHashSet(StringComparer.Ordinal);
        return needed.TrueForAll(accepted.Contains)
            ? new PairingPlan(screen, true, needed)
            : new PairingPlan(screen, false, null, "refused");
    }

    /// <summary><see cref="Plan(Asks?, IEnumerable{string}, IEnumerable{string}?)"/> for the handshake a client read, with or without a token.</summary>
    public static PairingPlan PlanOf(Handshake hello, IEnumerable<string> reads, IEnumerable<string>? answer = null)
    {
        ArgumentNullException.ThrowIfNull(hello);
        return Plan(hello.Asks, reads, answer);
    }

    /// <summary>
    /// What a client shows from a poll's <paramref name="status"/> and its body (<paramref name="doc"/>, <c>null</c> without
    /// one), and <paramref name="left"/>, the seconds it counts itself since the last <c>expires</c> it read (L-5.2-19 to
    /// L-5.2-21). A <c>202</c> without a body, or with a state that this version does not know, is <c>waiting</c>; an
    /// <c>expires</c> that cannot be (not 0 to 600) is not read, and the client keeps its own count. A <c>410</c> says
    /// <c>refused</c> or <c>expired</c> when the server told, <c>ended</c> otherwise.
    /// </summary>
    public static PairingProgress State(int status, JsonNode? doc = null, int? left = null)
    {
        var said = doc as JsonObject ?? [];
        if (status == 200)
        {
            return new PairingProgress("paired");
        }

        if (status == 410)
        {
            return new PairingProgress(Word(said["pairing"]) is ("refused" or "expired") and var how ? how : "ended");
        }

        if (Whole(said["expires"]) is >= 0 and <= CodeLife and var seconds)
        {
            left = (int)seconds;
        }

        return left is <= 0
            ? new PairingProgress("expired")
            : new PairingProgress(Word(said["state"]) == "seen" ? "seen" : "waiting", left);
    }

    private static List<string> Strings(JsonNode? value) =>
        value is JsonArray list ? [.. list.Select(Word).OfType<string>()] : [];

    private static string? Word(JsonNode? value) =>
        value is JsonValue v && v.GetValueKind() == JsonValueKind.String ? v.GetValue<string>() : null;

    /// <summary>A whole number, as JSON writes one: <c>null</c> for anything else, a number with a fraction too.</summary>
    private static long? Whole(JsonNode? value) =>
        value is JsonValue v && v.GetValueKind() == JsonValueKind.Number && long.TryParse(v.ToJsonString(), System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture, out var n)
            ? n
            : null;

    /// <summary>Whether a <c>required</c> that this version cannot read asks for something: anything but nothing.</summary>
    private static bool Truthy(JsonNode? value) => value switch
    {
        null => false,
        JsonArray list => list.Count > 0,
        JsonObject o => o.Count > 0,
        JsonValue v => v.GetValueKind() switch
        {
            JsonValueKind.False or JsonValueKind.Null => false,
            JsonValueKind.String => v.GetValue<string>().Length > 0,
            JsonValueKind.Number => v.ToJsonString() is not ("0" or "0.0" or "-0"),
            _ => true,
        },
        _ => true,
    };
}
