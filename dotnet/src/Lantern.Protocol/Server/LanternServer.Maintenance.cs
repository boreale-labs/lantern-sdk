// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>What a maintenance of the server closes, and what it says of itself (SPEC.md § 4.4).</summary>
public sealed partial class LanternServer
{
    /// <summary>What the server's owner plans, starts and ends (SPEC.md § 4.4).</summary>
    public ServerMaintenance Maintenance { get; }

    /// <summary>
    /// For the routes an application adds beside the server's, once it checked the caller and before it answers: <c>null</c> when
    /// <paramref name="family"/> (one of the handshake's features) goes on, else the answer to give, the 503 of a maintenance
    /// (L-4.4-3) or the 401 of a token the server does not know. The server does it for its own routes.
    /// </summary>
    /// <param name="request">The request, without its body.</param>
    /// <param name="family">The family the route belongs to.</param>
    /// <param name="file">The id of the file about to be sent, if any: it goes on when it was begun before the maintenance (L-4.4-10).</param>
    /// <param name="length">How many of its bytes.</param>
    /// <param name="cancellationToken">Gives it up.</param>
    public async Task<ServerReply?> CheckOpenAsync(
        ServerRequest request, string family, string? file = null, long length = 0, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(family);
        Maintenance.Follow();
        ServerReply reply;
        try
        {
            var caller = await CallerOfAsync(request, cancellationToken, signed: false).ConfigureAwait(false);
            await OpenAsync(request, caller, family, file, length, cancellationToken).ConfigureAwait(false);
            return null;
        }
        catch (ServerProblemException problem)
        {
            reply = ProblemReply(request, problem);
        }

        Decorate(request, reply);
        return reply;
    }

    private void AnnounceMaintenance(bool active, TimeSpan spread)
    {
        try
        {
            Record("maintenance", new JsonObject { ["active"] = active, ["spread"] = (long)spread.TotalSeconds });
        }
#pragma warning disable CA1031 // Events that cannot be written neither end nor keep a maintenance
        catch (Exception error)
#pragma warning restore CA1031
        {
            _onError?.Invoke(new ServerRequest("EVENT", Base + "/v1/events"), error);
        }
    }

    private static bool GoesOn(PlannedMaintenance planned, Caller caller, string family) =>
        (planned.Admin && caller.Scopes.Contains("admin")) || planned.Open.Contains(family);

    /// <summary>Whether a maintenance under way closes the family to this caller.</summary>
    private bool Closes(Caller caller, string family) =>
        Maintenance.Active && Maintenance.Planned is { } planned && !GoesOn(planned, caller, family);

    /// <summary>
    /// The handshake's <c>maintenance</c> as this caller reads it (<c>null</c>: nothing to say), and its text's language. To who
    /// is offered nothing beyond pairing, only that one is under way (L-4.4-6).
    /// </summary>
    private async Task<(Maintenance? Said, string? Language)> MaintenanceForAsync(
        Caller caller, IReadOnlyList<string> languages, Dictionary<string, long>? features, CancellationToken ct)
    {
        if (Maintenance.Document() is not var (planned, said))
        {
            return (null, null);
        }

        features ??= await FeaturesAsync(caller, ct).ConfigureAwait(false);
        string[] offered = [.. Vocabulary.Families.Where(f => features[f] > 0)];
        if (!Array.Exists(offered, f => f is not ("pairing" or "signatures")))
        {
            return (said.Active ? new Maintenance { Active = true, Retry = said.Retry } : null, null);
        }

        var language = planned.Text?.LanguageFor(languages, _language);
        return (new Maintenance
        {
            Active = said.Active,
            Start = said.Start,
            End = said.End,
            Text = language is null ? null : planned.Text!.In(language),
            Open = said.Active ? [.. offered.Where(f => GoesOn(planned, caller, f))] : null,
            Retry = said.Retry,
        }, language);
    }

    /// <summary>Throws the 503 of a maintenance that closes the family to this caller (L-4.4-3), but for a file begun before.</summary>
    private async Task OpenAsync(ServerRequest request, Caller caller, string family, string? file, long length, CancellationToken ct)
    {
        if (file is not null)
        {
            var who = SlotKey(request);
            if (!Maintenance.Active)
            {
                if (length > 0)
                {
                    Maintenance.Reads(who, file, length);
                }

                return;
            }

            if (Maintenance.Begun(who, file))
            {
                return;
            }
        }

        if (Closes(caller, family))
        {
            var (said, language) = await MaintenanceForAsync(caller, Languages(request), null, ct).ConfigureAwait(false);
            if (said is { Active: true }) // or it has just ended
            {
                throw ServerProblemException.InMaintenance(said, language);
            }
        }
    }

    /// <summary>The features the handshake says to this caller (SPEC.md § 4.2).</summary>
    private async Task<Dictionary<string, long>> FeaturesAsync(Caller caller, CancellationToken ct)
    {
        var features = Vocabulary.Families.ToDictionary(f => f, _ => 0L, StringComparer.Ordinal);

        // A family is offered to the callers that hold its scope (SPEC.md § 4.2).
        foreach (var family in OfferedFamilies)
        {
            if (await MayAsync(caller, family, ct).ConfigureAwait(false))
            {
                features[family] = Documents.Schema;
            }
        }

        // Whoever reaches the server may pair, with a key (SPEC.md § 4.2).
        if (_gate is not null)
        {
            features["pairing"] = Documents.Schema;
            features["signatures"] = Documents.Schema;
        }

        return features;
    }
}
