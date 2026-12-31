// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// The routes of telemetry (SPEC.md § 5.10): the caller's account's, and nobody else's (L-5.10-25). A platform named keeps
/// nothing out of what they list, give or erase: a person stops from any of their devices.
/// </summary>
public sealed partial class LanternServer
{
    private readonly TelemetryRecords? _telemetry;

    /// <summary>What the accounts' consoles said of themselves, for the server's own pages; <c>null</c> without <see cref="ServerOptions.Telemetry"/>.</summary>
    public TelemetryRecords? Telemetry => _telemetry;

    private TelemetryRecords TelemetryOf() => _telemetry ?? throw NotOffered;

    /// <summary>
    /// <see cref="Offered"/>, for a family that depends on what a store holds too: telemetry turned off stays above 0 while some
    /// is kept (L-5.10-5). It does too when the store fails, for the route to say so.
    /// </summary>
    private async Task<bool> OfferedAsync(string family, CancellationToken ct)
    {
        if (family != "telemetry" || _telemetry is null)
        {
            return Offered(family);
        }

        try
        {
            return await _telemetry.OfferedAsync(ct).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Whatever the store fails with
        catch (Exception) when (!ct.IsCancellationRequested)
#pragma warning restore CA1031
        {
            return true;
        }
    }

    private async Task<bool> MayAsync(Caller caller, string family, CancellationToken ct) =>
        Allows(caller, ScopeOfFamily(family)) && (family != "sections" || SectionsFor(caller)) && (family is not ("offline" or "groups") || HasAKey(caller)) && await OfferedAsync(family, ct).ConfigureAwait(false);

    // What the server asks for (SPEC.md § 5.10).

    private ServerProblemException AgreementRequired(string detail) => ServerProblemException.AgreementRequired(detail, CurrentAsks());

    /// <summary>
    /// Whether the caller's device is held to what the server requires (L-5.10-75): it no longer meets it, and is past what
    /// L-5.10-77, L-5.10-82 and L-5.10-83 give it. For the server's own pages.
    /// </summary>
    public async Task<bool> HeldAsync(Caller caller, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return _telemetry is { } records && caller is { Name: { } name, DeviceId: { } device, Paired: { } paired }
            && records.Settings.Required.Count > 0
            && await records.HoldsAsync(name, device, paired, caller.Scopes.Contains("account"), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Answers the <c>403</c> of a held device, for every route but the handshake's, the account's (SPEC.md § 5.8) and
    /// telemetry's: there its user sees what the server has, agrees again, erases it or signs out.
    /// </summary>
    private async Task HoldAsync(Caller caller, string family, CancellationToken ct)
    {
        if (family is "telemetry" or "account" or "account.read" or "sign_out")
        {
            return;
        }

        if (await HeldAsync(caller, ct).ConfigureAwait(false))
        {
            throw AgreementRequired("This device no longer shares what this server requires.");
        }
    }

    /// <summary>The devices, of an account or of every one, that the server holds now: for its own pages.</summary>
    public async Task<IReadOnlyList<TokenRecord>> HeldDevicesAsync(string? account = null, CancellationToken cancellationToken = default)
    {
        if (_gate is not { } gate || _telemetry is not { } records || records.Settings.Required.Count == 0)
        {
            return [];
        }

        var now = Now();
        var found = new List<TokenRecord>();
        foreach (var (_, device) in await gate.Auth.Tokens.ListAsync(cancellationToken).ConfigureAwait(false))
        {
            if ((account is not null && device.Account != account) || (device.Expires is { } expires && now >= expires))
            {
                continue;
            }

            var owner = await gate.Auth.Accounts.AccountAsync(device.Account, cancellationToken).ConfigureAwait(false);
            var scoped = owner is not null && device.Scopes.Contains("account") && owner.Scopes.Contains("account");
            if (await records.HoldsAsync(device.Account, device.Id, device.Created, scoped, cancellationToken).ConfigureAwait(false))
            {
                found.Add(device);
            }
        }

        return found;
    }

    private static TelemetryKey TelemetryKeyOf(Caller caller, string console, string homebrew) =>
        TelemetryRules.ConsoleIdPattern().IsMatch(console) && Vocabulary.IsHomebrewId(homebrew)
            ? new TelemetryKey(Owner(caller), console, homebrew)
            : throw ServerProblemException.BadRequest("A console's id is 22 to 64 letters, digits, _ and -, and an app's is a homebrew's (SPEC.md § 5.10).");

    private static ServerProblemException NoTelemetry => ServerProblemException.NotFound("Nothing is kept of this console for this app.");

    /// <summary><c>GET</c> and <c>DELETE &lt;base&gt;/v1/telemetry</c>.</summary>
    private async Task<ServerReply> TelemetryRouteAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        var (records, user) = (TelemetryOf(), Owner(caller));
        if (request.Method == "DELETE")
        {
            await records.StopAllAsync(user, ct).ConfigureAwait(false);
            return NoContent(request);
        }

        var entries = await records.EntriesAsync(user, cancellationToken: ct).ConfigureAwait(false);
        var page = AdminPage(q, entries, e => [-e.Seq], Listings.ScopeOf(new JsonArray("telemetry", user)));
        return JsonReply(request, 200, new JsonObject
        {
            ["schema"] = Documents.Schema,
            ["items"] = new JsonArray([.. page.Items.Select(records.Listed)]),
            ["total"] = page.Total,
            ["next"] = page.Next,
        });
    }

    /// <summary><c>GET</c>, <c>PUT</c> and <c>DELETE &lt;base&gt;/v1/telemetry/{console}/{homebrew}</c>.</summary>
    private async Task<ServerReply> TelemetryOneAsync(ServerRequest request, Caller caller, string console, string homebrew, CancellationToken ct)
    {
        var q = Query(request);
        var records = TelemetryOf();
        var key = TelemetryKeyOf(caller, console, homebrew);
        switch (request.Method)
        {
            case "DELETE":
                await records.StopAsync(key, ct).ConfigureAwait(false);
                return NoContent(request);
            case "PUT":
                return await TelemetryPutAsync(request, caller, q, key, ct).ConfigureAwait(false);
        }

        var (entry, kept) = await records.EntryAsync(key, null, ct).ConfigureAwait(false) ?? throw NoTelemetry;
        var document = kept.ToJson();
        if (caller.RatingCap is not null)
        {
            // As the account's activity (L-5.10-26)
            var hider = await HiderAsync(caller, ct).ConfigureAwait(false);
            foreach (var titles in new[] { document["apps"], document["play"]?["titles"] }.OfType<JsonArray>())
            {
                titles.RemoveAll(t => hider.Hides(entry.Platform, (string)t!["title_id"]!));
            }
        }

        var shown = records.Listed(entry);
        shown["schema"] = Documents.Schema;
        shown["telemetry"] = document;
        return JsonReply(request, 200, shown);
    }

    private async Task<ServerReply> TelemetryPutAsync(ServerRequest request, Caller caller, Dictionary<string, string> q, TelemetryKey key, CancellationToken ct)
    {
        var records = TelemetryOf();
        var platform = PlatformOf(request, q, required: true) ?? string.Empty;
        var raw = DocumentOf(request, records.Settings.Size);
        JsonObject document;
        try
        {
            document = TelemetryRules.Read(raw);
        }
        catch (DocumentException error)
        {
            // It says which field, and nothing of what it held
            throw ServerProblemException.BadRequest("Not a telemetry document: " + error.Message + ".");
        }

        var device = caller.DeviceId ?? string.Empty;
        var (entry, first) = await records.PutAsync(
            new StoredTelemetry(key, platform, string.Empty, 0, string.IsNullOrEmpty(caller.Device) ? device : caller.Device, device), document, ct).ConfigureAwait(false);
        var shown = records.Listed(entry);
        shown["schema"] = Documents.Schema;
        return JsonReply(request, first ? 201 : 200, shown);
    }

    /// <summary><c>DELETE &lt;base&gt;/v1/telemetry/{console}/{homebrew}/{choice}</c>, a use or a section.</summary>
    private async Task<ServerReply> TelemetryChoiceAsync(ServerRequest request, Caller caller, string console, string homebrew, string choice, CancellationToken ct)
    {
        Query(request);
        var key = TelemetryKeyOf(caller, console, homebrew);
        if (!TelemetryRules.Uses.Contains(choice) && !TelemetryRules.Sections.Contains(choice))
        {
            throw ServerProblemException.NotFound("Neither a use nor a section of telemetry.");
        }

        return await TelemetryOf().StopChoiceAsync(key, choice, ct).ConfigureAwait(false) ? NoContent(request) : throw NoTelemetry;
    }
}
