// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>
/// Telemetry (SPEC.md § 5.10): what this console says of itself, once its user agreed; <see cref="PlanTelemetryAsync"/> says
/// what to ask them first. All of it is under the scope <c>account</c>.
/// </summary>
public sealed partial class LanternClient
{
    /// <summary>The address of a console and an app, or of a choice of theirs.</summary>
    private static string TelemetryPath(string console, string homebrew, string? choice = null)
    {
        ArgumentNullException.ThrowIfNull(console);
        ArgumentNullException.ThrowIfNull(homebrew);
        if (!TelemetryRules.ConsoleIdPattern().IsMatch(console))
        {
            throw new DocumentException("console", "a console's id is 22 to 64 letters, digits, '_' and '-': see TelemetryRules.NewConsoleId");
        }

        if (!Vocabulary.IsHomebrewId(homebrew))
        {
            throw new DocumentException("homebrew", "not a homebrew's id");
        }

        if (choice is not null && !TelemetryRules.Uses.Contains(choice) && !TelemetryRules.Sections.Contains(choice))
        {
            throw new DocumentException("choice", "neither a use nor a section of telemetry");
        }

        return "/telemetry/" + console + "/" + homebrew + (choice is null ? string.Empty : "/" + choice);
    }

    /// <summary>
    /// What to ask the user and what may be sent, by what this server announces (its handshake is read when it was not) and by
    /// the agreement the app kept, <c>null</c> before the first.
    /// </summary>
    public async Task<TelemetryPlan> PlanTelemetryAsync(TelemetryAgreement? agreed = null, CancellationToken cancellationToken = default) =>
        TelemetryRules.PlanOf(Hello ?? await HandshakeAsync(cancellationToken).ConfigureAwait(false), agreed);

    /// <summary>What the server keeps of the account's consoles, without the documents, the last received first.</summary>
    public Task<TelemetryEntries> TelemetryAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        GetAsync(AdminCall("telemetry", "/telemetry", list ?? new AdminList()), TelemetryEntries.FromJson, cancellationToken);

    /// <summary>Every entry of the account's telemetry, page by page, as they come.</summary>
    public IAsyncEnumerable<TelemetryEntry> AllTelemetryAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        AdminPages<TelemetryEntries, TelemetryEntry>("telemetry", list ?? new AdminList(), (l, c) => TelemetryAsync(l, c), p => (p.Items, p.Next), cancellationToken);

    /// <summary>What the server keeps of a console for an app, its document in <see cref="TelemetryEntry.Telemetry"/>.</summary>
    /// <exception cref="ProblemException"><see cref="ProblemKind.NotFound"/>: there is none.</exception>
    public Task<TelemetryEntry> TelemetryEntryAsync(string console, string homebrew, CancellationToken cancellationToken = default) =>
        GetAsync(new Call("telemetry", TelemetryPath(console, homebrew)), TelemetryEntry.FromJson, cancellationToken);

    /// <summary>
    /// Sends a document that <see cref="TelemetryPlan.Document"/> made, in place of the last one: once a day at most, unless
    /// its user changed a choice (L-5.10-24). Nothing leaves when the server does not announce telemetry, for more than
    /// <paramref name="agreed"/> holds, nor above <c>limits.telemetry_size</c>.
    /// </summary>
    /// <remarks>
    /// Keep <see cref="TelemetryAgreement.Taking"/> of the entry: what its user stopped elsewhere is their choice here too. A
    /// <see cref="ProblemKind.Gone"/> says that they stopped it all: keep <see cref="TelemetryAgreement.Ended"/>, and do not
    /// ask again (L-5.10-32).
    /// </remarks>
    /// <param name="console">The console's id (<see cref="TelemetryRules.NewConsoleId"/>), kept with the agreement.</param>
    /// <param name="homebrew">The id of the app that sends.</param>
    /// <param name="document">The document.</param>
    /// <param name="agreed">What its user agreed to.</param>
    /// <param name="platform">The platform, the client's by default: one is needed.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <exception cref="DocumentException">It may not leave: nothing was sent.</exception>
    public async Task<TelemetryEntry> SendTelemetryAsync(
        string console, string homebrew, Telemetry document, TelemetryAgreement agreed, string? platform = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(agreed);
        var path = TelemetryPath(console, homebrew);
        if (platform is null && _options.Platform is null)
        {
            throw new DocumentException("platform", "telemetry needs a platform");
        }

        if (platform is not null && !Vocabulary.IsPlatform(platform))
        {
            throw new DocumentException("platform", "not a platform's name");
        }

        var plan = await PlanTelemetryAsync(agreed, cancellationToken).ConfigureAwait(false);
        var body = Json(plan.Check(document).ToJson());
        if (Hello?.Limits?.TelemetrySize is { } most && body.Length > most)
        {
            throw new DocumentException("telemetry", Text.Format($"{body.Length} bytes: a document is {most} at most on this server"));
        }

        var call = new Call("telemetry", path) { Method = "PUT", Statuses = [200, 201], Query = PlatformQuery(platform), Body = body, JsonBody = true };
        return await GetAsync(call, TelemetryEntry.FromJson, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Stops a use or a section (<paramref name="choice"/>) of a console for an app, or all of it without one, and erases what
    /// the server kept of it. Send nothing before the server was told (L-5.10-12), and keep the agreement without it
    /// (<see cref="TelemetryAgreement.Without"/>, <see cref="TelemetryAgreement.Ended"/>).
    /// </summary>
    /// <exception cref="ProblemException"><see cref="ProblemKind.NotFound"/>: a choice of an entry that is not there.</exception>
    public Task StopTelemetryAsync(string console, string homebrew, string? choice = null, CancellationToken cancellationToken = default) =>
        AdminDeleteAsync("telemetry", TelemetryPath(console, homebrew, choice), null, cancellationToken);

    /// <summary>Stops all of it, for every console and app of the account.</summary>
    public Task StopAllTelemetryAsync(CancellationToken cancellationToken = default) =>
        AdminDeleteAsync("telemetry", "/telemetry", null, cancellationToken);
}
