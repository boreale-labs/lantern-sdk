// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>What a client does about an app's <c>min_system</c> on a device (SPEC.md § 6.1, L-6.1-8, L-6.1-9).</summary>
public enum SystemDecision
{
    /// <summary>Nothing to say.</summary>
    Ok = 0,

    /// <summary>Say so before the download: a floor the server worked out, never a reason to refuse.</summary>
    Warn,

    /// <summary>Say so: the package states this version itself (<c>exact</c>), so the client may refuse it.</summary>
    Refusable,
}

/// <summary>What <see cref="SystemRules.Check"/> found.</summary>
/// <param name="Decision">What to do.</param>
/// <param name="Says">What to tell the user, with both versions: <c>system 18.1.0 or later; this device has 17.0.2</c>. Empty for <see cref="SystemDecision.Ok"/>.</param>
public sealed record SystemCheck(SystemDecision Decision, string Says);

/// <summary>
/// Told, before the download, that the device's system is below an app's <c>min_system</c>, with the words to show.
/// Returns <c>false</c> to stop (<see cref="SystemTooOldException"/> is thrown), <c>true</c> to go on.
/// </summary>
public delegate Task<bool> SystemPrompt(SystemCheck check, App app, CancellationToken cancellationToken);

/// <summary>
/// The device's system version, for the check of an app's <c>min_system</c> before it is downloaded (L-6.1-8).
/// </summary>
/// <param name="Version">The device's system version, dotted, in the profile's numbering (<c>17.0.2</c>); <c>null</c> or one that is not dotted says nothing.</param>
/// <param name="Prompt">Told when the device is below the app's <c>min_system</c>. With none, a floor (<c>exact: false</c>) goes on and an exact version is refused (L-6.1-9: never <c>exact: false</c> alone).</param>
public sealed record SystemOptions(string? Version, SystemPrompt? Prompt = null);

/// <summary>
/// The system version a package asks of the device (SPEC.md § 6.1 <c>min_system</c>, Annex A.1): what a client says
/// before it downloads a package the device's system is too old for, and when it may refuse it. Test vectors:
/// <c>vectors/min-system.json</c>.
/// </summary>
public static partial class SystemRules
{
    [GeneratedRegex("^[0-9]+(\\.[0-9]+){0,3}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex DottedPattern();

    /// <summary>
    /// Compares an app's <c>min_system</c> with the device's system version, in the profile's own numbering
    /// (<paramref name="device"/>: dotted, <c>18.1.0</c>). A client that cannot read the device's version (<c>null</c>),
    /// or an app with no <c>min_system</c> or one that is not of its form (a version that is not dotted), says nothing
    /// and installs as it would without the field (SPEC.md § 6.1).
    /// </summary>
    public static SystemCheck Check(MinSystem? want, string? device)
    {
        var ok = new SystemCheck(SystemDecision.Ok, string.Empty);
        if (want is null || device is null || !DottedPattern().IsMatch(want.Version) || !DottedPattern().IsMatch(device)
            || HomebrewRules.CompareDotted(device, want.Version) >= 0)
        {
            return ok;
        }

        return new SystemCheck(
            want.Exact ? SystemDecision.Refusable : SystemDecision.Warn,
            Text.Format($"system {want.Version} or later; this device has {device}"));
    }

    /// <summary>
    /// As <see cref="Check(MinSystem?, string?)"/>, on an app as a JSON document read loosely: a <c>min_system</c> that
    /// is not an object, whose <c>version</c> is not a string or whose <c>exact</c> is not a boolean says nothing
    /// (SPEC.md § 6.1), where the typed model <see cref="App"/> refuses such a document.
    /// </summary>
    public static SystemCheck CheckDocument(JsonElement app, string? device)
    {
        if (app.ValueKind == JsonValueKind.Object
            && app.TryGetProperty("min_system", out var want) && want.ValueKind == JsonValueKind.Object
            && want.TryGetProperty("version", out var version) && version.ValueKind == JsonValueKind.String
            && want.TryGetProperty("exact", out var exact) && exact.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            return Check(new MinSystem { Version = version.GetString()!, Exact = exact.GetBoolean() }, device);
        }

        return new SystemCheck(SystemDecision.Ok, string.Empty);
    }

    /// <summary>
    /// The dotted version a Switch <c>RequiredSystemVersion</c> reads as (SPEC.md Annex A.1): the major version in bits 26
    /// to 31, the minor in bits 20 to 25, the micro in bits 16 to 19; the release step of the low 16 bits is no part of it.
    /// <c>null</c> for a value below 65536 (it asks nothing) or not a 32-bit unsigned integer.
    /// </summary>
    public static string? VersionFromPacked(long value)
    {
        if (value is < 0x10000 or > 0xffffffffL)
        {
            return null;
        }

        return string.Create(CultureInfo.InvariantCulture, $"{value >> 26}.{(value >> 20) & 63}.{(value >> 16) & 15}");
    }

    /// <summary>
    /// What a client does before it downloads <paramref name="app"/> (L-6.1-8, L-6.1-9): says so when the device is below
    /// its <c>min_system</c> and refuses only an exact version, unless the prompt goes on or stops it.
    /// </summary>
    internal static async Task CheckAsync(App app, SystemOptions? system, CancellationToken cancellationToken)
    {
        var check = Check(app.MinSystem, system?.Version);
        if (check.Decision == SystemDecision.Ok)
        {
            return;
        }

        var go = system?.Prompt is null
            ? check.Decision != SystemDecision.Refusable
            : await system.Prompt(check, app, cancellationToken).ConfigureAwait(false);
        if (!go)
        {
            throw new SystemTooOldException(check.Says);
        }
    }
}
