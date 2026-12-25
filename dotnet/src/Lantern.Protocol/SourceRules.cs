// SPDX-License-Identifier: MIT

using System.Text.Json;

namespace Lantern;

/// <summary>What a client does after a source's answer (SPEC.md § 19.7).</summary>
public enum SourceStep
{
    /// <summary>Keep the bytes.</summary>
    Keep,

    /// <summary>Drop them, and the source (L-19.7-9).</summary>
    Drop,

    /// <summary>Ask the server once for another grant: this one may have expired (L-19.7-12).</summary>
    NewGrant,

    /// <summary>Go on with the next source, the server last (L-19.7-11).</summary>
    Next,
}

/// <summary>
/// The sources of a grant: mirrors that ask for one (SPEC.md § 19.7). A server names them in the answer to a grant, in the
/// order to try them, for this caller at this moment. What a client decides about them is here, without any input or
/// output: which it may try, over which connection it sends the grant, what it does of an answer, and which it takes when it
/// measures several.
/// </summary>
/// <remarks>
/// A source is trusted for nothing: the size, the SHA-256 and the chunk index are the server's, and the server is always
/// the last source. <see cref="LanternClient.DownloadAppViaAsync(App, IDownloadSink, Sources, CancellationToken)"/> does all
/// of it; a server names them with <c>PeersOptions.Sources</c>.
/// </remarks>
public static class SourceRules
{
    /// <summary>The sources of a grant, at most (SPEC.md § 13).</summary>
    public const int SourcesLimit = PeerRules.MirrorsLimit;

    /// <summary>The sources a client measures, at most (L-19.7-20).</summary>
    public const int SourcesMeasured = 3;

    /// <summary>A mirror that is not busy (<see cref="GrantSource.Load"/>).</summary>
    public const string LoadLow = "low";

    /// <summary>A mirror that is a little busy.</summary>
    public const string LoadMedium = "medium";

    /// <summary>A mirror that is busy.</summary>
    public const string LoadHigh = "high";

    private static readonly HashSet<string> Keys = ["url", "spki", "load"];

    private static string? Word(JsonElement item, string name) =>
        item.TryGetProperty(name, out var found) && found.ValueKind == JsonValueKind.String ? found.GetString() : null;

    /// <summary>
    /// The <c>sources</c> of a grant's document that a client may try, in their order (L-19.7-5): of the first 8, one that
    /// cannot be used is skipped and the others kept. It is never read as one without <c>spki</c>. A <c>load</c> this library
    /// does not know is dropped, and its source kept. <c>null</c> without a list.
    /// </summary>
    internal static IReadOnlyList<GrantSource>? Listed(JsonElement grant)
    {
        if (!grant.TryGetProperty("sources", out var list) || list.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var usable = new List<GrantSource>();
        foreach (var item in list.EnumerateArray().Take(SourcesLimit))
        {
            if (item.ValueKind != JsonValueKind.Object || Word(item, "url") is not { } url)
            {
                continue;
            }

            var spki = Word(item, "spki");
            if (spki is null && item.TryGetProperty("spki", out _))
            {
                continue; // not a fingerprint, and not a source without one
            }

            var load = Word(item, "load");
            var source = new GrantSource
            {
                Url = url,
                Spki = spki,
                Load = load is LoadLow or LoadMedium or LoadHigh ? load : null,
                Extra = Read.Extras(item, Keys),
            };
            if (Usable(source))
            {
                usable.Add(source);
            }
        }

        return usable;
    }

    private static bool OverHttps(string address) => address.StartsWith("https:", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether a client may try a source (L-19.7-5), and a server name it (L-19.7-1): an address of a mirror's form
    /// (<see cref="PeerRules.MirrorAllowed"/>) and, when it has an <c>spki</c>, 64 digits of lower-case hex with an
    /// <c>https</c> address.
    /// </summary>
    public static bool Usable(GrantSource source)
    {
        ArgumentNullException.ThrowIfNull(source);
        return PeerRules.MirrorAllowed(source.Url)
            && (source.Spki is null || (Vocabulary.IsLowerSha256(source.Spki) && OverHttps(source.Url)));
    }

    /// <summary>
    /// Whether the grant may go to a source over this connection (L-19.7-6): <paramref name="presented"/> is the
    /// fingerprint of the certificate it shows (<c>null</c> over plain HTTP), <paramref name="vouched"/> whether the CA store
    /// accepts it for that name. An <c>spki</c> stands in for the CA store; without one the store alone decides, and nobody is
    /// asked (L-19.7-18).
    /// </summary>
    public static bool Trusted(GrantSource source, string? presented, bool vouched)
    {
        ArgumentNullException.ThrowIfNull(source);
        return !OverHttps(source.Url) || (source.Spki is { } spki ? Spki.CheckPin(presented ?? string.Empty, spki) : vouched);
    }

    /// <summary>
    /// What a client does of a source's answer: <paramref name="status"/> is 0 when it did not answer or stopped,
    /// <paramref name="intact"/> whether the chunk or the file matched its SHA-256.
    /// </summary>
    public static SourceStep After(int status, bool intact) => status switch
    {
        200 or 206 => intact ? SourceStep.Keep : SourceStep.Drop,
        403 => SourceStep.NewGrant,
        _ => SourceStep.Next,
    };

    /// <summary>
    /// The place of the source that a client which measures reads from (L-19.7-21): the first that answers, unless others are
    /// at least twice as fast and not under a high load; then the fastest of them. <c>null</c> when all failed.
    /// </summary>
    /// <param name="loads">What the server says of each, <c>null</c> for nothing.</param>
    /// <param name="rates">The bytes per second of the first ones (three at most), <c>null</c> for one that failed.</param>
    public static int? Choose(IReadOnlyList<string?> loads, IReadOnlyList<double?> rates)
    {
        ArgumentNullException.ThrowIfNull(loads);
        ArgumentNullException.ThrowIfNull(rates);
        int? first = null, best = null;
        for (var i = 0; i < Math.Min(rates.Count, SourcesMeasured); i++)
        {
            if (rates[i] is not { } rate)
            {
                continue;
            }

            if (first is null)
            {
                first = i;
            }
            else if (rate >= 2 * rates[first.Value] && (i >= loads.Count || loads[i] != LoadHigh) && (best is null || rate > rates[best.Value]))
            {
                best = i;
            }
        }

        return best ?? first;
    }
}
