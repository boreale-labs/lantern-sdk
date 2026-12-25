// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;

namespace Lantern.Server;

/// <summary>The files a device may read now: every one, and those its permit lists, in ascending order, whose tree has the root.</summary>
internal sealed record Readable(IReadOnlySet<string> Every, IReadOnlyList<string> Files, string Root)
{
    /// <summary>Whether its permit lists all of them.</summary>
    internal bool Whole => Every.Count == Files.Count;

    internal bool Lists(string file) => OfflineRules.PlaceOf(Files, file) >= 0;
}

/// <summary>Who may read what, at one moment.</summary>
internal interface IRights
{
    /// <summary>Every file the server serves to someone.</summary>
    IReadOnlySet<string> Held { get; }

    /// <summary>Those on a disk that was unplugged for a moment, which need not be withdrawn.</summary>
    IReadOnlySet<string> Away { get; }

    /// <summary>
    /// What this device may read, for this platform (<c>null</c>: all); <c>null</c> when it is no longer one of the server's, with
    /// this key and the right to read the library.
    /// </summary>
    Readable? Of(string device, string key, string? platform);
}

/// <summary>What a server signs in advance, over an <see cref="IOfflineStore"/>.</summary>
/// <remarks>
/// A permit cannot be called back. So the server remembers the list of each one that is still good, and compares it, at each
/// request of the family, with what its device may read now: whatever took a right away (a device revoked, an account frozen, a
/// file hidden or removed, a rating cap), what changed is withdrawn, without a hook in each place that changes a right.
/// </remarks>
internal sealed class Permits(OfflineOptions options, SigningKey key)
{
    // The permits followed for one device and one platform: more than one only while a file is away for a moment.
    internal const int Followed = 8;

    // The consoles one device may have a card for.
    internal const int CardsKept = 4;

    // The roots, by the SHA-256 of the lists: the tree of a large library is long to make, and changes only with it.
    private readonly Recent<string, string> _roots = new(64);

    // The pairs of roots of which nothing of the first is missing in the second.
    private readonly Recent<(string, string), bool> _complete = new(1024);

    internal IOfflineStore Store => options.Store;

    internal SigningKey Key => key;

    internal OfflineMirrorNamer? Mirrors => options.Mirrors;

    internal Func<CancellationToken, Task<IReadOnlyCollection<string>>>? Away => options.Away;

    internal OfflineSettings Settings { get; set; } = options.Settings;

    // The last list of what was withdrawn that was signed, and when it changed.
    internal (long Iat, System.Text.Json.Nodes.JsonObject Document)? Signed { get; set; }

    internal Readable ReadableOf(IReadOnlySet<string> every)
    {
        var files = every.Order(StringComparer.Ordinal).Take(OfflineRules.FilesLimit).ToArray();
        return new Readable(every, files, RootOf(files));
    }

    private string RootOf(IReadOnlyList<string> files)
    {
        var name = Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(string.Concat(files))));
        if (!_roots.TryGet(name, out var root))
        {
            root = OfflineRules.FilesRoot(files);
            _roots.Keep(name, root);
        }

        return root;
    }

    // Withdraws what is no longer allowed, before any answer of the family (L-27.3-1): of the permits up to `last`.
    internal void Sweep(IOfflineState state, IRights rights, long last, long now)
    {
        var (goneKeys, goneFiles) = (new Dictionary<string, long>(), new Dictionary<string, long>());
        IReadOnlyDictionary<string, long>? known = null;
        var missed = new Dictionary<(string Root, Readable Allowed), IReadOnlyList<string>>();
        foreach (var one in state.Permits())
        {
            if (one.Exp < now)
            {
                state.DropPermit(one);
                continue;
            }

            if (one.Id > last)
            {
                continue;
            }

            var at = Math.Max(now, one.Iat);
            if (rights.Of(one.Device, one.Key, one.Platform) is not { } allowed)
            {
                Later(goneKeys, one.Key, at);
                continue;
            }

            if (allowed.Root == one.Root || (allowed.Whole && _complete.TryGet((one.Root, allowed.Root), out _)))
            {
                continue; // each list is compared once with what is read now
            }

            var compared = (one.Root, allowed);
            if (!missed.TryGetValue(compared, out var missing))
            {
                missing = [.. state.Files(one.Root).Where(f => !allowed.Every.Contains(f))];
                missed[compared] = missing;
            }

            if (missing.Count == 0 && allowed.Whole)
            {
                _complete.Keep((one.Root, allowed.Root), true);
            }

            var unseen = missing.Where(f => !rights.Away.Contains(f)).ToHashSet();
            if (unseen.Count == 0)
            {
                continue;
            }

            known ??= state.Withdrawn().Files;
            var count = known.Count + goneFiles.Keys.Union(unseen).Count(f => !known.ContainsKey(f));

            // Held still, for others: it is this device's right that went.
            if (unseen.Overlaps(rights.Held) || count > OfflineRules.WithdrawnLimit)
            {
                Later(goneKeys, one.Key, at);
                continue;
            }

            foreach (var file in unseen)
            {
                Later(goneFiles, file, at);
            }

            var rest = state.Files(one.Root).Where(f => !unseen.Contains(f)).ToArray();
            state.DropPermit(one);
            if (rest.Length > 0)
            {
                state.Add(one with { Root = RootOf(rest) }, rest);
            }
        }

        if (goneKeys.Count > 0 || goneFiles.Count > 0)
        {
            Withdraw(state, now, goneKeys, goneFiles);
        }

        // An entry stays until the permits that it ends have all expired (L-27.3-2).
        state.ForgetWithdrawn(Math.Max(state.WithdrawnAt() + 1, now), now - OfflineRules.MaxLifetime);
        foreach (var card in state.Cards().Where(c => c.Exp < now))
        {
            state.DropCard(card.Peer);
        }
    }

    // Withdraws these entries now, and follows no more the permits they end.
    internal static void Withdraw(IOfflineState state, long now, Dictionary<string, long> keys, Dictionary<string, long> files)
    {
        state.Withdraw(new Withdrawn(Math.Max(state.WithdrawnAt() + 1, now), keys, files)); // it grows (L-27.3-4)
        foreach (var permit in state.Permits().Where(p => keys.TryGetValue(p.Key, out var at) && at >= p.Iat))
        {
            state.DropPermit(permit);
        }
    }

    private static void Later(Dictionary<string, long> entries, string name, long at) =>
        entries[name] = Math.Max(entries.GetValueOrDefault(name), at);
}
