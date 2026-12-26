// SPDX-License-Identifier: MIT

using System.Runtime.ExceptionServices;

namespace Lantern;

/// <summary>One that a permit may go to, for one file: a mirror, or a console.</summary>
/// <param name="Base">Its address, before <c>/v1</c>.</param>
/// <param name="Url">The file there.</param>
/// <param name="Spki">The key that the server gave for a mirror.</param>
/// <param name="Peer">The console, when it is one.</param>
internal sealed record NearHolder(string Base, string Url, string? Spki, Peer? Peer)
{
    /// <summary>Whether its connection was checked: <see cref="Shown"/> is then what is signed for it.</summary>
    internal bool Met { get; set; }

    /// <summary>The key it shows; <c>null</c> over plain HTTP, on loopback.</summary>
    internal string? Shown { get; set; }

    /// <summary>Its time less the client's, in seconds.</summary>
    internal double Offset { get; set; }
}

/// <summary>
/// Where a file is read while its server is away (SPEC.md § 27.6): the server first, then the mirrors of a permit, then the
/// consoles nearby that the server vouches for, and the server again as soon as it answers. What comes is checked against the
/// server's own document, whoever gave it (L-27.6-4). It is of one download, and not safe for concurrent use.
/// </summary>
internal sealed class Nearby
{
    // The consoles nearby that are asked for their card, of which two at most then give the file (L-19.5-2).
    private const int Candidates = 8;
    private const int Consoles = 2;

    // The bytes per second below which a holder gives nothing worth waiting for, even alone.
    private const double Stalled = 1024;

    // A client on its permit tries its server again after this time at the earliest, or after ten times what the last try took:
    // a server that lets it wait does not slow the file by more than a tenth.
    private const int ServerShare = 10;
    private static readonly TimeSpan ServerEvery = TimeSpan.FromSeconds(60);

    private readonly List<NearHolder> _holders = [];
    private readonly List<NearHolder> _slow = []; // asked after the others
    private int _cuts; // how often the only one left was cut to try the server
    private DateTimeOffset _asked;
    private DateTimeOffset? _serverAt; // null before it failed
    private NearHolder? _at;
    private Exception? _away; // why the server is away: its last error

    /// <summary>
    /// Whom the permit may go to, in order: its mirrors, then <paramref name="consoles"/> of the network, over HTTPS alone
    /// (L-27.5-7), when the server lets consoles give; plain HTTP to a mirror on loopback, for tests. <paramref name="kept"/> is
    /// <c>null</c> when no permit is good for the file: the server alone is then asked. <paramref name="link"/>: the user opened
    /// or joined a link between two devices (§ 19.8), whose consoles are then asked too (L-19.8-3).
    /// </summary>
    internal Nearby(KeptPermit? kept, IReadOnlyList<Peer> consoles, string sha256, TimeProvider time, bool link = false)
    {
        (Kept, Time) = (kept, time);
        if (kept is null)
        {
            return;
        }

        foreach (var mirror in kept.Mirrors)
        {
            if (Uri.TryCreate(mirror.Url, UriKind.Absolute, out var uri)
                && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && Origins.IsLoopback(uri.Host))))
            {
                Add(mirror.Url, mirror.Spki, null, sha256);
            }
        }

        if (kept.Peers)
        {
            foreach (var peer in consoles
                .Where(p => p.Tls && p.Identified && p.Servers.Contains(kept.Says.Uid) && p.Url.StartsWith("https://", StringComparison.Ordinal) && PeerRules.NearPeer(p.Address, true, link))
                .Take(Candidates))
            {
                Add(peer.Url, null, peer, sha256);
            }
        }
    }

    /// <summary>The permit, when one is good for the file.</summary>
    internal KeptPermit? Kept { get; }

    private void Add(string address, string? spki, Peer? peer, string sha256)
    {
        if (!_holders.Exists(h => h.Base == address))
        {
            _holders.Add(new NearHolder(address, address + "/v1/blobs/sha256/" + sha256, spki, peer));
        }
    }

    /// <summary>
    /// The holders that may still be asked, the slow ones last. While two consoles that were vouched for give, no other is asked
    /// for its card (L-19.5-2).
    /// </summary>
    internal List<NearHolder> Holders(Func<string, bool> left)
    {
        var there = _holders.FindAll(h => !left(h.Url));
        var full = there.Count(h => h.Met && h.Peer is not null) >= Consoles;
        return [
            .. there.Where(h => !_slow.Contains(h) && !(full && !h.Met && h.Peer is not null)),
            .. _slow.Where(there.Contains),
        ];
    }

    // What it is timed by: a test moves it.
    internal TimeProvider Time { get; }

    private bool ServerDue => _serverAt is not { } at || Time.GetUtcNow() >= at;

    /// <summary>The time before the server is to be tried again.</summary>
    internal TimeSpan ServerIn => ServerDue ? TimeSpan.Zero : _serverAt!.Value - Time.GetUtcNow();

    /// <summary>The server first (L-27.6-1), which is <c>null</c>, and again a minute after it failed; meanwhile a holder, the same while it serves.</summary>
    internal NearHolder? Current(Func<string, bool> left, LanternClient.Later later)
    {
        if (ServerDue)
        {
            _asked = Time.GetUtcNow();
            return null;
        }

        var holders = Holders(left);
        _at = holders.Find(h => h == _at && later.Left(h.Url) == TimeSpan.Zero) ?? holders.MinBy(h => later.Left(h.Url));
        return _at;
    }

    /// <summary>
    /// Whether a holder found slow is left for another, or to try the server again, less and less often: what is cut is asked
    /// again. Else it is better than none, unless it hardly gives anything.
    /// </summary>
    internal bool Leaves(double rate, Func<string, bool> left) =>
        rate < Stalled || Holders(left).Count > 1 || Time.GetUtcNow() >= (_serverAt ?? DateTimeOffset.MinValue) + (ServerEvery * ((1 << Math.Min(_cuts, 10)) - 1));

    /// <summary>What a holder gives in a minute, so that the server is tried again in time (L-27.6-1).</summary>
    internal static long Longest(double? rate, SourcePace pace) =>
        Math.Min(pace.Range, Math.Max(pace.Measure, (long)Math.Min(ServerEvery.TotalSeconds * (rate ?? 0), pace.Range)));

    /// <summary>Whether <paramref name="error"/>, of the server, has the permit used (L-27.6-1).</summary>
    internal static bool TakesOver(Exception error) => error switch
    {
        TransportException => true,
        ProblemException { Kind: not ProblemKind.Queued } problem => OfflineRules.WithoutServer(problem.Status, problem.Code) == ServerStep.Permit,
        _ => false,
    };

    /// <summary>The server is away: whether a holder is left.</summary>
    internal bool ServerFailed(Exception error, Func<string, bool> left)
    {
        var now = Time.GetUtcNow();
        var longer = ServerShare * (now - _asked);
        _serverAt = now + (longer > ServerEvery ? longer : ServerEvery);
        _away = error;
        return Holders(left).Count > 0;
    }

    /// <summary>The holder of <paramref name="url"/> was cut for being slow: whether it may be asked again for this file, after the others.</summary>
    internal bool Slowed(string url, double rate, Func<string, bool> left)
    {
        if (rate < Stalled || _holders.Find(h => h.Url == url) is not { } holder)
        {
            return false;
        }

        if (Holders(left).Count == 1)
        {
            _cuts++;
        }

        _at = null;
        _slow.Remove(holder);
        _slow.Add(holder);
        return true;
    }

    /// <summary>Throws the server's own error when no holder is left and it is not to be tried again yet.</summary>
    internal void CheckSomebody(Func<string, bool> left)
    {
        if (_away is { } away && !ServerDue && Holders(left).Count == 0)
        {
            ExceptionDispatchInfo.Throw(away);
        }
    }
}
