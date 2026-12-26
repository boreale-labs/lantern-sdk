// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>What Annex B.19 advises to a client that reads from mirrors; the tests make it shorter.</summary>
internal sealed record SourcePace
{
    internal static SourcePace Usual { get; } = new();

    /// <summary>What a request asks of a mirror, unless less is left.</summary>
    internal long Range { get; init; } = 64 << 20;

    /// <summary>What is asked of one that is measured.</summary>
    internal long Measure { get; init; } = 4 << 20;

    /// <summary>The size of the files whose first sources are measured.</summary>
    internal long MeasureFrom { get; init; } = 100_000_000;

    /// <summary>A source silent for this long is left, as one that is slow for as long.</summary>
    internal TimeSpan Silence { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>The bytes per second under which a source is slow.</summary>
    internal double Slowest { get; init; } = 32 << 10;

    /// <summary>A grant is asked for again this long before it expires, in seconds.</summary>
    internal double Renew { get; init; } = 60;
}

/// <summary>A mirror or a peer that sends too slowly to go on with (Annex B.19).</summary>
internal sealed class SlowSourceException(double rate) : LanternException("too slow")
{
    /// <summary>The bytes per second it was found to give.</summary>
    internal double Rate => rate;
}

/// <summary>A place a file is read from.</summary>
/// <param name="Kind">What it is.</param>
/// <param name="Url">Its address for the file.</param>
/// <param name="Load">What the server says of how busy it is.</param>
/// <param name="Granted">Whether it is asked with the grant.</param>
/// <param name="Open">Asks it for the bytes from the first to the last, inclusive.</param>
internal sealed record RouteOrigin(Source Kind, string Url, string? Load, bool Granted, Func<long, long, CancellationToken, Task<TransportResponse>> Open)
{
    /// <summary>Whether it is the server, after which nothing comes.</summary>
    internal bool IsServer => Kind == Source.Server;
}

// Where a file is read, one source after another (SPEC.md § 19.7, Annex B.19): the mirrors its grant names, in the
// server's order or the fastest of the first ones when they are measured, then the peers and the public mirrors, and the
// server last.
public sealed partial class LanternClient
{
    /// <summary>How the mirrors are read; the tests make it shorter.</summary>
    internal SourcePace Pace { get; set; } = SourcePace.Usual;

    /// <summary>
    /// The way to a file: the server is asked for a grant, once, when a peer takes its grants, or when it gives some and
    /// <paramref name="sources"/> reaches the mirrors they name.
    /// </summary>
    private async Task<Route> RouteAsync(string url, IReadOnlyList<Mirror> mirrors, Expected expected, Sources sources, CancellationToken cancellationToken)
    {
        var route = new Route(this, Join(url, "download"), expected, sources, sources.MirrorTransport is null ? [] : PeerRules.UsableMirrors(mirrors));
        if (sources.SourceTransport is null && (sources.PeerTransport is null || sources.Peers.Count == 0))
        {
            return route;
        }

        try
        {
            if (Hello is null)
            {
                await HandshakeAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception error) when (error is not (PinMismatchException or OperationCanceledException))
#pragma warning disable CA1031 // no handshake: the server says why when it is asked for the file
        {
            return route;
        }
#pragma warning restore CA1031

        // For the peers, a grant is asked only when one takes this server's (§ 19.5): none goes to the others.
        route.Peers = sources.PeerTransport is null ? [] : PeersToAsk(Hello?.Uid, sources.Peers, sources.PeerLinks);
        if (route.Peers.Count > 0 || (sources.SourceTransport is not null && Hello?.Peers is not null))
        {
            await route.RenewAsync(cancellationToken).ConfigureAwait(false);
        }

        return route;
    }

    // Asks a mirror or a peer for a range: none of the server's credentials goes, and a redirect is not followed. One that
    // says nothing for ten seconds, before its answer or during it, is given up (Annex B.19).
    private async Task<TransportResponse> AskSourceAsync(
        Func<TransportRequest, TimeSpan, CancellationToken, Task<TransportResponse>> send,
        Source kind,
        string sha256,
        string target,
        string? grant,
        long start,
        long end,
        CancellationToken cancellationToken)
    {
        var headers = new Headers()
            .Set("User-Agent", _options.UserAgent)
            .Set("Accept-Encoding", "identity")
            .Set("Range", new ByteRange(start, end).Header);
        if (grant is not null)
        {
            headers.Set(PeerRules.GrantHeader, grant);
        }

        var timeout = Pace.Silence < _options.Timeout ? Pace.Silence : _options.Timeout;
        var response = await send(new TransportRequest("GET", target, headers), timeout, cancellationToken).ConfigureAwait(false);
        if (response.Status is 200 or 206)
        {
            Hear(sha256, kind, response);
            return response;
        }

        response.Dispose();
        throw SourceFailure(Text.Clip(target, 100), response.Status, response.Headers);
    }

    // Asks the server for a range of its own file, with the client's credentials.
    private async Task<TransportResponse> AskServerAsync(string sha256, string target, long start, long end, CancellationToken cancellationToken)
    {
        var call = new Call("file", string.Empty) { Url = target };
        call.Headers.Add(("Range", new ByteRange(start, end).Header));
        call.Headers.Add(("Accept", "*/*"));
        if (Queues(target))
        {
            call.Headers.Add((QueueRules.Header, QueueRules.Can));
        }

        var response = await Transport.SendAsync(Prepare(call, target), RequestTimeout, cancellationToken).ConfigureAwait(false);
        lock (_gate)
        {
            _lastSpki = response.Spki;
        }

        if (response.Status is 200 or 206)
        {
            Hear(sha256, Source.Server, response);
            return response;
        }

        using (response)
        {
            byte[] error;
            try
            {
                error = await Bodies.ReadAsync(response.Body, ErrorBody, "file", cancellationToken).ConfigureAwait(false);
            }
            catch (LanternException)
            {
                error = [];
            }

            throw FileRefusal(target, "file", response.Status, response.Headers, error);
        }
    }

    /// <summary>
    /// Where to read one file: <see cref="Current"/> is the origin to ask now. It is of one download, and not safe for
    /// concurrent use.
    /// </summary>
    internal sealed class Route(LanternClient client, string file, Expected expected, Sources sources, IReadOnlyList<string> mirrors)
    {
        // How often a source may be left for being slow, at most (L-19.7-22).
        private static readonly TimeSpan ChangeEvery = TimeSpan.FromMinutes(1);

        // The origins this file is not read from any more, and those whose 403 asked for another grant already.
        private readonly HashSet<string> _left = [];
        private readonly HashSet<string> _refused = [];

        // The sources measured, and those still to measure.
        private readonly List<RouteOrigin> _first = [];
        private readonly Queue<string> _trial = new();

        private string? _at;
        private DateTimeOffset? _changed;
        private bool _due;
        private bool _begun; // the server began to send the file: it goes on for as long as it answers, maintenance or not
        private double _renewAt = double.PositiveInfinity;

        /// <summary>What the file must be.</summary>
        internal Expected Expected => expected;

        /// <summary>How the mirrors are read.</summary>
        internal SourcePace Pace => client.Pace;

        /// <summary>Who else gives the file, one that is read while its server may be away (§ 27.6); <c>null</c> for any other.</summary>
        internal Nearby? Nearby { get; init; }

        /// <summary>What is learnt of the mirrors.</summary>
        internal MirrorMemory Memory { get; } = sources.Memory ?? new MirrorMemory();

        /// <summary>Who asked to come back later.</summary>
        internal Later Later { get; } = client.NewLater(sources.Memory?.Time ?? TimeProvider.System);

        /// <summary>The grant, when the server gave one.</summary>
        internal Grant? Grant { get; set; }

        /// <summary>Whether a maintenance kept the server from giving a grant: it is asked again once it is over.</summary>
        internal bool Unanswered { get; private set; }

        /// <summary>Whether something may be asked before the server.</summary>
        internal bool HasSources => Origins().Count > 0;

        /// <summary>The peers that take the server's grants.</summary>
        internal IReadOnlyList<Peer> Peers { get; set; } = [];

        /// <summary>The file's own mirrors that a client may read.</summary>
        internal IReadOnlyList<string> Mirrors => mirrors;

        /// <summary>
        /// Asks the server for a grant, whose sources then count (L-19.7-12). When it gives none, what asks for one is passed
        /// by.
        /// </summary>
        internal async Task RenewAsync(CancellationToken cancellationToken)
        {
            var before = Grant;
            (_due, Grant, _renewAt, Unanswered) = (false, null, double.PositiveInfinity, false);
            Grant grant;
            try
            {
                grant = await client.GrantAsync(expected.Sha256, cancellationToken).ConfigureAwait(false);
            }
            catch (ProblemException error) when (error.Kind == ProblemKind.InMaintenance)
            {
                // The server gives no other grant: a mirror goes on for as long as this one lasts
                Unanswered = true;
                if (before is not null && PeerRules.GrantContents(before.GrantValue) is { } left && client.Now < left.Exp)
                {
                    (Grant, _renewAt) = (before, left.Exp);
                }

                return;
            }
            catch (Exception error) when (error is not (PinMismatchException or OperationCanceledException))
#pragma warning disable CA1031 // no grant: what asks for one is passed by
            {
                return;
            }
#pragma warning restore CA1031

            if (grant.Size != expected.Size)
            {
                return;
            }

            Grant = grant;
            if (PeerRules.GrantContents(grant.GrantValue) is { } payload)
            {
                _renewAt = payload.Exp - Math.Min(Pace.Renew, (payload.Exp - client.Now) / 4);
            }
        }

        /// <summary>
        /// Whether to ask the server for another grant before the next request (L-19.7-12): this one is about to expire, or a
        /// source refused it.
        /// </summary>
        internal bool NeedsGrant => Grant is not null && (_due || client.Now >= _renewAt) && Origins().Any(o => o.Granted);

        /// <summary>The sources the grant names that may still be read for this file, in their order.</summary>
        internal List<RouteOrigin> Named()
        {
            var all = new List<RouteOrigin>();
            if (Grant is not { } grant || sources.SourceTransport is not { } transport)
            {
                return all;
            }

            foreach (var source in grant.Sources ?? [])
            {
                if (!_left.Contains(source.Url) && !Memory.Banned(source.Url))
                {
                    all.Add(new RouteOrigin(Source.Named, source.Url, source.Load, true, (start, end, token) => client.AskSourceAsync(
                        (request, timeout, ct) => transport.SendAsync(request, source.Spki, timeout, ct), Source.Named, expected.Sha256, source.Url, grant.GrantValue, start, end, token)));
                }
            }

            return all;
        }

        // What may still be asked before the server: the grant's sources, the peers, the file's own mirrors.
        private List<RouteOrigin> Origins()
        {
            var all = Named();
            void Add(Source kind, string address, string? grant, ITransport transport)
            {
                if (!_left.Contains(address))
                {
                    all.Add(new RouteOrigin(kind, address, null, grant is not null, (start, end, token) =>
                        client.AskSourceAsync(transport.SendAsync, kind, expected.Sha256, address, grant, start, end, token)));
                }
            }

            if (Grant is { } given && sources.PeerTransport is { } peerTransport)
            {
                foreach (var peer in Peers)
                {
                    if (BlobOf(peer) is { } blob)
                    {
                        Add(Source.Peer, blob, given.GrantValue, peerTransport);
                    }
                }
            }

            foreach (var address in mirrors)
            {
                Add(Source.Mirror, address, null, sources.MirrorTransport!);
            }

            return all;
        }

        /// <summary>The file's address on a peer, <c>null</c> for a peer the grant may not go to.</summary>
        internal string? BlobOf(Peer peer)
        {
            try
            {
                return PeerRules.BlobUrl(peer.Url, expected.Sha256);
            }
            catch (LanternException)
            {
                return null;
            }
        }

        /// <summary>
        /// The origin to ask: the same while it serves, else the next one, and the server when none is left. One that asked to
        /// come back later is passed by until then; when all did, the first that may be asked again.
        /// </summary>
        internal RouteOrigin Current()
        {
            if (Nearby is { } nearby)
            {
                return nearby.Current(Left, Later) is { } holder
                    ? new RouteOrigin(holder.Peer is null ? Source.Named : Source.Peer, holder.Url, null, false, (start, end, token) =>
                        client.OpenHolderAsync(nearby, holder, expected.Sha256, start, end, sources, token))
                    : new RouteOrigin(Source.Server, file, null, false, AskServerAsync);
            }

            var all = Origins();
            var free = all.FindAll(o => Later.Left(o.Url) == TimeSpan.Zero);
            var origin = free.Find(o => o.Url == _at) ?? free.FirstOrDefault();
            if (origin is null)
            {
                var server = new RouteOrigin(Source.Server, file, null, false, AskServerAsync);
                origin = all.Prepend(server).MinBy(o => Later.Left(o.Url))!;
            }

            if (!origin.IsServer)
            {
                _at = origin.Url;
            }

            return origin;
        }

        private async Task<TransportResponse> AskServerAsync(long start, long end, CancellationToken cancellationToken)
        {
            if (!_begun)
            {
                await client.EnterAsync(client.FileFamily(file), cancellationToken).ConfigureAwait(false);
            }

            var who = new Taker();
            try
            {
                await client.WaitTurnAsync(who, expected.Sha256, file, Nearby is not null, cancellationToken).ConfigureAwait(false); // each range: a turn may end between two
                var response = await client.AskServerAsync(expected.Sha256, file, start, end, cancellationToken).ConfigureAwait(false);
                client._line.Served(who);
                _begun = true;
                return response;
            }
            finally
            {
                client._line.Release(who);
            }
        }

        /// <summary>Waits until an origin may be asked.</summary>
        internal async Task PauseAsync(CancellationToken cancellationToken)
        {
            if (OnTrial() is null && Current() is var origin && Later.Left(origin.Url) is var left && left > TimeSpan.Zero)
            {
                if (Nearby is { } nearby && !origin.IsServer && nearby.ServerIn is var until && until < left)
                {
                    left = until; // never past the time to try the server again
                }

                await client.PauseAsync(expected.Sha256, origin.Kind, Later.PaceOf(origin.Url), left, cancellationToken).ConfigureAwait(false);
            }
        }

        /// <summary>Whether a source is only passed by for now: the server is then asked for a range, not for all that is left.</summary>
        internal bool Waiting => Origins().Exists(o => Later.Left(o.Url) > TimeSpan.Zero);

        /// <summary>
        /// Has the first of the grant's sources, three at most, measured before one is kept (L-19.7-20): those whose rate is
        /// not known from another file of the hour.
        /// </summary>
        internal void Measure()
        {
            var named = Named();
            if (named.Count < 2)
            {
                return;
            }

            _first.AddRange(named.Take(SourceRules.SourcesMeasured));
            foreach (var origin in _first)
            {
                if (Memory.Rate(origin.Url) is null)
                {
                    _trial.Enqueue(origin.Url);
                }
            }

            if (_trial.Count == 0)
            {
                Choose();
            }
        }

        /// <summary>The next source to measure, <c>null</c> once each was.</summary>
        internal RouteOrigin? OnTrial()
        {
            while (_trial.TryPeek(out var address))
            {
                if (Named().Find(o => o.Url == address) is { } origin && Later.Left(address) == TimeSpan.Zero)
                {
                    return origin;
                }

                Tried();
            }

            return null;
        }

        private void Tried()
        {
            _trial.Dequeue();
            if (_trial.Count == 0)
            {
                Choose();
            }
        }

        private void Choose()
        {
            var left = Named();
            var rates = _first.Select(o => left.Exists(n => n.Url == o.Url) ? Memory.Rate(o.Url) : null).ToList();
            if (SourceRules.Choose([.. _first.Select(o => o.Load)], rates) is { } place)
            {
                _at = _first[place].Url;
            }
        }

        /// <summary>Told of a range that came whole and right, at <paramref name="rate"/> bytes per second.</summary>
        internal void Served(RouteOrigin origin, double rate)
        {
            Memory.Measured(origin.Url, rate);
            if (_trial.TryPeek(out var address) && address == origin.Url)
            {
                Tried();
            }
        }

        /// <summary>Whether a source may be left for being slower than it was (L-19.7-22).</summary>
        internal bool MayChange => _changed is not { } at || Memory.Time.GetUtcNow() - at >= ChangeEvery;

        /// <summary>
        /// Says what comes after an origin that failed (L-19.7-9 to L-19.7-11): one that asks to come back later is passed by
        /// until then, the server too, which is waited for; any other gives nothing more of this file, and of any other for an
        /// hour when it gave other bytes than the server's; a 403 first asks for another grant, once. <c>false</c> when it was
        /// the server: nothing comes after it, and the error is the caller's. A maintenance of the server's is waited for as
        /// <see cref="ClientOptions.OnMaintenance"/> says, or thrown; this device's turn as <see cref="ClientOptions.OnQueue"/> does.
        /// </summary>
        internal async Task<bool> FailedAsync(RouteOrigin origin, Exception error, CancellationToken cancellationToken)
        {
            if (Nearby is { } others && origin.IsServer && Nearby.TakesOver(error))
            {
                _begun = false;
                return others.ServerFailed(error, Left);
            }

            if (origin.IsServer && error is ProblemException { Kind: ProblemKind.InMaintenance } said)
            {
                await client.WaitOverAsync(expected.Sha256, file, said, cancellationToken).ConfigureAwait(false);
                _begun = false;
                if (Unanswered)
                {
                    await RenewAsync(cancellationToken).ConfigureAwait(false);
                }

                return true;
            }

            if (origin.IsServer && error is ProblemException { Kind: ProblemKind.Queued } queued)
            {
                return !queued.Left && client.Queues(file); // asked again, it waits first
            }

            if (Later.Holds(origin.Url, error, origin.IsServer, Nearby is not null))
            {
                return true;
            }

            if (origin.IsServer)
            {
                return false;
            }

            if (error is SlowSourceException slow && Nearby?.Slowed(origin.Url, slow.Rate, Left) == true)
            {
                return true;
            }

            switch (error)
            {
                case IntegrityException when origin.Kind == Source.Named || Nearby is not null:
                    Memory.Lied(origin.Url);
                    break;
                case UnexpectedResponseException { Status: { } status }
                    when origin.Granted && SourceRules.After(status, false) == SourceStep.NewGrant && _refused.Add(origin.Url):
                    _due = true;
                    return true;
                case SlowSourceException:
                    _changed = Memory.Time.GetUtcNow();
                    break;
                default:
                    break;
            }

            _left.Add(origin.Url);
            Nearby?.CheckSomebody(Left);
            return true;
        }

        /// <summary>
        /// Has the server waited for no longer than <see cref="SourcePace.Silence"/> by what the caller, an async method, does
        /// next, when others may stand in for it (L-27.6-1).
        /// </summary>
        internal void Hurry()
        {
            if (Nearby is not null)
            {
                client._hurry.Value = Pace.Silence;
            }
        }

        /// <summary>Whether this file is not read from there any more.</summary>
        internal bool Left(string url) => _left.Contains(url) || Memory.Banned(url);
    }
}
