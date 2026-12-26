// SPDX-License-Identifier: MIT

using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;

namespace Lantern;

// Files that go on when the server is away, on the permit it gave (SPEC.md § 27).
public sealed partial class LanternClient
{
    // The seconds between two permits, at least (§ 27.6).
    private const long PermitEvery = 86400;

    // What the server says of its permits; null when it gives none.
    private (string Uid, byte[] Key, long Lifetime, bool Peers)? PermitTermsNow =>
        Hello is { Offline: { } offline, Peers: { } peers } hello
        && hello.Features.GetValueOrDefault("offline") is >= 1 and <= Documents.Schema && PeerRules.GrantKey(peers) is { } key
            ? (hello.Uid, key, offline.Lifetime, offline.Peers == true)
            : null;

    private long Seconds => (long)Math.Floor(Now);

    private bool PermitDue(KeptPermit? kept) =>
        kept is null || PermitTermsNow is not { } terms || kept.Says.Uid != terms.Uid || !kept.ServerKey.Span.SequenceEqual(terms.Key)
        || !kept.Good(Seconds) || Seconds - kept.Asked is < 0 or >= PermitEvery;

    private SigningKey DeviceKey()
    {
        lock (_gate)
        {
            return _key ?? throw new DocumentException("key", "a permit is for a device whose token is bound to its key");
        }
    }

    /// <summary>
    /// What to keep for when the server is away: its permit for this device, whose token is bound to its key
    /// (<see cref="SetToken"/>), with the list of files that it stands for and the mirrors that take it (SPEC.md § 27.1, § 27.2).
    /// Call it when an application starts and gets its catalogue, with what is kept.
    /// </summary>
    /// <returns>
    /// <paramref name="kept"/> itself while it is less than a day old; else a new one, to keep in its place; <c>null</c> when
    /// the server gives no permits, or none any more: erase what is kept.
    /// </returns>
    /// <remarks>
    /// Erase it too when this or any other call throws an error for which <see cref="OfflineRules.Erases"/> is true, when the
    /// user signs out, and when they remove the server (L-27.6-2); keep it when the server is only away. The list is read again
    /// only when it changed.
    /// </remarks>
    /// <param name="kept">What is kept, <c>null</c> for nothing.</param>
    /// <param name="platform">The platform whose files to list, <c>null</c> for all.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="DocumentException">There is no device key.</exception>
    /// <exception cref="IntegrityException">A permit that is not this server's for this device.</exception>
    public async Task<KeptPermit?> PermitAsync(KeptPermit? kept, string? platform = null, CancellationToken cancellationToken = default)
    {
        if (Hello is null || PermitDue(kept))
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        if (PermitTermsNow is null)
        {
            return null;
        }

        if (!PermitDue(kept))
        {
            return kept;
        }

        DeviceKey();
        try
        {
            return await AskPermitAsync(kept, platform, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IntegrityException or ProblemException { Kind: ProblemKind.NotFound })
        {
            // The library may change between the two answers (L-27.2-2).
            return await AskPermitAsync(kept, platform, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<KeptPermit> AskPermitAsync(KeptPermit? kept, string? platform, CancellationToken cancellationToken)
    {
        var reply = await SendAsync(new Call("permit", "/offline") { Query = PlatformQuery(platform) }, cancellationToken).ConfigureAwait(false);
        var answer = LanternJson.Load(reply.Body, new LoadOptions { Where = "permit" });
        if (OfflineRules.Word(answer, "permit") is not { } text)
        {
            throw new DocumentException("permit", "a permit's answer without one");
        }

        var terms = PermitTermsNow ?? throw new DocumentException("offline", "the server gives no permits");
        IReadOnlyList<string> files;
        if (kept is not null && OfflineRules.ReadPermit(text, terms.Uid, terms.Key)?.Root == kept.Says.Root)
        {
            files = kept.Files;
        }
        else
        {
            var root = (OfflineRules.Member(answer, "files") is { } list ? OfflineRules.Word(list, "url") : null)?.Split('?')[0].Split('/')[^1];
            if (root is null || !Vocabulary.IsLowerSha256(root))
            {
                throw new DocumentException("files", "without the list it stands for");
            }

            var call = new Call("a permit's files", "/offline/files/" + root) { Query = PlatformQuery(platform) };
            files = Document((await SendAsync(call, cancellationToken).ConfigureAwait(false)).Body, call.What, OfflineFiles.FromJson).Files;
        }

        var now = Seconds;
        if (OfflineRules.PermitProblem(text, files, new PermitTerms(terms.Uid, terms.Key, DeviceKey().PublicKey, terms.Lifetime, now)) is { } problem)
        {
            throw new IntegrityException("the server's permit: " + problem);
        }

        // Its mirrors one by one: one that this library cannot read is passed by, and the permit is as good without it.
        return KeptPermit.Of(text, terms.Uid, terms.Key, files, OfflineRules.ReadMirrors(OfflineRules.Member(answer, "mirrors")), terms.Peers, now)!;
    }

    /// <summary>
    /// What a <see cref="Server.Holder"/> asks its server (SPEC.md § 27.3). It throws nothing but a cancellation, and does not
    /// wait much over ten seconds: without a status, the server did not answer.
    /// </summary>
    public async Task<WithdrawnAnswer> AskWithdrawnAsync(CancellationToken cancellationToken = default)
    {
        _hurry.Value = OfflineRules.AskTimeout;
        var call = new Call("what was withdrawn", "/offline/withdrawn");
        var date = new StrongBox<double?>();
        _dated.Value = date;
        try
        {
            var reply = await SendAsync(call, cancellationToken).ConfigureAwait(false);
            try
            {
                return new WithdrawnAnswer(reply.Status, LanternJson.Load(reply.Body, new LoadOptions { Where = call.What }), (long?)date.Value);
            }
            catch (DocumentException)
            {
                return new WithdrawnAnswer(reply.Status, null, (long?)date.Value); // an answer that cannot be read
            }
        }
        catch (ProblemException problem)
        {
            return new WithdrawnAnswer(problem.Status, null, (long?)date.Value);
        }
        catch (UnexpectedResponseException other)
        {
            return new WithdrawnAnswer(other.Status, null, (long?)date.Value);
        }
        catch (LanternException)
        {
            return new WithdrawnAnswer(null, null, (long?)date.Value);
        }
    }

    /// <summary>
    /// The card of this console, which shares: its server's word that the peer <paramref name="peer"/> (its <c>uid</c>, SPEC.md
    /// § 19.5) shows the certificate <paramref name="spki"/> (§ 27.5). Ask once a day while it shares.
    /// </summary>
    /// <exception cref="ProblemException">
    /// <c>Forbidden</c> when the server lets no console give files on a permit, <c>Conflict</c> when the peer's <c>uid</c> has
    /// another device's card: stop serving then (L-27.5-9).
    /// </exception>
    /// <exception cref="DocumentException">A peer or a fingerprint that is not one.</exception>
    /// <exception cref="IntegrityException">A card that is not one for this console.</exception>
    public async Task<string> ShareCardAsync(string peer, string spki, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(spki);
        if (!Uid.IsUuid(peer) || peer.Any(char.IsAsciiLetterUpper))
        {
            throw new DocumentException("peer", "a peer's uid is a UUID, in lower case");
        }

        if (!Vocabulary.IsLowerSha256(spki))
        {
            throw new DocumentException("spki", "the SHA-256 of the certificate's key, in lower-case hex");
        }

        _hurry.Value = OfflineRules.AskTimeout;
        if (Hello is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        var call = new Call("card", "/offline/card")
        {
            Method = "PUT",
            Body = Encoding.UTF8.GetBytes(new OfflineCardRequest { Schema = Documents.Schema, Peer = peer, Spki = spki }.ToJson().ToJsonString()),
            JsonBody = true,
        };
        var card = Document((await SendAsync(call, cancellationToken).ConfigureAwait(false)).Body, call.What, OfflineCard.FromJson).Card;
        return PermitTermsNow is { } terms && OfflineRules.VouchedFor(card, terms.Uid, terms.Key, peer, spki, Seconds)
            ? card
            : throw new IntegrityException("the server's card is not one for this console");
    }

    /// <summary>Tells the server that this console shares no more.</summary>
    public async Task DropCardAsync(CancellationToken cancellationToken = default) =>
        await SendAsync(new Call("card", "/offline/card") { Method = "DELETE", Statuses = [], EmptyStatuses = [204] }, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Saves an app's file into <paramref name="sink"/>, as
    /// <see cref="DownloadAppViaAsync(App, IDownloadSink, Sources, SystemOptions?, CancellationToken)"/> does, while the server may
    /// be away (SPEC.md § 27.6). It gives who sent the last bytes: a mirror is <see cref="Source.Named"/>.
    /// </summary>
    /// <remarks>
    /// The server is asked first, and the permit used only when it cannot be reached, is silent for ten seconds or answers 5xx
    /// (L-27.6-1): then the permit's mirrors, by <see cref="Sources.SourceTransport"/>, then the consoles of
    /// <see cref="Sources.Peers"/> that the server vouches for, by a <see cref="Sources.PeerTransport"/> that is an
    /// <see cref="IPeerKeys"/>, without a question to the user and whatever is pinned. The server is tried again each minute, and
    /// goes on with the file. What was checked by the file's index stays in the sink for the next call.
    /// <para>For a homebrew package, give an <see cref="App"/> with the package's file, size, SHA-256 and chunks.</para>
    /// </remarks>
    /// <param name="app">The app, of the catalogue kept: what comes is checked against it, whoever gives it (L-27.6-4, L-27.6-7).</param>
    /// <param name="kept">What <see cref="PermitAsync"/> gave, <c>null</c> without one.</param>
    /// <param name="sink">Where it goes; an <see cref="ITruncatingSink"/> keeps more of an interrupted call.</param>
    /// <param name="sources">The consoles and the transports.</param>
    /// <param name="system">The device's system, for the app's <c>min_system</c>.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="LanternException">The server's own error when nobody else gives the file.</exception>
    /// <exception cref="IntegrityException">Its index does not agree with its document.</exception>
    /// <exception cref="SystemTooOldException">The device is below an exact <c>min_system</c>: nothing was read.</exception>
    /// <exception cref="DocumentException">There is no device key.</exception>
    public async Task<Source> DownloadWithoutServerAsync(
        App app, KeptPermit? kept, IDownloadSink sink, Sources sources, SystemOptions? system = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(sink);
        ArgumentNullException.ThrowIfNull(sources);
        var route = await NearbyRouteAsync(app, kept, sources, system, cancellationToken).ConfigureAwait(false);
        var index = await IndexNearbyAsync(route, app.Chunks, sources, cancellationToken).ConfigureAwait(false);
        return await SaveAsync(route, index, sink, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// <see cref="DownloadWithoutServerAsync"/> a chunk at a time, for an installer, as <see cref="ReadAppCheckedAsync"/> gives it
    /// (§ 22.5): each chunk is checked by the index, whoever gave the index too. The bytes are valid until the next chunk.
    /// </summary>
    /// <exception cref="DocumentException">Before any chunk: nobody gives an index for the file.</exception>
    /// <exception cref="IntegrityException">After the last chunk: the whole file is not its document's.</exception>
    public async IAsyncEnumerable<ReadOnlyMemory<byte>> ReadWithoutServerAsync(
        App app, KeptPermit? kept, Sources sources, SystemOptions? system = null, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(sources);
        var route = await NearbyRouteAsync(app, kept, sources, system, cancellationToken).ConfigureAwait(false);
        var index = await IndexNearbyAsync(route, app.Chunks, sources, cancellationToken).ConfigureAwait(false)
            ?? throw new DocumentException("chunks", "nobody gave an index for this file");
        using var reader = new FileReader(route, index);
        while (await reader.NextAsync(cancellationToken).ConfigureAwait(false) is { } part)
        {
            yield return part.Bytes;
        }
    }

    private async Task<Route> NearbyRouteAsync(App app, KeptPermit? kept, Sources sources, SystemOptions? system, CancellationToken cancellationToken)
    {
        DeviceKey();
        await SystemRules.CheckAsync(app, system, cancellationToken).ConfigureAwait(false);
        if (app.Size < 0)
        {
            throw new DocumentException("size", "a negative size");
        }

        var good = kept is not null && kept.Good(Seconds) && kept.Lists(app.Sha256) ? kept : null;
        var expected = new Expected(app.Sha256, app.Size);
        return new Route(this, OnOriginUrl(app.File, "a file"), expected, sources, [])
        {
            Nearby = new Nearby(good, sources.Peers, app.Sha256, sources.Memory?.Time ?? TimeProvider.System, sources.PeerLinks),
        };
    }

    // The file's chunk index, checked: the server's, or from a holder; null when nobody gives it, and the whole is checked at the
    // end.
    private async Task<ChunkList?> IndexNearbyAsync(Route route, ChunksRef? chunks, Sources sources, CancellationToken cancellationToken)
    {
        if (chunks is not { Size: >= 1 and <= Limits.MaxChunkIndex })
        {
            return null;
        }

        route.Hurry();
        var expected = route.Expected;
        while (route.Current() is { IsServer: true } server)
        {
            try
            {
                return await IndexAsync(chunks, expected, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception error) when (error is IntegrityException or DocumentException or NewerSchemaException or UnexpectedResponseException or ProblemException { Kind: ProblemKind.NotFound })
            {
                return null;
            }
            catch (LanternException error)
            {
                if (error is ProblemException { Kind: ProblemKind.InMaintenance or ProblemKind.Queued } && !Nearby.TakesOver(error))
                {
                    throw;
                }

                if (!await route.FailedAsync(server, error, cancellationToken).ConfigureAwait(false))
                {
                    throw;
                }

                await route.PauseAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        var nearby = route.Nearby!;
        foreach (var holder in nearby.Holders(route.Left))
        {
            byte[] raw;
            try
            {
                raw = await HolderIndexAsync(nearby, holder, chunks, expected.Sha256, sources, cancellationToken).ConfigureAwait(false);
            }
            catch (LanternException error)
            {
                var status = error is ProblemException problem ? problem.Status : (error as UnexpectedResponseException)?.Status;
                if (status is not (404 or 429) || !holder.Met)
                {
                    // It is left; one without the index may hold the file.
                    await route.FailedAsync(new RouteOrigin(holder.Peer is null ? Source.Named : Source.Peer, holder.Url, null, false, null!), error, cancellationToken).ConfigureAwait(false);
                }

                continue;
            }

            try
            {
                return ChunkRules.ReadChunkIndex(raw, chunks, expected.Sha256, expected.Size);
            }
            catch (LanternException)
            {
                return null; // the server's own, as it is
            }
        }

        return null;
    }

    // The bytes of the index from a holder, checked by the server's document, in the time that the slowest is given.
    private async Task<byte[]> HolderIndexAsync(Nearby nearby, NearHolder holder, ChunksRef chunks, string sha256, Sources sources, CancellationToken cancellationToken)
    {
        using var response = await AskHolderAsync(nearby, holder, holder.Base + "/v1/chunks/sha256/" + sha256, sha256, null, sources, cancellationToken).ConfigureAwait(false);
        if (response.Status != 200)
        {
            throw SourceFailure(Text.Clip(holder.Base, 100), response.Status, response.Headers);
        }

        var time = Pace.Silence + TimeSpan.FromSeconds(chunks.Size / Pace.Slowest);
        var raw = await ReadWithinAsync(response, (int)chunks.Size, time, nearby.Time, holder.Base, cancellationToken).ConfigureAwait(false);
        return raw.Length == chunks.Size && Digests.Sha256Hex(raw) == chunks.Sha256
            ? raw
            : throw new IntegrityException(Text.Clip(holder.Base, 100) + ": another chunk index");
    }

    // The answer of a holder for a range of the file; the caller checks it.
    private async Task<TransportResponse> OpenHolderAsync(Nearby nearby, NearHolder holder, string sha256, long start, long end, Sources sources, CancellationToken cancellationToken)
    {
        var response = await AskHolderAsync(nearby, holder, holder.Url, sha256, new ByteRange(start, end), sources, cancellationToken).ConfigureAwait(false);
        Hear(sha256, holder.Peer is null ? Source.Named : Source.Peer, response);
        return response;
    }

    // Asks a holder on the permit: once more by the holder's time, when that is why it refused (L-27.6-5).
    private async Task<TransportResponse> AskHolderAsync(
        Nearby nearby, NearHolder holder, string url, string sha256, ByteRange? range, Sources sources, CancellationToken cancellationToken)
    {
        var kept = nearby.Kept!;
        var device = DeviceKey();
        if (!holder.Met)
        {
            holder.Shown = await MeetAsync(nearby, holder, kept, sources, cancellationToken).ConfigureAwait(false);
            holder.Met = true;
        }

        for (var again = false; ; again = true)
        {
            var created = (long)Math.Max(Math.Floor(Now + holder.Offset), 0);
            var request = PlainRequest("GET", url);
            foreach (var (name, value) in kept.Headers(device, sha256, "GET", url, holder.Shown, created, NewNonce()).Entries)
            {
                request.Headers.Set(name, value);
            }

            if (range is { } part)
            {
                request.Headers.Set("Range", part.Header);
            }

            var response = await SendHolderAsync(holder, request, holder.Shown, sources, cancellationToken).ConfigureAwait(false);
            if (response.Status is 200 or 206)
            {
                return response;
            }

            var (status, headers) = (response.Status, response.Headers);
            response.Dispose();
            var date = headers["Date"] is { } text ? ParseHttpDate(text) : null;
            if (date is null || OfflineRules.AfterHolder(status, created, (long)date.Value, again) != HolderStep.Sign)
            {
                throw SourceFailure(Text.Clip(url, 100), status, headers);
            }

            holder.Offset = date.Value - Now;
        }
    }

    // What a holder is sent besides the permit: nothing of the user, of the device nor of the server.
    private TransportRequest PlainRequest(string method, string url) =>
        new(method, url, new Headers().Set("User-Agent", _options.UserAgent).Set("Accept-Encoding", "identity"));

    private Task<TransportResponse> SendHolderAsync(NearHolder holder, TransportRequest request, string? spki, Sources sources, CancellationToken cancellationToken)
    {
        var timeout = Pace.Silence < _options.Timeout ? Pace.Silence : _options.Timeout;
        if (holder.Peer is not null)
        {
            return sources.PeerTransport is IPeerKeys keys && spki is not null
                ? keys.SendAsync(request, spki, timeout, cancellationToken)
                : throw NoWay(holder);
        }

        return sources.SourceTransport is { } transport ? transport.SendAsync(request, spki, timeout, cancellationToken) : throw NoWay(holder);
    }

    private static TransportException NoWay(NearHolder holder) => new(Text.Clip(holder.Base, 100) + ": no way to reach it");

    // Checks a holder before anything of the permit goes to it, and gives the key to sign for: the permit goes over connections
    // that show it alone (L-27.6-3, L-27.6-8). It is the one that the server gave for a mirror, one that the CA store vouches for
    // when it gave none, or whatever a console shows, whose card, read over it, decides (L-27.5-7).
    private async Task<string?> MeetAsync(Nearby nearby, NearHolder holder, KeptPermit kept, Sources sources, CancellationToken cancellationToken)
    {
        if (holder.Peer is not { } peer)
        {
            if (!holder.Base.StartsWith("https://", StringComparison.Ordinal))
            {
                return null;
            }

            if (holder.Spki is { } given)
            {
                return given;
            }

            using var look = await SendHolderAsync(holder, PlainRequest("HEAD", holder.Base), null, sources, cancellationToken).ConfigureAwait(false);
            return look.Spki?.ToLowerInvariant() ?? throw new TransportException(Text.Clip(holder.Base, 100) + ": it shows no certificate");
        }

        if (sources.PeerTransport is not IPeerKeys keys)
        {
            throw NoWay(holder);
        }

        var shown = await keys.KeyAsync(peer, Pace.Silence < _options.Timeout ? Pace.Silence : _options.Timeout, cancellationToken).ConfigureAwait(false);
        var request = PlainRequest("GET", holder.Base + "/v1/offline/cards/" + kept.Says.Uid);
        request.Headers.Set("Accept", Origins.JsonType);
        using var response = await SendHolderAsync(holder, request, shown, sources, cancellationToken).ConfigureAwait(false);
        if (response.Status != 200)
        {
            throw SourceFailure(Text.Clip(request.Url, 100), response.Status, response.Headers);
        }

        var card = Document(await ReadWithinAsync(response, ErrorBody, Pace.Silence, nearby.Time, holder.Base, cancellationToken).ConfigureAwait(false), "card", OfflineCard.FromJson);
        return OfflineRules.VouchedFor(card.Card, kept.Says.Uid, kept.ServerKey.Span, peer.Uid, shown, Seconds)
            ? shown
            : throw new UnexpectedResponseException(Text.Clip(holder.Base, 100) + ": the server does not vouch for it");
    }

    // Reads an answer whole, `limit` bytes and `time` at most.
    private static async Task<byte[]> ReadWithinAsync(TransportResponse response, int limit, TimeSpan time, TimeProvider clock, string what, CancellationToken cancellationToken)
    {
        using var late = new CancellationTokenSource(time, clock);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, late.Token);
        try
        {
            return await Bodies.ReadAsync(response.Body, limit, Text.Clip(what, 100), deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TransportException(Text.Clip(what, 100) + ": too slow");
        }
    }
}
