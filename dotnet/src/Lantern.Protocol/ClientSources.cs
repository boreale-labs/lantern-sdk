// SPDX-License-Identifier: MIT

using System.Runtime.CompilerServices;

namespace Lantern;

/// <summary>Where a file came from.</summary>
public enum Source
{
    /// <summary>A peer of the network (§ 19.4).</summary>
    Peer,

    /// <summary>One of the file's mirrors (§ 19.2).</summary>
    Mirror,

    /// <summary>The server.</summary>
    Server,

    /// <summary>A mirror the server named in the file's grant (§ 19.7).</summary>
    Named,
}

/// <summary>
/// Where a file is looked for before the server is asked. Mirrors and peers are reached through transports of their own: a
/// mirror's certificate is checked as any site's, a peer's is its own and nobody pins it (§ 19.4), so neither is the
/// transport of the client, which pins the server's key.
/// </summary>
public sealed record Sources
{
    /// <summary>Peers to try first, in order: those that take this server's grants. A grant is asked of the server once.</summary>
    public IReadOnlyList<Peer> Peers { get; init; } = [];

    /// <summary>The transport that reaches the peers; it must accept a certificate of the peer's own (§ 19.4).</summary>
    public ITransport? PeerTransport { get; init; }

    /// <summary>
    /// Whether this device's user opened or joined a link between two devices (SPEC.md § 19.8): the link's peers
    /// (<c>169.254.0.0/16</c>) are then asked too, over HTTPS alone (L-19.8-2). Off unless the app says so, for the transfer
    /// its user chose (L-19.8-3).
    /// </summary>
    public bool PeerLinks { get; init; }

    /// <summary>
    /// The transport that reaches the mirrors; it must check certificates as a browser does. The file's own mirrors
    /// (§ 19.2) are tried after the peers.
    /// </summary>
    public ITransport? MirrorTransport { get; init; }

    /// <summary>
    /// The transport that reaches the mirrors the server names in the file's grant (§ 19.7), which are then tried before any
    /// other, in the server's order: <see cref="HttpSourceTransport"/>. <c>null</c>: they are not used.
    /// </summary>
    public ISourceTransport? SourceTransport { get; init; }

    /// <summary>
    /// What is remembered of those mirrors for an hour: which one lied, and how fast each was. Keep one per server for as
    /// long as the application runs; <c>null</c> remembers nothing after the call.
    /// </summary>
    public MirrorMemory? Memory { get; init; }
}

// Mirrors and peers (SPEC.md § 19): a file read from somewhere nearer than the server, checked as if the server had
// served it. They are untrusted: nothing they say (a size, a header, a redirect) decides anything, the bytes are checked
// against the server's document before anything is kept (L-19.1-1), and they get none of the server's credentials
// (L-19.1-2): no token, no signature, no cookie. A peer gets a grant (§ 19.3) and nothing else.
public sealed partial class LanternClient
{
    // The seconds a grant may live beyond peers.grant_lifetime before it is refused: the clocks of the two sides are
    // not the same to the second.
    private const int GrantSlack = 60;

    // The most peers asked of one file (L-19.5-2).
    private const int MaxPeers = 2;

    // The peers that take this server's grants and are on the LAN (§ 19.5): the grant goes to no public address an
    // advertisement names. At most MaxPeers, in order. `link`: the user opened or joined a link between two devices
    // (§ 19.8), whose peers are then asked too, over HTTPS alone (L-19.8-2, L-19.8-3).
    internal static List<Peer> PeersToAsk(string? uid, IReadOnlyList<Peer> peers, bool link = false)
    {
        var chosen = new List<Peer>();
        foreach (var peer in peers)
        {
            if (chosen.Count >= MaxPeers)
            {
                break;
            }

            if (uid is not null && peer.Servers.Contains(uid) && PeerRules.NearPeer(peer.Address, peer.Tls, link))
            {
                chosen.Add(peer);
            }
        }

        return chosen;
    }

    // A 429 or a 503 of a mirror may say when to come back, which is all that is read of it.
    private static LanternException SourceFailure(string what, int status, Headers headers) =>
        status is 429 or 503 ? Error(what, status, headers, []) : new UnexpectedResponseException(
            status is >= 300 and < 400
                ? Text.Format($"{what}: a redirect ({status}), which Lantern never sends")
                : Text.Format($"{what}: status {status}"),
            status);

    /// <summary>
    /// A grant to read a file from a peer (SPEC.md § 19.3), by its SHA-256, for the scope <c>library</c>. It is checked
    /// before it is given: it names this file and its size, it is signed by the server's grant key (the handshake's
    /// <c>peers.key</c>) for this server's <c>uid</c>, and it lives <c>peers.grant_lifetime</c> seconds at most (L-19.3-2).
    /// </summary>
    /// <exception cref="ProblemException"><c>NotFound</c> for a file the server would not serve.</exception>
    /// <exception cref="UnexpectedResponseException">A grant that does not hold, or from a server that offers no peers.</exception>
    public async Task<Grant> GrantAsync(string sha256, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sha256);
        if (!PeerRules.LowerHex(sha256))
        {
            throw new DocumentException("sha256", "64 lower-case hex digits");
        }

        var reply = await SendAsync(new Call("grant", "/grants/sha256/" + sha256), cancellationToken).ConfigureAwait(false);
        var grant = Document(reply.Body, "grant", Grant.FromJson);
        if (Hello is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        static UnexpectedResponseException Bad(string why) => new("grant: " + why);
        if (Hello is not { Peers: { } peers } hello)
        {
            throw Bad("a grant from a server that offers no peers");
        }

        if (PeerRules.GrantKey(peers) is null)
        {
            throw Bad("the server's grant key is not a key");
        }

        var now = (long)Math.Floor(Now);
        var payload = PeerRules.VerifyGrant(grant.GrantValue, new Dictionary<string, string> { [hello.Uid] = peers.Key }, now)
            ?? throw Bad("it does not verify with the server's grant key");
        if (grant.GrantValue.Length > PeerRules.GrantLimit)
        {
            throw Bad("above its limit");
        }

        if (grant.Sha256 != sha256 || payload.Sha256 != sha256)
        {
            throw Bad("it names another file");
        }

        if (payload.Size != grant.Size)
        {
            throw Bad("its size is not the document's");
        }

        return peers.GrantLifetime > PeerRules.GrantLifetimeLimit || payload.Exp > now + peers.GrantLifetime + GrantSlack
            ? throw Bad("it lives longer than peers.grant_lifetime")
            : grant;
    }

    /// <summary>
    /// Saves an app's file into <paramref name="sink"/> as <see cref="DownloadAppAsync(App, IDownloadSink, CancellationToken)"/> does, from a peer or a mirror
    /// when it can, and from the server when none gives the file (see
    /// <see cref="DownloadViaAsync(string, IReadOnlyList{Mirror}, ChunksRef?, Expected, IDownloadSink, Sources, CancellationToken)"/>).
    /// Gives the source the file came from.
    /// </summary>
    public Task<Source> DownloadAppViaAsync(App app, IDownloadSink sink, Sources sources, CancellationToken cancellationToken = default) =>
        DownloadAppViaAsync(app, sink, sources, null, cancellationToken);

    /// <summary>
    /// As <see cref="DownloadAppViaAsync(App, IDownloadSink, Sources, CancellationToken)"/>, after the app's <c>min_system</c>
    /// is checked against the device's system version, before any source is asked (L-6.1-8, L-6.1-9).
    /// </summary>
    /// <exception cref="SystemTooOldException">The device is below an exact <c>min_system</c> and nothing said to go on, or the prompt stopped it.</exception>
    public async Task<Source> DownloadAppViaAsync(App app, IDownloadSink sink, Sources sources, SystemOptions? system, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        await SystemRules.CheckAsync(app, system, cancellationToken).ConfigureAwait(false);
        return app.Size < 0
            ? throw new DocumentException("size", "a negative size")
            : await DownloadViaAsync(OnOriginUrl(app.File, "download"), app.Mirrors ?? [], app.Chunks, new Expected(app.Sha256, app.Size), sink, sources, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// A homebrew package's file saved as <see cref="DownloadAppViaAsync(App, IDownloadSink, Sources, CancellationToken)"/>
    /// saves an app's, after the checks of <see cref="HomebrewRules.CheckPackage"/> (manifest, signature) and before a byte is
    /// written.
    /// </summary>
    /// <exception cref="DocumentException">A package's check.</exception>
    /// <exception cref="IntegrityException">A digest or a signature that does not verify: nothing is downloaded.</exception>
    public Task<Source> DownloadPackageViaAsync(Homebrew entry, Package package, IDownloadSink sink, Sources sources, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(package);
        HomebrewRules.CheckPackage(entry, package);
        return package.Size < 0
            ? throw new DocumentException("size", "a negative size")
            : DownloadViaAsync(OnOriginUrl(package.File, "download"), package.Mirrors ?? [], package.Chunks, new Expected(package.Sha256, package.Size), sink, sources, cancellationToken);
    }

    /// <summary>
    /// As <see cref="DownloadViaAsync(string, IReadOnlyList{Mirror}, ChunksRef?, Expected, IDownloadSink, Sources, CancellationToken)"/>,
    /// for a file whose chunk index is not known.
    /// </summary>
    public Task<Source> DownloadViaAsync(
        string url,
        IReadOnlyList<Mirror> mirrors,
        Expected expected,
        IDownloadSink sink,
        Sources sources,
        CancellationToken cancellationToken = default) => DownloadViaAsync(url, mirrors, null, expected, sink, sources, cancellationToken);

    /// <summary>
    /// A file of the library (an app's, a homebrew package's) saved into <paramref name="sink"/> from a peer or a mirror
    /// when it can, and from the server when none gives it (L-19.1-3): a source that fails, or whose bytes fail the
    /// check, is passed by. A copy a source left half done is resumed from the next one. It gives the source the file
    /// came from: the last that served, when there were several.
    /// </summary>
    /// <remarks>
    /// When the server names mirrors for the file (SPEC.md § 19.7) and <see cref="Sources.SourceTransport"/> reaches them, the
    /// file is read as ranges of 64 MiB: each chunk is checked by the server's index before it is kept, when the file has one,
    /// and what an interrupted call left in the sink is taken again. A source that lies, refuses, stalls for ten seconds or
    /// slows down is left for the next one, then for the server, from the last chunk checked: the only error is what the
    /// server itself answers. One that asks to come back later (429, or 503 with <c>Retry-After</c>) is passed by until then;
    /// the server is waited for, <see cref="ClientOptions.Patience"/> at most. A file of 100 MB or more with an index is read from the fastest of the first three when it is
    /// twice as fast as the first, measured with bytes the file needs anyway.
    /// <para>
    /// A maintenance of the server (SPEC.md § 4.4) leaves the mirrors as they are; what only the server gives is waited for as
    /// <see cref="ClientOptions.OnMaintenance"/> says. Without it its error is thrown, and the next call goes on from what is
    /// kept.
    /// </para>
    /// </remarks>
    /// <param name="url">The file's route on the server.</param>
    /// <param name="mirrors">Its own mirrors (those a client may not read are passed by).</param>
    /// <param name="chunks">Where its chunk index is, <c>null</c> for a file without one.</param>
    /// <param name="expected">Its size and SHA-256 from the server's document.</param>
    /// <param name="sink">Where it goes; an <see cref="ITruncatingSink"/> keeps more of an interrupted call.</param>
    /// <param name="sources">The peers and the transports to look at first.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="PinMismatchException">The server's key is not the pinned one, whatever the source (at once).</exception>
    public async Task<Source> DownloadViaAsync(
        string url,
        IReadOnlyList<Mirror> mirrors,
        ChunksRef? chunks,
        Expected expected,
        IDownloadSink sink,
        Sources sources,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(mirrors);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(sink);
        ArgumentNullException.ThrowIfNull(sources);
        var route = await RouteAsync(url, mirrors, expected, sources, cancellationToken).ConfigureAwait(false);
        while (route.Unanswered && !route.HasSources && _waiting.Holds("library") is not null)
        {
            await WaitOverAsync(expected.Sha256, Join(url, "download"), HeldBack(), cancellationToken).ConfigureAwait(false);
            await route.RenewAsync(cancellationToken).ConfigureAwait(false); // its mirrors spare a server that has just come back
        }

        if (expected.Size > 0 && route.Named().Count > 0)
        {
            try
            {
                return await SaveAsync(route, chunks, sink, cancellationToken).ConfigureAwait(false);
            }
            catch (IntegrityException)
            {
                // The server's index does not agree with its document: the whole file from it (L-22.3-4)
                await DownloadAsync(url, sink, expected, false, cancellationToken).ConfigureAwait(false);
                return Source.Server;
            }
        }

        var tried = false;
        if (route.Grant is { } grant && sources.PeerTransport is { } peerTransport)
        {
            foreach (var peer in route.Peers)
            {
                if (route.BlobOf(peer) is not { } target)
                {
                    continue;
                }

                tried = true;
                var extra = new Headers().Set(PeerRules.GrantHeader, grant.GrantValue);
                if (await ReadSourceAsync(Source.Peer, peerTransport, target, extra, sink, expected, cancellationToken).ConfigureAwait(false))
                {
                    return Source.Peer;
                }
            }
        }

        if (sources.MirrorTransport is { } mirrorTransport)
        {
            foreach (var address in route.Mirrors)
            {
                tried = true;
                if (await ReadSourceAsync(Source.Mirror, mirrorTransport, address, new Headers(), sink, expected, cancellationToken).ConfigureAwait(false))
                {
                    return Source.Mirror;
                }
            }
        }

        try
        {
            await DownloadAsync(url, sink, expected, true, cancellationToken).ConfigureAwait(false);
        }
        catch (IntegrityException) when (tried)
        {
            // What a source left half done was not the file's: the sink is clean now, and the server gives the whole.
            await DownloadAsync(url, sink, expected, true, cancellationToken).ConfigureAwait(false);
        }

        return Source.Server;
    }

    // One read of a file at an address that is not the server's: none of the server's credentials goes, a redirect is
    // not followed, and the answer is checked as the server's is. Whether it gave the file.
    private async Task<bool> ReadSourceAsync(Source kind, ITransport transport, string target, Headers extra, IDownloadSink sink, Expected expected, CancellationToken cancellationToken)
    {
        try
        {
            await RunDownloadAsync(
                target,
                sink,
                expected,
                true,
                false,
                async (offset, token) =>
                {
                    var headers = new Headers()
                        .Set("User-Agent", _options.UserAgent)
                        .Set("Accept", "*/*")
                        .Set("Accept-Encoding", "identity");
                    if (offset > 0)
                    {
                        headers.Set("Range", Text.Format($"bytes={offset}-"));
                    }

                    foreach (var (name, value) in extra.Entries)
                    {
                        headers.Set(name, value);
                    }

                    var response = await transport.SendAsync(new TransportRequest("GET", target, headers), _options.Timeout, token).ConfigureAwait(false);
                    Hear(expected.Sha256, kind, response);
                    return response;
                },
                (what, status, given, _) => SourceFailure(what, status, given),
                cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (Exception error) when (error is not OperationCanceledException)
#pragma warning disable CA1031 // a source that fails is passed by
        {
            return false;
        }
#pragma warning restore CA1031
    }

    /// <summary>
    /// An app's file a chunk at a time, for an installer that takes it as it comes (SPEC.md § 22.5): see
    /// <see cref="ReadCheckedAsync"/>. Its <c>min_system</c> is checked first, as a download does.
    /// </summary>
    /// <exception cref="SystemTooOldException">The device is below an exact <c>min_system</c> and nothing said to go on, or the prompt stopped it.</exception>
    /// <exception cref="DocumentException">Before any chunk: the file has no index a client can use.</exception>
    /// <exception cref="IntegrityException">After the last chunk: the whole file is not its document's.</exception>
    public async IAsyncEnumerable<ReadOnlyMemory<byte>> ReadAppCheckedAsync(
        App app, Sources? sources = null, SystemOptions? system = null, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        await SystemRules.CheckAsync(app, system, cancellationToken).ConfigureAwait(false);
        await foreach (var chunk in ReadCheckedAsync(app.File, app.Mirrors ?? [], app.Chunks, new Expected(app.Sha256, app.Size), sources, cancellationToken).ConfigureAwait(false))
        {
            yield return chunk;
        }
    }

    /// <summary>
    /// A file of the library (an app's, a homebrew package's) a chunk at a time, read where
    /// <see cref="DownloadViaAsync(string, IReadOnlyList{Mirror}, ChunksRef?, Expected, IDownloadSink, Sources, CancellationToken)"/>
    /// reads it: each chunk is held whole and checked by the server's index before it is given (L-22.5-1, L-22.5-2); one that
    /// fails is taken from the next source (L-22.5-4). The bytes are valid until the next chunk.
    /// </summary>
    /// <remarks>
    /// Make nothing final before the loop ended without an error, and undo what was installed when it ends with one
    /// (L-22.5-3).
    /// </remarks>
    /// <param name="url">The file's route on the server.</param>
    /// <param name="mirrors">Its own mirrors.</param>
    /// <param name="chunks">Where its chunk index is.</param>
    /// <param name="expected">Its size and SHA-256 from the server's document.</param>
    /// <param name="sources">Where to look first; <c>null</c> for the server alone.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <exception cref="DocumentException">Before any chunk: the file has no index a client can use. Download it whole.</exception>
    /// <exception cref="IntegrityException">After the last chunk: the whole file is not its document's.</exception>
    public async IAsyncEnumerable<ReadOnlyMemory<byte>> ReadCheckedAsync(
        string url,
        IReadOnlyList<Mirror> mirrors,
        ChunksRef? chunks,
        Expected expected,
        Sources? sources = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(mirrors);
        ArgumentNullException.ThrowIfNull(expected);
        var index = await AwaitedIndexAsync(chunks, expected, cancellationToken).ConfigureAwait(false);
        var route = await RouteAsync(OnOriginUrl(url, "download"), mirrors, expected, sources ?? new Sources(), cancellationToken).ConfigureAwait(false);
        using var reader = new FileReader(route, index);
        while (await reader.NextAsync(cancellationToken).ConfigureAwait(false) is { } part)
        {
            yield return part.Bytes;
        }
    }
}
