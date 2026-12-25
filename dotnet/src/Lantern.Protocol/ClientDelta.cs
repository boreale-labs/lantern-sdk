// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>What a differential download saved (SPEC.md § 22.3).</summary>
/// <param name="Reused">The bytes taken from the seeds.</param>
/// <param name="Read">The bytes read, in <paramref name="Ranges"/> ranges.</param>
/// <param name="Ranges">The ranges read.</param>
/// <param name="Size">The file's size.</param>
public sealed record DeltaReport(long Reused, long Read, int Ranges, long Size);

public sealed partial class LanternClient
{
    /// <summary>The bytes of the index <paramref name="chunks"/> names (SPEC.md § 22.1), which <see cref="ChunkRules.ReadChunkIndex"/> then checks. The index is on the server's origin.</summary>
    private async Task<byte[]> ChunkIndexBytesAsync(ChunksRef chunks, CancellationToken cancellationToken)
    {
        var target = OnOriginUrl(chunks.Url, "a chunk index");
        var reply = await SendAsync(new Call("chunk index", string.Empty) { Url = target, File = true }, cancellationToken).ConfigureAwait(false);
        return reply.Body.Length > Limits.MaxChunkIndex
            ? throw new DocumentException("chunk index", Text.Format($"more than {Limits.MaxChunkIndex} bytes"))
            : reply.Body;
    }

    /// <summary>
    /// The file's bytes <paramref name="start"/> to <paramref name="end"/>, inclusive, which are those of
    /// <paramref name="chunks"/>, and exactly those: each chunk is checked by its SHA-256 as it comes, and a source that fails,
    /// or sends another range or more bytes, is left for the next one (L-22.3-3), which is asked for the rest alone. The error
    /// is the server's.
    /// </summary>
    private static async Task<byte[]> ReadRangeAsync(Route route, List<ChunkEntry> chunks, long start, long end, CancellationToken cancellationToken)
    {
        var data = new byte[end - start + 1];
        var got = 0;
        var done = 0;
        while (done < chunks.Count)
        {
            if (route.NeedsGrant)
            {
                await route.RenewAsync(cancellationToken).ConfigureAwait(false);
            }

            await route.PauseAsync(cancellationToken).ConfigureAwait(false);
            var origin = route.Current();
            using var range = new RangeReader(route, origin, start + got, end, chunks[done..]);
            try
            {
                while (await range.NextAsync(cancellationToken).ConfigureAwait(false) is { } chunk)
                {
                    chunk.CopyTo(data.AsMemory(got));
                    got += chunk.Length;
                    done++;
                    route.Later.Came(origin.Url);
                }
            }
            catch (Exception error) when (!cancellationToken.IsCancellationRequested)
            {
                // A source that fails is left, and the next one goes on from the last chunk checked
                if (!await route.FailedAsync(origin, error, cancellationToken).ConfigureAwait(false))
                {
                    throw;
                }
            }
        }

        return data;
    }

    /// <summary>
    /// Saves the file at <paramref name="url"/> into <paramref name="sink"/> as <see cref="DownloadAsync"/> does, taking
    /// from <paramref name="seeds"/>, the bytes the caller holds of older versions, each chunk of the file's index
    /// (<paramref name="chunks"/>, SPEC.md § 22.3) it finds there, and reading the others as ranges of the file. Each
    /// chunk, and then the file, is checked before the sink commits.
    /// </summary>
    /// <remarks>
    /// The whole file is read instead (L-22.3-4), and <c>null</c> is returned, when the client cannot use an index: the
    /// file has none, the server withdrew the family, the index is not usable, no chunk was found in the seeds, or a
    /// range or a chunk failed. Nothing of a failed attempt stays in the sink.
    /// <para>
    /// A maintenance of the server (SPEC.md § 4.4) is none of these: it is waited for as
    /// <see cref="ClientOptions.OnMaintenance"/> says; without it its error is thrown, and what was put together stays in the
    /// sink, which counts as one more seed of the next call. This device's turn (§ 25) is waited for as
    /// <see cref="ClientOptions.OnQueue"/> says, the same.
    /// </para>
    /// </remarks>
    /// <exception cref="PinMismatchException">The server's key is not the pinned one (at once).</exception>
    /// <exception cref="InsecureTransportException">Plain HTTP to an address that is not a loopback one (at once).</exception>
    public Task<DeltaReport?> DownloadWithSeedsAsync(
        string url,
        ChunksRef? chunks,
        Expected expected,
        IDownloadSink sink,
        IReadOnlyList<byte[]> seeds,
        CancellationToken cancellationToken = default) => DownloadWithSeedsAsync(url, [], chunks, expected, sink, seeds, new Sources(), cancellationToken);

    /// <summary>
    /// As <see cref="DownloadWithSeedsAsync(string, ChunksRef?, Expected, IDownloadSink, IReadOnlyList{byte[]}, CancellationToken)"/>,
    /// reading what the seeds lack where
    /// <see cref="DownloadViaAsync(string, IReadOnlyList{Mirror}, ChunksRef?, Expected, IDownloadSink, Sources, CancellationToken)"/>
    /// reads a file: the mirrors the server names in its grant, the peers, its own <paramref name="mirrors"/>, and last the
    /// server. A source that fails a range is left for this file. The whole file, when it must be read, comes from the same
    /// places.
    /// </summary>
    /// <exception cref="PinMismatchException">The server's key is not the pinned one (at once).</exception>
    /// <exception cref="InsecureTransportException">Plain HTTP to an address that is not a loopback one (at once).</exception>
    public async Task<DeltaReport?> DownloadWithSeedsAsync(
        string url,
        IReadOnlyList<Mirror> mirrors,
        ChunksRef? chunks,
        Expected expected,
        IDownloadSink sink,
        IReadOnlyList<byte[]> seeds,
        Sources sources,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(mirrors);
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(sink);
        ArgumentNullException.ThrowIfNull(seeds);
        async Task<DeltaReport?> WholeAsync()
        {
            var held = await sink.HeldSizeAsync(cancellationToken).ConfigureAwait(false) > 0;
            try
            {
                await DownloadViaAsync(url, mirrors, chunks, expected, sink, sources, cancellationToken).ConfigureAwait(false);
            }
            catch (IntegrityException) when (held)
            {
                // What an earlier call left was not the file's: the sink is clean now
                await DownloadViaAsync(url, mirrors, chunks, expected, sink, sources, cancellationToken).ConfigureAwait(false);
            }

            return null;
        }

        if (chunks is null || seeds.Count == 0)
        {
            return await WholeAsync().ConfigureAwait(false);
        }

        if (Hello is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        if (Hello?.Features.TryGetValue("deltas", out var level) == true && level == 0)
        {
            return await WholeAsync().ConfigureAwait(false);
        }

        ChunkList index;
        try
        {
            index = await AwaitedIndexAsync(chunks, expected, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not (PinMismatchException or InsecureTransportException or OperationCanceledException
            or ProblemException { Kind: ProblemKind.InMaintenance or ProblemKind.Queued }))
#pragma warning disable CA1031 // no index a client can use: the file is read whole (L-22.3-4)
        {
            return await WholeAsync().ConfigureAwait(false);
        }
#pragma warning restore CA1031

        if (await LeftoverAsync(sink, expected.Size, cancellationToken).ConfigureAwait(false) is { } leftover)
        {
            seeds = [.. seeds, leftover];
        }

        try
        {
            if (await DeltaAttemptAsync(url, mirrors, index, expected, sink, seeds, sources, cancellationToken).ConfigureAwait(false) is { } report)
            {
                return report;
            }
        }
        catch (ProblemException error) when (Later.Asked(error))
        {
            // Asked again at once, the server would only say so again
            await sink.ResetAsync(CancellationToken.None).ConfigureAwait(false);
            throw;
        }
        catch (Exception error) when (error is not (PinMismatchException or InsecureTransportException or OperationCanceledException
            or ProblemException { Kind: ProblemKind.InMaintenance or ProblemKind.Queued }))
#pragma warning disable CA1031 // a source or a chunk failed: what was written is dropped, and the file is read whole (L-22.3-4)
        {
            await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
        }
#pragma warning restore CA1031

        return await WholeAsync().ConfigureAwait(false);
    }

    // The most that an interrupted call left which is read again as a seed, held in memory as they are.
    private const long LeftoverLimit = 256 << 20;

    // What an interrupted call left in the sink of a file of `size` bytes: its chunks are checked as any seed's.
    private static async Task<byte[]?> LeftoverAsync(IDownloadSink sink, long size, CancellationToken cancellationToken)
    {
        var held = await sink.HeldSizeAsync(cancellationToken).ConfigureAwait(false);
        if (held == 0 || held > Math.Min(size, LeftoverLimit))
        {
            return null;
        }

        var bytes = new byte[held];
        await using var from = await sink.OpenHeldAsync(cancellationToken).ConfigureAwait(false);
        var read = await from.ReadAtLeastAsync(bytes, bytes.Length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
        return bytes[..read];
    }

    // One attempt: null when it finds nothing to reuse.
    private async Task<DeltaReport?> DeltaAttemptAsync(
        string url,
        IReadOnlyList<Mirror> mirrors,
        ChunkList index,
        Expected expected,
        IDownloadSink sink,
        IReadOnlyList<byte[]> seeds,
        Sources sources,
        CancellationToken cancellationToken)
    {
        var plan = ChunkRules.DeltaPlan(index, seeds);
        var reused = plan.Where(p => p.Piece.FromSeed).Sum(p => (long)p.Length);
        if (reused == 0)
        {
            return null;
        }

        var route = await RouteAsync(url, mirrors, expected, sources, cancellationToken).ConfigureAwait(false);
        await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
        long read = 0;
        var ranges = 0;
        await ChunkRules.Assemble(
            index,
            seeds,
            plan,
            async (start, end) =>
            {
                var wanted = plan.Where(p => p.Offset >= start && p.Offset <= end).Select(p => new ChunkEntry(p.Length, p.Sha256)).ToList();
                var data = await ReadRangeAsync(route, wanted, start, end, cancellationToken).ConfigureAwait(false);
                ranges++;
                read += data.Length;
                return data;
            },
            async piece => await sink.AppendAsync(piece, cancellationToken).ConfigureAwait(false),
            expected.Sha256,
            expected.Size).ConfigureAwait(false);
        await sink.CommitAsync(cancellationToken).ConfigureAwait(false);
        return new DeltaReport(reused, read, ranges, expected.Size);
    }

    /// <summary>An app's file saved with the chunks <paramref name="seeds"/> hold of an older version (see
    /// <see cref="DownloadWithSeedsAsync(string, ChunksRef?, Expected, IDownloadSink, IReadOnlyList{byte[]}, CancellationToken)"/>).</summary>
    public Task<DeltaReport?> DownloadAppWithSeedsAsync(App app, IDownloadSink sink, IReadOnlyList<byte[]> seeds, CancellationToken cancellationToken = default) =>
        DownloadAppWithSeedsAsync(app, sink, seeds, null, cancellationToken);

    /// <summary>
    /// An app's file saved with the chunks <paramref name="seeds"/> hold of an older version, after its <c>min_system</c>
    /// is checked as <see cref="DownloadAppAsync(App, IDownloadSink, SystemOptions?, CancellationToken)"/> does, before anything is read.
    /// </summary>
    /// <exception cref="SystemTooOldException">The device is below an exact <c>min_system</c> and nothing said to go on, or the prompt stopped it.</exception>
    public Task<DeltaReport?> DownloadAppWithSeedsAsync(App app, IDownloadSink sink, IReadOnlyList<byte[]> seeds, SystemOptions? system, CancellationToken cancellationToken = default) =>
        DownloadAppWithSeedsAsync(app, sink, seeds, new Sources(), system, cancellationToken);

    /// <summary>
    /// As <see cref="DownloadAppWithSeedsAsync(App, IDownloadSink, IReadOnlyList{byte[]}, SystemOptions?, CancellationToken)"/>, reading
    /// what the seeds lack from <paramref name="sources"/> first.
    /// </summary>
    /// <exception cref="SystemTooOldException">The device is below an exact <c>min_system</c> and nothing said to go on, or the prompt stopped it.</exception>
    public async Task<DeltaReport?> DownloadAppWithSeedsAsync(
        App app, IDownloadSink sink, IReadOnlyList<byte[]> seeds, Sources sources, SystemOptions? system, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        await SystemRules.CheckAsync(app, system, cancellationToken).ConfigureAwait(false);
        return app.Size < 0
            ? throw new DocumentException("size", "a negative size")
            : await DownloadWithSeedsAsync(
                app.File, app.Mirrors ?? [], app.Chunks, new Expected(app.Sha256, app.Size), sink, seeds, sources, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// A homebrew package's file saved with the chunks <paramref name="seeds"/> hold of an older version, after the
    /// checks of <see cref="HomebrewRules.CheckPackage"/> (manifest, signature) and before a byte is written.
    /// </summary>
    /// <exception cref="DocumentException">A package's check.</exception>
    /// <exception cref="IntegrityException">A package's check.</exception>
    public Task<DeltaReport?> DownloadPackageWithSeedsAsync(Homebrew entry, Package package, IDownloadSink sink, IReadOnlyList<byte[]> seeds, CancellationToken cancellationToken = default) =>
        DownloadPackageWithSeedsAsync(entry, package, sink, seeds, new Sources(), cancellationToken);

    /// <summary>
    /// As <see cref="DownloadPackageWithSeedsAsync(Homebrew, Package, IDownloadSink, IReadOnlyList{byte[]}, CancellationToken)"/>, reading
    /// what the seeds lack from <paramref name="sources"/> first.
    /// </summary>
    /// <exception cref="DocumentException">A package's check.</exception>
    /// <exception cref="IntegrityException">A package's check.</exception>
    public Task<DeltaReport?> DownloadPackageWithSeedsAsync(
        Homebrew entry, Package package, IDownloadSink sink, IReadOnlyList<byte[]> seeds, Sources sources, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(package);
        HomebrewRules.CheckPackage(entry, package);
        return package.Size < 0
            ? throw new DocumentException("size", "a negative size")
            : DownloadWithSeedsAsync(
                package.File, package.Mirrors ?? [], package.Chunks, new Expected(package.Sha256, package.Size), sink, seeds, sources, cancellationToken);
    }
}
