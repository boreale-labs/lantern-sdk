// SPDX-License-Identifier: MIT

using System.Globalization;

namespace Lantern;

// How a file is read by a route (SPEC.md § 19.7, § 22.5): as ranges, each chunk held whole and checked by the server's index
// before it is given, so that an origin that fails costs the chunk it was sending; without an index the bytes are worth
// nothing until the whole file is checked.
public sealed partial class LanternClient
{
    /// <summary>
    /// Checks an answer to a request for the bytes <paramref name="start"/> to <paramref name="end"/> of a file, before one is
    /// read: 206 of exactly that range, or 200 when the range is the whole file (RFC 9110 § 14.2), no <c>Content-Encoding</c>,
    /// and a <c>Repr-Digest</c>, if there is one, that is the document's. An origin that sends the whole file for a part of it
    /// is not read further (L-22.3-3).
    /// </summary>
    /// <exception cref="UnexpectedResponseException">Another answer than the one asked for.</exception>
    /// <exception cref="IntegrityException">The <c>Repr-Digest</c> of another file.</exception>
    private static void CheckRange(string what, TransportResponse response, long start, long end, Expected expected)
    {
        UnexpectedResponseException Bad(string why) => new(Text.Format($"{what}: {why}"));
        var headers = response.Headers;
        var encoding = headers["Content-Encoding"];
        if (!string.IsNullOrWhiteSpace(encoding) && !string.Equals(encoding.Trim(), "identity", StringComparison.OrdinalIgnoreCase))
        {
            throw Bad(Text.Format($"a file served with Content-Encoding \"{Text.Clip(encoding, 40)}\""));
        }

        if (response.Status != 200 || start != 0 || end != expected.Size - 1)
        {
            if (response.Status != 206)
            {
                throw Bad(Text.Format($"status {response.Status} for the bytes {start}-{end}"));
            }

            var given = headers["Content-Range"] ?? string.Empty;
            if (ContentRange(given) != (start, end, expected.Size))
            {
                throw Bad(Text.Format($"Content-Range \"{Text.Clip(given, 80)}\" is not bytes {start}-{end}/{expected.Size}"));
            }
        }

        if (Announced(headers) is { } length && length != end - start + 1)
        {
            throw Bad(Text.Format($"{length} bytes announced for the {end - start + 1} asked for"));
        }

        if (headers["Repr-Digest"] is { } digest && Digests.DigestSha256(digest) is { Length: > 0 } sha256
            && !string.Equals(sha256, expected.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new IntegrityException(Text.Format($"{what}: Repr-Digest \"{Text.Clip(digest, 80)}\" is not the document's SHA-256"));
        }
    }

    private static long? Announced(Headers headers) =>
        long.TryParse(headers["Content-Length"], NumberStyles.None, CultureInfo.InvariantCulture, out var length) ? length : null;

    /// <summary>Counts what an origin sends in the time spent waiting for it, and says when it is too slow (Annex B.19).</summary>
    internal sealed class SpeedWatch(Route route, RouteOrigin origin)
    {
        private double _best = route.Memory.Rate(origin.Url) ?? 0;
        private long _windowGot;
        private TimeSpan _windowWaited;
        private TimeSpan _waited;

        /// <summary>The bytes it sent.</summary>
        internal long Got { get; private set; }

        /// <summary>The rate at which it is to be left; <c>null</c> while it serves well enough.</summary>
        internal double? Slow { get; private set; }

        /// <summary>Counts <paramref name="bytes"/> that came after a wait.</summary>
        internal void Count(int bytes, TimeSpan waited)
        {
            Got += bytes;
            _waited += waited;
            _windowGot += bytes;
            _windowWaited += waited;
            if (_windowWaited < route.Pace.Silence)
            {
                return;
            }

            var rate = _windowGot / _windowWaited.TotalSeconds;
            (_windowGot, _windowWaited) = (0, TimeSpan.Zero);
            Slow = !origin.IsServer && (rate < route.Pace.Slowest || (rate < _best / 2 && route.MayChange)) && route.Nearby?.Leaves(rate, route.Left) != false ? rate : null;
            _best = Math.Max(_best, rate);
        }

        /// <summary>Notes the rate of an origin that gave all it was asked for, when that was enough to tell.</summary>
        internal void Done()
        {
            if (!origin.IsServer && Got >= Math.Min(route.Pace.Measure, route.Expected.Size))
            {
                route.Served(origin, Got / Math.Max(_waited.TotalSeconds, 1e-6));
            }
        }
    }

    /// <summary>
    /// A range of the file, read from one origin: exactly those bytes, or an error. With <paramref name="chunks"/>, those the
    /// range is made of, each is given whole, once its SHA-256 was checked; without, the bytes come as they arrive.
    /// </summary>
    internal sealed class RangeReader(Route route, RouteOrigin origin, long start, long end, IReadOnlyList<ChunkEntry>? chunks) : IDisposable
    {
        private const int Block = 64 << 10;

        private readonly SpeedWatch _watch = new(route, origin);
        private readonly long _asked = end - start + 1;
        private TransportResponse? _response;
        private byte[] _held = [];
        private int _chunk;

        /// <summary>The origin it reads.</summary>
        internal RouteOrigin Origin => origin;

        /// <summary>The next bytes, valid until the next call; <c>null</c> when the whole range was given.</summary>
        internal async Task<ReadOnlyMemory<byte>?> NextAsync(CancellationToken cancellationToken)
        {
            var time = route.Memory.Time;
            var since = time.GetTimestamp();
            if (_response is null)
            {
                _response = await origin.Open(start, end, cancellationToken).ConfigureAwait(false);
                CheckRange(Text.Clip(origin.Url, 100), _response, start, end, route.Expected);
                if (route.Nearby is not null)
                {
                    since = time.GetTimestamp(); // what meeting a holder took says nothing of its pace
                }
            }

            var size = chunks is null ? Block : _chunk < chunks.Count ? chunks[_chunk].Size : 0;
            if (_held.Length < size)
            {
                _held = new byte[size];
            }

            var n = 0;
            while (_watch.Got < _asked)
            {
                if (_watch.Slow is { } rate)
                {
                    throw new SlowSourceException(rate);
                }

                var room = _held.AsMemory(n, (int)Math.Min(size - n, _asked - _watch.Got));
                var read = await ReadAsync(room, cancellationToken).ConfigureAwait(false);
                _watch.Count(read, time.GetElapsedTime(since));
                since = time.GetTimestamp();
                if (read == 0)
                {
                    throw new UnexpectedResponseException(Text.Format($"{Text.Clip(origin.Url, 100)}: {_watch.Got} of the {_asked} bytes asked for"));
                }

                n += read;
                if (chunks is null)
                {
                    return _held.AsMemory(0, n);
                }

                if (n == size)
                {
                    return Digests.Sha256Hex(_held.AsSpan(0, n)) == chunks[_chunk++].Sha256
                        ? _held.AsMemory(0, n)
                        : throw new IntegrityException(Text.Format($"{Text.Clip(origin.Url, 100)}: a chunk of {n} bytes does not match its SHA-256"));
                }
            }

            if (Announced(_response.Headers) is null && await MoreAsync(cancellationToken).ConfigureAwait(false))
            {
                throw new IntegrityException(Text.Clip(origin.Url, 100) + ": more than the bytes asked for");
            }

            _watch.Done();
            return null;
        }

        private async Task<int> ReadAsync(Memory<byte> room, CancellationToken cancellationToken)
        {
            try
            {
                return await _response!.Body.ReadAsync(room, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception error) when (error is IOException or HttpRequestException or ObjectDisposedException or TimeoutException)
            {
                throw new TransportException(Text.Clip(origin.Url, 100) + ": the connection failed: " + error.Message, error);
            }
        }

        // Whether something comes after what was asked for, of an answer that did not say its length.
        private async Task<bool> MoreAsync(CancellationToken cancellationToken)
        {
            try
            {
                return await ReadAsync(new byte[1], cancellationToken).ConfigureAwait(false) > 0;
            }
            catch (TransportException)
            {
                return false;
            }
        }

        /// <inheritdoc />
        public void Dispose() => _response?.Dispose();
    }

    /// <summary>What a <see cref="FileReader"/> gives.</summary>
    /// <param name="Bytes">The bytes, valid until the next ones.</param>
    /// <param name="Offset">Where they go in the file. 0 again when all that was given before is to be thrown away.</param>
    internal readonly record struct FilePart(ReadOnlyMemory<byte> Bytes, long Offset);

    /// <summary>
    /// Reads a file by a route, from its first byte: with an index, a checked chunk at a time; without,
    /// checked at its end alone.
    /// </summary>
    internal sealed class FileReader : IDisposable
    {
        private readonly Route _route;
        private readonly ChunkList? _index;
        private readonly Dictionary<string, RouteOrigin> _from = [];
        private Sha256 _hash = new();
        private int _next;
        private RangeReader? _range;
        private bool _resumed; // what is held was taken unchecked, without an index

        internal FileReader(Route route, ChunkList? index)
        {
            (_route, _index) = (route, index);
            if (index is not null && route.Expected.Size >= route.Pace.MeasureFrom)
            {
                route.Measure(); // without an index, nothing would tell which of two sources lied
            }
        }

        /// <summary>The last origin that gave bytes.</summary>
        internal Source Last { get; private set; } = Source.Server;

        /// <summary>The bytes read and checked so far, those of <see cref="ResumeAsync"/> included.</summary>
        internal long Size => _hash.Size;

        /// <summary>
        /// Takes the chunks an interrupted call left, each checked again: they end at <see cref="Size"/>. Without an index they
        /// are all taken, worth nothing until the end, which starts again when they were not the file's.
        /// </summary>
        internal async Task ResumeAsync(Stream held, CancellationToken cancellationToken)
        {
            byte[] bytes = [];
            if (_index is null)
            {
                bytes = new byte[81920];
                while (await held.ReadAsync(bytes, cancellationToken).ConfigureAwait(false) is > 0 and var read)
                {
                    _hash.Write(bytes.AsSpan(0, read));
                    _resumed = true;
                }

                return;
            }

            while (_next < _index.Chunks.Count)
            {
                var chunk = _index.Chunks[_next];
                if (bytes.Length < chunk.Size)
                {
                    bytes = new byte[chunk.Size];
                }

                var room = bytes.AsMemory(0, chunk.Size);
                if (await held.ReadAtLeastAsync(room, chunk.Size, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false) < chunk.Size
                    || Digests.Sha256Hex(room.Span) != chunk.Sha256)
                {
                    return;
                }

                _hash.Write(room.Span);
                _next++;
            }
        }

        /// <summary>The most an interrupted call left that is worth reading.</summary>
        internal long Limit => _index is null ? _route.Expected.Size : long.MaxValue;

        /// <summary>Starts again from the first byte.</summary>
        internal void Restart()
        {
            _hash.Dispose();
            (_hash, _next, _resumed) = (new Sha256(), 0, false);
            _from.Clear();
        }

        // What to ask next, and of which origin: a chunk or 4 MiB of a source that is measured, 64 MiB of a mirror, all that is
        // left of the server, unless a mirror may be asked again soon.
        private RangeReader Ask()
        {
            var origin = _route.OnTrial();
            var limit = _route.Pace.Measure;
            if (origin is null)
            {
                origin = _route.Current();
                limit = origin.IsServer && !_route.Waiting ? _route.Expected.Size
                    : _route.Nearby is null ? _route.Pace.Range
                    : Nearby.Longest(_route.Memory.Rate(origin.Url), _route.Pace);
            }

            var start = _hash.Size;
            if (_index is null)
            {
                return new RangeReader(_route, origin, start, Math.Min(start + limit, _route.Expected.Size) - 1, null);
            }

            var end = start;
            var last = _next;
            for (; last < _index.Chunks.Count && end - start < limit; last++)
            {
                end += _index.Chunks[last].Size;
            }

            return new RangeReader(_route, origin, start, end - 1, [.. _index.Chunks.Take(new Range(_next, last))]);
        }

        /// <summary>The next bytes, in order; <c>null</c> once the whole file was given and its SHA-256 is the document's.</summary>
        /// <exception cref="IntegrityException">
        /// The whole file is not its document's and the server alone answers for it: its index does not agree with its
        /// document (L-22.5-3), or its own bytes do not.
        /// </exception>
        /// <exception cref="LanternException">The server's own answer, when it is the one that failed.</exception>
        internal async Task<FilePart?> NextAsync(CancellationToken cancellationToken)
        {
            _route.Hurry();
            while (true)
            {
                if (_range is null)
                {
                    if (_hash.Size == _route.Expected.Size)
                    {
                        if (string.Equals(_hash.Hex(), _route.Expected.Sha256, StringComparison.OrdinalIgnoreCase))
                        {
                            return null;
                        }

                        // What was resumed tells nothing: no telling whether it was what an earlier call left, or a source now
                        if (_index is not null || !(_resumed || await BlameAsync(cancellationToken).ConfigureAwait(false)))
                        {
                            throw new IntegrityException(Text.Format($"SHA-256 {_hash.Hex()}, the document says {_route.Expected.Sha256}"));
                        }

                        Restart();
                    }

                    if (_route.NeedsGrant)
                    {
                        await _route.RenewAsync(cancellationToken).ConfigureAwait(false);
                    }

                    await _route.PauseAsync(cancellationToken).ConfigureAwait(false);
                    _range = Ask();
                }

                try
                {
                    if (await _range.NextAsync(cancellationToken).ConfigureAwait(false) is { } bytes)
                    {
                        var part = new FilePart(bytes, _hash.Size);
                        _hash.Write(bytes.Span);
                        _next++;
                        _route.Later.Came(_range.Origin.Url);
                        _from[_range.Origin.Url] = _range.Origin;
                        Last = _range.Origin.Kind;
                        return part;
                    }
                }
                catch (Exception error) when (!cancellationToken.IsCancellationRequested)
                {
                    // A source that fails is left, and the next one goes on from the last chunk checked
                    if (!await _route.FailedAsync(_range.Origin, error, cancellationToken).ConfigureAwait(false))
                    {
                        throw;
                    }
                }

                _range.Dispose();
                _range = null;
            }
        }

        // Leaves the mirrors that gave a file which is not its document's; false when there is none. Of several, no telling
        // which one lied: none serves this file again, and none is said to have lied.
        private async Task<bool> BlameAsync(CancellationToken cancellationToken)
        {
            LanternException error = _from.Count > 1 ? new UnexpectedResponseException("one of them gave other bytes") : new IntegrityException("other bytes");
            var some = false;
            foreach (var origin in _from.Values.Where(o => !o.IsServer))
            {
                some = true;
                await _route.FailedAsync(origin, error, cancellationToken).ConfigureAwait(false);
            }

            return some;
        }

        /// <inheritdoc />
        public void Dispose()
        {
            _range?.Dispose();
            _hash.Dispose();
        }
    }

    // A file's chunk index, read and checked (SPEC.md § 22.3, L-22.3-1).
    private async Task<ChunkList> IndexAsync(ChunksRef? chunks, Expected expected, CancellationToken cancellationToken)
    {
        if (chunks is null)
        {
            throw new DocumentException("chunks", "the file has no chunk index");
        }

        var raw = await ChunkIndexBytesAsync(chunks, cancellationToken).ConfigureAwait(false);
        return ChunkRules.ReadChunkIndex(raw, chunks, expected.Sha256, expected.Size);
    }

    // As IndexAsync, a maintenance waited for as ClientOptions.OnMaintenance says.
    private async Task<ChunkList> AwaitedIndexAsync(ChunksRef? chunks, Expected expected, CancellationToken cancellationToken)
    {
        while (true)
        {
            try
            {
                return await IndexAsync(chunks, expected, cancellationToken).ConfigureAwait(false);
            }
            catch (ProblemException said) when (said.Kind == ProblemKind.InMaintenance)
            {
                await WaitOverAsync(expected.Sha256, Join(chunks!.Url, "a chunk index"), said, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    // Reads the file by the route and saves it: what was checked chunk by chunk stays in the sink for the next call when the
    // server fails too, the rest is dropped. It gives the last origin that served.
    private async Task<Source> SaveAsync(Route route, ChunksRef? chunks, IDownloadSink sink, CancellationToken cancellationToken)
    {
        ChunkList? index = null;
        try
        {
            index = await IndexAsync(chunks, route.Expected, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not (PinMismatchException or OperationCanceledException))
#pragma warning disable CA1031 // no index: the file is checked at its end
        {
        }
#pragma warning restore CA1031

        return await SaveAsync(route, index, sink, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<Source> SaveAsync(Route route, ChunkList? index, IDownloadSink sink, CancellationToken cancellationToken)
    {
        using var reader = new FileReader(route, index);
        try
        {
            await ResumeAsync(reader, sink, cancellationToken).ConfigureAwait(false);
            while (await reader.NextAsync(cancellationToken).ConfigureAwait(false) is { } part)
            {
                if (part.Offset == 0)
                {
                    await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
                }

                await sink.AppendAsync(part.Bytes, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception error) when (error is IntegrityException || (index is null && error is not ProblemException { Kind: ProblemKind.InMaintenance or ProblemKind.Queued }))
        {
            await sink.ResetAsync(CancellationToken.None).ConfigureAwait(false);
            throw;
        }

        await sink.CommitAsync(cancellationToken).ConfigureAwait(false);
        return reader.Last;
    }

    // Keeps of what the sink holds the chunks that are right, or all of it without an index.
    private static async Task ResumeAsync(FileReader reader, IDownloadSink sink, CancellationToken cancellationToken)
    {
        var size = await sink.HeldSizeAsync(cancellationToken).ConfigureAwait(false);
        if (size == 0)
        {
            return;
        }

        if (size <= reader.Limit)
        {
            await using var held = await sink.OpenHeldAsync(cancellationToken).ConfigureAwait(false);
            await reader.ResumeAsync(held, cancellationToken).ConfigureAwait(false);
        }

        if (reader.Size == size)
        {
            return;
        }

        if (reader.Size > 0 && sink is ITruncatingSink truncating)
        {
            await truncating.TruncateAsync(reader.Size, cancellationToken).ConfigureAwait(false);
            return;
        }

        reader.Restart();
        await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
    }
}
