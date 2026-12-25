// SPDX-License-Identifier: MIT

using System.Globalization;

namespace Lantern;

/// <summary>
/// Where a download goes. A sink holds what arrived so far, so that a cut connection resumes; it keeps nothing as
/// the file until <see cref="CommitAsync"/>.
/// </summary>
public interface IDownloadSink
{
    /// <summary>How many bytes it holds.</summary>
    ValueTask<long> HeldSizeAsync(CancellationToken cancellationToken = default);

    /// <summary>Opens what it holds, from the start.</summary>
    ValueTask<Stream> OpenHeldAsync(CancellationToken cancellationToken = default);

    /// <summary>Adds bytes.</summary>
    ValueTask AppendAsync(ReadOnlyMemory<byte> chunk, CancellationToken cancellationToken = default);

    /// <summary>Drops what it holds.</summary>
    ValueTask ResetAsync(CancellationToken cancellationToken = default);

    /// <summary>Keeps what it holds as the file.</summary>
    ValueTask CommitAsync(CancellationToken cancellationToken = default);
}

/// <summary>A sink that can drop the end of what it holds, so that a part whose first chunks are right is taken again from there.</summary>
public interface ITruncatingSink : IDownloadSink
{
    /// <summary>Keeps the first <paramref name="size"/> bytes of what it holds.</summary>
    ValueTask TruncateAsync(long size, CancellationToken cancellationToken = default);
}

/// <summary>What a file must be: its SHA-256 (hex) and its size.</summary>
/// <param name="Sha256">Its SHA-256, hex.</param>
/// <param name="Size">Its size, in bytes.</param>
public sealed record Expected(string Sha256, long Size);

/// <summary>A sink in memory.</summary>
public sealed class MemorySink : ITruncatingSink
{
    private readonly List<byte> _data = [];
    private readonly long _max;

    /// <summary>A sink that takes what it is given, up to the size of an array.</summary>
    public MemorySink()
        : this(Array.MaxLength)
    {
    }

    /// <summary>A sink that holds <paramref name="maxSize"/> bytes at most.</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxSize"/> is negative.</exception>
    public MemorySink(long maxSize)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxSize);
        _max = maxSize;
    }

    /// <summary>What it holds.</summary>
    public byte[] Bytes => [.. _data];

    /// <summary>Whether the download was committed.</summary>
    public bool Committed { get; private set; }

    /// <summary>Puts bytes in without a download (a part left by an earlier try).</summary>
    /// <exception cref="IntegrityException">It would hold more than its limit.</exception>
    public void Preload(ReadOnlySpan<byte> bytes)
    {
        Reserve(bytes.Length);
        _data.AddRange(bytes);
    }

    /// <inheritdoc />
    public ValueTask<long> HeldSizeAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult((long)_data.Count);

    /// <inheritdoc />
    public ValueTask<Stream> OpenHeldAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<Stream>(new MemoryStream([.. _data], writable: false));

    /// <inheritdoc />
    public ValueTask AppendAsync(ReadOnlyMemory<byte> chunk, CancellationToken cancellationToken = default)
    {
        Reserve(chunk.Length);
        _data.AddRange(chunk.Span);
        return ValueTask.CompletedTask;
    }

    private void Reserve(int more)
    {
        if (_data.Count + (long)more > _max)
        {
            throw new IntegrityException(Text.Format($"more than the {_max} bytes this sink holds"));
        }
    }

    /// <inheritdoc />
    public ValueTask TruncateAsync(long size, CancellationToken cancellationToken = default)
    {
        if (size < _data.Count)
        {
            _data.RemoveRange((int)size, _data.Count - (int)size);
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ResetAsync(CancellationToken cancellationToken = default)
    {
        _data.Clear();
        Committed = false;
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask CommitAsync(CancellationToken cancellationToken = default)
    {
        Committed = true;
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// A sink in a file: the download goes to <c>&lt;path&gt;.part</c>, which a cut connection leaves for the next try,
/// and is renamed to <c>path</c> on commit.
/// </summary>
public sealed class FileSink(string path) : ITruncatingSink
{
    private readonly string _path = path ?? throw new ArgumentNullException(nameof(path));
    private readonly string _part = path + ".part";

    private static TransportException Fail(Exception error) =>
        new("file: " + Text.Clip(error.Message, 200), error);

    /// <inheritdoc />
    public ValueTask<long> HeldSizeAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var info = new FileInfo(_part);
            return ValueTask.FromResult(info.Exists ? info.Length : 0L);
        }
        catch (IOException error)
        {
            throw Fail(error);
        }
    }

    /// <inheritdoc />
    public ValueTask<Stream> OpenHeldAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            // once committed, what it holds is the file itself
            var from = File.Exists(_part) ? _part : _path;
            return ValueTask.FromResult<Stream>(new FileStream(from, FileMode.Open, FileAccess.Read, FileShare.Read, 1, useAsync: true));
        }
        catch (IOException error)
        {
            throw Fail(error);
        }
    }

    /// <inheritdoc />
    public async ValueTask AppendAsync(ReadOnlyMemory<byte> chunk, CancellationToken cancellationToken = default)
    {
        try
        {
            // on disk before the next chunk: a cut connection resumes from it
            await using var file = SafeFiles.AppendPart(_part);
            await file.WriteAsync(chunk, cancellationToken).ConfigureAwait(false);
        }
        catch (IOException error)
        {
            throw Fail(error);
        }
    }

    /// <inheritdoc />
    public ValueTask TruncateAsync(long size, CancellationToken cancellationToken = default)
    {
        try
        {
            SafeFiles.TruncatePart(_part, size);
            return ValueTask.CompletedTask;
        }
        catch (IOException error)
        {
            throw Fail(error);
        }
    }

    /// <inheritdoc />
    public ValueTask ResetAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            File.Delete(_part);
            return ValueTask.CompletedTask;
        }
        catch (IOException error)
        {
            throw Fail(error);
        }
    }

    /// <inheritdoc />
    public ValueTask CommitAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            SafeFiles.Commit(_part, _path);
            return ValueTask.CompletedTask;
        }
        catch (IOException error)
        {
            throw Fail(error);
        }
    }
}

public sealed partial class LanternClient
{
    /// <summary>
    /// A file read into <paramref name="sink"/>, resumed with a <c>Range</c> from what the sink holds when
    /// <paramref name="resume"/>, hashed as it arrives, and kept only once its size and SHA-256 are right
    /// (SPEC.md § 6.6). <paramref name="url"/> is the document's <c>file</c> (on the server's origin, or absolute).
    /// </summary>
    /// <remarks>
    /// A server that asks to come back later is waited for (Annex B.2), <see cref="ClientOptions.Patience"/> at most, which
    /// <see cref="ClientOptions.OnPace"/> is told of. One in maintenance (SPEC.md § 4.4) is waited for as
    /// <see cref="ClientOptions.OnMaintenance"/> says; without it its error is thrown, and the next call resumes. So is this
    /// device's turn, on a server that has files wait (§ 25), as <see cref="ClientOptions.OnQueue"/> says.
    /// </remarks>
    /// <exception cref="IntegrityException">The file is not what its document says (the sink is reset).</exception>
    /// <exception cref="TransportException">The connection was cut: what arrived is kept for the next try.</exception>
    /// <exception cref="InsecureTransportException">Plain HTTP to an address that is not a loopback one.</exception>
    public async Task DownloadAsync(
        string url,
        IDownloadSink sink,
        Expected expected,
        bool resume = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(sink);
        ArgumentNullException.ThrowIfNull(expected);
        var target = Join(url, "download");
        var needDigest = Origins.OnOrigin(target, _server);
        var later = NewLater(TimeProvider.System);
        var who = new Taker();
        while (true)
        {
            try
            {
                await ReadWholeAsync().ConfigureAwait(false);
                return;
            }
            catch (ProblemException error) when (error is { Kind: ProblemKind.Queued, Left: false } && Queues(target))
            {
                continue; // it waits before it asks
            }
            catch (ProblemException error) when (error.Kind == ProblemKind.InMaintenance)
            {
                await WaitOverAsync(expected.Sha256, target, error, cancellationToken).ConfigureAwait(false);
                continue;
            }
            catch (ProblemException error) when (Later.Asked(error))
            {
                if (!later.Holds(target, error, server: true))
                {
                    throw;
                }
            }
            finally
            {
                _line.Release(who);
            }

            await PauseAsync(expected.Sha256, Source.Server, later.PaceOf(target), later.Left(target), cancellationToken).ConfigureAwait(false);
        }

        Task ReadWholeAsync() => RunDownloadAsync(
            url,
            sink,
            expected,
            resume,
            needDigest,
            async (offset, token) =>
            {
                await EnterAsync(FileFamily(target), token).ConfigureAwait(false);
                await WaitTurnAsync(who, expected.Sha256, target, false, token).ConfigureAwait(false);
                var call = new Call("download", string.Empty) { Url = target };
                call.Headers.Add(("Accept", "*/*"));
                if (offset > 0)
                {
                    call.Headers.Add(("Range", Text.Format($"bytes={offset}-")));
                }

                if (Queues(target))
                {
                    call.Headers.Add((QueueRules.Header, QueueRules.Can));
                }

                var request = Prepare(call, target);
                var response = await Transport.SendAsync(request, _options.Timeout, token).ConfigureAwait(false);
                lock (_gate)
                {
                    _lastSpki = response.Spki;
                }

                if (response.Status is 200 or 206)
                {
                    _line.Served(who);
                }

                Hear(expected.Sha256, Source.Server, response);
                return response;
            },
            (what, status, headers, body) => FileRefusal(target, what, status, headers, body),
            cancellationToken);
    }

    /// <summary>
    /// The download itself: <paramref name="open"/> gives the answer for a read from an offset (the server's, a mirror's or a
    /// peer's), <paramref name="failure"/> the error of an answer that is neither 200 nor 206.
    /// </summary>
    internal static async Task RunDownloadAsync(
        string url,
        IDownloadSink sink,
        Expected expected,
        bool resume,
        bool needDigest,
        Func<long, CancellationToken, Task<TransportResponse>> open,
        Func<string, int, Headers, byte[], LanternException> failure,
        CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var offset = resume ? await sink.HeldSizeAsync(cancellationToken).ConfigureAwait(false) : 0;
            if (!resume || offset > expected.Size)
            {
                await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
                offset = 0;
            }

            var hasher = new Sha256();
            long size = 0;
            if (offset > 0)
            {
                await using var held = await sink.OpenHeldAsync(cancellationToken).ConfigureAwait(false);
                var buffer = new byte[81920];
                int read;
                while ((read = await held.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                {
                    size = Feed(url, expected, hasher, size, buffer.AsSpan(0, read));
                }
            }

            if (offset == expected.Size)
            {
                if (Verdict(url, expected, hasher, size) is not null)
                {
                    await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
                    continue;
                }

                await sink.CommitAsync(cancellationToken).ConfigureAwait(false);
                return;
            }

            using var response = await open(offset, cancellationToken).ConfigureAwait(false);
            if (response.Status == 416 && offset > 0)
            {
                await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
                continue;
            }

            if (response.Status is not (200 or 206))
            {
                byte[] error;
                try
                {
                    error = await Bodies.ReadAsync(response.Body, ErrorBody, url, cancellationToken).ConfigureAwait(false);
                }
                catch (LanternException)
                {
                    error = [];
                }

                throw failure(url, response.Status, response.Headers, error);
            }

            long start;
            try
            {
                start = Start(url, response.Status, response.Headers["Content-Range"], offset, expected.Size);
                CheckHeaders(url, response.Headers, expected, start, needDigest);
            }
            catch (LanternException)
            {
                await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
                throw;
            }

            if (start == 0 && offset > 0)
            {
                await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
                hasher.Dispose();
                hasher = new Sha256();
                size = 0;
            }

            try
            {
                var buffer = new byte[81920];
                while (true)
                {
                    int n;
                    try
                    {
                        n = await response.Body.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception error) when (error is IOException or HttpRequestException or ObjectDisposedException or TimeoutException)
                    {
                        throw new TransportException(url + ": the connection failed: " + error.Message, error);
                    }

                    if (n == 0)
                    {
                        break;
                    }

                    size = Feed(url, expected, hasher, size, buffer.AsSpan(0, n));
                    await sink.AppendAsync(buffer.AsMemory(0, n), cancellationToken).ConfigureAwait(false);
                }
            }
            catch (TransportException)
            {
                // what arrived is kept for the next try
                throw;
            }
            catch (LanternException)
            {
                await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
                throw;
            }

            if (Verdict(url, expected, hasher, size) is { } problem)
            {
                await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
                throw problem;
            }

            await sink.CommitAsync(cancellationToken).ConfigureAwait(false);
            return;
        }

        throw new DocumentException(url, "the download could not be resumed");
    }

    /// <summary>An app's file, checked against its <c>sha256</c> and <c>size</c> (SPEC.md § 6.1, § 6.6).</summary>
    /// <exception cref="DocumentException">The app's size is negative, or its <c>file</c> is not an address.</exception>
    /// <exception cref="UnexpectedResponseException">The file is not on the server's origin.</exception>
    public Task DownloadAppAsync(App app, IDownloadSink sink, CancellationToken cancellationToken = default) =>
        DownloadAppAsync(app, sink, null, cancellationToken);

    /// <summary>
    /// An app's file, checked against its <c>sha256</c> and <c>size</c> (SPEC.md § 6.1, § 6.6), after its <c>min_system</c>
    /// is checked against the device's system version (<paramref name="system"/>): said before anything is downloaded
    /// (L-6.1-8), and refused only when the version is exact (L-6.1-9).
    /// </summary>
    /// <exception cref="SystemTooOldException">The device is below an exact <c>min_system</c> and nothing said to go on, or the prompt stopped it.</exception>
    /// <exception cref="DocumentException">The app's size is negative, or its <c>file</c> is not an address.</exception>
    /// <exception cref="UnexpectedResponseException">The file is not on the server's origin.</exception>
    public async Task DownloadAppAsync(App app, IDownloadSink sink, SystemOptions? system, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        await SystemRules.CheckAsync(app, system, cancellationToken).ConfigureAwait(false);
        if (app.Size < 0)
        {
            throw new DocumentException("size", "a negative size");
        }

        await DownloadAsync(OnOriginUrl(app.File, "download"), sink, new Expected(app.Sha256, app.Size), true, cancellationToken).ConfigureAwait(false);
    }

    // Where an answer starts: 200 from the start, 206 at Content-Range's first byte.
    private static long Start(string what, int status, string? rangeHeader, long offset, long size)
    {
        if (status == 200)
        {
            return 0;
        }

        if (offset > 0 && ContentRange(rangeHeader) is { } range && range.First == offset && range.Last == size - 1 && range.Total == size)
        {
            return offset;
        }

        throw new UnexpectedResponseException(Text.Format($"{what}: a 206 that is not bytes {offset}-{size - 1}/{size}"), 206);
    }

    // "bytes S-E/T": the first byte, the last and the file's size.
    internal static (long First, long Last, long Total)? ContentRange(string? value)
    {
        var text = value?.Trim();
        if (text is null || !text.StartsWith("bytes ", StringComparison.Ordinal))
        {
            return null;
        }

        var rest = text[6..];
        var slash = rest.IndexOf('/', StringComparison.Ordinal);
        var dash = slash < 0 ? -1 : rest.IndexOf('-', StringComparison.Ordinal);
        if (slash < 0 || dash < 0 || dash > slash)
        {
            return null;
        }

        return long.TryParse(rest[..dash].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var first)
            && long.TryParse(rest[(dash + 1)..slash].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var last)
            && long.TryParse(rest[(slash + 1)..].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var total)
            ? (first, last, total)
            : null;
    }

    // The headers of a file's answer, checked before a byte is taken: no Content-Encoding, the length the document
    // says, and a Repr-Digest that is the document's SHA-256 (a server's file carries one; a mirror's or a peer's may
    // not, but one that is there must be right).
    private static void CheckHeaders(string what, Headers headers, Expected expected, long start, bool needDigest)
    {
        var encoding = headers["Content-Encoding"];
        if (!string.IsNullOrWhiteSpace(encoding) && !string.Equals(encoding.Trim(), "identity", StringComparison.OrdinalIgnoreCase))
        {
            throw new IntegrityException(Text.Format($"{what}: a file served with Content-Encoding \"{Text.Clip(encoding, 40)}\""));
        }

        if (long.TryParse(headers["Content-Length"], NumberStyles.None, CultureInfo.InvariantCulture, out var length) && length != expected.Size - start)
        {
            throw new IntegrityException(Text.Format($"{what}: {length} bytes announced, the document has {expected.Size - start} to come"));
        }

        var digest = headers["Repr-Digest"];
        if (string.IsNullOrEmpty(digest))
        {
            if (needDigest)
            {
                throw new IntegrityException(what + ": no Repr-Digest");
            }
        }
        else if (!string.Equals(Digests.DigestSha256(digest), expected.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new IntegrityException(Text.Format($"{what}: Repr-Digest \"{Text.Clip(digest, 80)}\" is not the document's SHA-256"));
        }
    }

    private static long Feed(string what, Expected expected, Sha256 hasher, long size, ReadOnlySpan<byte> chunk)
    {
        var total = size + chunk.Length;
        if (total > expected.Size)
        {
            throw new IntegrityException(Text.Format($"{what}: more than the {expected.Size} bytes its document says"));
        }

        hasher.Write(chunk);
        return total;
    }

    private static IntegrityException? Verdict(string what, Expected expected, Sha256 hasher, long size)
    {
        if (size != expected.Size)
        {
            return new IntegrityException(Text.Format($"{what}: {size} bytes, its document says {expected.Size}"));
        }

        var got = hasher.Hex();
        return !string.Equals(got, expected.Sha256, StringComparison.OrdinalIgnoreCase)
            ? new IntegrityException(Text.Format($"{what}: SHA-256 {got}, its document says {expected.Sha256}"))
            : null;
    }
}
