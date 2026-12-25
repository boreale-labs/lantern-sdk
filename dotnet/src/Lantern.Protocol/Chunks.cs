// SPDX-License-Identifier: MIT

using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>A chunk of a file: where it starts and how long it is.</summary>
/// <param name="Offset">Its first byte.</param>
/// <param name="Length">Its length.</param>
public readonly record struct Cut(long Offset, int Length);

/// <summary>A chunk of an index: its size and the SHA-256 of its bytes.</summary>
/// <param name="Size">Its size in bytes.</param>
/// <param name="Sha256">The SHA-256 of its bytes, lower-case hex.</param>
public sealed record ChunkEntry(int Size, string Sha256);

/// <summary>A chunk index (SPEC.md § 22.1), its chunks typed.</summary>
/// <param name="Sha256">The SHA-256 of the whole file.</param>
/// <param name="Size">The file's size.</param>
/// <param name="ChunkerSize">The chunker's size.</param>
/// <param name="Chunks">The chunks, in the file's order.</param>
public sealed record ChunkList(string Sha256, long Size, int ChunkerSize, IReadOnlyList<ChunkEntry> Chunks)
{
    /// <summary>The chunker that cut it: <see cref="ChunkRules.Algorithm"/>, or <see cref="ChunkRules.FixedAlgorithm"/>.</summary>
    public string Alg { get; init; } = ChunkRules.Algorithm;
}

/// <summary>Where a chunk's bytes come from: a seed, at an offset in it, or a range of the file to read.</summary>
/// <param name="Seed">The seed's place in the list; <c>null</c> for a chunk to read.</param>
/// <param name="At">The offset of the chunk in the seed (0 for a chunk to read).</param>
public readonly record struct Piece(int? Seed, long At)
{
    /// <summary>Whether the bytes come from a seed.</summary>
    public bool FromSeed => Seed is not null;

    /// <summary>From a range of the file to read.</summary>
    public static Piece Read => new(null, 0);
}

/// <summary>A chunk of the index: where its bytes are in the file, and where to take them from.</summary>
/// <param name="Offset">Its first byte in the file.</param>
/// <param name="Length">Its length.</param>
/// <param name="Sha256">The SHA-256 of its bytes.</param>
/// <param name="Piece">Where its bytes come from.</param>
public sealed record PlanEntry(long Offset, int Length, string Sha256, Piece Piece);

/// <summary>A range to read: the file's bytes <paramref name="Start"/> to <paramref name="End"/>, inclusive.</summary>
/// <param name="Start">The first byte.</param>
/// <param name="End">The last byte.</param>
public readonly record struct ByteRange(long Start, long End)
{
    /// <summary>The <c>Range</c> header's value: <c>bytes=start-end</c>.</summary>
    public string Header => Text.Format($"bytes={Start}-{End}");
}

/// <summary>
/// Differential updates (SPEC.md § 22): the chunkers <c>lantern-cdc-1</c> (§ 22.2) and <c>lantern-fixed-1</c> (§ 22.4), a
/// file's chunk index (§ 22.1), the checks a client makes before it uses one (§ 22.3, L-22.3-1), the plan of what to take
/// from the bytes the client holds (its seeds) and what to read, and a file given chunk by chunk as each is checked
/// (§ 22.5).
/// </summary>
/// <remarks>
/// The library does no input or output: a client reads the ranges through
/// <see cref="LanternClient.DownloadAppWithSeedsAsync(App, IDownloadSink, IReadOnlyList{byte[]}, CancellationToken)"/>, or through its own <c>read</c> callback to
/// <see cref="Assemble"/> (a mirror, a peer).
/// </remarks>
public static class ChunkRules
{
    /// <summary>The chunker that cuts by content (SPEC.md § 22.2).</summary>
    public const string Algorithm = "lantern-cdc-1";

    /// <summary>The chunker that cuts chunks of one size, the last apart (SPEC.md § 22.4).</summary>
    public const string FixedAlgorithm = "lantern-fixed-1";

    /// <summary>The size § 22.4 advises for a large file cut by <see cref="FixedAlgorithm"/>.</summary>
    public const int FixedChunkSize = 4 << 20;

    /// <summary>The <c>schema</c> of the chunk indexes this library reads and writes.</summary>
    public const int IndexSchema = 1;

    /// <summary>The most a client joins into one range, in bytes: a range is held in memory while its chunks are checked.</summary>
    public const int RangeLimit = 8 << 20;

    /// <summary>The sizes a chunker may have: the powers of two from 64 KiB to 4 MiB.</summary>
    public static IReadOnlyList<int> Sizes { get; } = [1 << 16, 1 << 17, 1 << 18, 1 << 19, 1 << 20, 1 << 21, 1 << 22];

    // The gear table G of SPEC.md § 22.2: for each byte value, the first 8 bytes, big-endian, of the SHA-256 of
    // lantern-cdc-1 followed by the byte.
    private static readonly ulong[] Gear = Enumerable.Range(0, 256).Select(value =>
    {
        var input = new byte[Algorithm.Length + 1];
        Encoding.ASCII.GetBytes(Algorithm, input);
        input[^1] = (byte)value;
        return System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(SHA256.HashData(input));
    }).ToArray();

    private static DocumentException Unusable(string message) => new("chunks", "a chunk index that cannot be used: " + message);

    private static IntegrityException Refused(string message) => new("a chunk or a file that does not match its index: " + message);

    /// <summary>The gear table G of SPEC.md § 22.2 as 16 lower-case hex digits per byte value (for the vectors).</summary>
    public static string GearHex(int value) => Gear[value].ToString("x16", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Whether <paramref name="size"/> is one a chunker may have.</summary>
    public static bool ValidChunkerSize(long size) => size is > 0 and <= int.MaxValue && Sizes.Contains((int)size);

    /// <summary>A chunker's least and most chunk, and the bits of its mask (SPEC.md § 22.2).</summary>
    /// <exception cref="DocumentException">A size that is not a power of two from 65,536 to 4,194,304.</exception>
    public static (int Min, int Max, int Bits) Bounds(long size) =>
        ValidChunkerSize(size)
            ? ((int)size / 4, (int)size * 4, System.Numerics.BitOperations.Log2((uint)size))
            : throw new DocumentException("size", Text.Format($"a power of two from 65536 to 4194304, not {size}"));

    /// <summary>
    /// The chunks of <paramref name="data"/> for a chunker of <paramref name="size"/>, as <c>lantern-cdc-1</c> cuts it
    /// (SPEC.md § 22.2): a chunk ends at the end of the data, after the first byte from its <c>min</c>-th on whose gear
    /// hash has its top bits clear, or at its <c>max</c>-th.
    /// </summary>
    /// <exception cref="DocumentException">A <paramref name="size"/> the chunker does not have.</exception>
    public static List<Cut> CutFile(ReadOnlySpan<byte> data, int size)
    {
        var (min, max, bits) = Bounds(size);
        var mask = ulong.MaxValue << (64 - bits);
        var output = new List<Cut>();
        long start = 0;
        while (start < data.Length)
        {
            var left = data.Length - start;
            if (left <= min)
            {
                output.Add(new Cut(start, (int)left));
                break;
            }

            var end = start + Math.Min(max, left);
            var at = end;
            ulong hash = 0;
            for (var i = start + min; i < end; i++)
            {
                hash = (hash << 1) + Gear[data[(int)i]];
                if ((hash & mask) == 0)
                {
                    at = i + 1;
                    break;
                }
            }

            output.Add(new Cut(start, (int)(at - start)));
            start = at;
        }

        return output;
    }

    /// <summary>
    /// The chunker's size a server may choose for a file of <paramref name="length"/> bytes (SPEC.md § 22.1): the
    /// smallest from 64 KiB whose chunks stay about 16,384 and, whatever the bytes, within the limit of 100,000;
    /// <c>null</c> for a file too large for any.
    /// </summary>
    public static int? ChunkSizeFor(long length)
    {
        static bool Fits(long length, int size) => length / ((size / 4) + 1) < Limits.MaxChunks;
        foreach (var size in Sizes)
        {
            if (Fits(length, size) && length <= (long)size * 16384)
            {
                return size;
            }
        }

        var last = Sizes[^1];
        return Fits(length, last) ? last : null;
    }

    /// <summary>
    /// A file's chunk index (SPEC.md § 22.1): its document and its canonical bytes (§ 2.3), those whose size and
    /// SHA-256 the app's or package's <c>chunks</c> gives. <paramref name="size"/> is the chunker's,
    /// <see cref="ChunkSizeFor"/>'s when <c>null</c>.
    /// </summary>
    /// <exception cref="DocumentException">A file too large for an index, or a <paramref name="size"/> the chunker does not have.</exception>
    public static (ChunkList List, byte[] Raw) BuildChunkIndex(ReadOnlySpan<byte> data, int? size = null)
    {
        var chosen = size ?? ChunkSizeFor(data.Length) ?? throw new DocumentException(string.Empty, "a file too large for a chunk index");
        var entries = new List<ChunkEntry>();
        foreach (var cut in CutFile(data, chosen))
        {
            entries.Add(new ChunkEntry(cut.Length, Digests.Sha256Hex(data.Slice((int)cut.Offset, cut.Length))));
        }

        var list = new ChunkList(Digests.Sha256Hex(data), data.Length, chosen, entries);
        return (list, Serialized(list));
    }

    // The index's document, in canonical JSON (SPEC.md § 2.3).
    private static byte[] Serialized(ChunkList list) => Canonical.Serialize(new JsonObject
    {
        ["schema"] = IndexSchema,
        ["sha256"] = list.Sha256,
        ["size"] = list.Size,
        ["chunker"] = new JsonObject { ["alg"] = list.Alg, ["size"] = list.ChunkerSize },
        ["chunks"] = new JsonArray([.. list.Chunks.Select(c => (JsonNode?)new JsonArray(c.Size, c.Sha256))]),
    });

    /// <summary>
    /// The chunk index by <c>lantern-fixed-1</c> (SPEC.md § 22.4) of the file <paramref name="stream"/> gives, made in one
    /// read of it with its SHA-256 and its size (those of the list), whatever its size: its document and its canonical
    /// bytes. It serves to check a file as it comes from a mirror (§ 22.5): two versions share only the chunks that did not
    /// move, so a file that has an index by <c>lantern-cdc-1</c> does better to keep it.
    /// </summary>
    /// <param name="stream">The file, read to its end.</param>
    /// <param name="size">The chunker's size.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <exception cref="DocumentException">A file too large for an index, or a <paramref name="size"/> the chunker does not have.</exception>
    public static async Task<(ChunkList List, byte[] Raw)> BuildFixedIndexAsync(Stream stream, int size = FixedChunkSize, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        _ = Bounds(size);
        using var whole = new Sha256();
        var entries = new List<ChunkEntry>();
        var held = new byte[size];
        int read;
        do
        {
            read = await stream.ReadAtLeastAsync(held, size, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
            if (read > 0)
            {
                if (entries.Count == Limits.MaxChunks)
                {
                    throw new DocumentException(string.Empty, "a file too large for a chunk index");
                }

                entries.Add(new ChunkEntry(read, Digests.Sha256Hex(held.AsSpan(0, read))));
                whole.Write(held.AsSpan(0, read));
            }
        }
        while (read == size);

        var list = new ChunkList(whole.Hex(), whole.Size, size, entries) { Alg = FixedAlgorithm };
        return (list, Serialized(list));
    }

    /// <summary>An app's or package's <c>chunks</c>: where the index is, and its size and SHA-256.</summary>
    public static ChunksRef ChunksRefFor(string url, ReadOnlySpan<byte> index) =>
        new() { Url = url, Size = index.Length, Sha256 = Digests.Sha256Hex(index) };

    /// <summary>
    /// The index a client may use for the file of <paramref name="sha256"/> and <paramref name="size"/>, from the bytes
    /// <paramref name="raw"/> it read at <c>reference.url</c> (SPEC.md § 22.3, L-22.3-1): their size and SHA-256 those
    /// of <paramref name="reference"/>, a document of <c>schema</c> 1 (above it: absent), naming that file, by a chunker
    /// it knows, with chunks of 1 byte to the chunker's <c>max</c> (by <c>lantern-fixed-1</c>, all of its size but the last:
    /// L-22.4-1) whose sizes add up to the file's, 100,000 at most, their SHA-256 in lower case.
    /// </summary>
    /// <exception cref="DocumentException">An index a client cannot use: it reads the whole file instead (L-22.3-4).</exception>
    public static ChunkList ReadChunkIndex(byte[] raw, ChunksRef reference, string sha256, long size)
    {
        ArgumentNullException.ThrowIfNull(raw);
        ArgumentNullException.ThrowIfNull(reference);
        ArgumentNullException.ThrowIfNull(sha256);
        if (!Vocabulary.IsLowerSha256(reference.Sha256))
        {
            throw Unusable("no SHA-256 to compare it with");
        }

        if (reference.Size != raw.Length || raw.Length > Limits.MaxChunkIndex)
        {
            throw Unusable(Text.Format($"{raw.Length} bytes, not the {reference.Size} the document gives (or above {Limits.MaxChunkIndex})"));
        }

        if (Digests.Sha256Hex(raw) != reference.Sha256)
        {
            throw Unusable("its SHA-256 is not the one the document gives");
        }

        var doc = LanternJson.Load(raw, new LoadOptions { Limit = Limits.MaxChunkIndex, Where = "chunk index" });
        long found;
        try
        {
            found = Documents.SchemaOf(doc, "chunk index");
        }
        catch (DocumentException)
        {
            throw Unusable("not a document");
        }

        if (found != IndexSchema)
        {
            throw Unusable(Text.Format($"schema {found}, which this client does not read"));
        }

        if (doc.ValueKind != JsonValueKind.Object)
        {
            throw Unusable("not a document");
        }

        var chunker = doc.TryGetProperty("chunker", out var c) && c.ValueKind == JsonValueKind.Object ? c : (JsonElement?)null;
        var alg = chunker is { } cc && cc.TryGetProperty("alg", out var a) && a.ValueKind == JsonValueKind.String ? a.GetString() : null;
        long chunkerSize = 0;
        var haveSize = chunker is { } c2 && c2.TryGetProperty("size", out var s) && s.ValueKind == JsonValueKind.Number && s.TryGetInt64(out chunkerSize);
        if (alg is not (Algorithm or FixedAlgorithm) || !haveSize || !ValidChunkerSize(chunkerSize))
        {
            throw Unusable("a chunker this client does not know");
        }

        if (!doc.TryGetProperty("sha256", out var docSha) || docSha.ValueKind != JsonValueKind.String || docSha.GetString() != sha256
            || !doc.TryGetProperty("size", out var docSize) || docSize.ValueKind != JsonValueKind.Number
            || !docSize.TryGetInt64(out var docSizeValue) || docSizeValue != size)
        {
            throw Unusable("the index of another file");
        }

        if (!doc.TryGetProperty("chunks", out var entries) || entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() > Limits.MaxChunks)
        {
            throw Unusable(Text.Format($"chunks: a list of {Limits.MaxChunks} at most"));
        }

        var max = alg == FixedAlgorithm ? chunkerSize : Bounds(chunkerSize).Max;
        var chunks = new List<ChunkEntry>();
        long total = 0;
        foreach (var entry in entries.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Array || entry.GetArrayLength() != 2)
            {
                throw Unusable("a chunk of another form");
            }

            var n = entry[0];
            var hash = entry[1];
            if (n.ValueKind != JsonValueKind.Number || !n.TryGetInt64(out var length) || hash.ValueKind != JsonValueKind.String
                || hash.GetString() is not { } text || length < 1 || length > max || !Vocabulary.IsLowerSha256(text))
            {
                throw Unusable("a chunk of another form");
            }

            if (alg == FixedAlgorithm && chunks.Count > 0 && chunks[^1].Size != chunkerSize)
            {
                throw Unusable("a chunk before the last that is not of the chunker's size");
            }

            total += length;
            chunks.Add(new ChunkEntry((int)length, text));
        }

        return total != size
            ? throw Unusable(Text.Format($"its chunks add up to {total} bytes, not the file's {size}"))
            : new ChunkList(sha256, size, (int)chunkerSize, chunks) { Alg = alg };
    }

    /// <summary>Where each chunk of a seed is, cut by <c>lantern-cdc-1</c>: SHA-256 to the first place of those bytes.</summary>
    /// <exception cref="DocumentException">A <paramref name="size"/> the chunker does not have.</exception>
    public static Dictionary<string, Cut> SeedChunks(ReadOnlySpan<byte> seed, int size) => SeedChunks(seed, CutFile(seed, size));

    // The chunks of a seed as the chunker of an index cuts them.
    private static Dictionary<string, Cut> SeedChunks(ReadOnlySpan<byte> seed, ChunkList index)
    {
        if (index.Alg != FixedAlgorithm)
        {
            return SeedChunks(seed, index.ChunkerSize);
        }

        _ = Bounds(index.ChunkerSize);
        var cuts = new List<Cut>();
        for (long start = 0; start < seed.Length; start += index.ChunkerSize)
        {
            cuts.Add(new Cut(start, (int)Math.Min(index.ChunkerSize, seed.Length - start)));
        }

        return SeedChunks(seed, cuts);
    }

    private static Dictionary<string, Cut> SeedChunks(ReadOnlySpan<byte> seed, List<Cut> cuts)
    {
        var output = new Dictionary<string, Cut>();
        foreach (var cut in cuts)
        {
            output.TryAdd(Digests.Sha256Hex(seed.Slice((int)cut.Offset, cut.Length)), cut);
        }

        return output;
    }

    /// <summary>
    /// What a client takes from where (SPEC.md § 22.3): each chunk of the index, from the first seed that has a chunk
    /// of the same size and SHA-256 (cut by the index's chunker), or to read.
    /// </summary>
    /// <exception cref="DocumentException">A chunker size the library does not have.</exception>
    public static List<PlanEntry> DeltaPlan(ChunkList index, IReadOnlyList<byte[]> seeds)
    {
        ArgumentNullException.ThrowIfNull(index);
        ArgumentNullException.ThrowIfNull(seeds);
        var found = seeds.Select(seed => SeedChunks(seed, index)).ToList();
        var plan = new List<PlanEntry>();
        long offset = 0;
        foreach (var chunk in index.Chunks)
        {
            var piece = Piece.Read;
            for (var n = 0; n < found.Count; n++)
            {
                if (found[n].TryGetValue(chunk.Sha256, out var hit) && hit.Length == chunk.Size)
                {
                    piece = new Piece(n, hit.Offset);
                    break;
                }
            }

            plan.Add(new PlanEntry(offset, chunk.Size, chunk.Sha256, piece));
            offset += chunk.Size;
        }

        return plan;
    }

    /// <summary>
    /// The ranges a client asks for: the chunks to read, neighbours that touch joined, a range at most
    /// <paramref name="limit"/> bytes long (0: no limit).
    /// </summary>
    public static List<ByteRange> RangesOf(IEnumerable<PlanEntry> plan, long limit = 0)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var output = new List<ByteRange>();
        foreach (var entry in plan)
        {
            if (entry.Piece.FromSeed)
            {
                continue;
            }

            var end = entry.Offset + entry.Length - 1;
            if (output.Count > 0)
            {
                var last = output[^1];
                if (entry.Offset == last.End + 1 && (limit == 0 || end + 1 - last.Start <= limit))
                {
                    output[^1] = new ByteRange(last.Start, end);
                    continue;
                }
            }

            output.Add(new ByteRange(entry.Offset, end));
        }

        return output;
    }

    /// <summary>
    /// The chunks of the file an index describes, from its bytes as <paramref name="stream"/> gives them, each held whole
    /// and given only once its SHA-256 was checked (SPEC.md § 22.5, L-22.5-2): an installer may take them as they come. The
    /// bytes are valid until the next chunk. <see cref="LanternClient.ReadAppCheckedAsync"/> does it from a server and its
    /// mirrors.
    /// </summary>
    /// <exception cref="IntegrityException">
    /// A chunk that fails, of which nothing is given (L-22.5-4), more or fewer bytes than the file's, or, at the end, a whole
    /// file that is not the index's: what was installed is then undone (L-22.5-3).
    /// </exception>
    public static async IAsyncEnumerable<ReadOnlyMemory<byte>> CheckedChunksAsync(
        ChunkList index, Stream stream, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(index);
        ArgumentNullException.ThrowIfNull(stream);
        using var whole = new Sha256();
        byte[] held = [];
        foreach (var chunk in index.Chunks)
        {
            if (held.Length < chunk.Size)
            {
                held = new byte[chunk.Size];
            }

            var bytes = held.AsMemory(0, chunk.Size);
            if (await stream.ReadAtLeastAsync(bytes, chunk.Size, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false) < chunk.Size)
            {
                throw Refused(Text.Format($"the bytes end before the chunk at {whole.Size} does"));
            }

            if (Digests.Sha256Hex(bytes.Span) != chunk.Sha256)
            {
                throw Refused(Text.Format($"the chunk at {whole.Size} does not match its SHA-256"));
            }

            whole.Write(bytes.Span);
            yield return bytes;
        }

        if (await stream.ReadAsync(new byte[1], cancellationToken).ConfigureAwait(false) > 0)
        {
            throw Refused(Text.Format($"more bytes than the file's {whole.Size}"));
        }

        if (whole.Hex() != index.Sha256)
        {
            throw Refused("the file its chunks make does not match its sha256");
        }
    }

    private static ReadOnlyMemory<byte>? Span(byte[] data, long offset, int length) =>
        offset < 0 || length < 0 || offset + length > data.Length ? null : data.AsMemory((int)offset, length);

    /// <summary>
    /// Gives <paramref name="write"/> the file an index describes, piece by piece in order: each chunk from a seed or
    /// from a range <paramref name="read"/> gives, its SHA-256 checked as it comes (L-22.3-2); then the whole file's size
    /// and SHA-256, checked against <paramref name="sha256"/> and <paramref name="size"/>. <paramref name="write"/>
    /// receives nothing past the file's size (L-22.3-3). <paramref name="plan"/> is <see cref="DeltaPlan"/>'s when
    /// <c>null</c>. The file is trusted only when this returns.
    /// </summary>
    /// <exception cref="IntegrityException">
    /// A range, a chunk or the file does not match: what was written is to be dropped and the file read whole (L-22.3-4).
    /// </exception>
    public static async Task Assemble(
        ChunkList index,
        IReadOnlyList<byte[]> seeds,
        IReadOnlyList<PlanEntry>? plan,
        Func<long, long, Task<byte[]>> read,
        Func<ReadOnlyMemory<byte>, Task> write,
        string sha256,
        long size)
    {
        ArgumentNullException.ThrowIfNull(index);
        ArgumentNullException.ThrowIfNull(seeds);
        ArgumentNullException.ThrowIfNull(read);
        ArgumentNullException.ThrowIfNull(write);
        ArgumentNullException.ThrowIfNull(sha256);
        if (index.Size != size || index.Sha256 != sha256)
        {
            throw Refused("the index of another file");
        }

        var steps = plan ?? DeltaPlan(index, seeds);
        var ranges = RangesOf(steps, RangeLimit);
        var nextRange = 0;
        using var whole = new Sha256();
        long written = 0;
        (long Start, byte[] Data)? held = null;
        foreach (var entry in steps)
        {
            ReadOnlyMemory<byte>? piece;
            if (entry.Piece.Seed is { } seed)
            {
                piece = seed < seeds.Count ? Span(seeds[seed], entry.Piece.At, entry.Length) : null;
                if (piece is null)
                {
                    throw Refused("a chunk outside its seed");
                }
            }
            else
            {
                var current = held;
                var inside = current is { } c && entry.Offset >= c.Start && entry.Offset < c.Start + c.Data.Length;
                if (!inside)
                {
                    if (nextRange >= ranges.Count || ranges[nextRange].Start != entry.Offset)
                    {
                        throw Refused("a range that is not the plan's");
                    }

                    var range = ranges[nextRange++];
                    var data = await read(range.Start, range.End).ConfigureAwait(false);
                    if (data.Length != range.End - range.Start + 1)
                    {
                        throw Refused(Text.Format($"the range {range.Start}-{range.End} gave {data.Length} bytes"));
                    }

                    current = (range.Start, data);
                    held = current;
                }

                piece = Span(current!.Value.Data, entry.Offset - current.Value.Start, entry.Length);
                if (piece is null)
                {
                    throw Refused("a chunk outside its range");
                }
            }

            var bytes = piece.Value;
            if (bytes.Length != entry.Length || Digests.Sha256Hex(bytes.Span) != entry.Sha256)
            {
                throw Refused(Text.Format($"the chunk at {entry.Offset} does not match its SHA-256"));
            }

            if (written + entry.Length > size)
            {
                throw Refused("more bytes than the file's size");
            }

            whole.Write(bytes.Span);
            await write(bytes).ConfigureAwait(false);
            written += entry.Length;
        }

        if (written != size || !string.Equals(whole.Hex(), sha256, StringComparison.OrdinalIgnoreCase))
        {
            throw Refused(Text.Format($"the file put together ({written} bytes) does not match its sha256"));
        }
    }
}
