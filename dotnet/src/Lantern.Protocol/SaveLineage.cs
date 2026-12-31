// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>What a save backup says of itself that the server cannot read (SPEC.md § 9.6); its <c>schema</c> is 1.</summary>
public sealed record SaveBlock
{
    /// <summary>The SHA-256 of the backup's bytes as sent: the entry's.</summary>
    public string Sha256 { get; init; } = string.Empty;

    /// <summary>The entry's <c>parents</c>.</summary>
    public IReadOnlyList<string>? Parents { get; init; }

    /// <summary>For a save of kind <c>account</c>: who plays, from <see cref="SaveLineage.NewPersonId"/>.</summary>
    public string? Person { get; init; }

    /// <summary>The profile's name.</summary>
    public string? Name { get; init; }

    /// <summary>The digest of what the save holds (<see cref="SaveLineage.ContentSha256"/>).</summary>
    public string? ContentSha256 { get; init; }

    /// <summary>
    /// The copy the backup is: 32 lower-case hex digits drawn at random when the copy is made, kept wherever it goes and given
    /// to no other (L-9.6-11).
    /// </summary>
    public string? Copy { get; init; }

    /// <summary>
    /// The <see cref="Copy"/> of each copy it was made from, the newest first. After a copy is written into a console, the next
    /// one made of that save names it (L-9.6-14). Sealing keeps the <see cref="SaveLineage.MaxCopyParents"/> newest, and drops
    /// the oldest, then the field, rather than pass <see cref="SaveLineage.MaxBlockSize"/> bytes (L-9.6-12).
    /// </summary>
    public IReadOnlyList<string>? CopyParents { get; init; }
}

/// <summary>One file of a save, to digest it (SPEC.md § 9.6).</summary>
/// <param name="Path">Its path from the save's root, names joined by <c>/</c>.</param>
/// <param name="Size">Its size in bytes.</param>
/// <param name="Sha256">The SHA-256 of its bytes, in lower-case hex (<c>Digests.Sha256</c> reads a stream).</param>
public sealed record SaveFile(string Path, long Size, string Sha256);

/// <summary>What a client concludes of a title's backups (SPEC.md § 9.6).</summary>
public enum SaveVerdict
{
    /// <summary>There is nothing newer than the base.</summary>
    Same,

    /// <summary>A newer save exists, made from the base: the client may offer it.</summary>
    Newer,

    /// <summary>It cannot know which the person wants: show each choice.</summary>
    Ask,
}

/// <summary>What <see cref="SaveLineage.Conclude"/> gives.</summary>
/// <param name="Verdict">What to do.</param>
/// <param name="Heads">
/// <c>save_id</c>s: the base with <see cref="SaveVerdict.Same"/>, the newer save with <see cref="SaveVerdict.Newer"/>, every
/// head with <see cref="SaveVerdict.Ask"/>, the newest first. The backup sent after a choice names them in
/// <see cref="SaveMeta.Parents"/>, 8 at most, the newest first (L-9.6-10).
/// </param>
public sealed record SaveConclusion(SaveVerdict Verdict, IReadOnlyList<string> Heads);

/// <summary>
/// Saves between consoles (SPEC.md § 9.6): the sealed block (<c>lantern-save-seal-1</c>), the digest of what a save holds and
/// what a client concludes of the backups. Nothing here writes a save: a client does so only when its user asks (L-9.6-8).
/// </summary>
public static class SaveLineage
{
    /// <summary>The most backups one names as its parents.</summary>
    public const int MaxParents = 8;

    /// <summary>The most copies a block says its copy was made from.</summary>
    public const int MaxCopyParents = 8;

    /// <summary>The most a sealed block holds, before it is sealed.</summary>
    public const int MaxBlockSize = 1024;

    /// <summary>The longest <c>sealed</c>, in Base64.</summary>
    public const int MaxSealedChars = 1536;

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private static readonly JsonSerializerOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private static ReadOnlySpan<byte> Magic => "LTNSEAL1"u8;

    /// <summary>A new person's id: 32 lower-case hex digits, never derived from an account or a console (L-9.6-6).</summary>
    public static string NewPersonId(Action<Span<byte>>? entropy = null)
    {
        Span<byte> raw = stackalloc byte[16];
        (entropy ?? RandomNumberGenerator.Fill)(raw);
        return Convert.ToHexStringLower(raw);
    }

    /// <summary>
    /// The <c>sealed</c> of a backup of <paramref name="titleId"/> on <paramref name="platform"/>: <paramref name="block"/> under a
    /// new file key and wrap nonce, in Base64.
    /// </summary>
    /// <exception cref="DocumentException">
    /// <c>copy</c> or <c>copy_parents</c> is not of its form, or the block is over 1,024 bytes once <c>copy_parents</c> is dropped.
    /// </exception>
    public static string SealBlock(SaveKey key, string platform, string titleId, SaveBlock block, Action<Span<byte>>? entropy = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(platform);
        ArgumentNullException.ThrowIfNull(titleId);
        ArgumentNullException.ThrowIfNull(block);
        var document = new JsonObject { ["schema"] = 1, ["sha256"] = block.Sha256 };
        if (block.Parents is { } parents)
        {
            document["parents"] = new JsonArray([.. parents.Select(p => (JsonNode?)JsonValue.Create(p))]);
        }

        foreach (var (name, value) in new[] { ("person", block.Person), ("name", block.Name), ("content_sha256", block.ContentSha256) })
        {
            if (value is not null)
            {
                document[name] = value;
            }
        }

        if (block.Copy is { } copy)
        {
            document["copy"] = IsCopyId(copy) ? copy : throw new DocumentException("copy", "a copy is 32 lower-case hex digits");
        }

        List<string>? line = null;
        if (block.CopyParents is { } copyParents)
        {
            if (!copyParents.All(IsCopyId))
            {
                throw new DocumentException("copy_parents", "copy_parents are 32 lower-case hex digits each");
            }

            line = [.. copyParents.Take(MaxCopyParents)];
            document["copy_parents"] = Array(line);
        }

        var clear = JsonSerializer.SerializeToUtf8Bytes(document, Plain);

        // The oldest go first, then the field (L-9.6-12).
        while (clear.Length > MaxBlockSize && line is not null)
        {
            if (line.Count > 1)
            {
                line.RemoveAt(line.Count - 1);
                document["copy_parents"] = Array(line);
            }
            else
            {
                line = null;
                document.Remove("copy_parents");
            }

            clear = JsonSerializer.SerializeToUtf8Bytes(document, Plain);
        }

        if (clear.Length > MaxBlockSize)
        {
            throw new DocumentException("block", Text.Format($"a sealed block holds {MaxBlockSize} bytes at most"));
        }

        var fill = entropy ?? RandomNumberGenerator.Fill;
        var fileKey = new byte[E2e.KeySize];
        var wrapNonce = new byte[E2e.NonceSize];
        fill(fileKey);
        fill(wrapNonce);
        byte[] start = [.. Magic, .. Convert.FromHexString(key.KeyId)];
        byte[] head = [.. start, .. wrapNonce, .. E2e.Seal(key.SealWrappingKey(platform, titleId), wrapNonce, fileKey, start)];
        return Convert.ToBase64String([.. head, .. E2e.Seal(fileKey, E2e.ChunkNonce(0, true), clear, head)]);
    }

    /// <summary>
    /// What the listed <paramref name="entry"/>'s block says; <c>null</c> when there is none or a reader ignores it (L-9.6-7): it
    /// does not open with this key for this platform and title, is not of schema 1, its <c>sha256</c> or <c>parents</c> are not
    /// the entry's, or it is malformed. It never throws for what a server sent.
    /// </summary>
    public static SaveBlock? ReadBlock(SaveKey key, Save entry)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(entry);
        if (entry.Sealed is not { Length: <= MaxSealedChars } text)
        {
            return null;
        }

        var data = new byte[MaxSealedChars];
        if (!Convert.TryFromBase64String(text, data, out var length)
            || length < E2e.HeaderSize + E2e.TagSize
            || length > E2e.HeaderSize + MaxBlockSize + E2e.TagSize
            || !data.AsSpan(0, 8).SequenceEqual(Magic)
            || Convert.ToHexStringLower(data.AsSpan(8, 8)) != key.KeyId)
        {
            return null;
        }

        var head = data[..E2e.HeaderSize];
        var fileKey = E2e.Open(key.SealWrappingKey(entry.Platform, entry.TitleId), data[16..40], data[40..E2e.HeaderSize], data[..16]);
        var clear = fileKey is { Length: E2e.KeySize }
            ? E2e.Open(fileKey, E2e.ChunkNonce(0, true), data[E2e.HeaderSize..length], head)
            : null;
        if (clear is null)
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(StrictUtf8.GetString(clear));
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("schema", out var schema) || schema.ValueKind != JsonValueKind.Number
                || !schema.TryGetInt32(out var version) || version != 1
                || !TryText(root, "sha256", out var sha256) || sha256 is null || sha256 != entry.Sha256
                || !TryList(root, "parents", out var parents)
                || (parents is null) != (entry.Parents is null)
                || (parents is not null && !parents.SequenceEqual(entry.Parents!, StringComparer.Ordinal))
                || !TryText(root, "person", out var person)
                || !TryText(root, "name", out var name)
                || !TryText(root, "content_sha256", out var content))
            {
                return null;
            }

            // A field of another form is absent, the rest of the block read (L-9.6-13).
            _ = TryText(root, "copy", out var copy);
            _ = TryList(root, "copy_parents", out var line);
            return new SaveBlock
            {
                Sha256 = sha256,
                Parents = parents,
                Person = person,
                Name = name,
                ContentSha256 = content,
                Copy = copy is not null && IsCopyId(copy) ? copy : null,
                CopyParents = line is { Count: <= MaxCopyParents } && line.All(IsCopyId) ? line : null,
            };
        }
        catch (Exception error) when (error is JsonException or ArgumentException or InvalidOperationException)
        {
            return null; // not UTF-8, not JSON, or a string that is not Unicode
        }
    }

    private static bool IsCopyId(string? id) => id is { Length: 32 } && id.All(char.IsAsciiHexDigitLower);

    private static JsonArray Array(IEnumerable<string> ids) => new([.. ids.Select(id => (JsonNode?)JsonValue.Create(id))]);

    /// <summary>A member that is text or absent.</summary>
    private static bool TryText(JsonElement root, string name, out string? value)
    {
        value = null;
        if (!root.TryGetProperty(name, out var member) || member.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        if (member.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        value = member.GetString();
        return true;
    }

    /// <summary>A member that is a list of texts or absent.</summary>
    private static bool TryList(JsonElement root, string name, out List<string>? value)
    {
        value = null;
        if (!root.TryGetProperty(name, out var member) || member.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        if (member.ValueKind != JsonValueKind.Array || member.EnumerateArray().Any(e => e.ValueKind != JsonValueKind.String))
        {
            return false;
        }

        value = [.. member.EnumerateArray().Select(e => e.GetString()!)];
        return true;
    }

    /// <summary>
    /// <c>content_sha256</c>: the same files give the same digest on any console. Give the files in any order; folders count for
    /// nothing.
    /// </summary>
    /// <exception cref="DocumentException">A file's size is negative or its SHA-256 is not one.</exception>
    public static string ContentSha256(IEnumerable<SaveFile> files)
    {
        ArgumentNullException.ThrowIfNull(files);
        var sorted = files.Select(f => (Path: StrictUtf8.GetBytes(f.Path), File: f)).ToList();
        sorted.Sort((a, b) => a.Path.AsSpan().SequenceCompareTo(b.Path));
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var (path, file) in sorted)
        {
            if (file.Size < 0 || !Vocabulary.IsLowerSha256(file.Sha256))
            {
                throw new DocumentException("files", "a file has a size of 0 or more and a lower-case hex SHA-256");
            }

            digest.AppendData(path);
            digest.AppendData([0]);
            digest.AppendData(Encoding.ASCII.GetBytes(file.Size.ToString(CultureInfo.InvariantCulture)));
            digest.AppendData([0]);
            digest.AppendData(Convert.FromHexString(file.Sha256));
        }

        return Convert.ToHexStringLower(digest.GetHashAndReset());
    }

    /// <summary>
    /// What to conclude of one person's backups of one title, <c>kind</c> and <c>slot</c>, the newest first as a server lists
    /// them, given <paramref name="baseId"/>: the backup last sent from the console's save or written into it, or <c>null</c>.
    /// Where it asks, or the console's save changed since its base and a newer one exists, show each choice, the console's own
    /// save among them, and erase none of the others (L-9.6-9).
    /// </summary>
    public static SaveConclusion Conclude(IReadOnlyList<Save> entries, string? baseId)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var parentsOf = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        foreach (var entry in entries)
        {
            parentsOf[entry.SaveId] = entry.Parents ?? [];
        }

        var named = entries.SelectMany(e => e.Parents ?? []).ToHashSet(StringComparer.Ordinal);
        List<string> heads = [.. entries.Select(e => e.SaveId).Where(id => !named.Contains(id))];
        if (heads.Count == 1 && baseId is not null)
        {
            if (heads[0] == baseId)
            {
                return new SaveConclusion(SaveVerdict.Same, heads);
            }

            var seen = new HashSet<string>(StringComparer.Ordinal);
            var todo = new Stack<string>([heads[0]]);
            while (todo.TryPop(out var next))
            {
                foreach (var parent in parentsOf.GetValueOrDefault(next) ?? [])
                {
                    if (parent == baseId)
                    {
                        return new SaveConclusion(SaveVerdict.Newer, heads);
                    }

                    if (seen.Add(parent))
                    {
                        todo.Push(parent);
                    }
                }
            }
        }

        return new SaveConclusion(SaveVerdict.Ask, heads);
    }
}
