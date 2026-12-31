// SPDX-License-Identifier: MIT

using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// The <c>index.json</c> of a folder store, held in memory by one process. It is a versioned format: one of a newer
/// <c>schema</c> reads as empty and is never written over, and one that is rewritten keeps what this version does not know.
/// </summary>
/// <typeparam name="T">What the store reads of it.</typeparam>
internal sealed class FolderIndex<T>
    where T : class
{
    private const long Schema = 1;

    private static readonly JsonSerializerOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly string _path;
    private readonly string _unwritable;
    private readonly Func<JsonObject, T> _read;
    private JsonObject _document = new() { ["schema"] = Schema }; // touched by one change at a time, never by a reader
    private volatile T _now;

    /// <summary>Reads the index of <paramref name="folder"/>, if there is one; <paramref name="unwritable"/> says why nothing is kept when it is of a newer schema.</summary>
    /// <exception cref="DocumentException">It is not an index.</exception>
    public FolderIndex(string folder, string unwritable, Func<JsonObject, T> read)
    {
        ArgumentException.ThrowIfNullOrEmpty(folder);
        Folder = Path.GetFullPath(folder);
        _path = Path.Combine(Folder, "index.json");
        _unwritable = unwritable;
        _read = read;
        if (Load() is { } found)
        {
            _document = found;
        }

        _now = read(_document);
    }

    public string Folder { get; }

    /// <summary>What it holds now: a reader waits for no write.</summary>
    public T Now => _now;

    /// <summary>Whether it is of a schema this version writes.</summary>
    public bool Writable { get; private set; } = true;

    /// <summary>Whether the document, with what this version cannot read of it, is as <paramref name="found"/> says. Not while it changes.</summary>
    public bool Holds(Func<JsonObject, bool> found) => found(_document);

    private JsonObject? Load()
    {
        byte[] raw;
        try
        {
            raw = System.IO.File.ReadAllBytes(_path);
        }
        catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }

        JsonNode? parsed;
        try
        {
            parsed = JsonNode.Parse(raw, documentOptions: new JsonDocumentOptions { AllowDuplicateProperties = false });
        }
        catch (JsonException error)
        {
            throw new DocumentException(_path, "not JSON: " + Text.Clip(error.Message, 120));
        }

        if (parsed is not JsonObject document || Docs.Number(document["schema"]) is not { } schema)
        {
            throw new DocumentException(_path, "no integer schema");
        }

        Writable = schema <= Schema;
        return Writable ? document : null;
    }

    /// <summary>Throws a 503 when the index is of a newer schema.</summary>
    public void CheckWritable()
    {
        if (!Writable)
        {
            throw ServerProblemException.Unavailable(_unwritable, 3600);
        }
    }

    /// <summary>
    /// Changes the index, on the disk then here: when it cannot be written, nothing has changed. One call at a time. It looks at
    /// no cancellation: what a device sent is kept even when it hung up before the answer.
    /// </summary>
    public async Task ChangeAsync(Action<JsonObject> change)
    {
        CheckWritable();
        var changed = _document.DeepClone().AsObject();
        change(changed);
        var now = _read(changed);
        await SafeFiles.WriteAtomicAsync(_path, JsonSerializer.SerializeToUtf8Bytes(changed, Plain), published: false).ConfigureAwait(false);
        _document = changed;
        _now = now;
    }

    /// <summary>The path of the file <paramref name="id"/> in <paramref name="kind"/>, a folder of this one.</summary>
    public string File(string kind, string id) => Path.Combine(Folder, kind, id);
}
