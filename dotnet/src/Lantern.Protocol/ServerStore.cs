// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>
/// What a client keeps of a server it paired with, by its <c>uid</c> (SPEC.md § 5.2 to § 5.4): where it is, the
/// fingerprint of the key it pinned (<see cref="Spki"/>, SHA-256 hex, empty when a CA vouches for its certificate),
/// its token, the device key the token is bound to (<see cref="Key"/>: its secret seed, base64; empty for a
/// bearer-only token), the scopes and rating cap the token carries, and when it paired. The fields this library does
/// not know are kept in <see cref="Extra"/> and written back. The token and the key are secrets: a store keeps them
/// where the system protects them, and <see cref="ToString"/> shows neither.
/// </summary>
public sealed class ServerRecord
{
    private static readonly HashSet<string> Known =
        ["uid", "url", "token", "name", "spki", "key", "scopes", "bound", "rating_cap", "paired"];

    /// <summary>The server's <c>uid</c>.</summary>
    public required string Uid { get; init; }

    /// <summary>The server's origin.</summary>
    public required string Url { get; init; }

    /// <summary>The token.</summary>
    public required string Token { get; init; }

    /// <summary>The server's name, as it said at pairing.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>The pinned key (SHA-256 hex), or empty.</summary>
    public string Spki { get; init; } = string.Empty;

    /// <summary>The seed of the device key (base64), or empty.</summary>
    public string Key { get; init; } = string.Empty;

    /// <summary>The scopes the token carries.</summary>
    public IReadOnlyList<string> Scopes { get; init; } = [];

    /// <summary>Whether the token is bound to <see cref="Key"/>.</summary>
    public bool Bound { get; init; }

    /// <summary>The token's rating cap as the server sent it, or <c>null</c>.</summary>
    public JsonObject? RatingCap { get; init; }

    /// <summary>When it paired (RFC 3339, UTC).</summary>
    public string Paired { get; init; } = string.Empty;

    /// <summary>The fields this version does not know, kept.</summary>
    public IReadOnlyDictionary<string, JsonNode?> Extra { get; init; } = new Dictionary<string, JsonNode?>();

    /// <summary>Reads a record.</summary>
    /// <exception cref="DocumentException">It lacks a <c>uid</c>, a <c>url</c> or a <c>token</c>.</exception>
    public static ServerRecord FromJson(JsonElement data)
    {
        string? Str(string key) =>
            data.ValueKind == JsonValueKind.Object && data.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        var uid = Str("uid");
        var url = Str("url");
        var token = Str("token");
        if (uid is null || url is null || token is null)
        {
            throw new DocumentException("server record", "a server record has a uid, a url and a token");
        }

        var scopes = new List<string>();
        if (data.TryGetProperty("scopes", out var s) && s.ValueKind == JsonValueKind.Array)
        {
            scopes.AddRange(s.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!));
        }

        JsonObject? cap = null;
        if (data.TryGetProperty("rating_cap", out var c) && c.ValueKind == JsonValueKind.Object)
        {
            cap = JsonNode.Parse(c.GetRawText())?.AsObject();
        }

        var extra = new Dictionary<string, JsonNode?>();
        foreach (var property in data.EnumerateObject().Where(p => !Known.Contains(p.Name)))
        {
            extra[property.Name] = JsonNode.Parse(property.Value.GetRawText());
        }

        return new ServerRecord
        {
            Uid = uid,
            Url = url,
            Token = token,
            Name = Str("name") ?? string.Empty,
            Spki = Str("spki") ?? string.Empty,
            Key = Str("key") ?? string.Empty,
            Scopes = scopes,
            Bound = data.TryGetProperty("bound", out var b) && b.ValueKind == JsonValueKind.True,
            RatingCap = cap,
            Paired = Str("paired") ?? string.Empty,
            Extra = extra,
        };
    }

    /// <summary>The record as JSON, with the fields it did not know.</summary>
    public JsonObject ToJson()
    {
        var o = new JsonObject();
        foreach (var (key, value) in Extra.Where(e => !Known.Contains(e.Key)))
        {
            o[key] = value?.DeepClone();
        }

        o["uid"] = Uid;
        o["url"] = Url;
        o["token"] = Token;
        o["name"] = Name;
        if (Spki.Length > 0)
        {
            o["spki"] = Spki;
        }

        if (Key.Length > 0)
        {
            o["key"] = Key;
        }

        o["scopes"] = new JsonArray([.. Scopes.Select(s => (JsonNode?)JsonValue.Create(s))]);
        o["bound"] = Bound;
        o["paired"] = Paired;
        if (RatingCap is not null)
        {
            o["rating_cap"] = RatingCap.DeepClone();
        }

        return o;
    }

    /// <summary>Does not show the token or the key.</summary>
    public override string ToString() => Text.Format($"ServerRecord(uid={Uid} url={Url} spki={Spki} bound={Bound})");
}

/// <summary>
/// The device key a client made for a server, kept after the token is gone (SPEC.md § 5.4): its secret seed
/// (<see cref="Key"/>, base64), with the address (<see cref="Url"/>) and the pinned key (<see cref="Spki"/>, or empty)
/// of the server it was made for. <see cref="ToString"/> does not show the seed.
/// </summary>
/// <param name="Url">The server's origin.</param>
/// <param name="Key">The seed of the device key (base64).</param>
/// <param name="Spki">The pinned key (SHA-256 hex), or empty.</param>
public sealed record KeptKey(string Url, string Key, string Spki = "")
{
    /// <summary>The key of <paramref name="record"/>, or <c>null</c> when it has none.</summary>
    public static KeptKey? Of(ServerRecord? record) =>
        record is { Key.Length: > 0 } ? new KeptKey(record.Url, record.Key, record.Spki) : null;

    internal static KeptKey? FromJson(JsonNode? data)
    {
        static string? Str(JsonNode? node) => node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
        return data is JsonObject o && Str(o["url"]) is { } url && Str(o["key"]) is { } key
            ? new KeptKey(url, key, Str(o["spki"]) ?? string.Empty)
            : null;
    }

    internal JsonObject ToJson()
    {
        var o = new JsonObject { ["url"] = Url, ["key"] = Key };
        if (Spki.Length > 0)
        {
            o["spki"] = Spki;
        }

        return o;
    }

    /// <summary>
    /// Whether this is the server the key was made for, reached at the same origin or with the key pinned there
    /// (L-5.4-17, L-5.4-18). The <c>uid</c> is what it was found by.
    /// </summary>
    internal bool Serves(string url, string? spki)
    {
        if (Spki.Length > 0 && spki is not null && string.Equals(Spki, spki, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        try
        {
            return Origins.OriginOf(Url) == Origins.OriginOf(url);
        }
        catch (DocumentException)
        {
            return false;
        }
    }

    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append(System.Globalization.CultureInfo.InvariantCulture, $"Url = {Url}, Spki = {Spki}");
        return true;
    }
}

/// <summary>
/// Where a client keeps the servers it paired with: their tokens and device keys are secrets, so a store keeps them
/// where the system protects them (a keychain, a file only its owner reads).
/// </summary>
public interface IServerStore
{
    /// <summary>A server by its <c>uid</c>, or <c>null</c>.</summary>
    Task<ServerRecord?> GetAsync(string uid, CancellationToken cancellationToken = default);

    /// <summary>Every server, by <c>uid</c>.</summary>
    Task<IReadOnlyList<ServerRecord>> ListAsync(CancellationToken cancellationToken = default);

    /// <summary>Keeps a server, replacing the one of the same <c>uid</c>.</summary>
    Task SaveAsync(ServerRecord record, CancellationToken cancellationToken = default);

    /// <summary>
    /// Forgets the server's token. A store keeps the device key it was bound to (<see cref="GetKeptKeyAsync"/>), for the
    /// next pairing with that server (SPEC.md § 5.4, L-5.8-8): only erasing the app's data erases it.
    /// </summary>
    Task ForgetAsync(string uid, CancellationToken cancellationToken = default);

    /// <summary>
    /// The device key made for the server of <paramref name="uid"/>: its record's, else the one kept when it was forgotten;
    /// <c>null</c> when there is none. A store of an app's own that does not implement it gives the key of its record
    /// alone, so the key is lost with <see cref="ForgetAsync"/>.
    /// </summary>
    async Task<KeptKey?> GetKeptKeyAsync(string uid, CancellationToken cancellationToken = default) =>
        KeptKey.Of(await GetAsync(uid, cancellationToken).ConfigureAwait(false));
}

/// <summary>Keeps servers in memory.</summary>
public sealed class MemoryServerStore : IServerStore
{
    private readonly Dictionary<string, ServerRecord> _servers = [];
    private readonly Dictionary<string, KeptKey> _keys = [];
    private readonly Lock _lock = new();

    /// <inheritdoc />
    public Task<ServerRecord?> GetAsync(string uid, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult(_servers.GetValueOrDefault(uid));
        }
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<ServerRecord>> ListAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<ServerRecord>>([.. _servers.Values.OrderBy(r => r.Uid, StringComparer.Ordinal)]);
        }
    }

    /// <inheritdoc />
    public Task SaveAsync(ServerRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            if (record.Key.Length > 0)
            {
                _keys.Remove(record.Uid);
            }
            else if (KeptKey.Of(_servers.GetValueOrDefault(record.Uid)) is { } former)
            {
                _keys[record.Uid] = former;
            }

            _servers[record.Uid] = record;
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task ForgetAsync(string uid, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (_servers.Remove(uid, out var record) && KeptKey.Of(record) is { } former)
            {
                _keys[uid] = former;
            }
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<KeptKey?> GetKeptKeyAsync(string uid, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult(KeptKey.Of(_servers.GetValueOrDefault(uid)) ?? _keys.GetValueOrDefault(uid));
        }
    }
}

/// <summary>A file of a newer <c>schema</c> than this library reads: read as absent and never written over (SPEC.md § 3.2).</summary>
public sealed class NewerOnDiskException : LanternException
{
    /// <summary>Makes the error.</summary>
    public NewerOnDiskException()
        : base("the file is of a newer schema: not written over")
    {
    }
}

/// <summary>
/// Keeps servers in a JSON file, readable by its owner alone:
/// <c>{"schema": 1, "servers": {"&lt;uid&gt;": {…}}, "keys": {"&lt;uid&gt;": {"url", "key", "spki"}}}</c>,
/// <c>keys</c> being the device keys of the servers forgotten.
/// A file of a newer schema is read as absent and never written over (<see cref="NewerOnDiskException"/>); the keys
/// this library does not know, the file's and each record's, are kept.
/// </summary>
public sealed class FileServerStore(string path) : IServerStore, IDisposable
{
    private readonly SemaphoreSlim _lock = new(1, 1);

    /// <summary>The file.</summary>
    public string Path { get; } = path;

    /// <inheritdoc />
    public void Dispose() => _lock.Dispose();

    private async Task<(JsonObject Document, JsonObject Servers, bool Readable)> ReadAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(Path))
        {
            return (new JsonObject(), new JsonObject(), true);
        }

        var raw = await File.ReadAllBytesAsync(Path, cancellationToken).ConfigureAwait(false);
        JsonNode? parsed;
        try
        {
            parsed = JsonNode.Parse(raw);
        }
        catch (JsonException error)
        {
            throw new DocumentException(Path, "not JSON: " + Text.Clip(error.Message, 120));
        }

        if (parsed is not JsonObject document
            || document["schema"] is not JsonValue sv || !sv.TryGetValue<long>(out var schema) || schema < 1)
        {
            throw new DocumentException(Path, "no integer schema");
        }

        if (schema > Documents.Schema)
        {
            return (document, new JsonObject(), false);
        }

        return (document, document["servers"] as JsonObject ?? new JsonObject(), true);
    }

    /// <inheritdoc />
    public async Task<ServerRecord?> GetAsync(string uid, CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var (_, servers, _) = await ReadAsync(cancellationToken).ConfigureAwait(false);
            return servers[uid] is JsonObject o ? TryRead(o) : null;
        }
        finally
        {
            _lock.Release();
        }
    }

    private static ServerRecord? TryRead(JsonObject o)
    {
        try
        {
            return ServerRecord.FromJson(JsonSerializer.SerializeToElement(o));
        }
        catch (DocumentException)
        {
            return null;
        }
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<ServerRecord>> ListAsync(CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var (_, servers, _) = await ReadAsync(cancellationToken).ConfigureAwait(false);
            return
            [
                .. servers.Select(e => e.Value is JsonObject o ? TryRead(o) : null)
                    .OfType<ServerRecord>()
                    .OrderBy(r => r.Uid, StringComparer.Ordinal),
            ];
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task UpdateAsync(string uid, ServerRecord? record, CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var (document, servers, readable) = await ReadAsync(cancellationToken).ConfigureAwait(false);
            if (!readable)
            {
                throw new NewerOnDiskException();
            }

            var keys = document["keys"] as JsonObject;
            if (record is { Key.Length: > 0 })
            {
                keys?.Remove(uid);
            }
            else if (servers[uid] is JsonObject held && KeptKey.Of(TryRead(held)) is { } former)
            {
                if (keys is null)
                {
                    document["keys"] = keys = [];
                }

                keys[uid] = former.ToJson();
            }

            if (record is null)
            {
                servers.Remove(uid);
            }
            else
            {
                servers[uid] = record.ToJson();
            }

            document["schema"] = Documents.Schema;
            document["servers"] = servers;
            await WriteAtomicAsync(document.ToJsonString(), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <inheritdoc />
    public Task SaveAsync(ServerRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        return UpdateAsync(record.Uid, record, cancellationToken);
    }

    /// <inheritdoc />
    public Task ForgetAsync(string uid, CancellationToken cancellationToken = default) => UpdateAsync(uid, null, cancellationToken);

    /// <inheritdoc />
    public async Task<KeptKey?> GetKeptKeyAsync(string uid, CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var (document, servers, readable) = await ReadAsync(cancellationToken).ConfigureAwait(false);
            if (!readable)
            {
                return null;
            }

            return KeptKey.Of(servers[uid] is JsonObject o ? TryRead(o) : null)
                ?? KeptKey.FromJson((document["keys"] as JsonObject)?[uid]);
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>Writes through a temporary file, readable by its owner alone.</summary>
    private async Task WriteAtomicAsync(string text, CancellationToken cancellationToken)
    {
        await SafeFiles.WriteAtomicAsync(Path, System.Text.Encoding.UTF8.GetBytes(text), published: false, cancellationToken).ConfigureAwait(false);
    }
}
