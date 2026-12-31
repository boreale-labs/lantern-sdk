// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>
/// An <see cref="ISaveStore"/> in a folder, which survives a restart: <c>index.json</c> (the backups' documents and the uploads
/// under way), <c>archives/&lt;save id&gt;</c> and <c>uploads/&lt;upload id&gt;</c>, the bytes. The folder is the one of the
/// Python library.
/// </summary>
/// <remarks>
/// One process at a time uses the folder, through one store. The files are readable by their owner alone (on Unix). An index of a
/// newer <c>schema</c> reads as empty and is never written over: every write then answers 503.
/// </remarks>
public sealed partial class FileSaves : ISaveLineageStore
{
    private readonly Serial _changes = new();
    private readonly FolderIndex<View> _index;

    /// <summary>The store of <paramref name="folder"/>, which is made at the first backup.</summary>
    /// <exception cref="DocumentException">The folder has an <c>index.json</c> that is not one: it is left as it is.</exception>
    public FileSaves(string folder) => _index = new(
        folder,
        "The saves' index is of a newer schema than this server: it keeps no backup now.",
        document => new View(
            [.. (document["saves"] as JsonArray ?? []).Select(EntryOf).OfType<(string, Save)>()],
            [.. (document["uploads"] as JsonObject ?? []).Select(u => SessionOf(u.Key, u.Value)).OfType<UploadSession>()],
            SendersOf(document["saves"] as JsonArray ?? [])));

    private sealed record View(
        IReadOnlyList<(string User, Save Save)> Saves,
        IReadOnlyList<UploadSession> Uploads,
        IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>> Senders);

    /// <summary>Each account's backups' senders, by <c>save_id</c>.</summary>
    private static Dictionary<string, IReadOnlyDictionary<string, string>> SendersOf(JsonArray saves)
    {
        var all = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
        foreach (var node in saves)
        {
            if (EntryOf(node) is { } entry && Docs.Words(node!["device_id"]) is { } device)
            {
                if (!all.TryGetValue(entry.User, out var of))
                {
                    all[entry.User] = of = new(StringComparer.Ordinal);
                }

                of[entry.Save.SaveId] = device;
            }
        }

        return all.ToDictionary(a => a.Key, a => (IReadOnlyDictionary<string, string>)a.Value, StringComparer.Ordinal);
    }

    /// <summary>What an entry of the index says; <c>null</c> for one that this version cannot read, which stays there.</summary>
    private static (string User, Save Save)? EntryOf(JsonNode? entry) =>
        entry is JsonObject o
        && Docs.Words(o["user"]) is { } user
        && Docs.TryRead(o, data => Save.FromJson(data)) is { } save
        && SaveId().IsMatch(save.SaveId)
            ? (user, Public(save))
            : null;

    private static UploadSession? SessionOf(string id, JsonNode? entry) =>
        entry is JsonObject o
        && UploadId().IsMatch(id)
        && Docs.Words(o["user"]) is { } user
        && Docs.Words(o["expires"]) is { } expires
        && ServerTime.ParseRfc3339(expires) is { } time
        && Docs.TryRead(o["save"], data => Save.FromJson(data)) is { } save
            ? new UploadSession(id, user, Public(save), time) { DeviceId = Docs.Words(o["device_id"]) }
            : null;

    /// <summary>A backup as clients see it, without what another writer kept beside it.</summary>
    private static Save Public(Save save) => Save.FromJson(Docs.Known(save.ToJson(), save.Extra));

    private static JsonObject Entry(string user, Save save, string? deviceId)
    {
        var made = new JsonObject { ["user"] = user };
        Docs.Into(made, Public(save).ToJson());
        if (deviceId is not null)
        {
            made["device_id"] = deviceId; // never told to a client; the Python library's key
        }

        return made;
    }

    private static void CheckId(Save save)
    {
        ArgumentNullException.ThrowIfNull(save);
        if (!SaveId().IsMatch(save.SaveId))
        {
            throw new ArgumentException("a backup's id is s_ and 1 to 64 letters, digits, '_' and '-'", nameof(save));
        }
    }

    private string Archive(string saveId) => _index.File("archives", saveId);

    private string Part(string uploadId) => _index.File("uploads", uploadId);

    /// <summary>The upload as it is now: its offset is the size of its file, so that what is said of it is what is there.</summary>
    private UploadSession Current(UploadSession session)
    {
        var part = new FileInfo(Part(session.Id));
        return session with { Offset = part.Exists && part.LinkTarget is null ? part.Length : 0 };
    }

    private UploadSession Known(string id) =>
        _index.Now.Uploads.FirstOrDefault(u => u.Id == id) ?? throw new InvalidOperationException("no such upload");

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<Save>> SavesAsync(string user, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<Save>>([.. _index.Now.Saves.Where(e => e.User == user).Select(e => e.Save)]);

    /// <inheritdoc />
    public ValueTask<LibraryFile?> ArchiveAsync(string user, string saveId, CancellationToken cancellationToken = default)
    {
        var found = _index.Now.Saves.FirstOrDefault(e => e.User == user && e.Save.SaveId == saveId).Save;
        return ValueTask.FromResult(found is null
            ? null
            : LibraryFile.Kept(Archive(saveId), found.Size, found.Sha256, found.Encryption is null ? "application/zip" : "application/octet-stream"));
    }

    /// <inheritdoc />
    public ValueTask KeepAsync(string user, Save save, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
        KeepSentAsync(user, save, null, data, cancellationToken);

    /// <inheritdoc />
    public ValueTask<IReadOnlyDictionary<string, string>> SendersAsync(string user, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_index.Now.Senders.TryGetValue(user, out var senders) ? senders : new Dictionary<string, string>());

    /// <inheritdoc />
    public async ValueTask KeepSentAsync(string user, Save save, string? deviceId, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        CheckId(save);
        await _changes.RunAsync(async () =>
        {
            _index.CheckWritable();
            var path = Archive(save.SaveId);
            await SafeFiles.WriteAtomicAsync(path, data, published: false, CancellationToken.None).ConfigureAwait(false);
            try
            {
                await _index.ChangeAsync(document => Docs.List(document, "saves").Add(Entry(user, save, deviceId))).ConfigureAwait(false);
            }
            catch
            {
                File.Delete(path);
                throw;
            }

            return 0;
        }).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask<bool> DropSaveAsync(string user, string saveId, CancellationToken cancellationToken = default) => await _changes.RunAsync(async () =>
    {
        _index.CheckWritable();
        if (!_index.Now.Saves.Any(e => e.User == user && e.Save.SaveId == saveId))
        {
            return false;
        }

        // The bytes first: cut short here, it leaves an entry to erase again, never bytes that nothing names
        SafeFiles.Remove(Archive(saveId));
        await _index.ChangeAsync(document => Docs.List(document, "saves")
            .RemoveAll(e => EntryOf(e) is { } entry && entry.User == user && entry.Save.SaveId == saveId)).ConfigureAwait(false);
        return true;
    }).ConfigureAwait(false);

    /// <inheritdoc />
    public async ValueTask OpenUploadAsync(UploadSession session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!UploadId().IsMatch(session.Id))
        {
            throw new ArgumentException("an upload's id is u_ and 1 to 64 letters, digits, '_' and '-'", nameof(session));
        }

        await _changes.RunAsync(async () =>
        {
            _index.CheckWritable();
            var part = Part(session.Id);
            Directory.CreateDirectory(Path.GetDirectoryName(part)!);
            await SafeFiles.CreateReplacing(part, published: false).DisposeAsync().ConfigureAwait(false);
            try
            {
                var entry = new JsonObject
                {
                    ["user"] = session.User,
                    ["save"] = Public(session.Save).ToJson(),
                    ["expires"] = ServerTime.FormatRfc3339(session.Expires),
                };
                if (session.DeviceId is not null)
                {
                    entry["device_id"] = session.DeviceId;
                }

                await _index.ChangeAsync(document => Docs.Table(document, "uploads")[session.Id] = entry).ConfigureAwait(false);
            }
            catch
            {
                File.Delete(part);
                throw;
            }

            return 0;
        }).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public ValueTask<UploadSession?> UploadAsync(string id, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_index.Now.Uploads.FirstOrDefault(u => u.Id == id) is { } found ? Current(found) : null);

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<UploadSession>> UploadsAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<UploadSession>>([.. _index.Now.Uploads.Select(Current)]);

    /// <inheritdoc />
    public async ValueTask<long> AppendAsync(string id, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => await _changes.RunAsync(async () =>
    {
        _index.CheckWritable();
        var part = Part(Known(id).Id);
        Directory.CreateDirectory(Path.GetDirectoryName(part)!);
        var file = SafeFiles.AppendPart(part);
        await using (file.ConfigureAwait(false))
        {
            await file.WriteAsync(data, CancellationToken.None).ConfigureAwait(false);
            await file.FlushAsync(CancellationToken.None).ConfigureAwait(false);
            return file.Length;
        }
    }).ConfigureAwait(false);

    /// <inheritdoc />
    public async ValueTask<(string Sha256, byte[] Head)> UploadDigestAsync(string id, CancellationToken cancellationToken = default)
    {
        var part = Part(Known(id).Id);
        SafeFiles.RefuseLink(part);

        // Nothing waits for it: a gigabyte takes a while to read
        var file = new FileStream(part, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 1 << 16, useAsync: true);
        await using (file.ConfigureAwait(false))
        {
            var head = new byte[16];
            var read = await file.ReadAtLeastAsync(head, head.Length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
            file.Seek(0, SeekOrigin.Begin);
            using var digest = await Digests.Sha256StreamAsync(file, cancellationToken).ConfigureAwait(false);
            return (digest.Hex(), head[..read]);
        }
    }

    /// <inheritdoc />
    public ValueTask KeepUploadAsync(string id, Save save, CancellationToken cancellationToken = default) =>
        KeepSentUploadAsync(id, save, null, cancellationToken);

    /// <inheritdoc />
    public async ValueTask KeepSentUploadAsync(string id, Save save, string? deviceId, CancellationToken cancellationToken = default)
    {
        CheckId(save);
        await _changes.RunAsync(async () =>
        {
            _index.CheckWritable();
            var session = Known(id);
            string part = Part(id), path = Archive(save.SaveId);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            Directory.CreateDirectory(Path.GetDirectoryName(part)!);
            SafeFiles.Commit(part, path);
            try
            {
                await _index.ChangeAsync(document =>
                {
                    Docs.Table(document, "uploads").Remove(id);
                    Docs.List(document, "saves").Add(Entry(session.User, save, deviceId));
                }).ConfigureAwait(false);
            }
            catch
            {
                File.Move(path, part, overwrite: true); // the device may end it again
                throw;
            }

            return 0;
        }).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask AbandonAsync(string id, CancellationToken cancellationToken = default) => await _changes.RunAsync(async () =>
    {
        _index.CheckWritable();
        if (_index.Now.Uploads.Any(u => u.Id == id))
        {
            SafeFiles.Remove(Part(id));
            await _index.ChangeAsync(document => Docs.Table(document, "uploads").Remove(id)).ConfigureAwait(false);
        }

        return 0;
    }).ConfigureAwait(false);

    /// <inheritdoc />
    public async ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default) => await _changes.RunAsync(async () =>
    {
        _index.CheckWritable();
        foreach (var (_, save) in _index.Now.Saves.Where(e => e.User == user))
        {
            SafeFiles.Remove(Archive(save.SaveId));
        }

        // Whoever wrote them, and whether this version can read them or not
        static bool Of(JsonNode? entry, string user) => entry is JsonObject o && Docs.Words(o["user"]) == user;
        await _index.ChangeAsync(document =>
        {
            Docs.List(document, "saves").RemoveAll(e => Of(e, user));
            var uploads = Docs.Table(document, "uploads");
            foreach (var id in uploads.Where(u => Of(u.Value, user)).Select(u => u.Key).ToList())
            {
                uploads.Remove(id);
                if (UploadId().IsMatch(id))
                {
                    SafeFiles.Remove(Part(id));
                }
            }
        }).ConfigureAwait(false);
        return 0;
    }).ConfigureAwait(false);

    [GeneratedRegex(@"\As_[A-Za-z0-9_-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SaveId();

    [GeneratedRegex(@"\Au_[A-Za-z0-9_-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex UploadId();
}
