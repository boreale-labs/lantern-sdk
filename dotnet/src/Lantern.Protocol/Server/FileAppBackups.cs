// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>
/// An <see cref="IAppBackupStore"/> in a folder, which survives a restart: <c>index.json</c> (the backups' documents) and
/// <c>data/&lt;backup id&gt;</c>, the bytes as sent. The folder is the one of the Python and Dart libraries.
/// </summary>
/// <remarks>
/// One process at a time uses the folder, through one store. The files are readable by their owner alone (on Unix). An index of a
/// newer <c>schema</c> reads as empty and is never written over: every write then answers 503.
/// </remarks>
public sealed partial class FileAppBackups : IAppBackupStore
{
    private readonly Serial _changes = new();
    private readonly FolderIndex<IReadOnlyList<(string User, StoredAppBackup Backup)>> _index;

    /// <summary>The store of <paramref name="folder"/>, which is made at the first backup.</summary>
    /// <exception cref="DocumentException">The folder has an <c>index.json</c> that is not one: it is left as it is.</exception>
    public FileAppBackups(string folder) => _index = new(
        folder,
        "The index of the apps' backups is of a newer schema than this server: it keeps none now.",
        document => [.. Entries(document).Select(EntryOf).OfType<(string, StoredAppBackup)>()]);

    private static IEnumerable<JsonNode?> Entries(JsonObject document) => document["backups"] as JsonArray ?? [];

    /// <summary>What an entry of the index says; <c>null</c> for one that this version cannot read, which stays there.</summary>
    private static (string User, StoredAppBackup Backup)? EntryOf(JsonNode? entry) =>
        entry is JsonObject o
        && Docs.Words(o["user"]) is { } user
        && Docs.Number(o["seq"]) is { } seq
        && Docs.TryRead(o, data => AppBackup.FromJson(data)) is { } backup
        && Id().IsMatch(backup.BackupId)
            ? (user, new StoredAppBackup(seq, Public(backup)))
            : null;

    /// <summary>A backup as clients see it, without what another writer kept beside it.</summary>
    private static AppBackup Public(AppBackup backup) => AppBackup.FromJson(Docs.Known(backup.ToJson(), backup.Extra));

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredAppBackup>> BackupsAsync(string user, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<StoredAppBackup>>([.. _index.Now.Where(e => e.User == user).Select(e => e.Backup)]);

    /// <inheritdoc />
    public ValueTask<LibraryFile?> ArchiveAsync(string user, string backupId, CancellationToken cancellationToken = default)
    {
        var found = _index.Now.FirstOrDefault(e => e.User == user && e.Backup.Entry.BackupId == backupId).Backup?.Entry;
        return ValueTask.FromResult(found is null ? null : LibraryFile.Kept(_index.File("data", backupId), found.Size, found.Sha256));
    }

    /// <inheritdoc />
    public async ValueTask KeepAsync(string user, AppBackup entry, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(entry);
        if (!Id().IsMatch(entry.BackupId))
        {
            throw new ArgumentException("a backup's id is b_ and 1 to 64 letters, digits, '_' and '-'", nameof(entry));
        }

        await _changes.RunAsync(async () =>
        {
            _index.CheckWritable();
            var path = _index.File("data", entry.BackupId);
            await SafeFiles.WriteAtomicAsync(path, data, published: false, CancellationToken.None).ConfigureAwait(false);
            try
            {
                await _index.ChangeAsync(document =>
                {
                    // An order is never given again, even with nothing left
                    var seq = (Docs.Number(document["count"]) ?? 0) + 1;
                    document["count"] = seq;
                    var made = new JsonObject { ["user"] = user, ["seq"] = seq };
                    Docs.Into(made, Public(entry).ToJson());
                    Docs.List(document, "backups").Add(made);
                }).ConfigureAwait(false);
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
    public async ValueTask DropAsync(string user, IReadOnlySet<string> backupIds, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(backupIds);
        await EraseAsync(user, backupIds.Contains).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default) => await EraseAsync(user, _ => true).ConfigureAwait(false);

    /// <inheritdoc />
    /// <remarks>An index of a newer <c>schema</c> is left as it is.</remarks>
    public async ValueTask ForgetPartsAsync(CancellationToken cancellationToken = default) => await _changes.RunAsync(async () =>
    {
        static bool Told(JsonNode? entry) => entry is JsonObject o && (o.ContainsKey("parts") || o.ContainsKey("app_version"));
        if (!_index.Writable || !_index.Holds(document => Entries(document).Any(Told)))
        {
            return 0;
        }

        await _index.ChangeAsync(document =>
        {
            foreach (var entry in Entries(document).Where(Told).Cast<JsonObject>())
            {
                entry.Remove("parts");
                entry.Remove("app_version");
            }
        }).ConfigureAwait(false);
        return 0;
    }).ConfigureAwait(false);

    private Task<int> EraseAsync(string user, Func<string, bool> chosen) => _changes.RunAsync(async () =>
    {
        _index.CheckWritable();
        var gone = _index.Now.Where(e => e.User == user).Select(e => e.Backup.Entry.BackupId).Where(chosen).ToHashSet(StringComparer.Ordinal);
        if (gone.Count == 0)
        {
            return 0;
        }

        // The bytes first: cut short here, it leaves an entry to erase again, never bytes that nothing names
        foreach (var id in gone)
        {
            SafeFiles.Remove(_index.File("data", id));
        }

        await _index.ChangeAsync(document => Docs.List(document, "backups")
            .RemoveAll(e => EntryOf(e) is { } entry && entry.User == user && gone.Contains(entry.Backup.Entry.BackupId))).ConfigureAwait(false);
        return gone.Count;
    });

    [GeneratedRegex(@"\Ab_[A-Za-z0-9_-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Id();
}
